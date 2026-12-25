//! Thin Chrome Native Messaging bridge: one process per connected profile, relaying frames
//! between the extension's stdio port and the per-user daemon.

use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::Duration;

use oxi_browser_use_transport::{
    CHROME_FROM_EXTENSION_HARD_LIMIT, CONTROL_PAYLOAD_LIMIT, CONTROL_REQUEST_LIMIT,
    NATIVE_FROM_EXTENSION_LIMIT, NATIVE_PART_BYTES, TransportError, ValidatedSocketPath,
    read_json_line, read_native_frame, write_json_line, write_native_frame,
};
use tokio::io::{AsyncRead, AsyncWrite, BufReader};
use tokio::net::UnixStream;
use tokio::sync::mpsc;

use crate::admission::{ExtensionId, admit_origin};
use crate::channel::resolve_channel;
use crate::error::{HostError, unavailable};
use crate::link::write_frame;
use crate::paths::{HostPaths, random_hex};
use crate::wire::{ExtensionMessage, Hello, HostMessage, HostReply, HostRequest, base64_encode};

const HELLO_TIMEOUT: Duration = Duration::from_secs(30);
const DAEMON_START_ATTEMPTS: u32 = 50;
const DAEMON_START_DELAY: Duration = Duration::from_millis(100);
/// Slice length divisible by three, so slices decode separately and concatenated.
const PART_BYTES: usize = NATIVE_PART_BYTES / 3 * 3;

/// How the bridge reaches the daemon when no socket answers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DaemonStart {
    /// Start `oxi-browser-use daemon` from the current binary.
    Spawn,
    /// Only use a daemon that is already running.
    Never,
}

/// Admit the caller, connect it to the daemon, and relay until either side closes.
///
/// The origin is checked first: a caller that is not admitted causes no configuration read, no
/// directory, and no daemon.
pub async fn run<R, W>(
    origin: &str,
    paths: &HostPaths,
    start: DaemonStart,
    from_extension: R,
    to_extension: W,
) -> Result<(), HostError>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let extension_id = admit_origin(origin, &paths.admission_file())?;
    let mut from_extension = from_extension;
    let mut hello = tokio::time::timeout(HELLO_TIMEOUT, read_hello(&mut from_extension))
        .await
        .map_err(|_| HostError::Invalid("extension sent no hello".into()))??;
    hello.set_channel(resolve_channel(hello.validate()?))?;
    let stream = connect_daemon(&paths.daemon_socket(), start).await?;
    relay(stream, &extension_id, hello, from_extension, to_extension).await
}

async fn read_hello<R: AsyncRead + Unpin>(reader: &mut R) -> Result<Hello, HostError> {
    let frame = read_native_frame(reader)
        .await?
        .ok_or(TransportError::UnexpectedEof)?;
    match serde_json::from_slice(&frame)? {
        ExtensionMessage::Hello(hello) => Ok(hello),
        _ => Err(HostError::Invalid("first message must be hello".into())),
    }
}

async fn connect_daemon(socket: &Path, start: DaemonStart) -> Result<UnixStream, HostError> {
    let socket = ValidatedSocketPath::new(socket.to_path_buf())?;
    let socket = socket.as_path();
    let connect_error = |err| HostError::io("connect to daemon", socket, err);
    match UnixStream::connect(socket).await {
        Ok(stream) => return Ok(stream),
        Err(err) if start == DaemonStart::Never => return Err(connect_error(err)),
        Err(_) => spawn_daemon()?,
    }
    let mut attempt = 0;
    loop {
        // Bridges of several profiles may race here; the daemon lock lets exactly one win.
        tokio::time::sleep(DAEMON_START_DELAY).await;
        attempt += 1;
        match UnixStream::connect(socket).await {
            Ok(stream) => return Ok(stream),
            Err(err) if attempt >= DAEMON_START_ATTEMPTS => return Err(connect_error(err)),
            Err(_) => {}
        }
    }
}

fn spawn_daemon() -> Result<(), HostError> {
    let binary = std::env::current_exe().map_err(|err| HostError::Io {
        context: "locate host binary".into(),
        source: err,
    })?;
    // Its own process group keeps the daemon alive when the browser stops this bridge.
    Command::new(&binary)
        .arg("daemon")
        .process_group(0)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map(drop)
        .map_err(|err| HostError::io("start daemon", &binary, err))
}

async fn relay<R, W>(
    stream: UnixStream,
    extension_id: &ExtensionId,
    hello: Hello,
    mut from_extension: R,
    mut to_extension: W,
) -> Result<(), HostError>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let (read, mut to_daemon) = stream.into_split();
    let mut from_daemon = BufReader::new(read);
    let register = HostRequest::Register {
        extension_id: extension_id.as_str().to_owned(),
        hello,
    };
    write_json_line(&mut to_daemon, &register, CONTROL_REQUEST_LIMIT).await?;
    match read_json_line(&mut from_daemon, CONTROL_PAYLOAD_LIMIT).await? {
        Some(HostReply::Registered) => {}
        Some(HostReply::Refused(refusal)) => return Err(refusal.into()),
        _ => return Err(unavailable("registration_failed").into()),
    }

    let (notices, mut pending_notices) = mpsc::channel::<HostMessage>(4);
    let upward = async {
        loop {
            match read_native_frame(&mut from_extension).await {
                Ok(Some(frame)) => write_frame(&mut to_daemon, &frame)
                    .await
                    .map_err(TransportError::Io)?,
                Ok(None) => return Ok::<(), HostError>(()),
                Err(TransportError::FrameTooLarge { actual, .. })
                    if (NATIVE_FROM_EXTENSION_LIMIT..=CHROME_FROM_EXTENSION_HARD_LIMIT)
                        .contains(&actual) =>
                {
                    // The frame was drained, so the port and every session stay usable.
                    let _ = notices.try_send(HostMessage::FrameRejected {
                        reason: "frame_too_large".to_owned(),
                        bytes: actual,
                    });
                }
                Err(err) => return Err(err.into()),
            }
        }
    };
    // Reads are not cancellation-safe, so one task per direction owns its reader and only the
    // complete frames meet in this queue.
    let (frames, mut queue) = mpsc::channel::<Vec<u8>>(16);
    let downward = async {
        while let Some(frame) = read_native_frame(&mut from_daemon).await? {
            if frames.send(frame).await.is_err() {
                break;
            }
        }
        Ok::<(), HostError>(())
    };
    let writer = async {
        loop {
            let frame = tokio::select! {
                Some(frame) = queue.recv() => frame,
                Some(notice) = pending_notices.recv() => serde_json::to_vec(&notice)?,
                else => return Ok::<(), HostError>(()),
            };
            write_to_extension(&mut to_extension, &frame).await?;
        }
    };
    tokio::select! {
        result = upward => result,
        result = downward => result,
        result = writer => result,
    }
}

/// Write a host message, split into `part` slices when it exceeds 500 KiB.
pub async fn write_to_extension<W: AsyncWrite + Unpin>(
    writer: &mut W,
    payload: &[u8],
) -> Result<(), HostError> {
    if payload.len() <= NATIVE_PART_BYTES {
        return Ok(write_native_frame(writer, payload).await?);
    }
    let id = random_hex(8)?;
    let total = payload.len().div_ceil(PART_BYTES);
    for (index, slice) in payload.chunks(PART_BYTES).enumerate() {
        let part = HostMessage::Part {
            id: id.clone(),
            index,
            total,
            data: base64_encode(slice),
        };
        write_native_frame(writer, &serde_json::to_vec(&part)?).await?;
    }
    Ok(())
}

/// Whether an argument has the shape Chrome passes to native hosts.
#[must_use]
pub fn is_browser_invocation(argument: &str) -> bool {
    argument.starts_with("chrome-extension://")
}
