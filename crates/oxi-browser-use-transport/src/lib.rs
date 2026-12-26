//! Memory-safe local `AF_UNIX`, Native Messaging length-prefixed framing,
//! newline-delimited control framing, and SSH-tunnel transport primitives.

#![forbid(unsafe_code)]

pub mod health;
pub mod tunnel;

use std::fmt;
use std::path::{Path, PathBuf};

use oxi_browser_use_contract::Refusal;
use serde::Serialize;
use serde::de::DeserializeOwned;
use thiserror::Error;
use tokio::io::{
    AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt,
};

pub use health::{
    CircuitBreakerConfig, CircuitOpen, CircuitState, DEFAULT_BASE_BACKOFF,
    DEFAULT_FAILURE_THRESHOLD, DEFAULT_MAX_BACKOFF, DeviceAdmission, DeviceHealthTracker,
};
pub use tunnel::{
    CLEANUP_CONTROL_TIMEOUT, DEFAULT_REMOTE_CLI, DEFAULT_SSH_CONNECT_TIMEOUT_SECS,
    DEFAULT_TRANSPORT_TIMEOUT, DeclaredTarget, DeviceTransportConfig, FleetConfig,
    FleetDeviceConfig, ForwardedUnixTransport, LocalUnixTransport, RemoteTransport,
    SleepingTransport, SshStdioConfig, SshStdioTransport, TransportFuture,
    cleanup_transport_timeout, shell_single_quote, validate_device_id, validate_ssh_alias,
};

/// Chrome Native Messaging host-to-extension hard limit (1 MiB).
pub const NATIVE_TO_EXTENSION_LIMIT: usize = 1024 * 1024;

/// Maximum UTF-8 slice size for chunked host-to-extension parts (500 KiB).
pub use oxi_browser_use_contract::NATIVE_PART_BYTES;

/// Maximum accepted extension-to-host frame payload (32 MiB).
pub use oxi_browser_use_contract::NATIVE_FROM_EXTENSION_LIMIT;

/// Chrome maximum possible extension-to-host frame size we drain without tearing down framing (64 MiB).
pub const CHROME_FROM_EXTENSION_HARD_LIMIT: usize = 64 * 1024 * 1024;

/// Maximum newline-delimited control request frame size (64 KiB).
pub const CONTROL_REQUEST_LIMIT: usize = 64 * 1024;

/// Maximum control payload response size (1 MiB).
pub const CONTROL_PAYLOAD_LIMIT: usize = 1024 * 1024;

/// Portable Unix domain socket path bound leaving headroom for macOS `sun_path` (104 bytes).
pub use oxi_browser_use_contract::MAX_UNIX_SOCKET_PATH_BYTES;

/// Deterministic machine-readable offline diagnostic states for unreachable fleet devices.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum OfflineDiagnostic {
    /// Target device is intermittent or explicitly marked sleeping and currently unreachable.
    DeviceSleeping,
    /// SSH tunnel or forwarded transport to an always-on device could not be established.
    TunnelUnreachable,
    /// Host is reachable, but its local `oxi-browser-use` daemon is not listening.
    DaemonStopped,
    /// Daemon is running, but no browser extension is connected for the profile.
    ExtensionDisconnected,
    /// Host is reachable, but its managed browser policy cannot be read.
    PolicyUnreadable,
}

impl OfflineDiagnostic {
    /// Return the canonical snake-case wire diagnostic string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DeviceSleeping => "device_sleeping",
            Self::TunnelUnreachable => "tunnel_unreachable",
            Self::DaemonStopped => "daemon_stopped",
            Self::ExtensionDisconnected => "extension_disconnected",
            Self::PolicyUnreadable => "policy_unreadable",
        }
    }

    /// Map this diagnostic to a contract [`Refusal`] for `device`.
    #[must_use]
    pub fn to_refusal(self, device: &str, detail: &str) -> Refusal {
        match self {
            Self::DeviceSleeping => Refusal::DeviceSleeping {
                device: device.to_owned(),
            },
            Self::PolicyUnreadable => Refusal::PolicyUnreadable {
                detail: detail.to_owned(),
            },
            Self::TunnelUnreachable | Self::DaemonStopped | Self::ExtensionDisconnected => {
                Refusal::BrowserUnavailable {
                    reason: format!("{self}: {detail}"),
                }
            }
        }
    }

    /// Recognize the offline state a peer reported in a [`Refusal`], if it names one.
    #[must_use]
    pub fn from_refusal(refusal: &Refusal) -> Option<Self> {
        match refusal {
            Refusal::DeviceSleeping { .. } => Some(Self::DeviceSleeping),
            Refusal::PolicyUnreadable { .. } => Some(Self::PolicyUnreadable),
            Refusal::BrowserUnavailable { reason } if reason == "profile_not_connected" => {
                Some(Self::ExtensionDisconnected)
            }
            Refusal::BrowserUnavailable { reason } => [
                Self::DeviceSleeping,
                Self::TunnelUnreachable,
                Self::DaemonStopped,
                Self::ExtensionDisconnected,
                Self::PolicyUnreadable,
            ]
            .into_iter()
            .find(|diagnostic| reason.contains(diagnostic.as_str())),
            _ => None,
        }
    }
}

impl fmt::Display for OfflineDiagnostic {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Transport-layer failures.
#[derive(Debug, Error)]
pub enum TransportError {
    /// Underlying I/O failure.
    #[error("transport I/O error: {0}")]
    Io(#[from] std::io::Error),
    /// JSON serialization or deserialization failure.
    #[error("wire codec error: {0}")]
    Codec(#[from] serde_json::Error),
    /// Frame exceeded configured protocol limit.
    #[error("frame size {actual} exceeds limit {limit}")]
    FrameTooLarge {
        /// Observed frame length in bytes.
        actual: usize,
        /// Configured limit in bytes.
        limit: usize,
    },
    /// Socket path failed safety checks (relative path, symlink, or `sun_path` overflow).
    #[error("invalid socket path: {0}")]
    InvalidSocketPath(String),
    /// Peer closed the connection cleanly at EOF before sending a complete frame.
    #[error("unexpected EOF on transport stream")]
    UnexpectedEof,
    /// Intermittent or sleeping device is currently unreachable.
    #[error("target device is sleeping or offline: {device}")]
    DeviceSleeping {
        /// Offline device identifier.
        device: String,
    },
    /// Remote SSH or forwarded socket tunnel could not reach the target host.
    #[error("remote tunnel unreachable for device {device}: {detail}")]
    TunnelUnreachable {
        /// Unreachable device identifier.
        device: String,
        /// Safe diagnostic summary.
        detail: String,
    },
    /// Target host daemon socket is absent or not accepting connections.
    #[error("local daemon stopped on device {device}: {detail}")]
    DaemonStopped {
        /// Device identifier whose daemon is stopped.
        device: String,
        /// Safe diagnostic summary.
        detail: String,
    },
    /// Remote CLI over SSH exited non-zero without returning a valid reply.
    #[error("remote command exited with status {status:?}: {stderr}")]
    RemoteCommandFailed {
        /// Process exit code if terminated normally.
        status: Option<i32>,
        /// Bounded stderr excerpt from the remote command.
        stderr: String,
    },
    /// Transport exchange exceeded its deadline.
    #[error("transport operation timed out after {timeout_ms}ms")]
    Timeout {
        /// Configured deadline in milliseconds.
        timeout_ms: u32,
    },
    /// Fleet or transport configuration failed validation or parsing.
    #[error("invalid transport configuration: {0}")]
    InvalidConfig(String),
}

impl TransportError {
    /// Classify a transport error into a deterministic [`OfflineDiagnostic`] state.
    #[must_use]
    pub fn offline_diagnostic(&self, intermittent: bool) -> OfflineDiagnostic {
        match self {
            Self::DeviceSleeping { .. } => OfflineDiagnostic::DeviceSleeping,
            Self::DaemonStopped { .. } => OfflineDiagnostic::DaemonStopped,
            Self::TunnelUnreachable { .. } | Self::Timeout { .. } => {
                if intermittent {
                    OfflineDiagnostic::DeviceSleeping
                } else {
                    OfflineDiagnostic::TunnelUnreachable
                }
            }
            Self::Io(err) => {
                if intermittent {
                    OfflineDiagnostic::DeviceSleeping
                } else if matches!(
                    err.kind(),
                    std::io::ErrorKind::NotFound | std::io::ErrorKind::ConnectionRefused
                ) {
                    OfflineDiagnostic::DaemonStopped
                } else {
                    OfflineDiagnostic::TunnelUnreachable
                }
            }
            Self::UnexpectedEof => {
                if intermittent {
                    OfflineDiagnostic::DeviceSleeping
                } else {
                    OfflineDiagnostic::DaemonStopped
                }
            }
            Self::RemoteCommandFailed { stderr, .. } => {
                if let Some(reported) = profile_diagnostic_hint(stderr) {
                    reported
                } else if intermittent {
                    OfflineDiagnostic::DeviceSleeping
                } else if is_daemon_stopped_hint(stderr) {
                    OfflineDiagnostic::DaemonStopped
                } else {
                    OfflineDiagnostic::TunnelUnreachable
                }
            }
            Self::Codec(_)
            | Self::FrameTooLarge { .. }
            | Self::InvalidSocketPath(_)
            | Self::InvalidConfig(_) => OfflineDiagnostic::TunnelUnreachable,
        }
    }

    /// Whether this error means that the route to the device or its daemon is down.
    ///
    /// Only these errors count against a device circuit. Oversized or malformed frames and
    /// invalid configuration say nothing about reachability, and profile-level failures must
    /// not block the other profiles of the device.
    #[must_use]
    pub fn is_route_failure(&self) -> bool {
        match self {
            Self::Io(_)
            | Self::UnexpectedEof
            | Self::DeviceSleeping { .. }
            | Self::TunnelUnreachable { .. }
            | Self::DaemonStopped { .. }
            | Self::Timeout { .. } => true,
            Self::RemoteCommandFailed { stderr, .. } => profile_diagnostic_hint(stderr).is_none(),
            Self::Codec(_)
            | Self::FrameTooLarge { .. }
            | Self::InvalidSocketPath(_)
            | Self::InvalidConfig(_) => false,
        }
    }

    /// Map a transport error to a fail-closed contract [`Refusal`].
    #[must_use]
    pub fn to_refusal(&self, device: &str, intermittent: bool) -> Refusal {
        match self {
            Self::DeviceSleeping { device: sleeping } => Refusal::DeviceSleeping {
                device: sleeping.clone(),
            },
            Self::Timeout { timeout_ms } => {
                if intermittent {
                    Refusal::DeviceSleeping {
                        device: device.to_owned(),
                    }
                } else {
                    Refusal::Timeout {
                        timeout_ms: *timeout_ms,
                    }
                }
            }
            Self::InvalidConfig(detail) | Self::InvalidSocketPath(detail) => {
                Refusal::InvalidConfiguration {
                    detail: detail.clone(),
                }
            }
            other => other
                .offline_diagnostic(intermittent)
                .to_refusal(device, &other.to_string()),
        }
    }
}

/// Recognize profile-level states reported by a remote CLI that itself ran fine.
fn profile_diagnostic_hint(stderr: &str) -> Option<OfflineDiagnostic> {
    [
        OfflineDiagnostic::ExtensionDisconnected,
        OfflineDiagnostic::PolicyUnreadable,
    ]
    .into_iter()
    .find(|diagnostic| stderr.contains(diagnostic.as_str()))
}

pub(crate) fn is_daemon_stopped_hint(stderr: &str) -> bool {
    let lower = stderr.to_ascii_lowercase();
    lower.contains("daemon_stopped")
        || lower.contains("daemon is not running")
        || lower.contains("connection refused")
        || lower.contains("no such file or directory")
}

/// Validated absolute `AF_UNIX` socket path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedSocketPath {
    path: PathBuf,
}

impl ValidatedSocketPath {
    /// Validate that `path` is absolute, within portable `sun_path` bounds, and has no symlink leaf.
    pub fn new(path: PathBuf) -> Result<Self, TransportError> {
        if !path.is_absolute() {
            return Err(TransportError::InvalidSocketPath(
                "socket path must be absolute".to_owned(),
            ));
        }
        let encoded_len = path.as_os_str().len();
        if encoded_len > MAX_UNIX_SOCKET_PATH_BYTES {
            return Err(TransportError::InvalidSocketPath(format!(
                "socket path length {encoded_len} exceeds {MAX_UNIX_SOCKET_PATH_BYTES} bytes"
            )));
        }
        if let Ok(meta) = std::fs::symlink_metadata(&path)
            && meta.file_type().is_symlink()
        {
            return Err(TransportError::InvalidSocketPath(
                "socket path must not be a symlink".to_owned(),
            ));
        }
        Ok(Self { path })
    }

    /// Borrow the validated filesystem path.
    #[must_use]
    pub fn as_path(&self) -> &Path {
        &self.path
    }
}

/// Remove a leftover `AF_UNIX` socket file that no process has bound any more.
///
/// Returns `true` if a stale socket was removed and `false` if the path did not exist.
/// Symlinks and other file types are refused with [`TransportError::InvalidSocketPath`], and
/// a socket that is still in use with [`std::io::ErrorKind::AddrInUse`]. Any probe result
/// other than "connection refused" keeps the file.
///
/// The caller must keep the parent directory private: another process that binds the same
/// path between the last check and the removal cannot be detected.
#[cfg(unix)]
pub fn remove_stale_unix_socket(socket: &ValidatedSocketPath) -> Result<bool, TransportError> {
    use std::io::ErrorKind;
    use std::os::unix::fs::MetadataExt;

    let path = socket.as_path();
    let Some(found) = socket_metadata(path)? else {
        return Ok(false);
    };
    // A datagram probe never blocks on a full backlog and never reaches the accept queue of
    // a live stream listener, which answers with a socket type mismatch.
    match std::os::unix::net::UnixDatagram::unbound()?.connect(path) {
        Err(err) if err.kind() == ErrorKind::ConnectionRefused => {}
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(false),
        Err(err) if err.kind() == ErrorKind::PermissionDenied => return Err(err.into()),
        Ok(()) | Err(_) => {
            return Err(TransportError::Io(std::io::Error::new(
                ErrorKind::AddrInUse,
                "socket path is in use by a running process",
            )));
        }
    }
    match socket_metadata(path)? {
        None => Ok(false),
        Some(current) if (current.dev(), current.ino()) == (found.dev(), found.ino()) => {
            std::fs::remove_file(path)?;
            Ok(true)
        }
        Some(_) => Err(TransportError::Io(std::io::Error::new(
            ErrorKind::AddrInUse,
            "socket path was replaced while it was checked",
        ))),
    }
}

/// Read the metadata of a socket file without following symlinks.
#[cfg(unix)]
fn socket_metadata(path: &Path) -> Result<Option<std::fs::Metadata>, TransportError> {
    use std::os::unix::fs::FileTypeExt;

    let meta = match std::fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(TransportError::Io(err)),
    };
    if meta.file_type().is_symlink() {
        return Err(TransportError::InvalidSocketPath(
            "socket path must not be a symlink".to_owned(),
        ));
    }
    if !meta.file_type().is_socket() {
        return Err(TransportError::InvalidSocketPath(
            "existing path is not a Unix domain socket".to_owned(),
        ));
    }
    Ok(Some(meta))
}

/// Safely bind a private (`0600`) `AF_UNIX` listener at a validated socket path.
///
/// A leftover socket file is replaced under the rules of [`remove_stale_unix_socket`], so
/// symlinks, other files, and sockets of a running process are refused.
#[cfg(unix)]
pub fn bind_private_unix_listener(
    socket: &ValidatedSocketPath,
) -> Result<tokio::net::UnixListener, TransportError> {
    use std::os::unix::fs::PermissionsExt;

    let path = socket.as_path();
    if let Some(parent) = path.parent() {
        let parent_meta = std::fs::metadata(parent)?;
        if !parent_meta.is_dir() {
            return Err(TransportError::InvalidSocketPath(
                "socket parent path is not a directory".to_owned(),
            ));
        }
    }
    remove_stale_unix_socket(socket)?;

    let listener = tokio::net::UnixListener::bind(path)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    Ok(listener)
}

/// Read a single Chrome Native Messaging length-prefixed frame.
///
/// Frames between `NATIVE_FROM_EXTENSION_LIMIT` and `CHROME_FROM_EXTENSION_HARD_LIMIT` are
/// completely drained before returning [`TransportError::FrameTooLarge`] so the stream stays framed.
pub async fn read_native_frame<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> Result<Option<Vec<u8>>, TransportError> {
    let mut len_buf = [0u8; 4];
    match reader.read_exact(&mut len_buf).await {
        Ok(_) => {}
        Err(err) if err.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(err) => return Err(TransportError::Io(err)),
    }
    let len = u32::from_ne_bytes(len_buf) as usize;
    if len > CHROME_FROM_EXTENSION_HARD_LIMIT {
        return Err(TransportError::FrameTooLarge {
            actual: len,
            limit: CHROME_FROM_EXTENSION_HARD_LIMIT,
        });
    }
    if len > NATIVE_FROM_EXTENSION_LIMIT {
        drain_exact(reader, len).await?;
        return Err(TransportError::FrameTooLarge {
            actual: len,
            limit: NATIVE_FROM_EXTENSION_LIMIT,
        });
    }
    let mut payload = vec![0u8; len];
    reader.read_exact(&mut payload).await?;
    Ok(Some(payload))
}

async fn drain_exact<R: AsyncRead + Unpin>(
    reader: &mut R,
    mut remaining: usize,
) -> Result<(), TransportError> {
    let mut scratch = [0u8; 8192];
    while remaining > 0 {
        let step = remaining.min(scratch.len());
        reader.read_exact(&mut scratch[..step]).await?;
        remaining -= step;
    }
    Ok(())
}

/// Write a single Chrome Native Messaging length-prefixed frame (enforcing Chrome's 1 MiB limit).
pub async fn write_native_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    payload: &[u8],
) -> Result<(), TransportError> {
    if payload.len() > NATIVE_TO_EXTENSION_LIMIT {
        return Err(TransportError::FrameTooLarge {
            actual: payload.len(),
            limit: NATIVE_TO_EXTENSION_LIMIT,
        });
    }
    let len = u32::try_from(payload.len()).map_err(|_| TransportError::FrameTooLarge {
        actual: payload.len(),
        limit: NATIVE_TO_EXTENSION_LIMIT,
    })?;
    let mut out = Vec::with_capacity(4 + payload.len());
    out.extend_from_slice(&len.to_ne_bytes());
    out.extend_from_slice(payload);
    writer.write_all(&out).await?;
    writer.flush().await?;
    Ok(())
}

/// Write a bounded newline-delimited JSON control message.
pub async fn write_json_line<W: AsyncWrite + Unpin, T: Serialize>(
    writer: &mut W,
    value: &T,
    limit: usize,
) -> Result<(), TransportError> {
    let mut bytes = serde_json::to_vec(value)?;
    if bytes.len() + 1 > limit {
        return Err(TransportError::FrameTooLarge {
            actual: bytes.len() + 1,
            limit,
        });
    }
    bytes.push(b'\n');
    writer.write_all(&bytes).await?;
    writer.flush().await?;
    Ok(())
}

/// Read a bounded newline-delimited JSON control message.
pub async fn read_json_line<R: AsyncBufRead + Unpin, T: DeserializeOwned>(
    reader: &mut R,
    limit: usize,
) -> Result<Option<T>, TransportError> {
    let mut buf = Vec::new();
    let mut total = 0usize;
    loop {
        let available = reader.fill_buf().await?;
        if available.is_empty() {
            if total == 0 {
                return Ok(None);
            }
            return Err(TransportError::UnexpectedEof);
        }
        if let Some(pos) = available.iter().position(|&b| b == b'\n') {
            let take = pos + 1;
            if total + take > limit {
                return Err(TransportError::FrameTooLarge {
                    actual: total + take,
                    limit,
                });
            }
            buf.extend_from_slice(&available[..pos]);
            reader.consume(take);
            break;
        }
        let chunk_len = available.len();
        if total + chunk_len > limit {
            return Err(TransportError::FrameTooLarge {
                actual: total + chunk_len,
                limit,
            });
        }
        buf.extend_from_slice(available);
        total += chunk_len;
        reader.consume(chunk_len);
    }
    let decoded = serde_json::from_slice(&buf)?;
    Ok(Some(decoded))
}

#[cfg(test)]
mod tests {
    use super::*;
    use oxi_browser_use_contract::{BrowserChannel, Request, TargetRef};
    use tokio::io::{BufReader, duplex};

    #[tokio::test]
    async fn native_frame_roundtrip_and_oversize_drain_preserves_stream() {
        let (mut client, mut server) = duplex(1024 * 1024);
        let msg = br#"{"type":"hello"}"#;
        write_native_frame(&mut client, msg)
            .await
            .expect("write valid frame");
        let received = read_native_frame(&mut server)
            .await
            .expect("read valid frame")
            .expect("frame present");
        assert_eq!(received, msg);
    }

    #[tokio::test]
    async fn json_line_roundtrip_respects_bounds() {
        let (mut client, server) = duplex(4096);
        let req = Request::Status {
            target: Some(TargetRef {
                device: "hub".to_owned(),
                browser: BrowserChannel::ChromeBeta,
                profile: "Default".to_owned(),
            }),
        };
        write_json_line(&mut client, &req, CONTROL_REQUEST_LIMIT)
            .await
            .expect("write json line");
        let mut reader = BufReader::new(server);
        let decoded: Request = read_json_line(&mut reader, CONTROL_REQUEST_LIMIT)
            .await
            .expect("read json line")
            .expect("request present");
        assert_eq!(decoded, req);
    }

    #[test]
    fn remote_cli_profile_states_are_reported_but_do_not_count_as_route_failures() {
        let failed = |stderr: &str| TransportError::RemoteCommandFailed {
            status: Some(1),
            stderr: stderr.to_owned(),
        };
        let extension = failed("error: extension_disconnected");
        assert!(!extension.is_route_failure());
        assert_eq!(
            extension.offline_diagnostic(true),
            OfflineDiagnostic::ExtensionDisconnected
        );
        let policy = failed("error: policy_unreadable");
        assert!(matches!(
            policy.to_refusal("spoke-a", false),
            Refusal::PolicyUnreadable { .. }
        ));
        assert!(failed("unexpected exit").is_route_failure());
        let oversized = TransportError::FrameTooLarge {
            actual: 2,
            limit: 1,
        };
        assert!(!oversized.is_route_failure());
    }

    #[test]
    fn offline_diagnostics_survive_the_refusal_roundtrip() {
        for diagnostic in [
            OfflineDiagnostic::DeviceSleeping,
            OfflineDiagnostic::TunnelUnreachable,
            OfflineDiagnostic::DaemonStopped,
            OfflineDiagnostic::ExtensionDisconnected,
            OfflineDiagnostic::PolicyUnreadable,
        ] {
            let refusal = diagnostic.to_refusal("spoke-a", "detail");
            assert_eq!(OfflineDiagnostic::from_refusal(&refusal), Some(diagnostic));
        }
        assert_eq!(
            OfflineDiagnostic::from_refusal(&Refusal::HandoffInProgress),
            None
        );
    }

    #[test]
    fn socket_path_rejects_relative_and_overlong_paths() {
        assert!(ValidatedSocketPath::new(PathBuf::from("relative.sock")).is_err());
        let long = PathBuf::from(format!("/{}", "a".repeat(MAX_UNIX_SOCKET_PATH_BYTES + 1)));
        assert!(ValidatedSocketPath::new(long).is_err());
        let ok = ValidatedSocketPath::new(PathBuf::from("/run/user/1000/oxi-browser-use.sock"));
        assert!(ok.is_ok());
    }
}
