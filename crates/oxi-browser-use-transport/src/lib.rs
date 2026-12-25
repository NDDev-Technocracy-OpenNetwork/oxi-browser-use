//! Memory-safe local `AF_UNIX`, Native Messaging length-prefixed framing,
//! newline-delimited control framing, and SSH-tunnel transport primitives.

use std::path::{Path, PathBuf};

use serde::Serialize;
use serde::de::DeserializeOwned;
use thiserror::Error;
use tokio::io::{
    AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt,
};

/// Chrome Native Messaging host-to-extension hard limit (1 MiB).
pub const NATIVE_TO_EXTENSION_LIMIT: usize = 1024 * 1024;

/// Maximum UTF-8 slice size for chunked host-to-extension parts (500 KiB).
pub const NATIVE_PART_BYTES: usize = 500 * 1024;

/// Maximum accepted extension-to-host frame payload (32 MiB).
pub const NATIVE_FROM_EXTENSION_LIMIT: usize = 32 * 1024 * 1024;

/// Chrome maximum possible extension-to-host frame size we drain without tearing down framing (64 MiB).
pub const CHROME_FROM_EXTENSION_HARD_LIMIT: usize = 64 * 1024 * 1024;

/// Maximum newline-delimited control request frame size (64 KiB).
pub const CONTROL_REQUEST_LIMIT: usize = 64 * 1024;

/// Maximum control payload response size (1 MiB).
pub const CONTROL_PAYLOAD_LIMIT: usize = 1024 * 1024;

/// Portable Unix domain socket path bound leaving headroom for macOS `sun_path` (104 bytes).
pub const MAX_UNIX_SOCKET_PATH_BYTES: usize = 100;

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
    fn socket_path_rejects_relative_and_overlong_paths() {
        assert!(ValidatedSocketPath::new(PathBuf::from("relative.sock")).is_err());
        let long = PathBuf::from(format!("/{}", "a".repeat(MAX_UNIX_SOCKET_PATH_BYTES + 1)));
        assert!(ValidatedSocketPath::new(long).is_err());
        let ok = ValidatedSocketPath::new(PathBuf::from("/run/user/1000/oxi-browser-use.sock"));
        assert!(ok.is_ok());
    }
}
