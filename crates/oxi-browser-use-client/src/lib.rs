//! Pure async Rust client SDK for `oxi-browser-use`.
//!
//! Embedders (including fleet CLIs such as `nddev`) depend on this crate to drive
//! local daemons or SSH-tunneled routers without installing global tracing subscribers
//! or coupling to host configuration files.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use oxi_browser_use_contract::{MAX_SESSIONS_PER_PROFILE, Refusal, Reply, Request};
use oxi_browser_use_transport::{
    CONTROL_PAYLOAD_LIMIT, CONTROL_REQUEST_LIMIT, TransportError, ValidatedSocketPath,
    read_json_line, write_json_line,
};
use thiserror::Error;
use tokio::io::BufReader;
use tokio::sync::Semaphore;

/// Default control-plane RPC deadline.
pub const DEFAULT_CONTROL_TIMEOUT: Duration = Duration::from_secs(20);

/// Client SDK errors.
#[derive(Debug, Error)]
pub enum ClientError {
    /// Transport framing or connection error.
    #[error(transparent)]
    Transport(#[from] TransportError),
    /// Server returned an explicit fail-closed refusal.
    #[error(transparent)]
    Refused(#[from] Refusal),
    /// Request exceeded its configured deadline.
    #[error("control request timed out")]
    Timeout,
    /// Client concurrency gate was closed.
    #[error("client concurrency limiter closed")]
    Closed,
}

/// Configuration for a local Unix-socket `oxi-browser-use` client.
#[derive(Debug, Clone)]
pub struct LocalClient {
    socket: ValidatedSocketPath,
    timeout: Duration,
    permits: Arc<Semaphore>,
}

impl LocalClient {
    /// Create a client targeting an explicit absolute Unix domain socket path.
    pub fn new(socket_path: PathBuf) -> Result<Self, ClientError> {
        let socket = ValidatedSocketPath::new(socket_path)?;
        Ok(Self {
            socket,
            timeout: DEFAULT_CONTROL_TIMEOUT,
            permits: Arc::new(Semaphore::new(MAX_SESSIONS_PER_PROFILE)),
        })
    }

    /// Override the per-request control deadline.
    #[must_use]
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Return the validated socket path targeted by this client.
    #[must_use]
    pub fn socket_path(&self) -> &std::path::Path {
        self.socket.as_path()
    }

    /// Send a single framed control [`Request`] and await its [`Reply`].
    #[cfg(unix)]
    pub async fn send(&self, request: &Request) -> Result<Reply, ClientError> {
        let _permit = self
            .permits
            .clone()
            .acquire_owned()
            .await
            .map_err(|_| ClientError::Closed)?;

        let fut = async {
            let mut stream = tokio::net::UnixStream::connect(self.socket.as_path())
                .await
                .map_err(TransportError::Io)?;
            write_json_line(&mut stream, request, CONTROL_REQUEST_LIMIT).await?;
            let mut reader = BufReader::new(stream);
            let reply: Reply = read_json_line(&mut reader, CONTROL_PAYLOAD_LIMIT)
                .await?
                .ok_or(TransportError::UnexpectedEof)?;
            if let Reply::Refused(refusal) = reply {
                return Err(ClientError::Refused(refusal));
            }
            Ok(reply)
        };

        tokio::time::timeout(self.timeout, fut)
            .await
            .map_err(|_| ClientError::Timeout)?
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use oxi_browser_use_contract::PROTOCOL_VERSION;
    use tokio::net::UnixListener;

    #[tokio::test]
    async fn local_client_roundtrip_over_unix_socket() {
        let dir = std::env::temp_dir().join(format!("oxi-bu-client-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("create temp dir");
        let sock = dir.join("control.sock");
        let _ = std::fs::remove_file(&sock);
        let listener = UnixListener::bind(&sock).expect("bind unix socket");

        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.expect("accept");
            let mut reader = BufReader::new(stream);
            let req: Request = read_json_line(&mut reader, CONTROL_REQUEST_LIMIT)
                .await
                .expect("read req")
                .expect("req");
            assert!(matches!(req, Request::ListTargets));
            let mut stream = reader.into_inner();
            write_json_line(
                &mut stream,
                &Reply::Status {
                    protocol_version: PROTOCOL_VERSION,
                    targets: Vec::new(),
                },
                CONTROL_PAYLOAD_LIMIT,
            )
            .await
            .expect("write reply");
        });

        let client = LocalClient::new(sock.clone()).expect("create client");
        let reply = client.send(&Request::ListTargets).await.expect("send");
        assert!(matches!(
            reply,
            Reply::Status {
                protocol_version: PROTOCOL_VERSION,
                ..
            }
        ));

        server.await.expect("server join");
        let _ = std::fs::remove_file(&sock);
        let _ = std::fs::remove_dir(&dir);
    }
}
