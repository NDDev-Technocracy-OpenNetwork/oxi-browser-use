//! Minimal control-socket client used by the CLI.

use std::path::Path;
use std::time::Duration;

use oxi_browser_use_contract::{Refusal, Reply, Request};
use oxi_browser_use_transport::{
    CONTROL_PAYLOAD_LIMIT, CONTROL_REQUEST_LIMIT, TransportError, ValidatedSocketPath,
    read_json_line, write_json_line,
};
use serde::Serialize;
use serde::de::DeserializeOwned;
use tokio::io::BufReader;
use tokio::net::UnixStream;

use crate::error::HostError;
use crate::wire::{HostReply, HostRequest};

/// Deadline of ordinary control requests, long enough for a verified cleanup with retries.
pub const CONTROL_TIMEOUT: Duration = Duration::from_secs(45);

/// Effective control deadline for `request`, expanding dynamically for long-running logins.
#[must_use]
pub fn request_timeout(request: &Request) -> Duration {
    match request {
        Request::SessionLogin { request, .. } => {
            let login_ms = u64::from(request.effective_timeout_ms()).saturating_add(10_000);
            CONTROL_TIMEOUT.max(Duration::from_millis(login_ms))
        }
        _ => CONTROL_TIMEOUT,
    }
}

/// Send a public contract request.
pub async fn request(socket: &Path, request: &Request) -> Result<Reply, HostError> {
    match exchange(socket, request, request_timeout(request)).await? {
        Reply::Refused(refusal) => Err(refusal.into()),
        reply => Ok(reply),
    }
}

/// Send a host-local request.
pub async fn host_request(
    socket: &Path,
    request: &HostRequest,
    timeout: Duration,
) -> Result<HostReply, HostError> {
    match exchange(socket, request, timeout).await? {
        HostReply::Refused(refusal) => Err(refusal.into()),
        reply => Ok(reply),
    }
}

/// Send a host-local request that is answered with a contract reply.
pub async fn reclaim(socket: &Path, request: &HostRequest) -> Result<Reply, HostError> {
    match exchange(socket, request, CONTROL_TIMEOUT).await? {
        Reply::Refused(refusal) => Err(refusal.into()),
        reply => Ok(reply),
    }
}

async fn exchange<Q: Serialize, A: DeserializeOwned>(
    socket: &Path,
    request: &Q,
    timeout: Duration,
) -> Result<A, HostError> {
    let socket = ValidatedSocketPath::new(socket.to_path_buf())?;
    let path = socket.as_path();
    let exchange = async {
        let mut stream = UnixStream::connect(path)
            .await
            .map_err(|err| HostError::io("connect to daemon", path, err))?;
        write_json_line(&mut stream, request, CONTROL_REQUEST_LIMIT).await?;
        let mut reader = BufReader::new(stream);
        read_json_line(&mut reader, CONTROL_PAYLOAD_LIMIT)
            .await?
            .ok_or_else(|| TransportError::UnexpectedEof.into())
    };
    tokio::time::timeout(timeout, exchange)
        .await
        .map_err(|_| Refusal::Timeout {
            timeout_ms: u32::try_from(timeout.as_millis()).unwrap_or(u32::MAX),
        })?
}
