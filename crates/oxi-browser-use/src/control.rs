//! Minimal control-socket client used by the CLI.

use std::path::Path;
use std::time::Duration;

use oxi_browser_use_client::default_client_timeout;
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
pub const CONTROL_TIMEOUT: Duration = oxi_browser_use_transport::CLEANUP_CONTROL_TIMEOUT;

/// Inner daemon deadline used by the remote stdio bridge, including long-running logins.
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
    // The socket may serve a fleet router that still needs to reach the remote daemon.
    let timeout = default_client_timeout(CONTROL_TIMEOUT, request);
    match exchange(socket, request, timeout).await? {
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

#[cfg(test)]
mod tests {
    use super::*;
    use oxi_browser_use_transport::cleanup_transport_timeout;

    #[test]
    fn cleanup_deadline_keeps_the_bridge_inside_the_router_budget() -> Result<(), serde_json::Error>
    {
        let target =
            serde_json::json!({"device":"fixture","browser":"chromium","profile":"Default"});
        let revoke = Request::Revoke {
            target: serde_json::from_value(target.clone())?,
            reason: "fixture".into(),
        };
        assert_eq!(request_timeout(&revoke), Duration::from_secs(45));
        assert_eq!(
            cleanup_transport_timeout(&revoke),
            Some(Duration::from_secs(60))
        );
        assert_eq!(
            default_client_timeout(CONTROL_TIMEOUT, &revoke),
            Duration::from_secs(65)
        );

        let login: Request = serde_json::from_value(serde_json::json!({
            "type": "session_login",
            "request": {
                "target": target, "session_id": "fixture", "recovery_digest": "0".repeat(64),
                "allowed_origin": "https://example.invalid", "login_url": "https://example.invalid/",
                "authenticated_url_prefix": "/done", "purpose": "fixture", "timeout_ms": 60_000
            },
            "caller": {"caller_device": "hub", "agent_id": "fixture", "task_id": "fixture"}
        }))?;
        for (request, seconds) in [(Request::ListTargets, 45), (login, 70)] {
            assert_eq!(cleanup_transport_timeout(&request), None);
            assert_eq!(request_timeout(&request), Duration::from_secs(seconds));
            assert_eq!(
                default_client_timeout(CONTROL_TIMEOUT, &request),
                Duration::from_secs(seconds)
            );
        }
        Ok(())
    }
}
