//! Where contract requests go: one control socket, or a fleet of devices.
//!
//! Also holds the two servers built on it: the hub router socket, and the one-shot stdio exchange
//! that a remote router starts over SSH.

use std::future::Future;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use oxi_browser_use_client::router::{HubRouter, HubRouterServer, RouterConfig};
use oxi_browser_use_client::{LocalClient, OxiBrowserUse};
use oxi_browser_use_contract::{Refusal, Reply, Request, TelemetryMode};
use oxi_browser_use_transport::{
    CONTROL_PAYLOAD_LIMIT, CONTROL_REQUEST_LIMIT, LocalUnixTransport, RemoteTransport,
    TransportError, read_json_line, write_json_line,
};
use serde_json::Value;
use tokio::io::{AsyncBufRead, AsyncWrite};
use tokio::sync::oneshot;

use crate::config::LOCAL_DEVICE;
use crate::control::{CONTROL_TIMEOUT, request, request_timeout};
use crate::error::HostError;
use crate::paths::{ensure_private_dir, read_private_file};

/// Load a router configuration. It decides who may act where, so it has to be a private file.
pub fn load_fleet(path: &Path) -> Result<RouterConfig, HostError> {
    let text = read_private_file(path)?.ok_or_else(|| {
        HostError::Invalid(format!("fleet file {} does not exist", path.display()))
    })?;
    Ok(RouterConfig::from_toml_str(&text)?)
}

/// Destination of contract requests.
#[derive(Debug, Clone)]
pub enum Route {
    /// Control socket of a daemon or router.
    Socket(PathBuf),
    /// Devices of a fleet file, reached directly from this process.
    Fleet {
        /// Authorizes and forwards each request.
        router: Arc<HubRouter>,
        /// Name of this machine within the fleet.
        local_device: Option<String>,
    },
}

impl Route {
    /// Address the devices of a fleet, or only `device` so that no other one is contacted.
    pub fn fleet(mut config: RouterConfig, device: Option<&str>) -> Result<Self, HostError> {
        if let Some(device) = device {
            config.fleet.devices.retain(|own| own.device_id == device);
            if config.fleet.devices.is_empty() {
                return Err(Refusal::InvalidConfiguration {
                    detail: format!("unknown target device: {device}"),
                }
                .into());
            }
        }
        let local_device = config.fleet.local_device.clone();
        Ok(Self::Fleet {
            router: Arc::new(HubRouter::from_config(config)?),
            local_device,
        })
    }

    /// Name of this machine, for example as the caller of a new session.
    #[must_use]
    pub fn local_device(&self) -> &str {
        match self {
            Self::Fleet {
                local_device: Some(device),
                ..
            } => device,
            _ => LOCAL_DEVICE,
        }
    }

    /// Socket for requests that only a daemon answers and a fleet does not forward.
    pub fn socket(&self) -> Result<&Path, HostError> {
        match self {
            Self::Socket(socket) => Ok(socket),
            Self::Fleet { .. } => Err(HostError::Invalid(
                "this command works only on the device that runs the browser, without --fleet"
                    .into(),
            )),
        }
    }

    /// Send one contract request.
    pub async fn request(&self, query: Request) -> Result<Reply, HostError> {
        match self {
            Self::Socket(socket) => request(socket, &query).await,
            Self::Fleet { router, .. } => match router.handle_request(query).await {
                Reply::Refused(refusal) => Err(refusal.into()),
                reply => Ok(reply),
            },
        }
    }

    /// Client SDK view of this route.
    pub fn client(&self) -> Result<Box<dyn OxiBrowserUse>, HostError> {
        Ok(match self {
            Self::Socket(socket) => {
                Box::new(LocalClient::new(socket.clone())?.with_default_timeout(CONTROL_TIMEOUT))
            }
            Self::Fleet { router, .. } => Box::new(Arc::clone(router)),
        })
    }
}

/// Serve a fleet on a private `0600` socket until `shutdown` resolves.
pub async fn serve_router(
    config: RouterConfig,
    telemetry_mode: TelemetryMode,
    socket: &Path,
    shutdown: impl Future<Output = ()>,
) -> Result<(), HostError> {
    let router = HubRouter::from_config(config)?.with_telemetry_mode(telemetry_mode);
    // Directories that exist already keep their mode: they may not belong to this program.
    if let Some(parent) = socket.parent().filter(|parent| !parent.exists()) {
        ensure_private_dir(parent)?;
    }
    // Binding replaces a leftover socket and must not take over the one of a running router.
    if UnixStream::connect(socket).is_ok() {
        return Err(HostError::Invalid(format!(
            "another process already serves {}",
            socket.display()
        )));
    }
    let server = HubRouterServer::bind(socket.to_path_buf(), Arc::new(router))?;
    let (stop, stopped) = oneshot::channel();
    let serving = server.serve(stopped);
    let result = tokio::select! {
        result = serving => result,
        () = shutdown => Ok(()),
    };
    drop(stop);
    let _ = std::fs::remove_file(socket);
    Ok(result?)
}

/// Answer a single request line from the local daemon: the remote end of an SSH stdio transport.
///
/// Refusals are ordinary replies. An error means that there is no reply, and its text tells the
/// calling router why.
pub async fn answer_stdio<R, W>(
    socket: &Path,
    mut reader: R,
    mut writer: W,
) -> Result<(), HostError>
where
    R: AsyncBufRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let line = match read_json_line::<_, Value>(&mut reader, CONTROL_REQUEST_LIMIT).await {
        Ok(Some(line)) => Some(line),
        Ok(None) => return Err(TransportError::UnexpectedEof.into()),
        Err(TransportError::Codec(_) | TransportError::FrameTooLarge { .. }) => None,
        Err(err) => return Err(err.into()),
    };
    // Only the public contract is reachable from another device, not host-local requests.
    let reply = match line.and_then(|line| serde_json::from_value::<Request>(line).ok()) {
        Some(query) => {
            let timeout = request_timeout(&query);
            LocalUnixTransport::new(LOCAL_DEVICE, socket.to_path_buf())?
                .with_timeout(timeout)
                .send(&query)
                .await?
        }
        None => Reply::Refused(Refusal::InvalidConfiguration {
            detail: "unknown or malformed request".to_owned(),
        }),
    };
    Ok(write_json_line(&mut writer, &reply, CONTROL_PAYLOAD_LIMIT).await?)
}
