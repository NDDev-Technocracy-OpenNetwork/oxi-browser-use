//! Pluggable remote tunnel transports (`AF_UNIX`, OpenSSH stdio, forwarded Unix sockets)
//! and declarative [`FleetConfig`] for multi-device `oxi-browser-use` deployments.

use std::collections::HashSet;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

use oxi_browser_use_contract::{BrowserChannel, Reply, Request};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, BufReader};
use tokio::process::Command;

use crate::{
    CONTROL_PAYLOAD_LIMIT, CONTROL_REQUEST_LIMIT, TransportError, ValidatedSocketPath,
    is_daemon_stopped_hint, read_json_line, write_json_line,
};

/// Default transport deadline for ordinary RPCs.
pub const DEFAULT_TRANSPORT_TIMEOUT: Duration = Duration::from_secs(20);

/// Default OpenSSH `ConnectTimeout` in seconds.
pub const DEFAULT_SSH_CONNECT_TIMEOUT_SECS: u16 = 10;

/// Control socket budget for verified cleanup, including retries.
pub const CLEANUP_CONTROL_TIMEOUT: Duration = Duration::from_secs(45);

/// Default end-to-end cleanup budget, allowing the default SSH connect interval
/// and five seconds for command startup, reply delivery and exit.
#[must_use]
pub fn cleanup_transport_timeout(request: &Request) -> Option<Duration> {
    match request {
        Request::CloseSession { .. } | Request::Revoke { .. } => Some(
            CLEANUP_CONTROL_TIMEOUT
                + Duration::from_secs(u64::from(DEFAULT_SSH_CONNECT_TIMEOUT_SECS) + 5),
        ),
        _ => None,
    }
}

/// Default remote CLI binary invoked over OpenSSH stdio tunnels.
pub const DEFAULT_REMOTE_CLI: &str = "oxi-browser-use";

/// Maximum stderr bytes retained from a remote SSH command for diagnostics.
const MAX_SSH_STDERR_BYTES: usize = 8 * 1024;

/// Maximum logical device identifier length.
const MAX_DEVICE_ID_BYTES: usize = 64;

/// Reserved logical device identifier for host-local routing.
const RESERVED_LOCAL_DEVICE_ID: &str = "local";

/// Maximum OpenSSH `ConnectTimeout` accepted by configuration validation.
const MAX_SSH_CONNECT_TIMEOUT_SECS: u16 = 300;

/// Boxed future returned by dyn-compatible [`RemoteTransport`] methods.
pub type TransportFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Pluggable transport forwarding framed [`Request`]/[`Reply`] pairs to a local
/// or remote `oxi-browser-use` daemon.
pub trait RemoteTransport: Send + Sync {
    /// Return the static transport kind identifier (`local_unix`, `forwarded_unix`, `ssh_stdio`, `sleeping`).
    fn kind(&self) -> &'static str;

    /// Send a single framed [`Request`] and await its [`Reply`].
    fn send<'a>(
        &'a self,
        request: &'a Request,
    ) -> TransportFuture<'a, Result<Reply, TransportError>>;
}

impl<T> RemoteTransport for Arc<T>
where
    T: RemoteTransport + ?Sized,
{
    fn kind(&self) -> &'static str {
        (**self).kind()
    }

    fn send<'a>(
        &'a self,
        request: &'a Request,
    ) -> TransportFuture<'a, Result<Reply, TransportError>> {
        (**self).send(request)
    }
}

impl<T> RemoteTransport for Box<T>
where
    T: RemoteTransport + ?Sized,
{
    fn kind(&self) -> &'static str {
        (**self).kind()
    }

    fn send<'a>(
        &'a self,
        request: &'a Request,
    ) -> TransportFuture<'a, Result<Reply, TransportError>> {
        (**self).send(request)
    }
}

/// Strictly single-quote an argument for POSIX `sh` execution with zero shell interpretation.
///
/// Rejects embedded NUL bytes, wraps the value in single quotes, and escapes each internal
/// single quote as `'\''`.
pub fn shell_single_quote(arg: &str) -> Result<String, TransportError> {
    if arg.bytes().any(|b| b == 0) {
        return Err(TransportError::InvalidConfig(
            "remote command argument must not contain NUL bytes".to_owned(),
        ));
    }
    let mut quoted = String::with_capacity(arg.len() + 2);
    quoted.push('\'');
    for ch in arg.chars() {
        if ch == '\'' {
            quoted.push_str("'\\''");
        } else {
            quoted.push(ch);
        }
    }
    quoted.push('\'');
    Ok(quoted)
}

/// Validate a logical device identifier (non-empty ASCII `[A-Za-z0-9._-]`, no leading `-`).
pub fn validate_device_id(device_id: &str) -> Result<(), TransportError> {
    if device_id.is_empty() || device_id.len() > MAX_DEVICE_ID_BYTES {
        return Err(TransportError::InvalidConfig(format!(
            "device_id length must be between 1 and {MAX_DEVICE_ID_BYTES} bytes"
        )));
    }
    if device_id.starts_with('-') {
        return Err(TransportError::InvalidConfig(
            "device_id must not start with '-'".to_owned(),
        ));
    }
    if !device_id
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(TransportError::InvalidConfig(
            "device_id may only contain ASCII letters, digits, '.', '_', or '-'".to_owned(),
        ));
    }
    Ok(())
}

/// Validate an OpenSSH host alias or `user@host` target to prevent option or shell injection.
pub fn validate_ssh_alias(alias: &str) -> Result<(), TransportError> {
    if alias.is_empty() || alias.len() > 255 {
        return Err(TransportError::InvalidConfig(
            "ssh_alias must be between 1 and 255 bytes".to_owned(),
        ));
    }
    if alias.starts_with('-') {
        return Err(TransportError::InvalidConfig(
            "ssh_alias must not start with '-'".to_owned(),
        ));
    }
    if !alias
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'@'))
    {
        return Err(TransportError::InvalidConfig(
            "ssh_alias contains unsupported characters".to_owned(),
        ));
    }
    Ok(())
}

fn validate_non_control_arg(
    label: &str,
    value: &str,
    allow_empty: bool,
) -> Result<(), TransportError> {
    if !allow_empty && value.is_empty() {
        return Err(TransportError::InvalidConfig(format!(
            "{label} must not be empty"
        )));
    }
    if value.bytes().any(|b| b == 0 || b == b'\r' || b == b'\n') {
        return Err(TransportError::InvalidConfig(format!(
            "{label} must not contain NUL or newline characters"
        )));
    }
    Ok(())
}

fn timeout_ms_u32(timeout: Duration) -> u32 {
    u32::try_from(timeout.as_millis()).unwrap_or(u32::MAX)
}

/// Local `AF_UNIX` transport targeting a daemon on the current host.
#[derive(Debug, Clone)]
pub struct LocalUnixTransport {
    device_id: String,
    socket: ValidatedSocketPath,
    timeout: Duration,
}

impl LocalUnixTransport {
    /// Construct a local `AF_UNIX` transport targeting `socket_path`.
    pub fn new(device_id: impl Into<String>, socket_path: PathBuf) -> Result<Self, TransportError> {
        let device_id = device_id.into();
        validate_device_id(&device_id)?;
        let socket = ValidatedSocketPath::new(socket_path)?;
        Ok(Self {
            device_id,
            socket,
            timeout: DEFAULT_TRANSPORT_TIMEOUT,
        })
    }

    /// Override the per-request deadline.
    #[must_use]
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Return the logical device identifier.
    #[must_use]
    pub fn device_id(&self) -> &str {
        &self.device_id
    }

    /// Return the validated socket path.
    #[must_use]
    pub fn socket_path(&self) -> &Path {
        self.socket.as_path()
    }
}

impl RemoteTransport for LocalUnixTransport {
    fn kind(&self) -> &'static str {
        "local_unix"
    }

    fn send<'a>(
        &'a self,
        request: &'a Request,
    ) -> TransportFuture<'a, Result<Reply, TransportError>> {
        Box::pin(async move {
            #[cfg(unix)]
            {
                let fut = async {
                    let mut stream = tokio::net::UnixStream::connect(self.socket.as_path())
                        .await
                        .map_err(|err| classify_local_unix_connect(&self.device_id, err))?;
                    write_json_line(&mut stream, request, CONTROL_REQUEST_LIMIT).await?;
                    let mut reader = BufReader::new(stream);
                    read_json_line(&mut reader, CONTROL_PAYLOAD_LIMIT)
                        .await?
                        .ok_or_else(|| TransportError::DaemonStopped {
                            device: self.device_id.clone(),
                            detail: "local daemon closed stream before replying".to_owned(),
                        })
                };
                tokio::time::timeout(self.timeout, fut).await.map_err(|_| {
                    TransportError::Timeout {
                        timeout_ms: timeout_ms_u32(self.timeout),
                    }
                })?
            }
            #[cfg(not(unix))]
            {
                let _ = request;
                Err(TransportError::TunnelUnreachable {
                    device: self.device_id.clone(),
                    detail: "AF_UNIX transport is unavailable on this platform".to_owned(),
                })
            }
        })
    }
}

#[cfg(unix)]
fn classify_local_unix_connect(device_id: &str, err: std::io::Error) -> TransportError {
    if matches!(
        err.kind(),
        std::io::ErrorKind::NotFound | std::io::ErrorKind::ConnectionRefused
    ) {
        TransportError::DaemonStopped {
            device: device_id.to_owned(),
            detail: err.to_string(),
        }
    } else {
        TransportError::Io(err)
    }
}

/// Transport over a locally forwarded Unix domain socket (for example via OpenSSH `-L` or `-R`).
#[derive(Debug, Clone)]
pub struct ForwardedUnixTransport {
    device_id: String,
    socket: ValidatedSocketPath,
    timeout: Duration,
    intermittent: bool,
}

impl ForwardedUnixTransport {
    /// Construct a forwarded Unix socket transport targeting `socket_path`.
    pub fn new(device_id: impl Into<String>, socket_path: PathBuf) -> Result<Self, TransportError> {
        let device_id = device_id.into();
        validate_device_id(&device_id)?;
        let socket = ValidatedSocketPath::new(socket_path)?;
        Ok(Self {
            device_id,
            socket,
            timeout: DEFAULT_TRANSPORT_TIMEOUT,
            intermittent: false,
        })
    }

    /// Override the per-request deadline.
    #[must_use]
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Mark whether the remote device is intermittent (classifying unreachable states as sleeping).
    #[must_use]
    pub fn with_intermittent(mut self, intermittent: bool) -> Self {
        self.intermittent = intermittent;
        self
    }

    /// Return the logical device identifier.
    #[must_use]
    pub fn device_id(&self) -> &str {
        &self.device_id
    }

    /// Return the validated forwarded socket path.
    #[must_use]
    pub fn socket_path(&self) -> &Path {
        self.socket.as_path()
    }

    /// Return whether unreachable states classify cleanly as sleeping.
    #[must_use]
    pub const fn is_intermittent(&self) -> bool {
        self.intermittent
    }
}

impl RemoteTransport for ForwardedUnixTransport {
    fn kind(&self) -> &'static str {
        "forwarded_unix"
    }

    fn send<'a>(
        &'a self,
        request: &'a Request,
    ) -> TransportFuture<'a, Result<Reply, TransportError>> {
        Box::pin(async move {
            #[cfg(unix)]
            {
                let fut = async {
                    let mut stream = tokio::net::UnixStream::connect(self.socket.as_path())
                        .await
                        .map_err(|err| {
                            classify_forwarded_connect(&self.device_id, self.intermittent, err)
                        })?;
                    write_json_line(&mut stream, request, CONTROL_REQUEST_LIMIT)
                        .await
                        .map_err(|err| {
                            classify_forwarded_io(&self.device_id, self.intermittent, err)
                        })?;
                    let mut reader = BufReader::new(stream);
                    match read_json_line(&mut reader, CONTROL_PAYLOAD_LIMIT).await {
                        Ok(Some(reply)) => Ok(reply),
                        Ok(None) => {
                            if self.intermittent {
                                Err(TransportError::DeviceSleeping {
                                    device: self.device_id.clone(),
                                })
                            } else {
                                Err(TransportError::DaemonStopped {
                                    device: self.device_id.clone(),
                                    detail: "remote daemon closed forwarded stream before replying"
                                        .to_owned(),
                                })
                            }
                        }
                        Err(err) => Err(classify_forwarded_io(
                            &self.device_id,
                            self.intermittent,
                            err,
                        )),
                    }
                };
                match tokio::time::timeout(self.timeout, fut).await {
                    Ok(res) => res,
                    Err(_) if self.intermittent => Err(TransportError::DeviceSleeping {
                        device: self.device_id.clone(),
                    }),
                    Err(_) => Err(TransportError::Timeout {
                        timeout_ms: timeout_ms_u32(self.timeout),
                    }),
                }
            }
            #[cfg(not(unix))]
            {
                let _ = request;
                if self.intermittent {
                    Err(TransportError::DeviceSleeping {
                        device: self.device_id.clone(),
                    })
                } else {
                    Err(TransportError::TunnelUnreachable {
                        device: self.device_id.clone(),
                        detail: "AF_UNIX forwarded transport is unavailable on this platform"
                            .to_owned(),
                    })
                }
            }
        })
    }
}

#[cfg(unix)]
fn classify_forwarded_connect(
    device_id: &str,
    intermittent: bool,
    err: std::io::Error,
) -> TransportError {
    if intermittent {
        TransportError::DeviceSleeping {
            device: device_id.to_owned(),
        }
    } else {
        TransportError::TunnelUnreachable {
            device: device_id.to_owned(),
            detail: err.to_string(),
        }
    }
}

#[cfg(unix)]
fn classify_forwarded_io(
    device_id: &str,
    intermittent: bool,
    err: TransportError,
) -> TransportError {
    match err {
        TransportError::Io(io_err) => {
            if intermittent {
                TransportError::DeviceSleeping {
                    device: device_id.to_owned(),
                }
            } else {
                TransportError::TunnelUnreachable {
                    device: device_id.to_owned(),
                    detail: io_err.to_string(),
                }
            }
        }
        TransportError::UnexpectedEof => {
            if intermittent {
                TransportError::DeviceSleeping {
                    device: device_id.to_owned(),
                }
            } else {
                TransportError::DaemonStopped {
                    device: device_id.to_owned(),
                    detail: "remote daemon disconnected mid-frame".to_owned(),
                }
            }
        }
        other => other,
    }
}

/// Configuration for one-shot framed JSON RPC over OpenSSH stdio.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SshStdioConfig {
    /// OpenSSH destination alias (or `user@host`), validated against option injection.
    pub ssh_alias: String,
    /// Remote `oxi-browser-use` CLI executable name or path.
    #[serde(default = "default_remote_cli")]
    pub remote_cli: String,
    /// Optional explicit remote daemon Unix socket path forwarded via `--socket`.
    #[serde(default)]
    pub remote_socket: Option<String>,
    /// Additional remote arguments appended after `--local`.
    #[serde(default)]
    pub extra_args: Vec<String>,
    /// OpenSSH `ConnectTimeout` in seconds (default `10`).
    #[serde(default = "default_connect_timeout_secs")]
    pub connect_timeout_secs: u16,
    /// Optional explicit OpenSSH config file passed via `-F`.
    #[serde(default)]
    pub ssh_config: Option<PathBuf>,
    /// Local OpenSSH client binary (default `"ssh"`).
    #[serde(default = "default_ssh_binary")]
    pub ssh_binary: PathBuf,
}

impl SshStdioConfig {
    /// Construct a default OpenSSH stdio configuration for `ssh_alias`.
    #[must_use]
    pub fn new(ssh_alias: impl Into<String>) -> Self {
        Self {
            ssh_alias: ssh_alias.into(),
            remote_cli: default_remote_cli(),
            remote_socket: None,
            extra_args: Vec::new(),
            connect_timeout_secs: default_connect_timeout_secs(),
            ssh_config: None,
            ssh_binary: default_ssh_binary(),
        }
    }

    /// Validate all fields before spawning OpenSSH.
    pub fn validate(&self) -> Result<(), TransportError> {
        validate_ssh_alias(&self.ssh_alias)?;
        validate_non_control_arg("remote_cli", &self.remote_cli, false)?;
        if let Some(socket) = &self.remote_socket {
            validate_non_control_arg("remote_socket", socket, false)?;
        }
        for arg in &self.extra_args {
            validate_non_control_arg("extra_args", arg, true)?;
        }
        if self.connect_timeout_secs == 0
            || self.connect_timeout_secs > MAX_SSH_CONNECT_TIMEOUT_SECS
        {
            return Err(TransportError::InvalidConfig(format!(
                "connect_timeout_secs must be between 1 and {MAX_SSH_CONNECT_TIMEOUT_SECS}"
            )));
        }
        if self.ssh_binary.as_os_str().is_empty() {
            return Err(TransportError::InvalidConfig(
                "ssh_binary must not be empty".to_owned(),
            ));
        }
        if let Some(cfg) = &self.ssh_config
            && cfg.as_os_str().is_empty()
        {
            return Err(TransportError::InvalidConfig(
                "ssh_config path must not be empty".to_owned(),
            ));
        }
        Ok(())
    }

    /// Build the strictly single-quoted remote CLI command string (`<cli> --local ...`).
    ///
    /// Every token is individually single-quoted so the remote login shell performs
    /// zero variable expansion, globbing, command substitution, or word splitting.
    pub fn build_remote_command(&self) -> Result<String, TransportError> {
        self.validate()?;
        let mut tokens = Vec::with_capacity(4 + self.extra_args.len());
        tokens.push(shell_single_quote(&self.remote_cli)?);
        tokens.push(shell_single_quote("--local")?);
        if let Some(socket) = &self.remote_socket {
            tokens.push(shell_single_quote("--socket")?);
            tokens.push(shell_single_quote(socket)?);
        }
        for arg in &self.extra_args {
            tokens.push(shell_single_quote(arg)?);
        }
        Ok(tokens.join(" "))
    }

    /// Build the exact `argv` vector passed directly to the local `ssh` binary.
    ///
    /// Uses `-T`, `-o BatchMode=yes`, `-o ConnectTimeout=<N>`, optional `-F <config>`,
    /// `--`, `<ssh_alias>`, and the strictly single-quoted remote command string.
    pub fn build_ssh_args(&self) -> Result<Vec<String>, TransportError> {
        let remote_cmd = self.build_remote_command()?;
        let mut args = vec![
            "-T".to_owned(),
            "-o".to_owned(),
            "BatchMode=yes".to_owned(),
            "-o".to_owned(),
            format!("ConnectTimeout={}", self.connect_timeout_secs),
        ];
        if let Some(cfg) = &self.ssh_config {
            let cfg_str = cfg.to_str().ok_or_else(|| {
                TransportError::InvalidConfig("ssh_config path must be valid UTF-8".to_owned())
            })?;
            validate_non_control_arg("ssh_config", cfg_str, false)?;
            args.push("-F".to_owned());
            args.push(cfg_str.to_owned());
        }
        args.push("--".to_owned());
        args.push(self.ssh_alias.clone());
        args.push(remote_cmd);
        Ok(args)
    }
}

/// Framed JSON-line RPC transport executed over OpenSSH stdio (`BatchMode=yes`).
#[derive(Debug, Clone)]
pub struct SshStdioTransport {
    device_id: String,
    config: SshStdioConfig,
    timeout: Option<Duration>,
    intermittent: bool,
}

impl SshStdioTransport {
    /// Construct and validate an OpenSSH stdio transport for `device_id`.
    pub fn new(
        device_id: impl Into<String>,
        config: SshStdioConfig,
    ) -> Result<Self, TransportError> {
        let device_id = device_id.into();
        validate_device_id(&device_id)?;
        config.validate()?;
        Ok(Self {
            device_id,
            config,
            timeout: None,
            intermittent: false,
        })
    }

    /// Override the end-to-end RPC deadline, including cleanup.
    #[must_use]
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = Some(timeout);
        self
    }

    fn request_timeout(&self, request: &Request) -> Duration {
        self.timeout
            .or_else(|| cleanup_transport_timeout(request))
            .unwrap_or(DEFAULT_TRANSPORT_TIMEOUT)
    }

    /// Mark whether the target host is intermittent (mapping SSH unreachable errors to sleeping).
    #[must_use]
    pub fn with_intermittent(mut self, intermittent: bool) -> Self {
        self.intermittent = intermittent;
        self
    }

    /// Return the logical device identifier.
    #[must_use]
    pub fn device_id(&self) -> &str {
        &self.device_id
    }

    /// Borrow the underlying OpenSSH configuration.
    #[must_use]
    pub fn config(&self) -> &SshStdioConfig {
        &self.config
    }

    /// Return whether unreachable states classify cleanly as sleeping.
    #[must_use]
    pub const fn is_intermittent(&self) -> bool {
        self.intermittent
    }
}

impl RemoteTransport for SshStdioTransport {
    fn kind(&self) -> &'static str {
        "ssh_stdio"
    }

    fn send<'a>(
        &'a self,
        request: &'a Request,
    ) -> TransportFuture<'a, Result<Reply, TransportError>> {
        Box::pin(async move {
            let args = self.config.build_ssh_args()?;
            let exchange = async {
                let mut child = Command::new(&self.config.ssh_binary)
                    .args(&args)
                    .stdin(Stdio::piped())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::piped())
                    .kill_on_drop(true)
                    .spawn()
                    .map_err(|err| TransportError::TunnelUnreachable {
                        device: self.device_id.clone(),
                        detail: format!("failed to spawn ssh binary: {err}"),
                    })?;

                let mut stdin =
                    child
                        .stdin
                        .take()
                        .ok_or_else(|| TransportError::TunnelUnreachable {
                            device: self.device_id.clone(),
                            detail: "ssh child stdin pipe unavailable".to_owned(),
                        })?;
                let stdout =
                    child
                        .stdout
                        .take()
                        .ok_or_else(|| TransportError::TunnelUnreachable {
                            device: self.device_id.clone(),
                            detail: "ssh child stdout pipe unavailable".to_owned(),
                        })?;
                let stderr =
                    child
                        .stderr
                        .take()
                        .ok_or_else(|| TransportError::TunnelUnreachable {
                            device: self.device_id.clone(),
                            detail: "ssh child stderr pipe unavailable".to_owned(),
                        })?;

                let stderr_task = tokio::spawn(read_bounded_stderr(stderr));
                let write_res = write_json_line(&mut stdin, request, CONTROL_REQUEST_LIMIT).await;
                drop(stdin);

                let mut reader = BufReader::new(stdout);
                let read_res: Result<Option<Reply>, TransportError> =
                    read_json_line(&mut reader, CONTROL_PAYLOAD_LIMIT).await;
                drop(reader);

                let exit_status = child.wait().await?;
                let stderr_text = stderr_task.await.unwrap_or_default();

                if exit_status.code() == Some(255) {
                    if self.intermittent {
                        return Err(TransportError::DeviceSleeping {
                            device: self.device_id.clone(),
                        });
                    }
                    let detail = if stderr_text.is_empty() {
                        "ssh connection failed (exit 255)".to_owned()
                    } else {
                        stderr_text
                    };
                    return Err(TransportError::TunnelUnreachable {
                        device: self.device_id.clone(),
                        detail,
                    });
                }

                if !exit_status.success() {
                    if self.intermittent && stderr_looks_unreachable(&stderr_text) {
                        return Err(TransportError::DeviceSleeping {
                            device: self.device_id.clone(),
                        });
                    }
                    if is_daemon_stopped_hint(&stderr_text) {
                        return Err(TransportError::DaemonStopped {
                            device: self.device_id.clone(),
                            detail: stderr_text,
                        });
                    }
                    return Err(TransportError::RemoteCommandFailed {
                        status: exit_status.code(),
                        stderr: stderr_text,
                    });
                }

                match read_res {
                    Ok(Some(reply)) => Ok(reply),
                    Ok(None) => {
                        write_res?;
                        if self.intermittent {
                            Err(TransportError::DeviceSleeping {
                                device: self.device_id.clone(),
                            })
                        } else {
                            Err(TransportError::DaemonStopped {
                                device: self.device_id.clone(),
                                detail: "remote command produced empty stdout".to_owned(),
                            })
                        }
                    }
                    Err(err) => {
                        write_res?;
                        Err(err)
                    }
                }
            };

            let timeout = self.request_timeout(request);
            match tokio::time::timeout(timeout, exchange).await {
                Ok(res) => res,
                Err(_) if self.intermittent => Err(TransportError::DeviceSleeping {
                    device: self.device_id.clone(),
                }),
                Err(_) => Err(TransportError::Timeout {
                    timeout_ms: timeout_ms_u32(timeout),
                }),
            }
        })
    }
}

async fn read_bounded_stderr<R: AsyncRead + Unpin>(mut reader: R) -> String {
    let mut collected = Vec::new();
    let mut chunk = [0u8; 1024];
    loop {
        match reader.read(&mut chunk).await {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                let remaining = MAX_SSH_STDERR_BYTES.saturating_sub(collected.len());
                if remaining > 0 {
                    let take = n.min(remaining);
                    collected.extend_from_slice(&chunk[..take]);
                }
            }
        }
    }
    String::from_utf8_lossy(&collected).trim().to_owned()
}

fn stderr_looks_unreachable(stderr: &str) -> bool {
    let lower = stderr.to_ascii_lowercase();
    lower.contains("timed out")
        || lower.contains("no route to host")
        || lower.contains("network is unreachable")
        || lower.contains("could not resolve hostname")
        || lower.contains("connection closed")
}

/// Static transport placeholder for a device declaratively marked as sleeping.
#[derive(Debug, Clone)]
pub struct SleepingTransport {
    device_id: String,
}

impl SleepingTransport {
    /// Create a sleeping transport stub for `device_id`.
    #[must_use]
    pub fn new(device_id: impl Into<String>) -> Self {
        Self {
            device_id: device_id.into(),
        }
    }

    /// Return the logical device identifier.
    #[must_use]
    pub fn device_id(&self) -> &str {
        &self.device_id
    }
}

impl RemoteTransport for SleepingTransport {
    fn kind(&self) -> &'static str {
        "sleeping"
    }

    fn send<'a>(
        &'a self,
        _request: &'a Request,
    ) -> TransportFuture<'a, Result<Reply, TransportError>> {
        let device = self.device_id.clone();
        Box::pin(async move { Err(TransportError::DeviceSleeping { device }) })
    }
}

/// Browser channel and profile declared for offline diagnostic fallback when a device cannot be queried.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeclaredTarget {
    /// Browser channel expected on the device.
    pub browser: BrowserChannel,
    /// Profile directory key (e.g., `Default`).
    pub profile: String,
}

/// Declarative transport specification for a single device in [`FleetConfig`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum DeviceTransportConfig {
    /// Local `AF_UNIX` daemon socket on the current host.
    LocalUnix {
        /// Absolute path to the local daemon control socket.
        socket_path: PathBuf,
    },
    /// Remote `AF_UNIX` socket forwarded locally (e.g., via OpenSSH `-L` or `-R`).
    ForwardedUnix {
        /// Absolute path to the locally forwarded Unix socket.
        socket_path: PathBuf,
    },
    /// One-shot framed JSON RPC over OpenSSH stdio (`BatchMode=yes`).
    SshStdio(SshStdioConfig),
}

/// Declarative fleet entry describing one addressable device.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FleetDeviceConfig {
    /// Unique logical device identifier.
    pub device_id: String,
    /// Transport used to reach this device's daemon.
    pub transport: DeviceTransportConfig,
    /// Explicit caller device IDs permitted to access this device (empty inherits fleet defaults).
    #[serde(default)]
    pub allowed_callers: Vec<String>,
    /// Whether this device sleeps intermittently (laptops/workstations).
    /// Unreachable intermittent devices report `Refusal::DeviceSleeping` cleanly.
    #[serde(default)]
    pub intermittent: bool,
    /// Explicit static override marking this device as currently sleeping.
    #[serde(default)]
    pub sleeping: bool,
    /// Per-device RPC timeout in milliseconds (default `20_000`).
    /// For SSH, `20_000` and omission are equivalent and use the extended
    /// cleanup deadline. Other values override all SSH request deadlines.
    #[serde(default = "default_device_timeout_ms")]
    pub timeout_ms: u32,
    /// Optional declared browser profiles used to report offline/sleeping target entries.
    #[serde(default)]
    pub declared_targets: Vec<DeclaredTarget>,
}

impl FleetDeviceConfig {
    /// Validate device ID, timeout, transport settings, and declared targets.
    pub fn validate(&self) -> Result<(), TransportError> {
        validate_device_id(&self.device_id)?;
        if self
            .device_id
            .eq_ignore_ascii_case(RESERVED_LOCAL_DEVICE_ID)
        {
            return Err(TransportError::InvalidConfig(
                "device_id 'local' is reserved for host-local routing and cannot be used as a fleet device"
                    .to_owned(),
            ));
        }
        if self.timeout_ms == 0 {
            return Err(TransportError::InvalidConfig(format!(
                "device {} timeout_ms must be greater than zero",
                self.device_id
            )));
        }
        for caller in &self.allowed_callers {
            validate_device_id(caller)?;
        }
        for target in &self.declared_targets {
            if target.profile.is_empty() {
                return Err(TransportError::InvalidConfig(format!(
                    "device {} has a declared target with an empty profile",
                    self.device_id
                )));
            }
        }
        match &self.transport {
            DeviceTransportConfig::LocalUnix { socket_path }
            | DeviceTransportConfig::ForwardedUnix { socket_path } => {
                let _ = ValidatedSocketPath::new(socket_path.clone())?;
            }
            DeviceTransportConfig::SshStdio(ssh) => ssh.validate()?,
        }
        Ok(())
    }

    /// Return `true` if `caller_device` is allowed by this device's allowlist or fleet defaults.
    #[must_use]
    pub fn is_caller_allowed(&self, caller_device: &str, fleet_defaults: &[String]) -> bool {
        let effective = if self.allowed_callers.is_empty() {
            fleet_defaults
        } else {
            &self.allowed_callers
        };
        if effective.is_empty() {
            return true;
        }
        effective.iter().any(|allowed| allowed == caller_device)
    }

    /// Construct the concrete [`RemoteTransport`] implementation for this device.
    pub fn build_transport(&self) -> Result<Box<dyn RemoteTransport>, TransportError> {
        self.validate()?;
        if self.sleeping {
            return Ok(Box::new(SleepingTransport::new(self.device_id.clone())));
        }
        let timeout = Duration::from_millis(u64::from(self.timeout_ms));
        match &self.transport {
            DeviceTransportConfig::LocalUnix { socket_path } => Ok(Box::new(
                LocalUnixTransport::new(self.device_id.clone(), socket_path.clone())?
                    .with_timeout(timeout),
            )),
            DeviceTransportConfig::ForwardedUnix { socket_path } => Ok(Box::new(
                ForwardedUnixTransport::new(self.device_id.clone(), socket_path.clone())?
                    .with_timeout(timeout)
                    .with_intermittent(self.intermittent),
            )),
            DeviceTransportConfig::SshStdio(ssh) => Ok(Box::new(self.ssh_transport(ssh)?)),
        }
    }

    fn ssh_transport(&self, ssh: &SshStdioConfig) -> Result<SshStdioTransport, TransportError> {
        let transport = SshStdioTransport::new(self.device_id.clone(), ssh.clone())?
            .with_intermittent(self.intermittent);
        Ok(if self.timeout_ms == default_device_timeout_ms() {
            transport
        } else {
            transport.with_timeout(Duration::from_millis(u64::from(self.timeout_ms)))
        })
    }
}

/// Declarative multi-device fleet topology and transport configuration.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FleetConfig {
    /// Optional logical device ID of the local host loading this fleet config.
    #[serde(default)]
    pub local_device: Option<String>,
    /// Default allowed caller device IDs applied when a device does not override `allowed_callers`.
    #[serde(default)]
    pub default_allowed_callers: Vec<String>,
    /// Configured fleet devices.
    #[serde(default)]
    pub devices: Vec<FleetDeviceConfig>,
}

impl FleetConfig {
    /// Parse and validate a [`FleetConfig`] from a TOML string.
    pub fn from_toml_str(input: &str) -> Result<Self, TransportError> {
        let parsed: Self = toml::from_str(input)
            .map_err(|err| TransportError::InvalidConfig(format!("invalid fleet TOML: {err}")))?;
        parsed.validate()?;
        Ok(parsed)
    }

    /// Serialize this [`FleetConfig`] to a TOML string.
    pub fn to_toml_string(&self) -> Result<String, TransportError> {
        self.validate()?;
        toml::to_string(self).map_err(|err| {
            TransportError::InvalidConfig(format!("failed to serialize fleet TOML: {err}"))
        })
    }

    /// Parse and validate a [`FleetConfig`] from a JSON string.
    pub fn from_json_str(input: &str) -> Result<Self, TransportError> {
        let parsed: Self = serde_json::from_str(input)?;
        parsed.validate()?;
        Ok(parsed)
    }

    /// Validate uniqueness of device IDs and all device transport configurations.
    pub fn validate(&self) -> Result<(), TransportError> {
        if let Some(local) = &self.local_device {
            validate_device_id(local)?;
            if local.eq_ignore_ascii_case(RESERVED_LOCAL_DEVICE_ID) {
                return Err(TransportError::InvalidConfig(
                    "local_device 'local' is reserved for host-local routing and cannot be used as a fleet device"
                        .to_owned(),
                ));
            }
        }
        for caller in &self.default_allowed_callers {
            validate_device_id(caller)?;
        }
        let mut seen = HashSet::with_capacity(self.devices.len());
        for device in &self.devices {
            device.validate()?;
            if !seen.insert(device.device_id.as_str()) {
                return Err(TransportError::InvalidConfig(format!(
                    "duplicate device_id in fleet config: {}",
                    device.device_id
                )));
            }
        }
        Ok(())
    }

    /// Look up a fleet device configuration by logical `device_id`.
    #[must_use]
    pub fn device(&self, device_id: &str) -> Option<&FleetDeviceConfig> {
        self.devices.iter().find(|d| d.device_id == device_id)
    }
}

fn default_remote_cli() -> String {
    DEFAULT_REMOTE_CLI.to_owned()
}

const fn default_connect_timeout_secs() -> u16 {
    DEFAULT_SSH_CONNECT_TIMEOUT_SECS
}

fn default_ssh_binary() -> PathBuf {
    PathBuf::from("ssh")
}

const fn default_device_timeout_ms() -> u32 {
    20_000
}

#[cfg(test)]
mod tests {
    use super::*;
    use oxi_browser_use_contract::{PROTOCOL_VERSION, Refusal};

    #[test]
    fn cleanup_deadline_covers_control_and_delivery() -> Result<(), Box<dyn std::error::Error>> {
        let mut device: FleetDeviceConfig = toml::from_str(
            r#"
            device_id = "fixture"
            [transport]
            kind = "ssh_stdio"
            ssh_alias = "fixture"
            "#,
        )?;
        let DeviceTransportConfig::SshStdio(config) = &device.transport else {
            return Err("expected ssh_stdio".into());
        };
        let direct = SshStdioTransport::new("fixture", config.clone())?;
        assert_eq!(device.timeout_ms, 20_000);
        let fleet = device.ssh_transport(config)?;
        let ordinary = Request::ListTargets;
        assert_eq!(fleet.request_timeout(&ordinary), Duration::from_secs(20));
        let target = oxi_browser_use_contract::TargetRef {
            device: "fixture".into(),
            browser: BrowserChannel::Chromium,
            profile: "Default".into(),
        };
        for request in [
            Request::CloseSession {
                target: target.clone(),
                session_id: "fixture".into(),
                recovery_digest: "0".repeat(64),
                keep_tabs: false,
            },
            Request::Revoke {
                target,
                reason: "fixture".into(),
            },
        ] {
            assert_eq!(direct.request_timeout(&request), Duration::from_secs(60));
            assert_eq!(fleet.request_timeout(&request), Duration::from_secs(60));
            for ms in [19_999, 20_000, 20_001, 90_000] {
                device.timeout_ms = ms;
                let timeout = Duration::from_millis(u64::from(ms));
                let explicit = direct.clone().with_timeout(timeout);
                assert_eq!(explicit.request_timeout(&request), timeout);
                let configured = device.ssh_transport(config)?;
                assert_eq!(configured.request_timeout(&ordinary), timeout);
                let expected = if ms == 20_000 {
                    Duration::from_secs(60)
                } else {
                    timeout
                };
                assert_eq!(configured.request_timeout(&request), expected);
            }
        }
        Ok(())
    }

    #[test]
    fn shell_single_quote_escapes_quotes_and_rejects_nul() {
        assert_eq!(shell_single_quote("--local").expect("quote"), "'--local'");
        assert_eq!(
            shell_single_quote("a'b$(whoami)`id`;rm").expect("quote"),
            "'a'\\''b$(whoami)`id`;rm'"
        );
        assert!(shell_single_quote("bad\0arg").is_err());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn shell_single_quote_prevents_shell_interpretation() {
        let hostile = "hello 'world' $(id) `uname` $HOME; echo pwned";
        let quoted = shell_single_quote(hostile).expect("quote hostile");
        let output = Command::new("/bin/sh")
            .arg("-c")
            .arg(format!("printf '%s' {quoted}"))
            .output()
            .await
            .expect("run /bin/sh");
        assert!(output.status.success());
        assert_eq!(String::from_utf8_lossy(&output.stdout), hostile);
    }

    #[test]
    fn ssh_config_builds_batch_mode_args_and_blocks_option_injection() {
        let mut cfg = SshStdioConfig::new("workstation-a");
        cfg.remote_socket = Some("/run/user/1000/oxi'test.sock".to_owned());
        cfg.extra_args = vec!["rpc".to_owned()];

        let args = cfg.build_ssh_args().expect("build ssh args");
        assert_eq!(
            args,
            vec![
                "-T",
                "-o",
                "BatchMode=yes",
                "-o",
                "ConnectTimeout=10",
                "--",
                "workstation-a",
                "'oxi-browser-use' '--local' '--socket' '/run/user/1000/oxi'\\''test.sock' 'rpc'",
            ]
        );

        let bad_alias = SshStdioConfig::new("-oProxyCommand=evil");
        assert!(bad_alias.validate().is_err());
    }

    #[test]
    fn fleet_config_toml_roundtrip_and_sleeping_classification() {
        let raw = r#"
local_device = "hub"
default_allowed_callers = ["hub", "workstation-a"]

[[devices]]
device_id = "hub"
intermittent = false
[devices.transport]
kind = "local_unix"
socket_path = "/tmp/obu-hub.sock"

[[devices]]
device_id = "laptop-b"
intermittent = true
sleeping = true
allowed_callers = ["hub"]
[devices.transport]
kind = "ssh_stdio"
ssh_alias = "laptop-b"
connect_timeout_secs = 10
"#;
        let parsed = FleetConfig::from_toml_str(raw).expect("parse fleet toml");
        assert_eq!(parsed.devices.len(), 2);
        let serialized = parsed.to_toml_string().expect("serialize fleet toml");
        let reparsed = FleetConfig::from_toml_str(&serialized).expect("reparse");
        assert_eq!(parsed, reparsed);

        let laptop = parsed.device("laptop-b").expect("laptop device");
        assert!(laptop.is_caller_allowed("hub", &parsed.default_allowed_callers));
        assert!(!laptop.is_caller_allowed("external-host", &parsed.default_allowed_callers));
    }

    #[tokio::test]
    async fn sleeping_device_reports_refusal_device_sleeping() {
        let dev = FleetDeviceConfig {
            device_id: "laptop-sleep".to_owned(),
            transport: DeviceTransportConfig::SshStdio(SshStdioConfig::new("laptop-sleep")),
            allowed_callers: vec!["hub".to_owned()],
            intermittent: true,
            sleeping: true,
            timeout_ms: 5_000,
            declared_targets: Vec::new(),
        };
        let transport = dev.build_transport().expect("build sleeping transport");
        assert_eq!(transport.kind(), "sleeping");
        let err = transport
            .send(&Request::ListTargets)
            .await
            .expect_err("sleeping device must fail cleanly");
        assert_eq!(
            err.to_refusal("laptop-sleep", true),
            Refusal::DeviceSleeping {
                device: "laptop-sleep".to_owned()
            }
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn ssh_stdio_transport_roundtrip_and_exit_255_classification() {
        use std::os::unix::fs::PermissionsExt;

        let dir = PathBuf::from(format!("/tmp/obu-ssh-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("create test dir");

        let ok_stub = dir.join("fake-ssh-ok.sh");
        let ok_reply = serde_json::to_string(&Reply::Status {
            protocol_version: PROTOCOL_VERSION,
            targets: Vec::new(),
        })
        .expect("serialize reply");
        std::fs::write(
            &ok_stub,
            format!("#!/bin/sh\nread -r _line\nprintf '%s\\n' '{ok_reply}'\n"),
        )
        .expect("write ok stub");
        std::fs::set_permissions(&ok_stub, std::fs::Permissions::from_mode(0o700))
            .expect("chmod ok stub");

        let mut ok_cfg = SshStdioConfig::new("spoke-a");
        ok_cfg.ssh_binary = ok_stub.clone();
        let transport = SshStdioTransport::new("spoke-a", ok_cfg).expect("ssh transport");
        let reply = transport
            .send(&Request::ListTargets)
            .await
            .expect("ssh roundtrip");
        assert!(matches!(
            reply,
            Reply::Status {
                protocol_version: PROTOCOL_VERSION,
                ..
            }
        ));

        let fail_stub = dir.join("fake-ssh-255.sh");
        std::fs::write(
            &fail_stub,
            "#!/bin/sh\necho 'ssh: connect to host spoke-b port 22: Operation timed out' >&2\nexit 255\n",
        )
        .expect("write fail stub");
        std::fs::set_permissions(&fail_stub, std::fs::Permissions::from_mode(0o700))
            .expect("chmod fail stub");

        let mut sleep_cfg = SshStdioConfig::new("spoke-b");
        sleep_cfg.ssh_binary = fail_stub.clone();
        let intermittent_transport = SshStdioTransport::new("spoke-b", sleep_cfg.clone())
            .expect("intermittent transport")
            .with_intermittent(true);
        let sleep_err = intermittent_transport
            .send(&Request::ListTargets)
            .await
            .expect_err("intermittent 255");
        assert_eq!(
            sleep_err.to_refusal("spoke-b", true),
            Refusal::DeviceSleeping {
                device: "spoke-b".to_owned()
            }
        );

        let always_on_transport =
            SshStdioTransport::new("spoke-b", sleep_cfg).expect("always-on transport");
        let down_err = always_on_transport
            .send(&Request::ListTargets)
            .await
            .expect_err("always-on 255");
        assert_eq!(
            down_err.offline_diagnostic(false),
            crate::OfflineDiagnostic::TunnelUnreachable
        );

        let stopped_stub = dir.join("fake-ssh-stopped.sh");
        std::fs::write(
            &stopped_stub,
            "#!/bin/sh\necho 'error: daemon_stopped: connection refused' >&2\nexit 1\n",
        )
        .expect("write stopped stub");
        std::fs::set_permissions(&stopped_stub, std::fs::Permissions::from_mode(0o700))
            .expect("chmod stopped stub");
        let mut stopped_cfg = SshStdioConfig::new("spoke-c");
        stopped_cfg.ssh_binary = stopped_stub;
        let stopped_transport =
            SshStdioTransport::new("spoke-c", stopped_cfg).expect("stopped transport");
        let stopped_err = stopped_transport
            .send(&Request::ListTargets)
            .await
            .expect_err("daemon stopped exit 1");
        assert_eq!(
            stopped_err.offline_diagnostic(false),
            crate::OfflineDiagnostic::DaemonStopped
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn fleet_rejects_reserved_local_device_id_while_local_unix_transport_allows_it() {
        assert!(validate_device_id("local").is_ok());
        let local_transport =
            LocalUnixTransport::new("local", PathBuf::from("/tmp/obu-local.sock"))
                .expect("LocalUnixTransport accepts host-local sentinel");
        assert_eq!(local_transport.device_id(), "local");

        let transports = [
            DeviceTransportConfig::SshStdio(SshStdioConfig::new("workstation-a")),
            DeviceTransportConfig::ForwardedUnix {
                socket_path: PathBuf::from("/tmp/obu-forwarded.sock"),
            },
            DeviceTransportConfig::LocalUnix {
                socket_path: PathBuf::from("/tmp/obu-local.sock"),
            },
        ];

        for reserved in ["local", "LOCAL", "Local"] {
            for transport in &transports {
                let dev = FleetDeviceConfig {
                    device_id: reserved.to_owned(),
                    transport: transport.clone(),
                    allowed_callers: Vec::new(),
                    intermittent: false,
                    sleeping: false,
                    timeout_ms: default_device_timeout_ms(),
                    declared_targets: Vec::new(),
                };
                let err = dev
                    .validate()
                    .expect_err("fleet device_id 'local' must be rejected");
                assert!(
                    matches!(
                        &err,
                        TransportError::InvalidConfig(msg)
                            if msg == "device_id 'local' is reserved for host-local routing and cannot be used as a fleet device"
                    ),
                    "unexpected error for {reserved}: {err:?}"
                );
            }
        }

        for reserved in ["local", "LOCAL"] {
            let ssh_toml = format!(
                "[[devices]]\ndevice_id = \"{reserved}\"\n[devices.transport]\nkind = \"ssh_stdio\"\nssh_alias = \"workstation-a\"\n"
            );
            assert!(matches!(
                FleetConfig::from_toml_str(&ssh_toml),
                Err(TransportError::InvalidConfig(_))
            ));

            let forwarded_toml = format!(
                "[[devices]]\ndevice_id = \"{reserved}\"\n[devices.transport]\nkind = \"forwarded_unix\"\nsocket_path = \"/tmp/obu-forwarded.sock\"\n"
            );
            assert!(matches!(
                FleetConfig::from_toml_str(&forwarded_toml),
                Err(TransportError::InvalidConfig(_))
            ));

            let local_unix_toml = format!(
                "[[devices]]\ndevice_id = \"{reserved}\"\n[devices.transport]\nkind = \"local_unix\"\nsocket_path = \"/tmp/obu-local.sock\"\n"
            );
            assert!(matches!(
                FleetConfig::from_toml_str(&local_unix_toml),
                Err(TransportError::InvalidConfig(_))
            ));

            let local_device_toml = format!("local_device = \"{reserved}\"\n");
            assert!(matches!(
                FleetConfig::from_toml_str(&local_device_toml),
                Err(TransportError::InvalidConfig(_))
            ));
        }

        let valid_toml = r#"
local_device = "hub"

[[devices]]
device_id = "local-workstation"
[devices.transport]
kind = "ssh_stdio"
ssh_alias = "workstation-a"

[[devices]]
device_id = "hub"
[devices.transport]
kind = "local_unix"
socket_path = "/tmp/obu-hub.sock"
"#;
        let parsed = FleetConfig::from_toml_str(valid_toml).expect("valid fleet devices");
        assert_eq!(parsed.local_device.as_deref(), Some("hub"));
        assert_eq!(parsed.devices.len(), 2);
    }
}
