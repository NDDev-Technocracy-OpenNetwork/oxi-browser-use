//! Standalone `oxi-browser-use` CLI entrypoint.

use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use clap::error::ErrorKind;
use clap::{CommandFactory, Parser, Subcommand};
use oxi_browser_use::admission::ExtensionId;
use oxi_browser_use::config::{HostConfig, LOCAL_DEVICE};
use oxi_browser_use::control::{CONTROL_TIMEOUT, host_request, reclaim};
use oxi_browser_use::daemon::{Daemon, DaemonExit, DaemonOptions};
use oxi_browser_use::doctor::run_doctor;
use oxi_browser_use::error::{HostError, refusal_code};
use oxi_browser_use::install::{Platform, install, manifest_path, replace_binary, rollback_binary};
use oxi_browser_use::native_bridge::{self, DaemonStart, is_browser_invocation};
use oxi_browser_use::paths::{HostPaths, ensure_private_dir, home_dir};
use oxi_browser_use::route::{Route, answer_stdio, load_fleet, serve_router};
use oxi_browser_use::wire::{HandoffKind, HostReply, HostRequest};
use oxi_browser_use_client::mcp::McpServer;
use oxi_browser_use_contract::{
    AuthorizedLoginRequest, BrowserChannel, DEFAULT_LOGIN_TIMEOUT_MS,
    DEFAULT_OWNER_TAB_LEASE_TTL_SECS, OwnerTabRequest, PROTOCOL_VERSION, Refusal, Reply, Request,
    RoutineConsentGrant, TargetRef, TaskIdentity,
};
use serde::Serialize;
use serde_json::{Value, json};
use tokio::io::BufReader;
use tokio::signal::unix::{SignalKind, signal};

/// Shown instead of the reply itself, which may carry an ownership proof.
const UNEXPECTED_REPLY: &str = "daemon answered unexpectedly";

#[derive(Debug, Parser)]
#[command(
    name = "oxi-browser-use",
    version,
    about = "Safe multi-profile, cross-device browser automation CLI and host"
)]
struct Cli {
    /// Emit machine-readable JSON output.
    #[arg(long, global = true)]
    json: bool,

    #[command(flatten)]
    route: RouteArgs,

    /// May be omitted only with `--local`.
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Debug, Default, clap::Args)]
struct RouteArgs {
    /// Use the daemon of this machine. Without a command, answer one JSON request line from stdin
    /// on stdout, which is how another device calls this one over SSH.
    #[arg(long, global = true)]
    local: bool,
    /// Private (0600) TOML file with `[fleet]` devices and the `[caller_policy]`. The `device` in
    /// the `config.toml` of each machine must equal its `device_id` here.
    #[arg(long, global = true, value_name = "PATH")]
    fleet: Option<PathBuf>,
    /// Absolute path of the control socket of a daemon or router; for `router`, the one to serve.
    #[arg(long, global = true, value_name = "PATH")]
    socket: Option<PathBuf>,
}

impl RouteArgs {
    /// Reject flags that the command would silently ignore.
    fn check(&self, command: &Command) -> Result<(), HostError> {
        let conflict = |text: &str| Err(HostError::Invalid(text.to_owned()));
        match command {
            Command::Router if self.local => conflict("--local cannot be used with `router`"),
            Command::Router => Ok(()),
            Command::Mcp
            | Command::Status { .. }
            | Command::Targets { .. }
            | Command::Session { .. }
            | Command::Revoke { .. } => {
                if self.fleet.is_some() && (self.local || self.socket.is_some()) {
                    conflict("--fleet cannot be combined with --local or --socket")
                } else {
                    Ok(())
                }
            }
            _ if self.local || self.fleet.is_some() || self.socket.is_some() => {
                conflict("this command takes no --local, --fleet, or --socket")
            }
            _ => Ok(()),
        }
    }

    fn control_socket(&self, paths: &HostPaths) -> PathBuf {
        self.socket.clone().unwrap_or_else(|| paths.daemon_socket())
    }

    /// Resolve the destination. A named device keeps every other one of a fleet uncontacted.
    fn open(&self, paths: &HostPaths, device: Option<&str>) -> Result<Route, HostError> {
        match &self.fleet {
            Some(fleet) => Route::fleet(load_fleet(fleet)?, device),
            None => Ok(Route::Socket(self.control_socket(paths))),
        }
    }
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Run the per-user daemon in the foreground.
    Daemon,
    /// Relay between a browser extension on stdio and the daemon (started by the browser).
    NativeBridge {
        /// Caller origin, `chrome-extension://<id>/`.
        origin: String,
    },
    /// Serve the devices of a fleet on a private Unix socket.
    ///
    /// Reads `fleet.toml` in the configuration directory unless `--fleet` names another file.
    Router,
    /// Serve the Model Context Protocol on stdin and stdout, without any network port.
    Mcp,
    /// Show daemon health and connected profiles.
    Status {
        #[command(flatten)]
        device: DeviceArgs,
    },
    /// Inspect browser targets.
    Targets {
        #[command(subcommand)]
        command: TargetsCommand,
    },
    /// Manage agent sessions.
    Session {
        #[command(subcommand)]
        command: Box<SessionCommand>,
    },
    /// Close every agent session of a profile.
    Revoke {
        #[command(flatten)]
        target: TargetArgs,
        /// Non-secret reason.
        #[arg(long, default_value = "revoked by owner")]
        reason: String,
    },
    /// Admit extensions and register the native host with browsers.
    Install {
        /// Browser channel, for example `chrome-beta`; may be repeated.
        #[arg(long, required = true, value_parser = parse_browser)]
        browser: Vec<BrowserChannel>,
        /// Extension ID; may be repeated.
        #[arg(long, required = true, value_parser = parse_extension_id)]
        extension_id: Vec<ExtensionId>,
        /// Drop previously admitted extensions instead of keeping them.
        #[arg(long)]
        replace: bool,
    },
    /// Switch to a new binary once running sessions are finished.
    Update {
        /// New binary; without it the daemon restarts into the installed one.
        #[arg(long, conflicts_with = "rollback")]
        binary: Option<PathBuf>,
        /// Return to the previous binary.
        #[arg(long)]
        rollback: bool,
        /// Seconds that running sessions may take to finish.
        #[arg(long, default_value_t = 60)]
        drain_timeout: u32,
    },
    /// Run offline and live host diagnostics without mutating browser profiles.
    Doctor,
    /// Print structured version and protocol metadata.
    Version,
}

#[derive(Debug, Subcommand)]
enum TargetsCommand {
    /// List known browser profiles.
    List {
        #[command(flatten)]
        device: DeviceArgs,
    },
}

#[derive(Debug, clap::Args)]
struct DeviceArgs {
    /// Show only this device.
    #[arg(long)]
    device: Option<String>,
}

#[derive(Debug, Subcommand)]
enum SessionCommand {
    /// Open an isolated tab group.
    New {
        #[command(flatten)]
        target: TargetArgs,
        /// Label shown on the tab group.
        #[arg(long, default_value = "agent")]
        label: String,
        /// Agent identifier.
        #[arg(long, default_value = "cli")]
        agent_id: String,
        /// Task identifier.
        #[arg(long, default_value = "manual")]
        task_id: String,
        /// Also print the secret CDP endpoint.
        #[arg(long)]
        cdp: bool,
    },
    /// List sessions.
    List,
    /// Show which tabs a session owns.
    Ownership {
        /// Session identifier.
        session_id: String,
    },
    /// Close a session and verify that its tabs are gone.
    Close {
        #[command(flatten)]
        proof: ProofArgs,
        /// Leave the tabs open and hand them to the user.
        #[arg(long)]
        keep_tabs: bool,
    },
    /// Clean up a session left behind by a crashed daemon.
    Reclaim {
        #[command(flatten)]
        proof: ProofArgs,
    },
    /// Borrow an existing owner tab matching a narrow origin selector (detach-only, never closed).
    AttachOwnerTab {
        #[command(flatten)]
        target: TargetArgs,
        /// Exact allowed web origin (`scheme://host[:port]`).
        #[arg(long)]
        origin: String,
        /// Bounded non-secret purpose (<= 120 chars).
        #[arg(long)]
        purpose: String,
        /// Optional URL path or prefix constraint within `--origin`.
        #[arg(long)]
        url_prefix: Option<String>,
        /// Optional specific browser tab identifier within `--origin`.
        #[arg(long)]
        tab_id: Option<i64>,
        /// Lease TTL in seconds (default 300, capped at 900).
        #[arg(long, default_value_t = DEFAULT_OWNER_TAB_LEASE_TTL_SECS)]
        ttl: u32,
        /// Agent identifier.
        #[arg(long, default_value = "cli")]
        agent_id: String,
        /// Task identifier.
        #[arg(long, default_value = "manual")]
        task_id: String,
        /// Also print the secret CDP endpoint (local daemon only).
        #[arg(long)]
        cdp: bool,
    },
    /// Detach `chrome.debugger` from a borrowed owner tab without closing the tab.
    #[command(visible_alias = "detach")]
    DetachOwnerTab {
        /// Lease or session identifier printed by `session attach-owner-tab`.
        lease_id: String,
        /// Recovery digest printed by `session attach-owner-tab`.
        #[arg(long)]
        digest: String,
        #[command(flatten)]
        target: TargetArgs,
        /// Agent identifier.
        #[arg(long, default_value = "cli")]
        agent_id: String,
        /// Task identifier.
        #[arg(long, default_value = "manual")]
        task_id: String,
        /// Non-secret reason for detaching.
        #[arg(long, default_value = "normal")]
        reason: String,
    },
    /// Read bounded metadata-only owner-tab access audit entries for a target.
    Audit {
        #[command(flatten)]
        target: TargetArgs,
        /// Agent identifier.
        #[arg(long, default_value = "cli")]
        agent_id: String,
        /// Task identifier.
        #[arg(long, default_value = "manual")]
        task_id: String,
        /// Maximum number of recent entries to display.
        #[arg(long)]
        limit: Option<u32>,
    },
    /// Execute a secret-isolated, extension-mediated native-autofill login on an owned session.
    Login {
        /// Session identifier printed by `session new`.
        session_id: String,
        /// Recovery digest printed by `session new`.
        #[arg(long)]
        digest: String,
        #[command(flatten)]
        target: TargetArgs,
        /// Exact canonical allowed web origin (`http://` or `https://`).
        #[arg(long)]
        origin: String,
        /// Optional explicit canonical intermediate auth origin (may be repeated, max 4).
        #[arg(long = "allowed-auth-origin", value_name = "ORIGIN")]
        allowed_auth_origins: Vec<String>,
        /// Login entry URL sharing `--origin` or an explicit `--allowed-auth-origin`.
        #[arg(long)]
        login_url: String,
        /// Expected post-auth URL path (`/path...`) or full URL sharing `--origin`.
        #[arg(long)]
        authenticated_prefix: String,
        /// Bounded non-secret purpose (`<= 120` chars).
        #[arg(long)]
        purpose: String,
        /// Optional existing owned tab identifier inside the session.
        #[arg(long)]
        tab_id: Option<i64>,
        /// Optional non-secret username or email hint for 2-step flows or mismatch detection.
        #[arg(long)]
        account_hint: Option<String>,
        /// Explicit structured routine consent grant JSON (may be repeated, max 4).
        #[arg(long)]
        routine_consent_json: Vec<String>,
        /// Workflow timeout in milliseconds (`1000..=60000`, default `15000`).
        #[arg(long, default_value_t = DEFAULT_LOGIN_TIMEOUT_MS)]
        timeout_ms: u32,
        /// Agent identifier.
        #[arg(long, default_value = "cli")]
        agent_id: String,
        /// Task identifier.
        #[arg(long, default_value = "manual")]
        task_id: String,
    },
}

#[derive(Debug, clap::Args)]
struct TargetArgs {
    /// Browser channel, for example `chrome-beta`.
    #[arg(long, value_parser = parse_browser)]
    browser: BrowserChannel,
    /// Profile key, or `profile#install_id` when several installations share it.
    #[arg(long)]
    profile: String,
    /// Device identifier; this machine when omitted.
    #[arg(long)]
    device: Option<String>,
}

impl TargetArgs {
    fn into_target(self, route: &Route) -> TargetRef {
        TargetRef {
            device: self
                .device
                .unwrap_or_else(|| route.local_device().to_owned()),
            browser: self.browser,
            profile: self.profile,
        }
    }
}

#[derive(Debug, clap::Args)]
struct ProofArgs {
    /// Session identifier.
    session_id: String,
    /// Recovery digest printed by `session new`.
    #[arg(long)]
    digest: String,
    #[command(flatten)]
    target: TargetArgs,
}

fn parse_browser(raw: &str) -> Result<BrowserChannel, String> {
    serde_json::from_value(Value::String(raw.to_owned())).map_err(|_| {
        "expected chrome-beta, chrome, chrome-dev, chrome-canary, chrome-for-testing, chromium, \
         edge, or brave"
            .to_owned()
    })
}

fn parse_extension_id(raw: &str) -> Result<ExtensionId, String> {
    ExtensionId::parse(raw).map_err(|err| err.to_string())
}

fn main() -> ExitCode {
    // Browsers start native hosts with only the caller origin, before any subcommand.
    let origin = std::env::args()
        .nth(1)
        .filter(|arg| is_browser_invocation(arg));
    let cli = match origin {
        Some(origin) => Cli {
            json: false,
            route: RouteArgs::default(),
            command: Some(Command::NativeBridge { origin }),
        },
        None => Cli::parse(),
    };
    if cli.command.is_none() && !cli.route.local {
        Cli::command()
            .error(ErrorKind::MissingSubcommand, "a command is required")
            .exit();
    }
    // Without a command stdout carries exactly one contract reply.
    let json = cli.json && cli.command.is_some();
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(err) => {
            eprintln!("failed to start async runtime: {err}");
            return ExitCode::FAILURE;
        }
    };
    let result = runtime.block_on(execute(cli.command, &cli.route, json));
    // Blocking stdin reads of the bridge must not delay the exit.
    runtime.shutdown_background();
    match result {
        Ok(Outcome::Done) => ExitCode::SUCCESS,
        Ok(Outcome::Unhealthy) => ExitCode::FAILURE,
        Ok(Outcome::Restart(binary)) => {
            // Only returns on failure.
            let err = std::process::Command::new(&binary).arg("daemon").exec();
            eprintln!("failed to restart {}: {err}", binary.display());
            ExitCode::FAILURE
        }
        Err(err) => {
            report_error(&err, json);
            ExitCode::FAILURE
        }
    }
}

enum Outcome {
    Done,
    Unhealthy,
    Restart(PathBuf),
}

fn report_error(err: &HostError, json: bool) {
    if json {
        let code = match err {
            HostError::Refused(refusal) => refusal_code(refusal),
            _ => "host_error",
        };
        println!(
            "{}",
            json!({"error": {"code": code, "message": err.to_string()}})
        );
    } else {
        eprintln!("error: {err}");
    }
}

async fn execute(
    command: Option<Command>,
    route: &RouteArgs,
    json: bool,
) -> Result<Outcome, HostError> {
    let Some(command) = command else {
        return serve_remote_caller(route).await;
    };
    route.check(&command)?;
    // Works without a home directory, so that updates can probe any binary.
    if matches!(command, Command::Version) {
        print_json(&json!({
            "name": "oxi-browser-use",
            "version": env!("CARGO_PKG_VERSION"),
            "protocol_version": PROTOCOL_VERSION,
        }))?;
        return Ok(Outcome::Done);
    }
    let paths = HostPaths::from_env()?;
    let socket = paths.daemon_socket();
    match command {
        Command::Version => {}
        Command::Daemon => return run_daemon(paths).await,
        Command::NativeBridge { origin } => {
            native_bridge::run(
                &origin,
                &paths,
                DaemonStart::Spawn,
                tokio::io::stdin(),
                tokio::io::stdout(),
            )
            .await?;
        }
        Command::Router => run_router(&paths, route).await?,
        Command::Mcp => run_mcp(&paths, route).await?,
        Command::Status { device } => {
            let query = Request::Status { target: None };
            show_targets(&paths, route, device, query, json).await?;
        }
        Command::Targets {
            command: TargetsCommand::List { device },
        } => show_targets(&paths, route, device, Request::ListTargets, json).await?,
        Command::Session { command } => run_session(*command, &paths, route, json).await?,
        Command::Revoke { target, reason } => {
            let route = route.open(&paths, target.device.as_deref())?;
            let revoke = Request::Revoke {
                target: target.into_target(&route),
                reason,
            };
            show(&route.request(revoke).await?, json, |reply| match reply {
                Reply::Revoked { drained_sessions } => {
                    format!("revoked {drained_sessions} session(s)")
                }
                _ => UNEXPECTED_REPLY.to_owned(),
            })?;
        }
        Command::Install {
            browser,
            extension_id,
            replace,
        } => run_install(&paths, &browser, &extension_id, replace, json)?,
        Command::Update {
            binary,
            rollback,
            drain_timeout,
        } => run_update(&socket, binary, rollback, drain_timeout, json).await?,
        Command::Doctor => {
            let report = run_doctor(&paths, &home_dir()?).await;
            show(&report, json, |report| {
                let mut lines = vec![format!(
                    "oxi-browser-use doctor (protocol v{}, telemetry {:?})",
                    report.protocol_version, report.telemetry_mode
                )];
                lines.extend(report.findings.iter().map(|finding| {
                    format!(
                        "  [{}] {}: {}",
                        finding.severity, finding.code, finding.summary
                    )
                }));
                lines.join("\n")
            })?;
            if report
                .findings
                .iter()
                .any(|finding| finding.severity == "error")
            {
                return Ok(Outcome::Unhealthy);
            }
        }
    }
    Ok(Outcome::Done)
}

async fn run_daemon(paths: HostPaths) -> Result<Outcome, HostError> {
    let config = HostConfig::load(&paths.config_file())?;
    let binary = current_binary()?;
    let mut options = DaemonOptions::new(paths, config);
    options.binary = Some(binary.clone());
    let stop = stop_signal()?;
    let exit = Daemon::bind(options)?.run(stop).await;
    Ok(match exit {
        DaemonExit::Shutdown => Outcome::Done,
        DaemonExit::Restart => Outcome::Restart(binary),
    })
}

/// Install the handlers now and resolve on the first `SIGTERM` or `SIGINT`.
fn stop_signal() -> Result<impl Future<Output = ()>, HostError> {
    let signal_error = |source| HostError::Io {
        context: "install signal handler".to_owned(),
        source,
    };
    let mut terminate = signal(SignalKind::terminate()).map_err(signal_error)?;
    let mut interrupt = signal(SignalKind::interrupt()).map_err(signal_error)?;
    Ok(async move {
        tokio::select! {
            _ = terminate.recv() => {}
            _ = interrupt.recv() => {}
        }
    })
}

async fn run_router(paths: &HostPaths, route: &RouteArgs) -> Result<(), HostError> {
    let fleet = route.fleet.clone().unwrap_or_else(|| paths.fleet_file());
    let fleet = load_fleet(&fleet)?;
    let config = HostConfig::load(&paths.config_file())?;
    let socket = match &route.socket {
        Some(socket) => socket.clone(),
        None => {
            ensure_private_dir(&paths.runtime_dir)?;
            paths.router_socket()
        }
    };
    let mode = config.settings.telemetry_mode;
    serve_router(fleet, mode, &socket, stop_signal()?).await
}

async fn run_mcp(paths: &HostPaths, route: &RouteArgs) -> Result<(), HostError> {
    let route = route.open(paths, None)?;
    let allow_owner_tabs = matches!(route, Route::Fleet { .. });
    let caller = TaskIdentity {
        caller_device: caller_device(paths, &route)?,
        agent_id: "mcp".to_owned(),
        task_id: "interactive".to_owned(),
        scoped_ci_task: false,
    };
    let server = McpServer::new(route.client()?)
        .with_enforced_caller(caller)
        .with_allow_owner_tabs(allow_owner_tabs);
    Ok(server.serve_stdio().await?)
}

async fn serve_remote_caller(route: &RouteArgs) -> Result<Outcome, HostError> {
    if route.fleet.is_some() {
        // Forwarding once more would hide which device finally acts.
        return Err(HostError::Invalid(
            "--fleet cannot be combined with --local".into(),
        ));
    }
    let socket = route.control_socket(&HostPaths::from_env()?);
    let stdin = BufReader::new(tokio::io::stdin());
    answer_stdio(&socket, stdin, tokio::io::stdout()).await?;
    Ok(Outcome::Done)
}

/// Name under which this machine asks for sessions.
fn caller_device(paths: &HostPaths, route: &Route) -> Result<String, HostError> {
    match route.local_device() {
        LOCAL_DEVICE => Ok(HostConfig::load(&paths.config_file())?.device),
        device => Ok(device.to_owned()),
    }
}

async fn run_session(
    command: SessionCommand,
    paths: &HostPaths,
    args: &RouteArgs,
    json: bool,
) -> Result<(), HostError> {
    match command {
        SessionCommand::New {
            target,
            label,
            agent_id,
            task_id,
            cdp,
        } => {
            let route = args.open(paths, target.device.as_deref())?;
            // Checked before anything opens: the CDP socket exists only beside the browser.
            let cdp = cdp.then(|| route.socket()).transpose()?;
            let open = Request::OpenSession {
                caller: TaskIdentity {
                    caller_device: caller_device(paths, &route)?,
                    agent_id,
                    task_id,
                    scoped_ci_task: false,
                },
                target: target.into_target(&route),
                session_label: label,
            };
            let Reply::SessionOpened {
                session_id,
                recovery_digest,
            } = route.request(open).await?
            else {
                return Err(HostError::Invalid(UNEXPECTED_REPLY.into()));
            };
            let mut opened = json!({
                "session_id": session_id,
                "recovery_digest": recovery_digest,
            });
            if let Some(socket) = cdp {
                let endpoint = HostRequest::CdpEndpoint {
                    session_id,
                    recovery_digest,
                };
                if let HostReply::CdpEndpoint { socket_path, path } =
                    host_request(socket, &endpoint, CONTROL_TIMEOUT).await?
                {
                    opened["cdp"] = json!({"socket_path": socket_path, "path": path});
                }
            }
            print_json(&opened)
        }
        SessionCommand::List => {
            let route = args.open(paths, None)?;
            let query = HostRequest::ListSessions;
            let reply = host_request(route.socket()?, &query, CONTROL_TIMEOUT).await?;
            show(&reply, json, |reply| match reply {
                HostReply::Sessions { sessions } if sessions.is_empty() => "no sessions".to_owned(),
                HostReply::Sessions { sessions } => sessions
                    .iter()
                    .map(|session| {
                        format!(
                            "{}  {}  {:?}/{}  {} tab(s)  {}",
                            session.session_id,
                            session.state,
                            session.target.browser,
                            session.target.profile,
                            session.owned_tabs,
                            session.label
                        )
                    })
                    .collect::<Vec<_>>()
                    .join("\n"),
                _ => UNEXPECTED_REPLY.to_owned(),
            })
        }
        SessionCommand::Ownership { session_id } => {
            let route = args.open(paths, None)?;
            let ownership = HostRequest::SessionOwnership { session_id };
            print_json(&host_request(route.socket()?, &ownership, CONTROL_TIMEOUT).await?)
        }
        SessionCommand::Close { proof, keep_tabs } => {
            let route = args.open(paths, proof.target.device.as_deref())?;
            let close = Request::CloseSession {
                target: proof.target.into_target(&route),
                session_id: proof.session_id,
                recovery_digest: proof.digest,
                keep_tabs,
            };
            show(&route.request(close).await?, json, describe_closed)
        }
        SessionCommand::Reclaim { proof } => {
            let route = args.open(paths, None)?;
            let reclaim_request = HostRequest::ReclaimSession {
                target: proof.target.into_target(&route),
                session_id: proof.session_id,
                recovery_digest: proof.digest,
            };
            show(
                &reclaim(route.socket()?, &reclaim_request).await?,
                json,
                describe_closed,
            )
        }
        SessionCommand::AttachOwnerTab {
            target,
            origin,
            purpose,
            url_prefix,
            tab_id,
            ttl,
            agent_id,
            task_id,
            cdp,
        } => {
            let route = args.open(paths, target.device.as_deref())?;
            let cdp = cdp.then(|| route.socket()).transpose()?;
            let caller = TaskIdentity {
                caller_device: caller_device(paths, &route)?,
                agent_id: agent_id.clone(),
                task_id: task_id.clone(),
                scoped_ci_task: false,
            };
            let base_task_id = task_id
                .split_once(':')
                .map_or(task_id.as_str(), |(base, _)| base)
                .to_owned();
            let req = Request::AttachOwnerTab {
                request: OwnerTabRequest {
                    target: target.into_target(&route),
                    task_id: base_task_id,
                    agent_id,
                    allowed_origin: origin,
                    url_prefix,
                    tab_id,
                    purpose,
                    lease_ttl_secs: ttl,
                },
                caller,
            };
            let Reply::OwnerTabAttached(lease) = route.request(req).await? else {
                return Err(HostError::Invalid(UNEXPECTED_REPLY.into()));
            };
            let mut out = serde_json::to_value(&lease)?;
            if let Some(socket) = cdp {
                let endpoint = HostRequest::CdpEndpoint {
                    session_id: lease.session_id,
                    recovery_digest: lease.recovery_digest,
                };
                if let HostReply::CdpEndpoint { socket_path, path } =
                    host_request(socket, &endpoint, CONTROL_TIMEOUT).await?
                {
                    out["cdp"] = json!({"socket_path": socket_path, "path": path});
                }
            }
            print_json(&out)
        }
        SessionCommand::DetachOwnerTab {
            lease_id,
            digest,
            target,
            agent_id,
            task_id,
            reason,
        } => {
            let route = args.open(paths, target.device.as_deref())?;
            let req = Request::DetachOwnerTab {
                target: target.into_target(&route),
                caller: TaskIdentity {
                    caller_device: caller_device(paths, &route)?,
                    agent_id,
                    task_id,
                    scoped_ci_task: false,
                },
                lease_id,
                recovery_digest: digest,
                reason,
            };
            show(&route.request(req).await?, json, |reply| match reply {
                Reply::OwnerTabDetached {
                    lease_id,
                    tab_id,
                    tab_preserved,
                    reason,
                    ..
                } => format!(
                    "detached owner tab {tab_id} (lease {lease_id}, preserved={tab_preserved}, reason={reason})"
                ),
                _ => UNEXPECTED_REPLY.to_owned(),
            })
        }
        SessionCommand::Audit {
            target,
            agent_id,
            task_id,
            limit,
        } => {
            let route = args.open(paths, target.device.as_deref())?;
            let req = Request::OwnerTabAudit {
                target: target.into_target(&route),
                caller: TaskIdentity {
                    caller_device: caller_device(paths, &route)?,
                    agent_id,
                    task_id,
                    scoped_ci_task: false,
                },
                limit,
            };
            show(&route.request(req).await?, json, |reply| match reply {
                Reply::OwnerTabAudit { entries } if entries.is_empty() => {
                    "no owner-tab audit entries".to_owned()
                }
                Reply::OwnerTabAudit { entries } => entries
                    .iter()
                    .map(|entry| {
                        let status = if entry.detached_at.is_some() {
                            format!("detached({})", entry.reason)
                        } else {
                            "active".to_owned()
                        };
                        format!(
                            "{}  {}  {}/{}  {}  {}",
                            entry.lease_id,
                            entry.origin,
                            entry.task_id,
                            entry.agent_id,
                            status,
                            entry.purpose
                        )
                    })
                    .collect::<Vec<_>>()
                    .join("\n"),
                _ => UNEXPECTED_REPLY.to_owned(),
            })
        }
        SessionCommand::Login {
            session_id,
            digest,
            target,
            origin,
            allowed_auth_origins,
            login_url,
            authenticated_prefix,
            purpose,
            tab_id,
            account_hint,
            routine_consent_json,
            timeout_ms,
            agent_id,
            task_id,
        } => {
            let route = args.open(paths, target.device.as_deref())?;
            let mut allowed_routine_consents = Vec::with_capacity(routine_consent_json.len());
            for raw in routine_consent_json {
                let grant: RoutineConsentGrant =
                    serde_json::from_str(&raw).map_err(|err| Refusal::InvalidConfiguration {
                        detail: format!("invalid --routine-consent-json payload: {err}"),
                    })?;
                allowed_routine_consents.push(grant);
            }
            let req = Request::SessionLogin {
                request: AuthorizedLoginRequest {
                    target: target.into_target(&route),
                    session_id,
                    recovery_digest: digest,
                    allowed_origin: origin,
                    allowed_auth_origins,
                    login_url,
                    authenticated_url_prefix: authenticated_prefix,
                    tab_id,
                    account_hint,
                    purpose,
                    allowed_routine_consents,
                    timeout_ms,
                },
                caller: TaskIdentity {
                    caller_device: caller_device(paths, &route)?,
                    agent_id,
                    task_id,
                    scoped_ci_task: false,
                },
            };
            show(&route.request(req).await?, json, |reply| match reply {
                Reply::SessionLogin(report) => format!(
                    "login {:?} on tab {} ({}{}) autofill={} consent={} popup={} elapsed={}ms",
                    report.outcome,
                    report.tab_id,
                    report.final_origin,
                    report.final_path,
                    report.autofill_used,
                    report.consent_accepted,
                    report.recovered_popup,
                    report.elapsed_ms,
                ),
                _ => UNEXPECTED_REPLY.to_owned(),
            })
        }
    }
}

fn describe_closed(reply: &Reply) -> String {
    match reply {
        Reply::SessionClosed(report) => format!(
            "session closed: {} tab(s) closed, {} preserved",
            report.closed_tabs, report.preserved_tabs
        ),
        _ => UNEXPECTED_REPLY.to_owned(),
    }
}

fn run_install(
    paths: &HostPaths,
    browsers: &[BrowserChannel],
    extension_ids: &[ExtensionId],
    replace: bool,
    json: bool,
) -> Result<(), HostError> {
    let home = home_dir()?;
    let binary = current_binary()?;
    let mut manifests = Vec::new();
    for browser in browsers {
        let manifest = manifest_path(&home, Platform::current(), *browser);
        install(paths, &manifest, &binary, extension_ids, replace)?;
        manifests.push(manifest);
    }
    show(&json!({"manifests": manifests}), json, |_| {
        manifests
            .iter()
            .map(|path| format!("registered {}", path.display()))
            .collect::<Vec<_>>()
            .join("\n")
    })
}

async fn run_update(
    socket: &Path,
    binary: Option<PathBuf>,
    rollback: bool,
    drain_timeout: u32,
    json: bool,
) -> Result<(), HostError> {
    let target = current_binary()?;
    if rollback {
        rollback_binary(&target)?;
    } else if let Some(source) = &binary {
        replace_binary(source, &target)?;
    }
    let drain_timeout_ms = drain_timeout.saturating_mul(1000);
    let restart = HostRequest::UpdateHandoff {
        kind: HandoffKind::Restart,
        target: None,
        drain_timeout_ms,
    };
    let timeout = Duration::from_millis(u64::from(drain_timeout_ms)) + CONTROL_TIMEOUT;
    let state = match host_request(socket, &restart, timeout).await {
        Ok(_) => "daemon_restarting",
        // Without a daemon the next start uses the new binary anyway.
        Err(HostError::Io { .. }) => "daemon_not_running",
        Err(err) => return Err(err),
    };
    show(&json!({"binary": target, "state": state}), json, |_| {
        format!("{}: {state}", target.display())
    })
}

async fn show_targets(
    paths: &HostPaths,
    route: &RouteArgs,
    DeviceArgs { device }: DeviceArgs,
    query: Request,
    json: bool,
) -> Result<(), HostError> {
    let route = route.open(paths, device.as_deref())?;
    let mut reply = route.request(query).await?;
    if let (Reply::Status { targets, .. }, Some(device)) = (&mut reply, &device)
        && device != LOCAL_DEVICE
    {
        targets.retain(|status| status.target.device == *device);
    }
    show(&reply, json, |reply| match reply {
        Reply::Status { targets, .. } if targets.is_empty() && device.is_some() => {
            "no browser profile is known on this device".to_owned()
        }
        Reply::Status { targets, .. } if targets.is_empty() => {
            "daemon is running, no browser profile is connected".to_owned()
        }
        Reply::Status { targets, .. } => targets
            .iter()
            .map(|status| {
                format!(
                    "{}/{:?}/{}  {}  {} session(s)  {} group(s) for owner review",
                    status.target.device,
                    status.target.browser,
                    status.target.profile,
                    status.state,
                    status.active_sessions,
                    status.owner_review_groups
                )
            })
            .collect::<Vec<_>>()
            .join("\n"),
        _ => UNEXPECTED_REPLY.to_owned(),
    })
}

fn current_binary() -> Result<PathBuf, HostError> {
    std::env::current_exe()
        .and_then(std::fs::canonicalize)
        .map_err(|source| HostError::Io {
            context: "locate host binary".to_owned(),
            source,
        })
}

fn show<T: Serialize>(
    value: &T,
    json: bool,
    describe: impl FnOnce(&T) -> String,
) -> Result<(), HostError> {
    if json {
        print_json(value)
    } else {
        println!("{}", describe(value));
        Ok(())
    }
}

fn print_json<T: Serialize>(value: &T) -> Result<(), HostError> {
    println!("{}", serde_json::to_string_pretty(value)?);
    Ok(())
}
