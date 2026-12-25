//! Standalone `oxi-browser-use` CLI entrypoint.

use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use clap::{Parser, Subcommand};
use oxi_browser_use::admission::ExtensionId;
use oxi_browser_use::config::{HostConfig, LOCAL_DEVICE};
use oxi_browser_use::control::{CONTROL_TIMEOUT, host_request, reclaim, request};
use oxi_browser_use::daemon::{Daemon, DaemonExit, DaemonOptions};
use oxi_browser_use::doctor::run_doctor;
use oxi_browser_use::error::{HostError, refusal_code};
use oxi_browser_use::install::{Platform, install, manifest_path, replace_binary, rollback_binary};
use oxi_browser_use::native_bridge::{self, DaemonStart, is_browser_invocation};
use oxi_browser_use::paths::{HostPaths, home_dir};
use oxi_browser_use::wire::{HandoffKind, HostReply, HostRequest};
use oxi_browser_use_contract::{
    BrowserChannel, PROTOCOL_VERSION, Reply, Request, TargetRef, TaskIdentity,
};
use serde::Serialize;
use serde_json::{Value, json};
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

    #[command(subcommand)]
    command: Command,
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
    /// Show daemon health and connected profiles.
    Status,
    /// Inspect browser targets.
    Targets {
        #[command(subcommand)]
        command: TargetsCommand,
    },
    /// Manage agent sessions.
    Session {
        #[command(subcommand)]
        command: SessionCommand,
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
    List,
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
}

#[derive(Debug, clap::Args)]
struct TargetArgs {
    /// Browser channel, for example `chrome-beta`.
    #[arg(long, value_parser = parse_browser)]
    browser: BrowserChannel,
    /// Profile key, or `profile#install_id` when several installations share it.
    #[arg(long)]
    profile: String,
    /// Device identifier.
    #[arg(long, default_value = LOCAL_DEVICE)]
    device: String,
}

impl TargetArgs {
    fn into_target(self) -> TargetRef {
        TargetRef {
            device: self.device,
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
    let (json, command) = match origin {
        Some(origin) => (false, Command::NativeBridge { origin }),
        None => {
            let cli = Cli::parse();
            (cli.json, cli.command)
        }
    };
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
    let result = runtime.block_on(execute(command, json));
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

async fn execute(command: Command, json: bool) -> Result<Outcome, HostError> {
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
        Command::Status => show_targets(&socket, Request::Status { target: None }, json).await?,
        Command::Targets {
            command: TargetsCommand::List,
        } => show_targets(&socket, Request::ListTargets, json).await?,
        Command::Session { command } => run_session(command, &socket, json).await?,
        Command::Revoke { target, reason } => {
            let revoke = Request::Revoke {
                target: target.into_target(),
                reason,
            };
            show(
                &request(&socket, &revoke).await?,
                json,
                |reply| match reply {
                    Reply::Revoked { drained_sessions } => {
                        format!("revoked {drained_sessions} session(s)")
                    }
                    _ => UNEXPECTED_REPLY.to_owned(),
                },
            )?;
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
    let signal_error = |source| HostError::Io {
        context: "install signal handler".to_owned(),
        source,
    };
    let mut terminate = signal(SignalKind::terminate()).map_err(signal_error)?;
    let mut interrupt = signal(SignalKind::interrupt()).map_err(signal_error)?;
    let daemon = Daemon::bind(options)?;
    let exit = daemon
        .run(async move {
            tokio::select! {
                _ = terminate.recv() => {}
                _ = interrupt.recv() => {}
            }
        })
        .await;
    Ok(match exit {
        DaemonExit::Shutdown => Outcome::Done,
        DaemonExit::Restart => Outcome::Restart(binary),
    })
}

async fn run_session(command: SessionCommand, socket: &Path, json: bool) -> Result<(), HostError> {
    match command {
        SessionCommand::New {
            target,
            label,
            agent_id,
            task_id,
            cdp,
        } => {
            let open = Request::OpenSession {
                caller: TaskIdentity {
                    caller_device: target.device.clone(),
                    agent_id,
                    task_id,
                    scoped_ci_task: false,
                },
                target: target.into_target(),
                session_label: label,
            };
            let Reply::SessionOpened {
                session_id,
                recovery_digest,
            } = request(socket, &open).await?
            else {
                return Err(HostError::Invalid(UNEXPECTED_REPLY.into()));
            };
            let mut opened = json!({
                "session_id": session_id,
                "recovery_digest": recovery_digest,
            });
            if cdp {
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
            let reply = host_request(socket, &HostRequest::ListSessions, CONTROL_TIMEOUT).await?;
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
            let ownership = HostRequest::SessionOwnership { session_id };
            print_json(&host_request(socket, &ownership, CONTROL_TIMEOUT).await?)
        }
        SessionCommand::Close { proof, keep_tabs } => {
            let close = Request::CloseSession {
                target: proof.target.into_target(),
                session_id: proof.session_id,
                recovery_digest: proof.digest,
                keep_tabs,
            };
            show(&request(socket, &close).await?, json, describe_closed)
        }
        SessionCommand::Reclaim { proof } => {
            let reclaim_request = HostRequest::ReclaimSession {
                target: proof.target.into_target(),
                session_id: proof.session_id,
                recovery_digest: proof.digest,
            };
            show(
                &reclaim(socket, &reclaim_request).await?,
                json,
                describe_closed,
            )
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

async fn show_targets(socket: &Path, query: Request, json: bool) -> Result<(), HostError> {
    show(&request(socket, &query).await?, json, |reply| match reply {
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
