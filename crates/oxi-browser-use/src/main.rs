//! Standalone `oxi-browser-use` CLI entrypoint.

use std::collections::BTreeMap;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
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
use oxi_browser_use::page::driver::PrivateOutput;
use oxi_browser_use::page::{
    CdpClientConfig, CleanHtmlOptions, GetLatestLogsOptions, MarkdownExtractionOptions, PageEngine,
    PageError, RustCdpPageDriver, ScreenshotFormat, ScreenshotOptions, SnapshotOptions,
    SnapshotRefTarget, ViewportOverride, WaitForPageLoadOptions, click_ref, fill_ref, inspect_ref,
    map_page_error, normalize_snapshot_ref, parse_log_level, parse_log_source,
    read_safe_input_file, select_option_ref,
};
use oxi_browser_use::paths::{HostPaths, ensure_private_dir, home_dir};
use oxi_browser_use::route::{Route, answer_stdio, load_fleet, serve_router};
use oxi_browser_use::wire::{HandoffKind, HostReply, HostRequest};
use oxi_browser_use_client::PageDriverError;
use oxi_browser_use_client::mcp::McpServer;
use oxi_browser_use_contract::{
    AuthorizedLoginRequest, BrowserChannel, DEFAULT_LOGIN_TIMEOUT_MS,
    DEFAULT_OWNER_TAB_LEASE_TTL_SECS, OwnerTabRequest, PROTOCOL_VERSION, Refusal, Reply, Request,
    RoutineConsentGrant, TargetRef, TaskIdentity,
};
use serde::Serialize;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, BufReader};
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
    /// Run pure-Rust declarative CDP page automation directly against a session's `cdp.sock`.
    Page {
        /// Private (`0600`) Unix socket path of the session's CDP relay (defaults to `OXI_BROWSER_USE_CDP_SOCKET`).
        #[arg(long = "cdp-socket", global = true, value_name = "PATH")]
        socket: Option<PathBuf>,
        /// Ephemeral CDP session bearer token or `/session/<token>` path (prefer `OXI_BROWSER_USE_SESSION_TOKEN` / `OXI_BROWSER_USE_CDP_PATH` or `OXI_BROWSER_USE_SESSION_ID` + `OXI_BROWSER_USE_RECOVERY_DIGEST` over CLI args).
        #[arg(long = "session-token", global = true, value_name = "TOKEN")]
        token: Option<String>,
        /// Environment variable containing the ephemeral CDP session bearer token (or `/session/<token>` path; falls back to `OXI_BROWSER_USE_CDP_PATH`).
        #[arg(
            long = "token-env",
            global = true,
            default_value = "OXI_BROWSER_USE_SESSION_TOKEN",
            value_name = "VAR"
        )]
        token_env: String,
        /// Session identifier for local daemon CDP endpoint lookup (paired with `OXI_BROWSER_USE_RECOVERY_DIGEST` / `--digest`; falls back to `OXI_BROWSER_USE_SESSION_ID`).
        #[arg(long = "session-id", global = true, value_name = "SESSION_ID")]
        session_id: Option<String>,
        /// Recovery digest for local daemon CDP endpoint lookup (prefer `OXI_BROWSER_USE_RECOVERY_DIGEST` env var to avoid argv exposure).
        #[arg(long = "digest", global = true, value_name = "DIGEST")]
        digest: Option<String>,
        #[command(subcommand)]
        command: Box<PageCommand>,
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

#[derive(Debug, Subcommand)]
enum PageCommand {
    /// Navigate to an HTTP(S) URL and wait for load and bounded network-idle settle.
    Navigate {
        /// Destination URL.
        url: String,
        /// Overall load timeout in milliseconds.
        #[arg(long = "timeout-ms")]
        timeout_ms: Option<u64>,
        /// Network-idle quiet window in milliseconds.
        #[arg(long = "network-idle-ms")]
        network_idle_ms: Option<u64>,
        /// Settle on `DOMContentLoaded` instead of waiting for `load`.
        #[arg(long = "no-wait-load")]
        no_wait_load: bool,
    },
    /// Capture a compact accessibility tree snapshot (or smart diff) with deterministic `e1..eN` refs.
    Snapshot {
        /// Emit only landmarks, headings, live regions, structural containers, and interactive controls.
        #[arg(long)]
        outline: bool,
        /// Emit only interactive controls (`[ref=eN]`).
        #[arg(long = "interactive-only")]
        interactive_only: bool,
        /// Optional case-insensitive substring or `/regex/` filter.
        #[arg(long)]
        search: Option<String>,
        /// Lines of context retained above and below each `--search` match.
        #[arg(long = "context-lines")]
        context_lines: Option<usize>,
        /// Maximum accessibility tree traversal depth.
        #[arg(long = "max-depth")]
        max_depth: Option<usize>,
        /// Previous snapshot file (plain text or `--json` output) for line-level smart diffing.
        #[arg(long = "previous-file", value_name = "PATH")]
        previous_file: Option<PathBuf>,
        /// Write deterministic ref map JSON (`0600`) for subsequent `--ref-id` commands.
        #[arg(long = "refs-out", value_name = "PATH")]
        refs_out: Option<PathBuf>,
    },
    /// Extract clean GitHub-Flavored Markdown from the active page.
    Markdown {
        /// Include navigation/header/footer/aside chrome.
        #[arg(long = "include-chrome")]
        include_chrome: bool,
        /// Extract from the entire document body instead of preferring `<main>`/`<article>`.
        #[arg(long = "full-page")]
        full_page: bool,
        /// Optional CSS selector restricting extraction scope.
        #[arg(long)]
        selector: Option<String>,
        /// Optional maximum character cap.
        #[arg(long = "max-chars")]
        max_chars: Option<usize>,
    },
    /// Extract bloat-stripped semantic HTML from the active page.
    #[command(name = "clean-html")]
    CleanHtml {
        /// Optional CSS selector restricting extraction scope.
        #[arg(long)]
        selector: Option<String>,
        /// Disable open Shadow DOM piercing.
        #[arg(long = "no-shadow")]
        no_shadow: bool,
        /// Optional maximum character cap.
        #[arg(long = "max-chars")]
        max_chars: Option<usize>,
    },
    /// Capture a clean or accessibility-labeled screenshot.
    Screenshot {
        /// Write the captured image to a private (`0600`) file path instead of inline base64.
        #[arg(long, value_name = "PATH")]
        out: Option<PathBuf>,
        /// Image encoding format (`png`, `jpeg`, or `webp`).
        #[arg(long, default_value = "png")]
        format: String,
        /// Compression quality `0..=100` (JPEG/WebP).
        #[arg(long)]
        quality: Option<u8>,
        /// Capture the full scrollable document height and width.
        #[arg(long = "full-page")]
        full_page: bool,
        /// Overlay CSP-safe accessibility ref badges (`e1..eN`) before capturing.
        #[arg(long)]
        labels: bool,
        /// Maximum number of accessibility badges rendered.
        #[arg(long = "max-labels")]
        max_labels: Option<usize>,
        /// Temporary viewport width override in CSS pixels (restored after capture).
        #[arg(long)]
        width: Option<u32>,
        /// Temporary viewport height override in CSS pixels (restored after capture).
        #[arg(long)]
        height: Option<u32>,
        /// Temporary device pixel ratio override (restored after capture).
        #[arg(long)]
        dpr: Option<f64>,
    },
    /// Click an element identified by a snapshot ref or CSS selector.
    Click {
        /// Snapshot ref token (e.g. `e3`), paired with `--refs-file`.
        #[arg(long = "ref-id")]
        ref_id: Option<String>,
        /// Ref map JSON produced by `page snapshot --refs-out`.
        #[arg(long = "refs-file", value_name = "PATH")]
        refs_file: Option<PathBuf>,
        /// CSS selector targeting the element.
        #[arg(long)]
        selector: Option<String>,
    },
    /// Fill a non-secret input identified by a snapshot ref or CSS selector (refuses password inputs).
    Fill {
        /// Snapshot ref token (e.g. `e3`), paired with `--refs-file`.
        #[arg(long = "ref-id")]
        ref_id: Option<String>,
        /// Ref map JSON produced by `page snapshot --refs-out`.
        #[arg(long = "refs-file", value_name = "PATH")]
        refs_file: Option<PathBuf>,
        /// CSS selector targeting the element.
        #[arg(long)]
        selector: Option<String>,
        /// Text value to insert (never logged or echoed; prefer `--stdin` for sensitive non-password values).
        #[arg(long, conflicts_with = "stdin")]
        value: Option<String>,
        /// Read the text value to insert from stdin.
        #[arg(long, conflicts_with = "value")]
        stdin: bool,
    },
    /// Select an `<option>` on a `<select>` identified by a snapshot ref or CSS selector.
    Select {
        /// Snapshot ref token (e.g. `e3`), paired with `--refs-file`.
        #[arg(long = "ref-id")]
        ref_id: Option<String>,
        /// Ref map JSON produced by `page snapshot --refs-out`.
        #[arg(long = "refs-file", value_name = "PATH")]
        refs_file: Option<PathBuf>,
        /// CSS selector targeting the `<select>` element.
        #[arg(long)]
        selector: Option<String>,
        /// Option value or visible label text to select.
        #[arg(long)]
        value: String,
    },
    /// Dispatch a keyboard key press or modifier chord (e.g. `Enter`, `Tab`, `Control+a`).
    Press {
        /// Key name or modifier chord.
        key: String,
    },
    /// Inspect layout bounds, clipping, scroll overflow, computed styles, ARIA, and safe form state.
    Inspect {
        /// Snapshot ref token (e.g. `e3`), paired with `--refs-file`.
        #[arg(long = "ref-id")]
        ref_id: Option<String>,
        /// Ref map JSON produced by `page snapshot --refs-out`.
        #[arg(long = "refs-file", value_name = "PATH")]
        refs_file: Option<PathBuf>,
        /// CSS selector targeting the element.
        #[arg(long)]
        selector: Option<String>,
    },
    /// Query filtered, secret-scrubbed console, uncaught pageerror, and failed network logs.
    Logs {
        /// Maximum number of log entries to return from the tail.
        #[arg(long)]
        limit: Option<usize>,
        /// Severity filter (`debug`, `log`, `info`, `warn`, `error`); may be repeated.
        #[arg(long)]
        level: Vec<String>,
        /// Source filter (`console`, `pageerror`, `network`); may be repeated.
        #[arg(long)]
        source: Vec<String>,
        /// Case-insensitive substring filter.
        #[arg(long)]
        search: Option<String>,
        /// Retain only entries recorded at or after this Unix epoch millisecond timestamp.
        #[arg(long = "since-ms")]
        since_ms: Option<u64>,
        /// Emit consecutive identical log lines separately instead of folding them.
        #[arg(long = "no-fold")]
        no_fold: bool,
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
    if let Command::Page {
        socket,
        token,
        token_env,
        session_id,
        digest,
        command,
    } = command
    {
        let host_paths = HostPaths::from_env().ok();
        let protected_domains = host_paths
            .as_ref()
            .and_then(|paths| HostConfig::load(&paths.config_file()).ok())
            .map(|cfg| cfg.settings.protected_domains)
            .unwrap_or_default();
        let daemon_socket = route
            .socket
            .clone()
            .or_else(|| host_paths.as_ref().map(HostPaths::daemon_socket));
        let endpoint = CliPageEndpointArgs {
            cdp_socket: socket,
            token,
            token_env,
            session_id,
            digest,
            daemon_socket,
        };
        run_page(endpoint, *command, protected_domains, json).await?;
        return Ok(Outcome::Done);
    }
    let paths = HostPaths::from_env()?;
    let socket = paths.daemon_socket();
    match command {
        Command::Version | Command::Page { .. } => {}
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
    let protected_domains = HostConfig::load(&paths.config_file())
        .map(|cfg| cfg.settings.protected_domains)
        .unwrap_or_default();
    let mut driver = RustCdpPageDriver::new().with_protected_domains(protected_domains);
    if let Route::Socket(ref daemon_socket) = route {
        driver = driver.with_daemon_socket(daemon_socket.clone());
    }
    let driver = Arc::new(driver);
    let server = McpServer::new(route.client()?)
        .with_enforced_caller(caller)
        .with_allow_owner_tabs(allow_owner_tabs)
        .with_page_driver(driver.clone());
    let outcome = server.serve_stdio().await;
    driver.disconnect_all().await;
    Ok(outcome?)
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

// Return an endpoint or roll back only this open: the caller has no receipt yet.
async fn new_session_endpoint(
    socket: &Path,
    target: TargetRef,
    session_id: String,
    recovery_digest: String,
) -> Result<Value, HostError> {
    let endpoint = HostRequest::CdpEndpoint {
        session_id: session_id.clone(),
        recovery_digest: recovery_digest.clone(),
    };
    let failure = match host_request(socket, &endpoint, CONTROL_TIMEOUT).await {
        Ok(HostReply::CdpEndpoint { socket_path, path }) => {
            return Ok(json!({"socket_path": socket_path, "path": path}));
        }
        Ok(_) => HostError::Invalid(UNEXPECTED_REPLY.into()),
        Err(err) => err,
    };
    let close = Request::CloseSession {
        target,
        session_id: session_id.clone(),
        recovery_digest,
        keep_tabs: false,
    };
    match oxi_browser_use::control::request(socket, &close).await {
        Ok(Reply::SessionClosed(report)) if report.session_id == session_id => {
            if report.surviving_tabs == 0 {
                Err(failure)
            } else {
                Err(Refusal::CleanupUnconfirmed {
                    surviving_tabs: report.surviving_tabs,
                }
                .into())
            }
        }
        Err(err @ HostError::Refused(Refusal::CleanupUnconfirmed { .. })) => Err(err),
        _ => Err(HostError::Invalid(
            "CDP endpoint unavailable and session cleanup unconfirmed".into(),
        )),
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
            let cdp = if cdp {
                let socket = route.socket()?;
                // A socket can also serve a router, which cannot issue local endpoints.
                match host_request(socket, &HostRequest::DaemonInfo, CONTROL_TIMEOUT).await {
                    Ok(HostReply::DaemonInfo {
                        protocol_version: PROTOCOL_VERSION,
                        ..
                    }) => {}
                    Err(HostError::Refused(Refusal::InvalidConfiguration { .. })) | Ok(_) => {
                        return Err(HostError::Invalid(
                            "session new --cdp requires a compatible local daemon socket".into(),
                        ));
                    }
                    Err(err) => return Err(err),
                }
                Some(socket)
            } else {
                None
            };
            let target = target.into_target(&route);
            let open = Request::OpenSession {
                caller: TaskIdentity {
                    caller_device: caller_device(paths, &route)?,
                    agent_id,
                    task_id,
                    scoped_ci_task: false,
                },
                target: target.clone(),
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
                opened["cdp"] =
                    new_session_endpoint(socket, target, session_id, recovery_digest).await?;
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

const MAX_STDIN_FILL_BYTES: usize = 1024 * 1024;
const MAX_STDIN_READ_LIMIT: u64 = 1024 * 1024 + 1;

fn driver_error_to_host(err: PageDriverError) -> HostError {
    match err {
        PageDriverError::Refused(refusal) => HostError::Refused(refusal),
        other => HostError::Invalid(other.to_string()),
    }
}

fn page_error_to_host(err: PageError, token: &str, secret: Option<&str>) -> HostError {
    driver_error_to_host(map_page_error(err, token, secret))
}

const DEFAULT_SESSION_TOKEN_ENV: &str = "OXI_BROWSER_USE_SESSION_TOKEN";
const FALLBACK_CDP_PATH_ENV: &str = "OXI_BROWSER_USE_CDP_PATH";

struct CliPageEndpointArgs {
    cdp_socket: Option<PathBuf>,
    token: Option<String>,
    token_env: String,
    session_id: Option<String>,
    digest: Option<String>,
    daemon_socket: Option<PathBuf>,
}

fn normalize_cli_session_token(raw: &str) -> Result<String, HostError> {
    let trimmed = raw.trim();
    let stripped = trimmed.strip_prefix("/session/").unwrap_or(trimmed);
    if stripped.is_empty() || stripped.contains('/') || stripped.chars().any(char::is_whitespace) {
        return Err(HostError::Invalid(
            "invalid CDP session token: expected <token> or /session/<token>".to_owned(),
        ));
    }
    Ok(stripped.to_owned())
}

fn resolve_cli_cdp_socket(socket: Option<PathBuf>) -> Result<PathBuf, HostError> {
    socket
        .or_else(|| {
            std::env::var_os("OXI_BROWSER_USE_CDP_SOCKET")
                .filter(|v| !v.is_empty())
                .map(PathBuf::from)
        })
        .ok_or_else(|| {
            HostError::Invalid(
                "missing CDP socket: pass --cdp-socket <path> (or set OXI_BROWSER_USE_CDP_SOCKET), or pass --session-id and --digest for local daemon lookup"
                    .to_owned(),
            )
        })
}

fn resolve_cli_session_token(token: Option<String>, token_env: &str) -> Result<String, HostError> {
    if let Some(explicit) = token.filter(|t| !t.trim().is_empty()) {
        return normalize_cli_session_token(&explicit);
    }
    if token_env.trim().is_empty() {
        return Err(HostError::Invalid(
            "--token-env must name a non-empty environment variable".to_owned(),
        ));
    }
    if let Some(from_env) = std::env::var(token_env)
        .ok()
        .filter(|t| !t.trim().is_empty())
    {
        return normalize_cli_session_token(&from_env);
    }
    if token_env == DEFAULT_SESSION_TOKEN_ENV
        && let Some(from_path) = std::env::var(FALLBACK_CDP_PATH_ENV)
            .ok()
            .filter(|t| !t.trim().is_empty())
    {
        return normalize_cli_session_token(&from_path);
    }
    Err(HostError::Invalid(format!(
        "missing CDP session token: set {token_env} (or {FALLBACK_CDP_PATH_ENV}, accepting bare token or /session/<token> from `session new --cdp --json`), or set OXI_BROWSER_USE_SESSION_ID and OXI_BROWSER_USE_RECOVERY_DIGEST for local daemon lookup"
    )))
}

async fn resolve_cli_page_endpoint(
    args: CliPageEndpointArgs,
) -> Result<(PathBuf, String), HostError> {
    let session_id = args
        .session_id
        .filter(|s| !s.trim().is_empty())
        .or_else(|| {
            std::env::var("OXI_BROWSER_USE_SESSION_ID")
                .ok()
                .filter(|s| !s.trim().is_empty())
        });
    let digest = args.digest.filter(|s| !s.trim().is_empty()).or_else(|| {
        std::env::var("OXI_BROWSER_USE_RECOVERY_DIGEST")
            .ok()
            .filter(|s| !s.trim().is_empty())
    });
    let has_direct_socket = args.cdp_socket.is_some()
        || std::env::var_os("OXI_BROWSER_USE_CDP_SOCKET").is_some_and(|v| !v.is_empty());

    match (session_id, digest) {
        (Some(session_id), Some(recovery_digest)) if !has_direct_socket || args.token.is_none() => {
            let daemon_socket = args.daemon_socket.ok_or_else(|| {
                HostError::Invalid(
                    "cannot locate local daemon socket for --session-id lookup; pass --socket <daemon.sock> or explicit --cdp-socket and --session-token"
                        .to_owned(),
                )
            })?;
            let reply = host_request(
                &daemon_socket,
                &HostRequest::CdpEndpoint {
                    session_id,
                    recovery_digest,
                },
                CONTROL_TIMEOUT,
            )
            .await?;
            match reply {
                HostReply::CdpEndpoint { socket_path, path } => {
                    let token = normalize_cli_session_token(&path)?;
                    Ok((PathBuf::from(socket_path), token))
                }
                _ => Err(HostError::Invalid(
                    "daemon returned unexpected reply for CDP endpoint lookup".to_owned(),
                )),
            }
        }
        (Some(_), None) | (None, Some(_)) if !has_direct_socket => Err(HostError::Invalid(
            "local daemon CDP lookup requires both --session-id (or OXI_BROWSER_USE_SESSION_ID) and --digest (or OXI_BROWSER_USE_RECOVERY_DIGEST)"
                .to_owned(),
        )),
        _ => {
            let socket_path = resolve_cli_cdp_socket(args.cdp_socket)?;
            let session_token = resolve_cli_session_token(args.token, &args.token_env)?;
            Ok((socket_path, session_token))
        }
    }
}

fn load_snapshot_refs_file(path: &Path) -> Result<BTreeMap<String, SnapshotRefTarget>, HostError> {
    let raw = read_safe_input_file(path).map_err(driver_error_to_host)?;
    if let Ok(map) = serde_json::from_str::<BTreeMap<String, SnapshotRefTarget>>(&raw) {
        return Ok(map);
    }
    let val: Value = serde_json::from_str(&raw)
        .map_err(|err| HostError::Invalid(format!("invalid refs JSON file: {err}")))?;
    if let Some(refs_val) = val.get("refs").cloned() {
        return serde_json::from_value::<BTreeMap<String, SnapshotRefTarget>>(refs_val).map_err(
            |err| HostError::Invalid(format!("invalid refs field in snapshot JSON: {err}")),
        );
    }
    Err(HostError::Invalid(
        "refs file must be a JSON ref map produced by `page snapshot --refs-out`".to_owned(),
    ))
}

fn resolve_cli_target_ref(
    ref_id: Option<String>,
    refs_file: Option<PathBuf>,
    selector: Option<String>,
) -> Result<CliElementTarget, HostError> {
    let ref_id = ref_id.filter(|s| !s.trim().is_empty());
    let selector = selector.filter(|s| !s.trim().is_empty());
    match (ref_id, selector) {
        (Some(raw_ref), None) => {
            let refs_path = refs_file.ok_or_else(|| {
                HostError::Invalid(
                    "--ref-id requires --refs-file <path> (capture with `page snapshot --refs-out <path>`)"
                        .to_owned(),
                )
            })?;
            let key = normalize_snapshot_ref(&raw_ref)
                .map_err(|err| HostError::Invalid(err.to_string()))?;
            let refs = load_snapshot_refs_file(&refs_path)?;
            let target = refs.get(&key).cloned().ok_or_else(|| {
                HostError::Invalid(format!(
                    "snapshot ref {key:?} not found in {}",
                    refs_path.display()
                ))
            })?;
            Ok(CliElementTarget::Ref(Box::new(target)))
        }
        (None, Some(sel)) => Ok(CliElementTarget::Selector(sel)),
        (Some(_), Some(_)) => Err(HostError::Invalid(
            "specify either --ref-id or --selector, not both".to_owned(),
        )),
        (None, None) => Err(HostError::Invalid(
            "specify either --ref-id (with --refs-file) or --selector".to_owned(),
        )),
    }
}

enum CliElementTarget {
    Ref(Box<SnapshotRefTarget>),
    Selector(String),
}

fn parse_screenshot_format(raw: &str) -> Result<ScreenshotFormat, HostError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "png" => Ok(ScreenshotFormat::Png),
        "jpeg" | "jpg" => Ok(ScreenshotFormat::Jpeg),
        "webp" => Ok(ScreenshotFormat::Webp),
        other => Err(HostError::Invalid(format!(
            "unsupported screenshot format {other:?} (expected png, jpeg, or webp)"
        ))),
    }
}

fn load_previous_snapshot_text(path: &Path) -> Result<String, HostError> {
    let raw = read_safe_input_file(path).map_err(driver_error_to_host)?;
    if let Ok(Value::Object(map)) = serde_json::from_str::<Value>(&raw)
        && let Some(full_text) = map.get("full_text").and_then(Value::as_str)
    {
        return Ok(full_text.to_owned());
    }
    Ok(raw)
}

async fn read_fill_value_stdin() -> Result<String, HostError> {
    let mut bytes = Vec::new();
    tokio::io::stdin()
        .take(MAX_STDIN_READ_LIMIT)
        .read_to_end(&mut bytes)
        .await
        .map_err(|source| HostError::Io {
            context: "read fill value from stdin".to_owned(),
            source,
        })?;
    if bytes.len() > MAX_STDIN_FILL_BYTES {
        return Err(HostError::Invalid(format!(
            "stdin fill payload exceeds {MAX_STDIN_FILL_BYTES} bytes"
        )));
    }
    String::from_utf8(bytes)
        .map_err(|_| HostError::Invalid("stdin fill payload must be valid UTF-8".to_owned()))
}

async fn run_page(
    endpoint: CliPageEndpointArgs,
    command: PageCommand,
    protected_domains: Vec<String>,
    json_out: bool,
) -> Result<(), HostError> {
    let (socket_path, session_token) = resolve_cli_page_endpoint(endpoint).await?;

    // Validate local file paths and CLI-only arguments before opening a CDP socket.
    let output_path = match &command {
        PageCommand::Screenshot { out, format, .. } => {
            let _ = parse_screenshot_format(format)?;
            out.clone()
        }
        PageCommand::Snapshot { refs_out, .. } => refs_out.clone(),
        PageCommand::Fill { value, stdin, .. } => {
            if value.is_none() && !stdin {
                return Err(HostError::Invalid(
                    "page fill requires --value <text> or --stdin".to_owned(),
                ));
            }
            None
        }
        PageCommand::Logs { level, source, .. } => {
            for item in level {
                parse_log_level(item).map_err(driver_error_to_host)?;
            }
            for item in source {
                parse_log_source(item).map_err(driver_error_to_host)?;
            }
            None
        }
        _ => None,
    };
    let output = output_path
        .as_deref()
        .map(PrivateOutput::prepare)
        .transpose()
        .map_err(driver_error_to_host)?;

    let engine = PageEngine::connect_unix(&socket_path, &session_token, CdpClientConfig::default())
        .await
        .map_err(|err| page_error_to_host(err, &session_token, None))?;

    let outcome = execute_page_command(
        &engine,
        command,
        output,
        &session_token,
        protected_domains,
        json_out,
    )
    .await;

    // Always close with RFC 6455 normal code 1000 so multi-command CLI workflows keep the
    // daemon session alive until explicit `session close`.
    let _ = engine.close(false, Some("normal")).await;
    outcome
}

async fn execute_page_command(
    engine: &PageEngine,
    command: PageCommand,
    output: Option<PrivateOutput<'_>>,
    token: &str,
    protected_domains: Vec<String>,
    json_out: bool,
) -> Result<(), HostError> {
    match command {
        PageCommand::Navigate {
            url,
            timeout_ms,
            network_idle_ms,
            no_wait_load,
        } => {
            let defaults = WaitForPageLoadOptions::default();
            let options = WaitForPageLoadOptions {
                timeout_ms: timeout_ms.unwrap_or(defaults.timeout_ms),
                network_idle_ms: network_idle_ms.unwrap_or(defaults.network_idle_ms),
                wait_until_load: !no_wait_load,
                protected_domains,
                ignore_url_patterns: defaults.ignore_url_patterns,
            };
            let result = engine
                .navigate(&url, options)
                .await
                .map_err(|err| page_error_to_host(err, token, None))?;
            show(&result, json_out, |res| {
                format!(
                    "{} (loaded={}, ready_state={}, elapsed={}ms, pending={})",
                    res.url, res.loaded, res.ready_state, res.elapsed_ms, res.pending_requests
                )
            })
        }
        PageCommand::Snapshot {
            outline,
            interactive_only,
            search,
            context_lines,
            max_depth,
            previous_file,
            refs_out: _,
        } => {
            let previous_snapshot = previous_file
                .as_deref()
                .map(load_previous_snapshot_text)
                .transpose()?;
            let defaults = SnapshotOptions::default();
            let options = SnapshotOptions {
                outline,
                interactive_only,
                search,
                search_is_regex: false,
                context_lines: context_lines.unwrap_or(defaults.context_lines),
                max_depth: max_depth.unwrap_or(defaults.max_depth),
                previous_snapshot,
                frame_url: None,
                frame_name: None,
            };
            let result = if output.is_some() || json_out {
                engine.snapshot_for_export(options).await
            } else {
                engine.snapshot(options).await
            }
            .map_err(|err| page_error_to_host(err, token, None))?;
            if let Some(destination) = output {
                let encoded = serde_json::to_vec_pretty(&result.refs)?;
                destination.write(&encoded).map_err(driver_error_to_host)?;
            }
            show(&result, json_out, |res| res.text.clone())
        }
        PageCommand::Markdown {
            include_chrome,
            full_page,
            selector,
            max_chars,
        } => {
            let options = MarkdownExtractionOptions {
                include_chrome,
                main_content_only: !full_page,
                base_url: None,
                selector,
                max_chars,
            };
            let result = engine
                .markdown(options)
                .await
                .map_err(|err| page_error_to_host(err, token, None))?;
            show(&result, json_out, |res| res.markdown.clone())
        }
        PageCommand::CleanHtml {
            selector,
            no_shadow,
            max_chars,
        } => {
            let options = CleanHtmlOptions {
                selector,
                pierce_shadow_dom: !no_shadow,
                max_chars,
            };
            let result = engine
                .clean_html(options)
                .await
                .map_err(|err| page_error_to_host(err, token, None))?;
            show(&result, json_out, |res| res.html.clone())
        }
        PageCommand::Screenshot {
            out,
            format,
            quality,
            full_page,
            labels,
            max_labels,
            width,
            height,
            dpr,
        } => {
            let format = parse_screenshot_format(&format)?;
            let viewport = if width.is_some() || height.is_some() || dpr.is_some() {
                let (default_w, default_h) = match (width, height) {
                    (Some(w), Some(h)) => (w, h),
                    _ => query_viewport_dimensions(engine).await,
                };
                Some(ViewportOverride {
                    width: width.unwrap_or(default_w),
                    height: height.unwrap_or(default_h),
                    dpr: dpr.unwrap_or(1.0),
                    mobile: false,
                })
            } else {
                None
            };
            let defaults = ScreenshotOptions::default();
            let options = ScreenshotOptions {
                format,
                quality,
                clip: None,
                full_page,
                viewport,
                with_accessibility_labels: labels,
                max_labels: max_labels.unwrap_or(defaults.max_labels),
                edge_padding: defaults.edge_padding,
                show_outlines: defaults.show_outlines,
                snapshot: None,
            };
            let shot = engine
                .screenshot(options)
                .await
                .map_err(|err| page_error_to_host(err, token, None))?;
            let byte_len = shot.bytes.len();
            let output_path = if let Some(out_path) = out {
                output
                    .ok_or_else(|| HostError::Invalid("missing screenshot destination".to_owned()))?
                    .write(&shot.bytes)
                    .map_err(driver_error_to_host)?;
                Some(out_path.display().to_string())
            } else {
                None
            };
            let payload = json!({
                "format": shot.format,
                "width": shot.width,
                "height": shot.height,
                "dpr": shot.dpr,
                "byte_len": byte_len,
                "output_path": output_path,
                "base64": if output_path.is_none() { Some(&shot.base64) } else { None },
                "badge_count": shot.badge_count,
                "clipped_skipped": shot.clipped_skipped,
                "clipped_badge_count": shot.clipped_badge_count,
                "labels": shot.labels,
                "snapshot": shot.snapshot,
            });
            show(&payload, json_out, |_| match &output_path {
                Some(path) => format!(
                    "wrote {} ({}x{} @{}x, {} bytes, {} badge(s))",
                    path, shot.width, shot.height, shot.dpr, byte_len, shot.badge_count
                ),
                None => format!(
                    "captured {:?} ({}x{} @{}x, {} bytes, {} badge(s))",
                    shot.format, shot.width, shot.height, shot.dpr, byte_len, shot.badge_count
                ),
            })
        }
        PageCommand::Click {
            ref_id,
            refs_file,
            selector,
        } => {
            let target = resolve_cli_target_ref(ref_id, refs_file, selector)?;
            let res = match target {
                CliElementTarget::Ref(ref_target) => click_ref(engine.client(), &ref_target).await,
                CliElementTarget::Selector(sel) => engine.click_selector(&sel).await,
            }
            .map_err(|err| page_error_to_host(err, token, None))?;
            show(&res, json_out, |r| {
                format!(
                    "clicked {} at ({:.1}, {:.1})",
                    r.tag_name.as_deref().unwrap_or("element"),
                    r.x,
                    r.y
                )
            })
        }
        PageCommand::Fill {
            ref_id,
            refs_file,
            selector,
            value,
            stdin,
        } => {
            let target = resolve_cli_target_ref(ref_id, refs_file, selector)?;
            let text = if stdin {
                read_fill_value_stdin().await?
            } else {
                value.ok_or_else(|| {
                    HostError::Invalid("page fill requires --value <text> or --stdin".to_owned())
                })?
            };
            let res = match target {
                CliElementTarget::Ref(ref_target) => {
                    fill_ref(engine.client(), &ref_target, &text).await
                }
                CliElementTarget::Selector(sel) => engine.fill_selector(&sel, &text).await,
            }
            .map_err(|err| page_error_to_host(err, token, Some(&text)))?;
            show(&res, json_out, |r| {
                format!("filled {} ({} char(s))", r.tag_name, r.char_count)
            })
        }
        PageCommand::Select {
            ref_id,
            refs_file,
            selector,
            value,
        } => {
            let target = resolve_cli_target_ref(ref_id, refs_file, selector)?;
            let res = match target {
                CliElementTarget::Ref(ref_target) => {
                    select_option_ref(engine.client(), &ref_target, &value).await
                }
                CliElementTarget::Selector(sel) => {
                    engine.select_option_selector(&sel, &value).await
                }
            }
            .map_err(|err| page_error_to_host(err, token, None))?;
            show(&res, json_out, |r| {
                format!("selected {:?} ({:?})", r.selected_value, r.selected_label)
            })
        }
        PageCommand::Press { key } => {
            engine
                .press_key(&key)
                .await
                .map_err(|err| page_error_to_host(err, token, None))?;
            let payload = json!({ "ok": true, "key": key });
            show(&payload, json_out, |_| format!("pressed {key}"))
        }
        PageCommand::Inspect {
            ref_id,
            refs_file,
            selector,
        } => {
            let target = resolve_cli_target_ref(ref_id, refs_file, selector)?;
            let res = match target {
                CliElementTarget::Ref(ref_target) => {
                    inspect_ref(engine.client(), &ref_target).await
                }
                CliElementTarget::Selector(sel) => engine.inspect_selector(&sel).await,
            }
            .map_err(|err| page_error_to_host(err, token, None))?;
            show(&res, json_out, |r| {
                format!(
                    "<{} id={:?}> box=({:.1},{:.1} {:.1}x{:.1}) visible={} clipped={}",
                    r.tag_name,
                    r.id,
                    r.bounding_box.x,
                    r.bounding_box.y,
                    r.bounding_box.width,
                    r.bounding_box.height,
                    r.viewport_visible,
                    r.clipped_by_ancestors
                )
            })
        }
        PageCommand::Logs {
            limit,
            level,
            source,
            search,
            since_ms,
            no_fold,
        } => {
            let levels = if level.is_empty() {
                None
            } else {
                Some(
                    level
                        .iter()
                        .map(|raw| parse_log_level(raw).map_err(driver_error_to_host))
                        .collect::<Result<Vec<_>, _>>()?,
                )
            };
            let sources = if source.is_empty() {
                None
            } else {
                Some(
                    source
                        .iter()
                        .map(|raw| parse_log_source(raw).map_err(driver_error_to_host))
                        .collect::<Result<Vec<_>, _>>()?,
                )
            };
            // Brief round-trip barrier so any browser-replayed Log.entryAdded frames emitted on
            // connect are drained into the ring buffer before snapshotting.
            let _ = engine
                .client()
                .send(
                    "Runtime.evaluate",
                    json!({ "expression": "0", "returnByValue": true }),
                )
                .await;
            let defaults = GetLatestLogsOptions::default();
            let options = GetLatestLogsOptions {
                limit: limit.unwrap_or(defaults.limit),
                levels,
                sources,
                search,
                search_is_regex: false,
                since_ms,
                fold_consecutive: !no_fold,
            };
            let entries = engine.logs(&options);
            let payload = json!({ "entries": entries, "count": entries.len() });
            show(&payload, json_out, |_| {
                if entries.is_empty() {
                    "no page logs".to_owned()
                } else {
                    entries
                        .iter()
                        .map(|entry| {
                            let repeat = if entry.count > 1 {
                                format!(" (x{})", entry.count)
                            } else {
                                String::new()
                            };
                            format!(
                                "[{:?}/{:?}] {}{}",
                                entry.source, entry.level, entry.text, repeat
                            )
                        })
                        .collect::<Vec<_>>()
                        .join("\n")
                }
            })
        }
    }
}

async fn query_viewport_dimensions(engine: &PageEngine) -> (u32, u32) {
    let Ok(reply) = engine
        .client()
        .send(
            "Runtime.evaluate",
            json!({
                "expression": "({ w: Math.max(1, Math.round(window.innerWidth || 1280)), h: Math.max(1, Math.round(window.innerHeight || 720)) })",
                "returnByValue": true,
            }),
        )
        .await
    else {
        return (1280, 720);
    };
    let val = reply.pointer("/result/value").unwrap_or(&Value::Null);
    let w = val
        .get("w")
        .and_then(Value::as_u64)
        .and_then(|n| u32::try_from(n).ok())
        .filter(|&n| n > 0)
        .unwrap_or(1280);
    let h = val
        .get("h")
        .and_then(Value::as_u64)
        .and_then(|n| u32::try_from(n).ok())
        .filter(|&n| n > 0)
        .unwrap_or(720);
    (w, h)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::UnixListener;

    #[test]
    fn normalize_cli_session_token_accepts_bare_and_session_path() {
        assert_eq!(
            normalize_cli_session_token("abcd1234efgh5678")
                .ok()
                .as_deref(),
            Some("abcd1234efgh5678")
        );
        assert_eq!(
            normalize_cli_session_token("/session/abcd1234efgh5678")
                .ok()
                .as_deref(),
            Some("abcd1234efgh5678")
        );
        assert_eq!(
            normalize_cli_session_token("  /session/abcd1234efgh5678\n")
                .ok()
                .as_deref(),
            Some("abcd1234efgh5678")
        );
    }

    #[test]
    fn normalize_cli_session_token_rejects_empty_and_malformed_paths() {
        assert!(normalize_cli_session_token("").is_err());
        assert!(normalize_cli_session_token("/session/").is_err());
        assert!(normalize_cli_session_token("/session//session/abcd").is_err());
        assert!(normalize_cli_session_token("/other/abcd").is_err());
        assert!(normalize_cli_session_token("abc def").is_err());
    }

    #[test]
    fn resolve_cli_session_token_strips_session_prefix_on_explicit_arg() {
        assert_eq!(
            resolve_cli_session_token(
                Some("/session/tok_example_123456".to_owned()),
                DEFAULT_SESSION_TOKEN_ENV,
            )
            .ok()
            .as_deref(),
            Some("tok_example_123456")
        );
    }

    async fn mock_cdp_endpoint_daemon(reply: HostReply) -> (PathBuf, tokio::task::JoinHandle<()>) {
        let dir = std::env::temp_dir().join(format!(
            "oxi-cli-ep-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::create_dir_all(&dir);
        let sock = dir.join("daemon.sock");
        let listener = UnixListener::bind(&sock).ok();
        let handle = tokio::spawn(async move {
            if let Some(listener) = listener
                && let Ok((stream, _)) = listener.accept().await
            {
                let (r, mut w) = stream.into_split();
                let mut reader = BufReader::new(r);
                let mut line = String::new();
                let _ = reader.read_line(&mut line).await;
                if let Ok(mut encoded) = serde_json::to_vec(&reply) {
                    encoded.push(b'\n');
                    let _ = w.write_all(&encoded).await;
                    let _ = w.flush().await;
                }
            }
        });
        (sock, handle)
    }

    #[tokio::test]
    async fn resolve_cli_page_endpoint_resolves_local_daemon_and_fails_closed_on_foreign_or_expired()
     {
        // Valid owned session returns normalized socket + bare token.
        let (ok_sock, ok_task) = mock_cdp_endpoint_daemon(HostReply::CdpEndpoint {
            socket_path: "/tmp/mock-cdp.sock".to_owned(),
            path: "/session/mock_ephemeral_token_12345678".to_owned(),
        })
        .await;
        let resolved = resolve_cli_page_endpoint(CliPageEndpointArgs {
            cdp_socket: None,
            token: None,
            token_env: DEFAULT_SESSION_TOKEN_ENV.to_owned(),
            session_id: Some("sess-owned".to_owned()),
            digest: Some("digest-valid-1234".to_owned()),
            daemon_socket: Some(ok_sock.clone()),
        })
        .await;
        let _ = ok_task.await;
        if let Some(parent) = ok_sock.parent() {
            let _ = std::fs::remove_dir_all(parent);
        }
        assert_eq!(
            resolved.ok(),
            Some((
                PathBuf::from("/tmp/mock-cdp.sock"),
                "mock_ephemeral_token_12345678".to_owned()
            ))
        );

        // Foreign / mismatched digest session fails closed with UnauthorizedCaller.
        let foreign_digest = "secret-foreign-digest-999999";
        let (bad_sock, bad_task) =
            mock_cdp_endpoint_daemon(HostReply::Refused(Refusal::UnauthorizedCaller {
                reason: "recovery_digest_mismatch".to_owned(),
            }))
            .await;
        let refused = resolve_cli_page_endpoint(CliPageEndpointArgs {
            cdp_socket: None,
            token: None,
            token_env: DEFAULT_SESSION_TOKEN_ENV.to_owned(),
            session_id: Some("sess-foreign".to_owned()),
            digest: Some(foreign_digest.to_owned()),
            daemon_socket: Some(bad_sock.clone()),
        })
        .await;
        let _ = bad_task.await;
        if let Some(parent) = bad_sock.parent() {
            let _ = std::fs::remove_dir_all(parent);
        }
        match refused {
            Err(HostError::Refused(Refusal::UnauthorizedCaller { ref reason })) => {
                assert_eq!(reason, "recovery_digest_mismatch");
                assert!(!reason.contains(foreign_digest));
            }
            other => assert!(
                matches!(
                    other,
                    Err(HostError::Refused(Refusal::UnauthorizedCaller { .. }))
                ),
                "expected UnauthorizedCaller refusal"
            ),
        }

        // Expired / unknown session fails closed with BrowserUnavailable.
        let (exp_sock, exp_task) =
            mock_cdp_endpoint_daemon(HostReply::Refused(Refusal::BrowserUnavailable {
                reason: "session_not_found".to_owned(),
            }))
            .await;
        let expired = resolve_cli_page_endpoint(CliPageEndpointArgs {
            cdp_socket: None,
            token: None,
            token_env: DEFAULT_SESSION_TOKEN_ENV.to_owned(),
            session_id: Some("sess-expired".to_owned()),
            digest: Some("digest-expired-0000".to_owned()),
            daemon_socket: Some(exp_sock.clone()),
        })
        .await;
        let _ = exp_task.await;
        if let Some(parent) = exp_sock.parent() {
            let _ = std::fs::remove_dir_all(parent);
        }
        assert!(matches!(
            expired,
            Err(HostError::Refused(Refusal::BrowserUnavailable { .. }))
        ));
    }
}
