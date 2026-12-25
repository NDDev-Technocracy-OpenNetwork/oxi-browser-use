//! Optional opt-in JSON-RPC 2.0 stdio MCP server exposing compact browser-control
//! tools over any [`OxiBrowserUse`] client or router with zero open TCP ports.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use oxi_browser_use_contract::{
    AuthorizedLoginRequest, DEFAULT_LOGIN_TIMEOUT_MS, DEFAULT_OWNER_TAB_LEASE_TTL_SECS,
    MAX_CDP_WS_MESSAGE_BYTES, OwnerTabRequest, Refusal, RoutineConsentGrant, TargetRef,
    TaskIdentity,
};
use oxi_browser_use_transport::{
    CONTROL_PAYLOAD_LIMIT, CONTROL_REQUEST_LIMIT, TransportError, write_json_line,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWrite, BufReader};

use crate::page_driver::{
    PageCleanHtmlRequest, PageClickRequest, PageDriver, PageDriverError, PageEndpoint,
    PageFillRequest, PageFilterValues, PageInspectRequest, PageLogsRequest, PageMarkdownRequest,
    PageNavigateRequest, PagePressRequest, PageRect, PageScreenshotFormat, PageScreenshotOutput,
    PageScreenshotRequest, PageSelectRequest, PageSnapshotRequest, PageViewport,
};
use crate::{ClientError, OpenedSession, OxiBrowserUse, RevokeReport, refusal_code};

/// Default MCP protocol version advertised during `initialize`.
pub const MCP_PROTOCOL_VERSION: &str = "2024-11-05";

/// Supported MCP protocol versions negotiated during `initialize`.
pub const SUPPORTED_MCP_PROTOCOL_VERSIONS: &[&str] = &["2024-11-05", "2025-03-26", "2025-06-18"];

/// Tool name listing local and fleet targets.
pub const TOOL_TARGETS_LIST: &str = "targets_list";

/// Tool name querying daemon or router status.
pub const TOOL_STATUS: &str = "status";

/// Tool name opening an isolated agent tab-group session.
pub const TOOL_SESSION_NEW: &str = "session_new";

/// Tool name closing an active session with verified tab cleanup.
pub const TOOL_SESSION_CLOSE: &str = "session_close";

/// Tool name immediately revoking active agent sessions on a target.
pub const TOOL_REVOKE: &str = "revoke";

/// Tool name borrowing an existing owner tab matching a narrow origin selector (detach-only).
pub const TOOL_OWNER_TAB_ATTACH: &str = "owner_tab_attach";

/// Tool name detaching `chrome.debugger` from a borrowed owner tab without closing it.
pub const TOOL_OWNER_TAB_DETACH: &str = "owner_tab_detach";

/// Tool name querying bounded metadata-only owner-tab audit entries.
pub const TOOL_OWNER_TAB_AUDIT: &str = "owner_tab_audit";

/// Tool name executing a secret-isolated, extension-mediated native-autofill login on an owned session.
pub const TOOL_SESSION_LOGIN: &str = "session_login";

/// Tool name navigating a session tab to a URL and waiting for load/network settle.
pub const TOOL_PAGE_NAVIGATE: &str = "page_navigate";

/// Tool name capturing a compact accessibility tree snapshot (or smart diff) of the active tab.
pub const TOOL_PAGE_SNAPSHOT: &str = "page_snapshot";

/// Tool name extracting clean GitHub-Flavored Markdown from the active tab.
pub const TOOL_PAGE_MARKDOWN: &str = "page_markdown";

/// Tool name extracting bloat-stripped semantic HTML from the active tab.
pub const TOOL_PAGE_CLEAN_HTML: &str = "page_clean_html";

/// Tool name capturing a clean or accessibility-labeled screenshot of the active tab.
pub const TOOL_PAGE_SCREENSHOT: &str = "page_screenshot";

/// Tool name clicking an element by snapshot ref or CSS selector.
pub const TOOL_PAGE_CLICK: &str = "page_click";

/// Tool name filling a non-secret input by snapshot ref or CSS selector (refuses password inputs).
pub const TOOL_PAGE_FILL: &str = "page_fill";

/// Tool name selecting an `<option>` on a `<select>` by snapshot ref or CSS selector.
pub const TOOL_PAGE_SELECT: &str = "page_select";

/// Tool name dispatching a keyboard key press or modifier chord on the active tab.
pub const TOOL_PAGE_PRESS: &str = "page_press";

/// Tool name inspecting layout, scroll, style, ARIA, and safe form-control state of an element.
pub const TOOL_PAGE_INSPECT: &str = "page_inspect";

/// Tool name querying scrubbed console, uncaught exception, and failed network logs.
pub const TOOL_PAGE_LOGS: &str = "page_logs";

/// Default per-resource deadline enforced when closing sessions or detaching leases on MCP exit.
pub const DEFAULT_MCP_DISCONNECT_CLEANUP_TIMEOUT: Duration = Duration::from_secs(5);

/// Default deadline enforced when writing a JSON-RPC response line over MCP stdout.
pub const DEFAULT_MCP_WRITE_TIMEOUT: Duration = Duration::from_secs(5);

const MCP_DISCONNECT_DETACH_REASON: &str = "mcp_disconnected";
const JSONRPC_VERSION: &str = "2.0";
const ERR_PARSE: i64 = -32700;
const ERR_INVALID_REQUEST: i64 = -32600;
const ERR_METHOD_NOT_FOUND: i64 = -32601;
const ERR_INVALID_PARAMS: i64 = -32602;
const ERR_INTERNAL: i64 = -32603;

/// Pure JSON-RPC 2.0 stdio MCP server over any [`OxiBrowserUse`] implementation.
///
/// Opens zero TCP listeners and installs no global tracing subscriber.
#[derive(Clone)]
pub struct McpServer<C> {
    client: C,
    page_driver: Option<Arc<dyn PageDriver>>,
    default_caller: Option<TaskIdentity>,
    enforce_default_caller: bool,
    allow_revoke: bool,
    allow_owner_tabs: bool,
    cleanup_timeout: Duration,
    write_timeout: Duration,
    server_name: String,
    server_version: String,
}

impl<C: fmt::Debug> fmt::Debug for McpServer<C> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("McpServer")
            .field("client", &self.client)
            .field("page_driver_attached", &self.page_driver.is_some())
            .field("default_caller", &self.default_caller)
            .field("enforce_default_caller", &self.enforce_default_caller)
            .field("allow_revoke", &self.allow_revoke)
            .field("allow_owner_tabs", &self.allow_owner_tabs)
            .field("cleanup_timeout", &self.cleanup_timeout)
            .field("write_timeout", &self.write_timeout)
            .field("server_name", &self.server_name)
            .field("server_version", &self.server_version)
            .finish()
    }
}

#[derive(Debug, Clone)]
struct TrackedSession {
    target: TargetRef,
    recovery_digest: String,
}

#[derive(Debug, Clone)]
struct TrackedBorrowedLease {
    session_id: String,
    target: TargetRef,
    recovery_digest: String,
    caller: TaskIdentity,
}

#[derive(Debug, Default)]
struct TrackedResources {
    owned_sessions: HashMap<String, TrackedSession>,
    borrowed_leases: HashMap<String, TrackedBorrowedLease>,
    session_endpoints: HashMap<String, PageEndpoint>,
    explicit_endpoints: Vec<PageEndpoint>,
}

fn lock_tracker(tracker: &Mutex<TrackedResources>) -> MutexGuard<'_, TrackedResources> {
    tracker.lock().unwrap_or_else(PoisonError::into_inner)
}

fn target_matches_revoke(tracked: &TargetRef, revoked: &TargetRef) -> bool {
    if tracked.device != revoked.device || tracked.browser != revoked.browser {
        return false;
    }
    if tracked.profile == revoked.profile {
        return true;
    }
    if !revoked.profile.contains('#') {
        return tracked
            .profile
            .split_once('#')
            .is_some_and(|(base, _)| base == revoked.profile);
    }
    false
}

#[derive(Debug, Deserialize)]
struct JsonRpcRequest {
    jsonrpc: String,
    #[serde(default)]
    id: Option<Value>,
    method: String,
    #[serde(default)]
    params: Option<Value>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct InitializeParams {
    #[serde(default)]
    protocol_version: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ToolCallParams {
    name: String,
    #[serde(default)]
    arguments: Option<Value>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct EmptyArgs {}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct StatusArgs {
    #[serde(default)]
    target: Option<TargetRef>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SessionNewArgs {
    target: TargetRef,
    #[serde(default)]
    caller: Option<TaskIdentity>,
    session_label: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SessionCloseArgs {
    target: TargetRef,
    session_id: String,
    recovery_digest: String,
    #[serde(default)]
    keep_tabs: bool,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RevokeArgs {
    target: TargetRef,
    reason: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct OwnerTabAttachArgs {
    target: TargetRef,
    #[serde(default)]
    caller: Option<TaskIdentity>,
    allowed_origin: String,
    #[serde(default)]
    url_prefix: Option<String>,
    #[serde(default)]
    tab_id: Option<i64>,
    purpose: String,
    #[serde(default = "default_mcp_lease_ttl_secs")]
    lease_ttl_secs: u32,
}

const fn default_mcp_lease_ttl_secs() -> u32 {
    DEFAULT_OWNER_TAB_LEASE_TTL_SECS
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct OwnerTabDetachArgs {
    target: TargetRef,
    #[serde(default)]
    caller: Option<TaskIdentity>,
    lease_id: String,
    recovery_digest: String,
    #[serde(default = "default_mcp_detach_reason")]
    reason: String,
}

fn default_mcp_detach_reason() -> String {
    "normal".to_owned()
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct OwnerTabAuditArgs {
    target: TargetRef,
    #[serde(default)]
    caller: Option<TaskIdentity>,
    #[serde(default)]
    limit: Option<u32>,
}

const fn default_mcp_login_timeout_ms() -> u32 {
    DEFAULT_LOGIN_TIMEOUT_MS
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SessionLoginArgs {
    target: TargetRef,
    #[serde(default)]
    caller: Option<TaskIdentity>,
    session_id: String,
    recovery_digest: String,
    allowed_origin: String,
    #[serde(default)]
    allowed_auth_origins: Vec<String>,
    login_url: String,
    authenticated_url_prefix: String,
    #[serde(default)]
    tab_id: Option<i64>,
    #[serde(default)]
    account_hint: Option<String>,
    purpose: String,
    #[serde(default)]
    allowed_routine_consents: Vec<RoutineConsentGrant>,
    #[serde(default = "default_mcp_login_timeout_ms")]
    timeout_ms: u32,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct McpPageNavigateArgs {
    #[serde(default)]
    session_id: Option<String>,
    #[serde(default)]
    cdp_socket: Option<String>,
    #[serde(default)]
    session_token: Option<String>,
    url: String,
    #[serde(default)]
    timeout_ms: Option<u64>,
    #[serde(default)]
    network_idle_ms: Option<u64>,
    #[serde(default)]
    wait_until_load: Option<bool>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct McpPageSnapshotArgs {
    #[serde(default)]
    session_id: Option<String>,
    #[serde(default)]
    cdp_socket: Option<String>,
    #[serde(default)]
    session_token: Option<String>,
    #[serde(default)]
    outline: bool,
    #[serde(default)]
    interactive_only: bool,
    #[serde(default)]
    search: Option<String>,
    #[serde(default)]
    context_lines: Option<usize>,
    #[serde(default)]
    max_depth: Option<usize>,
    #[serde(default)]
    diff_previous: bool,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct McpPageMarkdownArgs {
    #[serde(default)]
    session_id: Option<String>,
    #[serde(default)]
    cdp_socket: Option<String>,
    #[serde(default)]
    session_token: Option<String>,
    #[serde(default)]
    include_chrome: bool,
    #[serde(default)]
    main_content_only: Option<bool>,
    #[serde(default)]
    selector: Option<String>,
    #[serde(default)]
    max_chars: Option<usize>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct McpPageCleanHtmlArgs {
    #[serde(default)]
    session_id: Option<String>,
    #[serde(default)]
    cdp_socket: Option<String>,
    #[serde(default)]
    session_token: Option<String>,
    #[serde(default)]
    selector: Option<String>,
    #[serde(default)]
    pierce_shadow_dom: Option<bool>,
    #[serde(default)]
    max_chars: Option<usize>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct McpPageScreenshotArgs {
    #[serde(default)]
    session_id: Option<String>,
    #[serde(default)]
    cdp_socket: Option<String>,
    #[serde(default)]
    session_token: Option<String>,
    #[serde(default)]
    format: Option<PageScreenshotFormat>,
    #[serde(default)]
    quality: Option<u8>,
    #[serde(default)]
    full_page: bool,
    #[serde(default)]
    with_accessibility_labels: bool,
    #[serde(default)]
    max_labels: Option<usize>,
    #[serde(default)]
    viewport: Option<PageViewport>,
    #[serde(default)]
    clip: Option<PageRect>,
    #[serde(default)]
    output_path: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct McpPageClickArgs {
    #[serde(default)]
    session_id: Option<String>,
    #[serde(default)]
    cdp_socket: Option<String>,
    #[serde(default)]
    session_token: Option<String>,
    #[serde(default)]
    ref_id: Option<String>,
    #[serde(default)]
    selector: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct McpPageFillArgs {
    #[serde(default)]
    session_id: Option<String>,
    #[serde(default)]
    cdp_socket: Option<String>,
    #[serde(default)]
    session_token: Option<String>,
    #[serde(default)]
    ref_id: Option<String>,
    #[serde(default)]
    selector: Option<String>,
    value: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct McpPageSelectArgs {
    #[serde(default)]
    session_id: Option<String>,
    #[serde(default)]
    cdp_socket: Option<String>,
    #[serde(default)]
    session_token: Option<String>,
    #[serde(default)]
    ref_id: Option<String>,
    #[serde(default)]
    selector: Option<String>,
    value: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct McpPagePressArgs {
    #[serde(default)]
    session_id: Option<String>,
    #[serde(default)]
    cdp_socket: Option<String>,
    #[serde(default)]
    session_token: Option<String>,
    key: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct McpPageInspectArgs {
    #[serde(default)]
    session_id: Option<String>,
    #[serde(default)]
    cdp_socket: Option<String>,
    #[serde(default)]
    session_token: Option<String>,
    #[serde(default)]
    ref_id: Option<String>,
    #[serde(default)]
    selector: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct McpPageLogsArgs {
    #[serde(default)]
    session_id: Option<String>,
    #[serde(default)]
    cdp_socket: Option<String>,
    #[serde(default)]
    session_token: Option<String>,
    #[serde(default)]
    limit: Option<usize>,
    #[serde(default)]
    level: Option<PageFilterValues>,
    #[serde(default)]
    source: Option<PageFilterValues>,
    #[serde(default)]
    search: Option<String>,
    #[serde(default)]
    since_ms: Option<u64>,
    #[serde(default)]
    fold_consecutive: bool,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct ToolTextContent {
    #[serde(rename = "type")]
    kind: &'static str,
    text: String,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct ToolImageContent {
    #[serde(rename = "type")]
    kind: &'static str,
    data: String,
    mime_type: String,
}

impl<C> McpServer<C>
where
    C: OxiBrowserUse,
{
    /// Create a new stdio MCP adapter wrapping `client`.
    #[must_use]
    pub fn new(client: C) -> Self {
        Self {
            client,
            page_driver: None,
            default_caller: None,
            enforce_default_caller: false,
            allow_revoke: true,
            allow_owner_tabs: false,
            cleanup_timeout: DEFAULT_MCP_DISCONNECT_CLEANUP_TIMEOUT,
            write_timeout: DEFAULT_MCP_WRITE_TIMEOUT,
            server_name: "oxi-browser-use".to_owned(),
            server_version: env!("CARGO_PKG_VERSION").to_owned(),
        }
    }

    /// Attach an opt-in [`PageDriver`] so `tools/list` advertises the 11 declarative `page_*`
    /// tools and `tools/call` dispatches them cleanly while preserving backward compatibility
    /// when omitted.
    #[must_use]
    pub fn with_page_driver(mut self, driver: Arc<dyn PageDriver>) -> Self {
        self.page_driver = Some(driver);
        self
    }

    /// Override the per-resource timeout used when cleaning up tracked sessions/leases on exit.
    #[must_use]
    pub const fn with_cleanup_timeout(mut self, timeout: Duration) -> Self {
        self.cleanup_timeout = timeout;
        self
    }

    /// Override the per-response write timeout enforced when writing JSON-RPC frames over MCP stdout.
    #[must_use]
    pub const fn with_write_timeout(mut self, timeout: Duration) -> Self {
        self.write_timeout = timeout;
        self
    }

    /// Configure an optional default [`TaskIdentity`] used when a tool call omits `caller`.
    #[must_use]
    pub fn with_default_caller(mut self, caller: TaskIdentity) -> Self {
        self.default_caller = Some(caller);
        self
    }

    /// Enforce a fixed [`TaskIdentity`] across all caller-scoped tools, rejecting any attempt
    /// by an MCP client to spoof a different caller identity.
    #[must_use]
    pub fn with_enforced_caller(mut self, caller: TaskIdentity) -> Self {
        self.default_caller = Some(caller);
        self.enforce_default_caller = true;
        self
    }

    /// Enable or disable the `revoke` MCP tool (defaults to `true`).
    ///
    /// When set to `false`, `revoke` is omitted from `tools/list` and direct calls are refused
    /// fail-closed with [`Refusal::UnauthorizedCaller`].
    #[must_use]
    pub const fn with_allow_revoke(mut self, allow_revoke: bool) -> Self {
        self.allow_revoke = allow_revoke;
        self
    }

    /// Enable or disable the `owner_tab_attach`, `owner_tab_detach`, and `owner_tab_audit`
    /// MCP tools (defaults to `false`, fail-closed).
    ///
    /// When set to `false`, owner-tab tools are omitted from `tools/list` and direct calls are
    /// refused fail-closed with [`Refusal::UnauthorizedCaller`].
    #[must_use]
    pub const fn with_allow_owner_tabs(mut self, allow_owner_tabs: bool) -> Self {
        self.allow_owner_tabs = allow_owner_tabs;
        self
    }

    /// Override the MCP `serverInfo.name` reported during `initialize`.
    #[must_use]
    pub fn with_server_name(mut self, name: impl Into<String>) -> Self {
        self.server_name = name.into();
        self
    }

    /// Override the MCP `serverInfo.version` reported during `initialize`.
    #[must_use]
    pub fn with_server_version(mut self, version: impl Into<String>) -> Self {
        self.server_version = version.into();
        self
    }

    /// Serve JSON-RPC 2.0 MCP messages over process `stdin` and `stdout` until EOF.
    pub async fn serve_stdio(&self) -> Result<(), ClientError> {
        let reader = BufReader::new(tokio::io::stdin());
        let writer = tokio::io::stdout();
        self.serve_io(reader, writer).await
    }

    /// Serve bounded newline-delimited JSON-RPC 2.0 MCP messages over arbitrary async streams.
    ///
    /// Before returning on EOF, framing error, write timeout, or I/O error, any still-open owned
    /// sessions opened on this connection are closed (`keep_tabs = false`) and any still-active
    /// borrowed owner-tab leases are strictly detached (`reason = "mcp_disconnected"`).
    pub async fn serve_io<R, W>(&self, reader: R, writer: W) -> Result<(), ClientError>
    where
        R: AsyncBufRead + Unpin,
        W: AsyncWrite + Unpin,
    {
        let tracker = Mutex::new(TrackedResources::default());
        let outcome = self.serve_io_loop(reader, writer, &tracker).await;
        self.cleanup_tracked(&tracker).await;
        outcome
    }

    async fn serve_io_loop<R, W>(
        &self,
        mut reader: R,
        mut writer: W,
        tracker: &Mutex<TrackedResources>,
    ) -> Result<(), ClientError>
    where
        R: AsyncBufRead + Unpin,
        W: AsyncWrite + Unpin,
    {
        let write_timeout = self.write_timeout.max(Duration::from_millis(1));
        let write_timeout_ms = u32::try_from(write_timeout.as_millis()).unwrap_or(u32::MAX);
        let response_limit = if self.page_driver.is_some() {
            MAX_CDP_WS_MESSAGE_BYTES
        } else {
            CONTROL_PAYLOAD_LIMIT
        };
        loop {
            match read_bounded_line(&mut reader, CONTROL_REQUEST_LIMIT).await {
                Ok(None) => return Ok(()),
                Ok(Some(line)) => {
                    let trimmed = line.trim();
                    if trimmed.is_empty() {
                        continue;
                    }
                    if let Some(response) =
                        self.handle_json_line_tracked(trimmed, Some(tracker)).await
                    {
                        tokio::time::timeout(
                            write_timeout,
                            write_json_line(&mut writer, &response, response_limit),
                        )
                        .await
                        .map_err(|_| {
                            ClientError::Transport(TransportError::Timeout {
                                timeout_ms: write_timeout_ms,
                            })
                        })??;
                    }
                }
                Err(TransportError::FrameTooLarge { actual, limit }) => {
                    let err_resp = jsonrpc_error(
                        Value::Null,
                        ERR_INVALID_REQUEST,
                        &format!("JSON-RPC frame length {actual} exceeds limit {limit}"),
                    );
                    let _ = tokio::time::timeout(
                        write_timeout,
                        write_json_line(&mut writer, &err_resp, response_limit),
                    )
                    .await;
                    return Err(ClientError::Transport(TransportError::FrameTooLarge {
                        actual,
                        limit,
                    }));
                }
                Err(err) => return Err(ClientError::Transport(err)),
            }
        }
    }

    async fn cleanup_tracked(&self, tracker: &Mutex<TrackedResources>) {
        let (owned_sessions, borrowed_leases, session_endpoints, explicit_endpoints) = {
            let mut state = lock_tracker(tracker);
            (
                std::mem::take(&mut state.owned_sessions),
                std::mem::take(&mut state.borrowed_leases),
                std::mem::take(&mut state.session_endpoints),
                std::mem::take(&mut state.explicit_endpoints),
            )
        };
        let timeout = self.cleanup_timeout.max(Duration::from_millis(1));
        if let Some(driver) = &self.page_driver {
            let mut seen = HashSet::new();
            for endpoint in session_endpoints.into_values().chain(explicit_endpoints) {
                if seen.insert(endpoint.clone()) {
                    let _ = tokio::time::timeout(timeout, driver.page_disconnect(endpoint)).await;
                }
            }
        }
        for (session_id, session) in owned_sessions {
            let _ = tokio::time::timeout(
                timeout,
                self.client.close_session(
                    session.target,
                    session_id,
                    session.recovery_digest,
                    false,
                ),
            )
            .await;
        }
        for (lease_id, lease) in borrowed_leases {
            let _ = tokio::time::timeout(
                timeout,
                self.client.detach_owner_tab(
                    lease.target,
                    lease.caller,
                    lease_id,
                    lease.recovery_digest,
                    MCP_DISCONNECT_DETACH_REASON.to_owned(),
                ),
            )
            .await;
        }
    }

    /// Handle a single JSON-RPC 2.0 request or notification line.
    ///
    /// Returns `None` for notifications (messages without an `id`) and `Some(Value)`
    /// for requests requiring a JSON-RPC response object.
    pub async fn handle_json_line(&self, line: &str) -> Option<Value> {
        self.handle_json_line_tracked(line, None).await
    }

    async fn handle_json_line_tracked(
        &self,
        line: &str,
        tracker: Option<&Mutex<TrackedResources>>,
    ) -> Option<Value> {
        let request: JsonRpcRequest = match serde_json::from_str(line) {
            Ok(req) => req,
            Err(err) => {
                return Some(jsonrpc_error(
                    Value::Null,
                    ERR_PARSE,
                    &format!("invalid JSON-RPC payload: {err}"),
                ));
            }
        };

        if request.jsonrpc != JSONRPC_VERSION {
            let id = request.id.unwrap_or(Value::Null);
            return Some(jsonrpc_error(
                id,
                ERR_INVALID_REQUEST,
                "jsonrpc field must equal \"2.0\"",
            ));
        }

        let Some(id) = request.id else {
            // JSON-RPC 2.0 notification (e.g. notifications/initialized): emit no response.
            return None;
        };

        let response = match request.method.as_str() {
            "initialize" => self.handle_initialize(id, request.params),
            "ping" => jsonrpc_result(id, json!({})),
            "tools/list" => jsonrpc_result(id, json!({ "tools": self.tool_definitions() })),
            "tools/call" => self.handle_tool_call(id, request.params, tracker).await,
            other => jsonrpc_error(
                id,
                ERR_METHOD_NOT_FOUND,
                &format!("unsupported MCP method: {other}"),
            ),
        };
        Some(response)
    }

    fn handle_initialize(&self, id: Value, params: Option<Value>) -> Value {
        let negotiated = match params {
            Some(val) => match serde_json::from_value::<InitializeParams>(val) {
                Ok(parsed) => parsed
                    .protocol_version
                    .filter(|v| SUPPORTED_MCP_PROTOCOL_VERSIONS.contains(&v.as_str()))
                    .unwrap_or_else(|| MCP_PROTOCOL_VERSION.to_owned()),
                Err(err) => {
                    return jsonrpc_error(
                        id,
                        ERR_INVALID_PARAMS,
                        &format!("invalid initialize params: {err}"),
                    );
                }
            },
            None => MCP_PROTOCOL_VERSION.to_owned(),
        };

        jsonrpc_result(
            id,
            json!({
                "protocolVersion": negotiated,
                "capabilities": {
                    "tools": { "listChanged": false }
                },
                "serverInfo": {
                    "name": self.server_name,
                    "version": self.server_version
                }
            }),
        )
    }

    async fn handle_tool_call(
        &self,
        id: Value,
        params: Option<Value>,
        tracker: Option<&Mutex<TrackedResources>>,
    ) -> Value {
        let Some(raw_params) = params else {
            return jsonrpc_error(id, ERR_INVALID_PARAMS, "missing tools/call params");
        };
        let call: ToolCallParams = match serde_json::from_value(raw_params) {
            Ok(c) => c,
            Err(err) => {
                return jsonrpc_error(
                    id,
                    ERR_INVALID_PARAMS,
                    &format!("invalid tools/call params: {err}"),
                );
            }
        };
        let args = call.arguments.unwrap_or_else(|| json!({}));

        match call.name.as_str() {
            TOOL_TARGETS_LIST => {
                if let Err(err) = serde_json::from_value::<EmptyArgs>(args) {
                    return jsonrpc_error(
                        id,
                        ERR_INVALID_PARAMS,
                        &format!("invalid targets_list arguments: {err}"),
                    );
                }
                tool_outcome_response(
                    id,
                    self.client
                        .list_targets()
                        .await
                        .map(|targets| json!({ "targets": targets })),
                )
            }
            TOOL_STATUS => {
                let parsed: StatusArgs = match serde_json::from_value(args) {
                    Ok(a) => a,
                    Err(err) => {
                        return jsonrpc_error(
                            id,
                            ERR_INVALID_PARAMS,
                            &format!("invalid status arguments: {err}"),
                        );
                    }
                };
                tool_outcome_response(id, self.client.status(parsed.target).await)
            }
            TOOL_SESSION_NEW => {
                let parsed: SessionNewArgs = match serde_json::from_value(args) {
                    Ok(a) => a,
                    Err(err) => {
                        return jsonrpc_error(
                            id,
                            ERR_INVALID_PARAMS,
                            &format!("invalid session_new arguments: {err}"),
                        );
                    }
                };
                if parsed.session_label.trim().is_empty() {
                    return jsonrpc_error(
                        id,
                        ERR_INVALID_PARAMS,
                        "session_label must not be empty",
                    );
                }
                let caller = match self.resolve_caller(&id, TOOL_SESSION_NEW, parsed.caller) {
                    Ok(caller) => caller,
                    Err(resp) => return resp,
                };
                let target = parsed.target;
                let outcome = self
                    .client
                    .open_session(target.clone(), caller, parsed.session_label)
                    .await;
                if let (Ok(opened), Some(tracker)) = (&outcome, tracker) {
                    lock_tracker(tracker).owned_sessions.insert(
                        opened.session_id.clone(),
                        TrackedSession {
                            target,
                            recovery_digest: opened.recovery_digest.clone(),
                        },
                    );
                }
                tool_outcome_response(id, outcome)
            }
            TOOL_SESSION_CLOSE => {
                let parsed: SessionCloseArgs = match serde_json::from_value(args) {
                    Ok(a) => a,
                    Err(err) => {
                        return jsonrpc_error(
                            id,
                            ERR_INVALID_PARAMS,
                            &format!("invalid session_close arguments: {err}"),
                        );
                    }
                };
                if parsed.session_id.is_empty() || parsed.recovery_digest.is_empty() {
                    return jsonrpc_error(
                        id,
                        ERR_INVALID_PARAMS,
                        "session_close requires non-empty session_id and recovery_digest",
                    );
                }
                let session_id = parsed.session_id;
                self.disconnect_tracked_keys(tracker, &[session_id.as_str()])
                    .await;
                let outcome = self
                    .client
                    .close_session(
                        parsed.target,
                        session_id.clone(),
                        parsed.recovery_digest,
                        parsed.keep_tabs,
                    )
                    .await;
                if let (Ok(_), Some(tracker)) = (&outcome, tracker) {
                    let mut state = lock_tracker(tracker);
                    state.owned_sessions.remove(&session_id);
                    state
                        .borrowed_leases
                        .retain(|_, lease| lease.session_id != session_id);
                }
                tool_outcome_response(id, outcome)
            }
            TOOL_REVOKE => {
                let parsed: RevokeArgs = match serde_json::from_value(args) {
                    Ok(a) => a,
                    Err(err) => {
                        return jsonrpc_error(
                            id,
                            ERR_INVALID_PARAMS,
                            &format!("invalid revoke arguments: {err}"),
                        );
                    }
                };
                if parsed.reason.trim().is_empty() {
                    return jsonrpc_error(
                        id,
                        ERR_INVALID_PARAMS,
                        "revoke requires non-empty reason",
                    );
                }
                if !self.allow_revoke {
                    return tool_outcome_response::<RevokeReport>(
                        id,
                        Err(ClientError::Refused(Refusal::UnauthorizedCaller {
                            reason: "mcp_revoke_disabled".to_owned(),
                        })),
                    );
                }
                let target = parsed.target;
                self.disconnect_revoked_target(tracker, &target).await;
                let outcome = self.client.revoke(target.clone(), parsed.reason).await;
                if let (Ok(_), Some(tracker)) = (&outcome, tracker) {
                    let mut state = lock_tracker(tracker);
                    state
                        .owned_sessions
                        .retain(|_, session| !target_matches_revoke(&session.target, &target));
                    state
                        .borrowed_leases
                        .retain(|_, lease| !target_matches_revoke(&lease.target, &target));
                }
                tool_outcome_response(id, outcome)
            }
            TOOL_OWNER_TAB_ATTACH => {
                if !self.allow_owner_tabs {
                    return tool_outcome_response::<Value>(
                        id,
                        Err(ClientError::Refused(Refusal::UnauthorizedCaller {
                            reason: "mcp_owner_tabs_disabled".to_owned(),
                        })),
                    );
                }
                let parsed: OwnerTabAttachArgs = match serde_json::from_value(args) {
                    Ok(a) => a,
                    Err(err) => {
                        return jsonrpc_error(
                            id,
                            ERR_INVALID_PARAMS,
                            &format!("invalid owner_tab_attach arguments: {err}"),
                        );
                    }
                };
                let caller = match self.resolve_caller(&id, TOOL_OWNER_TAB_ATTACH, parsed.caller) {
                    Ok(caller) => caller,
                    Err(resp) => return resp,
                };
                let base_task_id = caller
                    .task_id
                    .split_once(':')
                    .map_or(caller.task_id.as_str(), |(base, _)| base)
                    .to_owned();
                let target = parsed.target;
                let request = OwnerTabRequest {
                    target: target.clone(),
                    task_id: base_task_id,
                    agent_id: caller.agent_id.clone(),
                    allowed_origin: parsed.allowed_origin,
                    url_prefix: parsed.url_prefix,
                    tab_id: parsed.tab_id,
                    purpose: parsed.purpose,
                    lease_ttl_secs: parsed.lease_ttl_secs,
                };
                let outcome = self.client.attach_owner_tab(request, caller.clone()).await;
                if let (Ok(lease), Some(tracker)) = (&outcome, tracker) {
                    lock_tracker(tracker).borrowed_leases.insert(
                        lease.lease_id.clone(),
                        TrackedBorrowedLease {
                            session_id: lease.session_id.clone(),
                            target,
                            recovery_digest: lease.recovery_digest.clone(),
                            caller,
                        },
                    );
                }
                tool_outcome_response(id, outcome)
            }
            TOOL_OWNER_TAB_DETACH => {
                if !self.allow_owner_tabs {
                    return tool_outcome_response::<Value>(
                        id,
                        Err(ClientError::Refused(Refusal::UnauthorizedCaller {
                            reason: "mcp_owner_tabs_disabled".to_owned(),
                        })),
                    );
                }
                let parsed: OwnerTabDetachArgs = match serde_json::from_value(args) {
                    Ok(a) => a,
                    Err(err) => {
                        return jsonrpc_error(
                            id,
                            ERR_INVALID_PARAMS,
                            &format!("invalid owner_tab_detach arguments: {err}"),
                        );
                    }
                };
                if parsed.lease_id.is_empty() || parsed.recovery_digest.is_empty() {
                    return jsonrpc_error(
                        id,
                        ERR_INVALID_PARAMS,
                        "owner_tab_detach requires non-empty lease_id and recovery_digest",
                    );
                }
                let caller = match self.resolve_caller(&id, TOOL_OWNER_TAB_DETACH, parsed.caller) {
                    Ok(caller) => caller,
                    Err(resp) => return resp,
                };
                let lease_id = parsed.lease_id;
                let tracked_session_id = tracker.and_then(|t| {
                    lock_tracker(t)
                        .borrowed_leases
                        .get(&lease_id)
                        .map(|lease| lease.session_id.clone())
                });
                let mut disconnect_keys = vec![lease_id.as_str()];
                if let Some(ref sid) = tracked_session_id {
                    disconnect_keys.push(sid.as_str());
                }
                self.disconnect_tracked_keys(tracker, &disconnect_keys)
                    .await;
                let outcome = self
                    .client
                    .detach_owner_tab(
                        parsed.target,
                        caller,
                        lease_id.clone(),
                        parsed.recovery_digest,
                        parsed.reason,
                    )
                    .await;
                if let (Ok(report), Some(tracker)) = (&outcome, tracker) {
                    let mut state = lock_tracker(tracker);
                    state.borrowed_leases.remove(&lease_id);
                    state.borrowed_leases.remove(&report.lease_id);
                    state.borrowed_leases.retain(|_, lease| {
                        lease.session_id != lease_id && lease.session_id != report.session_id
                    });
                }
                tool_outcome_response(id, outcome)
            }
            TOOL_OWNER_TAB_AUDIT => {
                if !self.allow_owner_tabs {
                    return tool_outcome_response::<Value>(
                        id,
                        Err(ClientError::Refused(Refusal::UnauthorizedCaller {
                            reason: "mcp_owner_tabs_disabled".to_owned(),
                        })),
                    );
                }
                let parsed: OwnerTabAuditArgs = match serde_json::from_value(args) {
                    Ok(a) => a,
                    Err(err) => {
                        return jsonrpc_error(
                            id,
                            ERR_INVALID_PARAMS,
                            &format!("invalid owner_tab_audit arguments: {err}"),
                        );
                    }
                };
                let caller = match self.resolve_caller(&id, TOOL_OWNER_TAB_AUDIT, parsed.caller) {
                    Ok(caller) => caller,
                    Err(resp) => return resp,
                };
                tool_outcome_response(
                    id,
                    self.client
                        .owner_tab_audit(parsed.target, caller, parsed.limit)
                        .await
                        .map(|entries| json!({ "entries": entries })),
                )
            }
            TOOL_SESSION_LOGIN => {
                let parsed: SessionLoginArgs = match serde_json::from_value(args) {
                    Ok(a) => a,
                    Err(err) => {
                        return jsonrpc_error(
                            id,
                            ERR_INVALID_PARAMS,
                            &format!("invalid session_login arguments: {err}"),
                        );
                    }
                };
                let caller = match self.resolve_caller(&id, TOOL_SESSION_LOGIN, parsed.caller) {
                    Ok(caller) => caller,
                    Err(resp) => return resp,
                };
                let request = AuthorizedLoginRequest {
                    target: parsed.target,
                    session_id: parsed.session_id,
                    recovery_digest: parsed.recovery_digest,
                    allowed_origin: parsed.allowed_origin,
                    allowed_auth_origins: parsed.allowed_auth_origins,
                    login_url: parsed.login_url,
                    authenticated_url_prefix: parsed.authenticated_url_prefix,
                    tab_id: parsed.tab_id,
                    account_hint: parsed.account_hint,
                    purpose: parsed.purpose,
                    allowed_routine_consents: parsed.allowed_routine_consents,
                    timeout_ms: parsed.timeout_ms,
                };
                tool_outcome_response(id, self.client.session_login(request, caller).await)
            }
            TOOL_PAGE_NAVIGATE | TOOL_PAGE_SNAPSHOT | TOOL_PAGE_MARKDOWN | TOOL_PAGE_CLEAN_HTML
            | TOOL_PAGE_SCREENSHOT | TOOL_PAGE_CLICK | TOOL_PAGE_FILL | TOOL_PAGE_SELECT
            | TOOL_PAGE_PRESS | TOOL_PAGE_INSPECT | TOOL_PAGE_LOGS => {
                self.handle_page_tool_call(id, call.name.as_str(), args, tracker)
                    .await
            }
            unknown => jsonrpc_error(
                id,
                ERR_INVALID_PARAMS,
                &format!("unknown MCP tool: {unknown}"),
            ),
        }
    }

    async fn disconnect_tracked_keys(
        &self,
        tracker: Option<&Mutex<TrackedResources>>,
        keys: &[&str],
    ) {
        let (Some(driver), Some(tracker)) = (&self.page_driver, tracker) else {
            return;
        };
        let endpoints: Vec<PageEndpoint> = {
            let mut state = lock_tracker(tracker);
            let mut removed = Vec::new();
            let mut seen = HashSet::new();
            for &key in keys {
                if let Some(ep) = state.session_endpoints.remove(key)
                    && seen.insert(ep.clone())
                {
                    removed.push(ep);
                }
            }
            removed
        };
        let timeout = self.cleanup_timeout.max(Duration::from_millis(1));
        for endpoint in endpoints {
            let _ = tokio::time::timeout(timeout, driver.page_disconnect(endpoint)).await;
        }
    }

    async fn disconnect_revoked_target(
        &self,
        tracker: Option<&Mutex<TrackedResources>>,
        target: &TargetRef,
    ) {
        let (Some(driver), Some(tracker)) = (&self.page_driver, tracker) else {
            return;
        };
        let endpoints: Vec<PageEndpoint> = {
            let mut state = lock_tracker(tracker);
            let mut matching_keys = Vec::new();
            for (sid, session) in &state.owned_sessions {
                if target_matches_revoke(&session.target, target) {
                    matching_keys.push(sid.clone());
                }
            }
            for (lid, lease) in &state.borrowed_leases {
                if target_matches_revoke(&lease.target, target) {
                    matching_keys.push(lid.clone());
                    matching_keys.push(lease.session_id.clone());
                }
            }
            let mut removed = Vec::new();
            let mut seen = HashSet::new();
            for key in matching_keys {
                if let Some(ep) = state.session_endpoints.remove(&key)
                    && seen.insert(ep.clone())
                {
                    removed.push(ep);
                }
            }
            removed
        };
        let timeout = self.cleanup_timeout.max(Duration::from_millis(1));
        for endpoint in endpoints {
            let _ = tokio::time::timeout(timeout, driver.page_disconnect(endpoint)).await;
        }
    }

    async fn resolve_page_endpoint(
        &self,
        id: &Value,
        driver: &Arc<dyn PageDriver>,
        session_id: Option<String>,
        cdp_socket: Option<String>,
        session_token: Option<String>,
        tracker: Option<&Mutex<TrackedResources>>,
    ) -> Result<PageEndpoint, Value> {
        let cdp_socket = cdp_socket.filter(|s| !s.trim().is_empty());
        let session_token = session_token.filter(|s| !s.trim().is_empty());
        let session_id = session_id.filter(|s| !s.trim().is_empty());

        match (cdp_socket, session_token) {
            (Some(socket), Some(token)) => {
                let endpoint = PageEndpoint {
                    cdp_socket: socket,
                    session_token: token,
                };
                if let Some(tracker) = tracker {
                    let mut state = lock_tracker(tracker);
                    if let Some(sid) = session_id {
                        state.session_endpoints.insert(sid, endpoint.clone());
                    } else if !state.explicit_endpoints.contains(&endpoint) {
                        state.explicit_endpoints.push(endpoint.clone());
                    }
                }
                Ok(endpoint)
            }
            (Some(_), None) | (None, Some(_)) => Err(jsonrpc_error(
                id.clone(),
                ERR_INVALID_PARAMS,
                "cdp_socket and session_token must be provided together",
            )),
            (None, None) => {
                let Some(sid) = session_id else {
                    return Err(jsonrpc_error(
                        id.clone(),
                        ERR_INVALID_PARAMS,
                        "page tool requires session_id or both cdp_socket and session_token",
                    ));
                };
                let Some(tracker) = tracker else {
                    return Err(jsonrpc_error(
                        id.clone(),
                        ERR_INVALID_PARAMS,
                        "session_id resolution requires an active MCP connection; pass cdp_socket and session_token",
                    ));
                };
                let lookup = {
                    let state = lock_tracker(tracker);
                    if let Some(cached) = state.session_endpoints.get(&sid) {
                        Ok(Some(cached.clone()))
                    } else if let Some(owned) = state.owned_sessions.get(&sid) {
                        Err((sid.clone(), owned.recovery_digest.clone(), None))
                    } else if let Some((lease_id, lease)) = state
                        .borrowed_leases
                        .iter()
                        .find(|(lid, l)| *lid == &sid || l.session_id == sid)
                    {
                        Err((
                            lease.session_id.clone(),
                            lease.recovery_digest.clone(),
                            Some(lease_id.clone()),
                        ))
                    } else {
                        Ok(None)
                    }
                };
                match lookup {
                    Ok(Some(cached)) => Ok(cached),
                    Ok(None) => Err(jsonrpc_error(
                        id.clone(),
                        ERR_INVALID_PARAMS,
                        "unknown session_id on this MCP connection; open a session first or provide cdp_socket and session_token",
                    )),
                    Err((actual_sid, digest, alias_lease_id)) => {
                        match driver.resolve_session_endpoint(&actual_sid, &digest).await {
                            Ok(endpoint) => {
                                let mut state = lock_tracker(tracker);
                                state.session_endpoints.insert(actual_sid, endpoint.clone());
                                if let Some(lease_id) = alias_lease_id {
                                    state.session_endpoints.insert(lease_id, endpoint.clone());
                                }
                                Ok(endpoint)
                            }
                            Err(err) => Err(page_error_response(id.clone(), err, None, None)),
                        }
                    }
                }
            }
        }
    }

    async fn handle_page_tool_call(
        &self,
        id: Value,
        tool_name: &str,
        args: Value,
        tracker: Option<&Mutex<TrackedResources>>,
    ) -> Value {
        let Some(driver) = self.page_driver.as_ref() else {
            return tool_outcome_response::<Value>(
                id,
                Err(ClientError::Refused(Refusal::UnauthorizedCaller {
                    reason: "mcp_page_driver_disabled".to_owned(),
                })),
            );
        };

        match tool_name {
            TOOL_PAGE_NAVIGATE => {
                let parsed: McpPageNavigateArgs = match serde_json::from_value(args) {
                    Ok(a) => a,
                    Err(err) => {
                        return jsonrpc_error(
                            id,
                            ERR_INVALID_PARAMS,
                            &format!("invalid page_navigate arguments: {err}"),
                        );
                    }
                };
                if parsed.url.trim().is_empty() {
                    return jsonrpc_error(
                        id,
                        ERR_INVALID_PARAMS,
                        "page_navigate requires non-empty url",
                    );
                }
                let ep = match self
                    .resolve_page_endpoint(
                        &id,
                        driver,
                        parsed.session_id,
                        parsed.cdp_socket,
                        parsed.session_token,
                        tracker,
                    )
                    .await
                {
                    Ok(ep) => ep,
                    Err(resp) => return resp,
                };
                let token = ep.session_token.clone();
                let req = PageNavigateRequest {
                    cdp_socket: ep.cdp_socket,
                    session_token: ep.session_token,
                    url: parsed.url,
                    timeout_ms: parsed.timeout_ms,
                    network_idle_ms: parsed.network_idle_ms,
                    wait_until_load: parsed.wait_until_load,
                };
                page_value_response(id, driver.page_navigate(req).await, &token, None)
            }
            TOOL_PAGE_SNAPSHOT => {
                let parsed: McpPageSnapshotArgs = match serde_json::from_value(args) {
                    Ok(a) => a,
                    Err(err) => {
                        return jsonrpc_error(
                            id,
                            ERR_INVALID_PARAMS,
                            &format!("invalid page_snapshot arguments: {err}"),
                        );
                    }
                };
                let ep = match self
                    .resolve_page_endpoint(
                        &id,
                        driver,
                        parsed.session_id,
                        parsed.cdp_socket,
                        parsed.session_token,
                        tracker,
                    )
                    .await
                {
                    Ok(ep) => ep,
                    Err(resp) => return resp,
                };
                let token = ep.session_token.clone();
                let req = PageSnapshotRequest {
                    cdp_socket: ep.cdp_socket,
                    session_token: ep.session_token,
                    outline: parsed.outline,
                    interactive_only: parsed.interactive_only,
                    search: parsed.search,
                    context_lines: parsed.context_lines,
                    max_depth: parsed.max_depth,
                    diff_previous: parsed.diff_previous,
                };
                page_value_response(id, driver.page_snapshot(req).await, &token, None)
            }
            TOOL_PAGE_MARKDOWN => {
                let parsed: McpPageMarkdownArgs = match serde_json::from_value(args) {
                    Ok(a) => a,
                    Err(err) => {
                        return jsonrpc_error(
                            id,
                            ERR_INVALID_PARAMS,
                            &format!("invalid page_markdown arguments: {err}"),
                        );
                    }
                };
                let ep = match self
                    .resolve_page_endpoint(
                        &id,
                        driver,
                        parsed.session_id,
                        parsed.cdp_socket,
                        parsed.session_token,
                        tracker,
                    )
                    .await
                {
                    Ok(ep) => ep,
                    Err(resp) => return resp,
                };
                let token = ep.session_token.clone();
                let req = PageMarkdownRequest {
                    cdp_socket: ep.cdp_socket,
                    session_token: ep.session_token,
                    include_chrome: parsed.include_chrome,
                    main_content_only: parsed.main_content_only,
                    selector: parsed.selector,
                    max_chars: parsed.max_chars,
                };
                page_value_response(id, driver.page_markdown(req).await, &token, None)
            }
            TOOL_PAGE_CLEAN_HTML => {
                let parsed: McpPageCleanHtmlArgs = match serde_json::from_value(args) {
                    Ok(a) => a,
                    Err(err) => {
                        return jsonrpc_error(
                            id,
                            ERR_INVALID_PARAMS,
                            &format!("invalid page_clean_html arguments: {err}"),
                        );
                    }
                };
                let ep = match self
                    .resolve_page_endpoint(
                        &id,
                        driver,
                        parsed.session_id,
                        parsed.cdp_socket,
                        parsed.session_token,
                        tracker,
                    )
                    .await
                {
                    Ok(ep) => ep,
                    Err(resp) => return resp,
                };
                let token = ep.session_token.clone();
                let req = PageCleanHtmlRequest {
                    cdp_socket: ep.cdp_socket,
                    session_token: ep.session_token,
                    selector: parsed.selector,
                    pierce_shadow_dom: parsed.pierce_shadow_dom,
                    max_chars: parsed.max_chars,
                };
                page_value_response(id, driver.page_clean_html(req).await, &token, None)
            }
            TOOL_PAGE_SCREENSHOT => {
                let parsed: McpPageScreenshotArgs = match serde_json::from_value(args) {
                    Ok(a) => a,
                    Err(err) => {
                        return jsonrpc_error(
                            id,
                            ERR_INVALID_PARAMS,
                            &format!("invalid page_screenshot arguments: {err}"),
                        );
                    }
                };
                let ep = match self
                    .resolve_page_endpoint(
                        &id,
                        driver,
                        parsed.session_id,
                        parsed.cdp_socket,
                        parsed.session_token,
                        tracker,
                    )
                    .await
                {
                    Ok(ep) => ep,
                    Err(resp) => return resp,
                };
                let token = ep.session_token.clone();
                let req = PageScreenshotRequest {
                    cdp_socket: ep.cdp_socket,
                    session_token: ep.session_token,
                    format: parsed.format,
                    quality: parsed.quality,
                    full_page: parsed.full_page,
                    with_accessibility_labels: parsed.with_accessibility_labels,
                    max_labels: parsed.max_labels,
                    viewport: parsed.viewport,
                    clip: parsed.clip,
                    output_path: parsed.output_path,
                };
                page_screenshot_response(id, driver.page_screenshot(req).await, &token)
            }
            TOOL_PAGE_CLICK => {
                let parsed: McpPageClickArgs = match serde_json::from_value(args) {
                    Ok(a) => a,
                    Err(err) => {
                        return jsonrpc_error(
                            id,
                            ERR_INVALID_PARAMS,
                            &format!("invalid page_click arguments: {err}"),
                        );
                    }
                };
                if let Err(msg) = validate_ref_or_selector(&parsed.ref_id, &parsed.selector) {
                    return jsonrpc_error(id, ERR_INVALID_PARAMS, msg);
                }
                let ep = match self
                    .resolve_page_endpoint(
                        &id,
                        driver,
                        parsed.session_id,
                        parsed.cdp_socket,
                        parsed.session_token,
                        tracker,
                    )
                    .await
                {
                    Ok(ep) => ep,
                    Err(resp) => return resp,
                };
                let token = ep.session_token.clone();
                let req = PageClickRequest {
                    cdp_socket: ep.cdp_socket,
                    session_token: ep.session_token,
                    ref_id: parsed.ref_id,
                    selector: parsed.selector,
                };
                page_value_response(id, driver.page_click(req).await, &token, None)
            }
            TOOL_PAGE_FILL => {
                let parsed: McpPageFillArgs = match serde_json::from_value(args) {
                    Ok(a) => a,
                    Err(err) => {
                        return jsonrpc_error(
                            id,
                            ERR_INVALID_PARAMS,
                            &format!("invalid page_fill arguments: {err}"),
                        );
                    }
                };
                if let Err(msg) = validate_ref_or_selector(&parsed.ref_id, &parsed.selector) {
                    return jsonrpc_error(id, ERR_INVALID_PARAMS, msg);
                }
                let ep = match self
                    .resolve_page_endpoint(
                        &id,
                        driver,
                        parsed.session_id,
                        parsed.cdp_socket,
                        parsed.session_token,
                        tracker,
                    )
                    .await
                {
                    Ok(ep) => ep,
                    Err(resp) => return resp,
                };
                let token = ep.session_token.clone();
                let secret_guard = parsed.value.clone();
                let req = PageFillRequest {
                    cdp_socket: ep.cdp_socket,
                    session_token: ep.session_token,
                    ref_id: parsed.ref_id,
                    selector: parsed.selector,
                    value: parsed.value,
                };
                page_value_response(
                    id,
                    driver.page_fill(req).await,
                    &token,
                    Some(secret_guard.as_str()),
                )
            }
            TOOL_PAGE_SELECT => {
                let parsed: McpPageSelectArgs = match serde_json::from_value(args) {
                    Ok(a) => a,
                    Err(err) => {
                        return jsonrpc_error(
                            id,
                            ERR_INVALID_PARAMS,
                            &format!("invalid page_select arguments: {err}"),
                        );
                    }
                };
                if let Err(msg) = validate_ref_or_selector(&parsed.ref_id, &parsed.selector) {
                    return jsonrpc_error(id, ERR_INVALID_PARAMS, msg);
                }
                let ep = match self
                    .resolve_page_endpoint(
                        &id,
                        driver,
                        parsed.session_id,
                        parsed.cdp_socket,
                        parsed.session_token,
                        tracker,
                    )
                    .await
                {
                    Ok(ep) => ep,
                    Err(resp) => return resp,
                };
                let token = ep.session_token.clone();
                let req = PageSelectRequest {
                    cdp_socket: ep.cdp_socket,
                    session_token: ep.session_token,
                    ref_id: parsed.ref_id,
                    selector: parsed.selector,
                    value: parsed.value,
                };
                page_value_response(id, driver.page_select(req).await, &token, None)
            }
            TOOL_PAGE_PRESS => {
                let parsed: McpPagePressArgs = match serde_json::from_value(args) {
                    Ok(a) => a,
                    Err(err) => {
                        return jsonrpc_error(
                            id,
                            ERR_INVALID_PARAMS,
                            &format!("invalid page_press arguments: {err}"),
                        );
                    }
                };
                if parsed.key.trim().is_empty() {
                    return jsonrpc_error(
                        id,
                        ERR_INVALID_PARAMS,
                        "page_press requires non-empty key",
                    );
                }
                let ep = match self
                    .resolve_page_endpoint(
                        &id,
                        driver,
                        parsed.session_id,
                        parsed.cdp_socket,
                        parsed.session_token,
                        tracker,
                    )
                    .await
                {
                    Ok(ep) => ep,
                    Err(resp) => return resp,
                };
                let token = ep.session_token.clone();
                let req = PagePressRequest {
                    cdp_socket: ep.cdp_socket,
                    session_token: ep.session_token,
                    key: parsed.key,
                };
                page_value_response(id, driver.page_press(req).await, &token, None)
            }
            TOOL_PAGE_INSPECT => {
                let parsed: McpPageInspectArgs = match serde_json::from_value(args) {
                    Ok(a) => a,
                    Err(err) => {
                        return jsonrpc_error(
                            id,
                            ERR_INVALID_PARAMS,
                            &format!("invalid page_inspect arguments: {err}"),
                        );
                    }
                };
                if let Err(msg) = validate_ref_or_selector(&parsed.ref_id, &parsed.selector) {
                    return jsonrpc_error(id, ERR_INVALID_PARAMS, msg);
                }
                let ep = match self
                    .resolve_page_endpoint(
                        &id,
                        driver,
                        parsed.session_id,
                        parsed.cdp_socket,
                        parsed.session_token,
                        tracker,
                    )
                    .await
                {
                    Ok(ep) => ep,
                    Err(resp) => return resp,
                };
                let token = ep.session_token.clone();
                let req = PageInspectRequest {
                    cdp_socket: ep.cdp_socket,
                    session_token: ep.session_token,
                    ref_id: parsed.ref_id,
                    selector: parsed.selector,
                };
                page_value_response(id, driver.page_inspect(req).await, &token, None)
            }
            TOOL_PAGE_LOGS => {
                let parsed: McpPageLogsArgs = match serde_json::from_value(args) {
                    Ok(a) => a,
                    Err(err) => {
                        return jsonrpc_error(
                            id,
                            ERR_INVALID_PARAMS,
                            &format!("invalid page_logs arguments: {err}"),
                        );
                    }
                };
                let ep = match self
                    .resolve_page_endpoint(
                        &id,
                        driver,
                        parsed.session_id,
                        parsed.cdp_socket,
                        parsed.session_token,
                        tracker,
                    )
                    .await
                {
                    Ok(ep) => ep,
                    Err(resp) => return resp,
                };
                let token = ep.session_token.clone();
                let req = PageLogsRequest {
                    cdp_socket: ep.cdp_socket,
                    session_token: ep.session_token,
                    limit: parsed.limit,
                    level: parsed.level,
                    source: parsed.source,
                    search: parsed.search,
                    since_ms: parsed.since_ms,
                    fold_consecutive: parsed.fold_consecutive,
                };
                page_value_response(id, driver.page_logs(req).await, &token, None)
            }
            other => jsonrpc_error(
                id,
                ERR_INVALID_PARAMS,
                &format!("unknown MCP page tool: {other}"),
            ),
        }
    }

    fn resolve_caller(
        &self,
        id: &Value,
        tool: &str,
        requested: Option<TaskIdentity>,
    ) -> Result<TaskIdentity, Value> {
        if self.enforce_default_caller {
            let Some(enforced) = self.default_caller.clone() else {
                return Err(jsonrpc_error(
                    id.clone(),
                    ERR_INVALID_PARAMS,
                    &format!("{tool} requires caller TaskIdentity"),
                ));
            };
            if let Some(requested) = requested
                && requested != enforced
            {
                return Err(tool_outcome_response::<OpenedSession>(
                    id.clone(),
                    Err(ClientError::Refused(Refusal::UnauthorizedCaller {
                        reason: "mcp_caller_mismatch".to_owned(),
                    })),
                ));
            }
            Ok(enforced)
        } else {
            requested
                .or_else(|| self.default_caller.clone())
                .ok_or_else(|| {
                    jsonrpc_error(
                        id.clone(),
                        ERR_INVALID_PARAMS,
                        &format!("{tool} requires caller TaskIdentity"),
                    )
                })
        }
    }

    fn tool_definitions(&self) -> Vec<Value> {
        let target_schema = target_ref_schema();
        let caller_schema = task_identity_schema();
        let session_new_required = if self.default_caller.is_some() {
            json!(["target", "session_label"])
        } else {
            json!(["target", "caller", "session_label"])
        };

        let mut tools = vec![
            json!({
                "name": TOOL_TARGETS_LIST,
                "description": "List known local and fleet browser profile targets with live or offline diagnostics.",
                "inputSchema": {
                    "type": "object",
                    "properties": {},
                    "additionalProperties": false
                }
            }),
            json!({
                "name": TOOL_STATUS,
                "description": "Query daemon or hub router health and target status, optionally filtered to one target.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "target": target_schema
                    },
                    "additionalProperties": false
                }
            }),
            json!({
                "name": TOOL_SESSION_NEW,
                "description": "Open an isolated agent tab-group session on an explicit (device, browser, profile) target.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "target": target_ref_schema(),
                        "caller": caller_schema,
                        "session_label": { "type": "string", "minLength": 1 }
                    },
                    "required": session_new_required,
                    "additionalProperties": false
                }
            }),
            json!({
                "name": TOOL_SESSION_CLOSE,
                "description": "Close an active agent session and verify live tab removal.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "target": target_ref_schema(),
                        "session_id": { "type": "string", "minLength": 1 },
                        "recovery_digest": { "type": "string", "minLength": 1 },
                        "keep_tabs": { "type": "boolean" }
                    },
                    "required": ["target", "session_id", "recovery_digest"],
                    "additionalProperties": false
                }
            }),
            json!({
                "name": TOOL_SESSION_LOGIN,
                "description": "Execute a secret-isolated, extension-mediated native-autofill login on an owned isolated tab-group session.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "target": target_ref_schema(),
                        "caller": task_identity_schema(),
                        "session_id": { "type": "string", "minLength": 1 },
                        "recovery_digest": { "type": "string", "minLength": 64, "maxLength": 64 },
                        "allowed_origin": { "type": "string", "minLength": 1 },
                        "allowed_auth_origins": {
                            "type": "array",
                            "maxItems": 4,
                            "items": { "type": "string", "minLength": 1 }
                        },
                        "login_url": { "type": "string", "minLength": 1 },
                        "authenticated_url_prefix": { "type": "string", "minLength": 1 },
                        "tab_id": { "type": "integer", "minimum": 1 },
                        "account_hint": { "type": "string", "minLength": 1, "maxLength": 128 },
                        "purpose": { "type": "string", "minLength": 1, "maxLength": 120 },
                        "allowed_routine_consents": {
                            "type": "array",
                            "maxItems": 4,
                            "items": {
                                "type": "object",
                                "properties": {
                                    "origin": { "type": "string", "minLength": 1 },
                                    "scope": { "type": "string", "minLength": 1, "maxLength": 64 },
                                    "expected_prompt_text": { "type": "string", "minLength": 1, "maxLength": 120 },
                                    "button_label": { "type": "string", "minLength": 1, "maxLength": 64 },
                                    "decision": { "type": "string", "enum": ["allow", "dismiss"] }
                                },
                                "required": ["origin", "scope", "expected_prompt_text", "button_label", "decision"],
                                "additionalProperties": false
                            }
                        },
                        "timeout_ms": { "type": "integer", "minimum": 1000, "maximum": 60000 }
                    },
                    "required": if self.default_caller.is_some() {
                        json!(["target", "session_id", "recovery_digest", "allowed_origin", "login_url", "authenticated_url_prefix", "purpose"])
                    } else {
                        json!(["target", "caller", "session_id", "recovery_digest", "allowed_origin", "login_url", "authenticated_url_prefix", "purpose"])
                    },
                    "additionalProperties": false
                }
            }),
        ];
        if self.allow_revoke {
            tools.push(json!({
                "name": TOOL_REVOKE,
                "description": "Immediately revoke active agent sessions on a target device or profile.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "target": target_ref_schema(),
                        "reason": { "type": "string", "minLength": 1 }
                    },
                    "required": ["target", "reason"],
                    "additionalProperties": false
                }
            }));
        }
        if self.allow_owner_tabs {
            let owner_tab_attach_required = if self.default_caller.is_some() {
                json!(["target", "allowed_origin", "purpose"])
            } else {
                json!(["target", "caller", "allowed_origin", "purpose"])
            };
            let owner_tab_detach_required = if self.default_caller.is_some() {
                json!(["target", "lease_id", "recovery_digest"])
            } else {
                json!(["target", "caller", "lease_id", "recovery_digest"])
            };
            let owner_tab_audit_required = if self.default_caller.is_some() {
                json!(["target"])
            } else {
                json!(["target", "caller"])
            };
            tools.push(json!({
                "name": TOOL_OWNER_TAB_ATTACH,
                "description": "Borrow a single existing owner tab matching a narrow origin/prefix selector (detach-only, never closed).",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "target": target_ref_schema(),
                        "caller": task_identity_schema(),
                        "allowed_origin": { "type": "string", "minLength": 1 },
                        "url_prefix": { "type": "string", "minLength": 1 },
                        "tab_id": { "type": "integer", "minimum": 1 },
                        "purpose": { "type": "string", "minLength": 1, "maxLength": 120 },
                        "lease_ttl_secs": { "type": "integer", "minimum": 1, "maximum": 900 }
                    },
                    "required": owner_tab_attach_required,
                    "additionalProperties": false
                }
            }));
            tools.push(json!({
                "name": TOOL_OWNER_TAB_DETACH,
                "description": "Detach chrome.debugger from a borrowed owner tab and end its lease without closing the tab.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "target": target_ref_schema(),
                        "caller": task_identity_schema(),
                        "lease_id": { "type": "string", "minLength": 1 },
                        "recovery_digest": { "type": "string", "minLength": 1 },
                        "reason": { "type": "string", "minLength": 1 }
                    },
                    "required": owner_tab_detach_required,
                    "additionalProperties": false
                }
            }));
            tools.push(json!({
                "name": TOOL_OWNER_TAB_AUDIT,
                "description": "Query bounded metadata-only audit entries for task-scoped owner-tab borrows.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "target": target_ref_schema(),
                        "caller": task_identity_schema(),
                        "limit": { "type": "integer", "minimum": 1 }
                    },
                    "required": owner_tab_audit_required,
                    "additionalProperties": false
                }
            }));
        }
        if self.page_driver.is_some() {
            tools.extend(page_tool_definitions());
        }
        tools
    }
}

fn page_tool_definitions() -> Vec<Value> {
    let endpoint_props = |extra: serde_json::Map<String, Value>| -> Value {
        let mut props = serde_json::Map::new();
        props.insert(
            "session_id".to_owned(),
            json!({ "type": "string", "minLength": 1, "description": "Session or lease ID previously opened on this MCP connection." }),
        );
        props.insert(
            "cdp_socket".to_owned(),
            json!({ "type": "string", "minLength": 1, "description": "Explicit private AF_UNIX CDP socket path (paired with session_token)." }),
        );
        props.insert(
            "session_token".to_owned(),
            json!({ "type": "string", "minLength": 1, "description": "Explicit ephemeral CDP session bearer token (never logged or returned)." }),
        );
        for (k, v) in extra {
            props.insert(k, v);
        }
        Value::Object(props)
    };

    let map_from = |value: Value| -> serde_json::Map<String, Value> {
        match value {
            Value::Object(map) => map,
            _ => serde_json::Map::new(),
        }
    };

    vec![
        json!({
            "name": TOOL_PAGE_NAVIGATE,
            "description": "Navigate the session page to an HTTP(S) URL (enforcing restricted-scheme and protected-domain checks) and wait for load and network-idle settle.",
            "inputSchema": {
                "type": "object",
                "properties": endpoint_props(map_from(json!({
                    "url": { "type": "string", "minLength": 1 },
                    "timeout_ms": { "type": "integer", "minimum": 50 },
                    "network_idle_ms": { "type": "integer", "minimum": 0 },
                    "wait_until_load": { "type": "boolean" }
                }))),
                "required": ["url"],
                "additionalProperties": false
            }
        }),
        json!({
            "name": TOOL_PAGE_SNAPSHOT,
            "description": "Capture a compact accessibility tree snapshot with deterministic e1..eN refs, Shadow DOM and iframe stitching, optional search, and line-level smart diffing.",
            "inputSchema": {
                "type": "object",
                "properties": endpoint_props(map_from(json!({
                    "outline": { "type": "boolean" },
                    "interactive_only": { "type": "boolean" },
                    "search": { "type": "string" },
                    "context_lines": { "type": "integer", "minimum": 0 },
                    "max_depth": { "type": "integer", "minimum": 1 },
                    "diff_previous": { "type": "boolean" }
                }))),
                "additionalProperties": false
            }
        }),
        json!({
            "name": TOOL_PAGE_MARKDOWN,
            "description": "Extract clean GitHub-Flavored Markdown (tables, headings, fenced code, resolved links, EN/RU/KK Unicode) while stripping navigation chrome and never reading password values.",
            "inputSchema": {
                "type": "object",
                "properties": endpoint_props(map_from(json!({
                    "include_chrome": { "type": "boolean" },
                    "main_content_only": { "type": "boolean" },
                    "selector": { "type": "string", "minLength": 1 },
                    "max_chars": { "type": "integer", "minimum": 1 }
                }))),
                "additionalProperties": false
            }
        }),
        json!({
            "name": TOOL_PAGE_CLEAN_HTML,
            "description": "Extract bloat-stripped semantic HTML with optional Shadow DOM piercing and zero password/secret values.",
            "inputSchema": {
                "type": "object",
                "properties": endpoint_props(map_from(json!({
                    "selector": { "type": "string", "minLength": 1 },
                    "pierce_shadow_dom": { "type": "boolean" },
                    "max_chars": { "type": "integer", "minimum": 1 }
                }))),
                "additionalProperties": false
            }
        }),
        json!({
            "name": TOOL_PAGE_SCREENSHOT,
            "description": "Capture a clean or CSP-safe accessibility-labeled screenshot with optional DPR/viewport override (restored automatically) and optional private 0600 file output.",
            "inputSchema": {
                "type": "object",
                "properties": endpoint_props(map_from(json!({
                    "format": { "type": "string", "enum": ["png", "jpeg", "webp"] },
                    "quality": { "type": "integer", "minimum": 0, "maximum": 100 },
                    "full_page": { "type": "boolean" },
                    "with_accessibility_labels": { "type": "boolean" },
                    "max_labels": { "type": "integer", "minimum": 1 },
                    "viewport": {
                        "type": "object",
                        "properties": {
                            "width": { "type": "integer", "minimum": 1 },
                            "height": { "type": "integer", "minimum": 1 },
                            "dpr": { "type": "number", "exclusiveMinimum": 0 },
                            "mobile": { "type": "boolean" }
                        },
                        "required": ["width", "height", "dpr"],
                        "additionalProperties": false
                    },
                    "clip": {
                        "type": "object",
                        "properties": {
                            "x": { "type": "number" },
                            "y": { "type": "number" },
                            "width": { "type": "number", "exclusiveMinimum": 0 },
                            "height": { "type": "number", "exclusiveMinimum": 0 }
                        },
                        "required": ["x", "y", "width", "height"],
                        "additionalProperties": false
                    },
                    "output_path": { "type": "string", "minLength": 1 }
                }))),
                "additionalProperties": false
            }
        }),
        json!({
            "name": TOOL_PAGE_CLICK,
            "description": "Click an element identified by a cached snapshot ref_id (e.g. e3) or CSS selector.",
            "inputSchema": {
                "type": "object",
                "properties": endpoint_props(map_from(json!({
                    "ref_id": { "type": "string", "minLength": 1 },
                    "selector": { "type": "string", "minLength": 1 }
                }))),
                "additionalProperties": false
            }
        }),
        json!({
            "name": TOOL_PAGE_FILL,
            "description": "Fill a non-secret input identified by snapshot ref_id or CSS selector. Fails closed on password/OTP/secret inputs (use session_login for blind credentials) and never echoes the value.",
            "inputSchema": {
                "type": "object",
                "properties": endpoint_props(map_from(json!({
                    "ref_id": { "type": "string", "minLength": 1 },
                    "selector": { "type": "string", "minLength": 1 },
                    "value": { "type": "string" }
                }))),
                "required": ["value"],
                "additionalProperties": false
            }
        }),
        json!({
            "name": TOOL_PAGE_SELECT,
            "description": "Select an <option> by value or visible label on a <select> element identified by snapshot ref_id or CSS selector.",
            "inputSchema": {
                "type": "object",
                "properties": endpoint_props(map_from(json!({
                    "ref_id": { "type": "string", "minLength": 1 },
                    "selector": { "type": "string", "minLength": 1 },
                    "value": { "type": "string" }
                }))),
                "required": ["value"],
                "additionalProperties": false
            }
        }),
        json!({
            "name": TOOL_PAGE_PRESS,
            "description": "Dispatch a trusted keyboard key press or modifier chord (e.g. Enter, Tab, Control+a) on the active tab.",
            "inputSchema": {
                "type": "object",
                "properties": endpoint_props(map_from(json!({
                    "key": { "type": "string", "minLength": 1 }
                }))),
                "required": ["key"],
                "additionalProperties": false
            }
        }),
        json!({
            "name": TOOL_PAGE_INSPECT,
            "description": "Inspect layout bounds, ancestor clipping, scroll overflow, computed styles, ARIA attributes, and safe form-control state (omitting password values).",
            "inputSchema": {
                "type": "object",
                "properties": endpoint_props(map_from(json!({
                    "ref_id": { "type": "string", "minLength": 1 },
                    "selector": { "type": "string", "minLength": 1 }
                }))),
                "additionalProperties": false
            }
        }),
        json!({
            "name": TOOL_PAGE_LOGS,
            "description": "Query filtered, optionally consecutive-folded, secret-scrubbed console, uncaught pageerror, and failed network logs.",
            "inputSchema": {
                "type": "object",
                "properties": endpoint_props(map_from(json!({
                    "limit": { "type": "integer", "minimum": 1 },
                    "level": {
                        "oneOf": [
                            { "type": "string", "enum": ["debug", "log", "info", "warn", "error"] },
                            {
                                "type": "array",
                                "items": { "type": "string", "enum": ["debug", "log", "info", "warn", "error"] }
                            }
                        ]
                    },
                    "source": {
                        "oneOf": [
                            { "type": "string", "enum": ["console", "pageerror", "network"] },
                            {
                                "type": "array",
                                "items": { "type": "string", "enum": ["console", "pageerror", "network"] }
                            }
                        ]
                    },
                    "search": { "type": "string" },
                    "since_ms": { "type": "integer", "minimum": 0 },
                    "fold_consecutive": { "type": "boolean" }
                }))),
                "additionalProperties": false
            }
        }),
    ]
}

fn validate_ref_or_selector(
    ref_id: &Option<String>,
    selector: &Option<String>,
) -> Result<(), &'static str> {
    let has_ref = ref_id.as_deref().is_some_and(|s| !s.trim().is_empty());
    let has_sel = selector.as_deref().is_some_and(|s| !s.trim().is_empty());
    match (has_ref, has_sel) {
        (true, false) | (false, true) => Ok(()),
        (true, true) => Err("specify either ref_id or selector, not both"),
        (false, false) => Err("specify either ref_id or selector"),
    }
}

fn scrub_secret_str(input: &str, token: Option<&str>, secret: Option<&str>) -> String {
    let mut out = input.to_owned();
    if let Some(tok) = token
        && !tok.is_empty()
    {
        out = out.replace(tok, "[REDACTED_SESSION_TOKEN]");
    }
    if let Some(sec) = secret
        && !sec.is_empty()
    {
        out = out.replace(sec, "[REDACTED]");
    }
    out
}

fn scrub_secret_value(value: &mut Value, token: Option<&str>, secret: Option<&str>) {
    match value {
        Value::String(s) => {
            *s = scrub_secret_str(s, token, secret);
        }
        Value::Array(items) => {
            for item in items {
                scrub_secret_value(item, token, secret);
            }
        }
        Value::Object(map) => {
            for val in map.values_mut() {
                scrub_secret_value(val, token, secret);
            }
        }
        _ => {}
    }
}

fn page_error_response(
    id: Value,
    err: PageDriverError,
    token: Option<&str>,
    secret: Option<&str>,
) -> Value {
    match err {
        PageDriverError::Refused(refusal) => {
            let code = refusal_code(&refusal);
            let mut structured = json!({
                "refusal_code": code,
                "refusal": refusal,
                "message": scrub_secret_str(&refusal.to_string(), token, secret)
            });
            scrub_secret_value(&mut structured, token, secret);
            let text = serde_json::to_string(&structured).unwrap_or_else(|_| code.to_owned());
            jsonrpc_result(
                id,
                json!({
                    "content": [ToolTextContent { kind: "text", text }],
                    "structuredContent": structured,
                    "isError": true
                }),
            )
        }
        PageDriverError::PasswordFillRefused => {
            let msg = PageDriverError::PasswordFillRefused.to_string();
            let structured = json!({
                "error_code": "password_fill_refused",
                "error": msg
            });
            let text = serde_json::to_string(&structured).unwrap_or(msg);
            jsonrpc_result(
                id,
                json!({
                    "content": [ToolTextContent { kind: "text", text }],
                    "structuredContent": structured,
                    "isError": true
                }),
            )
        }
        PageDriverError::InvalidInput(msg) => {
            let safe = scrub_secret_str(&msg, token, secret);
            let structured = json!({
                "error_code": "invalid_input",
                "error": safe
            });
            let text = serde_json::to_string(&structured).unwrap_or(safe);
            jsonrpc_result(
                id,
                json!({
                    "content": [ToolTextContent { kind: "text", text }],
                    "structuredContent": structured,
                    "isError": true
                }),
            )
        }
        PageDriverError::TargetNotFound(msg) => {
            let safe = scrub_secret_str(&msg, token, secret);
            let structured = json!({
                "error_code": "target_not_found",
                "error": safe
            });
            let text = serde_json::to_string(&structured).unwrap_or(safe);
            jsonrpc_result(
                id,
                json!({
                    "content": [ToolTextContent { kind: "text", text }],
                    "structuredContent": structured,
                    "isError": true
                }),
            )
        }
        PageDriverError::Timeout {
            operation,
            timeout_ms,
        } => {
            let safe_op = scrub_secret_str(&operation, token, secret);
            let msg = format!("page operation {safe_op} timed out after {timeout_ms}ms");
            let structured = json!({
                "error_code": "timeout",
                "operation": safe_op,
                "timeout_ms": timeout_ms,
                "error": msg
            });
            let text = serde_json::to_string(&structured).unwrap_or(msg);
            jsonrpc_result(
                id,
                json!({
                    "content": [ToolTextContent { kind: "text", text }],
                    "structuredContent": structured,
                    "isError": true
                }),
            )
        }
        PageDriverError::Driver(msg) => {
            let safe = scrub_secret_str(&msg, token, secret);
            let structured = json!({
                "error_code": "page_driver_error",
                "error": safe
            });
            let text = serde_json::to_string(&structured).unwrap_or(safe);
            jsonrpc_result(
                id,
                json!({
                    "content": [ToolTextContent { kind: "text", text }],
                    "structuredContent": structured,
                    "isError": true
                }),
            )
        }
    }
}

fn page_value_response(
    id: Value,
    result: Result<Value, PageDriverError>,
    token: &str,
    secret: Option<&str>,
) -> Value {
    match result {
        Ok(mut structured) => {
            scrub_secret_value(&mut structured, Some(token), secret);
            match serde_json::to_string(&structured) {
                Ok(text) => jsonrpc_result(
                    id,
                    json!({
                        "content": [ToolTextContent { kind: "text", text }],
                        "structuredContent": structured,
                        "isError": false
                    }),
                ),
                Err(err) => jsonrpc_error(
                    id,
                    ERR_INTERNAL,
                    &format!("failed to serialize page tool response: {err}"),
                ),
            }
        }
        Err(err) => page_error_response(id, err, Some(token), secret),
    }
}

fn page_screenshot_response(
    id: Value,
    result: Result<PageScreenshotOutput, PageDriverError>,
    token: &str,
) -> Value {
    match result {
        Ok(output) => {
            let mut structured = match serde_json::to_value(&output) {
                Ok(val) => val,
                Err(err) => {
                    return jsonrpc_error(
                        id,
                        ERR_INTERNAL,
                        &format!("failed to encode page_screenshot response: {err}"),
                    );
                }
            };
            scrub_secret_value(&mut structured, Some(token), None);
            let content = if let Some(base64_data) = output.base64 {
                let mut summary = structured.clone();
                if let Value::Object(ref mut map) = summary {
                    map.remove("base64");
                }
                let text = serde_json::to_string(&summary).unwrap_or_else(|_| "{}".to_owned());
                json!([
                    ToolImageContent {
                        kind: "image",
                        data: base64_data,
                        mime_type: output.mime_type,
                    },
                    ToolTextContent { kind: "text", text },
                ])
            } else {
                let text = serde_json::to_string(&structured).unwrap_or_else(|_| "{}".to_owned());
                json!([ToolTextContent { kind: "text", text }])
            };
            jsonrpc_result(
                id,
                json!({
                    "content": content,
                    "structuredContent": structured,
                    "isError": false
                }),
            )
        }
        Err(err) => page_error_response(id, err, Some(token), None),
    }
}

fn target_ref_schema() -> Value {
    json!({
        "type": "object",
        "properties": {
            "device": { "type": "string", "minLength": 1 },
            "browser": {
                "type": "string",
                "enum": [
                    "chrome-beta",
                    "chrome",
                    "chrome-dev",
                    "chrome-canary",
                    "chrome-for-testing",
                    "chromium",
                    "edge",
                    "brave"
                ]
            },
            "profile": { "type": "string", "minLength": 1 }
        },
        "required": ["device", "browser", "profile"],
        "additionalProperties": false
    })
}

fn task_identity_schema() -> Value {
    json!({
        "type": "object",
        "properties": {
            "caller_device": { "type": "string", "minLength": 1 },
            "agent_id": { "type": "string", "minLength": 1 },
            "task_id": { "type": "string", "minLength": 1 },
            "scoped_ci_task": { "type": "boolean" }
        },
        "required": ["caller_device", "agent_id", "task_id"],
        "additionalProperties": false
    })
}

fn tool_outcome_response<T: Serialize>(id: Value, result: Result<T, ClientError>) -> Value {
    match result {
        Ok(value) => match serde_json::to_value(&value) {
            Ok(structured) => match serde_json::to_string(&structured) {
                Ok(text) => jsonrpc_result(
                    id,
                    json!({
                        "content": [ToolTextContent { kind: "text", text }],
                        "structuredContent": structured,
                        "isError": false
                    }),
                ),
                Err(err) => jsonrpc_error(
                    id,
                    ERR_INTERNAL,
                    &format!("failed to serialize tool response: {err}"),
                ),
            },
            Err(err) => jsonrpc_error(
                id,
                ERR_INTERNAL,
                &format!("failed to encode tool response: {err}"),
            ),
        },
        Err(ClientError::Refused(refusal)) => {
            let code = refusal_code(&refusal);
            let structured = json!({
                "refusal_code": code,
                "refusal": refusal,
                "message": refusal.to_string()
            });
            let text = serde_json::to_string(&structured).unwrap_or_else(|_| code.to_owned());
            jsonrpc_result(
                id,
                json!({
                    "content": [ToolTextContent { kind: "text", text }],
                    "structuredContent": structured,
                    "isError": true
                }),
            )
        }
        Err(err) => {
            let structured = json!({
                "error": err.to_string()
            });
            let text = serde_json::to_string(&structured).unwrap_or_else(|_| err.to_string());
            jsonrpc_result(
                id,
                json!({
                    "content": [ToolTextContent { kind: "text", text }],
                    "structuredContent": structured,
                    "isError": true
                }),
            )
        }
    }
}

fn jsonrpc_result(id: Value, result: Value) -> Value {
    json!({
        "jsonrpc": JSONRPC_VERSION,
        "id": id,
        "result": result
    })
}

fn jsonrpc_error(id: Value, code: i64, message: &str) -> Value {
    json!({
        "jsonrpc": JSONRPC_VERSION,
        "id": id,
        "error": {
            "code": code,
            "message": message
        }
    })
}

async fn read_bounded_line<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    limit: usize,
) -> Result<Option<String>, TransportError> {
    let mut buf = Vec::new();
    let mut total = 0usize;
    loop {
        let available = reader.fill_buf().await?;
        if available.is_empty() {
            if total == 0 {
                return Ok(None);
            }
            break;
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
    let line = String::from_utf8(buf).map_err(|err| {
        TransportError::InvalidConfig(format!("invalid UTF-8 on MCP stdio: {err}"))
    })?;
    Ok(Some(line))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        ClientFuture, OpenedSession, OwnerTabDetachedReport, RevokeReport, StatusResponse,
    };
    use oxi_browser_use_contract::{
        AuthorizedLoginOutcome, AuthorizedLoginReport, BrowserChannel, CleanupReport,
        OwnerTabAuditEntry, OwnerTabLease, PROTOCOL_VERSION, Refusal, TargetStatus,
    };

    struct MockClient;

    impl OxiBrowserUse for MockClient {
        fn status<'a>(
            &'a self,
            target: Option<TargetRef>,
        ) -> ClientFuture<'a, Result<StatusResponse, ClientError>> {
            Box::pin(async move {
                let target = target.unwrap_or(TargetRef {
                    device: "hub".to_owned(),
                    browser: BrowserChannel::ChromeBeta,
                    profile: "Default".to_owned(),
                });
                Ok(StatusResponse {
                    protocol_version: PROTOCOL_VERSION,
                    targets: vec![TargetStatus {
                        target,
                        ready: true,
                        active_sessions: 1,
                        owner_review_groups: 0,
                        state: "ready".to_owned(),
                    }],
                })
            })
        }

        fn list_targets<'a>(&'a self) -> ClientFuture<'a, Result<Vec<TargetStatus>, ClientError>> {
            Box::pin(async {
                Ok(vec![TargetStatus {
                    target: TargetRef {
                        device: "hub".to_owned(),
                        browser: BrowserChannel::ChromeBeta,
                        profile: "Default".to_owned(),
                    },
                    ready: true,
                    active_sessions: 0,
                    owner_review_groups: 0,
                    state: "ready".to_owned(),
                }])
            })
        }

        fn open_session<'a>(
            &'a self,
            _target: TargetRef,
            caller: TaskIdentity,
            _session_label: String,
        ) -> ClientFuture<'a, Result<OpenedSession, ClientError>> {
            Box::pin(async move {
                if caller.caller_device == "external-client" {
                    return Err(ClientError::Refused(Refusal::UnauthorizedCaller {
                        reason: "caller_host_not_owned".to_owned(),
                    }));
                }
                Ok(OpenedSession {
                    session_id: "sess-1".to_owned(),
                    recovery_digest: "a".repeat(64),
                })
            })
        }

        fn close_session<'a>(
            &'a self,
            _target: TargetRef,
            session_id: String,
            _recovery_digest: String,
            _keep_tabs: bool,
        ) -> ClientFuture<'a, Result<CleanupReport, ClientError>> {
            Box::pin(async move {
                Ok(CleanupReport {
                    session_id,
                    closed_tabs: 2,
                    surviving_tabs: 0,
                    preserved_tabs: 1,
                })
            })
        }

        fn revoke<'a>(
            &'a self,
            _target: TargetRef,
            _reason: String,
        ) -> ClientFuture<'a, Result<RevokeReport, ClientError>> {
            Box::pin(async {
                Ok(RevokeReport {
                    drained_sessions: 1,
                })
            })
        }

        fn attach_owner_tab<'a>(
            &'a self,
            request: OwnerTabRequest,
            _caller: TaskIdentity,
        ) -> ClientFuture<'a, Result<OwnerTabLease, ClientError>> {
            Box::pin(async move {
                Ok(OwnerTabLease {
                    lease_id: "lease-1".to_owned(),
                    session_id: "sess-owner-1".to_owned(),
                    recovery_digest: "b".repeat(64),
                    tab_id: 42,
                    allowed_origin: request.allowed_origin,
                    url_prefix: request.url_prefix,
                    purpose: request.purpose,
                    task_id: request.task_id,
                    agent_id: request.agent_id,
                    granted_at_unix_ms: 1_000,
                    expires_at_unix_ms: 301_000,
                })
            })
        }

        fn detach_owner_tab<'a>(
            &'a self,
            _target: TargetRef,
            _caller: TaskIdentity,
            lease_id: String,
            _recovery_digest: String,
            reason: String,
        ) -> ClientFuture<'a, Result<OwnerTabDetachedReport, ClientError>> {
            Box::pin(async move {
                Ok(OwnerTabDetachedReport {
                    lease_id,
                    session_id: "sess-owner-1".to_owned(),
                    tab_id: 42,
                    tab_preserved: true,
                    reason,
                })
            })
        }

        fn owner_tab_audit<'a>(
            &'a self,
            _target: TargetRef,
            _caller: TaskIdentity,
            _limit: Option<u32>,
        ) -> ClientFuture<'a, Result<Vec<OwnerTabAuditEntry>, ClientError>> {
            Box::pin(async {
                Ok(vec![OwnerTabAuditEntry {
                    lease_id: "lease-1".to_owned(),
                    task_id: "bound-task".to_owned(),
                    agent_id: "bound-agent".to_owned(),
                    origin: "https://app.example".to_owned(),
                    purpose: "inspect".to_owned(),
                    granted_at: 1_000,
                    detached_at: Some(2_000),
                    reason: "normal".to_owned(),
                }])
            })
        }

        fn session_login<'a>(
            &'a self,
            request: AuthorizedLoginRequest,
            _caller: TaskIdentity,
        ) -> ClientFuture<'a, Result<AuthorizedLoginReport, ClientError>> {
            Box::pin(async move {
                request.validate()?;
                Ok(AuthorizedLoginReport {
                    session_id: request.session_id,
                    tab_id: request.tab_id.unwrap_or(11),
                    outcome: AuthorizedLoginOutcome::Authenticated,
                    handoff_reason: None,
                    final_origin: request.allowed_origin,
                    final_path: "/dashboard".to_owned(),
                    autofill_used: true,
                    consent_accepted: !request.allowed_routine_consents.is_empty(),
                    recovered_popup: false,
                    elapsed_ms: 45,
                    credential_source: None,
                    credential_id: None,
                })
            })
        }
    }

    #[tokio::test]
    async fn mcp_initialize_list_and_notification_handling() {
        let server = McpServer::new(MockClient);

        let init = server
            .handle_json_line(r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26"}}"#)
            .await
            .expect("initialize response");
        assert_eq!(init["result"]["protocolVersion"], "2025-03-26");

        let notif = server
            .handle_json_line(r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#)
            .await;
        assert!(notif.is_none());

        let tools = server
            .handle_json_line(r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#)
            .await
            .expect("tools list");
        let names: Vec<&str> = tools["result"]["tools"]
            .as_array()
            .expect("tools array")
            .iter()
            .filter_map(|t| t["name"].as_str())
            .collect();
        // Owner-tab tools are fail-closed (omitted) by default until explicitly enabled.
        assert_eq!(
            names,
            vec![
                "targets_list",
                "status",
                "session_new",
                "session_close",
                "session_login",
                "revoke",
            ]
        );

        // Direct calls to owner-tab tools fail closed with mcp_owner_tabs_disabled by default.
        for (req_id, payload) in [
            (
                3,
                r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"owner_tab_attach","arguments":{"target":{"device":"hub","browser":"chrome-beta","profile":"Default"},"caller":{"caller_device":"hub","agent_id":"a","task_id":"t","scoped_ci_task":false},"allowed_origin":"https://app.example","purpose":"inspect"}}}"#,
            ),
            (
                4,
                r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"owner_tab_detach","arguments":{"target":{"device":"hub","browser":"chrome-beta","profile":"Default"},"caller":{"caller_device":"hub","agent_id":"a","task_id":"t","scoped_ci_task":false},"lease_id":"lease-1","recovery_digest":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}}}"#,
            ),
            (
                5,
                r#"{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"owner_tab_audit","arguments":{"target":{"device":"hub","browser":"chrome-beta","profile":"Default"},"caller":{"caller_device":"hub","agent_id":"a","task_id":"t","scoped_ci_task":false}}}}"#,
            ),
        ] {
            let refused = server
                .handle_json_line(payload)
                .await
                .expect("owner tab refusal response");
            assert_eq!(refused["id"], req_id);
            assert_eq!(refused["result"]["isError"], true);
            assert_eq!(
                refused["result"]["structuredContent"]["refusal_code"],
                "unauthorized_caller"
            );
            assert_eq!(
                refused["result"]["structuredContent"]["refusal"]["reason"],
                "mcp_owner_tabs_disabled"
            );
        }
    }

    #[tokio::test]
    async fn mcp_restricts_revoke_and_enforces_bound_caller_when_configured() {
        let enforced = TaskIdentity {
            caller_device: "hub".to_owned(),
            agent_id: "bound-agent".to_owned(),
            task_id: "bound-task".to_owned(),
            scoped_ci_task: false,
        };
        let server = McpServer::new(MockClient)
            .with_enforced_caller(enforced)
            .with_allow_revoke(false)
            .with_allow_owner_tabs(true);

        let tools = server
            .handle_json_line(r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#)
            .await
            .expect("tools list");
        let names: Vec<&str> = tools["result"]["tools"]
            .as_array()
            .expect("tools array")
            .iter()
            .filter_map(|t| t["name"].as_str())
            .collect();
        assert!(!names.contains(&"revoke"));
        assert!(names.contains(&"owner_tab_attach"));
        assert!(names.contains(&"owner_tab_detach"));
        assert!(names.contains(&"owner_tab_audit"));

        let revoke_call = server
            .handle_json_line(
                r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"revoke","arguments":{"target":{"device":"hub","browser":"chrome-beta","profile":"Default"},"reason":"attempt"}}}"#,
            )
            .await
            .expect("revoke response");
        assert_eq!(revoke_call["result"]["isError"], true);
        assert_eq!(
            revoke_call["result"]["structuredContent"]["refusal_code"],
            "unauthorized_caller"
        );

        let spoof_call = server
            .handle_json_line(
                r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"session_new","arguments":{"target":{"device":"hub","browser":"chrome-beta","profile":"Default"},"caller":{"caller_device":"other-host","agent_id":"spoof","task_id":"t-1","scoped_ci_task":false},"session_label":"spoof"}}}"#,
            )
            .await
            .expect("spoof response");
        assert_eq!(spoof_call["result"]["isError"], true);
        assert_eq!(
            spoof_call["result"]["structuredContent"]["refusal_code"],
            "unauthorized_caller"
        );
        assert_eq!(
            spoof_call["result"]["structuredContent"]["refusal"]["reason"],
            "mcp_caller_mismatch"
        );

        let spoof_owner_tab = server
            .handle_json_line(
                r#"{"jsonrpc":"2.0","id":31,"method":"tools/call","params":{"name":"owner_tab_attach","arguments":{"target":{"device":"hub","browser":"chrome-beta","profile":"Default"},"caller":{"caller_device":"other-host","agent_id":"spoof","task_id":"t-1","scoped_ci_task":false},"allowed_origin":"https://app.example","purpose":"spoof"}}}"#,
            )
            .await
            .expect("spoof owner_tab response");
        assert_eq!(spoof_owner_tab["result"]["isError"], true);
        assert_eq!(
            spoof_owner_tab["result"]["structuredContent"]["refusal"]["reason"],
            "mcp_caller_mismatch"
        );

        let valid_call = server
            .handle_json_line(
                r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"session_new","arguments":{"target":{"device":"hub","browser":"chrome-beta","profile":"Default"},"session_label":"ok"}}}"#,
            )
            .await
            .expect("valid response");
        assert_eq!(valid_call["result"]["isError"], false);

        let attach_call = server
            .handle_json_line(
                r#"{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"owner_tab_attach","arguments":{"target":{"device":"hub","browser":"chrome-beta","profile":"Default"},"allowed_origin":"https://app.example","purpose":"inspect"}}}"#,
            )
            .await
            .expect("attach response");
        assert_eq!(attach_call["result"]["isError"], false);
        assert_eq!(
            attach_call["result"]["structuredContent"]["lease_id"],
            "lease-1"
        );

        let detach_call = server
            .handle_json_line(
                r#"{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"owner_tab_detach","arguments":{"target":{"device":"hub","browser":"chrome-beta","profile":"Default"},"lease_id":"lease-1","recovery_digest":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}}}"#,
            )
            .await
            .expect("detach response");
        assert_eq!(detach_call["result"]["isError"], false);
        assert_eq!(
            detach_call["result"]["structuredContent"]["tab_preserved"],
            true
        );

        let audit_call = server
            .handle_json_line(
                r#"{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"owner_tab_audit","arguments":{"target":{"device":"hub","browser":"chrome-beta","profile":"Default"}}}}"#,
            )
            .await
            .expect("audit response");
        assert_eq!(audit_call["result"]["isError"], false);
        assert_eq!(
            audit_call["result"]["structuredContent"]["entries"][0]["origin"],
            "https://app.example"
        );
    }

    #[derive(Default)]
    struct RecordingClientState {
        next_id: usize,
        closed: Vec<(String, bool)>,
        detached: Vec<(String, String)>,
        revoked: Vec<TargetRef>,
        hang_close: bool,
    }

    #[derive(Clone, Default)]
    struct RecordingClient {
        state: std::sync::Arc<Mutex<RecordingClientState>>,
    }

    impl OxiBrowserUse for RecordingClient {
        fn status<'a>(
            &'a self,
            _target: Option<TargetRef>,
        ) -> ClientFuture<'a, Result<StatusResponse, ClientError>> {
            Box::pin(async {
                Ok(StatusResponse {
                    protocol_version: PROTOCOL_VERSION,
                    targets: vec![],
                })
            })
        }

        fn list_targets<'a>(&'a self) -> ClientFuture<'a, Result<Vec<TargetStatus>, ClientError>> {
            Box::pin(async { Ok(vec![]) })
        }

        fn open_session<'a>(
            &'a self,
            _target: TargetRef,
            _caller: TaskIdentity,
            _session_label: String,
        ) -> ClientFuture<'a, Result<OpenedSession, ClientError>> {
            Box::pin(async {
                let mut st = self.state.lock().expect("lock");
                st.next_id += 1;
                let n = st.next_id;
                Ok(OpenedSession {
                    session_id: format!("sess-{n}"),
                    recovery_digest: format!("{n:0>64}"),
                })
            })
        }

        fn close_session<'a>(
            &'a self,
            _target: TargetRef,
            session_id: String,
            _recovery_digest: String,
            keep_tabs: bool,
        ) -> ClientFuture<'a, Result<CleanupReport, ClientError>> {
            Box::pin(async move {
                let hang = self.state.lock().expect("lock").hang_close;
                if hang {
                    tokio::time::sleep(Duration::from_secs(30)).await;
                }
                self.state
                    .lock()
                    .expect("lock")
                    .closed
                    .push((session_id.clone(), keep_tabs));
                Ok(CleanupReport {
                    session_id,
                    closed_tabs: usize::from(!keep_tabs),
                    surviving_tabs: 0,
                    preserved_tabs: usize::from(keep_tabs),
                })
            })
        }

        fn revoke<'a>(
            &'a self,
            target: TargetRef,
            _reason: String,
        ) -> ClientFuture<'a, Result<RevokeReport, ClientError>> {
            Box::pin(async move {
                self.state.lock().expect("lock").revoked.push(target);
                Ok(RevokeReport {
                    drained_sessions: 1,
                })
            })
        }

        fn attach_owner_tab<'a>(
            &'a self,
            request: OwnerTabRequest,
            _caller: TaskIdentity,
        ) -> ClientFuture<'a, Result<OwnerTabLease, ClientError>> {
            Box::pin(async move {
                let mut st = self.state.lock().expect("lock");
                st.next_id += 1;
                let n = st.next_id;
                Ok(OwnerTabLease {
                    lease_id: format!("lease-{n}"),
                    session_id: format!("sess-borrowed-{n}"),
                    recovery_digest: format!("{n:0>64}"),
                    tab_id: 42 + i64::try_from(n).expect("id"),
                    allowed_origin: request.allowed_origin,
                    url_prefix: request.url_prefix,
                    purpose: request.purpose,
                    task_id: request.task_id,
                    agent_id: request.agent_id,
                    granted_at_unix_ms: 1_000,
                    expires_at_unix_ms: 301_000,
                })
            })
        }

        fn detach_owner_tab<'a>(
            &'a self,
            _target: TargetRef,
            _caller: TaskIdentity,
            lease_id: String,
            _recovery_digest: String,
            reason: String,
        ) -> ClientFuture<'a, Result<OwnerTabDetachedReport, ClientError>> {
            Box::pin(async move {
                self.state
                    .lock()
                    .expect("lock")
                    .detached
                    .push((lease_id.clone(), reason.clone()));
                Ok(OwnerTabDetachedReport {
                    lease_id,
                    session_id: "sess-borrowed".to_owned(),
                    tab_id: 42,
                    tab_preserved: true,
                    reason,
                })
            })
        }

        fn owner_tab_audit<'a>(
            &'a self,
            _target: TargetRef,
            _caller: TaskIdentity,
            _limit: Option<u32>,
        ) -> ClientFuture<'a, Result<Vec<OwnerTabAuditEntry>, ClientError>> {
            Box::pin(async { Ok(vec![]) })
        }

        fn session_login<'a>(
            &'a self,
            request: AuthorizedLoginRequest,
            _caller: TaskIdentity,
        ) -> ClientFuture<'a, Result<AuthorizedLoginReport, ClientError>> {
            Box::pin(async move {
                Ok(AuthorizedLoginReport {
                    session_id: request.session_id,
                    tab_id: request.tab_id.unwrap_or(11),
                    outcome: AuthorizedLoginOutcome::Authenticated,
                    handoff_reason: None,
                    final_origin: request.allowed_origin,
                    final_path: "/dashboard".to_owned(),
                    autofill_used: true,
                    consent_accepted: false,
                    recovered_popup: false,
                    elapsed_ms: 25,
                    credential_source: None,
                    credential_id: None,
                })
            })
        }
    }

    #[tokio::test]
    async fn mcp_serve_io_cleans_up_tracked_sessions_and_leases_on_eof_while_respecting_keep_tabs_and_explicit_close()
     {
        let client = RecordingClient::default();
        let caller = TaskIdentity {
            caller_device: "hub".to_owned(),
            agent_id: "mcp-agent".to_owned(),
            task_id: "mcp-task".to_owned(),
            scoped_ci_task: false,
        };
        let server = McpServer::new(client.clone())
            .with_enforced_caller(caller)
            .with_allow_owner_tabs(true);

        // Open 3 owned sessions (1 left open, 1 closed with keep_tabs=true, 1 revoked)
        // and attach 2 borrowed leases (1 left open, 1 detached explicitly).
        let requests = [
            // sess-1 (remains open -> closed with keep_tabs=false on EOF)
            r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"session_new","arguments":{"target":{"device":"hub","browser":"chrome-beta","profile":"Default"},"session_label":"leaked"}}}"#,
            // sess-2 (closed with keep_tabs=true -> MUST NOT be closed again on EOF!)
            r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"session_new","arguments":{"target":{"device":"hub","browser":"chrome-beta","profile":"Default"},"session_label":"handoff"}}}"#,
            r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"session_close","arguments":{"target":{"device":"hub","browser":"chrome-beta","profile":"Default"},"session_id":"sess-2","recovery_digest":"0000000000000000000000000000000000000000000000000000000000000002","keep_tabs":true}}}"#,
            // sess-3 on Profile 2 (revoked -> MUST NOT be closed again on EOF)
            r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"session_new","arguments":{"target":{"device":"hub","browser":"chrome-beta","profile":"Profile 2"},"session_label":"revoked"}}}"#,
            r#"{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"revoke","arguments":{"target":{"device":"hub","browser":"chrome-beta","profile":"Profile 2"},"reason":"done"}}}"#,
            // lease-4 (remains attached -> detached with reason="mcp_disconnected" on EOF)
            r#"{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"owner_tab_attach","arguments":{"target":{"device":"hub","browser":"chrome-beta","profile":"Default"},"allowed_origin":"https://app.example","purpose":"inspect"}}}"#,
            // lease-5 (explicitly detached -> MUST NOT be detached again on EOF)
            r#"{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"owner_tab_attach","arguments":{"target":{"device":"hub","browser":"chrome-beta","profile":"Default"},"allowed_origin":"https://app.example","purpose":"inspect-2"}}}"#,
            r#"{"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"owner_tab_detach","arguments":{"target":{"device":"hub","browser":"chrome-beta","profile":"Default"},"lease_id":"lease-5","recovery_digest":"0000000000000000000000000000000000000000000000000000000000000005"}}}"#,
        ]
        .join("\n")
            + "\n";

        let mut output = Vec::new();
        server
            .serve_io(requests.as_bytes(), &mut output)
            .await
            .expect("serve_io completes on EOF");

        let st = client.state.lock().expect("lock");
        assert_eq!(
            st.closed,
            vec![
                ("sess-2".to_owned(), true),  // explicit keep_tabs handoff only once
                ("sess-1".to_owned(), false), // leaked owned session auto-closed on EOF
            ]
        );
        assert_eq!(
            st.detached,
            vec![
                ("lease-5".to_owned(), "normal".to_owned()),
                ("lease-4".to_owned(), "mcp_disconnected".to_owned()),
            ]
        );
        assert_eq!(st.revoked.len(), 1);
    }

    #[tokio::test]
    async fn mcp_serve_io_cleans_up_on_framing_error_and_bounds_shutdown_timeout() {
        let client = RecordingClient::default();
        let caller = TaskIdentity {
            caller_device: "hub".to_owned(),
            agent_id: "mcp-agent".to_owned(),
            task_id: "mcp-task".to_owned(),
            scoped_ci_task: false,
        };
        let server = McpServer::new(client.clone())
            .with_enforced_caller(caller.clone())
            .with_allow_owner_tabs(true);

        // Open a session, then send an oversized frame -> FrameTooLarge error STILL cleans up.
        let open_line = r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"session_new","arguments":{"target":{"device":"hub","browser":"chrome-beta","profile":"Default"},"session_label":"oversized"}}}"#;
        let mut payload = format!("{open_line}\n").into_bytes();
        payload.extend(vec![b'x'; CONTROL_REQUEST_LIMIT + 16]);
        payload.push(b'\n');

        let mut output = Vec::new();
        let err = server
            .serve_io(payload.as_slice(), &mut output)
            .await
            .expect_err("oversized frame must error");
        assert!(matches!(
            err,
            ClientError::Transport(TransportError::FrameTooLarge { .. })
        ));
        assert_eq!(
            client.state.lock().expect("lock").closed,
            vec![("sess-1".to_owned(), false)]
        );

        // Hung close_session during EOF cleanup is bounded by cleanup_timeout.
        let slow_client = RecordingClient::default();
        slow_client.state.lock().expect("lock").hang_close = true;
        let bounded = McpServer::new(slow_client)
            .with_enforced_caller(caller)
            .with_cleanup_timeout(Duration::from_millis(50));
        let mut output = Vec::new();
        let started = std::time::Instant::now();
        bounded
            .serve_io(format!("{open_line}\n").as_bytes(), &mut output)
            .await
            .expect("EOF returns promptly despite hung cleanup");
        assert!(started.elapsed() < Duration::from_secs(2));
    }

    #[tokio::test]
    async fn mcp_serve_io_write_timeout_on_stalled_stdout_triggers_cleanup() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};

        let client = RecordingClient::default();
        let caller = TaskIdentity {
            caller_device: "hub".to_owned(),
            agent_id: "mcp-agent".to_owned(),
            task_id: "mcp-task".to_owned(),
            scoped_ci_task: false,
        };
        let server = McpServer::new(client.clone())
            .with_enforced_caller(caller.clone())
            .with_allow_owner_tabs(true)
            .with_write_timeout(Duration::from_millis(50));

        let (mut client_in, server_in) = duplex(4096);
        let (server_out, client_out) = duplex(64);
        let mut client_out = BufReader::new(client_out);

        let server_task =
            tokio::spawn(
                async move { server.serve_io(BufReader::new(server_in), server_out).await },
            );

        // 1. Open an owned session and drain its response so it is tracked before stdout stalls.
        let open_line = r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"session_new","arguments":{"target":{"device":"hub","browser":"chrome-beta","profile":"Default"},"session_label":"backpressured"}}}"#;
        client_in
            .write_all(format!("{open_line}\n").as_bytes())
            .await
            .expect("write session_new");
        client_in.flush().await.expect("flush session_new");

        let mut first_resp = String::new();
        client_out
            .read_line(&mut first_resp)
            .await
            .expect("read first response");
        let parsed_first: Value =
            serde_json::from_str(first_resp.trim()).expect("parse first response");
        assert_eq!(parsed_first["id"], 1);
        assert_eq!(parsed_first["result"]["isError"], false);
        assert_eq!(
            parsed_first["result"]["structuredContent"]["session_id"],
            "sess-1"
        );

        // 2. Attach a borrowed owner tab while STOPPING stdout reads (keeping stdout open so the
        //    64-byte duplex buffer backpressures write_json_line instead of returning BrokenPipe).
        let attach_line = r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"owner_tab_attach","arguments":{"target":{"device":"hub","browser":"chrome-beta","profile":"Default"},"allowed_origin":"https://app.example","purpose":"stalled-stdout"}}}"#;
        let started = std::time::Instant::now();
        client_in
            .write_all(format!("{attach_line}\n").as_bytes())
            .await
            .expect("write owner_tab_attach");
        client_in.flush().await.expect("flush owner_tab_attach");

        let err = server_task
            .await
            .expect("server task join")
            .expect_err("stalled stdout must time out");
        assert!(started.elapsed() < Duration::from_secs(1));
        assert!(matches!(
            err,
            ClientError::Transport(TransportError::Timeout { timeout_ms: 50 })
        ));

        {
            let st = client.state.lock().expect("lock");
            assert_eq!(st.closed, vec![("sess-1".to_owned(), false)]);
            assert_eq!(
                st.detached,
                vec![("lease-2".to_owned(), "mcp_disconnected".to_owned())]
            );
        }
        drop(client_in);
        drop(client_out);

        // 3. Oversized frame error response on a stalled 64-byte stdout also times out promptly
        //    and still runs cleanup_tracked for previously opened sessions.
        let client_frame = RecordingClient::default();
        let server_frame = McpServer::new(client_frame.clone())
            .with_enforced_caller(caller)
            .with_write_timeout(Duration::from_millis(50));

        let (mut frame_in, frame_server_in) = duplex(CONTROL_REQUEST_LIMIT + 1024);
        let (frame_server_out, frame_client_out) = duplex(64);
        let mut frame_client_out = BufReader::new(frame_client_out);

        let frame_task = tokio::spawn(async move {
            server_frame
                .serve_io(BufReader::new(frame_server_in), frame_server_out)
                .await
        });

        frame_in
            .write_all(format!("{open_line}\n").as_bytes())
            .await
            .expect("write session_new");
        frame_in.flush().await.expect("flush session_new");
        let mut open_resp = String::new();
        frame_client_out
            .read_line(&mut open_resp)
            .await
            .expect("read open response");

        let mut oversized = vec![b'x'; CONTROL_REQUEST_LIMIT + 16];
        oversized.push(b'\n');
        let started_frame = std::time::Instant::now();
        frame_in
            .write_all(&oversized)
            .await
            .expect("write oversized line");
        frame_in.flush().await.expect("flush oversized line");

        let frame_err = frame_task
            .await
            .expect("frame task join")
            .expect_err("oversized frame must error");
        assert!(started_frame.elapsed() < Duration::from_secs(1));
        assert!(matches!(
            frame_err,
            ClientError::Transport(TransportError::FrameTooLarge { .. })
        ));
        assert_eq!(
            client_frame.state.lock().expect("lock").closed,
            vec![("sess-1".to_owned(), false)]
        );
        // Ensure unread pipe handle remained alive throughout the timeout check.
        let mut unread = [0u8; 1];
        let n = frame_client_out
            .read(&mut unread)
            .await
            .expect("read buffered bytes");
        assert_eq!(n, 1);
        drop(frame_in);
    }

    #[tokio::test]
    async fn mcp_serve_io_piped_oneshot_eof_preserves_response_and_cleans_up() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};

        let client = RecordingClient::default();
        let caller = TaskIdentity {
            caller_device: "hub".to_owned(),
            agent_id: "mcp-agent".to_owned(),
            task_id: "mcp-task".to_owned(),
            scoped_ci_task: false,
        };
        let server = McpServer::new(client.clone())
            .with_enforced_caller(caller)
            .with_write_timeout(Duration::from_secs(2));

        let (mut client_in, server_in) = duplex(4096);
        let (server_out, mut client_out) = duplex(64);

        // Simulate piped one-shot CLI: write request and immediately reach stdin EOF before
        // stdout is drained.
        let open_line = r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"session_new","arguments":{"target":{"device":"hub","browser":"chrome-beta","profile":"Default"},"session_label":"oneshot"}}}"#;
        client_in
            .write_all(format!("{open_line}\n").as_bytes())
            .await
            .expect("write oneshot request");
        client_in.flush().await.expect("flush oneshot request");
        drop(client_in);

        let reader_fut = async move {
            tokio::time::sleep(Duration::from_millis(10)).await;
            let mut raw = Vec::new();
            client_out
                .read_to_end(&mut raw)
                .await
                .expect("drain oneshot stdout");
            raw
        };

        let (serve_res, stdout_bytes) = tokio::join!(
            server.serve_io(BufReader::new(server_in), server_out),
            reader_fut
        );
        serve_res.expect("piped oneshot serve_io must succeed");

        let stdout_str = String::from_utf8(stdout_bytes).expect("utf-8 stdout");
        let lines: Vec<&str> = stdout_str.lines().collect();
        assert_eq!(lines.len(), 1);
        let resp: Value = serde_json::from_str(lines[0]).expect("parse oneshot response");
        assert_eq!(resp["jsonrpc"], "2.0");
        assert_eq!(resp["id"], 1);
        assert_eq!(resp["result"]["isError"], false);
        assert_eq!(resp["result"]["structuredContent"]["session_id"], "sess-1");

        assert_eq!(
            client.state.lock().expect("lock").closed,
            vec![("sess-1".to_owned(), false)]
        );
    }

    #[tokio::test]
    async fn mcp_session_login_validates_enforces_caller_and_returns_metadata_only_report() {
        let enforced = TaskIdentity {
            caller_device: "hub".to_owned(),
            agent_id: "bound-agent".to_owned(),
            task_id: "bound-task".to_owned(),
            scoped_ci_task: false,
        };
        let server = McpServer::new(MockClient).with_enforced_caller(enforced);

        let ok = server
            .handle_json_line(&format!(
                r#"{{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{{"name":"session_login","arguments":{{"target":{{"device":"hub","browser":"chrome-beta","profile":"Default"}},"session_id":"sess-1","recovery_digest":"{}","allowed_origin":"https://app.example","login_url":"https://app.example/login","authenticated_url_prefix":"/dashboard","purpose":"Sign in"}}}}}}"#,
                "a".repeat(64)
            ))
            .await
            .expect("session_login response");
        assert_eq!(ok["result"]["isError"], false);
        assert_eq!(
            ok["result"]["structuredContent"]["outcome"],
            "authenticated"
        );
        assert_eq!(ok["result"]["structuredContent"]["autofill_used"], true);

        let spoof = server
            .handle_json_line(&format!(
                r#"{{"jsonrpc":"2.0","id":11,"method":"tools/call","params":{{"name":"session_login","arguments":{{"target":{{"device":"hub","browser":"chrome-beta","profile":"Default"}},"caller":{{"caller_device":"evil","agent_id":"x","task_id":"y","scoped_ci_task":false}},"session_id":"sess-1","recovery_digest":"{}","allowed_origin":"https://app.example","login_url":"https://app.example/login","authenticated_url_prefix":"/dashboard","purpose":"Sign in"}}}}}}"#,
                "a".repeat(64)
            ))
            .await
            .expect("spoofed session_login response");
        assert_eq!(spoof["result"]["isError"], true);
        assert_eq!(
            spoof["result"]["structuredContent"]["refusal"]["reason"],
            "mcp_caller_mismatch"
        );

        let cross_origin = server
            .handle_json_line(&format!(
                r#"{{"jsonrpc":"2.0","id":12,"method":"tools/call","params":{{"name":"session_login","arguments":{{"target":{{"device":"hub","browser":"chrome-beta","profile":"Default"}},"session_id":"sess-1","recovery_digest":"{}","allowed_origin":"https://app.example","allowed_auth_origins":["https://accounts.example"],"login_url":"https://accounts.example/reauth","authenticated_url_prefix":"/dashboard","purpose":"Cross-origin reauth"}}}}}}"#,
                "a".repeat(64)
            ))
            .await
            .expect("cross-origin session_login response");
        assert_eq!(cross_origin["result"]["isError"], false);
        assert_eq!(
            cross_origin["result"]["structuredContent"]["outcome"],
            "authenticated"
        );

        let too_many_hops = server
            .handle_json_line(&format!(
                r#"{{"jsonrpc":"2.0","id":13,"method":"tools/call","params":{{"name":"session_login","arguments":{{"target":{{"device":"hub","browser":"chrome-beta","profile":"Default"}},"session_id":"sess-1","recovery_digest":"{}","allowed_origin":"https://app.example","allowed_auth_origins":["https://a.example","https://b.example","https://c.example","https://d.example","https://e.example"],"login_url":"https://app.example/login","authenticated_url_prefix":"/dashboard","purpose":"Too many hops"}}}}}}"#,
                "a".repeat(64)
            ))
            .await
            .expect("too-many-hops session_login response");
        assert_eq!(too_many_hops["result"]["isError"], true);
        assert_eq!(
            too_many_hops["result"]["structuredContent"]["refusal_code"],
            "invalid_configuration"
        );

        let tools = server
            .handle_json_line(r#"{"jsonrpc":"2.0","id":14,"method":"tools/list"}"#)
            .await
            .expect("tools/list response");
        let login_tool = tools["result"]["tools"]
            .as_array()
            .expect("tools array")
            .iter()
            .find(|tool| tool["name"] == TOOL_SESSION_LOGIN)
            .expect("session_login tool definition");
        assert_eq!(
            login_tool["inputSchema"]["properties"]["allowed_auth_origins"]["maxItems"],
            4
        );
    }

    #[derive(Default)]
    struct MockPageDriverState {
        calls: Vec<String>,
        disconnected: Vec<PageEndpoint>,
        fail_password_fill: bool,
        leak_token_in_error: bool,
    }

    #[derive(Clone, Default)]
    struct MockPageDriver {
        state: Arc<Mutex<MockPageDriverState>>,
    }

    impl PageDriver for MockPageDriver {
        fn page_navigate<'a>(
            &'a self,
            request: PageNavigateRequest,
        ) -> crate::PageDriverFuture<'a, Result<Value, PageDriverError>> {
            Box::pin(async move {
                let mut st = self.state.lock().expect("lock");
                st.calls.push(format!("navigate:{}", request.url));
                if st.leak_token_in_error {
                    return Err(PageDriverError::Driver(format!(
                        "simulated failure with token {}",
                        request.session_token
                    )));
                }
                if request.url.starts_with("chrome://") {
                    return Err(PageDriverError::Refused(Refusal::ProtectedDomain));
                }
                Ok(json!({
                    "loaded": true,
                    "url": request.url,
                    "ready_state": "complete",
                    "elapsed_ms": 12,
                    "pending_requests": 0
                }))
            })
        }

        fn page_snapshot<'a>(
            &'a self,
            request: PageSnapshotRequest,
        ) -> crate::PageDriverFuture<'a, Result<Value, PageDriverError>> {
            Box::pin(async move {
                self.state
                    .lock()
                    .expect("lock")
                    .calls
                    .push(format!("snapshot:diff={}", request.diff_previous));
                Ok(json!({
                    "text": "- button \"Save\" [ref=e1]",
                    "full_text": "- button \"Save\" [ref=e1]",
                    "refs": {},
                    "ref_count": 1,
                    "approx_tokens": 7,
                    "frame_count": 1,
                    "shadow_element_count": 0
                }))
            })
        }

        fn page_markdown<'a>(
            &'a self,
            _request: PageMarkdownRequest,
        ) -> crate::PageDriverFuture<'a, Result<Value, PageDriverError>> {
            Box::pin(async move {
                self.state
                    .lock()
                    .expect("lock")
                    .calls
                    .push("markdown".to_owned());
                Ok(json!({
                    "markdown": "# Heading",
                    "title": "Demo",
                    "url": "https://app.example/",
                    "char_count": 9,
                    "approx_tokens": 3,
                    "word_count": 2,
                    "stats": { "headings": 1, "tables": 0, "code_blocks": 0, "links": 0, "list_items": 0, "shadow_roots_pierced": 0 }
                }))
            })
        }

        fn page_clean_html<'a>(
            &'a self,
            _request: PageCleanHtmlRequest,
        ) -> crate::PageDriverFuture<'a, Result<Value, PageDriverError>> {
            Box::pin(async move {
                self.state
                    .lock()
                    .expect("lock")
                    .calls
                    .push("clean_html".to_owned());
                Ok(json!({
                    "html": "<main><h1>Heading</h1></main>",
                    "title": "Demo",
                    "url": "https://app.example/",
                    "char_count": 29,
                    "approx_tokens": 8
                }))
            })
        }

        fn page_screenshot<'a>(
            &'a self,
            request: PageScreenshotRequest,
        ) -> crate::PageDriverFuture<'a, Result<PageScreenshotOutput, PageDriverError>> {
            Box::pin(async move {
                self.state
                    .lock()
                    .expect("lock")
                    .calls
                    .push("screenshot".to_owned());
                let format = request.format.unwrap_or(PageScreenshotFormat::Png);
                Ok(PageScreenshotOutput {
                    format,
                    mime_type: format.mime_type().to_owned(),
                    width: 640,
                    height: 480,
                    dpr: request.viewport.map_or(1.0, |v| v.dpr),
                    byte_len: 12,
                    base64: request
                        .output_path
                        .is_none()
                        .then(|| "iVBORw0KGgo=".to_owned()),
                    output_path: request.output_path,
                    badge_count: usize::from(request.with_accessibility_labels),
                    clipped_skipped: 0,
                    clipped_badge_count: 0,
                    labels: Vec::new(),
                    snapshot: None,
                })
            })
        }

        fn page_click<'a>(
            &'a self,
            request: PageClickRequest,
        ) -> crate::PageDriverFuture<'a, Result<Value, PageDriverError>> {
            Box::pin(async move {
                self.state
                    .lock()
                    .expect("lock")
                    .calls
                    .push(format!("click:{:?}/{:?}", request.ref_id, request.selector));
                Ok(json!({ "x": 10.0, "y": 20.0, "tag_name": "button" }))
            })
        }

        fn page_fill<'a>(
            &'a self,
            request: PageFillRequest,
        ) -> crate::PageDriverFuture<'a, Result<Value, PageDriverError>> {
            Box::pin(async move {
                let mut st = self.state.lock().expect("lock");
                st.calls.push("fill".to_owned());
                if st.fail_password_fill {
                    return Err(PageDriverError::PasswordFillRefused);
                }
                if st.leak_token_in_error {
                    return Err(PageDriverError::Driver(format!(
                        "bad fill {} with {}",
                        request.value, request.session_token
                    )));
                }
                Ok(json!({ "tag_name": "input", "char_count": request.value.chars().count() }))
            })
        }

        fn page_select<'a>(
            &'a self,
            request: PageSelectRequest,
        ) -> crate::PageDriverFuture<'a, Result<Value, PageDriverError>> {
            Box::pin(async move {
                self.state
                    .lock()
                    .expect("lock")
                    .calls
                    .push(format!("select:{}", request.value));
                Ok(json!({ "selected_value": request.value, "selected_label": request.value }))
            })
        }

        fn page_press<'a>(
            &'a self,
            request: PagePressRequest,
        ) -> crate::PageDriverFuture<'a, Result<Value, PageDriverError>> {
            Box::pin(async move {
                self.state
                    .lock()
                    .expect("lock")
                    .calls
                    .push(format!("press:{}", request.key));
                Ok(json!({ "ok": true, "key": request.key }))
            })
        }

        fn page_inspect<'a>(
            &'a self,
            _request: PageInspectRequest,
        ) -> crate::PageDriverFuture<'a, Result<Value, PageDriverError>> {
            Box::pin(async move {
                self.state
                    .lock()
                    .expect("lock")
                    .calls
                    .push("inspect".to_owned());
                Ok(json!({ "tag_name": "button", "viewport_visible": true }))
            })
        }

        fn page_logs<'a>(
            &'a self,
            _request: PageLogsRequest,
        ) -> crate::PageDriverFuture<'a, Result<Value, PageDriverError>> {
            Box::pin(async move {
                self.state
                    .lock()
                    .expect("lock")
                    .calls
                    .push("logs".to_owned());
                Ok(json!({ "entries": [], "count": 0 }))
            })
        }

        fn page_disconnect<'a>(
            &'a self,
            endpoint: PageEndpoint,
        ) -> crate::PageDriverFuture<'a, Result<(), PageDriverError>> {
            Box::pin(async move {
                self.state.lock().expect("lock").disconnected.push(endpoint);
                Ok(())
            })
        }

        fn resolve_session_endpoint<'a>(
            &'a self,
            session_id: &'a str,
            _recovery_digest: &'a str,
        ) -> crate::PageDriverFuture<'a, Result<PageEndpoint, PageDriverError>> {
            let sid = session_id.to_owned();
            Box::pin(async move {
                Ok(PageEndpoint {
                    cdp_socket: format!("/tmp/mock-{sid}.sock"),
                    session_token: format!("test-mock-{sid}-aaaaaaaaaaaa"),
                })
            })
        }
    }

    #[tokio::test]
    async fn mcp_page_tools_are_opt_in_and_fail_closed_without_driver() {
        let server = McpServer::new(MockClient);
        let refused = server
            .handle_json_line(
                r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"page_navigate","arguments":{"cdp_socket":"/tmp/cdp.sock","session_token":"test-disabled-aaaaaaaaaaaaaaaa","url":"https://example.org"}}}"#,
            )
            .await
            .expect("refusal response");
        assert_eq!(refused["result"]["isError"], true);
        assert_eq!(
            refused["result"]["structuredContent"]["refusal"]["reason"],
            "mcp_page_driver_disabled"
        );
    }

    #[tokio::test]
    async fn mcp_with_page_driver_advertises_all_11_tools_resolves_session_id_redacts_secrets_and_disconnects()
     {
        let client = RecordingClient::default();
        let driver = Arc::new(MockPageDriver::default());
        let caller = TaskIdentity {
            caller_device: "hub".to_owned(),
            agent_id: "mcp-agent".to_owned(),
            task_id: "mcp-task".to_owned(),
            scoped_ci_task: false,
        };
        let server = McpServer::new(client.clone())
            .with_enforced_caller(caller)
            .with_allow_owner_tabs(true)
            .with_page_driver(driver.clone());

        let tools = server
            .handle_json_line(r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#)
            .await
            .expect("tools/list");
        let names: Vec<&str> = tools["result"]["tools"]
            .as_array()
            .expect("tools array")
            .iter()
            .filter_map(|t| t["name"].as_str())
            .collect();
        for expected in [
            TOOL_PAGE_NAVIGATE,
            TOOL_PAGE_SNAPSHOT,
            TOOL_PAGE_MARKDOWN,
            TOOL_PAGE_CLEAN_HTML,
            TOOL_PAGE_SCREENSHOT,
            TOOL_PAGE_CLICK,
            TOOL_PAGE_FILL,
            TOOL_PAGE_SELECT,
            TOOL_PAGE_PRESS,
            TOOL_PAGE_INSPECT,
            TOOL_PAGE_LOGS,
        ] {
            assert!(names.contains(&expected), "missing {expected} in {names:?}");
        }

        // Full serve_io flow: open sess-1 (explicit close), open sess-2 (auto-cleanup on EOF),
        // call page_* with session_id (no token ever in responses!) and explicit endpoint.
        let requests = [
            r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"session_new","arguments":{"target":{"device":"hub","browser":"chrome-beta","profile":"Default"},"session_label":"p1"}}}"#,
            r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"page_navigate","arguments":{"session_id":"sess-1","url":"https://app.example/"}}}"#,
            r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"page_snapshot","arguments":{"session_id":"sess-1","diff_previous":true}}}"#,
            r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"page_markdown","arguments":{"session_id":"sess-1"}}}"#,
            r#"{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"page_clean_html","arguments":{"session_id":"sess-1"}}}"#,
            r#"{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"page_screenshot","arguments":{"session_id":"sess-1","with_accessibility_labels":true}}}"#,
            r#"{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"page_click","arguments":{"session_id":"sess-1","ref_id":"e1"}}}"#,
            r##"{"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"page_fill","arguments":{"session_id":"sess-1","selector":"#name","value":"hello-secret-input"}}}"##,
            r##"{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"page_select","arguments":{"session_id":"sess-1","selector":"#sel","value":"opt1"}}}"##,
            r#"{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"page_press","arguments":{"session_id":"sess-1","key":"Enter"}}}"#,
            r##"{"jsonrpc":"2.0","id":11,"method":"tools/call","params":{"name":"page_inspect","arguments":{"session_id":"sess-1","selector":"#name"}}}"##,
            r#"{"jsonrpc":"2.0","id":12,"method":"tools/call","params":{"name":"page_logs","arguments":{"session_id":"sess-1","level":"error","source":["console","network"],"fold_consecutive":true}}}"#,
            r#"{"jsonrpc":"2.0","id":13,"method":"tools/call","params":{"name":"session_close","arguments":{"target":{"device":"hub","browser":"chrome-beta","profile":"Default"},"session_id":"sess-1","recovery_digest":"0000000000000000000000000000000000000000000000000000000000000001"}}}"#,
            r#"{"jsonrpc":"2.0","id":14,"method":"tools/call","params":{"name":"session_new","arguments":{"target":{"device":"hub","browser":"chrome-beta","profile":"Default"},"session_label":"p2"}}}"#,
            r#"{"jsonrpc":"2.0","id":15,"method":"tools/call","params":{"name":"page_navigate","arguments":{"session_id":"sess-2","url":"https://app.example/2"}}}"#,
        ]
        .join("\n")
            + "\n";

        let mut output = Vec::new();
        server
            .serve_io(requests.as_bytes(), &mut output)
            .await
            .expect("serve_io succeeds");

        let raw_out = String::from_utf8(output).expect("utf-8");
        assert!(
            !raw_out.contains("test-mock-"),
            "session token must never appear in MCP output"
        );
        assert!(
            !raw_out.contains("hello-secret-input"),
            "page_fill value must never appear in MCP output"
        );

        let lines: Vec<Value> = raw_out
            .lines()
            .map(|l| serde_json::from_str(l).expect("json line"))
            .collect();
        assert_eq!(lines.len(), 15);
        for line in &lines {
            assert_eq!(line["result"]["isError"], false, "unexpected error: {line}");
        }
        // Screenshot without output_path emits an MCP image content block alongside text metadata.
        assert_eq!(lines[5]["result"]["content"][0]["type"], "image");
        assert_eq!(lines[5]["result"]["content"][0]["mimeType"], "image/png");

        {
            let st = driver.state.lock().expect("lock");
            assert_eq!(st.disconnected.len(), 2);
            assert_eq!(st.disconnected[0].cdp_socket, "/tmp/mock-sess-1.sock");
            assert_eq!(st.disconnected[1].cdp_socket, "/tmp/mock-sess-2.sock");
        }

        // Verify password refusal & secret/token redaction on error responses.
        {
            let mut st = driver.state.lock().expect("lock");
            st.fail_password_fill = true;
        }
        let pw_resp = server
            .handle_json_line(
                r##"{"jsonrpc":"2.0","id":20,"method":"tools/call","params":{"name":"page_fill","arguments":{"cdp_socket":"/tmp/cdp.sock","session_token":"test-pw-aaaaaaaaaaaaaaaaaaaa","selector":"#pw","value":"fake-pw-999"}}}"##,
            )
            .await
            .expect("pw resp");
        assert_eq!(pw_resp["result"]["isError"], true);
        assert_eq!(
            pw_resp["result"]["structuredContent"]["error_code"],
            "password_fill_refused"
        );
        let pw_text = pw_resp.to_string();
        assert!(!pw_text.contains("fake-pw-999"));
        assert!(!pw_text.contains("test-pw-aaaaaaaaaaaaaaaaaaaa"));

        {
            let mut st = driver.state.lock().expect("lock");
            st.fail_password_fill = false;
            st.leak_token_in_error = true;
        }
        let leak_resp = server
            .handle_json_line(
                r##"{"jsonrpc":"2.0","id":21,"method":"tools/call","params":{"name":"page_fill","arguments":{"cdp_socket":"/tmp/cdp.sock","session_token":"test-leak-aaaaaaaaaaaaaaaaaa","selector":"#u","value":"test-non-echo-value"}}}"##,
            )
            .await
            .expect("leak resp");
        let leak_text = leak_resp.to_string();
        assert!(!leak_text.contains("test-leak-aaaaaaaaaaaaaaaaaa"));
        assert!(!leak_text.contains("test-non-echo-value"));
    }
}
