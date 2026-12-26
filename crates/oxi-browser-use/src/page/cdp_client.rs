//! Direct `AF_UNIX` Chrome DevTools Protocol (CDP) client.
//!
//! Connects over a session-scoped private (`0600`) Unix domain socket (`cdp.sock`), performs an
//! RFC 6455 WebSocket upgrade to `ws://localhost/session/<token>` without an `Origin` header,
//! multiplexes correlated CDP commands with bounded timeouts, answers WebSocket keepalive `Ping`
//! frames with `Pong`, and captures a bounded ring buffer of scrubbed page/console/network events.

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::fmt;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use futures_util::{SinkExt, StreamExt};
use oxi_browser_use_contract::{MAX_CDP_WS_MESSAGE_BYTES, MAX_UNIX_SOCKET_PATH_BYTES};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use tokio::net::UnixStream;
use tokio::sync::{Notify, mpsc, oneshot};
use tokio::task::JoinHandle;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::http::header;
use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;
use tokio_tungstenite::tungstenite::protocol::{CloseFrame, WebSocketConfig};

use super::PageError;
use super::content::scrub_sensitive_text;

/// Default per-command CDP timeout (30 seconds).
pub const DEFAULT_CDP_COMMAND_TIMEOUT: Duration = Duration::from_secs(30);

/// Default `AF_UNIX` connect + WebSocket upgrade handshake timeout (15 seconds).
pub const DEFAULT_CDP_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);

/// Default bounded capacity of the per-client scrubbed event log ring buffer.
pub const DEFAULT_LOG_RING_CAPACITY: usize = 500;

/// RFC 6455 normal close code (`1000`): daemon preserves the session for multi-command reuse.
pub const WS_CLOSE_NORMAL: u16 = 1000;

/// RFC 6455 application abnormal close code (`4000`): daemon cancels and cleans up owned tabs.
pub const WS_CLOSE_ABNORMAL_SESSION: u16 = 4000;

/// Maximum UTF-8 byte length of an RFC 6455 close frame reason payload (125 - 2 bytes).
const MAX_WS_CLOSE_REASON_BYTES: usize = 123;
const WS_WRITE_TIMEOUT: Duration = Duration::from_secs(10);
const WS_CLOSE_TIMEOUT: Duration = Duration::from_millis(500);
const MAX_TRACKED_INFLIGHT_REQUESTS: usize = 512;
const MIN_SESSION_TOKEN_LEN: usize = 22;
const MAX_SESSION_TOKEN_LEN: usize = 128;

/// Wrapper holding a session token strictly for error-message redaction; never printed.
#[derive(Clone)]
struct RedactedToken(String);

impl fmt::Debug for RedactedToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED_SESSION_TOKEN]")
    }
}

/// Configuration for [`CdpClient::connect_unix`].
#[derive(Debug, Clone)]
pub struct CdpClientConfig {
    /// Maximum time to establish the Unix socket connection and complete the RFC 6455 upgrade.
    pub connect_timeout: Duration,
    /// Default per-command deadline for [`CdpClient::send`] and [`CdpClient::send_on_session`].
    pub command_timeout: Duration,
    /// Bounded capacity of the scrubbed log event ring buffer (minimum 10, default 500).
    pub log_capacity: usize,
    /// Optional explicit WebSocket request path override (defaults to `/session/<token>`).
    pub request_path_override: Option<String>,
}

impl Default for CdpClientConfig {
    fn default() -> Self {
        Self {
            connect_timeout: DEFAULT_CDP_CONNECT_TIMEOUT,
            command_timeout: DEFAULT_CDP_COMMAND_TIMEOUT,
            log_capacity: DEFAULT_LOG_RING_CAPACITY,
            request_path_override: None,
        }
    }
}

/// Origin category of a captured page log entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LogSource {
    /// Browser `console.*` API or `Log.entryAdded` message.
    Console,
    /// Uncaught page exception (`Runtime.exceptionThrown`).
    PageError,
    /// Failed or error-status (`>= 400`) network request/response.
    Network,
}

/// Normalized severity level of a captured page log entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LogLevel {
    /// Verbose/debug/trace message.
    Debug,
    /// Standard console log message.
    Log,
    /// Informational message.
    Info,
    /// Warning or 4xx HTTP response.
    Warn,
    /// Error, uncaught exception, failed request, or 5xx HTTP response.
    Error,
}

/// Single scrubbed log entry captured from CDP events into the bounded ring buffer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapturedPageLog {
    /// Unix epoch timestamp in milliseconds when the event was recorded.
    pub timestamp_ms: u64,
    /// Scrubbed page URL active when the event arrived.
    pub page_url: String,
    /// Event source category.
    pub source: LogSource,
    /// Normalized severity level.
    pub level: LogLevel,
    /// Scrubbed diagnostic message text.
    pub text: String,
    /// HTTP method for network log entries, when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub method: Option<String>,
    /// Scrubbed request URL for network log entries, when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_url: Option<String>,
    /// HTTP status code for error responses, when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<u16>,
}

/// Metadata of a CDP target attached via flat session multiplexing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttachedTargetInfo {
    /// Flat CDP `sessionId` assigned to this target.
    pub session_id: String,
    /// Underlying CDP `targetId`.
    pub target_id: String,
    /// Target type (e.g. `"page"` or `"iframe"`).
    pub target_type: String,
    /// Last known target URL.
    pub url: String,
    /// Last known target title.
    pub title: String,
    /// Parent flat `sessionId` that discovered this target, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_session_id: Option<String>,
}

/// Snapshot of page load and in-flight network state tracked from CDP events.
#[derive(Debug, Clone)]
pub(crate) struct LoadTrackerSnapshot {
    pub nav_epoch: u64,
    pub dom_content_loaded: bool,
    pub load_event_fired: bool,
    pub inflight_urls: Vec<String>,
    pub last_network_activity: Instant,
}

#[derive(Debug, Clone)]
struct InflightRequest {
    method: String,
    url: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct SnapshotEpoch {
    pub page: u64,
    frames: u64,
}

#[derive(Debug)]
struct SharedState {
    log_capacity: usize,
    logs: VecDeque<CapturedPageLog>,
    attached_targets: BTreeMap<String, AttachedTargetInfo>,
    default_session_id: Option<String>,
    main_frame_id: Option<String>,
    current_url: String,
    nav_epoch: u64,
    // Child navigation must expire that frame's refs without marking the page as reloaded.
    frame_epoch: u64,
    // Frame ID and owning flat child session (None for the default page).
    // Only retain the most recent snapshot's identities.
    current_frames: HashSet<(String, Option<String>)>,
    dom_content_loaded: bool,
    load_event_fired: bool,
    inflight: HashMap<String, InflightRequest>,
    last_network_activity: Instant,
}

impl SharedState {
    fn new(log_capacity: usize) -> Self {
        Self {
            log_capacity: log_capacity.max(10),
            logs: VecDeque::with_capacity(log_capacity.max(10)),
            attached_targets: BTreeMap::new(),
            default_session_id: None,
            main_frame_id: None,
            current_url: String::new(),
            nav_epoch: 0,
            frame_epoch: 0,
            current_frames: HashSet::new(),
            dom_content_loaded: false,
            load_event_fired: false,
            inflight: HashMap::new(),
            last_network_activity: Instant::now(),
        }
    }

    fn is_page_child(&self, child: &AttachedTargetInfo) -> bool {
        let Some(main) = self.default_session_id.as_deref() else {
            return false;
        };
        let mut parent = child.parent_session_id.as_deref();
        for _ in 0..self.attached_targets.len() {
            let Some(sid) = parent else { return false };
            if sid == main {
                return true;
            }
            parent = self
                .attached_targets
                .get(sid)
                .and_then(|t| t.parent_session_id.as_deref());
        }
        false
    }

    fn advance_frame(&mut self, id: &str, sid: Option<&str>) {
        self.frame_epoch = self.frame_epoch.saturating_add(1);
        self.current_frames
            .remove(&(id.to_owned(), sid.map(str::to_owned)));
    }

    fn expire_child_session(&mut self, sid: &str) {
        self.frame_epoch = self.frame_epoch.saturating_add(1);
        self.current_frames
            .retain(|(_, owner)| owner.as_deref() != Some(sid));
    }

    fn observe_child_frame(&mut self, sid: &str, id: &str, url: Option<&str>) {
        let Some(child) = self.attached_targets.get(sid) else {
            return;
        };
        if child.target_type != "iframe" || !self.is_page_child(child) {
            return;
        }
        if child.target_id == id {
            if let Some(url) = url
                && let Some(target) = self.attached_targets.get_mut(sid)
            {
                url.clone_into(&mut target.url);
            }
            self.expire_child_session(sid);
        } else {
            // A nested navigation never replaces the outer target's URL.
            self.advance_frame(id, Some(sid));
        }
    }

    fn observe_navigation(
        &mut self,
        session: Option<&str>,
        frame: Option<&str>,
        url: &str,
        same_document: bool,
    ) {
        let default = self.default_session_id.as_deref();
        if let Some(sid) = session
            && Some(sid) != default
        {
            if let Some(id) = frame {
                self.observe_child_frame(sid, id, Some(url));
            }
            return;
        }

        let target = default.and_then(|sid| self.attached_targets.get_mut(sid));
        if same_document {
            // Unlike frameNavigated, navigatedWithinDocument has no parentId.
            let root = self
                .main_frame_id
                .as_deref()
                .or_else(|| target.as_ref().map(|t| t.target_id.as_str()));
            if frame.is_none() || frame != root {
                if let Some(id) = frame {
                    self.advance_frame(id, None);
                }
                return;
            }
        } else {
            self.main_frame_id = frame.map(str::to_owned);
        }
        // A history change can reuse the DOM for a different action. Require a
        // fresh snapshot even when the same backend node remains connected.
        self.nav_epoch = self.nav_epoch.saturating_add(1);
        self.current_frames.clear();
        url.clone_into(&mut self.current_url);
        if let Some(target) = target {
            url.clone_into(&mut target.url);
        }
    }

    fn push_log(&mut self, mut entry: CapturedPageLog) {
        entry.page_url = scrub_sensitive_text(&entry.page_url);
        entry.text = scrub_sensitive_text(&entry.text);
        entry.request_url = entry.request_url.map(|u| scrub_sensitive_text(&u));
        if self.logs.len() >= self.log_capacity {
            self.logs.pop_front();
        }
        self.logs.push_back(entry);
    }
}

enum OutboundMsg {
    Send {
        id: u64,
        method: String,
        payload: String,
        reply_tx: oneshot::Sender<Result<Value, PageError>>,
    },
    Cancel {
        id: u64,
    },
    Close {
        abnormal: bool,
        reason: String,
        done_tx: oneshot::Sender<()>,
    },
}

/// Direct asynchronous CDP client connected over a session's private `AF_UNIX` socket.
pub struct CdpClient {
    cmd_tx: mpsc::Sender<OutboundMsg>,
    next_id: AtomicU64,
    command_timeout: Duration,
    closed: Arc<AtomicBool>,
    token: RedactedToken,
    state: Arc<Mutex<SharedState>>,
    state_notify: Arc<Notify>,
    _io_task: JoinHandle<()>,
}

impl fmt::Debug for CdpClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CdpClient")
            .field("command_timeout", &self.command_timeout)
            .field("closed", &self.closed.load(Ordering::Acquire))
            .field("token", &self.token)
            .finish()
    }
}

/// Redact any occurrence of `token` and sensitive patterns from a diagnostic string.
#[must_use]
pub fn redact_session_token(input: &str, token: &str) -> String {
    let without_token = if token.is_empty() {
        input.to_owned()
    } else {
        input.replace(token, "[REDACTED_SESSION_TOKEN]")
    };
    scrub_sensitive_text(&without_token)
}

/// Validate a session token before interpolating it into `/session/<token>`.
pub fn validate_session_token(token: &str) -> Result<(), PageError> {
    if token.len() < MIN_SESSION_TOKEN_LEN
        || token.len() > MAX_SESSION_TOKEN_LEN
        || !token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(PageError::InvalidToken(
            "session token must be 22..=128 URL-safe ASCII characters".to_owned(),
        ));
    }
    Ok(())
}

/// Validate a session's `AF_UNIX` CDP socket path and metadata before connecting.
///
/// Enforces:
/// - non-empty, absolute path with zero NUL bytes
/// - byte length `<= MAX_UNIX_SOCKET_PATH_BYTES` (portable `sun_path` bound)
/// - not a symlink, actual Unix domain socket (`S_IFSOCK`)
/// - owner-only mode (`mode & 0o077 == 0`, matching `0600` private socket invariants)
pub fn validate_cdp_socket_path(socket_path: &Path) -> Result<(), PageError> {
    let raw = socket_path.as_os_str().as_bytes();
    if raw.is_empty() || raw.contains(&0) {
        return Err(PageError::InvalidSocketPath(
            "CDP socket path must be non-empty and contain no NUL bytes".to_owned(),
        ));
    }
    if !socket_path.is_absolute() {
        return Err(PageError::InvalidSocketPath(
            "CDP socket path must be absolute".to_owned(),
        ));
    }
    if raw.len() > MAX_UNIX_SOCKET_PATH_BYTES {
        return Err(PageError::InvalidSocketPath(format!(
            "CDP socket path length {} exceeds portable sun_path limit of {MAX_UNIX_SOCKET_PATH_BYTES} bytes",
            raw.len()
        )));
    }
    let meta = std::fs::symlink_metadata(socket_path).map_err(|err| {
        PageError::InvalidSocketPath(format!(
            "cannot inspect CDP socket {}: {err}",
            socket_path.display()
        ))
    })?;
    if meta.file_type().is_symlink() {
        return Err(PageError::InvalidSocketPath(
            "refusing to connect to symlinked CDP socket path".to_owned(),
        ));
    }
    if !meta.file_type().is_socket() {
        return Err(PageError::InvalidSocketPath(
            "CDP socket path is not a Unix domain socket".to_owned(),
        ));
    }
    if meta.permissions().mode() & 0o077 != 0 {
        return Err(PageError::InvalidSocketPath(
            "CDP socket must have owner-only permissions (0600)".to_owned(),
        ));
    }
    Ok(())
}

/// Truncate a UTF-8 string to at most `max_bytes` bytes without splitting any Unicode scalar.
#[must_use]
pub fn truncate_utf8_bytes(input: &str, max_bytes: usize) -> String {
    if input.len() <= max_bytes {
        return input.to_owned();
    }
    let mut end = max_bytes;
    while end > 0 && !input.is_char_boundary(end) {
        end -= 1;
    }
    input[..end].to_owned()
}

impl CdpClient {
    /// Connect to a session's private `AF_UNIX` `cdp.sock` and complete the RFC 6455 upgrade.
    ///
    /// Never sends an HTTP `Origin` header, enforces [`MAX_CDP_WS_MESSAGE_BYTES`], and redacts
    /// `token` from every error message.
    pub async fn connect_unix(
        socket_path: &Path,
        token: &str,
        config: CdpClientConfig,
    ) -> Result<Self, PageError> {
        validate_cdp_socket_path(socket_path)?;
        if config.request_path_override.is_none() {
            validate_session_token(token)?;
        }

        let path_part = match &config.request_path_override {
            Some(custom) => {
                if !custom.starts_with('/')
                    || custom.contains('\r')
                    || custom.contains('\n')
                    || custom.contains('\0')
                {
                    return Err(PageError::InvalidInput(
                        "WebSocket request path must start with '/' and contain no control characters"
                            .to_owned(),
                    ));
                }
                custom.clone()
            }
            None => format!("/session/{token}"),
        };

        let uri = format!("ws://localhost{path_part}");
        let mut request = uri.into_client_request().map_err(|err| {
            PageError::Handshake(redact_session_token(
                &format!("failed to construct WebSocket upgrade request: {err}"),
                token,
            ))
        })?;
        request
            .headers_mut()
            .insert(header::HOST, header::HeaderValue::from_static("localhost"));
        // Required by `cdp_relay::UpgradeCheck`: clients must NEVER send an `Origin` header.
        request.headers_mut().remove(header::ORIGIN);

        let stream = tokio::time::timeout(config.connect_timeout, UnixStream::connect(socket_path))
            .await
            .map_err(|_| PageError::Timeout {
                operation: "AF_UNIX connect".to_owned(),
                timeout_ms: duration_to_u64_ms(config.connect_timeout),
            })?
            .map_err(|err| {
                PageError::Connect(redact_session_token(
                    &format!("AF_UNIX connect failed: {err}"),
                    token,
                ))
            })?;

        let ws_config = WebSocketConfig::default()
            .max_message_size(Some(MAX_CDP_WS_MESSAGE_BYTES))
            .max_frame_size(Some(MAX_CDP_WS_MESSAGE_BYTES));

        let (ws, _response) = tokio::time::timeout(
            config.connect_timeout,
            tokio_tungstenite::client_async_with_config(request, stream, Some(ws_config)),
        )
        .await
        .map_err(|_| PageError::Timeout {
            operation: "CDP WebSocket upgrade".to_owned(),
            timeout_ms: duration_to_u64_ms(config.connect_timeout),
        })?
        .map_err(|err| {
            PageError::Handshake(redact_session_token(
                &format!("CDP WebSocket upgrade rejected: {err}"),
                token,
            ))
        })?;

        let (cmd_tx, cmd_rx) = mpsc::channel(256);
        let closed = Arc::new(AtomicBool::new(false));
        let state = Arc::new(Mutex::new(SharedState::new(config.log_capacity)));
        let state_notify = Arc::new(Notify::new());
        let redacted_token = RedactedToken(token.to_owned());

        let io_task = tokio::spawn(run_io_loop(
            ws,
            cmd_rx,
            Arc::clone(&closed),
            Arc::clone(&state),
            Arc::clone(&state_notify),
            redacted_token.clone(),
        ));

        Ok(Self {
            cmd_tx,
            next_id: AtomicU64::new(1),
            command_timeout: config.command_timeout,
            closed,
            token: redacted_token,
            state,
            state_notify,
            _io_task: io_task,
        })
    }

    fn lock_state(&self) -> MutexGuard<'_, SharedState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Return whether the underlying WebSocket connection has closed.
    #[must_use]
    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }

    /// Return the currently attached default page `sessionId`, if any.
    #[must_use]
    pub fn default_session_id(&self) -> Option<String> {
        self.lock_state().default_session_id.clone()
    }

    /// Set the active default page `sessionId`.
    pub fn set_default_session_id(&self, session_id: String) {
        let mut state = self.lock_state();
        if state.default_session_id.as_ref() != Some(&session_id) {
            state.nav_epoch = state.nav_epoch.saturating_add(1);
            state.main_frame_id = None;
            state.default_session_id = Some(session_id);
        }
    }

    pub(crate) fn navigation_epoch(&self) -> u64 {
        self.lock_state().nav_epoch
    }

    pub(crate) fn snapshot_epoch(&self) -> SnapshotEpoch {
        let state = self.lock_state();
        SnapshotEpoch {
            page: state.nav_epoch,
            frames: state.frame_epoch,
        }
    }

    // Install the snapshot's frame set only if the capture saw no navigation.
    pub(crate) fn track_snapshot(
        &self,
        epoch: SnapshotEpoch,
        frames: HashSet<(String, Option<String>)>,
    ) -> bool {
        let mut state = self.lock_state();
        if state.nav_epoch != epoch.page || state.frame_epoch != epoch.frames {
            return false;
        }
        state.current_frames = frames;
        true
    }

    pub(crate) fn frame_is_current(&self, id: &str, sid: Option<&str>) -> bool {
        self.lock_state()
            .current_frames
            .contains(&(id.to_owned(), sid.map(str::to_owned)))
    }

    // Already-loaded pages need not emit frameNavigated after attachment.
    pub(crate) fn remember_main_frame(&self, session: Option<&str>, frame: &Value) {
        let mut state = self.lock_state();
        if state.default_session_id.as_deref() == session && state.main_frame_id.is_none() {
            state.main_frame_id = frame
                .get("id")
                .and_then(Value::as_str)
                .filter(|id| !id.is_empty())
                .map(str::to_owned);
        }
    }

    // Flat session IDs belong to one connection. A persisted child ref can
    // only be rebound to the same unique target under our active page.
    pub(crate) fn child_target_for_ref(&self, frame_id: &str) -> Option<AttachedTargetInfo> {
        if frame_id.is_empty() {
            return None;
        }
        let state = self.lock_state();
        let mut matches = state
            .attached_targets
            .values()
            .filter(|target| target.target_type == "iframe" && target.target_id == frame_id);
        let child = matches.next()?;
        if matches.next().is_some() || !state.is_page_child(child) {
            return None;
        }
        Some(child.clone())
    }

    pub(crate) fn child_session_for_ref(&self, frame_id: &str, url: &str) -> Option<String> {
        let child = self.child_target_for_ref(frame_id)?;
        (!url.is_empty() && child.url == url).then_some(child.session_id)
    }

    /// Return all currently attached target sessions tracked by this client.
    #[must_use]
    pub fn attached_targets(&self) -> Vec<AttachedTargetInfo> {
        self.lock_state()
            .attached_targets
            .values()
            .cloned()
            .collect()
    }

    /// Return attached child `iframe` (OOPIF) target sessions distinct from the default page.
    #[must_use]
    pub fn child_iframe_sessions(&self) -> Vec<AttachedTargetInfo> {
        let guard = self.lock_state();
        guard
            .attached_targets
            .values()
            .filter(|target| target.target_type == "iframe" && guard.is_page_child(target))
            .cloned()
            .collect()
    }

    /// Subscribe before sampling the child so a navigation since attachment is visible
    /// even if it happened before the first snapshot enabled the Page domain.
    pub(crate) async fn refresh_child_frame_tree(
        &self,
        child: &AttachedTargetInfo,
    ) -> Option<(AttachedTargetInfo, Value)> {
        let sid = Some(child.session_id.as_str());
        self.send_on_session(sid, "Page.enable", json!({}))
            .await
            .ok()?;
        let tree = self
            .send_on_session(sid, "Page.getFrameTree", json!({}))
            .await
            .ok()?;
        let frame = tree.pointer("/frameTree/frame")?;
        if frame.get("id")?.as_str()? != child.target_id {
            return None;
        }
        let mut state = self.lock_state();
        let live = state.attached_targets.get(&child.session_id)?;
        if live.target_id != child.target_id
            || live.target_type != "iframe"
            || !state.is_page_child(live)
        {
            return None;
        }
        let live = state.attached_targets.get_mut(&child.session_id)?;
        // A navigation event consumed while awaiting the reply takes precedence.
        if live.url == child.url {
            live.url = frame_url(frame)?;
        }
        Some((live.clone(), tree))
    }

    /// Return the last observed main-frame URL (raw; callers must scrub before logging).
    #[must_use]
    pub fn current_url(&self) -> String {
        self.lock_state().current_url.clone()
    }

    /// Return a cloned snapshot of all entries currently in the bounded scrubbed log ring buffer.
    #[must_use]
    pub fn logs_snapshot(&self) -> Vec<CapturedPageLog> {
        self.lock_state().logs.iter().cloned().collect()
    }

    /// Append a scrubbed log entry to the bounded ring buffer (FIFO drop-oldest).
    pub fn push_log(&self, entry: CapturedPageLog) {
        self.lock_state().push_log(entry);
    }

    /// Clear all buffered log entries.
    pub fn clear_logs(&self) {
        self.lock_state().logs.clear();
    }

    /// Read a point-in-time snapshot of load and network-activity tracking state.
    pub(crate) fn load_tracker_snapshot(&self) -> LoadTrackerSnapshot {
        let guard = self.lock_state();
        LoadTrackerSnapshot {
            nav_epoch: guard.nav_epoch,
            dom_content_loaded: guard.dom_content_loaded,
            load_event_fired: guard.load_event_fired,
            inflight_urls: guard.inflight.values().map(|req| req.url.clone()).collect(),
            last_network_activity: guard.last_network_activity,
        }
    }

    /// Return the notification handle signalled whenever page/network/target events arrive.
    pub(crate) fn state_notify(&self) -> Arc<Notify> {
        Arc::clone(&self.state_notify)
    }

    /// Reset load flags ahead of an explicit navigation so `wait_for_load` observes the new load.
    pub(crate) fn prepare_for_navigation(&self) -> u64 {
        let mut guard = self.lock_state();
        // Invalidate refs even if the command times out before the frame event.
        // The load waiter still requires a subsequent event beyond this baseline.
        guard.nav_epoch = guard.nav_epoch.saturating_add(1);
        guard.dom_content_loaded = false;
        guard.load_event_fired = false;
        guard.nav_epoch
    }

    /// Attach to the session's active `"page"` target and enable core inspection domains.
    ///
    /// First invokes `Target.setAutoAttach({ autoAttach: true, waitForDebuggerOnStart: false,
    /// flatten: true })` (which works directly against `cdp_relay.rs`, where `Target.getTargets` is
    /// blocked by cookie/profile policy). If no `"page"` target was auto-attached (for example on a
    /// direct Chrome endpoint or mock server), falls back to `Target.getTargets` +
    /// `Target.attachToTarget({ targetId, flatten: true })`.
    pub async fn attach_default_page(&self) -> Result<AttachedTargetInfo, PageError> {
        // 1. Enable flat auto-attach on the root session (preferred path for `cdp_relay.rs`).
        let _ = self
            .send_on_session(
                None,
                "Target.setAutoAttach",
                json!({
                    "autoAttach": true,
                    "waitForDebuggerOnStart": false,
                    "flatten": true,
                }),
            )
            .await;

        let mut chosen = self.pick_attached_page_target();

        // 2. Fallback to `Target.getTargets` + `Target.attachToTarget` when auto-attach emitted none.
        if chosen.is_none() {
            let targets_res = self
                .send_on_session(None, "Target.getTargets", json!({}))
                .await
                .map_err(|err| {
                    PageError::NoTarget(format!(
                        "no page target attached via auto-attach and Target.getTargets failed: {err}"
                    ))
                })?;

            let target_infos = targets_res
                .get("targetInfos")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();

            let page_target = target_infos
                .iter()
                .filter(|info| info.get("type").and_then(Value::as_str) == Some("page"))
                .find(|info| {
                    info.get("url")
                        .and_then(Value::as_str)
                        .is_some_and(|u| !u.is_empty() && u != "about:blank")
                })
                .or_else(|| {
                    target_infos
                        .iter()
                        .find(|info| info.get("type").and_then(Value::as_str) == Some("page"))
                })
                .ok_or_else(|| {
                    PageError::NoTarget("no attachable page target found in session".to_owned())
                })?;

            let target_id = page_target
                .get("targetId")
                .and_then(Value::as_str)
                .filter(|id| !id.is_empty())
                .ok_or_else(|| {
                    PageError::NoTarget("page target missing targetId field".to_owned())
                })?
                .to_owned();
            let url = page_target
                .get("url")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned();
            let title = page_target
                .get("title")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned();

            let attach_res = self
                .send_on_session(
                    None,
                    "Target.attachToTarget",
                    json!({
                        "targetId": target_id,
                        "flatten": true,
                    }),
                )
                .await?;

            let session_id = attach_res
                .get("sessionId")
                .and_then(Value::as_str)
                .filter(|sid| !sid.is_empty())
                .ok_or_else(|| {
                    PageError::NoTarget("Target.attachToTarget returned no sessionId".to_owned())
                })?
                .to_owned();

            let info = AttachedTargetInfo {
                session_id: session_id.clone(),
                target_id,
                target_type: "page".to_owned(),
                url: url.clone(),
                title,
                parent_session_id: None,
            };
            {
                let mut guard = self.lock_state();
                if guard.current_url.is_empty() && !url.is_empty() {
                    guard.current_url = url;
                }
                guard
                    .attached_targets
                    .insert(session_id.clone(), info.clone());
            }
            chosen = Some(info);
        }

        let target = chosen.ok_or_else(|| {
            PageError::NoTarget("no attachable page target available in session".to_owned())
        })?;

        {
            let mut guard = self.lock_state();
            guard.default_session_id = Some(target.session_id.clone());
            if guard.current_url.is_empty() && !target.url.is_empty() {
                guard.current_url = target.url.clone();
            }
        }

        // 3. Best-effort enable core page domains; ignore optional failures on restricted/borrowed tabs.
        let sid = Some(target.session_id.as_str());
        for method in [
            "Page.enable",
            "DOM.enable",
            "Accessibility.enable",
            "Runtime.enable",
            "Log.enable",
            "Network.enable",
        ] {
            let _ = self.send_on_session(sid, method, json!({})).await;
        }
        // Best-effort OOPIF auto-attach on the attached page session.
        let _ = self
            .send_on_session(
                sid,
                "Target.setAutoAttach",
                json!({
                    "autoAttach": true,
                    "waitForDebuggerOnStart": false,
                    "flatten": true,
                }),
            )
            .await;

        Ok(target)
    }

    fn pick_attached_page_target(&self) -> Option<AttachedTargetInfo> {
        let guard = self.lock_state();
        if let Some(existing_sid) = &guard.default_session_id
            && let Some(existing) = guard.attached_targets.get(existing_sid)
            && existing.target_type == "page"
        {
            return Some(existing.clone());
        }
        guard
            .attached_targets
            .values()
            .filter(|t| t.target_type == "page")
            .find(|t| !t.url.is_empty() && t.url != "about:blank")
            .or_else(|| {
                guard
                    .attached_targets
                    .values()
                    .find(|t| t.target_type == "page")
            })
            .cloned()
    }

    /// Send a CDP command on the attached default page session using the default timeout.
    pub async fn send(&self, method: &str, params: Value) -> Result<Value, PageError> {
        let sid = self.default_session_id();
        self.send_with_timeout(sid.as_deref(), method, params, self.command_timeout)
            .await
    }

    /// Send a CDP command on an explicit flat `session_id` (or root browser session when `None`).
    pub async fn send_on_session(
        &self,
        session_id: Option<&str>,
        method: &str,
        params: Value,
    ) -> Result<Value, PageError> {
        self.send_with_timeout(session_id, method, params, self.command_timeout)
            .await
    }

    /// Send a CDP command on an explicit flat `session_id` with a custom per-command timeout.
    pub async fn send_with_timeout(
        &self,
        session_id: Option<&str>,
        method: &str,
        params: Value,
        timeout: Duration,
    ) -> Result<Value, PageError> {
        if self.is_closed() {
            return Err(PageError::Closed("CDP client is already closed".to_owned()));
        }

        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let mut msg = Map::new();
        msg.insert("id".to_owned(), Value::from(id));
        msg.insert("method".to_owned(), Value::String(method.to_owned()));
        msg.insert("params".to_owned(), object_or_empty(params));
        if let Some(sid) = session_id {
            msg.insert("sessionId".to_owned(), Value::String(sid.to_owned()));
        }
        let payload = serde_json::to_string(&Value::Object(msg)).map_err(|err| {
            PageError::Protocol(redact_session_token(
                &format!("failed to serialize CDP command {method}: {err}"),
                &self.token.0,
            ))
        })?;

        let (reply_tx, reply_rx) = oneshot::channel();
        self.cmd_tx
            .send(OutboundMsg::Send {
                id,
                method: method.to_owned(),
                payload,
                reply_tx,
            })
            .await
            .map_err(|_| PageError::Closed("CDP I/O task has stopped".to_owned()))?;

        match tokio::time::timeout(timeout, reply_rx).await {
            Ok(Ok(result)) => result,
            Ok(Err(_)) => Err(PageError::Closed(format!(
                "CDP connection closed while awaiting {method}"
            ))),
            Err(_) => {
                let _ = self.cmd_tx.try_send(OutboundMsg::Cancel { id });
                Err(PageError::Timeout {
                    operation: method.to_owned(),
                    timeout_ms: duration_to_u64_ms(timeout),
                })
            }
        }
    }

    /// Close the CDP WebSocket connection cleanly with RFC 6455 status code `1000` (keep session)
    /// or `4000` (abnormal cancel & immediate verified tab cleanup).
    pub async fn close(&self, abnormal: bool, reason: Option<&str>) -> Result<(), PageError> {
        if self.closed.swap(true, Ordering::AcqRel) {
            return Ok(());
        }
        let safe_reason = truncate_utf8_bytes(
            &redact_session_token(reason.unwrap_or(""), &self.token.0),
            MAX_WS_CLOSE_REASON_BYTES,
        );
        let (done_tx, done_rx) = oneshot::channel();
        if self
            .cmd_tx
            .send(OutboundMsg::Close {
                abnormal,
                reason: safe_reason,
                done_tx,
            })
            .await
            .is_ok()
        {
            let _ = tokio::time::timeout(Duration::from_secs(2), done_rx).await;
        }
        Ok(())
    }
}

struct PendingEntry {
    method: String,
    reply_tx: oneshot::Sender<Result<Value, PageError>>,
}

async fn run_io_loop(
    mut ws: tokio_tungstenite::WebSocketStream<UnixStream>,
    mut cmd_rx: mpsc::Receiver<OutboundMsg>,
    closed: Arc<AtomicBool>,
    state: Arc<Mutex<SharedState>>,
    state_notify: Arc<Notify>,
    token: RedactedToken,
) {
    let mut pending: HashMap<u64, PendingEntry> = HashMap::new();
    let mut close_reason = "CDP WebSocket closed".to_owned();

    loop {
        tokio::select! {
            outbound = cmd_rx.recv() => {
                match outbound {
                    Some(OutboundMsg::Send { id, method, payload, reply_tx }) => {
                        pending.insert(id, PendingEntry { method, reply_tx });
                        let send_res = tokio::time::timeout(
                            WS_WRITE_TIMEOUT,
                            ws.send(Message::text(payload)),
                        ).await;
                        match send_res {
                            Ok(Ok(())) => {}
                            Ok(Err(err)) => {
                                close_reason = redact_session_token(
                                    &format!("CDP WebSocket write error: {err}"),
                                    &token.0,
                                );
                                break;
                            }
                            Err(_) => {
                                close_reason = "CDP WebSocket write timed out".to_owned();
                                break;
                            }
                        }
                    }
                    Some(OutboundMsg::Cancel { id }) => {
                        pending.remove(&id);
                    }
                    Some(OutboundMsg::Close { abnormal, reason, done_tx }) => {
                        let code = if abnormal {
                            CloseCode::Library(WS_CLOSE_ABNORMAL_SESSION)
                        } else {
                            CloseCode::Normal
                        };
                        let frame = CloseFrame {
                            code,
                            reason: reason.into(),
                        };
                        let _ = tokio::time::timeout(WS_CLOSE_TIMEOUT, ws.close(Some(frame))).await;
                        let _ = done_tx.send(());
                        close_reason = if abnormal {
                            "CDP client closed abnormally (4000)".to_owned()
                        } else {
                            "CDP client closed normally (1000)".to_owned()
                        };
                        break;
                    }
                    None => {
                        let frame = CloseFrame {
                            code: CloseCode::Normal,
                            reason: "".into(),
                        };
                        let _ = tokio::time::timeout(WS_CLOSE_TIMEOUT, ws.close(Some(frame))).await;
                        break;
                    }
                }
            }
            incoming = ws.next() => {
                match incoming {
                    Some(Ok(Message::Text(text))) => {
                        handle_incoming_text(
                            text.as_str(),
                            &mut pending,
                            &state,
                            &state_notify,
                            &token.0,
                        );
                    }
                    Some(Ok(Message::Ping(payload))) => {
                        let pong_res = tokio::time::timeout(
                            WS_WRITE_TIMEOUT,
                            ws.send(Message::Pong(payload)),
                        ).await;
                        if !matches!(pong_res, Ok(Ok(()))) {
                            close_reason = "CDP WebSocket pong send failed".to_owned();
                            break;
                        }
                    }
                    Some(Ok(Message::Pong(_))) => {}
                    Some(Ok(Message::Close(_))) => {
                        close_reason = "peer closed CDP WebSocket".to_owned();
                        break;
                    }
                    Some(Ok(_)) => {}
                    Some(Err(err)) => {
                        close_reason = redact_session_token(
                            &format!("CDP WebSocket read error: {err}"),
                            &token.0,
                        );
                        break;
                    }
                    None => {
                        close_reason = "CDP WebSocket EOF".to_owned();
                        break;
                    }
                }
            }
        }
    }

    closed.store(true, Ordering::Release);
    for (_, entry) in pending.drain() {
        let _ = entry.reply_tx.send(Err(PageError::Closed(format!(
            "{close_reason} (pending {})",
            entry.method
        ))));
    }
    state_notify.notify_waiters();
}

fn handle_incoming_text(
    text: &str,
    pending: &mut HashMap<u64, PendingEntry>,
    state: &Arc<Mutex<SharedState>>,
    state_notify: &Arc<Notify>,
    token: &str,
) {
    let Ok(message) = serde_json::from_str::<Value>(text) else {
        tracing::debug!("ignoring non-JSON CDP frame");
        return;
    };

    if let Some(id) = message.get("id").and_then(Value::as_u64) {
        if let Some(entry) = pending.remove(&id) {
            let outcome = if let Some(err_obj) = message.get("error") {
                let code = err_obj
                    .get("code")
                    .and_then(Value::as_i64)
                    .unwrap_or(-32000);
                let raw_msg = err_obj
                    .get("message")
                    .and_then(Value::as_str)
                    .unwrap_or("CDP command failed");
                let safe_msg = redact_session_token(raw_msg, token);
                Err(PageError::CdpCommand {
                    method: entry.method,
                    code,
                    message: safe_msg,
                })
            } else {
                Ok(message
                    .get("result")
                    .cloned()
                    .unwrap_or_else(|| Value::Object(Map::new())))
            };
            let _ = entry.reply_tx.send(outcome);
        }
        return;
    }

    if let Some(method) = message.get("method").and_then(Value::as_str) {
        let session_id = message.get("sessionId").and_then(Value::as_str);
        let params = message.get("params").unwrap_or(&Value::Null);
        let mut guard = state.lock().unwrap_or_else(PoisonError::into_inner);
        handle_cdp_event(&mut guard, session_id, method, params);
        drop(guard);
        state_notify.notify_waiters();
    }
}

fn handle_cdp_event(
    state: &mut SharedState,
    event_session_id: Option<&str>,
    method: &str,
    params: &Value,
) {
    match method {
        "Target.attachedToTarget" => {
            let Some(sid) = params
                .get("sessionId")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
            else {
                return;
            };
            let info = params.get("targetInfo").unwrap_or(&Value::Null);
            let target_id = info
                .get("targetId")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned();
            let target_type = info
                .get("type")
                .and_then(Value::as_str)
                .unwrap_or("page")
                .to_owned();
            let url = info
                .get("url")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned();
            let title = info
                .get("title")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned();

            if target_type == "page" && state.current_url.is_empty() && !url.is_empty() {
                state.current_url = url.clone();
            }
            state.attached_targets.insert(
                sid.to_owned(),
                AttachedTargetInfo {
                    session_id: sid.to_owned(),
                    target_id,
                    target_type,
                    url,
                    title,
                    parent_session_id: event_session_id.map(str::to_owned),
                },
            );
        }
        "Target.detachedFromTarget" => {
            if let Some(sid) = params.get("sessionId").and_then(Value::as_str) {
                if let Some(target) = state.attached_targets.remove(sid)
                    && target.target_type == "iframe"
                    && state.is_page_child(&target)
                {
                    state.expire_child_session(sid);
                }
                if state.default_session_id.as_deref() == Some(sid) {
                    state.nav_epoch = state.nav_epoch.saturating_add(1);
                    state.main_frame_id = None;
                    state.default_session_id = None;
                }
            }
        }
        "Target.targetInfoChanged" => {
            if let Some(info) = params.get("targetInfo")
                && let Some(target_id) = info.get("targetId").and_then(Value::as_str)
            {
                let url = info.get("url").and_then(Value::as_str);
                let title = info.get("title").and_then(Value::as_str);
                for target in state.attached_targets.values_mut() {
                    if target.target_id == target_id {
                        if let Some(u) = url {
                            u.clone_into(&mut target.url);
                        }
                        if let Some(t) = title {
                            t.clone_into(&mut target.title);
                        }
                    }
                }
            }
        }
        "Page.frameNavigated" => {
            let is_default_session = event_session_id.is_none()
                || state.default_session_id.as_deref() == event_session_id;
            let is_main_frame = params.pointer("/frame/parentId").is_none_or(Value::is_null);
            if is_default_session && !is_main_frame {
                if let Some(id) = params.pointer("/frame/id").and_then(Value::as_str) {
                    state.advance_frame(id, None);
                }
            } else if let Some(frame) = params.get("frame")
                && let Some(url) = frame_url(frame)
            {
                let id = frame
                    .get("id")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty());
                state.observe_navigation(event_session_id, id, &url, false);
            }
        }
        "Page.frameDetached" => {
            if let Some(id) = params.get("frameId").and_then(Value::as_str) {
                match event_session_id {
                    Some(sid) if Some(sid) != state.default_session_id.as_deref() => {
                        state.observe_child_frame(sid, id, None)
                    }
                    _ => state.advance_frame(id, None),
                }
            }
        }
        "Page.navigatedWithinDocument" => {
            if let Some(url) = params.get("url").and_then(Value::as_str) {
                let id = params
                    .get("frameId")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty());
                state.observe_navigation(event_session_id, id, url, true);
            }
        }
        "Page.domContentEventFired" => {
            let is_default = event_session_id.is_none()
                || state.default_session_id.as_deref() == event_session_id;
            if is_default {
                state.dom_content_loaded = true;
            }
        }
        "Page.loadEventFired" => {
            let is_default = event_session_id.is_none()
                || state.default_session_id.as_deref() == event_session_id;
            if is_default {
                state.dom_content_loaded = true;
                state.load_event_fired = true;
            }
        }
        "Page.lifecycleEvent" => {
            let is_default = event_session_id.is_none()
                || state.default_session_id.as_deref() == event_session_id;
            if is_default && let Some(name) = params.get("name").and_then(Value::as_str) {
                match name {
                    "DOMContentLoaded" => state.dom_content_loaded = true,
                    "load" => {
                        state.dom_content_loaded = true;
                        state.load_event_fired = true;
                    }
                    _ => {}
                }
            }
        }
        "Network.requestWillBeSent" => {
            let resource_type = params
                .get("type")
                .and_then(Value::as_str)
                .unwrap_or_default();
            if resource_type.eq_ignore_ascii_case("websocket")
                || resource_type.eq_ignore_ascii_case("eventsource")
            {
                return;
            }
            if let Some(req_id) = params.get("requestId").and_then(Value::as_str) {
                let http_method = params
                    .pointer("/request/method")
                    .and_then(Value::as_str)
                    .unwrap_or("GET")
                    .to_owned();
                let url = params
                    .pointer("/request/url")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_owned();
                if state.inflight.len() >= MAX_TRACKED_INFLIGHT_REQUESTS {
                    state.inflight.clear();
                }
                state.inflight.insert(
                    req_id.to_owned(),
                    InflightRequest {
                        method: http_method,
                        url,
                    },
                );
                state.last_network_activity = Instant::now();
            }
        }
        "Network.loadingFinished" => {
            if let Some(req_id) = params.get("requestId").and_then(Value::as_str) {
                state.inflight.remove(req_id);
                state.last_network_activity = Instant::now();
            }
        }
        "Network.loadingFailed" => {
            let req_id = params.get("requestId").and_then(Value::as_str);
            let tracked = req_id.and_then(|id| state.inflight.remove(id));
            state.last_network_activity = Instant::now();
            let err_text = params
                .get("errorText")
                .and_then(Value::as_str)
                .unwrap_or("request failed");
            let http_method = tracked
                .as_ref()
                .map_or_else(|| "GET".to_owned(), |r| r.method.clone());
            let raw_url = tracked.map(|r| r.url).unwrap_or_default();
            let safe_url = scrub_sensitive_text(&raw_url);
            let text = if safe_url.is_empty() {
                format!("{http_method} -> {err_text}")
            } else {
                format!("{http_method} {safe_url} -> {err_text}")
            };
            let page_url = state.current_url.clone();
            state.push_log(CapturedPageLog {
                timestamp_ms: now_unix_ms(),
                page_url,
                source: LogSource::Network,
                level: LogLevel::Error,
                text,
                method: Some(http_method),
                request_url: if safe_url.is_empty() {
                    None
                } else {
                    Some(safe_url)
                },
                status: None,
            });
        }
        "Network.responseReceived" => {
            let req_id = params.get("requestId").and_then(Value::as_str);
            let tracked = req_id.and_then(|id| state.inflight.remove(id));
            state.last_network_activity = Instant::now();
            let status_u64 = params
                .pointer("/response/status")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            if status_u64 >= 400 {
                let status = u16::try_from(status_u64).unwrap_or(u16::MAX);
                let http_method = tracked
                    .as_ref()
                    .map_or_else(|| "GET".to_owned(), |r| r.method.clone());
                let raw_url = params
                    .pointer("/response/url")
                    .and_then(Value::as_str)
                    .map(str::to_owned)
                    .or_else(|| tracked.map(|r| r.url))
                    .unwrap_or_default();
                let safe_url = scrub_sensitive_text(&raw_url);
                let level = if status >= 500 {
                    LogLevel::Error
                } else {
                    LogLevel::Warn
                };
                let text = format!("{http_method} {safe_url} -> HTTP {status}");
                let page_url = state.current_url.clone();
                state.push_log(CapturedPageLog {
                    timestamp_ms: now_unix_ms(),
                    page_url,
                    source: LogSource::Network,
                    level,
                    text,
                    method: Some(http_method),
                    request_url: if safe_url.is_empty() {
                        None
                    } else {
                        Some(safe_url)
                    },
                    status: Some(status),
                });
            }
        }
        "Runtime.consoleAPICalled" => {
            let console_type = params.get("type").and_then(Value::as_str).unwrap_or("log");
            let level = normalize_console_level(console_type);
            let text = format_console_args(params.get("args"));
            let page_url = state.current_url.clone();
            state.push_log(CapturedPageLog {
                timestamp_ms: now_unix_ms(),
                page_url,
                source: LogSource::Console,
                level,
                text,
                method: None,
                request_url: None,
                status: None,
            });
        }
        "Runtime.exceptionThrown" => {
            let details = params.get("exceptionDetails").unwrap_or(&Value::Null);
            let description = details
                .pointer("/exception/description")
                .and_then(Value::as_str)
                .or_else(|| details.pointer("/exception/value").and_then(Value::as_str))
                .or_else(|| details.get("text").and_then(Value::as_str))
                .unwrap_or("uncaught exception");
            let page_url = state.current_url.clone();
            state.push_log(CapturedPageLog {
                timestamp_ms: now_unix_ms(),
                page_url,
                source: LogSource::PageError,
                level: LogLevel::Error,
                text: description.to_owned(),
                method: None,
                request_url: None,
                status: None,
            });
        }
        "Log.entryAdded" => {
            let entry = params.get("entry").unwrap_or(&Value::Null);
            let raw_level = entry.get("level").and_then(Value::as_str).unwrap_or("info");
            let level = match raw_level {
                "error" => LogLevel::Error,
                "warning" => LogLevel::Warn,
                "verbose" => LogLevel::Debug,
                _ => LogLevel::Info,
            };
            let source = if entry.get("source").and_then(Value::as_str) == Some("network") {
                LogSource::Network
            } else {
                LogSource::Console
            };
            let text = entry
                .get("text")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned();
            let req_url = entry
                .get("url")
                .and_then(Value::as_str)
                .filter(|u| !u.is_empty())
                .map(str::to_owned);
            let page_url = state.current_url.clone();
            state.push_log(CapturedPageLog {
                timestamp_ms: now_unix_ms(),
                page_url,
                source,
                level,
                text,
                method: None,
                request_url: req_url,
                status: None,
            });
        }
        _ => {}
    }
}

fn normalize_console_level(console_type: &str) -> LogLevel {
    match console_type {
        "error" | "assert" => LogLevel::Error,
        "warning" | "warn" => LogLevel::Warn,
        "info" => LogLevel::Info,
        "debug" | "trace" => LogLevel::Debug,
        _ => LogLevel::Log,
    }
}

fn format_console_args(args: Option<&Value>) -> String {
    let Some(items) = args.and_then(Value::as_array) else {
        return String::new();
    };
    let mut parts = Vec::with_capacity(items.len());
    for arg in items {
        if let Some(val) = arg.get("value") {
            match val {
                Value::String(s) => parts.push(s.clone()),
                Value::Null => parts.push("null".to_owned()),
                other => parts.push(other.to_string()),
            }
        } else if let Some(desc) = arg.get("description").and_then(Value::as_str) {
            parts.push(desc.to_owned());
        } else if let Some(unser) = arg.get("unserializableValue").and_then(Value::as_str) {
            parts.push(unser.to_owned());
        } else if let Some(ty) = arg.get("type").and_then(Value::as_str) {
            parts.push(ty.to_owned());
        }
    }
    parts.join(" ")
}

fn object_or_empty(value: Value) -> Value {
    match value {
        Value::Object(map) => Value::Object(map),
        _ => Value::Object(Map::new()),
    }
}

pub(crate) fn now_unix_ms() -> u64 {
    let millis = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis();
    u64::try_from(millis).unwrap_or(u64::MAX)
}

fn duration_to_u64_ms(duration: Duration) -> u64 {
    u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
}

// CDP Frame splits off the fragment, while navigatedWithinDocument supplies a full URL.
pub(crate) fn frame_url(frame: &Value) -> Option<String> {
    let mut url = frame.get("url")?.as_str()?.to_owned();
    if let Some(fragment) = frame.get("urlFragment").and_then(Value::as_str) {
        url.push_str(fragment);
    }
    Some(url)
}

/// Collect unique frame IDs from a `Page.getFrameTree` response payload.
pub(crate) fn collect_frame_tree_children(
    frame_tree: &Value,
    seen: &mut HashSet<String>,
) -> Vec<(String, String, Option<String>)> {
    let mut out = Vec::new();
    if let Some(root) = frame_tree.get("frameTree") {
        if let Some(main_id) = root.pointer("/frame/id").and_then(Value::as_str) {
            seen.insert(main_id.to_owned());
        }
        walk_frame_tree_node(root, &mut out);
    }
    out
}

fn walk_frame_tree_node(node: &Value, out: &mut Vec<(String, String, Option<String>)>) {
    let Some(children) = node.get("childFrames").and_then(Value::as_array) else {
        return;
    };
    for child in children {
        if let Some(frame) = child.get("frame")
            && let Some(id) = frame.get("id").and_then(Value::as_str)
        {
            let url = frame_url(frame).unwrap_or_default();
            let name = frame
                .get("name")
                .and_then(Value::as_str)
                .filter(|n| !n.is_empty())
                .map(str::to_owned);
            out.push((id.to_owned(), url, name));
        }
        walk_frame_tree_node(child, out);
    }
}

#[cfg(test)]
mod navigation_tests {
    use super::*;
    use crate::page::{PageEngine, SnapshotOptions};

    const MAIN: &str = "https://app.example/";
    const CHILD: &str = "https://widget.example/";

    fn client(child_url: &str) -> (CdpClient, mpsc::Receiver<OutboundMsg>) {
        let mut state = SharedState::new(10);
        for (parent, sid, id, kind, url) in [
            (None, "main", "page", "page", MAIN),
            (Some("main"), "child", "widget", "iframe", child_url),
            (None, "other", "other-page", "page", MAIN),
            (Some("other"), "foreign", "foreign-widget", "iframe", CHILD),
        ] {
            handle_cdp_event(
                &mut state,
                parent,
                "Target.attachedToTarget",
                &json!({
                    "sessionId": sid, "targetInfo": {"targetId":id, "type":kind, "url":url}
                }),
            );
        }
        state.default_session_id = Some("main".into());
        let (cmd_tx, rx) = mpsc::channel(8);
        let client = CdpClient {
            cmd_tx,
            next_id: AtomicU64::new(1),
            command_timeout: DEFAULT_CDP_COMMAND_TIMEOUT,
            closed: Arc::new(AtomicBool::new(false)),
            token: RedactedToken(String::new()),
            state: Arc::new(Mutex::new(state)),
            state_notify: Arc::new(Notify::new()),
            _io_task: tokio::spawn(async {}),
        };
        (client, rx)
    }

    fn check_child_navigation(method: &str, params: Value) {
        let (client, _) = client(CHILD);
        let epoch = client.navigation_epoch();
        assert_eq!(
            client.child_session_for_ref("widget", CHILD).as_deref(),
            Some("child")
        );
        handle_cdp_event(&mut client.lock_state(), Some("child"), method, &params);
        assert_eq!(
            client.child_session_for_ref("widget", CHILD),
            None,
            "{method}"
        );
        assert_eq!(
            client
                .child_session_for_ref("widget", "https://widget.example/next")
                .as_deref(),
            Some("child")
        );
        assert_eq!(client.current_url(), MAIN);
        assert_eq!(client.navigation_epoch(), epoch);
    }

    #[tokio::test]
    async fn child_commit_rejects_only_the_old_frame_url() {
        check_child_navigation(
            "Page.frameNavigated",
            json!({"frame":{"id":"widget","parentId":"page","url":"https://widget.example/next"}}),
        );
    }

    #[tokio::test]
    async fn child_history_rejects_only_the_old_frame_url() {
        check_child_navigation(
            "Page.navigatedWithinDocument",
            json!({"frameId":"widget","url":"https://widget.example/next"}),
        );
    }

    #[tokio::test]
    async fn same_document_expires_refs_only_for_the_main_frame() {
        let (client, _) = client(CHILD);
        let mut state = client.lock_state();
        let full = json!({"frame":{"id":"root","url":MAIN}});
        handle_cdp_event(&mut state, Some("main"), "Page.frameNavigated", &full);
        let epoch = state.nav_epoch;
        let next = "https://app.example/#next";
        handle_cdp_event(
            &mut state,
            Some("main"),
            "Page.navigatedWithinDocument",
            &json!({"frameId":"root","url":next}),
        );
        assert_eq!(state.current_url, next);
        assert_eq!(state.attached_targets["main"].url, next);
        assert!(state.nav_epoch > epoch);
        let epoch = state.nav_epoch;
        handle_cdp_event(&mut state, None, "Page.frameNavigated", &full);
        assert_eq!(state.current_url, MAIN);
        assert!(state.nav_epoch > epoch);
    }

    #[tokio::test]
    async fn same_document_navigation_unblocks_readiness_without_faking_load() {
        let (client, _) = client(CHILD);
        let baseline = client.prepare_for_navigation();
        handle_cdp_event(
            &mut client.lock_state(),
            Some("main"),
            "Page.navigatedWithinDocument",
            &json!({"frameId":"page","url":"https://app.example/#next"}),
        );
        let load = client.load_tracker_snapshot();
        assert!(load.nav_epoch > baseline);
        assert!(!load.dom_content_loaded && !load.load_event_fired);
    }

    #[tokio::test]
    async fn other_sessions_and_nested_frames_cannot_change_the_target_urls() {
        let (client, _) = client(CHILD);
        let mut state = client.lock_state();
        for (session, frame) in [
            (Some("other"), "page"),
            (Some("other"), "widget"),
            (Some("child"), "nested"),
            (Some("main"), "nested"),
            (None, "nested"),
            (Some("gone"), "widget"),
        ] {
            handle_cdp_event(
                &mut state,
                session,
                "Page.navigatedWithinDocument",
                &json!({"frameId":frame,"url":"https://other.example/"}),
            );
            handle_cdp_event(
                &mut state,
                session,
                "Page.frameNavigated",
                &json!({"frame":{"id":frame,"parentId":"outer","url":"https://other.example/"}}),
            );
        }
        assert_eq!(state.current_url, MAIN);
        assert_eq!(state.attached_targets["main"].url, MAIN);
        assert_eq!(state.attached_targets["child"].url, CHILD);
        assert_eq!(state.nav_epoch, 0);
    }

    #[tokio::test]
    async fn nested_events_expire_only_the_owning_child_document() {
        let (client, _) = client(CHILD);
        for (method, params) in [
            (
                "Page.navigatedWithinDocument",
                json!({"frameId":"nested","url":CHILD}),
            ),
            (
                "Page.frameNavigated",
                json!({"frame":{"id":"nested","parentId":"widget","url":CHILD}}),
            ),
            (
                "Page.frameDetached",
                json!({"frameId":"nested","reason":"remove"}),
            ),
        ] {
            let before = client.snapshot_epoch();
            let tracked = HashSet::from([
                ("nested".into(), Some("child".into())),
                ("nested".into(), None),
                ("widget".into(), Some("child".into())),
                ("sibling".into(), Some("child".into())),
                ("page".into(), None),
            ]);
            assert!(client.track_snapshot(before, tracked.clone()));
            handle_cdp_event(&mut client.lock_state(), Some("foreign"), method, &params);
            assert_eq!(client.snapshot_epoch(), before);
            assert!(client.frame_is_current("nested", Some("child")));
            handle_cdp_event(&mut client.lock_state(), Some("child"), method, &params);
            assert!(
                !client.frame_is_current("nested", Some("child")),
                "{method}"
            );
            // The main session may use the same local frame identifier.
            assert!(client.frame_is_current("nested", None));
            assert!(client.frame_is_current("page", None));
            for id in ["widget", "sibling"] {
                assert!(client.frame_is_current(id, Some("child")));
            }
            assert_eq!(client.current_url(), MAIN);
            assert_eq!(
                client.child_session_for_ref("widget", CHILD).as_deref(),
                Some("child")
            );
            assert!(!client.track_snapshot(before, tracked));
        }
    }

    #[tokio::test]
    async fn detaching_the_owning_target_expires_its_inline_descendants() {
        let (client, _) = client(CHILD);
        let tracked = HashSet::from([
            ("page".into(), None),
            ("widget".into(), Some("child".into())),
            ("nested".into(), Some("child".into())),
        ]);
        assert!(client.track_snapshot(client.snapshot_epoch(), tracked));
        handle_cdp_event(
            &mut client.lock_state(),
            Some("main"),
            "Target.detachedFromTarget",
            &json!({"sessionId":"child"}),
        );
        assert!(client.frame_is_current("page", None));
        assert!(!client.frame_is_current("widget", Some("child")));
        assert!(!client.frame_is_current("nested", Some("child")));
        assert!(client.child_target_for_ref("widget").is_none());
    }

    #[tokio::test]
    async fn frame_detach_invalidates_only_the_tracked_child_on_its_page() {
        let (client, _) = client(CHILD);
        let before = client.snapshot_epoch();
        let frames = HashSet::from([("local".to_owned(), None), ("root".to_owned(), None)]);
        assert!(client.track_snapshot(before, frames.clone()));
        let detached = json!({"frameId":"local","reason":"remove"});
        for sid in ["other", "main"] {
            handle_cdp_event(
                &mut client.lock_state(),
                Some(sid),
                "Page.frameDetached",
                &detached,
            );
            assert_eq!(client.frame_is_current("local", None), sid == "other");
            assert!(client.frame_is_current("root", None));
        }
        assert!(!client.track_snapshot(before, frames));
        assert!(!client.frame_is_current("local", None));
    }

    #[tokio::test]
    async fn snapshot_subscribes_before_reading_the_current_child_url() -> Result<(), PageError> {
        let (client, mut rx) = client("");
        let engine = PageEngine::from_client(client);
        let mut subscribed = false;
        let fresh = "https://widget.example/#ready";
        let respond = async {
            while let Some(OutboundMsg::Send {
                method,
                payload,
                reply_tx,
                ..
            }) = rx.recv().await
            {
                let msg: Value = serde_json::from_str(&payload).unwrap_or_default();
                assert!(matches!(msg["sessionId"].as_str(), Some("main" | "child")));
                let child = msg["sessionId"] == "child";
                let result = match method.as_str() {
                    "Page.enable" if child => {
                        subscribed = true;
                        json!({})
                    }
                    "Page.getFrameTree" if child => {
                        assert!(subscribed);
                        json!({"frameTree":{"frame":{"id":"widget","url":CHILD,"urlFragment":"#ready"}}})
                    }
                    "Page.getFrameTree" => json!({"frameTree":{"frame":{"id":"root","url":MAIN},
                        "childFrames":[{"frame":{"id":"local","url":"https://app.example/frame"}}]
                    }}),
                    "Accessibility.getFullAXTree" => json!({"nodes":[{
                        "nodeId":"1","role":{"value":"button"},"name":{"value":"Save"},"backendDOMNodeId":42
                    }]}),
                    _ => json!({}),
                };
                let _ = reply_tx.send(Ok(result));
            }
        };
        let snapshot = tokio::select! {
            result = engine.snapshot(SnapshotOptions::default()) => result?,
            () = respond => return Err(PageError::Closed("test channel closed".into())),
        };
        assert!(subscribed);
        assert_eq!(snapshot.refs["e2"].frame_id.as_deref(), Some("local"));
        assert_eq!(snapshot.refs["e3"].frame_url.as_deref(), Some(fresh));
        assert!(engine.resolve_ref("e2").is_ok());
        handle_cdp_event(
            &mut engine.client().lock_state(),
            Some("main"),
            "Page.navigatedWithinDocument",
            &json!({"frameId":"local","url":"https://app.example/frame?next"}),
        );
        assert!(engine.resolve_ref("e1").is_ok());
        assert!(engine.resolve_ref("e3").is_ok());
        let local_expired = engine.resolve_ref("e2").is_err();
        assert_eq!(
            engine
                .client()
                .child_session_for_ref("widget", fresh)
                .as_deref(),
            Some("child")
        );
        handle_cdp_event(
            &mut engine.client().lock_state(),
            Some("child"),
            "Page.navigatedWithinDocument",
            &json!({"frameId":"widget","url":fresh}),
        );
        assert!(engine.resolve_ref("e1").is_ok());
        assert_eq!(
            (local_expired, engine.resolve_ref("e3").is_err()),
            (true, true)
        );
        // A stale child must fail before even trying DOM.resolveNode.
        tokio::select! {
            result = engine.inspect_ref("e3") => assert!(matches!(result, Err(PageError::TargetNotFound(_)))),
            _ = rx.recv() => return Err(PageError::Protocol("unexpected child command".into())),
        }
        let route = "https://app.example/route";
        handle_cdp_event(
            &mut engine.client().lock_state(),
            Some("main"),
            "Page.navigatedWithinDocument",
            &json!({"frameId":"root","url":route}),
        );
        assert_eq!(engine.client().current_url(), route);
        assert!(matches!(
            engine.resolve_ref("e1"),
            Err(PageError::TargetNotFound(_))
        ));
        Ok(())
    }
}
