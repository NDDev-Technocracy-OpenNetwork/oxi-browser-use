//! Pure-Rust declarative CDP page engine operating directly over a session's private `AF_UNIX`
//! `cdp.sock` (`ws://localhost/session/<token>`).
//!
//! Provides zero-Node/zero-Bun declarative page automation with output-quality parity against
//! `packages/executor/src/{snapshot.ts,content.ts,visual.ts,security.ts}`:
//! - Direct `AF_UNIX` WebSocket CDP client ([`cdp_client`]) with Ping/Pong keepalive, bounded
//!   scrubbed event ring buffer, and `1000`/`4000` close codes.
//! - Compact accessibility tree snapshots, deterministic `e1..eN` refs, Shadow DOM & iframe
//!   stitching, contextual search, and line-level smart diffs ([`snapshot`]).
//! - Semantic GitHub-Flavored Markdown extraction, clean HTML serialization, and precision secret
//!   scrubbing ([`content`]).
//! - Declarative actions (`navigate`, `click`, `fill` with fail-closed password refusal,
//!   `select_option`, `press_key`), DOM inspection (`inspect`), filtered/folded `logs`, and
//!   high-fidelity clean or 24-wide batched accessibility-labeled `screenshot` ([`actions`]).

pub mod actions;
pub mod cdp_client;
pub mod content;
pub mod driver;
pub mod snapshot;

use std::path::Path;
use std::sync::{Mutex, MutexGuard, PoisonError};

use cdp_client::SnapshotEpoch;
use oxi_browser_use_contract::Refusal;
use thiserror::Error;

pub use actions::{
    AccessibilityBadgePlacement, BadgeCandidate, ClickResult, DEFAULT_MAX_SCREENSHOT_LABELS,
    ElementAriaState, ElementInputState, ElementInspection, ElementScrollState, FillResult,
    FormattedLogEntry, GetLatestLogsOptions, MEASURE_CANDIDATE_BATCH_SIZE, Rect, ScreenshotFormat,
    ScreenshotOptions, ScreenshotResult, SelectOptionResult, ViewportOverride,
    WaitForPageLoadOptions, WaitForPageLoadResult, build_badge_overlay_css,
    build_clean_capture_css, capture_screenshot, click_ref, click_selector,
    compute_badge_placements, decode_base64, fill_ref, fill_selector, filter_and_fold_logs,
    get_latest_logs, inspect_ref, inspect_selector, intersect_rects, navigate_and_wait, press_key,
    read_png_dimensions, select_option_ref, select_option_selector, wait_for_load,
};
pub use cdp_client::{
    AttachedTargetInfo, CapturedPageLog, CdpClient, CdpClientConfig, DEFAULT_CDP_COMMAND_TIMEOUT,
    DEFAULT_CDP_CONNECT_TIMEOUT, DEFAULT_LOG_RING_CAPACITY, LogLevel, LogSource,
    WS_CLOSE_ABNORMAL_SESSION, WS_CLOSE_NORMAL, redact_session_token, truncate_utf8_bytes,
    validate_cdp_socket_path, validate_session_token,
};
pub use content::{
    CleanHtmlOptions, CleanHtmlResult, MarkdownExtractionOptions, MarkdownExtractionStats,
    PageMarkdownResult, SemanticDomNode, SemanticElementNode, capture_clean_html,
    capture_page_markdown, clean_html_string, is_secret_input_descriptor,
    is_secret_semantic_element, render_clean_html, render_semantic_markdown, scrub_sensitive_text,
};
pub use driver::{
    RustCdpPageDriver, map_page_error, parse_log_level, parse_log_source, read_safe_input_file,
    validate_private_output_path, write_private_output_file,
};
pub use snapshot::{
    DomNodeMeta, RawAxNode, RawAxProperty, RawAxValue, RawDomNode, SmartDiffKind, SmartDiffResult,
    SnapshotOptions, SnapshotRefTarget, SnapshotResult, StitchedAxFrame, build_dom_metadata_index,
    capture_accessibility_snapshot, create_smart_diff, filter_lines_with_context,
    format_accessibility_snapshot, normalize_snapshot_ref,
};

/// Errors returned by the pure-Rust declarative CDP page engine.
#[derive(Debug, Error)]
pub enum PageError {
    /// Session Unix domain socket failed path, type, symlink, or permission validation.
    #[error("invalid CDP socket path: {0}")]
    InvalidSocketPath(String),
    /// Session token failed format or entropy validation.
    #[error("invalid session token: {0}")]
    InvalidToken(String),
    /// Failed to establish the underlying `AF_UNIX` stream.
    #[error("CDP socket connect error: {0}")]
    Connect(String),
    /// RFC 6455 WebSocket upgrade failed or was rejected by the relay.
    #[error("CDP WebSocket handshake error: {0}")]
    Handshake(String),
    /// CDP framing, encoding, or response schema violation.
    #[error("CDP protocol error: {0}")]
    Protocol(String),
    /// Browser or relay returned a structured CDP error payload.
    #[error("CDP command {method} failed (code {code}): {message}")]
    CdpCommand {
        /// CDP method name that failed.
        method: String,
        /// JSON-RPC / CDP error code.
        code: i64,
        /// Scrubbed error message (session tokens and secrets redacted).
        message: String,
    },
    /// Operation exceeded its configured deadline.
    #[error("operation {operation} timed out after {timeout_ms}ms")]
    Timeout {
        /// Operation or CDP method that timed out.
        operation: String,
        /// Timeout deadline in milliseconds.
        timeout_ms: u64,
    },
    /// Underlying CDP WebSocket connection closed before the operation completed.
    #[error("CDP connection closed: {0}")]
    Closed(String),
    /// No attachable page target was available in the session.
    #[error("no attachable page target: {0}")]
    NoTarget(String),
    /// Caller supplied a malformed snapshot ref token.
    #[error("{0}")]
    InvalidRef(String),
    /// Requested snapshot ref or CSS selector could not be found in the current document.
    #[error("{0}")]
    TargetNotFound(String),
    /// Navigation URL was blocked fail-closed by restricted-scheme or protected-domain policy.
    #[error(transparent)]
    NavigationBlocked(Refusal),
    /// Declarative `fill` refused a password, OTP, or secret input to keep credentials blind.
    #[error(
        "password and secret inputs cannot be filled via declarative fill; use session_login for blind native autofill"
    )]
    PasswordFillRefused,
    /// Declarative page action could not complete against the target element.
    #[error("{0}")]
    ActionFailed(String),
    /// Caller supplied invalid input parameters.
    #[error("invalid input: {0}")]
    InvalidInput(String),
}

/// Stateful pure-Rust declarative CDP page engine facade.
///
/// Wraps a [`CdpClient`] and caches the most recent [`SnapshotResult`] so sequential workflows
/// (`snapshot -> click_ref("e3") -> snapshot_diff`) automatically resolve `e1..eN` refs and
/// compute line-level smart diffs against the prior snapshot.
#[derive(Debug)]
pub struct PageEngine {
    client: CdpClient,
    last_snapshot: Mutex<Option<CachedSnapshot>>,
}

#[derive(Debug)]
struct CachedSnapshot {
    epoch: SnapshotEpoch,
    snapshot: SnapshotResult,
}

impl PageEngine {
    /// Connect to a session's private `AF_UNIX` `cdp.sock`, complete the RFC 6455 upgrade, and
    /// attach to the session's default page target.
    pub async fn connect_unix(
        socket_path: &Path,
        token: &str,
        config: CdpClientConfig,
    ) -> Result<Self, PageError> {
        let client = CdpClient::connect_unix(socket_path, token, config).await?;
        if let Err(err) = client.attach_default_page().await {
            let _ = client.close(false, Some("attach_failed")).await;
            return Err(err);
        }
        Ok(Self::from_client(client))
    }

    /// Wrap an already-connected [`CdpClient`] into a [`PageEngine`].
    #[must_use]
    pub fn from_client(client: CdpClient) -> Self {
        Self {
            client,
            last_snapshot: Mutex::new(None),
        }
    }

    /// Borrow the underlying [`CdpClient`].
    #[must_use]
    pub fn client(&self) -> &CdpClient {
        &self.client
    }

    fn lock_snapshot(&self) -> MutexGuard<'_, Option<CachedSnapshot>> {
        self.last_snapshot
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// Return the last snapshot only if its document is still current.
    #[must_use]
    pub fn last_snapshot(&self) -> Option<SnapshotResult> {
        self.lock_snapshot()
            .as_ref()
            .filter(|entry| entry.epoch == self.client.snapshot_epoch())
            .map(|entry| entry.snapshot.clone())
    }

    /// Resolve a ref token (`"e3"`, `"@e3"`, `"[ref=e3]"`) against the cached snapshot.
    pub fn resolve_ref(&self, raw_ref: &str) -> Result<SnapshotRefTarget, PageError> {
        let key = normalize_snapshot_ref(raw_ref)?;
        let guard = self.lock_snapshot();
        let entry = guard.as_ref().ok_or_else(|| {
            PageError::TargetNotFound(format!(
                "snapshot ref {key:?} not found (capture a snapshot first)"
            ))
        })?;
        if entry.epoch.page != self.client.navigation_epoch() {
            return Err(PageError::TargetNotFound(
                "stale snapshot after navigation (capture a fresh snapshot)".to_owned(),
            ));
        }
        let target = entry.snapshot.refs.get(&key).ok_or_else(|| {
            PageError::TargetNotFound(format!(
                "snapshot ref {key:?} not found in latest snapshot (capture a fresh snapshot)"
            ))
        })?;
        if target.frame_id.as_deref().is_none_or(|id| {
            !self
                .client
                .frame_is_current(id, target.session_id.as_deref())
        }) {
            return Err(PageError::TargetNotFound(
                "stale snapshot target (capture a fresh snapshot)".to_owned(),
            ));
        }
        Ok(target.clone())
    }

    // Keep the previous text for smart diffs, but never label an in-flight
    // capture with the epoch of a different document.
    fn cache_snapshot(
        &self,
        epoch: SnapshotEpoch,
        snapshot: &SnapshotResult,
    ) -> Result<(), PageError> {
        let frames = snapshot
            .refs
            .values()
            .filter_map(|target| Some((target.frame_id.clone()?, target.session_id.clone())))
            .collect();
        let mut cache = self.lock_snapshot();
        if !self.client.track_snapshot(epoch, frames) {
            return Err(PageError::TargetNotFound(
                "document changed during capture (capture a fresh snapshot)".to_owned(),
            ));
        }
        *cache = Some(CachedSnapshot {
            epoch,
            snapshot: snapshot.clone(),
        });
        Ok(())
    }

    /// Capture an accessibility snapshot and cache it for subsequent ref actions and smart diffs.
    pub async fn snapshot(&self, options: SnapshotOptions) -> Result<SnapshotResult, PageError> {
        self.capture_snapshot(options, false).await
    }

    /// Capture references for later use by a separate CLI connection.
    pub async fn snapshot_for_export(
        &self,
        options: SnapshotOptions,
    ) -> Result<SnapshotResult, PageError> {
        self.capture_snapshot(options, true).await
    }

    async fn capture_snapshot(
        &self,
        options: SnapshotOptions,
        export: bool,
    ) -> Result<SnapshotResult, PageError> {
        let epoch = self.client.snapshot_epoch();
        let mut result = capture_accessibility_snapshot(&self.client, &options).await?;
        if export {
            result.bind_saved_refs(&self.client).await?;
        }
        self.cache_snapshot(epoch, &result)?;
        Ok(result)
    }

    /// Capture an accessibility snapshot automatically diffed against the previously cached
    /// snapshot's full text (when `options.previous_snapshot` is not already set).
    pub async fn snapshot_diff(
        &self,
        mut options: SnapshotOptions,
    ) -> Result<SnapshotResult, PageError> {
        if options.previous_snapshot.is_none() {
            options.previous_snapshot = self
                .lock_snapshot()
                .as_ref()
                .map(|prev| prev.snapshot.full_text.clone());
        }
        self.snapshot(options).await
    }

    /// Extract clean GitHub-Flavored Markdown from the active page.
    pub async fn markdown(
        &self,
        options: MarkdownExtractionOptions,
    ) -> Result<PageMarkdownResult, PageError> {
        capture_page_markdown(&self.client, &options).await
    }

    /// Extract bloat-stripped semantic HTML from the active page.
    pub async fn clean_html(
        &self,
        options: CleanHtmlOptions,
    ) -> Result<CleanHtmlResult, PageError> {
        capture_clean_html(&self.client, &options).await
    }

    /// Navigate to `url` (fail-closed against restricted schemes and protected domains) and wait
    /// for load + bounded network-idle settling.
    pub async fn navigate(
        &self,
        url: &str,
        options: WaitForPageLoadOptions,
    ) -> Result<WaitForPageLoadResult, PageError> {
        navigate_and_wait(&self.client, url, &options).await
    }

    /// Wait for the current page to reach load + bounded network-idle settling.
    pub async fn wait_for_load(
        &self,
        options: WaitForPageLoadOptions,
    ) -> Result<WaitForPageLoadResult, PageError> {
        wait_for_load(&self.client, &options).await
    }

    /// Click an element identified by a cached snapshot ref (`"e1"`, `"@e1"`, `"[ref=e1]"`).
    pub async fn click_ref(&self, raw_ref: &str) -> Result<ClickResult, PageError> {
        let target = self.resolve_ref(raw_ref)?;
        click_ref(&self.client, &target).await
    }

    /// Click an element matching a CSS selector.
    pub async fn click_selector(&self, selector: &str) -> Result<ClickResult, PageError> {
        click_selector(&self.client, selector).await
    }

    /// Fill a non-secret input identified by a cached snapshot ref.
    ///
    /// Fails closed with [`PageError::PasswordFillRefused`] for password, OTP, or secret inputs.
    pub async fn fill_ref(&self, raw_ref: &str, value: &str) -> Result<FillResult, PageError> {
        let target = self.resolve_ref(raw_ref)?;
        fill_ref(&self.client, &target, value).await
    }

    /// Fill a non-secret input matching a CSS selector.
    ///
    /// Fails closed with [`PageError::PasswordFillRefused`] for password, OTP, or secret inputs.
    pub async fn fill_selector(
        &self,
        selector: &str,
        value: &str,
    ) -> Result<FillResult, PageError> {
        fill_selector(&self.client, selector, value).await
    }

    /// Select an `<option>` on a `<select>` identified by a cached snapshot ref.
    pub async fn select_option_ref(
        &self,
        raw_ref: &str,
        value: &str,
    ) -> Result<SelectOptionResult, PageError> {
        let target = self.resolve_ref(raw_ref)?;
        select_option_ref(&self.client, &target, value).await
    }

    /// Select an `<option>` on a `<select>` matching a CSS selector.
    pub async fn select_option_selector(
        &self,
        selector: &str,
        value: &str,
    ) -> Result<SelectOptionResult, PageError> {
        select_option_selector(&self.client, selector, value).await
    }

    /// Press a keyboard key or modifier chord (`"Enter"`, `"Tab"`, `"Control+a"`, etc.).
    pub async fn press_key(&self, key: &str) -> Result<(), PageError> {
        press_key(&self.client, key).await
    }

    /// Inspect an element identified by a cached snapshot ref (strictly omitting password values).
    pub async fn inspect_ref(&self, raw_ref: &str) -> Result<ElementInspection, PageError> {
        let target = self.resolve_ref(raw_ref)?;
        inspect_ref(&self.client, &target).await
    }

    /// Inspect an element matching a CSS selector (strictly omitting password values).
    pub async fn inspect_selector(&self, selector: &str) -> Result<ElementInspection, PageError> {
        inspect_selector(&self.client, selector).await
    }

    /// Query filtered, optionally consecutive-folded, scrubbed page/console/network logs.
    #[must_use]
    pub fn logs(&self, options: &GetLatestLogsOptions) -> Vec<FormattedLogEntry> {
        get_latest_logs(&self.client, options)
    }

    /// Capture a clean or 24-wide batched accessibility-labeled screenshot.
    pub async fn screenshot(
        &self,
        options: ScreenshotOptions,
    ) -> Result<ScreenshotResult, PageError> {
        let epoch = self.client.snapshot_epoch();
        let res = capture_screenshot(&self.client, &options).await?;
        if let Some(snap) = &res.snapshot {
            self.cache_snapshot(epoch, snap)?;
        }
        Ok(res)
    }

    /// Close the underlying CDP connection with RFC 6455 close code `1000` (normal keep-session)
    /// or `4000` (abnormal cancel & immediate tab cleanup).
    pub async fn close(&self, abnormal: bool, reason: Option<&str>) -> Result<(), PageError> {
        self.client.close(abnormal, reason).await
    }
}
