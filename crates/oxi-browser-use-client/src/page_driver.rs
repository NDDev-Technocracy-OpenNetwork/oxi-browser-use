//! Zero-network-dependency async [`PageDriver`] trait and pure-serde request/response types
//! for opt-in declarative page automation over MCP and embedder clients.
//!
//! This module contains strictly data types and an object-safe async trait (`Arc<dyn PageDriver>`)
//! so `oxi-browser-use-client` keeps zero WebSocket, HTTP, TLS, or OpenSSL dependencies while
//! hosts such as `oxi-browser-use` plug in their pure-Rust CDP page engine.

use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use oxi_browser_use_contract::Refusal;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use thiserror::Error;

/// Boxed future returned by dyn-compatible [`PageDriver`] async methods.
pub type PageDriverFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Errors returned by a [`PageDriver`] implementation.
///
/// Implementations must never include session tokens, passwords, or `page_fill` values in any
/// error message.
#[derive(Debug, Error)]
pub enum PageDriverError {
    /// Navigation or action was rejected fail-closed by a contract policy refusal.
    #[error(transparent)]
    Refused(#[from] Refusal),
    /// Declarative `fill` refused a password, OTP, or secret input to keep credentials blind.
    #[error(
        "password and secret inputs cannot be filled via declarative fill; use session_login for blind native autofill"
    )]
    PasswordFillRefused,
    /// Caller supplied malformed arguments, ref token, or target specification.
    #[error("invalid page input: {0}")]
    InvalidInput(String),
    /// Requested snapshot ref or CSS selector was not found on the active document.
    #[error("target not found: {0}")]
    TargetNotFound(String),
    /// Operation exceeded its configured deadline.
    #[error("page operation {operation} timed out after {timeout_ms}ms")]
    Timeout {
        /// Operation or CDP method that timed out.
        operation: String,
        /// Configured deadline in milliseconds.
        timeout_ms: u64,
    },
    /// Underlying CDP transport, handshake, protocol, or browser action error (scrubbed).
    #[error("{0}")]
    Driver(String),
}

/// Session-scoped private CDP Unix socket and ephemeral bearer token.
///
/// [`fmt::Debug`] always redacts `session_token` so tokens never leak into logs or traces.
#[derive(Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PageEndpoint {
    /// Absolute path to the session's private (`0600`) Unix CDP socket.
    pub cdp_socket: String,
    /// Ephemeral session bearer token (never logged or returned in errors/responses).
    pub session_token: String,
}

impl fmt::Debug for PageEndpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PageEndpoint")
            .field("cdp_socket", &self.cdp_socket)
            .field("session_token", &"[REDACTED]")
            .finish()
    }
}

/// Image encoding format for [`PageScreenshotRequest`] and [`PageScreenshotOutput`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PageScreenshotFormat {
    /// Lossless PNG (default).
    #[default]
    Png,
    /// Lossy JPEG.
    Jpeg,
    /// WebP.
    Webp,
}

impl PageScreenshotFormat {
    /// Return the lowercase format identifier (`"png"`, `"jpeg"`, or `"webp"`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Png => "png",
            Self::Jpeg => "jpeg",
            Self::Webp => "webp",
        }
    }

    /// Return the IANA MIME type corresponding to this image format.
    #[must_use]
    pub const fn mime_type(self) -> &'static str {
        match self {
            Self::Png => "image/png",
            Self::Jpeg => "image/jpeg",
            Self::Webp => "image/webp",
        }
    }
}

/// Temporary viewport and device pixel ratio override for [`PageScreenshotRequest`].
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PageViewport {
    /// Viewport width in CSS pixels.
    pub width: u32,
    /// Viewport height in CSS pixels.
    pub height: u32,
    /// Device pixel ratio (`deviceScaleFactor`).
    pub dpr: f64,
    /// Whether to emulate a mobile viewport.
    #[serde(default)]
    pub mobile: bool,
}

/// Axis-aligned clip rectangle in CSS pixels for [`PageScreenshotRequest`].
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PageRect {
    /// Left coordinate in CSS pixels.
    pub x: f64,
    /// Top coordinate in CSS pixels.
    pub y: f64,
    /// Width in CSS pixels.
    pub width: f64,
    /// Height in CSS pixels.
    pub height: f64,
}

/// Filter parameter accepting either a single string or an array of strings in JSON.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum PageFilterValues {
    /// Single filter value.
    Single(String),
    /// Multiple filter values.
    Multiple(Vec<String>),
}

impl PageFilterValues {
    /// Convert this filter specification into a normalized vector of strings.
    #[must_use]
    pub fn into_vec(self) -> Vec<String> {
        match self {
            Self::Single(value) => vec![value],
            Self::Multiple(values) => values,
        }
    }
}

/// Request payload for [`PageDriver::page_navigate`].
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PageNavigateRequest {
    /// Absolute path to the session's private Unix CDP socket.
    pub cdp_socket: String,
    /// Ephemeral session bearer token (never logged or echoed).
    pub session_token: String,
    /// Destination HTTP(S) URL.
    pub url: String,
    /// Optional overall navigation timeout in milliseconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_ms: Option<u64>,
    /// Optional quiet window in milliseconds for network-idle settling.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network_idle_ms: Option<u64>,
    /// Whether to wait for the `load` event in addition to `DOMContentLoaded`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wait_until_load: Option<bool>,
}

impl PageNavigateRequest {
    /// Extract the target [`PageEndpoint`].
    #[must_use]
    pub fn endpoint(&self) -> PageEndpoint {
        PageEndpoint {
            cdp_socket: self.cdp_socket.clone(),
            session_token: self.session_token.clone(),
        }
    }
}

impl fmt::Debug for PageNavigateRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PageNavigateRequest")
            .field("cdp_socket", &self.cdp_socket)
            .field("session_token", &"[REDACTED]")
            .field("url", &self.url)
            .field("timeout_ms", &self.timeout_ms)
            .field("network_idle_ms", &self.network_idle_ms)
            .field("wait_until_load", &self.wait_until_load)
            .finish()
    }
}

/// Request payload for [`PageDriver::page_snapshot`].
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PageSnapshotRequest {
    /// Absolute path to the session's private Unix CDP socket.
    pub cdp_socket: String,
    /// Ephemeral session bearer token (never logged or echoed).
    pub session_token: String,
    /// Emit only landmarks, headings, live regions, containers, and interactive controls.
    #[serde(default)]
    pub outline: bool,
    /// Emit only interactive controls (`[ref=eN]`).
    #[serde(default)]
    pub interactive_only: bool,
    /// Optional case-insensitive substring or `/regex/` filter.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub search: Option<String>,
    /// Number of context lines retained around each `search` match.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context_lines: Option<usize>,
    /// Maximum accessibility tree traversal depth.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_depth: Option<usize>,
    /// Emit a line-level smart diff against the session's previously cached snapshot.
    #[serde(default)]
    pub diff_previous: bool,
}

impl PageSnapshotRequest {
    /// Extract the target [`PageEndpoint`].
    #[must_use]
    pub fn endpoint(&self) -> PageEndpoint {
        PageEndpoint {
            cdp_socket: self.cdp_socket.clone(),
            session_token: self.session_token.clone(),
        }
    }
}

impl fmt::Debug for PageSnapshotRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PageSnapshotRequest")
            .field("cdp_socket", &self.cdp_socket)
            .field("session_token", &"[REDACTED]")
            .field("outline", &self.outline)
            .field("interactive_only", &self.interactive_only)
            .field("search", &self.search)
            .field("context_lines", &self.context_lines)
            .field("max_depth", &self.max_depth)
            .field("diff_previous", &self.diff_previous)
            .finish()
    }
}

/// Request payload for [`PageDriver::page_markdown`].
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PageMarkdownRequest {
    /// Absolute path to the session's private Unix CDP socket.
    pub cdp_socket: String,
    /// Ephemeral session bearer token (never logged or echoed).
    pub session_token: String,
    /// Include navigation/header/footer/aside chrome (defaults to `false`).
    #[serde(default)]
    pub include_chrome: bool,
    /// Prefer `<main>` / `<article>` / `[role="main"]` when present (defaults to `true`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub main_content_only: Option<bool>,
    /// Optional CSS selector restricting extraction scope.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selector: Option<String>,
    /// Optional maximum character cap.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_chars: Option<usize>,
}

impl PageMarkdownRequest {
    /// Extract the target [`PageEndpoint`].
    #[must_use]
    pub fn endpoint(&self) -> PageEndpoint {
        PageEndpoint {
            cdp_socket: self.cdp_socket.clone(),
            session_token: self.session_token.clone(),
        }
    }
}

impl fmt::Debug for PageMarkdownRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PageMarkdownRequest")
            .field("cdp_socket", &self.cdp_socket)
            .field("session_token", &"[REDACTED]")
            .field("include_chrome", &self.include_chrome)
            .field("main_content_only", &self.main_content_only)
            .field("selector", &self.selector)
            .field("max_chars", &self.max_chars)
            .finish()
    }
}

/// Request payload for [`PageDriver::page_clean_html`].
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PageCleanHtmlRequest {
    /// Absolute path to the session's private Unix CDP socket.
    pub cdp_socket: String,
    /// Ephemeral session bearer token (never logged or echoed).
    pub session_token: String,
    /// Optional CSS selector restricting extraction scope.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selector: Option<String>,
    /// Whether to pierce open Shadow DOM roots (defaults to `true`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pierce_shadow_dom: Option<bool>,
    /// Optional maximum character cap.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_chars: Option<usize>,
}

impl PageCleanHtmlRequest {
    /// Extract the target [`PageEndpoint`].
    #[must_use]
    pub fn endpoint(&self) -> PageEndpoint {
        PageEndpoint {
            cdp_socket: self.cdp_socket.clone(),
            session_token: self.session_token.clone(),
        }
    }
}

impl fmt::Debug for PageCleanHtmlRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PageCleanHtmlRequest")
            .field("cdp_socket", &self.cdp_socket)
            .field("session_token", &"[REDACTED]")
            .field("selector", &self.selector)
            .field("pierce_shadow_dom", &self.pierce_shadow_dom)
            .field("max_chars", &self.max_chars)
            .finish()
    }
}

/// Request payload for [`PageDriver::page_screenshot`].
#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PageScreenshotRequest {
    /// Absolute path to the session's private Unix CDP socket.
    pub cdp_socket: String,
    /// Ephemeral session bearer token (never logged or echoed).
    pub session_token: String,
    /// Output image encoding format (`png`, `jpeg`, or `webp`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub format: Option<PageScreenshotFormat>,
    /// Compression quality `0..=100` (applicable to JPEG/WebP).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quality: Option<u8>,
    /// Capture the full scrollable document height and width.
    #[serde(default)]
    pub full_page: bool,
    /// Overlay CSP-safe accessibility ref badges (`e1..eN`) before capturing and clean up after.
    #[serde(default)]
    pub with_accessibility_labels: bool,
    /// Maximum number of accessibility badges rendered.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_labels: Option<usize>,
    /// Optional temporary viewport and DPR override (always cleared after capture).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub viewport: Option<PageViewport>,
    /// Optional clip region in CSS pixels.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub clip: Option<PageRect>,
    /// Optional private (`0600`) file path to write the image instead of returning base64 inline.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output_path: Option<String>,
}

impl PageScreenshotRequest {
    /// Extract the target [`PageEndpoint`].
    #[must_use]
    pub fn endpoint(&self) -> PageEndpoint {
        PageEndpoint {
            cdp_socket: self.cdp_socket.clone(),
            session_token: self.session_token.clone(),
        }
    }
}

impl fmt::Debug for PageScreenshotRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PageScreenshotRequest")
            .field("cdp_socket", &self.cdp_socket)
            .field("session_token", &"[REDACTED]")
            .field("format", &self.format)
            .field("quality", &self.quality)
            .field("full_page", &self.full_page)
            .field("with_accessibility_labels", &self.with_accessibility_labels)
            .field("max_labels", &self.max_labels)
            .field("viewport", &self.viewport)
            .field("clip", &self.clip)
            .field("output_path", &self.output_path)
            .finish()
    }
}

/// Structured output returned by [`PageDriver::page_screenshot`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PageScreenshotOutput {
    /// Output image encoding format.
    pub format: PageScreenshotFormat,
    /// IANA MIME type for the encoded image (e.g. `"image/png"`).
    pub mime_type: String,
    /// Captured image width in pixels.
    pub width: u32,
    /// Captured image height in pixels.
    pub height: u32,
    /// Effective device pixel ratio during capture.
    pub dpr: f64,
    /// Decoded byte length of the captured image.
    pub byte_len: usize,
    /// Base64 image data when `output_path` was not specified.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base64: Option<String>,
    /// Private (`0600`) output file path written when `output_path` was requested.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output_path: Option<String>,
    /// Number of placed accessibility ref badges.
    pub badge_count: usize,
    /// Number of interactive candidates skipped because they were offscreen or clipped.
    pub clipped_skipped: usize,
    /// Number of badges cropped by viewport bounds (expected `0`).
    pub clipped_badge_count: usize,
    /// Placed badge geometries.
    #[serde(default)]
    pub labels: Vec<Value>,
    /// Accessibility snapshot captured alongside a labeled screenshot, when enabled.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshot: Option<Value>,
}

/// Request payload for [`PageDriver::page_click`].
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PageClickRequest {
    /// Absolute path to the session's private Unix CDP socket.
    pub cdp_socket: String,
    /// Ephemeral session bearer token (never logged or echoed).
    pub session_token: String,
    /// Deterministic snapshot ref token (e.g. `"e3"`). Mutually exclusive with `selector`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ref_id: Option<String>,
    /// CSS selector targeting the element. Mutually exclusive with `ref_id`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selector: Option<String>,
}

impl PageClickRequest {
    /// Extract the target [`PageEndpoint`].
    #[must_use]
    pub fn endpoint(&self) -> PageEndpoint {
        PageEndpoint {
            cdp_socket: self.cdp_socket.clone(),
            session_token: self.session_token.clone(),
        }
    }
}

impl fmt::Debug for PageClickRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PageClickRequest")
            .field("cdp_socket", &self.cdp_socket)
            .field("session_token", &"[REDACTED]")
            .field("ref_id", &self.ref_id)
            .field("selector", &self.selector)
            .finish()
    }
}

/// Request payload for [`PageDriver::page_fill`].
///
/// [`fmt::Debug`] redacts both `session_token` and `value`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PageFillRequest {
    /// Absolute path to the session's private Unix CDP socket.
    pub cdp_socket: String,
    /// Ephemeral session bearer token (never logged or echoed).
    pub session_token: String,
    /// Deterministic snapshot ref token (e.g. `"e3"`). Mutually exclusive with `selector`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ref_id: Option<String>,
    /// CSS selector targeting the input. Mutually exclusive with `ref_id`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selector: Option<String>,
    /// Text value to insert (never logged, echoed, or accepted for password/secret inputs).
    pub value: String,
}

impl PageFillRequest {
    /// Extract the target [`PageEndpoint`].
    #[must_use]
    pub fn endpoint(&self) -> PageEndpoint {
        PageEndpoint {
            cdp_socket: self.cdp_socket.clone(),
            session_token: self.session_token.clone(),
        }
    }
}

impl fmt::Debug for PageFillRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PageFillRequest")
            .field("cdp_socket", &self.cdp_socket)
            .field("session_token", &"[REDACTED]")
            .field("ref_id", &self.ref_id)
            .field("selector", &self.selector)
            .field("value", &"[REDACTED]")
            .finish()
    }
}

/// Request payload for [`PageDriver::page_select`].
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PageSelectRequest {
    /// Absolute path to the session's private Unix CDP socket.
    pub cdp_socket: String,
    /// Ephemeral session bearer token (never logged or echoed).
    pub session_token: String,
    /// Deterministic snapshot ref token (e.g. `"e3"`). Mutually exclusive with `selector`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ref_id: Option<String>,
    /// CSS selector targeting the `<select>` element. Mutually exclusive with `ref_id`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selector: Option<String>,
    /// Option value or visible label text to select.
    pub value: String,
}

impl PageSelectRequest {
    /// Extract the target [`PageEndpoint`].
    #[must_use]
    pub fn endpoint(&self) -> PageEndpoint {
        PageEndpoint {
            cdp_socket: self.cdp_socket.clone(),
            session_token: self.session_token.clone(),
        }
    }
}

impl fmt::Debug for PageSelectRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PageSelectRequest")
            .field("cdp_socket", &self.cdp_socket)
            .field("session_token", &"[REDACTED]")
            .field("ref_id", &self.ref_id)
            .field("selector", &self.selector)
            .field("value", &self.value)
            .finish()
    }
}

/// Request payload for [`PageDriver::page_press`].
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PagePressRequest {
    /// Absolute path to the session's private Unix CDP socket.
    pub cdp_socket: String,
    /// Ephemeral session bearer token (never logged or echoed).
    pub session_token: String,
    /// Key name or modifier chord (e.g. `"Enter"`, `"Tab"`, `"Control+a"`).
    pub key: String,
}

impl PagePressRequest {
    /// Extract the target [`PageEndpoint`].
    #[must_use]
    pub fn endpoint(&self) -> PageEndpoint {
        PageEndpoint {
            cdp_socket: self.cdp_socket.clone(),
            session_token: self.session_token.clone(),
        }
    }
}

impl fmt::Debug for PagePressRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PagePressRequest")
            .field("cdp_socket", &self.cdp_socket)
            .field("session_token", &"[REDACTED]")
            .field("key", &self.key)
            .finish()
    }
}

/// Request payload for [`PageDriver::page_inspect`].
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PageInspectRequest {
    /// Absolute path to the session's private Unix CDP socket.
    pub cdp_socket: String,
    /// Ephemeral session bearer token (never logged or echoed).
    pub session_token: String,
    /// Deterministic snapshot ref token (e.g. `"e3"`). Mutually exclusive with `selector`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ref_id: Option<String>,
    /// CSS selector targeting the element. Mutually exclusive with `ref_id`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selector: Option<String>,
}

impl PageInspectRequest {
    /// Extract the target [`PageEndpoint`].
    #[must_use]
    pub fn endpoint(&self) -> PageEndpoint {
        PageEndpoint {
            cdp_socket: self.cdp_socket.clone(),
            session_token: self.session_token.clone(),
        }
    }
}

impl fmt::Debug for PageInspectRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PageInspectRequest")
            .field("cdp_socket", &self.cdp_socket)
            .field("session_token", &"[REDACTED]")
            .field("ref_id", &self.ref_id)
            .field("selector", &self.selector)
            .finish()
    }
}

/// Request payload for [`PageDriver::page_logs`].
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PageLogsRequest {
    /// Absolute path to the session's private Unix CDP socket.
    pub cdp_socket: String,
    /// Ephemeral session bearer token (never logged or echoed).
    pub session_token: String,
    /// Maximum number of entries returned from the tail.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<usize>,
    /// Optional severity filter (`debug`, `log`, `info`, `warn`, `error`, or array thereof).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub level: Option<PageFilterValues>,
    /// Optional source filter (`console`, `pageerror`, `network`, or array thereof).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<PageFilterValues>,
    /// Optional case-insensitive substring filter.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub search: Option<String>,
    /// Retain only entries recorded at or after this Unix epoch millisecond timestamp.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub since_ms: Option<u64>,
    /// Collapse consecutive identical `(level, source, text)` entries.
    #[serde(default)]
    pub fold_consecutive: bool,
}

impl PageLogsRequest {
    /// Extract the target [`PageEndpoint`].
    #[must_use]
    pub fn endpoint(&self) -> PageEndpoint {
        PageEndpoint {
            cdp_socket: self.cdp_socket.clone(),
            session_token: self.session_token.clone(),
        }
    }
}

impl fmt::Debug for PageLogsRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PageLogsRequest")
            .field("cdp_socket", &self.cdp_socket)
            .field("session_token", &"[REDACTED]")
            .field("limit", &self.limit)
            .field("level", &self.level)
            .field("source", &self.source)
            .field("search", &self.search)
            .field("since_ms", &self.since_ms)
            .field("fold_consecutive", &self.fold_consecutive)
            .finish()
    }
}

/// Object-safe async page automation backend attached to [`crate::mcp::McpServer::with_page_driver`].
///
/// Designed for `Arc<dyn PageDriver>` with zero external async-trait or networking crates.
pub trait PageDriver: Send + Sync {
    /// Navigate to a URL (enforcing restricted-scheme and protected-domain checks) and wait for settle.
    fn page_navigate<'a>(
        &'a self,
        request: PageNavigateRequest,
    ) -> PageDriverFuture<'a, Result<Value, PageDriverError>>;

    /// Capture a compact accessibility tree snapshot (optionally diffed against the prior snapshot).
    fn page_snapshot<'a>(
        &'a self,
        request: PageSnapshotRequest,
    ) -> PageDriverFuture<'a, Result<Value, PageDriverError>>;

    /// Extract clean GitHub-Flavored Markdown from the active page.
    fn page_markdown<'a>(
        &'a self,
        request: PageMarkdownRequest,
    ) -> PageDriverFuture<'a, Result<Value, PageDriverError>>;

    /// Extract bloat-stripped semantic HTML from the active page.
    fn page_clean_html<'a>(
        &'a self,
        request: PageCleanHtmlRequest,
    ) -> PageDriverFuture<'a, Result<Value, PageDriverError>>;

    /// Capture a clean or accessibility-labeled screenshot.
    fn page_screenshot<'a>(
        &'a self,
        request: PageScreenshotRequest,
    ) -> PageDriverFuture<'a, Result<PageScreenshotOutput, PageDriverError>>;

    /// Click an element identified by snapshot ref or CSS selector.
    fn page_click<'a>(
        &'a self,
        request: PageClickRequest,
    ) -> PageDriverFuture<'a, Result<Value, PageDriverError>>;

    /// Fill a non-secret input identified by snapshot ref or CSS selector.
    ///
    /// Must fail closed with [`PageDriverError::PasswordFillRefused`] for password/OTP/secret inputs
    /// and must never log or echo `request.value`.
    fn page_fill<'a>(
        &'a self,
        request: PageFillRequest,
    ) -> PageDriverFuture<'a, Result<Value, PageDriverError>>;

    /// Select an `<option>` on a `<select>` identified by snapshot ref or CSS selector.
    fn page_select<'a>(
        &'a self,
        request: PageSelectRequest,
    ) -> PageDriverFuture<'a, Result<Value, PageDriverError>>;

    /// Dispatch a keyboard key press or modifier chord on the active page.
    fn page_press<'a>(
        &'a self,
        request: PagePressRequest,
    ) -> PageDriverFuture<'a, Result<Value, PageDriverError>>;

    /// Inspect layout, scroll, style, ARIA, and safe form-control state (omitting password values).
    fn page_inspect<'a>(
        &'a self,
        request: PageInspectRequest,
    ) -> PageDriverFuture<'a, Result<Value, PageDriverError>>;

    /// Query scrubbed console, uncaught page error, and failed network logs.
    fn page_logs<'a>(
        &'a self,
        request: PageLogsRequest,
    ) -> PageDriverFuture<'a, Result<Value, PageDriverError>>;

    /// Cleanly disconnect a cached session connection using RFC 6455 close code `1000`.
    fn page_disconnect<'a>(
        &'a self,
        endpoint: PageEndpoint,
    ) -> PageDriverFuture<'a, Result<(), PageDriverError>>;

    /// Optional lookup translating a tracked `(session_id, recovery_digest)` pair into its private
    /// local CDP Unix socket and token so MCP `page_*` calls can pass `session_id` without exposing
    /// `session_token` to callers.
    fn resolve_session_endpoint<'a>(
        &'a self,
        _session_id: &'a str,
        _recovery_digest: &'a str,
    ) -> PageDriverFuture<'a, Result<PageEndpoint, PageDriverError>> {
        Box::pin(async {
            Err(PageDriverError::InvalidInput(
                "this page driver cannot resolve session_id automatically; pass cdp_socket and session_token"
                    .to_owned(),
            ))
        })
    }
}

impl<T> PageDriver for Arc<T>
where
    T: PageDriver + ?Sized,
{
    fn page_navigate<'a>(
        &'a self,
        request: PageNavigateRequest,
    ) -> PageDriverFuture<'a, Result<Value, PageDriverError>> {
        (**self).page_navigate(request)
    }

    fn page_snapshot<'a>(
        &'a self,
        request: PageSnapshotRequest,
    ) -> PageDriverFuture<'a, Result<Value, PageDriverError>> {
        (**self).page_snapshot(request)
    }

    fn page_markdown<'a>(
        &'a self,
        request: PageMarkdownRequest,
    ) -> PageDriverFuture<'a, Result<Value, PageDriverError>> {
        (**self).page_markdown(request)
    }

    fn page_clean_html<'a>(
        &'a self,
        request: PageCleanHtmlRequest,
    ) -> PageDriverFuture<'a, Result<Value, PageDriverError>> {
        (**self).page_clean_html(request)
    }

    fn page_screenshot<'a>(
        &'a self,
        request: PageScreenshotRequest,
    ) -> PageDriverFuture<'a, Result<PageScreenshotOutput, PageDriverError>> {
        (**self).page_screenshot(request)
    }

    fn page_click<'a>(
        &'a self,
        request: PageClickRequest,
    ) -> PageDriverFuture<'a, Result<Value, PageDriverError>> {
        (**self).page_click(request)
    }

    fn page_fill<'a>(
        &'a self,
        request: PageFillRequest,
    ) -> PageDriverFuture<'a, Result<Value, PageDriverError>> {
        (**self).page_fill(request)
    }

    fn page_select<'a>(
        &'a self,
        request: PageSelectRequest,
    ) -> PageDriverFuture<'a, Result<Value, PageDriverError>> {
        (**self).page_select(request)
    }

    fn page_press<'a>(
        &'a self,
        request: PagePressRequest,
    ) -> PageDriverFuture<'a, Result<Value, PageDriverError>> {
        (**self).page_press(request)
    }

    fn page_inspect<'a>(
        &'a self,
        request: PageInspectRequest,
    ) -> PageDriverFuture<'a, Result<Value, PageDriverError>> {
        (**self).page_inspect(request)
    }

    fn page_logs<'a>(
        &'a self,
        request: PageLogsRequest,
    ) -> PageDriverFuture<'a, Result<Value, PageDriverError>> {
        (**self).page_logs(request)
    }

    fn page_disconnect<'a>(
        &'a self,
        endpoint: PageEndpoint,
    ) -> PageDriverFuture<'a, Result<(), PageDriverError>> {
        (**self).page_disconnect(endpoint)
    }

    fn resolve_session_endpoint<'a>(
        &'a self,
        session_id: &'a str,
        recovery_digest: &'a str,
    ) -> PageDriverFuture<'a, Result<PageEndpoint, PageDriverError>> {
        (**self).resolve_session_endpoint(session_id, recovery_digest)
    }
}

impl<T> PageDriver for Box<T>
where
    T: PageDriver + ?Sized,
{
    fn page_navigate<'a>(
        &'a self,
        request: PageNavigateRequest,
    ) -> PageDriverFuture<'a, Result<Value, PageDriverError>> {
        (**self).page_navigate(request)
    }

    fn page_snapshot<'a>(
        &'a self,
        request: PageSnapshotRequest,
    ) -> PageDriverFuture<'a, Result<Value, PageDriverError>> {
        (**self).page_snapshot(request)
    }

    fn page_markdown<'a>(
        &'a self,
        request: PageMarkdownRequest,
    ) -> PageDriverFuture<'a, Result<Value, PageDriverError>> {
        (**self).page_markdown(request)
    }

    fn page_clean_html<'a>(
        &'a self,
        request: PageCleanHtmlRequest,
    ) -> PageDriverFuture<'a, Result<Value, PageDriverError>> {
        (**self).page_clean_html(request)
    }

    fn page_screenshot<'a>(
        &'a self,
        request: PageScreenshotRequest,
    ) -> PageDriverFuture<'a, Result<PageScreenshotOutput, PageDriverError>> {
        (**self).page_screenshot(request)
    }

    fn page_click<'a>(
        &'a self,
        request: PageClickRequest,
    ) -> PageDriverFuture<'a, Result<Value, PageDriverError>> {
        (**self).page_click(request)
    }

    fn page_fill<'a>(
        &'a self,
        request: PageFillRequest,
    ) -> PageDriverFuture<'a, Result<Value, PageDriverError>> {
        (**self).page_fill(request)
    }

    fn page_select<'a>(
        &'a self,
        request: PageSelectRequest,
    ) -> PageDriverFuture<'a, Result<Value, PageDriverError>> {
        (**self).page_select(request)
    }

    fn page_press<'a>(
        &'a self,
        request: PagePressRequest,
    ) -> PageDriverFuture<'a, Result<Value, PageDriverError>> {
        (**self).page_press(request)
    }

    fn page_inspect<'a>(
        &'a self,
        request: PageInspectRequest,
    ) -> PageDriverFuture<'a, Result<Value, PageDriverError>> {
        (**self).page_inspect(request)
    }

    fn page_logs<'a>(
        &'a self,
        request: PageLogsRequest,
    ) -> PageDriverFuture<'a, Result<Value, PageDriverError>> {
        (**self).page_logs(request)
    }

    fn page_disconnect<'a>(
        &'a self,
        endpoint: PageEndpoint,
    ) -> PageDriverFuture<'a, Result<(), PageDriverError>> {
        (**self).page_disconnect(endpoint)
    }

    fn resolve_session_endpoint<'a>(
        &'a self,
        session_id: &'a str,
        recovery_digest: &'a str,
    ) -> PageDriverFuture<'a, Result<PageEndpoint, PageDriverError>> {
        (**self).resolve_session_endpoint(session_id, recovery_digest)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_redacts_session_token_and_fill_value() {
        let token = "test-session-marker-aaaaaaa";
        let field_val = "test-field-input-bbbbbbb";
        let ep = PageEndpoint {
            cdp_socket: "/tmp/cdp.sock".to_owned(),
            session_token: token.to_owned(),
        };
        let ep_dbg = format!("{ep:?}");
        assert!(!ep_dbg.contains(token));
        assert!(ep_dbg.contains("[REDACTED]"));

        let fill = PageFillRequest {
            cdp_socket: "/tmp/cdp.sock".to_owned(),
            session_token: token.to_owned(),
            ref_id: Some("e1".to_owned()),
            selector: None,
            value: field_val.to_owned(),
        };
        let fill_dbg = format!("{fill:?}");
        assert!(!fill_dbg.contains(token));
        assert!(!fill_dbg.contains(field_val));
        assert!(fill_dbg.contains("[REDACTED]"));
    }

    #[test]
    fn filter_values_accept_single_or_array() {
        let single: PageFilterValues = serde_json::from_str(r#""error""#).expect("single");
        assert_eq!(single.into_vec(), vec!["error".to_owned()]);
        let many: PageFilterValues = serde_json::from_str(r#"["warn","error"]"#).expect("many");
        assert_eq!(many.into_vec(), vec!["warn".to_owned(), "error".to_owned()]);
    }
}
