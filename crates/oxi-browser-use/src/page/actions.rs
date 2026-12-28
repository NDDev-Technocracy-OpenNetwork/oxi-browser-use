//! Pure-Rust declarative CDP actions (`navigate`, `wait_for_load`, `click`, `fill`,
//! `select_option`, `press_key`), element inspection (`inspect`), filtered/folded scrubbed `logs`,
//! and high-fidelity clean + 24-wide batched accessibility-labeled `screenshot`.

use std::collections::{BTreeMap, HashSet};
use std::time::{Duration, Instant};

use futures_util::future::join_all;
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::security::check_navigation_url;

use super::PageError;
use super::cdp_client::{CapturedPageLog, CdpClient, LogLevel, LogSource, frame_url};
use super::content::{is_secret_input_descriptor, scrub_sensitive_text};
use super::snapshot::{
    SnapshotOptions, SnapshotRefTarget, SnapshotResult, capture_accessibility_snapshot,
};

/// Concurrency width for batched element-box measurements during labeled screenshots.
pub const MEASURE_CANDIDATE_BATCH_SIZE: usize = 24;

/// Default maximum accessibility badges rendered on a labeled screenshot.
pub const DEFAULT_MAX_SCREENSHOT_LABELS: usize = 100;

const PNG_SIGNATURE: [u8; 8] = [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a];

/// Options controlling navigation and page-load settling.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WaitForPageLoadOptions {
    /// Overall wait timeout in milliseconds (default `15_000`).
    #[serde(default = "default_load_timeout_ms")]
    pub timeout_ms: u64,
    /// Quiet window in milliseconds with zero non-ignored in-flight requests (default `300`).
    #[serde(default = "default_network_idle_ms")]
    pub network_idle_ms: u64,
    /// Whether to wait for the `load` event in addition to `DOMContentLoaded` (default `true`).
    #[serde(default = "default_true")]
    pub wait_until_load: bool,
    /// Protected domains refused fail-closed before issuing `Page.navigate`.
    #[serde(default)]
    pub protected_domains: Vec<String>,
    /// URL substrings ignored when computing network-idle settling.
    #[serde(default)]
    pub ignore_url_patterns: Vec<String>,
}

const fn default_load_timeout_ms() -> u64 {
    15_000
}

const fn default_network_idle_ms() -> u64 {
    300
}

const fn default_true() -> bool {
    true
}

impl Default for WaitForPageLoadOptions {
    fn default() -> Self {
        Self {
            timeout_ms: default_load_timeout_ms(),
            network_idle_ms: default_network_idle_ms(),
            wait_until_load: true,
            protected_domains: Vec::new(),
            ignore_url_patterns: Vec::new(),
        }
    }
}

/// Settled result returned by [`navigate_and_wait`] and [`wait_for_load`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct WaitForPageLoadResult {
    /// Whether the page reached load + network idle (or `readyState == "complete"`).
    pub loaded: bool,
    /// Scrubbed settled page URL.
    pub url: String,
    /// Settled `document.readyState` value (or `"unknown"` if unavailable).
    pub ready_state: String,
    /// Wall-clock duration elapsed in milliseconds.
    pub elapsed_ms: u64,
    /// Number of non-ignored in-flight requests remaining when settling finished.
    pub pending_requests: usize,
}

/// Result returned by [`click_ref`] and [`click_selector`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ClickResult {
    /// Viewport X coordinate clicked (CSS pixels).
    pub x: f64,
    /// Viewport Y coordinate clicked (CSS pixels).
    pub y: f64,
    /// Lowercase tag name of the clicked element, when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tag_name: Option<String>,
}

/// Result returned by [`fill_ref`] and [`fill_selector`].
///
/// Deliberately omits the typed value so caller inputs are never echoed in logs or telemetry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FillResult {
    /// Lowercase tag name of the filled element.
    pub tag_name: String,
    /// Number of Unicode scalar characters inserted.
    pub char_count: usize,
}

/// Result returned by [`select_option_ref`] and [`select_option_selector`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SelectOptionResult {
    /// Selected `<option>` value attribute.
    pub selected_value: String,
    /// Selected `<option>` visible label text.
    pub selected_label: String,
}

/// Axis-aligned rectangle in CSS pixels.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct Rect {
    /// Left coordinate.
    pub x: f64,
    /// Top coordinate.
    pub y: f64,
    /// Width.
    pub width: f64,
    /// Height.
    pub height: f64,
}

/// Scroll container metrics returned by [`inspect_ref`] and [`inspect_selector`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ElementScrollState {
    /// Vertical scroll offset.
    #[serde(alias = "scrollTop")]
    pub scroll_top: f64,
    /// Horizontal scroll offset.
    #[serde(alias = "scrollLeft")]
    pub scroll_left: f64,
    /// Total scrollable width.
    #[serde(alias = "scrollWidth")]
    pub scroll_width: f64,
    /// Total scrollable height.
    #[serde(alias = "scrollHeight")]
    pub scroll_height: f64,
    /// Inner client width.
    #[serde(alias = "clientWidth")]
    pub client_width: f64,
    /// Inner client height.
    #[serde(alias = "clientHeight")]
    pub client_height: f64,
    /// Computed `overflow-x` value.
    #[serde(alias = "overflowX")]
    pub overflow_x: String,
    /// Computed `overflow-y` value.
    #[serde(alias = "overflowY")]
    pub overflow_y: String,
    /// Whether `scroll_width > client_width + 1`.
    #[serde(alias = "hasHorizontalOverflow")]
    pub has_horizontal_overflow: bool,
    /// Whether `scroll_height > client_height + 1`.
    #[serde(alias = "hasVerticalOverflow")]
    pub has_vertical_overflow: bool,
}

/// ARIA attribute snapshot returned by [`inspect_ref`] and [`inspect_selector`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ElementAriaState {
    /// Explicit `role` attribute.
    pub role: Option<String>,
    /// `aria-label` attribute.
    pub label: Option<String>,
    /// `aria-labelledby` attribute.
    #[serde(alias = "labelledBy")]
    pub labelled_by: Option<String>,
    /// `aria-describedby` attribute.
    #[serde(alias = "describedBy")]
    pub described_by: Option<String>,
    /// `aria-disabled` attribute.
    pub disabled: Option<String>,
    /// `aria-expanded` attribute.
    pub expanded: Option<String>,
    /// `aria-checked` attribute.
    pub checked: Option<String>,
    /// `aria-selected` attribute.
    pub selected: Option<String>,
    /// `aria-invalid` attribute.
    pub invalid: Option<String>,
    /// `aria-hidden` attribute.
    pub hidden: Option<String>,
    /// Effective `tabIndex`.
    #[serde(alias = "tabIndex")]
    pub tab_index: i32,
}

/// Safe form control state returned by [`inspect_ref`] and [`inspect_selector`].
///
/// Strictly omits `value` for password, OTP, and secret inputs (never reads `.value`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ElementInputState {
    /// Whether the inspected element is an HTML form control (`input`, `textarea`, `select`).
    #[serde(alias = "isFormControl")]
    pub is_form_control: bool,
    /// Control `type` attribute or tag name.
    #[serde(rename = "type", default, skip_serializing_if = "Option::is_none")]
    pub input_type: Option<String>,
    /// Scrubbed current value for non-secret controls; ALWAYS `None` for password/secret inputs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
    /// Checked state for checkboxes/radios.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub checked: Option<bool>,
    /// Disabled state.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disabled: Option<bool>,
    /// Read-only state.
    #[serde(default, alias = "readOnly", skip_serializing_if = "Option::is_none")]
    pub read_only: Option<bool>,
    /// Required state.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub required: Option<bool>,
    /// Scrubbed placeholder text.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub placeholder: Option<String>,
    /// HTML5 constraint validity flag.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub valid: Option<bool>,
    /// Scrubbed HTML5 validation message.
    #[serde(
        default,
        alias = "validationMessage",
        skip_serializing_if = "Option::is_none"
    )]
    pub validation_message: Option<String>,
    /// Internal classification hints used to enforce blind-credential omission.
    #[serde(default, skip_serializing)]
    autocomplete: Option<String>,
    #[serde(default, skip_serializing)]
    name: Option<String>,
}

/// Detailed DOM layout, scroll, style, ARIA, and safe form-control inspection matching
/// `packages/executor/src/content.ts::ElementInspection`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ElementInspection {
    /// Lowercase HTML tag name.
    #[serde(alias = "tagName")]
    pub tag_name: String,
    /// HTML `id` attribute.
    pub id: String,
    /// Element CSS class list.
    #[serde(alias = "classList")]
    pub class_list: Vec<String>,
    /// Scrubbed collapsed text preview (up to 160 chars).
    #[serde(alias = "textPreview")]
    pub text_preview: String,
    /// Bounding client rectangle in viewport CSS pixels.
    #[serde(alias = "boundingBox")]
    pub bounding_box: Rect,
    /// Whether any part of the element is visible within the viewport and unclipped by ancestors.
    #[serde(alias = "viewportVisible")]
    pub viewport_visible: bool,
    /// Whether an overflow-clipping ancestor clips the element's bounding box.
    #[serde(alias = "clippedByAncestors")]
    pub clipped_by_ancestors: bool,
    /// Scroll and overflow metrics.
    pub scroll: ElementScrollState,
    /// Selected computed CSS style properties.
    #[serde(alias = "computedStyles")]
    pub computed_styles: BTreeMap<String, String>,
    /// ARIA attributes and `tabIndex`.
    pub aria: ElementAriaState,
    /// Safe form control state (strictly omitting password/secret values).
    #[serde(alias = "inputState")]
    pub input_state: ElementInputState,
}

/// Query options for [`get_latest_logs`] and [`filter_and_fold_logs`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GetLatestLogsOptions {
    /// Maximum number of log entries to return from the tail (default `100`).
    #[serde(default = "default_log_limit")]
    pub limit: usize,
    /// Optional severity filter.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub levels: Option<Vec<LogLevel>>,
    /// Optional source filter.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sources: Option<Vec<LogSource>>,
    /// Optional case-insensitive substring or regex filter.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub search: Option<String>,
    /// Treat `search` as a regular expression.
    #[serde(default)]
    pub search_is_regex: bool,
    /// Retain only entries recorded at or after this Unix epoch millisecond timestamp.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub since_ms: Option<u64>,
    /// Collapse consecutive identical `(level, source, text)` entries (default `false`).
    #[serde(default)]
    pub fold_consecutive: bool,
}

const fn default_log_limit() -> usize {
    100
}

impl Default for GetLatestLogsOptions {
    fn default() -> Self {
        Self {
            limit: default_log_limit(),
            levels: None,
            sources: None,
            search: None,
            search_is_regex: false,
            since_ms: None,
            fold_consecutive: false,
        }
    }
}

/// Scrubbed log entry augmented with a consecutive-repeat count.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FormattedLogEntry {
    /// Timestamp of the latest occurrence in the folded run.
    pub timestamp_ms: u64,
    /// Scrubbed page URL.
    pub page_url: String,
    /// Log source category.
    pub source: LogSource,
    /// Log severity level.
    pub level: LogLevel,
    /// Scrubbed diagnostic text.
    pub text: String,
    /// HTTP method for network logs, when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub method: Option<String>,
    /// Scrubbed request URL for network logs, when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_url: Option<String>,
    /// HTTP status code for error responses, when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<u16>,
    /// Number of consecutive identical entries folded into this row (`>= 1`).
    pub count: usize,
}

/// Image encoding format for [`capture_screenshot`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ScreenshotFormat {
    /// Lossless PNG (default).
    #[default]
    Png,
    /// Lossy JPEG.
    Jpeg,
    /// WebP.
    Webp,
}

impl ScreenshotFormat {
    /// Return the CDP `Page.captureScreenshot` format identifier.
    #[must_use]
    pub const fn as_cdp_str(self) -> &'static str {
        match self {
            Self::Png => "png",
            Self::Jpeg => "jpeg",
            Self::Webp => "webp",
        }
    }
}

/// Optional temporary viewport & DPR override applied around a screenshot capture and always
/// restored via `Emulation.clearDeviceMetricsOverride`.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct ViewportOverride {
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

/// Options controlling [`capture_screenshot`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ScreenshotOptions {
    /// Output image format (`png`, `jpeg`, or `webp`).
    #[serde(default)]
    pub format: ScreenshotFormat,
    /// Compression quality `0..=100` (applicable to JPEG/WebP).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quality: Option<u8>,
    /// Optional clip region in CSS pixels.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub clip: Option<Rect>,
    /// Capture the full scrollable document height/width.
    #[serde(default)]
    pub full_page: bool,
    /// Optional temporary viewport and DPR override (always cleared after capture).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub viewport: Option<ViewportOverride>,
    /// Overlay CSP-safe accessibility ref badges (`e1..eN`) before capturing and remove afterwards.
    #[serde(default)]
    pub with_accessibility_labels: bool,
    /// Maximum number of accessibility badges placed (default `100`).
    #[serde(default = "default_max_labels")]
    pub max_labels: usize,
    /// Minimum edge padding in CSS pixels from viewport boundaries (default `2.0`).
    #[serde(default = "default_edge_padding")]
    pub edge_padding: f64,
    /// Render element outline boxes alongside ref badges (default `true`).
    #[serde(default = "default_true")]
    pub show_outlines: bool,
    /// Optional already-captured snapshot to reuse for accessibility badges.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshot: Option<SnapshotResult>,
}

const fn default_max_labels() -> usize {
    DEFAULT_MAX_SCREENSHOT_LABELS
}

const fn default_edge_padding() -> f64 {
    2.0
}

impl Default for ScreenshotOptions {
    fn default() -> Self {
        Self {
            format: ScreenshotFormat::Png,
            quality: None,
            clip: None,
            full_page: false,
            viewport: None,
            with_accessibility_labels: false,
            max_labels: default_max_labels(),
            edge_padding: default_edge_padding(),
            show_outlines: true,
            snapshot: None,
        }
    }
}

/// Measured element bounding box candidate used to place accessibility badges.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BadgeCandidate {
    /// Snapshot ref token (`e1`..`eN`).
    pub ref_id: String,
    /// Accessible role.
    pub role: String,
    /// Accessible name.
    pub name: String,
    /// Full element bounding box.
    pub element_box: Rect,
    /// Element box intersected with overflow-clipping ancestors (`None` if completely clipped).
    pub clipped_box: Option<Rect>,
    /// Whether an ancestor container clipped the element box.
    pub clipped_by_ancestor: bool,
}

/// Final viewport-clamped, collision-aware placement of one accessibility ref badge.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AccessibilityBadgePlacement {
    /// Snapshot ref token (`e1`..`eN`).
    pub ref_id: String,
    /// Accessible role.
    pub role: String,
    /// Accessible name.
    pub name: String,
    /// Full element bounding box.
    pub element_box: Rect,
    /// Visible box clipped to both ancestors and viewport/document bounds.
    pub visible_box: Rect,
    /// Placed badge box strictly inside bounds.
    pub badge_box: Rect,
    /// Whether an overflow-clipping ancestor clipped this element.
    pub clipped_by_ancestor: bool,
    /// Whether viewport bounds clipped this element.
    pub clipped_by_viewport: bool,
    /// Whether the placed badge itself extended outside bounds (must be `false`).
    pub badge_cropped: bool,
}

/// Result returned by [`capture_screenshot`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ScreenshotResult {
    /// Raw base64 image payload returned by CDP `Page.captureScreenshot`.
    pub base64: String,
    /// Decoded image bytes.
    #[serde(skip)]
    pub bytes: Vec<u8>,
    /// Image encoding format.
    pub format: ScreenshotFormat,
    /// Captured image width in pixels.
    pub width: u32,
    /// Captured image height in pixels.
    pub height: u32,
    /// Effective device pixel ratio during capture.
    pub dpr: f64,
    /// Placed accessibility ref badges (empty when `with_accessibility_labels` is `false`).
    pub labels: Vec<AccessibilityBadgePlacement>,
    /// Count of placed badges (`labels.len()`).
    pub badge_count: usize,
    /// Count of interactive candidates omitted because they were offscreen or ancestor-clipped.
    pub clipped_skipped: usize,
    /// Count of badges cropped by viewport edges (expected `0`).
    pub clipped_badge_count: usize,
    /// Snapshot used for labeling when `with_accessibility_labels` was enabled.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshot: Option<SnapshotResult>,
}

/// Intersect two axis-aligned rectangles, returning `None` when empty.
#[must_use]
pub fn intersect_rects(a: Rect, b: Rect) -> Option<Rect> {
    let x1 = a.x.max(b.x);
    let y1 = a.y.max(b.y);
    let x2 = (a.x + a.width).min(b.x + b.width);
    let y2 = (a.y + a.height).min(b.y + b.height);
    let width = x2 - x1;
    let height = y2 - y1;
    if width <= 0.0 || height <= 0.0 {
        return None;
    }
    Some(Rect {
        x: x1,
        y: y1,
        width,
        height,
    })
}

fn rects_overlap(a: Rect, b: Rect) -> bool {
    a.x < b.x + b.width && a.x + a.width > b.x && a.y < b.y + b.height && a.y + a.height > b.y
}

fn clamp_f64(val: f64, min: f64, max: f64) -> f64 {
    if max < min { min } else { val.clamp(min, max) }
}

fn is_rect_inside_bounds(rect: Rect, width: f64, height: f64) -> bool {
    rect.x >= 0.0
        && rect.y >= 0.0
        && rect.x + rect.width <= width + 0.01
        && rect.y + rect.height <= height + 0.01
}

/// Compute deterministic, collision-aware, viewport-clamped accessibility badge placements so
/// zero badges clip at viewport edges and offscreen/overflow-clipped elements are skipped cleanly.
///
/// Exact behavioral parity with `packages/executor/src/visual.ts::computeBadgePlacements`.
#[must_use]
pub fn compute_badge_placements(
    candidates: &[BadgeCandidate],
    bounds_width: f64,
    bounds_height: f64,
    padding: f64,
) -> (Vec<AccessibilityBadgePlacement>, usize, usize) {
    let pad = padding.max(0.0);
    let badge_height = 16.0_f64;
    let char_width = 7.0_f64;
    let bounds_rect = Rect {
        x: 0.0,
        y: 0.0,
        width: bounds_width,
        height: bounds_height,
    };

    let mut placements = Vec::new();
    let mut placed_boxes: Vec<Rect> = Vec::new();
    let mut clipped_badge_count = 0usize;
    let mut skipped_offscreen = 0usize;

    for candidate in candidates {
        let Some(source_box) = candidate.clipped_box else {
            skipped_offscreen += 1;
            continue;
        };
        if source_box.width <= 0.0 || source_box.height <= 0.0 {
            skipped_offscreen += 1;
            continue;
        }
        let Some(visible_box) = intersect_rects(source_box, bounds_rect) else {
            skipped_offscreen += 1;
            continue;
        };
        if visible_box.width < 2.0 || visible_box.height < 2.0 {
            skipped_offscreen += 1;
            continue;
        }

        let clipped_by_viewport = visible_box.width < source_box.width - 0.5
            || visible_box.height < source_box.height - 0.5;

        let max_allowed_width = (bounds_width - pad * 2.0).max(18.0);
        let badge_width =
            ((candidate.ref_id.len() as f64 * char_width + 10.0).max(22.0)).min(max_allowed_width);
        let max_x = (bounds_width - badge_width - pad).max(pad);
        let max_y = (bounds_height - badge_height - pad).max(pad);

        let anchors = [
            (
                clamp_f64(visible_box.x, pad, max_x),
                clamp_f64(visible_box.y - badge_height, pad, max_y),
            ),
            (
                clamp_f64(visible_box.x + 1.0, pad, max_x),
                clamp_f64(visible_box.y + 1.0, pad, max_y),
            ),
            (
                clamp_f64(visible_box.x + visible_box.width - badge_width, pad, max_x),
                clamp_f64(visible_box.y, pad, max_y),
            ),
            (
                clamp_f64(visible_box.x, pad, max_x),
                clamp_f64(visible_box.y + visible_box.height, pad, max_y),
            ),
            (
                clamp_f64(visible_box.x + badge_width + 3.0, pad, max_x),
                clamp_f64(visible_box.y, pad, max_y),
            ),
            (
                clamp_f64(visible_box.x, pad, max_x),
                clamp_f64(visible_box.y + badge_height + 3.0, pad, max_y),
            ),
        ];

        let mut chosen = Rect {
            x: anchors[0].0.round(),
            y: anchors[0].1.round(),
            width: badge_width,
            height: badge_height,
        };

        let mut found_clear = false;
        for (ax, ay) in anchors {
            let candidate_box = Rect {
                x: ax.round(),
                y: ay.round(),
                width: badge_width,
                height: badge_height,
            };
            if !placed_boxes
                .iter()
                .any(|existing| rects_overlap(*existing, candidate_box))
            {
                chosen = candidate_box;
                found_clear = true;
                break;
            }
        }

        if !found_clear {
            for step in 1..=6 {
                let sf = f64::from(step);
                let nudged_right = Rect {
                    x: clamp_f64(chosen.x + sf * (badge_width + 2.0), pad, max_x).round(),
                    y: chosen.y,
                    width: badge_width,
                    height: badge_height,
                };
                if !placed_boxes
                    .iter()
                    .any(|existing| rects_overlap(*existing, nudged_right))
                {
                    chosen = nudged_right;
                    break;
                }
                let nudged_down = Rect {
                    x: chosen.x,
                    y: clamp_f64(chosen.y + sf * (badge_height + 2.0), pad, max_y).round(),
                    width: badge_width,
                    height: badge_height,
                };
                if !placed_boxes
                    .iter()
                    .any(|existing| rects_overlap(*existing, nudged_down))
                {
                    chosen = nudged_down;
                    break;
                }
            }
        }

        let badge_cropped = !is_rect_inside_bounds(chosen, bounds_width, bounds_height);
        if badge_cropped {
            clipped_badge_count += 1;
        }
        placed_boxes.push(chosen);
        placements.push(AccessibilityBadgePlacement {
            ref_id: candidate.ref_id.clone(),
            role: candidate.role.clone(),
            name: candidate.name.clone(),
            element_box: candidate.element_box,
            visible_box,
            badge_box: chosen,
            clipped_by_ancestor: candidate.clipped_by_ancestor,
            clipped_by_viewport,
            badge_cropped,
        });
    }

    (placements, clipped_badge_count, skipped_offscreen)
}

/// Build CSP-safe CSS injected via `CSS.createStyleSheet` to hide cursors, carets, and scrollbars.
#[must_use]
pub fn build_clean_capture_css() -> String {
    [
        "*, *::before, *::after {",
        "  caret-color: transparent !important;",
        "  cursor: none !important;",
        "}",
        "html, body, * {",
        "  scrollbar-width: none !important;",
        "}",
        "::-webkit-scrollbar {",
        "  width: 0 !important;",
        "  height: 0 !important;",
        "  display: none !important;",
        "}",
    ]
    .join("\n")
}

fn role_color_hex(role: &str) -> &'static str {
    match role {
        "button" => "#1d4ed8",
        "link" => "#6d28d9",
        "textbox" | "searchbox" | "combobox" | "spinbutton" => "#047857",
        "checkbox" | "radio" | "switch" => "#b45309",
        "tab" | "menuitem" => "#be185d",
        _ => "#1e293b",
    }
}

/// Build a CSP-safe inspector stylesheet positioning accessibility outlines and ref badges via
/// `data-oxi-a11y-*` attribute selectors (requiring zero inline `style` attributes).
#[must_use]
pub fn build_badge_overlay_css(
    placements: &[AccessibilityBadgePlacement],
    show_outlines: bool,
    full_page: bool,
    doc_size: Option<(f64, f64)>,
) -> String {
    let mut rules = vec![build_clean_capture_css()];

    if full_page {
        let (w_rule, h_rule) = match doc_size {
            Some((w, h)) => (
                format!("  width: {}px !important;", w.round().max(1.0) as i64),
                format!("  height: {}px !important;", h.round().max(1.0) as i64),
            ),
            None => (
                "  width: 100% !important;".to_owned(),
                "  height: 100% !important;".to_owned(),
            ),
        };
        rules.push(format!(
            concat!(
                "[data-oxi-a11y-overlay=\"1\"] {{\n",
                "  position: absolute !important;\n",
                "  left: 0 !important;\n",
                "  top: 0 !important;\n",
                "{}\n{}\n",
                "  pointer-events: none !important;\n",
                "  z-index: 2147483647 !important;\n",
                "  margin: 0 !important; padding: 0 !important; border: 0 !important;\n",
                "  overflow: hidden !important; background: transparent !important;\n",
                "  contain: layout style paint !important;\n",
                "}}\n",
                "[data-oxi-a11y-box] {{\n",
                "  position: absolute !important; box-sizing: border-box !important;\n",
                "  pointer-events: none !important; margin: 0 !important; padding: 0 !important;\n",
                "  background: transparent !important; border-radius: 2px !important;\n",
                "}}\n",
                "[data-oxi-a11y-badge] {{\n",
                "  position: absolute !important; box-sizing: border-box !important;\n",
                "  pointer-events: none !important; margin: 0 !important; padding: 0 3px !important;\n",
                "  display: flex !important; align-items: center !important; justify-content: center !important;\n",
                "  font: 700 11px/1 ui-monospace, SFMono-Regular, Menlo, Consolas, monospace !important;\n",
                "  color: #ffffff !important; border: 1px solid #ffffff !important;\n",
                "  border-radius: 3px !important; white-space: nowrap !important;\n",
                "  overflow: hidden !important; box-shadow: 0 1px 2px rgba(0, 0, 0, 0.35) !important;\n",
                "}}"
            ),
            w_rule, h_rule
        ));
    } else {
        rules.push(
            concat!(
                "[data-oxi-a11y-overlay=\"1\"] {\n",
                "  position: fixed !important; inset: 0 !important;\n",
                "  width: 100vw !important; height: 100vh !important;\n",
                "  pointer-events: none !important; z-index: 2147483647 !important;\n",
                "  margin: 0 !important; padding: 0 !important; border: 0 !important;\n",
                "  overflow: hidden !important; background: transparent !important;\n",
                "  contain: layout style paint !important;\n",
                "}\n",
                "[data-oxi-a11y-box] {\n",
                "  position: fixed !important; box-sizing: border-box !important;\n",
                "  pointer-events: none !important; margin: 0 !important; padding: 0 !important;\n",
                "  background: transparent !important; border-radius: 2px !important;\n",
                "}\n",
                "[data-oxi-a11y-badge] {\n",
                "  position: fixed !important; box-sizing: border-box !important;\n",
                "  pointer-events: none !important; margin: 0 !important; padding: 0 3px !important;\n",
                "  display: flex !important; align-items: center !important; justify-content: center !important;\n",
                "  font: 700 11px/1 ui-monospace, SFMono-Regular, Menlo, Consolas, monospace !important;\n",
                "  color: #ffffff !important; border: 1px solid #ffffff !important;\n",
                "  border-radius: 3px !important; white-space: nowrap !important;\n",
                "  overflow: hidden !important; box-shadow: 0 1px 2px rgba(0, 0, 0, 0.35) !important;\n",
                "}"
            )
            .to_owned(),
        );
    }

    for placement in placements {
        let color = role_color_hex(&placement.role);
        let ref_id = &placement.ref_id;
        if show_outlines {
            let vb = placement.visible_box;
            rules.push(format!(
                "[data-oxi-a11y-box=\"{ref_id}\"] {{\n  left: {}px !important;\n  top: {}px !important;\n  width: {}px !important;\n  height: {}px !important;\n  border: 1.5px solid {color} !important;\n}}",
                vb.x.round() as i64,
                vb.y.round() as i64,
                vb.width.round().max(1.0) as i64,
                vb.height.round().max(1.0) as i64,
            ));
        }
        let bb = placement.badge_box;
        rules.push(format!(
            "[data-oxi-a11y-badge=\"{ref_id}\"] {{\n  left: {}px !important;\n  top: {}px !important;\n  width: {}px !important;\n  height: {}px !important;\n  background: {color} !important;\n}}",
            bb.x.round() as i64,
            bb.y.round() as i64,
            bb.width.round() as i64,
            bb.height.round() as i64,
        ));
    }

    rules.join("\n")
}

/// Parse pixel width and height directly from a PNG IHDR chunk without external dependencies.
pub fn read_png_dimensions(bytes: &[u8]) -> Option<(u32, u32)> {
    if bytes.len() < 24 || bytes[..8] != PNG_SIGNATURE || &bytes[12..16] != b"IHDR" {
        return None;
    }
    let w = u32::from_be_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
    let h = u32::from_be_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
    Some((w, h))
}

/// Decode standard RFC 4648 base64 (ignoring ASCII whitespace) without external crates.
pub fn decode_base64(input: &str) -> Result<Vec<u8>, PageError> {
    let mut out = Vec::with_capacity((input.len() / 4) * 3);
    let mut quad = [0u8; 4];
    let mut count = 0usize;
    let mut pad = 0usize;

    for b in input.bytes() {
        if b.is_ascii_whitespace() {
            continue;
        }
        if b == b'=' {
            quad[count] = 0;
            count += 1;
            pad += 1;
        } else {
            if pad > 0 {
                return Err(PageError::Protocol(
                    "invalid base64 payload: data after padding".to_owned(),
                ));
            }
            let val = match b {
                b'A'..=b'Z' => b - b'A',
                b'a'..=b'z' => b - b'a' + 26,
                b'0'..=b'9' => b - b'0' + 52,
                b'+' | b'-' => 62,
                b'/' | b'_' => 63,
                _ => {
                    return Err(PageError::Protocol(
                        "invalid base64 character in screenshot payload".to_owned(),
                    ));
                }
            };
            quad[count] = val;
            count += 1;
        }

        if count == 4 {
            out.push((quad[0] << 2) | (quad[1] >> 4));
            if pad < 2 {
                out.push((quad[1] << 4) | (quad[2] >> 2));
            }
            if pad < 1 {
                out.push((quad[2] << 6) | quad[3]);
            }
            count = 0;
            pad = 0;
        }
    }

    if count != 0 {
        return Err(PageError::Protocol(
            "invalid base64 payload length".to_owned(),
        ));
    }
    Ok(out)
}

/// Pure filter + consecutive-folding log formatter with full secret scrubbing.
#[must_use]
pub fn filter_and_fold_logs(
    entries: &[CapturedPageLog],
    options: &GetLatestLogsOptions,
) -> Vec<FormattedLogEntry> {
    let level_set: Option<HashSet<LogLevel>> = options
        .levels
        .as_ref()
        .map(|list| list.iter().copied().collect());
    let source_set: Option<HashSet<LogSource>> = options
        .sources
        .as_ref()
        .map(|list| list.iter().copied().collect());
    let search_regex: Option<Regex> = if options.search_is_regex {
        options
            .search
            .as_deref()
            .and_then(|pat| Regex::new(pat).ok())
    } else {
        None
    };
    let search_lower = options.search.as_deref().map(str::to_lowercase);

    let mut filtered = Vec::new();
    for entry in entries {
        if let Some(since) = options.since_ms
            && entry.timestamp_ms < since
        {
            continue;
        }
        if let Some(ref set) = level_set
            && !set.contains(&entry.level)
        {
            continue;
        }
        if let Some(ref set) = source_set
            && !set.contains(&entry.source)
        {
            continue;
        }

        let safe_text = scrub_sensitive_text(&entry.text);
        if options.search.is_some() {
            let matched = match (&search_regex, &search_lower) {
                (Some(re), _) => re.is_match(&safe_text),
                (None, Some(needle)) => safe_text.to_lowercase().contains(needle),
                (None, None) => true,
            };
            if !matched {
                continue;
            }
        }

        filtered.push(CapturedPageLog {
            timestamp_ms: entry.timestamp_ms,
            page_url: scrub_sensitive_text(&entry.page_url),
            source: entry.source,
            level: entry.level,
            text: safe_text,
            method: entry.method.clone(),
            request_url: entry.request_url.as_deref().map(scrub_sensitive_text),
            status: entry.status,
        });
    }

    let mut folded: Vec<FormattedLogEntry> = Vec::with_capacity(filtered.len());
    for entry in filtered {
        if options.fold_consecutive
            && let Some(prev) = folded.last_mut()
            && prev.level == entry.level
            && prev.source == entry.source
            && prev.text == entry.text
        {
            prev.timestamp_ms = entry.timestamp_ms;
            prev.count += 1;
            continue;
        }
        folded.push(FormattedLogEntry {
            timestamp_ms: entry.timestamp_ms,
            page_url: entry.page_url,
            source: entry.source,
            level: entry.level,
            text: entry.text,
            method: entry.method,
            request_url: entry.request_url,
            status: entry.status,
            count: 1,
        });
    }

    if folded.len() <= options.limit {
        folded
    } else {
        folded.split_off(folded.len() - options.limit)
    }
}

/// Query filtered, optionally consecutive-folded, scrubbed logs from a [`CdpClient`]'s bounded
/// event ring buffer.
#[must_use]
pub fn get_latest_logs(
    client: &CdpClient,
    options: &GetLatestLogsOptions,
) -> Vec<FormattedLogEntry> {
    let entries = client.logs_snapshot();
    filter_and_fold_logs(&entries, options)
}

/// Navigate to `url` (enforcing `check_navigation_url` fail-closed against restricted schemes and
/// protected domains) and wait for page load + bounded network-idle settling.
pub async fn navigate_and_wait(
    client: &CdpClient,
    url: &str,
    options: &WaitForPageLoadOptions,
) -> Result<WaitForPageLoadResult, PageError> {
    check_navigation_url(url, &options.protected_domains).map_err(PageError::NavigationBlocked)?;

    let nav_epoch_before = client.prepare_for_navigation();
    let reply = client.send("Page.navigate", json!({ "url": url })).await?;
    if let Some(err_text) = reply
        .get("errorText")
        .and_then(Value::as_str)
        .filter(|e| !e.is_empty())
    {
        return Err(PageError::ActionFailed(format!(
            "navigation failed: {}",
            scrub_sensitive_text(err_text)
        )));
    }

    wait_for_load_since(client, options, Some(nav_epoch_before)).await
}

/// Wait for the active page to finish loading and settle into a short non-streaming network-idle
/// window without hanging on WebSockets or SSE connections.
pub async fn wait_for_load(
    client: &CdpClient,
    options: &WaitForPageLoadOptions,
) -> Result<WaitForPageLoadResult, PageError> {
    wait_for_load_since(client, options, None).await
}

fn count_active_requests(urls: &[String], ignore_patterns: &[String]) -> usize {
    urls.iter()
        .filter(|u| {
            !ignore_patterns
                .iter()
                .any(|pat| !pat.is_empty() && u.contains(pat.as_str()))
        })
        .count()
}

async fn query_ready_state(client: &CdpClient) -> (String, String) {
    let Ok(reply) = client
        .send(
            "Runtime.evaluate",
            json!({
                "expression": "({ readyState: document.readyState || 'unknown', url: window.location.href || '' })",
                "returnByValue": true,
            }),
        )
        .await
    else {
        return ("unknown".to_owned(), client.current_url());
    };
    let val = reply.pointer("/result/value").unwrap_or(&Value::Null);
    let ready = val
        .get("readyState")
        .and_then(Value::as_str)
        .unwrap_or("unknown")
        .to_owned();
    let url = val
        .get("url")
        .and_then(Value::as_str)
        .filter(|u| !u.is_empty())
        .map_or_else(|| client.current_url(), str::to_owned);
    (ready, url)
}

async fn wait_for_load_since(
    client: &CdpClient,
    options: &WaitForPageLoadOptions,
    expected_prev_epoch: Option<u64>,
) -> Result<WaitForPageLoadResult, PageError> {
    let started = Instant::now();
    let timeout = Duration::from_millis(options.timeout_ms.max(50));
    let idle_window = Duration::from_millis(options.network_idle_ms);
    let deadline = started + timeout;
    let notify = client.state_notify();

    // Phase 1: wait for load / DOMContentLoaded event (or already-complete document).
    let mut load_reached = false;
    loop {
        let snap = client.load_tracker_snapshot();
        let event_ready = if options.wait_until_load {
            snap.load_event_fired
        } else {
            snap.dom_content_loaded || snap.load_event_fired
        };
        if event_ready {
            load_reached = true;
            break;
        }
        if expected_prev_epoch.is_none() || snap.nav_epoch > expected_prev_epoch.unwrap_or(0) {
            let (rs, _) = query_ready_state(client).await;
            if rs == "complete" || (!options.wait_until_load && rs == "interactive") {
                load_reached = true;
                break;
            }
        }
        let now = Instant::now();
        if now >= deadline || client.is_closed() {
            break;
        }
        let remaining = (deadline - now).min(Duration::from_millis(50));
        let _ = tokio::time::timeout(remaining, notify.notified()).await;
    }

    // Phase 2: wait for bounded network-idle quiet window.
    let mut network_settled = false;
    let mut quiet_since: Option<Instant> = None;
    loop {
        let snap = client.load_tracker_snapshot();
        let pending = count_active_requests(&snap.inflight_urls, &options.ignore_url_patterns);
        let now = Instant::now();
        if pending == 0 {
            let since = *quiet_since.get_or_insert(now.max(snap.last_network_activity));
            if now.saturating_duration_since(since) >= idle_window {
                network_settled = true;
                break;
            }
            if now >= deadline || client.is_closed() {
                break;
            }
            let wait_for = idle_window
                .saturating_sub(now.saturating_duration_since(since))
                .min(deadline.saturating_duration_since(now));
            let _ = tokio::time::timeout(wait_for.max(Duration::from_millis(1)), notify.notified())
                .await;
        } else {
            quiet_since = None;
            if now >= deadline || client.is_closed() {
                break;
            }
            let remaining = deadline.saturating_duration_since(now);
            let _ =
                tokio::time::timeout(remaining.min(Duration::from_millis(50)), notify.notified())
                    .await;
        }
    }

    let snap = client.load_tracker_snapshot();
    let pending_requests = count_active_requests(&snap.inflight_urls, &options.ignore_url_patterns);
    let (ready_state, live_url) = query_ready_state(client).await;
    let loaded = (load_reached && network_settled) || ready_state == "complete";
    let elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);

    Ok(WaitForPageLoadResult {
        loaded,
        url: scrub_sensitive_text(&live_url),
        ready_state,
        elapsed_ms,
        pending_requests,
    })
}

struct ResolvedObject {
    session_id: Option<String>,
    object_id: String,
    backend_dom_node_id: Option<i64>,
}

async fn release_remote_object(client: &CdpClient, session_id: Option<&str>, object_id: &str) {
    let _ = client
        .send_on_session(
            session_id,
            "Runtime.releaseObject",
            json!({ "objectId": object_id }),
        )
        .await;
}

async fn resolve_selector_to_object(
    client: &CdpClient,
    session_id: Option<&str>,
    selector: &str,
) -> Result<ResolvedObject, PageError> {
    if selector.trim().is_empty() {
        return Err(PageError::InvalidInput(
            "CSS selector must not be empty".to_owned(),
        ));
    }

    // 1. Primary path: `DOM.getDocument` -> `DOM.querySelector` -> `DOM.resolveNode`.
    if let Ok(doc) = client
        .send_on_session(session_id, "DOM.getDocument", json!({ "depth": 1 }))
        .await
        && let Some(root_node_id) = doc.pointer("/root/nodeId").and_then(Value::as_i64)
        && let Ok(found) = client
            .send_on_session(
                session_id,
                "DOM.querySelector",
                json!({ "nodeId": root_node_id, "selector": selector }),
            )
            .await
        && let Some(node_id) = found.get("nodeId").and_then(Value::as_i64)
        && node_id > 0
        && let Ok(resolved) = client
            .send_on_session(session_id, "DOM.resolveNode", json!({ "nodeId": node_id }))
            .await
        && let Some(object_id) = resolved
            .pointer("/object/objectId")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
    {
        return Ok(ResolvedObject {
            session_id: session_id.map(str::to_owned),
            object_id: object_id.to_owned(),
            backend_dom_node_id: None,
        });
    }

    // 2. Fallback: Shadow-piercing querySelector via `Runtime.evaluate`.
    let sel_json = serde_json::to_string(selector)
        .map_err(|err| PageError::InvalidInput(format!("invalid selector: {err}")))?;
    let expr = format!(
        r#"(function(sel) {{
  const direct = document.querySelector(sel);
  if (direct) return direct;
  const stack = [document];
  while (stack.length > 0) {{
    const root = stack.pop();
    const els = root.querySelectorAll ? root.querySelectorAll("*") : [];
    for (const el of els) {{
      if (el.shadowRoot) {{
        const hit = el.shadowRoot.querySelector(sel);
        if (hit) return hit;
        stack.push(el.shadowRoot);
      }}
    }}
  }}
  return null;
}})({sel_json})"#
    );
    let eval = client
        .send_on_session(
            session_id,
            "Runtime.evaluate",
            json!({ "expression": expr, "returnByValue": false }),
        )
        .await?;
    if let Some(object_id) = eval
        .pointer("/result/objectId")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    {
        return Ok(ResolvedObject {
            session_id: session_id.map(str::to_owned),
            object_id: object_id.to_owned(),
            backend_dom_node_id: None,
        });
    }

    Err(PageError::TargetNotFound(format!(
        "element matching selector {selector:?} not found"
    )))
}

fn stale_ref() -> PageError {
    PageError::TargetNotFound("stale snapshot target (capture a fresh snapshot)".to_owned())
}

// Only explicit null means the active document has no history entry. A failed
// CDP call, disconnected node or invalid reply cannot establish that.
async fn history_entry(
    client: &CdpClient,
    sid: Option<&str>,
    object: &str,
) -> Result<Option<String>, PageError> {
    const READ_ENTRY: &str = r#"function() {
      if (!this.isConnected || !this.ownerDocument?.defaultView) return false;
      const entry = this.ownerDocument.defaultView.navigation?.currentEntry;
      if (entry == null) return null;
      const id = entry.id;
      return typeof id === "string" && /^[0-9a-f-]{36}$/i.test(id) ? id : false;
    }"#;
    let reply = client
        .send_on_session(
            sid,
            "Runtime.callFunctionOn",
            json!({
                "objectId": object,
                "functionDeclaration": READ_ENTRY,
                "returnByValue": true,
            }),
        )
        .await?;
    if reply.get("exceptionDetails").is_some() {
        return Err(stale_ref());
    }
    match reply.pointer("/result/value") {
        Some(Value::Null) => Ok(None),
        Some(Value::String(id))
            if id.len() == 36 && id.bytes().all(|c| c == b'-' || c.is_ascii_hexdigit()) =>
        {
            Ok(Some(id.clone()))
        }
        _ => Err(stale_ref()),
    }
}

// A surviving backend node says nothing about a history transition. Re-read the
// owning frame even on a fresh connection, where no navigation event was seen.
fn frame_matches(tree: &Value, id: &str, url: &str) -> bool {
    let mut pending = vec![tree];
    let mut found = false;
    while let Some(node) = pending.pop() {
        let frame = &node["frame"];
        if frame["id"].as_str() == Some(id) {
            if found || frame_url(frame).as_deref() != Some(url) {
                return false;
            }
            found = true;
        }
        if let Some(children) = node["childFrames"].as_array() {
            pending.extend(children);
        }
    }
    found
}

// An explicit selector is a separate command. Never substitute a lookalike
// for a saved reference without a resolvable backend node.
fn ref_identity(target: &SnapshotRefTarget) -> Option<(&str, &str, i64)> {
    let id = target.frame_id.as_deref().filter(|id| !id.is_empty())?;
    let url = target.frame_url.as_deref().filter(|url| !url.is_empty())?;
    Some((id, url, target.backend_dom_node_id?))
}

async fn resolve_ref_to_object(
    client: &CdpClient,
    target: &SnapshotRefTarget,
) -> Result<ResolvedObject, PageError> {
    // Only a connected snapshot can vouch for a nested frame with no entry
    // ID. A reconnected client must use the history-bound export instead.
    let connected = target.session_root_frame_id.is_some() && target.history_entry_id.is_none();
    let still_live = || {
        target
            .frame_id
            .as_deref()
            .is_some_and(|id| client.frame_is_current(id, target.session_id.as_deref()))
    };
    if connected && !still_live() {
        return Err(stale_ref());
    }
    let obj = resolve_ref_node(client, target).await?;
    if connected && !still_live() {
        release_remote_object(client, obj.session_id.as_deref(), &obj.object_id).await;
        return Err(stale_ref());
    }
    Ok(obj)
}

async fn resolve_ref_node(
    client: &CdpClient,
    target: &SnapshotRefTarget,
) -> Result<ResolvedObject, PageError> {
    let (id, url, backend_id) = ref_identity(target).ok_or_else(stale_ref)?;
    let session_id = if let Some(root) = target.session_root_frame_id.as_deref() {
        // The flat session routes the command, but the nested document owns
        // the reference. Never trust a previous connection's session name.
        if target.session_id.is_none() || root == id {
            return Err(stale_ref());
        }
        let child = client.child_target_for_ref(root).ok_or_else(stale_ref)?;
        let (live, tree) = client
            .refresh_child_frame_tree(&child)
            .await
            .ok_or_else(stale_ref)?;
        if !frame_matches(&tree["frameTree"], id, url) {
            return Err(stale_ref());
        }
        live.session_id
    } else if target.session_id.is_some() {
        // A child session ID from a refs file can already name a different frame.
        client
            .child_session_for_ref(id, url)
            .ok_or_else(stale_ref)?
    } else {
        let sid = client.default_session_id().ok_or_else(stale_ref)?;
        let tree = client
            .send_on_session(Some(&sid), "Page.getFrameTree", json!({}))
            .await?;
        if !frame_matches(&tree["frameTree"], id, url) {
            return Err(stale_ref());
        }
        sid
    };
    let resolved = client
        .send_on_session(
            Some(&session_id),
            "DOM.resolveNode",
            json!({ "backendNodeId": backend_id }),
        )
        .await
        .map_err(|_| stale_ref())?;
    let object_id = resolved
        .pointer("/object/objectId")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(stale_ref)?;
    if let Some(expected) = &target.history_entry_id
        && !matches!(history_entry(client, Some(&session_id), object_id).await, Ok(Some(id)) if &id == expected)
    {
        release_remote_object(client, Some(&session_id), object_id).await;
        return Err(stale_ref());
    }
    Ok(ResolvedObject {
        session_id: Some(session_id),
        object_id: object_id.to_owned(),
        backend_dom_node_id: Some(backend_id),
    })
}

async fn probe_history(
    client: &CdpClient,
    target: &SnapshotRefTarget,
) -> Result<Option<String>, PageError> {
    let obj = resolve_ref_node(client, target).await?;
    let sid = obj.session_id.as_deref();
    let entry = history_entry(client, sid, &obj.object_id).await;
    release_remote_object(client, sid, &obj.object_id).await;
    entry
}

impl SnapshotResult {
    /// Probe one node per frame, with one alternate if the first node vanished
    /// or produced no binding. Never retry a user action.
    pub(super) async fn bind_saved_refs(&mut self, client: &CdpClient) -> Result<(), PageError> {
        let mut frames = BTreeMap::<_, Vec<&mut SnapshotRefTarget>>::new();
        for target in self.refs.values_mut() {
            // Incomplete identities cannot be used for actions. They must not
            // prevent other, independently identified frames from being saved.
            if let Some((frame, _, _)) = ref_identity(target) {
                let key = (target.session_root_frame_id.clone(), frame.to_owned());
                frames.entry(key).or_default().push(target);
            }
        }
        for targets in frames.into_values() {
            let mut tried = HashSet::new();
            let mut failed = false;
            let mut entry = None;
            for target in targets
                .iter()
                .filter(|t| tried.insert(t.backend_dom_node_id))
                .take(2)
            {
                match probe_history(client, target).await {
                    Ok(Some(id)) => {
                        entry = Some(id);
                        break;
                    }
                    Ok(None) => {}
                    Err(_) => failed = true,
                }
            }
            if failed && entry.is_none() {
                return Err(stale_ref());
            }
            for target in targets {
                // Without an entry ID the outer target cannot prove that a
                // nested document kept its history across CLI connections.
                if target.session_root_frame_id.is_some() && entry.is_none() {
                    target.backend_dom_node_id = None;
                }
                target.history_entry_id.clone_from(&entry);
            }
        }
        Ok(())
    }
}

// Hidden tabs can silently drop trusted input. Emulate focus without activating
// the tab, and keep dispatching on CDP servers that lack this command.
async fn ensure_focus_emulation(client: &CdpClient, target_session_id: Option<&str>) {
    let default_sid = client.default_session_id();
    let _ = client
        .send_on_session(
            default_sid.as_deref(),
            "Emulation.setFocusEmulationEnabled",
            json!({ "enabled": true }),
        )
        .await;
    if let Some(target_sid) = target_session_id
        && default_sid.as_deref() != Some(target_sid)
    {
        let _ = client
            .send_on_session(
                Some(target_sid),
                "Emulation.setFocusEmulationEnabled",
                json!({ "enabled": true }),
            )
            .await;
    }
}

async fn click_resolved_object(
    client: &CdpClient,
    resolved: &ResolvedObject,
) -> Result<ClickResult, PageError> {
    let sid = resolved.session_id.as_deref();

    if let Some(backend_id) = resolved.backend_dom_node_id {
        let _ = client
            .send_on_session(
                sid,
                "DOM.scrollIntoViewIfNeeded",
                json!({ "backendNodeId": backend_id }),
            )
            .await;
    }

    // Compute visible center point in viewport CSS coordinates, falling back to `DOM.getBoxModel`.
    let mut center: Option<(f64, f64, Option<String>)> = None;

    let point_fn = r#"function() {
  if (!this || this.nodeType !== 1) return null;
  const doc = this.ownerDocument || document;
  const win = (doc && doc.defaultView) || window;
  const frames = [];
  let cur = win;
  while (cur) {
    let fe = null;
    try { fe = cur.frameElement; } catch (_) { fe = null; }
    if (!fe) break;
    frames.push(fe);
    cur = fe.ownerDocument && fe.ownerDocument.defaultView;
  }
  for (let i = frames.length - 1; i >= 0; i -= 1) {
    if (typeof frames[i].scrollIntoView === "function") {
      frames[i].scrollIntoView({ block: "center", inline: "center", behavior: "instant" });
    }
  }
  if (typeof this.scrollIntoView === "function") {
    this.scrollIntoView({ block: "center", inline: "center", behavior: "instant" });
  }
  const rect = this.getBoundingClientRect();
  if (rect.width <= 0 || rect.height <= 0) return null;
  let x1 = Math.max(0, rect.left);
  let y1 = Math.max(0, rect.top);
  let x2 = Math.min((win && win.innerWidth) || rect.right, rect.right);
  let y2 = Math.min((win && win.innerHeight) || rect.bottom, rect.bottom);
  if (x2 <= x1 || y2 <= y1) return null;
  for (const fe of frames) {
    const parentWin = fe.ownerDocument && fe.ownerDocument.defaultView;
    const fr = fe.getBoundingClientRect();
    const cs = parentWin ? parentWin.getComputedStyle(fe) : null;
    const ox = fr.left + (cs ? (Number.parseFloat(cs.borderLeftWidth) || 0) + (Number.parseFloat(cs.paddingLeft) || 0) : 0);
    const oy = fr.top + (cs ? (Number.parseFloat(cs.borderTopWidth) || 0) + (Number.parseFloat(cs.paddingTop) || 0) : 0);
    x1 += ox;
    x2 += ox;
    y1 += oy;
    y2 += oy;
    if (parentWin) {
      x1 = Math.max(0, Math.max(x1, fr.left));
      y1 = Math.max(0, Math.max(y1, fr.top));
      x2 = Math.min(parentWin.innerWidth || x2, Math.min(x2, fr.right));
      y2 = Math.min(parentWin.innerHeight || y2, Math.min(y2, fr.bottom));
      if (x2 <= x1 || y2 <= y1) return null;
    }
  }
  return {
    x: (x1 + x2) / 2,
    y: (y1 + y2) / 2,
    tagName: this.tagName ? this.tagName.toLowerCase() : null
  };
}"#;

    if let Ok(call) = client
        .send_on_session(
            sid,
            "Runtime.callFunctionOn",
            json!({
                "objectId": resolved.object_id,
                "functionDeclaration": point_fn,
                "returnByValue": true,
            }),
        )
        .await
        && let Some(val) = call.pointer("/result/value")
        && let (Some(x), Some(y)) = (
            val.get("x").and_then(Value::as_f64),
            val.get("y").and_then(Value::as_f64),
        )
    {
        let tag = val
            .get("tagName")
            .and_then(Value::as_str)
            .map(str::to_owned);
        center = Some((x, y, tag));
    }

    if center.is_none()
        && let Some(backend_id) = resolved.backend_dom_node_id
        && let Ok(box_res) = client
            .send_on_session(
                sid,
                "DOM.getBoxModel",
                json!({ "backendNodeId": backend_id }),
            )
            .await
    {
        let quad = box_res
            .pointer("/model/content")
            .or_else(|| box_res.pointer("/model/border"))
            .and_then(Value::as_array);
        if let Some(q) = quad
            && q.len() >= 8
        {
            let xs: Vec<f64> = [0, 2, 4, 6]
                .into_iter()
                .filter_map(|i| q[i].as_f64())
                .collect();
            let ys: Vec<f64> = [1, 3, 5, 7]
                .into_iter()
                .filter_map(|i| q[i].as_f64())
                .collect();
            if xs.len() == 4 && ys.len() == 4 {
                let min_x = xs.iter().copied().fold(f64::INFINITY, f64::min);
                let max_x = xs.iter().copied().fold(f64::NEG_INFINITY, f64::max);
                let min_y = ys.iter().copied().fold(f64::INFINITY, f64::min);
                let max_y = ys.iter().copied().fold(f64::NEG_INFINITY, f64::max);
                if max_x > min_x && max_y > min_y {
                    center = Some(((min_x + max_x) / 2.0, (min_y + max_y) / 2.0, None));
                }
            }
        }
    }

    let (cx, cy, tag_name) = center.ok_or_else(|| {
        PageError::ActionFailed("target element is not visible or has zero bounding box".to_owned())
    })?;

    ensure_focus_emulation(client, sid).await;
    client
        .send_on_session(
            sid,
            "Input.dispatchMouseEvent",
            json!({
                "type": "mouseMoved",
                "x": cx,
                "y": cy,
                "button": "none",
                "buttons": 0,
            }),
        )
        .await?;
    client
        .send_on_session(
            sid,
            "Input.dispatchMouseEvent",
            json!({
                "type": "mousePressed",
                "x": cx,
                "y": cy,
                "button": "left",
                "buttons": 1,
                "clickCount": 1,
            }),
        )
        .await?;
    client
        .send_on_session(
            sid,
            "Input.dispatchMouseEvent",
            json!({
                "type": "mouseReleased",
                "x": cx,
                "y": cy,
                "button": "left",
                "buttons": 0,
                "clickCount": 1,
            }),
        )
        .await?;

    Ok(ClickResult {
        x: cx,
        y: cy,
        tag_name,
    })
}

/// Click a snapshot ref target using trusted CDP mouse events with guaranteed remote-object cleanup.
pub async fn click_ref(
    client: &CdpClient,
    target: &SnapshotRefTarget,
) -> Result<ClickResult, PageError> {
    let resolved = resolve_ref_to_object(client, target).await?;
    let outcome = click_resolved_object(client, &resolved).await;
    release_remote_object(client, resolved.session_id.as_deref(), &resolved.object_id).await;
    outcome
}

/// Click an element matching a CSS selector using trusted CDP mouse events with guaranteed cleanup.
pub async fn click_selector(client: &CdpClient, selector: &str) -> Result<ClickResult, PageError> {
    let default_sid = client.default_session_id();
    let resolved = resolve_selector_to_object(client, default_sid.as_deref(), selector).await?;
    let outcome = click_resolved_object(client, &resolved).await;
    release_remote_object(client, resolved.session_id.as_deref(), &resolved.object_id).await;
    outcome
}

#[derive(Debug, Deserialize)]
struct FillPrecheckMeta {
    #[serde(alias = "tagName")]
    tag_name: String,
    #[serde(rename = "type", default)]
    input_type: Option<String>,
    #[serde(rename = "effectiveType", default)]
    effective_type: Option<String>,
    #[serde(default)]
    autocomplete: Option<String>,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    id: Option<String>,
    #[serde(default, alias = "isContentEditable")]
    is_content_editable: bool,
    #[serde(default)]
    disabled: bool,
    #[serde(default, alias = "readOnly")]
    read_only: bool,
    hidden: bool,
}

// Reuse the same descriptor across calls so a focus or input handler cannot silently
// turn the checked control into a different kind of field. Never read its contents.
async fn fill_step(
    client: &CdpClient,
    resolved: &ResolvedObject,
    stage: &str,
    expected: &Value,
    value: &str,
) -> Result<Value, PageError> {
    let function = r#"function(stage, expected, value) {
  if (!(this instanceof Element) || !this.isConnected) return false;

  const describe = () => {
    const tagName = this.tagName.toLowerCase();
    // Optional null fields may be dropped on the debugger round trip.
    // Keep the comparison stable without ignoring changed attributes.
    return {
      tagName,
      // Keep the raw attribute for secret detection and drift checks, but
      // let the browser determine the effective type of an invalid input.
      type: this.getAttribute("type") || "",
      effectiveType: this instanceof HTMLInputElement ? this.type : "",
      autocomplete: this.getAttribute("autocomplete") || "",
      name: this.getAttribute("name") || "",
      id: this.id || "",
      isContentEditable: Boolean(this.isContentEditable),
      disabled: Boolean(this.disabled) || this.matches(":disabled"),
      readOnly: Boolean(this.readOnly),
      hidden: Boolean(this.hidden) || !this.checkVisibility({ checkOpacity: true, checkVisibilityCSS: true })
    };
  };
  if (stage === "precheck") return describe();

  const ready = () => {
    // CDP targets this page even in a background tab. Check the actual
    // control in its document without requiring or changing window focus.
    if (!this.isConnected || this.shadowRoot?.activeElement) return false;
    // A closed root is reachable from its linked descendant, not from its host.
    let node = this;
    for (;;) {
      const root = node.getRootNode();
      if (root.activeElement !== node) return false;
      if (root === document) break;
      if (!(root instanceof ShadowRoot)) return false;
      node = root.host;
    }
    const current = describe();
    return Object.keys(current).every(key => current[key] === expected[key]);
  };
  if (stage === "verify") return ready();

  const control = this instanceof HTMLInputElement || this instanceof HTMLTextAreaElement;
  const setText = text => {
    if (control) {
      const proto = this instanceof HTMLInputElement
        ? HTMLInputElement.prototype : HTMLTextAreaElement.prototype;
      // Use the native setter so input listeners can observe the value change.
      Object.getOwnPropertyDescriptor(proto, "value").set.call(this, text);
    } else {
      if (!this.isContentEditable) return false;
      const sel = window.getSelection();
      if (!sel) return false;
      this.innerText = text;
      sel.collapse(this, this.childNodes.length);
    }
    return true;
  };
  if (stage === "focus") {
    this.scrollIntoView({ block: "center", inline: "center", behavior: "instant" });
    this.focus();
    return ready();
  }
  if (stage !== "commit" || !ready()) return false;
  // An empty fill is an explicit edit too. Never clear or copy the old value
  // during preparation. A handler can cancel or move focus during beforeinput.
  const deleting = value === "";
  const edit = {
    data: deleting ? null : value,
    inputType: deleting ? "deleteContentBackward" : "insertText",
    bubbles: true,
    composed: true,
  };
  if (!this.dispatchEvent(new InputEvent("beforeinput", { ...edit, cancelable: true }))) return false;
  if (control && this.maxLength >= 0 && value.length > this.maxLength) {
    value = value.slice(0, this.maxLength).replace(/[\uD800-\uDBFF]$/, "");
  }
  if (!ready() || !setText(value)) return false;
  this.dispatchEvent(new InputEvent("input", { ...edit, data: deleting ? null : value }));
  if (!ready()) return false;
  this.dispatchEvent(new Event("change", { bubbles: true }));
  return true;
}"#;
    let reply = client
        .send_on_session(
            resolved.session_id.as_deref(),
            "Runtime.callFunctionOn",
            json!({
                "objectId": resolved.object_id,
                "functionDeclaration": function,
                "arguments": [{ "value": stage }, { "value": expected }, { "value": value }],
                "returnByValue": true,
            }),
        )
        .await
        .map_err(|error| match error {
            // A relay error can echo the command arguments.
            PageError::CdpCommand { .. } if stage == "commit" => {
                PageError::ActionFailed("fill commit failed".to_owned())
            }
            other => other,
        })?;
    let result = &reply["result"]["value"];
    let success = if stage == "precheck" {
        result.is_object()
    } else {
        result.as_bool() == Some(true)
    };
    if reply.get("exceptionDetails").is_some() || !success {
        return Err(PageError::ActionFailed(format!("fill {stage} failed")));
    }
    Ok(result.clone())
}

async fn fill_resolved_object(
    client: &CdpClient,
    resolved: &ResolvedObject,
    value: &str,
) -> Result<FillResult, PageError> {
    let descriptor = fill_step(client, resolved, "precheck", &Value::Null, "").await?;
    let meta: FillPrecheckMeta = serde_json::from_value(descriptor.clone())
        .map_err(|_| PageError::Protocol("invalid fill pre-check metadata".to_owned()))?;

    if is_secret_input_descriptor(
        &meta.tag_name,
        meta.input_type.as_deref(),
        meta.autocomplete.as_deref(),
        meta.name.as_deref(),
        meta.id.as_deref(),
    ) {
        return Err(PageError::PasswordFillRefused);
    }
    if meta.disabled || meta.read_only || meta.hidden {
        return Err(PageError::ActionFailed(
            "target input is hidden, disabled or read-only".to_owned(),
        ));
    }
    let fillable = match meta.tag_name.as_str() {
        "input" => matches!(
            meta.effective_type.as_deref(),
            Some("text" | "search" | "tel" | "url" | "email")
        ),
        "textarea" => true,
        _ => meta.is_content_editable,
    };
    if !fillable {
        return Err(PageError::ActionFailed(
            "target element is not a fillable text control".to_owned(),
        ));
    }

    fill_step(client, resolved, "focus", &descriptor, "").await?;
    // Recheck queued focus changes before sending any replacement text.
    fill_step(client, resolved, "verify", &descriptor, "").await?;
    fill_step(client, resolved, "commit", &descriptor, value).await?;

    Ok(FillResult {
        tag_name: meta.tag_name,
        char_count: value.chars().count(),
    })
}

/// Fill a non-secret input, textarea, or contenteditable target by snapshot ref.
///
/// Fails closed with [`PageError::PasswordFillRefused`] for password, OTP, or secret inputs so
/// saved credentials stay strictly blind inside `session_login`.
pub async fn fill_ref(
    client: &CdpClient,
    target: &SnapshotRefTarget,
    value: &str,
) -> Result<FillResult, PageError> {
    let resolved = resolve_ref_to_object(client, target).await?;
    let outcome = fill_resolved_object(client, &resolved, value).await;
    release_remote_object(client, resolved.session_id.as_deref(), &resolved.object_id).await;
    outcome
}

/// Fill a non-secret input, textarea, or contenteditable element by CSS selector.
///
/// Fails closed with [`PageError::PasswordFillRefused`] for password, OTP, or secret inputs.
pub async fn fill_selector(
    client: &CdpClient,
    selector: &str,
    value: &str,
) -> Result<FillResult, PageError> {
    let default_sid = client.default_session_id();
    let resolved = resolve_selector_to_object(client, default_sid.as_deref(), selector).await?;
    let outcome = fill_resolved_object(client, &resolved, value).await;
    release_remote_object(client, resolved.session_id.as_deref(), &resolved.object_id).await;
    outcome
}

async fn select_option_resolved(
    client: &CdpClient,
    resolved: &ResolvedObject,
    value: &str,
) -> Result<SelectOptionResult, PageError> {
    let sid = resolved.session_id.as_deref();
    let select_fn = r#"function(targetVal) {
  if (!(this instanceof HTMLSelectElement)) {
    return { ok: false, error: "target element is not a <select>" };
  }
  if (this.disabled) {
    return { ok: false, error: "target <select> is disabled" };
  }
  const options = Array.from(this.options || []);
  let matched = options.find(o => o.value === targetVal);
  if (!matched) {
    matched = options.find(o => (o.textContent || "").trim() === targetVal);
  }
  if (!matched) {
    return { ok: false, error: "no matching <option> found" };
  }
  if (matched.disabled) {
    return { ok: false, error: "matched <option> is disabled" };
  }
  this.value = matched.value;
  matched.selected = true;
  this.dispatchEvent(new Event("input", { bubbles: true }));
  this.dispatchEvent(new Event("change", { bubbles: true }));
  return {
    ok: true,
    selectedValue: matched.value,
    selectedLabel: (matched.textContent || matched.value || "").trim()
  };
}"#;

    let reply = client
        .send_on_session(
            sid,
            "Runtime.callFunctionOn",
            json!({
                "objectId": resolved.object_id,
                "functionDeclaration": select_fn,
                "arguments": [{ "value": value }],
                "returnByValue": true,
            }),
        )
        .await?;
    let val = reply.pointer("/result/value").unwrap_or(&Value::Null);
    if val.get("ok").and_then(Value::as_bool) != Some(true) {
        let err = val
            .get("error")
            .and_then(Value::as_str)
            .unwrap_or("select option failed");
        return Err(PageError::ActionFailed(err.to_owned()));
    }
    Ok(SelectOptionResult {
        selected_value: val
            .get("selectedValue")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned(),
        selected_label: val
            .get("selectedLabel")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned(),
    })
}

/// Select an `<option>` by value or visible label on a `<select>` snapshot ref target.
pub async fn select_option_ref(
    client: &CdpClient,
    target: &SnapshotRefTarget,
    value: &str,
) -> Result<SelectOptionResult, PageError> {
    let resolved = resolve_ref_to_object(client, target).await?;
    let outcome = select_option_resolved(client, &resolved, value).await;
    release_remote_object(client, resolved.session_id.as_deref(), &resolved.object_id).await;
    outcome
}

/// Select an `<option>` by value or visible label on a `<select>` matching a CSS selector.
pub async fn select_option_selector(
    client: &CdpClient,
    selector: &str,
    value: &str,
) -> Result<SelectOptionResult, PageError> {
    let default_sid = client.default_session_id();
    let resolved = resolve_selector_to_object(client, default_sid.as_deref(), selector).await?;
    let outcome = select_option_resolved(client, &resolved, value).await;
    release_remote_object(client, resolved.session_id.as_deref(), &resolved.object_id).await;
    outcome
}

struct KeyDescriptor {
    key: String,
    code: String,
    key_code: u32,
    text: Option<String>,
    modifiers: u32,
}

fn parse_key_descriptor(spec: &str) -> Result<KeyDescriptor, PageError> {
    let trimmed = spec.trim();
    if trimmed.is_empty() {
        return Err(PageError::InvalidInput(
            "key specification must not be empty".to_owned(),
        ));
    }

    let parts: Vec<&str> = trimmed.split('+').collect();
    let mut modifiers = 0u32;
    let key_part = parts.last().copied().unwrap_or(trimmed);

    for &mod_part in &parts[..parts.len().saturating_sub(1)] {
        match mod_part.trim().to_ascii_lowercase().as_str() {
            "alt" => modifiers |= 1,
            "control" | "ctrl" => modifiers |= 2,
            "meta" | "cmd" | "command" => modifiers |= 4,
            "shift" => modifiers |= 8,
            other => {
                return Err(PageError::InvalidInput(format!(
                    "unsupported key modifier {other:?}"
                )));
            }
        }
    }

    let (key, code, key_code, text) = match key_part {
        "Enter" => (
            "Enter".to_owned(),
            "Enter".to_owned(),
            13,
            Some("\r".to_owned()),
        ),
        "Tab" => ("Tab".to_owned(), "Tab".to_owned(), 9, None),
        "Escape" | "Esc" => ("Escape".to_owned(), "Escape".to_owned(), 27, None),
        "Backspace" => ("Backspace".to_owned(), "Backspace".to_owned(), 8, None),
        "Delete" => ("Delete".to_owned(), "Delete".to_owned(), 46, None),
        "ArrowUp" => ("ArrowUp".to_owned(), "ArrowUp".to_owned(), 38, None),
        "ArrowDown" => ("ArrowDown".to_owned(), "ArrowDown".to_owned(), 40, None),
        "ArrowLeft" => ("ArrowLeft".to_owned(), "ArrowLeft".to_owned(), 37, None),
        "ArrowRight" => ("ArrowRight".to_owned(), "ArrowRight".to_owned(), 39, None),
        "Home" => ("Home".to_owned(), "Home".to_owned(), 36, None),
        "End" => ("End".to_owned(), "End".to_owned(), 35, None),
        "PageUp" => ("PageUp".to_owned(), "PageUp".to_owned(), 33, None),
        "PageDown" => ("PageDown".to_owned(), "PageDown".to_owned(), 34, None),
        "Space" | " " => (" ".to_owned(), "Space".to_owned(), 32, Some(" ".to_owned())),
        other if other.chars().count() == 1 => {
            let ch = other.chars().next().unwrap_or(' ');
            let upper = ch.to_ascii_uppercase();
            let (code, vk) = if ch.is_ascii_alphabetic() {
                (format!("Key{upper}"), u32::from(upper as u8))
            } else if ch.is_ascii_digit() {
                (format!("Digit{ch}"), u32::from(ch as u8))
            } else if ch.is_ascii() {
                (String::new(), u32::from(ch as u8))
            } else {
                (String::new(), 0)
            };
            let text = (modifiers & (1 | 2 | 4) == 0).then(|| other.to_owned());
            (other.to_owned(), code, vk, text)
        }
        other => (other.to_owned(), other.to_owned(), 0, None),
    };

    Ok(KeyDescriptor {
        key,
        code,
        key_code,
        text,
        modifiers,
    })
}

/// Dispatch a trusted keyboard press (`keyDown`/`rawKeyDown` + `keyUp`) on the active page.
pub async fn press_key(client: &CdpClient, key: &str) -> Result<(), PageError> {
    let desc = parse_key_descriptor(key)?;
    let down_type = if desc.text.is_some() {
        "keyDown"
    } else {
        "rawKeyDown"
    };
    let mut down_params = json!({
        "type": down_type,
        "key": desc.key,
        "code": desc.code,
        "windowsVirtualKeyCode": desc.key_code,
        "nativeVirtualKeyCode": desc.key_code,
        "modifiers": desc.modifiers,
    });
    if let Some(ref txt) = desc.text {
        down_params["text"] = Value::String(txt.clone());
        down_params["unmodifiedText"] = Value::String(txt.clone());
    }
    ensure_focus_emulation(client, None).await;
    client.send("Input.dispatchKeyEvent", down_params).await?;

    client
        .send(
            "Input.dispatchKeyEvent",
            json!({
                "type": "keyUp",
                "key": desc.key,
                "code": desc.code,
                "windowsVirtualKeyCode": desc.key_code,
                "nativeVirtualKeyCode": desc.key_code,
                "modifiers": desc.modifiers,
            }),
        )
        .await?;

    Ok(())
}

async fn inspect_resolved_object(
    client: &CdpClient,
    resolved: &ResolvedObject,
) -> Result<ElementInspection, PageError> {
    let sid = resolved.session_id.as_deref();

    let inspect_fn = r#"function() {
  const el = this;
  if (!(el instanceof Element)) return null;
  const SECRET_AC = new Set(["current-password","new-password","one-time-code","cc-csc","password"]);
  const SECRET_SEG = new Set(["password","passwd","passphrase","passcode","otp","totp","onetimecode","secret","apikey","privatekey","cvv","cvc"]);
  function segments(raw) {
    if (!raw) return [];
    return String(raw).replace(/([a-z])([A-Z])/g, "$1 $2").toLowerCase().split(/[^a-z0-9]+/).filter(Boolean);
  }
  function isSecretInput(node) {
    const tag = node.tagName.toLowerCase();
    const ty = (node.getAttribute("type") || (node instanceof HTMLInputElement ? node.type : "") || "").trim().toLowerCase();
    if (ty === "password") return true;
    const ac = (node.getAttribute("autocomplete") || "").trim().toLowerCase();
    if (ac) {
      for (const tok of ac.split(/\s+/)) {
        if (SECRET_AC.has(tok)) return true;
        for (const seg of segments(tok)) {
          if (SECRET_SEG.has(seg)) return true;
        }
      }
    }
    if (tag === "input" || tag === "textarea") {
      for (const attrVal of [node.getAttribute("name"), node.getAttribute("id")]) {
        for (const seg of segments(attrVal)) {
          if (SECRET_SEG.has(seg)) return true;
        }
      }
    }
    return false;
  }

  const rect = el.getBoundingClientRect();
  const cs = window.getComputedStyle(el);

  let clippedByAncestors = false;
  let left = rect.left;
  let top = rect.top;
  let right = rect.right;
  let bottom = rect.bottom;
  let parent = el.parentNode;
  while (parent !== null) {
    if (parent instanceof ShadowRoot) {
      parent = parent.host;
      continue;
    }
    if (parent instanceof Element) {
      const pcs = window.getComputedStyle(parent);
      const clipsX = pcs.overflowX === "hidden" || pcs.overflowX === "clip" || pcs.overflowX === "scroll" || pcs.overflowX === "auto";
      const clipsY = pcs.overflowY === "hidden" || pcs.overflowY === "clip" || pcs.overflowY === "scroll" || pcs.overflowY === "auto";
      if (clipsX || clipsY) {
        const ar = parent.getBoundingClientRect();
        if (clipsX && (ar.left > left + 0.5 || ar.right < right - 0.5)) {
          clippedByAncestors = true;
          left = Math.max(left, ar.left);
          right = Math.min(right, ar.right);
        }
        if (clipsY && (ar.top > top + 0.5 || ar.bottom < bottom - 0.5)) {
          clippedByAncestors = true;
          top = Math.max(top, ar.top);
          bottom = Math.min(bottom, ar.bottom);
        }
      }
      parent = parent.parentNode;
    } else {
      break;
    }
  }

  const viewportVisible =
    cs.display !== "none" &&
    cs.visibility !== "hidden" &&
    Number.parseFloat(cs.opacity || "1") > 0 &&
    right > 0 &&
    bottom > 0 &&
    left < window.innerWidth &&
    top < window.innerHeight &&
    right > left &&
    bottom > top;

  const styleKeys = [
    "display","position","visibility","opacity","zIndex","overflow","overflowX","overflowY",
    "color","backgroundColor","fontSize","fontFamily","fontWeight","pointerEvents","cursor",
    "boxSizing","transform"
  ];
  const computedStyles = {};
  for (const key of styleKeys) {
    computedStyles[key] = cs[key] || "";
  }

  let inputState = { isFormControl: false };
  if (el instanceof HTMLInputElement || el instanceof HTMLTextAreaElement || el instanceof HTMLSelectElement) {
    const secret = isSecretInput(el);
    inputState = {
      isFormControl: true,
      type: el instanceof HTMLInputElement ? el.type : el.tagName.toLowerCase(),
      disabled: Boolean(el.disabled),
      required: Boolean(el.required),
      valid: el.validity ? Boolean(el.validity.valid) : true,
      validationMessage: el.validationMessage || "",
      autocomplete: el.getAttribute("autocomplete") || null,
      name: el.getAttribute("name") || null
    };
    if (el instanceof HTMLInputElement) {
      inputState.checked = Boolean(el.checked);
    }
    if (el instanceof HTMLInputElement || el instanceof HTMLTextAreaElement) {
      inputState.readOnly = Boolean(el.readOnly);
      inputState.placeholder = el.placeholder || "";
    }
    if (!secret) {
      inputState.value = String(el.value || "");
    }
  }

  const rawText = (el.textContent || "").replace(/\s+/g, " ").trim();
  return {
    tagName: el.tagName.toLowerCase(),
    id: el.id || "",
    classList: Array.from(el.classList || []),
    textPreview: rawText.slice(0, 160),
    boundingBox: {
      x: Math.round(rect.left * 100) / 100,
      y: Math.round(rect.top * 100) / 100,
      width: Math.round(rect.width * 100) / 100,
      height: Math.round(rect.height * 100) / 100
    },
    viewportVisible,
    clippedByAncestors,
    scroll: {
      scrollTop: el.scrollTop || 0,
      scrollLeft: el.scrollLeft || 0,
      scrollWidth: el.scrollWidth || 0,
      scrollHeight: el.scrollHeight || 0,
      clientWidth: el.clientWidth || 0,
      clientHeight: el.clientHeight || 0,
      overflowX: cs.overflowX || "visible",
      overflowY: cs.overflowY || "visible",
      hasHorizontalOverflow: (el.scrollWidth || 0) > (el.clientWidth || 0) + 1,
      hasVerticalOverflow: (el.scrollHeight || 0) > (el.clientHeight || 0) + 1
    },
    computedStyles,
    aria: {
      role: el.getAttribute("role"),
      label: el.getAttribute("aria-label"),
      labelledBy: el.getAttribute("aria-labelledby"),
      describedBy: el.getAttribute("aria-describedby"),
      disabled: el.getAttribute("aria-disabled"),
      expanded: el.getAttribute("aria-expanded"),
      checked: el.getAttribute("aria-checked"),
      selected: el.getAttribute("aria-selected"),
      invalid: el.getAttribute("aria-invalid"),
      hidden: el.getAttribute("aria-hidden"),
      tabIndex: el instanceof HTMLElement ? el.tabIndex : -1
    },
    inputState
  };
}"#;

    let reply = client
        .send_on_session(
            sid,
            "Runtime.callFunctionOn",
            json!({
                "objectId": resolved.object_id,
                "functionDeclaration": inspect_fn,
                "returnByValue": true,
            }),
        )
        .await?;

    let val = reply
        .pointer("/result/value")
        .cloned()
        .ok_or_else(|| PageError::ActionFailed("inspect target returned no metadata".to_owned()))?;
    let mut inspection: ElementInspection = serde_json::from_value(val)
        .map_err(|err| PageError::Protocol(format!("failed to decode ElementInspection: {err}")))?;

    // Defense-in-depth scrubbing & blind-credential enforcement in Rust.
    inspection.text_preview = scrub_sensitive_text(&inspection.text_preview);
    let is_secret = is_secret_input_descriptor(
        &inspection.tag_name,
        inspection.input_state.input_type.as_deref(),
        inspection.input_state.autocomplete.as_deref(),
        inspection.input_state.name.as_deref(),
        (!inspection.id.is_empty()).then_some(inspection.id.as_str()),
    );
    if is_secret {
        inspection.input_state.value = None;
    } else if let Some(val) = inspection.input_state.value.as_deref() {
        inspection.input_state.value = Some(scrub_sensitive_text(val));
    }
    if let Some(ph) = inspection.input_state.placeholder.as_deref() {
        inspection.input_state.placeholder = Some(scrub_sensitive_text(ph));
    }
    if let Some(msg) = inspection.input_state.validation_message.as_deref() {
        inspection.input_state.validation_message = Some(scrub_sensitive_text(msg));
    }

    Ok(inspection)
}

/// Inspect layout bounds, visibility, ancestor clipping, scroll overflow, computed styles, ARIA
/// state, and safe form-control state for a snapshot ref target.
pub async fn inspect_ref(
    client: &CdpClient,
    target: &SnapshotRefTarget,
) -> Result<ElementInspection, PageError> {
    let resolved = resolve_ref_to_object(client, target).await?;
    let outcome = inspect_resolved_object(client, &resolved).await;
    release_remote_object(client, resolved.session_id.as_deref(), &resolved.object_id).await;
    outcome
}

/// Inspect layout bounds, visibility, ancestor clipping, scroll overflow, computed styles, ARIA
/// state, and safe form-control state for an element matching a CSS selector.
pub async fn inspect_selector(
    client: &CdpClient,
    selector: &str,
) -> Result<ElementInspection, PageError> {
    let default_sid = client.default_session_id();
    let resolved = resolve_selector_to_object(client, default_sid.as_deref(), selector).await?;
    let outcome = inspect_resolved_object(client, &resolved).await;
    release_remote_object(client, resolved.session_id.as_deref(), &resolved.object_id).await;
    outcome
}

#[derive(Debug, Clone, Copy, Deserialize)]
struct ViewportMetrics {
    width: f64,
    height: f64,
    #[serde(alias = "devicePixelRatio")]
    device_pixel_ratio: f64,
    #[serde(alias = "scrollX")]
    scroll_x: f64,
    #[serde(alias = "scrollY")]
    scroll_y: f64,
    #[serde(alias = "scrollWidth", default)]
    scroll_width: f64,
    #[serde(alias = "scrollHeight", default)]
    scroll_height: f64,
}

async fn read_viewport_metrics(client: &CdpClient) -> ViewportMetrics {
    let expr = r#"({
  width: window.innerWidth || 1280,
  height: window.innerHeight || 720,
  devicePixelRatio: window.devicePixelRatio || 1,
  scrollX: window.scrollX || 0,
  scrollY: window.scrollY || 0,
  scrollWidth: (document.documentElement && document.documentElement.scrollWidth) || window.innerWidth || 1280,
  scrollHeight: (document.documentElement && document.documentElement.scrollHeight) || window.innerHeight || 720
})"#;
    if let Ok(reply) = client
        .send(
            "Runtime.evaluate",
            json!({ "expression": expr, "returnByValue": true }),
        )
        .await
        && let Some(val) = reply.pointer("/result/value")
        && let Ok(metrics) = serde_json::from_value::<ViewportMetrics>(val.clone())
    {
        return metrics;
    }
    ViewportMetrics {
        width: 1280.0,
        height: 720.0,
        device_pixel_ratio: 1.0,
        scroll_x: 0.0,
        scroll_y: 0.0,
        scroll_width: 1280.0,
        scroll_height: 720.0,
    }
}

#[derive(Debug, Deserialize)]
struct MeasuredBoxPayload {
    #[serde(alias = "elementBox")]
    element_box: Rect,
    #[serde(alias = "clippedBox")]
    clipped_box: Option<Rect>,
    #[serde(alias = "clippedByAncestor")]
    clipped_by_ancestor: bool,
}

const MEASURE_ELEMENT_CLIPPED_BOX_FN: &str = r#"function() {
  const el = this;
  if (!(el instanceof Element)) return null;
  const style = window.getComputedStyle(el);
  if (style.display === "none" || style.visibility === "hidden" || parseFloat(style.opacity || "1") === 0) {
    return null;
  }
  const rect = el.getBoundingClientRect();
  if (rect.width <= 0 || rect.height <= 0) return null;

  let left = rect.left;
  let top = rect.top;
  let right = rect.right;
  let bottom = rect.bottom;
  let clippedByAncestor = false;

  let node = el.parentNode;
  while (node) {
    if (node instanceof ShadowRoot) {
      node = node.host;
      continue;
    }
    if (node instanceof Element) {
      const cs = window.getComputedStyle(node);
      const ovX = cs.overflowX;
      const ovY = cs.overflowY;
      const clipsX = ovX === "hidden" || ovX === "clip" || ovX === "scroll" || ovX === "auto";
      const clipsY = ovY === "hidden" || ovY === "clip" || ovY === "scroll" || ovY === "auto";
      if (clipsX || clipsY) {
        const ar = node.getBoundingClientRect();
        if (clipsX) {
          const nextLeft = Math.max(left, ar.left);
          const nextRight = Math.min(right, ar.right);
          if (nextLeft > left + 0.5 || nextRight < right - 0.5) clippedByAncestor = true;
          left = nextLeft;
          right = nextRight;
        }
        if (clipsY) {
          const nextTop = Math.max(top, ar.top);
          const nextBottom = Math.min(bottom, ar.bottom);
          if (nextTop > top + 0.5 || nextBottom < bottom - 0.5) clippedByAncestor = true;
          top = nextTop;
          bottom = nextBottom;
        }
      }
      node = node.parentNode;
    } else {
      break;
    }
  }

  const cw = right - left;
  const ch = bottom - top;
  return {
    elementBox: { x: rect.left, y: rect.top, width: rect.width, height: rect.height },
    clippedBox: cw > 0 && ch > 0 ? { x: left, y: top, width: cw, height: ch } : null,
    clippedByAncestor
  };
}"#;

async fn measure_snapshot_candidates(
    client: &CdpClient,
    snapshot: &SnapshotResult,
    max_labels: usize,
    main_frame_url: &str,
) -> Vec<BadgeCandidate> {
    if max_labels == 0 {
        return Vec::new();
    }

    let eligible: Vec<&SnapshotRefTarget> = snapshot
        .refs
        .values()
        .filter(|target| {
            target.backend_dom_node_id.is_some()
                && target.session_id.is_none()
                && target
                    .frame_url
                    .as_deref()
                    .is_none_or(|u| main_frame_url.is_empty() || u == main_frame_url)
        })
        .collect();

    if eligible.is_empty() {
        return Vec::new();
    }

    let mut candidates = Vec::new();
    let mut cursor = 0usize;

    while cursor < eligible.len() && candidates.len() < max_labels {
        let remaining = max_labels - candidates.len();
        let batch_size = MEASURE_CANDIDATE_BATCH_SIZE.min(remaining);
        let end = (cursor + batch_size).min(eligible.len());
        let batch = &eligible[cursor..end];
        cursor = end;

        // 24-wide concurrent measurement batch; each task returns (Option<BadgeCandidate>, Option<objectId>)
        // so every resolved remote object is pipelined into `Runtime.releaseObject` cleanup regardless of outcome.
        let batch_results = join_all(batch.iter().map(|target| async move {
            let Some(backend_id) = target.backend_dom_node_id else {
                return (None, None);
            };
            let Ok(resolved) = client
                .send("DOM.resolveNode", json!({ "backendNodeId": backend_id }))
                .await
            else {
                return (None, None);
            };
            let Some(object_id) = resolved
                .pointer("/object/objectId")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
            else {
                return (None, None);
            };

            let measured = match client
                .send(
                    "Runtime.callFunctionOn",
                    json!({
                        "objectId": object_id,
                        "functionDeclaration": MEASURE_ELEMENT_CLIPPED_BOX_FN,
                        "returnByValue": true,
                    }),
                )
                .await
            {
                Ok(call) => call
                    .pointer("/result/value")
                    .cloned()
                    .and_then(|v| serde_json::from_value::<MeasuredBoxPayload>(v).ok())
                    .map(|payload| BadgeCandidate {
                        ref_id: target.ref_id.clone(),
                        role: target.role.clone(),
                        name: target.name.clone(),
                        element_box: payload.element_box,
                        clipped_box: payload.clipped_box,
                        clipped_by_ancestor: payload.clipped_by_ancestor,
                    }),
                Err(_) => None,
            };

            (measured, Some(object_id))
        }))
        .await;

        let mut release_ids = Vec::new();
        for (candidate_opt, obj_id_opt) in batch_results {
            if let Some(obj_id) = obj_id_opt {
                release_ids.push(obj_id);
            }
            if let Some(candidate) = candidate_opt
                && candidates.len() < max_labels
            {
                candidates.push(candidate);
            }
        }

        // Pipelined concurrent `Runtime.releaseObject` cleanup for the entire batch.
        if !release_ids.is_empty() {
            let _ = join_all(release_ids.into_iter().map(|oid| async move {
                let _ = client
                    .send("Runtime.releaseObject", json!({ "objectId": oid }))
                    .await;
            }))
            .await;
        }
    }

    candidates
}

fn translate_rect(rect: Rect, dx: f64, dy: f64) -> Rect {
    Rect {
        x: rect.x + dx,
        y: rect.y + dy,
        width: rect.width,
        height: rect.height,
    }
}

async fn try_create_inspector_stylesheet(client: &CdpClient, css_text: &str) -> Option<String> {
    let _ = client.send("DOM.enable", json!({})).await;
    let _ = client.send("CSS.enable", json!({})).await;
    let frame_tree = client.send("Page.getFrameTree", json!({})).await.ok()?;
    let frame_id = frame_tree
        .pointer("/frameTree/frame/id")
        .and_then(Value::as_str)?;
    let created = client
        .send("CSS.createStyleSheet", json!({ "frameId": frame_id }))
        .await
        .ok()?;
    let sheet_id = created
        .get("styleSheetId")
        .and_then(Value::as_str)?
        .to_owned();
    let _ = client
        .send(
            "CSS.setStyleSheetText",
            json!({ "styleSheetId": sheet_id, "text": css_text }),
        )
        .await;
    Some(sheet_id)
}

async fn cleanup_inspector_stylesheet(client: &CdpClient, sheet_id: Option<&str>) {
    if let Some(id) = sheet_id {
        let _ = client
            .send(
                "CSS.setStyleSheetText",
                json!({ "styleSheetId": id, "text": "" }),
            )
            .await;
    }
}

/// Capture a high-fidelity screenshot via `Page.captureScreenshot`, optionally applying a
/// temporary viewport/DPR override and/or 24-wide concurrent batched accessibility badge overlay.
///
/// Guarantees cleanup of temporary device metrics overrides, inspector stylesheets, DOM overlays,
/// and resolved CDP remote objects on every exit path.
pub async fn capture_screenshot(
    client: &CdpClient,
    options: &ScreenshotOptions,
) -> Result<ScreenshotResult, PageError> {
    let mut metrics_overridden = false;
    if let Some(vp) = options.viewport {
        client
            .send(
                "Emulation.setDeviceMetricsOverride",
                json!({
                    "width": vp.width,
                    "height": vp.height,
                    "deviceScaleFactor": vp.dpr,
                    "mobile": vp.mobile,
                }),
            )
            .await?;
        metrics_overridden = true;
    }

    let inner = capture_screenshot_inner(client, options).await;

    if metrics_overridden {
        let _ = client
            .send("Emulation.clearDeviceMetricsOverride", json!({}))
            .await;
    }

    inner
}

async fn capture_screenshot_inner(
    client: &CdpClient,
    options: &ScreenshotOptions,
) -> Result<ScreenshotResult, PageError> {
    let sheet_id = try_create_inspector_stylesheet(client, &build_clean_capture_css()).await;

    let outcome = capture_screenshot_with_sheet(client, options, sheet_id.as_deref()).await;

    cleanup_inspector_stylesheet(client, sheet_id.as_deref()).await;
    outcome
}

async fn capture_screenshot_with_sheet(
    client: &CdpClient,
    options: &ScreenshotOptions,
    sheet_id: Option<&str>,
) -> Result<ScreenshotResult, PageError> {
    let metrics = read_viewport_metrics(client).await;
    let doc_w = metrics.scroll_width.max(metrics.width);
    let doc_h = metrics.scroll_height.max(metrics.height);

    let mut labels = Vec::new();
    let mut clipped_skipped = 0usize;
    let mut clipped_badge_count = 0usize;
    let mut used_snapshot: Option<SnapshotResult> = None;
    let mut overlay_injected = false;

    if options.with_accessibility_labels {
        let snapshot = match &options.snapshot {
            Some(existing) => existing.clone(),
            None => capture_accessibility_snapshot(client, &SnapshotOptions::default()).await?,
        };
        let main_url = client.current_url();
        let raw_candidates =
            measure_snapshot_candidates(client, &snapshot, options.max_labels, &main_url).await;

        let candidates: Vec<BadgeCandidate> = if options.full_page
            && (metrics.scroll_x != 0.0 || metrics.scroll_y != 0.0)
        {
            raw_candidates
                .into_iter()
                .map(|c| BadgeCandidate {
                    ref_id: c.ref_id,
                    role: c.role,
                    name: c.name,
                    element_box: translate_rect(c.element_box, metrics.scroll_x, metrics.scroll_y),
                    clipped_box: c
                        .clipped_box
                        .map(|r| translate_rect(r, metrics.scroll_x, metrics.scroll_y)),
                    clipped_by_ancestor: c.clipped_by_ancestor,
                })
                .collect()
        } else {
            raw_candidates
        };

        let (bounds_w, bounds_h) = if options.full_page {
            (doc_w, doc_h)
        } else {
            (metrics.width, metrics.height)
        };
        let (placements, cropped, skipped) =
            compute_badge_placements(&candidates, bounds_w, bounds_h, options.edge_padding);
        labels = placements;
        clipped_badge_count = cropped;
        clipped_skipped = skipped;
        used_snapshot = Some(snapshot);

        if let Some(id) = sheet_id {
            let css = build_badge_overlay_css(
                &labels,
                options.show_outlines,
                options.full_page,
                options.full_page.then_some((doc_w, doc_h)),
            );
            let _ = client
                .send(
                    "CSS.setStyleSheetText",
                    json!({ "styleSheetId": id, "text": css }),
                )
                .await;
        }

        let refs_json =
            serde_json::to_string(&labels.iter().map(|p| p.ref_id.as_str()).collect::<Vec<_>>())
                .unwrap_or_else(|_| "[]".to_owned());
        let outlines_lit = if options.show_outlines {
            "true"
        } else {
            "false"
        };
        let inject_expr = format!(
            r#"(function(refs, renderOutlines) {{
  const existing = document.querySelector('[data-oxi-a11y-overlay="1"]');
  if (existing) existing.remove();
  const root = document.createElement("div");
  root.setAttribute("data-oxi-a11y-overlay", "1");
  root.setAttribute("aria-hidden", "true");
  for (const ref of refs) {{
    if (renderOutlines) {{
      const box = document.createElement("div");
      box.setAttribute("data-oxi-a11y-box", ref);
      root.appendChild(box);
    }}
    const badge = document.createElement("div");
    badge.setAttribute("data-oxi-a11y-badge", ref);
    badge.textContent = ref;
    root.appendChild(badge);
  }}
  (document.documentElement || document.body).appendChild(root);
  return refs.length;
}})({refs_json}, {outlines_lit})"#
        );

        let _ = client
            .send(
                "Runtime.evaluate",
                json!({ "expression": inject_expr, "returnByValue": true }),
            )
            .await;
        overlay_injected = true;
    }

    let mut params = json!({
        "format": options.format.as_cdp_str(),
        "fromSurface": true,
    });
    if let Some(q) = options.quality
        && !matches!(options.format, ScreenshotFormat::Png)
    {
        params["quality"] = Value::from(q.min(100));
    }
    if let Some(clip) = options.clip {
        params["clip"] = json!({
            "x": clip.x,
            "y": clip.y,
            "width": clip.width,
            "height": clip.height,
            "scale": 1.0,
        });
    } else if options.full_page {
        params["captureBeyondViewport"] = Value::Bool(true);
        params["clip"] = json!({
            "x": 0.0,
            "y": 0.0,
            "width": doc_w,
            "height": doc_h,
            "scale": 1.0,
        });
    }

    let capture_res = client.send("Page.captureScreenshot", params).await;

    if overlay_injected {
        let _ = client
            .send(
                "Runtime.evaluate",
                json!({
                    "expression": r#"(function(){ const el = document.querySelector('[data-oxi-a11y-overlay="1"]'); if (el) el.remove(); return true; })()"#,
                    "returnByValue": true,
                }),
            )
            .await;
    }

    let reply = capture_res?;
    let base64 = reply
        .get("data")
        .and_then(Value::as_str)
        .ok_or_else(|| {
            PageError::Protocol("Page.captureScreenshot returned no data field".to_owned())
        })?
        .to_owned();
    let bytes = decode_base64(&base64)?;

    let effective_dpr = options
        .viewport
        .map_or(metrics.device_pixel_ratio, |vp| vp.dpr)
        .max(0.1);
    let expected_css_w = options.clip.map_or(
        if options.full_page {
            doc_w
        } else {
            options
                .viewport
                .map_or(metrics.width, |vp| f64::from(vp.width))
        },
        |c| c.width,
    );
    let expected_css_h = options.clip.map_or(
        if options.full_page {
            doc_h
        } else {
            options
                .viewport
                .map_or(metrics.height, |vp| f64::from(vp.height))
        },
        |c| c.height,
    );

    let (width, height) = if matches!(options.format, ScreenshotFormat::Png) {
        read_png_dimensions(&bytes).unwrap_or_else(|| {
            (
                (expected_css_w * effective_dpr).round().max(1.0) as u32,
                (expected_css_h * effective_dpr).round().max(1.0) as u32,
            )
        })
    } else {
        (
            (expected_css_w * effective_dpr).round().max(1.0) as u32,
            (expected_css_h * effective_dpr).round().max(1.0) as u32,
        )
    };

    let badge_count = labels.len();
    Ok(ScreenshotResult {
        base64,
        bytes,
        format: options.format,
        width,
        height,
        dpr: effective_dpr,
        labels,
        badge_count,
        clipped_skipped,
        clipped_badge_count,
        snapshot: used_snapshot,
    })
}
