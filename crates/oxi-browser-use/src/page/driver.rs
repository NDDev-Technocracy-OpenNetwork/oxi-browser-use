//! Pure-Rust [`PageDriver`] implementation backed by [`PageEngine`] with per-endpoint
//! connection caching, private (`0600`) screenshot artifact writing, and clean RFC 6455 `1000`
//! shutdown.

use std::collections::HashMap;
use std::os::unix::ffi::OsStrExt;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

use oxi_browser_use_client::page_driver::{
    PageCleanHtmlRequest, PageClickRequest, PageDriver, PageDriverError, PageDriverFuture,
    PageEndpoint, PageFillRequest, PageInspectRequest, PageLogsRequest, PageMarkdownRequest,
    PageNavigateRequest, PagePressRequest, PageScreenshotFormat, PageScreenshotOutput,
    PageScreenshotRequest, PageSelectRequest, PageSnapshotRequest,
};
use oxi_browser_use_contract::Refusal;
use serde_json::{Value, json};
use tokio::sync::Mutex;

use crate::control::{CONTROL_TIMEOUT, host_request};
use crate::error::HostError;
use crate::paths::{ensure_private_dir, write_atomic};
use crate::wire::{HostReply, HostRequest};

use super::actions::{
    GetLatestLogsOptions, Rect, ScreenshotFormat, ScreenshotOptions, ViewportOverride,
    WaitForPageLoadOptions,
};
use super::cdp_client::{CdpClientConfig, LogLevel, LogSource, redact_session_token};
use super::content::{CleanHtmlOptions, MarkdownExtractionOptions};
use super::snapshot::SnapshotOptions;
use super::{PageEngine, PageError};

const MAX_READ_FILE_BYTES: u64 = 8 * 1024 * 1024;

/// Pure-Rust CDP [`PageDriver`] maintaining per-endpoint cached [`PageEngine`] connections so
/// sequential MCP `page_*` calls reuse the live CDP WebSocket, preserve `last_snapshot` for
/// deterministic `e1..eN` refs and line-level smart diffs, and capture live console/network logs.
#[derive(Debug, Clone)]
pub struct RustCdpPageDriver {
    sessions: Arc<Mutex<HashMap<PageEndpoint, Arc<PageEngine>>>>,
    client_config: CdpClientConfig,
    daemon_socket: Option<PathBuf>,
    protected_domains: Vec<String>,
}

impl Default for RustCdpPageDriver {
    fn default() -> Self {
        Self::new()
    }
}

impl RustCdpPageDriver {
    /// Create a new [`RustCdpPageDriver`] with default CDP timeouts and an empty session cache.
    #[must_use]
    pub fn new() -> Self {
        Self {
            sessions: Arc::new(Mutex::new(HashMap::new())),
            client_config: CdpClientConfig::default(),
            daemon_socket: None,
            protected_domains: Vec::new(),
        }
    }

    /// Configure the local daemon Unix control socket so MCP `page_*` calls can pass `session_id`
    /// directly without exposing `session_token` to callers.
    #[must_use]
    pub fn with_daemon_socket(mut self, daemon_socket: PathBuf) -> Self {
        self.daemon_socket = Some(daemon_socket);
        self
    }

    /// Configure owner-protected domains enforced fail-closed before issuing `Page.navigate`.
    #[must_use]
    pub fn with_protected_domains(mut self, protected_domains: Vec<String>) -> Self {
        self.protected_domains = protected_domains;
        self
    }

    /// Override the underlying [`CdpClientConfig`] used for new CDP WebSocket connections.
    #[must_use]
    pub fn with_client_config(mut self, client_config: CdpClientConfig) -> Self {
        self.client_config = client_config;
        self
    }

    /// Return the number of currently cached live [`PageEngine`] connections.
    pub async fn active_connection_count(&self) -> usize {
        self.sessions.lock().await.len()
    }

    /// Cleanly close every cached [`PageEngine`] connection with RFC 6455 close code `1000`.
    pub async fn disconnect_all(&self) {
        let engines: Vec<Arc<PageEngine>> = {
            let mut map = self.sessions.lock().await;
            map.drain().map(|(_, engine)| engine).collect()
        };
        for engine in engines {
            let _ = engine.close(false, Some("normal")).await;
        }
    }

    async fn get_or_connect(
        &self,
        endpoint: &PageEndpoint,
    ) -> Result<Arc<PageEngine>, PageDriverError> {
        {
            let mut map = self.sessions.lock().await;
            if let Some(existing) = map.get(endpoint) {
                if !existing.client().is_closed() {
                    return Ok(Arc::clone(existing));
                }
                map.remove(endpoint);
            }
        }

        let connected = PageEngine::connect_unix(
            Path::new(&endpoint.cdp_socket),
            &endpoint.session_token,
            self.client_config.clone(),
        )
        .await
        .map_err(|err| map_page_error(err, &endpoint.session_token, None))?;
        let engine = Arc::new(connected);

        let existing_winner = {
            let mut map = self.sessions.lock().await;
            if let Some(existing) = map.get(endpoint)
                && !existing.client().is_closed()
            {
                Some(Arc::clone(existing))
            } else {
                map.insert(endpoint.clone(), Arc::clone(&engine));
                None
            }
        };

        if let Some(winner) = existing_winner {
            let _ = engine.close(false, Some("normal")).await;
            return Ok(winner);
        }
        Ok(engine)
    }

    async fn evict_if_closed(&self, endpoint: &PageEndpoint, engine: &PageEngine) {
        if engine.client().is_closed() {
            let mut map = self.sessions.lock().await;
            if map
                .get(endpoint)
                .is_some_and(|cached| Arc::as_ptr(cached) == std::ptr::from_ref(engine))
            {
                map.remove(endpoint);
            }
        }
    }
}

impl PageDriver for RustCdpPageDriver {
    fn page_navigate<'a>(
        &'a self,
        request: PageNavigateRequest,
    ) -> PageDriverFuture<'a, Result<Value, PageDriverError>> {
        Box::pin(async move {
            let endpoint = request.endpoint();
            let engine = self.get_or_connect(&endpoint).await?;
            let defaults = WaitForPageLoadOptions::default();
            let options = WaitForPageLoadOptions {
                timeout_ms: request.timeout_ms.unwrap_or(defaults.timeout_ms),
                network_idle_ms: request.network_idle_ms.unwrap_or(defaults.network_idle_ms),
                wait_until_load: request.wait_until_load.unwrap_or(defaults.wait_until_load),
                protected_domains: self.protected_domains.clone(),
                ignore_url_patterns: defaults.ignore_url_patterns,
            };
            let result = engine.navigate(&request.url, options).await;
            self.evict_if_closed(&endpoint, &engine).await;
            let settled =
                result.map_err(|err| map_page_error(err, &endpoint.session_token, None))?;
            serde_json::to_value(settled)
                .map_err(|err| PageDriverError::Driver(format!("encode navigate result: {err}")))
        })
    }

    fn page_snapshot<'a>(
        &'a self,
        request: PageSnapshotRequest,
    ) -> PageDriverFuture<'a, Result<Value, PageDriverError>> {
        Box::pin(async move {
            let endpoint = request.endpoint();
            let engine = self.get_or_connect(&endpoint).await?;
            let defaults = SnapshotOptions::default();
            let options = SnapshotOptions {
                outline: request.outline,
                interactive_only: request.interactive_only,
                search: request.search,
                search_is_regex: false,
                context_lines: request.context_lines.unwrap_or(defaults.context_lines),
                max_depth: request.max_depth.unwrap_or(defaults.max_depth),
                previous_snapshot: None,
                frame_url: None,
                frame_name: None,
            };
            let result = if request.diff_previous {
                engine.snapshot_diff(options).await
            } else {
                engine.snapshot(options).await
            };
            self.evict_if_closed(&endpoint, &engine).await;
            let snapshot =
                result.map_err(|err| map_page_error(err, &endpoint.session_token, None))?;
            serde_json::to_value(snapshot)
                .map_err(|err| PageDriverError::Driver(format!("encode snapshot result: {err}")))
        })
    }

    fn page_markdown<'a>(
        &'a self,
        request: PageMarkdownRequest,
    ) -> PageDriverFuture<'a, Result<Value, PageDriverError>> {
        Box::pin(async move {
            let endpoint = request.endpoint();
            let engine = self.get_or_connect(&endpoint).await?;
            let options = MarkdownExtractionOptions {
                include_chrome: request.include_chrome,
                main_content_only: request.main_content_only.unwrap_or(true),
                base_url: None,
                selector: request.selector,
                max_chars: request.max_chars,
            };
            let result = engine.markdown(options).await;
            self.evict_if_closed(&endpoint, &engine).await;
            let markdown =
                result.map_err(|err| map_page_error(err, &endpoint.session_token, None))?;
            serde_json::to_value(markdown)
                .map_err(|err| PageDriverError::Driver(format!("encode markdown result: {err}")))
        })
    }

    fn page_clean_html<'a>(
        &'a self,
        request: PageCleanHtmlRequest,
    ) -> PageDriverFuture<'a, Result<Value, PageDriverError>> {
        Box::pin(async move {
            let endpoint = request.endpoint();
            let engine = self.get_or_connect(&endpoint).await?;
            let options = CleanHtmlOptions {
                selector: request.selector,
                pierce_shadow_dom: request.pierce_shadow_dom.unwrap_or(true),
                max_chars: request.max_chars,
            };
            let result = engine.clean_html(options).await;
            self.evict_if_closed(&endpoint, &engine).await;
            let html = result.map_err(|err| map_page_error(err, &endpoint.session_token, None))?;
            serde_json::to_value(html)
                .map_err(|err| PageDriverError::Driver(format!("encode clean_html result: {err}")))
        })
    }

    fn page_screenshot<'a>(
        &'a self,
        request: PageScreenshotRequest,
    ) -> PageDriverFuture<'a, Result<PageScreenshotOutput, PageDriverError>> {
        Box::pin(async move {
            if let Some(ref out) = request.output_path {
                validate_private_output_path(Path::new(out))?;
            }
            let endpoint = request.endpoint();
            let engine = self.get_or_connect(&endpoint).await?;
            let defaults = ScreenshotOptions::default();
            let format = request.format.unwrap_or(PageScreenshotFormat::Png);
            let options = ScreenshotOptions {
                format: match format {
                    PageScreenshotFormat::Png => ScreenshotFormat::Png,
                    PageScreenshotFormat::Jpeg => ScreenshotFormat::Jpeg,
                    PageScreenshotFormat::Webp => ScreenshotFormat::Webp,
                },
                quality: request.quality,
                clip: request.clip.map(|r| Rect {
                    x: r.x,
                    y: r.y,
                    width: r.width,
                    height: r.height,
                }),
                full_page: request.full_page,
                viewport: request.viewport.map(|v| ViewportOverride {
                    width: v.width,
                    height: v.height,
                    dpr: v.dpr,
                    mobile: v.mobile,
                }),
                with_accessibility_labels: request.with_accessibility_labels,
                max_labels: request.max_labels.unwrap_or(defaults.max_labels),
                edge_padding: defaults.edge_padding,
                show_outlines: defaults.show_outlines,
                snapshot: None,
            };
            let result = engine.screenshot(options).await;
            self.evict_if_closed(&endpoint, &engine).await;
            let shot = result.map_err(|err| map_page_error(err, &endpoint.session_token, None))?;
            let byte_len = shot.bytes.len();
            let (output_path, base64) = match request.output_path {
                Some(path_str) => {
                    write_private_output_file(Path::new(&path_str), &shot.bytes)?;
                    (Some(path_str), None)
                }
                None => (None, Some(shot.base64)),
            };
            let labels = shot
                .labels
                .into_iter()
                .map(|badge| {
                    serde_json::to_value(badge).map_err(|err| {
                        PageDriverError::Driver(format!("encode screenshot badge: {err}"))
                    })
                })
                .collect::<Result<Vec<Value>, PageDriverError>>()?;
            let snapshot = shot
                .snapshot
                .map(|snap| {
                    serde_json::to_value(snap).map_err(|err| {
                        PageDriverError::Driver(format!("encode screenshot snapshot: {err}"))
                    })
                })
                .transpose()?;
            Ok(PageScreenshotOutput {
                format,
                mime_type: format.mime_type().to_owned(),
                width: shot.width,
                height: shot.height,
                dpr: shot.dpr,
                byte_len,
                base64,
                output_path,
                badge_count: shot.badge_count,
                clipped_skipped: shot.clipped_skipped,
                clipped_badge_count: shot.clipped_badge_count,
                labels,
                snapshot,
            })
        })
    }

    fn page_click<'a>(
        &'a self,
        request: PageClickRequest,
    ) -> PageDriverFuture<'a, Result<Value, PageDriverError>> {
        Box::pin(async move {
            let endpoint = request.endpoint();
            let engine = self.get_or_connect(&endpoint).await?;
            let result = match (request.ref_id.as_deref(), request.selector.as_deref()) {
                (Some(ref_id), None) => engine.click_ref(ref_id).await,
                (None, Some(selector)) => engine.click_selector(selector).await,
                _ => {
                    return Err(PageDriverError::InvalidInput(
                        "specify either ref_id or selector".to_owned(),
                    ));
                }
            };
            self.evict_if_closed(&endpoint, &engine).await;
            let clicked =
                result.map_err(|err| map_page_error(err, &endpoint.session_token, None))?;
            serde_json::to_value(clicked)
                .map_err(|err| PageDriverError::Driver(format!("encode click result: {err}")))
        })
    }

    fn page_fill<'a>(
        &'a self,
        request: PageFillRequest,
    ) -> PageDriverFuture<'a, Result<Value, PageDriverError>> {
        Box::pin(async move {
            let endpoint = request.endpoint();
            let engine = self.get_or_connect(&endpoint).await?;
            let result = match (request.ref_id.as_deref(), request.selector.as_deref()) {
                (Some(ref_id), None) => engine.fill_ref(ref_id, &request.value).await,
                (None, Some(selector)) => engine.fill_selector(selector, &request.value).await,
                _ => {
                    return Err(PageDriverError::InvalidInput(
                        "specify either ref_id or selector".to_owned(),
                    ));
                }
            };
            self.evict_if_closed(&endpoint, &engine).await;
            let filled = result.map_err(|err| {
                map_page_error(err, &endpoint.session_token, Some(&request.value))
            })?;
            serde_json::to_value(filled)
                .map_err(|err| PageDriverError::Driver(format!("encode fill result: {err}")))
        })
    }

    fn page_select<'a>(
        &'a self,
        request: PageSelectRequest,
    ) -> PageDriverFuture<'a, Result<Value, PageDriverError>> {
        Box::pin(async move {
            let endpoint = request.endpoint();
            let engine = self.get_or_connect(&endpoint).await?;
            let result = match (request.ref_id.as_deref(), request.selector.as_deref()) {
                (Some(ref_id), None) => engine.select_option_ref(ref_id, &request.value).await,
                (None, Some(selector)) => {
                    engine
                        .select_option_selector(selector, &request.value)
                        .await
                }
                _ => {
                    return Err(PageDriverError::InvalidInput(
                        "specify either ref_id or selector".to_owned(),
                    ));
                }
            };
            self.evict_if_closed(&endpoint, &engine).await;
            let selected =
                result.map_err(|err| map_page_error(err, &endpoint.session_token, None))?;
            serde_json::to_value(selected)
                .map_err(|err| PageDriverError::Driver(format!("encode select result: {err}")))
        })
    }

    fn page_press<'a>(
        &'a self,
        request: PagePressRequest,
    ) -> PageDriverFuture<'a, Result<Value, PageDriverError>> {
        Box::pin(async move {
            let endpoint = request.endpoint();
            let engine = self.get_or_connect(&endpoint).await?;
            let result = engine.press_key(&request.key).await;
            self.evict_if_closed(&endpoint, &engine).await;
            result.map_err(|err| map_page_error(err, &endpoint.session_token, None))?;
            Ok(json!({ "ok": true, "key": request.key }))
        })
    }

    fn page_inspect<'a>(
        &'a self,
        request: PageInspectRequest,
    ) -> PageDriverFuture<'a, Result<Value, PageDriverError>> {
        Box::pin(async move {
            let endpoint = request.endpoint();
            let engine = self.get_or_connect(&endpoint).await?;
            let result = match (request.ref_id.as_deref(), request.selector.as_deref()) {
                (Some(ref_id), None) => engine.inspect_ref(ref_id).await,
                (None, Some(selector)) => engine.inspect_selector(selector).await,
                _ => {
                    return Err(PageDriverError::InvalidInput(
                        "specify either ref_id or selector".to_owned(),
                    ));
                }
            };
            self.evict_if_closed(&endpoint, &engine).await;
            let inspection =
                result.map_err(|err| map_page_error(err, &endpoint.session_token, None))?;
            serde_json::to_value(inspection)
                .map_err(|err| PageDriverError::Driver(format!("encode inspect result: {err}")))
        })
    }

    fn page_logs<'a>(
        &'a self,
        request: PageLogsRequest,
    ) -> PageDriverFuture<'a, Result<Value, PageDriverError>> {
        Box::pin(async move {
            let endpoint = request.endpoint();
            let levels = request
                .level
                .map(|vals| {
                    vals.into_vec()
                        .iter()
                        .map(|raw| parse_log_level(raw))
                        .collect::<Result<Vec<_>, _>>()
                })
                .transpose()?;
            let sources = request
                .source
                .map(|vals| {
                    vals.into_vec()
                        .iter()
                        .map(|raw| parse_log_source(raw))
                        .collect::<Result<Vec<_>, _>>()
                })
                .transpose()?;
            let engine = self.get_or_connect(&endpoint).await?;
            let defaults = GetLatestLogsOptions::default();
            let options = GetLatestLogsOptions {
                limit: request.limit.unwrap_or(defaults.limit),
                levels,
                sources,
                search: request.search,
                search_is_regex: false,
                since_ms: request.since_ms,
                fold_consecutive: request.fold_consecutive,
            };
            let entries = engine.logs(&options);
            let count = entries.len();
            Ok(json!({ "entries": entries, "count": count }))
        })
    }

    fn page_disconnect<'a>(
        &'a self,
        endpoint: PageEndpoint,
    ) -> PageDriverFuture<'a, Result<(), PageDriverError>> {
        Box::pin(async move {
            let engine = { self.sessions.lock().await.remove(&endpoint) };
            if let Some(engine) = engine {
                engine
                    .close(false, Some("normal"))
                    .await
                    .map_err(|err| map_page_error(err, &endpoint.session_token, None))?;
            }
            Ok(())
        })
    }

    fn resolve_session_endpoint<'a>(
        &'a self,
        session_id: &'a str,
        recovery_digest: &'a str,
    ) -> PageDriverFuture<'a, Result<PageEndpoint, PageDriverError>> {
        let session_id = session_id.to_owned();
        let recovery_digest = recovery_digest.to_owned();
        Box::pin(async move {
            let Some(daemon_socket) = &self.daemon_socket else {
                return Err(PageDriverError::InvalidInput(
                    "session_id lookup requires a local daemon route; pass cdp_socket and session_token"
                        .to_owned(),
                ));
            };
            let query = HostRequest::CdpEndpoint {
                session_id,
                recovery_digest: recovery_digest.clone(),
            };
            let reply = host_request(daemon_socket, &query, CONTROL_TIMEOUT)
                .await
                .map_err(|err| match err {
                    HostError::Refused(refusal) => PageDriverError::Refused(refusal),
                    other => {
                        let safe = other.to_string().replace(&recovery_digest, "[REDACTED]");
                        PageDriverError::Driver(safe)
                    }
                })?;
            match reply {
                HostReply::CdpEndpoint { socket_path, path } => {
                    let Some(token) = path.strip_prefix("/session/").filter(|t| !t.is_empty())
                    else {
                        return Err(PageDriverError::Driver(
                            "daemon returned malformed CDP endpoint path".to_owned(),
                        ));
                    };
                    Ok(PageEndpoint {
                        cdp_socket: socket_path,
                        session_token: token.to_owned(),
                    })
                }
                _ => Err(PageDriverError::Driver(
                    "daemon returned unexpected reply for CDP endpoint lookup".to_owned(),
                )),
            }
        })
    }
}

/// Parse a CLI or MCP log level string into [`LogLevel`].
pub fn parse_log_level(raw: &str) -> Result<LogLevel, PageDriverError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "debug" | "verbose" | "trace" => Ok(LogLevel::Debug),
        "log" => Ok(LogLevel::Log),
        "info" => Ok(LogLevel::Info),
        "warn" | "warning" => Ok(LogLevel::Warn),
        "error" => Ok(LogLevel::Error),
        other => Err(PageDriverError::InvalidInput(format!(
            "unsupported log level {other:?} (expected debug, log, info, warn, or error)"
        ))),
    }
}

/// Parse a CLI or MCP log source string into [`LogSource`].
pub fn parse_log_source(raw: &str) -> Result<LogSource, PageDriverError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "console" => Ok(LogSource::Console),
        "pageerror" | "page_error" => Ok(LogSource::PageError),
        "network" => Ok(LogSource::Network),
        other => Err(PageDriverError::InvalidInput(format!(
            "unsupported log source {other:?} (expected console, pageerror, or network)"
        ))),
    }
}

/// Map a [`PageError`] into [`PageDriverError`] while scrubbing `session_token` and any optional
/// secret input value.
#[must_use]
pub fn map_page_error(err: PageError, token: &str, secret: Option<&str>) -> PageDriverError {
    let scrub = |raw: &str| {
        let mut out = redact_session_token(raw, token);
        if let Some(sec) = secret
            && !sec.is_empty()
        {
            out = out.replace(sec, "[REDACTED]");
        }
        out
    };

    match err {
        PageError::NavigationBlocked(refusal) => PageDriverError::Refused(refusal),
        PageError::PasswordFillRefused => PageDriverError::PasswordFillRefused,
        PageError::InvalidRef(msg) | PageError::InvalidInput(msg) => {
            PageDriverError::InvalidInput(scrub(&msg))
        }
        PageError::TargetNotFound(msg) => PageDriverError::TargetNotFound(scrub(&msg)),
        PageError::Timeout {
            operation,
            timeout_ms,
        } => PageDriverError::Timeout {
            operation: scrub(&operation),
            timeout_ms,
        },
        PageError::CdpCommand {
            code: -32000,
            ref message,
            ..
        } => {
            let safe = scrub(message);
            if safe.contains("protected domain") {
                PageDriverError::Refused(Refusal::ProtectedDomain)
            } else if let Some(method) = safe.strip_prefix("blocked CDP operation: ") {
                PageDriverError::Refused(Refusal::CookiePolicyBlocked {
                    method: method.trim().to_owned(),
                })
            } else {
                PageDriverError::Driver(scrub(&err.to_string()))
            }
        }
        other => PageDriverError::Driver(scrub(&other.to_string())),
    }
}

/// Validate a private artifact output path (no NUL bytes, no `..` path traversal, no symlinks).
pub fn validate_private_output_path(path: &Path) -> Result<(), PageDriverError> {
    let raw = path.as_os_str().as_bytes();
    if raw.is_empty() || raw.contains(&0) {
        return Err(PageDriverError::InvalidInput(
            "output path must be non-empty and contain no NUL bytes".to_owned(),
        ));
    }
    for component in path.components() {
        if matches!(component, Component::ParentDir) {
            return Err(PageDriverError::InvalidInput(
                "refusing path traversal ('..') in output path".to_owned(),
            ));
        }
    }
    if path.file_name().is_none() {
        return Err(PageDriverError::InvalidInput(
            "output path must include a file name".to_owned(),
        ));
    }
    if let Some(parent) = path.parent() {
        validate_output_ancestors(parent)?;
    }
    match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(PageDriverError::InvalidInput(
                    "refusing to write output through a symlink".to_owned(),
                ));
            }
            if !meta.file_type().is_file() {
                return Err(PageDriverError::InvalidInput(
                    "output path already exists and is not a regular file".to_owned(),
                ));
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => {
            return Err(PageDriverError::InvalidInput(format!(
                "cannot inspect output path: {err}"
            )));
        }
    }
    Ok(())
}

fn validate_output_ancestors(path: &Path) -> Result<(), PageDriverError> {
    // symlink_metadata only checks the last component without following it.
    let mut parent = PathBuf::new();
    for component in path.components() {
        parent.push(component);
        match std::fs::symlink_metadata(&parent) {
            Ok(meta) => {
                let allowed_macos_tmp = cfg!(target_os = "macos") && parent == Path::new("/tmp");
                if meta.file_type().is_symlink() && !allowed_macos_tmp {
                    return Err(PageDriverError::InvalidInput(
                        "refusing to write inside a symlinked parent directory".to_owned(),
                    ));
                }
                if !meta.file_type().is_dir() && !allowed_macos_tmp {
                    return Err(PageDriverError::InvalidInput(
                        "output parent path is not a directory".to_owned(),
                    ));
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => break,
            Err(err) => {
                return Err(PageDriverError::InvalidInput(format!(
                    "cannot inspect output parent directory: {err}"
                )));
            }
        }
    }
    Ok(())
}

/// Atomically write `bytes` to `path` with private `0600` permissions, refusing symlinks and `..`
/// path traversal.
pub fn write_private_output_file(path: &Path, bytes: &[u8]) -> Result<(), PageDriverError> {
    validate_private_output_path(path)?;
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty())
        && !parent.exists()
    {
        ensure_private_dir(parent)
            .map_err(|err| PageDriverError::Driver(format!("create output dir: {err}")))?;
    }
    write_atomic(path, bytes, 0o600)
        .map_err(|err| PageDriverError::Driver(format!("write private output file: {err}")))
}

/// Read a bounded regular UTF-8 input file (for CLI `--previous-file` / `--refs-file`), refusing
/// symlinks and `..` path traversal.
pub fn read_safe_input_file(path: &Path) -> Result<String, PageDriverError> {
    let raw = path.as_os_str().as_bytes();
    if raw.is_empty() || raw.contains(&0) {
        return Err(PageDriverError::InvalidInput(
            "input path must be non-empty and contain no NUL bytes".to_owned(),
        ));
    }
    for component in path.components() {
        if matches!(component, Component::ParentDir) {
            return Err(PageDriverError::InvalidInput(
                "refusing path traversal ('..') in input path".to_owned(),
            ));
        }
    }
    let meta = std::fs::symlink_metadata(path).map_err(|err| {
        PageDriverError::InvalidInput(format!("cannot inspect input file: {err}"))
    })?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(PageDriverError::InvalidInput(
            "refusing to read non-regular or symlinked input file".to_owned(),
        ));
    }
    if meta.len() > MAX_READ_FILE_BYTES {
        return Err(PageDriverError::InvalidInput(format!(
            "input file exceeds {MAX_READ_FILE_BYTES} bytes"
        )));
    }
    std::fs::read_to_string(path)
        .map_err(|err| PageDriverError::InvalidInput(format!("failed to read input file: {err}")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn temp_dir(tag: &str) -> std::io::Result<PathBuf> {
        let dir = std::env::temp_dir().canonicalize()?.join(format!(
            "oxi-drv-{tag}-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        std::fs::create_dir(&dir)?;
        Ok(dir)
    }

    #[test]
    fn private_output_refuses_symlink_ancestor_above_missing_parent() -> std::io::Result<()> {
        let root = temp_dir("missing-parent")?;
        let target = root.join("target");
        std::fs::create_dir(&target)?;
        std::os::unix::fs::symlink(&target, root.join("link"))?;

        assert!(validate_private_output_path(&target.join("new/nested/shot.png")).is_ok());
        let result = validate_private_output_path(&root.join("link/new/nested/shot.png"));
        assert!(!target.join("new").try_exists()?);
        std::fs::remove_dir_all(root)?;
        assert!(matches!(result, Err(PageDriverError::InvalidInput(_))));
        Ok(())
    }

    #[test]
    fn private_output_refuses_symlink_ancestor_above_real_parent() -> std::io::Result<()> {
        let root = temp_dir("real-parent")?;
        let target = root.join("target");
        std::fs::create_dir_all(target.join("nested"))?;
        std::os::unix::fs::symlink(&target, root.join("link"))?;

        assert!(validate_private_output_path(&target.join("nested/shot.png")).is_ok());
        let result = validate_private_output_path(&root.join("link/nested/shot.png"));
        assert!(!target.join("nested/shot.png").try_exists()?);
        std::fs::remove_dir_all(root)?;
        assert!(matches!(result, Err(PageDriverError::InvalidInput(_))));
        Ok(())
    }

    #[test]
    fn private_output_file_enforces_0600_and_refuses_symlinks_and_traversal() -> std::io::Result<()>
    {
        let root = temp_dir("out")?;
        let file = root.join("nested").join("shot.png");
        write_private_output_file(&file, b"\x89PNG\r\n\x1a\n").expect("write 0600 shot");
        let mode = std::fs::metadata(&file).expect("meta").permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);

        // Path traversal refused.
        let traversal = root.join("nested").join("..").join("escape.png");
        assert!(write_private_output_file(&traversal, b"x").is_err());

        // Symlink target refused without mutating target.
        let victim = root.join("victim.txt");
        std::fs::write(&victim, b"original").expect("victim");
        let link = root.join("shot-link.png");
        std::os::unix::fs::symlink(&victim, &link).expect("symlink");
        assert!(write_private_output_file(&link, b"overwrite").is_err());
        assert_eq!(std::fs::read(&victim).expect("read victim"), b"original");

        // Symlink parent directory refused.
        let real_dir = root.join("real_dir");
        std::fs::create_dir_all(&real_dir).expect("real_dir");
        let dir_link = root.join("dir_link");
        std::os::unix::fs::symlink(&real_dir, &dir_link).expect("dir_link");
        assert!(write_private_output_file(&dir_link.join("shot.png"), b"x").is_err());

        std::fs::remove_dir_all(root)
    }

    #[test]
    fn map_page_error_scrubs_token_and_fill_secret_and_maps_refusals() {
        let tok = "test-driver-aaaaaaaaaaaaaaaaaaaa";
        let secret = "test-fill-value-bbbbbbbbbbbb";
        let err = map_page_error(
            PageError::ActionFailed(format!("boom {tok} and {secret}")),
            tok,
            Some(secret),
        );
        let msg = err.to_string();
        assert!(!msg.contains(tok));
        assert!(!msg.contains(secret));

        let protected = map_page_error(
            PageError::CdpCommand {
                method: "Page.navigate".to_owned(),
                code: -32000,
                message: "navigation or inspection blocked on protected domain".to_owned(),
            },
            tok,
            None,
        );
        assert!(matches!(
            protected,
            PageDriverError::Refused(Refusal::ProtectedDomain)
        ));

        let pw = map_page_error(PageError::PasswordFillRefused, tok, Some(secret));
        assert!(matches!(pw, PageDriverError::PasswordFillRefused));
        assert!(!pw.to_string().contains(secret));
    }
}
