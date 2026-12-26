//! Pure async Rust client SDK for `oxi-browser-use`.
//!
//! Embedders and standalone hosts depend on this crate to drive local daemons,
//! cross-device hub routers, or optional stdio MCP adapters without installing
//! global tracing subscribers or coupling to host configuration files.

#![forbid(unsafe_code)]

pub mod mcp;
pub mod page_driver;
pub mod router;
pub mod telemetry_adapter;

use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::time::{Duration, Instant};

use oxi_browser_use_contract::{
    AuthorizedLoginReport, AuthorizedLoginRequest, BrowserChannel, CleanupReport,
    MAX_SESSIONS_PER_PROFILE, OwnerTabAuditEntry, OwnerTabLease, OwnerTabRequest, Refusal, Reply,
    Request, TargetRef, TargetStatus, TaskIdentity, TelemetryMode,
};
use oxi_browser_use_transport::{
    CONTROL_PAYLOAD_LIMIT, CONTROL_REQUEST_LIMIT, RemoteTransport, TransportError,
    ValidatedSocketPath, cleanup_transport_timeout, read_json_line, write_json_line,
};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::io::BufReader;
use tokio::sync::Semaphore;

pub use page_driver::{PageDriver, PageDriverError, PageDriverFuture, PageEndpoint};
pub use telemetry_adapter::{
    BoundedTelemetrySink, OTLP_JSON_CONTENT_TYPE, OTLP_PROTOBUF_CONTENT_TYPE, OtlpMetadataRecord,
    OtlpResourceMetadata, sanitize_bounded_label,
};

/// Default control-plane deadline for ordinary RPCs.
pub const DEFAULT_CONTROL_TIMEOUT: Duration = Duration::from_secs(20);

/// Maximum byte length permitted for bounded string fields inside [`TelemetryEvent`].
pub const MAX_TELEMETRY_LABEL_BYTES: usize = 64;

const CONTRACT_REFUSAL_CODES: [&str; 12] = [
    "device_sleeping",
    "unauthorized_caller",
    "browser_unavailable",
    "protected_domain",
    "cookie_policy_blocked",
    "cleanup_unconfirmed",
    "owner_review_required",
    "policy_unreadable",
    "handoff_in_progress",
    "invalid_configuration",
    "timeout",
    "target_not_found",
];

/// Boxed future returned by dyn-compatible [`OxiBrowserUse`] async methods.
pub type ClientFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Client SDK errors.
#[derive(Debug, Error)]
pub enum ClientError {
    /// Transport framing or connection error.
    #[error(transparent)]
    Transport(#[from] TransportError),
    /// Server returned an explicit fail-closed refusal.
    #[error(transparent)]
    Refused(#[from] Refusal),
    /// Request exceeded its configured deadline.
    #[error("control request timed out")]
    Timeout,
    /// Client concurrency gate was closed.
    #[error("client concurrency limiter closed")]
    Closed,
    /// Peer replied with a variant that did not match the issued request.
    #[error("unexpected reply variant from peer: {0}")]
    UnexpectedReply(&'static str),
}

/// Structured status response returned by [`OxiBrowserUse::status`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StatusResponse {
    /// Wire protocol version reported by the responding daemon or router.
    pub protocol_version: u32,
    /// Live and offline target statuses visible to the caller.
    pub targets: Vec<TargetStatus>,
}

/// Handle returned when a new isolated browser tab-group session is opened.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OpenedSession {
    /// Unique session identifier.
    pub session_id: String,
    /// SHA-256 hex digest proving session ownership on close or recovery.
    pub recovery_digest: String,
}

/// Scoped handle passed to [`with_session`] closures.
///
/// Derefs to [`OpenedSession`] and automatically closes the session (`keep_tabs = false`)
/// when the closure returns, errors, panics, or is cancelled unless [`ScopedSession::keep_tabs`]
/// is called.
#[derive(Debug, Clone)]
pub struct ScopedSession {
    opened: OpenedSession,
    keep_tabs: Arc<AtomicBool>,
}

impl ScopedSession {
    /// Borrow the underlying [`OpenedSession`] metadata.
    #[must_use]
    pub const fn opened(&self) -> &OpenedSession {
        &self.opened
    }

    /// Unique session identifier.
    #[must_use]
    pub fn session_id(&self) -> &str {
        &self.opened.session_id
    }

    /// SHA-256 hex digest proving session ownership.
    #[must_use]
    pub fn recovery_digest(&self) -> &str {
        &self.opened.recovery_digest
    }

    /// Opt into intentional owner handoff (`keep_tabs = true`) when the scope finishes.
    pub fn keep_tabs(&self) {
        self.keep_tabs.store(true, Ordering::Release);
    }

    /// Whether this session is marked to release its tabs to the owner instead of closing them.
    #[must_use]
    pub fn is_keeping_tabs(&self) -> bool {
        self.keep_tabs.load(Ordering::Acquire)
    }
}

impl std::ops::Deref for ScopedSession {
    type Target = OpenedSession;

    fn deref(&self) -> &Self::Target {
        &self.opened
    }
}

/// Outcome returned by [`with_session`] when both the task and verified cleanup succeed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScopedSessionOutcome<T> {
    /// Value returned by the caller closure.
    pub output: T,
    /// Verified cleanup report returned by closing the session.
    pub cleanup: CleanupReport,
}

/// Error returned by [`with_session`].
#[derive(Debug, Error)]
pub enum ScopedSessionError<E> {
    /// Failed to open the session before invoking the caller closure.
    #[error("failed to open scoped session: {0}")]
    Open(ClientError),
    /// Caller closure returned an error (automatic session close still ran).
    #[error("scoped session task failed: {source}")]
    Task {
        /// Error returned by the caller closure.
        #[source]
        source: E,
        /// Close error if automatic session cleanup also failed.
        close_error: Option<ClientError>,
    },
    /// Caller closure succeeded, but automatic verified session cleanup failed.
    #[error("failed to close scoped session: {0}")]
    Close(ClientError),
}

struct SessionCloseGuard<C: OxiBrowserUse + Send + Sync + 'static> {
    pending: Option<(C, TargetRef, String, String, Arc<AtomicBool>)>,
}

impl<C: OxiBrowserUse + Send + Sync + 'static> SessionCloseGuard<C> {
    fn disarm(&mut self) {
        let _ = self.pending.take();
    }
}

impl<C: OxiBrowserUse + Send + Sync + 'static> Drop for SessionCloseGuard<C> {
    fn drop(&mut self) {
        let Some((client, target, session_id, recovery_digest, keep_flag)) = self.pending.take()
        else {
            return;
        };
        let keep_tabs = keep_flag.load(Ordering::Acquire);
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(async move {
                let _ = client
                    .close_session(target, session_id, recovery_digest, keep_tabs)
                    .await;
            });
        }
    }
}

/// Open an isolated agent session, pass a [`ScopedSession`] (dereferencing to [`OpenedSession`])
/// to `task`, and automatically close the session (`keep_tabs = false` unless
/// [`ScopedSession::keep_tabs`] was invoked) on both `Ok` and `Err` outcomes.
///
/// # Cancellation and Panic Safety
///
/// Immediately after [`OxiBrowserUse::open_session`] succeeds, an internal RAII drop guard is
/// armed for the opened session and stays armed across both `task` and the inline
/// [`OxiBrowserUse::close_session`] await. Once the inline [`OxiBrowserUse::close_session`]
/// finishes (`Ok` or `Err`), the guard is disarmed immediately so normal completion never
/// double-closes and the caller receives the verified [`CleanupReport`] or
/// [`ScopedSessionError`]. If the returned future is dropped/cancelled (for example via
/// `tokio::time::timeout` or `tokio::select!`) during either `task` or the inline
/// [`OxiBrowserUse::close_session`] await, or if `task` panics while armed, dropping the guard
/// spawns an immediate background [`OxiBrowserUse::close_session`] call on the active Tokio
/// runtime handle (honoring [`ScopedSession::keep_tabs`] if already set).
pub async fn with_session<C, T, E, F, Fut>(
    client: &C,
    target: TargetRef,
    caller: TaskIdentity,
    session_label: impl Into<String>,
    task: F,
) -> Result<ScopedSessionOutcome<T>, ScopedSessionError<E>>
where
    C: OxiBrowserUse + Clone + Send + Sync + 'static,
    F: FnOnce(ScopedSession) -> Fut,
    Fut: Future<Output = Result<T, E>>,
{
    let opened = client
        .open_session(target.clone(), caller, session_label.into())
        .await
        .map_err(ScopedSessionError::Open)?;
    let keep_flag = Arc::new(AtomicBool::new(false));
    let mut guard = SessionCloseGuard {
        pending: Some((
            client.clone(),
            target.clone(),
            opened.session_id.clone(),
            opened.recovery_digest.clone(),
            Arc::clone(&keep_flag),
        )),
    };
    let handle = ScopedSession {
        opened: opened.clone(),
        keep_tabs: Arc::clone(&keep_flag),
    };
    let task_result = task(handle).await;
    let keep_tabs = keep_flag.load(Ordering::Acquire);
    let close_result = client
        .close_session(target, opened.session_id, opened.recovery_digest, keep_tabs)
        .await;
    guard.disarm();
    match (task_result, close_result) {
        (Ok(output), Ok(cleanup)) => Ok(ScopedSessionOutcome { output, cleanup }),
        (Ok(_), Err(close_err)) => Err(ScopedSessionError::Close(close_err)),
        (Err(source), Ok(_)) => Err(ScopedSessionError::Task {
            source,
            close_error: None,
        }),
        (Err(source), Err(close_err)) => Err(ScopedSessionError::Task {
            source,
            close_error: Some(close_err),
        }),
    }
}

/// Summary returned when active sessions are revoked on a target.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RevokeReport {
    /// Number of active sessions drained by the revocation.
    pub drained_sessions: usize,
}

/// Summary returned when a borrowed owner tab is detached (never closed).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OwnerTabDetachedReport {
    /// Lease identifier that was detached.
    pub lease_id: String,
    /// Session identifier that ended.
    pub session_id: String,
    /// Borrowed tab identifier whose debugger was detached.
    pub tab_id: i64,
    /// Whether the owner's tab remained open.
    pub tab_preserved: bool,
    /// Safe detach reason recorded in the audit trail.
    pub reason: String,
}

/// Outcome classification carried by [`TelemetryEvent`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TelemetryOutcome {
    /// Operation succeeded.
    Ok,
    /// Operation was rejected fail-closed with a contract [`Refusal`].
    Refused,
    /// Operation failed due to transport, timeout, or protocol error.
    Error,
}

/// Bounded, metadata-only operational event delivered to [`TelemetryObserver`].
///
/// Structurally omits URLs, DOM/HTML payloads, cookies, credentials, session labels,
/// recovery digests, task tokens, profile names, prompts, and any other PII.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TelemetryEvent {
    /// Bounded static operational event name (e.g. `open_session`, `list_targets`).
    pub event_name: String,
    /// Logical target device identifier, when the operation targets a single device.
    pub device_id: Option<String>,
    /// Chromium-family browser channel, when the operation targets a specific browser.
    pub browser_channel: Option<BrowserChannel>,
    /// Bounded operational outcome (`ok`, `refused`, `error`).
    pub outcome: TelemetryOutcome,
    /// Stable snake-case refusal code when `outcome` is [`TelemetryOutcome::Refused`].
    pub refusal_code: Option<String>,
    /// Operation duration in milliseconds.
    pub duration_ms: u64,
    /// Tab count associated with the operation (for example closed or surviving tabs).
    pub tab_count: Option<usize>,
    /// Active or drained session count associated with the operation.
    pub session_count: Option<usize>,
}

impl TelemetryEvent {
    /// Construct a bounded metadata-only [`TelemetryEvent`], sanitizing `event_name`
    /// through [`sanitize_bounded_label`] so arbitrary strings never reach any observer.
    #[must_use]
    pub fn new(event_name: &str, outcome: TelemetryOutcome, duration_ms: u64) -> Self {
        Self {
            event_name: sanitize_bounded_label(event_name).to_owned(),
            device_id: None,
            browser_channel: None,
            outcome,
            refusal_code: None,
            duration_ms,
            tab_count: None,
            session_count: None,
        }
    }

    /// Attach a sanitized target device identifier.
    ///
    /// Hostile values (such as URLs, tokens, or PII) are replaced with `"redacted"`.
    #[must_use]
    pub fn with_device_id(mut self, device_id: Option<&str>) -> Self {
        self.device_id = device_id.map(|id| sanitize_bounded_label(id).to_owned());
        self
    }

    /// Attach a target Chromium-family browser channel.
    #[must_use]
    pub const fn with_browser_channel(mut self, browser_channel: Option<BrowserChannel>) -> Self {
        self.browser_channel = browser_channel;
        self
    }

    /// Attach a sanitized stable refusal code.
    ///
    /// Known contract refusal codes are preserved verbatim; arbitrary strings pass
    /// through [`sanitize_bounded_label`].
    #[must_use]
    pub fn with_refusal_code(mut self, refusal_code: Option<&str>) -> Self {
        self.refusal_code = refusal_code.map(|code| sanitize_refusal_code_label(code).to_owned());
        self
    }

    /// Return a copy of this event with all label fields sanitized via
    /// [`sanitize_bounded_label`] (preserving known contract refusal codes).
    #[must_use]
    pub fn sanitized(&self) -> Self {
        Self {
            event_name: sanitize_bounded_label(&self.event_name).to_owned(),
            device_id: self
                .device_id
                .as_deref()
                .map(|id| sanitize_bounded_label(id).to_owned()),
            browser_channel: self.browser_channel,
            outcome: self.outcome,
            refusal_code: self
                .refusal_code
                .as_deref()
                .map(|code| sanitize_refusal_code_label(code).to_owned()),
            duration_ms: self.duration_ms,
            tab_count: self.tab_count,
            session_count: self.session_count,
        }
    }

    /// Attach a tab count observed during the operation.
    #[must_use]
    pub const fn with_tab_count(mut self, tab_count: Option<usize>) -> Self {
        self.tab_count = tab_count;
        self
    }

    /// Attach an active or drained session count observed during the operation.
    #[must_use]
    pub const fn with_session_count(mut self, session_count: Option<usize>) -> Self {
        self.session_count = session_count;
        self
    }
}

/// Pluggable metadata-only observer hook for operational counters and traces.
///
/// Embedders implement this trait to bridge bounded operational events to OTLP
/// or metrics sinks without adding telemetry dependencies to `oxi-browser-use-client`.
pub trait TelemetryObserver: Send + Sync {
    /// Record a single bounded metadata-only operational event.
    fn record(&self, event: TelemetryEvent);
}

/// Default zero-cost no-op telemetry observer.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoopTelemetryObserver;

impl TelemetryObserver for NoopTelemetryObserver {
    fn record(&self, _event: TelemetryEvent) {}
}

impl<T> TelemetryObserver for Arc<T>
where
    T: TelemetryObserver + ?Sized,
{
    fn record(&self, event: TelemetryEvent) {
        (**self).record(event);
    }
}

/// Map a contract [`Refusal`] to its stable snake-case telemetry refusal code.
#[must_use]
pub const fn refusal_code(refusal: &Refusal) -> &'static str {
    match refusal {
        Refusal::DeviceSleeping { .. } => "device_sleeping",
        Refusal::UnauthorizedCaller { .. } => "unauthorized_caller",
        Refusal::BrowserUnavailable { .. } => "browser_unavailable",
        Refusal::ProtectedDomain => "protected_domain",
        Refusal::CookiePolicyBlocked { .. } => "cookie_policy_blocked",
        Refusal::CleanupUnconfirmed { .. } => "cleanup_unconfirmed",
        Refusal::OwnerReviewRequired { .. } => "owner_review_required",
        Refusal::PolicyUnreadable { .. } => "policy_unreadable",
        Refusal::HandoffInProgress => "handoff_in_progress",
        Refusal::InvalidConfiguration { .. } => "invalid_configuration",
        Refusal::Timeout { .. } => "timeout",
        Refusal::TargetNotFound { .. } => "target_not_found",
    }
}

/// Pure async client SDK interface implemented by [`LocalClient`], [`RemoteClient`],
/// and [`router::HubRouter`].
pub trait OxiBrowserUse: Send + Sync {
    /// Query daemon or router health and live/offline target statuses.
    fn status<'a>(
        &'a self,
        target: Option<TargetRef>,
    ) -> ClientFuture<'a, Result<StatusResponse, ClientError>>;

    /// List known targets across local or fleet scope.
    fn list_targets<'a>(&'a self) -> ClientFuture<'a, Result<Vec<TargetStatus>, ClientError>>;

    /// Open a new isolated agent tab-group session on an explicit target.
    fn open_session<'a>(
        &'a self,
        target: TargetRef,
        caller: TaskIdentity,
        session_label: String,
    ) -> ClientFuture<'a, Result<OpenedSession, ClientError>>;

    /// Close an active session and verify live tab removal.
    fn close_session<'a>(
        &'a self,
        target: TargetRef,
        session_id: String,
        recovery_digest: String,
        keep_tabs: bool,
    ) -> ClientFuture<'a, Result<CleanupReport, ClientError>>;

    /// Immediately revoke active agent sessions on a target device/profile.
    fn revoke<'a>(
        &'a self,
        target: TargetRef,
        reason: String,
    ) -> ClientFuture<'a, Result<RevokeReport, ClientError>>;

    /// Borrow an existing owner tab matching a narrow origin/prefix selector (`owner_borrowed`).
    fn attach_owner_tab<'a>(
        &'a self,
        request: OwnerTabRequest,
        caller: TaskIdentity,
    ) -> ClientFuture<'a, Result<OwnerTabLease, ClientError>>;

    /// Detach `chrome.debugger` from a borrowed owner tab without closing the tab.
    fn detach_owner_tab<'a>(
        &'a self,
        target: TargetRef,
        caller: TaskIdentity,
        lease_id: String,
        recovery_digest: String,
        reason: String,
    ) -> ClientFuture<'a, Result<OwnerTabDetachedReport, ClientError>>;

    /// Query bounded metadata-only owner-tab audit entries for a target.
    fn owner_tab_audit<'a>(
        &'a self,
        target: TargetRef,
        caller: TaskIdentity,
        limit: Option<u32>,
    ) -> ClientFuture<'a, Result<Vec<OwnerTabAuditEntry>, ClientError>>;

    /// Execute a secret-isolated, extension-mediated native-autofill login on an owned session.
    fn session_login<'a>(
        &'a self,
        request: AuthorizedLoginRequest,
        caller: TaskIdentity,
    ) -> ClientFuture<'a, Result<AuthorizedLoginReport, ClientError>>;
}

impl<T> OxiBrowserUse for Arc<T>
where
    T: OxiBrowserUse + ?Sized,
{
    fn status<'a>(
        &'a self,
        target: Option<TargetRef>,
    ) -> ClientFuture<'a, Result<StatusResponse, ClientError>> {
        (**self).status(target)
    }

    fn list_targets<'a>(&'a self) -> ClientFuture<'a, Result<Vec<TargetStatus>, ClientError>> {
        (**self).list_targets()
    }

    fn open_session<'a>(
        &'a self,
        target: TargetRef,
        caller: TaskIdentity,
        session_label: String,
    ) -> ClientFuture<'a, Result<OpenedSession, ClientError>> {
        (**self).open_session(target, caller, session_label)
    }

    fn close_session<'a>(
        &'a self,
        target: TargetRef,
        session_id: String,
        recovery_digest: String,
        keep_tabs: bool,
    ) -> ClientFuture<'a, Result<CleanupReport, ClientError>> {
        (**self).close_session(target, session_id, recovery_digest, keep_tabs)
    }

    fn revoke<'a>(
        &'a self,
        target: TargetRef,
        reason: String,
    ) -> ClientFuture<'a, Result<RevokeReport, ClientError>> {
        (**self).revoke(target, reason)
    }

    fn attach_owner_tab<'a>(
        &'a self,
        request: OwnerTabRequest,
        caller: TaskIdentity,
    ) -> ClientFuture<'a, Result<OwnerTabLease, ClientError>> {
        (**self).attach_owner_tab(request, caller)
    }

    fn detach_owner_tab<'a>(
        &'a self,
        target: TargetRef,
        caller: TaskIdentity,
        lease_id: String,
        recovery_digest: String,
        reason: String,
    ) -> ClientFuture<'a, Result<OwnerTabDetachedReport, ClientError>> {
        (**self).detach_owner_tab(target, caller, lease_id, recovery_digest, reason)
    }

    fn owner_tab_audit<'a>(
        &'a self,
        target: TargetRef,
        caller: TaskIdentity,
        limit: Option<u32>,
    ) -> ClientFuture<'a, Result<Vec<OwnerTabAuditEntry>, ClientError>> {
        (**self).owner_tab_audit(target, caller, limit)
    }

    fn session_login<'a>(
        &'a self,
        request: AuthorizedLoginRequest,
        caller: TaskIdentity,
    ) -> ClientFuture<'a, Result<AuthorizedLoginReport, ClientError>> {
        (**self).session_login(request, caller)
    }
}

impl<T> OxiBrowserUse for Box<T>
where
    T: OxiBrowserUse + ?Sized,
{
    fn status<'a>(
        &'a self,
        target: Option<TargetRef>,
    ) -> ClientFuture<'a, Result<StatusResponse, ClientError>> {
        (**self).status(target)
    }

    fn list_targets<'a>(&'a self) -> ClientFuture<'a, Result<Vec<TargetStatus>, ClientError>> {
        (**self).list_targets()
    }

    fn open_session<'a>(
        &'a self,
        target: TargetRef,
        caller: TaskIdentity,
        session_label: String,
    ) -> ClientFuture<'a, Result<OpenedSession, ClientError>> {
        (**self).open_session(target, caller, session_label)
    }

    fn close_session<'a>(
        &'a self,
        target: TargetRef,
        session_id: String,
        recovery_digest: String,
        keep_tabs: bool,
    ) -> ClientFuture<'a, Result<CleanupReport, ClientError>> {
        (**self).close_session(target, session_id, recovery_digest, keep_tabs)
    }

    fn revoke<'a>(
        &'a self,
        target: TargetRef,
        reason: String,
    ) -> ClientFuture<'a, Result<RevokeReport, ClientError>> {
        (**self).revoke(target, reason)
    }

    fn attach_owner_tab<'a>(
        &'a self,
        request: OwnerTabRequest,
        caller: TaskIdentity,
    ) -> ClientFuture<'a, Result<OwnerTabLease, ClientError>> {
        (**self).attach_owner_tab(request, caller)
    }

    fn detach_owner_tab<'a>(
        &'a self,
        target: TargetRef,
        caller: TaskIdentity,
        lease_id: String,
        recovery_digest: String,
        reason: String,
    ) -> ClientFuture<'a, Result<OwnerTabDetachedReport, ClientError>> {
        (**self).detach_owner_tab(target, caller, lease_id, recovery_digest, reason)
    }

    fn owner_tab_audit<'a>(
        &'a self,
        target: TargetRef,
        caller: TaskIdentity,
        limit: Option<u32>,
    ) -> ClientFuture<'a, Result<Vec<OwnerTabAuditEntry>, ClientError>> {
        (**self).owner_tab_audit(target, caller, limit)
    }

    fn session_login<'a>(
        &'a self,
        request: AuthorizedLoginRequest,
        caller: TaskIdentity,
    ) -> ClientFuture<'a, Result<AuthorizedLoginReport, ClientError>> {
        (**self).session_login(request, caller)
    }
}

/// Configuration for a local Unix-socket `oxi-browser-use` client.
#[derive(Clone)]
pub struct LocalClient {
    socket: ValidatedSocketPath,
    timeout: ClientTimeout,
    permits: Arc<Semaphore>,
    telemetry: Arc<dyn TelemetryObserver>,
    telemetry_mode: Arc<AtomicU8>,
}

impl std::fmt::Debug for LocalClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LocalClient")
            .field("socket", &self.socket)
            .field("timeout", &self.timeout)
            .field("telemetry_mode", &self.telemetry_mode())
            .finish()
    }
}

impl LocalClient {
    /// Create a client targeting an explicit absolute Unix domain socket path.
    pub fn new(socket_path: PathBuf) -> Result<Self, ClientError> {
        let socket = ValidatedSocketPath::new(socket_path)?;
        Ok(Self {
            socket,
            timeout: ClientTimeout::Default(DEFAULT_CONTROL_TIMEOUT),
            permits: Arc::new(Semaphore::new(MAX_SESSIONS_PER_PROFILE)),
            telemetry: Arc::new(NoopTelemetryObserver),
            telemetry_mode: Arc::new(AtomicU8::new(encode_telemetry_mode(
                TelemetryMode::Standard,
            ))),
        })
    }

    /// Set the ordinary deadline while retaining extra time for cleanup and login.
    #[must_use]
    pub fn with_default_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = ClientTimeout::Default(timeout);
        self
    }

    /// Override the per-request control deadline, including cleanup.
    #[must_use]
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = ClientTimeout::Override(timeout);
        self
    }

    /// Override the bounded concurrent RPC limit (clamped to at least `1`).
    #[must_use]
    pub fn with_max_concurrency(mut self, max_concurrency: usize) -> Self {
        self.permits = Arc::new(Semaphore::new(max_concurrency.max(1)));
        self
    }

    /// Attach a pluggable metadata-only [`TelemetryObserver`].
    #[must_use]
    pub fn with_telemetry_observer(mut self, observer: Arc<dyn TelemetryObserver>) -> Self {
        self.telemetry = observer;
        self
    }

    /// Configure the active [`TelemetryMode`] (`Off` suppresses all observer callbacks).
    #[must_use]
    pub fn with_telemetry_mode(self, mode: TelemetryMode) -> Self {
        self.set_telemetry_mode(mode);
        self
    }

    /// Atomically update the active [`TelemetryMode`].
    pub fn set_telemetry_mode(&self, mode: TelemetryMode) {
        self.telemetry_mode
            .store(encode_telemetry_mode(mode), Ordering::Release);
    }

    /// Read the active [`TelemetryMode`].
    #[must_use]
    pub fn telemetry_mode(&self) -> TelemetryMode {
        decode_telemetry_mode(self.telemetry_mode.load(Ordering::Acquire))
    }

    /// Return the validated socket path targeted by this client.
    #[must_use]
    pub fn socket_path(&self) -> &std::path::Path {
        self.socket.as_path()
    }

    /// Send a single framed control [`Request`] and await its [`Reply`].
    #[cfg(unix)]
    pub async fn send(&self, request: &Request) -> Result<Reply, ClientError> {
        let _permit = self
            .permits
            .clone()
            .acquire_owned()
            .await
            .map_err(|_| ClientError::Closed)?;

        let fut = async {
            let mut stream = tokio::net::UnixStream::connect(self.socket.as_path())
                .await
                .map_err(TransportError::Io)?;
            write_json_line(&mut stream, request, CONTROL_REQUEST_LIMIT).await?;
            let mut reader = BufReader::new(stream);
            let reply: Reply = read_json_line(&mut reader, CONTROL_PAYLOAD_LIMIT)
                .await?
                .ok_or(TransportError::UnexpectedEof)?;
            if let Reply::Refused(refusal) = reply {
                return Err(ClientError::Refused(refusal));
            }
            Ok(reply)
        };

        let timeout = effective_request_timeout(self.timeout, request);
        tokio::time::timeout(timeout, fut)
            .await
            .map_err(|_| ClientError::Timeout)?
    }

    async fn send_platform(&self, request: &Request) -> Result<Reply, ClientError> {
        #[cfg(unix)]
        {
            self.send(request).await
        }
        #[cfg(not(unix))]
        {
            let _ = request;
            Err(ClientError::Transport(TransportError::TunnelUnreachable {
                device: "local".to_owned(),
                detail: "AF_UNIX client transport is unavailable on this platform".to_owned(),
            }))
        }
    }

    fn emit_telemetry(&self, event: TelemetryEvent) {
        if self.telemetry_mode() != TelemetryMode::Off {
            self.telemetry.record(event.sanitized());
        }
    }
}

impl OxiBrowserUse for LocalClient {
    fn status<'a>(
        &'a self,
        target: Option<TargetRef>,
    ) -> ClientFuture<'a, Result<StatusResponse, ClientError>> {
        Box::pin(async move {
            let started = Instant::now();
            let device_id = target.as_ref().map(|t| t.device.clone());
            let channel = target.as_ref().map(|t| t.browser);
            let res = decode_status_reply(self.send_platform(&Request::Status { target }).await);
            let session_count = res
                .as_ref()
                .ok()
                .map(|r| r.targets.iter().map(|t| t.active_sessions).sum());
            self.emit_telemetry(build_outcome_event(
                "status",
                device_id.as_deref(),
                channel,
                &res,
                started,
                None,
                session_count,
            ));
            res
        })
    }

    fn list_targets<'a>(&'a self) -> ClientFuture<'a, Result<Vec<TargetStatus>, ClientError>> {
        Box::pin(async move {
            let started = Instant::now();
            let res = decode_status_reply(self.send_platform(&Request::ListTargets).await)
                .map(|resp| resp.targets);
            let session_count = res
                .as_ref()
                .ok()
                .map(|targets| targets.iter().map(|t| t.active_sessions).sum());
            self.emit_telemetry(build_outcome_event(
                "list_targets",
                None,
                None,
                &res,
                started,
                None,
                session_count,
            ));
            res
        })
    }

    fn open_session<'a>(
        &'a self,
        target: TargetRef,
        caller: TaskIdentity,
        session_label: String,
    ) -> ClientFuture<'a, Result<OpenedSession, ClientError>> {
        Box::pin(async move {
            let started = Instant::now();
            let device_id = target.device.clone();
            let channel = target.browser;
            let req = Request::OpenSession {
                target,
                caller,
                session_label,
            };
            let res = decode_open_reply(self.send_platform(&req).await);
            let session_count = res.as_ref().ok().map(|_| 1);
            self.emit_telemetry(build_outcome_event(
                "open_session",
                Some(&device_id),
                Some(channel),
                &res,
                started,
                None,
                session_count,
            ));
            res
        })
    }

    fn close_session<'a>(
        &'a self,
        target: TargetRef,
        session_id: String,
        recovery_digest: String,
        keep_tabs: bool,
    ) -> ClientFuture<'a, Result<CleanupReport, ClientError>> {
        Box::pin(async move {
            let started = Instant::now();
            let device_id = target.device.clone();
            let channel = target.browser;
            let req = Request::CloseSession {
                target,
                session_id,
                recovery_digest,
                keep_tabs,
            };
            let res = decode_close_reply(self.send_platform(&req).await);
            let tab_count = match &res {
                Ok(report) => Some(report.closed_tabs),
                Err(ClientError::Refused(Refusal::CleanupUnconfirmed { surviving_tabs })) => {
                    Some(*surviving_tabs)
                }
                Err(_) => None,
            };
            self.emit_telemetry(build_outcome_event(
                "close_session",
                Some(&device_id),
                Some(channel),
                &res,
                started,
                tab_count,
                None,
            ));
            res
        })
    }

    fn revoke<'a>(
        &'a self,
        target: TargetRef,
        reason: String,
    ) -> ClientFuture<'a, Result<RevokeReport, ClientError>> {
        Box::pin(async move {
            let started = Instant::now();
            let device_id = target.device.clone();
            let channel = target.browser;
            let req = Request::Revoke { target, reason };
            let res = decode_revoke_reply(self.send_platform(&req).await);
            let session_count = res.as_ref().ok().map(|r| r.drained_sessions);
            self.emit_telemetry(build_outcome_event(
                "revoke",
                Some(&device_id),
                Some(channel),
                &res,
                started,
                None,
                session_count,
            ));
            res
        })
    }

    fn attach_owner_tab<'a>(
        &'a self,
        request: OwnerTabRequest,
        caller: TaskIdentity,
    ) -> ClientFuture<'a, Result<OwnerTabLease, ClientError>> {
        Box::pin(async move {
            let started = Instant::now();
            let device_id = request.target.device.clone();
            let channel = request.target.browser;
            let req = Request::AttachOwnerTab { request, caller };
            let res = decode_attach_owner_tab_reply(self.send_platform(&req).await);
            let tab_count = res.as_ref().ok().map(|_| 1);
            self.emit_telemetry(build_outcome_event(
                "attach_owner_tab",
                Some(&device_id),
                Some(channel),
                &res,
                started,
                tab_count,
                tab_count,
            ));
            res
        })
    }

    fn detach_owner_tab<'a>(
        &'a self,
        target: TargetRef,
        caller: TaskIdentity,
        lease_id: String,
        recovery_digest: String,
        reason: String,
    ) -> ClientFuture<'a, Result<OwnerTabDetachedReport, ClientError>> {
        Box::pin(async move {
            let started = Instant::now();
            let device_id = target.device.clone();
            let channel = target.browser;
            let req = Request::DetachOwnerTab {
                target,
                caller,
                lease_id,
                recovery_digest,
                reason,
            };
            let res = decode_detach_owner_tab_reply(self.send_platform(&req).await);
            let tab_count = res.as_ref().ok().map(|_| 1);
            self.emit_telemetry(build_outcome_event(
                "detach_owner_tab",
                Some(&device_id),
                Some(channel),
                &res,
                started,
                tab_count,
                None,
            ));
            res
        })
    }

    fn owner_tab_audit<'a>(
        &'a self,
        target: TargetRef,
        caller: TaskIdentity,
        limit: Option<u32>,
    ) -> ClientFuture<'a, Result<Vec<OwnerTabAuditEntry>, ClientError>> {
        Box::pin(async move {
            let started = Instant::now();
            let device_id = target.device.clone();
            let channel = target.browser;
            let req = Request::OwnerTabAudit {
                target,
                caller,
                limit,
            };
            let res = decode_owner_tab_audit_reply(self.send_platform(&req).await);
            self.emit_telemetry(build_outcome_event(
                "owner_tab_audit",
                Some(&device_id),
                Some(channel),
                &res,
                started,
                None,
                None,
            ));
            res
        })
    }

    fn session_login<'a>(
        &'a self,
        request: AuthorizedLoginRequest,
        caller: TaskIdentity,
    ) -> ClientFuture<'a, Result<AuthorizedLoginReport, ClientError>> {
        Box::pin(async move {
            let started = Instant::now();
            let device_id = request.target.device.clone();
            let channel = request.target.browser;
            let req = Request::SessionLogin { request, caller };
            let res = decode_session_login_reply(self.send_platform(&req).await);
            let tab_count = res.as_ref().ok().map(|_| 1);
            self.emit_telemetry(build_outcome_event(
                "session_login",
                Some(&device_id),
                Some(channel),
                &res,
                started,
                tab_count,
                None,
            ));
            res
        })
    }
}

/// Pure async client backed by any pluggable [`RemoteTransport`] (local Unix,
/// forwarded Unix, or OpenSSH stdio tunnel).
#[derive(Clone)]
pub struct RemoteClient {
    transport: Arc<dyn RemoteTransport>,
    timeout: ClientTimeout,
    permits: Arc<Semaphore>,
    telemetry: Arc<dyn TelemetryObserver>,
    telemetry_mode: Arc<AtomicU8>,
}

impl std::fmt::Debug for RemoteClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RemoteClient")
            .field("transport_kind", &self.transport.kind())
            .field("timeout", &self.timeout)
            .field("telemetry_mode", &self.telemetry_mode())
            .finish()
    }
}

impl RemoteClient {
    /// Wrap any [`RemoteTransport`] implementation with bounded concurrency, deadlines,
    /// and optional metadata-only telemetry observation.
    #[must_use]
    pub fn new(transport: Arc<dyn RemoteTransport>) -> Self {
        Self {
            transport,
            timeout: ClientTimeout::Default(DEFAULT_CONTROL_TIMEOUT),
            permits: Arc::new(Semaphore::new(MAX_SESSIONS_PER_PROFILE)),
            telemetry: Arc::new(NoopTelemetryObserver),
            telemetry_mode: Arc::new(AtomicU8::new(encode_telemetry_mode(
                TelemetryMode::Standard,
            ))),
        }
    }

    /// Override the per-request RPC deadline, including cleanup.
    #[must_use]
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = ClientTimeout::Override(timeout);
        self
    }

    /// Override the bounded concurrent RPC limit (clamped to at least `1`).
    #[must_use]
    pub fn with_max_concurrency(mut self, max_concurrency: usize) -> Self {
        self.permits = Arc::new(Semaphore::new(max_concurrency.max(1)));
        self
    }

    /// Attach a pluggable metadata-only [`TelemetryObserver`].
    #[must_use]
    pub fn with_telemetry_observer(mut self, observer: Arc<dyn TelemetryObserver>) -> Self {
        self.telemetry = observer;
        self
    }

    /// Configure the active [`TelemetryMode`].
    #[must_use]
    pub fn with_telemetry_mode(self, mode: TelemetryMode) -> Self {
        self.set_telemetry_mode(mode);
        self
    }

    /// Atomically update the active [`TelemetryMode`].
    pub fn set_telemetry_mode(&self, mode: TelemetryMode) {
        self.telemetry_mode
            .store(encode_telemetry_mode(mode), Ordering::Release);
    }

    /// Read the active [`TelemetryMode`].
    #[must_use]
    pub fn telemetry_mode(&self) -> TelemetryMode {
        decode_telemetry_mode(self.telemetry_mode.load(Ordering::Acquire))
    }

    /// Send a raw framed [`Request`] over the underlying [`RemoteTransport`].
    pub async fn send(&self, request: &Request) -> Result<Reply, ClientError> {
        let _permit = self
            .permits
            .clone()
            .acquire_owned()
            .await
            .map_err(|_| ClientError::Closed)?;

        let timeout = effective_request_timeout(self.timeout, request);
        let reply = tokio::time::timeout(timeout, self.transport.send(request))
            .await
            .map_err(|_| ClientError::Timeout)??;
        if let Reply::Refused(refusal) = reply {
            return Err(ClientError::Refused(refusal));
        }
        Ok(reply)
    }

    fn emit_telemetry(&self, event: TelemetryEvent) {
        if self.telemetry_mode() != TelemetryMode::Off {
            self.telemetry.record(event.sanitized());
        }
    }
}

impl OxiBrowserUse for RemoteClient {
    fn status<'a>(
        &'a self,
        target: Option<TargetRef>,
    ) -> ClientFuture<'a, Result<StatusResponse, ClientError>> {
        Box::pin(async move {
            let started = Instant::now();
            let device_id = target.as_ref().map(|t| t.device.clone());
            let channel = target.as_ref().map(|t| t.browser);
            let res = decode_status_reply(self.send(&Request::Status { target }).await);
            let session_count = res
                .as_ref()
                .ok()
                .map(|r| r.targets.iter().map(|t| t.active_sessions).sum());
            self.emit_telemetry(build_outcome_event(
                "status",
                device_id.as_deref(),
                channel,
                &res,
                started,
                None,
                session_count,
            ));
            res
        })
    }

    fn list_targets<'a>(&'a self) -> ClientFuture<'a, Result<Vec<TargetStatus>, ClientError>> {
        Box::pin(async move {
            let started = Instant::now();
            let res = decode_status_reply(self.send(&Request::ListTargets).await)
                .map(|resp| resp.targets);
            let session_count = res
                .as_ref()
                .ok()
                .map(|targets| targets.iter().map(|t| t.active_sessions).sum());
            self.emit_telemetry(build_outcome_event(
                "list_targets",
                None,
                None,
                &res,
                started,
                None,
                session_count,
            ));
            res
        })
    }

    fn open_session<'a>(
        &'a self,
        target: TargetRef,
        caller: TaskIdentity,
        session_label: String,
    ) -> ClientFuture<'a, Result<OpenedSession, ClientError>> {
        Box::pin(async move {
            let started = Instant::now();
            let device_id = target.device.clone();
            let channel = target.browser;
            let req = Request::OpenSession {
                target,
                caller,
                session_label,
            };
            let res = decode_open_reply(self.send(&req).await);
            let session_count = res.as_ref().ok().map(|_| 1);
            self.emit_telemetry(build_outcome_event(
                "open_session",
                Some(&device_id),
                Some(channel),
                &res,
                started,
                None,
                session_count,
            ));
            res
        })
    }

    fn close_session<'a>(
        &'a self,
        target: TargetRef,
        session_id: String,
        recovery_digest: String,
        keep_tabs: bool,
    ) -> ClientFuture<'a, Result<CleanupReport, ClientError>> {
        Box::pin(async move {
            let started = Instant::now();
            let device_id = target.device.clone();
            let channel = target.browser;
            let req = Request::CloseSession {
                target,
                session_id,
                recovery_digest,
                keep_tabs,
            };
            let res = decode_close_reply(self.send(&req).await);
            let tab_count = match &res {
                Ok(report) => Some(report.closed_tabs),
                Err(ClientError::Refused(Refusal::CleanupUnconfirmed { surviving_tabs })) => {
                    Some(*surviving_tabs)
                }
                Err(_) => None,
            };
            self.emit_telemetry(build_outcome_event(
                "close_session",
                Some(&device_id),
                Some(channel),
                &res,
                started,
                tab_count,
                None,
            ));
            res
        })
    }

    fn revoke<'a>(
        &'a self,
        target: TargetRef,
        reason: String,
    ) -> ClientFuture<'a, Result<RevokeReport, ClientError>> {
        Box::pin(async move {
            let started = Instant::now();
            let device_id = target.device.clone();
            let channel = target.browser;
            let req = Request::Revoke { target, reason };
            let res = decode_revoke_reply(self.send(&req).await);
            let session_count = res.as_ref().ok().map(|r| r.drained_sessions);
            self.emit_telemetry(build_outcome_event(
                "revoke",
                Some(&device_id),
                Some(channel),
                &res,
                started,
                None,
                session_count,
            ));
            res
        })
    }

    fn attach_owner_tab<'a>(
        &'a self,
        request: OwnerTabRequest,
        caller: TaskIdentity,
    ) -> ClientFuture<'a, Result<OwnerTabLease, ClientError>> {
        Box::pin(async move {
            let started = Instant::now();
            let device_id = request.target.device.clone();
            let channel = request.target.browser;
            let req = Request::AttachOwnerTab { request, caller };
            let res = decode_attach_owner_tab_reply(self.send(&req).await);
            let tab_count = res.as_ref().ok().map(|_| 1);
            self.emit_telemetry(build_outcome_event(
                "attach_owner_tab",
                Some(&device_id),
                Some(channel),
                &res,
                started,
                tab_count,
                tab_count,
            ));
            res
        })
    }

    fn detach_owner_tab<'a>(
        &'a self,
        target: TargetRef,
        caller: TaskIdentity,
        lease_id: String,
        recovery_digest: String,
        reason: String,
    ) -> ClientFuture<'a, Result<OwnerTabDetachedReport, ClientError>> {
        Box::pin(async move {
            let started = Instant::now();
            let device_id = target.device.clone();
            let channel = target.browser;
            let req = Request::DetachOwnerTab {
                target,
                caller,
                lease_id,
                recovery_digest,
                reason,
            };
            let res = decode_detach_owner_tab_reply(self.send(&req).await);
            let tab_count = res.as_ref().ok().map(|_| 1);
            self.emit_telemetry(build_outcome_event(
                "detach_owner_tab",
                Some(&device_id),
                Some(channel),
                &res,
                started,
                tab_count,
                None,
            ));
            res
        })
    }

    fn owner_tab_audit<'a>(
        &'a self,
        target: TargetRef,
        caller: TaskIdentity,
        limit: Option<u32>,
    ) -> ClientFuture<'a, Result<Vec<OwnerTabAuditEntry>, ClientError>> {
        Box::pin(async move {
            let started = Instant::now();
            let device_id = target.device.clone();
            let channel = target.browser;
            let req = Request::OwnerTabAudit {
                target,
                caller,
                limit,
            };
            let res = decode_owner_tab_audit_reply(self.send(&req).await);
            self.emit_telemetry(build_outcome_event(
                "owner_tab_audit",
                Some(&device_id),
                Some(channel),
                &res,
                started,
                None,
                None,
            ));
            res
        })
    }

    fn session_login<'a>(
        &'a self,
        request: AuthorizedLoginRequest,
        caller: TaskIdentity,
    ) -> ClientFuture<'a, Result<AuthorizedLoginReport, ClientError>> {
        Box::pin(async move {
            let started = Instant::now();
            let device_id = request.target.device.clone();
            let channel = request.target.browser;
            let req = Request::SessionLogin { request, caller };
            let res = decode_session_login_reply(self.send(&req).await);
            let tab_count = res.as_ref().ok().map(|_| 1);
            self.emit_telemetry(build_outcome_event(
                "session_login",
                Some(&device_id),
                Some(channel),
                &res,
                started,
                tab_count,
                None,
            ));
            res
        })
    }
}

#[derive(Clone, Copy, Debug)]
enum ClientTimeout {
    Default(Duration),
    Override(Duration),
}

/// Deadline for a client that may reach a router over a control socket.
/// Allow five seconds beyond the transport budget to return the cleanup reply.
#[must_use]
pub fn default_client_timeout(base: Duration, request: &Request) -> Duration {
    effective_request_timeout(ClientTimeout::Default(base), request)
}

fn effective_request_timeout(timeout: ClientTimeout, request: &Request) -> Duration {
    let base = match timeout {
        ClientTimeout::Default(base) => cleanup_transport_timeout(request)
            .map_or(base, |budget| base.max(budget + Duration::from_secs(5))),
        ClientTimeout::Override(base) => base,
    };
    match request {
        Request::SessionLogin { request, .. } => {
            let login_ms = u64::from(request.effective_timeout_ms()).saturating_add(10_000);
            base.max(Duration::from_millis(login_ms))
        }
        _ => base,
    }
}

pub(crate) fn encode_telemetry_mode(mode: TelemetryMode) -> u8 {
    match mode {
        TelemetryMode::Off => 0,
        TelemetryMode::Standard => 1,
        TelemetryMode::Full => 2,
    }
}

pub(crate) fn decode_telemetry_mode(raw: u8) -> TelemetryMode {
    match raw {
        0 => TelemetryMode::Off,
        2 => TelemetryMode::Full,
        _ => TelemetryMode::Standard,
    }
}

pub(crate) fn duration_ms(started: Instant) -> u64 {
    u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX)
}

pub(crate) fn sanitize_refusal_code_label(raw: &str) -> &str {
    if CONTRACT_REFUSAL_CODES.contains(&raw) {
        raw
    } else {
        sanitize_bounded_label(raw)
    }
}

pub(crate) fn build_outcome_event<T>(
    event_name: &str,
    device_id: Option<&str>,
    browser_channel: Option<BrowserChannel>,
    result: &Result<T, ClientError>,
    started: Instant,
    tab_count: Option<usize>,
    session_count: Option<usize>,
) -> TelemetryEvent {
    let (outcome, code) = match result {
        Ok(_) => (TelemetryOutcome::Ok, None),
        Err(ClientError::Refused(refusal)) => {
            (TelemetryOutcome::Refused, Some(refusal_code(refusal)))
        }
        Err(_) => (TelemetryOutcome::Error, None),
    };
    TelemetryEvent::new(event_name, outcome, duration_ms(started))
        .with_device_id(device_id)
        .with_browser_channel(browser_channel)
        .with_refusal_code(code)
        .with_tab_count(tab_count)
        .with_session_count(session_count)
}

pub(crate) fn decode_status_reply(
    reply: Result<Reply, ClientError>,
) -> Result<StatusResponse, ClientError> {
    match reply? {
        Reply::Status {
            protocol_version,
            targets,
        } => Ok(StatusResponse {
            protocol_version,
            targets,
        }),
        Reply::Refused(refusal) => Err(ClientError::Refused(refusal)),
        other => Err(ClientError::UnexpectedReply(reply_kind(&other))),
    }
}

pub(crate) fn decode_open_reply(
    reply: Result<Reply, ClientError>,
) -> Result<OpenedSession, ClientError> {
    match reply? {
        Reply::SessionOpened {
            session_id,
            recovery_digest,
        } => Ok(OpenedSession {
            session_id,
            recovery_digest,
        }),
        Reply::Refused(refusal) => Err(ClientError::Refused(refusal)),
        other => Err(ClientError::UnexpectedReply(reply_kind(&other))),
    }
}

pub(crate) fn decode_close_reply(
    reply: Result<Reply, ClientError>,
) -> Result<CleanupReport, ClientError> {
    match reply? {
        Reply::SessionClosed(report) => Ok(report),
        Reply::Refused(refusal) => Err(ClientError::Refused(refusal)),
        other => Err(ClientError::UnexpectedReply(reply_kind(&other))),
    }
}

pub(crate) fn decode_revoke_reply(
    reply: Result<Reply, ClientError>,
) -> Result<RevokeReport, ClientError> {
    match reply? {
        Reply::Revoked { drained_sessions } => Ok(RevokeReport { drained_sessions }),
        Reply::Refused(refusal) => Err(ClientError::Refused(refusal)),
        other => Err(ClientError::UnexpectedReply(reply_kind(&other))),
    }
}

pub(crate) fn decode_attach_owner_tab_reply(
    reply: Result<Reply, ClientError>,
) -> Result<OwnerTabLease, ClientError> {
    match reply? {
        Reply::OwnerTabAttached(lease) => Ok(lease),
        Reply::Refused(refusal) => Err(ClientError::Refused(refusal)),
        other => Err(ClientError::UnexpectedReply(reply_kind(&other))),
    }
}

pub(crate) fn decode_detach_owner_tab_reply(
    reply: Result<Reply, ClientError>,
) -> Result<OwnerTabDetachedReport, ClientError> {
    match reply? {
        Reply::OwnerTabDetached {
            lease_id,
            session_id,
            tab_id,
            tab_preserved,
            reason,
        } => Ok(OwnerTabDetachedReport {
            lease_id,
            session_id,
            tab_id,
            tab_preserved,
            reason,
        }),
        Reply::Refused(refusal) => Err(ClientError::Refused(refusal)),
        other => Err(ClientError::UnexpectedReply(reply_kind(&other))),
    }
}

pub(crate) fn decode_owner_tab_audit_reply(
    reply: Result<Reply, ClientError>,
) -> Result<Vec<OwnerTabAuditEntry>, ClientError> {
    match reply? {
        Reply::OwnerTabAudit { entries } => Ok(entries),
        Reply::Refused(refusal) => Err(ClientError::Refused(refusal)),
        other => Err(ClientError::UnexpectedReply(reply_kind(&other))),
    }
}

pub(crate) fn decode_session_login_reply(
    reply: Result<Reply, ClientError>,
) -> Result<AuthorizedLoginReport, ClientError> {
    match reply? {
        Reply::SessionLogin(report) => Ok(report),
        Reply::Refused(refusal) => Err(ClientError::Refused(refusal)),
        other => Err(ClientError::UnexpectedReply(reply_kind(&other))),
    }
}

const fn reply_kind(reply: &Reply) -> &'static str {
    match reply {
        Reply::Status { .. } => "status",
        Reply::SessionOpened { .. } => "session_opened",
        Reply::SessionClosed(_) => "session_closed",
        Reply::Revoked { .. } => "revoked",
        Reply::OwnerTabAttached(_) => "owner_tab_attached",
        Reply::OwnerTabDetached { .. } => "owner_tab_detached",
        Reply::OwnerTabAudit { .. } => "owner_tab_audit",
        Reply::SessionLogin(_) => "session_login",
        Reply::Refused(_) => "refused",
    }
}

#[cfg(test)]
mod telemetry_tests {
    use super::*;
    use crate::telemetry_adapter::REDACTED_LABEL;

    #[test]
    fn telemetry_event_constructors_sanitize_hostile_labels_directly() {
        let oversized = "a".repeat(80);
        let hostile_values = [
            "https://private.example/account?sid=1",
            "Bearer synthetic-value",
            "person@mail.example",
            oversized.as_str(),
            "",
        ];
        for hostile in hostile_values {
            let event = TelemetryEvent::new(hostile, TelemetryOutcome::Refused, 5)
                .with_device_id(Some(hostile))
                .with_refusal_code(Some(hostile));
            assert_eq!(event.event_name, REDACTED_LABEL);
            assert_eq!(event.device_id.as_deref(), Some(REDACTED_LABEL));
            assert_eq!(event.refusal_code.as_deref(), Some(REDACTED_LABEL));
        }

        // Known contract refusal codes (including cookie_policy_blocked) survive intact.
        let refusal = Refusal::CookiePolicyBlocked {
            method: "Network.getCookies".to_owned(),
        };
        let safe = TelemetryEvent::new("open_session", TelemetryOutcome::Refused, 9)
            .with_device_id(Some("spoke-a"))
            .with_refusal_code(Some(refusal_code(&refusal)));
        assert_eq!(safe.event_name, "open_session");
        assert_eq!(safe.device_id.as_deref(), Some("spoke-a"));
        assert_eq!(safe.refusal_code.as_deref(), Some("cookie_policy_blocked"));

        // Direct struct literals sanitized via sanitized() also redact hostile fields.
        let bypassed = TelemetryEvent {
            event_name: "https://evil.example".to_owned(),
            device_id: Some("https://evil.example/path".to_owned()),
            refusal_code: Some("cookie_jar".to_owned()),
            ..TelemetryEvent::new("status", TelemetryOutcome::Error, 1)
        };
        let cleaned = bypassed.sanitized();
        assert_eq!(cleaned.event_name, REDACTED_LABEL);
        assert_eq!(cleaned.device_id.as_deref(), Some(REDACTED_LABEL));
        assert_eq!(cleaned.refusal_code.as_deref(), Some(REDACTED_LABEL));
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use oxi_browser_use_contract::PROTOCOL_VERSION;
    use std::sync::Mutex;
    use tokio::net::UnixListener;

    #[test]
    fn cleanup_deadline_covers_transport_in_both_clients() -> Result<(), ClientError> {
        let local = LocalClient::new(PathBuf::from("/tmp/fixture.sock"))?;
        let remote = RemoteClient::new(Arc::new(
            oxi_browser_use_transport::SleepingTransport::new("fixture"),
        ));
        let cli = local.clone().with_default_timeout(Duration::from_secs(45));
        for timeout in [local.timeout, remote.timeout] {
            assert_eq!(
                effective_request_timeout(timeout, &Request::ListTargets),
                Duration::from_secs(20)
            );
        }
        assert_eq!(
            effective_request_timeout(cli.timeout, &Request::ListTargets),
            Duration::from_secs(45)
        );
        let target = TargetRef {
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
            for timeout in [local.timeout, remote.timeout, cli.timeout] {
                assert_eq!(
                    effective_request_timeout(timeout, &request),
                    Duration::from_secs(65)
                );
            }
            for seconds in [1, 20, 45, 90] {
                let value = Duration::from_secs(seconds);
                for timeout in [
                    local.clone().with_timeout(value).timeout,
                    remote.clone().with_timeout(value).timeout,
                ] {
                    assert_eq!(effective_request_timeout(timeout, &request), value);
                }
            }
            let longer = Duration::from_secs(90);
            assert_eq!(default_client_timeout(longer, &request), longer);
        }
        Ok(())
    }

    #[derive(Default)]
    struct RecordingObserver {
        events: Mutex<Vec<TelemetryEvent>>,
    }

    impl TelemetryObserver for RecordingObserver {
        fn record(&self, event: TelemetryEvent) {
            if let Ok(mut guard) = self.events.lock() {
                guard.push(event);
            }
        }
    }

    #[tokio::test]
    async fn local_client_roundtrip_over_unix_socket() {
        let dir = PathBuf::from(format!("/tmp/obu-cl-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("create temp dir");
        let sock = dir.join("c.sock");
        let _ = std::fs::remove_file(&sock);
        let listener = UnixListener::bind(&sock).expect("bind unix socket");

        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.expect("accept");
            let mut reader = BufReader::new(stream);
            let req: Request = read_json_line(&mut reader, CONTROL_REQUEST_LIMIT)
                .await
                .expect("read req")
                .expect("req");
            assert!(matches!(req, Request::ListTargets));
            let mut stream = reader.into_inner();
            write_json_line(
                &mut stream,
                &Reply::Status {
                    protocol_version: PROTOCOL_VERSION,
                    targets: Vec::new(),
                },
                CONTROL_PAYLOAD_LIMIT,
            )
            .await
            .expect("write reply");
        });

        let observer = Arc::new(RecordingObserver::default());
        let client = LocalClient::new(sock.clone())
            .expect("create client")
            .with_telemetry_observer(observer.clone());
        let targets = client.list_targets().await.expect("list targets");
        assert!(targets.is_empty());

        {
            let events = observer.events.lock().expect("lock events");
            assert_eq!(events.len(), 1);
            assert_eq!(events[0].event_name, "list_targets");
            assert_eq!(events[0].outcome, TelemetryOutcome::Ok);
            assert_eq!(events[0].refusal_code, None);
        }

        server.await.expect("server join");
        let _ = std::fs::remove_file(&sock);
        let _ = std::fs::remove_dir(&dir);
    }

    #[derive(Default)]
    struct ScopedMockState {
        closed: Vec<(String, String, bool)>,
        close_calls: usize,
        fail_open: bool,
        fail_close: bool,
        hang_first_close: bool,
        close_started_notify: Arc<tokio::sync::Notify>,
        closed_notify: Arc<tokio::sync::Notify>,
    }

    #[derive(Clone, Default)]
    struct ScopedMockClient(Arc<Mutex<ScopedMockState>>);

    impl OxiBrowserUse for ScopedMockClient {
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
                if self.0.lock().expect("lock").fail_open {
                    return Err(ClientError::Refused(Refusal::BrowserUnavailable {
                        reason: "offline".to_owned(),
                    }));
                }
                Ok(OpenedSession {
                    session_id: "scoped-s1".to_owned(),
                    recovery_digest: "c".repeat(64),
                })
            })
        }

        fn close_session<'a>(
            &'a self,
            _target: TargetRef,
            session_id: String,
            recovery_digest: String,
            keep_tabs: bool,
        ) -> ClientFuture<'a, Result<CleanupReport, ClientError>> {
            Box::pin(async move {
                let (call_index, hang_first_close, fail_close, started_notify, closed_notify) = {
                    let mut state = self.0.lock().expect("lock");
                    state.close_calls += 1;
                    (
                        state.close_calls,
                        state.hang_first_close,
                        state.fail_close,
                        Arc::clone(&state.close_started_notify),
                        Arc::clone(&state.closed_notify),
                    )
                };
                started_notify.notify_one();
                if hang_first_close && call_index == 1 {
                    std::future::pending::<()>().await;
                }
                {
                    let mut state = self.0.lock().expect("lock");
                    state
                        .closed
                        .push((session_id.clone(), recovery_digest, keep_tabs));
                }
                closed_notify.notify_one();
                if fail_close {
                    return Err(ClientError::Refused(Refusal::CleanupUnconfirmed {
                        surviving_tabs: 1,
                    }));
                }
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
            _target: TargetRef,
            _reason: String,
        ) -> ClientFuture<'a, Result<RevokeReport, ClientError>> {
            Box::pin(async {
                Ok(RevokeReport {
                    drained_sessions: 0,
                })
            })
        }

        fn attach_owner_tab<'a>(
            &'a self,
            _request: OwnerTabRequest,
            _caller: TaskIdentity,
        ) -> ClientFuture<'a, Result<OwnerTabLease, ClientError>> {
            Box::pin(async { Err(ClientError::Timeout) })
        }

        fn detach_owner_tab<'a>(
            &'a self,
            _target: TargetRef,
            _caller: TaskIdentity,
            _lease_id: String,
            _recovery_digest: String,
            _reason: String,
        ) -> ClientFuture<'a, Result<OwnerTabDetachedReport, ClientError>> {
            Box::pin(async { Err(ClientError::Timeout) })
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
            _request: AuthorizedLoginRequest,
            _caller: TaskIdentity,
        ) -> ClientFuture<'a, Result<AuthorizedLoginReport, ClientError>> {
            Box::pin(async { Err(ClientError::Timeout) })
        }
    }

    #[tokio::test]
    async fn with_session_auto_closes_on_ok_and_err_and_honors_keep_tabs() {
        let target = TargetRef {
            device: "local".to_owned(),
            browser: BrowserChannel::ChromeBeta,
            profile: "Default".to_owned(),
        };
        let caller = TaskIdentity {
            caller_device: "local".to_owned(),
            agent_id: "sdk".to_owned(),
            task_id: "t1".to_owned(),
            scoped_ci_task: false,
        };

        // 1. Normal Ok return closes with keep_tabs = false.
        let client = ScopedMockClient::default();
        let outcome = with_session(
            &client,
            target.clone(),
            caller.clone(),
            "ok-run",
            |session| async move {
                let opened: &OpenedSession = &session;
                assert_eq!(opened.session_id, "scoped-s1");
                assert!(!session.is_keeping_tabs());
                Ok::<_, &'static str>(42usize)
            },
        )
        .await
        .expect("scoped ok");
        assert_eq!(outcome.output, 42);
        assert_eq!(outcome.cleanup.closed_tabs, 1);
        assert_eq!(client.0.lock().expect("lock").close_calls, 1);
        assert_eq!(
            client.0.lock().expect("lock").closed,
            vec![("scoped-s1".to_owned(), "c".repeat(64), false)]
        );

        // 2. Task error still automatically closes with keep_tabs = false.
        let client = ScopedMockClient::default();
        let err = with_session(
            &client,
            target.clone(),
            caller.clone(),
            "err-run",
            |_session| async { Err::<(), &'static str>("boom") },
        )
        .await
        .expect_err("task error");
        assert!(matches!(
            err,
            ScopedSessionError::Task {
                source: "boom",
                close_error: None
            }
        ));
        assert_eq!(client.0.lock().expect("lock").close_calls, 1);
        assert_eq!(
            client.0.lock().expect("lock").closed,
            vec![("scoped-s1".to_owned(), "c".repeat(64), false)]
        );

        // 3. Explicit keep_tabs() closes with keep_tabs = true for intentional handoff.
        let client = ScopedMockClient::default();
        let kept = with_session(
            &client,
            target.clone(),
            caller.clone(),
            "handoff-run",
            |session| async move {
                session.keep_tabs();
                assert!(session.is_keeping_tabs());
                Ok::<_, &'static str>("handed-off")
            },
        )
        .await
        .expect("kept ok");
        assert_eq!(kept.output, "handed-off");
        assert_eq!(kept.cleanup.preserved_tabs, 1);
        assert_eq!(client.0.lock().expect("lock").close_calls, 1);
        assert_eq!(
            client.0.lock().expect("lock").closed,
            vec![("scoped-s1".to_owned(), "c".repeat(64), true)]
        );

        // 4. Unconfirmed close fails closed with ScopedSessionError::Close without double-closing.
        let client = ScopedMockClient::default();
        client.0.lock().expect("lock").fail_close = true;
        let close_err = with_session(
            &client,
            target.clone(),
            caller.clone(),
            "unconfirmed-close",
            |_session| async { Ok::<_, &'static str>(()) },
        )
        .await
        .expect_err("unconfirmed close");
        assert!(matches!(
            close_err,
            ScopedSessionError::Close(ClientError::Refused(Refusal::CleanupUnconfirmed {
                surviving_tabs: 1
            }))
        ));
        assert_eq!(client.0.lock().expect("lock").close_calls, 1);
        assert_eq!(
            client.0.lock().expect("lock").closed,
            vec![("scoped-s1".to_owned(), "c".repeat(64), false)]
        );

        // 5. Open failure returns ScopedSessionError::Open without closing.
        let client = ScopedMockClient::default();
        client.0.lock().expect("lock").fail_open = true;
        let open_err = with_session(&client, target, caller, "open-fail", |_session| async {
            Ok::<_, &'static str>(())
        })
        .await
        .expect_err("open fail");
        assert!(matches!(open_err, ScopedSessionError::Open(_)));
        assert_eq!(client.0.lock().expect("lock").close_calls, 0);
        assert!(client.0.lock().expect("lock").closed.is_empty());
    }

    async fn wait_for_scoped_close(client: &ScopedMockClient) {
        let notify = Arc::clone(&client.0.lock().expect("lock").closed_notify);
        tokio::time::timeout(Duration::from_secs(1), async {
            loop {
                let notified = notify.notified();
                if !client.0.lock().expect("lock").closed.is_empty() {
                    return;
                }
                notified.await;
            }
        })
        .await
        .expect("background close_session should run promptly");
    }

    #[tokio::test]
    async fn with_session_timeout_cancellation_closes_session_in_background() {
        let target = TargetRef {
            device: "local".to_owned(),
            browser: BrowserChannel::ChromeBeta,
            profile: "Default".to_owned(),
        };
        let caller = TaskIdentity {
            caller_device: "local".to_owned(),
            agent_id: "sdk".to_owned(),
            task_id: "t-timeout".to_owned(),
            scoped_ci_task: false,
        };
        let client = ScopedMockClient::default();
        let timed_out = tokio::time::timeout(
            Duration::from_millis(20),
            with_session(
                &client,
                target,
                caller,
                "timeout-cancel",
                |_session| async { std::future::pending::<Result<(), &'static str>>().await },
            ),
        )
        .await;
        assert!(timed_out.is_err());

        wait_for_scoped_close(&client).await;
        assert_eq!(
            client.0.lock().expect("lock").closed,
            vec![("scoped-s1".to_owned(), "c".repeat(64), false)]
        );
    }

    #[tokio::test]
    async fn with_session_select_cancellation_honors_keep_tabs_in_background() {
        let target = TargetRef {
            device: "local".to_owned(),
            browser: BrowserChannel::ChromeBeta,
            profile: "Default".to_owned(),
        };
        let caller = TaskIdentity {
            caller_device: "local".to_owned(),
            agent_id: "sdk".to_owned(),
            task_id: "t-select".to_owned(),
            scoped_ci_task: false,
        };
        let client = ScopedMockClient::default();
        let keep_marked = Arc::new(tokio::sync::Notify::new());
        let keep_marked_task = Arc::clone(&keep_marked);

        let mut cancelled_by_select = false;
        tokio::select! {
            _ = with_session(
                &client,
                target,
                caller,
                "select-cancel-keep-tabs",
                |session| async move {
                    session.keep_tabs();
                    keep_marked_task.notify_one();
                    std::future::pending::<Result<(), &'static str>>().await
                },
            ) => {}
            () = keep_marked.notified() => {
                cancelled_by_select = true;
            }
        }
        assert!(cancelled_by_select);

        wait_for_scoped_close(&client).await;
        assert_eq!(
            client.0.lock().expect("lock").closed,
            vec![("scoped-s1".to_owned(), "c".repeat(64), true)]
        );
    }

    #[tokio::test]
    async fn with_session_panic_unwind_closes_session_in_background() {
        let target = TargetRef {
            device: "local".to_owned(),
            browser: BrowserChannel::ChromeBeta,
            profile: "Default".to_owned(),
        };
        let caller = TaskIdentity {
            caller_device: "local".to_owned(),
            agent_id: "sdk".to_owned(),
            task_id: "t-panic".to_owned(),
            scoped_ci_task: false,
        };

        // 1. Panic inside the awaited task future unwinds and triggers the Drop guard.
        let client = ScopedMockClient::default();
        let task_client = client.clone();
        let task_target = target.clone();
        let task_caller = caller.clone();
        let join_err = tokio::spawn(async move {
            let _res: Result<ScopedSessionOutcome<()>, ScopedSessionError<&'static str>> =
                with_session(
                    &task_client,
                    task_target,
                    task_caller,
                    "async-panic",
                    |_session| async {
                        panic!("simulated async task panic");
                    },
                )
                .await;
        })
        .await
        .expect_err("spawned task must fail on panic");
        assert!(join_err.is_panic());

        wait_for_scoped_close(&client).await;
        assert_eq!(
            client.0.lock().expect("lock").closed,
            vec![("scoped-s1".to_owned(), "c".repeat(64), false)]
        );

        // 2. Synchronous panic inside the closure before returning a future also triggers Drop.
        let sync_client = ScopedMockClient::default();
        let sync_task_client = sync_client.clone();
        let sync_join_err = tokio::spawn(async move {
            let _res: Result<ScopedSessionOutcome<()>, ScopedSessionError<&'static str>> =
                with_session(
                    &sync_task_client,
                    target,
                    caller,
                    "sync-panic",
                    |_session| -> std::future::Pending<Result<(), &'static str>> {
                        panic!("simulated sync closure panic");
                    },
                )
                .await;
        })
        .await
        .expect_err("spawned task must fail on sync panic");
        assert!(sync_join_err.is_panic());

        wait_for_scoped_close(&sync_client).await;
        assert_eq!(
            sync_client.0.lock().expect("lock").closed,
            vec![("scoped-s1".to_owned(), "c".repeat(64), false)]
        );
    }

    #[tokio::test]
    async fn with_session_mid_close_cancellation_triggers_background_drop_guard() {
        let target = TargetRef {
            device: "local".to_owned(),
            browser: BrowserChannel::ChromeBeta,
            profile: "Default".to_owned(),
        };
        let caller = TaskIdentity {
            caller_device: "local".to_owned(),
            agent_id: "sdk".to_owned(),
            task_id: "t-mid-close".to_owned(),
            scoped_ci_task: false,
        };

        // 1. Task returns Ok(()), inline close_session hangs pending, and timeout cancels
        //    with_session mid-close -> SessionCloseGuard::drop spawns background close_session.
        let client = ScopedMockClient::default();
        client.0.lock().expect("lock").hang_first_close = true;
        let timed_out = tokio::time::timeout(
            Duration::from_millis(40),
            with_session(
                &client,
                target.clone(),
                caller.clone(),
                "mid-close-timeout",
                |_session| async { Ok::<_, &'static str>(()) },
            ),
        )
        .await;
        assert!(timed_out.is_err());

        wait_for_scoped_close(&client).await;
        {
            let state = client.0.lock().expect("lock");
            assert_eq!(state.close_calls, 2);
            assert_eq!(
                state.closed,
                vec![("scoped-s1".to_owned(), "c".repeat(64), false)]
            );
        }

        // 2. Mid-close cancellation after keep_tabs() also preserves keep_tabs = true in background.
        let keep_client = ScopedMockClient::default();
        keep_client.0.lock().expect("lock").hang_first_close = true;
        let started = Arc::clone(&keep_client.0.lock().expect("lock").close_started_notify);
        let mut cancelled_mid_close = false;
        tokio::select! {
            _ = with_session(
                &keep_client,
                target,
                caller,
                "mid-close-keep-tabs",
                |session| async move {
                    session.keep_tabs();
                    Ok::<_, &'static str>(())
                },
            ) => {}
            () = started.notified() => {
                cancelled_mid_close = true;
            }
        }
        assert!(cancelled_mid_close);

        wait_for_scoped_close(&keep_client).await;
        {
            let state = keep_client.0.lock().expect("lock");
            assert_eq!(state.close_calls, 2);
            assert_eq!(
                state.closed,
                vec![("scoped-s1".to_owned(), "c".repeat(64), true)]
            );
        }
    }
}
