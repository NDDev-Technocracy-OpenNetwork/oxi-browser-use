//! Per-user daemon: multi-profile registry, session lifecycle, and the private control socket.

use std::collections::{HashMap, HashSet, VecDeque};
use std::fs::File;
use std::future::Future;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{Ordering, compiler_fence};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant, SystemTime};

use oxi_browser_use_contract::{
    AuthorizedLoginCredentialSource, AuthorizedLoginHandoffReason, AuthorizedLoginOutcome,
    AuthorizedLoginReport, AuthorizedLoginRequest, CleanupReport, MAX_ALLOWED_AUTH_ORIGINS,
    MAX_OWNER_TAB_AUDIT_ENTRIES, MAX_SESSIONS_PER_PROFILE, OwnerTabAuditEntry, OwnerTabLease,
    OwnerTabRequest, PROTOCOL_VERSION, Refusal, Reply, Request, RoutineConsentGrant, TargetRef,
    TargetStatus, TaskIdentity, TelemetryMode, validate_credential_id,
};
use oxi_browser_use_transport::{
    CONTROL_PAYLOAD_LIMIT, CONTROL_REQUEST_LIMIT, TransportError, read_json_line,
    read_native_frame, write_json_line,
};
use serde::Serialize;
use serde_json::{Value, json};
use tokio::io::BufReader;
use tokio::net::unix::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{Semaphore, mpsc, watch};
use tokio::task::JoinSet;
use url::Url;

use crate::cdp_relay::{
    CdpEndpoint, RelayEnd, RelayEngine, RelayObserver, RelayOptions, accept_executor, run_relay,
};
use crate::cleanup::{
    CleanupPolicy, CleanupVerdict, Generation, OwnedSession, SessionPhase, verified_cleanup,
};
use crate::config::{HostConfig, LOCAL_DEVICE};
use crate::credential_resolver::{
    CredentialResolverRequest, RESOLVER_PROTOCOL_VERSION, ResolverOutcome, resolve_credential,
};
use crate::diagnostics::{DiagnosticJournal, unix_ms};
use crate::error::{HostError, refusal_code, unavailable};
use crate::handoff::{
    AdmissionPermit, BinaryWatch, HandoffGate, HandoffGuard, HandoffScope, RegistrationKey,
};
use crate::link::{
    OwnerTabAttachParams, OwnerTabDetachReply, ProfileLink, RelayInput, SessionLoginParams,
    wait_for_flag, write_frame,
};
use crate::paths::{HostPaths, bind_private_socket, ensure_private_dir, random_hex};
use crate::security::{check_navigation_url, generate_session_token};
use crate::telemetry::{MetadataEvent, MetadataSink, TelemetryGate};
use crate::wire::{
    CloseReason, ExtensionMessage, HandoffKind, Hello, HostMessage, HostReply, HostRequest,
    OwnerHandoffState, OwnerReviewGroup, SessionSummary, TabEventKind, TabInfo, UpdateState,
};

const HOST_VERSION: &str = env!("CARGO_PKG_VERSION");
const MAX_CONNECTIONS: usize = 256;
const MAX_PROFILES: usize = 64;
const MAX_EXECUTOR_CONNECTIONS: usize = 4;
const MAX_LABEL_CHARS: usize = 64;
const MAX_OWNER_HANDOFF: Duration = Duration::from_secs(3600);
/// Browser events buffered for a slow executor before its session is ended.
const RELAY_QUEUE: usize = 8192;

/// Tunable daemon timing. Defaults suit production; tests shorten them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DaemonTiming {
    /// How long the extension may take to answer a control message.
    pub reply_timeout: Duration,
    /// Cleanup retry behavior.
    pub cleanup: CleanupPolicy,
    /// Interval of idle, retention, and binary checks.
    pub sweep_interval: Duration,
    /// Interval of keepalive pings.
    pub ping_interval: Duration,
    /// How long a drained profile may take to reconnect after an update.
    pub reconnect_timeout: Duration,
    /// How long shutdown waits for verified cleanup.
    pub shutdown_timeout: Duration,
    /// Bounded grace window after a graceful (`1000`) executor disconnect on a multi-command session.
    pub post_disconnect_grace: Duration,
    /// Bounded timeout for a newly opened session that no executor ever connects to.
    pub unclaimed_timeout: Duration,
}

impl Default for DaemonTiming {
    fn default() -> Self {
        Self {
            reply_timeout: Duration::from_secs(5),
            cleanup: CleanupPolicy::default(),
            sweep_interval: Duration::from_secs(5),
            ping_interval: Duration::from_secs(20),
            reconnect_timeout: Duration::from_secs(60),
            shutdown_timeout: Duration::from_secs(15),
            post_disconnect_grace: Duration::from_secs(15),
            unclaimed_timeout: Duration::from_secs(60),
        }
    }
}

/// Everything a daemon needs to start.
#[derive(Debug, Clone)]
pub struct DaemonOptions {
    /// Directory layout.
    pub paths: HostPaths,
    /// Device name and settings.
    pub config: HostConfig,
    /// Timing.
    pub timing: DaemonTiming,
    /// Binary to watch for replacement.
    pub binary: Option<PathBuf>,
    /// Embedder hook for operational metadata.
    pub metadata: MetadataSink,
}

impl DaemonOptions {
    /// Options with default timing and no watched binary.
    #[must_use]
    pub fn new(paths: HostPaths, config: HostConfig) -> Self {
        Self {
            paths,
            config,
            timing: DaemonTiming::default(),
            binary: None,
            metadata: MetadataSink::default(),
        }
    }
}

/// Why the daemon stopped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DaemonExit {
    /// Requested shutdown.
    Shutdown,
    /// Drained for a restart into the binary on disk.
    Restart,
}

/// Bound daemon, ready to run.
#[derive(Debug)]
pub struct Daemon {
    inner: Arc<Inner>,
    listener: UnixListener,
    owner_uid: u32,
    restart: watch::Receiver<bool>,
    _lock: File,
}

impl Daemon {
    /// Take the single-daemon lock and bind the control socket.
    pub fn bind(options: DaemonOptions) -> Result<Self, HostError> {
        let runtime_dir = &options.paths.runtime_dir;
        ensure_private_dir(runtime_dir)?;
        let lock = acquire_lock(&options.paths.daemon_lock())?;
        let sessions_dir = runtime_dir.join("s");
        // Holding the lock proves that any leftover session sockets are stale.
        match std::fs::remove_dir_all(&sessions_dir) {
            Err(err) if err.kind() != std::io::ErrorKind::NotFound => {
                return Err(HostError::io("remove", &sessions_dir, err));
            }
            _ => {}
        }
        ensure_private_dir(&sessions_dir)?;
        let socket = options.paths.daemon_socket();
        let listener = bind_private_socket(&socket)?;
        let owner_uid = std::fs::symlink_metadata(&socket)
            .map_err(|err| HostError::io("inspect", &socket, err))?
            .uid();

        let settings = &options.config.settings;
        let gate = Arc::new(TelemetryGate::new(settings.telemetry_mode));
        let journal = DiagnosticJournal::new(
            options.paths.diagnostics_dir(),
            settings.retention,
            settings.protected_domains.clone(),
            Arc::clone(&gate),
        )?;
        let binary = options
            .binary
            .as_deref()
            .map(|path| BinaryWatch::new(path).map_err(|err| HostError::io("inspect", path, err)))
            .transpose()?;
        let restart = watch::Sender::new(false);
        let restart_rx = restart.subscribe();
        Ok(Self {
            inner: Arc::new(Inner {
                options,
                gate,
                journal,
                binary,
                handoff: Arc::default(),
                profiles: Mutex::default(),
                sessions: Mutex::default(),
                restart,
            }),
            listener,
            owner_uid,
            restart: restart_rx,
            _lock: lock,
        })
    }

    /// Serve until `shutdown` resolves or a restart handoff completes.
    pub async fn run(mut self, shutdown: impl Future<Output = ()>) -> DaemonExit {
        let mut tasks = JoinSet::new();
        tasks.spawn(Arc::clone(&self.inner).sweep());
        let permits = Arc::new(Semaphore::new(MAX_CONNECTIONS));
        tokio::pin!(shutdown);
        let exit = loop {
            tokio::select! {
                () = &mut shutdown => break DaemonExit::Shutdown,
                () = wait_for_flag(&mut self.restart) => break DaemonExit::Restart,
                Some(_) = tasks.join_next() => {}
                accepted = self.listener.accept() => match accepted {
                    Ok((stream, _)) => {
                        let same_user = stream
                            .peer_cred()
                            .is_ok_and(|peer| peer.uid() == self.owner_uid);
                        let Ok(permit) = Arc::clone(&permits).try_acquire_owned() else {
                            tracing::warn!("connection limit reached");
                            continue;
                        };
                        if same_user {
                            let inner = Arc::clone(&self.inner);
                            tasks.spawn(async move {
                                if let Err(err) = inner.serve_connection(stream).await {
                                    tracing::debug!(%err, "control connection ended");
                                }
                                drop(permit);
                            });
                        }
                    }
                    Err(err) => {
                        // Usually descriptor exhaustion; avoid a busy loop until some are freed.
                        tracing::warn!(%err, "accept failed");
                        tokio::time::sleep(Duration::from_millis(100)).await;
                    }
                },
            }
        };
        // Refuse new sessions, then close the existing ones while links are still served.
        self.inner.handoff.shut();
        let _ = std::fs::remove_file(self.inner.options.paths.daemon_socket());
        let closing = self.inner.close_all(CloseReason::Cancel);
        if tokio::time::timeout(self.inner.options.timing.shutdown_timeout, closing)
            .await
            .is_err()
        {
            tracing::warn!("shutdown left sessions without confirmed cleanup");
        }
        tasks.shutdown().await;
        exit
    }
}

fn acquire_lock(path: &Path) -> Result<File, HostError> {
    let file = File::options()
        .create(true)
        .truncate(false)
        .write(true)
        .mode(0o600)
        .open(path)
        .map_err(|err| HostError::io("open lock", path, err))?;
    match file.try_lock() {
        Ok(()) => Ok(file),
        Err(std::fs::TryLockError::WouldBlock) => Err(HostError::Invalid(
            "another daemon is already running".into(),
        )),
        Err(std::fs::TryLockError::Error(err)) => Err(HostError::io("lock", path, err)),
    }
}

/// Known browser profile. It stays listed after a disconnect.
#[derive(Debug)]
struct Profile {
    link: Option<Arc<ProfileLink>>,
    extension_version: String,
    owner_review: Vec<OwnerReviewGroup>,
    /// Keeps admission closed until an updated extension is back.
    update: Option<HandoffGuard>,
    /// Bounded metadata-only audit log of task-scoped owner-tab borrows.
    owner_tab_audit: VecDeque<OwnerTabAuditEntry>,
}

/// Active lease metadata for a task-scoped borrowed owner tab (`owner_borrowed`).
#[derive(Debug, Clone)]
struct BorrowedLease {
    lease_id: String,
    tab_id: i64,
    allowed_origin: String,
    expires_at: Instant,
}

#[derive(Debug, Default)]
struct SessionLifecycle {
    had_executor: bool,
    executor_disconnected_at: Option<Instant>,
    handoff_in_progress: usize,
}

struct OwnerHandoffGuard<'a>(&'a SessionEntry);

impl Drop for OwnerHandoffGuard<'_> {
    fn drop(&mut self) {
        self.0.touch();
        let mut lifecycle = lock(&self.0.lifecycle);
        lifecycle.handoff_in_progress = lifecycle.handoff_in_progress.saturating_sub(1);
        if lifecycle.executor_disconnected_at.is_some() && !self.0.endpoint.is_bound() {
            lifecycle.executor_disconnected_at = Some(Instant::now());
        }
    }
}

#[derive(Debug, Default)]
struct LoginBarrier {
    blind_login_active: bool,
    // A resolver refusal has no browser UI to dismiss. Only another authorized
    // login can replace this hold with a verified result or a browser handoff.
    resolver_handoff: bool,
    pending_login_handoff_tabs: HashSet<i64>,
}

impl LoginBarrier {
    fn awaiting_handoff(&self) -> bool {
        self.resolver_handoff || !self.pending_login_handoff_tabs.is_empty()
    }
}

struct BlindLoginGuard<'a> {
    entry: &'a SessionEntry,
    _handoff: OwnerHandoffGuard<'a>,
}

impl Drop for BlindLoginGuard<'_> {
    fn drop(&mut self) {
        lock(&self.entry.login_barrier).blind_login_active = false;
    }
}

#[derive(Debug)]
struct SessionEntry {
    id: String,
    key: RegistrationKey,
    label: String,
    caller: TaskIdentity,
    endpoint: Arc<CdpEndpoint>,
    socket: PathBuf,
    ledger: Mutex<OwnedSession>,
    relay: Mutex<Option<mpsc::Sender<RelayInput>>>,
    last_activity: Mutex<Instant>,
    lifecycle: Mutex<SessionLifecycle>,
    permit: Mutex<Option<AdmissionPermit>>,
    stop: watch::Sender<bool>,
    /// Serializes cleanups and keeps the confirmed result for concurrent callers.
    cleanup: tokio::sync::Mutex<Option<CleanupReport>>,
    /// Present strictly for `owner_borrowed` leases (detach-only, never closed).
    borrowed: Mutex<Option<BorrowedLease>>,
    /// Cached detach confirmation for idempotent concurrent detaches.
    detached: Mutex<Option<OwnerTabDetachReply>>,
    /// Full-lifecycle secret isolation barrier for authorized native-autofill login.
    login_barrier: Mutex<LoginBarrier>,
}

impl SessionEntry {
    fn touch(&self) {
        *lock(&self.last_activity) = Instant::now();
    }

    fn idle(&self) -> Duration {
        lock(&self.last_activity).elapsed()
    }

    fn is_borrowed(&self) -> bool {
        lock(&self.borrowed).is_some()
    }

    fn executor_connected(&self) {
        self.touch();
        let mut lifecycle = lock(&self.lifecycle);
        lifecycle.had_executor = true;
        lifecycle.executor_disconnected_at = None;
    }

    fn executor_disconnected_gracefully(&self) {
        let mut lifecycle = lock(&self.lifecycle);
        if !self.endpoint.is_bound() {
            lifecycle.executor_disconnected_at = Some(Instant::now());
        }
    }

    fn lifecycle_snapshot(&self) -> (bool, Option<Instant>, usize) {
        let lifecycle = lock(&self.lifecycle);
        (
            lifecycle.had_executor,
            lifecycle.executor_disconnected_at,
            lifecycle.handoff_in_progress,
        )
    }

    fn begin_handoff(&self) -> OwnerHandoffGuard<'_> {
        self.touch();
        lock(&self.lifecycle).handoff_in_progress += 1;
        OwnerHandoffGuard(self)
    }

    fn begin_blind_login(&self) -> Result<BlindLoginGuard<'_>, Refusal> {
        {
            let mut barrier = lock(&self.login_barrier);
            if barrier.blind_login_active {
                return Err(Refusal::HandoffInProgress);
            }
            barrier.blind_login_active = true;
        }
        let handoff = self.begin_handoff();
        Ok(BlindLoginGuard {
            entry: self,
            _handoff: handoff,
        })
    }

    fn is_blind_login_active(&self) -> bool {
        lock(&self.login_barrier).blind_login_active
    }

    fn hold_for_resolver(&self, requested: Option<i64>) -> Result<i64, Refusal> {
        // Recheck ownership after the asynchronous lookup. Never substitute a
        // different tab if the requested one disappeared.
        let ledger = lock(&self.ledger);
        if ledger.phase != SessionPhase::Active {
            return Err(unavailable("session_not_active"));
        }
        let tab = ledger
            .owned_tabs()
            .find(|tab| tab.tab_id > 0 && requested.is_none_or(|id| id == tab.tab_id))
            .ok_or_else(|| unavailable("no_owned_login_tab"))?;
        lock(&self.login_barrier).resolver_handoff = true;
        Ok(tab.tab_id)
    }

    fn is_cdp_event_blocked(&self, _tab_id: i64) -> bool {
        let barrier = lock(&self.login_barrier);
        barrier.blind_login_active || barrier.awaiting_handoff()
    }

    fn cdp_barrier(&self, _tab_id: Option<i64>) -> Option<Refusal> {
        let barrier = lock(&self.login_barrier);
        if barrier.blind_login_active {
            return Some(Refusal::UnauthorizedCaller {
                reason: "session is in secret-isolated authorized login".to_owned(),
            });
        }
        if barrier.awaiting_handoff() {
            return Some(Refusal::UnauthorizedCaller {
                reason: "session is awaiting owner login handoff".to_owned(),
            });
        }
        None
    }
}

struct Inner {
    options: DaemonOptions,
    gate: Arc<TelemetryGate>,
    journal: DiagnosticJournal,
    binary: Option<BinaryWatch>,
    handoff: Arc<HandoffGate>,
    profiles: Mutex<HashMap<RegistrationKey, Profile>>,
    sessions: Mutex<HashMap<String, Arc<SessionEntry>>>,
    restart: watch::Sender<bool>,
}

impl std::fmt::Debug for Inner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Inner").finish_non_exhaustive()
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Identity, link, and outbound queue of a freshly registered profile.
type Registration = (RegistrationKey, Arc<ProfileLink>, mpsc::Receiver<Vec<u8>>);

/// Reply of either protocol layer.
#[derive(Debug, Serialize)]
#[serde(untagged)]
enum AnyReply {
    Contract(Reply),
    Host(HostReply),
}

impl From<Refusal> for AnyReply {
    fn from(refusal: Refusal) -> Self {
        Self::Contract(Reply::Refused(refusal))
    }
}

/// Splits a qualified profile selector `profile#install_id`.
fn split_selector(profile: &str) -> (&str, Option<&str>) {
    match profile.split_once('#') {
        Some((profile, install_id)) => (profile, Some(install_id)),
        None => (profile, None),
    }
}

impl Inner {
    async fn serve_connection(self: Arc<Self>, stream: UnixStream) -> Result<(), HostError> {
        let (read, mut write) = stream.into_split();
        let mut reader = BufReader::new(read);
        loop {
            let request = match read_json_line::<_, Value>(&mut reader, CONTROL_REQUEST_LIMIT).await
            {
                Ok(Some(request)) => request,
                Ok(None) => return Ok(()),
                Err(err @ (TransportError::Codec(_) | TransportError::FrameTooLarge { .. })) => {
                    let refusal = Refusal::InvalidConfiguration {
                        detail: err.to_string(),
                    };
                    let reply = AnyReply::from(refusal);
                    write_json_line(&mut write, &reply, CONTROL_PAYLOAD_LIMIT).await?;
                    return Ok(());
                }
                Err(err) => return Err(err.into()),
            };
            if let Ok(request) = serde_json::from_value::<Request>(request.clone()) {
                let opened = matches!(request, Request::OpenSession { .. });
                let attached = matches!(request, Request::AttachOwnerTab { .. });
                let reply = self.contract_request(request).await;
                let sent = write_json_line(&mut write, &reply, CONTROL_PAYLOAD_LIMIT).await;
                if let (true, Err(_), Reply::SessionOpened { session_id, .. }) =
                    (opened, &sent, &reply)
                {
                    // The caller gave up before it learned about its session.
                    if let Some(entry) = self.session(session_id) {
                        let _ = self.close_session(&entry, CloseReason::Cancel, false).await;
                    }
                }
                if let (true, Err(_), Reply::OwnerTabAttached(lease)) = (attached, &sent, &reply) {
                    // Detach-only if the caller vanished before receiving the lease.
                    if let Some(entry) = self.session(&lease.session_id) {
                        let _ = self.detach_borrowed_session(&entry, "cancel").await;
                    }
                }
                sent?;
                continue;
            }
            match serde_json::from_value::<HostRequest>(request) {
                Ok(HostRequest::Register {
                    extension_id,
                    hello,
                }) => return self.serve_bridge(reader, write, &extension_id, hello).await,
                Ok(request) => {
                    let (reply, restart) = match self.host_request(request).await {
                        Ok(outcome) => outcome,
                        Err(refusal) => (refusal.into(), None),
                    };
                    write_json_line(&mut write, &reply, CONTROL_PAYLOAD_LIMIT).await?;
                    if let Some(guard) = restart {
                        self.finish_restart(guard);
                    }
                }
                Err(_) => {
                    let reply = AnyReply::from(Refusal::InvalidConfiguration {
                        detail: "unknown or malformed request".to_owned(),
                    });
                    write_json_line(&mut write, &reply, CONTROL_PAYLOAD_LIMIT).await?;
                }
            }
        }
    }

    async fn contract_request(self: &Arc<Self>, request: Request) -> Reply {
        let result = match request {
            Request::Status { target } => self.statuses(target.as_ref()),
            Request::ListTargets => self.statuses(None),
            Request::OpenSession {
                target,
                caller,
                session_label,
            } => self.open_session(&target, caller, &session_label).await,
            Request::CloseSession {
                target,
                session_id,
                recovery_digest,
                keep_tabs,
            } => {
                self.close_owned(&target, &session_id, &recovery_digest, keep_tabs)
                    .await
            }
            Request::Revoke { target, reason: _ } => self.revoke(&target).await,
            Request::AttachOwnerTab { request, caller } => {
                self.attach_owner_tab(request, caller).await
            }
            Request::DetachOwnerTab {
                target,
                caller,
                lease_id,
                recovery_digest,
                reason,
            } => {
                self.detach_owner_tab(&target, &caller, &lease_id, &recovery_digest, &reason)
                    .await
            }
            Request::OwnerTabAudit {
                target,
                caller,
                limit,
            } => self.owner_tab_audit(&target, &caller, limit).await,
            Request::SessionLogin { request, caller } => self.session_login(request, caller).await,
        };
        result.unwrap_or_else(Reply::Refused)
    }

    async fn host_request(
        self: &Arc<Self>,
        request: HostRequest,
    ) -> Result<(AnyReply, Option<HandoffGuard>), Refusal> {
        let reply = match request {
            HostRequest::Register { .. } => {
                return Err(Refusal::InvalidConfiguration {
                    detail: "registration needs its own connection".to_owned(),
                });
            }
            HostRequest::DaemonInfo => HostReply::DaemonInfo {
                version: HOST_VERSION.to_owned(),
                protocol_version: PROTOCOL_VERSION,
                pid: std::process::id(),
                telemetry_mode: self.gate.mode(),
                sessions: lock(&self.sessions).len(),
                binary_replaced: self.binary.as_ref().is_some_and(BinaryWatch::replaced),
            },
            HostRequest::ListSessions => {
                let entries: Vec<_> = lock(&self.sessions).values().cloned().collect();
                let mut sessions: Vec<_> =
                    entries.iter().map(|entry| self.summary(entry)).collect();
                sessions.sort_by(|a, b| a.session_id.cmp(&b.session_id));
                HostReply::Sessions { sessions }
            }
            HostRequest::SessionOwnership { session_id } => {
                let entry = self
                    .session(&session_id)
                    .ok_or_else(|| unavailable("session_not_found"))?;
                let session = Box::new(self.summary(&entry));
                let owner_review = lock(&self.profiles)
                    .get(&entry.key)
                    .map(|profile| profile.owner_review.clone())
                    .unwrap_or_default();
                let ledger = lock(&entry.ledger);
                HostReply::Ownership {
                    session,
                    owned_tab_ids: ledger.owned_tabs().map(|tab| tab.tab_id).collect(),
                    user_tab_ids: ledger.shared_tabs().map(|tab| tab.tab_id).collect(),
                    owner_review,
                }
            }
            HostRequest::CdpEndpoint {
                session_id,
                recovery_digest,
            } => {
                let entry = self.proven_session(&session_id, &recovery_digest)?;
                if lock(&entry.ledger).phase != SessionPhase::Active {
                    return Err(unavailable("session_not_active"));
                }
                entry.touch();
                HostReply::CdpEndpoint {
                    socket_path: entry.socket.display().to_string(),
                    path: entry.endpoint.path().to_owned(),
                }
            }
            HostRequest::ReclaimSession {
                target,
                session_id,
                recovery_digest,
            } => {
                let report = self.reclaim(&target, &session_id, &recovery_digest).await?;
                return Ok((AnyReply::Contract(Reply::SessionClosed(report)), None));
            }
            HostRequest::OwnerHandoff {
                session_id,
                recovery_digest,
                tab_id,
                message,
                timeout_ms,
            } => {
                let entry = self.proven_session(&session_id, &recovery_digest)?;
                let link = self
                    .link(&entry.key)
                    .ok_or_else(|| unavailable("extension_disconnected"))?;
                let timeout = Duration::from_millis(u64::from(timeout_ms)).min(MAX_OWNER_HANDOFF);
                let _handoff_guard = entry.begin_handoff();
                let waiting = link.owner_handoff(&session_id, tab_id, message, timeout);
                tokio::pin!(waiting);
                // Waiting for a person is not idleness of the session.
                let mut keep_alive = tokio::time::interval(Duration::from_secs(1));
                let state = loop {
                    tokio::select! {
                        state = &mut waiting => break state?,
                        _ = keep_alive.tick() => entry.touch(),
                    }
                };
                HostReply::OwnerHandoff { state }
            }
            HostRequest::UpdateHandoff {
                kind,
                target,
                drain_timeout_ms,
            } => {
                let drain = Duration::from_millis(u64::from(drain_timeout_ms));
                let scope = match (kind, &target) {
                    (HandoffKind::Restart, _) => HandoffScope::Host,
                    (_, Some(target)) => HandoffScope::Profile(self.resolve(target)?),
                    (_, None) => {
                        return Err(Refusal::InvalidConfiguration {
                            detail: "profile handoff requires a target".to_owned(),
                        });
                    }
                };
                let guard = self.handoff.begin(scope.clone(), drain).await?;
                let reply = AnyReply::Host(HostReply::HandoffReady { kind });
                return Ok(match scope {
                    HandoffScope::Host => (reply, Some(guard)),
                    HandoffScope::Profile(key) => {
                        self.hold_until_reconnect(&key, guard);
                        (reply, None)
                    }
                });
            }
            HostRequest::SetTelemetryMode { mode } => {
                self.set_telemetry_mode(mode).await;
                HostReply::TelemetryMode { mode }
            }
        };
        Ok((AnyReply::Host(reply), None))
    }

    // --- Registry -------------------------------------------------------------------------

    async fn serve_bridge(
        self: Arc<Self>,
        mut reader: BufReader<OwnedReadHalf>,
        mut write: OwnedWriteHalf,
        extension_id: &str,
        hello: Hello,
    ) -> Result<(), HostError> {
        let (key, link, queue) = match self.register(&hello) {
            Ok(registered) => registered,
            Err(refusal) => {
                let reply = AnyReply::from(refusal);
                write_json_line(&mut write, &reply, CONTROL_PAYLOAD_LIMIT).await?;
                return Ok(());
            }
        };
        tracing::info!(profile = %key.profile, extension_id, "profile connected");
        let settings = &self.options.config.settings;
        let reconcile_orphan_sessions =
            self.compute_orphan_sessions(&key, hello.active_session_ids.as_deref());
        let serving = async {
            write_json_line(&mut write, &HostReply::Registered, CONTROL_PAYLOAD_LIMIT).await?;
            link.send(&HostMessage::HelloAck {
                protocol_version: PROTOCOL_VERSION,
                enabled: true,
                telemetry_mode: self.gate.mode(),
                protected_domains: settings.protected_domains.clone(),
                reconcile_orphan_sessions,
            })
            .await?;
            tokio::select! {
                result = self.read_bridge(&mut reader, &key, &link) => result,
                result = write_bridge(&mut write, queue) => result,
                result = self.keep_link_alive(&link) => result,
                () = link.wait_closed() => Ok(()),
                // Sessions of the previous connection are settled while this one is served.
                () = async {
                    self.reconcile(&key).await;
                    std::future::pending::<()>().await;
                } => Ok(()),
            }
        };
        let result: Result<(), HostError> = serving.await;
        self.unregister(&key, &link);
        result
    }

    fn register(&self, hello: &Hello) -> Result<Registration, Refusal> {
        if hello.protocol_version != PROTOCOL_VERSION {
            return Err(unavailable("protocol_version_mismatch"));
        }
        let key = RegistrationKey {
            browser: hello.validate()?,
            profile: hello.profile_key.clone(),
            install_id: hello.install_id.clone(),
        };
        let (link, queue) = ProfileLink::new(self.options.timing.reply_timeout);
        let link = Arc::new(link);
        let previous = {
            let mut profiles = lock(&self.profiles);
            if profiles.len() >= MAX_PROFILES && !profiles.contains_key(&key) {
                profiles.retain(|_, profile| profile.link.is_some());
                if profiles.len() >= MAX_PROFILES {
                    return Err(unavailable("profile_limit_reached"));
                }
            }
            let profile = profiles.entry(key.clone()).or_insert_with(|| Profile {
                link: None,
                extension_version: String::new(),
                owner_review: Vec::new(),
                update: None,
                owner_tab_audit: VecDeque::new(),
            });
            profile
                .extension_version
                .clone_from(&hello.extension_version);
            // The updated extension is back, so its handoff is complete.
            profile.update = None;
            profile.link.replace(Arc::clone(&link))
        };
        if let Some(previous) = previous {
            previous.close();
        }
        self.suspend_sessions(&key);
        Ok((key, link, queue))
    }

    fn unregister(&self, key: &RegistrationKey, link: &Arc<ProfileLink>) {
        link.close();
        let was_current = {
            let mut profiles = lock(&self.profiles);
            match profiles.get_mut(key) {
                Some(profile)
                    if profile
                        .link
                        .as_ref()
                        .is_some_and(|own| Arc::ptr_eq(own, link)) =>
                {
                    profile.link = None;
                    true
                }
                _ => false,
            }
        };
        if was_current {
            self.suspend_sessions(key);
        }
    }

    /// Stop sessions whose browser connection is gone. Agent tabs are verified on reconnect;
    /// borrowed owner tabs sever their CDP socket immediately while keeping detach unconfirmed
    /// and retryable until the extension explicitly confirms detachment.
    fn suspend_sessions(&self, key: &RegistrationKey) {
        for entry in self.sessions_of(key) {
            if entry.is_borrowed() {
                lock(&entry.ledger).phase = SessionPhase::Closing;
                entry.stop.send_replace(true);
                lock(&entry.permit).take();
                remove_session_dir(&entry.socket);
                continue;
            }
            lock(&entry.ledger).phase = SessionPhase::CleanupPending;
            entry.stop.send_replace(true);
            // An unreachable browser must not block updates of the host forever.
            lock(&entry.permit).take();
        }
    }

    fn compute_orphan_sessions(
        &self,
        key: &RegistrationKey,
        reported: Option<&[String]>,
    ) -> Option<Vec<String>> {
        // Mixed-version fail-closed safety: `None` means a legacy extension omitted the field;
        // never treat absence as an authoritative empty active set.
        let reported = reported?;
        let sessions = lock(&self.sessions);
        let mut seen = HashSet::new();
        let mut orphans = Vec::new();
        for session_id in reported {
            if session_id.is_empty() || !seen.insert(session_id.as_str()) {
                continue;
            }
            let known = sessions
                .get(session_id)
                .is_some_and(|entry| entry.key == *key);
            if !known {
                orphans.push(session_id.clone());
            }
        }
        Some(orphans)
    }

    async fn reconcile(self: &Arc<Self>, key: &RegistrationKey) {
        for entry in self.sessions_of(key) {
            let pending = lock(&entry.ledger).phase == SessionPhase::CleanupPending;
            if pending {
                // A failure stays pending and is retried by the sweep.
                let _ = self.close_session(&entry, CloseReason::Crash, false).await;
            }
        }
    }

    async fn read_bridge(
        self: &Arc<Self>,
        reader: &mut BufReader<OwnedReadHalf>,
        key: &RegistrationKey,
        link: &Arc<ProfileLink>,
    ) -> Result<(), HostError> {
        loop {
            let frame = match read_native_frame(reader).await {
                Ok(Some(frame)) => frame,
                Ok(None) => return Ok(()),
                Err(TransportError::FrameTooLarge { actual, limit })
                    if limit == oxi_browser_use_transport::NATIVE_FROM_EXTENSION_LIMIT =>
                {
                    tracing::warn!(actual, "dropped oversized frame");
                    continue;
                }
                Err(err) => return Err(err.into()),
            };
            match serde_json::from_slice::<ExtensionMessage>(&frame) {
                Ok(message) => {
                    if let Some(message) = link.dispatch(message) {
                        self.extension_event(key, message);
                    }
                }
                Err(err) => {
                    tracing::warn!(category = ?err.classify(), "malformed extension message")
                }
            }
        }
    }

    async fn keep_link_alive(&self, link: &ProfileLink) -> Result<(), HostError> {
        let mut interval = tokio::time::interval(self.options.timing.ping_interval);
        loop {
            interval.tick().await;
            let ts_ms = crate::diagnostics::unix_ms(SystemTime::now());
            link.send(&HostMessage::Ping { ts_ms }).await?;
        }
    }

    fn extension_event(self: &Arc<Self>, key: &RegistrationKey, message: ExtensionMessage) {
        let owned = |session_id: &str| self.session(session_id).filter(|entry| entry.key == *key);
        match message {
            ExtensionMessage::CdpEvent {
                session_id,
                tab_id,
                cdp_session_id,
                method,
                params,
            } => {
                if let Some(entry) = owned(&session_id) {
                    if entry.is_cdp_event_blocked(tab_id) {
                        return;
                    }
                    let input = RelayInput::Event {
                        tab_id,
                        child: cdp_session_id,
                        method,
                        params,
                    };
                    self.relay_input(&entry, input);
                }
            }
            ExtensionMessage::TabEvent {
                session_id,
                event,
                tab,
            } => {
                if let Some(entry) = owned(&session_id) {
                    {
                        let mut ledger = lock(&entry.ledger);
                        match event {
                            TabEventKind::Created => ledger.record_owned(tab.clone()),
                            TabEventKind::Updated => ledger.update(tab.clone()),
                            TabEventKind::Removed => {
                                ledger.forget(tab.tab_id);
                                lock(&entry.login_barrier)
                                    .pending_login_handoff_tabs
                                    .remove(&tab.tab_id);
                            }
                        }
                    }
                    if entry.is_blind_login_active() {
                        return;
                    }
                    let input = RelayInput::Tab {
                        event,
                        tab,
                        shared: false,
                    };
                    self.relay_input(&entry, input);
                }
            }
            ExtensionMessage::HandoffState {
                session_id,
                tab_id,
                state,
            } => {
                let Some(entry) = owned(&session_id) else {
                    return;
                };
                let tab = TabInfo {
                    tab_id,
                    ..TabInfo::default()
                };
                let event = match state {
                    OwnerHandoffState::Granted => {
                        lock(&entry.ledger).record_shared(tab.clone());
                        TabEventKind::Created
                    }
                    OwnerHandoffState::Revoked => {
                        lock(&entry.ledger).forget(tab_id);
                        TabEventKind::Removed
                    }
                    OwnerHandoffState::UserDone => {
                        lock(&entry.login_barrier)
                            .pending_login_handoff_tabs
                            .remove(&tab_id);
                        return;
                    }
                };
                let input = RelayInput::Tab {
                    event,
                    tab,
                    shared: true,
                };
                self.relay_input(&entry, input);
            }
            ExtensionMessage::UpdateStatus { state, .. } => match state {
                UpdateState::Pending => {
                    let inner = Arc::clone(self);
                    let key = key.clone();
                    tokio::spawn(async move { inner.drain_for_update(key).await });
                }
                UpdateState::Ready => {
                    if let Some(profile) = lock(&self.profiles).get_mut(key) {
                        profile.update = None;
                    }
                }
            },
            ExtensionMessage::SettingsUpdate { telemetry_mode } => {
                let inner = Arc::clone(self);
                tokio::spawn(async move { inner.set_telemetry_mode(telemetry_mode).await });
            }
            ExtensionMessage::OwnerTabDetached {
                lease_id,
                session_id,
                tab_id,
                tab_preserved,
                reason,
                error: None,
            } => {
                let inner = Arc::clone(self);
                let key = key.clone();
                tokio::spawn(async move {
                    inner.handle_unsolicited_owner_tab_detach(
                        &key,
                        OwnerTabDetachReply {
                            lease_id,
                            session_id,
                            tab_id,
                            tab_preserved,
                            reason,
                        },
                    );
                });
            }
            _ => {}
        }
    }

    fn relay_input(self: &Arc<Self>, entry: &Arc<SessionEntry>, input: RelayInput) {
        let overflow = lock(&entry.relay).as_ref().is_some_and(|relay| {
            matches!(
                relay.try_send(input),
                Err(mpsc::error::TrySendError::Full(_))
            )
        });
        if overflow {
            // Dropping single events would desynchronize the executor silently.
            tracing::warn!(session_id = %entry.id, "executor too slow, ending session");
            lock(&entry.relay).take();
            self.spawn_close(entry, CloseReason::Crash);
        }
    }

    // --- Updates --------------------------------------------------------------------------

    /// Wait for sessions of a profile to finish, then keep admission closed until it is back.
    async fn drain_for_update(self: Arc<Self>, key: RegistrationKey) {
        let idle = Duration::from_millis(u64::from(self.options.config.settings.idle_timeout_ms));
        let scope = HandoffScope::Profile(key.clone());
        // Idle sessions are gone after this time; busy ones keep the old version.
        match self.handoff.begin(scope, idle * 2).await {
            Ok(guard) => self.hold_until_reconnect(&key, guard),
            Err(refusal) => tracing::info!(%refusal, "extension update postponed"),
        }
    }

    fn hold_until_reconnect(self: &Arc<Self>, key: &RegistrationKey, guard: HandoffGuard) {
        if let Some(profile) = lock(&self.profiles).get_mut(key) {
            profile.update = Some(guard);
        }
        let inner = Arc::clone(self);
        let key = key.clone();
        tokio::spawn(async move {
            tokio::time::sleep(inner.options.timing.reconnect_timeout).await;
            if let Some(profile) = lock(&inner.profiles).get_mut(&key) {
                profile.update = None;
            }
        });
    }

    fn finish_restart(&self, guard: HandoffGuard) {
        self.handoff.shut();
        drop(guard);
        self.restart.send_replace(true);
    }

    async fn set_telemetry_mode(&self, mode: TelemetryMode) {
        self.journal.set_mode(mode);
        let links: Vec<_> = lock(&self.profiles)
            .values()
            .filter_map(|profile| profile.link.clone())
            .collect();
        for link in links {
            // A disconnected profile receives the mode in its next `hello_ack`.
            let _ = link
                .send(&HostMessage::PolicyUpdate {
                    enabled: true,
                    telemetry_mode: mode,
                    protected_domains: self.options.config.settings.protected_domains.clone(),
                })
                .await;
        }
    }

    // --- Targets --------------------------------------------------------------------------

    fn resolve(&self, target: &TargetRef) -> Result<RegistrationKey, Refusal> {
        if target.device != LOCAL_DEVICE && target.device != self.options.config.device {
            return Err(unavailable("unknown_device"));
        }
        let (name, install_id) = split_selector(&target.profile);
        let profiles = lock(&self.profiles);
        let candidates: Vec<_> = profiles
            .iter()
            .filter(|(key, _)| {
                key.browser == target.browser
                    && key.profile == name
                    && install_id.is_none_or(|id| id == key.install_id)
            })
            .collect();
        let mut live = candidates
            .iter()
            .filter(|(_, profile)| profile.link.is_some());
        match (live.next(), live.next()) {
            (Some((key, _)), None) => Ok((*key).clone()),
            // Guessing between two installations could act on the wrong profile.
            (Some(_), Some(_)) => Err(unavailable("ambiguous_profile_use_profile#install_id")),
            (None, _) if candidates.is_empty() => Err(unavailable("profile_not_connected")),
            (None, _) => Err(unavailable("extension_disconnected")),
        }
    }

    fn public_target(&self, key: &RegistrationKey) -> TargetRef {
        let ambiguous = lock(&self.profiles)
            .keys()
            .filter(|other| other.browser == key.browser && other.profile == key.profile)
            .count()
            > 1;
        TargetRef {
            device: self.options.config.device.clone(),
            browser: key.browser,
            profile: if ambiguous {
                format!("{}#{}", key.profile, key.install_id)
            } else {
                key.profile.clone()
            },
        }
    }

    fn matches(&self, key: &RegistrationKey, target: &TargetRef) -> bool {
        let (name, install_id) = split_selector(&target.profile);
        (target.device == LOCAL_DEVICE || target.device == self.options.config.device)
            && key.browser == target.browser
            && key.profile == name
            && install_id.is_none_or(|id| id == key.install_id)
    }

    fn statuses(&self, filter: Option<&TargetRef>) -> Result<Reply, Refusal> {
        let profiles: Vec<_> = lock(&self.profiles)
            .iter()
            .filter(|(key, _)| filter.is_none_or(|target| self.matches(key, target)))
            .map(|(key, profile)| {
                (
                    key.clone(),
                    profile.link.is_some(),
                    profile.owner_review.len(),
                    profile.update.is_some(),
                )
            })
            .collect();
        let mut targets: Vec<_> = profiles
            .into_iter()
            .map(
                |(key, connected, owner_review_groups, updating)| TargetStatus {
                    active_sessions: self.sessions_of(&key).len(),
                    target: self.public_target(&key),
                    ready: connected && !updating,
                    owner_review_groups,
                    state: match (connected, updating) {
                        (_, true) => "updating",
                        (true, false) => "ready",
                        (false, false) => "browser_closed",
                    }
                    .to_owned(),
                },
            )
            .collect();
        targets.sort_by(|a, b| a.target.profile.cmp(&b.target.profile));
        Ok(Reply::Status {
            protocol_version: PROTOCOL_VERSION,
            targets,
        })
    }

    fn link(&self, key: &RegistrationKey) -> Option<Arc<ProfileLink>> {
        lock(&self.profiles)
            .get(key)
            .and_then(|profile| profile.link.clone())
    }

    // --- Sessions -------------------------------------------------------------------------

    fn session(&self, session_id: &str) -> Option<Arc<SessionEntry>> {
        lock(&self.sessions).get(session_id).cloned()
    }

    fn sessions_of(&self, key: &RegistrationKey) -> Vec<Arc<SessionEntry>> {
        lock(&self.sessions)
            .values()
            .filter(|entry| entry.key == *key)
            .cloned()
            .collect()
    }

    fn proven_session(&self, id: &str, digest: &str) -> Result<Arc<SessionEntry>, Refusal> {
        let entry = self
            .session(id)
            .ok_or_else(|| unavailable("session_not_found"))?;
        let proven = lock(&entry.ledger).generation.proves(digest);
        if proven {
            Ok(entry)
        } else {
            Err(Refusal::UnauthorizedCaller {
                reason: "recovery_digest_mismatch".to_owned(),
            })
        }
    }

    fn summary(&self, entry: &SessionEntry) -> SessionSummary {
        let target = self.public_target(&entry.key);
        let ledger = lock(&entry.ledger);
        SessionSummary {
            session_id: entry.id.clone(),
            target,
            label: entry.label.clone(),
            agent_id: entry.caller.agent_id.clone(),
            task_id: entry.caller.task_id.clone(),
            state: ledger.phase.as_str().to_owned(),
            owned_tabs: ledger.owned_count(),
            executor_connected: entry.endpoint.is_bound(),
            idle_ms: u64::try_from(entry.idle().as_millis()).unwrap_or(u64::MAX),
        }
    }

    async fn open_session(
        self: &Arc<Self>,
        target: &TargetRef,
        caller: TaskIdentity,
        label: &str,
    ) -> Result<Reply, Refusal> {
        if caller.agent_id.trim().is_empty() || caller.task_id.trim().is_empty() {
            return Err(Refusal::UnauthorizedCaller {
                reason: "missing_task_identity".to_owned(),
            });
        }
        let started = Instant::now();
        let key = self.resolve(target)?;
        let link = self
            .link(&key)
            .ok_or_else(|| unavailable("extension_disconnected"))?;
        let permit = self.handoff.admit(&key)?;
        let label: String = label
            .chars()
            .filter(|ch| !ch.is_control())
            .take(MAX_LABEL_CHARS)
            .collect();
        let (entry, listener) = self
            .create_entry(&key, caller, label, permit, None)
            .map_err(HostError::into_refusal)?;
        let snapshot = lock(&entry.ledger).clone();
        let opened = link.open_session(&snapshot, &entry.label).await;
        self.metadata(&key, "session_open", started, 0, &opened);
        match opened {
            Ok(tabs) => {
                let mut ledger = lock(&entry.ledger);
                tabs.into_iter().for_each(|tab| ledger.record_owned(tab));
                // The link may have dropped in between and suspended the session.
                if ledger.phase != SessionPhase::Active {
                    return Err(unavailable("extension_disconnected"));
                }
            }
            Err(refusal) => {
                // The group may exist although its confirmation got lost.
                let _ = self.close_session(&entry, CloseReason::Cancel, false).await;
                return Err(refusal);
            }
        }
        entry.touch();
        self.detail(&entry, "session_open", &json!({"label": entry.label}));
        tokio::spawn(Arc::clone(self).serve_executors(Arc::clone(&entry), listener));
        Ok(Reply::SessionOpened {
            session_id: entry.id.clone(),
            recovery_digest: snapshot.generation.digest().to_owned(),
        })
    }

    fn create_entry(
        &self,
        key: &RegistrationKey,
        caller: TaskIdentity,
        label: String,
        permit: AdmissionPermit,
        borrowed: Option<BorrowedLease>,
    ) -> Result<(Arc<SessionEntry>, UnixListener), HostError> {
        let id = random_hex(8)?;
        let dir = self.options.paths.session_dir(&id);
        if dir.exists() {
            return Err(HostError::Invalid("session identifier collision".into()));
        }
        ensure_private_dir(&dir)?;
        let socket = dir.join("cdp.sock");
        let listener = bind_private_socket(&socket)?;
        let entry = Arc::new(SessionEntry {
            ledger: Mutex::new(OwnedSession::new(&id, Generation::generate()?)),
            endpoint: Arc::new(CdpEndpoint::new(&generate_session_token()?)),
            id: id.clone(),
            key: key.clone(),
            label,
            caller,
            socket,
            relay: Mutex::default(),
            last_activity: Mutex::new(Instant::now()),
            lifecycle: Mutex::default(),
            permit: Mutex::new(Some(permit)),
            stop: watch::Sender::new(false),
            cleanup: tokio::sync::Mutex::default(),
            borrowed: Mutex::new(borrowed),
            detached: Mutex::default(),
            login_barrier: Mutex::default(),
        });
        let mut sessions = lock(&self.sessions);
        // Counted under the same lock as the insert, so parallel opens cannot exceed the limit.
        let active = sessions.values().filter(|own| own.key == *key).count();
        if active >= MAX_SESSIONS_PER_PROFILE {
            drop(sessions);
            remove_session_dir(&entry.socket);
            return Err(unavailable("session_limit_reached").into());
        }
        sessions.insert(id, Arc::clone(&entry));
        Ok((entry, listener))
    }

    async fn attach_owner_tab(
        self: &Arc<Self>,
        request: OwnerTabRequest,
        caller: TaskIdentity,
    ) -> Result<Reply, Refusal> {
        if caller.caller_device.trim().is_empty()
            || caller.agent_id.trim().is_empty()
            || caller.task_id.trim().is_empty()
            || caller.caller_device.bytes().any(|b| b.is_ascii_control())
            || caller.agent_id.bytes().any(|b| b.is_ascii_control())
            || caller.task_id.bytes().any(|b| b.is_ascii_control())
        {
            return Err(Refusal::UnauthorizedCaller {
                reason: "missing_task_identity".to_owned(),
            });
        }
        request.validate()?;
        if request.task_id != caller.task_id || request.agent_id != caller.agent_id {
            return Err(Refusal::UnauthorizedCaller {
                reason: "owner_tab_caller_mismatch".to_owned(),
            });
        }
        let (canonical_origin, canonical_prefix) = canonicalize_owner_tab_scope(
            &request.allowed_origin,
            request.url_prefix.as_deref(),
            &self.options.config.settings.protected_domains,
        )?;
        let started = Instant::now();
        let key = self.resolve(&request.target)?;
        let link = self
            .link(&key)
            .ok_or_else(|| unavailable("extension_disconnected"))?;
        let permit = self.handoff.admit(&key)?;
        let ttl_secs = request.effective_lease_ttl_secs();
        let lease_id = format!("lease-{}", random_hex(8).map_err(HostError::into_refusal)?);
        let purpose = request.purpose.trim().to_owned();
        let label: String = purpose
            .chars()
            .filter(|ch| !ch.is_control())
            .take(MAX_LABEL_CHARS)
            .collect();
        let initial_lease = BorrowedLease {
            lease_id: lease_id.clone(),
            tab_id: 0,
            allowed_origin: canonical_origin.clone(),
            expires_at: Instant::now() + Duration::from_secs(u64::from(ttl_secs)),
        };
        let (entry, listener) = self
            .create_entry(&key, caller.clone(), label, permit, Some(initial_lease))
            .map_err(HostError::into_refusal)?;
        let snapshot = lock(&entry.ledger).clone();
        let attach_params = OwnerTabAttachParams {
            lease_id: lease_id.clone(),
            task_id: request.task_id.clone(),
            agent_id: request.agent_id.clone(),
            allowed_origin: canonical_origin.clone(),
            url_prefix: canonical_prefix.clone(),
            tab_id: request.tab_id,
            purpose: purpose.clone(),
            lease_ttl_secs: ttl_secs,
        };
        let attached = link.attach_owner_tab(&snapshot, attach_params).await;
        let tab_count = usize::from(attached.is_ok());
        self.metadata(&key, "attach_owner_tab", started, tab_count, &attached);
        let attached = match attached {
            Ok(attached) => attached,
            Err(refusal) => {
                // Attach failed: drop the unused session slot without ever closing any tab.
                lock(&self.sessions).remove(&entry.id);
                lock(&entry.permit).take();
                remove_session_dir(&entry.socket);
                return Err(refusal);
            }
        };
        let granted_at_unix_ms = if attached.granted_at_unix_ms > 0 {
            attached.granted_at_unix_ms
        } else {
            unix_ms(SystemTime::now())
        };
        let expires_at_unix_ms = if attached.expires_at_unix_ms > granted_at_unix_ms {
            attached.expires_at_unix_ms
        } else {
            granted_at_unix_ms.saturating_add(u64::from(ttl_secs).saturating_mul(1_000))
        };
        let effective_origin = if attached.allowed_origin.is_empty() {
            canonical_origin
        } else {
            attached.allowed_origin
        };
        let tab_id = attached.tab.tab_id;
        let still_active = {
            let mut ledger = lock(&entry.ledger);
            if ledger.phase == SessionPhase::Active {
                // Strictly recorded as shared (never agent-owned, never closed).
                ledger.record_shared(attached.tab);
                true
            } else {
                false
            }
        };
        if !still_active {
            let _ = self.detach_borrowed_session(&entry, "cancel").await;
            return Err(unavailable("extension_disconnected"));
        }
        if let Some(lease) = lock(&entry.borrowed).as_mut() {
            lease.tab_id = tab_id;
            lease.allowed_origin.clone_from(&effective_origin);
            lease.expires_at = Instant::now() + Duration::from_secs(u64::from(ttl_secs));
        }
        self.record_audit_grant(
            &key,
            OwnerTabAuditEntry {
                lease_id: lease_id.clone(),
                task_id: request.task_id.clone(),
                agent_id: request.agent_id.clone(),
                origin: effective_origin.clone(),
                purpose: purpose.clone(),
                granted_at: granted_at_unix_ms,
                detached_at: None,
                reason: "active".to_owned(),
            },
        );
        entry.touch();
        self.detail(
            &entry,
            "attach_owner_tab",
            &json!({"lease_id": lease_id, "origin": effective_origin, "ttl_secs": ttl_secs}),
        );
        tokio::spawn(Arc::clone(self).serve_executors(Arc::clone(&entry), listener));
        Ok(Reply::OwnerTabAttached(OwnerTabLease {
            lease_id,
            session_id: entry.id.clone(),
            recovery_digest: snapshot.generation.digest().to_owned(),
            tab_id,
            allowed_origin: effective_origin,
            url_prefix: canonical_prefix,
            purpose,
            task_id: request.task_id,
            agent_id: request.agent_id,
            granted_at_unix_ms,
            expires_at_unix_ms,
        }))
    }

    async fn detach_owner_tab(
        self: &Arc<Self>,
        target: &TargetRef,
        caller: &TaskIdentity,
        lease_or_session_id: &str,
        digest: &str,
        reason: &str,
    ) -> Result<Reply, Refusal> {
        if caller.caller_device.trim().is_empty()
            || caller.agent_id.trim().is_empty()
            || caller.task_id.trim().is_empty()
        {
            return Err(Refusal::UnauthorizedCaller {
                reason: "missing_task_identity".to_owned(),
            });
        }
        let entry = self
            .find_borrowed_entry(lease_or_session_id)
            .ok_or_else(|| unavailable("lease_not_found"))?;
        if !lock(&entry.ledger).generation.proves(digest) {
            return Err(Refusal::UnauthorizedCaller {
                reason: "recovery_digest_mismatch".to_owned(),
            });
        }
        if !self.matches(&entry.key, target) {
            return Err(unavailable("session_belongs_to_another_target"));
        }
        let clean_reason = sanitize_detach_reason(reason);
        let reply = self.detach_borrowed_session(&entry, &clean_reason).await?;
        Ok(Reply::OwnerTabDetached {
            lease_id: reply.lease_id,
            session_id: reply.session_id,
            tab_id: reply.tab_id,
            tab_preserved: reply.tab_preserved,
            reason: reply.reason,
        })
    }

    async fn owner_tab_audit(
        self: &Arc<Self>,
        target: &TargetRef,
        caller: &TaskIdentity,
        limit: Option<u32>,
    ) -> Result<Reply, Refusal> {
        if caller.caller_device.trim().is_empty()
            || caller.agent_id.trim().is_empty()
            || caller.task_id.trim().is_empty()
        {
            return Err(Refusal::UnauthorizedCaller {
                reason: "missing_task_identity".to_owned(),
            });
        }
        let started = Instant::now();
        let max_entries = limit
            .map_or(MAX_OWNER_TAB_AUDIT_ENTRIES, |n| {
                usize::try_from(n).unwrap_or(MAX_OWNER_TAB_AUDIT_ENTRIES)
            })
            .min(MAX_OWNER_TAB_AUDIT_ENTRIES);
        let key = self.resolve_profile_key(target)?;
        let entries = if let Some(link) = self.link(&key) {
            let req_id = format!("audit-{}", random_hex(6).map_err(HostError::into_refusal)?);
            // Request unfiltered bounded entries when scoping a CI task so filtering runs
            // before truncating to `max_entries`.
            let ext_limit = if caller.scoped_ci_task { None } else { limit };
            match link.owner_tab_audit(&req_id, ext_limit).await {
                Ok(mut ext_entries) => {
                    if caller.scoped_ci_task {
                        ext_entries.retain(|entry| {
                            entry.task_id == caller.task_id && entry.agent_id == caller.agent_id
                        });
                    }
                    ext_entries.truncate(max_entries);
                    ext_entries
                }
                Err(_) => self.cached_audit(&key, caller, max_entries),
            }
        } else {
            self.cached_audit(&key, caller, max_entries)
        };
        let ok: Result<(), Refusal> = Ok(());
        self.metadata(&key, "owner_tab_audit", started, 0, &ok);
        Ok(Reply::OwnerTabAudit { entries })
    }

    fn resolve_profile_key(&self, target: &TargetRef) -> Result<RegistrationKey, Refusal> {
        match self.resolve(target) {
            Ok(key) => Ok(key),
            Err(_) => {
                if target.device != LOCAL_DEVICE && target.device != self.options.config.device {
                    return Err(unavailable("unknown_device"));
                }
                let (name, install_id) = split_selector(&target.profile);
                let profiles = lock(&self.profiles);
                let mut matches = profiles.keys().filter(|key| {
                    key.browser == target.browser
                        && key.profile == name
                        && install_id.is_none_or(|id| id == key.install_id)
                });
                match (matches.next(), matches.next()) {
                    (Some(key), None) => Ok(key.clone()),
                    (Some(_), Some(_)) => {
                        Err(unavailable("ambiguous_profile_use_profile#install_id"))
                    }
                    (None, _) => Err(unavailable("profile_not_connected")),
                }
            }
        }
    }

    fn cached_audit(
        &self,
        key: &RegistrationKey,
        caller: &TaskIdentity,
        max_entries: usize,
    ) -> Vec<OwnerTabAuditEntry> {
        lock(&self.profiles)
            .get(key)
            .map(|profile| {
                profile
                    .owner_tab_audit
                    .iter()
                    .filter(|entry| {
                        !caller.scoped_ci_task
                            || (entry.task_id == caller.task_id
                                && entry.agent_id == caller.agent_id)
                    })
                    .take(max_entries)
                    .cloned()
                    .collect()
            })
            .unwrap_or_default()
    }

    fn record_audit_grant(&self, key: &RegistrationKey, entry: OwnerTabAuditEntry) {
        if let Some(profile) = lock(&self.profiles).get_mut(key) {
            profile.owner_tab_audit.push_front(entry);
            while profile.owner_tab_audit.len() > MAX_OWNER_TAB_AUDIT_ENTRIES {
                profile.owner_tab_audit.pop_back();
            }
        }
    }

    fn record_audit_detach(
        &self,
        key: &RegistrationKey,
        lease_id: &str,
        detached_at: u64,
        reason: &str,
    ) {
        if let Some(profile) = lock(&self.profiles).get_mut(key)
            && let Some(entry) = profile
                .owner_tab_audit
                .iter_mut()
                .find(|item| item.lease_id == lease_id)
            && entry.detached_at.is_none()
        {
            entry.detached_at = Some(detached_at);
            entry.reason = reason.to_owned();
        }
    }

    fn find_borrowed_entry(&self, lease_or_session_id: &str) -> Option<Arc<SessionEntry>> {
        let sessions = lock(&self.sessions);
        if let Some(entry) = sessions.get(lease_or_session_id)
            && entry.is_borrowed()
        {
            return Some(Arc::clone(entry));
        }
        sessions
            .values()
            .find(|entry| {
                lock(&entry.borrowed)
                    .as_ref()
                    .is_some_and(|lease| lease.lease_id == lease_or_session_id)
            })
            .cloned()
    }

    fn handle_unsolicited_owner_tab_detach(
        &self,
        key: &RegistrationKey,
        reply: OwnerTabDetachReply,
    ) {
        let now = unix_ms(SystemTime::now());
        self.record_audit_detach(key, &reply.lease_id, now, &reply.reason);
        let entry = self
            .session(&reply.session_id)
            .filter(|entry| entry.key == *key && entry.is_borrowed());
        if let Some(entry) = entry {
            lock(&entry.ledger).phase = SessionPhase::Closing;
            entry.stop.send_replace(true);
            *lock(&entry.detached) = Some(reply.clone());
            lock(&self.sessions).remove(&entry.id);
            lock(&entry.permit).take();
            remove_session_dir(&entry.socket);
        }
    }

    /// Strictly detach `chrome.debugger` from an `owner_borrowed` tab without EVER closing it.
    ///
    /// Fails closed with [`Refusal::CleanupUnconfirmed`] whenever extension detachment cannot be
    /// confirmed: severs the local CDP socket immediately, leaves audit `detached_at == None`,
    /// and retains the closing entry so the caller can retry once the extension recovers.
    async fn detach_borrowed_session(
        self: &Arc<Self>,
        entry: &Arc<SessionEntry>,
        reason: &str,
    ) -> Result<OwnerTabDetachReply, Refusal> {
        let mut confirmed = entry.cleanup.lock().await;
        if let Some(existing) = lock(&entry.detached).clone() {
            return Ok(existing);
        }
        let started = Instant::now();
        let Some(lease) = lock(&entry.borrowed).clone() else {
            return Err(unavailable("session_not_borrowed"));
        };
        let snapshot = {
            let mut ledger = lock(&entry.ledger);
            ledger.phase = SessionPhase::Closing;
            ledger.clone()
        };
        // Sever the agent's local CDP socket immediately so no further CDP commands can run.
        entry.stop.send_replace(true);
        remove_session_dir(&entry.socket);
        let outcome = match self.link(&entry.key) {
            Some(link) => link
                .detach_owner_tab(&lease.lease_id, &snapshot, reason)
                .await
                .map_err(|err| match err {
                    Refusal::UnauthorizedCaller { reason } => {
                        Err(Refusal::UnauthorizedCaller { reason })
                    }
                    other => Ok(refusal_code(&other)),
                }),
            None => Err(Ok("extension_disconnected")),
        };
        let reply = match outcome {
            Ok(reply) => reply,
            Err(Err(unauth)) => return Err(unauth),
            Err(Ok(detail)) => {
                let refusal = Refusal::CleanupUnconfirmed { surviving_tabs: 1 };
                let recorded: Result<(), Refusal> = Err(refusal.clone());
                tracing::warn!(
                    session_id = %entry.id,
                    lease_id = %lease.lease_id,
                    detail,
                    "borrowed owner tab detach unconfirmed"
                );
                self.metadata(&entry.key, "detach_owner_tab", started, 1, &recorded);
                self.detail(
                    entry,
                    "detach_owner_tab",
                    &json!({
                        "lease_id": lease.lease_id,
                        "reason": reason,
                        "outcome": "cleanup_unconfirmed",
                        "detail": detail,
                    }),
                );
                return Err(refusal);
            }
        };
        let now = unix_ms(SystemTime::now());
        self.record_audit_detach(&entry.key, &reply.lease_id, now, &reply.reason);
        let ok: Result<(), Refusal> = Ok(());
        self.metadata(&entry.key, "detach_owner_tab", started, 1, &ok);
        self.detail(
            entry,
            "detach_owner_tab",
            &json!({"lease_id": reply.lease_id, "reason": reply.reason, "tab_preserved": reply.tab_preserved}),
        );
        *lock(&entry.detached) = Some(reply.clone());
        *confirmed = Some(CleanupReport {
            session_id: entry.id.clone(),
            closed_tabs: 0,
            surviving_tabs: 0,
            preserved_tabs: usize::from(reply.tab_preserved),
        });
        lock(&self.sessions).remove(&entry.id);
        lock(&entry.permit).take();
        remove_session_dir(&entry.socket);
        Ok(reply)
    }

    fn spawn_detach_borrowed(self: &Arc<Self>, entry: &Arc<SessionEntry>, reason: &'static str) {
        let inner = Arc::clone(self);
        let entry = Arc::clone(entry);
        tokio::spawn(async move {
            let _ = inner.detach_borrowed_session(&entry, reason).await;
        });
    }

    async fn session_login(
        self: &Arc<Self>,
        request: AuthorizedLoginRequest,
        caller: TaskIdentity,
    ) -> Result<Reply, Refusal> {
        if caller.caller_device.trim().is_empty()
            || caller.agent_id.trim().is_empty()
            || caller.task_id.trim().is_empty()
            || caller.caller_device.bytes().any(|b| b.is_ascii_control())
            || caller.agent_id.bytes().any(|b| b.is_ascii_control())
            || caller.task_id.bytes().any(|b| b.is_ascii_control())
        {
            return Err(Refusal::UnauthorizedCaller {
                reason: "missing_task_identity".to_owned(),
            });
        }
        request.validate()?;
        let (
            canonical_origin,
            canonical_auth_origins,
            canonical_login_url,
            canonical_auth_prefix,
            grants,
        ) = canonicalize_login_scope(&request, &self.options.config.settings.protected_domains)?;

        let entry = self.proven_session(&request.session_id, &request.recovery_digest)?;
        if !self.matches(&entry.key, &request.target) {
            return Err(unavailable("session_belongs_to_another_target"));
        }
        if entry.is_borrowed() {
            return Err(Refusal::UnauthorizedCaller {
                reason: "authorized_login_requires_isolated_session".to_owned(),
            });
        }
        let snapshot = {
            let ledger = lock(&entry.ledger);
            if ledger.phase != SessionPhase::Active {
                return Err(unavailable("session_not_active"));
            }
            if let Some(tab_id) = request.tab_id {
                if ledger.shared_tabs().any(|tab| tab.tab_id == tab_id) {
                    return Err(Refusal::UnauthorizedCaller {
                        reason: "authorized_login_refused_on_personal_tab".to_owned(),
                    });
                }
                if !ledger.owned_tabs().any(|tab| tab.tab_id == tab_id) {
                    return Err(Refusal::UnauthorizedCaller {
                        reason: "tab_not_owned_by_session".to_owned(),
                    });
                }
            }
            ledger.clone()
        };

        let link = self
            .link(&entry.key)
            .ok_or_else(|| unavailable("extension_disconnected"))?;
        let started = Instant::now();
        let timeout_ms = request.effective_timeout_ms();
        let request_id = format!("login-{}", random_hex(8).map_err(HostError::into_refusal)?);

        // Arm daemon-side secret isolation barrier BEFORE invoking credential_resolver or
        // dispatching to the extension.
        let _blind_guard = entry.begin_blind_login()?;

        let trimmed_account_hint = request.account_hint.map(|hint| hint.trim().to_owned());
        let trimmed_purpose = request.purpose.trim().to_owned();

        let resolved_credential =
            if let Some(resolver_cfg) = self.options.config.credential_resolver.as_ref() {
                let resolver_target = self.public_target(&entry.key);
                let resolver_req = CredentialResolverRequest {
                    protocol_version: RESOLVER_PROTOCOL_VERSION,
                    allowed_origin: &canonical_origin,
                    allowed_auth_origins: &canonical_auth_origins,
                    login_url: &canonical_login_url,
                    account_hint: trimmed_account_hint.as_deref(),
                    purpose: &trimmed_purpose,
                    session_id: &entry.id,
                    target: &resolver_target,
                    caller: &caller,
                };
                let mut bounded = resolver_cfg.clone();
                bounded.timeout_ms = bounded.timeout_ms.min(timeout_ms);
                match resolve_credential(&bounded, &resolver_req).await {
                    ResolverOutcome::Matched(credential) => Some(credential),
                    ResolverOutcome::NotFound => None,
                    outcome @ (ResolverOutcome::Ambiguous | ResolverOutcome::DeniedOrFailed) => {
                        let handoff_reason = match outcome {
                            ResolverOutcome::Ambiguous => {
                                AuthorizedLoginHandoffReason::AccountPickerRequired
                            }
                            _ => AuthorizedLoginHandoffReason::NoSavedCredential,
                        };
                        let safe_tab_id = entry.hold_for_resolver(request.tab_id)?;
                        let report = AuthorizedLoginReport {
                            session_id: entry.id.clone(),
                            tab_id: safe_tab_id,
                            outcome: AuthorizedLoginOutcome::OwnerHandoffRequired,
                            handoff_reason: Some(handoff_reason),
                            final_origin: String::new(),
                            final_path: String::new(),
                            autofill_used: false,
                            consent_accepted: false,
                            recovered_popup: false,
                            elapsed_ms: u64::try_from(started.elapsed().as_millis())
                                .unwrap_or(u64::MAX),
                            credential_source: Some(AuthorizedLoginCredentialSource::None),
                            credential_id: None,
                        };
                        drop(_blind_guard);
                        let ok: Result<(), Refusal> = Ok(());
                        self.metadata(&entry.key, "session_login", started, 1, &ok);
                        self.detail(
                            &entry,
                            "session_login",
                            &json!({
                                "tab_id": report.tab_id,
                                "outcome": report.outcome,
                                "handoff_reason": report.handoff_reason,
                                "final_origin": report.final_origin,
                                "final_path": report.final_path,
                                "autofill_used": report.autofill_used,
                                "consent_accepted": report.consent_accepted,
                                "recovered_popup": report.recovered_popup,
                                "elapsed_ms": report.elapsed_ms,
                                "credential_source": report.credential_source,
                                "credential_id": report.credential_id,
                            }),
                        );
                        return Ok(Reply::SessionLogin(report));
                    }
                }
            } else {
                None
            };

        // Share the original workflow budget. Keep the existing response grace
        // for browser cleanup and delivery, outside the browser's work budget.
        let spent_ms = u32::try_from(started.elapsed().as_millis()).unwrap_or(u32::MAX);
        let remaining_ms = timeout_ms.saturating_sub(spent_ms);
        if remaining_ms == 0 {
            return Err(Refusal::Timeout { timeout_ms });
        }
        let params = SessionLoginParams {
            allowed_origin: canonical_origin,
            allowed_auth_origins: canonical_auth_origins,
            login_url: canonical_login_url,
            authenticated_url_prefix: canonical_auth_prefix,
            tab_id: request.tab_id,
            account_hint: trimmed_account_hint,
            purpose: trimmed_purpose,
            allowed_routine_consents: grants,
            timeout_ms: remaining_ms,
            credential: resolved_credential,
        };
        let rpc_timeout = Duration::from_millis(u64::from(remaining_ms)) + Duration::from_secs(5);
        let waiting = link.session_login(&request_id, &snapshot, params, rpc_timeout);
        tokio::pin!(waiting);
        let mut keep_alive = tokio::time::interval(Duration::from_secs(1));
        let outcome = loop {
            tokio::select! {
                res = &mut waiting => break res,
                _ = keep_alive.tick() => entry.touch(),
            }
        };

        // Update pending_login_handoff_tabs BEFORE dropping `_blind_guard` so there is zero gap.
        let notify_safe_tab = if let Ok(report) = &outcome {
            let mut barrier = lock(&entry.login_barrier);
            barrier.resolver_handoff = false;
            match report.outcome {
                AuthorizedLoginOutcome::OwnerHandoffRequired => {
                    barrier.pending_login_handoff_tabs.insert(report.tab_id);
                    if let Some(orig) = request.tab_id
                        && orig != report.tab_id
                    {
                        barrier.pending_login_handoff_tabs.insert(orig);
                    }
                    None
                }
                AuthorizedLoginOutcome::Authenticated
                | AuthorizedLoginOutcome::AlreadyAuthenticated => {
                    barrier.pending_login_handoff_tabs.remove(&report.tab_id);
                    if let Some(orig) = request.tab_id {
                        barrier.pending_login_handoff_tabs.remove(&orig);
                    }
                    Some(report.tab_id)
                }
            }
        } else {
            None
        };
        drop(_blind_guard);

        // Announce the verified safe post-auth tab to any already-connected executor after
        // releasing the blind barrier (idempotent for tabs the relay already knows).
        if let Some(safe_tab_id) = notify_safe_tab
            && let Some(tab) = lock(&entry.ledger)
                .owned_tabs()
                .find(|tab| tab.tab_id == safe_tab_id)
                .cloned()
        {
            self.relay_input(
                &entry,
                RelayInput::Tab {
                    event: TabEventKind::Created,
                    tab,
                    shared: false,
                },
            );
        }

        self.metadata(&entry.key, "session_login", started, 1, &outcome);
        let mut report = outcome?;
        report.elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
        if let Some(ref id) = report.credential_id
            && validate_credential_id(id).is_err()
        {
            report.credential_id = None;
        }
        // Record strictly non-secret metadata only (never username, password, account_hint, cookies, or query strings).
        self.detail(
            &entry,
            "session_login",
            &json!({
                "tab_id": report.tab_id,
                "outcome": report.outcome,
                "handoff_reason": report.handoff_reason,
                "final_origin": report.final_origin,
                "final_path": report.final_path,
                "autofill_used": report.autofill_used,
                "consent_accepted": report.consent_accepted,
                "recovered_popup": report.recovered_popup,
                "elapsed_ms": report.elapsed_ms,
                "credential_source": report.credential_source,
                "credential_id": report.credential_id,
            }),
        );
        Ok(Reply::SessionLogin(report))
    }

    async fn close_owned(
        self: &Arc<Self>,
        target: &TargetRef,
        session_id: &str,
        digest: &str,
        keep_tabs: bool,
    ) -> Result<Reply, Refusal> {
        let entry = self.proven_session(session_id, digest)?;
        if !self.matches(&entry.key, target) {
            return Err(unavailable("session_belongs_to_another_target"));
        }
        self.close_session(&entry, CloseReason::Normal, keep_tabs)
            .await
            .map(Reply::SessionClosed)
    }

    async fn revoke(self: &Arc<Self>, target: &TargetRef) -> Result<Reply, Refusal> {
        let entries: Vec<_> = lock(&self.sessions)
            .values()
            .filter(|entry| self.matches(&entry.key, target))
            .cloned()
            .collect();
        let (mut drained_sessions, mut surviving) = (0, 0);
        for entry in entries {
            match self.close_session(&entry, CloseReason::Revoke, false).await {
                Ok(_) => drained_sessions += 1,
                Err(Refusal::CleanupUnconfirmed { surviving_tabs }) => surviving += surviving_tabs,
                Err(_) => surviving += 1,
            }
        }
        if surviving > 0 {
            return Err(Refusal::CleanupUnconfirmed {
                surviving_tabs: surviving,
            });
        }
        Ok(Reply::Revoked { drained_sessions })
    }

    /// Clean up by digest, also for sessions of an earlier daemon process.
    async fn reclaim(
        self: &Arc<Self>,
        target: &TargetRef,
        session_id: &str,
        digest: &str,
    ) -> Result<CleanupReport, Refusal> {
        if self.session(session_id).is_some() {
            let entry = self.proven_session(session_id, digest)?;
            return self.close_session(&entry, CloseReason::Crash, false).await;
        }
        let key = self.resolve(target)?;
        let link = self
            .link(&key)
            .ok_or_else(|| unavailable("extension_disconnected"))?;
        let orphan = OwnedSession::new(session_id, Generation::from_digest(digest));
        let policy = self.options.timing.cleanup;
        let verdict =
            verified_cleanup(link.as_ref(), &orphan, CloseReason::Crash, false, policy).await;
        self.note_owner_review(&key, &verdict);
        match (&verdict.outcome, verdict.owner_review.as_deref()) {
            // Nothing matched the proof, but unproven groups exist: that is for the owner.
            (Ok(report), Some([group, ..])) if report.closed_tabs == 0 => {
                Err(Refusal::OwnerReviewRequired {
                    group_id: group.group_id.clone(),
                })
            }
            _ => verdict.outcome,
        }
    }

    /// Close a session with verified cleanup. Every way a session can end leads here.
    ///
    /// Borrowed owner-tab sessions (`owner_borrowed`) strictly detach `chrome.debugger` ONLY
    /// and never close the owner's tab.
    async fn close_session(
        self: &Arc<Self>,
        entry: &Arc<SessionEntry>,
        reason: CloseReason,
        keep_tabs: bool,
    ) -> Result<CleanupReport, Refusal> {
        if entry.is_borrowed() {
            let detached = self.detach_borrowed_session(entry, reason.as_str()).await?;
            return Ok(CleanupReport {
                session_id: entry.id.clone(),
                closed_tabs: 0,
                surviving_tabs: 0,
                preserved_tabs: usize::from(detached.tab_preserved),
            });
        }
        let mut confirmed = entry.cleanup.lock().await;
        if let Some(report) = confirmed.as_ref() {
            return Ok(report.clone());
        }
        let started = Instant::now();
        let snapshot = {
            let mut ledger = lock(&entry.ledger);
            ledger.phase = SessionPhase::Closing;
            ledger.clone()
        };
        entry.stop.send_replace(true);
        let verdict = match self.link(&entry.key) {
            Some(link) => {
                let policy = self.options.timing.cleanup;
                verified_cleanup(link.as_ref(), &snapshot, reason, keep_tabs, policy).await
            }
            None => CleanupVerdict {
                outcome: Err(Refusal::CleanupUnconfirmed {
                    surviving_tabs: snapshot.owned_count().max(1),
                }),
                owner_review: None,
            },
        };
        self.note_owner_review(&entry.key, &verdict);
        let tabs = verdict
            .outcome
            .as_ref()
            .map_or(0, |report| report.closed_tabs);
        self.metadata(&entry.key, "session_close", started, tabs, &verdict.outcome);
        self.detail(
            entry,
            "session_close",
            &json!({"reason": reason.as_str(), "outcome": &verdict.outcome}),
        );
        match verdict.outcome {
            Ok(report) => {
                *confirmed = Some(report.clone());
                lock(&entry.login_barrier)
                    .pending_login_handoff_tabs
                    .clear();
                lock(&self.sessions).remove(&entry.id);
                lock(&entry.permit).take();
                remove_session_dir(&entry.socket);
                Ok(report)
            }
            Err(refusal) => {
                lock(&entry.ledger).phase = SessionPhase::CleanupPending;
                Err(refusal)
            }
        }
    }

    fn spawn_close(self: &Arc<Self>, entry: &Arc<SessionEntry>, reason: CloseReason) {
        let inner = Arc::clone(self);
        let entry = Arc::clone(entry);
        tokio::spawn(async move {
            if let Err(refusal) = inner.close_session(&entry, reason, false).await {
                tracing::warn!(session_id = %entry.id, %refusal, "cleanup will be retried");
            }
        });
    }

    async fn close_all(self: &Arc<Self>, reason: CloseReason) {
        let entries: Vec<_> = lock(&self.sessions).values().cloned().collect();
        let mut closing = JoinSet::new();
        for entry in entries {
            let inner = Arc::clone(self);
            closing.spawn(async move {
                let _ = inner.close_session(&entry, reason, false).await;
            });
        }
        while closing.join_next().await.is_some() {}
    }

    fn note_owner_review(&self, key: &RegistrationKey, verdict: &CleanupVerdict) {
        if let (Some(groups), Some(profile)) =
            (&verdict.owner_review, lock(&self.profiles).get_mut(key))
        {
            profile.owner_review.clone_from(groups);
        }
    }

    // --- CDP ------------------------------------------------------------------------------

    async fn serve_executors(self: Arc<Self>, entry: Arc<SessionEntry>, listener: UnixListener) {
        let mut stop = entry.stop.subscribe();
        let mut connections = JoinSet::new();
        loop {
            tokio::select! {
                () = wait_for_flag(&mut stop) => break,
                Some(_) = connections.join_next() => {}
                accepted = listener.accept(), if connections.len() < MAX_EXECUTOR_CONNECTIONS => {
                    match accepted {
                        Ok((stream, _)) => {
                            connections.spawn(
                                Arc::clone(&self).serve_executor(Arc::clone(&entry), stream),
                            );
                        }
                        Err(err) => {
                            tracing::warn!(%err, "CDP accept failed");
                            tokio::time::sleep(Duration::from_millis(100)).await;
                        }
                    }
                }
            }
        }
        // Relays observe the same stop signal and close their sockets themselves.
        while connections.join_next().await.is_some() {}
    }

    async fn serve_executor(self: Arc<Self>, entry: Arc<SessionEntry>, stream: UnixStream) {
        let executor = match accept_executor(stream, &entry.endpoint).await {
            Ok(executor) => executor,
            Err(err) => {
                tracing::debug!(%err, "rejected CDP connection");
                return;
            }
        };
        let Some(link) = self.link(&entry.key) else {
            return;
        };
        entry.executor_connected();
        let settings = &self.options.config.settings;
        let borrowed_origin = lock(&entry.borrowed)
            .as_ref()
            .map(|lease| lease.allowed_origin.clone());
        let options = RelayOptions {
            session_id: entry.id.clone(),
            protected_domains: settings.protected_domains.clone(),
            command_timeout: Duration::from_millis(u64::from(settings.command_timeout_ms)),
            borrowed_origin,
            ping_interval: self.options.timing.ping_interval,
        };
        let (tx, rx) = mpsc::channel(RELAY_QUEUE);
        let engine = {
            // Publishing the queue under the ledger lock loses no tab event in between.
            let ledger = lock(&entry.ledger);
            *lock(&entry.relay) = Some(tx.clone());
            let owned = ledger.owned_tabs().map(|tab| (tab.clone(), false));
            let shared = ledger.shared_tabs().map(|tab| (tab.clone(), true));
            RelayEngine::new(options, owned.chain(shared).collect())
        };
        let observer = SessionObserver {
            inner: &self,
            entry: &entry,
        };
        let stop = entry.stop.subscribe();
        let end = run_relay(executor, engine, &link, (tx, rx), stop, &observer).await;
        lock(&entry.relay).take();
        match end {
            RelayEnd::Graceful => entry.executor_disconnected_gracefully(),
            RelayEnd::SessionEnded => {}
            RelayEnd::Cancelled => self.spawn_close(&entry, CloseReason::Cancel),
            RelayEnd::Crashed => self.spawn_close(&entry, CloseReason::Crash),
        }
    }

    // --- Maintenance ----------------------------------------------------------------------

    async fn sweep(self: Arc<Self>) {
        let mut interval = tokio::time::interval(self.options.timing.sweep_interval);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let idle_limit =
            Duration::from_millis(u64::from(self.options.config.settings.idle_timeout_ms));
        let unclaimed_limit = self.options.timing.unclaimed_timeout.min(idle_limit);
        let disconnect_grace = self.options.timing.post_disconnect_grace.min(idle_limit);
        loop {
            interval.tick().await;
            let entries: Vec<_> = lock(&self.sessions).values().cloned().collect();
            let now = Instant::now();
            for entry in entries {
                if let Some(lease) = lock(&entry.borrowed).clone()
                    && now >= lease.expires_at
                {
                    self.spawn_detach_borrowed(&entry, "lease_expired");
                    continue;
                }
                let phase = lock(&entry.ledger).phase;
                match phase {
                    SessionPhase::Active => {
                        let (had_executor, disconnected_at, handoff_in_progress) =
                            entry.lifecycle_snapshot();
                        if handoff_in_progress > 0 {
                            continue;
                        }
                        let idle = entry.idle();
                        let unclaimed_expired = !had_executor && idle >= unclaimed_limit;
                        let grace_expired = had_executor
                            && !entry.endpoint.is_bound()
                            && disconnected_at.is_some_and(|at| {
                                now.saturating_duration_since(at) >= disconnect_grace
                            });
                        if unclaimed_expired || grace_expired || idle >= idle_limit {
                            self.spawn_close(&entry, CloseReason::Idle);
                        }
                    }
                    SessionPhase::CleanupPending if self.link(&entry.key).is_some() => {
                        self.spawn_close(&entry, CloseReason::Crash);
                    }
                    _ => {}
                }
            }
            if let Err(err) = self.journal.prune() {
                tracing::warn!(%err, "diagnostic retention failed");
            }
            // A replaced binary takes over as soon as nothing is running.
            if self.binary.as_ref().is_some_and(BinaryWatch::replaced)
                && let Some(guard) = self.handoff.begin_if_idle()
            {
                self.finish_restart(guard);
            }
        }
    }

    // --- Telemetry ------------------------------------------------------------------------

    fn metadata<T>(
        &self,
        key: &RegistrationKey,
        event_name: &'static str,
        started: Instant,
        tab_count: usize,
        result: &Result<T, Refusal>,
    ) {
        let epoch = self.gate.capture();
        if !self.gate.allows_metadata(epoch) {
            return;
        }
        let event = MetadataEvent {
            event_name,
            device_id: self.options.config.device.clone(),
            browser_channel: key.browser,
            profile_key: key.profile.clone(),
            outcome: "ok",
            refusal_code: None,
            duration_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
            tab_count,
            session_count: lock(&self.sessions).len(),
            host_version: HOST_VERSION,
            extension_version: lock(&self.profiles)
                .get(key)
                .map(|profile| profile.extension_version.clone())
                .unwrap_or_default(),
        }
        .with_result(result);
        self.options.metadata.emit(&self.gate, epoch, &event);
    }

    fn detail(&self, entry: &SessionEntry, event: &str, detail: &Value) {
        self.page_detail(entry, event, None, detail);
    }

    fn page_detail(&self, entry: &SessionEntry, event: &str, url: Option<&str>, detail: &Value) {
        let epoch = self.gate.capture();
        if !self.gate.allows_local_full(epoch) {
            return;
        }
        let detail = json!({"session_id": entry.id, "data": detail});
        if let Err(err) = self.journal.record(epoch, event, url, &detail) {
            tracing::warn!(%err, "diagnostic record failed");
        }
    }
}

async fn write_bridge(
    write: &mut OwnedWriteHalf,
    mut queue: mpsc::Receiver<Vec<u8>>,
) -> Result<(), HostError> {
    while let Some(mut frame) = queue.recv().await {
        let written = write_frame(write, &frame).await.map_err(TransportError::Io);
        frame.fill(0);
        compiler_fence(Ordering::SeqCst);
        written?;
    }
    Ok(())
}

fn remove_session_dir(socket: &Path) {
    // The directory is private and recreated on demand; leftovers are removed at startup.
    let _ = std::fs::remove_file(socket);
    if let Some(dir) = socket.parent() {
        let _ = std::fs::remove_dir(dir);
    }
}

struct SessionObserver<'a> {
    inner: &'a Arc<Inner>,
    entry: &'a Arc<SessionEntry>,
}

impl RelayObserver for SessionObserver<'_> {
    fn on_activity(&self) {
        self.entry.touch();
    }

    fn on_tab_created(&self, tab: TabInfo) {
        lock(&self.entry.ledger).record_owned(tab);
    }

    fn on_detach_borrowed(&self, _tab_id: i64, reason: &'static str) {
        self.inner.spawn_detach_borrowed(self.entry, reason);
    }

    fn on_diagnostic(&self, event: &'static str, page_url: Option<&str>, detail: &Value) {
        self.inner.page_detail(self.entry, event, page_url, detail);
    }

    fn cdp_barrier(&self, tab_id: Option<i64>) -> Option<Refusal> {
        self.entry.cdp_barrier(tab_id)
    }
}

fn canonicalize_owner_tab_scope(
    raw_origin: &str,
    raw_prefix: Option<&str>,
    protected_domains: &[String],
) -> Result<(String, Option<String>), Refusal> {
    let trimmed = raw_origin.trim();
    check_navigation_url(trimmed, protected_domains)?;
    let parsed = Url::parse(trimmed).map_err(|_| Refusal::InvalidConfiguration {
        detail: "allowed_origin must be a valid http(s) origin".to_owned(),
    })?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(Refusal::ProtectedDomain);
    }
    if parsed.host_str().is_none_or(|host| host.contains('*')) {
        return Err(Refusal::InvalidConfiguration {
            detail: "allowed_origin must not contain wildcards".to_owned(),
        });
    }
    if !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.query().is_some()
        || parsed.fragment().is_some()
        || (parsed.path() != "/" && !parsed.path().is_empty())
    {
        return Err(Refusal::InvalidConfiguration {
            detail: "allowed_origin must contain only scheme, host, and optional port".to_owned(),
        });
    }
    let canonical_origin = parsed.origin().ascii_serialization();
    let canonical_prefix = match raw_prefix {
        None => None,
        Some(prefix) => {
            if prefix.starts_with("//") {
                return Err(Refusal::InvalidConfiguration {
                    detail: "url_prefix must not be protocol-relative".to_owned(),
                });
            }
            if prefix.starts_with('/') {
                let candidate = format!("{canonical_origin}{prefix}");
                check_navigation_url(&candidate, protected_domains)?;
                let parsed_candidate =
                    Url::parse(&candidate).map_err(|_| Refusal::InvalidConfiguration {
                        detail: "invalid owner tab url_prefix".to_owned(),
                    })?;
                if parsed_candidate.origin().ascii_serialization() != canonical_origin {
                    return Err(Refusal::InvalidConfiguration {
                        detail: "url_prefix must remain inside allowed_origin".to_owned(),
                    });
                }
                Some(candidate)
            } else {
                check_navigation_url(prefix, protected_domains)?;
                let parsed_prefix =
                    Url::parse(prefix).map_err(|_| Refusal::InvalidConfiguration {
                        detail: "invalid owner tab url_prefix".to_owned(),
                    })?;
                if !matches!(parsed_prefix.scheme(), "http" | "https") {
                    return Err(Refusal::ProtectedDomain);
                }
                if !parsed_prefix.username().is_empty() || parsed_prefix.password().is_some() {
                    return Err(Refusal::InvalidConfiguration {
                        detail: "url_prefix must not contain credentials".to_owned(),
                    });
                }
                if parsed_prefix.origin().ascii_serialization() != canonical_origin {
                    return Err(Refusal::InvalidConfiguration {
                        detail: "url_prefix origin must match allowed_origin".to_owned(),
                    });
                }
                Some(parsed_prefix.as_str().to_owned())
            }
        }
    };
    Ok((canonical_origin, canonical_prefix))
}

type CanonicalLoginScope = (
    String,
    Vec<String>,
    String,
    String,
    Vec<RoutineConsentGrant>,
);

fn canonicalize_login_scope(
    request: &AuthorizedLoginRequest,
    protected_domains: &[String],
) -> Result<CanonicalLoginScope, Refusal> {
    let (canonical_origin, canonical_prefix) = canonicalize_owner_tab_scope(
        &request.allowed_origin,
        Some(request.authenticated_url_prefix.as_str()),
        protected_domains,
    )?;
    let canonical_auth_prefix = canonical_prefix.ok_or_else(|| Refusal::InvalidConfiguration {
        detail: "authenticated_url_prefix is required".to_owned(),
    })?;
    if request.allowed_auth_origins.len() > MAX_ALLOWED_AUTH_ORIGINS {
        return Err(Refusal::InvalidConfiguration {
            detail: format!(
                "allowed_auth_origins must contain at most {MAX_ALLOWED_AUTH_ORIGINS} origins"
            ),
        });
    }
    let mut canonical_auth_origins = Vec::with_capacity(request.allowed_auth_origins.len());
    for raw_hop in &request.allowed_auth_origins {
        let (hop_origin, _) = canonicalize_owner_tab_scope(raw_hop, None, protected_domains)?;
        if hop_origin == canonical_origin {
            return Err(Refusal::InvalidConfiguration {
                detail: "allowed_auth_origins must not duplicate allowed_origin".to_owned(),
            });
        }
        if canonical_auth_origins
            .iter()
            .any(|seen| seen == &hop_origin)
        {
            return Err(Refusal::InvalidConfiguration {
                detail: "allowed_auth_origins must not contain duplicate origins".to_owned(),
            });
        }
        canonical_auth_origins.push(hop_origin);
    }
    let is_approved_origin = |candidate: &str| {
        candidate == canonical_origin || canonical_auth_origins.iter().any(|hop| hop == candidate)
    };
    let trimmed_login = request.login_url.trim();
    check_navigation_url(trimmed_login, protected_domains)?;
    let parsed_login = Url::parse(trimmed_login).map_err(|_| Refusal::InvalidConfiguration {
        detail: "login_url must be a valid http(s) URL".to_owned(),
    })?;
    if !matches!(parsed_login.scheme(), "http" | "https") {
        return Err(Refusal::ProtectedDomain);
    }
    if !parsed_login.username().is_empty() || parsed_login.password().is_some() {
        return Err(Refusal::InvalidConfiguration {
            detail: "login_url must not contain credentials".to_owned(),
        });
    }
    let login_origin = parsed_login.origin().ascii_serialization();
    if !is_approved_origin(&login_origin) {
        return Err(Refusal::InvalidConfiguration {
            detail: "login_url origin must match allowed_origin or allowed_auth_origins".to_owned(),
        });
    }
    let mut grants = Vec::with_capacity(request.allowed_routine_consents.len());
    for grant in &request.allowed_routine_consents {
        let (grant_origin, _) =
            canonicalize_owner_tab_scope(&grant.origin, None, protected_domains)?;
        if !is_approved_origin(&grant_origin) {
            return Err(Refusal::InvalidConfiguration {
                detail:
                    "routine consent grant origin must match allowed_origin or allowed_auth_origins"
                        .to_owned(),
            });
        }
        grants.push(RoutineConsentGrant {
            origin: grant_origin,
            scope: grant.scope.trim().to_owned(),
            expected_prompt_text: grant.expected_prompt_text.trim().to_owned(),
            button_label: grant.button_label.trim().to_owned(),
            decision: grant.decision,
        });
    }
    Ok((
        canonical_origin,
        canonical_auth_origins,
        parsed_login.as_str().to_owned(),
        canonical_auth_prefix,
        grants,
    ))
}

fn sanitize_detach_reason(raw: &str) -> String {
    let cleaned: String = raw
        .trim()
        .chars()
        .filter(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '_' | '-' | ' '))
        .take(64)
        .collect();
    if cleaned.is_empty() {
        "normal".to_owned()
    } else {
        cleaned
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use oxi_browser_use_contract::BrowserChannel;

    fn test_session_entry() -> SessionEntry {
        SessionEntry {
            id: "s-barrier-test".to_owned(),
            key: RegistrationKey {
                browser: BrowserChannel::Chrome,
                profile: "Default".to_owned(),
                install_id: "inst-1".to_owned(),
            },
            label: "login-test".to_owned(),
            caller: TaskIdentity {
                caller_device: "local".to_owned(),
                agent_id: "agent-1".to_owned(),
                task_id: "task-1".to_owned(),
                scoped_ci_task: false,
            },
            endpoint: Arc::new(CdpEndpoint::new("0123456789abcdef0123456789abcdef")),
            socket: PathBuf::from("/tmp/unused-test-cdp.sock"),
            ledger: Mutex::new(OwnedSession::new(
                "s-barrier-test",
                Generation::from_digest(&"a".repeat(64)),
            )),
            relay: Mutex::default(),
            last_activity: Mutex::new(Instant::now()),
            lifecycle: Mutex::default(),
            permit: Mutex::default(),
            stop: watch::Sender::new(false),
            cleanup: tokio::sync::Mutex::default(),
            borrowed: Mutex::default(),
            detached: Mutex::default(),
            login_barrier: Mutex::default(),
        }
    }

    #[test]
    fn resolver_handoff_requires_a_live_owned_tab_and_survives_a_cancelled_retry() {
        let entry = test_session_entry();
        let guard = entry.begin_blind_login().expect("begin");
        assert!(entry.hold_for_resolver(None).is_err());
        lock(&entry.ledger).record_owned(TabInfo {
            tab_id: 42,
            ..TabInfo::default()
        });
        assert!(entry.hold_for_resolver(Some(43)).is_err());
        assert_eq!(entry.hold_for_resolver(None), Ok(42));
        drop(guard);
        assert!(entry.cdp_barrier(None).is_some());
        assert!(entry.is_cdp_event_blocked(42));
        drop(entry.begin_blind_login().expect("retry"));
        assert!(entry.cdp_barrier(Some(43)).is_some());
        assert!(entry.is_cdp_event_blocked(43));
    }

    #[test]
    fn pending_login_handoff_enforces_session_wide_cdp_and_event_barrier() {
        let entry = test_session_entry();

        // Initially unblocked for browser-level commands, primary tab, and sibling tabs.
        assert!(entry.cdp_barrier(None).is_none());
        assert!(entry.cdp_barrier(Some(101)).is_none());
        assert!(entry.cdp_barrier(Some(202)).is_none());
        assert!(!entry.is_cdp_event_blocked(101));
        assert!(!entry.is_cdp_event_blocked(202));

        // While blind login is active, all commands and events are blocked session-wide.
        {
            let guard = entry.begin_blind_login();
            assert!(guard.is_ok());
            assert!(matches!(
                entry.cdp_barrier(None),
                Some(Refusal::UnauthorizedCaller { .. })
            ));
            assert!(matches!(
                entry.cdp_barrier(Some(202)),
                Some(Refusal::UnauthorizedCaller { .. })
            ));
            assert!(entry.is_cdp_event_blocked(202));

            // Transition into pending owner login handoff for tab 101 before dropping guard.
            lock(&entry.login_barrier)
                .pending_login_handoff_tabs
                .insert(101);
        }

        // After blind login ends, pending_login_handoff_tabs MUST STILL block the ENTIRE session:
        // browser-level commands (None -> Target.createTarget), the handoff tab (101), AND sibling tabs (202).
        assert!(!entry.is_blind_login_active());
        assert!(matches!(
            entry.cdp_barrier(None),
            Some(Refusal::UnauthorizedCaller { .. })
        ));
        assert!(matches!(
            entry.cdp_barrier(Some(101)),
            Some(Refusal::UnauthorizedCaller { .. })
        ));
        assert!(matches!(
            entry.cdp_barrier(Some(202)),
            Some(Refusal::UnauthorizedCaller { .. })
        ));
        assert!(entry.is_cdp_event_blocked(101));
        assert!(entry.is_cdp_event_blocked(202));

        // Clearing the last pending handoff tab lifts the session-wide barrier cleanly.
        lock(&entry.login_barrier)
            .pending_login_handoff_tabs
            .remove(&101);
        assert!(entry.cdp_barrier(None).is_none());
        assert!(entry.cdp_barrier(Some(101)).is_none());
        assert!(entry.cdp_barrier(Some(202)).is_none());
        assert!(!entry.is_cdp_event_blocked(101));
        assert!(!entry.is_cdp_event_blocked(202));
    }

    #[test]
    fn canonicalize_login_scope_enforces_bounded_auth_origins_and_protected_domains() {
        let base = AuthorizedLoginRequest {
            target: TargetRef {
                device: "local".to_owned(),
                browser: BrowserChannel::ChromeBeta,
                profile: "Default".to_owned(),
            },
            session_id: "sess-1".to_owned(),
            recovery_digest: "a".repeat(64),
            allowed_origin: "https://app.example:443".to_owned(),
            allowed_auth_origins: vec!["https://accounts.example:443".to_owned()],
            login_url: "https://accounts.example/reauth".to_owned(),
            authenticated_url_prefix: "/dashboard".to_owned(),
            tab_id: None,
            account_hint: None,
            purpose: "Cross-origin reauth".to_owned(),
            allowed_routine_consents: vec![],
            timeout_ms: 15_000,
        };
        let protected = vec!["bank.example".to_owned()];

        let (origin, hops, login_url, prefix, grants) =
            canonicalize_login_scope(&base, &protected).expect("valid cross-origin scope");
        assert_eq!(origin, "https://app.example");
        assert_eq!(hops, vec!["https://accounts.example".to_owned()]);
        assert_eq!(login_url, "https://accounts.example/reauth");
        assert_eq!(prefix, "https://app.example/dashboard");
        assert!(grants.is_empty());

        // Protected domain inside allowed_auth_origins fails closed with ProtectedDomain
        let protected_hop = AuthorizedLoginRequest {
            allowed_auth_origins: vec!["https://login.bank.example".to_owned()],
            login_url: "https://app.example/login".to_owned(),
            ..base.clone()
        };
        assert_eq!(
            canonicalize_login_scope(&protected_hop, &protected),
            Err(Refusal::ProtectedDomain)
        );

        // Wildcard hop fails closed
        let wildcard_hop = AuthorizedLoginRequest {
            allowed_auth_origins: vec!["https://*.accounts.example".to_owned()],
            login_url: "https://app.example/login".to_owned(),
            ..base.clone()
        };
        assert!(matches!(
            canonicalize_login_scope(&wildcard_hop, &protected),
            Err(Refusal::InvalidConfiguration { .. })
        ));

        // authenticated_url_prefix on an IdP hop fails closed
        let hop_prefix = AuthorizedLoginRequest {
            authenticated_url_prefix: "https://accounts.example/done".to_owned(),
            ..base.clone()
        };
        assert!(matches!(
            canonicalize_login_scope(&hop_prefix, &protected),
            Err(Refusal::InvalidConfiguration { .. })
        ));

        // >4 auth origins rejected
        let too_many = AuthorizedLoginRequest {
            allowed_auth_origins: vec![
                "https://idp1.example".to_owned(),
                "https://idp2.example".to_owned(),
                "https://idp3.example".to_owned(),
                "https://idp4.example".to_owned(),
                "https://idp5.example".to_owned(),
            ],
            login_url: "https://app.example/login".to_owned(),
            ..base
        };
        assert!(matches!(
            canonicalize_login_scope(&too_many, &protected),
            Err(Refusal::InvalidConfiguration { .. })
        ));
    }
}
