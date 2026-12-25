//! Failure-mode integration tests: circuit breaking and recovery, revocation races,
//! scoped CI grant expiry and rotation, stale socket recovery, and metadata-only export.

#![cfg(unix)]

use std::collections::{BTreeSet, HashMap};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use oxi_browser_use_client::mcp::McpServer;
use oxi_browser_use_client::page_driver::{
    PageCleanHtmlRequest, PageClickRequest, PageDriver, PageDriverError, PageDriverFuture,
    PageEndpoint, PageFillRequest, PageInspectRequest, PageLogsRequest, PageMarkdownRequest,
    PageNavigateRequest, PagePressRequest, PageScreenshotOutput, PageScreenshotRequest,
    PageSelectRequest, PageSnapshotRequest,
};
use oxi_browser_use_client::router::{
    CallerPolicy, CircuitBreakerConfig, CircuitState, HubRouter, HubRouterServer, ScopedCiGrant,
};
use oxi_browser_use_client::telemetry_adapter::REDACTED_LABEL;
use oxi_browser_use_client::{
    BoundedTelemetrySink, ClientError, LocalClient, OpenedSession, OtlpMetadataRecord,
    OtlpResourceMetadata, OxiBrowserUse, TelemetryEvent, TelemetryObserver, TelemetryOutcome,
    sanitize_bounded_label,
};
use oxi_browser_use_contract::{
    AuthorizedLoginOutcome, AuthorizedLoginReport, BrowserChannel, CleanupReport, OwnerTabLease,
    PROTOCOL_VERSION, Refusal, Reply, Request, TargetRef, TargetStatus, TaskIdentity,
    TelemetryMode, recovery_digest_hex,
};
use oxi_browser_use_transport::{
    CONTROL_PAYLOAD_LIMIT, CONTROL_REQUEST_LIMIT, DeviceTransportConfig, FleetConfig,
    FleetDeviceConfig, RemoteTransport, TransportError, TransportFuture, ValidatedSocketPath,
    bind_private_unix_listener, read_json_line, remove_stale_unix_socket, write_json_line,
};
use serde_json::Value;
use tokio::io::BufReader;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;

const HOUR: Duration = Duration::from_secs(3600);

static TEST_DIR_SEQ: AtomicUsize = AtomicUsize::new(0);

/// Short `/tmp` directory, because `sun_path` is limited to 104 bytes on macOS.
struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let seq = TEST_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let path = PathBuf::from(format!("/tmp/obu-fm-{tag}-{}-{seq}", std::process::id()));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).expect("create test directory");
        Self(path)
    }

    fn join(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Constructor of an error value that is not `Clone`.
type Produce<T> = fn() -> T;

/// How a [`FakeSpoke`] answers.
#[derive(Clone, Copy)]
enum Behavior {
    Healthy,
    TransportError(Produce<TransportError>),
    Refusal(Produce<Refusal>),
}

/// In-memory spoke daemon whose failures and open timing are controlled by the test.
struct FakeSpoke {
    behavior: Mutex<Behavior>,
    sends: AtomicUsize,
    next_session: AtomicUsize,
    sessions: Mutex<HashMap<String, TargetRef>>,
    /// Holds an open before the session exists.
    before_open: Semaphore,
    /// Holds the reply of an open after the session exists.
    after_open: Semaphore,
    /// Holds the reply of a revocation after it has drained the sessions.
    after_revoke: Semaphore,
}

impl Default for FakeSpoke {
    fn default() -> Self {
        Self {
            behavior: Mutex::new(Behavior::Healthy),
            sends: AtomicUsize::new(0),
            next_session: AtomicUsize::new(1),
            sessions: Mutex::default(),
            before_open: Semaphore::new(1),
            after_open: Semaphore::new(1),
            after_revoke: Semaphore::new(1),
        }
    }
}

impl FakeSpoke {
    fn set_behavior(&self, behavior: Behavior) {
        *self.behavior.lock().expect("lock behavior") = behavior;
    }

    fn sends(&self) -> usize {
        self.sends.load(Ordering::SeqCst)
    }

    fn live_sessions(&self) -> usize {
        self.sessions.lock().expect("lock sessions").len()
    }

    async fn handle(&self, request: Request) -> Reply {
        match request {
            Request::Status { .. } | Request::ListTargets => Reply::Status {
                protocol_version: PROTOCOL_VERSION,
                targets: vec![TargetStatus {
                    target: target("spoke-a"),
                    ready: true,
                    active_sessions: self.live_sessions(),
                    owner_review_groups: 0,
                    state: "ready".to_owned(),
                }],
            },
            Request::OpenSession { target, .. } => {
                let _held = self.before_open.acquire().await.expect("before_open");
                let number = self.next_session.fetch_add(1, Ordering::SeqCst);
                let session_id = format!("sess-{number}");
                self.sessions
                    .lock()
                    .expect("lock sessions")
                    .insert(session_id.clone(), target);
                let _held = self.after_open.acquire().await.expect("after_open");
                Reply::SessionOpened {
                    recovery_digest: recovery_digest_hex(session_id.as_bytes()),
                    session_id,
                }
            }
            Request::CloseSession { session_id, .. } => {
                let removed = self
                    .sessions
                    .lock()
                    .expect("lock sessions")
                    .remove(&session_id);
                match removed {
                    Some(_) => Reply::SessionClosed(CleanupReport {
                        session_id,
                        closed_tabs: 1,
                        surviving_tabs: 0,
                        preserved_tabs: 0,
                    }),
                    None => Reply::Refused(Refusal::BrowserUnavailable {
                        reason: "session_not_found".to_owned(),
                    }),
                }
            }
            Request::Revoke { target, .. } => {
                let drained_sessions = {
                    let mut sessions = self.sessions.lock().expect("lock sessions");
                    let before = sessions.len();
                    sessions.retain(|_, live| *live != target);
                    before - sessions.len()
                };
                let _held = self.after_revoke.acquire().await.expect("after_revoke");
                Reply::Revoked { drained_sessions }
            }
            Request::AttachOwnerTab { request, .. } => {
                let _held = self.before_open.acquire().await.expect("before_open");
                let number = self.next_session.fetch_add(1, Ordering::SeqCst);
                let session_id = format!("owner-sess-{number}");
                let lease_id = format!("lease-{number}");
                self.sessions
                    .lock()
                    .expect("lock sessions")
                    .insert(session_id.clone(), request.target);
                let _held = self.after_open.acquire().await.expect("after_open");
                Reply::OwnerTabAttached(OwnerTabLease {
                    lease_id,
                    recovery_digest: recovery_digest_hex(session_id.as_bytes()),
                    session_id,
                    tab_id: request.tab_id.unwrap_or(55),
                    allowed_origin: request.allowed_origin,
                    url_prefix: request.url_prefix,
                    purpose: request.purpose,
                    task_id: request.task_id,
                    agent_id: request.agent_id,
                    granted_at_unix_ms: 1_000,
                    expires_at_unix_ms: 301_000,
                })
            }
            Request::DetachOwnerTab {
                lease_id,
                recovery_digest,
                reason,
                ..
            } => {
                let mut sessions = self.sessions.lock().expect("lock sessions");
                let key = sessions
                    .keys()
                    .find(|id| recovery_digest_hex(id.as_bytes()) == recovery_digest)
                    .cloned();
                match key {
                    Some(session_id) => {
                        sessions.remove(&session_id);
                        Reply::OwnerTabDetached {
                            lease_id,
                            session_id,
                            tab_id: 55,
                            tab_preserved: true,
                            reason,
                        }
                    }
                    None => Reply::Refused(Refusal::BrowserUnavailable {
                        reason: "lease_not_found".to_owned(),
                    }),
                }
            }
            Request::OwnerTabAudit { .. } => Reply::OwnerTabAudit {
                entries: Vec::new(),
            },
            Request::SessionLogin { request, .. } => Reply::SessionLogin(AuthorizedLoginReport {
                session_id: request.session_id,
                tab_id: request.tab_id.unwrap_or(11),
                outcome: AuthorizedLoginOutcome::Authenticated,
                handoff_reason: None,
                final_origin: request.allowed_origin,
                final_path: "/dashboard".to_owned(),
                autofill_used: true,
                consent_accepted: false,
                recovered_popup: false,
                elapsed_ms: 10,
                credential_source: None,
                credential_id: None,
            }),
        }
    }
}

impl RemoteTransport for FakeSpoke {
    fn kind(&self) -> &'static str {
        "fake"
    }

    fn send<'a>(
        &'a self,
        request: &'a Request,
    ) -> TransportFuture<'a, Result<Reply, TransportError>> {
        Box::pin(async move {
            self.sends.fetch_add(1, Ordering::SeqCst);
            let behavior = *self.behavior.lock().expect("lock behavior");
            match behavior {
                Behavior::Healthy => Ok(self.handle(request.clone()).await),
                Behavior::TransportError(error) => Err(error()),
                Behavior::Refusal(refusal) => Ok(Reply::Refused(refusal())),
            }
        })
    }
}

fn target(device: &str) -> TargetRef {
    TargetRef {
        device: device.to_owned(),
        browser: BrowserChannel::ChromeBeta,
        profile: "Default".to_owned(),
    }
}

fn owner() -> TaskIdentity {
    TaskIdentity {
        caller_device: "hub".to_owned(),
        agent_id: "operator".to_owned(),
        task_id: "task-1".to_owned(),
        scoped_ci_task: false,
    }
}

fn ci_task() -> TaskIdentity {
    TaskIdentity {
        caller_device: "ci-burst-1".to_owned(),
        agent_id: "ci-runner".to_owned(),
        task_id: "ci-e2e".to_owned(),
        scoped_ci_task: true,
    }
}

fn device(device_id: &str, socket_path: PathBuf) -> FleetDeviceConfig {
    FleetDeviceConfig {
        device_id: device_id.to_owned(),
        transport: DeviceTransportConfig::ForwardedUnix { socket_path },
        allowed_callers: Vec::new(),
        intermittent: false,
        sleeping: false,
        timeout_ms: 5_000,
        declared_targets: Vec::new(),
    }
}

fn owner_policy() -> CallerPolicy {
    CallerPolicy::new().with_owned_hosts(vec!["hub".to_owned()])
}

/// Router whose devices are all [`FakeSpoke`]s.
fn fake_router(spokes: &[(&str, &Arc<FakeSpoke>)], policy: CallerPolicy) -> HubRouter {
    let fleet = FleetConfig {
        local_device: Some("hub".to_owned()),
        default_allowed_callers: Vec::new(),
        devices: spokes
            .iter()
            .map(|(id, _)| device(id, PathBuf::from("/tmp/obu-fm-unused.sock")))
            .collect(),
    };
    let transports = spokes
        .iter()
        .map(|(id, spoke)| {
            let transport: Arc<dyn RemoteTransport> = Arc::<FakeSpoke>::clone(spoke);
            ((*id).to_owned(), transport)
        })
        .collect();
    HubRouter::with_custom_transports(fleet, policy, transports).expect("build router")
}

fn breaker(failure_threshold: u32, base_backoff: Duration) -> CircuitBreakerConfig {
    CircuitBreakerConfig {
        failure_threshold,
        base_backoff,
        max_backoff: base_backoff,
    }
}

async fn open(router: &HubRouter) -> Result<OpenedSession, ClientError> {
    router
        .open_session(target("spoke-a"), owner(), "label".to_owned())
        .await
}

fn refusal<T>(result: Result<T, ClientError>) -> Refusal {
    match result {
        Err(ClientError::Refused(refusal)) => refusal,
        Err(_) => panic!("expected a refusal, got another client error"),
        Ok(_) => panic!("expected a refusal, got success"),
    }
}

fn denial_reason<T>(result: Result<T, ClientError>) -> String {
    match refusal(result) {
        Refusal::UnauthorizedCaller { reason } => reason,
        _ => panic!("expected an unauthorized caller refusal"),
    }
}

async fn eventually(what: &str, condition: impl Fn() -> bool) {
    let wait = async {
        while !condition() {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    };
    if tokio::time::timeout(Duration::from_secs(10), wait)
        .await
        .is_err()
    {
        panic!("timed out waiting: {what}");
    }
}

// --- 1. Circuit breaking and recovery ---------------------------------------------------

/// Serve a [`FakeSpoke`] on a real socket, or drop every connection after its request.
fn serve_spoke(
    socket_path: PathBuf,
    spoke: Arc<FakeSpoke>,
    drop_mid_flight: bool,
) -> tokio::task::JoinHandle<()> {
    let socket = ValidatedSocketPath::new(socket_path).expect("valid socket path");
    let listener = bind_private_unix_listener(&socket).expect("bind spoke socket");
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let mut reader = BufReader::new(stream);
            let request: Request = read_json_line(&mut reader, CONTROL_REQUEST_LIMIT)
                .await
                .expect("read request")
                .expect("request present");
            if drop_mid_flight {
                continue;
            }
            let reply = spoke.handle(request).await;
            write_json_line(&mut reader.into_inner(), &reply, CONTROL_PAYLOAD_LIMIT)
                .await
                .expect("write reply");
        }
    })
}

async fn stop(server: tokio::task::JoinHandle<()>) {
    server.abort();
    let _ = server.await;
}

#[tokio::test]
async fn mid_flight_tunnel_drop_opens_circuit_and_probe_restores_routing() {
    let dir = TempDir::new("drop");
    let socket = dir.join("spoke.sock");
    let fleet = FleetConfig {
        local_device: Some("hub".to_owned()),
        default_allowed_callers: Vec::new(),
        devices: vec![device("spoke-a", socket.clone())],
    };
    let router = HubRouter::from_fleet(fleet, owner_policy())
        .expect("build router")
        .with_circuit_breaker(breaker(2, Duration::from_secs(1)));
    let spoke = Arc::new(FakeSpoke::default());

    // The tunnel dies between request and reply, then disappears.
    let dropping = serve_spoke(socket.clone(), Arc::clone(&spoke), true);
    let first = refusal(open(&router).await);
    assert!(matches!(
        first,
        Refusal::BrowserUnavailable { reason } if reason.starts_with("daemon_stopped:")
    ));
    assert_eq!(
        router.device_circuit_state("spoke-a"),
        Some(CircuitState::Closed)
    );
    stop(dropping).await;
    let second = refusal(open(&router).await);
    assert!(matches!(
        second,
        Refusal::BrowserUnavailable { reason } if reason.starts_with("tunnel_unreachable:")
    ));
    assert_eq!(
        router.device_circuit_state("spoke-a"),
        Some(CircuitState::Open)
    );

    // Even with the spoke back, calls fail fast until the backoff has elapsed. The new
    // server also has to recover the socket file left behind by the first one.
    let healthy = serve_spoke(socket, Arc::clone(&spoke), false);
    let fast = refusal(open(&router).await);
    assert!(matches!(
        fast,
        Refusal::BrowserUnavailable { reason }
            if reason.starts_with("tunnel_unreachable: circuit open")
    ));
    assert_eq!(spoke.live_sessions(), 0);

    tokio::time::sleep(Duration::from_millis(1_100)).await;
    let opened = open(&router).await.expect("half-open probe succeeds");
    assert!(!opened.session_id.is_empty());
    assert_eq!(
        router.device_circuit_state("spoke-a"),
        Some(CircuitState::Closed)
    );
    open(&router).await.expect("routing restored");
    assert_eq!(router.tracked_session_count(&target("spoke-a")).await, 2);
    assert_eq!(spoke.live_sessions(), 2);
    stop(healthy).await;
}

#[tokio::test]
async fn open_circuit_fails_fast_with_accurate_diagnostics_and_resets_manually() {
    let cases: [(Produce<TransportError>, &str); 3] = [
        (
            || TransportError::DeviceSleeping {
                device: "spoke-a".to_owned(),
            },
            "device_sleeping",
        ),
        (
            || TransportError::Timeout { timeout_ms: 5_000 },
            "tunnel_unreachable",
        ),
        (
            || TransportError::DaemonStopped {
                device: "spoke-a".to_owned(),
                detail: "connection refused".to_owned(),
            },
            "daemon_stopped",
        ),
    ];
    for (error, diagnostic) in cases {
        let spoke = Arc::new(FakeSpoke::default());
        let other = Arc::new(FakeSpoke::default());
        let router = fake_router(&[("spoke-a", &spoke), ("spoke-b", &other)], owner_policy())
            .with_circuit_breaker(breaker(1, HOUR));
        spoke.set_behavior(Behavior::TransportError(error));
        assert!(open(&router).await.is_err());
        assert_eq!(spoke.sends(), 1);

        // Neither calls nor status queries touch the transport any more.
        match refusal(open(&router).await) {
            Refusal::DeviceSleeping { .. } => assert_eq!(diagnostic, "device_sleeping"),
            Refusal::BrowserUnavailable { reason } => {
                assert!(reason.starts_with(&format!("{diagnostic}: circuit open")));
            }
            _ => panic!("unexpected refusal kind"),
        }
        let status = router
            .status(Some(target("spoke-a")))
            .await
            .expect("status of offline device");
        assert_eq!(status.targets[0].state, diagnostic);
        assert_eq!(spoke.sends(), 1);

        // Other devices are not affected.
        router
            .open_session(target("spoke-b"), owner(), "label".to_owned())
            .await
            .expect("other device still routes");

        spoke.set_behavior(Behavior::Healthy);
        assert!(router.reset_device("spoke-a"));
        open(&router).await.expect("reset restores routing");
        assert!(!router.reset_device("unknown"));
        assert_eq!(router.device_circuit_state("unknown"), None);
    }
}

#[tokio::test]
async fn profile_level_refusals_are_reported_without_opening_the_circuit() {
    let cases: [(Produce<Refusal>, &str); 2] = [
        (
            || Refusal::BrowserUnavailable {
                reason: "extension_disconnected".to_owned(),
            },
            "extension_disconnected",
        ),
        (
            || Refusal::PolicyUnreadable {
                detail: "permission denied".to_owned(),
            },
            "policy_unreadable",
        ),
    ];
    for (reported, diagnostic) in cases {
        let spoke = Arc::new(FakeSpoke::default());
        let router = fake_router(&[("spoke-a", &spoke)], owner_policy())
            .with_circuit_breaker(breaker(1, HOUR));
        spoke.set_behavior(Behavior::Refusal(reported));
        assert_eq!(refusal(open(&router).await), reported());
        let targets = router.list_targets().await.expect("list targets");
        assert_eq!(targets[0].state, diagnostic);
        assert_eq!(
            router.device_circuit_state("spoke-a"),
            Some(CircuitState::Closed)
        );
    }
}

#[tokio::test]
async fn half_open_circuit_sends_one_probe_for_many_callers() {
    let spoke = Arc::new(FakeSpoke {
        before_open: Semaphore::new(0),
        ..FakeSpoke::default()
    });
    let router = fake_router(&[("spoke-a", &spoke)], owner_policy())
        .with_circuit_breaker(breaker(1, Duration::ZERO));
    spoke.set_behavior(Behavior::TransportError(|| TransportError::UnexpectedEof));
    assert!(open(&router).await.is_err());
    spoke.set_behavior(Behavior::Healthy);

    let probing = {
        let router = router.clone();
        tokio::spawn(async move { open(&router).await })
    };
    eventually("probe reaches the spoke", || spoke.sends() == 2).await;
    assert_eq!(
        router.device_circuit_state("spoke-a"),
        Some(CircuitState::HalfOpen)
    );
    for _ in 0..8 {
        assert!(open(&router).await.is_err());
    }
    assert_eq!(spoke.sends(), 2);

    // A cancelled probe must not block the next one.
    probing.abort();
    let _ = probing.await;
    spoke.before_open.add_permits(1);
    open(&router).await.expect("next caller becomes the probe");
    assert_eq!(
        router.device_circuit_state("spoke-a"),
        Some(CircuitState::Closed)
    );
}

#[tokio::test]
async fn revocation_reaches_a_recovered_device_through_an_open_circuit() {
    let spoke = Arc::new(FakeSpoke::default());
    let router =
        fake_router(&[("spoke-a", &spoke)], owner_policy()).with_circuit_breaker(breaker(1, HOUR));
    open(&router).await.expect("open session");
    spoke.set_behavior(Behavior::TransportError(|| TransportError::UnexpectedEof));
    assert!(open(&router).await.is_err());
    // A failed revocation keeps the session tracked as possibly live.
    assert!(
        router
            .revoke(target("spoke-a"), "owner".to_owned())
            .await
            .is_err()
    );
    assert_eq!(router.tracked_session_count(&target("spoke-a")).await, 1);

    spoke.set_behavior(Behavior::Healthy);
    let report = router
        .revoke(target("spoke-a"), "owner".to_owned())
        .await
        .expect("revocation bypasses the open circuit");
    assert_eq!(report.drained_sessions, 1);
    assert_eq!(router.tracked_session_count(&target("spoke-a")).await, 0);
    open(&router).await.expect("success closed the circuit");
}

// --- 2. Revocation races ----------------------------------------------------------------

#[tokio::test]
async fn revoke_invalidates_opens_in_flight_on_either_side_of_the_drain() {
    // `before_open`: the device creates the session after it has processed the revocation.
    // `after_open`: the revocation drains the session before its open reply arrives.
    for hold_before in [true, false] {
        let held = || Semaphore::new(0);
        let spoke = Arc::new(if hold_before {
            FakeSpoke {
                before_open: held(),
                ..FakeSpoke::default()
            }
        } else {
            FakeSpoke {
                after_open: held(),
                ..FakeSpoke::default()
            }
        });
        let router = fake_router(&[("spoke-a", &spoke)], owner_policy());
        let opening = {
            let router = router.clone();
            tokio::spawn(async move { open(&router).await })
        };
        eventually("open reaches the spoke", || {
            spoke.sends() == 1 && (hold_before || spoke.live_sessions() == 1)
        })
        .await;

        let report = router
            .revoke(target("spoke-a"), "owner".to_owned())
            .await
            .expect("revoke");
        assert_eq!(report.drained_sessions, usize::from(!hold_before));
        spoke.before_open.add_permits(1);
        spoke.after_open.add_permits(1);

        let result = opening.await.expect("join open");
        assert_eq!(denial_reason(result), "session_revoked_during_open");
        assert_eq!(spoke.live_sessions(), 0);
        assert_eq!(router.tracked_session_count(&target("spoke-a")).await, 0);
        open(&router).await.expect("later opens work again");
    }
}

#[tokio::test]
async fn opens_are_refused_while_a_revocation_is_in_flight() {
    let spoke = Arc::new(FakeSpoke {
        after_revoke: Semaphore::new(0),
        ..FakeSpoke::default()
    });
    let router = fake_router(&[("spoke-a", &spoke)], owner_policy());
    let revoking = {
        let router = router.clone();
        tokio::spawn(async move { router.revoke(target("spoke-a"), "owner".to_owned()).await })
    };
    eventually("revocation reaches the spoke", || spoke.sends() == 1).await;
    assert_eq!(
        denial_reason(open(&router).await),
        "session_revoked_during_open"
    );
    assert_eq!(spoke.sends(), 1);

    // A cancelled revocation must not lock the target.
    revoking.abort();
    let _ = revoking.await;
    open(&router).await.expect("opens are admitted again");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_clients_and_revocations_leave_a_consistent_state() {
    let dir = TempDir::new("race");
    let spoke = Arc::new(FakeSpoke::default());
    let router = Arc::new(fake_router(&[("spoke-a", &spoke)], owner_policy()));
    let hub = HubRouterServer::bind(dir.join("hub.sock"), Arc::clone(&router))
        .expect("bind hub")
        .spawn();

    let mut tasks = JoinSet::new();
    for client_index in 0..6 {
        let client = LocalClient::new(hub.socket_path().to_path_buf()).expect("client");
        tasks.spawn(async move {
            for round in 0..20 {
                if client_index < 2 {
                    client
                        .revoke(target("spoke-a"), "owner".to_owned())
                        .await
                        .expect("revoke");
                    continue;
                }
                let opened = client
                    .open_session(target("spoke-a"), owner(), format!("round-{round}"))
                    .await;
                if let Err(err) = opened {
                    assert_eq!(denial_reason::<()>(Err(err)), "session_revoked_during_open");
                }
            }
        });
    }
    while let Some(joined) = tasks.join_next().await {
        joined.expect("client task");
    }

    // The router tracks exactly the sessions that are live on the device.
    assert_eq!(
        router.tracked_session_count(&target("spoke-a")).await,
        spoke.live_sessions()
    );
    router
        .revoke(target("spoke-a"), "owner".to_owned())
        .await
        .expect("final revoke");
    assert_eq!(router.tracked_session_count(&target("spoke-a")).await, 0);
    assert_eq!(spoke.live_sessions(), 0);
    hub.shutdown().await;
}

// --- 3. Scoped CI grants ----------------------------------------------------------------

fn grant(key_id: &str, token: &str) -> ScopedCiGrant {
    ScopedCiGrant::new("ci-burst-1", "ci-e2e")
        .with_key_id(key_id)
        .with_token_secret(token.as_bytes())
        .with_allowed_targets(vec!["spoke-a".to_owned()])
}

async fn open_ci(
    router: &HubRouter,
    device: &str,
    token: &str,
) -> Result<OpenedSession, ClientError> {
    router
        .open_session_with_token(target(device), ci_task(), "ci".to_owned(), Some(token))
        .await
}

#[tokio::test]
async fn expired_grants_are_refused_and_keys_rotate_independently() {
    let spoke = Arc::new(FakeSpoke::default());
    let router = fake_router(&[("spoke-a", &spoke)], CallerPolicy::new());
    let (old, new) = ("synthetic-old", "synthetic-new");

    router
        .grant_ci_task(grant("expired", old).with_expires_at_unix_ms(1))
        .await
        .expect("add expired grant");
    assert_eq!(
        denial_reason(open_ci(&router, "spoke-a", old).await),
        "ci_task_grant_expired"
    );
    assert_eq!(
        denial_reason(open_ci(&router, "spoke-a", new).await),
        "ci_task_token_invalid"
    );

    // Both keys work during the overlap, then the old one is revoked on its own.
    assert!(
        router
            .revoke_ci_task_key("ci-burst-1", "ci-e2e", "expired")
            .await
    );
    router
        .grant_ci_task(grant("key-1", old))
        .await
        .expect("add old key");
    router
        .rotate_ci_task(grant("key-2", new), Some(u64::MAX))
        .await
        .expect("rotate with overlap");
    assert!(open_ci(&router, "spoke-a", old).await.is_ok());
    assert!(open_ci(&router, "spoke-a", new).await.is_ok());
    assert!(
        router
            .revoke_ci_task_key("ci-burst-1", "ci-e2e", "key-1")
            .await
    );
    assert!(
        !router
            .revoke_ci_task_key("ci-burst-1", "ci-e2e", "key-1")
            .await
    );
    assert_eq!(
        denial_reason(open_ci(&router, "spoke-a", old).await),
        "ci_task_token_invalid"
    );
    assert!(open_ci(&router, "spoke-a", new).await.is_ok());

    // An elapsed overlap and a rotation without overlap both end the previous key.
    router
        .rotate_ci_task(grant("key-3", old), Some(1))
        .await
        .expect("rotate with elapsed overlap");
    assert_eq!(
        denial_reason(open_ci(&router, "spoke-a", new).await),
        "ci_task_grant_expired"
    );
    router
        .rotate_ci_task(grant("key-4", new), None)
        .await
        .expect("rotate without overlap");
    assert_eq!(
        denial_reason(open_ci(&router, "spoke-a", old).await),
        "ci_task_token_invalid"
    );
    assert!(open_ci(&router, "spoke-a", new).await.is_ok());

    // A key name identifies one grant only.
    assert!(matches!(
        refusal(router.grant_ci_task(grant("key-4", old)).await),
        Refusal::InvalidConfiguration { .. }
    ));
}

#[test]
fn grant_expiry_is_exact_and_optional_in_configuration() {
    let policy = CallerPolicy::from_toml_str(
        r#"
[[scoped_ci_grants]]
caller_device = "ci-burst-1"
task_id = "ci-e2e"
key_id = "key-1"
expires_at_unix_ms = 1000

[[scoped_ci_grants]]
caller_device = "ci-burst-1"
task_id = "ci-forever"
"#,
    )
    .expect("parse policy");
    let authorize_at = |caller: &TaskIdentity, now| {
        policy
            .authorize_at(caller, "spoke-a", &[], &[], None, now)
            .is_ok()
    };
    assert!(authorize_at(&ci_task(), 999));
    assert!(!authorize_at(&ci_task(), 1000));
    let forever = TaskIdentity {
        task_id: "ci-forever".to_owned(),
        ..ci_task()
    };
    assert!(authorize_at(&forever, u64::MAX));

    let duplicate_keys = CallerPolicy::new()
        .with_scoped_ci_grant(ScopedCiGrant::new("ci-burst-1", "ci-e2e").with_key_id("key-1"))
        .with_scoped_ci_grant(ScopedCiGrant::new("ci-burst-1", "ci-e2e").with_key_id("key-1"));
    assert!(duplicate_keys.validate().is_err());
    let invalid_key = ScopedCiGrant::new("ci-burst-1", "ci-e2e").with_key_id("key 1");
    assert!(invalid_key.validate().is_err());
}

#[tokio::test]
async fn ci_task_for_one_device_is_denied_on_another() {
    let (spoke_a, spoke_b) = (
        Arc::new(FakeSpoke::default()),
        Arc::new(FakeSpoke::default()),
    );
    let token = "synthetic-scoped";
    let router = fake_router(
        &[("spoke-a", &spoke_a), ("spoke-b", &spoke_b)],
        CallerPolicy::new().with_scoped_ci_grant(grant("key-1", token)),
    );
    assert!(open_ci(&router, "spoke-a", token).await.is_ok());
    assert_eq!(
        denial_reason(open_ci(&router, "spoke-b", token).await),
        "ci_task_target_not_allowed"
    );

    // Claiming to be an interactive caller does not help either.
    let escalated = TaskIdentity {
        scoped_ci_task: false,
        ..ci_task()
    };
    let result = router
        .open_session_with_token(target("spoke-b"), escalated, "ci".to_owned(), Some(token))
        .await;
    assert_eq!(denial_reason(result), "caller_host_not_owned");
    assert_eq!(spoke_b.sends(), 0);
}

#[tokio::test]
async fn grant_revoked_during_open_leaves_no_session() {
    let spoke = Arc::new(FakeSpoke {
        after_open: Semaphore::new(0),
        ..FakeSpoke::default()
    });
    let token = "synthetic-race";
    let router = fake_router(
        &[("spoke-a", &spoke)],
        CallerPolicy::new().with_scoped_ci_grant(grant("key-1", token)),
    );
    let opening = {
        let router = router.clone();
        tokio::spawn(async move { open_ci(&router, "spoke-a", token).await })
    };
    eventually("session exists on the spoke", || spoke.live_sessions() == 1).await;
    assert!(router.revoke_ci_task("ci-burst-1", "ci-e2e").await);
    spoke.after_open.add_permits(1);
    assert_eq!(
        denial_reason(opening.await.expect("join open")),
        "untrusted_ci_task"
    );
    assert_eq!(spoke.live_sessions(), 0);
    assert_eq!(router.tracked_session_count(&target("spoke-a")).await, 0);
}

// --- 4. Stale sockets -------------------------------------------------------------------

fn is_in_use<T>(result: Result<T, TransportError>) -> bool {
    matches!(
        result,
        Err(TransportError::Io(err)) if err.kind() == std::io::ErrorKind::AddrInUse
    )
}

#[tokio::test]
async fn stale_socket_is_recovered_but_a_live_one_is_kept() {
    let dir = TempDir::new("stale");
    let path = dir.join("hub.sock");
    let socket = ValidatedSocketPath::new(path.clone()).expect("valid path");
    assert!(!remove_stale_unix_socket(&socket).expect("nothing to remove"));

    let listener = bind_private_unix_listener(&socket).expect("first bind");
    assert!(is_in_use(remove_stale_unix_socket(&socket)));
    assert!(is_in_use(bind_private_unix_listener(&socket)));
    let router = Arc::new(fake_router(&[], CallerPolicy::new()));
    assert!(HubRouterServer::bind(path.clone(), router).is_err());

    // The refused attempts neither replaced the socket nor queued a connection on it.
    let client = tokio::net::UnixStream::connect(&path);
    let (connected, accepted) = tokio::join!(client, listener.accept());
    assert!(connected.is_ok() && accepted.is_ok());

    drop(listener);
    assert!(path.exists());
    let rebound = bind_private_unix_listener(&socket).expect("recover stale socket");
    drop(rebound);
    assert!(remove_stale_unix_socket(&socket).expect("remove stale socket"));
    assert!(!path.exists());
}

#[tokio::test]
async fn symlinks_and_regular_files_are_never_removed() {
    let dir = TempDir::new("link");
    let path = dir.join("hub.sock");
    let socket = ValidatedSocketPath::new(path.clone()).expect("valid path");

    // The link appears after validation and points to a stale socket.
    let victim = dir.join("victim.sock");
    drop(std::os::unix::net::UnixListener::bind(&victim).expect("bind victim"));
    std::os::unix::fs::symlink(&victim, &path).expect("create symlink");
    assert!(matches!(
        remove_stale_unix_socket(&socket),
        Err(TransportError::InvalidSocketPath(_))
    ));
    assert!(bind_private_unix_listener(&socket).is_err());
    assert!(ValidatedSocketPath::new(path.clone()).is_err());
    assert!(victim.exists());
    assert!(path.is_symlink());

    std::fs::remove_file(&path).expect("remove symlink");
    std::fs::write(&path, b"data").expect("write regular file");
    assert!(matches!(
        remove_stale_unix_socket(&socket),
        Err(TransportError::InvalidSocketPath(_))
    ));
    assert!(path.is_file());
}

// --- 5. Metadata-only telemetry export --------------------------------------------------

#[tokio::test]
async fn every_mode_exports_metadata_only() {
    let mut exported = Vec::new();
    for mode in [
        TelemetryMode::Off,
        TelemetryMode::Standard,
        TelemetryMode::Full,
    ] {
        let sink = Arc::new(BoundedTelemetrySink::new(16).with_mode(mode));
        let spoke = Arc::new(FakeSpoke::default());
        // The router stays in `full` mode, so only the sink enforces the mode under test.
        let router = fake_router(&[("spoke-a", &spoke)], owner_policy())
            .with_telemetry_mode(TelemetryMode::Full)
            .with_telemetry_observer(Arc::<BoundedTelemetrySink>::clone(&sink));
        let opened = router
            .open_session(
                target("spoke-a"),
                owner(),
                "https://private.example/account".to_owned(),
            )
            .await
            .expect("open session");
        let session_id = opened.session_id.clone();
        router
            .close_session(target("spoke-a"), session_id, opened.recovery_digest, false)
            .await
            .expect("close session");
        router
            .revoke(target("spoke-a"), "private reason".to_owned())
            .await
            .expect("revoke");

        let events: Vec<TelemetryEvent> = sink
            .drain()
            .iter()
            .map(|record| TelemetryEvent {
                duration_ms: 0,
                ..record.event().clone()
            })
            .collect();
        exported.push(events);
    }
    assert!(exported[0].is_empty());
    assert_eq!(exported[1].len(), 3);
    assert_eq!(exported[1], exported[2]);

    let records: Vec<OtlpMetadataRecord> = exported[2]
        .iter()
        .map(|event| OtlpMetadataRecord::from_event(event, 7))
        .collect();
    let bytes = OtlpMetadataRecord::encode_batch(&OtlpResourceMetadata::default(), &records)
        .expect("encode batch");
    let text = String::from_utf8(bytes).expect("UTF-8 batch");
    let proto_bytes =
        OtlpMetadataRecord::encode_otlp_protobuf(&OtlpResourceMetadata::default(), &records);
    assert!(!proto_bytes.is_empty());
    for private in ["private", "https", "Default", "sess-", "operator", "task-1"] {
        assert!(!text.contains(private));
        assert!(
            !proto_bytes
                .windows(private.len())
                .any(|window| window == private.as_bytes())
        );
    }
}

#[test]
fn batches_follow_the_otlp_json_encoding() {
    let event = TelemetryEvent::new("close_session", TelemetryOutcome::Refused, 42)
        .with_device_id(Some("spoke-a"))
        .with_browser_channel(Some(BrowserChannel::ChromeBeta))
        .with_refusal_code(Some("cleanup_unconfirmed"))
        .with_tab_count(Some(2));
    let record = OtlpMetadataRecord::from_event(&event, 1_700_000_000_000_000_001);
    let resource = OtlpResourceMetadata::new("fleet-cli", "1.2.3").with_device_id("hub");
    let bytes = OtlpMetadataRecord::encode_batch(&resource, &[record]).expect("encode batch");
    let batch: Value = serde_json::from_slice(&bytes).expect("parse batch");
    let expected: Value = serde_json::from_str(&format!(
        r#"{{"resourceLogs": [{{
            "resource": {{"attributes": [
                {{"key": "service.name", "value": {{"stringValue": "fleet-cli"}}}},
                {{"key": "service.version", "value": {{"stringValue": "1.2.3"}}}},
                {{"key": "device.id", "value": {{"stringValue": "hub"}}}}
            ]}},
            "scopeLogs": [{{
                "scope": {{"name": "oxi-browser-use-client", "version": "{}"}},
                "logRecords": [{{
                    "timeUnixNano": "1700000000000000001",
                    "observedTimeUnixNano": "1700000000000000001",
                    "severityNumber": 13,
                    "severityText": "WARN",
                    "eventName": "close_session",
                    "body": {{"stringValue": "close_session"}},
                    "attributes": [
                        {{"key": "event_name", "value": {{"stringValue": "close_session"}}}},
                        {{"key": "outcome", "value": {{"stringValue": "refused"}}}},
                        {{"key": "duration_ms", "value": {{"intValue": "42"}}}},
                        {{"key": "device_id", "value": {{"stringValue": "spoke-a"}}}},
                        {{"key": "browser_channel", "value": {{"stringValue": "chrome-beta"}}}},
                        {{"key": "refusal_code", "value": {{"stringValue": "cleanup_unconfirmed"}}}},
                        {{"key": "tab_count", "value": {{"intValue": "2"}}}}
                    ]
                }}]
            }}]
        }}]}}"#,
        env!("CARGO_PKG_VERSION")
    ))
    .expect("parse expected batch");
    assert_eq!(batch, expected);
}

#[test]
fn sink_drops_oldest_records_and_off_discards_the_buffer() {
    let sink = BoundedTelemetrySink::new(3);
    let record = |duration_ms| {
        sink.record(TelemetryEvent::new(
            "status",
            TelemetryOutcome::Ok,
            duration_ms,
        ));
    };
    (0..5).for_each(record);
    assert_eq!(sink.len(), 3);
    assert_eq!(sink.dropped_count(), 2);
    let kept: Vec<u64> = sink
        .drain()
        .iter()
        .map(|record| record.event().duration_ms)
        .collect();
    assert_eq!(kept, [2, 3, 4]);
    assert!(sink.is_empty());

    record(5);
    sink.set_mode(TelemetryMode::Off);
    record(6);
    sink.set_mode(TelemetryMode::Standard);
    assert_eq!(sink.dropped_count(), 2);
    let batch = sink
        .drain_otlp_json(&OtlpResourceMetadata::default())
        .expect("encode batch");
    assert!(batch.is_none());
    assert!(
        sink.drain_otlp_protobuf(&OtlpResourceMetadata::default())
            .is_none()
    );
}

#[test]
fn hostile_labels_never_reach_an_export() {
    let hostile = [
        String::new(),
        "http://private.example/a".to_owned(),
        "HTTPS://private.example/a?b=c".to_owned(),
        "chrome-extension://abcdef/page.html".to_owned(),
        "file:///home/user/notes".to_owned(),
        "https%3A%2F%2Fprivate.example".to_owned(),
        "Bearer abc".to_owned(),
        "bearer-abc".to_owned(),
        "sk-synthetic".to_owned(),
        "spoke.sk-synthetic".to_owned(),
        "ghp_synthetic".to_owned(),
        "Cookie".to_owned(),
        "set-cookie".to_owned(),
        "Authorization".to_owned(),
        "person@mail.example".to_owned(),
        "eyJhbGciOiJ9.eyJzdWIiOiJ4In0.c2lnbmF0dXJl".to_owned(),
        "abcdefghijk.abcdefghijk.abcdefghijk".to_owned(),
        "<html>".to_owned(),
        "line\nbreak".to_owned(),
        "a".repeat(32),
        "a-".repeat(40),
        recovery_digest_hex(b"synthetic"),
    ];
    let allowed_keys: BTreeSet<&str> = [
        "event_name",
        "outcome",
        "duration_ms",
        "device_id",
        "refusal_code",
    ]
    .into_iter()
    .collect();
    for (index, label) in hostile.iter().enumerate() {
        assert!(
            sanitize_bounded_label(label) == REDACTED_LABEL,
            "hostile label {index} was accepted"
        );
        // Public fields can bypass the clamping constructors.
        let event = TelemetryEvent {
            event_name: label.clone(),
            device_id: Some(label.clone()),
            refusal_code: Some(label.clone()),
            ..TelemetryEvent::new("status", TelemetryOutcome::Error, 1)
        };
        let resource = OtlpResourceMetadata::new(label, label).with_device_id(label);
        let sink = BoundedTelemetrySink::default();
        sink.record(event);
        let bytes = sink
            .drain_otlp_json(&resource)
            .expect("encode batch")
            .expect("one record");
        let batch: Value = serde_json::from_slice(&bytes).expect("parse batch");
        let resource_logs = &batch["resourceLogs"][0];
        for attribute in resource_logs["resource"]["attributes"]
            .as_array()
            .expect("resource attributes")
        {
            assert!(attribute["value"]["stringValue"] == REDACTED_LABEL);
        }
        let record = &resource_logs["scopeLogs"][0]["logRecords"][0];
        assert!(record["eventName"] == REDACTED_LABEL);
        assert!(record["body"]["stringValue"] == REDACTED_LABEL);
        for attribute in record["attributes"].as_array().expect("attributes") {
            let key = attribute["key"].as_str().expect("attribute key");
            assert!(allowed_keys.contains(key));
            if !matches!(key, "outcome" | "duration_ms") {
                assert!(attribute["value"]["stringValue"] == REDACTED_LABEL);
            }
        }
    }
}

// --- 6. MCP page driver failure modes & bounded disconnect cleanup ----------------------

#[derive(Default)]
struct FailingPageDriver {
    disconnected: Mutex<Vec<PageEndpoint>>,
    hang_disconnect: bool,
}

impl PageDriver for FailingPageDriver {
    fn page_navigate<'a>(
        &'a self,
        request: PageNavigateRequest,
    ) -> PageDriverFuture<'a, Result<Value, PageDriverError>> {
        Box::pin(async move {
            if request.url.contains("protected.example") || request.url.starts_with("chrome://") {
                return Err(PageDriverError::Refused(Refusal::ProtectedDomain));
            }
            Ok(serde_json::json!({ "loaded": true, "url": request.url }))
        })
    }

    fn page_snapshot<'a>(
        &'a self,
        _request: PageSnapshotRequest,
    ) -> PageDriverFuture<'a, Result<Value, PageDriverError>> {
        Box::pin(async { Err(PageDriverError::Driver("snapshot unavailable".to_owned())) })
    }

    fn page_markdown<'a>(
        &'a self,
        _request: PageMarkdownRequest,
    ) -> PageDriverFuture<'a, Result<Value, PageDriverError>> {
        Box::pin(async { Err(PageDriverError::Driver("markdown unavailable".to_owned())) })
    }

    fn page_clean_html<'a>(
        &'a self,
        _request: PageCleanHtmlRequest,
    ) -> PageDriverFuture<'a, Result<Value, PageDriverError>> {
        Box::pin(async { Err(PageDriverError::Driver("clean_html unavailable".to_owned())) })
    }

    fn page_screenshot<'a>(
        &'a self,
        _request: PageScreenshotRequest,
    ) -> PageDriverFuture<'a, Result<PageScreenshotOutput, PageDriverError>> {
        Box::pin(async { Err(PageDriverError::Driver("screenshot unavailable".to_owned())) })
    }

    fn page_click<'a>(
        &'a self,
        _request: PageClickRequest,
    ) -> PageDriverFuture<'a, Result<Value, PageDriverError>> {
        Box::pin(async {
            Err(PageDriverError::TargetNotFound(
                "ref e99 missing".to_owned(),
            ))
        })
    }

    fn page_fill<'a>(
        &'a self,
        _request: PageFillRequest,
    ) -> PageDriverFuture<'a, Result<Value, PageDriverError>> {
        Box::pin(async { Err(PageDriverError::PasswordFillRefused) })
    }

    fn page_select<'a>(
        &'a self,
        _request: PageSelectRequest,
    ) -> PageDriverFuture<'a, Result<Value, PageDriverError>> {
        Box::pin(async { Err(PageDriverError::Driver("select failed".to_owned())) })
    }

    fn page_press<'a>(
        &'a self,
        _request: PagePressRequest,
    ) -> PageDriverFuture<'a, Result<Value, PageDriverError>> {
        Box::pin(async { Err(PageDriverError::Driver("press failed".to_owned())) })
    }

    fn page_inspect<'a>(
        &'a self,
        _request: PageInspectRequest,
    ) -> PageDriverFuture<'a, Result<Value, PageDriverError>> {
        Box::pin(async { Err(PageDriverError::Driver("inspect failed".to_owned())) })
    }

    fn page_logs<'a>(
        &'a self,
        _request: PageLogsRequest,
    ) -> PageDriverFuture<'a, Result<Value, PageDriverError>> {
        Box::pin(async { Err(PageDriverError::Driver("logs failed".to_owned())) })
    }

    fn page_disconnect<'a>(
        &'a self,
        endpoint: PageEndpoint,
    ) -> PageDriverFuture<'a, Result<(), PageDriverError>> {
        Box::pin(async move {
            if self.hang_disconnect {
                tokio::time::sleep(Duration::from_secs(30)).await;
            }
            self.disconnected.lock().expect("lock").push(endpoint);
            Ok(())
        })
    }

    fn resolve_session_endpoint<'a>(
        &'a self,
        session_id: &'a str,
        _recovery_digest: &'a str,
    ) -> PageDriverFuture<'a, Result<PageEndpoint, PageDriverError>> {
        let sid = session_id.to_owned();
        Box::pin(async move {
            Ok(PageEndpoint {
                cdp_socket: format!("/tmp/fm-{sid}.sock"),
                session_token: format!("test-fm-{sid}-aaaaaaaaaaaa"),
            })
        })
    }
}

#[tokio::test]
async fn mcp_page_driver_enforces_refusals_and_bounded_eof_disconnect_cleanup() {
    let spoke = Arc::new(FakeSpoke::default());
    let router = fake_router(&[("spoke-a", &spoke)], owner_policy());
    let driver = Arc::new(FailingPageDriver::default());
    let server = McpServer::new(router)
        .with_enforced_caller(owner())
        .with_page_driver(driver.clone())
        .with_cleanup_timeout(Duration::from_millis(80));

    let requests = [
        r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"session_new","arguments":{"target":{"device":"spoke-a","browser":"chrome-beta","profile":"Default"},"session_label":"fm"}}}"#,
        r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"page_navigate","arguments":{"session_id":"sess-1","url":"https://protected.example/vault"}}}"#,
        r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"page_fill","arguments":{"session_id":"sess-1","selector":"input[type=password]","value":"synthetic-never-echo-pw"}}}"#,
        r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"page_navigate","arguments":{"cdp_socket":"/tmp/explicit-cdp.sock","session_token":"test-explicit-aaaaaaaaaaaaaaaa","url":"https://ok.example/"}}}"#,
    ]
    .join("\n")
        + "\n";

    let mut out = Vec::new();
    server
        .serve_io(requests.as_bytes(), &mut out)
        .await
        .expect("serve_io EOF completes");
    let raw = String::from_utf8(out).expect("utf-8");
    assert!(!raw.contains("synthetic-never-echo-pw"));
    assert!(!raw.contains("test-fm-"));
    assert!(!raw.contains("test-explicit-"));

    let replies: Vec<Value> = raw
        .lines()
        .map(|l| serde_json::from_str(l).expect("json"))
        .collect();
    assert_eq!(replies[1]["result"]["isError"], true);
    assert_eq!(
        replies[1]["result"]["structuredContent"]["refusal_code"],
        "protected_domain"
    );
    assert_eq!(replies[2]["result"]["isError"], true);
    assert_eq!(
        replies[2]["result"]["structuredContent"]["error_code"],
        "password_fill_refused"
    );
    assert_eq!(replies[3]["result"]["isError"], false);

    // Both tracked session endpoint AND explicit endpoint were cleanly disconnected on EOF,
    // and the leaked daemon session was closed.
    {
        let disconnected = driver.disconnected.lock().expect("lock");
        assert_eq!(disconnected.len(), 2);
        assert_eq!(spoke.live_sessions(), 0);
    }

    // A hung page_disconnect during EOF cleanup is bounded by cleanup_timeout and still closes
    // the leaked session.
    let spoke_hang = Arc::new(FakeSpoke::default());
    let router_hang = fake_router(&[("spoke-a", &spoke_hang)], owner_policy());
    let hung_driver = Arc::new(FailingPageDriver {
        disconnected: Mutex::new(Vec::new()),
        hang_disconnect: true,
    });
    let bounded = McpServer::new(router_hang)
        .with_enforced_caller(owner())
        .with_page_driver(hung_driver)
        .with_cleanup_timeout(Duration::from_millis(60));
    let started = std::time::Instant::now();
    let mut out2 = Vec::new();
    bounded
        .serve_io(
            [
                r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"session_new","arguments":{"target":{"device":"spoke-a","browser":"chrome-beta","profile":"Default"},"session_label":"hang"}}}"#,
                r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"page_navigate","arguments":{"session_id":"sess-1","url":"https://ok.example/"}}}"#,
            ]
            .join("\n")
            .as_bytes(),
            &mut out2,
        )
        .await
        .expect("bounded EOF completes promptly");
    assert!(started.elapsed() < Duration::from_secs(2));
    assert_eq!(spoke_hang.live_sessions(), 0);
}
