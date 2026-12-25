//! Loopback multi-node Unix-socket integration tests for Track 2:
//! hub->spoke and spoke->hub->spoke routing, task-authenticated caller ACLs,
//! sleeping/offline device classification, instant revocation, zero-PII
//! `TelemetryObserver` verification, and stdio JSON-RPC 2.0 MCP round-trips.

#![cfg(unix)]

use std::collections::{BTreeSet, HashMap};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use oxi_browser_use_client::mcp::McpServer;
use oxi_browser_use_client::page_driver::{
    PageCleanHtmlRequest, PageClickRequest, PageDriver, PageDriverError, PageDriverFuture,
    PageEndpoint, PageFillRequest, PageInspectRequest, PageLogsRequest, PageMarkdownRequest,
    PageNavigateRequest, PagePressRequest, PageScreenshotFormat, PageScreenshotOutput,
    PageScreenshotRequest, PageSelectRequest, PageSnapshotRequest,
};
use oxi_browser_use_client::router::{CallerPolicy, HubRouter, HubRouterServer, ScopedCiGrant};
use oxi_browser_use_client::{
    ClientError, LocalClient, OxiBrowserUse, RemoteClient, TelemetryEvent, TelemetryObserver,
    TelemetryOutcome,
};
use oxi_browser_use_contract::{
    AuthorizedLoginOutcome, AuthorizedLoginReport, AuthorizedLoginRequest, BrowserChannel,
    CleanupReport, DEFAULT_LOGIN_TIMEOUT_MS, OwnerTabAuditEntry, OwnerTabLease, OwnerTabRequest,
    PROTOCOL_VERSION, Refusal, Reply, Request, TargetRef, TargetStatus, TaskIdentity,
    TelemetryMode, recovery_digest_hex,
};
use oxi_browser_use_transport::{
    CONTROL_PAYLOAD_LIMIT, CONTROL_REQUEST_LIMIT, DeclaredTarget, DeviceTransportConfig,
    FleetConfig, FleetDeviceConfig, ForwardedUnixTransport, SshStdioConfig, ValidatedSocketPath,
    bind_private_unix_listener, read_json_line, write_json_line,
};
use serde_json::{Value, json};
use tokio::io::{AsyncWriteExt, BufReader, duplex};
use tokio::sync::oneshot;

static TEST_DIR_SEQ: AtomicUsize = AtomicUsize::new(0);

/// Short `/tmp` directory kept well below macOS 104-byte `sun_path` limits.
struct TempSocketDir {
    path: PathBuf,
}

impl TempSocketDir {
    fn new(tag: &str) -> Self {
        let seq = TEST_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let path = PathBuf::from(format!("/tmp/obu-{tag}-{}-{seq}", std::process::id()));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).expect("create short test socket dir");
        Self { path }
    }

    fn sock(&self, name: &str) -> PathBuf {
        self.path.join(name)
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempSocketDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

#[derive(Debug, Clone)]
struct StoredSession {
    target: TargetRef,
    recovery_digest: String,
    caller: TaskIdentity,
    label: String,
}

#[derive(Debug)]
struct MockSpokeState {
    device_id: String,
    profiles: Vec<(BrowserChannel, String)>,
    sessions: HashMap<String, StoredSession>,
    received_requests: Vec<Request>,
    audit_entries: Vec<OwnerTabAuditEntry>,
    next_session_num: usize,
}

struct MockSpokeHandle {
    state: Arc<Mutex<MockSpokeState>>,
    shutdown: Option<oneshot::Sender<()>>,
    join: tokio::task::JoinHandle<()>,
}

impl MockSpokeHandle {
    async fn shutdown(mut self) {
        if let Some(tx) = self.shutdown.take() {
            let _ = tx.send(());
        }
        let _ = self.join.await;
    }

    fn snapshot_requests(&self) -> Vec<Request> {
        self.state
            .lock()
            .expect("lock spoke state")
            .received_requests
            .clone()
    }

    fn active_session_count(&self) -> usize {
        self.state.lock().expect("lock spoke state").sessions.len()
    }

    fn set_audit_entries(&self, entries: Vec<OwnerTabAuditEntry>) {
        self.state.lock().expect("lock spoke state").audit_entries = entries;
    }

    fn last_caller(&self) -> Option<TaskIdentity> {
        self.state
            .lock()
            .expect("lock spoke state")
            .sessions
            .values()
            .next()
            .map(|s| s.caller.clone())
    }
}

fn spawn_mock_spoke(
    socket_path: PathBuf,
    device_id: &str,
    profiles: Vec<(BrowserChannel, String)>,
) -> MockSpokeHandle {
    let validated = ValidatedSocketPath::new(socket_path).expect("validate spoke socket path");
    let listener = bind_private_unix_listener(&validated).expect("bind spoke listener");
    let state = Arc::new(Mutex::new(MockSpokeState {
        device_id: device_id.to_owned(),
        profiles,
        sessions: HashMap::new(),
        received_requests: Vec::new(),
        audit_entries: Vec::new(),
        next_session_num: 1,
    }));
    let (tx, mut rx) = oneshot::channel();
    let state_clone = state.clone();

    let join = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut rx => break,
                accepted = listener.accept() => {
                    let Ok((stream, _)) = accepted else {
                        break;
                    };
                    let st = state_clone.clone();
                    tokio::spawn(async move {
                        let (r, mut w) = stream.into_split();
                        let mut reader = BufReader::new(r);
                        while let Ok(Some(req)) = read_json_line::<_, Request>(&mut reader, CONTROL_REQUEST_LIMIT).await {
                            let reply = handle_mock_spoke_request(&st, req);
                            if write_json_line(&mut w, &reply, CONTROL_PAYLOAD_LIMIT).await.is_err() {
                                break;
                            }
                        }
                    });
                }
            }
        }
    });

    MockSpokeHandle {
        state,
        shutdown: Some(tx),
        join,
    }
}

fn handle_mock_spoke_request(state: &Arc<Mutex<MockSpokeState>>, req: Request) -> Reply {
    let mut guard = state.lock().expect("lock spoke state");
    guard.received_requests.push(req.clone());

    match req {
        Request::ListTargets => {
            let targets = build_spoke_targets(&guard, None);
            Reply::Status {
                protocol_version: PROTOCOL_VERSION,
                targets,
            }
        }
        Request::Status { target } => {
            let targets = build_spoke_targets(&guard, target.as_ref());
            Reply::Status {
                protocol_version: PROTOCOL_VERSION,
                targets,
            }
        }
        Request::OpenSession {
            target,
            caller,
            session_label,
        } => {
            let num = guard.next_session_num;
            guard.next_session_num += 1;
            let session_id = format!("{}-sess-{num}", guard.device_id);
            let digest = recovery_digest_hex(format!("gen-{session_id}").as_bytes());
            guard.sessions.insert(
                session_id.clone(),
                StoredSession {
                    target,
                    recovery_digest: digest.clone(),
                    caller,
                    label: session_label,
                },
            );
            Reply::SessionOpened {
                session_id,
                recovery_digest: digest,
            }
        }
        Request::CloseSession {
            target,
            session_id,
            recovery_digest,
            ..
        } => {
            let matches = guard.sessions.get(&session_id).is_some_and(|s| {
                s.target == target && s.recovery_digest == recovery_digest && !s.label.is_empty()
            });
            if !matches {
                return Reply::Refused(Refusal::BrowserUnavailable {
                    reason: "session_not_found_or_digest_mismatch".to_owned(),
                });
            }
            guard.sessions.remove(&session_id);
            Reply::SessionClosed(CleanupReport {
                session_id,
                closed_tabs: 2,
                surviving_tabs: 0,
                preserved_tabs: 1,
            })
        }
        Request::Revoke { target, .. } => {
            let before = guard.sessions.len();
            guard.sessions.retain(|_, s| {
                if target.profile == "*" {
                    s.target.device != target.device
                } else {
                    s.target != target
                }
            });
            let drained = before - guard.sessions.len();
            Reply::Revoked {
                drained_sessions: drained,
            }
        }
        Request::AttachOwnerTab { request, caller } => {
            let num = guard.next_session_num;
            guard.next_session_num += 1;
            let session_id = format!("{}-owner-{num}", guard.device_id);
            let lease_id = format!("lease-{num}");
            let digest = recovery_digest_hex(format!("gen-{session_id}").as_bytes());
            let ttl_secs = request.effective_lease_ttl_secs();
            guard.sessions.insert(
                session_id.clone(),
                StoredSession {
                    target: request.target,
                    recovery_digest: digest.clone(),
                    caller,
                    label: request.purpose.clone(),
                },
            );
            Reply::OwnerTabAttached(OwnerTabLease {
                lease_id,
                session_id,
                recovery_digest: digest,
                tab_id: request.tab_id.unwrap_or(99),
                allowed_origin: request.allowed_origin,
                url_prefix: request.url_prefix,
                purpose: request.purpose,
                task_id: request.task_id,
                agent_id: request.agent_id,
                granted_at_unix_ms: 1_000,
                expires_at_unix_ms: 1_000 + u64::from(ttl_secs) * 1_000,
            })
        }
        Request::DetachOwnerTab {
            lease_id,
            recovery_digest,
            reason,
            ..
        } => {
            let found = guard
                .sessions
                .iter()
                .find(|(_, s)| s.recovery_digest == recovery_digest)
                .map(|(id, _)| id.clone());
            let Some(session_id) = found else {
                return Reply::Refused(Refusal::BrowserUnavailable {
                    reason: "lease_not_found".to_owned(),
                });
            };
            guard.sessions.remove(&session_id);
            Reply::OwnerTabDetached {
                lease_id,
                session_id,
                tab_id: 99,
                tab_preserved: true,
                reason,
            }
        }
        Request::OwnerTabAudit { limit, .. } => {
            let mut entries = if guard.audit_entries.is_empty() {
                vec![OwnerTabAuditEntry {
                    lease_id: "lease-1".to_owned(),
                    task_id: "t".to_owned(),
                    agent_id: "a".to_owned(),
                    origin: "https://app.example".to_owned(),
                    purpose: "check".to_owned(),
                    granted_at: 1_000,
                    detached_at: Some(2_000),
                    reason: "normal".to_owned(),
                }]
            } else {
                guard.audit_entries.clone()
            };
            if let Some(max) = limit {
                entries.truncate(usize::try_from(max).unwrap_or(usize::MAX));
            }
            Reply::OwnerTabAudit { entries }
        }
        Request::SessionLogin { request, .. } => {
            let matches = guard.sessions.get(&request.session_id).is_some_and(|s| {
                s.target == request.target && s.recovery_digest == request.recovery_digest
            });
            if !matches {
                return Reply::Refused(Refusal::BrowserUnavailable {
                    reason: "session_not_found_or_digest_mismatch".to_owned(),
                });
            }
            Reply::SessionLogin(AuthorizedLoginReport {
                session_id: request.session_id,
                tab_id: request.tab_id.unwrap_or(11),
                outcome: AuthorizedLoginOutcome::Authenticated,
                handoff_reason: None,
                final_origin: request.allowed_origin,
                final_path: "/dashboard".to_owned(),
                autofill_used: true,
                consent_accepted: !request.allowed_routine_consents.is_empty(),
                recovered_popup: false,
                elapsed_ms: 42,
                credential_source: None,
                credential_id: None,
            })
        }
    }
}

fn build_spoke_targets(guard: &MockSpokeState, filter: Option<&TargetRef>) -> Vec<TargetStatus> {
    guard
        .profiles
        .iter()
        .map(|(browser, profile)| {
            let target = TargetRef {
                device: guard.device_id.clone(),
                browser: *browser,
                profile: profile.clone(),
            };
            let active_sessions = guard
                .sessions
                .values()
                .filter(|s| s.target == target)
                .count();
            TargetStatus {
                target,
                ready: true,
                active_sessions,
                owner_review_groups: 0,
                state: "ready".to_owned(),
            }
        })
        .filter(|status| filter.is_none_or(|f| &status.target == f))
        .collect()
}

#[derive(Default)]
struct RecordingObserver {
    events: Mutex<Vec<TelemetryEvent>>,
}

impl RecordingObserver {
    fn snapshot(&self) -> Vec<TelemetryEvent> {
        self.events.lock().expect("lock telemetry").clone()
    }
}

impl TelemetryObserver for RecordingObserver {
    fn record(&self, event: TelemetryEvent) {
        self.events.lock().expect("lock telemetry").push(event);
    }
}

#[tokio::test]
async fn hub_to_spoke_and_spoke_to_hub_to_spoke_unix_routing() {
    let dir = TempSocketDir::new("rt");
    let spoke_a_sock = dir.sock("a.sock");
    let spoke_b_sock = dir.sock("b.sock");
    let hub_sock = dir.sock("hub.sock");

    let spoke_a = spawn_mock_spoke(
        spoke_a_sock.clone(),
        "spoke-a",
        vec![(BrowserChannel::ChromeBeta, "Default".to_owned())],
    );
    let spoke_b = spawn_mock_spoke(
        spoke_b_sock.clone(),
        "spoke-b",
        vec![
            (BrowserChannel::ChromeBeta, "Default".to_owned()),
            (BrowserChannel::Chrome, "Work".to_owned()),
        ],
    );

    let fleet = FleetConfig {
        local_device: Some("hub".to_owned()),
        default_allowed_callers: vec!["hub".to_owned(), "spoke-a".to_owned()],
        devices: vec![
            FleetDeviceConfig {
                device_id: "spoke-a".to_owned(),
                transport: DeviceTransportConfig::LocalUnix {
                    socket_path: spoke_a_sock,
                },
                allowed_callers: Vec::new(),
                intermittent: false,
                sleeping: false,
                timeout_ms: 5_000,
                declared_targets: Vec::new(),
            },
            FleetDeviceConfig {
                device_id: "spoke-b".to_owned(),
                transport: DeviceTransportConfig::ForwardedUnix {
                    socket_path: spoke_b_sock,
                },
                allowed_callers: Vec::new(),
                intermittent: false,
                sleeping: false,
                timeout_ms: 5_000,
                declared_targets: Vec::new(),
            },
        ],
    };
    let policy = CallerPolicy::new().with_owned_hosts(vec!["hub".to_owned(), "spoke-a".to_owned()]);
    let router = Arc::new(HubRouter::from_fleet(fleet, policy).expect("build hub router"));

    // Expose hub router over private 0600 AF_UNIX socket.
    let server = HubRouterServer::bind(hub_sock.clone(), router.clone()).expect("bind hub server");
    let mode = std::fs::metadata(&hub_sock)
        .expect("hub socket metadata")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o600, "hub router Unix socket must be 0600");
    let hub_handle = server.spawn();

    // 1) hub -> spoke: aggregate targets across both spokes deterministically.
    let targets = router.list_targets().await.expect("hub list targets");
    assert_eq!(targets.len(), 3);
    assert_eq!(targets[0].target.device, "spoke-a");
    assert_eq!(targets[1].target.device, "spoke-b");
    assert_eq!(targets[1].target.browser, BrowserChannel::ChromeBeta);
    assert_eq!(targets[2].target.device, "spoke-b");
    assert_eq!(targets[2].target.browser, BrowserChannel::Chrome);

    let spoke_b_work = TargetRef {
        device: "spoke-b".to_owned(),
        browser: BrowserChannel::Chrome,
        profile: "Work".to_owned(),
    };
    let hub_caller = TaskIdentity {
        caller_device: "hub".to_owned(),
        agent_id: "lead-agent".to_owned(),
        task_id: "hub-task-1".to_owned(),
        scoped_ci_task: false,
    };
    let opened = router
        .open_session(spoke_b_work.clone(), hub_caller, "hub-to-spoke".to_owned())
        .await
        .expect("hub->spoke open session");
    assert_eq!(spoke_b.active_session_count(), 1);
    assert_eq!(spoke_a.active_session_count(), 0);

    let closed = router
        .close_session(
            spoke_b_work,
            opened.session_id,
            opened.recovery_digest,
            false,
        )
        .await
        .expect("hub->spoke close session");
    assert_eq!(closed.closed_tabs, 2);
    assert_eq!(closed.surviving_tabs, 0);
    assert_eq!(spoke_b.active_session_count(), 0);

    // 2) spoke -> hub -> spoke: client on spoke-a connects via hub Unix socket to drive spoke-b.
    let spoke_a_via_hub = RemoteClient::new(Arc::new(
        ForwardedUnixTransport::new("hub", hub_sock.clone())
            .expect("create forwarded transport to hub")
            .with_timeout(Duration::from_secs(5)),
    ));
    let spoke_b_default = TargetRef {
        device: "spoke-b".to_owned(),
        browser: BrowserChannel::ChromeBeta,
        profile: "Default".to_owned(),
    };
    let spoke_a_caller = TaskIdentity {
        caller_device: "spoke-a".to_owned(),
        agent_id: "spoke-agent".to_owned(),
        task_id: "spoke-relay-7".to_owned(),
        scoped_ci_task: false,
    };
    let relayed = spoke_a_via_hub
        .open_session(
            spoke_b_default.clone(),
            spoke_a_caller,
            "spoke-to-spoke".to_owned(),
        )
        .await
        .expect("spoke->hub->spoke open");
    assert_eq!(spoke_b.active_session_count(), 1);
    let observed_caller = spoke_b.last_caller().expect("spoke-b recorded caller");
    assert_eq!(observed_caller.caller_device, "spoke-a");
    assert_eq!(observed_caller.task_id, "spoke-relay-7");

    let spoke_a_local = LocalClient::new(hub_sock).expect("local client to hub");
    let relayed_close = spoke_a_local
        .close_session(
            spoke_b_default,
            relayed.session_id,
            relayed.recovery_digest,
            false,
        )
        .await
        .expect("spoke->hub->spoke close");
    assert_eq!(relayed_close.surviving_tabs, 0);
    assert_eq!(spoke_b.active_session_count(), 0);

    hub_handle.shutdown().await;
    spoke_a.shutdown().await;
    spoke_b.shutdown().await;
    let _ = dir.path();
}

#[tokio::test]
async fn caller_acl_authorizes_scoped_ci_task_and_rejects_untrusted_callers() {
    let dir = TempSocketDir::new("acl");
    let spoke_a_sock = dir.sock("a.sock");
    let spoke_b_sock = dir.sock("b.sock");

    let spoke_a = spawn_mock_spoke(
        spoke_a_sock.clone(),
        "spoke-a",
        vec![(BrowserChannel::ChromeBeta, "Default".to_owned())],
    );
    let spoke_b = spawn_mock_spoke(
        spoke_b_sock.clone(),
        "spoke-b",
        vec![(BrowserChannel::ChromeBeta, "Default".to_owned())],
    );

    let fleet = FleetConfig {
        local_device: Some("hub".to_owned()),
        default_allowed_callers: vec!["hub".to_owned(), "ci-burst-1".to_owned()],
        devices: vec![
            FleetDeviceConfig {
                device_id: "spoke-a".to_owned(),
                transport: DeviceTransportConfig::LocalUnix {
                    socket_path: spoke_a_sock,
                },
                allowed_callers: vec!["hub".to_owned()],
                intermittent: false,
                sleeping: false,
                timeout_ms: 5_000,
                declared_targets: Vec::new(),
            },
            FleetDeviceConfig {
                device_id: "spoke-b".to_owned(),
                transport: DeviceTransportConfig::LocalUnix {
                    socket_path: spoke_b_sock,
                },
                allowed_callers: vec!["hub".to_owned(), "ci-burst-1".to_owned()],
                intermittent: false,
                sleeping: false,
                timeout_ms: 5_000,
                declared_targets: Vec::new(),
            },
        ],
    };

    let policy = CallerPolicy::new()
        .with_owned_hosts(vec!["hub".to_owned()])
        .with_deny_hosts(vec!["compromised-host".to_owned()])
        .with_scoped_ci_grant(
            ScopedCiGrant::new("ci-burst-1", "ci-e2e-99")
                .with_token_secret(b"synth-ci-token-99")
                .with_allowed_targets(vec!["spoke-b".to_owned()])
                .with_allowed_agents(vec!["ci-runner".to_owned()]),
        );

    let router = HubRouter::from_fleet(fleet, policy).expect("build acl router");
    let target_a = TargetRef {
        device: "spoke-a".to_owned(),
        browser: BrowserChannel::ChromeBeta,
        profile: "Default".to_owned(),
    };
    let target_b = TargetRef {
        device: "spoke-b".to_owned(),
        browser: BrowserChannel::ChromeBeta,
        profile: "Default".to_owned(),
    };

    // Authorized scoped CI task succeeds and strips :token before forwarding downstream.
    let valid_ci = TaskIdentity {
        caller_device: "ci-burst-1".to_owned(),
        agent_id: "ci-runner".to_owned(),
        task_id: "ci-e2e-99:synth-ci-token-99".to_owned(),
        scoped_ci_task: true,
    };
    let ci_session = router
        .open_session(target_b.clone(), valid_ci.clone(), "ci-check".to_owned())
        .await
        .expect("authorized scoped ci task succeeds");
    assert!(!ci_session.session_id.is_empty());
    let downstream_caller = spoke_b.last_caller().expect("downstream caller recorded");
    assert_eq!(downstream_caller.task_id, "ci-e2e-99");
    assert!(downstream_caller.scoped_ci_task);

    // Same CI task denied on target outside device/grant allowlist.
    let denied_target = router
        .open_session(
            target_a.clone(),
            valid_ci.clone(),
            "ci-wrong-host".to_owned(),
        )
        .await
        .expect_err("ci task must not reach spoke-a");
    assert!(matches!(
        denied_target,
        ClientError::Refused(Refusal::UnauthorizedCaller { .. })
    ));
    assert!(spoke_a.snapshot_requests().is_empty());

    // Wrong token rejected fail-closed.
    let bad_token_ci = TaskIdentity {
        caller_device: "ci-burst-1".to_owned(),
        agent_id: "ci-runner".to_owned(),
        task_id: "ci-e2e-99:wrong-secret".to_owned(),
        scoped_ci_task: true,
    };
    let err = router
        .open_session(target_b.clone(), bad_token_ci, "bad-token".to_owned())
        .await
        .expect_err("wrong token rejected");
    assert!(matches!(
        err,
        ClientError::Refused(Refusal::UnauthorizedCaller { reason })
        if reason == "ci_task_token_invalid"
    ));

    // Arbitrary untrusted CI job rejected fail-closed.
    let untrusted_ci = TaskIdentity {
        caller_device: "ci-burst-1".to_owned(),
        agent_id: "ci-runner".to_owned(),
        task_id: "arbitrary-unapproved-job".to_owned(),
        scoped_ci_task: true,
    };
    assert!(matches!(
        router
            .open_session(target_b.clone(), untrusted_ci, "untrusted-ci".to_owned())
            .await,
        Err(ClientError::Refused(Refusal::UnauthorizedCaller { .. }))
    ));

    // External client host rejected fail-closed.
    let external_client = TaskIdentity {
        caller_device: "external-client".to_owned(),
        agent_id: "third-party".to_owned(),
        task_id: "ext-1".to_owned(),
        scoped_ci_task: false,
    };
    assert!(matches!(
        router
            .open_session(target_b.clone(), external_client, "ext".to_owned())
            .await,
        Err(ClientError::Refused(Refusal::UnauthorizedCaller { .. }))
    ));

    // Explicitly denied host rejected fail-closed.
    let denied_host = TaskIdentity {
        caller_device: "compromised-host".to_owned(),
        agent_id: "agent".to_owned(),
        task_id: "t-1".to_owned(),
        scoped_ci_task: false,
    };
    assert!(matches!(
        router
            .open_session(target_b.clone(), denied_host, "denied".to_owned())
            .await,
        Err(ClientError::Refused(Refusal::UnauthorizedCaller { reason }))
        if reason == "caller_host_denied"
    ));

    // Only the 1 authorized call ever reached spoke-b.
    assert_eq!(spoke_b.snapshot_requests().len(), 1);

    // Dynamic grant revocation immediately blocks future calls for that CI task.
    assert!(router.revoke_ci_task("ci-burst-1", "ci-e2e-99").await);
    assert!(matches!(
        router
            .open_session(target_b, valid_ci, "after-grant-revoke".to_owned())
            .await,
        Err(ClientError::Refused(Refusal::UnauthorizedCaller { .. }))
    ));

    spoke_a.shutdown().await;
    spoke_b.shutdown().await;
}

#[tokio::test]
async fn sleeping_and_offline_devices_report_deterministic_diagnostics() {
    let dir = TempSocketDir::new("off");
    let online_sock = dir.sock("on.sock");
    let missing_intermittent_sock = dir.sock("sleep.sock");
    let missing_tunnel_sock = dir.sock("tun.sock");
    let missing_daemon_sock = dir.sock("stop.sock");

    let online = spawn_mock_spoke(
        online_sock.clone(),
        "spoke-online",
        vec![(BrowserChannel::ChromeBeta, "Default".to_owned())],
    );

    let fleet = FleetConfig {
        local_device: Some("hub".to_owned()),
        default_allowed_callers: vec!["hub".to_owned()],
        devices: vec![
            FleetDeviceConfig {
                device_id: "spoke-online".to_owned(),
                transport: DeviceTransportConfig::LocalUnix {
                    socket_path: online_sock,
                },
                allowed_callers: Vec::new(),
                intermittent: false,
                sleeping: false,
                timeout_ms: 5_000,
                declared_targets: Vec::new(),
            },
            FleetDeviceConfig {
                device_id: "laptop-flagged".to_owned(),
                transport: DeviceTransportConfig::SshStdio(SshStdioConfig::new("laptop-flagged")),
                allowed_callers: Vec::new(),
                intermittent: true,
                sleeping: true,
                timeout_ms: 5_000,
                declared_targets: vec![DeclaredTarget {
                    browser: BrowserChannel::ChromeBeta,
                    profile: "Default".to_owned(),
                }],
            },
            FleetDeviceConfig {
                device_id: "laptop-intermittent".to_owned(),
                transport: DeviceTransportConfig::ForwardedUnix {
                    socket_path: missing_intermittent_sock,
                },
                allowed_callers: Vec::new(),
                intermittent: true,
                sleeping: false,
                timeout_ms: 5_000,
                declared_targets: vec![DeclaredTarget {
                    browser: BrowserChannel::Chrome,
                    profile: "Personal".to_owned(),
                }],
            },
            FleetDeviceConfig {
                device_id: "server-tunnel-down".to_owned(),
                transport: DeviceTransportConfig::ForwardedUnix {
                    socket_path: missing_tunnel_sock,
                },
                allowed_callers: Vec::new(),
                intermittent: false,
                sleeping: false,
                timeout_ms: 5_000,
                declared_targets: Vec::new(),
            },
            FleetDeviceConfig {
                device_id: "workstation-stopped".to_owned(),
                transport: DeviceTransportConfig::LocalUnix {
                    socket_path: missing_daemon_sock,
                },
                allowed_callers: Vec::new(),
                intermittent: false,
                sleeping: false,
                timeout_ms: 5_000,
                declared_targets: Vec::new(),
            },
        ],
    };

    let policy = CallerPolicy::new().with_owned_hosts(vec!["hub".to_owned()]);
    let router = HubRouter::from_fleet(fleet, policy).expect("build offline diagnostics router");

    let targets = router.list_targets().await.expect("list all targets");
    let by_device: HashMap<&str, &TargetStatus> = targets
        .iter()
        .map(|t| (t.target.device.as_str(), t))
        .collect();

    assert_eq!(by_device["spoke-online"].state, "ready");
    assert!(by_device["spoke-online"].ready);
    assert_eq!(by_device["laptop-flagged"].state, "device_sleeping");
    assert!(!by_device["laptop-flagged"].ready);
    assert_eq!(by_device["laptop-intermittent"].state, "device_sleeping");
    assert!(!by_device["laptop-intermittent"].ready);
    assert_eq!(by_device["server-tunnel-down"].state, "tunnel_unreachable");
    assert!(!by_device["server-tunnel-down"].ready);
    assert_eq!(by_device["workstation-stopped"].state, "daemon_stopped");
    assert!(!by_device["workstation-stopped"].ready);

    // Targeted RPCs against sleeping/intermittent devices return Refusal::DeviceSleeping cleanly.
    let caller = TaskIdentity {
        caller_device: "hub".to_owned(),
        agent_id: "operator".to_owned(),
        task_id: "t-sleep".to_owned(),
        scoped_ci_task: false,
    };
    let sleep_target = TargetRef {
        device: "laptop-intermittent".to_owned(),
        browser: BrowserChannel::Chrome,
        profile: "Personal".to_owned(),
    };
    let open_err = router
        .open_session(sleep_target.clone(), caller.clone(), "wake".to_owned())
        .await
        .expect_err("sleeping host must refuse cleanly");
    assert!(matches!(
        open_err,
        ClientError::Refused(Refusal::DeviceSleeping { device })
        if device == "laptop-intermittent"
    ));

    let tunnel_target = TargetRef {
        device: "server-tunnel-down".to_owned(),
        browser: BrowserChannel::ChromeBeta,
        profile: "Default".to_owned(),
    };
    let tunnel_err = router
        .open_session(tunnel_target, caller.clone(), "tun".to_owned())
        .await
        .expect_err("tunnel down must refuse");
    assert!(matches!(
        tunnel_err,
        ClientError::Refused(Refusal::BrowserUnavailable { reason })
        if reason.starts_with("tunnel_unreachable:")
    ));

    let stopped_target = TargetRef {
        device: "workstation-stopped".to_owned(),
        browser: BrowserChannel::ChromeBeta,
        profile: "Default".to_owned(),
    };
    let stopped_err = router
        .open_session(stopped_target, caller, "stopped".to_owned())
        .await
        .expect_err("daemon stopped must refuse");
    assert!(matches!(
        stopped_err,
        ClientError::Refused(Refusal::BrowserUnavailable { reason })
        if reason.starts_with("daemon_stopped:")
    ));

    // Targeted status query for a sleeping device returns deterministic offline diagnostic.
    let targeted_status = router
        .status(Some(sleep_target))
        .await
        .expect("targeted status on sleeping device");
    assert_eq!(targeted_status.targets.len(), 1);
    assert_eq!(targeted_status.targets[0].state, "device_sleeping");

    online.shutdown().await;
}

#[tokio::test]
async fn instant_centralized_revocation_drains_spoke_sessions() {
    let dir = TempSocketDir::new("rev");
    let spoke_sock = dir.sock("spoke.sock");
    let spoke = spawn_mock_spoke(
        spoke_sock.clone(),
        "spoke-a",
        vec![(BrowserChannel::ChromeBeta, "Default".to_owned())],
    );

    let fleet = FleetConfig {
        local_device: Some("hub".to_owned()),
        default_allowed_callers: vec!["hub".to_owned()],
        devices: vec![FleetDeviceConfig {
            device_id: "spoke-a".to_owned(),
            transport: DeviceTransportConfig::LocalUnix {
                socket_path: spoke_sock,
            },
            allowed_callers: Vec::new(),
            intermittent: false,
            sleeping: false,
            timeout_ms: 5_000,
            declared_targets: Vec::new(),
        }],
    };
    let router = HubRouter::from_fleet(
        fleet,
        CallerPolicy::new().with_owned_hosts(vec!["hub".to_owned()]),
    )
    .expect("build revoke router");

    let target = TargetRef {
        device: "spoke-a".to_owned(),
        browser: BrowserChannel::ChromeBeta,
        profile: "Default".to_owned(),
    };
    let caller = TaskIdentity {
        caller_device: "hub".to_owned(),
        agent_id: "operator".to_owned(),
        task_id: "task-rev".to_owned(),
        scoped_ci_task: false,
    };

    let s1 = router
        .open_session(target.clone(), caller.clone(), "sess-1".to_owned())
        .await
        .expect("open s1");
    let _s2 = router
        .open_session(target.clone(), caller, "sess-2".to_owned())
        .await
        .expect("open s2");
    assert_eq!(router.tracked_session_count(&target).await, 2);
    assert_eq!(spoke.active_session_count(), 2);

    let revoked = router
        .revoke(target.clone(), "emergency_owner_revoke".to_owned())
        .await
        .expect("centralized revoke");
    assert_eq!(revoked.drained_sessions, 2);
    assert_eq!(router.tracked_session_count(&target).await, 0);
    assert_eq!(spoke.active_session_count(), 0);

    // Attempting to close a drained session fails closed on the spoke daemon.
    let post_revoke_close = router
        .close_session(target, s1.session_id, s1.recovery_digest, false)
        .await;
    assert!(matches!(
        post_revoke_close,
        Err(ClientError::Refused(Refusal::BrowserUnavailable { .. }))
    ));

    spoke.shutdown().await;
}

#[tokio::test]
async fn telemetry_observer_emits_strictly_bounded_zero_pii_metadata() {
    let dir = TempSocketDir::new("tel");
    let spoke_sock = dir.sock("spoke.sock");
    let spoke = spawn_mock_spoke(
        spoke_sock.clone(),
        "spoke-a",
        vec![(
            BrowserChannel::ChromeBeta,
            "SensitiveProfileName".to_owned(),
        )],
    );

    let fleet = FleetConfig {
        local_device: Some("hub".to_owned()),
        default_allowed_callers: vec!["hub".to_owned()],
        devices: vec![
            FleetDeviceConfig {
                device_id: "spoke-a".to_owned(),
                transport: DeviceTransportConfig::LocalUnix {
                    socket_path: spoke_sock,
                },
                allowed_callers: Vec::new(),
                intermittent: false,
                sleeping: false,
                timeout_ms: 5_000,
                declared_targets: Vec::new(),
            },
            FleetDeviceConfig {
                device_id: "laptop-b".to_owned(),
                transport: DeviceTransportConfig::SshStdio(SshStdioConfig::new("laptop-b")),
                allowed_callers: Vec::new(),
                intermittent: true,
                sleeping: true,
                timeout_ms: 5_000,
                declared_targets: Vec::new(),
            },
        ],
    };

    let observer = Arc::new(RecordingObserver::default());
    let router = HubRouter::from_fleet(
        fleet,
        CallerPolicy::new().with_owned_hosts(vec!["hub".to_owned()]),
    )
    .expect("build telemetry router")
    .with_telemetry_observer(observer.clone());

    let target = TargetRef {
        device: "spoke-a".to_owned(),
        browser: BrowserChannel::ChromeBeta,
        profile: "SensitiveProfileName".to_owned(),
    };
    let caller = TaskIdentity {
        caller_device: "hub".to_owned(),
        agent_id: "synthetic-agent-id-99".to_owned(),
        task_id: "synthetic-task-id-88".to_owned(),
        scoped_ci_task: false,
    };

    let _ = router.list_targets().await.expect("list targets");
    let opened = router
        .open_session(
            target.clone(),
            caller,
            "https://private.example/account?session=do-not-leak".to_owned(),
        )
        .await
        .expect("open session");
    let _ = router
        .close_session(
            target.clone(),
            opened.session_id.clone(),
            opened.recovery_digest.clone(),
            false,
        )
        .await
        .expect("close session");

    let unauth_caller = TaskIdentity {
        caller_device: "external-attacker".to_owned(),
        agent_id: "ext".to_owned(),
        task_id: "ext-task".to_owned(),
        scoped_ci_task: false,
    };
    let _ = router
        .open_session(target.clone(), unauth_caller, "unauth-label".to_owned())
        .await
        .expect_err("unauthorized refused");

    let sleep_target = TargetRef {
        device: "laptop-b".to_owned(),
        browser: BrowserChannel::Chrome,
        profile: "Default".to_owned(),
    };
    let _ = router
        .revoke(sleep_target, "private-revoke-reason-xyz".to_owned())
        .await
        .expect_err("sleeping revoke refused");

    let events = observer.snapshot();
    assert_eq!(events.len(), 5);

    let allowed_keys: BTreeSet<&str> = [
        "event_name",
        "device_id",
        "browser_channel",
        "outcome",
        "refusal_code",
        "duration_ms",
        "tab_count",
        "session_count",
    ]
    .into_iter()
    .collect();

    let forbidden_checks = [
        ("profile_name", "SensitiveProfileName"),
        ("agent_id", "synthetic-agent-id-99"),
        ("task_id", "synthetic-task-id-88"),
        ("private_host", "private.example"),
        ("query_param", "do-not-leak"),
        ("revoke_reason", "private-revoke-reason-xyz"),
        ("caller_device", "external-attacker"),
        ("recovery_digest", opened.recovery_digest.as_str()),
        ("session_id", opened.session_id.as_str()),
    ];

    for event in &events {
        let encoded = serde_json::to_value(event).expect("serialize telemetry event");
        let obj = encoded.as_object().expect("telemetry JSON object");
        let keys: BTreeSet<&str> = obj.keys().map(String::as_str).collect();
        assert_eq!(
            keys, allowed_keys,
            "telemetry event keys must be strictly bounded"
        );

        let json_str = serde_json::to_string(&encoded).expect("event string");
        for (field_label, needle) in forbidden_checks {
            assert!(
                !json_str.contains(needle),
                "telemetry event unexpectedly contained {field_label}"
            );
        }
    }

    assert_eq!(events[0].event_name, "list_targets");
    assert_eq!(events[0].outcome, TelemetryOutcome::Ok);
    assert_eq!(events[1].event_name, "open_session");
    assert_eq!(events[1].session_count, Some(1));
    assert_eq!(events[2].event_name, "close_session");
    assert_eq!(events[2].tab_count, Some(2));
    assert_eq!(events[3].outcome, TelemetryOutcome::Refused);
    assert_eq!(
        events[3].refusal_code.as_deref(),
        Some("unauthorized_caller")
    );
    assert_eq!(events[4].outcome, TelemetryOutcome::Refused);
    assert_eq!(events[4].refusal_code.as_deref(), Some("device_sleeping"));

    // TelemetryMode::Off immediately suppresses further observer emissions.
    router.set_telemetry_mode(TelemetryMode::Off);
    let _ = router
        .list_targets()
        .await
        .expect("list targets in off mode");
    assert_eq!(observer.snapshot().len(), 5);

    spoke.shutdown().await;
}

#[tokio::test]
async fn mcp_stdio_jsonrpc_full_roundtrip_over_duplex_streams() {
    let dir = TempSocketDir::new("mcp");
    let spoke_sock = dir.sock("spoke.sock");
    let spoke = spawn_mock_spoke(
        spoke_sock.clone(),
        "spoke-a",
        vec![(BrowserChannel::ChromeBeta, "Default".to_owned())],
    );

    let fleet = FleetConfig {
        local_device: Some("hub".to_owned()),
        default_allowed_callers: vec!["hub".to_owned()],
        devices: vec![
            FleetDeviceConfig {
                device_id: "spoke-a".to_owned(),
                transport: DeviceTransportConfig::LocalUnix {
                    socket_path: spoke_sock,
                },
                allowed_callers: Vec::new(),
                intermittent: false,
                sleeping: false,
                timeout_ms: 5_000,
                declared_targets: Vec::new(),
            },
            FleetDeviceConfig {
                device_id: "laptop-b".to_owned(),
                transport: DeviceTransportConfig::SshStdio(SshStdioConfig::new("laptop-b")),
                allowed_callers: Vec::new(),
                intermittent: true,
                sleeping: true,
                timeout_ms: 5_000,
                declared_targets: Vec::new(),
            },
        ],
    };

    let router = Arc::new(
        HubRouter::from_fleet(
            fleet,
            CallerPolicy::new().with_owned_hosts(vec!["hub".to_owned()]),
        )
        .expect("build mcp router"),
    );
    let mcp = McpServer::new(router);

    let (mut client_to_srv, srv_in) = duplex(64 * 1024);
    let (srv_out, client_from_srv) = duplex(64 * 1024);

    let server_task = tokio::spawn(async move {
        mcp.serve_io(BufReader::new(srv_in), srv_out)
            .await
            .expect("mcp serve_io clean shutdown");
    });

    let mut resp_reader = BufReader::new(client_from_srv);

    async fn rpc(
        tx: &mut tokio::io::DuplexStream,
        rx: &mut BufReader<tokio::io::DuplexStream>,
        payload: Value,
    ) -> Value {
        let mut line = serde_json::to_string(&payload).expect("encode json-rpc");
        line.push('\n');
        tx.write_all(line.as_bytes()).await.expect("write json-rpc");
        tx.flush().await.expect("flush json-rpc");
        read_json_line::<_, Value>(rx, CONTROL_PAYLOAD_LIMIT)
            .await
            .expect("read json-rpc response")
            .expect("response present")
    }

    // 1. initialize
    let init = rpc(
        &mut client_to_srv,
        &mut resp_reader,
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": { "protocolVersion": "2024-11-05" }
        }),
    )
    .await;
    assert_eq!(init["result"]["protocolVersion"], "2024-11-05");
    assert_eq!(init["result"]["serverInfo"]["name"], "oxi-browser-use");

    // 2. notification (no id -> zero output written before next request)
    client_to_srv
        .write_all(b"{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}\n")
        .await
        .expect("write notification");
    client_to_srv.flush().await.expect("flush notification");

    // 3. tools/list
    let tools = rpc(
        &mut client_to_srv,
        &mut resp_reader,
        json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list" }),
    )
    .await;
    assert_eq!(tools["id"], 2);
    let names: Vec<&str> = tools["result"]["tools"]
        .as_array()
        .expect("tools array")
        .iter()
        .filter_map(|t| t["name"].as_str())
        .collect();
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

    // 3b. Direct owner_tab_attach fails closed when allow_owner_tabs is default (false).
    let owner_tab_disabled = rpc(
        &mut client_to_srv,
        &mut resp_reader,
        json!({
            "jsonrpc": "2.0",
            "id": 25,
            "method": "tools/call",
            "params": {
                "name": "owner_tab_attach",
                "arguments": {
                    "target": { "device": "spoke-a", "browser": "chrome-beta", "profile": "Default" },
                    "caller": {
                        "caller_device": "hub",
                        "agent_id": "mcp-agent",
                        "task_id": "mcp-task-0",
                        "scoped_ci_task": false
                    },
                    "allowed_origin": "https://app.example",
                    "purpose": "attempt"
                }
            }
        }),
    )
    .await;
    assert_eq!(owner_tab_disabled["result"]["isError"], true);
    assert_eq!(
        owner_tab_disabled["result"]["structuredContent"]["refusal"]["reason"],
        "mcp_owner_tabs_disabled"
    );

    // 4. targets_list aggregates online + sleeping devices
    let listed = rpc(
        &mut client_to_srv,
        &mut resp_reader,
        json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": { "name": "targets_list", "arguments": {} }
        }),
    )
    .await;
    assert_eq!(listed["result"]["isError"], false);
    assert_eq!(
        listed["result"]["structuredContent"]["targets"]
            .as_array()
            .expect("targets")
            .len(),
        2
    );

    // 5. status filtered to sleeping laptop
    let sleep_status = rpc(
        &mut client_to_srv,
        &mut resp_reader,
        json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "status",
                "arguments": {
                    "target": {
                        "device": "laptop-b",
                        "browser": "chrome-beta",
                        "profile": "Default"
                    }
                }
            }
        }),
    )
    .await;
    assert_eq!(sleep_status["result"]["isError"], false);
    assert_eq!(
        sleep_status["result"]["structuredContent"]["targets"][0]["state"],
        "device_sleeping"
    );

    // 6. session_new denied for external caller -> isError: true with refusal_code
    let denied = rpc(
        &mut client_to_srv,
        &mut resp_reader,
        json!({
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {
                "name": "session_new",
                "arguments": {
                    "target": { "device": "spoke-a", "browser": "chrome-beta", "profile": "Default" },
                    "caller": {
                        "caller_device": "external-client",
                        "agent_id": "agent",
                        "task_id": "t-1",
                        "scoped_ci_task": false
                    },
                    "session_label": "blocked"
                }
            }
        }),
    )
    .await;
    assert_eq!(denied["result"]["isError"], true);
    assert_eq!(
        denied["result"]["structuredContent"]["refusal_code"],
        "unauthorized_caller"
    );

    // 7. session_new authorized -> session_close verified
    let opened = rpc(
        &mut client_to_srv,
        &mut resp_reader,
        json!({
            "jsonrpc": "2.0",
            "id": 6,
            "method": "tools/call",
            "params": {
                "name": "session_new",
                "arguments": {
                    "target": { "device": "spoke-a", "browser": "chrome-beta", "profile": "Default" },
                    "caller": {
                        "caller_device": "hub",
                        "agent_id": "mcp-agent",
                        "task_id": "mcp-task-1",
                        "scoped_ci_task": false
                    },
                    "session_label": "mcp-session"
                }
            }
        }),
    )
    .await;
    assert_eq!(opened["result"]["isError"], false);
    let session_id = opened["result"]["structuredContent"]["session_id"]
        .as_str()
        .expect("session_id")
        .to_owned();
    let recovery_digest = opened["result"]["structuredContent"]["recovery_digest"]
        .as_str()
        .expect("recovery_digest")
        .to_owned();

    let closed = rpc(
        &mut client_to_srv,
        &mut resp_reader,
        json!({
            "jsonrpc": "2.0",
            "id": 7,
            "method": "tools/call",
            "params": {
                "name": "session_close",
                "arguments": {
                    "target": { "device": "spoke-a", "browser": "chrome-beta", "profile": "Default" },
                    "session_id": session_id,
                    "recovery_digest": recovery_digest,
                    "keep_tabs": false
                }
            }
        }),
    )
    .await;
    assert_eq!(closed["result"]["isError"], false);
    assert_eq!(closed["result"]["structuredContent"]["closed_tabs"], 2);
    assert_eq!(closed["result"]["structuredContent"]["surviving_tabs"], 0);

    // 8. session_new + revoke drains active session
    let _opened2 = rpc(
        &mut client_to_srv,
        &mut resp_reader,
        json!({
            "jsonrpc": "2.0",
            "id": 8,
            "method": "tools/call",
            "params": {
                "name": "session_new",
                "arguments": {
                    "target": { "device": "spoke-a", "browser": "chrome-beta", "profile": "Default" },
                    "caller": {
                        "caller_device": "hub",
                        "agent_id": "mcp-agent",
                        "task_id": "mcp-task-2",
                        "scoped_ci_task": false
                    },
                    "session_label": "mcp-session-2"
                }
            }
        }),
    )
    .await;
    let revoked = rpc(
        &mut client_to_srv,
        &mut resp_reader,
        json!({
            "jsonrpc": "2.0",
            "id": 9,
            "method": "tools/call",
            "params": {
                "name": "revoke",
                "arguments": {
                    "target": { "device": "spoke-a", "browser": "chrome-beta", "profile": "Default" },
                    "reason": "operator_revoke"
                }
            }
        }),
    )
    .await;
    assert_eq!(revoked["result"]["isError"], false);
    assert_eq!(
        revoked["result"]["structuredContent"]["drained_sessions"],
        1
    );

    // 9. JSON-RPC error codes for malformed JSON, unknown method, and unknown tool
    client_to_srv
        .write_all(b"{not-valid-json\n")
        .await
        .expect("write bad json");
    client_to_srv.flush().await.expect("flush bad json");
    let parse_err: Value = read_json_line(&mut resp_reader, CONTROL_PAYLOAD_LIMIT)
        .await
        .expect("read parse error")
        .expect("parse error present");
    assert_eq!(parse_err["error"]["code"], -32700);

    let method_err = rpc(
        &mut client_to_srv,
        &mut resp_reader,
        json!({ "jsonrpc": "2.0", "id": 10, "method": "unknown/method" }),
    )
    .await;
    assert_eq!(method_err["error"]["code"], -32601);

    let tool_err = rpc(
        &mut client_to_srv,
        &mut resp_reader,
        json!({
            "jsonrpc": "2.0",
            "id": 11,
            "method": "tools/call",
            "params": { "name": "nonexistent_tool", "arguments": {} }
        }),
    )
    .await;
    assert_eq!(tool_err["error"]["code"], -32602);

    // Close stdin cleanly and verify MCP server exits cleanly.
    drop(client_to_srv);
    server_task.await.expect("mcp server task join");
    spoke.shutdown().await;
}

#[tokio::test]
async fn hub_router_server_enforces_peer_binding_non_ci_token_stripping_and_revoke_policy() {
    let dir = TempSocketDir::new("harden");
    let spoke_sock = dir.sock("spoke.sock");
    let ci_hub_sock = dir.sock("ci-hub.sock");
    let owner_hub_sock = dir.sock("owner-hub.sock");
    let unbound_hub_sock = dir.sock("unbound-hub.sock");

    let spoke = spawn_mock_spoke(
        spoke_sock.clone(),
        "spoke-a",
        vec![(BrowserChannel::ChromeBeta, "Default".to_owned())],
    );

    let fleet = FleetConfig {
        local_device: Some("hub".to_owned()),
        default_allowed_callers: vec![
            "hub".to_owned(),
            "workstation-a".to_owned(),
            "ci-burst-1".to_owned(),
        ],
        devices: vec![FleetDeviceConfig {
            device_id: "spoke-a".to_owned(),
            transport: DeviceTransportConfig::LocalUnix {
                socket_path: spoke_sock,
            },
            allowed_callers: Vec::new(),
            intermittent: false,
            sleeping: false,
            timeout_ms: 5_000,
            declared_targets: Vec::new(),
        }],
    };

    let policy = CallerPolicy::new()
        .with_owned_hosts(vec!["hub".to_owned(), "workstation-a".to_owned()])
        .with_owned_host_token_secret("workstation-a", b"synthetic-ws-token-1")
        .with_revoke_policy(false)
        .with_scoped_ci_grant(
            ScopedCiGrant::new("ci-burst-1", "ci-job-7")
                .with_token_secret(b"synthetic-ci-secret-7")
                .with_allowed_targets(vec!["spoke-a".to_owned()]),
        );

    let observer = Arc::new(RecordingObserver::default());
    let router = Arc::new(
        HubRouter::from_fleet(fleet, policy)
            .expect("build hardened router")
            .with_telemetry_observer(observer.clone()),
    );

    let ci_server = HubRouterServer::bind(ci_hub_sock.clone(), Arc::clone(&router))
        .expect("bind ci socket")
        .with_trusted_peer_device("ci-burst-1")
        .expect("bind ci peer")
        .spawn();
    let owner_server = HubRouterServer::bind(owner_hub_sock.clone(), Arc::clone(&router))
        .expect("bind owner socket")
        .with_trusted_peer_device("hub")
        .expect("bind owner peer")
        .spawn();
    let unbound_server = HubRouterServer::bind(unbound_hub_sock.clone(), Arc::clone(&router))
        .expect("bind unbound socket")
        .spawn();

    let target = TargetRef {
        device: "spoke-a".to_owned(),
        browser: BrowserChannel::ChromeBeta,
        profile: "Default".to_owned(),
    };

    let ci_client = LocalClient::new(ci_hub_sock).expect("ci client");
    let owner_client = LocalClient::new(owner_hub_sock).expect("owner client");
    let unbound_client = LocalClient::new(unbound_hub_sock).expect("unbound client");

    // 1. CI peer cannot spoof owned host "hub" with scoped_ci_task: false.
    let spoofed_hub = TaskIdentity {
        caller_device: "hub".to_owned(),
        agent_id: "spoof".to_owned(),
        task_id: "spoof-1".to_owned(),
        scoped_ci_task: false,
    };
    let spoof_err = ci_client
        .open_session(target.clone(), spoofed_hub, "spoof".to_owned())
        .await
        .expect_err("ci peer must not spoof owned host");
    assert!(matches!(
        spoof_err,
        ClientError::Refused(Refusal::UnauthorizedCaller { reason })
        if reason == "owned_host_peer_mismatch"
    ));
    assert!(spoke.snapshot_requests().is_empty());

    // 2. Non-CI owned host with token authenticates over peer socket and strips :token downstream.
    let ws_authed = TaskIdentity {
        caller_device: "workstation-a".to_owned(),
        agent_id: "ws-agent".to_owned(),
        task_id: "ws-task-5:synthetic-ws-token-1".to_owned(),
        scoped_ci_task: false,
    };
    let ws_session = ci_client
        .open_session(target.clone(), ws_authed, "ws-authed".to_owned())
        .await
        .expect("authenticated owned host succeeds");
    assert!(!ws_session.session_id.is_empty());
    let forwarded_ws = spoke.last_caller().expect("spoke recorded caller");
    assert_eq!(forwarded_ws.caller_device, "workstation-a");
    assert_eq!(forwarded_ws.task_id, "ws-task-5");

    // 3. Unauthenticated revoke is denied on unbound socket and on CI peer socket.
    let unauth_revoke = unbound_client
        .revoke(target.clone(), "unauthorized".to_owned())
        .await
        .expect_err("unauthenticated revoke must fail when policy disables it");
    assert!(matches!(
        unauth_revoke,
        ClientError::Refused(Refusal::UnauthorizedCaller { reason })
        if reason == "unauthenticated_revoke_denied"
    ));

    let ci_revoke = ci_client
        .revoke(target.clone(), "ci-revoke".to_owned())
        .await
        .expect_err("ci peer must not revoke");
    assert!(matches!(
        ci_revoke,
        ClientError::Refused(Refusal::UnauthorizedCaller { reason })
        if reason == "caller_host_not_owned"
    ));
    assert_eq!(spoke.active_session_count(), 1);

    // 4. Transport-authenticated owned-host socket can revoke even with allow_unauthenticated_revoke=false.
    let drained = owner_client
        .revoke(target.clone(), "owner-socket-revoke".to_owned())
        .await
        .expect("trusted owned peer revoke succeeds");
    assert_eq!(drained.drained_sessions, 1);
    assert_eq!(spoke.active_session_count(), 0);

    // 5. Non-CI owned host without per-host token still strips any :suffix before forwarding.
    let hub_with_suffix = TaskIdentity {
        caller_device: "hub".to_owned(),
        agent_id: "owner".to_owned(),
        task_id: "owner-task-2:accidental-secret".to_owned(),
        scoped_ci_task: false,
    };
    let _hub_session = owner_client
        .open_session(target.clone(), hub_with_suffix, "owner".to_owned())
        .await
        .expect("owner session opens");
    let forwarded_hub = spoke.last_caller().expect("spoke recorded hub caller");
    assert_eq!(forwarded_hub.task_id, "owner-task-2");

    // 6. Explicit authenticated revoke_as drains sessions while CI revoke_as is refused.
    let auth_caller = TaskIdentity {
        caller_device: "workstation-a".to_owned(),
        agent_id: "ws-agent".to_owned(),
        task_id: "ws-revoke".to_owned(),
        scoped_ci_task: false,
    };
    let explicit_drained = router
        .revoke_as(
            target.clone(),
            &auth_caller,
            "explicit-owner-revoke".to_owned(),
            Some("synthetic-ws-token-1"),
        )
        .await
        .expect("authenticated revoke_as succeeds");
    assert_eq!(explicit_drained.drained_sessions, 1);

    // 7. Direct TelemetryEvent sanitization protects custom TelemetryObserver from hostile target device strings.
    let hostile_target = TargetRef {
        device: "https://private.example/secret?token=abc".to_owned(),
        browser: BrowserChannel::ChromeBeta,
        profile: "Default".to_owned(),
    };
    let _ = router.status(Some(hostile_target)).await;
    let recorded = observer.snapshot();
    let last_event = recorded.last().expect("telemetry recorded");
    assert_eq!(last_event.device_id.as_deref(), Some("redacted"));
    for event in &recorded {
        let serialized = serde_json::to_string(event).expect("serialize event");
        assert!(!serialized.contains("private.example"));
    }

    // 8. MCP revoke against a router with allow_unauthenticated_revoke=false returns refusal_code.
    let mcp = McpServer::new(Arc::clone(&router));
    let mcp_revoke = mcp
        .handle_json_line(
            r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"revoke","arguments":{"target":{"device":"spoke-a","browser":"chrome-beta","profile":"Default"},"reason":"mcp-attempt"}}}"#,
        )
        .await
        .expect("mcp revoke reply");
    assert_eq!(mcp_revoke["result"]["isError"], true);
    assert_eq!(
        mcp_revoke["result"]["structuredContent"]["refusal_code"],
        "unauthorized_caller"
    );

    ci_server.shutdown().await;
    owner_server.shutdown().await;
    unbound_server.shutdown().await;
    spoke.shutdown().await;
}

#[tokio::test]
async fn router_gates_task_scoped_owner_tabs_and_keeps_telemetry_metadata_only() {
    let dir = TempSocketDir::new("otab");
    let spoke_sock = dir.sock("spoke.sock");
    let spoke = spawn_mock_spoke(
        spoke_sock.clone(),
        "spoke-a",
        vec![(BrowserChannel::ChromeBeta, "Default".to_owned())],
    );

    let fleet = FleetConfig {
        local_device: Some("hub".to_owned()),
        default_allowed_callers: vec!["hub".to_owned(), "ci-burst-1".to_owned()],
        devices: vec![FleetDeviceConfig {
            device_id: "spoke-a".to_owned(),
            transport: DeviceTransportConfig::LocalUnix {
                socket_path: spoke_sock,
            },
            allowed_callers: Vec::new(),
            intermittent: false,
            sleeping: false,
            timeout_ms: 5_000,
            declared_targets: Vec::new(),
        }],
    };
    let policy = CallerPolicy::new()
        .with_owned_hosts(vec!["hub".to_owned()])
        .with_owner_tab_allowed_hosts(vec!["hub".to_owned()])
        .with_scoped_ci_grant(
            ScopedCiGrant::new("ci-burst-1", "ci-isolated-only")
                .with_allowed_targets(vec!["spoke-a".to_owned()]),
        )
        .with_scoped_ci_grant(
            ScopedCiGrant::new("ci-burst-1", "ci-owner-granted")
                .with_token_secret(b"synth-ci-owner-grant")
                .with_allowed_targets(vec!["spoke-a".to_owned()])
                .with_allow_task_scoped_owner_tabs(true),
        );

    let observer = Arc::new(RecordingObserver::default());
    let router = HubRouter::from_fleet(fleet, policy)
        .expect("build owner-tab router")
        .with_telemetry_observer(observer.clone());

    let target = TargetRef {
        device: "spoke-a".to_owned(),
        browser: BrowserChannel::ChromeBeta,
        profile: "Default".to_owned(),
    };
    let make_req = |task_id: &str, agent_id: &str| OwnerTabRequest {
        target: target.clone(),
        task_id: task_id.to_owned(),
        agent_id: agent_id.to_owned(),
        allowed_origin: "https://app.example".to_owned(),
        url_prefix: Some("/orders".to_owned()),
        tab_id: None,
        purpose: "Verify order badge".to_owned(),
        lease_ttl_secs: 120,
    };

    // 1. CI grant without allow_task_scoped_owner_tabs is refused fail-closed.
    let ci_denied = TaskIdentity {
        caller_device: "ci-burst-1".to_owned(),
        agent_id: "ci-runner".to_owned(),
        task_id: "ci-isolated-only".to_owned(),
        scoped_ci_task: true,
    };
    let denied = router
        .attach_owner_tab(make_req("ci-isolated-only", "ci-runner"), ci_denied)
        .await
        .expect_err("ci grant without owner-tab flag must be denied");
    assert!(matches!(
        denied,
        ClientError::Refused(Refusal::UnauthorizedCaller { reason })
        if reason == "ci_task_owner_tab_access_not_granted"
    ));
    assert!(spoke.snapshot_requests().is_empty());

    // 2. Authorized CI grant with allow_task_scoped_owner_tabs succeeds and strips :token.
    let ci_allowed = TaskIdentity {
        caller_device: "ci-burst-1".to_owned(),
        agent_id: "ci-runner".to_owned(),
        task_id: "ci-owner-granted:synth-ci-owner-grant".to_owned(),
        scoped_ci_task: true,
    };
    let lease = router
        .attach_owner_tab(
            make_req("ci-owner-granted", "ci-runner"),
            ci_allowed.clone(),
        )
        .await
        .expect("explicitly granted CI task attaches owner tab");
    assert_eq!(lease.allowed_origin, "https://app.example");
    let forwarded = spoke.last_caller().expect("caller recorded");
    assert_eq!(forwarded.task_id, "ci-owner-granted");

    let detached = router
        .detach_owner_tab(
            target.clone(),
            ci_allowed.clone(),
            lease.lease_id.clone(),
            lease.recovery_digest.clone(),
            "normal".to_owned(),
        )
        .await
        .expect("detach owner tab");
    assert!(detached.tab_preserved);
    assert_eq!(spoke.active_session_count(), 0);

    // 3. Audit query works for authorized callers.
    let hub_caller = TaskIdentity {
        caller_device: "hub".to_owned(),
        agent_id: "lead".to_owned(),
        task_id: "audit-1".to_owned(),
        scoped_ci_task: false,
    };
    let entries = router
        .owner_tab_audit(target, hub_caller, Some(5))
        .await
        .expect("audit entries");
    assert_eq!(entries.len(), 1);

    // 4. TelemetryObserver records bounded metadata only (never origin, purpose, or tokens).
    for event in observer.snapshot() {
        let raw = serde_json::to_string(&event).expect("serialize event");
        assert!(!raw.contains("app.example"), "origin leaked: {raw}");
        assert!(!raw.contains("Verify order badge"), "purpose leaked: {raw}");
        assert!(!raw.contains("synth-ci-owner-grant"), "token leaked: {raw}");
    }

    spoke.shutdown().await;
}

#[tokio::test]
async fn router_enforces_owner_tab_audit_policy_and_ci_task_scoping() {
    let dir = TempSocketDir::new("otab-audit");
    let spoke_sock = dir.sock("spoke.sock");
    let spoke = spawn_mock_spoke(
        spoke_sock.clone(),
        "spoke-a",
        vec![(BrowserChannel::ChromeBeta, "Default".to_owned())],
    );
    spoke.set_audit_entries(vec![
        OwnerTabAuditEntry {
            lease_id: "lease-other-task".to_owned(),
            task_id: "other-task".to_owned(),
            agent_id: "lead".to_owned(),
            origin: "https://other.example".to_owned(),
            purpose: "Other task".to_owned(),
            granted_at: 4_000,
            detached_at: Some(4_500),
            reason: "normal".to_owned(),
        },
        OwnerTabAuditEntry {
            lease_id: "lease-ci-wrong-agent".to_owned(),
            task_id: "ci-owner-granted".to_owned(),
            agent_id: "different-agent".to_owned(),
            origin: "https://app.example".to_owned(),
            purpose: "Different agent".to_owned(),
            granted_at: 3_000,
            detached_at: Some(3_500),
            reason: "normal".to_owned(),
        },
        OwnerTabAuditEntry {
            lease_id: "lease-ci-mine-2".to_owned(),
            task_id: "ci-owner-granted".to_owned(),
            agent_id: "ci-runner".to_owned(),
            origin: "https://app.example".to_owned(),
            purpose: "CI check 2".to_owned(),
            granted_at: 2_000,
            detached_at: Some(2_500),
            reason: "normal".to_owned(),
        },
        OwnerTabAuditEntry {
            lease_id: "lease-ci-mine-1".to_owned(),
            task_id: "ci-owner-granted".to_owned(),
            agent_id: "ci-runner".to_owned(),
            origin: "https://app.example".to_owned(),
            purpose: "CI check 1".to_owned(),
            granted_at: 1_000,
            detached_at: Some(1_500),
            reason: "normal".to_owned(),
        },
    ]);

    let fleet = FleetConfig {
        local_device: Some("hub".to_owned()),
        default_allowed_callers: vec!["hub".to_owned(), "ci-burst-1".to_owned()],
        devices: vec![FleetDeviceConfig {
            device_id: "spoke-a".to_owned(),
            transport: DeviceTransportConfig::LocalUnix {
                socket_path: spoke_sock,
            },
            allowed_callers: Vec::new(),
            intermittent: false,
            sleeping: false,
            timeout_ms: 5_000,
            declared_targets: Vec::new(),
        }],
    };
    // Note: CallerPolicy.allow_task_scoped_owner_tabs defaults to false and hub is NOT in
    // owner_tab_allowed_hosts.
    let policy = CallerPolicy::new()
        .with_owned_hosts(vec!["hub".to_owned()])
        .with_scoped_ci_grant(
            ScopedCiGrant::new("ci-burst-1", "ci-isolated-only")
                .with_allowed_targets(vec!["spoke-a".to_owned()]),
        )
        .with_scoped_ci_grant(
            ScopedCiGrant::new("ci-burst-1", "ci-owner-granted")
                .with_allowed_targets(vec!["spoke-a".to_owned()])
                .with_allow_task_scoped_owner_tabs(true),
        );
    let router = HubRouter::from_fleet(fleet, policy).expect("build audit policy router");
    let target = TargetRef {
        device: "spoke-a".to_owned(),
        browser: BrowserChannel::ChromeBeta,
        profile: "Default".to_owned(),
    };

    // (a) Scoped CI grant with allow_task_scoped_owner_tabs = false is refused owner_tab_audit.
    let ci_denied = TaskIdentity {
        caller_device: "ci-burst-1".to_owned(),
        agent_id: "ci-runner".to_owned(),
        task_id: "ci-isolated-only".to_owned(),
        scoped_ci_task: true,
    };
    let ci_err = router
        .owner_tab_audit(target.clone(), ci_denied, Some(10))
        .await
        .expect_err("CI grant without owner-tab access must be refused audit");
    assert!(matches!(
        ci_err,
        ClientError::Refused(Refusal::UnauthorizedCaller { reason })
        if reason == "ci_task_owner_tab_access_not_granted"
    ));

    // (c) Owned-host caller when allow_task_scoped_owner_tabs = false is refused owner_tab_audit.
    let hub_caller = TaskIdentity {
        caller_device: "hub".to_owned(),
        agent_id: "lead".to_owned(),
        task_id: "audit-1".to_owned(),
        scoped_ci_task: false,
    };
    let owned_err = router
        .owner_tab_audit(target.clone(), hub_caller, Some(10))
        .await
        .expect_err("owned host without owner-tab grant must be refused audit");
    assert!(matches!(
        owned_err,
        ClientError::Refused(Refusal::UnauthorizedCaller { reason })
        if reason == "owner_tab_access_not_granted"
    ));
    assert!(spoke.snapshot_requests().is_empty());

    // (b) Scoped CI grant with allow_task_scoped_owner_tabs = true sees ONLY its own
    //     (task_id, agent_id) entries, and `limit` is enforced AFTER filtering.
    let ci_allowed = TaskIdentity {
        caller_device: "ci-burst-1".to_owned(),
        agent_id: "ci-runner".to_owned(),
        task_id: "ci-owner-granted".to_owned(),
        scoped_ci_task: true,
    };
    let scoped_all = router
        .owner_tab_audit(target.clone(), ci_allowed.clone(), Some(10))
        .await
        .expect("authorized CI audit succeeds");
    assert_eq!(
        scoped_all
            .iter()
            .map(|e| e.lease_id.as_str())
            .collect::<Vec<_>>(),
        vec!["lease-ci-mine-2", "lease-ci-mine-1"]
    );
    let scoped_limited = router
        .owner_tab_audit(target, ci_allowed, Some(1))
        .await
        .expect("limited CI audit succeeds");
    assert_eq!(
        scoped_limited
            .iter()
            .map(|e| e.lease_id.as_str())
            .collect::<Vec<_>>(),
        vec!["lease-ci-mine-2"]
    );

    spoke.shutdown().await;
}

#[tokio::test]
async fn router_session_login_enforces_caller_policy_strips_token_and_emits_telemetry() {
    let dir = TempSocketDir::new("sess-login");
    let spoke_sock = dir.sock("spoke.sock");
    let spoke = spawn_mock_spoke(
        spoke_sock.clone(),
        "spoke-a",
        vec![(BrowserChannel::ChromeBeta, "Default".to_owned())],
    );
    let fleet = FleetConfig {
        local_device: Some("hub".to_owned()),
        default_allowed_callers: vec!["hub".to_owned()],
        devices: vec![FleetDeviceConfig {
            device_id: "spoke-a".to_owned(),
            sleeping: false,
            intermittent: false,
            allowed_callers: vec![],
            transport: DeviceTransportConfig::LocalUnix {
                socket_path: spoke_sock,
            },
            timeout_ms: 5_000,
            declared_targets: Vec::new(),
        }],
    };
    let policy = CallerPolicy::new()
        .with_owned_hosts(vec!["hub".to_owned()])
        .with_owned_host_token_secret("hub", b"synthetic-hub-secret");
    let observer = Arc::new(RecordingObserver::default());
    let router = HubRouter::from_fleet(fleet, policy)
        .expect("build router")
        .with_telemetry_observer(observer.clone())
        .with_telemetry_mode(TelemetryMode::Standard);

    let target = TargetRef {
        device: "spoke-a".to_owned(),
        browser: BrowserChannel::ChromeBeta,
        profile: "Default".to_owned(),
    };
    let caller_with_token = TaskIdentity {
        caller_device: "hub".to_owned(),
        agent_id: "login-agent".to_owned(),
        task_id: "task-72:synthetic-hub-secret".to_owned(),
        scoped_ci_task: false,
    };
    let opened = router
        .open_session(
            target.clone(),
            caller_with_token.clone(),
            "login".to_owned(),
        )
        .await
        .expect("open session");

    let login_req = AuthorizedLoginRequest {
        target: target.clone(),
        session_id: opened.session_id.clone(),
        recovery_digest: opened.recovery_digest.clone(),
        allowed_origin: "https://app.example".to_owned(),
        allowed_auth_origins: vec![],
        login_url: "https://app.example/login".to_owned(),
        authenticated_url_prefix: "/dashboard".to_owned(),
        tab_id: None,
        account_hint: Some("synth-bob".to_owned()),
        purpose: "Sign in to app".to_owned(),
        allowed_routine_consents: vec![],
        timeout_ms: DEFAULT_LOGIN_TIMEOUT_MS,
    };

    // Unlisted caller denied fail-closed
    let denied = router
        .session_login(
            login_req.clone(),
            TaskIdentity {
                caller_device: "unknown-host".to_owned(),
                agent_id: "x".to_owned(),
                task_id: "t".to_owned(),
                scoped_ci_task: false,
            },
        )
        .await
        .expect_err("unknown caller refused");
    assert!(matches!(
        denied,
        ClientError::Refused(Refusal::UnauthorizedCaller { .. })
    ));

    // Authorized caller succeeds, `:token` is stripped before forwarding, and telemetry records event
    let report = router
        .session_login(login_req, caller_with_token)
        .await
        .expect("authorized session login succeeds");
    assert_eq!(report.outcome, AuthorizedLoginOutcome::Authenticated);
    assert!(report.autofill_used);

    let forwarded = spoke.snapshot_requests();
    let forwarded_login = forwarded
        .iter()
        .find_map(|req| match req {
            Request::SessionLogin { caller, .. } => Some(caller),
            _ => None,
        })
        .expect("forwarded session_login");
    assert_eq!(forwarded_login.task_id, "task-72");
    assert!(!forwarded_login.task_id.contains("synthetic-hub-secret"));

    let events = observer.snapshot();
    assert!(events.iter().any(|ev| {
        ev.event_name == "session_login"
            && ev.device_id.as_deref() == Some("spoke-a")
            && ev.browser_channel == Some(BrowserChannel::ChromeBeta)
            && ev.outcome == TelemetryOutcome::Ok
    }));

    spoke.shutdown().await;
}

#[derive(Default)]
struct IntegrationPageDriverState {
    events: Vec<String>,
    disconnected: Vec<PageEndpoint>,
}

#[derive(Clone, Default)]
struct IntegrationPageDriver {
    state: Arc<Mutex<IntegrationPageDriverState>>,
}

impl PageDriver for IntegrationPageDriver {
    fn page_navigate<'a>(
        &'a self,
        request: PageNavigateRequest,
    ) -> PageDriverFuture<'a, Result<Value, PageDriverError>> {
        Box::pin(async move {
            self.state
                .lock()
                .expect("lock page driver")
                .events
                .push(format!("navigate:{}", request.url));
            Ok(json!({
                "loaded": true,
                "url": request.url,
                "ready_state": "complete",
                "elapsed_ms": 15,
                "pending_requests": 0
            }))
        })
    }

    fn page_snapshot<'a>(
        &'a self,
        request: PageSnapshotRequest,
    ) -> PageDriverFuture<'a, Result<Value, PageDriverError>> {
        Box::pin(async move {
            self.state
                .lock()
                .expect("lock page driver")
                .events
                .push(format!("snapshot:diff={}", request.diff_previous));
            Ok(json!({
                "text": "- button \"Submit\" [ref=e1]",
                "full_text": "- button \"Submit\" [ref=e1]",
                "refs": {},
                "ref_count": 1,
                "approx_tokens": 8,
                "frame_count": 1,
                "shadow_element_count": 0
            }))
        })
    }

    fn page_markdown<'a>(
        &'a self,
        _request: PageMarkdownRequest,
    ) -> PageDriverFuture<'a, Result<Value, PageDriverError>> {
        Box::pin(async move {
            self.state
                .lock()
                .expect("lock page driver")
                .events
                .push("markdown".to_owned());
            Ok(
                json!({ "markdown": "# Demo", "title": "Demo", "url": "https://app.example/", "char_count": 6, "approx_tokens": 2, "word_count": 2, "stats": {} }),
            )
        })
    }

    fn page_clean_html<'a>(
        &'a self,
        _request: PageCleanHtmlRequest,
    ) -> PageDriverFuture<'a, Result<Value, PageDriverError>> {
        Box::pin(async move {
            self.state
                .lock()
                .expect("lock page driver")
                .events
                .push("clean_html".to_owned());
            Ok(
                json!({ "html": "<main><h1>Demo</h1></main>", "title": "Demo", "url": "https://app.example/", "char_count": 26, "approx_tokens": 7 }),
            )
        })
    }

    fn page_screenshot<'a>(
        &'a self,
        request: PageScreenshotRequest,
    ) -> PageDriverFuture<'a, Result<PageScreenshotOutput, PageDriverError>> {
        Box::pin(async move {
            self.state
                .lock()
                .expect("lock page driver")
                .events
                .push("screenshot".to_owned());
            let format = request.format.unwrap_or(PageScreenshotFormat::Png);
            Ok(PageScreenshotOutput {
                format,
                mime_type: format.mime_type().to_owned(),
                width: 800,
                height: 600,
                dpr: 2.0,
                byte_len: 16,
                base64: request
                    .output_path
                    .is_none()
                    .then(|| "iVBORw0KGgo=".to_owned()),
                output_path: request.output_path,
                badge_count: 1,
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
    ) -> PageDriverFuture<'a, Result<Value, PageDriverError>> {
        Box::pin(async move {
            self.state
                .lock()
                .expect("lock page driver")
                .events
                .push(format!("click:{:?}", request.ref_id));
            Ok(json!({ "x": 12.0, "y": 34.0, "tag_name": "button" }))
        })
    }

    fn page_fill<'a>(
        &'a self,
        request: PageFillRequest,
    ) -> PageDriverFuture<'a, Result<Value, PageDriverError>> {
        Box::pin(async move {
            self.state
                .lock()
                .expect("lock page driver")
                .events
                .push("fill".to_owned());
            Ok(json!({ "tag_name": "input", "char_count": request.value.chars().count() }))
        })
    }

    fn page_select<'a>(
        &'a self,
        request: PageSelectRequest,
    ) -> PageDriverFuture<'a, Result<Value, PageDriverError>> {
        Box::pin(async move {
            self.state
                .lock()
                .expect("lock page driver")
                .events
                .push(format!("select:{}", request.value));
            Ok(json!({ "selected_value": request.value, "selected_label": request.value }))
        })
    }

    fn page_press<'a>(
        &'a self,
        request: PagePressRequest,
    ) -> PageDriverFuture<'a, Result<Value, PageDriverError>> {
        Box::pin(async move {
            self.state
                .lock()
                .expect("lock page driver")
                .events
                .push(format!("press:{}", request.key));
            Ok(json!({ "ok": true, "key": request.key }))
        })
    }

    fn page_inspect<'a>(
        &'a self,
        _request: PageInspectRequest,
    ) -> PageDriverFuture<'a, Result<Value, PageDriverError>> {
        Box::pin(async move {
            self.state
                .lock()
                .expect("lock page driver")
                .events
                .push("inspect".to_owned());
            Ok(json!({ "tag_name": "input", "viewport_visible": true }))
        })
    }

    fn page_logs<'a>(
        &'a self,
        _request: PageLogsRequest,
    ) -> PageDriverFuture<'a, Result<Value, PageDriverError>> {
        Box::pin(async move {
            self.state
                .lock()
                .expect("lock page driver")
                .events
                .push("logs".to_owned());
            Ok(json!({ "entries": [], "count": 0 }))
        })
    }

    fn page_disconnect<'a>(
        &'a self,
        endpoint: PageEndpoint,
    ) -> PageDriverFuture<'a, Result<(), PageDriverError>> {
        Box::pin(async move {
            let mut st = self.state.lock().expect("lock page driver");
            st.events
                .push(format!("disconnect:{}", endpoint.cdp_socket));
            st.disconnected.push(endpoint);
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
                cdp_socket: format!("/tmp/integ-{sid}.sock"),
                session_token: format!("test-integ-{sid}-aaaaaaaaaaaa"),
            })
        })
    }
}

#[tokio::test]
async fn mcp_router_with_page_driver_roundtrips_sessions_owner_tabs_and_clean_disconnect() {
    let dir = TempSocketDir::new("mcp-page");
    let spoke_sock = dir.sock("spoke.sock");
    let spoke = spawn_mock_spoke(
        spoke_sock.clone(),
        "spoke-a",
        vec![(BrowserChannel::ChromeBeta, "Default".to_owned())],
    );
    let fleet = FleetConfig {
        local_device: Some("hub".to_owned()),
        default_allowed_callers: vec!["hub".to_owned()],
        devices: vec![FleetDeviceConfig {
            device_id: "spoke-a".to_owned(),
            sleeping: false,
            intermittent: false,
            allowed_callers: vec![],
            transport: DeviceTransportConfig::LocalUnix {
                socket_path: spoke_sock,
            },
            timeout_ms: 5_000,
            declared_targets: Vec::new(),
        }],
    };
    let policy = CallerPolicy::new()
        .with_owned_hosts(vec!["hub".to_owned()])
        .with_allow_task_scoped_owner_tabs(true);
    let router = HubRouter::from_fleet(fleet, policy).expect("build router");
    let driver = Arc::new(IntegrationPageDriver::default());
    let caller = TaskIdentity {
        caller_device: "hub".to_owned(),
        agent_id: "mcp-page-agent".to_owned(),
        task_id: "track2b".to_owned(),
        scoped_ci_task: false,
    };

    let server = McpServer::new(router)
        .with_enforced_caller(caller)
        .with_allow_owner_tabs(true)
        .with_page_driver(driver.clone());

    let (mut client_w, server_r) = duplex(64 * 1024);
    let (server_w, client_r) = duplex(64 * 1024);
    let serve_task =
        tokio::spawn(async move { server.serve_io(BufReader::new(server_r), server_w).await });
    let mut resp_reader = BufReader::new(client_r);

    async fn rpc(
        w: &mut tokio::io::DuplexStream,
        r: &mut BufReader<tokio::io::DuplexStream>,
        payload: Value,
    ) -> Value {
        let line = format!("{payload}\n");
        w.write_all(line.as_bytes()).await.expect("write rpc");
        w.flush().await.expect("flush rpc");
        read_json_line::<_, Value>(r, CONTROL_PAYLOAD_LIMIT)
            .await
            .expect("read rpc")
            .expect("some rpc")
    }

    let list = rpc(
        &mut client_w,
        &mut resp_reader,
        json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}),
    )
    .await;
    let tools = list["result"]["tools"].as_array().expect("tools array");
    // 9 session lifecycle tools + 11 declarative page_* tools = 20 total.
    assert_eq!(tools.len(), 20);

    let target = json!({"device": "spoke-a", "browser": "chrome-beta", "profile": "Default"});
    let opened = rpc(
        &mut client_w,
        &mut resp_reader,
        json!({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "session_new", "arguments": {"target": target, "session_label": "track2b"}}}),
    )
    .await;
    assert_eq!(opened["result"]["isError"], false);
    let session_id = opened["result"]["structuredContent"]["session_id"]
        .as_str()
        .expect("session_id")
        .to_owned();
    let digest = opened["result"]["structuredContent"]["recovery_digest"]
        .as_str()
        .expect("digest")
        .to_owned();

    let nav = rpc(
        &mut client_w,
        &mut resp_reader,
        json!({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "page_navigate", "arguments": {"session_id": session_id, "url": "https://app.example/form"}}}),
    )
    .await;
    assert_eq!(nav["result"]["isError"], false);
    assert!(!nav.to_string().contains("test-integ-"));

    let snap = rpc(
        &mut client_w,
        &mut resp_reader,
        json!({"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "page_snapshot", "arguments": {"session_id": session_id}}}),
    )
    .await;
    assert_eq!(snap["result"]["isError"], false);

    let filled = rpc(
        &mut client_w,
        &mut resp_reader,
        json!({"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "page_fill", "arguments": {"session_id": session_id, "ref_id": "e1", "value": "non-echoed-field-value"}}}),
    )
    .await;
    assert_eq!(filled["result"]["isError"], false);
    assert!(!filled.to_string().contains("non-echoed-field-value"));

    let closed = rpc(
        &mut client_w,
        &mut resp_reader,
        json!({"jsonrpc": "2.0", "id": 6, "method": "tools/call", "params": {"name": "session_close", "arguments": {"target": target, "session_id": session_id, "recovery_digest": digest}}}),
    )
    .await;
    assert_eq!(closed["result"]["isError"], false);

    // Owner-tab borrow -> page_inspect via lease_id -> owner_tab_detach disconnects page driver cleanly.
    let lease = rpc(
        &mut client_w,
        &mut resp_reader,
        json!({"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {"name": "owner_tab_attach", "arguments": {"target": target, "allowed_origin": "https://app.example", "purpose": "inspect"}}}),
    )
    .await;
    assert_eq!(lease["result"]["isError"], false);
    let lease_id = lease["result"]["structuredContent"]["lease_id"]
        .as_str()
        .expect("lease_id")
        .to_owned();
    let lease_digest = lease["result"]["structuredContent"]["recovery_digest"]
        .as_str()
        .expect("lease_digest")
        .to_owned();
    let inspect = rpc(
        &mut client_w,
        &mut resp_reader,
        json!({"jsonrpc": "2.0", "id": 8, "method": "tools/call", "params": {"name": "page_inspect", "arguments": {"session_id": lease_id, "selector": "#email"}}}),
    )
    .await;
    assert_eq!(inspect["result"]["isError"], false);
    let detached = rpc(
        &mut client_w,
        &mut resp_reader,
        json!({"jsonrpc": "2.0", "id": 9, "method": "tools/call", "params": {"name": "owner_tab_detach", "arguments": {"target": target, "lease_id": lease_id, "recovery_digest": lease_digest}}}),
    )
    .await;
    assert_eq!(detached["result"]["isError"], false);

    drop(client_w);
    serve_task.await.expect("serve join").expect("serve ok");

    {
        let st = driver.state.lock().expect("lock page driver");
        assert_eq!(st.disconnected.len(), 2);
    }
    assert_eq!(spoke.active_session_count(), 0);
    spoke.shutdown().await;
}
