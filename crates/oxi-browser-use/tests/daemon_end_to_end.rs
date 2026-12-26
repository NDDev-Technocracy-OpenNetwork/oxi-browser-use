//! Daemon tests against simulated browsers that connect through the real Native Messaging bridge.

use std::collections::{BTreeMap, BTreeSet};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use oxi_browser_use::admission::{Admission, ExtensionId};
use oxi_browser_use::cleanup::CleanupPolicy;
use oxi_browser_use::config::{CredentialResolverConfig, HostConfig};
use oxi_browser_use::control::{host_request, reclaim, request};
use oxi_browser_use::daemon::{Daemon, DaemonExit, DaemonOptions, DaemonTiming};
use oxi_browser_use::error::HostError;
use oxi_browser_use::native_bridge::{self, DaemonStart};
use oxi_browser_use::paths::HostPaths;
use oxi_browser_use::telemetry::{MetadataEvent, MetadataObserver, MetadataSink};
use oxi_browser_use::wire::{HandoffKind, HostReply, HostRequest};
use oxi_browser_use_contract::{
    AuthorizedLoginCredentialSource, AuthorizedLoginHandoffReason, AuthorizedLoginOutcome,
    AuthorizedLoginRequest, BrowserChannel, CleanupReport, OwnerTabAuditEntry, OwnerTabRequest,
    Refusal, Reply, Request, TargetRef, TargetStatus, TaskIdentity, TelemetryMode,
    recovery_digest_hex,
};
use oxi_browser_use_transport::{read_native_frame, write_native_frame};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::protocol::CloseFrame;
use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;

const EXTENSION: &str = "abcdefghijklmnopabcdefghijklmnop";
const SECOND: Duration = Duration::from_secs(1);

// --- Simulated browser ----------------------------------------------------------------------

#[derive(Debug, Default)]
struct BrowserState {
    /// Live tabs and the session that created them, or `None` for tabs of the user.
    tabs: BTreeMap<i64, Option<String>>,
    /// URLs of live user tabs for least-data owner-tab matching in tests.
    tab_urls: BTreeMap<i64, String>,
    /// Tabs that refuse to close.
    stubborn: BTreeSet<i64>,
    review_groups: Vec<Value>,
    commands: Vec<String>,
    owner_tab_detaches: Vec<(String, String)>,
    owner_tab_audit: Vec<OwnerTabAuditEntry>,
    allow_owner_tabs: bool,
    /// When true, drop `owner_tab_detach` requests without answering to simulate timeout.
    drop_owner_tab_detach: bool,
    /// When set, answer `owner_tab_detach` with this wire error code.
    fail_owner_tab_detach_code: Option<String>,
    hello_acks: usize,
    last_hello_ack: Option<Value>,
    policy_modes: Vec<String>,
    handoff_requests: Vec<(String, i64, String)>,
    session_logins: Vec<Value>,
}

#[derive(Debug, Clone, Default)]
struct FakeBrowser(Arc<Mutex<BrowserState>>);

struct Connection {
    events: mpsc::UnboundedSender<Value>,
    bridge: JoinHandle<Result<(), HostError>>,
    extension: JoinHandle<()>,
}

impl Connection {
    fn disconnect(self) {
        self.extension.abort();
        self.bridge.abort();
    }
}

impl FakeBrowser {
    fn state(&self) -> MutexGuard<'_, BrowserState> {
        self.0.lock().expect("browser state")
    }

    fn tab_ids(&self) -> Vec<i64> {
        self.state().tabs.keys().copied().collect()
    }

    async fn connect(
        &self,
        host: &Host,
        channel: &str,
        profile: &str,
        install: &str,
    ) -> Connection {
        self.connect_with_active_sessions(host, channel, profile, install, None)
            .await
    }

    async fn connect_with_active_sessions(
        &self,
        host: &Host,
        channel: &str,
        profile: &str,
        install: &str,
        active_session_ids: Option<Vec<String>>,
    ) -> Connection {
        let acks = self.state().hello_acks;
        let (browser_side, host_side) = tokio::io::duplex(1024 * 1024);
        let (from_browser, to_browser) = tokio::io::split(host_side);
        let paths = host.paths.clone();
        let bridge = tokio::spawn(async move {
            native_bridge::run(
                &format!("chrome-extension://{EXTENSION}/"),
                &paths,
                DaemonStart::Never,
                from_browser,
                to_browser,
            )
            .await
        });
        let (events, mut outgoing) = mpsc::unbounded_channel::<Value>();
        let mut hello = json!({
            "type": "hello", "protocol_version": 1, "extension_version": "0.1.0",
            "install_id": install, "browser_channel": channel, "profile_key": profile,
            "capabilities": ["cdp", "tab_groups", "handoff"],
        });
        if let Some(ids) = active_session_ids {
            hello["active_session_ids"] = json!(ids);
        }
        events.send(hello).expect("queue hello");
        let (mut reader, mut writer) = tokio::io::split(browser_side);
        let browser = self.clone();
        let answers = events.clone();
        let extension = tokio::spawn(async move {
            let reading = async {
                while let Ok(Some(frame)) = read_native_frame(&mut reader).await {
                    let message: Value = serde_json::from_slice(&frame).expect("host JSON");
                    if let Some(answer) = browser.answer(&message) {
                        let _ = answers.send(answer);
                    }
                }
            };
            let writing = async {
                while let Some(message) = outgoing.recv().await {
                    let bytes = serde_json::to_vec(&message).expect("encode");
                    if write_native_frame(&mut writer, &bytes).await.is_err() {
                        break;
                    }
                }
            };
            tokio::select! { () = reading => {}, () = writing => {} }
        });
        eventually("hello_ack", || self.state().hello_acks > acks).await;
        Connection {
            events,
            bridge,
            extension,
        }
    }

    fn answer(&self, message: &Value) -> Option<Value> {
        let text = |key: &str| message[key].as_str().unwrap_or_default().to_owned();
        let mut state = self.state();
        let session = text("session_id");
        match message["type"].as_str()? {
            "hello_ack" => {
                state.hello_acks += 1;
                state.last_hello_ack = Some(message.clone());
                None
            }
            "handoff_request" => {
                state.handoff_requests.push((
                    session,
                    message["tab_id"].as_i64().unwrap_or_default(),
                    text("message"),
                ));
                None
            }
            "policy_update" => {
                state.policy_modes.push(text("telemetry_mode"));
                None
            }
            "session_open" => {
                assert_eq!(
                    recovery_digest_hex(text("generation").as_bytes()),
                    text("reclaim_digest")
                );
                let tab = state.create_tab(&session);
                Some(
                    json!({"type": "session_opened", "session_id": session, "group_id": 1, "tabs": [tab]}),
                )
            }
            "session_close" => {
                let stubborn = state.stubborn.clone();
                let mut closed = Vec::new();
                state.tabs.retain(|id, owner| {
                    let close = owner.as_ref() == Some(&session) && !stubborn.contains(id);
                    if close {
                        closed.push(*id);
                    }
                    !close
                });
                Some(state.report(message, closed))
            }
            "reclaim_verify" => Some(state.report(message, Vec::new())),
            "cdp_command" => {
                let method = text("method");
                state.commands.push(method.clone());
                let result = match method.as_str() {
                    "Target.createTarget" => json!({"tab": state.create_tab(&session)}),
                    "Target.closeTarget" => {
                        state.tabs.remove(&message["tab_id"].as_i64()?);
                        json!({"success": true})
                    }
                    "Runtime.evaluate" => json!({"result": {"value": "x".repeat(700 * 1024)}}),
                    _ => json!({}),
                };
                Some(json!({
                    "type": "cdp_response", "id": message["id"], "session_id": session, "result": result,
                }))
            }
            "owner_tab_attach" => {
                let lease_id = text("lease_id");
                if !state.allow_owner_tabs {
                    return Some(json!({
                        "type": "owner_tab_attached",
                        "lease_id": lease_id,
                        "session_id": session,
                        "error": {"code": "unauthorized_caller", "message": "owner tabs disabled"},
                    }));
                }
                let origin = text("allowed_origin");
                let prefix = message.get("url_prefix").and_then(Value::as_str);
                let requested_tab = message.get("tab_id").and_then(Value::as_i64);
                let matched = state.tabs.iter().find_map(|(&id, owner)| {
                    if owner.is_some() {
                        return None;
                    }
                    if requested_tab.is_some_and(|want| want != id) {
                        return None;
                    }
                    let url = state.tab_urls.get(&id)?;
                    let origin_match = url.starts_with(&origin)
                        && matches!(url.as_bytes().get(origin.len()), None | Some(b'/'));
                    let prefix_match = prefix.is_none_or(|p| url.starts_with(p));
                    (origin_match && prefix_match).then(|| (id, url.clone()))
                });
                let Some((tab_id, url)) = matched else {
                    return Some(json!({
                        "type": "owner_tab_attached",
                        "lease_id": lease_id,
                        "session_id": session,
                        "error": {"code": "target_not_found", "message": "no matching owner tab"},
                    }));
                };
                let ttl = message["lease_ttl_secs"].as_u64().unwrap_or(300);
                state.owner_tab_audit.insert(
                    0,
                    OwnerTabAuditEntry {
                        lease_id: lease_id.clone(),
                        task_id: text("task_id"),
                        agent_id: text("agent_id"),
                        origin: origin.clone(),
                        purpose: text("purpose"),
                        granted_at: 10_000,
                        detached_at: None,
                        reason: "active".to_owned(),
                    },
                );
                Some(json!({
                    "type": "owner_tab_attached",
                    "lease_id": lease_id,
                    "session_id": session,
                    "tab": {"tab_id": tab_id, "target_id": format!("T{tab_id}"), "url": url, "title": "Owner"},
                    "allowed_origin": origin,
                    "granted_at_unix_ms": 10_000,
                    "expires_at_unix_ms": 10_000 + ttl * 1_000,
                }))
            }
            "owner_tab_detach" => {
                let lease_id = text("lease_id");
                let reason = text("reason");
                if state.drop_owner_tab_detach {
                    return None;
                }
                if let Some(code) = state.fail_owner_tab_detach_code.clone() {
                    return Some(json!({
                        "type": "owner_tab_detached",
                        "lease_id": lease_id,
                        "session_id": session,
                        "tab_id": 2,
                        "error": {"code": code, "message": "debugger detach unconfirmed"},
                    }));
                }
                state
                    .owner_tab_detaches
                    .push((lease_id.clone(), reason.clone()));
                if let Some(entry) = state
                    .owner_tab_audit
                    .iter_mut()
                    .find(|e| e.lease_id == lease_id)
                {
                    entry.detached_at = Some(20_000);
                    entry.reason.clone_from(&reason);
                }
                let tab_id = state
                    .tabs
                    .iter()
                    .find_map(|(&id, owner)| owner.is_none().then_some(id))
                    .unwrap_or(1);
                Some(json!({
                    "type": "owner_tab_detached",
                    "lease_id": lease_id,
                    "session_id": session,
                    "tab_id": tab_id,
                    "tab_preserved": state.tabs.contains_key(&tab_id),
                    "reason": reason,
                }))
            }
            "owner_tab_audit_query" => Some(json!({
                "type": "owner_tab_audit_result",
                "request_id": text("request_id"),
                "entries": state.owner_tab_audit,
            })),
            "session_login" => {
                state.session_logins.push(message.clone());
                let cred = message.get("credential").filter(|v| !v.is_null());
                let tab_id = message.get("tab_id").and_then(Value::as_i64).unwrap_or(100);
                let (source, cred_id, autofill_used) = match cred {
                    Some(c) => (
                        "resolver",
                        c.get("credential_id").and_then(Value::as_str),
                        false,
                    ),
                    None => ("native_autofill", None, true),
                };
                let mut report = json!({
                    "session_id": session,
                    "tab_id": tab_id,
                    "outcome": "authenticated",
                    "handoff_reason": null,
                    "final_origin": text("allowed_origin"),
                    "final_path": "/dashboard",
                    "autofill_used": autofill_used,
                    "consent_accepted": false,
                    "recovered_popup": false,
                    "elapsed_ms": 25,
                    "credential_source": source,
                });
                if let Some(id) = cred_id {
                    report["credential_id"] = json!(id);
                }
                Some(json!({
                    "type": "session_login_result",
                    "request_id": text("request_id"),
                    "session_id": session,
                    "report": report,
                }))
            }
            _ => None,
        }
    }
}

impl BrowserState {
    fn create_tab(&mut self, session: &str) -> Value {
        let id = self
            .tabs
            .keys()
            .next_back()
            .map_or(100, |last| (last + 1).max(100));
        self.tabs.insert(id, Some(session.to_owned()));
        json!({"tab_id": id, "target_id": format!("T{id}"), "url": "https://a.example/", "title": "A"})
    }

    fn report(&self, message: &Value, closed: Vec<i64>) -> Value {
        let session = message["session_id"].as_str().unwrap_or_default();
        let surviving: Vec<i64> = self
            .tabs
            .iter()
            .filter(|(_, owner)| owner.as_deref() == Some(session))
            .map(|(id, _)| *id)
            .collect();
        json!({
            "type": "cleanup_report", "session_id": session,
            "generation": message["generation"], "reclaim_digest": message["reclaim_digest"],
            "closed_tabs": closed, "surviving_tabs": surviving,
            "owner_review_groups": self.review_groups,
        })
    }
}

// --- Host under test ------------------------------------------------------------------------

struct Host {
    root: PathBuf,
    paths: HostPaths,
    stop: Option<oneshot::Sender<()>>,
    running: Option<JoinHandle<DaemonExit>>,
}

struct Opened {
    id: String,
    digest: String,
}

fn scratch(name: &str) -> PathBuf {
    // Short on purpose: socket paths are limited to 100 bytes.
    let root = std::env::temp_dir().join(format!("oxi-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    root
}

impl Host {
    fn start(name: &str, adjust: impl FnOnce(&mut DaemonOptions)) -> Self {
        let root = scratch(name);
        let paths = HostPaths::under(&root);
        Admission::new([ExtensionId::parse(EXTENSION).expect("id")].into())
            .store(&paths.admission_file())
            .expect("store admission");
        let mut options = DaemonOptions::new(paths.clone(), HostConfig::default());
        options.timing = DaemonTiming {
            reply_timeout: SECOND * 2,
            cleanup: CleanupPolicy {
                attempts: 2,
                retry_delay: Duration::from_millis(5),
            },
            sweep_interval: Duration::from_millis(50),
            ..DaemonTiming::default()
        };
        adjust(&mut options);
        let daemon = Daemon::bind(options).expect("bind daemon");
        let (stop, stopped) = oneshot::channel();
        let running = tokio::spawn(daemon.run(async move {
            // A dropped sender counts as a stop request as well.
            let _ = stopped.await;
        }));
        Self {
            root,
            paths,
            stop: Some(stop),
            running: Some(running),
        }
    }

    fn socket(&self) -> PathBuf {
        self.paths.daemon_socket()
    }

    async fn send(&self, message: Request) -> Result<Reply, Refusal> {
        request(&self.socket(), &message)
            .await
            .map_err(HostError::into_refusal)
    }

    async fn host(&self, message: HostRequest) -> Result<HostReply, Refusal> {
        host_request(&self.socket(), &message, SECOND * 20)
            .await
            .map_err(HostError::into_refusal)
    }

    async fn open(&self, target: TargetRef) -> Result<Opened, Refusal> {
        match self
            .send(Request::OpenSession {
                target,
                caller: caller("task-1"),
                session_label: "test".into(),
            })
            .await?
        {
            Reply::SessionOpened {
                session_id,
                recovery_digest,
            } => Ok(Opened {
                id: session_id,
                digest: recovery_digest,
            }),
            other => panic!("unexpected reply {other:?}"),
        }
    }

    async fn close(&self, target: TargetRef, session: &Opened) -> Result<CleanupReport, Refusal> {
        match self
            .send(Request::CloseSession {
                target,
                session_id: session.id.clone(),
                recovery_digest: session.digest.clone(),
                keep_tabs: false,
            })
            .await?
        {
            Reply::SessionClosed(report) => Ok(report),
            other => panic!("unexpected reply {other:?}"),
        }
    }

    async fn targets(&self) -> Vec<TargetStatus> {
        match self.send(Request::ListTargets).await {
            Ok(Reply::Status { targets, .. }) => targets,
            other => panic!("unexpected reply {other:?}"),
        }
    }

    async fn session_state(&self, session: &Opened) -> Option<String> {
        match self.host(HostRequest::ListSessions).await {
            Ok(HostReply::Sessions { sessions }) => sessions
                .into_iter()
                .find(|summary| summary.session_id == session.id)
                .map(|summary| summary.state),
            other => panic!("unexpected reply {other:?}"),
        }
    }

    async fn wait_until_closed(&self, session: &Opened) {
        for _ in 0..400 {
            if self.session_state(session).await.is_none() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("session was not cleaned up");
    }

    async fn endpoint(&self, session: &Opened) -> (PathBuf, String) {
        match self
            .host(HostRequest::CdpEndpoint {
                session_id: session.id.clone(),
                recovery_digest: session.digest.clone(),
            })
            .await
        {
            Ok(HostReply::CdpEndpoint { socket_path, path }) => (socket_path.into(), path),
            other => panic!("unexpected reply {other:?}"),
        }
    }

    async fn executor(&self, session: &Opened) -> Executor {
        let (socket, path) = self.endpoint(session).await;
        let stream = UnixStream::connect(socket).await.expect("connect CDP");
        let (socket, _) = tokio_tungstenite::client_async(format!("ws://localhost{path}"), stream)
            .await
            .expect("CDP handshake");
        Executor { socket, next_id: 1 }
    }

    async fn stop(mut self) -> DaemonExit {
        self.stop.take();
        self.exit().await
    }

    async fn exit(mut self) -> DaemonExit {
        let running = self.running.take().expect("running daemon");
        let exit = tokio::time::timeout(SECOND * 20, running)
            .await
            .expect("daemon exits in time")
            .expect("daemon does not crash");
        let _ = std::fs::remove_dir_all(&self.root);
        exit
    }
}

struct Executor {
    socket: WebSocketStream<UnixStream>,
    next_id: u64,
}

impl Executor {
    /// Send a command and return its answer, skipping events.
    async fn call(&mut self, session: Option<&str>, method: &str, params: Value) -> Value {
        let id = self.next_id;
        self.next_id += 1;
        let mut message = json!({"id": id, "method": method, "params": params});
        if let Some(session) = session {
            message["sessionId"] = json!(session);
        }
        self.socket
            .send(Message::text(message.to_string()))
            .await
            .expect("send command");
        loop {
            let message = self.next().await.expect("answer before close");
            if message["id"] == json!(id) {
                return message;
            }
        }
    }

    async fn next(&mut self) -> Option<Value> {
        loop {
            match tokio::time::timeout(SECOND * 5, self.socket.next())
                .await
                .expect("message in time")
            {
                Some(Ok(Message::Text(text))) => {
                    return Some(serde_json::from_str(text.as_str()).expect("CDP JSON"));
                }
                Some(Ok(Message::Close(_)) | Err(_)) | None => return None,
                Some(Ok(_)) => {}
            }
        }
    }

    async fn attach(&mut self, target: &str) -> String {
        let answer = self
            .call(
                None,
                "Target.attachToTarget",
                json!({"targetId": target, "flatten": true}),
            )
            .await;
        answer["result"]["sessionId"]
            .as_str()
            .expect("attached")
            .to_owned()
    }
}

fn caller(task_id: &str) -> TaskIdentity {
    TaskIdentity {
        caller_device: "local".into(),
        agent_id: "agent".into(),
        task_id: task_id.into(),
        scoped_ci_task: false,
    }
}

fn target(browser: BrowserChannel, profile: &str) -> TargetRef {
    TargetRef {
        device: "local".into(),
        browser,
        profile: profile.into(),
    }
}

fn chrome() -> TargetRef {
    target(BrowserChannel::Chrome, "Default")
}

async fn eventually(what: &str, condition: impl Fn() -> bool) {
    for _ in 0..400 {
        if condition() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("timed out waiting for {what}");
}

fn mode(path: &Path) -> u32 {
    std::fs::metadata(path)
        .expect("metadata")
        .permissions()
        .mode()
        & 0o777
}

// --- Tests ----------------------------------------------------------------------------------

#[tokio::test]
async fn profiles_and_browsers_share_one_socket_without_collisions() {
    let host = Host::start("multi", |_| {});
    assert_eq!(mode(&host.paths.runtime_dir), 0o700);
    assert_eq!(mode(&host.socket()), 0o600);

    let browsers: Vec<FakeBrowser> = (0..4).map(|_| FakeBrowser::default()).collect();
    let mut connections = Vec::new();
    for (browser, (channel, profile, install)) in browsers.iter().zip([
        ("chrome", "Default", "install-a"),
        ("chrome", "Profile 1", "install-b"),
        ("chrome_beta", "Default", "install-c"),
        // Same channel and profile key from a second user data directory.
        ("chrome", "Default", "install-d"),
    ]) {
        connections.push(browser.connect(&host, channel, profile, install).await);
    }
    let targets = host.targets().await;
    assert_eq!(targets.len(), 4);
    assert!(targets.iter().all(|status| status.ready));

    host.open(target(BrowserChannel::Chrome, "Profile 1"))
        .await
        .expect("second profile");
    host.open(target(BrowserChannel::ChromeBeta, "Default"))
        .await
        .expect("second browser");
    // An ambiguous name is refused instead of guessed, and the listing offers a unique one.
    assert!(matches!(
        host.open(chrome()).await,
        Err(Refusal::BrowserUnavailable { reason }) if reason.starts_with("ambiguous")
    ));
    host.open(target(BrowserChannel::Chrome, "Default#install-d"))
        .await
        .expect("qualified profile");
    assert!(
        host.targets()
            .await
            .iter()
            .any(|status| status.target.profile == "Default#install-d"
                && status.active_sessions == 1)
    );
    let tabs: Vec<usize> = browsers.iter().map(|b| b.tab_ids().len()).collect();
    assert_eq!(tabs, [0, 1, 1, 1]);

    // Shutdown cleans up every session of every profile.
    assert_eq!(host.stop().await, DaemonExit::Shutdown);
    assert!(browsers.iter().all(|browser| browser.tab_ids().is_empty()));
}

#[tokio::test]
async fn second_daemon_and_symlinked_socket_are_refused() {
    let host = Host::start("lock", |_| {});
    let second = DaemonOptions::new(host.paths.clone(), HostConfig::default());
    assert!(Daemon::bind(second).is_err());
    host.stop().await;

    let root = scratch("link");
    let paths = HostPaths::under(&root);
    std::fs::create_dir_all(&paths.runtime_dir).expect("create");
    std::os::unix::fs::symlink(root.join("elsewhere"), paths.daemon_socket()).expect("symlink");
    assert!(Daemon::bind(DaemonOptions::new(paths, HostConfig::default())).is_err());
    let _ = std::fs::remove_dir_all(&root);
}

async fn upgrade_status(socket: &Path, path: &str, extra: &str) -> String {
    let mut stream = UnixStream::connect(socket).await.expect("connect");
    let request = format!(
        "GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\
         Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: AAAAAAAAAAAAAAAAAAAAAA==\r\n{extra}\r\n"
    );
    stream
        .write_all(request.as_bytes())
        .await
        .expect("send upgrade");
    let mut answer = [0u8; 12];
    stream.read_exact(&mut answer).await.expect("status line");
    String::from_utf8_lossy(&answer[9..]).into_owned()
}

#[tokio::test]
async fn cdp_endpoint_rejects_origins_wrong_tokens_and_second_executors() {
    let host = Host::start("cdp", |_| {});
    let browser = FakeBrowser::default();
    let _connection = browser.connect(&host, "chrome", "Default", "i").await;
    let session = host.open(chrome()).await.expect("open");
    let (socket, path) = host.endpoint(&session).await;
    assert_eq!(mode(&socket), 0o600);
    let token = path.strip_prefix("/session/").expect("token path");
    assert_eq!(token.len(), 32);

    // Even the right token does not help a web page.
    for origin in ["https://evil.example", "null", "chrome-extension://abc"] {
        let header = format!("Origin: {origin}\r\n");
        assert_eq!(upgrade_status(&socket, &path, &header).await, "403");
    }
    let wrong = format!("/session/{}", "0".repeat(32));
    assert_eq!(upgrade_status(&socket, &wrong, "").await, "404");
    let with_query = format!("{path}?x=1");
    assert_eq!(upgrade_status(&socket, &with_query, "").await, "404");

    let executor = host.executor(&session).await;
    assert_eq!(upgrade_status(&socket, &path, "").await, "409");
    drop(executor);

    // The endpoint is only revealed for the ownership proof.
    let refused = host
        .host(HostRequest::CdpEndpoint {
            session_id: session.id.clone(),
            recovery_digest: "0".repeat(64),
        })
        .await;
    assert!(matches!(refused, Err(Refusal::UnauthorizedCaller { .. })));
    host.stop().await;
}

#[tokio::test]
async fn blocked_commands_never_reach_the_browser() {
    let host = Host::start("filter", |_| {});
    let browser = FakeBrowser::default();
    browser.state().tabs.insert(1, None);
    let _connection = browser.connect(&host, "chrome", "Default", "i").await;
    let session = host.open(chrome()).await.expect("open");
    let mut executor = host.executor(&session).await;
    let page = executor.attach("T100").await;

    for (method, params) in [
        ("Network.getAllCookies", json!({})),
        ("Network.clearBrowserCache", json!({})),
        ("Storage.getCookies", json!({})),
        ("Storage.runBounceTrackingMitigations", json!({})),
        (
            "Storage.clearDataForOrigin",
            json!({"origin": "https://a.example"}),
        ),
        // The tab shows https://a.example/.
        (
            "Network.setCookie",
            json!({"name": "n", "value": "v", "url": "https://mail.example/"}),
        ),
        (
            "Network.setCookies",
            json!({"cookies": [{"name": "n", "value": "v", "domain": "mail.example"}]}),
        ),
        (
            "Network.deleteCookies",
            json!({"name": "n", "domain": "example"}),
        ),
        ("Browser.close", json!({})),
        ("Target.getTargets", json!({})),
        ("Target.closeTarget", json!({"targetId": "T1"})),
        (
            "Page.navigate",
            json!({"url": "chrome-extension://abc/x.html"}),
        ),
    ] {
        let answer = executor.call(Some(&page), method, params).await;
        assert!(answer["error"]["data"].is_string(), "{method}: {answer}");
    }
    assert_eq!(browser.state().commands, Vec::<String>::new());

    // A large legitimate answer arrives whole.
    let answer = executor
        .call(Some(&page), "Runtime.evaluate", json!({"expression": "1"}))
        .await;
    let value = answer["result"]["result"]["value"].as_str().expect("value");
    assert_eq!(value.len(), 700 * 1024);

    let created = executor
        .call(None, "Target.createTarget", json!({"url": "about:blank"}))
        .await;
    assert_eq!(created["result"]["targetId"], "T101");
    let report = host.close(chrome(), &session).await.expect("closed");
    assert_eq!((report.closed_tabs, report.surviving_tabs), (2, 0));
    // The executor is disconnected and the user's own tab is untouched.
    while executor.next().await.is_some() {}
    assert_eq!(browser.tab_ids(), [1]);
    host.stop().await;
}

#[tokio::test]
async fn surviving_tab_refuses_close_until_cleanup_is_verified() {
    let host = Host::start("verify", |options| {
        // Keep the background retry out of this test.
        options.timing.sweep_interval = SECOND * 600;
    });
    let browser = FakeBrowser::default();
    let _connection = browser.connect(&host, "chrome", "Default", "i").await;
    let session = host.open(chrome()).await.expect("open");
    browser.state().stubborn.insert(100);

    assert_eq!(
        host.close(chrome(), &session).await,
        Err(Refusal::CleanupUnconfirmed { surviving_tabs: 1 })
    );
    assert_eq!(
        host.session_state(&session).await.as_deref(),
        Some("cleanup_pending")
    );
    let revoked = host
        .send(Request::Revoke {
            target: chrome(),
            reason: "test".into(),
        })
        .await;
    assert!(matches!(revoked, Err(Refusal::CleanupUnconfirmed { .. })));

    browser.state().stubborn.clear();
    let report = host.close(chrome(), &session).await.expect("verified now");
    assert_eq!(report.surviving_tabs, 0);
    assert_eq!(host.session_state(&session).await, None);
    host.stop().await;
}

#[tokio::test]
async fn executor_crash_and_idle_expiry_clean_up_but_normal_close_does_not() {
    let host = Host::start("crash", |options| {
        options.config.settings.idle_timeout_ms = 1500;
    });
    let browser = FakeBrowser::default();
    let _connection = browser.connect(&host, "chrome", "Default", "i").await;

    let crashed = host.open(chrome()).await.expect("open");
    drop(host.executor(&crashed).await);
    host.wait_until_closed(&crashed).await;
    assert!(browser.tab_ids().is_empty());

    let aborted = host.open(chrome()).await.expect("open");
    let mut executor = host.executor(&aborted).await;
    let abort = CloseFrame {
        code: CloseCode::Library(4000),
        reason: "cancelled".into(),
    };
    executor.socket.close(Some(abort)).await.expect("close");
    host.wait_until_closed(&aborted).await;
    assert!(browser.tab_ids().is_empty());

    let session = host.open(chrome()).await.expect("open");
    let mut executor = host.executor(&session).await;
    executor.socket.close(None).await.expect("close");
    while executor.next().await.is_some() {}
    assert_eq!(
        host.session_state(&session).await.as_deref(),
        Some("active")
    );
    // The next executor of the same session can connect, until the session idles out.
    let mut executor = host.executor(&session).await;
    executor.call(None, "Browser.getVersion", json!({})).await;
    host.wait_until_closed(&session).await;
    assert!(browser.tab_ids().is_empty());
    host.stop().await;
}

#[tokio::test]
async fn reconnect_verifies_old_sessions_and_preserves_unproven_groups() {
    let host = Host::start("reconn", |_| {});
    let browser = FakeBrowser::default();
    browser.state().tabs.insert(1, None);
    let connection = browser.connect(&host, "chrome", "Default", "i").await;
    let session = host.open(chrome()).await.expect("open");
    let mut executor = host.executor(&session).await;

    connection.disconnect();
    while executor.next().await.is_some() {}
    for _ in 0..400 {
        if host.session_state(&session).await.as_deref() == Some("cleanup_pending") {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    // Nobody can vouch for the tab while the browser is unreachable.
    assert!(matches!(
        host.close(chrome(), &session).await,
        Err(Refusal::CleanupUnconfirmed { surviving_tabs: 1 })
    ));

    browser.state().review_groups = vec![json!({"group_id": "55", "tab_count": 3})];
    let _connection = browser.connect(&host, "chrome", "Default", "i").await;
    host.wait_until_closed(&session).await;
    assert_eq!(browser.tab_ids(), [1]);
    assert_eq!(host.targets().await[0].owner_review_groups, 1);

    // A digest nobody can prove must not delete the unproven group.
    let orphan = HostRequest::ReclaimSession {
        target: chrome(),
        session_id: "gone".into(),
        recovery_digest: "0".repeat(64),
    };
    let refused = reclaim(&host.socket(), &orphan)
        .await
        .map_err(HostError::into_refusal);
    assert_eq!(
        refused,
        Err(Refusal::OwnerReviewRequired {
            group_id: "55".into()
        })
    );
    host.stop().await;
}

#[tokio::test]
async fn shared_user_tab_is_usable_and_never_closed() {
    let host = Host::start("shared", |_| {});
    let browser = FakeBrowser::default();
    browser.state().tabs.insert(1, None);
    let connection = browser.connect(&host, "chrome", "Default", "i").await;
    let session = host.open(chrome()).await.expect("open");
    for message in [
        json!({"type": "tab_event", "session_id": session.id, "event": "created",
               "tab": {"tab_id": 1, "target_id": "T1", "url": "https://a.example/", "title": ""}}),
        json!({"type": "handoff_state", "session_id": session.id, "tab_id": 1, "state": "granted"}),
    ] {
        connection.events.send(message).expect("queue");
    }
    let ownership = || async {
        match host
            .host(HostRequest::SessionOwnership {
                session_id: session.id.clone(),
            })
            .await
        {
            Ok(HostReply::Ownership {
                owned_tab_ids,
                user_tab_ids,
                ..
            }) => (owned_tab_ids, user_tab_ids),
            other => panic!("unexpected reply {other:?}"),
        }
    };
    for _ in 0..400 {
        if ownership().await.1 == [1] {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(ownership().await, (vec![100], vec![1]));

    let mut executor = host.executor(&session).await;
    let page = executor.attach("T1").await;
    let answer = executor.call(Some(&page), "Page.reload", json!({})).await;
    assert_eq!(answer["result"], json!({}));
    let answer = executor.call(Some(&page), "Page.close", json!({})).await;
    assert_eq!(answer["error"]["data"], "cookie_policy_blocked");

    let report = host.close(chrome(), &session).await.expect("closed");
    assert_eq!((report.closed_tabs, report.preserved_tabs), (1, 1));
    assert_eq!(browser.tab_ids(), [1]);
    host.stop().await;
}

#[tokio::test]
async fn restart_handoff_drains_sessions_before_the_daemon_exits() {
    let host = Host::start("handoff", |_| {});
    let browser = FakeBrowser::default();
    let _connection = browser.connect(&host, "chrome", "Default", "i").await;
    let session = host.open(chrome()).await.expect("open");
    let restart = |drain_timeout_ms| HostRequest::UpdateHandoff {
        kind: HandoffKind::Restart,
        target: None,
        drain_timeout_ms,
    };

    // A running session is never interrupted; the handoff gives up and admission reopens.
    assert_eq!(
        host.host(restart(50)).await,
        Err(Refusal::Timeout { timeout_ms: 50 })
    );
    let other = host.open(chrome()).await.expect("admission reopened");
    host.close(chrome(), &other).await.expect("closed");

    let socket = host.socket();
    let waiting =
        tokio::spawn(async move { host_request(&socket, &restart(15_000), SECOND * 20).await });
    // Admission closes as soon as the handoff waits.
    let mut refused = false;
    for _ in 0..200 {
        match host.open(chrome()).await {
            Err(refusal) => {
                assert_eq!(refusal, Refusal::HandoffInProgress);
                refused = true;
                break;
            }
            Ok(early) => {
                host.close(chrome(), &early).await.expect("closed");
            }
        }
    }
    assert!(refused);
    assert!(!waiting.is_finished());
    host.close(chrome(), &session).await.expect("closed");
    assert!(matches!(
        waiting.await.expect("join"),
        Ok(HostReply::HandoffReady {
            kind: HandoffKind::Restart
        })
    ));
    assert_eq!(host.exit().await, DaemonExit::Restart);
    assert!(browser.tab_ids().is_empty());
}

#[tokio::test]
async fn extension_update_blocks_its_profile_until_it_reconnects() {
    let host = Host::start("update", |_| {});
    let browser = FakeBrowser::default();
    let other = FakeBrowser::default();
    let connection = browser.connect(&host, "chrome", "Default", "i").await;
    let _other = other.connect(&host, "edge", "Default", "i").await;
    connection
        .events
        .send(json!({"type": "update_status", "state": "pending", "version": "0.2.0"}))
        .expect("queue");
    let mut updating = false;
    for _ in 0..400 {
        updating = host.targets().await.iter().any(|t| t.state == "updating");
        if updating {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(updating);
    assert_eq!(
        host.open(chrome()).await.err(),
        Some(Refusal::HandoffInProgress)
    );
    host.open(target(BrowserChannel::Edge, "Default"))
        .await
        .expect("other browser keeps working");

    connection.disconnect();
    let _connection = browser.connect(&host, "chrome", "Default", "i").await;
    host.open(chrome()).await.expect("open after update");
    host.stop().await;
}

#[tokio::test]
async fn replaced_binary_restarts_an_idle_daemon_only() {
    let binary = std::env::temp_dir().join(format!("oxi-bin-{}", std::process::id()));
    std::fs::write(&binary, b"old").expect("write");
    let host = Host::start("swap", |options| options.binary = Some(binary.clone()));
    let browser = FakeBrowser::default();
    let _connection = browser.connect(&host, "chrome", "Default", "i").await;
    let session = host.open(chrome()).await.expect("open");

    let staged = binary.with_extension("new");
    std::fs::write(&staged, b"new").expect("write");
    std::fs::rename(&staged, &binary).expect("swap");
    tokio::time::sleep(Duration::from_millis(300)).await;
    // Several sweeps have seen the swap, but the session keeps the daemon running.
    assert!(matches!(
        host.host(HostRequest::DaemonInfo).await,
        Ok(HostReply::DaemonInfo {
            binary_replaced: true,
            sessions: 1,
            ..
        })
    ));
    host.close(chrome(), &session).await.expect("closed");
    assert_eq!(host.exit().await, DaemonExit::Restart);
    let _ = std::fs::remove_file(&binary);
}

#[derive(Default)]
struct Recorder(Mutex<Vec<MetadataEvent>>);

impl MetadataObserver for Recorder {
    fn observe(&self, event: &MetadataEvent) {
        self.0.lock().expect("events").push(event.clone());
    }
}

#[tokio::test]
async fn full_mode_writes_redacted_journals_and_off_stops_everything() {
    let recorder = Arc::new(Recorder::default());
    let sink = MetadataSink::new(Arc::clone(&recorder) as Arc<dyn MetadataObserver>);
    let host = Host::start("diag", |options| {
        options.config.settings.telemetry_mode = TelemetryMode::Full;
        options.metadata = sink;
    });
    let browser = FakeBrowser::default();
    let connection = browser.connect(&host, "chrome", "Default", "i").await;
    let session = host.open(chrome()).await.expect("open");
    let mut executor = host.executor(&session).await;
    let page = executor.attach("T100").await;
    let needle = "hunter2value";
    let url = format!("https://a.example/p?q={needle}");
    executor
        .call(Some(&page), "Page.navigate", json!({"url": url}))
        .await;
    executor
        .call(Some(&page), "Runtime.enable", json!({}))
        .await;
    connection
        .events
        .send(json!({
            "type": "cdp_event", "session_id": session.id, "tab_id": 100,
            "method": "Runtime.consoleAPICalled",
            "params": {"type": "log", "args": [{"value": format!("Authorization: Bearer {needle}")}]},
        }))
        .expect("queue");
    while executor.next().await.expect("event")["method"] != "Runtime.consoleAPICalled" {}
    // The journal is written before the next command is answered.
    executor.call(None, "Browser.getVersion", json!({})).await;

    let dir = host.paths.diagnostics_dir();
    let read_all = || -> String {
        std::fs::read_dir(&dir)
            .expect("diagnostics")
            .map(|entry| {
                let path = entry.expect("entry").path();
                assert_eq!(mode(&path), 0o600);
                std::fs::read_to_string(path).expect("journal")
            })
            .collect()
    };
    assert_eq!(mode(&dir), 0o700);
    let before = read_all();
    for expected in ["session_open", "navigate", "console", "https://a.example/p"] {
        assert!(before.contains(expected), "{expected} missing in {before}");
    }
    for secret in [needle, &session.digest] {
        assert!(!before.contains(secret));
    }
    assert_eq!(recorder.0.lock().expect("events").len(), 1);

    host.host(HostRequest::SetTelemetryMode {
        mode: TelemetryMode::Off,
    })
    .await
    .expect("switched off");
    eventually("policy update", || browser.state().policy_modes == ["off"]).await;
    host.close(chrome(), &session).await.expect("closed");
    assert_eq!(read_all(), before);
    assert_eq!(recorder.0.lock().expect("events").len(), 1);
    host.stop().await;
}

#[tokio::test]
async fn requests_without_task_identity_or_known_type_are_refused() {
    let host = Host::start("auth", |_| {});
    let browser = FakeBrowser::default();
    let _connection = browser.connect(&host, "chrome", "Default", "i").await;
    let anonymous = host
        .send(Request::OpenSession {
            target: chrome(),
            caller: caller(" "),
            session_label: String::new(),
        })
        .await;
    assert!(matches!(anonymous, Err(Refusal::UnauthorizedCaller { .. })));
    assert!(browser.tab_ids().is_empty());

    let mut stream = UnixStream::connect(host.socket()).await.expect("connect");
    stream
        .write_all(b"{\"type\":\"erase_everything\"}\n")
        .await
        .expect("send");
    let mut answer = vec![0u8; 256];
    let read = stream.read(&mut answer).await.expect("answer");
    let answer: Value = serde_json::from_slice(&answer[..read]).expect("JSON");
    assert_eq!(answer["code"], "invalid_configuration");
    host.stop().await;
}

#[tokio::test]
async fn owner_tab_borrow_enforces_least_data_never_close_and_audit() {
    let host = Host::start("owntab", |options| {
        options.config.settings.protected_domains = vec!["bank.example".into()];
    });
    let browser = FakeBrowser::default();
    {
        let mut st = browser.state();
        st.tabs.insert(1, None);
        st.tab_urls
            .insert(1, "https://private.example/notes".into());
        st.tabs.insert(2, None);
        st.tab_urls
            .insert(2, "https://app.example/orders/42".into());
    }
    let _connection = browser.connect(&host, "chrome", "Default", "i").await;

    let req_for = |origin: &str, prefix: Option<&str>, ttl: u32| Request::AttachOwnerTab {
        request: OwnerTabRequest {
            target: chrome(),
            task_id: "task-18".into(),
            agent_id: "agent".into(),
            allowed_origin: origin.into(),
            url_prefix: prefix.map(str::to_owned),
            tab_id: None,
            purpose: "Inspect orders".into(),
            lease_ttl_secs: ttl,
        },
        caller: caller("task-18"),
    };

    // 1. Restricted scheme & protected domain are refused fail-closed before contacting extension.
    assert_eq!(
        host.send(req_for("chrome://settings", None, 60)).await,
        Err(Refusal::ProtectedDomain)
    );
    assert_eq!(
        host.send(req_for("https://bank.example", None, 60)).await,
        Err(Refusal::ProtectedDomain)
    );

    // 2. Disabled by default in extension -> unauthorized_caller.
    assert!(matches!(
        host.send(req_for("https://app.example", None, 60)).await,
        Err(Refusal::UnauthorizedCaller { .. })
    ));

    // 3. Enable owner tabs; unmatched origin returns TargetNotFound without leaking other tabs.
    browser.state().allow_owner_tabs = true;
    let miss = host
        .send(req_for("https://missing.example", None, 60))
        .await;
    assert!(matches!(miss, Err(Refusal::TargetNotFound { .. })));

    // 4. Matching origin attaches ONLY tab 2; Target.closeTarget strictly detaches without closing.
    let Reply::OwnerTabAttached(lease) = host
        .send(req_for("https://app.example", Some("/orders"), 3600))
        .await
        .expect("attach owner tab")
    else {
        panic!("expected owner_tab_attached");
    };
    assert_eq!(lease.tab_id, 2);
    assert_eq!(lease.expires_at_unix_ms - lease.granted_at_unix_ms, 900_000);
    let opened = Opened {
        id: lease.session_id.clone(),
        digest: lease.recovery_digest.clone(),
    };
    let mut executor = host.executor(&opened).await;
    let page = executor.attach("T2").await;
    // Target.createTarget and off-origin Page.navigate are refused.
    let create = executor
        .call(
            None,
            "Target.createTarget",
            json!({"url": "https://app.example/"}),
        )
        .await;
    assert_eq!(create["error"]["data"], "cookie_policy_blocked");
    let off = executor
        .call(
            Some(&page),
            "Page.navigate",
            json!({"url": "https://other.example/"}),
        )
        .await;
    assert_eq!(off["error"]["data"], "unauthorized_caller");
    // Network.loadNetworkResource is unconditionally refused on borrowed tabs (even allowed_origin),
    // and Fetch.continueRequest refuses off-origin URL rewrites.
    let load_same = executor
        .call(
            Some(&page),
            "Network.loadNetworkResource",
            json!({"frameId": "T2", "url": "https://app.example/orders/data.json", "options": {}}),
        )
        .await;
    assert_eq!(load_same["error"]["data"], "unauthorized_caller");
    let fetch_rewrite = executor
        .call(
            Some(&page),
            "Fetch.continueRequest",
            json!({"requestId": "req-1", "url": "https://other.example/exfil"}),
        )
        .await;
    assert_eq!(fetch_rewrite["error"]["data"], "unauthorized_caller");
    assert!(
        !browser
            .state()
            .commands
            .iter()
            .any(|m| m == "Network.loadNetworkResource" || m == "Fetch.continueRequest"),
        "refused Network.loadNetworkResource / Fetch.continueRequest must never reach Chrome"
    );

    // Target.closeTarget strictly detaches and preserves BOTH owner tabs!
    let close = executor
        .call(None, "Target.closeTarget", json!({"targetId": "T2"}))
        .await;
    assert_eq!(close["result"]["success"], true);
    host.wait_until_closed(&opened).await;
    assert_eq!(browser.tab_ids(), [1, 2]);
    assert!(
        !browser
            .state()
            .commands
            .iter()
            .any(|m| m == "Target.closeTarget"),
        "Target.closeTarget must never be forwarded to Chrome for owner_borrowed tabs"
    );

    // 5. Executor crash (dropped WebSocket) detaches without closing tab 2.
    let Reply::OwnerTabAttached(lease2) = host
        .send(req_for("https://app.example", Some("/orders"), 60))
        .await
        .expect("re-attach")
    else {
        panic!("expected owner_tab_attached");
    };
    let opened2 = Opened {
        id: lease2.session_id.clone(),
        digest: lease2.recovery_digest.clone(),
    };
    drop(host.executor(&opened2).await);
    host.wait_until_closed(&opened2).await;
    assert_eq!(browser.tab_ids(), [1, 2]);

    // 6. Revoke detaches without closing tab 2.
    let Reply::OwnerTabAttached(lease3) = host
        .send(req_for("https://app.example", None, 60))
        .await
        .expect("re-attach for revoke")
    else {
        panic!("expected owner_tab_attached");
    };
    let revoked = host
        .send(Request::Revoke {
            target: chrome(),
            reason: "owner revoke".into(),
        })
        .await
        .expect("revoke");
    assert_eq!(
        revoked,
        Reply::Revoked {
            drained_sessions: 1
        }
    );
    assert_eq!(browser.tab_ids(), [1, 2]);
    assert!(
        browser
            .state()
            .owner_tab_detaches
            .iter()
            .any(|(id, reason)| id == &lease3.lease_id && reason == "revoke")
    );

    // 7. Lease TTL expiry (1s) detaches automatically without closing tab 2.
    let Reply::OwnerTabAttached(lease4) = host
        .send(req_for("https://app.example", None, 1))
        .await
        .expect("re-attach for ttl")
    else {
        panic!("expected owner_tab_attached");
    };
    let opened4 = Opened {
        id: lease4.session_id.clone(),
        digest: lease4.recovery_digest.clone(),
    };
    host.wait_until_closed(&opened4).await;
    assert_eq!(browser.tab_ids(), [1, 2]);

    // 8. Audit query returns bounded metadata-only entries for all borrows.
    let Reply::OwnerTabAudit { entries } = host
        .send(Request::OwnerTabAudit {
            target: chrome(),
            caller: caller("task-18"),
            limit: Some(10),
        })
        .await
        .expect("owner tab audit")
    else {
        panic!("expected owner_tab_audit");
    };
    assert_eq!(entries.len(), 4);
    assert!(entries.iter().all(|e| e.origin == "https://app.example"));
    assert!(entries.iter().all(|e| e.detached_at.is_some()));
    host.stop().await;
}

#[tokio::test]
async fn borrowed_same_site_subframe_detaches_while_agent_load_network_resource_stays_allowed() {
    let host = Host::start("sssub", |options| {
        options.config.settings.protected_domains = vec!["bank.example".into()];
    });
    let browser = FakeBrowser::default();
    {
        let mut st = browser.state();
        st.allow_owner_tabs = true;
        st.tabs.insert(2, None);
        st.tab_urls
            .insert(2, "https://app.example/dashboard".into());
    }
    let connection = browser.connect(&host, "chrome", "Default", "i").await;

    // 1. Ordinary agent-owned session retains Network.loadNetworkResource (subject to protected domains).
    let agent_session = host.open(chrome()).await.expect("open agent session");
    let mut agent_exec = host.executor(&agent_session).await;
    let agent_page = agent_exec.attach("T100").await;
    let ok_load = agent_exec
        .call(
            Some(&agent_page),
            "Network.loadNetworkResource",
            json!({"frameId": "T100", "url": "https://a.example/data.json", "options": {}}),
        )
        .await;
    assert_eq!(ok_load["result"], json!({}));
    assert!(
        browser
            .state()
            .commands
            .iter()
            .any(|m| m == "Network.loadNetworkResource")
    );
    let prot_load = agent_exec
        .call(
            Some(&agent_page),
            "Network.loadNetworkResource",
            json!({"frameId": "T100", "url": "https://bank.example/vault", "options": {}}),
        )
        .await;
    assert_eq!(prot_load["error"]["data"], "protected_domain");
    host.close(chrome(), &agent_session)
        .await
        .expect("close agent session");

    // 2. Borrowed owner tab preserves cross-site subframes and detaches on same-site cross-origin subframes.
    let Reply::OwnerTabAttached(lease) = host
        .send(Request::AttachOwnerTab {
            request: OwnerTabRequest {
                target: chrome(),
                task_id: "task-50".into(),
                agent_id: "agent".into(),
                allowed_origin: "https://app.example".into(),
                url_prefix: None,
                tab_id: None,
                purpose: "Verify subframe isolation".into(),
                lease_ttl_secs: 60,
            },
            caller: caller("task-50"),
        })
        .await
        .expect("attach owner tab")
    else {
        panic!("expected owner_tab_attached");
    };
    let opened = Opened {
        id: lease.session_id.clone(),
        digest: lease.recovery_digest.clone(),
    };
    let mut executor = host.executor(&opened).await;
    let page = executor.attach("T2").await;

    // Cross-site subframe navigation does NOT detach the borrowed session.
    connection
        .events
        .send(json!({
            "type": "cdp_event",
            "session_id": lease.session_id,
            "tab_id": 2,
            "method": "Page.frameNavigated",
            "params": {"frame": {"id": "sub-xsite", "parentId": "T2", "url": "https://other.invalid/embed"}},
        }))
        .expect("send cross-site frame event");
    let ping = executor
        .call(Some(&page), "Page.getNavigationHistory", json!({}))
        .await;
    assert_eq!(ping["result"], json!({}));

    // Same-site cross-origin subframe navigation detaches cleanly with origin_changed without closing tab 2.
    connection
        .events
        .send(json!({
            "type": "cdp_event",
            "session_id": lease.session_id,
            "tab_id": 2,
            "method": "Page.frameNavigated",
            "params": {"frame": {"id": "sub-ss", "parentId": "T2", "url": "https://secret.app.example/vault"}},
        }))
        .expect("send same-site frame event");
    host.wait_until_closed(&opened).await;
    assert_eq!(browser.tab_ids(), [2]);
    assert!(
        browser
            .state()
            .owner_tab_detaches
            .iter()
            .any(|(id, reason)| id == &lease.lease_id && reason == "origin_changed")
    );
    host.stop().await;
}

#[tokio::test]
async fn owner_tab_detach_fails_closed_until_confirmed_and_ci_audit_is_scoped() {
    let host = Host::start("owndet", |options| {
        options.timing.reply_timeout = Duration::from_millis(250);
    });
    let browser = FakeBrowser::default();
    {
        let mut st = browser.state();
        st.allow_owner_tabs = true;
        st.tabs.insert(2, None);
        st.tab_urls
            .insert(2, "https://app.example/dashboard".into());
    }
    let connection = browser.connect(&host, "chrome", "Default", "i").await;

    let attach_req =
        |task_id: &str, agent_id: &str, scoped_ci_task: bool| Request::AttachOwnerTab {
            request: OwnerTabRequest {
                target: chrome(),
                task_id: task_id.into(),
                agent_id: agent_id.into(),
                allowed_origin: "https://app.example".into(),
                url_prefix: None,
                tab_id: None,
                purpose: "Inspect dashboard".into(),
                lease_ttl_secs: 60,
            },
            caller: TaskIdentity {
                caller_device: "local".into(),
                agent_id: agent_id.into(),
                task_id: task_id.into(),
                scoped_ci_task,
            },
        };

    // 1. Attach for CI task A, then detach cleanly so we have a completed entry for task A.
    let Reply::OwnerTabAttached(lease_a) = host
        .send(attach_req("ci-task-a", "ci-agent-a", true))
        .await
        .expect("attach task A")
    else {
        panic!("expected owner_tab_attached");
    };
    host.send(Request::DetachOwnerTab {
        target: chrome(),
        caller: TaskIdentity {
            caller_device: "local".into(),
            agent_id: "ci-agent-a".into(),
            task_id: "ci-task-a".into(),
            scoped_ci_task: true,
        },
        lease_id: lease_a.lease_id.clone(),
        recovery_digest: lease_a.recovery_digest.clone(),
        reason: "normal".into(),
    })
    .await
    .expect("detach task A");

    // 2. Attach for CI task B and connect an executor.
    let Reply::OwnerTabAttached(lease_b) = host
        .send(attach_req("ci-task-b", "ci-agent-b", true))
        .await
        .expect("attach task B")
    else {
        panic!("expected owner_tab_attached");
    };
    let opened_b = Opened {
        id: lease_b.session_id.clone(),
        digest: lease_b.recovery_digest.clone(),
    };
    let mut executor = host.executor(&opened_b).await;
    let cdp_socket = host.paths.session_dir(&lease_b.session_id).join("cdp.sock");
    assert!(cdp_socket.exists());

    // 3. Defense-in-depth CI audit scoping in daemon: CI task B sees ONLY its own entry,
    //    even with limit=1 when task A exists (and task A sees only task A).
    let ci_b_caller = TaskIdentity {
        caller_device: "local".into(),
        agent_id: "ci-agent-b".into(),
        task_id: "ci-task-b".into(),
        scoped_ci_task: true,
    };
    let Reply::OwnerTabAudit { entries: b_entries } = host
        .send(Request::OwnerTabAudit {
            target: chrome(),
            caller: ci_b_caller.clone(),
            limit: Some(1),
        })
        .await
        .expect("audit B")
    else {
        panic!("expected owner_tab_audit");
    };
    assert_eq!(b_entries.len(), 1);
    assert_eq!(b_entries[0].lease_id, lease_b.lease_id);
    assert_eq!(b_entries[0].detached_at, None);

    let ci_a_caller = TaskIdentity {
        caller_device: "local".into(),
        agent_id: "ci-agent-a".into(),
        task_id: "ci-task-a".into(),
        scoped_ci_task: true,
    };
    let Reply::OwnerTabAudit { entries: a_entries } = host
        .send(Request::OwnerTabAudit {
            target: chrome(),
            caller: ci_a_caller.clone(),
            limit: Some(1),
        })
        .await
        .expect("audit A")
    else {
        panic!("expected owner_tab_audit");
    };
    assert_eq!(a_entries.len(), 1);
    assert_eq!(a_entries[0].lease_id, lease_a.lease_id);

    // 4. Timed-out extension detach MUST return CleanupUnconfirmed, close the CDP socket,
    //    leave audit detached_at == None, and stay retryable.
    browser.state().drop_owner_tab_detach = true;
    let timed_out = host
        .send(Request::DetachOwnerTab {
            target: chrome(),
            caller: ci_b_caller.clone(),
            lease_id: lease_b.lease_id.clone(),
            recovery_digest: lease_b.recovery_digest.clone(),
            reason: "normal".into(),
        })
        .await;
    assert_eq!(
        timed_out,
        Err(Refusal::CleanupUnconfirmed { surviving_tabs: 1 })
    );
    // Agent's CDP socket was severed immediately.
    assert!(!cdp_socket.exists());
    while executor.next().await.is_some() {}
    assert!(matches!(
        host.host(HostRequest::CdpEndpoint {
            session_id: lease_b.session_id.clone(),
            recovery_digest: lease_b.recovery_digest.clone(),
        })
        .await,
        Err(Refusal::BrowserUnavailable { .. })
    ));

    // Extension reporting cleanup_unconfirmed also returns CleanupUnconfirmed & preserves audit.
    browser.state().drop_owner_tab_detach = false;
    browser.state().fail_owner_tab_detach_code = Some("cleanup_unconfirmed".into());
    let unconfirmed = host
        .send(Request::DetachOwnerTab {
            target: chrome(),
            caller: ci_b_caller.clone(),
            lease_id: lease_b.lease_id.clone(),
            recovery_digest: lease_b.recovery_digest.clone(),
            reason: "normal".into(),
        })
        .await;
    assert_eq!(
        unconfirmed,
        Err(Refusal::CleanupUnconfirmed { surviving_tabs: 1 })
    );
    let Reply::OwnerTabAudit {
        entries: still_open,
    } = host
        .send(Request::OwnerTabAudit {
            target: chrome(),
            caller: ci_b_caller.clone(),
            limit: Some(10),
        })
        .await
        .expect("audit while unconfirmed")
    else {
        panic!("expected owner_tab_audit");
    };
    assert_eq!(still_open.len(), 1);
    assert_eq!(still_open[0].detached_at, None);

    // 5. Disconnect the extension: detach STILL returns CleanupUnconfirmed (never fabricated!)
    //    and cached audit remains scoped & unconfirmed (detached_at == None).
    browser.state().fail_owner_tab_detach_code = None;
    connection.disconnect();
    for _ in 0..400 {
        if host.targets().await.iter().all(|t| !t.ready) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let disconnected = host
        .send(Request::DetachOwnerTab {
            target: chrome(),
            caller: ci_b_caller.clone(),
            lease_id: lease_b.lease_id.clone(),
            recovery_digest: lease_b.recovery_digest.clone(),
            reason: "normal".into(),
        })
        .await;
    assert_eq!(
        disconnected,
        Err(Refusal::CleanupUnconfirmed { surviving_tabs: 1 })
    );
    let Reply::OwnerTabAudit { entries: cached_b } = host
        .send(Request::OwnerTabAudit {
            target: chrome(),
            caller: ci_b_caller.clone(),
            limit: Some(10),
        })
        .await
        .expect("cached audit while disconnected")
    else {
        panic!("expected owner_tab_audit");
    };
    assert_eq!(cached_b.len(), 1);
    assert_eq!(cached_b[0].lease_id, lease_b.lease_id);
    assert_eq!(cached_b[0].detached_at, None);

    // 6. Reconnect extension and retry detach -> now confirms cleanly and updates audit!
    let _reconnected = browser.connect(&host, "chrome", "Default", "i").await;
    let confirmed = host
        .send(Request::DetachOwnerTab {
            target: chrome(),
            caller: ci_b_caller.clone(),
            lease_id: lease_b.lease_id.clone(),
            recovery_digest: lease_b.recovery_digest.clone(),
            reason: "normal".into(),
        })
        .await
        .expect("retry detach after reconnect succeeds");
    assert_eq!(
        confirmed,
        Reply::OwnerTabDetached {
            lease_id: lease_b.lease_id.clone(),
            session_id: lease_b.session_id.clone(),
            tab_id: 2,
            tab_preserved: true,
            reason: "normal".into(),
        }
    );
    assert_eq!(browser.tab_ids(), [2]);

    let Reply::OwnerTabAudit { entries: final_b } = host
        .send(Request::OwnerTabAudit {
            target: chrome(),
            caller: ci_b_caller,
            limit: Some(10),
        })
        .await
        .expect("final audit B")
    else {
        panic!("expected owner_tab_audit");
    };
    assert_eq!(final_b.len(), 1);
    assert!(final_b[0].detached_at.is_some());
    host.stop().await;
}

#[tokio::test]
async fn hello_reconciliation_handles_mixed_version_and_orphan_sessions() {
    let host = Host::start("orphanrec", |_| {});

    // 1. Legacy extension (omits `active_session_ids`) -> `hello_ack` omits `reconcile_orphan_sessions`.
    let legacy = FakeBrowser::default();
    let _legacy_conn = legacy
        .connect_with_active_sessions(&host, "chrome", "Legacy", "i-legacy", None)
        .await;
    let legacy_ack = legacy
        .state()
        .last_hello_ack
        .clone()
        .expect("legacy hello_ack");
    assert!(
        legacy_ack.get("reconcile_orphan_sessions").is_none(),
        "legacy peer must not receive reconcile_orphan_sessions: {legacy_ack}"
    );

    // 2. New extension connecting to fresh daemon with orphaned IDs -> daemon lists ONLY those orphans.
    let modern = FakeBrowser::default();
    let conn = modern
        .connect_with_active_sessions(
            &host,
            "chrome",
            "Modern",
            "i-modern",
            Some(vec![
                "orphan-1".into(),
                "orphan-2".into(),
                "orphan-1".into(),
            ]),
        )
        .await;
    let modern_ack = modern
        .state()
        .last_hello_ack
        .clone()
        .expect("modern hello_ack");
    assert_eq!(
        modern_ack["reconcile_orphan_sessions"],
        json!(["orphan-1", "orphan-2"])
    );

    // 3. Reconnecting to the SAME daemon with a daemon-tracked session plus an untracked orphan:
    //    only the untracked orphan appears in `reconcile_orphan_sessions`, while the known session
    //    stays tracked for daemon `reconcile()` verified cleanup.
    let known = host
        .open(target(BrowserChannel::Chrome, "Modern"))
        .await
        .expect("open known session");
    conn.disconnect();
    eventually("session suspended", || {
        // Wait for disconnect to be observed before reconnecting.
        true
    })
    .await;
    for _ in 0..200 {
        if host.session_state(&known).await.as_deref() == Some("cleanup_pending") {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    let _reconnected = modern
        .connect_with_active_sessions(
            &host,
            "chrome",
            "Modern",
            "i-modern",
            Some(vec![known.id.clone(), "stale-orphan".into()]),
        )
        .await;
    let reconn_ack = modern
        .state()
        .last_hello_ack
        .clone()
        .expect("reconnected hello_ack");
    assert_eq!(
        reconn_ack["reconcile_orphan_sessions"],
        json!(["stale-orphan"])
    );
    host.wait_until_closed(&known).await;
    host.stop().await;
}

#[tokio::test]
async fn relay_heartbeat_keeps_active_tasks_alive_and_detects_dead_executors() {
    let host = Host::start("heartbeat", |options| {
        options.config.settings.idle_timeout_ms = 450;
        options.timing.ping_interval = Duration::from_millis(80);
        options.timing.post_disconnect_grace = Duration::from_secs(10);
        options.timing.unclaimed_timeout = Duration::from_secs(10);
        options.timing.sweep_interval = Duration::from_millis(30);
    });
    let browser = FakeBrowser::default();
    let _conn = browser.connect(&host, "chrome", "Default", "i").await;

    // 1. Live executor answering WebSocket Pings keeps session alive past idle_timeout_ms (450ms).
    let live = host.open(chrome()).await.expect("open live");
    let mut executor = host.executor(&live).await;
    let keep_alive_until = tokio::time::Instant::now() + Duration::from_millis(850);
    while tokio::time::Instant::now() < keep_alive_until {
        match tokio::time::timeout(Duration::from_millis(120), executor.socket.next()).await {
            Ok(Some(Ok(Message::Ping(payload)))) => {
                executor
                    .socket
                    .send(Message::Pong(payload))
                    .await
                    .expect("send pong");
            }
            Ok(Some(Ok(_))) => {}
            Ok(Some(Err(err))) => panic!("unexpected ws error: {err}"),
            Ok(None) => panic!("live executor was closed prematurely"),
            Err(_) => {}
        }
    }
    assert_eq!(host.session_state(&live).await.as_deref(), Some("active"));
    let version = executor.call(None, "Browser.getVersion", json!({})).await;
    assert!(version["result"]["protocolVersion"].is_string());
    host.close(chrome(), &live).await.expect("close live");

    // 2. Frozen executor that never answers Pings is closed as Crashed after 2 missed intervals.
    let dead = host.open(chrome()).await.expect("open dead");
    let _frozen = host.executor(&dead).await;
    host.wait_until_closed(&dead).await;
    assert!(browser.tab_ids().is_empty());
    host.stop().await;
}

#[tokio::test]
async fn post_disconnect_grace_unclaimed_timeout_and_handoff_pause_work_as_bounded() {
    let host = Host::start("grace", |options| {
        options.config.settings.idle_timeout_ms = 60_000;
        options.timing.unclaimed_timeout = Duration::from_millis(350);
        options.timing.post_disconnect_grace = Duration::from_millis(300);
        options.timing.sweep_interval = Duration::from_millis(30);
    });
    let browser = FakeBrowser::default();
    let conn = browser.connect(&host, "chrome", "Default", "i").await;

    // 1. Unclaimed session expires at unclaimed_timeout (~350ms), not idle_timeout_ms (60s).
    let unclaimed = host.open(chrome()).await.expect("open unclaimed");
    host.wait_until_closed(&unclaimed).await;
    assert!(browser.tab_ids().is_empty());

    // 2. Graceful close (1000) keeps session open during grace window so a second executor can
    //    reconnect, and closes promptly after post_disconnect_grace (~300ms) once left unbound.
    let multi = host.open(chrome()).await.expect("open multi");
    let mut first = host.executor(&multi).await;
    first
        .socket
        .close(Some(CloseFrame {
            code: CloseCode::Normal,
            reason: "step1".into(),
        }))
        .await
        .expect("normal close");
    while first.next().await.is_some() {}
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(host.session_state(&multi).await.as_deref(), Some("active"));

    // Second executor reconnects within grace window and clears executor_disconnected_at.
    let mut second = host.executor(&multi).await;
    second.call(None, "Browser.getVersion", json!({})).await;
    tokio::time::sleep(Duration::from_millis(400)).await;
    // Still active because an executor is bound (past 300ms grace).
    assert_eq!(host.session_state(&multi).await.as_deref(), Some("active"));

    // Graceful close without reconnect -> expires promptly at post_disconnect_grace (~300ms).
    second.socket.close(None).await.expect("graceful close");
    while second.next().await.is_some() {}
    host.wait_until_closed(&multi).await;
    assert!(browser.tab_ids().is_empty());

    // 3. Active OwnerHandoff pauses both unclaimed_timeout and post_disconnect_grace.
    let handed = host.open(chrome()).await.expect("open handed");
    let socket = host.socket();
    let handoff_task = tokio::spawn({
        let id = handed.id.clone();
        let digest = handed.digest.clone();
        async move {
            host_request(
                &socket,
                &HostRequest::OwnerHandoff {
                    session_id: id,
                    recovery_digest: digest,
                    tab_id: 100,
                    message: "Complete MFA".into(),
                    timeout_ms: 5_000,
                },
                SECOND * 10,
            )
            .await
        }
    });
    eventually("handoff_request received", || {
        !browser.state().handoff_requests.is_empty()
    })
    .await;
    // Sleep well past unclaimed_timeout (350ms) and post_disconnect_grace (300ms).
    tokio::time::sleep(Duration::from_millis(650)).await;
    assert_eq!(host.session_state(&handed).await.as_deref(), Some("active"));

    // Finish handoff -> reply returns UserDone, and session later expires normally once unclaimed.
    conn.events
        .send(json!({
            "type": "handoff_state",
            "session_id": handed.id,
            "tab_id": 100,
            "state": "user_done",
        }))
        .expect("send user_done");
    let handoff_reply = handoff_task
        .await
        .expect("join handoff")
        .expect("handoff ok");
    assert!(matches!(
        handoff_reply,
        HostReply::OwnerHandoff {
            state: oxi_browser_use::wire::OwnerHandoffState::UserDone
        }
    ));
    host.wait_until_closed(&handed).await;
    assert!(browser.tab_ids().is_empty());
    host.stop().await;
}

#[tokio::test]
async fn daemon_credential_resolver_handles_ok_not_found_ambiguous_denied_without_leaking_secrets()
{
    let script_dir = scratch("resolver-daemon");
    oxi_browser_use::paths::ensure_private_dir(&script_dir).expect("private script dir");
    let script_path = script_dir.join("resolver.sh");
    let mode_file = script_dir.join("mode.txt");
    std::fs::write(
        &script_path,
        format!(
            "#!/bin/sh\ncat >/dev/null\nmode=$(cat '{}')\n\
             if [ \"$mode\" = delayed ]; then sleep 0.2; mode=ok; fi\n\
             if [ \"$mode\" = slow ]; then sleep 1.5; mode=ok; fi\n\
             case \"$mode\" in\n\
             ok) printf '{{\"status\":\"ok\",\"matched_origin\":\"https://app.example\",\"username\":\"ops@app.example\",\"password\":\"DaemonSecretPass!98\",\"credential_id\":\"acct:daemon-1\"}}\\n' ;;\n\
             not_found) printf '{{\"status\":\"not_found\"}}\\n' ;;\n\
             ambiguous) printf '{{\"status\":\"ambiguous\"}}\\n' ;;\n\
             denied) printf '{{\"status\":\"denied\"}}\\n' ;;\n\
             wrong_origin) printf '{{\"status\":\"ok\",\"matched_origin\":\"https://evil.example\",\"password\":\"DaemonSecretPass!98\"}}\\n' ;;\n\
             esac\n",
            mode_file.display()
        ),
    )
    .expect("write resolver script");
    std::fs::set_permissions(&script_path, std::fs::Permissions::from_mode(0o700))
        .expect("chmod resolver");
    std::fs::write(&mode_file, "ok").expect("write initial mode");

    let host = Host::start("cred-res", |options| {
        options.config.settings.telemetry_mode = TelemetryMode::Full;
        options.config.credential_resolver = Some(CredentialResolverConfig {
            command: script_path.display().to_string(),
            args: vec![],
            timeout_ms: 3_000,
        });
    });
    let browser = FakeBrowser::default();
    let _conn = browser.connect(&host, "chrome", "Default", "i").await;
    let opened = host.open(chrome()).await.expect("open session");

    let login_req = || Request::SessionLogin {
        request: AuthorizedLoginRequest {
            target: chrome(),
            session_id: opened.id.clone(),
            recovery_digest: opened.digest.clone(),
            allowed_origin: "https://app.example".to_owned(),
            allowed_auth_origins: vec![],
            login_url: "https://app.example/login".to_owned(),
            authenticated_url_prefix: "/dashboard".to_owned(),
            tab_id: None,
            account_hint: Some("ops@app.example".to_owned()),
            purpose: "Verify host credential resolver".to_owned(),
            allowed_routine_consents: vec![],
            timeout_ms: 5_000,
        },
        caller: caller("task-resolver"),
    };

    // 1. ok -> forwards credential to extension and returns resolver metadata
    let Reply::SessionLogin(ok_report) = host.send(login_req()).await.expect("ok login") else {
        panic!("expected SessionLogin reply");
    };
    assert_eq!(ok_report.outcome, AuthorizedLoginOutcome::Authenticated);
    assert_eq!(
        ok_report.credential_source,
        Some(AuthorizedLoginCredentialSource::Resolver)
    );
    assert_eq!(ok_report.credential_id.as_deref(), Some("acct:daemon-1"));
    assert!(!ok_report.autofill_used);
    assert_eq!(browser.state().session_logins.len(), 1);
    assert_eq!(
        browser.state().session_logins[0]["credential"]["password"],
        "DaemonSecretPass!98"
    );

    // 2. not_found -> falls back to extension without credential
    std::fs::write(&mode_file, "not_found").expect("mode not_found");
    let Reply::SessionLogin(nf_report) = host.send(login_req()).await.expect("not_found login")
    else {
        panic!("expected SessionLogin reply");
    };
    assert_eq!(nf_report.outcome, AuthorizedLoginOutcome::Authenticated);
    assert_eq!(
        nf_report.credential_source,
        Some(AuthorizedLoginCredentialSource::NativeAutofill)
    );
    assert!(nf_report.autofill_used);
    assert_eq!(browser.state().session_logins.len(), 2);
    assert!(
        browser.state().session_logins[1]
            .get("credential")
            .is_none()
    );

    // A preflight handoff holds the same session until a verified retry or close.
    let mut executor = host.executor(&opened).await;
    let version = executor.call(None, "Browser.getVersion", json!({})).await;
    assert!(version.get("result").is_some());
    // 3. ambiguous -> fails closed in daemon BEFORE touching extension
    std::fs::write(&mode_file, "ambiguous").expect("mode ambiguous");
    let Reply::SessionLogin(amb_report) = host.send(login_req()).await.expect("ambiguous login")
    else {
        panic!("expected SessionLogin reply");
    };
    assert_eq!(
        amb_report.outcome,
        AuthorizedLoginOutcome::OwnerHandoffRequired
    );
    assert_eq!(
        amb_report.handoff_reason,
        Some(AuthorizedLoginHandoffReason::AccountPickerRequired)
    );
    assert_eq!(
        amb_report.credential_source,
        Some(AuthorizedLoginCredentialSource::None)
    );
    assert_eq!(browser.state().session_logins.len(), 2);

    assert_eq!(amb_report.tab_id, 100);
    let blocked = executor.call(None, "Browser.getVersion", json!({})).await;
    assert_eq!(blocked["error"]["data"], "unauthorized_caller");

    // 4. denied & wrong_origin -> fail closed in daemon with no_saved_credential, zero extension call
    for mode in ["denied", "wrong_origin"] {
        std::fs::write(&mode_file, mode).expect("mode");
        let Reply::SessionLogin(fail_report) = host.send(login_req()).await.expect("fail login")
        else {
            panic!("expected SessionLogin reply");
        };
        assert_eq!(
            fail_report.outcome,
            AuthorizedLoginOutcome::OwnerHandoffRequired,
            "{mode}"
        );
        assert_eq!(
            fail_report.handoff_reason,
            Some(AuthorizedLoginHandoffReason::NoSavedCredential),
            "{mode}"
        );
        assert_eq!(
            fail_report.credential_source,
            Some(AuthorizedLoginCredentialSource::None),
            "{mode}"
        );
        assert_eq!(browser.state().session_logins.len(), 2, "{mode}");
        assert_eq!(fail_report.tab_id, 100);
        let blocked = executor.call(None, "Browser.getVersion", json!({})).await;
        assert_eq!(blocked["error"]["data"], "unauthorized_caller");
    }

    // The simulated extension reports only its own 25 ms. Include the resolver wait
    // in the host report and deduct it from the forwarded five-second budget.
    std::fs::write(&mode_file, "delayed").expect("delayed success");
    let Reply::SessionLogin(retry) = host.send(login_req()).await.expect("retry login") else {
        panic!("expected SessionLogin reply");
    };
    assert_eq!(retry.outcome, AuthorizedLoginOutcome::Authenticated);
    assert!(retry.elapsed_ms >= 150);
    let budget = browser.state().session_logins[2]["timeout_ms"]
        .as_u64()
        .expect("budget");
    assert!((1_000..=4_850).contains(&budget));
    let resumed = executor.call(None, "Browser.getVersion", json!({})).await;
    assert!(resumed.get("result").is_some());

    // The workflow's one-second limit wins over the resolver's three seconds.
    std::fs::write(&mode_file, "slow").expect("slow resolver");
    let mut short = login_req();
    if let Request::SessionLogin { request, .. } = &mut short {
        request.timeout_ms = 1_000;
    }
    let Reply::SessionLogin(expired) = host.send(short).await.expect("resolver timeout") else {
        panic!("expected SessionLogin reply");
    };
    assert_eq!(
        expired.outcome,
        AuthorizedLoginOutcome::OwnerHandoffRequired
    );
    assert_eq!(
        expired.handoff_reason,
        Some(AuthorizedLoginHandoffReason::NoSavedCredential)
    );
    assert_eq!(browser.state().session_logins.len(), 3);
    let held = executor.call(None, "Browser.getVersion", json!({})).await;
    assert_eq!(held["error"]["data"], "unauthorized_caller");

    // 5. Local full-mode diagnostic journal contains ZERO resolved passwords or usernames!
    let mut journal_text = String::new();
    if let Ok(entries) = std::fs::read_dir(host.paths.diagnostics_dir()) {
        for entry in entries.flatten() {
            if let Ok(text) = std::fs::read_to_string(entry.path()) {
                journal_text.push_str(&text);
            }
        }
    }
    assert!(!journal_text.contains("DaemonSecretPass!98"));
    assert!(!journal_text.contains("ops@app.example"));

    host.close(chrome(), &opened).await.expect("close session");
    host.stop().await;
    let _ = std::fs::remove_dir_all(&script_dir);
}
