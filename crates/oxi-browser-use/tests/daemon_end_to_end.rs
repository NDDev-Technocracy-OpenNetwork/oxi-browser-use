//! Daemon tests against simulated browsers that connect through the real Native Messaging bridge.

use std::collections::{BTreeMap, BTreeSet};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use oxi_browser_use::admission::{Admission, ExtensionId};
use oxi_browser_use::cleanup::CleanupPolicy;
use oxi_browser_use::config::HostConfig;
use oxi_browser_use::control::{host_request, reclaim, request};
use oxi_browser_use::daemon::{Daemon, DaemonExit, DaemonOptions, DaemonTiming};
use oxi_browser_use::error::HostError;
use oxi_browser_use::native_bridge::{self, DaemonStart};
use oxi_browser_use::paths::HostPaths;
use oxi_browser_use::telemetry::{MetadataEvent, MetadataObserver, MetadataSink};
use oxi_browser_use::wire::{HandoffKind, HostReply, HostRequest};
use oxi_browser_use_contract::{
    BrowserChannel, CleanupReport, Refusal, Reply, Request, TargetRef, TargetStatus, TaskIdentity,
    TelemetryMode, recovery_digest_hex,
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
    /// Tabs that refuse to close.
    stubborn: BTreeSet<i64>,
    review_groups: Vec<Value>,
    commands: Vec<String>,
    hello_acks: usize,
    policy_modes: Vec<String>,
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
        events
            .send(json!({
                "type": "hello", "protocol_version": 1, "extension_version": "0.1.0",
                "install_id": install, "browser_channel": channel, "profile_key": profile,
                "capabilities": ["cdp", "tab_groups", "handoff"],
            }))
            .expect("queue hello");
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
