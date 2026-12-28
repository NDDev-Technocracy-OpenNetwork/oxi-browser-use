//! Comprehensive offline unit and live `AF_UNIX` mock-CDP integration tests for the pure-Rust
//! declarative CDP page engine (`crates/oxi-browser-use/src/page/`).

use std::collections::BTreeMap;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use oxi_browser_use::cdp_relay::{CdpEndpoint, accept_executor};
use oxi_browser_use::page::{
    BadgeCandidate, CapturedPageLog, CdpClient, CdpClientConfig, CleanHtmlOptions,
    GetLatestLogsOptions, LogLevel, LogSource, MarkdownExtractionOptions, PageEngine, PageError,
    RawAxNode, RawAxProperty, RawAxValue, RawDomNode, Rect, ScreenshotFormat, ScreenshotOptions,
    SemanticDomNode, SemanticElementNode, SmartDiffKind, SnapshotOptions, SnapshotRefTarget,
    StitchedAxFrame, ViewportOverride, WS_CLOSE_ABNORMAL_SESSION, WS_CLOSE_NORMAL,
    WaitForPageLoadOptions, build_dom_metadata_index, clean_html_string, compute_badge_placements,
    create_smart_diff, decode_base64, filter_and_fold_logs, format_accessibility_snapshot,
    inspect_ref, is_secret_input_descriptor, normalize_snapshot_ref, read_png_dimensions,
    render_clean_html, render_semantic_markdown, scrub_sensitive_text, truncate_utf8_bytes,
    validate_cdp_socket_path, validate_session_token,
};
use oxi_browser_use::paths::ensure_private_dir;
use oxi_browser_use_contract::{MAX_UNIX_SOCKET_PATH_BYTES, Refusal};
use serde_json::{Value, json};
use tokio::net::UnixListener;
use tokio::sync::{mpsc, oneshot};
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::handshake::server::{
    Callback, ErrorResponse, Request as UpgradeRequest, Response as UpgradeResponse,
};
use tokio_tungstenite::tungstenite::http::{StatusCode, header};

const SAMPLE_TOKEN: &str = "a1b2c3d4e5f60718293a4b5c6d7e8f90";

/// Minimal valid 2x3 RGBA PNG encoded in base64 (exact IHDR width=2, height=3).
const SAMPLE_PNG_2X3_B64: &str = "iVBORw0KGgoAAAANSUhEUgAAAAIAAAADCAYAAAC56t6BAAAADklEQVR4nGP4z8DwHwAFAAH/iZk9HQAAAABJRU5ErkJggg==";

static SCRATCH_SEQ: AtomicUsize = AtomicUsize::new(1);

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new(tag: &str) -> Self {
        let seq = SCRATCH_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = PathBuf::from("/tmp").join(format!("oxip-{}-{seq}-{tag}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        ensure_private_dir(&dir).expect("create private temp dir");
        Self { path: dir }
    }

    fn socket_path(&self) -> PathBuf {
        self.path.join("c.sock")
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

fn bind_mock_socket(path: &Path) -> UnixListener {
    let listener = UnixListener::bind(path).expect("bind mock unix socket");
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
        .expect("chmod 0600 mock socket");
    listener
}

#[derive(Debug, Clone)]
struct RecordedUpgrade {
    path: String,
    host: Option<String>,
    had_origin: bool,
}

struct MockUpgradeAuth {
    expected_path: String,
    recorded: Arc<Mutex<Option<RecordedUpgrade>>>,
}

impl Callback for MockUpgradeAuth {
    fn on_request(
        self,
        request: &UpgradeRequest,
        response: UpgradeResponse,
    ) -> Result<UpgradeResponse, ErrorResponse> {
        let path = request
            .uri()
            .path_and_query()
            .map_or("", |pq| pq.as_str())
            .to_owned();
        let host = request
            .headers()
            .get(header::HOST)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        let had_origin = request.headers().contains_key(header::ORIGIN);
        *self.recorded.lock().expect("lock upgrade") = Some(RecordedUpgrade {
            path: path.clone(),
            host,
            had_origin,
        });
        if had_origin {
            let mut err = ErrorResponse::new(Some("origin rejected".to_owned()));
            *err.status_mut() = StatusCode::FORBIDDEN;
            return Err(err);
        }
        if path != self.expected_path {
            let mut err = ErrorResponse::new(Some(format!("unknown path {path}")));
            *err.status_mut() = StatusCode::NOT_FOUND;
            return Err(err);
        }
        Ok(response)
    }
}

#[derive(Debug, Clone)]
struct RecordedCall {
    session_id: Option<String>,
    method: String,
    params: Value,
}

#[derive(Debug, Clone)]
struct ObservedClose {
    code: Option<u16>,
    reason: String,
}

#[derive(Default)]
struct MockServerLog {
    calls: Vec<RecordedCall>,
    released_objects: Vec<String>,
    pongs_received: Vec<Vec<u8>>,
    close_frame: Option<ObservedClose>,
    overlay_present: bool,
    device_metrics_active: bool,
    stylesheet_text: String,
}

type MockHandler = Arc<
    dyn Fn(
            &RecordedCall,
            &mut MockServerLog,
            &mpsc::UnboundedSender<Value>,
        ) -> Result<Value, (i64, String)>
        + Send
        + Sync,
>;

struct MockCdpServer {
    _dir: TempDirGuard,
    socket_path: PathBuf,
    upgrade: Arc<Mutex<Option<RecordedUpgrade>>>,
    log: Arc<Mutex<MockServerLog>>,
    ping_tx: mpsc::UnboundedSender<Vec<u8>>,
    event_tx: mpsc::UnboundedSender<Value>,
    done_rx: Option<oneshot::Receiver<()>>,
}

impl MockCdpServer {
    fn start(expected_token: &str, handler: MockHandler) -> Self {
        let dir = TempDirGuard::new("cdp");
        let socket_path = dir.socket_path();
        let listener = bind_mock_socket(&socket_path);
        let expected_path = format!("/session/{expected_token}");
        let upgrade = Arc::new(Mutex::new(None));
        let log = Arc::new(Mutex::new(MockServerLog::default()));
        let (ping_tx, mut ping_rx) = mpsc::unbounded_channel::<Vec<u8>>();
        let (event_tx, mut event_rx) = mpsc::unbounded_channel::<Value>();
        let (done_tx, done_rx) = oneshot::channel();

        let upgrade_clone = Arc::clone(&upgrade);
        let log_clone = Arc::clone(&log);
        let event_tx_clone = event_tx.clone();

        tokio::spawn(async move {
            let Ok((stream, _)) = listener.accept().await else {
                let _ = done_tx.send(());
                return;
            };
            let auth = MockUpgradeAuth {
                expected_path,
                recorded: upgrade_clone,
            };
            let Ok(mut ws) = tokio_tungstenite::accept_hdr_async(stream, auth).await else {
                let _ = done_tx.send(());
                return;
            };

            loop {
                tokio::select! {
                    Some(payload) = ping_rx.recv() => {
                        if ws.send(Message::Ping(payload.into())).await.is_err() {
                            break;
                        }
                    }
                    Some(ev) = event_rx.recv() => {
                        if ws.send(Message::text(ev.to_string())).await.is_err() {
                            break;
                        }
                    }
                    incoming = ws.next() => {
                        match incoming {
                            Some(Ok(Message::Text(text))) => {
                                let msg: Value = serde_json::from_str(text.as_str()).expect("valid JSON");
                                let id = msg.get("id").and_then(Value::as_u64).unwrap_or(0);
                                let session_id = msg.get("sessionId").and_then(Value::as_str).map(str::to_owned);
                                let method = msg.get("method").and_then(Value::as_str).unwrap_or_default().to_owned();
                                let params = msg.get("params").cloned().unwrap_or_else(|| json!({}));
                                let call = RecordedCall {
                                    session_id: session_id.clone(),
                                    method: method.clone(),
                                    params,
                                };

                                let reply_result = {
                                    let mut guard = log_clone.lock().expect("lock mock log");
                                    if method == "Runtime.releaseObject"
                                        && let Some(oid) = call.params.get("objectId").and_then(Value::as_str)
                                    {
                                        guard.released_objects.push(oid.to_owned());
                                    }
                                    guard.calls.push(call.clone());
                                    handler(&call, &mut guard, &event_tx_clone)
                                };

                                // Flush any events enqueued by the handler before replying so ordering matches `cdp_relay.rs`.
                                while let Ok(ev) = event_rx.try_recv() {
                                    let _ = ws.send(Message::text(ev.to_string())).await;
                                }

                                let mut reply = match reply_result {
                                    Ok(res) => json!({ "id": id, "result": res }),
                                    Err((code, message)) => json!({
                                        "id": id,
                                        "error": { "code": code, "message": message }
                                    }),
                                };
                                if let Some(sid) = session_id {
                                    reply["sessionId"] = Value::String(sid);
                                }
                                if ws.send(Message::text(reply.to_string())).await.is_err() {
                                    break;
                                }
                            }
                            Some(Ok(Message::Pong(payload))) => {
                                log_clone.lock().expect("lock log").pongs_received.push(payload.to_vec());
                            }
                            Some(Ok(Message::Close(frame))) => {
                                let observed = match frame {
                                    Some(f) => ObservedClose {
                                        code: Some(u16::from(f.code)),
                                        reason: f.reason.to_string(),
                                    },
                                    None => ObservedClose {
                                        code: None,
                                        reason: String::new(),
                                    },
                                };
                                log_clone.lock().expect("lock log").close_frame = Some(observed);
                                let _ = ws.close(None).await;
                                break;
                            }
                            Some(Ok(_)) => {}
                            Some(Err(_)) | None => break,
                        }
                    }
                }
            }
            let _ = done_tx.send(());
        });

        Self {
            _dir: dir,
            socket_path,
            upgrade,
            log,
            ping_tx,
            event_tx,
            done_rx: Some(done_rx),
        }
    }

    async fn wait_done(&mut self) {
        if let Some(rx) = self.done_rx.take() {
            let _ = tokio::time::timeout(Duration::from_secs(3), rx).await;
        }
    }
}

fn ax_str(s: &str) -> Option<RawAxValue> {
    Some(RawAxValue {
        value_type: Some("string".to_owned()),
        value: Some(Value::String(s.to_owned())),
    })
}

fn ax_prop(name: &str, value: Value) -> RawAxProperty {
    RawAxProperty {
        name: name.to_owned(),
        value: RawAxValue {
            value_type: None,
            value: Some(value),
        },
    }
}

fn elem(tag: &str, attrs: &[(&str, &str)], children: Vec<SemanticDomNode>) -> SemanticDomNode {
    SemanticDomNode::Element(SemanticElementNode {
        tag: tag.to_owned(),
        attrs: attrs
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect(),
        children,
        from_shadow_root: false,
        checked: None,
        value: None,
    })
}

fn text_node(s: &str) -> SemanticDomNode {
    SemanticDomNode::Text { text: s.to_owned() }
}

// ============================================================================
// 1. Direct AF_UNIX CDP Client, Handshake, Token Redaction, Ping/Pong & Close
// ============================================================================

#[tokio::test]
async fn cdp_client_validates_socket_path_permissions_and_token() {
    let dir = TempDirGuard::new("val");

    // Regular file (not a socket) is rejected.
    let reg = dir.path.join("not-a-sock");
    std::fs::write(&reg, b"x").expect("write regular file");
    std::fs::set_permissions(&reg, std::fs::Permissions::from_mode(0o600)).expect("chmod");
    assert!(matches!(
        validate_cdp_socket_path(&reg),
        Err(PageError::InvalidSocketPath(_))
    ));

    // Relative path is rejected.
    assert!(matches!(
        validate_cdp_socket_path(Path::new("relative.sock")),
        Err(PageError::InvalidSocketPath(_))
    ));

    // Over-limit > 100 bytes path is rejected.
    let over_limit = PathBuf::from(format!("/{}", "a".repeat(MAX_UNIX_SOCKET_PATH_BYTES)));
    assert!(matches!(
        validate_cdp_socket_path(&over_limit),
        Err(PageError::InvalidSocketPath(_))
    ));

    // Symlinked socket is rejected.
    let sock = dir.socket_path();
    let _listener = bind_mock_socket(&sock);
    let link = dir.path.join("link.sock");
    std::os::unix::fs::symlink(&sock, &link).expect("symlink");
    assert!(matches!(
        validate_cdp_socket_path(&link),
        Err(PageError::InvalidSocketPath(_))
    ));

    // Loose permissions (0644) are rejected.
    std::fs::set_permissions(&sock, std::fs::Permissions::from_mode(0o644)).expect("chmod 0644");
    assert!(matches!(
        validate_cdp_socket_path(&sock),
        Err(PageError::InvalidSocketPath(_))
    ));

    // 0600 private socket passes.
    std::fs::set_permissions(&sock, std::fs::Permissions::from_mode(0o600)).expect("chmod 0600");
    assert!(validate_cdp_socket_path(&sock).is_ok());

    // Token validation.
    assert!(validate_session_token("too-short").is_err());
    assert!(validate_session_token("has/slash/0123456789abcdef012345").is_err());
    assert!(validate_session_token(SAMPLE_TOKEN).is_ok());
}

#[tokio::test]
async fn cdp_client_handshake_ping_pong_and_close_codes_1000_vs_4000() {
    // 1. Normal flow: valid token, NO Origin header, Ping -> Pong, close code 1000.
    let handler: MockHandler = Arc::new(|call, _log, _ev| match call.method.as_str() {
        "Target.setAutoAttach" => Ok(json!({})),
        "Target.getTargets" => Ok(json!({
            "targetInfos": [{
                "targetId": "T-1",
                "type": "page",
                "title": "Demo",
                "url": "https://docs.example.org/"
            }]
        })),
        "Target.attachToTarget" => Ok(json!({ "sessionId": "S-1" })),
        "Runtime.evaluate" => Ok(json!({ "result": { "value": 42 } })),
        _ => Ok(json!({})),
    });

    let mut server = MockCdpServer::start(SAMPLE_TOKEN, handler);
    let client = CdpClient::connect_unix(
        &server.socket_path,
        SAMPLE_TOKEN,
        CdpClientConfig::default(),
    )
    .await
    .expect("connect unix cdp");

    // Debug output MUST NEVER expose session token.
    let debug_str = format!("{client:?}");
    assert!(!debug_str.contains(SAMPLE_TOKEN));

    // Verify upgrade headers: exact /session/<token>, Host: localhost, ZERO Origin header!
    let upgrade = server
        .upgrade
        .lock()
        .expect("lock upgrade")
        .clone()
        .expect("upgrade recorded");
    assert!(
        upgrade.path == format!("/session/{SAMPLE_TOKEN}"),
        "WebSocket upgrade path did not match expected session endpoint"
    );
    assert_eq!(upgrade.host.as_deref(), Some("localhost"));
    assert!(!upgrade.had_origin);

    // Attach default page via Target.getTargets + Target.attachToTarget fallback.
    let target = client.attach_default_page().await.expect("attach page");
    assert_eq!(target.session_id, "S-1");
    assert_eq!(target.target_id, "T-1");

    // Verify Ping -> Pong keepalive.
    server
        .ping_tx
        .send(b"relay-heartbeat-1".to_vec())
        .expect("send ping");
    let eval = client
        .send("Runtime.evaluate", json!({ "expression": "42" }))
        .await
        .expect("eval ok");
    assert_eq!(eval["result"]["value"], 42);

    // Give pong a moment to be observed by server.
    for _ in 0..20 {
        if !server.log.lock().expect("lock").pongs_received.is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(
        server.log.lock().expect("lock").pongs_received,
        vec![b"relay-heartbeat-1".to_vec()]
    );

    // Close normally (code 1000) with UTF-8 multi-byte reason > 123 bytes to test safe truncation.
    let long_reason = "Сәлем-".repeat(30);
    assert!(long_reason.len() > 123);
    client
        .close(false, Some(&long_reason))
        .await
        .expect("normal close");
    server.wait_done().await;

    let close = server
        .log
        .lock()
        .expect("lock")
        .close_frame
        .clone()
        .expect("close observed");
    assert_eq!(close.code, Some(WS_CLOSE_NORMAL));
    assert!(close.reason.len() <= 123);
    assert!(!close.reason.is_empty());

    // 2. Abnormal close (code 4000) and token redaction in close reason.
    let handler2: MockHandler = Arc::new(|_, _, _| Ok(json!({})));
    let mut server2 = MockCdpServer::start(SAMPLE_TOKEN, handler2);
    let client2 = CdpClient::connect_unix(
        &server2.socket_path,
        SAMPLE_TOKEN,
        CdpClientConfig::default(),
    )
    .await
    .expect("connect unix cdp 2");
    client2
        .close(true, Some(&format!("aborted token={SAMPLE_TOKEN}")))
        .await
        .expect("abnormal close");
    server2.wait_done().await;
    let close2 = server2
        .log
        .lock()
        .expect("lock")
        .close_frame
        .clone()
        .expect("abnormal close observed");
    assert_eq!(close2.code, Some(WS_CLOSE_ABNORMAL_SESSION));
    assert!(!close2.reason.contains(SAMPLE_TOKEN));

    // 3. Wrong token rejected cleanly and token redacted from handshake error!
    let wrong_token = "ffffffffffffffffffffffffffffffff";
    let handler3: MockHandler = Arc::new(|_, _, _| Ok(json!({})));
    let server3 = MockCdpServer::start(SAMPLE_TOKEN, handler3);
    let err = CdpClient::connect_unix(
        &server3.socket_path,
        wrong_token,
        CdpClientConfig::default(),
    )
    .await
    .expect_err("wrong token must fail");
    let err_msg = err.to_string();
    assert!(
        !err_msg.contains(wrong_token),
        "session token leaked into handshake error"
    );

    // 4. Compatible with real `cdp_relay::accept_executor` (`UpgradeCheck`).
    let dir = TempDirGuard::new("relay");
    let relay_sock = dir.socket_path();
    let listener = bind_mock_socket(&relay_sock);
    let endpoint = Arc::new(CdpEndpoint::new(SAMPLE_TOKEN));
    let ep_clone = Arc::clone(&endpoint);
    let accept_task = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.expect("accept");
        accept_executor(stream, &ep_clone).await
    });
    let relay_client =
        CdpClient::connect_unix(&relay_sock, SAMPLE_TOKEN, CdpClientConfig::default())
            .await
            .expect("connect to real cdp_relay::accept_executor");
    let accepted = accept_task.await.expect("join accept").expect("accepted");
    assert!(endpoint.is_bound());
    relay_client
        .close(false, Some("done"))
        .await
        .expect("close");
    drop(accepted);
}

#[tokio::test]
async fn cdp_client_auto_attach_discovery_and_command_timeout() {
    let handler: MockHandler = Arc::new(|call, _log, ev_tx| match call.method.as_str() {
        "Target.setAutoAttach" if call.session_id.is_none() => {
            // Mirror `cdp_relay.rs`: emit `Target.attachedToTarget` before replying `{}`!
            let _ = ev_tx.send(json!({
                "method": "Target.attachedToTarget",
                "params": {
                    "sessionId": "relay-page-1",
                    "targetInfo": {
                        "targetId": "T-RELAY-1",
                        "type": "page",
                        "title": "App",
                        "url": "https://app.example.org/home"
                    }
                }
            }));
            Ok(json!({}))
        }
        "Target.getTargets" => Err((-32000, "cookie_policy_blocked".to_owned())),
        "Runtime.evaluate" => Err((
            -32000,
            format!("boom for /session/{SAMPLE_TOKEN} Bearer super-secret-xyz"),
        )),
        _ => Ok(json!({})),
    });

    let server = MockCdpServer::start(SAMPLE_TOKEN, handler);
    let client = CdpClient::connect_unix(
        &server.socket_path,
        SAMPLE_TOKEN,
        CdpClientConfig {
            command_timeout: Duration::from_millis(200),
            ..CdpClientConfig::default()
        },
    )
    .await
    .expect("connect");

    // Must attach via `Target.setAutoAttach` WITHOUT ever needing `Target.getTargets`.
    let attached = client.attach_default_page().await.expect("auto-attach ok");
    assert_eq!(attached.session_id, "relay-page-1");
    assert_eq!(client.current_url(), "https://app.example.org/home");

    // CDP error messages scrub BOTH session token AND bearer secrets.
    let err = client
        .send("Runtime.evaluate", json!({ "expression": "1" }))
        .await
        .expect_err("expected cdp error");
    let text = err.to_string();
    assert!(
        !text.contains(SAMPLE_TOKEN),
        "session token leaked into CDP error"
    );
    assert!(
        !text.contains("super-secret-xyz"),
        "bearer secret leaked into CDP error"
    );
    assert!(text.contains("[REDACTED]"));

    client.close(false, None).await.expect("close");
    assert!(truncate_utf8_bytes("Қазақстан", 5).len() <= 5);
}

// ============================================================================
// 2. Pure-Rust Snapshot, Shadow DOM, Iframes, Search, Refs & Smart Diff
// ============================================================================

#[test]
fn snapshot_compaction_shadow_dom_iframes_filters_password_omission_and_smart_diff() {
    // Nested `DOM.getDocument({ depth: -1, pierce: true })` shape with Shadow DOM + unique attrs.
    let dom = vec![RawDomNode {
        node_id: 1,
        parent_id: None,
        backend_node_id: 1,
        node_type: 9,
        node_name: "#document".to_owned(),
        local_name: None,
        node_value: None,
        attributes: vec![],
        shadow_root_type: None,
        shadow_roots: vec![],
        children: vec![RawDomNode {
            node_id: 2,
            parent_id: None,
            backend_node_id: 2,
            node_type: 1,
            node_name: "BODY".to_owned(),
            local_name: Some("body".to_owned()),
            node_value: None,
            attributes: vec![],
            shadow_root_type: None,
            shadow_roots: vec![],
            children: vec![
                RawDomNode {
                    node_id: 10,
                    parent_id: None,
                    backend_node_id: 100,
                    node_type: 1,
                    node_name: "BUTTON".to_owned(),
                    local_name: Some("button".to_owned()),
                    node_value: None,
                    attributes: vec!["data-testid".to_owned(), "submit-btn".to_owned()],
                    shadow_root_type: None,
                    shadow_roots: vec![],
                    children: vec![],
                    content_document: None,
                    frame_id: None,
                },
                RawDomNode {
                    node_id: 11,
                    parent_id: None,
                    backend_node_id: 101,
                    node_type: 1,
                    node_name: "INPUT".to_owned(),
                    local_name: Some("input".to_owned()),
                    node_value: None,
                    attributes: vec![
                        "type".to_owned(),
                        "password".to_owned(),
                        "id".to_owned(),
                        "pw-field".to_owned(),
                    ],
                    shadow_root_type: None,
                    shadow_roots: vec![],
                    children: vec![],
                    content_document: None,
                    frame_id: None,
                },
                RawDomNode {
                    node_id: 12,
                    parent_id: None,
                    backend_node_id: 102,
                    node_type: 1,
                    node_name: "X-CARD".to_owned(),
                    local_name: Some("x-card".to_owned()),
                    node_value: None,
                    attributes: vec![],
                    shadow_root_type: None,
                    shadow_roots: vec![RawDomNode {
                        node_id: 13,
                        parent_id: None,
                        backend_node_id: 103,
                        node_type: 11,
                        node_name: "#document-fragment".to_owned(),
                        local_name: None,
                        node_value: None,
                        attributes: vec![],
                        shadow_root_type: Some("open".to_owned()),
                        shadow_roots: vec![],
                        children: vec![RawDomNode {
                            node_id: 14,
                            parent_id: None,
                            backend_node_id: 104,
                            node_type: 1,
                            node_name: "BUTTON".to_owned(),
                            local_name: Some("button".to_owned()),
                            node_value: None,
                            attributes: vec!["data-cy".to_owned(), "shadow-go".to_owned()],
                            shadow_root_type: None,
                            shadow_roots: vec![],
                            children: vec![],
                            content_document: None,
                            frame_id: None,
                        }],
                        content_document: None,
                        frame_id: None,
                    }],
                    children: vec![],
                    content_document: None,
                    frame_id: None,
                },
            ],
            content_document: None,
            frame_id: None,
        }],
        content_document: None,
        frame_id: None,
    }];

    let idx = build_dom_metadata_index(&dom);
    assert!(idx.get(&100).expect("btn").is_unique_test_id);
    assert_eq!(
        idx.get(&100).expect("btn").css_selector.as_deref(),
        Some("[data-testid=\"submit-btn\"]")
    );
    assert!(idx.get(&104).expect("shadow btn").in_shadow_dom);
    assert_eq!(
        idx.get(&104).expect("shadow btn").css_selector.as_deref(),
        Some("[data-cy=\"shadow-go\"]")
    );

    let ax_nodes = vec![
        RawAxNode {
            node_id: "1".to_owned(),
            ignored: false,
            role: ax_str("RootWebArea"),
            name: ax_str("Account Portal"),
            description: None,
            value: None,
            properties: vec![],
            child_ids: vec!["2".to_owned()],
            parent_id: None,
            backend_dom_node_id: None,
            frame_id: None,
        },
        // Generic wrapper MUST flatten without extra indent.
        RawAxNode {
            node_id: "2".to_owned(),
            ignored: false,
            role: ax_str("generic"),
            name: None,
            description: None,
            value: None,
            properties: vec![],
            child_ids: vec![
                "3".to_owned(),
                "4".to_owned(),
                "5".to_owned(),
                "6".to_owned(),
                "7".to_owned(),
            ],
            parent_id: Some("1".to_owned()),
            backend_dom_node_id: None,
            frame_id: None,
        },
        RawAxNode {
            node_id: "3".to_owned(),
            ignored: false,
            role: ax_str("heading"),
            name: ax_str("Sign in"),
            description: None,
            value: None,
            properties: vec![ax_prop("level", json!(1))],
            child_ids: vec!["3a".to_owned()],
            parent_id: Some("2".to_owned()),
            backend_dom_node_id: None,
            frame_id: None,
        },
        // Redundant StaticText repeating heading name MUST be deduplicated.
        RawAxNode {
            node_id: "3a".to_owned(),
            ignored: false,
            role: ax_str("StaticText"),
            name: ax_str("Sign in"),
            description: None,
            value: None,
            properties: vec![],
            child_ids: vec![],
            parent_id: Some("3".to_owned()),
            backend_dom_node_id: None,
            frame_id: None,
        },
        RawAxNode {
            node_id: "4".to_owned(),
            ignored: false,
            role: ax_str("StaticText"),
            name: ax_str("Welcome back"),
            description: None,
            value: None,
            properties: vec![],
            child_ids: vec![],
            parent_id: Some("2".to_owned()),
            backend_dom_node_id: None,
            frame_id: None,
        },
        RawAxNode {
            node_id: "5".to_owned(),
            ignored: false,
            role: ax_str("textbox"),
            name: ax_str("Password"),
            description: None,
            // Even if a mock AX tree returns a password value, snapshot MUST NEVER emit it!
            value: ax_str("TOP_SECRET_PASSWORD_999"),
            properties: vec![ax_prop("required", json!(true))],
            child_ids: vec![],
            parent_id: Some("2".to_owned()),
            backend_dom_node_id: Some(101),
            frame_id: None,
        },
        RawAxNode {
            node_id: "6".to_owned(),
            ignored: false,
            role: ax_str("button"),
            name: ax_str("Submit"),
            description: None,
            value: None,
            properties: vec![],
            child_ids: vec![],
            parent_id: Some("2".to_owned()),
            backend_dom_node_id: Some(100),
            frame_id: None,
        },
        RawAxNode {
            node_id: "7".to_owned(),
            ignored: false,
            role: ax_str("button"),
            name: ax_str("Shadow Go"),
            description: None,
            value: None,
            properties: vec![],
            child_ids: vec![],
            parent_id: Some("2".to_owned()),
            backend_dom_node_id: Some(104),
            frame_id: None,
        },
    ];

    let child_frame = StitchedAxFrame {
        frame_id: Some("F-CHILD".to_owned()),
        frame_url: Some("https://widget.example.org/embed?token=secret_tok_999&ok=1".to_owned()),
        frame_name: Some("widget-frame".to_owned()),
        session_id: Some("OOPIF-1".to_owned()),
        ax_nodes: vec![RawAxNode {
            node_id: "c1".to_owned(),
            ignored: false,
            role: ax_str("link"),
            name: ax_str("Help Center"),
            description: None,
            value: None,
            properties: vec![ax_prop(
                "url",
                json!("https://help.example.org/docs?api_key=leak123&ok=1"),
            )],
            child_ids: vec![],
            parent_id: None,
            backend_dom_node_id: Some(200),
            frame_id: Some("F-CHILD".to_owned()),
        }],
        dom_nodes: vec![],
    };

    let full = format_accessibility_snapshot(
        &ax_nodes,
        &dom,
        &SnapshotOptions::default(),
        std::slice::from_ref(&child_frame),
    );
    assert_eq!(full.frame_count, 2);
    assert_eq!(full.ref_count, 4);
    assert_eq!(full.shadow_element_count, 1);
    assert!(full.text.contains("- document \"Account Portal\""));
    assert!(full.text.contains("  - heading \"Sign in\" [level=1]"));
    assert!(full.text.contains("  - text: \"Welcome back\""));
    assert!(full.text.contains("[ref=e1]"));
    assert!(full.text.contains("[ref=e2]"));
    assert!(full.text.contains("[ref=e3] [shadow]"));
    assert!(full.text.contains("- iframe \"widget-frame\":"));
    assert!(full.text.contains("[ref=e4]"));
    assert!(full.text.contains("ok=1"));
    assert!(!full.text.contains("TOP_SECRET_PASSWORD_999"));
    assert!(!full.text.contains("leak123"));
    assert!(!full.text.contains("secret_tok_999"));

    // Verify ref normalization and child frame session provenance.
    assert_eq!(normalize_snapshot_ref("e4").expect("norm"), "e4");
    assert_eq!(normalize_snapshot_ref("@E4").expect("norm"), "e4");
    assert_eq!(normalize_snapshot_ref("[ref=e4]").expect("norm"), "e4");
    assert!(normalize_snapshot_ref("bad").is_err());
    assert_eq!(
        full.refs.get("e4").expect("e4").session_id.as_deref(),
        Some("OOPIF-1")
    );

    // Outline mode omits plain StaticText but keeps heading + interactive controls.
    let outline = format_accessibility_snapshot(
        &ax_nodes,
        &dom,
        &SnapshotOptions {
            outline: true,
            ..SnapshotOptions::default()
        },
        &[],
    );
    assert!(outline.text.contains("heading \"Sign in\""));
    assert!(!outline.text.contains("Welcome back"));

    // Interactive-only mode keeps only interactive refs.
    let interactive = format_accessibility_snapshot(
        &ax_nodes,
        &dom,
        &SnapshotOptions {
            interactive_only: true,
            ..SnapshotOptions::default()
        },
        &[],
    );
    assert!(!interactive.text.contains("heading"));
    assert!(interactive.text.contains("- button \"Submit\" [ref=e2]"));

    // Search + context lines.
    let searched = format_accessibility_snapshot(
        &ax_nodes,
        &dom,
        &SnapshotOptions {
            search: Some("shadow go".to_owned()),
            context_lines: 1,
            ..SnapshotOptions::default()
        },
        &[child_frame],
    );
    assert!(searched.text.contains("Shadow Go"));
    assert!(!searched.text.contains("Account Portal"));

    // Smart diff: Unchanged / Diff / Full.
    let unchanged = create_smart_diff(&full.full_text, &full.full_text);
    assert_eq!(unchanged.kind, SmartDiffKind::Unchanged);
    assert_eq!(unchanged.text, "No changes");

    let base_doc = (1..=30)
        .map(|i| format!("- button \"Action {i}\" [ref=e{i}]"))
        .collect::<Vec<_>>()
        .join("\n");
    let small_edit = base_doc.replace("Action 15", "Action 15 Updated");
    let diffed = create_smart_diff(&base_doc, &small_edit);
    assert_eq!(diffed.kind, SmartDiffKind::Diff);
    assert!(diffed.text.contains("@@ "));
    assert!(diffed.text.contains("-"));
    assert!(diffed.text.contains("+"));
    assert!(diffed.text.len() < small_edit.len());

    let major_rewrite = (1..=30)
        .map(|i| format!("- link \"Completely Different {i}\" [ref=e{i}]"))
        .collect::<Vec<_>>()
        .join("\n");
    let full_fallback = create_smart_diff(&base_doc, &major_rewrite);
    assert_eq!(full_fallback.kind, SmartDiffKind::Full);
    assert_eq!(full_fallback.text, major_rewrite);
}

// ============================================================================
// 3. Pure-Rust Semantic Markdown, Clean HTML & Golden Secret Scrubbing
// ============================================================================

#[test]
fn markdown_and_clean_html_render_tables_lists_code_unicode_and_omit_passwords() {
    let pw_input = SemanticDomNode::Element(SemanticElementNode {
        tag: "input".to_owned(),
        attrs: BTreeMap::from([
            ("type".to_owned(), "password".to_owned()),
            ("name".to_owned(), "pw".to_owned()),
            ("value".to_owned(), "ATTR_SECRET_PW".to_owned()),
        ]),
        children: vec![],
        from_shadow_root: false,
        checked: None,
        value: Some("PROP_SECRET_PW".to_owned()),
    });
    let text_input = SemanticDomNode::Element(SemanticElementNode {
        tag: "input".to_owned(),
        attrs: BTreeMap::from([("type".to_owned(), "text".to_owned())]),
        children: vec![],
        from_shadow_root: false,
        checked: None,
        value: Some("Almaty / Алматы".to_owned()),
    });
    let checkbox = SemanticDomNode::Element(SemanticElementNode {
        tag: "input".to_owned(),
        attrs: BTreeMap::from([("type".to_owned(), "checkbox".to_owned())]),
        children: vec![],
        from_shadow_root: false,
        checked: Some(true),
        value: None,
    });

    let tree = elem(
        "body",
        &[],
        vec![
            elem(
                "nav",
                &[],
                vec![elem("a", &[("href", "/nav")], vec![text_node("Site Nav")])],
            ),
            elem("script", &[], vec![text_node("alert('noise')")]),
            elem(
                "main",
                &[],
                vec![
                    elem(
                        "h1",
                        &[],
                        vec![text_node("Привет, мир! Сәлем, әлем! Қазақстан")],
                    ),
                    elem(
                        "p",
                        &[],
                        vec![
                            text_node("Read "),
                            elem(
                                "a",
                                &[("href", "/docs/guide")],
                                vec![text_node("the guide")],
                            ),
                            text_node(" or "),
                            elem(
                                "a",
                                &[("href", "javascript:alert(1)")],
                                vec![text_node("safe text")],
                            ),
                        ],
                    ),
                    elem(
                        "table",
                        &[],
                        vec![
                            elem(
                                "thead",
                                &[],
                                vec![elem(
                                    "tr",
                                    &[],
                                    vec![
                                        elem(
                                            "th",
                                            &[("colspan", "2")],
                                            vec![text_node("Metric | Scope")],
                                        ),
                                        elem("th", &[], vec![text_node("Value")]),
                                    ],
                                )],
                            ),
                            elem(
                                "tbody",
                                &[],
                                vec![elem(
                                    "tr",
                                    &[],
                                    vec![
                                        elem("td", &[], vec![text_node("Latency")]),
                                        elem("td", &[], vec![text_node("p95")]),
                                        elem("td", &[], vec![text_node("12ms")]),
                                    ],
                                )],
                            ),
                        ],
                    ),
                    elem(
                        "ul",
                        &[],
                        vec![elem(
                            "li",
                            &[],
                            vec![
                                text_node("Parent item"),
                                elem(
                                    "ol",
                                    &[],
                                    vec![
                                        elem("li", &[], vec![text_node("Nested one")]),
                                        elem("li", &[], vec![text_node("Nested two")]),
                                    ],
                                ),
                            ],
                        )],
                    ),
                    elem(
                        "pre",
                        &[],
                        vec![elem(
                            "code",
                            &[("class", "language-rust")],
                            vec![text_node(
                                "let doc = \"```embedded```\";\nprintln!(\"{doc}\");",
                            )],
                        )],
                    ),
                    elem(
                        "p",
                        &[],
                        vec![checkbox, text_node("Enabled "), text_input, pw_input],
                    ),
                ],
            ),
            // Open dialog portal outside `<main>` must still be included!
            elem(
                "dialog",
                &[("open", "")],
                vec![elem("p", &[], vec![text_node("Modal notice outside main")])],
            ),
            elem("footer", &[], vec![text_node("Copyright Footer")]),
        ],
    );

    let md = render_semantic_markdown(
        &tree,
        &MarkdownExtractionOptions {
            base_url: Some("https://docs.example.org/app/index.html".to_owned()),
            ..MarkdownExtractionOptions::default()
        },
    );

    // Chrome stripped, main isolated, dialog portal preserved.
    assert!(!md.markdown.contains("Site Nav"));
    assert!(!md.markdown.contains("Copyright Footer"));
    assert!(!md.markdown.contains("alert('noise')"));
    assert!(md.markdown.contains("Modal notice outside main"));

    // EN/RU/KK Unicode verbatim.
    assert!(
        md.markdown
            .contains("# Привет, мир! Сәлем, әлем! Қазақстан")
    );
    // Relative URL resolved, javascript: link neutralized to plain text.
    assert!(
        md.markdown
            .contains("[the guide](https://docs.example.org/docs/guide)")
    );
    assert!(!md.markdown.contains("javascript:"));
    // GFM table with escaped pipe & colspan padding.
    assert!(md.markdown.contains("| Metric \\| Scope |  | Value |"));
    assert!(md.markdown.contains("| --- | --- | --- |"));
    assert!(md.markdown.contains("| Latency | p95 | 12ms |"));
    // Nested ordered list inside unordered list.
    assert!(
        md.markdown
            .contains("- Parent item\n  1. Nested one\n  2. Nested two")
    );
    // Dynamic 4-backtick fence because inner code contains triple backticks.
    assert!(
        md.markdown
            .contains("````rust\nlet doc = \"```embedded```\";")
    );
    // Non-secret form state preserved, password STRICTLY omitted!
    assert!(md.markdown.contains("[x]"));
    assert!(md.markdown.contains("Almaty / Алматы"));
    assert!(!md.markdown.contains("ATTR_SECRET_PW"));
    assert!(!md.markdown.contains("PROP_SECRET_PW"));
    assert_eq!(md.stats.headings, 1);
    assert_eq!(md.stats.tables, 1);
    assert_eq!(md.stats.code_blocks, 1);
    assert_eq!(md.stats.links, 1);
    assert_eq!(md.stats.list_items, 3);
    assert_eq!(md.approx_tokens, md.char_count.div_ceil(4));

    // UTF-8 safe max_chars truncation on Cyrillic/Kazakh text.
    let truncated = render_semantic_markdown(
        &tree,
        &MarkdownExtractionOptions {
            max_chars: Some(40),
            ..MarkdownExtractionOptions::default()
        },
    );
    assert!(truncated.markdown.ends_with("...[truncated]"));
    assert!(truncated.char_count <= 40);

    // Clean HTML omits scripts, passwords, and non-allowlisted attrs.
    let clean = render_clean_html(&tree, &CleanHtmlOptions::default());
    assert!(!clean.html.contains("alert('noise')"));
    assert!(!clean.html.contains("ATTR_SECRET_PW"));
    assert!(!clean.html.contains("PROP_SECRET_PW"));
    assert!(clean.html.contains("Привет, мир! Сәлем, әлем! Қазақстан"));

    // Linear raw HTML cleaner removes scripts/comments/event handlers.
    let cleaned_raw = clean_html_string(
        "<!-- comment --><div class=\"x\" onclick=\"evil()\" data-testid=\"ok\"><script>bad()</script>Hello</div>",
    );
    assert!(!cleaned_raw.contains("comment"));
    assert!(!cleaned_raw.contains("onclick"));
    assert!(!cleaned_raw.contains("bad()"));
    assert!(cleaned_raw.contains("<div data-testid=\"ok\">Hello</div>"));
}

#[test]
fn golden_secret_scrubbing_conformance_and_zero_false_truncation() {
    let raw = include_str!("../../../tests/golden/policy-conformance.json");
    let suite: Value = serde_json::from_str(raw).expect("parse policy-conformance.json");
    let cases = suite["secret_scrubbing"]
        .as_array()
        .expect("secret_scrubbing array");
    assert!(!cases.is_empty());

    for case in cases {
        let name = case["name"].as_str().expect("case name");
        let input: String = case["input_parts"]
            .as_array()
            .expect("input_parts")
            .iter()
            .map(|p| p.as_str().expect("part str"))
            .collect();
        let output = scrub_sensitive_text(&input);

        for (idx, forbidden) in case["must_not_contain"]
            .as_array()
            .expect("must_not_contain")
            .iter()
            .enumerate()
        {
            let needle = forbidden.as_str().expect("needle");
            assert!(
                !output.contains(needle),
                "scrub_sensitive_text leaked forbidden needle #{idx} in case {name}"
            );
        }
        for (idx, required) in case["executor_must_contain"]
            .as_array()
            .expect("executor_must_contain")
            .iter()
            .enumerate()
        {
            let needle = required.as_str().expect("required");
            assert!(
                output.contains(needle),
                "scrub_sensitive_text missing required marker #{idx} in case {name}"
            );
        }
    }

    // MUST NOT truncate long normal content to 2048 chars or mangle benign hashes/slugs.
    let benign_sha = "deadbeef0123456789abcdef01234567";
    let benign_slug = "public-documentation-slug-without-any-secret-material-2026";
    let body = format!(
        "{} commit={benign_sha} slug={benign_slug} url=https://docs.example.org/p?page=2&ok=1",
        "Normal prose sentence about browser automation. ".repeat(120)
    );
    assert!(body.len() > 5_000);
    let scrubbed = scrub_sensitive_text(&body);
    assert_eq!(scrubbed, body);
}

#[test]
fn secret_input_classifier_blocks_passwords_and_otp_without_false_positives() {
    assert!(is_secret_input_descriptor(
        "input",
        Some("password"),
        None,
        None,
        None
    ));
    assert!(is_secret_input_descriptor(
        "input",
        Some("text"),
        Some("current-password"),
        None,
        None
    ));
    assert!(is_secret_input_descriptor(
        "input",
        Some("text"),
        Some("new-password"),
        None,
        None
    ));
    assert!(is_secret_input_descriptor(
        "input",
        Some("text"),
        Some("one-time-code"),
        None,
        None
    ));
    assert!(is_secret_input_descriptor(
        "input",
        Some("text"),
        None,
        Some("user_password"),
        None
    ));
    assert!(is_secret_input_descriptor(
        "input",
        Some("text"),
        None,
        None,
        Some("mfaOtpInput")
    ));

    // Benign fields must remain allowed.
    assert!(!is_secret_input_descriptor(
        "input",
        Some("text"),
        Some("username"),
        Some("email"),
        Some("login-email")
    ));
    assert!(!is_secret_input_descriptor(
        "input",
        Some("search"),
        None,
        Some("shipping"),
        Some("search-box")
    ));
    assert!(!is_secret_input_descriptor(
        "textarea",
        None,
        None,
        Some("comment"),
        Some("bio")
    ));
}

// ============================================================================
// 4. Live Mock AF_UNIX CDP Actions, Password Fill Refusal, Inspect, Logs &
//    24-Wide Batched Labeled Screenshots
// ============================================================================

fn assert_fill_commit(server: &MockCdpServer, object: &str, value: &str) {
    let log = server.log.lock().expect("lock");
    assert!(
        log.calls
            .iter()
            .all(|call| call.method != "Input.insertText")
    );
    let write = log
        .calls
        .iter()
        .rev()
        .find(|call| call.method == "Runtime.callFunctionOn")
        .expect("object-bound write");
    assert_eq!(write.session_id.as_deref(), Some("S-MAIN"));
    assert_eq!(write.params["objectId"], object);
    assert_eq!(write.params["arguments"][0]["value"], "commit");
    assert_eq!(write.params["arguments"][1]["value"]["id"], "display-name");
    assert_eq!(write.params["arguments"][2]["value"], value);
    assert_eq!(
        log.released_objects.last().map(String::as_str),
        Some(object)
    );
}

#[tokio::test]
async fn page_engine_actions_password_refusal_inspect_logs_and_batched_screenshot() {
    let mut mock_ax_nodes = vec![RawAxNode {
        node_id: "root".to_owned(),
        ignored: false,
        role: ax_str("RootWebArea"),
        name: ax_str("Workspace"),
        description: None,
        value: None,
        properties: vec![],
        child_ids: (1..=32).map(|i| format!("n{i}")).collect(),
        parent_id: None,
        backend_dom_node_id: None,
        frame_id: None,
    }];
    let mut mock_dom_children = Vec::new();
    // n1: normal text input (backend 1001)
    mock_ax_nodes.push(RawAxNode {
        node_id: "n1".to_owned(),
        ignored: false,
        role: ax_str("textbox"),
        name: ax_str("Display Name"),
        description: None,
        value: ax_str("Alice"),
        properties: vec![],
        child_ids: vec![],
        parent_id: Some("root".to_owned()),
        backend_dom_node_id: Some(1001),
        frame_id: None,
    });
    mock_dom_children.push(RawDomNode {
        node_id: 101,
        parent_id: None,
        backend_node_id: 1001,
        node_type: 1,
        node_name: "INPUT".to_owned(),
        local_name: Some("input".to_owned()),
        node_value: None,
        attributes: vec![
            "type".to_owned(),
            "text".to_owned(),
            "id".to_owned(),
            "display-name".to_owned(),
        ],
        shadow_root_type: None,
        shadow_roots: vec![],
        children: vec![],
        content_document: None,
        frame_id: None,
    });
    // n2: password input (backend 1002)
    mock_ax_nodes.push(RawAxNode {
        node_id: "n2".to_owned(),
        ignored: false,
        role: ax_str("textbox"),
        name: ax_str("Password"),
        description: None,
        value: ax_str("SHOULD_NEVER_APPEAR"),
        properties: vec![],
        child_ids: vec![],
        parent_id: Some("root".to_owned()),
        backend_dom_node_id: Some(1002),
        frame_id: None,
    });
    mock_dom_children.push(RawDomNode {
        node_id: 102,
        parent_id: None,
        backend_node_id: 1002,
        node_type: 1,
        node_name: "INPUT".to_owned(),
        local_name: Some("input".to_owned()),
        node_value: None,
        attributes: vec![
            "type".to_owned(),
            "password".to_owned(),
            "id".to_owned(),
            "secret-pw".to_owned(),
        ],
        shadow_root_type: None,
        shadow_roots: vec![],
        children: vec![],
        content_document: None,
        frame_id: None,
    });
    // n3..n32: 30 interactive buttons (backend 1003..=1032) to exercise >24 concurrent batching!
    for i in 3..=32_i64 {
        mock_ax_nodes.push(RawAxNode {
            node_id: format!("n{i}"),
            ignored: false,
            role: ax_str("button"),
            name: ax_str(&format!("Btn {i}")),
            description: None,
            value: None,
            properties: vec![],
            child_ids: vec![],
            parent_id: Some("root".to_owned()),
            backend_dom_node_id: Some(1000 + i),
            frame_id: None,
        });
        mock_dom_children.push(RawDomNode {
            node_id: 100 + i,
            parent_id: None,
            backend_node_id: 1000 + i,
            node_type: 1,
            node_name: "BUTTON".to_owned(),
            local_name: Some("button".to_owned()),
            node_value: None,
            attributes: vec!["id".to_owned(), format!("btn-{i}")],
            shadow_root_type: None,
            shadow_roots: vec![],
            children: vec![],
            content_document: None,
            frame_id: None,
        });
    }

    let mock_dom_root = RawDomNode {
        node_id: 1,
        parent_id: None,
        backend_node_id: 1,
        node_type: 9,
        node_name: "#document".to_owned(),
        local_name: None,
        node_value: None,
        attributes: vec![],
        shadow_root_type: None,
        shadow_roots: vec![],
        children: mock_dom_children,
        content_document: None,
        frame_id: None,
    };

    let ax_json = serde_json::to_value(&mock_ax_nodes).expect("ax json");
    let dom_json = serde_json::to_value(&mock_dom_root).expect("dom json");
    let mouse_events = Arc::new(Mutex::new(Vec::<String>::new()));
    let mouse_events_clone = Arc::clone(&mouse_events);

    let handler: MockHandler = Arc::new(move |call, log, ev_tx| match call.method.as_str() {
        "Target.setAutoAttach" if call.session_id.is_none() => {
            let _ = ev_tx.send(json!({
                "method": "Target.attachedToTarget",
                "params": {
                    "sessionId": "S-MAIN",
                    "targetInfo": {
                        "targetId": "T-MAIN",
                        "type": "page",
                        "title": "Workspace",
                        "url": "https://app.example.org/dashboard"
                    }
                }
            }));
            Ok(json!({}))
        }
        "Page.getFrameTree" => Ok(json!({
            "frameTree": {
                "frame": { "id": "F-MAIN", "url": "https://app.example.org/dashboard" },
                "childFrames": []
            }
        })),
        "Page.navigate" => {
            let url = call.params["url"].as_str().unwrap_or_default().to_owned();
            let _ = ev_tx.send(json!({
                "sessionId": "S-MAIN",
                "method": "Page.frameNavigated",
                "params": { "frame": { "id": "F-MAIN", "url": url } }
            }));
            let _ = ev_tx.send(json!({
                "sessionId": "S-MAIN",
                "method": "Network.requestWillBeSent",
                "params": { "requestId": "ws-1", "type": "WebSocket", "request": { "method": "GET", "url": "wss://app.example.org/live" } }
            }));
            let _ = ev_tx.send(json!({
                "sessionId": "S-MAIN",
                "method": "Page.loadEventFired",
                "params": { "timestamp": 1.0 }
            }));
            Ok(json!({ "frameId": "F-MAIN" }))
        }
        "Accessibility.getFullAXTree" => Ok(json!({ "nodes": ax_json })),
        "DOM.getDocument" => Ok(json!({ "root": dom_json })),
        "DOM.resolveNode" => {
            let bid = call
                .params
                .get("backendNodeId")
                .or_else(|| call.params.get("nodeId"))
                .and_then(Value::as_i64)
                .unwrap_or(0);
            Ok(json!({ "object": { "objectId": format!("obj-{bid}") } }))
        }
        "DOM.scrollIntoViewIfNeeded" => Ok(json!({})),
        "Input.dispatchMouseEvent" => {
            if let Some(ty) = call.params.get("type").and_then(Value::as_str) {
                mouse_events_clone.lock().expect("lock").push(ty.to_owned());
            }
            Ok(json!({}))
        }
        "Input.dispatchKeyEvent" => Ok(json!({})),
        "Emulation.setFocusEmulationEnabled" => Ok(json!({})),
        "Emulation.setDeviceMetricsOverride" => {
            log.device_metrics_active = true;
            Ok(json!({}))
        }
        "Emulation.clearDeviceMetricsOverride" => {
            log.device_metrics_active = false;
            Ok(json!({}))
        }
        "CSS.createStyleSheet" => Ok(json!({ "styleSheetId": "sheet-1" })),
        "CSS.setStyleSheetText" => {
            log.stylesheet_text = call
                .params
                .get("text")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned();
            Ok(json!({}))
        }
        "Page.captureScreenshot" => Ok(json!({ "data": SAMPLE_PNG_2X3_B64 })),
        "Runtime.evaluate" => {
            let expr = call
                .params
                .get("expression")
                .and_then(Value::as_str)
                .unwrap_or_default();
            if expr.contains("document.readyState") {
                return Ok(json!({
                    "result": { "value": { "readyState": "complete", "url": "https://app.example.org/dashboard?token=nav_secret_1&ok=1" } }
                }));
            }
            if expr.contains("devicePixelRatio") {
                return Ok(json!({
                    "result": { "value": {
                        "width": 800.0, "height": 600.0, "devicePixelRatio": 2.0,
                        "scrollX": 0.0, "scrollY": 0.0, "scrollWidth": 800.0, "scrollHeight": 1200.0
                    }}
                }));
            }
            if expr.contains("data-oxi-a11y-overlay") && expr.contains("appendChild") {
                log.overlay_present = true;
                return Ok(json!({ "result": { "value": 1 } }));
            }
            if expr.contains("data-oxi-a11y-overlay") && expr.contains("remove()") {
                log.overlay_present = false;
                return Ok(json!({ "result": { "value": true } }));
            }
            if expr.contains("isSecretInput") {
                return Ok(json!({
                    "result": {
                        "value": {
                            "title": "Workspace Title",
                            "url": "https://app.example.org/dashboard?token=dom_secret_7&ok=1",
                            "tree": {
                                "kind": "element",
                                "tag": "body",
                                "attrs": {},
                                "from_shadow_root": false,
                                "children": [
                                    {
                                        "kind": "element",
                                        "tag": "main",
                                        "attrs": {},
                                        "from_shadow_root": false,
                                        "children": [
                                            {
                                                "kind": "element",
                                                "tag": "h1",
                                                "attrs": {},
                                                "from_shadow_root": false,
                                                "children": [{ "kind": "text", "text": "Сәлем Workspace" }]
                                            },
                                            {
                                                "kind": "element",
                                                "tag": "p",
                                                "attrs": {},
                                                "from_shadow_root": false,
                                                "children": [{ "kind": "text", "text": "Live DOM extracted over AF_UNIX." }]
                                            }
                                        ]
                                    }
                                ]
                            }
                        }
                    }
                }));
            }
            if expr.contains("document.querySelector") {
                if let Some((_, suffix)) = expr.split_once("#fill-")
                    && let Some((case, _)) = suffix.split_once('"')
                {
                    return Ok(json!({ "result": { "objectId": case } }));
                }
                return Ok(json!({ "result": { "objectId": "obj-1002" } }));
            }
            Ok(json!({ "result": { "value": {} } }))
        }
        "Runtime.callFunctionOn" => {
            let oid = call
                .params
                .get("objectId")
                .and_then(Value::as_str)
                .unwrap_or_default();
            let decl = call
                .params
                .get("functionDeclaration")
                .and_then(Value::as_str)
                .unwrap_or_default();

            // Model focus refusal, a later focus change, and invalid JavaScript replies.
            let stage = call
                .params
                .pointer("/arguments/0/value")
                .and_then(Value::as_str);
            match (oid, stage) {
                ("no-focus", Some("focus"))
                | ("lost-focus", Some("verify"))
                | ("late-blur", Some("commit")) => {
                    return Ok(json!({ "result": { "value": false } }));
                }
                ("exception", Some("focus")) | ("commit-error", Some("commit")) => {
                    return Ok(json!({ "result": { "value": true }, "exceptionDetails": {} }));
                }
                ("missing", Some("verify")) => return Ok(json!({ "result": {} })),
                ("non-boolean", Some("verify")) => {
                    return Ok(json!({ "result": { "value": "true" } }));
                }
                ("commit-cdp-error", Some("commit")) => {
                    return Err((-32000, "synthetic-echoed-text".to_owned()));
                }
                (_, Some("focus" | "verify" | "commit")) => {
                    return Ok(json!({ "result": { "value": true } }));
                }
                _ => {}
            }
            // Fill metadata pre-check.
            if decl.contains("isContentEditable") {
                if oid == "obj-1002" {
                    return Ok(json!({ "result": { "value": {
                        "tagName": "input", "type": "password", "autocomplete": "current-password",
                        "name": "password", "id": "secret-pw", "isContentEditable": false,
                        "disabled": false, "readOnly": false, "hidden": false
                    }}}));
                }
                let (tag, ty) = match oid {
                    "textarea" => ("textarea", None),
                    "editable" => ("div", None),
                    "hidden" | "checkbox" | "file" | "radio" | "number" | "date" | "search"
                    | "email" | "tel" | "url" => ("input", Some(oid)),
                    _ => ("input", Some("text")),
                };
                return Ok(json!({ "result": { "value": {
                    "tagName": tag, "effectiveType": ty,
                    "type": match oid {
                        "invalid-type" => Some("unknown-test-type"),
                        "padded-password" => Some(" password "),
                        _ => ty,
                    },
                    "autocomplete": if oid == "otp" { "one-time-code" } else { "name" },
                    "name": "display_name", "id": "display-name", "isContentEditable": oid == "editable",
                    "hidden": oid == "invisible",
                    "disabled": oid == "disabled", "readOnly": oid == "readonly"
                }}}));
            }
            // Select option.
            if decl.contains("selectedValue") {
                return Ok(json!({
                    "result": {
                        "value": {
                            "ok": true,
                            "selectedValue": "kz",
                            "selectedLabel": "Қазақстан"
                        }
                    }
                }));
            }
            // Click point calculation.
            if decl.contains("scrollIntoView") && decl.contains("getBoundingClientRect") {
                return Ok(
                    json!({ "result": { "value": { "x": 120.0, "y": 48.0, "tagName": "button" } } }),
                );
            }
            // Inspect element.
            if decl.contains("clippedByAncestors") && decl.contains("computedStyles") {
                let is_pw = oid == "obj-1002";
                let mut input_state = json!({
                    "isFormControl": true,
                    "type": if is_pw { "password" } else { "text" },
                    "disabled": false,
                    "readOnly": false,
                    "required": true,
                    "placeholder": "Enter value",
                    "valid": true,
                    "validationMessage": ""
                });
                // Even if a faulty script returned a value on password input, Rust defense-in-depth MUST strip it!
                input_state["value"] = Value::String(if is_pw {
                    "LEAK_IF_NOT_STRIPPED".to_owned()
                } else {
                    "Alice Bearer tok_secret_42".to_owned()
                });
                return Ok(json!({ "result": { "value": {
                    "tagName": "input",
                    "id": if is_pw { "secret-pw" } else { "display-name" },
                    "classList": ["form-control"],
                    "textPreview": "",
                    "boundingBox": { "x": 10.0, "y": 20.0, "width": 200.0, "height": 32.0 },
                    "viewportVisible": true,
                    "clippedByAncestors": false,
                    "scroll": {
                        "scrollTop": 0.0, "scrollLeft": 0.0, "scrollWidth": 200.0, "scrollHeight": 32.0,
                        "clientWidth": 200.0, "clientHeight": 32.0, "overflowX": "visible", "overflowY": "visible",
                        "hasHorizontalOverflow": false, "hasVerticalOverflow": false
                    },
                    "computedStyles": { "display": "block" },
                    "aria": {
                        "role": null, "label": null, "labelledBy": null, "describedBy": null,
                        "disabled": null, "expanded": null, "checked": null, "selected": null,
                        "invalid": null, "hidden": null, "tabIndex": 0
                    },
                    "inputState": input_state
                }}}));
            }
            // Batched screenshot box measurement (obj-1001..obj-1032).
            if decl.contains("clippedBox") {
                let num: i64 = oid
                    .strip_prefix("obj-")
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(1003);
                // Make last 3 objects completely clipped/offscreen so `clipped_skipped == 3`.
                if num >= 1030 {
                    return Ok(json!({ "result": { "value": {
                        "elementBox": { "x": 10.0, "y": 900.0, "width": 80.0, "height": 24.0 },
                        "clippedBox": null,
                        "clippedByAncestor": true
                    }}}));
                }
                let idx = (num - 1001).max(0) as f64;
                let col = idx % 6.0;
                let row = (idx / 6.0).floor();
                let x = if num == 1003 { 0.0 } else { col * 125.0 + 4.0 };
                let y = if num == 1003 { 0.0 } else { row * 40.0 + 8.0 };
                let r = json!({ "x": x, "y": y, "width": 100.0, "height": 28.0 });
                return Ok(json!({ "result": { "value": {
                    "elementBox": r,
                    "clippedBox": r,
                    "clippedByAncestor": false
                }}}));
            }
            Ok(json!({ "result": { "value": true } }))
        }
        _ => Ok(json!({})),
    });

    let server = MockCdpServer::start(SAMPLE_TOKEN, handler);
    let engine = PageEngine::connect_unix(
        &server.socket_path,
        SAMPLE_TOKEN,
        CdpClientConfig::default(),
    )
    .await
    .expect("connect PageEngine");

    // 1. Navigation security: restricted schemes & protected domains fail closed BEFORE CDP send.
    for blocked in [
        "chrome://settings",
        "chrome-extension://abcdef/popup.html",
        "javascript:alert(1)",
        "view-source:https://docs.example.org/",
        "blob:chrome-extension://abcdef/1",
    ] {
        assert!(matches!(
            engine
                .navigate(blocked, WaitForPageLoadOptions::default())
                .await,
            Err(PageError::NavigationBlocked(Refusal::ProtectedDomain))
        ));
    }
    assert!(matches!(
        engine
            .navigate(
                "https://bank.example/login",
                WaitForPageLoadOptions {
                    protected_domains: vec!["bank.example".to_owned()],
                    ..WaitForPageLoadOptions::default()
                }
            )
            .await,
        Err(PageError::NavigationBlocked(Refusal::ProtectedDomain))
    ));

    // Allowed navigation settles promptly (ignoring WebSocket requests!) and scrubs URL token.
    let nav = engine
        .navigate(
            "https://app.example.org/dashboard",
            WaitForPageLoadOptions {
                network_idle_ms: 20,
                timeout_ms: 2_000,
                ..WaitForPageLoadOptions::default()
            },
        )
        .await
        .expect("navigate ok");
    assert!(nav.loaded);
    assert_eq!(nav.ready_state, "complete");
    assert_eq!(nav.pending_requests, 0);
    assert!(!nav.url.contains("nav_secret_1"));
    assert!(nav.url.contains("ok=1"));

    // 2. Snapshot populates cached refs (`e1` = text input, `e2` = password input, `e3..e32` = buttons).
    let snap = engine
        .snapshot(SnapshotOptions::default())
        .await
        .expect("snapshot");
    assert_eq!(snap.ref_count, 32);
    assert!(!snap.text.contains("SHOULD_NEVER_APPEAR"));

    // Sequential `snapshot_diff` returns `Unchanged` when DOM unchanged.
    let snap2 = engine
        .snapshot_diff(SnapshotOptions::default())
        .await
        .expect("snapshot diff");
    assert_eq!(
        snap2.diff.as_ref().map(|d| d.kind),
        Some(SmartDiffKind::Unchanged)
    );

    // 3. Ref-based click dispatches mouseMoved -> mousePressed -> mouseReleased & releases objectId.
    let click = engine.click_ref("e3").await.expect("click e3");
    assert_eq!(click.x, 120.0);
    assert_eq!(click.y, 48.0);
    assert_eq!(
        *mouse_events.lock().expect("lock"),
        vec!["mouseMoved", "mousePressed", "mouseReleased"]
    );

    // 4. Fill on normal input supports EN/RU/KK Unicode and never echoes value in result.
    let fill_ok = engine
        .fill_ref("e1", "Привет Сәлем Hello")
        .await
        .expect("fill text input");
    assert_eq!(fill_ok.char_count, "Привет Сәлем Hello".chars().count());
    assert!(
        !serde_json::to_string(&fill_ok)
            .expect("result")
            .contains("Привет")
    );
    assert_fill_commit(&server, "obj-1001", "Привет Сәлем Hello");

    // 5. Fill on password input MUST FAIL CLOSED with `PasswordFillRefused` mentioning `session_login`!
    let pw_err = engine
        .fill_ref("e2", "never-type-me")
        .await
        .expect_err("password fill must fail closed");
    assert!(matches!(pw_err, PageError::PasswordFillRefused));
    assert!(pw_err.to_string().contains("session_login"));

    // Invalid controls must stop at metadata. Focus failures must stop before insertion.
    for (case, expected_calls) in [
        ("hidden", 1),
        ("invisible", 1),
        ("disabled", 1),
        ("readonly", 1),
        ("checkbox", 1),
        ("file", 1),
        ("radio", 1),
        ("number", 1),
        ("date", 1),
        ("no-focus", 2),
        ("exception", 2),
        ("lost-focus", 3),
        ("missing", 3),
        ("non-boolean", 3),
    ] {
        let result = engine
            .fill_selector(&format!("#fill-{case}"), "blocked")
            .await;
        assert!(
            matches!(result, Err(PageError::ActionFailed(_))),
            "{case}: {result:?}"
        );
        let log = server.log.lock().expect("lock");
        assert_eq!(log.released_objects.last().map(String::as_str), Some(case));
        assert_eq!(
            log.calls
                .iter()
                .filter(|call| call.method == "Runtime.callFunctionOn"
                    && call.params["objectId"] == case)
                .count(),
            expected_calls,
            "{case}"
        );
    }
    assert!(matches!(
        engine.fill_selector("#fill-commit-error", "").await,
        Err(PageError::ActionFailed(_))
    ));
    for case in ["otp", "padded-password"] {
        assert!(matches!(
            engine
                .fill_selector(&format!("#fill-{case}"), "blocked")
                .await,
            Err(PageError::PasswordFillRefused)
        ));
    }
    {
        let log = server.log.lock().expect("lock");
        let mut occurrences = 0;
        for call in &log.calls {
            let params = call.params.to_string();
            assert!(!params.contains("never-type-me") && !params.contains("blocked"));
            occurrences += params.matches("Привет").count();
        }
        assert_eq!(occurrences, 1, "value only belongs in the commit argument");
    }
    // Even a successful verify cannot authorize typing into the active window.
    for case in ["late-blur", "commit-cdp-error"] {
        let error = engine
            .fill_selector(&format!("#fill-{case}"), "synthetic-echoed-text")
            .await
            .expect_err("commit must fail");
        assert!(!error.to_string().contains("synthetic-echoed-text"));
        assert_fill_commit(&server, case, "synthetic-echoed-text");
    }
    let cleared = engine.fill_ref("e1", "").await.expect("clear text input");
    assert_eq!(cleared.char_count, 0);
    assert_fill_commit(&server, "obj-1001", "");
    let controls = [
        "invalid-type",
        "search",
        "email",
        "tel",
        "url",
        "textarea",
        "editable",
    ];
    for case in controls {
        let filled = engine
            .fill_selector(&format!("#fill-{case}"), case)
            .await
            .expect("fillable");
        assert_eq!(filled.char_count, case.len());
        assert_fill_commit(&server, case, case);
    }

    // 6. Inspect: normal input scrubs tokens; password input STRICTLY omits `.value`!
    let normal_insp = engine.inspect_ref("e1").await.expect("inspect e1");
    assert_eq!(
        normal_insp.input_state.value.as_deref(),
        Some("Alice Bearer [REDACTED]")
    );
    let pw_insp = engine.inspect_ref("e2").await.expect("inspect e2");
    assert_eq!(pw_insp.input_state.value, None);
    let pw_json = serde_json::to_string(&pw_insp).expect("serialize inspect");
    assert!(!pw_json.contains("LEAK_IF_NOT_STRIPPED"));

    // 7. Logs: live CDP console/exception/network events scrubbed & consecutive-folded!
    for _ in 0..3 {
        server
            .event_tx
            .send(json!({
                "sessionId": "S-MAIN",
                "method": "Runtime.consoleAPICalled",
                "params": {
                    "type": "warning",
                    "args": [{ "value": "retry with Authorization: Bearer secret_console_tok_99" }]
                }
            }))
            .expect("send console event");
    }
    server
        .event_tx
        .send(json!({
            "sessionId": "S-MAIN",
            "method": "Network.responseReceived",
            "params": {
                "requestId": "r-500",
                "response": {
                    "status": 502,
                    "url": "https://api.example.org/data?api_key=leak999&ok=1"
                }
            }
        }))
        .expect("send network event");

    for _ in 0..20 {
        if engine.client().logs_snapshot().len() >= 4 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    let folded = engine.logs(&GetLatestLogsOptions {
        fold_consecutive: true,
        ..GetLatestLogsOptions::default()
    });
    assert_eq!(folded.len(), 2);
    assert_eq!(folded[0].count, 3);
    assert_eq!(folded[0].level, LogLevel::Warn);
    assert!(!folded[0].text.contains("secret_console_tok_99"));
    assert!(folded[0].text.contains("[REDACTED]"));
    assert_eq!(folded[1].source, LogSource::Network);
    assert_eq!(folded[1].status, Some(502));
    assert!(!folded[1].text.contains("leak999"));
    assert!(folded[1].text.contains("ok=1"));

    // 8. 24-wide batched labeled screenshot + viewport override + guaranteed cleanup!
    let released_before = server.log.lock().expect("lock").released_objects.len();
    let shot = engine
        .screenshot(ScreenshotOptions {
            format: ScreenshotFormat::Png,
            viewport: Some(ViewportOverride {
                width: 800,
                height: 600,
                dpr: 2.0,
                mobile: false,
            }),
            with_accessibility_labels: true,
            max_labels: 100,
            snapshot: Some(snap),
            ..ScreenshotOptions::default()
        })
        .await
        .expect("labeled screenshot");

    // Decoded PNG matches IHDR 2x3 dimensions.
    assert_eq!(shot.width, 2);
    assert_eq!(shot.height, 3);
    assert_eq!(read_png_dimensions(&shot.bytes), Some((2, 3)));
    assert_eq!(shot.bytes, decode_base64(SAMPLE_PNG_2X3_B64).expect("b64"));
    // 29 visible badges placed, 3 clipped/offscreen skipped, ZERO cropped badges!
    assert_eq!(shot.badge_count, 29);
    assert_eq!(shot.clipped_skipped, 3);
    assert_eq!(shot.clipped_badge_count, 0);
    assert!(shot.labels.iter().all(|b| !b.badge_cropped));

    // ALL 32 resolved remote objects in the screenshot batches MUST have been released,
    // AND overlay, inspector stylesheet, and device metrics override MUST be cleaned up!
    {
        let guard = server.log.lock().expect("lock");
        let released_during_shot = guard.released_objects.len() - released_before;
        assert_eq!(released_during_shot, 32);
        assert!(!guard.overlay_present, "a11y overlay must be removed");
        assert!(
            !guard.device_metrics_active,
            "device metrics override must be cleared"
        );
        assert!(
            guard.stylesheet_text.is_empty(),
            "inspector stylesheet must be cleared"
        );
    }

    // Ring buffer capacity enforcement (500 FIFO drop-oldest).
    let mut synthetic_logs = Vec::new();
    for i in 0..520_u64 {
        engine.client().push_log(CapturedPageLog {
            timestamp_ms: i,
            page_url: "https://example.org/".to_owned(),
            source: LogSource::Console,
            level: LogLevel::Info,
            text: format!("entry-{i}"),
            method: None,
            request_url: None,
            status: None,
        });
        synthetic_logs.push(CapturedPageLog {
            timestamp_ms: i,
            page_url: "https://example.org/".to_owned(),
            source: LogSource::Console,
            level: LogLevel::Info,
            text: "repeat".to_owned(),
            method: None,
            request_url: None,
            status: None,
        });
    }
    let buffered = engine.client().logs_snapshot();
    assert_eq!(buffered.len(), 500);
    assert_eq!(buffered.first().expect("first").text, "entry-20");
    assert_eq!(buffered.last().expect("last").text, "entry-519");

    let pure_folded = filter_and_fold_logs(
        &synthetic_logs,
        &GetLatestLogsOptions {
            fold_consecutive: true,
            ..GetLatestLogsOptions::default()
        },
    );
    assert_eq!(pure_folded.len(), 1);
    assert_eq!(pure_folded[0].count, 520);

    // Pure badge placement edge-clamping & collision avoidance check.
    let edge_candidates = vec![
        BadgeCandidate {
            ref_id: "e1".to_owned(),
            role: "button".to_owned(),
            name: "TopLeft".to_owned(),
            element_box: Rect {
                x: 0.0,
                y: 0.0,
                width: 40.0,
                height: 20.0,
            },
            clipped_box: Some(Rect {
                x: 0.0,
                y: 0.0,
                width: 40.0,
                height: 20.0,
            }),
            clipped_by_ancestor: false,
        },
        BadgeCandidate {
            ref_id: "e2".to_owned(),
            role: "button".to_owned(),
            name: "TopLeftOverlap".to_owned(),
            element_box: Rect {
                x: 0.0,
                y: 0.0,
                width: 40.0,
                height: 20.0,
            },
            clipped_box: Some(Rect {
                x: 0.0,
                y: 0.0,
                width: 40.0,
                height: 20.0,
            }),
            clipped_by_ancestor: false,
        },
        BadgeCandidate {
            ref_id: "e3".to_owned(),
            role: "link".to_owned(),
            name: "BottomRight".to_owned(),
            element_box: Rect {
                x: 780.0,
                y: 585.0,
                width: 40.0,
                height: 20.0,
            },
            clipped_box: Some(Rect {
                x: 780.0,
                y: 585.0,
                width: 40.0,
                height: 20.0,
            }),
            clipped_by_ancestor: false,
        },
    ];
    let (placements, cropped, skipped) =
        compute_badge_placements(&edge_candidates, 800.0, 600.0, 2.0);
    assert_eq!(placements.len(), 3);
    assert_eq!(cropped, 0);
    assert_eq!(skipped, 0);
    assert_ne!(placements[0].badge_box, placements[1].badge_box);

    engine.press_key("Enter").await.expect("press Enter");
    engine
        .press_key("Control+a")
        .await
        .expect("press Control+a");

    // Live AF_UNIX markdown, clean_html, and select_option_ref.
    let live_md = engine
        .markdown(MarkdownExtractionOptions::default())
        .await
        .expect("live markdown");
    assert!(live_md.markdown.contains("# Сәлем Workspace"));
    assert!(
        live_md
            .markdown
            .contains("Live DOM extracted over AF_UNIX.")
    );
    assert!(!live_md.url.contains("dom_secret_7"));
    assert!(live_md.url.contains("ok=1"));

    let live_html = engine
        .clean_html(CleanHtmlOptions::default())
        .await
        .expect("live clean html");
    assert!(live_html.html.contains("<h1>Сәлем Workspace</h1>"));

    let selected = engine
        .select_option_ref("e3", "kz")
        .await
        .expect("select option");
    assert_eq!(selected.selected_value, "kz");
    assert_eq!(selected.selected_label, "Қазақстан");

    // Verify `fill_selector` also fails closed on password input AND releases remote object.
    let rel_before_pw_sel = server.log.lock().expect("lock").released_objects.len();
    let pw_sel_err = engine
        .fill_selector("#secret-pw", "blocked")
        .await
        .expect_err("password fill_selector must fail closed");
    assert!(matches!(pw_sel_err, PageError::PasswordFillRefused));
    assert!(server.log.lock().expect("lock").released_objects.len() > rel_before_pw_sel);

    // The labeled screenshot also populated the ref cache. Even a reload at
    // the same URL invalidates actions, while the text remains useful for diff.
    assert!(engine.resolve_ref("e3").is_ok());
    engine
        .navigate(
            "https://app.example.org/dashboard",
            WaitForPageLoadOptions {
                network_idle_ms: 10,
                timeout_ms: 2_000,
                ..Default::default()
            },
        )
        .await
        .expect("reload");
    let calls = server.log.lock().expect("lock").calls.len();
    assert!(matches!(
        engine.click_ref("e3").await,
        Err(PageError::TargetNotFound(_))
    ));
    assert_eq!(server.log.lock().expect("lock").calls.len(), calls);
    let refreshed = engine
        .snapshot_diff(SnapshotOptions::default())
        .await
        .expect("refresh");
    assert!(refreshed.diff.is_some());
    assert!(engine.resolve_ref("e3").is_ok());
    // A page can navigate independently of a page_navigate command.
    server
        .event_tx
        .send(json!({
            "sessionId": "S-MAIN", "method":"Page.frameNavigated",
            "params":{"frame":{"id":"F-MAIN","url":"https://app.example.org/next"}}
        }))
        .expect("navigation event");
    engine
        .client()
        .send("Page.getFrameTree", json!({}))
        .await
        .expect("event barrier");
    assert!(matches!(
        engine.resolve_ref("e3"),
        Err(PageError::TargetNotFound(_))
    ));

    engine
        .close(false, Some("test_complete"))
        .await
        .expect("close");
}

// A document can have several controls, only one of which disappears during export.
const ENTRY_ONE: &str = "11111111-1111-4111-8111-111111111111";
const ENTRY_TWO: &str = "22222222-2222-4222-8222-222222222222";

fn saved_ref_server(mode: &'static str, entry: &'static str) -> MockCdpServer {
    MockCdpServer::start(SAMPLE_TOKEN, saved_ref_handler(mode, entry))
}

fn reads_history_entry(params: &Value) -> bool {
    params["functionDeclaration"]
        .as_str()
        .is_some_and(|s| s.contains("currentEntry"))
}

fn saved_ref_handler(mode: &'static str, entry: &'static str) -> MockHandler {
    Arc::new(move |call, _, events| {
        let url = "https://app.example/view";
        let params = &call.params;
        match call.method.as_str() {
            "Target.setAutoAttach" if call.session_id.is_none() => {
                events
                    .send(json!({"method":"Target.attachedToTarget","params":{
                        "sessionId":"main","targetInfo":{"targetId":"root","type":"page","url":url}
                    }}))
                    .expect("attach");
            }
            "Page.getFrameTree" if mode == "inline" => {
                return Ok(json!({"frameTree":{"frame":{"id":"root","url":url},
                    "childFrames":[{"frame":{"id":"nested","parentId":"root","url":"https://app.example/frame"}}]
                }}));
            }
            "Page.getFrameTree" => {
                return Ok(json!({"frameTree":{"frame":{"id":"root","url":url}}}));
            }
            "Accessibility.getFullAXTree" if mode == "unlinked" => {
                return Ok(json!({"nodes":[
                    {"nodeId":"1","frameId":"root","role":{"value":"RootWebArea"},"childIds":["2"]},
                    {"nodeId":"2","parentId":"1","role":{"value":"button"},"name":{"value":"Parent"},"backendDOMNodeId":40},
                    {"nodeId":"3","role":{"value":"RootWebArea"},"childIds":["4"]},
                    {"nodeId":"4","parentId":"3","role":{"value":"button"},"name":{"value":"Unlinked"},"backendDOMNodeId":41}
                ]}));
            }
            "Accessibility.getFullAXTree" if mode == "inline" => {
                assert!(
                    params.get("frameId").is_none(),
                    "inline frame already captured"
                );
                return Ok(json!({"nodes":[
                    {"nodeId":"1","frameId":"root","role":{"value":"RootWebArea"},"childIds":["2","3","6"]},
                    {"nodeId":"2","parentId":"1","role":{"value":"button"},"name":{"value":"Parent"},"backendDOMNodeId":40},
                    {"nodeId":"3","frameId":"nested","parentId":"1","role":{"value":"RootWebArea"},"childIds":["4","5"]},
                    {"nodeId":"4","frameId":"nested","parentId":"3","role":{"value":"button"},"name":{"value":"Explicit"},"backendDOMNodeId":41},
                    {"nodeId":"5","parentId":"3","role":{"value":"button"},"name":{"value":"Inherited"},"backendDOMNodeId":42},
                    {"nodeId":"6","parentId":"1","frameId":"gone","role":{"value":"button"},"name":{"value":"Gone"},"backendDOMNodeId":43}
                ]}));
            }
            "Accessibility.getFullAXTree" => {
                return Ok(json!({"nodes":[
                    {"nodeId":"1","role":{"value":"RootWebArea"},"childIds":["2","3","4"]},
                    {"nodeId":"2","parentId":"1","role":{"value":"button"},"name":{"value":"First"},"backendDOMNodeId":41},
                    {"nodeId":"3","parentId":"1","role":{"value":"button"},"name":{"value":"Second"},"backendDOMNodeId":42},
                    {"nodeId":"4","parentId":"1","role":{"value":"button"},"name":{"value":"Third"},"backendDOMNodeId":43}
                ]}));
            }
            "DOM.resolveNode" => {
                if mode == "missing" && params["backendNodeId"] == 41 {
                    return Err((-32000, "Node disappeared".into()));
                }
                return Ok(
                    json!({"object":{"objectId":format!("node{}",params["backendNodeId"])}}),
                );
            }
            "Emulation.setFocusEmulationEnabled" if mode == "no-emulation" => {
                return Err((-32601, "Method not found".into()));
            }
            "Emulation.setFocusEmulationEnabled" => return Ok(json!({})),
            "Runtime.evaluate"
                if params["expression"]
                    .as_str()
                    .is_some_and(|s| s.contains("document.querySelector")) =>
            {
                return Ok(json!({"result":{"objectId":"node41"}}));
            }
            "Runtime.callFunctionOn" if reads_history_entry(params) => {
                let first = params["objectId"] == "node41";
                return match mode {
                    "read" if first => Err((-32000, "Context changed".into())),
                    "no-value" if first => Ok(json!({"result":{}})),
                    "null" if first => Ok(json!({"result":{"value":null}})),
                    "exception" if first => {
                        Ok(json!({"exceptionDetails":{},"result":{"value":null}}))
                    }
                    "failed" => Err((-32000, "No context".into())),
                    "unavailable" => Ok(json!({"result":{"value":null}})),
                    "inline" if params["objectId"] != "node40" => {
                        Ok(json!({"result":{"value":ENTRY_TWO}}))
                    }
                    _ => Ok(json!({"result":{"value":entry}})),
                };
            }
            "Runtime.callFunctionOn" => {
                if params["functionDeclaration"]
                    .as_str()
                    .is_some_and(|s| s.contains("scrollIntoView"))
                {
                    return Ok(json!({"result":{"value":{"x":1,"y":1,"tagName":"button"}}}));
                }
                return Ok(json!({"result":{"value":{
                    "id":params["objectId"], "tagName":"button","classList":[],"textPreview":"",
                    "boundingBox":{"x":0,"y":0,"width":2,"height":2},"viewportVisible":true,"clippedByAncestors":false,
                    "scroll":{"scrollTop":0,"scrollLeft":0,"scrollWidth":2,"scrollHeight":2,"clientWidth":2,"clientHeight":2,
                        "overflowX":"visible","overflowY":"visible","hasHorizontalOverflow":false,"hasVerticalOverflow":false},
                    "computedStyles":{},"aria":{"tabIndex":0},"inputState":{"isFormControl":false}
                }}}));
            }
            _ => {}
        }
        Ok(json!({}))
    })
}

async fn saved_ref_engine(server: &MockCdpServer) -> PageEngine {
    PageEngine::connect_unix(
        &server.socket_path,
        SAMPLE_TOKEN,
        CdpClientConfig::default(),
    )
    .await
    .expect("connect")
}

#[tokio::test]
async fn unlinked_ax_document_cannot_borrow_the_main_frame() {
    let server = saved_ref_server("unlinked", ENTRY_ONE);
    let engine = saved_ref_engine(&server).await;
    let snapshot = engine
        .snapshot_for_export(SnapshotOptions::default())
        .await
        .expect("export");
    assert_eq!(engine.inspect_ref("e1").await.expect("parent").id, "node40");
    assert!(matches!(
        engine.inspect_ref("e2").await,
        Err(PageError::TargetNotFound(_))
    ));
    let unlinked = &snapshot.refs["e2"];
    assert!(unlinked.frame_id.is_none() && unlinked.frame_url.is_none());
    assert!(unlinked.history_entry_id.is_none());
    {
        let log = server.log.lock().expect("log");
        assert!(!log.calls.iter().any(|call| {
            call.method == "DOM.resolveNode" && call.params["backendNodeId"] == 41
        }));
    }
    engine.close(false, Some("done")).await.expect("close");
}

const NESTED_URL: &str = "https://widget.example/nested";

fn nested_oopif_server(
    session: &'static str,
    nested_url: Option<&'static str>,
    nested_entry: Option<&'static str>,
) -> MockCdpServer {
    const OUTER_URL: &str = "https://widget.example/";
    let common = saved_ref_handler("ok", ENTRY_ONE);
    let handler: MockHandler = Arc::new(move |call, log, events| {
        let child = call.session_id.as_deref() == Some(session);
        match call.method.as_str() {
            "Target.setAutoAttach" if call.session_id.as_deref() == Some("main") => {
                events.send(json!({"sessionId":"main","method":"Target.attachedToTarget","params":{
                    "sessionId":session,"targetInfo":{"targetId":"remote","type":"iframe","url":OUTER_URL}
                }})).expect("attach remote");
                Ok(json!({}))
            }
            "Page.getFrameTree" if child => {
                let mut children = vec![
                    json!({"frame":{"id":"sibling","parentId":"remote","url":"https://widget.example/sibling"}}),
                ];
                if let Some(url) = nested_url {
                    children.push(json!({"frame":{"id":"nested","parentId":"remote","url":url}}));
                }
                Ok(json!({"frameTree":{
                    "frame":{"id":"remote","parentId":"root","url":OUTER_URL},
                    "childFrames":children
                }}))
            }
            "Accessibility.getFullAXTree" if child => Ok(json!({"nodes":[
                {"nodeId":"1","frameId":"remote","role":{"value":"RootWebArea"},"childIds":["2","3","5"]},
                {"nodeId":"2","parentId":"1","role":{"value":"button"},"name":{"value":"Outer"},"backendDOMNodeId":41},
                {"nodeId":"3","parentId":"1","frameId":"nested","role":{"value":"RootWebArea"},"childIds":["4"]},
                {"nodeId":"4","parentId":"3","role":{"value":"button"},"name":{"value":"Nested"},"backendDOMNodeId":42},
                {"nodeId":"5","parentId":"1","frameId":"sibling","role":{"value":"RootWebArea"},"childIds":["6"]},
                {"nodeId":"6","parentId":"5","role":{"value":"button"},"name":{"value":"Sibling"},"backendDOMNodeId":43}
            ]})),
            "Accessibility.getFullAXTree" => Ok(json!({"nodes":[
                {"nodeId":"1","frameId":"root","role":{"value":"RootWebArea"},"childIds":["2"]},
                {"nodeId":"2","parentId":"1","role":{"value":"button"},"name":{"value":"Parent"},"backendDOMNodeId":40}
            ]})),
            // The backend node survives history changes, but only in the live OOPIF session.
            "DOM.resolveNode" if !child && call.params["backendNodeId"] == 42 => {
                Err((-32000, "Nested node requires the live child session".into()))
            }
            "Runtime.callFunctionOn"
                if call.params["objectId"] == "node42" && reads_history_entry(&call.params) =>
            {
                Ok(json!({"result":{"value":nested_entry}}))
            }
            _ => common(call, log, events),
        }
    });
    MockCdpServer::start(SAMPLE_TOKEN, handler)
}

fn assert_focus_before_input(
    server: &MockCdpServer,
    method: &str,
    first_event: &str,
    sessions: &[&str],
) {
    let log = server.log.lock().expect("log");
    assert!(log.calls.iter().all(|c| c.method != "Page.bringToFront"));
    let mut calls = log
        .calls
        .iter()
        .filter(|c| c.method == "Emulation.setFocusEmulationEnabled" || c.method == method);
    for &session in sessions {
        let focus = calls.next().expect("focus before input");
        assert_eq!(focus.method, "Emulation.setFocusEmulationEnabled");
        assert_eq!(focus.params, json!({"enabled": true}));
        assert_eq!(focus.session_id.as_deref(), Some(session));
    }
    let first = calls.next().expect("first input event");
    assert_eq!(first.method, method);
    assert_eq!(first.params["type"], first_event);
    assert_eq!(first.session_id.as_deref(), sessions.last().copied());
    assert!(calls.all(|c| c.method == method));
}

#[tokio::test]
async fn click_ref_and_selector_emulate_focus_before_mouse_input() {
    let server = saved_ref_server("ok", ENTRY_ONE);
    let engine = saved_ref_engine(&server).await;
    engine
        .snapshot(SnapshotOptions::default())
        .await
        .expect("snapshot");
    engine.click_ref("e1").await.expect("click ref");
    assert_focus_before_input(&server, "Input.dispatchMouseEvent", "mouseMoved", &["main"]);

    server.log.lock().expect("log").calls.clear();
    engine
        .click_selector("button")
        .await
        .expect("click selector");
    assert_focus_before_input(&server, "Input.dispatchMouseEvent", "mouseMoved", &["main"]);
    engine.close(false, Some("done")).await.expect("close");
}

#[tokio::test]
async fn press_key_emulates_focus_before_each_key_down() {
    let server = saved_ref_server("ok", ENTRY_ONE);
    let engine = saved_ref_engine(&server).await;
    for (key, down) in [("Tab", "rawKeyDown"), ("Enter", "keyDown")] {
        engine.press_key(key).await.expect("press key");
        assert_focus_before_input(&server, "Input.dispatchKeyEvent", down, &["main"]);
        server.log.lock().expect("log").calls.clear();
    }
    engine.close(false, Some("done")).await.expect("close");
}

#[tokio::test]
async fn oopif_click_emulates_focus_on_page_and_child_before_mouse_input() {
    let server = nested_oopif_server("child", Some(NESTED_URL), Some(ENTRY_TWO));
    let engine = saved_ref_engine(&server).await;
    engine
        .snapshot(SnapshotOptions::default())
        .await
        .expect("snapshot");
    engine.click_ref("e3").await.expect("click nested button");
    assert_focus_before_input(
        &server,
        "Input.dispatchMouseEvent",
        "mouseMoved",
        &["main", "child"],
    );
    engine.close(false, Some("done")).await.expect("close");
}

#[tokio::test]
async fn unsupported_focus_emulation_does_not_block_input() {
    let server = saved_ref_server("no-emulation", ENTRY_ONE);
    let engine = saved_ref_engine(&server).await;
    engine
        .click_selector("button")
        .await
        .expect("click selector");
    assert_focus_before_input(&server, "Input.dispatchMouseEvent", "mouseMoved", &["main"]);
    server.log.lock().expect("log").calls.clear();
    engine.press_key("Enter").await.expect("press Enter");
    assert_focus_before_input(&server, "Input.dispatchKeyEvent", "keyDown", &["main"]);
    engine.close(false, Some("done")).await.expect("close");
}

#[tokio::test]
async fn nested_oopif_same_url_navigation_expires_only_the_nested_ref() {
    let server = nested_oopif_server("child", Some(NESTED_URL), Some(ENTRY_TWO));
    let engine = saved_ref_engine(&server).await;
    engine
        .snapshot(SnapshotOptions::default())
        .await
        .expect("snapshot");
    assert_eq!(engine.inspect_ref("e3").await.expect("nested").id, "node42");
    server
        .event_tx
        .send(json!({
            "sessionId":"child","method":"Page.navigatedWithinDocument",
            "params":{"frameId":"nested","url":NESTED_URL}
        }))
        .expect("navigate nested frame");
    engine
        .client()
        .send("Page.getFrameTree", json!({}))
        .await
        .expect("event barrier");
    assert!(matches!(
        engine.inspect_ref("e3").await,
        Err(PageError::TargetNotFound(_))
    ));
    for (key, id) in [("e1", "node40"), ("e2", "node41"), ("e4", "node43")] {
        assert_eq!(engine.inspect_ref(key).await.expect("unaffected").id, id);
    }
    engine
        .snapshot(SnapshotOptions::default())
        .await
        .expect("recapture");
    assert_eq!(engine.inspect_ref("e3").await.expect("fresh").id, "node42");
    engine.close(false, Some("done")).await.expect("close");
}

async fn exported_oopif_refs(entry: Option<&'static str>) -> BTreeMap<String, SnapshotRefTarget> {
    let server = nested_oopif_server("old", Some(NESTED_URL), entry);
    let engine = saved_ref_engine(&server).await;
    let snapshot = engine
        .snapshot_for_export(SnapshotOptions::default())
        .await
        .expect("export");
    let serialized = serde_json::to_vec(&snapshot.refs).expect("serialize");
    engine.close(false, Some("done")).await.expect("close");
    serde_json::from_slice(&serialized).expect("parse")
}

#[tokio::test]
async fn nested_oopif_saved_ref_requires_live_frame_and_matching_history() {
    let refs = exported_oopif_refs(Some(ENTRY_TWO)).await;
    let outer = &refs["e2"];
    assert_eq!(outer.frame_id.as_deref(), Some("remote"));
    assert_eq!(outer.history_entry_id.as_deref(), Some(ENTRY_ONE));
    let saved = &refs["e3"];
    assert_eq!(saved.session_id.as_deref(), Some("old"));
    assert_eq!(saved.frame_id.as_deref(), Some("nested"));
    assert_eq!(saved.frame_url.as_deref(), Some(NESTED_URL));
    assert_eq!(saved.history_entry_id.as_deref(), Some(ENTRY_TWO));
    assert_eq!(refs["e4"].frame_id.as_deref(), Some("sibling"));

    for (url, entry) in [
        (Some(NESTED_URL), Some(ENTRY_TWO)),
        (Some(NESTED_URL), Some(ENTRY_ONE)),
        (Some(NESTED_URL), None),
        (Some("https://widget.example/changed"), Some(ENTRY_TWO)),
        (None, Some(ENTRY_TWO)),
    ] {
        let other = nested_oopif_server("new", url, entry);
        let fresh = saved_ref_engine(&other).await;
        let result = inspect_ref(fresh.client(), saved).await;
        if url == Some(NESTED_URL) && entry == Some(ENTRY_TWO) {
            assert_eq!(result.expect("matching nested document").id, "node42");
        } else {
            assert!(
                matches!(result, Err(PageError::TargetNotFound(_))),
                "{url:?} {entry:?}"
            );
        }
        fresh.close(false, Some("done")).await.expect("close");
    }
}

#[tokio::test]
async fn nested_oopif_without_history_cannot_restore_a_saved_ref() {
    let saved = exported_oopif_refs(None).await;
    assert!(saved["e3"].history_entry_id.is_none());
    let other = nested_oopif_server("new", Some(NESTED_URL), Some(ENTRY_TWO));
    let fresh = saved_ref_engine(&other).await;
    assert_eq!(
        inspect_ref(fresh.client(), &saved["e2"])
            .await
            .expect("outer")
            .id,
        "node41"
    );
    assert!(matches!(
        inspect_ref(fresh.client(), &saved["e3"]).await,
        Err(PageError::TargetNotFound(_))
    ));
    fresh.close(false, Some("done")).await.expect("close");
}

#[tokio::test]
async fn inline_frame_refs_share_child_identity_and_expire_together() {
    let server = saved_ref_server("inline", ENTRY_ONE);
    let engine = saved_ref_engine(&server).await;
    let snapshot = engine
        .snapshot_for_export(SnapshotOptions::default())
        .await
        .expect("export");
    assert_eq!(snapshot.refs.len(), 4);
    // A missing child URL makes only that reference unusable.
    assert!(snapshot.refs["e4"].frame_url.is_none());
    assert!(snapshot.refs["e4"].history_entry_id.is_none());
    assert!(matches!(
        engine.inspect_ref("e4").await,
        Err(PageError::TargetNotFound(_))
    ));
    assert_eq!(
        snapshot.refs["e1"].history_entry_id.as_deref(),
        Some(ENTRY_ONE)
    );
    for key in ["e2", "e3"] {
        let target = &snapshot.refs[key];
        assert_eq!(target.frame_id.as_deref(), Some("nested"));
        assert_eq!(
            target.frame_url.as_deref(),
            Some("https://app.example/frame")
        );
        assert_eq!(target.history_entry_id.as_deref(), Some(ENTRY_TWO));
        assert!(engine.inspect_ref(key).await.is_ok());
    }
    server
        .event_tx
        .send(
            json!({"sessionId":"main","method":"Page.navigatedWithinDocument",
        "params":{"frameId":"nested","url":"https://app.example/frame?next"}}),
        )
        .expect("event");
    engine
        .client()
        .send("Page.getFrameTree", json!({}))
        .await
        .expect("event barrier");
    for key in ["e2", "e3"] {
        assert!(matches!(
            engine.resolve_ref(key),
            Err(PageError::TargetNotFound(_))
        ));
    }
    assert_eq!(engine.inspect_ref("e1").await.expect("parent").id, "node40");
    engine.close(false, Some("done")).await.expect("close");
}

#[tokio::test]
async fn saved_history_recovers_and_checks_the_entry_on_a_new_connection() {
    for mode in ["ok", "missing", "read", "exception", "no-value", "null"] {
        let server = saved_ref_server(mode, ENTRY_ONE);
        let engine = saved_ref_engine(&server).await;
        let snapshot = engine
            .snapshot_for_export(SnapshotOptions::default())
            .await
            .expect("export");
        assert_eq!(snapshot.refs.len(), 3);
        for target in snapshot.refs.values() {
            assert_eq!(
                target.history_entry_id.as_deref(),
                Some(ENTRY_ONE),
                "{mode}"
            );
        }
        {
            let log = server.log.lock().expect("log");
            let tried: Vec<_> = log
                .calls
                .iter()
                .filter(|c| c.method == "DOM.resolveNode")
                .map(|c| c.params["backendNodeId"].as_i64().expect("node"))
                .collect();
            assert_eq!(tried, if mode == "ok" { vec![41] } else { vec![41, 42] });
            assert_eq!(
                log.released_objects.len(),
                if mode == "missing" { 1 } else { tried.len() }
            );
        }
        let saved: SnapshotRefTarget =
            serde_json::from_value(serde_json::to_value(&snapshot.refs["e2"]).expect("serialize"))
                .expect("parse");
        // A CSS hint alone cannot identify the original element after export.
        let hint = SnapshotRefTarget {
            backend_dom_node_id: None,
            history_entry_id: None,
            css_selector: Some("button".into()),
            ..saved.clone()
        };
        let before = server.log.lock().expect("log").calls.len();
        assert!(matches!(
            inspect_ref(engine.client(), &hint).await,
            Err(PageError::TargetNotFound(_))
        ));
        assert_eq!(server.log.lock().expect("log").calls.len(), before);
        engine.close(false, Some("done")).await.expect("close");
        for entry in [ENTRY_ONE, ENTRY_TWO] {
            let other = saved_ref_server("ok", entry);
            let fresh = saved_ref_engine(&other).await;
            let result = inspect_ref(fresh.client(), &saved).await;
            if entry == ENTRY_ONE {
                assert_eq!(result.expect("matching history").id, "node42");
            } else {
                assert!(matches!(result, Err(PageError::TargetNotFound(_))));
            }
            assert_eq!(other.log.lock().expect("log").released_objects, ["node42"]);
            fresh.close(false, Some("done")).await.expect("close");
        }
    }
}

#[tokio::test]
async fn saved_history_distinguishes_unavailable_entries_from_failed_probes() {
    for mode in ["unavailable", "failed"] {
        let server = saved_ref_server(mode, ENTRY_ONE);
        let engine = saved_ref_engine(&server).await;
        let result = engine.snapshot_for_export(SnapshotOptions::default()).await;
        if mode == "unavailable" {
            assert!(
                result
                    .expect("no entry provided")
                    .refs
                    .values()
                    .all(|r| r.history_entry_id.is_none())
            );
        } else {
            assert!(matches!(result, Err(PageError::TargetNotFound(_))));
            assert!(engine.last_snapshot().is_none());
            assert_eq!(
                server.log.lock().expect("log").released_objects,
                ["node41", "node42"]
            );
        }
        engine.close(false, Some("done")).await.expect("close");
    }
}

#[tokio::test]
async fn serialized_refs_require_current_frame_before_node_lookup() {
    let handler: MockHandler = Arc::new(|call, _, events| {
        match call.method.as_str() {
            "Target.setAutoAttach" if call.session_id.is_none() => {
                events.send(json!({"method":"Target.attachedToTarget","params":{
                    "sessionId":"main", "targetInfo":{"targetId":"page","type":"page","url":"https://app.example/old"}
                }})).expect("attach");
            }
            "Page.getFrameTree" => {
                return Ok(json!({"frameTree":{
                    "frame":{"id":"page","url":"https://app.example/new"},
                    "childFrames":[{"frame":{"id":"nested","url":"https://app.example/frame","urlFragment":"#next"}}]
                }}));
            }
            "DOM.resolveNode" => return Ok(json!({"object":{"objectId":"surviving-node"}})),
            "Runtime.callFunctionOn" => {
                assert!(
                    call.params["functionDeclaration"]
                        .as_str()
                        .is_some_and(|s| s.contains("currentEntry"))
                );
                return Ok(json!({"result":{"value":"11111111-1111-4111-8111-111111111111"}}));
            }
            _ => {}
        }
        Ok(json!({}))
    });
    let server = MockCdpServer::start(SAMPLE_TOKEN, handler);
    let engine = PageEngine::connect_unix(
        &server.socket_path,
        SAMPLE_TOKEN,
        CdpClientConfig::default(),
    )
    .await
    .expect("connect");
    for (frame, url) in [
        ("page", "https://app.example/old"),
        ("nested", "https://app.example/frame#old"),
        ("missing", "https://app.example/new"),
        ("nested", "https://app.example/new"),
    ] {
        let target: SnapshotRefTarget = serde_json::from_value(json!({
            "ref_id":"e1","role":"button","name":"Save","frame_id":frame,"frame_url":url,
            "backend_dom_node_id":42,"css_selector":"button","is_unique_id":false,
            "is_unique_test_id":false,"in_shadow_dom":false,"nth_index":0
        }))
        .expect("saved ref");
        assert!(matches!(
            inspect_ref(engine.client(), &target).await,
            Err(PageError::TargetNotFound(_))
        ));
    }
    assert!(
        !server
            .log
            .lock()
            .expect("log")
            .calls
            .iter()
            .any(|call| matches!(
                call.method.as_str(),
                "DOM.resolveNode" | "Runtime.callFunctionOn"
            ))
    );
    // The frame, URL and node still match, but the entry changed while disconnected.
    let target: SnapshotRefTarget = serde_json::from_value(json!({
        "ref_id":"e1","role":"button","name":"Save","frame_id":"page",
        "frame_url":"https://app.example/new","history_entry_id":"22222222-2222-4222-8222-222222222222",
        "backend_dom_node_id":42,"is_unique_id":false,"is_unique_test_id":false,
        "in_shadow_dom":false,"nth_index":0
    })).expect("same URL ref");
    assert!(matches!(
        inspect_ref(engine.client(), &target).await,
        Err(PageError::TargetNotFound(_))
    ));
    assert_eq!(
        server.log.lock().expect("log").released_objects,
        ["surviving-node"]
    );
    engine.close(false, Some("done")).await.expect("close");
}

#[tokio::test]
async fn serialized_child_ref_requires_unique_live_frame_and_backend_node() {
    use oxi_browser_use::page::click_ref;
    let handler: MockHandler = Arc::new(|call, _, events| {
        match call.method.as_str() {
            "Target.setAutoAttach" if call.session_id.is_none() => {
                events.send(json!({"method":"Target.attachedToTarget","params":{
                    "sessionId":"main", "targetInfo":{"targetId":"page","type":"page","url":"https://app.example/"}
                }})).expect("attach page");
            }
            "Target.setAutoAttach" => {
                for (sid, id) in [("new", "frame"), ("old", "other")] {
                    events.send(json!({"sessionId":"main","method":"Target.attachedToTarget","params":{
                        "sessionId":sid, "targetInfo":{"targetId":id,"type":"iframe","url":"https://widget.example/"}
                    }})).expect("attach child");
                }
            }
            "DOM.resolveNode" if call.params["backendNodeId"] == 42 => {
                return Ok(json!({"object":{"objectId":"button"}}));
            }
            "Emulation.setFocusEmulationEnabled" => return Ok(json!({})),
            "Runtime.callFunctionOn" => return Ok(json!({"result":{"value":{"x":5,"y":6}}})),
            "Runtime.evaluate" => return Ok(json!({"result":{"objectId":"lookalike"}})),
            _ => {}
        }
        Ok(json!({}))
    });
    let server = MockCdpServer::start(SAMPLE_TOKEN, handler);
    let engine = PageEngine::connect_unix(
        &server.socket_path,
        SAMPLE_TOKEN,
        CdpClientConfig::default(),
    )
    .await
    .expect("connect");
    let client = engine.client();
    // The old connection's session ID now belongs to another frame at the same URL.
    let target: SnapshotRefTarget = serde_json::from_value(json!({
        "ref_id":"e1","role":"button","name":"Save","session_id":"old",
        "frame_id":"frame","frame_url":"https://widget.example/","backend_dom_node_id":42,
        "css_selector":"button","is_unique_id":false,"is_unique_test_id":false,
        "in_shadow_dom":false,"nth_index":0
    }))
    .expect("serialized ref");
    click_ref(client, &target).await.expect("rebind");
    {
        let log = server.log.lock().expect("lock");
        let clicks: Vec<_> = log
            .calls
            .iter()
            .filter(|c| c.method == "Input.dispatchMouseEvent")
            .collect();
        assert_eq!(clicks.len(), 3);
        assert!(
            clicks
                .iter()
                .all(|c| c.session_id.as_deref() == Some("new"))
        );
    }
    for invalid in [
        SnapshotRefTarget {
            frame_id: None,
            ..target.clone()
        },
        SnapshotRefTarget {
            frame_url: Some("https://widget.example/other".into()),
            ..target.clone()
        },
        SnapshotRefTarget {
            backend_dom_node_id: Some(43),
            ..target.clone()
        },
        SnapshotRefTarget {
            backend_dom_node_id: None,
            ..target.clone()
        },
    ] {
        assert!(matches!(
            click_ref(client, &invalid).await,
            Err(PageError::TargetNotFound(_))
        ));
    }
    server
        .event_tx
        .send(
            json!({"sessionId":"main","method":"Target.detachedFromTarget",
        "params":{"sessionId":"new"}}),
        )
        .expect("detach");
    client
        .send("Page.getFrameTree", json!({}))
        .await
        .expect("event barrier");
    assert!(matches!(
        click_ref(client, &target).await,
        Err(PageError::TargetNotFound(_))
    ));
    assert_eq!(
        server
            .log
            .lock()
            .expect("lock")
            .calls
            .iter()
            .filter(|c| c.method == "Input.dispatchMouseEvent")
            .count(),
        3
    );
    engine.close(false, Some("done")).await.expect("close");
}

#[tokio::test]
async fn screenshot_error_still_cleans_up_overlay_stylesheet_and_device_metrics() {
    let handler: MockHandler = Arc::new(|call, log, ev_tx| match call.method.as_str() {
        "Target.setAutoAttach" if call.session_id.is_none() => {
            let _ = ev_tx.send(json!({
                "method": "Target.attachedToTarget",
                "params": {
                    "sessionId": "S-ERR",
                    "targetInfo": { "targetId": "T-ERR", "type": "page", "title": "Err", "url": "https://example.org/" }
                }
            }));
            Ok(json!({}))
        }
        "Page.getFrameTree" => Ok(json!({
            "frameTree": { "frame": { "id": "F-1", "url": "https://example.org/" }, "childFrames": [] }
        })),
        "Accessibility.getFullAXTree" => Ok(json!({ "nodes": [] })),
        "DOM.getDocument" => Ok(json!({ "root": {
            "nodeId": 1, "backendNodeId": 1, "nodeType": 9, "nodeName": "#document"
        }})),
        "Emulation.setDeviceMetricsOverride" => {
            log.device_metrics_active = true;
            Ok(json!({}))
        }
        "Emulation.clearDeviceMetricsOverride" => {
            log.device_metrics_active = false;
            Ok(json!({}))
        }
        "CSS.createStyleSheet" => Ok(json!({ "styleSheetId": "sheet-err" })),
        "CSS.setStyleSheetText" => {
            log.stylesheet_text = call
                .params
                .get("text")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned();
            Ok(json!({}))
        }
        "Runtime.evaluate" => {
            let expr = call
                .params
                .get("expression")
                .and_then(Value::as_str)
                .unwrap_or_default();
            if expr.contains("data-oxi-a11y-overlay") && expr.contains("appendChild") {
                log.overlay_present = true;
                return Ok(json!({ "result": { "value": 0 } }));
            }
            if expr.contains("data-oxi-a11y-overlay") && expr.contains("remove()") {
                log.overlay_present = false;
                return Ok(json!({ "result": { "value": true } }));
            }
            Ok(json!({
                "result": { "value": {
                    "width": 640.0, "height": 480.0, "devicePixelRatio": 1.0,
                    "scrollX": 0.0, "scrollY": 0.0, "scrollWidth": 640.0, "scrollHeight": 480.0
                }}
            }))
        }
        "Page.captureScreenshot" => Err((-32000, "capture failed".to_owned())),
        _ => Ok(json!({})),
    });

    let server = MockCdpServer::start(SAMPLE_TOKEN, handler);
    let engine = PageEngine::connect_unix(
        &server.socket_path,
        SAMPLE_TOKEN,
        CdpClientConfig::default(),
    )
    .await
    .expect("connect");

    let err = engine
        .screenshot(ScreenshotOptions {
            viewport: Some(ViewportOverride {
                width: 640,
                height: 480,
                dpr: 1.0,
                mobile: false,
            }),
            with_accessibility_labels: true,
            ..ScreenshotOptions::default()
        })
        .await
        .expect_err("screenshot should fail");
    assert!(matches!(err, PageError::CdpCommand { .. }));

    let guard = server.log.lock().expect("lock");
    assert!(
        !guard.overlay_present,
        "overlay cleaned up after capture failure"
    );
    assert!(
        !guard.device_metrics_active,
        "device metrics cleared after capture failure"
    );
    assert!(
        guard.stylesheet_text.is_empty(),
        "stylesheet cleared after capture failure"
    );
}
