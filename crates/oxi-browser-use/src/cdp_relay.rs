//! Session-scoped CDP endpoint: browser-level emulation over owned tabs, fail-closed filtering,
//! and the authenticated WebSocket that serves it.
//!
//! [`RelayEngine`] is a synchronous state machine without I/O. [`run_relay`] connects it to one
//! WebSocket and one profile link.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use futures_util::{SinkExt, StreamExt};
use oxi_browser_use_contract::policy::{is_relay_protected_page_method, site_of_domain};
use oxi_browser_use_contract::{MAX_CDP_WS_MESSAGE_BYTES, MAX_TABS_PER_SESSION, Refusal};
use serde_json::{Map, Value, json};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::{mpsc, watch};
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::handshake::server::{
    Callback, ErrorResponse, Request as UpgradeRequest, Response as UpgradeResponse,
};
use tokio_tungstenite::tungstenite::http::{StatusCode, header};
use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;
use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;
use tokio_tungstenite::tungstenite::{Error as WsError, Message};
use url::{Host, Url};

use crate::cleanup::constant_time_eq;
use crate::error::refusal_code;
use crate::link::{ProfileLink, RelayInput, wait_for_flag};
use crate::security::{check_cdp_command, check_navigation_url, is_protected_page};
use crate::wire::{TabEventKind, TabInfo, WireError, object_or_empty};

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
const WRITE_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_CLIENT_MESSAGE_BYTES: usize = MAX_CDP_WS_MESSAGE_BYTES;
const NO_DIALOG_MESSAGE: &str = "no dialog is showing";
const MAX_MISSED_PONGS: u8 = 2;

/// Default WebSocket ping heartbeat interval for connected executors.
pub const DEFAULT_RELAY_PING_INTERVAL: Duration = Duration::from_secs(20);

/// Browser session behind an attached CDP session: a tab, or a flat child of it.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct Upstream {
    tab_id: i64,
    child: Option<String>,
}

#[derive(Debug, Default)]
struct RuntimeState {
    enabled: BTreeSet<String>,
    contexts: Vec<Value>,
}

#[derive(Debug)]
struct ChildTarget {
    tab_id: i64,
    parent_child: Option<String>,
    target_id: String,
    url: String,
}

#[derive(Debug, Clone)]
struct RelayTab {
    info: TabInfo,
    shared: bool,
    dialogs_seen: bool,
}

#[derive(Debug)]
enum CommandKind {
    /// Pass the answer through.
    Forward,
    /// First `Runtime.enable` of an upstream.
    RuntimeEnable(Upstream),
    /// Dialog answer, whose duplicate is harmless.
    Dialog(i64),
    /// History lookup before traversal to an entry.
    HistoryLookup { params: Value },
    /// Tab creation.
    CreateTarget,
    /// Tab close.
    CloseTarget(i64),
}

#[derive(Debug)]
struct PendingCommand {
    client_id: Value,
    session: Option<String>,
    upstream: Option<Upstream>,
    kind: CommandKind,
    deadline: Instant,
}

/// Effect requested by the engine.
#[derive(Debug, Clone, PartialEq)]
pub enum RelayOutput {
    /// Send to the executor.
    ToExecutor(Value),
    /// Send to the browser.
    ToBrowser {
        /// Correlation tag, or `None` when no answer is needed.
        tag: Option<u64>,
        /// Target tab.
        tab_id: Option<i64>,
        /// Flat child session.
        child: Option<String>,
        /// CDP method.
        method: String,
        /// CDP parameters.
        params: Value,
    },
    /// A tab was created for this session.
    TabCreated(TabInfo),
    /// A borrowed owner tab must be strictly detached (never closed).
    DetachBorrowed {
        /// Borrowed tab identifier.
        tab_id: i64,
        /// Safe machine-readable detach reason.
        reason: &'static str,
    },
    /// Candidate for the redacted local journal.
    Diagnostic {
        /// Event name.
        event: &'static str,
        /// Page the detail belongs to.
        page_url: Option<String>,
        /// Unredacted detail.
        detail: Value,
    },
}

/// Static properties of a relay.
#[derive(Debug, Clone)]
pub struct RelayOptions {
    /// Session identifier.
    pub session_id: String,
    /// Domains hidden from automation.
    pub protected_domains: Vec<String>,
    /// Deadline of a single command.
    pub command_timeout: Duration,
    /// When set, this session borrows a single existing owner tab locked to this canonical origin.
    pub borrowed_origin: Option<String>,
    /// Interval between WebSocket ping heartbeats while an executor is connected.
    pub ping_interval: Duration,
}

/// CDP multiplexer of one session.
#[derive(Debug)]
pub struct RelayEngine {
    options: RelayOptions,
    tabs: BTreeMap<i64, RelayTab>,
    sessions: BTreeMap<String, Upstream>,
    /// Emulated browser sessions, through which Playwright attaches its additional CDP sessions.
    browser_sessions: BTreeSet<String>,
    /// Session that attached another one and receives its lifecycle events; absent for the root.
    parents: HashMap<String, String>,
    children: HashMap<String, ChildTarget>,
    runtime: HashMap<Upstream, RuntimeState>,
    pending: HashMap<u64, PendingCommand>,
    next_tag: u64,
    next_session: u64,
    /// Browser sessions subscribed to page targets, with None for the root.
    auto_attach: BTreeSet<Option<String>>,
}

impl RelayEngine {
    /// Create an engine over the current tabs; the flag marks tabs shared by the owner.
    #[must_use]
    pub fn new(options: RelayOptions, tabs: Vec<(TabInfo, bool)>) -> Self {
        let tabs = tabs
            .into_iter()
            .map(|(info, shared)| {
                let tab = RelayTab {
                    info,
                    shared,
                    dialogs_seen: false,
                };
                (tab.info.tab_id, tab)
            })
            .collect();
        let mut engine = Self {
            options,
            tabs,
            sessions: BTreeMap::new(),
            browser_sessions: BTreeSet::new(),
            parents: HashMap::new(),
            children: HashMap::new(),
            runtime: HashMap::new(),
            pending: HashMap::new(),
            next_tag: 1,
            next_session: 1,
            auto_attach: BTreeSet::new(),
        };
        engine.validate_openers();
        engine
    }

    /// Process one message of the executor.
    pub fn on_executor_message(&mut self, text: &str, now: Instant) -> Vec<RelayOutput> {
        self.on_executor_message_with_barrier(text, now, |_| None)
    }

    /// Process one message of the executor while enforcing an optional session/tab CDP barrier.
    pub fn on_executor_message_with_barrier(
        &mut self,
        text: &str,
        now: Instant,
        barrier: impl Fn(Option<i64>) -> Option<Refusal>,
    ) -> Vec<RelayOutput> {
        let mut out = Vec::new();
        let Ok(message) = serde_json::from_str::<Value>(text) else {
            out.push(reply_error(&Value::Null, None, -32700, "invalid JSON"));
            return out;
        };
        let id = message.get("id").cloned().unwrap_or_default();
        let session = message
            .get("sessionId")
            .and_then(Value::as_str)
            .map(str::to_owned);
        let Some(method) = message
            .get("method")
            .and_then(Value::as_str)
            .filter(|_| id.is_number())
        else {
            out.push(reply_error(&id, session, -32600, "invalid CDP message"));
            return out;
        };
        let params = object_or_empty(message.get("params").cloned().unwrap_or_default());

        // Session-wide barrier (e.g. secret-isolated authorized login or pending login owner
        // handoff) blocks EVERY CDP command, including Target.createTarget and sibling tabs.
        if let Some(refusal) = barrier(None) {
            out.push(self.refused(&id, session, method, &refusal));
            return out;
        }
        // Per-tab barrier (e.g. pending login owner handoff) blocks any command targeting that tab.
        let addressed_tab_id = session
            .as_ref()
            .and_then(|sid| self.sessions.get(sid))
            .map(|upstream| upstream.tab_id)
            .or_else(|| {
                params
                    .get("targetId")
                    .and_then(Value::as_str)
                    .and_then(|target_id| self.tab_by_target(target_id))
            });
        if let Some(tab_id) = addressed_tab_id
            && let Some(refusal) = barrier(Some(tab_id))
        {
            out.push(self.refused(&id, session, method, &refusal));
            return out;
        }

        // Cookie changes are limited to the page of the addressed tab.
        let tab_url = session
            .as_ref()
            .and_then(|sid| self.sessions.get(sid))
            .and_then(|upstream| self.tabs.get(&upstream.tab_id))
            .map(|tab| tab.info.url.as_str());
        let protected_domains = &self.options.protected_domains;
        if let Err(refusal) = check_cdp_command(method, &params, tab_url, protected_domains) {
            out.push(self.refused(&id, session, method, &refusal));
            return out;
        }
        let command = Command {
            id,
            session,
            params,
            now,
        };
        match &command.session {
            Some(sid) if self.browser_sessions.contains(sid) => {
                self.browser_command(command, method, &mut out);
            }
            Some(sid) => match self.sessions.get(sid).cloned() {
                Some(upstream) => self.session_command(command, upstream, method, &mut out),
                None => out.push(reply_error(
                    &command.id,
                    command.session.clone(),
                    -32001,
                    "Session with given id not found.",
                )),
            },
            None => self.browser_command(command, method, &mut out),
        }
        out
    }

    fn refused(
        &self,
        id: &Value,
        session: Option<String>,
        method: &str,
        refusal: &Refusal,
    ) -> RelayOutput {
        tracing::debug!(
            session_id = %self.options.session_id,
            method,
            code = refusal_code(refusal),
            "refused CDP command"
        );
        let mut reply = json!({
            "id": id,
            "error": {
                "code": -32000,
                "message": refusal.to_string(),
                "data": refusal_code(refusal),
            }
        });
        if let Some(session) = session {
            reply["sessionId"] = Value::String(session);
        }
        RelayOutput::ToExecutor(reply)
    }

    /// Commands of the root or a browser session address the browser, which is emulated over owned
    /// tabs.
    fn browser_command(&mut self, command: Command, method: &str, out: &mut Vec<RelayOutput>) {
        match method {
            "Browser.getVersion" => out.push(command.reply(browser_version())),
            "Browser.setDownloadBehavior" => out.push(command.reply(json!({}))),
            "Browser.getWindowForTarget" => out.push(self.window_for_target(&command, None)),
            "Target.setAutoAttach" => {
                if command.params["autoAttach"] == true {
                    self.auto_attach.insert(command.session.clone());
                    let attached: BTreeSet<_> = self
                        .page_attachments()
                        .filter(|(_, parent)| *parent == command.session.as_ref())
                        .map(|(tab_id, _)| tab_id)
                        .collect();
                    // Playwright resolves openerId only at the first attachment.
                    for tab_id in self.attachment_order() {
                        if !attached.contains(&tab_id) {
                            self.attach(tab_id, command.session.as_deref(), out);
                        }
                    }
                } else {
                    self.auto_attach.remove(&command.session);
                }
                out.push(command.reply(json!({})));
            }
            _ if method.starts_with("Target.") => self.target_command(command, None, method, out),
            _ => out.push(command.fail(-32601, "command requires an attached page session")),
        }
    }

    fn session_command(
        &mut self,
        command: Command,
        upstream: Upstream,
        method: &str,
        out: &mut Vec<RelayOutput>,
    ) {
        if self.is_protected(&upstream) && !works_on_protected_page(method) {
            out.push(self.refused(
                &command.id,
                command.session.clone(),
                method,
                &Refusal::ProtectedDomain,
            ));
            return;
        }
        let tab_id = upstream.tab_id;
        match method {
            "Browser.getVersion" => out.push(command.reply(browser_version())),
            "Browser.setDownloadBehavior" => out.push(command.reply(json!({}))),
            "Browser.getWindowForTarget" => {
                out.push(self.window_for_target(&command, Some(tab_id)));
            }
            "Runtime.enable" => self.runtime_enable(command, upstream, out),
            "Runtime.disable" => {
                let sid = command.session.clone().unwrap_or_default();
                self.runtime_release(&sid, &upstream, out);
                out.push(command.reply(json!({})));
            }
            "Page.handleJavaScriptDialog" => {
                self.forward(command, upstream, method, CommandKind::Dialog(tab_id), out);
            }
            "Page.navigateToHistoryEntry" => {
                let kind = CommandKind::HistoryLookup {
                    params: command.params.clone(),
                };
                let lookup = Command {
                    params: json!({}),
                    ..command
                };
                self.forward(lookup, upstream, "Page.getNavigationHistory", kind, out);
            }
            "Page.close" if self.options.borrowed_origin.is_some() => {
                // Borrowed owner tabs are strictly detach-only: never close the user's tab.
                self.remove_tab(tab_id, out);
                out.push(RelayOutput::DetachBorrowed {
                    tab_id,
                    reason: "close_requested",
                });
                out.push(command.reply(json!({})));
            }
            "Page.close" if self.tabs.get(&tab_id).is_some_and(|tab| tab.shared) => {
                out.push(self.refused(
                    &command.id,
                    command.session.clone(),
                    method,
                    &Refusal::CookiePolicyBlocked {
                        method: method.to_owned(),
                    },
                ));
            }
            "Page.navigate" if self.options.borrowed_origin.is_some() => {
                let target_url = command
                    .params
                    .get("url")
                    .and_then(Value::as_str)
                    .unwrap_or_default();
                let allowed = self
                    .options
                    .borrowed_origin
                    .as_deref()
                    .is_some_and(|origin| url_matches_allowed_origin(target_url, origin));
                if !allowed {
                    out.push(self.refused(
                        &command.id,
                        command.session.clone(),
                        method,
                        &Refusal::UnauthorizedCaller {
                            reason: "navigation_outside_allowed_origin".to_owned(),
                        },
                    ));
                    return;
                }
                out.push(RelayOutput::Diagnostic {
                    event: "navigate",
                    page_url: Some(target_url.to_owned()),
                    detail: json!({"tab_id": tab_id}),
                });
                self.forward(command, upstream, method, CommandKind::Forward, out);
            }
            "Network.loadNetworkResource" if self.options.borrowed_origin.is_some() => {
                // Chrome follows HTTP redirects internally for `Network.loadNetworkResource`
                // without firing Document Fetch guards, so refuse it unconditionally on borrowed
                // owner tabs to eliminate open-redirect origin escapes.
                out.push(self.refused(
                    &command.id,
                    command.session.clone(),
                    method,
                    &Refusal::UnauthorizedCaller {
                        reason: "request_outside_allowed_origin".to_owned(),
                    },
                ));
            }
            "Fetch.continueRequest" if self.options.borrowed_origin.is_some() => {
                // Rewriting `Fetch.continueRequest` `url` even to `allowed_origin` can steer a
                // paused subresource through an open redirect (307/308) cross-origin where Chrome
                // continues silently. Refuse every non-null `url` override on borrowed owner tabs
                // while preserving plain `Fetch.continueRequest({ requestId })`.
                if let Some(url_value) = command.params.get("url")
                    && !url_value.is_null()
                {
                    let refusal = if url_value.as_str().is_some_and(|target_url| {
                        is_protected_page(target_url, &self.options.protected_domains)
                    }) {
                        Refusal::ProtectedDomain
                    } else {
                        Refusal::UnauthorizedCaller {
                            reason: "request_outside_allowed_origin".to_owned(),
                        }
                    };
                    out.push(self.refused(&command.id, command.session.clone(), method, &refusal));
                    return;
                }
                self.forward(command, upstream, method, CommandKind::Forward, out);
            }
            "Target.setAutoAttach" => {
                let mut command = command;
                // Non-flat children would tunnel commands past the filter.
                command.params["flatten"] = Value::Bool(true);
                self.forward(command, upstream, method, CommandKind::Forward, out);
            }
            _ if method.starts_with("Target.") => {
                self.target_command(command, Some(upstream), method, out);
            }
            _ => {
                if method == "Page.navigate" {
                    out.push(RelayOutput::Diagnostic {
                        event: "navigate",
                        page_url: command
                            .params
                            .get("url")
                            .and_then(Value::as_str)
                            .map(str::to_owned),
                        detail: json!({"tab_id": tab_id}),
                    });
                }
                self.forward(command, upstream, method, CommandKind::Forward, out);
            }
        }
    }

    fn target_command(
        &mut self,
        command: Command,
        upstream: Option<Upstream>,
        method: &str,
        out: &mut Vec<RelayOutput>,
    ) {
        let requested = command
            .params
            .get("targetId")
            .and_then(Value::as_str)
            .map(str::to_owned);
        let owned = requested.as_deref().and_then(|id| self.tab_by_target(id));
        let foreign = Refusal::CookiePolicyBlocked {
            method: method.to_owned(),
        };
        match method {
            "Target.getTargetInfo" => {
                let info = match (&requested, owned, &upstream) {
                    (Some(_), Some(tab_id), _) => self.target_info(tab_id),
                    (Some(id), None, _) => self
                        .children
                        .values()
                        .find(|child| child.target_id == *id)
                        .map(|child| self.child_info(child)),
                    (None, _, Some(up)) => match &up.child {
                        Some(sid) => self.children.get(sid).map(|child| self.child_info(child)),
                        None => self.target_info(up.tab_id),
                    },
                    (None, _, None) => Some(json!({
                        "targetId": format!("browser-{}", self.options.session_id),
                        "type": "browser", "title": "", "url": "", "attached": true,
                        "canAccessOpener": false,
                    })),
                };
                match info {
                    Some(info) => out.push(command.reply(json!({"targetInfo": info}))),
                    None => {
                        out.push(self.refused(&command.id, command.session, method, &foreign));
                    }
                }
            }
            "Target.attachToBrowserTarget" if upstream.is_none() => {
                let sid = self.next_session_id();
                self.browser_sessions.insert(sid.clone());
                out.push(command.reply(json!({"sessionId": sid})));
            }
            "Target.attachToTarget" => match owned {
                Some(tab_id) => {
                    let sid = self.attach(tab_id, command.session.as_deref(), out);
                    out.push(command.reply(json!({"sessionId": sid})));
                }
                None => out.push(self.refused(&command.id, command.session, method, &foreign)),
            },
            "Target.detachFromTarget" => {
                let sid = command
                    .params
                    .get("sessionId")
                    .and_then(Value::as_str)
                    .or(command.session.as_deref())
                    .unwrap_or_default()
                    .to_owned();
                if self.browser_sessions.remove(&sid) {
                    self.detach_children(&sid, out);
                    self.auto_attach.remove(&Some(sid));
                    out.push(command.reply(json!({})));
                    return;
                }
                match self.sessions.get(&sid).cloned() {
                    // Children belong to the browser's own flat session tree.
                    Some(Upstream {
                        tab_id,
                        child: Some(_),
                    }) => {
                        let parent = upstream.unwrap_or(Upstream {
                            tab_id,
                            child: None,
                        });
                        self.forward(command, parent, method, CommandKind::Forward, out);
                    }
                    Some(_) => {
                        self.detach(&sid, out);
                        out.push(command.reply(json!({})));
                    }
                    None => out.push(self.refused(&command.id, command.session, method, &foreign)),
                }
            }
            "Target.createTarget" => {
                if self.options.borrowed_origin.is_some() {
                    out.push(self.refused(&command.id, command.session, method, &foreign));
                    return;
                }
                let creating = self
                    .pending
                    .values()
                    .filter(|pending| matches!(pending.kind, CommandKind::CreateTarget))
                    .count();
                if self.tabs.len() + creating >= MAX_TABS_PER_SESSION {
                    out.push(command.fail(-32000, "session tab limit reached"));
                    return;
                }
                // Window placement and browser contexts are not the agent's to choose.
                let params = json!({"url": command.params.get("url")});
                let tag = self.track(&command, None, CommandKind::CreateTarget);
                out.push(RelayOutput::ToBrowser {
                    tag: Some(tag),
                    tab_id: None,
                    child: None,
                    method: method.to_owned(),
                    params,
                });
            }
            "Target.closeTarget" => match owned {
                Some(tab_id) if self.options.borrowed_origin.is_some() => {
                    // Borrowed owner tabs are strictly detach-only: never close the user's tab.
                    self.remove_tab(tab_id, out);
                    out.push(RelayOutput::DetachBorrowed {
                        tab_id,
                        reason: "close_requested",
                    });
                    out.push(command.reply(json!({"success": true})));
                }
                Some(tab_id) if !self.tabs.get(&tab_id).is_some_and(|tab| tab.shared) => {
                    let upstream = Upstream {
                        tab_id,
                        child: None,
                    };
                    let kind = CommandKind::CloseTarget(tab_id);
                    self.forward(command, upstream, method, kind, out);
                }
                _ => out.push(self.refused(&command.id, command.session, method, &foreign)),
            },
            _ => out.push(self.refused(&command.id, command.session, method, &foreign)),
        }
    }

    fn track(&mut self, command: &Command, upstream: Option<Upstream>, kind: CommandKind) -> u64 {
        let tag = self.next_tag;
        self.next_tag += 1;
        self.pending.insert(
            tag,
            PendingCommand {
                client_id: command.id.clone(),
                session: command.session.clone(),
                upstream,
                kind,
                deadline: command.now + self.options.command_timeout,
            },
        );
        tag
    }

    fn forward(
        &mut self,
        command: Command,
        upstream: Upstream,
        method: &str,
        kind: CommandKind,
        out: &mut Vec<RelayOutput>,
    ) {
        let tag = self.track(&command, Some(upstream.clone()), kind);
        out.push(RelayOutput::ToBrowser {
            tag: Some(tag),
            tab_id: Some(upstream.tab_id),
            child: upstream.child,
            method: method.to_owned(),
            params: command.params,
        });
    }

    /// `chrome.debugger` offers one CDP session per tab, so `Runtime` is shared by reference count.
    fn runtime_enable(&mut self, command: Command, upstream: Upstream, out: &mut Vec<RelayOutput>) {
        let sid = command.session.clone().unwrap_or_default();
        let state = self.runtime.entry(upstream.clone()).or_default();
        let first = state.enabled.is_empty();
        let newly_enabled = state.enabled.insert(sid.clone());
        if first {
            let kind = CommandKind::RuntimeEnable(upstream.clone());
            self.forward(command, upstream, "Runtime.enable", kind, out);
            return;
        }
        if newly_enabled {
            // The browser announces contexts once; later subscribers get them replayed.
            for context in &state.contexts {
                out.push(event(
                    Some(&sid),
                    "Runtime.executionContextCreated",
                    &json!({"context": context}),
                ));
            }
        }
        out.push(command.reply(json!({})));
    }

    fn runtime_release(&mut self, sid: &str, upstream: &Upstream, out: &mut Vec<RelayOutput>) {
        let Some(state) = self.runtime.get_mut(upstream) else {
            return;
        };
        if state.enabled.remove(sid) && state.enabled.is_empty() {
            self.runtime.remove(upstream);
            if self.tabs.contains_key(&upstream.tab_id) {
                out.push(untracked(upstream, "Runtime.disable", json!({})));
            }
        }
    }

    fn next_session_id(&mut self) -> String {
        let sid = format!("{}-{}", self.options.session_id, self.next_session);
        self.next_session += 1;
        sid
    }

    /// Attach a tab. Only the session that asked for it is told: an executor would take the same
    /// event on its root session for another page.
    fn attach(&mut self, tab_id: i64, parent: Option<&str>, out: &mut Vec<RelayOutput>) -> String {
        let sid = self.next_session_id();
        if let Some(parent) = parent {
            self.parents.insert(sid.clone(), parent.to_owned());
        }
        self.sessions.insert(
            sid.clone(),
            Upstream {
                tab_id,
                child: None,
            },
        );
        out.push(event(
            parent,
            "Target.attachedToTarget",
            &json!({
                "sessionId": sid,
                "targetInfo": self.target_info(tab_id),
                "waitingForDebugger": false,
            }),
        ));
        sid
    }

    fn detach(&mut self, sid: &str, out: &mut Vec<RelayOutput>) {
        let Some(upstream) = self.sessions.remove(sid) else {
            return;
        };
        self.runtime_release(sid, &upstream, out);
        let target_id = self
            .tabs
            .get(&upstream.tab_id)
            .map(|tab| tab.info.target_id.clone());
        let parent = self.parents.remove(sid);
        out.push(event(
            parent.as_deref(),
            "Target.detachedFromTarget",
            &json!({"sessionId": sid, "targetId": target_id}),
        ));
        self.detach_children(sid, out);
    }

    /// Sessions end together with the one that attached them.
    fn detach_children(&mut self, parent: &str, out: &mut Vec<RelayOutput>) {
        let attached: Vec<String> = self
            .parents
            .iter()
            .filter(|(_, own)| *own == parent)
            .map(|(sid, _)| sid.clone())
            .collect();
        for sid in attached {
            self.detach(&sid, out);
        }
    }

    /// Process one input of the browser.
    pub fn on_browser_input(&mut self, input: RelayInput) -> Vec<RelayOutput> {
        let mut out = Vec::new();
        match input {
            RelayInput::Response { tag, result } => self.on_response(tag, result, &mut out),
            RelayInput::Event {
                tab_id,
                child,
                method,
                params,
            } => self.on_event(Upstream { tab_id, child }, &method, params, &mut out),
            RelayInput::Tab { event, tab, shared } => match event {
                TabEventKind::Created => self.add_tab(tab, shared, &mut out),
                TabEventKind::Updated => {
                    if self.tabs.contains_key(&tab.tab_id) {
                        self.add_tab(tab, shared, &mut out);
                    }
                }
                TabEventKind::Removed => self.remove_tab(tab.tab_id, &mut out),
            },
        }
        out
    }

    fn add_tab(&mut self, info: TabInfo, shared: bool, out: &mut Vec<RelayOutput>) {
        let tab_id = info.tab_id;
        let tab = self.tabs.entry(tab_id).or_insert_with(|| RelayTab {
            info: info.clone(),
            shared,
            dialogs_seen: false,
        });
        tab.shared |= shared;
        tab.info = merge_tab(&tab.info, info);
        let pending = tab.info.target_id.is_empty();
        self.validate_openers();
        if pending || self.auto_attach.is_empty() {
            return;
        }
        let attached: BTreeSet<_> = self
            .page_attachments()
            .filter(|(id, _)| *id == tab_id)
            .map(|(_, parent)| parent)
            .collect();
        let missing: Vec<_> = self
            .auto_attach
            .iter()
            .filter(|parent| !attached.contains(&parent.as_ref()))
            .cloned()
            .collect();
        for parent in missing {
            self.attach(tab_id, parent.as_deref(), out);
        }
    }

    /// Explicit and automatic page sessions both count, but flat child targets do not.
    fn page_attachments(&self) -> impl Iterator<Item = (i64, Option<&String>)> {
        self.sessions
            .iter()
            .filter(|(_, upstream)| upstream.child.is_none())
            .map(|(sid, upstream)| (upstream.tab_id, self.parents.get(sid)))
    }

    fn remove_tab(&mut self, tab_id: i64, out: &mut Vec<RelayOutput>) {
        let Some(tab) = self.tabs.remove(&tab_id) else {
            return;
        };
        self.validate_openers();
        self.runtime.retain(|upstream, _| upstream.tab_id != tab_id);
        self.children.retain(|_, child| child.tab_id != tab_id);
        let gone: Vec<String> = self
            .sessions
            .iter()
            .filter(|(_, upstream)| upstream.tab_id == tab_id)
            .map(|(sid, _)| sid.clone())
            .collect();
        for sid in gone {
            self.sessions.remove(&sid);
            let parent = self.parents.remove(&sid);
            out.push(event(
                parent.as_deref(),
                "Target.detachedFromTarget",
                &json!({"sessionId": sid, "targetId": tab.info.target_id}),
            ));
        }
        // A closed tab never answers its outstanding commands.
        let orphaned: Vec<u64> = self
            .pending
            .iter()
            .filter(|(_, pending)| {
                !matches!(pending.kind, CommandKind::CloseTarget(_))
                    && pending
                        .upstream
                        .as_ref()
                        .is_some_and(|up| up.tab_id == tab_id)
            })
            .map(|(tag, _)| *tag)
            .collect();
        for tag in orphaned {
            self.on_response(
                tag,
                Err(WireError::new("target_closed", "Target closed")),
                out,
            );
        }
    }

    fn on_response(
        &mut self,
        tag: u64,
        result: Result<Value, WireError>,
        out: &mut Vec<RelayOutput>,
    ) {
        let Some(pending) = self.pending.remove(&tag) else {
            return;
        };
        let command = Command {
            id: pending.client_id,
            session: pending.session,
            params: Value::Null,
            now: pending.deadline,
        };
        match pending.kind {
            CommandKind::Forward => {
                // The page may have moved to a protected domain while the command ran.
                let hidden = result.is_ok()
                    && pending
                        .upstream
                        .as_ref()
                        .is_some_and(|upstream| self.is_protected(upstream));
                if hidden {
                    out.push(self.refused(
                        &command.id,
                        command.session,
                        "response",
                        &Refusal::ProtectedDomain,
                    ));
                } else {
                    out.push(command.finish(result));
                }
            }
            CommandKind::RuntimeEnable(upstream) => {
                if result.is_err() {
                    self.runtime.remove(&upstream);
                }
                out.push(command.finish(result));
            }
            CommandKind::Dialog(tab_id) => {
                let duplicate = result.as_ref().is_err_and(|error| {
                    error
                        .message
                        .to_ascii_lowercase()
                        .contains(NO_DIALOG_MESSAGE)
                }) && self.tabs.get(&tab_id).is_some_and(|tab| tab.dialogs_seen);
                out.push(command.finish(if duplicate { Ok(json!({})) } else { result }));
            }
            CommandKind::HistoryLookup { params } => {
                let history = match result {
                    Ok(history) => history,
                    Err(error) => {
                        out.push(command.finish(Err(error)));
                        return;
                    }
                };
                let method = "Page.navigateToHistoryEntry";
                let url = history
                    .get("entries")
                    .and_then(Value::as_array)
                    .into_iter()
                    .flatten()
                    .find(|entry| {
                        entry.get("id").is_some() && entry.get("id") == params.get("entryId")
                    })
                    .and_then(|entry| entry.get("url"))
                    .and_then(Value::as_str);
                let checked = url
                    .ok_or_else(|| Refusal::InvalidConfiguration {
                        detail: "unknown history entry".to_owned(),
                    })
                    .and_then(|url| {
                        check_navigation_url(url, &self.options.protected_domains)?;
                        if let Some(allowed_origin) = &self.options.borrowed_origin
                            && !url_matches_allowed_origin(url, allowed_origin)
                        {
                            return Err(Refusal::UnauthorizedCaller {
                                reason: "navigation_outside_allowed_origin".to_owned(),
                            });
                        }
                        Ok(())
                    });
                match (checked, pending.upstream) {
                    (Ok(()), Some(upstream)) => {
                        let traverse = Command { params, ..command };
                        self.forward(traverse, upstream, method, CommandKind::Forward, out);
                    }
                    (Err(refusal), _) => {
                        out.push(self.refused(&command.id, command.session, method, &refusal));
                    }
                    (Ok(()), None) => out.push(command.fail(-32000, "Target closed")),
                }
            }
            CommandKind::CreateTarget => {
                let created = result.and_then(|value| {
                    serde_json::from_value::<TabInfo>(value.get("tab").cloned().unwrap_or_default())
                        .map_err(|_| WireError::new("invalid_tab", "browser returned no tab"))
                });
                match created {
                    Ok(tab) => {
                        out.push(RelayOutput::TabCreated(tab.clone()));
                        let target_id = tab.target_id.clone();
                        self.add_tab(tab, false, out);
                        out.push(command.reply(json!({"targetId": target_id})));
                    }
                    Err(error) => out.push(command.finish(Err(error))),
                }
            }
            CommandKind::CloseTarget(tab_id) => {
                let closed = result.is_ok();
                out.push(command.finish(result.map(|_| json!({"success": true}))));
                if closed {
                    self.remove_tab(tab_id, out);
                }
            }
        }
    }

    fn on_event(
        &mut self,
        source: Upstream,
        method: &str,
        params: Value,
        out: &mut Vec<RelayOutput>,
    ) {
        if !self.tabs.contains_key(&source.tab_id) {
            return;
        }
        self.track_page_state(&source, method, &params);
        if method == "Page.frameNavigated"
            && let Some(allowed_origin) = &self.options.borrowed_origin
            && let Some(url) = params.pointer("/frame/url").and_then(Value::as_str)
            && !url.is_empty()
        {
            let is_protected = is_protected_page(url, &self.options.protected_domains);
            let off_origin = is_protected || !url_matches_allowed_origin(url, allowed_origin);
            let detach_reason = if is_protected {
                "protected_domain"
            } else {
                "origin_changed"
            };
            if let Some(child_sid) = source.child.as_deref() {
                if off_origin {
                    if urls_are_same_site(url, allowed_origin) {
                        self.remove_tab(source.tab_id, out);
                        out.push(RelayOutput::DetachBorrowed {
                            tab_id: source.tab_id,
                            reason: detach_reason,
                        });
                        return;
                    }
                    if let Some(child) = self.children.remove(child_sid) {
                        if let Some(upstream) = self.sessions.remove(child_sid) {
                            self.runtime.remove(&upstream);
                        }
                        let parent = Upstream {
                            tab_id: source.tab_id,
                            child: child.parent_child,
                        };
                        out.push(untracked(
                            &parent,
                            "Target.detachFromTarget",
                            json!({"sessionId": child_sid}),
                        ));
                        self.broadcast(
                            &parent,
                            "Target.detachedFromTarget",
                            &json!({"sessionId": child_sid, "targetId": child.target_id}),
                            out,
                        );
                    }
                    return;
                }
            } else if params.pointer("/frame/parentId").is_none_or(Value::is_null) {
                if off_origin {
                    self.remove_tab(source.tab_id, out);
                    out.push(RelayOutput::DetachBorrowed {
                        tab_id: source.tab_id,
                        reason: detach_reason,
                    });
                    return;
                }
            } else if url != "about:blank" && off_origin {
                if urls_are_same_site(url, allowed_origin) {
                    // Same-site cross-origin subframe may share the main frame's renderer process:
                    // fail closed by detaching the borrowed lease without closing the owner's tab.
                    self.remove_tab(source.tab_id, out);
                    out.push(RelayOutput::DetachBorrowed {
                        tab_id: source.tab_id,
                        reason: detach_reason,
                    });
                }
                // Cross-site subframe on the main target: suppress without disrupting the main
                // borrowed tab.
                return;
            }
        }
        // Context events race with `Page.frameNavigated`, so a new context is judged by its own
        // origin and the end of a context is always reported.
        let hidden =
            match method {
                "Target.detachedFromTarget"
                | "Runtime.executionContextDestroyed"
                | "Runtime.executionContextsCleared" => false,
                "Runtime.executionContextCreated" => {
                    params
                        .pointer("/context/origin")
                        .and_then(Value::as_str)
                        .is_some_and(|origin| {
                            is_protected_page(origin, &self.options.protected_domains)
                                || (!origin.is_empty()
                                    && self.options.borrowed_origin.as_deref().is_some_and(
                                        |allowed| !url_matches_allowed_origin(origin, allowed),
                                    ))
                        })
                }
                _ => self.is_protected(&source),
            };
        if hidden {
            return;
        }
        match method {
            "Target.attachedToTarget" => {
                let text = |pointer: &str| {
                    params
                        .pointer(pointer)
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .to_owned()
                };
                let sid = text("/sessionId");
                let child = ChildTarget {
                    tab_id: source.tab_id,
                    parent_child: source.child.clone(),
                    target_id: text("/targetInfo/targetId"),
                    url: text("/targetInfo/url"),
                };
                let upstream = Upstream {
                    tab_id: source.tab_id,
                    child: Some(sid.clone()),
                };
                let is_protected = is_protected_page(&child.url, &self.options.protected_domains);
                let outside_borrowed = self
                    .options
                    .borrowed_origin
                    .as_deref()
                    .is_some_and(|allowed| !url_matches_allowed_origin(&child.url, allowed));
                if is_protected || outside_borrowed {
                    // Hidden from the executor, but it must not stay paused.
                    out.push(untracked(
                        &upstream,
                        "Runtime.runIfWaitingForDebugger",
                        json!({}),
                    ));
                    if outside_borrowed {
                        out.push(untracked(
                            &source,
                            "Target.detachFromTarget",
                            json!({"sessionId": sid}),
                        ));
                        if self
                            .options
                            .borrowed_origin
                            .as_deref()
                            .is_some_and(|allowed| urls_are_same_site(&child.url, allowed))
                        {
                            self.remove_tab(source.tab_id, out);
                            out.push(RelayOutput::DetachBorrowed {
                                tab_id: source.tab_id,
                                reason: if is_protected {
                                    "protected_domain"
                                } else {
                                    "origin_changed"
                                },
                            });
                        }
                    }
                    return;
                }
                self.children.insert(sid.clone(), child);
                self.sessions.insert(sid, upstream);
                self.broadcast(&source, method, &params, out);
            }
            "Target.detachedFromTarget" => {
                let sid = params
                    .get("sessionId")
                    .and_then(Value::as_str)
                    .unwrap_or_default();
                if self.children.remove(sid).is_some() {
                    if let Some(upstream) = self.sessions.remove(sid) {
                        self.runtime.remove(&upstream);
                    }
                    self.broadcast(&source, method, &params, out);
                }
            }
            // The remaining discovery events may describe tabs of the user.
            _ if method.starts_with("Target.") => {}
            _ if method.starts_with("Runtime.") => {
                self.on_runtime_event(&source, method, &params, out)
            }
            _ => {
                self.broadcast(&source, method, &params, out);
                if method == "Page.frameNavigated" {
                    self.synthesize_bfcache_load(&source, &params, out);
                }
                if method == "Network.responseReceived" {
                    out.push(RelayOutput::Diagnostic {
                        event: "network_response",
                        page_url: params
                            .pointer("/response/url")
                            .and_then(Value::as_str)
                            .map(str::to_owned),
                        detail: json!({
                            "status": params.pointer("/response/status"),
                            "type": params.get("type"),
                        }),
                    });
                }
            }
        }
    }

    fn track_page_state(&mut self, source: &Upstream, method: &str, params: &Value) {
        match method {
            "Page.javascriptDialogOpening" => {
                if let Some(tab) = self.tabs.get_mut(&source.tab_id) {
                    tab.dialogs_seen = true;
                }
            }
            "Page.frameNavigated" => {
                let Some(url) = params.pointer("/frame/url").and_then(Value::as_str) else {
                    return;
                };
                let frame_id = params.pointer("/frame/id").and_then(Value::as_str);
                let is_main = params.pointer("/frame/parentId").is_none_or(Value::is_null);
                if let Some(child) = source
                    .child
                    .as_ref()
                    .and_then(|sid| self.children.get_mut(sid))
                {
                    if is_main || frame_id == Some(child.target_id.as_str()) {
                        url.clone_into(&mut child.url);
                    }
                } else if is_main && let Some(tab) = self.tabs.get_mut(&source.tab_id) {
                    url.clone_into(&mut tab.info.url);
                    self.validate_openers();
                }
            }
            _ => {}
        }
    }

    fn on_runtime_event(
        &mut self,
        source: &Upstream,
        method: &str,
        params: &Value,
        out: &mut Vec<RelayOutput>,
    ) {
        let page_url = self
            .tabs
            .get(&source.tab_id)
            .map(|tab| tab.info.url.clone());
        let Some(state) = self.runtime.get_mut(source) else {
            return;
        };
        match method {
            "Runtime.executionContextCreated" => {
                if let Some(context) = params.get("context") {
                    state.contexts.push(context.clone());
                }
            }
            "Runtime.executionContextDestroyed" => {
                let id = params.get("executionContextId");
                state.contexts.retain(|context| context.get("id") != id);
            }
            "Runtime.executionContextsCleared" => state.contexts.clear(),
            "Runtime.consoleAPICalled" => {
                let text: Vec<&Value> = params
                    .get("args")
                    .and_then(Value::as_array)
                    .into_iter()
                    .flatten()
                    .filter_map(|arg| arg.get("value"))
                    .collect();
                out.push(RelayOutput::Diagnostic {
                    event: "console",
                    page_url,
                    detail: json!({"level": params.get("type"), "args": text}),
                });
            }
            _ => {}
        }
        for sid in &state.enabled {
            out.push(event(Some(sid), method, params));
        }
    }

    /// A page restored from the back/forward cache is already loaded and emits no load events,
    /// which would leave clients waiting forever.
    fn synthesize_bfcache_load(
        &self,
        source: &Upstream,
        params: &Value,
        out: &mut Vec<RelayOutput>,
    ) {
        if params.get("type").and_then(Value::as_str) != Some("BackForwardCacheRestore") {
            return;
        }
        let timestamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs_f64();
        let is_main = params.pointer("/frame/parentId").is_none_or(Value::is_null);
        for (name, page_event) in [
            ("DOMContentLoaded", "Page.domContentEventFired"),
            ("load", "Page.loadEventFired"),
        ] {
            self.broadcast(
                source,
                "Page.lifecycleEvent",
                &json!({
                    "frameId": params.pointer("/frame/id"),
                    "loaderId": params.pointer("/frame/loaderId"),
                    "name": name,
                    "timestamp": timestamp,
                }),
                out,
            );
            if is_main {
                self.broadcast(source, page_event, &json!({"timestamp": timestamp}), out);
            }
        }
    }

    fn broadcast(
        &self,
        source: &Upstream,
        method: &str,
        params: &Value,
        out: &mut Vec<RelayOutput>,
    ) {
        out.extend(
            self.sessions
                .iter()
                .filter(|(_, upstream)| *upstream == source)
                .map(|(sid, _)| event(Some(sid), method, params)),
        );
    }

    /// Fail commands whose deadline passed.
    pub fn expire(&mut self, now: Instant) -> Vec<RelayOutput> {
        let expired: Vec<u64> = self
            .pending
            .iter()
            .filter(|(_, pending)| pending.deadline <= now)
            .map(|(tag, _)| *tag)
            .collect();
        let mut out = Vec::new();
        for tag in expired {
            let error = WireError::new("timeout", "CDP command timed out");
            self.on_response(tag, Err(error), &mut out);
        }
        out
    }

    /// Undo tab-wide state so the next executor starts from a clean browser session.
    #[must_use]
    pub fn reset_browser_state(&self) -> Vec<RelayOutput> {
        let attached: BTreeSet<i64> = self
            .sessions
            .values()
            .map(|upstream| upstream.tab_id)
            .collect();
        attached
            .into_iter()
            .flat_map(|tab_id| {
                let upstream = Upstream {
                    tab_id,
                    child: None,
                };
                [
                    // A forgotten interception would leave the page's requests hanging.
                    ("Fetch.disable", json!({})),
                    (
                        "Target.setAutoAttach",
                        json!({"autoAttach": false, "waitForDebuggerOnStart": false, "flatten": true}),
                    ),
                    ("Runtime.disable", json!({})),
                    ("Network.disable", json!({})),
                    ("Page.disable", json!({})),
                ]
                .map(|(method, params)| untracked(&upstream, method, params))
            })
            .collect()
    }

    fn is_protected(&self, upstream: &Upstream) -> bool {
        let hidden = |url: &str| is_protected_page(url, &self.options.protected_domains);
        let tab_hidden = self
            .tabs
            .get(&upstream.tab_id)
            .is_some_and(|tab| hidden(&tab.info.url));
        let child_hidden = upstream
            .child
            .as_ref()
            .and_then(|sid| self.children.get(sid))
            .is_some_and(|child| hidden(&child.url));
        tab_hidden || child_hidden
    }

    fn tab_by_target(&self, target_id: &str) -> Option<i64> {
        self.tabs
            .values()
            .find(|tab| !target_id.is_empty() && tab.info.target_id == target_id)
            .map(|tab| tab.info.tab_id)
    }

    /// Resolve only existing owned pages. Never use a link to discover or adopt a target.
    fn opener(&self, tab: &RelayTab) -> Option<i64> {
        let target = tab.info.opener_target_id.as_deref()?;
        if target.is_empty() || self.options.borrowed_origin.is_some() {
            return None;
        }
        let mut matching = self.tabs.values().filter(|t| t.info.target_id == target);
        let parent = matching.next()?;
        if matching.next().is_some() || parent.info.tab_id == tab.info.tab_id {
            return None;
        }
        for page in [parent, tab] {
            if page.shared
                || check_navigation_url(&page.info.url, &self.options.protected_domains).is_err()
            {
                return None;
            }
        }
        Some(parent.info.tab_id)
    }

    /// Permanently discard stale links before a later tab can reuse an identifier.
    fn validate_openers(&mut self) {
        let mut invalid = Vec::new();
        for tab in self
            .tabs
            .values()
            .filter(|t| t.info.opener_target_id.is_some())
        {
            let mut seen = BTreeSet::from([tab.info.tab_id]);
            let mut current = tab;
            while current.info.opener_target_id.is_some() {
                let Some(id) = self.opener(current) else {
                    if current.info.tab_id == tab.info.tab_id {
                        invalid.push(tab.info.tab_id);
                    }
                    break;
                };
                if !seen.insert(id) {
                    invalid.push(tab.info.tab_id);
                    break;
                }
                current = &self.tabs[&id];
            }
        }
        for id in invalid {
            if let Some(tab) = self.tabs.get_mut(&id) {
                tab.info.opener_target_id = None;
            }
        }
    }

    fn attachment_order(&self) -> Vec<i64> {
        let mut order = Vec::new();
        let mut seen = BTreeSet::new();
        for tab in self.tabs.values().filter(|t| !t.info.target_id.is_empty()) {
            let start = order.len();
            let mut page = tab;
            while seen.insert(page.info.tab_id) {
                order.push(page.info.tab_id);
                let Some(parent) = self.opener(page) else {
                    break;
                };
                page = &self.tabs[&parent];
            }
            order[start..].reverse();
        }
        order
    }

    fn target_info(&self, tab_id: i64) -> Option<Value> {
        let tab = self.tabs.get(&tab_id)?;
        let hidden = is_protected_page(&tab.info.url, &self.options.protected_domains);
        let (url, title) = if hidden {
            ("about:blank", "")
        } else {
            (tab.info.url.as_str(), tab.info.title.as_str())
        };
        let mut info = json!({
            "targetId": tab.info.target_id, "type": "page", "title": title, "url": url,
            "attached": true, "canAccessOpener": false,
            "browserContextId": format!("context-{}", self.options.session_id),
        });
        if let Some(opener) = &tab.info.opener_target_id {
            info["openerId"] = json!(opener);
        }
        Some(info)
    }

    fn child_info(&self, child: &ChildTarget) -> Value {
        let url = if is_protected_page(&child.url, &self.options.protected_domains) {
            "about:blank"
        } else {
            child.url.as_str()
        };
        json!({
            "targetId": child.target_id, "type": "iframe", "title": "", "url": url,
            "attached": true, "canAccessOpener": false,
            "browserContextId": format!("context-{}", self.options.session_id),
        })
    }

    fn window_for_target(&self, command: &Command, tab_id: Option<i64>) -> RelayOutput {
        let requested = command.params.get("targetId").and_then(Value::as_str);
        let owned = match requested {
            Some(target_id) => self.tab_by_target(target_id),
            None => tab_id,
        };
        if owned.is_some() {
            // The real geometry belongs to the user's window and cannot be changed anyway.
            command.reply(json!({"windowId": 1, "bounds": {"windowState": "normal"}}))
        } else {
            command.fail(-32000, "No target with given id found")
        }
    }
}

#[derive(Debug, Clone)]
struct Command {
    id: Value,
    session: Option<String>,
    params: Value,
    now: Instant,
}

impl Command {
    fn reply(&self, result: Value) -> RelayOutput {
        let mut reply = json!({"id": self.id, "result": result});
        if let Some(session) = &self.session {
            reply["sessionId"] = Value::String(session.clone());
        }
        RelayOutput::ToExecutor(reply)
    }

    fn fail(&self, code: i64, message: &str) -> RelayOutput {
        reply_error(&self.id, self.session.clone(), code, message)
    }

    fn finish(&self, result: Result<Value, WireError>) -> RelayOutput {
        match result {
            Ok(value) => self.reply(object_or_empty(value)),
            Err(error) => self.fail(error.code.as_i64().unwrap_or(-32000), &error.message),
        }
    }
}

fn unwrapped_host(raw_url: &str) -> Option<Host<String>> {
    let mut raw = raw_url.trim();
    while let Some((scheme, inner)) = raw.split_once(':') {
        if !scheme.eq_ignore_ascii_case("blob") && !scheme.eq_ignore_ascii_case("filesystem") {
            break;
        }
        raw = inner;
    }
    Url::parse(raw)
        .ok()
        .and_then(|parsed| parsed.host().map(|host| host.to_owned()))
}

/// Whether Chrome may render `raw_url` and `allowed_origin` in the same renderer process.
///
/// Mirrors `isSameSite` in `packages/extension/src/policy.ts`: separates only distinct IP
/// addresses, distinct registrable domains under verified ICANN registries, and fails closed
/// whenever two hosts may share a site.
pub(crate) fn urls_are_same_site(raw_url: &str, allowed_origin: &str) -> bool {
    let (Some(left), Some(right)) = (unwrapped_host(raw_url), unwrapped_host(allowed_origin))
    else {
        return false;
    };
    match (left, right) {
        (Host::Ipv4(a), Host::Ipv4(b)) => a == b,
        (Host::Ipv6(a), Host::Ipv6(b)) => a == b,
        (Host::Domain(a), Host::Domain(b)) => {
            let (Some(sa), Some(sb)) = (site_of_domain(&a), site_of_domain(&b)) else {
                return false;
            };
            sa == sb
        }
        _ => false,
    }
}

/// Whether `raw_url` is an `http`/`https` URL whose canonical origin matches `allowed_origin`.
pub(crate) fn url_matches_allowed_origin(raw_url: &str, allowed_origin: &str) -> bool {
    let Ok(parsed) = Url::parse(raw_url.trim()) else {
        return false;
    };
    matches!(parsed.scheme(), "http" | "https")
        && parsed.origin().ascii_serialization() == allowed_origin
}

fn works_on_protected_page(method: &str) -> bool {
    is_relay_protected_page_method(method)
}

fn browser_version() -> Value {
    // CDP clients parse a Chrome product string; 125 is the extension's minimum version.
    json!({
        "protocolVersion": "1.3",
        "product": "Chrome/125.0.0.0",
        "revision": "",
        "userAgent": concat!("oxi-browser-use/", env!("CARGO_PKG_VERSION"), " Chrome/125.0.0.0"),
        "jsVersion": "",
    })
}

fn merge_tab(known: &TabInfo, update: TabInfo) -> TabInfo {
    TabInfo {
        // Bind once. A sparse update may supply the child's first target but cannot reparent it.
        opener_target_id: if known.target_id.is_empty()
            || update.target_id.is_empty()
            || known.target_id == update.target_id
        {
            known.opener_target_id.clone()
        } else {
            None
        },
        // A lifecycle update may arrive without the debugger's target identifier.
        target_id: if update.target_id.is_empty() {
            known.target_id.clone()
        } else {
            update.target_id
        },
        url: if update.url.is_empty() {
            known.url.clone()
        } else {
            update.url
        },
        ..update
    }
}

fn event(session: Option<&str>, method: &str, params: &Value) -> RelayOutput {
    let mut message = Map::new();
    message.insert("method".to_owned(), Value::String(method.to_owned()));
    message.insert("params".to_owned(), object_or_empty(params.clone()));
    if let Some(session) = session {
        message.insert("sessionId".to_owned(), Value::String(session.to_owned()));
    }
    RelayOutput::ToExecutor(Value::Object(message))
}

fn reply_error(id: &Value, session: Option<String>, code: i64, message: &str) -> RelayOutput {
    let mut reply = json!({"id": id, "error": {"code": code, "message": message}});
    if let Some(session) = session {
        reply["sessionId"] = Value::String(session);
    }
    RelayOutput::ToExecutor(reply)
}

fn untracked(upstream: &Upstream, method: &str, params: Value) -> RelayOutput {
    RelayOutput::ToBrowser {
        tag: None,
        tab_id: Some(upstream.tab_id),
        child: upstream.child.clone(),
        method: method.to_owned(),
        params,
    }
}

/// Secret endpoint of one session, claimable by one executor at a time.
#[derive(Debug)]
pub struct CdpEndpoint {
    path: String,
    bound: AtomicBool,
}

impl CdpEndpoint {
    /// Create an endpoint for a 128-bit hex token.
    #[must_use]
    pub fn new(token: &str) -> Self {
        Self {
            path: format!("/session/{token}"),
            bound: AtomicBool::new(false),
        }
    }

    /// Secret HTTP path.
    #[must_use]
    pub fn path(&self) -> &str {
        &self.path
    }

    /// Whether an executor is connected.
    #[must_use]
    pub fn is_bound(&self) -> bool {
        self.bound.load(Ordering::Acquire)
    }
}

/// Exclusive use of an endpoint by one executor.
#[derive(Debug)]
struct ExecutorClaim(Arc<CdpEndpoint>);

impl Drop for ExecutorClaim {
    fn drop(&mut self) {
        self.0.bound.store(false, Ordering::Release);
    }
}

struct UpgradeCheck<'a> {
    endpoint: &'a Arc<CdpEndpoint>,
    claim: &'a mut Option<ExecutorClaim>,
}

impl Callback for UpgradeCheck<'_> {
    fn on_request(
        self,
        request: &UpgradeRequest,
        response: UpgradeResponse,
    ) -> Result<UpgradeResponse, ErrorResponse> {
        // Web pages always send `Origin`; the executor never does.
        if request.headers().contains_key(header::ORIGIN) {
            return Err(rejection(StatusCode::FORBIDDEN, "origin not allowed"));
        }
        let presented = request
            .uri()
            .path_and_query()
            .map_or("", |path| path.as_str());
        if !constant_time_eq(presented.as_bytes(), self.endpoint.path.as_bytes()) {
            return Err(rejection(StatusCode::NOT_FOUND, "unknown session"));
        }
        if self.endpoint.bound.swap(true, Ordering::AcqRel) {
            return Err(rejection(StatusCode::CONFLICT, "executor already bound"));
        }
        *self.claim = Some(ExecutorClaim(Arc::clone(self.endpoint)));
        Ok(response)
    }
}

fn rejection(status: StatusCode, body: &str) -> ErrorResponse {
    let mut response = ErrorResponse::new(Some(body.to_owned()));
    *response.status_mut() = status;
    response
}

/// Authenticated executor connection.
#[derive(Debug)]
pub struct ExecutorSocket<S> {
    socket: WebSocketStream<S>,
    _claim: ExecutorClaim,
}

/// Authenticate a WebSocket upgrade and claim the endpoint.
pub async fn accept_executor<S>(
    stream: S,
    endpoint: &Arc<CdpEndpoint>,
) -> Result<ExecutorSocket<S>, WsError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut claim = None;
    let config = WebSocketConfig::default()
        .max_message_size(Some(MAX_CLIENT_MESSAGE_BYTES))
        .max_frame_size(Some(MAX_CLIENT_MESSAGE_BYTES));
    let check = UpgradeCheck {
        endpoint,
        claim: &mut claim,
    };
    // A failed handshake drops the claim and frees the endpoint again.
    let handshake = tokio_tungstenite::accept_hdr_async_with_config(stream, check, Some(config));
    let socket = tokio::time::timeout(HANDSHAKE_TIMEOUT, handshake)
        .await
        .map_err(|_| WsError::Io(std::io::ErrorKind::TimedOut.into()))??;
    match claim {
        Some(claim) => Ok(ExecutorSocket {
            socket,
            _claim: claim,
        }),
        None => Err(WsError::ConnectionClosed),
    }
}

/// How an executor connection ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RelayEnd {
    /// The executor closed normally; the session stays available.
    Graceful,
    /// The executor closed with an explicit abort code.
    Cancelled,
    /// The executor vanished or broke the protocol.
    Crashed,
    /// The session or its browser connection ended first.
    SessionEnded,
}

/// Hooks of the owning daemon.
pub trait RelayObserver: Send + Sync {
    /// The executor sent a message.
    fn on_activity(&self);
    /// A tab was created for the session.
    fn on_tab_created(&self, tab: TabInfo);
    /// A borrowed owner tab must be strictly detached (never closed).
    fn on_detach_borrowed(&self, _tab_id: i64, _reason: &'static str) {}
    /// Offer a detail for the redacted local journal.
    fn on_diagnostic(&self, event: &'static str, page_url: Option<&str>, detail: &Value);
    /// Return a fail-closed refusal when the session or target tab is behind a CDP barrier.
    fn cdp_barrier(&self, _tab_id: Option<i64>) -> Option<Refusal> {
        None
    }
}

/// Serve one executor until either side ends.
pub async fn run_relay<S, O>(
    executor: ExecutorSocket<S>,
    mut engine: RelayEngine,
    link: &ProfileLink,
    channel: (mpsc::Sender<RelayInput>, mpsc::Receiver<RelayInput>),
    mut stop: watch::Receiver<bool>,
    observer: &O,
) -> RelayEnd
where
    S: AsyncRead + AsyncWrite + Unpin,
    O: RelayObserver,
{
    let (replies, mut inputs) = channel;
    let ExecutorSocket { mut socket, _claim } = executor;
    let mut ticks = tokio::time::interval(Duration::from_millis(250));
    ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let ping_interval = engine.options.ping_interval.max(Duration::from_millis(1));
    let mut pings =
        tokio::time::interval_at(tokio::time::Instant::now() + ping_interval, ping_interval);
    pings.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut missed_pongs: u8 = 0;

    let end = loop {
        let outputs = tokio::select! {
            message = socket.next() => match message {
                Some(Ok(Message::Text(text))) => {
                    observer.on_activity();
                    engine.on_executor_message_with_barrier(text.as_str(), Instant::now(), |tab| {
                        observer.cdp_barrier(tab)
                    })
                }
                Some(Ok(Message::Pong(_))) => {
                    missed_pongs = 0;
                    observer.on_activity();
                    continue;
                }
                Some(Ok(Message::Ping(_))) => {
                    observer.on_activity();
                    continue;
                }
                Some(Ok(Message::Binary(_))) => break RelayEnd::Crashed,
                Some(Ok(Message::Close(frame))) => {
                    // A close without a code is what plain `WebSocket.close()` sends.
                    break match frame.map(|frame| frame.code) {
                        None | Some(CloseCode::Normal | CloseCode::Away | CloseCode::Status) => {
                            RelayEnd::Graceful
                        }
                        Some(_) => RelayEnd::Cancelled,
                    };
                }
                Some(Ok(_)) => continue,
                Some(Err(_)) | None => break RelayEnd::Crashed,
            },
            Some(input) = inputs.recv() => engine.on_browser_input(input),
            _ = ticks.tick() => engine.expire(Instant::now()),
            _ = pings.tick() => {
                if missed_pongs >= MAX_MISSED_PONGS {
                    break RelayEnd::Crashed;
                }
                let send = socket.send(Message::Ping(Vec::new().into()));
                match tokio::time::timeout(WRITE_TIMEOUT, send).await {
                    Ok(Ok(())) => {
                        missed_pongs = missed_pongs.saturating_add(1);
                        continue;
                    }
                    Ok(Err(_)) | Err(_) => break RelayEnd::Crashed,
                }
            }
            () = wait_for_flag(&mut stop) => break RelayEnd::SessionEnded,
            () = link.wait_closed() => break RelayEnd::SessionEnded,
        };
        if apply(&mut engine, outputs, &mut socket, link, &replies, observer)
            .await
            .is_err()
        {
            break RelayEnd::Crashed;
        }
    };
    if end == RelayEnd::Graceful {
        for output in engine.reset_browser_state() {
            // Best effort; the session may be closing at the same time.
            let _ = forward_to_browser(&engine, output, link, &replies).await;
        }
    }
    let _ = tokio::time::timeout(Duration::from_secs(1), socket.close(None)).await;
    end
}

struct ExecutorGone;

async fn apply<S, O>(
    engine: &mut RelayEngine,
    outputs: Vec<RelayOutput>,
    socket: &mut WebSocketStream<S>,
    link: &ProfileLink,
    replies: &mpsc::Sender<RelayInput>,
    observer: &O,
) -> Result<(), ExecutorGone>
where
    S: AsyncRead + AsyncWrite + Unpin,
    O: RelayObserver,
{
    let mut queue = std::collections::VecDeque::from(outputs);
    while let Some(output) = queue.pop_front() {
        match output {
            RelayOutput::ToExecutor(message) => {
                let send = socket.send(Message::text(message.to_string()));
                match tokio::time::timeout(WRITE_TIMEOUT, send).await {
                    Ok(Ok(())) => {}
                    Ok(Err(_)) | Err(_) => return Err(ExecutorGone),
                }
            }
            RelayOutput::TabCreated(tab) => observer.on_tab_created(tab),
            RelayOutput::DetachBorrowed { tab_id, reason } => {
                observer.on_detach_borrowed(tab_id, reason);
            }
            RelayOutput::Diagnostic {
                event,
                page_url,
                detail,
            } => observer.on_diagnostic(event, page_url.as_deref(), &detail),
            to_browser @ RelayOutput::ToBrowser { tag, tab_id, .. } => {
                let sent = if let Some(refusal) = observer
                    .cdp_barrier(None)
                    .or_else(|| tab_id.and_then(|id| observer.cdp_barrier(Some(id))))
                {
                    Err(refusal)
                } else {
                    forward_to_browser(engine, to_browser, link, replies).await
                };
                if let (Err(refusal), Some(tag)) = (sent, tag) {
                    let error = WireError::new(refusal_code(&refusal), &refusal.to_string());
                    queue.extend(engine.on_browser_input(RelayInput::Response {
                        tag,
                        result: Err(error),
                    }));
                }
            }
        }
    }
    Ok(())
}

async fn forward_to_browser(
    engine: &RelayEngine,
    output: RelayOutput,
    link: &ProfileLink,
    replies: &mpsc::Sender<RelayInput>,
) -> Result<(), Refusal> {
    let RelayOutput::ToBrowser {
        tag,
        tab_id,
        child,
        method,
        params,
    } = output
    else {
        return Ok(());
    };
    link.send_cdp(
        &engine.options.session_id,
        tab_id,
        child,
        method,
        params,
        tag.map(|tag| (tag, replies.clone())),
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tab(tab_id: i64) -> TabInfo {
        TabInfo {
            tab_id,
            target_id: format!("T{tab_id}"),
            opener_target_id: None,
            url: "https://a.example/".into(),
            title: "A".into(),
        }
    }

    fn engine() -> RelayEngine {
        let options = RelayOptions {
            session_id: "s".into(),
            protected_domains: vec!["bank.example".into()],
            command_timeout: Duration::from_secs(1),
            borrowed_origin: None,
            ping_interval: DEFAULT_RELAY_PING_INTERVAL,
        };
        RelayEngine::new(options, vec![(tab(1), false), (tab(2), true)])
    }

    fn borrowed_engine() -> RelayEngine {
        let options = RelayOptions {
            session_id: "borrowed-s".into(),
            protected_domains: vec!["bank.example".into()],
            command_timeout: Duration::from_secs(1),
            borrowed_origin: Some("https://a.example".into()),
            ping_interval: DEFAULT_RELAY_PING_INTERVAL,
        };
        RelayEngine::new(options, vec![(tab(1), true)])
    }

    fn send(engine: &mut RelayEngine, message: Value) -> Vec<RelayOutput> {
        engine.on_executor_message(&message.to_string(), Instant::now())
    }

    fn browser_event(engine: &mut RelayEngine, method: &str, params: Value) -> Vec<RelayOutput> {
        engine.on_browser_input(RelayInput::Event {
            tab_id: 1,
            child: None,
            method: method.into(),
            params,
        })
    }

    fn executor_messages(outputs: &[RelayOutput]) -> Vec<Value> {
        outputs
            .iter()
            .filter_map(|output| match output {
                RelayOutput::ToExecutor(message) => Some(message.clone()),
                _ => None,
            })
            .collect()
    }

    fn browser_commands(outputs: &[RelayOutput]) -> Vec<(Option<u64>, String)> {
        outputs
            .iter()
            .filter_map(|output| match output {
                RelayOutput::ToBrowser { tag, method, .. } => Some((*tag, method.clone())),
                _ => None,
            })
            .collect()
    }

    fn attach(engine: &mut RelayEngine, target: &str) -> String {
        let outputs = send(
            engine,
            json!({"id": 1, "method": "Target.attachToTarget", "params": {"targetId": target, "flatten": true}}),
        );
        executor_messages(&outputs)
            .last()
            .and_then(|reply| reply.pointer("/result/sessionId"))
            .and_then(Value::as_str)
            .expect("attached")
            .to_owned()
    }

    fn error_data(outputs: &[RelayOutput]) -> Option<String> {
        executor_messages(outputs)
            .last()?
            .pointer("/error/data")?
            .as_str()
            .map(str::to_owned)
    }

    fn open_browser(engine: &mut RelayEngine) -> String {
        let outputs = send(
            engine,
            json!({"id": 1, "method": "Target.attachToBrowserTarget"}),
        );
        executor_messages(&outputs)[0]["result"]["sessionId"]
            .as_str()
            .expect("browser session")
            .to_owned()
    }

    fn set_auto_attach(
        engine: &mut RelayEngine,
        parent: Option<&str>,
        enabled: bool,
    ) -> Vec<Value> {
        let mut command = json!({
            "id": 2, "method": "Target.setAutoAttach",
            "params": {"autoAttach": enabled, "flatten": true}
        });
        let mut reply = json!({"id": 2, "result": {}});
        if let Some(parent) = parent {
            command["sessionId"] = json!(parent);
            reply["sessionId"] = json!(parent);
        }
        let outputs = send(engine, command);
        assert!(browser_commands(&outputs).is_empty());
        let mut messages = executor_messages(&outputs);
        assert_eq!(messages.pop(), Some(reply));
        messages
    }

    fn tab_event(engine: &mut RelayEngine, event: TabEventKind, tab: TabInfo) -> Vec<Value> {
        executor_messages(&engine.on_browser_input(RelayInput::Tab {
            event,
            tab,
            shared: false,
        }))
    }

    #[test]
    fn popup_first_attachment_identifies_its_owned_opener() {
        let mut engine = engine();
        set_auto_attach(&mut engine, None, true);
        let child: TabInfo = serde_json::from_value(json!({
            "tab_id": 3, "target_id": "T3", "opener_target_id": "T1", "url": "about:blank"
        }))
        .expect("popup metadata");
        let events = tab_event(&mut engine, TabEventKind::Created, child);
        assert_eq!(events.len(), 1);
        let info = &events[0]["params"]["targetInfo"];
        assert_eq!(info["openerId"], "T1");
        assert_eq!(info["canAccessOpener"], false);
    }

    #[test]
    fn popup_snapshot_orders_openers_once_per_subscriber_and_rejects_cycles() {
        let mut child = tab(1);
        child.opener_target_id = Some("T3".into());
        let mut engine = RelayEngine::new(
            engine().options,
            vec![(child.clone(), false), (tab(3), false)],
        );
        let browser = open_browser(&mut engine);
        for parent in [None, Some(browser.as_str())] {
            let pages = set_auto_attach(&mut engine, parent, true);
            assert_eq!(pages.len(), 2);
            assert_eq!(pages[0]["params"]["targetInfo"]["targetId"], "T3");
            assert_eq!(pages[1]["params"]["targetInfo"]["openerId"], "T3");
            assert!(set_auto_attach(&mut engine, parent, true).is_empty());
        }
        let mut cycle = tab(3);
        cycle.opener_target_id = Some("T1".into());
        let mut cyclic = RelayEngine::new(engine.options, vec![(child, false), (cycle, false)]);
        for page in set_auto_attach(&mut cyclic, None, true) {
            assert!(page["params"]["targetInfo"].get("openerId").is_none());
        }
    }

    #[test]
    fn popup_link_cannot_be_injected_or_revived() {
        for invalid in ["", "T2", "T3", "foreign"] {
            let mut engine = engine();
            let mut child = tab(3);
            child.opener_target_id = Some(invalid.into());
            tab_event(&mut engine, TabEventKind::Created, child.clone());
            child.opener_target_id = Some("T1".into());
            tab_event(&mut engine, TabEventKind::Updated, child);
            assert!(
                engine
                    .target_info(3)
                    .expect("child")
                    .get("openerId")
                    .is_none()
            );
        }
        let mut engine = engine();
        let mut child = tab(3);
        child.opener_target_id = Some("T1".into());
        child.target_id.clear();
        set_auto_attach(&mut engine, None, true);
        assert!(tab_event(&mut engine, TabEventKind::Created, child).is_empty());
        let attached = tab_event(&mut engine, TabEventKind::Updated, tab(3));
        assert_eq!(attached[0]["params"]["targetInfo"]["openerId"], "T1");
        assert!(tab_event(&mut engine, TabEventKind::Created, tab(3)).is_empty());
        tab_event(&mut engine, TabEventKind::Removed, tab(1));
        tab_event(&mut engine, TabEventKind::Created, tab(1));
        let reply = send(
            &mut engine,
            json!({"id":4,"method":"Target.getTargetInfo","params":{"targetId":"T3"}}),
        );
        let info = &executor_messages(&reply)[0]["result"]["targetInfo"];
        assert_eq!(info["targetId"], "T3");
        assert!(info.get("openerId").is_none());
    }

    #[test]
    fn popup_loses_link_when_either_page_becomes_protected_or_changes_identity() {
        for id in [1, 3] {
            for navigate in [true, false] {
                let mut engine = engine();
                let mut child = tab(3);
                child.opener_target_id = Some("T1".into());
                tab_event(&mut engine, TabEventKind::Created, child);
                assert_eq!(engine.target_info(3).expect("child")["openerId"], "T1");
                if navigate {
                    engine.on_browser_input(RelayInput::Event {
                        tab_id: id,
                        child: None,
                        method: "Page.frameNavigated".into(),
                        params: json!({"frame":{"url":"https://bank.example/"}}),
                    });
                } else {
                    let mut replacement = tab(id);
                    replacement.target_id = "new".into();
                    tab_event(&mut engine, TabEventKind::Updated, replacement);
                }
                assert!(
                    engine
                        .target_info(3)
                        .expect("child")
                        .get("openerId")
                        .is_none()
                );
                tab_event(&mut engine, TabEventKind::Updated, tab(id));
                assert!(
                    engine
                        .target_info(3)
                        .expect("child")
                        .get("openerId")
                        .is_none()
                );
            }
        }
    }

    #[test]
    fn auto_attach_existing_tabs_is_scoped_to_each_browser_session() {
        let mut engine = engine();
        let first = open_browser(&mut engine);
        let second = open_browser(&mut engine);
        let mut pages = BTreeSet::new();
        for parent in [Some(first.as_str()), None, Some(second.as_str())] {
            let events = set_auto_attach(&mut engine, parent, true);
            assert_eq!(events.len(), 2);
            for (event, target) in events.iter().zip(["T1", "T2"]) {
                assert_eq!(event["method"], "Target.attachedToTarget");
                assert_eq!(event.get("sessionId"), parent.map(|id| json!(id)).as_ref());
                assert_eq!(event["params"]["targetInfo"]["targetId"], target);
                let page = event["params"]["sessionId"].as_str().expect("page");
                assert!(pages.insert(page.to_owned()));
            }
            assert!(set_auto_attach(&mut engine, parent, true).is_empty());
        }

        let mut protected = tab(3);
        protected.url = "https://bank.example/".into();
        let announcements = tab_event(&mut engine, TabEventKind::Created, protected);
        assert_eq!(announcements.len(), 3);
        for event in announcements {
            let info = &event["params"]["targetInfo"];
            assert_eq!(info["url"], "about:blank");
            assert_eq!(info["title"], "");
        }
    }

    #[test]
    fn auto_attach_new_tabs_follows_each_browser_subscription() {
        let mut engine = engine();
        let first = open_browser(&mut engine);
        let second = open_browser(&mut engine);
        let parents = [None, Some(first.as_str()), Some(second.as_str())];
        for parent in parents {
            set_auto_attach(&mut engine, parent, true);
        }
        let created = tab_event(&mut engine, TabEventKind::Created, tab(3));
        assert_eq!(created.len(), 3);
        for parent in parents {
            assert!(created.iter().any(|event| {
                event["method"] == "Target.attachedToTarget"
                    && event["sessionId"] == json!(parent)
                    && event["params"]["targetInfo"]["targetId"] == "T3"
            }));
        }
        assert!(tab_event(&mut engine, TabEventKind::Updated, tab(3)).is_empty());
        assert!(tab_event(&mut engine, TabEventKind::Created, tab(3)).is_empty());

        let removed = tab_event(&mut engine, TabEventKind::Removed, tab(3));
        assert_eq!(removed.len(), 3);
        for page in created {
            assert!(removed.iter().any(|event| {
                event["method"] == "Target.detachedFromTarget"
                    && event["sessionId"] == page["sessionId"]
                    && event["params"]["sessionId"] == page["params"]["sessionId"]
            }));
        }
        assert!(tab_event(&mut engine, TabEventKind::Removed, tab(3)).is_empty());
        let mut pending = tab(3);
        pending.target_id.clear();
        assert!(tab_event(&mut engine, TabEventKind::Created, pending).is_empty());
        let restored = tab_event(&mut engine, TabEventKind::Updated, tab(3));
        assert_eq!(restored.len(), 3);
    }

    #[test]
    fn auto_attach_disable_and_browser_detach_leave_other_subscribers_intact() {
        let mut engine = engine();
        let first = open_browser(&mut engine);
        let second = open_browser(&mut engine);
        set_auto_attach(&mut engine, None, true);
        set_auto_attach(&mut engine, Some(&first), true);
        set_auto_attach(&mut engine, Some(&second), true);

        assert!(set_auto_attach(&mut engine, None, false).is_empty());
        assert!(set_auto_attach(&mut engine, Some(&first), false).is_empty());
        let created = tab_event(&mut engine, TabEventKind::Created, tab(3));
        assert_eq!(created.len(), 1);
        assert_eq!(created[0]["sessionId"], second);
        let resumed = set_auto_attach(&mut engine, Some(&first), true);
        assert_eq!(resumed.len(), 1);
        assert_eq!(resumed[0]["params"]["targetInfo"]["targetId"], "T3");

        let close = json!({
            "id": 3, "method": "Target.detachFromTarget", "params": {"sessionId": second}
        });
        let mut detached = executor_messages(&send(&mut engine, close));
        assert_eq!(detached.pop(), Some(json!({"id": 3, "result": {}})));
        assert_eq!(detached.len(), 3);
        assert!(detached.iter().all(|event| {
            event["method"] == "Target.detachedFromTarget" && event["sessionId"] == second
        }));
        let created = tab_event(&mut engine, TabEventKind::Created, tab(4));
        assert_eq!(created.len(), 1);
        assert_eq!(created[0]["sessionId"], first);
    }

    #[test]
    fn auto_attach_counts_explicit_pages_only_for_the_same_parent() {
        let mut engine = engine();
        let browser = open_browser(&mut engine);
        let explicit = attach(&mut engine, "T1");
        let root = set_auto_attach(&mut engine, None, true);
        assert_eq!(root.len(), 1);
        assert_eq!(root[0]["params"]["targetInfo"]["targetId"], "T2");
        let reset = engine.reset_browser_state();
        let pages = set_auto_attach(&mut engine, Some(&browser), true);
        assert_eq!(pages.len(), 2);
        assert_ne!(attach(&mut engine, "T1"), explicit);
        assert!(tab_event(&mut engine, TabEventKind::Updated, tab(1)).is_empty());
        assert_eq!(engine.reset_browser_state(), reset);
    }

    #[test]
    fn auto_attach_announces_only_session_tabs() {
        let mut engine = engine();
        let outputs = send(
            &mut engine,
            json!({"id": 1, "method": "Target.setAutoAttach", "params": {"autoAttach": true, "flatten": true}}),
        );
        let messages = executor_messages(&outputs);
        assert_eq!(messages.len(), 3);
        assert_eq!(messages[0]["params"]["targetInfo"]["targetId"], "T1");
        assert_eq!(messages[2], json!({"id": 1, "result": {}}));
        let created = engine.on_browser_input(RelayInput::Tab {
            event: TabEventKind::Created,
            tab: tab(3),
            shared: false,
        });
        assert_eq!(
            executor_messages(&created)[0]["method"],
            "Target.attachedToTarget"
        );
    }

    #[test]
    fn foreign_targets_and_blocked_methods_never_reach_the_browser() {
        let mut engine = engine();
        let sid = attach(&mut engine, "T1");
        for (method, params) in [
            ("Target.attachToTarget", json!({"targetId": "USER"})),
            ("Target.closeTarget", json!({"targetId": "USER"})),
            // Shared by the owner: usable, but not closable.
            ("Target.closeTarget", json!({"targetId": "T2"})),
            ("Target.getTargetInfo", json!({"targetId": "USER"})),
            ("Target.getTargets", json!({})),
            ("Network.getAllCookies", json!({})),
            ("Storage.getCookies", json!({})),
            ("Storage.runBounceTrackingMitigations", json!({})),
            ("Browser.close", json!({})),
        ] {
            for session in [None, Some(&sid)] {
                let mut message = json!({"id": 5, "method": method, "params": params});
                if let Some(session) = session {
                    message["sessionId"] = json!(session);
                }
                let outputs = send(&mut engine, message);
                assert!(browser_commands(&outputs).is_empty(), "{method}");
                assert_eq!(
                    error_data(&outputs).as_deref(),
                    Some("cookie_policy_blocked"),
                    "{method}"
                );
            }
        }
        // Page commands without a session are refused as well.
        let outputs = send(&mut engine, json!({"id": 6, "method": "Runtime.evaluate"}));
        assert!(browser_commands(&outputs).is_empty());
    }

    #[test]
    fn cookie_changes_follow_the_page_of_the_tab() {
        let mut engine = engine();
        let sid = attach(&mut engine, "T1");
        let allowed = |engine: &mut RelayEngine, method: &str, session: Option<&str>, url: &str| {
            let mut message =
                json!({"id": 5, "method": method, "params": {"name": "n", "url": url}});
            if method == "Network.setCookies" {
                message["params"] = json!({"cookies": [{"name": "n", "value": "v", "url": url}]});
            }
            if let Some(session) = session {
                message["sessionId"] = json!(session);
            }
            let outputs = send(engine, message);
            let forwarded = !browser_commands(&outputs).is_empty();
            if !forwarded {
                assert_eq!(
                    error_data(&outputs).as_deref(),
                    Some("cookie_policy_blocked")
                );
            }
            forwarded
        };
        let (here, next) = ("https://a.example/", "https://b.example/");
        for method in [
            "Network.setCookie",
            "Network.setCookies",
            "Network.deleteCookies",
        ] {
            assert!(allowed(&mut engine, method, Some(&sid), here));
            assert!(!allowed(&mut engine, method, Some(&sid), next));
            assert!(!allowed(&mut engine, method, None, here));
        }
        for (page, on_next) in [(next, true), ("about:blank", false)] {
            let navigated = json!({"frame": {"id": "F", "url": page}});
            browser_event(&mut engine, "Page.frameNavigated", navigated);
            let method = "Network.setCookie";
            assert_eq!(allowed(&mut engine, method, Some(&sid), next), on_next);
            assert!(!allowed(&mut engine, method, Some(&sid), here));
        }
    }

    #[test]
    fn isolated_tab_fails_open_commands_and_returns_as_a_new_page() {
        let mut engine = engine();
        send(
            &mut engine,
            json!({"id": 1, "method": "Target.setAutoAttach", "params": {"autoAttach": true, "flatten": true}}),
        );
        let sid = attach(&mut engine, "T1");
        send(
            &mut engine,
            json!({"id": 2, "sessionId": sid, "method": "Page.reload"}),
        );
        let mut change = |event, url: &str| {
            let tab = TabInfo {
                url: url.into(),
                ..tab(1)
            };
            let outputs = engine.on_browser_input(RelayInput::Tab {
                event,
                tab,
                shared: false,
            });
            executor_messages(&outputs)
        };
        let removed = change(TabEventKind::Removed, "");
        assert!(removed.iter().any(|message| message["id"] == 2
            && message["error"]["message"] == "Target closed"));
        let created = change(TabEventKind::Created, "about:blank");
        assert_eq!(created.len(), 1);
        assert_eq!(created[0]["method"], "Target.attachedToTarget");
        assert_eq!(created[0]["params"]["targetInfo"]["url"], "about:blank");
        assert_ne!(created[0]["params"]["sessionId"], json!(sid));
    }

    #[test]
    fn browser_sessions_attach_tabs_without_involving_the_root_session() {
        let mut engine = engine();
        let open = json!({"id": 1, "method": "Target.attachToBrowserTarget"});
        let outputs = send(&mut engine, open);
        assert!(browser_commands(&outputs).is_empty());
        let browser = executor_messages(&outputs)[0]["result"]["sessionId"].clone();
        let command = |method: &str, params: Value| json!({"id": 2, "sessionId": browser, "method": method, "params": params});
        let attach_tab = command("Target.attachToTarget", json!({"targetId": "T1"}));
        let foreign = command("Target.attachToTarget", json!({"targetId": "USER"}));
        let outputs = send(&mut engine, foreign);
        assert_eq!(
            error_data(&outputs).as_deref(),
            Some("cookie_policy_blocked")
        );

        // Attach and detach are reported to the browser session only.
        let messages = executor_messages(&send(&mut engine, attach_tab.clone()));
        assert_eq!(messages[0]["method"], "Target.attachedToTarget");
        assert_eq!(messages[0]["sessionId"], browser);
        let page = messages[1]["result"]["sessionId"].clone();
        let evaluate = json!({"id": 3, "sessionId": page, "method": "Runtime.evaluate"});
        assert_eq!(
            browser_commands(&send(&mut engine, evaluate.clone())).len(),
            1
        );
        let detach = command("Target.detachFromTarget", json!({"sessionId": page}));
        let messages = executor_messages(&send(&mut engine, detach));
        assert_eq!(messages[0]["method"], "Target.detachedFromTarget");
        assert_eq!(messages[0]["sessionId"], browser);
        assert!(browser_commands(&send(&mut engine, evaluate)).is_empty());

        // Sessions attached through a browser session end with it.
        let page =
            executor_messages(&send(&mut engine, attach_tab))[1]["result"]["sessionId"].clone();
        let close =
            json!({"id": 4, "method": "Target.detachFromTarget", "params": {"sessionId": browser}});
        send(&mut engine, close);
        for session in [&page, &browser] {
            let late = json!({"id": 5, "sessionId": session, "method": "Browser.getVersion"});
            let messages = executor_messages(&send(&mut engine, late));
            assert_eq!(messages[0]["error"]["code"], -32001);
        }
    }

    #[test]
    fn runtime_is_reference_counted_and_contexts_are_replayed() {
        let mut engine = engine();
        let first = attach(&mut engine, "T1");
        let second = attach(&mut engine, "T1");
        let enable = |sid: &str| json!({"id": 2, "sessionId": sid, "method": "Runtime.enable"});
        let disable = |sid: &str| json!({"id": 3, "sessionId": sid, "method": "Runtime.disable"});

        let outputs = send(&mut engine, enable(&first));
        assert_eq!(browser_commands(&outputs).len(), 1);
        let context = json!({"context": {"id": 7}});
        let outputs = browser_event(&mut engine, "Runtime.executionContextCreated", context);
        assert_eq!(executor_messages(&outputs).len(), 1);

        let outputs = send(&mut engine, enable(&second));
        assert!(browser_commands(&outputs).is_empty());
        let messages = executor_messages(&outputs);
        assert_eq!(messages[0]["params"]["context"]["id"], 7);
        assert_eq!(messages[0]["sessionId"], json!(second));

        assert!(browser_commands(&send(&mut engine, disable(&first))).is_empty());
        // Disabling twice must not release the other session's reference.
        assert!(browser_commands(&send(&mut engine, disable(&first))).is_empty());
        let outputs = send(&mut engine, disable(&second));
        assert_eq!(browser_commands(&outputs)[0].1, "Runtime.disable");
    }

    #[test]
    fn duplicate_dialog_error_is_absorbed_only_after_a_dialog() {
        let mut engine = engine();
        let sid = attach(&mut engine, "T1");
        let handle = json!({"id": 4, "sessionId": sid, "method": "Page.handleJavaScriptDialog", "params": {"accept": true}});
        let failure = || Err(WireError::new("cdp", "No dialog is showing"));

        let outputs = send(&mut engine, handle.clone());
        let tag = browser_commands(&outputs)[0].0.expect("tag");
        let outputs = engine.on_browser_input(RelayInput::Response {
            tag,
            result: failure(),
        });
        assert!(executor_messages(&outputs)[0].get("error").is_some());

        browser_event(&mut engine, "Page.javascriptDialogOpening", json!({}));
        let outputs = send(&mut engine, handle);
        let tag = browser_commands(&outputs)[0].0.expect("tag");
        let outputs = engine.on_browser_input(RelayInput::Response {
            tag,
            result: failure(),
        });
        assert_eq!(executor_messages(&outputs)[0]["result"], json!({}));
    }

    #[test]
    fn bfcache_restore_synthesizes_load_events_once() {
        let mut engine = engine();
        attach(&mut engine, "T1");
        let frame = json!({"id": "F", "loaderId": "L", "url": "https://a.example/back"});
        let names = |outputs: &[RelayOutput]| -> Vec<String> {
            executor_messages(outputs)
                .iter()
                .filter_map(|message| message["method"].as_str().map(str::to_owned))
                .collect()
        };
        let outputs = browser_event(
            &mut engine,
            "Page.frameNavigated",
            json!({"frame": frame, "type": "Navigation"}),
        );
        assert_eq!(names(&outputs), ["Page.frameNavigated"]);
        let outputs = browser_event(
            &mut engine,
            "Page.frameNavigated",
            json!({"frame": frame, "type": "BackForwardCacheRestore"}),
        );
        assert_eq!(
            names(&outputs),
            [
                "Page.frameNavigated",
                "Page.lifecycleEvent",
                "Page.domContentEventFired",
                "Page.lifecycleEvent",
                "Page.loadEventFired",
            ]
        );
    }

    #[test]
    fn protected_page_is_neither_observable_nor_drivable() {
        let mut engine = engine();
        let sid = attach(&mut engine, "T1");
        let evaluate = json!({"id": 5, "sessionId": sid, "method": "Runtime.evaluate", "params": {"expression": "1"}});
        let outputs = send(&mut engine, evaluate.clone());
        let tag = browser_commands(&outputs)[0].0.expect("tag");

        let navigated = json!({"frame": {"id": "F", "url": "https://www.bank.example/"}});
        assert!(browser_event(&mut engine, "Page.frameNavigated", navigated).is_empty());
        // An answer that was already on its way is withheld too.
        let outputs = engine.on_browser_input(RelayInput::Response {
            tag,
            result: Ok(json!({"result": {"value": "secret"}})),
        });
        assert_eq!(error_data(&outputs).as_deref(), Some("protected_domain"));
        let outputs = send(&mut engine, evaluate);
        assert_eq!(error_data(&outputs).as_deref(), Some("protected_domain"));
        assert!(browser_event(&mut engine, "Network.responseReceived", json!({})).is_empty());

        let stop = json!({"id": 6, "sessionId": sid, "method": "Page.stopLoading", "params": {}});
        assert_eq!(browser_commands(&send(&mut engine, stop)).len(), 1);

        let leave = json!({"id": 7, "sessionId": sid, "method": "Page.navigate", "params": {"url": "https://a.example/"}});
        assert_eq!(browser_commands(&send(&mut engine, leave)).len(), 1);
    }

    #[test]
    fn history_traversal_checks_the_destination() {
        let mut engine = engine();
        let sid = attach(&mut engine, "T1");
        let history = json!({"entries": [
            {"id": 1, "url": "chrome-extension://abc/page.html"},
            {"id": 2, "url": "https://a.example/ok"},
        ]});
        for (entry, allowed) in [(1, false), (2, true), (3, false)] {
            let outputs = send(
                &mut engine,
                json!({"id": 7, "sessionId": sid, "method": "Page.navigateToHistoryEntry", "params": {"entryId": entry}}),
            );
            let (tag, method) = browser_commands(&outputs).remove(0);
            assert_eq!(method, "Page.getNavigationHistory");
            let outputs = engine.on_browser_input(RelayInput::Response {
                tag: tag.expect("tag"),
                result: Ok(history.clone()),
            });
            assert_eq!(!browser_commands(&outputs).is_empty(), allowed, "{entry}");
        }
    }

    #[test]
    fn removed_tab_detaches_and_fails_outstanding_commands() {
        let mut engine = engine();
        let sid = attach(&mut engine, "T1");
        send(
            &mut engine,
            json!({"id": 8, "sessionId": sid, "method": "Page.reload"}),
        );
        let outputs = engine.on_browser_input(RelayInput::Tab {
            event: TabEventKind::Removed,
            tab: tab(1),
            shared: false,
        });
        let messages = executor_messages(&outputs);
        assert_eq!(messages[0]["method"], "Target.detachedFromTarget");
        assert_eq!(messages[1]["error"]["message"], "Target closed");
    }

    #[test]
    fn overdue_commands_time_out() {
        let mut engine = engine();
        let sid = attach(&mut engine, "T1");
        send(
            &mut engine,
            json!({"id": 9, "sessionId": sid, "method": "Page.reload"}),
        );
        assert!(engine.expire(Instant::now()).is_empty());
        let outputs = engine.expire(Instant::now() + Duration::from_secs(2));
        assert_eq!(executor_messages(&outputs)[0]["id"], 9);
    }

    #[test]
    fn protected_child_iframe_url_is_redacted_in_get_target_info() {
        let mut engine = engine();
        let _sid = attach(&mut engine, "T1");
        let attached = browser_event(
            &mut engine,
            "Target.attachedToTarget",
            json!({
                "sessionId": "child-1",
                "targetInfo": {
                    "targetId": "frame-1",
                    "type": "iframe",
                    "url": "https://widget.example/embed"
                }
            }),
        );
        assert_eq!(executor_messages(&attached).len(), 1);

        // Child iframe navigates to a protected domain while still known in `children`.
        let hidden_nav = engine.on_browser_input(RelayInput::Event {
            tab_id: 1,
            child: Some("child-1".into()),
            method: "Page.frameNavigated".into(),
            params: json!({"frame": {"id": "frame-1", "url": "https://login.bank.example/secret"}}),
        });
        assert!(executor_messages(&hidden_nav).is_empty());

        // `Target.getTargetInfo` by `targetId` or via the child session must redact `url`.
        for query in [
            json!({"id": 10, "method": "Target.getTargetInfo", "params": {"targetId": "frame-1"}}),
            json!({"id": 11, "sessionId": "child-1", "method": "Target.getTargetInfo", "params": {}}),
        ] {
            let outputs = send(&mut engine, query);
            let reply = executor_messages(&outputs)
                .pop()
                .expect("target info reply");
            assert_eq!(reply["result"]["targetInfo"]["url"], "about:blank");
            assert_eq!(reply["result"]["targetInfo"]["targetId"], "frame-1");
        }
    }

    #[test]
    fn borrowed_owner_tab_enforces_detach_only_and_origin_boundary() {
        // 1. Target.closeTarget and Page.close strictly emit DetachBorrowed and NEVER forward close.
        for (method, params) in [
            ("Target.closeTarget", json!({"targetId": "T1"})),
            ("Page.close", json!({})),
        ] {
            let mut engine = borrowed_engine();
            let sid = attach(&mut engine, "T1");
            let outputs = send(
                &mut engine,
                json!({"id": 1, "sessionId": sid, "method": method, "params": params}),
            );
            assert!(browser_commands(&outputs).is_empty(), "{method}");
            assert!(
                outputs.iter().any(|o| matches!(
                    o,
                    RelayOutput::DetachBorrowed {
                        tab_id: 1,
                        reason: "close_requested"
                    }
                )),
                "{method} must emit DetachBorrowed"
            );
            assert!(
                executor_messages(&outputs)
                    .iter()
                    .any(|m| m["method"] == "Target.detachedFromTarget")
            );
        }

        // 2. Target.createTarget is refused on borrowed owner-tab sessions.
        let mut engine = borrowed_engine();
        let sid = attach(&mut engine, "T1");
        let create = send(
            &mut engine,
            json!({"id": 2, "method": "Target.createTarget", "params": {"url": "https://a.example/"}}),
        );
        assert!(browser_commands(&create).is_empty());
        assert_eq!(
            error_data(&create).as_deref(),
            Some("cookie_policy_blocked")
        );

        // 3. Page.navigate stays allowed on allowed_origin and refused off-origin or on protected domain.
        let same = send(
            &mut engine,
            json!({"id": 3, "sessionId": sid, "method": "Page.navigate", "params": {"url": "https://a.example/next"}}),
        );
        assert_eq!(browser_commands(&same).len(), 1);
        let off = send(
            &mut engine,
            json!({"id": 4, "sessionId": sid, "method": "Page.navigate", "params": {"url": "https://other.example/"}}),
        );
        assert!(browser_commands(&off).is_empty());
        assert_eq!(error_data(&off).as_deref(), Some("unauthorized_caller"));
        let prot = send(
            &mut engine,
            json!({"id": 5, "sessionId": sid, "method": "Page.navigate", "params": {"url": "https://bank.example/"}}),
        );
        assert!(browser_commands(&prot).is_empty());
        assert_eq!(error_data(&prot).as_deref(), Some("protected_domain"));

        // 4. Network.loadNetworkResource is unconditionally refused on borrowed tabs (even for
        //    allowed_origin, preventing open-redirect escapes), while ordinary agent sessions keep it.
        for url in [
            "https://a.example/data.json",
            "https://other.example/secret.json",
        ] {
            let load = send(
                &mut engine,
                json!({
                    "id": 6,
                    "sessionId": sid,
                    "method": "Network.loadNetworkResource",
                    "params": {"frameId": "main", "url": url, "options": {}}
                }),
            );
            assert!(browser_commands(&load).is_empty(), "{url}");
            assert_eq!(error_data(&load).as_deref(), Some("unauthorized_caller"));
            assert!(
                executor_messages(&load)[0]["error"]["message"]
                    .as_str()
                    .unwrap_or_default()
                    .contains("request_outside_allowed_origin"),
                "{url}"
            );
        }
        let load_prot = send(
            &mut engine,
            json!({
                "id": 8,
                "sessionId": sid,
                "method": "Network.loadNetworkResource",
                "params": {"frameId": "main", "url": "https://bank.example/secret", "options": {}}
            }),
        );
        assert!(browser_commands(&load_prot).is_empty());
        assert_eq!(error_data(&load_prot).as_deref(), Some("protected_domain"));

        // Ordinary agent-owned session retains Network.loadNetworkResource (subject to protected domains).
        let mut normal = self::engine();
        let normal_sid = attach(&mut normal, "T1");
        let normal_ok = send(
            &mut normal,
            json!({
                "id": 1,
                "sessionId": normal_sid,
                "method": "Network.loadNetworkResource",
                "params": {"frameId": "main", "url": "https://a.example/data.json", "options": {}}
            }),
        );
        assert_eq!(browser_commands(&normal_ok).len(), 1);
        let normal_prot = send(
            &mut normal,
            json!({
                "id": 2,
                "sessionId": normal_sid,
                "method": "Network.loadNetworkResource",
                "params": {"frameId": "main", "url": "https://bank.example/secret", "options": {}}
            }),
        );
        assert!(browser_commands(&normal_prot).is_empty());
        assert_eq!(
            error_data(&normal_prot).as_deref(),
            Some("protected_domain")
        );

        // 4b. Fetch.continueRequest refuses EVERY non-null `url` override on borrowed tabs
        //     (including same-origin rewrites that could trigger 307/308 open-redirect smuggling),
        //     while preserving plain `Fetch.continueRequest({ requestId })` and `url: null`.
        let cont_plain = send(
            &mut engine,
            json!({
                "id": 9,
                "sessionId": sid,
                "method": "Fetch.continueRequest",
                "params": {"requestId": "r1"}
            }),
        );
        assert_eq!(browser_commands(&cont_plain).len(), 1);
        let cont_null = send(
            &mut engine,
            json!({
                "id": 10,
                "sessionId": sid,
                "method": "Fetch.continueRequest",
                "params": {"requestId": "r1", "url": null}
            }),
        );
        assert_eq!(browser_commands(&cont_null).len(), 1);
        for (id, bad_url) in [
            (11, json!("https://a.example/rewritten")),
            (12, json!("https://other.example/exfil")),
            (13, json!("")),
            (14, json!(123)),
        ] {
            let refused = send(
                &mut engine,
                json!({
                    "id": id,
                    "sessionId": sid,
                    "method": "Fetch.continueRequest",
                    "params": {"requestId": "r1", "url": bad_url}
                }),
            );
            assert!(browser_commands(&refused).is_empty(), "{bad_url}");
            assert_eq!(
                error_data(&refused).as_deref(),
                Some("unauthorized_caller"),
                "{bad_url}"
            );
            assert!(
                executor_messages(&refused)[0]["error"]["message"]
                    .as_str()
                    .unwrap_or_default()
                    .contains("request_outside_allowed_origin"),
                "{bad_url}"
            );
        }
        let cont_prot = send(
            &mut engine,
            json!({
                "id": 15,
                "sessionId": sid,
                "method": "Fetch.continueRequest",
                "params": {"requestId": "r1", "url": "https://bank.example/vault"}
            }),
        );
        assert!(browser_commands(&cont_prot).is_empty());
        assert_eq!(error_data(&cont_prot).as_deref(), Some("protected_domain"));

        // Ordinary agent-owned sessions retain Fetch.continueRequest `url` overrides.
        let normal_cont = send(
            &mut normal,
            json!({
                "id": 3,
                "sessionId": normal_sid,
                "method": "Fetch.continueRequest",
                "params": {"requestId": "r1", "url": "https://a.example/rewritten"}
            }),
        );
        assert_eq!(browser_commands(&normal_cont).len(), 1);

        // 5. Main-frame navigation away from allowed_origin triggers immediate DetachBorrowed.
        let drift = browser_event(
            &mut engine,
            "Page.frameNavigated",
            json!({"frame": {"id": "main", "url": "https://other.example/page"}}),
        );
        assert!(drift.iter().any(|o| matches!(
            o,
            RelayOutput::DetachBorrowed {
                tab_id: 1,
                reason: "origin_changed"
            }
        )));
    }

    #[test]
    fn borrowed_owner_tab_isolates_cross_origin_child_targets_and_contexts() {
        let mut engine = borrowed_engine();
        let sid = attach(&mut engine, "T1");

        // Enable Runtime on the main borrowed tab so context events are checked.
        send(
            &mut engine,
            json!({"id": 1, "sessionId": sid, "method": "Runtime.enable", "params": {}}),
        );

        // 1. Cross-origin (and empty-URL) child target attach is resumed + detached, never registered/broadcast.
        for (child_sid, url) in [
            ("foreign-1", "https://other.example/embed"),
            ("empty-1", ""),
        ] {
            let outputs = browser_event(
                &mut engine,
                "Target.attachedToTarget",
                json!({
                    "sessionId": child_sid,
                    "targetInfo": {
                        "targetId": format!("frame-{child_sid}"),
                        "type": "iframe",
                        "url": url
                    }
                }),
            );
            assert!(executor_messages(&outputs).is_empty(), "{child_sid}");
            assert!(
                outputs.iter().any(|o| matches!(
                    o,
                    RelayOutput::ToBrowser {
                        tab_id: Some(1),
                        child: Some(c),
                        method,
                        ..
                    } if c == child_sid && method == "Runtime.runIfWaitingForDebugger"
                )),
                "{child_sid} must be resumed"
            );
            assert!(
                outputs.iter().any(|o| matches!(
                    o,
                    RelayOutput::ToBrowser {
                        tab_id: Some(1),
                        child: None,
                        method,
                        params,
                        ..
                    } if method == "Target.detachFromTarget" && params["sessionId"] == child_sid
                )),
                "{child_sid} must be detached"
            );
            // Attempting to send commands to the blocked child session fails as unknown session.
            let attempt = send(
                &mut engine,
                json!({"id": 2, "sessionId": child_sid, "method": "Runtime.evaluate"}),
            );
            assert!(browser_commands(&attempt).is_empty());
            assert_eq!(executor_messages(&attempt)[0]["error"]["code"], -32001);
        }

        // 2. Runtime.executionContextCreated with off-origin or opaque origin is suppressed;
        //    allowed origin and empty isolated-world origin pass.
        for (origin, visible) in [
            ("https://other.example", false),
            ("null", false),
            ("https://bank.example", false),
            ("https://a.example", true),
            ("", true),
        ] {
            let outputs = browser_event(
                &mut engine,
                "Runtime.executionContextCreated",
                json!({"context": {"id": 10, "origin": origin}}),
            );
            assert_eq!(
                !executor_messages(&outputs).is_empty(),
                visible,
                "origin={origin:?}"
            );
        }

        // 3. Same-origin child target attaches cleanly, then is detached when navigating off-origin
        //    WITHOUT detaching the main borrowed tab.
        let same_attach = browser_event(
            &mut engine,
            "Target.attachedToTarget",
            json!({
                "sessionId": "same-1",
                "targetInfo": {
                    "targetId": "frame-same-1",
                    "type": "iframe",
                    "url": "https://a.example/widget"
                }
            }),
        );
        assert_eq!(executor_messages(&same_attach).len(), 1);
        assert_eq!(
            executor_messages(&same_attach)[0]["method"],
            "Target.attachedToTarget"
        );

        let child_drift = engine.on_browser_input(RelayInput::Event {
            tab_id: 1,
            child: Some("same-1".into()),
            method: "Page.frameNavigated".into(),
            params: json!({"frame": {"id": "frame-same-1", "url": "https://other.example/secret"}}),
        });
        assert!(
            !child_drift
                .iter()
                .any(|o| matches!(o, RelayOutput::DetachBorrowed { .. })),
            "child drift must NOT detach the main borrowed tab"
        );
        assert!(child_drift.iter().any(|o| matches!(
            o,
            RelayOutput::ToBrowser {
                tab_id: Some(1),
                child: None,
                method,
                params,
                ..
            } if method == "Target.detachFromTarget" && params["sessionId"] == "same-1"
        )));
        assert_eq!(
            executor_messages(&child_drift)
                .iter()
                .filter(|m| m["method"] == "Target.detachedFromTarget"
                    && m["params"]["sessionId"] == "same-1")
                .count(),
            1
        );

        // Child session is removed, while main borrowed tab stays completely usable.
        let stale_child = send(
            &mut engine,
            json!({"id": 3, "sessionId": "same-1", "method": "Runtime.evaluate"}),
        );
        assert_eq!(executor_messages(&stale_child)[0]["error"]["code"], -32001);
        let main_ok = send(
            &mut engine,
            json!({"id": 4, "sessionId": sid, "method": "Runtime.evaluate", "params": {"expression": "1"}}),
        );
        assert_eq!(browser_commands(&main_ok).len(), 1);
    }

    #[test]
    fn borrowed_owner_tab_detaches_on_same_site_cross_origin_subframe_and_preserves_cross_site() {
        // Verify same-site helper parity with policy.ts across subdomains, ports, ccTLDs, IPs.
        assert!(urls_are_same_site(
            "https://secret.a.example/vault",
            "https://a.example"
        ));
        assert!(urls_are_same_site(
            "https://a.example:8443/panel",
            "https://a.example"
        ));
        assert!(urls_are_same_site(
            "http://a.example/panel",
            "https://a.example"
        ));
        assert!(urls_are_same_site(
            "https://sub.a.co.uk/panel",
            "https://a.co.uk"
        ));
        assert!(urls_are_same_site(
            "https://a.github.io/x",
            "https://b.github.io"
        ));
        assert!(urls_are_same_site(
            "http://127.0.0.1:9090/x",
            "http://127.0.0.1:8080"
        ));
        assert!(!urls_are_same_site(
            "https://other.invalid/embed",
            "https://a.example"
        ));
        assert!(!urls_are_same_site(
            "https://b.co.uk/embed",
            "https://a.co.uk"
        ));
        assert!(!urls_are_same_site(
            "http://127.0.0.1:8080/x",
            "http://localhost:8080"
        ));
        assert!(!urls_are_same_site("about:blank", "https://a.example"));

        // 1. Cross-site subframe on the main target is suppressed without detaching;
        //    same-site cross-origin subframe detaches with origin_changed.
        let mut engine = borrowed_engine();
        let sid = attach(&mut engine, "T1");
        let cross_site = browser_event(
            &mut engine,
            "Page.frameNavigated",
            json!({"frame": {"id": "sub-1", "parentId": "T1", "url": "https://other.invalid/embed"}}),
        );
        assert!(executor_messages(&cross_site).is_empty());
        assert!(
            !cross_site
                .iter()
                .any(|o| matches!(o, RelayOutput::DetachBorrowed { .. }))
        );

        let same_site = browser_event(
            &mut engine,
            "Page.frameNavigated",
            json!({"frame": {"id": "sub-2", "parentId": "T1", "url": "https://secret.a.example/vault"}}),
        );
        assert!(same_site.iter().any(|o| matches!(
            o,
            RelayOutput::DetachBorrowed {
                tab_id: 1,
                reason: "origin_changed"
            }
        )));
        let after = send(
            &mut engine,
            json!({"id": 5, "sessionId": sid, "method": "Runtime.evaluate"}),
        );
        assert_eq!(executor_messages(&after)[0]["error"]["code"], -32001);

        // 2. Same-site cross-origin child target attach also fails closed by detaching the lease.
        let mut engine2 = borrowed_engine();
        let _sid2 = attach(&mut engine2, "T1");
        let attach_ss = browser_event(
            &mut engine2,
            "Target.attachedToTarget",
            json!({
                "sessionId": "ss-child",
                "targetInfo": {
                    "targetId": "frame-ss",
                    "type": "iframe",
                    "url": "https://secret.a.example/embed"
                }
            }),
        );
        assert!(attach_ss.iter().any(|o| matches!(
            o,
            RelayOutput::DetachBorrowed {
                tab_id: 1,
                reason: "origin_changed"
            }
        )));

        // 3. Same-origin child target navigating to a same-site cross-origin URL detaches the lease.
        let mut engine3 = borrowed_engine();
        let _sid3 = attach(&mut engine3, "T1");
        browser_event(
            &mut engine3,
            "Target.attachedToTarget",
            json!({
                "sessionId": "same-child",
                "targetInfo": {
                    "targetId": "frame-same",
                    "type": "iframe",
                    "url": "https://a.example/widget"
                }
            }),
        );
        let child_ss = engine3.on_browser_input(RelayInput::Event {
            tab_id: 1,
            child: Some("same-child".into()),
            method: "Page.frameNavigated".into(),
            params: json!({"frame": {"id": "frame-same", "url": "https://secret.a.example/admin"}}),
        });
        assert!(child_ss.iter().any(|o| matches!(
            o,
            RelayOutput::DetachBorrowed {
                tab_id: 1,
                reason: "origin_changed"
            }
        )));
    }

    struct CountingObserver(std::sync::atomic::AtomicUsize);

    impl RelayObserver for CountingObserver {
        fn on_activity(&self) {
            self.0.fetch_add(1, Ordering::AcqRel);
        }

        fn on_tab_created(&self, _tab: TabInfo) {}

        fn on_diagnostic(&self, _event: &'static str, _page_url: Option<&str>, _detail: &Value) {}
    }

    #[tokio::test]
    async fn run_relay_ping_pong_keeps_alive_and_detects_dead_peer() {
        let token = "a".repeat(32);

        // 1. Live client answering WebSocket Pings with Pongs triggers observer.on_activity().
        let endpoint = Arc::new(CdpEndpoint::new(&token));
        let (server_io, client_io) = tokio::io::duplex(64 * 1024);
        let accept = tokio::spawn({
            let endpoint = Arc::clone(&endpoint);
            async move { accept_executor(server_io, &endpoint).await.expect("accept") }
        });
        let (mut client_ws, _) =
            tokio_tungstenite::client_async(format!("ws://localhost/session/{token}"), client_io)
                .await
                .expect("client handshake");
        let executor = accept.await.expect("join accept");
        let (link, _queue) = ProfileLink::new(Duration::from_secs(1));
        let (stop_tx, stop_rx) = watch::channel(false);
        let observer = Arc::new(CountingObserver(std::sync::atomic::AtomicUsize::new(0)));
        let options = RelayOptions {
            session_id: "hb-live".into(),
            protected_domains: vec![],
            command_timeout: Duration::from_secs(1),
            borrowed_origin: None,
            ping_interval: Duration::from_millis(40),
        };
        let engine = RelayEngine::new(options, vec![(tab(1), false)]);
        let relay = tokio::spawn({
            let observer = Arc::clone(&observer);
            async move {
                run_relay(
                    executor,
                    engine,
                    &link,
                    mpsc::channel(16),
                    stop_rx,
                    observer.as_ref(),
                )
                .await
            }
        });

        // Explicitly receive Pings and reply with Pongs over 3 intervals.
        let mut pongs_sent = 0;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while pongs_sent < 3 {
            let msg = tokio::time::timeout_at(deadline, client_ws.next())
                .await
                .expect("ping before deadline")
                .expect("stream open")
                .expect("valid ws frame");
            if let Message::Ping(payload) = msg {
                client_ws
                    .send(Message::Pong(payload))
                    .await
                    .expect("send pong");
                pongs_sent += 1;
            }
        }
        // Wait briefly for relay to process the last Pong.
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert!(observer.0.load(Ordering::Acquire) >= 3);
        assert!(!relay.is_finished());
        stop_tx.send_replace(true);
        assert_eq!(relay.await.expect("join relay"), RelayEnd::SessionEnded);

        // 2. Frozen peer that never answers Pings is declared Crashed after 2 consecutive intervals.
        let endpoint = Arc::new(CdpEndpoint::new(&token));
        let (server_io, client_io) = tokio::io::duplex(64 * 1024);
        let accept = tokio::spawn({
            let endpoint = Arc::clone(&endpoint);
            async move { accept_executor(server_io, &endpoint).await.expect("accept") }
        });
        let (_dead_client, _) =
            tokio_tungstenite::client_async(format!("ws://localhost/session/{token}"), client_io)
                .await
                .expect("client handshake");
        let executor = accept.await.expect("join accept");
        let (link, _queue) = ProfileLink::new(Duration::from_secs(1));
        let (_stop_tx, stop_rx) = watch::channel(false);
        let observer = CountingObserver(std::sync::atomic::AtomicUsize::new(0));
        let options = RelayOptions {
            session_id: "hb-dead".into(),
            protected_domains: vec![],
            command_timeout: Duration::from_secs(1),
            borrowed_origin: None,
            ping_interval: Duration::from_millis(40),
        };
        let engine = RelayEngine::new(options, vec![(tab(1), false)]);
        let end = tokio::time::timeout(
            Duration::from_secs(2),
            run_relay(
                executor,
                engine,
                &link,
                mpsc::channel(16),
                stop_rx,
                &observer,
            ),
        )
        .await
        .expect("dead peer detected promptly");
        assert_eq!(end, RelayEnd::Crashed);
        assert_eq!(observer.0.load(Ordering::Acquire), 0);
    }

    #[test]
    fn cdp_barrier_blocks_session_wide_and_per_tab_commands() {
        let mut engine = engine();
        let sid1 = attach(&mut engine, "T1");
        let sid2 = attach(&mut engine, "T2");

        // 1. Session-wide barrier refuses every command (including Target.createTarget,
        //    browser-level discovery, and attached sibling tabs).
        for payload in [
            json!({"id": 10, "method": "Target.getTargetInfo", "params": {"targetId": "T1"}}),
            json!({"id": 11, "method": "Target.createTarget", "params": {"url": "https://a.example/login"}}),
            json!({"id": 12, "sessionId": sid1, "method": "Runtime.evaluate", "params": {"expression": "1"}}),
            json!({"id": 13, "sessionId": sid2, "method": "Network.enable", "params": {}}),
        ] {
            let outputs = engine.on_executor_message_with_barrier(
                &payload.to_string(),
                Instant::now(),
                |tab| {
                    if tab.is_none() {
                        Some(Refusal::UnauthorizedCaller {
                            reason: "session is awaiting owner login handoff".to_owned(),
                        })
                    } else {
                        None
                    }
                },
            );
            assert!(browser_commands(&outputs).is_empty());
            assert_eq!(error_data(&outputs).as_deref(), Some("unauthorized_caller"));
        }

        // 2. Per-tab barrier refuses commands targeting tab 1 while allowing tab 2.
        let blocked_t1 = engine.on_executor_message_with_barrier(
            &json!({"id": 20, "sessionId": sid1, "method": "Runtime.evaluate", "params": {"expression": "1"}}).to_string(),
            Instant::now(),
            |tab| {
                (tab == Some(1)).then(|| Refusal::UnauthorizedCaller {
                    reason: "tab is awaiting owner login handoff".to_owned(),
                })
            },
        );
        assert!(browser_commands(&blocked_t1).is_empty());
        assert_eq!(
            error_data(&blocked_t1).as_deref(),
            Some("unauthorized_caller")
        );

        let allowed_t2 = engine.on_executor_message_with_barrier(
            &json!({"id": 21, "sessionId": sid2, "method": "Page.enable", "params": {}})
                .to_string(),
            Instant::now(),
            |tab| {
                (tab == Some(1)).then(|| Refusal::UnauthorizedCaller {
                    reason: "tab is awaiting owner login handoff".to_owned(),
                })
            },
        );
        assert_eq!(browser_commands(&allowed_t2).len(), 1);
    }

    #[test]
    fn unannounced_popup_requires_created_event_to_register_in_relay() {
        let mut engine = engine();
        send(
            &mut engine,
            json!({"id": 1, "method": "Target.setAutoAttach", "params": {"autoAttach": true, "waitForDebuggerOnStart": false, "flatten": true}}),
        );

        let popup = TabInfo {
            tab_id: 99,
            target_id: "T99".into(),
            opener_target_id: None,
            url: "https://a.example/dashboard".into(),
            title: "Dashboard".into(),
        };

        // Updated alone for an unknown popup tab is ignored by the relay.
        let ignored = engine.on_browser_input(RelayInput::Tab {
            event: TabEventKind::Updated,
            tab: popup.clone(),
            shared: false,
        });
        assert!(executor_messages(&ignored).is_empty());

        // Created registers the previously suppressed popup and auto-attaches it.
        let registered = engine.on_browser_input(RelayInput::Tab {
            event: TabEventKind::Created,
            tab: popup,
            shared: false,
        });
        assert_eq!(executor_messages(&registered).len(), 1);
        assert_eq!(
            executor_messages(&registered)[0]["method"],
            "Target.attachedToTarget"
        );
        assert_eq!(
            executor_messages(&registered)[0]["params"]["targetInfo"]["targetId"],
            "T99"
        );
    }
}
