//! Connection from the daemon to one browser profile, multiplexing all of its sessions.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering, compiler_fence};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use oxi_browser_use_contract::{
    AuthorizedLoginReport, OwnerTabAuditEntry, Refusal, RoutineConsentGrant, WireLoginCredential,
};
use serde_json::Value;
use tokio::io::{AsyncWrite, AsyncWriteExt};
use tokio::sync::{mpsc, oneshot, watch};

use crate::cleanup::{CleanupBackend, OwnedSession};
use crate::error::{HostError, unavailable};
use crate::wire::{
    CloseReason, ExtensionCleanupReport, ExtensionMessage, HostMessage, OwnerHandoffState,
    TabEventKind, TabInfo, WireError,
};

/// Parameters forwarded to the extension to match and borrow a single owner tab.
#[derive(Debug, Clone)]
pub struct OwnerTabAttachParams {
    /// Unique lease identifier.
    pub lease_id: String,
    /// Task identifier.
    pub task_id: String,
    /// Agent identifier.
    pub agent_id: String,
    /// Canonical allowed web origin (`scheme://host[:port]`).
    pub allowed_origin: String,
    /// Optional URL prefix constraint within `allowed_origin`.
    pub url_prefix: Option<String>,
    /// Optional explicit tab identifier within `allowed_origin`.
    pub tab_id: Option<i64>,
    /// Bounded non-secret purpose string.
    pub purpose: String,
    /// Bounded lease duration in seconds (<= 900).
    pub lease_ttl_secs: u32,
}

/// Extension confirmation of an attached `owner_borrowed` tab.
#[derive(Debug, Clone)]
pub struct OwnerTabAttachReply {
    /// Single matched tab (`owner_borrowed`).
    pub tab: TabInfo,
    /// Canonical allowed web origin enforced by the extension.
    pub allowed_origin: String,
    /// Grant timestamp in Unix ms.
    pub granted_at_unix_ms: u64,
    /// Expiry timestamp in Unix ms.
    pub expires_at_unix_ms: u64,
}

/// Extension confirmation of a detach-only owner-tab release.
#[derive(Debug, Clone)]
pub struct OwnerTabDetachReply {
    /// Detached lease identifier.
    pub lease_id: String,
    /// Detached session identifier.
    pub session_id: String,
    /// Tab identifier whose debugger was detached.
    pub tab_id: i64,
    /// Whether the owner's tab remained open.
    pub tab_preserved: bool,
    /// Safe detach reason.
    pub reason: String,
}

/// Parameters forwarded to the extension to execute an authorized native-autofill login.
#[derive(Debug, Clone)]
pub struct SessionLoginParams {
    /// Canonical allowed web origin (`http://` or `https://`).
    pub allowed_origin: String,
    /// Optional explicit canonical intermediate auth origins (max 4).
    pub allowed_auth_origins: Vec<String>,
    /// Login entry URL sharing `allowed_origin` or an explicit `allowed_auth_origins` hop.
    pub login_url: String,
    /// Normalized post-auth destination URL prefix within `allowed_origin`.
    pub authenticated_url_prefix: String,
    /// Optional existing owned tab identifier inside the session.
    pub tab_id: Option<i64>,
    /// Optional non-secret username or email hint.
    pub account_hint: Option<String>,
    /// Bounded non-secret purpose string.
    pub purpose: String,
    /// Validated structured routine-consent grants.
    pub allowed_routine_consents: Vec<RoutineConsentGrant>,
    /// Effective timeout in milliseconds.
    pub timeout_ms: u32,
    /// Optional host-resolved credential for isolated extension UI fill/submit.
    pub credential: Option<WireLoginCredential>,
}

/// Messages queued towards the bridge before senders wait.
const OUTBOUND_QUEUE: usize = 256;

/// Browser input delivered to the relay of one session, in arrival order.
#[derive(Debug, Clone, PartialEq)]
pub enum RelayInput {
    /// CDP event.
    Event {
        /// Source tab.
        tab_id: i64,
        /// Flat child session.
        child: Option<String>,
        /// Event name.
        method: String,
        /// Event parameters.
        params: Value,
    },
    /// Answer to a forwarded command.
    Response {
        /// Tag chosen by the relay.
        tag: u64,
        /// CDP outcome.
        result: Result<Value, WireError>,
    },
    /// Tab lifecycle change.
    Tab {
        /// Kind of change.
        event: TabEventKind,
        /// Affected tab.
        tab: TabInfo,
        /// Whether the owner shared the tab.
        shared: bool,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum WaitKind {
    Open,
    Cleanup,
    OwnerHandoff,
    OwnerTabAttach,
    OwnerTabDetach,
    OwnerTabAudit,
    SessionLogin,
}

type Pending = HashMap<u64, (u64, mpsc::Sender<RelayInput>)>;
type Waiters = HashMap<(String, WaitKind), oneshot::Sender<ExtensionMessage>>;

/// Shared handle of a connected profile.
#[derive(Debug)]
pub struct ProfileLink {
    outbound: mpsc::Sender<Vec<u8>>,
    next_id: AtomicU64,
    pending: Mutex<Pending>,
    waiters: Mutex<Waiters>,
    closed: watch::Sender<bool>,
    reply_timeout: Duration,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

impl ProfileLink {
    /// Create a link and the queue its writer has to drain.
    #[must_use]
    pub fn new(reply_timeout: Duration) -> (Self, mpsc::Receiver<Vec<u8>>) {
        let (outbound, queue) = mpsc::channel(OUTBOUND_QUEUE);
        let link = Self {
            outbound,
            next_id: AtomicU64::new(1),
            pending: Mutex::default(),
            waiters: Mutex::default(),
            closed: watch::Sender::new(false),
            reply_timeout,
        };
        (link, queue)
    }

    /// Queue one message for the extension.
    pub async fn send(&self, message: &HostMessage) -> Result<(), Refusal> {
        let mut bytes =
            serde_json::to_vec(message).map_err(|err| HostError::from(err).into_refusal())?;
        if *self.closed.borrow() {
            bytes.fill(0);
            compiler_fence(Ordering::SeqCst);
            return Err(unavailable("extension_disconnected"));
        }
        let mut closed = self.closed.subscribe();
        tokio::select! {
            sent = self.outbound.send(bytes) => {
                match sent {
                    Ok(()) => Ok(()),
                    Err(mut rejected) => {
                        rejected.0.fill(0);
                        compiler_fence(Ordering::SeqCst);
                        Err(unavailable("extension_disconnected"))
                    }
                }
            }
            _ = closed.changed() => Err(unavailable("extension_disconnected")),
        }
    }

    /// Send a CDP command. With `reply`, the answer reaches that relay under the given tag.
    pub async fn send_cdp(
        &self,
        session_id: &str,
        tab_id: Option<i64>,
        child: Option<String>,
        method: String,
        params: Value,
        reply: Option<(u64, mpsc::Sender<RelayInput>)>,
    ) -> Result<(), Refusal> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        if let Some(reply) = reply {
            lock(&self.pending).insert(id, reply);
        }
        let sent = self
            .send(&HostMessage::CdpCommand {
                id,
                session_id: session_id.to_owned(),
                tab_id,
                cdp_session_id: child,
                method,
                params,
            })
            .await;
        if sent.is_err() {
            lock(&self.pending).remove(&id);
        }
        sent
    }

    async fn exchange(
        &self,
        session_id: &str,
        kind: WaitKind,
        message: &HostMessage,
        timeout: Duration,
    ) -> Result<ExtensionMessage, Refusal> {
        let (tx, rx) = oneshot::channel();
        lock(&self.waiters).insert((session_id.to_owned(), kind), tx);
        let answer = async {
            self.send(message).await?;
            // The sender is dropped when the link closes.
            rx.await.map_err(|_| unavailable("extension_disconnected"))
        };
        let result = tokio::time::timeout(timeout, answer)
            .await
            .unwrap_or_else(|_| {
                Err(Refusal::Timeout {
                    timeout_ms: u32::try_from(timeout.as_millis()).unwrap_or(u32::MAX),
                })
            });
        if result.is_err() {
            lock(&self.waiters).remove(&(session_id.to_owned(), kind));
        }
        result
    }

    /// Create the tab group of a session and return its first tabs.
    pub async fn open_session(
        &self,
        session: &OwnedSession,
        title: &str,
    ) -> Result<Vec<TabInfo>, Refusal> {
        let message = HostMessage::SessionOpen {
            session_id: session.session_id.clone(),
            generation: session.generation.secret().to_owned(),
            reclaim_digest: session.generation.digest().to_owned(),
            ownership_mode: "isolated_group".to_owned(),
            group_title: title.to_owned(),
            group_color: "blue".to_owned(),
        };
        let answer = self
            .exchange(
                &session.session_id,
                WaitKind::Open,
                &message,
                self.reply_timeout,
            )
            .await?;
        match answer {
            ExtensionMessage::SessionOpened {
                tabs, error: None, ..
            } => Ok(tabs),
            _ => Err(unavailable("session_open_failed")),
        }
    }

    /// Ask the owner for a manual step and wait for the decision.
    pub async fn owner_handoff(
        &self,
        session_id: &str,
        tab_id: i64,
        message: String,
        timeout: Duration,
    ) -> Result<OwnerHandoffState, Refusal> {
        let request = HostMessage::HandoffRequest {
            session_id: session_id.to_owned(),
            tab_id,
            message,
        };
        match self
            .exchange(session_id, WaitKind::OwnerHandoff, &request, timeout)
            .await?
        {
            ExtensionMessage::HandoffState { state, .. } => Ok(state),
            _ => Err(unavailable("unexpected_handoff_answer")),
        }
    }

    /// Ask the extension to locally match and attach a single existing owner tab (`owner_borrowed`).
    pub async fn attach_owner_tab(
        &self,
        session: &OwnedSession,
        params: OwnerTabAttachParams,
    ) -> Result<OwnerTabAttachReply, Refusal> {
        let message = HostMessage::OwnerTabAttach {
            lease_id: params.lease_id,
            session_id: session.session_id.clone(),
            generation: session.generation.secret().to_owned(),
            reclaim_digest: session.generation.digest().to_owned(),
            task_id: params.task_id,
            agent_id: params.agent_id,
            allowed_origin: params.allowed_origin,
            url_prefix: params.url_prefix,
            tab_id: params.tab_id,
            purpose: params.purpose,
            lease_ttl_secs: params.lease_ttl_secs,
        };
        let answer = self
            .exchange(
                &session.session_id,
                WaitKind::OwnerTabAttach,
                &message,
                self.reply_timeout,
            )
            .await?;
        match answer {
            ExtensionMessage::OwnerTabAttached {
                tab: Some(tab),
                allowed_origin,
                granted_at_unix_ms,
                expires_at_unix_ms,
                error: None,
                ..
            } => Ok(OwnerTabAttachReply {
                tab,
                allowed_origin,
                granted_at_unix_ms,
                expires_at_unix_ms,
            }),
            ExtensionMessage::OwnerTabAttached {
                error: Some(error), ..
            } => Err(wire_error_to_refusal(&error)),
            _ => Err(unavailable("owner_tab_attach_failed")),
        }
    }

    /// Ask the extension to strictly detach `chrome.debugger` from a borrowed owner tab (never close).
    pub async fn detach_owner_tab(
        &self,
        lease_id: &str,
        session: &OwnedSession,
        reason: &str,
    ) -> Result<OwnerTabDetachReply, Refusal> {
        let message = HostMessage::OwnerTabDetach {
            lease_id: lease_id.to_owned(),
            session_id: session.session_id.clone(),
            generation: session.generation.secret().to_owned(),
            reclaim_digest: session.generation.digest().to_owned(),
            reason: reason.to_owned(),
        };
        let answer = self
            .exchange(
                &session.session_id,
                WaitKind::OwnerTabDetach,
                &message,
                self.reply_timeout,
            )
            .await?;
        match answer {
            ExtensionMessage::OwnerTabDetached {
                lease_id,
                session_id,
                tab_id,
                tab_preserved,
                reason,
                error: None,
            } => Ok(OwnerTabDetachReply {
                lease_id,
                session_id,
                tab_id,
                tab_preserved,
                reason,
            }),
            ExtensionMessage::OwnerTabDetached {
                error: Some(error), ..
            } => Err(wire_error_to_refusal(&error)),
            _ => Err(unavailable("owner_tab_detach_failed")),
        }
    }

    /// Query bounded metadata-only owner-tab audit entries stored in the extension.
    pub async fn owner_tab_audit(
        &self,
        request_id: &str,
        limit: Option<u32>,
    ) -> Result<Vec<OwnerTabAuditEntry>, Refusal> {
        let message = HostMessage::OwnerTabAuditQuery {
            request_id: request_id.to_owned(),
            limit,
        };
        let answer = self
            .exchange(
                request_id,
                WaitKind::OwnerTabAudit,
                &message,
                self.reply_timeout,
            )
            .await?;
        match answer {
            ExtensionMessage::OwnerTabAuditResult { entries, .. } => Ok(entries),
            _ => Err(unavailable("owner_tab_audit_failed")),
        }
    }

    /// Execute a secret-isolated, extension-mediated authorized login on an owned session.
    pub async fn session_login(
        &self,
        request_id: &str,
        session: &OwnedSession,
        params: SessionLoginParams,
        timeout: Duration,
    ) -> Result<AuthorizedLoginReport, Refusal> {
        let message = HostMessage::SessionLogin {
            request_id: request_id.to_owned(),
            session_id: session.session_id.clone(),
            generation: session.generation.secret().to_owned(),
            reclaim_digest: session.generation.digest().to_owned(),
            allowed_origin: params.allowed_origin,
            allowed_auth_origins: params.allowed_auth_origins,
            login_url: params.login_url,
            authenticated_url_prefix: params.authenticated_url_prefix,
            tab_id: params.tab_id,
            account_hint: params.account_hint,
            purpose: params.purpose,
            allowed_routine_consents: params.allowed_routine_consents,
            timeout_ms: params.timeout_ms,
            credential: params.credential,
        };
        let answer = self
            .exchange(request_id, WaitKind::SessionLogin, &message, timeout)
            .await?;
        match answer {
            ExtensionMessage::SessionLoginResult {
                report: Some(report),
                error: None,
                ..
            } => Ok(report),
            ExtensionMessage::SessionLoginResult {
                error: Some(error), ..
            } => Err(wire_error_to_refusal(&error)),
            _ => Err(unavailable("session_login_failed")),
        }
    }

    /// Settle waiting requests and return the message if the daemon has to act on it as well.
    ///
    /// Relay answers go through the same queue as events, which preserves the browser's order.
    pub fn dispatch(&self, message: ExtensionMessage) -> Option<ExtensionMessage> {
        let settle = |session_id: &str, kind: WaitKind, message: ExtensionMessage| {
            if let Some(waiter) = lock(&self.waiters).remove(&(session_id.to_owned(), kind)) {
                // A waiter that just timed out no longer needs the answer.
                let _ = waiter.send(message);
            }
        };
        match message {
            ExtensionMessage::CdpResponse {
                id, result, error, ..
            } => {
                let reply = lock(&self.pending).remove(&id);
                if let Some((tag, relay)) = reply {
                    let result = match error {
                        Some(error) => Err(error),
                        None => Ok(result.unwrap_or_default()),
                    };
                    // A full queue ends the relay through its missing answer deadline.
                    let _ = relay.try_send(RelayInput::Response { tag, result });
                }
                None
            }
            ExtensionMessage::SessionOpened { ref session_id, .. } => {
                settle(&session_id.clone(), WaitKind::Open, message);
                None
            }
            ExtensionMessage::CleanupReport(ref report) => {
                settle(&report.session_id.clone(), WaitKind::Cleanup, message);
                None
            }
            ExtensionMessage::HandoffState { ref session_id, .. } => {
                settle(&session_id.clone(), WaitKind::OwnerHandoff, message.clone());
                Some(message)
            }
            ExtensionMessage::OwnerTabAttached { ref session_id, .. } => {
                settle(&session_id.clone(), WaitKind::OwnerTabAttach, message);
                None
            }
            ExtensionMessage::OwnerTabDetached { ref session_id, .. } => {
                settle(
                    &session_id.clone(),
                    WaitKind::OwnerTabDetach,
                    message.clone(),
                );
                Some(message)
            }
            ExtensionMessage::OwnerTabAuditResult { ref request_id, .. } => {
                settle(&request_id.clone(), WaitKind::OwnerTabAudit, message);
                None
            }
            ExtensionMessage::SessionLoginResult { ref request_id, .. } => {
                settle(&request_id.clone(), WaitKind::SessionLogin, message);
                None
            }
            other => Some(other),
        }
    }

    /// Mark the link as gone and fail everything that waits for it.
    pub fn close(&self) {
        self.closed.send_replace(true);
        lock(&self.waiters).clear();
        lock(&self.pending).clear();
    }

    /// Resolve once the link is closed.
    pub async fn wait_closed(&self) {
        wait_for_flag(&mut self.closed.subscribe()).await;
    }
}

/// Wait until a watched flag becomes true or its owner disappears.
pub async fn wait_for_flag(flag: &mut watch::Receiver<bool>) {
    while !*flag.borrow_and_update() {
        if flag.changed().await.is_err() {
            return;
        }
    }
}

impl CleanupBackend for ProfileLink {
    async fn close(
        &self,
        session: &OwnedSession,
        reason: CloseReason,
        keep_tabs: bool,
    ) -> Result<ExtensionCleanupReport, Refusal> {
        let message = HostMessage::SessionClose {
            session_id: session.session_id.clone(),
            generation: session.generation.secret().to_owned(),
            reclaim_digest: session.generation.digest().to_owned(),
            reason,
            keep_tabs,
        };
        self.cleanup_exchange(session, &message).await
    }

    async fn read_back(&self, session: &OwnedSession) -> Result<ExtensionCleanupReport, Refusal> {
        let message = HostMessage::ReclaimVerify {
            session_id: session.session_id.clone(),
            generation: session.generation.secret().to_owned(),
            reclaim_digest: session.generation.digest().to_owned(),
        };
        self.cleanup_exchange(session, &message).await
    }
}

impl ProfileLink {
    async fn cleanup_exchange(
        &self,
        session: &OwnedSession,
        message: &HostMessage,
    ) -> Result<ExtensionCleanupReport, Refusal> {
        match self
            .exchange(
                &session.session_id,
                WaitKind::Cleanup,
                message,
                self.reply_timeout,
            )
            .await?
        {
            ExtensionMessage::CleanupReport(report) => Ok(report),
            _ => Err(unavailable("unexpected_cleanup_answer")),
        }
    }
}

/// Write one length-prefixed frame between daemon and bridge.
///
/// Unlike frames to the extension these are not bound to Chrome's 1 MiB limit; the bridge splits
/// them where Chrome requires it.
pub async fn write_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    payload: &[u8],
) -> std::io::Result<()> {
    let len = u32::try_from(payload.len())
        .map_err(|_| std::io::Error::other("frame exceeds the length prefix"))?;
    writer.write_all(&len.to_ne_bytes()).await?;
    writer.write_all(payload).await?;
    writer.flush().await
}

fn wire_error_to_refusal(error: &WireError) -> Refusal {
    let code = error.code.as_str().unwrap_or("browser_unavailable");
    let message = if error.message.is_empty() {
        code.to_owned()
    } else {
        error.message.clone()
    };
    match code {
        "target_not_found" => Refusal::TargetNotFound { reason: message },
        "protected_domain" => Refusal::ProtectedDomain,
        "unauthorized_caller" => Refusal::UnauthorizedCaller { reason: message },
        "invalid_configuration" | "invalid_message" => {
            Refusal::InvalidConfiguration { detail: message }
        }
        "handoff_in_progress" => Refusal::HandoffInProgress,
        "timeout" => Refusal::Timeout { timeout_ms: 5_000 },
        "cookie_policy_blocked" => Refusal::CookiePolicyBlocked { method: message },
        _ => Refusal::BrowserUnavailable { reason: message },
    }
}
