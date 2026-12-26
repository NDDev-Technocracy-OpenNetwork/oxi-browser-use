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

/// Serialized bridge payload, overwritten on drop even if sending or writing is cancelled.
pub(crate) struct OutboundFrame(Vec<u8>);

impl std::ops::Deref for OutboundFrame {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        &self.0
    }
}

impl Drop for OutboundFrame {
    fn drop(&mut self) {
        self.0.fill(0);
        compiler_fence(Ordering::SeqCst);
        #[cfg(test)]
        tests::WIPES.set(tests::WIPES.get() + 1);
    }
}

// Count escaped JSON bytes without storing a second copy of the credential.
struct JsonLength(usize);

impl std::io::Write for JsonLength {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0 = self
            .0
            .checked_add(bytes.len())
            .ok_or_else(|| std::io::Error::other("frame length overflow"))?;
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl OutboundFrame {
    fn encode(message: &HostMessage) -> serde_json::Result<Self> {
        if let HostMessage::SessionLogin {
            credential: Some(_),
            ..
        } = message
        {
            let mut length = JsonLength(0);
            serde_json::to_writer(&mut length, message)?;
            let mut frame = Self(vec![0; length.0]);
            serde_json::to_writer(&mut frame.0[..], message)?;
            Ok(frame)
        } else {
            serde_json::to_vec(message).map(Self)
        }
    }
}

#[derive(Debug)]
enum Outbound {
    Bridge(mpsc::Sender<OutboundFrame>),
    External(mpsc::Sender<Vec<u8>>),
}

impl Outbound {
    async fn send(&self, mut frame: OutboundFrame) -> Result<(), Refusal> {
        let disconnected = |_| unavailable("extension_disconnected");
        match self {
            Self::Bridge(tx) => tx.reserve().await.map_err(disconnected)?.send(frame),
            Self::External(tx) => {
                // Keep drop ownership until the caller's queue accepts the bytes.
                let permit = tx.reserve().await.map_err(disconnected)?;
                permit.send(std::mem::take(&mut frame.0));
            }
        }
        Ok(())
    }
}

/// Shared handle of a connected profile.
#[derive(Debug)]
pub struct ProfileLink {
    outbound: Outbound,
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
    /// Create a link and the queue its writer has to drain. The caller owns
    /// the bytes once queued and is responsible for their disposal.
    #[must_use]
    pub fn new(reply_timeout: Duration) -> (Self, mpsc::Receiver<Vec<u8>>) {
        let (outbound, queue) = mpsc::channel(OUTBOUND_QUEUE);
        (
            Self::with_queue(reply_timeout, Outbound::External(outbound)),
            queue,
        )
    }

    pub(crate) fn for_bridge(reply_timeout: Duration) -> (Self, mpsc::Receiver<OutboundFrame>) {
        let (outbound, queue) = mpsc::channel(OUTBOUND_QUEUE);
        (
            Self::with_queue(reply_timeout, Outbound::Bridge(outbound)),
            queue,
        )
    }

    fn with_queue(reply_timeout: Duration, outbound: Outbound) -> Self {
        Self {
            outbound,
            next_id: AtomicU64::new(1),
            pending: Mutex::default(),
            waiters: Mutex::default(),
            closed: watch::Sender::new(false),
            reply_timeout,
        }
    }

    /// Queue one message for the extension.
    pub async fn send(&self, message: &HostMessage) -> Result<(), Refusal> {
        let frame =
            OutboundFrame::encode(message).map_err(|err| HostError::from(err).into_refusal())?;
        let mut closed = self.closed.subscribe();
        if *closed.borrow() {
            return Err(unavailable("extension_disconnected"));
        }
        tokio::select! {
            sent = self.outbound.send(frame) => sent,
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::daemon::write_bridge;
    use std::cell::Cell;
    use tokio::io::AsyncReadExt;

    // Observe cleanup on the test runtime's thread without retaining frame contents.
    thread_local! {
        pub(super) static WIPES: Cell<usize> = const { Cell::new(0) };
    }

    fn login() -> HostMessage {
        HostMessage::SessionLogin {
            request_id: "request".into(),
            session_id: "session".into(),
            generation: "generation".into(),
            reclaim_digest: "a".repeat(64),
            allowed_origin: "https://app.example".into(),
            allowed_auth_origins: vec![],
            login_url: "https://app.example/login".into(),
            authenticated_url_prefix: "https://app.example/home".into(),
            tab_id: None,
            account_hint: None,
            purpose: "Synthetic login".into(),
            allowed_routine_consents: vec![],
            timeout_ms: 1000,
            credential: Some(WireLoginCredential {
                matched_origin: "https://app.example".into(),
                username: Some("test-λ".into()),
                password: "\"\\\n\u{1}λ".repeat(512),
                credential_id: None,
            }),
        }
    }

    #[tokio::test]
    async fn public_link_preserves_the_byte_queue_contract() {
        let (link, mut queue): (_, mpsc::Receiver<Vec<u8>>) = ProfileLink::new(Duration::ZERO);
        let message = HostMessage::Ping { ts_ms: 11 };
        link.send(&message).await.expect("send");
        assert_eq!(
            queue.recv().await,
            Some(serde_json::to_vec(&message).expect("encode"))
        );
    }

    #[tokio::test]
    async fn bridge_preserves_wire_bytes_and_drops_written_frames() {
        WIPES.set(0);
        let (link, queue) = ProfileLink::for_bridge(Duration::ZERO);
        let mut expected = Vec::new();
        for message in [login(), HostMessage::Ping { ts_ms: 7 }] {
            let bytes = serde_json::to_vec(&message).expect("encode");
            expected.extend(u32::try_from(bytes.len()).expect("length").to_ne_bytes());
            expected.extend(bytes);
            link.send(&message).await.expect("queue");
        }
        drop(link);
        let mut written = Vec::new();
        write_bridge(&mut written, queue).await.expect("write");
        assert_eq!(written, expected);
        assert_eq!(WIPES.get(), 2);
    }

    #[tokio::test]
    async fn cancelled_and_rejected_sends_drop_their_frames() {
        WIPES.set(0);
        let (sender, queue) = mpsc::channel(1);
        let link = ProfileLink::with_queue(Duration::ZERO, Outbound::Bridge(sender));
        let message = login();
        link.send(&message).await.expect("fill queue");
        {
            let pending = std::pin::pin!(link.send(&message));
            assert!(futures_util::poll!(pending).is_pending());
            assert_eq!(WIPES.get(), 0);
        }
        assert_eq!(WIPES.get(), 1);
        let mut pending = std::pin::pin!(link.send(&message));
        assert!(futures_util::poll!(pending.as_mut()).is_pending());
        link.close();
        assert!(pending.await.is_err());
        assert_eq!(WIPES.get(), 2);
        drop(queue);
        assert_eq!(WIPES.get(), 3);
    }

    #[tokio::test]
    async fn failed_write_and_disconnected_receiver_drop_their_frames() {
        WIPES.set(0);
        let (link, queue) = ProfileLink::for_bridge(Duration::ZERO);
        let message = login();
        link.send(&message).await.expect("queue");
        let (mut writer, reader) = tokio::io::duplex(5);
        drop(reader);
        assert!(write_bridge(&mut writer, queue).await.is_err());
        assert_eq!(WIPES.get(), 1);
        assert!(link.send(&message).await.is_err());
        assert_eq!(WIPES.get(), 2);
    }

    #[tokio::test]
    async fn interrupted_bridge_drops_partial_and_queued_frames() {
        WIPES.set(0);
        let (link, queue) = ProfileLink::for_bridge(Duration::ZERO);
        let message = login();
        link.send(&message).await.expect("first");
        link.send(&message).await.expect("second");
        let (mut writer, mut reader) = tokio::io::duplex(5);
        {
            let pending = std::pin::pin!(write_bridge(&mut writer, queue));
            assert!(futures_util::poll!(pending).is_pending());
            let mut prefix = [0; 5];
            reader.read_exact(&mut prefix).await.expect("partial frame");
            assert_eq!(prefix[4], b'{');
            assert_eq!(WIPES.get(), 0);
        }
        assert_eq!(WIPES.get(), 2);
    }
}
