//! Native Messaging envelope shared with the extension, and host-local control messages
//! that extend the public contract on the same private daemon socket.

use oxi_browser_use_contract::{
    AuthorizedLoginReport, BrowserChannel, OwnerTabAuditEntry, Refusal, RoutineConsentGrant,
    TargetRef, TelemetryMode,
};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::error::HostError;

const MAX_IDENTITY_BYTES: usize = 128;

/// First message of a connected extension.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Hello {
    /// Wire protocol version implemented by the extension.
    pub protocol_version: u32,
    /// Extension version.
    pub extension_version: String,
    /// Stable random identifier of this extension installation.
    pub install_id: String,
    /// Browser channel; both `chrome_beta` and `chrome-beta` spellings are accepted.
    pub browser_channel: String,
    /// Opaque profile key.
    pub profile_key: String,
    /// Optional capabilities.
    #[serde(default)]
    pub capabilities: Vec<String>,
    /// Positively verified owned session IDs currently held in `storage.session`.
    ///
    /// `None` when omitted by a legacy extension; never treated as an authoritative empty set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_session_ids: Option<Vec<String>>,
}

impl Hello {
    /// Validate identity fields and return the browser channel.
    pub fn validate(&self) -> Result<BrowserChannel, HostError> {
        for (name, value) in [
            ("install_id", &self.install_id),
            ("profile_key", &self.profile_key),
        ] {
            // `#` separates profile and installation in a qualified target selector.
            if value.trim().is_empty()
                || value.len() > MAX_IDENTITY_BYTES
                || value.chars().any(|ch| ch.is_control() || ch == '#')
            {
                return Err(HostError::Invalid(format!("hello has an invalid {name}")));
            }
        }
        let channel = Value::String(self.browser_channel.replace('_', "-"));
        serde_json::from_value(channel)
            .map_err(|_| HostError::Invalid("hello names an unknown browser channel".into()))
    }

    /// Replace the reported channel with the one the host found out.
    pub fn set_channel(&mut self, channel: BrowserChannel) -> Result<(), HostError> {
        self.browser_channel = serde_json::from_value(serde_json::to_value(channel)?)?;
        Ok(())
    }
}

/// Browser tab known to the extension.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TabInfo {
    /// Chrome tab identifier.
    pub tab_id: i64,
    /// CDP target identifier.
    #[serde(default)]
    pub target_id: String,
    /// Current URL.
    #[serde(default)]
    pub url: String,
    /// Current title.
    #[serde(default)]
    pub title: String,
}

/// Structured error returned by the extension.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct WireError {
    /// Symbolic or numeric code.
    #[serde(default)]
    pub code: Value,
    /// Safe message.
    #[serde(default)]
    pub message: String,
}

impl WireError {
    /// Build an error with a symbolic code.
    #[must_use]
    pub fn new(code: &str, message: &str) -> Self {
        Self {
            code: Value::String(code.to_owned()),
            message: message.to_owned(),
        }
    }
}

/// Lifecycle change of a session tab.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TabEventKind {
    /// Tab joined the session.
    Created,
    /// URL or title changed.
    Updated,
    /// Tab left the session or was closed.
    Removed,
}

/// Owner decision on an explicit tab handoff.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OwnerHandoffState {
    /// The owner shared one of their own tabs.
    Granted,
    /// The owner withdrew a shared tab.
    Revoked,
    /// The owner finished the requested manual step.
    UserDone,
}

/// Update readiness announced by the extension.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UpdateState {
    /// An update waits for sessions to drain.
    Pending,
    /// The update is applied or no longer needs a drain.
    Ready,
}

/// Cleanup evidence sent in answer to `session_close` and `reclaim_verify`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ExtensionCleanupReport {
    /// Session the evidence belongs to.
    pub session_id: String,
    /// Raw generation stored in `storage.session`, when still known.
    #[serde(default)]
    pub generation: Option<String>,
    /// SHA-256 digest of the generation.
    pub reclaim_digest: String,
    /// Tabs closed by this operation.
    #[serde(default)]
    pub closed_tabs: Vec<i64>,
    /// Verified tabs still present in the live tab list.
    #[serde(default)]
    pub surviving_tabs: Vec<i64>,
    /// Groups without creation-time proof, preserved for the owner.
    #[serde(default)]
    pub owner_review_groups: Vec<Value>,
}

/// Messages from the extension to the host.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ExtensionMessage {
    /// Registration.
    Hello(Hello),
    /// Answer to `session_open`.
    SessionOpened {
        /// Session identifier.
        session_id: String,
        /// Chrome tab group, or -1 for a session that works on a tab shared by the owner.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        group_id: Option<i64>,
        /// Tabs created for the session.
        #[serde(default)]
        tabs: Vec<TabInfo>,
        /// Failure, if the group could not be created.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        error: Option<WireError>,
    },
    /// Session tab lifecycle change.
    TabEvent {
        /// Session identifier.
        session_id: String,
        /// Kind of change.
        event: TabEventKind,
        /// Affected tab.
        tab: TabInfo,
    },
    /// CDP event from `chrome.debugger`.
    CdpEvent {
        /// Session identifier.
        session_id: String,
        /// Source tab.
        tab_id: i64,
        /// Flat child session (OOPIF or worker).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        cdp_session_id: Option<String>,
        /// CDP event name.
        method: String,
        /// Event parameters.
        #[serde(default)]
        params: Value,
    },
    /// Answer to `cdp_command`.
    CdpResponse {
        /// Correlation identifier.
        id: u64,
        /// Session identifier.
        #[serde(default)]
        session_id: Option<String>,
        /// Flat child session that the command addressed.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        cdp_session_id: Option<String>,
        /// Result on success.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        result: Option<Value>,
        /// Error on failure.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        error: Option<WireError>,
    },
    /// Cleanup evidence.
    CleanupReport(ExtensionCleanupReport),
    /// Owner decision on a tab.
    HandoffState {
        /// Session identifier.
        session_id: String,
        /// Affected tab.
        tab_id: i64,
        /// Decision.
        state: OwnerHandoffState,
    },
    /// Extension or browser update progress.
    UpdateStatus {
        /// Update state.
        state: UpdateState,
        /// Version being installed.
        #[serde(default)]
        version: Option<String>,
    },
    /// The owner changed the telemetry mode in the extension.
    SettingsUpdate {
        /// New mode.
        telemetry_mode: TelemetryMode,
    },
    /// Keepalive answer.
    Pong {
        /// Echoed timestamp.
        #[serde(default)]
        ts_ms: u64,
    },
    /// Answer to `owner_tab_attach`.
    OwnerTabAttached {
        /// Lease identifier.
        lease_id: String,
        /// Session identifier.
        session_id: String,
        /// Single matched owner tab (`owner_borrowed`), never any unrelated tabs.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        tab: Option<TabInfo>,
        /// Canonical allowed web origin enforced for the lease.
        #[serde(default)]
        allowed_origin: String,
        /// Grant timestamp in Unix ms.
        #[serde(default)]
        granted_at_unix_ms: u64,
        /// Expiry timestamp in Unix ms.
        #[serde(default)]
        expires_at_unix_ms: u64,
        /// Failure, if policy refused or zero tabs matched.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        error: Option<WireError>,
    },
    /// Answer to `owner_tab_detach` or unsolicited detach event (expiry, origin change, kill switch).
    OwnerTabDetached {
        /// Lease identifier.
        lease_id: String,
        /// Session identifier.
        session_id: String,
        /// Borrowed tab identifier whose debugger was detached.
        tab_id: i64,
        /// Whether the owner's tab remained open.
        #[serde(default)]
        tab_preserved: bool,
        /// Safe machine-readable detach reason.
        #[serde(default)]
        reason: String,
        /// Failure, if proof failed.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        error: Option<WireError>,
    },
    /// Answer to `owner_tab_audit_query`.
    OwnerTabAuditResult {
        /// Correlation identifier.
        request_id: String,
        /// Bounded metadata-only audit entries, newest first.
        #[serde(default)]
        entries: Vec<OwnerTabAuditEntry>,
    },
    /// Answer to `session_login`.
    SessionLoginResult {
        /// Correlation identifier.
        request_id: String,
        /// Session identifier.
        session_id: String,
        /// Metadata-only login report on completion (including `owner_handoff_required`).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        report: Option<AuthorizedLoginReport>,
        /// Failure if the login workflow was refused or could not run.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        error: Option<WireError>,
    },
    /// Any message type this host does not know.
    #[serde(other)]
    Unknown,
}

/// Why a session is being closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CloseReason {
    /// Requested by the caller.
    Normal,
    /// Aborted or cancelled.
    Cancel,
    /// Executor or extension connection was lost.
    Crash,
    /// Idle timeout.
    Idle,
    /// Revoked by the owner.
    Revoke,
}

impl CloseReason {
    /// Stable name used in diagnostics.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Normal => "normal",
            Self::Cancel => "cancel",
            Self::Crash => "crash",
            Self::Idle => "idle",
            Self::Revoke => "revoke",
        }
    }
}

/// Messages from the host to the extension.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum HostMessage {
    /// Registration accepted.
    HelloAck {
        /// Wire protocol version.
        protocol_version: u32,
        /// Whether automation is enabled.
        enabled: bool,
        /// Telemetry mode.
        telemetry_mode: TelemetryMode,
        /// Domains hidden from automation.
        protected_domains: Vec<String>,
        /// Explicitly reconciled orphan session IDs that the extension may close.
        ///
        /// Omitted (`None`) when the connecting extension omitted `active_session_ids`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reconcile_orphan_sessions: Option<Vec<String>>,
    },
    /// Create an isolated tab group.
    SessionOpen {
        /// Session identifier.
        session_id: String,
        /// Raw generation kept only in `storage.session`.
        generation: String,
        /// SHA-256 digest of the generation.
        reclaim_digest: String,
        /// `isolated_group` or `explicit_handoff`.
        ownership_mode: String,
        /// Group title.
        group_title: String,
        /// Group color.
        group_color: String,
    },
    /// Execute a CDP command.
    CdpCommand {
        /// Correlation identifier.
        id: u64,
        /// Session identifier.
        session_id: String,
        /// Target tab, or `null` for session-level tab creation.
        tab_id: Option<i64>,
        /// Flat child session.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        cdp_session_id: Option<String>,
        /// CDP method.
        method: String,
        /// CDP parameters.
        params: Value,
    },
    /// Close the session and its verified tabs.
    SessionClose {
        /// Session identifier.
        session_id: String,
        /// Raw generation.
        generation: String,
        /// SHA-256 digest of the generation.
        reclaim_digest: String,
        /// Reason.
        reason: CloseReason,
        /// Release tabs to the user instead of closing them.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        keep_tabs: bool,
    },
    /// Read back live verified tabs without changing anything.
    ReclaimVerify {
        /// Session identifier.
        session_id: String,
        /// Raw generation; empty when only the digest is known.
        generation: String,
        /// SHA-256 digest of the generation.
        reclaim_digest: String,
    },
    /// Ask the owner for a manual step.
    HandoffRequest {
        /// Session identifier.
        session_id: String,
        /// Tab that needs attention.
        tab_id: i64,
        /// Message shown to the owner.
        message: String,
    },
    /// Changed policy.
    PolicyUpdate {
        /// Whether automation is enabled.
        enabled: bool,
        /// Telemetry mode.
        telemetry_mode: TelemetryMode,
        /// Domains hidden from automation.
        protected_domains: Vec<String>,
    },
    /// Keepalive.
    Ping {
        /// Host timestamp.
        ts_ms: u64,
    },
    /// Slice of an oversized message.
    Part {
        /// Identifier shared by all slices.
        id: String,
        /// Zero-based slice index.
        index: usize,
        /// Number of slices.
        total: usize,
        /// Base64 slice.
        data: String,
    },
    /// An extension frame was drained and dropped because of its size.
    FrameRejected {
        /// Always `frame_too_large`.
        reason: String,
        /// Observed frame size.
        bytes: usize,
    },
    /// Borrow one existing owner tab matching a narrow origin/prefix selector (`owner_borrowed`).
    OwnerTabAttach {
        /// Lease identifier.
        lease_id: String,
        /// Session identifier.
        session_id: String,
        /// Raw generation kept only in `storage.session`.
        generation: String,
        /// SHA-256 digest of the generation.
        reclaim_digest: String,
        /// Authorized task identifier.
        task_id: String,
        /// Authorized agent identifier.
        agent_id: String,
        /// Canonical allowed web origin (`scheme://host[:port]`).
        allowed_origin: String,
        /// Optional URL prefix constraint within `allowed_origin`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        url_prefix: Option<String>,
        /// Optional specific browser tab identifier within `allowed_origin`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        tab_id: Option<i64>,
        /// Bounded non-secret purpose shown in audit metadata and popup UI.
        purpose: String,
        /// Lease duration in seconds (bounded <= 900).
        lease_ttl_secs: u32,
    },
    /// Detach `chrome.debugger` from a borrowed owner tab without closing the tab.
    OwnerTabDetach {
        /// Lease identifier.
        lease_id: String,
        /// Session identifier.
        session_id: String,
        /// Raw generation.
        generation: String,
        /// SHA-256 digest of the generation.
        reclaim_digest: String,
        /// Safe non-secret detach reason.
        reason: String,
    },
    /// Read bounded metadata-only owner-tab audit entries stored locally in the extension.
    OwnerTabAuditQuery {
        /// Correlation identifier.
        request_id: String,
        /// Optional maximum number of entries to return.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        limit: Option<u32>,
    },
    /// Execute a secret-isolated, extension-mediated native-autofill login on an owned session.
    SessionLogin {
        /// Correlation identifier.
        request_id: String,
        /// Session identifier.
        session_id: String,
        /// Raw generation kept only in `storage.session`.
        generation: String,
        /// SHA-256 digest of the generation.
        reclaim_digest: String,
        /// Canonical allowed web origin (`http://` or `https://`).
        allowed_origin: String,
        /// Login entry URL sharing `allowed_origin`.
        login_url: String,
        /// Expected post-auth URL prefix within `allowed_origin`.
        authenticated_url_prefix: String,
        /// Optional existing owned tab identifier inside `session_id`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        tab_id: Option<i64>,
        /// Optional non-secret username or email hint.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        account_hint: Option<String>,
        /// Bounded non-secret purpose string.
        purpose: String,
        /// Explicit structured routine-consent grants.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        allowed_routine_consents: Vec<RoutineConsentGrant>,
        /// Effective login timeout in milliseconds.
        timeout_ms: u32,
    },
}

/// Kind of update handoff serialized with session admission.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HandoffKind {
    /// Extension reload on one profile.
    Reload,
    /// Browser update on one profile.
    BrowserUpdate,
    /// Daemon restart into a replaced binary.
    Restart,
}

/// Host-local requests accepted next to the public contract requests.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum HostRequest {
    /// Turn this connection into a profile bridge.
    Register {
        /// Admitted extension identifier.
        extension_id: String,
        /// Extension greeting.
        hello: Hello,
    },
    /// Describe the running daemon.
    DaemonInfo,
    /// List sessions without revealing ownership proofs.
    ListSessions,
    /// Describe ownership of one session.
    SessionOwnership {
        /// Session identifier.
        session_id: String,
    },
    /// Obtain the CDP endpoint of an owned session.
    CdpEndpoint {
        /// Session identifier.
        session_id: String,
        /// Ownership proof.
        recovery_digest: String,
    },
    /// Clean up a session known only by its digest, for example after a daemon crash.
    ReclaimSession {
        /// Target profile.
        target: TargetRef,
        /// Session identifier.
        session_id: String,
        /// Ownership proof.
        recovery_digest: String,
    },
    /// Ask the owner for a manual step and wait for the answer.
    OwnerHandoff {
        /// Session identifier.
        session_id: String,
        /// Ownership proof.
        recovery_digest: String,
        /// Tab that needs attention.
        tab_id: i64,
        /// Message shown to the owner.
        message: String,
        /// How long to wait.
        timeout_ms: u32,
    },
    /// Drain sessions for an update.
    UpdateHandoff {
        /// Handoff kind.
        kind: HandoffKind,
        /// Affected profile; required except for `restart`.
        target: Option<TargetRef>,
        /// How long active sessions may take to finish.
        drain_timeout_ms: u32,
    },
    /// Atomically change the telemetry mode.
    SetTelemetryMode {
        /// New mode.
        mode: TelemetryMode,
    },
}

/// Public view of one session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionSummary {
    /// Session identifier.
    pub session_id: String,
    /// Target profile.
    pub target: TargetRef,
    /// Session label.
    pub label: String,
    /// Agent that opened it.
    pub agent_id: String,
    /// Task that opened it.
    pub task_id: String,
    /// `active`, `closing`, or `cleanup_pending`.
    pub state: String,
    /// Number of agent-owned tabs.
    pub owned_tabs: usize,
    /// Whether an executor is connected.
    pub executor_connected: bool,
    /// Milliseconds since the last activity.
    pub idle_ms: u64,
}

/// Group without creation-time proof, preserved for the owner.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OwnerReviewGroup {
    /// Group identifier.
    pub group_id: String,
    /// Tabs in the group; at least one when the extension gave no count.
    pub tab_count: usize,
}

impl OwnerReviewGroup {
    /// Accept a bare identifier or an object carrying `group_id` and `tab_count`.
    #[must_use]
    pub fn from_wire(value: &Value) -> Self {
        let id = value.get("group_id").unwrap_or(value);
        Self {
            group_id: match id {
                Value::String(text) => text.chars().take(MAX_IDENTITY_BYTES).collect(),
                Value::Number(number) => number.to_string(),
                _ => "unknown".to_owned(),
            },
            tab_count: value
                .get("tab_count")
                .and_then(Value::as_u64)
                .and_then(|count| usize::try_from(count).ok())
                .unwrap_or(1),
        }
    }
}

/// Host-local replies.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum HostReply {
    /// Bridge registration accepted; the connection switches to native frames.
    Registered,
    /// Daemon description.
    DaemonInfo {
        /// Host version.
        version: String,
        /// Protocol version.
        protocol_version: u32,
        /// Process identifier.
        pid: u32,
        /// Telemetry mode.
        telemetry_mode: TelemetryMode,
        /// Number of sessions.
        sessions: usize,
        /// Whether the binary on disk differs from the running one.
        binary_replaced: bool,
    },
    /// Session list.
    Sessions {
        /// Known sessions.
        sessions: Vec<SessionSummary>,
    },
    /// Ownership of one session.
    Ownership {
        /// Session summary.
        session: Box<SessionSummary>,
        /// Tabs created by the agent; only these are ever closed.
        owned_tab_ids: Vec<i64>,
        /// Tabs shared by the owner; never closed.
        user_tab_ids: Vec<i64>,
        /// Groups on the same profile preserved for the owner.
        owner_review: Vec<OwnerReviewGroup>,
    },
    /// CDP endpoint of an owned session.
    CdpEndpoint {
        /// Absolute Unix socket path.
        socket_path: String,
        /// Secret HTTP path `/session/<token>`.
        path: String,
    },
    /// Owner answer.
    OwnerHandoff {
        /// Decision.
        state: OwnerHandoffState,
    },
    /// Sessions are drained and the update may proceed.
    HandoffReady {
        /// Handoff kind.
        kind: HandoffKind,
    },
    /// Active telemetry mode.
    TelemetryMode {
        /// Mode.
        mode: TelemetryMode,
    },
    /// Fail-closed refusal, encoded like the public contract.
    Refused(Refusal),
}

/// Return `value` if it is an object, otherwise an empty object.
#[must_use]
pub fn object_or_empty(value: Value) -> Value {
    if value.is_object() {
        value
    } else {
        Value::Object(Map::new())
    }
}

/// Encode bytes as standard padded base64.
#[must_use]
pub fn base64_encode(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let group = chunk
            .iter()
            .chain(std::iter::repeat(&0))
            .take(3)
            .fold(0usize, |acc, byte| (acc << 8) | usize::from(*byte));
        for position in 0..4 {
            if position <= chunk.len() {
                out.push(char::from(ALPHABET[(group >> (18 - 6 * position)) & 0x3f]));
            } else {
                out.push('=');
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn base64_matches_rfc_4648_vectors() {
        for (plain, encoded) in [
            ("", ""),
            ("f", "Zg=="),
            ("fo", "Zm8="),
            ("foo", "Zm9v"),
            ("foob", "Zm9vYg=="),
            ("fooba", "Zm9vYmE="),
            ("foobar", "Zm9vYmFy"),
        ] {
            assert_eq!(base64_encode(plain.as_bytes()), encoded);
        }
    }

    #[test]
    fn hello_accepts_both_channel_spellings() {
        let mut hello: Hello = serde_json::from_value(json!({
            "protocol_version": 1, "extension_version": "0.1.0", "install_id": "i",
            "browser_channel": "chrome_beta", "profile_key": "p", "capabilities": ["cdp"]
        }))
        .expect("hello");
        assert_eq!(hello.validate().ok(), Some(BrowserChannel::ChromeBeta));
        hello.browser_channel = "chrome-beta".into();
        assert_eq!(hello.validate().ok(), Some(BrowserChannel::ChromeBeta));
        hello.browser_channel = "netscape".into();
        assert!(hello.validate().is_err());
        hello.browser_channel = "chrome".into();
        hello.install_id = "a#b".into();
        assert!(hello.validate().is_err());
    }

    #[test]
    fn extension_answers_survive_a_round_trip() {
        for message in [
            json!({"type": "session_opened", "session_id": "s", "group_id": 7, "tabs": []}),
            json!({"type": "session_opened", "session_id": "s", "group_id": -1, "tabs": []}),
            json!({"type": "session_opened", "session_id": "s", "tabs": [],
                   "error": {"code": "browser_unavailable", "message": "m"}}),
            json!({"type": "cdp_response", "id": 1, "session_id": "s", "cdp_session_id": "c",
                   "result": {}}),
            json!({"type": "cdp_response", "id": 1, "session_id": "s", "result": {}}),
        ] {
            let parsed: ExtensionMessage = serde_json::from_value(message.clone()).expect("parse");
            assert_eq!(serde_json::to_value(parsed).expect("encode"), message);
        }
    }

    #[test]
    fn unknown_messages_are_tolerated_and_envelope_is_stable() {
        let unknown: ExtensionMessage =
            serde_json::from_value(json!({"type": "future_thing", "x": 1})).expect("tolerated");
        assert_eq!(unknown, ExtensionMessage::Unknown);
        let close = serde_json::to_value(HostMessage::SessionClose {
            session_id: "s".into(),
            generation: "g".into(),
            reclaim_digest: "d".into(),
            reason: CloseReason::Idle,
            keep_tabs: false,
        })
        .expect("encode");
        assert_eq!(
            close,
            json!({"type": "session_close", "session_id": "s", "generation": "g",
                   "reclaim_digest": "d", "reason": "idle"})
        );
    }

    #[test]
    fn hello_and_hello_ack_preserve_mixed_version_reconciliation_semantics() {
        // Legacy extension omits `active_session_ids` -> parsed strictly as None (never empty vec).
        let legacy: Hello = serde_json::from_value(json!({
            "protocol_version": 1, "extension_version": "0.1.0", "install_id": "i",
            "browser_channel": "chrome", "profile_key": "p", "capabilities": ["cdp"]
        }))
        .expect("legacy hello");
        assert_eq!(legacy.active_session_ids, None);

        // New extension distinguishes empty [] from populated ["s1"].
        let empty: Hello = serde_json::from_value(json!({
            "protocol_version": 1, "extension_version": "0.1.1", "install_id": "i",
            "browser_channel": "chrome", "profile_key": "p", "capabilities": ["cdp"],
            "active_session_ids": []
        }))
        .expect("empty active_session_ids");
        assert_eq!(empty.active_session_ids, Some(Vec::new()));

        let populated: Hello = serde_json::from_value(json!({
            "protocol_version": 1, "extension_version": "0.1.1", "install_id": "i",
            "browser_channel": "chrome", "profile_key": "p", "capabilities": ["cdp"],
            "active_session_ids": ["s1", "s2"]
        }))
        .expect("populated active_session_ids");
        assert_eq!(
            populated.active_session_ids,
            Some(vec!["s1".to_owned(), "s2".to_owned()])
        );

        // HelloAck omits `reconcile_orphan_sessions` when None, keeps [] when Some([]).
        let legacy_ack = serde_json::to_value(HostMessage::HelloAck {
            protocol_version: 1,
            enabled: true,
            telemetry_mode: TelemetryMode::Standard,
            protected_domains: vec![],
            reconcile_orphan_sessions: None,
        })
        .expect("legacy ack");
        assert!(legacy_ack.get("reconcile_orphan_sessions").is_none());

        let empty_ack = serde_json::to_value(HostMessage::HelloAck {
            protocol_version: 1,
            enabled: true,
            telemetry_mode: TelemetryMode::Standard,
            protected_domains: vec![],
            reconcile_orphan_sessions: Some(Vec::new()),
        })
        .expect("empty ack");
        assert_eq!(empty_ack["reconcile_orphan_sessions"], json!([]));

        let orphan_ack = serde_json::to_value(HostMessage::HelloAck {
            protocol_version: 1,
            enabled: true,
            telemetry_mode: TelemetryMode::Standard,
            protected_domains: vec![],
            reconcile_orphan_sessions: Some(vec!["s1".to_owned()]),
        })
        .expect("orphan ack");
        assert_eq!(orphan_ack["reconcile_orphan_sessions"], json!(["s1"]));
    }

    #[test]
    fn session_login_host_and_extension_messages_roundtrip() {
        let host = HostMessage::SessionLogin {
            request_id: "login-1".into(),
            session_id: "s1".into(),
            generation: "gen".into(),
            reclaim_digest: "a".repeat(64),
            allowed_origin: "https://app.example".into(),
            login_url: "https://app.example/login".into(),
            authenticated_url_prefix: "https://app.example/dashboard".into(),
            tab_id: Some(7),
            account_hint: Some("synth-bob".into()),
            purpose: "Sign in".into(),
            allowed_routine_consents: vec![],
            timeout_ms: 15_000,
        };
        let encoded = serde_json::to_value(&host).expect("encode host login");
        assert_eq!(encoded["type"], "session_login");
        let decoded: HostMessage = serde_json::from_value(encoded).expect("decode host login");
        assert_eq!(decoded, host);

        let reply = json!({
            "type": "session_login_result",
            "request_id": "login-1",
            "session_id": "s1",
            "report": {
                "session_id": "s1",
                "tab_id": 7,
                "outcome": "authenticated",
                "handoff_reason": null,
                "final_origin": "https://app.example",
                "final_path": "/dashboard",
                "autofill_used": true,
                "consent_accepted": false,
                "recovered_popup": false,
                "elapsed_ms": 110
            }
        });
        let parsed: ExtensionMessage = serde_json::from_value(reply.clone()).expect("parse reply");
        assert_eq!(serde_json::to_value(parsed).expect("encode reply"), reply);
    }
}
