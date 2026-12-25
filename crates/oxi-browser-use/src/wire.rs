//! Native Messaging envelope shared with the extension (re-exported from
//! `oxi-browser-use-contract` as the single Rust SSOT), and host-local control messages
//! that extend the public contract on the same private daemon socket.

use oxi_browser_use_contract::{Refusal, TargetRef, TelemetryMode};
pub use oxi_browser_use_contract::{
    WireCloseReason as CloseReason, WireError,
    WireExtensionCleanupReport as ExtensionCleanupReport, WireExtensionMessage as ExtensionMessage,
    WireHello as Hello, WireHostMessage as HostMessage, WireLoginCredential,
    WireOwnerHandoffState as OwnerHandoffState, WireTabEventKind as TabEventKind,
    WireTabInfo as TabInfo, WireUpdateState as UpdateState,
};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

const MAX_IDENTITY_BYTES: usize = 128;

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
    use oxi_browser_use_contract::BrowserChannel;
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
            allowed_auth_origins: vec!["https://accounts.example".into()],
            login_url: "https://app.example/login".into(),
            authenticated_url_prefix: "https://app.example/dashboard".into(),
            tab_id: Some(7),
            account_hint: Some("synth-bob".into()),
            purpose: "Sign in".into(),
            allowed_routine_consents: vec![],
            timeout_ms: 15_000,
            credential: Some(WireLoginCredential {
                matched_origin: "https://app.example".into(),
                username: Some("synth-bob".into()),
                password: "SynthWirePass!98".into(),
                credential_id: Some("acct-1".into()),
            }),
        };
        assert!(!format!("{host:?}").contains("SynthWirePass!98"));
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
                "autofill_used": false,
                "consent_accepted": false,
                "recovered_popup": false,
                "elapsed_ms": 110,
                "credential_source": "resolver",
                "credential_id": "acct-1"
            }
        });
        let parsed: ExtensionMessage = serde_json::from_value(reply.clone()).expect("parse reply");
        assert_eq!(serde_json::to_value(parsed).expect("encode reply"), reply);
    }
}
