//! Wire protocol, target addressing, task authorization, settings, telemetry,
//! and refusal contracts shared across all `oxi-browser-use` components.
//!
//! This crate performs zero I/O and installs no global tracing subscriber.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use ts_rs::TS;

/// Current wire protocol version.
pub const PROTOCOL_VERSION: u32 = 1;

/// Maximum concurrent sessions permitted per browser profile.
pub const MAX_SESSIONS_PER_PROFILE: usize = 8;

/// Maximum agent-owned tabs permitted per session.
pub const MAX_TABS_PER_SESSION: usize = 32;

/// Native messaging host identifier registered with Chromium browsers.
pub const NATIVE_HOST_NAME: &str = "ai.nddev.oxi.browser_use";

/// Supported Chromium-family browser channels.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, TS)]
#[serde(rename_all = "kebab-case")]
pub enum BrowserChannel {
    /// Google Chrome Beta (Tier 1 primary managed browser).
    ChromeBeta,
    /// Google Chrome Stable.
    Chrome,
    /// Google Chrome Dev.
    ChromeDev,
    /// Google Chrome Canary.
    ChromeCanary,
    /// Chrome for Testing (isolated E2E fixtures).
    ChromeForTesting,
    /// Unbranded Chromium.
    Chromium,
    /// Microsoft Edge.
    Edge,
    /// Brave Browser.
    Brave,
}

/// Explicit target selector identifying a device, browser channel, and profile.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize, TS)]
#[serde(deny_unknown_fields)]
pub struct TargetRef {
    /// Logical device identifier (e.g. `local` or fleet device ID).
    pub device: String,
    /// Browser channel on the target device.
    pub browser: BrowserChannel,
    /// Profile directory key (e.g. `Default`, `Profile 1`).
    pub profile: String,
}

/// Authenticated caller and task context propagated on cross-device requests.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(deny_unknown_fields)]
pub struct TaskIdentity {
    /// Logical host where the calling agent runs.
    pub caller_device: String,
    /// Agent or harness identifier (opaque, non-secret).
    pub agent_id: String,
    /// Explicit task or dispatch identifier authorizing the call.
    pub task_id: String,
    /// Whether the caller runs in a scoped burst/CI task context.
    #[serde(default)]
    pub scoped_ci_task: bool,
}

/// Telemetry and local diagnostic collection mode.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "kebab-case")]
pub enum TelemetryMode {
    /// Zero collection and zero export.
    Off,
    /// Metadata-only operational counters and traces (default).
    #[default]
    Standard,
    /// Metadata-only central counters plus opt-in redacted local diagnostic artifacts.
    Full,
}

/// Retention bounds for opt-in local redacted diagnostic artifacts in `full` mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(deny_unknown_fields)]
pub struct RetentionPolicy {
    /// Maximum retention age in hours before automatic pruning.
    #[serde(default = "default_retention_hours")]
    pub max_age_hours: u32,
    /// Maximum total disk budget in bytes across local diagnostic files.
    #[serde(default = "default_retention_bytes")]
    pub max_bytes: u64,
}

const fn default_retention_hours() -> u32 {
    24
}

const fn default_retention_bytes() -> u64 {
    64 * 1024 * 1024
}

impl Default for RetentionPolicy {
    fn default() -> Self {
        Self {
            max_age_hours: default_retention_hours(),
            max_bytes: default_retention_bytes(),
        }
    }
}

/// Forward-compatible runtime settings for a local daemon or profile bridge.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(deny_unknown_fields)]
pub struct Settings {
    /// Command timeout in milliseconds for single CDP operations.
    #[serde(default = "default_command_timeout_ms")]
    pub command_timeout_ms: u32,
    /// Idle session timeout in milliseconds before verified tab cleanup.
    #[serde(default = "default_idle_timeout_ms")]
    pub idle_timeout_ms: u32,
    /// Active telemetry and local diagnostic mode.
    #[serde(default)]
    pub telemetry_mode: TelemetryMode,
    /// Retention bounds for local `full`-mode diagnostic artifacts.
    #[serde(default)]
    pub retention: RetentionPolicy,
    /// Protected domains blocked from agent inspection, automation, and recording.
    #[serde(default)]
    pub protected_domains: Vec<String>,
}

const fn default_command_timeout_ms() -> u32 {
    30_000
}

const fn default_idle_timeout_ms() -> u32 {
    300_000
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            command_timeout_ms: default_command_timeout_ms(),
            idle_timeout_ms: default_idle_timeout_ms(),
            telemetry_mode: TelemetryMode::Standard,
            retention: RetentionPolicy::default(),
            protected_domains: Vec::new(),
        }
    }
}

/// Fail-closed refusal codes returned across CLI, daemon, router, and SDK boundaries.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Error, TS)]
#[serde(tag = "code", rename_all = "snake_case")]
pub enum Refusal {
    /// Target device is sleeping or offline.
    #[error("target device is offline or sleeping: {device}")]
    DeviceSleeping {
        /// Offline device identifier.
        device: String,
    },
    /// Caller lacks task-authenticated authorization for the target device/profile.
    #[error("caller is not authorized for target: {reason}")]
    UnauthorizedCaller {
        /// Safe machine-readable denial reason.
        reason: String,
    },
    /// Requested browser profile is not connected or extension is disabled.
    #[error("browser profile unavailable: {reason}")]
    BrowserUnavailable {
        /// Safe diagnostic summary.
        reason: String,
    },
    /// Requested domain is protected by owner privacy rules.
    #[error("navigation or inspection blocked on protected domain")]
    ProtectedDomain,
    /// CDP method violates credential, cookie, or profile isolation policy.
    #[error("blocked CDP operation: {method}")]
    CookiePolicyBlocked {
        /// Rejected CDP method name.
        method: String,
    },
    /// Session close could not verify that all agent-owned tabs were removed.
    #[error("cleanup unconfirmed: {surviving_tabs} verified tab(s) remained open")]
    CleanupUnconfirmed {
        /// Count of verified agent-owned tabs still reported by the browser.
        surviving_tabs: usize,
    },
    /// Restored or unverified tab group requires explicit owner review rather than deletion.
    #[error("unverified tab group preserved for owner review: {group_id}")]
    OwnerReviewRequired {
        /// Identifier of the preserved group.
        group_id: String,
    },
    /// Managed browser policy directory or file is unreadable or drifted.
    #[error("managed browser policy unreadable: {detail}")]
    PolicyUnreadable {
        /// Safe diagnostic path or permission detail.
        detail: String,
    },
    /// Host or extension is performing an atomic update handoff.
    #[error("host update handoff in progress")]
    HandoffInProgress,
    /// Configuration failed validation.
    #[error("invalid configuration: {detail}")]
    InvalidConfiguration {
        /// Validation failure summary.
        detail: String,
    },
    /// Operation timed out within its configured deadline.
    #[error("operation timed out after {timeout_ms}ms")]
    Timeout {
        /// Configured timeout in milliseconds.
        timeout_ms: u32,
    },
}

/// Control request sent over `AF_UNIX` or SSH-tunneled router channels.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Request {
    /// Query daemon or router health and live targets.
    Status {
        /// Optional target filter.
        target: Option<TargetRef>,
    },
    /// List known targets across local or fleet scope.
    ListTargets,
    /// Open a new isolated agent tab-group session on an explicit target.
    OpenSession {
        /// Explicit destination device, browser, and profile.
        target: TargetRef,
        /// Caller task authorization identity.
        caller: TaskIdentity,
        /// Logical session label displayed on the tab group.
        session_label: String,
    },
    /// Close an active session and verify live tab removal.
    CloseSession {
        /// Target where the session lives.
        target: TargetRef,
        /// Session identifier.
        session_id: String,
        /// SHA-256 digest of the session generation proving ownership.
        recovery_digest: String,
        /// Keep verified tabs open instead of closing them.
        #[serde(default)]
        keep_tabs: bool,
    },
    /// Immediately revoke active agent sessions on a target device/profile.
    Revoke {
        /// Target device or profile scope.
        target: TargetRef,
        /// Human-readable audit reason (non-secret).
        reason: String,
    },
}

/// Live or offline status of a browser profile target.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(deny_unknown_fields)]
pub struct TargetStatus {
    /// Target identifier.
    pub target: TargetRef,
    /// Whether the profile extension is currently connected and enabled.
    pub ready: bool,
    /// Active agent-owned sessions on this profile.
    pub active_sessions: usize,
    /// Unverified groups preserved for owner review.
    pub owner_review_groups: usize,
    /// Safe diagnostic status code (`ready`, `device_sleeping`, `browser_closed`, etc.).
    pub state: String,
}

/// Result of verified tab cleanup on session close or reconciliation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(deny_unknown_fields)]
pub struct CleanupReport {
    /// Session identifier closed or reconciled.
    pub session_id: String,
    /// Number of verified agent-owned tabs cleanly closed.
    pub closed_tabs: usize,
    /// Number of surviving verified tabs (must be `0` for confirmed cleanup).
    pub surviving_tabs: usize,
    /// Number of user-owned or unverified tabs explicitly preserved untouched.
    pub preserved_tabs: usize,
}

/// Offline or live diagnostic finding from `oxi-browser-use doctor`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(deny_unknown_fields)]
pub struct DiagnosticFinding {
    /// Stable finding code (e.g. `policy_unreadable`, `native_host_missing`).
    pub code: String,
    /// Severity (`ok`, `warn`, `error`).
    pub severity: String,
    /// Concise remediation hint.
    pub summary: String,
}

/// Aggregated offline/live diagnostic report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(deny_unknown_fields)]
pub struct DoctorReport {
    /// Protocol version reported by this binary.
    pub protocol_version: u32,
    /// Active telemetry mode.
    pub telemetry_mode: TelemetryMode,
    /// Structured findings.
    pub findings: Vec<DiagnosticFinding>,
}

/// Reply returned over the control protocol.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Reply {
    /// Healthy status response.
    Status {
        /// Protocol version.
        protocol_version: u32,
        /// Target statuses visible to the caller.
        targets: Vec<TargetStatus>,
    },
    /// Opened session handle (generation digest stored on browser side, never raw secret).
    SessionOpened {
        /// Unique session identifier.
        session_id: String,
        /// SHA-256 hex digest of the session generation for verified reclaim/cleanup.
        recovery_digest: String,
    },
    /// Confirmed session close and cleanup summary.
    SessionClosed(CleanupReport),
    /// Confirmed revocation count.
    Revoked {
        /// Number of drained sessions.
        drained_sessions: usize,
    },
    /// Fail-closed refusal.
    Refused(Refusal),
}

/// Compute the deterministic lowercase hex SHA-256 recovery digest for a session generation token.
#[must_use]
pub fn recovery_digest_hex(generation_secret: &[u8]) -> String {
    let digest = Sha256::digest(generation_secret);
    let mut out = String::with_capacity(64);
    for byte in digest {
        let hi = byte >> 4;
        let lo = byte & 0x0f;
        out.push(hex_nibble(hi));
        out.push(hex_nibble(lo));
    }
    out
}

const fn hex_nibble(nibble: u8) -> char {
    match nibble {
        0..=9 => (b'0' + nibble) as char,
        10..=15 => (b'a' + (nibble - 10)) as char,
        _ => '0',
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn settings_deserialize_empty_json_with_defaults() {
        let parsed: Settings = serde_json::from_str("{}").expect("default settings parse");
        assert_eq!(parsed.command_timeout_ms, 30_000);
        assert_eq!(parsed.idle_timeout_ms, 300_000);
        assert_eq!(parsed.telemetry_mode, TelemetryMode::Standard);
        assert_eq!(parsed.retention.max_age_hours, 24);
        assert!(parsed.protected_domains.is_empty());
    }

    #[test]
    fn recovery_digest_is_deterministic_64_hex_chars() {
        let d1 = recovery_digest_hex(b"synthetic-generation-token");
        let d2 = recovery_digest_hex(b"synthetic-generation-token");
        assert_eq!(d1, d2);
        assert_eq!(d1.len(), 64);
        assert!(d1.chars().all(|c| c.is_ascii_hexdigit()));
    }

    #[test]
    fn request_roundtrip_preserves_target_and_caller() {
        let req = Request::OpenSession {
            target: TargetRef {
                device: "workstation-1".to_owned(),
                browser: BrowserChannel::ChromeBeta,
                profile: "Default".to_owned(),
            },
            caller: TaskIdentity {
                caller_device: "hub".to_owned(),
                agent_id: "lead-browser".to_owned(),
                task_id: "task-001".to_owned(),
                scoped_ci_task: false,
            },
            session_label: "verify-layout".to_owned(),
        };
        let encoded = serde_json::to_string(&req).expect("serialize request");
        let decoded: Request = serde_json::from_str(&encoded).expect("deserialize request");
        assert_eq!(decoded, req);
    }
}
