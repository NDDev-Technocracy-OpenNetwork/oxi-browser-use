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

/// Maximum length in Unicode scalar values for an [`OwnerTabRequest::purpose`] string.
pub const MAX_OWNER_TAB_PURPOSE_CHARS: usize = 120;

/// Default lease TTL in seconds for task-scoped owner-tab access.
pub const DEFAULT_OWNER_TAB_LEASE_TTL_SECS: u32 = 300;

/// Maximum lease TTL in seconds for task-scoped owner-tab access.
pub const MAX_OWNER_TAB_LEASE_TTL_SECS: u32 = 900;

/// Maximum number of metadata-only owner-tab audit entries retained locally per profile.
pub const MAX_OWNER_TAB_AUDIT_ENTRIES: usize = 256;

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
    /// No authorized owner tab matched the narrow selector (zero disclosure of other tabs).
    #[error("target not found: {reason}")]
    TargetNotFound {
        /// Safe machine-readable reason without disclosing unrelated tabs.
        reason: String,
    },
}

const fn default_owner_tab_lease_ttl_secs() -> u32 {
    DEFAULT_OWNER_TAB_LEASE_TTL_SECS
}

fn default_detach_reason() -> String {
    "normal".to_owned()
}

/// Narrow, least-data request to borrow an existing owner-owned browser tab (`owner_borrowed`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(deny_unknown_fields)]
pub struct OwnerTabRequest {
    /// Explicit destination device, browser, and profile.
    pub target: TargetRef,
    /// Explicit task identifier authorizing the borrow.
    pub task_id: String,
    /// Agent or harness identifier (opaque, non-secret).
    pub agent_id: String,
    /// Exact allowed web origin (`scheme://host[:port]`) to match.
    pub allowed_origin: String,
    /// Optional URL path or origin-scoped URL prefix constraint within `allowed_origin`.
    #[serde(default)]
    pub url_prefix: Option<String>,
    /// Optional specific browser tab identifier to match within `allowed_origin`.
    #[serde(default)]
    pub tab_id: Option<i64>,
    /// Bounded non-secret human-readable purpose (at most 120 characters).
    pub purpose: String,
    /// Requested lease duration in seconds (default 300, capped at 900).
    #[serde(default = "default_owner_tab_lease_ttl_secs")]
    pub lease_ttl_secs: u32,
}

impl OwnerTabRequest {
    /// Return the effective bounded lease TTL in seconds (capped at [`MAX_OWNER_TAB_LEASE_TTL_SECS`]).
    #[must_use]
    pub fn effective_lease_ttl_secs(&self) -> u32 {
        self.lease_ttl_secs.clamp(1, MAX_OWNER_TAB_LEASE_TTL_SECS)
    }

    /// Validate structural, non-secret, and restricted-scheme constraints fail-closed.
    pub fn validate(&self) -> Result<(), Refusal> {
        if self.task_id.is_empty()
            || self.task_id.len() > 128
            || self.task_id.contains(':')
            || self
                .task_id
                .bytes()
                .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
        {
            return Err(Refusal::InvalidConfiguration {
                detail: "owner tab task_id must be 1..=128 non-whitespace chars without ':'"
                    .to_owned(),
            });
        }
        if self.agent_id.is_empty()
            || self.agent_id.len() > 128
            || self
                .agent_id
                .bytes()
                .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
        {
            return Err(Refusal::InvalidConfiguration {
                detail: "owner tab agent_id must be 1..=128 non-whitespace chars".to_owned(),
            });
        }
        validate_owner_tab_purpose(&self.purpose)?;
        if self.lease_ttl_secs == 0 {
            return Err(Refusal::InvalidConfiguration {
                detail: "owner tab lease_ttl_secs must be positive".to_owned(),
            });
        }
        if let Some(tab_id) = self.tab_id
            && tab_id <= 0
        {
            return Err(Refusal::InvalidConfiguration {
                detail: "owner tab tab_id must be positive".to_owned(),
            });
        }
        validate_origin_scheme(&self.allowed_origin)?;
        if let Some(prefix) = &self.url_prefix {
            if prefix.is_empty() || prefix.len() > 512 || prefix.chars().any(char::is_control) {
                return Err(Refusal::InvalidConfiguration {
                    detail: "owner tab url_prefix must be 1..=512 non-control bytes".to_owned(),
                });
            }
            if is_restricted_scheme(prefix) {
                return Err(Refusal::ProtectedDomain);
            }
        }
        Ok(())
    }
}

/// Active task-scoped lease over a single borrowed owner tab (`owner_borrowed`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(deny_unknown_fields)]
pub struct OwnerTabLease {
    /// Unique lease identifier.
    pub lease_id: String,
    /// Session identifier usable with session CDP/detach flows.
    pub session_id: String,
    /// SHA-256 hex digest proving lease ownership (never raw secret).
    pub recovery_digest: String,
    /// Matched browser tab identifier (`owner_borrowed`, never closed).
    pub tab_id: i64,
    /// Canonical allowed web origin enforced for the lifetime of this lease.
    pub allowed_origin: String,
    /// Optional URL prefix enforced on match.
    #[serde(default)]
    pub url_prefix: Option<String>,
    /// Bounded non-secret purpose recorded in audit metadata and shown in extension UI.
    pub purpose: String,
    /// Authorized task identifier.
    pub task_id: String,
    /// Authorized agent identifier.
    pub agent_id: String,
    /// Unix timestamp in milliseconds when access was granted.
    pub granted_at_unix_ms: u64,
    /// Unix timestamp in milliseconds when the lease automatically detaches.
    pub expires_at_unix_ms: u64,
}

/// Bounded metadata-only audit entry for a task-scoped owner-tab borrow.
///
/// Structurally omits page titles, full URLs/queries, DOM payloads, cookies, and secrets.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(deny_unknown_fields)]
pub struct OwnerTabAuditEntry {
    /// Unique lease identifier.
    pub lease_id: String,
    /// Authorized task identifier.
    pub task_id: String,
    /// Authorized agent identifier.
    pub agent_id: String,
    /// Canonical web origin (`scheme://host[:port]`) of the borrowed tab.
    pub origin: String,
    /// Bounded non-secret purpose string (at most 120 characters).
    pub purpose: String,
    /// Unix timestamp in milliseconds when access was granted.
    pub granted_at: u64,
    /// Unix timestamp in milliseconds when `chrome.debugger` was detached, or `null` if active.
    #[serde(default)]
    pub detached_at: Option<u64>,
    /// Safe machine-readable status or detach reason.
    pub reason: String,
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
    /// Borrow an existing owner tab matching a narrow origin/prefix selector (detach-only).
    AttachOwnerTab {
        /// Narrow owner-tab match selector and bounded lease parameters.
        request: OwnerTabRequest,
        /// Caller task authorization identity.
        caller: TaskIdentity,
    },
    /// Detach `chrome.debugger` from a borrowed owner tab without closing the tab.
    DetachOwnerTab {
        /// Target where the borrowed lease lives.
        target: TargetRef,
        /// Caller task authorization identity.
        caller: TaskIdentity,
        /// Lease or session identifier to detach.
        lease_id: String,
        /// SHA-256 digest proving lease ownership.
        recovery_digest: String,
        /// Non-secret reason for detaching.
        #[serde(default = "default_detach_reason")]
        reason: String,
    },
    /// Query bounded metadata-only owner-tab audit entries for a target.
    OwnerTabAudit {
        /// Target device, browser, and profile to inspect.
        target: TargetRef,
        /// Caller task authorization identity.
        caller: TaskIdentity,
        /// Optional maximum number of recent entries to return.
        #[serde(default)]
        limit: Option<u32>,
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
    /// Confirmed task-scoped lease over a single existing owner tab (`owner_borrowed`).
    OwnerTabAttached(OwnerTabLease),
    /// Confirmed detach-only release of a borrowed owner tab (never closed).
    OwnerTabDetached {
        /// Lease identifier that was detached.
        lease_id: String,
        /// Session identifier that ended.
        session_id: String,
        /// Borrowed tab identifier whose debugger was detached.
        tab_id: i64,
        /// Whether the owner's tab remained open.
        tab_preserved: bool,
        /// Safe detach reason recorded in the audit trail.
        reason: String,
    },
    /// Bounded metadata-only audit log of owner-tab borrows.
    OwnerTabAudit {
        /// Metadata-only audit entries, newest first.
        entries: Vec<OwnerTabAuditEntry>,
    },
    /// Fail-closed refusal.
    Refused(Refusal),
}

const RESTRICTED_ORIGIN_SCHEMES: [&str; 14] = [
    "chrome-extension:",
    "chrome:",
    "chrome-search:",
    "chrome-untrusted:",
    "devtools:",
    "edge:",
    "brave:",
    "view-source:",
    "javascript:",
    "file:",
    "data:",
    "about:",
    "blob:",
    "filesystem:",
];

const PURPOSE_SECRET_PREFIXES: [&str; 11] = [
    "sk-",
    "sk_",
    "ghp_",
    "gho_",
    "ghu_",
    "ghs_",
    "ghr_",
    "github_pat_",
    "glpat-",
    "xox",
    "eyj",
];

const PURPOSE_SECRET_MARKERS: [&str; 8] = [
    "bearer ",
    "authorization:",
    "password=",
    "password:",
    "cookie=",
    "cookie:",
    "-----begin ",
    "api_key=",
];

fn compact_lowercase(raw: &str) -> String {
    raw.chars()
        .filter(|ch| *ch > ' ')
        .map(|ch| ch.to_ascii_lowercase())
        .collect()
}

fn is_restricted_scheme(raw: &str) -> bool {
    let compact = compact_lowercase(raw);
    RESTRICTED_ORIGIN_SCHEMES
        .iter()
        .any(|scheme| compact.starts_with(scheme))
}

fn validate_origin_scheme(raw_origin: &str) -> Result<(), Refusal> {
    if raw_origin.trim().is_empty() || raw_origin.chars().any(char::is_control) {
        return Err(Refusal::InvalidConfiguration {
            detail: "allowed_origin must be a non-empty http(s) origin".to_owned(),
        });
    }
    if is_restricted_scheme(raw_origin) {
        return Err(Refusal::ProtectedDomain);
    }
    let trimmed = raw_origin.trim();
    let lower = trimmed.to_ascii_lowercase();
    if !lower.starts_with("http://") && !lower.starts_with("https://") {
        if lower.contains(':') {
            return Err(Refusal::ProtectedDomain);
        }
        return Err(Refusal::InvalidConfiguration {
            detail: "allowed_origin must specify http:// or https://".to_owned(),
        });
    }
    Ok(())
}

/// Validate that an owner-tab purpose string is non-empty, bounded to 120 characters,
/// free of control characters, and contains no obvious secret material.
pub fn validate_owner_tab_purpose(purpose: &str) -> Result<(), Refusal> {
    let trimmed = purpose.trim();
    if trimmed.is_empty()
        || trimmed.chars().count() > MAX_OWNER_TAB_PURPOSE_CHARS
        || purpose.chars().any(char::is_control)
    {
        return Err(Refusal::InvalidConfiguration {
            detail: format!(
                "owner tab purpose must be 1..={MAX_OWNER_TAB_PURPOSE_CHARS} non-control characters"
            ),
        });
    }
    let lower = trimmed.to_ascii_lowercase();
    if PURPOSE_SECRET_MARKERS
        .iter()
        .any(|marker| lower.contains(marker))
    {
        return Err(Refusal::InvalidConfiguration {
            detail: "owner tab purpose must not contain credentials or secrets".to_owned(),
        });
    }
    for token in lower.split(|ch: char| {
        ch.is_ascii_whitespace() || matches!(ch, '=' | ':' | ',' | ';' | '"' | '\'')
    }) {
        if PURPOSE_SECRET_PREFIXES
            .iter()
            .any(|prefix| token.starts_with(prefix))
        {
            return Err(Refusal::InvalidConfiguration {
                detail: "owner tab purpose must not contain secret tokens".to_owned(),
            });
        }
        if token.len() >= 32 && token.bytes().all(|b| b.is_ascii_alphanumeric()) {
            return Err(Refusal::InvalidConfiguration {
                detail: "owner tab purpose must not contain opaque keys or digests".to_owned(),
            });
        }
    }
    Ok(())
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

    #[test]
    fn owner_tab_request_defaults_bounds_and_roundtrip() {
        let raw = r#"{
            "target": {"device": "workstation-1", "browser": "chrome-beta", "profile": "Default"},
            "task_id": "task-42",
            "agent_id": "browser-agent",
            "allowed_origin": "https://app.example",
            "purpose": "Verify checkout state"
        }"#;
        let parsed: OwnerTabRequest = serde_json::from_str(raw).expect("parse owner tab request");
        assert_eq!(parsed.lease_ttl_secs, DEFAULT_OWNER_TAB_LEASE_TTL_SECS);
        assert_eq!(parsed.url_prefix, None);
        assert_eq!(parsed.tab_id, None);
        assert!(parsed.validate().is_ok());

        let capped = OwnerTabRequest {
            lease_ttl_secs: 3600,
            ..parsed.clone()
        };
        assert_eq!(
            capped.effective_lease_ttl_secs(),
            MAX_OWNER_TAB_LEASE_TTL_SECS
        );

        let zero_ttl = OwnerTabRequest {
            lease_ttl_secs: 0,
            ..parsed.clone()
        };
        assert!(matches!(
            zero_ttl.validate(),
            Err(Refusal::InvalidConfiguration { .. })
        ));

        for scheme in [
            "chrome://settings",
            "chrome-extension://abcdef/popup.html",
            "devtools://devtools",
            "javascript:alert(1)",
            "file:///etc/hosts",
        ] {
            let bad = OwnerTabRequest {
                allowed_origin: scheme.to_owned(),
                ..parsed.clone()
            };
            assert_eq!(bad.validate(), Err(Refusal::ProtectedDomain), "{scheme}");
        }

        let too_long = OwnerTabRequest {
            purpose: "a".repeat(MAX_OWNER_TAB_PURPOSE_CHARS + 1),
            ..parsed.clone()
        };
        assert!(matches!(
            too_long.validate(),
            Err(Refusal::InvalidConfiguration { .. })
        ));

        let secret_purpose = OwnerTabRequest {
            purpose: "check with Authorization: synthetic".to_owned(),
            ..parsed.clone()
        };
        assert!(matches!(
            secret_purpose.validate(),
            Err(Refusal::InvalidConfiguration { .. })
        ));

        let attach_req = Request::AttachOwnerTab {
            request: parsed,
            caller: TaskIdentity {
                caller_device: "hub".to_owned(),
                agent_id: "browser-agent".to_owned(),
                task_id: "task-42".to_owned(),
                scoped_ci_task: false,
            },
        };
        let encoded = serde_json::to_string(&attach_req).expect("serialize attach");
        let decoded: Request = serde_json::from_str(&encoded).expect("deserialize attach");
        assert_eq!(decoded, attach_req);
    }
}
