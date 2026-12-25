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

/// Default timeout in milliseconds for an authorized login workflow.
pub const DEFAULT_LOGIN_TIMEOUT_MS: u32 = 15_000;

/// Minimum timeout in milliseconds for an authorized login workflow.
pub const MIN_LOGIN_TIMEOUT_MS: u32 = 1_000;

/// Maximum timeout in milliseconds for an authorized login workflow.
pub const MAX_LOGIN_TIMEOUT_MS: u32 = 60_000;

/// Maximum length in Unicode scalar values for an [`AuthorizedLoginRequest::account_hint`].
pub const MAX_ACCOUNT_HINT_CHARS: usize = 128;

/// Maximum number of explicit routine-consent grants per [`AuthorizedLoginRequest`].
pub const MAX_ROUTINE_CONSENT_GRANTS: usize = 4;

/// Maximum length in Unicode scalar values for a [`RoutineConsentGrant`] scope or button label.
pub const MAX_ROUTINE_CONSENT_LABEL_CHARS: usize = 64;

/// Maximum length in Unicode scalar values for [`RoutineConsentGrant::expected_prompt_text`].
pub const MAX_ROUTINE_CONSENT_PROMPT_CHARS: usize = 120;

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

const fn default_login_timeout_ms() -> u32 {
    DEFAULT_LOGIN_TIMEOUT_MS
}

/// Action authorized for a narrowly scoped, non-material routine consent prompt.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
pub enum RoutineConsentDecision {
    /// Click the single matching routine confirmation/allow button.
    Allow,
    /// Click the single matching routine dismissal button.
    Dismiss,
}

/// Explicit structured task authority for one non-material routine consent prompt during login.
///
/// Keyword filters alone never authorize clicking a consent prompt; the runtime requires exact
/// canonical origin match, visible prompt text containment, a single unambiguous matching button
/// label, and zero material-obligation or permission-elevation terms.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(deny_unknown_fields)]
pub struct RoutineConsentGrant {
    /// Exact canonical `http://` or `https://` origin (must equal `AuthorizedLoginRequest.allowed_origin`).
    pub origin: String,
    /// Bounded non-secret scope tag (`1..=64` non-control chars, e.g. `workspace_session_confirm`).
    pub scope: String,
    /// Non-empty `1..=120` non-control chars that must appear in the visible prompt container.
    pub expected_prompt_text: String,
    /// Exact trimmed case-insensitive label of the single visible action button (`1..=64` chars).
    pub button_label: String,
    /// Explicit decision authorized for this routine prompt.
    pub decision: RoutineConsentDecision,
}

impl RoutineConsentGrant {
    /// Validate structural, non-secret, origin, and material-obligation constraints fail-closed.
    pub fn validate_for_origin(&self, expected_canonical_origin: &str) -> Result<(), Refusal> {
        let canonical = parse_canonical_http_origin(&self.origin)?;
        if canonical != expected_canonical_origin {
            return Err(Refusal::InvalidConfiguration {
                detail: "routine consent grant origin must match allowed_origin".to_owned(),
            });
        }
        validate_consent_field(&self.scope, "scope", MAX_ROUTINE_CONSENT_LABEL_CHARS)?;
        validate_consent_field(
            &self.expected_prompt_text,
            "expected_prompt_text",
            MAX_ROUTINE_CONSENT_PROMPT_CHARS,
        )?;
        validate_consent_field(
            &self.button_label,
            "button_label",
            MAX_ROUTINE_CONSENT_LABEL_CHARS,
        )?;
        Ok(())
    }
}

/// Request to execute an extension-mediated, secret-isolated native-autofill login on an owned session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(deny_unknown_fields)]
pub struct AuthorizedLoginRequest {
    /// Explicit destination device, browser, and profile.
    pub target: TargetRef,
    /// Owned isolated tab-group session identifier.
    pub session_id: String,
    /// SHA-256 hex recovery digest proving session ownership.
    pub recovery_digest: String,
    /// Exact canonical `http://` or `https://` origin permitted for the login flow.
    pub allowed_origin: String,
    /// Login entry URL sharing `allowed_origin` with no embedded credentials.
    pub login_url: String,
    /// Expected post-auth destination path (`/path...`) or full URL sharing `allowed_origin`.
    pub authenticated_url_prefix: String,
    /// Optional existing owned tab inside `session_id`; when omitted, opens a blind owned tab.
    #[serde(default)]
    pub tab_id: Option<i64>,
    /// Optional non-secret username/email identifier for 2-step flows or mismatch detection.
    #[serde(default)]
    pub account_hint: Option<String>,
    /// Bounded non-secret human-readable purpose (`1..=120` chars).
    pub purpose: String,
    /// Optional explicit structured routine-consent grants (max 4 entries).
    #[serde(default)]
    pub allowed_routine_consents: Vec<RoutineConsentGrant>,
    /// Workflow timeout in milliseconds (clamped to `1_000..=60_000`, default `15_000`).
    #[serde(default = "default_login_timeout_ms")]
    pub timeout_ms: u32,
}

impl AuthorizedLoginRequest {
    /// Return the effective bounded login timeout in milliseconds (`1_000..=60_000`).
    #[must_use]
    pub fn effective_timeout_ms(&self) -> u32 {
        self.timeout_ms
            .clamp(MIN_LOGIN_TIMEOUT_MS, MAX_LOGIN_TIMEOUT_MS)
    }

    /// Validate all origin, URL, credential-hygiene, consent-grant, and bound constraints fail-closed.
    pub fn validate(&self) -> Result<(), Refusal> {
        if self.session_id.is_empty()
            || self.session_id.len() > 128
            || self
                .session_id
                .bytes()
                .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
        {
            return Err(Refusal::InvalidConfiguration {
                detail: "login session_id must be 1..=128 non-whitespace chars".to_owned(),
            });
        }
        if self.recovery_digest.len() != 64
            || !self.recovery_digest.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Err(Refusal::InvalidConfiguration {
                detail: "login recovery_digest must be 64 hex characters".to_owned(),
            });
        }
        if self.timeout_ms == 0 {
            return Err(Refusal::InvalidConfiguration {
                detail: "login timeout_ms must be positive".to_owned(),
            });
        }
        if let Some(tab_id) = self.tab_id
            && tab_id <= 0
        {
            return Err(Refusal::InvalidConfiguration {
                detail: "login tab_id must be positive".to_owned(),
            });
        }
        validate_owner_tab_purpose(&self.purpose)?;

        let canonical_origin = parse_canonical_http_origin(&self.allowed_origin)?;
        validate_origin_scoped_url(&self.login_url, &canonical_origin, "login_url", 2048)?;
        validate_authenticated_url_prefix(&self.authenticated_url_prefix, &canonical_origin)?;

        if let Some(hint) = &self.account_hint {
            validate_account_hint(hint)?;
        }
        if self.allowed_routine_consents.len() > MAX_ROUTINE_CONSENT_GRANTS {
            return Err(Refusal::InvalidConfiguration {
                detail: format!(
                    "allowed_routine_consents must contain at most {MAX_ROUTINE_CONSENT_GRANTS} grants"
                ),
            });
        }
        for grant in &self.allowed_routine_consents {
            grant.validate_for_origin(&canonical_origin)?;
        }
        Ok(())
    }
}

/// Terminal outcome of an authorized native-autofill login workflow.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
pub enum AuthorizedLoginOutcome {
    /// Tab was already authenticated at `authenticated_url_prefix` with zero password gates.
    AlreadyAuthenticated,
    /// Extension-mediated native autofill completed login and verified a safe post-auth page.
    Authenticated,
    /// Workflow failed closed and registered a resumable owner handoff while keeping CDP blocked.
    OwnerHandoffRequired,
}

/// Machine-readable fail-closed handoff reason when [`AuthorizedLoginOutcome::OwnerHandoffRequired`] occurs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
pub enum AuthorizedLoginHandoffReason {
    /// Page navigated or redirected outside the canonical `allowed_origin`.
    WrongOrigin,
    /// Chrome Password Manager did not natively autofill a saved password for the form.
    NoSavedCredential,
    /// A 1-page form autofilled a different account than `account_hint`; manual selection required.
    AccountPickerRequired,
    /// MFA, OTP, 2FA, passkey, WebAuthn, biometric, or CAPTCHA user presence is required.
    UserPresenceOrMfaRequired,
    /// Material-obligation, new-permission, unmatched, or ambiguous consent prompt encountered.
    MaterialConsentRequired,
    /// Site rejected the login attempt or kept a password gate active after submission.
    LoginRejected,
    /// Login workflow timed out before reaching a verified safe post-auth page.
    LoginTimeout,
}

/// Metadata-only report returned by [`Request::SessionLogin`].
///
/// Structurally omits full URLs with queries/fragments, page titles, DOM payloads, cookies,
/// passwords, session tokens, and `account_hint`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(deny_unknown_fields)]
pub struct AuthorizedLoginReport {
    /// Session identifier on which the login ran.
    pub session_id: String,
    /// Primary owned tab identifier used for the login workflow.
    pub tab_id: i64,
    /// Terminal workflow outcome.
    pub outcome: AuthorizedLoginOutcome,
    /// Fail-closed handoff reason when `outcome` is [`AuthorizedLoginOutcome::OwnerHandoffRequired`].
    #[serde(default)]
    pub handoff_reason: Option<AuthorizedLoginHandoffReason>,
    /// Canonical settled origin (`scheme://host[:port]`) or empty string if restricted/blank.
    pub final_origin: String,
    /// Settled pathname only (max 128 chars; never query or fragment).
    pub final_path: String,
    /// Whether Chrome Password Manager native autofill submitted a login form.
    pub autofill_used: bool,
    /// Whether an explicitly authorized routine consent prompt was accepted or dismissed.
    pub consent_accepted: bool,
    /// Whether a child login popup tab was observed and recovered inside the owned session.
    pub recovered_popup: bool,
    /// Elapsed wall-clock duration of the login workflow in milliseconds.
    pub elapsed_ms: u64,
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
    /// Execute a secret-isolated, extension-mediated native-autofill login on an owned session.
    SessionLogin {
        /// Structured authorized login parameters and optional explicit routine consent grants.
        request: AuthorizedLoginRequest,
        /// Caller task authorization identity.
        caller: TaskIdentity,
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
    /// Metadata-only outcome of an extension-mediated authorized login workflow.
    SessionLogin(AuthorizedLoginReport),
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

const MATERIAL_CONSENT_TERMS: [&str; 34] = [
    "payment",
    "billing",
    "credit card",
    "debit card",
    "purchase",
    "buy now",
    "subscribe",
    "subscription",
    "fee",
    "charge",
    "invoice",
    "wire transfer",
    "bank transfer",
    "transfer funds",
    "delete account",
    "permanently delete",
    "erase",
    "irreversible",
    "admin access",
    "full access",
    "grant admin",
    "write access",
    "manage account",
    "authorize app",
    "grant permission",
    "new permission",
    "access your data",
    "terms of service",
    "terms and conditions",
    "privacy policy",
    "legal agreement",
    "accept terms",
    "agree to terms",
    "binding contract",
];

fn normalize_phrase_text(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut prev_space = true;
    for ch in raw.chars() {
        let mapped = if ch.is_alphanumeric() {
            ch.to_ascii_lowercase()
        } else {
            ' '
        };
        if mapped == ' ' {
            if !prev_space {
                out.push(' ');
                prev_space = true;
            }
        } else {
            out.push(mapped);
            prev_space = false;
        }
    }
    while out.ends_with(' ') {
        out.pop();
    }
    out
}

/// Whether `text` contains any material-obligation or permission-elevation consent term.
#[must_use]
pub fn contains_material_consent_term(text: &str) -> bool {
    let normalized = normalize_phrase_text(text);
    if normalized.is_empty() {
        return false;
    }
    let padded = format!(" {normalized} ");
    MATERIAL_CONSENT_TERMS.iter().any(|term| {
        let needle = format!(" {term} ");
        let plural = format!(" {term}s ");
        padded.contains(&needle) || padded.contains(&plural)
    })
}

fn contains_secret_pattern(raw: &str) -> bool {
    let lower = raw.trim().to_ascii_lowercase();
    if PURPOSE_SECRET_MARKERS
        .iter()
        .any(|marker| lower.contains(marker))
    {
        return true;
    }
    for token in lower.split(|ch: char| {
        ch.is_ascii_whitespace() || matches!(ch, '=' | ':' | ',' | ';' | '"' | '\'')
    }) {
        if PURPOSE_SECRET_PREFIXES
            .iter()
            .any(|prefix| token.starts_with(prefix))
        {
            return true;
        }
        if token.len() >= 32 && token.bytes().all(|b| b.is_ascii_alphanumeric()) {
            return true;
        }
    }
    false
}

fn parse_canonical_http_origin(raw_origin: &str) -> Result<String, Refusal> {
    validate_origin_scheme(raw_origin)?;
    let trimmed = raw_origin.trim();
    let (scheme, rest) = split_http_scheme(trimmed)?;
    if rest.contains('\\') || rest.contains('?') || rest.contains('#') {
        return Err(Refusal::InvalidConfiguration {
            detail: "allowed_origin must contain only scheme, host, and optional port".to_owned(),
        });
    }
    let authority = rest.strip_suffix('/').unwrap_or(rest);
    if authority.contains('/') {
        return Err(Refusal::InvalidConfiguration {
            detail: "allowed_origin must contain only scheme, host, and optional port".to_owned(),
        });
    }
    canonicalize_authority(scheme, authority)
}

fn split_http_scheme(raw: &str) -> Result<(&'static str, &str), Refusal> {
    if raw.len() >= 7 && raw[..7].eq_ignore_ascii_case("http://") {
        Ok(("http", &raw[7..]))
    } else if raw.len() >= 8 && raw[..8].eq_ignore_ascii_case("https://") {
        Ok(("https", &raw[8..]))
    } else if raw.contains(':') {
        Err(Refusal::ProtectedDomain)
    } else {
        Err(Refusal::InvalidConfiguration {
            detail: "URL must specify http:// or https://".to_owned(),
        })
    }
}

fn canonicalize_authority(scheme: &'static str, authority: &str) -> Result<String, Refusal> {
    if authority.is_empty() || authority.contains('@') || authority.chars().any(char::is_whitespace)
    {
        return Err(Refusal::InvalidConfiguration {
            detail: "origin authority must be non-empty and must not contain credentials"
                .to_owned(),
        });
    }
    let (host, port_str) = if let Some(rest) = authority.strip_prefix('[') {
        let Some((ipv6, after)) = rest.split_once(']') else {
            return Err(Refusal::InvalidConfiguration {
                detail: "malformed IPv6 origin host".to_owned(),
            });
        };
        if ipv6.is_empty()
            || !ipv6
                .bytes()
                .all(|b| b.is_ascii_hexdigit() || matches!(b, b':' | b'.'))
        {
            return Err(Refusal::InvalidConfiguration {
                detail: "malformed IPv6 origin host".to_owned(),
            });
        }
        let port = match after {
            "" => None,
            s if s.starts_with(':') => Some(&s[1..]),
            _ => {
                return Err(Refusal::InvalidConfiguration {
                    detail: "malformed IPv6 origin port".to_owned(),
                });
            }
        };
        (format!("[{}]", ipv6.to_ascii_lowercase()), port)
    } else {
        let (h, p) = match authority.rsplit_once(':') {
            Some((h, p)) => (h, Some(p)),
            None => (authority, None),
        };
        if h.is_empty() || h.contains(':') || h.starts_with('.') {
            return Err(Refusal::InvalidConfiguration {
                detail: "malformed origin host".to_owned(),
            });
        }
        (h.to_ascii_lowercase(), p)
    };
    let port = match port_str {
        None => None,
        Some(raw_port) => {
            if raw_port.is_empty() || !raw_port.bytes().all(|b| b.is_ascii_digit()) {
                return Err(Refusal::InvalidConfiguration {
                    detail: "origin port must be numeric".to_owned(),
                });
            }
            let parsed: u16 = raw_port
                .parse()
                .map_err(|_| Refusal::InvalidConfiguration {
                    detail: "origin port out of range".to_owned(),
                })?;
            if parsed == 0 {
                return Err(Refusal::InvalidConfiguration {
                    detail: "origin port must be positive".to_owned(),
                });
            }
            match (scheme, parsed) {
                ("http", 80) | ("https", 443) => None,
                _ => Some(parsed),
            }
        }
    };
    match port {
        Some(p) => Ok(format!("{scheme}://{host}:{p}")),
        None => Ok(format!("{scheme}://{host}")),
    }
}

fn validate_origin_scoped_url(
    raw_url: &str,
    expected_canonical_origin: &str,
    field: &str,
    max_len: usize,
) -> Result<(), Refusal> {
    let trimmed = raw_url.trim();
    if trimmed.is_empty() || trimmed.len() > max_len || raw_url.chars().any(char::is_control) {
        return Err(Refusal::InvalidConfiguration {
            detail: format!("{field} must be 1..={max_len} non-control bytes"),
        });
    }
    if is_restricted_scheme(trimmed) {
        return Err(Refusal::ProtectedDomain);
    }
    let (scheme, rest) = split_http_scheme(trimmed)?;
    let authority_end = rest.find(['/', '?', '#', '\\']).unwrap_or(rest.len());
    if rest[..authority_end].contains('@') || rest.as_bytes().get(authority_end) == Some(&b'\\') {
        return Err(Refusal::InvalidConfiguration {
            detail: format!("{field} must not contain embedded credentials or backslashes"),
        });
    }
    let canonical = canonicalize_authority(scheme, &rest[..authority_end])?;
    if canonical != expected_canonical_origin {
        return Err(Refusal::InvalidConfiguration {
            detail: format!("{field} origin must match allowed_origin"),
        });
    }
    Ok(())
}

fn validate_authenticated_url_prefix(
    raw_prefix: &str,
    expected_canonical_origin: &str,
) -> Result<(), Refusal> {
    let trimmed = raw_prefix.trim();
    if trimmed.is_empty() || trimmed.len() > 512 || raw_prefix.chars().any(char::is_control) {
        return Err(Refusal::InvalidConfiguration {
            detail: "authenticated_url_prefix must be 1..=512 non-control bytes".to_owned(),
        });
    }
    if is_restricted_scheme(trimmed) {
        return Err(Refusal::ProtectedDomain);
    }
    if trimmed.starts_with('/') {
        if trimmed.starts_with("//") || trimmed.starts_with("/\\") {
            return Err(Refusal::InvalidConfiguration {
                detail: "authenticated_url_prefix must not be protocol-relative".to_owned(),
            });
        }
        return Ok(());
    }
    validate_origin_scoped_url(
        trimmed,
        expected_canonical_origin,
        "authenticated_url_prefix",
        512,
    )
}

fn validate_account_hint(hint: &str) -> Result<(), Refusal> {
    let trimmed = hint.trim();
    if trimmed.is_empty()
        || trimmed.chars().count() > MAX_ACCOUNT_HINT_CHARS
        || hint.chars().any(char::is_control)
    {
        return Err(Refusal::InvalidConfiguration {
            detail: format!(
                "account_hint must be 1..={MAX_ACCOUNT_HINT_CHARS} non-control characters"
            ),
        });
    }
    if contains_secret_pattern(trimmed) {
        return Err(Refusal::InvalidConfiguration {
            detail: "account_hint must not contain credentials or secret tokens".to_owned(),
        });
    }
    Ok(())
}

fn validate_consent_field(value: &str, field: &str, max_chars: usize) -> Result<(), Refusal> {
    let trimmed = value.trim();
    if trimmed.is_empty()
        || trimmed.chars().count() > max_chars
        || value.chars().any(char::is_control)
    {
        return Err(Refusal::InvalidConfiguration {
            detail: format!("routine consent {field} must be 1..={max_chars} non-control chars"),
        });
    }
    if contains_secret_pattern(trimmed) {
        return Err(Refusal::InvalidConfiguration {
            detail: format!("routine consent {field} must not contain secrets"),
        });
    }
    if contains_material_consent_term(trimmed) {
        return Err(Refusal::InvalidConfiguration {
            detail: format!(
                "routine consent {field} must not authorize material obligations or elevated permissions"
            ),
        });
    }
    Ok(())
}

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

    #[test]
    fn authorized_login_request_validation_bounds_and_material_consent_guard() {
        let valid_raw = r#"{
            "target": {"device": "workstation-1", "browser": "chrome-beta", "profile": "Default"},
            "session_id": "sess-1",
            "recovery_digest": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "allowed_origin": "https://app.example:443",
            "login_url": "https://app.example/login",
            "authenticated_url_prefix": "/dashboard",
            "account_hint": "synth-bob@corp.example",
            "purpose": "Sign in to workspace",
            "allowed_routine_consents": [
                {
                    "origin": "https://app.example",
                    "scope": "workspace_session_confirm",
                    "expected_prompt_text": "Keep this browser session active",
                    "button_label": "Continue",
                    "decision": "allow"
                }
            ]
        }"#;
        let parsed: AuthorizedLoginRequest =
            serde_json::from_str(valid_raw).expect("parse login request");
        assert_eq!(parsed.timeout_ms, DEFAULT_LOGIN_TIMEOUT_MS);
        assert_eq!(parsed.effective_timeout_ms(), DEFAULT_LOGIN_TIMEOUT_MS);
        assert!(parsed.validate().is_ok());

        // Timeout clamping
        let too_high = AuthorizedLoginRequest {
            timeout_ms: 999_999,
            ..parsed.clone()
        };
        assert_eq!(too_high.effective_timeout_ms(), MAX_LOGIN_TIMEOUT_MS);
        let too_low = AuthorizedLoginRequest {
            timeout_ms: 100,
            ..parsed.clone()
        };
        assert_eq!(too_low.effective_timeout_ms(), MIN_LOGIN_TIMEOUT_MS);
        let zero_timeout = AuthorizedLoginRequest {
            timeout_ms: 0,
            ..parsed.clone()
        };
        assert!(matches!(
            zero_timeout.validate(),
            Err(Refusal::InvalidConfiguration { .. })
        ));

        // Cross-origin login_url / prefix / grant origin rejected
        let bad_login = AuthorizedLoginRequest {
            login_url: "https://evil.example/login".to_owned(),
            ..parsed.clone()
        };
        assert!(matches!(
            bad_login.validate(),
            Err(Refusal::InvalidConfiguration { .. })
        ));
        let embedded_creds = AuthorizedLoginRequest {
            login_url: "https://user:pass@app.example/login".to_owned(),
            ..parsed.clone()
        };
        assert!(matches!(
            embedded_creds.validate(),
            Err(Refusal::InvalidConfiguration { .. })
        ));
        let proto_rel_prefix = AuthorizedLoginRequest {
            authenticated_url_prefix: "//evil.example/dashboard".to_owned(),
            ..parsed.clone()
        };
        assert!(matches!(
            proto_rel_prefix.validate(),
            Err(Refusal::InvalidConfiguration { .. })
        ));
        let restricted = AuthorizedLoginRequest {
            allowed_origin: "chrome://password-manager".to_owned(),
            ..parsed.clone()
        };
        assert_eq!(restricted.validate(), Err(Refusal::ProtectedDomain));

        // Material-obligation and permission-elevation terms rejected in scope, prompt, and label
        for bad_term in [
            "payment",
            "grant_admin",
            "Terms of Service",
            "delete-account",
            "authorize app",
            "wire transfer",
            "new permission",
        ] {
            let mut bad_grant = parsed.clone();
            bad_grant.allowed_routine_consents[0].expected_prompt_text =
                format!("Please confirm {bad_term} now");
            assert!(
                matches!(
                    bad_grant.validate(),
                    Err(Refusal::InvalidConfiguration { .. })
                ),
                "expected rejection for term: {bad_term}"
            );
            let mut bad_scope = parsed.clone();
            bad_scope.allowed_routine_consents[0].scope = bad_term.to_owned();
            assert!(
                matches!(
                    bad_scope.validate(),
                    Err(Refusal::InvalidConfiguration { .. })
                ),
                "expected scope rejection for term: {bad_term}"
            );
        }

        // Benign words containing substring "fee" (e.g. "feedback", "coffee") are not falsely rejected
        assert!(!contains_material_consent_term(
            "Confirm coffee break feedback"
        ));
        assert!(contains_material_consent_term("Confirm monthly fee"));
        assert!(contains_material_consent_term("Authorize additional fees"));

        // Secret-bearing account_hint rejected
        let secret_hint = AuthorizedLoginRequest {
            account_hint: Some("password=supersecret".to_owned()),
            ..parsed.clone()
        };
        assert!(matches!(
            secret_hint.validate(),
            Err(Refusal::InvalidConfiguration { .. })
        ));

        // Max routine consent grants enforced
        let too_many_grants = AuthorizedLoginRequest {
            allowed_routine_consents: vec![
                parsed.allowed_routine_consents[0].clone();
                MAX_ROUTINE_CONSENT_GRANTS + 1
            ],
            ..parsed.clone()
        };
        assert!(matches!(
            too_many_grants.validate(),
            Err(Refusal::InvalidConfiguration { .. })
        ));

        // Request and Reply roundtrip
        let req = Request::SessionLogin {
            request: parsed,
            caller: TaskIdentity {
                caller_device: "hub".to_owned(),
                agent_id: "browser-agent".to_owned(),
                task_id: "task-72".to_owned(),
                scoped_ci_task: false,
            },
        };
        let encoded = serde_json::to_string(&req).expect("serialize session login");
        let decoded: Request = serde_json::from_str(&encoded).expect("deserialize session login");
        assert_eq!(decoded, req);

        let reply = Reply::SessionLogin(AuthorizedLoginReport {
            session_id: "sess-1".to_owned(),
            tab_id: 42,
            outcome: AuthorizedLoginOutcome::Authenticated,
            handoff_reason: None,
            final_origin: "https://app.example".to_owned(),
            final_path: "/dashboard".to_owned(),
            autofill_used: true,
            consent_accepted: false,
            recovered_popup: false,
            elapsed_ms: 120,
        });
        let encoded_reply = serde_json::to_string(&reply).expect("serialize login reply");
        let decoded_reply: Reply =
            serde_json::from_str(&encoded_reply).expect("deserialize login reply");
        assert_eq!(decoded_reply, reply);
    }
}
