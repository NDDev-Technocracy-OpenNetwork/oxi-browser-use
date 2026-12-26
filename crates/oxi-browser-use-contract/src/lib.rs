//! Wire protocol, target addressing, task authorization, settings, telemetry,
//! and refusal contracts shared across all `oxi-browser-use` components.
//!
//! This crate performs zero I/O and installs no global tracing subscriber.

pub mod policy;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use thiserror::Error;
use ts_rs::TS;

pub use policy::contains_material_consent_term;

/// Current wire protocol version.
pub const PROTOCOL_VERSION: u32 = 1;

/// Portable Unix domain socket path bound leaving headroom for macOS `sun_path` (104 bytes).
pub const MAX_UNIX_SOCKET_PATH_BYTES: usize = 100;

/// Maximum CDP WebSocket message size shared by the host relay and Bun executor (32 MiB).
pub const MAX_CDP_WS_MESSAGE_BYTES: usize = 32 * 1024 * 1024;

/// Maximum accepted extension-to-host Native Messaging frame payload (32 MiB).
pub const NATIVE_FROM_EXTENSION_LIMIT: usize = 32 * 1024 * 1024;

/// Maximum UTF-8 slice size for chunked host-to-extension Native Messaging parts (500 KiB).
pub const NATIVE_PART_BYTES: usize = 500 * 1024;

/// Current executor NDJSON control protocol version.
pub const EXECUTOR_PROTOCOL_VERSION: u32 = 1;

/// Maximum newline-delimited JSON line size accepted by the Bun executor (4 MiB).
pub const MAX_NDJSON_LINE_BYTES: usize = 4 * 1024 * 1024;

/// Default maximum character count for bounded executor output.
pub const DEFAULT_MAX_OUTPUT_CHARS: usize = 10_000;

/// Default per-execution timeout in milliseconds for the Bun executor.
pub const DEFAULT_EXECUTION_TIMEOUT_MS: u32 = 30_000;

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

/// Maximum number of explicit cross-origin authentication hops permitted per [`AuthorizedLoginRequest`].
pub const MAX_ALLOWED_AUTH_ORIGINS: usize = 4;

/// Maximum number of explicit routine-consent grants per [`AuthorizedLoginRequest`].
pub const MAX_ROUTINE_CONSENT_GRANTS: usize = 4;

/// Maximum length in Unicode scalar values for a [`RoutineConsentGrant`] scope or button label.
pub const MAX_ROUTINE_CONSENT_LABEL_CHARS: usize = 64;

/// Maximum length in Unicode scalar values for [`RoutineConsentGrant::expected_prompt_text`].
pub const MAX_ROUTINE_CONSENT_PROMPT_CHARS: usize = 120;

/// Maximum byte length for a non-secret opaque [`AuthorizedLoginReport::credential_id`] slug.
pub const MAX_CREDENTIAL_ID_BYTES: usize = 64;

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
    /// Exact canonical `http://` or `https://` origin (must equal `AuthorizedLoginRequest.allowed_origin`
    /// or an explicit approved entry in `AuthorizedLoginRequest.allowed_auth_origins`).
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
        self.validate_for_origins(&[expected_canonical_origin.to_owned()])
    }

    /// Validate structural, non-secret, exact approved origin, and material-obligation constraints fail-closed.
    pub fn validate_for_origins(
        &self,
        approved_canonical_origins: &[String],
    ) -> Result<(), Refusal> {
        let canonical = parse_canonical_http_origin(&self.origin)?;
        if !approved_canonical_origins
            .iter()
            .any(|allowed| allowed == &canonical)
        {
            return Err(Refusal::InvalidConfiguration {
                detail:
                    "routine consent grant origin must match allowed_origin or allowed_auth_origins"
                        .to_owned(),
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
    /// Optional explicit canonical `http://` or `https://` intermediate auth origins (max 4, never wildcard).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_auth_origins: Vec<String>,
    /// Login entry URL sharing `allowed_origin` or an explicit `allowed_auth_origins` hop with no embedded credentials.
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
        let canonical_auth_origins =
            parse_allowed_auth_origins(&self.allowed_auth_origins, &canonical_origin)?;
        let mut approved_origins = Vec::with_capacity(1 + canonical_auth_origins.len());
        approved_origins.push(canonical_origin.clone());
        approved_origins.extend(canonical_auth_origins);

        validate_url_in_origins(&self.login_url, &approved_origins, "login_url", 2048)?;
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
            grant.validate_for_origins(&approved_origins)?;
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

/// Non-secret source of the credential used to complete an authorized login workflow.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
pub enum AuthorizedLoginCredentialSource {
    /// Host-side external `[credential_resolver]` hook provided the credential for isolated UI fill.
    Resolver,
    /// Chrome Password Manager native autofill completed the login form.
    NativeAutofill,
    /// No credential was submitted (already authenticated or owner handoff required).
    None,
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
    /// Non-secret source of the credential used, when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional = nullable)]
    pub credential_source: Option<AuthorizedLoginCredentialSource>,
    /// Non-secret opaque credential slug returned by a host-side resolver (`^[A-Za-z0-9._:-]{1,64}$`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional = nullable)]
    pub credential_id: Option<String>,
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

const MAX_WIRE_IDENTITY_BYTES: usize = 128;

/// First Native Messaging greeting sent by a connected extension.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct WireHello {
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
    #[ts(optional = nullable)]
    pub active_session_ids: Option<Vec<String>>,
}

impl WireHello {
    /// Validate identity fields and return the canonical [`BrowserChannel`].
    pub fn validate(&self) -> Result<BrowserChannel, Refusal> {
        for (name, value) in [
            ("install_id", &self.install_id),
            ("profile_key", &self.profile_key),
        ] {
            // `#` separates profile and installation in a qualified target selector.
            if value.trim().is_empty()
                || value.len() > MAX_WIRE_IDENTITY_BYTES
                || value.chars().any(|ch| ch.is_control() || ch == '#')
            {
                return Err(Refusal::InvalidConfiguration {
                    detail: format!("hello has an invalid {name}"),
                });
            }
        }
        let channel = Value::String(self.browser_channel.replace('_', "-"));
        serde_json::from_value(channel).map_err(|_| Refusal::InvalidConfiguration {
            detail: "hello names an unknown browser channel".to_owned(),
        })
    }

    /// Replace the reported channel with the canonical channel resolved by the host.
    pub fn set_channel(&mut self, channel: BrowserChannel) -> Result<(), serde_json::Error> {
        self.browser_channel = serde_json::from_value(serde_json::to_value(channel)?)?;
        Ok(())
    }
}

/// Browser tab metadata shared over Native Messaging.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, TS)]
pub struct WireTabInfo {
    /// Chrome tab identifier.
    pub tab_id: i64,
    /// CDP target identifier.
    #[serde(default)]
    pub target_id: String,
    /// Verified opener in this session, never authority to adopt a tab.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional = nullable)]
    pub opener_target_id: Option<String>,
    /// Current URL.
    #[serde(default)]
    pub url: String,
    /// Current title.
    #[serde(default)]
    pub title: String,
}

/// Structured error returned by the extension over Native Messaging.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, TS)]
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

/// Lifecycle change of a session tab reported over Native Messaging.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
pub enum WireTabEventKind {
    /// Tab joined the session.
    Created,
    /// URL or title changed.
    Updated,
    /// Tab left the session or was closed.
    Removed,
}

/// Owner decision on an explicit tab handoff.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
pub enum WireOwnerHandoffState {
    /// The owner shared one of their own tabs.
    Granted,
    /// The owner withdrew a shared tab.
    Revoked,
    /// The owner finished the requested manual step.
    UserDone,
}

/// Update readiness announced by the extension.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
pub enum WireUpdateState {
    /// An update waits for sessions to drain.
    Pending,
    /// The update is applied or no longer needs a drain.
    Ready,
}

/// Cleanup evidence sent in answer to `session_close` and `reclaim_verify`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, TS)]
pub struct WireExtensionCleanupReport {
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

/// Native Messaging envelope from the extension to the host.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, TS)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum WireExtensionMessage {
    /// Registration.
    Hello(WireHello),
    /// Answer to `session_open`.
    SessionOpened {
        /// Session identifier.
        session_id: String,
        /// Chrome tab group, or -1 for a session that works on a tab shared by the owner.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[ts(optional = nullable)]
        group_id: Option<i64>,
        /// Tabs created for the session.
        #[serde(default)]
        tabs: Vec<WireTabInfo>,
        /// Failure, if the group could not be created.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[ts(optional = nullable)]
        error: Option<WireError>,
    },
    /// Session tab lifecycle change.
    TabEvent {
        /// Session identifier.
        session_id: String,
        /// Kind of change.
        event: WireTabEventKind,
        /// Affected tab.
        tab: WireTabInfo,
    },
    /// CDP event from `chrome.debugger`.
    CdpEvent {
        /// Session identifier.
        session_id: String,
        /// Source tab.
        tab_id: i64,
        /// Flat child session (OOPIF or worker).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[ts(optional = nullable)]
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
        #[ts(optional = nullable)]
        cdp_session_id: Option<String>,
        /// Result on success.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[ts(optional = nullable)]
        result: Option<Value>,
        /// Error on failure.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[ts(optional = nullable)]
        error: Option<WireError>,
    },
    /// Cleanup evidence.
    CleanupReport(WireExtensionCleanupReport),
    /// Owner decision on a tab.
    HandoffState {
        /// Session identifier.
        session_id: String,
        /// Affected tab.
        tab_id: i64,
        /// Decision.
        state: WireOwnerHandoffState,
    },
    /// Extension or browser update progress.
    UpdateStatus {
        /// Update state.
        state: WireUpdateState,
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
        #[ts(optional = nullable)]
        tab: Option<WireTabInfo>,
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
        #[ts(optional = nullable)]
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
        #[ts(optional = nullable)]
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
        #[ts(optional = nullable)]
        report: Option<AuthorizedLoginReport>,
        /// Failure if the login workflow was refused or could not run.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[ts(optional = nullable)]
        error: Option<WireError>,
    },
    /// Any message type this host does not know.
    #[serde(other)]
    #[ts(skip)]
    Unknown,
}

/// Why a session is being closed over Native Messaging.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
pub enum WireCloseReason {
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

impl WireCloseReason {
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

/// Internal host-to-extension login credential carried only inside [`WireHostMessage::SessionLogin`].
///
/// Never exposed on [`AuthorizedLoginRequest`], [`Request::SessionLogin`], CLI flags, MCP tools,
/// logs, diagnostics, or browser storage. Sensitive buffers are overwritten with zeros on [`Drop`].
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(deny_unknown_fields)]
pub struct WireLoginCredential {
    /// Exact canonical `http://` or `https://` origin matched by the host-side resolver.
    pub matched_origin: String,
    /// Optional non-empty username or email identifier for the matched account.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional = nullable)]
    pub username: Option<String>,
    /// Ephemeral password passed directly to isolated browser input insertion and zeroed on drop.
    pub password: String,
    /// Optional non-secret opaque credential slug (`^[A-Za-z0-9._:-]{1,64}$`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional = nullable)]
    pub credential_id: Option<String>,
}

fn zeroize_string_in_place(value: &mut String) {
    let mut bytes = std::mem::take(value).into_bytes();
    let cap = bytes.capacity();
    bytes.resize(cap, 0);
    bytes.fill(0);
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
}

impl std::fmt::Debug for WireLoginCredential {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WireLoginCredential")
            .field("matched_origin", &self.matched_origin)
            .field("credential_id", &self.credential_id)
            .field("username", &"[REDACTED]")
            .field("password", &"[REDACTED]")
            .finish()
    }
}

impl Drop for WireLoginCredential {
    fn drop(&mut self) {
        zeroize_string_in_place(&mut self.password);
        if let Some(username) = self.username.as_mut() {
            zeroize_string_in_place(username);
        }
    }
}

/// Native Messaging envelope from the host to the extension.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, TS)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum WireHostMessage {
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
        #[ts(optional = nullable)]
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
        #[ts(optional = nullable)]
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
        reason: WireCloseReason,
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
        #[ts(optional = nullable)]
        url_prefix: Option<String>,
        /// Optional specific browser tab identifier within `allowed_origin`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[ts(optional = nullable)]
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
        #[ts(optional = nullable)]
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
        /// Optional explicit canonical intermediate auth origins (max 4).
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        allowed_auth_origins: Vec<String>,
        /// Login entry URL sharing `allowed_origin` or an explicit `allowed_auth_origins` hop.
        login_url: String,
        /// Expected post-auth URL prefix within `allowed_origin`.
        authenticated_url_prefix: String,
        /// Optional existing owned tab identifier inside `session_id`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[ts(optional = nullable)]
        tab_id: Option<i64>,
        /// Optional non-secret username or email hint.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[ts(optional = nullable)]
        account_hint: Option<String>,
        /// Bounded non-secret purpose string.
        purpose: String,
        /// Explicit structured routine-consent grants.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        allowed_routine_consents: Vec<RoutineConsentGrant>,
        /// Effective login timeout in milliseconds.
        timeout_ms: u32,
        /// Optional host-resolved credential for isolated extension UI fill/submit.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[ts(optional = nullable)]
        credential: Option<WireLoginCredential>,
    },
}

/// Terminal status of one step recorded inside an executor run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
pub enum ExecutionStepStatus {
    /// Step completed without error.
    Ok,
    /// Step failed with an error.
    Error,
    /// Step was aborted or timed out.
    Aborted,
}

/// High-resolution timing record for one helper step inside an executor run.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, TS)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ExecutionStepRecord {
    /// Helper or step name.
    pub name: String,
    /// Offset in milliseconds from execution start.
    pub started_offset_ms: f64,
    /// Step duration in milliseconds.
    pub duration_ms: f64,
    /// Step outcome.
    pub status: ExecutionStepStatus,
    /// Scrubbed error message when `status` is not `ok`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub error: Option<String>,
}

/// NDJSON request instructing the Bun executor to run one automation snippet.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(deny_unknown_fields)]
pub struct ExecutionRequestMessage {
    /// Caller-assigned execution correlation identifier.
    pub id: String,
    /// JavaScript/TypeScript snippet body executed in the session scope.
    pub code: String,
    /// Optional per-execution timeout override in milliseconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub timeout_ms: Option<u32>,
}

/// Out-of-band NDJSON request to abort an active or queued execution by ID.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(deny_unknown_fields)]
pub struct ExecutionAbortMessage {
    /// Execution identifier to abort.
    pub abort: String,
}

/// NDJSON request to gracefully drain and shut down the executor loop.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(deny_unknown_fields)]
pub struct ExecutionShutdownMessage {
    /// Always `true` on the wire.
    #[ts(type = "true")]
    pub shutdown: bool,
}

/// Union of NDJSON control messages accepted on the Bun executor's stdin stream.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(untagged)]
pub enum ExecutorControlMessage {
    /// Execute one automation snippet.
    Execute(ExecutionRequestMessage),
    /// Abort an in-flight or queued execution.
    Abort(ExecutionAbortMessage),
    /// Gracefully shut down the executor loop.
    Shutdown(ExecutionShutdownMessage),
}

/// Scrubbed error summary returned inside [`ExecutionResponse`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(deny_unknown_fields)]
pub struct ExecutionErrorDetail {
    /// Error constructor or category name.
    pub name: String,
    /// Scrubbed error message.
    pub message: String,
    /// Optional bounded and scrubbed stack excerpt.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub stack: Option<String>,
}

/// NDJSON response emitted by the Bun executor after each completed or failed execution.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, TS)]
#[serde(deny_unknown_fields)]
pub struct ExecutionResponse {
    /// Correlation identifier matching [`ExecutionRequestMessage::id`], or `"unknown"` on framing errors.
    pub id: String,
    /// Whether execution succeeded without error or abort.
    pub ok: bool,
    /// Scrubbed, bounded output including folded console logs and warnings.
    pub output: String,
    /// Whether any section of `output` was truncated to fit the output character budget.
    pub truncated: bool,
    /// Whether execution was aborted or timed out.
    pub aborted: bool,
    /// Whether execution hit its timeout budget.
    pub timed_out: bool,
    /// Elapsed wall-clock execution duration in milliseconds.
    pub duration_ms: f64,
    /// Ordered step timing records collected during execution.
    #[ts(type = "readonly ExecutionStepRecord[]")]
    pub steps: Vec<ExecutionStepRecord>,
    /// Scrubbed error details when `ok` is `false`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub error: Option<ExecutionErrorDetail>,
}

/// Startup readiness banner emitted on stdout when the executor NDJSON loop begins.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS)]
#[serde(deny_unknown_fields)]
pub struct ExecutorReadyMessage {
    /// Always `true`.
    #[ts(type = "true")]
    pub ready: bool,
    /// Active [`EXECUTOR_PROTOCOL_VERSION`].
    pub protocol_version: u32,
}

fn contains_secret_pattern(raw: &str) -> bool {
    policy::contains_secret_pattern(raw)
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
        if h.is_empty() || h.contains(':') || h.starts_with('.') || h.contains('*') {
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

fn parse_allowed_auth_origins(
    raw_origins: &[String],
    canonical_allowed_origin: &str,
) -> Result<Vec<String>, Refusal> {
    if raw_origins.len() > MAX_ALLOWED_AUTH_ORIGINS {
        return Err(Refusal::InvalidConfiguration {
            detail: format!(
                "allowed_auth_origins must contain at most {MAX_ALLOWED_AUTH_ORIGINS} origins"
            ),
        });
    }
    let mut canonical_hops = Vec::with_capacity(raw_origins.len());
    for raw in raw_origins {
        let canonical = parse_canonical_http_origin(raw)?;
        if canonical == canonical_allowed_origin {
            return Err(Refusal::InvalidConfiguration {
                detail: "allowed_auth_origins must not duplicate allowed_origin".to_owned(),
            });
        }
        if canonical_hops.iter().any(|seen| seen == &canonical) {
            return Err(Refusal::InvalidConfiguration {
                detail: "allowed_auth_origins must not contain duplicate origins".to_owned(),
            });
        }
        canonical_hops.push(canonical);
    }
    Ok(canonical_hops)
}

fn validate_url_in_origins(
    raw_url: &str,
    approved_canonical_origins: &[String],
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
    if !approved_canonical_origins
        .iter()
        .any(|allowed| allowed == &canonical)
    {
        return Err(Refusal::InvalidConfiguration {
            detail: format!("{field} origin must match allowed_origin or allowed_auth_origins"),
        });
    }
    Ok(())
}

fn validate_origin_scoped_url(
    raw_url: &str,
    expected_canonical_origin: &str,
    field: &str,
    max_len: usize,
) -> Result<(), Refusal> {
    validate_url_in_origins(
        raw_url,
        &[expected_canonical_origin.to_owned()],
        field,
        max_len,
    )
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

fn is_restricted_scheme(raw: &str) -> bool {
    policy::is_owner_tab_restricted_scheme(raw)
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

/// Validate a non-secret opaque credential slug (`^[A-Za-z0-9._:-]{1,64}$`, no secret patterns).
pub fn validate_credential_id(raw: &str) -> Result<String, Refusal> {
    if raw.is_empty()
        || raw.len() > MAX_CREDENTIAL_ID_BYTES
        || !raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-'))
    {
        return Err(Refusal::InvalidConfiguration {
            detail: format!(
                "credential_id must be 1..={MAX_CREDENTIAL_ID_BYTES} ASCII chars in [A-Za-z0-9._:-]"
            ),
        });
    }
    if contains_secret_pattern(raw) {
        return Err(Refusal::InvalidConfiguration {
            detail: "credential_id must not contain secret tokens or credential markers".to_owned(),
        });
    }
    Ok(raw.to_owned())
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
    if contains_secret_pattern(trimmed) {
        return Err(Refusal::InvalidConfiguration {
            detail: "owner tab purpose must not contain credentials, secrets, or secret tokens"
                .to_owned(),
        });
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
    fn wire_tab_opener_is_optional_for_mixed_versions() {
        for json in [r#"{"tab_id":3}"#, r#"{"tab_id":3,"opener_target_id":null}"#] {
            let mut tab: WireTabInfo = serde_json::from_str(json).expect("old tab");
            assert_eq!(tab.opener_target_id, None);
            let encoded = serde_json::to_value(&tab).expect("serialize");
            assert!(encoded.get("opener_target_id").is_none());
            tab.opener_target_id = Some("parent".to_owned());
            let value = serde_json::to_value(&tab).expect("serialize");
            assert_eq!(
                serde_json::from_value::<WireTabInfo>(value).expect("new tab"),
                tab
            );
        }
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

        // Bounded explicit cross-origin auth hops (`allowed_auth_origins`)
        let valid_hops = AuthorizedLoginRequest {
            allowed_auth_origins: vec![
                "https://accounts.example:443".to_owned(),
                "https://sso.example".to_owned(),
                "http://127.0.0.1:8443".to_owned(),
                "https://idp.example".to_owned(),
            ],
            login_url: "https://accounts.example/reauth".to_owned(),
            ..parsed.clone()
        };
        assert!(valid_hops.validate().is_ok());

        // >4 auth origins rejected
        let too_many_hops = AuthorizedLoginRequest {
            allowed_auth_origins: vec![
                "https://idp1.example".to_owned(),
                "https://idp2.example".to_owned(),
                "https://idp3.example".to_owned(),
                "https://idp4.example".to_owned(),
                "https://idp5.example".to_owned(),
            ],
            ..parsed.clone()
        };
        assert!(matches!(
            too_many_hops.validate(),
            Err(Refusal::InvalidConfiguration { .. })
        ));

        // Wildcard, userinfo, path/query, duplicate of allowed_origin, and duplicate hops rejected
        for bad_hop in [
            "https://*.accounts.example",
            "https://user:pass@accounts.example",
            "https://accounts.example/path",
            "https://accounts.example?a=1",
            "https://app.example",
            "https://APP.EXAMPLE:443/",
        ] {
            let bad = AuthorizedLoginRequest {
                allowed_auth_origins: vec![bad_hop.to_owned()],
                ..parsed.clone()
            };
            assert!(
                matches!(bad.validate(), Err(Refusal::InvalidConfiguration { .. })),
                "expected InvalidConfiguration for {bad_hop}"
            );
        }
        let dup_hops = AuthorizedLoginRequest {
            allowed_auth_origins: vec![
                "https://accounts.example".to_owned(),
                "https://ACCOUNTS.EXAMPLE:443".to_owned(),
            ],
            ..parsed.clone()
        };
        assert!(matches!(
            dup_hops.validate(),
            Err(Refusal::InvalidConfiguration { .. })
        ));
        let restricted_hop = AuthorizedLoginRequest {
            allowed_auth_origins: vec!["chrome://settings".to_owned()],
            ..parsed.clone()
        };
        assert_eq!(restricted_hop.validate(), Err(Refusal::ProtectedDomain));

        // authenticated_url_prefix MUST strictly stay on allowed_origin (never an IdP hop)
        let prefix_on_hop = AuthorizedLoginRequest {
            allowed_auth_origins: vec!["https://accounts.example".to_owned()],
            authenticated_url_prefix: "https://accounts.example/dashboard".to_owned(),
            ..parsed.clone()
        };
        assert!(matches!(
            prefix_on_hop.validate(),
            Err(Refusal::InvalidConfiguration { .. })
        ));

        // Routine consent grant may bind strictly to an explicit approved hop origin, never an unlisted one
        let mut hop_grant = parsed.clone();
        hop_grant.allowed_auth_origins = vec!["https://accounts.example".to_owned()];
        hop_grant.allowed_routine_consents[0].origin = "https://accounts.example".to_owned();
        assert!(hop_grant.validate().is_ok());

        let mut unlisted_grant = hop_grant.clone();
        unlisted_grant.allowed_routine_consents[0].origin = "https://other.example".to_owned();
        assert!(matches!(
            unlisted_grant.validate(),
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
            credential_source: Some(AuthorizedLoginCredentialSource::NativeAutofill),
            credential_id: None,
        });
        let encoded_reply = serde_json::to_string(&reply).expect("serialize login reply");
        let decoded_reply: Reply =
            serde_json::from_str(&encoded_reply).expect("deserialize login reply");
        assert_eq!(decoded_reply, reply);

        // v0.1.9 wire compatibility: omitting credential_source/credential_id parses cleanly
        let legacy_json = r#"{
            "session_id": "sess-legacy",
            "tab_id": 7,
            "outcome": "already_authenticated",
            "handoff_reason": null,
            "final_origin": "https://app.example",
            "final_path": "/dashboard",
            "autofill_used": false,
            "consent_accepted": false,
            "recovered_popup": false,
            "elapsed_ms": 12
        }"#;
        let legacy: AuthorizedLoginReport =
            serde_json::from_str(legacy_json).expect("legacy login report");
        assert_eq!(legacy.credential_source, None);
        assert_eq!(legacy.credential_id, None);
        let reencoded = serde_json::to_value(&legacy).expect("reencode legacy report");
        assert!(reencoded.get("credential_source").is_none());
        assert!(reencoded.get("credential_id").is_none());
    }

    #[test]
    fn wire_login_credential_redacts_debug_and_validates_credential_id() {
        let cred = WireLoginCredential {
            matched_origin: "https://app.example".to_owned(),
            username: Some("ops-user@app.example".to_owned()),
            password: "SuperSecretSynthPass!998".to_owned(),
            credential_id: Some("acct:ops.staging-1".to_owned()),
        };
        let debug_text = format!("{cred:?}");
        assert!(debug_text.contains("https://app.example"));
        assert!(debug_text.contains("acct:ops.staging-1"));
        assert!(debug_text.contains("[REDACTED]"));
        assert!(!debug_text.contains("ops-user@app.example"));
        assert!(!debug_text.contains("SuperSecretSynthPass!998"));

        let host_msg = WireHostMessage::SessionLogin {
            request_id: "req-1".to_owned(),
            session_id: "s-1".to_owned(),
            generation: "gen".to_owned(),
            reclaim_digest: "a".repeat(64),
            allowed_origin: "https://app.example".to_owned(),
            allowed_auth_origins: vec![],
            login_url: "https://app.example/login".to_owned(),
            authenticated_url_prefix: "/dashboard".to_owned(),
            tab_id: None,
            account_hint: None,
            purpose: "Sign in".to_owned(),
            allowed_routine_consents: vec![],
            timeout_ms: 15_000,
            credential: Some(cred),
        };
        let msg_debug = format!("{host_msg:?}");
        assert!(!msg_debug.contains("ops-user@app.example"));
        assert!(!msg_debug.contains("SuperSecretSynthPass!998"));

        assert_eq!(
            validate_credential_id("acct:ops.staging-1").expect("valid slug"),
            "acct:ops.staging-1"
        );
        for bad in [
            "",
            "ops@app.example",
            "has space",
            "sk-1234567890",
            "ghp_1234567890",
            "password:abc",
            &"a".repeat(32),
            &"x-".repeat(33),
        ] {
            assert!(validate_credential_id(bad).is_err(), "should reject {bad}");
        }
    }
}
