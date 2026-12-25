//! Cross-device hub router and fail-closed task-authenticated caller ACLs.
//!
//! Routes requests from authorized callers to online `(device, browser, profile)`
//! targets over pluggable [`RemoteTransport`] adapters while keeping browser
//! execution strictly beside the target browser.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use oxi_browser_use_contract::{
    AuthorizedLoginReport, AuthorizedLoginRequest, BrowserChannel, CleanupReport,
    MAX_SESSIONS_PER_PROFILE, OwnerTabAuditEntry, OwnerTabLease, OwnerTabRequest, PROTOCOL_VERSION,
    Refusal, Reply, Request, TargetRef, TargetStatus, TaskIdentity, TelemetryMode,
    recovery_digest_hex,
};
pub use oxi_browser_use_transport::{CircuitBreakerConfig, CircuitState};
use oxi_browser_use_transport::{
    DeviceAdmission, DeviceHealthTracker, FleetConfig, FleetDeviceConfig, OfflineDiagnostic,
    RemoteTransport, TransportError, validate_device_id,
};
use serde::{Deserialize, Serialize};
use tokio::sync::{RwLock, Semaphore};
use tokio::task::JoinSet;

use crate::{
    ClientError, ClientFuture, NoopTelemetryObserver, OpenedSession, OwnerTabDetachedReport,
    OxiBrowserUse, RevokeReport, StatusResponse, TelemetryEvent, TelemetryObserver,
    TelemetryOutcome, build_outcome_event, decode_attach_owner_tab_reply, decode_close_reply,
    decode_detach_owner_tab_reply, decode_open_reply, decode_owner_tab_audit_reply,
    decode_revoke_reply, decode_session_login_reply, decode_telemetry_mode, duration_ms,
    encode_telemetry_mode, refusal_code,
};

/// Default bounded concurrent forwarded RPCs handled by [`HubRouter`].
pub const DEFAULT_ROUTER_CONCURRENCY: usize = MAX_SESSIONS_PER_PROFILE * 4;

/// Maximum length of [`ScopedCiGrant::key_id`].
const MAX_KEY_ID_BYTES: usize = 64;

/// Explicit authorization grant for a scoped CI or burst task (`scoped_ci_task = true`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScopedCiGrant {
    /// Logical CI or burst host identifier authorized to present this grant.
    pub caller_device: String,
    /// Exact task identifier authorized by this grant.
    pub task_id: String,
    /// Optional lowercase 64-char SHA-256 hex digest of an expected scoped task token.
    ///
    /// When set, callers must present a matching token either via
    /// [`HubRouter::open_session_with_token`] or formatted in `TaskIdentity.task_id`
    /// as `<task_id>:<token>`. Any embedded token suffix is stripped before forwarding.
    #[serde(default)]
    pub token_sha256: Option<String>,
    /// Optional allowlist of target device IDs reachable under this grant.
    /// Empty permits any device whose own `allowed_callers` permits `caller_device`.
    #[serde(default)]
    pub allowed_target_devices: Vec<String>,
    /// Optional allowlist of `agent_id` values permitted to use this grant.
    #[serde(default)]
    pub allowed_agents: Vec<String>,
    /// Optional Unix time in milliseconds from which this grant is refused.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at_unix_ms: Option<u64>,
    /// Optional non-secret name of this grant's token, unique per `(caller_device, task_id)`.
    ///
    /// Several grants with different keys may be active for the same task, so a token can
    /// be rotated without an outage.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_id: Option<String>,
    /// Whether this scoped CI grant explicitly authorizes task-scoped existing owner-tab access.
    ///
    /// Defaults to `false` (isolated per-agent tab groups only).
    #[serde(default)]
    pub allow_task_scoped_owner_tabs: bool,
}

impl ScopedCiGrant {
    /// Create a scoped CI task grant for `(caller_device, task_id)`.
    #[must_use]
    pub fn new(caller_device: impl Into<String>, task_id: impl Into<String>) -> Self {
        Self {
            caller_device: caller_device.into(),
            task_id: task_id.into(),
            token_sha256: None,
            allowed_target_devices: Vec::new(),
            allowed_agents: Vec::new(),
            expires_at_unix_ms: None,
            key_id: None,
            allow_task_scoped_owner_tabs: false,
        }
    }

    /// Require callers to present a secret token whose SHA-256 hex matches `digest`.
    #[must_use]
    pub fn with_token_sha256(mut self, digest: impl Into<String>) -> Self {
        self.token_sha256 = Some(digest.into());
        self
    }

    /// Require callers to present `secret`, storing only its SHA-256 hex digest.
    #[must_use]
    pub fn with_token_secret(mut self, secret: &[u8]) -> Self {
        self.token_sha256 = Some(recovery_digest_hex(secret));
        self
    }

    /// Restrict this grant to specific target device identifiers.
    #[must_use]
    pub fn with_allowed_targets(mut self, devices: Vec<String>) -> Self {
        self.allowed_target_devices = devices;
        self
    }

    /// Restrict this grant to specific `agent_id` values.
    #[must_use]
    pub fn with_allowed_agents(mut self, agents: Vec<String>) -> Self {
        self.allowed_agents = agents;
        self
    }

    /// Refuse this grant from `expires_at_unix_ms` (Unix time in milliseconds) on.
    #[must_use]
    pub fn with_expires_at_unix_ms(mut self, expires_at_unix_ms: u64) -> Self {
        self.expires_at_unix_ms = Some(expires_at_unix_ms);
        self
    }

    /// Name this grant's token so that it can be rotated and revoked on its own.
    #[must_use]
    pub fn with_key_id(mut self, key_id: impl Into<String>) -> Self {
        self.key_id = Some(key_id.into());
        self
    }

    /// Explicitly authorize or forbid task-scoped existing owner-tab borrowing under this grant.
    #[must_use]
    pub const fn with_allow_task_scoped_owner_tabs(mut self, allow: bool) -> Self {
        self.allow_task_scoped_owner_tabs = allow;
        self
    }

    /// Whether this grant has expired at `now_unix_ms`.
    #[must_use]
    pub fn is_expired_at(&self, now_unix_ms: u64) -> bool {
        self.expires_at_unix_ms
            .is_some_and(|expires_at| now_unix_ms >= expires_at)
    }

    fn is_for_task(&self, caller_device: &str, task_id: &str) -> bool {
        self.caller_device == caller_device && self.task_id == task_id
    }

    fn has_same_key(&self, other: &Self) -> bool {
        self.key_id.is_some()
            && self.key_id == other.key_id
            && self.is_for_task(&other.caller_device, &other.task_id)
    }

    /// Validate grant fields fail-closed.
    pub fn validate(&self) -> Result<(), Refusal> {
        validate_device_id(&self.caller_device).map_err(|err| Refusal::InvalidConfiguration {
            detail: format!("invalid scoped CI grant caller_device: {err}"),
        })?;
        if self.task_id.is_empty()
            || self.task_id.contains(':')
            || self
                .task_id
                .bytes()
                .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
        {
            return Err(Refusal::InvalidConfiguration {
                detail: "scoped CI grant task_id must be non-empty without ':' or whitespace"
                    .to_owned(),
            });
        }
        if let Some(digest) = &self.token_sha256
            && (digest.len() != 64 || !digest.bytes().all(|b| b.is_ascii_hexdigit()))
        {
            return Err(Refusal::InvalidConfiguration {
                detail: "scoped CI grant token_sha256 must be 64 hex characters".to_owned(),
            });
        }
        if let Some(key_id) = &self.key_id
            && (key_id.is_empty()
                || key_id.len() > MAX_KEY_ID_BYTES
                || !key_id
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-')))
        {
            return Err(Refusal::InvalidConfiguration {
                detail: format!(
                    "scoped CI grant key_id must be 1 to {MAX_KEY_ID_BYTES} ASCII letters, digits, '.', '_', or '-'"
                ),
            });
        }
        for dev in &self.allowed_target_devices {
            validate_device_id(dev).map_err(|err| Refusal::InvalidConfiguration {
                detail: format!("invalid scoped CI grant target device: {err}"),
            })?;
        }
        Ok(())
    }
}

/// Contextual token, transport peer, and clock parameters for
/// [`CallerPolicy::authorize_with_context`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct AuthorizationContext<'a> {
    /// Optional out-of-band authorization token overriding any embedded `:token` suffix.
    pub explicit_token: Option<&'a str>,
    /// Optional transport-authenticated peer device identifier bound to the caller's socket.
    pub trusted_peer_device: Option<&'a str>,
    /// Optional Unix timestamp in milliseconds for grant expiry evaluation (`None` uses now).
    pub now_unix_ms: Option<u64>,
}

/// Fail-closed authorization policy enforced by [`HubRouter`].
///
/// Authorizes:
/// 1. Explicitly listed owned interactive hosts (`scoped_ci_task == false`), optionally
///    bound to per-host SHA-256 tokens (`owned_host_tokens`) and/or a transport-authenticated
///    peer identity on [`HubRouterServer`].
/// 2. Scoped CI/burst tasks (`scoped_ci_task == true`) matching an explicit [`ScopedCiGrant`]
///    (and constant-time SHA-256 token verification when configured).
///
/// Denies arbitrary untrusted CI jobs, unlisted hosts, and explicitly denied hosts
/// fail-closed with [`Refusal::UnauthorizedCaller`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CallerPolicy {
    /// Owned interactive hosts permitted to initiate non-CI sessions.
    #[serde(default)]
    pub owned_hosts: Vec<String>,
    /// Optional per-owned-host lowercase 64-char SHA-256 hex token digests required to
    /// authenticate non-CI callers claiming those owned hosts.
    #[serde(default)]
    pub owned_host_tokens: BTreeMap<String, String>,
    /// Explicitly denied caller hosts (overrides all other rules).
    #[serde(default)]
    pub deny_hosts: Vec<String>,
    /// Explicit grants for scoped CI/burst tasks.
    #[serde(default)]
    pub scoped_ci_grants: Vec<ScopedCiGrant>,
    /// Owned interactive hosts explicitly granted task-scoped owner-tab access.
    #[serde(default)]
    pub owner_tab_allowed_hosts: Vec<String>,
    /// Whether all `owned_hosts` are granted task-scoped owner-tab access (defaults to `false`).
    ///
    /// Scoped CI tasks always require `ScopedCiGrant::allow_task_scoped_owner_tabs = true`.
    #[serde(default)]
    pub allow_task_scoped_owner_tabs: bool,
    /// Whether unauthenticated wire `Revoke` calls (with neither caller nor transport peer
    /// identity) are allowed.
    ///
    /// Defaults to `true` for backward-compatible local private `0600` sockets. Set to `false`
    /// on shared or remotely reachable routers to require authenticated caller or peer identity.
    #[serde(default = "default_allow_unauthenticated_revoke")]
    pub allow_unauthenticated_revoke: bool,
}

const fn default_allow_unauthenticated_revoke() -> bool {
    true
}

impl Default for CallerPolicy {
    fn default() -> Self {
        Self {
            owned_hosts: Vec::new(),
            owned_host_tokens: BTreeMap::new(),
            deny_hosts: Vec::new(),
            scoped_ci_grants: Vec::new(),
            owner_tab_allowed_hosts: Vec::new(),
            allow_task_scoped_owner_tabs: false,
            allow_unauthenticated_revoke: default_allow_unauthenticated_revoke(),
        }
    }
}

impl CallerPolicy {
    /// Construct an empty fail-closed policy (denies all callers until rules are added).
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Parse and validate a [`CallerPolicy`] from a TOML string.
    pub fn from_toml_str(input: &str) -> Result<Self, Refusal> {
        let parsed: Self = toml::from_str(input).map_err(|err| Refusal::InvalidConfiguration {
            detail: format!("invalid caller policy TOML: {err}"),
        })?;
        parsed.validate()?;
        Ok(parsed)
    }

    /// Add owned interactive hosts permitted to make cross-device interactive calls.
    #[must_use]
    pub fn with_owned_hosts(mut self, hosts: Vec<String>) -> Self {
        self.owned_hosts = hosts;
        self
    }

    /// Replace per-owned-host SHA-256 hex token digests.
    #[must_use]
    pub fn with_owned_host_tokens(mut self, tokens: BTreeMap<String, String>) -> Self {
        self.owned_host_tokens = tokens;
        self
    }

    /// Require callers claiming `host` on the non-CI path to present a token whose SHA-256
    /// hex digest matches `digest`.
    #[must_use]
    pub fn with_owned_host_token_sha256(
        mut self,
        host: impl Into<String>,
        digest: impl Into<String>,
    ) -> Self {
        self.owned_host_tokens.insert(host.into(), digest.into());
        self
    }

    /// Require callers claiming `host` on the non-CI path to present `secret`, storing only
    /// its SHA-256 hex digest.
    #[must_use]
    pub fn with_owned_host_token_secret(mut self, host: impl Into<String>, secret: &[u8]) -> Self {
        self.owned_host_tokens
            .insert(host.into(), recovery_digest_hex(secret));
        self
    }

    /// Configure whether unauthenticated wire `Revoke` calls are permitted.
    #[must_use]
    pub const fn with_revoke_policy(mut self, allow_unauthenticated_revoke: bool) -> Self {
        self.allow_unauthenticated_revoke = allow_unauthenticated_revoke;
        self
    }

    /// Add explicitly denied caller hosts.
    #[must_use]
    pub fn with_deny_hosts(mut self, hosts: Vec<String>) -> Self {
        self.deny_hosts = hosts;
        self
    }

    /// Add an explicit scoped CI/burst task grant.
    #[must_use]
    pub fn with_scoped_ci_grant(mut self, grant: ScopedCiGrant) -> Self {
        self.scoped_ci_grants.push(grant);
        self
    }

    /// Enable or disable task-scoped owner-tab access for all `owned_hosts`.
    #[must_use]
    pub const fn with_allow_task_scoped_owner_tabs(mut self, allow: bool) -> Self {
        self.allow_task_scoped_owner_tabs = allow;
        self
    }

    /// Restrict task-scoped owner-tab access to specific owned interactive caller hosts.
    #[must_use]
    pub fn with_owner_tab_allowed_hosts(mut self, hosts: Vec<String>) -> Self {
        self.owner_tab_allowed_hosts = hosts;
        self
    }

    /// Validate all hosts, owned-host token digests, and scoped CI grants.
    pub fn validate(&self) -> Result<(), Refusal> {
        for host in &self.owned_hosts {
            validate_device_id(host).map_err(|err| Refusal::InvalidConfiguration {
                detail: format!("invalid owned_hosts entry: {err}"),
            })?;
        }
        for host in &self.owner_tab_allowed_hosts {
            validate_device_id(host).map_err(|err| Refusal::InvalidConfiguration {
                detail: format!("invalid owner_tab_allowed_hosts entry: {err}"),
            })?;
        }
        for (host, digest) in &self.owned_host_tokens {
            validate_device_id(host).map_err(|err| Refusal::InvalidConfiguration {
                detail: format!("invalid owned_host_tokens host: {err}"),
            })?;
            if digest.len() != 64 || !digest.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(Refusal::InvalidConfiguration {
                    detail: "owned_host_tokens digest must be 64 hex characters".to_owned(),
                });
            }
        }
        for host in &self.deny_hosts {
            validate_device_id(host).map_err(|err| Refusal::InvalidConfiguration {
                detail: format!("invalid deny_hosts entry: {err}"),
            })?;
        }
        for (index, grant) in self.scoped_ci_grants.iter().enumerate() {
            grant.validate()?;
            self.scoped_ci_grants
                .iter()
                .take(index)
                .try_for_each(|earlier| refuse_same_key(earlier, grant))?;
        }
        Ok(())
    }

    /// Authorize `caller` to open a session on `target_device` at the current system time.
    ///
    /// Returns a sanitized [`TaskIdentity`] with any embedded `:token` suffix removed on both
    /// owned-host and scoped-CI paths so authorization secrets are never forwarded downstream.
    pub fn authorize(
        &self,
        caller: &TaskIdentity,
        target_device: &str,
        device_allowed_callers: &[String],
        fleet_default_callers: &[String],
        explicit_token: Option<&str>,
    ) -> Result<TaskIdentity, Refusal> {
        self.authorize_with_context(
            caller,
            target_device,
            device_allowed_callers,
            fleet_default_callers,
            AuthorizationContext {
                explicit_token,
                trusted_peer_device: None,
                now_unix_ms: None,
            },
        )
    }

    /// [`Self::authorize`] with grant expiry evaluated at `now_unix_ms`.
    pub fn authorize_at(
        &self,
        caller: &TaskIdentity,
        target_device: &str,
        device_allowed_callers: &[String],
        fleet_default_callers: &[String],
        explicit_token: Option<&str>,
        now_unix_ms: u64,
    ) -> Result<TaskIdentity, Refusal> {
        self.authorize_with_context(
            caller,
            target_device,
            device_allowed_callers,
            fleet_default_callers,
            AuthorizationContext {
                explicit_token,
                trusted_peer_device: None,
                now_unix_ms: Some(now_unix_ms),
            },
        )
    }

    /// [`Self::authorize`] binding an optional transport-authenticated peer device identity.
    ///
    /// When `trusted_peer_device` is `Some(peer)`, any request claiming a different
    /// `caller_device` with `scoped_ci_task == false` is denied unless it presents a valid
    /// secret matching `owned_host_tokens` for that host.
    pub fn authorize_for_peer(
        &self,
        caller: &TaskIdentity,
        target_device: &str,
        device_allowed_callers: &[String],
        fleet_default_callers: &[String],
        explicit_token: Option<&str>,
        trusted_peer_device: Option<&str>,
    ) -> Result<TaskIdentity, Refusal> {
        self.authorize_with_context(
            caller,
            target_device,
            device_allowed_callers,
            fleet_default_callers,
            AuthorizationContext {
                explicit_token,
                trusted_peer_device,
                now_unix_ms: None,
            },
        )
    }

    /// Authorize `caller` for `target_device` with explicit [`AuthorizationContext`].
    pub fn authorize_with_context(
        &self,
        caller: &TaskIdentity,
        target_device: &str,
        device_allowed_callers: &[String],
        fleet_default_callers: &[String],
        context: AuthorizationContext<'_>,
    ) -> Result<TaskIdentity, Refusal> {
        let now_unix_ms = context.now_unix_ms.unwrap_or_else(unix_time_ms);
        let explicit_token = context.explicit_token;
        let trusted_peer_device = context.trusted_peer_device;
        let (base_task_id, embedded_token) = split_task_id_and_token(&caller.task_id);
        if caller.caller_device.is_empty()
            || caller.agent_id.is_empty()
            || base_task_id.is_empty()
            || caller.caller_device.bytes().any(|b| b.is_ascii_control())
            || caller.agent_id.bytes().any(|b| b.is_ascii_control())
            || caller.task_id.bytes().any(|b| b.is_ascii_control())
        {
            return Err(Refusal::UnauthorizedCaller {
                reason: "incomplete_task_identity".to_owned(),
            });
        }

        if self.deny_hosts.iter().any(|h| h == &caller.caller_device) {
            return Err(Refusal::UnauthorizedCaller {
                reason: "caller_host_denied".to_owned(),
            });
        }

        let effective_callers = if device_allowed_callers.is_empty() {
            fleet_default_callers
        } else {
            device_allowed_callers
        };
        if !effective_callers.is_empty()
            && !effective_callers.iter().any(|h| h == &caller.caller_device)
        {
            return Err(Refusal::UnauthorizedCaller {
                reason: "caller_not_allowed_for_target_device".to_owned(),
            });
        }

        let presented_token = explicit_token.or(embedded_token);

        if !caller.scoped_ci_task {
            if !self.owned_hosts.iter().any(|h| h == &caller.caller_device) {
                return Err(Refusal::UnauthorizedCaller {
                    reason: "caller_host_not_owned".to_owned(),
                });
            }
            let peer_matches = trusted_peer_device == Some(caller.caller_device.as_str());
            match self.owned_host_tokens.get(&caller.caller_device) {
                Some(expected_hex) => {
                    let Some(token) = presented_token else {
                        return Err(Refusal::UnauthorizedCaller {
                            reason: "owned_host_token_missing".to_owned(),
                        });
                    };
                    let actual_hex = recovery_digest_hex(token.as_bytes());
                    let expected_lower = expected_hex.to_ascii_lowercase();
                    if !constant_time_eq_bytes(actual_hex.as_bytes(), expected_lower.as_bytes()) {
                        return Err(Refusal::UnauthorizedCaller {
                            reason: "owned_host_token_invalid".to_owned(),
                        });
                    }
                }
                None if trusted_peer_device.is_some() && !peer_matches => {
                    return Err(Refusal::UnauthorizedCaller {
                        reason: "owned_host_peer_mismatch".to_owned(),
                    });
                }
                None => {}
            }
            return Ok(TaskIdentity {
                caller_device: caller.caller_device.clone(),
                agent_id: caller.agent_id.clone(),
                task_id: base_task_id.to_owned(),
                scoped_ci_task: false,
            });
        }

        let mut denial_reason = "untrusted_ci_task";
        let mut expired = false;

        for grant in &self.scoped_ci_grants {
            if !grant.is_for_task(&caller.caller_device, base_task_id) {
                continue;
            }

            if !grant.allowed_agents.is_empty()
                && !grant.allowed_agents.iter().any(|a| a == &caller.agent_id)
            {
                denial_reason = "ci_task_agent_not_allowed";
                continue;
            }

            if !grant.allowed_target_devices.is_empty()
                && !grant
                    .allowed_target_devices
                    .iter()
                    .any(|d| d == target_device)
            {
                denial_reason = "ci_task_target_not_allowed";
                continue;
            }

            if let Some(expected_hex) = &grant.token_sha256 {
                let Some(token) = presented_token else {
                    denial_reason = "ci_task_token_missing";
                    continue;
                };
                let actual_hex = recovery_digest_hex(token.as_bytes());
                let expected_lower = expected_hex.to_ascii_lowercase();
                if !constant_time_eq_bytes(actual_hex.as_bytes(), expected_lower.as_bytes()) {
                    denial_reason = "ci_task_token_invalid";
                    continue;
                }
            }

            // Only a caller that presented the right token learns that its grant expired.
            if grant.is_expired_at(now_unix_ms) {
                expired = true;
                continue;
            }

            return Ok(TaskIdentity {
                caller_device: caller.caller_device.clone(),
                agent_id: caller.agent_id.clone(),
                task_id: base_task_id.to_owned(),
                scoped_ci_task: true,
            });
        }

        let reason = if expired {
            "ci_task_grant_expired"
        } else {
            denial_reason
        };
        Err(Refusal::UnauthorizedCaller {
            reason: reason.to_owned(),
        })
    }

    /// Authorize `caller` to borrow an existing owner tab on `target_device`.
    ///
    /// Requires both normal task/caller authorization AND an explicit owner-tab grant:
    /// - Non-CI owned hosts require `allow_task_scoped_owner_tabs == true` or membership in
    ///   `owner_tab_allowed_hosts`.
    /// - Scoped CI tasks require a matching non-expired [`ScopedCiGrant`] with
    ///   `allow_task_scoped_owner_tabs == true`.
    pub fn authorize_owner_tab_with_context(
        &self,
        caller: &TaskIdentity,
        target_device: &str,
        device_allowed_callers: &[String],
        fleet_default_callers: &[String],
        context: AuthorizationContext<'_>,
    ) -> Result<TaskIdentity, Refusal> {
        let sanitized = self.authorize_with_context(
            caller,
            target_device,
            device_allowed_callers,
            fleet_default_callers,
            context,
        )?;

        if !caller.scoped_ci_task {
            let granted = self.allow_task_scoped_owner_tabs
                || self
                    .owner_tab_allowed_hosts
                    .iter()
                    .any(|h| h == &sanitized.caller_device);
            if !granted {
                return Err(Refusal::UnauthorizedCaller {
                    reason: "owner_tab_access_not_granted".to_owned(),
                });
            }
            return Ok(sanitized);
        }

        let now_unix_ms = context.now_unix_ms.unwrap_or_else(unix_time_ms);
        let (base_task_id, embedded_token) = split_task_id_and_token(&caller.task_id);
        let presented_token = context.explicit_token.or(embedded_token);
        let has_owner_tab_grant = self.scoped_ci_grants.iter().any(|grant| {
            if !grant.allow_task_scoped_owner_tabs
                || !grant.is_for_task(&caller.caller_device, base_task_id)
                || grant.is_expired_at(now_unix_ms)
            {
                return false;
            }
            if !grant.allowed_agents.is_empty()
                && !grant.allowed_agents.iter().any(|a| a == &caller.agent_id)
            {
                return false;
            }
            if !grant.allowed_target_devices.is_empty()
                && !grant
                    .allowed_target_devices
                    .iter()
                    .any(|d| d == target_device)
            {
                return false;
            }
            if let Some(expected_hex) = &grant.token_sha256 {
                let Some(token) = presented_token else {
                    return false;
                };
                let actual_hex = recovery_digest_hex(token.as_bytes());
                let expected_lower = expected_hex.to_ascii_lowercase();
                if !constant_time_eq_bytes(actual_hex.as_bytes(), expected_lower.as_bytes()) {
                    return false;
                }
            }
            true
        });

        if !has_owner_tab_grant {
            return Err(Refusal::UnauthorizedCaller {
                reason: "ci_task_owner_tab_access_not_granted".to_owned(),
            });
        }
        Ok(sanitized)
    }

    /// [`Self::authorize_owner_tab_with_context`] binding an optional transport peer identity.
    pub fn authorize_owner_tab_for_peer(
        &self,
        caller: &TaskIdentity,
        target_device: &str,
        device_allowed_callers: &[String],
        fleet_default_callers: &[String],
        explicit_token: Option<&str>,
        trusted_peer_device: Option<&str>,
    ) -> Result<TaskIdentity, Refusal> {
        self.authorize_owner_tab_with_context(
            caller,
            target_device,
            device_allowed_callers,
            fleet_default_callers,
            AuthorizationContext {
                explicit_token,
                trusted_peer_device,
                now_unix_ms: None,
            },
        )
    }

    /// Authorize a revocation against `target_device`.
    ///
    /// - When an explicit `caller` is provided, it must be an authorized non-CI owned host
    ///   permitted for `target_device` and satisfying `owned_host_tokens` / `trusted_peer_device`.
    /// - Otherwise, when `trusted_peer_device` is `Some(peer)`, that peer must be an owned host
    ///   permitted for `target_device` and not requiring an out-of-band host token.
    /// - Otherwise, revocation is allowed only when `allow_unauthenticated_revoke` is `true`.
    pub fn authorize_revoke(
        &self,
        caller: Option<&TaskIdentity>,
        target_device: &str,
        device_allowed_callers: &[String],
        fleet_default_callers: &[String],
        explicit_token: Option<&str>,
        trusted_peer_device: Option<&str>,
    ) -> Result<(), Refusal> {
        if let Some(caller) = caller {
            if caller.scoped_ci_task {
                return Err(Refusal::UnauthorizedCaller {
                    reason: "ci_task_revoke_denied".to_owned(),
                });
            }
            self.authorize_for_peer(
                caller,
                target_device,
                device_allowed_callers,
                fleet_default_callers,
                explicit_token,
                trusted_peer_device,
            )?;
            return Ok(());
        }

        if let Some(peer) = trusted_peer_device {
            if self.deny_hosts.iter().any(|h| h == peer) {
                return Err(Refusal::UnauthorizedCaller {
                    reason: "caller_host_denied".to_owned(),
                });
            }
            let effective_callers = if device_allowed_callers.is_empty() {
                fleet_default_callers
            } else {
                device_allowed_callers
            };
            if !effective_callers.is_empty() && !effective_callers.iter().any(|h| h == peer) {
                return Err(Refusal::UnauthorizedCaller {
                    reason: "caller_not_allowed_for_target_device".to_owned(),
                });
            }
            if !self.owned_hosts.iter().any(|h| h == peer) {
                return Err(Refusal::UnauthorizedCaller {
                    reason: "caller_host_not_owned".to_owned(),
                });
            }
            if self.owned_host_tokens.contains_key(peer) {
                return Err(Refusal::UnauthorizedCaller {
                    reason: "owned_host_token_missing".to_owned(),
                });
            }
            return Ok(());
        }

        if self.allow_unauthenticated_revoke {
            Ok(())
        } else {
            Err(Refusal::UnauthorizedCaller {
                reason: "unauthenticated_revoke_denied".to_owned(),
            })
        }
    }
}

fn split_task_id_and_token(raw: &str) -> (&str, Option<&str>) {
    match raw.split_once(':') {
        Some((base, tok)) if !tok.is_empty() => (base, Some(tok)),
        Some((base, _)) => (base, None),
        None => (raw, None),
    }
}

fn refuse_same_key(existing: &ScopedCiGrant, grant: &ScopedCiGrant) -> Result<(), Refusal> {
    if existing.has_same_key(grant) {
        return Err(Refusal::InvalidConfiguration {
            detail: "scoped CI grant key_id is already in use for this task".to_owned(),
        });
    }
    Ok(())
}

/// Current Unix time in milliseconds. An unusable clock expires every bounded grant.
fn unix_time_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|elapsed| u64::try_from(elapsed.as_millis()).ok())
        .unwrap_or(u64::MAX)
}

/// Combined declarative router configuration pairing [`FleetConfig`] with [`CallerPolicy`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RouterConfig {
    /// Fleet device topology and transports.
    #[serde(default)]
    pub fleet: FleetConfig,
    /// Fail-closed caller authorization policy.
    #[serde(default)]
    pub caller_policy: CallerPolicy,
    /// Maximum concurrent forwarded RPCs (default `32`).
    #[serde(default = "default_router_concurrency")]
    pub max_concurrency: usize,
}

impl RouterConfig {
    /// Parse and validate a [`RouterConfig`] from a TOML string.
    pub fn from_toml_str(input: &str) -> Result<Self, ClientError> {
        let parsed: Self = toml::from_str(input).map_err(|err| {
            ClientError::Refused(Refusal::InvalidConfiguration {
                detail: format!("invalid router TOML: {err}"),
            })
        })?;
        parsed.fleet.validate()?;
        parsed.caller_policy.validate()?;
        Ok(parsed)
    }
}

const fn default_router_concurrency() -> usize {
    DEFAULT_ROUTER_CONCURRENCY
}

/// Constant-time byte slice equality check for SHA-256 digest comparisons.
fn constant_time_eq_bytes(lhs: &[u8], rhs: &[u8]) -> bool {
    if lhs.len() != rhs.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&a, &b) in lhs.iter().zip(rhs.iter()) {
        diff |= a ^ b;
    }
    diff == 0
}

#[derive(Clone)]
struct RegisteredDevice {
    config: FleetDeviceConfig,
    transport: Arc<dyn RemoteTransport>,
}

impl RegisteredDevice {
    /// Send one request and report the outcome of the route to the device circuit.
    async fn exchange(
        &self,
        admission: DeviceAdmission,
        request: &Request,
    ) -> Result<Reply, TransportError> {
        let result = self.transport.send(request).await;
        match &result {
            // Any answer, even a refusal, proves that the route works.
            Ok(_) => admission.succeed(),
            Err(err) if err.is_route_failure() => {
                admission.fail(err.offline_diagnostic(self.config.intermittent));
            }
            Err(_) => drop(admission),
        }
        result
    }
}

/// Whether a call respects an open device circuit.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Gate {
    /// Refuse the call while the circuit is open.
    Enforce,
    /// Always try the device. Reserved for revocation and cleanup of refused sessions.
    Bypass,
}

/// Router view of sessions, including opens and revocations that are still in flight.
#[derive(Default)]
struct SessionLedger {
    active: HashMap<TargetRef, HashSet<String>>,
    opening: HashMap<u64, OpeningSession>,
    revoking: HashMap<u64, TargetRef>,
    next_ticket: u64,
}

struct OpeningSession {
    target: TargetRef,
    revoked: bool,
}

impl SessionLedger {
    fn next_ticket(&mut self) -> u64 {
        self.next_ticket = self.next_ticket.wrapping_add(1);
        self.next_ticket
    }
}

/// Shared [`SessionLedger`]. The lock is never held across an await point.
#[derive(Clone, Default)]
struct SharedLedger(Arc<Mutex<SessionLedger>>);

impl SharedLedger {
    fn lock(&self) -> MutexGuard<'_, SessionLedger> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn active_count(&self, target: &TargetRef) -> usize {
        self.lock().active.get(target).map_or(0, HashSet::len)
    }

    fn track(&self, target: &TargetRef, session_id: &str) {
        self.lock()
            .active
            .entry(target.clone())
            .or_default()
            .insert(session_id.to_owned());
    }

    fn forget(&self, target: &TargetRef, session_id: &str) {
        let mut ledger = self.lock();
        if let Some(sessions) = ledger.active.get_mut(target) {
            sessions.remove(session_id);
            if sessions.is_empty() {
                ledger.active.remove(target);
            }
        }
    }

    /// Register an open, refusing it while a revocation of the same target is in flight.
    fn begin_open(&self, target: &TargetRef) -> Result<OpenTicket, Refusal> {
        let mut ledger = self.lock();
        if ledger
            .revoking
            .values()
            .any(|scope| scope_covers(scope, target))
        {
            return Err(revoked_during_open());
        }
        let id = ledger.next_ticket();
        ledger.opening.insert(
            id,
            OpeningSession {
                target: target.clone(),
                revoked: false,
            },
        );
        Ok(OpenTicket {
            ledger: self.clone(),
            id,
        })
    }

    /// Register a revocation and invalidate every open in its scope that is in flight.
    fn begin_revoke(&self, scope: &TargetRef) -> RevokeTicket {
        let mut ledger = self.lock();
        for opening in ledger.opening.values_mut() {
            opening.revoked |= scope_covers(scope, &opening.target);
        }
        let id = ledger.next_ticket();
        ledger.revoking.insert(id, scope.clone());
        RevokeTicket {
            ledger: self.clone(),
            id,
        }
    }
}

/// In-flight open. Dropping it unregisters the open.
struct OpenTicket {
    ledger: SharedLedger,
    id: u64,
}

impl OpenTicket {
    /// Track the opened session unless a revocation started in the meantime.
    fn commit(self, session_id: &str) -> Result<(), Refusal> {
        let mut ledger = self.ledger.lock();
        match ledger.opening.remove(&self.id) {
            Some(opening) if !opening.revoked => {
                ledger
                    .active
                    .entry(opening.target)
                    .or_default()
                    .insert(session_id.to_owned());
                Ok(())
            }
            _ => Err(revoked_during_open()),
        }
    }
}

impl Drop for OpenTicket {
    fn drop(&mut self) {
        self.ledger.lock().opening.remove(&self.id);
    }
}

/// In-flight revocation. Dropping it admits opens again.
struct RevokeTicket {
    ledger: SharedLedger,
    id: u64,
}

impl RevokeTicket {
    /// Forget every session the device confirmed as drained.
    fn complete(self) {
        let mut ledger = self.ledger.lock();
        if let Some(scope) = ledger.revoking.remove(&self.id) {
            ledger
                .active
                .retain(|target, _| !scope_covers(&scope, target));
        }
    }
}

impl Drop for RevokeTicket {
    fn drop(&mut self) {
        self.ledger.lock().revoking.remove(&self.id);
    }
}

/// Whether revoking `scope` affects `target`. Profile `*` covers the whole device.
fn scope_covers(scope: &TargetRef, target: &TargetRef) -> bool {
    scope == target || (scope.profile == "*" && scope.device == target.device)
}

fn revoked_during_open() -> Refusal {
    Refusal::UnauthorizedCaller {
        reason: "session_revoked_during_open".to_owned(),
    }
}

/// Cross-device hub router forwarding requests to target browser hosts while enforcing
/// [`CallerPolicy`], deterministic offline diagnostics, centralized revocation,
/// and metadata-only telemetry observation.
///
/// Every device has its own circuit breaker (see [`DeviceHealthTracker`]). While it is open,
/// calls to that device are refused at once with the diagnostic of the last failure.
/// Revocation always tries the device, whatever the circuit state.
#[derive(Clone)]
pub struct HubRouter {
    fleet: FleetConfig,
    devices: Arc<HashMap<String, RegisteredDevice>>,
    policy: Arc<RwLock<CallerPolicy>>,
    sessions: SharedLedger,
    health: DeviceHealthTracker,
    permits: Arc<Semaphore>,
    telemetry: Arc<dyn TelemetryObserver>,
    telemetry_mode: Arc<AtomicU8>,
}

impl std::fmt::Debug for HubRouter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HubRouter")
            .field("device_count", &self.devices.len())
            .field("telemetry_mode", &self.telemetry_mode())
            .finish()
    }
}

impl HubRouter {
    /// Build a [`HubRouter`] from a validated [`RouterConfig`].
    pub fn from_config(config: RouterConfig) -> Result<Self, ClientError> {
        let router = Self::from_fleet(config.fleet, config.caller_policy)?;
        Ok(router.with_max_concurrency(config.max_concurrency))
    }

    /// Build a [`HubRouter`] directly from [`FleetConfig`] and [`CallerPolicy`],
    /// constructing each device's declared [`RemoteTransport`].
    pub fn from_fleet(fleet: FleetConfig, policy: CallerPolicy) -> Result<Self, ClientError> {
        Self::with_custom_transports(fleet, policy, HashMap::new())
    }

    /// Build a [`HubRouter`] using explicit caller-supplied [`RemoteTransport`] instances
    /// keyed by `device_id` (falling back to [`FleetDeviceConfig::build_transport`] for
    /// devices without an override).
    pub fn with_custom_transports(
        fleet: FleetConfig,
        policy: CallerPolicy,
        mut overrides: HashMap<String, Arc<dyn RemoteTransport>>,
    ) -> Result<Self, ClientError> {
        fleet.validate()?;
        policy.validate()?;
        let mut devices = HashMap::with_capacity(fleet.devices.len());
        for dev in &fleet.devices {
            let transport = match overrides.remove(&dev.device_id) {
                Some(custom) => custom,
                None => Arc::from(dev.build_transport()?),
            };
            devices.insert(
                dev.device_id.clone(),
                RegisteredDevice {
                    config: dev.clone(),
                    transport,
                },
            );
        }
        Ok(Self {
            fleet,
            devices: Arc::new(devices),
            policy: Arc::new(RwLock::new(policy)),
            sessions: SharedLedger::default(),
            health: DeviceHealthTracker::default(),
            permits: Arc::new(Semaphore::new(DEFAULT_ROUTER_CONCURRENCY)),
            telemetry: Arc::new(NoopTelemetryObserver),
            telemetry_mode: Arc::new(AtomicU8::new(encode_telemetry_mode(
                TelemetryMode::Standard,
            ))),
        })
    }

    /// Override the bounded concurrent forwarded RPC limit (clamped to at least `1`).
    #[must_use]
    pub fn with_max_concurrency(mut self, max_concurrency: usize) -> Self {
        self.permits = Arc::new(Semaphore::new(max_concurrency.max(1)));
        self
    }

    /// Override the failure threshold and backoff of the per-device circuit breakers.
    #[must_use]
    pub fn with_circuit_breaker(mut self, config: CircuitBreakerConfig) -> Self {
        self.health = DeviceHealthTracker::new(config);
        self
    }

    /// Return the circuit state of a configured device.
    #[must_use]
    pub fn device_circuit_state(&self, device_id: &str) -> Option<CircuitState> {
        self.devices
            .contains_key(device_id)
            .then(|| self.health.state(device_id))
    }

    /// Close the circuit of a device now, for example after its owner woke it up.
    ///
    /// Returns `false` if the device is not configured.
    pub fn reset_device(&self, device_id: &str) -> bool {
        self.health.reset_device(device_id);
        self.devices.contains_key(device_id)
    }

    /// Attach a pluggable metadata-only [`TelemetryObserver`].
    #[must_use]
    pub fn with_telemetry_observer(mut self, observer: Arc<dyn TelemetryObserver>) -> Self {
        self.telemetry = observer;
        self
    }

    /// Set the active [`TelemetryMode`] (`Off` disables observer notifications).
    #[must_use]
    pub fn with_telemetry_mode(self, mode: TelemetryMode) -> Self {
        self.set_telemetry_mode(mode);
        self
    }

    /// Atomically update the active [`TelemetryMode`].
    pub fn set_telemetry_mode(&self, mode: TelemetryMode) {
        self.telemetry_mode
            .store(encode_telemetry_mode(mode), Ordering::Release);
    }

    /// Read the active [`TelemetryMode`].
    #[must_use]
    pub fn telemetry_mode(&self) -> TelemetryMode {
        decode_telemetry_mode(self.telemetry_mode.load(Ordering::Acquire))
    }

    /// Dynamically authorize a scoped CI/burst task grant at runtime.
    ///
    /// A `key_id` that is already in use for the same task is refused.
    pub async fn grant_ci_task(&self, grant: ScopedCiGrant) -> Result<(), ClientError> {
        grant.validate()?;
        let mut policy = self.policy.write().await;
        policy
            .scoped_ci_grants
            .iter()
            .try_for_each(|existing| refuse_same_key(existing, &grant))?;
        policy.scoped_ci_grants.push(grant);
        Ok(())
    }

    /// Atomically replace all grants of the same `(caller_device, task_id)` with `grant`.
    ///
    /// With `previous_valid_until_unix_ms`, the replaced grants stay valid until that time
    /// at the latest, so running jobs can switch tokens. Without it they end immediately.
    pub async fn rotate_ci_task(
        &self,
        grant: ScopedCiGrant,
        previous_valid_until_unix_ms: Option<u64>,
    ) -> Result<(), ClientError> {
        grant.validate()?;
        let mut policy = self.policy.write().await;
        let is_previous = |g: &ScopedCiGrant| g.is_for_task(&grant.caller_device, &grant.task_id);
        match previous_valid_until_unix_ms {
            Some(until) => {
                let now = unix_time_ms();
                policy
                    .scoped_ci_grants
                    .retain(|g| !(is_previous(g) && g.is_expired_at(now)));
                policy
                    .scoped_ci_grants
                    .iter()
                    .try_for_each(|existing| refuse_same_key(existing, &grant))?;
                for previous in policy
                    .scoped_ci_grants
                    .iter_mut()
                    .filter(|g| is_previous(g))
                {
                    previous.expires_at_unix_ms = Some(
                        previous
                            .expires_at_unix_ms
                            .map_or(until, |at| at.min(until)),
                    );
                }
            }
            None => policy.scoped_ci_grants.retain(|g| !is_previous(g)),
        }
        policy.scoped_ci_grants.push(grant);
        Ok(())
    }

    /// Immediately revoke the scoped CI grant named `key_id`, keeping other keys of the task.
    ///
    /// Returns `true` if the grant existed.
    pub async fn revoke_ci_task_key(
        &self,
        caller_device: &str,
        task_id: &str,
        key_id: &str,
    ) -> bool {
        let mut policy = self.policy.write().await;
        let before = policy.scoped_ci_grants.len();
        policy.scoped_ci_grants.retain(|g| {
            !(g.is_for_task(caller_device, task_id) && g.key_id.as_deref() == Some(key_id))
        });
        policy.scoped_ci_grants.len() < before
    }

    /// Immediately revoke any scoped CI grants matching `(caller_device, task_id)`.
    ///
    /// Returns `true` if one or more grants were removed.
    pub async fn revoke_ci_task(&self, caller_device: &str, task_id: &str) -> bool {
        let mut policy = self.policy.write().await;
        let before = policy.scoped_ci_grants.len();
        policy
            .scoped_ci_grants
            .retain(|g| !g.is_for_task(caller_device, task_id));
        policy.scoped_ci_grants.len() < before
    }

    /// Return the number of active router-tracked sessions for `target`.
    pub async fn tracked_session_count(&self, target: &TargetRef) -> usize {
        self.sessions.active_count(target)
    }

    /// Open a session with an optional explicit out-of-band token.
    pub async fn open_session_with_token(
        &self,
        target: TargetRef,
        caller: TaskIdentity,
        session_label: String,
        token: Option<&str>,
    ) -> Result<OpenedSession, ClientError> {
        self.open_session_for_peer(target, caller, session_label, token, None)
            .await
    }

    /// Open a session binding an optional transport-authenticated peer device identity.
    pub async fn open_session_for_peer(
        &self,
        target: TargetRef,
        caller: TaskIdentity,
        session_label: String,
        token: Option<&str>,
        trusted_peer_device: Option<&str>,
    ) -> Result<OpenedSession, ClientError> {
        let started = Instant::now();
        let device_id = target.device.clone();
        let channel = target.browser;

        let res = self
            .open_session_inner(
                target.clone(),
                caller,
                session_label,
                token,
                trusted_peer_device,
            )
            .await;

        let session_count = match &res {
            Ok(_) => Some(self.tracked_session_count(&target).await),
            Err(_) => None,
        };
        self.emit_telemetry(build_outcome_event(
            "open_session",
            Some(&device_id),
            Some(channel),
            &res,
            started,
            None,
            session_count,
        ));
        res
    }

    /// Revoke active sessions on `target` as an explicitly authenticated caller.
    ///
    /// Succeeds even when [`CallerPolicy::allow_unauthenticated_revoke`] is `false`, provided
    /// `caller` is an authorized non-CI owned host permitted for `target.device`.
    pub async fn revoke_as(
        &self,
        target: TargetRef,
        caller: &TaskIdentity,
        reason: String,
        explicit_token: Option<&str>,
    ) -> Result<RevokeReport, ClientError> {
        self.revoke_inner(target, reason, Some(caller), explicit_token, None)
            .await
    }

    /// Revoke active sessions on `target` enforcing transport peer identity and policy.
    pub async fn revoke_for_peer(
        &self,
        target: TargetRef,
        reason: String,
        trusted_peer_device: Option<&str>,
    ) -> Result<RevokeReport, ClientError> {
        self.revoke_inner(target, reason, None, None, trusted_peer_device)
            .await
    }

    /// Borrow an existing owner tab with an optional explicit out-of-band token.
    pub async fn attach_owner_tab_with_token(
        &self,
        request: OwnerTabRequest,
        caller: TaskIdentity,
        token: Option<&str>,
    ) -> Result<OwnerTabLease, ClientError> {
        self.attach_owner_tab_for_peer(request, caller, token, None)
            .await
    }

    /// Borrow an existing owner tab binding an optional transport-authenticated peer identity.
    pub async fn attach_owner_tab_for_peer(
        &self,
        request: OwnerTabRequest,
        caller: TaskIdentity,
        token: Option<&str>,
        trusted_peer_device: Option<&str>,
    ) -> Result<OwnerTabLease, ClientError> {
        let started = Instant::now();
        let target = request.target.clone();
        let device_id = target.device.clone();
        let channel = target.browser;

        let res = self
            .attach_owner_tab_inner(request, caller, token, trusted_peer_device)
            .await;

        let tab_count = res.as_ref().ok().map(|_| 1);
        let session_count = match &res {
            Ok(_) => Some(self.tracked_session_count(&target).await),
            Err(_) => None,
        };
        self.emit_telemetry(build_outcome_event(
            "attach_owner_tab",
            Some(&device_id),
            Some(channel),
            &res,
            started,
            tab_count,
            session_count,
        ));
        res
    }

    /// Detach a borrowed owner tab binding an optional transport-authenticated peer identity.
    pub async fn detach_owner_tab_for_peer(
        &self,
        target: TargetRef,
        caller: TaskIdentity,
        lease_id: String,
        recovery_digest: String,
        reason: String,
        trusted_peer_device: Option<&str>,
    ) -> Result<OwnerTabDetachedReport, ClientError> {
        let started = Instant::now();
        let device_id = target.device.clone();
        let channel = target.browser;

        let res = async {
            let entry = self.lookup_device(&target.device)?;
            let sanitized_caller = self
                .authorize_caller(&entry, &caller, None, trusted_peer_device)
                .await?;
            if entry.config.sleeping {
                return Err(ClientError::Refused(Refusal::DeviceSleeping {
                    device: entry.config.device_id.clone(),
                }));
            }
            let req = Request::DetachOwnerTab {
                target: target.clone(),
                caller: sanitized_caller,
                lease_id,
                recovery_digest,
                reason,
            };
            let reply = self.forward_to_device(&entry, &req, Gate::Bypass).await;
            let report = decode_detach_owner_tab_reply(reply)?;
            self.sessions.forget(&target, &report.session_id);
            Ok(report)
        }
        .await;

        let tab_count = res.as_ref().ok().map(|_| 1);
        let remaining_sessions = if res.is_ok() {
            Some(self.tracked_session_count(&target).await)
        } else {
            None
        };
        self.emit_telemetry(build_outcome_event(
            "detach_owner_tab",
            Some(&device_id),
            Some(channel),
            &res,
            started,
            tab_count,
            remaining_sessions,
        ));
        res
    }

    /// Query bounded metadata-only owner-tab audit entries binding an optional peer identity.
    pub async fn owner_tab_audit_for_peer(
        &self,
        target: TargetRef,
        caller: TaskIdentity,
        limit: Option<u32>,
        trusted_peer_device: Option<&str>,
    ) -> Result<Vec<OwnerTabAuditEntry>, ClientError> {
        let started = Instant::now();
        let device_id = target.device.clone();
        let channel = target.browser;

        let res = async {
            let entry = self.lookup_device(&target.device)?;
            let sanitized_caller = self
                .authorize_owner_tab_caller(&entry, &caller, None, trusted_peer_device)
                .await?;
            if entry.config.sleeping {
                return Err(ClientError::Refused(Refusal::DeviceSleeping {
                    device: entry.config.device_id.clone(),
                }));
            }
            let scoped_ci = sanitized_caller.scoped_ci_task;
            let req = Request::OwnerTabAudit {
                target,
                caller: sanitized_caller.clone(),
                // Request unfiltered bounded entries for scoped CI callers so filtering
                // runs before enforcing `limit`.
                limit: if scoped_ci { None } else { limit },
            };
            let reply = self.forward_to_device(&entry, &req, Gate::Enforce).await;
            let mut entries = decode_owner_tab_audit_reply(reply)?;
            if scoped_ci {
                entries.retain(|item| {
                    item.task_id == sanitized_caller.task_id
                        && item.agent_id == sanitized_caller.agent_id
                });
                if let Some(max) = limit {
                    entries.truncate(usize::try_from(max).unwrap_or(usize::MAX));
                }
            }
            Ok(entries)
        }
        .await;

        self.emit_telemetry(build_outcome_event(
            "owner_tab_audit",
            Some(&device_id),
            Some(channel),
            &res,
            started,
            None,
            None,
        ));
        res
    }

    /// Execute an authorized native-autofill login with an optional explicit out-of-band token.
    pub async fn session_login_with_token(
        &self,
        request: AuthorizedLoginRequest,
        caller: TaskIdentity,
        token: Option<&str>,
    ) -> Result<AuthorizedLoginReport, ClientError> {
        self.session_login_for_peer(request, caller, token, None)
            .await
    }

    /// Execute an authorized native-autofill login binding an optional transport peer identity.
    pub async fn session_login_for_peer(
        &self,
        request: AuthorizedLoginRequest,
        caller: TaskIdentity,
        token: Option<&str>,
        trusted_peer_device: Option<&str>,
    ) -> Result<AuthorizedLoginReport, ClientError> {
        let started = Instant::now();
        let target = request.target.clone();
        let device_id = target.device.clone();
        let channel = target.browser;

        let res = async {
            request.validate()?;
            let entry = self.lookup_device(&target.device)?;
            let sanitized_caller = self
                .authorize_caller(&entry, &caller, token, trusted_peer_device)
                .await?;
            if entry.config.sleeping {
                return Err(ClientError::Refused(Refusal::DeviceSleeping {
                    device: entry.config.device_id.clone(),
                }));
            }
            let req = Request::SessionLogin {
                request,
                caller: sanitized_caller,
            };
            let reply = self.forward_to_device(&entry, &req, Gate::Enforce).await;
            decode_session_login_reply(reply)
        }
        .await;

        let tab_count = res.as_ref().ok().map(|_| 1);
        self.emit_telemetry(build_outcome_event(
            "session_login",
            Some(&device_id),
            Some(channel),
            &res,
            started,
            tab_count,
            None,
        ));
        res
    }

    /// Dispatch a framed wire [`Request`] through the hub router, returning a [`Reply`].
    pub async fn handle_request(&self, request: Request) -> Reply {
        self.handle_request_for_peer(request, None).await
    }

    /// Dispatch a framed wire [`Request`] through the hub router binding an optional
    /// transport-authenticated peer device identity.
    pub async fn handle_request_for_peer(
        &self,
        request: Request,
        trusted_peer_device: Option<&str>,
    ) -> Reply {
        match request {
            Request::Status { target } => match self.status(target).await {
                Ok(resp) => Reply::Status {
                    protocol_version: resp.protocol_version,
                    targets: resp.targets,
                },
                Err(err) => client_error_to_reply(err),
            },
            Request::ListTargets => match self.list_targets().await {
                Ok(targets) => Reply::Status {
                    protocol_version: PROTOCOL_VERSION,
                    targets,
                },
                Err(err) => client_error_to_reply(err),
            },
            Request::OpenSession {
                target,
                caller,
                session_label,
            } => match self
                .open_session_for_peer(target, caller, session_label, None, trusted_peer_device)
                .await
            {
                Ok(opened) => Reply::SessionOpened {
                    session_id: opened.session_id,
                    recovery_digest: opened.recovery_digest,
                },
                Err(err) => client_error_to_reply(err),
            },
            Request::CloseSession {
                target,
                session_id,
                recovery_digest,
                keep_tabs,
            } => match self
                .close_session(target, session_id, recovery_digest, keep_tabs)
                .await
            {
                Ok(report) => Reply::SessionClosed(report),
                Err(err) => client_error_to_reply(err),
            },
            Request::Revoke { target, reason } => match self
                .revoke_for_peer(target, reason, trusted_peer_device)
                .await
            {
                Ok(report) => Reply::Revoked {
                    drained_sessions: report.drained_sessions,
                },
                Err(err) => client_error_to_reply(err),
            },
            Request::AttachOwnerTab { request, caller } => match self
                .attach_owner_tab_for_peer(request, caller, None, trusted_peer_device)
                .await
            {
                Ok(lease) => Reply::OwnerTabAttached(lease),
                Err(err) => client_error_to_reply(err),
            },
            Request::DetachOwnerTab {
                target,
                caller,
                lease_id,
                recovery_digest,
                reason,
            } => match self
                .detach_owner_tab_for_peer(
                    target,
                    caller,
                    lease_id,
                    recovery_digest,
                    reason,
                    trusted_peer_device,
                )
                .await
            {
                Ok(report) => Reply::OwnerTabDetached {
                    lease_id: report.lease_id,
                    session_id: report.session_id,
                    tab_id: report.tab_id,
                    tab_preserved: report.tab_preserved,
                    reason: report.reason,
                },
                Err(err) => client_error_to_reply(err),
            },
            Request::OwnerTabAudit {
                target,
                caller,
                limit,
            } => match self
                .owner_tab_audit_for_peer(target, caller, limit, trusted_peer_device)
                .await
            {
                Ok(entries) => Reply::OwnerTabAudit { entries },
                Err(err) => client_error_to_reply(err),
            },
            Request::SessionLogin { request, caller } => match self
                .session_login_for_peer(request, caller, None, trusted_peer_device)
                .await
            {
                Ok(report) => Reply::SessionLogin(report),
                Err(err) => client_error_to_reply(err),
            },
        }
    }

    async fn attach_owner_tab_inner(
        &self,
        request: OwnerTabRequest,
        caller: TaskIdentity,
        explicit_token: Option<&str>,
        trusted_peer_device: Option<&str>,
    ) -> Result<OwnerTabLease, ClientError> {
        request.validate()?;
        let target = request.target.clone();
        let entry = self.lookup_device(&target.device)?;

        let sanitized_caller = self
            .authorize_owner_tab_caller(&entry, &caller, explicit_token, trusted_peer_device)
            .await?;

        if request.task_id != sanitized_caller.task_id
            || request.agent_id != sanitized_caller.agent_id
        {
            return Err(ClientError::Refused(Refusal::UnauthorizedCaller {
                reason: "owner_tab_caller_mismatch".to_owned(),
            }));
        }

        if entry.config.sleeping {
            return Err(ClientError::Refused(Refusal::DeviceSleeping {
                device: entry.config.device_id.clone(),
            }));
        }

        let ticket = self.sessions.begin_open(&target)?;
        let req = Request::AttachOwnerTab {
            request,
            caller: sanitized_caller.clone(),
        };
        let reply = self.forward_to_device(&entry, &req, Gate::Enforce).await;
        let lease = decode_attach_owner_tab_reply(reply)?;

        // Re-verify authorization and revoke race before handing out the lease.
        let confirmed = match self
            .authorize_owner_tab_caller(&entry, &caller, explicit_token, trusted_peer_device)
            .await
        {
            Ok(_) => ticket.commit(&lease.session_id),
            Err(refusal) => Err(refusal),
        };
        if let Err(refusal) = confirmed {
            self.discard_owner_tab_lease(&entry, &target, &sanitized_caller, &lease)
                .await;
            return Err(ClientError::Refused(refusal));
        }
        Ok(lease)
    }

    async fn authorize_owner_tab_caller(
        &self,
        entry: &RegisteredDevice,
        caller: &TaskIdentity,
        explicit_token: Option<&str>,
        trusted_peer_device: Option<&str>,
    ) -> Result<TaskIdentity, Refusal> {
        self.policy.read().await.authorize_owner_tab_for_peer(
            caller,
            &entry.config.device_id,
            &entry.config.allowed_callers,
            &self.fleet.default_allowed_callers,
            explicit_token,
            trusted_peer_device,
        )
    }

    /// Detach a borrowed owner-tab lease whose authorization was revoked mid-attach (never close).
    async fn discard_owner_tab_lease(
        &self,
        entry: &RegisteredDevice,
        target: &TargetRef,
        caller: &TaskIdentity,
        lease: &OwnerTabLease,
    ) {
        let req = Request::DetachOwnerTab {
            target: target.clone(),
            caller: caller.clone(),
            lease_id: lease.lease_id.clone(),
            recovery_digest: lease.recovery_digest.clone(),
            reason: "revoked_during_open".to_owned(),
        };
        let detached = match decode_detach_owner_tab_reply(
            self.forward_to_device(entry, &req, Gate::Bypass).await,
        ) {
            Ok(_) => true,
            Err(ClientError::Refused(Refusal::BrowserUnavailable { reason })) => {
                reason.starts_with("session_not_found") || reason.starts_with("lease_not_found")
            }
            Err(_) => false,
        };
        if !detached {
            self.sessions.track(target, &lease.session_id);
        }
    }

    async fn open_session_inner(
        &self,
        target: TargetRef,
        caller: TaskIdentity,
        session_label: String,
        explicit_token: Option<&str>,
        trusted_peer_device: Option<&str>,
    ) -> Result<OpenedSession, ClientError> {
        let entry = self.lookup_device(&target.device)?;

        let sanitized_caller = self
            .authorize_caller(&entry, &caller, explicit_token, trusted_peer_device)
            .await?;

        if entry.config.sleeping {
            return Err(ClientError::Refused(Refusal::DeviceSleeping {
                device: entry.config.device_id.clone(),
            }));
        }

        let ticket = self.sessions.begin_open(&target)?;
        let req = Request::OpenSession {
            target: target.clone(),
            caller: sanitized_caller,
            session_label,
        };
        let reply = self.forward_to_device(&entry, &req, Gate::Enforce).await;
        let opened = decode_open_reply(reply)?;

        // The grant or the target may have been revoked while the device was opening.
        let confirmed = match self
            .authorize_caller(&entry, &caller, explicit_token, trusted_peer_device)
            .await
        {
            Ok(_) => ticket.commit(&opened.session_id),
            Err(refusal) => Err(refusal),
        };
        if let Err(refusal) = confirmed {
            self.discard_session(&entry, &target, opened).await;
            return Err(ClientError::Refused(refusal));
        }
        Ok(opened)
    }

    async fn revoke_inner(
        &self,
        target: TargetRef,
        reason: String,
        caller: Option<&TaskIdentity>,
        explicit_token: Option<&str>,
        trusted_peer_device: Option<&str>,
    ) -> Result<RevokeReport, ClientError> {
        let started = Instant::now();
        let device_id = target.device.clone();
        let channel = target.browser;

        let res = async {
            let entry = self.lookup_device(&target.device)?;
            self.authorize_revoke(&entry, caller, explicit_token, trusted_peer_device)
                .await?;
            if entry.config.sleeping {
                return Err(ClientError::Refused(Refusal::DeviceSleeping {
                    device: entry.config.device_id.clone(),
                }));
            }
            let ticket = self.sessions.begin_revoke(&target);
            let req = Request::Revoke { target, reason };
            let reply = self.forward_to_device(&entry, &req, Gate::Bypass).await;
            let report = decode_revoke_reply(reply)?;
            ticket.complete();
            Ok(report)
        }
        .await;

        let drained = res.as_ref().ok().map(|r| r.drained_sessions);
        self.emit_telemetry(build_outcome_event(
            "revoke",
            Some(&device_id),
            Some(channel),
            &res,
            started,
            None,
            drained,
        ));
        res
    }

    async fn authorize_caller(
        &self,
        entry: &RegisteredDevice,
        caller: &TaskIdentity,
        explicit_token: Option<&str>,
        trusted_peer_device: Option<&str>,
    ) -> Result<TaskIdentity, Refusal> {
        self.policy.read().await.authorize_for_peer(
            caller,
            &entry.config.device_id,
            &entry.config.allowed_callers,
            &self.fleet.default_allowed_callers,
            explicit_token,
            trusted_peer_device,
        )
    }

    async fn authorize_revoke(
        &self,
        entry: &RegisteredDevice,
        caller: Option<&TaskIdentity>,
        explicit_token: Option<&str>,
        trusted_peer_device: Option<&str>,
    ) -> Result<(), Refusal> {
        self.policy.read().await.authorize_revoke(
            caller,
            &entry.config.device_id,
            &entry.config.allowed_callers,
            &self.fleet.default_allowed_callers,
            explicit_token,
            trusted_peer_device,
        )
    }

    /// Close a session whose opening was refused after the device had already created it.
    ///
    /// If the device does not confirm, the session stays tracked as possibly live.
    async fn discard_session(
        &self,
        entry: &RegisteredDevice,
        target: &TargetRef,
        opened: OpenedSession,
    ) {
        let req = Request::CloseSession {
            target: target.clone(),
            session_id: opened.session_id.clone(),
            recovery_digest: opened.recovery_digest,
            keep_tabs: false,
        };
        let gone = match decode_close_reply(self.forward_to_device(entry, &req, Gate::Bypass).await)
        {
            Ok(report) => report.surviving_tabs == 0,
            // The revocation has already drained it.
            Err(ClientError::Refused(Refusal::BrowserUnavailable { reason })) => {
                reason.starts_with("session_not_found")
            }
            Err(_) => false,
        };
        if !gone {
            self.sessions.track(target, &opened.session_id);
        }
    }

    fn lookup_device(&self, device_id: &str) -> Result<RegisteredDevice, ClientError> {
        self.devices.get(device_id).cloned().ok_or_else(|| {
            ClientError::Refused(Refusal::InvalidConfiguration {
                detail: format!("unknown target device: {device_id}"),
            })
        })
    }

    async fn forward_to_device(
        &self,
        entry: &RegisteredDevice,
        request: &Request,
        gate: Gate,
    ) -> Result<Reply, ClientError> {
        let device = entry.config.device_id.as_str();
        if gate == Gate::Enforce {
            // Refuse before queueing for a permit behind calls that are timing out.
            self.health
                .check(device)
                .map_err(|open| open.to_refusal(device))?;
        }
        let _permit = self
            .permits
            .clone()
            .acquire_owned()
            .await
            .map_err(|_| ClientError::Closed)?;
        let admission = match gate {
            Gate::Enforce => self
                .health
                .admit(device)
                .map_err(|open| open.to_refusal(device))?,
            Gate::Bypass => self.health.admit_unconditionally(device),
        };

        match entry.exchange(admission, request).await {
            Ok(Reply::Refused(refusal)) => Err(ClientError::Refused(refusal)),
            Ok(reply) => Ok(reply),
            Err(err) => Err(ClientError::Refused(
                err.to_refusal(device, entry.config.intermittent),
            )),
        }
    }

    async fn query_all_devices(&self) -> Vec<TargetStatus> {
        let mut join_set = JoinSet::new();
        for entry in self.devices.values().cloned() {
            let permits = self.permits.clone();
            let health = self.health.clone();
            join_set.spawn(async move { query_single_device(entry, permits, health, None).await });
        }

        let mut aggregated = Vec::new();
        while let Some(joined) = join_set.join_next().await {
            if let Ok(mut device_targets) = joined {
                aggregated.append(&mut device_targets);
            }
        }
        sort_targets(&mut aggregated);
        aggregated
    }

    fn emit_telemetry(&self, event: TelemetryEvent) {
        if self.telemetry_mode() != TelemetryMode::Off {
            self.telemetry.record(event.sanitized());
        }
    }
}

impl OxiBrowserUse for HubRouter {
    fn status<'a>(
        &'a self,
        target: Option<TargetRef>,
    ) -> ClientFuture<'a, Result<StatusResponse, ClientError>> {
        Box::pin(async move {
            let started = Instant::now();
            match target {
                None => {
                    let targets = self.query_all_devices().await;
                    let total_sessions: usize = targets.iter().map(|t| t.active_sessions).sum();
                    self.emit_telemetry(
                        TelemetryEvent::new("status", TelemetryOutcome::Ok, duration_ms(started))
                            .with_session_count(Some(total_sessions)),
                    );
                    Ok(StatusResponse {
                        protocol_version: PROTOCOL_VERSION,
                        targets,
                    })
                }
                Some(filter) => {
                    let device_id = filter.device.clone();
                    let channel = filter.browser;
                    let entry = match self.lookup_device(&device_id) {
                        Ok(e) => e,
                        Err(err) => {
                            let res: Result<StatusResponse, ClientError> = Err(err);
                            self.emit_telemetry(build_outcome_event(
                                "status",
                                Some(&device_id),
                                Some(channel),
                                &res,
                                started,
                                None,
                                None,
                            ));
                            return res;
                        }
                    };
                    let mut targets = query_single_device(
                        entry,
                        self.permits.clone(),
                        self.health.clone(),
                        Some(filter),
                    )
                    .await;
                    sort_targets(&mut targets);
                    let total_sessions: usize = targets.iter().map(|t| t.active_sessions).sum();
                    self.emit_telemetry(
                        TelemetryEvent::new("status", TelemetryOutcome::Ok, duration_ms(started))
                            .with_device_id(Some(&device_id))
                            .with_browser_channel(Some(channel))
                            .with_session_count(Some(total_sessions)),
                    );
                    Ok(StatusResponse {
                        protocol_version: PROTOCOL_VERSION,
                        targets,
                    })
                }
            }
        })
    }

    fn list_targets<'a>(&'a self) -> ClientFuture<'a, Result<Vec<TargetStatus>, ClientError>> {
        Box::pin(async move {
            let started = Instant::now();
            let targets = self.query_all_devices().await;
            let total_sessions: usize = targets.iter().map(|t| t.active_sessions).sum();
            self.emit_telemetry(
                TelemetryEvent::new("list_targets", TelemetryOutcome::Ok, duration_ms(started))
                    .with_session_count(Some(total_sessions)),
            );
            Ok(targets)
        })
    }

    fn open_session<'a>(
        &'a self,
        target: TargetRef,
        caller: TaskIdentity,
        session_label: String,
    ) -> ClientFuture<'a, Result<OpenedSession, ClientError>> {
        Box::pin(async move {
            self.open_session_with_token(target, caller, session_label, None)
                .await
        })
    }

    fn close_session<'a>(
        &'a self,
        target: TargetRef,
        session_id: String,
        recovery_digest: String,
        keep_tabs: bool,
    ) -> ClientFuture<'a, Result<CleanupReport, ClientError>> {
        Box::pin(async move {
            let started = Instant::now();
            let device_id = target.device.clone();
            let channel = target.browser;

            let res = async {
                let entry = self.lookup_device(&target.device)?;
                if entry.config.sleeping {
                    return Err(ClientError::Refused(Refusal::DeviceSleeping {
                        device: entry.config.device_id.clone(),
                    }));
                }
                let req = Request::CloseSession {
                    target: target.clone(),
                    session_id: session_id.clone(),
                    recovery_digest,
                    keep_tabs,
                };
                let reply = self.forward_to_device(&entry, &req, Gate::Enforce).await;
                let report = decode_close_reply(reply)?;
                if report.surviving_tabs == 0 {
                    self.sessions.forget(&target, &session_id);
                }
                Ok(report)
            }
            .await;

            let tab_count = match &res {
                Ok(report) => Some(report.closed_tabs),
                Err(ClientError::Refused(Refusal::CleanupUnconfirmed { surviving_tabs })) => {
                    Some(*surviving_tabs)
                }
                Err(_) => None,
            };
            let remaining_sessions = if res.is_ok() {
                Some(self.tracked_session_count(&target).await)
            } else {
                None
            };
            self.emit_telemetry(build_outcome_event(
                "close_session",
                Some(&device_id),
                Some(channel),
                &res,
                started,
                tab_count,
                remaining_sessions,
            ));
            res
        })
    }

    fn revoke<'a>(
        &'a self,
        target: TargetRef,
        reason: String,
    ) -> ClientFuture<'a, Result<RevokeReport, ClientError>> {
        Box::pin(async move { self.revoke_for_peer(target, reason, None).await })
    }

    fn attach_owner_tab<'a>(
        &'a self,
        request: OwnerTabRequest,
        caller: TaskIdentity,
    ) -> ClientFuture<'a, Result<OwnerTabLease, ClientError>> {
        Box::pin(async move {
            self.attach_owner_tab_with_token(request, caller, None)
                .await
        })
    }

    fn detach_owner_tab<'a>(
        &'a self,
        target: TargetRef,
        caller: TaskIdentity,
        lease_id: String,
        recovery_digest: String,
        reason: String,
    ) -> ClientFuture<'a, Result<OwnerTabDetachedReport, ClientError>> {
        Box::pin(async move {
            self.detach_owner_tab_for_peer(target, caller, lease_id, recovery_digest, reason, None)
                .await
        })
    }

    fn owner_tab_audit<'a>(
        &'a self,
        target: TargetRef,
        caller: TaskIdentity,
        limit: Option<u32>,
    ) -> ClientFuture<'a, Result<Vec<OwnerTabAuditEntry>, ClientError>> {
        Box::pin(async move {
            self.owner_tab_audit_for_peer(target, caller, limit, None)
                .await
        })
    }

    fn session_login<'a>(
        &'a self,
        request: AuthorizedLoginRequest,
        caller: TaskIdentity,
    ) -> ClientFuture<'a, Result<AuthorizedLoginReport, ClientError>> {
        Box::pin(async move { self.session_login_with_token(request, caller, None).await })
    }
}

async fn query_single_device(
    entry: RegisteredDevice,
    permits: Arc<Semaphore>,
    health: DeviceHealthTracker,
    filter: Option<TargetRef>,
) -> Vec<TargetStatus> {
    let offline =
        |diagnostic| offline_targets_for_device(&entry.config, filter.as_ref(), diagnostic);
    if entry.config.sleeping {
        return offline(OfflineDiagnostic::DeviceSleeping);
    }
    if let Err(open) = health.check(&entry.config.device_id) {
        return offline(open.diagnostic);
    }
    let Ok(_permit) = permits.acquire_owned().await else {
        return offline(OfflineDiagnostic::TunnelUnreachable);
    };
    let admission = match health.admit(&entry.config.device_id) {
        Ok(admission) => admission,
        Err(open) => return offline(open.diagnostic),
    };

    let req = match &filter {
        Some(t) => Request::Status {
            target: Some(t.clone()),
        },
        None => Request::ListTargets,
    };

    match entry.exchange(admission, &req).await {
        Ok(Reply::Status { mut targets, .. }) => {
            for status in &mut targets {
                status.target.device.clone_from(&entry.config.device_id);
            }
            if let Some(expected) = &filter {
                targets.retain(|s| &s.target == expected);
            }
            targets
        }
        Ok(Reply::Refused(refusal)) => offline(
            OfflineDiagnostic::from_refusal(&refusal)
                .unwrap_or(OfflineDiagnostic::TunnelUnreachable),
        ),
        Ok(_) => offline(OfflineDiagnostic::TunnelUnreachable),
        Err(err) => offline(err.offline_diagnostic(entry.config.intermittent)),
    }
}

fn offline_targets_for_device(
    config: &FleetDeviceConfig,
    filter: Option<&TargetRef>,
    diagnostic: OfflineDiagnostic,
) -> Vec<TargetStatus> {
    if let Some(target) = filter {
        return vec![TargetStatus {
            target: target.clone(),
            ready: false,
            active_sessions: 0,
            owner_review_groups: 0,
            state: diagnostic.as_str().to_owned(),
        }];
    }
    if !config.declared_targets.is_empty() {
        return config
            .declared_targets
            .iter()
            .map(|dt| TargetStatus {
                target: TargetRef {
                    device: config.device_id.clone(),
                    browser: dt.browser,
                    profile: dt.profile.clone(),
                },
                ready: false,
                active_sessions: 0,
                owner_review_groups: 0,
                state: diagnostic.as_str().to_owned(),
            })
            .collect();
    }
    vec![TargetStatus {
        target: TargetRef {
            device: config.device_id.clone(),
            browser: BrowserChannel::ChromeBeta,
            profile: "Default".to_owned(),
        },
        ready: false,
        active_sessions: 0,
        owner_review_groups: 0,
        state: diagnostic.as_str().to_owned(),
    }]
}

fn sort_targets(targets: &mut [TargetStatus]) {
    targets.sort_by(|a, b| {
        a.target
            .device
            .cmp(&b.target.device)
            .then_with(|| {
                browser_sort_rank(a.target.browser).cmp(&browser_sort_rank(b.target.browser))
            })
            .then_with(|| a.target.profile.cmp(&b.target.profile))
    });
}

const fn browser_sort_rank(channel: BrowserChannel) -> u8 {
    match channel {
        BrowserChannel::ChromeBeta => 0,
        BrowserChannel::Chrome => 1,
        BrowserChannel::ChromeDev => 2,
        BrowserChannel::ChromeCanary => 3,
        BrowserChannel::ChromeForTesting => 4,
        BrowserChannel::Chromium => 5,
        BrowserChannel::Edge => 6,
        BrowserChannel::Brave => 7,
    }
}

fn client_error_to_reply(err: ClientError) -> Reply {
    match err {
        ClientError::Refused(refusal) => Reply::Refused(refusal),
        ClientError::Timeout => Reply::Refused(Refusal::Timeout { timeout_ms: 20_000 }),
        ClientError::Transport(t_err) => Reply::Refused(t_err.to_refusal("router", false)),
        ClientError::Closed => Reply::Refused(Refusal::BrowserUnavailable {
            reason: "router_closed".to_owned(),
        }),
        ClientError::UnexpectedReply(kind) => Reply::Refused(Refusal::BrowserUnavailable {
            reason: format!("unexpected_reply:{kind}"),
        }),
    }
}

/// Private `AF_UNIX` server exposing a [`HubRouter`] over framed newline-delimited JSON.
///
/// Binds strictly to a validated private `0600` Unix domain socket (zero TCP ports).
#[cfg(unix)]
pub struct HubRouterServer {
    socket_path: PathBuf,
    listener: tokio::net::UnixListener,
    router: Arc<HubRouter>,
    max_connections: usize,
    trusted_peer_device: Option<String>,
}

/// Running handle for a background [`HubRouterServer`] task.
#[cfg(unix)]
pub struct RouterServerHandle {
    socket_path: PathBuf,
    shutdown: Option<tokio::sync::oneshot::Sender<()>>,
    join: tokio::task::JoinHandle<()>,
}

#[cfg(unix)]
impl RouterServerHandle {
    /// Return the bound Unix domain socket path.
    #[must_use]
    pub fn socket_path(&self) -> &std::path::Path {
        &self.socket_path
    }

    /// Gracefully shut down the router listener and remove the socket file.
    pub async fn shutdown(mut self) {
        if let Some(tx) = self.shutdown.take() {
            let _ = tx.send(());
        }
        let _ = self.join.await;
        // Keeps the socket of another router that has taken over the path in the meantime.
        if let Ok(socket) = oxi_browser_use_transport::ValidatedSocketPath::new(self.socket_path) {
            let _ = oxi_browser_use_transport::remove_stale_unix_socket(&socket);
        }
    }
}

#[cfg(unix)]
impl HubRouterServer {
    /// Bind a private (`0600`) `AF_UNIX` socket for `router`.
    pub fn bind(socket_path: PathBuf, router: Arc<HubRouter>) -> Result<Self, ClientError> {
        let validated = oxi_browser_use_transport::ValidatedSocketPath::new(socket_path)?;
        let listener = oxi_browser_use_transport::bind_private_unix_listener(&validated)?;
        Ok(Self {
            socket_path: validated.as_path().to_path_buf(),
            listener,
            router,
            max_connections: DEFAULT_ROUTER_CONCURRENCY,
            trusted_peer_device: None,
        })
    }

    /// Override the maximum concurrent accepted Unix-socket connections.
    #[must_use]
    pub fn with_max_connections(mut self, max_connections: usize) -> Self {
        self.max_connections = max_connections.max(1);
        self
    }

    /// Bind this listener to a transport-authenticated peer device identifier.
    ///
    /// When set, any `OpenSession` request claiming a different `caller_device` with
    /// `scoped_ci_task == false` is denied unless it presents a valid secret matching
    /// [`CallerPolicy::owned_host_tokens`]. `Revoke` requests are also authorized against
    /// this peer identity fail-closed.
    pub fn with_trusted_peer_device(
        mut self,
        peer_device: impl Into<String>,
    ) -> Result<Self, ClientError> {
        let peer_device = peer_device.into();
        validate_device_id(&peer_device).map_err(|err| {
            ClientError::Refused(Refusal::InvalidConfiguration {
                detail: format!("invalid trusted_peer_device: {err}"),
            })
        })?;
        self.trusted_peer_device = Some(peer_device);
        Ok(self)
    }

    /// Return the transport-authenticated peer device identifier bound to this listener, if any.
    #[must_use]
    pub fn trusted_peer_device(&self) -> Option<&str> {
        self.trusted_peer_device.as_deref()
    }

    /// Return the bound Unix domain socket path.
    #[must_use]
    pub fn socket_path(&self) -> &std::path::Path {
        &self.socket_path
    }

    /// Spawn the accept loop onto the current Tokio runtime and return a shutdown handle.
    #[must_use]
    pub fn spawn(self) -> RouterServerHandle {
        let socket_path = self.socket_path.clone();
        let (tx, rx) = tokio::sync::oneshot::channel();
        let join = tokio::spawn(async move {
            let _ = self.serve(rx).await;
        });
        RouterServerHandle {
            socket_path,
            shutdown: Some(tx),
            join,
        }
    }

    /// Serve incoming framed [`Request`] streams until `shutdown` resolves.
    pub async fn serve(
        self,
        mut shutdown: tokio::sync::oneshot::Receiver<()>,
    ) -> Result<(), ClientError> {
        let conn_permits = Arc::new(Semaphore::new(self.max_connections));
        loop {
            tokio::select! {
                _ = &mut shutdown => {
                    break;
                }
                accepted = self.listener.accept() => {
                    let (stream, _) = accepted.map_err(TransportError::Io)?;
                    let Ok(permit) = conn_permits.clone().acquire_owned().await else {
                        break;
                    };
                    let router = self.router.clone();
                    let trusted_peer_device = self.trusted_peer_device.clone();
                    tokio::spawn(async move {
                        let _permit = permit;
                        handle_router_connection(stream, router, trusted_peer_device).await;
                    });
                }
            }
        }
        Ok(())
    }
}

#[cfg(unix)]
async fn handle_router_connection(
    stream: tokio::net::UnixStream,
    router: Arc<HubRouter>,
    trusted_peer_device: Option<String>,
) {
    use oxi_browser_use_transport::{
        CONTROL_PAYLOAD_LIMIT, CONTROL_REQUEST_LIMIT, read_json_line, write_json_line,
    };
    use tokio::io::BufReader;

    let (read_half, mut write_half) = stream.into_split();
    let mut reader = BufReader::new(read_half);
    loop {
        match read_json_line::<_, Request>(&mut reader, CONTROL_REQUEST_LIMIT).await {
            Ok(Some(req)) => {
                let reply = router
                    .handle_request_for_peer(req, trusted_peer_device.as_deref())
                    .await;
                if write_json_line(&mut write_half, &reply, CONTROL_PAYLOAD_LIMIT)
                    .await
                    .is_err()
                {
                    break;
                }
            }
            Ok(None) => break,
            Err(err) => {
                let refusal = Reply::Refused(Refusal::InvalidConfiguration {
                    detail: format!("invalid control frame: {err}"),
                });
                let _ = write_json_line(&mut write_half, &refusal, CONTROL_PAYLOAD_LIMIT).await;
                break;
            }
        }
    }
}

/// Verify that a [`Refusal`] reason maps to a stable telemetry refusal code helper re-export.
#[must_use]
pub const fn router_refusal_code(refusal: &Refusal) -> &'static str {
    refusal_code(refusal)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn caller_policy_enforces_owned_hosts_and_scoped_ci_grants() {
        let policy = CallerPolicy::new()
            .with_owned_hosts(vec!["hub".to_owned(), "workstation-a".to_owned()])
            .with_deny_hosts(vec!["blocked-host".to_owned()])
            .with_scoped_ci_grant(
                ScopedCiGrant::new("ci-burst-1", "task-e2e-42")
                    .with_token_secret(b"ci-task-token-alpha")
                    .with_allowed_targets(vec!["workstation-a".to_owned()])
                    .with_allowed_agents(vec!["ci-agent".to_owned()]),
            );
        policy.validate().expect("valid policy");

        let owned = TaskIdentity {
            caller_device: "hub".to_owned(),
            agent_id: "operator".to_owned(),
            task_id: "interactive-1".to_owned(),
            scoped_ci_task: false,
        };
        assert!(
            policy
                .authorize(&owned, "workstation-a", &[], &[], None)
                .is_ok()
        );

        let external = TaskIdentity {
            caller_device: "external-client".to_owned(),
            agent_id: "bot".to_owned(),
            task_id: "t-1".to_owned(),
            scoped_ci_task: false,
        };
        assert!(matches!(
            policy.authorize(&external, "workstation-a", &[], &[], None),
            Err(Refusal::UnauthorizedCaller { .. })
        ));

        let valid_ci = TaskIdentity {
            caller_device: "ci-burst-1".to_owned(),
            agent_id: "ci-agent".to_owned(),
            task_id: "task-e2e-42:ci-task-token-alpha".to_owned(),
            scoped_ci_task: true,
        };
        let sanitized = policy
            .authorize(&valid_ci, "workstation-a", &[], &[], None)
            .expect("valid scoped ci task");
        assert_eq!(sanitized.task_id, "task-e2e-42");

        let wrong_target_ci = policy.authorize(&valid_ci, "laptop-b", &[], &[], None);
        assert!(matches!(
            wrong_target_ci,
            Err(Refusal::UnauthorizedCaller { reason }) if reason == "ci_task_target_not_allowed"
        ));

        let wrong_token_ci = TaskIdentity {
            caller_device: "ci-burst-1".to_owned(),
            agent_id: "ci-agent".to_owned(),
            task_id: "task-e2e-42:wrong-token".to_owned(),
            scoped_ci_task: true,
        };
        assert!(matches!(
            policy.authorize(&wrong_token_ci, "workstation-a", &[], &[], None),
            Err(Refusal::UnauthorizedCaller { reason }) if reason == "ci_task_token_invalid"
        ));

        let untrusted_ci = TaskIdentity {
            caller_device: "ci-burst-1".to_owned(),
            agent_id: "ci-agent".to_owned(),
            task_id: "unlisted-ci-job".to_owned(),
            scoped_ci_task: true,
        };
        assert!(matches!(
            policy.authorize(&untrusted_ci, "workstation-a", &[], &[], None),
            Err(Refusal::UnauthorizedCaller { reason }) if reason == "untrusted_ci_task"
        ));
    }

    #[test]
    fn router_config_parses_declarative_toml() {
        let raw = r#"
max_concurrency = 16

[fleet]
local_device = "hub"
default_allowed_callers = ["hub", "ci-burst-1"]

[[fleet.devices]]
device_id = "spoke-a"
intermittent = false
[fleet.devices.transport]
kind = "local_unix"
socket_path = "/tmp/obu-spoke-a.sock"

[caller_policy]
owned_hosts = ["hub"]

[[caller_policy.scoped_ci_grants]]
caller_device = "ci-burst-1"
task_id = "ci-task-1"
allowed_target_devices = ["spoke-a"]
"#;
        let cfg = RouterConfig::from_toml_str(raw).expect("parse router config");
        assert_eq!(cfg.max_concurrency, 16);
        assert_eq!(cfg.fleet.devices.len(), 1);
        assert_eq!(cfg.caller_policy.scoped_ci_grants.len(), 1);
        assert!(cfg.caller_policy.allow_unauthenticated_revoke);
        assert!(cfg.caller_policy.owned_host_tokens.is_empty());
    }

    #[test]
    fn non_ci_token_stripping_owned_host_tokens_and_peer_binding() {
        let host_secret = b"synthetic-owned-host-credential";
        let policy = CallerPolicy::new()
            .with_owned_hosts(vec!["hub".to_owned(), "spoke-a".to_owned()])
            .with_owned_host_token_secret("spoke-a", host_secret)
            .with_revoke_policy(false);
        policy.validate().expect("valid hardened policy");

        // Non-CI callers without per-host tokens still have any :suffix stripped.
        let hub_with_suffix = TaskIdentity {
            caller_device: "hub".to_owned(),
            agent_id: "operator".to_owned(),
            task_id: "interactive-9:accidental-suffix".to_owned(),
            scoped_ci_task: false,
        };
        let sanitized_hub = policy
            .authorize_for_peer(&hub_with_suffix, "spoke-b", &[], &[], None, Some("hub"))
            .expect("matching trusted peer authorized");
        assert_eq!(sanitized_hub.task_id, "interactive-9");
        assert!(!sanitized_hub.scoped_ci_task);

        // Empty base task_id with only :suffix is refused fail-closed.
        let empty_base = TaskIdentity {
            caller_device: "hub".to_owned(),
            agent_id: "operator".to_owned(),
            task_id: ":only-suffix".to_owned(),
            scoped_ci_task: false,
        };
        assert!(matches!(
            policy.authorize(&empty_base, "spoke-b", &[], &[], None),
            Err(Refusal::UnauthorizedCaller { reason }) if reason == "incomplete_task_identity"
        ));

        // Untrusted CI peer cannot spoof owned host "hub" when trusted_peer_device differs.
        let spoofed_hub = TaskIdentity {
            caller_device: "hub".to_owned(),
            agent_id: "operator".to_owned(),
            task_id: "interactive-1".to_owned(),
            scoped_ci_task: false,
        };
        assert!(matches!(
            policy.authorize_for_peer(&spoofed_hub, "spoke-b", &[], &[], None, Some("ci-burst-1")),
            Err(Refusal::UnauthorizedCaller { reason }) if reason == "owned_host_peer_mismatch"
        ));

        // Owned host with configured token requires matching secret on any transport.
        let spoke_missing_tok = TaskIdentity {
            caller_device: "spoke-a".to_owned(),
            agent_id: "agent".to_owned(),
            task_id: "relay-1".to_owned(),
            scoped_ci_task: false,
        };
        assert!(matches!(
            policy.authorize_for_peer(
                &spoke_missing_tok,
                "spoke-b",
                &[],
                &[],
                None,
                Some("ci-burst-1")
            ),
            Err(Refusal::UnauthorizedCaller { reason }) if reason == "owned_host_token_missing"
        ));

        let spoke_bad_tok = TaskIdentity {
            task_id: "relay-1:wrong-value".to_owned(),
            ..spoke_missing_tok.clone()
        };
        assert!(matches!(
            policy.authorize_for_peer(
                &spoke_bad_tok,
                "spoke-b",
                &[],
                &[],
                None,
                Some("ci-burst-1")
            ),
            Err(Refusal::UnauthorizedCaller { reason }) if reason == "owned_host_token_invalid"
        ));

        let spoke_good_tok = TaskIdentity {
            task_id: "relay-1:synthetic-owned-host-credential".to_owned(),
            ..spoke_missing_tok
        };
        let sanitized_spoke = policy
            .authorize_for_peer(
                &spoke_good_tok,
                "spoke-b",
                &[],
                &[],
                None,
                Some("ci-burst-1"),
            )
            .expect("valid owned-host token authorized across peer");
        assert_eq!(sanitized_spoke.task_id, "relay-1");

        // Revoke policy enforces allow_unauthenticated_revoke and peer / caller checks.
        assert!(matches!(
            policy.authorize_revoke(None, "spoke-b", &[], &[], None, None),
            Err(Refusal::UnauthorizedCaller { reason }) if reason == "unauthenticated_revoke_denied"
        ));
        assert!(matches!(
            policy.authorize_revoke(None, "spoke-b", &[], &[], None, Some("ci-burst-1")),
            Err(Refusal::UnauthorizedCaller { reason }) if reason == "caller_host_not_owned"
        ));
        assert!(
            policy
                .authorize_revoke(None, "spoke-b", &[], &[], None, Some("hub"))
                .is_ok()
        );
        assert!(matches!(
            policy.authorize_revoke(None, "spoke-b", &[], &[], None, Some("spoke-a")),
            Err(Refusal::UnauthorizedCaller { reason }) if reason == "owned_host_token_missing"
        ));
        assert!(
            policy
                .authorize_revoke(Some(&spoke_good_tok), "spoke-b", &[], &[], None, None)
                .is_ok()
        );
        let ci_caller = TaskIdentity {
            caller_device: "ci-burst-1".to_owned(),
            agent_id: "ci-agent".to_owned(),
            task_id: "ci-job".to_owned(),
            scoped_ci_task: true,
        };
        assert!(matches!(
            policy.authorize_revoke(Some(&ci_caller), "spoke-b", &[], &[], None, None),
            Err(Refusal::UnauthorizedCaller { reason }) if reason == "ci_task_revoke_denied"
        ));
    }

    #[test]
    fn caller_policy_toml_supports_owned_host_tokens_and_revoke_policy() {
        let digest = recovery_digest_hex(b"synthetic-toml-token");
        let raw = format!(
            r#"
owned_hosts = ["hub", "spoke-a"]
allow_unauthenticated_revoke = false

[owned_host_tokens]
spoke-a = "{digest}"
"#
        );
        let parsed = CallerPolicy::from_toml_str(&raw).expect("parse hardened policy");
        assert!(!parsed.allow_unauthenticated_revoke);
        assert_eq!(parsed.owned_host_tokens.get("spoke-a"), Some(&digest));

        let invalid_digest = r#"
owned_hosts = ["spoke-a"]
[owned_host_tokens]
spoke-a = "not-64-hex"
"#;
        assert!(CallerPolicy::from_toml_str(invalid_digest).is_err());
    }

    #[test]
    fn caller_policy_gates_task_scoped_owner_tabs_fail_closed() {
        let base_policy = CallerPolicy::new()
            .with_owned_hosts(vec!["hub".to_owned(), "workstation-a".to_owned()])
            .with_scoped_ci_grant(
                ScopedCiGrant::new("ci-burst-1", "task-no-owner-tabs")
                    .with_allowed_targets(vec!["workstation-a".to_owned()]),
            )
            .with_scoped_ci_grant(
                ScopedCiGrant::new("ci-burst-1", "task-with-owner-tabs")
                    .with_allowed_targets(vec!["workstation-a".to_owned()])
                    .with_allow_task_scoped_owner_tabs(true),
            );
        base_policy.validate().expect("valid policy");

        let hub_caller = TaskIdentity {
            caller_device: "hub".to_owned(),
            agent_id: "lead".to_owned(),
            task_id: "t-1".to_owned(),
            scoped_ci_task: false,
        };
        let ws_caller = TaskIdentity {
            caller_device: "workstation-a".to_owned(),
            ..hub_caller.clone()
        };

        // Owned hosts are denied owner-tab borrowing by default.
        assert!(matches!(
            base_policy.authorize_owner_tab_for_peer(
                &hub_caller,
                "workstation-a",
                &[],
                &[],
                None,
                None
            ),
            Err(Refusal::UnauthorizedCaller { reason }) if reason == "owner_tab_access_not_granted"
        ));

        // Scoped per-host allowlist grants only the listed owned host.
        let scoped_host_policy = base_policy
            .clone()
            .with_owner_tab_allowed_hosts(vec!["hub".to_owned()]);
        assert!(
            scoped_host_policy
                .authorize_owner_tab_for_peer(&hub_caller, "workstation-a", &[], &[], None, None)
                .is_ok()
        );
        assert!(matches!(
            scoped_host_policy.authorize_owner_tab_for_peer(
                &ws_caller,
                "workstation-a",
                &[],
                &[],
                None,
                None
            ),
            Err(Refusal::UnauthorizedCaller { reason }) if reason == "owner_tab_access_not_granted"
        ));

        // Global owned-host flag still NEVER grants CI tasks without an explicit CI grant flag.
        let global_owned = base_policy.with_allow_task_scoped_owner_tabs(true);
        assert!(
            global_owned
                .authorize_owner_tab_for_peer(&ws_caller, "workstation-a", &[], &[], None, None)
                .is_ok()
        );
        let ci_denied = TaskIdentity {
            caller_device: "ci-burst-1".to_owned(),
            agent_id: "ci".to_owned(),
            task_id: "task-no-owner-tabs".to_owned(),
            scoped_ci_task: true,
        };
        assert!(matches!(
            global_owned.authorize_owner_tab_for_peer(
                &ci_denied,
                "workstation-a",
                &[],
                &[],
                None,
                None
            ),
            Err(Refusal::UnauthorizedCaller { reason })
                if reason == "ci_task_owner_tab_access_not_granted"
        ));
        let ci_allowed = TaskIdentity {
            task_id: "task-with-owner-tabs".to_owned(),
            ..ci_denied
        };
        assert!(
            global_owned
                .authorize_owner_tab_for_peer(&ci_allowed, "workstation-a", &[], &[], None, None)
                .is_ok()
        );
    }
}
