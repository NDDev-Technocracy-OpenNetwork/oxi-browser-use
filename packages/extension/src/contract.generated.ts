// biome-ignore-all format: generated file
// Generated from crates/oxi-browser-use-contract. Regenerate with:
//   cargo run -p oxi-browser-use-tools -- ts-bindings --out packages/extension/src/contract.generated.ts

export const PROTOCOL_VERSION = 1;
export const MAX_SESSIONS_PER_PROFILE = 8;
export const MAX_TABS_PER_SESSION = 32;
export const MAX_OWNER_TAB_PURPOSE_CHARS = 120;
export const DEFAULT_OWNER_TAB_LEASE_TTL_SECS = 300;
export const MAX_OWNER_TAB_LEASE_TTL_SECS = 900;
export const MAX_OWNER_TAB_AUDIT_ENTRIES = 256;
export const NATIVE_HOST_NAME = "ai.nddev.oxi.browser_use";

export type BrowserChannel = "chrome-beta" | "chrome" | "chrome-dev" | "chrome-canary" | "chrome-for-testing" | "chromium" | "edge" | "brave";

export type TargetRef = {
/**
 * Logical device identifier (e.g. `local` or fleet device ID).
 */
device: string,
/**
 * Browser channel on the target device.
 */
browser: BrowserChannel,
/**
 * Profile directory key (e.g. `Default`, `Profile 1`).
 */
profile: string, };

export type TaskIdentity = {
/**
 * Logical host where the calling agent runs.
 */
caller_device: string,
/**
 * Agent or harness identifier (opaque, non-secret).
 */
agent_id: string,
/**
 * Explicit task or dispatch identifier authorizing the call.
 */
task_id: string,
/**
 * Whether the caller runs in a scoped burst/CI task context.
 */
scoped_ci_task: boolean, };

export type TelemetryMode = "off" | "standard" | "full";

export type RetentionPolicy = {
/**
 * Maximum retention age in hours before automatic pruning.
 */
max_age_hours: number,
/**
 * Maximum total disk budget in bytes across local diagnostic files.
 */
max_bytes: number, };

export type Settings = {
/**
 * Command timeout in milliseconds for single CDP operations.
 */
command_timeout_ms: number,
/**
 * Idle session timeout in milliseconds before verified tab cleanup.
 */
idle_timeout_ms: number,
/**
 * Active telemetry and local diagnostic mode.
 */
telemetry_mode: TelemetryMode,
/**
 * Retention bounds for local `full`-mode diagnostic artifacts.
 */
retention: RetentionPolicy,
/**
 * Protected domains blocked from agent inspection, automation, and recording.
 */
protected_domains: Array<string>, };

export type Refusal = { "code": "device_sleeping",
/**
 * Offline device identifier.
 */
device: string, } | { "code": "unauthorized_caller",
/**
 * Safe machine-readable denial reason.
 */
reason: string, } | { "code": "browser_unavailable",
/**
 * Safe diagnostic summary.
 */
reason: string, } | { "code": "protected_domain" } | { "code": "cookie_policy_blocked",
/**
 * Rejected CDP method name.
 */
method: string, } | { "code": "cleanup_unconfirmed",
/**
 * Count of verified agent-owned tabs still reported by the browser.
 */
surviving_tabs: number, } | { "code": "owner_review_required",
/**
 * Identifier of the preserved group.
 */
group_id: string, } | { "code": "policy_unreadable",
/**
 * Safe diagnostic path or permission detail.
 */
detail: string, } | { "code": "handoff_in_progress" } | { "code": "invalid_configuration",
/**
 * Validation failure summary.
 */
detail: string, } | { "code": "timeout",
/**
 * Configured timeout in milliseconds.
 */
timeout_ms: number, } | { "code": "target_not_found",
/**
 * Safe machine-readable reason without disclosing unrelated tabs.
 */
reason: string, };

export type OwnerTabRequest = {
/**
 * Explicit destination device, browser, and profile.
 */
target: TargetRef,
/**
 * Explicit task identifier authorizing the borrow.
 */
task_id: string,
/**
 * Agent or harness identifier (opaque, non-secret).
 */
agent_id: string,
/**
 * Exact allowed web origin (`scheme://host[:port]`) to match.
 */
allowed_origin: string,
/**
 * Optional URL path or origin-scoped URL prefix constraint within `allowed_origin`.
 */
url_prefix: string | null,
/**
 * Optional specific browser tab identifier to match within `allowed_origin`.
 */
tab_id: number | null,
/**
 * Bounded non-secret human-readable purpose (at most 120 characters).
 */
purpose: string,
/**
 * Requested lease duration in seconds (default 300, capped at 900).
 */
lease_ttl_secs: number, };

export type OwnerTabLease = {
/**
 * Unique lease identifier.
 */
lease_id: string,
/**
 * Session identifier usable with session CDP/detach flows.
 */
session_id: string,
/**
 * SHA-256 hex digest proving lease ownership (never raw secret).
 */
recovery_digest: string,
/**
 * Matched browser tab identifier (`owner_borrowed`, never closed).
 */
tab_id: number,
/**
 * Canonical allowed web origin enforced for the lifetime of this lease.
 */
allowed_origin: string,
/**
 * Optional URL prefix enforced on match.
 */
url_prefix: string | null,
/**
 * Bounded non-secret purpose recorded in audit metadata and shown in extension UI.
 */
purpose: string,
/**
 * Authorized task identifier.
 */
task_id: string,
/**
 * Authorized agent identifier.
 */
agent_id: string,
/**
 * Unix timestamp in milliseconds when access was granted.
 */
granted_at_unix_ms: number,
/**
 * Unix timestamp in milliseconds when the lease automatically detaches.
 */
expires_at_unix_ms: number, };

export type OwnerTabAuditEntry = {
/**
 * Unique lease identifier.
 */
lease_id: string,
/**
 * Authorized task identifier.
 */
task_id: string,
/**
 * Authorized agent identifier.
 */
agent_id: string,
/**
 * Canonical web origin (`scheme://host[:port]`) of the borrowed tab.
 */
origin: string,
/**
 * Bounded non-secret purpose string (at most 120 characters).
 */
purpose: string,
/**
 * Unix timestamp in milliseconds when access was granted.
 */
granted_at: number,
/**
 * Unix timestamp in milliseconds when `chrome.debugger` was detached, or `null` if active.
 */
detached_at: number | null,
/**
 * Safe machine-readable status or detach reason.
 */
reason: string, };

export type Request = { "type": "status",
/**
 * Optional target filter.
 */
target: TargetRef | null, } | { "type": "list_targets" } | { "type": "open_session",
/**
 * Explicit destination device, browser, and profile.
 */
target: TargetRef,
/**
 * Caller task authorization identity.
 */
caller: TaskIdentity,
/**
 * Logical session label displayed on the tab group.
 */
session_label: string, } | { "type": "close_session",
/**
 * Target where the session lives.
 */
target: TargetRef,
/**
 * Session identifier.
 */
session_id: string,
/**
 * SHA-256 digest of the session generation proving ownership.
 */
recovery_digest: string,
/**
 * Keep verified tabs open instead of closing them.
 */
keep_tabs: boolean, } | { "type": "revoke",
/**
 * Target device or profile scope.
 */
target: TargetRef,
/**
 * Human-readable audit reason (non-secret).
 */
reason: string, } | { "type": "attach_owner_tab",
/**
 * Narrow owner-tab match selector and bounded lease parameters.
 */
request: OwnerTabRequest,
/**
 * Caller task authorization identity.
 */
caller: TaskIdentity, } | { "type": "detach_owner_tab",
/**
 * Target where the borrowed lease lives.
 */
target: TargetRef,
/**
 * Caller task authorization identity.
 */
caller: TaskIdentity,
/**
 * Lease or session identifier to detach.
 */
lease_id: string,
/**
 * SHA-256 digest proving lease ownership.
 */
recovery_digest: string,
/**
 * Non-secret reason for detaching.
 */
reason: string, } | { "type": "owner_tab_audit",
/**
 * Target device, browser, and profile to inspect.
 */
target: TargetRef,
/**
 * Caller task authorization identity.
 */
caller: TaskIdentity,
/**
 * Optional maximum number of recent entries to return.
 */
limit: number | null, };

export type TargetStatus = {
/**
 * Target identifier.
 */
target: TargetRef,
/**
 * Whether the profile extension is currently connected and enabled.
 */
ready: boolean,
/**
 * Active agent-owned sessions on this profile.
 */
active_sessions: number,
/**
 * Unverified groups preserved for owner review.
 */
owner_review_groups: number,
/**
 * Safe diagnostic status code (`ready`, `device_sleeping`, `browser_closed`, etc.).
 */
state: string, };

export type CleanupReport = {
/**
 * Session identifier closed or reconciled.
 */
session_id: string,
/**
 * Number of verified agent-owned tabs cleanly closed.
 */
closed_tabs: number,
/**
 * Number of surviving verified tabs (must be `0` for confirmed cleanup).
 */
surviving_tabs: number,
/**
 * Number of user-owned or unverified tabs explicitly preserved untouched.
 */
preserved_tabs: number, };

export type DiagnosticFinding = {
/**
 * Stable finding code (e.g. `policy_unreadable`, `native_host_missing`).
 */
code: string,
/**
 * Severity (`ok`, `warn`, `error`).
 */
severity: string,
/**
 * Concise remediation hint.
 */
summary: string, };

export type DoctorReport = {
/**
 * Protocol version reported by this binary.
 */
protocol_version: number,
/**
 * Active telemetry mode.
 */
telemetry_mode: TelemetryMode,
/**
 * Structured findings.
 */
findings: Array<DiagnosticFinding>, };

export type Reply = { "type": "status",
/**
 * Protocol version.
 */
protocol_version: number,
/**
 * Target statuses visible to the caller.
 */
targets: Array<TargetStatus>, } | { "type": "session_opened",
/**
 * Unique session identifier.
 */
session_id: string,
/**
 * SHA-256 hex digest of the session generation for verified reclaim/cleanup.
 */
recovery_digest: string, } | { "type": "session_closed" } & CleanupReport | { "type": "revoked",
/**
 * Number of drained sessions.
 */
drained_sessions: number, } | { "type": "owner_tab_attached" } & OwnerTabLease | { "type": "owner_tab_detached",
/**
 * Lease identifier that was detached.
 */
lease_id: string,
/**
 * Session identifier that ended.
 */
session_id: string,
/**
 * Borrowed tab identifier whose debugger was detached.
 */
tab_id: number,
/**
 * Whether the owner's tab remained open.
 */
tab_preserved: boolean,
/**
 * Safe detach reason recorded in the audit trail.
 */
reason: string, } | { "type": "owner_tab_audit",
/**
 * Metadata-only audit entries, newest first.
 */
entries: Array<OwnerTabAuditEntry>, } | { "type": "refused" } & Refusal;
