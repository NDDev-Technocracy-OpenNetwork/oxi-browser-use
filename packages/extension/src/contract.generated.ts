// biome-ignore-all format: generated file
// Generated from crates/oxi-browser-use-contract. Regenerate with:
//   cargo run -p oxi-browser-use-tools -- ts-bindings --out packages/extension/src/contract.generated.ts

export const PROTOCOL_VERSION = 1;
export const MAX_SESSIONS_PER_PROFILE = 8;
export const MAX_TABS_PER_SESSION = 32;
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
timeout_ms: number, };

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
reason: string, };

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
drained_sessions: number, } | { "type": "refused" } & Refusal;
