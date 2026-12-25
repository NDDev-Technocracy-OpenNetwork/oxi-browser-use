// biome-ignore-all format: generated file
// Generated from crates/oxi-browser-use-contract. Regenerate with:
//   cargo run -p oxi-browser-use-tools -- ts-bindings --target executor --out packages/executor/src/contract.generated.ts

export const PROTOCOL_VERSION = 1;
export const EXECUTOR_PROTOCOL_VERSION = 1;
export const MAX_UNIX_SOCKET_PATH_BYTES = 100;
export const MAX_CDP_WS_MESSAGE_BYTES = 33554432;
export const MAX_NDJSON_LINE_BYTES = 4194304;
export const DEFAULT_MAX_OUTPUT_CHARS = 10000;
export const DEFAULT_EXECUTION_TIMEOUT_MS = 30000;

export const PURPOSE_SECRET_MARKERS = [
  "bearer ",
  "authorization:",
  "password=",
  "password:",
  "cookie=",
  "cookie:",
  "-----begin ",
  "api_key=",
] as const;

export const PURPOSE_SECRET_PREFIXES = [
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
] as const;

export type BrowserChannel = "chrome-beta" | "chrome" | "chrome-dev" | "chrome-canary" | "chrome-for-testing" | "chromium" | "edge" | "brave";

export type TelemetryMode = "off" | "standard" | "full";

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

export type ExecutionStepStatus = "ok" | "error" | "aborted";

export type ExecutionStepRecord = {
/**
 * Helper or step name.
 */
name: string,
/**
 * Offset in milliseconds from execution start.
 */
startedOffsetMs: number,
/**
 * Step duration in milliseconds.
 */
durationMs: number,
/**
 * Step outcome.
 */
status: ExecutionStepStatus,
/**
 * Scrubbed error message when `status` is not `ok`.
 */
error?: string, };

export type ExecutionRequestMessage = {
/**
 * Caller-assigned execution correlation identifier.
 */
id: string,
/**
 * JavaScript/TypeScript snippet body executed in the session scope.
 */
code: string,
/**
 * Optional per-execution timeout override in milliseconds.
 */
timeout_ms?: number, };

export type ExecutionAbortMessage = {
/**
 * Execution identifier to abort.
 */
abort: string, };

export type ExecutionShutdownMessage = {
/**
 * Always `true` on the wire.
 */
shutdown: true, };

export type ExecutorControlMessage = ExecutionRequestMessage | ExecutionAbortMessage | ExecutionShutdownMessage;

export type ExecutionErrorDetail = {
/**
 * Error constructor or category name.
 */
name: string,
/**
 * Scrubbed error message.
 */
message: string,
/**
 * Optional bounded and scrubbed stack excerpt.
 */
stack?: string, };

export type ExecutionResponse = {
/**
 * Correlation identifier matching [`ExecutionRequestMessage::id`], or `"unknown"` on framing errors.
 */
id: string,
/**
 * Whether execution succeeded without error or abort.
 */
ok: boolean,
/**
 * Scrubbed, bounded output including folded console logs and warnings.
 */
output: string,
/**
 * Whether any section of `output` was truncated to fit the output character budget.
 */
truncated: boolean,
/**
 * Whether execution was aborted or timed out.
 */
aborted: boolean,
/**
 * Whether execution hit its timeout budget.
 */
timed_out: boolean,
/**
 * Elapsed wall-clock execution duration in milliseconds.
 */
duration_ms: number,
/**
 * Ordered step timing records collected during execution.
 */
steps: readonly ExecutionStepRecord[],
/**
 * Scrubbed error details when `ok` is `false`.
 */
error?: ExecutionErrorDetail, };

export type ExecutorReadyMessage = {
/**
 * Always `true`.
 */
ready: true,
/**
 * Active [`EXECUTOR_PROTOCOL_VERSION`].
 */
protocol_version: number, };
