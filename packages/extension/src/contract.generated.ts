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
export const DEFAULT_LOGIN_TIMEOUT_MS = 15000;
export const MIN_LOGIN_TIMEOUT_MS = 1000;
export const MAX_LOGIN_TIMEOUT_MS = 60000;
export const MAX_ACCOUNT_HINT_CHARS = 128;
export const MAX_ALLOWED_AUTH_ORIGINS = 4;
export const MAX_ROUTINE_CONSENT_GRANTS = 4;
export const MAX_ROUTINE_CONSENT_LABEL_CHARS = 64;
export const MAX_ROUTINE_CONSENT_PROMPT_CHARS = 120;
export const NATIVE_HOST_NAME = "ai.nddev.oxi.browser_use";
export const MAX_UNIX_SOCKET_PATH_BYTES = 100;
export const MAX_CDP_WS_MESSAGE_BYTES = 33554432;
export const NATIVE_FROM_EXTENSION_LIMIT = 33554432;
export const NATIVE_PART_BYTES = 512000;

export const VERIFIED_CCTLD_REGISTRIES = [
  "ac.cn",
  "ac.id",
  "ac.il",
  "ac.in",
  "ac.jp",
  "ac.kr",
  "ac.nz",
  "ac.th",
  "ac.uk",
  "ac.za",
  "ad.jp",
  "asn.au",
  "co.id",
  "co.il",
  "co.in",
  "co.jp",
  "co.kr",
  "co.nz",
  "co.th",
  "co.uk",
  "co.za",
  "com.ar",
  "com.au",
  "com.br",
  "com.cn",
  "com.co",
  "com.eg",
  "com.hk",
  "com.kz",
  "com.mx",
  "com.my",
  "com.ng",
  "com.pe",
  "com.ph",
  "com.pk",
  "com.pl",
  "com.sa",
  "com.sg",
  "com.tr",
  "com.tw",
  "com.ua",
  "com.vn",
  "ed.jp",
  "edu.ar",
  "edu.au",
  "edu.br",
  "edu.cn",
  "edu.co",
  "edu.eg",
  "edu.hk",
  "edu.in",
  "edu.kz",
  "edu.mx",
  "edu.my",
  "edu.ng",
  "edu.pe",
  "edu.ph",
  "edu.pk",
  "edu.pl",
  "edu.sa",
  "edu.sg",
  "edu.tr",
  "edu.tw",
  "edu.ua",
  "edu.vn",
  "edu.za",
  "go.id",
  "go.jp",
  "go.kr",
  "go.th",
  "gob.ar",
  "gob.mx",
  "gob.pe",
  "gov.ar",
  "gov.au",
  "gov.br",
  "gov.cn",
  "gov.co",
  "gov.eg",
  "gov.hk",
  "gov.il",
  "gov.in",
  "gov.kz",
  "gov.my",
  "gov.ng",
  "gov.ph",
  "gov.pk",
  "gov.pl",
  "gov.sa",
  "gov.sg",
  "gov.tr",
  "gov.tw",
  "gov.ua",
  "gov.uk",
  "gov.vn",
  "gov.za",
  "govt.nz",
  "gr.jp",
  "id.au",
  "in.th",
  "lg.jp",
  "ltd.uk",
  "me.uk",
  "ne.jp",
  "ne.kr",
  "net.ar",
  "net.au",
  "net.br",
  "net.cn",
  "net.co",
  "net.eg",
  "net.hk",
  "net.il",
  "net.in",
  "net.kz",
  "net.mx",
  "net.my",
  "net.ng",
  "net.nz",
  "net.pe",
  "net.ph",
  "net.pk",
  "net.pl",
  "net.sa",
  "net.sg",
  "net.tr",
  "net.tw",
  "net.ua",
  "net.uk",
  "net.vn",
  "net.za",
  "nhs.uk",
  "or.id",
  "or.jp",
  "or.kr",
  "or.th",
  "org.ar",
  "org.au",
  "org.br",
  "org.cn",
  "org.co",
  "org.eg",
  "org.hk",
  "org.il",
  "org.in",
  "org.kz",
  "org.mx",
  "org.my",
  "org.ng",
  "org.nz",
  "org.pe",
  "org.ph",
  "org.pk",
  "org.pl",
  "org.sa",
  "org.sg",
  "org.tr",
  "org.tw",
  "org.ua",
  "org.uk",
  "org.vn",
  "org.za",
  "plc.uk",
  "police.uk",
  "web.id",
] as const;

export const SHARED_PUBLIC_SUFFIXES = [
  "amazonaws.com",
  "appspot.com",
  "azurewebsites.net",
  "blogspot.com",
  "cloudfront.net",
  "eu.org",
  "firebaseapp.com",
  "fly.dev",
  "github.io",
  "gitlab.io",
  "herokuapp.com",
  "netlify.app",
  "onrender.com",
  "pages.dev",
  "s3.amazonaws.com",
  "vercel.app",
  "web.app",
  "wordpress.com",
  "workers.dev",
] as const;

export const RESTRICTED_SCHEMES = [
  "chrome-extension:",
  "chrome:",
  "chrome-search:",
  "chrome-untrusted:",
  "devtools:",
  "edge:",
  "brave:",
  "view-source:",
  "javascript:",
] as const;

export const OWNER_TAB_RESTRICTED_SCHEMES = [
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
] as const;

export const BROWSER_INTERNAL_URL_PREFIXES = [
  "chrome://",
  "chrome-extension://",
  "chrome-search://",
  "chrome-untrusted://",
  "devtools://",
  "edge://",
  "brave://",
  "about:newtab",
] as const;

export const MATERIAL_CONSENT_TERMS = [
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
] as const;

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

export const BLOCKED_METHODS = [
  "Network.getAllCookies",
  "Network.clearBrowserCookies",
  "Network.clearBrowserCache",
  "Page.crash",
] as const;

export const ALLOWED_BROWSER_METHODS = [
  "Browser.getVersion",
  "Browser.getWindowForTarget",
] as const;

export const ALLOWED_STORAGE_METHODS = [
  "Storage.getStorageKey",
  "Storage.getStorageKeyForFrame",
  "Storage.getUsageAndQuota",
] as const;

export const ALLOWED_TARGET_METHODS = [
  "Target.getTargetInfo",
  "Target.setAutoAttach",
  "Target.attachToTarget",
  "Target.detachFromTarget",
] as const;

export const LEAVE_PAGE_METHODS = [
  "Page.navigate",
  "Page.stopLoading",
] as const;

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

export type RoutineConsentDecision = "allow" | "dismiss";

export type RoutineConsentGrant = {
/**
 * Exact canonical `http://` or `https://` origin (must equal `AuthorizedLoginRequest.allowed_origin`
 * or an explicit approved entry in `AuthorizedLoginRequest.allowed_auth_origins`).
 */
origin: string,
/**
 * Bounded non-secret scope tag (`1..=64` non-control chars, e.g. `workspace_session_confirm`).
 */
scope: string,
/**
 * Non-empty `1..=120` non-control chars that must appear in the visible prompt container.
 */
expected_prompt_text: string,
/**
 * Exact trimmed case-insensitive label of the single visible action button (`1..=64` chars).
 */
button_label: string,
/**
 * Explicit decision authorized for this routine prompt.
 */
decision: RoutineConsentDecision, };

export type AuthorizedLoginRequest = {
/**
 * Explicit destination device, browser, and profile.
 */
target: TargetRef,
/**
 * Owned isolated tab-group session identifier.
 */
session_id: string,
/**
 * SHA-256 hex recovery digest proving session ownership.
 */
recovery_digest: string,
/**
 * Exact canonical `http://` or `https://` origin permitted for the login flow.
 */
allowed_origin: string,
/**
 * Optional explicit canonical `http://` or `https://` intermediate auth origins (max 4, never wildcard).
 */
allowed_auth_origins?: Array<string>,
/**
 * Login entry URL sharing `allowed_origin` or an explicit `allowed_auth_origins` hop with no embedded credentials.
 */
login_url: string,
/**
 * Expected post-auth destination path (`/path...`) or full URL sharing `allowed_origin`.
 */
authenticated_url_prefix: string,
/**
 * Optional existing owned tab inside `session_id`; when omitted, opens a blind owned tab.
 */
tab_id: number | null,
/**
 * Optional non-secret username/email identifier for 2-step flows or mismatch detection.
 */
account_hint: string | null,
/**
 * Bounded non-secret human-readable purpose (`1..=120` chars).
 */
purpose: string,
/**
 * Optional explicit structured routine-consent grants (max 4 entries).
 */
allowed_routine_consents: Array<RoutineConsentGrant>,
/**
 * Workflow timeout in milliseconds (clamped to `1_000..=60_000`, default `15_000`).
 */
timeout_ms: number, };

export type AuthorizedLoginOutcome = "already_authenticated" | "authenticated" | "owner_handoff_required";

export type AuthorizedLoginHandoffReason = "wrong_origin" | "no_saved_credential" | "account_picker_required" | "user_presence_or_mfa_required" | "material_consent_required" | "login_rejected" | "login_timeout";

export type AuthorizedLoginCredentialSource = "resolver" | "native_autofill" | "none";

export type AuthorizedLoginReport = {
/**
 * Session identifier on which the login ran.
 */
session_id: string,
/**
 * Primary owned tab identifier used for the login workflow.
 */
tab_id: number,
/**
 * Terminal workflow outcome.
 */
outcome: AuthorizedLoginOutcome,
/**
 * Fail-closed handoff reason when `outcome` is [`AuthorizedLoginOutcome::OwnerHandoffRequired`].
 */
handoff_reason: AuthorizedLoginHandoffReason | null,
/**
 * Canonical settled origin (`scheme://host[:port]`) or empty string if restricted/blank.
 */
final_origin: string,
/**
 * Settled pathname only (max 128 chars; never query or fragment).
 */
final_path: string,
/**
 * Whether Chrome Password Manager native autofill submitted a login form.
 */
autofill_used: boolean,
/**
 * Whether an explicitly authorized routine consent prompt was accepted or dismissed.
 */
consent_accepted: boolean,
/**
 * Whether a child login popup tab was observed and recovered inside the owned session.
 */
recovered_popup: boolean,
/**
 * Elapsed wall-clock duration of the login workflow in milliseconds.
 */
elapsed_ms: number,
/**
 * Non-secret source of the credential used, when known.
 */
credential_source?: AuthorizedLoginCredentialSource | null,
/**
 * Non-secret opaque credential slug returned by a host-side resolver (`^[A-Za-z0-9._:-]{1,64}$`).
 */
credential_id?: string | null, };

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
limit: number | null, } | { "type": "session_login",
/**
 * Structured authorized login parameters and optional explicit routine consent grants.
 */
request: AuthorizedLoginRequest,
/**
 * Caller task authorization identity.
 */
caller: TaskIdentity, };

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
entries: Array<OwnerTabAuditEntry>, } | { "type": "session_login" } & AuthorizedLoginReport | { "type": "refused" } & Refusal;

export type JsonValue = number | string | boolean | Array<JsonValue> | { [key in string]: JsonValue } | null;

export type WireHello = {
/**
 * Wire protocol version implemented by the extension.
 */
protocol_version: number,
/**
 * Extension version.
 */
extension_version: string,
/**
 * Stable random identifier of this extension installation.
 */
install_id: string,
/**
 * Browser channel; both `chrome_beta` and `chrome-beta` spellings are accepted.
 */
browser_channel: string,
/**
 * Opaque profile key.
 */
profile_key: string,
/**
 * Optional capabilities.
 */
capabilities: Array<string>,
/**
 * Positively verified owned session IDs currently held in `storage.session`.
 *
 * `None` when omitted by a legacy extension; never treated as an authoritative empty set.
 */
active_session_ids?: Array<string> | null, };

export type WireTabInfo = {
/**
 * Chrome tab identifier.
 */
tab_id: number,
/**
 * CDP target identifier.
 */
target_id: string,
/**
 * Verified opener in this session, never authority to adopt a tab.
 */
opener_target_id?: string | null,
/**
 * Current URL.
 */
url: string,
/**
 * Current title.
 */
title: string, };

export type WireError = {
/**
 * Symbolic or numeric code.
 */
code: JsonValue,
/**
 * Safe message.
 */
message: string, };

export type WireTabEventKind = "created" | "updated" | "removed";

export type WireOwnerHandoffState = "granted" | "revoked" | "user_done";

export type WireUpdateState = "pending" | "ready";

export type WireExtensionCleanupReport = {
/**
 * Session the evidence belongs to.
 */
session_id: string,
/**
 * Raw generation stored in `storage.session`, when still known.
 */
generation: string | null,
/**
 * SHA-256 digest of the generation.
 */
reclaim_digest: string,
/**
 * Tabs closed by this operation.
 */
closed_tabs: Array<number>,
/**
 * Verified tabs still present in the live tab list.
 */
surviving_tabs: Array<number>,
/**
 * Groups without creation-time proof, preserved for the owner.
 */
owner_review_groups: Array<JsonValue>, };

export type WireExtensionMessage = { "type": "hello" } & WireHello | { "type": "session_opened",
/**
 * Session identifier.
 */
session_id: string,
/**
 * Chrome tab group, or -1 for a session that works on a tab shared by the owner.
 */
group_id?: number | null,
/**
 * Tabs created for the session.
 */
tabs: Array<WireTabInfo>,
/**
 * Failure, if the group could not be created.
 */
error?: WireError | null, } | { "type": "tab_event",
/**
 * Session identifier.
 */
session_id: string,
/**
 * Kind of change.
 */
event: WireTabEventKind,
/**
 * Affected tab.
 */
tab: WireTabInfo, } | { "type": "cdp_event",
/**
 * Session identifier.
 */
session_id: string,
/**
 * Source tab.
 */
tab_id: number,
/**
 * Flat child session (OOPIF or worker).
 */
cdp_session_id?: string | null,
/**
 * CDP event name.
 */
method: string,
/**
 * Event parameters.
 */
params: JsonValue, } | { "type": "cdp_response",
/**
 * Correlation identifier.
 */
id: number,
/**
 * Session identifier.
 */
session_id: string | null,
/**
 * Flat child session that the command addressed.
 */
cdp_session_id?: string | null,
/**
 * Result on success.
 */
result?: JsonValue | null,
/**
 * Error on failure.
 */
error?: WireError | null, } | { "type": "cleanup_report" } & WireExtensionCleanupReport | { "type": "handoff_state",
/**
 * Session identifier.
 */
session_id: string,
/**
 * Affected tab.
 */
tab_id: number,
/**
 * Decision.
 */
state: WireOwnerHandoffState, } | { "type": "update_status",
/**
 * Update state.
 */
state: WireUpdateState,
/**
 * Version being installed.
 */
version: string | null, } | { "type": "settings_update",
/**
 * New mode.
 */
telemetry_mode: TelemetryMode, } | { "type": "pong",
/**
 * Echoed timestamp.
 */
ts_ms: number, } | { "type": "owner_tab_attached",
/**
 * Lease identifier.
 */
lease_id: string,
/**
 * Session identifier.
 */
session_id: string,
/**
 * Single matched owner tab (`owner_borrowed`), never any unrelated tabs.
 */
tab?: WireTabInfo | null,
/**
 * Canonical allowed web origin enforced for the lease.
 */
allowed_origin: string,
/**
 * Grant timestamp in Unix ms.
 */
granted_at_unix_ms: number,
/**
 * Expiry timestamp in Unix ms.
 */
expires_at_unix_ms: number,
/**
 * Failure, if policy refused or zero tabs matched.
 */
error?: WireError | null, } | { "type": "owner_tab_detached",
/**
 * Lease identifier.
 */
lease_id: string,
/**
 * Session identifier.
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
 * Safe machine-readable detach reason.
 */
reason: string,
/**
 * Failure, if proof failed.
 */
error?: WireError | null, } | { "type": "owner_tab_audit_result",
/**
 * Correlation identifier.
 */
request_id: string,
/**
 * Bounded metadata-only audit entries, newest first.
 */
entries: Array<OwnerTabAuditEntry>, } | { "type": "session_login_result",
/**
 * Correlation identifier.
 */
request_id: string,
/**
 * Session identifier.
 */
session_id: string,
/**
 * Metadata-only login report on completion (including `owner_handoff_required`).
 */
report?: AuthorizedLoginReport | null,
/**
 * Failure if the login workflow was refused or could not run.
 */
error?: WireError | null, };

export type WireCloseReason = "normal" | "cancel" | "crash" | "idle" | "revoke";

export type WireLoginCredential = {
/**
 * Exact canonical `http://` or `https://` origin matched by the host-side resolver.
 */
matched_origin: string,
/**
 * Optional non-empty username or email identifier for the matched account.
 */
username?: string | null,
/**
 * Ephemeral password passed directly to isolated browser input insertion and zeroed on drop.
 */
password: string,
/**
 * Optional non-secret opaque credential slug (`^[A-Za-z0-9._:-]{1,64}$`).
 */
credential_id?: string | null, };

export type WireHostMessage = { "type": "hello_ack",
/**
 * Wire protocol version.
 */
protocol_version: number,
/**
 * Whether automation is enabled.
 */
enabled: boolean,
/**
 * Telemetry mode.
 */
telemetry_mode: TelemetryMode,
/**
 * Domains hidden from automation.
 */
protected_domains: Array<string>,
/**
 * Explicitly reconciled orphan session IDs that the extension may close.
 *
 * Omitted (`None`) when the connecting extension omitted `active_session_ids`.
 */
reconcile_orphan_sessions?: Array<string> | null, } | { "type": "session_open",
/**
 * Session identifier.
 */
session_id: string,
/**
 * Raw generation kept only in `storage.session`.
 */
generation: string,
/**
 * SHA-256 digest of the generation.
 */
reclaim_digest: string,
/**
 * `isolated_group` or `explicit_handoff`.
 */
ownership_mode: string,
/**
 * Group title.
 */
group_title: string,
/**
 * Group color.
 */
group_color: string, } | { "type": "cdp_command",
/**
 * Correlation identifier.
 */
id: number,
/**
 * Session identifier.
 */
session_id: string,
/**
 * Target tab, or `null` for session-level tab creation.
 */
tab_id: number | null,
/**
 * Flat child session.
 */
cdp_session_id?: string | null,
/**
 * CDP method.
 */
method: string,
/**
 * CDP parameters.
 */
params: JsonValue, } | { "type": "session_close",
/**
 * Session identifier.
 */
session_id: string,
/**
 * Raw generation.
 */
generation: string,
/**
 * SHA-256 digest of the generation.
 */
reclaim_digest: string,
/**
 * Reason.
 */
reason: WireCloseReason,
/**
 * Release tabs to the user instead of closing them.
 */
keep_tabs?: boolean, } | { "type": "reclaim_verify",
/**
 * Session identifier.
 */
session_id: string,
/**
 * Raw generation; empty when only the digest is known.
 */
generation: string,
/**
 * SHA-256 digest of the generation.
 */
reclaim_digest: string, } | { "type": "handoff_request",
/**
 * Session identifier.
 */
session_id: string,
/**
 * Tab that needs attention.
 */
tab_id: number,
/**
 * Message shown to the owner.
 */
message: string, } | { "type": "policy_update",
/**
 * Whether automation is enabled.
 */
enabled: boolean,
/**
 * Telemetry mode.
 */
telemetry_mode: TelemetryMode,
/**
 * Domains hidden from automation.
 */
protected_domains: Array<string>, } | { "type": "ping",
/**
 * Host timestamp.
 */
ts_ms: number, } | { "type": "part",
/**
 * Identifier shared by all slices.
 */
id: string,
/**
 * Zero-based slice index.
 */
index: number,
/**
 * Number of slices.
 */
total: number,
/**
 * Base64 slice.
 */
data: string, } | { "type": "frame_rejected",
/**
 * Always `frame_too_large`.
 */
reason: string,
/**
 * Observed frame size.
 */
bytes: number, } | { "type": "owner_tab_attach",
/**
 * Lease identifier.
 */
lease_id: string,
/**
 * Session identifier.
 */
session_id: string,
/**
 * Raw generation kept only in `storage.session`.
 */
generation: string,
/**
 * SHA-256 digest of the generation.
 */
reclaim_digest: string,
/**
 * Authorized task identifier.
 */
task_id: string,
/**
 * Authorized agent identifier.
 */
agent_id: string,
/**
 * Canonical allowed web origin (`scheme://host[:port]`).
 */
allowed_origin: string,
/**
 * Optional URL prefix constraint within `allowed_origin`.
 */
url_prefix?: string | null,
/**
 * Optional specific browser tab identifier within `allowed_origin`.
 */
tab_id?: number | null,
/**
 * Bounded non-secret purpose shown in audit metadata and popup UI.
 */
purpose: string,
/**
 * Lease duration in seconds (bounded <= 900).
 */
lease_ttl_secs: number, } | { "type": "owner_tab_detach",
/**
 * Lease identifier.
 */
lease_id: string,
/**
 * Session identifier.
 */
session_id: string,
/**
 * Raw generation.
 */
generation: string,
/**
 * SHA-256 digest of the generation.
 */
reclaim_digest: string,
/**
 * Safe non-secret detach reason.
 */
reason: string, } | { "type": "owner_tab_audit_query",
/**
 * Correlation identifier.
 */
request_id: string,
/**
 * Optional maximum number of entries to return.
 */
limit?: number | null, } | { "type": "session_login",
/**
 * Correlation identifier.
 */
request_id: string,
/**
 * Session identifier.
 */
session_id: string,
/**
 * Raw generation kept only in `storage.session`.
 */
generation: string,
/**
 * SHA-256 digest of the generation.
 */
reclaim_digest: string,
/**
 * Canonical allowed web origin (`http://` or `https://`).
 */
allowed_origin: string,
/**
 * Optional explicit canonical intermediate auth origins (max 4).
 */
allowed_auth_origins?: Array<string>,
/**
 * Login entry URL sharing `allowed_origin` or an explicit `allowed_auth_origins` hop.
 */
login_url: string,
/**
 * Expected post-auth URL prefix within `allowed_origin`.
 */
authenticated_url_prefix: string,
/**
 * Optional existing owned tab identifier inside `session_id`.
 */
tab_id?: number | null,
/**
 * Optional non-secret username or email hint.
 */
account_hint?: string | null,
/**
 * Bounded non-secret purpose string.
 */
purpose: string,
/**
 * Explicit structured routine-consent grants.
 */
allowed_routine_consents?: Array<RoutineConsentGrant>,
/**
 * Effective login timeout in milliseconds.
 */
timeout_ms: number,
/**
 * Optional host-resolved credential for isolated extension UI fill/submit.
 */
credential?: WireLoginCredential | null, };
