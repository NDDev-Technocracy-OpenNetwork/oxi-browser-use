//! TypeScript bindings of `oxi-browser-use-contract` and their drift check.

use std::fs;
use std::path::Path;

use oxi_browser_use_contract::{
    AuthorizedLoginHandoffReason, AuthorizedLoginOutcome, AuthorizedLoginReport,
    AuthorizedLoginRequest, BrowserChannel, CleanupReport, DEFAULT_LOGIN_TIMEOUT_MS,
    DEFAULT_OWNER_TAB_LEASE_TTL_SECS, DiagnosticFinding, DoctorReport, MAX_ACCOUNT_HINT_CHARS,
    MAX_LOGIN_TIMEOUT_MS, MAX_OWNER_TAB_AUDIT_ENTRIES, MAX_OWNER_TAB_LEASE_TTL_SECS,
    MAX_OWNER_TAB_PURPOSE_CHARS, MAX_ROUTINE_CONSENT_GRANTS, MAX_ROUTINE_CONSENT_LABEL_CHARS,
    MAX_ROUTINE_CONSENT_PROMPT_CHARS, MAX_SESSIONS_PER_PROFILE, MAX_TABS_PER_SESSION,
    MIN_LOGIN_TIMEOUT_MS, NATIVE_HOST_NAME, OwnerTabAuditEntry, OwnerTabLease, OwnerTabRequest,
    PROTOCOL_VERSION, Refusal, Reply, Request, RetentionPolicy, RoutineConsentDecision,
    RoutineConsentGrant, Settings, TargetRef, TargetStatus, TaskIdentity, TelemetryMode,
};
use ts_rs::{Config, TS};

use crate::ToolError;

/// Bindings used by the extension, relative to the workspace root.
pub const CHECKED_IN_BINDINGS: &str = "packages/extension/src/contract.generated.ts";

const HEADER: &str = "\
// biome-ignore-all format: generated file
// Generated from crates/oxi-browser-use-contract. Regenerate with:
//   cargo run -p oxi-browser-use-tools -- ts-bindings --out packages/extension/src/contract.generated.ts
";

/// Render every contract type and shared constant as one TypeScript module.
#[must_use]
pub fn render_ts_bindings() -> String {
    // The wire format is JSON, where 64-bit counters arrive as plain numbers.
    let cfg = Config::new().with_large_int("number");
    let declarations = [
        BrowserChannel::decl(&cfg),
        TargetRef::decl(&cfg),
        TaskIdentity::decl(&cfg),
        TelemetryMode::decl(&cfg),
        RetentionPolicy::decl(&cfg),
        Settings::decl(&cfg),
        Refusal::decl(&cfg),
        OwnerTabRequest::decl(&cfg),
        OwnerTabLease::decl(&cfg),
        OwnerTabAuditEntry::decl(&cfg),
        RoutineConsentDecision::decl(&cfg),
        RoutineConsentGrant::decl(&cfg),
        AuthorizedLoginRequest::decl(&cfg),
        AuthorizedLoginOutcome::decl(&cfg),
        AuthorizedLoginHandoffReason::decl(&cfg),
        AuthorizedLoginReport::decl(&cfg),
        Request::decl(&cfg),
        TargetStatus::decl(&cfg),
        CleanupReport::decl(&cfg),
        DiagnosticFinding::decl(&cfg),
        DoctorReport::decl(&cfg),
        Reply::decl(&cfg),
    ];
    let mut out = String::from(HEADER);
    out.push_str(&format!(
        "\nexport const PROTOCOL_VERSION = {PROTOCOL_VERSION};\n\
         export const MAX_SESSIONS_PER_PROFILE = {MAX_SESSIONS_PER_PROFILE};\n\
         export const MAX_TABS_PER_SESSION = {MAX_TABS_PER_SESSION};\n\
         export const MAX_OWNER_TAB_PURPOSE_CHARS = {MAX_OWNER_TAB_PURPOSE_CHARS};\n\
         export const DEFAULT_OWNER_TAB_LEASE_TTL_SECS = {DEFAULT_OWNER_TAB_LEASE_TTL_SECS};\n\
         export const MAX_OWNER_TAB_LEASE_TTL_SECS = {MAX_OWNER_TAB_LEASE_TTL_SECS};\n\
         export const MAX_OWNER_TAB_AUDIT_ENTRIES = {MAX_OWNER_TAB_AUDIT_ENTRIES};\n\
         export const DEFAULT_LOGIN_TIMEOUT_MS = {DEFAULT_LOGIN_TIMEOUT_MS};\n\
         export const MIN_LOGIN_TIMEOUT_MS = {MIN_LOGIN_TIMEOUT_MS};\n\
         export const MAX_LOGIN_TIMEOUT_MS = {MAX_LOGIN_TIMEOUT_MS};\n\
         export const MAX_ACCOUNT_HINT_CHARS = {MAX_ACCOUNT_HINT_CHARS};\n\
         export const MAX_ROUTINE_CONSENT_GRANTS = {MAX_ROUTINE_CONSENT_GRANTS};\n\
         export const MAX_ROUTINE_CONSENT_LABEL_CHARS = {MAX_ROUTINE_CONSENT_LABEL_CHARS};\n\
         export const MAX_ROUTINE_CONSENT_PROMPT_CHARS = {MAX_ROUTINE_CONSENT_PROMPT_CHARS};\n\
         export const NATIVE_HOST_NAME = \"{NATIVE_HOST_NAME}\";\n"
    ));
    for declaration in declarations {
        out.push_str("\nexport ");
        out.push_str(declaration.trim());
        out.push('\n');
    }
    // `ts-rs` ends some lines with a space.
    out.lines()
        .flat_map(|line| [line.trim_end(), "\n"])
        .collect()
}

/// Fail when the checked-in bindings at `path` differ from the current contract.
pub fn check_ts_bindings(path: &Path) -> Result<(), ToolError> {
    let found = fs::read_to_string(path)?;
    let expected = render_ts_bindings();
    if found == expected {
        return Ok(());
    }
    let line = expected
        .lines()
        .zip(found.lines())
        .position(|(want, have)| want != have)
        .unwrap_or_else(|| expected.lines().count().min(found.lines().count()));
    Err(ToolError::Drift(format!(
        "{} first differs at line {}",
        path.display(),
        line + 1
    )))
}
