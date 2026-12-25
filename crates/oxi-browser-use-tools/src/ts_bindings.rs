//! TypeScript bindings of `oxi-browser-use-contract` (extension and executor targets)
//! and their drift checks.

use std::fs;
use std::path::Path;

use oxi_browser_use_contract::policy::{
    ALLOWED_BROWSER_METHODS, ALLOWED_STORAGE_METHODS, ALLOWED_TARGET_METHODS, BLOCKED_METHODS,
    BROWSER_INTERNAL_URL_PREFIXES, LEAVE_PAGE_METHODS, MATERIAL_CONSENT_TERMS,
    OWNER_TAB_RESTRICTED_SCHEMES, PURPOSE_SECRET_MARKERS, PURPOSE_SECRET_PREFIXES,
    RESTRICTED_SCHEMES, SHARED_PUBLIC_SUFFIXES, VERIFIED_CCTLD_REGISTRIES,
};
use oxi_browser_use_contract::{
    AuthorizedLoginCredentialSource, AuthorizedLoginHandoffReason, AuthorizedLoginOutcome,
    AuthorizedLoginReport, AuthorizedLoginRequest, BrowserChannel, CleanupReport,
    DEFAULT_EXECUTION_TIMEOUT_MS, DEFAULT_LOGIN_TIMEOUT_MS, DEFAULT_MAX_OUTPUT_CHARS,
    DEFAULT_OWNER_TAB_LEASE_TTL_SECS, DiagnosticFinding, DoctorReport, EXECUTOR_PROTOCOL_VERSION,
    ExecutionAbortMessage, ExecutionErrorDetail, ExecutionRequestMessage, ExecutionResponse,
    ExecutionShutdownMessage, ExecutionStepRecord, ExecutionStepStatus, ExecutorControlMessage,
    ExecutorReadyMessage, MAX_ACCOUNT_HINT_CHARS, MAX_ALLOWED_AUTH_ORIGINS,
    MAX_CDP_WS_MESSAGE_BYTES, MAX_LOGIN_TIMEOUT_MS, MAX_NDJSON_LINE_BYTES,
    MAX_OWNER_TAB_AUDIT_ENTRIES, MAX_OWNER_TAB_LEASE_TTL_SECS, MAX_OWNER_TAB_PURPOSE_CHARS,
    MAX_ROUTINE_CONSENT_GRANTS, MAX_ROUTINE_CONSENT_LABEL_CHARS, MAX_ROUTINE_CONSENT_PROMPT_CHARS,
    MAX_SESSIONS_PER_PROFILE, MAX_TABS_PER_SESSION, MAX_UNIX_SOCKET_PATH_BYTES,
    MIN_LOGIN_TIMEOUT_MS, NATIVE_FROM_EXTENSION_LIMIT, NATIVE_HOST_NAME, NATIVE_PART_BYTES,
    OwnerTabAuditEntry, OwnerTabLease, OwnerTabRequest, PROTOCOL_VERSION, Refusal, Reply, Request,
    RetentionPolicy, RoutineConsentDecision, RoutineConsentGrant, Settings, TargetRef,
    TargetStatus, TaskIdentity, TelemetryMode, WireCloseReason, WireError,
    WireExtensionCleanupReport, WireExtensionMessage, WireHello, WireHostMessage,
    WireLoginCredential, WireOwnerHandoffState, WireTabEventKind, WireTabInfo, WireUpdateState,
};
use serde_json::Value;
use ts_rs::{Config, TS};

use crate::ToolError;

/// Bindings used by the extension, relative to the workspace root.
pub const CHECKED_IN_BINDINGS: &str = "packages/extension/src/contract.generated.ts";

/// Bindings used by the Bun executor, relative to the workspace root.
pub const CHECKED_IN_EXECUTOR_BINDINGS: &str = "packages/executor/src/contract.generated.ts";

const EXTENSION_HEADER: &str = "\
// biome-ignore-all format: generated file
// Generated from crates/oxi-browser-use-contract. Regenerate with:
//   cargo run -p oxi-browser-use-tools -- ts-bindings --out packages/extension/src/contract.generated.ts
";

const EXECUTOR_HEADER: &str = "\
// biome-ignore-all format: generated file
// Generated from crates/oxi-browser-use-contract. Regenerate with:
//   cargo run -p oxi-browser-use-tools -- ts-bindings --target executor --out packages/executor/src/contract.generated.ts
";

fn push_string_list(out: &mut String, name: &str, values: &[&str]) {
    out.push_str("\nexport const ");
    out.push_str(name);
    out.push_str(" = [\n");
    for value in values {
        out.push_str("  \"");
        for ch in value.chars() {
            match ch {
                '\\' => out.push_str("\\\\"),
                '"' => out.push_str("\\\""),
                '\n' => out.push_str("\\n"),
                '\r' => out.push_str("\\r"),
                '\t' => out.push_str("\\t"),
                other => out.push(other),
            }
        }
        out.push_str("\",\n");
    }
    out.push_str("] as const;\n");
}

fn trim_trailing_spaces(rendered: &str) -> String {
    // `ts-rs` ends some lines with a space.
    rendered
        .lines()
        .flat_map(|line| [line.trim_end(), "\n"])
        .collect()
}

/// Render every extension contract type, policy table, wire envelope type, and shared constant
/// as one TypeScript module.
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
        AuthorizedLoginCredentialSource::decl(&cfg),
        AuthorizedLoginReport::decl(&cfg),
        Request::decl(&cfg),
        TargetStatus::decl(&cfg),
        CleanupReport::decl(&cfg),
        DiagnosticFinding::decl(&cfg),
        DoctorReport::decl(&cfg),
        Reply::decl(&cfg),
        Value::decl(&cfg),
        WireHello::decl(&cfg),
        WireTabInfo::decl(&cfg),
        WireError::decl(&cfg),
        WireTabEventKind::decl(&cfg),
        WireOwnerHandoffState::decl(&cfg),
        WireUpdateState::decl(&cfg),
        WireExtensionCleanupReport::decl(&cfg),
        WireExtensionMessage::decl(&cfg),
        WireCloseReason::decl(&cfg),
        WireLoginCredential::decl(&cfg),
        WireHostMessage::decl(&cfg),
    ];
    let mut out = String::from(EXTENSION_HEADER);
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
         export const MAX_ALLOWED_AUTH_ORIGINS = {MAX_ALLOWED_AUTH_ORIGINS};\n\
         export const MAX_ROUTINE_CONSENT_GRANTS = {MAX_ROUTINE_CONSENT_GRANTS};\n\
         export const MAX_ROUTINE_CONSENT_LABEL_CHARS = {MAX_ROUTINE_CONSENT_LABEL_CHARS};\n\
         export const MAX_ROUTINE_CONSENT_PROMPT_CHARS = {MAX_ROUTINE_CONSENT_PROMPT_CHARS};\n\
         export const NATIVE_HOST_NAME = \"{NATIVE_HOST_NAME}\";\n\
         export const MAX_UNIX_SOCKET_PATH_BYTES = {MAX_UNIX_SOCKET_PATH_BYTES};\n\
         export const MAX_CDP_WS_MESSAGE_BYTES = {MAX_CDP_WS_MESSAGE_BYTES};\n\
         export const NATIVE_FROM_EXTENSION_LIMIT = {NATIVE_FROM_EXTENSION_LIMIT};\n\
         export const NATIVE_PART_BYTES = {NATIVE_PART_BYTES};\n"
    ));
    push_string_list(
        &mut out,
        "VERIFIED_CCTLD_REGISTRIES",
        VERIFIED_CCTLD_REGISTRIES,
    );
    push_string_list(&mut out, "SHARED_PUBLIC_SUFFIXES", SHARED_PUBLIC_SUFFIXES);
    push_string_list(&mut out, "RESTRICTED_SCHEMES", RESTRICTED_SCHEMES);
    push_string_list(
        &mut out,
        "OWNER_TAB_RESTRICTED_SCHEMES",
        OWNER_TAB_RESTRICTED_SCHEMES,
    );
    push_string_list(
        &mut out,
        "BROWSER_INTERNAL_URL_PREFIXES",
        BROWSER_INTERNAL_URL_PREFIXES,
    );
    push_string_list(&mut out, "MATERIAL_CONSENT_TERMS", MATERIAL_CONSENT_TERMS);
    push_string_list(&mut out, "PURPOSE_SECRET_MARKERS", PURPOSE_SECRET_MARKERS);
    push_string_list(&mut out, "PURPOSE_SECRET_PREFIXES", PURPOSE_SECRET_PREFIXES);
    push_string_list(&mut out, "BLOCKED_METHODS", BLOCKED_METHODS);
    push_string_list(&mut out, "ALLOWED_BROWSER_METHODS", ALLOWED_BROWSER_METHODS);
    push_string_list(&mut out, "ALLOWED_STORAGE_METHODS", ALLOWED_STORAGE_METHODS);
    push_string_list(&mut out, "ALLOWED_TARGET_METHODS", ALLOWED_TARGET_METHODS);
    push_string_list(&mut out, "LEAVE_PAGE_METHODS", LEAVE_PAGE_METHODS);
    for declaration in declarations {
        out.push_str("\nexport ");
        out.push_str(declaration.trim());
        out.push('\n');
    }
    trim_trailing_spaces(&out)
}

/// Render every executor contract type, transport limit, NDJSON wire type, and shared
/// redaction metadata constant as one TypeScript module.
#[must_use]
pub fn render_executor_ts_bindings() -> String {
    let cfg = Config::new().with_large_int("number");
    let declarations = [
        BrowserChannel::decl(&cfg),
        TelemetryMode::decl(&cfg),
        Refusal::decl(&cfg),
        ExecutionStepStatus::decl(&cfg),
        ExecutionStepRecord::decl(&cfg),
        ExecutionRequestMessage::decl(&cfg),
        ExecutionAbortMessage::decl(&cfg),
        ExecutionShutdownMessage::decl(&cfg),
        ExecutorControlMessage::decl(&cfg),
        ExecutionErrorDetail::decl(&cfg),
        ExecutionResponse::decl(&cfg),
        ExecutorReadyMessage::decl(&cfg),
    ];
    let mut out = String::from(EXECUTOR_HEADER);
    out.push_str(&format!(
        "\nexport const PROTOCOL_VERSION = {PROTOCOL_VERSION};\n\
         export const EXECUTOR_PROTOCOL_VERSION = {EXECUTOR_PROTOCOL_VERSION};\n\
         export const MAX_UNIX_SOCKET_PATH_BYTES = {MAX_UNIX_SOCKET_PATH_BYTES};\n\
         export const MAX_CDP_WS_MESSAGE_BYTES = {MAX_CDP_WS_MESSAGE_BYTES};\n\
         export const MAX_NDJSON_LINE_BYTES = {MAX_NDJSON_LINE_BYTES};\n\
         export const DEFAULT_MAX_OUTPUT_CHARS = {DEFAULT_MAX_OUTPUT_CHARS};\n\
         export const DEFAULT_EXECUTION_TIMEOUT_MS = {DEFAULT_EXECUTION_TIMEOUT_MS};\n"
    ));
    push_string_list(&mut out, "PURPOSE_SECRET_MARKERS", PURPOSE_SECRET_MARKERS);
    push_string_list(&mut out, "PURPOSE_SECRET_PREFIXES", PURPOSE_SECRET_PREFIXES);
    for declaration in declarations {
        out.push_str("\nexport ");
        out.push_str(declaration.trim());
        out.push('\n');
    }
    trim_trailing_spaces(&out)
}

fn check_rendered(path: &Path, expected: &str) -> Result<(), ToolError> {
    let found = fs::read_to_string(path)?;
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

/// Fail when the checked-in extension bindings at `path` differ from the current contract.
pub fn check_ts_bindings(path: &Path) -> Result<(), ToolError> {
    check_rendered(path, &render_ts_bindings())
}

/// Fail when the checked-in executor bindings at `path` differ from the current contract.
pub fn check_executor_ts_bindings(path: &Path) -> Result<(), ToolError> {
    check_rendered(path, &render_executor_ts_bindings())
}

/// Fail when either the checked-in extension or executor bindings differ from the current contract.
pub fn check_all_ts_bindings(extension_path: &Path, executor_path: &Path) -> Result<(), ToolError> {
    check_ts_bindings(extension_path)?;
    check_executor_ts_bindings(executor_path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extension_bindings_include_policy_tables_and_wire_types() {
        let rendered = render_ts_bindings();
        assert!(!rendered.contains("bigint"));
        for expected in [
            "export const VERIFIED_CCTLD_REGISTRIES =",
            "export const SHARED_PUBLIC_SUFFIXES =",
            "export const RESTRICTED_SCHEMES =",
            "export const OWNER_TAB_RESTRICTED_SCHEMES =",
            "export const BROWSER_INTERNAL_URL_PREFIXES =",
            "export const MATERIAL_CONSENT_TERMS =",
            "export const PURPOSE_SECRET_MARKERS =",
            "export const PURPOSE_SECRET_PREFIXES =",
            "export const BLOCKED_METHODS =",
            "export const ALLOWED_BROWSER_METHODS =",
            "export const ALLOWED_STORAGE_METHODS =",
            "export const ALLOWED_TARGET_METHODS =",
            "export const LEAVE_PAGE_METHODS =",
            "export const MAX_ALLOWED_AUTH_ORIGINS = 4;",
            "export const MAX_UNIX_SOCKET_PATH_BYTES = 100;",
            "export const MAX_CDP_WS_MESSAGE_BYTES = 33554432;",
            "export const NATIVE_FROM_EXTENSION_LIMIT = 33554432;",
            "export const NATIVE_PART_BYTES = 512000;",
            "export type AuthorizedLoginCredentialSource =",
            "export type WireLoginCredential =",
            "export type WireExtensionMessage =",
            "export type WireHostMessage =",
            "export type WireCloseReason =",
            "export type WireTabInfo =",
            "export type WireError =",
            "export type JsonValue =",
        ] {
            assert!(rendered.contains(expected), "missing {expected}");
        }
    }

    #[test]
    fn executor_bindings_include_limits_channel_and_ndjson_types() {
        let rendered = render_executor_ts_bindings();
        assert!(!rendered.contains("bigint"));
        for expected in [
            "export const EXECUTOR_PROTOCOL_VERSION = 1;",
            "export const MAX_UNIX_SOCKET_PATH_BYTES = 100;",
            "export const MAX_CDP_WS_MESSAGE_BYTES = 33554432;",
            "export const MAX_NDJSON_LINE_BYTES = 4194304;",
            "export const PURPOSE_SECRET_MARKERS =",
            "export const PURPOSE_SECRET_PREFIXES =",
            "export type BrowserChannel =",
            "export type ExecutionRequestMessage =",
            "export type ExecutionAbortMessage =",
            "export type ExecutionShutdownMessage =",
            "export type ExecutorControlMessage =",
            "export type ExecutionStepRecord =",
            "export type ExecutionResponse =",
            "export type ExecutorReadyMessage =",
        ] {
            assert!(rendered.contains(expected), "missing {expected}");
        }
    }
}
