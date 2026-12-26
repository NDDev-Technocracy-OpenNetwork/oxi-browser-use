//! Generic host-side external credential resolver subprocess protocol (`v1`).
//!
//! Invokes an operator-configured absolute executable from `config.toml` directly (never via a
//! shell), passes strictly non-secret login metadata as a single JSON line on stdin, and parses a
//! bounded single-line JSON reply on stdout. Raw stdout bytes and secret buffers are zeroed in
//! place before release and are never logged, traced, or persisted.

use std::process::Stdio;
use std::sync::atomic::{Ordering, compiler_fence};
use std::time::Duration;

use oxi_browser_use_contract::{
    TargetRef, TaskIdentity, WireLoginCredential, validate_credential_id,
};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::process::Command;
use url::Url;

use crate::config::CredentialResolverConfig;

/// Current external credential resolver stdin/stdout JSON protocol version.
pub const RESOLVER_PROTOCOL_VERSION: u32 = 1;

/// Hard upper bound in bytes for a single-line JSON stdout response from a resolver.
pub const MAX_RESOLVER_STDOUT_BYTES: usize = 8192;

/// Maximum accepted password length in bytes.
pub const MAX_RESOLVED_PASSWORD_BYTES: usize = 4096;

/// Maximum accepted username length in bytes.
pub const MAX_RESOLVED_USERNAME_BYTES: usize = 512;

/// Minimal environment variables preserved across `env_clear()` when present in the daemon.
const ALLOWED_ENV_KEYS: [&str; 3] = ["HOME", "PATH", "USER"];

/// Strictly non-secret login metadata written as a single JSON line to the resolver's stdin.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CredentialResolverRequest<'a> {
    /// Resolver protocol version (`1`).
    pub protocol_version: u32,
    /// Canonical `http://` or `https://` target origin.
    pub allowed_origin: &'a str,
    /// Explicit bounded intermediate authentication origins.
    pub allowed_auth_origins: &'a [String],
    /// Canonical login entry URL.
    pub login_url: &'a str,
    /// Optional non-secret account hint (username or email identifier).
    pub account_hint: Option<&'a str>,
    /// Bounded non-secret human-readable purpose string.
    pub purpose: &'a str,
    /// Active isolated session identifier.
    pub session_id: &'a str,
    /// Logical target device, browser channel, and profile.
    pub target: &'a TargetRef,
    /// Authenticated caller and task identity.
    pub caller: &'a TaskIdentity,
}

/// Outcome of invoking the operator-configured external credential resolver.
#[derive(Debug, PartialEq, Eq)]
pub enum ResolverOutcome {
    /// Resolver returned a validated credential bound to an approved origin.
    Matched(WireLoginCredential),
    /// Resolver reported no matching entry; caller may fall back to passive browser autofill.
    NotFound,
    /// Resolver reported multiple ambiguous accounts; caller must fail closed with `account_picker_required`.
    Ambiguous,
    /// Resolver denied access, failed, timed out, or returned invalid/mismatched data; caller must fail closed.
    DeniedOrFailed,
}

fn zeroize_vec(bytes: &mut Vec<u8>) {
    let cap = bytes.capacity();
    bytes.resize(cap, 0);
    bytes.fill(0);
    compiler_fence(Ordering::SeqCst);
}

fn zeroize_string(value: &mut String) {
    let mut bytes = std::mem::take(value).into_bytes();
    zeroize_vec(&mut bytes);
}

struct ZeroizingBytes(Vec<u8>);

impl Drop for ZeroizingBytes {
    fn drop(&mut self) {
        zeroize_vec(&mut self.0);
    }
}

async fn read_stdout(mut stdout: impl tokio::io::AsyncRead + Unpin) -> Result<ZeroizingBytes, ()> {
    // Keep one extra byte to detect overflow. Read into a fixed slice so even the
    // final EOF probe cannot grow and release a buffer containing plaintext.
    let mut buf = ZeroizingBytes(vec![0; MAX_RESOLVER_STDOUT_BYTES + 1]);
    let mut used = 0;
    while used < buf.0.len() {
        let read = stdout.read(&mut buf.0[used..]).await.map_err(|_| ())?;
        if read == 0 {
            break;
        }
        used += read;
    }
    buf.0.truncate(used);
    Ok(buf)
}

#[derive(Deserialize)]
#[serde(tag = "status", rename_all = "snake_case", deny_unknown_fields)]
enum RawResolverResponse {
    Ok {
        matched_origin: String,
        #[serde(default)]
        username: Option<String>,
        password: String,
        #[serde(default)]
        credential_id: Option<String>,
    },
    NotFound {},
    Ambiguous {},
    Denied {},
}

impl Drop for RawResolverResponse {
    fn drop(&mut self) {
        if let Self::Ok {
            username, password, ..
        } = self
        {
            zeroize_string(password);
            if let Some(user) = username.as_mut() {
                zeroize_string(user);
            }
        }
    }
}

/// Invoke the configured external credential resolver executable and strictly validate its reply.
///
/// Fails closed on any validation, permission, timeout, framing, exit-code, or origin error
/// without ever logging or echoing resolver stdout or credential bytes.
pub async fn resolve_credential(
    config: &CredentialResolverConfig,
    request: &CredentialResolverRequest<'_>,
) -> ResolverOutcome {
    let Ok(canonical_cmd) = config.resolve_executable() else {
        return ResolverOutcome::DeniedOrFailed;
    };
    let Ok(mut stdin_payload) = serde_json::to_vec(request) else {
        return ResolverOutcome::DeniedOrFailed;
    };
    stdin_payload.push(b'\n');

    let mut command = Command::new(&canonical_cmd);
    command
        .args(&config.args)
        .env_clear()
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true);
    for key in ALLOWED_ENV_KEYS {
        if let Some(value) = std::env::var_os(key) {
            command.env(key, value);
        }
    }

    let Ok(mut child) = command.spawn() else {
        return ResolverOutcome::DeniedOrFailed;
    };
    let child_stdin = child.stdin.take();
    let child_stdout = child.stdout.take();
    let timeout = Duration::from_millis(u64::from(config.timeout_ms));

    let io_and_wait = async {
        let write_fut = async move {
            if let Some(mut stdin) = child_stdin {
                let _ = stdin.write_all(&stdin_payload).await;
                let _ = stdin.shutdown().await;
            }
        };
        let read_fut = async move {
            let Some(stdout) = child_stdout else {
                return Err(());
            };
            read_stdout(stdout).await
        };
        let ((), read_result) = tokio::join!(write_fut, read_fut);
        let status = child.wait().await;
        (read_result, status)
    };

    match tokio::time::timeout(timeout, io_and_wait).await {
        Ok((Ok(raw_stdout), Ok(status))) => {
            if !status.success() || raw_stdout.0.len() > MAX_RESOLVER_STDOUT_BYTES {
                ResolverOutcome::DeniedOrFailed
            } else {
                parse_and_validate_stdout(&raw_stdout.0, request)
            }
        }
        Ok((Ok(_), Err(_)) | (Err(()), _)) => ResolverOutcome::DeniedOrFailed,
        Err(_) => {
            let _ = child.start_kill();
            let _ = child.wait().await;
            ResolverOutcome::DeniedOrFailed
        }
    }
}

fn parse_and_validate_stdout(
    raw_bytes: &[u8],
    request: &CredentialResolverRequest<'_>,
) -> ResolverOutcome {
    let Ok(text) = std::str::from_utf8(raw_bytes) else {
        return ResolverOutcome::DeniedOrFailed;
    };
    let line = text
        .strip_suffix("\r\n")
        .or_else(|| text.strip_suffix('\n'))
        .unwrap_or(text);
    if line.is_empty() || line.contains('\n') || line.contains('\r') {
        return ResolverOutcome::DeniedOrFailed;
    }
    let Ok(mut parsed) = serde_json::from_str::<RawResolverResponse>(line) else {
        return ResolverOutcome::DeniedOrFailed;
    };
    match &mut parsed {
        RawResolverResponse::NotFound {} => ResolverOutcome::NotFound,
        RawResolverResponse::Ambiguous {} => ResolverOutcome::Ambiguous,
        RawResolverResponse::Denied {} => ResolverOutcome::DeniedOrFailed,
        RawResolverResponse::Ok {
            matched_origin,
            username,
            password,
            credential_id,
        } => {
            let Some(canonical_origin) = parse_strict_canonical_origin(matched_origin) else {
                return ResolverOutcome::DeniedOrFailed;
            };
            let origin_allowed = canonical_origin == request.allowed_origin
                || request
                    .allowed_auth_origins
                    .iter()
                    .any(|hop| hop == &canonical_origin);
            if !origin_allowed {
                return ResolverOutcome::DeniedOrFailed;
            }
            if password.is_empty()
                || password.len() > MAX_RESOLVED_PASSWORD_BYTES
                || password.contains('\0')
            {
                return ResolverOutcome::DeniedOrFailed;
            }
            let validated_username = match username.as_ref() {
                None => None,
                Some(raw_user) => {
                    if raw_user.chars().any(char::is_control) {
                        return ResolverOutcome::DeniedOrFailed;
                    }
                    let trimmed = raw_user.trim();
                    if trimmed.is_empty() || trimmed.len() > MAX_RESOLVED_USERNAME_BYTES {
                        return ResolverOutcome::DeniedOrFailed;
                    }
                    Some(trimmed.to_owned())
                }
            };
            let validated_id = match credential_id.as_ref() {
                None => None,
                Some(raw_id) => match validate_credential_id(raw_id) {
                    Ok(valid) => Some(valid),
                    Err(_) => return ResolverOutcome::DeniedOrFailed,
                },
            };
            ResolverOutcome::Matched(WireLoginCredential {
                matched_origin: canonical_origin,
                username: validated_username,
                password: std::mem::take(password),
                credential_id: validated_id,
            })
        }
    }
}

fn parse_strict_canonical_origin(raw: &str) -> Option<String> {
    if raw.is_empty()
        || raw.chars().any(|ch| ch.is_control() || ch.is_whitespace())
        || raw.contains('*')
    {
        return None;
    }
    let parsed = Url::parse(raw).ok()?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return None;
    }
    if !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.query().is_some()
        || parsed.fragment().is_some()
        || (parsed.path() != "/" && !parsed.path().is_empty())
    {
        return None;
    }
    let canonical = parsed.origin().ascii_serialization();
    (canonical == raw).then_some(canonical)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::paths::{ensure_private_dir, random_hex};
    use oxi_browser_use_contract::BrowserChannel;
    use std::fs::{self, Permissions};
    use std::os::unix::fs::PermissionsExt;
    use std::path::{Path, PathBuf};
    use std::time::Instant;

    // A concurrent fork can briefly inherit another test's writable script
    // descriptor before exec, causing ETXTBSY. Serialize only script fixtures.
    static SCRIPT_FIXTURE: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    #[tokio::test]
    async fn stdout_reads_through_the_limit_and_only_one_overflow_byte() {
        for len in [
            0,
            1,
            MAX_RESOLVER_STDOUT_BYTES,
            MAX_RESOLVER_STDOUT_BYTES + 2,
        ] {
            let input = vec![b'x'; len];
            let mut reader = input.as_slice();
            let buf = read_stdout(&mut reader).await.expect("read stdout");
            let used = len.min(MAX_RESOLVER_STDOUT_BYTES + 1);
            assert_eq!(buf.0, input[..used]);
            assert_eq!(reader.len(), len - used);
        }
    }

    fn scratch(name: &str) -> PathBuf {
        let suffix = random_hex(4).expect("random suffix");
        let dir =
            std::env::temp_dir().join(format!("oxi-res-{name}-{}-{suffix}", std::process::id()));
        ensure_private_dir(&dir).expect("scratch dir");
        dir
    }

    fn write_script(dir: &Path, name: &str, body: &str) -> PathBuf {
        let path = dir.join(name);
        fs::write(&path, format!("#!/bin/sh\n{body}\n")).expect("write script");
        fs::set_permissions(&path, Permissions::from_mode(0o700)).expect("chmod script");
        path
    }

    fn test_target() -> TargetRef {
        TargetRef {
            device: "workstation-1".to_owned(),
            browser: BrowserChannel::ChromeBeta,
            profile: "Default".to_owned(),
        }
    }

    fn test_caller() -> TaskIdentity {
        TaskIdentity {
            caller_device: "hub-1".to_owned(),
            agent_id: "agent-alpha".to_owned(),
            task_id: "task-98".to_owned(),
            scoped_ci_task: false,
        }
    }

    #[tokio::test]
    async fn resolves_valid_credentials_and_verifies_stdin_json_and_debug_redaction() {
        let _fixture = SCRIPT_FIXTURE.lock().await;
        let dir = scratch("ok");
        let stdin_capture = dir.join("stdin.json");
        let script = write_script(
            &dir,
            "resolver.sh",
            &format!(
                "cat > '{}'\nprintf '{{\"status\":\"ok\",\"matched_origin\":\"https://app.example\",\"username\":\"ops@app.example\",\"password\":\"SynthPass!9801\",\"credential_id\":\"acct:ops-1\"}}\\n'",
                stdin_capture.display()
            ),
        );
        let cfg = CredentialResolverConfig {
            command: script.display().to_string(),
            args: vec![],
            timeout_ms: 5_000,
        };
        let target = test_target();
        let caller = test_caller();
        let auth_hops = vec!["https://accounts.example".to_owned()];
        let req = CredentialResolverRequest {
            protocol_version: RESOLVER_PROTOCOL_VERSION,
            allowed_origin: "https://app.example",
            allowed_auth_origins: &auth_hops,
            login_url: "https://app.example/login",
            account_hint: Some("ops@app.example"),
            purpose: "Routine sign in",
            session_id: "sess-123",
            target: &target,
            caller: &caller,
        };

        let outcome = resolve_credential(&cfg, &req).await;
        let debug_str = format!("{outcome:?}");
        assert!(debug_str.contains("[REDACTED]"));
        assert!(!debug_str.contains("ops@app.example"));
        assert!(!debug_str.contains("SynthPass!9801"));

        match outcome {
            ResolverOutcome::Matched(cred) => {
                assert_eq!(cred.matched_origin, "https://app.example");
                assert_eq!(cred.username.as_deref(), Some("ops@app.example"));
                assert_eq!(cred.password, "SynthPass!9801");
                assert_eq!(cred.credential_id.as_deref(), Some("acct:ops-1"));
            }
            other => panic!("expected Matched, got {other:?}"),
        }

        // Verify exact single-line JSON written on stdin
        let captured = fs::read_to_string(&stdin_capture).expect("captured stdin");
        assert!(captured.ends_with('\n'));
        assert_eq!(captured.lines().count(), 1);
        let parsed: serde_json::Value = serde_json::from_str(captured.trim()).expect("stdin json");
        assert_eq!(parsed["protocol_version"], 1);
        assert_eq!(parsed["allowed_origin"], "https://app.example");
        assert_eq!(
            parsed["allowed_auth_origins"],
            serde_json::json!(["https://accounts.example"])
        );
        assert_eq!(parsed["login_url"], "https://app.example/login");
        assert_eq!(parsed["account_hint"], "ops@app.example");
        assert_eq!(parsed["purpose"], "Routine sign in");
        assert_eq!(parsed["session_id"], "sess-123");
        assert_eq!(parsed["target"]["device"], "workstation-1");
        assert_eq!(parsed["target"]["browser"], "chrome-beta");
        assert_eq!(parsed["target"]["profile"], "Default");
        assert_eq!(parsed["caller"]["caller_device"], "hub-1");
        assert_eq!(parsed["caller"]["agent_id"], "agent-alpha");
        assert_eq!(parsed["caller"]["task_id"], "task-98");
        assert_eq!(parsed["caller"]["scoped_ci_task"], false);

        // Password-only (no username, no credential_id) matched against allowed_auth_origins
        let hop_script = write_script(
            &dir,
            "hop.sh",
            r#"cat >/dev/null; printf '{"status":"ok","matched_origin":"https://accounts.example","password":"HopOnlyPass!22"}\n'"#,
        );
        let hop_cfg = CredentialResolverConfig {
            command: hop_script.display().to_string(),
            args: vec![],
            timeout_ms: 5_000,
        };
        match resolve_credential(&hop_cfg, &req).await {
            ResolverOutcome::Matched(cred) => {
                assert_eq!(cred.matched_origin, "https://accounts.example");
                assert_eq!(cred.username, None);
                assert_eq!(cred.password, "HopOnlyPass!22");
                assert_eq!(cred.credential_id, None);
            }
            other => panic!("expected Matched for hop, got {other:?}"),
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn handles_not_found_ambiguous_denied_and_fail_closed_error_cases() {
        let _fixture = SCRIPT_FIXTURE.lock().await;
        let dir = scratch("cases");
        let target = test_target();
        let caller = test_caller();
        let hops = vec!["https://accounts.example".to_owned()];
        let req = CredentialResolverRequest {
            protocol_version: RESOLVER_PROTOCOL_VERSION,
            allowed_origin: "https://app.example",
            allowed_auth_origins: &hops,
            login_url: "https://app.example/login",
            account_hint: None,
            purpose: "Sign in",
            session_id: "sess-1",
            target: &target,
            caller: &caller,
        };

        let cases = [
            (
                "not_found.sh",
                r#"cat >/dev/null; printf '{"status":"not_found"}\n'"#,
                "not_found",
            ),
            (
                "ambiguous.sh",
                r#"cat >/dev/null; printf '{"status":"ambiguous"}\n'"#,
                "ambiguous",
            ),
            (
                "denied.sh",
                r#"cat >/dev/null; printf '{"status":"denied"}\n'"#,
                "denied",
            ),
            (
                "nonzero.sh",
                r#"cat >/dev/null; printf '{"status":"ok","matched_origin":"https://app.example","password":"p"}\n'; exit 1"#,
                "denied",
            ),
            (
                "invalid_json.sh",
                r#"cat >/dev/null; printf '{not-json\n'"#,
                "denied",
            ),
            (
                "multiline.sh",
                r#"cat >/dev/null; printf '{"status":"not_found"}\nextra\n'"#,
                "denied",
            ),
            (
                "wrong_origin.sh",
                r#"cat >/dev/null; printf '{"status":"ok","matched_origin":"https://evil.example","password":"p"}\n'"#,
                "denied",
            ),
            (
                "non_canonical_origin.sh",
                r#"cat >/dev/null; printf '{"status":"ok","matched_origin":"https://app.example:443","password":"p"}\n'"#,
                "denied",
            ),
            (
                "empty_password.sh",
                r#"cat >/dev/null; printf '{"status":"ok","matched_origin":"https://app.example","password":""}\n'"#,
                "denied",
            ),
            (
                "bad_cred_id.sh",
                r#"cat >/dev/null; printf '{"status":"ok","matched_origin":"https://app.example","password":"p","credential_id":"user@app.example"}\n'"#,
                "denied",
            ),
            (
                "secret_cred_id.sh",
                r#"cat >/dev/null; printf '{"status":"ok","matched_origin":"https://app.example","password":"p","credential_id":"sk-1234567890"}\n'"#,
                "denied",
            ),
            (
                "blank_username.sh",
                r#"cat >/dev/null; printf '{"status":"ok","matched_origin":"https://app.example","username":"   ","password":"p"}\n'"#,
                "denied",
            ),
        ];

        for (name, body, expected) in cases {
            let script = write_script(&dir, name, body);
            let cfg = CredentialResolverConfig {
                command: script.display().to_string(),
                args: vec![],
                timeout_ms: 2_000,
            };
            let got = resolve_credential(&cfg, &req).await;
            match expected {
                "not_found" => assert_eq!(got, ResolverOutcome::NotFound, "{name}"),
                "ambiguous" => assert_eq!(got, ResolverOutcome::Ambiguous, "{name}"),
                _ => assert_eq!(got, ResolverOutcome::DeniedOrFailed, "{name}"),
            }
        }

        // Oversize stdout (> 8192 bytes) rejected fail-closed
        let oversize = write_script(
            &dir,
            "oversize.sh",
            "cat >/dev/null; dd if=/dev/zero bs=1 count=9000 2>/dev/null | tr '\\0' 'a'",
        );
        let oversize_cfg = CredentialResolverConfig {
            command: oversize.display().to_string(),
            args: vec![],
            timeout_ms: 2_000,
        };
        assert_eq!(
            resolve_credential(&oversize_cfg, &req).await,
            ResolverOutcome::DeniedOrFailed
        );

        // Timeout kills hanging subprocess cleanly
        let slow = write_script(&dir, "slow.sh", "cat >/dev/null; sleep 5");
        let slow_cfg = CredentialResolverConfig {
            command: slow.display().to_string(),
            args: vec![],
            timeout_ms: 150,
        };
        let started = Instant::now();
        assert_eq!(
            resolve_credential(&slow_cfg, &req).await,
            ResolverOutcome::DeniedOrFailed
        );
        assert!(started.elapsed() < Duration::from_secs(2));

        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn clears_parent_environment_except_allowlisted_keys() {
        let _fixture = SCRIPT_FIXTURE.lock().await;
        let dir = scratch("env");
        // Pick a non-allowlisted environment variable that definitely exists in this test process
        // (e.g. CARGO_PKG_NAME or CARGO_MANIFEST_DIR set by Cargo).
        let probe_key = std::env::vars()
            .find_map(|(k, v)| {
                (!ALLOWED_ENV_KEYS.contains(&k.as_str())
                    && !v.is_empty()
                    && k.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_'))
                .then_some(k)
            })
            .expect("parent process has at least one non-allowlisted env var");

        let env_dump = dir.join("env.txt");
        let script = write_script(
            &dir,
            "envcheck.sh",
            &format!(
                "cat >/dev/null\nenv > '{}'\nif [ -n \"${{{probe_key}:-}}\" ]; then exit 2; fi\nprintf '{{\"status\":\"not_found\"}}\\n'",
                env_dump.display()
            ),
        );
        let cfg = CredentialResolverConfig {
            command: script.display().to_string(),
            args: vec![],
            timeout_ms: 2_000,
        };
        let target = test_target();
        let caller = test_caller();
        let req = CredentialResolverRequest {
            protocol_version: RESOLVER_PROTOCOL_VERSION,
            allowed_origin: "https://app.example",
            allowed_auth_origins: &[],
            login_url: "https://app.example/login",
            account_hint: None,
            purpose: "Env isolation test",
            session_id: "sess-env",
            target: &target,
            caller: &caller,
        };

        assert_eq!(
            resolve_credential(&cfg, &req).await,
            ResolverOutcome::NotFound
        );
        let dumped = fs::read_to_string(&env_dump).expect("env dump");
        for line in dumped.lines() {
            if let Some((key, _)) = line.split_once('=') {
                // POSIX `/bin/sh` may set `PWD`, `SHLVL`, or `_` itself; no parent secret vars may leak.
                assert_ne!(key, probe_key, "parent env var {probe_key} leaked");
                assert!(
                    ALLOWED_ENV_KEYS.contains(&key) || matches!(key, "PWD" | "SHLVL" | "_"),
                    "unexpected env var visible to resolver: {key}"
                );
            }
        }
        let _ = fs::remove_dir_all(&dir);
    }
}
