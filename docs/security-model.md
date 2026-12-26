# Security Model

This document describes the threat model and fail-closed security invariants for secret-isolated authentication (`session_login`) and the optional operator-configured host-side `[credential_resolver]` hook.

## Blind-Login Lifecycle Shield

When `session_login` runs on an isolated agent session:

1. **Pre-navigation barrier:** The daemon blocks session access before resolver lookup. When a login is dispatched, the MV3 extension arms its own barrier and purges pre-existing agent init scripts, bindings, `Fetch` interceptors and debugger attachments before loading `login_url`.
2. **Zero CDP / event leakage:** While blind login or a pending login owner handoff is active, all raw agent CDP commands (including `Runtime.evaluate`, `Network.enable`, `Fetch.enable`, `Page.captureScreenshot`, `Accessibility.*`, and `Target.createTarget`) are refused with `unauthorized_caller`, and zero browser/CDP events are forwarded to executors.
3. **Strict post-auth release gate:** The barrier releases only after confirming canonical `allowed_origin`, `authenticated_url_prefix`, `document.readyState === "complete"`, zero `input[type="password"]` elements across the document, open shadow roots, and same-origin iframes, zero uninspectable cross-origin/opaque iframes, and zero MFA/CAPTCHA/consent/rejection gates.
4. **Same-URL SPA settle guards:** When `login_url` itself satisfies `allowed_origin` + `authenticated_url_prefix` (for example, a single-page application serving both login and dashboard at `/`), the extension waits a bounded settle window (~1.2 s) before declaring `already_authenticated` on initial load or `authenticated` after submit on an unchanged URL, exiting early as soon as login inputs, `autocomplete="one-time-code"` / MFA prompts, consent gates, or rejection notices mount.

## Operator-Only `[credential_resolver]` Hook

Operators may optionally configure an external credential resolver executable in their private `0600` `config.toml`:

```toml
[credential_resolver]
command = "/usr/local/bin/my-credential-resolver"
args = ["--profile", "default"]
timeout_ms = 5000
```

### Trust Boundaries & Isolation

- **Unreachable by callers:** `[credential_resolver]` is read exclusively from the operator's `0600` `config.toml`. Public RPC requests (`AuthorizedLoginRequest`, `Request::SessionLogin`), CLI flags, and MCP tool schemas never accept passwords, credentials, or resolver paths.
- **Executable validation:** Configuration loading checks the absolute path syntax, forbids NUL bytes and `..` components, and validates `timeout_ms` in `100..=15_000` (default `5_000`). The doctor and the daemon before invocation resolve configured release links and inspect the canonical executable and its immediate parent. Both must be non-world-writable and have the expected file type. Operators must maintain a trusted installation path.
- **Direct execution & clean environment:** The daemon spawns the canonical executable directly via `tokio::process::Command` (never through a shell) with `env_clear()` preserving only `HOME`, `PATH`, and `USER` when present, `stderr(Stdio::null())`, `kill_on_drop(true)`, and a hard timeout that kills hanging child processes.
- **Zero persistence & memory hygiene:** Resolved secrets are carried strictly inside the internal `WireHostMessage::SessionLogin` frame, never written to disk, `chrome.storage.session`, `chrome.storage.local`, logs, diagnostics, telemetry, or error messages. Rust credential structs and raw stdout buffers overwrite heap memory with zeros in place on `Drop` using safe Rust (`fill(0)` + `compiler_fence(Ordering::SeqCst)`) and redact secret fields to `[REDACTED]` in `Debug`. The MV3 extension clears its ephemeral in-memory credential reference unconditionally in `finally`.

### Stdin / Stdout JSON Protocol (`v1`)

The daemon writes one single-line JSON object terminated by `\n` to stdin containing only non-secret context:

```json
{
  "protocol_version": 1,
  "allowed_origin": "https://app.example",
  "allowed_auth_origins": ["https://accounts.example"],
  "login_url": "https://app.example/login",
  "account_hint": "ops@example.com",
  "purpose": "Routine sign in",
  "session_id": "sess-123",
  "target": { "device": "workstation-1", "browser": "chrome-beta", "profile": "Default" },
  "caller": { "caller_device": "hub", "agent_id": "agent-1", "task_id": "task-1", "scoped_ci_task": false }
}
```

The resolver writes one single-line JSON response (at most `8192` bytes) to stdout and exits `0`:

| Stdout JSON | Daemon & Extension Behavior |
|---|---|
| `{"status":"ok","matched_origin":"...","username":"...","password":"...","credential_id":"..."}` | Validates `matched_origin` is strictly canonical `http://` or `https://` matching `allowed_origin` or an explicit `allowed_auth_origins` hop, `password` is non-empty (`<= 4096` bytes), optional `username` (`<= 512` bytes), and optional non-secret `credential_id` (`^[A-Za-z0-9._:-]{1,64}$`, no secret patterns). Dispatches ephemeral credential for isolated extension UI fill/submit. |
| `{"status":"not_found"}` | Falls back cleanly to passive Chrome Password Manager native autofill. |
| `{"status":"ambiguous"}` | Fails closed immediately in the daemon with `owner_handoff_required` (`account_picker_required`) without invoking browser fill or autofill. |
| `{"status":"denied"}`, non-zero exit, timeout, >8192 B stdout, invalid JSON, or origin mismatch | Fails closed immediately in the daemon with `owner_handoff_required` (`no_saved_credential`) with zero silent fallback and zero secret echo. |

For a resolver refusal, the caller receives the reason and a current owned tab identifier. No login page or browser prompt opens. The session remains blocked until an authorized retry reaches a verified result or the session closes. If no suitable owned tab remains, the daemon returns an error.

The host applies the public login timeout bounds once. Resolver time counts against that budget. The extension receives the remaining milliseconds, and the host reports elapsed wall time including lookup. Transport and cleanup retain their separate response grace period.

### Isolated Browser UI Fill & Submit Invariants

When the extension receives an ephemeral host-resolved credential:

1. **Already-authenticated first:** If the tab is already verified authenticated (after the same-URL SPA settle window when applicable), it returns `already_authenticated` (`credential_source: "none"`) without touching the credential.
2. **Pre-fill origin and DOM checks:** Before filling any field, the extension re-verifies the live tab URL is non-protected, its canonical origin exactly equals `credential.matched_origin`, `opaqueIframeCount === 0`, `!mfaDetected`, and `consentGate === null`.
3. **Hit-tested focus & `Input.insertText` only:** The extension clicks the center of visible inputs, confirms unoccluded active focus via non-secret hit-test and `deepActiveElement` checks, selects/clears via non-secret DOM selection + `Backspace`, and types via CDP `Input.insertText`. Passwords are never embedded in `Runtime.evaluate` JS source, and `input[type="password"].value` / `.value.length` are never read.
4. **No security control bypass:** MFA, OTP (`autocomplete="one-time-code"`), WebAuthn/passkey, biometric, CAPTCHA, and material consent prompts always fail closed to `owner_handoff_required` while keeping the blind CDP barrier armed. Submission is attempted at most once per step to prevent credential-spam loops.
5. **Metadata-only reporting:** `AuthorizedLoginReport` adds only optional non-secret `credential_source` (`"resolver"` | `"native_autofill"` | `"none"`) and `credential_id` metadata fields.

During login, visible material terms in a form, its dialog or the selected submit control require owner handoff. A routine grant is specific to its approved origin, scope and label. A second origin needs its own grant.

Temporary tab activation is limited to verified tabs of the same session in the already focused window. The extension restores the previous session tab only after a confirmed change and only while the selection and ownership still match. A later tab or window choice takes precedence.
