# oxi-browser-use

Safe, reproducible, multi-profile, cross-device browser automation for AI agents and developers: a pure-Rust local daemon, native messaging bridge, and optional SSH-tunneled router paired with a minimal MV3 Chromium extension and stock `playwright-core` Bun executor.

Licensed under the **Apache License 2.0** (see [LICENSE](LICENSE) and [NOTICE](NOTICE)).

## Design Principles

- **Zero unauthenticated TCP listeners:** Local control and per-session CDP transport use private `0700`/`0600` Unix domain sockets (`AF_UNIX`) with per-session 128-bit tokens and HTTP `Origin` rejection.
- **Multi-browser, multi-profile first:** A thin Chrome Native Messaging bridge registers each `(device, browser, profile)` into a per-user local daemon, avoiding single-socket collisions across profiles or Chromium channels.
- **Strict tab-group ownership & verified cleanup:** Agents operate inside isolated created tab groups, never silently attach to or close user-owned tabs, ungroup before removing the last tab to prevent Saved Tab Group ghosts, and verify live tab removal across normal close, cancel, crash, idle expiry, and reconnect.
- **Fail-closed credential & profile boundary:** Blocks profile-wide cookie dumping (`Network.getAllCookies`, browser-wide `Storage.*Cookies`), destructive browser cache/cookie clearing, `chrome-extension://` navigation/history traversal, and host environment leaks (`env_clear()` on executor subprocesses).
- **Explicit human handoff & secret-isolated native-autofill login:** Supports extension-mediated `session login` using Chrome Password Manager's native autofill behind a full-lifecycle blind CDP barrier (zero password/cookie/POST exposure to agents or raw CDP clients, strict `RoutineConsentGrant` authority for non-material prompts), failing closed to non-focus-stealing CSP/Trusted-Types-safe in-page handoff cards and OS notifications for multi-account 1-page pickers, missing credentials, OS biometric/keychain prompts, MFA/CAPTCHA, or material consents without bypassing access or anti-bot restrictions.
- **Two entries, one engine:** Usable standalone via the `oxi-browser-use` CLI, optional opt-in stdio MCP (`oxi-browser-use mcp`), or Rust client SDK (`oxi-browser-use-client`) with zero vendor lock-in; embedders can wrap the exact same protocol and Rust crates cleanly.
- **Three explicit telemetry modes (`off` | `standard` | `full`):** Zero external third-party telemetry. `off` disables collection; `standard` emits bounded metadata-only operational counters; `full` adds opt-in redacted local diagnostic artifacts with explicit retention and zero credentials, PII, or raw private page export.

## Browser Compatibility Matrix

| Browser / Platform | Support Tier | Notes |
|---|---|---|
| **Google Chrome Beta** (Linux x64, macOS arm64) | Tier 1 (Primary) | MV3 `chrome.debugger` + `tabGroups` + Native Messaging; official Linux APT and macOS GoogleUpdater without forced restarts |
| **Google Chrome Stable/Dev/Canary/CfT, Chromium, Brave, Edge** | Tier 2 (Supported) | Standard Chromium MV3 `chrome.debugger` + Native Messaging registration |
| **Apple Safari, Mozilla Firefox** | Unsupported | Do not provide Chromium's `chrome.debugger` CDP MV3 extension API; documented explicitly with no insecure workarounds |

## Workspace Layout

- `crates/oxi-browser-use-contract` — Wire protocol v1, target/task identity types, settings, refusals, telemetry modes, and `ts-rs` TypeScript bindings.
- `crates/oxi-browser-use-transport` — Zero-`unsafe` cross-platform `AF_UNIX` stream transport, framed codecs, and pluggable remote SSH/Unix-socket tunnel trait.
- `crates/oxi-browser-use-client` — Pure async Rust client SDK (`OxiBrowserUse` trait, zero global tracing subscriber).
- `crates/oxi-browser-use` — Standalone CLI (`oxi-browser-use`), local multi-profile daemon, Chrome Native Messaging bridge, cross-device hub router, optional stdio MCP adapter, and offline `doctor`.
- `crates/oxi-browser-use-tools` — Pure-Rust CRX3 signing (`aws-lc-rs` + `prost`), Omaha v2 `update.xml` generator, `ts-rs` drift verification, and release packaging.
- `packages/extension` — Minimal MV3 extension in strict TypeScript built with Bun (`chrome.i18n` `en`/`ru`/`kk`, `managed_schema.json`).
- `packages/executor` — Isolated Bun executor over stock `playwright-core` (snapshots, DOM/HTML extraction, CSP-safe labeled screenshots, DevTools/React inspection, isolated downloads, in-page handoff).
- `benchmarks` — Reproducible local synthetic fixture benchmark suite comparing reliability, screenshot fidelity, snapshot fidelity, latency, resource usage, cleanup, and reconnect recovery.

## Official Release Extension Identity

Official `oxi-browser-use` releases are distributed exclusively via **GitHub Releases** (signed CRX3, Omaha v2 `update.xml`, `SHA256SUMS`, and SLSA build provenance) with zero Chrome Web Store or third-party package registry publishing until verified fleet rollout completes:

| Artifact Identity | Value |
|---|---|
| **Permanent deterministic Chrome CRX3 Extension ID** | `ncglmljpkcjkpdcbhnhdajcbagigoble` |
| **Public X.509 `SubjectPublicKeyInfo` (SPKI) DER SHA-256** | `d26bcb9fa29af3217d7309210686e1b476a2a82bd4e151910773018e9a465a0a` |
| **Native Messaging Host Name** | `ai.nddev.oxi.browser_use` |

## CLI & Fleet Quick Reference

Every host stores its private `0600` `config.toml` inside a `0700` config directory (`~/.config/oxi-browser-use/config.toml` on Linux, `~/Library/Application Support/oxi-browser-use/config/config.toml` on macOS). In multi-device fleets, `fleet.toml` **must** have mode `0600`, and each spoke machine's `config.toml` **must** set `device = "<device_id>"` matching its entry in `fleet.toml` (otherwise forwarded sessions fail closed with `unknown_device`).

```sh
oxi-browser-use daemon                                           # Foreground per-user local daemon (0700/0600 AF_UNIX)
oxi-browser-use router [--fleet <path>] [--socket <path>]        # Serve fleet over a private 0600 router Unix socket
oxi-browser-use mcp [--fleet <path> | --socket <path> | --local] # Opt-in JSON-RPC 2.0 MCP on stdio (zero TCP ports)
oxi-browser-use --local [--socket <path>]                        # One-shot stdio contract relay (used by SSH transport)

oxi-browser-use [--fleet <path>] status [--device <id>] [--json]
oxi-browser-use [--fleet <path>] targets list [--device <id>] [--json]
oxi-browser-use [--fleet <path>] session new --browser chrome-beta --profile Default [--device <id>]
oxi-browser-use session new --browser chrome-beta --profile Default --cdp  # Local daemon only
oxi-browser-use session list                                     # Local daemon only
oxi-browser-use session ownership <session_id>                   # Local daemon only
oxi-browser-use [--fleet <path>] session close <session_id> --digest <digest> --browser chrome-beta --profile Default [--device <id>] [--keep-tabs]
oxi-browser-use [--fleet <path>] session login <session_id> --digest <digest> --browser chrome-beta --profile Default --origin <origin> --login-url <url> --authenticated-prefix <prefix> --purpose <text> [--tab-id <id>] [--account-hint <hint>] [--routine-consent-json <json>...] [--timeout-ms <ms>] [--agent-id <id>] [--task-id <id>] [--device <id>]
oxi-browser-use session reclaim <session_id> --digest <digest> --browser chrome-beta --profile Default
oxi-browser-use [--fleet <path>] session attach-owner-tab --browser chrome-beta --profile Default --origin <origin> --purpose <text> [--url-prefix <prefix>] [--tab-id <id>] [--ttl <secs>] [--agent-id <id>] [--task-id <id>] [--device <id>] [--cdp]
oxi-browser-use [--fleet <path>] session detach-owner-tab <lease_id> --digest <digest> --browser chrome-beta --profile Default [--device <id>] [--agent-id <id>] [--task-id <id>] [--reason <text>] # Alias: detach
oxi-browser-use [--fleet <path>] session audit --browser chrome-beta --profile Default [--device <id>] [--agent-id <id>] [--task-id <id>] [--limit <n>] [--json]
oxi-browser-use [--fleet <path>] revoke --browser chrome-beta --profile Default [--device <id>] [--reason <text>]

oxi-browser-use install --browser chrome-beta --extension-id ncglmljpkcjkpdcbhnhdajcbagigoble
oxi-browser-use update [--binary <path> | --rollback] [--drain-timeout 60]
oxi-browser-use doctor [--json]
oxi-browser-use version
```

See [Deployment, Fleet Routing & Rollback](docs/deployment.md) for full `config.toml`, `fleet.toml`, SSH hardening, staged rollout, and rollback instructions.

## Documentation

- [Architecture](docs/architecture.md)
- [Security & Ownership Invariants](docs/invariants.md)
- [Deployment, Fleet Routing & Rollback](docs/deployment.md)
- [Enterprise Policies & Non-Disruptive Updates](docs/enterprise-policies.md)
- [Browser & Platform Compatibility Matrix](docs/compat-matrix.md)
- [Failure Modes & Recovery Playbooks](docs/failure-modes.md)
- [Telemetry Modes & Local Diagnostics](docs/telemetry.md)
- [Comparative Benchmarks & Markdown Evaluation](docs/benchmarks.md)
- [Deployment Templates & Scripts](deploy/README.md)
- [Contributing](CONTRIBUTING.md)
- [Security Policy](SECURITY.md)

## Quick Development Commands

```sh
just check     # Formatting, hygiene, Clippy, rustdoc, cargo-deny, TS/Bun check
just test      # Rust workspace tests + TS/Bun tests
just build     # Release build of oxi-browser-use + extension bundle
just verify    # Run check, test and build
just e2e       # Run the integrated and page parity suites with temporary Chrome profiles
```

The Linux release build also runs selected sandboxed Chrome tests on pull requests.
They check form actions, password refusal, focus, and snapshot references across
frames and history changes. Run `just e2e` for the full browser suite.
