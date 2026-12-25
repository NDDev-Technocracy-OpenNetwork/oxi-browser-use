# oxi-browser-use

Safe, reproducible, multi-profile, cross-device browser automation for AI agents and developers: a pure-Rust local daemon, native messaging bridge, and optional SSH-tunneled router paired with a minimal MV3 Chromium extension and stock `playwright-core` Bun executor.

Licensed under the **Apache License 2.0** (see [LICENSE](LICENSE) and [NOTICE](NOTICE)).

## Design Principles

- **Zero unauthenticated TCP listeners:** Local control and per-session CDP transport use private `0700`/`0600` Unix domain sockets (`AF_UNIX`) with per-session 128-bit tokens and HTTP `Origin` rejection.
- **Multi-browser, multi-profile first:** A thin Chrome Native Messaging bridge registers each `(device, browser, profile)` into a per-user local daemon, avoiding single-socket collisions across profiles or Chromium channels.
- **Strict tab-group ownership & verified cleanup:** Agents operate inside isolated created tab groups, never silently attach to or close user-owned tabs, ungroup before removing the last tab to prevent Saved Tab Group ghosts, and verify live tab removal across normal close, cancel, crash, idle expiry, and reconnect.
- **Fail-closed credential & profile boundary:** Blocks profile-wide cookie dumping (`Network.getAllCookies`, browser-wide `Storage.*Cookies`), destructive browser cache/cookie clearing, `chrome-extension://` navigation/history traversal, and host environment leaks (`env_clear()` on executor subprocesses).
- **Explicit human handoff:** Supports non-focus-stealing CSP/Trusted-Types-safe in-page handoff cards and OS notifications for human login, 2FA, or verification without bypassing access or anti-bot restrictions.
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

## Documentation

- [Architecture](docs/architecture.md)
- [Security & Ownership Invariants](docs/invariants.md)
- [Telemetry Modes & Local Diagnostics](docs/telemetry.md)
- [Contributing](CONTRIBUTING.md)
- [Security Policy](SECURITY.md)

## Quick Development Commands

```sh
just check     # Formatting, hygiene, Clippy, rustdoc, cargo-deny, TS/Bun check
just test      # Rust workspace tests + TS/Bun tests
just build     # Release build of oxi-browser-use + extension bundle
just verify    # Full local verification suite
```
