# Oxi Browser Use (`NDDev-Technocracy-OpenNetwork/oxi-browser-use`)

Pure-Rust multi-profile, cross-device browser automation engine paired with a minimal MV3 Chromium extension and stock `playwright-core` Bun executor.

## Documentation Map

- Architecture and crate boundaries: [docs/architecture.md](docs/architecture.md)
- Security, ownership, cleanup, and enterprise policy invariants: [docs/invariants.md](docs/invariants.md)
- Telemetry modes (`off` / `standard` / `full`) and redaction contract: [docs/telemetry.md](docs/telemetry.md)
- Contribution rules and checks: [CONTRIBUTING.md](CONTRIBUTING.md)
- Vulnerability reporting: [SECURITY.md](SECURITY.md)

## Commands

- `just fix` — Format Rust (`cargo fmt`) and TypeScript/JSON (`biome`)
- `just check-hygiene` — Offline formatting, forbidden pattern (`unsafe`, `allow`/`expect`, OpenSSL/native-tls, `npm`/`yarn`/`pnpm`), and workflow checks
- `just check` — Hygiene, strict Clippy (`-D warnings`, `-D clippy::unwrap_used`, `-D clippy::expect_used`, `-D clippy::panic`), `rustdoc`, `cargo-deny`, and Bun/TS `tsc` + `biome` + `oxlint`
- `just test` — Rust workspace tests and Bun/TypeScript unit tests
- `just build` — Release build of `oxi-browser-use` and extension bundle
- `just verify` — Full local CI suite

## Engineering Rules

Work in a topic branch from `main`. Link a tracking issue to a signed pull request against `main`. Run affected checks and let [CI](.github/workflows/ci.yaml) verify the full change on GitHub-hosted runners.

1. **Rust 2024 & TLS:** Zero `unsafe`, zero `#[allow(...)]` or `#[expect(...)]`, zero `unwrap()`, `expect()`, or `panic!()` in library/binary code, and zero `openssl`, `openssl-sys`, or `native-tls` (use `rustls` + `aws-lc-rs` where TLS or crypto is needed).
2. **TypeScript & Bun only:** Use Bun (`bun install --frozen-lockfile`, `bun build`, `bun test`), TypeScript (`tsc --noEmit`), Biome, and Oxlint. Never use `npm`, `yarn`, `pnpm`, `eslint`, `prettier`, or `any`.
3. **Apache-2.0 hygiene:** Keep all code, comments, docs, issues, and PRs in English; product UI copy belongs strictly in `_locales/{en,ru,kk}/messages.json`. Never introduce AGPL/GPL/LGPL/SSPL dependencies or copy incompatible code; preserve `NOTICE` attributions for any compatible MIT-derived concepts.
4. **Zero private artifacts:** Never commit private hostnames, internal IPs, private keys, enrollment tokens, or environment-specific paths.
5. **Security & profile safety:** Never bypass browser, OS, MDM, or anti-bot/CAPTCHA controls. Never extract browser-wide cookies/credentials, mutate user profiles outside scoped session boundaries, or close unverified/user-owned tabs. All E2E tests run strictly against isolated temporary profiles with `chromiumSandbox: true`.
6. **Zero external telemetry:** Never send page payloads, URLs, credentials, cookies, or PII to external telemetry services. Enforce `off` / `standard` / `full` modes atomically.
7. **Library purity:** `oxi-browser-use-contract`, `oxi-browser-use-transport`, and `oxi-browser-use-client` never install a global tracing subscriber and never depend on host-specific configuration paths.
