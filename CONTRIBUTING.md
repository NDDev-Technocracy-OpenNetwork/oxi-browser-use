# Contributing to `oxi-browser-use`

Thank you for contributing to `oxi-browser-use`. All contributions are accepted under the **Apache License 2.0** (see [LICENSE](LICENSE) and [NOTICE](NOTICE)).

## Prerequisites

- Stable Rust toolchain pinned in [rust-toolchain.toml](rust-toolchain.toml) (`rustfmt`, `clippy`).
- Bun runtime (`>= 1.5.0`) for `packages/extension`, `packages/executor`, and `benchmarks`.
- `just`, `cargo-deny`, `gitleaks`, and `actionlint` for full local CI parity.

## Engineering Rules

Read [docs/architecture.md](docs/architecture.md), [docs/invariants.md](docs/invariants.md), and [docs/telemetry.md](docs/telemetry.md) before changing protocol types, transport security, tab ownership, managed policies, or telemetry:

1. **Pure Rust 2024:** Zero `unsafe`, zero `#[allow(...)]` or `#[expect(...)]`, zero `unwrap()`/`expect()`/`panic!()` in libraries or binaries, zero OpenSSL/`native-tls`.
2. **Bun + strict TypeScript:** Zero `any`, zero `npm`/`yarn`/`pnpm`/`eslint`/`prettier`.
3. **Isolated real-browser tests:** Browser E2E tests must use isolated temporary profiles with `chromiumSandbox: true` and never touch the developer's live browser profile.
4. **License & attribution hygiene:** Preserve `LICENSE`, `NOTICE`, and SPDX headers; verify `cargo deny check licenses sources bans` stays green.
5. **Signed commits & PRs:** Sign commits (`git commit -S`), use Conventional Commits (`feat:`, `fix:`, `docs:`, `test:`, `ci:`, `chore:`), and keep `just verify` green.
