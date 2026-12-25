set shell := ["bash", "-euo", "pipefail", "-c"]

[private]
default:
    @just --list

# Format all Rust and TypeScript/JSON sources
fix:
    cargo fmt --all
    bun run format

# Offline formatting, forbidden pattern, OpenSSL, and package-manager hygiene checks
check-hygiene:
    cargo fmt --all -- --check
    @if grep -rnE '#!?\[\s*(allow|expect)\(' crates/; then echo "FAIL: allow/expect attributes are forbidden" >&2; exit 1; fi
    @if grep -rnE '\bunsafe\b' crates/; then echo "FAIL: forbidden unsafe keyword found" >&2; exit 1; fi
    @if [ -f Cargo.lock ] && grep -qE '^name = "(openssl|openssl-sys|native-tls)"' Cargo.lock; then echo "FAIL: forbidden OpenSSL or native-tls dependency found in Cargo.lock" >&2; exit 1; fi
    @if [ -f package-lock.json ] || [ -f yarn.lock ] || [ -f pnpm-lock.yaml ]; then echo "FAIL: forbidden JS lockfile present (use bun.lock only)" >&2; exit 1; fi
    @if command -v actionlint >/dev/null 2>&1; then actionlint -color=false; fi
    @echo "CHECK_HYGIENE_OK"

# Full Rust and TypeScript static checks
check: check-hygiene
    cargo clippy --workspace --all-targets --locked -- -D warnings
    cargo clippy --workspace --lib --bins --locked -- -D warnings -D clippy::unwrap_used -D clippy::expect_used -D clippy::panic -D clippy::todo -D clippy::unimplemented
    RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --locked
    cargo run --locked -p oxi-browser-use-tools -- ts-bindings --check packages/extension/src/contract.generated.ts --executor-check packages/executor/src/contract.generated.ts
    @if command -v cargo-deny >/dev/null 2>&1; then cargo deny check licenses sources bans; fi
    bun run check

# Run Rust workspace tests and Bun/TypeScript unit tests
test:
    cargo test --workspace --locked
    bun run test

# Run a single Rust crate test target
[positional-arguments]
test-one package test_name *args:
    cargo test -p {{ package }} --test {{ test_name }} --locked -- "$@"

# Drive the real daemon, extension, and executor in a sandboxed Chrome with a temporary profile
e2e:
    cargo build --locked --bin oxi-browser-use
    bun run build
    OXI_E2E=1 xvfb-run -a -s "-screen 0 1600x1200x24" bun test packages/executor/src/e2e_integrated.test.ts packages/executor/src/e2e_page_parity.test.ts

# Build release CLI/host binary and MV3 extension bundle
build:
    cargo build --release --locked --bin oxi-browser-use
    bun run build

# Run local synthetic benchmarks
bench:
    bun run bench

# Full verification suite
verify: check test build
