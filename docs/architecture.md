# Architecture

`oxi-browser-use` implements one shared engine and wire protocol with two clean entry modes:

1. **Standalone OSS entry (`oxi-browser-use`):** CLI, optional opt-in stdio MCP (`oxi-browser-use mcp`), per-user local multi-profile daemon, Chrome Native Messaging bridge, generic hub router, and `oxi-browser-use-client` Rust SDK.
2. **Embedded / fleet CLI entry:** External orchestrators or fleet CLIs depend directly on `oxi-browser-use-contract`, `oxi-browser-use-transport`, and `oxi-browser-use-client` without duplicating the engine or coupling core crates to host infrastructure.

## Component Boundaries

```text
Caller (CLI / MCP / Embedded Rust Client)
   │  (AF_UNIX control socket or SSH-tunneled Router socket)
   ▼
Hub Router (optional cross-device multiplexer, caller ACL + task identity)
   │  (authenticated SSH tunnel / Unix stream, zero public listeners)
   ▼
Local Device Daemon (`oxi-browser-use daemon`, per-user 0700/0600 AF_UNIX)
   ├── Multi-browser / multi-profile registry: `(device, browser, profile)`
   ├── Session-scoped CDP WS (`cdp.sock`, `/session/<128-bit-token>`, Origin rejected)
   ├── Per-session isolated Bun executor (`env_clear()`, stock `playwright-core`)
   └── Thin Chrome Native Messaging Bridge (`native-bridge`, one per active profile)
          │  (Chrome stdio Native Messaging, 500 KiB chunking / 32 MiB drain)
          ▼
Minimal MV3 Chromium Extension (`packages/extension`)
   └── Creation-time isolated tab groups + explicit owner handoff
```

## Crate Responsibilities

- **`oxi-browser-use-contract`:** Zero internal dependencies. Defines wire protocol v1 (`Request`, `Reply`, `TargetRef`, `TaskIdentity`, `OwnedSession`, `Refusal`, `TelemetryMode`, `Settings`, `CleanupReport`, `DoctorReport`) and exports TypeScript bindings via `ts-rs`.
- **`oxi-browser-use-transport`:** Zero `unsafe`. Abstracts cross-platform `AF_UNIX` stream sockets, length-prefixed Native Messaging frames, bounded newline JSON framing, and pluggable SSH/Unix-socket remote tunnel adapters.
- **`oxi-browser-use-client`:** Pure async SDK (`OxiBrowserUse` trait). Holds bounded concurrency semaphores and cancellation tokens; installs no global tracing subscriber.
- **`oxi-browser-use`:** Binary & host library providing CLI, `daemon`, `native-bridge`, `router`, optional `mcp`, `install`, `doctor`, and atomic `previous`/`current` upgrade handoff.
- **`oxi-browser-use-tools`:** Pure-Rust CRX3 signing (`aws-lc-rs` + `prost`), Omaha v2 `update.xml` generation (`quick-xml`), `ts-rs` drift verification, and release artifact assembly.

## Executor logs and extraction

In a snippet, `getLatestLogs()` returns an immediate array snapshot. Use
`await getLatestLogs()` to wait up to 250 ms for pending HTTP error diagnostics and
receive a refreshed snapshot. Saving the array in `state` preserves the original entries
for synchronous reads. Awaiting it in a later execution uses that execution's step
recorder and cancellation signal. Repeated awaits in one execution share one refresh.
The exported `getLatestLogs(session, options)` stays synchronous.

The collector retains status information even when it omits a body. It reads at most four
error bodies concurrently and requires a known, uncompressed size of at most 64 KiB
(16 KiB without a media type). It scrubs diagnostic text before retaining up to 2,048
characters. A timed-out Playwright operation keeps its slot until it settles.

`getPageMarkdown()` and `getCleanHTML()` skip child extraction when a selector scopes
the request or the main output already fills `maxChars`. Otherwise they inspect at most
32 child candidates and capture up to eight visible frames. Each child has a 500 ms
deadline and limits of 4,096 traversal steps and 65,536 characters. The shared limits
are two seconds, 16,384 steps and 262,144 characters. The character budgets cover
child DOM strings plus the document title and URL and the embedding element's title
and source. They count string characters returned by the browser callbacks before
rendering, excluding protocol framing. These limits apply to child work.
They cannot cancel a browser call already in progress. Truncated output includes a
marker when space permits.
