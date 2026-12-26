# Architecture

`oxi-browser-use` implements one shared engine and wire protocol with two clean entry modes:

1. **Standalone OSS entry (`oxi-browser-use`):** CLI, optional opt-in stdio MCP (`oxi-browser-use mcp`), per-user local multi-profile daemon, Chrome Native Messaging bridge, generic hub router, and `oxi-browser-use-client` Rust SDK.
2. **Embedded / fleet CLI entry:** External orchestrators or fleet CLIs depend directly on `oxi-browser-use-contract`, `oxi-browser-use-transport`, and `oxi-browser-use-client` without duplicating the engine or coupling core crates to host infrastructure.

## Page actions and local artifacts

The Rust page engine fills a resolved non-secret control directly. It checks the
focus chain through shadow hosts and rechecks the control after the cancelable
`beforeinput` event. Preparation never clears the field. Cancellation or a focus
change before the write stops both replacement and explicit deletion. An
accepted edit sets the text once and sends synthetic notifications. Page scripts
can still change content or focus. A failure after the write does not roll it
back, so check the result before retrying.
The separate blind login implementation is unchanged.

Capture a new snapshot after a main-frame history change, even if the same nodes
remain on screen. In a connected session, an iframe navigation invalidates that
frame's references even when its URL stays the same. Other frames retain their
references. An out-of-process iframe with an unavailable or mismatched frame
tree is omitted from the snapshot.

Across CLI connections, a saved reference must resolve its original backend
node in the matching frame ID and URL. A CSS hint alone is insufficient.
Inline iframe descendants inherit their document's frame identity. A nested
document in an out-of-process iframe keeps its own ID and URL. The outer frame
only identifies the attached session to revalidate. An unlinked accessibility
root without a provable document identity cannot supply actionable references.

The CLI checks the current history entry on one node per frame and can try
one distinct node if the first probe fails or returns no entry. If a probe
fails and neither node supplies an ID, export stops. Capture a fresh snapshot
once the page settles. The CLI never retries an action. A recorded entry ID
must match on reuse. If the browser explicitly supplies no entry or an older
file has no entry ID, the client cannot distinguish identical URLs on a
surviving node across connections. For a nested document in an out-of-process
iframe the CLI withholds the backend node ID in that case. Other controls
remain usable. Recapture after navigation.

For CLI snapshot reference files and CLI or MCP screenshots, the host holds
directory handles from preflight through publication. Linux requires accessible
`/proc/self/fd` to resolve children relative to the verified handles. macOS
checks directory identities and refuses symlinks during opens. It detects
directory changes at the checks, but directory creation and the final rename
resolve pathnames again. A concurrent change during either operation is outside
that guarantee. Mode `0600` controls file access and cannot pin an ancestor.

On macOS, use file output only in a directory tree under your exclusive control.
Otherwise consume the result in memory. For the CLI, use `--json page snapshot`
without `--refs-out` or `--json page screenshot` without `--out`. For MCP, use
`page_snapshot` or omit `output_path` from `page_screenshot`. Keep the returned
references and image data out of logs.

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
