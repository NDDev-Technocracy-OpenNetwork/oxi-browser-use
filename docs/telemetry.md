# Telemetry Modes & Local Redacted Diagnostics

`oxi-browser-use` ships with **zero built-in third-party external telemetry** and enforces three explicit, atomically switched modes (`CollectionEpoch` prevents late writes across mode transitions):

| Mode | Central / OTLP Telemetry Export | Local Diagnostic Artifacts | Permitted Fields |
|---|---|---|---|
| **`off`** | None (zero collection) | None | None |
| **`standard`** *(default)* | Optional metadata-only operational counters & traces via pluggable adapter (never raw URLs, HTML, DOM, cookies, prompts, screenshots, or PII) | Minimal bounded status/error codes only | `event_name`, `device_id`, `browser_channel`, `profile_key` (opaque), `outcome`, `refusal_code`, `duration_ms`, `tab_count`, `session_count`, `host_version`, `extension_version` |
| **`full`** *(explicit opt-in)* | Same bounded metadata-only counters as `standard` — **raw page payloads, credentials, and private data are NEVER exported centrally** | Opt-in local `0600` redacted diagnostic journal & bounded action timelines with explicit retention policy (`max_age_hours`, `max_bytes`) | Redacted action timelines, scrubbed console/network summaries (secret headers, cookies, tokens, URL query secrets, and protected domains stripped/tainted fail-closed) |

## Retention & Redaction Guarantees

- Switching to `off` increments the atomic `CollectionEpoch` immediately so in-flight async tasks cannot flush stale records.
- Local `full` diagnostic files live under `0700` directories with `0600` file permissions and automatic size/age rotation (`retention_hours`, `max_bytes`).
- Protected/private domains suppress detailed recording even in `full` mode, emitting only `{"private": true}` structural markers.
- Embedders wire central operational telemetry strictly through the metadata-only observer hook; standalone OSS runs cleanly with zero telemetry backend.
