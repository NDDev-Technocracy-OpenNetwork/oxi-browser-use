# Telemetry Modes & Local Redacted Diagnostics

`oxi-browser-use` ships with **zero built-in third-party external telemetry** and enforces three explicit, atomically switched modes (`CollectionEpoch` prevents late writes across mode transitions):

| Mode | Central / OTLP Telemetry Export | Local Diagnostic Artifacts | Permitted Fields |
|---|---|---|---|
| **`off`** | None (zero collection) | None | None |
| **`standard`** *(default)* | Optional metadata-only operational counters & traces via pluggable adapter (never raw URLs, HTML, DOM, cookies, prompts, screenshots, or PII) | Minimal bounded status/error codes only | `event_name`, `device_id`, `browser_channel`, `profile_key` (opaque), `outcome`, `refusal_code`, `duration_ms`, `tab_count`, `session_count`, `host_version`, `extension_version` |
| **`full`** *(explicit opt-in)* | Same bounded metadata-only counters as `standard` — **raw page payloads, credentials, and private data are NEVER exported centrally** | Opt-in local `0600` redacted diagnostic journal & bounded action timelines with explicit retention policy (`max_age_hours`, `max_bytes`) | Redacted action timelines, scrubbed console/network summaries (secret headers, cookies, tokens, URL query secrets, and protected domains stripped/tainted fail-closed) |

## OTLP/HTTP Export Formats

`oxi-browser-use-client::telemetry_adapter` serializes bounded, sanitized operational records for OTLP/HTTP `/v1/logs` receivers without performing network I/O, spawning background tasks, or installing a global tracing subscriber:

- **OTLP/HTTP binary Protocol Buffers *(default)*:** `Content-Type: application/x-protobuf` (`OTLP_PROTOBUF_CONTENT_TYPE`) targeting `/v1/logs`. Call `OtlpMetadataRecord::encode_otlp_protobuf` or `BoundedTelemetrySink::drain_otlp_protobuf` to produce standard OpenTelemetry OTLP v1 `ExportLogsServiceRequest` binary bytes compatible with OTLP/HTTP collectors (including Vector's `opentelemetry` HTTP receiver).
- **OTLP/HTTP JSON *(compatibility)*:** `Content-Type: application/json` (`OTLP_JSON_CONTENT_TYPE`) targeting `/v1/logs`. `OtlpMetadataRecord::encode_batch` and `BoundedTelemetrySink::drain_otlp_json` remain supported with identical sanitized fields, severity mapping (`INFO`/`WARN`/`ERROR`), instrumentation scope metadata, resource attributes (`service.name`, `service.version`, optional `device.id`), and saturated signed 64-bit integer counts (`duration_ms`, `tab_count`, `session_count`).
- **Typed accessors for custom pipelines:** Rust embedders bridging `OtlpMetadataRecord` into custom pipelines can read `OtlpMetadataRecord::time_unix_nano`, `OtlpMetadataRecord::event`, and `OtlpResourceMetadata::{service_name, service_version, device_id}` directly.

## Retention & Redaction Guarantees

- Switching to `off` increments the atomic `CollectionEpoch` immediately so in-flight async tasks cannot flush stale records.
- Local `full` diagnostic files live under `0700` directories with `0600` file permissions and automatic size/age rotation (`retention_hours`, `max_bytes`).
- Protected/private domains suppress detailed recording even in `full` mode, emitting only `{"private": true}` structural markers.
- Embedders wire central operational telemetry strictly through the metadata-only observer hook; standalone OSS runs cleanly with zero telemetry backend.
