//! Metadata-only bridge from [`TelemetryObserver`] to OpenTelemetry OTLP/HTTP logs.
//!
//! [`BoundedTelemetrySink`] buffers sanitized events in memory. The embedder drains them as
//! OTLP/HTTP binary Protocol Buffers (`application/x-protobuf`, default) or OTLP/JSON
//! (`application/json`, compatibility) bytes and sends those to its own `/v1/logs` collector.
//! This module performs no network I/O, spawns no tasks, and installs no tracing subscriber.
//!
//! Every string passes [`sanitize_bounded_label`] before it is stored, allowing bounded
//! operational identifiers (`[A-Za-z0-9._-]`, `<= 64` bytes) such as device IDs, channel
//! names, versions, and task IDs while rejecting URLs, email addresses, IPv4/IPv6 addresses,
//! headers, markup, credential keywords, known token prefixes, JWT shapes, and opaque
//! key/digest runs (`>= 32` alphanumeric chars). `standard` and `full` mode export exactly
//! the same fields.

use std::collections::VecDeque;
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{SystemTime, UNIX_EPOCH};

use opentelemetry_proto::tonic::collector::logs::v1::ExportLogsServiceRequest;
use opentelemetry_proto::tonic::common::v1::{AnyValue, InstrumentationScope, KeyValue, any_value};
use opentelemetry_proto::tonic::logs::v1::{LogRecord, ResourceLogs, ScopeLogs, SeverityNumber};
use opentelemetry_proto::tonic::resource::v1::Resource;
use oxi_browser_use_contract::{BrowserChannel, TelemetryMode};
use prost::Message as _;
use serde_json::{Value, json};

use crate::{MAX_TELEMETRY_LABEL_BYTES, TelemetryEvent, TelemetryObserver, TelemetryOutcome};

/// HTTP `Content-Type` header value for OTLP/HTTP binary Protocol Buffers (`/v1/logs`).
pub const OTLP_PROTOBUF_CONTENT_TYPE: &str = "application/x-protobuf";

/// HTTP `Content-Type` header value for OTLP/HTTP JSON (`/v1/logs`).
pub const OTLP_JSON_CONTENT_TYPE: &str = "application/json";

/// Replacement for every label that fails [`sanitize_bounded_label`].
pub const REDACTED_LABEL: &str = "redacted";

/// Default ring-buffer capacity of [`BoundedTelemetrySink`].
pub const DEFAULT_MAX_TELEMETRY_EVENTS: usize = 1024;

/// OTLP instrumentation scope name of exported records.
const SCOPE_NAME: &str = env!("CARGO_PKG_NAME");

/// Version of this crate, reported as scope version and default service version.
const CRATE_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Alphanumeric runs of this length are treated as digests or opaque tokens.
const OPAQUE_RUN_BYTES: usize = 32;

/// Words that never belong in an operational label.
const FORBIDDEN_WORDS: [&str; 6] = [
    "authorization",
    "bearer",
    "cookie",
    "password",
    "secret",
    "token",
];

/// Token prefixes, matched at the start of a label and after every separator.
const FORBIDDEN_PREFIXES: [&str; 11] = [
    "sk-",
    "sk_",
    "ghp_",
    "gho_",
    "ghu_",
    "ghs_",
    "ghr_",
    "github_pat_",
    "glpat-",
    "xox",
    "eyj",
];

/// Contract refusal codes. They are exported as they are, including the one that names
/// the cookie policy.
const REFUSAL_CODES: [&str; 12] = [
    "device_sleeping",
    "unauthorized_caller",
    "browser_unavailable",
    "protected_domain",
    "cookie_policy_blocked",
    "cleanup_unconfirmed",
    "owner_review_required",
    "policy_unreadable",
    "handoff_in_progress",
    "invalid_configuration",
    "timeout",
    "target_not_found",
];

/// Return `raw` if it is a bounded operational label, and [`REDACTED_LABEL`] otherwise.
///
/// Accepted labels have 1 to [`MAX_TELEMETRY_LABEL_BYTES`] (`<= 64`) bytes of ASCII letters,
/// digits, `.`, `_`, and `-` (`[A-Za-z0-9._-]`), allowing operational identifiers such as
/// device IDs, channel names, versions, and task IDs. That alphabet alone rejects URLs, email
/// addresses, IPv6 addresses, headers, and markup. Labels of that alphabet are still replaced
/// when they parse as an IPv4 address or contain a credential keyword, a known token prefix,
/// a JWT shape, or an opaque key/digest run (`>= 32` alphanumeric chars). The offending text
/// is never truncated or partially kept.
#[must_use]
pub fn sanitize_bounded_label(raw: &str) -> &str {
    if is_safe_label(raw) {
        raw
    } else {
        REDACTED_LABEL
    }
}

fn is_safe_label(raw: &str) -> bool {
    if raw.is_empty()
        || raw.len() > MAX_TELEMETRY_LABEL_BYTES
        || !raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        || raw.parse::<Ipv4Addr>().is_ok()
    {
        return false;
    }
    let lower = raw.to_ascii_lowercase();
    if FORBIDDEN_WORDS.iter().any(|word| lower.contains(word)) {
        return false;
    }
    let has_token_prefix = std::iter::once(0)
        .chain(lower.match_indices(['.', '_', '-']).map(|(at, _)| at + 1))
        .filter_map(|start| lower.get(start..))
        .any(|rest| {
            FORBIDDEN_PREFIXES
                .iter()
                .any(|prefix| rest.starts_with(prefix))
        });
    let has_opaque_run = lower
        .split(['.', '_', '-'])
        .any(|run| run.len() >= OPAQUE_RUN_BYTES);
    !(has_token_prefix || has_opaque_run || is_jwt_shape(&lower))
}

/// Three long dot-separated segments, whatever their encoded header looks like.
fn is_jwt_shape(label: &str) -> bool {
    label.split('.').count() == 3 && label.split('.').all(|segment| segment.len() >= 10)
}

/// Return `raw` if it is a plain snake-case identifier, and [`REDACTED_LABEL`] otherwise.
fn sanitize_identifier(raw: &str) -> &str {
    if raw
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
    {
        sanitize_bounded_label(raw)
    } else {
        REDACTED_LABEL
    }
}

fn sanitize_refusal_code(raw: &str) -> &str {
    if REFUSAL_CODES.contains(&raw) {
        raw
    } else {
        sanitize_identifier(raw)
    }
}

/// Sanitized OTLP resource describing the exporting process.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OtlpResourceMetadata {
    service_name: String,
    service_version: String,
    device_id: Option<String>,
}

impl Default for OtlpResourceMetadata {
    fn default() -> Self {
        Self::new("oxi-browser-use", CRATE_VERSION)
    }
}

impl OtlpResourceMetadata {
    /// Describe the exporting service. Both labels are sanitized.
    #[must_use]
    pub fn new(service_name: &str, service_version: &str) -> Self {
        Self {
            service_name: sanitize_bounded_label(service_name).to_owned(),
            service_version: sanitize_bounded_label(service_version).to_owned(),
            device_id: None,
        }
    }

    /// Attach the logical identifier of the exporting device. The label is sanitized.
    #[must_use]
    pub fn with_device_id(mut self, device_id: &str) -> Self {
        self.device_id = Some(sanitize_bounded_label(device_id).to_owned());
        self
    }

    /// Return the sanitized `service.name` resource attribute.
    #[must_use]
    pub fn service_name(&self) -> &str {
        &self.service_name
    }

    /// Return the sanitized `service.version` resource attribute.
    #[must_use]
    pub fn service_version(&self) -> &str {
        &self.service_version
    }

    /// Return the sanitized optional `device.id` resource attribute.
    #[must_use]
    pub fn device_id(&self) -> Option<&str> {
        self.device_id.as_deref()
    }

    fn to_otlp(&self) -> Value {
        let mut attributes = vec![
            string_attribute("service.name", &self.service_name),
            string_attribute("service.version", &self.service_version),
        ];
        if let Some(device_id) = &self.device_id {
            attributes.push(string_attribute("device.id", device_id));
        }
        json!({ "attributes": attributes })
    }

    fn to_otlp_proto(&self) -> Resource {
        let mut attributes = vec![
            proto_string_attribute("service.name", &self.service_name),
            proto_string_attribute("service.version", &self.service_version),
        ];
        if let Some(device_id) = &self.device_id {
            attributes.push(proto_string_attribute("device.id", device_id));
        }
        Resource {
            attributes,
            dropped_attributes_count: 0,
            entity_refs: Vec::new(),
        }
    }
}

/// One sanitized operational event, ready to be encoded as an OTLP log record.
///
/// It can only be created through [`Self::from_event`], so holding a record proves that its
/// labels were sanitized.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OtlpMetadataRecord {
    time_unix_nano: u64,
    event: TelemetryEvent,
}

impl OtlpMetadataRecord {
    /// Sanitize `event`, observed at `time_unix_nano` (`0` if unknown).
    #[must_use]
    pub fn from_event(event: &TelemetryEvent, time_unix_nano: u64) -> Self {
        Self {
            time_unix_nano,
            // Exhaustive on purpose: a new event field must be reviewed here before export.
            event: TelemetryEvent {
                event_name: sanitize_identifier(&event.event_name).to_owned(),
                device_id: event
                    .device_id
                    .as_deref()
                    .map(|label| sanitize_bounded_label(label).to_owned()),
                browser_channel: event.browser_channel,
                outcome: event.outcome,
                refusal_code: event
                    .refusal_code
                    .as_deref()
                    .map(|code| sanitize_refusal_code(code).to_owned()),
                duration_ms: event.duration_ms,
                tab_count: event.tab_count,
                session_count: event.session_count,
            },
        }
    }

    /// Return the sanitized event.
    #[must_use]
    pub const fn event(&self) -> &TelemetryEvent {
        &self.event
    }

    /// Return the Unix timestamp in nanoseconds when the event was observed (`0` if unknown).
    #[must_use]
    pub const fn time_unix_nano(&self) -> u64 {
        self.time_unix_nano
    }

    /// Encode this record as an OTLP/JSON `LogRecord`.
    #[must_use]
    pub fn to_otlp_log_record(&self) -> Value {
        let event = &self.event;
        let (severity_number, severity_text, outcome) = outcome_metadata(event.outcome);
        let mut attributes = vec![
            string_attribute("event_name", &event.event_name),
            string_attribute("outcome", outcome),
            int_attribute("duration_ms", event.duration_ms),
        ];
        let labels = [
            ("device_id", event.device_id.as_deref()),
            ("browser_channel", event.browser_channel.map(channel_label)),
            ("refusal_code", event.refusal_code.as_deref()),
        ];
        attributes.extend(
            labels
                .into_iter()
                .filter_map(|(key, value)| value.map(|value| string_attribute(key, value))),
        );
        let counts = [
            ("tab_count", event.tab_count),
            ("session_count", event.session_count),
        ];
        attributes.extend(counts.into_iter().filter_map(|(key, count)| {
            count.map(|count| int_attribute(key, u64::try_from(count).unwrap_or(u64::MAX)))
        }));
        // OTLP/JSON encodes 64-bit integers as decimal strings and enums as numbers.
        let time = self.time_unix_nano.to_string();
        json!({
            "timeUnixNano": time,
            "observedTimeUnixNano": time,
            "severityNumber": severity_number as i32,
            "severityText": severity_text,
            "eventName": event.event_name,
            "body": { "stringValue": event.event_name },
            "attributes": attributes,
        })
    }

    fn to_otlp_proto_log_record(&self) -> LogRecord {
        let event = &self.event;
        let (severity_number, severity_text, outcome) = outcome_metadata(event.outcome);
        let mut attributes = vec![
            proto_string_attribute("event_name", &event.event_name),
            proto_string_attribute("outcome", outcome),
            proto_int_attribute("duration_ms", event.duration_ms),
        ];
        let labels = [
            ("device_id", event.device_id.as_deref()),
            ("browser_channel", event.browser_channel.map(channel_label)),
            ("refusal_code", event.refusal_code.as_deref()),
        ];
        attributes.extend(
            labels
                .into_iter()
                .filter_map(|(key, value)| value.map(|value| proto_string_attribute(key, value))),
        );
        let counts = [
            ("tab_count", event.tab_count),
            ("session_count", event.session_count),
        ];
        attributes.extend(counts.into_iter().filter_map(|(key, count)| {
            count.map(|count| proto_int_attribute(key, u64::try_from(count).unwrap_or(u64::MAX)))
        }));
        LogRecord {
            time_unix_nano: self.time_unix_nano,
            observed_time_unix_nano: self.time_unix_nano,
            severity_number: severity_number as i32,
            severity_text: severity_text.to_owned(),
            body: Some(proto_string_value(&event.event_name)),
            attributes,
            dropped_attributes_count: 0,
            flags: 0,
            trace_id: Vec::new(),
            span_id: Vec::new(),
            event_name: event.event_name.clone(),
        }
    }

    /// Encode `records` as one OTLP/HTTP binary protobuf `ExportLogsServiceRequest`.
    ///
    /// Send the bytes to the `/v1/logs` endpoint of an OTLP/HTTP collector with content type
    /// [`OTLP_PROTOBUF_CONTENT_TYPE`] (`application/x-protobuf`).
    #[must_use]
    pub fn encode_otlp_protobuf(resource: &OtlpResourceMetadata, records: &[Self]) -> Vec<u8> {
        let log_records = records.iter().map(Self::to_otlp_proto_log_record).collect();
        let request = ExportLogsServiceRequest {
            resource_logs: vec![ResourceLogs {
                resource: Some(resource.to_otlp_proto()),
                scope_logs: vec![ScopeLogs {
                    scope: Some(InstrumentationScope {
                        name: SCOPE_NAME.to_owned(),
                        version: CRATE_VERSION.to_owned(),
                        attributes: Vec::new(),
                        dropped_attributes_count: 0,
                    }),
                    log_records,
                    schema_url: String::new(),
                }],
                schema_url: String::new(),
            }],
        };
        request.encode_to_vec()
    }

    /// Encode `records` as one OTLP/JSON `ExportLogsServiceRequest`.
    ///
    /// Send the bytes to the `/v1/logs` endpoint of an OTLP/HTTP collector with content type
    /// [`OTLP_JSON_CONTENT_TYPE`] (`application/json`).
    pub fn encode_batch(
        resource: &OtlpResourceMetadata,
        records: &[Self],
    ) -> Result<Vec<u8>, serde_json::Error> {
        let log_records: Vec<Value> = records.iter().map(Self::to_otlp_log_record).collect();
        serde_json::to_vec(&json!({
            "resourceLogs": [{
                "resource": resource.to_otlp(),
                "scopeLogs": [{
                    "scope": { "name": SCOPE_NAME, "version": CRATE_VERSION },
                    "logRecords": log_records,
                }],
            }],
        }))
    }
}

const fn outcome_metadata(
    outcome: TelemetryOutcome,
) -> (SeverityNumber, &'static str, &'static str) {
    match outcome {
        TelemetryOutcome::Ok => (SeverityNumber::Info, "INFO", "ok"),
        TelemetryOutcome::Refused => (SeverityNumber::Warn, "WARN", "refused"),
        TelemetryOutcome::Error => (SeverityNumber::Error, "ERROR", "error"),
    }
}

/// OTLP integers are signed, so larger values saturate.
fn saturate_i64(value: u64) -> i64 {
    i64::try_from(value).unwrap_or(i64::MAX)
}

fn string_attribute(key: &str, value: &str) -> Value {
    json!({ "key": key, "value": { "stringValue": value } })
}

fn int_attribute(key: &str, value: u64) -> Value {
    json!({ "key": key, "value": { "intValue": saturate_i64(value).to_string() } })
}

fn proto_string_value(value: &str) -> AnyValue {
    AnyValue {
        value: Some(any_value::Value::StringValue(value.to_owned())),
    }
}

fn proto_string_attribute(key: &str, value: &str) -> KeyValue {
    KeyValue {
        key: key.to_owned(),
        value: Some(proto_string_value(value)),
        key_strindex: 0,
    }
}

fn proto_int_attribute(key: &str, value: u64) -> KeyValue {
    KeyValue {
        key: key.to_owned(),
        value: Some(AnyValue {
            value: Some(any_value::Value::IntValue(saturate_i64(value))),
        }),
        key_strindex: 0,
    }
}

const fn channel_label(channel: BrowserChannel) -> &'static str {
    match channel {
        BrowserChannel::ChromeBeta => "chrome-beta",
        BrowserChannel::Chrome => "chrome",
        BrowserChannel::ChromeDev => "chrome-dev",
        BrowserChannel::ChromeCanary => "chrome-canary",
        BrowserChannel::ChromeForTesting => "chrome-for-testing",
        BrowserChannel::Chromium => "chromium",
        BrowserChannel::Edge => "edge",
        BrowserChannel::Brave => "brave",
    }
}

fn unix_time_nanos() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|elapsed| u64::try_from(elapsed.as_nanos()).ok())
        .unwrap_or(0)
}

#[derive(Debug)]
struct SinkState {
    mode: TelemetryMode,
    records: VecDeque<OtlpMetadataRecord>,
}

/// Bounded in-memory [`TelemetryObserver`] that drops the oldest record when full.
///
/// Recording never blocks on I/O. The sink has its own [`TelemetryMode`], because one sink
/// may observe several clients. Switch it together with the clients: only the switch on the
/// sink discards what is already buffered.
#[derive(Debug)]
pub struct BoundedTelemetrySink {
    max_events: usize,
    dropped: AtomicU64,
    /// Mode and buffer share one lock, so no record can slip in after a switch to `off`.
    state: Mutex<SinkState>,
}

impl Default for BoundedTelemetrySink {
    fn default() -> Self {
        Self::new(DEFAULT_MAX_TELEMETRY_EVENTS)
    }
}

impl BoundedTelemetrySink {
    /// Create a sink in `standard` mode holding up to `max_events` records (at least `1`).
    #[must_use]
    pub fn new(max_events: usize) -> Self {
        Self {
            max_events: max_events.max(1),
            dropped: AtomicU64::new(0),
            state: Mutex::new(SinkState {
                mode: TelemetryMode::Standard,
                records: VecDeque::new(),
            }),
        }
    }

    /// Set the initial [`TelemetryMode`].
    #[must_use]
    pub fn with_mode(self, mode: TelemetryMode) -> Self {
        self.set_mode(mode);
        self
    }

    /// Switch the [`TelemetryMode`]. `off` also discards all buffered records.
    pub fn set_mode(&self, mode: TelemetryMode) {
        let mut state = self.lock();
        state.mode = mode;
        if mode == TelemetryMode::Off {
            state.records = VecDeque::new();
        }
    }

    /// Return the active [`TelemetryMode`].
    #[must_use]
    pub fn mode(&self) -> TelemetryMode {
        self.lock().mode
    }

    /// Return the number of buffered records.
    #[must_use]
    pub fn len(&self) -> usize {
        self.lock().records.len()
    }

    /// Whether no record is buffered.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Return how many records were lost because the buffer was full.
    ///
    /// Events ignored or discarded by `off` mode are not counted.
    #[must_use]
    pub fn dropped_count(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }

    /// Take all buffered records, oldest first.
    #[must_use]
    pub fn drain(&self) -> Vec<OtlpMetadataRecord> {
        std::mem::take(&mut self.lock().records).into()
    }

    /// Take all buffered records as one OTLP/HTTP binary protobuf batch, or `None` if there are
    /// none.
    ///
    /// Send the bytes to the `/v1/logs` endpoint of an OTLP/HTTP collector with content type
    /// [`OTLP_PROTOBUF_CONTENT_TYPE`] (`application/x-protobuf`). The records leave the buffer,
    /// so the caller decides whether to retry a failed upload.
    #[must_use]
    pub fn drain_otlp_protobuf(&self, resource: &OtlpResourceMetadata) -> Option<Vec<u8>> {
        let records = self.drain();
        if records.is_empty() {
            return None;
        }
        Some(OtlpMetadataRecord::encode_otlp_protobuf(resource, &records))
    }

    /// Take all buffered records as one OTLP/JSON batch, or `None` if there are none.
    ///
    /// Send the bytes to the `/v1/logs` endpoint of an OTLP/HTTP collector with content type
    /// [`OTLP_JSON_CONTENT_TYPE`] (`application/json`). The records leave the buffer, so the
    /// caller decides whether to retry a failed upload.
    pub fn drain_otlp_json(
        &self,
        resource: &OtlpResourceMetadata,
    ) -> Result<Option<Vec<u8>>, serde_json::Error> {
        let records = self.drain();
        if records.is_empty() {
            return Ok(None);
        }
        OtlpMetadataRecord::encode_batch(resource, &records).map(Some)
    }

    fn lock(&self) -> MutexGuard<'_, SinkState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl TelemetryObserver for BoundedTelemetrySink {
    fn record(&self, event: TelemetryEvent) {
        let mut state = self.lock();
        // `full` only adds local diagnostics, which never reach this sink.
        match state.mode {
            TelemetryMode::Off => return,
            TelemetryMode::Standard | TelemetryMode::Full => {}
        }
        if state.records.len() >= self.max_events {
            state.records.pop_front();
            self.dropped.fetch_add(1, Ordering::Relaxed);
        }
        state
            .records
            .push_back(OtlpMetadataRecord::from_event(&event, unix_time_nanos()));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::refusal_code;
    use oxi_browser_use_contract::Refusal;

    #[test]
    fn ordinary_labels_pass_unchanged() {
        for label in [
            "open_session",
            "spoke-a",
            "desk-1.lab",
            "task-7",
            "0.1.0",
            "3f0c1a52-9d1e-4a77-8a55-0d3c5a1b2c3d",
        ] {
            assert_eq!(sanitize_bounded_label(label), label);
        }
    }

    #[test]
    fn ipv4_and_ipv6_addresses_are_redacted() {
        for ip in [
            "0.0.0.0",
            "10.0.0.1",
            "127.0.0.1",
            "192.168.1.1",
            "255.255.255.255",
            "::1",
            "2001:db8::1",
        ] {
            assert_eq!(sanitize_bounded_label(ip), REDACTED_LABEL);
        }
        assert_eq!(sanitize_bounded_label("0.1.0"), "0.1.0");
        assert_eq!(sanitize_bounded_label("desk-1.lab"), "desk-1.lab");

        let event = TelemetryEvent {
            device_id: Some("10.0.0.1".to_owned()),
            ..TelemetryEvent::new("status", TelemetryOutcome::Ok, 1)
        };
        let record = OtlpMetadataRecord::from_event(&event, 0);
        assert_eq!(record.event().device_id.as_deref(), Some(REDACTED_LABEL));
    }

    #[test]
    fn contract_refusal_codes_survive_sanitizing() {
        let refusal = Refusal::CookiePolicyBlocked {
            method: String::new(),
        };
        let event = TelemetryEvent::new("open_session", TelemetryOutcome::Refused, 1)
            .with_refusal_code(Some(refusal_code(&refusal)));
        let record = OtlpMetadataRecord::from_event(&event, 0);
        assert_eq!(record.event(), &event);
        let missing = Refusal::TargetNotFound {
            reason: "no_matching_tab".to_owned(),
        };
        let missing_event = TelemetryEvent::new("attach_owner_tab", TelemetryOutcome::Refused, 1)
            .with_refusal_code(Some(refusal_code(&missing)));
        assert_eq!(
            OtlpMetadataRecord::from_event(&missing_event, 0).event(),
            &missing_event
        );
        assert_eq!(sanitize_bounded_label("cookie_jar"), REDACTED_LABEL);
        assert_eq!(sanitize_refusal_code("cookie_jar"), REDACTED_LABEL);
    }

    #[test]
    fn channel_labels_match_the_wire_contract() {
        for channel in [
            BrowserChannel::ChromeBeta,
            BrowserChannel::Chrome,
            BrowserChannel::ChromeDev,
            BrowserChannel::ChromeCanary,
            BrowserChannel::ChromeForTesting,
            BrowserChannel::Chromium,
            BrowserChannel::Edge,
            BrowserChannel::Brave,
        ] {
            let wire = serde_json::to_value(channel).expect("serialize channel");
            assert_eq!(wire, channel_label(channel));
        }
    }

    #[test]
    fn content_types_and_typed_getters_expose_sanitized_metadata() {
        assert_eq!(OTLP_PROTOBUF_CONTENT_TYPE, "application/x-protobuf");
        assert_eq!(OTLP_JSON_CONTENT_TYPE, "application/json");

        let default_resource = OtlpResourceMetadata::default();
        assert_eq!(default_resource.service_name(), "oxi-browser-use");
        assert_eq!(default_resource.service_version(), CRATE_VERSION);
        assert_eq!(default_resource.device_id(), None);

        let custom = OtlpResourceMetadata::new("fleet-cli", "1.2.3").with_device_id("hub-1");
        assert_eq!(custom.service_name(), "fleet-cli");
        assert_eq!(custom.service_version(), "1.2.3");
        assert_eq!(custom.device_id(), Some("hub-1"));

        let hostile = OtlpResourceMetadata::new("https://evil.example", "10.0.0.1")
            .with_device_id("2001:db8::1");
        assert_eq!(hostile.service_name(), REDACTED_LABEL);
        assert_eq!(hostile.service_version(), REDACTED_LABEL);
        assert_eq!(hostile.device_id(), Some(REDACTED_LABEL));

        let record = OtlpMetadataRecord::from_event(
            &TelemetryEvent::new("status", TelemetryOutcome::Ok, 7),
            1_700_000_000_000_000_009,
        );
        assert_eq!(record.time_unix_nano(), 1_700_000_000_000_000_009);
    }

    #[test]
    fn encode_otlp_protobuf_roundtrips_all_outcomes_and_saturation() {
        let resource = OtlpResourceMetadata::new("fleet-cli", "1.2.3").with_device_id("hub");
        let records = [
            OtlpMetadataRecord::from_event(
                &TelemetryEvent::new("open_session", TelemetryOutcome::Ok, 12)
                    .with_device_id(Some("spoke-a"))
                    .with_browser_channel(Some(BrowserChannel::ChromeBeta))
                    .with_tab_count(Some(1))
                    .with_session_count(Some(2)),
                100,
            ),
            OtlpMetadataRecord::from_event(
                &TelemetryEvent::new("close_session", TelemetryOutcome::Refused, u64::MAX)
                    .with_device_id(Some("spoke-b"))
                    .with_browser_channel(Some(BrowserChannel::Brave))
                    .with_refusal_code(Some("cookie_policy_blocked"))
                    .with_tab_count(Some(usize::MAX)),
                200,
            ),
            OtlpMetadataRecord::from_event(
                &TelemetryEvent::new(
                    "revoke",
                    TelemetryOutcome::Error,
                    (i64::MAX as u64).saturating_add(1),
                )
                .with_session_count(Some(usize::MAX)),
                300,
            ),
        ];

        let bytes = OtlpMetadataRecord::encode_otlp_protobuf(&resource, &records);
        let decoded =
            ExportLogsServiceRequest::decode(bytes.as_slice()).expect("decode protobuf batch");
        assert_eq!(decoded.resource_logs.len(), 1);
        let resource_logs = &decoded.resource_logs[0];
        let decoded_resource = resource_logs.resource.as_ref().expect("resource present");
        assert_eq!(
            decoded_resource.attributes,
            vec![
                proto_string_attribute("service.name", "fleet-cli"),
                proto_string_attribute("service.version", "1.2.3"),
                proto_string_attribute("device.id", "hub"),
            ]
        );
        assert_eq!(resource_logs.scope_logs.len(), 1);
        let scope_logs = &resource_logs.scope_logs[0];
        let scope = scope_logs.scope.as_ref().expect("scope present");
        assert_eq!(scope.name, SCOPE_NAME);
        assert_eq!(scope.version, CRATE_VERSION);
        assert_eq!(scope_logs.log_records.len(), 3);

        let first = &scope_logs.log_records[0];
        assert_eq!(first.time_unix_nano, 100);
        assert_eq!(first.observed_time_unix_nano, 100);
        assert_eq!(first.severity_number, 9);
        assert_eq!(first.severity_text, "INFO");
        assert_eq!(first.event_name, "open_session");
        assert_eq!(first.body, Some(proto_string_value("open_session")));
        assert_eq!(
            first.attributes,
            vec![
                proto_string_attribute("event_name", "open_session"),
                proto_string_attribute("outcome", "ok"),
                proto_int_attribute("duration_ms", 12),
                proto_string_attribute("device_id", "spoke-a"),
                proto_string_attribute("browser_channel", "chrome-beta"),
                proto_int_attribute("tab_count", 1),
                proto_int_attribute("session_count", 2),
            ]
        );

        let second = &scope_logs.log_records[1];
        assert_eq!(second.time_unix_nano, 200);
        assert_eq!(second.observed_time_unix_nano, 200);
        assert_eq!(second.severity_number, 13);
        assert_eq!(second.severity_text, "WARN");
        assert_eq!(second.event_name, "close_session");
        assert_eq!(second.body, Some(proto_string_value("close_session")));
        assert_eq!(
            second.attributes,
            vec![
                proto_string_attribute("event_name", "close_session"),
                proto_string_attribute("outcome", "refused"),
                KeyValue {
                    key: "duration_ms".to_owned(),
                    value: Some(AnyValue {
                        value: Some(any_value::Value::IntValue(i64::MAX)),
                    }),
                    key_strindex: 0,
                },
                proto_string_attribute("device_id", "spoke-b"),
                proto_string_attribute("browser_channel", "brave"),
                proto_string_attribute("refusal_code", "cookie_policy_blocked"),
                KeyValue {
                    key: "tab_count".to_owned(),
                    value: Some(AnyValue {
                        value: Some(any_value::Value::IntValue(i64::MAX)),
                    }),
                    key_strindex: 0,
                },
            ]
        );

        let third = &scope_logs.log_records[2];
        assert_eq!(third.time_unix_nano, 300);
        assert_eq!(third.observed_time_unix_nano, 300);
        assert_eq!(third.severity_number, 17);
        assert_eq!(third.severity_text, "ERROR");
        assert_eq!(third.event_name, "revoke");
        assert_eq!(third.body, Some(proto_string_value("revoke")));
        assert_eq!(
            third.attributes,
            vec![
                proto_string_attribute("event_name", "revoke"),
                proto_string_attribute("outcome", "error"),
                KeyValue {
                    key: "duration_ms".to_owned(),
                    value: Some(AnyValue {
                        value: Some(any_value::Value::IntValue(i64::MAX)),
                    }),
                    key_strindex: 0,
                },
                KeyValue {
                    key: "session_count".to_owned(),
                    value: Some(AnyValue {
                        value: Some(any_value::Value::IntValue(i64::MAX)),
                    }),
                    key_strindex: 0,
                },
            ]
        );
    }

    #[test]
    fn encode_otlp_protobuf_handles_empty_records_and_optional_device_id() {
        let resource = OtlpResourceMetadata::new("oxi-browser-use", "0.1.1");
        let bytes = OtlpMetadataRecord::encode_otlp_protobuf(&resource, &[]);
        let decoded = ExportLogsServiceRequest::decode(bytes.as_slice())
            .expect("decode empty protobuf batch");
        assert_eq!(decoded.resource_logs.len(), 1);
        let decoded_resource = decoded.resource_logs[0]
            .resource
            .as_ref()
            .expect("resource present");
        assert_eq!(
            decoded_resource.attributes,
            vec![
                proto_string_attribute("service.name", "oxi-browser-use"),
                proto_string_attribute("service.version", "0.1.1"),
            ]
        );
        assert!(
            decoded.resource_logs[0].scope_logs[0]
                .log_records
                .is_empty()
        );
    }
}
