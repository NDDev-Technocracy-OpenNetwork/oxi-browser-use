//! Metadata-only bridge from [`TelemetryObserver`] to OpenTelemetry OTLP/JSON logs.
//!
//! [`BoundedTelemetrySink`] buffers sanitized events in memory. The embedder drains them as
//! OTLP/JSON bytes and sends those to its own collector. This module performs no network
//! I/O, spawns no tasks, and installs no tracing subscriber.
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

use oxi_browser_use_contract::{BrowserChannel, TelemetryMode};
use serde_json::{Value, json};

use crate::{MAX_TELEMETRY_LABEL_BYTES, TelemetryEvent, TelemetryObserver, TelemetryOutcome};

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

    /// Encode this record as an OTLP/JSON `LogRecord`.
    #[must_use]
    pub fn to_otlp_log_record(&self) -> Value {
        let event = &self.event;
        let (severity_number, severity_text, outcome) = match event.outcome {
            TelemetryOutcome::Ok => (9, "INFO", "ok"),
            TelemetryOutcome::Refused => (13, "WARN", "refused"),
            TelemetryOutcome::Error => (17, "ERROR", "error"),
        };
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
            "severityNumber": severity_number,
            "severityText": severity_text,
            "eventName": event.event_name,
            "body": { "stringValue": event.event_name },
            "attributes": attributes,
        })
    }

    /// Encode `records` as one OTLP/JSON `ExportLogsServiceRequest`.
    ///
    /// Send the bytes to the `/v1/logs` endpoint of an OTLP/HTTP collector with content type
    /// `application/json`.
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

fn string_attribute(key: &str, value: &str) -> Value {
    json!({ "key": key, "value": { "stringValue": value } })
}

/// OTLP integers are signed, so larger values saturate.
fn int_attribute(key: &str, value: u64) -> Value {
    let value = i64::try_from(value).unwrap_or(i64::MAX);
    json!({ "key": key, "value": { "intValue": value.to_string() } })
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

    /// Take all buffered records as one OTLP/JSON batch, or `None` if there are none.
    ///
    /// The records leave the buffer, so the caller decides whether to retry a failed upload.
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
}
