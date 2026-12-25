//! Integration tests for OTLP/HTTP binary protobuf telemetry export,
//! typed metadata accessors, JSON/protobuf semantic parity, saturation,
//! mode enforcement, and hostile-input redaction.

use std::collections::BTreeSet;

use opentelemetry_proto::tonic::collector::logs::v1::ExportLogsServiceRequest;
use opentelemetry_proto::tonic::common::v1::{KeyValue, any_value};
use oxi_browser_use_client::telemetry_adapter::REDACTED_LABEL;
use oxi_browser_use_client::{
    BoundedTelemetrySink, OTLP_JSON_CONTENT_TYPE, OTLP_PROTOBUF_CONTENT_TYPE, OtlpMetadataRecord,
    OtlpResourceMetadata, TelemetryEvent, TelemetryObserver, TelemetryOutcome,
};
use oxi_browser_use_contract::{BrowserChannel, TelemetryMode, recovery_digest_hex};
use prost::Message as _;
use serde_json::Value;

fn assert_attributes_parity(proto_attrs: &[KeyValue], json_attrs: &[Value]) {
    assert_eq!(proto_attrs.len(), json_attrs.len());
    for (proto_attr, json_attr) in proto_attrs.iter().zip(json_attrs.iter()) {
        assert_eq!(
            proto_attr.key,
            json_attr["key"].as_str().expect("json attribute key")
        );
        let proto_value = proto_attr
            .value
            .as_ref()
            .and_then(|any| any.value.as_ref())
            .expect("protobuf attribute value present");
        let json_value = &json_attr["value"];
        match proto_value {
            any_value::Value::StringValue(text) => {
                assert_eq!(
                    text.as_str(),
                    json_value["stringValue"]
                        .as_str()
                        .expect("json stringValue")
                );
            }
            any_value::Value::IntValue(number) => {
                assert_eq!(
                    number.to_string(),
                    json_value["intValue"].as_str().expect("json intValue")
                );
            }
            other => panic!("unexpected OTLP attribute value variant: {other:?}"),
        }
    }
}

fn assert_protobuf_matches_json(proto_bytes: &[u8], json_bytes: &[u8]) {
    let decoded =
        ExportLogsServiceRequest::decode(proto_bytes).expect("decode OTLP protobuf request");
    let json: Value = serde_json::from_slice(json_bytes).expect("parse OTLP JSON request");

    let json_resource_logs = json["resourceLogs"]
        .as_array()
        .expect("json resourceLogs array");
    assert_eq!(decoded.resource_logs.len(), json_resource_logs.len());

    for (proto_rl, json_rl) in decoded.resource_logs.iter().zip(json_resource_logs.iter()) {
        let proto_resource = proto_rl.resource.as_ref().expect("protobuf resource");
        let json_resource_attrs = json_rl["resource"]["attributes"]
            .as_array()
            .expect("json resource attributes");
        assert_attributes_parity(&proto_resource.attributes, json_resource_attrs);

        let json_scope_logs = json_rl["scopeLogs"]
            .as_array()
            .expect("json scopeLogs array");
        assert_eq!(proto_rl.scope_logs.len(), json_scope_logs.len());

        for (proto_sl, json_sl) in proto_rl.scope_logs.iter().zip(json_scope_logs.iter()) {
            let proto_scope = proto_sl.scope.as_ref().expect("protobuf scope");
            assert_eq!(
                proto_scope.name,
                json_sl["scope"]["name"].as_str().expect("json scope name")
            );
            assert_eq!(
                proto_scope.version,
                json_sl["scope"]["version"]
                    .as_str()
                    .expect("json scope version")
            );

            let json_records = json_sl["logRecords"]
                .as_array()
                .expect("json logRecords array");
            assert_eq!(proto_sl.log_records.len(), json_records.len());

            for (proto_rec, json_rec) in proto_sl.log_records.iter().zip(json_records.iter()) {
                assert_eq!(
                    proto_rec.time_unix_nano.to_string(),
                    json_rec["timeUnixNano"].as_str().expect("timeUnixNano")
                );
                assert_eq!(
                    proto_rec.observed_time_unix_nano.to_string(),
                    json_rec["observedTimeUnixNano"]
                        .as_str()
                        .expect("observedTimeUnixNano")
                );
                assert_eq!(
                    i64::from(proto_rec.severity_number),
                    json_rec["severityNumber"].as_i64().expect("severityNumber")
                );
                assert_eq!(
                    proto_rec.severity_text,
                    json_rec["severityText"].as_str().expect("severityText")
                );
                assert_eq!(
                    proto_rec.event_name,
                    json_rec["eventName"].as_str().expect("eventName")
                );
                let body_text = match proto_rec
                    .body
                    .as_ref()
                    .and_then(|any| any.value.as_ref())
                    .expect("protobuf body present")
                {
                    any_value::Value::StringValue(text) => text.as_str(),
                    other => panic!("unexpected protobuf body variant: {other:?}"),
                };
                assert_eq!(
                    body_text,
                    json_rec["body"]["stringValue"]
                        .as_str()
                        .expect("json body stringValue")
                );
                assert_attributes_parity(
                    &proto_rec.attributes,
                    json_rec["attributes"]
                        .as_array()
                        .expect("json log attributes"),
                );
            }
        }
    }
}

#[test]
fn root_reexports_and_protobuf_json_semantic_parity() {
    assert_eq!(OTLP_PROTOBUF_CONTENT_TYPE, "application/x-protobuf");
    assert_eq!(OTLP_JSON_CONTENT_TYPE, "application/json");

    let resource_with_device =
        OtlpResourceMetadata::new("fleet-cli", "1.2.3").with_device_id("hub-node");
    assert_eq!(resource_with_device.service_name(), "fleet-cli");
    assert_eq!(resource_with_device.service_version(), "1.2.3");
    assert_eq!(resource_with_device.device_id(), Some("hub-node"));

    let resource_without_device = OtlpResourceMetadata::new("standalone-host", "2.0.0");
    assert_eq!(resource_without_device.service_name(), "standalone-host");
    assert_eq!(resource_without_device.service_version(), "2.0.0");
    assert_eq!(resource_without_device.device_id(), None);

    let records = [
        OtlpMetadataRecord::from_event(
            &TelemetryEvent::new("open_session", TelemetryOutcome::Ok, 15)
                .with_device_id(Some("spoke-a"))
                .with_browser_channel(Some(BrowserChannel::ChromeBeta))
                .with_tab_count(Some(3))
                .with_session_count(Some(1)),
            1_700_000_000_000_000_001,
        ),
        OtlpMetadataRecord::from_event(
            &TelemetryEvent::new("close_session", TelemetryOutcome::Refused, u64::MAX)
                .with_device_id(Some("spoke-b"))
                .with_browser_channel(Some(BrowserChannel::ChromeForTesting))
                .with_refusal_code(Some("cleanup_unconfirmed"))
                .with_tab_count(Some(usize::MAX)),
            1_700_000_000_000_000_002,
        ),
        OtlpMetadataRecord::from_event(
            &TelemetryEvent::new("status", TelemetryOutcome::Error, 0)
                .with_browser_channel(Some(BrowserChannel::Edge))
                .with_session_count(Some(0)),
            0,
        ),
    ];

    assert_eq!(records[0].time_unix_nano(), 1_700_000_000_000_000_001);
    assert_eq!(records[1].time_unix_nano(), 1_700_000_000_000_000_002);
    assert_eq!(records[2].time_unix_nano(), 0);

    for resource in [&resource_with_device, &resource_without_device] {
        let proto_bytes = OtlpMetadataRecord::encode_otlp_protobuf(resource, &records);
        let json_bytes =
            OtlpMetadataRecord::encode_batch(resource, &records).expect("encode OTLP JSON batch");
        assert_protobuf_matches_json(&proto_bytes, &json_bytes);
    }
}

#[test]
fn sink_drain_otlp_protobuf_enforces_modes_ring_buffer_and_json_parity() {
    let resource = OtlpResourceMetadata::default().with_device_id("hub-1");

    // Empty sink returns None.
    let empty_sink = BoundedTelemetrySink::new(4);
    assert!(empty_sink.drain_otlp_protobuf(&resource).is_none());

    // `off` mode ignores incoming events and discards already buffered events.
    let off_sink = BoundedTelemetrySink::new(4);
    off_sink.record(TelemetryEvent::new("status", TelemetryOutcome::Ok, 1));
    assert_eq!(off_sink.len(), 1);
    off_sink.set_mode(TelemetryMode::Off);
    off_sink.record(TelemetryEvent::new("status", TelemetryOutcome::Ok, 2));
    assert_eq!(off_sink.len(), 0);
    assert!(off_sink.drain_otlp_protobuf(&resource).is_none());
    off_sink.set_mode(TelemetryMode::Standard);
    assert!(off_sink.drain_otlp_protobuf(&resource).is_none());

    // Ring buffer drops oldest records and `standard` / `full` modes export identical fields.
    let standard_sink = BoundedTelemetrySink::new(2).with_mode(TelemetryMode::Standard);
    let full_sink = BoundedTelemetrySink::new(2).with_mode(TelemetryMode::Full);
    let json_sink = BoundedTelemetrySink::new(2).with_mode(TelemetryMode::Standard);

    let sample_events = [
        TelemetryEvent::new("status", TelemetryOutcome::Ok, 1),
        TelemetryEvent::new("open_session", TelemetryOutcome::Refused, u64::MAX)
            .with_device_id(Some("spoke-a"))
            .with_browser_channel(Some(BrowserChannel::Chromium))
            .with_refusal_code(Some("cookie_policy_blocked"))
            .with_tab_count(Some(2))
            .with_session_count(Some(1)),
        TelemetryEvent::new("revoke", TelemetryOutcome::Error, 99)
            .with_device_id(Some("spoke-a"))
            .with_session_count(Some(4)),
    ];
    for event in &sample_events {
        standard_sink.record(event.clone());
        full_sink.record(event.clone());
        json_sink.record(event.clone());
    }

    assert_eq!(standard_sink.dropped_count(), 1);
    assert_eq!(full_sink.dropped_count(), 1);

    let standard_proto = standard_sink
        .drain_otlp_protobuf(&resource)
        .expect("standard protobuf batch");
    let full_proto = full_sink
        .drain_otlp_protobuf(&resource)
        .expect("full protobuf batch");
    let json_bytes = json_sink
        .drain_otlp_json(&resource)
        .expect("encode json batch")
        .expect("json batch");

    // Draining clears the sink.
    assert!(standard_sink.is_empty());
    assert!(standard_sink.drain_otlp_protobuf(&resource).is_none());

    let decoded_standard =
        ExportLogsServiceRequest::decode(standard_proto.as_slice()).expect("decode standard");
    let decoded_full =
        ExportLogsServiceRequest::decode(full_proto.as_slice()).expect("decode full");
    let standard_records = &decoded_standard.resource_logs[0].scope_logs[0].log_records;
    let full_records = &decoded_full.resource_logs[0].scope_logs[0].log_records;
    assert_eq!(standard_records.len(), 2);
    assert_eq!(full_records.len(), 2);

    // Compare every non-timestamp field between standard protobuf, full protobuf, and JSON.
    let json: Value = serde_json::from_slice(&json_bytes).expect("parse json");
    let json_records = json["resourceLogs"][0]["scopeLogs"][0]["logRecords"]
        .as_array()
        .expect("json logRecords");
    assert_eq!(json_records.len(), 2);

    for idx in 0..2 {
        assert_eq!(
            standard_records[idx].severity_number,
            full_records[idx].severity_number
        );
        assert_eq!(
            standard_records[idx].severity_text,
            full_records[idx].severity_text
        );
        assert_eq!(
            standard_records[idx].event_name,
            full_records[idx].event_name
        );
        assert_eq!(standard_records[idx].body, full_records[idx].body);
        assert_eq!(
            standard_records[idx].attributes,
            full_records[idx].attributes
        );
        assert_eq!(
            i64::from(standard_records[idx].severity_number),
            json_records[idx]["severityNumber"]
                .as_i64()
                .expect("json severityNumber")
        );
        assert_eq!(
            standard_records[idx].severity_text,
            json_records[idx]["severityText"]
                .as_str()
                .expect("json severityText")
        );
        assert_eq!(
            standard_records[idx].event_name,
            json_records[idx]["eventName"]
                .as_str()
                .expect("json eventName")
        );
        assert_attributes_parity(
            &standard_records[idx].attributes,
            json_records[idx]["attributes"]
                .as_array()
                .expect("json attributes"),
        );
    }

    // Verify u64::MAX saturated to i64::MAX on the protobuf wire record.
    let duration_attr = standard_records[0]
        .attributes
        .iter()
        .find(|kv| kv.key == "duration_ms")
        .expect("duration_ms attribute");
    assert_eq!(
        duration_attr.value.as_ref().and_then(|v| v.value.as_ref()),
        Some(&any_value::Value::IntValue(i64::MAX))
    );
}

#[test]
fn hostile_inputs_ipv4_ipv6_tokens_and_jwts_are_redacted_in_protobuf() {
    let hostile = [
        String::new(),
        "http://private.example/a".to_owned(),
        "HTTPS://private.example/a?b=c".to_owned(),
        "chrome-extension://abcdef/page.html".to_owned(),
        "file:///home/user/notes".to_owned(),
        "https%3A%2F%2Fprivate.example".to_owned(),
        "10.0.0.1".to_owned(),
        "127.0.0.1".to_owned(),
        "192.168.1.1".to_owned(),
        "::1".to_owned(),
        "2001:db8::1".to_owned(),
        "Bearer synthetic".to_owned(),
        "bearer-synthetic".to_owned(),
        "sk-synthetic".to_owned(),
        "spoke.sk-synthetic".to_owned(),
        "ghp_synthetic".to_owned(),
        "glpat-synthetic".to_owned(),
        "xoxb-synthetic".to_owned(),
        "Cookie".to_owned(),
        "set-cookie".to_owned(),
        "Authorization".to_owned(),
        "person@mail.example".to_owned(),
        "eyJhbGciOiJ9.eyJzdWIiOiJ4In0.c2lnbmF0dXJl".to_owned(),
        "abcdefghijk.abcdefghijk.abcdefghijk".to_owned(),
        "<html>".to_owned(),
        "line\nbreak".to_owned(),
        "a".repeat(32),
        "a-".repeat(40),
        recovery_digest_hex(b"synthetic"),
    ];
    let allowed_keys: BTreeSet<&str> = [
        "event_name",
        "outcome",
        "duration_ms",
        "device_id",
        "refusal_code",
    ]
    .into_iter()
    .collect();

    for label in &hostile {
        let event = TelemetryEvent {
            event_name: label.clone(),
            device_id: Some(label.clone()),
            refusal_code: Some(label.clone()),
            ..TelemetryEvent::new("status", TelemetryOutcome::Error, 1)
        };
        let resource = OtlpResourceMetadata::new(label, label).with_device_id(label);
        assert_eq!(resource.service_name(), REDACTED_LABEL);
        assert_eq!(resource.service_version(), REDACTED_LABEL);
        assert_eq!(resource.device_id(), Some(REDACTED_LABEL));

        let sink = BoundedTelemetrySink::default();
        sink.record(event);
        let bytes = sink
            .drain_otlp_protobuf(&resource)
            .expect("one protobuf record");

        if !label.is_empty() {
            assert!(
                !bytes.windows(label.len()).any(|w| w == label.as_bytes()),
                "raw hostile bytes leaked into protobuf wire payload"
            );
        }

        let decoded =
            ExportLogsServiceRequest::decode(bytes.as_slice()).expect("decode protobuf payload");
        let resource_logs = &decoded.resource_logs[0];
        let decoded_resource = resource_logs.resource.as_ref().expect("resource");
        for attr in &decoded_resource.attributes {
            assert_eq!(
                attr.value.as_ref().and_then(|v| v.value.as_ref()),
                Some(&any_value::Value::StringValue(REDACTED_LABEL.to_owned()))
            );
        }
        let log_record = &resource_logs.scope_logs[0].log_records[0];
        assert_eq!(log_record.event_name, REDACTED_LABEL);
        assert_eq!(
            log_record.body.as_ref().and_then(|v| v.value.as_ref()),
            Some(&any_value::Value::StringValue(REDACTED_LABEL.to_owned()))
        );
        for attr in &log_record.attributes {
            assert!(allowed_keys.contains(attr.key.as_str()));
            if !matches!(attr.key.as_str(), "outcome" | "duration_ms") {
                assert_eq!(
                    attr.value.as_ref().and_then(|v| v.value.as_ref()),
                    Some(&any_value::Value::StringValue(REDACTED_LABEL.to_owned()))
                );
            }
        }
    }
}
