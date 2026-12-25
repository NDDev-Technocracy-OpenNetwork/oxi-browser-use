//! Retention and epoch tests of the redacted local journal.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use oxi_browser_use::diagnostics::{DiagnosticJournal, audit_directory};
use oxi_browser_use::telemetry::TelemetryGate;
use oxi_browser_use_contract::{RetentionPolicy, TelemetryMode};
use serde_json::json;

fn journal(
    name: &str,
    policy: RetentionPolicy,
    mode: TelemetryMode,
) -> (PathBuf, Arc<TelemetryGate>, DiagnosticJournal) {
    let dir = std::env::temp_dir().join(format!("oxi-d{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let gate = Arc::new(TelemetryGate::new(mode));
    let journal = DiagnosticJournal::new(
        dir.clone(),
        policy,
        vec!["bank.example".into()],
        Arc::clone(&gate),
    )
    .expect("journal");
    (dir, gate, journal)
}

fn total_bytes(dir: &Path) -> u64 {
    std::fs::read_dir(dir)
        .expect("list")
        .map(|entry| entry.expect("entry").metadata().expect("metadata").len())
        .sum()
}

fn contents(dir: &Path) -> String {
    std::fs::read_dir(dir)
        .expect("list")
        .map(|entry| std::fs::read_to_string(entry.expect("entry").path()).expect("read"))
        .collect()
}

#[test]
fn size_budget_is_never_exceeded_and_newest_records_win() {
    let policy = RetentionPolicy {
        max_age_hours: 24,
        max_bytes: 4096,
    };
    let (dir, gate, journal) = journal("size", policy, TelemetryMode::Full);
    let epoch = gate.capture();
    for index in 0..200 {
        let detail = json!({"index": index, "text": "words ".repeat(10)});
        assert!(
            journal
                .record(epoch, "step", None, &detail)
                .expect("record")
        );
        assert!(total_bytes(&dir) <= policy.max_bytes);
    }
    let text = contents(&dir);
    assert!(text.contains("\"index\":199"));
    assert!(!text.contains("\"index\":0,"));
    audit_directory(&dir).expect("private files");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn expired_journals_are_pruned_and_foreign_files_are_kept() {
    let policy = RetentionPolicy {
        max_age_hours: 1,
        max_bytes: 1024 * 1024,
    };
    let (dir, gate, journal) = journal("age", policy, TelemetryMode::Full);
    journal
        .record(gate.capture(), "step", None, &json!({}))
        .expect("record");
    let old = dir.join("diag-0000000000001-aa.jsonl");
    let foreign = dir.join("notes.txt");
    for path in [&old, &foreign] {
        let file = std::fs::File::create(path).expect("create");
        file.set_modified(SystemTime::now() - Duration::from_secs(2 * 3600))
            .expect("age");
    }
    assert_eq!(journal.prune().expect("prune"), 1);
    assert!(!old.exists());
    assert!(foreign.exists());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn only_a_current_full_epoch_may_write() {
    let (dir, gate, journal) =
        journal("epoch", RetentionPolicy::default(), TelemetryMode::Standard);
    let record = |epoch| {
        journal
            .record(epoch, "step", None, &json!({}))
            .expect("record")
    };
    assert!(!record(gate.capture()));
    assert!(!dir.exists());

    journal.set_mode(TelemetryMode::Full);
    let in_flight = gate.capture();
    assert!(record(in_flight));
    journal.set_mode(TelemetryMode::Off);
    assert!(!record(in_flight));
    assert!(!record(gate.capture()));
    // Returning to `full` does not revive a record from before `off`.
    journal.set_mode(TelemetryMode::Full);
    assert!(!record(in_flight));
    assert!(record(gate.capture()));
    assert_eq!(contents(&dir).lines().count(), 2);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn protected_pages_leave_only_a_marker() {
    let (dir, gate, journal) = journal("priv", RetentionPolicy::default(), TelemetryMode::Full);
    journal
        .record(
            gate.capture(),
            "console",
            Some("https://login.bank.example/accounts"),
            &json!({"text": "balance"}),
        )
        .expect("record");
    let text = contents(&dir);
    assert!(text.contains("\"private\":true"));
    for hidden in ["bank", "balance", "console"] {
        assert!(!text.contains(hidden));
    }
    let _ = std::fs::remove_dir_all(&dir);
}
