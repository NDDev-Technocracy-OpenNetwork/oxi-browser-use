//! Redacted local diagnostic journal for `full` mode, with automatic retention.

use std::fs::File;
use std::io::Write;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use oxi_browser_use_contract::{RetentionPolicy, TelemetryMode};
use regex::Regex;
use serde_json::{Map, Value, json};

use crate::error::HostError;
use crate::paths::{create_exclusive, ensure_private_dir, random_hex};
use crate::security::is_protected_page;
use crate::telemetry::{CollectionEpoch, TelemetryGate};

const REDACTED: &str = "[REDACTED]";
const FILE_PREFIX: &str = "diag-";
const FILE_SUFFIX: &str = ".jsonl";
const MAX_FILE_BYTES: u64 = 1024 * 1024;
const MAX_RECORD_BYTES: usize = 16 * 1024;
const MAX_TEXT_CHARS: usize = 2048;

/// Removes credentials from free text and structured values.
#[derive(Debug)]
pub struct Redactor {
    rules: Vec<(Regex, &'static str)>,
    sensitive_key: Regex,
}

impl Redactor {
    /// Compile the redaction rules.
    pub fn new() -> Result<Self, HostError> {
        let compile = |pattern: &str| {
            Regex::new(pattern)
                .map_err(|err| HostError::Invalid(format!("invalid redaction rule: {err}")))
        };
        // Order matters: whole blocks and headers first, generic long tokens last.
        let rules = [
            (
                r"(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|\z)",
                REDACTED,
            ),
            (
                r"(?i)\b((?:proxy-)?authorization|(?:set-)?cookie|x-[a-z0-9-]*(?:key|token|auth|secret)[a-z0-9-]*)(\s*[:=]\s*)[^\r\n]+",
                "$1$2[REDACTED]",
            ),
            (
                r#"(?i)\b([a-z][a-z0-9+.-]*://)[^\s/@"'<>]+@"#,
                "$1[REDACTED]@",
            ),
            (
                r#"(?i)\b([a-z][a-z0-9+.-]*:[^\s?#"'<>]*)\?[^\s"'<>]*"#,
                "$1?[REDACTED]",
            ),
            (
                r#"(?i)\b([a-z][a-z0-9+.-]*://[^\s?#"'<>]*)#[^\s"'<>]*"#,
                "$1#[REDACTED]",
            ),
            (
                r"(?i)\b(bearer|basic|digest|negotiate)\s+[a-z0-9._~+/=-]{6,}",
                "$1 [REDACTED]",
            ),
            (
                r#"(?i)([\w-]*(?:token|secret|passw(?:or)?d|passphrase|api[_-]?key|private[_-]?key|credential|session[_-]?key|csrf|otp)[\w-]*["']?\s*[:=]\s*)(?:"[^"]*"|'[^']*'|[^\s"'&,;}]+)"#,
                "$1[REDACTED]",
            ),
            (r"\beyJ[\w-]{4,}\.[\w-]+(?:\.[\w-]*)?", REDACTED),
            (
                r"\b(?:gh[a-z]_|github_pat_|glpat-|sk-|xox[a-z]-|AKIA|ASIA|AIza)[\w-]{8,}",
                REDACTED,
            ),
            (r"\b[0-9a-fA-F]{32,}\b", REDACTED),
            (r"[A-Za-z0-9+_-]{40,}={0,2}", REDACTED),
        ]
        .into_iter()
        .map(|(pattern, replacement)| Ok((compile(pattern)?, replacement)))
        .collect::<Result<_, HostError>>()?;
        Ok(Self {
            rules,
            sensitive_key: compile(
                r"(?i)token|secret|passw|passphrase|api[_-]?key|private[_-]?key|credential|cookie|authorization|csrf|otp|headers|post_?data|session[_-]?key|generation|digest",
            )?,
        })
    }

    /// Redact free text and bound its length.
    #[must_use]
    pub fn text(&self, input: &str) -> String {
        // The bound is applied first; a secret cut in half is still matched by the rules.
        let bounded: String = input.chars().take(MAX_TEXT_CHARS).collect();
        self.rules
            .iter()
            .fold(bounded, |text, (pattern, replacement)| {
                pattern.replace_all(&text, *replacement).into_owned()
            })
    }

    /// Redact a structured value, dropping everything below sensitive keys.
    #[must_use]
    pub fn value(&self, input: &Value) -> Value {
        match input {
            Value::String(text) => Value::String(self.text(text)),
            Value::Array(items) => items.iter().map(|item| self.value(item)).collect(),
            Value::Object(fields) => {
                // `{"name": "Cookie", "value": "..."}` hides the sensitive name in a value.
                let named_secret = fields
                    .get("name")
                    .and_then(Value::as_str)
                    .is_some_and(|name| self.sensitive_key.is_match(name));
                Value::Object(
                    fields
                        .iter()
                        .map(|(key, value)| {
                            let hide = self.sensitive_key.is_match(key)
                                || (named_secret && key == "value");
                            let value = if hide {
                                Value::String(REDACTED.to_owned())
                            } else {
                                self.value(value)
                            };
                            (self.text(key), value)
                        })
                        .collect::<Map<_, _>>(),
                )
            }
            other => other.clone(),
        }
    }
}

#[derive(Debug)]
struct ActiveFile {
    path: PathBuf,
    file: File,
    bytes: u64,
    opened: SystemTime,
}

/// Append-only redacted journal, written only while its epoch permits `full` collection.
#[derive(Debug)]
pub struct DiagnosticJournal {
    dir: PathBuf,
    policy: RetentionPolicy,
    protected_domains: Vec<String>,
    redactor: Redactor,
    gate: Arc<TelemetryGate>,
    active: Mutex<Option<ActiveFile>>,
}

impl DiagnosticJournal {
    /// Configure a journal. Nothing is created on disk before the first permitted record.
    pub fn new(
        dir: PathBuf,
        policy: RetentionPolicy,
        protected_domains: Vec<String>,
        gate: Arc<TelemetryGate>,
    ) -> Result<Self, HostError> {
        Ok(Self {
            dir,
            policy,
            protected_domains,
            redactor: Redactor::new()?,
            gate,
            active: Mutex::new(None),
        })
    }

    fn active(&self) -> MutexGuard<'_, Option<ActiveFile>> {
        self.active.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Change the mode. Once this returns, no record of an earlier epoch can reach the disk.
    pub fn set_mode(&self, mode: TelemetryMode) {
        // Writers check the epoch under the same lock, which closes the check-to-write gap.
        let mut active = self.active();
        self.gate.set_mode(mode);
        *active = None;
    }

    /// Append one record if `epoch` still permits it. Returns whether it was written.
    ///
    /// `page_url` is the page the detail came from; protected pages leave only a marker.
    pub fn record(
        &self,
        epoch: CollectionEpoch,
        event: &str,
        page_url: Option<&str>,
        detail: &Value,
    ) -> Result<bool, HostError> {
        if !self.gate.allows_local_full(epoch) {
            return Ok(false);
        }
        let private = page_url.is_some_and(|url| is_protected_page(url, &self.protected_domains));
        let line = if private {
            json!({"ts_ms": unix_ms(SystemTime::now()), "private": true})
        } else {
            let mut line = json!({
                "ts_ms": unix_ms(SystemTime::now()),
                "event": event,
                "detail": self.redactor.value(detail),
            });
            if let Some(url) = page_url {
                line["url"] = Value::String(self.redactor.text(url));
            }
            line
        };
        let mut bytes = serde_json::to_vec(&line)?;
        if bytes.len() > MAX_RECORD_BYTES {
            bytes = serde_json::to_vec(&json!({
                "ts_ms": line["ts_ms"], "event": event, "truncated": true,
            }))?;
        }
        bytes.push(b'\n');

        let mut active = self.active();
        if !self.gate.allows_local_full(epoch) {
            return Ok(false);
        }
        self.append(&mut active, &bytes)
    }

    fn append(&self, active: &mut Option<ActiveFile>, bytes: &[u8]) -> Result<bool, HostError> {
        let size = bytes.len() as u64;
        if size > self.policy.max_bytes {
            return Ok(false);
        }
        // Small budgets still get several files, so pruning never has to drop everything.
        let file_limit = MAX_FILE_BYTES.min(self.policy.max_bytes / 4).max(size);
        let expired = |file: &ActiveFile| {
            file.opened.elapsed().unwrap_or_default() > max_age(self.policy) / 4
        };
        if active
            .as_ref()
            .is_some_and(|file| file.bytes + size > file_limit || expired(file))
        {
            *active = None;
        }
        if active.is_none() {
            ensure_private_dir(&self.dir)?;
            let path = self.dir.join(format!(
                "{FILE_PREFIX}{:013}-{}{FILE_SUFFIX}",
                unix_ms(SystemTime::now()),
                random_hex(4)?
            ));
            let file = create_exclusive(&path, 0o600)?;
            *active = Some(ActiveFile {
                path,
                file,
                bytes: 0,
                opened: SystemTime::now(),
            });
        }
        let current = active.as_ref().map(|file| file.path.clone());
        self.prune_files(current.as_deref(), size)?;
        let Some(open) = active.as_mut() else {
            return Ok(false);
        };
        open.file
            .write_all(bytes)
            .map_err(|err| HostError::io("append", &open.path, err))?;
        open.bytes += size;
        Ok(true)
    }

    /// Delete journals beyond the age and size limits. Returns how many were removed.
    pub fn prune(&self) -> Result<usize, HostError> {
        let mut active = self.active();
        let current = active.as_ref().map(|file| file.path.clone());
        let removed = self.prune_files(current.as_deref(), 0)?;
        if current.is_some_and(|path| !path.exists()) {
            *active = None;
        }
        Ok(removed)
    }

    fn prune_files(&self, keep: Option<&Path>, incoming: u64) -> Result<usize, HostError> {
        let entries = match std::fs::read_dir(&self.dir) {
            Ok(entries) => entries,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(0),
            Err(err) => return Err(HostError::io("list", &self.dir, err)),
        };
        let mut files = Vec::new();
        for entry in entries.flatten() {
            let name = entry.file_name();
            let is_journal = name
                .to_str()
                .is_some_and(|name| name.starts_with(FILE_PREFIX) && name.ends_with(FILE_SUFFIX));
            // `DirEntry::metadata` does not follow symlinks.
            if let Ok(meta) = entry.metadata()
                && is_journal
                && meta.is_file()
            {
                let modified = meta.modified().unwrap_or(UNIX_EPOCH);
                files.push((modified, entry.path(), meta.len()));
            }
        }
        files.sort();
        let mut total: u64 = files.iter().map(|(_, _, len)| len).sum::<u64>() + incoming;
        let mut removed = 0;
        for (modified, path, len) in files {
            if keep == Some(path.as_path()) {
                continue;
            }
            let expired = modified.elapsed().unwrap_or_default() > max_age(self.policy);
            if expired || total > self.policy.max_bytes {
                std::fs::remove_file(&path).map_err(|err| HostError::io("prune", &path, err))?;
                total = total.saturating_sub(len);
                removed += 1;
            }
        }
        Ok(removed)
    }
}

/// Check that existing journals are private. Returns the number of files found.
pub fn audit_directory(dir: &Path) -> Result<usize, HostError> {
    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(0),
        Err(err) => return Err(HostError::io("list", dir, err)),
    };
    let mode = std::fs::symlink_metadata(dir)
        .map_err(|err| HostError::io("inspect", dir, err))?
        .permissions()
        .mode();
    if mode & 0o077 != 0 {
        return Err(HostError::UnsafePath(format!(
            "{} must have mode 0700",
            dir.display()
        )));
    }
    let mut count = 0;
    for entry in entries.flatten() {
        if entry.metadata().is_ok_and(|meta| meta.mode() & 0o077 != 0) {
            return Err(HostError::UnsafePath(format!(
                "{} must have mode 0600",
                entry.path().display()
            )));
        }
        count += 1;
    }
    Ok(count)
}

const fn max_age(policy: RetentionPolicy) -> Duration {
    Duration::from_secs(policy.max_age_hours as u64 * 3600)
}

/// Milliseconds since the Unix epoch.
#[must_use]
pub fn unix_ms(time: SystemTime) -> u64 {
    time.duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|elapsed| u64::try_from(elapsed.as_millis()).ok())
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_free_text() {
        let redactor = Redactor::new().expect("rules");
        let needle = "hunter2value";
        for input in [
            format!("Authorization: Bearer {needle}"),
            format!("Cookie: a=b; sid={needle}"),
            format!("set-cookie: sid={needle}; Path=/"),
            format!("GET https://a.example/p?q={needle}&x=1"),
            format!("https://a.example/cb#access={needle}"),
            format!("https://user:{needle}@a.example/"),
            format!("password={needle}"),
            format!("{{\"api_key\": \"{needle}\"}}"),
            format!("x-api-key: {needle}"),
            format!("sent bearer {needle}"),
        ] {
            let output = redactor.text(&input);
            assert!(!output.contains(needle), "{input} -> {output}");
        }
        let long_hex = "ab".repeat(16);
        assert!(!redactor.text(&format!("id {long_hex}")).contains(&long_hex));
        assert_eq!(
            redactor.text("navigated to https://a.example/docs in 12 ms"),
            "navigated to https://a.example/docs in 12 ms"
        );
    }

    #[test]
    fn redacts_structured_values() {
        let redactor = Redactor::new().expect("rules");
        let output = redactor.value(&json!({
            "status": 200,
            "headers": {"etag": "visible-otherwise"},
            "list": [{"name": "Cookie", "value": "plain"}, {"name": "Accept", "value": "text"}],
            "recovery_digest": "short",
        }));
        assert_eq!(output["status"], 200);
        assert_eq!(output["headers"], REDACTED);
        assert_eq!(output["list"][0]["value"], REDACTED);
        assert_eq!(output["list"][1]["value"], "text");
        assert_eq!(output["recovery_digest"], REDACTED);
    }
}
