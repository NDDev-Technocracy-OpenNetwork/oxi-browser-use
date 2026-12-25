//! Read-only host diagnostics.

use std::path::Path;

use oxi_browser_use_contract::{DiagnosticFinding, DoctorReport, PROTOCOL_VERSION, TelemetryMode};

use crate::admission::Admission;
use crate::config::HostConfig;
use crate::control::{CONTROL_TIMEOUT, host_request};
use crate::diagnostics::audit_directory;
use crate::install::{ALL_CHANNELS, NativeHostManifest, Platform, is_executable, manifest_path};
use crate::paths::HostPaths;
use crate::wire::{HostReply, HostRequest};

fn finding(code: &str, severity: &str, summary: impl Into<String>) -> DiagnosticFinding {
    DiagnosticFinding {
        code: code.to_owned(),
        severity: severity.to_owned(),
        summary: summary.into(),
    }
}

/// Run offline diagnostics checking host readiness without mutating browser profiles.
#[must_use]
pub fn run_offline_doctor(mode: TelemetryMode) -> DoctorReport {
    let mut findings = Vec::new();
    if cfg!(target_os = "linux") {
        findings.push(managed_policy_finding(Path::new(
            "/etc/opt/chrome/policies/managed",
        )));
    }
    findings.push(finding(
        "protocol_ready",
        "ok",
        format!("oxi-browser-use protocol v{PROTOCOL_VERSION} initialized"),
    ));
    DoctorReport {
        protocol_version: PROTOCOL_VERSION,
        telemetry_mode: mode,
        findings,
    }
}

fn managed_policy_finding(dir: &Path) -> DiagnosticFinding {
    let shown = dir.display();
    match std::fs::read_dir(dir) {
        Ok(_) => finding(
            "linux_managed_policy_dir_readable",
            "ok",
            format!("{shown} is readable"),
        ),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => finding(
            "linux_managed_policy_dir_absent",
            "warn",
            format!("{shown} does not exist yet"),
        ),
        Err(_) => finding(
            "policy_unreadable",
            "error",
            format!("{shown} is unreadable (check directory permissions 0755)"),
        ),
    }
}

/// Run all diagnostics, including installation state and the live daemon.
pub async fn run_doctor(paths: &HostPaths, home: &Path) -> DoctorReport {
    let (config, config_finding) = match HostConfig::load(&paths.config_file()) {
        Ok(config) => (
            config,
            finding("config_valid", "ok", "configuration is valid"),
        ),
        Err(err) => (
            HostConfig::default(),
            finding("config_invalid", "error", err.to_string()),
        ),
    };
    let mut report = run_offline_doctor(config.settings.telemetry_mode);
    report.findings.push(config_finding);
    if let Some(resolver) = &config.credential_resolver {
        report.findings.push(match resolver.resolve_executable() {
            Ok(canonical) => finding(
                "credential_resolver_ready",
                "ok",
                format!("credential resolver ready ({})", canonical.display()),
            ),
            Err(err) => finding("credential_resolver_invalid", "error", err.to_string()),
        });
    }
    report.findings.push(admission_finding(paths));
    report.findings.extend(manifest_findings(home));
    report
        .findings
        .push(match audit_directory(&paths.diagnostics_dir()) {
            Ok(count) => finding(
                "diagnostics_private",
                "ok",
                format!("{count} private diagnostic file(s)"),
            ),
            Err(err) => finding("diagnostics_exposed", "error", err.to_string()),
        });

    let info = host_request(
        &paths.daemon_socket(),
        &HostRequest::DaemonInfo,
        CONTROL_TIMEOUT,
    )
    .await;
    report.findings.push(match info {
        Ok(HostReply::DaemonInfo {
            version,
            protocol_version,
            telemetry_mode,
            sessions,
            binary_replaced,
            ..
        }) => {
            report.telemetry_mode = telemetry_mode;
            if protocol_version != PROTOCOL_VERSION {
                finding(
                    "daemon_protocol_mismatch",
                    "error",
                    "restart the daemon with `oxi-browser-use update`",
                )
            } else if binary_replaced {
                finding(
                    "daemon_restart_pending",
                    "warn",
                    "a new binary is installed; run `oxi-browser-use update` to switch now",
                )
            } else {
                finding(
                    "daemon_running",
                    "ok",
                    format!("daemon {version} serves {sessions} session(s)"),
                )
            }
        }
        Ok(_) => finding(
            "daemon_unexpected_reply",
            "error",
            "daemon answered unexpectedly",
        ),
        Err(_) => finding(
            "daemon_not_running",
            "warn",
            "no daemon answers; it starts when a browser extension connects",
        ),
    });
    report
}

fn admission_finding(paths: &HostPaths) -> DiagnosticFinding {
    match Admission::load(&paths.admission_file()) {
        Ok(Some(admission)) => finding(
            "admission_ready",
            "ok",
            format!("{} extension(s) admitted", admission.extension_ids().len()),
        ),
        Ok(None) => finding(
            "admission_missing",
            "warn",
            "no extension is admitted; run `oxi-browser-use install`",
        ),
        Err(err) => finding("admission_invalid", "error", err.to_string()),
    }
}

fn manifest_findings(home: &Path) -> Vec<DiagnosticFinding> {
    let mut findings = Vec::new();
    for browser in ALL_CHANNELS {
        let path = manifest_path(home, Platform::current(), browser);
        let Ok(text) = std::fs::read_to_string(&path) else {
            continue;
        };
        let shown = path.display();
        findings.push(match serde_json::from_str::<NativeHostManifest>(&text) {
            Ok(manifest) if is_executable(&manifest.path) => finding(
                "native_host_registered",
                "ok",
                format!("{browser:?} uses {}", manifest.path.display()),
            ),
            Ok(manifest) => finding(
                "native_host_binary_missing",
                "error",
                format!("{shown} points to {}", manifest.path.display()),
            ),
            Err(_) => finding(
                "native_host_manifest_invalid",
                "error",
                format!("{shown} is not a valid manifest"),
            ),
        });
    }
    if findings.is_empty() {
        findings.push(finding(
            "native_host_missing",
            "warn",
            "no browser is registered; run `oxi-browser-use install`",
        ));
    }
    findings
}
