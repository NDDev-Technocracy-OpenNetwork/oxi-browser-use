//! Core host library for `oxi-browser-use`: fail-closed CDP security policy,
//! atomic telemetry collection epochs, offline diagnostics, and runtime helpers.

pub mod security;
pub mod telemetry;

use oxi_browser_use_contract::{DiagnosticFinding, DoctorReport, PROTOCOL_VERSION, TelemetryMode};

/// Run offline diagnostics checking host readiness without mutating browser profiles.
#[must_use]
pub fn run_offline_doctor(mode: TelemetryMode) -> DoctorReport {
    let mut findings = Vec::new();
    #[cfg(target_os = "linux")]
    {
        let policy_dir = std::path::Path::new("/etc/opt/chrome/policies/managed");
        match std::fs::read_dir(policy_dir) {
            Ok(_) => findings.push(DiagnosticFinding {
                code: "linux_managed_policy_dir_readable".to_owned(),
                severity: "ok".to_owned(),
                summary: "/etc/opt/chrome/policies/managed is readable".to_owned(),
            }),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                findings.push(DiagnosticFinding {
                    code: "linux_managed_policy_dir_absent".to_owned(),
                    severity: "warn".to_owned(),
                    summary: "/etc/opt/chrome/policies/managed does not exist yet".to_owned(),
                });
            }
            Err(_) => findings.push(DiagnosticFinding {
                code: "policy_unreadable".to_owned(),
                severity: "error".to_owned(),
                summary: "/etc/opt/chrome/policies/managed is unreadable (check directory permissions 0755)".to_owned(),
            }),
        }
    }

    findings.push(DiagnosticFinding {
        code: "protocol_ready".to_owned(),
        severity: "ok".to_owned(),
        summary: format!("oxi-browser-use protocol v{PROTOCOL_VERSION} initialized"),
    });

    DoctorReport {
        protocol_version: PROTOCOL_VERSION,
        telemetry_mode: mode,
        findings,
    }
}
