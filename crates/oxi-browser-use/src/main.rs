//! Standalone `oxi-browser-use` CLI entrypoint.

use std::process::ExitCode;

use clap::{Parser, Subcommand};
use oxi_browser_use::run_offline_doctor;
use oxi_browser_use_contract::{PROTOCOL_VERSION, TelemetryMode};

#[derive(Debug, Parser)]
#[command(
    name = "oxi-browser-use",
    version,
    about = "Safe multi-profile, cross-device browser automation CLI and host"
)]
struct Cli {
    /// Emit machine-readable JSON output.
    #[arg(long, global = true)]
    json: bool,

    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Run offline and live host diagnostics without mutating browser profiles.
    Doctor,
    /// Print structured version and protocol metadata.
    Version,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match cli.command {
        Command::Doctor => {
            let report = run_offline_doctor(TelemetryMode::Standard);
            if cli.json {
                match serde_json::to_string_pretty(&report) {
                    Ok(out) => println!("{out}"),
                    Err(err) => {
                        eprintln!("failed to serialize doctor report: {err}");
                        return ExitCode::FAILURE;
                    }
                }
            } else {
                println!(
                    "oxi-browser-use doctor (protocol v{}, telemetry {:?})",
                    report.protocol_version, report.telemetry_mode
                );
                for finding in &report.findings {
                    println!(
                        "  [{}] {}: {}",
                        finding.severity, finding.code, finding.summary
                    );
                }
            }
            ExitCode::SUCCESS
        }
        Command::Version => {
            let payload = serde_json::json!({
                "name": "oxi-browser-use",
                "version": env!("CARGO_PKG_VERSION"),
                "protocol_version": PROTOCOL_VERSION,
            });
            match serde_json::to_string_pretty(&payload) {
                Ok(out) => {
                    println!("{out}");
                    ExitCode::SUCCESS
                }
                Err(err) => {
                    eprintln!("failed to serialize version payload: {err}");
                    ExitCode::FAILURE
                }
            }
        }
    }
}
