//! `oxi-browser-use-tools` release command line.

#![forbid(unsafe_code)]

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Parser, Subcommand, ValueEnum};
use oxi_browser_use_tools::ToolError;
use oxi_browser_use_tools::archive::package_extension;
use oxi_browser_use_tools::crx3::{SigningKey, VerifiedCrx, sign_crx3, verify_crx3};
use oxi_browser_use_tools::ts_bindings::{
    CHECKED_IN_BINDINGS, CHECKED_IN_EXECUTOR_BINDINGS, check_all_ts_bindings,
    check_executor_ts_bindings, check_ts_bindings, render_executor_ts_bindings, render_ts_bindings,
};
use oxi_browser_use_tools::update_xml::render_update_xml;

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum BindingsTarget {
    /// Extension bindings (`packages/extension/src/contract.generated.ts`).
    Extension,
    /// Executor bindings (`packages/executor/src/contract.generated.ts`).
    Executor,
}

#[derive(Debug, Parser)]
#[command(
    name = "oxi-browser-use-tools",
    version,
    about = "CRX3 signing, update.xml, and contract binding tools for oxi-browser-use"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Package a built extension directory and sign it as CRX3.
    CrxSign {
        /// Built extension directory containing `manifest.json`.
        #[arg(long)]
        extension_dir: PathBuf,
        /// PEM file with the RSA-2048 private key.
        #[arg(long)]
        key: PathBuf,
        /// HTTPS URL of the `update.xml` written into the manifest.
        #[arg(long)]
        update_url: String,
        /// CRX3 file to write.
        #[arg(long)]
        out: PathBuf,
    },
    /// Write the Omaha v2 `update.xml` for a signed CRX3 file.
    UpdateXml {
        /// Signed CRX3 file. ID, version, and hash are read from it after verification.
        #[arg(long)]
        crx: PathBuf,
        /// HTTPS download URL of that CRX3 file.
        #[arg(long)]
        codebase: String,
        /// Minimum Chrome version. Defaults to the manifest's `minimum_chrome_version`.
        #[arg(long)]
        prod_version_min: Option<String>,
        /// File to write; standard output when absent.
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Verify a CRX3 file and print its identity as JSON.
    VerifyCrx {
        /// CRX3 file to verify.
        crx: PathBuf,
        /// Fail unless the file belongs to this extension ID.
        #[arg(long)]
        expected_id: Option<String>,
    },
    /// Write or check the TypeScript bindings of the wire contract.
    TsBindings {
        /// Target package (`extension` or `executor`). When omitted with bare `--check`, both
        /// checked-in binding files are verified.
        #[arg(long, value_enum)]
        target: Option<BindingsTarget>,
        /// File to write.
        #[arg(long, required_unless_present = "check", conflicts_with = "check")]
        out: Option<PathBuf>,
        /// Checked-in file to compare; exits with an error when stale. Without a value and
        /// without `--target`, checks both the extension and executor bindings from workspace root.
        #[arg(long)]
        check: Option<Option<PathBuf>>,
        /// Optional explicit executor bindings path to verify alongside `--check`.
        #[arg(long, requires = "check")]
        executor_check: Option<PathBuf>,
    },
}

fn main() -> ExitCode {
    match run(Cli::parse().command) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}

fn run(command: Command) -> Result<(), ToolError> {
    match command {
        Command::CrxSign {
            extension_dir,
            key,
            update_url,
            out,
        } => {
            let key = SigningKey::from_pem(&fs::read_to_string(key)?)?;
            let crx = sign_crx3(&package_extension(&extension_dir, &update_url)?, &key)?;
            // Verify before writing, so a defective file never reaches the output path.
            let verified = verify_crx3(&crx)?;
            write_atomically(&out, &crx)?;
            print_report(&verified)
        }
        Command::UpdateXml {
            crx,
            codebase,
            prod_version_min,
            out,
        } => {
            let verified = verify_crx3(&fs::read(crx)?)?;
            let minimum = prod_version_min
                .or(verified.minimum_chrome_version)
                .ok_or_else(|| {
                    ToolError::InvalidInput(
                        "the manifest has no minimum_chrome_version; pass --prod-version-min"
                            .to_owned(),
                    )
                })?;
            let xml = render_update_xml(
                &verified.extension_id,
                &codebase,
                &verified.version,
                &verified.sha256,
                &minimum,
            )?;
            match out {
                Some(path) => write_atomically(&path, xml.as_bytes()),
                None => Ok(std::io::stdout().write_all(xml.as_bytes())?),
            }
        }
        Command::VerifyCrx { crx, expected_id } => {
            let verified = verify_crx3(&fs::read(crx)?)?;
            if let Some(expected) = expected_id
                && expected != verified.extension_id
            {
                return Err(ToolError::InvalidCrx(format!(
                    "extension ID is {}, expected {expected}",
                    verified.extension_id
                )));
            }
            print_report(&verified)
        }
        Command::TsBindings {
            target,
            out,
            check,
            executor_check,
        } => {
            if let Some(explicit_path) = check {
                if let Some(exec_path) = executor_check {
                    let ext_path =
                        explicit_path.unwrap_or_else(|| PathBuf::from(CHECKED_IN_BINDINGS));
                    return check_all_ts_bindings(&ext_path, &exec_path);
                }
                return match (target, explicit_path) {
                    (None, None) => check_all_ts_bindings(
                        Path::new(CHECKED_IN_BINDINGS),
                        Path::new(CHECKED_IN_EXECUTOR_BINDINGS),
                    ),
                    (None | Some(BindingsTarget::Extension), path) => {
                        let ext_path = path.unwrap_or_else(|| PathBuf::from(CHECKED_IN_BINDINGS));
                        check_ts_bindings(&ext_path)
                    }
                    (Some(BindingsTarget::Executor), path) => {
                        let exec_path =
                            path.unwrap_or_else(|| PathBuf::from(CHECKED_IN_EXECUTOR_BINDINGS));
                        check_executor_ts_bindings(&exec_path)
                    }
                };
            }
            match out {
                Some(path) => {
                    let rendered = match target.unwrap_or(BindingsTarget::Extension) {
                        BindingsTarget::Extension => render_ts_bindings(),
                        BindingsTarget::Executor => render_executor_ts_bindings(),
                    };
                    write_atomically(&path, rendered.as_bytes())
                }
                None => Err(ToolError::InvalidInput("pass --out or --check".to_owned())),
            }
        }
    }
}

fn print_report(verified: &VerifiedCrx) -> Result<(), ToolError> {
    let mut json = serde_json::to_string_pretty(verified)?;
    json.push('\n');
    Ok(std::io::stdout().write_all(json.as_bytes())?)
}

fn write_atomically(path: &Path, bytes: &[u8]) -> Result<(), ToolError> {
    let mut partial = path.as_os_str().to_owned();
    partial.push(format!(".{}.partial", std::process::id()));
    let partial = PathBuf::from(partial);
    let written = fs::write(&partial, bytes).and_then(|()| fs::rename(&partial, path));
    if written.is_err() {
        // Best effort: the write error is the one worth reporting.
        let _ = fs::remove_file(&partial);
    }
    Ok(written?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ts_bindings_cli_parses_all_check_and_output_modes() {
        let bare = Cli::try_parse_from(["oxi-browser-use-tools", "ts-bindings", "--check"])
            .expect("bare --check");
        assert!(matches!(
            bare.command,
            Command::TsBindings {
                target: None,
                out: None,
                check: Some(None),
                executor_check: None,
            }
        ));

        let both = Cli::try_parse_from([
            "oxi-browser-use-tools",
            "ts-bindings",
            "--check",
            "ext.ts",
            "--executor-check",
            "exec.ts",
        ])
        .expect("explicit dual check");
        assert!(matches!(
            both.command,
            Command::TsBindings {
                target: None,
                out: None,
                check: Some(Some(_)),
                executor_check: Some(_),
            }
        ));

        let exec_out = Cli::try_parse_from([
            "oxi-browser-use-tools",
            "ts-bindings",
            "--target",
            "executor",
            "--out",
            "exec.ts",
        ])
        .expect("executor --out");
        assert!(matches!(
            exec_out.command,
            Command::TsBindings {
                target: Some(BindingsTarget::Executor),
                out: Some(_),
                check: None,
                executor_check: None,
            }
        ));
    }
}
