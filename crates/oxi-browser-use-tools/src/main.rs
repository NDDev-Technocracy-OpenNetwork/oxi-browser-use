//! `oxi-browser-use-tools` release command line.

#![forbid(unsafe_code)]

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use oxi_browser_use_tools::ToolError;
use oxi_browser_use_tools::archive::package_extension;
use oxi_browser_use_tools::crx3::{SigningKey, VerifiedCrx, sign_crx3, verify_crx3};
use oxi_browser_use_tools::ts_bindings::{
    CHECKED_IN_BINDINGS, check_ts_bindings, render_ts_bindings,
};
use oxi_browser_use_tools::update_xml::render_update_xml;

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
        /// File to write.
        #[arg(long, required_unless_present = "check", conflicts_with = "check")]
        out: Option<PathBuf>,
        /// Checked-in file to compare; exits with an error when it is stale. Without a value,
        /// the bindings of the extension, seen from the workspace root.
        #[arg(long, num_args = 0..=1, default_missing_value = CHECKED_IN_BINDINGS)]
        check: Option<PathBuf>,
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
        Command::TsBindings { out, check } => {
            if let Some(path) = check {
                return check_ts_bindings(&path);
            }
            match out {
                Some(path) => write_atomically(&path, render_ts_bindings().as_bytes()),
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
