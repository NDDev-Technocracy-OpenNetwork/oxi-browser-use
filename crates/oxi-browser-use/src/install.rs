//! Native host registration with browsers, and atomic binary updates with one-step rollback.

use std::collections::BTreeSet;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use oxi_browser_use_contract::{BrowserChannel, NATIVE_HOST_NAME, PROTOCOL_VERSION};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::admission::{Admission, ExtensionId};
use crate::error::HostError;
use crate::paths::{HostPaths, create_exclusive, staging_path, write_atomic};

/// Every channel with a known native host directory.
pub const ALL_CHANNELS: [BrowserChannel; 8] = [
    BrowserChannel::ChromeBeta,
    BrowserChannel::Chrome,
    BrowserChannel::ChromeDev,
    BrowserChannel::ChromeCanary,
    BrowserChannel::ChromeForTesting,
    BrowserChannel::Chromium,
    BrowserChannel::Edge,
    BrowserChannel::Brave,
];

/// Desktop platform with a per-user native host location.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Platform {
    /// Linux.
    Linux,
    /// macOS.
    MacOs,
}

impl Platform {
    /// Platform of this binary.
    #[must_use]
    pub const fn current() -> Self {
        if cfg!(target_os = "macos") {
            Self::MacOs
        } else {
            Self::Linux
        }
    }
}

/// Native host manifest as Chromium reads it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NativeHostManifest {
    /// Host name.
    pub name: String,
    /// Description.
    pub description: String,
    /// Absolute path of the binary.
    pub path: PathBuf,
    /// Always `stdio`.
    #[serde(rename = "type")]
    pub kind: String,
    /// Admitted extension origins.
    pub allowed_origins: Vec<String>,
}

/// Return the per-user manifest path of a browser channel.
#[must_use]
pub fn manifest_path(home: &Path, platform: Platform, browser: BrowserChannel) -> PathBuf {
    let (base, directory) = match platform {
        Platform::Linux => (
            home.join(".config"),
            match browser {
                BrowserChannel::ChromeBeta => "google-chrome-beta",
                BrowserChannel::Chrome => "google-chrome",
                BrowserChannel::ChromeDev => "google-chrome-unstable",
                BrowserChannel::ChromeCanary => "google-chrome-canary",
                BrowserChannel::ChromeForTesting => "google-chrome-for-testing",
                BrowserChannel::Chromium => "chromium",
                BrowserChannel::Edge => "microsoft-edge",
                BrowserChannel::Brave => "BraveSoftware/Brave-Browser",
            },
        ),
        Platform::MacOs => (
            home.join("Library/Application Support"),
            match browser {
                BrowserChannel::ChromeBeta => "Google/Chrome Beta",
                BrowserChannel::Chrome => "Google/Chrome",
                BrowserChannel::ChromeDev => "Google/Chrome Dev",
                BrowserChannel::ChromeCanary => "Google/Chrome Canary",
                BrowserChannel::ChromeForTesting => "Google/Chrome for Testing",
                BrowserChannel::Chromium => "Chromium",
                BrowserChannel::Edge => "Microsoft Edge",
                BrowserChannel::Brave => "BraveSoftware/Brave-Browser",
            },
        ),
    };
    base.join(directory)
        .join("NativeMessagingHosts")
        .join(format!("{NATIVE_HOST_NAME}.json"))
}

/// Admit extensions and register this binary with one browser. Returns the manifest path.
///
/// Admissions of earlier installs are kept unless `replace` is set.
pub fn install(
    paths: &HostPaths,
    manifest: &Path,
    binary: &Path,
    extension_ids: &[ExtensionId],
    replace: bool,
) -> Result<(), HostError> {
    if extension_ids.is_empty() {
        return Err(HostError::Invalid(
            "at least one extension ID is required".into(),
        ));
    }
    if !binary.is_absolute() {
        return Err(HostError::Invalid("binary path must be absolute".into()));
    }
    let requested: BTreeSet<ExtensionId> = extension_ids.iter().cloned().collect();
    let mut admitted = requested.clone();
    if !replace && let Some(existing) = Admission::load(&paths.admission_file())? {
        admitted.extend(existing.extension_ids().iter().cloned());
    }
    Admission::new(admitted).store(&paths.admission_file())?;

    let content = NativeHostManifest {
        name: NATIVE_HOST_NAME.to_owned(),
        description: "oxi-browser-use native messaging host".to_owned(),
        path: binary.to_path_buf(),
        kind: "stdio".to_owned(),
        allowed_origins: requested.iter().map(ExtensionId::origin).collect(),
    };
    let parent = manifest
        .parent()
        .ok_or_else(|| HostError::Invalid("manifest path has no parent".into()))?;
    std::fs::create_dir_all(parent).map_err(|err| HostError::io("create", parent, err))?;
    write_atomic(manifest, &serde_json::to_vec_pretty(&content)?, 0o644)
}

/// Path of the binary kept for a rollback.
pub fn previous_binary(target: &Path) -> Result<PathBuf, HostError> {
    let name = target
        .file_name()
        .ok_or_else(|| HostError::Invalid("binary path has no file name".into()))?;
    let mut previous = name.to_owned();
    previous.push(".previous");
    Ok(target.with_file_name(previous))
}

/// Replace `target` with `source` atomically and keep the old binary for a rollback.
///
/// The new binary has to start and speak the same protocol before anything is replaced.
pub fn replace_binary(source: &Path, target: &Path) -> Result<(), HostError> {
    let bytes = std::fs::read(source).map_err(|err| HostError::io("read", source, err))?;
    let staged = staging_path(target)?;
    let result = (|| {
        {
            let mut file = create_exclusive(&staged, 0o755)?;
            file.write_all(&bytes)
                .and_then(|()| file.sync_all())
                .map_err(|err| HostError::io("write", &staged, err))?;
        }
        probe_binary(&staged)?;
        let previous = previous_binary(target)?;
        // The target path stays valid the whole time: link the old file, then rename over it.
        match std::fs::remove_file(&previous) {
            Err(err) if err.kind() != std::io::ErrorKind::NotFound => {
                return Err(HostError::io("remove", &previous, err));
            }
            _ => {}
        }
        std::fs::hard_link(target, &previous)
            .map_err(|err| HostError::io("keep previous", target, err))?;
        std::fs::rename(&staged, target).map_err(|err| HostError::io("replace", target, err))
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&staged);
    }
    result
}

/// Swap the previous binary back in; the current one becomes the previous one.
pub fn rollback_binary(target: &Path) -> Result<(), HostError> {
    let previous = previous_binary(target)?;
    if !previous.exists() {
        return Err(HostError::Invalid(
            "no previous binary to roll back to".into(),
        ));
    }
    replace_binary(&previous, target)
}

fn probe_binary(binary: &Path) -> Result<(), HostError> {
    let output = Command::new(binary)
        .arg("version")
        .stdin(Stdio::null())
        .output()
        .map_err(|err| HostError::io("start", binary, err))?;
    let version: Value = serde_json::from_slice(&output.stdout).unwrap_or_default();
    let compatible = output.status.success()
        && version.get("name").and_then(Value::as_str) == Some("oxi-browser-use")
        && version.get("protocol_version").and_then(Value::as_u64)
            == Some(u64::from(PROTOCOL_VERSION));
    if compatible {
        Ok(())
    } else {
        Err(HostError::Invalid(
            "new binary is not a compatible oxi-browser-use build".into(),
        ))
    }
}

/// Whether a path is an executable regular file.
#[must_use]
pub fn is_executable(path: &Path) -> bool {
    std::fs::metadata(path)
        .is_ok_and(|meta| meta.is_file() && meta.permissions().mode() & 0o111 != 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn manifest_paths_follow_each_browser() {
        let home = Path::new("/home/user");
        assert_eq!(
            manifest_path(home, Platform::Linux, BrowserChannel::ChromeBeta),
            Path::new(
                "/home/user/.config/google-chrome-beta/NativeMessagingHosts/ai.nddev.oxi.browser_use.json"
            )
        );
        assert_eq!(
            manifest_path(home, Platform::MacOs, BrowserChannel::Edge),
            Path::new(
                "/home/user/Library/Application Support/Microsoft Edge/NativeMessagingHosts/ai.nddev.oxi.browser_use.json"
            )
        );
        for platform in [Platform::Linux, Platform::MacOs] {
            let unique: BTreeSet<_> = ALL_CHANNELS
                .iter()
                .map(|browser| manifest_path(home, platform, *browser))
                .collect();
            assert_eq!(unique.len(), ALL_CHANNELS.len());
        }
    }
}
