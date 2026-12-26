//! Host configuration loaded from `config.toml`.

use std::os::unix::fs::PermissionsExt;
use std::path::{Component, Path, PathBuf};

use oxi_browser_use_contract::Settings;
use serde::{Deserialize, Serialize};

use crate::error::HostError;
use crate::paths::read_private_file;

/// Device alias that always addresses the daemon's own machine.
pub const LOCAL_DEVICE: &str = "local";

/// Default timeout in milliseconds for an external host-side credential resolver subprocess.
pub const DEFAULT_CREDENTIAL_RESOLVER_TIMEOUT_MS: u32 = 5_000;

/// Minimum allowed timeout in milliseconds for an external host-side credential resolver.
pub const MIN_CREDENTIAL_RESOLVER_TIMEOUT_MS: u32 = 100;

/// Maximum allowed timeout in milliseconds for an external host-side credential resolver.
pub const MAX_CREDENTIAL_RESOLVER_TIMEOUT_MS: u32 = 15_000;

/// Operator-only configuration for an external host-side credential resolver executable.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CredentialResolverConfig {
    /// Absolute path to the external resolver executable (invoked directly, never via a shell).
    pub command: String,
    /// Optional fixed command-line arguments passed directly to the executable.
    #[serde(default)]
    pub args: Vec<String>,
    /// Subprocess timeout in milliseconds (`100..=15_000`, default `5_000`).
    #[serde(default = "default_resolver_timeout_ms")]
    pub timeout_ms: u32,
}

const fn default_resolver_timeout_ms() -> u32 {
    DEFAULT_CREDENTIAL_RESOLVER_TIMEOUT_MS
}

impl CredentialResolverConfig {
    /// Validate static path, argument, and timeout bounds fail-closed.
    pub fn validate(&self) -> Result<(), HostError> {
        if self.command.is_empty() {
            return Err(HostError::Invalid(
                "credential_resolver.command must not be empty".into(),
            ));
        }
        if self.command.contains('\0') {
            return Err(HostError::Invalid(
                "credential_resolver.command must not contain NUL bytes".into(),
            ));
        }
        let path = Path::new(&self.command);
        if !path.is_absolute() {
            return Err(HostError::Invalid(
                "credential_resolver.command must be an absolute path".into(),
            ));
        }
        if path
            .components()
            .any(|component| matches!(component, Component::ParentDir))
        {
            return Err(HostError::Invalid(
                "credential_resolver.command must not contain '..' components".into(),
            ));
        }
        if self.args.iter().any(|arg| arg.contains('\0')) {
            return Err(HostError::Invalid(
                "credential_resolver.args must not contain NUL bytes".into(),
            ));
        }
        if !(MIN_CREDENTIAL_RESOLVER_TIMEOUT_MS..=MAX_CREDENTIAL_RESOLVER_TIMEOUT_MS)
            .contains(&self.timeout_ms)
        {
            return Err(HostError::Invalid(format!(
                "credential_resolver.timeout_ms must be between {MIN_CREDENTIAL_RESOLVER_TIMEOUT_MS} and {MAX_CREDENTIAL_RESOLVER_TIMEOUT_MS}"
            )));
        }
        Ok(())
    }

    /// Canonicalize the configured executable path and verify file type, execute bit, and
    /// non-world-writable permissions on both the canonical target and its parent directory.
    pub fn resolve_executable(&self) -> Result<PathBuf, HostError> {
        self.validate()?;
        let configured = Path::new(&self.command);
        let canonical = std::fs::canonicalize(configured)
            .map_err(|err| HostError::io("canonicalize credential resolver", configured, err))?;
        Self::inspect_canonical_executable(canonical)
    }

    fn inspect_canonical_executable(canonical: PathBuf) -> Result<PathBuf, HostError> {
        // Configured links were already resolved. Refuse a link now observed at the
        // file or its parent. These checks do not pin the path through spawn.
        let meta = std::fs::symlink_metadata(&canonical)
            .map_err(|err| HostError::io("inspect credential resolver", &canonical, err))?;
        if !meta.is_file() {
            return Err(HostError::UnsafePath(format!(
                "{} is not a regular file",
                canonical.display()
            )));
        }
        let mode = meta.permissions().mode();
        if (mode & 0o111) == 0 {
            return Err(HostError::UnsafePath(format!(
                "{} is not executable",
                canonical.display()
            )));
        }
        if (mode & 0o002) != 0 {
            return Err(HostError::UnsafePath(format!(
                "{} must not be world-writable",
                canonical.display()
            )));
        }
        let parent = canonical.parent().ok_or_else(|| {
            HostError::UnsafePath(format!("{} has no parent directory", canonical.display()))
        })?;
        let parent_meta = std::fs::symlink_metadata(parent).map_err(|err| {
            HostError::io("inspect credential resolver parent directory", parent, err)
        })?;
        if !parent_meta.is_dir() {
            return Err(HostError::UnsafePath(format!(
                "{} is not a directory",
                parent.display()
            )));
        }
        if (parent_meta.permissions().mode() & 0o002) != 0 {
            return Err(HostError::UnsafePath(format!(
                "{} must not be world-writable",
                parent.display()
            )));
        }
        Ok(canonical)
    }
}

/// Host configuration file content.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostConfig {
    /// Logical device identifier reported in target listings.
    #[serde(default = "default_device")]
    pub device: String,
    /// Runtime settings shared with connected profiles.
    #[serde(default)]
    pub settings: Settings,
    /// Optional operator-only external credential resolver hook for `session_login`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential_resolver: Option<CredentialResolverConfig>,
}

fn default_device() -> String {
    LOCAL_DEVICE.to_owned()
}

impl Default for HostConfig {
    fn default() -> Self {
        Self {
            device: default_device(),
            settings: Settings::default(),
            credential_resolver: None,
        }
    }
}

impl HostConfig {
    /// Load a `0600` configuration file, falling back to defaults when it is absent.
    pub fn load(path: &Path) -> Result<Self, HostError> {
        let Some(text) = read_private_file(path)? else {
            return Ok(Self::default());
        };
        let config: Self = toml::from_str(&text)
            .map_err(|err| HostError::Invalid(format!("{}: {err}", path.display())))?;
        config.validate()?;
        Ok(config)
    }

    /// Validate host configuration bounds and operator-only resolver syntax.
    pub fn validate(&self) -> Result<(), HostError> {
        if self.device.trim().is_empty() {
            return Err(HostError::Invalid("device must not be empty".into()));
        }
        if self.settings.command_timeout_ms == 0 || self.settings.idle_timeout_ms == 0 {
            return Err(HostError::Invalid("timeouts must be positive".into()));
        }
        if let Some(resolver) = &self.credential_resolver {
            resolver.validate()?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::paths::{ensure_private_dir, random_hex};
    use oxi_browser_use_contract::TelemetryMode;
    use std::fs::{self, Permissions};

    fn scratch(name: &str) -> PathBuf {
        let suffix = random_hex(4).expect("random suffix");
        let dir =
            std::env::temp_dir().join(format!("oxi-cfg-{name}-{}-{suffix}", std::process::id()));
        ensure_private_dir(&dir).expect("scratch dir");
        dir
    }

    #[test]
    fn parses_nested_settings_and_rejects_unknown_keys() {
        let parsed: HostConfig = toml::from_str(
            "device = \"workstation\"\n[settings]\ntelemetry_mode = \"full\"\nprotected_domains = [\"bank.example\"]\n",
        )
        .expect("valid config");
        assert_eq!(parsed.device, "workstation");
        assert_eq!(parsed.settings.telemetry_mode, TelemetryMode::Full);
        assert_eq!(parsed.credential_resolver, None);
        assert!(toml::from_str::<HostConfig>("devise = \"x\"").is_err());
        let zero: HostConfig =
            toml::from_str("[settings]\nidle_timeout_ms = 0\n").expect("syntactically valid");
        assert!(zero.validate().is_err());
    }

    #[test]
    fn validates_credential_resolver_syntax_and_bounds() {
        let parsed: HostConfig = toml::from_str(
            "[credential_resolver]\ncommand = \"/usr/local/bin/my-resolver\"\nargs = [\"--mode\", \"strict\"]\n",
        )
        .expect("valid resolver config");
        let resolver = parsed
            .credential_resolver
            .as_ref()
            .expect("resolver present");
        assert_eq!(resolver.command, "/usr/local/bin/my-resolver");
        assert_eq!(resolver.args, vec!["--mode", "strict"]);
        assert_eq!(resolver.timeout_ms, DEFAULT_CREDENTIAL_RESOLVER_TIMEOUT_MS);
        assert!(parsed.validate().is_ok());

        // Unknown key under [credential_resolver] rejected
        assert!(
            toml::from_str::<HostConfig>(
                "[credential_resolver]\ncommand = \"/bin/true\"\nunknown = 1\n"
            )
            .is_err()
        );

        // Relative path, parent traversal, NUL bytes, and out-of-range timeouts rejected
        for bad in [
            CredentialResolverConfig {
                command: String::new(),
                args: vec![],
                timeout_ms: 5_000,
            },
            CredentialResolverConfig {
                command: "relative/resolver".into(),
                args: vec![],
                timeout_ms: 5_000,
            },
            CredentialResolverConfig {
                command: "/opt/bin/../bin/resolver".into(),
                args: vec![],
                timeout_ms: 5_000,
            },
            CredentialResolverConfig {
                command: "/opt/bin/res\0olver".into(),
                args: vec![],
                timeout_ms: 5_000,
            },
            CredentialResolverConfig {
                command: "/opt/bin/resolver".into(),
                args: vec!["--flag\0bad".into()],
                timeout_ms: 5_000,
            },
            CredentialResolverConfig {
                command: "/opt/bin/resolver".into(),
                args: vec![],
                timeout_ms: MIN_CREDENTIAL_RESOLVER_TIMEOUT_MS - 1,
            },
            CredentialResolverConfig {
                command: "/opt/bin/resolver".into(),
                args: vec![],
                timeout_ms: MAX_CREDENTIAL_RESOLVER_TIMEOUT_MS + 1,
            },
        ] {
            let cfg = HostConfig {
                credential_resolver: Some(bad),
                ..HostConfig::default()
            };
            assert!(cfg.validate().is_err());
        }

        // Exact boundary timeouts accepted
        for boundary in [
            MIN_CREDENTIAL_RESOLVER_TIMEOUT_MS,
            MAX_CREDENTIAL_RESOLVER_TIMEOUT_MS,
        ] {
            let cfg = HostConfig {
                credential_resolver: Some(CredentialResolverConfig {
                    command: "/opt/bin/resolver".into(),
                    args: vec![],
                    timeout_ms: boundary,
                }),
                ..HostConfig::default()
            };
            assert!(cfg.validate().is_ok());
        }
    }

    #[test]
    fn resolver_accepts_configured_links_but_rejects_links_at_canonical_entries() {
        let root = scratch("links");
        let bin = root.join("bin");
        fs::create_dir(&bin).expect("create bin");
        fs::set_permissions(&bin, Permissions::from_mode(0o755)).expect("chmod bin");
        let executable = bin.join("resolver");
        fs::write(&executable, b"fixture").expect("write fixture");
        fs::set_permissions(&executable, Permissions::from_mode(0o755)).expect("chmod fixture");
        let canonical = fs::canonicalize(&executable).expect("canonical fixture");

        let file_link = root.join("resolver");
        let dir_link = root.join("current");
        std::os::unix::fs::symlink(&executable, &file_link).expect("link file");
        std::os::unix::fs::symlink(&bin, &dir_link).expect("link directory");
        for path in [file_link, dir_link.join("resolver")] {
            let config = CredentialResolverConfig {
                command: path.display().to_string(),
                args: vec![],
                timeout_ms: DEFAULT_CREDENTIAL_RESOLVER_TIMEOUT_MS,
            };
            assert_eq!(
                config.resolve_executable().expect("configured link"),
                canonical
            );
            assert!(matches!(
                CredentialResolverConfig::inspect_canonical_executable(path),
                Err(HostError::UnsafePath(_))
            ));
        }
        fs::remove_dir_all(root).expect("remove fixtures");
    }

    #[test]
    fn resolve_executable_enforces_modes_and_supports_symlinked_release_paths() {
        let root = scratch("exec");
        let release_bin = root.join("releases/v1/bin");
        fs::create_dir_all(&release_bin).expect("create release dir");
        fs::set_permissions(&release_bin, Permissions::from_mode(0o755)).expect("chmod dir");

        let real_exec = release_bin.join("resolver");
        fs::write(&real_exec, "#!/bin/sh\nexit 0\n").expect("write exec");
        fs::set_permissions(&real_exec, Permissions::from_mode(0o700)).expect("chmod 0700");

        let current_link = root.join("releases/current");
        std::os::unix::fs::symlink(root.join("releases/v1"), &current_link).expect("symlink");
        let symlinked_exec = current_link.join("bin/resolver");

        // Symlinked release path succeeds and resolves to canonical path
        let ok_cfg = CredentialResolverConfig {
            command: symlinked_exec.display().to_string(),
            args: vec![],
            timeout_ms: 5_000,
        };
        let resolved = ok_cfg.resolve_executable().expect("symlinked exec valid");
        assert_eq!(resolved, fs::canonicalize(&real_exec).expect("canonical"));

        // Non-executable file rejected
        fs::set_permissions(&real_exec, Permissions::from_mode(0o600)).expect("chmod 0600");
        assert!(ok_cfg.resolve_executable().is_err());

        // World-writable executable rejected
        fs::set_permissions(&real_exec, Permissions::from_mode(0o702)).expect("chmod 0702");
        assert!(ok_cfg.resolve_executable().is_err());

        // Restore valid file mode, make parent directory world-writable -> rejected
        fs::set_permissions(&real_exec, Permissions::from_mode(0o700)).expect("restore 0700");
        fs::set_permissions(&release_bin, Permissions::from_mode(0o777)).expect("chmod 0777 dir");
        assert!(ok_cfg.resolve_executable().is_err());
        fs::set_permissions(&release_bin, Permissions::from_mode(0o755)).expect("restore 0755 dir");

        // Directory target rejected
        let dir_cfg = CredentialResolverConfig {
            command: release_bin.display().to_string(),
            args: vec![],
            timeout_ms: 5_000,
        };
        assert!(dir_cfg.resolve_executable().is_err());

        let _ = fs::remove_dir_all(&root);
    }
}
