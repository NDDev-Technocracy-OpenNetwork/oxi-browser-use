//! Host configuration loaded from `config.toml`.

use std::path::Path;

use oxi_browser_use_contract::Settings;
use serde::{Deserialize, Serialize};

use crate::error::HostError;
use crate::paths::read_private_file;

/// Device alias that always addresses the daemon's own machine.
pub const LOCAL_DEVICE: &str = "local";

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
}

fn default_device() -> String {
    LOCAL_DEVICE.to_owned()
}

impl Default for HostConfig {
    fn default() -> Self {
        Self {
            device: default_device(),
            settings: Settings::default(),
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

    fn validate(&self) -> Result<(), HostError> {
        if self.device.trim().is_empty() {
            return Err(HostError::Invalid("device must not be empty".into()));
        }
        if self.settings.command_timeout_ms == 0 || self.settings.idle_timeout_ms == 0 {
            return Err(HostError::Invalid("timeouts must be positive".into()));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use oxi_browser_use_contract::TelemetryMode;

    #[test]
    fn parses_nested_settings_and_rejects_unknown_keys() {
        let parsed: HostConfig = toml::from_str(
            "device = \"workstation\"\n[settings]\ntelemetry_mode = \"full\"\nprotected_domains = [\"bank.example\"]\n",
        )
        .expect("valid config");
        assert_eq!(parsed.device, "workstation");
        assert_eq!(parsed.settings.telemetry_mode, TelemetryMode::Full);
        assert!(toml::from_str::<HostConfig>("devise = \"x\"").is_err());
        let zero: HostConfig =
            toml::from_str("[settings]\nidle_timeout_ms = 0\n").expect("syntactically valid");
        assert!(zero.validate().is_err());
    }
}
