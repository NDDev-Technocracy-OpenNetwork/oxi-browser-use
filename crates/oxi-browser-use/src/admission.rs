//! Native Messaging caller admission: only explicitly installed extension IDs may start a bridge.

use std::collections::BTreeSet;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::error::HostError;
use crate::paths::{ensure_private_dir, read_private_file, write_atomic};

const ADMISSION_VERSION: u32 = 1;
const ORIGIN_SCHEME: &str = "chrome-extension://";

/// Validated 32-character Chromium extension identifier (`a`–`p`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct ExtensionId(String);

impl ExtensionId {
    /// Parse a bare extension identifier.
    pub fn parse(raw: &str) -> Result<Self, HostError> {
        if raw.len() == 32 && raw.bytes().all(|byte| (b'a'..=b'p').contains(&byte)) {
            Ok(Self(raw.to_owned()))
        } else {
            Err(HostError::Invalid(
                "extension ID must be 32 characters in the range a-p".into(),
            ))
        }
    }

    /// Parse the exact origin Chrome passes as `argv[1]`: `chrome-extension://<id>/`.
    pub fn from_origin(origin: &str) -> Result<Self, HostError> {
        origin
            .strip_prefix(ORIGIN_SCHEME)
            .and_then(|rest| rest.strip_suffix('/'))
            .ok_or_else(|| HostError::Invalid("caller is not an extension origin".into()))
            .and_then(Self::parse)
    }

    /// Return the origin form used in native host manifests.
    #[must_use]
    pub fn origin(&self) -> String {
        format!("{ORIGIN_SCHEME}{}/", self.0)
    }

    /// Borrow the bare identifier.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for ExtensionId {
    type Error = HostError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::parse(&value)
    }
}

impl From<ExtensionId> for String {
    fn from(value: ExtensionId) -> Self {
        value.0
    }
}

/// Persisted `admission.json` content.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Admission {
    version: u32,
    extension_ids: BTreeSet<ExtensionId>,
}

impl Admission {
    /// Build an admission list.
    #[must_use]
    pub fn new(extension_ids: BTreeSet<ExtensionId>) -> Self {
        Self {
            version: ADMISSION_VERSION,
            extension_ids,
        }
    }

    /// Load the list, returning `None` when nothing was installed yet.
    pub fn load(path: &Path) -> Result<Option<Self>, HostError> {
        let Some(text) = read_private_file(path)? else {
            return Ok(None);
        };
        let parsed: Self = serde_json::from_str(&text)?;
        if parsed.version != ADMISSION_VERSION {
            return Err(HostError::Invalid(format!(
                "unsupported admission version {}",
                parsed.version
            )));
        }
        Ok(Some(parsed))
    }

    /// Persist the list as a `0600` file in a `0700` directory.
    pub fn store(&self, path: &Path) -> Result<(), HostError> {
        let parent = path
            .parent()
            .ok_or_else(|| HostError::Invalid("admission path has no parent".into()))?;
        ensure_private_dir(parent)?;
        write_atomic(path, &serde_json::to_vec_pretty(self)?, 0o600)
    }

    /// Admitted extension identifiers.
    #[must_use]
    pub fn extension_ids(&self) -> &BTreeSet<ExtensionId> {
        &self.extension_ids
    }
}

/// Admit a Native Messaging caller origin against `admission.json`, fail-closed.
pub fn admit_origin(origin: &str, admission_file: &Path) -> Result<ExtensionId, HostError> {
    let id = ExtensionId::from_origin(origin)?;
    let admission = Admission::load(admission_file)?.ok_or_else(|| {
        HostError::Invalid("no extension is admitted; run `oxi-browser-use install`".into())
    })?;
    if admission.extension_ids.contains(&id) {
        Ok(id)
    } else {
        Err(HostError::Invalid("extension ID is not admitted".into()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn origin_must_match_exactly() {
        let id = "abcdefghijklmnopabcdefghijklmnop";
        assert!(ExtensionId::from_origin(&format!("chrome-extension://{id}/")).is_ok());
        for bad in [
            format!("chrome-extension://{id}"),
            format!("chrome-extension://{id}/popup.html"),
            format!("https://{id}/"),
            format!("chrome-extension://{}/", id.to_uppercase()),
            "chrome-extension://short/".to_owned(),
            "chrome-extension://abcdefghijklmnopabcdefghijklmnoz/".to_owned(),
        ] {
            assert!(ExtensionId::from_origin(&bad).is_err(), "{bad}");
        }
    }
}
