//! Pure-Rust release tooling for `oxi-browser-use`.
//!
//! - [`archive`]: deterministic extension ZIP with the development `key` stripped from the manifest.
//! - [`crx3`]: CRX3 signer and verifier (RSA-2048, PKCS#1 v1.5, SHA-256) on `aws-lc-rs`.
//! - [`update_xml`]: Omaha v2 `update.xml` generation.
//! - [`ts_bindings`]: TypeScript bindings of the wire contract and their drift check.

#![forbid(unsafe_code)]

pub mod archive;
pub mod crx3;
pub mod ts_bindings;
pub mod update_xml;

use thiserror::Error;

pub use crx3::extension_id_from_spki;
pub use update_xml::render_update_xml;

/// Errors emitted by packaging and release verification helpers.
#[derive(Debug, Error)]
pub enum ToolError {
    /// Invalid extension identifier, URL, version, or source tree.
    #[error("invalid packaging input: {0}")]
    InvalidInput(String),
    /// The signing key is not a usable RSA-2048 private key.
    #[error("invalid signing key: {0}")]
    InvalidKey(String),
    /// The CRX3 container is malformed or its signature does not verify.
    #[error("invalid CRX3 file: {0}")]
    InvalidCrx(String),
    /// Checked-in TypeScript bindings differ from the Rust contract.
    #[error("TypeScript bindings are stale: {0}")]
    Drift(String),
    /// Filesystem or serialization I/O failure.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    /// JSON parse or serialization failure.
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
    /// ZIP read or write failure.
    #[error("ZIP error: {0}")]
    Zip(#[from] zip::result::ZipError),
    /// UTF-8 conversion failure.
    #[error("utf-8 conversion error: {0}")]
    Utf8(#[from] std::string::FromUtf8Error),
}
