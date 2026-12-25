//! Pure-Rust CRX3 extension ID derivation and Omaha v2 `update.xml` helpers.

use quick_xml::Writer;
use quick_xml::events::{BytesDecl, BytesEnd, BytesStart, Event};
use sha2::{Digest, Sha256};
use thiserror::Error;
use url::Url;

/// Errors emitted by packaging and release verification helpers.
#[derive(Debug, Error)]
pub enum ToolError {
    /// Invalid extension identifier or URL input.
    #[error("invalid packaging input: {0}")]
    InvalidInput(String),
    /// I/O serialization error while writing XML.
    #[error("xml write error: {0}")]
    Io(#[from] std::io::Error),
    /// UTF-8 conversion failure.
    #[error("utf-8 conversion error: {0}")]
    Utf8(#[from] std::string::FromUtf8Error),
}

/// Derive Chrome's deterministic 32-character `a-p` extension ID from DER-encoded SPKI bytes.
#[must_use]
pub fn extension_id_from_spki(spki_der: &[u8]) -> String {
    let digest = Sha256::digest(spki_der);
    let mut id = String::with_capacity(32);
    for &byte in &digest[..16] {
        id.push((b'a' + (byte >> 4)) as char);
        id.push((b'a' + (byte & 0x0f)) as char);
    }
    id
}

/// Render an Omaha v2 Chrome enterprise `update.xml` manifest pointing to an HTTPS CRX3 codebase.
pub fn render_update_xml(
    extension_id: &str,
    codebase: &str,
    version: &str,
    hash_sha256: &str,
    prod_version_min: &str,
) -> Result<String, ToolError> {
    if extension_id.len() != 32 || !extension_id.bytes().all(|b| (b'a'..=b'p').contains(&b)) {
        return Err(ToolError::InvalidInput(
            "extension_id must be 32 lowercase characters in a..=p".to_owned(),
        ));
    }
    let parsed = Url::parse(codebase)
        .map_err(|_| ToolError::InvalidInput("codebase must be a valid URL".to_owned()))?;
    if parsed.scheme() != "https" {
        return Err(ToolError::InvalidInput(
            "codebase URL must use https".to_owned(),
        ));
    }

    let mut writer = Writer::new_with_indent(Vec::new(), ' ', 2);
    writer.write_event(Event::Decl(BytesDecl::new("1.0", Some("UTF-8"), None)))?;

    let mut gupdate = BytesStart::new("gupdate");
    gupdate.push_attribute(("xmlns", "http://www.google.com/update2/response"));
    gupdate.push_attribute(("protocol", "2.0"));
    writer.write_event(Event::Start(gupdate))?;

    let mut app = BytesStart::new("app");
    app.push_attribute(("appid", extension_id));
    writer.write_event(Event::Start(app))?;

    let mut check = BytesStart::new("updatecheck");
    check.push_attribute(("codebase", codebase));
    check.push_attribute(("version", version));
    check.push_attribute(("prodversionmin", prod_version_min));
    check.push_attribute(("hash_sha256", hash_sha256));
    writer.write_event(Event::Empty(check))?;

    writer.write_event(Event::End(BytesEnd::new("app")))?;
    writer.write_event(Event::End(BytesEnd::new("gupdate")))?;

    let mut xml = String::from_utf8(writer.into_inner())?;
    xml.push('\n');
    Ok(xml)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn derives_32_char_a_to_p_extension_id() {
        let id = extension_id_from_spki(b"synthetic-spki-test-vector");
        assert_eq!(id.len(), 32);
        assert!(id.bytes().all(|b| (b'a'..=b'p').contains(&b)));
    }

    #[test]
    fn renders_valid_https_omaha_update_xml() {
        let id = extension_id_from_spki(b"synthetic-spki-test-vector");
        let xml = render_update_xml(
            &id,
            "https://github.com/NDDev-Technocracy-OpenNetwork/oxi-browser-use/releases/download/v0.1.0/oxi-browser-use-0.1.0.crx",
            "0.1.0",
            "0000000000000000000000000000000000000000000000000000000000000000",
            "125",
        )
        .expect("render xml");
        assert!(xml.contains("protocol=\"2.0\""));
        assert!(xml.contains(&id));
        assert!(xml.contains("prodversionmin=\"125\""));
    }

    #[test]
    fn rejects_non_https_codebase_url() {
        let id = extension_id_from_spki(b"synthetic-spki-test-vector");
        assert!(render_update_xml(&id, "http://example.com/a.crx", "0.1.0", "abc", "125").is_err());
    }
}
