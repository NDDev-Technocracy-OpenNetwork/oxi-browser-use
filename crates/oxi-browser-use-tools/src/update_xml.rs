//! Omaha v2 `update.xml` manifests for enterprise and self-hosted updates.

use quick_xml::Writer;
use quick_xml::events::{BytesDecl, BytesEnd, BytesStart, Event};
use url::Url;

use crate::ToolError;

/// Render an Omaha v2 Chrome enterprise `update.xml` manifest pointing to an HTTPS CRX3 codebase.
pub fn render_update_xml(
    extension_id: &str,
    codebase: &str,
    version: &str,
    hash_sha256: &str,
    prod_version_min: &str,
) -> Result<String, ToolError> {
    validate_extension_id(extension_id)?;
    validate_https_url("codebase", codebase)?;
    validate_version("version", version)?;
    validate_version("prodversionmin", prod_version_min)?;
    if hash_sha256.len() != 64
        || !hash_sha256
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(ToolError::InvalidInput(
            "hash_sha256 must be 64 lowercase hex characters".to_owned(),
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

/// Require a 32-character `a-p` Chrome extension ID.
pub fn validate_extension_id(id: &str) -> Result<(), ToolError> {
    if id.len() == 32 && id.bytes().all(|b| (b'a'..=b'p').contains(&b)) {
        return Ok(());
    }
    Err(ToolError::InvalidInput(
        "extension_id must be 32 lowercase characters in a..=p".to_owned(),
    ))
}

/// Require an absolute HTTPS URL without embedded credentials.
pub fn validate_https_url(field: &str, raw: &str) -> Result<(), ToolError> {
    let parsed = Url::parse(raw)
        .map_err(|_| ToolError::InvalidInput(format!("{field} must be a valid URL")))?;
    if parsed.scheme() != "https" {
        return Err(ToolError::InvalidInput(format!(
            "{field} URL must use https"
        )));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(ToolError::InvalidInput(format!(
            "{field} URL must not contain credentials"
        )));
    }
    Ok(())
}

/// Require a Chrome version: one to four dot-separated integers in `0..=65535`, not all zero.
pub fn validate_version(field: &str, version: &str) -> Result<(), ToolError> {
    let parts: Vec<&str> = version.split('.').collect();
    let valid_part = |part: &&str| {
        part.bytes().all(|b| b.is_ascii_digit())
            && (*part == "0" || !part.starts_with('0'))
            && part.parse::<u16>().is_ok()
    };
    if parts.len() <= 4 && parts.iter().all(valid_part) && parts.iter().any(|part| *part != "0") {
        return Ok(());
    }
    Err(ToolError::InvalidInput(format!(
        "{field} `{version}` is not a Chrome version (one to four integers up to 65535)"
    )))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crx3::extension_id_from_spki;

    const HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

    #[test]
    fn renders_valid_https_omaha_update_xml() {
        let id = extension_id_from_spki(b"synthetic-spki-test-vector");
        let xml = render_update_xml(
            &id,
            "https://github.com/NDDev-Technocracy-OpenNetwork/oxi-browser-use/releases/download/v0.1.0/oxi-browser-use-0.1.0.crx",
            "0.1.0",
            HASH,
            "125",
        )
        .expect("render xml");
        assert!(xml.contains("protocol=\"2.0\""));
        assert!(xml.contains(&id));
        assert!(xml.contains("prodversionmin=\"125\""));
    }

    #[test]
    fn escapes_markup_in_the_codebase_url() {
        let id = extension_id_from_spki(b"synthetic-spki-test-vector");
        let xml = render_update_xml(&id, "https://example.com/a.crx?x=1&y=2", "1.0", HASH, "125")
            .expect("render xml");
        assert!(xml.contains("x=1&amp;y=2"));
    }

    #[test]
    fn rejects_unsafe_or_malformed_input() {
        let id = extension_id_from_spki(b"synthetic-spki-test-vector");
        let ok = "https://example.com/a.crx";
        assert!(render_update_xml(&id, "http://example.com/a.crx", "0.1.0", HASH, "125").is_err());
        assert!(render_update_xml(&id, "https://u:p@example.com/a", "0.1.0", HASH, "125").is_err());
        assert!(render_update_xml(&id, ok, "0.1.0", "abc", "125").is_err());
        assert!(render_update_xml("short", ok, "0.1.0", HASH, "125").is_err());
        for version in ["", "1.", "1.2.3.4.5", "1.65536", "01.2", "1.0-beta", "0.0"] {
            assert!(
                render_update_xml(&id, ok, version, HASH, "125").is_err(),
                "{version}"
            );
        }
    }
}
