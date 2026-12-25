//! Deterministic extension archive and release manifest rewriting.

use std::collections::BTreeMap;
use std::fs;
use std::io::{Cursor, Read, Write};
use std::path::Path;

use serde_json::{Map, Value};
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, DateTime, ZipArchive, ZipWriter};

use crate::ToolError;
use crate::update_xml::{validate_https_url, validate_version};

/// Manifest file name at the archive root.
pub const MANIFEST_NAME: &str = "manifest.json";

/// Maximum number of files accepted in an extension tree or archive.
pub const MAX_ENTRIES: usize = 4096;

/// Maximum total uncompressed size of an extension (64 MiB).
pub const MAX_TOTAL_BYTES: u64 = 64 * 1024 * 1024;

const FORBIDDEN_EXTENSIONS: [&str; 4] = ["pem", "key", "p12", "crx"];

/// Read an extension directory into memory, keyed by its `/`-separated archive path.
///
/// Symbolic links, hidden files, key material, and trees above the size limits are refused, so
/// nothing outside the build output can reach a signed release.
pub fn read_extension_dir(root: &Path) -> Result<BTreeMap<String, Vec<u8>>, ToolError> {
    let mut files = BTreeMap::new();
    let mut total = 0u64;
    let mut pending = vec![(root.to_path_buf(), String::new())];
    while let Some((dir, prefix)) = pending.pop() {
        for entry in fs::read_dir(&dir)? {
            let entry = entry?;
            let name = entry.file_name().into_string().map_err(|_| {
                ToolError::InvalidInput(format!("non-UTF-8 file name under `{prefix}`"))
            })?;
            let archive_path = format!("{prefix}{name}");
            if name.starts_with('.') || name.contains('\\') {
                return Err(ToolError::InvalidInput(format!(
                    "refusing hidden or non-portable file `{archive_path}`"
                )));
            }
            let kind = entry.file_type()?;
            if kind.is_dir() {
                pending.push((entry.path(), format!("{archive_path}/")));
                continue;
            }
            if !kind.is_file() {
                return Err(ToolError::InvalidInput(format!(
                    "`{archive_path}` is not a regular file"
                )));
            }
            if has_forbidden_extension(&name) {
                return Err(ToolError::InvalidInput(format!(
                    "refusing to package `{archive_path}`"
                )));
            }
            total = total.saturating_add(entry.metadata()?.len());
            if total > MAX_TOTAL_BYTES || files.len() >= MAX_ENTRIES {
                return Err(ToolError::InvalidInput(format!(
                    "extension tree exceeds {MAX_ENTRIES} files or {MAX_TOTAL_BYTES} bytes"
                )));
            }
            files.insert(archive_path, fs::read(entry.path())?);
        }
    }
    Ok(files)
}

fn has_forbidden_extension(name: &str) -> bool {
    Path::new(name)
        .extension()
        .and_then(|ext| ext.to_str())
        .is_some_and(|ext| {
            FORBIDDEN_EXTENSIONS
                .iter()
                .any(|forbidden| ext.eq_ignore_ascii_case(forbidden))
        })
}

/// Rewrite a manifest for release: drop the development `key` and set the HTTPS `update_url`.
pub fn release_manifest(source: &[u8], update_url: &str) -> Result<Vec<u8>, ToolError> {
    validate_https_url("update_url", update_url)?;
    let mut manifest: Map<String, Value> = serde_json::from_slice(source)?;
    if manifest.get("manifest_version") != Some(&Value::from(3)) {
        return Err(ToolError::InvalidInput(
            "manifest_version must be 3".to_owned(),
        ));
    }
    validate_version("manifest version", manifest_str(&manifest, "version")?)?;
    manifest.remove("key");
    manifest.insert("update_url".to_owned(), Value::from(update_url));
    let mut out = serde_json::to_vec_pretty(&manifest)?;
    out.push(b'\n');
    Ok(out)
}

/// Read a required string field of a manifest.
pub fn manifest_str<'a>(
    manifest: &'a Map<String, Value>,
    field: &str,
) -> Result<&'a str, ToolError> {
    manifest
        .get(field)
        .and_then(Value::as_str)
        .ok_or_else(|| ToolError::InvalidInput(format!("manifest has no string `{field}`")))
}

/// Validate that a ZIP archive entry key is a safe relative POSIX path with no traversal,
/// absolute root, Windows drive prefix, backslash, or NUL/control bytes.
fn validate_zip_entry_name(name: &str) -> Result<(), ToolError> {
    if name.is_empty() {
        return Err(ToolError::InvalidInput(
            "refusing empty ZIP entry name".to_owned(),
        ));
    }
    if name.bytes().any(|b| b == 0 || b.is_ascii_control()) {
        return Err(ToolError::InvalidInput(
            "refusing ZIP entry name containing NUL or control bytes".to_owned(),
        ));
    }
    if name.contains('\\') {
        return Err(ToolError::InvalidInput(format!(
            "refusing ZIP entry with backslash `{name}`"
        )));
    }
    if name.starts_with('/') || name.ends_with('/') {
        return Err(ToolError::InvalidInput(format!(
            "refusing absolute or directory-trailing ZIP entry `{name}`"
        )));
    }
    let bytes = name.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return Err(ToolError::InvalidInput(format!(
            "refusing ZIP entry with drive prefix `{name}`"
        )));
    }
    for segment in name.split('/') {
        if segment.is_empty() || segment == "." || segment == ".." {
            return Err(ToolError::InvalidInput(format!(
                "refusing ZIP entry with invalid path component `{name}`"
            )));
        }
        let seg_bytes = segment.as_bytes();
        if seg_bytes.len() >= 2 && seg_bytes[0].is_ascii_alphabetic() && seg_bytes[1] == b':' {
            return Err(ToolError::InvalidInput(format!(
                "refusing ZIP entry with drive prefix component `{name}`"
            )));
        }
    }
    Ok(())
}

/// Build a byte-for-byte reproducible ZIP: sorted entries, 1980-01-01 timestamps, mode `0644`.
///
/// Rejects empty entry names, absolute paths, Windows drive prefixes, backslashes, NUL or
/// control bytes, and `.` / `..` traversal components.
pub fn deterministic_zip(files: &BTreeMap<String, Vec<u8>>) -> Result<Vec<u8>, ToolError> {
    let options = SimpleFileOptions::default()
        .compression_method(CompressionMethod::Deflated)
        .compression_level(Some(9))
        .last_modified_time(DateTime::DEFAULT)
        .unix_permissions(0o644);
    let mut writer = ZipWriter::new(Cursor::new(Vec::new()));
    for (name, bytes) in files {
        validate_zip_entry_name(name)?;
        writer.start_file(name.as_str(), options)?;
        writer.write_all(bytes)?;
    }
    Ok(writer.finish()?.into_inner())
}

/// Package an extension directory as a release ZIP.
pub fn package_extension(root: &Path, update_url: &str) -> Result<Vec<u8>, ToolError> {
    let mut files = read_extension_dir(root)?;
    let manifest = files.get(MANIFEST_NAME).ok_or_else(|| {
        ToolError::InvalidInput(format!("no {MANIFEST_NAME} in the extension directory"))
    })?;
    let rewritten = release_manifest(manifest, update_url)?;
    files.insert(MANIFEST_NAME.to_owned(), rewritten);
    deterministic_zip(&files)
}

/// Read and parse the manifest of a packaged extension.
pub fn read_zip_manifest(archive: &[u8]) -> Result<Map<String, Value>, ToolError> {
    let mut zip = ZipArchive::new(Cursor::new(archive))?;
    let file = zip.by_name(MANIFEST_NAME)?;
    let mut bytes = Vec::new();
    // One byte above the bound is enough to tell an oversized manifest from one that fits.
    file.take(MAX_MANIFEST_BYTES + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_MANIFEST_BYTES {
        return Err(ToolError::InvalidInput("manifest is too large".to_owned()));
    }
    Ok(serde_json::from_slice(&bytes)?)
}

const MAX_MANIFEST_BYTES: u64 = 1024 * 1024;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deterministic_zip_rejects_traversal_and_malformed_entry_names() {
        let forbidden = [
            "",
            "/",
            "/etc/passwd",
            "sub/",
            "sub//file.js",
            ".",
            "..",
            "./manifest.json",
            "../manifest.json",
            "sub/../manifest.json",
            "sub/./manifest.json",
            "sub/..",
            "C:manifest.json",
            "c:/manifest.json",
            "D:\\manifest.json",
            "sub/C:/manifest.json",
            "dir\\file.js",
            "..\\evil.js",
            "manifest.json\0.txt",
            "line\nbreak.js",
        ];
        for bad in forbidden {
            let files = BTreeMap::from([(bad.to_owned(), b"data".to_vec())]);
            let result = deterministic_zip(&files);
            assert!(
                matches!(result, Err(ToolError::InvalidInput(_))),
                "expected InvalidInput for entry name {bad:?}"
            );
        }
    }

    #[test]
    fn deterministic_zip_accepts_safe_relative_posix_entries() {
        let files = BTreeMap::from([
            ("_locales/en/messages.json".to_owned(), b"{}".to_vec()),
            ("assets/icon..v1.png".to_owned(), b"png".to_vec()),
            ("manifest.json".to_owned(), b"{}".to_vec()),
        ]);
        let archive = deterministic_zip(&files).expect("valid entries archive");
        let mut zip = ZipArchive::new(Cursor::new(archive)).expect("open archive");
        assert_eq!(zip.len(), 3);
        assert_eq!(
            zip.by_index(0).expect("entry 0").name().expect("name"),
            "_locales/en/messages.json"
        );
        assert_eq!(
            zip.by_index(1).expect("entry 1").name().expect("name"),
            "assets/icon..v1.png"
        );
        assert_eq!(
            zip.by_index(2).expect("entry 2").name().expect("name"),
            "manifest.json"
        );
    }
}
