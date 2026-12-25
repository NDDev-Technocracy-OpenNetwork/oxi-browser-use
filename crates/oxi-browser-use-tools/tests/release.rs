//! End-to-end packaging tests: reproducibility, CRX3 round trip, tampering, OpenSSL, and the CLI.

use std::collections::BTreeMap;
use std::fs;
use std::io::Cursor;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU32, Ordering};

use aws_lc_rs::encoding::AsDer;
use aws_lc_rs::encoding::Pkcs8V1Der;
use aws_lc_rs::rsa::{KeyPair, KeySize};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use oxi_browser_use_tools::archive::{deterministic_zip, package_extension, read_zip_manifest};
use oxi_browser_use_tools::crx3::{
    CrxFileHeader, SigningKey, parse_crx3, sha256_hex, sign_crx3, signed_payload, verify_crx3,
};
use oxi_browser_use_tools::ts_bindings::{check_ts_bindings, render_ts_bindings};
use prost::Message;

const UPDATE_URL: &str = "https://example.com/oxi/update.xml";

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let path = std::env::temp_dir().join(format!(
            "oxi-tools-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&path).expect("create temp dir");
        Self(path)
    }

    fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn pkcs8(size: KeySize) -> Vec<u8> {
    let pair = KeyPair::generate(size).expect("generate RSA key");
    let der: Pkcs8V1Der<'_> = pair.as_der().expect("encode PKCS#8");
    der.as_ref().to_vec()
}

fn test_key() -> &'static [u8] {
    static KEY: OnceLock<Vec<u8>> = OnceLock::new();
    KEY.get_or_init(|| pkcs8(KeySize::Rsa2048))
}

fn signing_key() -> SigningKey {
    SigningKey::from_pkcs8_der(test_key()).expect("load key")
}

fn pem(label: &str, der: &[u8]) -> String {
    format!(
        "-----BEGIN {label}-----\n{}\n-----END {label}-----\n",
        STANDARD.encode(der)
    )
}

fn write_extension(dir: &Path) {
    fs::create_dir_all(dir.join("_locales/en")).expect("create locales");
    fs::write(
        dir.join("manifest.json"),
        r#"{"version":"0.1.0","manifest_version":3,"name":"x","key":"ZGV2","minimum_chrome_version":"125"}"#,
    )
    .expect("write manifest");
    fs::write(dir.join("background.js"), "export {};\n".repeat(100)).expect("write script");
    fs::write(dir.join("_locales/en/messages.json"), "{}").expect("write messages");
}

fn signed_fixture() -> Vec<u8> {
    let dir = TempDir::new();
    write_extension(&dir.0);
    let archive = package_extension(&dir.0, UPDATE_URL).expect("package");
    sign_crx3(&archive, &signing_key()).expect("sign")
}

#[test]
fn archive_is_reproducible_sorted_and_normalized() {
    let (first, second) = (TempDir::new(), TempDir::new());
    write_extension(&first.0);
    write_extension(&second.0);
    let a = package_extension(&first.0, UPDATE_URL).expect("package first");
    let b = package_extension(&second.0, UPDATE_URL).expect("package second");
    assert_eq!(a, b);

    let mut zip = zip::ZipArchive::new(Cursor::new(&a)).expect("open zip");
    let mut names = Vec::new();
    for index in 0..zip.len() {
        let entry = zip.by_index(index).expect("entry");
        assert_eq!(entry.last_modified(), Some(zip::DateTime::DEFAULT));
        assert_eq!(entry.unix_mode().map(|mode| mode & 0o7777), Some(0o644));
        names.push(entry.name().expect("entry name").into_owned());
    }
    assert_eq!(
        names,
        [
            "_locales/en/messages.json",
            "background.js",
            "manifest.json"
        ]
    );
}

#[test]
fn release_manifest_drops_the_dev_key_and_sets_the_update_url() {
    let dir = TempDir::new();
    write_extension(&dir.0);
    let archive = package_extension(&dir.0, UPDATE_URL).expect("package");
    let manifest = read_zip_manifest(&archive).expect("manifest");
    assert!(!manifest.contains_key("key"));
    assert_eq!(manifest["update_url"], UPDATE_URL);
    assert!(package_extension(&dir.0, "http://example.com/update.xml").is_err());
}

#[test]
fn refuses_key_material_hidden_files_and_symlinks() {
    for name in ["release.pem", "nested.KEY", ".env"] {
        let dir = TempDir::new();
        write_extension(&dir.0);
        fs::write(dir.path(name), "x").expect("write file");
        assert!(package_extension(&dir.0, UPDATE_URL).is_err(), "{name}");
    }
    #[cfg(unix)]
    {
        let dir = TempDir::new();
        write_extension(&dir.0);
        std::os::unix::fs::symlink("/etc/hostname", dir.path("link.txt")).expect("symlink");
        assert!(package_extension(&dir.0, UPDATE_URL).is_err());
    }
}

#[test]
fn crx3_round_trip_binds_the_extension_id_to_the_key() {
    let crx = signed_fixture();
    let verified = verify_crx3(&crx).expect("verify");
    assert_eq!(verified.extension_id, signing_key().extension_id());
    assert_eq!(verified.version, "0.1.0");
    assert_eq!(verified.minimum_chrome_version.as_deref(), Some("125"));
    assert_eq!(verified.sha256, sha256_hex(&crx));
    assert_eq!(crx, signed_fixture(), "signing must be deterministic");
}

#[test]
fn verification_rejects_any_tampering() {
    let crx = signed_fixture();
    let header_end = crx.len() - parse_crx3(&crx).expect("parse").archive.len();

    let mut archive_flip = crx.clone();
    archive_flip[header_end + 40] ^= 1;
    assert!(verify_crx3(&archive_flip).is_err());

    let mut appended = crx.clone();
    appended.push(0);
    assert!(verify_crx3(&appended).is_err());

    assert!(verify_crx3(&crx[..crx.len() - 1]).is_err());
}

/// Rebuild a CRX3 file with an edited header.
fn with_header(crx: &[u8], edit: impl FnOnce(&mut CrxFileHeader)) -> Vec<u8> {
    let parts = parse_crx3(crx).expect("parse");
    let mut header = parts.header;
    edit(&mut header);
    let header = header.encode_to_vec();
    let mut out = crx[..8].to_vec();
    let len = u32::try_from(header.len()).expect("header length");
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(&header);
    out.extend_from_slice(parts.archive);
    out
}

#[test]
fn verification_requires_one_proof_bound_to_the_declared_id() {
    let crx = signed_fixture();
    assert_eq!(with_header(&crx, |_| {}), crx);
    assert!(verify_crx3(&with_header(&crx, |h| h.sha256_with_rsa.clear())).is_err());
    assert!(verify_crx3(&with_header(&crx, |h| h.signed_header_data = None)).is_err());
    let doubled = with_header(&crx, |h| {
        let proof = h.sha256_with_rsa[0].clone();
        h.sha256_with_rsa.push(proof);
    });
    assert!(verify_crx3(&doubled).is_err());

    // A valid signature by another key does not claim this ID.
    let other = SigningKey::from_pkcs8_der(&pkcs8(KeySize::Rsa2048)).expect("other key");
    let archive = parse_crx3(&crx).expect("parse").archive;
    let foreign = sign_crx3(archive, &other).expect("sign");
    let foreign_id = verify_crx3(&foreign).expect("verify").extension_id;
    assert_ne!(foreign_id, signing_key().extension_id());
}

#[test]
fn verification_rejects_a_signed_but_unreleased_manifest() {
    let manifest = br#"{"version":"0.1.0","update_url":"https://example.com/u","key":"ZGV2"}"#;
    let files = BTreeMap::from([("manifest.json".to_owned(), manifest.to_vec())]);
    let crx = sign_crx3(&deterministic_zip(&files).expect("zip"), &signing_key()).expect("sign");
    assert!(verify_crx3(&crx).is_err());
}

#[test]
fn accepts_only_rsa_2048_keys() {
    let label = "PRIVATE KEY";
    let loaded = SigningKey::from_pem(&pem(label, test_key())).expect("PEM key");
    assert_eq!(loaded.spki_der(), signing_key().spki_der());
    assert!(SigningKey::from_pkcs8_der(&pkcs8(KeySize::Rsa3072)).is_err());
}

#[test]
fn openssl_accepts_the_signature_when_available() {
    if !cfg!(target_os = "linux") || Command::new("openssl").arg("version").output().is_err() {
        eprintln!("skipped: openssl is not available");
        return;
    }
    let crx = signed_fixture();
    let parts = parse_crx3(&crx).expect("parse");
    let proof = &parts.header.sha256_with_rsa[0];
    let signed = parts
        .header
        .signed_header_data
        .as_deref()
        .expect("signed data");
    let dir = TempDir::new();
    let spki = proof.public_key.as_deref().expect("public key");
    fs::write(dir.path("pub.pem"), pem("PUBLIC KEY", spki)).expect("write public key");
    fs::write(
        dir.path("sig"),
        proof.signature.as_deref().expect("signature"),
    )
    .expect("write sig");
    fs::write(
        dir.path("payload"),
        signed_payload(signed, parts.archive).expect("payload"),
    )
    .expect("write payload");
    let output = Command::new("openssl")
        .args(["dgst", "-sha256", "-verify"])
        .arg(dir.path("pub.pem"))
        .arg("-signature")
        .arg(dir.path("sig"))
        .arg(dir.path("payload"))
        .output()
        .expect("run openssl");
    assert!(output.status.success(), "{output:?}");
}

fn cli(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_oxi-browser-use-tools"))
        .args(args)
        .output()
        .expect("run CLI")
}

#[test]
fn cli_signs_verifies_and_writes_update_xml() {
    let dir = TempDir::new();
    let text = |name: &str| dir.path(name).to_string_lossy().into_owned();
    write_extension(&dir.path("dist"));
    fs::write(dir.path("signing"), pem("PRIVATE KEY", test_key())).expect("write key");
    let (dist, key, crx, xml) = (
        text("dist"),
        text("signing"),
        text("out.crx"),
        text("u.xml"),
    );
    let sign = [
        "crx-sign",
        "--extension-dir",
        &dist,
        "--key",
        &key,
        "--update-url",
        UPDATE_URL,
        "--out",
        &crx,
    ];
    let output = cli(&sign);
    assert!(output.status.success(), "{output:?}");

    let id = signing_key().extension_id();
    assert!(
        cli(&["verify-crx", &crx, "--expected-id", &id])
            .status
            .success()
    );
    let wrong = "a".repeat(32);
    assert!(
        !cli(&["verify-crx", &crx, "--expected-id", &wrong])
            .status
            .success()
    );

    let codebase = "https://example.com/oxi.crx";
    let output = cli(&[
        "update-xml",
        "--crx",
        &crx,
        "--codebase",
        codebase,
        "--out",
        &xml,
    ]);
    assert!(output.status.success(), "{output:?}");
    let rendered = fs::read_to_string(&xml).expect("read xml");
    let hash = sha256_hex(&fs::read(&crx).expect("read crx"));
    for expected in [
        id.as_str(),
        codebase,
        hash.as_str(),
        "prodversionmin=\"125\"",
    ] {
        assert!(rendered.contains(expected), "{expected}");
    }
}

#[test]
fn deterministic_zip_blocks_traversal_and_non_portable_entry_paths() {
    for bad in [
        "",
        "/etc/passwd",
        "../escape.js",
        "dir/../escape.js",
        "./manifest.json",
        "C:manifest.json",
        "c:/manifest.json",
        "dir\\manifest.json",
        "manifest.json\0.txt",
    ] {
        let files = BTreeMap::from([(bad.to_owned(), b"{}".to_vec())]);
        assert!(
            deterministic_zip(&files).is_err(),
            "expected deterministic_zip to reject {bad:?}"
        );
    }
}

#[test]
fn ts_bindings_check_detects_drift() {
    let dir = TempDir::new();
    let path = dir.path("contract.ts");
    let rendered = render_ts_bindings();
    assert!(rendered.contains("export type Refusal ="));
    assert!(!rendered.contains("bigint"));
    fs::write(&path, &rendered).expect("write bindings");
    assert!(check_ts_bindings(&path).is_ok());
    fs::write(&path, rendered.replace("surviving_tabs", "remaining")).expect("write drift");
    assert!(check_ts_bindings(&path).is_err());
}
