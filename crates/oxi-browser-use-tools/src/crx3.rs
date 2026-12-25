//! CRX3 container signing and verification.
//!
//! Layout: `Cr24`, format version `3`, header length, `CrxFileHeader` protobuf, ZIP archive. Each
//! signature covers `"CRX3 SignedData\0"`, the little-endian length of `signed_header_data`, that
//! data itself, and the archive.

use aws_lc_rs::encoding::{AsDer, PublicKeyX509Der};
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{
    KeyPair, RSA_PKCS1_2048_8192_SHA256, RSA_PKCS1_SHA256, RsaKeyPair, UnparsedPublicKey,
};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use prost::Message;
use sha2::{Digest, Sha256};

use crate::ToolError;
use crate::archive::{manifest_str, read_zip_manifest};
use crate::update_xml::{validate_https_url, validate_version};

const MAGIC: &[u8; 4] = b"Cr24";
const FORMAT_VERSION: u32 = 3;
const SIGNATURE_CONTEXT: &[u8] = b"CRX3 SignedData\0";
const PREFIX_LEN: usize = 12;
const RSA_2048_BYTES: usize = 256;

/// Maximum accepted CRX3 header length (1 MiB).
pub const MAX_HEADER_BYTES: usize = 1024 * 1024;

/// `CrxFileHeader` of Chromium's `crx3.proto`.
#[derive(Clone, PartialEq, Message)]
pub struct CrxFileHeader {
    /// RSA PKCS#1 v1.5 SHA-256 proofs.
    #[prost(message, repeated, tag = "2")]
    pub sha256_with_rsa: Vec<AsymmetricKeyProof>,
    /// ECDSA P-256 SHA-256 proofs. This tool neither writes nor accepts them.
    #[prost(message, repeated, tag = "3")]
    pub sha256_with_ecdsa: Vec<AsymmetricKeyProof>,
    /// Encoded [`SignedData`].
    #[prost(bytes = "vec", optional, tag = "10000")]
    pub signed_header_data: Option<Vec<u8>>,
}

/// One public key and its signature.
#[derive(Clone, PartialEq, Message)]
pub struct AsymmetricKeyProof {
    /// X.509 `SubjectPublicKeyInfo` DER.
    #[prost(bytes = "vec", optional, tag = "1")]
    pub public_key: Option<Vec<u8>>,
    /// Signature over the CRX3 signed payload.
    #[prost(bytes = "vec", optional, tag = "2")]
    pub signature: Option<Vec<u8>>,
}

/// Signed part of the header.
#[derive(Clone, PartialEq, Message)]
pub struct SignedData {
    /// First 16 bytes of the SHA-256 of the developer's public key.
    #[prost(bytes = "vec", optional, tag = "1")]
    pub crx_id: Option<Vec<u8>>,
}

/// Derive Chrome's deterministic 32-character `a-p` extension ID from DER-encoded SPKI bytes.
#[must_use]
pub fn extension_id_from_spki(spki_der: &[u8]) -> String {
    let digest = Sha256::digest(spki_der);
    encode_crx_id(&digest[..16])
}

fn encode_crx_id(crx_id: &[u8]) -> String {
    let mut id = String::with_capacity(crx_id.len() * 2);
    for &byte in crx_id {
        id.push((b'a' + (byte >> 4)) as char);
        id.push((b'a' + (byte & 0x0f)) as char);
    }
    id
}

/// Lowercase hex SHA-256 of `bytes`.
#[must_use]
pub fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// RSA-2048 release signing key.
pub struct SigningKey {
    pair: RsaKeyPair,
    spki: Vec<u8>,
}

impl SigningKey {
    /// Parse an unencrypted `PRIVATE KEY` (PKCS#8) or `RSA PRIVATE KEY` (PKCS#1) PEM block.
    pub fn from_pem(pem: &str) -> Result<Self, ToolError> {
        if let Some(der) = pem_block(pem, "PRIVATE KEY")? {
            return Self::from_pair(RsaKeyPair::from_pkcs8(&der));
        }
        if let Some(der) = pem_block(pem, "RSA PRIVATE KEY")? {
            return Self::from_pair(RsaKeyPair::from_der(&der));
        }
        Err(ToolError::InvalidKey(
            "expected an unencrypted PKCS#8 or PKCS#1 PEM private key".to_owned(),
        ))
    }

    /// Parse a PKCS#8 DER private key.
    pub fn from_pkcs8_der(der: &[u8]) -> Result<Self, ToolError> {
        Self::from_pair(RsaKeyPair::from_pkcs8(der))
    }

    fn from_pair<E: std::fmt::Display>(pair: Result<RsaKeyPair, E>) -> Result<Self, ToolError> {
        let pair = pair.map_err(|err| ToolError::InvalidKey(err.to_string()))?;
        if pair.public_modulus_len() != RSA_2048_BYTES {
            return Err(ToolError::InvalidKey(format!(
                "expected RSA-2048, got RSA-{}",
                pair.public_modulus_len() * 8
            )));
        }
        let spki: PublicKeyX509Der<'_> = pair
            .public_key()
            .as_der()
            .map_err(|_| ToolError::InvalidKey("cannot encode the public key".to_owned()))?;
        let spki = spki.as_ref().to_vec();
        Ok(Self { pair, spki })
    }

    /// X.509 `SubjectPublicKeyInfo` DER of the public key.
    #[must_use]
    pub fn spki_der(&self) -> &[u8] {
        &self.spki
    }

    /// Extension ID that Chrome derives from this key.
    #[must_use]
    pub fn extension_id(&self) -> String {
        extension_id_from_spki(&self.spki)
    }

    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, ToolError> {
        let mut signature = vec![0u8; self.pair.public_modulus_len()];
        self.pair
            .sign(
                &RSA_PKCS1_SHA256,
                &SystemRandom::new(),
                message,
                &mut signature,
            )
            .map_err(|_| ToolError::InvalidKey("RSA signing failed".to_owned()))?;
        Ok(signature)
    }
}

fn pem_block(pem: &str, label: &str) -> Result<Option<Vec<u8>>, ToolError> {
    let Some((_, rest)) = pem.split_once(&format!("-----BEGIN {label}-----")) else {
        return Ok(None);
    };
    let Some((body, _)) = rest.split_once(&format!("-----END {label}-----")) else {
        return Err(ToolError::InvalidKey("unterminated PEM block".to_owned()));
    };
    let compact: String = body.split_whitespace().collect();
    STANDARD
        .decode(compact)
        .map(Some)
        .map_err(|_| ToolError::InvalidKey("PEM body is not valid base64".to_owned()))
}

/// Bytes covered by every CRX3 signature.
pub fn signed_payload(signed_header_data: &[u8], archive: &[u8]) -> Result<Vec<u8>, ToolError> {
    let header_len = u32_len(signed_header_data)?;
    let mut payload =
        Vec::with_capacity(SIGNATURE_CONTEXT.len() + 4 + signed_header_data.len() + archive.len());
    payload.extend_from_slice(SIGNATURE_CONTEXT);
    payload.extend_from_slice(&header_len.to_le_bytes());
    payload.extend_from_slice(signed_header_data);
    payload.extend_from_slice(archive);
    Ok(payload)
}

fn u32_len(bytes: &[u8]) -> Result<u32, ToolError> {
    u32::try_from(bytes.len())
        .map_err(|_| ToolError::InvalidCrx("header does not fit in 32 bits".to_owned()))
}

/// Sign a ZIP archive into a CRX3 file. The same key and archive always give the same bytes.
pub fn sign_crx3(archive: &[u8], key: &SigningKey) -> Result<Vec<u8>, ToolError> {
    let digest = Sha256::digest(key.spki_der());
    let signed_header_data = SignedData {
        crx_id: Some(digest[..16].to_vec()),
    }
    .encode_to_vec();
    let signature = key.sign(&signed_payload(&signed_header_data, archive)?)?;
    let header = CrxFileHeader {
        sha256_with_rsa: vec![AsymmetricKeyProof {
            public_key: Some(key.spki_der().to_vec()),
            signature: Some(signature),
        }],
        sha256_with_ecdsa: Vec::new(),
        signed_header_data: Some(signed_header_data),
    }
    .encode_to_vec();

    let mut crx = Vec::with_capacity(PREFIX_LEN + header.len() + archive.len());
    crx.extend_from_slice(MAGIC);
    crx.extend_from_slice(&FORMAT_VERSION.to_le_bytes());
    crx.extend_from_slice(&u32_len(&header)?.to_le_bytes());
    crx.extend_from_slice(&header);
    crx.extend_from_slice(archive);
    Ok(crx)
}

/// Structural parts of a CRX3 file. Parsing alone proves nothing about its signature.
#[derive(Debug)]
pub struct Crx3Parts<'a> {
    /// Decoded header.
    pub header: CrxFileHeader,
    /// Signed ZIP archive.
    pub archive: &'a [u8],
}

/// Split a CRX3 file into its header and archive.
pub fn parse_crx3(crx: &[u8]) -> Result<Crx3Parts<'_>, ToolError> {
    let invalid = |detail: &str| ToolError::InvalidCrx(detail.to_owned());
    let (magic, rest) = crx
        .split_first_chunk::<4>()
        .ok_or_else(|| invalid("truncated prefix"))?;
    let (version, rest) = rest
        .split_first_chunk::<4>()
        .ok_or_else(|| invalid("truncated prefix"))?;
    let (header_len, rest) = rest
        .split_first_chunk::<4>()
        .ok_or_else(|| invalid("truncated prefix"))?;
    if magic != MAGIC {
        return Err(invalid("missing Cr24 magic"));
    }
    if u32::from_le_bytes(*version) != FORMAT_VERSION {
        return Err(invalid("unsupported format version"));
    }
    let header_len = u32::from_le_bytes(*header_len) as usize;
    if header_len > MAX_HEADER_BYTES || header_len > rest.len() {
        return Err(invalid("header length out of bounds"));
    }
    let (header, archive) = rest.split_at(header_len);
    let header = CrxFileHeader::decode(header).map_err(|_| invalid("malformed header"))?;
    Ok(Crx3Parts { header, archive })
}

/// Facts about a CRX3 file whose signature and manifest were verified.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct VerifiedCrx {
    /// Extension ID bound to the signing key.
    pub extension_id: String,
    /// Manifest version.
    pub version: String,
    /// `minimum_chrome_version` of the manifest, when set.
    pub minimum_chrome_version: Option<String>,
    /// HTTPS update manifest URL.
    pub update_url: String,
    /// Lowercase hex SHA-256 of the whole CRX3 file.
    pub sha256: String,
    /// Size of the whole CRX3 file in bytes.
    pub bytes: usize,
}

/// Verify the signature, key binding, and release manifest of a CRX3 file.
///
/// Every proof in the header must verify, and exactly one must belong to the declared `crx_id`.
pub fn verify_crx3(crx: &[u8]) -> Result<VerifiedCrx, ToolError> {
    let invalid = |detail: &str| ToolError::InvalidCrx(detail.to_owned());
    let Crx3Parts { header, archive } = parse_crx3(crx)?;
    if !header.sha256_with_ecdsa.is_empty() {
        return Err(invalid("ECDSA proofs are not supported"));
    }
    let signed_header_data = header
        .signed_header_data
        .ok_or_else(|| invalid("missing signed header data"))?;
    let crx_id = SignedData::decode(signed_header_data.as_slice())
        .ok()
        .and_then(|data| data.crx_id)
        .filter(|id| id.len() == 16)
        .ok_or_else(|| invalid("missing or malformed crx_id"))?;

    let payload = signed_payload(&signed_header_data, archive)?;
    let mut developer_proofs = 0usize;
    for proof in &header.sha256_with_rsa {
        let (Some(public_key), Some(signature)) = (&proof.public_key, &proof.signature) else {
            return Err(invalid("incomplete key proof"));
        };
        UnparsedPublicKey::new(&RSA_PKCS1_2048_8192_SHA256, public_key)
            .verify(&payload, signature)
            .map_err(|_| invalid("signature does not verify"))?;
        if Sha256::digest(public_key)[..16] == crx_id[..] {
            developer_proofs += 1;
        }
    }
    if developer_proofs != 1 {
        return Err(invalid("crx_id is not bound to exactly one signing key"));
    }

    let manifest = read_zip_manifest(archive)?;
    if manifest.contains_key("key") {
        return Err(invalid("manifest still contains the development key"));
    }
    let version = manifest_str(&manifest, "version")?;
    validate_version("manifest version", version)?;
    let update_url = manifest_str(&manifest, "update_url")?;
    validate_https_url("update_url", update_url)?;
    Ok(VerifiedCrx {
        extension_id: encode_crx_id(&crx_id),
        version: version.to_owned(),
        minimum_chrome_version: manifest
            .get("minimum_chrome_version")
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned),
        update_url: update_url.to_owned(),
        sha256: sha256_hex(crx),
        bytes: crx.len(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn derives_32_char_a_to_p_extension_id() {
        let id = extension_id_from_spki(b"synthetic-spki-test-vector");
        assert_eq!(id.len(), 32);
        assert!(id.bytes().all(|b| (b'a'..=b'p').contains(&b)));
        assert_eq!(id, extension_id_from_spki(b"synthetic-spki-test-vector"));
    }

    #[test]
    fn maps_each_nibble_to_a_letter() {
        // SHA-256("") starts with e3b0c44298fc1c149afbf4c8996fb924.
        assert_eq!(
            extension_id_from_spki(b""),
            "odlameecjipmbmbejkplpemijjgpljce"
        );
    }

    #[test]
    fn rejects_truncated_and_foreign_containers() {
        assert!(parse_crx3(b"Cr24").is_err());
        assert!(parse_crx3(b"PK\x03\x04\x03\0\0\0\0\0\0\0").is_err());
        assert!(parse_crx3(b"Cr24\x02\0\0\0\0\0\0\0").is_err());
        assert!(parse_crx3(b"Cr24\x03\0\0\0\xff\xff\xff\xff").is_err());
    }

    #[test]
    fn rejects_unusable_pem() {
        assert!(SigningKey::from_pem("not a key").is_err());
        let label = "PRIVATE KEY";
        let garbage = format!("-----BEGIN {label}-----\nAAAA\n-----END {label}-----\n");
        assert!(SigningKey::from_pem(&garbage).is_err());
    }
}
