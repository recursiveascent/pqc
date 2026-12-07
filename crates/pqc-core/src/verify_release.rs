//! Release authenticity: an offline ML-DSA-87 signature over `SHA256SUMS.txt`,
//! which in turn pins every release archive by SHA-256.
//!
//! The signed message is `RELEASE_SIGNING_DOMAIN || raw SHA256SUMS.txt bytes`
//! with an empty ML-DSA context; `SHA256SUMS.txt.sig` is the raw signature.
//! Verify the signature before trusting anything parsed from the sums.

use crate::{sha256_hex, valid_hash};
use aws_lc_rs::signature::{KeyPair, ML_DSA_87, ML_DSA_87_SIGNING, PqdsaKeyPair, UnparsedPublicKey};
use std::collections::BTreeMap;
use std::fmt;

pub const RELEASE_SIGNING_DOMAIN: &[u8] = b"pqc-release-v1\n";
pub const ML_DSA_87_SIG_LEN: usize = 4627;
pub const ML_DSA_87_PUBLIC_KEY_LEN: usize = 2592;

/// The raw ML-DSA-87 public key that release signatures must verify against.
///
/// PLACEHOLDER: no release key exists yet, so this is empty and every
/// verification against it fails with `BadPublicKey`. To set it, run
/// `pqc-release-sign keygen --key KEY --pubkey crates/pqc-core/src/release-key.pub`
/// with KEY on offline storage, and change the value to
/// `include_bytes!("release-key.pub")`. Never pad the placeholder to full
/// length: signatures can be forged for an all-zero ML-DSA key.
pub const EMBEDDED_RELEASE_PUBLIC_KEY: &[u8] = &[];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerifyError {
    BadPublicKey,
    BadSignatureLength,
    InvalidSignature,
    MalformedSums,
    ArchiveNotListed,
    ChecksumMismatch,
}

impl fmt::Display for VerifyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            VerifyError::BadPublicKey => "release public key is missing or is not an ML-DSA-87 key",
            VerifyError::BadSignatureLength => "release signature is not 4627 bytes",
            VerifyError::InvalidSignature => "release signature does not match SHA256SUMS.txt",
            VerifyError::MalformedSums => "SHA256SUMS.txt is malformed",
            VerifyError::ArchiveNotListed => "archive is not listed in SHA256SUMS.txt",
            VerifyError::ChecksumMismatch => "archive does not match its SHA256SUMS.txt entry",
        })
    }
}

impl std::error::Error for VerifyError {}

/// The exact message that is signed for a `SHA256SUMS.txt`.
pub fn frame_release_sums(sums: &[u8]) -> Vec<u8> {
    [RELEASE_SIGNING_DOMAIN, sums].concat()
}

pub fn verify_sums_signature(pubkey: &[u8], sums: &[u8], sig: &[u8]) -> Result<(), VerifyError> {
    if pubkey.len() != ML_DSA_87_PUBLIC_KEY_LEN {
        return Err(VerifyError::BadPublicKey);
    }
    if sig.len() != ML_DSA_87_SIG_LEN {
        return Err(VerifyError::BadSignatureLength);
    }
    UnparsedPublicKey::new(&ML_DSA_87, pubkey)
        .verify(&frame_release_sums(sums), sig)
        .map_err(|_| VerifyError::InvalidSignature)
}

/// Parse `<64 lowercase hex>  <filename>` lines into filename -> digest.
/// Anything else, including a repeated name or an empty file, is malformed.
pub fn parse_sha256sums(sums: &str) -> Result<BTreeMap<String, String>, VerifyError> {
    let mut out = BTreeMap::new();
    for line in sums.strip_suffix('\n').unwrap_or(sums).split('\n') {
        let (digest, name) = line.split_once("  ").ok_or(VerifyError::MalformedSums)?;
        if !valid_hash(digest)
            || !valid_archive_name(name)
            || out.insert(name.to_string(), digest.to_string()).is_some()
        {
            return Err(VerifyError::MalformedSums);
        }
    }
    Ok(out)
}

/// A bare file name that is safe as a path component and as an argument.
fn valid_archive_name(s: &str) -> bool {
    !s.is_empty()
        && !s.starts_with(['.', '-'])
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'+'))
}

pub fn verify_archive_checksum(
    sums: &BTreeMap<String, String>,
    name: &str,
    archive: &[u8],
) -> Result<(), VerifyError> {
    let expected = sums.get(name).ok_or(VerifyError::ArchiveNotListed)?;
    if sha256_hex(archive) != *expected {
        return Err(VerifyError::ChecksumMismatch);
    }
    Ok(())
}

/// Release-tooling only: a new signing key as (PKCS#8 DER private key, raw
/// public key).
pub fn generate_release_key() -> Result<(Vec<u8>, Vec<u8>), String> {
    let key = PqdsaKeyPair::generate(&ML_DSA_87_SIGNING).map_err(|_| "ML-DSA-87 key generation failed")?;
    let pkcs8 = key.to_pkcs8v1().map_err(|_| "ML-DSA-87 key encoding failed")?;
    Ok((pkcs8.as_ref().to_vec(), key.public_key().as_ref().to_vec()))
}

/// Release-tooling only: sign a `SHA256SUMS.txt` with a PKCS#8 key, returning
/// (raw public key, raw signature).
pub fn sign_sums(pkcs8: &[u8], sums: &[u8]) -> Result<(Vec<u8>, Vec<u8>), String> {
    let key = PqdsaKeyPair::from_pkcs8(&ML_DSA_87_SIGNING, pkcs8)
        .map_err(|e| format!("not an ML-DSA-87 PKCS#8 private key: {e}"))?;
    let mut sig = vec![0; ML_DSA_87_SIG_LEN];
    key.sign(&frame_release_sums(sums), &mut sig).map_err(|_| "ML-DSA-87 signing failed")?;
    Ok((key.public_key().as_ref().to_vec(), sig))
}

/// Tests only: sign with a throwaway key, returning (public key, signature).
#[doc(hidden)]
pub fn generate_test_keypair_and_sign(sums: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let (pkcs8, _) = generate_release_key().expect("key generation");
    sign_sums(&pkcs8, sums).expect("signing")
}
