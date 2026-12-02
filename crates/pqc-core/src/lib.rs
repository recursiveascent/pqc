//! Deterministic post-quantum cryptographic posture audit core.
//!
//! Collection (`collect`) produces an evidence `Snapshot`. Evaluation
//! (`policy::evaluate`), disposition, diffing and packet rendering are pure
//! functions of that snapshot plus the embedded policy bundle.

pub mod collect;
pub mod discover;
pub mod evidence;
pub mod html;
pub mod packet;
pub mod policy;
pub mod report;
pub mod scope;
pub mod store;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Lowercase hex SHA-256 digest.
pub type H = String;

/// Canonical JSON bytes: object keys sorted (serde_json's default map is a
/// BTreeMap), no insignificant whitespace, integers only in our domain.
pub fn canonical<T: Serialize + ?Sized>(v: &T) -> Vec<u8> {
    let value = serde_json::to_value(v).expect("wire types always serialize");
    serde_json::to_vec(&value).expect("values always serialize")
}

/// Domain-tagged SHA-256 over canonical JSON.
pub fn hash<T: Serialize + ?Sized>(domain: &str, v: &T) -> H {
    hex(&Sha256::digest(canonical(&(domain, v))))
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn sha256_hex(bytes: &[u8]) -> H {
    hex(&Sha256::digest(bytes))
}

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug, Hash)]
pub enum Profile {
    #[serde(rename = "IMMEDIATE_HYBRID")]
    ImmediateHybrid,
    #[serde(rename = "CNSA_2_0_STRICT")]
    Cnsa20Strict,
    #[serde(rename = "STOPGAP_NO_256_ECC")]
    StopgapNo256Ecc,
}

impl Profile {
    pub fn parse(s: &str) -> Option<Profile> {
        serde_json::from_value(serde_json::Value::String(s.to_string())).ok()
    }
    pub fn as_str(self) -> &'static str {
        match self {
            Profile::ImmediateHybrid => "IMMEDIATE_HYBRID",
            Profile::Cnsa20Strict => "CNSA_2_0_STRICT",
            Profile::StopgapNo256Ecc => "STOPGAP_NO_256_ECC",
        }
    }
}

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub enum Tier {
    #[serde(rename = "P0_CRITICAL")]
    P0,
    #[serde(rename = "P1_HIGH")]
    P1,
    #[serde(rename = "P2_MEDIUM")]
    P2,
    #[serde(rename = "P3_INFO")]
    P3,
}

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Verdict {
    Pass,
    Fail,
    Stopgap,
    LegacyException,
    Transitional,
    Unknown,
}

impl Verdict {
    pub fn as_str(self) -> &'static str {
        match self {
            Verdict::Pass => "PASS",
            Verdict::Fail => "FAIL",
            Verdict::Stopgap => "STOPGAP",
            Verdict::LegacyException => "LEGACY_EXCEPTION",
            Verdict::Transitional => "TRANSITIONAL",
            Verdict::Unknown => "UNKNOWN",
        }
    }
}
