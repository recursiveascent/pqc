//! Deterministic post-quantum cryptographic posture audit core.
//!
//! Collection (`collect`) produces an evidence `Snapshot`. Evaluation
//! (`policy::evaluate`), disposition, diffing and packet rendering are pure
//! functions of that snapshot plus the embedded policy bundle.

pub mod bundle;
pub mod collect;
pub mod discover;
pub mod evidence;
pub mod fleet;
pub mod fleet_joins;
pub mod html;
pub mod packet;
pub mod policy;
pub mod report;
pub mod scope;
pub mod store;
pub mod vantage_drift;
pub mod verify_release;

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

/// Exactly 64 lowercase hex digits.
pub fn valid_hash(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// 1-32 lowercase letters, digits and single interior hyphens. Excluding `--`
/// keeps host IDs disjoint from listener and probe target IDs; excluding
/// `this-machine` keeps them disjoint from pre-hostname snapshots.
pub fn valid_host_id(s: &str) -> bool {
    if s.is_empty() || s.len() > 32 || s == "this-machine" || s.starts_with("this-machine-") {
        return false;
    }
    let bytes = s.as_bytes();
    if !bytes[0].is_ascii_lowercase() && !bytes[0].is_ascii_digit() {
        return false;
    }
    if bytes[bytes.len() - 1] == b'-' {
        return false;
    }
    let mut prev_dash = false;
    for &b in bytes {
        match b {
            b'a'..=b'z' | b'0'..=b'9' => prev_dash = false,
            b'-' if !prev_dash => prev_dash = true,
            _ => return false,
        }
    }
    true
}

/// Host ID for an OS hostname: its first label, reduced to `valid_host_id` form.
pub fn normalize_hostname(raw: &str) -> String {
    let short = raw.trim().split('.').next().unwrap_or("");
    let mut out = String::with_capacity(32);
    let mut prev_dash = true;
    for ch in short.chars() {
        let c = ch.to_ascii_lowercase();
        if c.is_ascii_lowercase() || c.is_ascii_digit() {
            out.push(c);
            prev_dash = false;
        } else if !prev_dash {
            out.push('-');
            prev_dash = true;
        }
        if out.len() >= 32 {
            break;
        }
    }
    while out.ends_with('-') {
        out.pop();
    }
    if !valid_host_id(&out) {
        "local-host".to_string()
    } else {
        out
    }
}

/// This machine's host ID.
pub fn capture_hostname() -> String {
    let raw = std::process::Command::new("hostname")
        .stdin(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
        .unwrap_or_default();
    normalize_hostname(&raw)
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
