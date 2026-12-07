//! The fleet roster: hosts the operator has authorized, and where each
//! snapshot of them came from.

use crate::H;
use crate::evidence::HostFacts;
use crate::scope::ProbeEndpoint;
use serde::{Deserialize, Serialize};

/// How a host's evidence is obtained.
#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug, Hash)]
#[serde(rename_all = "snake_case")]
pub enum HostMode {
    Ssh,
    /// Bundles are carried here by the operator; never contacted over SSH.
    Import,
    ProbeOnly,
    /// The machine pqc is running on.
    Local,
}

impl HostMode {
    pub fn parse(s: &str) -> Option<HostMode> {
        serde_json::from_value(serde_json::Value::String(s.to_string())).ok()
    }
    pub fn as_str(self) -> &'static str {
        match self {
            HostMode::Ssh => "ssh",
            HostMode::Import => "import",
            HostMode::ProbeOnly => "probe_only",
            HostMode::Local => "local",
        }
    }
}

/// Where a host was examined from.
#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug, Hash)]
#[serde(rename_all = "snake_case")]
pub enum Vantage {
    /// On the host itself.
    Local,
    /// Over the network, from the controller.
    Probe,
}

impl Vantage {
    pub fn parse(s: &str) -> Option<Vantage> {
        serde_json::from_value(serde_json::Value::String(s.to_string())).ok()
    }
    pub fn as_str(self) -> &'static str {
        match self {
            Vantage::Local => "local",
            Vantage::Probe => "probe",
        }
    }
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
pub struct FleetHost {
    pub id: String,
    pub ssh_target: Option<String>,
    pub mode: HostMode,
    pub probe_endpoints: Vec<ProbeEndpoint>,
    pub default_sudo: bool,
    pub remote_bin: Option<String>,
    pub active: bool,
    pub added_at: i64,
}

/// The latest attempt to examine a host from one vantage.
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
pub struct HostAttempt {
    pub host_id: String,
    pub vantage: Vantage,
    pub attempted_at: i64,
    /// Why the attempt failed; `None` if it succeeded.
    pub error: Option<String>,
}

/// Which host a snapshot describes, and what came with it besides evidence.
#[derive(Serialize, Deserialize, Clone, PartialEq, Debug)]
pub struct HostSnapshotMeta {
    pub snapshot_id: i64,
    pub host_id: String,
    pub vantage: Vantage,
    pub bundle_digest: Option<H>,
    pub host_facts: HostFacts,
    /// Bundle contents that are not evidence, such as service bindings; `{}`
    /// if there were none.
    pub bundle_meta: serde_json::Value,
    pub captured_at: i64,
}
