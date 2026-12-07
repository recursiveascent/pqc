//! The fleet roster: hosts the operator has authorized, and where each
//! snapshot of them came from. Also the issues found across them.

use crate::evidence::HostFacts;
use crate::report::{Issue, Kind, Report};
use crate::scope::ProbeEndpoint;
use crate::{H, hash};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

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

/// One host's copy of a fleet issue.
#[derive(Serialize, Clone, Debug)]
pub struct HostIssue {
    pub host_id: String,
    pub issue: Issue,
}

/// An issue, and the hosts that have it.
#[derive(Serialize, Clone, Debug)]
pub struct FleetIssue {
    /// From `fleet_issue_id`.
    pub id: H,
    /// Short form of `id`, unambiguous only among the issues listed with it.
    pub display_id: String,
    /// Names no host if the issue's kind is collapse-eligible.
    pub title: String,
    /// In the order the hosts were given. A host is repeated if several of
    /// its servers have the issue.
    pub hosts: Vec<HostIssue>,
}

/// An issue's title without the server or host it names.
fn fleet_title(kind: &Kind, host_id: &str, title: &str) -> String {
    if !kind.is_collapse_eligible() {
        return title.to_string();
    }
    // Tailscale titles name the host, which the kind does not hold.
    let (_, label) = kind.parts();
    let name = if label.is_empty() { host_id } else { label };
    title.replacen(&format!(" on {name} "), " ", 1)
}

/// ID of an issue on `host_id`, the same from scan to scan. A
/// collapse-eligible issue has one ID on every host that needs the same fix,
/// however many do.
pub fn fleet_issue_id(kind: &Kind, host_id: &str, title: &str, fix: &[String]) -> H {
    const DOMAIN: &str = "pqc/fleet-issue/v1";
    let (tag, subject) = kind.parts();
    if kind.is_collapse_eligible() {
        let title = fleet_title(kind, host_id, title);
        hash(DOMAIN, &("policy", tag, title, hash("pqc/fleet-issue-fix/v1", fix)))
    } else {
        hash(DOMAIN, &("host", host_id, tag, subject))
    }
}

/// `#` and the shortest prefix, at least 4 digits, that tells each ID apart
/// from every other ID in the list.
pub fn assign_display_ids(ids: &[H]) -> Vec<String> {
    let shared = |a: &H, b: &H| a.bytes().zip(b.bytes()).take_while(|(x, y)| x == y).count();
    ids.iter()
        .map(|id| {
            let need = ids.iter().filter(|o| *o != id).map(|o| shared(id, o) + 1).max().unwrap_or(0);
            format!("#{}", id.get(..need.max(4)).unwrap_or(id))
        })
        .collect()
}

/// Every host's issues, worst first, with those that share an ID as one. Each
/// report must be made from facts whose `hostname` is the host ID given here:
/// titles that name a host by anything else do not collapse.
pub fn fleet_issues<'a>(reports: impl IntoIterator<Item = (&'a str, &'a Report)>) -> Vec<FleetIssue> {
    let mut by_id: BTreeMap<H, Vec<HostIssue>> = BTreeMap::new();
    for (host_id, report) in reports {
        for issue in &report.issues {
            let id = fleet_issue_id(&issue.kind, host_id, &issue.title, &issue.fix);
            by_id.entry(id).or_default().push(HostIssue { host_id: host_id.to_string(), issue: issue.clone() });
        }
    }
    let mut groups: Vec<(H, Vec<HostIssue>)> = by_id.into_iter().collect();
    // Severity is not part of the ID, so hosts may differ; the worst decides.
    fn worst(hosts: &[HostIssue]) -> Option<impl Ord> {
        hosts.iter().map(|h| h.issue.order()).min()
    }
    groups.sort_by(|(_, x), (_, y)| worst(x).cmp(&worst(y)));
    let ids: Vec<H> = groups.iter().map(|(id, _)| id.clone()).collect();
    groups
        .into_iter()
        .zip(assign_display_ids(&ids))
        .map(|((id, hosts), display_id)| {
            let title = fleet_title(&hosts[0].issue.kind, &hosts[0].host_id, &hosts[0].issue.title);
            FleetIssue { id, display_id, title, hosts }
        })
        .collect()
}
