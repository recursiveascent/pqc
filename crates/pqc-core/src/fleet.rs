//! The fleet roster: hosts the operator has authorized, and where each
//! snapshot of them came from. Also the issues found across them.

use crate::evidence::{HostFacts, Snapshot};
use crate::policy::{Change, DiffEntry, Policy, covers, diff, disposition, evaluate};
use crate::report::{Issue, Kind, Report};
use crate::scope::ProbeEndpoint;
use crate::store::{Store, StoreError};
use crate::{H, Profile, Verdict, hash};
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

/// Which vantages to compare.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum DiffVantage {
    All,
    Local,
    Probe,
}

impl DiffVantage {
    pub fn parse(s: &str) -> Option<DiffVantage> {
        match s {
            "all" => Some(DiffVantage::All),
            "local" => Some(DiffVantage::Local),
            "probe" => Some(DiffVantage::Probe),
            _ => None,
        }
    }

    fn vantages(self) -> &'static [Vantage] {
        match self {
            DiffVantage::All => &[Vantage::Local, Vantage::Probe],
            DiffVantage::Local => &[Vantage::Local],
            DiffVantage::Probe => &[Vantage::Probe],
        }
    }
}

/// The snapshots of one vantage that were compared.
#[derive(Serialize, Clone, PartialEq, Debug)]
pub struct VantageDiff {
    pub vantage: Vantage,
    /// `None` if there is nothing earlier to compare with.
    pub from: Option<i64>,
    /// `None` if the latest attempt failed.
    pub to: Option<i64>,
    /// When that attempt was made.
    pub failed_at: Option<i64>,
}

#[derive(Serialize, Clone, PartialEq, Debug)]
pub struct HostDiffEntry {
    pub vantage: Vantage,
    #[serde(flatten)]
    pub entry: DiffEntry,
}

/// What changed on a host.
#[derive(Serialize, Clone, PartialEq, Debug)]
pub struct HostDiffResult {
    #[serde(rename = "host")]
    pub host_id: String,
    pub profile: Profile,
    pub policy_hash: H,
    pub vantages: Vec<VantageDiff>,
    #[serde(rename = "changes")]
    pub entries: Vec<HostDiffEntry>,
}

/// Compare two snapshots of a host or, by default, the latest from each
/// vantage with the one before it.
pub fn host_diff(
    store: &Store,
    host_id: &str,
    vantage: DiffVantage,
    from: Option<i64>,
    to: Option<i64>,
    profile: Profile,
    policy: &Policy,
) -> Result<HostDiffResult, StoreError> {
    store.get_fleet_host(host_id)?.ok_or(StoreError::NotFound("UNKNOWN_HOST"))?;
    // Both sides are evaluated anew, so that only the evidence differs.
    let assess = |id| Ok::<_, StoreError>(evaluate(&store.snapshot(id)?.snapshot, policy, profile));
    let mut vantages = vec![];
    match (from, to) {
        (Some(from), Some(to)) => {
            let vantage_of = |id| match store.host_snapshot_meta(id)? {
                Some(m) if m.host_id == host_id => Ok(m.vantage),
                // Tell a snapshot of something else from none at all.
                _ => store.snapshot(id).and(Err(StoreError::Conflict("HOST_MISMATCH"))),
            };
            let (v, other) = (vantage_of(from)?, vantage_of(to)?);
            if v != other || !vantage.vantages().contains(&v) {
                return Err(StoreError::Conflict("VANTAGE_MISMATCH"));
            }
            vantages.push(VantageDiff { vantage: v, from: Some(from), to: Some(to), failed_at: None });
        }
        (None, None) => {
            let attempts = store.host_attempts(host_id)?;
            for &v in vantage.vantages() {
                let Some(latest) = store.latest_host_snapshot(host_id, v)? else { continue };
                let failed = attempts.iter().find(|a| a.vantage == v && a.error.is_some() && a.attempted_at > latest.captured_at);
                let latest = latest.snapshot_id;
                vantages.push(match failed {
                    Some(a) => VantageDiff { vantage: v, from: Some(latest), to: None, failed_at: Some(a.attempted_at) },
                    None => {
                        let previous = store.previous_host_snapshot(latest)?.map(|m| m.snapshot_id);
                        VantageDiff { vantage: v, from: previous, to: Some(latest), failed_at: None }
                    }
                });
            }
            if vantages.is_empty() {
                return Err(StoreError::NotFound("SNAPSHOT_NOT_FOUND"));
            }
        }
        _ => return Err(StoreError::Invalid("name both snapshots to compare, or neither".into())),
    }

    let mut entries = vec![];
    for d in &vantages {
        let changes = match (d.from, d.to) {
            (Some(from), Some(to)) => diff(&assess(from)?, &assess(to)?),
            (Some(from), None) => {
                let lost = |f: crate::policy::Finding| DiffEntry { key: f.key.clone(), change: Change::Unobserved, before: Some(f), after: None };
                assess(from)?.findings.into_iter().map(lost).collect()
            }
            (None, _) => vec![],
        };
        entries.extend(changes.into_iter().map(|entry| HostDiffEntry { vantage: d.vantage, entry }));
    }
    Ok(HostDiffResult { host_id: host_id.into(), profile, policy_hash: policy.hash.clone(), vantages, entries })
}

/// How old evidence may be, in seconds, and still describe a host.
pub const DEFAULT_MAX_AGE: i64 = 7 * 86400;

/// Whether new evidence shows a finding to be fixed.
#[derive(Serialize, Clone, Copy, PartialEq, Eq, Debug)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ExpectResolvedOutcome {
    /// Gone, or accepted.
    Resolved,
    StillPresent,
    /// The evidence is too old to say.
    #[serde(rename = "STALE_VERIFICATION_EVIDENCE")]
    StaleEvidence,
    /// The evidence does not cover everywhere the finding was.
    Unobserved,
}

impl ExpectResolvedOutcome {
    pub fn exit_code(self) -> i32 {
        match self {
            ExpectResolvedOutcome::Resolved => 0,
            ExpectResolvedOutcome::StillPresent => 3,
            ExpectResolvedOutcome::StaleEvidence | ExpectResolvedOutcome::Unobserved => 4,
        }
    }
}

/// Whether `snapshot` shows that `finding_key` on `host_id` is fixed. Call
/// before committing it: it must be newer than every snapshot from this
/// vantage in `store`.
#[allow(clippy::too_many_arguments)]
pub fn evaluate_expect_resolved(
    store: &Store,
    host_id: &str,
    vantage: Vantage,
    snapshot: &Snapshot,
    captured_at: i64,
    finding_key: &H,
    profile: Profile,
    policy: &Policy,
    now: i64,
    max_age: i64,
) -> Result<ExpectResolvedOutcome, StoreError> {
    let history = store.host_snapshots_for_history(host_id, vantage)?;
    let outdated = history.first().is_some_and(|latest| captured_at <= latest.captured_at);
    if outdated || now.saturating_sub(captured_at) > max_age {
        return Ok(ExpectResolvedOutcome::StaleEvidence);
    }
    let a = evaluate(snapshot, policy, profile);
    // Not only what blocks the gate: a finding that needs no fix to pass it,
    // or that others must fix, is not fixed either.
    let gate = disposition(&a, &store.decisions(profile, &policy.hash)?, now, true);
    let present = a.findings.iter().any(|f| f.key == *finding_key && f.verdict != Verdict::Pass);
    if present && !gate.accepted.iter().any(|k| k == finding_key) {
        return Ok(ExpectResolvedOutcome::StillPresent);
    }
    for m in history {
        let was = evaluate(&store.snapshot(m.snapshot_id)?.snapshot, policy, profile);
        if let Some(f) = was.findings.iter().find(|f| f.key == *finding_key) {
            let seen = covers(&a, f);
            return Ok(if seen { ExpectResolvedOutcome::Resolved } else { ExpectResolvedOutcome::Unobserved });
        }
    }
    // Never found here, so there is no telling where it would be.
    Ok(ExpectResolvedOutcome::Unobserved)
}
