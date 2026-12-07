//! The fleet roster: hosts the operator has authorized, and where each
//! snapshot of them came from. Also the issues found across them.

use crate::evidence::{ArchKind, HostFacts, InitSystem, ObservationSource, OsKind, Role, ServiceBinding, Snapshot};
pub use crate::fleet_joins::*;
use crate::policy::{Assessment, Change, Decision, DiffEntry, Finding, Gate, GateStatus, Policy, covers, diff, disposition, evaluate};
use crate::report::{self, Category, Domain, Issue, Kind, Remediation, Report, Section, alg_name, plural, sanitize_path, ssh_fingerprint};
use crate::scope::ProbeEndpoint;
use crate::store::{Store, StoreError};
pub use crate::vantage_drift::*;
use crate::{H, Profile, Tier, Verdict, hash};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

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
    /// Whether risk decisions leave nothing to fix here.
    pub accepted: bool,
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
    /// One entry for each host, in the order the hosts were given. Never empty.
    pub hosts: Vec<HostIssue>,
}

impl FleetIssue {
    /// The worst of the hosts' copies, accepted ones last.
    pub fn lead(&self) -> &Issue {
        let worst = self.hosts.iter().min_by(|a, b| {
            a.accepted.cmp(&b.accepted).then_with(|| a.issue.order().cmp(&b.issue.order()))
        });
        &worst.expect("an issue has a host").issue
    }

    pub fn section(&self) -> Section {
        self.lead().section()
    }

    /// Whether risk decisions leave nothing to fix on any host.
    pub fn accepted(&self) -> bool {
        self.hosts.iter().all(|h| h.accepted)
    }
}

const FLEET_ISSUE: &str = "pqc/fleet-issue/v1";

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
    let (tag, subject) = kind.parts();
    if kind.is_collapse_eligible() {
        let title = fleet_title(kind, host_id, title);
        hash(FLEET_ISSUE, &("policy", tag, title, hash("pqc/fleet-issue-fix/v1", fix)))
    } else {
        hash(FLEET_ISSUE, &("host", host_id, tag, subject))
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

/// Every host's issues, worst first, with those that share an ID as one. A
/// host may have several reports. Each must be made from facts whose
/// `hostname` is the host ID given here: titles that name a host by anything
/// else do not collapse.
pub fn fleet_issues<'a>(reports: impl IntoIterator<Item = (&'a str, &'a Report)>) -> Vec<FleetIssue> {
    let mut issues = group_issues(reports, false);
    arrange(&mut issues);
    issues
}

/// `fleet_issues`, unarranged. `per_host` keeps hosts' issues about keys apart.
fn group_issues<'a>(reports: impl IntoIterator<Item = (&'a str, &'a Report)>, per_host: bool) -> Vec<FleetIssue> {
    let mut by_id: BTreeMap<H, Vec<(&str, Vec<Issue>)>> = BTreeMap::new();
    for (host_id, report) in reports {
        for issue in &report.issues {
            let mut id = fleet_issue_id(&issue.kind, host_id, &issue.title, &issue.fix);
            if per_host && issue.kind.is_key_bearing() && issue.kind.is_collapse_eligible() {
                id = hash(FLEET_ISSUE, &("per-host", host_id, id));
            }
            let hosts = by_id.entry(id).or_default();
            match hosts.iter_mut().find(|(h, _)| *h == host_id) {
                Some((_, issues)) => issues.push(issue.clone()),
                None => hosts.push((host_id, vec![issue.clone()])),
            }
        }
    }
    by_id
        .into_iter()
        .map(|(id, hosts)| {
            let hosts: Vec<HostIssue> = hosts
                .into_iter()
                .map(|(h, issues)| HostIssue { host_id: h.to_string(), accepted: false, issue: merge(issues) })
                .collect();
            let title = fleet_title(&hosts[0].issue.kind, &hosts[0].host_id, &hosts[0].issue.title);
            FleetIssue { id, display_id: String::new(), title, hosts }
        })
        .collect()
}

/// One host's copies of an issue, such as one for each of its servers, as one.
fn merge(mut issues: Vec<Issue>) -> Issue {
    if issues.len() > 1 {
        for i in &mut issues {
            let label = sanitize_path(i.kind.parts().1);
            if !label.is_empty() {
                i.details.iter_mut().for_each(|d| *d = format!("{label}: {d}"));
            }
        }
        issues.sort_by(|a, b| a.order().cmp(&b.order()));
    }
    let mut rest = issues.into_iter();
    let mut worst = rest.next().expect("a group has an issue");
    for i in rest {
        worst.details.extend(i.details);
        worst.targets.extend(i.targets);
        worst.findings.extend(i.findings);
    }
    let mut seen = BTreeSet::new();
    worst.details.retain(|d| seen.insert(d.clone()));
    for list in [&mut worst.targets, &mut worst.findings] {
        list.sort();
        list.dedup();
    }
    worst
}

fn worst_first(issues: &mut [FleetIssue]) {
    issues.sort_by(|x, y| {
        let worst = x.accepted().cmp(&y.accepted()).then_with(|| x.lead().order().cmp(&y.lead().order()));
        worst.then_with(|| x.id.cmp(&y.id))
    });
}

/// Sort issues, worst first, and assign their display IDs.
fn arrange(issues: &mut [FleetIssue]) {
    worst_first(issues);
    let ids: Vec<H> = issues.iter().map(|i| i.id.clone()).collect();
    for (i, display_id) in issues.iter_mut().zip(assign_display_ids(&ids)) {
        i.display_id = display_id;
    }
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

// ---- fleet report ----

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct FleetReportOptions {
    pub profile: Profile,
    /// How old evidence may be, in seconds.
    pub max_age: i64,
    pub now: i64,
    pub strict: bool,
    /// Leave out everything that tells which hosts share or trust a key.
    pub redact_graph: bool,
    /// Report on only these hosts; `None` for the whole fleet.
    pub host_filter: Option<Vec<String>>,
}

#[derive(Serialize, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum HostStatus {
    Pass,
    Fail,
    /// Something required was not examined, or the evidence contradicts itself.
    Partial,
    Stale,
    /// The latest attempt to examine the host failed.
    Unreachable,
}

impl HostStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            HostStatus::Pass => "PASS",
            HostStatus::Fail => "FAIL",
            HostStatus::Partial => "PARTIAL",
            HostStatus::Stale => "STALE",
            HostStatus::Unreachable => "UNREACHABLE",
        }
    }
}

/// One host's line in a fleet report.
#[derive(Serialize, Clone, PartialEq, Debug)]
pub struct HostStatusRow {
    pub host_id: String,
    /// `None`, like `arch` and `is_root`, if the host was not itself scanned.
    pub os: Option<OsKind>,
    pub arch: Option<ArchKind>,
    pub mode: HostMode,
    /// `local+probe`, `local`, `probe-only` or `none`.
    pub vantage_label: String,
    pub is_root: Option<bool>,
    pub status: HostStatus,
    /// Issues to fix on this host, not counting those that only restate them
    /// for several hosts.
    pub actionable_count: usize,
    /// When the host's oldest current evidence was captured.
    pub captured_at: Option<i64>,
    pub age_secs: Option<i64>,
    /// Why the latest attempt failed, if it did. Printable ASCII.
    pub last_error: Option<String>,
    /// Why the host's evidence is stale or incomplete.
    pub gaps: Vec<String>,
}

impl HostStatusRow {
    /// OS and architecture, such as `linux/x86_64`, if known.
    pub fn system(&self) -> Option<String> {
        let name = |v: Result<serde_json::Value, _>| v.ok()?.as_str().map(str::to_string);
        let (os, arch) = (name(serde_json::to_value(self.os))?, name(serde_json::to_value(self.arch))?);
        Some(format!("{os}/{arch}"))
    }
}

/// Whether the fleet passes. A host may count towards several totals.
#[derive(Serialize, Clone, PartialEq, Eq, Debug)]
pub struct FleetGate {
    pub status: GateStatus,
    pub exit: i32,
    pub total_hosts: usize,
    pub fresh_hosts: usize,
    pub stale_hosts: usize,
    /// Unreachable, never scanned, or only partly examined.
    pub incomplete_hosts: usize,
    /// With blocking findings that no decision accepts.
    pub failing_hosts: usize,
}

#[derive(Serialize, Clone, Debug)]
pub struct FleetReport {
    pub profile: Profile,
    pub as_of: i64,
    pub strict: bool,
    pub redacted: bool,
    pub gate: FleetGate,
    pub hosts: Vec<HostStatusRow>,
    /// Worst first.
    pub issues: Vec<FleetIssue>,
    pub shared_keys: Vec<SharedKeyJoin>,
    pub known_hosts_links: Vec<KnownHostLink>,
}

/// Report on the latest evidence about every active host.
pub fn build_fleet_report(store: &Store, policy: &Policy, opts: &FleetReportOptions) -> Result<FleetReport, StoreError> {
    let decisions = store.decisions(opts.profile, &policy.hash)?;
    let hosts = store.list_fleet_hosts(false)?;
    let mut hosts: Vec<Examined> =
        hosts.into_iter().map(|h| Examined::load(store, policy, opts, &decisions, h)).collect::<Result<_, _>>()?;

    let reports = hosts.iter().flat_map(|h| h.views.iter().map(|v| (h.eval.host.id.as_str(), &v.report)));
    let mut issues = group_issues(reports, opts.redact_graph);
    for i in issues.iter_mut().flat_map(|i| &mut i.hosts) {
        let Some(h) = hosts.iter_mut().find(|h| h.eval.host.id == i.host_id) else { continue };
        i.accepted = h.accepts(&i.issue);
        h.row.actionable_count += usize::from(!i.accepted && i.issue.is_actionable());
    }

    let (mut shared_keys, mut known_hosts_links) = (vec![], vec![]);
    if opts.redact_graph {
        for i in &mut issues {
            i.hosts.iter_mut().for_each(|h| redact_issue(&mut h.issue));
        }
        hosts.iter_mut().for_each(|h| redact_row(&mut h.row));
    } else {
        let evals: Vec<HostEval> = hosts.iter().map(|h| h.eval.clone()).collect();
        shared_keys = compute_shared_keys(&evals, opts.profile);
        known_hosts_links = compute_known_hosts_joins(store, &evals, opts.profile, opts.now, opts.max_age);
        let mut joins: Vec<FleetIssue> = shared_keys.iter().map(|j| shared_key_issue(j, &hosts)).collect();
        joins.extend(known_hosts_issues(&known_hosts_links, &hosts));
        joins.iter_mut().for_each(|i| accept_join(i, &hosts));
        issues.extend(joins);
    }
    arrange(&mut issues);

    // Only now: whether a key is retired, say, depends on hosts left out, and
    // display IDs must tell apart all the issues that `fleet prompt` can find.
    if let Some(only) = &opts.host_filter {
        hosts.retain(|h| only.contains(&h.eval.host.id));
        issues.iter_mut().for_each(|i| i.hosts.retain(|h| only.contains(&h.host_id)));
        issues.retain(|i| !i.hosts.is_empty());
        worst_first(&mut issues);
        shared_keys.retain(|j| j.host_ids().iter().any(|h| only.contains(h)));
        known_hosts_links.retain(|l| only.contains(&l.client_host) || only.contains(&l.server_host));
    }

    let count = |has: fn(&Examined) -> bool| hosts.iter().filter(|h| has(h)).count();
    let (stale_hosts, incomplete_hosts, failing_hosts) = (count(|h| h.stale), count(|h| h.incomplete), count(|h| h.failing));
    // A fleet of no hosts shows nothing.
    let (status, exit) = if hosts.is_empty() || stale_hosts + incomplete_hosts > 0 {
        (GateStatus::Partial, 4)
    } else if failing_hosts > 0 {
        (GateStatus::Fail, 3)
    } else {
        (GateStatus::Pass, 0)
    };
    let gate = FleetGate {
        status,
        exit,
        total_hosts: hosts.len(),
        fresh_hosts: count(|h| !h.stale && h.row.captured_at.is_some()),
        stale_hosts,
        incomplete_hosts,
        failing_hosts,
    };
    Ok(FleetReport {
        profile: opts.profile,
        as_of: opts.now,
        strict: opts.strict,
        redacted: opts.redact_graph,
        gate,
        hosts: hosts.into_iter().map(|h| h.row).collect(),
        issues,
        shared_keys,
        known_hosts_links,
    })
}

/// The latest evidence from one vantage, judged.
struct View {
    vantage: Vantage,
    captured_at: i64,
    assessment: Assessment,
    gate: Gate,
    report: Report,
}

/// A host and what its evidence amounts to.
struct Examined {
    /// All of the host's evidence, even what its mode no longer calls for.
    eval: HostEval,
    views: Vec<View>,
    row: HostStatusRow,
    stale: bool,
    incomplete: bool,
    failing: bool,
}

/// Whether evidence from a vantage counts for a host. A host's mode and
/// endpoints may have changed since it was captured, and then nothing would
/// ever bring it up to date.
fn counts(host: &FleetHost, vantage: Vantage) -> bool {
    match (host.mode, vantage) {
        (HostMode::ProbeOnly, v) => v == Vantage::Probe,
        (_, Vantage::Local) | (HostMode::Ssh, Vantage::Probe) => true,
        (HostMode::Import | HostMode::Local, Vantage::Probe) => !host.probe_endpoints.is_empty(),
    }
}

impl Examined {
    fn load(
        store: &Store,
        policy: &Policy,
        opts: &FleetReportOptions,
        decisions: &[Decision],
        host: FleetHost,
    ) -> Result<Examined, StoreError> {
        let mut eval = HostEval { host: host.clone(), local: None, probe: None };
        let mut bundle_meta = serde_json::Value::Null;
        if let Some(mut m) = store.latest_host_snapshot(&host.id, Vantage::Local)? {
            bundle_meta = m.bundle_meta.clone();
            // A bundle says what its host is called, and may say another's name.
            m.host_facts.hostname = host.id.clone();
            eval.local = Some(HostEvidence::load(store, m)?);
        }
        if let Some(m) = store.latest_host_snapshot(&host.id, Vantage::Probe)? {
            eval.probe = Some(HostEvidence::load(store, m)?);
        }
        let local = eval.local.as_ref().filter(|_| counts(&host, Vantage::Local));
        let probe = eval.probe.as_ref().filter(|_| counts(&host, Vantage::Probe));

        // A probe does not tell what the host runs.
        let unknown = HostFacts {
            hostname: host.id.clone(),
            os: OsKind::Other,
            arch: ArchKind::Other,
            is_root: false,
            init_system: InitSystem::Unknown,
            crypto_policies: false,
            home_dir: None,
        };
        let facts = local.map_or(&unknown, |e| &e.facts);
        let sources = observation_sources(&bundle_meta);
        let mut views = vec![];
        for (vantage, evidence) in [(Vantage::Local, local), (Vantage::Probe, probe)] {
            let Some(e) = evidence else { continue };
            let assessment = evaluate(&e.snapshot, policy, opts.profile);
            let gate = disposition(&assessment, decisions, opts.now, opts.strict);
            let report = report::report_with_facts_and_sources(&e.snapshot, &assessment, &gate, facts, Some(&sources));
            views.push(View { vantage, captured_at: e.captured_at, assessment, gate, report });
        }

        let mut gaps = vec![];
        let required = if host.mode == HostMode::ProbeOnly { Vantage::Probe } else { Vantage::Local };
        if views.is_empty() {
            gaps.push("never scanned".to_string());
        } else if views.iter().all(|v| v.vantage != required) {
            gaps.push(format!("no {} evidence", required.as_str()));
        }
        if opts.strict && host.mode == HostMode::ProbeOnly {
            gaps.push("only probed, which is not enough under --strict".into());
        }
        if let (Some(local), Some(probe)) = (local, probe) {
            let bindings = Vec::<ServiceBinding>::deserialize(&bundle_meta["service_bindings"]).unwrap_or_default();
            let drifts = check_vantage_disagreement(&local.snapshot, &bindings, &probe.snapshot, policy);
            gaps.extend(drifts.iter().map(|d| format!("VANTAGE_DISAGREEMENT at {}: {}", sanitize_path(&d.locator), d.detail)));
        }
        let mut incomplete = !gaps.is_empty();
        for v in &views {
            incomplete |= v.gate.status == GateStatus::Partial;
            for u in &v.report.unchecked {
                if !gaps.contains(u) {
                    gaps.push(u.clone());
                }
            }
        }
        let mut stale = false;
        for v in &views {
            let age = opts.now.saturating_sub(v.captured_at);
            if age > opts.max_age {
                stale = true;
                gaps.push(format!("{} evidence is {} old", v.vantage.as_str(), age_text(age)));
            }
        }
        let failing = views.iter().any(|v| !v.gate.open.is_empty() || !v.gate.expired.is_empty());

        let last_error = store.host_attempts(&host.id)?.into_iter().find_map(|a| {
            let since = views.iter().find(|v| v.vantage == a.vantage).is_none_or(|v| a.attempted_at >= v.captured_at);
            a.error.filter(|_| since && counts(&host, a.vantage))
        });
        incomplete |= last_error.is_some();
        let status = if last_error.is_some() {
            HostStatus::Unreachable
        } else if stale {
            HostStatus::Stale
        } else if incomplete {
            HostStatus::Partial
        } else if failing {
            HostStatus::Fail
        } else {
            HostStatus::Pass
        };
        let captured_at = views.iter().map(|v| v.captured_at).min();
        let row = HostStatusRow {
            host_id: host.id.clone(),
            os: local.map(|e| e.facts.os),
            arch: local.map(|e| e.facts.arch),
            mode: host.mode,
            vantage_label: match (local, probe) {
                (Some(_), Some(_)) => "local+probe",
                (Some(_), None) => "local",
                (None, Some(_)) => "probe-only",
                (None, None) => "none",
            }
            .into(),
            is_root: local.map(|e| e.facts.is_root),
            status,
            actionable_count: 0,
            captured_at,
            age_secs: captured_at.map(|at| opts.now.saturating_sub(at).max(0)),
            // It may quote the host.
            last_error: last_error
                .map(|e| e.chars().map(|c| if c.is_ascii_graphic() || c == ' ' { c } else { '?' }).take(200).collect()),
            gaps,
        };
        Ok(Examined { eval, views, row, stale, incomplete, failing })
    }

    /// Whether decisions cover all of an issue that this host has.
    fn accepts(&self, issue: &Issue) -> bool {
        accepts_all(&[(self, issue)])
    }

    /// Findings about a key in these roles.
    fn findings(&self, fingerprint: &str, roles: &[Role]) -> Vec<&Finding> {
        let evidence = [&self.eval.local, &self.eval.probe].into_iter().flatten();
        let observed: BTreeSet<&H> = evidence
            .flat_map(|e| &e.snapshot.observations)
            .filter(|o| roles.contains(&o.role))
            .filter(|o| matches!(&o.facts, crate::evidence::Facts::Key { fingerprint: f, .. } if f == fingerprint))
            .map(|o| &o.id)
            .collect();
        let all = self.views.iter().flat_map(|v| &v.assessment.findings);
        all.filter(|f| f.verdict != Verdict::Pass && f.evidence.iter().any(|id| observed.contains(id))).collect()
    }
}

/// Whether decisions cover everything that these hosts' issues are about.
/// Findings that block nothing need no decision, but are not enough alone.
fn accepts_all(issues: &[(&Examined, &Issue)]) -> bool {
    let any = |keys: fn(&Gate) -> &Vec<H>| {
        issues.iter().any(|(h, i)| h.views.iter().any(|v| i.findings.iter().any(|f| keys(&v.gate).contains(f))))
    };
    any(|g| &g.accepted) && !any(|g| &g.open) && !any(|g| &g.expired) && !any(|g| &g.external)
}

/// Reads what `MaterializedBundle::bundle_meta_json` writes.
fn observation_sources(bundle_meta: &serde_json::Value) -> BTreeMap<H, ObservationSource> {
    let entries = bundle_meta["obs_meta"].as_object().into_iter().flatten();
    entries.filter_map(|(id, m)| Some((id.clone(), ObservationSource::deserialize(&m[0]).ok()?))).collect()
}

/// A duration in its largest whole unit.
pub(crate) fn age_text(secs: i64) -> String {
    match secs {
        s if s < 60 => "under 1m".into(),
        s if s < 3600 => format!("{}m", s / 60),
        s if s < 172_800 => format!("{}h", s / 3600),
        s => format!("{}d", s / 86_400),
    }
}

// ---- redaction ----

/// Text without key fingerprints, by which hosts could be matched.
fn strip_fingerprints(s: &str) -> String {
    let fingerprint = |w: &str| w.starts_with("SHA256:") || w.len() == 64 && w.bytes().all(|b| b.is_ascii_hexdigit());
    let ends = |c: char| !c.is_ascii_alphanumeric() && !"+/:=".contains(c);
    s.split_inclusive(ends)
        .map(|part| match part.trim_end_matches(ends) {
            word if fingerprint(word) => format!("[redacted]{}", &part[word.len()..]),
            _ => part.to_string(),
        })
        .collect()
}

fn redact_issue(i: &mut Issue) {
    let lines = i.details.iter_mut().chain(&mut i.fix).chain(&mut i.caution);
    lines.chain([&mut i.title, &mut i.summary]).for_each(|s| *s = strip_fingerprints(s));
    // Made from fingerprints, so anyone with a public key can tell if it is here.
    i.findings.clear();
}

fn redact_row(row: &mut HostStatusRow) {
    row.gaps.iter_mut().for_each(|s| *s = strip_fingerprints(s));
    // SSH errors say who trusts whose key, in any words.
    if row.last_error.is_some() {
        row.last_error = Some("the latest attempt failed".into());
    }
}

// ---- join issues ----

/// ID of the issue made from a join on a key.
pub(crate) fn join_issue_id(tag: &str, fingerprint: &H) -> H {
    hash(FLEET_ISSUE, &(tag, fingerprint))
}

pub(crate) const SHARED_KEY: &str = "shared-key";
pub(crate) const PIN_ACTIVE: &str = "known-hosts-active";
pub(crate) const PIN_RETIRED: &str = "known-hosts-retired";

/// The text of a join's issue on one host.
struct JoinText {
    kind: Kind,
    title: String,
    summary: String,
    caution: &'static str,
    details: Vec<String>,
    fix: Vec<String>,
}

/// A join's issue on one host, as bad as the host's findings about the key.
fn join_host_issue(host_id: &str, hosts: &[Examined], fingerprint: &str, roles: &[Role], text: JoinText) -> HostIssue {
    let host = hosts.iter().find(|h| h.eval.host.id == host_id);
    let found = host.map(|h| h.findings(fingerprint, roles)).unwrap_or_default();
    let severity = |f: &Finding| match f.verdict {
        Verdict::Unknown => (f.conditional_severity.or(f.severity), true),
        _ => (f.severity, false),
    };
    let worst = found.iter().map(|f| severity(f)).min_by_key(|(s, conditional)| (report::rank(*s), *conditional));
    let (severity, conditional) = worst.unwrap_or((Some(Tier::P2), false));
    let mut targets: Vec<String> = found.iter().map(|f| f.target.clone()).collect();
    targets.push(host_id.to_string());
    targets.sort();
    targets.dedup();
    let issue = Issue {
        kind: text.kind,
        category: if matches!(severity, Some(Tier::P0 | Tier::P1)) { Category::FixNow } else { Category::FixSoon },
        remediation: Remediation::OperatorAction,
        domain: Domain::Ssh,
        severity,
        conditional,
        title: text.title,
        summary: text.summary,
        caution: Some(text.caution.into()),
        details: text.details,
        fix: text.fix,
        targets,
        findings: found.iter().map(|f| f.key.clone()).collect(),
    };
    HostIssue { host_id: host_id.to_string(), accepted: false, issue }
}

/// Mark a join's issue accepted if decisions cover the key on all its hosts.
/// Its steps involve every host, so it is accepted on all of them or none.
fn accept_join(issue: &mut FleetIssue, hosts: &[Examined]) {
    let on: Vec<(&Examined, &Issue)> = (issue.hosts.iter())
        .filter_map(|i| Some((hosts.iter().find(|h| h.eval.host.id == i.host_id)?, &i.issue)))
        .collect();
    let accepted = accepts_all(&on);
    issue.hosts.iter_mut().for_each(|h| h.accepted = accepted);
}

fn shared_key_issue(j: &SharedKeyJoin, hosts: &[Examined]) -> FleetIssue {
    const ROLES: [Role; 4] = [Role::SshClientKey, Role::GitSigningKey, Role::SshUserAuth, Role::SshUserCa];
    let accepts = |list: &[KeyAcceptor], id: &str| list.iter().any(|a| a.host_id == id);
    let ids = j.host_ids();
    let what = if j.user_auth_acceptors.is_empty() && !j.user_ca_acceptors.is_empty() { "user CA key" } else { "key" };
    let title = format!("Weak SSH {what} shared by {}", plural(ids.len(), "host", "hosts"));
    let on = |id: &String| {
        let has = [
            (j.confirmed_holders.contains(id), "Has the private key."),
            (j.public_references.contains(id), "Has the public key, and may have the private key."),
            (accepts(&j.user_auth_acceptors, id), "Accepts the key for login."),
            (accepts(&j.user_ca_acceptors, id), "Trusts the key as a user CA."),
        ];
        let text = JoinText {
            kind: Kind::OwnKeys,
            title: title.clone(),
            summary: format!("Replace {} {} on every host, in order", alg_name(&j.algorithm), ssh_fingerprint(&j.fingerprint)),
            caution: "Removing the old key before its replacement works everywhere locks people out.",
            details: has.iter().filter(|(yes, _)| *yes).map(|(_, text)| text.to_string()).collect(),
            fix: j.steps.clone(),
        };
        join_host_issue(id, hosts, &j.fingerprint, &ROLES, text)
    };
    let on_hosts = ids.into_iter().map(on).collect();
    FleetIssue { id: join_issue_id(SHARED_KEY, &j.fingerprint), display_id: String::new(), title, hosts: on_hosts }
}

/// Issues for pinned keys still in use, on the servers, and for retired ones,
/// on the clients. Unverified pins make none: a host could otherwise direct
/// work to another by what it says.
fn known_hosts_issues(links: &[KnownHostLink], hosts: &[Examined]) -> Vec<FleetIssue> {
    // By tag, fingerprint and the host with the work.
    let mut work: BTreeMap<(&str, &H), BTreeMap<&str, Vec<&KnownHostLink>>> = BTreeMap::new();
    for l in links {
        let (tag, host) = match l.status {
            KnownHostStatus::ActiveConfirmed => (PIN_ACTIVE, &l.server_host),
            KnownHostStatus::RetiredReadyToRemove | KnownHostStatus::RetiredNeedsReplacementPin => (PIN_RETIRED, &l.client_host),
            KnownHostStatus::ActiveReportedOnly => continue,
        };
        work.entry((tag, &l.fingerprint)).or_default().entry(host).or_default().push(l);
    }
    work.into_iter()
        .map(|((tag, fingerprint), by_host)| {
            let title = match tag {
                PIN_ACTIVE => "Weak SSH host key is pinned by other fleet hosts",
                _ => "Retired SSH host key is still pinned",
            };
            let on = |(host, links): (&str, Vec<&KnownHostLink>)| {
                let key = format!("{} {}", alg_name(&links[0].algorithm), ssh_fingerprint(fingerprint));
                let mut fix: Vec<String> = links.iter().map(|l| l.advice.clone()).collect();
                fix.dedup();
                let (role, text) = if tag == PIN_ACTIVE {
                    let clients = links.iter().map(|l| l.client_host.as_str()).collect::<Vec<_>>().join(", ");
                    fix.push(format!(
                        "Before {host} stops using the old key, add the new one to known_hosts on {clients}, and verify that each can connect."
                    ));
                    let text = JoinText {
                        kind: Kind::SshHostKeys(host.into()),
                        title: title.into(),
                        summary: format!("Rotate {key}, then update its clients"),
                        caution: "Clients that do not have the new key will refuse to connect. Keep this session open until a fresh login works.",
                        details: vec![format!("Pinned in known_hosts by: {clients}")],
                        fix,
                    };
                    (Role::SshHostKey, text)
                } else {
                    let servers = links.iter().map(|l| l.server_host.as_str()).collect::<Vec<_>>().join(", ");
                    let text = JoinText {
                        kind: Kind::KnownHosts(String::new()),
                        title: title.into(),
                        summary: format!("Remove {key} once its replacement is pinned"),
                        caution: "With no key pinned for a server, SSH trusts whichever key it sees first.",
                        details: vec![format!("No longer used by: {servers}")],
                        fix,
                    };
                    (Role::SshKnownHost, text)
                };
                join_host_issue(host, hosts, fingerprint, &[role], text)
            };
            FleetIssue {
                id: join_issue_id(tag, fingerprint),
                display_id: String::new(),
                title: title.into(),
                hosts: by_host.into_iter().map(on).collect(),
            }
        })
        .collect()
}

// ---- prompt ----

/// A remediation prompt for issues named by ID or by an unambiguous prefix of
/// at least 4 digits; with none named, for everything there is to fix. The
/// error is a code.
pub fn render_fleet_prompt(
    report: &FleetReport,
    issue_ids: &[String],
    host_filter: Option<&str>,
    auto_only: bool,
) -> Result<String, &'static str> {
    if host_filter.is_some_and(|f| report.hosts.iter().all(|h| h.host_id != f)) {
        return Err("UNKNOWN_HOST");
    }
    let here = |h: &HostIssue| host_filter.is_none_or(|f| h.host_id == f);
    let mut selected: Vec<(&FleetIssue, Vec<&HostIssue>)> = vec![];
    if issue_ids.is_empty() {
        for i in &report.issues {
            let hosts: Vec<_> = i.hosts.iter().filter(|h| here(h) && !h.accepted && h.issue.is_actionable()).collect();
            selected.push((i, hosts));
        }
    }
    for id in issue_ids {
        let i = find_issue(&report.issues, id)?;
        let mut hosts: Vec<_> = i.hosts.iter().filter(|h| here(h)).collect();
        if hosts.is_empty() {
            return Err("ISSUE_NOT_FOUND");
        }
        if hosts.iter().any(|h| !h.accepted) {
            hosts.retain(|h| !h.accepted);
        }
        if selected.iter().all(|(s, _)| s.id != i.id) {
            selected.push((i, hosts));
        }
    }
    selected.retain(|(i, hosts)| !hosts.is_empty() && (!auto_only || i.section() == Section::Automatic));
    if selected.is_empty() {
        return Err("NO_ACTIONABLE_ISSUES");
    }
    Ok(write_prompt(report, &selected))
}

fn find_issue<'a>(issues: &'a [FleetIssue], id: &str) -> Result<&'a FleetIssue, &'static str> {
    let prefix = id.strip_prefix('#').unwrap_or(id).to_ascii_lowercase();
    if !(4..=64).contains(&prefix.len()) || !prefix.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("INVALID_ISSUE");
    }
    let mut found = issues.iter().filter(|i| i.id.starts_with(&prefix));
    match (found.next(), found.next()) {
        (Some(i), None) => Ok(i),
        (Some(_), Some(_)) => Err("AMBIGUOUS_ISSUE"),
        (None, _) => Err("ISSUE_NOT_FOUND"),
    }
}

fn write_prompt(report: &FleetReport, selected: &[(&FleetIssue, Vec<&HostIssue>)]) -> String {
    use std::fmt::Write as _;
    let items: Vec<Issue> = selected.iter().flat_map(|(i, hosts)| prompt_issues(i, hosts)).collect();
    let (auto, operator): (Vec<&Issue>, Vec<&Issue>) = items.iter().partition(|i| i.remediation == Remediation::Automatic);
    let profile = report.profile.as_str();
    let mut o = String::new();
    let what = if items.len() == 1 { "this post-quantum cryptography issue".into() } else { format!("these {} post-quantum cryptography issues", items.len()) };
    let _ = writeln!(o, "Remediate {what} reported by `pqc fleet` (profile: {profile}){}.", if items.len() == 1 { "" } else { " in priority order" });
    let _ = writeln!(o, "Make each change only on the hosts that its targets or steps name. Change nothing on the machine you are running on unless it is one of them.");
    if let [only] = items.as_slice() {
        report::write_prompt_issue(&mut o, None, only);
    } else {
        let mut n = 0;
        for (heading, group) in [(report::AUTO_HEADING, &auto), (report::OPERATOR_HEADING, &operator)] {
            if !group.is_empty() {
                let _ = writeln!(o, "\n{heading}");
            }
            for item in group {
                n += 1;
                report::write_prompt_issue(&mut o, Some(n), item);
            }
        }
    }

    let _ = writeln!(o, "\nSafety rules:");
    let _ = writeln!(o, "- Work on one host at a time: fix and verify it before changing the next.");
    report::write_safety_rules(&mut o, !operator.is_empty());
    let _ = writeln!(o, "- Unusual characters in file paths are percent-escaped: `%20` is a space.");
    let _ = writeln!(o, "\nVerification:");
    for h in &report.hosts {
        let id = &h.host_id;
        let mine: Vec<&HostIssue> = selected.iter().flat_map(|(_, hosts)| hosts).filter(|i| i.host_id == *id).copied().collect();
        if mine.is_empty() {
            continue;
        }
        let probe = format!("`pqc fleet scan {id} --probe-only --profile {profile}`");
        let refresh = match h.mode {
            HostMode::Ssh | HostMode::Local => format!("run `pqc fleet scan {id} --profile {profile}`"),
            HostMode::ProbeOnly => format!("run {probe}"),
            HostMode::Import => {
                let import = format!("run `pqc collect` on it, and import the output here with `pqc fleet import --host {id} --profile {profile} -`");
                // A bundle does not show what a probe saw.
                let probed = mine.iter().flat_map(|i| &i.issue.targets).any(|t| t.contains("--probe-"));
                if probed { format!("{import}; also run {probe}") } else { import }
            }
        };
        let _ = writeln!(o, "- {id}: {refresh}, then `pqc diff --host {id} --profile {profile}`.");
    }
    let _ = writeln!(o, "- Confirm that the targeted findings report `resolved` (not `unobserved`).");
    o
}

/// An issue as a prompt shows it: once for each different set of steps.
fn prompt_issues(issue: &FleetIssue, hosts: &[&HostIssue]) -> Vec<Issue> {
    let mut groups: Vec<Vec<&HostIssue>> = vec![];
    for &h in hosts {
        let same = |g: &&mut Vec<&HostIssue>| (&g[0].issue.fix, &g[0].issue.caution) == (&h.issue.fix, &h.issue.caution);
        match groups.iter_mut().find(same) {
            Some(g) => g.push(h),
            None => groups.push(vec![h]),
        }
    }
    let lines = |step: &String| step.lines().map(sanitize_path).collect::<Vec<_>>().join("\n");
    groups
        .into_iter()
        .map(|g| {
            let worst = g.iter().min_by(|a, b| a.issue.order().cmp(&b.issue.order())).expect("groups are not empty");
            let details = g.iter().flat_map(|h| {
                h.issue.details.iter().map(|d| {
                    // Merged details already begin with a server on the host.
                    let named = g.len() == 1 || d.starts_with(&format!("{}: ", h.host_id)) || d.starts_with(&format!("{} (", h.host_id));
                    sanitize_path(&if named { d.clone() } else { format!("{}: {d}", h.host_id) })
                })
            });
            Issue {
                title: sanitize_path(&format!("{} {}", issue.display_id, issue.title)),
                caution: worst.issue.caution.as_deref().map(sanitize_path),
                details: details.collect(),
                fix: worst.issue.fix.iter().map(lines).collect(),
                targets: g.iter().map(|h| sanitize_path(&h.host_id)).collect(),
                ..worst.issue.clone()
            }
        })
        .collect()
}
