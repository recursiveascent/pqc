//! Whether a host's services, seen over the network, are what its own
//! configuration says they are. Weakness both agree on is a finding, not a
//! disagreement; and where it is unclear which configuration governs a
//! service, or what that configuration says, nothing is concluded.

use crate::bundle::is_context_of;
use crate::evidence::{
    Axis, Binding, Check, Facts, Observation, ObservationSource, Outcome, Role, ServiceBinding, Snapshot,
};
use crate::policy::Policy;
use crate::scope::{Endpoint, Transport};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum DriftKind {
    /// The server proved it holds a host key its configuration does not list.
    UnlistedHostKey,
    /// The server accepts what its configuration excludes, or lacks the
    /// post-quantum algorithm it enables.
    AlgorithmMismatch,
}

/// One way a live service contradicts its host's configuration.
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub struct VantageDrift {
    pub kind: DriftKind,
    /// The probed target.
    pub target: String,
    /// Where the probe saw it.
    pub locator: String,
    pub detail: String,
}

/// Compare what probes of a host saw with what the host says of itself, for
/// each service that exactly one of its configurations governs. Sorted.
pub fn check_vantage_disagreement(
    local: &Snapshot,
    local_bindings: &[ServiceBinding],
    probe: &Snapshot,
    policy: &Policy,
) -> Vec<VantageDrift> {
    check_vantage_disagreement_report(local, local_bindings, probe, policy).0
}

/// As `check_vantage_disagreement`, with the probed targets that were not
/// compared, for want of exactly one configuration that governs them. Sorted.
pub fn check_vantage_disagreement_report(
    local: &Snapshot,
    local_bindings: &[ServiceBinding],
    probe: &Snapshot,
    policy: &Policy,
) -> (Vec<VantageDrift>, Vec<String>) {
    let mut drifts = BTreeSet::new();
    let mut skipped = BTreeSet::new();
    for t in &probe.targets {
        let Some(ep) = &t.endpoint else { continue };
        let Some(source) = governing(ep, local_bindings) else {
            skipped.insert(t.id.clone());
            continue;
        };
        // A name may have several addresses, with a different server at each.
        let mut servers: BTreeMap<&str, Vec<&Observation>> = BTreeMap::new();
        for o in probe.observations.iter().filter(|o| o.target == t.id) {
            servers.entry(&o.context).or_default().push(o);
        }
        for seen in servers.into_values() {
            let mut c = Comparison { local, policy, seen, target: &t.id, drifts: &mut drifts };
            match ep.transport {
                Transport::Ssh => c.ssh(),
                Transport::Tls => c.tls(source),
            }
        }
    }
    (drifts.into_iter().collect(), skipped.into_iter().collect())
}

/// The software whose configuration governs an endpoint, if that is certain.
fn governing(ep: &Endpoint, bindings: &[ServiceBinding]) -> Option<ObservationSource> {
    let on_port: Vec<&ServiceBinding> = bindings.iter().filter(|b| b.port == ep.port).collect();
    let source = on_port.first()?.source;
    let ssh = source == ObservationSource::OpensshServer;
    // Only one daemon can own a port, and which one is unknown.
    if ssh != (ep.transport == Transport::Ssh) || on_port.iter().any(|b| b.source != source) {
        return None;
    }
    let only = |bs: &[&ServiceBinding]| match bs {
        [b] if !b.ambiguous => Some(source),
        _ => None,
    };
    if ssh {
        return only(&on_port);
    }
    // The name a probe sends; it sends none to an IP address.
    let name = ep.sni.as_deref().unwrap_or(&ep.host).to_ascii_lowercase();
    let name = name.parse::<IpAddr>().is_err().then_some(name);
    if name.is_some() {
        let named: Vec<_> = on_port.iter().copied().filter(|b| b.sni == name).collect();
        if !named.is_empty() {
            return only(&named);
        }
        // A block with a wildcard name may answer instead of the default.
        if on_port.iter().any(|b| b.sni.is_none() && !b.default_server) {
            return None;
        }
    }
    let default: Vec<_> = on_port.into_iter().filter(|b| b.default_server).collect();
    only(&default)
}

/// What a web server's collector calls the settings it records.
fn settings_row(source: ObservationSource) -> Option<&'static str> {
    Some(match source {
        ObservationSource::WebNginx => "nginx",
        ObservationSource::WebCaddy => "caddy",
        ObservationSource::WebHaproxy => "haproxy",
        ObservationSource::WebApache => "apache",
        ObservationSource::WebEnvoy => "envoy",
        ObservationSource::DbPostgres => "postgres",
        ObservationSource::DbRedis => "redis",
        _ => return None,
    })
}

/// What one kind of setting is, as far as that is known.
struct Settings<'a> {
    /// In some block that may govern the service: anything else is excluded.
    allowed: BTreeSet<&'a str>,
    /// In every such block: enabled.
    enabled: BTreeSet<&'a str>,
}

struct Comparison<'a> {
    local: &'a Snapshot,
    policy: &'a Policy,
    /// Everything a probe saw of one server.
    seen: Vec<&'a Observation>,
    target: &'a str,
    drifts: &'a mut BTreeSet<VantageDrift>,
}

impl<'a> Comparison<'a> {
    fn ssh(&mut self) {
        self.host_keys();
        let local = self.local;
        let unread = |o: &Observation| {
            local.coverage.iter().any(|c| c.gap() && c.context == o.context && c.locator == o.locator)
        };
        let blocks: BTreeSet<&str> = configured(local)
            .filter(|(o, ..)| o.role == Role::SshKex && !unread(o))
            .map(|(o, ..)| o.context.as_str())
            .collect();
        for (role, axis) in [(Role::SshKex, Axis::Kex), (Role::SshHostKey, Axis::SignatureAlgorithm)] {
            let Some(set) = settings(local, &blocks, role, axis) else { continue };
            let live = self.accepted(role, axis);
            self.excluded(&set, &live);
            // A server lists every algorithm it accepts, so one not in the
            // list is not accepted.
            let Some(locator) = live.values().min().copied() else { continue };
            for alg in set.enabled.into_iter().filter(|a| !live.contains_key(a)) {
                self.missing(alg, locator);
            }
        }
    }

    fn host_keys(&mut self) {
        // A key that could not be read may be the one the server holds.
        if self.local.coverage.iter().any(|c| c.gap() && c.locator.ends_with(".pub")) {
            return;
        }
        let listed: BTreeSet<&str> = self
            .local
            .observations
            .iter()
            .filter(|o| o.role == Role::SshHostKey)
            .filter_map(|o| match &o.facts {
                Facts::Key { fingerprint, binding: Binding::Configured | Binding::Accepted, .. } => Some(fingerprint.as_str()),
                _ => None,
            })
            .collect();
        // Every SSH server has a host key: none listed means none was read.
        if listed.is_empty() {
            return;
        }
        for o in self.seen.iter().filter(|o| o.role == Role::SshHostKey) {
            if let Facts::Key { algorithm, fingerprint, binding: Binding::ProvedPossession, .. } = &o.facts
                && !listed.contains(fingerprint.as_str())
            {
                let detail =
                    format!("the live server holds host key {fingerprint} ({algorithm}), which its configuration does not list");
                self.drifts.insert(drift(DriftKind::UnlistedHostKey, self.target, &o.locator, detail));
            }
        }
    }

    fn tls(&mut self, source: ObservationSource) {
        let Some(row) = settings_row(source) else { return };
        let blocks = tls_blocks(self.local, row);
        let versions = settings(self.local, &blocks, Role::TlsVersion, Axis::Version);
        let live_versions = self.accepted(Role::TlsVersion, Axis::Version);
        if let Some(set) = &versions {
            self.excluded(set, &live_versions);
        }

        let Some(groups) = settings(self.local, &blocks, Role::TlsKex, Axis::Kex) else { return };
        let live = self.accepted(Role::TlsKex, Axis::Kex);
        // A name pqc does not know may stand for any group.
        if groups.allowed.iter().all(|g| self.policy.class(g).is_some()) {
            self.excluded(&groups, &live);
        }
        // Post-quantum groups need TLS 1.3 to be on, and a server that accepts
        // nothing at all has not refused one.
        const TLS13: &str = "tls-version:772";
        let tls13 = versions.map_or(live_versions.contains_key(TLS13), |v| v.enabled.contains(TLS13));
        if !tls13 || live_versions.is_empty() {
            return;
        }
        for o in self.seen.clone() {
            if o.role == Role::TlsKex
                && let Facts::Offer { axis: Axis::Kex, offered, outcome, .. } = &o.facts
                && matches!(outcome, Outcome::ExplicitNoMatch | Outcome::RejectedOther)
                && let [alg] = &offered[..]
                && groups.enabled.contains(alg.as_str())
                && !live.contains_key(alg.as_str())
            {
                self.missing(alg, &o.locator);
            }
        }
    }

    /// What the server accepted, and where each was seen.
    fn accepted(&self, role: Role, axis: Axis) -> BTreeMap<&'a str, &'a str> {
        let mut out = BTreeMap::new();
        for o in self.seen.iter().filter(|o| o.role == role) {
            if let Facts::Offer { axis: a, selected: Some(alg), outcome, .. } = &o.facts
                && *a == axis
                && matches!(outcome, Outcome::Accepted | Outcome::Advertised)
            {
                out.entry(alg.as_str()).or_insert(o.locator.as_str());
            }
        }
        out
    }

    fn excluded(&mut self, set: &Settings, live: &BTreeMap<&str, &str>) {
        for (alg, locator) in live.iter().filter(|(alg, _)| !set.allowed.contains(*alg)) {
            // Servers add negotiation markers, and algorithms such as GSSAPI's
            // that have settings of their own. Unrecognized ones are already
            // coverage gaps.
            if self.policy.class(alg).is_some_and(|c| c != "IGNORE") {
                let detail = format!("the live server accepts {alg}, which its configuration excludes");
                self.drifts.insert(drift(DriftKind::AlgorithmMismatch, self.target, locator, detail));
            }
        }
    }

    /// The server does not accept `alg`, though its configuration enables it.
    fn missing(&mut self, alg: &str, locator: &str) {
        let rule = self.policy.class(alg).and_then(|c| self.policy.rules.get(c));
        if rule.is_some_and(|r| r.pq) {
            let detail = format!("the live server does not accept {alg}, which its configuration enables");
            self.drifts.insert(drift(DriftKind::AlgorithmMismatch, self.target, locator, detail));
        }
    }
}

fn drift(kind: DriftKind, target: &str, locator: &str, detail: String) -> VantageDrift {
    VantageDrift { kind, target: target.into(), locator: locator.into(), detail }
}

/// Each configured algorithm, with the row and axis it was recorded under.
fn configured(local: &Snapshot) -> impl Iterator<Item = (&Observation, &str, Axis, &str)> {
    local.observations.iter().filter_map(|o| match &o.facts {
        Facts::Offer { row, axis, selected: Some(alg), outcome: Outcome::Configured, .. } => {
            Some((o, row.as_str(), *axis, alg.as_str()))
        }
        _ => None,
    })
}

/// None unless every block has the setting: one without it gets defaults,
/// which are unknown.
fn settings<'a>(local: &'a Snapshot, blocks: &BTreeSet<&str>, role: Role, axis: Axis) -> Option<Settings<'a>> {
    let of = |block: &&str| -> BTreeSet<&'a str> {
        let here = configured(local).filter(|(o, _, a, _)| o.context == *block && o.role == role && *a == axis);
        here.map(|(.., alg)| alg).collect()
    };
    let sets: Vec<BTreeSet<&str>> = blocks.iter().map(of).collect();
    let mut enabled = sets.first()?.clone();
    for s in &sets {
        enabled.retain(|a| s.contains(a));
    }
    let complete = sets.iter().all(|s| !s.is_empty());
    complete.then(|| Settings { allowed: sets.into_iter().flatten().collect(), enabled })
}

/// The contexts of one web server's TLS blocks. Bindings do not say which of
/// them they came from. And nginx takes some settings from a port's default
/// block, whichever one a client asks for.
fn tls_blocks<'a>(local: &'a Snapshot, row: &str) -> BTreeSet<&'a str> {
    let mut blocks = BTreeSet::new();
    let mut others = BTreeSet::new();
    for (o, r, ..) in configured(local) {
        if r == row { &mut blocks } else { &mut others }.insert(o.context.as_str());
    }
    // Blocks with no settings show only in their certificates and reads, which
    // do not say whose they are: any may be this server's.
    let certificates = local.observations.iter().filter_map(|o| match (&o.facts, o.role) {
        (Facts::Key { binding: Binding::Configured, .. }, Role::TlsLeaf | Role::TlsChain) => Some(o.context.as_str()),
        _ => None,
    });
    // Reading a block or its certificate is never required, and is recorded
    // under the block rather than the file.
    let mut reads = vec![];
    for c in &local.coverage {
        let listener = || local.targets.iter().any(|t| t.id == c.target && t.endpoint.is_some());
        if c.required || is_context_of(&c.context, "file", &c.locator) || listener() {
            others.insert(c.context.as_str());
        } else if matches!(c.check, Check::FileRead | Check::ArtifactParse) {
            reads.push(c.context.as_str());
        }
    }
    let unclaimed: Vec<&str> = certificates.chain(reads).filter(|c| !others.contains(c)).collect();
    blocks.extend(unclaimed);
    blocks
}
