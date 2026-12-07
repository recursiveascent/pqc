//! Joins between hosts' evidence: user keys that several hosts share, and
//! known_hosts pins of other fleet hosts' keys.

use crate::bundle::is_context_of;
use crate::evidence::{Binding, Check, Coverage, Facts, HostFacts, KeyMaterial, Observation, Role, Snapshot};
use crate::fleet::{FleetHost, HostMode, HostSnapshotMeta, Vantage};
use crate::policy::{Policy, blocks, refine};
use crate::report::ssh_fingerprint;
use crate::store::{Store, StoreError};
use crate::{H, Profile, Verdict};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// A host and its latest evidence from each vantage.
#[derive(Clone, Debug)]
pub struct HostEval {
    pub host: FleetHost,
    pub local: Option<HostEvidence>,
    pub probe: Option<HostEvidence>,
}

#[derive(Clone, Debug)]
pub struct HostEvidence {
    pub captured_at: i64,
    pub facts: HostFacts,
    pub snapshot: Snapshot,
    /// By observation ID. A key with no entry is not known to be private.
    pub key_material: BTreeMap<H, KeyMaterial>,
}

impl HostEval {
    pub fn load(store: &Store, host: &FleetHost) -> Result<HostEval, StoreError> {
        let latest = |vantage| -> Result<Option<HostEvidence>, StoreError> {
            let meta = store.latest_host_snapshot(&host.id, vantage)?;
            meta.map(|m| HostEvidence::load(store, m)).transpose()
        };
        Ok(HostEval { host: host.clone(), local: latest(Vantage::Local)?, probe: latest(Vantage::Probe)? })
    }
}

impl HostEvidence {
    pub fn load(store: &Store, meta: HostSnapshotMeta) -> Result<HostEvidence, StoreError> {
        Ok(HostEvidence {
            captured_at: meta.captured_at,
            facts: meta.host_facts,
            snapshot: store.snapshot(meta.snapshot_id)?.snapshot,
            key_material: key_material(&meta.bundle_meta),
        })
    }
}

/// Reads `{"obs_meta": {"<observation id>": [<source>, <key material>]}}`, as
/// `MaterializedBundle::bundle_meta_json` writes it, or
/// `{"observation_meta": {"<observation id>": {"key_material": ...}}}`.
fn key_material(bundle_meta: &serde_json::Value) -> BTreeMap<H, KeyMaterial> {
    let entries = |name: &str| bundle_meta[name].as_object().into_iter().flatten();
    let pairs = entries("obs_meta").map(|(id, m)| (id, &m[1]));
    let objects = entries("observation_meta").map(|(id, m)| (id, &m["key_material"]));
    pairs.chain(objects).filter_map(|(id, m)| Some((id.clone(), KeyMaterial::deserialize(m).ok()?))).collect()
}

struct Key<'a> {
    observation: &'a Observation,
    algorithm: &'a str,
    bits: Option<u32>,
    fingerprint: &'a str,
    binding: Binding,
}

impl Key<'_> {
    /// `None` if the policy does not recognize the algorithm.
    fn verdict(&self, profile: Profile) -> Option<Verdict> {
        let policy = Policy::embedded();
        let rule = policy.rules.get(refine(policy.class(self.algorithm)?, self.bits))?;
        Some(rule.profiles[&profile].1)
    }
    fn needs_replacing(&self, profile: Profile) -> bool {
        self.verdict(profile).is_some_and(|v| blocks(v, profile))
    }
}

/// The key an observation is of, unless it is revoked.
fn key(o: &Observation) -> Option<Key<'_>> {
    match &o.facts {
        Facts::Key { algorithm, bits, fingerprint, binding, .. } if *binding != Binding::Revoked => {
            Some(Key { observation: o, algorithm, bits: *bits, fingerprint, binding: *binding })
        }
        _ => None,
    }
}

/// Keys in evidence from one vantage.
fn keys(evidence: Option<&HostEvidence>) -> impl Iterator<Item = Key<'_>> {
    evidence.into_iter().flat_map(|e| &e.snapshot.observations).filter_map(key)
}

fn keys_in_role(evidence: Option<&HostEvidence>, role: Role) -> impl Iterator<Item = Key<'_>> {
    keys(evidence).filter(move |k| k.observation.role == role)
}

/// What to replace a weak key with.
fn replacement(profile: Profile) -> &'static str {
    match profile {
        Profile::ImmediateHybrid => "Use ML-DSA (preferred; OpenSSH 10.6 or later). ECDSA P-384 or RSA >= 3072 is a permitted stopgap.",
        Profile::StopgapNo256Ecc => "Use ECDSA P-384 or P-521, RSA >= 3072, or ssh-mldsa87-p384.",
        Profile::Cnsa20Strict => {
            "Use standalone ML-DSA-87; every other algorithm fails CNSA_2_0_STRICT. Where it is not available yet, do not rotate: ask the operator to record a scoped, expiring `pqc decision` on each affected host."
        }
    }
}

// ---- shared_keys ----

#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub struct KeyAcceptor {
    pub host_id: String,
    pub mode: HostMode,
}

/// A user or user-CA key on several hosts that the profile says to replace.
#[derive(Serialize, Deserialize, Clone, PartialEq, Debug)]
pub struct SharedKeyJoin {
    pub fingerprint: H,
    pub algorithm: String,
    /// Hosts with the private key.
    pub confirmed_holders: Vec<String>,
    /// Hosts with only the public key, which may or may not hold the private
    /// key somewhere pqc did not look.
    pub public_references: Vec<String>,
    pub user_auth_acceptors: Vec<KeyAcceptor>,
    pub user_ca_acceptors: Vec<KeyAcceptor>,
    /// How to replace it everywhere, in order.
    pub steps: Vec<String>,
}

impl SharedKeyJoin {
    /// Every host that has the key in any form.
    pub fn host_ids(&self) -> BTreeSet<&String> {
        let acceptors = self.user_auth_acceptors.iter().chain(&self.user_ca_acceptors).map(|a| &a.host_id);
        self.confirmed_holders.iter().chain(&self.public_references).chain(acceptors).collect()
    }
}

pub fn compute_shared_keys(hosts: &[HostEval], profile: Profile) -> Vec<SharedKeyJoin> {
    #[derive(Default)]
    struct Group<'a> {
        algorithm: &'a str,
        hosts: BTreeSet<&'a str>,
        holders: BTreeSet<String>,
        references: BTreeSet<String>,
        user_auth: BTreeSet<KeyAcceptor>,
        user_ca: BTreeSet<KeyAcceptor>,
    }
    let mut groups: BTreeMap<&str, Group> = BTreeMap::new();
    for h in hosts.iter().filter(|h| h.host.active) {
        let id = &h.host.id;
        // Judging each host's claim separately stops one host's false claim
        // about a key from hiding what the others reported.
        for k in keys(h.local.as_ref()).filter(|k| k.needs_replacing(profile)) {
            let role = k.observation.role;
            if !matches!(role, Role::SshClientKey | Role::GitSigningKey | Role::SshUserAuth | Role::SshUserCa) {
                continue;
            }
            let g = groups.entry(k.fingerprint).or_default();
            g.algorithm = k.algorithm;
            g.hosts.insert(id);
            let acceptor = || KeyAcceptor { host_id: id.clone(), mode: h.host.mode };
            let private = || {
                let material = h.local.as_ref().and_then(|e| e.key_material.get(&k.observation.id));
                material == Some(&KeyMaterial::PrivateKeyContainer)
            };
            match role {
                Role::SshUserAuth => g.user_auth.insert(acceptor()),
                Role::SshUserCa => g.user_ca.insert(acceptor()),
                _ if private() => g.holders.insert(id.clone()),
                _ => g.references.insert(id.clone()),
            };
        }
    }
    groups
        .into_iter()
        .filter(|(_, g)| g.hosts.len() >= 2)
        .map(|(fingerprint, g)| {
            let mut join = SharedKeyJoin {
                fingerprint: fingerprint.into(),
                algorithm: g.algorithm.into(),
                public_references: g.references.difference(&g.holders).cloned().collect(),
                confirmed_holders: g.holders.into_iter().collect(),
                user_auth_acceptors: g.user_auth.into_iter().collect(),
                user_ca_acceptors: g.user_ca.into_iter().collect(),
                steps: vec![],
            };
            join.steps = rotation_steps(&join, profile);
            join
        })
        .collect()
}

fn rotation_steps(j: &SharedKeyJoin, profile: Profile) -> Vec<String> {
    let mut steps = vec![];
    if !j.user_auth_acceptors.is_empty() {
        user_key_steps(j, profile, &mut steps);
    }
    if !j.user_ca_acceptors.is_empty() {
        user_ca_steps(j, profile, &mut steps);
    }
    if steps.is_empty() {
        steps.push(generate_key(j, profile));
        steps.push("No fleet host accepts this key. Find what does, such as Git hosting or hosts outside the fleet, and add the new public key there.".into());
        steps.push(format!("Check that the new key works, and only then remove the old key ({}).", ssh_fingerprint(&j.fingerprint)));
    }
    steps
}

fn generate_key(j: &SharedKeyJoin, profile: Profile) -> String {
    let (fp, algorithm) = (ssh_fingerprint(&j.fingerprint), replacement(profile));
    if !j.confirmed_holders.is_empty() {
        return format!("Generate a key on {} to replace {fp}. {algorithm}", j.confirmed_holders.join(", "));
    }
    let seen = match j.public_references.as_slice() {
        [] => String::new(),
        ids => format!(" (pqc found only the public key, on {})", ids.join(", ")),
    };
    format!("Ask the operator which machine holds the private key for {fp}{seen}, and generate its replacement there. {algorithm}")
}

fn user_key_steps(j: &SharedKeyJoin, profile: Profile, steps: &mut Vec<String>) {
    let (hosts, fp) = (host_list(&j.user_auth_acceptors), ssh_fingerprint(&j.fingerprint));
    steps.push(generate_key(j, profile));
    steps.push(format!("Add the new public key next to the old one in each account that accepts it on {hosts}."));
    steps.push(format!("Verify that you can log in with the new key to each of {hosts}."));
    steps.extend(refresh_steps(&j.user_auth_acceptors, profile));
    steps.push(format!(
        "Once the new evidence shows the new key on every listed host, remove the old key ({fp}) from each. Never remove the key that authorizes your current session."
    ));
}

fn user_ca_steps(j: &SharedKeyJoin, profile: Profile, steps: &mut Vec<String>) {
    let (hosts, fp) = (host_list(&j.user_ca_acceptors), ssh_fingerprint(&j.fingerprint));
    let candidates = match j.confirmed_holders.as_slice() {
        [] => String::new(),
        ids => format!(" (pqc found the CA private key on {})", ids.join(", ")),
    };
    steps.push(format!(
        "Confirm with the operator which machine signs user certificates{candidates}, and generate a CA key there to replace {fp}. {}",
        replacement(profile)
    ));
    steps.push(format!("Add the new CA public key next to the old one in the `TrustedUserCAKeys` file on {hosts}."));
    steps.push("Use the new CA to reissue every user's certificate with the principals and extensions it needs, and distribute them.".into());
    steps.push(format!("Verify that you can log in with a new certificate to each of {hosts}."));
    steps.extend(refresh_steps(&j.user_ca_acceptors, profile));
    steps.push(format!(
        "Once the new evidence shows the new CA on every listed host, remove the old CA ({fp}) from `TrustedUserCAKeys` on each. Never remove the CA that authorizes your current session."
    ));
}

fn host_list(acceptors: &[KeyAcceptor]) -> String {
    acceptors.iter().map(|a| a.host_id.as_str()).collect::<Vec<_>>().join(", ")
}

/// Steps that bring evidence about each host up to date, by how it is obtained.
fn refresh_steps(acceptors: &[KeyAcceptor], profile: Profile) -> Vec<String> {
    let (mut steps, mut scan) = (vec![], vec![]);
    let profile = profile.as_str();
    for a in acceptors {
        let id = &a.host_id;
        match a.mode {
            HostMode::Ssh | HostMode::Local => scan.push(id.as_str()),
            HostMode::Import => steps.push(format!(
                "Run `pqc collect` on {id}, and import its output here with `pqc fleet import --host {id} --profile {profile} -`."
            )),
            HostMode::ProbeOnly => steps.push(format!("pqc cannot collect from {id}, which is only probed; check its files by hand.")),
        }
    }
    if !scan.is_empty() {
        steps.insert(0, format!("Run `pqc fleet scan {} --profile {profile}`.", scan.join(" ")));
    }
    steps
}

// ---- known_hosts ----

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum KnownHostStatus {
    /// The server proved to a probe that it has the pinned key.
    ActiveConfirmed,
    /// The server is said to have the pinned key, but has not proved it.
    ActiveReportedOnly,
    /// Every server that used the pinned key replaced it, and the client pins
    /// a new key for each.
    RetiredReadyToRemove,
    /// Every server that used the pinned key replaced it, but removing the pin
    /// now would leave the client trusting whatever key it sees first.
    RetiredNeedsReplacementPin,
}

impl KnownHostStatus {
    pub fn verified(self) -> bool {
        self != KnownHostStatus::ActiveReportedOnly
    }
}

/// A weak key that a client pins for a fleet host.
#[derive(Serialize, Deserialize, Clone, PartialEq, Debug)]
pub struct KnownHostLink {
    pub fingerprint: H,
    pub algorithm: String,
    pub client_host: String,
    pub server_host: String,
    pub status: KnownHostStatus,
    /// Whether the status rests on more than the hosts' own reports.
    pub verified: bool,
    /// Acceptable keys the server proved it has now, if the pinned one is retired.
    pub replacement_fingerprints: Vec<H>,
    /// What to do. The same for every client of a confirmed active key, and for
    /// every server whose replacement keys a client must pin before removal.
    pub advice: String,
}

/// Links to keys still in use come from `hosts` alone. Links to retired keys
/// also consult the rest of the active roster and past probes in `store`; if
/// those cannot be read, no key counts as retired.
pub fn compute_known_hosts_joins(store: &Store, hosts: &[HostEval], profile: Profile, now: i64, max_age: i64) -> Vec<KnownHostLink> {
    let hosts: Vec<&HostEval> = hosts.iter().filter(|h| h.host.active).collect();

    // Every pin as (client, file, fingerprint), and the files with each weak one.
    let mut pinned: BTreeSet<(&str, &str, &str)> = BTreeSet::new();
    let mut weak: BTreeMap<(&str, &str), (&str, BTreeSet<&str>)> = BTreeMap::new();
    for h in &hosts {
        let client = h.host.id.as_str();
        for k in keys_in_role(h.local.as_ref(), Role::SshKnownHost) {
            let file = k.observation.context.as_str();
            pinned.insert((client, file, k.fingerprint));
            if k.needs_replacing(profile) {
                weak.entry((k.fingerprint, client)).or_insert((k.algorithm, BTreeSet::new())).1.insert(file);
            }
        }
    }

    let rest = rest_of_roster(store, &hosts);
    let roster: Vec<&HostEval> = hosts.iter().copied().chain(rest.iter().flatten()).collect();
    let in_use: BTreeSet<&str> = roster.iter().flat_map(|h| host_keys(h)).map(|(_, k)| k.fingerprint).collect();
    let unused = |fp: &str| rest.is_ok() && !in_use.contains(fp);
    let proved: Vec<(&str, ProvedKeys)> = if weak.keys().any(|(fp, _)| unused(fp)) {
        let load = |h: &HostEval| ProvedKeys::load(store, h, profile, now, max_age);
        let loaded: Result<_, StoreError> = roster.iter().map(|h| Ok((h.host.id.as_str(), load(h)?))).collect();
        loaded.unwrap_or_default()
    } else {
        vec![]
    };

    // By fingerprint, server and client.
    let mut links: BTreeMap<(&str, &str, &str), KnownHostLink> = BTreeMap::new();
    for ((fp, client), (algorithm, files)) in &weak {
        let mut link = |server, algorithm: &str, status: KnownHostStatus, replacements: &BTreeSet<&H>| {
            let link = KnownHostLink {
                fingerprint: fp.to_string(),
                algorithm: algorithm.into(),
                client_host: client.to_string(),
                server_host: String::from(server),
                status,
                verified: status.verified(),
                replacement_fingerprints: replacements.iter().map(|r| r.to_string()).collect(),
                advice: String::new(),
            };
            links.insert((*fp, server, *client), link);
        };
        for server in hosts.iter().filter(|s| s.host.id != *client) {
            let uses: Vec<_> = host_keys(server).filter(|(_, k)| k.fingerprint == *fp).collect();
            let proof = uses.iter().find(|(v, k)| *v == Vantage::Probe && k.binding == Binding::ProvedPossession);
            match proof {
                Some((_, k)) if k.needs_replacing(profile) => {
                    link(&server.host.id, k.algorithm, KnownHostStatus::ActiveConfirmed, &BTreeSet::new());
                }
                // The client is wrong about the key: the server proved it is not weak.
                Some(_) => {}
                None if !uses.is_empty() => {
                    link(&server.host.id, algorithm, KnownHostStatus::ActiveReportedOnly, &BTreeSet::new());
                }
                None => {}
            }
        }
        if !unused(fp) {
            continue;
        }
        // Removing the pin affects every host that ever used the key, so it
        // is retired only once all of them have replaced it.
        let servers: Option<Vec<_>> =
            proved.iter().filter(|(_, p)| p.past.contains_key(*fp)).map(|(s, p)| Some((*s, p.replacements(fp)?))).collect();
        let Some(servers) = servers else { continue };
        // Accounts on a client do not share trust, and neither do a server's
        // endpoints.
        let trusted = files.iter().all(|file| {
            let mut endpoints = servers.iter().flat_map(|(_, endpoints)| endpoints);
            endpoints.all(|keys| keys.iter().any(|new| pinned.contains(&(*client, *file, new.as_str()))))
        });
        let status = if trusted { KnownHostStatus::RetiredReadyToRemove } else { KnownHostStatus::RetiredNeedsReplacementPin };
        for (server, endpoints) in servers {
            link(server, algorithm, status, &endpoints.into_iter().flatten().collect());
        }
    }

    let mut links: Vec<KnownHostLink> = links.into_values().collect();
    let advice: Vec<String> = links.iter().map(|l| advice(l, &links, profile)).collect();
    for (l, a) in links.iter_mut().zip(advice) {
        l.advice = a;
    }
    // Servers outside `hosts`, and clients that once used the key themselves,
    // shape the advice but get no links.
    links.retain(|l| l.client_host != l.server_host && hosts.iter().any(|h| h.host.id == l.server_host));
    links
}

fn advice(l: &KnownHostLink, links: &[KnownHostLink], profile: Profile) -> String {
    let (client, server, fp) = (&l.client_host, &l.server_host, ssh_fingerprint(&l.fingerprint));
    let new = |l: &KnownHostLink| l.replacement_fingerprints.iter().map(|f| ssh_fingerprint(f)).collect::<Vec<_>>().join(", ");
    match l.status {
        KnownHostStatus::ActiveConfirmed => {
            let clients: Vec<&str> = links
                .iter()
                .filter(|o| (&o.fingerprint, &o.server_host) == (&l.fingerprint, server))
                .map(|o| o.client_host.as_str())
                .collect();
            format!(
                "Rotate weak host key on {server} ({fp}), which is pinned in known_hosts by {}. {}",
                clients.join(", "),
                replacement(profile)
            )
        }
        KnownHostStatus::ActiveReportedOnly => {
            format!("{client} pins a weak host key ({fp}) that {server} may be using; no probe has confirmed it.")
        }
        KnownHostStatus::RetiredReadyToRemove => format!(
            "Remove retired {server} host-key pin ({fp}) from {client}, which already pins a replacement ({}).",
            new(l)
        ),
        KnownHostStatus::RetiredNeedsReplacementPin => {
            let servers: Vec<String> = links
                .iter()
                .filter(|o| (&o.fingerprint, &o.client_host) == (&l.fingerprint, client))
                .map(|o| format!("{} ({})", o.server_host, new(o)))
                .collect();
            format!(
                "Install the proved replacement host keys of {} in each known_hosts file on {client} that pins the retired key, and verify that SSH accepts them, BEFORE removing the retired pin ({fp}).",
                servers.join(" and ")
            )
        }
    }
}

/// Host keys seen in a host's latest evidence.
fn host_keys(h: &HostEval) -> impl Iterator<Item = (Vantage, Key<'_>)> {
    [(Vantage::Local, &h.local), (Vantage::Probe, &h.probe)]
        .into_iter()
        .flat_map(|(v, e)| keys_in_role(e.as_ref(), Role::SshHostKey).map(move |k| (v, k)))
}

/// Active hosts that are not in `hosts`.
fn rest_of_roster(store: &Store, hosts: &[&HostEval]) -> Result<Vec<HostEval>, StoreError> {
    let roster = store.list_fleet_hosts(false)?;
    roster.iter().filter(|r| !hosts.iter().any(|h| h.host.id == r.id)).map(|r| HostEval::load(store, r)).collect()
}

/// Host keys that a server's endpoints proved to probes.
struct ProvedKeys {
    /// When each key was last proved, and every endpoint that ever did.
    past: BTreeMap<H, (i64, BTreeSet<String>)>,
    current: Option<CurrentKeys>,
}

/// Evidence that a server's host keys are all known.
struct CurrentKeys {
    local_at: i64,
    /// Acceptable keys each endpoint proved to the latest probe.
    proved: BTreeMap<String, BTreeSet<H>>,
}

impl ProvedKeys {
    fn load(store: &Store, h: &HostEval, profile: Profile, now: i64, max_age: i64) -> Result<ProvedKeys, StoreError> {
        let mut past: BTreeMap<H, (i64, BTreeSet<String>)> = BTreeMap::new();
        // ponytail: reads every past probe of the host; keep an index of proved keys if histories grow long.
        for meta in store.host_snapshots_for_history(&h.host.id, Vantage::Probe)? {
            let snapshot = store.snapshot(meta.snapshot_id)?.snapshot;
            for k in proved_host_keys(&snapshot) {
                let (last, endpoints) = past.entry(k.fingerprint.into()).or_insert((meta.captured_at, BTreeSet::new()));
                *last = meta.captured_at.max(*last);
                endpoints.insert(k.observation.target.clone());
            }
        }
        Ok(ProvedKeys { past, current: CurrentKeys::find(h, profile, now, max_age) })
    }

    /// For a key no host uses now, the replacements at each endpoint that
    /// used it. `None` unless this server used it and has replaced it.
    fn replacements(&self, fingerprint: &str) -> Option<Vec<&BTreeSet<H>>> {
        let (last_proved, endpoints) = self.past.get(fingerprint)?;
        let current = self.current.as_ref().filter(|c| c.local_at > *last_proved)?;
        endpoints.iter().map(|e| current.proved.get(e)).collect()
    }
}

impl CurrentKeys {
    /// `None` unless fresh, complete evidence from both vantages would show
    /// any key the server still has.
    fn find(h: &HostEval, profile: Profile, now: i64, max_age: i64) -> Option<CurrentKeys> {
        let (local, probe) = (h.local.as_ref()?, h.probe.as_ref()?);
        let sound = |e: &HostEvidence| now.saturating_sub(e.captured_at) <= max_age && !e.snapshot.partial();
        let read_sshd_config = |c: &Coverage| {
            c.check == Check::FileRead && c.complete && is_context_of(&c.context, "sshd-t", &c.locator)
        };
        let configured = |k: Key| k.binding == Binding::Configured;
        if h.host.mode == HostMode::ProbeOnly
            || !sound(local)
            || !sound(probe)
            || !local.facts.is_root
            || !local.snapshot.coverage.iter().any(read_sshd_config)
            || !keys_in_role(Some(local), Role::SshHostKey).any(configured)
        {
            return None;
        }
        let mut proved: BTreeMap<String, BTreeSet<H>> = BTreeMap::new();
        for k in proved_host_keys(&probe.snapshot) {
            if matches!(k.verdict(profile), Some(Verdict::Pass | Verdict::Stopgap)) {
                proved.entry(k.observation.target.clone()).or_default().insert(k.fingerprint.into());
            }
        }
        Some(CurrentKeys { local_at: local.captured_at, proved })
    }
}

fn proved_host_keys(snapshot: &Snapshot) -> impl Iterator<Item = Key<'_>> {
    snapshot.observations.iter().filter_map(key).filter(|k| {
        k.observation.role == Role::SshHostKey && k.binding == Binding::ProvedPossession
    })
}
