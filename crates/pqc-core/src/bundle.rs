//! Evidence carried from the host that collected it to the controller that
//! evaluates it. A host is free to send anything, so an imported bundle is
//! hostile until validated, and the controller computes every ID itself.

use crate::collect::{self, local::{KEYS_COMMAND_LOCATOR, LocalMeta}};
use crate::evidence::{
    Check, Evidence, Facts, HostFacts, KeyMaterial, ObservationSource, Reason, Role, ServiceBinding, Snapshot,
    SoftwareProduct, SoftwareProvenance, context,
};
use crate::policy::{Policy, valid_algorithm_id, validate_locator};
use crate::scope::{
    self, Endpoint, Inventory, LIMITS, Mode, Plan, Target, Transport, listener_target_id, local_target_id, valid_dns_name,
};
use crate::{H, canonical, discover, hash, sha256_hex, valid_hash, valid_host_id};
use serde::de::{DeserializeOwned, Error, IgnoredAny};
use serde::{Deserialize, Deserializer, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

pub const MAX_BUNDLE_BYTES: usize = 8 * 1024 * 1024;

const BUNDLE_V: u32 = 1;
/// How far a host's clock may run ahead of the controller's, in seconds.
const MAX_SKEW: i64 = 300;

/// Everything one host reports about itself. It names no targets and claims
/// no verdicts: those are the controller's.
#[derive(Serialize, Deserialize, Clone, PartialEq, Debug)]
#[serde(deny_unknown_fields)]
pub struct CollectBundle {
    pub bundle_v: u32,
    pub collector_version: String,
    pub captured_at: i64,
    pub host_facts: HostFacts,
    pub listeners: Vec<BundleListener>,
    pub service_bindings: Vec<ServiceBinding>,
    pub observations: Vec<BundleObservation>,
    pub coverage: Vec<BundleCoverage>,
    pub notes: Vec<CollectorNote>,
}

/// A listener the host probed on itself.
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
#[serde(deny_unknown_fields)]
pub struct BundleListener {
    pub transport: Transport,
    pub ip: IpAddr,
    pub port: u16,
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Debug)]
#[serde(deny_unknown_fields)]
pub struct BundleObservation {
    /// The listener observed; `None` for the host itself.
    pub listener_index: Option<usize>,
    /// What `evidence::context` hashes.
    pub context_kind: String,
    pub context_parts: Vec<String>,
    pub locator: String,
    pub role: Role,
    pub source: ObservationSource,
    pub key_material: Option<KeyMaterial>,
    #[serde(deserialize_with = "strict_facts")]
    pub facts: Facts,
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Debug)]
#[serde(deny_unknown_fields)]
pub struct BundleCoverage {
    pub listener_index: Option<usize>,
    pub context_kind: String,
    pub context_parts: Vec<String>,
    pub locator: String,
    pub check: Check,
    pub required: bool,
    pub complete: bool,
    pub reason: Reason,
}

/// What a collector can say about its run.
#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum CollectorNote {
    NotRootSkippedOtherUsers,
    SshdTUnavailable,
    SshGUnavailable,
    TailscaleNotRunning,
}

/// A validated bundle as a snapshot of the host, ready to commit.
#[derive(Clone, PartialEq, Debug)]
pub struct MaterializedBundle {
    pub digest: H,
    pub captured_at: i64,
    pub collector_version: String,
    /// As the host reported them, but with `home_dir` escaped as locators are;
    /// `hostname` need not be its host ID.
    pub host_facts: HostFacts,
    /// Listener `i` is target `i + 1`; target 0 is the host itself.
    pub inventory: Inventory,
    pub plan: Plan,
    pub snapshot: Snapshot,
    /// `listener_index` counts as in `inventory`.
    pub service_bindings: Vec<ServiceBinding>,
    /// By observation ID; every observation in the snapshot has an entry.
    pub obs_meta: BTreeMap<H, (ObservationSource, Option<KeyMaterial>)>,
    pub notes: Vec<CollectorNote>,
}

impl MaterializedBundle {
    /// What to save as `HostSnapshotMeta::bundle_meta`.
    pub fn bundle_meta_json(&self) -> serde_json::Value {
        serde_json::json!({
            "collector_version": self.collector_version,
            "service_bindings": self.service_bindings,
            "obs_meta": self.obs_meta,
            "notes": self.notes,
        })
    }
}

/// `detail` never repeats text from a bundle, which may be addressed to
/// whoever reads the error.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct BundleError {
    pub code: &'static str,
    pub detail: String,
}

fn err(code: &'static str, detail: impl Into<String>) -> BundleError {
    BundleError { code, detail: detail.into() }
}

/// `Facts` is internally tagged, so serde cannot reject its unknown fields.
fn strict_facts<'de, D: Deserializer<'de>>(d: D) -> Result<Facts, D::Error> {
    let raw = serde_json::Value::deserialize(d)?;
    let facts = Facts::deserialize(&raw).map_err(D::Error::custom)?;
    let known = serde_json::to_value(&facts).map_err(D::Error::custom)?;
    let strict = raw.as_object().is_some_and(|o| o.keys().all(|k| known.get(k).is_some()));
    if strict { Ok(facts) } else { Err(D::Error::custom("unknown field")) }
}

/// Examine this machine, as `host_override` if given, changing nothing on it.
pub fn collect_local_bundle(host_override: Option<&str>, captured_at: i64) -> Result<CollectBundle, BundleError> {
    if host_override.is_some_and(|h| !valid_host_id(h)) {
        return Err(err("INVALID_HOST_ID", "not a valid host name"));
    }
    let policy = Policy::embedded();
    let (facts, found) = discover::this_machine_as(host_override);
    let hostname = facts.hostname.clone();
    let inv = Inventory { v: 1, targets: found.targets };
    let active = inv.targets.iter().any(|t| t.endpoint.is_some());
    let plan = inv.validate().and_then(|()| scope::plan(&inv, None, active, &policy.hash));
    let plan = plan.map_err(|e| err(e.code, e.detail))?;
    let (ev, meta) = collect::run_with_meta(&inv, &plan, policy, &mut |_| {});
    let bundle = bundle_evidence(facts, &inv.targets, &ev, &meta, captured_at)?;
    // Better to fail here than on the controller.
    validate_and_materialize_bundle(&canonical(&bundle), &hostname, captured_at, policy)?;
    Ok(bundle)
}

/// Bundle what `collect::run_with_meta` found on `targets`: a host and its
/// own listeners.
pub fn bundle_evidence(
    mut host_facts: HostFacts,
    targets: &[Target],
    ev: &Evidence,
    meta: &LocalMeta,
    captured_at: i64,
) -> Result<CollectBundle, BundleError> {
    let mut listeners: Vec<BundleListener> = vec![];
    let mut index: BTreeMap<&str, Option<usize>> = BTreeMap::new();
    let mut notes = vec![];
    if !host_facts.is_root {
        notes.push(CollectorNote::NotRootSkippedOtherUsers);
    }
    for t in targets {
        if let Some(e) = &t.endpoint {
            let ip = e.host.parse().map_err(|_| err("INVALID_LISTENER", "a listener has no IP address"))?;
            index.insert(&t.id, Some(listeners.len()));
            listeners.push(BundleListener { transport: e.transport, ip, port: e.port });
        } else if let Some(l) = &t.local {
            index.insert(&t.id, None);
            if l.sshd_t_inline.is_none() {
                notes.push(CollectorNote::SshdTUnavailable);
            }
            if l.ssh_g_inline.is_none() {
                notes.push(CollectorNote::SshGUnavailable);
            }
            if !l.tailscale {
                notes.push(CollectorNote::TailscaleNotRunning);
            }
        }
    }

    let unknown = || err("UNKNOWN_ORIGIN", "some evidence could not be attributed; a configuration file may have just changed, so try again");
    let origin = |target: &str, context: &H| {
        let listener = index.get(target).ok_or_else(unknown)?;
        let (kind, parts) = meta.contexts.get(context).ok_or_else(unknown)?;
        Ok((*listener, printable(kind), parts.iter().map(|p| printable(p)).collect::<Vec<_>>()))
    };
    let mut seen = BTreeSet::new();
    let mut observations = vec![];
    for o in ev.observations.iter().filter(|o| seen.insert(&o.id)) {
        let (listener_index, context_kind, context_parts) = origin(&o.target, &o.context)?;
        let m = meta.observations.get(&o.id).ok_or_else(unknown)?;
        observations.push(BundleObservation {
            listener_index,
            context_kind,
            context_parts,
            locator: printable(&o.locator),
            role: o.role,
            source: m.source,
            key_material: m.key_material,
            facts: o.facts.clone(),
        });
    }
    let mut coverage = vec![];
    for c in ev.coverage.iter().filter(|c| seen.insert(&c.id)) {
        let (listener_index, context_kind, context_parts) = origin(&c.target, &c.context)?;
        coverage.push(BundleCoverage {
            listener_index,
            context_kind,
            context_parts,
            locator: printable(&c.locator),
            check: c.check,
            required: c.required,
            complete: c.complete,
            reason: c.reason,
        });
    }

    let mut service_bindings = meta.service_bindings.clone();
    for b in &mut service_bindings {
        let transport = if b.source == ObservationSource::OpensshServer { Transport::Ssh } else { Transport::Tls };
        let mut on = (0..listeners.len()).filter(|i| listeners[*i].port == b.port && listeners[*i].transport == transport);
        b.listener_index = on.next();
        // One port on several addresses may be several services.
        if on.next().is_some() {
            b.listener_index = None;
            b.ambiguous = true;
        }
    }

    host_facts.home_dir = host_facts.home_dir.filter(|h| valid_home(h));
    Ok(CollectBundle {
        bundle_v: BUNDLE_V,
        collector_version: env!("CARGO_PKG_VERSION").into(),
        captured_at,
        host_facts,
        listeners,
        service_bindings,
        observations,
        coverage,
        notes,
    })
}

/// `s`, made a valid locator if it is not. Otherwise anyone able to create a
/// file could, with its name, make the host's bundles unimportable.
fn printable(s: &str) -> String {
    if validate_locator(s) {
        return s.into();
    }
    let ok = |c: char| validate_locator(c.encode_utf8(&mut [0; 4]));
    let shown: String = s.chars().take(200).map(|c| if ok(c) { c } else { char::REPLACEMENT_CHARACTER }).collect();
    // The digest keeps different names different.
    format!("{shown} [{}]", &sha256_hex(s.as_bytes())[..16])
}

/// Whether a byte of a locator needs no escaping.
fn plain(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"/._-+@~=:,#%".contains(&b)
}

/// A host's locator with everything that paths seldom contain, such as
/// spaces, percent-escaped. Agents read locators, and a host could otherwise
/// write to them in one.
fn escape_locator(s: &str) -> String {
    if s == KEYS_COMMAND_LOCATOR {
        return s.into();
    }
    s.bytes().map(|b| if plain(b) { char::from(b).to_string() } else { format!("%{b:02X}") }).collect()
}

/// What `escape_locator` escaped. It leaves `%` alone, so this is wrong about
/// a locator that had both an escape of its own and something to escape.
fn unescape_locator(s: &str) -> Option<String> {
    let mut out = vec![];
    let mut rest = s.as_bytes();
    while let [b, tail @ ..] = rest {
        let hex = tail.get(..2).filter(|h| *b == b'%' && h.iter().all(u8::is_ascii_hexdigit));
        let byte = hex.and_then(|h| u8::from_str_radix(std::str::from_utf8(h).ok()?, 16).ok()).filter(|b| !plain(*b));
        out.push(byte.unwrap_or(*b));
        rest = if byte.is_some() { &tail[2..] } else { tail };
    }
    String::from_utf8(out).ok()
}

/// Whether `ctx` is the context whose only part is what `locator` locates.
/// Contexts are of locators as collected, and importing escapes locators.
pub(crate) fn is_context_of(ctx: &H, kind: &str, locator: &str) -> bool {
    let of = |l: &str| *ctx == context(kind, &[l]);
    of(locator) || locator.contains('%') && unescape_locator(locator).is_some_and(|l| of(&l))
}

/// Check a bundle from `host_id` and turn it into a snapshot of that host.
/// Accepts the bundle alone or as printed by `pqc collect`.
pub fn validate_and_materialize_bundle(
    raw_bytes: &[u8],
    host_id: &str,
    now: i64,
    policy: &Policy,
) -> Result<MaterializedBundle, BundleError> {
    if raw_bytes.len() > MAX_BUNDLE_BYTES {
        return Err(err("BUNDLE_TOO_LARGE", format!("bundle is larger than {MAX_BUNDLE_BYTES} bytes")));
    }
    if !valid_host_id(host_id) {
        return Err(err("INVALID_HOST_ID", "not a valid host name"));
    }
    let b = parse(raw_bytes)?;
    validate(&b, now, policy).map_err(|detail| err("INVALID_BUNDLE", detail))?;
    materialize(b, host_id, policy)
}

fn json<T: DeserializeOwned>(raw: &[u8]) -> Result<T, BundleError> {
    serde_json::from_slice(raw).map_err(|e| {
        err("MALFORMED_BUNDLE", format!("not a bundle this version of pqc understands (line {}, column {})", e.line(), e.column()))
    })
}

fn parse(raw: &[u8]) -> Result<CollectBundle, BundleError> {
    /// Enough to tell what the rest is, whatever else it contains.
    #[derive(Deserialize)]
    struct Peek {
        bundle_v: Option<u32>,
        op: Option<IgnoredAny>,
        data: Option<Version>,
    }
    #[derive(Deserialize)]
    struct Version {
        bundle_v: Option<u32>,
    }
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Envelope {
        v: u32,
        op: String,
        data: CollectBundle,
        #[serde(rename = "exit")]
        _exit: Option<IgnoredAny>,
        #[serde(rename = "error")]
        _error: Option<IgnoredAny>,
        #[serde(rename = "meta")]
        _meta: Option<IgnoredAny>,
    }
    let peek: Peek = json(raw)?;
    let version = peek.bundle_v.or(peek.data.as_ref().and_then(|d| d.bundle_v));
    if version.is_some_and(|v| v != BUNDLE_V) {
        return Err(err("UNSUPPORTED_BUNDLE", "the host runs a different version of pqc; upgrade the older of the two"));
    }
    if peek.op.is_none() && peek.data.is_none() {
        return json(raw);
    }
    let e: Envelope = json(raw)?;
    if e.v != 1 || e.op != "collect" {
        return Err(err("MALFORMED_BUNDLE", "not the output of `pqc collect`"));
    }
    Ok(e.data)
}

fn valid_home(dir: &str) -> bool {
    dir.starts_with('/') && validate_locator(dir)
}

/// 1-64 characters that cannot form a sentence.
fn valid_token(s: &str) -> bool {
    (1..=64).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_alphanumeric() || b".:+_-".contains(&b))
}

fn check(ok: bool, what: &str) -> Result<(), String> {
    if ok { Ok(()) } else { Err(format!("invalid {what}")) }
}

fn validate(b: &CollectBundle, now: i64, policy: &Policy) -> Result<(), String> {
    check(b.bundle_v == BUNDLE_V, "bundle_v")?;
    check(valid_token(&b.collector_version), "collector_version")?;
    // A time far in the future would stay the host's latest forever.
    check((0..=now.saturating_add(MAX_SKEW)).contains(&b.captured_at), "captured_at: is the host's clock right?")?;
    check(valid_host_id(&b.host_facts.hostname), "host_facts.hostname")?;
    check(b.host_facts.home_dir.as_deref().is_none_or(valid_home), "host_facts.home_dir")?;
    let listener = |i: Option<usize>| i.is_none_or(|i| i < b.listeners.len());
    // Ports, and that listeners are distinct, are checked with the inventory.
    for (i, s) in b.service_bindings.iter().enumerate() {
        let sni = s.sni.as_deref().is_none_or(|n| valid_dns_name(n) && n.parse::<IpAddr>().is_err());
        let port = s.listener_index.is_none_or(|l| b.listeners.get(l).is_some_and(|l| l.port == s.port));
        check(s.port != 0 && port && sni, &format!("service_bindings[{i}]"))?;
    }
    for (i, o) in b.observations.iter().enumerate() {
        let origin = listener(o.listener_index) && valid_origin(&o.context_kind, &o.context_parts, &o.locator);
        check(origin, &format!("origin of observations[{i}]"))?;
        check(valid_facts(policy, o), &format!("facts in observations[{i}]"))?;
    }
    for (i, c) in b.coverage.iter().enumerate() {
        let origin = listener(c.listener_index) && valid_origin(&c.context_kind, &c.context_parts, &c.locator);
        check(origin, &format!("origin of coverage[{i}]"))?;
    }
    Ok(())
}

fn valid_origin(kind: &str, parts: &[String], locator: &str) -> bool {
    validate_locator(locator)
        && validate_locator(kind)
        // There is only one Tailscale, so its context needs no parts.
        && (!parts.is_empty() || kind == "tailscale")
        && parts.iter().all(|p| validate_locator(p))
}

fn valid_facts(policy: &Policy, o: &BundleObservation) -> bool {
    fn closed<T: DeserializeOwned>(s: &str) -> bool {
        serde_json::from_value::<T>(s.into()).is_ok()
    }
    let is_key = matches!(o.facts, Facts::Key { .. });
    let is_software = matches!(o.facts, Facts::Software { .. });
    if (o.role == Role::Software) != is_software || o.key_material.is_some() && !is_key {
        return false;
    }
    match &o.facts {
        Facts::Key { algorithm, bits: _, fingerprint, binding: _, set } => {
            valid_hash(fingerprint)
                && set.as_deref().is_none_or(valid_hash)
                && valid_algorithm_id(policy, o.role, None, algorithm)
        }
        Facts::Offer { row, axis, offered, selected, outcome: _ } => {
            valid_token(row) && offered.iter().chain(selected).all(|a| valid_algorithm_id(policy, o.role, Some(*axis), a))
        }
        Facts::Software { product, version, provenance } => {
            closed::<SoftwareProduct>(product) && closed::<SoftwareProvenance>(provenance) && version.len() <= 6
        }
    }
}

fn materialize(b: CollectBundle, host_id: &str, policy: &Policy) -> Result<MaterializedBundle, BundleError> {
    let digest = hash("pqc/bundle/v1", &b);
    let target = |id, endpoint| Target { id, owner: "imported".into(), modes: vec![Mode::Imported], local: None, endpoint };
    let mut targets = vec![target(local_target_id(host_id), None)];
    targets.extend(b.listeners.iter().map(|l| {
        let endpoint = Endpoint { transport: l.transport, host: l.ip.to_string(), port: l.port, allowed_ips: vec![l.ip], sni: None };
        target(listener_target_id(host_id, l.transport, l.ip, l.port), Some(endpoint))
    }));
    let inventory = Inventory { v: 1, targets };
    inventory.validate().map_err(|_| err("INVALID_BUNDLE", "invalid or repeated listener"))?;
    // A record of what the snapshot covers; it authorizes no collection.
    let plan = Plan {
        targets: inventory.targets.iter().map(|t| t.id.clone()).collect(),
        local: false,
        active: false,
        policy_hash: policy.hash.clone(),
        tls_client: "imported".into(),
        limits: LIMITS,
    };

    let target_id = |listener: Option<usize>| inventory.targets[listener.map_or(0, |i| i + 1)].id.as_str();
    let rehash = |kind: &str, parts: &[String]| context(kind, &parts.iter().map(String::as_str).collect::<Vec<_>>());
    let mut ev = Evidence::default();
    let mut obs_meta = BTreeMap::new();
    for o in b.observations {
        let ctx = rehash(&o.context_kind, &o.context_parts);
        let id = ev.observe(target_id(o.listener_index), &ctx, &escape_locator(&o.locator), o.role, o.facts);
        let meta = (o.source, o.key_material);
        if obs_meta.insert(id, meta).is_some_and(|other| other != meta) {
            return Err(err("INVALID_BUNDLE", "one observation has two sources"));
        }
    }
    for c in b.coverage {
        let ctx = rehash(&c.context_kind, &c.context_parts);
        ev.cover(target_id(c.listener_index), &ctx, &escape_locator(&c.locator), c.check, c.required, c.complete, c.reason);
    }
    if ev.observations.is_empty() && ev.coverage.is_empty() {
        // Otherwise a host could pass by reporting nothing.
        let ctx = context("local-scope", &[target_id(None)]);
        ev.cover(target_id(None), &ctx, target_id(None), Check::Scope, true, false, Reason::NothingToExamine);
    }
    let snapshot = Snapshot::seal(inventory.hash(), hash("pqc/plan/v1", &plan), inventory.targets.clone(), ev);
    // Reports look for it at the start of locators.
    let mut host_facts = b.host_facts;
    host_facts.home_dir = host_facts.home_dir.map(|h| escape_locator(&h));
    Ok(MaterializedBundle {
        digest,
        captured_at: b.captured_at,
        collector_version: b.collector_version,
        host_facts,
        inventory,
        plan,
        snapshot,
        service_bindings: b.service_bindings,
        obs_meta,
        notes: b.notes,
    })
}
