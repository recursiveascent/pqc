//! Profile evaluation, operator disposition, and snapshot comparison. All
//! functions here are pure: no clock, socket, database, or environment.

use crate::evidence::{Axis, Binding, Coverage, Check, Facts, Observation, Reason, Role, Snapshot};
use crate::{H, Profile, Tier, Verdict, hash, sha256_hex};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::OnceLock;

pub const BUNDLE: &str = include_str!("../../../policy/v1/bundle.json");

#[derive(Deserialize, Debug)]
pub struct Rule {
    pub priority: u8,
    #[serde(default)]
    pub pq: bool,
    pub reason: String,
    pub sources: Vec<String>,
    pub profiles: BTreeMap<Profile, (Option<Tier>, Verdict)>,
}

#[derive(Deserialize, Debug)]
pub struct Policy {
    pub id: String,
    pub evaluator: u32,
    pub aliases: BTreeMap<String, String>,
    pub rules: BTreeMap<String, Rule>,
    pub sources: BTreeMap<String, serde_json::Value>,
    #[serde(skip)]
    pub hash: H,
}

impl Policy {
    pub fn embedded() -> &'static Policy {
        static P: OnceLock<Policy> = OnceLock::new();
        P.get_or_init(|| {
            let mut p: Policy = serde_json::from_str(BUNDLE).expect("embedded policy bundle parses");
            let value: serde_json::Value = serde_json::from_str(BUNDLE).expect("bundle is JSON");
            p.hash = hash("pqc/policy/v1", &value);
            for (alias, class) in &p.aliases {
                assert!(
                    class == "IGNORE" || class == "AUTH_RSA" || p.rules.contains_key(class),
                    "alias {alias} names undefined rule {class}"
                );
            }
            for (name, r) in &p.rules {
                assert_eq!(r.profiles.len(), 3, "rule {name} must define all profiles");
                for s in &r.sources {
                    assert!(p.sources.contains_key(s), "rule {name} cites undefined source {s}");
                }
            }
            p
        })
    }

    /// Map a raw wire identifier to a catalog id. Unrecognized identifiers
    /// become `UNKNOWN:<ns>:<code>` for numeric codes or a digest of the raw
    /// bytes otherwise, so attacker-chosen text never enters evidence.
    pub fn recognize(&self, ns: &str, raw: &str) -> String {
        let id = format!("{ns}:{raw}");
        if self.aliases.contains_key(&id) {
            id
        } else if !raw.is_empty() && raw.len() <= 5 && raw.bytes().all(|b| b.is_ascii_digit()) {
            format!("UNKNOWN:{ns}:{raw}")
        } else {
            format!("UNKNOWN:{ns}:{}", &sha256_hex(raw.as_bytes())[..16])
        }
    }

    pub fn class(&self, algorithm: &str) -> Option<&str> {
        self.aliases.get(algorithm).map(String::as_str)
    }
}

/// Whether `alg` is an identifier this build's collectors could record for
/// `role`: in an offer on `axis`, or as a key when `axis` is `None`. Anything
/// else in evidence from another machine may be attacker-chosen text.
pub fn valid_algorithm_id(policy: &Policy, role: Role, axis: Option<Axis>, alg: &str) -> bool {
    let code = |s: &str| (1..=5).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_digit());
    if let Some(class) = policy.class(alg) {
        return legal_class(role, axis, class);
    }
    if let Some((ns, tail)) = alg.strip_prefix("UNKNOWN:").and_then(|rest| rest.split_once(':')) {
        let digest = tail.len() == 16 && tail.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
        // Caddy key types have a namespace but no cataloged members.
        let known = ns == "caddy-key-type"
            || policy.aliases.keys().any(|k| k.split_once(':').is_some_and(|(alias_ns, _)| alias_ns == ns));
        return known && (code(tail) || digest);
    }
    alg.strip_prefix("tls-sig:").is_some_and(code)
}

/// Whether a policy class can describe an offer on `axis`, or a key when
/// `axis` is `None`, observed in `role`.
fn legal_class(role: Role, axis: Option<Axis>, class: &str) -> bool {
    let (kex, auth, tls) = (class.starts_with("KEX_"), class.starts_with("AUTH_"), class.starts_with("TLS_"));
    match (axis, role) {
        // An accepted TLS probe records its version and its group, each with
        // everything the probe offered.
        (Some(Axis::Kex), Role::SshKex | Role::SshClientKex | Role::TlsKex | Role::VpnKex | Role::ManagedVpnKex) => {
            kex || class == "IGNORE" || tls && role == Role::TlsKex
        }
        // A refused TLS probe is recorded under TlsKex whichever axis it tested.
        (Some(Axis::Version), Role::TlsVersion | Role::TlsKex) => kex || tls,
        (Some(Axis::SignatureAlgorithm), Role::SshHostKey | Role::SshUserAuth | Role::TlsKex) => auth,
        (Some(_), _) => false,
        // age identities and OpenPGP encryption subkeys agree on keys.
        (None, Role::FileEncryptionKey) => kex,
        (None, Role::OpenPgpKey) => kex || auth,
        (
            None,
            Role::SshUserAuth
            | Role::SshKnownHost
            | Role::SshHostCa
            | Role::SshHostKey
            | Role::SshClientKey
            | Role::SshUserCa
            | Role::TlsLeaf
            | Role::TlsChain
            | Role::X509Anchor
            | Role::X509Cert
            | Role::GitSigningKey,
        ) => auth,
        (
            None,
            Role::SshKex
            | Role::SshClientKex
            | Role::TlsKex
            | Role::TlsVersion
            | Role::VpnKex
            | Role::ManagedVpnKex
            | Role::Software,
        ) => false,
    }
}

/// Whether a locator is safe to store and display: 1-1024 bytes without
/// control or bidirectional formatting characters.
pub fn validate_locator(loc: &str) -> bool {
    let bidi = |c| matches!(c, '\u{061C}' | '\u{200E}'..='\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}');
    !loc.is_empty() && loc.len() <= 1024 && !loc.chars().any(|c| c.is_control() || bidi(c))
}

/// The rule for a key of a class, which for RSA depends on its size.
pub(crate) fn refine(class: &str, bits: Option<u32>) -> &str {
    if class != "AUTH_RSA" {
        return class;
    }
    match bits {
        Some(b) if b >= 3072 => "AUTH_RSA_3072",
        Some(b) if b >= 2048 => "AUTH_RSA_2048",
        Some(_) => "AUTH_RSA_UNDERSIZED",
        None => "AUTH_RSA_BITS_UNKNOWN",
    }
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Debug)]
#[serde(deny_unknown_fields)]
pub struct Finding {
    pub key: H,
    pub target: String,
    pub context: H,
    pub locator: String,
    pub role: Role,
    pub rule: String,
    pub algorithm: Option<String>,
    pub severity: Option<Tier>,
    pub conditional_severity: Option<Tier>,
    pub verdict: Verdict,
    pub reason: String,
    pub evidence: Vec<H>,
    pub sources: Vec<String>,
    pub priority: u8,
    /// Every context the finding came from, when it merges more than one.
    /// Empty for single-context findings, so their JSON is unchanged.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub contexts: Vec<H>,
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Debug)]
#[serde(deny_unknown_fields)]
pub struct Assessment {
    pub profile: Profile,
    pub policy_hash: H,
    pub evidence_hash: H,
    pub findings: Vec<Finding>,
    pub coverage: Vec<Coverage>,
}

impl Assessment {
    pub fn partial(&self) -> bool {
        self.coverage.iter().any(Coverage::gap)
    }
}

/// Whether a verdict blocks the gate absent an active operator decision.
pub fn blocks(verdict: Verdict, profile: Profile) -> bool {
    match verdict {
        Verdict::Fail | Verdict::LegacyException => true,
        // Strict hybrids need an explicit scoped waiver; the proved sntrup
        // transition passes the default profile.
        Verdict::Transitional => profile == Profile::Cnsa20Strict,
        Verdict::Pass | Verdict::Stopgap | Verdict::Unknown => false,
    }
}

fn sev_rank(s: Option<Tier>) -> u8 {
    match s {
        Some(Tier::P0) => 0,
        Some(Tier::P1) => 10,
        Some(Tier::P2) => 20,
        None => 25,
        Some(Tier::P3) => 30,
    }
}

struct Builder<'a> {
    policy: &'a Policy,
    profile: Profile,
    findings: BTreeMap<H, Finding>,
    coverage: Vec<Coverage>,
}

impl Builder<'_> {
    /// Add or merge a finding. `slot` distinguishes findings sharing a
    /// context and rule: the public fingerprint for members, the algorithm
    /// for offers, the set id for trust sets.
    #[allow(clippy::too_many_arguments)]
    fn add(
        &mut self,
        o: &Observation,
        key_context: &str,
        rule: &str,
        algorithm: Option<&str>,
        slot: &str,
        unbound: bool,
        evidence: &[H],
    ) {
        let Some(r) = self.policy.rules.get(rule) else {
            self.unrecognized(o, true);
            return;
        };
        let (sev, verdict) = r.profiles[&self.profile];
        // Material acceptable even when in use needs no acceptance evidence.
        let (severity, conditional, verdict, reason) = if unbound && !matches!(verdict, Verdict::Pass | Verdict::Stopgap) {
            let reason = if matches!(&o.facts, Facts::Key { binding: Binding::Presented, .. }) {
                "PATH_ACCEPTANCE_UNKNOWN"
            } else {
                "ACCEPTANCE_UNKNOWN"
            };
            (Some(Tier::P3), sev, Verdict::Unknown, reason.to_string())
        } else {
            (sev, None, verdict, r.reason.clone())
        };
        let key = hash("pqc/finding/v1", &(&o.target, key_context, rule, o.role, slot));
        let f = self.findings.entry(key.clone()).or_insert_with(|| Finding {
            key,
            target: o.target.clone(),
            context: o.context.clone(),
            locator: o.locator.clone(),
            role: o.role,
            rule: rule.to_string(),
            algorithm: algorithm.map(str::to_string),
            severity,
            conditional_severity: conditional,
            verdict,
            reason,
            evidence: vec![],
            sources: r.sources.clone(),
            priority: r.priority,
            contexts: vec![],
        });
        // Merged findings report the lexically first location and keep every
        // contributing context, so no single read can resolve them.
        if (&o.context, &o.locator) < (&f.context, &f.locator) {
            f.context = o.context.clone();
            f.locator = o.locator.clone();
        }
        if !f.contexts.contains(&o.context) {
            f.contexts.push(o.context.clone());
        }
        f.evidence.extend(evidence.iter().cloned());
    }

    /// Whether `rule` is critical under the profile being evaluated.
    fn critical(&self, rule: &str) -> bool {
        self.policy.rules.get(rule).is_some_and(|r| r.profiles[&self.profile].0 == Some(Tier::P0))
    }

    fn unrecognized(&mut self, o: &Observation, required: bool) {
        let mut c = Coverage {
            id: String::new(),
            target: o.target.clone(),
            context: o.context.clone(),
            locator: o.locator.clone(),
            check: Check::Algorithm,
            required,
            complete: false,
            reason: Reason::UnrecognizedAlgorithm,
        };
        c.id = hash("pqc/coverage/v1", &(&c, &o.id));
        self.coverage.push(c);
    }
}

/// A client negotiates its first method the server also supports, so a
/// classical method listed before every post-quantum one is what clients
/// get even against servers that offer post-quantum key exchange. Classical
/// methods after one are a fallback for servers without it.
fn client_kex(b: &mut Builder, o: &Observation, order: &[String]) {
    let mut pq_seen = false;
    for alg in order {
        let Some(class) = b.policy.class(alg) else {
            // An unknown configured method may be the one clients pick.
            b.unrecognized(o, true);
            continue;
        };
        if class == "IGNORE" {
            continue;
        }
        let Some(pq) = b.policy.rules.get(class).map(|r| r.pq) else {
            b.unrecognized(o, true);
            continue;
        };
        let rule = if pq_seen && !pq { "SSH_CLIENT_CLASSICAL_FALLBACK" } else { class };
        b.add(o, &o.context, rule, Some(alg), alg, false, std::slice::from_ref(&o.id));
        pq_seen |= pq;
    }
}

/// Evaluate a snapshot under one profile.
pub fn evaluate(snapshot: &Snapshot, policy: &Policy, profile: Profile) -> Assessment {
    let mut b = Builder { policy, profile, findings: BTreeMap::new(), coverage: snapshot.coverage.clone() };

    // Fingerprints with an observed relying party; unbound copies of the
    // same key add nothing.
    let bound: BTreeSet<(&str, &str)> = snapshot
        .observations
        .iter()
        .filter_map(|o| match &o.facts {
            Facts::Key { fingerprint, binding, .. } if binding.is_accepted() => {
                Some((o.target.as_str(), fingerprint.as_str()))
            }
            _ => None,
        })
        .collect();

    // Accepted key exchanges grouped per endpoint or configuration context.
    let mut kex: BTreeMap<(&str, &str), Vec<(&Observation, &str)>> = BTreeMap::new();

    for o in &snapshot.observations {
        match &o.facts {
            Facts::Key { algorithm, bits, fingerprint, binding, set } => {
                if *binding == Binding::Revoked {
                    continue;
                }
                // `IGNORE` marks negotiation signals, which are never keys.
                let Some(class) = policy.class(algorithm).filter(|c| *c != "IGNORE") else {
                    b.unrecognized(o, binding.is_accepted());
                    continue;
                };
                let rule = refine(class, *bits);
                let ev = [o.id.clone()];
                if binding.is_accepted() {
                    let set_ctx = set.as_deref().unwrap_or(&o.context);
                    b.add(o, set_ctx, rule, Some(algorithm), fingerprint, false, &ev);
                    if set.is_some() && b.critical(rule) {
                        b.add(o, set_ctx, "WEAK_TRUST_SET", None, set_ctx, false, &ev);
                    }
                } else if !bound.contains(&(o.target.as_str(), fingerprint.as_str())) {
                    b.add(o, "unbound", rule, Some(algorithm), fingerprint, true, &ev);
                }
            }
            Facts::Offer { offered, .. } if o.role == Role::SshClientKex => client_kex(&mut b, o, offered),
            Facts::Offer { axis, selected, offered, outcome, .. } => {
                if !outcome.is_accepted() {
                    let hybrid_timeout = *axis == Axis::Kex
                        && *outcome == crate::evidence::Outcome::Indeterminate
                        && offered.len() == 1
                        && policy.class(&offered[0]).is_some_and(|c| policy.rules.get(c).is_some_and(|r| r.pq));
                    if hybrid_timeout {
                        b.add(o, &o.context, "HYBRID_PATH_INDETERMINATE", Some(&offered[0]), &offered[0], false, std::slice::from_ref(&o.id));
                    }
                    continue;
                }
                let Some(alg) = selected else { continue };
                let Some(class) = policy.class(alg) else {
                    b.unrecognized(o, true);
                    continue;
                };
                if class == "IGNORE" {
                    continue;
                }
                match axis {
                    Axis::Kex if policy.rules.contains_key(class) => kex.entry((&o.target, &o.context)).or_default().push((o, class)),
                    Axis::Kex => b.unrecognized(o, true),
                    Axis::Version => b.add(o, &o.context, class, Some(alg), alg, false, std::slice::from_ref(&o.id)),
                    Axis::SignatureAlgorithm => {
                        let rule = refine(class, None);
                        b.add(o, &o.context, rule, Some(alg), alg, false, std::slice::from_ref(&o.id));
                        if b.critical(rule) {
                            b.add(o, &o.context, "WEAK_TRUST_SET", None, &o.context, false, std::slice::from_ref(&o.id));
                        }
                    }
                }
            }
            Facts::Software { .. } => {}
        }
    }

    for entries in kex.values() {
        let mlkem = entries
            .iter()
            .any(|(_, c)| policy.rules[*c].pq && !c.starts_with("KEX_SNTRUP"));
        // ML-KEM this profile actually accepts, not merely any advertised one.
        let approved = |c: &str| {
            let r = &policy.rules[c];
            r.pq && !c.starts_with("KEX_SNTRUP") && r.profiles[&profile].1 == Verdict::Pass
        };
        let is_preferred = |o: &Observation| matches!(&o.facts, Facts::Offer { row, .. } if row == "preferred");
        // A P-384 fallback is only a fallback if the preferred handshake itself
        // got approved ML-KEM; a probe that merely offered it proves nothing.
        let p384_fallback = entries.iter().any(|(_, c)| approved(c))
            && (!entries.iter().any(|(o, _)| is_preferred(o))
                || entries.iter().any(|(o, c)| is_preferred(o) && approved(c)));
        let mut weak = vec![];
        let mut pq = None;
        for (o, class) in entries {
            let rule = if *class == "KEX_SNTRUP761X25519" && !mlkem {
                "KEX_SNTRUP761X25519_MLKEM_UNAVAILABLE"
            } else if *class == "KEX_P384" && p384_fallback && o.role == Role::TlsKex {
                "KEX_P384_FALLBACK"
            } else {
                class
            };
            let alg = match &o.facts {
                Facts::Offer { selected: Some(s), .. } => s.as_str(),
                _ => unreachable!("kex entries are offers with a selection"),
            };
            b.add(o, &o.context, rule, Some(alg), alg, false, std::slice::from_ref(&o.id));
            let r = &policy.rules[rule];
            if r.profiles[&profile].0 == Some(Tier::P0) {
                weak.push(o.id.clone());
            }
            if r.pq {
                pq = Some(*o);
            }
        }
        if let Some(o) = pq
            && !weak.is_empty()
        {
            b.add(o, &o.context, "PQ_SILENT_FALLBACK", None, "fallback", false, &weak);
        }
    }

    let mut findings: Vec<Finding> = b
        .findings
        .into_values()
        .map(|mut f| {
            f.evidence.sort();
            f.evidence.dedup();
            f.contexts.sort();
            f.contexts.dedup();
            f.contexts.retain(|c| *c != f.context);
            f
        })
        .collect();
    findings.sort_by(|a, b| {
        (sev_rank(a.severity), a.priority, &a.key).cmp(&(sev_rank(b.severity), b.priority, &b.key))
    });
    let mut coverage = b.coverage;
    coverage.sort_by(|a, b| a.id.cmp(&b.id));
    coverage.dedup_by(|a, b| a.id == b.id);
    Assessment {
        profile,
        policy_hash: policy.hash.clone(),
        evidence_hash: snapshot.evidence_hash.clone(),
        findings,
        coverage,
    }
}

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug)]
#[serde(rename_all = "lowercase")]
pub enum Action {
    Accept,
    Mitigate,
    Planned,
    Applied,
    Revoke,
}

impl Action {
    pub fn as_str(self) -> &'static str {
        match self {
            Action::Accept => "accept",
            Action::Mitigate => "mitigate",
            Action::Planned => "planned",
            Action::Applied => "applied",
            Action::Revoke => "revoke",
        }
    }
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Debug)]
#[serde(deny_unknown_fields)]
pub struct Decision {
    pub id: String,
    pub snapshot_id: i64,
    pub policy_hash: H,
    pub profile: Profile,
    pub target: String,
    pub finding_key: H,
    pub revision: i64,
    pub action: Action,
    pub actor: String,
    pub effective_at: i64,
    pub expires_at: Option<i64>,
    pub isolation_note: String,
    pub rationale: String,
}

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug)]
#[serde(rename_all = "lowercase")]
pub enum GateStatus {
    Pass,
    Fail,
    Partial,
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Debug)]
#[serde(deny_unknown_fields)]
pub struct Gate {
    pub status: GateStatus,
    pub as_of: i64,
    pub open: Vec<H>,
    pub accepted: Vec<H>,
    pub expired: Vec<H>,
    /// Failing findings that depend on others; blocking only when strict.
    pub external: Vec<H>,
    pub strict: bool,
}

/// Apply operator decisions at `as_of`. Expiry is exclusive: at
/// `as_of == expires_at` the finding reopens. Severity and verdict are
/// untouched; only the gate changes. Unless `strict`, failing findings whose
/// fix depends on others are listed in `external` and do not fail the gate.
pub fn disposition(a: &Assessment, decisions: &[Decision], as_of: i64, strict: bool) -> Gate {
    let mut latest: BTreeMap<(&str, &str), &Decision> = BTreeMap::new();
    for d in decisions {
        if d.policy_hash != a.policy_hash || d.profile != a.profile || d.effective_at > as_of {
            continue;
        }
        let slot = latest.entry((&d.target, &d.finding_key)).or_insert(d);
        if d.revision > slot.revision {
            *slot = d;
        }
    }
    let (mut open, mut accepted, mut expired, mut external) = (vec![], vec![], vec![], vec![]);
    for f in &a.findings {
        if !blocks(f.verdict, a.profile) {
            continue;
        }
        match latest.get(&(f.target.as_str(), f.key.as_str())) {
            Some(d) if matches!(d.action, Action::Accept | Action::Mitigate) => {
                if d.expires_at.is_some_and(|e| as_of < e) {
                    accepted.push(f.key.clone());
                } else {
                    expired.push(f.key.clone());
                }
            }
            _ if !strict && f.role.depends_on_others() => external.push(f.key.clone()),
            _ => open.push(f.key.clone()),
        }
    }
    let status = if a.partial() {
        GateStatus::Partial
    } else if open.is_empty() && expired.is_empty() {
        GateStatus::Pass
    } else {
        GateStatus::Fail
    };
    Gate { status, as_of, open, accepted, expired, external, strict }
}

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug)]
#[serde(rename_all = "lowercase")]
pub enum Change {
    Introduced,
    Worsened,
    Improved,
    Unchanged,
    Resolved,
    Unobserved,
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Debug)]
#[serde(deny_unknown_fields)]
pub struct DiffEntry {
    pub key: H,
    pub change: Change,
    pub before: Option<Finding>,
    pub after: Option<Finding>,
}

/// The targets and contexts an assessment's evidence covers completely.
struct Covered<'a>(BTreeSet<(&'a str, &'a str)>);

impl<'a> Covered<'a> {
    fn by(a: &'a Assessment) -> Covered<'a> {
        // Any unfinished check, required or not (a corrupt `.pub` file parses
        // as optional), leaves open what is there.
        let gaps: BTreeSet<(&str, &str)> =
            a.coverage.iter().filter(|c| !c.complete).map(|c| (c.target.as_str(), c.context.as_str())).collect();
        let covered = a
            .coverage
            .iter()
            .filter(|c| c.complete && matches!(c.check, Check::FileRead | Check::EndpointProbe | Check::RootRead | Check::Scope))
            .map(|c| (c.target.as_str(), c.context.as_str()))
            .filter(|k| !gaps.contains(k));
        Covered(covered.collect())
    }

    /// Whether the finding would have been seen wherever it was before.
    fn all_of(&self, f: &Finding) -> bool {
        std::iter::once(&f.context).chain(&f.contexts).all(|c| self.0.contains(&(f.target.as_str(), c.as_str())))
    }
}

/// Whether `a` rests on a complete reading of every context of `f`, a finding
/// of an earlier assessment, so that `f` being absent means it is gone.
pub fn covers(a: &Assessment, f: &Finding) -> bool {
    Covered::by(a).all_of(f)
}

/// Compare two assessments made under the same policy and profile. A
/// finding is `resolved` only when the later snapshot has complete coverage
/// of its (every) context; otherwise it is `unobserved`.
pub fn diff(from: &Assessment, to: &Assessment) -> Vec<DiffEntry> {
    let covered = Covered::by(to);
    let before: BTreeMap<&str, &Finding> = from.findings.iter().map(|f| (f.key.as_str(), f)).collect();
    let after: BTreeMap<&str, &Finding> = to.findings.iter().map(|f| (f.key.as_str(), f)).collect();
    let keys: BTreeSet<&str> = before.keys().chain(after.keys()).copied().collect();
    let badness = |f: &Finding| (!blocks(f.verdict, to.profile), sev_rank(f.severity));
    keys.into_iter()
        .map(|k| {
            let (b, a) = (before.get(k).copied(), after.get(k).copied());
            let change = match (b, a) {
                (None, Some(_)) => Change::Introduced,
                (Some(b), None) if covered.all_of(b) => Change::Resolved,
                (Some(_), None) => Change::Unobserved,
                (Some(b), Some(a)) if badness(a) < badness(b) => Change::Worsened,
                (Some(b), Some(a)) if badness(a) > badness(b) => Change::Improved,
                _ => Change::Unchanged,
            };
            DiffEntry { key: k.to_string(), change, before: b.cloned(), after: a.cloned() }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::evidence::{Evidence, Outcome, context};

    fn key(ev: &mut Evidence, alg: &str, fp: &str, binding: Binding, set: Option<&str>) {
        let ctx = context("file", &["/home/u/.ssh/authorized_keys"]);
        ev.observe(
            "t",
            &ctx,
            "/home/u/.ssh/authorized_keys",
            Role::SshUserAuth,
            Facts::Key {
                algorithm: alg.into(),
                bits: if alg.contains("rsa") { Some(4096) } else { None },
                fingerprint: fp.into(),
                binding,
                set: set.map(str::to_string),
            },
        );
    }

    fn kex(ev: &mut Evidence, ctx: &H, alg: &str) {
        ev.observe(
            "t",
            ctx,
            "192.0.2.1:22",
            Role::SshKex,
            Facts::Offer {
                row: "ssh-kexinit".into(),
                axis: Axis::Kex,
                offered: vec![],
                selected: Some(alg.into()),
                outcome: Outcome::Advertised,
            },
        );
    }

    fn snap(ev: Evidence) -> Snapshot {
        Snapshot::seal("s".into(), "p".into(), vec![], ev)
    }

    fn rules(a: &Assessment) -> Vec<(&str, Option<Tier>, Verdict)> {
        a.findings.iter().map(|f| (f.rule.as_str(), f.severity, f.verdict)).collect()
    }

    #[test]
    fn weakest_anchor_flags_whole_set() {
        let p = Policy::embedded();
        let mut ev = Evidence::default();
        key(&mut ev, "ssh-key:ssh-mldsa44-ed25519", "aa", Binding::Accepted, Some("set1"));
        key(&mut ev, "ssh-key:ssh-rsa", "bb", Binding::Accepted, Some("set1"));
        key(&mut ev, "ssh-key:ssh-ed25519", "cc", Binding::Accepted, Some("set1"));
        let a = evaluate(&snap(ev), p, Profile::ImmediateHybrid);
        let r = rules(&a);
        assert!(r.contains(&("WEAK_TRUST_SET", Some(Tier::P0), Verdict::Fail)));
        assert!(r.contains(&("AUTH_ED25519", Some(Tier::P0), Verdict::Fail)));
        assert!(r.contains(&("AUTH_RSA_3072", Some(Tier::P2), Verdict::Stopgap)));
        assert_eq!(a.findings[0].severity, Some(Tier::P0));
        assert_eq!(disposition(&a, &[], 0, false).status, GateStatus::Fail);
    }

    #[test]
    fn strong_set_passes() {
        let p = Policy::embedded();
        let mut ev = Evidence::default();
        key(&mut ev, "ssh-key:ssh-mldsa44-ed25519", "aa", Binding::Accepted, Some("set1"));
        let a = evaluate(&snap(ev), p, Profile::ImmediateHybrid);
        assert_eq!(rules(&a), vec![("AUTH_MLDSA44_ED25519", Some(Tier::P3), Verdict::Pass)]);
        assert_eq!(disposition(&a, &[], 0, false).status, GateStatus::Pass);
        let strict = evaluate(&snap({
            let mut ev = Evidence::default();
            key(&mut ev, "ssh-key:ssh-mldsa44-ed25519", "aa", Binding::Accepted, Some("set1"));
            ev
        }), p, Profile::Cnsa20Strict);
        assert_eq!(rules(&strict), vec![("AUTH_MLDSA44_ED25519", None, Verdict::Fail)]);
    }

    #[test]
    fn unbound_key_is_conditional_and_deduplicated() {
        let p = Policy::embedded();
        let mut ev = Evidence::default();
        key(&mut ev, "ssh-key:ssh-ed25519", "cc", Binding::Unbound, None);
        let ctx = context("file", &["/home/u/.ssh/id_ed25519"]);
        ev.observe("t", &ctx, "/home/u/.ssh/id_ed25519", Role::SshUserAuth, Facts::Key {
            algorithm: "ssh-key:ssh-ed25519".into(), bits: None, fingerprint: "cc".into(),
            binding: Binding::Unbound, set: None,
        });
        let a = evaluate(&snap(ev), p, Profile::ImmediateHybrid);
        assert_eq!(a.findings.len(), 1);
        let f = &a.findings[0];
        assert_eq!((f.severity, f.conditional_severity, f.verdict), (Some(Tier::P3), Some(Tier::P0), Verdict::Unknown));
        assert_eq!(f.evidence.len(), 2);
        assert_eq!(disposition(&a, &[], 0, false).status, GateStatus::Pass);
    }

    #[test]
    fn fallback_and_sntrup() {
        let p = Policy::embedded();
        let ctx = context("ep", &["a"]);
        let mut ev = Evidence::default();
        kex(&mut ev, &ctx, "ssh-kex:mlkem768x25519-sha256");
        kex(&mut ev, &ctx, "ssh-kex:sntrup761x25519-sha512");
        kex(&mut ev, &ctx, "ssh-kex:curve25519-sha256");
        kex(&mut ev, &ctx, "ssh-kex:kex-strict-s-v00@openssh.com");
        let a = evaluate(&snap(ev), p, Profile::ImmediateHybrid);
        let r = rules(&a);
        assert!(r.contains(&("PQ_SILENT_FALLBACK", Some(Tier::P1), Verdict::Fail)));
        assert!(r.contains(&("KEX_X25519", Some(Tier::P0), Verdict::Fail)));
        assert!(r.contains(&("KEX_SNTRUP761X25519", None, Verdict::Fail)));
        assert_eq!(r.len(), 4);

        let mut ev = Evidence::default();
        kex(&mut ev, &ctx, "ssh-kex:sntrup761x25519-sha512");
        let a = evaluate(&snap(ev), p, Profile::ImmediateHybrid);
        assert_eq!(rules(&a), vec![("KEX_SNTRUP761X25519_MLKEM_UNAVAILABLE", Some(Tier::P3), Verdict::Transitional)]);
        assert_eq!(disposition(&a, &[], 0, false).status, GateStatus::Pass);
        assert_eq!(disposition(&evaluate(&a_snapshot_cnsa(), p, Profile::Cnsa20Strict), &[], 0, false).status, GateStatus::Fail);
    }

    fn a_snapshot_cnsa() -> Snapshot {
        let mut ev = Evidence::default();
        kex(&mut ev, &context("ep", &["a"]), "ssh-kex:mlkem768x25519-sha256");
        snap(ev)
    }

    #[test]
    fn unknown_algorithm_makes_assessment_partial() {
        let p = Policy::embedded();
        let mut ev = Evidence::default();
        key(&mut ev, &p.recognize("ssh-key", "ssh-future-alg"), "aa", Binding::Accepted, Some("s"));
        let a = evaluate(&snap(ev), p, Profile::ImmediateHybrid);
        assert!(a.findings.is_empty());
        assert_eq!(disposition(&a, &[], 0, false).status, GateStatus::Partial);
    }

    #[test]
    fn unknown_ssh_client_kex_makes_assessment_partial() {
        let p = Policy::embedded();
        let ctx = context("ssh-G", &["/home/u/.ssh/config"]);
        let mut ev = Evidence::default();
        ev.observe("t", &ctx, "/home/u/.ssh/config", Role::SshClientKex, Facts::Offer {
            row: "ssh-G".into(),
            axis: Axis::Kex,
            offered: vec![p.recognize("ssh-kex", "kex-future-v9@example.com")],
            selected: None,
            outcome: Outcome::Configured,
        });
        let a = evaluate(&snap(ev), p, Profile::ImmediateHybrid);
        assert!(a.findings.is_empty());
        assert_eq!(disposition(&a, &[], 0, false).status, GateStatus::Partial);
    }

    #[test]
    fn external_trust_blocks_only_when_strict() {
        let p = Policy::embedded();
        let mut ev = Evidence::default();
        let ctx = context("file", &["/etc/ssl/cert.pem"]);
        ev.observe("t", &ctx, "/etc/ssl/cert.pem#1", Role::X509Anchor, Facts::Key {
            algorithm: "x509-ec:1.2.840.10045.3.1.7".into(), bits: None, fingerprint: "r".into(),
            binding: Binding::Accepted, set: Some("store".into()),
        });
        let a = evaluate(&snap(ev), p, Profile::ImmediateHybrid);
        let g = disposition(&a, &[], 0, false);
        assert_eq!((g.status, g.open.len(), g.external.len()), (GateStatus::Pass, 0, 2));
        assert_eq!(disposition(&a, &[], 0, true).status, GateStatus::Fail);
        // Technical severity is unchanged.
        assert!(a.findings.iter().all(|f| f.severity == Some(Tier::P0)));
    }

    #[test]
    fn decisions_expire_exclusively() {
        let p = Policy::embedded();
        let mut ev = Evidence::default();
        key(&mut ev, "ssh-key:ssh-rsa", "bb", Binding::Accepted, Some("s"));
        if let Facts::Key { bits, .. } = &mut ev.observations[0].facts {
            *bits = Some(2048);
        }
        let a = evaluate(&snap(ev), p, Profile::ImmediateHybrid);
        assert_eq!(a.findings[0].verdict, Verdict::LegacyException);
        let d = Decision {
            id: "d1".into(), snapshot_id: 1, policy_hash: a.policy_hash.clone(), profile: a.profile,
            target: "t".into(), finding_key: a.findings[0].key.clone(), revision: 1, action: Action::Accept,
            actor: "ops".into(), effective_at: 100, expires_at: Some(200), isolation_note: "vlan".into(),
            rationale: "migration".into(),
        };
        assert_eq!(disposition(&a, std::slice::from_ref(&d), 99, false).status, GateStatus::Fail);
        assert_eq!(disposition(&a, std::slice::from_ref(&d), 199, false).status, GateStatus::Pass);
        let g = disposition(&a, std::slice::from_ref(&d), 200, false);
        assert_eq!((g.status, g.expired.len()), (GateStatus::Fail, 1));
        let revoke = Decision { revision: 2, action: Action::Revoke, expires_at: None, effective_at: 150, ..d.clone() };
        assert_eq!(disposition(&a, &[d, revoke], 160, false).status, GateStatus::Fail);
    }

    #[test]
    fn evaluation_is_order_independent() {
        let p = Policy::embedded();
        let build = |rev: bool| {
            let mut ev = Evidence::default();
            let mut algs = ["ssh-key:ssh-ed25519", "ssh-key:ssh-rsa", "ssh-key:ecdsa-sha2-nistp384"];
            if rev {
                algs.reverse();
            }
            for a in algs {
                key(&mut ev, a, &a.len().to_string(), Binding::Accepted, Some("s"));
            }
            crate::canonical(&evaluate(&snap(ev), p, Profile::ImmediateHybrid))
        };
        assert_eq!(build(false), build(true));
    }

    #[test]
    fn diff_distinguishes_resolved_from_unobserved() {
        let p = Policy::embedded();
        let mut ev = Evidence::default();
        key(&mut ev, "ssh-key:ssh-ed25519", "cc", Binding::Accepted, Some("s"));
        let before = evaluate(&snap(ev), p, Profile::ImmediateHybrid);
        let empty = evaluate(&snap(Evidence::default()), p, Profile::ImmediateHybrid);
        assert!(diff(&before, &empty).iter().all(|d| d.change == Change::Unobserved));
        let mut ev = Evidence::default();
        let ctx = context("file", &["/home/u/.ssh/authorized_keys"]);
        ev.cover("t", &ctx, "/home/u/.ssh/authorized_keys", Check::FileRead, true, true, Reason::Ok);
        let read = evaluate(&snap(ev), p, Profile::ImmediateHybrid);
        assert!(diff(&before, &read).iter().all(|d| d.change == Change::Resolved));
        assert!(diff(&empty, &before).iter().all(|d| d.change == Change::Introduced));
    }

    #[test]
    fn corrupt_public_key_beside_a_complete_read_is_unobserved() {
        let p = Policy::embedded();
        let mut ev = Evidence::default();
        key(&mut ev, "ssh-key:ssh-ed25519", "cc", Binding::Accepted, Some("s"));
        let before = evaluate(&snap(ev), p, Profile::ImmediateHybrid);
        // The file read still completes, but the key itself no longer parses.
        let ctx = context("file", &["/home/u/.ssh/authorized_keys"]);
        let mut ev = Evidence::default();
        ev.cover("t", &ctx, "/home/u/.ssh/authorized_keys.pub", Check::FileRead, true, true, Reason::Ok);
        ev.cover("t", &ctx, "/home/u/.ssh/authorized_keys.pub", Check::ArtifactParse, false, false, Reason::ParseError);
        let after = evaluate(&snap(ev), p, Profile::ImmediateHybrid);
        assert!(!after.partial());
        assert!(diff(&before, &after).iter().all(|d| d.change == Change::Unobserved));
        // Single-context findings keep their original wire form.
        let wire = serde_json::to_string(&before.findings[0]).unwrap();
        assert!(!wire.contains("contexts"), "{wire}");
        assert_eq!(serde_json::from_str::<Finding>(&wire).unwrap(), before.findings[0]);
    }

    #[test]
    fn merged_finding_resolves_only_when_every_context_is_covered() {
        let p = Policy::embedded();
        let one = context("file", &["/etc/pki/a.pem"]);
        let two = context("file", &["/etc/pki/b.pem"]);
        let mut ev = Evidence::default();
        for (ctx, path) in [(&one, "/etc/pki/a.pem#1"), (&two, "/etc/pki/b.pem#1")] {
            ev.observe("t", ctx, path, Role::SshUserAuth, Facts::Key {
                algorithm: "ssh-key:ssh-rsa".into(),
                bits: Some(4096),
                fingerprint: "aa".into(),
                binding: Binding::Accepted,
                set: Some("set1".into()),
            });
        }
        let before = evaluate(&snap(ev), p, Profile::ImmediateHybrid);
        assert_eq!(before.findings.len(), 1);
        let f = &before.findings[0];
        let mut got = f.contexts.clone();
        got.push(f.context.clone());
        got.sort();
        let mut want = vec![one.clone(), two.clone()];
        want.sort();
        assert_eq!(got, want);

        let scan = |contexts: &[H]| {
            let mut ev = Evidence::default();
            for ctx in contexts {
                ev.cover("t", ctx, "/etc/pki/x.pem", Check::FileRead, true, true, Reason::Ok);
            }
            evaluate(&snap(ev), p, Profile::ImmediateHybrid)
        };
        let changes = |after: &Assessment| diff(&before, after).into_iter().map(|d| d.change).collect::<Vec<_>>();
        assert_eq!(changes(&scan(std::slice::from_ref(&f.context))), vec![Change::Unobserved]);
        assert_eq!(changes(&scan(&[one, two])), vec![Change::Resolved]);
    }

    #[test]
    fn p384_tls_fallback_permitted_only_with_mlkem() {
        let p = Policy::embedded();
        let tls = |groups: &[&str]| {
            let mut ev = Evidence::default();
            let ctx = context("tls", &["example.org:443"]);
            for g in groups {
                ev.observe("t", &ctx, "192.0.2.1:443", Role::TlsKex, Facts::Offer {
                    row: "tls".into(),
                    axis: Axis::Kex,
                    offered: vec![],
                    selected: Some((*g).into()),
                    outcome: Outcome::Accepted,
                });
            }
            snap(ev)
        };
        // X25519MLKEM768 + P-384 fallback: passes IMMEDIATE_HYBRID, fails CNSA_2_0_STRICT.
        let hybrid_p384 = tls(&["tls-group:4588", "tls-group:24"]);
        let a_imm = evaluate(&hybrid_p384, p, Profile::ImmediateHybrid);
        assert!(a_imm.findings.iter().any(|f| f.rule == "KEX_P384_FALLBACK" && f.verdict == Verdict::Stopgap));
        assert_eq!(disposition(&a_imm, &[], 0, false).status, GateStatus::Pass);
        let a_strict = evaluate(&hybrid_p384, p, Profile::Cnsa20Strict);
        assert_eq!(disposition(&a_strict, &[], 0, false).status, GateStatus::Fail);

        // P-384 alone (no ML-KEM): still fails IMMEDIATE_HYBRID.
        let p384_only = tls(&["tls-group:24"]);
        let a_only = evaluate(&p384_only, p, Profile::ImmediateHybrid);
        assert!(a_only.findings.iter().any(|f| f.rule == "KEX_P384" && f.verdict == Verdict::Fail));
        assert_eq!(disposition(&a_only, &[], 0, false).status, GateStatus::Fail);

        // X25519MLKEM768 + X25519 + P-384: still fails due to 256-bit ECC fallback.
        let with_x25519 = tls(&["tls-group:4588", "tls-group:29", "tls-group:24"]);
        let a_bad = evaluate(&with_x25519, p, Profile::ImmediateHybrid);
        assert!(a_bad.findings.iter().any(|f| f.rule == "PQ_SILENT_FALLBACK"));
        assert_eq!(disposition(&a_bad, &[], 0, false).status, GateStatus::Fail);
    }

    fn tls_row(ev: &mut Evidence, ctx: &H, row: &str, group: &str) {
        ev.observe("t", ctx, "192.0.2.1:443", Role::TlsKex, Facts::Offer {
            row: row.into(),
            axis: Axis::Kex,
            offered: vec![],
            selected: Some(group.into()),
            outcome: Outcome::Accepted,
        });
    }

    #[test]
    fn preferred_classical_p384_is_not_a_fallback_because_a_probe_took_mlkem() {
        let p = Policy::embedded();
        let ctx = context("tls", &["example.org:443"]);
        let mut ev = Evidence::default();
        tls_row(&mut ev, &ctx, "preferred", "tls-group:24");
        tls_row(&mut ev, &ctx, "probe-x25519mlkem768", "tls-group:4588");
        let a = evaluate(&snap(ev), p, Profile::ImmediateHybrid);
        assert!(a.findings.iter().any(|f| f.rule == "KEX_P384" && f.verdict == Verdict::Fail));
        assert!(!a.findings.iter().any(|f| f.rule == "KEX_P384_FALLBACK"));
        assert_eq!(disposition(&a, &[], 0, false).status, GateStatus::Fail);
    }

    #[test]
    fn disallowed_mlkem_does_not_license_a_p384_fallback() {
        let p = Policy::embedded();
        let ctx = context("tls", &["example.org:443"]);
        let mut ev = Evidence::default();
        tls_row(&mut ev, &ctx, "tls", "tls-group:512");
        tls_row(&mut ev, &ctx, "tls", "tls-group:24");
        let a = evaluate(&snap(ev), p, Profile::ImmediateHybrid);
        assert!(a.findings.iter().any(|f| f.rule == "KEX_MLKEM512" && f.verdict == Verdict::Fail));
        assert!(a.findings.iter().any(|f| f.rule == "KEX_P384" && f.verdict == Verdict::Fail));
        assert!(!a.findings.iter().any(|f| f.rule == "KEX_P384_FALLBACK"));
    }

    #[test]
    fn preferred_mlkem_makes_p384_a_stopgap_fallback() {
        let p = Policy::embedded();
        let ctx = context("tls", &["example.org:443"]);
        let mut ev = Evidence::default();
        tls_row(&mut ev, &ctx, "preferred", "tls-group:4588");
        tls_row(&mut ev, &ctx, "probe-p384", "tls-group:24");
        let a = evaluate(&snap(ev), p, Profile::ImmediateHybrid);
        let f = a.findings.iter().find(|f| f.rule == "KEX_P384_FALLBACK").expect("P-384 fallback relief");
        assert_eq!(f.verdict, Verdict::Stopgap);
        assert_eq!(disposition(&a, &[], 0, false).status, GateStatus::Pass);
    }

    #[test]
    fn ssh_mldsa87_p384_experimental_and_rfc10073_composite_x509() {
        let p = Policy::embedded();
        let eval_key = |alg: &str, profile: Profile| {
            let mut ev = Evidence::default();
            key(&mut ev, alg, "fp1", Binding::Accepted, None);
            evaluate(&snap(ev), p, profile).findings[0].clone()
        };
        // ssh-mldsa87-p384 passes both IMMEDIATE_HYBRID and STOPGAP_NO_256_ECC.
        assert_eq!(eval_key("ssh-key:ssh-mldsa87-p384", Profile::ImmediateHybrid).verdict, Verdict::Pass);
        assert_eq!(eval_key("ssh-key:ssh-mldsa87-p384", Profile::StopgapNo256Ecc).verdict, Verdict::Pass);
        assert_eq!(eval_key("ssh-key:ssh-mldsa87-p384", Profile::Cnsa20Strict).verdict, Verdict::Transitional);

        // OpenSSH 10.4/10.5 experimental format fails cleanly instead of UNKNOWN.
        let exp = eval_key("ssh-key:ssh-mldsa44-ed25519@openssh.com", Profile::ImmediateHybrid);
        assert_eq!(exp.rule, "AUTH_MLDSA_EXPERIMENTAL");
        assert_eq!(exp.verdict, Verdict::Fail);

        // RFC 10073 composite ML-DSA X.509 OIDs.
        assert_eq!(eval_key("x509-spki:1.3.6.1.5.5.7.6.40", Profile::ImmediateHybrid).verdict, Verdict::Pass);
        assert_eq!(eval_key("x509-spki:1.3.6.1.5.5.7.6.40", Profile::StopgapNo256Ecc).verdict, Verdict::Fail);
        assert_eq!(eval_key("x509-spki:1.3.6.1.5.5.7.6.49", Profile::ImmediateHybrid).verdict, Verdict::Pass);
        assert_eq!(eval_key("x509-spki:1.3.6.1.5.5.7.6.49", Profile::StopgapNo256Ecc).verdict, Verdict::Pass);
    }
}
