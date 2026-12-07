use pqc_core::bundle::{
    BundleCoverage, BundleListener, BundleObservation, CollectBundle, MaterializedBundle, validate_and_materialize_bundle,
};
use pqc_core::evidence::{
    ArchKind, Axis, Binding, Check, Evidence, Facts, HostFacts, InitSystem, ObservationSource, OsKind, Outcome, Reason, Role,
    Snapshot, context,
};
use pqc_core::fleet::{
    DiffVantage, ExpectResolvedOutcome, FleetHost, HostDiffResult, HostMode, Vantage, evaluate_expect_resolved, host_diff,
};
use pqc_core::policy::{Action, Change, Policy, evaluate};
use pqc_core::scope::{Endpoint, Inventory, LIMITS, Mode, Plan, Target, Transport, probe_target_id};
use pqc_core::store::{DecisionInput, Store, StoreError};
use pqc_core::{H, Profile, Verdict, canonical, hash, sha256_hex};
use std::path::PathBuf;

const P: Profile = Profile::ImmediateHybrid;
const WEEK: i64 = 7 * 86400;
const WEAK: &str = "ssh-kex:curve25519-sha256";
const GOOD: &str = "ssh-kex:mlkem768x25519-sha256";

/// A scratch directory, removed on drop.
struct Dir(PathBuf);

impl Dir {
    fn new(name: &str) -> Dir {
        let dir = std::env::temp_dir().join(format!("pqc-life-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Dir(dir)
    }
    /// A store whose roster is `hosts`.
    fn store(&self, hosts: &[&str]) -> Store {
        let mut s = Store::open(&self.0.join("pqc.db")).unwrap();
        for h in hosts {
            s.upsert_fleet_host(&FleetHost {
                id: h.to_string(), ssh_target: None, mode: HostMode::Import,
                probe_endpoints: vec![], default_sudo: false, remote_bin: None, active: true, added_at: 100,
            }).unwrap();
        }
        s
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn facts(hostname: &str) -> HostFacts {
    HostFacts {
        hostname: hostname.into(),
        os: OsKind::Linux,
        arch: ArchKind::X86_64,
        is_root: true,
        init_system: InitSystem::Systemd,
        crypto_policies: false,
        home_dir: Some("/root".into()),
    }
}

/// `hostname`'s effective sshd configuration, read completely.
fn kex_bundle(hostname: &str, captured_at: i64, kex_alg: &str) -> CollectBundle {
    CollectBundle {
        bundle_v: 1,
        collector_version: env!("CARGO_PKG_VERSION").into(),
        captured_at,
        host_facts: facts(hostname),
        listeners: vec![],
        service_bindings: vec![],
        observations: vec![BundleObservation {
            listener_index: None,
            context_kind: "sshd-t".into(),
            context_parts: vec!["sshd://effective-config".into()],
            locator: "sshd://effective-config".into(),
            role: Role::SshKex,
            source: ObservationSource::OpensshServer,
            key_material: None,
            facts: Facts::Offer {
                row: "sshd-t".into(),
                axis: Axis::Kex,
                offered: vec![kex_alg.into()],
                selected: Some(kex_alg.into()),
                outcome: Outcome::Configured,
            },
        }],
        coverage: vec![BundleCoverage {
            listener_index: None,
            context_kind: "sshd-t".into(),
            context_parts: vec!["sshd://effective-config".into()],
            locator: "sshd://effective-config".into(),
            check: Check::FileRead,
            required: true,
            complete: true,
            reason: Reason::Ok,
        }],
        notes: vec![],
    }
}

fn ssh_kex_bundle(hostname: &str, captured_at: i64, kex_alg: &str) -> Vec<u8> {
    canonical(&kex_bundle(hostname, captured_at, kex_alg))
}

fn read(host: &str, b: &CollectBundle) -> MaterializedBundle {
    validate_and_materialize_bundle(&canonical(b), host, b.captured_at + 10, Policy::embedded()).unwrap()
}

fn import(s: &mut Store, host: &str, b: &CollectBundle) -> i64 {
    let m = read(host, b);
    let a = evaluate(&m.snapshot, Policy::embedded(), P);
    let req = format!("import-{host}-{}", m.digest);
    s.commit_host_snapshot(
        host, Vantage::Local, Some(&m.digest), &m.host_facts, &req, &m.digest, m.captured_at, &m.inventory, &m.plan,
        &m.snapshot, &a,
    )
    .unwrap()
}

fn key_of(host: &str, b: &CollectBundle) -> H {
    evaluate(&read(host, b).snapshot, Policy::embedded(), P).findings[0].key.clone()
}

/// Whether `b`, not yet imported, shows that `key` was fixed.
fn verify(s: &Store, host: &str, b: &CollectBundle, key: &H) -> ExpectResolvedOutcome {
    let at = b.captured_at;
    evaluate_expect_resolved(s, host, Vantage::Local, &read(host, b).snapshot, at, key, P, Policy::embedded(), at + 10, WEEK).unwrap()
}

/// What probing `host`'s SSH port found: a key exchange method, or with none
/// that it did not answer.
fn probe(s: &mut Store, host: &str, at: i64, kex: Option<&str>) -> i64 {
    let ip = "192.0.2.1".parse().unwrap();
    let id = probe_target_id(host, Transport::Ssh, "192.0.2.1", 22, None);
    let inv = Inventory {
        v: 1,
        targets: vec![Target {
            id: id.clone(), owner: "ops".into(), modes: vec![Mode::Active], local: None,
            endpoint: Some(Endpoint { transport: Transport::Ssh, host: "192.0.2.1".into(), port: 22, allowed_ips: vec![ip], sni: None }),
        }],
    };
    let plan = Plan {
        targets: vec![id.clone()], local: false, active: true, policy_hash: Policy::embedded().hash.clone(),
        tls_client: "none".into(), limits: LIMITS,
    };
    let ctx = context("ssh-endpoint", &["192.0.2.1:22"]);
    let mut ev = Evidence::default();
    if let Some(kex) = kex {
        ev.observe(&id, &ctx, "192.0.2.1:22", Role::SshKex, Facts::Offer {
            row: "ssh-kexinit".into(), axis: Axis::Kex, offered: vec![], selected: Some(kex.into()), outcome: Outcome::Advertised,
        });
    }
    let reason = if kex.is_some() { Reason::Ok } else { Reason::ConnectFailed };
    ev.cover(&id, &ctx, "192.0.2.1:22", Check::EndpointProbe, true, kex.is_some(), reason);
    let snap = Snapshot::seal(inv.hash(), hash("pqc/plan/v1", &plan), inv.targets.clone(), ev);
    let a = evaluate(&snap, Policy::embedded(), P);
    let req = format!("probe-{host}-{at}");
    s.commit_host_snapshot(host, Vantage::Probe, None, &facts(host), &req, &sha256_hex(b"p"), at, &inv, &plan, &snap, &a).unwrap()
}

fn diff(s: &Store, host: &str, v: DiffVantage) -> HostDiffResult {
    host_diff(s, host, v, None, None, P, Policy::embedded()).unwrap()
}

/// (vantage, change, algorithm) of each entry.
fn changes(d: &HostDiffResult) -> Vec<(Vantage, Change, String)> {
    let mut out: Vec<_> = d
        .entries
        .iter()
        .map(|e| {
            let f = e.entry.after.as_ref().or(e.entry.before.as_ref()).unwrap();
            (e.vantage, e.entry.change, f.algorithm.clone().unwrap_or_default())
        })
        .collect();
    out.sort_by(|a, b| (a.0, &a.2).cmp(&(b.0, &b.2)));
    out
}

#[test]
fn expect_resolved_rejects_older_clean_bundle_and_accepts_newer_fix() {
    let dir = Dir::new("fix");
    let mut store = dir.store(&["web1"]);
    let policy = Policy::embedded();

    // Baseline at t=1000: weak KEX
    let m1 = validate_and_materialize_bundle(&ssh_kex_bundle("web1", 1000, "ssh-kex:curve25519-sha256"), "web1", 1010, policy).unwrap();
    let a1 = evaluate(&m1.snapshot, policy, Profile::ImmediateHybrid);
    let key = a1.findings[0].key.clone();
    store.commit_host_snapshot("web1", Vantage::Local, Some(&m1.digest), &m1.host_facts, "r1", &m1.digest, 1000, &m1.inventory, &m1.plan, &m1.snapshot, &a1).unwrap();

    // Older clean bundle at t=900 must NOT satisfy --expect-resolved
    let old_clean = validate_and_materialize_bundle(&ssh_kex_bundle("web1", 900, "ssh-kex:mlkem768x25519-sha256"), "web1", 1020, policy).unwrap();
    let res_old = evaluate_expect_resolved(&store, "web1", Vantage::Local, &old_clean.snapshot, 900, &key, Profile::ImmediateHybrid, policy, 1020, 7 * 86400).unwrap();
    assert_eq!(res_old, ExpectResolvedOutcome::StaleEvidence);

    // Newer clean bundle at t=1100 resolves the finding and diffs as resolved
    let m2 = validate_and_materialize_bundle(&ssh_kex_bundle("web1", 1100, "ssh-kex:mlkem768x25519-sha256"), "web1", 1110, policy).unwrap();
    let res_new = evaluate_expect_resolved(&store, "web1", Vantage::Local, &m2.snapshot, 1100, &key, Profile::ImmediateHybrid, policy, 1110, 7 * 86400).unwrap();
    assert_eq!(res_new, ExpectResolvedOutcome::Resolved);
    let a2 = evaluate(&m2.snapshot, policy, Profile::ImmediateHybrid);
    store.commit_host_snapshot("web1", Vantage::Local, Some(&m2.digest), &m2.host_facts, "r2", &m2.digest, 1100, &m2.inventory, &m2.plan, &m2.snapshot, &a2).unwrap();

    let d = host_diff(&store, "web1", DiffVantage::All, None, None, Profile::ImmediateHybrid, policy).unwrap();
    assert!(d.entries.iter().any(|e| e.vantage == Vantage::Local && e.entry.change == Change::Resolved));
}

#[test]
fn decision_on_lab_host_never_waives_prod_host() {
    let dir = Dir::new("waiver");
    let mut store = dir.store(&["lab1", "prod1"]);
    let policy = Policy::embedded();

    let m_lab = validate_and_materialize_bundle(&ssh_kex_bundle("lab1", 1000, "ssh-kex:curve25519-sha256"), "lab1", 1010, policy).unwrap();
    let a_lab = evaluate(&m_lab.snapshot, policy, Profile::ImmediateHybrid);
    let s_lab = store.commit_host_snapshot("lab1", Vantage::Local, Some(&m_lab.digest), &m_lab.host_facts, "rl", &m_lab.digest, 1000, &m_lab.inventory, &m_lab.plan, &m_lab.snapshot, &a_lab).unwrap();

    let m_prod = validate_and_materialize_bundle(&ssh_kex_bundle("prod1", 1000, "ssh-kex:curve25519-sha256"), "prod1", 1010, policy).unwrap();
    let a_prod = evaluate(&m_prod.snapshot, policy, Profile::ImmediateHybrid);
    store.commit_host_snapshot("prod1", Vantage::Local, Some(&m_prod.digest), &m_prod.host_facts, "rp", &m_prod.digest, 1000, &m_prod.inventory, &m_prod.plan, &m_prod.snapshot, &a_prod).unwrap();

    assert_ne!(a_lab.findings[0].key, a_prod.findings[0].key);
    accept(&mut store, "lab1", s_lab, &a_lab.findings[0].key, 9000);

    let decs = store.decisions(Profile::ImmediateHybrid, &policy.hash).unwrap();
    assert_eq!(pqc_core::policy::disposition(&a_lab, &decs, 2000, false).open.len(), 0);
    let prod_gate = pqc_core::policy::disposition(&a_prod, &decs, 2000, false);
    assert_eq!(prod_gate.open.len(), 1);
}

fn accept(s: &mut Store, host: &str, snapshot_id: i64, key: &H, expires_at: i64) {
    s.record_decision(&DecisionInput {
        id: format!("dec-{host}"), snapshot_id, profile: P, target: host.into(), finding_key: key.clone(), expected_revision: 0,
        action: Action::Accept, actor: "ops".into(), effective_at: 1000, expires_at: Some(expires_at),
        isolation_note: "isolated lab".into(), rationale: "lab only".into(),
    }, &Policy::embedded().hash).unwrap();
}

#[test]
fn expect_resolved_needs_evidence_newer_than_everything_already_held() {
    use ExpectResolvedOutcome::*;
    let dir = Dir::new("stale");
    let mut s = dir.store(&["web1"]);
    let weak = kex_bundle("web1", 1000, WEAK);
    let key = key_of("web1", &weak);
    import(&mut s, "web1", &weak);

    // As old as the problem itself.
    assert_eq!(verify(&s, "web1", &kex_bundle("web1", 1000, GOOD), &key), StaleEvidence);
    assert_eq!(verify(&s, "web1", &kex_bundle("web1", 1001, GOOD), &key), Resolved);

    // Once a fix is imported, that same bundle proves nothing new, and nor
    // does one that would not become the latest.
    import(&mut s, "web1", &kex_bundle("web1", 2000, GOOD));
    assert_eq!(verify(&s, "web1", &kex_bundle("web1", 2000, GOOD), &key), StaleEvidence);
    assert_eq!(verify(&s, "web1", &kex_bundle("web1", 1500, GOOD), &key), StaleEvidence);
    // The finding is still known, though the latest snapshot lacks it.
    assert_eq!(verify(&s, "web1", &kex_bundle("web1", 2001, GOOD), &key), Resolved);
    assert_eq!(verify(&s, "web1", &kex_bundle("web1", 2001, WEAK), &key), StillPresent);

    // A probe says nothing about when the host itself was last examined.
    probe(&mut s, "web1", 9000, Some(WEAK));
    assert_eq!(verify(&s, "web1", &kex_bundle("web1", 2001, GOOD), &key), Resolved);

    // Too old now, though newer than the baseline.
    let late = read("web1", &kex_bundle("web1", 2001, GOOD));
    let at = |now| evaluate_expect_resolved(&s, "web1", Vantage::Local, &late.snapshot, 2001, &key, P, Policy::embedded(), now, 60).unwrap();
    assert_eq!(at(2061), Resolved);
    assert_eq!(at(2062), StaleEvidence);
}

#[test]
fn expect_resolved_needs_the_findings_context_to_be_read_completely() {
    use ExpectResolvedOutcome::*;
    let dir = Dir::new("unobserved");
    let mut s = dir.store(&["web1", "web2"]);
    let weak = kex_bundle("web1", 1000, WEAK);
    let key = key_of("web1", &weak);
    import(&mut s, "web1", &weak);

    let mut unread = kex_bundle("web1", 1100, GOOD);
    unread.observations.clear();
    unread.coverage[0].complete = false;
    unread.coverage[0].reason = Reason::AccessDenied;
    assert_eq!(verify(&s, "web1", &unread, &key), Unobserved);
    // Simply not looking is no better.
    unread.coverage.clear();
    assert_eq!(verify(&s, "web1", &unread, &key), Unobserved);

    // Seeing the problem again is proof of it, however incomplete the rest.
    let mut partly = kex_bundle("web1", 1100, WEAK);
    partly.coverage[0].complete = false;
    partly.coverage[0].reason = Reason::ParseError;
    assert_eq!(verify(&s, "web1", &partly, &key), StillPresent);

    // A gap elsewhere does not matter.
    let mut gap = kex_bundle("web1", 1100, GOOD);
    gap.coverage.push(BundleCoverage { context_parts: vec!["elsewhere".into()], complete: false, reason: Reason::AccessDenied, ..gap.coverage[0].clone() });
    assert_eq!(verify(&s, "web1", &gap, &key), Resolved);

    // A finding never seen here cannot be shown fixed: a mistyped key, another
    // host's, or one that only a probe can see.
    let clean = kex_bundle("web1", 1100, GOOD);
    assert_eq!(verify(&s, "web1", &clean, &sha256_hex(b"typo")), Unobserved);
    assert_eq!(verify(&s, "web2", &kex_bundle("web2", 1100, GOOD), &key), Unobserved);
    let p = probe(&mut s, "web1", 1050, Some(WEAK));
    let probed = evaluate(&s.snapshot(p).unwrap().snapshot, Policy::embedded(), P).findings[0].key.clone();
    assert_eq!(verify(&s, "web1", &clean, &probed), Unobserved);
}

#[test]
fn expect_resolved_honors_acceptance_until_it_expires() {
    use ExpectResolvedOutcome::*;
    let dir = Dir::new("accepted");
    let mut s = dir.store(&["web1"]);
    let weak = kex_bundle("web1", 1000, WEAK);
    let key = key_of("web1", &weak);
    let id = import(&mut s, "web1", &weak);
    accept(&mut s, "web1", id, &key, 2000);
    assert_eq!(verify(&s, "web1", &kex_bundle("web1", 1100, WEAK), &key), Resolved);
    assert_eq!(verify(&s, "web1", &kex_bundle("web1", 2000, WEAK), &key), StillPresent);

    let mut partly = kex_bundle("web1", 1100, WEAK);
    partly.coverage.clear();
    assert_eq!(verify(&s, "web1", &partly, &key), Unobserved);
}

/// The gate excuses findings others must fix, but they are not fixed.
#[test]
fn expect_resolved_counts_findings_that_wait_on_others() {
    let dir = Dir::new("external");
    let mut s = dir.store(&["web1"]);
    let pin = |at| {
        let mut b = kex_bundle("web1", at, GOOD);
        let o = &mut b.observations[0];
        o.role = Role::SshKnownHost;
        o.source = ObservationSource::OpensshClient;
        o.facts = Facts::Key {
            algorithm: "ssh-key:ssh-ed25519".into(), bits: None, fingerprint: sha256_hex(b"k"), binding: Binding::Accepted, set: None,
        };
        b
    };
    let key = key_of("web1", &pin(1000));
    import(&mut s, "web1", &pin(1000));
    assert_eq!(verify(&s, "web1", &pin(1100), &key), ExpectResolvedOutcome::StillPresent);
}

/// Nothing was seen to accept an unbound key, so it does not block the gate,
/// but it is reported with a fix and leaving it alone is not one.
#[test]
fn expect_resolved_counts_findings_that_do_not_block_the_gate() {
    use ExpectResolvedOutcome::*;
    let dir = Dir::new("unbound");
    let mut s = dir.store(&["web1"]);
    let unbound = |at| {
        let mut b = kex_bundle("web1", at, GOOD);
        let o = &mut b.observations[0];
        o.role = Role::SshClientKey;
        o.source = ObservationSource::OpensshClient;
        o.facts = Facts::Key {
            algorithm: "ssh-key:ssh-ed25519".into(), bits: None, fingerprint: sha256_hex(b"k"), binding: Binding::Unbound, set: None,
        };
        b
    };
    let a = evaluate(&read("web1", &unbound(1000)).snapshot, Policy::embedded(), P);
    assert_eq!(a.findings.iter().map(|f| f.verdict).collect::<Vec<_>>(), [Verdict::Unknown]);
    let key = a.findings[0].key.clone();
    import(&mut s, "web1", &unbound(1000));

    let untouched = verify(&s, "web1", &unbound(1100), &key);
    assert_eq!((untouched, untouched.exit_code()), (StillPresent, 3));
    // Removing the key is a fix.
    let mut removed = unbound(1100);
    removed.observations.clear();
    assert_eq!(verify(&s, "web1", &removed, &key), Resolved);
}

#[test]
fn expect_resolved_outcomes_have_exit_codes() {
    use ExpectResolvedOutcome::*;
    assert_eq!([Resolved, StillPresent, StaleEvidence, Unobserved].map(|o| o.exit_code()), [0, 3, 4, 4]);
    assert_eq!(serde_json::to_value(StaleEvidence).unwrap(), "STALE_VERIFICATION_EVIDENCE");
}

#[test]
fn each_vantage_is_compared_with_its_own_past() {
    let dir = Dir::new("vantages");
    let mut s = dir.store(&["web1", "web2"]);
    let l1 = import(&mut s, "web1", &kex_bundle("web1", 1000, WEAK));
    let p1 = probe(&mut s, "web1", 1001, Some(GOOD));

    // Nothing to compare with yet.
    let d = diff(&s, "web1", DiffVantage::All);
    assert!(d.entries.is_empty());
    assert_eq!(d.vantages.iter().map(|v| (v.from, v.to)).collect::<Vec<_>>(), [(None, Some(l1)), (None, Some(p1))]);

    import(&mut s, "web2", &kex_bundle("web2", 1500, WEAK));
    let p2 = probe(&mut s, "web1", 2000, Some(WEAK));
    let l2 = import(&mut s, "web1", &kex_bundle("web1", 2001, GOOD));
    let d = diff(&s, "web1", DiffVantage::All);
    assert_eq!((d.host_id.as_str(), d.profile, &d.policy_hash), ("web1", P, &Policy::embedded().hash));
    assert_eq!(
        d.vantages.iter().map(|v| (v.vantage, v.from, v.to)).collect::<Vec<_>>(),
        [(Vantage::Local, Some(l1), Some(l2)), (Vantage::Probe, Some(p1), Some(p2))]
    );
    let local = [(Vantage::Local, Change::Resolved, WEAK.to_string()), (Vantage::Local, Change::Introduced, GOOD.into())];
    let probed = [(Vantage::Probe, Change::Introduced, WEAK.to_string()), (Vantage::Probe, Change::Resolved, GOOD.into())];
    assert_eq!(changes(&d), [local.clone(), probed.clone()].concat());
    assert_eq!(changes(&diff(&s, "web1", DiffVantage::Local)), local);
    assert_eq!(changes(&diff(&s, "web1", DiffVantage::Probe)), probed);

    // A bundle imported late takes its place by capture time.
    import(&mut s, "web1", &kex_bundle("web1", 500, WEAK));
    assert_eq!(changes(&diff(&s, "web1", DiffVantage::Local)), local);

    // Each entry says which vantage it is from.
    let v = serde_json::to_value(&d).unwrap();
    assert_eq!(v["changes"][0]["vantage"], "local");
    assert!(v["changes"][0]["key"].is_string() && v["changes"][0]["change"].is_string(), "{v}");
}

/// Listeners come and go, and with them targets.
#[test]
fn a_closed_listener_does_not_break_the_diff() {
    let dir = Dir::new("listener");
    let mut s = dir.store(&["web1"]);
    let mut before = kex_bundle("web1", 1000, WEAK);
    before.listeners.push(BundleListener { transport: Transport::Tls, ip: "127.0.0.1".parse().unwrap(), port: 8443 });
    import(&mut s, "web1", &before);
    import(&mut s, "web1", &kex_bundle("web1", 1100, GOOD));
    assert!(changes(&diff(&s, "web1", DiffVantage::All)).contains(&(Vantage::Local, Change::Resolved, WEAK.into())));
}

#[test]
fn after_a_failed_attempt_that_vantages_findings_are_unobserved() {
    let dir = Dir::new("failed");
    let mut s = dir.store(&["web1"]);
    let l1 = import(&mut s, "web1", &kex_bundle("web1", 1000, WEAK));
    import(&mut s, "web1", &kex_bundle("web1", 1100, WEAK));
    let l3 = import(&mut s, "web1", &kex_bundle("web1", 1200, GOOD));
    probe(&mut s, "web1", 1200, Some(WEAK));
    probe(&mut s, "web1", 1300, Some(WEAK));
    let unchanged = (Vantage::Probe, Change::Unchanged, WEAK.to_string());

    // Failed, then examined again: the failure is history.
    s.record_host_attempt("web1", Vantage::Local, 1150, Some("timed out")).unwrap();
    assert!(changes(&diff(&s, "web1", DiffVantage::Local)).contains(&(Vantage::Local, Change::Resolved, WEAK.into())));

    s.record_host_attempt("web1", Vantage::Local, 1250, Some("timed out")).unwrap();
    s.record_host_attempt("web1", Vantage::Probe, 1350, None).unwrap();
    let d = diff(&s, "web1", DiffVantage::All);
    assert_eq!(changes(&d), [(Vantage::Local, Change::Unobserved, GOOD.to_string()), unchanged.clone()]);
    let l = &d.vantages[0];
    assert_eq!((l.from, l.to, l.failed_at), (Some(l3), None, Some(1250)));
    let e = d.entries.iter().find(|e| e.vantage == Vantage::Local).unwrap();
    assert!(e.entry.before.is_some() && e.entry.after.is_none());
    assert_eq!(d.vantages[1].failed_at, None);

    // Another vantage's failure is no reason to doubt this one.
    s.record_host_attempt("web1", Vantage::Local, 1400, None).unwrap();
    s.record_host_attempt("web1", Vantage::Probe, 1400, Some("refused")).unwrap();
    let d = diff(&s, "web1", DiffVantage::All);
    assert_eq!(d.vantages.iter().map(|v| v.failed_at).collect::<Vec<_>>(), [None, Some(1400)]);
    assert!(changes(&d).contains(&(Vantage::Probe, Change::Unobserved, WEAK.into())));

    // Two snapshots chosen by name are compared regardless.
    let d = host_diff(&s, "web1", DiffVantage::All, Some(l1), Some(l3), P, Policy::embedded()).unwrap();
    assert!(changes(&d).contains(&(Vantage::Local, Change::Resolved, WEAK.into())));
}

#[test]
fn chosen_snapshots_must_be_the_hosts_and_from_one_vantage() {
    let dir = Dir::new("chosen");
    let mut s = dir.store(&["web1", "web2", "new1"]);
    let l1 = import(&mut s, "web1", &kex_bundle("web1", 1000, WEAK));
    import(&mut s, "web1", &kex_bundle("web1", 1100, GOOD));
    let l3 = import(&mut s, "web1", &kex_bundle("web1", 1200, WEAK));
    let p = probe(&mut s, "web1", 1000, Some(WEAK));
    let other = import(&mut s, "web2", &kex_bundle("web2", 1000, WEAK));
    let m = read("solo", &kex_bundle("solo", 1000, WEAK));
    let a = evaluate(&m.snapshot, Policy::embedded(), P);
    let plain = s.commit_scan("plain", &m.digest, 1000, &m.inventory, &m.plan, &m.snapshot, &a).unwrap();

    let d = |v, from, to| host_diff(&s, "web1", v, from, to, P, Policy::embedded());
    let ok = d(DiffVantage::All, Some(l1), Some(l3)).unwrap();
    assert_eq!(changes(&ok), [(Vantage::Local, Change::Unchanged, WEAK.to_string())]);
    assert!(d(DiffVantage::Local, Some(l1), Some(l3)).is_ok());

    for foreign in [other, plain] {
        for (from, to) in [(foreign, l1), (l1, foreign)] {
            assert!(matches!(d(DiffVantage::All, Some(from), Some(to)), Err(StoreError::Conflict("HOST_MISMATCH"))));
        }
    }
    for (v, from, to) in [(DiffVantage::All, l1, p), (DiffVantage::All, p, l1), (DiffVantage::Probe, l1, l3)] {
        assert!(matches!(d(v, Some(from), Some(to)), Err(StoreError::Conflict("VANTAGE_MISMATCH"))));
    }
    assert!(matches!(d(DiffVantage::All, Some(l1), Some(999)), Err(StoreError::NotFound("SNAPSHOT_NOT_FOUND"))));
    assert!(matches!(d(DiffVantage::All, Some(l1), None), Err(StoreError::Invalid(_))));
    assert!(matches!(d(DiffVantage::All, None, Some(l1)), Err(StoreError::Invalid(_))));

    let on = |host, v| host_diff(&s, host, v, None, None, P, Policy::embedded());
    assert!(matches!(on("nope", DiffVantage::All), Err(StoreError::NotFound("UNKNOWN_HOST"))));
    assert!(matches!(on("new1", DiffVantage::All), Err(StoreError::NotFound("SNAPSHOT_NOT_FOUND"))));
    assert!(matches!(on("web2", DiffVantage::Probe), Err(StoreError::NotFound("SNAPSHOT_NOT_FOUND"))));
    assert!(on("web2", DiffVantage::All).is_ok());
}
