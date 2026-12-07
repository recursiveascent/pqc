use pqc_core::evidence::{
    ArchKind, Binding, Check, Evidence, Facts, HostFacts, InitSystem, KeyMaterial, OsKind, Reason, Role, Snapshot, context,
};
use pqc_core::fleet::{FleetHost, HostMode, Vantage};
use pqc_core::fleet_joins::{
    HostEval, HostEvidence, KnownHostLink, KnownHostStatus, SharedKeyJoin, compute_known_hosts_joins, compute_shared_keys,
};
use pqc_core::policy::{Policy, evaluate};
use pqc_core::scope::{Inventory, LIMITS, Mode, Plan, Target};
use pqc_core::store::Store;
use pqc_core::{Profile, hash, sha256_hex};
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};

const ED25519: &str = "ssh-key:ssh-ed25519";
const P384: &str = "ssh-key:ecdsa-sha2-nistp384";
const SSHD: &str = "sshd://effective-config";
const DAY: i64 = 86400;

static NEXT: AtomicU32 = AtomicU32::new(0);

/// A scratch directory, removed on drop.
struct Dir(PathBuf);

impl Dir {
    fn new() -> Dir {
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("pqc-joins-{}-{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Dir(dir)
    }
    fn store(&self) -> Store {
        Store::open(&self.0.join("pqc.db")).unwrap()
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn facts(name: &str, is_root: bool) -> HostFacts {
    HostFacts {
        hostname: name.into(), os: OsKind::Linux, arch: ArchKind::X86_64,
        is_root, init_system: InitSystem::Systemd, crypto_policies: false, home_dir: Some("/root".into()),
    }
}

fn fleet_host(id: &str, mode: HostMode) -> FleetHost {
    FleetHost {
        id: id.into(), ssh_target: (mode == HostMode::Ssh).then(|| id.into()), mode,
        probe_endpoints: vec![], default_sudo: false, remote_bin: None, active: true, added_at: 1,
    }
}

fn key(algorithm: &str, fingerprint: &str, binding: Binding) -> Facts {
    Facts::Key { algorithm: algorithm.into(), bits: None, fingerprint: fingerprint.into(), binding, set: None }
}

fn observe(ev: &mut Evidence, target: &str, locator: &str, role: Role, facts: Facts) -> String {
    ev.observe(target, &context("file", &[locator]), locator, role, facts)
}

fn seal(ev: Evidence) -> Snapshot {
    Snapshot::seal(sha256_hex(b"s"), sha256_hex(b"p"), vec![], ev)
}

fn host_eval(id: &str, mode: HostMode, facts: HostFacts, ev: Evidence, key_material: BTreeMap<String, KeyMaterial>) -> HostEval {
    let local = HostEvidence { captured_at: 2000, facts, snapshot: seal(ev), key_material };
    HostEval { host: fleet_host(id, mode), local: Some(local), probe: None }
}

/// A host on which one key was found.
#[allow(clippy::too_many_arguments)]
fn fixture_with_key(
    id: &str, mode: HostMode, facts: HostFacts, role: Role, alg: &str, fp: &str, binding: Binding, material: Option<KeyMaterial>,
) -> HostEval {
    let mut ev = Evidence::default();
    let obs = observe(&mut ev, id, "/x/key", role, key(alg, fp, binding));
    host_eval(id, mode, facts, ev, material.map(|m| (obs, m)).into_iter().collect())
}

fn with_key(id: &str, role: Role, alg: &str, fp: &str, material: KeyMaterial) -> HostEval {
    fixture_with_key(id, HostMode::Ssh, facts(id, true), role, alg, fp, Binding::Accepted, Some(material))
}

/// A client whose one known_hosts file has these keys.
fn fixture_known_hosts(id: &str, pins: Vec<(&str, &String, Role)>) -> HostEval {
    let mut ev = Evidence::default();
    for (alg, fp, role) in pins {
        observe(&mut ev, id, "/x/known_hosts", role, key(alg, fp, Binding::Accepted));
    }
    host_eval(id, HostMode::Ssh, facts(id, false), ev, BTreeMap::new())
}

fn fixture_from_store(store: &Store, id: &str) -> HostEval {
    HostEval::load(store, &store.get_fleet_host(id).unwrap().unwrap()).unwrap()
}

fn commit(s: &mut Store, host: &str, v: Vantage, at: i64, root: bool, meta: Option<&serde_json::Value>, ev: Evidence) {
    if s.get_fleet_host(host).unwrap().is_none() {
        s.upsert_fleet_host(&fleet_host(host, HostMode::Ssh)).unwrap();
    }
    let mut ids: BTreeSet<String> = ev.observations.iter().map(|o| o.target.clone()).collect();
    ids.extend(ev.coverage.iter().map(|c| c.target.clone()));
    let target = |id: &String| Target { id: id.clone(), owner: "ops".into(), modes: vec![Mode::Imported], local: None, endpoint: None };
    let inv = Inventory { v: 1, targets: ids.iter().map(target).collect() };
    let plan = Plan {
        targets: ids.into_iter().collect(), local: true, active: false, policy_hash: Policy::embedded().hash.clone(),
        tls_client: "none".into(), limits: LIMITS,
    };
    let snap = Snapshot::seal(inv.hash(), hash("pqc/plan/v1", &plan), inv.targets.clone(), ev);
    let assess = evaluate(&snap, Policy::embedded(), Profile::ImmediateHybrid);
    let request = format!("r{}", NEXT.fetch_add(1, Ordering::Relaxed));
    s.commit_host_snapshot_with_meta(
        host, v, None, &facts(host, root), meta, &request, &sha256_hex(b"request"), at, &inv, &plan, &snap, &assess,
    )
    .unwrap();
}

/// Evidence from probing `host`'s SSH server on each port.
fn probe_evidence(host: &str, keys: &[(u16, &str, &str, Binding)]) -> Evidence {
    let mut ev = Evidence::default();
    for (port, alg, fp, binding) in keys {
        let (target, loc) = (format!("{host}--probe-ssh-{port}-abcdef"), format!("192.0.2.1:{port}"));
        let ctx = context("ssh-endpoint", &[&loc]);
        ev.cover(&target, &ctx, &loc, Check::EndpointProbe, true, true, Reason::Ok);
        ev.observe(&target, &ctx, &loc, Role::SshHostKey, key(alg, fp, *binding));
    }
    ev
}

/// Evidence from a local scan of `host` that read all of sshd's configuration.
fn local_evidence(host: &str, keys: &[(&str, &str, Binding)]) -> Evidence {
    let mut ev = Evidence::default();
    let ctx = context("sshd-t", &[SSHD]);
    ev.cover(host, &ctx, SSHD, Check::FileRead, true, true, Reason::Ok);
    for (alg, fp, binding) in keys {
        ev.observe(host, &ctx, "/etc/ssh/ssh_host_key.pub", Role::SshHostKey, key(alg, fp, *binding));
    }
    ev
}

fn gap(ev: &mut Evidence, target: &str) {
    ev.cover(target, &context("gap", &[]), "/x", Check::FileRead, true, false, Reason::AccessDenied);
}

fn find<'a>(joins: &'a [SharedKeyJoin], fp: &str) -> &'a SharedKeyJoin {
    joins.iter().find(|j| j.fingerprint == fp).unwrap()
}

/// Index of the first step containing `text`.
fn step(j: &SharedKeyJoin, text: &str) -> usize {
    j.steps.iter().position(|s| s.contains(text)).unwrap_or_else(|| panic!("no step has {text:?}: {:#?}", j.steps))
}

// ---- shared_keys ----

#[test]
fn shared_keys_separates_holders_references_roles_and_profiles() {
    let fp_user = sha256_hex(b"user-ed25519");
    let fp_ca = sha256_hex(b"ca-ed25519");

    // laptop holds private user key; ci-box only has a .pub reference; web1 (ssh) and airgap (import) accept user key; web1 accepts user CA
    let hosts: Vec<HostEval> = vec![
        fixture_with_key("laptop", HostMode::Local, facts("laptop", false), Role::SshClientKey, ED25519, &fp_user, Binding::Unbound, Some(KeyMaterial::PrivateKeyContainer)),
        fixture_with_key("ci-box", HostMode::Ssh, facts("ci-box", false), Role::SshClientKey, ED25519, &fp_user, Binding::Unbound, Some(KeyMaterial::PublicOnlyReference)),
        fixture_with_key("web1", HostMode::Ssh, facts("web1", true), Role::SshUserAuth, ED25519, &fp_user, Binding::Accepted, Some(KeyMaterial::PublicOnlyReference)),
        fixture_with_key("airgap", HostMode::Import, facts("airgap", true), Role::SshUserAuth, ED25519, &fp_user, Binding::Accepted, Some(KeyMaterial::PublicOnlyReference)),
        fixture_with_key("web1", HostMode::Ssh, facts("web1", true), Role::SshUserCa, ED25519, &fp_ca, Binding::Accepted, Some(KeyMaterial::PublicOnlyReference)),
        fixture_with_key("web2", HostMode::Ssh, facts("web2", true), Role::SshUserCa, ED25519, &fp_ca, Binding::Accepted, Some(KeyMaterial::PublicOnlyReference)),
    ];

    let joins_hybrid = compute_shared_keys(&hosts, Profile::ImmediateHybrid);
    let user_join = joins_hybrid.iter().find(|j| j.fingerprint == fp_user).unwrap();
    assert_eq!(user_join.confirmed_holders, vec!["laptop"]);
    assert_eq!(user_join.public_references, vec!["ci-box"]);
    let steps = user_join.steps.join("\n");
    assert!(steps.contains("pqc fleet scan web1"));
    assert!(steps.contains("pqc fleet import --host airgap"));

    let ca_join = joins_hybrid.iter().find(|j| j.fingerprint == fp_ca).unwrap();
    let ca_steps = ca_join.steps.join("\n");
    assert!(ca_steps.contains("TrustedUserCAKeys"));
    assert!(ca_steps.contains("reissue"));

    // Roles are not mixed, and each acceptor carries its mode.
    let ids = |v: &[pqc_core::fleet_joins::KeyAcceptor]| v.iter().map(|a| (a.host_id.clone(), a.mode)).collect::<Vec<_>>();
    assert_eq!(ids(&user_join.user_auth_acceptors), [("airgap".into(), HostMode::Import), ("web1".into(), HostMode::Ssh)]);
    assert!(user_join.user_ca_acceptors.is_empty());
    assert!(!steps.contains("TrustedUserCAKeys"));
    assert_eq!(ids(&ca_join.user_ca_acceptors), [("web1".into(), HostMode::Ssh), ("web2".into(), HostMode::Ssh)]);
    assert!(ca_join.user_auth_acceptors.is_empty());

    // Under CNSA_2_0_STRICT, never recommend P-384 or RSA stopgap
    let joins_strict = compute_shared_keys(&hosts, Profile::Cnsa20Strict);
    for fp in [&fp_user, &fp_ca] {
        let strict_steps = find(&joins_strict, fp).steps.join("\n");
        assert!(!strict_steps.contains("P-384"));
        assert!(!strict_steps.contains("RSA"));
        assert!(strict_steps.contains("standalone ML-DSA-87"));
        assert!(strict_steps.contains("pqc decision"));
    }
}

#[test]
fn shared_keys_replacements_follow_the_profile() {
    let fp = sha256_hex(b"k");
    let hosts = ["web1", "web2"].map(|id| with_key(id, Role::SshUserAuth, ED25519, &fp, KeyMaterial::PublicOnlyReference));
    let steps = |p| find(&compute_shared_keys(&hosts, p), &fp).steps.join("\n");
    let hybrid = steps(Profile::ImmediateHybrid);
    assert!(hybrid.contains("ML-DSA (preferred") && hybrid.contains("ECDSA P-384") && hybrid.contains("RSA >= 3072"));
    let no_256 = steps(Profile::StopgapNo256Ecc);
    assert!(no_256.contains("P-521") && no_256.contains("ssh-mldsa87-p384") && !no_256.contains("mldsa44"));
    for s in [&hybrid, &no_256] {
        assert!(!s.contains("pqc decision"));
    }
    assert!(no_256.contains("--profile STOPGAP_NO_256_ECC"));
}

#[test]
fn shared_keys_never_removes_the_old_key_before_refreshing_every_acceptor() {
    let fp = sha256_hex(b"k");
    for (role, old) in [(Role::SshUserAuth, "remove the old key"), (Role::SshUserCa, "remove the old CA")] {
        let hosts: Vec<_> = [
            ("mac", HostMode::Local), ("web1", HostMode::Ssh), ("airgap", HostMode::Import), ("edge", HostMode::ProbeOnly),
        ]
        .map(|(id, mode)| fixture_with_key(id, mode, facts(id, true), role, ED25519, &fp, Binding::Accepted, None))
        .into();
        let joins = compute_shared_keys(&hosts, Profile::ImmediateHybrid);
        let j = find(&joins, &fp);
        let (login, removal) = (step(j, "log in"), step(j, old));
        let refresh = ["pqc fleet scan mac web1 ", "pqc fleet import --host airgap ", "cannot collect from edge"].map(|t| step(j, t));
        assert!(refresh.iter().all(|r| login < *r && *r < removal), "{:#?}", j.steps);
        assert_eq!(removal, j.steps.len() - 1);
        // Neither import nor probe-only hosts can be scanned over SSH.
        assert!(!j.steps.iter().any(|s| s.contains("fleet scan") && (s.contains("airgap") || s.contains("edge"))));
    }
}

#[test]
fn shared_keys_does_not_assume_who_holds_the_private_key() {
    let fp = sha256_hex(b"k");
    let acceptor = with_key("web1", Role::SshUserAuth, ED25519, &fp, KeyMaterial::PublicOnlyReference);
    let holder = |m| fixture_with_key("ci", HostMode::Ssh, facts("ci", true), Role::GitSigningKey, ED25519, &fp, Binding::Configured, m);
    for m in [None, Some(KeyMaterial::PublicOnlyReference)] {
        let joins = compute_shared_keys(&[holder(m), acceptor.clone()], Profile::ImmediateHybrid);
        let j = find(&joins, &fp);
        assert!(j.confirmed_holders.is_empty());
        assert_eq!(j.public_references, ["ci"]);
        assert_eq!(step(j, "Ask the operator which machine holds the private key"), 0);
    }
    // A holder's own `.pub` file does not make it a mere reference.
    let hosts = [holder(Some(KeyMaterial::PublicOnlyReference)), holder(Some(KeyMaterial::PrivateKeyContainer)), acceptor];
    let joins = compute_shared_keys(&hosts, Profile::ImmediateHybrid);
    assert_eq!(find(&joins, &fp).confirmed_holders, ["ci"]);
    assert!(find(&joins, &fp).public_references.is_empty());
}

#[test]
fn shared_keys_joins_only_weak_user_keys_on_several_active_hosts() {
    let fp = sha256_hex(b"k");
    let pair = |role, alg| ["a", "b"].map(|id| with_key(id, role, alg, &fp, KeyMaterial::PublicOnlyReference));
    let joined = |hosts: &[HostEval], p| compute_shared_keys(hosts, p).len();
    let hybrid = Profile::ImmediateHybrid;

    let weak = pair(Role::SshUserAuth, ED25519);
    assert_eq!(joined(&weak, hybrid), 1);
    assert_eq!(joined(&weak[..1], hybrid), 0);
    // The same host twice is one host.
    assert_eq!(joined(&[weak[0].clone(), weak[0].clone()], hybrid), 0);
    let mut removed = weak.clone();
    removed[1].host.active = false;
    assert_eq!(joined(&removed, hybrid), 0);
    // Other roles are not a user's to rotate.
    for role in [Role::SshHostKey, Role::SshKnownHost, Role::X509Anchor] {
        assert_eq!(joined(&pair(role, ED25519), hybrid), 0, "{role:?}");
    }
    // A permitted stopgap needs no rotation; strict does not permit it.
    assert_eq!(joined(&pair(Role::SshUserAuth, P384), hybrid), 0);
    assert_eq!(joined(&pair(Role::SshUserAuth, P384), Profile::Cnsa20Strict), 1);
    assert_eq!(joined(&pair(Role::SshUserAuth, "ssh-key:ssh-mldsa-87"), Profile::Cnsa20Strict), 0);
    // Held in two places, accepted nowhere in the fleet.
    let held = pair(Role::SshClientKey, ED25519);
    let joins = compute_shared_keys(&held, hybrid);
    step(&joins[0], "No fleet host accepts this key");
}

#[test]
fn host_eval_loads_key_material_from_the_store() {
    let dir = Dir::new();
    let mut store = dir.store();
    let fp = sha256_hex(b"k");
    let mut ev = Evidence::default();
    let private = observe(&mut ev, "laptop", "/x/id", Role::SshClientKey, key(ED25519, &fp, Binding::Unbound));
    let public = observe(&mut ev, "laptop", "/x/id.pub", Role::SshClientKey, key(ED25519, &fp, Binding::Unbound));
    let meta = json!({ "observation_meta": {
        private.clone(): { "source": "OPENSSH_CLIENT", "key_material": "PRIVATE_KEY_CONTAINER" },
        public: { "source": "OPENSSH_CLIENT", "key_material": "NONSENSE" },
    }});
    commit(&mut store, "laptop", Vantage::Local, 1000, true, Some(&meta), ev);
    let loaded = fixture_from_store(&store, "laptop");
    assert!(loaded.probe.is_none());
    let local = loaded.local.unwrap();
    assert_eq!((local.captured_at, local.snapshot.observations.len()), (1000, 2));
    assert_eq!(local.key_material, BTreeMap::from([(private, KeyMaterial::PrivateKeyContainer)]));
}

// ---- known_hosts ----

#[test]
fn known_hosts_excludes_ca_and_gates_retired_removal_on_client_replacement_trust() {
    let dir = Dir::new();
    let mut store = dir.store();

    let old_hk = sha256_hex(b"web1-old-ed25519");
    let new_hk = sha256_hex(b"web1-new-p384");
    let host_ca = sha256_hex(b"fleet-host-ca");

    // Seed web1 historical ProvedPossession of old_hk (t=1000), then complete root local removal + probe ProvedPossession of new_hk (t=2000)
    commit(&mut store, "web1", Vantage::Probe, 1000, true, None, probe_evidence("web1", &[(22, ED25519, &old_hk, Binding::ProvedPossession)]));
    commit(&mut store, "web1", Vantage::Local, 2000, true, None, local_evidence("web1", &[(P384, &new_hk, Binding::Configured)]));
    commit(&mut store, "web1", Vantage::Probe, 2000, true, None, probe_evidence("web1", &[(22, P384, &new_hk, Binding::ProvedPossession)]));

    // laptop-no-new pins ONLY old_hk; laptop-has-new pins old_hk AND new_hk; laptop-ca pins SshHostCa (must be ignored)
    let hosts = vec![
        fixture_known_hosts("laptop-no-new", vec![(ED25519, &old_hk, Role::SshKnownHost)]),
        fixture_known_hosts("laptop-has-new", vec![(ED25519, &old_hk, Role::SshKnownHost), (P384, &new_hk, Role::SshKnownHost)]),
        fixture_known_hosts("laptop-ca", vec![(ED25519, &host_ca, Role::SshHostCa), (ED25519, &old_hk, Role::SshHostCa)]),
        fixture_from_store(&store, "web1"),
    ];

    let links = compute_known_hosts_joins(&store, &hosts, Profile::ImmediateHybrid, 2100, 7 * DAY);
    assert!(!links.iter().any(|l| l.fingerprint == host_ca));
    assert!(!links.iter().any(|l| l.client_host == "laptop-ca"));
    let no_new = links.iter().find(|l| l.client_host == "laptop-no-new").unwrap();
    assert_eq!(no_new.status, KnownHostStatus::RetiredNeedsReplacementPin);
    let has_new = links.iter().find(|l| l.client_host == "laptop-has-new").unwrap();
    assert_eq!(has_new.status, KnownHostStatus::RetiredReadyToRemove);

    for l in [no_new, has_new] {
        assert!(l.verified);
        assert_eq!((l.server_host.as_str(), &l.replacement_fingerprints), ("web1", &vec![new_hk.clone()]));
    }
    assert!(no_new.advice.contains("BEFORE removing"), "{}", no_new.advice);
    assert!(has_new.advice.starts_with("Remove retired"), "{}", has_new.advice);
}

#[test]
fn known_hosts_active_links_are_verified_only_by_a_probe() {
    let dir = Dir::new();
    let mut store = dir.store();
    let (proved, presented, reported, strong) =
        (sha256_hex(b"proved"), sha256_hex(b"presented"), sha256_hex(b"reported"), sha256_hex(b"strong"));
    commit(&mut store, "web1", Vantage::Probe, 1000, true, None, probe_evidence("web1", &[
        (22, ED25519, &proved, Binding::ProvedPossession),
        (22, ED25519, &presented, Binding::Presented),
        (22, P384, &strong, Binding::ProvedPossession),
    ]));
    commit(&mut store, "web1", Vantage::Local, 1000, true, None, local_evidence("web1", &[
        (ED25519, &proved, Binding::Configured),
        (ED25519, &reported, Binding::Configured),
    ]));
    let pins = || [&proved, &presented, &reported].map(|fp| (ED25519, fp, Role::SshKnownHost)).to_vec();
    let mut all = pins();
    all.push((P384, &strong, Role::SshKnownHost));
    let hosts = [fixture_known_hosts("laptop", all), fixture_known_hosts("ci", pins()), fixture_from_store(&store, "web1")];
    let links = compute_known_hosts_joins(&store, &hosts, Profile::ImmediateHybrid, 1100, 7 * DAY);

    // Two clients by three weak keys; the stopgap needs nothing done.
    assert_eq!(links.len(), 6, "{links:#?}");
    for l in &links {
        let confirmed = l.fingerprint == proved;
        assert_eq!(l.status, if confirmed { KnownHostStatus::ActiveConfirmed } else { KnownHostStatus::ActiveReportedOnly });
        assert_eq!(l.verified, confirmed);
        // One action on the server, naming every client, whichever link it is read from.
        assert_eq!(l.advice.contains("Rotate weak host key on web1"), confirmed);
        assert_eq!(l.advice.contains("ci, laptop"), confirmed);
    }
    let strict = compute_known_hosts_joins(&store, &hosts, Profile::Cnsa20Strict, 1100, 7 * DAY);
    assert_eq!(strict.len(), 7);
    let confirmed: Vec<_> = strict.iter().filter(|l| l.verified).collect();
    assert!(confirmed.iter().all(|l| !l.advice.contains("ECDSA P-384") && l.advice.contains("pqc decision")));
}

#[test]
fn known_hosts_ignores_a_hosts_own_keys_revoked_pins_and_removed_hosts() {
    let dir = Dir::new();
    let mut store = dir.store();
    let fp = sha256_hex(b"k");
    commit(&mut store, "web1", Vantage::Probe, 1000, true, None, probe_evidence("web1", &[(22, ED25519, &fp, Binding::ProvedPossession)]));
    let web1 = fixture_from_store(&store, "web1");
    let links = |hosts: &[HostEval]| compute_known_hosts_joins(&store, hosts, Profile::ImmediateHybrid, 1100, 7 * DAY).len();
    let client = |id: &str| fixture_known_hosts(id, vec![(ED25519, &fp, Role::SshKnownHost)]);

    assert_eq!(links(&[client("laptop"), web1.clone()]), 1);
    assert_eq!(links(&[HostEval { probe: web1.probe.clone(), ..client("web1") }]), 0);
    let mut removed = web1.clone();
    removed.host.active = false;
    assert_eq!(links(&[client("laptop"), removed]), 0);
    let mut gone = client("laptop");
    gone.host.active = false;
    assert_eq!(links(&[gone, web1.clone()]), 0);
    let mut ev = Evidence::default();
    observe(&mut ev, "laptop", "/x/known_hosts", Role::SshKnownHost, key(ED25519, &fp, Binding::Revoked));
    assert_eq!(links(&[host_eval("laptop", HostMode::Ssh, facts("laptop", true), ev, BTreeMap::new()), web1]), 0);
}

/// web1 replaces its host key `old` with `new`. The default proves it fully.
struct Rotation {
    mode: HostMode,
    history: Vec<(Vantage, i64, Evidence)>,
    local: Option<Evidence>,
    local_at: i64,
    root: bool,
    probe: Option<Evidence>,
    probe_at: i64,
    /// Host keys of db1, another rostered host.
    db1: Vec<(&'static str, String, Binding)>,
    /// Whether the caller passes db1 to the join.
    pass_db1: bool,
    profile: Profile,
    now: i64,
}

fn old() -> String {
    sha256_hex(b"old")
}
fn new() -> String {
    sha256_hex(b"new")
}

impl Default for Rotation {
    fn default() -> Rotation {
        Rotation {
            mode: HostMode::Ssh,
            history: vec![(Vantage::Probe, DAY, probe_evidence("web1", &[(22, ED25519, &old(), Binding::ProvedPossession)]))],
            local: Some(local_evidence("web1", &[(P384, &new(), Binding::Configured)])),
            local_at: 2 * DAY,
            root: true,
            probe: Some(probe_evidence("web1", &[(22, P384, &new(), Binding::ProvedPossession)])),
            probe_at: 2 * DAY,
            db1: vec![(P384, sha256_hex(b"db1"), Binding::Configured)],
            pass_db1: true,
            profile: Profile::ImmediateHybrid,
            now: 9 * DAY,
        }
    }
}

impl Rotation {
    fn and(mut self, f: impl FnOnce(&mut Rotation)) -> Rotation {
        f(&mut self);
        self
    }
    /// Links from a client that pins `old` and `new`.
    fn links(self) -> Vec<KnownHostLink> {
        let pins = [(ED25519, old(), Role::SshKnownHost), (P384, new(), Role::SshKnownHost)];
        self.links_for(fixture_known_hosts("laptop", pins.iter().map(|(a, f, r)| (*a, f, *r)).collect()))
    }
    fn links_for(self, client: HostEval) -> Vec<KnownHostLink> {
        let dir = Dir::new();
        let mut s = dir.store();
        s.upsert_fleet_host(&fleet_host("web1", self.mode)).unwrap();
        for (v, at, ev) in self.history {
            commit(&mut s, "web1", v, at, true, None, ev);
        }
        if let Some(ev) = self.local {
            commit(&mut s, "web1", Vantage::Local, self.local_at, self.root, None, ev);
        }
        if let Some(ev) = self.probe {
            commit(&mut s, "web1", Vantage::Probe, self.probe_at, true, None, ev);
        }
        let keys: Vec<_> = self.db1.iter().map(|(a, f, b)| (*a, f.as_str(), *b)).collect();
        commit(&mut s, "db1", Vantage::Local, DAY, true, None, local_evidence("db1", &keys));
        let mut hosts = vec![client, fixture_from_store(&s, "web1")];
        if self.pass_db1 {
            hosts.push(fixture_from_store(&s, "db1"));
        }
        let mut links = compute_known_hosts_joins(&s, &hosts, self.profile, self.now, 7 * DAY);
        links.retain(|l| l.fingerprint == old());
        links
    }
}

fn changed(f: impl FnOnce(&mut Rotation)) -> Rotation {
    Rotation::default().and(f)
}

#[test]
fn known_hosts_retires_a_key_only_on_complete_fresh_proof() {
    let ready: Vec<_> = Rotation::default().links().iter().map(|l| l.status).collect();
    assert_eq!(ready, [KnownHostStatus::RetiredReadyToRemove]);

    let proved = |fp: &str| probe_evidence("web1", &[(22, ED25519, fp, Binding::ProvedPossession)]);
    let cases: Vec<(&str, Rotation)> = vec![
        // 1. Past ownership, proved to a probe.
        ("never seen on web1", changed(|r| r.history.clear())),
        ("only presented", changed(|r| r.history[0].2 = probe_evidence("web1", &[(22, ED25519, &old(), Binding::Presented)]))),
        ("only host-reported", changed(|r| {
            r.history[0] = (Vantage::Local, DAY, local_evidence("web1", &[(ED25519, &old(), Binding::Configured)]));
        })),
        // 2. Fresh, complete, root-level local proof of removal.
        ("no local scan", changed(|r| r.local = None)),
        ("local scan predates web1 becoming probe-only", changed(|r| r.mode = HostMode::ProbeOnly)),
        ("local scan is stale", changed(|r| r.now += 1).and(|r| r.probe_at += DAY)),
        ("local scan is not root", changed(|r| r.root = false)),
        ("local scan is partial", changed(|r| gap(r.local.as_mut().unwrap(), "web1"))),
        ("local scan did not read sshd's configuration", changed(|r| r.local.as_mut().unwrap().coverage.clear())),
        ("local scan did not find host keys", changed(|r| r.local = Some(local_evidence("web1", &[])))),
        ("local scan found no configured host keys", changed(|r| {
            r.local = Some(local_evidence("web1", &[(P384, &new(), Binding::Unbound)]));
        })),
        ("local scan is older than the last proof", changed(|r| r.history.push((Vantage::Probe, 2 * DAY, proved(&old())))).and(|r| r.probe_at += 1)),
        ("key is still on disk", changed(|r| {
            r.local = Some(local_evidence("web1", &[(P384, &new(), Binding::Configured), (ED25519, &old(), Binding::Unbound)]));
        })),
        // 3. Fresh, complete probe proving a replacement.
        ("no probe since", changed(|r| r.probe = None)),
        ("probe is stale", changed(|r| r.now += 1).and(|r| r.local_at += DAY)),
        ("probe is partial", changed(|r| gap(r.probe.as_mut().unwrap(), "web1--probe-ssh-22-abcdef"))),
        ("probe still presents the key", changed(|r| {
            r.probe = Some(probe_evidence("web1", &[(22, P384, &new(), Binding::ProvedPossession), (22, ED25519, &old(), Binding::Presented)]));
        })),
        ("replacement is not proved", changed(|r| r.probe = Some(probe_evidence("web1", &[(22, P384, &new(), Binding::Presented)])))),
        ("replacement is weak", changed(|r| r.probe = Some(proved(&sha256_hex(b"weak"))))),
        ("replacement is unrecognized", changed(|r| {
            r.probe = Some(probe_evidence("web1", &[(22, "UNKNOWN:ssh-key:0123456789abcdef", &new(), Binding::ProvedPossession)]));
        })),
        ("replacement fails the profile", changed(|r| r.profile = Profile::Cnsa20Strict)),
        ("another endpoint's key is not a replacement", changed(|r| {
            r.probe = Some(probe_evidence("web1", &[(2222, P384, &new(), Binding::ProvedPossession)]));
        })),
        ("an endpoint that had the key was not probed again", changed(|r| {
            r.history.push((Vantage::Probe, DAY, probe_evidence("web1", &[(2222, ED25519, &old(), Binding::ProvedPossession)])));
        })),
        // 4. Not in use by another host.
        ("db1 shares the key", changed(|r| r.db1 = vec![(ED25519, old(), Binding::Configured)])),
        ("db1, outside this report, shares the key", changed(|r| r.db1 = vec![(ED25519, old(), Binding::Configured)]).and(|r| r.pass_db1 = false)),
    ];
    for (name, r) in cases {
        let links = r.links();
        let retired = |l: &&KnownHostLink| {
            matches!(l.status, KnownHostStatus::RetiredReadyToRemove | KnownHostStatus::RetiredNeedsReplacementPin)
                || l.advice.to_lowercase().contains("remov")
        };
        assert!(!links.iter().any(|l| retired(&l)), "{name}: {links:#?}");
    }
}

#[test]
fn known_hosts_replacement_must_be_pinned_for_every_file_and_endpoint_with_the_old_key() {
    let client = |pins: &[(&str, &str, &str)]| {
        let mut ev = Evidence::default();
        for (file, alg, fp) in pins {
            observe(&mut ev, "laptop", file, Role::SshKnownHost, key(alg, fp, Binding::Accepted));
        }
        host_eval("laptop", HostMode::Ssh, facts("laptop", true), ev, BTreeMap::new())
    };
    let status = |r: Rotation, c: HostEval| r.links_for(c).iter().map(|l| l.status).collect::<Vec<_>>();
    let (a, b) = ("/home/a/.ssh/known_hosts", "/home/b/.ssh/known_hosts");

    // Two accounts on one client: b's trust does not protect a.
    let one = [(a, ED25519, old()), (b, ED25519, old()), (b, P384, new())];
    let both = [one.to_vec(), vec![(a, P384, new())]].concat();
    let as_client = |v: &[(&str, &str, String)]| client(&v.iter().map(|(f, g, k)| (*f, *g, k.as_str())).collect::<Vec<_>>());
    assert_eq!(status(Rotation::default(), as_client(&one)), [KnownHostStatus::RetiredNeedsReplacementPin]);
    assert_eq!(status(Rotation::default(), as_client(&both)), [KnownHostStatus::RetiredReadyToRemove]);

    // A revoked pin is not trust.
    let mut revoked = as_client(&[(a, ED25519, old())]);
    let mut ev = Evidence::default();
    observe(&mut ev, "laptop", a, Role::SshKnownHost, key(P384, &new(), Binding::Revoked));
    revoked.local.as_mut().unwrap().snapshot.observations.extend(ev.observations);
    assert_eq!(status(Rotation::default(), revoked), [KnownHostStatus::RetiredNeedsReplacementPin]);

    // Two servers on web1 had the old key and now have one each.
    let new2 = sha256_hex(b"new2");
    let two_endpoints = || {
        changed(|r| {
            let had = |p| (p, ED25519, old());
            let keys = [had(22), had(2222)];
            let keys: Vec<_> = keys.iter().map(|(p, a, f)| (*p, *a, f.as_str(), Binding::ProvedPossession)).collect();
            r.history[0].2 = probe_evidence("web1", &keys);
            r.probe = Some(probe_evidence("web1", &[
                (22, P384, &new(), Binding::ProvedPossession),
                (2222, P384, &new2, Binding::ProvedPossession),
            ]));
        })
    };
    let one = [(a, ED25519, old()), (a, P384, new())];
    let both = [one.to_vec(), vec![(a, P384, new2.clone())]].concat();
    assert_eq!(status(two_endpoints(), as_client(&one)), [KnownHostStatus::RetiredNeedsReplacementPin]);
    assert_eq!(status(two_endpoints(), as_client(&both)), [KnownHostStatus::RetiredReadyToRemove]);
}

#[test]
fn known_hosts_believes_the_probe_over_the_client_about_a_keys_algorithm() {
    let dir = Dir::new();
    let mut store = dir.store();
    let fp = sha256_hex(b"k");
    commit(&mut store, "web1", Vantage::Probe, 1000, true, None, probe_evidence("web1", &[(22, P384, &fp, Binding::ProvedPossession)]));
    let hosts = [fixture_known_hosts("liar", vec![(ED25519, &fp, Role::SshKnownHost)]), fixture_from_store(&store, "web1")];
    let links = |p| compute_known_hosts_joins(&store, &hosts, p, 1100, 7 * DAY);

    assert_eq!(links(Profile::ImmediateHybrid), []);
    // Strict rejects the key web1 really has.
    let strict = links(Profile::Cnsa20Strict);
    assert_eq!(strict.len(), 1);
    assert_eq!((strict[0].status, strict[0].algorithm.as_str()), (KnownHostStatus::ActiveConfirmed, P384));
}

/// web1 and web2 shared the host key `old`, and each replaced it.
struct SharedRotation {
    web2: FleetHost,
    web2_local: Option<Evidence>,
    web2_probe: Evidence,
    web2_at: i64,
    /// Whether the caller passes web2 to the join.
    pass_web2: bool,
}

fn new2() -> String {
    sha256_hex(b"new2")
}

impl Default for SharedRotation {
    fn default() -> SharedRotation {
        SharedRotation {
            web2: fleet_host("web2", HostMode::Ssh),
            web2_local: Some(local_evidence("web2", &[(P384, &new2(), Binding::Configured)])),
            web2_probe: probe_evidence("web2", &[(22, P384, &new2(), Binding::ProvedPossession)]),
            web2_at: 3 * DAY,
            pass_web2: true,
        }
    }
}

impl SharedRotation {
    fn with(f: impl FnOnce(&mut SharedRotation)) -> SharedRotation {
        let mut r = SharedRotation::default();
        f(&mut r);
        r
    }
    /// Links from `client`, which pins `old` and these replacements.
    fn links(self, client: &str, replacements: &[String]) -> Vec<KnownHostLink> {
        let dir = Dir::new();
        let mut s = dir.store();
        for id in ["web1", "web2"] {
            commit(&mut s, id, Vantage::Probe, DAY, true, None, probe_evidence(id, &[(22, ED25519, &old(), Binding::ProvedPossession)]));
        }
        commit(&mut s, "web1", Vantage::Local, 3 * DAY, true, None, local_evidence("web1", &[(P384, &new(), Binding::Configured)]));
        commit(&mut s, "web1", Vantage::Probe, 3 * DAY, true, None, probe_evidence("web1", &[(22, P384, &new(), Binding::ProvedPossession)]));
        if let Some(ev) = self.web2_local {
            commit(&mut s, "web2", Vantage::Local, self.web2_at, true, None, ev);
        }
        commit(&mut s, "web2", Vantage::Probe, self.web2_at, true, None, self.web2_probe);
        s.upsert_fleet_host(&self.web2).unwrap();

        let (old, mut pins) = (old(), vec![]);
        pins.push((ED25519, &old, Role::SshKnownHost));
        pins.extend(replacements.iter().map(|fp| (P384, fp, Role::SshKnownHost)));
        let mut client = fixture_known_hosts(client, pins);
        let mut hosts = vec![fixture_from_store(&s, "web1")];
        if client.host.id == "web2" {
            let mut web2 = fixture_from_store(&s, "web2");
            web2.local.as_mut().unwrap().snapshot.observations.extend(client.local.unwrap().snapshot.observations);
            client = web2;
        } else if self.pass_web2 {
            hosts.push(fixture_from_store(&s, "web2"));
        }
        hosts.push(client);
        compute_known_hosts_joins(&s, &hosts, Profile::ImmediateHybrid, 9 * DAY, 7 * DAY)
    }
}

fn statuses(links: &[KnownHostLink]) -> Vec<(&str, KnownHostStatus)> {
    links.iter().map(|l| (l.server_host.as_str(), l.status)).collect()
}

#[test]
fn known_hosts_keeps_a_shared_pin_until_every_servers_replacement_is_pinned() {
    use KnownHostStatus::{RetiredNeedsReplacementPin as NeedsPin, RetiredReadyToRemove as Ready};
    let both = [new(), new2()];
    for pinned in [&both[..0], &both[..1], &both[1..]] {
        let links = SharedRotation::default().links("laptop", pinned);
        assert_eq!(statuses(&links), [("web1", NeedsPin), ("web2", NeedsPin)]);
        // Following either server's advice must be safe for the other.
        assert_eq!(links[0].advice, links[1].advice);
        assert!(links[0].advice.contains("web1 (SHA256:") && links[0].advice.contains("web2 (SHA256:"), "{}", links[0].advice);
        assert_eq!([&links[0].replacement_fingerprints, &links[1].replacement_fingerprints], [&[new()], &[new2()]]);
    }
    let links = SharedRotation::default().links("laptop", &both);
    assert_eq!(statuses(&links), [("web1", Ready), ("web2", Ready)]);

    // The same holds if web2 is outside this report, though it gets no link.
    let outside = || SharedRotation::with(|r| r.pass_web2 = false);
    let links = outside().links("laptop", &both[..1]);
    assert_eq!(statuses(&links), [("web1", NeedsPin)]);
    assert!(links[0].advice.contains("web2 (SHA256:"), "{}", links[0].advice);
    assert_eq!(statuses(&outside().links("laptop", &both)), [("web1", Ready)]);
    // And if web2 is itself the client.
    assert_eq!(statuses(&SharedRotation::default().links("web2", &both[..1])), [("web1", NeedsPin)]);
    assert_eq!(statuses(&SharedRotation::default().links("web2", &both)), [("web1", Ready)]);
}

#[test]
fn known_hosts_keeps_a_shared_pin_while_any_servers_retirement_is_unobserved() {
    let both = [new(), new2()];
    type Change = fn(&mut SharedRotation);
    let cases: [(&str, Change); 5] = [
        ("stale", |r| r.web2_at = 2 * DAY - 1),
        ("partial local scan", |r| gap(r.web2_local.as_mut().unwrap(), "web2")),
        ("partial probe", |r| gap(&mut r.web2_probe, "web2--probe-ssh-22-abcdef")),
        ("no local scan", |r| r.web2_local = None),
        ("probe-only", |r| r.web2.mode = HostMode::ProbeOnly),
    ];
    for (name, change) in cases {
        for pass_web2 in [true, false] {
            let mut r = SharedRotation::with(change);
            r.pass_web2 = pass_web2;
            assert_eq!(r.links("laptop", &both), [], "{name}, passed: {pass_web2}");
        }
    }
    // Nor does a client that once used the key itself get to skip the proof.
    assert_eq!(SharedRotation::with(|r| r.web2_at = 2 * DAY - 1).links("web2", &both), []);
    // A host removed from the fleet does not block.
    let removed = SharedRotation::with(|r| r.web2.active = false).links("laptop", &both[..1]);
    assert_eq!(statuses(&removed), [("web1", KnownHostStatus::RetiredReadyToRemove)]);
}
