use pqc_core::evidence::{
    ArchKind, Binding, Check, Evidence, Facts, HostFacts, InitSystem, OsKind, Reason, Role, Snapshot, context,
};
use pqc_core::fleet::{FleetHost, HostAttempt, HostMode, Vantage};
use pqc_core::policy::{Assessment, Policy, evaluate};
use pqc_core::scope::{Inventory, LIMITS, Mode, Plan, ProbeEndpoint, Target, Transport};
use pqc_core::store::{Store, StoreError};
use pqc_core::{Profile, canonical, hash, sha256_hex};
use serde_json::json;
use std::path::PathBuf;

/// A scratch directory, removed on drop.
struct Dir(PathBuf);

impl Dir {
    fn new(name: &str) -> Dir {
        let dir = std::env::temp_dir().join(format!("pqc-fleet-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Dir(dir)
    }
    fn db(&self) -> PathBuf {
        self.0.join("pqc.db")
    }
    fn store(&self) -> Store {
        Store::open(&self.db()).unwrap()
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn dummy_facts(name: &str) -> HostFacts {
    HostFacts {
        hostname: name.into(),
        os: OsKind::Linux,
        arch: ArchKind::X86_64,
        is_root: true,
        init_system: InitSystem::Systemd,
        crypto_policies: false,
        home_dir: Some("/root".into()),
    }
}

fn host(id: &str, mode: HostMode) -> FleetHost {
    FleetHost {
        id: id.into(),
        ssh_target: (mode == HostMode::Ssh).then(|| id.into()),
        mode,
        probe_endpoints: vec![],
        default_sudo: false,
        remote_bin: None,
        active: true,
        added_at: 100,
    }
}

struct Scan {
    inv: Inventory,
    plan: Plan,
    snap: Snapshot,
    assess: Assessment,
}

fn seal(targets: &[&str], ev: Evidence) -> Scan {
    let inv = Inventory {
        v: 1,
        targets: targets
            .iter()
            .map(|id| Target { id: (*id).into(), owner: "ops".into(), modes: vec![Mode::Imported], local: None, endpoint: None })
            .collect(),
    };
    let plan = Plan {
        targets: targets.iter().map(|t| t.to_string()).collect(),
        local: true,
        active: false,
        policy_hash: Policy::embedded().hash.clone(),
        tls_client: "none".into(),
        limits: LIMITS,
    };
    let snap = Snapshot::seal(inv.hash(), hash("pqc/plan/v1", &plan), inv.targets.clone(), ev);
    let assess = evaluate(&snap, Policy::embedded(), Profile::ImmediateHybrid);
    Scan { inv, plan, snap, assess }
}

/// A scan of `targets` in which an RSA key is accepted on `targets[0]`.
fn scan(targets: &[&str]) -> Scan {
    seal(targets, evidence(targets[0]))
}

fn evidence(target: &str) -> Evidence {
    let mut ev = Evidence::default();
    let ctx = context("file", &["/x/authorized_keys"]);
    ev.observe(target, &ctx, "/x/authorized_keys:1", Role::SshUserAuth, Facts::Key {
        algorithm: "ssh-key:ssh-rsa".into(),
        bits: Some(2048),
        fingerprint: sha256_hex(b"key"),
        binding: Binding::Accepted,
        set: Some(ctx.clone()),
    });
    ev.cover(target, &ctx, "/x/authorized_keys:9", Check::ArtifactParse, true, false, Reason::ParseError);
    ev
}

fn commit(s: &mut Store, host: &str, v: Vantage, digest: Option<&str>, req: &str, at: i64, scan: &Scan) -> Result<i64, StoreError> {
    let digest = digest.map(|d| sha256_hex(d.as_bytes()));
    s.commit_host_snapshot(
        host, v, digest.as_ref(), &dummy_facts(host), req, &sha256_hex(b"request"), at, &scan.inv, &scan.plan,
        &scan.snap, &scan.assess,
    )
}

#[test]
fn fleet_store_tracks_per_host_vantages_and_dedups_imports() {
    let dir = Dir::new("store");
    let mut store = dir.store();

    store
        .upsert_fleet_host(&FleetHost {
            id: "web1".into(),
            ssh_target: Some("web1".into()),
            mode: HostMode::Ssh,
            probe_endpoints: vec![],
            default_sudo: true,
            remote_bin: None,
            active: true,
            added_at: 100,
        })
        .unwrap();

    let Scan { inv, plan, snap, assess } = seal(&["web1"], Evidence::default());
    let digest = sha256_hex(b"bundle-1");

    let id1 = store
        .commit_host_snapshot("web1", Vantage::Local, Some(&digest), &dummy_facts("web1"), "req-1", &digest, 200, &inv, &plan, &snap, &assess)
        .unwrap();
    // Re-importing same bundle_digest returns existing snapshot_id idempotently
    let id2 = store
        .commit_host_snapshot("web1", Vantage::Local, Some(&digest), &dummy_facts("web1"), "req-2", &digest, 200, &inv, &plan, &snap, &assess)
        .unwrap();
    assert_eq!(id1, id2);

    // Unscoped local history excludes remote fleet snapshots
    assert!(store.local_only_history().unwrap().is_empty());

    // Target ownership collision guard: another host trying to claim target "web1" must fail
    store
        .upsert_fleet_host(&FleetHost {
            id: "web2".into(),
            ssh_target: Some("web2".into()),
            mode: HostMode::Ssh,
            probe_endpoints: vec![],
            default_sudo: false,
            remote_bin: None,
            active: true,
            added_at: 101,
        })
        .unwrap();
    let err = store
        .commit_host_snapshot("web2", Vantage::Local, None, &dummy_facts("web2"), "req-3", &sha256_hex(b"b2"), 201, &inv, &plan, &snap, &assess)
        .unwrap_err();
    assert!(matches!(err, StoreError::Conflict("TARGET_ID_COLLISION")));
    // Nothing of the refused snapshot was written.
    assert_eq!(store.history().unwrap().len(), 1);
    assert!(store.request("req-3").unwrap().is_none());
    assert!(store.latest_host_snapshot("web2", Vantage::Local).unwrap().is_none());
}

#[test]
fn v1_database_is_upgraded_in_place() {
    let dir = Dir::new("upgrade");
    {
        let c = rusqlite::Connection::open(dir.db()).unwrap();
        c.execute_batch(include_str!("../migrations/0001_init.sql")).unwrap();
        c.execute(
            "INSERT INTO snapshot(request_id, request_hash, captured_at, inventory, plan, evidence_hash, state)
             VALUES ('r', 'h', 5, '{}', '{}', 'e', 'complete')",
            [],
        )
        .unwrap();
        c.pragma_update(None, "user_version", 1).unwrap();
    }
    let mut s = dir.store();
    assert_eq!(s.local_only_history().unwrap().len(), 1);
    s.upsert_fleet_host(&host("web1", HostMode::Ssh)).unwrap();
    drop(s);
    assert_eq!(dir.store().list_fleet_hosts(false).unwrap().len(), 1);
    let c = rusqlite::Connection::open(dir.db()).unwrap();
    assert!(c.pragma_query_value(None, "user_version", |r| r.get::<_, i64>(0)).unwrap() >= 2);
}

#[test]
fn roster_hosts_round_trip() {
    let dir = Dir::new("roster");
    let mut s = dir.store();
    let mut web = FleetHost {
        probe_endpoints: vec![ProbeEndpoint {
            transport: Transport::Tls,
            host: "web.example.org".into(),
            port: 8443,
            sni: Some("www.example.org".into()),
        }],
        default_sudo: true,
        remote_bin: Some("/opt/pqc".into()),
        ..host("web1", HostMode::Ssh)
    };
    s.upsert_fleet_host(&web).unwrap();
    for (id, mode) in [("airgap", HostMode::Import), ("laptop", HostMode::Local), ("nas", HostMode::ProbeOnly)] {
        s.upsert_fleet_host(&host(id, mode)).unwrap();
        assert_eq!(s.get_fleet_host(id).unwrap(), Some(host(id, mode)));
    }
    assert_eq!(s.get_fleet_host("web1").unwrap().as_ref(), Some(&web));
    assert_eq!(s.get_fleet_host("nope").unwrap(), None);

    // Re-adding updates the host but not when it was first added.
    web.ssh_target = Some("root@web1".into());
    s.upsert_fleet_host(&FleetHost { added_at: 999, ..web.clone() }).unwrap();
    assert_eq!(s.get_fleet_host("web1").unwrap().as_ref(), Some(&web));

    // Removal hides a host without forgetting it.
    s.deactivate_fleet_host("nas").unwrap();
    let ids = |v: Vec<FleetHost>| v.into_iter().map(|h| h.id).collect::<Vec<_>>();
    assert_eq!(ids(s.list_fleet_hosts(false).unwrap()), ["airgap", "laptop", "web1"]);
    assert_eq!(ids(s.list_fleet_hosts(true).unwrap()), ["airgap", "laptop", "nas", "web1"]);
    assert!(!s.get_fleet_host("nas").unwrap().unwrap().active);
    s.upsert_fleet_host(&host("nas", HostMode::ProbeOnly)).unwrap();
    assert!(s.get_fleet_host("nas").unwrap().unwrap().active);

    assert!(matches!(s.deactivate_fleet_host("nope"), Err(StoreError::NotFound("UNKNOWN_HOST"))));
    for bad in ["", "Web1", "web--1", "this-machine", "web1-"] {
        assert!(matches!(s.upsert_fleet_host(&host(bad, HostMode::Ssh)), Err(StoreError::Invalid(_))), "{bad:?}");
    }
}

#[test]
fn latest_attempt_is_kept_per_vantage() {
    let dir = Dir::new("attempt");
    let mut s = dir.store();
    s.upsert_fleet_host(&host("web1", HostMode::Ssh)).unwrap();
    assert_eq!(s.host_attempts("web1").unwrap(), []);
    s.record_host_attempt("web1", Vantage::Probe, 10, None).unwrap();
    s.record_host_attempt("web1", Vantage::Local, 10, None).unwrap();
    s.record_host_attempt("web1", Vantage::Local, 20, Some("timed out")).unwrap();
    // A slower run that started earlier does not hide the newer failure.
    s.record_host_attempt("web1", Vantage::Local, 15, None).unwrap();
    let at = |vantage, attempted_at, error: Option<&str>| HostAttempt {
        host_id: "web1".into(),
        vantage,
        attempted_at,
        error: error.map(Into::into),
    };
    assert_eq!(s.host_attempts("web1").unwrap(), [at(Vantage::Local, 20, Some("timed out")), at(Vantage::Probe, 10, None)]);
    s.record_host_attempt("web1", Vantage::Local, 30, None).unwrap();
    assert_eq!(s.host_attempts("web1").unwrap()[0], at(Vantage::Local, 30, None));
    assert!(matches!(s.record_host_attempt("nope", Vantage::Local, 1, None), Err(StoreError::NotFound("UNKNOWN_HOST"))));
}

#[test]
fn latest_and_previous_follow_capture_time_within_a_vantage() {
    let dir = Dir::new("latest");
    let mut s = dir.store();
    s.upsert_fleet_host(&host("web1", HostMode::Ssh)).unwrap();
    s.upsert_fleet_host(&host("web2", HostMode::Ssh)).unwrap();
    let (web1, probe, web2) = (scan(&["web1"]), scan(&["web1--probe-ssh-22-abcdef"]), scan(&["web2"]));
    let mid = commit(&mut s, "web1", Vantage::Local, Some("mid"), "r1", 200, &web1).unwrap();
    let new = commit(&mut s, "web1", Vantage::Local, Some("new"), "r2", 300, &web1).unwrap();
    let p = commit(&mut s, "web1", Vantage::Probe, None, "r3", 400, &probe).unwrap();
    let other = commit(&mut s, "web2", Vantage::Local, None, "r4", 250, &web2).unwrap();
    // Imported last, captured first.
    let old = commit(&mut s, "web1", Vantage::Local, Some("old"), "r5", 100, &web1).unwrap();
    // Captured in the same second as `new`, committed later.
    let tie = commit(&mut s, "web1", Vantage::Local, Some("tie"), "r6", 300, &web1).unwrap();

    let latest = |h: &str, v| s.latest_host_snapshot(h, v).unwrap().map(|m| m.snapshot_id);
    assert_eq!(latest("web1", Vantage::Local), Some(tie));
    assert_eq!(latest("web1", Vantage::Probe), Some(p));
    assert_eq!(latest("web2", Vantage::Local), Some(other));
    assert_eq!(latest("web2", Vantage::Probe), None);
    assert_eq!(latest("nope", Vantage::Local), None);

    let previous = |id| s.previous_host_snapshot(id).unwrap().map(|m| m.snapshot_id);
    assert_eq!(previous(tie), Some(new));
    assert_eq!(previous(new), Some(mid));
    assert_eq!(previous(mid), Some(old));
    assert_eq!(previous(old), None);
    assert_eq!(previous(p), None);
    assert!(matches!(s.previous_host_snapshot(999), Err(StoreError::NotFound("HOST_SNAPSHOT_NOT_FOUND"))));

    let all = s.host_snapshots_for_history("web1", Vantage::Local).unwrap();
    assert_eq!(all.iter().map(|m| m.snapshot_id).collect::<Vec<_>>(), [tie, new, mid, old]);
    assert!(all.iter().all(|m| m.host_id == "web1" && m.vantage == Vantage::Local));

    // The snapshot itself reads back through the existing APIs.
    assert_eq!(canonical(&s.snapshot(mid).unwrap().snapshot), canonical(&web1.snap));
    assert!(!web1.assess.findings.is_empty());
    let a = s.assessment(mid, Profile::ImmediateHybrid, &Policy::embedded().hash).unwrap().unwrap();
    assert_eq!(canonical(&a), canonical(&web1.assess));
}

#[test]
fn bundle_metadata_is_reloaded_with_the_snapshot() {
    let dir = Dir::new("meta");
    let mut s = dir.store();
    s.upsert_fleet_host(&host("web1", HostMode::Ssh)).unwrap();
    let c = scan(&["web1"]);
    let plain = commit(&mut s, "web1", Vantage::Local, None, "r1", 100, &c).unwrap();
    let meta = json!({"service_bindings": [{"unit": "sshd"}], "observations": {"a": "PRIVATE_KEY_CONTAINER"}});
    let digest = sha256_hex(b"bundle");
    let rich = s
        .commit_host_snapshot_with_meta(
            "web1", Vantage::Local, Some(&digest), &dummy_facts("web1"), Some(&meta), "r2", &digest, 200, &c.inv,
            &c.plan, &c.snap, &c.assess,
        )
        .unwrap();

    let m = s.host_snapshot_meta(rich).unwrap().unwrap();
    assert_eq!((m.snapshot_id, m.host_id.as_str(), m.vantage, m.captured_at), (rich, "web1", Vantage::Local, 200));
    assert_eq!(m.bundle_digest, Some(digest));
    assert_eq!(m.host_facts, dummy_facts("web1"));
    assert_eq!(m.bundle_meta, meta);
    assert_eq!(s.latest_host_snapshot("web1", Vantage::Local).unwrap(), Some(m));

    let m = s.host_snapshot_meta(plain).unwrap().unwrap();
    assert_eq!((m.bundle_digest, m.bundle_meta), (None, json!({})));
    assert_eq!(s.host_snapshot_meta(999).unwrap(), None);
}

#[test]
fn import_dedup_is_per_host_and_live_scans_always_append() {
    let dir = Dir::new("dedup");
    let mut s = dir.store();
    s.upsert_fleet_host(&host("web1", HostMode::Ssh)).unwrap();
    s.upsert_fleet_host(&host("web2", HostMode::Ssh)).unwrap();
    let (web1, web2) = (scan(&["web1"]), scan(&["web2"]));
    let a = commit(&mut s, "web1", Vantage::Local, Some("b"), "r1", 100, &web1).unwrap();
    let b = commit(&mut s, "web2", Vantage::Local, Some("b"), "r2", 100, &web2).unwrap();
    assert_ne!(a, b);
    // A local bundle's digest cannot stand in for a probe.
    let r = commit(&mut s, "web1", Vantage::Probe, Some("b"), "r3", 100, &web1);
    assert!(matches!(r, Err(StoreError::Conflict("VANTAGE_MISMATCH"))));
    // Unchanged live scans append, so the host's age resets.
    let c = commit(&mut s, "web1", Vantage::Local, None, "r4", 200, &web1).unwrap();
    let d = commit(&mut s, "web1", Vantage::Local, None, "r5", 300, &web1).unwrap();
    assert!(c != a && d != c);
    assert_eq!(s.latest_host_snapshot("web1", Vantage::Local).unwrap().unwrap().snapshot_id, d);
}

#[test]
fn request_ids_are_idempotent_only_for_the_same_host_and_vantage() {
    let dir = Dir::new("request");
    let mut s = dir.store();
    s.upsert_fleet_host(&host("web1", HostMode::Ssh)).unwrap();
    s.upsert_fleet_host(&host("web2", HostMode::Ssh)).unwrap();
    let (web1, web2) = (scan(&["web1"]), scan(&["web2"]));
    let id = commit(&mut s, "web1", Vantage::Local, None, "r1", 100, &web1).unwrap();
    assert_eq!(commit(&mut s, "web1", Vantage::Local, None, "r1", 100, &web1).unwrap(), id);
    for (h, v, c) in [("web2", Vantage::Local, &web2), ("web1", Vantage::Probe, &web1)] {
        let r = commit(&mut s, h, v, None, "r1", 100, c);
        assert!(matches!(r, Err(StoreError::Conflict("REQUEST_ID_CONFLICT"))));
    }
    // A plain scan's request id never turns into a host snapshot.
    let plain = scan(&["laptop"]);
    s.commit_scan("r2", &sha256_hex(b"request"), 100, &plain.inv, &plain.plan, &plain.snap, &plain.assess).unwrap();
    let r = commit(&mut s, "web1", Vantage::Local, None, "r2", 100, &web1);
    assert!(matches!(r, Err(StoreError::Conflict("REQUEST_ID_CONFLICT"))));
}

#[test]
fn a_host_cannot_write_evidence_about_another_hosts_targets() {
    let dir = Dir::new("collision");
    let mut s = dir.store();
    s.upsert_fleet_host(&host("web1", HostMode::Ssh)).unwrap();
    s.upsert_fleet_host(&host("web2", HostMode::Ssh)).unwrap();
    let listener = "web1--ssh-22-abcdef";
    let web1 = scan(&["web1", listener]);
    commit(&mut s, "web1", Vantage::Local, None, "r1", 100, &web1).unwrap();
    // The owner may keep scanning its targets, from either vantage.
    commit(&mut s, "web1", Vantage::Local, None, "r2", 101, &web1).unwrap();
    commit(&mut s, "web1", Vantage::Probe, None, "r3", 102, &web1).unwrap();

    // Any one claimed target is enough.
    let r = commit(&mut s, "web2", Vantage::Local, None, "r4", 103, &scan(&["web2", listener]));
    assert!(matches!(r, Err(StoreError::Conflict("TARGET_ID_COLLISION"))));
    // Evidence about a target the inventory does not declare.
    let r = commit(&mut s, "web2", Vantage::Local, None, "r5", 103, &seal(&["web2"], evidence("web1")));
    assert!(matches!(r, Err(StoreError::Invalid(_))));
    // Removing the owner does not release its targets.
    s.deactivate_fleet_host("web1").unwrap();
    let r = commit(&mut s, "web2", Vantage::Local, None, "r6", 103, &scan(&["web1"]));
    assert!(matches!(r, Err(StoreError::Conflict("TARGET_ID_COLLISION"))));
    assert_eq!(s.targets().unwrap().len(), 2);

    let r = commit(&mut s, "nope", Vantage::Local, None, "r7", 103, &scan(&["nope"]));
    assert!(matches!(r, Err(StoreError::NotFound("UNKNOWN_HOST"))));
    commit(&mut s, "web2", Vantage::Local, None, "r8", 104, &scan(&["web2"])).unwrap();
}

#[test]
fn local_history_is_this_machine_only() {
    let dir = Dir::new("local");
    let mut s = dir.store();
    s.upsert_fleet_host(&host("laptop", HostMode::Local)).unwrap();
    let laptop = scan(&["laptop"]);
    let plain = s.commit_scan("r1", &"h".into(), 300, &laptop.inv, &laptop.plan, &laptop.snap, &laptop.assess).unwrap();
    // The fleet's local host shares target IDs with plain scans.
    let local = commit(&mut s, "laptop", Vantage::Local, None, "r2", 200, &laptop).unwrap();
    // Its endpoints seen over the network are not the machine itself.
    commit(&mut s, "laptop", Vantage::Probe, None, "r3", 500, &scan(&["laptop--probe-ssh-22-abcdef"])).unwrap();
    for (i, mode) in [HostMode::Ssh, HostMode::Import, HostMode::ProbeOnly].into_iter().enumerate() {
        let id = format!("remote{i}");
        s.upsert_fleet_host(&host(&id, mode)).unwrap();
        commit(&mut s, &id, Vantage::Probe, None, &format!("remote-{i}"), 400, &scan(&[&id])).unwrap();
        s.deactivate_fleet_host(&id).unwrap();
    }
    let ids: Vec<i64> = s.local_only_history().unwrap().iter().map(|e| e.snapshot_id).collect();
    assert_eq!(ids, [local, plain]);
    assert_eq!(s.history().unwrap().len(), 6);
    assert_eq!(s.local_targets().unwrap().iter().map(|t| t.id.as_str()).collect::<Vec<_>>(), ["laptop"]);
}

fn commit_plain(s: &mut Store, req: &str, scan: &Scan) -> Result<i64, StoreError> {
    s.commit_scan(req, &sha256_hex(b"request"), 100, &scan.inv, &scan.plan, &scan.snap, &scan.assess)
}

/// A decision about one machine must never apply to another that happens to
/// have the same name.
#[test]
fn remote_hosts_and_standalone_scans_cannot_share_targets() {
    let dir = Dir::new("standalone");
    let mut s = dir.store();
    for (id, mode) in [("ssh1", HostMode::Ssh), ("import1", HostMode::Import), ("probe1", HostMode::ProbeOnly)] {
        // Standalone first. A host already in the roster is caught on commit.
        s.upsert_fleet_host(&host(id, mode)).unwrap();
        let (own, listener) = (scan(&[id]), format!("{id}--ssh-22-abcdef"));
        commit_plain(&mut s, &format!("plain-{id}"), &own).unwrap();
        let r = commit(&mut s, id, Vantage::Local, None, &format!("r1-{id}"), 100, &scan(&[&listener, id]));
        assert!(matches!(r, Err(StoreError::Conflict("TARGET_ID_COLLISION"))), "{id}");
        assert!(s.request(&format!("r1-{id}")).unwrap().is_none());
        // The host is free to have other targets, which are then its own.
        commit(&mut s, id, Vantage::Local, None, &format!("r2-{id}"), 100, &scan(&[&listener])).unwrap();
        let r = commit_plain(&mut s, &format!("plain2-{id}"), &scan(&["other", &listener]));
        assert!(matches!(r, Err(StoreError::Conflict("TARGET_ID_COLLISION"))), "{id}");
        assert!(s.request(&format!("plain2-{id}")).unwrap().is_none());
        // Even once the host is removed.
        s.deactivate_fleet_host(id).unwrap();
        let r = commit_plain(&mut s, &format!("plain3-{id}"), &scan(&[&listener]));
        assert!(matches!(r, Err(StoreError::Conflict("TARGET_ID_COLLISION"))), "{id}");
        // A standalone scan may be repeated, and retried.
        let again = commit_plain(&mut s, &format!("plain4-{id}"), &own).unwrap();
        assert_eq!(commit_plain(&mut s, &format!("plain4-{id}"), &own).unwrap(), again);
    }
}

/// The fleet's local host is the machine standalone scans are of.
#[test]
fn the_local_host_shares_targets_with_standalone_scans() {
    let dir = Dir::new("continuity");
    let mut s = dir.store();
    s.upsert_fleet_host(&host("laptop", HostMode::Local)).unwrap();
    s.upsert_fleet_host(&host("web1", HostMode::Ssh)).unwrap();
    let laptop = scan(&["laptop"]);
    commit_plain(&mut s, "p1", &laptop).unwrap();
    commit(&mut s, "laptop", Vantage::Local, None, "r1", 100, &laptop).unwrap();
    commit_plain(&mut s, "p2", &laptop).unwrap();
    // But not with other hosts.
    let r = commit(&mut s, "web1", Vantage::Local, None, "r2", 100, &laptop);
    assert!(matches!(r, Err(StoreError::Conflict("TARGET_ID_COLLISION"))));
    commit(&mut s, "web1", Vantage::Local, None, "r3", 100, &scan(&["web1"])).unwrap();
    let r = commit(&mut s, "laptop", Vantage::Local, None, "r4", 100, &scan(&["laptop", "web1"]));
    assert!(matches!(r, Err(StoreError::Conflict("TARGET_ID_COLLISION"))));
}

#[test]
fn a_host_never_changes_between_local_and_remote() {
    let dir = Dir::new("mode");
    let mut s = dir.store();
    s.upsert_fleet_host(&host("web1", HostMode::Ssh)).unwrap();
    s.upsert_fleet_host(&host("laptop", HostMode::Local)).unwrap();
    s.deactivate_fleet_host("web1").unwrap();
    for (id, mode) in [("web1", HostMode::Local), ("laptop", HostMode::Ssh), ("laptop", HostMode::Import)] {
        let before = s.get_fleet_host(id).unwrap();
        let r = s.upsert_fleet_host(&host(id, mode));
        assert!(matches!(r, Err(StoreError::Conflict("HOST_MODE_CONFLICT"))), "{id}");
        assert_eq!(s.get_fleet_host(id).unwrap(), before);
    }
    for mode in [HostMode::Import, HostMode::ProbeOnly, HostMode::Ssh] {
        s.upsert_fleet_host(&host("web1", mode)).unwrap();
    }
    s.upsert_fleet_host(&host("laptop", HostMode::Local)).unwrap();

    // A name standalone scans already use could never be scanned remotely.
    commit_plain(&mut s, "p1", &scan(&["nas"])).unwrap();
    let r = s.upsert_fleet_host(&host("nas", HostMode::Ssh));
    assert!(matches!(r, Err(StoreError::Conflict("TARGET_ID_COLLISION"))));
    assert_eq!(s.get_fleet_host("nas").unwrap(), None);
    s.upsert_fleet_host(&host("nas", HostMode::Local)).unwrap();
}

#[test]
fn local_targets_are_this_machines_only() {
    let dir = Dir::new("targets");
    let mut s = dir.store();
    s.upsert_fleet_host(&host("laptop", HostMode::Local)).unwrap();
    s.upsert_fleet_host(&host("web1", HostMode::Ssh)).unwrap();
    commit_plain(&mut s, "p1", &scan(&["edge"])).unwrap();
    commit(&mut s, "laptop", Vantage::Local, None, "r1", 100, &scan(&["laptop"])).unwrap();
    commit(&mut s, "web1", Vantage::Local, None, "r2", 100, &scan(&["web1"])).unwrap();
    commit(&mut s, "web1", Vantage::Probe, None, "r3", 100, &scan(&["web1--probe-ssh-22-abcdef"])).unwrap();
    s.deactivate_fleet_host("web1").unwrap();
    let ids = |v: Vec<Target>| v.into_iter().map(|t| t.id).collect::<Vec<_>>();
    assert_eq!(ids(s.local_targets().unwrap()), ["edge", "laptop"]);
    assert_eq!(s.targets().unwrap().len(), 4);
}
