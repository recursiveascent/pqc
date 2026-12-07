use pqc_core::collect::{self, local::LocalMeta};
use pqc_core::evidence::{
    Axis, Binding, Check, Evidence, Facts, ObservationSource, Outcome, Reason, Role, ServiceBinding, Snapshot, context,
};
use pqc_core::policy::Policy;
use pqc_core::scope::{Endpoint, Inventory, LIMITS, LocalSpec, Mode, Plan, Target, Transport, WebConfig, WebServer};
use pqc_core::sha256_hex;
use pqc_core::vantage_drift::{DriftKind, VantageDrift, check_vantage_disagreement, check_vantage_disagreement_report};
use std::fs;

const X25519: &str = "ssh-kex:curve25519-sha256";
const MLKEM: &str = "ssh-kex:mlkem768x25519-sha256";
const SNTRUP: &str = "ssh-kex:sntrup761x25519-sha512";
const SSHD: &str = "sshd://effective-config";
const PROBE: &str = "web1--probe-ssh-22-aaaaaa";
const PROBE_TLS: &str = "web1--probe-tls-443-aaaaaa";

const TLS10: &str = "tls-version:769";
const TLS12: &str = "tls-version:771";
const TLS13: &str = "tls-version:772";
const G_MLKEM: &str = "tls-group:4588";
const G_X25519: &str = "tls-group:29";
const G_P256: &str = "tls-group:23";

fn seal(targets: Vec<Target>, ev: Evidence) -> Snapshot {
    Snapshot::seal(sha256_hex(b"s"), sha256_hex(b"p"), targets, ev)
}

fn endpoint(id: &str, transport: Transport, host: &str, port: u16, sni: Option<&str>) -> Target {
    let ip = "10.0.0.5".parse().unwrap();
    let endpoint = Endpoint { transport, host: host.into(), port, allowed_ips: vec![ip], sni: sni.map(str::to_string) };
    Target { id: id.into(), owner: "ops".into(), modes: vec![Mode::Active], local: None, endpoint: Some(endpoint) }
}

fn offer(row: &str, axis: Axis, alg: &str, outcome: Outcome) -> Facts {
    Facts::Offer { row: row.into(), axis, offered: vec![], selected: Some(alg.into()), outcome }
}

fn host_key(seed: &str, binding: Binding) -> Facts {
    Facts::Key {
        algorithm: "ssh-key:ecdsa-sha2-nistp384".into(),
        bits: Some(384),
        fingerprint: sha256_hex(seed.as_bytes()),
        binding,
        set: None,
    }
}

fn binding(source: ObservationSource, port: u16, sni: Option<&str>, default_server: bool, ambiguous: bool) -> ServiceBinding {
    ServiceBinding { listener_index: None, source, port, sni: sni.map(str::to_string), default_server, ambiguous }
}

fn sshd() -> ServiceBinding {
    binding(ObservationSource::OpensshServer, 22, None, true, false)
}

fn kinds(drifts: &[VantageDrift]) -> Vec<DriftKind> {
    drifts.iter().map(|d| d.kind).collect()
}

// SSH

/// What `sshd -T` says: the key exchanges and host keys configured.
fn ssh_local_ev(kex: &[&str], keys: &[&str]) -> Evidence {
    let mut ev = Evidence::default();
    let ctx = context("sshd-t", &[SSHD]);
    ev.cover("web1", &ctx, SSHD, Check::FileRead, true, true, Reason::Ok);
    for k in kex {
        ev.observe("web1", &ctx, SSHD, Role::SshKex, offer("sshd-T", Axis::Kex, k, Outcome::Configured));
    }
    for k in keys {
        ev.observe("web1", &ctx, &format!("/etc/ssh/{k}.pub"), Role::SshHostKey, host_key(k, Binding::Configured));
    }
    ev
}

/// What an SSH server at `addr` advertises, and the host keys it proves.
fn ssh_probe_ev(ev: &mut Evidence, addr: &str, kex: &[&str], keys: &[&str]) {
    let ctx = context("ssh-endpoint", &[addr]);
    for k in kex {
        ev.observe(PROBE, &ctx, addr, Role::SshKex, offer("ssh-kexinit", Axis::Kex, k, Outcome::Advertised));
    }
    for k in keys {
        ev.observe(PROBE, &ctx, addr, Role::SshHostKey, host_key(k, Binding::ProvedPossession));
    }
}

fn ssh_probe(kex: &[&str], keys: &[&str]) -> Snapshot {
    let mut ev = Evidence::default();
    ssh_probe_ev(&mut ev, "10.0.0.5:22", kex, keys);
    ssh_seal(ev)
}

fn ssh_seal(ev: Evidence) -> Snapshot {
    seal(vec![endpoint(PROBE, Transport::Ssh, "10.0.0.5", 22, None)], ev)
}

fn check(local: Evidence, bindings: &[ServiceBinding], probe: &Snapshot) -> Vec<VantageDrift> {
    check_vantage_disagreement(&seal(vec![], local), bindings, probe, Policy::embedded())
}

#[test]
fn matching_weak_kex_produces_no_vantage_disagreement() {
    assert_eq!(check(ssh_local_ev(&[X25519], &["hk1"]), &[sshd()], &ssh_probe(&[X25519], &["hk1"])), []);
}

#[test]
fn incompatible_kex_or_unlisted_host_key_triggers_vantage_disagreement() {
    let drifts = check(ssh_local_ev(&[MLKEM], &["hk1"]), &[sshd()], &ssh_probe(&[X25519], &["hk2"]));
    assert!(drifts.iter().any(|d| d.kind == DriftKind::AlgorithmMismatch));
    assert!(drifts.iter().any(|d| d.kind == DriftKind::UnlistedHostKey));
    assert!(drifts.iter().all(|d| d.target == PROBE && d.locator == "10.0.0.5:22"));
}

#[test]
fn ssh_is_compared_only_through_one_unambiguous_sshd_binding() {
    let drifts = |b: &[ServiceBinding]| check(ssh_local_ev(&[MLKEM], &["hk1"]), b, &ssh_probe(&[X25519], &["hk2"]));
    assert_eq!(drifts(&[sshd()]).len(), 3);
    let elsewhere = ServiceBinding { port: 2222, ..sshd() };
    assert_eq!(drifts(&[elsewhere.clone(), sshd()]).len(), 3);

    assert_eq!(drifts(&[]), []);
    assert_eq!(drifts(&[elsewhere]), []);
    assert_eq!(drifts(&[ServiceBinding { ambiguous: true, ..sshd() }]), []);
    assert_eq!(drifts(&[sshd(), sshd()]), []);
    assert_eq!(drifts(&[sshd(), ServiceBinding { ambiguous: true, ..sshd() }]), []);
    // Another daemon's claim on the port, alone or beside sshd's.
    let nginx = binding(ObservationSource::WebNginx, 22, None, true, false);
    assert_eq!(drifts(std::slice::from_ref(&nginx)), []);
    assert_eq!(drifts(&[sshd(), nginx]), []);
}

#[test]
fn endpoints_no_configuration_certainly_governs_are_reported_as_skipped() {
    let mut ev = Evidence::default();
    ssh_probe_ev(&mut ev, "10.0.0.5:22", &[X25519], &["hk2"]);
    let targets = vec![
        endpoint(PROBE_TLS, Transport::Tls, "www.example.org", 443, None),
        endpoint(PROBE, Transport::Ssh, "10.0.0.5", 22, None),
        Target { id: "web1".into(), owner: "ops".into(), modes: vec![Mode::Local], local: None, endpoint: None },
    ];
    let (local, probe) = (seal(vec![], ssh_local_ev(&[MLKEM], &["hk1"])), seal(targets, ev));
    let report = |b: &[ServiceBinding]| {
        let (drifts, skipped) = check_vantage_disagreement_report(&local, b, &probe, Policy::embedded());
        assert_eq!(drifts, check_vantage_disagreement(&local, b, &probe, Policy::embedded()));
        (drifts.len(), skipped)
    };
    // Unmapped or ambiguous.
    assert_eq!(report(&[]), (0, vec![PROBE.into(), PROBE_TLS.into()]));
    assert_eq!(report(&[ServiceBinding { ambiguous: true, ..sshd() }]), (0, vec![PROBE.into(), PROBE_TLS.into()]));
    // Compared, whether or not that found anything.
    assert_eq!(report(&[sshd()]), (3, vec![PROBE_TLS.into()]));
    assert_eq!(report(&[nginx(None)]), (0, vec![PROBE.into()]));
    assert_eq!(report(&[sshd(), nginx(None)]), (3, vec![]));
}

#[test]
fn a_probe_of_nothing_is_not_compared() {
    let local = || ssh_local_ev(&[MLKEM], &["hk1"]);
    // Nothing answered, so what the server lacks is unknown.
    assert_eq!(check(local(), &[sshd()], &ssh_seal(Evidence::default())), []);
    // The evidence names no endpoint.
    let mut ev = Evidence::default();
    ssh_probe_ev(&mut ev, "10.0.0.5:22", &[X25519], &["hk2"]);
    assert_eq!(check(local(), &[sshd()], &seal(vec![], ev)), []);
}

#[test]
fn unlisted_host_key_names_the_key() {
    let drifts = check(ssh_local_ev(&[X25519], &["hk1", "hk2"]), &[sshd()], &ssh_probe(&[X25519], &["hk1", "hk3"]));
    assert_eq!(kinds(&drifts), [DriftKind::UnlistedHostKey]);
    assert!(drifts[0].detail.contains(&sha256_hex(b"hk3")), "{}", drifts[0].detail);
}

#[test]
fn only_proved_host_keys_can_be_unlisted() {
    for b in [Binding::Presented, Binding::Advertised] {
        let mut ev = Evidence::default();
        ssh_probe_ev(&mut ev, "10.0.0.5:22", &[X25519], &[]);
        ev.observe(PROBE, &context("ssh-endpoint", &["10.0.0.5:22"]), "10.0.0.5:22", Role::SshHostKey, host_key("hk2", b));
        assert_eq!(check(ssh_local_ev(&[X25519], &["hk1"]), &[sshd()], &ssh_seal(ev)), [], "{b:?}");
    }
}

#[test]
fn only_configured_or_accepted_host_keys_are_listed() {
    let with = |role, b| {
        let mut ev = ssh_local_ev(&[X25519], &["hk1"]);
        ev.observe("web1", &context("file", &["/f"]), "/f", role, host_key("hk2", b));
        check(ev, &[sshd()], &ssh_probe(&[X25519], &["hk2"])).len()
    };
    assert_eq!(with(Role::SshHostKey, Binding::Accepted), 0);
    assert_eq!(with(Role::SshHostKey, Binding::Configured), 0);
    assert_eq!(with(Role::SshHostKey, Binding::Unbound), 1);
    assert_eq!(with(Role::SshHostKey, Binding::Revoked), 1);
    assert_eq!(with(Role::SshClientKey, Binding::Accepted), 1);
    assert_eq!(with(Role::SshKnownHost, Binding::Accepted), 1);
}

#[test]
fn unknown_host_keys_are_not_unlisted() {
    let probe = ssh_probe(&[X25519], &["hk2"]);
    // sshd's host keys were not read at all.
    assert_eq!(check(ssh_local_ev(&[X25519], &[]), &[sshd()], &probe), []);
    // One could not be read, and may be the one proved.
    for (check_, reason) in [(Check::FileRead, Reason::ScopeDenied), (Check::ArtifactParse, Reason::ParseError)] {
        let path = "/etc/ssh/ssh_host_rsa_key.pub";
        let mut ev = ssh_local_ev(&[X25519], &["hk1"]);
        ev.cover("web1", &context("file", &[path]), path, check_, true, false, reason);
        assert_eq!(check(ev, &[sshd()], &probe), []);
    }
    // Unrelated gaps say nothing about host keys.
    let mut ev = ssh_local_ev(&[X25519], &["hk1"]);
    ev.cover("web1", &context("sshd-t", &[SSHD]), "sshd AuthorizedKeysCommand", Check::FileRead, true, false, Reason::DynamicSource);
    assert_eq!(check(ev, &[sshd()], &probe).len(), 1);
}

#[test]
fn ssh_kex_the_configuration_excludes() {
    let drifts = check(ssh_local_ev(&[MLKEM], &["hk1"]), &[sshd()], &ssh_probe(&[MLKEM, X25519], &["hk1"]));
    assert_eq!(kinds(&drifts), [DriftKind::AlgorithmMismatch]);
    assert!(drifts[0].detail.contains(X25519), "{}", drifts[0].detail);
}

#[test]
fn ssh_post_quantum_kex_the_server_lacks() {
    let drifts = check(ssh_local_ev(&[MLKEM, SNTRUP, X25519], &["hk1"]), &[sshd()], &ssh_probe(&[SNTRUP, X25519], &["hk1"]));
    assert_eq!(kinds(&drifts), [DriftKind::AlgorithmMismatch]);
    assert!(drifts[0].detail.contains(MLKEM), "{}", drifts[0].detail);
    // A missing classical method weakens nothing.
    let nist = "ssh-kex:ecdh-sha2-nistp256";
    assert_eq!(check(ssh_local_ev(&[MLKEM, nist], &["hk1"]), &[sshd()], &ssh_probe(&[MLKEM], &["hk1"])), []);
}

#[test]
fn negotiation_markers_and_unrecognized_kex_are_not_excluded() {
    let p = Policy::embedded();
    // sshd adds these to its KEXINIT without `sshd -T` listing them.
    let gss = p.recognize("ssh-kex", "gss-group14-sha256-toWM5Slw5Ew8Mqkay+al2g==");
    let live = [X25519, "ssh-kex:ext-info-s", "ssh-kex:kex-strict-s-v00@openssh.com", &gss];
    assert_eq!(check(ssh_local_ev(&[X25519], &["hk1"]), &[sshd()], &ssh_probe(&live, &["hk1"])), []);
}

#[test]
fn ssh_host_key_algorithms_are_compared_when_the_configuration_lists_them() {
    let (ed, ec) = ("ssh-sig:ssh-ed25519", "ssh-sig:ecdsa-sha2-nistp256");
    let mut ev = Evidence::default();
    ssh_probe_ev(&mut ev, "10.0.0.5:22", &[X25519], &["hk1"]);
    let ctx = context("ssh-endpoint", &["10.0.0.5:22"]);
    for a in [ed, ec] {
        ev.observe(PROBE, &ctx, "10.0.0.5:22", Role::SshHostKey, offer("ssh-kexinit", Axis::SignatureAlgorithm, a, Outcome::Advertised));
    }
    let probe = ssh_seal(ev);
    let with = |role, algs: &[&str]| {
        let mut ev = ssh_local_ev(&[X25519], &["hk1"]);
        for a in algs {
            ev.observe("web1", &context("sshd-t", &[SSHD]), SSHD, role, offer("sshd-T", Axis::SignatureAlgorithm, a, Outcome::Configured));
        }
        check(ev, &[sshd()], &probe)
    };
    assert_eq!(with(Role::SshHostKey, &[]), []);
    assert_eq!(with(Role::SshHostKey, &[ed, ec]), []);
    let drifts = with(Role::SshHostKey, &[ed]);
    assert_eq!(kinds(&drifts), [DriftKind::AlgorithmMismatch]);
    assert!(drifts[0].detail.contains(ec));
    // Algorithms for users' keys do not limit the host's.
    assert_eq!(with(Role::SshUserAuth, &[ed]), []);
}

#[test]
fn the_hosts_probe_of_itself_is_not_configuration() {
    let mut ev = Evidence::default();
    let ctx = context("ssh-endpoint", &["127.0.0.1:22"]);
    ev.observe("web1--ssh-22-bbbbbb", &ctx, "127.0.0.1:22", Role::SshKex, offer("ssh-kexinit", Axis::Kex, MLKEM, Outcome::Advertised));
    ev.observe("web1--ssh-22-bbbbbb", &ctx, "127.0.0.1:22", Role::SshHostKey, host_key("hk1", Binding::ProvedPossession));
    assert_eq!(check(ev, &[sshd()], &ssh_probe(&[X25519], &["hk2"])), []);
}

#[test]
fn unreadable_sshd_settings_exclude_nothing() {
    let mut ev = ssh_local_ev(&[MLKEM], &["hk1"]);
    ev.coverage.clear();
    ev.cover("web1", &context("sshd-t", &[SSHD]), SSHD, Check::FileRead, true, false, Reason::ParseError);
    assert_eq!(check(ev, &[sshd()], &ssh_probe(&[X25519], &["hk1"])), []);
}

#[test]
fn each_address_of_an_endpoint_is_compared_alone() {
    let mut ev = Evidence::default();
    ssh_probe_ev(&mut ev, "10.0.0.5:22", &[MLKEM], &["hk1"]);
    ssh_probe_ev(&mut ev, "10.0.0.6:22", &[X25519], &["hk1"]);
    let drifts = check(ssh_local_ev(&[MLKEM], &["hk1"]), &[sshd()], &ssh_seal(ev));
    assert_eq!(kinds(&drifts), [DriftKind::AlgorithmMismatch; 2]);
    assert!(drifts.iter().all(|d| d.locator == "10.0.0.6:22"), "{drifts:?}");
}

#[test]
fn drifts_are_sorted_and_distinct() {
    let probe = ssh_probe(&[X25519, "ssh-kex:ecdh-sha2-nistp256"], &["hk2", "hk3"]);
    let drifts = check(ssh_local_ev(&[MLKEM], &["hk1"]), &[sshd()], &probe);
    assert_eq!(drifts.len(), 5);
    assert!(drifts.is_sorted());
    let mut rest = drifts.clone();
    rest.dedup();
    assert_eq!(rest, drifts);
}

// TLS

const NGINX: &str = "/etc/nginx/nginx.conf";

/// One server block's explicit TLS settings.
fn block(ev: &mut Evidence, row: &str, line: u32, groups: &[&str], versions: &[&str]) {
    let loc = format!("{NGINX}:{line}");
    let ctx = block_context(line);
    for g in groups {
        ev.observe("web1", &ctx, &loc, Role::TlsKex, offer(row, Axis::Kex, g, Outcome::Configured));
    }
    for v in versions {
        ev.observe("web1", &ctx, &loc, Role::TlsVersion, offer(row, Axis::Version, v, Outcome::Configured));
    }
}

fn block_context(line: u32) -> String {
    context("web-config", &[NGINX, &line.to_string()])
}

fn web(groups: &[&str], versions: &[&str]) -> Evidence {
    let mut ev = Evidence::default();
    block(&mut ev, "nginx", 3, groups, versions);
    ev
}

fn tls_ctx() -> String {
    context("tls-endpoint", &["10.0.0.5:443", "www.example.org"])
}

/// A handshake completed at `version` with `group`.
fn accept(ev: &mut Evidence, row: &str, version: &str, group: &str) {
    let loc = format!("10.0.0.5:443 sni=www.example.org {row}");
    ev.observe(PROBE_TLS, &tls_ctx(), &loc, Role::TlsVersion, offer(row, Axis::Version, version, Outcome::Accepted));
    ev.observe(PROBE_TLS, &tls_ctx(), &loc, Role::TlsKex, offer(row, Axis::Kex, group, Outcome::Accepted));
}

/// A handshake offering only `group` did not complete.
fn refuse(ev: &mut Evidence, group: &str, outcome: Outcome) {
    let row = format!("tls13-group:{}", group.rsplit(':').next().unwrap());
    let loc = format!("10.0.0.5:443 sni=www.example.org {row}");
    let facts = Facts::Offer { row, axis: Axis::Kex, offered: vec![group.into()], selected: None, outcome };
    ev.observe(PROBE_TLS, &tls_ctx(), &loc, Role::TlsKex, facts);
}

fn tls_seal(ev: Evidence) -> Snapshot {
    seal(vec![endpoint(PROBE_TLS, Transport::Tls, "www.example.org", 443, None)], ev)
}

fn tls_probe(accepted: &[(&str, &str)], refused: &[(&str, Outcome)]) -> Snapshot {
    let mut ev = Evidence::default();
    for (i, (version, group)) in accepted.iter().enumerate() {
        accept(&mut ev, &format!("row{i}"), version, group);
    }
    for (group, outcome) in refused {
        refuse(&mut ev, group, *outcome);
    }
    tls_seal(ev)
}

fn nginx(sni: Option<&str>) -> ServiceBinding {
    binding(ObservationSource::WebNginx, 443, sni, true, false)
}

fn check_tls(local: Evidence, probe: &Snapshot) -> Vec<VantageDrift> {
    check(local, &[nginx(Some("www.example.org"))], probe)
}

#[test]
fn matching_weak_tls_produces_no_vantage_disagreement() {
    let probe = tls_probe(&[(TLS13, G_X25519), (TLS12, G_X25519), (TLS10, G_X25519)], &[(G_MLKEM, Outcome::ExplicitNoMatch)]);
    assert_eq!(check_tls(web(&[G_X25519], &[TLS10, TLS12, TLS13]), &probe), []);
}

#[test]
fn tls_versions_and_groups_the_configuration_excludes() {
    // Several handshakes accepting one version are one disagreement.
    let probe = tls_probe(&[(TLS13, G_X25519), (TLS12, G_X25519), (TLS12, G_P256)], &[]);
    let drifts = check_tls(web(&[], &[TLS13]), &probe);
    assert_eq!(kinds(&drifts), [DriftKind::AlgorithmMismatch]);
    assert!(drifts[0].detail.contains(TLS12) && drifts[0].target == PROBE_TLS, "{drifts:?}");
    assert!(drifts[0].locator.starts_with("10.0.0.5:443 "));

    let drifts = check_tls(web(&[G_X25519], &[]), &probe);
    assert_eq!(kinds(&drifts), [DriftKind::AlgorithmMismatch]);
    assert!(drifts[0].detail.contains(G_P256), "{drifts:?}");
}

#[test]
fn tls_settings_left_to_the_library_exclude_nothing() {
    let probe = tls_probe(&[(TLS12, G_P256)], &[(G_MLKEM, Outcome::ExplicitNoMatch)]);
    assert_eq!(check_tls(web(&[], &[]), &probe), []);
    assert_eq!(check_tls(web(&[], &[TLS12]), &probe), []);
    assert_eq!(check_tls(web(&[G_P256], &[]), &probe), []);
}

#[test]
fn a_group_name_pqc_does_not_know_may_be_any_group() {
    let odd = Policy::embedded().recognize("tls-group", "?X25519:DEFAULT");
    let probe = tls_probe(&[(TLS13, G_P256)], &[(G_MLKEM, Outcome::RejectedOther)]);
    assert_eq!(check_tls(web(&[G_X25519, &odd], &[]), &probe), []);
    // It takes nothing away from the groups that are known.
    assert_eq!(check_tls(web(&[G_MLKEM, &odd], &[]), &probe).len(), 1);
}

#[test]
fn tls_post_quantum_group_the_server_refuses() {
    let local = || web(&[G_MLKEM, G_X25519], &[]);
    for refusal in [Outcome::ExplicitNoMatch, Outcome::RejectedOther] {
        let drifts = check_tls(local(), &tls_probe(&[(TLS13, G_X25519)], &[(G_MLKEM, refusal)]));
        assert_eq!(kinds(&drifts), [DriftKind::AlgorithmMismatch], "{refusal:?}");
        assert!(drifts[0].detail.contains(G_MLKEM) && drifts[0].locator.ends_with("tls13-group:4588"), "{drifts:?}");
    }
    // Failing to find out is not a refusal.
    for unknown in [Outcome::Indeterminate, Outcome::ClientUnsupported, Outcome::NotRun] {
        assert_eq!(check_tls(local(), &tls_probe(&[(TLS13, G_X25519)], &[(G_MLKEM, unknown)])), [], "{unknown:?}");
    }
    assert_eq!(check_tls(local(), &tls_probe(&[(TLS13, G_X25519)], &[])), []);
    // It was negotiated after all.
    let probe = tls_probe(&[(TLS13, G_MLKEM), (TLS13, G_X25519)], &[(G_MLKEM, Outcome::RejectedOther)]);
    assert_eq!(check_tls(local(), &probe), []);
    // Nothing else works either: the service is down, not misconfigured.
    let down = [(G_MLKEM, Outcome::RejectedOther), (G_X25519, Outcome::RejectedOther)];
    assert_eq!(check_tls(local(), &tls_probe(&[], &down)), []);
    assert_eq!(check_tls(web(&[G_MLKEM], &[TLS13]), &tls_probe(&[], &down)), []);
    // Refusing a classical group weakens nothing.
    assert_eq!(check_tls(local(), &tls_probe(&[(TLS13, G_MLKEM)], &[(G_X25519, Outcome::ExplicitNoMatch)])), []);
}

#[test]
fn post_quantum_groups_need_tls_13() {
    let probe = tls_probe(&[(TLS12, G_X25519)], &[(G_MLKEM, Outcome::ExplicitNoMatch)]);
    assert_eq!(check_tls(web(&[G_MLKEM, G_X25519], &[TLS12]), &probe), []);
    assert_eq!(check_tls(web(&[G_MLKEM, G_X25519], &[TLS12, TLS13]), &probe).len(), 1);
    // Whether TLS 1.3 is on is unknown.
    assert_eq!(check_tls(web(&[G_MLKEM, G_X25519], &[]), &probe), []);
    let mut ev = web(&[G_MLKEM, G_X25519], &[TLS12]);
    block(&mut ev, "nginx", 9, &[G_MLKEM, G_X25519], &[]);
    assert_eq!(check_tls(ev, &probe), []);
}

#[test]
fn tls_endpoints_match_by_name_or_the_sole_default() {
    let compared = |host: &str, sni: Option<&str>, bindings: &[ServiceBinding]| {
        let mut ev = Evidence::default();
        accept(&mut ev, "preferred", TLS12, G_P256);
        let probe = seal(vec![endpoint(PROBE_TLS, Transport::Tls, host, 443, sni)], ev);
        !check(web(&[], &[TLS13]), bindings, &probe).is_empty()
    };
    let b = |sni, default, ambiguous| binding(ObservationSource::WebNginx, 443, sni, default, ambiguous);
    let (a, other) = ("a.example", "b.example");

    // By name, which is the host's unless the endpoint says otherwise.
    let two = [b(Some(a), true, false), b(Some(other), false, false)];
    assert!(compared("10.0.0.5", Some(a), &two));
    assert!(compared("10.0.0.5", Some(other), &two));
    assert!(compared("B.example", None, &two));
    assert!(compared(a, Some("B.Example"), &two));
    // No name, or an unknown one, reaches the default.
    assert!(compared("10.0.0.5", None, &two));
    assert!(compared("c.example", None, &two));
    // Named blocks do not depend on the default, nor nameless clients on wildcards.
    assert!(compared("B.example", None, &[b(Some(a), true, true), b(Some(other), false, false)]));
    assert!(compared("10.0.0.5", None, &[b(Some(a), true, false), b(None, false, true)]));
    assert!(compared(a, None, &[b(None, true, false)]));

    // Two blocks claim the name.
    assert!(!compared(a, None, &[b(Some(a), true, false), b(Some(a), false, false)]));
    // The name's block is ambiguous, whatever the default is.
    assert!(!compared(a, None, &[b(Some(a), false, true), b(Some(other), true, false)]));
    // No default, several, or an ambiguous one.
    assert!(!compared("c.example", None, &[b(Some(a), false, false)]));
    assert!(!compared("c.example", None, &[b(Some(a), true, false), b(Some(other), true, false)]));
    assert!(!compared("c.example", None, &[b(Some(a), true, true)]));
    // A wildcard block may answer instead of the default.
    assert!(!compared("c.example", None, &[b(Some(a), true, false), b(None, false, true)]));
    // Other ports, other daemons.
    assert!(!compared(a, None, &[]));
    assert!(!compared(a, None, &[ServiceBinding { port: 8443, ..b(Some(a), true, false) }]));
    assert!(!compared(a, None, &[ServiceBinding { source: ObservationSource::OpensshServer, ..b(None, true, false) }]));
    let sshd = ServiceBinding { source: ObservationSource::OpensshServer, ..b(None, true, false) };
    assert!(!compared(a, None, &[b(Some(a), true, false), sshd]));
    let caddy = ServiceBinding { source: ObservationSource::WebCaddy, ..b(Some(other), true, false) };
    assert!(!compared(a, None, &[b(Some(a), true, false), caddy]));
}

/// A binding does not say which of a server's blocks it came from, so only
/// what holds for all of them holds for it.
#[test]
fn blocks_of_one_server_are_taken_together() {
    let drifts = |settings: &[(&[&str], &[&str])], probe: &Snapshot| {
        let mut ev = Evidence::default();
        for (i, (groups, versions)) in settings.iter().enumerate() {
            block(&mut ev, "nginx", i as u32, groups, versions);
        }
        check_tls(ev, probe).len()
    };
    let probe = tls_probe(&[(TLS13, G_X25519), (TLS12, G_X25519)], &[(G_MLKEM, Outcome::ExplicitNoMatch)]);
    // Excluded by every block, or allowed by one.
    assert_eq!(drifts(&[(&[], &[TLS13]), (&[], &[TLS13])], &probe), 1);
    assert_eq!(drifts(&[(&[], &[TLS13]), (&[], &[TLS12, TLS13])], &probe), 0);
    // One block leaves the version to the library.
    assert_eq!(drifts(&[(&[], &[TLS13]), (&[G_X25519], &[])], &probe), 0);
    // Post-quantum in every block, or not in one.
    assert_eq!(drifts(&[(&[G_MLKEM, G_X25519], &[]), (&[G_MLKEM, G_X25519], &[])], &probe), 1);
    assert_eq!(drifts(&[(&[G_MLKEM, G_X25519], &[]), (&[G_X25519], &[])], &probe), 0);
}

#[test]
fn blocks_without_settings_are_still_blocks() {
    let probe = tls_probe(&[(TLS12, G_X25519)], &[]);
    let leaf = || Facts::Key {
        algorithm: "x509-ec:1.2.840.10045.3.1.7".into(),
        bits: None,
        fingerprint: sha256_hex(b"leaf"),
        binding: Binding::Configured,
        set: None,
    };
    // Its certificate was read.
    let mut ev = web(&[], &[TLS13]);
    ev.observe("web1", &block_context(9), "/etc/nginx/nginx.conf:9", Role::TlsLeaf, leaf());
    assert_eq!(check_tls(ev, &probe), []);
    // Or could not be.
    let mut ev = web(&[], &[TLS13]);
    ev.cover("web1", &block_context(9), "/etc/tls/b.pem", Check::FileRead, false, false, Reason::AccessDenied);
    assert_eq!(check_tls(ev, &probe), []);

    // The certificate of a block with settings adds nothing, nor do other files.
    let mut ev = web(&[], &[TLS13]);
    ev.observe("web1", &block_context(3), "/etc/nginx/nginx.conf:3", Role::TlsLeaf, leaf());
    ev.cover("web1", &block_context(3), "/etc/tls/a.pem", Check::FileRead, false, true, Reason::Ok);
    let key = "/home/u/.ssh/id_ed25519";
    ev.cover("web1", &context("file", &[key]), key, Check::FileRead, false, false, Reason::AccessDenied);
    let vpn = context("openvpn", &["/etc/openvpn/s.conf"]);
    ev.cover("web1", &vpn, "/etc/openvpn/s.conf", Check::FileRead, true, true, Reason::Ok);
    ev.cover("web1", &vpn, "/etc/openvpn/s.conf:4", Check::ArtifactParse, false, false, Reason::ParseError);
    // Nor do certificates the host's probe of itself could not parse.
    let id = "web1--tls-443-bbbbbb";
    ev.cover(id, &context("tls-endpoint", &["127.0.0.1:443"]), "127.0.0.1:443", Check::ArtifactParse, false, false, Reason::ParseError);
    let local = seal(vec![endpoint(id, Transport::Tls, "127.0.0.1", 443, None)], ev);
    let bindings = [nginx(Some("www.example.org"))];
    assert_eq!(check_vantage_disagreement(&local, &bindings, &probe, Policy::embedded()).len(), 1);
}

#[test]
fn other_servers_settings_are_not_the_matched_servers() {
    let probe = tls_probe(&[(TLS12, G_X25519)], &[]);
    let mut ev = Evidence::default();
    block(&mut ev, "postgres", 1, &[], &[TLS13]);
    block(&mut ev, "openvpn", 2, &[], &[TLS13]);
    assert_eq!(check_tls(ev, &probe), []);

    let mut ev = web(&[], &[TLS13]);
    block(&mut ev, "postgres", 1, &[], &[TLS12, TLS13]);
    assert_eq!(check_tls(ev, &probe).len(), 1);
}

// Evidence as the collectors record it

fn tmpdir(name: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!("pqc-vantage-{}-{name}", std::process::id()));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(&d).unwrap();
    d.canonicalize().unwrap()
}

fn collect_local(spec: LocalSpec) -> (Snapshot, LocalMeta) {
    let p = Policy::embedded();
    let target = Target { id: "web1".into(), owner: "o".into(), modes: vec![Mode::Local], local: Some(spec), endpoint: None };
    let inv = Inventory { v: 1, targets: vec![target] };
    let plan = Plan {
        targets: vec!["web1".into()],
        local: true,
        active: false,
        policy_hash: p.hash.clone(),
        tls_client: "test".into(),
        limits: LIMITS,
    };
    let (ev, meta) = collect::run_with_meta(&inv, &plan, p, &mut |_| {});
    (seal(inv.targets, ev), meta)
}

#[test]
fn collected_sshd_settings_are_compared() {
    let d = tmpdir("sshd");
    let key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4f";
    fs::write(d.join("ssh_host_ed25519_key.pub"), key).unwrap();
    let hostkey = d.join("ssh_host_ed25519_key");
    let sshd_t = format!("port 22\nhostkey {}\nkexalgorithms mlkem768x25519-sha256\n", hostkey.display());
    let (local, meta) = collect_local(LocalSpec { roots: vec![d.clone()], sshd_t_inline: Some(sshd_t), ..Default::default() });
    let fingerprint = local.observations.iter().find_map(|o| match &o.facts {
        Facts::Key { fingerprint, binding: Binding::Configured, .. } => Some(fingerprint.clone()),
        _ => None,
    });

    let drifts = |kex, key: Option<&str>| {
        let mut ev = Evidence::default();
        ssh_probe_ev(&mut ev, "10.0.0.5:22", &[kex], key.as_slice());
        if key.is_none() {
            let facts = Facts::Key {
                algorithm: "ssh-key:ssh-ed25519".into(),
                bits: None,
                fingerprint: fingerprint.clone().unwrap(),
                binding: Binding::ProvedPossession,
                set: None,
            };
            ev.observe(PROBE, &context("ssh-endpoint", &["10.0.0.5:22"]), "10.0.0.5:22", Role::SshHostKey, facts);
        }
        kinds(&check_vantage_disagreement(&local, &meta.service_bindings, &ssh_seal(ev), Policy::embedded()))
    };
    use DriftKind::*;
    assert_eq!(drifts(MLKEM, None), []);
    assert_eq!(drifts(MLKEM, Some("imposter")), [UnlistedHostKey]);
    assert_eq!(drifts(X25519, None), [AlgorithmMismatch; 2]);
    let _ = fs::remove_dir_all(&d);
}

#[test]
fn collected_settings_of_every_tls_server_are_compared() {
    let configs = [
        (WebServer::Nginx, 443, "http { ssl_protocols TLSv1.3; server { listen 443 ssl; server_name a.example; } }"),
        (WebServer::Caddy, 443, "a.example {\n  tls internal {\n    protocols tls1.3\n  }\n}\n"),
        (WebServer::Haproxy, 443, "frontend f\n  bind :443 ssl crt /x.pem ssl-min-ver TLSv1.3\n"),
        (WebServer::Apache, 443, "<VirtualHost *:443>\nSSLEngine on\nSSLProtocol TLSv1.3\n</VirtualHost>\n"),
        (WebServer::Postgres, 5432, "ssl = on\nssl_min_protocol_version = 'TLSv1.3'\n"),
        (WebServer::Redis, 6380, "tls-port 6380\ntls-protocols TLSv1.3\n"),
    ];
    let d = tmpdir("web");
    for (server, port, text) in configs {
        let config = d.join(format!("{server:?}.conf"));
        fs::write(&config, text).unwrap();
        let (local, meta) = collect_local(LocalSpec { web: vec![WebConfig { server, config }], ..Default::default() });
        let drifts = |versions: &[&str]| {
            let mut ev = Evidence::default();
            for v in versions {
                accept(&mut ev, v, v, G_X25519);
            }
            let probe = seal(vec![endpoint(PROBE_TLS, Transport::Tls, "a.example", port, None)], ev);
            kinds(&check_vantage_disagreement(&local, &meta.service_bindings, &probe, Policy::embedded()))
        };
        assert_eq!(drifts(&[TLS13]), [], "{server:?}");
        assert_eq!(drifts(&[TLS12, TLS13]), [DriftKind::AlgorithmMismatch], "{server:?}");
    }
    let _ = fs::remove_dir_all(&d);
}

/// What a server accepting TLS 1.2 is said to contradict in these configurations.
fn collected_drifts(name: &str, configs: &[(WebServer, &str)], host: &str, port: u16) -> Vec<DriftKind> {
    let d = tmpdir(name);
    let mut web = vec![];
    for (i, (server, text)) in configs.iter().enumerate() {
        let config = d.join(format!("{i}.conf"));
        fs::write(&config, text).unwrap();
        web.push(WebConfig { server: *server, config });
    }
    let (local, meta) = collect_local(LocalSpec { web, ..Default::default() });
    let _ = fs::remove_dir_all(&d);
    let mut ev = Evidence::default();
    accept(&mut ev, "preferred", TLS12, G_X25519);
    let probe = seal(vec![endpoint(PROBE_TLS, Transport::Tls, host, port, None)], ev);
    let (drifts, skipped) =
        check_vantage_disagreement_report(&local, &meta.service_bindings, &probe, Policy::embedded());
    // Otherwise finding no drift would prove nothing.
    assert!(skipped.is_empty(), "{:?}", meta.service_bindings);
    assert!(!local.partial());
    kinds(&drifts)
}

#[test]
fn caddy_sites_with_default_settings_are_not_judged_by_stricter_ones() {
    let strict = "a.example {\n  tls internal {\n    protocols tls1.3\n  }\n}\n";
    let drifts = |name, rest: &str| {
        let text = format!("{strict}{rest}");
        ["a.example", "b.example"].map(|host| collected_drifts(name, &[(WebServer::Caddy, &text)], host, 443).len())
    };
    assert_eq!(drifts("caddy-default", "b.example {\n  tls internal\n}\n"), [0, 0]);
    // Settings that name no version pqc knows.
    assert_eq!(drifts("caddy-odd", "b.example {\n  tls internal {\n    protocols odd\n  }\n}\n"), [0, 0]);
    // Equally strict.
    assert_eq!(drifts("caddy-strict", &strict.replace("a.", "b.")), [1, 1]);
    // A site that does not serve TLS has no say.
    let plain = format!("{}:8080 {{\n  respond hi\n}}\n", strict.replace("a.", "b."));
    assert_eq!(drifts("caddy-plain", &plain), [1, 1]);
}

#[test]
fn haproxy_binds_with_default_settings_are_not_judged_by_stricter_ones() {
    let drifts = |name, bind: &str| {
        let text = format!("frontend a\n  bind :443 ssl crt-list /a.txt ssl-min-ver TLSv1.3\nfrontend b\n  bind {bind}\n");
        collected_drifts(name, &[(WebServer::Haproxy, &text)], "10.0.0.5", 8443)
    };
    assert_eq!(drifts("ha-default", ":8443 ssl crt-list /b.txt"), []);
    // Its certificate directory holds no certificates.
    assert_eq!(drifts("ha-empty", ":8443 ssl crt ."), []);
    assert_eq!(drifts("ha-strict", ":8443 ssl crt-list /b.txt ssl-min-ver TLSv1.3"), [DriftKind::AlgorithmMismatch]);
}

#[test]
fn databases_with_default_settings_are_not_judged_by_stricter_ones() {
    use WebServer::{Postgres, Redis};
    for (server, strict, default, off) in [
        (Postgres, "ssl = on\nport = 1\nssl_min_protocol_version = 'TLSv1.3'\n", "ssl = on\nport = 2\n", "ssl = off\nport = 2\n"),
        (Redis, "tls-port 1\ntls-protocols TLSv1.3\n", "tls-port 2\n", "port 2\n"),
    ] {
        let drifts = |name, other, port| collected_drifts(name, &[(server, strict), (server, other)], "10.0.0.5", port);
        assert_eq!(drifts("db-default", default, 2), [], "{server:?}");
        // One not serving TLS has no say.
        assert_eq!(drifts("db-off", off, 1), [DriftKind::AlgorithmMismatch], "{server:?}");
    }
}

#[test]
fn drift_kinds_have_stable_names() {
    let name = |k: DriftKind| serde_json::to_value(k).unwrap();
    assert_eq!(name(DriftKind::UnlistedHostKey), "UNLISTED_HOST_KEY");
    assert_eq!(name(DriftKind::AlgorithmMismatch), "ALGORITHM_MISMATCH");
}
