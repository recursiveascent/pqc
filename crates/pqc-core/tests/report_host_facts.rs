use pqc_core::discover::target_id;
use pqc_core::evidence::{
    ArchKind, Axis, Binding, Check, Evidence, Facts, HostFacts, InitSystem, ObservationSource, OsKind, Outcome, Reason, Role,
    Snapshot, SoftwareProduct, SoftwareProvenance, context,
};
use pqc_core::fleet::{assign_display_ids, fleet_issue_id, fleet_issues};
use pqc_core::policy::{Policy, disposition, evaluate};
use pqc_core::report::{Issue, Kind, Report, report, report_with_facts, report_with_facts_and_sources};
use pqc_core::scope::{Endpoint, LocalSpec, Mode, Target, Transport, listener_target_id, probe_target_id};
use pqc_core::{Profile, sha256_hex};
use std::collections::{BTreeMap, BTreeSet};

fn weak_ssh_kex_snapshot(host_id: &str) -> Snapshot {
    let mut ev = Evidence::default();
    let ctx = context("sshd-t", &["sshd://effective-config"]);
    ev.observe(host_id, &ctx, "sshd://effective-config", Role::SshKex, Facts::Offer {
        row: "sshd-t".into(), axis: Axis::Kex,
        offered: vec!["ssh-kex:curve25519-sha256".into()],
        selected: Some("ssh-kex:curve25519-sha256".into()),
        outcome: Outcome::Configured,
    });
    Snapshot::seal(sha256_hex(b"s"), sha256_hex(b"p"), vec![], ev)
}

#[test]
fn report_renders_target_os_commands_and_hostname_not_this_machine() {
    let policy = Policy::embedded();
    let snap = weak_ssh_kex_snapshot("web1");
    let a = evaluate(&snap, policy, Profile::ImmediateHybrid);
    let g = disposition(&a, &[], 1000, false);

    let linux = HostFacts {
        hostname: "web1".into(), os: OsKind::Linux, arch: ArchKind::X86_64,
        is_root: true, init_system: InitSystem::Systemd, crypto_policies: false, home_dir: Some("/root".into()),
    };
    let r_linux = report_with_facts(&snap, &a, &g, &linux);
    let steps_linux = r_linux.issues[0].fix.join("\n");
    assert!(steps_linux.contains("systemctl"));
    assert!(!steps_linux.contains("launchctl"));
    assert!(!r_linux.issues[0].title.contains("this machine"));

    let mac = HostFacts {
        hostname: "paul-mbp".into(), os: OsKind::Macos, arch: ArchKind::Aarch64,
        is_root: true, init_system: InitSystem::Launchd, crypto_policies: false, home_dir: Some("/Users/paul".into()),
    };
    let r_mac = report_with_facts(&weak_ssh_kex_snapshot("paul-mbp"), &evaluate(&weak_ssh_kex_snapshot("paul-mbp"), policy, Profile::ImmediateHybrid), &g, &mac);
    let steps_mac = r_mac.issues[0].fix.join("\n");
    assert!(steps_mac.contains("launchctl"));
}

#[test]
fn collapse_eligible_issue_id_is_identical_for_one_or_two_hosts() {
    let id_two = fleet_issue_id(&Kind::SshKex("web1".into()), "web1", "Restrict SSH key exchange", &["step 1".into()]);
    let id_one = fleet_issue_id(&Kind::SshKex("web2".into()), "web2", "Restrict SSH key exchange", &["step 1".into()]);
    assert_eq!(id_two, id_one);

    // Host-bound issues stay distinct across hosts even with identical file paths
    let ak_web1 = fleet_issue_id(&Kind::AuthorizedKeys("/root/.ssh/authorized_keys".into()), "web1", "Remove weak key", &["del".into()]);
    let ak_web2 = fleet_issue_id(&Kind::AuthorizedKeys("/root/.ssh/authorized_keys".into()), "web2", "Remove weak key", &["del".into()]);
    assert_ne!(ak_web1, ak_web2);

    // WireGuard and StrongSwan are host-bound
    let wg1 = fleet_issue_id(&Kind::WireGuard("/etc/wireguard/wg0.conf".into()), "web1", "WG", &["s".into()]);
    let wg2 = fleet_issue_id(&Kind::WireGuard("/etc/wireguard/wg0.conf".into()), "web2", "WG", &["s".into()]);
    assert_ne!(wg1, wg2);
    let ss1 = fleet_issue_id(&Kind::StrongSwan("/etc/swanctl/swanctl.conf".into()), "web1", "SS", &["s".into()]);
    let ss2 = fleet_issue_id(&Kind::StrongSwan("/etc/swanctl/swanctl.conf".into()), "web2", "SS", &["s".into()]);
    assert_ne!(ss1, ss2);

    // Shortest unambiguous prefix expansion on 4-hex collision
    let displays = assign_display_ids(&[
        "a3f1000000000000000000000000000000000000000000000000000000000001".into(),
        "a3f1990000000000000000000000000000000000000000000000000000000002".into(),
    ]);
    assert_eq!(displays[0], "#a3f10");
    assert_eq!(displays[1], "#a3f19");
}

const P256_CERT: &str = "x509-ec:1.2.840.10045.3.1.7";

fn facts(hostname: &str, os: OsKind, init_system: InitSystem) -> HostFacts {
    HostFacts {
        hostname: hostname.into(),
        os,
        arch: ArchKind::X86_64,
        is_root: true,
        init_system,
        crypto_policies: false,
        home_dir: None,
    }
}

fn linux(hostname: &str) -> HostFacts {
    facts(hostname, OsKind::Linux, InitSystem::Systemd)
}

fn offer(row: &str, alg: &str) -> Facts {
    Facts::Offer { row: row.into(), axis: Axis::Kex, offered: vec![alg.into()], selected: Some(alg.into()), outcome: Outcome::Configured }
}

fn key(alg: &str, binding: Binding) -> Facts {
    Facts::Key { algorithm: alg.into(), bits: None, fingerprint: sha256_hex(alg.as_bytes()), binding, set: None }
}

fn seal(targets: Vec<Target>, ev: Evidence) -> Snapshot {
    Snapshot::seal(sha256_hex(b"s"), sha256_hex(b"p"), targets, ev)
}

fn observed(targets: Vec<Target>, target: &str, locator: &str, role: Role, f: Facts) -> Snapshot {
    let mut ev = Evidence::default();
    ev.observe(target, &context("test", &[locator]), locator, role, f);
    seal(targets, ev)
}

fn target(id: &str, mode: Mode, local: Option<LocalSpec>, at: Option<(Transport, &str, u16)>) -> Target {
    let endpoint = at.map(|(transport, host, port)| Endpoint {
        transport,
        host: host.into(),
        port,
        allowed_ips: vec!["127.0.0.1".parse().unwrap()],
        sni: None,
    });
    Target { id: id.into(), owner: "ops".into(), modes: vec![mode], local, endpoint }
}

fn reported(snap: &Snapshot, facts: &HostFacts) -> Report {
    let a = evaluate(snap, Policy::embedded(), Profile::ImmediateHybrid);
    report_with_facts(snap, &a, &disposition(&a, &[], 1000, false), facts)
}

fn only(r: Report) -> Issue {
    assert_eq!(r.issues.len(), 1, "{:#?}", r.issues);
    r.issues.into_iter().next().unwrap()
}

#[test]
fn restart_command_follows_the_examined_hosts_init_system() {
    use InitSystem::*;
    for (os, init, want) in [
        (OsKind::Linux, Systemd, "sudo systemctl restart ssh"),
        (OsKind::Linux, Openrc, "sudo rc-service sshd restart"),
        (OsKind::Freebsd, BsdRc, "sudo service sshd restart"),
        (OsKind::Openbsd, BsdRc, "doas rcctl restart sshd"),
        (OsKind::Macos, Launchd, "sudo launchctl kickstart -k system/com.openssh.sshd"),
        (OsKind::Linux, Unknown, "Then restart sshd."),
        (OsKind::Other, Unknown, "Then restart sshd."),
    ] {
        let steps = only(reported(&weak_ssh_kex_snapshot("web1"), &facts("web1", os, init))).fix.join("\n");
        assert!(steps.contains("sshd -t"), "{os:?}: {steps}");
        for cmd in ["systemctl", "rc-service", "service sshd", "rcctl", "launchctl", "Then restart sshd."] {
            assert_eq!(steps.contains(cmd), want.contains(cmd), "{os:?}/{init:?}: {cmd}\n{steps}");
        }
        assert!(steps.contains(want), "{os:?}/{init:?}: {steps}");
    }
}

#[test]
fn another_machines_sshd_gets_no_commands_for_this_hosts_init_system() {
    let t = target("example-org-22", Mode::Active, None, Some((Transport::Ssh, "example.org", 22)));
    let snap = observed(vec![t], "example-org-22", "192.0.2.1:22", Role::SshKex, offer("ssh-kexinit", "ssh-kex:curve25519-sha256"));
    let i = only(reported(&snap, &linux("laptop")));
    assert_eq!(i.title, "SSH server on example.org allows weak key exchange");
    assert!(!i.fix.join("\n").contains("systemctl"));
}

#[test]
fn postgres_reload_names_systemctl_only_under_systemd() {
    let snap = observed(vec![], "web1", "/etc/postgresql.conf:3", Role::TlsKex, offer("postgres", "tls-group:29"));
    for (f, systemd) in [(linux("web1"), true), (facts("mac", OsKind::Macos, InitSystem::Launchd), false)] {
        let steps = only(reported(&snap, &f)).fix.join("\n");
        assert!(steps.contains("pg_reload_conf"), "{steps}");
        assert_eq!(steps.contains("systemctl"), systemd, "{steps}");
    }
}

#[test]
fn listeners_and_local_targets_are_labeled_with_the_hostname() {
    let title = |mode, ip: &str| {
        let id = listener_target_id("web1", Transport::Tls, ip.parse().unwrap(), 443);
        let t = target(&id, mode, None, Some((Transport::Tls, ip, 443)));
        only(reported(&observed(vec![t], &id, &format!("{ip}:443"), Role::TlsKex, offer("tls", "tls-group:29")), &linux("web1"))).title
    };
    for mode in [Mode::Active, Mode::Imported] {
        assert_eq!(title(mode, "127.0.0.1"), "TLS on web1 (port 443) allows weak key exchange");
        assert_eq!(title(mode, "10.0.0.5"), "TLS on web1 (10.0.0.5:443) allows weak key exchange");
    }

    let remote = target("edge", Mode::Active, None, Some((Transport::Tls, "example.org", 443)));
    let snap = observed(vec![remote], "edge", "192.0.2.1:443", Role::TlsKex, offer("tls", "tls-group:29"));
    assert_eq!(only(reported(&snap, &linux("web1"))).title, "TLS on example.org:443 allows weak key exchange");
}

#[test]
fn imported_configuration_and_loopback_listener_are_one_ssh_server() {
    let id = listener_target_id("web1", Transport::Ssh, "127.0.0.1".parse().unwrap(), 22);
    let targets = vec![
        target("web1", Mode::Imported, None, None),
        target(&id, Mode::Imported, None, Some((Transport::Ssh, "127.0.0.1", 22))),
    ];
    let mut ev = Evidence::default();
    for (t, loc) in [("web1", "sshd://effective-config"), (id.as_str(), "127.0.0.1:22")] {
        ev.observe(t, &context("ssh", &[loc]), loc, Role::SshKex, offer("sshd-T", "ssh-kex:curve25519-sha256"));
    }
    let i = only(reported(&seal(targets, ev), &linux("web1")));
    assert_eq!(i.title, "SSH server on web1 allows weak key exchange");
    assert_eq!(i.targets, ["web1", id.as_str()]);
    assert!(i.fix.join("\n").contains("systemctl"));
}

#[test]
fn no_issue_calls_a_named_host_this_machine() {
    let mut ev = Evidence::default();
    let ctx = context("t", &[]);
    ev.observe("web1", &ctx, "tailscale", Role::ManagedVpnKex, offer("tailscale", "vpn-kex:wireguard"));
    ev.observe("web1", &ctx, "/etc/ssh/ssh_host_ed25519_key", Role::SshHostKey, key("ssh-key:ssh-ed25519", Binding::Unbound));
    let r = reported(&seal(vec![], ev), &linux("web1"));
    let titles: BTreeSet<&str> = r.issues.iter().map(|i| i.title.as_str()).collect();
    assert_eq!(titles, ["Tailscale on web1 is not post-quantum", "Weak SSH host key files on web1"].into());
    assert!(!serde_json::to_string(&r).unwrap().contains("this machine"));
}

#[test]
fn legacy_snapshots_stay_readable() {
    let targets = || {
        vec![
            target("this-machine", Mode::Local, Some(LocalSpec::default()), None),
            target("this-machine-ssh-22", Mode::Active, None, Some((Transport::Ssh, "127.0.0.1", 22))),
        ]
    };
    for t in ["this-machine", "this-machine-ssh-22"] {
        let snap = observed(targets(), t, "127.0.0.1:22", Role::SshKex, offer("ssh-kexinit", "ssh-kex:curve25519-sha256"));
        let a = evaluate(&snap, Policy::embedded(), Profile::ImmediateHybrid);
        // Without facts, and with facts naming the machine as it then was.
        for r in [report(&snap, &a), reported(&snap, &linux("this-machine"))] {
            assert_eq!(only(r).title, "SSH server on this machine allows weak key exchange");
        }
        // Facts that know the hostname win.
        assert_eq!(only(reported(&snap, &linux("web1"))).title, "SSH server on web1 allows weak key exchange");
    }
}

#[test]
fn report_without_facts_takes_the_hostname_from_the_snapshot() {
    let t = target("scanned-as", Mode::Local, Some(LocalSpec::default()), None);
    let snap = observed(vec![t], "scanned-as", "sshd://effective-config", Role::SshKex, offer("sshd-T", "ssh-kex:curve25519-sha256"));
    let r = report(&snap, &evaluate(&snap, Policy::embedded(), Profile::ImmediateHybrid));
    assert_eq!(only(r).title, "SSH server on scanned-as allows weak key exchange");
}

#[test]
fn home_directory_comes_from_facts() {
    let title = |home: Option<&str>, path: &str| {
        let snap = observed(vec![], "web1", &format!("{path}:1"), Role::SshUserAuth, key("ssh-key:ssh-ed25519", Binding::Accepted));
        only(reported(&snap, &HostFacts { home_dir: home.map(str::to_string), ..linux("web1") })).title
    };
    assert_eq!(title(Some("/home/ann"), "/home/ann/.ssh/authorized_keys"), "1 weak key in ~/.ssh/authorized_keys");
    assert_eq!(title(Some("/home/ann/"), "/home/ann/.ssh/authorized_keys"), "1 weak key in ~/.ssh/authorized_keys");
    // Another account whose name merely starts the same, and a root directory home.
    assert_eq!(title(Some("/home/ann"), "/home/anna/authorized_keys"), "1 weak key in /home/anna/authorized_keys");
    assert_eq!(title(Some("/"), "/x/authorized_keys"), "1 weak key in /x/authorized_keys");
    // The reporting machine's own HOME is irrelevant.
    let own = std::env::var("HOME").unwrap();
    assert_eq!(title(None, &format!("{own}/authorized_keys")), format!("1 weak key in {own}/authorized_keys"));

    let mut ev = Evidence::default();
    ev.cover("web1", &context("f", &[]), "/home/ann/.ssh/id", Check::FileRead, true, false, Reason::AccessDenied);
    let r = reported(&seal(vec![], ev), &HostFacts { home_dir: Some("/home/ann".into()), ..linux("web1") });
    assert_eq!(r.unchecked, ["~/.ssh/id: permission denied"]);
}

#[test]
fn macos_crypto_conf_note_comes_from_facts() {
    let snap = observed(vec![], "h", "ssh://effective-client-config", Role::SshClientKex, offer("ssh-G", "ssh-kex:curve25519-sha256"));
    for (os, crypto_policies, shown) in [(OsKind::Macos, true, true), (OsKind::Macos, false, false), (OsKind::Linux, true, false)] {
        let i = only(reported(&snap, &HostFacts { crypto_policies, ..facts("h", os, InitSystem::Unknown) }));
        assert_eq!(i.details.iter().any(|d| d.contains("crypto.conf")), shown, "{os:?} {crypto_policies}");
    }
}

#[test]
fn imported_openvpn_certificates_get_openvpn_advice() {
    let leaf = |t: Target| observed(vec![t], "web1", "/etc/openvpn/server.conf:5", Role::TlsLeaf, key(P256_CERT, Binding::Configured));
    let imported = leaf(target("web1", Mode::Imported, None, None));
    let sourced = |snap: &Snapshot, s: Option<ObservationSource>| {
        let a = evaluate(snap, Policy::embedded(), Profile::ImmediateHybrid);
        let sources = s.map(|s| BTreeMap::from([(snap.observations[0].id.clone(), s)]));
        let r = report_with_facts_and_sources(snap, &a, &disposition(&a, &[], 1000, false), &linux("web1"), sources.as_ref());
        only(r).kind
    };
    let file = "/etc/openvpn/server.conf".to_string();
    assert_eq!(sourced(&imported, Some(ObservationSource::VpnOpenvpn)), Kind::OpenVpn(file.clone()));
    assert_eq!(sourced(&imported, Some(ObservationSource::WebNginx)), Kind::WebConfig(file.clone()));
    assert_eq!(sourced(&imported, None), Kind::WebConfig(file.clone()));

    // Snapshots without recorded sources: the local spec still says.
    let spec = LocalSpec { openvpn: vec![file.clone().into()], ..Default::default() };
    let local = leaf(target("web1", Mode::Local, Some(spec), None));
    assert_eq!(sourced(&local, None), Kind::OpenVpn(file));
}

fn all_kinds(s: &str) -> (Vec<Kind>, Vec<Kind>) {
    use Kind::*;
    let s = || s.to_string();
    (
        vec![SshKex(s()), SshHostKeys(s()), SshUserKeyTypes(s()), SshClient, TlsKex(s()), TlsCert(s()), Tailscale],
        vec![
            AuthorizedKeys(s()), KnownHosts(s()), TrustStore(s()), Certificates, WebConfig(s()), WireGuard(s()), OpenVpn(s()),
            StrongSwan(s()), UserCa(s()), AgeKeys(s()), GitSigning(s()), OpenPgp(s()), OwnKeys, HostKeyFiles,
        ],
    )
}

#[test]
fn every_kind_has_a_stability_class() {
    let (collapse, bound) = all_kinds("x");
    assert_eq!((collapse.len(), bound.len()), (7, 14));
    assert!(collapse.iter().all(Kind::is_collapse_eligible));
    assert!(!bound.iter().any(Kind::is_collapse_eligible));

    let steps = ["step".to_string()];
    let id = |k: &Kind, host: &str, title: &str| fleet_issue_id(k, host, title, &steps);
    for k in &collapse {
        assert_eq!(id(k, "web1", "t"), id(k, "web2", "t"), "{k:?}");
        assert_ne!(id(k, "web1", "t"), id(k, "web1", "other"), "{k:?}");
        assert_ne!(id(k, "web1", "t"), fleet_issue_id(k, "web1", "t", &["other".into()]), "{k:?}");
    }
    for k in &bound {
        assert_ne!(id(k, "web1", "t"), id(k, "web2", "t"), "{k:?}");
        // Titles and steps hold counts and line numbers, which change as keys are fixed.
        assert_eq!(id(k, "web1", "t"), fleet_issue_id(k, "web1", "other", &[]), "{k:?}");
    }
    for k in bound.iter().zip(all_kinds("y").1).filter(|(x, y)| *x != y) {
        assert_ne!(id(k.0, "web1", "t"), id(&k.1, "web1", "t"), "{k:?}");
    }
    let ids: BTreeSet<String> = collapse.iter().chain(&bound).map(|k| id(k, "web1", "t")).collect();
    assert_eq!(ids.len(), 21);
    assert!(ids.iter().all(|i| pqc_core::valid_hash(i)));
}

#[test]
fn rendered_issues_collapse_across_hosts_and_keep_their_id_when_one_is_fixed() {
    let kex = |h: &str| reported(&weak_ssh_kex_snapshot(h), &linux(h));
    let (web1, web2) = (kex("web1"), kex("web2"));
    let mac = reported(&weak_ssh_kex_snapshot("mac"), &facts("mac", OsKind::Macos, InitSystem::Launchd));
    assert_ne!(web1.issues[0].title, web2.issues[0].title);

    let all = fleet_issues([("web1", &web1), ("mac", &mac), ("web2", &web2)]);
    let hosts = |i: usize| all[i].hosts.iter().map(|h| h.host_id.as_str()).collect::<Vec<_>>();
    assert_eq!(all.len(), 2, "different fix steps stay apart");
    let pair = all.iter().position(|i| i.hosts.len() == 2).unwrap();
    assert_eq!(hosts(pair), ["web1", "web2"]);
    assert_eq!(hosts(1 - pair), ["mac"]);
    assert!(all.iter().all(|i| i.title == "SSH server allows weak key exchange"));

    let one = fleet_issues([("web2", &web2)]);
    assert_eq!(one.len(), 1);
    assert_eq!((&one[0].id, &one[0].title), (&all[pair].id, &all[pair].title));
}

#[test]
fn tls_and_tailscale_ids_ignore_which_host_and_address_they_name() {
    let tls = |h: &str, ip: &str| {
        let id = listener_target_id(h, Transport::Tls, ip.parse().unwrap(), 443);
        let t = target(&id, Mode::Imported, None, Some((Transport::Tls, ip, 443)));
        reported(&observed(vec![t], &id, &format!("{ip}:443"), Role::TlsKex, offer("tls", "tls-group:29")), &linux(h))
    };
    let ts = |h: &str| reported(&observed(vec![], h, "tailscale", Role::ManagedVpnKex, offer("tailscale", "vpn-kex:wireguard")), &linux(h));
    let (a, b) = (tls("web1", "127.0.0.1"), tls("web2", "10.0.0.5"));
    let f = fleet_issues([("web1", &a), ("web2", &b)]);
    assert_eq!((f.len(), f[0].title.as_str()), (1, "TLS allows weak key exchange"));
    let (a, b) = (ts("web1"), ts("web2"));
    let f = fleet_issues([("web1", &a), ("web2", &b)]);
    assert_eq!((f.len(), f[0].title.as_str()), (1, "Tailscale is not post-quantum"));
}

#[test]
fn identical_paths_on_two_hosts_stay_two_issues() {
    let ak = |h: &str| {
        let snap = observed(vec![], h, "/root/.ssh/authorized_keys:1", Role::SshUserAuth, key("ssh-key:ssh-ed25519", Binding::Accepted));
        reported(&snap, &linux(h))
    };
    let (a, b) = (ak("web1"), ak("web2"));
    let f = fleet_issues([("web1", &a), ("web2", &b)]);
    assert_eq!(f.len(), 2);
    assert_ne!(f[0].display_id, f[1].display_id);
    assert!(f.iter().all(|i| i.title == "1 weak key in /root/.ssh/authorized_keys"));
}

#[test]
fn display_ids_are_the_shortest_unambiguous_prefix_of_at_least_four() {
    let ids = |v: &[&str]| assign_display_ids(&v.iter().map(|s| s.to_string()).collect::<Vec<_>>());
    assert!(ids(&[]).is_empty());
    assert_eq!(ids(&["a3f1000000", "b000000000"]), ["#a3f1", "#b000"]);
    // Only the colliding IDs grow, and each only as far as it must.
    assert_eq!(ids(&["a3f1b20000", "a3f1b30000", "a3f1900000", "c000000000"]), ["#a3f1b2", "#a3f1b3", "#a3f19", "#c000"]);
    // One issue listed twice does not collide with itself.
    assert_eq!(ids(&["a3f1000000", "a3f1000000"]), ["#a3f1", "#a3f1"]);
}

#[test]
fn issue_json_is_unchanged() {
    let i = only(reported(&weak_ssh_kex_snapshot("web1"), &linux("web1")));
    let v = serde_json::to_value(&i).unwrap();
    assert!(v.get("kind").is_none(), "{v}");
}

#[test]
fn rostered_probe_targets_belong_to_their_host() {
    let ssh = |id: &str, facts: &HostFacts| {
        let t = target(id, Mode::Active, None, Some((Transport::Ssh, "ssh.example.org", 22)));
        only(reported(&observed(vec![t], id, "192.0.2.1:22", Role::SshKex, offer("ssh-kexinit", "ssh-kex:curve25519-sha256")), facts))
    };
    let probe = probe_target_id("web1", Transport::Ssh, "ssh.example.org", 22, None);
    for (os, init, command) in [(OsKind::Linux, InitSystem::Systemd, "systemctl"), (OsKind::Macos, InitSystem::Launchd, "launchctl")] {
        let i = ssh(&probe, &facts("web1", os, init));
        assert_eq!(i.title, "SSH server on web1 (ssh.example.org) allows weak key exchange");
        let steps = i.fix.join("\n");
        assert!(steps.contains(command) && !steps.contains("On the server"), "{steps}");
    }

    // One host's probe is the same fleet issue as another host's own sshd.
    let i = ssh(&probe, &linux("web1"));
    let own = only(reported(&weak_ssh_kex_snapshot("web2"), &linux("web2")));
    assert_eq!(fleet_issue_id(&i.kind, "web1", &i.title, &i.fix), fleet_issue_id(&own.kind, "web2", &own.title, &own.fix));

    // TLS labels keep the port.
    let id = probe_target_id("web1", Transport::Tls, "www.example.org", 443, None);
    let t = target(&id, Mode::Active, None, Some((Transport::Tls, "www.example.org", 443)));
    let snap = observed(vec![t], &id, "192.0.2.1:443", Role::TlsKex, offer("tls", "tls-group:29"));
    assert_eq!(only(reported(&snap, &linux("web1"))).title, "TLS on web1 (www.example.org:443) allows weak key exchange");

    // Ad-hoc targets, and another host's probes, are still other machines.
    let other = probe_target_id("web10", Transport::Ssh, "ssh.example.org", 22, None);
    for id in [target_id("ssh.example.org", 22), other] {
        let i = ssh(&id, &linux("web1"));
        assert_eq!(i.title, "SSH server on ssh.example.org allows weak key exchange", "{id}");
        let steps = i.fix.join("\n");
        assert!(steps.contains("On the server") && !steps.contains("systemctl"), "{steps}");
    }
}

#[test]
fn ssh_kex_id_does_not_depend_on_which_target_comes_first() {
    let mut ids = BTreeSet::new();
    let mut first = BTreeSet::new();
    for n in 0..32 {
        let host = format!("web{n}");
        let listener = listener_target_id(&host, Transport::Ssh, "127.0.0.1".parse().unwrap(), 22);
        let targets = vec![
            target(&host, Mode::Local, Some(LocalSpec::default()), None),
            target(&listener, Mode::Active, None, Some((Transport::Ssh, "127.0.0.1", 22))),
        ];
        let mut ev = Evidence::default();
        for (t, loc) in [(host.as_str(), "sshd://effective-config"), (listener.as_str(), "127.0.0.1:22")] {
            ev.observe(t, &context("ssh", &[loc]), loc, Role::SshKex, offer("ssh", "ssh-kex:curve25519-sha256"));
        }
        // Only the listener's banner names the release.
        let release = Facts::software(SoftwareProduct::Debian, vec![12], SoftwareProvenance::SelfReported);
        ev.observe(&listener, &context("ssh", &["127.0.0.1:22"]), "127.0.0.1:22", Role::Software, release);
        let snap = seal(targets, ev);
        let a = evaluate(&snap, Policy::embedded(), Profile::ImmediateHybrid);
        first.insert(a.findings.iter().find(|f| f.role == Role::SshKex).unwrap().target == host);

        let i = only(reported(&snap, &linux(&host)));
        assert_eq!(i.targets, [host.as_str(), listener.as_str()]);
        assert!(i.fix[0].contains("Debian 12"), "{host}: {:?}", i.fix);
        ids.insert(fleet_issue_id(&i.kind, &host, &i.title, &i.fix));
    }
    assert_eq!(first.len(), 2, "both orders must be covered");
    assert_eq!(ids.len(), 1);
}

#[test]
fn tailscale_fallback_id_ignores_the_peer_count() {
    let issue = |host: &str, peers: u32| {
        let mut ev = Evidence::default();
        let ctx = context("tailscale", &[]);
        for alg in ["vpn-kex:tailscale-mlkem768x25519", "vpn-kex:tailscale-peer-classical"] {
            ev.observe(host, &ctx, "tailscale", Role::ManagedVpnKex, offer("tailscale", alg));
        }
        let count = Facts::software(SoftwareProduct::TailscaleClassicalPeers, vec![peers], SoftwareProvenance::TailscaleStatus);
        ev.observe(host, &ctx, "tailscale", Role::Software, count);
        only(reported(&seal(vec![], ev), &linux(host)))
    };
    let id = |host: &str, i: &Issue| fleet_issue_id(&i.kind, host, &i.title, &i.fix);
    let (one, five) = (issue("web1", 1), issue("web2", 5));
    assert_eq!(one.title, "Tailscale has active peers falling back to classical key exchange");
    assert_eq!(id("web1", &one), id("web2", &five));
    // The same host from one scan to the next.
    assert_eq!(id("web1", &one), id("web1", &issue("web1", 3)));
    // The count is still shown.
    assert!(one.details[0].contains("1 active Tailscale peer fell back"), "{:?}", one.details);
    assert!(five.details[0].contains("5 active Tailscale peers fell back"), "{:?}", five.details);
}
