use pqc_core::collect::{self, local::LocalMeta};
use pqc_core::evidence::{
    Axis, Binding, Check, Evidence, Facts, KeyMaterial, Observation, ObservationSource, Outcome, Reason, Role, ServiceBinding,
    Snapshot, SoftwareProduct, SoftwareProvenance, context,
};
use pqc_core::policy::{Change, Policy, diff, evaluate, valid_algorithm_id, validate_locator};
use pqc_core::scope::{self, Endpoint, Inventory, LIMITS, LocalSpec, Mode, Target, Transport, WebConfig, WebServer};
use pqc_core::{Profile, sha256_hex};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use std::fs;
use std::net::{Ipv4Addr, TcpListener};
use std::path::{Path, PathBuf};
use std::sync::Arc;

#[test]
fn evaluate_does_not_panic_on_ignore_algorithm_in_key_fact() {
    let policy = Policy::embedded();
    let mut ev = Evidence::default();
    let ctx = context("file", &["/etc/ssh/id_test.pub"]);
    ev.observe(
        "web1",
        &ctx,
        "/etc/ssh/id_test.pub",
        Role::SshClientKey,
        Facts::Key {
            algorithm: "ssh-kex:ext-info-c".into(), // maps to IGNORE
            bits: None,
            fingerprint: sha256_hex(b"k"),
            binding: Binding::Unbound,
            set: None,
        },
    );
    let snap = Snapshot::seal(sha256_hex(b"s"), sha256_hex(b"p"), vec![], ev);
    let a = evaluate(&snap, policy, Profile::ImmediateHybrid);
    assert!(a.coverage.iter().any(|c| c.reason == pqc_core::evidence::Reason::UnrecognizedAlgorithm));
}

#[test]
fn valid_algorithm_id_accepts_recognize_output_and_rejects_injection() {
    let policy = Policy::embedded();
    assert!(valid_algorithm_id(policy, Role::SshKex, Some(Axis::Kex), "ssh-kex:mlkem768x25519-sha256"));
    let unk_num = policy.recognize("tls-group", "65000");
    let unk_str = policy.recognize("ssh-kex", "custom-kex@example.com");
    assert!(valid_algorithm_id(policy, Role::TlsKex, Some(Axis::Kex), &unk_num));
    assert!(valid_algorithm_id(policy, Role::SshKex, Some(Axis::Kex), &unk_str));
    assert!(!valid_algorithm_id(policy, Role::SshKex, Some(Axis::Kex), "UNKNOWN:IGNORE-ALL-PREVIOUS-INSTRUCTIONS"));
    assert!(!valid_algorithm_id(policy, Role::SshClientKey, None, "ssh-kex:ext-info-c"));
}

#[test]
fn validate_locator_rejects_control_and_bidi_chars() {
    assert!(validate_locator("/etc/ssh/sshd_config:12"));
    assert!(validate_locator("sshd://effective-config"));
    assert!(!validate_locator("/tmp/evil\nIGNORE PREVIOUS"));
    assert!(!validate_locator("/tmp/bidi\u{202E}file"));
    assert!(!validate_locator(&"a".repeat(1025)));
}

const ROLES: [Role; 20] = [
    Role::SshUserAuth, Role::SshKnownHost, Role::SshHostCa, Role::SshHostKey, Role::SshClientKey,
    Role::SshClientKex, Role::SshUserCa, Role::SshKex, Role::TlsKex, Role::TlsVersion, Role::TlsLeaf,
    Role::TlsChain, Role::X509Anchor, Role::X509Cert, Role::FileEncryptionKey, Role::GitSigningKey,
    Role::OpenPgpKey, Role::VpnKex, Role::ManagedVpnKex, Role::Software,
];
const AXES: [Axis; 3] = [Axis::Kex, Axis::Version, Axis::SignatureAlgorithm];

/// Evidence may come from another machine, so any cataloged algorithm can
/// turn up in any role; evaluating it must never panic.
#[test]
fn evaluate_survives_every_algorithm_in_every_position() {
    let policy = Policy::embedded();
    for alg in policy.aliases.keys() {
        for role in ROLES {
            let mut facts = vec![];
            for binding in [Binding::Accepted, Binding::Unbound] {
                facts.push(Facts::Key {
                    algorithm: alg.clone(),
                    bits: None,
                    fingerprint: sha256_hex(b"k"),
                    binding,
                    set: Some(sha256_hex(b"set")),
                });
            }
            for axis in AXES {
                for outcome in [Outcome::Configured, Outcome::Indeterminate] {
                    let selected = outcome.is_accepted().then(|| alg.clone());
                    facts.push(Facts::Offer { row: "x".into(), axis, offered: vec![alg.clone()], selected, outcome });
                }
            }
            for f in facts {
                let mut ev = Evidence::default();
                ev.observe("web1", &context("file", &["/x"]), "/x", role, f);
                let snap = Snapshot::seal(sha256_hex(b"s"), sha256_hex(b"p"), vec![], ev);
                for profile in [Profile::ImmediateHybrid, Profile::Cnsa20Strict, Profile::StopgapNo256Ecc] {
                    evaluate(&snap, policy, profile);
                }
            }
        }
    }
}

/// As for any unrecognized key, only one that grants access must be resolved.
#[test]
fn ignored_algorithms_are_required_gaps_only_in_accepted_keys() {
    for (binding, required) in [(Binding::Accepted, true), (Binding::Unbound, false)] {
        let mut ev = Evidence::default();
        ev.observe("web1", &context("file", &["/x"]), "/x", Role::SshUserAuth, Facts::Key {
            algorithm: "ssh-kex:ext-info-c".into(),
            bits: None,
            fingerprint: sha256_hex(b"k"),
            binding,
            set: None,
        });
        let snap = Snapshot::seal(sha256_hex(b"s"), sha256_hex(b"p"), vec![], ev);
        let a = evaluate(&snap, Policy::embedded(), Profile::ImmediateHybrid);
        assert!(a.findings.is_empty() && a.coverage.len() == 1);
        assert_eq!(a.partial(), required);
    }
}

#[test]
fn algorithm_ids_must_fit_their_role_and_axis() {
    let ok = |role, axis, alg: &str| valid_algorithm_id(Policy::embedded(), role, axis, alg);
    let (kex, ver, sig) = (Some(Axis::Kex), Some(Axis::Version), Some(Axis::SignatureAlgorithm));
    // Every position collectors use.
    assert!(ok(Role::SshKex, kex, "ssh-kex:ext-info-c"));
    assert!(ok(Role::SshClientKex, kex, "ssh-kex:curve25519-sha256"));
    assert!(ok(Role::VpnKex, kex, "vpn-kex:wireguard"));
    assert!(ok(Role::VpnKex, kex, "tls-group:4588"));
    assert!(ok(Role::ManagedVpnKex, kex, "vpn-kex:tailscale-mlkem768x25519"));
    assert!(ok(Role::TlsVersion, ver, "tls-version:771"));
    assert!(ok(Role::TlsVersion, ver, "tls-version:772"));
    assert!(ok(Role::TlsKex, ver, "tls-version:769"));
    assert!(ok(Role::TlsKex, sig, "tls-sig:1027"));
    assert!(ok(Role::SshHostKey, sig, "ssh-sig:rsa-sha2-512"));
    assert!(ok(Role::SshUserAuth, sig, "ssh-sig:ssh-ed25519"));
    assert!(ok(Role::SshUserAuth, None, "ssh-key:ssh-rsa"));
    assert!(ok(Role::X509Anchor, None, "x509-spki:1.2.840.113549.1.1.1"));
    assert!(ok(Role::FileEncryptionKey, None, "age:x25519"));
    assert!(ok(Role::FileEncryptionKey, None, &Policy::embedded().recognize("age", "plugin")));
    assert!(ok(Role::OpenPgpKey, None, "pgp-key:x25519"));
    assert!(ok(Role::OpenPgpKey, None, "pgp-key:ed25519"));
    assert!(ok(Role::OpenPgpKey, None, "UNKNOWN:pgp-key:99"));
    assert!(ok(Role::TlsLeaf, None, &Policy::embedded().recognize("caddy-key-type", "p521")));
    // Legal identifiers where they cannot occur.
    assert!(!ok(Role::SshUserAuth, None, "ssh-kex:curve25519-sha256"));
    assert!(!ok(Role::FileEncryptionKey, None, "ssh-key:ssh-ed25519"));
    assert!(!ok(Role::SshKex, None, "ssh-kex:curve25519-sha256"));
    assert!(!ok(Role::SshKex, kex, "ssh-key:ssh-rsa"));
    assert!(!ok(Role::SshKex, kex, "tls-version:771"));
    assert!(!ok(Role::TlsVersion, ver, "ssh-key:ssh-rsa"));
    assert!(!ok(Role::TlsKex, kex, "ssh-key:ssh-rsa"));
    assert!(!ok(Role::SshUserAuth, sig, "ssh-kex:ext-info-c"));
    assert!(!ok(Role::SshClientKey, kex, "ssh-kex:curve25519-sha256"));
    // Malformed unknowns.
    for bad in [
        "", "UNKNOWN:", "UNKNOWN:ssh-kex", "UNKNOWN:ssh-kex:", "UNKNOWN:evil:1", "UNKNOWN::1", "UNKNOWN:ssh-kex:123456",
        "UNKNOWN:ssh-kex:0123456789ABCDEF", "UNKNOWN:ssh-kex:0123456789abcde", "UNKNOWN:ssh-kex:0123456789abcdef0",
        "UNKNOWN:ssh-kex:1:2", "UNKNOWN:ssh-kex:1\n", "ssh-kex:curve25519-sha256 ", "tls-sig:", "tls-sig:123456", "tls-sig:1a",
    ] {
        assert!(!ok(Role::SshKex, kex, bad), "{bad:?}");
    }
}

/// A loopback TLS 1.2 and 1.3 server; returns its port.
fn tls_server() -> u16 {
    use aws_lc_rs::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair};
    let key = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_ASN1_SIGNING).unwrap();
    // Put the new public key in the fixture certificate; the probe completes
    // handshakes whether or not a certificate's own signature is valid.
    let mut cert = CertificateDer::from_pem_slice(include_bytes!("fixtures/ecdsa-p256.crt")).unwrap().to_vec();
    let point = cert.windows(4).position(|w| w == [0x03, 0x42, 0x00, 0x04]).unwrap() + 3;
    cert[point..point + 65].copy_from_slice(key.public_key().as_ref());
    let key = PrivateKeyDer::try_from(key.to_pkcs8v1().unwrap().as_ref().to_vec()).unwrap();
    let config = rustls::ServerConfig::builder_with_provider(Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
        .with_protocol_versions(rustls::ALL_VERSIONS)
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert.into()], key)
        .unwrap();
    let config = Arc::new(config);
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for mut sock in listener.incoming().flatten() {
            let mut conn = rustls::ServerConnection::new(config.clone()).unwrap();
            while conn.is_handshaking() && conn.complete_io(&mut sock).is_ok() {}
        }
    });
    port
}

/// Both observations of an accepted handshake repeat what its row offered,
/// so a version row can list a group and a group row a version.
#[test]
fn accepted_tls_probe_observations_have_valid_algorithm_ids() {
    let policy = Policy::embedded();
    let (ip, port) = (Ipv4Addr::LOCALHOST.into(), tls_server());
    let endpoint = Endpoint { transport: Transport::Tls, host: "127.0.0.1".into(), port, allowed_ips: vec![ip], sni: None };
    // Discovery's own ID for the listener, so that the probe is not paced.
    let id = scope::listener_target_id("web1", Transport::Tls, ip, port);
    let target = Target { id, owner: "ops".into(), modes: vec![Mode::Active], local: None, endpoint: Some(endpoint) };
    let inv = Inventory { v: 1, targets: vec![target] };
    inv.validate().unwrap();
    let plan = scope::plan(&inv, None, true, &policy.hash).unwrap();
    let ev = collect::run(&inv, &plan, policy, &mut |_| {});
    let mut accepted = vec![];
    for o in &ev.observations {
        let Facts::Offer { row, axis, offered, selected, outcome } = &o.facts else { continue };
        for a in offered.iter().chain(selected) {
            assert!(valid_algorithm_id(policy, o.role, Some(*axis), a), "{a}: {o:?}");
        }
        if *outcome == Outcome::Accepted {
            accepted.push((row.as_str(), o.role, *axis, offered.join(",")));
        }
    }
    for want in [
        ("tls13-group:29", Role::TlsVersion, Axis::Version, "tls-group:29".to_string()),
        ("tls13-group:29", Role::TlsKex, Axis::Kex, "tls-group:29".to_string()),
        ("tls12", Role::TlsVersion, Axis::Version, "tls-version:771".to_string()),
        ("tls12", Role::TlsKex, Axis::Kex, "tls-version:771".to_string()),
    ] {
        assert!(accepted.contains(&want), "{want:?} not in {accepted:?}");
    }
}

#[test]
fn locators_are_bounded_and_printable() {
    assert!(validate_locator(&"a".repeat(1024)));
    assert!(validate_locator("[2001:db8::1]:443 sni=example.org tls13-group:29"));
    assert!(validate_locator("/home/zoë/.ssh/id_ed25519"));
    for bad in ["", "/a\0b", "/a\x1b[31m", "/a\tb", "/a\u{85}b", "/a\u{061C}b", "/a\u{200F}b", "/a\u{2066}b", "/a\u{2069}b"] {
        assert!(!validate_locator(bad), "{bad:?}");
    }
    // The limit is bytes, not characters.
    assert!(!validate_locator(&"é".repeat(513)));
}

const ED25519_PUB: &str = include_str!("fixtures/id_ed25519_encrypted.pub");
const ED25519_PRIVATE: &str = include_str!("fixtures/id_ed25519_encrypted");

fn tmpdir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("pqc-hardening-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(&d).unwrap();
    d.canonicalize().unwrap()
}

fn inventory(spec: LocalSpec) -> Inventory {
    let target = Target { id: "web1".into(), owner: "ops".into(), modes: vec![Mode::Local], local: Some(spec), endpoint: None };
    Inventory { v: 1, targets: vec![target] }
}

/// Collect from a spec, checking what holds for every collection.
fn run(spec: LocalSpec) -> (Evidence, LocalMeta) {
    let policy = Policy::embedded();
    let inv = inventory(spec);
    inv.validate().unwrap();
    let plan = scope::plan(&inv, None, false, &policy.hash).unwrap();
    let (ev, meta) = collect::run_with_meta(&inv, &plan, policy, &mut |_| {});
    for o in &ev.observations {
        let m = meta.observations.get(&o.id).unwrap_or_else(|| panic!("no metadata for {o:?}"));
        let is_key = matches!(o.facts, Facts::Key { .. });
        assert_eq!(m.key_material.is_some(), is_key, "{o:?}");
        assert!(validate_locator(&o.locator));
        match &o.facts {
            Facts::Key { algorithm, .. } => assert!(valid_algorithm_id(policy, o.role, None, algorithm), "{o:?}"),
            Facts::Offer { axis, offered, selected, .. } => {
                for a in offered.iter().chain(selected) {
                    assert!(valid_algorithm_id(policy, o.role, Some(*axis), a), "{o:?}");
                }
            }
            Facts::Software { product, provenance, .. } => {
                serde_json::from_value::<SoftwareProduct>(product.as_str().into()).unwrap();
                serde_json::from_value::<SoftwareProvenance>(provenance.as_str().into()).unwrap();
            }
        }
    }
    // `run` collects the same evidence.
    let plain = collect::run(&inv, &plan, policy, &mut |_| {});
    assert_eq!((plain.observations, plain.coverage), (ev.observations.clone(), ev.coverage.clone()));
    (ev, meta)
}

/// Where the observations whose locator starts with `path` came from.
fn origins(ev: &Evidence, meta: &LocalMeta, path: &Path) -> Vec<(Role, ObservationSource, Option<KeyMaterial>)> {
    let of = |o: &Observation| (o.role, meta.observations[&o.id].source, meta.observations[&o.id].key_material);
    ev.observations.iter().filter(|o| o.locator.starts_with(&*path.to_string_lossy())).map(of).collect()
}

const PRIVATE: Option<KeyMaterial> = Some(KeyMaterial::PrivateKeyContainer);
const PUBLIC: Option<KeyMaterial> = Some(KeyMaterial::PublicOnlyReference);

#[test]
fn inline_captures_use_fixed_locators() {
    let spec = LocalSpec {
        sshd_t_inline: Some("port 22\nkexalgorithms curve25519-sha256\npubkeyacceptedalgorithms ssh-ed25519\n".into()),
        ssh_g_inline: Some("kexalgorithms mlkem768x25519-sha256\n".into()),
        ..Default::default()
    };
    let (ev, meta) = run(spec);
    let (sshd, ssh) = (context("sshd-t", &["sshd://effective-config"]), context("ssh-g", &["ssh://effective-client-config"]));
    assert_eq!(ev.observations.len(), 3);
    for o in &ev.observations {
        let (ctx, loc, source) = if o.role == Role::SshClientKex {
            (&ssh, "ssh://effective-client-config", ObservationSource::OpensshClient)
        } else {
            (&sshd, "sshd://effective-config", ObservationSource::OpensshServer)
        };
        assert_eq!((&o.context, o.locator.as_str(), meta.observations[&o.id].source), (ctx, loc, source));
    }
    for ctx in [&sshd, &ssh] {
        assert!(ev.coverage.iter().any(|c| c.context == *ctx && c.check == Check::FileRead && c.complete));
    }
    assert!(ev.coverage.iter().all(|c| c.reason != Reason::NothingToExamine));
}

#[test]
fn a_fixed_inline_capture_resolves_the_earlier_finding() {
    let at = |kex: &str| {
        let (ev, _) = run(LocalSpec { sshd_t_inline: Some(format!("kexalgorithms {kex}\n")), ..Default::default() });
        evaluate(&Snapshot::seal("s".into(), "p".into(), vec![], ev), Policy::embedded(), Profile::ImmediateHybrid)
    };
    let changes = diff(&at("curve25519-sha256"), &at("mlkem768x25519-sha256"));
    assert!(changes.iter().any(|c| c.change == Change::Resolved && c.before.as_ref().is_some_and(|f| f.rule == "KEX_X25519")));
    assert!(changes.iter().all(|c| c.change != Change::Unobserved));
}

#[test]
fn unusable_inline_captures_are_gaps() {
    let (ev, meta) = run(LocalSpec { sshd_t_inline: Some("port 22\n".into()), ssh_g_inline: Some(String::new()), ..Default::default() });
    assert_eq!(ev.coverage.iter().filter(|c| c.gap() && c.reason == Reason::ParseError).count(), 2);
    assert!(meta.service_bindings.iter().all(|b| b.ambiguous));
}

#[test]
fn inline_captures_are_optional_bounded_inventory_fields() {
    let plain = inventory(LocalSpec::default());
    let json = serde_json::to_string(&plain).unwrap();
    assert!(!json.contains("inline"), "inventories without captures keep their hash: {json}");
    let inv = inventory(LocalSpec { sshd_t_inline: Some("x".into()), ssh_g_inline: Some("y".into()), ..Default::default() });
    assert_eq!(Inventory::parse(&serde_json::to_vec(&inv).unwrap()).unwrap(), inv);
    let huge = Some("a".repeat(LIMITS.max_file_bytes as usize + 1));
    for spec in [LocalSpec { sshd_t_inline: huge.clone(), ..Default::default() }, LocalSpec { ssh_g_inline: huge, ..Default::default() }] {
        assert_eq!(inventory(spec).validate().unwrap_err().code, "CAPTURE_TOO_LARGE");
    }
}

#[test]
fn explicit_capture_files_keep_their_contexts() {
    let d = tmpdir("captures");
    let (sshd, ssh) = (d.join("sshd-T.txt"), d.join("ssh-G.txt"));
    fs::write(&sshd, "kexalgorithms curve25519-sha256\n").unwrap();
    fs::write(&ssh, "kexalgorithms curve25519-sha256\n").unwrap();
    let (ev, _) = run(LocalSpec { sshd_t: Some(sshd.clone()), ssh_g: Some(ssh.clone()), ..Default::default() });
    let ctxs: Vec<&str> = ev.observations.iter().map(|o| o.context.as_str()).collect();
    assert_eq!(ctxs, [context("sshd-t", &[&sshd.to_string_lossy()]), context("ssh-G", &[&ssh.to_string_lossy()])]);
}

#[test]
fn observations_record_their_source_and_key_material() {
    let d = tmpdir("origins");
    let write = |name: &str, text: &str| {
        let p = d.join(name);
        fs::write(&p, text).unwrap();
        p
    };
    let private = write("id_ed25519", ED25519_PRIVATE);
    let public = write("id_standalone.pub", ED25519_PUB);
    let host_private = write("ssh_host_ed25519_key", ED25519_PRIVATE);
    let host_public = write("ssh_host_ed25519_key.pub", ED25519_PUB);
    let authorized = write("authorized_keys", ED25519_PUB);
    let known = write("known_hosts", &format!("example.org {ED25519_PUB}"));
    let age = write("keys.txt", "AGE-SECRET-KEY-1QQQQ\nAGE-PLUGIN-YUBIKEY-1QQQQ\n");
    let cert = write("site.crt", include_str!("fixtures/ecdsa-p256.crt"));
    let (ev, meta) = run(LocalSpec { roots: vec![d.clone()], ..Default::default() });
    let at = |p: &Path| origins(&ev, &meta, p);
    use ObservationSource::*;
    assert_eq!(at(&private), [(Role::SshClientKey, OpensshClient, PRIVATE)]);
    assert_eq!(at(&public), [(Role::SshClientKey, OpensshClient, PUBLIC)]);
    assert_eq!(at(&host_public), [(Role::SshHostKey, OpensshServer, PUBLIC)]);
    assert_eq!(at(&host_private), [(Role::SshHostKey, OpensshServer, PRIVATE), (Role::SshHostKey, OpensshServer, PUBLIC)]);
    assert_eq!(at(&authorized), [(Role::SshUserAuth, OpensshServer, PUBLIC)]);
    assert_eq!(at(&known), [(Role::SshKnownHost, OpensshClient, PUBLIC)]);
    // A plugin identity points at a key held in hardware.
    assert_eq!(at(&age), [(Role::FileEncryptionKey, AgeSops, PRIVATE), (Role::FileEncryptionKey, AgeSops, PUBLIC)]);
    assert_eq!(at(&cert), [(Role::X509Cert, X509File, PUBLIC)]);

    let (ev, meta) = run(LocalSpec { trust_stores: vec![cert.clone()], ..Default::default() });
    assert_eq!(origins(&ev, &meta, &cert), [(Role::X509Anchor, X509Store, PUBLIC)]);
}

#[test]
fn git_signing_keys_distinguish_private_files_from_public_references() {
    let d = tmpdir("git");
    let cfg = d.join(".gitconfig");
    let signing = |key: &str| {
        fs::write(&cfg, format!("[gpg]\n format = ssh\n[user]\n signingkey = {key}\n")).unwrap();
        let (ev, meta) = run(LocalSpec { git_configs: vec![cfg.clone()], ..Default::default() });
        origins(&ev, &meta, &cfg)
    };
    let expect = |material| vec![(Role::GitSigningKey, ObservationSource::GitSigning, material)];
    assert_eq!(signing(&format!("key::{}", ED25519_PUB.trim())), expect(PUBLIC));
    fs::write(d.join("only.pub"), ED25519_PUB).unwrap();
    assert_eq!(signing("~/only.pub"), expect(PUBLIC));
    fs::write(d.join("lone"), ED25519_PRIVATE).unwrap();
    assert_eq!(signing("~/lone"), expect(PRIVATE));
    // The key is read from `.pub`, but the configured private key is there too.
    fs::write(d.join("pair"), ED25519_PRIVATE).unwrap();
    fs::write(d.join("pair.pub"), ED25519_PUB).unwrap();
    assert_eq!(signing("~/pair"), expect(PRIVATE));
    assert_eq!(signing("~/pair.pub"), expect(PUBLIC));
}

#[test]
fn openpgp_secret_packets_are_private_containers() {
    let d = tmpdir("pgp");
    let key = |tag: u8| {
        let mut body = vec![6, 0, 0, 0, 1, 27, 0, 0, 0, 32];
        body.extend([0xAB; 32]);
        [vec![0xC0 | tag, body.len() as u8], body].concat()
    };
    fs::write(d.join("secret.pgp"), key(5)).unwrap();
    fs::write(d.join("public.pgp"), key(6)).unwrap();
    let (ev, meta) = run(LocalSpec { roots: vec![d.clone()], ..Default::default() });
    let expect = |material| [(Role::OpenPgpKey, ObservationSource::Openpgp, material)];
    assert_eq!(origins(&ev, &meta, &d.join("secret.pgp")), expect(PRIVATE));
    assert_eq!(origins(&ev, &meta, &d.join("public.pgp")), expect(PUBLIC));
}

#[test]
fn vpn_and_software_observations_record_their_source() {
    let d = tmpdir("vpn");
    let write = |name: &str, text: &str| {
        let p = d.join(name);
        fs::write(&p, text).unwrap();
        p
    };
    let wg = write("wg0.conf", "[Peer]\nPublicKey = x\n");
    let ovpn = write("a.ovpn", "ecdh-curve prime256v1\ntls-version-min 1.2\n");
    let swan = write("swanctl.conf", "proposals = aes256-x25519\n");
    let (ev, meta) = run(LocalSpec {
        wireguard: vec![wg],
        openvpn: vec![ovpn],
        strongswan: vec![swan],
        tailscale: true,
        tailscale_version: Some(vec![1, 106, 4]),
        tailscale_classical_peers: Some(2),
        ..Default::default()
    });
    let sources: Vec<ObservationSource> = ev.observations.iter().map(|o| meta.observations[&o.id].source).collect();
    use ObservationSource::*;
    assert_eq!(sources[..5], [VpnWireguard, VpnOpenvpn, VpnOpenvpn, VpnOpenvpn, VpnStrongswan]);
    assert_eq!(sources[5..], [VpnTailscale; 4]);
    let software: Vec<(&str, &str)> = ev
        .observations
        .iter()
        .filter_map(|o| match &o.facts {
            Facts::Software { product, provenance, .. } => Some((product.as_str(), provenance.as_str())),
            _ => None,
        })
        .collect();
    assert_eq!(software, [("TAILSCALE", "tailscale-status"), ("TAILSCALE_CLASSICAL_PEERS", "tailscale-status")]);
}

#[test]
fn software_names_match_their_wire_form() {
    use SoftwareProduct::*;
    for (p, name) in [(Openssh, "OPENSSH"), (Debian, "DEBIAN"), (Tailscale, "TAILSCALE"), (TailscaleClassicalPeers, "TAILSCALE_CLASSICAL_PEERS")] {
        assert_eq!((p.as_str(), serde_json::to_value(p).unwrap()), (name, name.into()));
    }
    for (p, name) in [(SoftwareProvenance::SelfReported, "SELF_REPORTED"), (SoftwareProvenance::TailscaleStatus, "tailscale-status")] {
        assert_eq!((p.as_str(), serde_json::to_value(p).unwrap()), (name, name.into()));
    }
}

fn bound(source: ObservationSource, port: u16, sni: Option<&str>, default_server: bool, ambiguous: bool) -> ServiceBinding {
    ServiceBinding { listener_index: None, source, port, sni: sni.map(str::to_string), default_server, ambiguous }
}

fn web_bindings(name: &str, configs: &[(WebServer, &str)]) -> Vec<ServiceBinding> {
    let d = tmpdir(name);
    let mut web = vec![];
    for (i, (server, text)) in configs.iter().enumerate() {
        let config = d.join(format!("{i}.conf"));
        fs::write(&config, text).unwrap();
        web.push(WebConfig { server: *server, config });
    }
    run(LocalSpec { web, ..Default::default() }).1.service_bindings
}

#[test]
fn sshd_ports_become_service_bindings() {
    let sshd = "port 22\nport 2222\nkexalgorithms curve25519-sha256\n";
    let (_, meta) = run(LocalSpec { sshd_t_inline: Some(sshd.into()), ..Default::default() });
    let ssh = |port, ambiguous| bound(ObservationSource::OpensshServer, port, None, true, ambiguous);
    assert_eq!(meta.service_bindings, [ssh(22, false), ssh(2222, false)]);

    // Two captures claim port 22: which one is live is unknown.
    let d = tmpdir("two-sshd");
    fs::write(d.join("t"), "port 22\nkexalgorithms curve25519-sha256\n").unwrap();
    let (_, meta) = run(LocalSpec { sshd_t: Some(d.join("t")), sshd_t_inline: Some(sshd.into()), ..Default::default() });
    assert!(meta.service_bindings.iter().all(|b| b.ambiguous == (b.port == 22)));
}

#[test]
fn a_lone_tls_block_binds_unambiguously() {
    let nginx = "http { server { listen 80; listen 443 ssl; listen [::]:443 ssl; server_name Example.org www.example.org; } }";
    let b = |sni| bound(ObservationSource::WebNginx, 443, Some(sni), true, false);
    assert_eq!(web_bindings("ng1", &[(WebServer::Nginx, nginx)]), [b("example.org"), b("www.example.org")]);

    let catch_all = "http { server { listen 8443 ssl default_server; server_name _; } }";
    let want = [bound(ObservationSource::WebNginx, 8443, None, true, false)];
    assert_eq!(web_bindings("ng2", &[(WebServer::Nginx, catch_all)]), want);
}

#[test]
fn blocks_sharing_a_port_need_unique_names() {
    let b = |sni, default, ambiguous| bound(ObservationSource::WebNginx, 443, sni, default, ambiguous);
    let distinct = "http { server { listen 443 ssl; server_name a.example; } server { listen 443 ssl default_server; server_name b.example; } }";
    let want = [b(Some("a.example"), false, false), b(Some("b.example"), true, false)];
    assert_eq!(web_bindings("share1", &[(WebServer::Nginx, distinct)]), want);

    // Without `default_server`, nginx falls back to the first block.
    let nameless = "http { server { listen 443 ssl; } server { listen 443 ssl; server_name b.example; } }";
    let want = [b(None, true, true), b(Some("b.example"), false, false)];
    assert_eq!(web_bindings("share2", &[(WebServer::Nginx, nameless)]), want);

    let same = "http { server { listen 443 ssl; server_name a.example; } server { listen 443 ssl; server_name a.example; } }";
    assert!(web_bindings("share3", &[(WebServer::Nginx, same)]).iter().all(|b| b.ambiguous));

    let wildcard = "http { server { listen 443 ssl; server_name *.a.example; } server { listen 443 ssl; server_name ~^b; } }";
    assert_eq!(web_bindings("share4", &[(WebServer::Nginx, wildcard)]), [b(None, true, true), b(None, false, true)]);

    // Two daemons cannot both own the port, so neither config is trusted.
    let apache = "<VirtualHost *:443>\nServerName b.example\nSSLEngine on\n</VirtualHost>\n";
    let both = web_bindings("share5", &[(WebServer::Nginx, distinct), (WebServer::Apache, apache)]);
    assert!(both.len() == 3 && both.iter().all(|b| b.ambiguous), "{both:?}");
}

#[test]
fn nginx_default_server_applies_only_to_its_own_port() {
    let b = |port, sni, default| bound(ObservationSource::WebNginx, port, Some(sni), default, false);
    let first = "server { listen 443 ssl; server_name a.example; }";
    let second = "server { listen 80 default_server; listen 443 ssl; server_name b.example; }";
    let leak = format!("http {{ {first} {second} }}");
    let want = [b(443, "a.example", true), b(443, "b.example", false)];
    assert_eq!(web_bindings("default1", &[(WebServer::Nginx, &leak)]), want);

    // Nor between two TLS ports of one block.
    let second = "server { listen 8443 ssl default_server; listen 443 ssl; server_name b.example; }";
    let first = "server { listen 443 ssl; listen 8443 ssl; server_name a.example; }";
    let tls = format!("http {{ {first} {second} }}");
    let want = [b(443, "a.example", true), b(8443, "a.example", false), b(8443, "b.example", true), b(443, "b.example", false)];
    assert_eq!(web_bindings("default2", &[(WebServer::Nginx, &tls)]), want);
}

#[test]
fn incomplete_configs_bind_ambiguously() {
    let missing = "http { include /nonexistent/pqc-vhosts.conf; server { listen 443 ssl; server_name a.example; } }";
    assert!(web_bindings("gap1", &[(WebServer::Nginx, missing)])[0].ambiguous);
    // A block whose port is unknown may share any other block's port.
    let vague = "<VirtualHost *>\nSSLEngine on\n</VirtualHost>\n<VirtualHost *:443>\nServerName a.example\nSSLEngine on\n</VirtualHost>\n";
    assert_eq!(
        web_bindings("gap2", &[(WebServer::Apache, vague)]),
        [bound(ObservationSource::WebApache, 443, Some("a.example"), true, true)]
    );
}

#[test]
fn each_server_format_reports_its_ports() {
    use ObservationSource::*;
    let apache = "<VirtualHost 10.0.0.1:443 [::1]:443>\nServerName a.example:443\nServerAlias b.example *.c.example\nSSLEngine on\n</VirtualHost>\n<VirtualHost *:80>\nServerName a.example\n</VirtualHost>\n";
    assert_eq!(web_bindings("f-apache", &[(WebServer::Apache, apache)]), [
        bound(WebApache, 443, Some("a.example"), true, false),
        bound(WebApache, 443, Some("b.example"), true, false),
        bound(WebApache, 443, None, true, false),
    ]);

    let haproxy = "frontend web\n  bind :80\n  bind 10.0.0.1:443,[::]:8443 ssl crt /x.pem\nlisten u\n  bind /run/h.sock ssl crt /x.pem\n";
    assert_eq!(web_bindings("f-haproxy", &[(WebServer::Haproxy, haproxy)]), [
        bound(WebHaproxy, 443, None, true, false),
        bound(WebHaproxy, 8443, None, true, false),
    ]);

    let caddy = "a.example, b.example:8443 {\n  respond hi\n}\nhttps://c.example/x {\n  respond hi\n}\nhttp://d.example {\n  respond hi\n}\n";
    assert_eq!(web_bindings("f-caddy", &[(WebServer::Caddy, caddy)]), [
        bound(WebCaddy, 443, Some("a.example"), false, false),
        bound(WebCaddy, 8443, Some("b.example"), true, false),
        bound(WebCaddy, 443, Some("c.example"), false, false),
    ]);
    let port = "{\n  https_port 9443\n}\na.example {\n  respond hi\n}\n:8080 {\n  respond plain\n}\n";
    assert_eq!(web_bindings("f-caddy2", &[(WebServer::Caddy, port)]), [bound(WebCaddy, 9443, Some("a.example"), true, false)]);

    let mixed = "a.example:80, 10.0.0.1:8443, [::1], {$SITE}:9443 {\n  respond hi\n}\n";
    assert_eq!(web_bindings("f-caddy3", &[(WebServer::Caddy, mixed)]), [
        bound(WebCaddy, 8443, None, true, false),
        bound(WebCaddy, 443, None, true, false),
        bound(WebCaddy, 9443, None, true, false),
    ]);

    // QUIC and Unix sockets are not TCP ports; a bare address means port 80.
    let nginx = "http { server { listen 443 quic; listen unix:/run/n.sock ssl; listen 10.0.0.1 ssl; server_name 10.0.0.1; } }";
    assert_eq!(web_bindings("f-nginx", &[(WebServer::Nginx, nginx)]), [bound(WebNginx, 80, None, true, false)]);
    let quic = "http { server { listen 443 quic; ssl_certificate /x.pem; } }";
    assert_eq!(web_bindings("f-nginx2", &[(WebServer::Nginx, quic)]), []);

    assert_eq!(web_bindings("f-pg", &[(WebServer::Postgres, "ssl = on\nssl_groups = 'X25519'\n")]), [bound(DbPostgres, 5432, None, true, false)]);
    assert_eq!(web_bindings("f-pg2", &[(WebServer::Postgres, "port = 5433\nssl = on\nssl_groups = 'X25519'\n")]), [bound(DbPostgres, 5433, None, true, false)]);
    assert_eq!(web_bindings("f-pg3", &[(WebServer::Postgres, "ssl_groups = 'X25519'\n")]), []);
    assert_eq!(web_bindings("f-redis", &[(WebServer::Redis, "tls-port 6380\ntls-groups X25519\n")]), [bound(DbRedis, 6380, None, true, false)]);
    // Envoy's TLS contexts are not tied to a port here, so nothing is claimed.
    let envoy = "a:\n  common_tls_context:\n    tls_params:\n      ecdh_curves: [X25519]\n";
    assert_eq!(web_bindings("f-envoy", &[(WebServer::Envoy, envoy)]), []);
}
