use pqc_core::scope::{
    Inventory, Mode, Target, Transport, listener_target_id, local_target_id, parse_endpoint_uri,
    plan, probe_target_id,
};
use pqc_core::{normalize_hostname, valid_hash, valid_host_id};
use std::net::IpAddr;

#[test]
fn hostname_normalization_and_validation() {
    assert_eq!(normalize_hostname("Paul-MBP.local"), "paul-mbp");
    assert_eq!(normalize_hostname("web--01__prod.example.com"), "web-01-prod");
    assert_eq!(normalize_hostname("---"), "local-host");
    assert_eq!(normalize_hostname(""), "local-host");
    assert_eq!(normalize_hostname("this-machine"), "local-host");
    assert_eq!(normalize_hostname("this-machine-01"), "local-host");
    let long = "a".repeat(50);
    let norm = normalize_hostname(&long);
    assert_eq!(norm.len(), 32);
    assert!(valid_host_id(&norm));

    assert!(valid_host_id("web1"));
    assert!(valid_host_id("app-01"));
    assert!(!valid_host_id("web--1"));
    assert!(!valid_host_id("web1-"));
    assert!(!valid_host_id("-web1"));
    assert!(!valid_host_id("this-machine"));
    assert!(!valid_host_id("this-machine-2"));
    assert!(!valid_host_id(&"a".repeat(33)));
}

#[test]
fn valid_hash_requires_64_lowercase_hex() {
    assert!(valid_hash(&"a".repeat(64)));
    assert!(!valid_hash(&"A".repeat(64)));
    assert!(!valid_hash(&"a".repeat(63)));
    assert!(!valid_hash("not-a-hash"));
}

#[test]
fn target_id_namespaces_are_disjoint_and_bounded() {
    let host = "a-very-long-host-name-thirty-two";
    assert_eq!(host.len(), 32);
    let local = local_target_id(host);
    let ip: IpAddr = "2001:db8::1".parse().unwrap();
    let listener = listener_target_id(host, Transport::Ssh, ip, 65535);
    let probe = probe_target_id(host, Transport::Tls, "edge.example.org", 65535, Some("api.example.org"));

    assert_eq!(local, host);
    assert!(!local.contains("--"));
    assert!(listener.starts_with(&format!("{host}--ssh-65535-")));
    assert!(probe.starts_with(&format!("{host}--probe-tls-65535-")));
    assert!(listener.len() <= 50);
    assert!(probe.len() <= 56);
    assert_ne!(local, listener);
    assert_ne!(listener, probe);
}

#[test]
fn imported_mode_is_rejected_by_scope_plan() {
    let inv = Inventory {
        v: 1,
        targets: vec![Target {
            id: "web1".into(),
            owner: "ops".into(),
            modes: vec![Mode::Imported],
            local: None,
            endpoint: None,
        }],
    };
    let err = plan(&inv, None, true, &"h".into()).unwrap_err();
    assert_eq!(err.code, "SCOPE_DENIED");
}

#[test]
fn endpoint_uri_requires_explicit_scheme() {
    assert!(parse_endpoint_uri("example.org:443").is_err());
    let ssh = parse_endpoint_uri("ssh://web1.example.org").unwrap();
    assert_eq!(ssh.transport, Transport::Ssh);
    assert_eq!(ssh.port, 22);
    let tls = parse_endpoint_uri("tls://10.0.0.5:8443?sni=api.example.org").unwrap();
    assert_eq!(tls.transport, Transport::Tls);
    assert_eq!(tls.port, 8443);
    assert_eq!(tls.sni.as_deref(), Some("api.example.org"));
}

#[test]
fn imported_mode_stands_alone_and_is_never_scheduled() {
    let parse = |json: &str| Inventory::parse(json.as_bytes());
    let imported = r#"{"id":"web1","owner":"o","modes":["imported"]}"#;
    let listener = r#"{"id":"web1--ssh-22-a1b2c3","owner":"o","modes":["imported"],
        "endpoint":{"transport":"ssh","host":"127.0.0.1","port":22,"allowed_ips":["127.0.0.1"]}}"#;
    let local = r#"{"id":"mac","owner":"o","modes":["local"],"local":{"roots":["/x"]}}"#;
    let inv = parse(&format!(r#"{{"v":1,"targets":[{imported},{listener},{local}]}}"#)).unwrap();
    assert_eq!(plan(&inv, None, false, &"h".into()).unwrap().targets, ["mac"]);
    assert_eq!(plan(&inv, Some("web1"), false, &"h".into()).unwrap_err().code, "SCOPE_DENIED");
    assert_eq!(plan(&inv, Some("web1--ssh-22-a1b2c3"), true, &"h".into()).unwrap_err().code, "SCOPE_DENIED");

    for bad in [
        r#"{"id":"a","owner":"o","modes":["imported","local"],"local":{"roots":["/x"]}}"#,
        r#"{"id":"a","owner":"o","modes":["imported"],"local":{"roots":["/x"]}}"#,
        r#"{"id":"a","owner":"o","modes":["imported","imported"]}"#,
    ] {
        let err = parse(&format!(r#"{{"v":1,"targets":[{bad}]}}"#)).unwrap_err();
        assert_eq!(err.code, "MODE_SPEC_MISMATCH", "{bad}");
    }
}

#[test]
fn endpoint_uri_is_strict_and_canonical() {
    let v6 = parse_endpoint_uri("tls://[2001:DB8:0::1]").unwrap();
    assert_eq!((v6.host.as_str(), v6.port, v6.sni), ("2001:db8::1", 443, None));
    assert_eq!(parse_endpoint_uri("ssh://Web1.Example.ORG:2222").unwrap().host, "web1.example.org");
    for bad in [
        "",
        "ssh://",
        "https://example.org",
        "ssh://user:secret@example.org",
        "ssh://example.org/path",
        "ssh://example.org:0",
        "ssh://example.org:+22",
        "ssh://example.org:",
        "ssh://example.org:70000",
        "ssh://2001:db8::1",
        "ssh://[2001:db8::1",
        "ssh://[2001:db8::1]22",
        "ssh://[example.org]",
        "ssh://*.example.org",
        "ssh://example.org?sni=a.example.org",
        "tls://example.org?sni=",
        "tls://example.org?sni=10.0.0.5",
        "tls://example.org?alpn=h2",
        "tls://example.org?sni=a.example.org&sni=b.example.org",
        "tls://example.org#frag",
    ] {
        let err = parse_endpoint_uri(bad).expect_err(bad);
        assert_eq!(err.code, "INVALID_ENDPOINT", "{bad}");
        assert!(!err.detail.contains("secret"), "credentials must not be echoed");
    }
}

#[test]
fn host_facts_use_the_closed_wire_vocabulary() {
    use pqc_core::evidence::{ArchKind, HostFacts, InitSystem, ObservationSource, OsKind, SoftwareProvenance};
    let facts = HostFacts {
        hostname: "web1".into(),
        os: OsKind::Freebsd,
        arch: ArchKind::X86_64,
        is_root: true,
        init_system: InitSystem::BsdRc,
        crypto_policies: false,
        home_dir: None,
    };
    let json = serde_json::to_string(&facts).unwrap();
    assert_eq!(
        json,
        r#"{"hostname":"web1","os":"freebsd","arch":"x86_64","is_root":true,"init_system":"bsd_rc","crypto_policies":false}"#
    );
    assert_eq!(serde_json::from_str::<HostFacts>(&json).unwrap(), facts);
    assert!(serde_json::from_str::<HostFacts>(&json.replace("freebsd", "plan9")).is_err());
    assert!(serde_json::from_str::<HostFacts>(&json.replace("}", r#","extra":1}"#)).is_err());
    assert_eq!(serde_json::to_string(&ObservationSource::X509Store).unwrap(), r#""X509_STORE""#);
    assert_eq!(serde_json::to_string(&SoftwareProvenance::TailscaleStatus).unwrap(), r#""tailscale-status""#);

    let local = HostFacts::local("web1".into(), false);
    assert_eq!((local.hostname.as_str(), local.is_root), ("web1", false));
    assert_eq!(local.os == OsKind::Macos, cfg!(target_os = "macos"));
    assert_eq!(local.os == OsKind::Linux, cfg!(target_os = "linux"));
    assert!(local.home_dir.is_none_or(|h| h.starts_with('/')));
}
