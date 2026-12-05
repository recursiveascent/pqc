//! Operator-facing report: findings grouped into issues with plain-language
//! titles and fix steps. Pure function of snapshot + assessment + gate.
//! Text here contains only local paths, operator-named hosts, and catalog
//! algorithm names; no remote-supplied strings are stored anywhere.

use crate::discover::LOCAL_ID;
use crate::evidence::{Binding, Facts, Reason, Role, Snapshot};
pub use crate::html::{HtmlOptions, SinceLast, render_html};
use crate::policy::{Assessment, Finding, blocks};
use crate::{H, Profile, Tier, Verdict};
use serde::Serialize;
use std::collections::BTreeMap;

#[derive(Serialize, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Category {
    FixNow,
    FixSoon,
    WaitingOnOthers,
    CheckManually,
}

/// Whether a remediation can be applied automatically (drop-in upgrade or
/// local config change) or requires operator coordination (key generation,
/// distribution, cert reissuance, re-encryption, or manual verification).
#[derive(Serialize, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Remediation {
    Automatic,
    OperatorAction,
}

/// Display section for operator-facing reports. Actionable issues
/// (`FixNow` / `FixSoon`) are segmented by [`Remediation`].
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub enum Section {
    Automatic,
    OperatorAction,
    WaitingOnOthers,
    CheckManually,
}

/// Cryptographic domain for per-area iconography and quick visual scanning.
#[derive(Serialize, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Domain {
    Ssh,
    Tls,
    Web,
    Certificates,
    Tailscale,
    WireGuard,
    Age,
}

#[derive(Serialize, Clone, Debug)]
pub struct Issue {
    pub category: Category,
    pub remediation: Remediation,
    pub domain: Domain,
    pub severity: Option<Tier>,
    /// Severity applies only if the material is in use somewhere.
    pub conditional: bool,
    pub title: String,
    /// Concise one-line quintessence for collapsed report cards.
    pub summary: String,
    pub details: Vec<String>,
    pub fix: Vec<String>,
    pub targets: Vec<String>,
    pub findings: Vec<H>,
}

impl Issue {
    /// Whether this issue is directly actionable (`FixNow` or `FixSoon`).
    pub fn is_actionable(&self) -> bool {
        matches!(self.category, Category::FixNow | Category::FixSoon)
    }

    /// Top-level report section, matching `Report.issues` sort order.
    pub fn section(&self) -> Section {
        match self.category {
            Category::FixNow | Category::FixSoon => match self.remediation {
                Remediation::Automatic => Section::Automatic,
                Remediation::OperatorAction => Section::OperatorAction,
            },
            Category::WaitingOnOthers => Section::WaitingOnOthers,
            Category::CheckManually => Section::CheckManually,
        }
    }
}

#[derive(Serialize, Clone, Debug)]
pub struct Report {
    pub issues: Vec<Issue>,
    /// Required inputs that could not be examined.
    pub unchecked: Vec<String>,
    /// Optional files skipped for lack of permission.
    pub unreadable: usize,
    /// Findings that pass or are permitted stopgaps.
    pub ok: usize,
}

#[derive(PartialEq, Eq, PartialOrd, Ord, Clone, Debug)]
enum Kind {
    SshKex(String),
    SshHostKeys(String),
    SshUserKeyTypes(String),
    AuthorizedKeys(String),
    OwnKeys,
    HostKeyFiles,
    KnownHosts(String),
    TrustStore(String),
    Certificates,
    TlsKex(String),
    TlsCert(String),
    WebConfig(String),
    SshClient,
    UserCa(String),
    AgeKeys(String),
    WireGuard(String),
    Tailscale,
}

/// Catalog id → name an operator types into a config file.
pub fn alg_name(id: &str) -> String {
    let (ns, v) = id.split_once(':').unwrap_or(("", id));
    let s = match (ns, v) {
        ("UNKNOWN", _) => "unrecognized algorithm",
        ("tls-group", "4588") => "X25519MLKEM768",
        ("tls-group", "4589") => "SecP384r1MLKEM1024",
        ("tls-group", "4587") => "SecP256r1MLKEM768",
        ("tls-group", "512") => "MLKEM512",
        ("tls-group", "513") => "MLKEM768",
        ("tls-group", "514") => "MLKEM1024",
        ("tls-group", "23") => "P-256",
        ("tls-group", "24") => "P-384",
        ("tls-group", "25") => "P-521",
        ("tls-group", "29") => "X25519",
        ("tls-group", "30") => "X448",
        ("tls-group", _) => "finite-field DH",
        ("tls-version", "768") => "SSL 3.0",
        ("tls-version", "769") => "TLS 1.0",
        ("tls-version", "770") => "TLS 1.1",
        ("tls-version", "771") => "TLS 1.2",
        ("tls-version", "772") => "TLS 1.3",
        ("x509-ec", "1.2.840.10045.3.1.7") => "ECDSA P-256",
        ("x509-ec", "1.3.132.0.34") => "ECDSA P-384",
        ("x509-ec", "1.3.132.0.35") => "ECDSA P-521",
        ("x509-ec", "1.3.132.0.10") => "ECDSA secp256k1",
        ("x509-spki", "1.3.101.112") => "Ed25519",
        ("x509-spki", "1.3.101.113") => "Ed448",
        ("x509-spki", "1.2.840.10040.4.1") => "DSA",
        ("x509-spki", "2.16.840.1.101.3.4.3.17") => "ML-DSA-44",
        ("x509-spki", "2.16.840.1.101.3.4.3.18") => "ML-DSA-65",
        ("x509-spki", "2.16.840.1.101.3.4.3.19") => "ML-DSA-87",
        ("x509-spki", _) => "RSA",
        ("age", "x25519") => "X25519 (age1…)",
        ("age", "mlkem768x25519") => "ML-KEM-768 + X25519 (age1pq1…)",
        ("vpn-kex", "wireguard") => "WireGuard X25519",
        ("vpn-kex", "wireguard-psk") => "WireGuard X25519 + pre-shared key",
        ("vpn-kex", "tailscale-mlkem768x25519") => "Tailscale ML-KEM-768 + X25519 (Noise IKhfs)",
        _ => v,
    };
    s.to_string()
}

fn finding_name(f: &Finding) -> String {
    let base = f.algorithm.as_deref().map(alg_name).unwrap_or_default();
    match f.rule.as_str() {
        "AUTH_RSA_2048" => format!("{base} (2048-bit)"),
        "AUTH_RSA_UNDERSIZED" => format!("{base} (under 2048-bit)"),
        "AUTH_SSH_RSA_SHA1" => format!("{base} (SHA-1 signatures)"),
        _ => base,
    }
}

pub fn severity_word(s: Option<Tier>) -> &'static str {
    match s {
        Some(Tier::P0) => "critical",
        Some(Tier::P1) => "high",
        Some(Tier::P2) => "medium",
        Some(Tier::P3) => "info",
        None => "not allowed by profile",
    }
}

fn rank(s: Option<Tier>) -> u8 {
    match s {
        Some(Tier::P0) => 0,
        Some(Tier::P1) => 1,
        None => 2,
        Some(Tier::P2) => 3,
        Some(Tier::P3) => 4,
    }
}

fn file_of(locator: &str) -> &str {
    let base = locator.split('#').next().unwrap_or(locator);
    match base.rsplit_once(':') {
        Some((p, n)) if !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()) => p,
        _ => base,
    }
}

fn line_of(locator: &str) -> Option<&str> {
    let (_, n) = locator.split('#').next()?.rsplit_once(':')?;
    n.bytes().all(|b| b.is_ascii_digit()).then_some(n)
}

fn tilde(path: &str) -> String {
    match std::env::var("HOME") {
        Ok(h) if !h.is_empty() && path.starts_with(&h) => format!("~{}", &path[h.len()..]),
        _ => path.to_string(),
    }
}

fn host_label(snapshot: &Snapshot, target: &str, with_port: bool) -> String {
    let ep = snapshot.targets.iter().find(|t| t.id == target).and_then(|t| t.endpoint.as_ref());
    match ep {
        None => "this machine".into(),
        Some(e) if target.starts_with(LOCAL_ID) => {
            let loopback = e.host.parse::<std::net::IpAddr>().is_ok_and(|ip| ip.is_loopback());
            match (with_port, loopback) {
                (true, true) => format!("this machine (port {})", e.port),
                (true, false) => format!("this machine ({}:{})", e.host, e.port),
                (false, true) => "this machine".into(),
                (false, false) => format!("this machine ({})", e.host),
            }
        }
        Some(e) if with_port => format!("{}:{}", e.host, e.port),
        Some(e) => e.host.clone(),
    }
}

fn kind(f: &Finding, snapshot: &Snapshot) -> Option<Kind> {
    let first_obs = f.evidence.first().and_then(|id| snapshot.observations.iter().find(|o| &o.id == id));
    let is_key = matches!(first_obs.map(|o| &o.facts), Some(Facts::Key { .. }));
    let unknown = f.verdict == Verdict::Unknown;
    Some(match f.role {
        Role::SshKex => Kind::SshKex(host_label(snapshot, &f.target, false)),
        Role::SshHostKey if unknown && f.conditional_severity.is_some() => Kind::HostKeyFiles,
        Role::SshHostKey => Kind::SshHostKeys(host_label(snapshot, &f.target, false)),
        Role::SshUserAuth if is_key => Kind::AuthorizedKeys(file_of(&f.locator).to_string()),
        Role::SshUserAuth => Kind::SshUserKeyTypes(host_label(snapshot, &f.target, false)),
        Role::SshClientKey => Kind::OwnKeys,
        Role::SshKnownHost | Role::SshHostCa => Kind::KnownHosts(file_of(&f.locator).to_string()),
        Role::X509Anchor => Kind::TrustStore(file_of(&f.locator).to_string()),
        Role::X509Cert => Kind::Certificates,
        // Findings from web server configuration files carry a path locator.
        Role::TlsKex | Role::TlsVersion | Role::TlsLeaf | Role::TlsChain if f.locator.starts_with('/') => {
            Kind::WebConfig(file_of(&f.locator).to_string())
        }
        Role::TlsKex | Role::TlsVersion => Kind::TlsKex(host_label(snapshot, &f.target, true)),
        Role::TlsLeaf | Role::TlsChain => Kind::TlsCert(host_label(snapshot, &f.target, true)),
        Role::SshClientKex => Kind::SshClient,
        Role::SshUserCa => Kind::UserCa(file_of(&f.locator).to_string()),
        Role::FileEncryptionKey => Kind::AgeKeys(file_of(&f.locator).to_string()),
        Role::VpnKex => Kind::WireGuard(file_of(&f.locator).to_string()),
        Role::ManagedVpnKex => Kind::Tailscale,
        Role::Software => return None,
    })
}

/// Whether a finding needs the operator's attention.
fn actionable(f: &Finding, profile: Profile) -> bool {
    blocks(f.verdict, profile)
        || f.rule == "HYBRID_PATH_INDETERMINATE"
        || (f.verdict == Verdict::Unknown && f.conditional_severity.is_some_and(|t| t <= Tier::P2))
}

fn replacement(profile: Profile) -> &'static str {
    match profile {
        Profile::ImmediateHybrid => "ssh-mldsa44-ed25519 (OpenSSH 10.6+), or ECDSA P-384 / RSA 3072+ as a stopgap",
        Profile::Cnsa20Strict => "ML-DSA-87",
        Profile::StopgapNo256Ecc => "ECDSA P-384 or RSA 3072+",
    }
}

fn keygen(profile: Profile) -> &'static str {
    match profile {
        Profile::ImmediateHybrid => "`ssh-keygen -t mldsa44-ed25519 -f ~/.ssh/id_mldsa` (OpenSSH 10.6+), or stopgap `ssh-keygen -t ecdsa -b 384 -f ~/.ssh/id_ecdsa384` / `ssh-keygen -t rsa -b 4096 -f ~/.ssh/id_rsa4096`",
        Profile::Cnsa20Strict => "an ML-DSA-87 key, using an OpenSSH build that supports it (support not yet verified)",
        Profile::StopgapNo256Ecc => "`ssh-keygen -t ecdsa -b 384 -f ~/.ssh/id_ecdsa384` (or `ssh-keygen -t rsa -b 4096 -f ~/.ssh/id_rsa4096`)",
    }
}

fn tls_group_target(profile: Profile) -> &'static str {
    match profile {
        Profile::ImmediateHybrid => "X25519MLKEM768",
        Profile::Cnsa20Strict => "MLKEM1024",
        Profile::StopgapNo256Ecc => "SecP384r1MLKEM1024",
    }
}

/// OpenSSH-style `SHA256:` fingerprint from a hex digest of the key blob.
fn ssh_fingerprint(hex: &str) -> String {
    use base64::Engine;
    let bytes: Vec<u8> = (0..hex.len() / 2).filter_map(|i| u8::from_str_radix(hex.get(2 * i..2 * i + 2)?, 16).ok()).collect();
    format!("SHA256:{}", base64::engine::general_purpose::STANDARD_NO_PAD.encode(bytes))
}

/// Host keys a live server sent, with size, fingerprint and proof status.
fn host_key_lines(fs: &[&Finding], snapshot: &Snapshot) -> Vec<String> {
    let mut out: Vec<String> = fs
        .iter()
        .flat_map(|f| f.evidence.iter())
        .filter_map(|id| snapshot.observations.iter().find(|o| &o.id == id))
        .filter_map(|o| match &o.facts {
            Facts::Key { algorithm, bits, fingerprint, binding: b @ (Binding::ProvedPossession | Binding::Presented), .. } => {
                let size = bits.map(|b| format!(" {b}-bit")).unwrap_or_default();
                let proof = if *b == Binding::ProvedPossession { "signature verified" } else { "signature NOT verified" };
                Some(format!("{}{size} {} ({proof})", alg_name(algorithm), ssh_fingerprint(fingerprint)))
            }
            _ => None,
        })
        .collect();
    out.sort();
    out.dedup();
    out
}

/// Debian release a target's SSH server reported, if any.
fn debian(snapshot: &Snapshot, target: &str) -> Option<u32> {
    snapshot.observations.iter().find_map(|o| match &o.facts {
        Facts::Software { product, version, .. } if o.target == target && product == "DEBIAN" => version.first().copied(),
        _ => None,
    })
}

/// Tailscale version reported for a target, if any.
fn tailscale_version(snapshot: &Snapshot, target: &str) -> Option<String> {
    snapshot.observations.iter().find_map(|o| match &o.facts {
        Facts::Software { product, version, .. } if o.target == target && product == "TAILSCALE" && !version.is_empty() => {
            Some(version.iter().map(u32::to_string).collect::<Vec<_>>().join("."))
        }
        _ => None,
    })
}

fn ssh_kex_target(profile: Profile) -> &'static str {
    match profile {
        Profile::ImmediateHybrid => "mlkem768x25519-sha256",
        Profile::Cnsa20Strict => "mlkem1024-sha384",
        Profile::StopgapNo256Ecc => "ecdh-sha2-nistp384,ecdh-sha2-nistp521",
    }
}

fn restart_sshd(local: bool) -> &'static str {
    if !local {
        "restart sshd"
    } else if cfg!(target_os = "macos") {
        "`sudo launchctl kickstart -k system/com.openssh.sshd`"
    } else {
        "`sudo systemctl restart ssh` (or `sshd`, depending on the distribution)"
    }
}

/// Weak algorithms in a group, worst first, with counts.
fn weak_list(fs: &[&Finding], profile: Profile) -> Vec<(String, Option<Tier>, usize)> {
    let mut m: BTreeMap<(u8, String), (Option<Tier>, usize)> = BTreeMap::new();
    for f in fs.iter().filter(|f| actionable(f, profile) && f.algorithm.is_some()) {
        let sev = f.severity.filter(|_| f.verdict != Verdict::Unknown).or(f.conditional_severity);
        let e = m.entry((rank(sev), finding_name(f))).or_insert((sev, 0));
        e.1 += 1;
    }
    m.into_iter().map(|((_, n), (s, c))| (n, s, c)).collect()
}

fn join_weak(list: &[(String, Option<Tier>, usize)], counts: bool) -> String {
    list.iter()
        .map(|(n, s, c)| {
            if counts && *c > 1 { format!("{n} ×{c} ({})", severity_word(*s)) } else { format!("{n} ({})", severity_word(*s)) }
        })
        .collect::<Vec<_>>()
        .join(", ")
}

fn has(fs: &[&Finding], rule: &str) -> bool {
    fs.iter().any(|f| f.rule == rule)
}

fn domain_for(kind: &Kind) -> Domain {
    match kind {
        Kind::SshKex(_)
        | Kind::SshHostKeys(_)
        | Kind::SshUserKeyTypes(_)
        | Kind::AuthorizedKeys(_)
        | Kind::OwnKeys
        | Kind::HostKeyFiles
        | Kind::KnownHosts(_)
        | Kind::SshClient
        | Kind::UserCa(_) => Domain::Ssh,
        Kind::TlsKex(_) | Kind::TlsCert(_) => Domain::Tls,
        Kind::WebConfig(_) => Domain::Web,
        Kind::TrustStore(_) | Kind::Certificates => Domain::Certificates,
        Kind::Tailscale => Domain::Tailscale,
        Kind::WireGuard(_) => Domain::WireGuard,
        Kind::AgeKeys(_) => Domain::Age,
    }
}

fn remediation(kind: &Kind, fs: &[&Finding], profile: Profile) -> Remediation {
    match kind {
        Kind::SshKex(_) | Kind::SshClient | Kind::TlsKex(_) => Remediation::Automatic,
        Kind::WebConfig(_) => {
            let has_cert = fs.iter().any(|f| matches!(f.role, Role::TlsLeaf | Role::TlsChain) && actionable(f, profile));
            if has_cert { Remediation::OperatorAction } else { Remediation::Automatic }
        }
        Kind::Tailscale => {
            if has(fs, "KEX_X25519MLKEM768") { Remediation::OperatorAction } else { Remediation::Automatic }
        }
        Kind::SshHostKeys(_)
        | Kind::SshUserKeyTypes(_)
        | Kind::AuthorizedKeys(_)
        | Kind::OwnKeys
        | Kind::HostKeyFiles
        | Kind::KnownHosts(_)
        | Kind::TrustStore(_)
        | Kind::Certificates
        | Kind::TlsCert(_)
        | Kind::UserCa(_)
        | Kind::AgeKeys(_)
        | Kind::WireGuard(_) => Remediation::OperatorAction,
    }
}

fn issue(kind: &Kind, fs: &[&Finding], profile: Profile, snapshot: &Snapshot) -> Issue {
    let weak = weak_list(fs, profile);
    let local = |label: &str| label == "this machine";
    let (title, summary, details, fix): (String, String, Vec<String>, Vec<String>) = match kind {
        Kind::SshKex(label) => {
            let mlkem = has(fs, "KEX_X25519MLKEM768");
            let mut details = vec![format!("Accepts: {}", join_weak(&weak, false))];
            let mut pq: Vec<String> = fs
                    .iter()
                    .filter(|f| f.rule.starts_with("KEX_") && (f.rule.contains("MLKEM") || f.rule.contains("SNTRUP")))
                    .map(|f| finding_name(f))
                    .collect();
            pq.sort();
            pq.dedup();
            if has(fs, "PQ_SILENT_FALLBACK") {
                details.push(format!("Post-quantum {} is offered, but any client can still negotiate the methods above.", pq.join(", ")));
            }
            let summary = if has(fs, "PQ_SILENT_FALLBACK") {
                format!("Offers {}, but still allows {} classical fallback method(s)", pq.join(", "), weak.len())
            } else {
                format!("No post-quantum KEX; accepts {} classical method(s)", weak.len())
            };
            let mut fix = vec![];
            if !mlkem && profile == Profile::ImmediateHybrid {
                let target = fs.first().map(|f| f.target.as_str()).unwrap_or_default();
                fix.push(match debian(snapshot, target) {
                    Some(n) if n <= 12 => format!("This server runs Debian {n}, whose OpenSSH predates ML-KEM. Upgrade to Debian 13 (trixie) or later for mlkem768x25519-sha256."),
                    _ => "Upgrade OpenSSH to 9.9 or later; this server does not offer mlkem768x25519-sha256.".into(),
                });
            }
            if !mlkem && profile == Profile::ImmediateHybrid && !pq.is_empty() {
                fix.push(format!("Until then, in /etc/ssh/sshd_config above any `Match` block: `KexAlgorithms {}`", pq.join(",")));
                fix.push("After upgrading: `KexAlgorithms mlkem768x25519-sha256`".into());
            } else {
                fix.push(format!("In /etc/ssh/sshd_config, above any `Match` block: `KexAlgorithms {}`", ssh_kex_target(profile)));
            }
            fix.push(format!("Check the config with `sudo sshd -t`, then {}.", restart_sshd(local(label))));
            fix.push("Keep your current session open until a fresh login works. Clients older than OpenSSH 9.9 will no longer connect.".into());
            (format!("SSH server on {label} allows key exchange that is not quantum-safe"), summary, details, fix)
        }
        Kind::SshHostKeys(label) => {
            let names: Vec<&str> = weak.iter().map(|(n, _, _)| n.as_str()).collect();
            (
                format!("SSH server on {label} proves its identity with weak host keys"),
                format!("Advertises {} — rotate host keys and share the new fingerprint", names.join(", ")),
                std::iter::once(format!("Host key types: {}", join_weak(&weak, false))).chain(host_key_lines(fs, snapshot)).collect(),
                vec![
                    format!("Remove the `HostKey` lines for those types from /etc/ssh/sshd_config. Keep only: {}.", replacement(profile)),
                    match profile {
                        Profile::ImmediateHybrid => "On OpenSSH 10.6+: `sudo ssh-keygen -t mldsa44-ed25519 -N '' -f /etc/ssh/ssh_host_mldsa_key` (note: experimental 10.4/10.5 `@openssh.com` keys must be regenerated). Stopgap: `sudo ssh-keygen -t ecdsa -b 384 -N '' -f /etc/ssh/ssh_host_ecdsa384_key`.".into(),
                        Profile::Cnsa20Strict => "Add an ML-DSA-87 host key with an OpenSSH build that supports it (support not yet verified).".into(),
                        Profile::StopgapNo256Ecc => "If you need one: `sudo ssh-keygen -t ecdsa -b 384 -N '' -f /etc/ssh/ssh_host_ecdsa384_key`, then add `HostKey /etc/ssh/ssh_host_ecdsa384_key`.".into(),
                    },
                    format!("Check with `sudo sshd -t`, then {}.", restart_sshd(local(label))),
                    "Tell users the new fingerprint (`ssh-keygen -lf <key>.pub`); their clients will ask them to confirm it.".into(),
                ],
            )
        }
        Kind::SshUserKeyTypes(label) => {
            let names: Vec<&str> = weak.iter().map(|(n, _, _)| n.as_str()).collect();
            (
                format!("SSH server on {label} accepts weak user key types"),
                format!("PubkeyAcceptedAlgorithms still permits {}", names.join(", ")),
                vec![format!("PubkeyAcceptedAlgorithms includes: {}", join_weak(&weak, false))],
                vec![
                    "First replace users' weak keys (see the authorized_keys items).".into(),
                    "Then restrict `PubkeyAcceptedAlgorithms` in /etc/ssh/sshd_config (OpenSSH 10.6+: include `ssh-mldsa44-ed25519`; stopgap: `rsa-sha2-512,rsa-sha2-256,ecdsa-sha2-nistp384,ecdsa-sha2-nistp521`).".into(),
                    format!("Check with `sudo sshd -t`, then {}. Anyone still using an Ed25519 or P-256 key will be locked out.", restart_sshd(local(label))),
                ],
            )
        }
        Kind::AuthorizedKeys(file) => {
            let mut members: Vec<_> = fs.iter().filter(|f| actionable(f, profile) && f.algorithm.is_some()).collect();
            members.sort_by_key(|f| line_of(&f.locator).and_then(|n| n.parse::<u64>().ok()));
            let mut details: Vec<String> = members
                .iter()
                .take(12)
                .map(|f| format!("line {}: {} ({})", line_of(&f.locator).unwrap_or("?"), finding_name(f), severity_word(f.severity)))
                .collect();
            if members.len() > 12 {
                details.push(format!("…and {} more", members.len() - 12));
            }
            (
                format!("{} lets in {} key(s) that are not quantum-safe", tilde(file), members.len()),
                format!("{} weak key(s) — add replacement public keys and verify login before removing", members.len()),
                details,
                vec![
                    format!("Each key's owner creates a replacement: {}.", keygen(profile)),
                    format!("Add the new public keys to {} and confirm each owner can log in with them.", tilde(file)),
                    "Then delete the lines listed above. Keep a session open while you do this.".into(),
                ],
            )
        }
        Kind::OwnKeys => {
            let mut keys: Vec<String> =
                fs.iter().filter(|f| actionable(f, profile)).map(|f| format!("{}: {}", tilde(file_of(&f.locator)), finding_name(f))).collect();
            keys.sort();
            keys.dedup();
            (
                "Your SSH keys are not quantum-safe; every server or service that accepts them is exposed".into(),
                format!("{} weak key file(s) — rotate across servers, GitHub/GitLab, and deploy keys", keys.len()),
                keys,
                vec![
                    format!("Create a replacement: {}.", keygen(profile)),
                    "Install the new public key everywhere the old one works: servers' authorized_keys, GitHub/GitLab SSH keys, deploy keys.".into(),
                    "Remove the old public key from those places, then retire the old private key.".into(),
                ],
            )
        }
        Kind::HostKeyFiles => {
            let mut keys: Vec<String> =
                fs.iter().filter(|f| actionable(f, profile)).map(|f| format!("{}: {}", file_of(&f.locator), finding_name(f))).collect();
            keys.sort();
            keys.dedup();
            (
                "SSH host key files with weak algorithms exist on this machine".into(),
                format!("{} weak host key file(s) on disk — run `sudo pqc` to check if sshd loads them", keys.len()),
                keys,
                vec!["They matter only if sshd uses them. Run `sudo pqc` so pqc can read sshd's effective configuration.".into()],
            )
        }
        Kind::KnownHosts(file) => {
            let n = fs.iter().filter(|f| f.rule == "WEAK_TRUST_SET").count();
            (
                format!("{n} server(s) you connect to are pinned to weak host keys in {}", tilde(file)),
                format!("{n} pinned host(s) wait on remote servers to rotate host keys first"),
                vec![join_weak(&weak, true)],
                vec![
                    "Nothing to change locally yet: those servers must first offer stronger host keys.".into(),
                    "After they upgrade, replace the old entries (`ssh-keygen -R <host>`, reconnect, verify the new fingerprint).".into(),
                ],
            )
        }
        Kind::TrustStore(file) => {
            let n = fs.iter().filter(|f| f.rule != "WEAK_TRUST_SET" && actionable(f, profile)).count();
            (
                format!("{n} root certificate(s) in {file} use weak algorithms"),
                format!("{n} OS-maintained root CA(s) — keep OS trust store updated; do not delete manually"),
                vec![join_weak(&weak, true)],
                vec![
                    "This store is maintained by your OS vendor or ca-certificates package; keep it updated.".into(),
                    "Removing a root breaks every site that chains to it. Remove one only if you know nothing you rely on uses it.".into(),
                ],
            )
        }
        Kind::Certificates => {
            let mut certs: Vec<String> =
                fs.iter().filter(|f| actionable(f, profile)).map(|f| format!("{}: {}", tilde(file_of(&f.locator)), finding_name(f))).collect();
            certs.sort();
            certs.dedup();
            (
                "Certificates on disk use weak keys".into(),
                format!("{} certificate file(s) on disk use weak keys — verify if any service loads them", certs.len()),
                certs,
                vec!["If a service uses one of these, reissue it with an ECDSA P-384 or RSA 3072+ key (or ML-DSA once your CA supports it).".into()],
            )
        }
        Kind::TlsKex(label) => {
            let hybrid = has(fs, "KEX_X25519MLKEM768") || has(fs, "KEX_SECP384R1MLKEM1024");
            let mut details = vec![format!("Accepts: {}", join_weak(&weak, false))];
            if has(fs, "PQ_SILENT_FALLBACK") {
                details.push("Post-quantum X25519MLKEM768 works, but clients can still fall back to the above.".into());
            }
            if has(fs, "HYBRID_PATH_INDETERMINATE") {
                details.push("The post-quantum handshake timed out; a middlebox may be dropping large ClientHello messages.".into());
            }
            let summary = if has(fs, "HYBRID_PATH_INDETERMINATE") {
                "Post-quantum TLS handshake timed out — check for middleboxes dropping large ClientHello".into()
            } else if has(fs, "PQ_SILENT_FALLBACK") {
                format!("Negotiates hybrid ML-KEM, but still accepts {} classical fallback(s)", weak.len())
            } else if has(fs, "TLS_LEGACY_VERSION") {
                "Allows legacy TLS below 1.3 and classical key exchange".into()
            } else {
                format!("No hybrid ML-KEM negotiated; accepts {} classical group(s)", weak.len())
            };
            let mut fix = vec![];
            let group = tls_group_target(profile);
            if !hybrid {
                fix.push(format!("This server does not negotiate {group}: upgrade its TLS library (OpenSSL 3.5.10+ LTS / 4.x, Go 1.24+, or rustls 0.23.27+)."));
            }
            fix.push(format!("Restrict key exchange to {group} (nginx: `ssl_ecdh_curve {group};`, Caddy: `curves {}`, HAProxy: `curves {group}`, Apache: `SSLOpenSSLConfCmd Groups {group}`).", group.to_ascii_lowercase()));
            if has(fs, "TLS_LEGACY_VERSION") {
                fix.push("Allow only TLS 1.3 (nginx: `ssl_protocols TLSv1.3;`).".into());
            }
            fix.push("Clients without post-quantum support will fail to connect. Reload, then run pqc again.".into());
            (format!("TLS on {label} allows connections that are not quantum-safe"), summary, details, fix)
        }
        Kind::TlsCert(label) => {
            let p256_ca = fs.iter().any(|f| f.role == Role::TlsChain && f.rule == "AUTH_ECDSA_P256" && actionable(f, profile));
            let mut details: Vec<String> = fs
                .iter()
                .filter(|f| actionable(f, profile) && f.algorithm.is_some())
                .map(|f| {
                    let what = if f.role == Role::TlsLeaf { "server certificate" } else { "issuing certificate" };
                    format!("{what}: {} ({})", finding_name(f), severity_word(f.severity.filter(|_| f.verdict != Verdict::Unknown).or(f.conditional_severity)))
                })
                .collect();
            if p256_ca {
                details.push("Chrome 164 and Edge will distrust TLS chains with ECDSA P-256 CA/intermediate keys starting March 15, 2027.".into());
            }
            let summary = if p256_ca {
                "Chain includes an ECDSA P-256 issuing CA — Chrome/Edge distrust begins March 15, 2027".into()
            } else {
                "Weak TLS certificate key — reissue with ECDSA P-384, RSA 3072+, or ML-DSA".into()
            };
            let fix = match profile {
                Profile::Cnsa20Strict => vec![
                    "Reissue the certificate with an ML-DSA-87 key from a CA whose chain is also ML-DSA-87.".into(),
                ],
                _ => {
                    let mut steps = vec![
                        "Reissue the certificate with an ECDSA P-384 or RSA 3072+ key (Let's Encrypt Dec 2026 guidance; certbot: `--key-type ecdsa --elliptic-curve secp384r1`, Caddy: global `key_type p384`).".into(),
                        "If the issuing certificate uses ECDSA P-256, switch to a P-384 or RSA-3072+ CA chain before Chrome/Edge's March 15, 2027 distrust date.".into(),
                        "Prepare to move to ML-DSA / Merkle Tree Certificates as CAs roll them out (Let's Encrypt targets GA in Feb 2027).".into(),
                    ];
                    if !p256_ca {
                        steps[1] = "If the issuing certificate is weak, choose a CA chain with P-384 or RSA-3072+ keys (Chrome/Edge distrust ECDSA P-256 CA keys starting March 15, 2027).".into();
                    }
                    steps
                }
            };
            (format!("TLS certificate chain on {label} uses weak keys"), summary, details, fix)
        }
        Kind::WebConfig(file) => {
            let mut lines: Vec<(u64, String)> = fs
                .iter()
                .filter(|f| actionable(f, profile) && f.algorithm.is_some())
                .map(|f| {
                    let n = line_of(&f.locator).unwrap_or("?");
                    let what = match f.role {
                        Role::TlsKex => "key exchange",
                        Role::TlsVersion => "protocol",
                        Role::TlsLeaf => "certificate key",
                        _ => "issuing certificate key",
                    };
                    (n.parse().unwrap_or(0), format!("line {n}: {what} {} ({})", finding_name(f), severity_word(f.severity)))
                })
                .collect();
            lines.sort();
            lines.dedup();
            let has_cert = fs.iter().any(|f| matches!(f.role, Role::TlsLeaf | Role::TlsChain) && actionable(f, profile));
            let p256_ca = fs.iter().any(|f| f.role == Role::TlsChain && f.rule == "AUTH_ECDSA_P256" && actionable(f, profile));
            let group = tls_group_target(profile);
            let summary = if p256_ca {
                format!("{} weak setting(s) including ECDSA P-256 CA chain (Chrome/Edge distrust Mar 15, 2027)", lines.len())
            } else if has_cert {
                format!("{} weak TLS and certificate key setting(s) in {}", lines.len(), tilde(file))
            } else {
                format!("{} weak TLS curve/protocol setting(s) — explicit curve lists can suppress OpenSSL 3.5+ PQ defaults", lines.len())
            };
            let mut fix = vec![format!(
                "Set key exchange to {group} only (nginx: `ssl_ecdh_curve {group};`, Caddy: `tls {{ curves {} }}`, HAProxy: `curves {group}`, Apache: `SSLOpenSSLConfCmd Groups {group}`).",
                group.to_ascii_lowercase()
            )];
            if has(fs, "TLS_LEGACY_VERSION") {
                fix.push("Allow only TLS 1.3 (nginx: `ssl_protocols TLSv1.3;`, Caddy: `protocols tls1.3`, HAProxy: `ssl-min-ver TLSv1.3`, Apache: `SSLProtocol TLSv1.3`).".into());
            }
            if has_cert {
                fix.push("Replace weak certificate keys with ECDSA P-384 or RSA 3072+ (Caddy: global `key_type p384`; certbot: `--key-type ecdsa --elliptic-curve secp384r1`). Avoid ECDSA P-256 CA chains before Chrome/Edge's March 15, 2027 distrust date.".into());
            }
            fix.push("Test the configuration (`nginx -t`, `caddy validate`, `haproxy -c -f`, `apachectl configtest`), reload, then run pqc again.".into());
            (
                format!("TLS settings in {} allow connections that are not quantum-safe", tilde(file)),
                summary,
                lines.into_iter().map(|(_, l)| l).collect(),
                fix,
            )
        }
        Kind::SshClient => {
            let order: Vec<String> = fs
                .first()
                .and_then(|f| f.evidence.first())
                .and_then(|id| snapshot.observations.iter().find(|o| &o.id == id))
                .map(|o| match &o.facts {
                    Facts::Offer { offered, .. } => offered.clone(),
                    _ => vec![],
                })
                .unwrap_or_default();
            let mlkem = order.iter().any(|a| a == "ssh-kex:mlkem768x25519-sha256");
            let first_weak = fs.iter().any(|f| f.rule != "SSH_CLIENT_CLASSICAL_FALLBACK" && blocks(f.verdict, profile) && f.severity.is_some());
            let macos_crypto = cfg!(target_os = "macos") && std::path::Path::new("/etc/ssh/crypto.conf").exists();
            let names: Vec<String> = order.iter().take(6).map(|a| alg_name(a)).collect();
            let mut details = vec![format!("Offers, in order: {}{}", names.join(", "), if order.len() > 6 { ", …" } else { "" })];
            if macos_crypto {
                details.push("macOS's /etc/ssh/crypto.conf (`KexAlgorithms ^ecdh-sha2-nistp256`) moves P-256 to the front; your own ~/.ssh/config setting takes precedence over it.".into());
            }
            let summary = if macos_crypto && first_weak {
                "macOS /etc/ssh/crypto.conf puts P-256 ahead of mlkem768x25519-sha256 — override in ~/.ssh/config".into()
            } else if !mlkem {
                "OpenSSH client predates ML-KEM — upgrade to OpenSSH 9.9+".into()
            } else if first_weak {
                "Offers classical KEX ahead of mlkem768x25519-sha256 — override in ~/.ssh/config".into()
            } else {
                "Prefers ML-KEM, but still falls back to classical KEX for older servers".into()
            };
            let mut fix = vec![];
            if mlkem {
                fix.push("Add at the top of ~/.ssh/config: `Host *` followed by `  KexAlgorithms mlkem768x25519-sha256`".into());
                fix.push("Servers without ML-KEM will then refuse to connect. If you must reach one, give it its own `Host oldbox` block above `Host *` with the method it supports; those sessions stay exposed.".into());
            } else {
                fix.push("This OpenSSH client predates ML-KEM: upgrade it (OpenSSH 9.9+).".into());
                fix.push("Meanwhile, at the top of ~/.ssh/config: `Host *` followed by `  KexAlgorithms sntrup761x25519-sha512@openssh.com`".into());
            }
            fix.push("Check with `ssh -G example.invalid | grep kexalgorithms`, then run pqc again.".into());
            let title = if first_weak {
                "Your SSH client prefers key exchange that is not quantum-safe, even with servers that support post-quantum".to_string()
            } else {
                "Your SSH client falls back to key exchange that is not quantum-safe".to_string()
            };
            (title, summary, details, fix)
        }
        Kind::UserCa(file) => (
            format!("sshd trusts a user certificate authority with a weak key ({})", tilde(file)),
            "Trusted user CA key uses a weak algorithm — rotate CA key and re-sign user certs".into(),
            vec![join_weak(&weak, false)],
            vec![
                format!("Create a replacement CA key: {}.", match profile {
                    Profile::ImmediateHybrid => "`ssh-keygen -t mldsa44-ed25519 -f user_ca_mldsa` (OpenSSH 10.6+), or stopgap `ssh-keygen -t ecdsa -b 384 -f user_ca_p384`",
                    Profile::Cnsa20Strict => "an ML-DSA-87 key, using an OpenSSH build that supports it",
                    Profile::StopgapNo256Ecc => "`ssh-keygen -t ecdsa -b 384 -f user_ca_p384`",
                }),
                format!("Re-sign user certificates with it; during the switch list both CA keys in {}.", tilde(file)),
                "Then remove the old CA key and restart sshd. Certificates signed by it stop working.".into(),
            ],
        ),
        Kind::AgeKeys(file) => (
            format!("age identities in {} are not quantum-safe; files encrypted to them can be recorded now and decrypted later", tilde(file)),
            "Classical X25519 age identity — generate an age1pq1… key and re-encrypt secrets".into(),
            vec![join_weak(&weak, true)],
            vec![
                "Create a post-quantum identity with age 1.4+ / rage 0.13+ (`age-keygen -o keys-pq.txt` defaults to PQ; on age 1.3 use `age-keygen -pq -o keys-pq.txt` — recipient starts with `age1pq1` or `age1tagpq1`).".into(),
                "Re-encrypt to the new recipient. With sops: ensure sops is upgraded past v3.11.0 (bundled with age 1.3.1+), add the `age1pq1…` recipient to .sops.yaml, run `sops updatekeys <file>` for each file, then remove the old recipient and run it again.".into(),
                "Keep the old identity until nothing is encrypted to it. Copies already encrypted to it elsewhere (backups, git history) stay exposed.".into(),
            ],
        ),
        Kind::WireGuard(file) => (
            format!("WireGuard tunnel in {} uses X25519 key exchange only", tilde(file)),
            "X25519-only WireGuard tunnel — add PresharedKey per peer or deploy Rosenpass".into(),
            vec!["WireGuard has no post-quantum key exchange; a pre-shared key mixed into each handshake is its quantum-resistant layer.".into()],
            vec![
                "For each [Peer], generate a key with `wg genpsk` and set `PresharedKey` on both ends, delivering it out of band (not over the tunnel).".into(),
                "Or run Rosenpass alongside WireGuard to rotate pre-shared keys with ML-KEM.".into(),
            ],
        ),
        Kind::Tailscale => {
            let ver = fs.first().and_then(|f| tailscale_version(snapshot, &f.target));
            if has(fs, "KEX_X25519MLKEM768") {
                let running = match &ver {
                    Some(v) => format!("Running Tailscale {v}, which negotiates ML-KEM-768 + X25519 (Noise IKhfs) with peers on 1.106.3+."),
                    None => "Tailscale negotiates ML-KEM-768 + X25519 (Noise IKhfs) with supported peers.".into(),
                };
                let why = match profile {
                    Profile::Cnsa20Strict => "CNSA 2.0 strict requires standalone ML-KEM-1024; hybrid X25519 + ML-KEM-768 is transitional.",
                    Profile::StopgapNo256Ecc => "This profile excludes 256-bit ECC, including X25519 in X25519 + ML-KEM-768.",
                    Profile::ImmediateHybrid => "Hybrid X25519 + ML-KEM-768 does not meet this profile.",
                };
                let summary = match &ver {
                    Some(v) => format!("Tailscale {v} uses hybrid ML-KEM-768 + X25519 — not accepted under {}", profile.as_str()),
                    None => format!("Hybrid ML-KEM-768 + X25519 is not accepted under {}", profile.as_str()),
                };
                (
                    "Tailscale uses hybrid ML-KEM-768 + X25519, which does not meet this profile".into(),
                    summary,
                    vec![running, why.into()],
                    vec![
                        "Tailscale currently offers ML-KEM-768 + X25519 only (not standalone ML-KEM-1024 or P-384).".into(),
                        "Record a scoped, expiring risk decision if acceptable, or layer profile-compliant SSH/TLS inside the tunnel.".into(),
                    ],
                )
            } else {
                let (summary, detail) = match ver {
                    Some(v) => (
                        format!("Running Tailscale {v} — upgrade to 1.106.3+ for ML-KEM-768 (Noise IKhfs)"),
                        format!("Running Tailscale {v}; post-quantum ML-KEM-768 (Noise IKhfs) WireGuard handshakes require Tailscale 1.106.3 or newer."),
                    ),
                    None => (
                        "Tailscale version unknown — upgrade to 1.106.3+ for ML-KEM-768 (Noise IKhfs)".into(),
                        "Tailscale version was not observed; post-quantum ML-KEM-768 (Noise IKhfs) WireGuard handshakes require Tailscale 1.106.3 or newer.".into(),
                    ),
                };
                (
                    "Tailscale traffic between your machines uses X25519 key exchange only".into(),
                    summary,
                    vec![detail],
                    vec![
                        "Upgrade Tailscale on this machine to 1.106.3 or newer (`tailscale update`, or via your OS package manager or app store) to enable ML-KEM-768 (Noise IKhfs) WireGuard handshakes.".into(),
                        "Upgrade all peers in your tailnet to 1.106.3 or newer — connections to older peers silently fall back to classical X25519 (Tailscale 1.106.4+ shows `hybrid-pq` per peer in `tailscale status --verbose`).".into(),
                        "Verify with `tailscale version`, then run `pqc` again. Until every peer is upgraded, continue using post-quantum SSH and TLS inside the tunnel (Tailscale Serve's HTTPS negotiates X25519MLKEM768).".into(),
                    ],
                )
            }
        }
    };

    let sevs: Vec<(Option<Tier>, bool)> = fs
        .iter()
        .filter(|f| actionable(f, profile))
        .map(|f| if f.verdict == Verdict::Unknown { (f.conditional_severity.or(f.severity), true) } else { (f.severity, false) })
        .collect();
    let (severity, conditional) = sevs.iter().min_by_key(|(s, c)| (rank(*s), *c)).copied().unwrap_or((Some(Tier::P3), true));
    let urgent = matches!(severity, Some(Tier::P0 | Tier::P1));
    let category = match kind {
        _ if fs.iter().all(|f| f.role.depends_on_others()) => Category::WaitingOnOthers,
        Kind::OwnKeys if urgent => Category::FixNow,
        Kind::HostKeyFiles | Kind::Certificates | Kind::OwnKeys => Category::CheckManually,
        _ if fs.iter().any(|f| blocks(f.verdict, profile) && matches!(f.severity, Some(Tier::P0 | Tier::P1))) => Category::FixNow,
        _ if fs.iter().any(|f| blocks(f.verdict, profile)) => Category::FixSoon,
        _ => Category::CheckManually,
    };
    let remediation = remediation(kind, fs, profile);
    let domain = domain_for(kind);
    let mut targets: Vec<String> = fs.iter().map(|f| f.target.clone()).collect();
    targets.sort();
    targets.dedup();
    Issue {
        category,
        remediation,
        domain,
        severity,
        conditional,
        title,
        summary,
        details,
        fix,
        targets,
        findings: fs.iter().filter(|f| actionable(f, profile)).map(|f| f.key.clone()).collect(),
    }
}

fn reason_text(r: Reason) -> &'static str {
    match r {
        Reason::Ok => "ok",
        Reason::NotFound => "not found",
        Reason::AccessDenied => "permission denied",
        Reason::ScopeDenied => "outside what pqc was allowed to examine",
        Reason::TooLarge => "file too large",
        Reason::BudgetExhausted => "too many files",
        Reason::ParseError => "could not be parsed",
        Reason::UnsupportedFormat => "unsupported format",
        Reason::EncryptedAlgorithmUnknown => "encrypted; algorithm not visible",
        Reason::OuterPublicUnverified => "public part read without decrypting",
        Reason::ConnectFailed => "connection failed",
        Reason::Timeout => "timed out",
        Reason::ProtocolError => "unexpected response",
        Reason::HandshakeFailed => "TLS handshake failed",
        Reason::ClientUnsupported => "not testable with this client",
        Reason::UnrecognizedAlgorithm => "uses an algorithm pqc does not recognize",
        Reason::DynamicSource => "keys come from a command pqc does not run; check that source by hand",
        Reason::NothingToExamine => "nothing was declared to examine",
    }
}

pub fn report(snapshot: &Snapshot, a: &Assessment) -> Report {
    let mut groups: BTreeMap<Kind, Vec<&Finding>> = BTreeMap::new();
    for f in &a.findings {
        if let Some(k) = kind(f, snapshot) {
            groups.entry(k).or_default().push(f);
        }
    }
    let mut issues: Vec<Issue> = groups
        .iter()
        .filter(|(_, fs)| fs.iter().any(|f| actionable(f, a.profile)))
        .map(|(k, fs)| issue(k, fs, a.profile, snapshot))
        .collect();
    issues.sort_by(|x, y| {
        (x.section(), x.category, rank(x.severity), x.conditional, &x.title)
            .cmp(&(y.section(), y.category, rank(y.severity), y.conditional, &y.title))
    });

    let mut unchecked: Vec<String> = a
        .coverage
        .iter()
        .filter(|c| c.gap())
        .map(|c| format!("{}: {}", tilde(&c.locator), reason_text(c.reason)))
        .collect();
    unchecked.sort();
    unchecked.dedup();
    let unreadable = a.coverage.iter().filter(|c| !c.required && !c.complete && c.reason == Reason::AccessDenied).count();
    let ok = a.findings.iter().filter(|f| matches!(f.verdict, Verdict::Pass | Verdict::Stopgap)).count();
    Report { issues, unchecked, unreadable, ok }
}

/// Format a deterministic, copy-paste-ready remediation prompt for a single
/// operator issue. Built strictly from sanitized `Issue` fields (local paths,
/// operator-named hosts, and catalog algorithm names; zero remote text).
pub fn issue_prompt(issue: &Issue, profile: Profile, snapshot_id: Option<i64>) -> String {
    issues_prompt(&[issue], profile, snapshot_id, None)
}

/// Format a deterministic remediation prompt covering all actionable
/// (`FixNow` and `FixSoon`) issues in a report. Returns `None` when none exist.
pub fn batch_prompt(
    r: &Report,
    profile: Profile,
    snapshot_id: Option<i64>,
    targets_label: Option<&str>,
) -> Option<String> {
    let actionable: Vec<&Issue> = r.issues.iter().filter(|i| i.is_actionable()).collect();
    if actionable.is_empty() {
        return None;
    }
    Some(issues_prompt(&actionable, profile, snapshot_id, targets_label))
}

/// Format a deterministic remediation prompt covering only actionable
/// automatic fixes (software upgrades and local config changes with no key
/// distribution or data migration). Returns `None` when none exist.
pub fn batch_auto_prompt(
    r: &Report,
    profile: Profile,
    snapshot_id: Option<i64>,
    targets_label: Option<&str>,
) -> Option<String> {
    let auto: Vec<&Issue> = r
        .issues
        .iter()
        .filter(|i| i.is_actionable() && i.remediation == Remediation::Automatic)
        .collect();
    if auto.is_empty() {
        return None;
    }
    Some(issues_prompt(&auto, profile, snapshot_id, targets_label))
}

fn write_prompt_issue(o: &mut String, idx: Option<usize>, item: &Issue) {
    use std::fmt::Write as _;
    let mut sev = severity_word(item.severity).to_uppercase();
    if item.conditional {
        sev.push_str(" IF IN USE");
    }
    let _ = writeln!(o);
    match idx {
        None => {
            let _ = writeln!(o, "Issue: [{sev}] {}", item.title);
            let mode = match item.remediation {
                Remediation::Automatic => "Automatic fix (local upgrade/config change; no key distribution or migration)",
                Remediation::OperatorAction => "Requires operator action (key rotation, distribution, or migration; confirm before mutating keys or locking out users)",
            };
            let _ = writeln!(o, "Remediation: {mode}");
        }
        Some(n) => {
            let _ = writeln!(o, "{n}. [{sev}] {}", item.title);
        }
    }
    if !item.targets.is_empty() {
        let _ = writeln!(o, "Targets: {}", item.targets.join(", "));
    }
    if !item.details.is_empty() {
        let _ = writeln!(o, "Observed:");
        for d in &item.details {
            let _ = writeln!(o, "- {d}");
        }
    }
    if !item.fix.is_empty() {
        let _ = writeln!(o, "Steps:");
        for (n, f) in item.fix.iter().enumerate() {
            let _ = writeln!(o, "{}. {f}", n + 1);
        }
    }
}

/// Format a deterministic remediation prompt for one or more selected issues.
pub fn issues_prompt(
    issues: &[&Issue],
    profile: Profile,
    snapshot_id: Option<i64>,
    targets_label: Option<&str>,
) -> String {
    use std::fmt::Write as _;
    let mut o = String::new();
    let prof = profile.as_str();
    let snap = snapshot_id.map(|id| format!(", snapshot #{id}")).unwrap_or_default();
    let scope = targets_label.filter(|s| !s.is_empty()).map(|s| format!(" on {s}")).unwrap_or_default();
    let auto: Vec<&Issue> = issues.iter().copied().filter(|i| i.remediation == Remediation::Automatic).collect();
    let op: Vec<&Issue> = issues.iter().copied().filter(|i| i.remediation == Remediation::OperatorAction).collect();

    if issues.len() == 1 {
        let _ = writeln!(o, "Remediate this post-quantum cryptography issue{scope} reported by `pqc` (profile: {prof}{snap}).");
        write_prompt_issue(&mut o, None, issues[0]);
    } else if !auto.is_empty() && !op.is_empty() {
        let _ = writeln!(
            o,
            "Remediate these {} post-quantum cryptography issues{scope} reported by `pqc` (profile: {prof}{snap}) in priority order.",
            issues.len()
        );
        let _ = writeln!(o, "\n## Automatic fixes (apply directly — local upgrades/config changes, no key distribution or migration)");
        let mut n = 0;
        for item in &auto {
            n += 1;
            write_prompt_issue(&mut o, Some(n), item);
        }
        let _ = writeln!(o, "\n## Requires operator action (confirm with the operator before rotating keys, updating authorized_keys, or re-encrypting files)");
        for item in &op {
            n += 1;
            write_prompt_issue(&mut o, Some(n), item);
        }
    } else if !auto.is_empty() {
        let _ = writeln!(
            o,
            "Remediate these {} automatic post-quantum cryptography fixes{scope} reported by `pqc` (profile: {prof}{snap}) in priority order (local upgrades and config changes; no key distribution or migration).",
            issues.len()
        );
        for (idx, item) in auto.iter().enumerate() {
            write_prompt_issue(&mut o, Some(idx + 1), item);
        }
    } else {
        let _ = writeln!(
            o,
            "Remediate these {} post-quantum cryptography issues{scope} reported by `pqc` (profile: {prof}{snap}) in priority order (all require operator coordination).",
            issues.len()
        );
        for (idx, item) in op.iter().enumerate() {
            write_prompt_issue(&mut o, Some(idx + 1), item);
        }
    }

    let _ = writeln!(o, "\nSafety rules:");
    let _ = writeln!(o, "- Validate configuration syntax (`sshd -t`, `nginx -t`, `apachectl configtest`, etc.) before reloading services, and keep an active admin session open when modifying SSH.");
    if !op.is_empty() {
        let _ = writeln!(o, "- Confirm with the operator before generating or rotating keys, editing `authorized_keys`, or re-encrypting files.");
    }
    let _ = writeln!(o, "- Add and verify replacement keys or certificates before removing ALL weak entries (leaving any weak key keeps the trust set critical).");
    let _ = writeln!(o, "- Do not delete OS root CAs or wipe `known_hosts`.");
    let _ = writeln!(o, "\nVerification:");
    let _ = writeln!(o, "- Re-run `sudo pqc --profile {prof}` (or `pqc --profile {prof}` if non-root).");
    if let Some(id) = snapshot_id {
        let _ = writeln!(
            o,
            "- Run `pqc diff --from {id} --to <NEW_SNAPSHOT_ID> --profile {prof}` and confirm the targeted findings report `resolved` (not `unobserved`)."
        );
    }
    o
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::evidence::{Axis, Binding, Evidence, Outcome, context};
    use crate::policy::{Policy, evaluate};
    use crate::scope::Inventory;

    #[test]
    fn groups_into_operator_issues() {
        let p = Policy::embedded();
        let inv = Inventory::parse(
            br#"{"v":1,"targets":[{"id":"this-machine","owner":"o","modes":["local"],"local":{"roots":["/x"]}},
                {"id":"this-machine-ssh-22","owner":"o","modes":["active"],"endpoint":{"transport":"ssh","host":"127.0.0.1","port":22,"allowed_ips":["127.0.0.1"]}}]}"#,
        )
        .unwrap();
        let mut ev = Evidence::default();
        let ak = context("file", &["/x/authorized_keys"]);
        for (i, alg) in ["ssh-key:ssh-ed25519", "ssh-key:ecdsa-sha2-nistp256"].iter().enumerate() {
            ev.observe("this-machine", &ak, &format!("/x/authorized_keys:{}", i + 3), Role::SshUserAuth, Facts::Key {
                algorithm: alg.to_string(), bits: None, fingerprint: format!("f{i}"), binding: Binding::Accepted, set: Some(ak.clone()),
            });
        }
        let kh = context("file", &["/x/known_hosts"]);
        ev.observe("this-machine", &kh, "/x/known_hosts:1", Role::SshKnownHost, Facts::Key {
            algorithm: "ssh-key:ssh-ed25519".into(), bits: None, fingerprint: "k".into(), binding: Binding::Accepted, set: Some("h1".into()),
        });
        let ep = context("ssh-endpoint", &["127.0.0.1:22"]);
        for alg in ["ssh-kex:mlkem768x25519-sha256", "ssh-kex:curve25519-sha256"] {
            ev.observe("this-machine-ssh-22", &ep, "127.0.0.1:22", Role::SshKex, Facts::Offer {
                row: "ssh-kexinit".into(), axis: Axis::Kex, offered: vec![], selected: Some(alg.into()), outcome: Outcome::Advertised,
            });
        }
        let snap = Snapshot::seal(inv.hash(), "p".into(), inv.targets.clone(), ev);
        let r = report(&snap, &evaluate(&snap, p, Profile::ImmediateHybrid));
        let summary: Vec<(Category, &str)> = r.issues.iter().map(|i| (i.category, i.title.as_str())).collect();
        assert_eq!(summary.len(), 3, "{summary:#?}");
        assert_eq!(r.issues[0].category, Category::FixNow);
        assert!(summary.contains(&(Category::FixNow, "/x/authorized_keys lets in 2 key(s) that are not quantum-safe")));
        assert!(summary.contains(&(Category::FixNow, "SSH server on this machine allows key exchange that is not quantum-safe")));
        assert_eq!(r.issues[2].category, Category::WaitingOnOthers);
        let kex = r.issues.iter().find(|i| i.title.starts_with("SSH server")).unwrap();
        assert_eq!(kex.details[0], "Accepts: curve25519-sha256 (critical)");
        assert!(kex.fix.iter().any(|l| l.contains("KexAlgorithms mlkem768x25519-sha256")));
        assert_eq!(r.ok, 1);
    }

    #[test]
    fn builds_deterministic_single_and_batch_agent_prompts() {
        let p = Policy::embedded();
        let inv = Inventory::parse(
            br#"{"v":1,"targets":[{"id":"this-machine","owner":"o","modes":["local"],"local":{"roots":["/x"]}},
                {"id":"this-machine-ssh-22","owner":"o","modes":["active"],"endpoint":{"transport":"ssh","host":"127.0.0.1","port":22,"allowed_ips":["127.0.0.1"]}}]}"#,
        )
        .unwrap();
        let mut ev = Evidence::default();
        let ak = context("file", &["/x/authorized_keys"]);
        ev.observe("this-machine", &ak, "/x/authorized_keys:3", Role::SshUserAuth, Facts::Key {
            algorithm: "ssh-key:ssh-ed25519".into(), bits: None, fingerprint: "f0".into(), binding: Binding::Accepted, set: Some(ak.clone()),
        });
        let kh = context("file", &["/x/known_hosts"]);
        ev.observe("this-machine", &kh, "/x/known_hosts:1", Role::SshKnownHost, Facts::Key {
            algorithm: "ssh-key:ssh-ed25519".into(), bits: None, fingerprint: "k".into(), binding: Binding::Accepted, set: Some("h1".into()),
        });
        let ep = context("ssh-endpoint", &["127.0.0.1:22"]);
        for alg in ["ssh-kex:mlkem768x25519-sha256", "ssh-kex:curve25519-sha256"] {
            ev.observe("this-machine-ssh-22", &ep, "127.0.0.1:22", Role::SshKex, Facts::Offer {
                row: "ssh-kexinit".into(), axis: Axis::Kex, offered: vec![], selected: Some(alg.into()), outcome: Outcome::Advertised,
            });
        }
        let snap = Snapshot::seal(inv.hash(), "p".into(), inv.targets.clone(), ev);
        let r = report(&snap, &evaluate(&snap, p, Profile::ImmediateHybrid));

        let single = issue_prompt(&r.issues[0], Profile::ImmediateHybrid, Some(4));
        assert_eq!(single, issue_prompt(&r.issues[0], Profile::ImmediateHybrid, Some(4)));
        assert!(single.contains("profile: IMMEDIATE_HYBRID, snapshot #4"));
        assert!(single.contains("Issue: [CRITICAL]"));
        assert!(single.contains("Observed:"));
        assert!(single.contains("Steps:"));
        assert!(single.contains("Safety rules:"));
        assert!(single.contains("sudo pqc --profile IMMEDIATE_HYBRID"));
        assert!(single.contains("pqc diff --from 4 --to <NEW_SNAPSHOT_ID> --profile IMMEDIATE_HYBRID"));

        // Batch prompt segments Automatic fixes before Operator Action fixes and excludes WaitingOnOthers (known_hosts).
        let batch = batch_prompt(&r, Profile::ImmediateHybrid, Some(4), Some("this machine")).expect("batch prompt");
        assert!(batch.contains("these 2 post-quantum cryptography issues on this machine"));
        assert!(batch.contains("## Automatic fixes"));
        assert!(batch.contains("## Requires operator action"));
        assert!(batch.find("SSH server on this machine").unwrap() < batch.find("/x/authorized_keys").unwrap());
        assert!(!batch.contains("/x/known_hosts"));

        // Automatic-only batch prompt includes SSH KEX and excludes authorized_keys.
        let auto = batch_auto_prompt(&r, Profile::ImmediateHybrid, Some(4), Some("this machine")).expect("auto prompt");
        assert!(auto.contains("SSH server on this machine"));
        assert!(!auto.contains("/x/authorized_keys"));

        // Passing report produces no batch prompt.
        let empty = Report { issues: vec![], unchecked: vec![], unreadable: 0, ok: 5 };
        assert!(batch_prompt(&empty, Profile::ImmediateHybrid, Some(1), None).is_none());
        assert!(batch_auto_prompt(&empty, Profile::ImmediateHybrid, Some(1), None).is_none());
    }

    #[test]
    fn tailscale_remediation_by_version_and_profile() {
        let p = Policy::embedded();
        let make = |ver: Option<Vec<u32>>| {
            let mut inv = Inventory::parse(
                br#"{"v":1,"targets":[{"id":"this-machine","owner":"o","modes":["local"],"local":{"tailscale":true}}]}"#,
            )
            .unwrap();
            inv.targets[0].local.as_mut().unwrap().tailscale_version = ver;
            let plan = crate::scope::plan(&inv, None, false, &p.hash).unwrap();
            let ev = crate::collect::run(&inv, &plan, p, &mut |_| {});
            Snapshot::seal(inv.hash(), "p".into(), inv.targets, ev)
        };

        // Outdated version: FixNow, cites observed version and 1.106.3 upgrade.
        let old = make(Some(vec![1, 104, 7]));
        let r_old = report(&old, &evaluate(&old, p, Profile::ImmediateHybrid));
        assert_eq!(r_old.issues.len(), 1);
        assert_eq!(r_old.issues[0].category, Category::FixNow);
        assert!(r_old.issues[0].details[0].contains("1.104.7"));
        assert!(r_old.issues[0].fix.iter().any(|l| l.contains("1.106.3")));
        assert!(r_old.issues[0].fix.iter().any(|l| l.contains("fall back to classical X25519")));
        assert!(batch_prompt(&r_old, Profile::ImmediateHybrid, Some(1), None).is_some());

        // Unknown version: FixNow, notes version not observed.
        let unk = make(None);
        let r_unk = report(&unk, &evaluate(&unk, p, Profile::ImmediateHybrid));
        assert_eq!(r_unk.issues.len(), 1);
        assert_eq!(r_unk.issues[0].category, Category::FixNow);
        assert!(r_unk.issues[0].details[0].contains("version was not observed"));

        // Upgraded 1.106.3: passes IMMEDIATE_HYBRID cleanly; explains hybrid restriction under stricter profiles.
        let new = make(Some(vec![1, 106, 3]));
        let r_imm = report(&new, &evaluate(&new, p, Profile::ImmediateHybrid));
        assert!(r_imm.issues.is_empty());
        assert_eq!(r_imm.ok, 1);

        let r_strict = report(&new, &evaluate(&new, p, Profile::Cnsa20Strict));
        assert_eq!(r_strict.issues.len(), 1);
        assert_eq!(r_strict.issues[0].category, Category::FixSoon);
        assert!(r_strict.issues[0].title.contains("hybrid ML-KEM-768 + X25519"));
        assert!(r_strict.issues[0].details[0].contains("1.106.3"));
        assert!(r_strict.issues[0].details[1].contains("ML-KEM-1024"));

        let r_stopgap = report(&new, &evaluate(&new, p, Profile::StopgapNo256Ecc));
        assert_eq!(r_stopgap.issues.len(), 1);
        assert!(r_stopgap.issues[0].details[1].contains("256-bit ECC"));
        assert_eq!(r_old.issues[0].remediation, Remediation::Automatic);
        assert_eq!(r_strict.issues[0].remediation, Remediation::OperatorAction);
        assert_eq!(r_stopgap.issues[0].remediation, Remediation::OperatorAction);
    }

    #[test]
    fn segments_automatic_vs_operator_action_remediations() {
        let p = Policy::embedded();
        let inv = Inventory::parse(
            br#"{"v":1,"targets":[
                {"id":"this-machine","owner":"o","modes":["local"],"local":{"roots":["/x"]}},
                {"id":"this-machine-ssh-22","owner":"o","modes":["active"],"endpoint":{"transport":"ssh","host":"127.0.0.1","port":22,"allowed_ips":["127.0.0.1"]}},
                {"id":"edge-tls","owner":"o","modes":["active"],"endpoint":{"transport":"tls","host":"127.0.0.1","port":443,"allowed_ips":["127.0.0.1"]}}
            ]}"#,
        )
        .unwrap();
        let mut ev = Evidence::default();
        // Automatic: SSH KEX, SSH client KEX, TLS KEX, nginx KEX-only web config, outdated Tailscale.
        let ep_ssh = context("ssh-endpoint", &["127.0.0.1:22"]);
        ev.observe("this-machine-ssh-22", &ep_ssh, "127.0.0.1:22", Role::SshKex, Facts::Offer {
            row: "ssh-kexinit".into(), axis: Axis::Kex, offered: vec![], selected: Some("ssh-kex:curve25519-sha256".into()), outcome: Outcome::Advertised,
        });
        let sc = context("ssh-client", &["/x/ssh-G.txt"]);
        ev.observe("this-machine", &sc, "/x/ssh-G.txt", Role::SshClientKex, Facts::Offer {
            row: "ssh-G".into(), axis: Axis::Kex, offered: vec!["ssh-kex:curve25519-sha256".into()], selected: None, outcome: Outcome::Configured,
        });
        let ep_tls = context("tls-endpoint", &["127.0.0.1:443"]);
        ev.observe("edge-tls", &ep_tls, "127.0.0.1:443", Role::TlsKex, Facts::Offer {
            row: "tls-kex".into(), axis: Axis::Kex, offered: vec![], selected: Some("tls-group:29".into()), outcome: Outcome::Accepted,
        });
        let wc_kex = context("web", &["/etc/nginx/kex.conf"]);
        ev.observe("this-machine", &wc_kex, "/etc/nginx/kex.conf:10", Role::TlsKex, Facts::Offer {
            row: "nginx".into(), axis: Axis::Kex, offered: vec![], selected: Some("tls-group:29".into()), outcome: Outcome::Configured,
        });
        let ts = context("tailscale", &[]);
        ev.observe("this-machine", &ts, "tailscale", Role::ManagedVpnKex, Facts::Offer {
            row: "tailscale".into(), axis: Axis::Kex, offered: vec![], selected: Some("vpn-kex:wireguard".into()), outcome: Outcome::Configured,
        });

        // Operator action: own SSH key, authorized_keys, web config with weak cert, WireGuard, age key.
        let own = context("file", &["/x/id_ed25519"]);
        ev.observe("this-machine", &own, "/x/id_ed25519", Role::SshClientKey, Facts::Key {
            algorithm: "ssh-key:ssh-ed25519".into(), bits: None, fingerprint: "own1".into(), binding: Binding::Accepted, set: None,
        });
        let ak = context("file", &["/x/authorized_keys"]);
        ev.observe("this-machine", &ak, "/x/authorized_keys:1", Role::SshUserAuth, Facts::Key {
            algorithm: "ssh-key:ssh-ed25519".into(), bits: None, fingerprint: "ak1".into(), binding: Binding::Accepted, set: Some(ak.clone()),
        });
        let wc_cert = context("web", &["/etc/nginx/cert.conf"]);
        ev.observe("this-machine", &wc_cert, "/etc/nginx/cert.conf:5", Role::TlsKex, Facts::Offer {
            row: "nginx".into(), axis: Axis::Kex, offered: vec![], selected: Some("tls-group:29".into()), outcome: Outcome::Configured,
        });
        ev.observe("this-machine", &wc_cert, "/etc/nginx/cert.conf:6", Role::TlsLeaf, Facts::Key {
            algorithm: "x509-ec:1.2.840.10045.3.1.7".into(), bits: None, fingerprint: "leaf1".into(), binding: Binding::Configured, set: None,
        });
        let wg = context("wireguard-peer", &["/etc/wireguard/wg0.conf:4"]);
        ev.observe("this-machine", &wg, "/etc/wireguard/wg0.conf:4", Role::VpnKex, Facts::Offer {
            row: "wireguard".into(), axis: Axis::Kex, offered: vec![], selected: Some("vpn-kex:wireguard".into()), outcome: Outcome::Configured,
        });
        let age = context("file", &["/x/keys.txt"]);
        ev.observe("this-machine", &age, "/x/keys.txt:2", Role::FileEncryptionKey, Facts::Key {
            algorithm: "age:x25519".into(), bits: None, fingerprint: "age1".into(), binding: Binding::Accepted, set: None,
        });

        let snap = Snapshot::seal(inv.hash(), "p".into(), inv.targets, ev);
        let r = report(&snap, &evaluate(&snap, p, Profile::ImmediateHybrid));

        let auto_titles: Vec<&str> = r.issues.iter().filter(|i| i.section() == Section::Automatic).map(|i| i.title.as_str()).collect();
        let op_titles: Vec<&str> = r.issues.iter().filter(|i| i.section() == Section::OperatorAction).map(|i| i.title.as_str()).collect();
        assert_eq!(auto_titles.len(), 5, "auto={auto_titles:#?}");
        assert_eq!(op_titles.len(), 5, "op={op_titles:#?}");
        assert!(auto_titles.iter().any(|t| t.contains("/etc/nginx/kex.conf")));
        assert!(op_titles.iter().any(|t| t.contains("/etc/nginx/cert.conf")));
        assert!(op_titles.iter().any(|t| t.contains("Your SSH keys")));
        assert!(op_titles.iter().any(|t| t.contains("WireGuard")));
        assert!(op_titles.iter().any(|t| t.contains("age identities")));

        // Every Automatic issue must precede every OperatorAction issue in Report.issues.
        let last_auto = r.issues.iter().rposition(|i| i.section() == Section::Automatic).unwrap();
        let first_op = r.issues.iter().position(|i| i.section() == Section::OperatorAction).unwrap();
        assert!(last_auto < first_op);

        // Domain iconography and non-empty quintessence summaries are populated across all issues.
        assert!(r.issues.iter().all(|i| !i.summary.is_empty()));
        assert!(r.issues.iter().any(|i| i.domain == Domain::Ssh));
        assert!(r.issues.iter().any(|i| i.domain == Domain::Tls));
        assert!(r.issues.iter().any(|i| i.domain == Domain::Web));
        assert!(r.issues.iter().any(|i| i.domain == Domain::Tailscale));
        assert!(r.issues.iter().any(|i| i.domain == Domain::WireGuard));
        assert!(r.issues.iter().any(|i| i.domain == Domain::Age));

        // Dec 2026 guidance: OpenSSH 10.6 mldsa44-ed25519 + age 1.4 / sops > 3.11.0.
        let own_issue = r.issues.iter().find(|i| i.title.contains("Your SSH keys")).unwrap();
        assert!(own_issue.fix.iter().any(|l| l.contains("mldsa44-ed25519")));
        let age_issue = r.issues.iter().find(|i| i.domain == Domain::Age).unwrap();
        assert!(age_issue.fix.iter().any(|l| l.contains("age 1.4+") && l.contains("age1tagpq1")));
        assert!(age_issue.fix.iter().any(|l| l.contains("v3.11.0")));
    }

    #[test]
    fn tls_chain_p256_highlights_march_2027_browser_distrust() {
        let p = Policy::embedded();
        let inv = Inventory::parse(
            br#"{"v":1,"targets":[{"id":"edge","owner":"o","modes":["active"],"endpoint":{"transport":"tls","host":"example.org","port":443,"allowed_ips":["192.0.2.1"]}}]}"#,
        )
        .unwrap();
        let mut ev = Evidence::default();
        let ep = context("tls-endpoint", &["192.0.2.1:443"]);
        ev.observe("edge", &ep, "192.0.2.1:443", Role::TlsChain, Facts::Key {
            algorithm: "x509-ec:1.2.840.10045.3.1.7".into(),
            bits: None,
            fingerprint: "ca1".into(),
            binding: Binding::Accepted,
            set: Some(ep.clone()),
        });
        let snap = Snapshot::seal(inv.hash(), "p".into(), inv.targets, ev);
        let r = report(&snap, &evaluate(&snap, p, Profile::ImmediateHybrid));
        assert_eq!(r.issues.len(), 1);
        assert_eq!(r.issues[0].domain, Domain::Tls);
        assert!(r.issues[0].summary.contains("March 15, 2027"));
        assert!(r.issues[0].details.iter().any(|d| d.contains("Chrome 164")));
        assert!(r.issues[0].fix.iter().any(|f| f.contains("Feb 2027")));
    }
}
