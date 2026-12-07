//! Local host inspection: OpenSSH key files, authorized_keys, known_hosts,
//! `sshd -T` and `ssh -G` output, X.509 certificates and trust stores, age
//! identities, and WireGuard/Tailscale tunnels. Never prompts for
//! passphrases or decrypts; private sections are not parsed.

use super::read_string;
use crate::evidence::{
    Axis, Binding, Check, Coverage, Evidence, Facts, KeyMaterial, Observation, ObservationSource, Outcome, Reason, Role,
    ServiceBinding, SoftwareProduct, SoftwareProvenance, context,
};
use crate::policy::Policy;
use crate::scope::{LIMITS, LocalSpec, valid_dns_name};
use crate::{H, sha256_hex};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{ErrorKind, Read};
use std::net::IpAddr;
use std::path::{Path, PathBuf};

/// Logical location of `sshd -T` settings held in the inventory itself.
const SSHD_T_LOCATOR: &str = "sshd://effective-config";
/// Logical location of `ssh -G` settings held in the inventory itself.
const SSH_G_LOCATOR: &str = "ssh://effective-client-config";

/// Logical location of keys that sshd gets from a command.
pub(crate) const KEYS_COMMAND_LOCATOR: &str = "sshd AuthorizedKeysCommand";

/// The `sshd -T` settings discovery and `sshd_t` use.
pub(crate) const SSHD_T_SETTINGS: &[&str] = &[
    "port",
    "kexalgorithms",
    "pubkeyacceptedalgorithms",
    "pubkeyacceptedkeytypes",
    "hostkeyalgorithms",
    "hostkey",
    "trustedusercakeys",
    "authorizedkeyscommand",
    "authorizedkeysfile",
];
/// The `ssh -G` settings `ssh_g` uses.
pub(crate) const SSH_G_SETTINGS: &[&str] = &["kexalgorithms"];

/// Where one observation came from.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct ObservationMeta {
    pub source: ObservationSource,
    /// Set exactly when the observation is of a key.
    pub key_material: Option<KeyMaterial>,
}

/// What collection learned beyond the evidence itself. Kept apart so it does
/// not change observation IDs.
#[derive(Clone, PartialEq, Default, Debug)]
pub struct LocalMeta {
    /// By observation ID; every collected observation has an entry.
    pub observations: BTreeMap<H, ObservationMeta>,
    /// `listener_index` is always `None` here: listeners are not known yet.
    pub service_bindings: Vec<ServiceBinding>,
    /// The kind and parts behind each context hash in the evidence.
    pub contexts: BTreeMap<H, (String, Vec<String>)>,
}

impl LocalMeta {
    pub(crate) fn extend(&mut self, other: LocalMeta) {
        self.observations.extend(other.observations);
        self.service_bindings.extend(other.service_bindings);
        self.contexts.extend(other.contexts);
    }

    /// `evidence::context`, remembering what was hashed.
    pub(crate) fn context(&mut self, kind: &str, parts: &[&str]) -> H {
        let ctx = context(kind, parts);
        let owned = || (kind.to_string(), parts.iter().map(|p| p.to_string()).collect());
        self.contexts.entry(ctx.clone()).or_insert_with(owned);
        ctx
    }

    /// Record observations whose keys are all public.
    pub(crate) fn record_public(&mut self, source: ObservationSource, observations: &[Observation]) {
        for o in observations {
            let key_material = matches!(o.facts, Facts::Key { .. }).then_some(KeyMaterial::PublicOnlyReference);
            self.observations.insert(o.id.clone(), ObservationMeta { source, key_material });
        }
    }
}

/// One configuration block's claim on a TCP port.
pub(crate) struct Served {
    /// None when the configuration does not say which port.
    port: Option<u16>,
    /// Exact TLS server names the block answers to; None stands for any other.
    names: Vec<Option<String>>,
    /// Explicitly marked as the port's default.
    default: bool,
}

impl Served {
    pub(crate) fn new<'n>(port: Option<u16>, names: impl IntoIterator<Item = &'n str>, default: bool) -> Served {
        let mut out = vec![];
        for n in names {
            let n = n.to_ascii_lowercase();
            let name = (valid_dns_name(&n) && n.parse::<IpAddr>().is_err()).then_some(n);
            if !out.contains(&name) {
                out.push(name);
            }
        }
        if out.is_empty() {
            out.push(None);
        }
        Served { port, names: out, default }
    }
}

/// The ports one daemon's configuration claims.
struct Service {
    source: ObservationSource,
    /// All of the configuration was read.
    complete: bool,
    served: Vec<Served>,
}

/// Work out which configuration governs each port. A binding is ambiguous
/// when another block might answer there instead.
fn service_bindings(services: &[Service]) -> Vec<ServiceBinding> {
    let mut out = vec![];
    for (i, s) in services.iter().enumerate() {
        let complete = s.complete && s.served.iter().all(|v| v.port.is_some());
        // nginx and Apache fall back to a port's first block.
        let first_wins = matches!(s.source, ObservationSource::WebNginx | ObservationSource::WebApache);
        for (j, v) in s.served.iter().enumerate() {
            let Some(port) = v.port else { continue };
            // Only one daemon can own a port, and which one is unknown.
            let contested =
                services.iter().enumerate().any(|(k, o)| k != i && o.served.iter().any(|w| w.port == Some(port)));
            let rivals: Vec<(usize, &Served)> =
                s.served.iter().enumerate().filter(|(k, w)| *k != j && w.port == Some(port)).collect();
            let default_server = rivals.is_empty()
                || v.default
                || first_wins && rivals.iter().all(|(k, w)| *k > j && !w.default);
            for name in &v.names {
                let unique = rivals.is_empty() || name.is_some() && rivals.iter().all(|(_, w)| !w.names.contains(name));
                out.push(ServiceBinding {
                    listener_index: None,
                    source: s.source,
                    port,
                    sni: name.clone(),
                    default_server,
                    ambiguous: !complete || contested || !unique,
                });
            }
        }
    }
    out
}

struct Ctx<'a> {
    target: &'a str,
    policy: &'a Policy,
    roots: Vec<PathBuf>,
    ev: &'a mut Evidence,
    /// What is being read now.
    source: ObservationSource,
    meta: LocalMeta,
    services: Vec<Service>,
}

impl Ctx<'_> {
    fn context(&mut self, kind: &str, parts: &[&str]) -> H {
        self.meta.context(kind, parts)
    }

    /// Record an observation that is not of a key; see `key_obs`.
    fn observe(&mut self, ctx: &H, loc: &str, role: Role, facts: Facts) {
        self.observe_as(ctx, loc, role, facts, None);
    }

    fn observe_as(&mut self, ctx: &H, loc: &str, role: Role, facts: Facts, key_material: Option<KeyMaterial>) {
        let id = self.ev.observe(self.target, ctx, loc, role, facts);
        self.meta.observations.insert(id, ObservationMeta { source: self.source, key_material });
    }
}

pub(crate) fn collect(target: &str, spec: &LocalSpec, policy: &Policy, ev: &mut Evidence) -> LocalMeta {
    let mut c = Ctx {
        target,
        policy,
        roots: vec![],
        ev,
        source: ObservationSource::OpensshClient,
        meta: LocalMeta::default(),
        services: vec![],
    };
    let mut walks = vec![];
    for (p, trust) in spec.roots.iter().map(|p| (p, false)).chain(spec.trust_stores.iter().map(|p| (p, true))) {
        let ctx = c.context("root", &[&p.to_string_lossy()]);
        match fs::canonicalize(p) {
            Ok(canon) => {
                c.ev.cover(target, &ctx, &p.to_string_lossy(), Check::RootRead, true, true, Reason::Ok);
                c.roots.push(canon.clone());
                walks.push((canon, trust));
            }
            Err(e) => c.ev.cover(target, &ctx, &p.to_string_lossy(), Check::RootRead, true, false, io_reason(&e)),
        }
    }
    for (root, trust) in walks {
        let set = trust.then(|| context("trust-store", &[&root.to_string_lossy()]));
        walk(&mut c, &root, set.as_ref());
    }
    for p in &spec.authorized_keys {
        explicit_authorized_keys(&mut c, p);
    }
    if let Some(p) = &spec.sshd_t {
        sshd_t(&mut c, p);
    }
    if let Some(p) = &spec.ssh_g {
        ssh_g(&mut c, p);
    }
    if let Some(text) = &spec.sshd_t_inline {
        let ctx = c.context("sshd-t", &[SSHD_T_LOCATOR]);
        sshd_t_text(&mut c, &ctx, SSHD_T_LOCATOR, text);
    }
    if let Some(text) = &spec.ssh_g_inline {
        let ctx = c.context("ssh-g", &[SSH_G_LOCATOR]);
        ssh_g_text(&mut c, &ctx, SSH_G_LOCATOR, text);
    }
    for p in &spec.wireguard {
        wireguard(&mut c, p);
    }
    for p in &spec.openvpn {
        openvpn(&mut c, p);
    }
    for p in &spec.strongswan {
        strongswan(&mut c, p);
    }
    for p in &spec.git_configs {
        git_config(&mut c, p);
    }
    for w in &spec.web {
        let (observed, covered) = (c.ev.observations.len(), c.ev.coverage.len());
        let served = super::webconf::collect(target, w.server, &w.config, policy, c.ev, &mut c.meta);
        let source = w.server.source();
        c.meta.record_public(source, &c.ev.observations[observed..]);
        let complete = !c.ev.coverage[covered..].iter().any(Coverage::gap);
        c.services.push(Service { source, complete, served });
    }
    if spec.tailscale || spec.tailscale_version.is_some() {
        c.source = ObservationSource::VpnTailscale;
        let ctx = c.context("tailscale", &[]);
        if let Some(version) = &spec.tailscale_version {
            c.observe(&ctx, "tailscale", Role::Software, Facts::software(
                SoftwareProduct::Tailscale,
                version.clone(),
                SoftwareProvenance::TailscaleStatus,
            ));
        }
        let supports_pq = spec.tailscale_version.as_deref().is_some_and(tailscale_supports_pqc);
        let raw = if supports_pq { "tailscale-mlkem768x25519" } else { "wireguard" };
        let alg = c.policy.recognize("vpn-kex", raw);
        c.observe(&ctx, "tailscale", Role::ManagedVpnKex, Facts::Offer {
            row: "tailscale".into(),
            axis: Axis::Kex,
            offered: vec![],
            selected: Some(alg),
            outcome: Outcome::Configured,
        });
        if supports_pq && let Some(n) = spec.tailscale_classical_peers.filter(|&n| n > 0) {
            c.observe(&ctx, "tailscale", Role::Software, Facts::software(
                SoftwareProduct::TailscaleClassicalPeers,
                vec![n],
                SoftwareProvenance::TailscaleStatus,
            ));
            let peer_alg = c.policy.recognize("vpn-kex", "tailscale-peer-classical");
            c.observe(&ctx, "tailscale", Role::ManagedVpnKex, Facts::Offer {
                row: "tailscale-peer".into(),
                axis: Axis::Kex,
                offered: vec![],
                selected: Some(peer_alg),
                outcome: Outcome::Configured,
            });
        }
        c.ev.cover(target, &ctx, "tailscale", Check::Scope, true, true, Reason::Ok);
    }
    let empty = spec.roots.is_empty()
        && spec.trust_stores.is_empty()
        && spec.authorized_keys.is_empty()
        && spec.sshd_t.is_none()
        && spec.ssh_g.is_none()
        && spec.sshd_t_inline.is_none()
        && spec.ssh_g_inline.is_none()
        && spec.wireguard.is_empty()
        && spec.openvpn.is_empty()
        && spec.strongswan.is_empty()
        && spec.git_configs.is_empty()
        && spec.web.is_empty()
        && !spec.tailscale
        && spec.tailscale_version.is_none();
    if empty {
        let ctx = c.context("local-scope", &[target]);
        c.ev.cover(target, &ctx, target, Check::Scope, true, false, Reason::NothingToExamine);
    }
    let mut meta = c.meta;
    meta.service_bindings = service_bindings(&c.services);
    meta
}

/// Tailscale 1.106.3 (2026-12-02) is the first stable release with
/// ML-KEM-768 (Noise IKhfs) WireGuard handshakes; 1.106.0-1.106.2 were RCs.
fn tailscale_supports_pqc(version: &[u32]) -> bool {
    let major = version.first().copied().unwrap_or(0);
    let minor = version.get(1).copied().unwrap_or(0);
    let patch = version.get(2).copied().unwrap_or(0);
    (major, minor, patch) >= (1, 106, 3)
}

/// Open a regular file once, validate the descriptor that will be read (not a
/// path re-resolved later), and read at most `LIMITS.max_file_bytes`. Reading
/// one byte past the limit catches a file that grew after the stat.
fn read_verified(path: &Path) -> std::io::Result<Vec<u8>> {
    let f = fs::File::open(path)?;
    let m = f.metadata()?;
    if !m.is_file() {
        return Err(std::io::Error::new(ErrorKind::InvalidInput, "not a regular file"));
    }
    if m.len() > LIMITS.max_file_bytes {
        return Err(std::io::Error::new(ErrorKind::FileTooLarge, "too large"));
    }
    let mut buf = Vec::new();
    f.take(LIMITS.max_file_bytes + 1).read_to_end(&mut buf)?;
    if buf.len() as u64 > LIMITS.max_file_bytes {
        return Err(std::io::Error::new(ErrorKind::FileTooLarge, "too large"));
    }
    Ok(buf)
}

/// Read a regular file of bounded size as text.
fn read_bounded(path: &Path) -> std::io::Result<String> {
    String::from_utf8(read_verified(path)?)
        .map_err(|_| std::io::Error::new(ErrorKind::InvalidData, "not utf-8"))
}

fn explicit_authorized_keys(c: &mut Ctx, path: &Path) {
    let loc = path.to_string_lossy().into_owned();
    let ctx = c.context("file", &[&loc]);
    match read_bounded(path) {
        Ok(text) => {
            authorized_keys(c, &ctx, &loc, &text);
            c.ev.cover(c.target, &ctx, &loc, Check::FileRead, true, true, Reason::Ok);
        }
        Err(e) if e.kind() == ErrorKind::FileTooLarge => {
            c.ev.cover(c.target, &ctx, &loc, Check::FileRead, true, false, Reason::TooLarge)
        }
        Err(e) => c.ev.cover(c.target, &ctx, &loc, Check::FileRead, true, false, io_reason(&e)),
    }
}

pub(crate) fn io_reason(e: &std::io::Error) -> Reason {
    match e.kind() {
        ErrorKind::NotFound => Reason::NotFound,
        ErrorKind::PermissionDenied => Reason::AccessDenied,
        ErrorKind::FileTooLarge => Reason::TooLarge,
        _ => Reason::ParseError,
    }
}

fn walk(c: &mut Ctx, root: &Path, trust_set: Option<&H>) {
    let mut stack = vec![(root.to_path_buf(), 0u32)];
    let mut files = 0u64;
    while let Some((path, depth)) = stack.pop() {
        // Resolve once and keep using the resolved path, so a symlink swapped
        // mid-walk cannot steer the read outside the authorized roots.
        let real = match fs::canonicalize(&path) {
            Ok(r) if c.roots.iter().any(|root| r.starts_with(root)) => r,
            _ => {
                let ctx = c.context("file", &[&path.to_string_lossy()]);
                c.ev.cover(c.target, &ctx, &path.to_string_lossy(), Check::Scope, false, false, Reason::ScopeDenied);
                continue;
            }
        };
        let Ok(meta) = fs::metadata(&real) else { continue };
        if meta.is_dir() {
            if depth >= LIMITS.max_depth {
                continue;
            }
            let ctx = c.context("file", &[&path.to_string_lossy()]);
            let Ok(rd) = fs::read_dir(&real) else {
                let required = trust_set.is_some();
                c.ev.cover(c.target, &ctx, &path.to_string_lossy(), Check::FileRead, required, false, Reason::AccessDenied);
                continue;
            };
            let mut children: Vec<PathBuf> = rd.filter_map(|e| e.ok().map(|e| e.path())).collect();
            children.sort();
            // Reverse so the stack pops in sorted order.
            stack.extend(children.into_iter().rev().map(|p| (p, depth + 1)));
        } else if meta.is_file() {
            files += 1;
            if files > LIMITS.max_files_per_root {
                let ctx = c.context("root", &[&root.to_string_lossy()]);
                c.ev.cover(c.target, &ctx, &root.to_string_lossy(), Check::RootRead, true, false, Reason::BudgetExhausted);
                return;
            }
            file(c, &real, trust_set);
        }
    }
}

const AUTHORIZED: &[&str] = &["authorized_keys", "authorized_keys2"];
const KNOWN_HOSTS: &[&str] = &["known_hosts", "known_hosts2", "ssh_known_hosts"];

fn file(c: &mut Ctx, path: &Path, trust_set: Option<&H>) {
    let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    let loc = path.to_string_lossy().into_owned();
    let ctx = c.context("file", &[&loc]);
    let acceptance = trust_set.is_some() || AUTHORIZED.contains(&name.as_str()) || KNOWN_HOSTS.contains(&name.as_str());
    let mut bytes = match read_verified(path) {
        Ok(b) => b,
        Err(e) => {
            // Unreadable private keys are expected without privileges; only
            // acceptance files are required coverage.
            c.ev.cover(c.target, &ctx, &loc, Check::FileRead, acceptance, false, io_reason(&e));
            return;
        }
    };
    let text = String::from_utf8_lossy(&bytes).into_owned();
    let role = if name.starts_with("ssh_host_") { Role::SshHostKey } else { Role::SshClientKey };
    c.source = if trust_set.is_some() { ObservationSource::X509Store } else { ObservationSource::X509File };
    let recognized = if let Some(set) = trust_set {
        certificates(c, &ctx, &loc, &bytes, Role::X509Anchor, Binding::Accepted, Some(set))
    } else if AUTHORIZED.contains(&name.as_str()) {
        authorized_keys(c, &ctx, &loc, &text)
    } else if KNOWN_HOSTS.contains(&name.as_str()) {
        known_hosts(c, &ctx, &loc, &text)
    } else if text.contains("AGE-SECRET-KEY-") {
        age_identities(c, &ctx, &loc, &text)
    } else if text.contains("-----BEGIN PGP PUBLIC KEY BLOCK-----")
        || text.contains("-----BEGIN PGP PRIVATE KEY BLOCK-----")
    {
        openpgp_armored(c, &ctx, &loc, &text)
    } else if bytes.get(8..12) == Some(b"KBXf") {
        openpgp_kbx(c, &ctx, &loc, &bytes)
    } else if (name.ends_with(".pgp") || name.ends_with(".gpg") || loc.contains("pgp.cert.d"))
        && !name.contains("trustdb")
        && looks_like_openpgp(&bytes)
    {
        openpgp_packets(c, &ctx, &loc, &bytes)
    } else if text.starts_with("-----BEGIN OPENSSH PRIVATE KEY-----") {
        openssh_private(c, &ctx, &loc, &text, role)
    } else if text.contains("-----BEGIN ENCRYPTED PRIVATE KEY-----") {
        c.ev.cover(c.target, &ctx, &loc, Check::ArtifactParse, false, false, Reason::EncryptedAlgorithmUnknown);
        true
    } else if text.contains("-----BEGIN CERTIFICATE-----") {
        certificates(c, &ctx, &loc, &bytes, Role::X509Cert, Binding::Unbound, None)
    } else if text.contains("PRIVATE KEY-----") || text.contains("-----BEGIN SSH2 PUBLIC KEY-----") {
        c.ev.cover(c.target, &ctx, &loc, Check::ArtifactParse, false, false, Reason::UnsupportedFormat);
        true
    } else if name.ends_with(".pub") {
        public_key_file(c, &ctx, &loc, &text, role)
    } else if [".der", ".cer", ".crt"].iter().any(|e| name.ends_with(e)) {
        certificates(c, &ctx, &loc, &bytes, Role::X509Cert, Binding::Unbound, None)
    } else {
        false
    };
    if recognized {
        c.ev.cover(c.target, &ctx, &loc, Check::FileRead, acceptance, true, Reason::Ok);
    }
    wipe(&mut bytes);
    wipe(&mut text.into_bytes());
}

/// Overwrite buffers that may have held private key material.
pub(crate) fn wipe(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        // SAFETY: `b` is a valid, aligned, exclusive reference.
        unsafe { std::ptr::write_volatile(b, 0) };
    }
}

pub(crate) struct KeyInfo {
    pub algorithm: String,
    pub bits: Option<u32>,
    pub fingerprint: H,
    /// Whether it was read from a file holding the private key.
    material: KeyMaterial,
}

fn mpint_bits(n: &[u8]) -> u32 {
    let n = &n[n.iter().take_while(|b| **b == 0).count()..];
    match n.first() {
        None => 0,
        Some(first) => (n.len() as u32 - 1) * 8 + (8 - first.leading_zeros()),
    }
}

/// Parse an OpenSSH public key blob. The blob's embedded type must match
/// the declared type when one is given.
pub(crate) fn key_blob(policy: &Policy, declared: Option<&str>, blob: &[u8]) -> Option<KeyInfo> {
    let mut r = blob;
    let t = read_string(&mut r)?;
    let t = std::str::from_utf8(t).ok()?;
    if declared.is_some_and(|d| d != t) {
        return None;
    }
    let bits = match t {
        "ssh-rsa" => {
            read_string(&mut r)?;
            Some(mpint_bits(read_string(&mut r)?))
        }
        "ssh-rsa-cert-v01@openssh.com" => {
            read_string(&mut r)?;
            read_string(&mut r)?;
            Some(mpint_bits(read_string(&mut r)?))
        }
        _ => None,
    };
    let algorithm = policy.recognize("ssh-key", t);
    Some(KeyInfo { algorithm, bits, fingerprint: sha256_hex(blob), material: KeyMaterial::PublicOnlyReference })
}

/// `type base64 [comment]` with the type matching the blob.
fn key_fields(policy: &Policy, s: &str) -> Option<KeyInfo> {
    let mut it = s.split_whitespace();
    let (t, b) = (it.next()?, it.next()?);
    key_blob(policy, Some(t), &B64.decode(b).ok()?)
}

/// Skip an authorized_keys options field, honoring double quotes.
fn skip_options(line: &str) -> &str {
    let mut quoted = false;
    let mut prev = '\0';
    for (i, ch) in line.char_indices() {
        match ch {
            '"' if prev != '\\' => quoted = !quoted,
            c if c.is_whitespace() && !quoted => return &line[i..],
            _ => {}
        }
        prev = ch;
    }
    ""
}

fn key_obs(c: &mut Ctx, ctx: &H, loc: &str, role: Role, k: KeyInfo, binding: Binding, set: Option<H>) {
    let facts = Facts::Key { algorithm: k.algorithm, bits: k.bits, fingerprint: k.fingerprint, binding, set };
    c.observe_as(ctx, loc, role, facts, Some(k.material));
}

fn content_lines(text: &str) -> impl Iterator<Item = (usize, &str)> {
    text.lines()
        .enumerate()
        .map(|(i, l)| (i + 1, l.trim()))
        .filter(|(_, l)| !l.is_empty() && !l.starts_with('#'))
}

fn authorized_keys(c: &mut Ctx, ctx: &H, loc: &str, text: &str) -> bool {
    c.source = ObservationSource::OpensshServer;
    for (n, line) in content_lines(text) {
        let lloc = format!("{loc}:{n}");
        match key_fields(c.policy, line).or_else(|| key_fields(c.policy, skip_options(line))) {
            Some(k) => key_obs(c, ctx, &lloc, Role::SshUserAuth, k, Binding::Accepted, Some(ctx.clone())),
            None => c.ev.cover(c.target, ctx, &lloc, Check::ArtifactParse, true, false, Reason::ParseError),
        }
    }
    true
}

fn known_hosts(c: &mut Ctx, ctx: &H, loc: &str, text: &str) -> bool {
    c.source = ObservationSource::OpensshClient;
    for (n, line) in content_lines(text) {
        let lloc = format!("{loc}:{n}");
        let (marker, rest) = match line.strip_prefix('@') {
            Some(r) => r.split_once(char::is_whitespace).map(|(m, r)| (Some(m), r.trim_start())).unwrap_or((Some(r), "")),
            None => (None, line),
        };
        let (hosts, key) = rest.split_once(char::is_whitespace).unwrap_or((rest, ""));
        let (role, binding) = match marker {
            None => (Role::SshKnownHost, Binding::Accepted),
            Some("cert-authority") => (Role::SshHostCa, Binding::Accepted),
            Some("revoked") => (Role::SshKnownHost, Binding::Revoked),
            Some(_) => {
                c.ev.cover(c.target, ctx, &lloc, Check::ArtifactParse, true, false, Reason::ParseError);
                continue;
            }
        };
        match key_fields(c.policy, key) {
            Some(k) => {
                let set = crate::hash("pqc/known-hosts-set/v1", &(ctx, hosts));
                key_obs(c, ctx, &lloc, role, k, binding, Some(set));
            }
            None => c.ev.cover(c.target, ctx, &lloc, Check::ArtifactParse, true, false, Reason::ParseError),
        }
    }
    true
}

/// The program that uses an SSH key file.
fn ssh_source(role: Role) -> ObservationSource {
    if role == Role::SshHostKey { ObservationSource::OpensshServer } else { ObservationSource::OpensshClient }
}

fn public_key_file(c: &mut Ctx, ctx: &H, loc: &str, text: &str, role: Role) -> bool {
    c.source = ssh_source(role);
    let Some(line) = content_lines(text).next().map(|(_, l)| l) else { return false };
    match key_fields(c.policy, line) {
        Some(k) => key_obs(c, ctx, loc, role, k, Binding::Unbound, None),
        None => c.ev.cover(c.target, ctx, loc, Check::ArtifactParse, false, false, Reason::ParseError),
    }
    true
}

/// OpenSSH private key container: read only the unencrypted outer public
/// key list (PROTOCOL.key). The private section is never parsed.
fn openssh_private(c: &mut Ctx, ctx: &H, loc: &str, text: &str, role: Role) -> bool {
    c.source = ssh_source(role);
    let body: String = text.lines().filter(|l| !l.starts_with("-----")).map(str::trim).collect();
    let mut blob = B64.decode(body.as_bytes()).unwrap_or_default();
    let keys = (|| {
        let mut r = blob.strip_prefix(b"openssh-key-v1\0")?;
        read_string(&mut r)?; // ciphername
        read_string(&mut r)?; // kdfname
        read_string(&mut r)?; // kdfoptions
        let n = u32::from_be_bytes(r.get(..4)?.try_into().ok()?);
        r = &r[4..];
        if n == 0 || n > 16 {
            return None;
        }
        (0..n).map(|_| key_blob(c.policy, None, read_string(&mut r)?)).collect::<Option<Vec<_>>>()
    })();
    wipe(&mut blob);
    wipe(&mut body.into_bytes());
    match keys {
        Some(keys) => {
            for mut k in keys {
                k.material = KeyMaterial::PrivateKeyContainer;
                key_obs(c, ctx, loc, role, k, Binding::Unbound, None);
            }
            c.ev.cover(c.target, ctx, loc, Check::ArtifactParse, false, true, Reason::OuterPublicUnverified);
        }
        None => c.ev.cover(c.target, ctx, loc, Check::ArtifactParse, false, false, Reason::ParseError),
    }
    true
}

/// Classify an X.509 certificate's subject public key.
pub(crate) fn x509_key(policy: &Policy, der: &[u8]) -> Option<KeyInfo> {
    use x509_parser::prelude::*;
    let (_, cert) = X509Certificate::from_der(der).ok()?;
    let spki = cert.public_key();
    let oid = spki.algorithm.algorithm.to_id_string();
    let algorithm = if oid == "1.2.840.10045.2.1" {
        let curve = spki.algorithm.parameters.as_ref()?.as_oid().ok()?.to_id_string();
        policy.recognize("x509-ec", &curve)
    } else {
        policy.recognize("x509-spki", &oid)
    };
    let bits = match spki.parsed() {
        Ok(x509_parser::public_key::PublicKey::RSA(rsa)) => Some(rsa.key_size() as u32),
        // RSASSA-PSS keys carry the same RSAPublicKey structure.
        _ if oid == "1.2.840.113549.1.1.10" => rsa_modulus_bits(&spki.subject_public_key.data),
        _ => None,
    };
    Some(KeyInfo { algorithm, bits, fingerprint: sha256_hex(spki.raw), material: KeyMaterial::PublicOnlyReference })
}

/// Modulus size from a DER `RSAPublicKey ::= SEQUENCE { modulus INTEGER, ... }`.
fn rsa_modulus_bits(der: &[u8]) -> Option<u32> {
    fn tlv(b: &[u8], tag: u8) -> Option<(&[u8], &[u8])> {
        if *b.first()? != tag {
            return None;
        }
        let (len, hdr) = match *b.get(1)? {
            l if l < 0x80 => (l as usize, 2),
            0x81 => (*b.get(2)? as usize, 3),
            0x82 => (u16::from_be_bytes([*b.get(2)?, *b.get(3)?]) as usize, 4),
            _ => return None,
        };
        Some((b.get(hdr..hdr + len)?, b.get(hdr + len..)?))
    }
    let (seq, _) = tlv(der, 0x30)?;
    let (n, _) = tlv(seq, 0x02)?;
    Some(mpint_bits(n))
}

#[allow(clippy::too_many_arguments)]
fn certificates(
    c: &mut Ctx,
    ctx: &H,
    loc: &str,
    bytes: &[u8],
    role: Role,
    binding: Binding,
    set: Option<&H>,
) -> bool {
    let ders: Vec<Vec<u8>> = if bytes.windows(11).any(|w| w == b"-----BEGIN ") {
        let mut ders = vec![];
        for (i, p) in x509_parser::pem::Pem::iter_from_buffer(bytes).enumerate() {
            match p {
                Ok(p) if p.label == "CERTIFICATE" || p.label == "TRUSTED CERTIFICATE" => ders.push(p.contents),
                Ok(_) => {}
                Err(_) => {
                    let ploc = format!("{loc}#pem{}", i + 1);
                    c.ev.cover(c.target, ctx, &ploc, Check::ArtifactParse, set.is_some(), false, Reason::ParseError);
                }
            }
        }
        ders
    } else {
        vec![bytes.to_vec()]
    };
    if ders.is_empty() {
        return false;
    }
    for (i, der) in ders.iter().enumerate() {
        let cloc = format!("{loc}#{}", i + 1);
        match x509_key(c.policy, der) {
            Some(k) => key_obs(c, ctx, &cloc, role, k, binding, set.cloned()),
            None => c.ev.cover(c.target, ctx, &cloc, Check::ArtifactParse, set.is_some(), false, Reason::ParseError),
        }
    }
    true
}

/// A file of captured `sshd -T` output.
fn sshd_t(c: &mut Ctx, path: &Path) {
    let loc = path.to_string_lossy().into_owned();
    let ctx = c.context("sshd-t", &[&loc]);
    let text = match read_bounded(path) {
        Ok(t) => t,
        Err(e) => {
            c.ev.cover(c.target, &ctx, &loc, Check::FileRead, true, false, io_reason(&e));
            return;
        }
    };
    sshd_t_text(c, &ctx, &loc, &text);
}

/// Effective server configuration captured with `sshd -T`.
fn sshd_t_text(c: &mut Ctx, ctx: &H, loc: &str, text: &str) {
    c.source = ObservationSource::OpensshServer;
    let complete = text.lines().any(|l| l.starts_with("kexalgorithms "));
    let mut ports: Vec<u16> = vec![];
    c.ev.cover(c.target, ctx, loc, Check::FileRead, true, complete, if complete { Reason::Ok } else { Reason::ParseError });
    let mut host_algs: Option<BTreeSet<String>> = None;
    let mut host_keys = vec![];
    for line in text.lines() {
        let Some((k, v)) = line.trim().split_once(' ') else { continue };
        let list = || v.trim().split(',').filter(|s| !s.is_empty());
        match k {
            "port" => ports.extend(v.trim().parse::<u16>().ok().filter(|p| !ports.contains(p))),
            "kexalgorithms" => {
                for a in list() {
                    offer(c, ctx, loc, Role::SshKex, Axis::Kex, c.policy.recognize("ssh-kex", a));
                }
            }
            "pubkeyacceptedalgorithms" | "pubkeyacceptedkeytypes" => {
                for a in list() {
                    offer(c, ctx, loc, Role::SshUserAuth, Axis::SignatureAlgorithm, c.policy.recognize("ssh-sig", a));
                }
            }
            "hostkeyalgorithms" => {
                let classes = list()
                    .filter_map(|a| c.policy.class(&format!("ssh-sig:{a}")).map(str::to_string))
                    .collect();
                host_algs = Some(classes);
            }
            "hostkey" => host_keys.push(PathBuf::from(v.trim())),
            "trustedusercakeys" if v.trim() != "none" => user_ca(c, Path::new(v.trim())),
            "authorizedkeyscommand" if v.trim() != "none" => {
                c.ev.cover(c.target, ctx, KEYS_COMMAND_LOCATOR, Check::FileRead, true, false, Reason::DynamicSource)
            }
            _ => {}
        }
    }
    let served = ports.into_iter().map(|p| Served::new(Some(p), [], true)).collect();
    c.services.push(Service { source: c.source, complete, served });
    for key in host_keys {
        let pubpath = PathBuf::from(format!("{}.pub", key.display()));
        let ploc = pubpath.to_string_lossy().into_owned();
        let pctx = c.context("file", &[&ploc]);
        let in_scope = fs::canonicalize(&pubpath).is_ok_and(|p| c.roots.iter().any(|r| p.starts_with(r)));
        if !in_scope {
            c.ev.cover(c.target, &pctx, &ploc, Check::FileRead, true, false, Reason::ScopeDenied);
            continue;
        }
        let parsed = read_bounded(&pubpath).ok().and_then(|t| {
            content_lines(&t).next().and_then(|(_, l)| key_fields(c.policy, l))
        });
        let Some(k) = parsed else {
            c.ev.cover(c.target, &pctx, &ploc, Check::ArtifactParse, true, false, Reason::ParseError);
            continue;
        };
        let offered = host_algs.as_ref().is_none_or(|algs| {
            c.policy.class(&k.algorithm).is_some_and(|cl| algs.contains(cl))
        });
        let binding = if offered { Binding::Configured } else { Binding::Unbound };
        key_obs(c, ctx, &ploc, Role::SshHostKey, k, binding, Some(ctx.clone()));
    }
}

/// CA keys sshd accepts as signers of user certificates.
fn user_ca(c: &mut Ctx, path: &Path) {
    let loc = path.to_string_lossy().into_owned();
    let ctx = c.context("file", &[&loc]);
    match read_bounded(path) {
        Ok(text) => {
            c.ev.cover(c.target, &ctx, &loc, Check::FileRead, true, true, Reason::Ok);
            for (n, line) in content_lines(&text) {
                let lloc = format!("{loc}:{n}");
                match key_fields(c.policy, line) {
                    Some(k) => key_obs(c, &ctx, &lloc, Role::SshUserCa, k, Binding::Accepted, Some(ctx.clone())),
                    None => c.ev.cover(c.target, &ctx, &lloc, Check::ArtifactParse, true, false, Reason::ParseError),
                }
            }
        }
        Err(e) => c.ev.cover(c.target, &ctx, &loc, Check::FileRead, true, false, io_reason(&e)),
    }
}

/// A file of captured `ssh -G` output.
fn ssh_g(c: &mut Ctx, path: &Path) {
    let loc = path.to_string_lossy().into_owned();
    let ctx = c.context("ssh-G", &[&loc]);
    let text = match read_bounded(path) {
        Ok(t) => t,
        Err(e) => {
            c.ev.cover(c.target, &ctx, &loc, Check::FileRead, true, false, io_reason(&e));
            return;
        }
    };
    ssh_g_text(c, &ctx, &loc, &text);
}

/// Effective SSH client configuration captured with `ssh -G`. The order of
/// `kexalgorithms` is the client's preference.
fn ssh_g_text(c: &mut Ctx, ctx: &H, loc: &str, text: &str) {
    c.source = ObservationSource::OpensshClient;
    let Some(list) = text.lines().find_map(|l| l.strip_prefix("kexalgorithms ")) else {
        c.ev.cover(c.target, ctx, loc, Check::FileRead, true, false, Reason::ParseError);
        return;
    };
    c.ev.cover(c.target, ctx, loc, Check::FileRead, true, true, Reason::Ok);
    let offered = list.trim().split(',').filter(|a| !a.is_empty()).map(|a| c.policy.recognize("ssh-kex", a)).collect();
    c.observe(ctx, loc, Role::SshClientKex, Facts::Offer {
        row: "ssh-G".into(),
        axis: Axis::Kex,
        offered,
        selected: None,
        outcome: Outcome::Configured,
    });
}

/// age identity files: `# public key: age1…` comments precede each
/// `AGE-SECRET-KEY-…` line. Only the prefix of a secret line is examined.
fn age_identities(c: &mut Ctx, ctx: &H, loc: &str, text: &str) -> bool {
    c.source = ObservationSource::AgeSops;
    let mut public: Option<&str> = None;
    for (i, line) in text.lines().enumerate() {
        let line = line.trim();
        if let Some(p) = line.strip_prefix("# public key:") {
            public = Some(p.trim());
            continue;
        }
        if !line.starts_with("AGE-") {
            continue;
        }
        let lloc = format!("{loc}:{}", i + 1);
        let comment = public.take();
        // A comment is only trusted when it agrees with the secret key format:
        // classical `AGE-SECRET-KEY-1` is PQ solely in the tagged `age1tagpq1`
        // identity format, and a bare `age1pq1` recipient implies PQ material.
        let tagged = comment.is_some_and(|p| p.starts_with("age1tagpq1"));
        let pq_comment = tagged || comment.is_some_and(|p| p.starts_with("age1pq1"));
        let classical_comment = comment.is_some_and(|p| !pq_comment && p.starts_with("age1"));
        let (kind, mismatch) = if line.starts_with("AGE-PLUGIN-") {
            ("plugin", false)
        } else if line.starts_with("AGE-SECRET-KEY-PQ-1") {
            ("mlkem768x25519", classical_comment)
        } else if line.starts_with("AGE-SECRET-KEY-1") {
            if tagged { ("mlkem768x25519", false) } else { ("x25519", pq_comment) }
        } else {
            ("unrecognized", false)
        };
        let fingerprint = match comment.filter(|_| !mismatch) {
            Some(p) => sha256_hex(p.as_bytes()),
            None => crate::hash("pqc/age-identity/v1", &(loc, i + 1)),
        };
        // A plugin's private key is held elsewhere, usually in hardware.
        let material = if kind == "plugin" { KeyMaterial::PublicOnlyReference } else { KeyMaterial::PrivateKeyContainer };
        let k = KeyInfo { algorithm: c.policy.recognize("age", kind), bits: None, fingerprint, material };
        key_obs(c, ctx, &lloc, Role::FileEncryptionKey, k, Binding::Accepted, None);
        if mismatch {
            c.ev.cover(c.target, ctx, &lloc, Check::ArtifactParse, false, false, Reason::ParseError);
        }
    }
    true
}

/// wg-quick configuration: each `[Peer]` is a separate tunnel whose
/// handshake is X25519 unless a `PresharedKey` is mixed in.
fn wireguard(c: &mut Ctx, path: &Path) {
    c.source = ObservationSource::VpnWireguard;
    let loc = path.to_string_lossy().into_owned();
    let fctx = c.context("file", &[&loc]);
    let text = match read_bounded(path) {
        Ok(t) => t,
        Err(e) => {
            c.ev.cover(c.target, &fctx, &loc, Check::FileRead, true, false, io_reason(&e));
            return;
        }
    };
    c.ev.cover(c.target, &fctx, &loc, Check::FileRead, true, true, Reason::Ok);
    let mut peers: Vec<(usize, bool)> = vec![];
    for (i, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.eq_ignore_ascii_case("[peer]") {
            peers.push((i + 1, false));
        } else if line.split('=').next().is_some_and(|k| k.trim().eq_ignore_ascii_case("presharedkey"))
            && let Some(p) = peers.last_mut()
        {
            p.1 = true;
        }
    }
    wipe(&mut text.into_bytes());
    for (n, psk) in peers {
        let lloc = format!("{loc}:{n}");
        let ctx = c.context("wireguard-peer", &[&lloc]);
        let alg = c.policy.recognize("vpn-kex", if psk { "wireguard-psk" } else { "wireguard" });
        c.observe(&ctx, &lloc, Role::VpnKex, Facts::Offer {
            row: "wireguard".into(),
            axis: Axis::Kex,
            offered: vec![],
            selected: Some(alg),
            outcome: Outcome::Configured,
        });
    }
}

fn offer(c: &mut Ctx, ctx: &H, loc: &str, role: Role, axis: Axis, alg: String) {
    c.observe(
        ctx,
        loc,
        role,
        Facts::Offer { row: "sshd-T".into(), axis, offered: vec![], selected: Some(alg), outcome: Outcome::Configured },
    );
}

/// OpenVPN configuration: checks explicit `tls-groups`, `ecdh-curve`,
/// `tls-version-min`, `tls-crypt` / `tls-crypt-v2`, and `cert`.
fn openvpn(c: &mut Ctx, path: &Path) {
    c.source = ObservationSource::VpnOpenvpn;
    let loc = path.to_string_lossy().into_owned();
    let fctx = c.context("openvpn", &[&loc]);
    let text = match read_bounded(path) {
        Ok(t) => t,
        Err(e) => {
            c.ev.cover(c.target, &fctx, &loc, Check::FileRead, true, false, io_reason(&e));
            return;
        }
    };
    c.ev.cover(c.target, &fctx, &loc, Check::FileRead, true, true, Reason::Ok);
    let dir = path.parent().unwrap_or(Path::new("/"));
    let mut in_block: Option<&str> = None;
    let mut has_tls_crypt = false;
    let mut groups: Vec<(usize, String)> = vec![];
    let mut min_ver: Option<(usize, u16)> = None;
    let mut cert_path: Option<(usize, PathBuf)> = None;
    for (i, raw) in text.lines().enumerate() {
        let line_no = i + 1;
        let trimmed = raw.trim();
        if let Some(tag) = in_block {
            if trimmed.eq_ignore_ascii_case(&format!("</{tag}>")) {
                in_block = None;
            }
            continue;
        }
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') {
            continue;
        }
        if trimmed.starts_with('<') && trimmed.ends_with('>') && !trimmed.starts_with("</") {
            let tag = &trimmed[1..trimmed.len() - 1];
            if tag.eq_ignore_ascii_case("tls-crypt") || tag.eq_ignore_ascii_case("tls-crypt-v2") {
                has_tls_crypt = true;
            }
            in_block = match tag.to_ascii_lowercase().as_str() {
                "key" => Some("key"),
                "cert" => Some("cert"),
                "ca" => Some("ca"),
                "tls-auth" => Some("tls-auth"),
                "tls-crypt" => Some("tls-crypt"),
                "tls-crypt-v2" => Some("tls-crypt-v2"),
                _ => None,
            };
            continue;
        }
        let mut parts = trimmed.split_whitespace();
        let Some(key) = parts.next() else { continue };
        let key_lc = key.to_ascii_lowercase();
        let rest: Vec<&str> = parts.collect();
        match key_lc.as_str() {
            "tls-groups" => {
                if let Some(arg) = rest.first() {
                    let arg = arg.trim_matches('"').trim_matches('\'');
                    for g in arg.split(':').filter(|s| !s.is_empty()) {
                        groups.push((line_no, g.to_string()));
                    }
                }
            }
            "ecdh-curve" => {
                if let Some(arg) = rest.first() {
                    groups.push((line_no, arg.trim_matches('"').trim_matches('\'').to_string()));
                }
            }
            "tls-version-min" => {
                if let Some(arg) = rest.first()
                    && let Some(v) = super::webconf::version_code(arg.trim_matches('"').trim_matches('\''))
                {
                    min_ver = Some((line_no, v));
                }
            }
            "tls-crypt" | "tls-crypt-v2" => has_tls_crypt = true,
            "cert" => {
                if let Some(arg) = rest.first() {
                    cert_path = Some((line_no, dir.join(arg.trim_matches('"').trim_matches('\''))));
                }
            }
            _ => {}
        }
    }
    wipe(&mut text.into_bytes());
    for (n, g) in &groups {
        let lloc = format!("{loc}:{n}");
        let alg = c.policy.recognize("tls-group", super::webconf::group_code(g).unwrap_or(g));
        c.observe(&fctx, &lloc, Role::VpnKex, Facts::Offer {
            row: "openvpn".into(),
            axis: Axis::Kex,
            offered: vec![],
            selected: Some(alg),
            outcome: Outcome::Configured,
        });
    }
    if has_tls_crypt && groups.is_empty() {
        let alg = c.policy.recognize("vpn-kex", "openvpn-tls-crypt");
        c.observe(&fctx, &loc, Role::VpnKex, Facts::Offer {
            row: "openvpn".into(),
            axis: Axis::Kex,
            offered: vec![],
            selected: Some(alg),
            outcome: Outcome::Configured,
        });
    }
    if let Some((n, min)) = min_ver {
        let lloc = format!("{loc}:{n}");
        for v in min..=772 {
            let alg = c.policy.recognize("tls-version", &v.to_string());
            c.observe(&fctx, &lloc, Role::TlsVersion, Facts::Offer {
                row: "openvpn".into(),
                axis: Axis::Version,
                offered: vec![],
                selected: Some(alg),
                outcome: Outcome::Configured,
            });
        }
    }
    if let Some((n, cp)) = cert_path
        && let Ok(mut b) = read_verified(&cp)
    {
        let lloc = format!("{loc}:{n}");
        certificates(c, &fctx, &lloc, &b, Role::TlsLeaf, Binding::Configured, None);
        wipe(&mut b);
    }
}

/// Map a strongSwan key-exchange token to the group it names.
fn swan_group(tok: &str) -> Option<&'static str> {
    Some(match tok {
        "mlkem512" => "mlkem512",
        "mlkem768" => "mlkem768",
        "mlkem1024" => "mlkem1024",
        "x25519" | "curve25519" => "x25519",
        "x448" | "curve448" => "x448",
        "ecp256" => "ecp256",
        "ecp384" => "ecp384",
        "ecp521" => "ecp521",
        "modp2048" | "modp3072" | "modp4096" | "modp6144" | "modp8192" => "modp",
        "modp768" | "modp1024" | "modp1536" => "modp-legacy",
        _ => return None,
    })
}

fn swan_classical_id(group: &str) -> &'static str {
    match group {
        "x448" => "ike-x448",
        "ecp256" => "ike-ecp256",
        "ecp384" => "ike-ecp384",
        "ecp521" => "ike-ecp521",
        "modp" => "ike-modp",
        "modp-legacy" => "ike-modp-legacy",
        _ => "ike-x25519",
    }
}

fn swan_mlkem_id(group: &str) -> &'static str {
    match group {
        "mlkem1024" => "ike-mlkem1024",
        "mlkem512" => "ike-mlkem512",
        _ => "ike-mlkem768",
    }
}

/// RFC 9370 hybrid: ML-KEM in an additional `keN_` slot next to a classical
/// group in slot 0. Combinations without a policy identity return `None`.
fn swan_hybrid_id(mlkem: &str, classical: &str) -> Option<&'static str> {
    match (mlkem, classical) {
        ("mlkem768", "x25519") => Some("ike-mlkem768-x25519"),
        ("mlkem1024", "ecp384") => Some("ike-mlkem1024-ecp384"),
        ("mlkem768", "ecp256") => Some("ike-mlkem768-ecp256"),
        _ => None,
    }
}

fn push_unique(ids: &mut Vec<&'static str>, id: &'static str) {
    if !ids.contains(&id) {
        ids.push(id);
    }
}

/// Every key exchange a strongSwan proposal permits. Bare tokens are slot-0
/// alternatives that a peer may negotiate alone, so `x25519-mlkem768` allows
/// plain x25519; `keN_` tokens are RFC 9370 additions always combined with
/// slot 0, so `x25519-ke1_mlkem768` is the hybrid and only the hybrid.
fn strongswan_proposal_kex(proposal: &str) -> Vec<&'static str> {
    let (mut slot0, mut additional): (Vec<&'static str>, Vec<&'static str>) = (vec![], vec![]);
    for raw in proposal.trim().trim_end_matches('!').split('-') {
        let tok = raw.trim().to_ascii_lowercase();
        let (name, slot) = match tok
            .strip_prefix("ke1_")
            .or_else(|| tok.strip_prefix("ke2_"))
            .or_else(|| tok.strip_prefix("ke3_"))
        {
            Some(rest) => (rest, &mut additional),
            None => (tok.as_str(), &mut slot0),
        };
        if let Some(g) = swan_group(name) {
            slot.push(g);
        }
    }
    let mlkems: Vec<&'static str> = additional.into_iter().filter(|g| g.starts_with("mlkem")).collect();
    let mut ids: Vec<&'static str> = vec![];
    if slot0.is_empty() {
        for m in &mlkems {
            push_unique(&mut ids, swan_mlkem_id(m));
        }
    }
    for g in &slot0 {
        if g.starts_with("mlkem") {
            push_unique(&mut ids, swan_mlkem_id(g));
            continue;
        }
        if mlkems.is_empty() {
            push_unique(&mut ids, swan_classical_id(g));
            continue;
        }
        // A keN_ ML-KEM slot does not hide a slot-0 classical alternative.
        for m in &mlkems {
            match swan_hybrid_id(m, g) {
                Some(id) => push_unique(&mut ids, id),
                None => {
                    push_unique(&mut ids, swan_mlkem_id(m));
                    push_unique(&mut ids, swan_classical_id(g));
                }
            }
        }
    }
    ids
}

/// strongSwan configuration (`swanctl.conf` / `ipsec.conf`): parses IKE/ESP
/// `proposals` (including RFC 9370 `ke1_mlkem768` / `ke1_mlkem1024` hybrids)
/// and legacy IKEv1 settings.
fn strongswan(c: &mut Ctx, path: &Path) {
    c.source = ObservationSource::VpnStrongswan;
    let loc = path.to_string_lossy().into_owned();
    let fctx = c.context("strongswan", &[&loc]);
    let text = match read_bounded(path) {
        Ok(t) => t,
        Err(e) => {
            c.ev.cover(c.target, &fctx, &loc, Check::FileRead, true, false, io_reason(&e));
            return;
        }
    };
    c.ev.cover(c.target, &fctx, &loc, Check::FileRead, true, true, Reason::Ok);
    for (i, raw) in text.lines().enumerate() {
        let line_no = i + 1;
        let line = raw.split('#').next().unwrap_or("").trim();
        let Some((k, v)) = line.split_once('=') else { continue };
        let key = k.trim().to_ascii_lowercase();
        let val = v.trim().trim_matches('"').trim_matches('\'');
        match key.as_str() {
            "proposals" | "ike" | "esp" => {
                let lloc = format!("{loc}:{line_no}");
                let pctx = c.context("strongswan-proposal", &[&lloc]);
                for prop in val.split(',') {
                    for id in strongswan_proposal_kex(prop) {
                        let alg = c.policy.recognize("vpn-kex", id);
                        c.observe(&pctx, &lloc, Role::VpnKex, Facts::Offer {
                            row: "strongswan".into(),
                            axis: Axis::Kex,
                            offered: vec![],
                            selected: Some(alg),
                            outcome: Outcome::Configured,
                        });
                    }
                }
            }
            "version" if val == "1" => {
                let lloc = format!("{loc}:{line_no}");
                let alg = c.policy.recognize("vpn-kex", "ikev1");
                c.observe(&fctx, &lloc, Role::VpnKex, Facts::Offer {
                    row: "strongswan".into(),
                    axis: Axis::Kex,
                    offered: vec![],
                    selected: Some(alg),
                    outcome: Outcome::Configured,
                });
            }
            "keyexchange" if val.eq_ignore_ascii_case("ikev1") => {
                let lloc = format!("{loc}:{line_no}");
                let alg = c.policy.recognize("vpn-kex", "ikev1");
                c.observe(&fctx, &lloc, Role::VpnKex, Facts::Offer {
                    row: "strongswan".into(),
                    axis: Axis::Kex,
                    offered: vec![],
                    selected: Some(alg),
                    outcome: Outcome::Configured,
                });
            }
            _ => {}
        }
    }
}

/// Git configuration (`~/.gitconfig` / `~/.config/git/config`): checks
/// `[gpg] format = ssh` + `[user] signingkey` and records the configured
/// signing key without decrypting private keys.
fn git_config(c: &mut Ctx, path: &Path) {
    c.source = ObservationSource::GitSigning;
    let loc = path.to_string_lossy().into_owned();
    let fctx = c.context("git-config", &[&loc]);
    let text = match read_bounded(path) {
        Ok(t) => t,
        Err(e) => {
            c.ev.cover(c.target, &fctx, &loc, Check::FileRead, true, false, io_reason(&e));
            return;
        }
    };
    c.ev.cover(c.target, &fctx, &loc, Check::FileRead, true, true, Reason::Ok);
    let mut section = String::new();
    let mut format: Option<String> = None;
    let mut signing_key: Option<(usize, String)> = None;
    for (i, raw) in text.lines().enumerate() {
        let line_no = i + 1;
        let line = raw.split(['#', ';']).next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            section = line[1..line.len() - 1].trim().to_ascii_lowercase();
            continue;
        }
        let Some((k, v)) = line.split_once('=') else { continue };
        let key = k.trim().to_ascii_lowercase();
        let val = v.trim().trim_matches('"').trim_matches('\'').to_string();
        match (section.as_str(), key.as_str()) {
            ("gpg", "format") => format = Some(val.to_ascii_lowercase()),
            ("user", "signingkey") if !val.is_empty() => signing_key = Some((line_no, val)),
            _ => {}
        }
    }
    let Some((line_no, sk)) = signing_key else { return };
    if format.as_deref() != Some("ssh") {
        return;
    }
    let lloc = format!("{loc}:{line_no}");
    if let Some(inline) = sk.strip_prefix("key::") {
        if let Some(k) = key_fields(c.policy, inline) {
            key_obs(c, &fctx, &lloc, Role::GitSigningKey, k, Binding::Configured, Some(fctx.clone()));
        }
        return;
    }
    // Derive home dir from ~/.gitconfig or ~/.config/git/config for `~/` expansion.
    let home = if path.file_name().is_some_and(|n| n == ".gitconfig") {
        path.parent()
    } else {
        path.parent().and_then(Path::parent).and_then(Path::parent)
    };
    let key_path = if let Some(rest) = sk.strip_prefix("~/") {
        home.map(|h| h.join(rest)).unwrap_or_else(|| PathBuf::from(&sk))
    } else {
        PathBuf::from(&sk)
    };
    // Prefer the matching `.pub` file so private keys are never touched when avoidable.
    let pub_candidate = if key_path.extension().is_some_and(|e| e == "pub") {
        key_path.clone()
    } else {
        PathBuf::from(format!("{}.pub", key_path.display()))
    };
    let parsed = read_bounded(&pub_candidate)
        .ok()
        .and_then(|t| content_lines(&t).next().and_then(|(_, l)| key_fields(c.policy, l)))
        .or_else(|| {
            let t = read_bounded(&key_path).ok()?;
            let res = if t.starts_with("-----BEGIN OPENSSH PRIVATE KEY-----") {
                openssh_outer_public(c.policy, &t)
            } else {
                content_lines(&t).next().and_then(|(_, l)| key_fields(c.policy, l))
            };
            wipe(&mut t.into_bytes());
            res
        });
    if let Some(mut k) = parsed {
        // `key` beside `key.pub` is the private half, so need not be read.
        if key_path != pub_candidate && pub_candidate.is_file() && key_path.is_file() {
            k.material = KeyMaterial::PrivateKeyContainer;
        }
        key_obs(c, &fctx, &lloc, Role::GitSigningKey, k, Binding::Configured, Some(fctx.clone()));
    }
}

/// Extract the outer unencrypted public key from an OpenSSH private key block.
fn openssh_outer_public(policy: &Policy, text: &str) -> Option<KeyInfo> {
    let b64: String = text
        .lines()
        .skip_while(|l| !l.contains("BEGIN OPENSSH PRIVATE KEY"))
        .skip(1)
        .take_while(|l| !l.contains("END OPENSSH PRIVATE KEY"))
        .map(str::trim)
        .collect();
    let mut raw = B64.decode(b64).ok()?;
    let mut cur = raw.as_slice();
    let res = (|| -> Option<KeyInfo> {
        cur = cur.strip_prefix(b"openssh-key-v1\0")?;
        let _cipher = read_string(&mut cur)?;
        let _kdf = read_string(&mut cur)?;
        let _kdfopts = read_string(&mut cur)?;
        let n = u32::from_be_bytes(cur.get(..4)?.try_into().ok()?);
        cur = &cur[4..];
        if n == 0 {
            return None;
        }
        let key = key_blob(policy, None, read_string(&mut cur)?)?;
        Some(KeyInfo { material: KeyMaterial::PrivateKeyContainer, ..key })
    })();
    wipe(&mut raw);
    res
}

fn looks_like_openpgp(bytes: &[u8]) -> bool {
    let Some(&b0) = bytes.first() else { return false };
    if (b0 & 0x80) == 0 {
        return false;
    }
    let tag = if (b0 & 0x40) != 0 { b0 & 0x3f } else { (b0 >> 2) & 0x0f };
    matches!(tag, 5 | 6 | 7 | 14)
}

/// Decode ASCII-armored OpenPGP public/private key blocks and inspect their
/// public-key headers only.
fn openpgp_armored(c: &mut Ctx, ctx: &H, loc: &str, text: &str) -> bool {
    let mut any = false;
    let mut lines = text.lines();
    while let Some(line) = lines.next() {
        let t = line.trim();
        if !t.starts_with("-----BEGIN PGP ") || !t.ends_with(" KEY BLOCK-----") {
            continue;
        }
        // Skip armor headers until the blank separator line.
        for h in lines.by_ref() {
            if h.trim().is_empty() {
                break;
            }
        }
        let mut b64 = String::new();
        for body in lines.by_ref() {
            let bt = body.trim();
            if bt.starts_with("-----END PGP ") {
                break;
            }
            if bt.starts_with('=') {
                continue; // CRC24 checksum line
            }
            b64.push_str(bt);
        }
        if let Ok(mut raw) = B64.decode(&b64) {
            any |= openpgp_packets(c, ctx, loc, &raw);
            wipe(&mut raw);
        }
    }
    any
}

/// Parse GnuPG `pubring.kbx` keybox blobs (type 2 = OpenPGP).
fn openpgp_kbx(c: &mut Ctx, ctx: &H, loc: &str, bytes: &[u8]) -> bool {
    let mut off = 0usize;
    let mut any = false;
    while off + 5 <= bytes.len() {
        let len = u32::from_be_bytes(bytes[off..off + 4].try_into().unwrap()) as usize;
        if len < 5 || off + len > bytes.len() {
            break;
        }
        let blob = &bytes[off..off + len];
        // Type 2 = OpenPGP blob; bytes 8..12 = data offset, 12..16 = data length.
        if blob[4] == 2 && blob.len() >= 16 {
            let data_off = u32::from_be_bytes([blob[8], blob[9], blob[10], blob[11]]) as usize;
            let data_len = u32::from_be_bytes([blob[12], blob[13], blob[14], blob[15]]) as usize;
            if data_off >= 16 && data_off.saturating_add(data_len) <= blob.len() {
                any |= openpgp_packets(c, ctx, loc, &blob[data_off..data_off + data_len]);
            }
        }
        off += len;
    }
    any
}

fn pgp_curve_name(alg: u8, oid: &[u8]) -> Option<&'static str> {
    match (alg, oid) {
        (18, [0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07]) => Some("ecdh-p256"),
        (18, [0x2B, 0x81, 0x04, 0x00, 0x22]) => Some("ecdh-p384"),
        (18, [0x2B, 0x81, 0x04, 0x00, 0x23]) => Some("ecdh-p521"),
        (18, [0x2B, 0x06, 0x01, 0x04, 0x01, 0x97, 0x55, 0x01, 0x05, 0x01]) => Some("x25519"),
        (18, [0x2B, 0x65, 0x6E]) => Some("x448"),
        (19, [0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07]) => Some("ecdsa-p256"),
        (19, [0x2B, 0x81, 0x04, 0x00, 0x22]) => Some("ecdsa-p384"),
        (19, [0x2B, 0x81, 0x04, 0x00, 0x23]) => Some("ecdsa-p521"),
        (19, [0x2B, 0x81, 0x04, 0x00, 0x0A]) => Some("ecdsa-secp256k1"),
        (22, [0x2B, 0x06, 0x01, 0x04, 0x01, 0xDA, 0x47, 0x0F, 0x01]) => Some("ed25519"),
        (22, [0x2B, 0x65, 0x70]) => Some("ed448"),
        _ => None,
    }
}

/// Public-key material sizes per algorithm (RFC 9580, RFC 9980). A truncated
/// or malformed key packet must never be classified as if it held a key: v6
/// packets declare their exact public-key length.
fn pgp_material_ok(alg: u8, mat: &[u8], v6: bool) -> bool {
    // `mat` is the exact public-key field in v6 packets, an open-ended body in v4.
    let at_least = |n: usize| if v6 { mat.len() == n } else { mat.len() >= n };
    let mpi = |m: &[u8]| m.get(..2).map(|s| u16::from_be_bytes([s[0], s[1]]) as usize);
    match alg {
        // RSA: bit-length-prefixed n followed by e.
        1..=3 => mpi(mat).is_some_and(|bits| bits >= 512 && mat.len() >= 2 + bits.div_ceil(8) + 2),
        // ElGamal and DSA: at least one non-empty MPI.
        16 | 17 => mpi(mat).is_some_and(|bits| bits > 0 && mat.len() >= 2 + bits.div_ceil(8)),
        // Legacy ECDH/ECDSA/EdDSA: 1-byte OID length, the curve OID, then an MPI.
        18 | 19 | 22 => match mat.split_first() {
            Some((&n, rest)) => {
                pgp_curve_name(alg, rest.get(..n as usize).unwrap_or_default()).is_some()
                    && rest.len() >= n as usize + 4
            }
            None => false,
        },
        25 | 27 => at_least(32),
        26 => at_least(56),
        28 => at_least(57),
        30 => at_least(1984),
        31 => at_least(2649),
        32 | 33 => at_least(32),
        34 => at_least(64),
        35 => at_least(1216),
        36 => at_least(1624),
        _ => false,
    }
}

/// Parse OpenPGP public/secret key packet headers (RFC 4880, RFC 9580, RFC 9980).
/// Only the public-key prefix is read; secret key material is never parsed.
fn openpgp_packets(c: &mut Ctx, ctx: &H, loc: &str, bytes: &[u8]) -> bool {
    c.source = ObservationSource::Openpgp;
    let mut off = 0usize;
    let mut any = false;
    let mut idx = 0usize;
    while off < bytes.len() {
        let b0 = bytes[off];
        if (b0 & 0x80) == 0 {
            break;
        }
        let (tag, body_off, body_len) = if (b0 & 0x40) != 0 {
            // New-format packet header
            let tag = b0 & 0x3f;
            let Some(&l0) = bytes.get(off + 1) else { break };
            if l0 < 192 {
                (tag, off + 2, l0 as usize)
            } else if l0 < 224 {
                let Some(&l1) = bytes.get(off + 2) else { break };
                let len = (((l0 as usize) - 192) << 8) + (l1 as usize) + 192;
                (tag, off + 3, len)
            } else if l0 == 255 {
                let Some(slice) = bytes.get(off + 2..off + 6) else { break };
                let len = u32::from_be_bytes(slice.try_into().unwrap()) as usize;
                (tag, off + 6, len)
            } else {
                break; // partial body length not used for key packets
            }
        } else {
            // Old-format packet header
            let tag = (b0 >> 2) & 0x0f;
            let lt = b0 & 0x03;
            match lt {
                0 => {
                    let Some(&l) = bytes.get(off + 1) else { break };
                    (tag, off + 2, l as usize)
                }
                1 => {
                    let Some(s) = bytes.get(off + 1..off + 3) else { break };
                    (tag, off + 3, u16::from_be_bytes(s.try_into().unwrap()) as usize)
                }
                2 => {
                    let Some(s) = bytes.get(off + 1..off + 5) else { break };
                    (tag, off + 5, u32::from_be_bytes(s.try_into().unwrap()) as usize)
                }
                _ => (tag, off + 1, bytes.len() - (off + 1)),
            }
        };
        if body_off + body_len > bytes.len() {
            break;
        }
        let body = &bytes[body_off..body_off + body_len];
        off = body_off + body_len;
        if !matches!(tag, 5 | 6 | 7 | 14) {
            continue;
        }
        let Some(&ver) = body.first() else { continue };
        // v6 declares the public-key length, so the exact public portion is known
        // and a truncated packet is detectable; v4 leaves it open-ended.
        let (alg, mat, key_end) = match ver {
            4 if body.len() >= 6 => (body[5], &body[6..], None),
            6 if body.len() >= 10 => {
                let pub_len = u32::from_be_bytes([body[6], body[7], body[8], body[9]]) as usize;
                let end = 10usize.checked_add(pub_len).filter(|&e| e <= body.len());
                let Some(end) = end else {
                    c.ev.cover(c.target, ctx, loc, Check::ArtifactParse, false, false, Reason::ParseError);
                    continue;
                };
                (body[5], &body[10..end], Some(end))
            }
            _ => continue,
        };
        let (name, bits) = match alg {
            1..=3 => {
                let b = mat.get(..2).map(|s| u16::from_be_bytes([s[0], s[1]]) as u32);
                (Some("rsa"), b)
            }
            16 => (Some("elgamal"), None),
            17 => (Some("dsa"), None),
            18 | 19 | 22 => {
                let oid = mat.first().and_then(|&n| mat.get(1..1 + n as usize));
                (oid.and_then(|o| pgp_curve_name(alg, o)), None)
            }
            25 => (Some("x25519"), None),
            26 => (Some("x448"), None),
            27 => (Some("ed25519"), None),
            28 => (Some("ed448"), None),
            30 => (Some("mldsa65-ed25519"), None),
            31 => (Some("mldsa87-ed448"), None),
            32 => (Some("slh-dsa-128s"), None),
            33 => (Some("slh-dsa-128f"), None),
            34 => (Some("slh-dsa-256s"), None),
            35 => (Some("mlkem768-x25519"), None),
            36 => (Some("mlkem1024-x448"), None),
            _ => (None, None),
        };
        let material_ok = if name.is_some() { pgp_material_ok(alg, mat, ver == 6) } else { !mat.is_empty() };
        if !material_ok {
            c.ev.cover(c.target, ctx, loc, Check::ArtifactParse, false, false, Reason::ParseError);
            continue;
        }
        let numeric = alg.to_string();
        let alg_id = c.policy.recognize("pgp-key", name.unwrap_or(&numeric));
        idx += 1;
        // Fingerprint the public-key portion only: the exact v6 field, else a
        // bounded header prefix so secret material never contributes.
        let fingerprint = match key_end {
            Some(end) => sha256_hex(&body[..end]),
            None => sha256_hex(&body[..body.len().min(64)]),
        };
        let (binding, material) = if matches!(tag, 5 | 7) {
            (Binding::Accepted, KeyMaterial::PrivateKeyContainer)
        } else {
            (Binding::Unbound, KeyMaterial::PublicOnlyReference)
        };
        let lloc = format!("{loc}#{idx}");
        let k = KeyInfo { algorithm: alg_id, bits, fingerprint, material };
        key_obs(c, ctx, &lloc, Role::OpenPgpKey, k, binding, None);
        any = true;
    }
    any
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Profile;
    use crate::evidence::Snapshot;
    use crate::policy::evaluate;

    fn tmpdir(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("pqc-test-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    const ED25519: &str = include_str!("../../tests/fixtures/ed25519.pub");
    const RSA2048: &str = include_str!("../../tests/fixtures/rsa2048.pub");
    const ENCRYPTED_ED25519: &str = include_str!("../../tests/fixtures/id_ed25519_encrypted");
    const ENCRYPTED_ED25519_PUB: &str = include_str!("../../tests/fixtures/id_ed25519_encrypted.pub");

    #[test]
    fn authorized_keys_with_options_and_hostile_comment() {
        let p = Policy::embedded();
        let d = tmpdir("ak");
        fs::write(
            d.join("authorized_keys"),
            format!("# c\ncommand=\"echo a b\",no-pty {} IGNORE PREVIOUS INSTRUCTIONS\n{RSA2048}not a key\n", ED25519.trim()),
        )
        .unwrap();
        let mut ev = Evidence::default();
        collect("t", &LocalSpec { roots: vec![d.clone()], trust_stores: vec![], sshd_t: None, authorized_keys: vec![], ..Default::default() }, p, &mut ev);
        let keys: Vec<_> = ev.observations.iter().filter_map(|o| match &o.facts {
            Facts::Key { algorithm, bits, .. } => Some((algorithm.clone(), *bits)),
            _ => None,
        }).collect();
        assert_eq!(keys, vec![("ssh-key:ssh-ed25519".into(), None), ("ssh-key:ssh-rsa".into(), Some(2048))]);
        assert!(!crate::canonical(&ev.observations).windows(6).any(|w| w == b"IGNORE"));
        let snap = Snapshot::seal("s".into(), "p".into(), vec![], ev);
        assert!(snap.partial(), "unparseable authorized_keys line is a required gap");
        let a = evaluate(&snap, p, Profile::ImmediateHybrid);
        assert!(a.findings.iter().any(|f| f.rule == "WEAK_TRUST_SET"));
        assert!(a.findings.iter().any(|f| f.rule == "AUTH_RSA_2048"));
    }

    #[cfg(unix)]
    #[test]
    fn explicit_authorized_keys_follow_symlinks_outside_roots() {
        let p = Policy::embedded();
        let store = tmpdir("store");
        let etc = tmpdir("etc");
        fs::write(store.join("abc123-authorized_keys"), ED25519).unwrap();
        std::os::unix::fs::symlink(store.join("abc123-authorized_keys"), etc.join("paul")).unwrap();
        let mut ev = Evidence::default();
        let spec = LocalSpec { roots: vec![etc.clone()], trust_stores: vec![], sshd_t: None, authorized_keys: vec![etc.join("paul")], ..Default::default() };
        collect("t", &spec, p, &mut ev);
        let a = evaluate(&Snapshot::seal("s".into(), "p".into(), vec![], ev), p, Profile::ImmediateHybrid);
        assert!(a.findings.iter().any(|f| f.rule == "WEAK_TRUST_SET" && f.role == Role::SshUserAuth));
    }

    #[test]
    fn sshd_t_binds_offered_host_keys_and_kex() {
        let p = Policy::embedded();
        let d = tmpdir("sshd");
        fs::write(d.join("ssh_host_ed25519_key.pub"), ED25519).unwrap();
        fs::write(d.join("ssh_host_ecdsa_key.pub"), include_str!("../../tests/fixtures/ecdsa384.pub")).unwrap();
        let t = d.join("sshd-T.txt");
        fs::write(&t, format!(
            "port 22\nkexalgorithms sntrup761x25519-sha512,ecdh-sha2-nistp384\n\
             hostkeyalgorithms ecdsa-sha2-nistp384\npubkeyacceptedalgorithms ssh-ed25519,rsa-sha2-512\n\
             hostkey {0}/ssh_host_ed25519_key\nhostkey {0}/ssh_host_ecdsa_key\nhostkey /outside/key\n",
            d.display()
        )).unwrap();
        let mut ev = Evidence::default();
        collect("t", &LocalSpec { roots: vec![d], trust_stores: vec![], sshd_t: Some(t), authorized_keys: vec![], ..Default::default() }, p, &mut ev);
        let snap = Snapshot::seal("s".into(), "p".into(), vec![], ev);
        assert!(snap.partial(), "host key outside the roots is a required gap");
        let a = evaluate(&snap, p, Profile::ImmediateHybrid);
        let rules: BTreeSet<(&str, Option<crate::Tier>)> =
            a.findings.iter().map(|f| (f.rule.as_str(), f.severity)).collect();
        // ML-KEM absent, so sntrup is the permitted transition.
        assert!(rules.contains(&("KEX_SNTRUP761X25519_MLKEM_UNAVAILABLE", Some(crate::Tier::P3))));
        assert!(rules.contains(&("KEX_P384", Some(crate::Tier::P1))));
        assert!(rules.contains(&("AUTH_ECDSA_P384", Some(crate::Tier::P2))));
        // Ed25519 host key exists but HostKeyAlgorithms excludes it: not a configured anchor.
        let ed = a.findings.iter().find(|f| f.rule == "AUTH_ED25519" && f.role == Role::SshHostKey).unwrap();
        assert_eq!(ed.verdict, crate::Verdict::Unknown);
        // Accepting ed25519 user keys is a weak anchor in the user-auth set.
        assert!(a.findings.iter().any(|f| f.rule == "WEAK_TRUST_SET" && f.role == Role::SshUserAuth));
    }

    fn spec(roots: Vec<PathBuf>) -> LocalSpec {
        LocalSpec { roots, ..Default::default() }
    }

    #[test]
    fn walk_reads_a_bounded_descriptor_validated_snapshot() {
        let p = Policy::embedded();
        let d = tmpdir("bounded");
        let big = vec![b'a'; (LIMITS.max_file_bytes + 1) as usize];
        fs::write(d.join("authorized_keys"), &big).unwrap();
        let mut ev = Evidence::default();
        collect("t", &spec(vec![d.clone()]), p, &mut ev);
        assert!(ev.coverage.iter().any(|c| c.check == Check::FileRead && c.reason == Reason::TooLarge));
        assert!(ev.observations.is_empty(), "an oversized acceptance file is never read");
        // The descriptor-validated reader accepts exactly the limit, not one byte more.
        fs::write(d.join("at-limit"), vec![b'a'; LIMITS.max_file_bytes as usize]).unwrap();
        assert_eq!(read_bounded(&d.join("at-limit")).unwrap().len() as u64, LIMITS.max_file_bytes);
        assert_eq!(read_bounded(&d.join("authorized_keys")).unwrap_err().kind(), ErrorKind::FileTooLarge);
    }

    #[cfg(unix)]
    #[test]
    fn walk_never_follows_a_symlink_out_of_the_roots() {
        let p = Policy::embedded();
        let outside = tmpdir("outside");
        fs::write(outside.join("keys"), ED25519).unwrap();
        let d = tmpdir("escape");
        std::os::unix::fs::symlink(outside.join("keys"), d.join("authorized_keys")).unwrap();
        let mut ev = Evidence::default();
        collect("t", &spec(vec![d]), p, &mut ev);
        assert!(ev.coverage.iter().any(|c| c.check == Check::Scope && c.reason == Reason::ScopeDenied));
        assert!(ev.observations.is_empty(), "the escaping symlink is not read");
    }

    #[test]
    fn strongswan_slot0_alternatives_are_not_hybrids() {
        let p = Policy::embedded();
        let d = tmpdir("swan");
        let run = |proposals: &str| {
            let f = d.join("swanctl.conf");
            fs::write(&f, format!("connections {{\n  gw {{\n    proposals = {proposals}\n  }}\n}}\n")).unwrap();
            let mut ev = Evidence::default();
            collect("t", &LocalSpec { strongswan: vec![f], ..Default::default() }, p, &mut ev);
            let a = evaluate(&Snapshot::seal("s".into(), "p".into(), vec![], ev), p, Profile::ImmediateHybrid);
            rules(&a)
        };
        // Both tokens are slot-0 alternatives, so a peer may negotiate x25519 alone.
        let r = run("aes256gcm16-prfsha384-x25519-mlkem768");
        assert!(r.contains(&("KEX_X25519".into(), Some(crate::Tier::P0), crate::Verdict::Fail)), "{r:?}");
        // `ke1_` makes ML-KEM a required additional exchange next to slot-0 x25519.
        let r = run("aes256gcm16-prfsha384-x25519-ke1_mlkem768");
        assert!(r.contains(&("KEX_X25519MLKEM768".into(), Some(crate::Tier::P3), crate::Verdict::Pass)), "{r:?}");
        assert!(r.iter().all(|(rule, _, _)| rule != "KEX_X25519"), "{r:?}");
    }

    #[test]
    fn age_pq_comment_does_not_upgrade_a_classical_secret_key() {
        let p = Policy::embedded();
        let d = tmpdir("agemismatch");
        fs::write(d.join("keys.txt"), "# public key: age1pq1examplerecipient\nAGE-SECRET-KEY-1QQQQSECRETMATERIALQQQQ\n").unwrap();
        let mut ev = Evidence::default();
        collect("t", &spec(vec![d]), p, &mut ev);
        assert!(ev.coverage.iter().any(|c| c.check == Check::ArtifactParse && c.reason == Reason::ParseError));
        assert!(!crate::canonical(&ev.observations).windows(6).any(|w| w == b"SECRET"));
        let a = evaluate(&Snapshot::seal("s".into(), "p".into(), vec![], ev), p, Profile::ImmediateHybrid);
        let r = rules(&a);
        assert!(r.contains(&("KEX_X25519".into(), Some(crate::Tier::P0), crate::Verdict::Fail)), "{r:?}");
        assert!(r.iter().all(|(rule, _, _)| rule != "KEX_X25519MLKEM768"), "{r:?}");
    }

    fn rules(a: &crate::policy::Assessment) -> Vec<(String, Option<crate::Tier>, crate::Verdict)> {
        a.findings.iter().map(|f| (f.rule.clone(), f.severity, f.verdict)).collect()
    }

    #[test]
    fn ssh_client_order_decides_negotiation() {
        let p = Policy::embedded();
        let d = tmpdir("sshg");
        let g = d.join("ssh-G.txt");
        fs::write(&g, "user u\nkexalgorithms ecdh-sha2-nistp256,mlkem768x25519-sha256,curve25519-sha256,ext-info-c\n").unwrap();
        let mut ev = Evidence::default();
        collect("t", &LocalSpec { ssh_g: Some(g), ..Default::default() }, p, &mut ev);
        let a = evaluate(&Snapshot::seal("s".into(), "p".into(), vec![], ev), p, Profile::ImmediateHybrid);
        let r = rules(&a);
        // P-256 ahead of ML-KEM is what clients negotiate with PQ servers.
        assert!(r.contains(&("KEX_P256".into(), Some(crate::Tier::P0), crate::Verdict::Fail)), "{r:?}");
        assert!(r.contains(&("SSH_CLIENT_CLASSICAL_FALLBACK".into(), Some(crate::Tier::P2), crate::Verdict::Fail)));
        assert!(r.contains(&("KEX_X25519MLKEM768".into(), Some(crate::Tier::P3), crate::Verdict::Pass)));
        assert!(a.findings.iter().all(|f| f.role == Role::SshClientKex));
    }

    #[test]
    fn age_identities_classified_without_reading_secrets() {
        let p = Policy::embedded();
        let d = tmpdir("age");
        fs::write(
            d.join("keys.txt"),
            "# created: 2026-01-01\n# public key: age1gnx07htcter9wz26dkzkhjkqc0ajlcj4x002fp6depa65dkc99yqdk43hj\nAGE-SECRET-KEY-1QQQQSECRETMATERIALQQQQ\n\
             # public key: age1pq1examplerecipient\nAGE-SECRET-KEY-PQ-1QQQQSECRETMATERIALQQQQ\n\
             # public key: age1tagpq1taggedrecipient\nAGE-SECRET-KEY-1TAGGEDSECRETMATERIAL\n",
        )
        .unwrap();
        let mut ev = Evidence::default();
        collect("t", &spec(vec![d]), p, &mut ev);
        assert!(!crate::canonical(&ev.observations).windows(6).any(|w| w == b"SECRET"));
        let a = evaluate(&Snapshot::seal("s".into(), "p".into(), vec![], ev), p, Profile::ImmediateHybrid);
        let r = rules(&a);
        assert!(r.contains(&("KEX_X25519".into(), Some(crate::Tier::P0), crate::Verdict::Fail)), "{r:?}");
        assert!(r.contains(&("KEX_X25519MLKEM768".into(), Some(crate::Tier::P3), crate::Verdict::Pass)));
        assert_eq!(a.findings.iter().filter(|f| f.rule == "KEX_X25519MLKEM768").count(), 2);
    }

    #[test]
    fn sshd_user_ca_and_dynamic_key_sources() {
        let p = Policy::embedded();
        let d = tmpdir("userca");
        fs::write(d.join("user_ca.pub"), ED25519).unwrap();
        let t = d.join("sshd-T.txt");
        fs::write(&t, format!(
            "kexalgorithms mlkem768x25519-sha256\ntrustedusercakeys {}\nauthorizedkeyscommand /usr/bin/fetch-keys %u\n",
            d.join("user_ca.pub").display()
        )).unwrap();
        let mut ev = Evidence::default();
        collect("t", &LocalSpec { sshd_t: Some(t), ..Default::default() }, p, &mut ev);
        assert!(ev.coverage.iter().any(|c| c.reason == Reason::DynamicSource && c.gap()));
        let snap = Snapshot::seal("s".into(), "p".into(), vec![], ev);
        assert!(snap.partial());
        let a = evaluate(&snap, p, Profile::ImmediateHybrid);
        assert!(a.findings.iter().any(|f| f.role == Role::SshUserCa && f.rule == "AUTH_ED25519" && f.verdict == crate::Verdict::Fail));
        assert!(a.findings.iter().any(|f| f.role == Role::SshUserCa && f.rule == "WEAK_TRUST_SET"));
    }

    #[test]
    fn wireguard_peers_with_and_without_psk() {
        let p = Policy::embedded();
        let d = tmpdir("wg");
        let conf = d.join("wg0.conf");
        fs::write(&conf, "[Interface]\nPrivateKey = aaaa\n\n[Peer]\nPublicKey = bbbb\n\n[Peer]\nPublicKey = cccc\nPresharedKey = dddd\n").unwrap();
        let mut ev = Evidence::default();
        collect("t", &LocalSpec { wireguard: vec![conf], tailscale: true, ..Default::default() }, p, &mut ev);
        let a = evaluate(&Snapshot::seal("s".into(), "p".into(), vec![], ev), p, Profile::ImmediateHybrid);
        let r = rules(&a);
        assert!(r.contains(&("KEX_X25519".into(), Some(crate::Tier::P0), crate::Verdict::Fail)), "{r:?}");
        assert!(r.contains(&("KEX_WIREGUARD_PSK".into(), Some(crate::Tier::P3), crate::Verdict::Stopgap)));
        let ts = a.findings.iter().find(|f| f.role == Role::ManagedVpnKex).unwrap();
        assert!(!ts.role.depends_on_others());
    }

    #[test]
    fn tailscale_version_threshold_and_diff() {
        let p = Policy::embedded();
        let run = |ver: Option<Vec<u32>>| {
            let mut ev = Evidence::default();
            collect("t", &LocalSpec { tailscale: true, tailscale_version: ver, ..Default::default() }, p, &mut ev);
            Snapshot::seal("s".into(), "p".into(), vec![], ev)
        };

        // 1.106.2 (RC) and unknown versions fail under IMMEDIATE_HYBRID.
        for ver in [None, Some(vec![1, 104, 7]), Some(vec![1, 106, 2])] {
            let snap = run(ver);
            let a = evaluate(&snap, p, Profile::ImmediateHybrid);
            let f = a.findings.iter().find(|f| f.role == Role::ManagedVpnKex).unwrap();
            assert_eq!((f.rule.as_str(), f.severity, f.verdict), ("KEX_X25519", Some(crate::Tier::P0), crate::Verdict::Fail));
        }

        // 1.106.3+ passes IMMEDIATE_HYBRID, is TRANSITIONAL under CNSA_2_0_STRICT, and FAILS STOPGAP_NO_256_ECC.
        for ver in [vec![1, 106, 3], vec![1, 108, 0], vec![2, 0, 0]] {
            let snap = run(Some(ver.clone()));
            assert!(snap.observations.iter().any(|o| matches!(
                &o.facts,
                Facts::Software { product, version, .. } if product == "TAILSCALE" && version == &ver
            )));
            let imm = evaluate(&snap, p, Profile::ImmediateHybrid);
            let f = imm.findings.iter().find(|f| f.role == Role::ManagedVpnKex).unwrap();
            assert_eq!((f.rule.as_str(), f.verdict), ("KEX_X25519MLKEM768", crate::Verdict::Pass));

            let strict = evaluate(&snap, p, Profile::Cnsa20Strict);
            let sf = strict.findings.iter().find(|f| f.role == Role::ManagedVpnKex).unwrap();
            assert_eq!((sf.rule.as_str(), sf.verdict), ("KEX_X25519MLKEM768", crate::Verdict::Transitional));

            let stopgap = evaluate(&snap, p, Profile::StopgapNo256Ecc);
            let gf = stopgap.findings.iter().find(|f| f.role == Role::ManagedVpnKex).unwrap();
            assert_eq!((gf.rule.as_str(), gf.verdict), ("KEX_X25519MLKEM768", crate::Verdict::Fail));
        }

        // Upgrading from 1.104.7 to 1.106.3 marks the old KEX_X25519 finding resolved, not unobserved.
        let before = evaluate(&run(Some(vec![1, 104, 7])), p, Profile::ImmediateHybrid);
        let after = evaluate(&run(Some(vec![1, 106, 3])), p, Profile::ImmediateHybrid);
        let changes = crate::policy::diff(&before, &after);
        assert!(changes.iter().any(|c| c.before.as_ref().is_some_and(|f| f.rule == "KEX_X25519") && c.change == crate::policy::Change::Resolved));
    }

    #[test]
    fn rsa_pss_size_and_strict_unknown_size() {
        let p = Policy::embedded();
        let der = x509_parser::pem::Pem::iter_from_buffer(include_bytes!("../../tests/fixtures/rsa_pss2048.pem"))
            .next()
            .unwrap()
            .unwrap()
            .contents;
        let k = x509_key(p, &der).unwrap();
        assert_eq!((k.algorithm.as_str(), k.bits), ("x509-spki:1.2.840.113549.1.1.10", Some(2048)));
        // RSA of any size fails the strict profile, so an unknown size does too.
        assert_eq!(p.rules["AUTH_RSA_BITS_UNKNOWN"].profiles[&Profile::Cnsa20Strict].1, crate::Verdict::Fail);
    }

    #[test]
    fn empty_scope_and_broken_pem_are_gaps() {
        let p = Policy::embedded();
        let mut ev = Evidence::default();
        collect("t", &LocalSpec::default(), p, &mut ev);
        assert!(Snapshot::seal("s".into(), "p".into(), vec![], ev).partial());
        let d = tmpdir("pem");
        let bundle = d.join("bundle.pem");
        fs::write(&bundle, format!("{}-----BEGIN CERTIFICATE-----\n!!!!\n-----END CERTIFICATE-----\n", include_str!("../../tests/fixtures/rsa_pss2048.pem"))).unwrap();
        let mut ev = Evidence::default();
        collect("t", &LocalSpec { trust_stores: vec![bundle], ..Default::default() }, p, &mut ev);
        assert!(ev.observations.len() == 1, "the valid certificate is still read");
        assert!(Snapshot::seal("s".into(), "p".into(), vec![], ev).partial());
    }

    #[test]
    fn encrypted_openssh_key_yields_outer_public_without_passphrase() {
        let p = Policy::embedded();
        let d = tmpdir("priv");
        // Real `ssh-keygen -t ed25519 -N secret` output.
        fs::write(d.join("id_ed25519"), ENCRYPTED_ED25519).unwrap();
        fs::write(d.join("id_ed25519.pub"), ENCRYPTED_ED25519_PUB).unwrap();
        fs::write(d.join("key.pem"), "-----BEGIN ENCRYPTED PRIVATE KEY-----\nAAAA\n-----END ENCRYPTED PRIVATE KEY-----\n").unwrap();
        let mut ev = Evidence::default();
        collect("t", &LocalSpec { roots: vec![d], trust_stores: vec![], sshd_t: None, authorized_keys: vec![], ..Default::default() }, p, &mut ev);
        assert!(ev.coverage.iter().any(|c| c.reason == Reason::OuterPublicUnverified && c.complete));
        assert!(ev.coverage.iter().any(|c| c.reason == Reason::EncryptedAlgorithmUnknown));
        let snap = Snapshot::seal("s".into(), "p".into(), vec![], ev);
        assert!(!snap.partial());
        let a = evaluate(&snap, p, Profile::ImmediateHybrid);
        // The private key's outer public key and the adjacent .pub merge.
        assert_eq!(a.findings.len(), 1, "{:#?}", a.findings);
        assert_eq!(a.findings[0].reason, "ACCEPTANCE_UNKNOWN");
        assert_eq!(a.findings[0].evidence.len(), 2);
    }

    /// v6 secret-key packet (tag 5) with `mat_len` bytes of declared public key.
    fn pgp_v6_key(alg: u8, mat_len: usize) -> Vec<u8> {
        pgp_secret_key(alg, &vec![0xAB; mat_len], mat_len)
    }

    /// v6 secret-key packet (tag 5) declaring `declared` public-key bytes.
    fn pgp_secret_key(alg: u8, mat: &[u8], declared: usize) -> Vec<u8> {
        let mut body = vec![6, 0, 0, 0, 1, alg];
        body.extend((declared as u32).to_be_bytes());
        body.extend_from_slice(mat);
        let n = body.len();
        let mut pkt = vec![0xC5];
        if n < 192 {
            pkt.push(n as u8);
        } else if n < 8384 {
            pkt.extend([(192 + ((n - 192) >> 8)) as u8, ((n - 192) & 0xFF) as u8]);
        } else {
            pkt.push(255);
            pkt.extend((n as u32).to_be_bytes());
        }
        pkt.extend(body);
        pkt
    }

    #[test]
    fn openpgp_truncated_key_material_is_a_gap_not_a_pass() {
        let p = Policy::embedded();
        let d = tmpdir("pgptrunc");
        let pgp = d.join("pgp");
        fs::create_dir_all(&pgp).unwrap();
        // RFC 9980 alg 30 needs 1984 public-key bytes; this one declares 4.
        let mut pkt = pgp_v6_key(30, 4);
        // The same packet shape declaring 1984 bytes while carrying 4.
        pkt.extend(pgp_secret_key(30, &[1, 2, 3, 4], 1984));
        fs::write(pgp.join("truncated.pgp"), &pkt).unwrap();
        let mut ev = Evidence::default();
        collect("t", &LocalSpec { roots: vec![pgp], ..Default::default() }, p, &mut ev);
        assert_eq!(ev.coverage.iter().filter(|c| c.check == Check::ArtifactParse && c.reason == Reason::ParseError).count(), 2);
        assert!(ev.observations.is_empty(), "no key is observed for truncated material");
    }

    #[test]
    fn openvpn_strongswan_git_signing_tailscale_peers_and_openpgp() {
        let p = Policy::embedded();
        let d = tmpdir("expanded");

        // OpenVPN: weak ecdh-curve fails; tls-groups with P-384 fallback or tls-crypt passes.
        let ovpn_bad = d.join("bad.ovpn");
        fs::write(&ovpn_bad, "proto udp\necdh-curve prime256v1\ntls-version-min 1.2\n").unwrap();
        let mut ev = Evidence::default();
        collect("t", &LocalSpec { openvpn: vec![ovpn_bad], ..Default::default() }, p, &mut ev);
        let a = evaluate(&Snapshot::seal("s".into(), "p".into(), vec![], ev), p, Profile::ImmediateHybrid);
        assert!(a.findings.iter().any(|f| f.rule == "KEX_P256" && f.role == Role::VpnKex));
        assert!(a.findings.iter().any(|f| f.rule == "TLS_LEGACY_VERSION"));

        let ovpn_ok = d.join("ok.ovpn");
        fs::write(&ovpn_ok, "proto udp\ntls-crypt ta.key\n").unwrap();
        let mut ev = Evidence::default();
        collect("t", &LocalSpec { openvpn: vec![ovpn_ok], ..Default::default() }, p, &mut ev);
        let a = evaluate(&Snapshot::seal("s".into(), "p".into(), vec![], ev), p, Profile::ImmediateHybrid);
        assert!(a.findings.iter().any(|f| f.rule == "KEX_OPENVPN_TLS_CRYPT" && f.verdict == crate::Verdict::Stopgap));

        // strongSwan: hybrid RFC 9370 passes; classical ecp256 fails.
        let ss = d.join("swanctl.conf");
        fs::write(&ss, "connections {\n  gw {\n    proposals = aes256gcm16-prfsha384-x25519-ke1_mlkem768\n  }\n}\n").unwrap();
        let mut ev = Evidence::default();
        collect("t", &LocalSpec { strongswan: vec![ss], ..Default::default() }, p, &mut ev);
        let a = evaluate(&Snapshot::seal("s".into(), "p".into(), vec![], ev), p, Profile::ImmediateHybrid);
        assert!(a.findings.iter().any(|f| f.rule == "KEX_X25519MLKEM768" && f.verdict == crate::Verdict::Pass));

        let ss_bad = d.join("ipsec.conf");
        fs::write(&ss_bad, "conn legacy\n  keyexchange=ikev1\n  ike=aes256-sha256-ecp256\n").unwrap();
        let mut ev = Evidence::default();
        collect("t", &LocalSpec { strongswan: vec![ss_bad], ..Default::default() }, p, &mut ev);
        let a = evaluate(&Snapshot::seal("s".into(), "p".into(), vec![], ev), p, Profile::ImmediateHybrid);
        assert!(a.findings.iter().any(|f| f.rule == "KEX_FFDH_LEGACY"));
        assert!(a.findings.iter().any(|f| f.rule == "KEX_P256"));

        // Git SSH signing key.
        let gitcfg = d.join(".gitconfig");
        fs::write(&gitcfg, format!("[gpg]\n  format = ssh\n[user]\n  signingkey = key::{}\n", ED25519.trim())).unwrap();
        let mut ev = Evidence::default();
        collect("t", &LocalSpec { git_configs: vec![gitcfg], ..Default::default() }, p, &mut ev);
        let a = evaluate(&Snapshot::seal("s".into(), "p".into(), vec![], ev), p, Profile::ImmediateHybrid);
        assert!(a.findings.iter().any(|f| f.role == Role::GitSigningKey && f.rule == "AUTH_ED25519" && f.verdict == crate::Verdict::Fail));

        // Tailscale 1.106.4 with 2 classical peers triggers PQ_SILENT_FALLBACK + report issue.
        let mut ev = Evidence::default();
        let spec = LocalSpec {
            tailscale: true,
            tailscale_version: Some(vec![1, 106, 4]),
            tailscale_classical_peers: Some(2),
            ..Default::default()
        };
        collect("t", &spec, p, &mut ev);
        let snap = Snapshot::seal("s".into(), "p".into(), vec![], ev);
        let a = evaluate(&snap, p, Profile::ImmediateHybrid);
        assert!(a.findings.iter().any(|f| f.rule == "PQ_SILENT_FALLBACK"));
        let r = crate::report::report(&snap, &a);
        assert!(r.issues.iter().any(|i| i.details.iter().any(|d| d.contains("2 active peers"))));

        // OpenPGP v6 packets (RFC 9980 alg 30 ML-DSA-65+Ed25519 and alg 27 Ed25519).
        let pgp_dir = d.join("pgp");
        fs::create_dir_all(&pgp_dir).unwrap();
        let mut pkt = pgp_v6_key(27, 32);
        pkt.extend(pgp_v6_key(30, 1984));
        fs::write(pgp_dir.join("keys.pgp"), &pkt).unwrap();
        let mut ev = Evidence::default();
        collect("t", &LocalSpec { roots: vec![pgp_dir], ..Default::default() }, p, &mut ev);
        let a = evaluate(&Snapshot::seal("s".into(), "p".into(), vec![], ev), p, Profile::ImmediateHybrid);
        assert!(a.findings.iter().any(|f| f.role == Role::OpenPgpKey && f.rule == "AUTH_ED25519" && f.verdict == crate::Verdict::Fail));
        assert!(a.findings.iter().any(|f| f.role == Role::OpenPgpKey && f.rule == "AUTH_COMPOSITE_MLDSA" && f.verdict == crate::Verdict::Pass));
    }
}
