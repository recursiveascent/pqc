//! Local host inspection: OpenSSH key files, authorized_keys, known_hosts,
//! `sshd -T` and `ssh -G` output, X.509 certificates and trust stores, age
//! identities, and WireGuard/Tailscale tunnels. Never prompts for
//! passphrases or decrypts; private sections are not parsed.

use super::read_string;
use crate::evidence::{Binding, Check, Evidence, Facts, Outcome, Reason, Role, Axis, context};
use crate::policy::Policy;
use crate::scope::{LIMITS, LocalSpec};
use crate::{H, sha256_hex};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use std::collections::BTreeSet;
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

struct Ctx<'a> {
    target: &'a str,
    policy: &'a Policy,
    roots: Vec<PathBuf>,
    ev: &'a mut Evidence,
}

pub(crate) fn collect(target: &str, spec: &LocalSpec, policy: &Policy, ev: &mut Evidence) {
    let mut c = Ctx { target, policy, roots: vec![], ev };
    let mut walks = vec![];
    for (p, trust) in spec.roots.iter().map(|p| (p, false)).chain(spec.trust_stores.iter().map(|p| (p, true))) {
        let ctx = context("root", &[&p.to_string_lossy()]);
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
    for p in &spec.wireguard {
        wireguard(&mut c, p);
    }
    for w in &spec.web {
        super::webconf::collect(target, w.server, &w.config, policy, c.ev);
    }
    if spec.tailscale || spec.tailscale_version.is_some() {
        let ctx = context("tailscale", &[]);
        if let Some(version) = &spec.tailscale_version {
            c.ev.observe(target, &ctx, "tailscale", Role::Software, Facts::Software {
                product: "TAILSCALE".into(),
                version: version.clone(),
                provenance: "tailscale-status".into(),
            });
        }
        let raw = if spec.tailscale_version.as_deref().is_some_and(tailscale_supports_pqc) {
            "tailscale-mlkem768x25519"
        } else {
            "wireguard"
        };
        let alg = c.policy.recognize("vpn-kex", raw);
        c.ev.observe(target, &ctx, "tailscale", Role::ManagedVpnKex, Facts::Offer {
            row: "tailscale".into(),
            axis: Axis::Kex,
            offered: vec![],
            selected: Some(alg),
            outcome: Outcome::Configured,
        });
        c.ev.cover(target, &ctx, "tailscale", Check::Scope, true, true, Reason::Ok);
    }
    let empty = spec.roots.is_empty()
        && spec.trust_stores.is_empty()
        && spec.authorized_keys.is_empty()
        && spec.sshd_t.is_none()
        && spec.ssh_g.is_none()
        && spec.wireguard.is_empty()
        && spec.web.is_empty()
        && !spec.tailscale
        && spec.tailscale_version.is_none();
    if empty {
        let ctx = context("local-scope", &[target]);
        c.ev.cover(target, &ctx, target, Check::Scope, true, false, Reason::NothingToExamine);
    }
}

/// Tailscale 1.106.3 (2026-12-02) is the first stable release with
/// ML-KEM-768 (Noise IKhfs) WireGuard handshakes; 1.106.0-1.106.2 were RCs.
fn tailscale_supports_pqc(version: &[u32]) -> bool {
    let major = version.first().copied().unwrap_or(0);
    let minor = version.get(1).copied().unwrap_or(0);
    let patch = version.get(2).copied().unwrap_or(0);
    (major, minor, patch) >= (1, 106, 3)
}

/// Read a regular file of bounded size as text.
fn read_bounded(path: &Path) -> std::io::Result<String> {
    let m = fs::metadata(path)?;
    if !m.is_file() {
        return Err(std::io::Error::new(ErrorKind::InvalidInput, "not a regular file"));
    }
    if m.len() > LIMITS.max_file_bytes {
        return Err(std::io::Error::new(ErrorKind::FileTooLarge, "too large"));
    }
    fs::read_to_string(path)
}

fn explicit_authorized_keys(c: &mut Ctx, path: &Path) {
    let loc = path.to_string_lossy().into_owned();
    let ctx = context("file", &[&loc]);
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
        let Ok(meta) = fs::symlink_metadata(&path) else { continue };
        let real = if meta.file_type().is_symlink() {
            match fs::canonicalize(&path) {
                Ok(r) if c.roots.iter().any(|root| r.starts_with(root)) => r,
                _ => {
                    let ctx = context("file", &[&path.to_string_lossy()]);
                    c.ev.cover(c.target, &ctx, &path.to_string_lossy(), Check::Scope, false, false, Reason::ScopeDenied);
                    continue;
                }
            }
        } else {
            path.clone()
        };
        let Ok(meta) = fs::metadata(&real) else { continue };
        if meta.is_dir() {
            if depth >= LIMITS.max_depth || meta.file_type().is_symlink() {
                continue;
            }
            let ctx = context("file", &[&path.to_string_lossy()]);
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
                let ctx = context("root", &[&root.to_string_lossy()]);
                c.ev.cover(c.target, &ctx, &root.to_string_lossy(), Check::RootRead, true, false, Reason::BudgetExhausted);
                return;
            }
            file(c, &path, meta.len(), trust_set);
        }
    }
}

const AUTHORIZED: &[&str] = &["authorized_keys", "authorized_keys2"];
const KNOWN_HOSTS: &[&str] = &["known_hosts", "known_hosts2", "ssh_known_hosts"];

fn file(c: &mut Ctx, path: &Path, len: u64, trust_set: Option<&H>) {
    let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    let loc = path.to_string_lossy().into_owned();
    let ctx = context("file", &[&loc]);
    let acceptance = trust_set.is_some() || AUTHORIZED.contains(&name.as_str()) || KNOWN_HOSTS.contains(&name.as_str());
    if len > LIMITS.max_file_bytes {
        if acceptance {
            c.ev.cover(c.target, &ctx, &loc, Check::FileRead, true, false, Reason::TooLarge);
        }
        return;
    }
    let mut bytes = match fs::read(path) {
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
    let recognized = if let Some(set) = trust_set {
        certificates(c, &ctx, &loc, &bytes, Role::X509Anchor, Binding::Accepted, Some(set))
    } else if AUTHORIZED.contains(&name.as_str()) {
        authorized_keys(c, &ctx, &loc, &text)
    } else if KNOWN_HOSTS.contains(&name.as_str()) {
        known_hosts(c, &ctx, &loc, &text)
    } else if text.contains("AGE-SECRET-KEY-") {
        age_identities(c, &ctx, &loc, &text)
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
    Some(KeyInfo { algorithm: policy.recognize("ssh-key", t), bits, fingerprint: sha256_hex(blob) })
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
    c.ev.observe(
        c.target,
        ctx,
        loc,
        role,
        Facts::Key { algorithm: k.algorithm, bits: k.bits, fingerprint: k.fingerprint, binding, set },
    );
}

fn content_lines(text: &str) -> impl Iterator<Item = (usize, &str)> {
    text.lines()
        .enumerate()
        .map(|(i, l)| (i + 1, l.trim()))
        .filter(|(_, l)| !l.is_empty() && !l.starts_with('#'))
}

fn authorized_keys(c: &mut Ctx, ctx: &H, loc: &str, text: &str) -> bool {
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

fn public_key_file(c: &mut Ctx, ctx: &H, loc: &str, text: &str, role: Role) -> bool {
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
            for k in keys {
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
    Some(KeyInfo { algorithm, bits, fingerprint: sha256_hex(spki.raw) })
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

/// Effective server configuration captured with `sshd -T`.
fn sshd_t(c: &mut Ctx, path: &Path) {
    let loc = path.to_string_lossy().into_owned();
    let ctx = context("sshd-t", &[&loc]);
    let text = match read_bounded(path) {
        Ok(t) => t,
        Err(e) => {
            c.ev.cover(c.target, &ctx, &loc, Check::FileRead, true, false, io_reason(&e));
            return;
        }
    };
    let complete = text.lines().any(|l| l.starts_with("kexalgorithms "));
    c.ev.cover(c.target, &ctx, &loc, Check::FileRead, true, complete, if complete { Reason::Ok } else { Reason::ParseError });
    let mut host_algs: Option<BTreeSet<String>> = None;
    let mut host_keys = vec![];
    for line in text.lines() {
        let Some((k, v)) = line.trim().split_once(' ') else { continue };
        let list = || v.trim().split(',').filter(|s| !s.is_empty());
        match k {
            "kexalgorithms" => {
                for a in list() {
                    offer(c, &ctx, &loc, Role::SshKex, Axis::Kex, c.policy.recognize("ssh-kex", a));
                }
            }
            "pubkeyacceptedalgorithms" | "pubkeyacceptedkeytypes" => {
                for a in list() {
                    offer(c, &ctx, &loc, Role::SshUserAuth, Axis::SignatureAlgorithm, c.policy.recognize("ssh-sig", a));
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
                c.ev.cover(c.target, &ctx, "sshd AuthorizedKeysCommand", Check::FileRead, true, false, Reason::DynamicSource)
            }
            _ => {}
        }
    }
    for key in host_keys {
        let pubpath = PathBuf::from(format!("{}.pub", key.display()));
        let ploc = pubpath.to_string_lossy().into_owned();
        let pctx = context("file", &[&ploc]);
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
        key_obs(c, &ctx, &ploc, Role::SshHostKey, k, binding, Some(ctx.clone()));
    }
}

/// CA keys sshd accepts as signers of user certificates.
fn user_ca(c: &mut Ctx, path: &Path) {
    let loc = path.to_string_lossy().into_owned();
    let ctx = context("file", &[&loc]);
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

/// Effective SSH client configuration captured with `ssh -G`. The order of
/// `kexalgorithms` is the client's preference.
fn ssh_g(c: &mut Ctx, path: &Path) {
    let loc = path.to_string_lossy().into_owned();
    let ctx = context("ssh-G", &[&loc]);
    let text = match read_bounded(path) {
        Ok(t) => t,
        Err(e) => {
            c.ev.cover(c.target, &ctx, &loc, Check::FileRead, true, false, io_reason(&e));
            return;
        }
    };
    let Some(list) = text.lines().find_map(|l| l.strip_prefix("kexalgorithms ")) else {
        c.ev.cover(c.target, &ctx, &loc, Check::FileRead, true, false, Reason::ParseError);
        return;
    };
    c.ev.cover(c.target, &ctx, &loc, Check::FileRead, true, true, Reason::Ok);
    let offered = list.trim().split(',').filter(|a| !a.is_empty()).map(|a| c.policy.recognize("ssh-kex", a)).collect();
    c.ev.observe(c.target, &ctx, &loc, Role::SshClientKex, Facts::Offer {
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
        let kind = if line.starts_with("AGE-PLUGIN-") {
            "plugin"
        } else if line.starts_with("AGE-SECRET-KEY-PQ-1")
            || public.is_some_and(|p| p.starts_with("age1pq1") || p.starts_with("age1tagpq1"))
        {
            "mlkem768x25519"
        } else if line.starts_with("AGE-SECRET-KEY-1") {
            "x25519"
        } else {
            "unrecognized"
        };
        let fingerprint = match public.take() {
            Some(p) => sha256_hex(p.as_bytes()),
            None => crate::hash("pqc/age-identity/v1", &(loc, i + 1)),
        };
        let k = KeyInfo { algorithm: c.policy.recognize("age", kind), bits: None, fingerprint };
        key_obs(c, ctx, &lloc, Role::FileEncryptionKey, k, Binding::Accepted, None);
    }
    true
}

/// wg-quick configuration: each `[Peer]` is a separate tunnel whose
/// handshake is X25519 unless a `PresharedKey` is mixed in.
fn wireguard(c: &mut Ctx, path: &Path) {
    let loc = path.to_string_lossy().into_owned();
    let fctx = context("file", &[&loc]);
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
        let ctx = context("wireguard-peer", &[&lloc]);
        let alg = c.policy.recognize("vpn-kex", if psk { "wireguard-psk" } else { "wireguard" });
        c.ev.observe(c.target, &ctx, &lloc, Role::VpnKex, Facts::Offer {
            row: "wireguard".into(),
            axis: Axis::Kex,
            offered: vec![],
            selected: Some(alg),
            outcome: Outcome::Configured,
        });
    }
}

fn offer(c: &mut Ctx, ctx: &H, loc: &str, role: Role, axis: Axis, alg: String) {
    c.ev.observe(
        c.target,
        ctx,
        loc,
        role,
        Facts::Offer { row: "sshd-T".into(), axis, offered: vec![], selected: Some(alg), outcome: Outcome::Configured },
    );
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
}
