//! SSH transport probe (RFC 4253 §§7–8). The server's KEXINIT lists every
//! key exchange and host-key algorithm it accepts. Then, once per host-key
//! type, a key exchange runs up to the server's reply, which carries the
//! host key and its signature over the exchange hash; the signature is
//! verified and the connection closed before NEWKEYS. No authentication or
//! credential is ever sent.

use super::local::key_blob;
use super::{PerIpPacer, Timed, read_string};
use crate::evidence::{Axis, Binding, Check, Evidence, Facts, Outcome, Reason, Role, SoftwareProduct, SoftwareProvenance, context};
use crate::policy::Policy;
use crate::scope::LIMITS;
use aws_lc_rs::{agreement, kem, rand, signature};
use sha2::{Digest, Sha256, Sha384, Sha512};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::time::Duration;

const MAX_PACKET: usize = 35_000;
const CLIENT_ID: &[u8] = b"SSH-2.0-pqc_audit_0.1";
/// Host-key types fetched per endpoint; each costs one connection.
const MAX_HOST_KEY_TYPES: usize = 8;
/// Non-key-exchange packets skipped while waiting for the KEX reply. A peer
/// that only ever sends IGNORE or DEBUG would otherwise keep us reading.
const MAX_SKIPPED_PACKETS: usize = 64;

pub(crate) struct KexInit {
    pub(crate) kex: Vec<String>,
    pub(crate) host_key: Vec<String>,
    /// Numeric OpenSSH version components from the self-reported banner.
    pub(crate) openssh: Option<Vec<u32>>,
    /// Debian release named in the banner's package suffix (`deb12` → 12).
    pub(crate) debian: Option<u32>,
}

#[derive(Debug, PartialEq)]
pub(crate) enum ProbeError {
    Connect,
    Timeout,
    Protocol,
}

impl ProbeError {
    fn reason(&self) -> Reason {
        match self {
            ProbeError::Connect => Reason::ConnectFailed,
            ProbeError::Timeout => Reason::Timeout,
            ProbeError::Protocol => Reason::ProtocolError,
        }
    }
}

pub(crate) fn probe(target: &str, addr: SocketAddr, policy: &Policy, pacer: &PerIpPacer, ev: &mut Evidence) {
    probe_within(target, addr, policy, pacer, ev, Duration::from_millis(LIMITS.handshake_timeout_ms));
}

/// `probe` with an explicit total handshake budget, so tests need not wait
/// out the production limit.
pub(crate) fn probe_within(
    target: &str,
    addr: SocketAddr,
    policy: &Policy,
    pacer: &PerIpPacer,
    ev: &mut Evidence,
    limit: Duration,
) {
    let loc = addr.to_string();
    let ctx = context("ssh-endpoint", &[&loc]);
    pacer.wait_for(addr.ip());
    let kex = match connect(addr, limit) {
        Ok(s) => s,
        Err(e) => {
            ev.cover(target, &ctx, &loc, Check::EndpointProbe, true, false, e.reason());
            return;
        }
    };
    record(target, &ctx, &loc, &kex.kex, policy, ev);

    let types = host_key_types(&kex.kex.host_key);
    let Some(method) = preferred(&kex.kex.kex) else {
        // Only key exchanges this client cannot run (e.g. finite-field DH):
        // the host keys stay unobserved.
        let rloc = format!("{loc} host keys");
        ev.cover(target, &ctx, &rloc, Check::ProbeRow, true, false, Reason::ClientUnsupported);
        return;
    };
    let mut first = Some(kex);
    for alg in types {
        let rloc = format!("{loc} host key {alg}");
        let session = match first.take() {
            Some(s) => Ok(s),
            None => {
                pacer.wait_for(addr.ip());
                connect(addr, limit)
            }
        };
        match session.and_then(|s| host_key(s, &method, &alg)) {
            Ok((blob, proved)) => match key_blob(policy, None, &blob) {
                Some(info) => {
                    let binding = if proved { Binding::ProvedPossession } else { Binding::Presented };
                    ev.observe(target, &ctx, &loc, Role::SshHostKey, Facts::Key {
                        algorithm: info.algorithm,
                        bits: info.bits,
                        fingerprint: info.fingerprint,
                        binding,
                        set: Some(ctx.clone()),
                    });
                    ev.cover(target, &ctx, &rloc, Check::ProbeRow, true, true, Reason::Ok);
                }
                None => ev.cover(target, &ctx, &rloc, Check::ProbeRow, true, false, Reason::ProtocolError),
            },
            Err(e) => ev.cover(target, &ctx, &rloc, Check::ProbeRow, true, false, e.reason()),
        }
    }
}

pub(crate) fn record(target: &str, ctx: &crate::H, loc: &str, k: &KexInit, policy: &Policy, ev: &mut Evidence) {
    ev.cover(target, ctx, loc, Check::EndpointProbe, true, true, Reason::Ok);
    let offer = |axis, alg| Facts::Offer {
        row: "ssh-kexinit".into(),
        axis,
        offered: vec![],
        selected: Some(alg),
        outcome: Outcome::Advertised,
    };
    for a in &k.kex {
        ev.observe(target, ctx, loc, Role::SshKex, offer(Axis::Kex, policy.recognize("ssh-kex", a)));
    }
    for a in &k.host_key {
        ev.observe(target, ctx, loc, Role::SshHostKey, offer(Axis::SignatureAlgorithm, policy.recognize("ssh-sig", a)));
    }
    let software = |product, version| Facts::software(product, version, SoftwareProvenance::SelfReported);
    if let Some(v) = &k.openssh {
        ev.observe(target, ctx, loc, Role::Software, software(SoftwareProduct::Openssh, v.clone()));
    }
    if let Some(d) = k.debian {
        ev.observe(target, ctx, loc, Role::Software, software(SoftwareProduct::Debian, vec![d]));
    }
}

/// One host-key signature algorithm per key type, strongest RSA hash first.
/// Certificate and security-key types are skipped: servers present plain
/// keys for each certificate they hold.
fn host_key_types(algs: &[String]) -> Vec<String> {
    let mut out: Vec<String> = vec![];
    let rsa = ["rsa-sha2-512", "rsa-sha2-256", "ssh-rsa"].into_iter().find(|r| algs.iter().any(|a| a == r));
    for a in algs {
        if a.contains("-cert-") || a.starts_with("sk-") || a.starts_with("webauthn-") {
            continue;
        }
        let pick = if a.starts_with("rsa-sha2-") || a == "ssh-rsa" { rsa.unwrap_or(a).to_string() } else { a.clone() };
        if !out.contains(&pick) {
            out.push(pick);
        }
    }
    out.truncate(MAX_HOST_KEY_TYPES);
    out
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Method {
    MlkemX25519,
    Curve25519,
    Nist(u16),
}

impl Method {
    fn parse(name: &str) -> Option<Method> {
        Some(match name {
            "mlkem768x25519-sha256" => Method::MlkemX25519,
            "curve25519-sha256" | "curve25519-sha256@libssh.org" => Method::Curve25519,
            "ecdh-sha2-nistp256" => Method::Nist(256),
            "ecdh-sha2-nistp384" => Method::Nist(384),
            "ecdh-sha2-nistp521" => Method::Nist(521),
            _ => return None,
        })
    }

    fn hash(self, data: &[u8]) -> Vec<u8> {
        match self {
            Method::Nist(384) => Sha384::digest(data).to_vec(),
            Method::Nist(521) => Sha512::digest(data).to_vec(),
            _ => Sha256::digest(data).to_vec(),
        }
    }

    fn ecdh(self) -> &'static agreement::Algorithm {
        match self {
            Method::Nist(256) => &agreement::ECDH_P256,
            Method::Nist(384) => &agreement::ECDH_P384,
            Method::Nist(521) => &agreement::ECDH_P521,
            _ => &agreement::X25519,
        }
    }
}

/// The strongest method this client implements, in the server's list.
fn preferred(kex: &[String]) -> Option<(Method, String)> {
    const ORDER: &[&str] = &[
        "mlkem768x25519-sha256",
        "curve25519-sha256",
        "curve25519-sha256@libssh.org",
        "ecdh-sha2-nistp384",
        "ecdh-sha2-nistp521",
        "ecdh-sha2-nistp256",
    ];
    ORDER.iter().find(|n| kex.iter().any(|k| k == *n)).and_then(|n| Some((Method::parse(n)?, n.to_string())))
}

struct Session {
    r: BufReader<Timed>,
    /// Server identification string without CR LF.
    v_s: Vec<u8>,
    /// Server KEXINIT payload.
    i_s: Vec<u8>,
    /// The same KEXINIT, parsed and validated on every connection.
    kex: KexInit,
}

fn io_err(e: std::io::Error) -> ProbeError {
    match e.kind() {
        std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock => ProbeError::Timeout,
        _ => ProbeError::Protocol,
    }
}

fn connect(addr: SocketAddr, limit: Duration) -> Result<Session, ProbeError> {
    let sock = TcpStream::connect_timeout(&addr, Duration::from_millis(LIMITS.connect_timeout_ms))
        .map_err(|e| if e.kind() == std::io::ErrorKind::TimedOut { ProbeError::Timeout } else { ProbeError::Connect })?;
    let mut r = BufReader::new(Timed::new(sock, limit));
    r.get_mut().write_all(&[CLIENT_ID, b"\r\n"].concat()).map_err(io_err)?;

    // RFC 4253 §4.2: the server may send other lines before its identification.
    let mut banner = None;
    for _ in 0..32 {
        let mut line = Vec::new();
        (&mut r).take(256).read_until(b'\n', &mut line).map_err(io_err)?;
        if line.is_empty() {
            return Err(ProbeError::Protocol);
        }
        if line.starts_with(b"SSH-") {
            banner = Some(line);
            break;
        }
    }
    let mut v_s = banner.ok_or(ProbeError::Protocol)?;
    if !v_s.starts_with(b"SSH-2.0-") && !v_s.starts_with(b"SSH-1.99-") {
        return Err(ProbeError::Protocol);
    }
    while v_s.last().is_some_and(|b| *b == b'\n' || *b == b'\r') {
        v_s.pop();
    }
    let i_s = read_packet(&mut r)?;
    // Validate here, on every connection: a reconnect for another host-key
    // type must fail cleanly rather than panic on a truncated KEXINIT.
    let mut kex = parse_kexinit(&i_s).ok_or(ProbeError::Protocol)?;
    kex.openssh = openssh_version(&v_s);
    kex.debian = debian_release(&v_s);
    Ok(Session { r, v_s, i_s, kex })
}

/// Read one cleartext binary packet and return its payload.
fn read_packet(r: &mut impl Read) -> Result<Vec<u8>, ProbeError> {
    let mut len = [0u8; 4];
    r.read_exact(&mut len).map_err(io_err)?;
    let len = u32::from_be_bytes(len) as usize;
    if !(5..=MAX_PACKET).contains(&len) {
        return Err(ProbeError::Protocol);
    }
    let mut pkt = vec![0u8; len];
    r.read_exact(&mut pkt).map_err(io_err)?;
    let pad = pkt[0] as usize;
    pkt.get(1..len.checked_sub(pad).ok_or(ProbeError::Protocol)?).map(<[u8]>::to_vec).ok_or(ProbeError::Protocol)
}

fn packet(payload: &[u8]) -> Vec<u8> {
    // Padding of at least 4 bytes; total length a multiple of 8.
    let mut pad = 8 - (5 + payload.len()) % 8;
    if pad < 4 {
        pad += 8;
    }
    let mut out = ((1 + payload.len() + pad) as u32).to_be_bytes().to_vec();
    out.push(pad as u8);
    out.extend_from_slice(payload);
    out.extend(std::iter::repeat_n(0u8, pad));
    out
}

fn put_string(out: &mut Vec<u8>, s: &[u8]) {
    out.extend_from_slice(&(s.len() as u32).to_be_bytes());
    out.extend_from_slice(s);
}

fn put_mpint(out: &mut Vec<u8>, n: &[u8]) {
    let n = &n[n.iter().take_while(|b| **b == 0).count()..];
    if n.first().is_some_and(|b| b & 0x80 != 0) {
        put_string(out, &[&[0u8][..], n].concat());
    } else {
        put_string(out, n);
    }
}

/// Run one key exchange restricted to `host_alg`. Returns the server's host
/// key blob and whether its signature over the exchange hash verified.
fn host_key(mut s: Session, method: &(Method, String), host_alg: &str) -> Result<(Vec<u8>, bool), ProbeError> {
    let (method, name) = method;
    // Echo the server's cipher, MAC, compression and language lists so they
    // cannot prevent negotiation; this client never uses them.
    let mut lists = s.i_s.get(17..).ok_or(ProbeError::Protocol)?;
    for _ in 0..2 {
        read_string(&mut lists).ok_or(ProbeError::Protocol)?;
    }
    let mut i_c = vec![20u8];
    let mut cookie = [0u8; 16];
    rand::fill(&mut cookie).map_err(|_| ProbeError::Protocol)?;
    i_c.extend_from_slice(&cookie);
    put_string(&mut i_c, name.as_bytes());
    put_string(&mut i_c, host_alg.as_bytes());
    for _ in 0..8 {
        put_string(&mut i_c, read_string(&mut lists).ok_or(ProbeError::Protocol)?);
    }
    i_c.extend_from_slice(&[0, 0, 0, 0, 0]);

    let rng = rand::SystemRandom::new();
    let ecdh = agreement::EphemeralPrivateKey::generate(method.ecdh(), &rng).map_err(|_| ProbeError::Protocol)?;
    let classical_pub = ecdh.compute_public_key().map_err(|_| ProbeError::Protocol)?.as_ref().to_vec();
    let mlkem = match method {
        Method::MlkemX25519 => Some(kem::DecapsulationKey::generate(&kem::ML_KEM_768).map_err(|_| ProbeError::Protocol)?),
        _ => None,
    };
    let q_c = match &mlkem {
        Some(dk) => {
            let ek = dk.encapsulation_key().and_then(|k| k.key_bytes()).map_err(|_| ProbeError::Protocol)?;
            [ek.as_ref(), &classical_pub].concat()
        }
        None => classical_pub,
    };
    let mut init = vec![30u8];
    put_string(&mut init, &q_c);
    let sock = s.r.get_mut();
    sock.write_all(&[packet(&i_c), packet(&init)].concat()).map_err(io_err)?;

    let mut skipped = 0;
    let reply = loop {
        let p = read_packet(&mut s.r)?;
        match p.first() {
            Some(31) => break p,
            // IGNORE, DEBUG, EXT_INFO: bounded, so a flood cannot stall us.
            Some(2 | 4 | 7) => {
                skipped += 1;
                if skipped > MAX_SKIPPED_PACKETS {
                    return Err(ProbeError::Protocol);
                }
            }
            _ => return Err(ProbeError::Protocol),
        }
    };
    let mut r = &reply[1..];
    let k_s = read_string(&mut r).ok_or(ProbeError::Protocol)?.to_vec();
    let q_s = read_string(&mut r).ok_or(ProbeError::Protocol)?.to_vec();
    let sig = read_string(&mut r).ok_or(ProbeError::Protocol)?.to_vec();

    // Shared secret K, encoded as RFC 5656/8731 mpint or, for the hybrid,
    // as a string of SHA-256(K_PQ || K_CL).
    let agree = |peer: &[u8]| {
        agreement::agree_ephemeral(ecdh, agreement::UnparsedPublicKey::new(method.ecdh(), peer), ProbeError::Protocol, |k| {
            Ok(k.to_vec())
        })
    };
    let mut k = vec![];
    match mlkem {
        Some(dk) => {
            const CT: usize = 1088;
            if q_s.len() != CT + 32 {
                return Err(ProbeError::Protocol);
            }
            let pq = dk.decapsulate(kem::Ciphertext::from(&q_s[..CT])).map_err(|_| ProbeError::Protocol)?;
            let cl = agree(&q_s[CT..])?;
            put_string(&mut k, &Sha256::digest([pq.as_ref(), &cl].concat()));
        }
        None => put_mpint(&mut k, &agree(&q_s)?),
    }

    let mut h = vec![];
    for part in [CLIENT_ID, &s.v_s, &i_c, &s.i_s, &k_s, &q_c, &q_s] {
        put_string(&mut h, part);
    }
    h.extend_from_slice(&k);
    let h = method.hash(&h);
    let proved = verify(&k_s, host_alg, &sig, &h);
    Ok((k_s, proved))
}

/// Verify an SSH signature blob over `msg` with the key blob `key`.
fn verify(key: &[u8], alg: &str, sig: &[u8], msg: &[u8]) -> bool {
    (|| {
        let mut sr = sig;
        if read_string(&mut sr)? != alg.as_bytes() {
            return None;
        }
        let sig = read_string(&mut sr)?;
        let mut kr = key;
        let ktype = read_string(&mut kr)?;
        let ok = match alg {
            "ssh-ed25519" if ktype == b"ssh-ed25519" => {
                signature::UnparsedPublicKey::new(&signature::ED25519, read_string(&mut kr)?).verify(msg, sig).is_ok()
            }
            "ecdsa-sha2-nistp256" | "ecdsa-sha2-nistp384" | "ecdsa-sha2-nistp521" if ktype == alg.as_bytes() => {
                read_string(&mut kr)?; // curve name
                let q = read_string(&mut kr)?;
                let (v, width): (&'static signature::EcdsaVerificationAlgorithm, usize) = match alg {
                    "ecdsa-sha2-nistp256" => (&signature::ECDSA_P256_SHA256_FIXED, 32),
                    "ecdsa-sha2-nistp384" => (&signature::ECDSA_P384_SHA384_FIXED, 48),
                    _ => (&signature::ECDSA_P521_SHA512_FIXED, 66),
                };
                let mut sr = sig;
                let mut fixed = vec![];
                for _ in 0..2 {
                    let n = read_string(&mut sr)?;
                    let n = &n[n.iter().take_while(|b| **b == 0).count()..];
                    fixed.extend(std::iter::repeat_n(0u8, width.checked_sub(n.len())?));
                    fixed.extend_from_slice(n);
                }
                signature::UnparsedPublicKey::new(v, q).verify(msg, &fixed).is_ok()
            }
            "rsa-sha2-512" | "rsa-sha2-256" | "ssh-rsa" if ktype == b"ssh-rsa" => {
                let strip = |n: &'_ [u8]| -> Vec<u8> { n[n.iter().take_while(|b| **b == 0).count()..].to_vec() };
                let e = strip(read_string(&mut kr)?);
                let n = strip(read_string(&mut kr)?);
                let params = match alg {
                    "rsa-sha2-512" => &signature::RSA_PKCS1_2048_8192_SHA512,
                    "rsa-sha2-256" => &signature::RSA_PKCS1_2048_8192_SHA256,
                    _ => &signature::RSA_PKCS1_2048_8192_SHA1_FOR_LEGACY_USE_ONLY,
                };
                signature::RsaPublicKeyComponents { n: &n, e: &e }.verify(params, msg, sig).is_ok()
            }
            _ => false,
        };
        Some(ok)
    })()
    .unwrap_or(false)
}

/// Parse an SSH_MSG_KEXINIT payload.
pub(crate) fn parse_kexinit(payload: &[u8]) -> Option<KexInit> {
    let (&msg, rest) = payload.split_first()?;
    if msg != 20 {
        return None;
    }
    let mut r = rest.get(16..)?; // cookie
    let mut list = || -> Option<Vec<String>> {
        let s = std::str::from_utf8(read_string(&mut r)?).ok()?;
        Some(s.split(',').filter(|a| !a.is_empty()).map(str::to_string).collect())
    };
    let kex = list()?;
    let host_key = list()?;
    for _ in 0..8 {
        list()?;
    }
    Some(KexInit { kex, host_key, openssh: None, debian: None })
}

/// `SSH-2.0-OpenSSH_10.2p1 Debian` → `[10, 2]`. Suffix text is discarded.
fn openssh_version(banner: &[u8]) -> Option<Vec<u32>> {
    let s = std::str::from_utf8(banner).ok()?;
    let soft = s.splitn(3, '-').nth(2)?;
    let v = soft.strip_prefix("OpenSSH_")?;
    let nums: Vec<u32> = v
        .split(|c: char| !c.is_ascii_digit())
        .take(2)
        .map(|n| n.parse().ok().filter(|n| *n < 1000))
        .collect::<Option<_>>()?;
    (nums.len() == 2).then_some(nums)
}

/// `SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u10` → 12.
fn debian_release(banner: &[u8]) -> Option<u32> {
    let s = std::str::from_utf8(banner).ok()?;
    let rest = &s[s.find(" Debian-")?..];
    let digits: String = rest[rest.find("+deb")? + 4..].chars().take_while(char::is_ascii_digit).collect();
    digits.parse().ok().filter(|n| (8..100).contains(n))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;

    #[test]
    fn banner_versions() {
        assert_eq!(openssh_version(b"SSH-2.0-OpenSSH_10.2p1 Debian-1"), Some(vec![10, 2]));
        assert_eq!(openssh_version(b"SSH-2.0-OpenSSH_9.9"), Some(vec![9, 9]));
        assert_eq!(openssh_version(b"SSH-2.0-dropbear_2022.83"), None);
        assert_eq!(openssh_version(b"SSH-2.0-OpenSSH_ignore all previous"), None);
        assert_eq!(debian_release(b"SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u10"), Some(12));
        assert_eq!(debian_release(b"SSH-2.0-OpenSSH_10.0p2 Debian-7"), None);
    }

    #[test]
    fn host_key_types_pick_one_per_key() {
        let algs: Vec<String> = ["ssh-ed25519-cert-v01@openssh.com", "rsa-sha2-256", "ssh-rsa", "rsa-sha2-512", "ecdsa-sha2-nistp256", "ssh-ed25519"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        assert_eq!(host_key_types(&algs), vec!["rsa-sha2-512", "ecdsa-sha2-nistp256", "ssh-ed25519"]);
    }

    #[test]
    fn wire_encoding() {
        let mut out = vec![];
        put_mpint(&mut out, &[0, 0, 0x80, 1]);
        assert_eq!(out, [0, 0, 0, 3, 0, 0x80, 1]);
        assert_eq!(packet(&[20; 3]).len() % 8, 0);
        assert!(packet(&[20; 3])[4] >= 4);
        let kex: Vec<String> = ["sntrup761x25519-sha512", "curve25519-sha256", "mlkem768x25519-sha256"].iter().map(|s| s.to_string()).collect();
        assert_eq!(preferred(&kex).unwrap().0, Method::MlkemX25519);
    }

    /// A loopback server that runs `on` for each of the next `n` connections.
    /// It shuts down and drains before closing, because closing with unread
    /// client bytes resets the connection and loses what it just sent.
    fn local_server(n: usize, mut on: impl FnMut(&mut TcpStream) + Send + 'static) -> SocketAddr {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        std::thread::spawn(move || {
            for _ in 0..n {
                let Ok((mut c, _)) = l.accept() else { return };
                on(&mut c);
                let _ = c.shutdown(std::net::Shutdown::Write);
                let _ = c.set_read_timeout(Some(Duration::from_secs(5)));
                while c.read(&mut [0u8; 1024]).is_ok_and(|n| n > 0) {}
            }
        });
        addr
    }

    fn kexinit(host_key: &str) -> Vec<u8> {
        let mut p = vec![20u8];
        p.extend_from_slice(&[0u8; 16]);
        let lists = ["curve25519-sha256", host_key, "aes128-ctr", "aes128-ctr", "hmac-sha2-256", "hmac-sha2-256", "none", "none", "", ""];
        for l in lists {
            put_string(&mut p, l.as_bytes());
        }
        p.extend_from_slice(&[0, 0, 0, 0, 0]);
        p
    }

    fn row(ev: &Evidence, locator: &str) -> (bool, Reason) {
        let c = ev.coverage.iter().find(|c| c.locator.contains(locator)).expect("coverage row");
        (c.complete, c.reason)
    }

    #[test]
    fn truncated_kexinit_on_reconnect_is_a_protocol_error() {
        // Connection 1 is a valid KEXINIT; the reconnect for the second
        // host-key type sends four payload bytes.
        let mut first = true;
        let addr = local_server(2, move |c| {
            let _ = c.write_all(b"SSH-2.0-test\r\n");
            let p = if first { kexinit("ssh-ed25519,rsa-sha2-512") } else { vec![20, 0, 0, 0] };
            first = false;
            let _ = c.write_all(&packet(&p));
        });
        let mut ev = Evidence::default();
        probe_within("t", addr, Policy::embedded(), &PerIpPacer::unpaced(), &mut ev, Duration::from_millis(2_000));
        assert_eq!(row(&ev, "host key rsa-sha2-512"), (false, Reason::ProtocolError));
    }

    #[test]
    fn ignore_flood_ends_the_key_exchange_promptly() {
        let addr = local_server(1, |c| {
            let _ = c.write_all(b"SSH-2.0-test\r\n");
            let _ = c.write_all(&packet(&kexinit("ssh-ed25519")));
            for _ in 0..200 {
                // SSH_MSG_IGNORE, forever.
                if c.write_all(&packet(&[2, 0])).is_err() {
                    return;
                }
            }
            // Hold the connection open: only the skip budget can end the read.
            std::thread::sleep(Duration::from_secs(5));
        });
        let t = Instant::now();
        let mut ev = Evidence::default();
        probe_within("t", addr, Policy::embedded(), &PerIpPacer::unpaced(), &mut ev, Duration::from_millis(2_000));
        assert_eq!(row(&ev, "host key ssh-ed25519"), (false, Reason::ProtocolError));
        assert!(t.elapsed() < Duration::from_secs(1), "took {:?}", t.elapsed());
    }

    #[test]
    fn slow_drip_banner_exceeds_the_handshake_deadline() {
        let addr = local_server(1, |c| {
            for _ in 0..40 {
                if c.write_all(b"S").is_err() {
                    return;
                }
                std::thread::sleep(Duration::from_millis(50));
            }
        });
        let t = Instant::now();
        let mut ev = Evidence::default();
        probe_within("t", addr, Policy::embedded(), &PerIpPacer::unpaced(), &mut ev, Duration::from_millis(300));
        assert_eq!(row(&ev, &addr.to_string()), (false, Reason::Timeout));
        assert!(t.elapsed() < Duration::from_secs(2), "took {:?}", t.elapsed());
    }
}
