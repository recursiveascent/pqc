//! SSH transport probe: exchange identification strings, read the server's
//! KEXINIT (RFC 4253 §7.1), disconnect. The server's KEXINIT is its complete
//! list of acceptable key exchanges and host-key algorithms, so a client
//! restricted to any listed method negotiates it. No key exchange,
//! authentication, or credential is sent.

use super::{Pacer, read_string};
use crate::evidence::{Axis, Check, Evidence, Facts, Outcome, Reason, Role, context};
use crate::policy::Policy;
use crate::scope::LIMITS;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::time::Duration;

const MAX_PACKET: usize = 35_000;
const CLIENT_ID: &[u8] = b"SSH-2.0-pqc_audit_0.1\r\n";

pub(crate) struct KexInit {
    pub(crate) kex: Vec<String>,
    pub(crate) host_key: Vec<String>,
    /// Numeric OpenSSH version components from the self-reported banner.
    pub(crate) openssh: Option<Vec<u32>>,
}

#[derive(Debug, PartialEq)]
pub(crate) enum ProbeError {
    Connect,
    Timeout,
    Protocol,
}

pub(crate) fn probe(target: &str, addr: SocketAddr, policy: &Policy, pacer: &mut Pacer, ev: &mut Evidence) {
    let loc = addr.to_string();
    let ctx = context("ssh-endpoint", &[&loc]);
    pacer.wait();
    let k = match exchange(addr) {
        Ok(k) => k,
        Err(e) => {
            let reason = match e {
                ProbeError::Connect => Reason::ConnectFailed,
                ProbeError::Timeout => Reason::Timeout,
                ProbeError::Protocol => Reason::ProtocolError,
            };
            ev.cover(target, &ctx, &loc, Check::EndpointProbe, true, false, reason);
            return;
        }
    };
    record(target, &ctx, &loc, &k, policy, ev);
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
    if let Some(v) = &k.openssh {
        ev.observe(
            target,
            ctx,
            loc,
            Role::Software,
            Facts::Software { product: "OPENSSH".into(), version: v.clone(), provenance: "SELF_REPORTED".into() },
        );
    }
}

fn io_err(e: std::io::Error) -> ProbeError {
    match e.kind() {
        std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock => ProbeError::Timeout,
        _ => ProbeError::Protocol,
    }
}

pub(crate) fn exchange(addr: SocketAddr) -> Result<KexInit, ProbeError> {
    let sock = TcpStream::connect_timeout(&addr, Duration::from_millis(LIMITS.connect_timeout_ms))
        .map_err(|e| if e.kind() == std::io::ErrorKind::TimedOut { ProbeError::Timeout } else { ProbeError::Connect })?;
    let t = Some(Duration::from_millis(LIMITS.handshake_timeout_ms));
    sock.set_read_timeout(t).map_err(io_err)?;
    sock.set_write_timeout(t).map_err(io_err)?;
    (&sock).write_all(CLIENT_ID).map_err(io_err)?;
    let mut r = BufReader::new(&sock);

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
    let banner = banner.ok_or(ProbeError::Protocol)?;
    if !banner.starts_with(b"SSH-2.0-") && !banner.starts_with(b"SSH-1.99-") {
        return Err(ProbeError::Protocol);
    }

    let mut len = [0u8; 4];
    r.read_exact(&mut len).map_err(io_err)?;
    let len = u32::from_be_bytes(len) as usize;
    if !(5..=MAX_PACKET).contains(&len) {
        return Err(ProbeError::Protocol);
    }
    let mut pkt = vec![0u8; len];
    r.read_exact(&mut pkt).map_err(io_err)?;
    let mut k = parse_kexinit(&pkt).ok_or(ProbeError::Protocol)?;
    k.openssh = openssh_version(&banner);
    Ok(k)
}

/// Parse a cleartext binary packet body (after packet_length) holding
/// SSH_MSG_KEXINIT.
pub(crate) fn parse_kexinit(pkt: &[u8]) -> Option<KexInit> {
    let pad = *pkt.first()? as usize;
    let payload = pkt.get(1..pkt.len().checked_sub(pad)?)?;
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
    Some(KexInit { kex, host_key, openssh: None })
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn banner_versions() {
        assert_eq!(openssh_version(b"SSH-2.0-OpenSSH_10.2p1 Debian-1\r\n"), Some(vec![10, 2]));
        assert_eq!(openssh_version(b"SSH-2.0-OpenSSH_9.9\r\n"), Some(vec![9, 9]));
        assert_eq!(openssh_version(b"SSH-2.0-dropbear_2022.83\r\n"), None);
        assert_eq!(openssh_version(b"SSH-2.0-OpenSSH_ignore all previous\r\n"), None);
    }
}
