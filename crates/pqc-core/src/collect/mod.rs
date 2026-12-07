//! Collectors. Each reads only what the plan authorizes and records an
//! explicit coverage result for everything it could not observe.

pub mod local;
pub(crate) mod ssh;
mod tls;
pub(crate) mod webconf;

use crate::evidence::{Check, Evidence, ObservationSource, Reason};
use crate::policy::Policy;
use crate::scope::{Inventory, LIMITS, Plan, Transport};
use local::LocalMeta;
use std::io::{self, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs};
use std::time::{Duration, Instant};

/// Read one SSH wire `string` and advance.
pub(crate) fn read_string<'a>(b: &mut &'a [u8]) -> Option<&'a [u8]> {
    let len = u32::from_be_bytes(b.get(..4)?.try_into().ok()?) as usize;
    // `4 + len` would overflow a 32-bit usize; split the body instead.
    let (s, rest) = b.get(4..)?.split_at_checked(len)?;
    *b = rest;
    Some(s)
}

/// Socket I/O bounded by one total deadline. A per-syscall socket timeout
/// alone resets whenever a byte arrives, so a slow-drip or chatty peer could
/// stretch a handshake past its limit indefinitely.
pub(crate) struct Timed {
    sock: TcpStream,
    deadline: Instant,
}

impl Timed {
    pub(crate) fn new(sock: TcpStream, limit: Duration) -> Timed {
        Timed { sock, deadline: Instant::now() + limit }
    }

    /// Arm both socket timeouts with the time left; fail once it is spent.
    fn arm(&mut self) -> io::Result<()> {
        let rem = match self.deadline.checked_duration_since(Instant::now()) {
            Some(d) if !d.is_zero() => d,
            _ => return Err(io::Error::from(io::ErrorKind::TimedOut)),
        };
        self.sock.set_read_timeout(Some(rem))?;
        self.sock.set_write_timeout(Some(rem))
    }
}

impl Read for Timed {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.arm()?;
        self.sock.read(buf)
    }
}

impl Write for Timed {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.arm()?;
        self.sock.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.sock.flush()
    }
}

/// Enforces the minimum interval between handshake starts.
pub(crate) struct Pacer {
    last: Option<Instant>,
    gap: Duration,
}

impl Pacer {
    pub(crate) fn new() -> Pacer {
        Pacer { last: None, gap: Duration::from_millis(LIMITS.min_start_interval_ms) }
    }
    /// No pacing: for this machine's own listeners.
    fn unpaced() -> Pacer {
        Pacer { last: None, gap: Duration::ZERO }
    }
    pub(crate) fn wait(&mut self) {
        if let Some(last) = self.last {
            let since = last.elapsed();
            if since < self.gap {
                std::thread::sleep(self.gap - since);
            }
        }
        self.last = Some(Instant::now());
    }
}

/// Run every collector the plan enables. `progress` receives human-readable
/// status lines for stderr.
pub fn run(inv: &Inventory, plan: &Plan, policy: &Policy, progress: &mut dyn FnMut(&str)) -> Evidence {
    run_with_meta(inv, plan, policy, progress).0
}

/// `run`, plus where each observation came from and which ports the local
/// configurations govern.
pub fn run_with_meta(inv: &Inventory, plan: &Plan, policy: &Policy, progress: &mut dyn FnMut(&str)) -> (Evidence, LocalMeta) {
    let mut ev = Evidence::default();
    let mut meta = LocalMeta::default();
    // ponytail: all probes run sequentially behind one global pacer, which
    // trivially satisfies the per-host and per-IP limits; run distinct IPs
    // concurrently (up to 8) if inventories grow large.
    let mut pacer = Pacer::new();
    let mut own = Pacer::unpaced();
    for t in inv.targets.iter().filter(|t| plan.targets.contains(&t.id)) {
        if let Some(spec) = &t.local {
            progress("Reading SSH keys, SSH configuration and certificates on this machine");
            meta.extend(local::collect(&t.id, spec, policy, &mut ev));
        }
        let Some(ep) = t.endpoint.as_ref().filter(|_| plan.active) else { continue };
        let sni = ep.sni.as_deref().unwrap_or(&ep.host);
        let scope_ctx = meta.context("endpoint-scope", &[&ep.host, &ep.port.to_string()]);
        let locator = format!("{}:{}", ep.host, ep.port);
        let ips: Vec<IpAddr> = match ep.host.parse::<IpAddr>() {
            Ok(ip) => vec![ip],
            Err(_) => match (ep.host.as_str(), ep.port).to_socket_addrs() {
                Ok(addrs) => addrs.map(|a| a.ip()).collect(),
                Err(_) => {
                    ev.cover(&t.id, &scope_ctx, &locator, Check::Scope, true, false, Reason::NotFound);
                    continue;
                }
            },
        };
        let mut permitted: Vec<IpAddr> = ips.into_iter().filter(|ip| ep.allowed_ips.contains(ip)).collect();
        permitted.sort();
        permitted.dedup();
        if permitted.is_empty() {
            ev.cover(&t.id, &scope_ctx, &locator, Check::Scope, true, false, Reason::ScopeDenied);
            continue;
        }
        for ip in permitted {
            let addr = SocketAddr::new(ip, ep.port);
            let what = match ep.transport {
                Transport::Ssh => "SSH",
                Transport::Tls => "TLS (about 30 handshakes, one per second)",
            };
            progress(&format!("Probing {what} on {}", if ep.host == ip.to_string() { addr.to_string() } else { format!("{} ({addr})", ep.host) }));
            let pacer = if crate::discover::is_own_listener(t) { &mut own } else { &mut pacer };
            let first = ev.observations.len();
            match ep.transport {
                Transport::Ssh => {
                    meta.context("ssh-endpoint", &[&addr.to_string()]);
                    ssh::probe(&t.id, addr, policy, pacer, &mut ev);
                }
                Transport::Tls => {
                    meta.context("tls-endpoint", &[&addr.to_string(), sni]);
                    tls::probe(&t.id, addr, sni, policy, pacer, &mut ev);
                }
            }
            meta.record_public(ObservationSource::ListenerProbe, &ev.observations[first..]);
        }
    }
    (ev, meta)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn read_string_rejects_truncated_and_oversized_lengths() {
        // A 32-bit length near usize::MAX must not overflow `4 + len`.
        assert_eq!(read_string(&mut &[0xff, 0xff, 0xff, 0xff, 1, 2][..]), None);
        assert_eq!(read_string(&mut &[0, 0, 0, 3, 1, 2][..]), None);
        assert_eq!(read_string(&mut &[0, 0][..]), None);
        let mut b: &[u8] = &[0, 0, 0, 2, 7, 8, 9];
        assert_eq!(read_string(&mut b), Some(&[7u8, 8][..]));
        assert_eq!(b, &[9]);
    }
}
