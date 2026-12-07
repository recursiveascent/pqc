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
use std::collections::HashMap;
use std::io::{self, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::{Mutex, PoisonError};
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

/// Enforces the minimum interval between handshake starts with each IP
/// address. Threads probing different addresses do not wait for each other.
pub struct PerIpPacer {
    last: Mutex<HashMap<IpAddr, Instant>>,
    gap: Duration,
}

impl Default for PerIpPacer {
    fn default() -> PerIpPacer {
        PerIpPacer::new()
    }
}

impl PerIpPacer {
    pub fn new() -> PerIpPacer {
        PerIpPacer::with_gap(Duration::from_millis(LIMITS.min_start_interval_ms))
    }
    /// No pacing: for this machine's own listeners.
    pub(crate) fn unpaced() -> PerIpPacer {
        PerIpPacer::with_gap(Duration::ZERO)
    }
    fn with_gap(gap: Duration) -> PerIpPacer {
        PerIpPacer { last: Mutex::default(), gap }
    }
    /// Wait until a handshake with `ip` may start, and count it as started.
    pub fn wait_for(&self, ip: IpAddr) {
        let ip = ip.to_canonical();
        loop {
            let wait = {
                let mut last = self.last.lock().unwrap_or_else(PoisonError::into_inner);
                let now = Instant::now();
                match last.get(&ip).map(|l| (*l + self.gap).saturating_duration_since(now)) {
                    Some(wait) if !wait.is_zero() => wait,
                    _ => {
                        last.insert(ip, now);
                        return;
                    }
                }
            };
            // Another thread may get the next turn, so check again after.
            std::thread::sleep(wait);
        }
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
    run_paced(inv, plan, policy, &PerIpPacer::new(), progress)
}

/// `run_with_meta` for one of several inventories examined at once, which
/// must share a pacer.
pub fn run_paced(
    inv: &Inventory,
    plan: &Plan,
    policy: &Policy,
    pacer: &PerIpPacer,
    progress: &mut dyn FnMut(&str),
) -> (Evidence, LocalMeta) {
    let mut ev = Evidence::default();
    let mut meta = LocalMeta::default();
    let own = PerIpPacer::unpaced();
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
            let pacer = if crate::discover::is_own_listener(t) { &own } else { pacer };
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
    use std::net::Ipv4Addr;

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

    const IP: [IpAddr; 2] = [IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2))];

    #[test]
    fn probes_of_one_ip_are_spaced_out() {
        let gap = Duration::from_millis(60);
        let pacer = PerIpPacer::with_gap(gap);
        let starts = Mutex::new(vec![]);
        std::thread::scope(|s| {
            for _ in 0..4 {
                s.spawn(|| {
                    pacer.wait_for(IP[0]);
                    starts.lock().unwrap().push(Instant::now());
                });
            }
        });
        let mut starts = starts.into_inner().unwrap();
        starts.sort();
        // All four intervals at once, since a thread may be slow to note its start.
        assert!(starts[3] - starts[0] >= gap * 3 - Duration::from_millis(15), "{starts:?}");

        // The IPv4-mapped form is the same machine.
        pacer.wait_for(IP[0]);
        let begun = Instant::now();
        pacer.wait_for(Ipv4Addr::new(192, 0, 2, 1).to_ipv6_mapped().into());
        assert!(begun.elapsed() >= gap - Duration::from_millis(15));
    }

    #[test]
    fn probes_of_different_ips_do_not_wait_for_each_other() {
        let pacer = PerIpPacer::with_gap(Duration::from_secs(2));
        pacer.wait_for(IP[0]);
        std::thread::scope(|s| {
            let held = s.spawn(|| pacer.wait_for(IP[0]));
            std::thread::sleep(Duration::from_millis(100));
            let begun = Instant::now();
            pacer.wait_for(IP[1]);
            assert!(begun.elapsed() < Duration::from_secs(1), "waited on another IP");
            assert!(!held.is_finished(), "the same IP was not paced");
        });
    }

    #[test]
    fn pacing_is_one_second_except_for_this_machine() {
        assert_eq!(PerIpPacer::new().gap, Duration::from_millis(LIMITS.min_start_interval_ms));
        let own = PerIpPacer::unpaced();
        let begun = Instant::now();
        (0..100).for_each(|_| own.wait_for(IP[0]));
        assert!(begun.elapsed() < Duration::from_secs(1));
    }
}
