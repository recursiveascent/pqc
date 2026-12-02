//! Collectors. Each reads only what the plan authorizes and records an
//! explicit coverage result for everything it could not observe.

mod local;
pub(crate) mod ssh;
mod tls;

use crate::evidence::{Check, Evidence, Reason, context};
use crate::policy::Policy;
use crate::scope::{Inventory, LIMITS, Plan, Transport};
use std::net::{IpAddr, SocketAddr, ToSocketAddrs};
use std::time::{Duration, Instant};

/// Read one SSH wire `string` and advance.
pub(crate) fn read_string<'a>(b: &mut &'a [u8]) -> Option<&'a [u8]> {
    let len = u32::from_be_bytes(b.get(..4)?.try_into().ok()?) as usize;
    let s = b.get(4..4 + len)?;
    *b = &b[4 + len..];
    Some(s)
}

/// Enforces the minimum interval between handshake starts.
pub(crate) struct Pacer(Option<Instant>);

impl Pacer {
    pub(crate) fn new() -> Pacer {
        Pacer(None)
    }
    pub(crate) fn wait(&mut self) {
        let gap = Duration::from_millis(LIMITS.min_start_interval_ms);
        if let Some(last) = self.0 {
            let since = last.elapsed();
            if since < gap {
                std::thread::sleep(gap - since);
            }
        }
        self.0 = Some(Instant::now());
    }
}

/// Run every collector the plan enables. `progress` receives human-readable
/// status lines for stderr.
pub fn run(inv: &Inventory, plan: &Plan, policy: &Policy, progress: &mut dyn FnMut(&str)) -> Evidence {
    let mut ev = Evidence::default();
    // ponytail: all probes run sequentially behind one global pacer, which
    // trivially satisfies the per-host and per-IP limits; run distinct IPs
    // concurrently (up to 8) if inventories grow large.
    let mut pacer = Pacer::new();
    for t in inv.targets.iter().filter(|t| plan.targets.contains(&t.id)) {
        if let Some(spec) = &t.local {
            progress("Reading SSH keys, SSH configuration and certificates on this machine");
            local::collect(&t.id, spec, policy, &mut ev);
        }
        let Some(ep) = t.endpoint.as_ref().filter(|_| plan.active) else { continue };
        let sni = ep.sni.as_deref().unwrap_or(&ep.host);
        let scope_ctx = context("endpoint-scope", &[&ep.host, &ep.port.to_string()]);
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
            match ep.transport {
                Transport::Ssh => ssh::probe(&t.id, addr, policy, &mut pacer, &mut ev),
                Transport::Tls => tls::probe(&t.id, addr, sni, policy, &mut pacer, &mut ev),
            }
        }
    }
    ev
}
