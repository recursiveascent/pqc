//! Builds an inventory without operator configuration: this machine's SSH
//! and certificate material, its local SSH/TLS listeners, and hosts the
//! operator names explicitly. Naming a host is the authorization to probe
//! it; nothing else on the network is contacted.

use crate::scope::{Endpoint, LocalSpec, Mode, Target, Transport, valid_dns_name};
use std::io::Read;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

pub const LOCAL_ID: &str = "this-machine";

const SSHD: &[&str] = &[
    "/usr/sbin/sshd",
    "/usr/local/sbin/sshd",
    "/opt/homebrew/sbin/sshd",
    "/run/current-system/sw/bin/sshd",
];

const TRUST_STORES: &[&str] = &[
    "/etc/ssl/cert.pem",
    "/etc/ssl/certs/ca-certificates.crt",
    "/etc/pki/tls/certs/ca-bundle.crt",
    "/etc/ssl/ca-bundle.pem",
];

const MAX_IPS: usize = 4;

#[derive(Default, Debug)]
pub struct Discovery {
    pub targets: Vec<Target>,
    /// Plain-language notes about what was and was not examined.
    pub notes: Vec<String>,
}

fn env(k: &str) -> Option<String> {
    std::env::var(k).ok().filter(|v| !v.is_empty())
}

pub fn is_root() -> bool {
    env("USER").as_deref() == Some("root")
}

/// Accounts whose SSH material is inspected: every home directory when
/// running as root, otherwise only the current user's.
fn homes(root: bool) -> Vec<(String, PathBuf)> {
    if !root {
        return match (env("USER"), env("HOME")) {
            (Some(u), Some(h)) => vec![(u, PathBuf::from(h))],
            _ => vec![],
        };
    }
    let mut out = vec![];
    for base in ["/Users", "/home"] {
        let Ok(rd) = std::fs::read_dir(base) else { continue };
        let mut dirs: Vec<_> = rd.filter_map(|e| e.ok()).map(|e| e.path()).filter(|p| p.is_dir()).collect();
        dirs.sort();
        for d in dirs {
            let name = d.file_name().unwrap_or_default().to_string_lossy().into_owned();
            if !name.starts_with('.') && name != "Shared" {
                out.push((name, d));
            }
        }
    }
    for h in ["/root", "/var/root"] {
        if Path::new(h).is_dir() {
            out.push(("root".into(), PathBuf::from(h)));
        }
    }
    out
}

/// Run `sshd -T` to capture the server's effective configuration. Only
/// succeeds with enough privilege to load the host keys.
fn effective_sshd(state: &Path) -> Option<(PathBuf, String)> {
    let bin = SSHD.iter().find(|p| Path::new(p).exists())?;
    let out = Command::new(bin).arg("-T").stdin(Stdio::null()).stderr(Stdio::null()).output().ok()?;
    let text = String::from_utf8(out.stdout).ok()?;
    if !out.status.success() || !text.lines().any(|l| l.starts_with("kexalgorithms ")) {
        return None;
    }
    let path = state.join("sshd-T.txt");
    std::fs::write(&path, &text).ok()?;
    Some((path, text))
}

fn glob_match(pattern: &str, name: &str) -> bool {
    match pattern.split_once('*') {
        Some((pre, suf)) => name.len() >= pre.len() + suf.len() && name.starts_with(pre) && name.ends_with(suf),
        None => pattern == name,
    }
}

/// Top-level `AuthorizedKeysFile` from sshd_config and its includes,
/// stopping at the first `Match` block as sshd does for the default context.
fn config_authorized_keys(path: &Path, depth: u32, found: &mut Option<String>) -> bool {
    let Ok(text) = std::fs::read_to_string(path) else { return false };
    for line in text.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')) {
        let (key, rest) = line.split_once(char::is_whitespace).unwrap_or((line, ""));
        match key.to_ascii_lowercase().as_str() {
            "match" => return true,
            "authorizedkeysfile" if found.is_none() => *found = Some(rest.trim().to_string()),
            "include" if depth < 4 => {
                for pat in rest.split_whitespace() {
                    let pat = if pat.starts_with('/') { PathBuf::from(pat) } else { Path::new("/etc/ssh").join(pat) };
                    let (dir, file) = (pat.parent().unwrap_or(Path::new("/")), pat.file_name().unwrap_or_default().to_string_lossy());
                    let mut files: Vec<PathBuf> = match std::fs::read_dir(dir) {
                        Ok(rd) => rd
                            .filter_map(|e| e.ok())
                            .filter(|e| glob_match(&file, &e.file_name().to_string_lossy()))
                            .map(|e| e.path())
                            .collect(),
                        Err(_) => vec![],
                    };
                    files.sort();
                    for f in files {
                        if config_authorized_keys(&f, depth + 1, found) {
                            return true;
                        }
                    }
                }
            }
            _ => {}
        }
    }
    false
}

/// Expand `AuthorizedKeysFile` patterns (`%h`, `%u`, `%%`; relative paths
/// are under the home directory).
fn expand_authorized_keys(patterns: &str, user: &str, home: &Path) -> Vec<PathBuf> {
    patterns
        .split_whitespace()
        .filter(|p| *p != "none")
        .filter_map(|p| {
            let p = p.replace("%%", "\0").replace("%h", &home.to_string_lossy()).replace("%u", user);
            if p.contains('%') {
                return None; // token we cannot resolve offline, e.g. %U
            }
            let p = PathBuf::from(p.replace('\0', "%"));
            Some(if p.is_absolute() { p } else { home.join(p) })
        })
        .collect()
}

/// Whether something speaking SSH or (presumably) TLS accepts connections.
/// SSH servers send their identification first; a silent server is assumed
/// to be waiting for a TLS ClientHello. Nothing is sent.
pub fn detect(addr: SocketAddr) -> Option<Transport> {
    let mut s = TcpStream::connect_timeout(&addr, Duration::from_secs(3)).ok()?;
    s.set_read_timeout(Some(Duration::from_millis(1500))).ok()?;
    let mut buf = [0u8; 4];
    match s.read(&mut buf) {
        Ok(4) if &buf == b"SSH-" => Some(Transport::Ssh),
        Ok(0) => None,
        _ => Some(Transport::Tls),
    }
}

fn endpoint_target(id: String, owner: &str, transport: Transport, host: &str, port: u16, ips: Vec<IpAddr>) -> Target {
    let sni = (transport == Transport::Tls && host.parse::<IpAddr>().is_err()).then(|| host.to_string());
    Target {
        id,
        owner: owner.to_string(),
        modes: vec![Mode::Active],
        local: None,
        endpoint: Some(Endpoint { transport, host: host.to_string(), port, allowed_ips: ips, sni }),
    }
}

/// Inventory for the machine pqc runs on.
pub fn this_machine(state: &Path) -> Discovery {
    let mut d = Discovery::default();
    let root = is_root();
    let user = env("USER").unwrap_or_else(|| "operator".into());
    let homes = homes(root);
    let mut roots: Vec<PathBuf> = homes.iter().map(|(_, h)| h.join(".ssh")).filter(|p| p.is_dir()).collect();
    if Path::new("/etc/ssh").is_dir() {
        roots.push("/etc/ssh".into());
    }

    let effective = effective_sshd(state);
    let sshd_installed = SSHD.iter().any(|p| Path::new(p).exists());
    let ak_patterns = match &effective {
        Some((_, text)) => text.lines().find_map(|l| l.strip_prefix("authorizedkeysfile ").map(str::to_string)),
        None => {
            let mut found = None;
            config_authorized_keys(Path::new("/etc/ssh/sshd_config"), 0, &mut found);
            found
        }
    }
    .unwrap_or_else(|| ".ssh/authorized_keys .ssh/authorized_keys2".into());
    let mut authorized_keys: Vec<PathBuf> = homes
        .iter()
        .flat_map(|(u, h)| expand_authorized_keys(&ak_patterns, u, h))
        .filter(|p| std::fs::metadata(p).is_ok_and(|m| m.is_file()))
        .collect();
    authorized_keys.sort();
    authorized_keys.dedup();

    if !root {
        d.notes.push("Not running as root: only your own account was examined. Run `sudo pqc` to include every account's authorized_keys and sshd's effective configuration.".into());
    } else if effective.is_none() && sshd_installed {
        d.notes.push("Could not read sshd's effective configuration (`sshd -T` failed).".into());
    }

    let trust_stores: Vec<PathBuf> = TRUST_STORES.iter().map(PathBuf::from).filter(|p| p.is_file()).take(1).collect();
    d.targets.push(Target {
        id: LOCAL_ID.into(),
        owner: user.clone(),
        modes: vec![Mode::Local],
        local: Some(LocalSpec {
            roots,
            trust_stores,
            sshd_t: effective.as_ref().map(|(p, _)| p.clone()),
            authorized_keys,
        }),
        endpoint: None,
    });

    let mut ssh_ports: Vec<u16> = effective
        .as_ref()
        .map(|(_, t)| t.lines().filter_map(|l| l.strip_prefix("port ")?.trim().parse().ok()).collect())
        .unwrap_or_default();
    if ssh_ports.is_empty() {
        ssh_ports.push(22);
    }
    let loopback = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let mut listening = false;
    for port in ssh_ports {
        if detect(SocketAddr::new(loopback, port)) == Some(Transport::Ssh) {
            listening = true;
            let id = format!("{LOCAL_ID}-ssh-{port}");
            d.targets.push(endpoint_target(id, &user, Transport::Ssh, "127.0.0.1", port, vec![loopback]));
        }
    }
    if !listening {
        d.notes.push("No SSH server is listening on this machine.".into());
    }
    if detect(SocketAddr::new(loopback, 443)) == Some(Transport::Tls) {
        let id = format!("{LOCAL_ID}-tls-443");
        d.targets.push(endpoint_target(id, &user, Transport::Tls, "127.0.0.1", 443, vec![loopback]));
    }
    d
}

/// Split `host`, `host:port`, `[v6]:port`, `https://host/...`, `ssh://user@host`.
pub fn parse_host(arg: &str) -> Result<(String, Option<u16>), String> {
    let mut s = arg.trim();
    let mut default_port = None;
    for (scheme, port) in [("https://", 443), ("ssh://", 22)] {
        if let Some(rest) = s.strip_prefix(scheme) {
            s = rest;
            default_port = Some(port);
        }
    }
    s = s.split('/').next().unwrap_or("");
    s = s.rsplit_once('@').map_or(s, |(_, h)| h);
    let (host, port) = if let Some(rest) = s.strip_prefix('[') {
        let (h, after) = rest.split_once(']').ok_or_else(|| format!("{arg}: unterminated IPv6 address"))?;
        (h, after.strip_prefix(':'))
    } else if s.matches(':').count() == 1 {
        let (h, p) = s.split_once(':').expect("one colon");
        (h, Some(p))
    } else {
        (s, None)
    };
    let port = match port {
        Some(p) => Some(p.parse::<u16>().ok().filter(|p| *p != 0).ok_or_else(|| format!("{arg}: invalid port"))?),
        None => default_port,
    };
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    if host.parse::<IpAddr>().is_err() && !valid_dns_name(&host) {
        return Err(format!("{arg}: not a valid host name or IP address"));
    }
    Ok((host, port))
}

pub fn target_id(host: &str, port: u16) -> String {
    let mut id = String::new();
    for c in host.chars() {
        let c = if c.is_ascii_alphanumeric() { c } else { '-' };
        if !(c == '-' && (id.is_empty() || id.ends_with('-'))) {
            id.push(c);
        }
    }
    id.truncate(50);
    format!("{}-{port}", id.trim_end_matches('-'))
}

/// Targets for a host the operator named. Without a port, SSH on 22 and
/// TLS on 443 are tried. Only addresses that accept a connection are kept.
pub fn named(arg: &str, owner: &str) -> Result<Vec<Target>, String> {
    let (host, port) = parse_host(arg)?;
    let ports = match port {
        Some(p) => vec![p],
        None => vec![22, 443],
    };
    let mut targets = vec![];
    for port in &ports {
        let mut ips: Vec<IpAddr> = match host.parse::<IpAddr>() {
            Ok(ip) => vec![ip],
            Err(_) => (host.as_str(), *port)
                .to_socket_addrs()
                .map_err(|_| format!("{host}: could not resolve"))?
                .map(|a| a.ip())
                .collect(),
        };
        ips.sort();
        ips.dedup();
        let mut transport = None;
        let mut reachable = vec![];
        for ip in ips {
            if reachable.len() == MAX_IPS {
                break;
            }
            if let Some(t) = detect(SocketAddr::new(ip, *port)) {
                transport.get_or_insert(t);
                reachable.push(ip);
            }
        }
        if let Some(t) = transport {
            targets.push(endpoint_target(target_id(&host, *port), owner, t, &host, *port, reachable));
        }
    }
    if targets.is_empty() {
        let tried: Vec<String> = ports.iter().map(u16::to_string).collect();
        return Err(format!("{host}: nothing accepted a connection on port {}", tried.join(" or ")));
    }
    Ok(targets)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_arguments() {
        assert_eq!(parse_host("Example.COM").unwrap(), ("example.com".into(), None));
        assert_eq!(parse_host("example.com:8443").unwrap(), ("example.com".into(), Some(8443)));
        assert_eq!(parse_host("https://example.com/login").unwrap(), ("example.com".into(), Some(443)));
        assert_eq!(parse_host("ssh://git@example.com").unwrap(), ("example.com".into(), Some(22)));
        assert_eq!(parse_host("[2001:db8::1]:22").unwrap(), ("2001:db8::1".into(), Some(22)));
        assert_eq!(parse_host("2001:db8::1").unwrap(), ("2001:db8::1".into(), None));
        assert!(parse_host("*.example.com").is_err());
        assert!(parse_host("example.com:0").is_err());
        assert_eq!(target_id("edge-01.example.org", 443), "edge-01-example-org-443");
        assert_eq!(target_id("2001:db8::1", 22), "2001-db8-1-22");
    }

    #[test]
    fn authorized_keys_patterns() {
        let home = Path::new("/home/ann");
        assert_eq!(
            expand_authorized_keys(".ssh/authorized_keys /etc/ssh/keys/%u %h/extra none %U/x", "ann", home),
            vec![
                PathBuf::from("/home/ann/.ssh/authorized_keys"),
                PathBuf::from("/etc/ssh/keys/ann"),
                PathBuf::from("/home/ann/extra"),
            ]
        );
        assert!(glob_match("*.conf", "100-nix.conf"));
        assert!(!glob_match("*.conf", "README"));
    }
}
