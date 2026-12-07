//! Builds an inventory without operator configuration: this machine's SSH,
//! certificate, age and VPN material, every TCP listener it exposes that
//! speaks SSH or TLS, and hosts the operator names explicitly. Naming a host
//! is the authorization to probe it; nothing else on the network is
//! contacted.

use crate::evidence::HostFacts;
use crate::scope::{Endpoint, LocalSpec, Mode, Target, Transport, listener_target_id, local_target_id, valid_dns_name};
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

/// The local target's ID in snapshots saved before machines were identified
/// by hostname. Never assigned to a new target.
pub const LEGACY_LOCAL_ID: &str = "this-machine";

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

fn run(cmd: &str, args: &[&str]) -> Option<String> {
    let out = Command::new(cmd).args(args).stdin(Stdio::null()).stderr(Stdio::null()).output().ok()?;
    out.status.success().then(|| String::from_utf8_lossy(&out.stdout).into_owned())
}

fn uid() -> Option<u32> {
    run("id", &["-u"])?.trim().parse().ok()
}

pub fn is_root() -> bool {
    uid() == Some(0)
}

/// An account whose SSH material is inspected.
struct Account {
    name: String,
    uid: u32,
    home: PathBuf,
}

/// Every account in the OS account database with an existing home
/// directory when running as root, otherwise only the current user.
fn accounts(root: bool) -> Vec<Account> {
    let mut out = vec![];
    if root {
        if let Ok(text) = std::fs::read_to_string("/etc/passwd") {
            for f in text.lines().filter(|l| !l.starts_with('#')).map(|l| l.split(':').collect::<Vec<_>>()) {
                if let (Some(name), Some(uid), Some(home)) = (f.first(), f.get(2).and_then(|u| u.parse().ok()), f.get(5)) {
                    out.push(Account { name: name.to_string(), uid, home: PathBuf::from(home) });
                }
            }
        }
        // macOS keeps accounts in Directory Services, not /etc/passwd.
        if let (Some(homes), Some(uids)) =
            (run("dscl", &[".", "-list", "/Users", "NFSHomeDirectory"]), run("dscl", &[".", "-list", "/Users", "UniqueID"]))
        {
            let uids: std::collections::BTreeMap<&str, u32> =
                uids.lines().filter_map(|l| l.split_once(char::is_whitespace)).filter_map(|(n, u)| Some((n, u.trim().parse().ok()?))).collect();
            for (name, home) in homes.lines().filter_map(|l| l.split_once(char::is_whitespace)) {
                if let Some(uid) = uids.get(name) {
                    out.push(Account { name: name.to_string(), uid: *uid, home: PathBuf::from(home.trim()) });
                }
            }
        }
    } else if let (Some(name), Some(uid), Some(home)) = (env("USER"), uid(), env("HOME")) {
        out.push(Account { name, uid, home: PathBuf::from(home) });
    }
    out.retain(|a| a.home.is_dir() && a.home != Path::new("/") && !a.home.starts_with("/var/empty") && !a.home.starts_with("/nonexistent"));
    out.sort_by(|a, b| a.name.cmp(&b.name));
    out.dedup_by(|a, b| a.name == b.name);
    out
}

/// Write a capture under a fresh private file name. `create_new` never
/// follows a symlink and never truncates an existing file, so a planted
/// `ssh-G.txt` cannot redirect the write and concurrent runs cannot collide.
fn write_private_capture(state: &Path, prefix: &str, text: &str) -> Option<PathBuf> {
    for n in 0..100 {
        let path = state.join(format!("{prefix}-{}-{n}.txt", std::process::id()));
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        match opts.open(&path) {
            Ok(mut f) => return f.write_all(text.as_bytes()).ok().map(|()| path),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(_) => return None,
        }
    }
    None
}

/// Whether `candidate` resolves inside `home`. Naming a path by its position
/// under a home directory is not enough: a symlinked `~/.ssh` -> `/etc` would
/// otherwise pull its target into the scan.
fn within_home(home: &Path, candidate: &Path) -> bool {
    let (Ok(home), Ok(candidate)) = (home.canonicalize(), candidate.canonicalize()) else {
        return false;
    };
    candidate.starts_with(&home)
}

/// Capture the SSH client's effective configuration. The host name is
/// never resolved or contacted.
fn effective_ssh(state: &Path) -> Option<PathBuf> {
    let text = run("ssh", &["-G", "pqc-client-check.invalid"])?;
    if !text.lines().any(|l| l.starts_with("kexalgorithms ")) {
        return None;
    }
    write_private_capture(state, "ssh-G", &text)
}

fn parse_tailscale_version(raw: &str) -> Option<Vec<u32>> {
    let core = raw.trim().trim_start_matches('v').split(['-', '+']).next()?;
    let parts: Vec<u32> = core.split('.').map(|s| s.parse().ok()).collect::<Option<_>>()?;
    (2..=4).contains(&parts.len()).then_some(parts)
}

fn parse_tailscale_status_json(raw: &str) -> Option<(bool, Option<Vec<u32>>, Option<u32>)> {
    let v: serde_json::Value = serde_json::from_str(raw).ok()?;
    let obj = v.as_object()?;
    if obj.get("BackendState").and_then(|s| s.as_str()).is_some_and(|s| s != "Running") {
        return Some((false, None, None));
    }
    let version = obj.get("Version").and_then(|s| s.as_str()).and_then(parse_tailscale_version);
    // Tailscale 1.106.4+ populates `Peer.<id>.Protocol` on active tunnels:
    // `"wg-v1-ts-pqh-v1"` for hybrid ML-KEM-768, `"wg-v1"` for classical fallback.
    let classical_peers = obj.get("Peer").and_then(|p| p.as_object()).map(|peers| {
        peers
            .values()
            .filter_map(|p| p.get("Protocol").and_then(|s| s.as_str()))
            .filter(|proto| !proto.is_empty() && *proto != "wg-v1-ts-pqh-v1")
            .count() as u32
    });
    Some((true, version, classical_peers))
}

fn tailscale_status() -> (bool, Option<Vec<u32>>, Option<u32>) {
    for bin in ["tailscale", "/Applications/Tailscale.app/Contents/MacOS/Tailscale"] {
        if let Some(out) = run(bin, &["status", "--json"])
            && let Some(res) = parse_tailscale_status_json(&out)
        {
            return res;
        }
        if let Some(out) = run(bin, &["status", "--peers=false", "--json"])
            && let Some(res) = parse_tailscale_status_json(&out)
        {
            return res;
        }
        if run(bin, &["status", "--peers=false"]).is_some() {
            return (true, None, None);
        }
    }
    (false, None, None)
}

fn wireguard_configs() -> Vec<PathBuf> {
    let mut out = vec![];
    for dir in ["/etc/wireguard", "/usr/local/etc/wireguard", "/opt/homebrew/etc/wireguard"] {
        if let Ok(rd) = std::fs::read_dir(dir) {
            out.extend(rd.filter_map(|e| e.ok()).map(|e| e.path()).filter(|p| p.extension().is_some_and(|e| e == "conf")));
        }
    }
    out.sort();
    out
}

fn openvpn_configs() -> Vec<PathBuf> {
    let mut out = vec![];
    for dir in [
        "/etc/openvpn",
        "/etc/openvpn/server",
        "/etc/openvpn/client",
        "/usr/local/etc/openvpn",
        "/opt/homebrew/etc/openvpn",
    ] {
        if let Ok(rd) = std::fs::read_dir(dir) {
            out.extend(
                rd.filter_map(|e| e.ok())
                    .map(|e| e.path())
                    .filter(|p| p.is_file() && p.extension().is_some_and(|e| e == "conf" || e == "ovpn")),
            );
        }
    }
    out.sort();
    out.dedup();
    out
}

fn strongswan_configs() -> Vec<PathBuf> {
    let mut out = vec![];
    for f in [
        "/etc/swanctl/swanctl.conf",
        "/etc/ipsec.conf",
        "/usr/local/etc/swanctl/swanctl.conf",
        "/opt/homebrew/etc/swanctl/swanctl.conf",
    ] {
        let p = PathBuf::from(f);
        if p.is_file() {
            out.push(p);
        }
    }
    for dir in ["/etc/swanctl/conf.d", "/usr/local/etc/swanctl/conf.d", "/opt/homebrew/etc/swanctl/conf.d"] {
        if let Ok(rd) = std::fs::read_dir(dir) {
            out.extend(
                rd.filter_map(|e| e.ok())
                    .map(|e| e.path())
                    .filter(|p| p.is_file() && p.extension().is_some_and(|e| e == "conf")),
            );
        }
    }
    out.sort();
    out.dedup();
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
    let path = write_private_capture(state, "sshd-T", &text)?;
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

/// Expand `AuthorizedKeysFile` patterns (`%h`, `%u`, `%U`, `%%`; relative
/// paths are under the home directory).
fn expand_authorized_keys(patterns: &str, a: &Account) -> Vec<PathBuf> {
    let (user, home) = (a.name.as_str(), a.home.as_path());
    patterns
        .split_whitespace()
        .filter(|p| *p != "none")
        .filter_map(|p| {
            let p = p
                .replace("%%", "\0")
                .replace("%h", &home.to_string_lossy())
                .replace("%u", user)
                .replace("%U", &a.uid.to_string());
            if p.contains('%') {
                return None; // token we cannot resolve offline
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

/// A TLS ClientHello offering TLS 1.3 and 1.2 with no key share, used only
/// to see whether a listener answers in TLS.
fn client_hello() -> Vec<u8> {
    fn ext(out: &mut Vec<u8>, ty: u16, body: &[u8]) {
        out.extend(ty.to_be_bytes());
        out.extend((body.len() as u16).to_be_bytes());
        out.extend(body);
    }
    fn list16(items: &[u16]) -> Vec<u8> {
        let mut v = ((items.len() * 2) as u16).to_be_bytes().to_vec();
        items.iter().for_each(|i| v.extend(i.to_be_bytes()));
        v
    }
    let mut exts = vec![];
    ext(&mut exts, 0x002b, &[4, 3, 4, 3, 3]); // supported_versions: 1.3, 1.2
    ext(&mut exts, 0x000a, &list16(&[0x11ec, 0x001d, 0x0017, 0x0018])); // supported_groups
    ext(&mut exts, 0x000d, &list16(&[0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0807])); // signature_algorithms
    ext(&mut exts, 0x000b, &[1, 0]); // ec_point_formats
    ext(&mut exts, 0x0033, &[0, 0]); // key_share, empty
    let mut hello = vec![3, 3];
    hello.extend([0x5a; 32]); // random
    hello.push(0); // session id
    hello.extend(list16(&[0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0x009c, 0x002f, 0x0035]));
    hello.extend([1, 0]); // compression
    hello.extend((exts.len() as u16).to_be_bytes());
    hello.extend(exts);
    let mut hs = vec![1];
    hs.extend(&(hello.len() as u32).to_be_bytes()[1..]);
    hs.extend(hello);
    let mut rec = vec![0x16, 3, 1];
    rec.extend((hs.len() as u16).to_be_bytes());
    rec.extend(hs);
    rec
}

/// Whether a listener speaks SSH (it sends its identification first) or TLS
/// (it answers a ClientHello with a handshake or alert record).
fn classify(addr: SocketAddr) -> Option<Transport> {
    let mut s = TcpStream::connect_timeout(&addr, Duration::from_secs(2)).ok()?;
    s.set_read_timeout(Some(Duration::from_millis(1500))).ok()?;
    s.set_write_timeout(Some(Duration::from_millis(1500))).ok()?;
    let _ = s.write_all(&client_hello());
    let mut buf = [0u8; 4];
    let mut n = 0;
    while n < 4 {
        match s.read(&mut buf[n..]) {
            Ok(0) | Err(_) => break,
            Ok(k) => n += k,
        }
    }
    match buf[..n] {
        [b'S', b'S', b'H', b'-'] => Some(Transport::Ssh),
        [0x15 | 0x16, 3, ..] => Some(Transport::Tls),
        _ => None,
    }
}

/// `0.0.0.0:22`, `[::]:443`, `*:80`, `100.64.0.1%tailscale0:443` (ss) or
/// `*.22`, `127.0.0.1.631`, `::1.631` (netstat). Wildcards are reached on
/// loopback; loopback-only and link-local listeners are not network
/// exposed and are skipped.
fn listener_addr(local: &str, v6: bool, netstat: bool) -> Option<SocketAddr> {
    let (host, port) = if netstat { local.rsplit_once('.')? } else { local.rsplit_once(':')? };
    let port: u16 = port.parse().ok()?;
    let host = host.trim_start_matches('[').trim_end_matches(']');
    let host = host.split('%').next()?;
    let ip: IpAddr = match host {
        "*" | "0.0.0.0" if !v6 || host == "0.0.0.0" => IpAddr::V4(Ipv4Addr::LOCALHOST),
        "*" | "::" => IpAddr::V6(std::net::Ipv6Addr::LOCALHOST),
        h => {
            let ip: IpAddr = h.parse().ok()?;
            let link_local = matches!(ip, IpAddr::V6(v) if (v.segments()[0] & 0xffc0) == 0xfe80);
            if ip.is_loopback() || link_local {
                return None;
            }
            ip
        }
    };
    Some(SocketAddr::new(ip, port))
}

/// Every TCP listener on this machine, from `ss` (Linux) or `netstat`.
fn listeners() -> Vec<SocketAddr> {
    let mut out = vec![];
    if let Some(text) = run("ss", &["-Htln"]) {
        for l in text.lines() {
            if let Some(local) = l.split_whitespace().nth(3) {
                out.extend(listener_addr(local, local.starts_with('['), false));
            }
        }
    } else if let Some(text) = run("netstat", &["-an", "-p", "tcp"]) {
        for l in text.lines().filter(|l| l.contains("LISTEN")) {
            let f: Vec<&str> = l.split_whitespace().collect();
            if let (Some(proto), Some(local)) = (f.first(), f.get(3)) {
                out.extend(listener_addr(local, *proto == "tcp6", true));
            }
        }
    }
    out.sort();
    out.dedup();
    out.truncate(64);
    out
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

/// Whether `id` was assigned to the local machine or one of its listeners
/// before machines were identified by hostname.
pub fn is_legacy_local(id: &str) -> bool {
    id.strip_prefix(LEGACY_LOCAL_ID).is_some_and(|rest| rest.is_empty() || rest.starts_with('-'))
}

/// Whether `t` is a listener on the machine that was scanned, rather than a
/// host reached over the network. A hostname-based ID counts only if it is
/// the one discovery would assign to that address.
pub fn is_own_listener(t: &Target) -> bool {
    let Some(e) = &t.endpoint else { return false };
    is_legacy_local(&t.id)
        || t.id.split_once("--").zip(e.host.parse().ok()).is_some_and(|((host_id, _), ip)| {
            crate::valid_host_id(host_id) && t.id == listener_target_id(host_id, e.transport, ip, e.port)
        })
}

/// `host_override` if it is a valid host ID, otherwise the OS hostname.
fn resolve_host_id(host_override: Option<&str>) -> String {
    host_override.filter(|h| crate::valid_host_id(h)).map_or_else(crate::capture_hostname, str::to_string)
}

/// Targets for the SSH and TLS listeners found on this machine.
fn listener_targets(host_id: &str, owner: &str, found: impl IntoIterator<Item = (SocketAddr, Transport)>) -> Vec<Target> {
    let mut targets = vec![];
    // IPv4 and IPv6 wildcards on one port are one service, reached once.
    let mut loopback = vec![];
    for (addr, transport) in found {
        let (ip, port) = (addr.ip(), addr.port());
        if ip.is_loopback() {
            if loopback.contains(&(transport, port)) {
                continue;
            }
            loopback.push((transport, port));
        }
        let id = listener_target_id(host_id, transport, ip, port);
        targets.push(endpoint_target(id, owner, transport, &ip.to_string(), port, vec![ip]));
    }
    targets
}

/// Inventory for the machine pqc runs on.
pub fn this_machine(state: &Path) -> Discovery {
    this_machine_as(state, None).1
}

/// Facts about and inventory for the machine pqc runs on, identified by
/// `host_override` if that is a valid host ID and otherwise by its hostname.
pub fn this_machine_as(state: &Path, host_override: Option<&str>) -> (HostFacts, Discovery) {
    let mut d = Discovery::default();
    let root = is_root();
    let host_id = resolve_host_id(host_override);
    let facts = HostFacts::local(host_id.clone(), root);
    let user = env("USER").unwrap_or_else(|| "operator".into());
    let accounts = accounts(root);
    let mut roots: Vec<PathBuf> = vec![];
    let mut git_configs: Vec<PathBuf> = vec![];
    for a in &accounts {
        let mut skipped_outside_home = |path: &Path| {
            if path.exists() && !within_home(&a.home, path) {
                d.notes.push(format!(
                    "Skipped {}: it is a symlink pointing outside {}'s home directory.",
                    crate::report::sanitize_path(&path.to_string_lossy()),
                    a.name
                ));
                return true;
            }
            false
        };
        for sub in [
            ".ssh",
            ".config/sops/age",
            ".config/age",
            "Library/Application Support/sops/age",
            ".gnupg",
            ".local/share/pgp.cert.d",
            "Library/Application Support/pgp.cert.d",
        ] {
            let p = a.home.join(sub);
            if !skipped_outside_home(&p) {
                roots.push(p);
            }
        }
        for g in [".gitconfig", ".config/git/config"] {
            let p = a.home.join(g);
            if p.is_file() && !skipped_outside_home(&p) {
                git_configs.push(p);
            }
        }
    }
    roots.extend(env("SOPS_AGE_KEY_FILE").map(PathBuf::from));
    roots.extend(env("GNUPGHOME").map(PathBuf::from));
    roots.retain(|p| p.exists());
    roots.sort();
    roots.dedup();
    git_configs.sort();
    git_configs.dedup();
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
    let mut authorized_keys: Vec<PathBuf> = accounts
        .iter()
        .flat_map(|a| expand_authorized_keys(&ak_patterns, a))
        .filter(|p| std::fs::metadata(p).is_ok_and(|m| m.is_file()))
        .collect();
    authorized_keys.sort();
    authorized_keys.dedup();

    let ssh_g = effective_ssh(state);
    let (tailscale, tailscale_version, tailscale_classical_peers) = tailscale_status();
    let wireguard = wireguard_configs();
    let openvpn = openvpn_configs();
    let strongswan = strongswan_configs();
    if !root {
        d.notes.push("Not running as root: only your own account was examined. Run `sudo pqc` to include every account's authorized_keys and sshd's effective configuration.".into());
    } else if ssh_g.is_some() {
        d.notes.push("Running as root: the SSH client settings checked are root's, not your own account's.".into());
    } else if effective.is_none() && sshd_installed {
        d.notes.push("Could not read sshd's effective configuration (`sshd -T` failed).".into());
    }

    let trust_stores: Vec<PathBuf> = TRUST_STORES.iter().map(PathBuf::from).filter(|p| p.is_file()).take(1).collect();
    d.targets.push(Target {
        id: local_target_id(&host_id),
        owner: user.clone(),
        modes: vec![Mode::Local],
        local: Some(LocalSpec {
            roots,
            trust_stores,
            sshd_t: effective.as_ref().map(|(p, _)| p.clone()),
            authorized_keys,
            ssh_g,
            wireguard,
            openvpn,
            strongswan,
            git_configs,
            tailscale,
            tailscale_version,
            tailscale_classical_peers,
            web: crate::collect::webconf::discover()
                .into_iter()
                .map(|(server, config)| crate::scope::WebConfig { server, config })
                .collect(),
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
    let mut candidates = listeners();
    if candidates.is_empty() {
        // No listener table available: fall back to sshd's ports and 443.
        candidates = ssh_ports.iter().chain([&443]).map(|p| SocketAddr::new(loopback, *p)).collect();
    }
    // Silent services hold each check until its read timeout, so check
    // listeners concurrently.
    let kinds: Vec<Option<Transport>> = std::thread::scope(|s| {
        let handles: Vec<_> = candidates.iter().map(|a| s.spawn(move || classify(*a))).collect();
        handles.into_iter().map(|h| h.join().ok().flatten()).collect()
    });
    if !kinds.contains(&Some(Transport::Ssh)) {
        d.notes.push("No SSH server is listening on this machine.".into());
    }
    let found = candidates.into_iter().zip(kinds).filter_map(|(addr, kind)| Some((addr, kind?)));
    d.targets.extend(listener_targets(&host_id, &user, found));
    (facts, d)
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
    let mut prefix = String::new();
    for c in host.chars() {
        let c = if c.is_ascii_alphanumeric() { c } else { '-' };
        if !(c == '-' && (prefix.is_empty() || prefix.ends_with('-'))) {
            prefix.push(c);
        }
    }
    // `a-b.example` and `a.b.example` normalize alike, so the ID also carries
    // a hash of the exact host and port: distinct hosts never collapse.
    let hash = crate::sha256_hex(format!("{host}\0{port}").as_bytes());
    let port = port.to_string();
    let room = 63usize.saturating_sub(1 + port.len() + 1 + 8);
    prefix.truncate(room);
    format!("{}-{port}-{}", prefix.trim_end_matches('-'), &hash[..8])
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
        let edge = target_id("edge-01.example.org", 443);
        assert!(edge.starts_with("edge-01-example-org-443-"), "{edge}");
        let v6 = target_id("2001:db8::1", 22);
        assert!(v6.starts_with("2001-db8-1-22-"), "{v6}");
        // Distinct hosts that normalize to the same prefix must not collide.
        let dashed = target_id("a-b.example", 443);
        let dotted = target_id("a.b.example", 443);
        assert_ne!(dashed, dotted);
        assert!(crate::scope::valid_id(&dashed) && crate::scope::valid_id(&dotted));
        let long = target_id(&"a".repeat(120), 65535);
        assert!(crate::scope::valid_id(&long) && long.len() <= 63, "{long}");
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_dirs_outside_home_are_not_authorized() {
        let base = std::env::temp_dir().join(format!("pqc-discover-home-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let (home, outside) = (base.join("home"), base.join("outside"));
        std::fs::create_dir_all(home.join(".ssh")).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        std::os::unix::fs::symlink(&outside, home.join(".gnupg")).unwrap();
        assert!(within_home(&home, &home.join(".ssh")));
        assert!(!within_home(&home, &home.join(".gnupg")));
        assert!(!within_home(&home, &outside));
        assert!(!within_home(&home, &home.join("absent")));
        let _ = std::fs::remove_dir_all(&base);
    }

    #[cfg(unix)]
    #[test]
    fn captures_are_private_unique_and_never_follow_symlinks() {
        let dir = std::env::temp_dir().join(format!("pqc-discover-capture-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let victim = dir.join("victim.txt");
        std::fs::write(&victim, "untouched").unwrap();
        // Plant symlinks at the names a predictable path would reuse.
        for n in 0..3 {
            std::os::unix::fs::symlink(&victim, dir.join(format!("ssh-G-{}-{n}.txt", std::process::id()))).unwrap();
        }
        let first = write_private_capture(&dir, "ssh-G", "first").expect("capture written");
        let second = write_private_capture(&dir, "ssh-G", "second").expect("capture written");
        assert_ne!(first, second);
        assert_eq!(std::fs::read_to_string(&victim).unwrap(), "untouched");
        assert_eq!(std::fs::read_to_string(&first).unwrap(), "first");
        assert_eq!(std::fs::read_to_string(&second).unwrap(), "second");
        assert!(!std::fs::symlink_metadata(&first).unwrap().file_type().is_symlink());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn authorized_keys_patterns() {
        let a = Account { name: "ann".into(), uid: 1001, home: PathBuf::from("/home/ann") };
        assert_eq!(
            expand_authorized_keys(".ssh/authorized_keys /etc/ssh/keys/%u %h/extra none /k/%U %C/x", &a),
            vec![
                PathBuf::from("/home/ann/.ssh/authorized_keys"),
                PathBuf::from("/etc/ssh/keys/ann"),
                PathBuf::from("/home/ann/extra"),
                PathBuf::from("/k/1001"),
            ]
        );
        assert!(glob_match("*.conf", "100-nix.conf"));
        let lo4 = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 22);
        assert_eq!(listener_addr("0.0.0.0:22", false, false), Some(lo4));
        assert_eq!(listener_addr("*.22", false, true), Some(lo4));
        assert_eq!(listener_addr("[::]:22", true, false), Some(SocketAddr::new("::1".parse().unwrap(), 22)));
        assert_eq!(listener_addr("100.84.170.23%tailscale0:443", false, false), Some("100.84.170.23:443".parse().unwrap()));
        assert_eq!(listener_addr("192.168.4.148.8082", false, true), Some("192.168.4.148:8082".parse().unwrap()));
        assert_eq!(listener_addr("127.0.0.1:3306", false, false), None);
        assert_eq!(listener_addr("fe80::1%lo0.631", true, true), None);
        assert!(!glob_match("*.conf", "README"));
    }

    #[test]
    fn local_targets_are_named_after_the_host() {
        let dir = std::env::temp_dir().join(format!("pqc-discover-host-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (facts, d) = this_machine_as(&dir, Some("test-host"));
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(facts.hostname, "test-host");
        assert_eq!(d.targets[0].id, "test-host");
        assert!(d.targets[0].local.is_some());
        assert!(d.targets[1..].iter().all(|t| t.id.starts_with("test-host--") && is_own_listener(t)));
        crate::scope::Inventory { v: 1, targets: d.targets }.validate().unwrap();
    }

    #[test]
    fn invalid_host_override_falls_back_to_the_os_hostname() {
        assert_eq!(resolve_host_id(Some("web1")), "web1");
        let os = crate::capture_hostname();
        assert!(crate::valid_host_id(&os));
        for bad in [None, Some(""), Some("Web1"), Some("a--b"), Some(LEGACY_LOCAL_ID)] {
            assert_eq!(resolve_host_id(bad), os);
        }
    }

    #[test]
    fn listeners_get_disjoint_ids_and_dual_stack_wildcards_merge() {
        let found = |s: &str, t| (s.parse::<SocketAddr>().unwrap(), t);
        let ts = listener_targets(
            "web1",
            "ops",
            [
                found("127.0.0.1:22", Transport::Ssh),
                found("10.0.0.5:443", Transport::Tls),
                found("10.0.0.6:443", Transport::Tls),
                found("[::1]:22", Transport::Ssh),
                found("[::1]:443", Transport::Tls),
            ],
        );
        let at: Vec<String> = ts.iter().map(|t| t.endpoint.as_ref().unwrap()).map(|e| format!("{} {}", e.host, e.port)).collect();
        assert_eq!(at, ["127.0.0.1 22", "10.0.0.5 443", "10.0.0.6 443", "::1 443"]);
        assert_eq!(ts[0].id, listener_target_id("web1", Transport::Ssh, "127.0.0.1".parse().unwrap(), 22));
        assert!(ts.iter().all(is_own_listener));
        crate::scope::Inventory { v: 1, targets: ts }.validate().unwrap();
    }

    #[test]
    fn only_this_machines_listeners_are_own() {
        let at = |id: &str, host: &str| endpoint_target(id.into(), "o", Transport::Ssh, host, 22, vec!["10.0.0.5".parse().unwrap()]);
        let id = listener_target_id("web1", Transport::Ssh, "10.0.0.5".parse().unwrap(), 22);
        assert!(is_own_listener(&at(&id, "10.0.0.5")));
        // The ID must match the address it names.
        assert!(!is_own_listener(&at(&id, "10.0.0.6")));
        assert!(!is_own_listener(&at(&id, "example.org")));
        assert!(!is_own_listener(&at("web1--ssh-22-000000", "10.0.0.5")));
        let probe = crate::scope::probe_target_id("web1", Transport::Ssh, "10.0.0.5", 22, None);
        assert!(!is_own_listener(&at(&probe, "10.0.0.5")));
        assert!(!is_own_listener(&at(&target_id("10.0.0.5", 22), "10.0.0.5")));
        // Snapshots and inventories saved before hostnames identified machines.
        assert!(is_own_listener(&at("this-machine-ssh-22", "127.0.0.1")));
    }

    #[test]
    fn tailscale_status_and_version_parsing() {
        assert_eq!(parse_tailscale_version("1.106.3-tcd47bbd27-g31ea84788"), Some(vec![1, 106, 3]));
        assert_eq!(parse_tailscale_version("1.106.3"), Some(vec![1, 106, 3]));
        assert_eq!(parse_tailscale_version("v1.104.7"), Some(vec![1, 104, 7]));
        assert_eq!(parse_tailscale_version("1.106"), Some(vec![1, 106]));
        assert_eq!(parse_tailscale_version("1"), None);
        assert_eq!(parse_tailscale_version("unknown"), None);

        assert_eq!(
            parse_tailscale_status_json(r#"{"BackendState":"Running","Version":"1.106.3-tcd47bbd27-g31ea84788"}"#),
            Some((true, Some(vec![1, 106, 3]), None))
        );
        assert_eq!(
            parse_tailscale_status_json(
                r#"{"BackendState":"Running","Version":"1.106.4","Peer":{"a":{"Protocol":"wg-v1-ts-pqh-v1"},"b":{"Protocol":"wg-v1"},"c":{}}}"#
            ),
            Some((true, Some(vec![1, 106, 4]), Some(1)))
        );
        assert_eq!(
            parse_tailscale_status_json(r#"{"BackendState":"Stopped","Version":"1.106.3"}"#),
            Some((false, None, None))
        );
        assert_eq!(
            parse_tailscale_status_json(r#"{"BackendState":"Running"}"#),
            Some((true, None, None))
        );
        assert_eq!(parse_tailscale_status_json("not json"), None);
    }
}
