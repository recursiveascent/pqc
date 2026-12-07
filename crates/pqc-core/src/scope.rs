//! Inventory validation and plan construction. The inventory is positive
//! authorization: nothing outside it is read or contacted.

use crate::{H, hash};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv6Addr};
use std::path::{Component, PathBuf};

#[derive(Serialize, Deserialize, Clone, PartialEq, Debug)]
#[serde(deny_unknown_fields)]
pub struct Inventory {
    pub v: u32,
    pub targets: Vec<Target>,
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Debug)]
#[serde(deny_unknown_fields)]
pub struct Target {
    pub id: String,
    pub owner: String,
    pub modes: Vec<Mode>,
    #[serde(default)]
    pub local: Option<LocalSpec>,
    #[serde(default)]
    pub endpoint: Option<Endpoint>,
}

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    Local,
    Active,
    /// Evidence collected elsewhere and imported; never scanned from here.
    Imported,
}

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug)]
#[serde(rename_all = "lowercase")]
pub enum WebServer {
    Nginx,
    Caddy,
    Haproxy,
    Apache,
    Envoy,
    Postgres,
    Redis,
}

/// A web server's main configuration file; includes are followed.
#[derive(Serialize, Deserialize, Clone, PartialEq, Debug)]
#[serde(deny_unknown_fields)]
pub struct WebConfig {
    pub server: WebServer,
    pub config: PathBuf,
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Debug, Default)]
#[serde(deny_unknown_fields)]
pub struct LocalSpec {
    /// Directories or files whose SSH and X.509 material is inspected.
    #[serde(default)]
    pub roots: Vec<PathBuf>,
    /// Certificate bundles or directories whose members are trust anchors.
    #[serde(default)]
    pub trust_stores: Vec<PathBuf>,
    /// Operator-captured `sshd -T` output, the effective server configuration.
    #[serde(default)]
    pub sshd_t: Option<PathBuf>,
    /// Files sshd reads as authorized keys, whatever their names. Symlinks
    /// are followed because sshd follows them.
    #[serde(default)]
    pub authorized_keys: Vec<PathBuf>,
    /// Captured `ssh -G` output: the SSH client's effective configuration.
    #[serde(default)]
    pub ssh_g: Option<PathBuf>,
    /// `sshd -T` settings captured by pqc itself, held in memory so their
    /// location is the same on every scan.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sshd_t_inline: Option<String>,
    /// `ssh -G` settings captured by pqc itself.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssh_g_inline: Option<String>,
    /// WireGuard configuration files (wg-quick format).
    #[serde(default)]
    pub wireguard: Vec<PathBuf>,
    /// Tailscale is running on this machine.
    #[serde(default)]
    pub tailscale: bool,
    /// Running Tailscale version (e.g. `[1, 106, 3]`), when observed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tailscale_version: Option<Vec<u32>>,
    /// Active Tailscale peers observed falling back to classical WireGuard (`wg-v1`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tailscale_classical_peers: Option<u32>,
    /// OpenVPN configuration files (`.conf` / `.ovpn`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub openvpn: Vec<PathBuf>,
    /// strongSwan configuration files (`swanctl.conf` / `ipsec.conf`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub strongswan: Vec<PathBuf>,
    /// Git configuration files (`~/.gitconfig`, `~/.config/git/config`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub git_configs: Vec<PathBuf>,
    /// Web server, proxy, and datastore TLS configurations.
    #[serde(default)]
    pub web: Vec<WebConfig>,
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Debug)]
#[serde(deny_unknown_fields)]
pub struct Endpoint {
    pub transport: Transport,
    pub host: String,
    pub port: u16,
    pub allowed_ips: Vec<IpAddr>,
    #[serde(default)]
    pub sni: Option<String>,
}

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug)]
#[serde(rename_all = "lowercase")]
pub enum Transport {
    Tls,
    Ssh,
}

impl Transport {
    pub fn as_str(self) -> &'static str {
        match self {
            Transport::Tls => "tls",
            Transport::Ssh => "ssh",
        }
    }
}

/// Probe limits frozen into every plan.
#[derive(Serialize, Deserialize, Clone, PartialEq, Debug)]
pub struct Limits {
    pub connect_timeout_ms: u64,
    pub handshake_timeout_ms: u64,
    pub min_start_interval_ms: u64,
    pub max_file_bytes: u64,
    pub max_files_per_root: u64,
    pub max_depth: u32,
}

pub const LIMITS: Limits = Limits {
    connect_timeout_ms: 5_000,
    handshake_timeout_ms: 10_000,
    min_start_interval_ms: 1_000,
    max_file_bytes: 4 << 20,
    max_files_per_root: 10_000,
    max_depth: 6,
};

#[derive(Serialize, Deserialize, Clone, PartialEq, Debug)]
#[serde(deny_unknown_fields)]
pub struct Plan {
    pub targets: Vec<String>,
    pub local: bool,
    pub active: bool,
    pub policy_hash: H,
    pub tls_client: String,
    pub limits: Limits,
}

#[derive(Debug, PartialEq)]
pub struct ScopeError {
    pub code: &'static str,
    pub detail: String,
}

fn err(code: &'static str, detail: impl Into<String>) -> ScopeError {
    ScopeError { code, detail: detail.into() }
}

pub fn valid_id(id: &str) -> bool {
    let b = id.as_bytes();
    !b.is_empty()
        && b.len() <= 63
        && (b[0].is_ascii_lowercase() || b[0].is_ascii_digit())
        && b.iter().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
}

/// ASCII DNS name: lowercase LDH labels, no wildcards, at most 253 octets.
pub fn valid_dns_name(name: &str) -> bool {
    name.len() <= 253
        && !name.is_empty()
        && name.split('.').all(|l| {
            let b = l.as_bytes();
            !b.is_empty()
                && b.len() <= 63
                && b[0] != b'-'
                && b[b.len() - 1] != b'-'
                && b.iter().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
        })
}

fn valid_path(p: &std::path::Path) -> bool {
    p.is_absolute() && !p.components().any(|c| c == Component::ParentDir)
}

impl Inventory {
    pub fn parse(bytes: &[u8]) -> Result<Inventory, ScopeError> {
        let inv: Inventory =
            serde_json::from_slice(bytes).map_err(|e| err("INVALID_INVENTORY", e.to_string()))?;
        inv.validate()?;
        Ok(inv)
    }

    pub fn hash(&self) -> H {
        hash("pqc/inventory/v1", self)
    }

    pub fn validate(&self) -> Result<(), ScopeError> {
        if self.v != 1 {
            return Err(err("UNSUPPORTED_CONTRACT", "inventory v must be 1"));
        }
        let mut seen = BTreeSet::new();
        for t in &self.targets {
            if !valid_id(&t.id) {
                return Err(err("INVALID_TARGET_ID", format!("{:?}", t.id)));
            }
            if !seen.insert(&t.id) {
                return Err(err("DUPLICATE_TARGET_ID", t.id.clone()));
            }
            if t.modes.is_empty() {
                return Err(err("NO_MODES", t.id.clone()));
            }
            let imported = t.modes.contains(&Mode::Imported);
            if imported && t.modes.len() != 1 {
                return Err(err("MODE_SPEC_MISMATCH", format!("{}: imported mode cannot be combined with another", t.id)));
            }
            let wants_local = t.modes.contains(&Mode::Local);
            let wants_active = t.modes.contains(&Mode::Active);
            if wants_local != t.local.is_some() {
                return Err(err("MODE_SPEC_MISMATCH", format!("{}: local mode requires a local spec and vice versa", t.id)));
            }
            // An imported target may record the listener it describes.
            if !imported && wants_active != t.endpoint.is_some() {
                return Err(err("MODE_SPEC_MISMATCH", format!("{}: active mode requires an endpoint and vice versa", t.id)));
            }
            if let Some(l) = &t.local {
                let paths = l
                    .roots
                    .iter()
                    .chain(&l.trust_stores)
                    .chain(&l.sshd_t)
                    .chain(&l.authorized_keys)
                    .chain(&l.ssh_g)
                    .chain(&l.wireguard)
                    .chain(&l.openvpn)
                    .chain(&l.strongswan)
                    .chain(&l.git_configs)
                    .chain(l.web.iter().map(|w| &w.config));
                for p in paths {
                    if !valid_path(p) {
                        return Err(err("INVALID_PATH", format!("{}: {}", t.id, p.display())));
                    }
                }
                let captures = [&l.sshd_t_inline, &l.ssh_g_inline];
                if captures.into_iter().flatten().any(|text| text.len() as u64 > LIMITS.max_file_bytes) {
                    return Err(err("CAPTURE_TOO_LARGE", t.id.clone()));
                }
                if l.tailscale_version.as_ref().is_some_and(|v| v.is_empty() || v.len() > 4) {
                    return Err(err("INVALID_TAILSCALE_VERSION", t.id.clone()));
                }
            }
            if let Some(e) = &t.endpoint {
                let host_ok = e.host.parse::<IpAddr>().is_ok() || valid_dns_name(&e.host);
                if !host_ok {
                    return Err(err("INVALID_HOST", t.id.clone()));
                }
                if e.sni.as_deref().is_some_and(|s| !valid_dns_name(s)) {
                    return Err(err("INVALID_SNI", t.id.clone()));
                }
                if e.port == 0 {
                    return Err(err("INVALID_PORT", t.id.clone()));
                }
                if e.allowed_ips.is_empty() {
                    return Err(err("NO_ALLOWED_IPS", t.id.clone()));
                }
            }
        }
        Ok(())
    }
}

/// Target ID for what is read on a host itself.
pub fn local_target_id(host_id: &str) -> String {
    host_id.to_string()
}

/// Target ID for a listener a host probes on itself.
pub fn listener_target_id(host_id: &str, transport: Transport, ip: IpAddr, port: u16) -> String {
    let t = transport.as_str();
    let tag = &hash("pqc/listener-target/v1", &(host_id, t, ip.to_string(), port))[..6];
    format!("{host_id}--{t}-{port}-{tag}")
}

/// Target ID for a host's endpoint probed from another machine.
pub fn probe_target_id(
    host_id: &str,
    transport: Transport,
    host: &str,
    port: u16,
    sni: Option<&str>,
) -> String {
    let t = transport.as_str();
    let tag = &hash("pqc/probe-target/v1", &(host_id, t, host, port, sni))[..6];
    format!("{host_id}--probe-{t}-{port}-{tag}")
}

/// A host's endpoint to probe, named by the operator.
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
#[serde(deny_unknown_fields)]
pub struct ProbeEndpoint {
    pub transport: Transport,
    pub host: String,
    pub port: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sni: Option<String>,
}

/// Parse `ssh://HOST[:PORT]` or `tls://HOST[:PORT][?sni=NAME]`. The input may
/// hold credentials, so errors never repeat it.
pub fn parse_endpoint_uri(raw: &str) -> Result<ProbeEndpoint, ScopeError> {
    let bad = |detail: &str| err("INVALID_ENDPOINT", detail);
    let (transport, default_port, rest) = if let Some(rest) = raw.strip_prefix("ssh://") {
        (Transport::Ssh, 22, rest)
    } else if let Some(rest) = raw.strip_prefix("tls://") {
        (Transport::Tls, 443, rest)
    } else {
        return Err(bad("endpoint must be ssh://HOST[:PORT] or tls://HOST[:PORT][?sni=NAME]"));
    };
    let (authority, sni) = match rest.split_once('?') {
        None => (rest, None),
        Some((authority, query)) => {
            let sni = query
                .strip_prefix("sni=")
                .filter(|_| transport == Transport::Tls)
                .ok_or_else(|| bad("the only endpoint option is ?sni=NAME, on tls://"))?
                .to_ascii_lowercase();
            if sni.parse::<IpAddr>().is_ok() || !valid_dns_name(&sni) {
                return Err(bad("sni is not a valid host name"));
            }
            (authority, Some(sni))
        }
    };
    let bad_host = || bad("not a valid host name or IP address; write IPv6 addresses as [ADDRESS]");
    let (host, port) = if let Some(v6) = authority.strip_prefix('[') {
        let (ip, port) = v6.split_once(']').ok_or_else(bad_host)?;
        let ip: Ipv6Addr = ip.parse().map_err(|_| bad_host())?;
        (ip.to_string(), port)
    } else {
        let (host, port) = authority.split_at(authority.find(':').unwrap_or(authority.len()));
        let host = host.to_ascii_lowercase();
        if !valid_dns_name(&host) {
            return Err(bad_host());
        }
        (host, port)
    };
    let port = match port.strip_prefix(':') {
        None if port.is_empty() => default_port,
        Some(p) if p.bytes().all(|b| b.is_ascii_digit()) => {
            p.parse().ok().filter(|p| *p != 0).ok_or_else(|| bad("invalid port"))?
        }
        _ => return Err(bad("invalid port")),
    };
    Ok(ProbeEndpoint { transport, host, port, sni })
}

/// Select targets and modes for one acquisition. Imported targets are never
/// selected.
pub fn plan(
    inv: &Inventory,
    only: Option<&str>,
    active: bool,
    policy_hash: &H,
) -> Result<Plan, ScopeError> {
    if let Some(id) = only
        && !inv.targets.iter().any(|t| t.id == id)
    {
        return Err(err("SCOPE_DENIED", format!("target {id} is not in the inventory")));
    }
    let targets: Vec<String> = inv
        .targets
        .iter()
        .filter(|t| only.is_none_or(|id| t.id == id))
        .filter(|t| t.modes.contains(&Mode::Local) || (active && t.modes.contains(&Mode::Active)))
        .map(|t| t.id.clone())
        .collect();
    if targets.is_empty() {
        return Err(err("SCOPE_DENIED", "no target authorizes the requested modes"));
    }
    let authorizes_active = |id: &String| {
        inv.targets.iter().any(|t| &t.id == id && t.modes.contains(&Mode::Active))
    };
    if active && !targets.iter().any(authorizes_active) {
        return Err(err("SCOPE_DENIED", "no selected target authorizes active mode"));
    }
    Ok(Plan {
        targets,
        local: true,
        active,
        policy_hash: policy_hash.clone(),
        tls_client: "rustls-0.23/aws-lc-rs".into(),
        limits: LIMITS,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn inv(json: &str) -> Result<Inventory, ScopeError> {
        Inventory::parse(json.as_bytes())
    }

    #[test]
    fn rejects_wildcards_ranges_and_relative_paths() {
        let wildcard = r#"{"v":1,"targets":[{"id":"a","owner":"o","modes":["active"],
            "endpoint":{"transport":"tls","host":"*.example.org","port":443,"allowed_ips":["192.0.2.1"]}}]}"#;
        assert_eq!(inv(wildcard).unwrap_err().code, "INVALID_HOST");
        let cidr = r#"{"v":1,"targets":[{"id":"a","owner":"o","modes":["active"],
            "endpoint":{"transport":"tls","host":"example.org","port":443,"allowed_ips":["192.0.2.0/24"]}}]}"#;
        assert_eq!(inv(cidr).unwrap_err().code, "INVALID_INVENTORY");
        let rel = r#"{"v":1,"targets":[{"id":"a","owner":"o","modes":["local"],"local":{"roots":["../etc"]}}]}"#;
        assert_eq!(inv(rel).unwrap_err().code, "INVALID_PATH");
        let upper = r#"{"v":1,"targets":[{"id":"A","owner":"o","modes":["local"],"local":{"roots":["/etc"]}}]}"#;
        assert_eq!(inv(upper).unwrap_err().code, "INVALID_TARGET_ID");
    }

    #[test]
    fn active_requires_authorization() {
        let i = inv(r#"{"v":1,"targets":[{"id":"a","owner":"o","modes":["local"],"local":{"roots":["/etc/ssh"]}}]}"#).unwrap();
        assert_eq!(plan(&i, Some("a"), true, &"h".into()).unwrap_err().code, "SCOPE_DENIED");
        assert!(plan(&i, Some("a"), false, &"h".into()).is_ok());
        assert_eq!(plan(&i, None, true, &"h".into()).unwrap_err().code, "SCOPE_DENIED");
    }

    #[test]
    fn tailscale_version_is_optional_and_validated() {
        let old = inv(r#"{"v":1,"targets":[{"id":"a","owner":"o","modes":["local"],"local":{"tailscale":true}}]}"#).unwrap();
        assert_eq!(old.targets[0].local.as_ref().unwrap().tailscale_version, None);
        let with_ver = inv(
            r#"{"v":1,"targets":[{"id":"a","owner":"o","modes":["local"],"local":{"tailscale":true,"tailscale_version":[1,106,3]}}]}"#,
        )
        .unwrap();
        assert_eq!(with_ver.targets[0].local.as_ref().unwrap().tailscale_version, Some(vec![1, 106, 3]));
        let empty_ver = inv(
            r#"{"v":1,"targets":[{"id":"a","owner":"o","modes":["local"],"local":{"tailscale":true,"tailscale_version":[]}}]}"#,
        );
        assert_eq!(empty_ver.unwrap_err().code, "INVALID_TAILSCALE_VERSION");
        let long_ver = inv(
            r#"{"v":1,"targets":[{"id":"a","owner":"o","modes":["local"],"local":{"tailscale":true,"tailscale_version":[1,2,3,4,5]}}]}"#,
        );
        assert_eq!(long_ver.unwrap_err().code, "INVALID_TAILSCALE_VERSION");
    }
}
