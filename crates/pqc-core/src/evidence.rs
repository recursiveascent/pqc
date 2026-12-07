//! Normalized evidence: what a client, host, file or store exposed.
//!
//! Algorithm identifiers are always catalog ids produced by
//! `Policy::recognize`; raw remote strings never reach these types.

use crate::scope::Target;
use crate::{H, hash};
use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug, Hash)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Role {
    SshUserAuth,
    SshKnownHost,
    SshHostCa,
    SshHostKey,
    SshClientKey,
    /// Key exchange methods this machine's SSH client offers, in order.
    SshClientKex,
    /// CA keys sshd trusts to sign user certificates.
    SshUserCa,
    SshKex,
    TlsKex,
    TlsVersion,
    TlsLeaf,
    TlsChain,
    X509Anchor,
    X509Cert,
    /// age identities that decrypt files at rest.
    FileEncryptionKey,
    /// Keys configured for Git commit/tag signing.
    GitSigningKey,
    /// OpenPGP / Sequoia / GnuPG keys.
    OpenPgpKey,
    /// Self-managed VPN tunnel key exchange (WireGuard, OpenVPN, strongSwan).
    VpnKex,
    /// Vendor-managed VPN tunnel key exchange (Tailscale).
    ManagedVpnKex,
    Software,
}

impl Role {
    /// Trust this machine extends to keys other parties control (servers
    /// pinned in known_hosts, trust-store anchors). Fixing them starts with
    /// someone else, so they do not block the gate unless strict.
    pub fn depends_on_others(self) -> bool {
        matches!(self, Role::SshKnownHost | Role::SshHostCa | Role::X509Anchor)
    }
}

/// How a key relates to the relying party that would accept it.
#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Binding {
    /// Listed in an acceptance file or trust store.
    Accepted,
    /// Named by effective server configuration.
    Configured,
    /// Advertised by a live peer.
    Advertised,
    /// A live peer proved possession in a verified handshake signature.
    ProvedPossession,
    /// Sent by a peer without path validation.
    Presented,
    /// Key material on disk with no observed relying party.
    Unbound,
    /// Explicitly revoked by the relying party.
    Revoked,
}

impl Binding {
    pub fn is_accepted(self) -> bool {
        matches!(
            self,
            Binding::Accepted | Binding::Configured | Binding::Advertised | Binding::ProvedPossession
        )
    }
}

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Outcome {
    Accepted,
    Advertised,
    Configured,
    ExplicitNoMatch,
    RejectedOther,
    Indeterminate,
    ClientUnsupported,
    NotRun,
}

impl Outcome {
    pub fn is_accepted(self) -> bool {
        matches!(self, Outcome::Accepted | Outcome::Advertised | Outcome::Configured)
    }
}

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Axis {
    Kex,
    Version,
    /// Host or user public-key signature algorithm a server will use or accept.
    SignatureAlgorithm,
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Debug)]
#[serde(tag = "kind", rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Facts {
    Key {
        algorithm: String,
        bits: Option<u32>,
        fingerprint: H,
        binding: Binding,
        /// Trust set this key belongs to; any weak member weakens the set.
        set: Option<H>,
    },
    Offer {
        row: String,
        axis: Axis,
        offered: Vec<String>,
        selected: Option<String>,
        outcome: Outcome,
    },
    Software {
        product: String,
        version: Vec<u32>,
        provenance: String,
    },
}

impl Facts {
    pub fn software(product: SoftwareProduct, version: Vec<u32>, provenance: SoftwareProvenance) -> Facts {
        Facts::Software { product: product.as_str().into(), version, provenance: provenance.as_str().into() }
    }
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Debug)]
#[serde(deny_unknown_fields)]
pub struct Observation {
    pub id: H,
    pub target: String,
    pub context: H,
    /// Local path (with line) or `ip:port` of the endpoint. Operator-controlled.
    pub locator: String,
    pub role: Role,
    pub facts: Facts,
}

impl Observation {
    /// Observed by an active probe rather than read from local files.
    pub fn is_network(&self) -> bool {
        matches!(self.role, Role::TlsKex | Role::TlsVersion | Role::TlsLeaf | Role::TlsChain)
            || matches!(&self.facts, Facts::Offer { row, .. } if row == "ssh-kexinit")
            || matches!(&self.facts, Facts::Key { binding: Binding::ProvedPossession | Binding::Presented, .. })
    }
}

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Check {
    RootRead,
    FileRead,
    ArtifactParse,
    EndpointProbe,
    ProbeRow,
    Scope,
    Algorithm,
}

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Reason {
    Ok,
    NotFound,
    AccessDenied,
    ScopeDenied,
    TooLarge,
    BudgetExhausted,
    ParseError,
    UnsupportedFormat,
    EncryptedAlgorithmUnknown,
    OuterPublicUnverified,
    ConnectFailed,
    Timeout,
    ProtocolError,
    HandshakeFailed,
    ClientUnsupported,
    UnrecognizedAlgorithm,
    /// Keys come from a command (e.g. AuthorizedKeysCommand) pqc does not run.
    DynamicSource,
    /// Nothing was declared for this target to examine.
    NothingToExamine,
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Debug)]
#[serde(deny_unknown_fields)]
pub struct Coverage {
    pub id: H,
    pub target: String,
    pub context: H,
    pub locator: String,
    pub check: Check,
    pub required: bool,
    pub complete: bool,
    pub reason: Reason,
}

impl Coverage {
    pub fn gap(&self) -> bool {
        self.required && !self.complete
    }
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Debug)]
#[serde(deny_unknown_fields)]
pub struct Snapshot {
    pub scope_hash: H,
    pub plan_hash: H,
    pub evidence_hash: H,
    pub targets: Vec<Target>,
    pub observations: Vec<Observation>,
    pub coverage: Vec<Coverage>,
}

impl Snapshot {
    /// Sort and hash collected evidence. Collector completion order does not
    /// affect the result.
    pub fn seal(
        scope_hash: H,
        plan_hash: H,
        targets: Vec<Target>,
        mut ev: Evidence,
    ) -> Snapshot {
        ev.observations.sort_by(|a, b| a.id.cmp(&b.id));
        ev.observations.dedup_by(|a, b| a.id == b.id);
        ev.coverage.sort_by(|a, b| a.id.cmp(&b.id));
        ev.coverage.dedup_by(|a, b| a.id == b.id);
        let evidence_hash = hash("pqc/evidence/v1", &(&ev.observations, &ev.coverage));
        Snapshot {
            scope_hash,
            plan_hash,
            evidence_hash,
            targets,
            observations: ev.observations,
            coverage: ev.coverage,
        }
    }

    pub fn partial(&self) -> bool {
        self.coverage.iter().any(Coverage::gap)
    }
}

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug)]
#[serde(rename_all = "lowercase")]
pub enum OsKind { Linux, Macos, Freebsd, Openbsd, Windows, Other }

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug)]
#[serde(rename_all = "lowercase")]
pub enum ArchKind { X86_64, Aarch64, Other }

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug)]
#[serde(rename_all = "snake_case")]
pub enum InitSystem { Systemd, Launchd, Openrc, BsdRc, Unknown }

/// What remediation advice needs to know about an examined machine.
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
#[serde(deny_unknown_fields)]
pub struct HostFacts {
    pub hostname: String,
    pub os: OsKind,
    pub arch: ArchKind,
    pub is_root: bool,
    pub init_system: InitSystem,
    /// A system-wide policy (macOS `crypto.conf`, RHEL crypto-policies) sets
    /// SSH algorithms.
    pub crypto_policies: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub home_dir: Option<String>,
}

impl HostFacts {
    /// Facts about the machine pqc is running on.
    pub fn local(hostname: String, is_root: bool) -> HostFacts {
        let exists = |p: &str| std::path::Path::new(p).exists();
        let os = match std::env::consts::OS {
            "linux" => OsKind::Linux,
            "macos" => OsKind::Macos,
            "freebsd" => OsKind::Freebsd,
            "openbsd" => OsKind::Openbsd,
            "windows" => OsKind::Windows,
            _ => OsKind::Other,
        };
        let arch = match std::env::consts::ARCH {
            "x86_64" => ArchKind::X86_64,
            "aarch64" => ArchKind::Aarch64,
            _ => ArchKind::Other,
        };
        let init_system = match os {
            OsKind::Macos => InitSystem::Launchd,
            OsKind::Freebsd | OsKind::Openbsd => InitSystem::BsdRc,
            OsKind::Linux if exists("/run/systemd/system") => InitSystem::Systemd,
            OsKind::Linux if exists("/run/openrc") => InitSystem::Openrc,
            _ => InitSystem::Unknown,
        };
        HostFacts {
            hostname,
            os,
            arch,
            is_root,
            init_system,
            crypto_policies: exists("/etc/ssh/crypto.conf") || exists("/etc/crypto-policies/state/current"),
            home_dir: std::env::var("HOME").ok().filter(|h| h.starts_with('/') && !h.chars().any(char::is_control)),
        }
    }
}

/// The software whose configuration or files an observation came from.
#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ObservationSource {
    OpensshServer, OpensshClient, X509Store, X509File, WebNginx, WebCaddy,
    WebHaproxy, WebApache, WebEnvoy, DbPostgres, DbRedis, VpnWireguard,
    VpnOpenvpn, VpnStrongswan, VpnTailscale, AgeSops, GitSigning, Openpgp,
    ListenerProbe,
}

/// Whether a key file holds the private key or only names the public one.
#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum KeyMaterial { PrivateKeyContainer, PublicOnlyReference }

/// Ties a server configuration to the listener it governs.
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
#[serde(deny_unknown_fields)]
pub struct ServiceBinding {
    pub listener_index: Option<usize>,
    pub source: ObservationSource,
    pub port: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sni: Option<String>,
    pub default_server: bool,
    pub ambiguous: bool,
}

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug)]
pub enum SoftwareProduct {
    #[serde(rename = "OPENSSH")] Openssh,
    #[serde(rename = "DEBIAN")] Debian,
    #[serde(rename = "TAILSCALE")] Tailscale,
    #[serde(rename = "TAILSCALE_CLASSICAL_PEERS")] TailscaleClassicalPeers,
}

impl SoftwareProduct {
    pub fn as_str(self) -> &'static str {
        match self {
            SoftwareProduct::Openssh => "OPENSSH",
            SoftwareProduct::Debian => "DEBIAN",
            SoftwareProduct::Tailscale => "TAILSCALE",
            SoftwareProduct::TailscaleClassicalPeers => "TAILSCALE_CLASSICAL_PEERS",
        }
    }
}

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug)]
pub enum SoftwareProvenance {
    #[serde(rename = "SELF_REPORTED")] SelfReported,
    #[serde(rename = "tailscale-status")] TailscaleStatus,
}

impl SoftwareProvenance {
    pub fn as_str(self) -> &'static str {
        match self {
            SoftwareProvenance::SelfReported => "SELF_REPORTED",
            SoftwareProvenance::TailscaleStatus => "tailscale-status",
        }
    }
}

pub fn context(kind: &str, parts: &[&str]) -> H {
    hash("pqc/context/v1", &(kind, parts))
}

/// Accumulates observations and coverage records during collection.
#[derive(Default, Debug)]
pub struct Evidence {
    pub observations: Vec<Observation>,
    pub coverage: Vec<Coverage>,
}

impl Evidence {
    pub fn observe(&mut self, target: &str, context: &H, locator: &str, role: Role, facts: Facts) -> H {
        let mut o = Observation {
            id: String::new(),
            target: target.to_string(),
            context: context.clone(),
            locator: locator.to_string(),
            role,
            facts,
        };
        o.id = hash("pqc/observation/v1", &o);
        let id = o.id.clone();
        self.observations.push(o);
        id
    }

    #[allow(clippy::too_many_arguments)]
    pub fn cover(
        &mut self,
        target: &str,
        context: &H,
        locator: &str,
        check: Check,
        required: bool,
        complete: bool,
        reason: Reason,
    ) {
        let mut c = Coverage {
            id: String::new(),
            target: target.to_string(),
            context: context.clone(),
            locator: locator.to_string(),
            check,
            required,
            complete,
            reason,
        };
        c.id = hash("pqc/coverage/v1", &c);
        self.coverage.push(c);
    }
}
