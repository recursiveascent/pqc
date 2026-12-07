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
