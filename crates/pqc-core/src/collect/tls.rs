//! TLS probe matrix: one preferred handshake as positive control, then
//! singleton-group, version-pinned and singleton-signature offers. Each row
//! is a fresh connection with no resumption, no early data, no client
//! credentials, and no application data.

use super::Pacer;
use super::local::x509_key;
use crate::evidence::{Axis, Binding, Check, Evidence, Facts, Outcome, Reason, Role, context};
use crate::policy::Policy;
use crate::scope::LIMITS;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, SupportedKxGroup, WebPkiSupportedAlgorithms, aws_lc_rs};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{AlertDescription, ClientConfig, ClientConnection, DigitallySignedStruct, SignatureScheme};
use std::collections::BTreeSet;
use std::net::{SocketAddr, TcpStream};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// Group codepoints probed as singleton TLS 1.3 offers. Rows the linked
/// client cannot construct are recorded as `CLIENT_UNSUPPORTED`.
const GROUPS: &[u16] = &[4588, 4589, 4587, 514, 513, 512, 29, 23, 24, 25, 30, 256, 257, 258, 259, 260];

/// Singleton signature-scheme offers that expose alternate certificates.
const SCHEMES: &[u16] = &[0x0807, 0x0403, 0x0503, 0x0603, 0x0804, 0x0805, 0x0806, 0x0904, 0x0905, 0x0906];

#[derive(Debug)]
struct Recorder {
    algs: WebPkiSupportedAlgorithms,
    schemes: Vec<SignatureScheme>,
    proved: Mutex<bool>,
}

impl ServerCertVerifier for Recorder {
    // The audit observes what the server presents; it does not decide trust.
    fn verify_server_cert(
        &self,
        _: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        let r = rustls::crypto::verify_tls12_signature(message, cert, dss, &self.algs);
        *self.proved.lock().unwrap() = r.is_ok();
        r
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        let r = rustls::crypto::verify_tls13_signature(message, cert, dss, &self.algs);
        *self.proved.lock().unwrap() = r.is_ok();
        r
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.schemes.clone()
    }
}

struct Row {
    name: String,
    axis: Axis,
    offered: Vec<String>,
    groups: Option<Vec<&'static dyn SupportedKxGroup>>,
    versions: &'static [&'static rustls::SupportedProtocolVersion],
    schemes: Option<Vec<SignatureScheme>>,
}

struct Accepted {
    version: u16,
    group: Option<u16>,
    certs: Vec<CertificateDer<'static>>,
    proved: bool,
}

fn group(code: u16) -> Option<&'static dyn SupportedKxGroup> {
    aws_lc_rs::ALL_KX_GROUPS.iter().copied().find(|g| u16::from(g.name()) == code)
}

fn handshake(addr: SocketAddr, sni: &str, row: &Row) -> Result<Accepted, Outcome> {
    let base = aws_lc_rs::default_provider();
    let algs = base.signature_verification_algorithms;
    let provider = Arc::new(CryptoProvider {
        kx_groups: row.groups.clone().unwrap_or_else(|| base.kx_groups.clone()),
        ..base
    });
    let schemes = row.schemes.clone().unwrap_or_else(|| algs.supported_schemes());
    let recorder = Arc::new(Recorder { algs, schemes, proved: Mutex::new(false) });
    let mut config = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(row.versions)
        .map_err(|_| Outcome::ClientUnsupported)?
        .dangerous()
        .with_custom_certificate_verifier(recorder.clone())
        .with_no_client_auth();
    config.resumption = rustls::client::Resumption::disabled();
    config.enable_early_data = false;
    let name = ServerName::try_from(sni.to_string()).map_err(|_| Outcome::ClientUnsupported)?;
    let mut conn = ClientConnection::new(Arc::new(config), name).map_err(|_| Outcome::ClientUnsupported)?;

    let mut sock = TcpStream::connect_timeout(&addr, Duration::from_millis(LIMITS.connect_timeout_ms))
        .map_err(|_| Outcome::Indeterminate)?;
    let t = Some(Duration::from_millis(LIMITS.handshake_timeout_ms));
    sock.set_read_timeout(t).map_err(|_| Outcome::Indeterminate)?;
    sock.set_write_timeout(t).map_err(|_| Outcome::Indeterminate)?;
    while conn.is_handshaking() {
        if let Err(e) = conn.complete_io(&mut sock) {
            return Err(classify(e));
        }
    }
    let accepted = Accepted {
        version: conn.protocol_version().map(u16::from).unwrap_or(0),
        group: conn.negotiated_key_exchange_group().map(|g| u16::from(g.name())),
        certs: conn.peer_certificates().unwrap_or_default().to_vec(),
        proved: *recorder.proved.lock().unwrap(),
    };
    conn.send_close_notify();
    let _ = conn.complete_io(&mut sock);
    Ok(accepted)
}

/// A generic alert does not identify its cause; only a version alert on a
/// version-pinned offer is an explicit mismatch.
fn classify(e: std::io::Error) -> Outcome {
    match e.get_ref().and_then(|i| i.downcast_ref::<rustls::Error>()) {
        Some(rustls::Error::AlertReceived(AlertDescription::ProtocolVersion)) => Outcome::ExplicitNoMatch,
        Some(rustls::Error::AlertReceived(_)) => Outcome::RejectedOther,
        Some(_) => Outcome::RejectedOther,
        None => match e.kind() {
            std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::UnexpectedEof => Outcome::RejectedOther,
            _ => Outcome::Indeterminate,
        },
    }
}

fn rows(policy: &Policy) -> Vec<Row> {
    let both: &'static [&'static rustls::SupportedProtocolVersion] = rustls::ALL_VERSIONS;
    static V13: &[&rustls::SupportedProtocolVersion] = &[&rustls::version::TLS13];
    static V12: &[&rustls::SupportedProtocolVersion] = &[&rustls::version::TLS12];
    let (v13, v12) = (V13, V12);
    let mut rows = vec![Row {
        name: "preferred".into(),
        axis: Axis::Kex,
        offered: vec![],
        groups: None,
        versions: both,
        schemes: None,
    }];
    for &g in GROUPS {
        rows.push(Row {
            name: format!("tls13-group:{g}"),
            axis: Axis::Kex,
            offered: vec![policy.recognize("tls-group", &g.to_string())],
            // An empty list marks a row this client cannot construct.
            groups: Some(group(g).map(|g| vec![g]).unwrap_or_default()),
            versions: v13,
            schemes: None,
        });
    }
    rows.push(Row {
        name: "tls12".into(),
        axis: Axis::Version,
        offered: vec!["tls-version:771".into()],
        groups: None,
        versions: v12,
        schemes: None,
    });
    for v in [769u16, 770] {
        rows.push(Row {
            name: format!("tls-version:{v}"),
            axis: Axis::Version,
            offered: vec![format!("tls-version:{v}")],
            groups: Some(vec![]), // not constructible with this client
            versions: v12,
            schemes: None,
        });
    }
    let supported = aws_lc_rs::default_provider().signature_verification_algorithms.supported_schemes();
    for &s in SCHEMES {
        let scheme = SignatureScheme::from(s);
        rows.push(Row {
            name: format!("tls13-sig:{s}"),
            axis: Axis::SignatureAlgorithm,
            offered: vec![format!("tls-sig:{s}")],
            groups: if supported.contains(&scheme) { None } else { Some(vec![]) },
            versions: v13,
            schemes: Some(vec![scheme]),
        });
    }
    rows
}

pub(crate) fn probe(target: &str, addr: SocketAddr, sni: &str, policy: &Policy, pacer: &mut Pacer, ev: &mut Evidence) {
    let loc = format!("{addr} sni={sni}");
    let ctx = context("tls-endpoint", &[&addr.to_string(), sni]);
    let mut seen_keys = BTreeSet::new();
    let mut control = false;
    for row in rows(policy) {
        let row_loc = format!("{loc} {}", row.name);
        let outcome = if row.groups.as_ref().is_some_and(Vec::is_empty) {
            Err(Outcome::ClientUnsupported)
        } else if row.name != "preferred" && !control {
            Err(Outcome::NotRun)
        } else {
            pacer.wait();
            handshake(addr, sni, &row)
        };
        match outcome {
            Ok(acc) => {
                if row.name == "preferred" {
                    control = true;
                    ev.cover(target, &ctx, &loc, Check::EndpointProbe, true, true, Reason::Ok);
                }
                let offer = |axis, selected: String| Facts::Offer {
                    row: row.name.clone(),
                    axis,
                    offered: row.offered.clone(),
                    selected: Some(selected),
                    outcome: Outcome::Accepted,
                };
                ev.observe(target, &ctx, &row_loc, Role::TlsVersion, offer(Axis::Version, policy.recognize("tls-version", &acc.version.to_string())));
                if let Some(g) = acc.group {
                    ev.observe(target, &ctx, &row_loc, Role::TlsKex, offer(Axis::Kex, policy.recognize("tls-group", &g.to_string())));
                }
                for (i, der) in acc.certs.iter().enumerate() {
                    let role = if i == 0 { Role::TlsLeaf } else { Role::TlsChain };
                    let binding = if i == 0 && acc.proved { Binding::ProvedPossession } else { Binding::Presented };
                    match x509_key(policy, der) {
                        Some(k) => {
                            if seen_keys.insert((k.fingerprint.clone(), i == 0)) {
                                let set = (i == 0).then(|| ctx.clone());
                                ev.observe(target, &ctx, &format!("{row_loc} cert#{}", i + 1), role, Facts::Key {
                                    algorithm: k.algorithm,
                                    bits: k.bits,
                                    fingerprint: k.fingerprint,
                                    binding,
                                    set,
                                });
                            }
                        }
                        None => ev.cover(target, &ctx, &row_loc, Check::ArtifactParse, false, false, Reason::ParseError),
                    }
                }
            }
            Err(outcome) => {
                if row.name == "preferred" {
                    ev.cover(target, &ctx, &loc, Check::EndpointProbe, true, false, Reason::HandshakeFailed);
                }
                ev.observe(target, &ctx, &row_loc, Role::TlsKex, Facts::Offer {
                    row: row.name.clone(),
                    axis: row.axis,
                    offered: row.offered.clone(),
                    selected: None,
                    outcome,
                });
            }
        }
    }
}
