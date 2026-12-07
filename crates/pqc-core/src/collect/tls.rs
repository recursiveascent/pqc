//! TLS probe matrix: one preferred handshake as positive control, then
//! singleton-group, version-pinned and singleton-signature offers. Each row
//! is a fresh connection with no resumption, no early data, no client
//! credentials, and no application data. Group and version rows rustls
//! cannot construct are probed with a raw ClientHello that stops at the
//! server's first reply.

use super::local::x509_key;
use super::{PerIpPacer, Timed};
use crate::evidence::{Axis, Binding, Check, Evidence, Facts, Outcome, Reason, Role, context};
use crate::policy::Policy;
use crate::scope::LIMITS;
use rustls::client::WebPkiServerVerifier;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, SupportedKxGroup, WebPkiSupportedAlgorithms, aws_lc_rs};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{AlertDescription, ClientConfig, ClientConnection, DigitallySignedStruct, RootCertStore, SignatureScheme};
use std::collections::BTreeSet;
use std::io::{self, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// Group codepoints probed as singleton TLS 1.3 offers. Groups rustls
/// cannot construct go through the raw prober.
const GROUPS: &[u16] = &[4588, 4589, 4587, 514, 513, 512, 29, 23, 24, 25, 30, 256, 257, 258, 259, 260];

/// Singleton signature-scheme offers that expose alternate certificates.
const SCHEMES: &[u16] = &[0x0807, 0x0403, 0x0503, 0x0603, 0x0804, 0x0805, 0x0806, 0x0904, 0x0905, 0x0906];

/// System trust bundles, first existing file wins.
const TRUST_BUNDLES: &[&str] = &[
    "/etc/ssl/cert.pem",
    "/etc/ssl/certs/ca-certificates.crt",
    "/etc/pki/tls/certs/ca-bundle.crt",
    "/etc/ssl/ca-bundle.pem",
];

/// Path validator over the system trust store, or `None` when no bundle
/// loads; presented chains then stay unvalidated.
fn trust() -> Option<Arc<WebPkiServerVerifier>> {
    let path = TRUST_BUNDLES.iter().find(|p| std::path::Path::new(p).exists())?;
    let mut roots = RootCertStore::empty();
    roots.add_parsable_certificates(CertificateDer::pem_file_iter(path).ok()?.flatten());
    WebPkiServerVerifier::builder_with_provider(Arc::new(roots), Arc::new(aws_lc_rs::default_provider()))
        .build()
        .ok()
}

#[derive(Debug)]
struct Recorder {
    algs: WebPkiSupportedAlgorithms,
    schemes: Vec<SignatureScheme>,
    proved: Mutex<bool>,
    trust: Option<Arc<WebPkiServerVerifier>>,
    path_valid: Mutex<bool>,
}

impl ServerCertVerifier for Recorder {
    // The audit records whether a relying party would accept the path; the
    // handshake proceeds either way so the presented keys are observed.
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        name: &ServerName<'_>,
        ocsp: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        if let Some(t) = &self.trust {
            *self.path_valid.lock().unwrap() = t.verify_server_cert(end_entity, intermediates, name, ocsp, now).is_ok();
        }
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
    raw: Option<Raw>,
}

struct Accepted {
    version: u16,
    group: Option<u16>,
    certs: Vec<CertificateDer<'static>>,
    proved: bool,
    /// The presented chain validated against the system trust store.
    path_valid: bool,
}

/// A failed row: its outcome, and the coverage reason if indeterminate.
type Failed = (Outcome, Reason);

/// The raw subject and issuer names a certificate carries.
fn names(der: &CertificateDer<'_>) -> Option<(Vec<u8>, Vec<u8>)> {
    let (_, c) = x509_parser::parse_x509_certificate(der.as_ref()).ok()?;
    Some((c.subject().as_raw().to_vec(), c.issuer().as_raw().to_vec()))
}

/// Bindings for a peer's certificate list. RFC 8446 lets a server append
/// certificates that are not on the validation path, so only the leaf and the
/// certificates that issue it upward may claim acceptance; the rest stay
/// merely presented.
fn bindings(proved: bool, path_valid: bool, chain: &[Option<(Vec<u8>, Vec<u8>)>]) -> Vec<Binding> {
    // Trace subject == current issuer from the leaf upward; `linked` also
    // stops a cycle from looping.
    let mut linked = vec![false; chain.len()];
    if let Some(leaf) = linked.first_mut() {
        *leaf = true;
    }
    let mut cur = 0;
    while let Some(Some((_, issuer))) = chain.get(cur) {
        match (1..chain.len()).find(|&j| !linked[j] && chain[j].as_ref().is_some_and(|(s, _)| s == issuer)) {
            Some(j) => {
                linked[j] = true;
                cur = j;
            }
            None => break,
        }
    }
    (0..chain.len())
        .map(|i| match i {
            0 if proved => Binding::ProvedPossession,
            _ if path_valid && linked[i] => Binding::Accepted,
            _ => Binding::Presented,
        })
        .collect()
}

fn group(code: u16) -> Option<&'static dyn SupportedKxGroup> {
    aws_lc_rs::ALL_KX_GROUPS.iter().copied().find(|g| u16::from(g.name()) == code)
}

/// Groups offered by rows not pinned to one group. ML-KEM-1024 lets a
/// server that accepts only that group complete those handshakes.
fn preferred_groups(base: &CryptoProvider) -> Vec<&'static dyn SupportedKxGroup> {
    let mut groups = base.kx_groups.clone();
    groups.extend(group(514));
    groups
}

fn io_reason(e: &io::Error) -> Reason {
    match e.kind() {
        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock => Reason::Timeout,
        io::ErrorKind::ConnectionRefused => Reason::ConnectFailed,
        _ => Reason::ProtocolError,
    }
}

fn connect(addr: SocketAddr, limit: Duration) -> Result<Timed, Failed> {
    let fail = |e: io::Error| (Outcome::Indeterminate, io_reason(&e));
    let sock = TcpStream::connect_timeout(&addr, Duration::from_millis(LIMITS.connect_timeout_ms)).map_err(fail)?;
    Ok(Timed::new(sock, limit))
}

fn handshake(
    addr: SocketAddr,
    sni: &str,
    row: &Row,
    trust: Option<&Arc<WebPkiServerVerifier>>,
    limit: Duration,
) -> Result<Accepted, Failed> {
    const UNSUPPORTED: Failed = (Outcome::ClientUnsupported, Reason::ClientUnsupported);
    let base = aws_lc_rs::default_provider();
    let algs = base.signature_verification_algorithms;
    let provider = Arc::new(CryptoProvider {
        kx_groups: row.groups.clone().unwrap_or_else(|| preferred_groups(&base)),
        ..base
    });
    let schemes = row.schemes.clone().unwrap_or_else(|| algs.supported_schemes());
    let recorder = Arc::new(Recorder {
        algs,
        schemes,
        proved: Mutex::new(false),
        trust: trust.cloned(),
        path_valid: Mutex::new(false),
    });
    let mut config = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(row.versions)
        .map_err(|_| UNSUPPORTED)?
        .dangerous()
        .with_custom_certificate_verifier(recorder.clone())
        .with_no_client_auth();
    config.resumption = rustls::client::Resumption::disabled();
    config.enable_early_data = false;
    let name = ServerName::try_from(sni.to_string()).map_err(|_| UNSUPPORTED)?;
    let mut conn = ClientConnection::new(Arc::new(config), name).map_err(|_| UNSUPPORTED)?;

    let mut sock = connect(addr, limit)?;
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
        path_valid: *recorder.path_valid.lock().unwrap(),
    };
    conn.send_close_notify();
    let _ = conn.complete_io(&mut sock);
    Ok(accepted)
}

/// A generic alert does not identify its cause; only a version alert on a
/// version-pinned offer is an explicit mismatch.
fn classify(e: io::Error) -> Failed {
    let outcome = match e.get_ref().and_then(|i| i.downcast_ref::<rustls::Error>()) {
        Some(rustls::Error::AlertReceived(AlertDescription::ProtocolVersion)) => Outcome::ExplicitNoMatch,
        Some(_) => Outcome::RejectedOther,
        None => match e.kind() {
            io::ErrorKind::ConnectionReset | io::ErrorKind::UnexpectedEof => Outcome::RejectedOther,
            _ => Outcome::Indeterminate,
        },
    };
    (outcome, io_reason(&e))
}

/// A row probed with a hand-built ClientHello: a TLS 1.3 group, or a legacy
/// protocol version.
#[derive(Clone, Copy, Debug)]
enum Raw {
    Group(u16),
    Version(u16),
}

/// RFC 8446 §4.1.3: a ServerHello with this random is a HelloRetryRequest.
const HRR_RANDOM: [u8; 32] = [
    0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91, 0xc2, 0xa2, 0x11, 0x16, 0x7a,
    0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
];

/// Signature schemes offered by raw ClientHellos; broad so no server
/// rejects the hello for lack of a usable certificate signature.
const RAW_SIGS: &[u16] = &[
    0x0403, 0x0503, 0x0603, 0x0804, 0x0805, 0x0806, 0x0807, 0x0808, 0x0809, 0x080a, 0x080b, 0x0401, 0x0501, 0x0601, 0x0904,
    0x0905, 0x0906, 0x0203, 0x0201,
];

const MAX_RECORD: usize = 1 << 14;

/// Append `body` prefixed by its length in `width` big-endian bytes.
fn put(out: &mut Vec<u8>, width: usize, body: &[u8]) {
    out.extend_from_slice(&body.len().to_be_bytes()[size_of::<usize>() - width..]);
    out.extend_from_slice(body);
}

fn put_u16s(out: &mut Vec<u8>, width: usize, v: &[u16]) {
    put(out, width, &v.iter().flat_map(|x| x.to_be_bytes()).collect::<Vec<_>>());
}

fn ext(out: &mut Vec<u8>, typ: u16, body: &[u8]) {
    out.extend_from_slice(&typ.to_be_bytes());
    put(out, 2, body);
}

/// One ClientHello record. Group probes offer TLS 1.3 only with an empty
/// key_share, so a server supporting the group must answer with a
/// HelloRetryRequest naming it. Version probes are legacy hellos pinned to
/// the probed version.
fn client_hello(raw: Raw, sni: &str, random: &[u8; 32], session_id: &[u8; 32]) -> Vec<u8> {
    let mut exts = vec![];
    // RFC 6066 forbids IP literals in server_name.
    if sni.parse::<IpAddr>().is_err() {
        let mut name = vec![0];
        put(&mut name, 2, sni.as_bytes());
        let mut list = vec![];
        put(&mut list, 2, &name);
        ext(&mut exts, 0, &list);
    }
    let mut sigs = vec![];
    put_u16s(&mut sigs, 2, RAW_SIGS);
    ext(&mut exts, 13, &sigs);
    let mut groups = vec![];
    let (version, suites): (u16, &[u16]) = match raw {
        Raw::Group(g) => {
            put_u16s(&mut groups, 2, &[g]);
            ext(&mut exts, 10, &groups);
            ext(&mut exts, 43, &[2, 3, 4]);
            ext(&mut exts, 51, &[0, 0]);
            (0x0303, &[0x1301, 0x1302, 0x1303])
        }
        Raw::Version(v) => {
            put_u16s(&mut groups, 2, &[29, 23, 24, 25]);
            ext(&mut exts, 10, &groups);
            ext(&mut exts, 11, &[1, 0]);
            (v, &[0xc013, 0xc014, 0xc009, 0xc00a, 0x002f, 0x0035, 0x000a])
        }
    };
    let mut body = version.to_be_bytes().to_vec();
    body.extend_from_slice(random);
    put(&mut body, 1, session_id);
    put_u16s(&mut body, 2, suites);
    body.extend_from_slice(&[1, 0]);
    put(&mut body, 2, &exts);
    let mut hs = vec![1];
    put(&mut hs, 3, &body);
    let mut record = vec![22, 3, 1];
    put(&mut record, 2, &hs);
    record
}

/// Read the server's first reply: one alert or other record, or a complete
/// handshake message reassembled from at most 16 records. Records and the
/// reassembled message are capped at 16 KiB.
fn read_reply(r: &mut impl Read) -> io::Result<(u8, Vec<u8>)> {
    let bad = || io::Error::from(io::ErrorKind::InvalidData);
    let mut first = None;
    let mut buf = vec![];
    for _ in 0..16 {
        let mut hdr = [0u8; 5];
        r.read_exact(&mut hdr)?;
        let len = usize::from(u16::from_be_bytes([hdr[3], hdr[4]]));
        if len > MAX_RECORD || *first.get_or_insert(hdr[0]) != hdr[0] {
            return Err(bad());
        }
        let start = buf.len();
        buf.resize(start + len, 0);
        r.read_exact(&mut buf[start..])?;
        if hdr[0] != 22 {
            return Ok((hdr[0], buf));
        }
        if let [_, a, b, c, ..] = buf[..] {
            let need = 4 + u32::from_be_bytes([0, a, b, c]) as usize;
            if need > MAX_RECORD {
                return Err(bad());
            }
            if buf.len() >= need {
                buf.truncate(need);
                return Ok((22, buf));
            }
        }
    }
    Err(bad())
}

fn take<'a>(b: &mut &'a [u8], n: usize) -> Option<&'a [u8]> {
    let (head, rest) = b.split_at_checked(n)?;
    *b = rest;
    Some(head)
}

fn take_vec<'a>(b: &mut &'a [u8], width: usize) -> Option<&'a [u8]> {
    let len = take(b, width)?.iter().fold(0usize, |n, &x| n << 8 | usize::from(x));
    take(b, len)
}

fn u16_at(b: &[u8]) -> Option<u16> {
    Some(u16::from_be_bytes(b.get(..2)?.try_into().ok()?))
}

/// `Some(Accepted)` when the ServerHello (or HelloRetryRequest) selects
/// exactly what the row offered; `None` for anything else.
fn server_hello(raw: Raw, msg: &[u8]) -> Option<Outcome> {
    let mut m = msg;
    take(&mut m, 1)?;
    let mut b = take_vec(&mut m, 3)?;
    let legacy_version = u16_at(take(&mut b, 2)?)?;
    let hrr = take(&mut b, 32)? == HRR_RANDOM;
    take_vec(&mut b, 1)?;
    take(&mut b, 3)?;
    let mut exts = if b.is_empty() { b } else { take_vec(&mut b, 2)? };
    let (mut version, mut share) = (legacy_version, None);
    while !exts.is_empty() {
        let typ = u16_at(take(&mut exts, 2)?)?;
        let data = take_vec(&mut exts, 2)?;
        match typ {
            43 => version = u16_at(data)?,
            51 => share = Some(data),
            _ => {}
        }
    }
    let ok = match raw {
        Raw::Group(g) => {
            let share = share?;
            // A HelloRetryRequest names only the group; a ServerHello also
            // carries the server's share.
            version == 0x0304 && u16_at(share)? == g && if hrr { share.len() == 2 } else { share.len() > 4 }
        }
        Raw::Version(v) => !hrr && version == v,
    };
    ok.then_some(Outcome::Accepted)
}

/// Judge the reply to a raw ClientHello. `Err` is indeterminate.
fn answer(raw: Raw, r: &mut impl Read) -> Result<Outcome, Reason> {
    let (typ, msg) = read_reply(r).map_err(|e| io_reason(&e))?;
    match (typ, &msg[..]) {
        // handshake_failure, illegal_parameter, protocol_version
        (21, [_, 40 | 47 | 70, ..]) => Ok(Outcome::ExplicitNoMatch),
        (22, [2, ..]) => server_hello(raw, &msg).ok_or(Reason::ProtocolError),
        _ => Err(Reason::ProtocolError),
    }
}

fn raw_probe(addr: SocketAddr, sni: &str, raw: Raw, limit: Duration) -> Result<Accepted, Failed> {
    let mut nonce = [0u8; 64];
    aws_lc_rs::default_provider()
        .secure_random
        .fill(&mut nonce)
        .map_err(|_| (Outcome::ClientUnsupported, Reason::ClientUnsupported))?;
    let (random, session_id) = nonce.split_at(32);
    let hello = client_hello(raw, sni, random.try_into().unwrap(), session_id.try_into().unwrap());
    let mut sock = connect(addr, limit)?;
    sock.write_all(&hello).map_err(|e| (Outcome::Indeterminate, io_reason(&e)))?;
    match answer(raw, &mut sock) {
        Ok(Outcome::Accepted) => Ok(match raw {
            Raw::Group(g) => Accepted { version: 0x0304, group: Some(g), certs: vec![], proved: false, path_valid: false },
            Raw::Version(v) => Accepted { version: v, group: None, certs: vec![], proved: false, path_valid: false },
        }),
        Ok(o) => Err((o, Reason::HandshakeFailed)),
        Err(reason) => Err((Outcome::Indeterminate, reason)),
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
        raw: None,
    }];
    for &g in GROUPS {
        rows.push(Row {
            name: format!("tls13-group:{g}"),
            axis: Axis::Kex,
            offered: vec![policy.recognize("tls-group", &g.to_string())],
            groups: group(g).map(|g| vec![g]),
            versions: v13,
            schemes: None,
            raw: group(g).is_none().then_some(Raw::Group(g)),
        });
    }
    rows.push(Row {
        name: "tls12".into(),
        axis: Axis::Version,
        offered: vec!["tls-version:771".into()],
        groups: None,
        versions: v12,
        schemes: None,
        raw: None,
    });
    for v in [769u16, 770] {
        rows.push(Row {
            name: format!("tls-version:{v}"),
            axis: Axis::Version,
            offered: vec![format!("tls-version:{v}")],
            groups: None,
            versions: v12,
            schemes: None,
            raw: Some(Raw::Version(v)),
        });
    }
    let supported = aws_lc_rs::default_provider().signature_verification_algorithms.supported_schemes();
    for &s in SCHEMES {
        let scheme = SignatureScheme::from(s);
        rows.push(Row {
            name: format!("tls13-sig:{s}"),
            axis: Axis::SignatureAlgorithm,
            offered: vec![format!("tls-sig:{s}")],
            // An empty list marks a row this client cannot construct.
            groups: if supported.contains(&scheme) { None } else { Some(vec![]) },
            versions: v13,
            schemes: Some(vec![scheme]),
            raw: None,
        });
    }
    rows
}

pub(crate) fn probe(target: &str, addr: SocketAddr, sni: &str, policy: &Policy, pacer: &PerIpPacer, ev: &mut Evidence) {
    probe_within(target, addr, sni, policy, pacer, ev, Duration::from_millis(LIMITS.handshake_timeout_ms));
}

/// `probe` with an explicit total handshake budget, so tests need not wait
/// out the production limit.
pub(crate) fn probe_within(
    target: &str,
    addr: SocketAddr,
    sni: &str,
    policy: &Policy,
    pacer: &PerIpPacer,
    ev: &mut Evidence,
    limit: Duration,
) {
    let loc = format!("{addr} sni={sni}");
    let ctx = context("tls-endpoint", &[&addr.to_string(), sni]);
    let mut seen_keys = BTreeSet::new();
    let trust = trust();
    for row in rows(policy) {
        let row_loc = format!("{loc} {}", row.name);
        let outcome = if let Some(raw) = row.raw {
            pacer.wait_for(addr.ip());
            raw_probe(addr, sni, raw, limit)
        } else if row.groups.as_ref().is_some_and(Vec::is_empty) {
            Err((Outcome::ClientUnsupported, Reason::ClientUnsupported))
        } else {
            pacer.wait_for(addr.ip());
            handshake(addr, sni, &row, trust.as_ref(), limit)
        };
        match outcome {
            Ok(acc) => {
                if row.name == "preferred" {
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
                let chain: Vec<_> = acc.certs.iter().map(|d| names(d)).collect();
                let link = bindings(acc.proved, acc.path_valid, &chain);
                for (i, der) in acc.certs.iter().enumerate() {
                    let role = if i == 0 { Role::TlsLeaf } else { Role::TlsChain };
                    let binding = link[i];
                    match x509_key(policy, der) {
                        Some(k) => {
                            if seen_keys.insert((k.fingerprint.clone(), i == 0, binding.is_accepted())) {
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
            Err((outcome, reason)) => {
                if row.name == "preferred" {
                    ev.cover(target, &ctx, &loc, Check::EndpointProbe, true, false, Reason::HandshakeFailed);
                }
                if outcome == Outcome::Indeterminate {
                    ev.cover(target, &ctx, &row_loc, Check::ProbeRow, true, false, reason);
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

#[cfg(test)]
mod tests {
    use super::*;

    fn has(hay: &[u8], needle: &[u8]) -> bool {
        hay.windows(needle.len()).any(|w| w == needle)
    }

    fn record(typ: u8, payload: &[u8]) -> Vec<u8> {
        let mut r = vec![typ, 3, 3];
        put(&mut r, 2, payload);
        r
    }

    fn hello(version: u16, random: [u8; 32], exts: &[u8]) -> Vec<u8> {
        let mut body = version.to_be_bytes().to_vec();
        body.extend_from_slice(&random);
        put(&mut body, 1, &[7; 32]);
        body.extend_from_slice(&[0x13, 0x01, 0]);
        if !exts.is_empty() {
            put(&mut body, 2, exts);
        }
        let mut hs = vec![2];
        put(&mut hs, 3, &body);
        hs
    }

    fn tls13(share: &[u8]) -> Vec<u8> {
        let mut e = vec![];
        ext(&mut e, 43, &[3, 4]);
        ext(&mut e, 51, share);
        e
    }

    fn judge(raw: Raw, bytes: &[u8]) -> Result<Outcome, Reason> {
        answer(raw, &mut &bytes[..])
    }

    #[test]
    fn group_hello_offers_only_the_group_with_empty_key_share() {
        let h = client_hello(Raw::Group(25), "example.com", &[1; 32], &[2; 32]);
        assert_eq!(&h[..3], &[22, 3, 1]);
        assert_eq!(usize::from(u16::from_be_bytes([h[3], h[4]])), h.len() - 5);
        assert_eq!(h[5], 1);
        assert_eq!(&h[9..11], &[3, 3]);
        assert!(has(&h, &[0, 10, 0, 4, 0, 2, 0, 25]));
        assert!(has(&h, &[0, 43, 0, 3, 2, 3, 4]));
        assert!(has(&h, &[0, 51, 0, 2, 0, 0]));
        assert!(has(&h, &[0, 6, 0x13, 1, 0x13, 2, 0x13, 3, 1, 0]));
        assert!(has(&h, b"\x00\x00\x00\x10\x00\x0e\x00\x00\x0bexample.com"));
    }

    #[test]
    fn version_hello_is_legacy_and_omits_ip_sni() {
        let h = client_hello(Raw::Version(0x0301), "127.0.0.1", &[1; 32], &[2; 32]);
        assert_eq!(&h[9..11], &[3, 1]);
        assert!(!has(&h, &[0, 43]));
        assert!(!has(&h, b"127.0.0.1"));
        assert!(has(&h, &[0, 11, 0, 2, 1, 0]));
        assert!(has(&h, &[0xc0, 0x13]));
    }

    #[test]
    fn hello_retry_naming_the_group_is_accepted() {
        let hrr = record(22, &hello(0x0303, HRR_RANDOM, &tls13(&[0, 25])));
        assert_eq!(judge(Raw::Group(25), &hrr), Ok(Outcome::Accepted));
        // Naming a group that was never offered is a protocol violation.
        assert_eq!(judge(Raw::Group(30), &hrr), Err(Reason::ProtocolError));
    }

    #[test]
    fn server_hello_split_across_records_is_accepted() {
        let msg = hello(0x0303, [9; 32], &tls13(&[0, 30, 0, 2, 0xaa, 0xbb]));
        let (a, b) = msg.split_at(10);
        let bytes = [record(22, a), record(22, b)].concat();
        assert_eq!(judge(Raw::Group(30), &bytes), Ok(Outcome::Accepted));
    }

    #[test]
    fn legacy_server_hello_must_echo_the_probed_version() {
        let sh = record(22, &hello(0x0301, [9; 32], &[]));
        assert_eq!(judge(Raw::Version(0x0301), &sh), Ok(Outcome::Accepted));
        assert_eq!(judge(Raw::Version(0x0302), &sh), Err(Reason::ProtocolError));
    }

    #[test]
    fn rejection_alerts_are_explicit_others_indeterminate() {
        for d in [40, 47, 70] {
            assert_eq!(judge(Raw::Group(25), &record(21, &[2, d])), Ok(Outcome::ExplicitNoMatch));
        }
        assert_eq!(judge(Raw::Version(0x0302), &record(21, &[2, 80])), Err(Reason::ProtocolError));
    }

    #[test]
    fn hostile_or_garbage_replies_are_indeterminate() {
        let http = b"HTTP/1.1 400 Bad Request\r\n\r\n";
        assert!(judge(Raw::Group(25), http).is_err());
        assert!(judge(Raw::Group(25), &[]).is_err());
        // Declared handshake length beyond the cap.
        assert!(judge(Raw::Group(25), &record(22, &[2, 0xff, 0xff, 0xff])).is_err());
        // Truncated record.
        assert!(judge(Raw::Group(25), &record(22, &hello(0x0303, HRR_RANDOM, &tls13(&[0, 25])))[..20]).is_err());
        // Extension lengths that overrun the message.
        let mut lying = hello(0x0303, HRR_RANDOM, &tls13(&[0, 25]));
        let n = lying.len();
        lying[n - 3] = 0x40;
        assert!(judge(Raw::Group(25), &record(22, &lying)).is_err());
        // Endless empty handshake records stop at the record budget.
        assert!(judge(Raw::Group(25), &record(22, &[]).repeat(20)).is_err());
    }

    #[test]
    fn only_certificates_on_the_leaf_chain_are_accepted() {
        let n = |s: &str, i: &str| Some((s.as_bytes().to_vec(), i.as_bytes().to_vec()));
        // leaf is issued by "issuer", which is issued by "root"; `unrelated`
        // is appended by the server and issues nothing.
        let chain = vec![n("leaf", "issuer"), n("issuer", "root"), n("unrelated", "elsewhere")];
        assert_eq!(bindings(false, true, &chain), vec![Binding::Accepted, Binding::Accepted, Binding::Presented]);
        assert_eq!(bindings(false, false, &chain), vec![Binding::Presented; 3]);
        assert_eq!(bindings(true, true, &chain), vec![Binding::ProvedPossession, Binding::Accepted, Binding::Presented]);
    }

    #[test]
    fn real_peer_certificate_names_are_parsed_for_linking() {
        let cert = |path: &str| CertificateDer::pem_file_iter(path).unwrap().next().unwrap().unwrap();
        let leaf = cert("tests/fixtures/ecdsa-p256.crt");
        let unrelated = cert("tests/fixtures/rsa3072.crt");
        let chain: Vec<_> = [&leaf, &unrelated].iter().map(|d| names(d)).collect();
        assert!(chain.iter().all(Option::is_some));
        // Both are self-signed, so the appended certificate issues nothing.
        assert_eq!(bindings(false, true, &chain), vec![Binding::Accepted, Binding::Presented]);
    }

    #[test]
    fn slow_drip_peer_exceeds_the_handshake_deadline() {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        std::thread::spawn(move || {
            for _ in 0..2 {
                let Ok((mut c, _)) = l.accept() else { return };
                std::thread::spawn(move || {
                    // A plausible record header, then one body byte at a time.
                    if c.write_all(&[22, 3, 1, 1, 0]).is_err() {
                        return;
                    }
                    for _ in 0..40 {
                        if c.write_all(&[7]).is_err() {
                            return;
                        }
                        std::thread::sleep(Duration::from_millis(50));
                    }
                });
            }
        });
        let limit = Duration::from_millis(300);
        let t = std::time::Instant::now();
        assert_eq!(raw_probe(addr, "example.com", Raw::Group(25), limit).err(), Some((Outcome::Indeterminate, Reason::Timeout)));
        assert_eq!(handshake(addr, "example.com", &rows(Policy::embedded())[0], None, limit).err().map(|f| f.1), Some(Reason::Timeout));
        assert!(t.elapsed() < Duration::from_secs(2), "took {:?}", t.elapsed());
    }
}
