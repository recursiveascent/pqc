## 1. System Architecture & Workspace Layout

**Make the evidence snapshot the boundary between observation and judgment.** A scan captures what a particular client, host, file, or store exposed. A pure Rust evaluator converts that snapshot into findings. An operator can disconnect the network, select a different profile, reproduce a historical decision, and generate a remediation packet from the same evidence.

| Workspace path | Responsibility | Requirement |
|---|---|---|
| `crates/pqc-core/src/scope.rs` | Validate inventory, authorize destinations and local roots, construct a bounded inspection plan | §3.6 |
| `pqc-core/src/collect/{tls,ssh,host,identity}.rs` | Built-in collectors implementing one trait. Return observations and explicit coverage gaps | §3.3 |
| `pqc-core/src/evidence.rs` | Normalize wire identifiers, key roles, trust relationships, observation strength, and coverage | §2 |
| `pqc-core/src/policy.rs` | Evaluate three versioned profiles, aggregate trust sets, detect fallback, assign priority | §2 |
| `pqc-core/src/store.rs`, `migrations/` | Inventory, immutable snapshots, comparison, operator decisions, migrations | §3.4 |
| `pqc-core/src/packet.rs` | Render versioned, closed-field remediation templates | §3.5 |
| `crates/pqc-cli/` | Binary `pqc`. Parse commands, manage cancellation, call the core, serialize responses | §3.1, §3.5 |
| `native/{macos,linux,windows}/` | SwiftUI, GTK4, and WinUI 3 clients of the packaged `pqc` executable | §3.2 |
| `policy/v1/`, `contract/v1/`, `fixtures/` | Reviewed registry, source locators, probe catalog, schemas, and acceptance fixtures embedded at build time | §2, §3.5 |

```rust
pub trait Collector {
    fn collect(&self, plan: &AuthorizedPlan, io: &ScopedIo,
               cancel: &Cancellation, sink: &mut dyn ObservationSink)
               -> Result<Coverage, CollectError>;
}

pub fn evaluate(snapshot: &EvidenceSnapshot, policy: &PolicyBundle)
                -> Assessment;
pub fn disposition(assessment: &Assessment, decisions: &[Decision], as_of: UnixTime)
                   -> Disposition;
pub fn packet(finding: &Finding, evidence: &EvidenceSnapshot,
              target: &InventoryTarget, templates: &TemplateBundle)
              -> Result<Packet, PacketError>;
```

`AuthorizedPlan` and `ScopedIo` have private constructors. Only `scope` can grant a connection to a pinned destination or open a file under an approved root. Collectors are compiled into the binary. Evaluation and packet rendering have no clock, socket, database, environment, or process-launch parameter. A local-only scan, snapshot evaluation, history, diff, and packet generation all work offline. Live network collection is an explicit acquisition mode.

**Use one GUI boundary: a versioned CLI subprocess over anonymous pipes.** Each GUI launches its bundled executable by absolute path with an argument vector. One invocation owns one operation. All clients use the same validation, scheduling, SQLite transaction code, and packet renderer. Pipes provide progress, cancellation, and process lifetime isolation across all three platforms. No Rust ABI, resident service, or GUI database connection is required. The same CLI is the external agent interface. Section 4 defines interprocess locking, and Section 5 defines framing.

| Direct Rust dependencies proposed for qualification | Sole reason for inclusion |
|---|---|
| `serde`, `serde_json` | §3.5 closed wire types and canonical serialization over the restricted JSON domain in §5 |
| `rusqlite` with bundled SQLite | §3.4 identical migration, transaction, and WAL behavior on all platforms |
| `sha2` | §3.4 stable evidence fingerprints and content addresses |
| `rustls`, `aws-lc-rs` | §3.3 TLS handshakes and provider-backed cryptography |
| `russh` | §3.3 SSH transport negotiation |
| `ssh-key`, `x509-parser`, `pkcs8`, `sequoia-openpgp` | §3.3 SSH, certificate, encrypted-container, and OpenPGP parsing respectively |
| `hickory-resolver`, `reqwest` with the selected TLS backend | §3.3 scoped DNS and public HTTPS collection |
| `security-framework` on macOS, `windows` on Windows | §3.3 native trust-store enumeration and trust settings |

These are dependency **candidates**. Exact crate versions, audit coverage, supported algorithm combinations, and cross-platform feature sets are `UNKNOWN` until Phase 0. A parser’s recognition of an identifier does not qualify a verifier or handshake provider. Lock transitive versions and features, record audit scope for the actual build, and exercise each capability independently. Use the standard library for argument parsing, worker threads, pipes, and file locks. A missing backend capability becomes a named coverage gap.

## 2. Cryptographic Classification Matrix

**Source boundary, 2026-12-02.** NSA publicly calls for accelerated PQC migration, inventory, risk assessment, and triage. Valsorda interprets the disclosure as evidence that common 256-bit curves may be substantially weaker than previously understood. The tool implements urgent treatment as operator policy. It does not report recovery of a particular private key or a demonstrated classical break. The official advisory PDF (footer `PP-26-4956 | December 2026 Ver 1.0`, SHA-256 `5a77407358a0a585ac3821895e3aeba12503cc3f55a0ee152f4c0d1ebbce786a`) lists six actions: 1 inventory, flagging DSA, EdDSA, elliptic curves other than P-384/P-521, deprecated DH groups, and pairing-based cryptography (p. 1); 2 TLS 1.3 with PQC, hybrid per RFC 10024, CNSA 1.0 fallback for TLS 1.2 (p. 2); 3 PQC CAs and roots, RSA-3072 or P-384 base size (p. 2); 4 certificates, PKI, and code signing (p. 3); 5 software and firmware upgrades, then exclusive use of the approved profile (pp. 3–4); 6 mitigation plans and isolation for systems that cannot be upgraded (p. 4). The policy bundle cites these locators. The advisory does not call any 256-bit curve broken and does not require expiration dates on risk acceptances; the 256-bit-curve urgency comes from Valsorda's reading, and waiver expiration is this tool's own policy. Isolation notes follow Action 6. [NSA announcement and Steps 1–3](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/) · [Official advisory PDF](https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF) · [Valsorda’s analysis](https://words.filippo.io/nsa-advisory/)

**Store severity and profile verdict independently.** In the table, `0`–`3` mean `P0_CRITICAL`, `P1_HIGH`, `P2_MEDIUM`, and `P3_INFO`. Verdicts are `PASS`, `FAIL`, `STOPGAP`, `LEGACY_EXCEPTION`, `TRANSITIONAL`, and `UNKNOWN`. `—/FAIL` means a known profile mismatch for which §2.3 defines no severity. Serialize its severity as `null`, set `reason=UNRANKED_PROFILE_MISMATCH`, and fail the policy gate. Assigning P1 to an ML-DSA parameter mismatch would incorrectly report a confidentiality or downgrade failure. `3/UNKNOWN` always carries a reason and coverage impact.

| Protocol, role, and observed identifier | `IMMEDIATE_HYBRID` | `CNSA_2_0_STRICT` | `STOPGAP_NO_256_ECC` | Identifier or algorithm authority |
|---|---|---|---|---|
| TLS 1.3 KEX `X25519MLKEM768` 4588 / `0x11ec` | 3/PASS | —/TRANSITIONAL | —/FAIL, contains X25519 | [RFC 10024 §§3–4](https://www.rfc-editor.org/rfc/rfc10024.html) · [IANA groups](https://www.iana.org/assignments/tls-parameters/tls-parameters.xhtml#tls-parameters-8) |
| TLS 1.3 `SecP384r1MLKEM1024` 4589 / `0x11ed` | 3/PASS | —/TRANSITIONAL | 3/PASS, permitted P-384 component | [RFC 10024](https://www.rfc-editor.org/rfc/rfc10024.html) |
| SSH `mlkem768x25519-sha256` | 3/PASS | —/TRANSITIONAL | —/FAIL | [RFC 10042](https://www.rfc-editor.org/rfc/rfc10042.html) |
| SSH `sntrup761x25519-sha512` | 3/TRANSITIONAL only when ML-KEM unavailability is evidenced; otherwise —/FAIL or 3/UNKNOWN if untested | —/FAIL | —/FAIL | [RFC 9941](https://www.rfc-editor.org/rfc/rfc9941.html) · [IANA SSH methods](https://www.iana.org/assignments/ssh-parameters/) |
| Standalone ML-KEM-1024, TLS `MLKEM1024` 514 / `0x0202`, SSH `mlkem1024-sha384` | —/FAIL, named target requires hybrid | 3/PASS | —/FAIL under the literal emergency allowlist | [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final) · [IANA TLS](https://www.iana.org/assignments/tls-parameters/) · [IANA SSH, draft reference](https://www.iana.org/assignments/ssh-parameters/) |
| Standalone classical KEX using P-256 or X25519. TLS groups 23, 29. SSH `ecdh-sha2-nistp256`, `curve25519-sha256`, recognized vendor equivalent | 0/FAIL | 0/FAIL | 0/FAIL | [RFC 8422](https://www.rfc-editor.org/rfc/rfc8422.html) · [RFC 5656](https://www.rfc-editor.org/rfc/rfc5656.html) · [RFC 8731](https://www.rfc-editor.org/rfc/rfc8731.html) |
| Classical P-384/P-521 KEX. TLS groups 24/25, SSH `ecdh-sha2-nistp384/521` with the corresponding numeric suffix. Historical RSA key exchange | 1/FAIL | 1/FAIL | 1/STOPGAP if curve permitted or RSA modulus ≥3072 | [IANA TLS](https://www.iana.org/assignments/tls-parameters/) · [RFC 5246 §7.4.7](https://www.rfc-editor.org/rfc/rfc5246.html#section-7.4.7) · [IANA SSH](https://www.iana.org/assignments/ssh-parameters/) |
| Accepted legacy finite-field DH or DSA. Versioned catalog identifies deprecated groups, including SSH `diffie-hellman-group1-sha1`. Emergency profile also rejects all remaining finite-field DH | 0/FAIL for legacy; —/FAIL for other FFDH | same | 0/FAIL for legacy; —/FAIL for other FFDH | [IANA SSH](https://www.iana.org/assignments/ssh-parameters/) · [RFC 9142](https://www.rfc-editor.org/rfc/rfc9142.html) · [RFC 7919 §7](https://www.rfc-editor.org/rfc/rfc7919.html#section-7) |
| Accepted standalone 256-bit ECC authentication, including `ssh-ed25519`, `ecdsa-sha2-nistp256`, equivalent SSH certs/security keys, X.509 Ed25519 `1.3.101.112` or EC public key with curve `1.2.840.10045.3.1.7`. Includes local and GitHub keys when effectively accepted | 0/FAIL | 0/FAIL | 0/FAIL | [RFC 8709](https://www.rfc-editor.org/rfc/rfc8709.html) · [RFC 8410](https://www.rfc-editor.org/rfc/rfc8410.html) · [RFC 5480 §2](https://www.rfc-editor.org/rfc/rfc5480.html#section-2) · [OpenSSH specifications](https://www.openssh.org/specs.html) |
| Accepted pairing-based key, including BLS12-381 in a recognized artifact format | 0/FAIL | 0/FAIL | 0/FAIL | [RFC 9380 §8.8, curve identification](https://www.rfc-editor.org/rfc/rfc9380.html#section-8.8) · [Threat interpretation](https://words.filippo.io/nsa-advisory/) |
| ML-DSA-44/65/87 authentication. X.509 OIDs `2.16.840.1.101.3.4.3.{17,18,19}`; TLS `mldsa44/65/87`; SSH `ssh-mldsa-44/65/87` | 3/PASS | 3/PASS for 87; —/FAIL for 44/65 | —/FAIL under literal allowlist | [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final) · [RFC 9881 §2](https://www.rfc-editor.org/rfc/rfc9881.html#section-2) · [IANA TLS SignatureScheme](https://www.iana.org/assignments/tls-parameters/) · [IANA SSH](https://www.iana.org/assignments/ssh-parameters/) |
| SSH composite signature `ssh-mldsa44-ed25519`, both signatures required | 3/PASS | —/FAIL | —/FAIL | [OpenSSH 10.6 release notes](https://www.openssh.org/releasenotes.html#10.6) · [IANA SSH](https://www.iana.org/assignments/ssh-parameters/) |
| Authentication using RSA ≥3072 with approved signature scheme, or ECDSA P-384/P-521. Includes SSH host/user/CA keys, PKI, local stores, and identity keys | 2/STOPGAP | 2/FAIL | 2/STOPGAP | [RFC 8332 §3](https://www.rfc-editor.org/rfc/rfc8332.html#section-3) · [RFC 5480](https://www.rfc-editor.org/rfc/rfc5480.html) · [NSA CNSA FAQ, p. 3](https://www.nsa.gov/Resources/CNSA-Suite/) |
| RSA-2048 authentication with an otherwise permitted signature scheme | 2/LEGACY_EXCEPTION, requires an active scoped decision | 2/FAIL | 2/FAIL | [RFC 8017](https://www.rfc-editor.org/rfc/rfc8017.html) · [Valsorda, interim RSA guidance](https://words.filippo.io/nsa-advisory/) |
| Approved LMS/XMSS parameter set, software or firmware signing only | —/FAIL under named auth allowlist | 3/PASS for the signing primitive | —/FAIL | [NIST SP 800-208](https://csrc.nist.gov/pubs/sp/800/208/final) · [NSA CNSA 2.0 FAQ, suite table p. 3](https://www.nsa.gov/Resources/CNSA-Suite/) |
| TLS 1.0, 1.1, or 1.2 accepted | 1/FAIL | 1/FAIL | 1/FAIL | [RFC 8446 §4.2.1](https://www.rfc-editor.org/rfc/rfc8446.html#section-4.2.1) · [RFC 8996](https://www.rfc-editor.org/rfc/rfc8996.html) |
| PQ KEX succeeds and an independent classical-only offer succeeds with a P0 algorithm | 1/FAIL **and** underlying 0/FAIL | same | same | [TLS negotiation, RFC 8446 §4](https://www.rfc-editor.org/rfc/rfc8446.html#section-4) · [SSH negotiation, RFC 4253 §7.1](https://www.rfc-editor.org/rfc/rfc4253.html#section-7.1) |
| Unbound disk key, published key with unknown relying-party acceptance, unsupported parser, opaque key, or incomplete observation | 3/UNKNOWN for acceptance, preserve identified primitive and its conditional severity | same | same | [OpenSSH key formats](https://www.openssh.org/specs.html) · [RFC 5280 §6](https://www.rfc-editor.org/rfc/rfc5280.html#section-6) |

Apply these rules to **independently usable mechanisms**. An approved hybrid with X25519 inside it does not expose standalone X25519. A separately accepted X25519 offer does. Record RSA modulus size and signature scheme separately. In SSH, the `ssh-rsa` key blob can support RSA/SHA-2; negotiation of the `ssh-rsa` signature scheme uses SHA-1 and fails the scheme allowlist. For X.509, inspect the subject public key, issuer key, certificate signature, and TLS `CertificateVerify` separately. An ECDSA certificate signature OID alone does not identify the issuer curve. [RFC 8332 §§2–3](https://www.rfc-editor.org/rfc/rfc8332.html) · [RFC 5280 §§4, 6](https://www.rfc-editor.org/rfc/rfc5280.html) · [RFC 8446 §4.4.3](https://www.rfc-editor.org/rfc/rfc8446.html#section-4.4.3)

**Policy decisions for underspecified cases.** Use the emergency allowlist literally, so an already PQ-only deployment can fail that particular profile without acquiring a cryptographic risk tier. Other known disallowed identifiers, including unlisted hybrids and undersized RSA, fail closed; unknown identifiers produce incomplete coverage. A strict hybrid waiver records a scoped operational exception and preserves its transitional verdict. The strict profile assesses the listed asymmetric requirements. Full CNSA conformance also depends on requirements outside these collectors, including symmetric algorithms and product validation. Confidentiality findings sort first within the same severity, and a P0 authentication finding takes precedence over a P1 exchange finding. [NSA CNSA suite and FAQ, pp. 3, 19–20](https://www.nsa.gov/Resources/CNSA-Suite/)

## 3. Active & Passive Collector Specifications

**Inventory is positive authorization.** Operator intent is assumed: naming a host on the command line authorizes probing it, and `pqc` builds the corresponding inventory entry from the resolved, reachable addresses (see SPECIFICATION §3.6). Each entry declares a stable target ID, owner, allowed collection modes, and either local roots, an exact identity source, or `(transport, hostname, port, allowed IPs, SNI, ALPN, vantage)`. STARTTLS additionally requires the application protocol. Reject wildcards, ranges as scan targets, discovery by certificate name, inherited proxies, and redirects to new destinations. Resolve once per acquisition, intersect the answers with the authorized addresses, and connect to each permitted IP directly while preserving the declared server name. An empty intersection produces `SCOPE_DENIED`. A local-only plan never resolves DNS.

**Resource limits are part of the plan.** One outstanding handshake per host **and** per pinned IP, at least one second between starts for either, eight active hosts per invocation, five-second connect timeout, ten-second handshake timeout. Acquire one OS file lock for live acquisition per user state directory across CLI and GUI processes. Hold it throughout the scan and observe a one-second quiet period on acquisition. Simultaneous live acquisitions return `BUSY`; offline work and history reads can continue. Public fetches share the lock and budgets. Honor longer service cooldowns across invocations using the stored deadline in §4. Bound rows per target, bytes, pagination, and total duration in the inventory; omit exhausted rows only with `BUDGET_EXHAUSTED`.

**Probe matrix.** Ship an immutable catalog of valid offers and their wire encodings. Generate rows from the catalog even when the installed client cannot send them. A coverage record accounts for every planned row. Use fresh sessions with normal secure randomness, no credentials, no resumption, no 0-RTT, and no application request after negotiation. Probe only the explicitly authorized endpoint.

| Row family | Exact offer construction | Observation and inference |
|---|---|---|
| TLS preferred | For each authorized `(IP, port, SNI, ALPN, STARTTLS mode)`, send one fresh handshake with the versioned client preference list and record its exact order and key shares | Record negotiated version, group, scheme, chain, transcript verification, and identity validation independently |
| TLS 1.3 exclusive-group tests | For each catalog group `g`, send `supported_versions=[1.3]`, `supported_groups=[g]`, `key_share=[g]`. Include 4588, 4589, 514, 23, 24, 25, 29, FFDHE 256–260, and all other applicable allowed or disallowed catalog entries. Cross each with compatible signature offers, first the reference list, then each singleton TLS signature scheme. Exercise alternative certificate-signature offers where the backend exposes `signature_algorithms_cert` | A completed authenticated transcript proves the selected tuple was usable. Follow a legal HelloRetryRequest only within the original offer. An unusable verifier, incompatible signature offer, certificate request requiring client credentials, or ambiguous alert leaves the relevant conclusion open |
| TLS legacy versions | Pin each of 1.0, 1.1, 1.2 separately. For each, enumerate catalog-valid singleton cipher suite × applicable group × applicable signature offer. Include static RSA, DHE, ECDHE and suites whose KEX is implicit. Omit extensions illegal for that version | A selected legacy ServerHello proves version selection; record handshake completion separately. A local security-policy refusal is `CLIENT_UNSUPPORTED`. TLS 1.3 cipher-suite names cannot establish the KEX group |
| SSH preferred | Send one normal `KEXINIT`; record both ordered proposals, selected KEX, presented key and host signature. Verify exchange signature and complete transport key establishment; disconnect before user authentication | Distinguish `ADVERTISED`, `NEGOTIATED`, `PROVED_POSSESSION`, and host identity verification |
| SSH restricted offers | Enumerate each valid `(singleton KEX, singleton host-key method)` from the pinned catalog, including vendor aliases, classical alternatives, SSH certificate methods and the peer’s recognized advertisements. Keep compatible cipher/MAC/compression lists fixed and recorded. Preserve transport extension indicators separately | Captures KEX-dependent host-key selection. A verified exchange with Ed25519 proves a weak host-auth path even when ML-KEM KEX succeeds. Remote user-key acceptance remains `UNKNOWN` |
| STARTTLS | Fresh connection per TLS row. SMTP uses `EHLO` → advertised `STARTTLS` → `220`; IMAP uses capability discovery → tagged `STARTTLS` → tagged `OK`; POP3 uses `CAPA` → `STLS` → `+OK`. After the upgrade response, transfer the same socket to TLS | Missing upgrade, negative reply, timeout, or unexpected plaintext gets a distinct outcome. Never submit a login. Additional STARTTLS adapters require their own fixtures |

TLS offer construction follows [RFC 8446 §§4.1–4.4](https://www.rfc-editor.org/rfc/rfc8446.html), [RFC 5246 §7.4](https://www.rfc-editor.org/rfc/rfc5246.html#section-7.4), and [RFC 10024](https://www.rfc-editor.org/rfc/rfc10024.html). SSH invokes the transport layer through key establishment as specified in [RFC 4253 §§7–8](https://www.rfc-editor.org/rfc/rfc4253.html#section-7). Upgrade adapters follow [RFC 3207 §4](https://www.rfc-editor.org/rfc/rfc3207.html#section-4), [RFC 2595 §§3–4](https://www.rfc-editor.org/rfc/rfc2595.html), and [RFC 2449](https://www.rfc-editor.org/rfc/rfc2449.html).

**Negative evidence is bounded.** Record `ACCEPTED`, `EXPLICIT_NO_MATCH`, `REJECTED_OTHER`, `INDETERMINATE`, `CLIENT_UNSUPPORTED`, or `NOT_RUN` per row. Require a successful positive control for the same endpoint context and compatible nuisance parameters before interpreting a negative row. An explicit SSH proposal disjoint on the tested axis or a TLS `protocol_version` alert on a version-pinned offer can establish a scoped mismatch. A generic TLS `handshake_failure` does not identify its cause. Report `EXCLUSIVE_IN_TESTED_MATRIX` only when approved operation succeeds, every prohibited row has conclusive rejection, and the report names the finite catalog, clients, and contexts. An assertion of universal enforcement requires complete effective server configuration for all applicable contexts and evidence tying that configuration to the running service. Conditional servers, unobserved backends, and future configurations defeat a universal black-box proof. [RFC 8446 §6.2](https://www.rfc-editor.org/rfc/rfc8446.html#section-6.2) · [RFC 4253 §7.1](https://www.rfc-editor.org/rfc/rfc4253.html#section-7.1)

| Passive source | Collection and interpretation |
|---|---|
| OpenSSH configuration | Inspect scoped `~/.ssh/`, `/etc/ssh/sshd_config`, included files, configured `HostKey` paths, `/etc/ssh/ssh_host_*`, trusted user CAs, principals, authorized-key files, known-host stores, and revocations. Resolve `Include`, `Match`, path tokens, restrictions, and algorithm list modifiers per declared connection context. Accept operator-provided `sshd -T -C …` output as stronger configuration evidence. Dynamic `AuthorizedKeysCommand`, absent privileges, unresolved matches, or uncertain running configuration create gaps. Never execute a command found in configuration. [sshd_config](https://man.openbsd.org/sshd_config) · [sshd file formats](https://man.openbsd.org/sshd.8#FILES) |
| Keys | Read bounded regular files under authorized roots, reject path escape and special files, extract public parameters and hash the public encoding. For OpenSSH encrypted files use the outer public-key list; record `OUTER_PUBLIC_UNVERIFIED`. For encrypted PKCS#8 retain container and encryption identifiers only. An adjacent `.pub` is a separate observation until matched by independent evidence. Discard private buffers and exclude private content from logs, snapshots, and IPC. [OpenSSH PROTOCOL.key](https://github.com/openssh/openssh-portable/blob/master/PROTOCOL.key) · [RFC 5958 §§2–3](https://www.rfc-editor.org/rfc/rfc5958.html) |
| X.509 | Enumerate local PEM/DER bundles, configured service stores, Linux distro trust/distrust settings, macOS trust domains and settings, and Windows user/machine roots, intermediates and distrust. Identify anchors by effective trust for purpose and identity. Build paths from available local material with fetching disabled. Preserve alternate paths, constraints, explicit distrust, verifier identity, validation time, and missing issuers. A chain sent by a server is presented evidence. [RFC 5280 §6](https://www.rfc-editor.org/rfc/rfc5280.html#section-6) |
| Server configuration | Read nginx `ssl_protocols`, `ssl_ecdh_curve`, certificate and included server blocks; Caddy `tls` blocks or supplied adapted JSON; HAProxy `bind`/TLS defaults, curves and certificate lists; Envoy static filter chains, `DownstreamTlsContext`, TLS parameters and certificate references. Resolve inheritance, listeners and SNI before assigning scope. Mark dynamic providers, inaccessible secrets, provider defaults and unresolved includes `UNKNOWN`. Never start or reload a server. [nginx](https://nginx.org/en/docs/http/ngx_http_ssl_module.html) · [Caddy](https://caddyserver.com/docs/caddyfile/directives/tls) · [HAProxy](https://docs.haproxy.org/) · [Envoy](https://www.envoyproxy.io/docs/envoy/latest/api-v3/extensions/transport_sockets/tls/v3/tls.proto) |
| GitHub | Explicit opt-in per account. GET `https://github.com/{user}.keys` and/or `https://api.github.com/users/{user}/gpg_keys`. Parse `raw_key` where present, verify OpenPGP bindings, distinguish signing/encryption subkeys, expiration and revocation. An organization inventory names its authorized users; public membership enumeration requires separate opt-in and records visibility limits. A single organization-wide GPG key endpoint is `UNKNOWN`. Page only within the approved origin and operation. Honor `Retry-After`, remaining/reset headers and secondary limits. A 403, 404, truncated list, or 429 never resolves earlier findings. [GitHub GPG API](https://docs.github.com/en/rest/users/gpg-keys) · [GitHub rate limits](https://docs.github.com/en/rest/using-the-rest-api/rate-limits-for-the-rest-api) · [RFC 9580](https://www.rfc-editor.org/rfc/rfc9580.html) · [RFC 9980](https://www.rfc-editor.org/rfc/rfc9980.html) |
| DNS | Query only declared names and RR types through the declared resolver. Record DNSSEC validation status and TTL as acquisition metadata. SSHFP supplies a host-key algorithm and fingerprint; TLSA supplies usage, selector, matching type and association data. Digest-only records require matching public evidence to recover key parameters. Keep `secure`, `insecure`, `bogus` and `indeterminate` distinct. [RFC 4255](https://www.rfc-editor.org/rfc/rfc4255.html) · [RFC 6594](https://www.rfc-editor.org/rfc/rfc6594.html) · [RFC 7479](https://www.rfc-editor.org/rfc/rfc7479.html) · [RFC 6698 §2](https://www.rfc-editor.org/rfc/rfc6698.html#section-2) |

## 4. Data Model & Longitudinal Tracking Schema

Store identifying metadata in a user-private directory on a local filesystem. The database, WAL, shared-memory file, and acquisition lock share that directory and its ACL. Bundle a qualified SQLite release containing the WAL-reset fix, for example 3.51.3 or a verified later release. Set connection pragmas on **every** connection where applicable. Verify `journal_mode` actually returned `wal`. [SQLite WAL, §§2, 7, 11](https://sqlite.org/wal.html) · [SQLite 3.51.3](https://sqlite.org/releaselog/3_51_3.html)

```sql
PRAGMA foreign_keys = ON;
PRAGMA busy_timeout = 5000;
PRAGMA journal_mode = WAL;
PRAGMA synchronous = FULL;

BEGIN IMMEDIATE;

CREATE TABLE target (
  id TEXT PRIMARY KEY,
  spec TEXT NOT NULL CHECK(json_valid(spec)),
  spec_hash TEXT NOT NULL
) STRICT;

CREATE TABLE snapshot (
  id INTEGER PRIMARY KEY,
  request_id TEXT NOT NULL UNIQUE,
  request_hash TEXT NOT NULL,
  captured_at INTEGER NOT NULL,
  inventory TEXT NOT NULL CHECK(json_valid(inventory)),
  plan TEXT NOT NULL CHECK(json_valid(plan)),
  evidence_hash TEXT NOT NULL,
  state TEXT NOT NULL CHECK(state IN ('complete','partial'))
) STRICT;

CREATE TABLE observation (
  snapshot_id INTEGER NOT NULL REFERENCES snapshot(id),
  target_id TEXT NOT NULL REFERENCES target(id),
  id TEXT NOT NULL,
  context_id TEXT NOT NULL,
  role TEXT NOT NULL,
  kind TEXT NOT NULL,
  outcome TEXT NOT NULL,
  facts TEXT NOT NULL CHECK(json_valid(facts)),
  PRIMARY KEY(snapshot_id,target_id,id)
) STRICT;

CREATE TABLE assessment (
  snapshot_id INTEGER NOT NULL REFERENCES snapshot(id),
  policy_hash TEXT NOT NULL,
  profile TEXT NOT NULL CHECK(profile IN
    ('IMMEDIATE_HYBRID','CNSA_2_0_STRICT','STOPGAP_NO_256_ECC')),
  policy_bundle TEXT NOT NULL CHECK(json_valid(policy_bundle)),
  result_hash TEXT NOT NULL,
  PRIMARY KEY(snapshot_id,policy_hash,profile)
) STRICT;

CREATE TABLE finding (
  snapshot_id INTEGER NOT NULL,
  policy_hash TEXT NOT NULL,
  profile TEXT NOT NULL,
  target_id TEXT NOT NULL REFERENCES target(id),
  finding_key TEXT NOT NULL,
  context_id TEXT NOT NULL,
  rule TEXT NOT NULL,
  severity INTEGER CHECK(severity BETWEEN 0 AND 3),
  verdict TEXT NOT NULL CHECK(verdict IN
    ('PASS','FAIL','STOPGAP','LEGACY_EXCEPTION','TRANSITIONAL','UNKNOWN')),
  detail TEXT NOT NULL CHECK(json_valid(detail)),
  PRIMARY KEY(snapshot_id,policy_hash,profile,target_id,finding_key),
  FOREIGN KEY(snapshot_id,policy_hash,profile)
    REFERENCES assessment(snapshot_id,policy_hash,profile)
) STRICT;

CREATE TABLE decision (
  id TEXT PRIMARY KEY,
  snapshot_id INTEGER NOT NULL,
  policy_hash TEXT NOT NULL,
  profile TEXT NOT NULL,
  target_id TEXT NOT NULL,
  finding_key TEXT NOT NULL,
  revision INTEGER NOT NULL CHECK(revision >= 1),
  action TEXT NOT NULL CHECK(action IN
    ('accept','mitigate','planned','applied','revoke')),
  actor TEXT NOT NULL,
  effective_at INTEGER NOT NULL,
  expires_at INTEGER,
  isolation_note TEXT NOT NULL,
  rationale TEXT NOT NULL CHECK(length(trim(rationale)) > 0),
  CHECK(expires_at IS NULL OR expires_at > effective_at),
  CHECK(action NOT IN ('accept','mitigate') OR
        (expires_at IS NOT NULL AND length(trim(isolation_note)) > 0)),
  UNIQUE(policy_hash,profile,target_id,finding_key,revision),
  FOREIGN KEY(snapshot_id,policy_hash,profile,target_id,finding_key)
    REFERENCES finding(snapshot_id,policy_hash,profile,target_id,finding_key)
) STRICT;

CREATE TABLE source_cooldown (
  origin TEXT PRIMARY KEY,
  resume_at INTEGER NOT NULL
) STRICT;

CREATE INDEX snapshot_chronology ON snapshot(captured_at,id);
CREATE INDEX observation_context
  ON observation(snapshot_id,target_id,context_id,role);
CREATE INDEX finding_history
  ON finding(target_id,finding_key,policy_hash,profile,snapshot_id);

PRAGMA user_version = 1;
COMMIT;
```

`target` is current inventory. `snapshot.inventory` freezes the exact scope at capture. `snapshot.plan` freezes catalog and provider fingerprints, planned rows, parser semantics, and limits. `observation` stores one normalized evidence item or coverage result per row, including failures. `finding.detail` stores the evidence IDs, required coverage IDs and source locators defined in §5. Validate every referenced observation against the same snapshot and target before commit. Effective trust edges are typed observation facts. `assessment.policy_bundle` retains the complete historical rule data and evaluator semantics version. `decision` is append-only operator history. `source_cooldown` exists solely to preserve provider rate limits across process restarts.

**Transaction protocol.** Collect outside any database transaction. Commit inventory updates, snapshot, observations, and initial assessment in one bounded `BEGIN IMMEDIATE` transaction. A canceled or killed process before commit publishes nothing. A partial scan can commit explicit gaps. Readers use short read transactions and page through immutable snapshots by ID. Migrations obtain the write lock, re-read `user_version` inside it, apply consecutive embedded migrations, run `foreign_key_check`, then commit. Refuse newer schemas. On lock timeout return `BUSY`; never delete WAL files or retry the whole network scan as a lock recovery technique.

**Identity and comparison.** Use SHA-256 over canonical, domain-tagged arrays. Observation ID identifies its context, source slot, and normalized facts. `finding_key` identifies `(target, context, trust set or endpoint, rule, role, subject slot)`. Set-level findings retain the same key across key rotation; member findings include the public fingerprint. Exclude severity, timestamp, and scan sequence from both identity formulas. Identical evidence on two dates yields two historical occurrences with the same content hash.

A diff joins stable keys and emits `introduced`, `worsened`, `improved`, `unchanged`, `resolved`, or `unobserved`. Resolution requires positive evidence of removal or complete comparable coverage of the prior acceptance path. Missing files, removed inventory targets, inaccessible stores and unsupported probes yield `unobserved`. A newly introduced failing path or a newly failing verdict is a regression even when its severity is `null`. Require matching policy semantics for posture comparisons; re-evaluate both snapshots under one bundle to compare across policy upgrades. Report coverage changes separately.

**Operator decisions.** Serialize changes with `expected_revision` under the write lock. Evaluate decisions at an explicit UTC `as_of`; the expiration boundary is exclusive. Bind acceptance to the originating finding’s rule, context, and contributing weak evidence fingerprints. A new weak key, expanded reach, or changed policy requires a new decision. `planned` and `applied` are workflow assertions. Only an evidence-backed diff may yield `verified_resolved`. A risk acceptance can change the operational gate while preserving technical severity, verdict, and history.

## 5. Agent-First CLI & Remediation Prompt Packet Contract

```text
pqc [--db PATH] [--format json|jsonl] COMMAND

scan     --inventory FILE [--target ID] [--active] [--public]
         [--profile PROFILE] [--request-id ID]
evaluate --snapshot N --profile PROFILE
show     (inventory | history | snapshot N | assessment N PROFILE)
         [--as-of UNIX_SECONDS]
diff     --from N --to N --profile PROFILE
decision --input FILE
packet   --snapshot N --profile PROFILE --target ID --finding HASH
```

`scan` defaults to local collection and `IMMEDIATE_HYBRID`. An inventory must explicitly authorize each enabled mode. `--inventory @HASH` resolves previously captured inventory by its canonical digest in the selected database. A verification command can therefore re-run the original scope without an attacker-controlled file path. `--target` narrows that inventory. A new scan without a request ID intentionally creates a new observation time. A repeated request ID with identical canonical arguments and inventory returns the committed result without probing; reuse with different inputs is a conflict. Recheck after acquiring the acquisition lock and before commit. Offline scans rely on the unique constraint and reread the winner. `evaluate` upserts only identical content for the same assessment key; a hash disagreement is an internal error. `decision` takes the §4 fields, an explicit `id` and `expected_revision`; an identical retry returns the prior result. `packet`, `show`, and `diff` are read-only.

| Exit | Meaning |
|---:|---|
| 0 | Operation succeeded. For assessment commands, the applicable gate passed |
| 2 | Invalid request, unauthorized scope, unsupported contract, conflicting request ID, or stale decision revision |
| 3 | Complete assessment with an unaccepted policy failure |
| 4 | Required coverage incomplete. Return all known failures and their raw severities |
| 5 | Runtime, schema, integrity, or storage failure |
| 6 | Acquisition or database lock timed out; retryable |
| 7 | Canceled before commit |

For `scan` and `evaluate`, precedence after a successful commit is `partial > policy failure > success`. `STOPGAP` is permitted with its residual severity. `LEGACY_EXCEPTION` requires current explicit acceptance. Only the specifically permitted `sntrup` transition passes by default when its prerequisite is proved. Strict hybrids require an explicit scoped waiver. `show`, `diff`, `decision` and `packet` report command success independently of the historical posture displayed. Time-sensitive disposition uses a reported `as_of` value; it lives outside the deterministic technical findings.

**Wire schema.** The following algebraic schema defines JSON v1. Objects are closed, `?` denotes an optional member, `H` is 64 lowercase hexadecimal characters, and `Ref` is a build-time catalog identifier. Integers are limited to the interoperable JSON integer range. A reason is a stable enum value; operator notes are confined to decision records.

```text
Response = {v:1, op:Op, exit:int, data:Payload|null, error:Error|null, meta:Meta}
Meta = {snapshot_id?:int, captured_at?:int, as_of?:int, request_id?:string}
Error = {code:Ref, retryable:bool, field?:Ref}
Payload = Scan | Inventory | History | Snapshot | Assessment | Diff | Decision | Packet
Scan = {snapshot:Snapshot, assessment:Assessment, gate:Gate}
Inventory = {targets:[Target]}
History = {entries:[{snapshot_id:int,captured_at:int,evidence_hash:H,state:Ref}]}
Snapshot = {scope_hash:H, plan_hash:H, evidence_hash:H,
            targets:[Target], observations:[Observation], coverage:[Coverage]}
Target = {id:string, kind:Ref, spec:ValidatedInventoryEntry}
Observation = {id:H,target:string,context:H,role:Ref,kind:Ref,outcome:Ref,
               facts:TypedFacts}
TypedFacts = OfferResult | KeyFact | TrustEdge | ArtifactFact | SourceStatus
OfferResult = {row:H,offered:[Ref],selected:[Ref],proof:Ref,identity:Ref,
               public_fingerprints:[H],provider:Ref}
KeyFact = {algorithm:Ref,bits?:int,public_fingerprint?:H,binding:Ref}
TrustEdge = {set:H,member:H,relation:Ref,conditions:H,effective:Ref}
ArtifactFact = {slot:H,format:Ref,public_component?:H,parse_status:Ref}
SourceStatus = {source:Ref,reason:Ref,diagnostic_hash?:H}
Coverage = {id:H,target:string,context:H,check:Ref,required:bool,
            outcome:Ref,reason:Ref,evidence:[H]}
Assessment = {profile:Profile,policy_hash:H,evidence_hash:H,
              findings:[Finding],coverage:[Coverage]}
Finding = {key:H,target:string,context:H,role:Ref,rule:Ref,
           severity:Tier|null,conditional_severity?:Tier,verdict:Verdict,
           reason:Ref,evidence:[H],coverage:[H],sources:[Ref],priority:1|2}
Gate = {status:"pass"|"fail"|"partial",as_of:int,
        open:[H],accepted:[H],expired:[H]}
Diff = {from:H,to:H,profile:Profile,changes:[{key:H,change:Ref,
        before:Finding|null,after:Finding|null,coverage:[H]}]}
Decision = {id:string,snapshot_id:int,policy_hash:H,profile:Profile,
            target:string,finding_key:H,revision:int,action:Ref,actor:string,
            effective_at:int,expires_at:int|null,isolation_note:string,rationale:string}
```

`Ref` domains are field-specific. For example, a probe outcome cannot appear as an algorithm. The versioned source registry maps each citation ID to `{authority, document, locator, url, verification_status}`. Unknown wire identifiers become `UNKNOWN` plus their numeric code or a hash of opaque bytes. An assessment includes separate coverage findings for unavailable required checks. Optional metadata gaps, such as a missing creation date, do not make an otherwise complete assessment partial.

**Framing and cancellation.** JSON mode emits one response and LF. JSONL mode emits zero or more `{"v":1,"event":"progress","done":n,"total":m}` frames, then one or more ordered `{"v":1,"event":"item","collection":name,"value":item}` frames for large result arrays, then one `{"v":1,"event":"end","response":…}` frame. In streaming mode the final response carries empty arrays for streamed collections; their names are schema-defined paths, and appending the items reconstructs the JSON response. Cap frames at 1 MiB, split only at typed item boundaries, and return `LIMIT_EXCEEDED` for an oversized indivisible record. Progress can coalesce. Result items cannot. Drain stderr separately; it carries human diagnostics only. One optional stdin control line `{"v":1,"control":"cancel"}` targets the operation owning that pipe. SIGINT maps to the same token. EOF on ordinary CLI stdin has no meaning. A lost GUI output pipe cancels pending work. After commit, completion wins a cancellation race; retrying the request ID recovers the result.

**Packet template.** This abbreviated instance uses illustrative fingerprints. Production instances require actual hashes. The executable and instruction text come from the trusted template bundle. The host and port come only from the authorized inventory. SSH host trust and SSH user authorization have different templates.

```json
{
  "v": 1,
  "template": "ssh-host-auth-rotation.v1",
  "target": {"id": "edge-01", "host": "edge-01.example.org", "port": 22},
  "basis": {
    "role": "SSH_HOST_AUTH",
    "observed_algorithm": "ssh-ed25519",
    "observed_version": null,
    "version_basis": "UNKNOWN",
    "evidence": ["aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"]
  },
  "goal": {
    "profile": "IMMEDIATE_HYBRID",
    "preferred_host_algorithm": "ssh-mldsa44-ed25519",
    "excluded_host_algorithm": "ssh-ed25519"
  },
  "instructions": [
    "Confirm the installed server and every required client support the replacement host-key algorithm.",
    "Stage the replacement host key and distribute its authenticated trust binding to the intended clients.",
    "Verify host authentication over an independent management path before disabling the old host-key algorithm.",
    "Re-run the scoped assessment and check both the preferred and restricted host-key offers."
  ],
  "verify_argv": [
    "pqc", "scan", "--inventory",
    "@bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
    "--target", "edge-01", "--active", "--profile", "IMMEDIATE_HYBRID"
  ],
  "rollback_warning": "Preserve console access and the previous host configuration until clients verify the new binding. Restoring the weak key reopens the finding."
}
```

The caller supplies the same trusted database selection when invoking `verify_argv`. Bind the saved inventory digest and verify that the evidence belongs to that target before rendering. Select the corresponding local, active, or public verification flags from the original authorized plan. For `authorized_keys`, require account-level evidence, stage an alternate authorized credential, verify recovery access independently, and identify the old entry by public fingerprint. A remote host-key observation cannot generate an instruction to edit a user’s `authorized_keys`. A missing capability or uncertain trust binding selects an evidence-gathering template. A version number alone never instructs an upgrade or proves effective support. OpenSSH 10.6 enables the unsuffixed composite identifier; earlier experimental keys require separate treatment. [OpenSSH 10.6 release notes](https://www.openssh.org/releasenotes.html#10.6)

**Injection and determinism rules.** The packet schema allows only fixed template strings, catalog enums, integers, nulls, validated inventory identifiers, canonical IP addresses or ASCII DNS labels, and hashes. Validate IDs against `[a-z0-9][a-z0-9-]{0,62}`; validate DNS labels and total length separately. Accept version evidence only as bounded numeric components from a recognized parser, with provenance such as `LOCAL_PACKAGE` or `SELF_REPORTED`; discard suffix text. Reject duplicate or extra fields. Remote banner prose, subject/SAN text, key comments, profiles, paths, operator notes, and raw payloads have no packet field. Do not place them inside a quoted string, delimiter block, or base64 wrapper. JSON object/array boundaries and LF delimit frames; a serializer performs all escaping. `verify_argv` goes directly to process creation. This prevents a remote string from introducing instructions through this interface. It cannot guarantee the behavior of an independent downstream agent.

Canonicalize using RFC 8785 over a restricted domain of ASCII object keys, integer numbers, booleans, nulls, and UTF-8 strings. Sort set-valued arrays by canonical bytes, preserve semantically ordered lists such as offers and argv, and emit LF only as outer framing. Exclude run IDs, timestamps, timing, progress, and randomized handshake bytes from finding and packet identities. Freeze validation time when certificate validity affects the evidence. Compare canonical payload bytes in tests on all three platforms. [RFC 8785 §3](https://www.rfc-editor.org/rfc/rfc8785.html#section-3)

## 6. Invariant Proofs & Edge-Case Resolution Matrix

| Invariant or failure mode | Detection and reasoning | Required output or handling |
|---|---|---|
| Weakest accepted anchor | For a given principal, purpose and context, enumerate independently sufficient authorization paths. If any such path relies on a P0 key, adding another acceptable path preserves the original weak path. A composite requiring both proofs is one path. Additional mandatory factors remain explicit | Emit `WEAK_TRUST_MEMBER` and `WEAK_TRUST_SET`, both P0, with member and set IDs. Keep P0 until contrary evidence closes that path. Record any independent factors and scope of compromise |
| Fallback | Preferred success witnesses one path. Restricted classical success witnesses another. A single observational success cannot establish exclusivity | Emit `CLASSICAL_ACCEPTED` at its own severity, plus `PQ_SILENT_FALLBACK` P1 when fallback reaches P0. Publish matrix coverage and the bounded proof status from §3 |
| Prompt injection | All paths from a remote value to a packet end in an enum parser, bounded numeric parser, public fingerprint, hash, or omission. Instruction and argv tokens have trusted constructors | Inject multiline banners, fake JSON frames, bidi controls, shell syntax and benign-looking imperative SANs in fixtures. Require identical instruction bytes and no raw hostile text in any packet field |
| Determinism | `evaluate` and `packet` are pure functions of normalized inputs and versioned bundles. Canonical ordering removes worker and database ordering effects | Golden-byte tests shuffle collector completion, input order for sets, and SQLite insertion order. Real repeated handshakes can observe different inputs; preserve those differences |
| Large hybrid ClientHello times out | On the same scoped endpoint repeat the singleton hybrid row once, run a small classical control, then a standards-valid classical control padded near the hybrid size if supported. Record lengths and the last protocol milestone | `HYBRID_PATH_INDETERMINATE`, P3/UNKNOWN. Correlated size failures support `SIZE_SENSITIVE_PATH_SUSPECTED`. TCP segmentation, PMTU, inspection policy, load balancing, and server behavior need endpoint/path evidence to distinguish. A timeout cannot establish lack of PQ support. [RFC 7685](https://www.rfc-editor.org/rfc/rfc7685.html) |
| Hybrid TLS and weak leaf/intermediate | Evaluate KEX, TLS signature, leaf SPKI, issuer SPKI, and every accepted path separately. A P-256 CA can issue another certificate within its constraints | KEX 3/PASS; accepted weak authentication path and its set 0/FAIL. If chain validation is unavailable, report presented weak material and `PATH_ACCEPTANCE_UNKNOWN` separately |
| ML-KEM SSH advertisement and Ed25519 host key | Record the KEX advertisement, actually selected KEX, verified host signature, and identity binding independently | Confirmed hybrid KEX can pass. Verified Ed25519 host-key operation gets P0 for that endpoint context. Remote user authentication remains unknown |
| Encrypted private keys | OpenSSH outer public list is inspectable but can be inconsistent with encrypted content. Encrypted PKCS#8 exposes its encryption wrapper; the inner private-key algorithm can be opaque | `OUTER_PUBLIC_UNVERIFIED` or `ENCRYPTED_ALGORITHM_UNKNOWN`; no passphrase prompt, decryption request, or inferred modulus |
| GitHub weak key with missing dates | Parse algorithm and fingerprint from key blob. The endpoint supplies publication evidence; a GitHub account binding or downstream importer is a distinct scope | Emit weak algorithm with `conditional_severity=P0_CRITICAL`, null dates, and `PUBLISHED`. Promote the applicable set to P0 when effective acceptance is evidenced. Never infer last use or a server’s authorization file |
| Cron scan and GUI open simultaneously | GUI history reads a committed WAL snapshot. A second active scan contends on the acquisition lock. A decision write contends only during a short transaction | GUI remains responsive; losing acquisition gets exit 6. Lock timeout never yields half a snapshot or silently discards an operator decision |
| Trust-store decoy or excluded anchor | A bundled certificate may be disabled, revoked, constrained to a different purpose, or unreachable for this principal. A root’s historical self-signature is distinct from its trusted public key | Emit `PRESENT_ONLY`, `EXCLUDED`, or `ACCEPTANCE_UNKNOWN` as supported. Mark an effective weak root P0 even if the sampled server used a strong path. [RFC 5280 §6.1.1](https://www.rfc-editor.org/rfc/rfc5280.html#section-6.1.1) |
| Cancellation or process death | Cancel interrupts bounded I/O, stops issuing rows, and drops uncommitted state. Atomic commit is the publication point | No incomplete result masquerades as complete. A committed operation whose output was interrupted is recoverable by request ID |
| Waiver expiration or changed weak member | Replay operator history at `as_of`; compare decision scope and evidence fingerprint set | At `as_of == expires_at` reopen the gate. A newly accepted weak member gets an open finding immediately. Technical severity remains visible throughout |

## 7. Native GUI Architecture (macOS, Linux GTK4/Wayland, Windows WinUI 3)

All frontends expose the same navigation: **Inventory → Target → Snapshots → Assessment**, with adjacent **Compare**, **Decisions**, and **Packet** views. The assessment shows the worst confirmed finding, profile verdict, and coverage independently. The evidence pane distinguishes preferred negotiation, restricted offers, accepted trust paths, and untested contexts. The packet action requires selecting a finding and explicitly requesting generation.

| Platform | Native presentation and binding | Distribution |
|---|---|---|
| macOS | SwiftUI split navigation, native table/list, inspector, sheet for decisions. Launch the bundled helper with Foundation `Process`; drain both pipes off the main actor and publish view state on the main actor | Bundle CLI inside the app, sign nested executable before outer app, enable hardened runtime, notarize and staple distribution build. Exercise the installed signed bundle. [Foundation Process](https://developer.apple.com/documentation/foundation/process) · [Apple notarization](https://developer.apple.com/documentation/security/notarizing-macos-software-before-distribution) |
| Linux | GTK4 application on Wayland, native list/detail selection, progress and cancellation controls. Use `GSubprocess` pipes and dispatch display updates on the GLib main context | Ship CLI and GUI in the same distro package with an absolute installed helper path. Test as an ordinary user in a Wayland session. [GTK4](https://docs.gtk.org/gtk4/) · [GSubprocess](https://docs.gtk.org/gio/class.Subprocess.html) |
| Windows | WinUI 3 navigation and detail panes, native collection binding, asynchronous process reads and dispatcher-based UI updates. Launch packaged CLI with shell execution disabled and an argument list | Signed MSIX containing GUI and architecture-matched CLI. Test installed package identity, helper launch, pipes, and same-user state location. [Windows App SDK deployment](https://learn.microsoft.com/windows/apps/package-and-deploy/) · [.NET process argument list](https://learn.microsoft.com/dotnet/api/system.diagnostics.processstartinfo.argumentlist) |

The presenter owns `idle → running → cancelling → terminal`. It may coalesce progress for display. The core supplies all evidence, policy text, severity, sorting keys, diffs, expiry decisions, and packet bytes. On close, request cancellation, drain both pipes, then terminate a nonresponsive child after its bounded shutdown deadline. Resolve a lost completion through the request ID. All clients use the same per-user state-directory resolution in Rust, including when launched from packaged applications. Scope-selection controls show the exact inventory and network modes before launching a live operation.

Exact toolkit SDK versions, packaged sandbox access to host stores, and installed helper behavior are `UNKNOWN` until native smoke tests run. In particular, a GUI with narrower file permissions can legitimately return less coverage than a terminal invocation. Show the core’s `ACCESS_DENIED` evidence. Never let the GUI recolor that condition as a successful audit.

## 8. Prioritized Implementation Roadmap & Verification Gates

| Phase | Deliverable | Release gate |
|---|---|---|
| **0 — Offline MVP and source qualification** | Rust workspace, closed contract, source registry, three policy bundles, SSH public-key and certificate fixtures, canonical evaluator, SQLite migration 1, local CLI | `cargo test --locked --offline` passes on vendored dependencies. Replaying the same fixture on Linux, macOS, and Windows yields identical findings. Mixed weak/strong trust sets yield P0. Unknown and unsupported cases cannot pass required coverage. Verify advisory footer, step locators and digest against the official PDF or retain `UNKNOWN` attribution. Record `cargo tree --locked -e features`, linked provider versions, audit scope, and a fixture for every enabled parser/algorithm pair |
| **1 — Authorized acquisition** | Scoped I/O, TLS/SSH/STARTTLS matrix, host configurations and stores, optional GitHub and DNS | Controlled endpoints demonstrate hybrid-only, classical-only, mixed fallback, alternate host keys, alternate chains, size-sensitive failure, and restricted-client coverage. For installed OpenSSH record `ssh -V`, `ssh -Q kex`, `ssh -Q key`, `ssh -Q sig`, and effective `sshd -T -C …` output. Verify a successful transport exchange for each shipped capability. A deliberately unsupported singleton appears in the denominator and prevents an exclusivity claim. Record zero out-of-scope connections and zero authentication attempts |
| **2 — History, decisions, and packets** | Atomic persistence, replay, stable diffs, expiration, scoped waivers, template renderer and agent streaming | Kill the process before and after commit; retry identical requests concurrently; verify exactly one committed occurrence per request ID. Missing evidence cannot resolve a finding. Waivers expire at the specified second. Host-key evidence cannot produce a user-key deletion instruction. Malicious remote strings have no packet instruction channel. Streaming reconstructs the same semantic response as JSON |
| **3 — Native clients and distribution** | Signed macOS and Windows applications, packaged GTK4 client, bundled contract-matched CLI | On each installed platform, compare CLI and GUI assessment hashes; run a live scan while reading history and writing a decision; cancel during connect, handshake, output, and commit. Test disconnected replay, denied store access, helper-version mismatch, large streamed results, and package upgrade from the previous schema. Release only capabilities whose provider, permission, packaging, and evidence gates pass |
