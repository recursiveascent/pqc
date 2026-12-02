# SPECIFICATION: POST-QUANTUM CRYPTOGRAPHIC AUDIT & MIGRATION TOOL (ARCHITECTURE & DESIGN)

## 1. OBJECTIVE
Produce a complete, implementation-ready technical architecture for a local-first, deterministic cryptographic posture auditing and migration-tracking tool.

Target operators: software engineers, SREs, DevOps engineers, sysadmins, and Linux/Unix operators securing infrastructure they own or are explicitly authorized to assess.

Primary execution model:
- Core engine is 100% deterministic and offline-capable (no runtime LLM or cloud API dependency required for scanning, gap analysis, or state tracking).
- Primary caller is an external LLM/coding agent invoking the CLI or structured IPC interface; secondary callers are human operators via CLI or native desktop GUI.
- On explicit operator/agent request, the tool deterministically synthesizes structured, evidence-grounded remediation prompt packets for downstream execution agents (e.g., "SSH into host X, upgrade OpenSSH to >= 10.6, generate ssh-mldsa44-ed25519 host key, remove ssh-ed25519 from sshd_config and authorized_keys, then re-verify").

---

## 2. NORMATIVE CRYPTOGRAPHIC BASELINE (DEC 2026 ADVISORY)
Anchor all classification rules to the December 2, 2026 NSA Cybersecurity Advisory (PP-26-4956, "Immediate Actions to Push Toward Post-Quantum"), CNSA 2.0, and Filippo Valsorda's Dec 2, 2026 analysis (`words.filippo.io/nsa-advisory/`):

### 2.1 Threat Premise
- 256-bit elliptic curves (`P-256` / `secp256r1`, `Curve25519` / `X25519` / `Ed25519`) and ~256-bit prime-subgroup pairing-based curves (e.g., `BLS12-381`) are treated as urgently compromised/degraded due to newly disclosed classical/near-term weaknesses, in addition to harvest-now-decrypt-later (HNDL) quantum threats.
- Confidentiality (key exchange) is Priority 1 for immediate transition; authentication (signatures, certificates, SSH keys, code signing, trust anchors) is Priority 2, subject to the Weakest-Anchor Invariant (Section 5.1).

### 2.2 Mandatory Policy Profiles
Define evaluation rules against three explicit, selectable target profiles:
1. `IMMEDIATE_HYBRID` (Default operational target):
   - **Key Exchange (TLS 1.3 / SSH):** ML-KEM hybrid required (TLS: `X25519MLKEM768` per IETF RFC 10024 or `SecP384r1MLKEM1024`; SSH: `mlkem768x25519-sha256` or `sntrup761x25519-sha512` where ML-KEM unavailable—flag `sntrup` as non-NIST transitional). Non-PQ fallback MUST be detected and flagged.
   - **Authentication / PKI / SSH Keys:** ML-DSA (`ML-DSA-44`/`65`/`87`, OpenSSH 10.6 `ssh-mldsa44-ed25519`) preferred; `RSA >= 3072` or `ECDSA P-384`/`P-521` permitted as explicit `STOPGAP`; `RSA-2048` permitted only as `LEGACY_EXCEPTION`.
2. `CNSA_2_0_STRICT` (NSS target):
   - **Key Exchange:** `ML-KEM-1024` only (hybrid flagged as transitional unless explicitly waived).
   - **Authentication:** `ML-DSA-87` (and LMS/XMSS for firmware/software signing).
3. `STOPGAP_NO_256_ECC` (Emergency triage where PQC stacks are unavailable):
   - Prohibits all 256-bit ECC (`P-256`, `X25519`, `Ed25519`), `DSA`, finite-field `DH`, and pairing-based curves; requires `RSA >= 3072` or `P-384`/`P-521`.

### 2.3 Severity Tiers (Binding Definitions)
- `P0_CRITICAL`: Active use or acceptance of 256-bit ECC (`P-256`, `X25519`, `Ed25519`), `DSA`, legacy finite-field `DH`, or pairing-based curves (`BLS12-381`, etc.) in key exchange OR as an accepted authentication anchor/certificate.
- `P1_HIGH`: Non-PQ classical key exchange using stopgap primitives (`P-384`, `P-521`, `RSA`) without ML-KEM hybrid (exposed to HNDL), OR TLS < 1.3 enabled, OR PQC enabled alongside silent fallback to `P0_CRITICAL` algorithms.
- `P2_MEDIUM`: Stopgap classical authentication (`RSA-3072+`, `P-384`/`P-521`) or `LEGACY_EXCEPTION` (`RSA-2048`) where ML-DSA migration is pending.
- `P3_INFO`: Compliant with active profile, or metadata gap (`UNKNOWN` remote capability due to protocol/access limits).

---

## 3. HARD ARCHITECTURAL CONSTRAINTS
1. **Core Implementation:** Single Rust workspace producing a reusable core library crate and a standalone CLI binary.
2. **Native GUIs:** Thin, native desktop frontends using platform-native toolkits:
   - macOS: Swift / SwiftUI (or AppKit where required).
   - Linux: GTK4 (Wayland-first).
   - Windows: WinUI 3 (Windows App SDK).
   - No Electron, no WebView wrappers, no Qt, no cross-platform canvas toolkits.
   - Define and justify ONE concrete Rust-to-GUI integration boundary (e.g., UniFFI vs. C-ABI FFI vs. local CLI/JSON-RPC subprocess) and enforce zero business logic duplication in GUI layers.
3. **Inspection Collectors (Modular Plugin/Trait Architecture):**
   - **Active Network Probes:** TLS/HTTPS (including STARTTLS where applicable), SSH key-exchange and host-key negotiation (must test both preferred negotiation AND downgrade/fallback offers).
   - **Local Host Inspection:** `~/.ssh/*`, `/etc/ssh/sshd_config`, `/etc/ssh/ssh_host_*`, `authorized_keys`, `known_hosts`, system/local X.509 certificate stores, common server configs (nginx, Caddy, HAProxy, Envoy).
   - **Public Identity Sources:** Well-known public endpoints (e.g., `https://github.com/<user>.keys`, GitHub org/user GPG keys, DNS/TLSA/SSHFP records) with explicit opt-in and rate-limit compliance.
4. **Longitudinal State Store:** Local embedded database (e.g., SQLite with strict schema migrations) storing:
   - Target inventory, timestamped scan snapshots, normalized cryptographic findings, diff/regression detection across runs, operator risk acceptances/mitigations (with expiration dates, and isolation notes per NSA Action 6), and remediation status.
5. **Agent-First Interface:**
   - Deterministic, versioned JSON/JSONL output on `stdout` (human logs strictly on `stderr`), documented non-zero exit codes (e.g., policy fail vs. runtime error vs. partial scan), idempotent subcommands.
   - Deterministic **Remediation Prompt Packet Generator**: renders parameterized, template-driven prompts (no LLM required) containing exact target host, observed algorithm/version evidence, target state, verification command to re-run this tool, and rollback warning.
6. **Responsible Use & Authorization Guardrails:**
   - Assume operator good intent. Naming a host (on the command line or in an inventory file) is the authorization to probe it; no confirmation prompt or permission flag is required. The tool itself never chooses network targets beyond the local machine's own listeners: no discovery by certificate name, range expansion, or port sweeping.
   - Active probing MUST still enforce strict per-host concurrency and rate limits and send zero exploitation/fuzzing payloads (protocol handshakes only).

---

## 4. EXPLICIT EXCLUSIONS (OUT OF SCOPE)
Do NOT design or propose any of the following:
- Automated remote remediation (the tool MUST NOT SSH into remote hosts or mutate remote configurations).
- Vulnerability exploitation, brute-forcing, credential testing, or port-sweeping of arbitrary internet ranges.
- Custom cryptographic primitive implementations (use audited Rust protocol/parsing crates).
- Cloud SaaS backend, multi-tenant auth server, or telemetry/phone-home systems.
- Embedded/runtime LLM inference inside the Rust core.
- Web UI or Electron/Tauri wrappers.

---

## 5. MANDATORY ANALYTICAL TASKS
Perform the following analyses before finalizing the architecture; surface all findings in the output schema:

1. **Invariant Verification:** Prove how the design enforces each invariant, or specify the exact mitigation where enforcement is impossible:
   - *Weakest-Anchor Auth Invariant:* Adding an ML-DSA or RSA-3072 key while leaving an `ssh-ed25519` key in `authorized_keys` or a `P-256` root/intermediate in a trust store provides zero protection against 256-bit ECC key compromise. The evaluator MUST flag the entire trust set as `P0_CRITICAL` until the weak anchor is removed.
   - *Downgrade/Fallback Detection Invariant:* A single default TLS/SSH handshake that negotiates `X25519MLKEM768` is insufficient if the server still accepts `X25519` or `P-256` from a classical client. Define the exact multi-probe handshake matrix required to prove exclusive enforcement.
   - *Prompt-Injection Isolation Invariant:* Remote SSH banners, TLS certificate `Subject`/`SAN` fields, and GitHub profiles are attacker-controlled untrusted strings. When generating downstream agent prompt packets, the tool MUST prevent untrusted remote strings from injecting instructions into the generated prompt. Specify exact sanitization, structural delimiters, and allowlist encoding rules.
   - *Determinism Invariant:* Identical inputs + identical policy profile MUST produce byte-identical JSON findings and prompt packets (excluding explicitly isolated scan-timestamp metadata).
2. **Cross-Layer Contradiction Check:** Audit the boundary between the Rust core and the three native GUI toolkits (macOS/Swift, Linux/GTK4-Wayland, Windows/WinUI 3). Identify concrete failure modes (async cancellation of long scans, streaming progress events, SQLite write-locking when CLI agent and GUI run concurrently, binary packaging/signing) and resolve them with a single unified mechanism.
3. **Edge-Case Falsification & Failure-Mode Tracing:** Trace at least 6 concrete failure modes and specify exact handling:
   - Middlebox/firewall dropping oversized ML-KEM TLS ClientHello packets (TCP fragmentation/MTU issues) vs. server lacking PQC support.
   - Hybrid TLS key exchange (`X25519MLKEM768`) succeeding while the leaf or intermediate X.509 certificate uses `P-256` ECDSA.
   - OpenSSH server advertising `mlkem768x25519-sha256` KEX while presenting an `ssh-ed25519` host key.
   - Private keys on disk encrypted with passphrases (can inspect public key type without decrypting? Handle PKCS#8 / OpenSSH format differences).
   - GitHub `.keys` endpoint returning `ssh-ed25519` or `ecdsa-sha2-nistp256` without key creation/last-used metadata.
   - Concurrent execution by an automated CI/agent cron job and a human opening the native GUI against the same SQLite database.
4. **Anti-Bloat Constraint:** Every crate dependency, database table, CLI subcommand, and IPC message MUST map 1:1 to a requirement in Sections 2–3. Reject speculative abstractions (e.g., generic distributed job queues, plugin marketplaces, GraphQL APIs).

---

## 6. EVIDENCE & UNCERTAINTY CONTRACT
- Cite exact standards, RFC numbers, IANA codepoints/names, NIST FIPS identifiers, and NSA advisory sections for every cryptographic claim (e.g., FIPS 203, FIPS 204, RFC 10024, OpenSSH algorithm strings).
- If any specific wire identifier, software version capability (e.g., exact OpenSSH 10.6 key-type string or Rust crate version supporting ML-KEM/ML-DSA parsing), or OS toolkit API detail cannot be verified with certainty, label it explicitly as `UNKNOWN` and state the exact command or primary source required to verify it. Do NOT guess or interpolate.

---

## 7. REQUIRED OUTPUT SCHEMA & STOPPING CONDITIONS
Output ONLY the following 8 numbered sections in strict order. Use tables, schemas, and concrete Rust/SQL/JSON definitions. Omit introductory or concluding commentary.

1. **System Architecture & Workspace Layout:** Rust crate graph, module boundaries, and exact justification for the Rust-to-Native-GUI bridge (Swift / GTK4 / WinUI 3) including concurrency/locking resolution.
2. **Cryptographic Classification Matrix:** Exact table mapping protocol (TLS, SSH, X.509/PKI, local keys, GitHub keys) × primitive/identifier × policy profile (`IMMEDIATE_HYBRID`, `CNSA_2_0_STRICT`, `STOPGAP_NO_256_ECC`) → severity tier + exact standard citation (or `UNKNOWN`).
3. **Active & Passive Collector Specifications:** Exact multi-probe handshake logic (including downgrade detection), local file parsers, public-source fetchers, and authorization/rate-limit enforcement.
4. **Data Model & Longitudinal Tracking Schema:** Complete SQLite DDL (tables, indexes, WAL/locking config) supporting snapshots, diffs, regressions, mitigations, and expiring risk acceptances.
5. **Agent-First CLI & Remediation Prompt Packet Contract:** Exact subcommand grammar, exit code table, JSON output schema, and the Prompt-Injection-Safe Remediation Prompt Packet template + sanitization rules.
6. **Invariant Proofs & Edge-Case Resolution Matrix:** Structured table covering all 4 invariants and all 6+ failure modes from Section 5 with exact detection and handling logic.
7. **Native GUI Architecture (macOS, Linux GTK4/Wayland, Windows WinUI 3):** View hierarchy, state binding to the Rust core, and minimal packaging/distribution plan without business-logic duplication.
8. **Prioritized Implementation Roadmap & Verification Gates:** Phased build plan (Phase 0 MVP through Phase 3 GUI) with concrete, testable acceptance criteria per phase.

**Stopping Condition:** Stop immediately after Section 8. Do not emit sample marketing copy, motivational summaries, or unrequested full source-code files beyond interface definitions, DDL, and schemas.
