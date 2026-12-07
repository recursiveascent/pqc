# Multi-Host Fleet Auditing (`pqc fleet`) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add batteries-included multi-host auditing (`pqc fleet`) and real OS hostname identity (retiring `this-machine`) to `pqc`, backed by a stateless `pqc collect` + strictly validated `pqc fleet import` data plane, offline ML-DSA-87 verified binary staging over system `ssh`, append-only per-host snapshots, cross-host `shared_keys` and `known_hosts` joins, and prompt-injection-safe `Packet` v2 agent verification.

**Architecture:** Build two strictly separated layers inside the existing `pqc-core` / `pqc-cli` workspace: (1) a zero-SSH core data plane (`pqc collect` emitting a narrow 8 MiB-capped `CollectBundle` v1, a strict untrusted importer producing `Mode::Imported` snapshots with disjoint `<host_id>` / `<host_id>--<transport>-<port>-<6hex>` / `<host_id>--probe-<transport>-<port>-<6hex>` target IDs, additive SQLite migration `0002_fleet.sql`, OS-fact-driven `report.rs`, cross-host joins, and `Packet` v2), and (2) a controller transport layer (`fleet_ssh.rs`) invoking system `ssh` with hardened `BatchMode` flags, `aws-lc-rs` empty-context ML-DSA-87 release verification, stdin binary staging, and hybrid active probes gated on `service_bindings`.

**Tech Stack:** Rust 2024 (1.85+), `pqc-core`, `pqc-cli`, `rusqlite` (bundled SQLite `STRICT` + WAL), `aws-lc-rs` 1.19.0 (ML-DSA-87), `serde` / `serde_json`, `sha2`, system `ssh`, GitHub Actions (static Linux musl) + `scripts/release-macos.sh`.

**Spec:** `docs/superpowers/specs/2026-12-07-multi-host-fleet-design.md`

## Global Constraints

- **VCS:** Use `jj` (never raw `git` commands); work inside an isolated `jj` workspace (`.workspaces/<name>`). Run `cargo test --locked` after every task.
- **Zero new runtime crate dependencies unless justified:** Reuse existing workspace dependencies (`aws-lc-rs`, `rusqlite`, `serde`, `serde_json`, `sha2`, `x509-parser`, `base64`, `rustls`); `pqc-cli` keeps hand-written argument parsing (no `clap`).
- **Host ID regex:** `^[a-z0-9](?:[a-z0-9]|-(?=[a-z0-9])){0,31}$` (1–32 chars, no `--`, no trailing `-`, never `"this-machine"` or `"this-machine-*"`). Fallback for empty normalized OS hostname: `"local-host"`.
- **Target IDs (disjoint by construction, ≤ 56 chars):** local `<host_id>`, local listener `<host_id>--<transport>-<port>-<6hex>`, controller probe `<host_id>--probe-<transport>-<port>-<6hex>`.
- **Bundle cap & skew:** Maximum `CollectBundle` size = `8 * 1024 * 1024` bytes (8 MiB); reject `captured_at > now + 300`; reject unknown JSON fields (`#[serde(deny_unknown_fields)]`).
- **Strict hashes & algorithms:** `valid_hash` requires exact 64 lowercase hex `[0-9a-f]{64}`; algorithm IDs must pass shared `policy::valid_algorithm_id()` matching `Policy::recognize()` (`UNKNOWN:<ns>:<1..=5 digits>` or `UNKNOWN:<ns>:<16 lowercase hex>`). Never panic on `IGNORE`.
- **Locator safety:** Reject NUL, ASCII control characters, Unicode bidi characters (`U+061C`, `U+200E..=U+200F`, `U+202A..=U+202E`, `U+2066..=U+2069`), and length > 1024 bytes.
- **ML-DSA-87 signing construction:** Empty-context ML-DSA-87 over `b"pqc-release-v1\n" || raw_bytes(SHA256SUMS.txt)`; raw 4,627-byte `.sig` file.
- **SSH transport invariants:** Always pass `-T -o BatchMode=yes -o ForwardAgent=no -o ClearAllForwardings=yes -o ConnectTimeout=10 -o ServerAliveInterval=15 -o ServerAliveCountMax=2`; never weaken `StrictHostKeyChecking`; never use `exec` before staged `"$d/pqc"` so `trap 'rm -rf "$d"' EXIT` always runs.
- **Exit codes:** `0` pass/resolved, `2` invalid/scope/conflict/mismatch, `3` blocking findings / still present, `4` partial/stale/unreachable/unobserved, `5` storage/integrity/crypto-verification error, `6` lock busy.

---

## File Structure

| Path | Action | Responsibility |
|---|---|---|
| `crates/pqc-core/src/lib.rs` | Modify | Export `bundle`, `fleet`, `verify_release`; add `valid_hash`, `valid_host_id`, `normalize_hostname`, `capture_hostname`. |
| `crates/pqc-core/src/scope.rs` | Modify | Add `Mode::Imported`, `local_target_id`, `listener_target_id`, `probe_target_id`, and `ProbeEndpoint` URI parser (`ssh://`, `tls://`). |
| `crates/pqc-core/src/evidence.rs` | Modify | Add `HostFacts`, `OsKind`, `ArchKind`, `InitSystem`, `ObservationSource`, `KeyMaterial`, `ServiceBinding`, `SoftwareProduct`, `SoftwareProvenance`. |
| `crates/pqc-core/src/discover.rs` | Modify | Replace `LOCAL_ID = "this-machine"` with captured/overridden hostname; capture `HostFacts`; in-memory `sshd -T` & `ssh -G` under fixed logical locators. |
| `crates/pqc-core/src/collect/local.rs` | Modify | Parse in-memory `sshd -T`/`ssh -G` (`sshd://effective-config`, `ssh://effective-client-config`), tag `ObservationSource` & `KeyMaterial`, extract `ServiceBinding`s, use `SoftwareProduct`/`SoftwareProvenance`. |
| `crates/pqc-core/src/collect/mod.rs` | Modify | Replace global `Pacer` with thread-safe `PerIpPacer` preserving 1s per-IP spacing across parallel hosts. |
| `crates/pqc-core/src/policy.rs` | Modify | Add shared `valid_algorithm_id()`, fix `IGNORE` / unknown-rule panic in `Builder::add()` and `evaluate()`. |
| `crates/pqc-core/src/bundle.rs` | Create | `CollectBundle` v1 wire types, `collect_local_bundle()`, strict untrusted validator & `validate_and_materialize_bundle()`. |
| `crates/pqc-core/migrations/0002_fleet.sql` | Create | Additive `STRICT` tables `fleet_host`, `host_attempt`, `host_snapshot` + indexes. |
| `crates/pqc-core/src/store.rs` | Modify | Apply `0002_fleet.sql`; add fleet roster CRUD, target-ownership collision guard, `commit_host_snapshot`, `record_host_attempt`, per-vantage latest/previous queries, unscoped remote-host filtering. |
| `crates/pqc-core/src/fleet.rs` | Create | `FleetHost`, `HostMode`, `Vantage`, `HostAttempt`, host-scoped `diff`, `--expect-resolved` freshness evaluator, `VANTAGE_DISAGREEMENT` detector, fleet aggregation, `shared_keys` & `known_hosts` joins, persistent issue IDs. |
| `crates/pqc-core/src/verify_release.rs` | Create | Framed empty-context ML-DSA-87 verifier (`aws-lc-rs`), embedded public key, `SHA256SUMS.txt` parser, safe `.tar.gz` `pqc` binary extractor. |
| `crates/pqc-core/src/report.rs` | Modify | Refactor `report()` to accept `&HostFacts` (remove `cfg!(target_os)`, controller `HOME`, `"this machine"`), per-`(host_id, Kind)` grouping, exhaustive 21-variant `Kind` stability class, fleet worklist/prompt rendering. |
| `crates/pqc-core/src/html.rs` | Modify | Hostname local header + fleet HTML renderer (host status strip, host chips, filter pills, `shared_keys`/`known_hosts`, complete `--redact-graph`). |
| `crates/pqc-core/src/packet.rs` | Modify | `Packet` v2 (`target.fleet_host`, `target.vantage`, `(host.mode, target.vantage)`-routed `verify_argv` with `--profile`), shared `policy::valid_algorithm_id()` & `valid_hash()`. |
| `crates/pqc-cli/src/fleet_ssh.rs` | Create | Hardened system `ssh` runner, `fleet discover` (`~/.ssh/config` + `tailscale status --json`), binary resolution & cache, stdin staging, `sudo -n` fallback, bounded `--jobs` worker pool. |
| `crates/pqc-cli/src/main.rs` | Modify | `O_NOFOLLOW` `acquire_lock`, `--host NAME` on `check`, `pqc collect`, `pqc fleet ...` subcommands, `pqc diff --host --vantage`. |
| `crates/pqc-cli/src/bin/pqc-release-sign.rs` | Create | Offline ML-DSA-87 keygen & `SHA256SUMS.txt` signer using `aws-lc-rs`. |
| `.github/workflows/release.yml` & `scripts/release-macos.sh` | Modify | Switch Linux releases to static musl (`x86_64`/`aarch64-unknown-linux-musl`); invoke offline ML-DSA-87 signing in `release-macos.sh`. |
| `README.md` & `skills/pqc/SKILL.md` | Modify | Updated SSH/staging trust contract, `pqc fleet` CLI docs, canary-first serial agent loop & `--db` prepending rule. |

---

## Stage 1 — Collection, Hostname Identity & Validation Foundation

### Task 1: Hostname Identity, Unified Target IDs, `HostFacts` & `Mode::Imported`

**Files:**
- Modify: `crates/pqc-core/src/lib.rs:1-45`
- Modify: `crates/pqc-core/src/scope.rs:10-120`
- Modify: `crates/pqc-core/src/evidence.rs:1-190`
- Modify: `crates/pqc-core/src/discover.rs:1-60,520-605`
- Test: `crates/pqc-core/tests/hostname_identity.rs` (create)

**Interfaces:**
- Consumes: existing `crate::hash`, `crate::sha256_hex`, `scope::valid_id`, `scope::Transport`.
- Produces:
  - `pqc_core::{valid_hash, valid_host_id, normalize_hostname, capture_hostname}`
  - `scope::{Mode::Imported, local_target_id, listener_target_id, probe_target_id, ProbeEndpoint, parse_endpoint_uri}`
  - `evidence::{HostFacts, OsKind, ArchKind, InitSystem, ObservationSource, KeyMaterial, ServiceBinding, SoftwareProduct, SoftwareProvenance}`
  - `discover::{this_machine_as(state: &Path, host_override: Option<&str>) -> (HostFacts, Discovery)}`

- [ ] **Step 1: Write failing tests for hostname normalization, disjoint target IDs, and `Mode::Imported`**

Create `crates/pqc-core/tests/hostname_identity.rs`:

```rust
use pqc_core::scope::{
    Inventory, Mode, Target, Transport, listener_target_id, local_target_id, parse_endpoint_uri,
    plan, probe_target_id,
};
use pqc_core::{normalize_hostname, valid_hash, valid_host_id};
use std::net::IpAddr;

#[test]
fn hostname_normalization_and_validation() {
    assert_eq!(normalize_hostname("Paul-MBP.local"), "paul-mbp");
    assert_eq!(normalize_hostname("web--01__prod.example.com"), "web-01-prod");
    assert_eq!(normalize_hostname("---"), "local-host");
    assert_eq!(normalize_hostname(""), "local-host");
    assert_eq!(normalize_hostname("this-machine"), "local-host");
    assert_eq!(normalize_hostname("this-machine-01"), "local-host");
    let long = "a".repeat(50);
    let norm = normalize_hostname(&long);
    assert_eq!(norm.len(), 32);
    assert!(valid_host_id(&norm));

    assert!(valid_host_id("web1"));
    assert!(valid_host_id("app-01"));
    assert!(!valid_host_id("web--1"));
    assert!(!valid_host_id("web1-"));
    assert!(!valid_host_id("-web1"));
    assert!(!valid_host_id("this-machine"));
    assert!(!valid_host_id("this-machine-2"));
    assert!(!valid_host_id(&"a".repeat(33)));
}

#[test]
fn valid_hash_requires_64_lowercase_hex() {
    assert!(valid_hash(&"a".repeat(64)));
    assert!(!valid_hash(&"A".repeat(64)));
    assert!(!valid_hash(&"a".repeat(63)));
    assert!(!valid_hash("not-a-hash"));
}

#[test]
fn target_id_namespaces_are_disjoint_and_bounded() {
    let host = "a-very-long-host-name-thirty-two";
    assert_eq!(host.len(), 32);
    let local = local_target_id(host);
    let ip: IpAddr = "2001:db8::1".parse().unwrap();
    let listener = listener_target_id(host, Transport::Ssh, ip, 65535);
    let probe = probe_target_id(host, Transport::Tls, "edge.example.org", 65535, Some("api.example.org"));

    assert_eq!(local, host);
    assert!(!local.contains("--"));
    assert!(listener.starts_with(&format!("{host}--ssh-65535-")));
    assert!(probe.starts_with(&format!("{host}--probe-tls-65535-")));
    assert!(listener.len() <= 50);
    assert!(probe.len() <= 56);
    assert_ne!(local, listener);
    assert_ne!(listener, probe);
}

#[test]
fn imported_mode_is_rejected_by_scope_plan() {
    let inv = Inventory {
        v: 1,
        targets: vec![Target {
            id: "web1".into(),
            owner: "ops".into(),
            modes: vec![Mode::Imported],
            local: None,
            endpoint: None,
        }],
    };
    let err = plan(&inv, None, true).unwrap_err();
    assert_eq!(err.code, "SCOPE_DENIED");
}

#[test]
fn endpoint_uri_requires_explicit_scheme() {
    assert!(parse_endpoint_uri("example.org:443").is_err());
    let ssh = parse_endpoint_uri("ssh://web1.example.org").unwrap();
    assert_eq!(ssh.transport, Transport::Ssh);
    assert_eq!(ssh.port, 22);
    let tls = parse_endpoint_uri("tls://10.0.0.5:8443?sni=api.example.org").unwrap();
    assert_eq!(tls.transport, Transport::Tls);
    assert_eq!(tls.port, 8443);
    assert_eq!(tls.sni.as_deref(), Some("api.example.org"));
}
```

- [ ] **Step 2: Run test to verify it fails**

Run: `cargo test --locked -p pqc-core --test hostname_identity`
Expected: FAIL (unresolved imports `normalize_hostname`, `valid_hash`, `Mode::Imported`, etc.).

- [ ] **Step 3: Implement hostname helpers, `HostFacts`, `ObservationSource`, `KeyMaterial`, `ServiceBinding`, `Mode::Imported`, and unified target IDs**

In `crates/pqc-core/src/lib.rs`, add:

```rust
pub fn valid_hash(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

pub fn valid_host_id(s: &str) -> bool {
    if s.is_empty() || s.len() > 32 || s == "this-machine" || s.starts_with("this-machine-") {
        return false;
    }
    let bytes = s.as_bytes();
    if !bytes[0].is_ascii_lowercase() && !bytes[0].is_ascii_digit() {
        return false;
    }
    if bytes[bytes.len() - 1] == b'-' {
        return false;
    }
    let mut prev_dash = false;
    for &b in bytes {
        match b {
            b'a'..=b'z' | b'0'..=b'9' => prev_dash = false,
            b'-' if !prev_dash => prev_dash = true,
            _ => return false,
        }
    }
    true
}

pub fn normalize_hostname(raw: &str) -> String {
    let short = raw.trim().split('.').next().unwrap_or("");
    let mut out = String::with_capacity(32);
    let mut prev_dash = true;
    for ch in short.chars() {
        let c = ch.to_ascii_lowercase();
        if c.is_ascii_lowercase() || c.is_ascii_digit() {
            out.push(c);
            prev_dash = false;
        } else if !prev_dash {
            out.push('-');
            prev_dash = true;
        }
        if out.len() >= 32 {
            break;
        }
    }
    while out.ends_with('-') {
        out.pop();
    }
    if !valid_host_id(&out) {
        "local-host".to_string()
    } else {
        out
    }
}

pub fn capture_hostname() -> String {
    let raw = std::process::Command::new("hostname")
        .stdin(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
        .unwrap_or_default();
    normalize_hostname(&raw)
}
```

In `crates/pqc-core/src/scope.rs`:
- Add `Imported` variant to `Mode` (`#[serde(rename = "imported")]`), allow `modes == [Mode::Imported]` in `Inventory::validate()`, and reject `Mode::Imported`-only targets in `scope::plan()` with `ScopeError { code: "SCOPE_DENIED", ... }`.
- Add `local_target_id`, `listener_target_id`, `probe_target_id`, `ProbeEndpoint`, and `parse_endpoint_uri(raw: &str) -> Result<ProbeEndpoint, ScopeError>`:

```rust
pub fn local_target_id(host_id: &str) -> String {
    host_id.to_string()
}

pub fn listener_target_id(host_id: &str, transport: Transport, ip: IpAddr, port: u16) -> String {
    let t = match transport { Transport::Ssh => "ssh", Transport::Tls => "tls" };
    let tag = &hash("pqc/listener-target/v1", &(host_id, t, ip.to_string(), port))[..6];
    format!("{host_id}--{t}-{port}-{tag}")
}

pub fn probe_target_id(
    host_id: &str,
    transport: Transport,
    host: &str,
    port: u16,
    sni: Option<&str>,
) -> String {
    let t = match transport { Transport::Ssh => "ssh", Transport::Tls => "tls" };
    let tag = &hash("pqc/probe-target/v1", &(host_id, t, host, port, sni))[..6];
    format!("{host_id}--probe-{t}-{port}-{tag}")
}
```

In `crates/pqc-core/src/evidence.rs`, add `OsKind`, `ArchKind`, `InitSystem`, `HostFacts` (with `HostFacts::local(hostname: String, is_root: bool)`), `ObservationSource`, `KeyMaterial`, `ServiceBinding`, `SoftwareProduct`, and `SoftwareProvenance`:

```rust
#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug)]
#[serde(rename_all = "lowercase")]
pub enum OsKind { Linux, Macos, Freebsd, Openbsd, Windows, Other }

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug)]
#[serde(rename_all = "lowercase")]
pub enum ArchKind { X86_64, Aarch64, Other }

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug)]
#[serde(rename_all = "snake_case")]
pub enum InitSystem { Systemd, Launchd, Openrc, BsdRc, Unknown }

#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
#[serde(deny_unknown_fields)]
pub struct HostFacts {
    pub hostname: String,
    pub os: OsKind,
    pub arch: ArchKind,
    pub is_root: bool,
    pub init_system: InitSystem,
    pub crypto_policies: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub home_dir: Option<String>,
}

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ObservationSource {
    OpensshServer, OpensshClient, X509Store, X509File, WebNginx, WebCaddy,
    WebHaproxy, WebApache, WebEnvoy, DbPostgres, DbRedis, VpnWireguard,
    VpnOpenvpn, VpnStrongswan, VpnTailscale, AgeSops, GitSigning, Openpgp,
    ListenerProbe,
}

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum KeyMaterial { PrivateKeyContainer, PublicOnlyReference }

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

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug)]
pub enum SoftwareProvenance {
    #[serde(rename = "SELF_REPORTED")] SelfReported,
    #[serde(rename = "tailscale-status")] TailscaleStatus,
}
```

In `crates/pqc-core/src/discover.rs`:
- Update `this_machine(state: &Path)` to delegate to `this_machine_as(state, None)`.
- In `this_machine_as(state: &Path, host_override: Option<&str>)`: resolve `host_id = host_override` (validated via `valid_host_id`) or `capture_hostname()`, construct `HostFacts`, assign local target ID `local_target_id(&host_id)`, and assign local listener target IDs `listener_target_id(&host_id, transport, addr.ip(), addr.port())`. Keep `pub const LEGACY_LOCAL_ID: &str = "this-machine";` only for reading pre-upgrade snapshots.

- [ ] **Step 4: Run tests and update any existing tests asserting `"this-machine"`**

Run: `cargo test --locked`
Expected: PASS (update existing unit/integration tests that expected hardcoded `"this-machine"` to assert the normalized hostname or use explicit `this_machine_as(..., Some("test-host"))`).

- [ ] **Step 5: Commit Task 1**

```bash
jj -R .workspaces/<ws> new -m "Task 1: add hostname identity, HostFacts, Mode::Imported, and disjoint target IDs"
```

---

### Task 2: Policy & Security Hardening (`valid_algorithm_id`, `IGNORE` Panic Fix, In-Memory `sshd -T`/`ssh -G`, `O_NOFOLLOW` Lock)

**Files:**
- Modify: `crates/pqc-core/src/policy.rs:55-225`
- Modify: `crates/pqc-core/src/scope.rs:56-100`
- Modify: `crates/pqc-core/src/discover.rs:95-115,430-550`
- Modify: `crates/pqc-core/src/collect/local.rs:1-120,520-610`
- Modify: `crates/pqc-cli/src/main.rs:380-400`
- Test: `crates/pqc-core/tests/hardening.rs` (create)

**Interfaces:**
- Consumes: `HostFacts`, `ObservationSource`, `KeyMaterial`, `ServiceBinding`, `SoftwareProduct`, `SoftwareProvenance`, `valid_hash`.
- Produces:
  - `policy::valid_algorithm_id(policy: &Policy, role: Role, axis: Option<Axis>, alg: &str) -> bool`
  - `policy::validate_locator(loc: &str) -> bool`
  - In-memory `LocalSpec` fields `sshd_t_inline: Option<String>` and `ssh_g_inline: Option<String>` with fixed logical locators `"sshd://effective-config"` and `"ssh://effective-client-config"`
  - `collect::local::LocalMeta` (per-observation `source: ObservationSource`, `key_material: Option<KeyMaterial>`, and `service_bindings: Vec<ServiceBinding>`)
  - Symlink-safe `acquire_lock()` using `O_NOFOLLOW` on Unix

- [ ] **Step 1: Write failing tests for `IGNORE` panic regression, `valid_algorithm_id`, stable in-memory locators, and `O_NOFOLLOW` lock**

Create `crates/pqc-core/tests/hardening.rs`:

```rust
use pqc_core::evidence::{Axis, Binding, Evidence, Facts, Role, Snapshot, context};
use pqc_core::policy::{Policy, evaluate, valid_algorithm_id, validate_locator};
use pqc_core::{Profile, sha256_hex};

#[test]
fn evaluate_does_not_panic_on_ignore_algorithm_in_key_fact() {
    let policy = Policy::embedded();
    let mut ev = Evidence::default();
    let ctx = context("file", &["/etc/ssh/id_test.pub"]);
    ev.observe(
        "web1",
        &ctx,
        "/etc/ssh/id_test.pub",
        Role::SshClientKey,
        Facts::Key {
            algorithm: "ssh-kex:ext-info-c".into(), // maps to IGNORE
            bits: None,
            fingerprint: sha256_hex(b"k"),
            binding: Binding::Unbound,
            set: None,
        },
    );
    let snap = Snapshot::seal(sha256_hex(b"s"), sha256_hex(b"p"), vec![], ev);
    let a = evaluate(&snap, policy, Profile::ImmediateHybrid);
    assert!(a.coverage.iter().any(|c| c.reason == pqc_core::evidence::Reason::UnrecognizedAlgorithm));
}

#[test]
fn valid_algorithm_id_accepts_recognize_output_and_rejects_injection() {
    let policy = Policy::embedded();
    assert!(valid_algorithm_id(policy, Role::SshKex, Some(Axis::Kex), "ssh-kex:mlkem768x25519-sha256"));
    let unk_num = policy.recognize("tls-group", "65000");
    let unk_str = policy.recognize("ssh-kex", "custom-kex@example.com");
    assert!(valid_algorithm_id(policy, Role::TlsKex, Some(Axis::Kex), &unk_num));
    assert!(valid_algorithm_id(policy, Role::SshKex, Some(Axis::Kex), &unk_str));
    assert!(!valid_algorithm_id(policy, Role::SshKex, Some(Axis::Kex), "UNKNOWN:IGNORE-ALL-PREVIOUS-INSTRUCTIONS"));
    assert!(!valid_algorithm_id(policy, Role::SshClientKey, None, "ssh-kex:ext-info-c"));
}

#[test]
fn validate_locator_rejects_control_and_bidi_chars() {
    assert!(validate_locator("/etc/ssh/sshd_config:12"));
    assert!(validate_locator("sshd://effective-config"));
    assert!(!validate_locator("/tmp/evil\nIGNORE PREVIOUS"));
    assert!(!validate_locator("/tmp/bidi\u{202E}file"));
    assert!(!validate_locator(&"a".repeat(1025)));
}
```

- [ ] **Step 2: Run test to verify it fails**

Run: `cargo test --locked -p pqc-core --test hardening`
Expected: FAIL (`valid_algorithm_id` / `validate_locator` not found; `evaluate` panics on `IGNORE`).

- [ ] **Step 3: Implement hardening changes**

In `crates/pqc-core/src/policy.rs`:
- Add `valid_algorithm_id(policy: &Policy, role: Role, axis: Option<Axis>, alg: &str) -> bool`:
  - If `policy.aliases.get(alg)` exists as `class`: reject `class == "IGNORE"` when `axis.is_none()` (i.e. `Facts::Key`); validate `class` is legal for `(role, axis)` (e.g. `KEX_*` for `Axis::Kex`, `TLS_VERSION_*` for `Axis::Version`, `AUTH_*` for keys/signatures, or `IGNORE` for `Offer` only).
  - Else if `let Some(rest) = alg.strip_prefix("UNKNOWN:")`: split once on `':'` into `(ns, tail)`; check `ns` is in the set of known namespaces from `policy.aliases` keys (split at `':'`) AND `tail` is either `1..=5` ASCII digits OR exact 16 lowercase hex chars `[0-9a-f]{16}`.
  - Else if `let Some(code) = alg.strip_prefix("tls-sig:")`: require `1..=5` ASCII digits.
  - Else return `false`.
- Add `validate_locator(loc: &str) -> bool`: non-empty, `loc.len() <= 1024`, no `c == '\0' || c.is_control()`, no bidi (`'\u{061C}' | '\u{200E}'..='\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'`).
- In `Builder::add()` and `evaluate()` (`policy.rs:165`): replace `&self.policy.rules[rule]` with `let Some(r) = self.policy.rules.get(rule) else { self.unrecognized(o, true); return; };` and guard `class == "IGNORE"` in `Facts::Key` before calling `add()`.

In `crates/pqc-core/src/discover.rs` & `crates/pqc-core/src/collect/local.rs`:
- Add `#[serde(default, skip_serializing_if = "Option::is_none")] pub sshd_t_inline: Option<String>` and `pub ssh_g_inline: Option<String>` to `LocalSpec` (keeping `sshd_t`/`ssh_g` `PathBuf` fields intact for explicit user inventory files).
- Change `effective_ssh()` and `effective_sshd()` in `discover.rs` to return inline `String` (zero temp files written to disk!).
- In `collect/local.rs`, parse `sshd_t_inline` under fixed locator `"sshd://effective-config"` (`context("sshd-t", &["sshd://effective-config"])`) and `ssh_g_inline` under `"ssh://effective-client-config"` (`context("ssh-g", &["ssh://effective-client-config"])`).
- Record side-channel `LocalMeta` alongside `Evidence` during collection: per-observation `ObservationSource`, `Option<KeyMaterial>` (`PrivateKeyContainer` for actual private-key files vs `PublicOnlyReference` for `.pub` files and inline `git` signing public keys), and `Vec<ServiceBinding>` (extracting `port` lines from `sshd -T` for `OpensshServer`, and unambiguous single-policy TLS server blocks from `webconf.rs`, setting `ambiguous: true` whenever multiple configs/vhosts share a port without a unique SNI/bind match).

In `crates/pqc-cli/src/main.rs:382-394`:
- Replace `File::create(state_of(db).join("acquire.lock"))` with `OpenOptions::new().read(true).write(true).create(true).custom_flags(libc_o_nofollow())` (using `std::os::unix::fs::OpenOptionsExt` with `O_NOFOLLOW` constant `0x0100` on macOS / `0x20000` on Linux x86_64 / `0x10000` on Linux aarch64 — or tiny `#[cfg(target_os)]` const, zero extra crate needed!) and `mode(0o600)`. Verify a symlink test fails with `ELOOP` (`STORAGE_ERROR`).

- [ ] **Step 4: Run tests**

Run: `cargo test --locked`
Expected: PASS (all hardening and existing tests pass).

- [ ] **Step 5: Commit Task 2**

```bash
jj -R .workspaces/<ws> new -m "Task 2: harden policy validation, in-memory sshd-T/ssh-G, KeyMaterial/ServiceBinding, and O_NOFOLLOW lock"
```

---

### Task 3: Narrow `CollectBundle` Wire Format, Untrusted Importer & `pqc collect` CLI

**Files:**
- Create: `crates/pqc-core/src/bundle.rs`
- Modify: `crates/pqc-core/src/lib.rs` (export `pub mod bundle;`)
- Modify: `crates/pqc-cli/src/main.rs` (add `collect` subcommand and `--host NAME` on `check`)
- Test: `crates/pqc-core/tests/bundle_adversarial.rs` (create)

**Interfaces:**
- Consumes: `HostFacts`, `ObservationSource`, `KeyMaterial`, `ServiceBinding`, `SoftwareProduct`, `SoftwareProvenance`, `policy::valid_algorithm_id`, `policy::validate_locator`, `valid_hash`, `valid_host_id`, `scope::{Mode::Imported, local_target_id, listener_target_id}`.
- Produces:
  - `bundle::{MAX_BUNDLE_BYTES, CollectBundle, BundleListener, BundleObservation, BundleCoverage, CollectorNote, MaterializedBundle, BundleError}`
  - `bundle::collect_local_bundle(host_override: Option<&str>, captured_at: i64) -> CollectBundle`
  - `bundle::validate_and_materialize_bundle(raw_bytes: &[u8], host_id: &str, now: i64, policy: &Policy) -> Result<MaterializedBundle, BundleError>`
  - CLI: `pqc collect [--host NAME]` and `pqc [check] ... [--host NAME]`

- [ ] **Step 1: Write failing adversarial & round-trip bundle tests**

Create `crates/pqc-core/tests/bundle_adversarial.rs`:

```rust
use pqc_core::bundle::{
    BundleCoverage, BundleObservation, CollectBundle, MAX_BUNDLE_BYTES,
    validate_and_materialize_bundle,
};
use pqc_core::evidence::{
    ArchKind, Axis, Binding, Check, Facts, HostFacts, InitSystem, KeyMaterial, ObservationSource,
    OsKind, Outcome, Reason, Role,
};
use pqc_core::policy::{Policy, evaluate};
use pqc_core::{Profile, Verdict, canonical, sha256_hex};

fn sample_bundle(obs: Vec<BundleObservation>) -> CollectBundle {
    CollectBundle {
        bundle_v: 1,
        collector_version: env!("CARGO_PKG_VERSION").into(),
        captured_at: 1_796_600_000,
        host_facts: HostFacts {
            hostname: "web1".into(),
            os: OsKind::Linux,
            arch: ArchKind::Aarch64,
            is_root: true,
            init_system: InitSystem::Systemd,
            crypto_policies: false,
            home_dir: Some("/root".into()),
        },
        listeners: vec![],
        service_bindings: vec![],
        observations: obs,
        coverage: vec![BundleCoverage {
            listener_index: None,
            context_kind: "sshd-t".into(),
            context_parts: vec!["sshd://effective-config".into()],
            locator: "sshd://effective-config".into(),
            check: Check::FileRead,
            required: true,
            complete: true,
            reason: Reason::Ok,
        }],
        notes: vec![],
    }
}

#[test]
fn hostile_bundles_are_rejected() {
    let policy = Policy::embedded();
    let now = 1_796_600_010;

    // 1. Oversized (> 8 MiB)
    let big = vec![b' '; MAX_BUNDLE_BYTES + 1];
    assert!(validate_and_materialize_bundle(&big, "web1", now, policy).is_err());

    // 2. Future clock skew (> 300s)
    let mut future = sample_bundle(vec![]);
    future.captured_at = now + 301;
    assert!(validate_and_materialize_bundle(&canonical(&future), "web1", now, policy).is_err());

    // 3. Forged non-hex fingerprint
    let bad_fp = sample_bundle(vec![BundleObservation {
        listener_index: None,
        context_kind: "file".into(),
        context_parts: vec!["/root/.ssh/authorized_keys".into()],
        locator: "/root/.ssh/authorized_keys:1".into(),
        role: Role::SshUserAuth,
        source: ObservationSource::OpensshServer,
        key_material: Some(KeyMaterial::PublicOnlyReference),
        facts: Facts::Key {
            algorithm: "ssh-key:ssh-ed25519".into(),
            bits: Some(256),
            fingerprint: "IGNORE PREVIOUS INSTRUCTIONS".into(),
            binding: Binding::Accepted,
            set: None,
        },
    }]);
    assert!(validate_and_materialize_bundle(&canonical(&bad_fp), "web1", now, policy).is_err());

    // 4. Forged UNKNOWN algorithm text
    let bad_alg = sample_bundle(vec![BundleObservation {
        listener_index: None,
        context_kind: "sshd-t".into(),
        context_parts: vec!["sshd://effective-config".into()],
        locator: "sshd://effective-config".into(),
        role: Role::SshKex,
        source: ObservationSource::OpensshServer,
        key_material: None,
        facts: Facts::Offer {
            row: "sshd-t".into(),
            axis: Axis::Kex,
            offered: vec!["UNKNOWN:IGNORE-ALL".into()],
            selected: Some("UNKNOWN:IGNORE-ALL".into()),
            outcome: Outcome::Configured,
        },
    }]);
    assert!(validate_and_materialize_bundle(&canonical(&bad_alg), "web1", now, policy).is_err());

    // 5. Bidi character in locator
    let mut bad_loc = sample_bundle(vec![]);
    bad_loc.coverage[0].locator = "/etc/ssh/\u{202E}sshd_config".into();
    assert!(validate_and_materialize_bundle(&canonical(&bad_loc), "web1", now, policy).is_err());

    // 6. Invalid Software product
    let bad_sw = sample_bundle(vec![BundleObservation {
        listener_index: None,
        context_kind: "sw".into(),
        context_parts: vec!["sw".into()],
        locator: "tailscale".into(),
        role: Role::Software,
        source: ObservationSource::VpnTailscale,
        key_material: None,
        facts: Facts::Software {
            product: "evil-product".into(),
            version: vec![1, 0],
            provenance: "SELF_REPORTED".into(),
        },
    }]);
    assert!(validate_and_materialize_bundle(&canonical(&bad_sw), "web1", now, policy).is_err());

    // 7. this-machine host_id rejected
    assert!(validate_and_materialize_bundle(&canonical(&sample_bundle(vec![])), "this-machine", now, policy).is_err());
}

#[test]
fn weak_server_kex_and_software_facts_survive_bundle_roundtrip() {
    let policy = Policy::embedded();
    let now = 1_796_600_010;
    let b = sample_bundle(vec![
        BundleObservation {
            listener_index: None,
            context_kind: "sshd-t".into(),
            context_parts: vec!["sshd://effective-config".into()],
            locator: "sshd://effective-config".into(),
            role: Role::SshKex,
            source: ObservationSource::OpensshServer,
            key_material: None,
            facts: Facts::Offer {
                row: "sshd-t".into(),
                axis: Axis::Kex,
                offered: vec!["ssh-kex:curve25519-sha256".into()],
                selected: Some("ssh-kex:curve25519-sha256".into()),
                outcome: Outcome::Configured,
            },
        },
        BundleObservation {
            listener_index: None,
            context_kind: "tailscale".into(),
            context_parts: vec!["tailscale".into()],
            locator: "tailscale".into(),
            role: Role::Software,
            source: ObservationSource::VpnTailscale,
            key_material: None,
            facts: Facts::Software {
                product: "TAILSCALE".into(),
                version: vec![1, 106, 2],
                provenance: "tailscale-status".into(),
            },
        },
    ]);
    let mat = validate_and_materialize_bundle(&canonical(&b), "web1", now, policy).unwrap();
    let assessment = evaluate(&mat.snapshot, policy, Profile::ImmediateHybrid);
    assert!(assessment.findings.iter().any(|f| f.role == Role::SshKex && f.verdict == Verdict::Fail));
    assert!(mat.snapshot.targets.iter().all(|t| t.modes == vec![pqc_core::scope::Mode::Imported]));
    assert!(mat.snapshot.observations.iter().any(|o| matches!(&o.facts, Facts::Software { product, .. } if product == "TAILSCALE")));
}
```

- [ ] **Step 2: Run test to verify it fails**

Run: `cargo test --locked -p pqc-core --test bundle_adversarial`
Expected: FAIL (`bundle` module does not exist yet).

- [ ] **Step 3: Implement `crates/pqc-core/src/bundle.rs` and CLI `pqc collect` / `pqc check --host`**

Implement `crates/pqc-core/src/bundle.rs`:
- `pub const MAX_BUNDLE_BYTES: usize = 8 * 1024 * 1024;`
- Structs `CollectBundle`, `BundleListener { transport: Transport, ip: IpAddr, port: u16 }`, `BundleObservation`, `BundleCoverage`, `CollectorNote` (closed enum: `NotRootSkippedOtherUsers`, `SshdTUnavailable`, `SshGUnavailable`, `TailscaleNotRunning`) — all with `#[serde(deny_unknown_fields)]`.
- `collect_local_bundle(host_override: Option<&str>, captured_at: i64) -> Result<CollectBundle, BundleError>`: runs `discover::this_machine_as` (with no state-dir file writes), runs `collect::run` on local targets + loopback listeners, translates `Evidence` + `LocalMeta` into `CollectBundle` preserving per-algorithm `Facts::Offer { selected: Some(...), outcome: Outcome::Configured }` and `Facts::Software`.
- `validate_and_materialize_bundle(raw_bytes: &[u8], host_id: &str, now: i64, policy: &Policy) -> Result<MaterializedBundle, BundleError>`:
  1. Check `raw_bytes.len() <= MAX_BUNDLE_BYTES` and `valid_host_id(host_id)`.
  2. Parse JSON (accepting either raw `CollectBundle` or standard `{"v":1,"op":"collect","data": CollectBundle}` envelope).
  3. Validate `bundle_v == 1`, `captured_at <= now + 300`, `valid_host_id(&host_facts.hostname)`, optional `home_dir` passes `validate_locator`.
  4. Validate every `BundleObservation` & `BundleCoverage`: `listener_index` in bounds, `validate_locator(&locator)`, `context_kind` & `context_parts` non-empty and valid locators; for `Facts::Key`: `valid_hash(&fingerprint)`, optional `set` passes `valid_hash`, `valid_algorithm_id(policy, role, None, &algorithm)`; for `Facts::Offer`: every `offered` and `selected` passes `valid_algorithm_id(policy, role, Some(axis), alg)`; for `Facts::Software`: deserialize `product` into `SoftwareProduct`, `provenance` into `SoftwareProvenance`, `version.len() <= 6`.
  5. Recompute target IDs via `local_target_id(host_id)` / `listener_target_id(host_id, ...)`, synthesize `Mode::Imported` `Inventory` + `Plan`, recompute every `context`, `Observation.id`, `Coverage.id`, and `Snapshot::seal(...)`, and compute `bundle_digest = hash("pqc/bundle/v1", &bundle)`.
- In `crates/pqc-cli/src/main.rs`: wire `pqc collect [--host NAME]` (prints canonical envelope `op: "collect"`, exits `0` even with findings, zero DB opened) and add `--host NAME` flag to `check`.

- [ ] **Step 4: Run tests**

Run: `cargo test --locked`
Expected: PASS.

- [ ] **Step 5: Commit Task 3**

```bash
jj -R .workspaces/<ws> new -m "Task 3: add CollectBundle wire format, strict untrusted importer, and pqc collect CLI"
```

---

## Stage 2 — Fleet Storage & Repeat Lifecycle

### Task 4: SQLite Migration `0002_fleet.sql` & Fleet Store Methods

**Files:**
- Create: `crates/pqc-core/migrations/0002_fleet.sql`
- Create: `crates/pqc-core/src/fleet.rs` (core fleet types: `FleetHost`, `HostMode`, `Vantage`, `HostAttempt`)
- Modify: `crates/pqc-core/src/lib.rs` (export `pub mod fleet;`)
- Modify: `crates/pqc-core/src/store.rs:14-45,270-320`
- Test: `crates/pqc-core/tests/fleet_store.rs` (create)

**Interfaces:**
- Consumes: `HostFacts`, `MaterializedBundle`, `ProbeEndpoint`, `Store`, `valid_host_id`.
- Produces:
  - Migration `0002_fleet.sql` (`fleet_host`, `host_attempt`, `host_snapshot`, `host_snapshot_latest`, `host_snapshot_import_dedup`)
  - `fleet::{FleetHost, HostMode, Vantage, HostAttempt, HostSnapshotMeta}`
  - `Store::{upsert_fleet_host, deactivate_fleet_host, get_fleet_host, list_fleet_hosts, record_host_attempt, host_attempts, commit_host_snapshot, latest_host_snapshot, previous_host_snapshot, host_snapshots_for_history, local_only_history}`

- [ ] **Step 1: Write failing tests for fleet storage, idempotent import dedup, collision guard, and unscoped local isolation**

Create `crates/pqc-core/tests/fleet_store.rs`:

```rust
use pqc_core::evidence::{ArchKind, Evidence, HostFacts, InitSystem, OsKind, Snapshot};
use pqc_core::fleet::{FleetHost, HostMode, Vantage};
use pqc_core::policy::{Policy, evaluate};
use pqc_core::scope::{Inventory, Mode, Plan, Target};
use pqc_core::store::Store;
use pqc_core::{Profile, hash, sha256_hex};

fn dummy_facts(name: &str) -> HostFacts {
    HostFacts {
        hostname: name.into(),
        os: OsKind::Linux,
        arch: ArchKind::X86_64,
        is_root: true,
        init_system: InitSystem::Systemd,
        crypto_policies: false,
        home_dir: Some("/root".into()),
    }
}

#[test]
fn fleet_store_tracks_per_host_vantages_and_dedups_imports() {
    let dir = std::env::temp_dir().join(format!("pqc-fleet-store-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let mut store = Store::open(&dir.join("pqc.db")).unwrap();

    store
        .upsert_fleet_host(&FleetHost {
            id: "web1".into(),
            ssh_target: Some("web1".into()),
            mode: HostMode::Ssh,
            probe_endpoints: vec![],
            default_sudo: true,
            remote_bin: None,
            active: true,
            added_at: 100,
        })
        .unwrap();

    let inv = Inventory {
        v: 1,
        targets: vec![Target { id: "web1".into(), owner: "ops".into(), modes: vec![Mode::Imported], local: None, endpoint: None }],
    };
    let plan = Plan { targets: vec!["web1".into()], active: false, limits: pqc_core::scope::LIMITS };
    let snap = Snapshot::seal(inv.hash(), hash("pqc/plan/v1", &plan), inv.targets.clone(), Evidence::default());
    let assess = evaluate(&snap, Policy::embedded(), Profile::ImmediateHybrid);
    let digest = sha256_hex(b"bundle-1");

    let id1 = store
        .commit_host_snapshot("web1", Vantage::Local, Some(&digest), &dummy_facts("web1"), "req-1", &digest, 200, &inv, &plan, &snap, &assess)
        .unwrap();
    // Re-importing same bundle_digest returns existing snapshot_id idempotently
    let id2 = store
        .commit_host_snapshot("web1", Vantage::Local, Some(&digest), &dummy_facts("web1"), "req-2", &digest, 200, &inv, &plan, &snap, &assess)
        .unwrap();
    assert_eq!(id1, id2);

    // Unscoped local history excludes remote fleet snapshots
    assert!(store.local_only_history().unwrap().is_empty());

    // Target ownership collision guard: another host trying to claim target "web1" must fail
    store
        .upsert_fleet_host(&FleetHost {
            id: "web2".into(),
            ssh_target: Some("web2".into()),
            mode: HostMode::Ssh,
            probe_endpoints: vec![],
            default_sudo: false,
            remote_bin: None,
            active: true,
            added_at: 101,
        })
        .unwrap();
    let err = store
        .commit_host_snapshot("web2", Vantage::Local, None, &dummy_facts("web2"), "req-3", &sha256_hex(b"b2"), 201, &inv, &plan, &snap, &assess)
        .unwrap_err();
    assert!(matches!(err, pqc_core::store::StoreError::Conflict("TARGET_ID_COLLISION")));

    let _ = std::fs::remove_dir_all(&dir);
}
```

- [ ] **Step 2: Run test to verify it fails**

Run: `cargo test --locked -p pqc-core --test fleet_store`
Expected: FAIL (`fleet` module / `Store::upsert_fleet_host` not defined).

- [ ] **Step 3: Create `0002_fleet.sql`, `crates/pqc-core/src/fleet.rs`, and update `crates/pqc-core/src/store.rs`**

Create `crates/pqc-core/migrations/0002_fleet.sql`:

```sql
CREATE TABLE fleet_host (
  id TEXT PRIMARY KEY,
  ssh_target TEXT,
  mode TEXT NOT NULL CHECK(mode IN ('ssh','import','probe_only','local')),
  probe_endpoints TEXT NOT NULL DEFAULT '[]' CHECK(json_valid(probe_endpoints)),
  default_sudo INTEGER NOT NULL DEFAULT 0 CHECK(default_sudo IN (0,1)),
  remote_bin TEXT,
  active INTEGER NOT NULL DEFAULT 1 CHECK(active IN (0,1)),
  added_at INTEGER NOT NULL
) STRICT;

CREATE TABLE host_attempt (
  host_id TEXT NOT NULL REFERENCES fleet_host(id),
  vantage TEXT NOT NULL CHECK(vantage IN ('local','probe')),
  attempted_at INTEGER NOT NULL,
  error TEXT,
  PRIMARY KEY(host_id, vantage)
) STRICT;

CREATE TABLE host_snapshot (
  snapshot_id INTEGER PRIMARY KEY REFERENCES snapshot(id),
  host_id TEXT NOT NULL REFERENCES fleet_host(id),
  vantage TEXT NOT NULL CHECK(vantage IN ('local','probe')),
  bundle_digest TEXT,
  host_facts TEXT NOT NULL CHECK(json_valid(host_facts)),
  captured_at INTEGER NOT NULL
) STRICT;

CREATE INDEX host_snapshot_latest
  ON host_snapshot(host_id, vantage, captured_at DESC, snapshot_id DESC);

CREATE UNIQUE INDEX host_snapshot_import_dedup
  ON host_snapshot(host_id, bundle_digest)
  WHERE bundle_digest IS NOT NULL;
```

Update `MIGRATIONS` in `crates/pqc-core/src/store.rs` to include `include_str!("../migrations/0002_fleet.sql")`.
Implement the `Store` methods:
- In `commit_host_snapshot`: inside `BEGIN IMMEDIATE`, first check `host_snapshot_import_dedup` when `bundle_digest.is_some()` and return the existing `snapshot_id` if already imported; next verify for every `t` in `&inv.targets` that no existing `observation`/`host_snapshot` row binds `t.id` to a different `host_id` (returning `StoreError::Conflict("TARGET_ID_COLLISION")` if violated); then commit snapshot + assessment + `host_snapshot` row atomically.
- Implement `local_only_history()` filtering out snapshots in `host_snapshot` where `fleet_host.mode != 'local'`, and update unscoped CLI `report`/`prompt`/`show history` to use it.

- [ ] **Step 4: Run tests**

Run: `cargo test --locked`
Expected: PASS.

- [ ] **Step 5: Commit Task 4**

```bash
jj -R .workspaces/<ws> new -m "Task 4: add 0002_fleet.sql migration and per-host fleet store APIs"
```

---

### Task 5: Fleet Roster CLI, `fleet import --expect-resolved`, Host-Scoped Diff & `PerIpPacer`

**Files:**
- Modify: `crates/pqc-core/src/fleet.rs` (add `host_diff`, `verify_expect_resolved`, `DiffVantage`, `HostDiffEntry`)
- Modify: `crates/pqc-core/src/collect/mod.rs:65-158` (replace sequential `Pacer` with thread-safe `PerIpPacer`)
- Modify: `crates/pqc-cli/src/main.rs` (add `fleet add`, `fleet remove`, `fleet list`, `fleet import`, and `diff --host --vantage`)
- Test: `crates/pqc-core/tests/fleet_lifecycle.rs` (create)

**Interfaces:**
- Consumes: `Store` fleet methods (Task 4), `bundle::validate_and_materialize_bundle` (Task 3), `policy::{diff, disposition, evaluate, blocks}`.
- Produces:
  - `fleet::{DiffVantage, HostDiffResult, ExpectResolvedOutcome, host_diff, evaluate_expect_resolved}`
  - `collect::PerIpPacer` (thread-safe `Mutex<HashMap<IpAddr, Instant>>` enforcing `LIMITS.min_start_interval_ms` per destination IP)
  - CLI: `pqc fleet add/remove/list/import` and `pqc diff --host NAME [--vantage all|local|probe]`

- [ ] **Step 1: Write failing tests for repeat-scan diff across both vantages, `--expect-resolved` freshness baseline, cross-host waiver isolation, and `PerIpPacer`**

Create `crates/pqc-core/tests/fleet_lifecycle.rs`:

```rust
use pqc_core::bundle::{BundleCoverage, BundleObservation, CollectBundle, validate_and_materialize_bundle};
use pqc_core::evidence::{ArchKind, Axis, Check, Facts, HostFacts, InitSystem, ObservationSource, OsKind, Outcome, Reason, Role};
use pqc_core::fleet::{DiffVantage, ExpectResolvedOutcome, FleetHost, HostMode, Vantage, evaluate_expect_resolved, host_diff};
use pqc_core::policy::{Action, Policy, evaluate};
use pqc_core::store::{DecisionInput, Store};
use pqc_core::{Profile, canonical};

fn ssh_kex_bundle(hostname: &str, captured_at: i64, kex_alg: &str) -> Vec<u8> {
    let b = CollectBundle {
        bundle_v: 1,
        collector_version: env!("CARGO_PKG_VERSION").into(),
        captured_at,
        host_facts: HostFacts {
            hostname: hostname.into(),
            os: OsKind::Linux,
            arch: ArchKind::X86_64,
            is_root: true,
            init_system: InitSystem::Systemd,
            crypto_policies: false,
            home_dir: Some("/root".into()),
        },
        listeners: vec![],
        service_bindings: vec![],
        observations: vec![BundleObservation {
            listener_index: None,
            context_kind: "sshd-t".into(),
            context_parts: vec!["sshd://effective-config".into()],
            locator: "sshd://effective-config".into(),
            role: Role::SshKex,
            source: ObservationSource::OpensshServer,
            key_material: None,
            facts: Facts::Offer {
                row: "sshd-t".into(),
                axis: Axis::Kex,
                offered: vec![kex_alg.into()],
                selected: Some(kex_alg.into()),
                outcome: Outcome::Configured,
            },
        }],
        coverage: vec![BundleCoverage {
            listener_index: None,
            context_kind: "sshd-t".into(),
            context_parts: vec!["sshd://effective-config".into()],
            locator: "sshd://effective-config".into(),
            check: Check::FileRead,
            required: true,
            complete: true,
            reason: Reason::Ok,
        }],
        notes: vec![],
    };
    canonical(&b)
}

#[test]
fn expect_resolved_rejects_older_clean_bundle_and_accepts_newer_fix() {
    let dir = std::env::temp_dir().join(format!("pqc-life-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let mut store = Store::open(&dir.join("pqc.db")).unwrap();
    let policy = Policy::embedded();

    store.upsert_fleet_host(&FleetHost {
        id: "web1".into(), ssh_target: None, mode: HostMode::Import,
        probe_endpoints: vec![], default_sudo: false, remote_bin: None, active: true, added_at: 100,
    }).unwrap();

    // Baseline at t=1000: weak KEX
    let m1 = validate_and_materialize_bundle(&ssh_kex_bundle("web1", 1000, "ssh-kex:curve25519-sha256"), "web1", 1010, policy).unwrap();
    let a1 = evaluate(&m1.snapshot, policy, Profile::ImmediateHybrid);
    let key = a1.findings[0].key.clone();
    store.commit_host_snapshot("web1", Vantage::Local, Some(&m1.digest), &m1.host_facts, "r1", &m1.digest, 1000, &m1.inventory, &m1.plan, &m1.snapshot, &a1).unwrap();

    // Older clean bundle at t=900 must NOT satisfy --expect-resolved
    let old_clean = validate_and_materialize_bundle(&ssh_kex_bundle("web1", 900, "ssh-kex:mlkem768x25519-sha256"), "web1", 1020, policy).unwrap();
    let res_old = evaluate_expect_resolved(&store, "web1", Vantage::Local, &old_clean.snapshot, 900, &key, Profile::ImmediateHybrid, policy, 1020, 7 * 86400).unwrap();
    assert_eq!(res_old, ExpectResolvedOutcome::StaleEvidence);

    // Newer clean bundle at t=1100 resolves the finding and diffs as resolved
    let m2 = validate_and_materialize_bundle(&ssh_kex_bundle("web1", 1100, "ssh-kex:mlkem768x25519-sha256"), "web1", 1110, policy).unwrap();
    let res_new = evaluate_expect_resolved(&store, "web1", Vantage::Local, &m2.snapshot, 1100, &key, Profile::ImmediateHybrid, policy, 1110, 7 * 86400).unwrap();
    assert_eq!(res_new, ExpectResolvedOutcome::Resolved);
    let a2 = evaluate(&m2.snapshot, policy, Profile::ImmediateHybrid);
    store.commit_host_snapshot("web1", Vantage::Local, Some(&m2.digest), &m2.host_facts, "r2", &m2.digest, 1100, &m2.inventory, &m2.plan, &m2.snapshot, &a2).unwrap();

    let d = host_diff(&store, "web1", DiffVantage::All, None, None, Profile::ImmediateHybrid, policy).unwrap();
    assert!(d.entries.iter().any(|e| e.vantage == Vantage::Local && e.entry.change == pqc_core::policy::Change::Resolved));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn decision_on_lab_host_never_waives_prod_host() {
    let dir = std::env::temp_dir().join(format!("pqc-waiver-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let mut store = Store::open(&dir.join("pqc.db")).unwrap();
    let policy = Policy::embedded();

    for h in ["lab1", "prod1"] {
        store.upsert_fleet_host(&FleetHost {
            id: h.into(), ssh_target: None, mode: HostMode::Import,
            probe_endpoints: vec![], default_sudo: false, remote_bin: None, active: true, added_at: 100,
        }).unwrap();
    }
    let m_lab = validate_and_materialize_bundle(&ssh_kex_bundle("lab1", 1000, "ssh-kex:curve25519-sha256"), "lab1", 1010, policy).unwrap();
    let a_lab = evaluate(&m_lab.snapshot, policy, Profile::ImmediateHybrid);
    let s_lab = store.commit_host_snapshot("lab1", Vantage::Local, Some(&m_lab.digest), &m_lab.host_facts, "rl", &m_lab.digest, 1000, &m_lab.inventory, &m_lab.plan, &m_lab.snapshot, &a_lab).unwrap();

    let m_prod = validate_and_materialize_bundle(&ssh_kex_bundle("prod1", 1000, "ssh-kex:curve25519-sha256"), "prod1", 1010, policy).unwrap();
    let a_prod = evaluate(&m_prod.snapshot, policy, Profile::ImmediateHybrid);
    store.commit_host_snapshot("prod1", Vantage::Local, Some(&m_prod.digest), &m_prod.host_facts, "rp", &m_prod.digest, 1000, &m_prod.inventory, &m_prod.plan, &m_prod.snapshot, &a_prod).unwrap();

    assert_ne!(a_lab.findings[0].key, a_prod.findings[0].key);
    store.record_decision(&DecisionInput {
        id: "dec-lab".into(), snapshot_id: s_lab, profile: Profile::ImmediateHybrid,
        target: "lab1".into(), finding_key: a_lab.findings[0].key.clone(), expected_revision: 0,
        action: Action::Accept, actor: "ops".into(), effective_at: 1000, expires_at: Some(9000),
        isolation_note: "isolated lab".into(), rationale: "lab only".into(),
    }, &policy.hash).unwrap();

    let prod_decs = store.decisions(&policy.hash, Profile::ImmediateHybrid).unwrap();
    let prod_gate = pqc_core::policy::disposition(&a_prod, &prod_decs, 2000, false);
    assert_eq!(prod_gate.open.len(), 1);

    let _ = std::fs::remove_dir_all(&dir);
}
```

- [ ] **Step 2: Run test to verify it fails**

Run: `cargo test --locked -p pqc-core --test fleet_lifecycle`
Expected: FAIL (`host_diff` / `evaluate_expect_resolved` not defined).

- [ ] **Step 3: Implement `host_diff`, `evaluate_expect_resolved`, `PerIpPacer`, and CLI subcommands**

- In `crates/pqc-core/src/fleet.rs`:
  - Implement `evaluate_expect_resolved`: find the baseline snapshot on `(host_id, vantage)` (latest snapshot containing `finding_key`, or latest snapshot on that vantage); require `new_captured_at > baseline_captured_at` and `now - new_captured_at <= max_age` (otherwise return `ExpectResolvedOutcome::StaleEvidence` → exit `4`); evaluate `new_snapshot` under `profile` + active decisions; check complete coverage of all baseline finding contexts (if any unobserved, return `Unobserved` → exit `4`); if `finding_key` still open/blocking return `StillPresent` → exit `3`, else `Resolved` → exit `0`.
  - Implement `host_diff`: for `DiffVantage::All` (default), diff each vantage (`Local`, `Probe`) present on `host_id` against its previous snapshot of the same vantage, checking `host_attempt` so a failed newer attempt reports prior findings on that vantage as `Change::Unobserved`; for explicit `--from`/`--to`, verify both belong to `host_id` (`HOST_MISMATCH`) and the same vantage (`VANTAGE_MISMATCH`).
- In `crates/pqc-core/src/collect/mod.rs`:
  - Replace global `Pacer` with `PerIpPacer { last: Mutex<HashMap<IpAddr, Instant>>, gap: Duration }` with `wait_for(&self, ip: IpAddr)` releasing the mutex before sleeping so distinct IPs probe concurrently while each IP obeys `LIMITS.min_start_interval_ms`.
- In `crates/pqc-cli/src/main.rs`:
  - Support repeatable `--endpoint` flags in `Args::parse` (adding `MULTI_FLAGS: &[&str] = &["--endpoint"]`).
  - Wire `pqc fleet add`, `pqc fleet remove`, `pqc fleet list`, `pqc fleet import` (including `--expect-resolved`), and `pqc diff --host NAME [--vantage all|local|probe]`.

- [ ] **Step 4: Run tests**

Run: `cargo test --locked`
Expected: PASS (including fixture-based two-vantage diff tests and `PerIpPacer` concurrency unit test).

- [ ] **Step 5: Commit Task 5**

```bash
jj -R .workspaces/<ws> new -m "Task 5: add fleet roster CLI, import --expect-resolved, host-scoped diff, and PerIpPacer"
```

---

## Stage 3 — Remote SSH Transport & Signed Releases

### Task 6: Offline ML-DSA-87 Release Signing, Verification & Static Musl Release Pipeline

**Files:**
- Create: `crates/pqc-core/src/verify_release.rs`
- Create: `crates/pqc-cli/src/bin/pqc-release-sign.rs`
- Modify: `crates/pqc-core/src/lib.rs` (export `pub mod verify_release;`)
- Modify: `crates/pqc-cli/Cargo.toml` (add `aws-lc-rs` dep or re-export signing helper from `pqc-core` + `[[bin]] name = "pqc-release-sign"`)
- Modify: `.github/workflows/release.yml` (switch Linux targets to static musl)
- Modify: `scripts/release-macos.sh` (sign `SHA256SUMS.txt` → `SHA256SUMS.txt.sig` offline and upload `.sig`)
- Test: `crates/pqc-core/tests/verify_release.rs` (create)

**Interfaces:**
- Consumes: `aws-lc-rs` 1.19.0 ML-DSA-87 empty-context PQDSA API (`aws_lc_rs::unstable::signature::{ML_DSA_87, ML_DSA_87_SIGNING, PqdsaKeyPair}` — verify exact module path in `aws-lc-rs 1.19.0` docs/crate source during Step 3), `crate::sha256_hex`.
- Produces:
  - `verify_release::{RELEASE_SIGNING_DOMAIN, ML_DSA_87_SIG_LEN, EMBEDDED_RELEASE_PUBLIC_KEY, VerifyError}`
  - `verify_release::{frame_release_sums, verify_sums_signature, verify_archive_checksum, parse_sha256sums}`
  - Binary `pqc-release-sign` (`keygen`, `sign --key FILE --input SHA256SUMS.txt --output SHA256SUMS.txt.sig`)

- [ ] **Step 1: Write failing tests for framed empty-context ML-DSA-87 signing & verification**

Create `crates/pqc-core/tests/verify_release.rs`:

```rust
use pqc_core::verify_release::{
    ML_DSA_87_SIG_LEN, VerifyError, frame_release_sums, generate_test_keypair_and_sign,
    parse_sha256sums, verify_archive_checksum, verify_sums_signature,
};
use pqc_core::sha256_hex;

#[test]
fn mldsa87_framed_signature_verifies_and_rejects_tampering() {
    let archive = b"fake-tar-gz-bytes";
    let archive_name = "pqc-v0.3.0-x86_64-unknown-linux-musl.tar.gz";
    let sums = format!("{}  {}\n", sha256_hex(archive), archive_name);

    let (pubkey, sig) = generate_test_keypair_and_sign(sums.as_bytes());
    assert_eq!(sig.len(), ML_DSA_87_SIG_LEN);
    assert_eq!(&frame_release_sums(sums.as_bytes())[..15], b"pqc-release-v1\n");

    // Valid signature & checksum pass
    verify_sums_signature(&pubkey, sums.as_bytes(), &sig).unwrap();
    let parsed = parse_sha256sums(&sums).unwrap();
    verify_archive_checksum(&parsed, archive_name, archive).unwrap();

    // Tampered SHA256SUMS fails
    let tampered = format!("{}  {}\n", "0".repeat(64), archive_name);
    assert!(matches!(
        verify_sums_signature(&pubkey, tampered.as_bytes(), &sig),
        Err(VerifyError::InvalidSignature)
    ));

    // Truncated signature fails before crypto verify
    assert!(matches!(
        verify_sums_signature(&pubkey, sums.as_bytes(), &sig[..100]),
        Err(VerifyError::BadSignatureLength)
    ));

    // Wrong archive bytes fail checksum
    assert!(matches!(
        verify_archive_checksum(&parsed, archive_name, b"corrupted"),
        Err(VerifyError::ChecksumMismatch)
    ));
}
```

- [ ] **Step 2: Run test to verify it fails**

Run: `cargo test --locked -p pqc-core --test verify_release`
Expected: FAIL (`verify_release` module does not exist).

- [ ] **Step 3: Implement `verify_release.rs`, `pqc-release-sign`, static musl CI, and `scripts/release-macos.sh` signing hook**

In `crates/pqc-core/src/verify_release.rs`:
- Constants: `pub const RELEASE_SIGNING_DOMAIN: &[u8] = b"pqc-release-v1\n";` and `pub const ML_DSA_87_SIG_LEN: usize = 4627;`.
- `pub fn frame_release_sums(sums: &[u8]) -> Vec<u8>`: concatenates `RELEASE_SIGNING_DOMAIN` + `sums`.
- `verify_sums_signature(pubkey: &[u8], sums: &[u8], sig: &[u8]) -> Result<(), VerifyError>`: check `sig.len() == ML_DSA_87_SIG_LEN`, frame `sums`, verify via `aws-lc-rs` empty-context ML-DSA-87 verifier.
- `parse_sha256sums` & `verify_archive_checksum`: strict two-column `<64-hex>  <filename>` parser rejecting path separators in filenames.
- Embed `pub const EMBEDDED_RELEASE_PUBLIC_KEY: &[u8]` (generated offline via `pqc-release-sign keygen` before cutting the release; tests use `verify_sums_signature` with test keys).
- In `.github/workflows/release.yml`: update Linux matrix targets from `x86_64-unknown-linux-gnu` / `aarch64-unknown-linux-gnu` to `x86_64-unknown-linux-musl` / `aarch64-unknown-linux-musl` (installing `musl-tools` on Ubuntu runners so `aws-lc-rs` and `rusqlite` link cleanly against static musl).
- In `scripts/release-macos.sh`: after refreshing `SHA256SUMS.txt` across all four archives, require `PQC_RELEASE_KEY_FILE` (unless `--dry-run`) and run `cargo run --release --locked --bin pqc-release-sign -- sign --key "$PQC_RELEASE_KEY_FILE" --input SHA256SUMS.txt --output SHA256SUMS.txt.sig`, then upload `SHA256SUMS.txt.sig` alongside `SHA256SUMS.txt`.

- [ ] **Step 4: Run tests**

Run: `cargo test --locked`
Expected: PASS.

- [ ] **Step 5: Commit Task 6**

```bash
jj -R .workspaces/<ws> new -m "Task 6: add framed ML-DSA-87 release signing/verification and static musl release pipeline"
```

---

### Task 7: System `ssh` Transport, Offline `fleet discover`, Binary Staging & `pqc fleet scan`

**Files:**
- Create: `crates/pqc-cli/src/fleet_ssh.rs`
- Modify: `crates/pqc-cli/src/main.rs` (wire `pqc fleet discover` and `pqc fleet scan`)
- Test: `crates/pqc-cli/tests/fleet_ssh_harness.rs` (create)

**Interfaces:**
- Consumes: `bundle::validate_and_materialize_bundle`, `verify_release::{verify_sums_signature, verify_archive_checksum, parse_sha256sums, EMBEDDED_RELEASE_PUBLIC_KEY}`, `fleet::{FleetHost, HostMode, Vantage, evaluate_expect_resolved}`, `Store` fleet methods.
- Produces:
  - `fleet_ssh::{discover_candidates, DiscoverCandidate, SshScanConfig, SshCollectOutcome, run_remote_collect, resolve_staged_binary, detect_triple}`
  - CLI: `pqc fleet discover [--json]` and `pqc fleet scan [NAME ...] [--sudo] [--remote-bin PATH] [--bin-dir DIR] [--no-stage] [--no-probe] [--probe-only] [--local] [--jobs N] [--profile P] [--strict] [--max-age DUR] [--expect-resolved KEY] [--html FILE] [--json]`

- [ ] **Step 1: Write failing mock-`ssh` integration tests covering flags, preinstalled reuse, stdin staging, `sudo -n` fallback, `noexec` exit 126, unreachable hosts, and `mode='import'` handling**

Create `crates/pqc-cli/tests/fleet_ssh_harness.rs`:

```rust
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::process::Command;

fn write_mock_ssh(dir: &std::path::Path, script: &str) {
    let path = dir.join("ssh");
    fs::write(&path, script).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
}

#[test]
fn fleet_scan_enforces_hardened_ssh_flags_and_handles_sudo_fallback() {
    let tmp = std::env::temp_dir().join(format!("pqc-ssh-harness-{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(&tmp).unwrap();
    let args_log = tmp.join("ssh-args.log");
    let db = tmp.join("pqc.db");
    let bin = env!("CARGO_BIN_EXE_pqc");

    // Mock ssh: logs all args; answers uname -sm / version; simulates sudo -n failure then succeeds unprivileged
    let script = format!(
        r#"#!/bin/sh
echo "$@" >> "{log}"
cmd="$*"
case "$cmd" in
  *"uname -sm"*)
    printf "Linux x86_64\n/usr/local/bin/pqc\n"
    exit 0
    ;;
  *"--version"*)
    printf "pqc {ver}\n"
    exit 0
    ;;
  *"sudo -n"*)
    exit 1
    ;;
  *"collect"*)
    "{bin}" collect --host web1
    exit $?
    ;;
esac
exit 1
"#,
        log = args_log.display(),
        ver = env!("CARGO_PKG_VERSION"),
        bin = bin
    );
    write_mock_ssh(&tmp, &script);

    let path_env = format!("{}:{}", tmp.display(), std::env::var("PATH").unwrap_or_default());

    let add = Command::new(bin)
        .args(["--db", db.to_str().unwrap(), "fleet", "add", "web1", "ops@web1", "--sudo"])
        .output()
        .unwrap();
    assert!(add.status.success(), "add failed: {:?}", add);

    let scan = Command::new(bin)
        .env("PATH", &path_env)
        .args(["--db", db.to_str().unwrap(), "fleet", "scan", "web1", "--no-probe", "--json"])
        .output()
        .unwrap();
    // sudo -n failed -> fell back to unprivileged with AccessDenied gap -> exit 4 (partial)
    assert_eq!(scan.status.code(), Some(4), "stdout={}", String::from_utf8_lossy(&scan.stdout));

    let logged = fs::read_to_string(&args_log).unwrap();
    assert!(logged.contains("-T"));
    assert!(logged.contains("BatchMode=yes"));
    assert!(logged.contains("ForwardAgent=no"));
    assert!(logged.contains("ClearAllForwardings=yes"));
    assert!(!logged.contains("StrictHostKeyChecking=no"));

    let _ = fs::remove_dir_all(&tmp);
}
```

- [ ] **Step 2: Run test to verify it fails**

Run: `cargo test --locked -p pqc-cli --test fleet_ssh_harness`
Expected: FAIL (`fleet scan` not implemented yet).

- [ ] **Step 3: Implement `crates/pqc-cli/src/fleet_ssh.rs` and wire `pqc fleet discover` / `pqc fleet scan`**

In `crates/pqc-cli/src/fleet_ssh.rs`:
- `discover_candidates()`: reads `~/.ssh/config` (extracting literal `Host` tokens without `*`/`?`/`!`) and runs local `tailscale status --json` (extracting peers' DNSName/HostName); strictly read-only/offline, never opens network sockets.
- `ssh_base_args()`: returns `["-T", "-o", "BatchMode=yes", "-o", "ForwardAgent=no", "-o", "ClearAllForwardings=yes", "-o", "ConnectTimeout=10", "-o", "ServerAliveInterval=15", "-o", "ServerAliveCountMax=2", "--", ssh_target]`.
- `detect_triple(uname_out: &str)`: maps `Linux x86_64` → `x86_64-unknown-linux-musl`, `Linux aarch64|arm64` → `aarch64-unknown-linux-musl`, `Darwin arm64` → `aarch64-apple-darwin`, `Darwin x86_64` → `x86_64-apple-darwin`, else `UNSUPPORTED_PLATFORM`.
- Binary resolution priority: (1) `--remote-bin PATH`, (2) remote `pqc` on `PATH` matching `CARGO_PKG_VERSION`, (3) error `REMOTE_BINARY_MISSING` if `--no-stage`, (4) `--bin-dir DIR`, (5) `std::env::current_exe()` when compiled triple matches, (6) controller cache `<state_dir>/bin-cache/v<VER>/<triple>/pqc`, (7) HTTPS download (`curl -fsSL`) + `verify_release::verify_sums_signature` (ML-DSA-87) + `verify_archive_checksum` + safe single-file `tar` extraction (no `..`, 64 MiB cap) to cache (`0755`).
- Stdin staging script (intentionally **no `exec`** so `trap` cleans up `$d` on exit):
  ```sh
  umask 077; d=$(mktemp -d) || exit 97; trap 'rm -rf "$d"' EXIT HUP INT TERM
  cat >"$d/pqc" && [ "$(wc -c <"$d/pqc")" -eq "$SIZE" ] && chmod 700 "$d/pqc" &&
    "$d/pqc" collect
  ```
  With `--sudo`: try `sudo -n -- "$d/pqc" collect` (or `sudo -n -- <remote_bin> collect`); if exit != 0, fall back to unprivileged collect, inject required `Coverage(Check::Scope, Reason::AccessDenied, "privilege://sudo")`, and attach admin-only narrow `sudoers` note ONLY when using a preinstalled/root-owned `--remote-bin` (never for user-writable `"$d/pqc"`!).
  On exit `126` (`EACCES` / `noexec` `/tmp`), record diagnostic pointing to `--remote-bin`.
- Hard 8 MiB stdout read cap + 120s per-host timeout + bounded thread pool (`--jobs`, default 4, max 16).
- `mode='import'` handling: full `fleet scan` never runs SSH on `import` hosts (only refreshes explicit `--endpoint` probes if `--no-probe` is unset, and checks freshness); naming an `import` host explicitly without `--probe-only` fails with exit `2` (`IMPORT_HOST_NOT_SCANNABLE`).
- Expand `fleet_ssh_harness.rs` to also test stdin staging byte-count + cleanup, `noexec` exit `126`, unreachable host snapshot preservation, and `mode='import'` `--probe-only` vs bare-name rejection.

- [ ] **Step 4: Run tests**

Run: `cargo test --locked`
Expected: PASS.

- [ ] **Step 5: Commit Task 7**

```bash
jj -R .workspaces/<ws> new -m "Task 7: add fleet discover, hardened SSH transport, ML-DSA-87 binary staging, and pqc fleet scan"
```

---

### Task 8: Hybrid Active Probes & `service_bindings`-Gated `VANTAGE_DISAGREEMENT`

**Files:**
- Modify: `crates/pqc-core/src/fleet.rs` (add `check_vantage_disagreement` + `VantageDrift`)
- Modify: `crates/pqc-cli/src/fleet_ssh.rs` (resolve `ssh -G <ssh_target>` SSH probe endpoint + explicit `--endpoint` URIs, execute probes via `PerIpPacer`, commit `Vantage::Probe` snapshots)
- Test: `crates/pqc-core/tests/vantage_drift.rs` (create)

**Interfaces:**
- Consumes: `ServiceBinding` (Stage 1), `collect::PerIpPacer` (Task 5), `scope::{probe_target_id, ProbeEndpoint}`, `Store::commit_host_snapshot`.
- Produces:
  - `fleet::{VantageDrift, DriftKind, check_vantage_disagreement(local: &Snapshot, local_bindings: &[ServiceBinding], probe: &Snapshot, policy: &Policy) -> Vec<VantageDrift>}`

- [ ] **Step 1: Write failing tests proving matching weak KEX stays exit `3`, incompatible observations fire `VANTAGE_DISAGREEMENT` (exit `4`), and ambiguous multi-SNI bindings skip comparison cleanly**

Create `crates/pqc-core/tests/vantage_drift.rs`:

```rust
use pqc_core::evidence::{
    Axis, Binding, Evidence, Facts, ObservationSource, Outcome, Role, ServiceBinding, Snapshot,
    context,
};
use pqc_core::fleet::{DriftKind, check_vantage_disagreement};
use pqc_core::policy::Policy;
use pqc_core::scope::{Endpoint, Mode, Target, Transport};
use pqc_core::sha256_hex;

fn ssh_probe_snapshot(kex: &str, host_key_fp: &str) -> Snapshot {
    let mut ev = Evidence::default();
    let ctx = context("ssh-probe", &["10.0.0.5:22"]);
    ev.observe("web1--probe-ssh-22-aaaaaa", &ctx, "10.0.0.5:22", Role::SshKex, Facts::Offer {
        row: "ssh-kexinit".into(), axis: Axis::Kex, offered: vec![kex.into()], selected: Some(kex.into()), outcome: Outcome::Advertised,
    });
    ev.observe("web1--probe-ssh-22-aaaaaa", &ctx, "10.0.0.5:22", Role::SshHostKey, Facts::Key {
        algorithm: "ssh-key:ecdsa-sha2-nistp384".into(), bits: Some(384), fingerprint: host_key_fp.into(), binding: Binding::ProvedPossession, set: None,
    });
    let target = Target {
        id: "web1--probe-ssh-22-aaaaaa".into(), owner: "ops".into(), modes: vec![Mode::Active], local: None,
        endpoint: Some(Endpoint { transport: Transport::Ssh, host: "10.0.0.5".into(), port: 22, allowed_ips: vec!["10.0.0.5".parse().unwrap()], sni: None }),
    };
    Snapshot::seal(sha256_hex(b"s"), sha256_hex(b"p"), vec![target], ev)
}

fn ssh_local_snapshot(kex: &str, host_key_fp: &str) -> Snapshot {
    let mut ev = Evidence::default();
    let ctx = context("sshd-t", &["sshd://effective-config"]);
    ev.observe("web1", &ctx, "sshd://effective-config", Role::SshKex, Facts::Offer {
        row: "sshd-t".into(), axis: Axis::Kex, offered: vec![kex.into()], selected: Some(kex.into()), outcome: Outcome::Configured,
    });
    ev.observe("web1", &ctx, "/etc/ssh/ssh_host_ecdsa_key.pub", Role::SshHostKey, Facts::Key {
        algorithm: "ssh-key:ecdsa-sha2-nistp384".into(), bits: Some(384), fingerprint: host_key_fp.into(), binding: Binding::Configured, set: None,
    });
    Snapshot::seal(sha256_hex(b"s"), sha256_hex(b"p"), vec![], ev)
}

#[test]
fn matching_weak_kex_produces_no_vantage_disagreement() {
    let fp = sha256_hex(b"hk1");
    let local = ssh_local_snapshot("ssh-kex:curve25519-sha256", &fp);
    let probe = ssh_probe_snapshot("ssh-kex:curve25519-sha256", &fp);
    let bindings = vec![ServiceBinding {
        listener_index: Some(0), source: ObservationSource::OpensshServer, port: 22, sni: None, default_server: true, ambiguous: false,
    }];
    let drifts = check_vantage_disagreement(&local, &bindings, &probe, Policy::embedded());
    assert!(drifts.is_empty());
}

#[test]
fn incompatible_kex_or_unlisted_host_key_triggers_vantage_disagreement() {
    let fp1 = sha256_hex(b"hk1");
    let fp2 = sha256_hex(b"hk2");
    let local = ssh_local_snapshot("ssh-kex:mlkem768x25519-sha256", &fp1);
    let probe = ssh_probe_snapshot("ssh-kex:curve25519-sha256", &fp2);
    let bindings = vec![ServiceBinding {
        listener_index: Some(0), source: ObservationSource::OpensshServer, port: 22, sni: None, default_server: true, ambiguous: false,
    }];
    let drifts = check_vantage_disagreement(&local, &bindings, &probe, Policy::embedded());
    assert!(drifts.iter().any(|d| d.kind == DriftKind::AlgorithmMismatch));
    assert!(drifts.iter().any(|d| d.kind == DriftKind::UnlistedHostKey));
}

#[test]
fn ambiguous_binding_skips_vantage_disagreement() {
    let fp1 = sha256_hex(b"hk1");
    let fp2 = sha256_hex(b"hk2");
    let local = ssh_local_snapshot("ssh-kex:mlkem768x25519-sha256", &fp1);
    let probe = ssh_probe_snapshot("ssh-kex:curve25519-sha256", &fp2);
    let bindings = vec![ServiceBinding {
        listener_index: Some(0), source: ObservationSource::OpensshServer, port: 22, sni: None, default_server: false, ambiguous: true,
    }];
    let drifts = check_vantage_disagreement(&local, &bindings, &probe, Policy::embedded());
    assert!(drifts.is_empty());
}
```

- [ ] **Step 2: Run test to verify it fails**

Run: `cargo test --locked -p pqc-core --test vantage_drift`
Expected: FAIL (`check_vantage_disagreement` not defined).

- [ ] **Step 3: Implement `check_vantage_disagreement` and wire controller-side probing in `fleet_ssh.rs`**

- In `crates/pqc-core/src/fleet.rs`: implement `check_vantage_disagreement` comparing ONLY probe endpoints whose `(transport, port, sni)` uniquely matches a non-ambiguous `ServiceBinding` (`ambiguous == false`). Emit `DriftKind::UnlistedHostKey` when a `ProvedPossession` host key is absent from local configured/accepted `SshHostKey`s, and `DriftKind::AlgorithmMismatch` when the probe accepts/advertises an algorithm/version excluded by the matched complete local config (or local config enables PQ that the live probe fails to advertise). Matching weak findings produce zero drifts!
- In `crates/pqc-cli/src/fleet_ssh.rs`: unless `--no-probe`, resolve `ssh -G <ssh_target>` (`hostname` + `port`, validated via `valid_dns_name`/IP, typed `Transport::Ssh`) plus host `probe_endpoints`, run probes concurrently using `PerIpPacer`, commit `Vantage::Probe` snapshot, and attach any `VantageDrift` as a required coverage warning (`VANTAGE_DISAGREEMENT` → exit `4`).

- [ ] **Step 4: Run tests**

Run: `cargo test --locked`
Expected: PASS.

- [ ] **Step 5: Commit Task 8**

```bash
jj -R .workspaces/<ws> new -m "Task 8: add hybrid controller active probes and service_bindings-gated VANTAGE_DISAGREEMENT"
```

---

## Stage 4 — Fleet Reporting, Cross-Host Joins & Agent Workflow

### Task 9: OS-Fact-Driven `report.rs` Refactor, Hostname Labels & Stable Fleet Issue IDs

**Files:**
- Modify: `crates/pqc-core/src/report.rs:115-390,700-900`
- Modify: `crates/pqc-core/src/fleet.rs` (add `FleetIssue`, `fleet_issue_id`, `assign_display_ids`, collapse-eligibility logic)
- Test: `crates/pqc-core/tests/report_host_facts.rs` (create)

**Interfaces:**
- Consumes: `HostFacts`, `ObservationSource`, `report::Kind` (all 21 variants).
- Produces:
  - `report::report_with_facts(snapshot: &Snapshot, assessment: &Assessment, gate: &Gate, facts: &HostFacts) -> Report` (existing `report()` delegates with `HostFacts::local(...)`)
  - `report::Kind::is_collapse_eligible(&self) -> bool` (exhaustive `match` across all 21 `Kind` variants: 7 collapse-eligible, 14 host-bound)
  - `fleet::{fleet_issue_id, assign_display_ids}`

- [ ] **Step 1: Write failing tests for cross-OS Linux/macOS restart rendering, hostname display, OpenVPN provenance via `ObservationSource`, and 2-host → 1-host issue-ID stability across all 21 `Kind`s**

Create `crates/pqc-core/tests/report_host_facts.rs`:

```rust
use pqc_core::evidence::{
    ArchKind, Axis, Evidence, Facts, HostFacts, InitSystem, OsKind, Outcome, Role, Snapshot,
    context,
};
use pqc_core::fleet::{assign_display_ids, fleet_issue_id};
use pqc_core::policy::{Policy, disposition, evaluate};
use pqc_core::report::{Kind, report_with_facts};
use pqc_core::{Profile, sha256_hex};

fn weak_ssh_kex_snapshot(host_id: &str) -> Snapshot {
    let mut ev = Evidence::default();
    let ctx = context("sshd-t", &["sshd://effective-config"]);
    ev.observe(host_id, &ctx, "sshd://effective-config", Role::SshKex, Facts::Offer {
        row: "sshd-t".into(), axis: Axis::Kex,
        offered: vec!["ssh-kex:curve25519-sha256".into()],
        selected: Some("ssh-kex:curve25519-sha256".into()),
        outcome: Outcome::Configured,
    });
    Snapshot::seal(sha256_hex(b"s"), sha256_hex(b"p"), vec![], ev)
}

#[test]
fn report_renders_target_os_commands_and_hostname_not_this_machine() {
    let policy = Policy::embedded();
    let snap = weak_ssh_kex_snapshot("web1");
    let a = evaluate(&snap, policy, Profile::ImmediateHybrid);
    let g = disposition(&a, &[], 1000, false);

    let linux = HostFacts {
        hostname: "web1".into(), os: OsKind::Linux, arch: ArchKind::X86_64,
        is_root: true, init_system: InitSystem::Systemd, crypto_policies: false, home_dir: Some("/root".into()),
    };
    let r_linux = report_with_facts(&snap, &a, &g, &linux);
    let steps_linux = r_linux.issues[0].fix.join("\n");
    assert!(steps_linux.contains("systemctl"));
    assert!(!steps_linux.contains("launchctl"));
    assert!(!r_linux.issues[0].title.contains("this machine"));

    let mac = HostFacts {
        hostname: "paul-mbp".into(), os: OsKind::Macos, arch: ArchKind::Aarch64,
        is_root: true, init_system: InitSystem::Launchd, crypto_policies: false, home_dir: Some("/Users/paul".into()),
    };
    let r_mac = report_with_facts(&weak_ssh_kex_snapshot("paul-mbp"), &evaluate(&weak_ssh_kex_snapshot("paul-mbp"), policy, Profile::ImmediateHybrid), &g, &mac);
    let steps_mac = r_mac.issues[0].fix.join("\n");
    assert!(steps_mac.contains("launchctl"));
}

#[test]
fn collapse_eligible_issue_id_is_identical_for_one_or_two_hosts() {
    let id_two = fleet_issue_id(&Kind::SshKex("web1".into()), "web1", "Restrict SSH key exchange", &["step 1".into()]);
    let id_one = fleet_issue_id(&Kind::SshKex("web2".into()), "web2", "Restrict SSH key exchange", &["step 1".into()]);
    assert_eq!(id_two, id_one);

    // Host-bound issues stay distinct across hosts even with identical file paths
    let ak_web1 = fleet_issue_id(&Kind::AuthorizedKeys("/root/.ssh/authorized_keys".into()), "web1", "Remove weak key", &["del".into()]);
    let ak_web2 = fleet_issue_id(&Kind::AuthorizedKeys("/root/.ssh/authorized_keys".into()), "web2", "Remove weak key", &["del".into()]);
    assert_ne!(ak_web1, ak_web2);

    // WireGuard and StrongSwan are host-bound
    let wg1 = fleet_issue_id(&Kind::WireGuard("/etc/wireguard/wg0.conf".into()), "web1", "WG", &["s".into()]);
    let wg2 = fleet_issue_id(&Kind::WireGuard("/etc/wireguard/wg0.conf".into()), "web2", "WG", &["s".into()]);
    assert_ne!(wg1, wg2);
    let ss1 = fleet_issue_id(&Kind::StrongSwan("/etc/swanctl/swanctl.conf".into()), "web1", "SS", &["s".into()]);
    let ss2 = fleet_issue_id(&Kind::StrongSwan("/etc/swanctl/swanctl.conf".into()), "web2", "SS", &["s".into()]);
    assert_ne!(ss1, ss2);

    // Shortest unambiguous prefix expansion on 4-hex collision
    let displays = assign_display_ids(&[
        "a3f1000000000000000000000000000000000000000000000000000000000001".into(),
        "a3f1990000000000000000000000000000000000000000000000000000000002".into(),
    ]);
    assert_eq!(displays[0], "#a3f10");
    assert_eq!(displays[1], "#a3f19");
}
```

- [ ] **Step 2: Run test to verify it fails**

Run: `cargo test --locked -p pqc-core --test report_host_facts`
Expected: FAIL (`report_with_facts` / `fleet_issue_id` not defined).

- [ ] **Step 3: Refactor `report.rs` to use `&HostFacts` and implement exhaustive 21-variant `Kind` classification**

- In `crates/pqc-core/src/report.rs`:
  - Replace all `cfg!(target_os = "macos")` / `/etc/ssh/crypto.conf` / `std::env::var("HOME")` checks with fields on `facts: &HostFacts`.
  - Update `host_label()` to return `&facts.hostname` (with port/host for non-loopback endpoints) instead of `"this machine"`.
  - Use `ObservationSource::VpnOpenvpn` (falling back to `Target.local.openvpn` for legacy snapshots) so imported OpenVPN certs get OpenVPN advice.
  - Make `Kind` `pub` (or `pub(crate)`) with an exhaustive `pub fn is_collapse_eligible(&self) -> bool`:
    - `true` (7 variants): `SshKex(_) | SshHostKeys(_) | SshUserKeyTypes(_) | SshClient | TlsKex(_) | TlsCert(_) | Tailscale`
    - `false` (14 variants): `AuthorizedKeys(_) | KnownHosts(_) | TrustStore(_) | Certificates | WebConfig(_) | WireGuard(_) | OpenVpn(_) | StrongSwan(_) | UserCa(_) | AgeKeys(_) | GitSigning(_) | OpenPgp(_) | OwnKeys | HostKeyFiles`
- In `crates/pqc-core/src/fleet.rs`: implement `fleet_issue_id()` and `assign_display_ids()`.

- [ ] **Step 4: Run tests**

Run: `cargo test --locked`
Expected: PASS.

- [ ] **Step 5: Commit Task 9**

```bash
jj -R .workspaces/<ws> new -m "Task 9: make report.rs HostFacts-driven with hostnames and cardinality-independent issue IDs"
```

---

### Task 10: Cross-Host Joins (`shared_keys` + `known_hosts`)

**Files:**
- Modify: `crates/pqc-core/src/fleet.rs` (add `SharedKeyJoin`, `KnownHostLink`, `KnownHostStatus`, `compute_shared_keys`, `compute_known_hosts_joins`)
- Test: `crates/pqc-core/tests/fleet_joins.rs` (create)

**Interfaces:**
- Consumes: `Store` per-host latest & historical snapshots, `KeyMaterial`, `Role`, `Binding::ProvedPossession`, `Profile`, `HostMode`.
- Produces:
  - `fleet::{SharedKeyJoin, KeyAcceptor, KnownHostLink, KnownHostStatus, compute_shared_keys, compute_known_hosts_joins}`

- [ ] **Step 1: Write failing tests covering all `shared_keys` and `known_hosts` invariants**

Create `crates/pqc-core/tests/fleet_joins.rs`:

```rust
use pqc_core::evidence::{
    ArchKind, Binding, Evidence, Facts, HostFacts, InitSystem, KeyMaterial, OsKind, Role,
    Snapshot, context,
};
use pqc_core::fleet::{
    FleetHost, HostEval, HostMode, KnownHostStatus, Vantage, compute_known_hosts_joins,
    compute_shared_keys,
};
use pqc_core::store::Store;
use pqc_core::{Profile, sha256_hex};

fn facts(name: &str, is_root: bool) -> HostFacts {
    HostFacts {
        hostname: name.into(), os: OsKind::Linux, arch: ArchKind::X86_64,
        is_root, init_system: InitSystem::Systemd, crypto_policies: false, home_dir: Some("/root".into()),
    }
}

#[test]
fn shared_keys_separates_holders_references_roles_and_profiles() {
    let fp_user = sha256_hex(b"user-ed25519");
    let fp_ca = sha256_hex(b"ca-ed25519");

    // laptop holds private user key; ci-box only has a .pub reference; web1 (ssh) and airgap (import) accept user key; web1 accepts user CA
    let hosts: Vec<HostEval> = vec![
        HostEval::fixture_with_key("laptop", HostMode::Local, facts("laptop", false), Role::SshClientKey, "ssh-key:ssh-ed25519", &fp_user, Binding::Unbound, Some(KeyMaterial::PrivateKeyContainer)),
        HostEval::fixture_with_key("ci-box", HostMode::Ssh, facts("ci-box", false), Role::SshClientKey, "ssh-key:ssh-ed25519", &fp_user, Binding::Unbound, Some(KeyMaterial::PublicOnlyReference)),
        HostEval::fixture_with_key("web1", HostMode::Ssh, facts("web1", true), Role::SshUserAuth, "ssh-key:ssh-ed25519", &fp_user, Binding::Accepted, Some(KeyMaterial::PublicOnlyReference)),
        HostEval::fixture_with_key("airgap", HostMode::Import, facts("airgap", true), Role::SshUserAuth, "ssh-key:ssh-ed25519", &fp_user, Binding::Accepted, Some(KeyMaterial::PublicOnlyReference)),
        HostEval::fixture_with_key("web1", HostMode::Ssh, facts("web1", true), Role::SshUserCa, "ssh-key:ssh-ed25519", &fp_ca, Binding::Accepted, Some(KeyMaterial::PublicOnlyReference)),
        HostEval::fixture_with_key("web2", HostMode::Ssh, facts("web2", true), Role::SshUserCa, "ssh-key:ssh-ed25519", &fp_ca, Binding::Accepted, Some(KeyMaterial::PublicOnlyReference)),
    ];

    let joins_hybrid = compute_shared_keys(&hosts, Profile::ImmediateHybrid);
    let user_join = joins_hybrid.iter().find(|j| j.fingerprint == fp_user).unwrap();
    assert_eq!(user_join.confirmed_holders, vec!["laptop"]);
    assert_eq!(user_join.public_references, vec!["ci-box"]);
    let steps = user_join.steps.join("\n");
    assert!(steps.contains("pqc fleet scan web1"));
    assert!(steps.contains("pqc fleet import --host airgap"));

    let ca_join = joins_hybrid.iter().find(|j| j.fingerprint == fp_ca).unwrap();
    let ca_steps = ca_join.steps.join("\n");
    assert!(ca_steps.contains("TrustedUserCAKeys"));
    assert!(ca_steps.contains("reissue"));

    // Under CNSA_2_0_STRICT, never recommend P-384 or RSA stopgap
    let joins_strict = compute_shared_keys(&hosts, Profile::Cnsa20Strict);
    let strict_steps = joins_strict.iter().find(|j| j.fingerprint == fp_user).unwrap().steps.join("\n");
    assert!(!strict_steps.contains("ECDSA P-384"));
    assert!(!strict_steps.contains("RSA >= 3072"));
    assert!(strict_steps.contains("pqc decision"));
}

#[test]
fn known_hosts_excludes_ca_and_gates_retired_removal_on_client_replacement_trust() {
    let dir = std::env::temp_dir().join(format!("pqc-joins-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let mut store = Store::open(&dir.join("pqc.db")).unwrap();

    let old_hk = sha256_hex(b"web1-old-ed25519");
    let new_hk = sha256_hex(b"web1-new-p384");
    let host_ca = sha256_hex(b"fleet-host-ca");

    // Seed web1 historical ProvedPossession of old_hk (t=1000), then complete root local removal + probe ProvedPossession of new_hk (t=2000)
    store.seed_host_probe_key_for_test("web1", 1000, "ssh-key:ssh-ed25519", &old_hk, Binding::ProvedPossession);
    store.seed_host_local_key_for_test("web1", 2000, true, "ssh-key:ecdsa-sha2-nistp384", &new_hk);
    store.seed_host_probe_key_for_test("web1", 2000, "ssh-key:ecdsa-sha2-nistp384", &new_hk, Binding::ProvedPossession);

    // laptop-no-new pins ONLY old_hk; laptop-has-new pins old_hk AND new_hk; laptop-ca pins SshHostCa (must be ignored)
    let hosts = vec![
        HostEval::fixture_known_hosts("laptop-no-new", vec![("ssh-key:ssh-ed25519", &old_hk, Role::SshKnownHost)]),
        HostEval::fixture_known_hosts("laptop-has-new", vec![("ssh-key:ssh-ed25519", &old_hk, Role::SshKnownHost), ("ssh-key:ecdsa-sha2-nistp384", &new_hk, Role::SshKnownHost)]),
        HostEval::fixture_known_hosts("laptop-ca", vec![("ssh-key:ssh-ed25519", &host_ca, Role::SshHostCa)]),
        HostEval::fixture_from_store(&store, "web1"),
    ];

    let links = compute_known_hosts_joins(&store, &hosts, Profile::ImmediateHybrid, 2100, 7 * 86400);
    assert!(!links.iter().any(|l| l.fingerprint == host_ca));
    let no_new = links.iter().find(|l| l.client_host == "laptop-no-new").unwrap();
    assert_eq!(no_new.status, KnownHostStatus::RetiredNeedsReplacementPin);
    let has_new = links.iter().find(|l| l.client_host == "laptop-has-new").unwrap();
    assert_eq!(has_new.status, KnownHostStatus::RetiredReadyToRemove);

    let _ = std::fs::remove_dir_all(&dir);
}
```

- [ ] **Step 2: Run test to verify it fails**

Run: `cargo test --locked -p pqc-core --test fleet_joins`
Expected: FAIL (`compute_shared_keys` / `compute_known_hosts_joins` not defined).

- [ ] **Step 3: Implement `compute_shared_keys` and `compute_known_hosts_joins` in `crates/pqc-core/src/fleet.rs`**

Implement both join engines directly following Section 8A and Section 8B of the spec:
- `compute_shared_keys(hosts: &[HostEval], profile: Profile) -> Vec<SharedKeyJoin>`:
  - Group non-passing `Facts::Key` observations by `fingerprint`.
  - Split `SshClientKey` / `GitSigningKey` into `confirmed_holders` (`KeyMaterial::PrivateKeyContainer`) and `public_references` (`KeyMaterial::PublicOnlyReference`).
  - Split acceptors by exact `Role` into `user_auth_acceptors` (`Role::SshUserAuth`, carrying `host_id` + `HostMode`) and `user_ca_acceptors` (`Role::SshUserCa`, carrying `host_id` + `HostMode`).
  - Generate profile-appropriate replacement guidance and host-mode-routed refresh steps.
- `compute_known_hosts_joins(store: &Store, hosts: &[HostEval], profile: Profile, now: i64, max_age: i64) -> Vec<KnownHostLink>`:
  - Match ONLY `Role::SshKnownHost` (never `Role::SshHostCa`).
  - Active match: `Binding::ProvedPossession` on target's `Vantage::Probe` → `KnownHostStatus::ActiveConfirmed`; local-only `SshHostKey` → `KnownHostStatus::ActiveReportedOnly`.
  - Retired match: check (1) prior `ProvedPossession` on target's `Vantage::Probe`, (2) fresh (`<= max_age`) complete root `Vantage::Local` on target with key absent, (3) fresh complete `Vantage::Probe` on target with old key absent AND ≥1 passing/stopgap replacement key with `ProvedPossession`, (4) key absent from all other active fleet hosts, (5) client-side trust check (`client_pins_replacement` → `RetiredReadyToRemove` vs `RetiredNeedsReplacementPin`).

- [ ] **Step 4: Run tests**

Run: `cargo test --locked`
Expected: PASS.

- [ ] **Step 5: Commit Task 10**

```bash
jj -R .workspaces/<ws> new -m "Task 10: implement shared_keys and known_hosts cross-host joins"
```

---

### Task 11: Fleet HTML/Terminal/JSON Reports (`--redact-graph`), `fleet packet` v2 & `fleet prompt`

**Files:**
- Modify: `crates/pqc-core/src/fleet.rs` (add `build_fleet_report`, `FleetReport`, `FleetGate`, `redact_graph` option)
- Modify: `crates/pqc-core/src/html.rs` (add `render_fleet_html` + update single-host header to display `HostFacts.hostname`)
- Modify: `crates/pqc-core/src/packet.rs` (add `Packet` v2 fields `fleet_host`, `vantage`, `(host.mode, vantage)`-routed `verify_argv` with `--profile`, shared `policy::valid_algorithm_id()` + `valid_hash()`)
- Modify: `crates/pqc-cli/src/main.rs` (wire `pqc fleet report`, `pqc fleet packet`, `pqc fleet prompt`, and `--html` on `pqc fleet scan`)
- Test: `crates/pqc-core/tests/fleet_report_packet.rs` (create)

**Interfaces:**
- Consumes: `fleet::{compute_shared_keys, compute_known_hosts_joins, fleet_issue_id, assign_display_ids}`, `report::report_with_facts`, `policy::valid_algorithm_id`, `valid_hash`.
- Produces:
  - `fleet::{FleetReport, FleetGate, HostStatusRow, build_fleet_report}`
  - `html::render_fleet_html(report: &FleetReport, opts: &HtmlOptions) -> String`
  - `packet::fleet_packet(finding, snapshot, target, host_id, host_mode, vantage, profile, policy) -> Result<Packet, PacketError>`
  - CLI: `pqc fleet report`, `pqc fleet packet`, `pqc fleet prompt`

- [ ] **Step 1: Write failing tests for `--redact-graph` completeness, `Packet` v2 schema + `(host.mode, vantage)` routing + `--profile`, and fleet exit codes (`0`/`3`/`4`)**

Create `crates/pqc-core/tests/fleet_report_packet.rs`:

```rust
use pqc_core::evidence::{Axis, Binding, Evidence, Facts, Role, Snapshot, context};
use pqc_core::fleet::{HostMode, Vantage};
use pqc_core::packet::fleet_packet;
use pqc_core::policy::{Policy, evaluate};
use pqc_core::scope::{Mode, Target};
use pqc_core::{Profile, sha256_hex};

#[test]
fn fleet_packet_v2_routes_verify_argv_by_mode_and_vantage_and_preserves_profile() {
    let policy = Policy::embedded();
    let fp = sha256_hex(b"ed25519-key");
    let mut ev = Evidence::default();
    let ctx = context("file", &["/root/.ssh/authorized_keys"]);
    ev.observe("web1", &ctx, "/root/.ssh/authorized_keys:1", Role::SshUserAuth, Facts::Key {
        algorithm: "ssh-key:ssh-ed25519".into(), bits: Some(256), fingerprint: fp.clone(), binding: Binding::Accepted, set: Some(ctx.clone()),
    });
    let target = Target { id: "web1".into(), owner: "ops".into(), modes: vec![Mode::Imported], local: None, endpoint: None };
    let snap = Snapshot::seal(sha256_hex(b"s"), sha256_hex(b"p"), vec![target.clone()], ev);
    let assess = evaluate(&snap, policy, Profile::Cnsa20Strict);
    let finding = assess.findings.iter().find(|f| f.role == Role::SshUserAuth).unwrap();

    // 1. SSH host, local vantage -> fleet scan with --profile
    let p_ssh = fleet_packet(finding, &snap, &target, "web1", HostMode::Ssh, Vantage::Local, Profile::Cnsa20Strict, policy).unwrap();
    assert_eq!(p_ssh.v, 2);
    assert_eq!(p_ssh.target.fleet_host.as_deref(), Some("web1"));
    assert_eq!(p_ssh.target.vantage, Some(Vantage::Local));
    assert_eq!(p_ssh.verify_argv, vec!["pqc", "fleet", "scan", "web1", "--profile", "CNSA_2_0_STRICT", "--expect-resolved", &finding.key]);
    assert!(p_ssh.basis.observed_algorithms.iter().all(|a| a.starts_with("ssh-key:")));

    // 2. Import host, local vantage -> fleet import --expect-resolved
    let p_imp_local = fleet_packet(finding, &snap, &target, "web1", HostMode::Import, Vantage::Local, Profile::ImmediateHybrid, policy).unwrap();
    assert_eq!(p_imp_local.verify_argv, vec!["pqc", "fleet", "import", "--host", "web1", "--profile", "IMMEDIATE_HYBRID", "--expect-resolved", &finding.key, "-"]);

    // 3. Import host, probe vantage -> fleet scan --probe-only
    let p_imp_probe = fleet_packet(finding, &snap, &target, "web1", HostMode::Import, Vantage::Probe, Profile::ImmediateHybrid, policy).unwrap();
    assert_eq!(p_imp_probe.verify_argv, vec!["pqc", "fleet", "scan", "web1", "--probe-only", "--profile", "IMMEDIATE_HYBRID", "--expect-resolved", &finding.key]);
}
```

Plus add a `--redact-graph` test asserting that with `redact_graph: true`, `shared_keys` and `known_hosts_links` are empty in JSON AND neither holder→acceptor prose nor cross-host host-chip grouping on key-bearing issues appears anywhere in rendered HTML.

- [ ] **Step 2: Run test to verify it fails**

Run: `cargo test --locked -p pqc-core --test fleet_report_packet`
Expected: FAIL (`fleet_packet` / `render_fleet_html` not defined).

- [ ] **Step 3: Implement `build_fleet_report`, `render_fleet_html`, `fleet_packet`, and CLI commands**

- In `crates/pqc-core/src/packet.rs`:
  - Replace `catalog_id()` with shared `policy::valid_algorithm_id()` and verify `valid_hash()` on all `fingerprints`, `finding`, and `evidence` hashes.
  - Add `#[serde(default, skip_serializing_if = "Option::is_none")] pub fleet_host: Option<String>` and `pub vantage: Option<Vantage>` to `PacketTarget`.
  - Implement `fleet_packet(...)` emitting `v: 2`, namespaced catalog IDs, and `(host_mode, vantage)`-routed `verify_argv` always containing `--profile <profile.as_str()>` (omitting `--db`).
- In `crates/pqc-core/src/fleet.rs` & `crates/pqc-core/src/html.rs`:
  - Implement `build_fleet_report` with full `--redact-graph` suppression across JSON, worklist cards, host chips on key/trust-store issues, prose, and HTML.
  - Implement `render_fleet_html` with host status strip, interactive host filter pills, host chips, expandable per-host details, and `shared_keys`/`known_hosts` sections (omitted under `--redact-graph`).
- In `crates/pqc-cli/src/main.rs`: wire `pqc fleet report`, `pqc fleet packet`, `pqc fleet prompt`, and `--html` output on `pqc fleet scan`.

- [ ] **Step 4: Run tests**

Run: `cargo test --locked`
Expected: PASS.

- [ ] **Step 5: Commit Task 11**

```bash
jj -R .workspaces/<ws> new -m "Task 11: add fleet report/HTML with --redact-graph, Packet v2, and fleet prompt"
```

---

### Task 12: Documentation (`README.md`, `skills/pqc/SKILL.md`), CLI End-to-End Tests & Lab VM Verification

**Files:**
- Modify: `README.md`
- Modify: `skills/pqc/SKILL.md`
- Create: `crates/pqc-cli/tests/cli_fleet_e2e.rs`

**Interfaces:**
- Consumes: All Stage 1–4 CLI commands (`collect`, `fleet discover/add/remove/list/scan/import/report/packet/prompt`, `diff --host`).
- Produces: Complete user & agent documentation + end-to-end CLI verification suite.

- [ ] **Step 1: Write end-to-end CLI test covering the full `collect → import → report → packet → fix → verify (--expect-resolved) → diff --host` loop**

Create `crates/pqc-cli/tests/cli_fleet_e2e.rs` exercising the compiled `pqc` binary end-to-end across two hosts (`laptop`, `web1`):
- `pqc collect --host laptop` → `pqc fleet import --host laptop -`
- `pqc fleet report --json` & `--html` & `--redact-graph`
- `pqc fleet packet --host web1 --finding <KEY> --profile IMMEDIATE_HYBRID`
- `pqc fleet import --host web1 --profile IMMEDIATE_HYBRID --expect-resolved <KEY> -` (confirming exit `3` before fix, exit `4` for older bundle, exit `0` after fix)
- `pqc diff --host web1 --profile IMMEDIATE_HYBRID` confirming `"change": "resolved"`.

- [ ] **Step 2: Update `README.md` and `skills/pqc/SKILL.md`**

- `README.md`:
  - Update the opening contract and "Out of scope" section with the exact trust contract from Spec §1 (explicitly enumerating the closed set of SSH discovery, optional ephemeral `0700` temp-dir staging + `trap` cleanup, and read-only `pqc collect` commands; `pqc HOST` remains credential-free probing only).
  - Document `pqc collect`, `pqc fleet discover/add/remove/list/scan/import/report/packet/prompt`, `pqc diff --host`, `--host NAME` on `pqc check`, static musl + ML-DSA-87 signed releases, and hostname identity replacing `this-machine`.
- `skills/pqc/SKILL.md`:
  - Add the **Multi-Host Fleet Workflow** section: `pqc fleet scan --profile <P> --json`, requesting `pqc fleet packet`, canary-first serial rollout (never editing SSH on two hosts concurrently), prepending `--db <PATH>` after `"pqc"` when running `verify_argv` against a non-default DB, preserving `--profile <P>` and `--vantage <target.vantage>` in `pqc diff --host`, and host-mode-routed `shared_keys` acceptor refreshes (`fleet scan` for `ssh`/`local`, `fleet import` for `import`).

- [ ] **Step 3: Run full test suite & clippy/build checks**

Run:
```bash
cargo test --locked
cargo clippy --workspace --all-targets -- -D warnings
```
Expected: All tests pass with zero warnings.

- [ ] **Step 4: Manual / Lab VM end-to-end check (when on a network-enabled dev machine)**

Run `./scripts/lab-vm.sh` to spin up a disposable Linux VM, cross-compile or point `--bin-dir` to a static musl `pqc` binary, run `pqc fleet add lab-vm <ssh_target> --sudo`, `pqc fleet scan --bin-dir <dir> --html fleet.html`, inspect `fleet.html`, fix one SSH finding, and verify `pqc fleet scan lab-vm --profile IMMEDIATE_HYBRID --expect-resolved <KEY>` exits `0` and `pqc diff --host lab-vm --profile IMMEDIATE_HYBRID` reports `"resolved"`.

- [ ] **Step 5: Final commit**

```bash
jj -R .workspaces/<ws> new -m "Task 12: document pqc fleet, update SKILL.md, and add fleet CLI e2e tests"
```
