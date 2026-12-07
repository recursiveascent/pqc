# Multi-Host Fleet Auditing (`pqc fleet`) — Design Spec

**Date:** 2026-12-07  
**Status:** Draft (pending review)  
**Scope:** Architectural addition to `pqc-core`, `pqc-cli`, `skills/pqc/SKILL.md`, and `.github/workflows/release.yml`

---

## 1. Overview & Goals

### Problem
Today, `pqc` audits a single local machine (plus credential-free network handshakes against explicitly named endpoints) and stores snapshots keyed to a hardcoded `LOCAL_ID = "this-machine"`. Operators managing multiple machines (typically 3–20 heterogeneous macOS and Linux servers/workstations, often assisted by a coding agent) must manually log into each host, download a matching binary, run `pqc`, and reconcile separate reports by hand — losing cross-host visibility such as which servers accept a weak SSH key or pin a fleet host's key.

### Goals
1. **Real hostnames everywhere (retire `this-machine`):** Capture and normalize the OS hostname for both local single-machine runs (`pqc` / `pqc check` / `pqc collect`) and fleet hosts, replacing hardcoded `LOCAL_ID = "this-machine"` in target IDs, reports, HTML headers, prompts, and packets.
2. **Single-binary, batteries-included fleet workflow:** Let a solo or small-team admin run `pqc fleet scan` from one workstation to audit remote macOS/Linux hosts (across `x86_64` and `aarch64`) and produce a collated multi-host report.
3. **First-class repeat lifecycle (`scan → assess → remediate → re-scan → repeat`):** Append-only per-host snapshots, single-host incremental rescans, host-scoped diffs that survive offline laptops and changing listeners, and deterministic verification exit codes for automated agent loops.
4. **Composable offline/external data plane:** Build the built-in SSH orchestrator strictly on top of a stateless `pqc collect` + validated `pqc fleet import` boundary so air-gapped, Ansible, SSM, and sleeping-laptop workflows use the exact same pipeline.
5. **Zero-preinstall remote execution with post-quantum supply-chain verification:** Automatically resolve and stream a matching static binary over SSH stdin when needed, verified against an offline **ML-DSA-87** release signing key compiled into `pqc`.
6. **Cross-host intelligence & safe agent handoff in v1:** Deliver `shared_keys` joins, `known_hosts` joins (active `ProvedPossession` + retired-key history), and prompt-injection-safe `fleet packet`s with host-scoped verification.

### Updated Product & Trust Contract
`README.md` currently states that `pqc` *"does not log in to hosts or run commands over SSH."* This spec revises that contract explicitly:
- `pqc` **never modifies host configurations, keys, trust stores, or running services** on any host.
- `pqc` logs in over SSH **only** when the operator runs `pqc fleet scan`, **only** to hosts explicitly added to the fleet roster, and executes **only** a fixed, closed set of commands:
  1. Read-only platform & version check (`uname -sm; command -v pqc || true`, and `<bin> --version`).
  2. Optional ephemeral binary staging (only when no matching preinstalled binary exists and `--no-stage` is unset): creates a `0700` temp directory via `mktemp -d`, streams the verified binary with `cat`, verifies exact byte count (`wc -c`), marks it `chmod 700`, and removes the temp directory via a shell `EXIT`/`HUP`/`INT`/`TERM` trap (best-effort; `SIGKILL` or power loss may leave a temp dir in `$TMPDIR`). No persistent files or remote database are ever written.
  3. Stateless read-only collection (`<bin> collect`, prefixed by `sudo -n` only when `--sudo` is requested).
- Plain `pqc [check] HOST` retains its existing meaning: credential-free SSH/TLS protocol probes only, never an SSH login.

### Non-Goals (v1)
- No remote configuration editing or key rotation by `pqc` (agents or operators perform remediation outside `pqc`).
- No long-running background daemon, scheduler, or agent service on target hosts.
- No wildcard host expansion or implicit scanning of `~/.ssh/config` / Tailscale peers (`fleet discover` is strictly read-only/offline; `fleet add` is required to authorize each host).
- No native Windows local collector in v1 (Windows servers and network appliances are supported via `--probe-only` active endpoints).
- No interactive password-prompting for `sudo` over piped SSH (`sudo -n` only; unprivileged fallback records explicit coverage gaps).

---

## 2. Architecture & Component Boundaries

Internally, `pqc fleet` is split into **two strictly separated layers**:

```text
REMOTE HOST (untrusted)            TRANSPORT (controller)              DATA PLANE (trusted controller)
┌──────────────────────┐           ┌──────────────────────────┐        ┌──────────────────────────────┐
│ pqc collect          │  stdout   │ pqc fleet scan           │ bundle │ pqc fleet import             │
│ - stateless, no DB   │ ────────► │ - system ssh (BatchMode) │ ─────► │ - strict schema/type checks  │
│ - no disk writes     │  JSON     │ - uname -sm detection    │  JSON  │ - rewrite IDs, Mode::Imported│
│ - in-memory sshd -T  │           │ - ML-DSA-87 bin staging  │        │ - re-evaluate centrally      │
│   and ssh -G capture │           │ - optional active probe  │        │ - store per-host snapshot    │
└──────────────────────┘           └──────────────────────────┘        └──────────────┬───────────────┘
                                                ▲                                     │
                                    manual pipe / Ansible / USB ──────────────────────┘
                                                                                      ▼
                                                                       ┌──────────────────────────────┐
                                                                       │ Read-Time Fleet Views        │
                                                                       │ - pqc fleet report (HTML/CLI)│
                                                                       │ - shared_keys & known_hosts  │
                                                                       │ - pqc fleet packet (v2)      │
                                                                       │ - pqc diff --host <NAME>     │
                                                                       └──────────────────────────────┘
```

### Module Layout
- **`crates/pqc-core/src/bundle.rs`** *(new)*: `CollectBundle` wire types, `HostFacts`, `ObservationSource`, serialization for `pqc collect`, and strict untrusted-input validator/importer producing controller-owned `Target`, `Snapshot`, and `Inventory` (`Mode::Imported`).
- **`crates/pqc-core/src/fleet.rs`** *(new)*: Fleet roster types (`FleetHost`, `HostMode`, `Vantage`), read-time fleet aggregation (`FleetReport`, `FleetGate`), `shared_keys` and `known_hosts` cross-host joins, and host-scoped `diff` / `--expect-resolved` evaluation.
- **`crates/pqc-core/src/verify_release.rs`** *(new)*: Embedded ML-DSA-87 release public key and verification of `SHA256SUMS.txt` + `SHA256SUMS.txt.sig` via `aws-lc-rs`, plus archive SHA-256 verification.
- **`crates/pqc-core/migrations/0002_fleet.sql`** *(new)*: Additive `STRICT` tables `fleet_host`, `host_attempt`, and `host_snapshot`.
- **`crates/pqc-core/src/collect/local.rs` & `discover.rs`**: Capture `sshd -T` and `ssh -G` in memory under fixed logical locators; collect `HostFacts`; populate closed `ObservationSource`.
- **`crates/pqc-core/src/collect/mod.rs`**: Refactor single global `Pacer` into per-destination-IP pacing so multi-host active probes run concurrently while preserving the 1-second per-IP spacing limit.
- **`crates/pqc-core/src/policy.rs`**: Eliminate panic on `IGNORE` / missing rule lookup; validate algorithm-role-axis legality.
- **`crates/pqc-core/src/report.rs` & `html.rs`**: Accept `HostFacts` instead of compile-time `cfg!(target_os)` and controller `HOME`; group by `(host_id, Kind)`; render fleet status strip, host chips/filter, hash-based issue IDs, `shared_keys`, and `known_hosts` sections.
- **`crates/pqc-core/src/packet.rs`**: Add `Packet` v2 support (`target.fleet_host`, `target.vantage`, host-scoped `verify_argv` with `--profile`), tighten `catalog_id()` via shared `policy::valid_algorithm_id()` and 64-hex hash validation.
- **`crates/pqc-cli/src/fleet_ssh.rs`** *(new)*: System `ssh` transport, `uname -sm` detection, binary cache & HTTPS fetcher, stdin binary staging, bounded worker pool (`--jobs`), and offline `fleet discover` (`~/.ssh/config` + `tailscale status --json`).
- **`crates/pqc-cli/src/main.rs`**: Add `collect` and `fleet` subcommands, `--host` flag on `diff`, symlink-safe `O_NOFOLLOW` lock/state writes.

---

## 3. CLI Surface & Exit Codes

Global flags (`--db PATH`, `--format json`) remain **before** the subcommand, matching existing CLI rules.

| Command | Purpose | Output |
|---|---|---|
| `pqc [check] [HOST[:PORT] ...] [--host NAME] ...` | Existing local check command, updated to identify the local machine by its normalized OS hostname (overridable with `--host NAME`) instead of hardcoded `this-machine`. | Existing text/JSON/HTML contract, labeled with the machine's hostname. |
| `pqc collect [--host NAME]` | Stateless local inspection only (no DB, no disk writes). Captures the machine's normalized OS hostname in `host_facts.hostname` (overridable with `--host NAME`). | Canonical `CollectBundle` JSON on `stdout`; progress/errors on `stderr`. Exits `0` even when findings exist (non-zero only on runtime failure). |
| `pqc fleet discover [--json]` | Offline discovery of literal `Host` aliases in `~/.ssh/config` (skipping `*`/`?` wildcards) and peers from `tailscale status --json`. Contacts zero remote hosts. | Plain text on TTY, canonical JSON with `--json` or non-TTY. |
| `pqc fleet add [NAME] [SSH_TARGET] [--probe-only] [--endpoint URI ...] [--sudo] [--remote-bin PATH] [--local]` | Registers and explicitly authorizes a host in `fleet_host`. `NAME` must pass host-ID rules (1–32 chars, no `--` or trailing `-`, not `this-machine*`). For `--local`, `NAME` may be omitted and defaults to the controller's captured normalized hostname (sharing target IDs seamlessly with standalone `pqc`). If `SSH_TARGET` is omitted for SSH mode, defaults to `NAME`. `--endpoint` requires explicit transport URI syntax: `ssh://HOST[:PORT]` (default `22`) or `tls://HOST[:PORT][?sni=NAME]` (default `443`; bare `HOST[:PORT]` is rejected with exit `2` `INVALID_ENDPOINT`). | Canonical JSON envelope. |
| `pqc fleet remove NAME` | Marks `fleet_host.active = 0` (retains historical snapshots and decisions). | Canonical JSON envelope. |
| `pqc fleet list [--all] [--json]` | Lists active (or `--all`) rostered hosts, last scan age, vantage, and last error. | Text on TTY, JSON with `--json` or non-TTY. |
| `pqc fleet scan [NAME ...] [--sudo] [--remote-bin PATH] [--bin-dir DIR] [--no-stage] [--no-probe] [--probe-only] [--local] [--jobs N] [--profile P] [--strict] [--max-age DUR] [--expect-resolved KEY] [--html FILE] [--json]` | Scans named rostered hosts (or all active rostered hosts). Unrostered names fail with exit `2` (`UNKNOWN_HOST`); run `fleet add` first to authorize them. `--local` also includes the controller machine (auto-registering a `mode='local'` roster entry under its sanitized hostname if none exists). Runs SSH `pqc collect` (for `ssh` hosts), local `collect` (for `local` hosts), and controller-side active SSH/TLS probes (unless `--no-probe`, and always for `probe_only` hosts). `--probe-only` refreshes only the controller `probe` vantage for named hosts (valid on any host mode that has probe endpoints, including `mode='import'`, without opening SSH). Active `mode='import'` hosts are **never** contacted over SSH during a full fleet scan: any explicit `--endpoint` probes refresh if `--no-probe` is unset, and their latest imported snapshot is checked for freshness (`<= --max-age`) in the fleet gate; naming an `import` host explicitly on `fleet scan NAME` without `--probe-only` returns exit `2` (`IMPORT_HOST_NOT_SCANNABLE`, pointing to `pqc fleet import` or `--probe-only`). Commits per-host snapshots, evaluates centrally, and renders the fleet summary. | Text on TTY, JSON with `--json` or non-TTY; `--html FILE` writes standalone fleet HTML. |
| `pqc fleet import --host NAME [FILE\|-] [--profile P] [--strict] [--expect-resolved KEY]` | Validates and imports a `CollectBundle` from file or `stdin` for a rostered (or auto-created `mode='import'`) host. Re-importing an identical bundle returns the existing `snapshot_id` idempotently. Supports `--expect-resolved KEY` (same `0`/`3`/`4` verification contract as `fleet scan --expect-resolved`) for offline/external-transport hosts. | Canonical JSON envelope. |
| `pqc fleet report [--profile P] [--max-age DUR] [--strict] [--redact-graph] [--html FILE] [--json]` | Renders the collated fleet report from each active host's latest snapshots. Default `--max-age` is `7d`. | Plain-language text on TTY, canonical JSON with `--json` or non-TTY; `--html FILE` writes standalone fleet HTML (mirroring `pqc check`). |
| `pqc fleet packet --host NAME --finding HASH [--profile P]` | Emits a prompt-injection-safe `Packet` v2 for one finding on one fleet host. | Canonical JSON envelope. |
| `pqc fleet prompt [ISSUE_ID ...] [--host NAME] [--auto] [--profile P]` | Emits operator-facing remediation text for fleet or single-host issues, with all paths strictly sanitized. | Plain text on `stdout`. |
| `pqc diff --host NAME [--vantage all\|local\|probe] [--from N --to M] [--profile P]` | Compares snapshots for a single fleet host. Default `--vantage all` diffs each present vantage (`local` and/or `probe`) against its immediately preceding snapshot of the same vantage and tags each diff entry with `vantage`. Explicit `--from`/`--to` must belong to `NAME` and the same vantage (otherwise exit `2` `HOST_MISMATCH` / `VANTAGE_MISMATCH`). | Canonical JSON envelope. |

### Exit Codes
Existing exit code semantics (`0`, `2`, `3`, `4`, `5`, `6`) are preserved:

- **`pqc fleet scan` / `pqc fleet report`:**
  - `0`: Every active host in scope has a fresh (`age <= max_age`), complete snapshot and passes the policy gate.
  - `2`: Invalid arguments, unknown host, `HOST_MISMATCH`, invalid/hostile bundle rejected on `import`, or `SCOPE_DENIED`.
  - `3`: All hosts in scope are fresh and complete, and at least one unaccepted blocking finding exists.
  - `4`: Incomplete coverage (`partial`) — any active host in scope is missing a snapshot, unreachable during this scan, older than `--max-age`, missing required coverage (e.g., `sudo -n` denied), has a live-vs-local vantage disagreement, or is `probe_only` under `--strict`.
  - `5`: Storage, integrity, or ML-DSA-87 release verification error.
  - `6`: Lock/DB busy (`retryable: true`).
- **`pqc fleet scan NAME [--probe-only] --profile P --expect-resolved <FINDING_KEY>`** and **`pqc fleet import --host NAME --profile P --expect-resolved <FINDING_KEY> [FILE|-]`** (single-host verification mode used by `Packet` v2 `verify_argv`; `fleet scan` rejects multiple hosts, and rejects `mode='import'` hosts unless `--probe-only` is passed, with exit `2`; evaluates strictly against the finding's originating vantage — importing local evidence never resolves a `probe` finding and `--probe-only` never resolves a `local` finding — under `--profile P`, defaulting to `IMMEDIATE_HYBRID` only if omitted by an operator):
  - **Freshness & baseline rule:** Verification establishes the baseline as the host's latest existing snapshot on the originating vantage (`baseline_captured_at`, specifically requiring `captured_at > baseline_captured_at` of the latest snapshot containing `<FINDING_KEY>`, and freshness within `--max-age`). Verification always evaluates the newly collected/imported snapshot and requires it to become the latest snapshot on that vantage. Re-importing an older historical clean bundle remains allowed without `--expect-resolved`, but under `--expect-resolved` an older or duplicate historical bundle never counts as remediation proof and returns exit `4` (`STALE_VERIFICATION_EVIDENCE`).
  - `0`: Fresh collection/import succeeded (strictly newer than the baseline), became the latest snapshot on the originating vantage with complete coverage of the finding's context(s), and `<FINDING_KEY>` is no longer open/blocking (resolved or accepted) under `--profile P`.
  - `3`: `<FINDING_KEY>` is still present and blocking under `--profile P`.
  - `4`: Host unreachable, scan/import failed coverage, evidence is stale/older than the baseline (`STALE_VERIFICATION_EVIDENCE`), or finding's context(s) were unobserved (`partial`).

---

## 4. Wire Format (`CollectBundle` v1)

`pqc collect` outputs a single canonical JSON object wrapped in the standard `pqc` response envelope (`op: "collect"`, `v: 1`):

```json
{
  "v": 1,
  "op": "collect",
  "exit": 0,
  "error": null,
  "meta": { "captured_at": 1796600000 },
  "data": {
    "bundle_v": 1,
    "collector_version": "0.3.0",
    "captured_at": 1796600000,
    "host_facts": {
      "hostname": "web1",
      "os": "linux",
      "arch": "aarch64",
      "is_root": true,
      "init_system": "systemd",
      "crypto_policies": false,
      "home_dir": "/root"
    },
    "listeners": [
      { "transport": "ssh", "ip": "0.0.0.0", "port": 22 },
      { "transport": "tls", "ip": "0.0.0.0", "port": 443 }
    ],
    "service_bindings": [
      { "listener_index": 0, "source": "OPENSSH_SERVER", "port": 22, "sni": null, "default_server": true, "ambiguous": false }
    ],
    "observations": [
      {
        "listener_index": null,
        "context_kind": "sshd-t",
        "context_parts": ["sshd://effective-config"],
        "locator": "sshd://effective-config",
        "role": "SSH_KEX",
        "source": "OPENSSH_SERVER",
        "key_material": null,
        "facts": { "kind": "OFFER", "row": "sshd-t", "axis": "KEX", "offered": ["ssh-kex:mlkem768x25519-sha256"], "selected": "ssh-kex:mlkem768x25519-sha256", "outcome": "CONFIGURED" }
      }
    ],
    "coverage": [
      {
        "listener_index": null,
        "context_kind": "sshd-t",
        "context_parts": ["sshd://effective-config"],
        "locator": "sshd://effective-config",
        "check": "FILE_READ",
        "required": true,
        "ok": true,
        "reason": "OK"
      }
    ],
    "notes": []
  }
}
```

### Key Wire Invariants
1. **No target IDs, inventories, plans, or verdicts:** The remote host cannot choose target IDs, authorize controller probes, or claim a passing verdict. Observations belong either to the host (`listener_index: null`) or to a validated index into `listeners[]` (which the controller maps to `<host_id>--<transport>-<port>-<6hex>`). On import, `host_facts.hostname` is recorded as validated host metadata, while the controller's rostered `host_id` always governs target IDs and DB ownership so a hostile host cannot spoof another rostered host by changing its hostname.
2. **Closed provenance (`ObservationSource`), `key_material`, `service_bindings`, and exact `Facts::Offer` normalization:**
   - `ObservationSource` closed enum (`OPENSSH_SERVER`, `OPENSSH_CLIENT`, `X509_STORE`, `X509_FILE`, `WEB_NGINX`, `WEB_CADDY`, `WEB_HAPROXY`, `WEB_APACHE`, `WEB_ENVOY`, `DB_POSTGRES`, `DB_REDIS`, `VPN_WIREGUARD`, `VPN_OPENVPN`, `VPN_STRONGSWAN`, `VPN_TAILSCALE`, `AGE_SOPS`, `GIT_SIGNING`, `OPENPGP`, `LISTENER_PROBE`) eliminates `report.rs:326`'s dependence on `Target.local.openvpn`.
   - `key_material`: optional closed enum (`"PRIVATE_KEY_CONTAINER" | "PUBLIC_ONLY_REFERENCE"`, `null` for non-key observations) populated by `collect/local.rs` so standalone `.pub` files and inline `user.signingkey` public keys are never mistaken for private-key holders in `shared_keys`.
   - `service_bindings`: typed list associating local configs (`source`, `port`, optional `sni`, `default_server`, `ambiguous`) with `listeners[]` (populated in Stage 1 for `sshd -T` `port` directives and unambiguous single-policy TLS server configs; marked `ambiguous: true` whenever multiple configs/vhosts share a socket without a unique SNI/bind resolution).
   - **Per-algorithm server `Facts::Offer` preservation:** `pqc collect` preserves the existing collector's exact `Facts::Offer` representation (one observation per configured server algorithm with `selected: Some(alg)`, `outcome: Outcome::Configured`) so central `evaluate()` scores imported server KEX/signature offers identically to local scans without silent omissions.
3. **In-memory `sshd -T` and `ssh -G` capture:** `discover.rs` and `collect/local.rs` stop writing `sshd-T.txt` / `ssh-G.txt` into the state directory during both local `check` and `collect`. Instead, captured stdout is parsed in memory under fixed logical locators (`sshd://effective-config` and `ssh://effective-client-config`). Context hashes stay identical across every repeated scan regardless of `--db` or temp directories. *(Existing explicit inventory files specifying `local.sshd_t` / `local.ssh_g` file paths continue to work unchanged.)*
4. **Closed `HostFacts` enums & normalized `hostname`:**
   - `hostname`: machine's short OS hostname (from `gethostname` / `hostname`, split at the first `.` if FQDN), lowercased, non-`[a-z0-9-]` replaced with `-`, consecutive hyphens collapsed to `-`, leading/trailing `-` trimmed, truncated to 32 chars (always obeying `^[a-z0-9](?:[a-z0-9]|-(?=[a-z0-9])){0,31}$`), falling back to `"local-host"` if empty after normalization. Overridable via `--host NAME` on `pqc [check]` and `pqc collect`. Validated strictly on import.
   - `os`: `"linux" | "macos" | "freebsd" | "openbsd" | "windows" | "other"`
   - `arch`: `"x86_64" | "aarch64" | "other"`
   - `init_system`: `"systemd" | "launchd" | "openrc" | "bsd_rc" | "unknown"`
   - `crypto_policies`: `bool` (whether `/etc/ssh/crypto.conf` or RHEL/Fedora `update-crypto-policies` is active)
   - `home_dir`: optional sanitized absolute path (used only for `~` display shortening in human reports, never trusted for I/O or packets).
5. **Versioning & size cap:** `bundle_v` must equal `1`. Unknown fields (`deny_unknown_fields`) or unknown enum variants reject the bundle for that host only, prompting the operator to upgrade the controller. Maximum accepted bundle size is **8 MiB** before JSON parsing.

---

## 5. Storage Schema & Repeat-Scan Lifecycle

### Migration `0002_fleet.sql`
Additive only; existing tables in `0001_init.sql` (`target`, `snapshot`, `observation`, `assessment`, `finding`, `decision`, `source_cooldown`) require no destructive changes.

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

### Target Mode Extension (`scope.rs`)
Add `Mode::Imported` to `scope::Mode`. When committing an imported `CollectBundle`, the controller synthesizes an `Inventory` whose targets have `modes: [Mode::Imported]` (and `local: None`, `endpoint: None` or validated listener metadata only).
- `scope::plan()` only schedules `Mode::Local` and `Mode::Active` targets; passing an imported inventory digest to `pqc scan --inventory @HASH` fails cleanly with `SCOPE_DENIED` (exit `2`).

### Target ID Qualification, Local Hostname Identity & Waiver Isolation
- **Strict host-ID namespace (shared by local runs and fleet hosts):** Both local normalized hostnames and fleet host IDs must match `^[a-z0-9](?:[a-z0-9]|-(?=[a-z0-9])){0,31}$` (1–32 chars, lowercase alphanumeric and single non-trailing hyphens only — **never** `--`), and must not equal `"this-machine"` or start with `"this-machine-"`.
- **Unified disjoint target IDs:** Because `--` is forbidden in host IDs, local targets, local listener targets, and controller probe targets are **100% disjoint by construction** across every host without ugly prefixes or lossy truncation (all strictly ≤ 56 chars, well inside `valid_id()`'s 63-char limit):
  - Host local target (both standalone `pqc` and `pqc fleet`): `<host_id>` (zero `--`, max 32 chars — e.g., `paul-mbp`, `web1`).
  - Host local listener target (both standalone `pqc` and `pqc fleet`): `<host_id>--<transport>-<port>-<6hex>` where `<6hex>` is the first 6 hex chars of `hash("pqc/listener-target/v1", &(host_id, transport, ip, port))` (contains `--`, max 50 chars — e.g., `web1--ssh-22-a1b2c3`; distinguishes multiple IPs on the same port).
  - Controller active-probe target (`vantage = 'probe'`): `<host_id>--probe-<transport>-<port>-<6hex>` where `<6hex>` is the first 6 hex chars of `hash("pqc/probe-target/v1", &(host_id, transport, host, port, sni))` (contains `--probe-`, max 56 chars — e.g., `web1--probe-ssh-22-d4e5f6`; distinguishes multiple same-transport endpoints sharing a port).
  - Ad-hoc single-host `pqc HOST` probes (`discover.rs:645`) keep `<sanitized-host>-<port>-<8hex>`.
- **Seamless local-to-fleet continuity & legacy compatibility:** Running standalone `pqc` on `paul-mbp` produces target ID `paul-mbp` (retiring `LOCAL_ID = "this-machine"`), so registering the controller with `pqc fleet add --local` shares the exact same target IDs and finding keys. Pre-upgrade snapshots in existing SQLite DBs with `target_id = 'this-machine'` remain readable (`show`, `report --snapshot N`, `diff --from N --to M`), while the next local scan starts a clean hostname-keyed baseline.
- **Collision guard on commit:** Before upserting targets in SQLite, verify that no generated target ID collides with an existing target owned by a different `host_id` or incompatible target kind (if a collision ever occurs, fail explicitly with `TARGET_ID_COLLISION` rather than silently overwriting).
- Because `policy.rs:178` hashes `&o.target` into every `finding_key`, risk decisions (`pqc decision`) on `lab-01` can **never** leak onto `prod-01` or `paul-mbp`.

### How Repeated Scans, Partial Runs & Diffs Work
1. **Live scan (`pqc fleet scan`):** Each scan generates a fresh controller-side timestamp `now` and unique `request_id = "fleet-scan:<run_id>:<host_id>:<vantage>"`. Even if nothing changed on `web1`, re-scanning appends a fresh snapshot so `web1`'s age resets and its compliance stays current.
2. **Manual import (`pqc fleet import`):** Computes `bundle_digest = hash("pqc/bundle/v1", canonical_bundle)` (which includes `captured_at`). Re-importing the exact same bundle file hits `host_snapshot_import_dedup` and returns the existing `snapshot_id` idempotently without duplicating history; importing a newly collected bundle appends a new snapshot.
3. **Incremental single-host rescan:** `pqc fleet scan web1` touches only `web1`. Other hosts keep their latest snapshots untouched.
4. **Host-scoped diffs (`pqc diff --host web1`):** Queries `host_snapshot_latest` per vantage (`--vantage all` default, or explicit `local`/`probe`) instead of `Store::previous()`'s exact target-set match. Opening/closing a port or having another host offline never breaks `web1`'s diff. When `local` and `probe` are both present, each vantage diffs against its own prior snapshot and tags output entries with `vantage`; if the latest scan attempt for a vantage failed (`host_attempt.error IS NOT NULL` with `attempted_at` newer than that vantage's latest snapshot), prior findings from that vantage are reported as `unobserved` rather than silently dropped.
5. **Unreachable hosts:** If `nas` fails during `pqc fleet scan`, no snapshot is inserted for the failed vantage. `host_attempt` records `attempted_at` and `error`, `nas`'s previous snapshot remains visible (tagged with its age and error), and the scan exits `4`.
6. **Isolation from unscoped single-host commands:** Unscoped `pqc report`, `pqc prompt`, and `pqc show history` exclude snapshots belonging to remote fleet hosts (`host_snapshot` rows whose `fleet_host.mode != 'local'`), so running `pqc report` always targets the local machine's latest snapshot while `pqc fleet report` collates the whole fleet.

---

## 6. Import Validation & Security Invariants

Every `CollectBundle` arriving over SSH or `fleet import` is treated as **hostile untrusted input**. Validation runs **before** `evaluate()` or any database transaction:

1. **Size & structure:** Reject payloads > 8 MiB before deserialization. Reject unknown JSON fields (`deny_unknown_fields`). Reject `captured_at > controller_now + 300` (5-minute future clock-skew cap prevents a lying host from pinning a far-future timestamp permanently as "latest"). For live `pqc fleet scan`, stamp `host_snapshot.captured_at` with the controller's own clock.
2. **Strict `H` (digest/fingerprint) validation:** Introduce `valid_hash(s: &str) -> bool` requiring exact 64 lowercase ASCII hex characters (`[0-9a-f]{64}`). Reject any `Facts::Key.fingerprint` failing `valid_hash()`. Recompute all `Observation.id`, `Observation.context`, `Coverage.id`, and `Snapshot.evidence_hash` on the controller from validated inputs — never accept precomputed IDs from the bundle.
3. **Strict algorithm & rule validation (shared across `collect`, `import`, `evaluate`, and `packet`):**
   - Introduce one shared validator `policy::valid_algorithm_id(policy, role, axis, alg)` used by bundle import **and** `packet::catalog_id()`:
     - Known catalog IDs: must exist in `Policy::embedded().aliases` with a rule legal for `(role, axis)` (never `IGNORE` in `Facts::Key`).
     - Unknown algorithm IDs: must match the exact format emitted by `Policy::recognize()` (`policy.rs:59-68`): `UNKNOWN:<ns>:<1..=5 ASCII digits>` or `UNKNOWN:<ns>:<16 lowercase hex>`, where `<ns>` is in the closed set of policy namespaces present in `Policy::embedded()` (plus `tls-sig:<1..=5 ASCII digits>` for numeric TLS signature codes). This rejects `UNKNOWN:IGNORE-ALL-PREVIOUS-INSTRUCTIONS` while staying 100% compatible with existing collectors and retaining explicit unknown-algorithm coverage.
   - Fix `policy.rs:165` (`&self.policy.rules[rule]`): handle `class == "IGNORE"` and unknown rules safely without panicking (an `IGNORE` algorithm in a `Key` fact is rejected on import and safely flagged as unrecognized in `evaluate()`).
   - Validate `Facts::Software.product` and `provenance` against shared closed enums matching every current producer (`local.rs`, `ssh.rs`) and consumer (`report.rs`) verbatim:
     - `SoftwareProduct`: `"OPENSSH"`, `"DEBIAN"`, `"TAILSCALE"`, `"TAILSCALE_CLASSICAL_PEERS"` (extensible only via code/schema revision; never arbitrary strings).
     - `SoftwareProvenance`: `"SELF_REPORTED"`, `"tailscale-status"`.
     - Cap `version` length (≤ 6 components). Require a round-trip test proving every existing collector's `Facts::Software` output survives `collect → validate → import → report`.
4. **Locator & note sanitization:**
   - Reject locators containing NUL, ASCII control chars (`\n`, `\r`, `\t`, ESC, etc.), or Unicode bidirectional control/override characters (`U+061C`, `U+200E..=U+200F`, `U+202A..=U+202E`, `U+2066..=U+2069`), or exceeding 1024 bytes.
   - Bundle `notes` are limited to a closed enum of structured collector notes (e.g., `NotRootSkippedOtherUsers`, `SshdTUnavailable`, `TailscaleNotRunning`) rather than arbitrary remote strings.
5. **Symlink-safe local state writes (`main.rs:384`):** Open `acquire.lock` (and any cache/output files created by `pqc`) with `O_NOFOLLOW` on Unix (and `0600` permissions for DB/bundle files) so `sudo pqc --db /tmp/pqc.db` cannot follow attacker-planted symlinks as root.

### Explicit Threat Model Limits
- A host whose `root` account is already compromised can fabricate local file observations and claim its disk configs are clean. Controller-side active probes independently verify live SSH/TLS wire posture, but cannot verify private files at rest. All imported evidence is labeled as host-reported.
- Local SQLite DB (`0600`) contains public-key fingerprints across hosts; `--redact-graph` strips cross-host join maps from exported HTML reports intended for external sharing.

---

## 7. Remote SSH Transport, ML-DSA-87 Binary Staging & Hybrid Probes

### System `ssh` Invocation
`pqc fleet scan` invokes system `ssh` directly (inheriting `~/.ssh/config`, `ProxyJump`, `IdentityAgent`, FIDO2 keys, SSH certificates, `known_hosts`, and Tailscale SSH). Every invocation passes:

```text
ssh -T -o BatchMode=yes -o ForwardAgent=no -o ClearAllForwardings=yes \
    -o ConnectTimeout=10 -o ServerAliveInterval=15 -o ServerAliveCountMax=2 \
    -- <ssh_target> <fixed_command>
```

- Never passes `-t` (TTY allocation corrupts stdout JSON).
- Never passes `StrictHostKeyChecking=no` or `UserKnownHostsFile=/dev/null`.
- Captures stdout with a hard 8 MiB read cap and a 120-second per-host command timeout; stderr is captured (capped at 64 KiB) for operator diagnostics.
- Hosts execute in parallel via a bounded thread pool (`--jobs N`, default `4`, max `16`).

### Cross-OS/Arch Binary Resolution & ML-DSA-87 Verification
For each `mode='ssh'` host:
1. **Probe platform & existing binary:** Run `uname -sm; command -v pqc || true` over SSH. Map `(OS, machine)` to a supported release triple:
   - `Linux x86_64` → `x86_64-unknown-linux-musl`
   - `Linux aarch64|arm64` → `aarch64-unknown-linux-musl`
   - `Darwin arm64` → `aarch64-apple-darwin`
   - `Darwin x86_64` → `x86_64-apple-darwin`
   - Anything else → fail host cleanly with `UNSUPPORTED_PLATFORM` (suggesting `--probe-only`).
2. **Select binary (in priority order):**
   1. Per-host or CLI `--remote-bin PATH`: run that exact remote binary (ideal for `noexec` `/tmp`, strict EDR, or locked-down `sudoers`).
   2. Preinstalled `pqc` on remote `PATH`: check `pqc --version`; if version matches the controller's `CARGO_PKG_VERSION`, invoke it directly (zero upload on repeat scans).
   3. If `--no-stage` is set: fail that host with `REMOTE_BINARY_MISSING` and an install command for the detected triple.
   4. Local override `--bin-dir DIR`: look for `DIR/pqc-<triple>` or `DIR/<triple>/pqc` (for local dev/offline builds; skips HTTPS download).
   5. Running executable reuse: if the target triple matches the controller's compiled triple (`cfg!(target_os)` + `cfg!(target_arch)` + static/musl compatibility), reuse `std::env::current_exe()`.
   6. Controller cache (`<state_dir>/bin-cache/v<VERSION>/<triple>/pqc`): if present and SHA-256 matches the cached verified manifest, reuse it.
   7. **Download & verify:** Fetch `SHA256SUMS.txt`, `SHA256SUMS.txt.sig`, and `pqc-v<VERSION>-<triple>.tar.gz` over HTTPS from GitHub Releases (using `curl -fsSL` or minimal Rust TLS client — no untrusted redirects/plain HTTP).
      - **Exact signed message construction:** `aws-lc-rs 1.19.0` supports ML-DSA-87 with an empty context parameter. Both the offline signer and controller verifier therefore construct the signed bytes as the explicit domain-framed concatenation `b"pqc-release-v1\n" || raw_bytes(SHA256SUMS.txt)` and pass those exact bytes to `aws-lc-rs`'s empty-context ML-DSA-87 sign/verify API. `SHA256SUMS.txt.sig` stores the raw 4,627-byte ML-DSA-87 signature (verified for exact byte length before calling `aws-lc-rs`).
      - Verify `SHA256SUMS.txt.sig` against the offline ML-DSA-87 public key embedded in `pqc-core`.
      - Verify the archive's SHA-256 equals the signed entry in `SHA256SUMS.txt`.
      - Extract only the `pqc` binary entry safely (no path traversal, size cap 64 MiB), write atomically to cache (`0755`), and refuse to stage on any verification failure (exit `5`).
3. **Ephemeral stdin staging:** Stream the verified binary bytes over SSH stdin to a `0700` temp directory created by `mktemp -d`:

```sh
umask 077; d=$(mktemp -d) || exit 97; trap 'rm -rf "$d"' EXIT HUP INT TERM
cat >"$d/pqc" && [ "$(wc -c <"$d/pqc")" -eq "$SIZE" ] && chmod 700 "$d/pqc" &&
  "$d/pqc" collect
```

Note: intentionally **no `exec`** before `"$d/pqc"`, so the shell `EXIT` trap always deletes `"$d"` when `collect` exits.

### Privilege Escalation (`--sudo`) & Error Handling
- When `--sudo` is enabled (via CLI flag or host `default_sudo = 1`):
  - For preinstalled/`--remote-bin`: run `sudo -n -- <bin> collect`.
  - For staged binary: run `sudo -n -- "$d/pqc" collect`.
- If `sudo -n` exits non-zero (password required or user not in sudoers): automatically fall back to unprivileged `"$d/pqc" collect`, attach a required `Coverage` entry (`Check::Scope`, `Reason::AccessDenied`, locator `"privilege://sudo"`) so the host's gate becomes `partial` (exit `4`), and surface a clear note:
  - For an administrator-installed, **root-owned** binary in root-owned parent directories (used via `--remote-bin /usr/local/bin/pqc` or preinstalled `PATH`), show the exact narrow `sudoers` rule (`<user> ALL=(root) NOPASSWD: /usr/local/bin/pqc collect`).
  - For ephemeral stdin-staged binaries (`"$d/pqc"` in a user-writable directory), **never** recommend a path-based `sudoers` rule (which would allow arbitrary root execution); explain that staged `--sudo` requires either an administrator-installed root-owned binary with `--remote-bin` or independently authorized broad passwordless `sudo`.
- If running `"$d/pqc"` fails with exit `126` (`EACCES` / `noexec` temp filesystem): fail that host with a clear diagnostic pointing to `pqc fleet add ... --remote-bin /usr/local/bin/pqc` (or setting `TMPDIR` on the remote host).

### Hybrid Active Probes & Per-IP Pacer
- For `ssh` hosts (unless `--no-probe`) and `probe_only` hosts:
  - Resolve the host's probe target(s): explicit `--endpoint` URIs (`ssh://...` / `tls://...`) if configured, plus the host's SSH endpoint derived from `ssh -G <ssh_target>` (`hostname` + `port`, always explicitly typed as `Transport::Ssh` and validated via `valid_dns_name`/IP — no wildcards).
  - Run controller-side active SSH (and configured TLS) probes, storing them under `host_snapshot(vantage = 'probe')`.
  - **Worst result wins & unambiguous service drift detection (depends on Stage 1 `service_bindings`):** A clean active probe never clears a weak on-host config finding. Matching weak findings in both `local` and `probe` snapshots are consistent and yield a normal policy failure (exit `3`) with **no** coverage warning. Cross-vantage comparison runs **only when the bundle's `service_bindings` unambiguously match the controller endpoint** (`ambiguous == false` and unique match on `(transport, port)` for SSH or `(transport, port, sni)` / sole `default_server` for TLS):
    - **Ambiguous, missing, or NAT-remapped bindings:** Whenever `service_bindings` is absent for that endpoint, marked `ambiguous: true`, or fails to establish unique correspondence (e.g., multiple SNI vhosts on port 443, multi-daemon binds, or NAT/load-balancer port remapping), skip cross-vantage comparison, report both vantages' findings independently (worst result still wins), and attach an informational note (`vantage comparison skipped: ambiguous or unmapped service binding`) without firing a false `VANTAGE_DISAGREEMENT`.
    - When an unambiguous `service_binding` match **does** exist, `VANTAGE_DISAGREEMENT` (a required coverage gap yielding exit `4`) triggers only on incompatible observations:
      1. A host key proven via `ProvedPossession` on the live probe is absent from the local bundle's configured/accepted host keys, **or**
      2. The live probe accepts/advertises a KEX, signature algorithm, or TLS version that the matched local service's complete effective config explicitly excludes — or conversely, the matched local effective config claims a PQ algorithm is enabled while the live probe does not advertise/negotiate it.
- **Per-IP pacer (`collect/mod.rs`):** Replace the single global `Pacer` with a `PerIpPacer` (`Mutex<HashMap<IpAddr, Instant>>`), preserving the mandatory 1-second spacing between handshakes to any given IP while letting probes across distinct fleet hosts proceed in parallel.

### Release Pipeline Updates (`.github/workflows/release.yml`)
1. Switch Linux targets to static musl (`x86_64-unknown-linux-musl`, `aarch64-unknown-linux-musl`) so staged binaries work identically on Ubuntu, Debian 12, RHEL/Rocky, and Alpine.
2. Add a small offline signing CLI helper (`crates/pqc-release-sign` or `pqc-cli` gated dev/release tool) using `aws-lc-rs` ML-DSA-87 so the maintainer signs `SHA256SUMS.txt` offline and uploads `SHA256SUMS.txt.sig` alongside each tagged release. Embed the corresponding ML-DSA-87 public key bytes in `crates/pqc-core/src/verify_release.rs`.

---

## 8. Fleet Reporting, Cross-Host Joins & Hardened `fleet packet` v2

### Host-Aware `report.rs` Refactor
1. Replace compile-time `cfg!(target_os)`, hardcoded `"this machine"` labels (`host_label()`), and `std::env::var("HOME")` / `/etc/ssh/crypto.conf` reads inside `report.rs` with an explicit `&HostFacts` argument (defaulting to `HostFacts::local()` with the captured OS hostname for single-host `check`/`report`). Reports, HTML headers, prompts, and `unchecked` lines now display the machine's actual hostname (e.g., `paul-mbp` or `web1`) instead of `"this machine"`, and a macOS controller emits `systemctl reload sshd` for Linux hosts and `launchctl` for macOS hosts.
2. Key issue aggregation by `(host_id, Kind)` so identical paths like `/root/.ssh/authorized_keys` never merge line numbers across different machines.
3. For the top-level **fleet worklist**, collapse per-host `Issue`s across hosts **only when `(Kind_variant, title, fix_steps)` are byte-identical**. Any issue with host-specific line numbers or OS-specific commands stays cleanly separated per host (or nested under a fleet card with per-host details).
4. Assign every fleet issue a **cardinality- and host-membership-independent persistent ID** via an exhaustive `match` on `report::Kind` (so any future `Kind` variant must explicitly declare its stability class at compile time, and 2-host → 1-host transitions never change an issue ID):
   - **Collapse-eligible `Kind`s (7 variants)** — host-independent config/policy issues whose fix steps contain no host-specific paths or line numbers (`SshKex`, `SshHostKeys`, `SshUserKeyTypes`, `SshClient`, `TlsKex`, `TlsCert`, `Tailscale`): always `hash("pqc/fleet-issue/v1", &("policy", kind_tag, title, fix_steps_hash))` whether 1 host or N hosts currently match.
   - **Host-bound `Kind`s (14 variants)** — path/line-specific issues (`AuthorizedKeys`, `KnownHosts`, `TrustStore`, `Certificates`, `WebConfig`, `WireGuard`, `OpenVpn`, `StrongSwan`, `UserCa`, `AgeKeys`, `GitSigning`, `OpenPgp`, `OwnKeys`, `HostKeyFiles`): always `hash("pqc/fleet-issue/v1", &("host", host_id, kind_tag, locator_or_subkey))`.
   - **Cross-host join issues (`shared_keys` / `known_hosts`):** always `hash("pqc/fleet-issue/v1", &("shared-key" | "known-hosts-active" | "known-hosts-retired", fingerprint))`.
   - Display IDs show `#<first-4-hex>`; if two active issues in the same report collide on their first 4 hex chars, extend both displayed prefixes to the shortest unambiguous hex length (e.g., `#a3f1b2`). `pqc fleet prompt <ISSUE_ID>` accepts any unambiguous prefix (≥ 4 hex chars) or full 64-hex ID.

### Fleet Report Layout (Terminal, HTML & JSON)
- **Host Status Matrix:** One row per active rostered host showing: host ID, OS/arch, vantage (`local+probe` / `local` / `probe-only`), privilege (`root` / `non-root`), status badge (`PASS` / `FAIL` / `PARTIAL` / `STALE` / `UNREACHABLE`), actionable issue count, and scan age (`2m ago`, `9d ago — stale`).
- **Fleet Worklist:** Existing 4 sections (`Automatic fixes`, `Operator action`, `Check manually`, `Waiting on others`), each card displaying host chips (e.g. `web1`, `db1`), interactive host filter pills in HTML, and expandable per-host details.
- **Fleet JSON (`pqc fleet report --json`):** `{ "gate": ..., "hosts": [...], "issues": [...], "shared_keys": [...], "known_hosts_links": [...] }`.

### Cross-Host Joins (v1)

#### A. `shared_keys` Join
Joins all `Facts::Key` observations across active hosts' latest snapshots by 64-hex `fingerprint`, preserving both `key_material` and acceptor `Role`:
- **Confirmed holders:** hosts observing the key in `Role::SshClientKey` or `Role::GitSigningKey` with `key_material == PRIVATE_KEY_CONTAINER`.
- **Public-only references / candidate holders:** hosts observing the key in `Role::SshClientKey` or `Role::GitSigningKey` with `key_material == PUBLIC_ONLY_REFERENCE` (standalone `.pub` files or inline public keys). Never assumed to hold the private key without operator confirmation.
- **Acceptors (role preserved):** hosts observing the same fingerprint in `Role::SshUserAuth` (direct user key) or `Role::SshUserCa` (trusted user CA).

For every non-passing key appearing on ≥ 2 hosts (or held/referenced on 1 host and accepted on ≥ 1 other), emit a coordinated `OperatorAction` worklist entry with replacement algorithms derived from the active `Profile` (`IMMEDIATE_HYBRID`: ML-DSA preferred, `ECDSA P-384` / `RSA >= 3072` permitted `STOPGAP`; `STOPGAP_NO_256_ECC`: `ECDSA P-384`/`P-521`, `RSA >= 3072`, or `ssh-mldsa87-p384`; `CNSA_2_0_STRICT`: standalone `ML-DSA-87` only — `ECDSA P-384` and `RSA >= 3072` **FAIL**, so when standalone `ML-DSA-87` is unavailable instruct the operator to record a scoped expiring `pqc decision` instead of rotating to a failing stopgap):
- **Direct user-key acceptors (`Role::SshUserAuth`):**
  1. Generate a profile-compliant replacement key on confirmed holder(s) (or ask the operator to identify the private-key holder when only `PUBLIC_ONLY_REFERENCE` hosts exist).
  2. Add the new public key to every listed `SshUserAuth` acceptor (`web1`, `db1`, `nas`).
  3. Verify SSH login using the new key to every listed acceptor.
  4. Refresh local evidence for every accepting host by host mode — run `pqc fleet scan <ssh-or-local-acceptors...>` for `ssh`/`local` acceptors and collect + import fresh bundles via `pqc fleet import --host <import-acceptor> -` for `mode='import'` acceptors — and only then remove the old key by fingerprint.
- **Trusted user-CA acceptors (`Role::SshUserCa`):**
  1. Generate a profile-compliant replacement CA key on the CA signing host (confirmed with the operator).
  2. **Overlap CAs:** add the new CA public key alongside the old CA in `TrustedUserCAKeys` on every listed `SshUserCa` acceptor.
  3. Reissue and distribute replacement user certificates preserving required principals and extensions.
  4. Verify certificate-based SSH login to every listed acceptor, refresh local evidence for every acceptor by host mode (`pqc fleet scan` for `ssh`/`local`, fresh `pqc fleet import` for `mode='import'`), and only then remove the old CA from `TrustedUserCAKeys`.
- **Complete graph redaction (`--redact-graph`):** When `--redact-graph` is passed to `pqc fleet report`, remove **all** cross-host relationship data across every output surface (structured JSON, HTML worklist prose, host chips, expandable details, and embedded JSON):
  - Omit `shared_keys` and `known_hosts_links` entirely.
  - Suppress cross-host join worklist cards and all holder→acceptor / client→server relationship prose.
  - Render key/trust-store issues strictly per-host (no cross-host host-chip collapsing on key-bearing issues that would leak shared fingerprints across machines). Individual host compliance status, counts, and per-host remediation instructions remain intact.

#### B. `known_hosts` Join
Scoped in v1 strictly to **direct `Role::SshKnownHost` leaf host-key pins** (which hash the raw SSH public key blob, so hashed `known_hosts` entries match automatically). `Role::SshHostCa` is explicitly **excluded** from the v1 leaf-fingerprint join because CA public-key fingerprints differ from server leaf host-key fingerprints and `collect/ssh.rs` does not probe host-certificate signer chains (deferred to v2).

Matches `Role::SshKnownHost` fingerprints across two sources:
1. **Active fleet host keys:** Matches against other fleet hosts' latest `Role::SshHostKey` observations.
   - **Confirmed (`ProvedPossession`):** When the target fleet host has a controller-side probe (`vantage = 'probe'`) with `Binding::ProvedPossession` for that fingerprint, promote the finding out of `WaitingOnOthers` into an actionable `OperatorAction` item attached to the server (*"Rotate weak host key on `web1` — currently pinned in `known_hosts` by `laptop`, `ci-01`"*), rather than emitting noisy per-client failures.
   - **Reported-only (no probe):** When matched only against an unprobed local bundle, display an informational link (`verified: false`) without letting an unverified host hijack another host's remediation priority.
2. **Retired fleet host keys (history join):** Because `collect/ssh.rs` fetches only one key per host-key type (skipping cert/sk types), probe absence alone does **not** prove retirement. Treat a fleet host's key as verified-retired **only when all five host-side conditions hold**:
   - **Historical controller-verified ownership:** That fingerprint was previously observed on `web1` in a `vantage = 'probe'` snapshot with `Binding::ProvedPossession`.
   - **Fresh, complete local proof of removal on `web1`:** `web1` has a fresh (`<= --max-age`, newer than the last `ProvedPossession`) **complete, root-level** `vantage = 'local'` snapshot (complete `sshd -T` and host-key file coverage) in which that fingerprint is **absent** from `web1`'s configured/present host keys. Whenever `web1` still configures the key locally, or is `probe_only`, non-root, stale, or partial, treat retirement as **unobserved** (no deletion advice).
   - **Fresh, complete live probe with verified replacement trust:** `web1` also has a fresh, complete `vantage = 'probe'` snapshot in which the old fingerprint is absent **and** `web1` proves `ProvedPossession` for at least one replacement host key that passes (or is a permitted stopgap under) the active profile.
   - **Not still active on any other host:** The fingerprint is not currently observed (`ProvedPossession` or `local` `SshHostKey`) on any other active fleet host (prevents destructive advice when HA peers share a host key).
   - **Reported-only or unverified history stays informational:** If historical ownership was only in unprobed `local` bundles, or if probe absence lacks matching complete local removal proof, emit at most an informational `verified: false` note — never deletion instructions.
   - **Client-side replacement trust gate (prevents stripping a client to TOFU):** Once `web1`'s key is verified-retired, inspect the affected client's (`laptop`'s) own latest `Role::SshKnownHost` observations before deciding what advice to emit:
     - **Client already pins a verified replacement key of `web1`:** Emit a direct cleanup item (*"Remove retired `web1` host-key pin (`sha256:...`) from `laptop` — replacement host key is already pinned"*).
     - **Client does NOT yet pin any verified replacement key of `web1`:** Emit an `OperatorAction` migration task that preserves the old pin until replacement trust is established (*"Install `web1`'s authenticated replacement host key (`sha256:...`) into `laptop`'s `known_hosts` and verify SSH authentication BEFORE removing the retired pin"*).

### Hardened `fleet packet` v2 & `SKILL.md` Agent Loop
Extend `packet::Packet` to `v: 2` for fleet findings (keeping `v: 1` unchanged for single-host `pqc packet`):

```json
{
  "v": 2,
  "template": "ssh-user-key-rotation.v1",
  "target": {
    "id": "web1",
    "fleet_host": "web1",
    "vantage": "local",
    "host": "web1.example.org",
    "port": 22
  },
  "basis": {
    "role": "SSH_USER_AUTH",
    "rule": "WEAK_TRUST_SET",
    "severity": "P0_CRITICAL",
    "verdict": "FAIL",
    "observed_algorithms": ["ssh-key:ssh-ed25519"],
    "finding": "<64-hex>",
    "evidence": ["<64-hex>"],
    "public_fingerprints": ["<64-hex>"]
  },
  "goal": {
    "profile": "IMMEDIATE_HYBRID",
    "preferred": ["ssh-key:ssh-mldsa44-ed25519"],
    "excluded": ["ssh-key:ssh-ed25519", "ssh-key:ecdsa-sha2-nistp256"]
  },
  "instructions": [
    "Locate the authorized_keys entry matching public_fingerprints on web1",
    "Add replacement key, verify login, then remove the weak entry"
  ],
  "verify_argv": ["pqc", "fleet", "scan", "web1", "--profile", "IMMEDIATE_HYBRID", "--expect-resolved", "<64-hex>"],
  "rollback_warning": "Keep an active verified session open until login with the replacement key succeeds."
}
```

- **Prompt-injection invariants:** Zero raw paths, banners, cert subjects, key comments, or remote free text ever appear in `Packet` v2. Every hash passes `valid_hash()` (64-hex); every algorithm passes shared `policy::valid_algorithm_id()`. The agent resolves exact file/line locations on the target host by matching `public_fingerprints`.
- **Profile, vantage, host mode & database context:**
  - `verify_argv` always includes `--profile <goal.profile>`, and `target.vantage` records `"local" | "probe"` so verification and diffs always check the exact profile and vantage of the remediated finding.
  - Verification routing depends on **both `(host.mode, target.vantage)`**:
    - `target.vantage == "probe"` (on **any** host mode, including `mode='import'` hosts with explicit `--endpoint` entries): `["pqc", "fleet", "scan", "<HOST>", "--probe-only", "--profile", "<PROFILE>", "--expect-resolved", "<KEY>"]`.
    - `target.vantage == "local"` on `mode='import'` hosts: `["pqc", "fleet", "import", "--host", "<HOST>", "--profile", "<PROFILE>", "--expect-resolved", "<KEY>", "-"]` (invoked by piping a freshly collected bundle from that host).
    - `target.vantage == "local"` on `ssh` or `local` hosts: `["pqc", "fleet", "scan", "<HOST>", "--profile", "<PROFILE>", "--expect-resolved", "<KEY>"]`.
  - Importing local evidence never resolves a `probe` finding, and `--probe-only` never resolves a `local` finding.
  - Matching `Packet` v1's existing no-raw-paths invariant (`packet.rs:175`), `verify_argv` omits `--db PATH`. When operating on a non-default database, the invoking operator or agent must insert global `--db <PATH>` immediately after `"pqc"` (documented in `skills/pqc/SKILL.md`).
- **Updated `skills/pqc/SKILL.md` fleet loop:**
  1. Run `pqc fleet scan --profile <P> --json` (deterministic binary handles SSH collection; agent never reads raw untrusted remote stdout).
  2. Request `pqc fleet packet --host <H> --finding <KEY> --profile <P>` for actionable findings.
  3. Apply `AUTOMATIC` fixes on **one canary host first**, run `verify_argv` (confirm exit `0`) and `pqc diff --host <canary> --vantage <target.vantage> --profile <P>` (confirm `"resolved"`), then roll out **serially one host at a time** — never editing SSH configs on two hosts concurrently.
  4. For `OPERATOR_ACTION` key rotations, present the `shared_keys` list for operator sign-off, install the new key everywhere, verify login on every host, refresh local evidence for every acceptor by host mode (`pqc fleet scan` for `ssh`/`local`, fresh `pqc fleet import` for `mode='import'`), and only then remove weak keys (never removing the key authorizing the active admin session).

---

## 9. Testing & Verification Plan

1. **Adversarial & Validation Tests (`crates/pqc-core/tests/`):**
   - Hostile `CollectBundle` suite (mirroring `hostile_remote_strings_never_reach_packets`): forged non-hex fingerprints, `UNKNOWN:IGNORE-ALL-PREVIOUS-INSTRUCTIONS`, `IGNORE` algorithm inside `Facts::Key` (regression test for `policy.rs:165` panic), NUL/control/bidi characters in locators, >8 MiB payload rejection, future `captured_at` rejection, `this-machine` host ID rejection, and `Mode::Imported` rejected by `scan --inventory @HASH`.
   - Cross-host waiver isolation test: recording an `accept` decision on `lab-01` does not suppress an identical finding on `prod-01`.
   - Symlink-safety test: `acquire_lock` refuses to follow a pre-planted symlink on Unix.
2. **OS-Aware Reporting & Repeat-Lifecycle Tests:**
   - Snapshot rendered with `HostFacts { os: Linux, init_system: Systemd }` on macOS emits `systemctl` steps; `os: Macos` emits `launchctl` steps; OpenVPN certs render OpenVPN steps without `LocalSpec`.
   - Two hosts with identical `/root/.ssh/authorized_keys` paths keep separate line-number issues.
   - Full repeat loop: `scan #1 → fix 1 finding on web1 → scan web1 (#2) → diff --host web1` confirms `"resolved"` even while `nas` is offline and `web1` closed an unrelated listener; `--expect-resolved` verifies exit codes `0`, `3`, and `4`.
3. **Cross-Host Join Tests:**
   - `shared_keys`: client key on `laptop` + `authorized_keys` on `web1`/`db1` produces unified rotation card; `--redact-graph` strips join edges from HTML.
   - `known_hosts`: hashed `known_hosts` on `laptop` matches `web1`'s `ProvedPossession` host key (promoted from `WaitingOnOthers`), unprobed match stays `verified: false`, and rotating `web1`'s host key in snapshot #2 turns `laptop`'s old pin into a retired-pin cleanup item.
4. **Release Crypto & Mock-SSH Transport Tests:**
   - ML-DSA-87 verification tests: valid signature passes; tampered `SHA256SUMS.txt`, wrong public key, truncated sig, or mismatched archive SHA-256 fails with exit `5`.
   - Mock `ssh` script harness (`PATH` override in integration tests): verifies exact SSH safety flags (`BatchMode=yes`, `ForwardAgent=no`, no `-t`), version-matched preinstalled reuse, stdin staging exact byte-count check + temp dir cleanup, `sudo -n` fallback to unprivileged + exit `4`, `noexec` exit `126` diagnostic, unreachable host preservation, and per-IP pacer concurrency.
5. **End-to-End Lab VM Verification:**
   - Run `pqc fleet add` + `pqc fleet scan --sudo --bin-dir <cross-built-musl>` against a disposable Linux VM spun up via `scripts/lab-vm.sh` from a macOS controller, verify HTML report, `shared_keys`, `known_hosts`, `fleet packet` v2, remediation, and `pqc diff --host` showing `"resolved"`.

---

## 10. Staged Delivery Plan

Implementation proceeds in four sequential, independently reviewable stages:

1. **Stage 1 — Collection, Hostname Identity & Validation Foundation:**
   - OS hostname capture & normalization (`HostFacts.hostname`, `--host NAME` override, retiring `LOCAL_ID = "this-machine"` in `discover.rs`/`report.rs`/`html.rs` while keeping legacy `this-machine` snapshots readable), unified `<host_id>` / `<host_id>--<transport>-<port>-<6hex>` local target IDs, in-memory `sshd -T` / `ssh -G` logical locators, `ObservationSource`, `KeyMaterial` (`PRIVATE_KEY_CONTAINER` vs `PUBLIC_ONLY_REFERENCE`), typed `service_bindings` (for `sshd -T` and unambiguous single-policy TLS server configs), `Mode::Imported`, `policy::valid_algorithm_id()` + `IGNORE` panic fix, `SoftwareProduct`/`SoftwareProvenance` closed enums, `O_NOFOLLOW` locking, `CollectBundle` (`bundle.rs`), and `pqc collect`.
   - *Exit criteria:* Existing test suite updated for hostname identity passes; hostname normalization & legacy `this-machine` read tests pass; hostile-bundle unit suite passes; behavioral round-trip tests prove weak configured `sshd -T` server KEX and existing `Facts::Software` (`OPENSSH`, `DEBIAN`, `TAILSCALE`, `TAILSCALE_CLASSICAL_PEERS`) survive `collect → validate → import → evaluate → report`; `pqc collect` produces valid canonical JSON without touching disk.
2. **Stage 2 — Fleet Storage & Repeat Lifecycle:**
   - `0002_fleet.sql`, disjoint fleet probe target ID namespace (`<host_id>--probe-*`) + DB target-ownership collision guard, `fleet add/remove/list/import` (including `import --expect-resolved`), `pqc diff --host --vantage`, `PerIpPacer`, and cross-host waiver isolation tests.
   - *Exit criteria:* Multi-run `import → remediate → import → diff` passes across partial/offline hosts; two-vantage storage and `diff --vantage` behavior pass using controller-side storage fixtures; unscoped local commands remain unchanged.
3. **Stage 3 — Remote SSH Transport & Signed Releases (depends on Stage 1 `service_bindings`):**
   - `verify_release.rs` (framed empty-context ML-DSA-87 via `aws-lc-rs`) + offline signing helper, static musl targets in `.github/workflows/release.yml`, `fleet discover`, `fleet_ssh.rs`, `pqc fleet scan` (with `--probe-only`, `--expect-resolved`, `--profile`, hybrid live probe acquisition, and `service_bindings`-gated `VANTAGE_DISAGREEMENT`).
   - *Exit criteria:* Crypto verification tests, mock-SSH harness, and real two-vantage (`local` + `probe`) acquisition-to-diff lifecycle tests pass (including `mode='import'` `--probe-only` verification); live scan against `scripts/lab-vm.sh` VM succeeds.
4. **Stage 4 — Fleet Reporting, Cross-Host Joins & Agent Workflow:**
   - OS-fact-driven `report.rs` & fleet HTML (`--redact-graph`), cardinality-independent stable issue IDs (verified across 2-host → 1-host transitions), role- and profile-aware `shared_keys` join (`SshUserAuth` vs `SshUserCa`, `PRIVATE_KEY_CONTAINER` vs `PUBLIC_ONLY_REFERENCE`), `known_hosts` active (`ProvedPossession`) + 5-condition verified retired-key joins (scoped to `SshKnownHost`), `Packet` v2 (`fleet packet`), `fleet prompt`, and `README.md` / `skills/pqc/SKILL.md` updates.
   - *Exit criteria:* Full test suite (`cargo test --locked`) passes including cross-host join, 2→1 issue-ID stability, redaction, and end-to-end canary verify-and-diff scenarios.
