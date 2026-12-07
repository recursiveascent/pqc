# pqc

`pqc` is a local, read-only tool that checks machines and network endpoints for post-quantum cryptography readiness. It compares SSH, TLS, X.509, `age`, VPN, and web server settings against the December 2026 NSA advisory (PP-26-4956) and CNSA 2.0. It saves each scan as an immutable SQLite snapshot. You can track fixes over time, compare runs, and send safe fix instructions to a person or a coding agent.

`pqc` does not change configuration files, rotate keys, log in to hosts, or sweep networks. It reads only local files you allow and contacts only hosts you name.

See a [sanitized sample HTML report](https://recursiveascent.github.io/pqc/sample-report.html) ([source](docs/sample-report.html)) or download the latest release from [GitHub Releases](https://github.com/recursiveascent/pqc/releases/tag/v0.2.1).

## Quick start

### Run or install with Nix

```sh
# Run without installing
nix run github:recursiveascent/pqc

# Install into your profile
nix profile install github:recursiveascent/pqc
```

### Download a pre-built binary

Grab the latest archive from the [`v0.2.1` release](https://github.com/recursiveascent/pqc/releases/tag/v0.2.1) (verified against [`SHA256SUMS.txt`](https://github.com/recursiveascent/pqc/releases/download/v0.2.1/SHA256SUMS.txt)):

| Platform | Archive |
|---|---|
| macOS (Apple Silicon) | [`pqc-v0.2.1-aarch64-apple-darwin.tar.gz`](https://github.com/recursiveascent/pqc/releases/download/v0.2.1/pqc-v0.2.1-aarch64-apple-darwin.tar.gz) |
| macOS (Intel) | [`pqc-v0.2.1-x86_64-apple-darwin.tar.gz`](https://github.com/recursiveascent/pqc/releases/download/v0.2.1/pqc-v0.2.1-x86_64-apple-darwin.tar.gz) |
| Linux (`x86_64`) | [`pqc-v0.2.1-x86_64-unknown-linux-gnu.tar.gz`](https://github.com/recursiveascent/pqc/releases/download/v0.2.1/pqc-v0.2.1-x86_64-unknown-linux-gnu.tar.gz) |
| Linux (`aarch64`) | [`pqc-v0.2.1-aarch64-unknown-linux-gnu.tar.gz`](https://github.com/recursiveascent/pqc/releases/download/v0.2.1/pqc-v0.2.1-aarch64-unknown-linux-gnu.tar.gz) |

For example, on macOS (Apple Silicon):

```sh
curl -fsSLO https://github.com/recursiveascent/pqc/releases/download/v0.2.1/pqc-v0.2.1-aarch64-apple-darwin.tar.gz
tar -xzf pqc-v0.2.1-aarch64-apple-darwin.tar.gz
install -m 755 pqc-v0.2.1-aarch64-apple-darwin/pqc /usr/local/bin/pqc
```

### Build from source

With Nix:

```sh
nix build        # build ./result/bin/pqc
nix flake check  # run tests and clippy
nix develop      # open a development shell
```

Without Nix, use a Rust toolchain that supports Rust 2024 (Rust 1.85 or newer):

```sh
cargo build --release --locked
```

Or install the `pqc` binary into your Cargo bin directory:

```sh
cargo install --path crates/pqc-cli --locked
```

### Run your first check

```sh
# Check this machine (your account, local files, and local SSH/TLS listeners)
pqc

# Include all local accounts and the effective sshd configuration
sudo pqc

# Check this machine plus hosts you own or may assess
pqc example.org bastion.example.org:2222

# Save a standalone HTML report
pqc --html report.html

# Print canonical JSON instead of terminal text
pqc --json
```

On a terminal, `pqc` prints a plain-language report and a ready-to-copy prompt for coding agents. When you pipe `stdout` or pass `--json`, `pqc` prints one canonical JSON object on `stdout`. It sends progress and errors to `stderr`.

## What `pqc` checks

`pqc` separates **collection** from **evaluation**. Collectors gather facts and record explicit coverage gaps in a snapshot. A pure Rust evaluator then scores that snapshot against a policy profile offline.

### Local inspection

When you run `pqc` on a machine, it reads:

- **OpenSSH server and client state:** `~/.ssh`, `/etc/ssh`, `authorized_keys`, `known_hosts`, host keys, trusted user CAs, `sshd -T` output (when run with root privileges), and `ssh -G` output.
- **X.509 certificates and trust stores:** local certificates and the system CA bundle (`/etc/ssl/cert.pem`, `/etc/ssl/certs/ca-certificates.crt`, `/etc/pki/tls/certs/ca-bundle.crt`, or `/etc/ssl/ca-bundle.pem`).
- **File encryption & signing keys:** `age`/`sops` identities under `~/.config/sops/age`, `~/.config/age`, `~/Library/Application Support/sops/age`, and `SOPS_AGE_KEY_FILE`; OpenPGP/GnuPG/Sequoia keys (`~/.gnupg`, `pgp.cert.d`, RFC 9980); and Git SSH signing keys (`~/.gitconfig`, `~/.config/git/config`).
- **VPN configuration:** WireGuard `.conf`, OpenVPN `.conf`/`.ovpn`, strongSwan `swanctl.conf`/`ipsec.conf` (RFC 9370), and running Tailscale status, version (1.106.3+ ML-KEM-768 Noise IKhfs), and live per-peer protocol fallback (1.106.4+).
- **Web server, proxy & datastore TLS configuration:** nginx, Caddy, HAProxy, Apache, Envoy, PostgreSQL (`ssl_groups`/`ssl_ecdh_curve`), and Redis (`tls-groups`/`tls-protocols`) config files and their includes.
- **Local network listeners:** non-loopback TCP listeners on this machine that speak SSH or TLS (via `ss` or `netstat`).

`pqc` never asks for passphrases, never decrypts private keys, and never writes private key material to logs or the database.

### Active network probes

When you name a host on the command line or enable `--active` with an inventory, `pqc` probes only that host and port:

- **SSH:** Reads the server `KEXINIT` advertisement. Then it runs one key exchange per advertised host-key type to verify the host signature, and disconnects before `NEWKEYS`. It sends no login credentials.
- **TLS:** Runs one preferred handshake as a positive control. Then it probes singleton TLS 1.3 groups, legacy protocol versions (TLS 1.0, 1.1, and 1.2), and singleton signature schemes. Each probe opens a fresh connection with no session resumption, no early data, no client certificates, and no application data.

Active probes use fixed safety limits: a 5-second connect timeout, a 10-second handshake timeout, and a 1-second delay between remote handshakes. An OS file lock (`acquire.lock`) prevents two live probes from running at the same time in the same state directory.

## Policy profiles and core rules

You can evaluate one snapshot under all three built-in profiles without scanning again:

| Profile | Key exchange (Priority 1) | Authentication, keys, and certs (Priority 2) |
|---|---|---|
| `IMMEDIATE_HYBRID` *(default)* | Hybrid ML-KEM required (`X25519MLKEM768`, `SecP384r1MLKEM1024`, SSH `mlkem768x25519-sha256`). TLS `P-384` fallback alongside ML-KEM passes as `STOPGAP`. `sntrup761x25519` passes as transitional only when ML-KEM is not available. | ML-DSA preferred (`ML-DSA-44/65/87`, RFC 10073 composite ML-DSA, `ssh-mldsa44-ed25519`, `ssh-mldsa87-p384`). `ECDSA P-384`/`P-521` and `RSA >= 3072` pass as `STOPGAP`. `RSA-2048` fails as `LEGACY_EXCEPTION` without an active waiver. |
| `CNSA_2_0_STRICT` | Standalone `ML-KEM-1024` only. Hybrids are `TRANSITIONAL` and fail the gate without a waiver. | `ML-DSA-87` only. |
| `STOPGAP_NO_256_ECC` | Blocks all 256-bit ECC (including `X25519MLKEM768`), DSA, and finite-field DH. `SecP384r1MLKEM1024` passes; `P-384` and `P-521` pass as `STOPGAP`. | `ECDSA P-384`/`P-521` and `RSA >= 3072` pass as `STOPGAP`. |

Five rules govern how `pqc` scores findings:

1. **256-bit ECC is `P0_CRITICAL`.** `P-256`, `X25519`, `Ed25519`, `DSA`, and legacy finite-field DH fail as `P0_CRITICAL` in both key exchange and authentication. Under `IMMEDIATE_HYBRID` and `STOPGAP_NO_256_ECC`, rotating `Ed25519` or `P-256` keys to `ECDSA P-384` or `RSA >= 3072` clears the `P0_CRITICAL` failure while ML-DSA support rolls out.
2. **Weakest anchor (`WEAK_TRUST_SET`).** Adding a strong key to `authorized_keys` or a trust store does not close the risk if a weak key stays in the same set. The trust set remains `P0_CRITICAL` until you remove every weak member.
3. **No silent 256-bit fallback (`PQ_SILENT_FALLBACK`).** Negotiating hybrid ML-KEM is not enough if the server still accepts 256-bit ECC key exchange (`X25519`, `P-256`, `curve25519-sha256`) or TLS 1.2 and older. Under `IMMEDIATE_HYBRID`, keeping `P-384` as a classical TLS 1.3 fallback alongside ML-KEM is permitted as `STOPGAP`.
4. **Waiting on others.** Findings in `known_hosts` and OS root trust stores appear in reports, but they do not fail the exit code unless you pass `--strict`. Do not delete OS root CAs or wipe `known_hosts` to force a `--strict` pass.
5. **Unobserved is not resolved.** `pqc diff` marks a finding `resolved` only when the newer snapshot has full coverage of that context. Missing files, unreachable hosts, or skipped checks yield `unobserved`.

## CLI reference

Put global flags **before** the subcommand:

```sh
pqc [--db PATH] [--format json] COMMAND [ARGS...]
```

When you omit the subcommand, `pqc` runs `check`.

| Command | Purpose |
|---|---|
| `pqc [check] [HOST[:PORT] ...] [--profile P] [--json] [--html FILE] [--strict]` | Audit this machine and any named hosts (`host`, `host:port`, `[v6]:port`, `https://...`, `ssh://user@host`). Defaults to SSH port 22 and TLS port 443 when no port is given. |
| `pqc report [--snapshot N] [--profile P] [--strict] [--as-of UNIX_SEC] [--output FILE]` | Render a standalone HTML report from a saved snapshot (latest by default). Prints HTML to `stdout`, or writes to `FILE` and prints JSON metadata. |
| `pqc prompt [ISSUE_NUM ...] [--auto] [--snapshot N] [--profile P]` | Print a remediation prompt for all actionable issues in a snapshot (segmented into automatic fixes and operator actions), only safe automatic fixes (`--auto`), or specific numbered issues. |
| `pqc scan --inventory FILE\|@HASH [--target ID] [--active] [--profile P] [--request-id ID] [--strict]` | Run a scoped scan from an inventory file or a stored inventory digest (`@HASH`). Pass `--active` to probe network endpoints. |
| `pqc evaluate --snapshot N --profile P [--strict]` | Re-evaluate an existing snapshot under another profile offline. |
| `pqc show (inventory \| history \| snapshot N \| assessment N PROFILE) [--as-of UNIX_SEC] [--strict]` | Inspect stored targets, snapshot history, raw evidence, or a profile assessment and gate at a given Unix timestamp. |
| `pqc diff --from N --to M --profile P` | Compare two snapshots under the embedded policy bundle. |
| `pqc decision --input FILE` | Record an audited operator decision (`accept`, `mitigate`, `planned`, `applied`, or `revoke`). |
| `pqc packet --snapshot N --profile P --target ID --finding HASH` | Emit a deterministic, prompt-injection-safe remediation packet for one finding. |
| `pqc skill` | Print the embedded agent skill document (`skills/pqc/SKILL.md`). |
| `pqc version` (`-V`, `--version`) | Print the installed `pqc` version. |

All subcommands except `check`, `report` (without `--output`), `prompt`, `skill`, and `version` always print JSON on `stdout` and do not take `--json`.

### State database

By default, `pqc` stores its SQLite database in a user-private directory:

- **macOS:** `~/Library/Application Support/pqc/pqc.db`
- **Linux:** `${XDG_STATE_HOME:-~/.local/state}/pqc/pqc.db`
- **Windows:** `%LOCALAPPDATA%\pqc\pqc.db`

When you run `sudo pqc`, the default path points to root's state directory. Pass `--db PATH` before the subcommand to share one database across runs.

### Exit codes

| Exit | Meaning |
|---:|---|
| `0` | Command succeeded. For checks and evaluations, the policy gate passed. |
| `2` | Invalid request, unknown flag, scope denied, missing record, conflict, or stale decision revision. |
| `3` | Complete scan or evaluation with unaccepted blocking findings. |
| `4` | Required coverage is incomplete (`partial`). Known findings still appear in the output. |
| `5` | Storage or integrity error. |
| `6` | Database or `acquire.lock` is busy. Wait and retry. |

## Scoped inventories, diffs, and decisions

### Run a repeatable inventory scan

Inventory files declare exact targets, absolute paths, and allowed IP addresses. `pqc` rejects wildcards, CIDR ranges, and relative paths.

```json
{
  "v": 1,
  "targets": [
    {
      "id": "app-01",
      "owner": "ops",
      "modes": ["local"],
      "local": {
        "roots": ["/home/ops/.ssh", "/etc/ssh"],
        "trust_stores": ["/etc/ssl/certs/ca-certificates.crt"],
        "authorized_keys": ["/home/ops/.ssh/authorized_keys"]
      }
    },
    {
      "id": "edge-01",
      "owner": "ops",
      "modes": ["active"],
      "endpoint": {
        "transport": "tls",
        "host": "edge-01.example.org",
        "port": 443,
        "allowed_ips": ["203.0.113.5"],
        "sni": "edge-01.example.org"
      }
    }
  ]
}
```

Run the scan and compare it with a later snapshot after applying fixes:

```sh
pqc scan --inventory fleet.json --active --request-id baseline-2026-12-02
pqc diff --from 1 --to 2 --profile IMMEDIATE_HYBRID
```

Repeating the same `--request-id` with identical inputs returns the saved result without probing again. Passing `--inventory @<SHA256>` re-runs a previously stored inventory from the database.

### Record an expiring risk decision

When you cannot upgrade a system right away, record a scoped decision with an expiration time and compensating controls (NSA Action 6):

```json
{
  "id": "dec-2026-001",
  "snapshot_id": 1,
  "profile": "IMMEDIATE_HYBRID",
  "target": "this-machine",
  "finding_key": "<64-hex-finding-key>",
  "expected_revision": 0,
  "action": "accept",
  "actor": "alice@example.org",
  "effective_at": 1796250000,
  "expires_at": 1804026000,
  "isolation_note": "Host restricted to management VPN with hardware MFA; upgrade tracked in SEC-412.",
  "rationale": "90-day exception while legacy OpenSSH clients upgrade."
}
```

```sh
pqc decision --input decision.json
```

`pqc` only appends decisions and checks concurrency with `expected_revision`. `accept` and `mitigate` require both `expires_at` (strictly after `effective_at`) and a non-empty `isolation_note`. Once `as_of >= expires_at`, the finding reopens.

## Working with coding agents

External coding agents can use `pqc` to run repeatable fix-and-verify loops:

- **Versioned JSON envelope:** Every JSON response has the form `{"v":1,"op":"...","exit":...,"data":...,"error":...,"meta":{...}}` with canonically sorted keys.
- **Remediation prompts:** `pqc check` includes an `agent_prompt` field (and prints it on a terminal) when actionable issues exist. Use `pqc prompt` or `pqc prompt 1 2` to generate prompts from any saved snapshot.
- **Prompt-injection-safe packets:** `pqc packet` renders a closed JSON schema from trusted templates (`policy/v1/templates.json`). Remote SSH banners, certificate subject/SAN strings, key comments, and free-form notes never enter the packet. Each packet includes exact `public_fingerprints` and a `verify_argv` command to re-check the fix.
- **Embedded agent skill:** Run `pqc skill` to output [skills/pqc/SKILL.md](skills/pqc/SKILL.md) for your agent's instructions.

## Project layout and testing

| Path | Role |
|---|---|
| `crates/pqc-core/` | Library crate: discovery, scope validation, local/SSH/TLS/web collectors, pure policy evaluator, SQLite store, HTML renderer, and packet generator. |
| `crates/pqc-cli/` | The `pqc` command-line binary. |
| `policy/v1/` | Embedded policy rules (`bundle.json`) and remediation templates (`templates.json`). |
| `skills/pqc/SKILL.md` | Agent usage guide embedded into the binary for `pqc skill`. |
| `docs/sample-report.html` | Sanitized sample standalone HTML report generated by `pqc --html`. |
| `scripts/lab-vm.sh` | Helper script to spin up a disposable `exe.dev` Linux VM preloaded with realistic weak SSH, TLS, `age`, and WireGuard configs for testing. |

Run the test suite:

```sh
nix flake check      # with Nix; also runs clippy
cargo test --locked  # without Nix
```

## Out of scope

`pqc` does not:

- Edit server configs, rotate keys, or run commands over SSH.
- Sweep IP ranges, follow redirects, or probe names learned from certificates.
- Embed an LLM or send telemetry to any remote service.
- Collect public GitHub keys or DNS records in this build (`--public` returns an error).

## License

MIT — see [LICENSE](LICENSE).
