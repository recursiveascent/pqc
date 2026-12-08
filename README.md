# pqc

`pqc` is a read-only tool that checks one machine, a fleet of machines, and network endpoints for post-quantum cryptography readiness. It compares SSH, TLS, X.509, `age`, VPN, and web server settings against the December 2026 NSA advisory (PP-26-4956) and CNSA 2.0. It saves each scan as an immutable SQLite snapshot. You can track fixes over time, compare runs, and send safe fix instructions to a person or a coding agent.

`pqc` never modifies host configurations, keys, trust stores, or running services on any host, and never sweeps networks. `pqc HOST` sends only credential-free SSH and TLS probes. `pqc` logs in over SSH **only** when you run `pqc fleet scan`, and **only** to hosts you added to the fleet. See [what `pqc` runs on your hosts](#what-pqc-runs-on-your-hosts).

See a [sanitized sample HTML report](https://recursiveascent.github.io/pqc/sample-report.html) ([source](docs/sample-report.html)) or download the latest release from [GitHub Releases](https://github.com/recursiveascent/pqc/releases/tag/v0.3.0).

## Quick start

### Run or install with Nix

```sh
# Run without installing
nix run github:recursiveascent/pqc

# Install into your profile
nix profile install github:recursiveascent/pqc
```

### Download a pre-built binary

Download the archive for your platform and check it against the release's signed [`SHA256SUMS.txt`](https://github.com/recursiveascent/pqc/releases/download/v0.3.0/SHA256SUMS.txt) ([`SHA256SUMS.txt.sig`](https://github.com/recursiveascent/pqc/releases/download/v0.3.0/SHA256SUMS.txt.sig)):

| Platform | Archive |
|---|---|
| macOS (Apple Silicon) | [`pqc-v0.3.0-aarch64-apple-darwin.tar.gz`](https://github.com/recursiveascent/pqc/releases/download/v0.3.0/pqc-v0.3.0-aarch64-apple-darwin.tar.gz) |
| macOS (Intel) | [`pqc-v0.3.0-x86_64-apple-darwin.tar.gz`](https://github.com/recursiveascent/pqc/releases/download/v0.3.0/pqc-v0.3.0-x86_64-apple-darwin.tar.gz) |
| Linux (`x86_64`) | [`pqc-v0.3.0-x86_64-unknown-linux-musl.tar.gz`](https://github.com/recursiveascent/pqc/releases/download/v0.3.0/pqc-v0.3.0-x86_64-unknown-linux-musl.tar.gz) |
| Linux (`aarch64`) | [`pqc-v0.3.0-aarch64-unknown-linux-musl.tar.gz`](https://github.com/recursiveascent/pqc/releases/download/v0.3.0/pqc-v0.3.0-aarch64-unknown-linux-musl.tar.gz) |

Linux archives are static musl binaries, which run on any distribution, and releases starting at `v0.3.0` include an offline ML-DSA-87 signature of the checksums (`SHA256SUMS.txt.sig`). To check the signature from a source checkout you trust:

```sh
cargo run --release --locked --bin pqc-release-sign -- verify --input SHA256SUMS.txt --sig SHA256SUMS.txt.sig
```

For example, on macOS (Apple Silicon):

```sh
curl -fsSLO https://github.com/recursiveascent/pqc/releases/download/v0.3.0/pqc-v0.3.0-aarch64-apple-darwin.tar.gz
tar -xzf pqc-v0.3.0-aarch64-apple-darwin.tar.gz
install -m 755 pqc-v0.3.0-aarch64-apple-darwin/pqc /usr/local/bin/pqc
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

`pqc` calls the machine by its short hostname in reports, prompts, and target IDs. Pass `--host NAME` to use another name.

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

Active probes use fixed safety limits: a 5-second connect timeout, a 10-second handshake timeout, and a 1-second delay between handshakes to the same address. An OS file lock (`acquire.lock`) prevents two live probes from running at the same time in the same state directory.

## Checking a fleet

`pqc fleet` checks several macOS and Linux machines from one workstation (the controller) and reports on them together.

```sh
# List hosts you could add, from ~/.ssh/config and Tailscale. Contacts none of them.
pqc fleet discover

# Add each host that you own or may assess
pqc fleet add web1                                  # ssh web1
pqc fleet add db1 ops@db1.example.org --sudo        # collect as root with `sudo -n`
pqc fleet add --local                               # this machine
pqc fleet add lb --probe-only --endpoint tls://lb.example.org
pqc fleet add airgap --import                       # never logged in to

# Scan them all, and save a report
pqc fleet scan --html fleet.html

# See the results again, or get instructions for fixing them
pqc fleet report
pqc fleet prompt
```

`pqc` uses your system `ssh`, so `~/.ssh/config`, agents, hardware keys, and jump hosts work. It cannot answer prompts: the login must work without a password, and the host's key must already be in `known_hosts`.

If a host has no `pqc` of the controller's version, `pqc fleet scan` sends one along and removes it afterward. It uses the first of these that fits the host: a binary in `--bin-dir DIR` (`DIR/pqc-<triple>` or `DIR/<triple>/pqc`), the running `pqc` itself, or a release download. It runs a download only if the ML-DSA-87 signature and the SHA-256 checksum verify. A `pqc` built without a release public key cannot verify downloads, so it refuses them with exit code `5`. Use `--bin-dir`, or install `pqc` on the host, instead. `--no-stage` never sends a binary, and `--remote-bin PATH` runs one that is already there.

`pqc` examines each host from up to two **vantages**: `local` (what the host says about itself) and `probe` (what its endpoints answer from here). A clean probe never hides a weak setting on the host. If the two contradict each other, the host is `PARTIAL`.

### Hosts you cannot reach over SSH

Run `pqc collect` on the host. It prints a bundle, saves nothing, and needs no configuration. Carry the bundle to the controller any way you like:

```sh
pqc collect > airgap.json                           # on the host
pqc fleet import --host airgap airgap.json          # on the controller
```

`pqc` treats every bundle as hostile input. It validates the bundle strictly, and computes every ID and verdict itself.

### Keys that hosts share

A fleet report also shows what no single host can:

- **Shared keys:** a weak key that one host holds and others accept, with the order in which to replace it everywhere.
- **Known hosts:** weak host keys that other fleet hosts still pin, and how to remove the pins of retired ones safely.

This maps who can log in where. Before you share a report, use `pqc fleet report --redact-graph --html FILE` to leave it out.

### Confirm a fix

Scan the host again and compare:

```sh
pqc fleet scan web1 --profile IMMEDIATE_HYBRID --expect-resolved <FINDING_HASH>
pqc diff --host web1 --profile IMMEDIATE_HYBRID
```

`--expect-resolved` exits `0` only if newer evidence shows that the finding is gone (or accepted). It exits `3` if the finding is still there, and `4` if the evidence is too old or does not cover it. For an imported host, use `pqc fleet import --host NAME --expect-resolved HASH` with a fresh bundle.

### What `pqc` runs on your hosts

`pqc` **never modifies host configurations, keys, trust stores, or running services** on any host. It logs in over SSH **only** when you run `pqc fleet scan`, **only** to hosts you explicitly added to the fleet, and executes **only** a fixed, closed set of commands:

1. **Read-only platform and version check:** `uname -sm; command -v pqc || true`, and `<bin> --version`.
2. **Optional ephemeral binary staging,** only when no matching installed binary exists and `--no-stage` is unset: creates a `0700` temp directory with `mktemp -d`, streams the binary with `cat`, verifies the exact byte count (`wc -c`), marks it `chmod 700`, and removes the directory with a shell `EXIT`/`HUP`/`INT`/`TERM` trap. Removal is best-effort: `SIGKILL` or power loss may leave a temp directory in `$TMPDIR`. No persistent files or remote database are ever written.
3. **Stateless read-only collection:** `<bin> collect`, prefixed by `sudo -n` only when you request `--sudo`. If `sudo -n` fails, `pqc` collects without root and marks the host `PARTIAL`.

Plain `pqc [check] HOST` keeps its meaning: credential-free SSH and TLS protocol probes only, never an SSH login.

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
| `pqc [check] [HOST[:PORT] ...] [--profile P] [--json] [--html FILE] [--strict] [--host NAME]` | Audit this machine and any named hosts (`host`, `host:port`, `[v6]:port`, `https://...`, `ssh://user@host`). Defaults to SSH port 22 and TLS port 443 when no port is given. `--host` names this machine, instead of its hostname. |
| `pqc report [--snapshot N] [--profile P] [--strict] [--as-of UNIX_SEC] [--output FILE]` | Render a standalone HTML report from a saved snapshot (latest by default). Prints HTML to `stdout`, or writes to `FILE` and prints JSON metadata. |
| `pqc prompt [ISSUE_NUM ...] [--auto] [--snapshot N] [--profile P]` | Print a remediation prompt for all actionable issues in a snapshot (segmented into automatic fixes and operator actions), only safe automatic fixes (`--auto`), or specific numbered issues. |
| `pqc scan --inventory FILE\|@HASH [--target ID] [--active] [--profile P] [--request-id ID] [--strict]` | Run a scoped scan from an inventory file or a stored inventory digest (`@HASH`). Pass `--active` to probe network endpoints. |
| `pqc evaluate --snapshot N --profile P [--strict]` | Re-evaluate an existing snapshot under another profile offline. |
| `pqc show (inventory \| history \| snapshot N \| assessment N PROFILE) [--as-of UNIX_SEC] [--strict]` | Inspect stored targets, snapshot history, raw evidence, or a profile assessment and gate at a given Unix timestamp. |
| `pqc diff --from N --to M --profile P` | Compare two snapshots under the embedded policy bundle. |
| `pqc diff --host NAME [--vantage all\|local\|probe] [--from N --to M] [--profile P]` | Compare a fleet host's latest snapshot from each vantage with the one before it, or two of its snapshots from one vantage. |
| `pqc decision --input FILE` | Record an audited operator decision (`accept`, `mitigate`, `planned`, `applied`, or `revoke`). |
| `pqc packet --snapshot N --profile P --target ID --finding HASH` | Emit a deterministic, prompt-injection-safe remediation packet for one finding. |
| `pqc collect [--host NAME]` | Examine this machine and print a bundle for `pqc fleet import`. Saves nothing. Exits `0` even if there are problems. |
| `pqc skill` | Print the embedded agent skill document (`skills/pqc/SKILL.md`). |
| `pqc version` (`-V`, `--version`) | Print the installed `pqc` version. |
| `pqc fleet ...` | Check several machines. See [fleet commands](#fleet-commands). |

All subcommands except `check`, `report` (without `--output`), `prompt`, `fleet`, `skill`, and `version` always print JSON on `stdout` and do not take `--json`.

### Fleet commands

| Command | Purpose |
|---|---|
| `pqc fleet discover [--json]` | List hosts you could add, from `~/.ssh/config` and Tailscale. Contacts none of them. |
| `pqc fleet add NAME [SSH_TARGET] [--sudo] [--remote-bin PATH] [--endpoint URI ...]` | Add a host that `pqc` may log in to. `SSH_TARGET` defaults to `NAME`. |
| `pqc fleet add NAME --probe-only --endpoint URI ...` | Add a host that `pqc` may only probe. |
| `pqc fleet add NAME --import [--endpoint URI ...]` | Add a host whose bundles you import. `pqc fleet import` also adds it. |
| `pqc fleet add [NAME] --local [--endpoint URI ...]` | Add this machine. `NAME` defaults to its hostname. |
| `pqc fleet remove NAME` | Remove a host. Its snapshots and decisions stay. |
| `pqc fleet list [--all] [--json]` | List hosts, and when each was last examined. |
| `pqc fleet scan [NAME ...] [--sudo] [--remote-bin PATH] [--bin-dir DIR] [--no-stage] [--no-probe] [--probe-only] [--local] [--jobs N] [--profile P] [--strict] [--max-age DUR] [--expect-resolved HASH] [--html FILE] [--json]` | Examine the named hosts, or all of them. `--probe-only` only probes, and `--no-probe` only logs in. `--html` reports on the named hosts, or all of them. |
| `pqc fleet import --host NAME [FILE\|-] [--profile P] [--strict] [--expect-resolved HASH]` | Save a bundle from `pqc collect` as a snapshot of the host. Importing it again changes nothing. |
| `pqc fleet report [--profile P] [--max-age DUR] [--strict] [--redact-graph] [--html FILE] [--json]` | Report on every host's latest results. Contacts none of them. |
| `pqc fleet packet --host NAME --finding HASH [--profile P]` | Emit a prompt-injection-safe remediation packet for one finding on one host. |
| `pqc fleet prompt [ISSUE_ID ...] [--host NAME] [--auto] [--profile P]` | Print a remediation prompt for all actionable issues, or for issues by ID. Any unambiguous prefix of at least 4 digits will do. Omit the `#`, which starts a comment in a shell. |

- **Names** have 1–32 lowercase letters, digits, and single hyphens.
- **Endpoints** are `ssh://HOST[:PORT]` or `tls://HOST[:PORT][?sni=NAME]`.
- **`--max-age`** is how old results may be, such as `12h` or `7d` (the default).
- **Output:** `discover`, `list`, `scan`, and `report` print text on a terminal, and JSON otherwise or with `--json`. `prompt` prints text. The rest print JSON and do not take `--json`.

### State database

By default, `pqc` stores its SQLite database in a user-private directory:

- **macOS:** `~/Library/Application Support/pqc/pqc.db`
- **Linux:** `${XDG_STATE_HOME:-~/.local/state}/pqc/pqc.db`
- **Windows:** `%LOCALAPPDATA%\pqc\pqc.db`

Snapshots identify this machine by its short hostname. Those from `v0.2.1` and earlier call it `this-machine`. You can still read them, but they are not compared with newer ones, and decisions recorded for `this-machine` do not apply to the new name.

`pqc` creates the database and any HTML reports for your account alone (mode `0600`), and refuses to write either through a symbolic link.

When you run `sudo pqc`, the default path points to root's state directory. Pass `--db PATH` before the subcommand to share one database across runs.

### Exit codes

| Exit | Meaning |
|---:|---|
| `0` | Command succeeded. For checks and evaluations, the policy gate passed. |
| `2` | Invalid request, unknown flag, scope denied, missing record, conflict, or stale decision revision. |
| `3` | Complete scan or evaluation with unaccepted blocking findings. |
| `4` | Required coverage is incomplete (`partial`). Known findings still appear in the output. |
| `5` | Storage or integrity error, or a release download that could not be verified. |
| `6` | Database or `acquire.lock` is busy. Wait and retry. |

For `pqc fleet scan` and `pqc fleet report`, `0` and `3` mean that every host was examined completely and recently enough. A host that is unreachable, stale, never scanned, only partly examined, or at odds with its own configuration makes the exit code `4`, as does one that is only probed under `--strict`. `scan` judges only the hosts and vantages that it covers. `report` judges them all.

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
  "target": "web1",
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
- **Prompt-injection-safe packets:** `pqc packet` renders a closed JSON schema from trusted templates (`policy/v1/templates.json`). Remote SSH banners, certificate subject/SAN strings, key comments, and free-form notes never enter the packet. Each packet includes exact `public_fingerprints` and a `verify_argv` command to re-check the fix. `pqc fleet packet` does the same for a fleet host.
- **Embedded agent skill:** Run `pqc skill` to output [skills/pqc/SKILL.md](skills/pqc/SKILL.md) for your agent's instructions.

## Project layout and testing

| Path | Role |
|---|---|
| `crates/pqc-core/` | Library crate: discovery, scope validation, local/SSH/TLS/web collectors, pure policy evaluator, SQLite store, HTML renderer, and packet generator. |
| `crates/pqc-cli/` | The `pqc` command-line binary, and `pqc-release-sign` for maintainers. |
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

- Modify host configurations, keys, trust stores, or running services on any host.
- Log in to hosts, except over SSH when you run `pqc fleet scan`, and then only to hosts you added to the fleet and only to run the [commands listed above](#what-pqc-runs-on-your-hosts). `pqc HOST` never logs in.
- Run a daemon or scheduler, or leave anything installed on your hosts.
- Ask for `sudo` passwords, or collect from Windows hosts (you can probe them).
- Sweep IP ranges, follow redirects, or probe names learned from certificates.
- Embed an LLM or send telemetry to any remote service.
- Collect public GitHub keys or DNS records in this build (`--public` returns an error).

## License

MIT — see [LICENSE](LICENSE).
