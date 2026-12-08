# Changelog

## [0.3.0] - 2026-12-08

### Added
- **Multi-host fleet auditing (`pqc fleet`):**
  - `pqc collect [--host NAME]` runs stateless, read-only local inspection (zero disk writes, no SQLite DB) and emits a narrow canonical JSON `CollectBundle` v1.
  - `pqc fleet discover` reads literal `Host` aliases from `~/.ssh/config` and peers from `tailscale status --json` completely offline.
  - `pqc fleet add`, `remove`, `list`, `import`, `scan`, `report`, `packet`, and `prompt` manage explicitly authorized hosts (`ssh`, `local`, `import`, `probe_only`) with append-only per-host snapshots (`0002_fleet.sql`) and incremental single-host rescans.
  - `pqc fleet scan` runs `pqc collect` over hardened system `ssh` (`BatchMode=yes`, `ForwardAgent=no`, `ClearAllForwardings=yes`, `-T`), reusing a matching preinstalled binary or auto-staging a verified static binary over stdin into an ephemeral `0700` temp directory, plus parallel controller-side active SSH/TLS probes (`PerIpPacer`) and `service_bindings`-gated `VANTAGE_DISAGREEMENT` drift detection.
  - `pqc fleet report` renders a collated terminal, JSON, and standalone HTML worklist (host status matrix, host filter pills, cardinality-independent persistent issue IDs, and complete `--redact-graph` redaction).
  - **Cross-host joins:** `shared_keys` maps private-key holders (`PRIVATE_KEY_CONTAINER`) and public-only references to `SshUserAuth` / `SshUserCa` acceptors with profile-aware rotation workflows; `known_hosts` matches direct `SshKnownHost` leaf pins against `ProvedPossession` fleet host keys and 5-condition verified retired keys with a client replacement-trust gate.
  - **Hardened `Packet` v2 & repeat verification:** `pqc fleet packet` emits prompt-injection-safe packets with `(host.mode, vantage)`-routed `verify_argv` preserving `--profile`; `pqc fleet scan/import --expect-resolved` verifies fresh remediation; `pqc diff --host NAME [--vantage all|local|probe]` tracks per-host progress across partial fleets.
- **Offline ML-DSA-87 signed releases & Nix flake:**
  - Embedded offline ML-DSA-87 release signing public key (`crates/pqc-core/src/release-key.pub`) verifying framed `SHA256SUMS.txt.sig` signatures via `aws-lc-rs`, plus `pqc-release-sign` and static musl Linux release archives built via `flake.nix` (`nix flake check`, `nix build`, `nix run`).

### Changed
- **Captured hostnames everywhere:** Standalone `pqc [check]` and `pqc collect` now capture and normalize the machine's OS short hostname (overridable via `--host NAME`) instead of hardcoded `this-machine`, with OS-fact-driven remediation rendering (`HostFacts`) so a controller renders accurate `systemctl` vs `launchctl` steps for remote hosts. Legacy `this-machine` snapshots remain readable.
- **Security & parser hardening:** Shared `valid_algorithm_id()` validator, `IGNORE` panic fix, in-memory `sshd -T`/`ssh -G` capture under fixed logical locators, `O_NOFOLLOW` + `0600` file creation for locks, SQLite DBs, and HTML outputs, percent-escaped untrusted bundle locators, and strict `Mode::Imported` / cross-host waiver isolation.

## [0.2.1] - 2026-12-07

### Fixed
- **Scope and file-safety hardening:** Reject symlinked user directories escaping `$HOME`, open walked/OpenVPN files once with bounded descriptor-validated reads, write `ssh -G`/`sshd -T` captures to unique `0600` files, acquire `acquire.lock` before discovery, and block HTML output paths targeting the state SQLite database or its WAL/SHM/journal files.
- **Collector parsing accuracy:** Distinguish strongSwan RFC 9370 `keN_` hybrid slots from slot-0 alternatives, reject truncated/malformed OpenPGP keys and bound v6 fingerprints, stop spoofed `age1pq1` comments from upgrading classical `AGE-SECRET-KEY-1` keys, and mark only peer certificates chained to the verified TLS leaf as accepted.
- **Policy, diff, and storage integrity:** Mark unknown SSH client KEX as `Partial`, apply `KEX_P384_FALLBACK` only when the preferred TLS handshake selects a profile-passing ML-KEM group, prevent false `Resolved` diffs on unparseable `.pub` keys or partially covered merged findings, reject reused decision IDs across policy changes, and verify stored coverage and result hashes on reload.
- **Probe and report robustness:** Enforce a single monotonic handshake deadline across slow reads, cap skipped SSH `IGNORE`/`DEBUG`/`EXT_INFO` packets, eliminate panics on truncated reconnect KEXINIT and oversized SSH strings, prevent `target_id` host collisions, strip URL credentials/paths/queries from host labels, and escape control characters in reported paths.

## [0.2.0] - 2026-12-07

### Added
- **Expanded local collectors and auto-discovery:**
  - **Envoy, PostgreSQL, and Redis TLS configs:** Inspects Envoy YAML (`ecdh_curves`, TLS protocol bounds, certificate chains), PostgreSQL (`ssl_groups` on PG 18+, `ssl_ecdh_curve`, `ssl_min_protocol_version`, `ssl_cert_file`), and Redis (`tls-groups`, `tls-protocols`, `tls-cert-file`).
  - **OpenVPN and strongSwan VPN configs:** Inspects OpenVPN (`.conf`/`.ovpn` `tls-groups`, `ecdh-curve`, `tls-version-min`, `tls-crypt`/`tls-crypt-v2`, `cert`) and strongSwan (`swanctl.conf`/`ipsec.conf` RFC 9370 hybrid ML-KEM proposals and legacy IKEv1).
  - **Git SSH signing keys:** Inspects `~/.gitconfig` and `~/.config/git/config` when `gpg.format = ssh` and `user.signingkey` are configured.
  - **OpenPGP / GnuPG / Sequoia keys (RFC 9980):** Reads public-key packet headers in ASCII-armored blocks, raw OpenPGP v4/v6 keyrings, GnuPG `pubring.kbx`, and Sequoia `pgp.cert.d` stores (classifying classical RSA/ECC/EdDSA alongside RFC 9980 ML-DSA, ML-KEM, and SLH-DSA algorithms).
- **Tailscale PQC version and live peer protocol checks:**
  - Detects running Tailscale `BackendState` and `Version` via `tailscale status --json`, scoring `>= 1.106.3` as `ML-KEM-768 + X25519` (Noise IKhfs) and `< 1.106.3` as actionable `FixNow`.
  - On Tailscale `>= 1.106.4`, inspects live peer `Protocol` fields to catch active peers silently falling back to classical WireGuard (`wg-v1`) instead of `wg-v1-ts-pqh-v1`.
- **New policy rules and verified standards:**
  - Permitted **TLS `P-384` classical fallback** alongside ML-KEM (`KEX_P384_FALLBACK` -> `STOPGAP`) under `IMMEDIATE_HYBRID`, while continuing to fail standalone `P-384` and any 256-bit ECC fallback (`PQ_SILENT_FALLBACK`).
  - Recognized all 18 **RFC 10073** composite ML-DSA X.509 OIDs (`1.3.6.1.5.5.7.6.37`–`.54`), OpenSSH `ssh-mldsa87-p384`, experimental OpenSSH 10.4/10.5 `ssh-mldsa44-ed25519@openssh.com` keys (explicit `FAIL`), and `age1tagpq1` hardware PQ recipients.
- **Remediation segmentation:** Split actionable findings into **Automatic fixes** (config changes and upgrades) and **Operator action** (key, certificate, and data rotations), with `pqc prompt --auto` and separate copyable agent prompts per section.
- **HTML report footer and profile links:** Linked the `Made by pqc` footer to the GitHub repository, stamped the build-time git commit SHA (linked to the commit on GitHub), and linked the active policy profile name (`IMMEDIATE_HYBRID`, etc.) to the policy reference table.

### Changed
- **Redesigned HTML report:** Rebuilt the standalone HTML report as a simplified worklist with domain icons, collapsible issue rows, expandable/printable sections, dark/light mode toggle, copyable fenced command blocks, and a refreshed sanitized sample report (`docs/sample-report.html`).
- **Updated December 2026 PQC guidance across remediations:**
  - Chrome 164 / Edge **March 15, 2027** ECDSA P-256 CA/intermediate distrust nuance (CA keys hard-blocked; leaf keys strongly recommended to rotate) and Let's Encrypt **Feb 2027** Merkle Tree Certificates vs. private PKI ML-DSA (RFC 9881 / RFC 10073).
  - OpenSSH 10.6 `ssh-mldsa44-ed25519` instructions with current Git-host (GitHub/GitLab/Bitbucket/Codeberg) and stock-distro compatibility caveats.
  - `age` v1.4+ (`age-keygen` PQ default, `age-inspect` stanza verification, mixed-recipient and `sops` git-history warnings).
  - TLS library guidance covering OpenSSL 3.5.10+/4.x, Go 1.24+/1.26+ (`CurvePreferences` caveat), and `rustls` 0.23.48+ (`aws-lc-rs`).
  - Tailscale scope note clarifying that ML-KEM-768 covers peer-to-peer WireGuard tunnels while control plane, Tailnet Lock, and `tailscale cert` remain classical.

## [0.1.0] - 2026-12-02

### Added
- Initial release of `pqc`: read-only local and active post-quantum readiness auditor anchored to NSA advisory PP-26-4956 and CNSA 2.0.
- Local collectors for OpenSSH (`~/.ssh`, `/etc/ssh`, `sshd -T`, `ssh -G`, `authorized_keys`, `known_hosts`), X.509 certificates and OS trust stores, `age`/`sops` identities, WireGuard configs, and nginx/Caddy/HAProxy/Apache TLS configs.
- Active SSH and TLS handshake probes with fixed safety limits and OS file locking.
- Immutable SQLite snapshot storage, offline profile evaluation (`IMMEDIATE_HYBRID`, `CNSA_2_0_STRICT`, `STOPGAP_NO_256_ECC`), snapshot diffing, expiring risk decisions, standalone HTML reports, agent prompts, remediation packets, and embedded agent skill.

[0.3.0]: https://github.com/recursiveascent/pqc/compare/v0.2.1...v0.3.0
[0.2.1]: https://github.com/recursiveascent/pqc/compare/v0.2.0...v0.2.1
[0.2.0]: https://github.com/recursiveascent/pqc/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/recursiveascent/pqc/releases/tag/v0.1.0
