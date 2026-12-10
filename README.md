# pqc

pqc (post-quantum check) is a tool for system operators to **check** the current state and use of cryptography algorithms on their computers and servers which may be broken, weakened, and/or no longer recommended to keep information secure, and to **suggest** remediations, particularly for migrating to post-quantum (PQ) algorithms and the services that use them.

pqc scans a system for local service configurations and versions, cryptographic algorithms for keys, and remote services, and compares them against a database of known and suspected[^1] weak or weakened algorithms, and versions of services that use those algorithms by default or that had not yet added support for PQ algorithms.

[^1]: "suspected" is doing a lot of work! More on that later.

After performing a scan, pqc produces a report (to the terminal or as HTML) that operators can use to assess the overall state of their system or systems with respect to these potential cryptographic weaknesses, understand the particular algorithms and services at risk, and see suggested mitigations, which focus on migrating to the PQ algorithm recommended for a public-private key pair or service, or to a version of a service that supports PQ algorithms. See [here](https://recursiveascent.github.io/pqc/sample-report.html) for a sample report of a hypothetical system.

pqc is designed for the owner/operator of a single computer, but it also is designed (as of version 0.3.0) for those with multiple systems (on the order of tens of machines) under their purview. It supports scanning multiple systems (`pqc fleet`), using SSH as transport[^2], and coalescing them into a single report.

[^2]: By the way, I'm aware of the irony of using SSH in order to audit SSH, so [don't bother pointing that out](https://frinkiac.com/comic/img?b=AQIBBlMwN0UwOfwWCgABEvQBygNuQnkgdGhlIHdheSwgSSdtIGF3YXJlIG9mIHRoZSBpcm9ueSBvZiBhcHBlYXJpbmcgb24gVFYKaW4gb3JkZXIgdG8gZGVjcnkgaXQsIHNvIGRvbid0IGJvdGhlciBwb2ludGluZyB0aGF0IG91dC4A).

For air-gapped hosts or situations where operators don't want to or can't use SSH, pqc scan results can be collected locally, and then imported into a combined report on a central computer (`pqc collect` -> `pqc fleet import`).

pqc's reports are designed with the assumption that operators will be using AI agents to assist them in their efforts. Agent-ready prompts accompany specific mitigations, and the tool itself is designed to be driven by agent harnesses.

pqc has **read-only** operation. It never edits configs or keys nor restarts services nor tries to upgrade or install packages. Nor will it ask for passwords nor store or copy private keys. pqc only probes or logs in (via SSH) to hosts you explicitly tell it to.

## Why?

The NSA issued [a public advisory](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/) urging the immediate acceleration of efforts to migrate to PQ cryptography in early December, 2026. While the advisory did not say why beyond a general statement about responsible disclosure from frontier AI labs, nor did it single out particular algorithms, the broad cryptography community consensus is there is a weakness or exploitability in elliptic curve and P-256 in particular which can reduce its security down from 128 bits.

## Install & quickstart

Pre-built tarballs are available for download from [GitHub Releases](https://github.com/recursiveascent/pqc/releases/tag/v0.3.0) (latest: `v0.3.0`). Check your download against [`SHA256SUMS.txt`](https://github.com/recursiveascent/pqc/releases/download/v0.3.0/SHA256SUMS.txt) and its offline ML-DSA-87 signature [`SHA256SUMS.txt.sig`](https://github.com/recursiveascent/pqc/releases/download/v0.3.0/SHA256SUMS.txt.sig):

| Platform | Archive |
|---|---|
| macOS (Apple Silicon) | [`pqc-v0.3.0-aarch64-apple-darwin.tar.gz`](https://github.com/recursiveascent/pqc/releases/download/v0.3.0/pqc-v0.3.0-aarch64-apple-darwin.tar.gz) |
| macOS (Intel) | [`pqc-v0.3.0-x86_64-apple-darwin.tar.gz`](https://github.com/recursiveascent/pqc/releases/download/v0.3.0/pqc-v0.3.0-x86_64-apple-darwin.tar.gz) |
| Linux (`x86_64`) | [`pqc-v0.3.0-x86_64-unknown-linux-musl.tar.gz`](https://github.com/recursiveascent/pqc/releases/download/v0.3.0/pqc-v0.3.0-x86_64-unknown-linux-musl.tar.gz) |
| Linux (`aarch64`) | [`pqc-v0.3.0-aarch64-unknown-linux-musl.tar.gz`](https://github.com/recursiveascent/pqc/releases/download/v0.3.0/pqc-v0.3.0-aarch64-unknown-linux-musl.tar.gz) |

Linux builds are static musl binaries so they run on any distribution without libc dependency issues.

You can verify a release from a source checkout with:

```sh
cargo run --release --locked --bin pqc-release-sign -- verify --input SHA256SUMS.txt --sig SHA256SUMS.txt.sig
```

(`pqc fleet scan` checks this signature automatically against its embedded public key before staging any downloaded binary onto a remote host.)

### Run or install with Nix

```sh
# Run without installing
nix run github:recursiveascent/pqc

# Install into your profile
nix profile install github:recursiveascent/pqc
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

### Quickstart

```sh
pqc                       # checks the local machine and reports to the terminal
```

```sh
sudo pqc                  # checks the local machine more thoroughly
```

```sh
pqc --html report.html    # produces an HTML report
```

```sh
pqc fleet add web01       # stages check for N>=1 remote hosts
pqc fleet scan            # see also `pqc fleet discover`
```

## Supported services

pqc scans for the following services, versions, configs, key/cert files, and handshakes, as applicable for each:

### SSH & network handshakes

- OpenSSH (server & client configs, host & client keys, `authorized_keys`, `known_hosts`)
- Active SSH and TLS handshakes (local listeners + named remote endpoints)

### Keys, certificates & file encryption

- `age` / `sops`
- OpenPGP / GnuPG / Sequoia
- Git SSH signing keys
- X.509 certificates & OS trust stores

### Web servers

- Caddy
- nginx
- Apache

### VPNs

- WireGuard
- Tailscale
- OpenVPN
- strongSwan

### Proxies & databases

- HAProxy
- Envoy
- PostgreSQL
- Redis

## Suspected algorithmic weaknesses

pqc's database of cryptographic algorithmic weaknesses is a best-effort product. As of this writing on December 9, 2026, due to the fact that many details about recent changes in the assumptions of the security of popular algorithms in wide use are not yet public, the best that operators of systems can do is read public advisories and recommendations from official agencies and reputable cryptographic researchers and practitioners, and assemble a working hypothesis of what algorithms in which configurations are going to provide practical security for users, for now. **pqc and its developers provide no guarantees about the performance of algorithms flagged by the tool, nor of the mitigations suggested.** pqc is striving to provide a distillation of the best available practical advice in a convenient package; each user of pqc has to make their own informed decisions about what to do with the information provided, and take responsibility for their own actions.

With that throat-clearing out of the way, here is a list of algorithms that pqc will check for and bring to the operator's attention:

- P-256 ECC
- Curve25519 family
  - Ed25519
  - X25519
- RSA below 3072 bits

pqc will also flag:

- DSA
- legacy finite-field DH
- TLS 1.0/1.1/1.2
- silent 256-bit fallback (even when ML-KEM is offered)

Note that this list is subject to change, perhaps suddenly, contingent on emerging information about the state of the security of these and other algorithms.

## Suggested PQ migrations

pqc will recommend the following PQ algorithms in its report:

- ML-DSA
- ML-KEM

It will also recommend **hybrids** (combining classical RSA, P-384, or X25519) as intermediate measures, and **stopgaps** like ECDSA P-384/P-521 and RSA >= 3072 bits for auth & keys (and TLS P-384 fallback alongside ML-KEM) since most ecosystems don't have ML-DSA everywhere yet.

## Reference

For the full CLI reference, fleet workflow and what `pqc` runs over SSH, policy profiles, exit codes, scoped inventories, expiring risk decisions, and coding-agent integration, see [docs/reference.md](docs/reference.md).

## Copying

[MIT License](LICENSE). Copyright 2026, Paul Smith, Recursive Ascent.
