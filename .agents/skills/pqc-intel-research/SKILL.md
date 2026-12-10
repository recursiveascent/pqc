---
name: pqc-intel-research
description: >-
  Research the latest post-quantum cryptography (PQC) news, cryptographer
  blogging/guidance, upstream software releases, and browser/agency deadlines,
  evaluate deltas against pqc's current policy and collectors, and prepare
  sourced updates or kata issues. Use when the user asks to check latest PQC
  guidance, review what cryptographers are saying, update pqc's priors, or run
  a periodic PQC intelligence sweep.
---

# PQC Intelligence & Guidance Research

Run a structured, primary-sourced sweep of PQC developments and translate only
verified deltas into concrete updates for `pqc`.

## 1. Establish Current Priors First

Before searching, check what `pqc` currently encodes so you report **deltas**,
not rediscovered baseline facts:

- `policy/v1/bundle.json` — algorithm verdicts, profile rules, deadlines
- `policy/v1/templates.json` — remediation templates and commands
- `crates/pqc-core/src/report.rs` — plain-language guidance and caveats
- `crates/pqc-core/src/collect/` — detected tools, version thresholds, OIDs
- `README.md` — public summary of suspected weaknesses and migrations
- `docs/pqc-priors.md` (if present) — versioned priors ledger and last-checked dates

Determine the target date window (default: since the last check date, or last 7 days).

## 2. Fan Out 3 Parallel Research Subagents

Launch three parallel subagents with `invoke_subagent` using **`TypeName: "self"`**
(do **not** use `TypeName: "research"` — `research` runs in a network-less
sandbox and cannot reach the web or RSS feeds). Instruct each subagent not to
edit files and to return exact URLs, publication dates, version numbers, config
directives, and concrete `pqc` implications.

### Track A — Cryptographers & Security Researchers
Monitor posts, RSS feeds (e.g., `curl -fsSL https://words.filippo.io/rss/`),
and public technical writeups from:
- Filippo Valsorda / Geomys (`words.filippo.io`)
- Christopher Soghoian (`https://soghoian.net/blog/`, Atom feed `https://soghoian.net/blog/atom.xml`)
- Matthew Green, Thomas Ptacek, Bas Westerbaan & Cloudflare Research,
  Sophie Schmieg, Deirdre Connolly, DJB / Tanja Lange, Soatok, Adam Langley,
  Damien Miller (OpenSSH)

Look specifically for:
1. Updated cryptanalysis or consensus shifts on 256-bit ECC (P-256, Curve25519/X25519/Ed25519), RSA-2048/3072, P-384, ML-KEM, ML-DSA, or SLH-DSA.
2. Practical migration priorities (KEX vs. auth/signatures, hybrid vs. standalone, stopgaps).
3. Footguns and overreactions cryptographers warn operators **not** to make.

### Track B — Upstream Tooling & Ecosystem Releases
Check changelogs and release notes (using `search_web` + direct changelog fetches
like `https://tailscale.com/changelog`) for exact versions, directives, and caveats:
- **SSH:** OpenSSH (`mlkem768x25519-sha256`, `ssh-mldsa44-ed25519`, `ssh-mldsa87-p384`, macOS `/etc/ssh/crypto.conf`)
- **TLS & Web/Proxies/Datastores:** OpenSSL, BoringSSL, Go `crypto/tls`, `rustls`/`aws-lc-rs`, nginx, Caddy, HAProxy, Apache, Envoy, PostgreSQL, Redis
- **VPNs:** Tailscale (version thresholds + live peer `Protocol` field), WireGuard / Rosenpass, OpenVPN, strongSwan (RFC 9370)
- **Keys & Encryption:** `age` / `rage` / `sops` (`age1pq1`, `age1tagpq1`), OpenPGP / GnuPG / Sequoia (RFC 9980)
- **Platforms & Git Hosts:** GitHub, GitLab, Bitbucket, Codeberg PQ SSH key support; macOS/Linux distro crypto-policy updates

### Track C — Standards, Agencies & Browser/PKI Root Programs
Search official publications and announcements from:
- **Agencies:** NSA (PP-26-4956 / CNSA 2.0 follow-ups), NIST CSRC (FIPS 203/204/205, SP 800-227, HQC/FN-DSA/composites), CISA, NCSC (UK), BSI (DE), ANSSI (FR)
- **Standards:** IETF WGs (`TLS`, `LAMPS`, `SSHM`, `OpenPGP`, `IPSECME`) — new RFCs or finalized codepoints/OIDs
- **Browsers & CAs:** Chrome, Edge, Mozilla, Apple root programs, CA/B Forum, Let's Encrypt (MTCs, P-256 distrust dates, composite ML-DSA)

## 3. Classify Deltas Against Priors

Require **primary sources** (advisories, RFCs, release notes, named cryptographer
posts). Ignore uncorroborated social rumors. Classify every finding strictly as:

- **`NO_CHANGE`** — confirms current priors (suppress noise; brief 1-line note only if requested).
- **`PRIOR_SHIFT`** — changes a deadline, algorithm verdict, version threshold, or caveat currently encoded in `pqc`.
- **`NEW_SURFACE`** — new tool, OID, directive, or PQ capability worth a new collector, parser rule, or alias.
- **`URGENT_ADVISORY`** — cryptanalytic break, emergency browser/CA distrust change, or critical exploit shift.

## 4. Produce the Brief & Handoff Safely

1. Present a concise, dated brief grouped by classification (`URGENT_ADVISORY`, `PRIOR_SHIFT`, `NEW_SURFACE`, then `NO_CHANGE` summary), citing primary URLs, dates, and exact affected files in `pqc`.
2. When tracking follow-up work, check `kata list` first to avoid duplicates, then file scoped `kata` issues naming the primary sources, exact files affected, and acceptance criteria.
3. **Never silently mutate `policy/v1/bundle.json`** during a research sweep — policy changes alter `Policy.hash` and require explicit user approval plus verification (`nix flake check path:.` or `cargo test --locked`).
