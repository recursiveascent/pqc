# pqc

Deterministic, local-first post-quantum posture audit. See `SPECIFICATION.md` and `ARCHITECTURE.md`.

```
cargo build --release
target/release/pqc scan --inventory inventory.json            # local files only
target/release/pqc scan --inventory inventory.json --active   # plus TLS handshakes and SSH KEXINIT
```

Output is one JSON response on stdout (`{v, op, exit, data, error, meta}`); diagnostics go to stderr.
Exit codes: 0 pass, 2 invalid request, 3 policy failure, 4 required coverage incomplete,
5 runtime/storage error, 6 lock busy (retryable).

## Inventory

Nothing outside the inventory is read or contacted. Paths must be absolute; hosts must be
exact DNS names or IPs; connections go only to resolved addresses that appear in `allowed_ips`.

```json
{
  "v": 1,
  "targets": [
    {
      "id": "laptop",
      "owner": "ops",
      "modes": ["local"],
      "local": {
        "roots": ["/home/me/.ssh", "/etc/ssh"],
        "trust_stores": ["/etc/ssl/certs/ca-certificates.crt"],
        "sshd_t": "/var/tmp/sshd-T.txt"
      }
    },
    {
      "id": "edge-01",
      "owner": "ops",
      "modes": ["active"],
      "endpoint": {"transport": "tls", "host": "edge-01.example.org", "port": 443,
                   "allowed_ips": ["203.0.113.5"], "sni": "edge-01.example.org"}
    }
  ]
}
```

- `roots`: walked for `authorized_keys`, `known_hosts`, `*.pub`, OpenSSH private keys (outer public key only, never decrypted), and PEM/DER certificates.
- `trust_stores`: every certificate inside is a trust anchor; one weak anchor makes the whole store `P0_CRITICAL`.
- `sshd_t`: output of `sshd -T` (effective server config). Supplies `KexAlgorithms`, `PubkeyAcceptedAlgorithms`, and `HostKey` bindings; host key `.pub` files must lie under a root.

## Other commands

```
pqc evaluate --snapshot N --profile CNSA_2_0_STRICT
pqc show history | inventory | snapshot N | assessment N PROFILE [--as-of T]
pqc diff --from N --to M --profile IMMEDIATE_HYBRID
pqc decision --input decision.json
pqc packet --snapshot N --profile IMMEDIATE_HYBRID --target ID --finding KEY
```

`decision.json`: `{id, snapshot_id, profile, target, finding_key, expected_revision, action, actor,
effective_at, expires_at, isolation_note, rationale}`. `accept` and `mitigate` require
`expires_at` and a non-empty `isolation_note`.

Policy rules, identifier aliases, and source citations live in `policy/v1/bundle.json`;
remediation templates in `policy/v1/templates.json`. Both are embedded at build time.
