# pqc

Post-quantum readiness check for the machines you run. See `SPECIFICATION.md` and `ARCHITECTURE.md`.

```
cargo build --release
pqc                       # check this machine
sudo pqc                  # ...including every account and sshd's effective config
pqc example.com           # also check hosts you own (SSH on 22 and TLS on 443 are detected)
pqc example.com:8443 10.0.0.5:2222
```

`pqc` finds what to look at by itself: your SSH keys, `authorized_keys` (wherever sshd's
`AuthorizedKeysFile` points, symlinks included), `known_hosts`, SSH host keys, sshd's effective
configuration (via `sshd -T` when run as root, including `TrustedUserCAKeys`), your SSH client's
key exchange order (`ssh -G`), age/sops identities, WireGuard configs and Tailscale, nginx, Caddy,
HAProxy and Apache TLS settings, the system trust store, and every TCP listener on this machine
that answers SSH or TLS. Hosts you name are probed with protocol handshakes only: for SSH, a key
exchange per host-key type up to the server's signed reply (host keys are verified, never
authenticated to); for TLS, about 30 handshakes, including raw ClientHellos for groups and
versions the built-in TLS library cannot speak. Running as root examines every account in the
OS account database.

On a terminal it prints what to fix first, with exact steps, and what changed since the last
check. Piped (or with `--json`) it prints one JSON response for scripts and agents. Results
are stored under `~/Library/Application Support/pqc` (macOS) or `~/.local/state/pqc`.

Exit codes: 0 pass, 2 invalid request, 3 something needs fixing, 4 some required checks could
not run, 5 runtime/storage error, 6 another run holds the network lock (retry). Items waiting on
others (servers pinned in `known_hosts`, trust-store roots) are reported but do not affect the
exit code; `--strict` makes them count.

Profiles (`--profile`): `IMMEDIATE_HYBRID` (default), `CNSA_2_0_STRICT`, `STOPGAP_NO_256_ECC`.

## Advanced: explicit inventories

For fixed scopes (CI, fleets), `pqc scan --inventory FILE` takes a declared inventory instead
of discovering one.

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
- `sshd_t`: output of `sshd -T` (effective server config). Supplies `KexAlgorithms`, `PubkeyAcceptedAlgorithms`, `TrustedUserCAKeys`, and `HostKey` bindings; host key `.pub` files must lie under a root. An `AuthorizedKeysCommand` is reported as unchecked.
- `ssh_g`: output of `ssh -G <host>` (effective client config); the order of `KexAlgorithms` decides what the client negotiates.
- `wireguard`: wg-quick config files; each `[Peer]` without a `PresharedKey` is X25519-only.
- `tailscale`: `true` if Tailscale runs here.
- `web`: `[{"server": "nginx" | "caddy" | "haproxy" | "apache", "config": "/etc/nginx/nginx.conf"}]`; includes are followed.
- A local target with none of these is reported as unchecked rather than passing.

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
