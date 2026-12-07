#!/usr/bin/env bash
set -euo pipefail

# Provision, tear down, or rebuild a repeatable exe.dev VM configured with
# realistic PQC audit findings (SSH server/client/keys/CA, age/sops, nginx &
# Apache TLS configs + live listeners, X.509 certs, WireGuard) and the pqc CLI.

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CACHE_BIN="$REPO_ROOT/target/lab-linux-x86_64/pqc"
DEFAULT_VM="pqc-lab"
REBUILD_BIN="${PQC_REBUILD_BIN:-0}"

usage() {
  cat <<'EOF'
Usage: scripts/lab-vm.sh [--build] <up|down|rebuild|ssh> [vm-name]

Commands:
  up [name]       Create VM (default: pqc-lab), provision targets, install pqc
  down [name]     Delete VM from exe.dev
  rebuild [name]  Delete VM (if it exists) and recreate from scratch
  ssh [name]      SSH into the VM

Options:
  --build         Force rebuilding the Linux pqc binary
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --build) REBUILD_BIN=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) break ;;
  esac
done

CMD="${1:-}"
VM="${2:-$DEFAULT_VM}"
HOST="${VM}.exe.xyz"
SSH_OPTS=(-o BatchMode=yes -o StrictHostKeyChecking=accept-new -o ConnectTimeout=10)

if [[ -z "$CMD" ]]; then
  usage >&2
  exit 2
fi

vm_exists() {
  ssh -o BatchMode=yes exe.dev ls 2>/dev/null | grep -Fq "${HOST}"
}

wait_for_ssh() {
  for _ in $(seq 1 30); do
    if ssh "${SSH_OPTS[@]}" "$HOST" true 2>/dev/null; then
      return 0
    fi
    sleep 2
  done
  echo "error: timed out waiting for SSH on ${HOST}" >&2
  exit 1
}

cache_is_fresh() {
  [[ "$REBUILD_BIN" == "0" && -x "$CACHE_BIN" ]] || return 1
  local newer
  newer="$(find "$REPO_ROOT/crates" "$REPO_ROOT/policy" "$REPO_ROOT/Cargo.toml" "$REPO_ROOT/Cargo.lock" \
    "$REPO_ROOT/flake.nix" "$REPO_ROOT/flake.lock" \
    -type f -newer "$CACHE_BIN" -print -quit 2>/dev/null || true)"
  [[ -z "$newer" ]]
}

build_with_nix() {
  command -v nix >/dev/null 2>&1 || return 1
  echo "==> Building static Linux pqc with Nix..."
  local out
  out="$(nix build --no-link --print-out-paths "path:${REPO_ROOT}#packages.x86_64-linux.pqc-static")" || return 1
  mkdir -p "$(dirname "$CACHE_BIN")"
  install -m 0755 "${out}/bin/pqc" "$CACHE_BIN"
}

install_pqc() {
  # Without Nix or a Linux builder, build on the VM.
  if cache_is_fresh || build_with_nix; then
    echo "==> Uploading Linux pqc binary to ${HOST}..."
    scp "${SSH_OPTS[@]}" -q "$CACHE_BIN" "${HOST}:/tmp/pqc"
    ssh "${SSH_OPTS[@]}" "$HOST" "sudo install -m 0755 /tmp/pqc /usr/local/bin/pqc && rm -f /tmp/pqc"
  else
    echo "==> Syncing repo and building pqc on ${HOST} (cached after first build)..."
    tar -C "$REPO_ROOT" \
      --exclude='./target' \
      --exclude='./.git' \
      --exclude='./.jj' \
      --exclude='./.workspaces' \
      -czf - . | ssh "${SSH_OPTS[@]}" "$HOST" 'rm -rf ~/pqc-migrator && mkdir -p ~/pqc-migrator && tar -xzf - -C ~/pqc-migrator'

    ssh "${SSH_OPTS[@]}" "$HOST" 'bash -euo pipefail' <<'EOF'
export DEBIAN_FRONTEND=noninteractive
sudo apt-get update -qq
sudo apt-get install -y -qq build-essential cmake pkg-config curl
if ! command -v cargo >/dev/null 2>&1 || [[ ! -x "$HOME/.cargo/bin/cargo" ]]; then
  curl -fsSL https://sh.rustup.rs | sh -s -- -y --profile minimal --default-toolchain stable
fi
export PATH="$HOME/.cargo/bin:$PATH"
cd ~/pqc-migrator
cargo build --release --locked
sudo install -m 0755 target/release/pqc /usr/local/bin/pqc
EOF

    mkdir -p "$(dirname "$CACHE_BIN")"
    scp "${SSH_OPTS[@]}" -q "${HOST}:/usr/local/bin/pqc" "$CACHE_BIN"
  fi

  if [[ -f "$REPO_ROOT/skills/pqc/SKILL.md" ]]; then
    ssh "${SSH_OPTS[@]}" "$HOST" 'mkdir -p ~/.agents/skills/pqc ~/.claude/skills/pqc'
    scp "${SSH_OPTS[@]}" -q "$REPO_ROOT/skills/pqc/SKILL.md" "${HOST}:~/.agents/skills/pqc/SKILL.md"
    ssh "${SSH_OPTS[@]}" "$HOST" 'cp ~/.agents/skills/pqc/SKILL.md ~/.claude/skills/pqc/SKILL.md'
  fi
}

provision_vm() {
  echo "==> Provisioning vulnerable PQC lab services & keys on ${HOST}..."
  ssh "${SSH_OPTS[@]}" "$HOST" 'bash -euo pipefail' <<'EOF'
export DEBIAN_FRONTEND=noninteractive
sudo apt-get update -qq
sudo apt-get install -y -qq apache2 age

# --- 1. SSH host keys, user CA, sshd_config, and live sshd on :22 ---
sudo rm -f /etc/ssh/ssh_host_*_key /etc/ssh/ssh_host_*_key.pub /etc/ssh/user_ca_ed25519*
sudo ssh-keygen -q -t ed25519 -N "" -f /etc/ssh/ssh_host_ed25519_key
sudo ssh-keygen -q -t ecdsa -b 256 -N "" -f /etc/ssh/ssh_host_ecdsa_key
sudo ssh-keygen -q -t rsa -b 2048 -N "" -f /etc/ssh/ssh_host_rsa_key
sudo ssh-keygen -q -t ed25519 -N "" -C "lab-user-ca" -f /etc/ssh/user_ca_ed25519

sudo tee /etc/ssh/sshd_config.d/50-pqc-lab.conf >/dev/null <<'SSHD'
HostKey /etc/ssh/ssh_host_ed25519_key
HostKey /etc/ssh/ssh_host_ecdsa_key
HostKey /etc/ssh/ssh_host_rsa_key
KexAlgorithms sntrup761x25519-sha512@openssh.com,curve25519-sha256,curve25519-sha256@libssh.org,ecdh-sha2-nistp256,ecdh-sha2-nistp384,ecdh-sha2-nistp521,diffie-hellman-group14-sha256
PubkeyAcceptedAlgorithms ssh-ed25519,ecdsa-sha2-nistp256,ecdsa-sha2-nistp384,rsa-sha2-256,rsa-sha2-512
TrustedUserCAKeys /etc/ssh/user_ca_ed25519.pub
SSHD

sudo mkdir -p /run/sshd
sudo sshd -t
sudo systemctl unmask ssh.service ssh.socket >/dev/null 2>&1 || true
sudo systemctl enable --now ssh.service

# --- 2. SSH client config (system-wide + user), client keys, authorized_keys, known_hosts ---
sudo tee /etc/ssh/ssh_config.d/50-pqc-lab.conf >/dev/null <<'SSHCFG'
Host *
    KexAlgorithms curve25519-sha256,ecdh-sha2-nistp256,sntrup761x25519-sha512@openssh.com
SSHCFG

mkdir -p ~/.ssh
chmod 700 ~/.ssh
rm -f ~/.ssh/id_* ~/.ssh/authorized_keys ~/.ssh/known_hosts ~/.ssh/config ~/.ssh/dev-client.crt
ssh-keygen -q -t ed25519 -N "" -C "exedev@pqc-lab" -f ~/.ssh/id_ed25519
ssh-keygen -q -t ecdsa -b 256 -N "" -C "exedev-p256@pqc-lab" -f ~/.ssh/id_ecdsa
ssh-keygen -q -t rsa -b 2048 -N "" -C "exedev-rsa2048@pqc-lab" -f ~/.ssh/id_rsa
ssh-keygen -q -t ecdsa -b 384 -N "" -C "exedev-p384@pqc-lab" -f ~/.ssh/id_ecdsa_p384

# Mix a strong P-384 stopgap key with weak Ed25519 + P-256 keys (tests WEAK_TRUST_SET)
cat ~/.ssh/id_ed25519.pub ~/.ssh/id_ecdsa.pub ~/.ssh/id_ecdsa_p384.pub > ~/.ssh/authorized_keys
chmod 600 ~/.ssh/authorized_keys

cat > ~/.ssh/config <<'USERCFG'
Host *
    KexAlgorithms curve25519-sha256,ecdh-sha2-nistp256,sntrup761x25519-sha512@openssh.com
USERCFG
chmod 600 ~/.ssh/config

# Seed known_hosts with realistic pinned host keys (WAITING_ON_OTHERS)
TMPKH="$(mktemp -d)"
ssh-keygen -q -t ed25519 -N "" -f "$TMPKH/kh_ed25519"
ssh-keygen -q -t ecdsa -b 256 -N "" -f "$TMPKH/kh_p256"
ssh-keygen -q -t rsa -b 2048 -N "" -f "$TMPKH/kh_rsa2048"
ssh-keygen -q -t rsa -b 3072 -N "" -f "$TMPKH/kh_rsa3072"
{
  printf 'git.example.test %s\n' "$(awk '{print $1, $2}' "$TMPKH/kh_ed25519.pub")"
  printf 'bastion.example.test %s\n' "$(awk '{print $1, $2}' "$TMPKH/kh_p256.pub")"
  printf 'legacy.example.test %s\n' "$(awk '{print $1, $2}' "$TMPKH/kh_rsa2048.pub")"
  printf 'archive.example.test %s\n' "$(awk '{print $1, $2}' "$TMPKH/kh_rsa3072.pub")"
} > ~/.ssh/known_hosts
chmod 644 ~/.ssh/known_hosts
rm -rf "$TMPKH"

# Second OS account with weak authorized_keys (caught by `sudo pqc`)
if ! id -u deploy >/dev/null 2>&1; then
  sudo useradd -m -s /bin/bash deploy
fi
sudo mkdir -p /home/deploy/.ssh
sudo chmod 700 /home/deploy/.ssh
sudo rm -f /home/deploy/.ssh/id_ed25519* /home/deploy/.ssh/authorized_keys
sudo ssh-keygen -q -t ed25519 -N "" -C "deploy@pqc-lab" -f /home/deploy/.ssh/id_ed25519
sudo cp /home/deploy/.ssh/id_ed25519.pub /home/deploy/.ssh/authorized_keys
sudo chmod 600 /home/deploy/.ssh/authorized_keys
sudo chown -R deploy:deploy /home/deploy/.ssh

# --- 3. age / sops classical X25519 identities ---
mkdir -p ~/.config/sops/age ~/.config/age
rm -f ~/.config/sops/age/keys.txt ~/.config/age/keys.txt
age-keygen -o ~/.config/sops/age/keys.txt 2>/dev/null
age-keygen -o ~/.config/age/keys.txt 2>/dev/null
chmod 600 ~/.config/sops/age/keys.txt ~/.config/age/keys.txt

# --- 4. Self-signed weak X.509 certificates (P-256 and RSA-2048) ---
sudo mkdir -p /etc/ssl/pqc-lab
sudo openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
  -keyout /etc/ssl/pqc-lab/nginx-p256.key \
  -out /etc/ssl/pqc-lab/nginx-p256.crt \
  -days 365 -subj "/CN=nginx.pqc-lab.local" 2>/dev/null
sudo openssl req -x509 -newkey rsa:2048 -nodes \
  -keyout /etc/ssl/pqc-lab/apache-rsa2048.key \
  -out /etc/ssl/pqc-lab/apache-rsa2048.crt \
  -days 365 -subj "/CN=apache.pqc-lab.local" 2>/dev/null
sudo chmod 600 /etc/ssl/pqc-lab/*.key
sudo chmod 644 /etc/ssl/pqc-lab/*.crt

# Loose X.509 cert inside ~/.ssh (caught as unbound X509_CERT)
cp /etc/ssl/pqc-lab/nginx-p256.crt ~/.ssh/dev-client.crt

# --- 5. nginx TLS listener on :443 ---
sudo rm -f /etc/nginx/sites-enabled/default /etc/nginx/sites-enabled/pqc-lab
sudo tee /etc/nginx/sites-available/pqc-lab >/dev/null <<'NGINX'
server {
    listen 443 ssl;
    listen [::]:443 ssl;
    server_name nginx.pqc-lab.local;

    ssl_certificate /etc/ssl/pqc-lab/nginx-p256.crt;
    ssl_certificate_key /etc/ssl/pqc-lab/nginx-p256.key;
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_ecdh_curve X25519:prime256v1;

    location / {
        return 200 "pqc-lab nginx\n";
    }
}
NGINX
sudo ln -s /etc/nginx/sites-available/pqc-lab /etc/nginx/sites-enabled/pqc-lab
sudo nginx -t
sudo systemctl enable --now nginx
sudo systemctl reload nginx

# --- 6. Apache httpd TLS listener on :8443 ---
sudo a2enmod ssl >/dev/null
sudo tee /etc/apache2/ports.conf >/dev/null <<'PORTS'
Listen 8080
<IfModule ssl_module>
    Listen 8443
</IfModule>
PORTS

sudo tee /etc/apache2/sites-available/pqc-lab-ssl.conf >/dev/null <<'APACHE'
<VirtualHost *:8443>
    ServerName apache.pqc-lab.local
    DocumentRoot /var/www/html

    SSLEngine on
    SSLCertificateFile /etc/ssl/pqc-lab/apache-rsa2048.crt
    SSLCertificateKeyFile /etc/ssl/pqc-lab/apache-rsa2048.key
    SSLProtocol all -SSLv3
    SSLOpenSSLConfCmd Curves prime256v1:X25519
</VirtualHost>
APACHE

sudo a2dissite -q 000-default default-ssl >/dev/null 2>&1 || true
sudo a2ensite -q pqc-lab-ssl >/dev/null
sudo apache2ctl configtest
sudo systemctl enable --now apache2
sudo systemctl restart apache2

# --- 7. WireGuard config (one peer missing PSK, one peer with PSK) ---
sudo mkdir -p /etc/wireguard
sudo tee /etc/wireguard/wg0.conf >/dev/null <<'WG'
[Interface]
Address = 10.200.0.1/24
PrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
ListenPort = 51820

[Peer]
# Missing PresharedKey -> X25519-only (P0)
PublicKey = BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=
AllowedIPs = 10.200.0.2/32

[Peer]
# Has PresharedKey -> WireGuard + PSK
PublicKey = CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC=
PresharedKey = DDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDD=
AllowedIPs = 10.200.0.3/32
WG
sudo chmod 600 /etc/wireguard/wg0.conf
EOF
}

cmd_down() {
  if vm_exists; then
    echo "==> Deleting VM ${VM}..."
    ssh -o BatchMode=yes exe.dev rm "$VM"
  else
    echo "==> VM ${VM} does not exist."
  fi
  ssh-keygen -R "$HOST" >/dev/null 2>&1 || true
}

cmd_up() {
  if vm_exists; then
    echo "error: VM ${VM} already exists (use 'rebuild' to recreate)" >&2
    exit 1
  fi
  echo "==> Creating exe.dev VM ${VM}..."
  ssh -o BatchMode=yes exe.dev new "--name=${VM}" --no-email --comment=pqc-audit-target
  wait_for_ssh
  provision_vm
  install_pqc

  echo "==> Running baseline 'sudo pqc' on ${HOST}..."
  set +e
  ssh "${SSH_OPTS[@]}" -t "$HOST" "sudo pqc"
  local rc=$?
  set -e
  echo ""
  echo "==> Ready! Connect with: ssh ${HOST}"
  echo "==> Baseline 'sudo pqc' exited with code ${rc} (expected 3 = actionable findings)."
}

case "$CMD" in
  up) cmd_up ;;
  down) cmd_down ;;
  rebuild) cmd_down; cmd_up ;;
  ssh) exec ssh "${SSH_OPTS[@]}" "$HOST" ;;
  *) usage >&2; exit 2 ;;
esac
