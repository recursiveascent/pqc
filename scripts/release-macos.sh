#!/usr/bin/env bash
set -euo pipefail

# Build macOS release tarballs locally (arm64 + x86_64), upload them to the
# GitHub Release created by Linux CI, refresh SHA256SUMS.txt across all four
# platform archives, sign it with the offline ML-DSA-87 release key, and publish
# the draft release.
#
# One-time release key setup, before the first signed release:
#   1. Create the key on offline storage (never in the repository):
#        cargo run --release --locked --bin pqc-release-sign -- keygen \
#          --key /Volumes/OFFLINE/pqc-release.key \
#          --pubkey crates/pqc-core/src/release-key.pub
#   2. In crates/pqc-core/src/verify_release.rs, set EMBEDDED_RELEASE_PUBLIC_KEY
#      to include_bytes!("release-key.pub"), and commit both files.
# Until then this script stops before uploading anything, because no pqc binary
# could verify the signature.

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TARGETS=(aarch64-apple-darwin x86_64-apple-darwin)
LINUX_TARGETS=(aarch64-unknown-linux-musl x86_64-unknown-linux-musl)
DEPLOYMENT_TARGET="${MACOSX_DEPLOYMENT_TARGET:-13.0}"
PUBLISH=1
DRY_RUN=0
NOTES_FILE=""

usage() {
  cat <<'EOF'
Usage: scripts/release-macos.sh [options] <tag>

Build aarch64-apple-darwin and x86_64-apple-darwin release tarballs locally,
upload them to the GitHub Release for <tag>, refresh SHA256SUMS.txt with the
CI-built Linux archives, sign it, and publish the draft release.

Options:
  --draft               Upload assets and checksums without publishing the draft
  --notes-file <path>   Set release notes from <path> when editing the release
  --dry-run             Build and package locally without calling gh
  -h, --help            Show this help

Environment:
  PQC_RELEASE_KEY_FILE       ML-DSA-87 release signing key (PKCS#8 DER) used to
                             sign SHA256SUMS.txt; required unless --dry-run
  MACOSX_DEPLOYMENT_TARGET   Minimum macOS version (default: 13.0)
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --draft) PUBLISH=0; shift ;;
    --notes-file)
      [[ $# -ge 2 ]] || { echo "error: --notes-file requires a path" >&2; exit 2; }
      NOTES_FILE="$2"
      shift 2
      ;;
    --dry-run) DRY_RUN=1; shift ;;
    -h|--help) usage; exit 0 ;;
    -*) echo "error: unknown option: $1" >&2; usage >&2; exit 2 ;;
    *) break ;;
  esac
done

TAG="${1:-}"
if [[ -z "$TAG" || $# -gt 1 ]]; then
  usage >&2
  exit 2
fi

if [[ "$(uname -s)" != "Darwin" ]]; then
  echo "error: this script must be run on macOS" >&2
  exit 1
fi

if [[ -n "$NOTES_FILE" ]]; then
  if [[ ! -f "$NOTES_FILE" ]]; then
    echo "error: notes file not found: $NOTES_FILE" >&2
    exit 1
  fi
  NOTES_FILE="$(cd "$(dirname "$NOTES_FILE")" && pwd)/$(basename "$NOTES_FILE")"
fi

if [[ "$DRY_RUN" -eq 0 ]]; then
  KEY_FILE="${PQC_RELEASE_KEY_FILE:-}"
  if [[ -z "$KEY_FILE" ]]; then
    echo "error: set PQC_RELEASE_KEY_FILE to the ML-DSA-87 release signing key" >&2
    exit 1
  fi
  if [[ ! -f "$KEY_FILE" ]]; then
    echo "error: release signing key not found: $KEY_FILE" >&2
    exit 1
  fi
  KEY_FILE="$(cd "$(dirname "$KEY_FILE")" && pwd)/$(basename "$KEY_FILE")"
fi

cd "$REPO_ROOT"

TAG_SHA="$(git rev-parse --verify "${TAG}^{commit}" 2>/dev/null || true)"
if [[ -z "$TAG_SHA" ]]; then
  echo "error: tag '$TAG' not found locally" >&2
  exit 1
fi

HEAD_SHA="$(git rev-parse HEAD)"
if [[ "$HEAD_SHA" != "$TAG_SHA" ]]; then
  echo "error: working copy HEAD ($HEAD_SHA) does not match tag $TAG ($TAG_SHA)" >&2
  echo "Check out or create a workspace at $TAG first." >&2
  exit 1
fi

if ! git diff --quiet || ! git diff --cached --quiet; then
  echo "error: working copy has uncommitted tracked changes; build from a clean checkout of $TAG" >&2
  exit 1
fi

for target in "${TARGETS[@]}"; do
  if ! rustup target list --installed | grep -qx "$target"; then
    echo "error: missing Rust target '$target' (run: rustup target add $target)" >&2
    exit 1
  fi
done

if [[ "$DRY_RUN" -eq 0 ]]; then
  if ! gh release view "$TAG" >/dev/null 2>&1; then
    echo "error: GitHub Release '$TAG' does not exist yet." >&2
    echo "Wait for the Linux Release workflow to create the draft release, then re-run." >&2
    exit 1
  fi
fi

DIST="$(mktemp -d "${TMPDIR:-/tmp}/pqc-release-${TAG}.XXXXXX")"
trap 'rm -rf "$DIST"' EXIT

for target in "${TARGETS[@]}"; do
  echo "==> Building ${target} (MACOSX_DEPLOYMENT_TARGET=${DEPLOYMENT_TARGET})"
  MACOSX_DEPLOYMENT_TARGET="$DEPLOYMENT_TARGET" \
    PQC_GIT_SHA="$TAG_SHA" \
    cargo build --release --locked --bin pqc --target "$target"

  NAME="pqc-${TAG}-${target}"
  STAGE="${DIST}/${NAME}"
  mkdir -p "${STAGE}/skills/pqc"
  cp "target/${target}/release/pqc" "${STAGE}/"
  cp README.md LICENSE "${STAGE}/"
  cp skills/pqc/SKILL.md "${STAGE}/skills/pqc/"
  COPYFILE_DISABLE=1 tar -C "$DIST" -czf "${DIST}/${NAME}.tar.gz" "${NAME}"
  rm -rf "$STAGE"
done

if [[ "$DRY_RUN" -eq 1 ]]; then
  (cd "$DIST" && LC_ALL=C shasum -a 256 -- *.tar.gz > SHA256SUMS.txt && cat SHA256SUMS.txt)
  echo "==> Dry run complete (built macOS tarballs only; nothing uploaded)"
  exit 0
fi

echo "==> Downloading Linux release tarballs from ${TAG}"
for target in "${LINUX_TARGETS[@]}"; do
  gh release download "$TAG" --dir "$DIST" --pattern "pqc-${TAG}-${target}.tar.gz"
done

echo "==> Generating SHA256SUMS.txt"
(cd "$DIST" && LC_ALL=C shasum -a 256 -- *.tar.gz > SHA256SUMS.txt && cat SHA256SUMS.txt)

echo "==> Signing SHA256SUMS.txt"
cargo run --release --locked --bin pqc-release-sign -- sign \
  --key "$KEY_FILE" \
  --input "${DIST}/SHA256SUMS.txt" \
  --output "${DIST}/SHA256SUMS.txt.sig"

# Check against the public key embedded in this release, as clients will.
if ! cargo run --release --locked --bin pqc-release-sign -- verify \
  --input "${DIST}/SHA256SUMS.txt" \
  --sig "${DIST}/SHA256SUMS.txt.sig"; then
  echo "error: PQC_RELEASE_KEY_FILE does not match EMBEDDED_RELEASE_PUBLIC_KEY at $TAG" >&2
  echo "See the release key setup notes at the top of this script." >&2
  exit 1
fi

echo "==> Uploading macOS tarballs, SHA256SUMS.txt, and its signature to ${TAG}"
gh release upload "$TAG" \
  "${DIST}/pqc-${TAG}-aarch64-apple-darwin.tar.gz" \
  "${DIST}/pqc-${TAG}-x86_64-apple-darwin.tar.gz" \
  "${DIST}/SHA256SUMS.txt" \
  "${DIST}/SHA256SUMS.txt.sig" \
  --clobber

EDIT_ARGS=()
if [[ -n "$NOTES_FILE" ]]; then
  EDIT_ARGS+=(--notes-file "$NOTES_FILE")
fi
if [[ "$PUBLISH" -eq 1 ]]; then
  EDIT_ARGS+=(--draft=false)
fi

if [[ "${#EDIT_ARGS[@]}" -gt 0 ]]; then
  echo "==> Updating release ${TAG} (${EDIT_ARGS[*]})"
  gh release edit "$TAG" "${EDIT_ARGS[@]}"
fi

gh release view "$TAG"
