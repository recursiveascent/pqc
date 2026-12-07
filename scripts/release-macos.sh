#!/usr/bin/env bash
set -euo pipefail

# Build macOS release tarballs locally (arm64 + x86_64), upload them to the
# GitHub Release created by Linux CI, refresh SHA256SUMS.txt across all four
# platform archives, and publish the draft release.

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TARGETS=(aarch64-apple-darwin x86_64-apple-darwin)
DEPLOYMENT_TARGET="${MACOSX_DEPLOYMENT_TARGET:-14.0}"
PUBLISH=1
DRY_RUN=0
NOTES_FILE=""

usage() {
  cat <<'EOF'
Usage: scripts/release-macos.sh [options] <tag>

Build aarch64-apple-darwin and x86_64-apple-darwin release tarballs locally with
Nix (cargo for x86_64 if Nix cannot build x86_64-darwin), upload them to the
GitHub Release for <tag>, refresh SHA256SUMS.txt with the CI-built Linux
archives, and publish the draft release.

Options:
  --draft               Upload assets and checksums without publishing the draft
  --notes-file <path>   Set release notes from <path> when editing the release
  --dry-run             Build and package locally without calling gh
  -h, --help            Show this help

Environment:
  MACOSX_DEPLOYMENT_TARGET   Minimum macOS version for cargo builds (default: 14.0)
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

if ! command -v nix >/dev/null 2>&1; then
  echo "error: nix not found" >&2
  exit 1
fi

X86_64_VIA_NIX=0
if [[ "$(uname -m)" == x86_64 || " $(nix config show extra-platforms) " == *" x86_64-darwin "* ]]; then
  X86_64_VIA_NIX=1
elif ! rustup target list --installed 2>/dev/null | grep -x x86_64-apple-darwin >/dev/null; then
  echo "error: cannot build x86_64-apple-darwin; either:" >&2
  echo "  add 'extra-platforms = x86_64-darwin' to nix.conf (needs Rosetta), or" >&2
  echo "  run: rustup target add x86_64-apple-darwin" >&2
  exit 1
fi

FLAKE="path:${REPO_ROOT}"
if [[ "$DRY_RUN" -eq 0 ]]; then
  # Building the pushed tag embeds its commit SHA and does not read the local
  # .git, which Nix rejects when jj workspaces set relativeWorktrees.
  FLAKE="github:recursiveascent/pqc/${TAG}"
  if ! gh release view "$TAG" >/dev/null 2>&1; then
    echo "error: GitHub Release '$TAG' does not exist yet." >&2
    echo "Wait for the Linux Release workflow to create the draft release, then re-run." >&2
    exit 1
  fi
fi

DIST="$(mktemp -d "${TMPDIR:-/tmp}/pqc-release-${TAG}.XXXXXX")"
trap 'rm -rf "$DIST"' EXIT

for target in "${TARGETS[@]}"; do
  if [[ "$target" == aarch64-apple-darwin || "$X86_64_VIA_NIX" -eq 1 ]]; then
    echo "==> Building ${target} with Nix (${FLAKE})"
    OUT="$(nix build --no-link --print-out-paths "${FLAKE}#packages.${target/-apple-/-}.pqc")"
    BIN="${OUT}/bin/pqc"
  else
    echo "==> Building ${target} with cargo (MACOSX_DEPLOYMENT_TARGET=${DEPLOYMENT_TARGET})"
    # rustc 1.92 strip misaligns the Mach-O string table, and macOS 27 refuses to
    # load the resulting proc-macro dylibs.
    MACOSX_DEPLOYMENT_TARGET="$DEPLOYMENT_TARGET" \
      CARGO_PROFILE_RELEASE_STRIP=none \
      PQC_GIT_SHA="$TAG_SHA" \
      cargo build --release --locked --target "$target"
    BIN="target/${target}/release/pqc"
  fi

  NAME="pqc-${TAG}-${target}"
  STAGE="${DIST}/${NAME}"
  mkdir -p "${STAGE}/skills/pqc"
  install -m 755 "$BIN" "${STAGE}/pqc"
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
gh release download "$TAG" --dir "$DIST" --pattern 'pqc-*-linux-*.tar.gz'

LINUX_COUNT="$(find "$DIST" -maxdepth 1 -name 'pqc-*-linux-*.tar.gz' | wc -l | tr -d ' ')"
if [[ "$LINUX_COUNT" -lt 2 ]]; then
  echo "error: expected 2 Linux tarballs on release '$TAG', found $LINUX_COUNT" >&2
  exit 1
fi

echo "==> Generating SHA256SUMS.txt"
(cd "$DIST" && LC_ALL=C shasum -a 256 -- *.tar.gz > SHA256SUMS.txt && cat SHA256SUMS.txt)

echo "==> Uploading macOS tarballs and SHA256SUMS.txt to ${TAG}"
gh release upload "$TAG" \
  "${DIST}/pqc-${TAG}-aarch64-apple-darwin.tar.gz" \
  "${DIST}/pqc-${TAG}-x86_64-apple-darwin.tar.gz" \
  "${DIST}/SHA256SUMS.txt" \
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
