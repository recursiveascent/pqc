# AGENTS.md

## Building & Checking

`nix flake check` runs tests and clippy; `nix develop` opens a dev shell. If `.git/config` sets `relativeWorktrees = true` (jj workspaces), append `path:.`.

## Releasing

1. Bump `Cargo.toml` (`workspace.package.version`) and `crates/pqc-cli/Cargo.toml` (`pqc-core` version), update `CHANGELOG.md` and `README.md` links (Linux: `-gnu` → `-musl` after v0.2.1), then run `cargo update --workspace --offline && nix flake check path:.`.
2. Commit on `main`, tag, and push:
   ```sh
   jj tag set vX.Y.Z -r main
   jj git push --remote origin -b main -t vX.Y.Z
   ```
3. Wait for `.github/workflows/release.yml` to build `pqc-static` with Nix (`x86_64-unknown-linux-musl`, `aarch64-unknown-linux-musl`) and create the draft release.
4. From a clean checkout of `vX.Y.Z` on macOS with `nix` and `gh`, build macOS archives, refresh `SHA256SUMS.txt`, and publish. Without Nix `x86_64-darwin` support, Intel builds need the rustup `x86_64-apple-darwin` target.
   ```sh
   scripts/release-macos.sh vX.Y.Z [--notes-file <path>] [--draft]
   ```
