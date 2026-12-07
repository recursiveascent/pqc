# AGENTS.md

## Releasing

1. Bump `Cargo.toml` (`workspace.package.version`) and `crates/pqc-cli/Cargo.toml` (`pqc-core` version), update `CHANGELOG.md` and `README.md` links, then run `cargo update --workspace --offline && cargo test --locked`.
2. Commit on `main`, tag, and push:
   ```sh
   jj tag set vX.Y.Z -r main
   jj git push --remote origin -b main -t vX.Y.Z
   ```
3. Wait for `.github/workflows/release.yml` (Linux `x86_64` + `aarch64`) to create the draft release.
4. From a clean checkout of `vX.Y.Z` on macOS (with `aarch64-apple-darwin`, `x86_64-apple-darwin` rustup targets and `gh`), build macOS archives, refresh `SHA256SUMS.txt`, and publish:
   ```sh
   scripts/release-macos.sh vX.Y.Z [--notes-file <path>] [--draft]
   ```
