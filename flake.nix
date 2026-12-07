{
  description = "Post-quantum readiness audit and migration CLI for SSH, TLS, and X.509";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    # 26.05 is the last nixpkgs release that supports x86_64-darwin.
    nixpkgs-x86_64-darwin.url = "github:NixOS/nixpkgs/nixpkgs-26.05-darwin";
  };

  outputs =
    {
      self,
      nixpkgs,
      nixpkgs-x86_64-darwin,
    }:
    let
      inherit (nixpkgs) lib;

      pkgsFor =
        lib.genAttrs [ "x86_64-linux" "aarch64-linux" "aarch64-darwin" ] (
          system: nixpkgs.legacyPackages.${system}
        )
        // {
          x86_64-darwin = nixpkgs-x86_64-darwin.legacyPackages.x86_64-darwin;
        };

      forAllSystems = f: lib.mapAttrs f pkgsFor;

      pqcFor =
        pkgs:
        let
          inherit (pkgs.stdenv.hostPlatform) isDarwin isStatic;
        in
        pkgs.rustPlatform.buildRustPackage {
          pname = "pqc";
          inherit ((lib.importTOML ./Cargo.toml).workspace.package) version;

          # An allowlist, because `path:` flakes also copy untracked files such as target/.
          src = lib.fileset.toSource {
            root = ./.;
            fileset = lib.fileset.unions [
              ./Cargo.lock
              ./Cargo.toml
              ./LICENSE
              ./README.md
              ./crates
              ./policy
              ./skills
            ];
          };
          cargoLock.lockFile = ./Cargo.lock;
          # Build the AWS-LC and SQLite sources pinned by Cargo.lock, not the nixpkgs libraries.
          dontCargoUseSystemLibs = true;

          # The sandbox has no .git for crates/pqc-core/build.rs to read.
          env.PQC_GIT_SHA = self.rev or self.dirtyRev or "unknown";

          postInstall = ''
            install -Dm644 skills/pqc/SKILL.md -t $out/share/pqc/skills/pqc
            install -Dm644 README.md LICENSE -t $out/share/doc/pqc
          ''
          + lib.optionalString isDarwin ''
            for bin in $out/bin/*; do
              install_name_tool -change ${lib.getLib pkgs.libiconv}/lib/libiconv.2.dylib \
                /usr/lib/libiconv.2.dylib "$bin"
            done
          '';

          # Fail the build if a binary meant for release archives depends on /nix/store.
          allowedReferences = if isDarwin || isStatic then [ ] else null;

          # Tests bind loopback sockets.
          __darwinAllowLocalNetworking = true;

          meta = {
            description = "Post-quantum readiness audit and migration CLI for SSH, TLS, and X.509";
            homepage = "https://github.com/recursiveascent/pqc";
            license = lib.licenses.mit;
            mainProgram = "pqc";
            platforms = lib.attrNames pkgsFor;
          };
        };
    in
    {
      packages = forAllSystems (
        _: pkgs:
        rec {
          pqc = pqcFor pkgs;
          default = pqc;
        }
        // lib.optionalAttrs pkgs.stdenv.hostPlatform.isLinux {
          # musl build with no /nix/store runtime references, for release archives.
          pqc-static = pqcFor pkgs.pkgsStatic;
        }
      );

      apps = forAllSystems (
        system: _: rec {
          pqc = {
            type = "app";
            program = lib.getExe self.packages.${system}.pqc;
            inherit (self.packages.${system}.pqc) meta;
          };
          default = pqc;
        }
      );

      devShells = forAllSystems (
        _: pkgs: {
          default = pkgs.mkShell {
            packages = with pkgs; [
              cargo
              clippy
              rust-analyzer
              rustc
              rustfmt

              cmake
              perl
              pkg-config

              gh
              jujutsu
              shellcheck
            ];
          };
        }
      );

      checks = forAllSystems (
        system: pkgs: {
          inherit (self.packages.${system}) pqc;

          clippy = self.packages.${system}.pqc.overrideAttrs (old: {
            pname = "pqc-clippy";
            nativeBuildInputs = old.nativeBuildInputs ++ [ pkgs.clippy ];
            buildPhase = "cargo clippy --workspace --all-targets --offline -- -D warnings";
            doCheck = false;
            installPhase = "touch $out";
          });
        }
      );
    };
}
