{
  description = "Memoria — Git-native, agent-operated personal knowledge graph in Rust";

  nixConfig = {
    extra-substituters = [ "https://memoria.cachix.org" ];
    extra-trusted-public-keys = [ "memoria.cachix.org-1:lLNMjIbmkPi6neaLUIXz9fIWNj5aOhbtgiNtbRqku20=" ];
  };

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixpkgs-unstable";
    # 26.05 is the last Nixpkgs branch with native Intel macOS support.
    intelDarwin.url = "github:NixOS/nixpkgs/nixpkgs-26.05-darwin";
  };

  outputs = { self, nixpkgs, intelDarwin }:
    let
      systems = [ "aarch64-darwin" "x86_64-darwin" "x86_64-linux" "aarch64-linux" ];
      forAllSystems = f: nixpkgs.lib.genAttrs systems (system:
        let source = if system == "x86_64-darwin" then intelDarwin else nixpkgs;
        in f source.legacyPackages.${system});
    in {
      packages = forAllSystems (pkgs: {
        inherit (pkgs) cachix;
        default = pkgs.rustPlatform.buildRustPackage {
          pname = "memoria-ai";
          version = (builtins.fromTOML (builtins.readFile ./Cargo.toml)).workspace.package.version;
          src = pkgs.lib.fileset.toSource {
            root = ./.;
            fileset = with pkgs.lib.fileset; unions [
              ./Cargo.toml ./Cargo.lock ./crates/memoria-core/Cargo.toml
              ./crates/memoria-core/README.md
              (fileFilter (file: file.hasExt "rs") ./src)
              (fileFilter (file: file.hasExt "rs") ./crates/memoria-core/src)
            ];
          };
          cargoLock.lockFile = ./Cargo.lock;
          doCheck = false;
          meta = with pkgs.lib; {
            description = "Git-native, agent-operated personal knowledge graph";
            homepage = "https://decapodlabs.ai/docs/memoria/";
            license = licenses.mit;
            mainProgram = "memoria";
          };
        };
      });
    };
}
