{
  description = "Memoria — Git-native, agent-operated personal knowledge graph in Rust";

  nixConfig = {
    extra-substituters = [ "https://memoria.cachix.org" ];
    extra-trusted-public-keys = [ "memoria.cachix.org-1:lLNMjIbmkPi6neaLUIXz9fIWNj5aOhbtgiNtbRqku20=" ];
  };

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixpkgs-unstable";
  };

  outputs = { self, nixpkgs }:
    let
      systems = [ "aarch64-darwin" "x86_64-darwin" "x86_64-linux" "aarch64-linux" ];
      forAllSystems = f: nixpkgs.lib.genAttrs systems (system: f nixpkgs.legacyPackages.${system});
    in {
      packages = forAllSystems (pkgs: {
        default = pkgs.rustPlatform.buildRustPackage {
          pname = "memoria-ai";
          version = (builtins.fromTOML (builtins.readFile ./Cargo.toml)).workspace.package.version;
          src = pkgs.lib.fileset.toSource {
            root = ./.;
            fileset = with pkgs.lib.fileset; unions [
              ./Cargo.toml ./Cargo.lock ./crates/memoria-core/Cargo.toml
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
