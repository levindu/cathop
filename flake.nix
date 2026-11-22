{
  description = "Nix Flake for cathop";

  inputs = {
    nixpkgs.url = "github:nixos/nixpkgs/nixos-unstable";
    rust-overlay = {
      url = "github:oxalica/rust-overlay";
      inputs.nixpkgs.follows = "nixpkgs";
    };
  };

  outputs =
    {
      nixpkgs,
      rust-overlay,
      self,
      ...
    }:
    let
      inherit (nixpkgs) lib;
      forEachPkgs =
        f:
        lib.genAttrs
          [
            "aarch64-darwin"
            "aarch64-linux"
            "x86_64-darwin"
            "x86_64-linux"
          ]
          (
            system:
            let
              pkgs = import nixpkgs {
                inherit system;
                overlays = [ rust-overlay.overlays.default ];
              };
              rustToolchain = pkgs.rust-bin.stable.latest.default.override {
                extensions = [
                  "rust-analyzer"
                  "rust-src"
                ];
              };
              rustToolchainForBuild = pkgs.rust-bin.stable.latest.minimal;
            in
            f { inherit pkgs rustToolchain rustToolchainForBuild; }
          );
    in
    {
      packages = forEachPkgs (
        { pkgs, rustToolchainForBuild, ... }:
        let
          customRustPlatform =
            (pkgs.makeRustPlatform {
              cargo = rustToolchainForBuild;
              rustc = rustToolchainForBuild;
            }).overrideScope
              (
                _final: _previous: {
                  importCargoLock =
                    pkgs.buildPackages.callPackage "${nixpkgs}/pkgs/build-support/rust/import-cargo-lock.nix"
                      {
                        cargo = rustToolchainForBuild;
                        fetchurl =
                          args:
                          pkgs.buildPackages.fetchurl (
                            args
                            // {
                              url = lib.replaceStrings
                                [ "https://crates.io/api/v1/crates" ]
                                [ "https://static.crates.io/crates" ]
                                args.url;
                            }
                          );
                      };
                }
              );
          cathop = pkgs.callPackage ./nix { rustPlatform = customRustPlatform; };
        in
        {
          default = cathop;
          inherit cathop;
        }
      );

      devShells = forEachPkgs (
        { pkgs, rustToolchain, ... }:
        {
          default = pkgs.mkShell {
            packages = with pkgs; [
              rustToolchain
              pkg-config
            ];
            env.RUST_SRC_PATH = "${rustToolchain}/lib/rustlib/src/rust/library";
          };
        }
      );

      homeManagerModules.default = import ./nix/hm-module.nix self;
    };
}
