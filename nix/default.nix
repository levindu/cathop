{
  stdenv,
  rustPlatform,
  lib,
  pkg-config,
  git,
}:
let
  appCargoToml = fromTOML (builtins.readFile ../cathop/Cargo.toml);
  rootCargoToml = fromTOML (builtins.readFile ../Cargo.toml);
  pname = appCargoToml.package.name;
  version = rootCargoToml.workspace.package.version;
in
rustPlatform.buildRustPackage {
  inherit pname;
  inherit version;

  nativeBuildInputs = [
    pkg-config
    git
  ];

  src = builtins.path {
    name = pname;
    path = lib.cleanSource ../.;
  };

  cargoLock.lockFile = ../Cargo.lock;

  RUST_BACKTRACE = "full";

  meta = with lib; {
    description = "Headless encrypted clipboard synchronization over a local network";
    longDescription = ''
      Cathop securely synchronizes clipboard text between trusted peers on
      a local network using DTLS over UDP.
    '';
    mainProgram = pname;
    platforms = platforms.all;
  };
}
