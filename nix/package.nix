{
  lib,
  rustPlatform,
  pkg-config,
  libgit2,
  libssh2,
  openssl,
  zlib,
  versionCheckHook,
}:

let
  workspace = (lib.importTOML ../Cargo.toml).workspace.package;
in
rustPlatform.buildRustPackage (finalAttrs: {
  pname = "guisu";
  inherit (workspace) version;

  src = lib.fileset.toSource {
    root = ../.;
    fileset = lib.fileset.unions [
      ../Cargo.toml
      ../Cargo.lock
      (lib.fileset.maybeMissing ../.cargo)
      ../crates
    ];
  };

  cargoLock.lockFile = ../Cargo.lock;
  cargoBuildFlags = [
    "-p"
    "guisu"
    "--bin"
    "guisu"
  ];
  cargoTestFlags = [
    "-p"
    "guisu"
    "--tests"
  ];

  nativeBuildInputs = [ pkg-config ];
  buildInputs = [
    libgit2
    libssh2
    openssl
    zlib
  ];

  doInstallCheck = true;
  nativeInstallCheckInputs = [ versionCheckHook ];

  meta = {
    description = "Manage dotfiles across multiple machines";
    homepage = workspace.repository;
    changelog = "https://github.com/YvanY0/guisu/releases/tag/v${finalAttrs.version}";
    license = with lib.licenses; [
      mit
      asl20
    ];
    mainProgram = "guisu";
  };
})
