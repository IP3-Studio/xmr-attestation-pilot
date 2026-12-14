# Static checks of the built package, with no execution (N05; design 4.1
# step 3, D18, T5; review-feasibility M1, M2, M6; review-security L8).
#
#   nix build --no-update-lock-file .#checks.<system>.bundle -L
#
# `bundle` runs scripts/ci/check-static.sh on this system's `.lgx`
# (packages.<system>.lgx-portable). It never runs a bundled program: the
# Linux build sandbox has no /lib64 interpreter (RF M2), so `--version`, T6
# and T7 are plain runner steps. It runs only host tools:
#   - lgx from logos-package 4099308, the revision the builder bundles with
#     (catalogue P6): `lgx verify`, `lgx extract`;
#   - xmr-lez-image-id, built here from lez/programs/image-id, its own
#     one-crate workspace and Cargo.lock (P04; RF M6), with Rust 1.94.1;
#   - llvm-nm, llvm-readelf, llvm-objdump; jq; python3.
#
# What it checks (each PASS/FAIL in $out/report.txt; any FAIL fails the build):
#   file list; exec bits; no file or folder with g+w or o+w (RS L8);
#   MANIFEST.json sha256s and lengths; image ids from the tool against
#   MANIFEST.json and crates/xmr-lez-admin/src/expected_images.rs (the only
#   trusted ids); the v2 marks; no /Users/<name> path; no /nix/store in load
#   commands; the D18 size gates; on Linux the highest GLIBC_ <= 2.39, the
#   floor of design Q7 (R5-D1), with GLIBCXX_ recorded (RF M1); no
#   rapidsnark symbols or libraries (R12). `--self-test` first tests the
#   version comparison and the floor, and check 10's scan on recorded Linux
#   ELF version info (7 fixtures, one made up).
# $out also holds sha256s.txt (every shipped file after bundling, so the
# "after" sha256 of the Monero programs, N04 F2), sizes.json, glibc.txt and
# symbols.txt.
#
# Arguments (flake.nix, perSystem): inputs, lib, pkgs, system, craneLib, src,
# alphaPrograms, lezPrograms, monero, guests, module ({ packages, apps }).
{ inputs, lib, pkgs, system, craneLib, module, ... }:

let
  version = (lib.importJSON ../basecamp/metadata.json).version;

  # The variant names nix-bundle-lgx gives (its flake.nix:56-58).
  variant = {
    aarch64-darwin = "darwin-arm64";
    x86_64-linux = "linux-amd64";
    aarch64-linux = "linux-arm64";
  }.${system};

  lgx = inputs.logos-module-builder.inputs.nix-bundle-lgx.inputs.logos-package.packages.${system}.lgx;

  # The image-id tool: risc0-binfmt 3.0.6 only, from crates.io, as its own
  # Cargo.lock pins it. No gate/ sources and no lez/programs patches.
  crane = craneLib.overrideToolchain (_: pkgs.rust-bin.stable."1.94.1".minimal);
  imageIdSrc = lib.fileset.toSource {
    root = ../lez/programs/image-id;
    fileset = lib.fileset.unions [
      ../lez/programs/image-id/Cargo.toml
      ../lez/programs/image-id/Cargo.lock
      ../lez/programs/image-id/src
    ];
  };
  # Until image-id/Cargo.lock (P04) is tracked by git, the flake cannot see
  # it: evaluation still passes, and building the check fails with this.
  imageIdTool = if !builtins.pathExists ../lez/programs/image-id/Cargo.lock
    then pkgs.runCommand "xmr-lez-image-id-missing-lock" { } ''
      echo "lez/programs/image-id/Cargo.lock is not in the flake source: git add it (P04)" >&2
      exit 1
    ''
    else crane.buildPackage {
    pname = "xmr-lez-image-id";
    version = "0.1.0";
    src = imageIdSrc;
    strictDeps = true;
    doCheck = false;
    cargoExtraArgs = "--locked";
  };

  expectedImages = ../crates/xmr-lez-admin/src/expected_images.rs;
  checkScript = ../scripts/ci/check-static.sh;

  lgxPortable = module.packages.lgx-portable;

  bundle = pkgs.runCommand "xmr-bundle-check-${version}-${variant}" {
    nativeBuildInputs = [
      lgx
      imageIdTool
      pkgs.jq
      pkgs.python3
      pkgs.llvmPackages.llvm
      pkgs.coreutils
      pkgs.gawk
      pkgs.gnugrep
      pkgs.findutils
    ];
  } ''
    set -euo pipefail
    lgx_files=(${lgxPortable}/*.lgx)
    test ''${#lgx_files[@]} -eq 1 || { echo "want exactly one .lgx in ${lgxPortable}" >&2; exit 1; }
    bash ${checkScript} --self-test
    bash ${checkScript} \
      --lgx "''${lgx_files[0]}" \
      --variant ${variant} \
      --version ${version} \
      --expected-images ${expectedImages} \
      --out $out \
      --work $TMPDIR/work
  '';
in
{
  inherit bundle;
  # The tool on its own, so `nix flake check` builds it on every system.
  image-id-tool = imageIdTool;
}
