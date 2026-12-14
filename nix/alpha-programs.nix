# The five alpha programs from crates/ (design D15; N01).
#
# Arguments (flake.nix, perSystem): inputs, lib, pkgs, system, craneLib, src.
# Returns: one derivation with
#   $out/bin/{xmr-pilot,xmr-observer,xmr-coordinator,xmr-lez-relayer,xmr-lez-admin}
#
# - crane, with Rust pinned to 1.94.1 (the compiler they were tested with,
#   app-deps 2.1) from rust-overlay.
# - Cargo.lock is used as it is: `--locked`, and crane vendors exactly the
#   lock's crates (no network, no git dependencies).
# - `--remap-path-prefix` for the build folder and the vendored crates, so no
#   build path ends up in panic locations; cargo's `strip = "symbols"`.
# - One derivation (no buildDepsOnly): the remap flags name the build folder,
#   which differs per derivation, so a separate deps derivation would be
#   rebuilt anyway.
# - XMR_PACKAGE_VERSION (the pilot's hello) comes from basecamp/metadata.json.
# - Tests are not run here: they need fixtures outside crates/ and the Monero
#   tools. CI runs `cargo test --locked --workspace` in ci.yml's job
#   `unit-tests` (Linux x86_64, with this Rust through the devShell `tests`),
#   and the README's "Build and test" runs it locally.
{ lib, pkgs, craneLib, src, ... }:

let
  rustToolchain = pkgs.rust-bin.stable."1.94.1".minimal;
  crane = craneLib.overrideToolchain (_: rustToolchain);

  # Only what cargo needs, so edits elsewhere in the repo do not rebuild.
  # `../` is this flake's own (git-tracked) tree, the same tree as `src`.
  # `../vectors`: xmr-lez-admin's build.rs compiles in register-set's test
  # keys from vectors/*.json (design 2.3).
  cargoSrc = lib.fileset.toSource {
    root = ../.;
    fileset = lib.fileset.unions [
      ../Cargo.toml
      ../Cargo.lock
      ../crates
      ../vectors
    ];
  };

  cargoVendorDir = crane.vendorCargoDeps { src = cargoSrc; };

  packageVersion = (lib.importJSON ../basecamp/metadata.json).version;

  programs = [
    "xmr-pilot"
    "xmr-observer"
    "xmr-coordinator"
    "xmr-lez-relayer"
    "xmr-lez-admin"
  ];
in
crane.buildPackage {
  pname = "xmr-alpha-programs";
  version = packageVersion;
  src = cargoSrc;
  inherit cargoVendorDir;
  cargoArtifacts = null;
  strictDeps = true;
  doCheck = false;

  # `--package` (not `--bin`), so cargo builds only these five packages and
  # their dependencies, not every workspace member.
  cargoExtraArgs = "--locked " + lib.concatMapStringsSep " " (p: "--package ${p}") programs;

  XMR_PACKAGE_VERSION = packageVersion;
  CARGO_PROFILE_RELEASE_STRIP = "symbols";
  # rustc's own default on macOS; set so Linux matches.
  CARGO_PROFILE_RELEASE_DEBUG = "0";

  # The build folder is only known at build time.
  # macOS: ld64 hashes the debug map (N_OSO paths of objects with debug info,
  # here ring's C objects in the random build folder) into LC_UUID before the
  # strip, so the UUID changed with every build. -oso_prefix drops the folder,
  # which makes the darwin programs bit-for-bit reproducible (`nix build
  # --rebuild`), as RC1's narHash comparison needs.
  preConfigure = ''
    export RUSTFLAGS="''${RUSTFLAGS:-} --remap-path-prefix=$NIX_BUILD_TOP=/build --remap-path-prefix=${cargoVendorDir}=/cargo/vendor"
  '' + lib.optionalString pkgs.stdenv.hostPlatform.isDarwin ''
    export RUSTFLAGS="$RUSTFLAGS -C link-arg=-Wl,-oso_prefix,$NIX_BUILD_TOP/"
  '';

  # Exactly the five programs, nothing else.
  postInstall = ''
    for p in ${lib.concatStringsSep " " programs}; do
      test -x "$out/bin/$p" || { echo "missing program: $p" >&2; exit 1; }
    done
    n=$(find "$out/bin" -type f | wc -l | tr -d ' ')
    test "$n" = ${toString (builtins.length programs)} || { echo "expected ${toString (builtins.length programs)} programs, found $n" >&2; ls -l "$out/bin" >&2; exit 1; }
  '';

  meta = {
    description = "XMR Attestation (Alpha): the pilot, observer, coordinator, LEZ relayer and LEZ admin tool";
    license = with lib.licenses; [ mit asl20 ];
    platforms = [ "aarch64-darwin" "x86_64-linux" "aarch64-linux" ];
  };
}
