# LEZ 3478211 (v0.4.1): sequencer_service and wallet, in-process variant
# (design D14 draft 2, review-feasibility M3 and M4, review-security M2 fix 1).
# Owner: N02 (workplan.json); N06 (round 2): no rapidsnark; N07 (round 3):
# RocksDB info log cap.
#
# Built as `PROVE=1 lez/standalone/build.sh host` builds them (build.sh:64-80):
#   - sequencer_service with features standalone,prove (executes guests in
#     process, no r0vm), wallet with its defaults, one feature resolution;
#   - RISC0_SKIP_BUILD_KERNELS=1: no Metal kernels (so no Xcode, and the Darwin
#     sandbox stays on) and no CPU proving kernels;
#   - nix/lez/prover_stubs.c linked in for the eight proving-kernel symbols
#     that skipping leaves undefined. These binaries cannot prove; a call aborts.
#
# Reuses LEZ's own flake setup (LEZ flake.nix:52-61, :117-138): its nixpkgs
# with logos-nix's native overlays and its rust-overlay, the Rust toolchain of
# its rust-toolchain.toml (1.98.1), its crane, and its native inputs (the
# logos-blockchain-circuits flake, openssl, pcsclite, clang).
# Left out on purpose: LEZ's Darwin `xcrun` Metal wrapper and `/usr/bin` on
# PATH, which need `--option sandbox false`; and the rapidsnark flake (N06).
#
# No rapidsnark (design R12, T5; N06). LEZ reaches rust-rapidsnark only through
# logos-blockchain-circuits-prover (bedrock PoC/PoL proving), with its
# static-rapidsnark feature, which linked rapidsnark's ffiasm field and curve
# code (Fq_raw*, Fr_raw*, RawFq, AltBn128) into sequencer_service. The vendored
# crate is patched (nix/lez/patches/vendor/rust-rapidsnark-0.1.3/*.patch): its
# build.rs links no native library and its groth16_* calls are Rust stubs that
# return an error. So no RAPIDSNARK_LIB_DIR and no rapidsnark rpath.
#
# Patches: every nix/lez/patches/*.patch, applied with `patch -p1` in name
# order (0001 no funded test accounts, N02; 0002 WAL cap, K01; 0003 info log
# cap, keep_log_file_num 3 and max_log_file_size 8 MiB, N07). The patches
# touch workspace crates only, so the dependency build uses the pristine source.
#
# The links (review-feasibility M4). The release profile is fat LTO with one
# codegen unit (LEZ Cargo.toml:270-272). The two binaries link in separate
# derivations, one after the other: `wallet` starts from `sequencer`'s target
# folder, so it waits for it and reuses its compiled workspace crates. Each
# build phase logs, in the build log only (never in $out, so the output stays
# reproducible): wall time, user and system CPU, the largest single process's
# peak RSS (GNU time) and the target folder's size. Read them with
# `nix log .#lez.sequencer` (and .wallet, .deps), lines starting "N02-metrics".
# GNU time's "Maximum resident set size" is in KiB on Darwin too (checked
# against a 400 MiB allocation: 423120).
#
# Arguments (flake.nix, perSystem): inputs, lib, pkgs, system, craneLib, src.
# Returns: one derivation, $out/bin/{sequencer_service,wallet} and
# $out/share/licenses/lez/LICENSE. passthru: sequencer, wallet, deps, src
# (patched), patches, proverStubs, toolchain, tests.testnet-initial-state.
{ inputs, lib, system, ... }:

let
  lez = inputs.lez;
  lezInputs = lez.inputs;

  # LEZ flake.nix:52-57 and :62-65.
  pkgs = import lezInputs.nixpkgs {
    inherit system;
    overlays = lezInputs.logos-nix.lib.nativeOverlays ++ [ lezInputs.rust-overlay.overlays.default ];
  };
  toolchain = pkgs.rust-bin.fromRustupToolchainFile "${lez}/rust-toolchain.toml";
  craneLib = (lezInputs.crane.mkLib pkgs).overrideToolchain toolchain;

  # Copied to their own store paths (builtins.path), so the derivations depend
  # on these files only, not on the whole repo: an edit elsewhere in the repo
  # must not rebuild LEZ.
  patchDir = builtins.path { path = ./lez/patches; name = "lez-patches"; };
  patches = map (n: "${patchDir}/${n}") (
    lib.sort lib.lessThan (
      lib.filter (n: lib.hasSuffix ".patch" n) (lib.attrNames (builtins.readDir ./lez/patches))
    )
  );

  # Patches for vendored crates, by "<name>-<version>": nix/lez/patches/vendor/
  # <name>-<version>/*.patch, applied with `patch -p1` in the crate's folder of
  # its git checkout (only git dependencies are patched this way).
  vendorPatchDir = "${patchDir}/vendor";
  vendorPatches = lib.mapAttrs (crate: _:
    map (n: "${vendorPatchDir}/${crate}/${n}") (
      lib.sort lib.lessThan (
        lib.filter (n: lib.hasSuffix ".patch" n) (lib.attrNames (builtins.readDir (./lez/patches/vendor + "/${crate}")))
      )
    )
  ) (lib.filterAttrs (_: t: t == "directory") (builtins.readDir ./lez/patches/vendor));

  # crane's hook for a git checkout: `ps` are the lock entries it provides.
  patchGitCheckout = ps: drv:
    let
      hits = lib.filter (p: vendorPatches ? "${p.name}-${p.version}") ps;
    in
    if hits == [ ] then drv else drv.overrideAttrs (old: {
      postPatch = (old.postPatch or "") + lib.concatMapStrings (p:
        let crate = "${p.name}-${p.version}"; in ''
          dir=""
          for t in $(find . -name Cargo.toml); do
            if grep -q '^name = "${p.name}"' "$t"; then dir=$(dirname "$t"); fi
          done
          [ -n "$dir" ] || { echo "N06: ${crate} not found in its git checkout" >&2; exit 1; }
          ${lib.concatMapStrings (f: ''
            echo "N06: patching ${crate} with ${baseNameOf f}"
            patch -p1 -d "$dir" < ${f}
          '') vendorPatches.${crate}}
        '') hits;
    });

  cargoVendorDir = craneLib.vendorCargoDeps {
    src = lez;
    overrideVendorGitCheckout = patchGitCheckout;
  };

  patchedSrc = pkgs.applyPatches {
    name = "lez-3478211-patched";
    src = lez;
    inherit patches;
  };

  # The stub object as its own store path, so RUSTFLAGS is the same string in
  # the dependency build and both binary builds (cargo fingerprints RUSTFLAGS).
  proverStubsSrc = builtins.path { path = ./lez/prover_stubs.c; name = "prover_stubs.c"; };
  proverStubs = pkgs.runCommandCC "lez-prover-stubs.o" { } ''
    $CC -O2 -c ${proverStubsSrc} -o $out
  '';

  # As build.sh:78: the stubs, and an rpath to the executable's own folder, so
  # a bundle can put the libraries it rewrites beside the binaries (N04). No
  # rapidsnark rpath (N06): nothing loads it.
  rustflags = lib.concatStringsSep " " (
    [ "-C link-arg=${proverStubs}" ]
    ++ lib.optionals pkgs.stdenv.isDarwin [
      "-C link-arg=-Wl,-rpath,@executable_path"
    ]
    ++ lib.optionals pkgs.stdenv.isLinux [
      "-C link-arg=-Wl,-rpath,$ORIGIN"
    ]
  );

  features = "sequencer_service/standalone,sequencer_service/prove";
  # One feature resolution for all three derivations, as build.sh's single
  # `cargo build -p sequencer_service --features … -p wallet`.
  cargoExtraArgs = "--locked -p sequencer_service --features ${features} -p wallet";

  # Wall and CPU time, peak RSS of the largest process, target folder size.
  timed = label: cmd: ''
    echo "N02-metrics ${label}: start $(date -u +%Y-%m-%dT%H:%M:%SZ), $NIX_BUILD_CORES cores"
    ${pkgs.time}/bin/time -v -o "$TMPDIR/n02-time-${label}.txt" ${cmd}
    sed -n -e 's/^\t*/N02-metrics ${label}: /' \
      -e '/Elapsed (wall clock)\|User time\|System time\|Maximum resident set size\|Exit status/p' \
      "$TMPDIR/n02-time-${label}.txt"
    echo "N02-metrics ${label}: target folder $(du -sk "''${CARGO_TARGET_DIR:-target}" | cut -f1) KiB, end $(date -u +%Y-%m-%dT%H:%M:%SZ)"
  '';

  commonArgs = {
    src = lez;
    pname = "lez";
    version = "0.4.1-3478211";
    strictDeps = true;
    inherit cargoVendorDir;
    inherit cargoExtraArgs;
    doCheck = false;

    # LEZ flake.nix:117-129.
    buildInputs = [ pkgs.openssl pkgs.pcsclite ];
    nativeBuildInputs = [
      pkgs.pkg-config
      pkgs.clang
      pkgs.llvmPackages.libclang.lib
      pkgs.gnutar
      pkgs.python3
    ];
    LIBCLANG_PATH = "${pkgs.llvmPackages.libclang.lib}/lib";
    LBC_ROOT_DIR = lezInputs.logos-blockchain-circuits.packages.${system}.default;

    RISC0_SKIP_BUILD_KERNELS = "1";
    RUSTFLAGS = rustflags;

    # LEZ flake.nix:136-137, without the Darwin Metal wrapper.
    preBuild = ''
      export HOME=$(mktemp -d)
    '';
  };

  # Third-party crates only (crane's dummy workspace), unpatched source.
  deps = craneLib.buildDepsOnly (commonArgs // {
    pname = "lez-deps";
    buildPhaseCargoCommand = timed "deps" "cargo build --release ${cargoExtraArgs}";
  });

  binary = { name, cargoArtifacts, extra ? { } }:
    craneLib.buildPackage (commonArgs // {
      pname = "lez-${name}";
      src = patchedSrc;
      inherit cargoArtifacts;
      buildPhaseCargoCommand = ''
        cargoBuildLog=$(mktemp cargoBuildLogXXXX.json)
        ${timed name ''cargo build --release --message-format json-render-diagnostics ${cargoExtraArgs} --bin ${name} >"$cargoBuildLog"''}
      '';
    } // extra);

  # First link. Its target folder is kept for the wallet.
  sequencer = binary {
    name = "sequencer_service";
    cargoArtifacts = deps;
    extra.doInstallCargoArtifacts = true;
  };

  # Second link, after the first (its cargoArtifacts is the sequencer build).
  wallet = binary {
    name = "wallet";
    cargoArtifacts = sequencer;
  };

  # Patch 0001's own unit test (and the crate's others), on the patched source:
  # nix build .#lez.tests.testnet-initial-state. Not part of the package.
  testnetInitialStateTests = craneLib.cargoTest (commonArgs // {
    pname = "lez-testnet-initial-state-tests";
    src = patchedSrc;
    # Dev profile: lee's test-utils feature refuses a release build, so the
    # release dependency build cannot be reused.
    CARGO_PROFILE = "dev";
    cargoArtifacts = null;
    cargoExtraArgs = "--locked -p testnet_initial_state";
    doCheck = true; # cargoTest runs the tests in checkPhase
  });

  # The storage actor's tests (K01's WAL-cap test and N07's info-log-cap test
  # among them), release profile as K01 ran them, on the patched source and the
  # patched vendor folder:
  # nix build .#lez.tests.storage. Not part of the package.
  storageTests = craneLib.cargoTest (commonArgs // {
    pname = "lez-storage-tests";
    src = patchedSrc;
    cargoArtifacts = deps;
    cargoExtraArgs = "--locked -p sequencer_storage_actor --features sequencer_storage_actor/actor";
    doCheck = true;
  });
in
pkgs.runCommand "lez-${commonArgs.version}" {
  passthru = {
    inherit sequencer wallet deps patches vendorPatches cargoVendorDir proverStubs toolchain;
    tests.testnet-initial-state = testnetInitialStateTests;
    tests.storage = storageTests;
    src = patchedSrc;
  };
  meta.license = lib.licenses.mit;
} ''
  mkdir -p $out/bin $out/share/licenses/lez
  cp ${sequencer}/bin/sequencer_service ${wallet}/bin/wallet $out/bin/
  cp ${lez}/LICENSE $out/share/licenses/lez/LICENSE
''
