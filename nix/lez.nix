# LEZ 3478211 (v0.4.1): sequencer_service and wallet, in-process variant
# (design D14 draft 2, review-feasibility M3 and M4, review-security M2 fix 1).
# Owner: N02 (workplan.json); N06 (round 2): no rapidsnark; N07 (round 3):
# RocksDB info log cap; N1 (0.2.1): the darwin link wrapper; N2 (0.2.1): no
# recursion programs, no local proving.
#
# Built as `PROVE=1 lez/standalone/build.sh host` builds them (build.sh:64-80):
#   - sequencer_service with features standalone,prove (executes guests in
#     process, no r0vm), wallet with its defaults, one feature resolution;
#   - RISC0_SKIP_BUILD_KERNELS=1: no Metal kernels (so no Xcode, and the Darwin
#     sandbox stays on) and no CPU proving kernels;
#   - nix/lez/prover_stubs.c linked in for the eight proving-kernel symbols
#     that skipping leaves undefined. These binaries cannot prove; a proving
#     call returns an error (risc0-zkvm patch below), and no path reaches the
#     stubs, which would abort.
#
# No RISC Zero recursion programs (0.2.1 design D15-A, spike S-LEZ, N2). The
# `prove` feature stays on: it is also what gives the in-process executor
# (risc0-zkvm 3.1.0 has no executor-only feature). Three vendored crates.io
# crates are patched (nix/lez/patches/vendor/<crate>-<version>/*.patch, by
# patchCargoPackage below):
#   - risc0-circuit-recursion-zkrs 4.1.0 and -control-zkrs 4.1.0: build.rs
#     writes an empty zkr table instead of unpacking, recompressing and
#     include_bytes!-ing ~490 MB of .zkr files, about 40 MiB of __TEXT,__const
#     (.rodata) in each binary;
#   - risc0-zkvm 3.1.0: get_prover_server, where every local proving path
#     starts, returns "this LEZ build cannot prove: …" instead of a prover.
#     Dev mode (RISC0_DEV_MODE, fake receipts) is unchanged.
# Receipt verification needs no recursion program (its control ids are
# constants). The patches pin these versions (LEZ 3478211's Cargo.lock): a LEZ
# bump that moves risc0 needs them rebased. The evaluation fails if a patched
# crate's version is no longer in the lock, and the build fails if a patch no
# longer applies. A chain keeps the binaries it was set up with (D12, D16), so
# 0.2.0's chains run on their own copies.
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
# Reproducible on darwin (0.2.1 design D19, N1). ld64 hashes the debug map
# (the N_OSO paths of the objects, all under the random build folder
# /nix/var/nix/builds/nix-<pid>-<n>/) into LC_UUID before the strip, so 0.2.0's
# binaries differed from build to build in LC_UUID and the signature page hash
# over it (v0.2.0 RC1). On darwin, rustc links through nix/lez/oso-link.sh, a
# store path, which runs `cc "$@" -Wl,-oso_prefix,$NIX_BUILD_TOP/`. The folder
# is read when the wrapper runs, so RUSTFLAGS stays one constant string. A
# per-build RUSTFLAGS, as nix/alpha-programs.nix exports in preConfigure, would
# change cargo's fingerprint and rebuild every dependency in each binary
# derivation. Check: `nix build .#lez.sequencer --rebuild` (and .wallet).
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
# (patched), patches, vendorPatches, cargoVendorDir, proverStubs, osoLink,
# toolchain, tests.testnet-initial-state, tests.storage, and proveTest (a
# runnable script, not a build check: `nix run .#lez.proveTest`, N2).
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
  # <name>-<version>/*.patch, applied with `patch -p1` in the crate's folder:
  # of its git checkout (patchGitCheckout, N06) or of its unpacked crates.io
  # package (patchCargoPackage, N2).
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

  # crane's hook for a crates.io package (0.2.1 change 5, D15-A; S-LEZ, N2):
  # `p` is its lock entry. Its patches apply with `patch -p1` in the unpacked
  # crate. crane writes the crate's .cargo-checksum.json with no file sums, so
  # cargo accepts the edited files.
  patchCargoPackage = p: drv:
    let crate = "${p.name}-${p.version}"; in
    if !(vendorPatches ? ${crate}) then drv else drv.overrideAttrs (old: {
      postPatch = (old.postPatch or "") + lib.concatMapStrings (f: ''
        echo "N2: patching ${crate} with ${baseNameOf f}"
        patch -p1 < ${f}
      '') vendorPatches.${crate};
    });

  # Every vendor patch folder must name a "<name>-<version>" of LEZ's
  # Cargo.lock: a LEZ bump that moves a patched crate stops the evaluation here
  # instead of silently skipping its patches (N2).
  lockCrates = map (p: "${p.name}-${p.version}")
    (builtins.fromTOML (builtins.readFile "${lez}/Cargo.lock")).package;
  unmatchedVendorPatches = lib.filter (c: !(lib.elem c lockCrates)) (lib.attrNames vendorPatches);

  cargoVendorDir = assert lib.assertMsg (unmatchedVendorPatches == [ ])
    "nix/lez/patches/vendor: no such crate in LEZ's Cargo.lock: ${toString unmatchedVendorPatches}";
    craneLib.vendorCargoDeps {
      src = lez;
      overrideVendorGitCheckout = patchGitCheckout;
      overrideVendorCargoPackage = patchCargoPackage;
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

  # The darwin link wrapper (D19, N1), its own store path for the same reason.
  # Its shebang is patched to the store's sh, which is in the build's closure.
  # The name must not end in -ld, -gcc or -clang, nor be "link": rustc guesses
  # the linker flavour from it; this name leaves darwin's default (cc).
  osoLinkSrc = builtins.path { path = ./lez/oso-link.sh; name = "oso-link.sh"; };
  osoLink = pkgs.runCommand "lez-oso-link" { } ''
    install -m 0755 ${osoLinkSrc} $out
    patchShebangs $out
  '';

  # As build.sh:78: the stubs, and an rpath to the executable's own folder, so
  # a bundle can put the libraries it rewrites beside the binaries (N04). No
  # rapidsnark rpath (N06): nothing loads it. On darwin, the link wrapper (D19).
  rustflags = lib.concatStringsSep " " (
    [ "-C link-arg=${proverStubs}" ]
    ++ lib.optionals pkgs.stdenv.isDarwin [
      "-C link-arg=-Wl,-rpath,@executable_path"
      "-C linker=${osoLink}"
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

  # The proving-error test (0.2.1 D15-A, T9; S-LEZ's prove_test.sh, N2). Not a
  # build check: it starts a throwaway app-dev sequencer on 127.0.0.1:P and P+1
  # (lez/standalone/lez_standalone.py), so run it outside any sandbox:
  #   nix run .#lez.proveTest -- --dir /tmp/claude-501/<new folder> --port P [--bin-dir D] [--keep]
  # --bin-dir: a folder with sequencer_service and wallet (default: this
  # build's pair), e.g. a package variant. Everything, the throwaway wallet's
  # recovery phrase included, stays in --dir, which is deleted at the end
  # unless --keep. The chain must work (a public transfer, protocol code) and
  # so must guest execution in process (a dry run of a shielded transfer runs
  # its privacy circuit); the shielded transfer itself, which the wallet
  # proves, must exit non-zero with LEZ's "Circuit proving error" text, never
  # by a signal (0.2.0's binaries abort there in a prover_stubs.c stub, 134).
  standaloneScript = builtins.path { path = ../lez/standalone/lez_standalone.py; name = "lez_standalone.py"; };
  proveTest = pkgs.writeShellScriptBin "lez-prove-test" ''
    set -u
    PATH=${lib.makeBinPath [ pkgs.coreutils pkgs.gnugrep ]}:$PATH
    dir=""; port=""; bin=""; keep=0
    while [ $# -gt 0 ]; do
      case "$1" in
        --dir) dir=$2; shift 2 ;;
        --port) port=$2; shift 2 ;;
        --bin-dir) bin=$2; shift 2 ;;
        --keep) keep=1; shift ;;
        *) echo "usage: lez-prove-test --dir NEW_DIR --port P [--bin-dir D] [--keep]" >&2; exit 2 ;;
      esac
    done
    [ -n "$dir" ] && [ -n "$port" ] || { echo "lez-prove-test: --dir and --port are required" >&2; exit 2; }
    [ ! -e "$dir" ] || { echo "lez-prove-test: $dir exists; give a new folder" >&2; exit 2; }
    mkdir -p "$dir/bin" "$dir/home" "$dir/wallet"
    dir=$(cd "$dir" && pwd -P)
    if [ -z "$bin" ]; then
      ln -s ${sequencer}/bin/sequencer_service ${wallet}/bin/wallet "$dir/bin/"
      bin=$dir/bin
    fi
    py() { HOME=$dir/home ${pkgs.python3}/bin/python3 -I -B ${standaloneScript} --bin-dir "$bin" "$@"; }
    w() { HOME=$dir/home LEE_WALLET_HOME_DIR=$dir/wallet LEE_WALLET_PASSWORD= SUPPRESS_VERBOSE_PRINTS=1 "$bin/wallet" "$@"; }
    fails=0
    check() { if [ "$2" = 1 ]; then echo "PROVE-TEST ok   $1"; else echo "PROVE-TEST FAIL $1"; fails=$((fails + 1)); fi; }
    finish() {
      py stop --home "$dir/seq" >"$dir/stop.txt" 2>&1 || true
      tail -1 "$dir/stop.txt"
      if [ "$keep" = 0 ]; then rm -rf "$dir"; else echo "kept $dir (holds a throwaway wallet's recovery phrase)"; fi
    }
    trap finish EXIT
    echo "lez-prove-test: binaries $bin, ports $port and $((port + 1)), folder $dir"

    # The wallet's config first (lez_standalone.py's wallet-config, which needs the set-up home for
    # an app-dev port): without it the wallet's first run points at the public testnet.
    printf '%s\n' \
      '{"sequencer": {"sequencer_addr": "http://127.0.0.1:'"$port"'"}, "seq_poll_timeout": "1s",' \
      ' "seq_tx_poll_max_blocks": 120, "seq_poll_max_retries": 10, "seq_block_poll_max_amount": 100}' \
      >"$dir/wallet/wallet_config.json"
    w account new public --label admin >"$dir/admin.txt" 2>&1
    admin=$(grep -oE 'Public/[1-9A-HJ-NP-Za-km-z]+' "$dir/admin.txt" | head -1)
    key=$(grep -oE 'initial key [0-9a-f]+' "$dir/admin.txt" | head -1 | cut -d' ' -f3)
    [ -n "$admin" ] && [ -n "$key" ] || { echo "PROVE-TEST FAIL account new public: $(tail -1 "$dir/admin.txt")"; exit 1; }
    py setup --home "$dir/seq" --port "$port" --app-dev --block-interval 1s \
      --genesis-key "$key" --genesis-balance 30000000000000 --lez-src ${patchedSrc} >"$dir/setup.txt" 2>&1 \
      || { echo "PROVE-TEST FAIL setup: $(tail -1 "$dir/setup.txt")"; exit 1; }
    py start --home "$dir/seq" >"$dir/start.txt" 2>&1 \
      || { echo "PROVE-TEST FAIL start: $(tail -1 "$dir/start.txt")"; exit 1; }
    w account new private --label p1 >"$dir/private.txt" 2>&1
    priv=$(grep -oE 'Private/[1-9A-HJ-NP-Za-km-z]+' "$dir/private.txt" | head -1)
    w account new public --label second >"$dir/second.txt" 2>&1
    key2=$(grep -oE 'initial key [0-9a-f]+' "$dir/second.txt" | head -1 | cut -d' ' -f3)
    [ -n "$priv" ] && [ -n "$key2" ] || { echo "PROVE-TEST FAIL new accounts"; exit 1; }

    w auth-transfer send --from "$admin" --to-initial-key "$key2" --amount 1000 >"$dir/public.txt" 2>&1
    rc=$?; check "a public transfer is included: exit $rc" "$([ $rc = 0 ] && echo 1)"
    w --dry-run auth-transfer send --from "$admin" --to "$priv" --amount 1000 >"$dir/dry.txt" 2>&1
    rc=$?; check "a dry run of the shielded transfer executes its circuit in process: exit $rc" "$([ $rc = 0 ] && echo 1)"
    start=$(date +%s)
    RUST_LOG=debug w auth-transfer send --from "$admin" --to "$priv" --amount 1000 >"$dir/prove.txt" 2>&1
    rc=$?; secs=$(( $(date +%s) - start ))
    echo "PROVE-TEST the shielded transfer (a proving call): exit $rc in about $secs s; last line: $(grep -v '^\s*$' "$dir/prove.txt" | tail -1)"
    check "it fails (non-zero exit)" "$([ $rc != 0 ] && echo 1)"
    check "it is no signal, no abort (exit below 128)" "$([ $rc -lt 128 ] && echo 1)"
    check "it reports LEZ's proving error" "$(grep -q 'Circuit proving error' "$dir/prove.txt" && echo 1)"
    check "no prover_stubs.c stub was reached" "$(grep -q 'prover_stubs.c' "$dir/prove.txt" || echo 1)"
    if grep -q 'this LEZ build cannot prove' "$dir/prove.txt"; then echo "PROVE-TEST the patch's text is in the log"; fi
    if [ "$fails" = 0 ]; then echo "PROVE-TEST PASS"; else echo "PROVE-TEST FAIL ($fails checks)"; exit 1; fi
  '';
in
pkgs.runCommand "lez-${commonArgs.version}" {
  passthru = {
    inherit sequencer wallet deps patches vendorPatches cargoVendorDir proverStubs osoLink toolchain proveTest;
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
