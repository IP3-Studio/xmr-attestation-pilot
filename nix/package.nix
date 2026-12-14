# The Basecamp package (N04; design D1, D9, D16, 3.1; catalogue F10, F11).
#
# The module from basecamp/ (view and module backend), built by the builder
# Basecamp 0.4.0 pins, plus everything the app runs, put into the backend's
# $out/lib by mkLogosQmlModule's postInstall (CAT F10). mkCombined copies the
# backend's lib/ into the package's lib/, and nix-bundle-lgx packs lib/ only
# (CAT F11), so this is what a catalogue user receives:
#
#   lib/xmr-pilot xmr-observer xmr-coordinator xmr-lez-relayer xmr-lez-admin
#   lib/monerod monero-wallet-rpc            official v0.18.5.5 (nix/monero.nix)
#   lib/sequencer_service wallet             LEZ v0.4.1 3478211 (nix/lez.nix)
#   lib/programs/{development,stage-a}/{xmr_attest,xmr_consumer}.bin
#   lib/programs/MANIFEST.json               prebuilt guests (P05), sha256-checked
#   lib/LICENSE-MIT LICENSE-APACHE           this project
#   lib/LICENSE.monero LICENSE.lez
#   lib/THIRD-PARTY-NOTICES.txt              nix/notices/make_notices.py
#   lib/monero/{SOURCE,files.sha256,monero-hashes.txt}
#                                            Monero provenance; files.sha256 is
#                                            the sha256 before bundling (RS L3)
#
# Flat at the top of lib/ (D9): nix-bundle-dir's phase 2 traces only the files
# at the top of lib/, so a program in a subfolder would not get the Nix
# libraries it links (libiconv, libc++ on macOS) copied in and rewritten.
#
# The nine programs are excluded from the plugin derivation's strip step, so
# their bytes stay those of their own derivations (and the official Monero
# bytes) until nix-bundle-dir relocates and re-signs them.
#
# mkLogosQmlModule takes one postInstall string for every system, so it is
# called here once per system with that system's programs (N00).
#
# The guests are read from lez/programs/prebuilt/v2 and checked here (the
# `xmr-guests` package); nix/guests.nix re-exports that one derivation as
# `guests` (I01 B4, R1-N00).
{ inputs, lib, pkgs, system, alphaPrograms, lezPrograms, monero, ... }:

let
  basecampDir = ../basecamp;
  metadata = lib.importJSON (basecampDir + "/metadata.json");

  alphaNames = [ "xmr-pilot" "xmr-observer" "xmr-coordinator" "xmr-lez-relayer" "xmr-lez-admin" ];
  lezNames = [ "sequencer_service" "wallet" ];
  moneroNames = [ "monerod" "monero-wallet-rpc" ];
  programNames = alphaNames ++ lezNames ++ moneroNames;

  # ---- Guests (design D16): the four committed .bin files and MANIFEST.json,
  # each .bin checked against the manifest's sha256 and length. The build
  # fails on any difference, a missing file, or an extra one.
  prebuiltDir = ../lez/programs/prebuilt/v2;
  guestSrc = lib.fileset.toSource {
    root = prebuiltDir;
    fileset = lib.fileset.unions [
      (prebuiltDir + "/MANIFEST.json")
      (prebuiltDir + "/development")
      (prebuiltDir + "/stage-a")
    ];
  };
  guestFiles = pkgs.runCommand "xmr-guests-v2" { nativeBuildInputs = [ pkgs.jq ]; } ''
    cd ${guestSrc}
    test "$(jq -r .format MANIFEST.json)" = "xmr-lez-prebuilt/v2"
    jq -r '.programs[][] | "\(.sha256)  \(.file)"' MANIFEST.json | sort -k2 > $TMPDIR/want
    test "$(wc -l < $TMPDIR/want)" -eq 4 || { echo "MANIFEST.json must list 4 guests" >&2; exit 1; }
    sha256sum -c --strict $TMPDIR/want
    jq -r '.programs[][] | "\(.bytes) \(.file)"' MANIFEST.json | while read -r n f; do
      test "$(stat -c %s "$f")" = "$n" || { echo "$f: length differs from MANIFEST.json" >&2; exit 1; }
    done
    find development stage-a -type f | sort > $TMPDIR/have
    cut -d' ' -f3 $TMPDIR/want | sort | diff - $TMPDIR/have
    mkdir -p $out/programs
    cp -r development stage-a MANIFEST.json $out/programs/
    chmod -R u=rwX,go=rX $out/programs
  '';

  # ---- THIRD-PARTY-NOTICES.txt: the crates `cargo tree` reports as compiled
  # into the programs on this system, their licence expressions and every
  # licence text they ship. Generated per system at build time.
  cargoTree = { name, toolchain, src, vendor, args }:
    pkgs.runCommand "xmr-cargo-tree-${name}" { nativeBuildInputs = [ toolchain ]; } ''
      export CARGO_HOME=$TMPDIR/cargo-home
      mkdir -p $CARGO_HOME
      cp ${vendor}/config.toml $CARGO_HOME/config.toml
      cp -r ${src} $TMPDIR/src
      chmod -R u+w $TMPDIR/src
      cd $TMPDIR/src
      cargo tree --locked --offline -e normal --prefix none -f '{p}' ${args} > $TMPDIR/tree
      # Path packages print their build folder; keep only "(/…)" as a marker.
      sed -E 's# \(/[^)]*\)# (/local)#' $TMPDIR/tree | sort -u > $out
    '';

  alphaTree = cargoTree {
    name = "alpha";
    toolchain = pkgs.rust-bin.stable."1.94.1".minimal;
    src = alphaPrograms.src;
    vendor = alphaPrograms.cargoVendorDir;
    args = lib.concatMapStringsSep " " (p: "-p ${p}") alphaNames;
  };

  lezTree = cargoTree {
    name = "lez";
    toolchain = lezPrograms.toolchain;
    src = lezPrograms.src;
    vendor = lezPrograms.deps.cargoVendorDir;
    args = "-p sequencer_service --features sequencer_service/standalone,sequencer_service/prove -p wallet";
  };

  notices = pkgs.runCommand "xmr-third-party-notices-${metadata.version}" {
    nativeBuildInputs = [ pkgs.python3 ];
  } ''
    mkdir -p $out
    python3 -I ${./notices/make_notices.py} \
      --header ${./notices/HEADER.txt} \
      --component "This project: xmr-pilot, xmr-observer, xmr-coordinator, xmr-lez-relayer, xmr-lez-admin and the guests (LICENSE-MIT)" ${../LICENSE-MIT} \
      --component "This project (LICENSE-APACHE)" ${../LICENSE-APACHE} \
      --component "Monero v0.18.5.5: monerod, monero-wallet-rpc (LICENSE.monero)" ${monero}/share/licenses/monero/LICENSE \
      --component "LEZ v0.4.1 (3478211): sequencer_service, wallet (LICENSE.lez)" ${lezPrograms}/share/licenses/lez/LICENSE \
      --crates "xmr-pilot, xmr-observer, xmr-coordinator, xmr-lez-relayer, xmr-lez-admin" ${alphaTree} ${alphaPrograms.cargoVendorDir} \
      --crates "sequencer_service, wallet (LEZ)" ${lezTree} ${lezPrograms.deps.cargoVendorDir} \
      --out $out/THIRD-PARTY-NOTICES.txt
  '';

  # ---- postInstall of the module backend (CAT F10). Runs in the backend's
  # installPhase, after the plugin is in $out/lib.
  postInstall = ''
    echo "xmr package: adding the programs, guests, licences and notices to $out/lib"
    mkdir -p $out/lib

    for p in ${lib.escapeShellArgs alphaNames}; do
      install -m 0755 ${alphaPrograms}/bin/$p $out/lib/$p
    done
    for p in ${lib.escapeShellArgs lezNames}; do
      install -m 0755 ${lezPrograms}/bin/$p $out/lib/$p
    done
    for p in ${lib.escapeShellArgs moneroNames}; do
      install -m 0755 ${monero}/bin/$p $out/lib/$p
    done

    mkdir -p $out/lib/programs
    cp -r ${guestFiles}/programs/. $out/lib/programs/
    chmod -R u=rwX,go=rX $out/lib/programs

    install -m 0644 ${../LICENSE-MIT} $out/lib/LICENSE-MIT
    install -m 0644 ${../LICENSE-APACHE} $out/lib/LICENSE-APACHE
    install -m 0644 ${monero}/share/licenses/monero/LICENSE $out/lib/LICENSE.monero
    install -m 0644 ${lezPrograms}/share/licenses/lez/LICENSE $out/lib/LICENSE.lez
    install -m 0644 ${notices}/THIRD-PARTY-NOTICES.txt $out/lib/THIRD-PARTY-NOTICES.txt

    mkdir -p $out/lib/monero
    for f in SOURCE files.sha256 monero-hashes.txt; do
      install -m 0644 ${monero}/share/monero/$f $out/lib/monero/$f
    done

    # Exactly the nine programs, executable, no group or other write.
    for p in ${lib.escapeShellArgs programNames}; do
      test -f "$out/lib/$p" -a -x "$out/lib/$p" || { echo "xmr package: $p missing" >&2; exit 1; }
    done
    if find $out/lib -perm /022 | grep .; then
      echo "xmr package: files above are group or other writable" >&2; exit 1
    fi

    # Keep the programs' bytes: no strip in this derivation's fixup.
    stripExclude=(''${stripExclude[@]+"''${stripExclude[@]}"} ${lib.escapeShellArgs programNames} '*.bin')
  '';

  module = inputs.logos-module-builder.lib.mkLogosQmlModule {
    src = basecampDir;
    configFile = basecampDir + "/metadata.json";
    flakeInputs = inputs;
    inherit postInstall;
  };
in
{
  packages = module.packages.${system} // {
    # The parts, for checks (N05) and debugging: nix build .#xmr-notices etc.
    xmr-notices = notices;
    xmr-guests = guestFiles;
  };
  apps = module.apps.${system};
}
