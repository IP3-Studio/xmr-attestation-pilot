# Official Monero v0.18.5.5 monerod and monero-wallet-rpc (design D13). Owner: N03.
#
# Arguments (flake.nix, perSystem): inputs, lib, pkgs, system, craneLib, src.
# Returns: one derivation for `system`:
#   $out/bin/{monerod,monero-wallet-rpc}       the official binaries, bytes unchanged
#   $out/share/licenses/monero/LICENSE         Monero's licence, from the archive
#   $out/share/monero/monero-hashes.txt        binaryFate's clearsigned hashes.txt
#   $out/share/monero/SOURCE                   archive, URLs, sha256, key fingerprint
#   $out/share/monero/files.sha256             sha256 of the two binaries as unpacked
#                                              (before any bundling or re-signing)
# passthru: signatureCheck (a derivation; N05 can list it in checks), sources.
#
# Trust (review-security L3): the fetchurl sha256s in nix/monero/sources.nix are
# accepted only if signatureCheck passes: `gpg --verify` of nix/monero/hashes.txt
# with binaryFate's fingerprint pinned, and every fetchurl sha256 (for all three
# targets, whatever system evaluates this) equal to a signed line. The package
# depends on signatureCheck, so it cannot build when the check fails.
{ lib, pkgs, system, ... }:

let
  sources = import ./monero/sources.nix;
  inherit (sources) version fingerprint;

  fetchArchive = a: pkgs.fetchurl {
    urls = map (m: "${m}/${a.file}") sources.mirrors;
    inherit (a) sha256;
  };

  # The sha256 each fetchurl really uses, as lowercase hex, read back from the
  # fixed-output derivation itself (not from sources.nix), for every target.
  fetchedHex = a:
    let drv = fetchArchive a; in
    builtins.convertHash {
      hash = drv.outputHash;
      hashAlgo = drv.outputHashAlgo or "sha256";
      toHashFormat = "base16";
    };

  expected = pkgs.writeText "monero-expected-sha256" (lib.concatMapStrings
    (a: "${fetchedHex a}  ${a.file}\n")
    (lib.attrValues sources.archives));

  signatureCheck = pkgs.runCommand "xmr-monero-signature-check-${version}" {
    nativeBuildInputs = [ pkgs.gnupg pkgs.bash pkgs.gawk ];
  } ''
    export GNUPGHOME=$TMPDIR/gnupg
    mkdir -m 700 "$GNUPGHOME"
    mkdir -p $out
    bash ${./monero/verify.sh} ${./monero/hashes.txt} ${./monero/binaryfate.asc} \
      ${fingerprint} ${expected} $out/signed.txt | tee $out/verify.log
    cp ${./monero/hashes.txt} $out/monero-hashes.txt
  '';

  archive = sources.archives.${system}
    or (throw "nix/monero.nix: no official Monero archive for ${system}");
in
pkgs.stdenvNoCC.mkDerivation {
  pname = "xmr-monero-official";
  inherit version;

  src = fetchArchive archive;
  sourceRoot = archive.dir;
  nativeBuildInputs = [ pkgs.bzip2 ];

  dontConfigure = true;
  dontBuild = true;
  # Keep the official bytes: no strip, patchelf or shebang rewriting.
  dontFixup = true;

  installPhase = ''
    runHook preInstall
    # Building this needs the signature check (it fails the build if it fails).
    test -f ${signatureCheck}/signed.txt

    install -Dm755 monerod $out/bin/monerod
    install -Dm755 monero-wallet-rpc $out/bin/monero-wallet-rpc
    install -Dm644 LICENSE $out/share/licenses/monero/LICENSE

    mkdir -p $out/share/monero
    cp ${signatureCheck}/monero-hashes.txt $out/share/monero/monero-hashes.txt
    cat > $out/share/monero/SOURCE <<EOF
    archive: ${archive.file}
    urls: ${lib.concatMapStringsSep " " (m: "${m}/${archive.file}") sources.mirrors}
    sha256: ${archive.sha256}
    signed-by: ${fingerprint}
    version: ${version}
    EOF
    (cd $out && sha256sum bin/monerod bin/monero-wallet-rpc) > $out/share/monero/files.sha256
    runHook postInstall
  '';

  passthru = { inherit signatureCheck sources; };

  meta = {
    description = "Official Monero ${version} monerod and monero-wallet-rpc (binaryFate-signed release)";
    homepage = "https://www.getmonero.org/downloads/";
    license = lib.licenses.bsd3;
    platforms = lib.attrNames sources.archives;
    sourceProvenance = [ lib.sourceTypes.binaryNativeCode ];
  };
}
