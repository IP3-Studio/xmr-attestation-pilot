# Official Monero v0.18.5.5 CLI archives, one per release target (design D13).
#
# Each sha256 here MUST equal the line for the same archive in ./hashes.txt,
# which binaryFate clearsigned. nix/monero.nix's signatureCheck enforces it:
# it runs `gpg --verify` with the fingerprint below pinned and fails if any
# fetchurl sha256 is not a line of the signed text (review-security L3).
# Changing a hash or URL here without a new signed hashes.txt fails that check.
{
  version = "0.18.5.5";

  # binaryFate's release-signing key (./binaryfate.asc). Checked on 12 Dec 2026
  # against two independent sources; see ./README.md.
  fingerprint = "81AC591FE9C4B65C5806AFC3F0AF4D462A0BDF92";

  # dlsrc.getmonero.org (the origin) first: on 12 Dec 2026 the CDN
  # downloads.getmonero.org timed out from the build Mac. The hash pins the
  # bytes, not the host.
  mirrors = [
    "https://dlsrc.getmonero.org/cli"
    "https://downloads.getmonero.org/cli"
  ];

  archives = {
    aarch64-darwin = {
      file = "monero-mac-armv8-v0.18.5.5.tar.bz2";
      dir = "monero-aarch64-apple-darwin11-v0.18.5.5";
      sha256 = "4a485d50ffe30bcf1db92e841c554b00ef2a1eec5b134eacec5281aff00bf16c";
    };
    x86_64-linux = {
      file = "monero-linux-x64-v0.18.5.5.tar.bz2";
      dir = "monero-x86_64-linux-gnu-v0.18.5.5";
      sha256 = "143522112e46ff2a878e96986302da732fa51a34411e4a3a75e75c3775f82978";
    };
    aarch64-linux = {
      file = "monero-linux-armv8-v0.18.5.5.tar.bz2";
      dir = "monero-aarch64-linux-gnu-v0.18.5.5";
      sha256 = "c306baca2b9d7aba723ce8091f88439cb521000b7c330704fff48cacb91da47b";
    };
  };
}
