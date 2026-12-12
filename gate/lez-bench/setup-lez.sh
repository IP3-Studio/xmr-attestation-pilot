#!/bin/sh
# Fetches the exact sources the bench builds against, without .git
# directories (the agent sandbox refuses writes to .git/config and .git/hooks
# inside the bundle, which also stops cargo from checking out git
# dependencies into the shared CARGO_HOME; the patched crates are therefore
# vendored here at the same commits and patched in by path).
#
#   lez-src/                      LEZ v0.4.1 = 347821138182b9daf09b5a8472ef003d959f51b2
#   vendor/sponges                logos-blockchain/sponges 3a56e997 (LEZ's keccak patch)
#   vendor/curve25519-dalek       risc0/curve25519-dalek 385adda1 (LEZ's patch)
#   vendor/crypto-bigint          risc0/RustCrypto-crypto-bigint 3ab63a6f (LEZ's patch)
#   vendor/elliptic-curves        risc0/RustCrypto-elliptic-curves k256/v0.13.4-risczero.1 = 7d4a8d64
#   vendor/hashes                 risc0/RustCrypto-hashes sha2-v0.10.9-risczero.0 = 8631fabd (sha2 variant only)
set -eu
here=$(cd "$(dirname "$0")" && pwd)
tmp=${TMPDIR:-/tmp}/lez-bench-fetch.$$
mkdir -p "$tmp" "$here/vendor"
fetch() { # url rev dest
  if [ -e "$3/.fetched-$2" ]; then echo "have $3"; return; fi
  rm -rf "$tmp/repo" "$3"
  git init -q "$tmp/repo"
  git -C "$tmp/repo" fetch -q --depth 1 "$1" "$2"
  git -C "$tmp/repo" checkout -q FETCH_HEAD
  test "$(git -C "$tmp/repo" rev-parse HEAD)" = "$2"
  rm -rf "$tmp/repo/.git"
  mkdir -p "$3" && cp -R "$tmp/repo/." "$3/"
  touch "$3/.fetched-$2"
  echo "fetched $1 $2 -> $3"
}
fetch https://github.com/logos-blockchain/logos-execution-zone.git 347821138182b9daf09b5a8472ef003d959f51b2 "$here/lez-src"
fetch https://github.com/logos-blockchain/sponges.git 3a56e99771beedf04946eab21a4a62adc2951377 "$here/vendor/sponges"
fetch https://github.com/risc0/curve25519-dalek.git 385adda1fa3b66d9aaa8b8fcc99ddc324d33ba32 "$here/vendor/curve25519-dalek"
fetch https://github.com/risc0/RustCrypto-crypto-bigint.git 3ab63a6f1048833f7047d5a50532e4a4cc789384 "$here/vendor/crypto-bigint"
fetch https://github.com/risc0/RustCrypto-elliptic-curves.git 7d4a8d6477e258ce4169ee4669cf92aee0582c39 "$here/vendor/elliptic-curves"
fetch https://github.com/risc0/RustCrypto-hashes.git 8631fabdea7bdffa97b11868e04e73491d8e5bcf "$here/vendor/hashes"
rm -rf "$tmp"
