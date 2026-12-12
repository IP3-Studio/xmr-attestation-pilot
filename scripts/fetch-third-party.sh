#!/bin/sh
# Fetches the third-party sources that this repository does not carry, at
# pinned commits, and checks each one against a pinned SHA-256 before putting
# it in place. Run it once after cloning, before building the LEZ programs
# (lez/programs/build.sh), the gate benches (gate/) or the LEZ standalone
# sequencer (lez/standalone/build.sh).
#
#   scripts/fetch-third-party.sh            fetch what is missing, verify everything
#   scripts/fetch-third-party.sh --verify   only verify what is already in place
#   scripts/fetch-third-party.sh --git      fetch with `git fetch --depth 1` at the
#                                           pinned commit instead of the tarball
#
# Environment:
#   XMR_FETCH_CACHE  folder for the downloaded tarballs [$TMPDIR/xmr-fetch-cache].
#                    A tarball already there (named <name>-<commit>.tar.gz) is
#                    used instead of downloading it again.
#
# Each source is pinned three ways:
#   - the commit, in the URL (codeload tarball) or checked with `git rev-parse`;
#   - the tree SHA-256: SHA-256 over the sorted `sha256  ./path` lines of every
#     file in the unpacked tree (the function tree_sha256 below). It was computed
#     from the copies the alpha was built and tested with, and it holds for both
#     the tarball and the git checkout (none of these repositories has
#     export-ignore attributes, submodules or symlinks);
#   - the tarball SHA-256, where the tarball itself was downloaded and recorded
#     (the three RISC Zero forks, 10 December 2026; gate/risc0-bench/README.md).
#
# The destinations are the paths the builds use. lez/programs/Cargo.toml
# depends on lez-src by path (lee_core, clock_core) and patches keccak,
# curve25519-dalek, crypto-bigint and k256 from gate/lez-bench/vendor and sha2
# from gate/risc0-bench/vendor/sha2-v0.10.9-risczero.0; lez/programs/build.sh
# copies these folders into its build root and refuses to build unless cargo
# resolves k256, crypto-bigint and sha2 to them. Nothing else has to be set.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/.." && pwd)
mode=fetch
case "${1:-}" in
  "") ;;
  --verify) mode=verify ;;
  --git) mode=git ;;
  -h|--help) sed -n '2,30p' "$0"; exit 0 ;;
  *) echo "usage: $0 [--verify|--git]" >&2; exit 2 ;;
esac
cache=${XMR_FETCH_CACHE:-${TMPDIR:-/tmp}/xmr-fetch-cache}

if command -v sha256sum >/dev/null 2>&1; then SHACMD=sha256sum; else SHACMD="shasum -a 256"; fi
file_sha256() { $SHACMD "$1" | cut -d' ' -f1; }
tree_sha256() { # dir: SHA-256 over the sorted "sha256  ./path" lines of its files
  (cd "$1" && find . -type f ! -name '.fetched-*' ! -path '*/.claude/*' -print0 \
    | LC_ALL=C sort -z | xargs -0 $SHACMD | $SHACMD | cut -d' ' -f1)
}

# name | GitHub owner/repo | commit | tarball sha256 ("-": not recorded) | tree sha256 | destinations
SOURCES='
lez-src|logos-blockchain/logos-execution-zone|347821138182b9daf09b5a8472ef003d959f51b2|-|cb470555bfee4b1407f4b0369b4b44ad9cd7ac3ac1583b7acbbcc081a06534ce|gate/lez-bench/lez-src
sponges|logos-blockchain/sponges|3a56e99771beedf04946eab21a4a62adc2951377|-|076966e3b6e55502620e50453e409ca8f0450a4f7663015e2d88eaa191de07e2|gate/lez-bench/vendor/sponges
curve25519-dalek|risc0/curve25519-dalek|385adda1fa3b66d9aaa8b8fcc99ddc324d33ba32|-|70ed70f17cfc02e5a5e29262373d740a20127e7bd1f48eaa90061b14a4353b02|gate/lez-bench/vendor/curve25519-dalek
crypto-bigint|risc0/RustCrypto-crypto-bigint|3ab63a6f1048833f7047d5a50532e4a4cc789384|730a60cab7cafab391f146078df74b0ad2bcbb6d56bc1ae7fc26d13753b919bd|12b993a27c6e4e05757d05d55f48bb81b91d1f6a60d02295c66b5063a67f1a7d|gate/lez-bench/vendor/crypto-bigint gate/risc0-bench/vendor/crypto-bigint-v0.5.5-risczero.0
elliptic-curves|risc0/RustCrypto-elliptic-curves|7d4a8d6477e258ce4169ee4669cf92aee0582c39|800d05a46291b0dc1b8cfeb8d25b74c71925969c477a9df7e27f3c074dded153|300f58f93831990dbbdb193d93d7e397505e8873869b279d7f1c6e32a7a9e026|gate/lez-bench/vendor/elliptic-curves gate/risc0-bench/vendor/k256-v0.13.4-risczero.1
hashes|risc0/RustCrypto-hashes|8631fabdea7bdffa97b11868e04e73491d8e5bcf|f31a5b008bb68ceffaf9cc9400a3c8717fa88603bdef4b3ca3682a1d91c82eb9|ed317f832e8eff616674f916543407bda75dfc47a1cac921a5c5a0e35f08fa73|gate/lez-bench/vendor/hashes gate/risc0-bench/vendor/sha2-v0.10.9-risczero.0
'

work=$(mktemp -d "${TMPDIR:-/tmp}/xmr-fetch.XXXXXX")
trap 'rm -rf "$work"' EXIT INT TERM
fail=0

unpack() { # name repo commit tarsha -> prints the unpacked folder
  name=$1 gh=$2 commit=$3 tarsha=$4
  out="$work/$name"
  rm -rf "$out"; mkdir -p "$out"
  if [ "$mode" = git ]; then
    git -c init.defaultBranch=main -c core.autocrlf=false init -q "$out"
    git -C "$out" -c core.autocrlf=false fetch -q --depth 1 "https://github.com/$gh.git" "$commit"
    git -C "$out" -c core.autocrlf=false -c advice.detachedHead=false checkout -q FETCH_HEAD
    [ "$(git -C "$out" rev-parse HEAD)" = "$commit" ] || { echo "$name: git checked out the wrong commit" >&2; return 1; }
    rm -rf "$out/.git"
  else
    mkdir -p "$cache"
    tgz="$cache/$name-$commit.tar.gz"
    if [ ! -f "$tgz" ]; then
      url="https://codeload.github.com/$gh/tar.gz/$commit"
      echo "  downloading $url" >&2
      curl -fsSL -o "$tgz.part" "$url"
      mv "$tgz.part" "$tgz"
    fi
    if [ "$tarsha" != - ]; then
      got=$(file_sha256 "$tgz")
      [ "$got" = "$tarsha" ] || { echo "$name: tarball sha256 $got, pinned $tarsha" >&2; rm -f "$tgz"; return 1; }
    fi
    tar -xzf "$tgz" -C "$out" --strip-components 1
  fi
  echo "$out"
}

echo "$SOURCES" | while IFS='|' read -r name gh commit tarsha treesha dests; do
  [ -n "$name" ] || continue
  for d in $dests; do
    if [ -d "$repo/$d" ]; then
      got=$(tree_sha256 "$repo/$d")
      if [ "$got" = "$treesha" ]; then echo "ok       $d ($name $commit)"; continue; fi
      echo "MISMATCH $d: tree sha256 $got, pinned $treesha (move it away and rerun)" >&2
      exit 1
    fi
    if [ "$mode" = verify ]; then echo "MISSING  $d ($name)" >&2; exit 1; fi
    src=$(unpack "$name" "$gh" "$commit" "$tarsha") || exit 1
    got=$(tree_sha256 "$src")
    [ "$got" = "$treesha" ] || { echo "$name: tree sha256 $got, pinned $treesha" >&2; exit 1; }
    mkdir -p "$(dirname "$repo/$d")"
    cp -R "$src" "$repo/$d"
    touch "$repo/$d/.fetched-$commit"
    echo "fetched  $d ($name $commit, tree sha256 ok)"
  done
done || fail=1
[ "$fail" = 0 ] || { echo "fetch-third-party: FAILED" >&2; exit 1; }
echo "fetch-third-party: all sources in place and verified"
