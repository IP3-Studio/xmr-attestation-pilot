#!/bin/sh
# Builds LEZ v0.4.1's standalone sequencer and wallet CLI natively on this Mac
# (Apple silicon), plus the tutorial's hello_world program, without Docker.
# See README.md ("Build") for what each step needs and how long it took.
#
# usage: build.sh [step...]     steps: src fetch native host guest (default: all, in order)
#
# Environment (defaults in brackets):
#   W             work dir [$TMPDIR/lez-standalone-d]; binaries end up in $W/target/release
#   LEZ_SRC       LEZ v0.4.1 source [alpha/gate/lez-bench/lez-src]
#   CARGO_HOME    [alpha/.cargo-home]
#   RUST_BIN      a folder with cargo and rustc >= 1.95 [LEZ pins 1.98.1 (rust-toolchain.toml);
#                 this Mac has it in the nix store, see below]
#   PROVE=1       also enable sequencer_service's `prove` feature (in-process executor,
#                 no r0vm); builds into $W/target-prove instead
#
# Under Claude Code's sandbox the `fetch` step must run with the sandbox off (cargo's git
# checkouts write .git/hooks). `native` needs github.com and release-assets.githubusercontent.com.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
alpha=$(cd "$here/../.." && pwd)
W=${W:-${TMPDIR:-/tmp}/lez-standalone-d}
LEZ_SRC=${LEZ_SRC:-$alpha/gate/lez-bench/lez-src}
export CARGO_HOME=${CARGO_HOME:-$alpha/.cargo-home}
RUST_BIN=${RUST_BIN:-/nix/store/s6bnk5scdqx0cp9rynzc1h0qg80h23xr-rust-default-1.98.1/bin}
steps=${*:-src fetch native host guest}

# Prebuilt native libraries the host build links or embeds. Both are fetched by build scripts
# when these variables are unset: rapidsnark into OUT_DIR, the circuits into ~/Library/Caches.
RAPIDSNARK_URL=https://github.com/iden3/rapidsnark/releases/download/v0.0.8/rapidsnark-macOS-arm64-v0.0.8.zip
RAPIDSNARK_SHA256=dbd2c1498663223232f9c3ad02259d2839e62e784e9b1f6a0e9bd5070443990d
CIRCUITS_URL=https://github.com/logos-blockchain/logos-blockchain-circuits/releases/download/v0.5.7/logos-blockchain-circuits-v0.5.7-macos-aarch64.tar.gz
CIRCUITS_SHA256=75a52885bf3b3aad513457f929fe4842cd51b3c46226e145f21a0858bb8b4b25
export RAPIDSNARK_LIB_DIR="$W/rapidsnark/rapidsnark-macOS-arm64-v0.0.8/lib"
export LBC_ROOT_DIR="$W/circuits/logos-blockchain-circuits-v0.5.7-macos-aarch64"

say() { printf '\n== %s  %s\n' "$(date +%H:%M:%S)" "$*"; }
cargo198() { env -u RUSTUP_TOOLCHAIN PATH="$RUST_BIN:$PATH" RUSTC="$RUST_BIN/rustc" "$RUST_BIN/cargo" "$@"; }
fetch_checked() { # url sha256 dest
  if [ -f "$3" ] && [ "$(shasum -a 256 "$3" | cut -d' ' -f1)" = "$2" ]; then echo "have $3"; return; fi
  curl -fsSL -o "$3.part" "$1"
  got=$(shasum -a 256 "$3.part" | cut -d' ' -f1)
  [ "$got" = "$2" ] || { echo "sha256 mismatch for $1: $got"; rm -f "$3.part"; exit 1; }
  mv "$3.part" "$3"; echo "fetched $3 (sha256 ok)"
}

mkdir -p "$W"
for step in $steps; do
  case $step in
  src)
    say "copy LEZ source to $W/src (the build writes target/ and build outputs; keep the original pristine)"
    mkdir -p "$W/src"
    rsync -a --delete --exclude .claude --exclude target --exclude '.fetched-*' "$LEZ_SRC/" "$W/src/" ;;
  fetch)
    say "cargo fetch --locked (crates.io + 11 git repositories)"
    (cd "$W/src" && cargo198 fetch --locked) ;;
  native)
    say "prebuilt rapidsnark v0.0.8 and logos-blockchain-circuits v0.5.7 (sha256-checked)"
    mkdir -p "$W/dl" "$W/rapidsnark" "$W/circuits"
    fetch_checked "$RAPIDSNARK_URL" "$RAPIDSNARK_SHA256" "$W/dl/rapidsnark-macOS-arm64-v0.0.8.zip"
    fetch_checked "$CIRCUITS_URL" "$CIRCUITS_SHA256" "$W/dl/logos-blockchain-circuits-v0.5.7-macos-aarch64.tar.gz"
    [ -d "$RAPIDSNARK_LIB_DIR" ] || (cd "$W/rapidsnark" && unzip -q "$W/dl/rapidsnark-macOS-arm64-v0.0.8.zip")
    [ -d "$LBC_ROOT_DIR" ] || (cd "$W/circuits" && tar -xzf "$W/dl/logos-blockchain-circuits-v0.5.7-macos-aarch64.tar.gz") ;;
  host)
    target="$W/target"; features=sequencer_service/standalone; extra=""
    if [ "${PROVE:-0}" = 1 ]; then
      # In-process executor, no r0vm. risc0-sys compiles Metal kernels on macOS, which needs
      # Xcode's `metal` (absent here); skipping kernels also skips the CPU proving kernels, so
      # prover_stubs.c supplies those eight symbols as abort() stubs: these binaries execute
      # guests but cannot prove. See prover_stubs.c and README.md ("In-process variant").
      target="$W/target-prove"; features=sequencer_service/standalone,sequencer_service/prove
      export RISC0_SKIP_BUILD_KERNELS=1
      mkdir -p "$W/prover-stubs"
      cc -O2 -c "$here/prover_stubs.c" -o "$W/prover-stubs/prover_stubs.o"
      extra=" -C link-arg=$W/prover-stubs/prover_stubs.o"
    fi
    say "cargo build --release: sequencer_service ($features) and wallet -> $target/release"
    (cd "$W/src" && CARGO_TARGET_DIR="$target" \
      RUSTFLAGS="-C link-arg=-Wl,-rpath,@executable_path -C link-arg=-Wl,-rpath,$RAPIDSNARK_LIB_DIR$extra" \
      cargo198 build --locked --release -p sequencer_service --features "$features" -p wallet) ;;
  guest)
    say "hello_world guest (rzup rust 1.94.1, riscv32im-risc0-zkvm-elf) -> $W/programs"
    GUEST_TARGET_DIR="$W/guest-target" "$here/build_guest.sh" "$W/src" "$W/programs" hello_world ;;
  *) echo "unknown step $step"; exit 2 ;;
  esac
done
say "done"
