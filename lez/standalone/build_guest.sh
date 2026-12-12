#!/bin/sh
# Builds a LEZ v0.4.1 workspace guest program (default: the tutorial's hello_world)
# for riscv32im-risc0-zkvm-elf without Docker, the way risc0-build 3.0.7 does
# (same flags as ../../gate/lez-bench/build-guest.sh), then wraps the user ELF
# with RISC Zero's v1compat kernel into the ProgramBinary (.bin) that
# `wallet program-loader deploy --elf` expects.
#
# usage: build_guest.sh <lez-src> <out-dir> [bin-name] [manifest]
#   lez-src   a copy of LEZ v0.4.1 (it is built in place; target dir under $TMPDIR)
#   out-dir   where <bin-name>.elf and <bin-name>.bin are written
#   bin-name  default hello_world
#   manifest  default examples/program_deployment/methods/guest/Cargo.toml
#
# Needs: rzup rust 1.94.1 and cpp 2024.1.5 in ~/.risc0; CARGO_HOME with the
# LEZ dependencies already fetched (git patches included).
set -eu
here=$(cd "$(dirname "$0")" && pwd)
src=$(cd "$1" && pwd)
out=$2
name=${3:-hello_world}
manifest=${4:-examples/program_deployment/methods/guest/Cargo.toml}
: "${CARGO_HOME:?set CARGO_HOME (the alpha uses alpha/.cargo-home)}"
tc="$HOME/.risc0/toolchains/v1.94.1-rust-aarch64-apple-darwin/bin"
target_dir=${GUEST_TARGET_DIR:-${TMPDIR:-/tmp}/lez-standalone-guest-target}
us=$(printf '\037')
mkdir -p "$out"
cd "$src"
env -u RUSTFLAGS -u RUSTUP_TOOLCHAIN \
RUSTC="$tc/rustc" \
CC="$HOME/.risc0/cpp/bin/riscv32-unknown-elf-gcc" \
CFLAGS_riscv32im_risc0_zkvm_elf="-march=rv32im -nostdlib" \
RISC0_FEATURE_bigint2="" \
CARGO_ENCODED_RUSTFLAGS="-C${us}passes=lower-atomic${us}-C${us}link-arg=-Ttext=0x00200800${us}-C${us}link-arg=--fatal-warnings${us}-C${us}panic=abort${us}--cfg${us}getrandom_backend=\"custom\"" \
  "$tc/cargo" build --locked --release --target riscv32im-risc0-zkvm-elf \
    --manifest-path "$manifest" --target-dir "$target_dir" --bin "$name"
cp "$target_dir/riscv32im-risc0-zkvm-elf/release/$name" "$out/$name.elf"
kernel="$CARGO_HOME/registry/src/index.crates.io-1949cf8c6b5b557f/risc0-zkos-v1compat-2.2.3/elfs/v1compat.elf"
python3 -I "$here/make_program_bin.py" "$out/$name.elf" "$kernel" "$out/$name.bin"
