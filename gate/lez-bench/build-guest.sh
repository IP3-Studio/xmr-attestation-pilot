#!/bin/sh
# Builds the gate program (bench/guest) for riscv32im-risc0-zkvm-elf exactly
# as risc0-build 3.0.7 (the version LEZ v0.4.1 pins) does in
# cargo_command_internal + build_guest_package (risc0-build-3.0.7/src/lib.rs
# 394-446, 616-640; rustflags 448-498), with the RISC Zero Rust 1.94.1
# toolchain and C++ 2024.1.5 that rzup installed.
#
# Why not risc0-build itself: it strips every CARGO* variable, CARGO_HOME
# included, from the guest's cargo command (lib.rs 354-362), so under the
# agent sandbox the guest build falls back to ~/.cargo and cannot write.
#
# usage: build-guest.sh [lez|sha2|plain-k256]
#   lez         LEZ's three patches + RISC Zero's k256 fork (the configuration measured)
#   sha2        lez + RISC Zero's SHA-256-accelerated sha2 fork (a variant)
#   plain-k256  LEZ's three patches only, crates.io k256 (ablation: no EC acceleration)
set -eu
here=$(cd "$(dirname "$0")" && pwd)
variant=${1:-lez}
: "${CARGO_HOME:?set CARGO_HOME to the shared alpha/.cargo-home}"
guest="$here/bench/guest"
case "$variant" in
  lez) ;;
  sha2|plain-k256)
    guest="$here/bench/guest-$variant"
    rm -rf "$guest"
    cp -R "$here/bench/guest" "$guest"
    if [ "$variant" = sha2 ]; then
      sed -i '' 's/^#SHA2_VARIANT# //' "$guest/Cargo.toml"
    else
      sed -i '' 's/^k256 = { path/#k256 = { path/' "$guest/Cargo.toml"
    fi ;;
  *) echo "unknown variant $variant"; exit 2 ;;
esac
target_dir=${GUEST_TARGET_DIR:-${TMPDIR:-/tmp}/lez-bench-guest-target}/$variant
us=$(printf '\037')
RUSTC="$HOME/.risc0/toolchains/v1.94.1-rust-aarch64-apple-darwin/bin/rustc" \
CC="$HOME/.risc0/cpp/bin/riscv32-unknown-elf-gcc" \
CFLAGS_riscv32im_risc0_zkvm_elf="-march=rv32im -nostdlib" \
RISC0_FEATURE_bigint2="" \
CARGO_ENCODED_RUSTFLAGS="-C${us}passes=lower-atomic${us}-C${us}link-arg=-Ttext=0x00200800${us}-C${us}link-arg=--fatal-warnings${us}-C${us}panic=abort${us}--cfg${us}getrandom_backend=\"custom\"" \
  "$here/cargo-sandboxed.sh" build --target riscv32im-risc0-zkvm-elf \
    --manifest-path "$guest/Cargo.toml" --target-dir "$target_dir" --release
mkdir -p "$here/results/elf"
cp "$target_dir/riscv32im-risc0-zkvm-elf/release/xmr_attest_bench" "$here/results/elf/xmr_attest_bench-$variant.elf"
echo "user ELF: $here/results/elf/xmr_attest_bench-$variant.elf"
