#!/usr/bin/env bash
# Builds the two guest ELFs the way risc0-build 3.0.7 (the version LEZ v0.4.1 locks)
# builds a guest package: the same command and environment as its
# `cargo_command_internal` + `build_guest_package` (risc0-build-3.0.7/src/lib.rs),
# i.e. `cargo build --target riscv32im-risc0-zkvm-elf --manifest-path ... --target-dir ...
# --release` with RUSTC = the rzup Rust toolchain, CC = the rzup C++ toolchain,
# CFLAGS_riscv32im_risc0_zkvm_elf, RISC0_FEATURE_bigint2 and CARGO_ENCODED_RUSTFLAGS.
#
# One deliberate difference: risc0-build strips every CARGO* variable, CARGO_HOME included,
# from the inner cargo, which would send it to ~/.cargo; here CARGO_HOME is kept so the
# build uses the alpha's shared cache. The host then attaches the v1compat kernel itself,
# as LEZ does (lee/state_machine/src/program/mod.rs `attach_kernel`) and as risc0-build's
# GuestListEntry::build does (ProgramBinary::new(user_elf, V1COMPAT_ELF)).
#
# Usage: CARGO_HOME=... CARGO_TARGET_DIR=... ./build-guests.sh
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
: "${CARGO_HOME:?set CARGO_HOME}"
: "${CARGO_TARGET_DIR:?set CARGO_TARGET_DIR}"
r0="${RISC0_HOME:-$HOME/.risc0}"
rustc="$r0/toolchains/v1.94.1-rust-aarch64-apple-darwin/bin/rustc"
cc="$r0/toolchains/v2024.1.5-cpp-aarch64-apple-darwin/riscv32im-osx-arm64/bin/riscv32-unknown-elf-gcc"
test -x "$rustc" && test -x "$cc"

# encode_rust_flags(): toolchain > 1.81 -> passes=lower-atomic; TEXT_START = 0x00200800
# (risc0-zkvm-platform 2.2.3 memory.rs); 0x1f-separated as CARGO_ENCODED_RUSTFLAGS.
flags=(-C passes=lower-atomic -C link-arg=-Ttext=0x00200800 -C link-arg=--fatal-warnings
       -C panic=abort --cfg 'getrandom_backend="custom"')
encoded="$(printf '%s\x1f' "${flags[@]}")"
encoded="${encoded%$'\x1f'}"

for g in guest-accel guest-plain; do
  echo "== building $g" >&2
  env -u RUSTUP_TOOLCHAIN -u CARGO_TARGET_DIR \
    RUSTC="$rustc" \
    CC="$cc" \
    CFLAGS_riscv32im_risc0_zkvm_elf="-march=rv32im -nostdlib" \
    RISC0_FEATURE_bigint2="" \
    CARGO_ENCODED_RUSTFLAGS="$encoded" \
    cargo build --locked --target riscv32im-risc0-zkvm-elf \
      --manifest-path "$here/guests/$g/Cargo.toml" \
      --target-dir "$CARGO_TARGET_DIR/riscv-guest/$g" \
      --release
done
for g in accel plain; do
  ls -l "$CARGO_TARGET_DIR/riscv-guest/guest-$g/riscv32im-risc0-zkvm-elf/release/xmr-gate-$g"
done
