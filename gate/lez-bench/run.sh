#!/bin/sh
# Reruns the Phase B LEZ gate bench end to end. See README.md.
#
# Needs the rzup toolchain (rust 1.94.1, cpp 2024.1.5, r0vm 3.1.0) and, on a
# first run, network access to GitHub and crates.io. Under the agent sandbox
# the r0vm runs (step 4) need the sandbox off: r0vm talks to its client over
# a local socket. Step 5 (in-process executor) runs inside the sandbox.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
export CARGO_HOME="${CARGO_HOME:-$(cd "$here/../.." && pwd)/.cargo-home}"
target="${CARGO_TARGET_DIR:-${TMPDIR:-/tmp}/lez-bench-target}"
vectors="$here/../../vectors/v1-alpha.json"

# 1. Sources: LEZ v0.4.1 and the patched crates, at fixed commits.
"$here/setup-lez.sh"
# 2. The gate program: measured configuration, sha2 variant, plain-k256 ablation.
for v in lez sha2 plain-k256; do "$here/build-guest.sh" "$v"; done
# 3. The host harness against LEZ's lee crate (no `prove`: r0vm executor, as the Justfile's standalone sequencer).
(cd "$here/bench" && CARGO_TARGET_DIR="$target" "$here/cargo-sandboxed.sh" build --release -p xmr_attest_lez_bench)
# 4. Runs through LEZ's public execution with the r0vm executor.
for v in lez sha2 plain-k256; do
  suffix=""; [ "$v" = lez ] || suffix="-$v"
  "$target/release/xmr_attest_lez_bench" "$here/results/elf/xmr_attest_bench-$v.elf" "$vectors" \
    "$here/results/lez-ipc$suffix.json" 2>&1 | tee "$here/results/lez-ipc$suffix.log"
done
# 5. Same, host built with lee's `prove` feature (the sequencer Docker image's default:
#    in-process executor with LEZ's image cache). RISC0_SKIP_BUILD_KERNELS only skips
#    compiling GPU proving kernels, which execution does not use.
(cd "$here/bench" && RISC0_SKIP_BUILD_KERNELS=1 CARGO_TARGET_DIR="$target-prove" \
  "$here/cargo-sandboxed.sh" build --release -p xmr_attest_lez_bench --features prove)
"$target-prove/release/xmr_attest_lez_bench" "$here/results/elf/xmr_attest_bench-lez.elf" "$vectors" \
  "$here/results/lez-prove-inprocess.json" 2>&1 | tee "$here/results/lez-prove-inprocess.log"
