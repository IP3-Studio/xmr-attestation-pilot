#!/usr/bin/env bash
# Rerun the Phase B gate benchmark.
#
#   export CARGO_HOME=<alpha>/.cargo-home CARGO_TARGET_DIR=$TMPDIR/risc0-bench-target
#   ./run-bench.sh build     # both guest ELFs (build-guests.sh) and the host
#   ./run-bench.sh run       # execute every case; writes results/
#
# `run` starts r0vm (risc0-zkvm's default executor without the `prove` feature),
# which talks to the host over a local socket. Inside the Claude agent sandbox that
# step fails with EPERM and had to run with the sandbox disabled; in a normal
# terminal it just runs.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
: "${CARGO_HOME:?set CARGO_HOME}"
: "${CARGO_TARGET_DIR:?set CARGO_TARGET_DIR}"
T="$CARGO_TARGET_DIR"
accel="$T/riscv-guest/guest-accel/riscv32im-risc0-zkvm-elf/release/xmr-gate-accel"
plain="$T/riscv-guest/guest-plain/riscv32im-risc0-zkvm-elf/release/xmr-gate-plain"
host="$T/release/xmr-gate-host"

case "${1:-}" in
  build)
    "$here/build-guests.sh"
    (cd "$here" && cargo build --release --locked -p xmr-gate-host)
    ;;
  run)
    mkdir -p "$here/results"
    {
      date -u
      r0vm --version
      for f in "$accel" "$plain"; do
        echo "$(basename "$f"): $(wc -c < "$f" | tr -d ' ') bytes, sha256 $(shasum -a 256 "$f" | cut -d' ' -f1)"
        "${RISC0_HOME:-$HOME/.risc0}/cpp/bin/riscv32-unknown-elf-readelf" -lW "$f" | sed -n '/Program Headers/,/^$/p'
      done
    } > "$here/results/elf-and-tools.txt"
    "$host" "$accel" "$plain" --json "$here/results/results.json" | tee "$here/results/host-output.txt"
    RISC0_INFO=1 RUST_LOG=info "$host" "$accel" "$plain" > "$T/r0vm-info.raw.log" 2>&1
    python3 -I "$here/tools/summarize_r0vm_info.py" "$T/r0vm-info.raw.log" "$here/results/r0vm-info.log" \
      | tee "$here/results/r0vm-info-summary.txt"
    ;;
  *)
    echo "usage: $0 build|run" >&2
    exit 2
    ;;
esac
