#!/bin/bash
# Unpack downloaded .crate files that cargo could not unpack inside the agent
# sandbox (it refuses writes to .vscode/, .gitmodules, .git/ and similar paths).
# Those entries are skipped; nothing in them is read by the build. Then mark
# the directory unpacked the way cargo does (.cargo-ok = {"v":1}).
set -euo pipefail
CH="${1:?usage: unpack_crates.sh CARGO_HOME}"
for idx in "$CH"/registry/cache/*/; do
  name=$(basename "$idx")
  src="$CH/registry/src/$name"
  mkdir -p "$src"
  for crate in "$idx"*.crate; do
    base=$(basename "$crate" .crate)
    dir="$src/$base"
    if [ -f "$dir/.cargo-ok" ] && grep -q '"v":1' "$dir/.cargo-ok"; then continue; fi
    rm -rf "$dir"
    if ! tar -xzf "$crate" -C "$src" \
         --exclude '*/.vscode' --exclude '*/.vscode/*' \
         --exclude '*/.gitmodules' --exclude '*/.git' --exclude '*/.git/*' \
         --exclude '*/.idea' --exclude '*/.idea/*' 2>"${TMPDIR:-/tmp}/unpack.err.$$"; then
      echo "FAILED: $base"; cat "${TMPDIR:-/tmp}/unpack.err.$$" | head -5
      continue
    fi
    printf '{"v":1}' > "$dir/.cargo-ok"
    echo "unpacked: $base"
  done
done
rm -f "${TMPDIR:-/tmp}/unpack.err.$$"
