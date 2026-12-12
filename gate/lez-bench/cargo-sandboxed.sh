#!/bin/sh
# Runs a cargo command with the shared CARGO_HOME under the agent sandbox.
#
# The sandbox refuses writes to some dotfile names (.gitmodules, .git/config,
# .git/hooks, .vscode/...) inside the bundle, so cargo cannot unpack the few crates whose
# .crate archive carries such a file (e.g. wasi 0.11.1 ships .gitmodules).
# When cargo reports "failed to unpack package `X`", this unpacks X itself
# from the checksum-verified .crate in registry/cache, skipping only the
# refused entries (editor and git metadata; none of them is read by a build), marks it unpacked the
# way cargo does ({"v":1} in .cargo-ok) and retries. Outside the sandbox
# plain cargo needs none of this.
set -u
: "${CARGO_HOME:?set CARGO_HOME}"
reg=index.crates.io-1949cf8c6b5b557f
for attempt in $(seq 1 200); do
  log=$(mktemp "${TMPDIR:-/tmp}/cargo-log.XXXXXX")
  cargo "$@" >"$log" 2>&1
  rc=$?
  cat "$log"
  pkg=$(grep -o 'failed to unpack package `[^`]*`' "$log" | head -1 | sed 's/.*`\(.*\)`/\1/' | sed 's/ v\([0-9]\)/-\1/')
  rm -f "$log"
  if [ -z "$pkg" ]; then exit $rc; fi
  crate="$CARGO_HOME/registry/cache/$reg/$pkg.crate"
  dst="$CARGO_HOME/registry/src/$reg"
  echo ">>> sandbox: unpacking $pkg without refused entries"
  test -f "$crate" || { echo "missing $crate"; exit 1; }
  rm -rf "$dst/$pkg"
  tar -xzf "$crate" -C "$dst" 2>&1 | sed 's/^/    tar: /'
  printf '{"v":1}' > "$dst/$pkg/.cargo-ok"
done
exit 1
