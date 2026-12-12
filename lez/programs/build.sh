#!/bin/sh
# Builds the phase D guests P (xmr_attest) and C (xmr_consumer) for
# riscv32im-risc0-zkvm-elf and wraps each as the ProgramBinary (.bin) that
# `wallet program-loader deploy --elf` takes (spec/LEZ-PROGRAMS-v1-alpha.md
# 1, 2.5, 4.8 rows 1 and 6; gate/README.md rules 1 and 6).
#
#   XMR_LEZ_ADMIN=<id> XMR_LEZ_ATTEST_PROGRAM=<id> XMR_LEZ_POLICY=stage-a|development \
#     alpha/lez/programs/build.sh [out.json]
#
# Account ids are base58 (the wallet's form) or 64 hex digits. Steps:
#  1. refuses unless the three XMR_LEZ_* variables are set; refuses a build
#     root inside or holding alpha, or whose parent (<base>) is not this
#     user's or is writable by group or others; then runs under an
#     exclusive lock on <base>/.build.lock (one build per <base> at a time);
#  2. copies this workspace, the alpha crates it needs, lez-src and the
#     vendored forks to $XMR_LEZ_BUILD_ROOT (default
#     $TMPDIR/xmr-lez-programs/src) and makes the top of the copy the cargo
#     workspace root, so the image ids do not depend on where it is;
#  3. refuses unless `cargo metadata` resolves k256, crypto-bigint and sha2,
#     as linked into the guests, to the vendored paths (gate rule 1);
#  4. builds both guests with the flags of alpha/lez/standalone/build_guest.sh
#     (risc0-build 3.0.7's, rzup rust 1.94.1), plus --remap-path-prefix for
#     the source root, CARGO_HOME and the target dir (gate rule 6);
#  5. wraps each user ELF with the v1compat kernel (make_program_bin.py);
#  6. writes the image id (computed by image-id/, risc0-binfmt 3.0.6), the
#     .bin sha256, the user ELF size and the segment count (ceil(user ELF /
#     98,304), design 7.6) of each guest to the JSON file named by $1
#     (default <root>/../out/programs.json) and prints it, after checking
#     that each .elf and .bin carries this build's parameter mark
#     (guest/build.rs: XMR-LEZ-PARAMS/1 | admin | P id | policy) exactly
#     once; a binary another build wrote is refused (review-programs M-1).
#
# Environment: CARGO_HOME (default alpha/.cargo-home; must hold every crate:
# everything runs with --offline --locked), XMR_LEZ_BUILD_ROOT,
# XMR_LEZ_TARGET_DIR (default <root>/../target), XMR_LEZ_OUT_DIR (default
# <root>/../out). Runs inside the sandbox: no network, no ports.
set -eu
here=$(cd "$(dirname "$0")" && pwd -P)
alpha=$(cd "$here/../.." && pwd -P)

missing=
for v in XMR_LEZ_ADMIN XMR_LEZ_ATTEST_PROGRAM XMR_LEZ_POLICY; do
  eval "val=\${$v:-}"
  [ -n "$val" ] || missing="$missing $v"
done
if [ -n "$missing" ]; then
  echo "build.sh: refusing to build without$missing (design 2.5: the admin id, P's header id and the policy are compiled in)" >&2
  exit 2
fi
case "$XMR_LEZ_POLICY" in
  stage-a|development) ;;
  *) echo "build.sh: XMR_LEZ_POLICY must be stage-a or development, not '$XMR_LEZ_POLICY'" >&2; exit 2 ;;
esac

CARGO_HOME=${CARGO_HOME:-$alpha/.cargo-home}
export CARGO_HOME
CARGO_HOME=$(cd "$CARGO_HOME" && pwd -P)
# The build root (review-tools L16): no default under an unset TMPDIR (a
# shared /tmp folder can be created first by another user), never inside or
# above the alpha tree (the copy step deletes files there), and its parent
# $base, which holds the target and out folders, must be this user's and
# not writable by group or others.
if [ -z "${XMR_LEZ_BUILD_ROOT:-}" ] && [ -z "${TMPDIR:-}" ]; then
  echo "build.sh: TMPDIR is not set; set it or XMR_LEZ_BUILD_ROOT" >&2
  exit 2
fi
root=${XMR_LEZ_BUILD_ROOT:-$TMPDIR/xmr-lez-programs/src}
# Nothing is created before the root is checked (fix-pilot, review-tools
# L6): the root must be absolute with no ".." part, and the canonical form
# of its nearest existing ancestor, plus the rest, must pass the checks below.
case "$root" in
  /*) ;;
  *) echo "build.sh: refusing the build root $root: it must be an absolute path" >&2; exit 2 ;;
esac
case "/$root/" in
  */../*) echo "build.sh: refusing the build root $root: it must not contain .." >&2; exit 2 ;;
esac
check_root() {
  case "$1/" in
    "$alpha"/*) echo "build.sh: refusing the build root $1: it is inside $alpha" >&2; exit 2 ;;
  esac
  case "$alpha/" in
    "$1"/*) echo "build.sh: refusing the build root $1: it holds $alpha" >&2; exit 2 ;;
  esac
}
probe=$root
rest=
while [ ! -d "$probe" ]; do
  rest=/$(basename "$probe")$rest
  probe=$(dirname "$probe")
done
check_root "$(cd "$probe" && pwd -P)$rest"
mkdir -p "$root"
root=$(cd "$root" && pwd -P)  # canonical (/tmp is /private/tmp): cargo reports and rustc sees these
check_root "$root"
base=$(dirname "$root")
# BSD stat by its full path (fix-pilot, E2 Finding 1): a GNU stat first on
# PATH (nix's coreutils under the dev launcher, Homebrew's gnubin) reads -f
# as --file-system and refused every build root.
owner=$(/usr/bin/stat -f %u "$base")
mode=$(/usr/bin/stat -f %Lp "$base")
if [ "$owner" != "$(id -u)" ] || [ $((0$mode & 022)) -ne 0 ]; then
  echo "build.sh: refusing the build root $root: $base has owner uid $owner and mode $mode; it must be this user's and not writable by group or others" >&2
  exit 2
fi
# One build per $base at a time (review-programs M-1): two builds sharing
# the target folder could swap their guest binaries while each records its
# own parameters. The whole script runs again under an exclusive flock on
# $base/.build.lock (lockf(1); released when it exits, however it exits).
# XMR_LEZ_TARGET_DIR and XMR_LEZ_OUT_DIR outside $base must not be shared.
if [ "${XMR_LEZ_BUILD_LOCKED:-}" != "$base" ]; then
  XMR_LEZ_BUILD_LOCKED=$base
  export XMR_LEZ_BUILD_LOCKED
  exec /usr/bin/lockf -k -t 3600 "$base/.build.lock" /bin/sh "$here/$(basename "$0")" "$@"
fi
target=${XMR_LEZ_TARGET_DIR:-$base/target}
out=${XMR_LEZ_OUT_DIR:-$base/out}
mkdir -p "$target" "$out"
target=$(cd "$target" && pwd -P)
out=$(cd "$out" && pwd -P)
json=${1:-$out/programs.json}
tc="$HOME/.risc0/toolchains/v1.94.1-rust-aarch64-apple-darwin/bin"
kernel="$CARGO_HOME/registry/src/index.crates.io-1949cf8c6b5b557f/risc0-zkos-v1compat-2.2.3/elfs/v1compat.elf"
for f in "$tc/cargo" "$tc/rustc" "$HOME/.risc0/cpp/bin/riscv32-unknown-elf-gcc" "$kernel"; do
  [ -e "$f" ] || { echo "build.sh: missing $f" >&2; exit 1; }
done

# 2. The source root, with alpha's layout. rsync --delete keeps it exact.
#
# --remap-path-prefix alone does not make the image id independent of where
# the copy is: cargo hashes a path dependency into -C metadata (symbol names,
# hence code layout) by its path relative to the workspace root if it lies
# under it, else by its absolute path (cargo's SourceId::stable_hash). Seen
# from alpha/lez/programs, lee_core, the alpha crates and the vendored forks
# all lie outside, and two roots gave two image ids. So the copy's top is the
# workspace root: $root/Cargo.toml is lez/programs/Cargo.toml with its paths
# rebased, $root/Cargo.lock is lez/programs/Cargo.lock unchanged (a lock
# records no paths), and $root/crates/Cargo.toml gives the alpha crates the
# [workspace.package] of alpha/Cargo.toml to inherit.
copy() { mkdir -p "$2" && rsync -a --delete --exclude target --exclude .git "$1/" "$2/"; }
copy "$alpha/crates/xmr-attest-protocol" "$root/crates/xmr-attest-protocol"
copy "$alpha/crates/xmr-lez-wire" "$root/crates/xmr-lez-wire"
copy "$here" "$root/lez/programs"
rm -f "$root/lez/programs/Cargo.toml" "$root/lez/programs/Cargo.lock"
cp "$here/Cargo.lock" "$root/Cargo.lock"
copy "$alpha/gate/lez-bench/lez-src" "$root/gate/lez-bench/lez-src"
copy "$alpha/gate/lez-bench/vendor" "$root/gate/lez-bench/vendor"
copy "$alpha/gate/risc0-bench/vendor/sha2-v0.10.9-risczero.0" "$root/gate/risc0-bench/vendor/sha2-v0.10.9-risczero.0"
cp "$alpha/lez/standalone/make_program_bin.py" "$base/make_program_bin.py"
python3 -I - "$here/Cargo.toml" "$alpha/Cargo.toml" "$root" <<'EOF'
import json, os, sys
programs_manifest, alpha_manifest, root = sys.argv[1:4]
text = open(programs_manifest).read()
for old, new in [
    ('members = ["logic", "guest", "image-id"]',
     'members = ["lez/programs/logic", "lez/programs/guest", "lez/programs/image-id"]\n'
     '# Their own workspaces (lez-src, the vendored repos) or the one below.\n'
     'exclude = ["crates", "gate"]'),
    ('default-members = ["logic"]', 'default-members = ["lez/programs/logic"]'),
    ('path = "../../', 'path = "'),
    ('path = "logic"', 'path = "lez/programs/logic"'),
]:
    if old not in text:
        sys.exit(f"build.sh: lez/programs/Cargo.toml has no {old!r}: update build.sh")
    text = text.replace(old, new)
if 'path = "../' in text:
    sys.exit("build.sh: lez/programs/Cargo.toml has a path build.sh does not rebase")
head = ("# Generated by alpha/lez/programs/build.sh from alpha/lez/programs/Cargo.toml,\n"
        "# rebased so that the top of this copy is the workspace root.\n")
open(os.path.join(root, "Cargo.toml"), "w").write(head + text)
try:
    import tomllib
    package = tomllib.load(open(alpha_manifest, "rb"))["workspace"]["package"]
except ModuleNotFoundError:
    # Python before 3.11 has no tomllib: macOS's /usr/bin/python3 (3.9) is the one a Basecamp
    # opened from the Dock finds. [workspace.package] holds only plain key = value lines, so
    # read those, in file order, and refuse anything else rather than guess.
    package, inside = {}, False
    for raw in open(alpha_manifest, encoding="utf-8"):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("["):
            inside = line == "[workspace.package]"
            continue
        if not inside:
            continue
        key, _, value = (part.strip() for part in line.partition("="))
        if value.startswith('"'):
            end = value.find('"', 1)
            if end < 0 or "\\" in value[:end]:
                sys.exit(f"build.sh: cannot read {key} in [workspace.package] without tomllib")
            package[key] = value[1:end]
        else:
            value = value.split("#", 1)[0].strip()
            if value in ("true", "false"):
                package[key] = value == "true"
            elif value.isdigit():
                package[key] = int(value)
            else:
                sys.exit(f"build.sh: cannot read {key} in [workspace.package] without tomllib")
lines = ["# Generated by alpha/lez/programs/build.sh: the [workspace.package] of",
         "# alpha/Cargo.toml, which the alpha crates inherit.",
         "[workspace]", 'resolver = "2"', 'members = ["xmr-attest-protocol", "xmr-lez-wire"]',
         "", "[workspace.package]"]
lines += [f"{k} = {json.dumps(v)}" for k, v in package.items()]
open(os.path.join(root, "crates", "Cargo.toml"), "w").write("\n".join(lines) + "\n")
EOF

# 3. Gate rule 1: the accelerated crates are the vendored ones.
meta="$base/metadata.json"
(cd "$root" && env -u RUSTFLAGS -u RUSTUP_TOOLCHAIN RUSTC="$tc/rustc" \
  "$tc/cargo" metadata --format-version 1 --offline --locked \
  --filter-platform riscv32im-risc0-zkvm-elf >"$meta")
python3 -I - "$meta" "$root" <<'EOF'
import json, os, sys
meta = json.load(open(sys.argv[1]))
root = os.path.realpath(sys.argv[2])
vendors = {
    "k256": "gate/lez-bench/vendor/elliptic-curves/k256",
    "crypto-bigint": "gate/lez-bench/vendor/crypto-bigint",
    "sha2": "gate/risc0-bench/vendor/sha2-v0.10.9-risczero.0/sha2",
}
pkgs = {p["id"]: p for p in meta["packages"]}
nodes = {n["id"]: n for n in meta["resolve"]["nodes"]}
start = [i for i, p in pkgs.items() if p["name"] == "xmr-lez-guest"]
seen, stack = set(), list(start)
while stack:  # normal (linked) dependencies only
    i = stack.pop()
    if i in seen:
        continue
    seen.add(i)
    for d in nodes[i]["deps"]:
        if any(k["kind"] is None for k in d["dep_kinds"]):
            stack.append(d["pkg"])
bad = []
for name, rel in vendors.items():
    want = os.path.join(root, rel, "Cargo.toml")
    found = [pkgs[i] for i in seen if pkgs[i]["name"] == name]
    if not found:
        bad.append(f"{name}: not in the guests' graph")
    for p in found:
        if os.path.realpath(p["manifest_path"]) != want:
            bad.append(f"{name} {p['version']}: {p['manifest_path']}, not {want}")
        else:
            print(f"build.sh: {name} {p['version']} from {rel}", file=sys.stderr)
if bad:
    sys.exit("build.sh: refusing: not the vendored forks (gate rule 1):\n  " + "\n  ".join(bad))
EOF

# 4. Both guests, risc0-build's flags plus path remapping.
us=$(printf '\037')
flags="-C${us}passes=lower-atomic${us}-C${us}link-arg=-Ttext=0x00200800${us}-C${us}link-arg=--fatal-warnings${us}-C${us}panic=abort${us}--cfg${us}getrandom_backend=\"custom\""
flags="$flags${us}--remap-path-prefix=$root=/xmr-lez-src${us}--remap-path-prefix=$CARGO_HOME=/cargo-home${us}--remap-path-prefix=$target=/xmr-lez-target"
(cd "$root" && env -u RUSTFLAGS -u RUSTUP_TOOLCHAIN \
  RUSTC="$tc/rustc" \
  CC="$HOME/.risc0/cpp/bin/riscv32-unknown-elf-gcc" \
  CFLAGS_riscv32im_risc0_zkvm_elf="-march=rv32im -nostdlib" \
  RISC0_FEATURE_bigint2="" \
  CARGO_ENCODED_RUSTFLAGS="$flags" \
  "$tc/cargo" build --locked --offline --release --target riscv32im-risc0-zkvm-elf \
    --manifest-path "$root/lez/programs/guest/Cargo.toml" --target-dir "$target/guest" \
    --bin xmr_attest --bin xmr_consumer)

# The host tool that computes image ids (risc0-binfmt 3.0.6).
(cd "$root" && env -u CARGO_ENCODED_RUSTFLAGS -u RUSTFLAGS \
  cargo build --locked --offline --release -p xmr-lez-image-id --target-dir "$target/host")

# 5-6. Wrap, measure, record.
for bin in xmr_attest xmr_consumer; do
  cp "$target/guest/riscv32im-risc0-zkvm-elf/release/$bin" "$out/$bin.elf"
  python3 -I "$base/make_program_bin.py" "$out/$bin.elf" "$kernel" "$out/$bin.bin" >&2
  "$target/host/release/xmr-lez-image-id" "$out/$bin.bin" >"$out/$bin.image-id.json"
done
python3 -I - "$out" "$json" "$root" <<'EOF'
import hashlib, json, os, sys
out, path, root = sys.argv[1:4]
programs = {}
for name in ("xmr_attest", "xmr_consumer"):
    elf = open(os.path.join(out, name + ".elf"), "rb").read()
    blob = open(os.path.join(out, name + ".bin"), "rb").read()
    ids = json.load(open(os.path.join(out, name + ".image-id.json")))
    programs[name] = {
        "image_id": ids["image_id"],
        "image_id_words": ids["image_id_words"],
        "image_id_words_hex": ids["image_id_words_hex"],
        "bin": os.path.join(out, name + ".bin"),
        "bin_bytes": len(blob),
        "bin_sha256": hashlib.sha256(blob).hexdigest(),
        "user_elf_bytes": len(elf),
        "user_elf_sha256": hashlib.sha256(elf).hexdigest(),
        "segments": -(-len(elf) // 98304),
    }
B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
def b58encode(b):
    n = int.from_bytes(b, "big")
    s = ""
    while n:
        n, r = divmod(n, 58)
        s = B58[r] + s
    return "1" * (len(b) - len(b.lstrip(b"\0"))) + s
def b58decode(s):
    n = 0
    for c in s:
        n = n * 58 + B58.index(c)
    body = n.to_bytes((n.bit_length() + 7) // 8, "big") if n else b""
    return b"\0" * (len(s) - len(s.lstrip("1"))) + body
def account_id(text):
    # The same forms guest/build.rs accepts: 64 hex digits (optional 0x) or base58.
    t = text[2:] if text.startswith(("0x", "0X")) else text
    if len(t) == 64 and all(c in "0123456789abcdefABCDEF" for c in t):
        raw = bytes.fromhex(t)
    else:
        raw = b58decode(text)
    assert len(raw) == 32, text
    return {"hex": raw.hex(), "base58": b58encode(raw)}
record = {
    "format": "xmr-lez-programs-build/v1-alpha",
    "lez_commit": "347821138182b9daf09b5a8472ef003d959f51b2",
    "policy": os.environ["XMR_LEZ_POLICY"],
    "admin": account_id(os.environ["XMR_LEZ_ADMIN"]),
    "attest_program": account_id(os.environ["XMR_LEZ_ATTEST_PROGRAM"]),
    "build_root": root,
    "programs": programs,
}
# The record is bound to the binaries (review-programs M-1): each guest
# carries its parameters as one stored byte string (guest/build.rs, MARK),
# which must be this build's, so that a binary built with other parameters
# is never recorded under these.
MAGIC = b"XMR-LEZ-PARAMS/1"
mark = (MAGIC + bytes.fromhex(record["admin"]["hex"]) + bytes.fromhex(record["attest_program"]["hex"])
        + {"stage-a": b"S", "development": b"D"}[record["policy"]])
for name in ("xmr_attest", "xmr_consumer"):
    for ext in (".elf", ".bin"):
        blob = open(os.path.join(out, name + ext), "rb").read()
        if blob.count(MAGIC) != 1 or mark not in blob:
            sys.exit(f"build.sh: refusing: {name}{ext} does not carry this build's admin, attest program and policy "
                     "(another build may have written the same target folder); programs.json not written")
record["params_mark"] = mark.hex()
text = json.dumps(record, indent=2) + "\n"
open(path, "w").write(text)
sys.stdout.write(text)
EOF
echo "build.sh: wrote $json" >&2
