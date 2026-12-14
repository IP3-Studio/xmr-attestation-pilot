#!/bin/sh
# Rebuilds the committed ABI v2 guests from source and fails on any
# difference (phase G design 3.7 D16 check 2 and T4; review-security H1
# fixes 1 and 4; review-feasibility M5 fixes 1-3). It is the job of
# .github/workflows/guest-repro.yml, and it runs the same on a developer's
# Mac.
#
#   scripts/ci/guest-repro.sh                   the whole job
#   scripts/ci/guest-repro.sh --compare <work>  only step 6, against the
#                                               builds a run left in <work>
#
# Steps, each from nothing (a fresh work folder; nothing from ~ is used
# except the host Rust that builds rzup and the image-id tool):
#  1. scripts/fetch-third-party.sh: the pinned third-party sources, each
#     checked by its tree SHA-256;
#  2. rzup, pinned: the rzup 0.6.0 crate from crates.io, checked against the
#     SHA-256 below, built with its own Cargo.lock (--locked); then
#     `rzup install rust 1.94.1` and `rzup install cpp 2024.1.5` into a fresh
#     RISC0_HOME, with a fresh HOME, RUSTUP_HOME and CARGO_HOME;
#  3. the two rzup archives, downloaded from the URLs in MANIFEST.json and
#     checked against its sha256s, which must also equal the pins below (a
#     toolchain change is then a visible change to this reviewed script, not
#     only to the manifest that ships beside the binaries);
#  4. `cargo fetch --locked` (rzup's cargo) of lez/programs and of
#     lez/programs/image-id into a fresh, empty CARGO_HOME;
#  5. lez/programs/build.sh (v2) for development, then stage-a, each in its
#     own build root; build.sh checks every file of the installed toolchains
#     against the archives of step 3 and builds offline with --locked;
#  6. compares, and fails on any difference: each rebuilt .bin against the
#     committed prebuilt/v2 file (sha256 and cmp) and against MANIFEST.json
#     (sha256, size, image id and words, user ELF size and sha256, segments,
#     mark); the archives' and the v1compat kernel's sha256s and the LEZ
#     commit; the guest source tree hash (source_tree_hash.py); the
#     third-party pins; expected_images.rs (gen_expected_images.py --check);
#     and that prebuilt/v2 holds no other .bin.
#
# No Linux rebuild: the rzup toolchain's prebuilt riscv32 std embeds paths of
# the host it was built on, and the Linux and macOS toolchains were built
# separately, so a Linux build gives other bytes and other image ids from
# identical sources (review-feasibility M5). This script refuses anything but
# macOS on arm64, the host the committed guests were built on.
#
# Environment:
#   XMR_REPRO_WORK  the work folder [$RUNNER_TEMP or $TMPDIR, /xmr-guest-repro];
#                   it must not exist or be empty, and must be outside the
#                   repository. About 3 GB.
#   GITHUB_TOKEN    passed to rzup only (it reads releases through GitHub's
#                   API, which rate-limits anonymous callers); read-only in CI.
#   RUSTUP_TOOLCHAIN, RUSTUP_HOME  the host Rust for rzup and image-id.
#   GITHUB_STEP_SUMMARY  if set, the result table is appended to it.
set -eu
here=$(cd "$(dirname "$0")" && pwd -P)
repo=$(cd "$here/../.." && pwd -P)
v2="$repo/lez/programs/prebuilt/v2"
manifest="$v2/MANIFEST.json"

# The pins. Change them only together with MANIFEST.json, after the
# two-environment reproduction of design 3.7 (P05).
RZUP_VERSION=0.6.0
RZUP_CRATE_SHA256=385b000c618d63c86a337b2b395c6139f9b8769c3efe2cda2962ab24fc2ce0aa
RUST_VERSION=1.94.1
RUST_ARCHIVE=rust-toolchain-aarch64-apple-darwin.tar.gz
RUST_URL=https://github.com/risc0/rust/releases/download/r0.1.94.1/rust-toolchain-aarch64-apple-darwin.tar.gz
RUST_SHA256=98e3a91ff4a709814e04aaeb92757731a01bd0e8f0f864a5ec19b528a22f7955
CPP_VERSION=2024.1.5
CPP_ARCHIVE=riscv32im-osx-arm64.tar.xz
CPP_URL=https://github.com/risc0/toolchain/releases/download/2024.01.05/riscv32im-osx-arm64.tar.xz
CPP_SHA256=d4f985fba0d7de315750168453cffaa4db9bea344e7e2bc3163b07e6d113ccd6
POLICIES="development stage-a"

log() { echo "guest-repro: $*" >&2; }
die() { echo "guest-repro: FAILED: $*" >&2; exit 1; }
sha256() { shasum -a 256 "$1" | cut -d' ' -f1; }

compare_only=
case "${1:-}" in
  "") ;;
  --compare) [ -n "${2:-}" ] || { echo "usage: $0 [--compare <work>]" >&2; exit 2; }; compare_only=$2 ;;
  -h|--help) sed -n '2,50p' "$0"; exit 0 ;;
  *) echo "usage: $0 [--compare <work>]" >&2; exit 2 ;;
esac

[ "$(uname -s)" = Darwin ] && [ "$(uname -m)" = arm64 ] \
  || die "this job runs only on macOS arm64 (no Linux rebuild: review-feasibility M5)"
[ -f "$manifest" ] || die "no $manifest"

if [ -n "$compare_only" ]; then
  work=$(cd "$compare_only" && pwd -P)
else
  work=${XMR_REPRO_WORK:-${RUNNER_TEMP:-${TMPDIR:?set TMPDIR or XMR_REPRO_WORK}}/xmr-guest-repro}
  if [ -e "$work" ] && [ -n "$(ls -A "$work")" ]; then
    die "the work folder $work is not empty; give a fresh one (XMR_REPRO_WORK)"
  fi
  case "$work" in /*) ;; *) die "the work folder $work must be an absolute path" ;; esac
  # Checked before anything is created: its parent must exist.
  parent=$(cd "$(dirname "$work")" 2>/dev/null && pwd -P) || die "the parent of $work does not exist"
  canon="$parent/$(basename "$work")"
  case "$canon/" in "$repo"/*) die "the work folder $canon is inside the repository" ;; esac
  case "$repo/" in "$canon"/*) die "the work folder $canon holds the repository" ;; esac
  mkdir -p "$work"
  chmod 700 "$work"
  work=$(cd "$work" && pwd -P)
fi

# The host Rust (rustup) that builds rzup and, inside build.sh, the image-id
# tool; captured before HOME is replaced below.
host_rustup=${RUSTUP_HOME:-$HOME/.rustup}

fresh_home="$work/home"        # HOME for rzup and the builds
risc0="$work/risc0"            # RISC0_HOME: the fresh rzup install
cargo_home="$work/cargo-home"  # CARGO_HOME of the guest builds: only cargo fetch fills it
rust_dir="$risc0/toolchains/v$RUST_VERSION-rust-aarch64-apple-darwin"
tc="$rust_dir/bin"

if [ -z "$compare_only" ]; then
  log "work folder $work"
  mkdir -p "$fresh_home" "$risc0" "$cargo_home" "$work/archives" "$work/tmp" "$work/out" "$work/logs"

  # 1. Third-party sources.
  log "1. scripts/fetch-third-party.sh"
  XMR_FETCH_CACHE="$work/fetch-cache" TMPDIR="$work/tmp" /bin/sh "$repo/scripts/fetch-third-party.sh"

  # 2. rzup, pinned by the crate's SHA-256, built from its own lock.
  log "2. rzup $RZUP_VERSION"
  crate="$work/rzup-$RZUP_VERSION.crate"
  curl -fsSL --proto '=https' -o "$crate" "https://static.crates.io/crates/rzup/rzup-$RZUP_VERSION.crate"
  got=$(sha256 "$crate")
  [ "$got" = "$RZUP_CRATE_SHA256" ] || die "rzup-$RZUP_VERSION.crate has sha256 $got, pinned $RZUP_CRATE_SHA256"
  mkdir -p "$work/rzup-src"
  tar -xzf "$crate" -C "$work/rzup-src"
  CARGO_HOME="$work/host-cargo-home" RUSTUP_HOME="$host_rustup" \
    cargo install --locked --path "$work/rzup-src/rzup-$RZUP_VERSION" \
      --root "$work/rzup" --target-dir "$work/rzup-target" >"$work/logs/rzup-build.log" 2>&1 \
    || { tail -40 "$work/logs/rzup-build.log" >&2; die "could not build rzup $RZUP_VERSION"; }
  rzup="$work/rzup/bin/rzup"
  [ "$("$rzup" --version)" = "rzup $RZUP_VERSION" ] || die "rzup reports $("$rzup" --version), not $RZUP_VERSION"
  # Everything rzup writes stays in the work folder: its own HOME, RUSTUP_HOME
  # (it links a "risc0" toolchain there) and CARGO_HOME, so the developer's
  # ~/.risc0, ~/.rustup and GitHub CLI login are never read or changed.
  for c in "rust $RUST_VERSION" "cpp $CPP_VERSION"; do
    # shellcheck disable=SC2086
    env HOME="$fresh_home" RISC0_HOME="$risc0" RUSTUP_HOME="$fresh_home/.rustup" \
      CARGO_HOME="$fresh_home/.cargo" "$rzup" install $c \
      || die "rzup install $c"
  done

  # 3. The archives rzup installs from (rzup deletes its own copies).
  log "3. the rzup archives"
  python3 -I - "$manifest" "$RZUP_VERSION" \
    rust "$RUST_VERSION" "$RUST_ARCHIVE" "$RUST_URL" "$RUST_SHA256" \
    cpp "$CPP_VERSION" "$CPP_ARCHIVE" "$CPP_URL" "$CPP_SHA256" <<'EOF'
import json, sys
manifest, rzup_version, args = sys.argv[1], sys.argv[2], sys.argv[3:]
m = json.load(open(manifest))["build_inputs"]["rzup"]
bad = []
if m.get("rzup_version") != rzup_version:
    bad.append(f"rzup_version {m.get('rzup_version')!r}, pinned {rzup_version!r}")
for i in range(0, len(args), 5):
    comp, version, archive, url, digest = args[i:i + 5]
    got = m.get(comp, {})
    for key, want in (("version", version), ("archive", archive), ("url", url), ("archive_sha256", digest)):
        if got.get(key) != want:
            bad.append(f"{comp}.{key} {got.get(key)!r}, pinned {want!r}")
if bad:
    sys.exit("guest-repro: FAILED: MANIFEST.json build_inputs.rzup differs from this script's pins:\n  " + "\n  ".join(bad))
EOF
  for c in "$RUST_ARCHIVE $RUST_URL $RUST_SHA256" "$CPP_ARCHIVE $CPP_URL $CPP_SHA256"; do
    # shellcheck disable=SC2086
    set -- $c
    curl -fsSL --proto '=https' -o "$work/archives/$1" "$2"
    got=$(sha256 "$work/archives/$1")
    [ "$got" = "$3" ] || die "$1 has sha256 $got; MANIFEST.json and the pin say $3"
    log "   $1 sha256 $got ok"
  done

  # 4. The crates, into the fresh CARGO_HOME, with rzup's cargo.
  log "4. cargo fetch --locked into $cargo_home"
  [ -z "$(ls -A "$cargo_home")" ] || die "$cargo_home is not empty"
  for m in "$repo/lez/programs/Cargo.toml" "$repo/lez/programs/image-id/Cargo.toml"; do
    env -u RUSTFLAGS -u RUSTUP_TOOLCHAIN HOME="$fresh_home" CARGO_HOME="$cargo_home" \
      RUSTC="$tc/rustc" "$tc/cargo" fetch --locked --manifest-path "$m"
  done

  # 5. The builds, one policy at a time (the runner has 3 cores, 7 GB).
  for policy in $POLICIES; do
    log "5. build.sh v2, $policy"
    base="$work/build-$policy"
    mkdir -p "$base"
    chmod 700 "$base"
    env HOME="$fresh_home" RISC0_HOME="$risc0" CARGO_HOME="$cargo_home" \
      RUSTUP_HOME="$host_rustup" TMPDIR="$work/tmp" \
      XMR_LEZ_POLICY="$policy" \
      XMR_LEZ_RZUP_RUST_ARCHIVE="$work/archives/$RUST_ARCHIVE" \
      XMR_LEZ_RZUP_CPP_ARCHIVE="$work/archives/$CPP_ARCHIVE" \
      XMR_LEZ_BUILD_ROOT="$base/src" \
      /bin/sh "$repo/lez/programs/build.sh" "$work/out/$policy.programs.json" \
      >"$work/logs/build-$policy.log" 2>&1 \
      || { tail -60 "$work/logs/build-$policy.log" >&2; die "build.sh $policy"; }
    log "   $policy built"
  done
fi

# 6. Compare. Every check runs; any failure fails the job.
log "6. compare with prebuilt/v2 and MANIFEST.json"
tree=$(python3 -I "$v2/source_tree_hash.py" "$repo")
set +e
expected_check=$(python3 -I "$v2/gen_expected_images.py" --check 2>&1)
expected_status=$?
set -e
python3 -I - "$repo" "$manifest" "$work" "$tree" "$expected_status" "$expected_check" \
  "$RUST_SHA256" "$CPP_SHA256" "${GITHUB_STEP_SUMMARY:-}" <<'EOF'
import hashlib, json, os, re, sys
(repo, manifest_path, work, tree, expected_status, expected_check,
 rust_sha, cpp_sha, summary_path) = sys.argv[1:10]
m = json.load(open(manifest_path))
v2 = os.path.dirname(manifest_path)
rows, failed = [], 0

def check(what, ok, detail=""):
    global failed
    rows.append((what, ok, detail))
    if not ok:
        failed += 1

def sha(path):
    return hashlib.sha256(open(path, "rb").read()).hexdigest()

# The guest source tree: the committed binaries were built from this tree.
t = json.loads(tree)
want = m["build_inputs"]["guest_source_tree"]
check("guest source tree hash", t["sha256"] == want["sha256"] and t["files"] == want["files"],
      f"{t['sha256']} ({t['files']} files); manifest {want['sha256']} ({want['files']} files)")

# The third-party pins in the manifest are the ones fetch-third-party.sh used.
pins = {}
text = open(os.path.join(repo, "scripts/fetch-third-party.sh")).read()
for line in text.split("SOURCES='", 1)[1].split("'", 1)[0].splitlines():
    if line.strip():
        name, gh, commit, tarsha, treesha, dests = line.split("|")
        pins[name] = (gh, commit, treesha)
for s in m["build_inputs"]["third_party_sources"]:
    got = pins.get(s["name"])
    check(f"third-party pin {s['name']}", got == (s["github"], s["commit"], s["tree_sha256"]),
          f"fetch-third-party.sh {got}; manifest {(s['github'], s['commit'], s['tree_sha256'])}")

# prebuilt/v2 holds exactly the manifest's binaries.
listed = {p["file"] for pol in m["programs"].values() for p in pol.values()}
found = set()
for top, dirs, files in os.walk(v2):
    for f in files:
        if f.endswith(".bin"):
            found.add(os.path.relpath(os.path.join(top, f), v2))
check("prebuilt/v2 holds only the manifest's .bin files", found == listed,
      f"found {sorted(found)}; manifest {sorted(listed)}")

# expected_images.rs is generated from this manifest.
check("expected_images.rs = gen_expected_images.py --check", expected_status == "0", expected_check.strip())

for policy, programs in sorted(m["programs"].items()):
    rec_path = os.path.join(work, "out", f"{policy}.programs.json")
    if not os.path.isfile(rec_path):
        check(f"{policy}: rebuilt", False, f"no {rec_path}")
        continue
    r = json.load(open(rec_path))
    check(f"{policy}: build record", r.get("format") == "xmr-lez-programs-build/v2" and r.get("policy") == policy
          and r.get("programs_abi") == m["programs_abi"], f"{r.get('format')} {r.get('policy')} {r.get('programs_abi')}")
    check(f"{policy}: LEZ commit", r.get("lez_commit") == m["lez_commit"], f"{r.get('lez_commit')}")
    for comp, pin in (("rust", rust_sha), ("cpp", cpp_sha)):
        got = r["rzup"][comp]["archive_sha256"]
        check(f"{policy}: rzup {comp} archive sha256", got == pin == m["build_inputs"]["rzup"][comp]["archive_sha256"], got)
    got = r.get("v1compat_kernel_sha256")
    check(f"{policy}: v1compat kernel sha256", got == m["build_inputs"]["v1compat_kernel"]["sha256"], f"{got}")
    for name, want in sorted(programs.items()):
        built = r["programs"].get(name)
        label = f"{policy}/{name}"
        if built is None:
            check(f"{label}: rebuilt", False, "not in the build record")
            continue
        rebuilt = open(built["bin"], "rb").read()
        committed_path = os.path.join(v2, want["file"])
        committed = open(committed_path, "rb").read() if os.path.isfile(committed_path) else None
        rsha = hashlib.sha256(rebuilt).hexdigest()
        check(f"{label}: rebuilt .bin = committed .bin (bytes)", committed is not None and rebuilt == committed,
              f"rebuilt {rsha}; committed {hashlib.sha256(committed).hexdigest() if committed else 'missing'}")
        check(f"{label}: .bin sha256 = manifest", rsha == want["sha256"] == built["bin_sha256"],
              f"rebuilt {rsha}; manifest {want['sha256']}")
        pairs = [("bytes", built["bin_bytes"], want["bytes"]),
                 ("image id", built["image_id"], want["image_id"]),
                 ("image id words", built["image_id_words"], want["image_id_words"]),
                 ("user ELF bytes", built["user_elf_bytes"], want["user_elf_bytes"]),
                 ("user ELF sha256", built["user_elf_sha256"], want["user_elf_sha256"]),
                 ("segments", built["segments"], want["segments"]),
                 ("mark", r["params_mark"], want["mark_hex"])]
        for what, a, b in pairs:
            check(f"{label}: {what} = manifest", a == b, f"rebuilt {a}; manifest {b}")
        check(f"{label}: mark text", bytes.fromhex(want["mark_hex"]) == want["mark"].encode()
              and rebuilt.count(want["mark"].encode()) == 1, want["mark"])

width = max(len(w) for w, _, _ in rows)
for what, ok, detail in rows:
    print(f"{'ok  ' if ok else 'FAIL'} {what.ljust(width)}  {detail if not ok else ''}".rstrip())
print(f"guest-repro: {len(rows) - failed} of {len(rows)} checks passed, {failed} failed")
if summary_path:
    with open(summary_path, "a") as f:
        f.write("## Guest reproduction (macOS)\n\n")
        f.write(f"{len(rows) - failed} of {len(rows)} checks passed, {failed} failed.\n\n| | Check | Detail |\n|---|---|---|\n")
        for what, ok, detail in rows:
            f.write(f"| {'ok' if ok else '**FAIL**'} | {what} | {detail.replace('|', '/') if not ok else ''} |\n")
        f.write("\nNo Linux rebuild: expected to differ (review-feasibility M5).\n")
sys.exit(1 if failed else 0)
EOF
log "the committed guests are reproduced byte for byte"
