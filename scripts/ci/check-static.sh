#!/usr/bin/env bash
# Static checks of one platform's built .lgx (design 4.1 step 3, D18, T5;
# review-feasibility M1, M2, M6; review-security L8). N05.
#
# Nothing from the package is executed: the Linux Nix sandbox has no
# /lib64 interpreter (RF M2), so `--version` runs are runner steps, not here.
# The only programs run are host tools: the pinned `lgx`, the Nix-built
# `xmr-lez-image-id`, llvm-nm / llvm-readelf / llvm-objdump, jq, python3.
#
# Usage:
#   check-static.sh --lgx FILE --variant NAME --version V \
#                   --expected-images crates/xmr-lez-admin/src/expected_images.rs \
#                   --out DIR [--work DIR]
#   check-static.sh --self-test    (check 10: the version comparison, and the
#                                   scan of recorded Linux ELF version info)
#
# Tools are taken from PATH: lgx, xmr-lez-image-id, jq, python3, llvm-nm,
# llvm-readelf, llvm-objdump, sha256sum (or shasum).
#
# Every check runs, each prints PASS or FAIL (WARN for the warning gates), and
# the script exits 1 if any check failed. DIR receives report.txt, sha256s.txt
# (every shipped file after bundling, so Monero's "after" hashes too: N04 F2),
# sizes.json, glibc.txt and symbols.txt.
set -eEuo pipefail
export LC_ALL=C

die() { echo "check-static: $*" >&2; exit 2; }

# Never end silently. In CI1 a command that failed under set -e ended the
# script with exit 1 and no FAIL line. Now any stop before the summary line
# prints a FAIL line with the exit status, and the line and command that
# failed when bash knows them. The exit status stays as it was.
stopped_at="" finished="" self_dir=""
trap 'stopped_at="line $LINENO: $BASH_COMMAND"' ERR
on_exit() {
  local rc=$? at
  [ -z "$self_dir" ] || rm -rf "$self_dir"
  if [ "$rc" != 0 ] && [ -z "$finished" ]; then
    at=${stopped_at//$'\n'/ }
    echo "FAIL check-static stopped early, exit $rc${at:+, at ${at:0:300}}" | tee -a "${report:-/dev/null}"
  fi
}
trap on_exit EXIT

# The Linux floor (design Q7, R5-D1): glibc 2.39, so Ubuntu 24.04+, Debian
# 13+, Fedora 40+. The Rust programs and LEZ's sequencer_service need
# GLIBC_2.39 (nixpkgs' glibc 2.40; CI2's check 10). Check 10 fails on any
# GLIBC_ symbol version above it.
GLIBC_FLOOR=2.39
# ver_gt A B: true when version A (dotted numbers) is above version B.
ver_gt() {
  [ "$1" != "$2" ] &&
    [ "$(printf '%s\n%s\n' "$1" "$2" | sort -t. -k1,1n -k2,2n -k3,3n | tail -1)" = "$1" ]
}
# highest PREFIX FILE: the highest version after PREFIX (GLIBC_ or GLIBCXX_)
# in FILE, or nothing. grep exits 1 when nothing matches, which is not an
# error here; any other grep failure still is.
highest() {
  { grep -o "$1[0-9][0-9.]*" "$2" || [ $? = 1 ]; } | sed "s/^$1//" | sort -t. -k1,1n -k2,2n -k3,3n | tail -1
}
# glibc_scan FILE: sets g and x to the highest GLIBC_ and GLIBCXX_ versions
# named in FILE (`llvm-readelf --version-info` output), each "none" when
# there is none. Both cases are normal (CI1): a Rust program needs no
# GLIBCXX_, and a static or relocatable ELF has no version info at all.
# Check 10 and the self-test call it the same way, under set -e.
glibc_scan() {
  g=$(highest GLIBC_ "$1")
  x=$(highest GLIBCXX_ "$1")
  g=${g:-none} x=${x:-none}
}
# over_floor G: G, a version or "none", is above the floor.
over_floor() { [ "$1" != none ] && ver_gt "$1" "$GLIBC_FLOOR"; }
# Recorded `llvm-readelf --version-info` output of real Linux ELFs, for the
# self-test of check 10. Excerpts from nixpkgs' x86_64-linux glibc 2.40-66
# and gcc 14.3.0 (lib), except the case marked as made up.
fixtures() {
  # libgcc_s.so.1: GLIBC_ and no GLIBCXX_, the case that ended CI1's check.
  cat > "$1/libgcc_s.so.1" <<'EOF'
Version needs section '.gnu.version_r' contains 2 entries:
 Addr: 00000000000035e0  Offset: 0x0035e0  Link: 4 (.dynstr)
  0x0000: Version: 1  File: ld-linux-x86-64.so.2  Cnt: 1
  0x0010:   Name: GLIBC_2.3  Flags: none  Version: 20
  0x0020: Version: 1  File: libc.so.6  Cnt: 5
  0x0030:   Name: GLIBC_2.35  Flags: none  Version: 22
  0x0040:   Name: GLIBC_2.14  Flags: none  Version: 21
  0x0050:   Name: GLIBC_2.34  Flags: none  Version: 19
  0x0060:   Name: GLIBC_2.3.2  Flags: none  Version: 18
  0x0070:   Name: GLIBC_2.2.5  Flags: none  Version: 17
EOF
  # crt1.o: no version sections, so llvm-readelf prints nothing.
  : > "$1/crt1.o"
  # libstdc++.so.6.0.33: both; GLIBC_ up to 2.38, under the floor.
  cat > "$1/libstdc++.so.6" <<'EOF'
  0x0494: Rev: 1  Flags: none  Index: 34  Cnt: 2  Name: GLIBCXX_3.4.32
  0x04b0: Parent 1: GLIBCXX_3.4.31
  0x04b8: Rev: 1  Flags: none  Index: 35  Cnt: 2  Name: GLIBCXX_3.4.33
  0x04d4: Parent 1: GLIBCXX_3.4.32
Version needs section '.gnu.version_r' contains 4 entries:
  0x0090: Version: 1  File: libc.so.6  Cnt: 15
  0x00a0:   Name: GLIBC_2.14  Flags: none  Version: 74
  0x00b0:   Name: GLIBC_2.38  Flags: none  Version: 73
  0x0150:   Name: GLIBC_2.36  Flags: none  Version: 57
  0x0180:   Name: GLIBC_2.2.5  Flags: none  Version: 54
EOF
  # libc.so.6: defines GLIBC_2.39, the floor itself.
  cat > "$1/libc.so.6" <<'EOF'
Version definition section '.gnu.version_d' contains 41 entries:
  0x0524: Rev: 1  Flags: none  Index: 38  Cnt: 2  Name: GLIBC_2.38
  0x0540: Parent 1: GLIBC_2.36
  0x0548: Rev: 1  Flags: none  Index: 39  Cnt: 2  Name: GLIBC_2.39
  0x0564: Parent 1: GLIBC_2.38
  0x056c: Rev: 1  Flags: none  Index: 40  Cnt: 2  Name: GLIBC_ABI_DT_RELR
  0x0590: Rev: 1  Flags: none  Index: 41  Cnt: 1  Name: GLIBC_PRIVATE
EOF
  # libmvec.so.1: needs GLIBC_2.39, as CI2's Rust programs and
  # sequencer_service do. The floor itself: it passes (R5-D1).
  cat > "$1/libmvec.so.1" <<'EOF'
Version needs section '.gnu.version_r' contains 3 entries:
  0x0000: Version: 1  File: ld-linux-x86-64.so.2  Cnt: 1
  0x0010:   Name: GLIBC_PRIVATE  Flags: none  Version: 11
  0x0020: Version: 1  File: libc.so.6  Cnt: 3
  0x0030:   Name: GLIBC_2.36  Flags: none  Version: 13
  0x0040:   Name: GLIBC_ABI_DT_RELR  Flags: none  Version: 12
  0x0050:   Name: GLIBC_2.2.5  Flags: none  Version: 10
  0x0060: Version: 1  File: libm.so.6  Cnt: 6
  0x0070:   Name: GLIBC_2.32  Flags: none  Version: 9
  0x0080:   Name: GLIBC_2.35  Flags: none  Version: 8
  0x0090:   Name: GLIBC_2.39  Flags: none  Version: 7
  0x00a0:   Name: GLIBC_2.29  Flags: none  Version: 6
EOF
  # libm.so.6: defines GLIBC_2.40, above the floor.
  cat > "$1/libm.so.6" <<'EOF'
Version definition section '.gnu.version_d' contains 18 entries:
  0x020c: Rev: 1  Flags: none  Index: 16  Cnt: 2  Name: GLIBC_2.38
  0x0228: Parent 1: GLIBC_2.35
  0x0230: Rev: 1  Flags: none  Index: 17  Cnt: 2  Name: GLIBC_2.39
  0x024c: Parent 1: GLIBC_2.38
  0x0254: Rev: 1  Flags: none  Index: 18  Cnt: 2  Name: GLIBC_2.40
  0x0270: Parent 1: GLIBC_2.39
Version needs section '.gnu.version_r' contains 2 entries:
  0x0020: Version: 1  File: libc.so.6  Cnt: 5
  0x0030:   Name: GLIBC_2.36  Flags: none  Version: 24
EOF
  # Made up: GLIBCXX_ and no GLIBC_.
  cat > "$1/cxx-only.so" <<'EOF'
Version needs section '.gnu.version_r' contains 1 entries:
  0x0000: Version: 1  File: libstdc++.so.6  Cnt: 1
  0x0010:   Name: GLIBCXX_3.4  Flags: none  Version: 2
EOF
}
self_test() {
  local bad=0 a b want got f g x
  # A B want: "y" when A is above B. 2.39 above 2.38 is the case VD-5 found.
  while read -r a b want; do
    if ver_gt "$a" "$b"; then got=y; else got=n; fi
    [ "$got" = "$want" ] || { echo "FAIL self-test: ver_gt $a $b gave $got, want $want"; bad=1; }
  done <<'CASES'
2.39 2.38 y
2.40 2.38 y
3.0 2.38 y
2.38 2.38 n
2.34 2.38 n
2.4 2.38 n
2.17 2.38 n
2.2.5 2.38 n
2.38.1 2.38 y
2.40 2.39 y
2.39 2.39 n
2.39.1 2.39 y
CASES
  # The floor is 2.39 (R5-D1): GLIBC_2.39 passes (CI2's programs need it,
  # and the 2.38 floor failed them), GLIBC_2.40 fails.
  ver_gt "2.40" "$GLIBC_FLOOR" || { echo "FAIL self-test: floor $GLIBC_FLOOR lets GLIBC_2.40 through"; bad=1; }
  ver_gt "2.39" "$GLIBC_FLOOR" && { echo "FAIL self-test: floor $GLIBC_FLOOR refuses GLIBC_2.39"; bad=1; }
  # Check 10 on the fixtures: FILE, then G and X as glibc.txt records them,
  # then "y" when G is above the floor. Before the CI1 fix, the first two
  # cases ended the script here with exit 1 and no message. On the 2.38
  # floor, libc.so.6 and libmvec.so.1 give "y" (CI2's failure).
  self_dir=$(mktemp -d "${TMPDIR:-/tmp}/check-static-self-test.XXXXXX")
  fixtures "$self_dir"
  while read -r f a b want; do
    glibc_scan "$self_dir/$f"
    if over_floor "$g"; then got=y; else got=n; fi
    [ "$g $x $got" = "$a $b $want" ] || { echo "FAIL self-test: check 10 on $f gave GLIBC_$g GLIBCXX_$x ($got), want GLIBC_$a GLIBCXX_$b ($want)"; bad=1; }
  done <<'CASES'
libgcc_s.so.1 2.35 none n
crt1.o none none n
libstdc++.so.6 2.38 3.4.33 n
libc.so.6 2.39 none n
libmvec.so.1 2.39 none n
libm.so.6 2.40 none y
cxx-only.so none 3.4 n
CASES
  if [ "$bad" != 0 ]; then finished=1; exit 1; fi
  echo "check-static: self-test passed (GLIBC floor $GLIBC_FLOOR; check 10 on 7 fixtures, 6 recorded from real ELFs)"
}
if [ "${1:-}" = --self-test ]; then self_test; exit 0; fi

lgx_file="" variant="" version="" expected_rs="" out="" work=""
while [ $# -gt 0 ]; do
  case "$1" in
    --lgx) lgx_file=$2; shift 2 ;;
    --variant) variant=$2; shift 2 ;;
    --version) version=$2; shift 2 ;;
    --expected-images) expected_rs=$2; shift 2 ;;
    --out) out=$2; shift 2 ;;
    --work) work=$2; shift 2 ;;
    *) die "unknown argument $1" ;;
  esac
done
[ -f "$lgx_file" ] || die "--lgx FILE is required"
[ -n "$variant" ] || die "--variant is required"
[ -n "$version" ] || die "--version is required"
[ -f "$expected_rs" ] || die "--expected-images FILE is required"
[ -n "$out" ] || die "--out DIR is required"
for t in lgx xmr-lez-image-id jq python3 llvm-nm llvm-readelf llvm-objdump; do
  command -v "$t" >/dev/null || die "$t not on PATH"
done
if command -v sha256sum >/dev/null; then sha() { sha256sum "$@"; }; else sha() { shasum -a 256 "$@"; }; fi

mkdir -p "$out"
[ -n "$work" ] || work=$(mktemp -d)
mkdir -p "$work"
report="$out/report.txt"
: > "$report"
fails=0 warns=0
pass() { echo "PASS $*" | tee -a "$report"; }
fail() { echo "FAIL $*" | tee -a "$report"; fails=$((fails + 1)); }
warn() { echo "WARN $*" | tee -a "$report"; warns=$((warns + 1)); }
note() { echo "     $*" | tee -a "$report"; }

# The nine programs (design D9) and the data files every variant carries.
programs="xmr-pilot xmr-observer xmr-coordinator xmr-lez-relayer xmr-lez-admin sequencer_service wallet monerod monero-wallet-rpc"
guests="development/xmr_attest.bin development/xmr_consumer.bin stage-a/xmr_attest.bin stage-a/xmr_consumer.bin"
datafiles="metadata.json LICENSE-MIT LICENSE-APACHE LICENSE.monero LICENSE.lez THIRD-PARTY-NOTICES.txt"
datafiles="$datafiles programs/MANIFEST.json monero/SOURCE monero/files.sha256 monero/monero-hashes.txt qml/Main.qml"

case "$variant" in
  darwin-arm64) objfmt=macho ;;
  linux-amd64|linux-arm64) objfmt=elf ;;
  *) die "unknown variant $variant (darwin-arm64, linux-amd64, linux-arm64)" ;;
esac

echo "check-static: $(basename "$lgx_file"), variant $variant, version $version" | tee -a "$report"

# ---- 1. The package: lgx verify, manifest, root layout --------------------
if lgx verify "$lgx_file" > "$work/verify.txt" 2>&1; then
  pass "lgx verify: $(head -1 "$work/verify.txt")"
else
  fail "lgx verify: $(tr '\n' ' ' < "$work/verify.txt")"
fi

# The archive's own entries (type, mode, size, name), read from the tar
# headers: extraction applies a umask, so modes are checked here, not on disk.
python3 -I - "$lgx_file" > "$work/entries.tsv" <<'PY'
import sys, tarfile
with tarfile.open(sys.argv[1], "r:gz") as t:
    for m in t.getmembers():
        kind = "d" if m.isdir() else "f" if m.isreg() else "l" if m.issym() else "h" if m.islnk() else "x"
        name = m.name[2:] if m.name.startswith("./") else m.name
        name = name.rstrip("/")
        print(f"{kind}\t{m.mode & 0o7777:04o}\t{m.size}\t{name}\t{m.linkname}")
PY

manifest_json=$(python3 -I - "$lgx_file" <<'PY'
import sys, tarfile
with tarfile.open(sys.argv[1], "r:gz") as t:
    for m in t.getmembers():
        if m.name in ("manifest.json", "./manifest.json"):
            sys.stdout.write(t.extractfile(m).read().decode())
PY
)
m_name=$(jq -r .name <<<"$manifest_json")
m_version=$(jq -r .version <<<"$manifest_json")
m_variants=$(jq -r '.main | keys | join(",")' <<<"$manifest_json")
m_main=$(jq -r --arg v "$variant" '.main[$v] // ""' <<<"$manifest_json")
if [ "$m_name" = xmr_attestation_alpha ] && [ "$m_version" = "$version" ] && [ "$m_variants" = "$variant" ] && [ -n "$m_main" ]; then
  pass "manifest: name $m_name, version $m_version, one variant $m_variants, main $m_main"
else
  fail "manifest: name '$m_name', version '$m_version' (want $version), variants '$m_variants' (want $variant), main '$m_main'"
fi

bad_root=$(awk -F'\t' -v v="variants/$variant" '
  $4 == "manifest.json" || $4 == "assets" || $4 ~ /^assets\// || $4 == "variants" || $4 == v || index($4, v "/") == 1 { next }
  { print $4 }' "$work/entries.tsv")
if [ -z "$bad_root" ]; then pass "root layout: manifest.json, assets/, variants/$variant/ only"
else fail "root layout: unexpected entries: $(echo $bad_root)"; fi

# Extract the variant with the pinned lgx.
rm -rf "$work/x"
lgx extract "$lgx_file" --variant "$variant" --output "$work/x" > "$work/extract.txt" 2>&1 \
  || { cat "$work/extract.txt" >&2; die "lgx extract failed"; }
V="$work/x/$variant"
[ -d "$V" ] || die "lgx extract gave no $V"

# Variant entries, relative to the variant folder.
awk -F'\t' -v v="variants/$variant/" 'index($4, v) == 1 { sub(v, "", $4); print }' OFS='\t' "$work/entries.tsv" > "$work/variant.tsv"

# ---- 2. File list -----------------------------------------------------------
missing=""
has() { awk -F'\t' -v n="$1" '$1 == "f" && $4 == n { f = 1 } END { exit !f }' "$work/variant.tsv"; }
for f in $programs "$m_main" $datafiles; do has "$f" || missing="$missing $f"; done
for g in $guests; do has "programs/$g" || missing="$missing programs/$g"; done
# Allowed besides the required set: the bundled libraries at the top
# (nix-bundle-dir), the view's qml/ and its src/icons/, and the folders.
unexpected=$(awk -F'\t' -v progs="$programs" -v main="$m_main" -v data="$datafiles" -v guests="$guests" '
  BEGIN { n = split(progs " " main " " data, a, /[ \n]+/); for (i = 1; i <= n; i++) ok[a[i]] = 1
          n = split(guests, g, / /); for (i = 1; i <= n; i++) ok["programs/" g[i]] = 1 }
  $1 == "d" && ($4 == "programs" || $4 == "programs/development" || $4 == "programs/stage-a" || $4 == "monero" || $4 == "qml" || $4 == "src" || $4 == "src/icons") { next }
  $1 == "f" && ($4 in ok) { next }
  $1 == "f" && $4 ~ /^lib[^\/]*\.(dylib|so(\.[0-9.]+)?)$/ { next }
  $1 == "f" && $4 ~ /^qml\/[^\/]+$/ { next }
  $1 == "f" && $4 ~ /^src\/icons\/[^\/]+\.png$/ { next }
  $1 == "l" && $4 ~ /^lib[^\/]*\.so(\.[0-9.]+)?$/ && $5 !~ /\// { next }
  { print $1 " " $4 }' "$work/variant.tsv")
nfiles=$(awk -F'\t' '$1 == "f"' "$work/variant.tsv" | wc -l | tr -d ' ')
if [ -z "$missing" ] && [ -z "$unexpected" ]; then
  pass "file list: $nfiles files; the 9 programs, $m_main, 4 guests, MANIFEST.json, licences, notices, metadata, Monero provenance, qml/Main.qml present; nothing unexpected"
else
  [ -z "$missing" ] || fail "file list: missing:$missing"
  [ -z "$unexpected" ] || fail "file list: unexpected: $(echo $unexpected)"
fi
awk -F'\t' '$1 == "f" && $4 ~ /^lib/ { print "     bundled library: " $4 }' "$work/variant.tsv" | tee -a "$report"

# ---- 3. Exec bits (from the archive headers) -------------------------------
# Programs, the plugin and the bundled libraries: exactly 0755. Every other
# file: 0644. Folders: 0755.
modes_bad=$(awk -F'\t' -v progs="$programs" -v main="$m_main" '
  BEGIN { n = split(progs " " main, a, / /); for (i = 1; i <= n; i++) x[a[i]] = 1 }
  $1 == "d" { if ($2 != "0755") print $4 " " $2 " (folder, want 0755)"; next }
  $1 == "f" && (($4 in x) || $4 ~ /^lib[^\/]*\.(dylib|so(\.[0-9.]+)?)$/) { if ($2 != "0755") print $4 " " $2 " (want 0755)"; next }
  $1 == "f" { if ($2 != "0644") print $4 " " $2 " (want 0644)" }' "$work/variant.tsv")
if [ -z "$modes_bad" ]; then pass "exec bits: 9 programs, the plugin and bundled libraries 0755; every other file 0644; folders 0755"
else fail "exec bits: $(echo "$modes_bad" | tr '\n' ';')"; fi
# On disk too, after the pinned lgx extracted them.
noexec=""
for p in $programs "$m_main"; do [ -x "$V/$p" ] || noexec="$noexec $p"; done
if [ -z "$noexec" ]; then pass "exec bits after lgx extract: 10 of 10 executable"
else fail "exec bits after lgx extract: not executable:$noexec"; fi

# ---- 4. No file or folder with g+w or o+w (RS L8), in the whole archive ----
gw=$(awk -F'\t' '{ m = substr($2, 3, 2); g = substr(m, 1, 1) + 0; o = substr(m, 2, 1) + 0;
  if (g == 2 || g == 3 || g == 6 || g == 7 || o == 2 || o == 3 || o == 6 || o == 7) print $4 " " $2 }' "$work/entries.tsv")
nent=$(wc -l < "$work/entries.tsv" | tr -d ' ')
if [ -z "$gw" ]; then pass "no g+w or o+w: 0 of $nent archive entries"
else fail "g+w or o+w: $(echo "$gw" | tr '\n' ';')"; fi

# ---- 5. MANIFEST.json of the guests -----------------------------------------
M="$V/programs/MANIFEST.json"
mf_ok=1
[ "$(jq -r .format "$M")" = "xmr-lez-prebuilt/v2" ] || { fail "MANIFEST.json: format is not xmr-lez-prebuilt/v2"; mf_ok=0; }
[ "$(jq -r '[.programs[][]] | length' "$M")" = 4 ] || { fail "MANIFEST.json: does not list 4 guests"; mf_ok=0; }
listed=$(jq -r '.programs[][] | .file' "$M" | sort | tr '\n' ' ')
want=$(echo $guests | tr ' ' '\n' | sort | tr '\n' ' ')
[ "$listed" = "$want" ] || { fail "MANIFEST.json: lists '$listed', want '$want'"; mf_ok=0; }
while read -r f s n; do
  have_s=$(sha "$V/programs/$f" | cut -d' ' -f1)
  have_n=$(wc -c < "$V/programs/$f" | tr -d ' ')
  if [ "$have_s" = "$s" ] && [ "$have_n" = "$n" ]; then note "$f sha256 $s, $n bytes: as MANIFEST.json"
  else fail "MANIFEST.json: $f sha256 $have_s ($have_n B), manifest $s ($n B)"; mf_ok=0; fi
done < <(jq -r '.programs[][] | "\(.file) \(.sha256) \(.bytes)"' "$M")
[ "$mf_ok" = 1 ] && pass "MANIFEST.json: format v2, exactly the 4 guests, sha256 and length 4 of 4"

# ---- 6. Image ids with the Nix-built tool, against MANIFEST.json and the
#         trusted expected_images.rs (review-security H1) ---------------------
# expected_images.rs entries: policy, program, image_id, mark, in that order.
awk -F'"' '/^ *policy: "/ { p = $2 } /^ *program: "/ { q = $2 } /^ *image_id: "/ { i = $2 }
  /^ *mark: "/ { print p " " q " " i " " $2 }' "$expected_rs" > "$work/expected.txt"
[ "$(wc -l < "$work/expected.txt" | tr -d ' ')" = 4 ] || fail "expected_images.rs: did not find 4 entries"
id_ok=1
for g in $guests; do
  pol=${g%%/*}; prog=$(basename "$g" .bin)
  got=$(xmr-lez-image-id "$V/programs/$g" | jq -r .image_id)
  got_words=$(xmr-lez-image-id "$V/programs/$g" | jq -c .image_id_words)
  mf_id=$(jq -r --arg p "$pol" --arg q "$prog" '.programs[$p][$q].image_id' "$M")
  mf_words=$(jq -c --arg p "$pol" --arg q "$prog" '.programs[$p][$q].image_id_words' "$M")
  ex_id=$(awk -v p="$pol" -v q="$prog" '$1 == p && $2 == q { print $3 }' "$work/expected.txt")
  if [ "$got" = "$mf_id" ] && [ "$got" = "$ex_id" ] && [ "$got_words" = "$mf_words" ]; then
    note "$g image id $got: tool = MANIFEST.json = expected_images.rs"
  else
    fail "image id $g: tool $got, MANIFEST.json $mf_id, expected_images.rs ${ex_id:-none}, words $got_words vs $mf_words"; id_ok=0
  fi
done
[ "$id_ok" = 1 ] && pass "image ids: 4 of 4 from xmr-lez-image-id equal MANIFEST.json and expected_images.rs"

# ---- 7. Marks (P04: XMR-LEZ-PARAMS/2 + policy byte, exactly once) -----------
count() { python3 -I -c 'import sys; print(open(sys.argv[1], "rb").read().count(sys.argv[2].encode()))' "$1" "$2"; }
mk_ok=1
for g in $guests; do
  pol=${g%%/*}; prog=$(basename "$g" .bin)
  case "$pol" in development) mine="XMR-LEZ-PARAMS/2D" other="XMR-LEZ-PARAMS/2S" ;; stage-a) mine="XMR-LEZ-PARAMS/2S" other="XMR-LEZ-PARAMS/2D" ;; esac
  c_mine=$(count "$V/programs/$g" "$mine"); c_other=$(count "$V/programs/$g" "$other"); c_v1=$(count "$V/programs/$g" "XMR-LEZ-PARAMS/1")
  mf_mark=$(jq -r --arg p "$pol" --arg q "$prog" '.programs[$p][$q].mark' "$M")
  ex_mark=$(awk -v p="$pol" -v q="$prog" '$1 == p && $2 == q { print $4 }' "$work/expected.txt")
  if [ "$c_mine" = 1 ] && [ "$c_other" = 0 ] && [ "$c_v1" = 0 ] && [ "$mf_mark" = "$mine" ] && [ "$ex_mark" = "$mine" ]; then
    note "$g: $mine once, $other 0, XMR-LEZ-PARAMS/1 0"
  else
    fail "mark $g: $mine x$c_mine, $other x$c_other, /1 x$c_v1, manifest '$mf_mark', expected '$ex_mark'"; mk_ok=0
  fi
done
[ "$mk_ok" = 1 ] && pass "marks: 4 of 4 guests carry their policy's v2 mark once, no other mark, no v1 mark"

# ---- 8. No /Users/ path; no /nix/store in what the loader reads ------------
# A /Users/<name> path in any shipped file fails. Two known cases do not:
# - the bare string "/Users/" with nothing after it (the pilot's path
#   redactor, crates/xmr-pilot/src/util.rs:234, looks for it);
# - in the four guests only, rustc-demangle's source paths from the risc0
#   Rust toolchain's prebuilt std ("/Users/remi/…/rustc-demangle-0.1.26/"):
#   third-party bytes, pinned by the guests' sha256 and trusted image ids.
GUEST_ALLOW="/Users/remi/.cargo/registry/src/index.crates.io-1949cf8c6b5b557f/rustc-demangle-0.1.26/src/"
python3 -I - "$V" "$GUEST_ALLOW" > "$work/users.txt" <<'PY'
import os, re, sys
root, allow = sys.argv[1], sys.argv[2].encode()
pat = re.compile(rb"/Users/[^/\x00\s\"'<>]+")
for d, _, files in os.walk(root):
    for f in sorted(files):
        p = os.path.join(d, f); rel = os.path.relpath(p, root)
        b = open(p, "rb").read()
        bad = allowed = 0; first = b""
        for m in pat.finditer(b):
            s = b[m.start():m.start() + len(allow)]
            if rel.startswith("programs/") and rel.endswith(".bin") and s == allow:
                allowed += 1
            else:
                bad += 1; first = first or b[m.start():m.start() + 80]
        if bad or allowed:
            print(f"{rel}\t{bad}\t{allowed}\t{first!r}")
PY
users_bad=$(awk -F'\t' '$2 > 0' "$work/users.txt")
if [ -z "$users_bad" ]; then
  pass "no /Users/<name> path in $nfiles files"
  awk -F'\t' '$3 > 0 { print "     allowed: " $1 ": " $3 " rzup std rustc-demangle path(s)" }' "$work/users.txt" | tee -a "$report"
else
  fail "/Users/<name> path: $(echo "$users_bad" | tr '\t\n' ' ;')"
fi

# Object files: Mach-O or ELF, by magic.
objs=""
while IFS= read -r -d '' f; do
  magic=$(od -An -tx1 -N4 "$f" | tr -d ' \n')
  case "$magic" in cffaedfe|cefaedfe|cafebabe|7f454c46) objs="$objs ${f#$V/}" ;; esac
done < <(find "$V" -type f -print0 | sort -z)
note "object files: $(echo $objs | wc -w | tr -d ' ') ($(echo $objs))"

store_refs=""
for o in $objs; do
  if [ "$objfmt" = macho ]; then
    llvm-objdump --macho --dylibs-used "$V/$o" | tail -n +2 > "$work/deps.txt"
    llvm-objdump --macho --private-headers "$V/$o" | awk '/cmd LC_RPATH/ { r = 1 } r && /path / { print $2; r = 0 }' >> "$work/deps.txt"
  else
    llvm-readelf --dynamic-table --program-headers "$V/$o" 2>/dev/null | grep -E 'NEEDED|RPATH|RUNPATH|interpreter' > "$work/deps.txt" || true
  fi
  grep -q /nix/store "$work/deps.txt" && store_refs="$store_refs $o"
done
if [ -z "$store_refs" ]; then pass "no /nix/store in any load command, rpath, NEEDED, RUNPATH or interpreter ($(echo $objs | wc -w | tr -d ' ') object files)"
else fail "/nix/store in load commands of:$store_refs"; fi

# ---- 9. Size gates (D18; 0.2.1 design D20) -----------------------------------
# The rule (D20): warn above the largest measured size x 1.04, fail above
# x 1.15, each rounded up to 5 MB (10^6 B). The same numbers are in ci.yml's
# merge-check (GATES); change both together.
# From CI1's run 50284256119 (afae6cf), the largest platform linux-x86_64:
# .lgx 59,334,639 B (warn 65, fail 70 MB) and uncompressed 159,784,289 B
# (ci.yml's measure, all tar members; warn 170, fail 185 MB).
# v0.2.0's gates were 135/150 and 250/300.
GATE_LGX_WARN=65000000 GATE_LGX_FAIL=70000000
GATE_VAR_WARN=170000000 GATE_VAR_FAIL=185000000
GATE_BASIS="CI1: run 50284256119 (afae6cf), largest linux-x86_64 .lgx 59334639 B, uncompressed 159784289 B"
lgx_bytes=$(wc -c < "$lgx_file" | tr -d ' ')
var_bytes=$(awk -F'\t' '$1 == "f" { s += $3 } END { printf "%d", s }' "$work/variant.tsv")
gate() { # name bytes warn fail
  if [ "$2" -gt "$4" ]; then fail "size $1: $2 B > $4 B"
  elif [ "$2" -gt "$3" ]; then warn "size $1: $2 B > warning $3 B"; pass "size $1: $2 B <= $4 B"
  else pass "size $1: $2 B (warn above $3, fail above $4)"; fi
}
gate "platform .lgx" "$lgx_bytes" "$GATE_LGX_WARN" "$GATE_LGX_FAIL"
gate "variant uncompressed" "$var_bytes" "$GATE_VAR_WARN" "$GATE_VAR_FAIL"

# ---- 10. Linux: the GLIBC_ and GLIBCXX_ floors (RF M1) ----------------------
# Per ELF, the highest GLIBC_ and GLIBCXX_ versions (glibc_scan; "none" is
# normal). An ELF whose version info llvm-readelf cannot read fails, and so
# does an ELF variant without ELF files: the floor would not be shown.
: > "$out/glibc.txt"
if [ "$objfmt" = elf ]; then
  hi_all="" unread=""
  for o in $objs; do
    if llvm-readelf --version-info "$V/$o" > "$work/ver.txt" 2> "$work/ver.err"; then
      glibc_scan "$work/ver.txt"
      echo "$o GLIBC_$g GLIBCXX_$x" >> "$out/glibc.txt"
      if over_floor "$g"; then hi_all="$hi_all $o:$g"; fi
    else
      echo "$o unreadable: $(head -1 "$work/ver.err")" >> "$out/glibc.txt"
      unread="$unread $o"
    fi
  done
  sed 's/^/     /' "$out/glibc.txt" | tee -a "$report"
  nelf=$(wc -l < "$out/glibc.txt" | tr -d ' ')
  [ "$nelf" != 0 ] || fail "GLIBC_: no ELF file found in $variant"
  [ -z "$hi_all" ] || fail "GLIBC_ above the $GLIBC_FLOOR floor:$hi_all"
  [ -z "$unread" ] || fail "GLIBC_: llvm-readelf --version-info could not read:$unread"
  if [ "$nelf" != 0 ] && [ -z "$hi_all" ] && [ -z "$unread" ]; then
    pass "GLIBC_: highest at most $GLIBC_FLOOR (the Linux floor) in every ELF ($nelf); GLIBCXX_ recorded in glibc.txt"
  fi
else
  echo "n/a: $variant has no ELF files" > "$out/glibc.txt"
  pass "GLIBC_/GLIBCXX_: not applicable on $variant"
fi

# ---- 11. No rapidsnark (design R12, T5) -------------------------------------
# rapidsnark's own symbols (librapidsnark.a, libfr.a, libfq.a of
# rust-rapidsnark v0.0.8): its C API (groth16_*), the ffiasm field code
# (Fr_raw*, Fq_raw*, RawFr, RawFq) and its helpers. All symbols, local ones
# included (llvm-nm -a), and on ELF the dynamic table too; and no library
# named rapidsnark in any load command or NEEDED.
RS_PAT='groth16_(prover|verify|proof_size|public_size)|Fr_raw|Fq_raw|RawFr|RawFq|BinFileUtils|CPlusPlusLogging|[Rr]apid[Ss]nark'
: > "$out/symbols.txt"
rs_bad=""
for o in $objs; do
  { llvm-nm -a "$V/$o" 2>/dev/null || true; [ "$objfmt" = elf ] && { llvm-nm -D "$V/$o" 2>/dev/null || true; }; } > "$work/nm.txt"
  nsym=$(wc -l < "$work/nm.txt" | tr -d ' ')
  hits=$(awk 'NF >= 2 && $(NF-1) != "U" && $(NF-1) != "u" { print $NF }' "$work/nm.txt" | grep -E -c "$RS_PAT" || true)
  if [ "$objfmt" = macho ]; then llvm-objdump --macho --dylibs-used "$V/$o" > "$work/deps.txt"
  else llvm-readelf --dynamic-table "$V/$o" > "$work/deps.txt" 2>/dev/null || true; fi
  libs=$(grep -ci rapidsnark "$work/deps.txt" || true)
  echo "$o symbols $nsym rapidsnark_symbols $hits rapidsnark_libs $libs" >> "$out/symbols.txt"
  if [ "$hits" != 0 ] || [ "$libs" != 0 ]; then
    rs_bad="$rs_bad $o($hits symbols, $libs libraries)"
    awk 'NF >= 2 && $(NF-1) != "U" && $(NF-1) != "u" { print $NF }' "$work/nm.txt" | grep -E "$RS_PAT" | head -5 | sed "s|^|     $o: |" | tee -a "$report"
  fi
done
if [ -z "$rs_bad" ]; then pass "no rapidsnark symbols or libraries in $(echo $objs | wc -w | tr -d ' ') object files (symbols.txt)"
else fail "rapidsnark symbols or libraries in:$rs_bad"; fi

# ---- Records ---------------------------------------------------------------
( cd "$V" && find . -type f | sort | sed 's|^\./||' | while IFS= read -r f; do sha "$f"; done ) > "$out/sha256s.txt"
lgx_sha=$(sha "$lgx_file" | cut -d' ' -f1)
jq -n --arg v "$variant" --arg ver "$version" --arg sha "$lgx_sha" --argjson lb "$lgx_bytes" --argjson vb "$var_bytes" --argjson n "$nfiles" \
  --argjson lw "$GATE_LGX_WARN" --argjson lf "$GATE_LGX_FAIL" --argjson vw "$GATE_VAR_WARN" --argjson vf "$GATE_VAR_FAIL" --arg gb "$GATE_BASIS" \
  '{variant: $v, version: $ver, lgx_bytes: $lb, lgx_sha256: $sha, variant_uncompressed_bytes: $vb, files: $n,
    gates: {basis: $gb, lgx: {warn: $lw, fail: $lf}, variant_uncompressed: {warn: $vw, fail: $vf}}}' > "$out/sizes.json"

echo "check-static: $fails failed, $warns warnings" | tee -a "$report"
finished=1
[ "$fails" = 0 ]
