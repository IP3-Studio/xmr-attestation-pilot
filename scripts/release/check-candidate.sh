#!/usr/bin/env bash
# Check a published release of this app before it is signed for the thehat
# catalogue (phase G design D19; review-security H2 fix 4). Run it after the
# draft release is published and before basecamp-apps' scripts/release.sh.
#
# Usage:
#   scripts/release/check-candidate.sh TAG [--sums FILE] [--commit SHA]
#
#   TAG            the release, for example v0.2.0
#   --sums FILE    the sha256s recorded when TAG was tested, in the format
#                  of `shasum -a 256` (RC-SHA256SUMS). Not needed for the
#                  tags recorded below.
#   --commit SHA   the commit TAG was built from. Not needed for the tags
#                  recorded below.
#
# What it does, in order:
#   1. refuses unless TAG is a published release of IP3-Studio/xmr-attestation-pilot:
#      a draft or a missing release is refused before anything is downloaded;
#   2. downloads the three .lgx, their .sha256 files, sizes.json and
#      build-info.json into a new temporary folder (deleted at the end);
#   3. compares each file's sha256 with RC-SHA256SUMS, and checks GitHub's own
#      digests, the .sha256 files and build-info.json against the same values;
#   4. runs `gh attestation verify --repo IP3-Studio/xmr-attestation-pilot` on
#      each .lgx, sizes.json and build-info.json, requiring that release.yml
#      built it from refs/tags/TAG at the recorded commit on a GitHub-hosted
#      runner.
# It prints one line per check. Exit 0: every check passed. Exit 1: a check
# failed (a difference). Exit 2: refused (draft, missing release, nothing
# recorded for TAG, bad usage). It changes nothing on GitHub and writes only
# its temporary folder. It needs gh (logged in), python3, and shasum or
# sha256sum; no CI and no Nix.
#
# For tests only: GH names the gh program to call (default: gh).
set -euo pipefail

REPO="IP3-Studio/xmr-attestation-pilot"
NAME="xmr_attestation_alpha"
PLATFORMS="darwin-arm64 linux-x86_64 linux-aarch64"
GH="${GH:-gh}"

# RC-SHA256SUMS of each tested release candidate, as recorded in the build
# reports' RC1.md (v0.2.0: alpha/build-reports/phase-g-installable-2026-12-12,
# downloaded, rebuilt and attested 16 Dec 2026; v0.2.1: alpha/build-reports/v0.2.1,
# the same on 18 Dec 2026, all eight files). Each was then installed and run in LC1-LC3.
recorded_sums() {
  case "$1" in
    v0.2.0) cat <<'EOF'
44a5b7c2c36262343568c08400c12280d591fbfe8ab371b3abe69bd947c0e2de  xmr_attestation_alpha-darwin-arm64.lgx
9bf9f85b4bdd5cb18694b5dbc24666d3f4985f4034de106e5b64fde1c07e5be4  xmr_attestation_alpha-linux-aarch64.lgx
9dd9a7906b4a31b46c4084853c1e6362826bd4491e91c8a3e62028383731ee76  xmr_attestation_alpha-linux-x86_64.lgx
1ad9ac0c1e4ed2b4624f48a38ddd382efa16e161dd39f6904694e91ed1bfbab9  sizes.json
EOF
      ;;
    v0.2.1) cat <<'EOF'
992a8875ed15f41b5eaf32e77435ee7c29bdda3545ead939bc17d1eaf5cdbdd9  xmr_attestation_alpha-darwin-arm64.lgx
d16767be96fbe4573e3e43d92aebf8039c2fb89b7d1a71148f74a6af39ce39ae  xmr_attestation_alpha-linux-aarch64.lgx
f52ce3b1966247bdf1c076dd177577a4c317bd9d98cc7f257d80ceb5a63d4f2d  xmr_attestation_alpha-linux-x86_64.lgx
42c897db5d1e71ac10098196d5dce6ff1856ac0466d6c52b079efab598a10a2f  xmr_attestation_alpha-darwin-arm64.lgx.sha256
361cb08ade75336350389f8f28e5d71b5b7d0aa27f6a3a23bcd4ad272a54359b  xmr_attestation_alpha-linux-aarch64.lgx.sha256
cd1d28e264094804223c3c8375073bdfbe8fd04d2b6e0e6a42a62388a860702a  xmr_attestation_alpha-linux-x86_64.lgx.sha256
a7e5f973405f9270b82abcfffe18f1be0ea0fb8e1a7b597b1f9c98247061297c  sizes.json
43f1a2a16087c212c0a59607a02b4b4a9c44bb9fd5c9017625ef2d9afc4a0d8a  build-info.json
EOF
      ;;
    *) return 1 ;;
  esac
}
recorded_commit() {
  case "$1" in
    v0.2.0) echo ce268e6de9bb97503baaa98a38503136a77f361c ;;
    v0.2.1) echo 344295d8c8aec09f28a4dd84885a74735f7097dc ;;
    *) return 1 ;;
  esac
}

fails=0
say()    { printf '%s\n' "$*"; }
ok()     { printf 'OK    %s\n' "$*"; }
bad()    { printf 'FAIL  %s\n' "$*"; fails=$((fails + 1)); }
refuse() { printf 'REFUSED: %s\n' "$*" >&2; exit 2; }
usage()  { sed -n '6,15p' "$0" | sed 's/^# \{0,1\}//' >&2; exit 2; }

TAG=""; SUMS_FILE=""; COMMIT=""
while [ $# -gt 0 ]; do
  case "$1" in
    --sums)   [ $# -ge 2 ] || usage; SUMS_FILE="$2"; shift 2 ;;
    --commit) [ $# -ge 2 ] || usage; COMMIT="$2"; shift 2 ;;
    -h|--help) usage ;;
    -*) printf 'unknown option: %s\n' "$1" >&2; usage ;;
    *) [ -z "$TAG" ] || usage; TAG="$1"; shift ;;
  esac
done
[ -n "$TAG" ] || usage
[[ "$TAG" =~ ^v[0-9][0-9A-Za-z._-]*$ ]] || refuse "'$TAG' is not a release tag like v0.2.0"

if command -v shasum >/dev/null 2>&1; then sha256() { shasum -a 256 "$1" | awk '{print $1}'; }
elif command -v sha256sum >/dev/null 2>&1; then sha256() { sha256sum "$1" | awk '{print $1}'; }
else refuse "neither shasum nor sha256sum is installed"; fi
command -v python3 >/dev/null 2>&1 || refuse "python3 is needed"
command -v "$GH" >/dev/null 2>&1 || refuse "the GitHub CLI (gh) is needed"

# ---- 0. what was tested -------------------------------------------------------
if [ -n "$SUMS_FILE" ]; then
  sums="$(cat "$SUMS_FILE")" || refuse "cannot read $SUMS_FILE"
else
  sums="$(recorded_sums "$TAG")" \
    || refuse "no RC-SHA256SUMS recorded for $TAG (this script knows v0.2.0 and v0.2.1). Check the tag, or pass --sums FILE with the sha256s recorded when $TAG was tested."
fi
if [ -z "$COMMIT" ]; then
  COMMIT="$(recorded_commit "$TAG")" || refuse "no commit recorded for $TAG; pass --commit SHA"
fi
[[ "$COMMIT" =~ ^[0-9a-f]{40}$ ]] || refuse "--commit must be a full 40-character commit id"
sum_files=""
while read -r h f; do
  [ -n "${h:-}" ] || continue
  f="${f#\*}"
  [[ "$h" =~ ^[0-9a-f]{64}$ ]] && [ -n "$f" ] || refuse "not an RC-SHA256SUMS line: $h $f"
  sum_files="$sum_files $f"
done <<< "$sums"
for p in $PLATFORMS; do
  case " $sum_files " in *" ${NAME}-${p}.lgx "*) ;; *) refuse "RC-SHA256SUMS has no line for ${NAME}-${p}.lgx" ;; esac
done
recorded() { awk -v f="$1" '$2 == f || $2 == "*" f {print $1; exit}' <<< "$sums"; }
# The assets the tested candidate had: the files in RC-SHA256SUMS, one .sha256
# per .lgx, and build-info.json, each once (RC-SHA256SUMS may list them too).
expected=""
add_expected() { case " $expected " in *" $1 "*) ;; *) expected="$expected $1" ;; esac; }
for f in $sum_files; do add_expected "$f"; done
for p in $PLATFORMS; do add_expected "${NAME}-${p}.lgx.sha256"; done
add_expected build-info.json

work="$(mktemp -d "${TMPDIR:-/tmp}/check-candidate.XXXXXX")"
trap 'rm -rf "$work"' EXIT

# ---- 1. a published release, not a draft ---------------------------------------
say "Checking release $TAG of $REPO (tested commit ${COMMIT:0:7})"
if ! view="$("$GH" release view "$TAG" --repo "$REPO" \
      --json tagName,isDraft,isPrerelease,isImmutable,publishedAt,url,assets 2>"$work/view.err")"; then
  if grep -qi 'not found' "$work/view.err"; then
    refuse "$REPO has no release $TAG. Check the tag."
  fi
  refuse "cannot read release $TAG of $REPO: $(tr '\n' ' ' < "$work/view.err")"
fi
info="$(python3 -I -c '
import json, sys
r = json.load(sys.stdin)
print("draft" if r.get("isDraft") else "published", r.get("tagName") or "-",
      "immutable" if r.get("isImmutable") else "mutable", r.get("url") or "-")
for a in r.get("assets") or []:
    print("asset", a.get("name") or "-", a.get("size") or 0, a.get("digest") or "-")
' <<< "$view")" || refuse "cannot understand gh's answer about $TAG"
read -r state got_tag immutable url <<< "$(head -n 1 <<< "$info")"
[ "$got_tag" = "$TAG" ] || refuse "GitHub answered with release '$got_tag', not $TAG"
if [ "$state" = draft ]; then
  refuse "$TAG is still a draft. Publish it first (gh release edit $TAG --repo $REPO --draft=false), then run this again."
fi
ok "release $TAG is published: $url"
if [ "$immutable" = immutable ]; then
  ok "release $TAG is immutable: its files cannot change after this check"
else
  say "NOTE  release $TAG is not immutable: its files could still be replaced before release.sh downloads them"
fi

# The assets on the release, with GitHub's own sha256 for each.
assets="$(grep '^asset ' <<< "$info" || true)"
for f in $expected; do
  line="$(awk -v f="$f" '$2 == f' <<< "$assets")"
  if [ -z "$line" ]; then bad "asset $f is missing from the release"; continue; fi
  want="$(recorded "$f")"
  digest="$(awk '{print $4}' <<< "$line")"
  if [ -n "$want" ] && [ "$digest" != "-" ]; then
    if [ "$digest" = "sha256:$want" ]; then ok "GitHub's sha256 of $f = RC-SHA256SUMS"
    else bad "GitHub's sha256 of $f is ${digest#sha256:}, RC-SHA256SUMS says $want"; fi
  fi
done
while read -r _ f _ _; do
  [ -n "${f:-}" ] || continue
  case " $expected " in *" $f "*) ;; *) bad "asset $f is on the release but was not part of the tested candidate" ;; esac
done <<< "$assets"

# ---- 2. download -----------------------------------------------------------------
patterns=()
for f in $expected; do patterns+=(--pattern "$f"); done
mb="$(for f in $expected; do awk -v f="$f" '$2 == f {print $3}' <<< "$assets"; done | awk '{s += $1} END {printf "%d", (s + 500000) / 1000000}')"
say "Downloading the assets of $TAG (about $mb MB) into a temporary folder"
mkdir -p "$work/files"
if ! "$GH" release download "$TAG" --repo "$REPO" --dir "$work/files" "${patterns[@]}" 2>"$work/download.err"; then
  bad "download failed: $(tr '\n' ' ' < "$work/download.err")"
fi

# ---- 3. sha256 against what was tested -------------------------------------------
while read -r h f; do
  [ -n "${h:-}" ] || continue
  f="${f#\*}"
  if [ ! -f "$work/files/$f" ]; then bad "$f was not downloaded"; continue; fi
  got="$(sha256 "$work/files/$f")"
  if [ "$got" = "$h" ]; then ok "sha256 of $f = RC-SHA256SUMS ($h)"
  else bad "sha256 of $f is $got, RC-SHA256SUMS says $h"; fi
done <<< "$sums"
for p in $PLATFORMS; do
  lgx="${NAME}-${p}.lgx"; s="$work/files/$lgx.sha256"
  if [ ! -f "$s" ]; then bad "$lgx.sha256 was not downloaded"; continue; fi
  read -r h f < "$s" || true
  if [ "${h:-}" = "$(recorded "$lgx")" ] && [ "${f#\*}" = "$lgx" ]; then ok "$lgx.sha256 = RC-SHA256SUMS"
  else bad "$lgx.sha256 says '${h:-} ${f:-}', RC-SHA256SUMS says '$(recorded "$lgx") $lgx'"; fi
done
if [ -f "$work/files/build-info.json" ]; then
  printf '%s\n' "$sums" > "$work/sums"
  cat > "$work/build_info.py" <<'PY'
import json, os, sys
path, sums_path, tag, commit, name, platforms = sys.argv[1:7]
sums = {}
for line in open(sums_path).read().splitlines():
    if line.strip():
        h, f = line.split(None, 1)
        sums[f.strip().lstrip("*")] = h
b = json.load(open(path))
problems = []
if b.get("commit") != commit:
    problems.append("commit %s, not %s" % (b.get("commit"), commit))
if b.get("tag") != tag:
    problems.append("tag %s, not %s" % (b.get("tag"), tag))
for p in platforms.split():
    e = (b.get("platforms") or {}).get(p) or {}
    lgx = e.get("lgx") or {}
    f = "%s-%s.lgx" % (name, p)
    if e.get("commit") != commit or e.get("tag") != tag:
        problems.append("%s: commit %s, tag %s" % (p, e.get("commit"), e.get("tag")))
    if lgx.get("file") != f or lgx.get("sha256") != sums.get(f):
        problems.append("%s: lgx %s %s" % (p, lgx.get("file"), lgx.get("sha256")))
    downloaded = os.path.join(os.path.dirname(path), f)
    if os.path.exists(downloaded) and lgx.get("bytes") != os.path.getsize(downloaded):
        problems.append("%s: lgx bytes %s, the file has %d" % (p, lgx.get("bytes"), os.path.getsize(downloaded)))
print("; ".join(problems))
sys.exit(1 if problems else 0)
PY
  if out="$(python3 -I "$work/build_info.py" "$work/files/build-info.json" "$work/sums" "$TAG" "$COMMIT" "$NAME" "$PLATFORMS" 2>&1)"; then ok "build-info.json names $TAG, commit ${COMMIT:0:7} and the three sha256s of RC-SHA256SUMS"
  else bad "build-info.json does not match: $out"; fi
else
  bad "build-info.json was not downloaded"
fi

# ---- 4. provenance: built by release.yml from TAG at the tested commit ------------
for f in $(for p in $PLATFORMS; do printf '%s ' "${NAME}-${p}.lgx"; done) sizes.json build-info.json; do
  [ -f "$work/files/$f" ] || { bad "provenance of $f: not downloaded"; continue; }
  if att="$("$GH" attestation verify "$work/files/$f" --repo "$REPO" \
        --signer-workflow "$REPO/.github/workflows/release.yml" \
        --source-ref "refs/tags/$TAG" --source-digest "$COMMIT" \
        --deny-self-hosted-runners --format json 2>"$work/att.err")"; then
    digest="$(sha256 "$work/files/$f")"
    if python3 -I -c '
import json, sys
d = sys.argv[1]
r = json.load(sys.stdin)
subjects = [s for x in r for s in x["verificationResult"]["statement"]["subject"]]
sys.exit(0 if any(s.get("digest", {}).get("sha256") == d for s in subjects) else 1)
' "$digest" <<< "$att"; then
      ok "provenance of $f: release.yml, refs/tags/$TAG, commit ${COMMIT:0:7}, GitHub-hosted"
    else
      bad "provenance of $f: the attestation's subject is not this file's sha256 ($digest)"
    fi
  else
    bad "provenance of $f: gh attestation verify failed: $(tail -n 3 "$work/att.err" | tr '\n' ' ' | sed 's/^ *//')"
  fi
done

# ---- result -------------------------------------------------------------------------
if [ "$fails" -eq 0 ]; then
  say "ALL CHECKS PASSED: $TAG is the tested candidate (RC-SHA256SUMS), built by release.yml at ${COMMIT:0:7}."
  exit 0
fi
say "CHECK FAILED: $fails problem(s) above. Do not sign $TAG."
exit 1
