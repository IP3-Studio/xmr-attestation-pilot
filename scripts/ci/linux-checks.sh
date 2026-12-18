#!/usr/bin/env bash
# Linux checks of the installable app (phase G design T7; review-feasibility
# M1 and L4; review-security M3 and M4). CI only: it needs Linux, docker, curl,
# passwordless sudo, nix and python3 (a GitHub ubuntu-24.04 runner).
#
#   scripts/ci/linux-checks.sh --lgx FILE --variant NAME
#       [--port-base B] [--work DIR] [--only LIST] [--e2e-apt PKGS|auto]
#
# In order (each prints PASS/FAIL lines; the script exits 1 if any failed):
#   install    the variant installed with the Linux lgpm that each Basecamp
#              release in lgpm_pins pins (0.4.0 and 0.4.2; 0.2.1 B42a) into a
#              scratch folder; every file keeps its .lgx mode (owner-write
#              added, catalogue F18). Also: each release's flake.lock, read
#              at its tag's commit, names that lgpm; each lgpm refuses the
#              unsigned .lgx under --require-signatures with an empty
#              keyring; two different lgpm revisions install the same files
#   versions   each of the nine programs runs --version in ubuntu:24.04,
#              debian:13 and fedora:latest (the glibc 2.39 floor, RF M1,
#              R5-D1: ubuntu:24.04's glibc is the floor itself)
#   e2e        a dev start: scripts/ci/e2e.sh against the INSTALLED folder,
#              inside a plain ubuntu:24.04 container (no /nix, no network)
#   squatter   DEP-4 with a second uid (RS M3), on the e2e run's dev chain
#   orphans    under a child subreaper the pilot is SIGKILLed; the next
#              start sweeps its leftovers and starts (RS M4)
# --only takes a comma list of these names.
#
# The e2e run's data folder is a new folder from mktemp under /tmp, never in
# --work: the pilot takes a test port base (19000-19999) only with its data
# in a temporary folder (CI1 failed on <work>/e2e/data). squatter and orphans
# use that folder; with --only and no e2e, the one the last e2e run recorded
# in <work>/e2e-data.txt. It holds throwaway dev keys and is kept after the
# run, as the logs are; the next e2e run deletes it. Logs: <work>/logs.
#
# It never stops silently (VR5-2). A failed docker pull, or a failed docker
# run or commit while preparing the e2e image, is a FAIL of that check, and
# the other checks still run. Any other command that ends the script under
# set -e prints "FAIL linux-checks stopped early" with the line and command,
# then the summary.
set -eEuo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
repo=$(cd "$here/../.." && pwd)
lgx="" variant="" only="install,versions,e2e,squatter,orphans"
base="${E2E_PORT_BASE:-19800}"
work="${RUNNER_TEMP:-/tmp}/linux-checks"
e2e_apt="auto"
# The lgpm of each Basecamp release the app is tested on: the root input
# logos-package-manager of logos-basecamp's flake.lock at the release tag's
# commit (tags 0.4.0 = 4ae39f3, 0.4.2 = 12e3506, read 18 Dec 2026). One line
# each: release, tag commit, lgpm rev, lgpm narHash. lgpm is built from the
# rev with the narHash in the flake ref, so neither a branch nor a moved tag
# can change it. 0.4.2 moved package-manager-ui, the downloader module and
# installer-common, not lgpm: both lines name 88fd48e, so one build and one
# install cover both (a release that pins another lgpm gets its own).
lgpm_pins="
0.4.0 4ae39f36da61b9b0dda3d0ac3aecaf1eba73f40c 88fd48e985fb566b2dfd50b1a5b69b3264a7125e sha256-sCKymsV9ytrJ33lly24OpO3vwY6lQkE0hccKdaTZ5QY=
0.4.2 12e35064e0342d8be94341efe8768a4fcddb9f19 88fd48e985fb566b2dfd50b1a5b69b3264a7125e sha256-sCKymsV9ytrJ33lly24OpO3vwY6lQkE0hccKdaTZ5QY=
"
programs="xmr-pilot xmr-observer xmr-coordinator xmr-lez-relayer xmr-lez-admin sequencer_service wallet monerod monero-wallet-rpc"
images="ubuntu:24.04 debian:13 fedora:latest"

usage() { awk 'NR > 1 && /^#/ { print; next } NR > 1 { exit }' "$0" >&2; exit 2; }
while [ $# -gt 0 ]; do
  case "$1" in
    --lgx) lgx=$2; shift 2 ;;
    --variant) variant=$2; shift 2 ;;
    --port-base) base=$2; shift 2 ;;
    --work) work=$2; shift 2 ;;
    --only) only=$2; shift 2 ;;
    --e2e-apt) e2e_apt=$2; shift 2 ;;
    -h|--help) usage ;;
    *) echo "unknown argument: $1" >&2; usage ;;
  esac
done
[ -f "$lgx" ] && [ -n "$variant" ] || usage
[ "$(uname -s)" = Linux ] || { echo "linux-checks.sh runs only on Linux (CI)" >&2; exit 2; }
case "$base" in ''|*[!0-9]*) echo "--port-base must be a number" >&2; exit 2 ;; esac
lgx=$(cd "$(dirname "$lgx")" && pwd)/$(basename "$lgx")

fails=()
pass() { echo "PASS $*"; }
fail() { echo "FAIL $*"; fails+=("$1"); }
want() { case ",$only," in *",$1,"*) return 0 ;; *) return 1 ;; esac; }
section() { echo; echo "===== $* ====="; }

squat_dir="" squat_pid=""
cleanup() {
  if [ -n "$squat_pid" ]; then sudo kill "$squat_pid" 2>/dev/null || true; fi
  if [ -n "$squat_dir" ]; then sudo rm -rf "$squat_dir"; fi
  docker ps -q --filter label=xmr-linux-checks | xargs -r docker kill >/dev/null 2>&1 || true
}
# Never stop silently (VR5-2): a stop before the summary prints a FAIL line
# with the exit status, and the line and command that failed when bash knows
# them, then the summary. The exit status stays as it was.
stopped_at="" finished=""
trap 'stopped_at="line $LINENO: $BASH_COMMAND"' ERR
on_exit() {
  local rc=$? at
  if [ "$rc" != 0 ] && [ -z "$finished" ]; then
    at=${stopped_at//$'\n'/ }
    fail "linux-checks stopped early, exit $rc${at:+, at ${at:0:300}}"
    echo "linux-checks: ${#fails[@]} failed:"; printf '  %s\n' "${fails[@]}"
  fi
  cleanup
}
trap on_exit EXIT

mkdir -p "$work"
work=$(cd "$work" && pwd)
logs="$work/logs"
mkdir -p "$logs"
inst="$work/install"
plugin="$inst/plugins/xmr_attestation_alpha"
# The e2e data folder: <e2e_dir>/data, with e2e_dir from mktemp under /tmp
# (set by the e2e section, else read from $e2e_rec). e2e.sh makes its HOME
# and TMPDIR next to --data, so the container gets all of e2e_dir writable.
e2e_rec="$work/e2e-data.txt"
e2e_dir="" data=""
# A folder recorded by an earlier run, only if it has mktemp's form.
recorded_e2e_dir() {
  local d
  d=$(head -1 "$e2e_rec" 2>/dev/null || true)
  case "$d" in /tmp/xmr-linux-checks-e2e.??????) [ -d "$d" ] && echo "$d" ;; esac
  return 0
}
uid=$(id -u) gid=$(id -g)

# Nothing may listen on the block before or after a check.
listeners() { ss -Htln 2>/dev/null | awk -v lo="$base" -v hi="$((base + 99))" \
  '{n=split($4,a,":"); p=a[n]+0; if (p>=lo && p<=hi) print $4}'; }

# ------------------------------------------------------------------ install
if want install; then
  section "install: the lgpm of each Basecamp release in lgpm_pins"
  # Each release's flake.lock, at its tag's commit (an immutable URL), names
  # the lgpm on its line.
  mkdir -p "$work/pins"
  while read -r bc commit rev nar; do
    [ -n "$bc" ] || continue
    lock="$work/pins/basecamp-$bc-flake.lock"
    url="https://raw.githubusercontent.com/logos-co/logos-basecamp/$commit/flake.lock"
    rc=0
    curl -fsSL --retry 3 -o "$lock" "$url" > "$logs/pin-$bc.log" 2>&1 || rc=$?
    if [ "$rc" != 0 ]; then
      tail -3 "$logs/pin-$bc.log"; fail "install: pin of Basecamp $bc: curl $url: exit $rc"
    elif python3 -I "$here/linux/checks.py" pin "$lock" --basecamp "$bc" --commit "$commit" --rev "$rev" --nar "$nar" \
           >> "$logs/pin-$bc.log" 2>&1; then
      grep '^PASS' "$logs/pin-$bc.log"; pass "install: pin of Basecamp $bc"
    else
      grep '^FAIL' "$logs/pin-$bc.log" | head -5; fail "install: pin of Basecamp $bc"
    fi
  done <<< "$lgpm_pins"

  # One build and one install per distinct lgpm (rev and narHash). The first
  # installs into $inst, which the later checks run; any other into its own
  # folder, compared with the first.
  first="" n=0
  # shellcheck disable=SC2013 # one word per distinct lgpm (rev@narHash); a
  # for loop keeps stdin away from nix and lgpm
  for rn in $(awk 'NF == 4 && !seen[$3 " " $4]++ { print $3 "@" $4 }' <<< "$lgpm_pins"); do
    rev=${rn%%@*} nar=${rn#*@} n=$((n + 1))
    short=${rev:0:7} id=$n-${rev:0:7}
    bcs=$(awk -v r="$rev" -v h="$nar" 'NF == 4 && $3 == r && $4 == h { printf "%s%s", s, $1; s = ", " }' <<< "$lgpm_pins")
    what="lgpm $short (Basecamp $bcs)"
    if [ -z "$first" ]; then dir=$inst; else dir="$work/install-lgpm-$id"; fi
    lg="$work/lgpm-$id"
    rm -rf "$dir"; mkdir -p "$dir/plugins" "$dir/modules"
    echo "-- $what: github:logos-co/logos-package-manager/$rev?narHash=$nar#cli-portable into $dir"
    if ! nix build --no-write-lock-file -o "$lg" "github:logos-co/logos-package-manager/$rev?narHash=$nar#cli-portable" \
         > "$logs/lgpm-$id-build.log" 2>&1; then
      tail -20 "$logs/lgpm-$id-build.log"; fail "install: nix build of $what"
      continue
    fi
    "$lg/bin/lgpm" --version || true
    if "$lg/bin/lgpm" --ui-plugins-dir "$dir/plugins" --modules-dir "$dir/modules" --allow-unsigned \
         install --file "$lgx" 2>&1 | tee "$logs/lgpm-$id-install.log"; then
      if [ -x "$dir/plugins/xmr_attestation_alpha/xmr-pilot" ]; then
        pass "install: $what installed the $variant variant into $dir/plugins/xmr_attestation_alpha"
        if python3 -I "$here/linux/checks.py" modes "$lgx" "$variant" "$dir/plugins/xmr_attestation_alpha" \
             > "$logs/lgpm-$id-modes.log" 2>&1; then
          tail -1 "$logs/lgpm-$id-modes.log"; pass "install: $what: modes kept"
        else
          grep '^FAIL' "$logs/lgpm-$id-modes.log" | head -20; fail "install: $what: modes kept"
        fi
      else
        fail "install: $what: no executable xmr-pilot in $dir/plugins/xmr_attestation_alpha"
      fi
    else
      fail "install: $what: lgpm install"
    fi
    # Signatures, the same way for every lgpm: with an empty keyring,
    # --require-signatures refuses the unsigned CI .lgx and installs nothing.
    rq="$work/require-signatures-$id"
    rm -rf "$rq"; mkdir -p "$rq/plugins" "$rq/modules" "$rq/keyring"
    rc=0
    "$lg/bin/lgpm" --ui-plugins-dir "$rq/plugins" --modules-dir "$rq/modules" --keyring "$rq/keyring" \
      --require-signatures install --file "$lgx" > "$logs/lgpm-$id-require-signatures.log" 2>&1 || rc=$?
    tail -3 "$logs/lgpm-$id-require-signatures.log"
    got=$(find "$rq/plugins" "$rq/modules" -mindepth 1 | wc -l | tr -d ' ')
    if [ "$rc" != 0 ] && [ "$got" = 0 ]; then
      pass "install: $what refuses the unsigned .lgx under --require-signatures (exit $rc, nothing installed)"
    else
      fail "install: $what under --require-signatures: exit $rc, $got entries installed"
    fi
    rm -rf "$rq"
    if [ -z "$first" ]; then
      first=$dir
    elif python3 -I "$here/linux/checks.py" same-tree "$first" "$dir" > "$logs/lgpm-$id-same-tree.log" 2>&1; then
      tail -1 "$logs/lgpm-$id-same-tree.log"; pass "install: $what installed the same files as the first lgpm"
    else
      grep '^FAIL' "$logs/lgpm-$id-same-tree.log" | head -20; fail "install: $what installed other files than the first lgpm"
    fi
  done
  if [ "$n" = 1 ]; then echo "NOTE install: every release in lgpm_pins pins the same lgpm: one install, nothing to compare"; fi
fi

# The folder the later checks run: the installed one, else the extracted
# variant (then the report must say so).
if [ -x "$plugin/xmr-pilot" ]; then
  app="$plugin"
else
  app="$work/extract/variants/$variant"
  rm -rf "$work/extract"; mkdir -p "$work/extract"
  tar -xzf "$lgx" -C "$work/extract"
  echo "NOTE the later checks use the extracted variant $app, not an installed folder"
fi

# ----------------------------------------------------------------- versions
if want versions; then
  section "versions: --version in $images"
  for img in $images; do
    # A failed pull (a registry limit, the network) fails this image only.
    rc=0
    docker pull -q "$img" > "$logs/pull-${img//[:\/]/_}.log" 2>&1 || rc=$?
    if [ "$rc" != 0 ]; then
      tail -5 "$logs/pull-${img//[:\/]/_}.log"
      fail "versions: docker pull $img: exit $rc (its 9 programs not run)"
      continue
    fi
    glibc=$(docker run --rm --network none "$img" ldd --version 2>&1 | head -1 || true)
    echo "== $img: $glibc"
    bad=""
    for p in $programs; do
      # 126/127: cannot execute (missing loader or library); 124: timeout;
      # >= 128: a signal. The alpha programs print usage and exit 1 or 2.
      rc=0
      docker run --rm --network none --label xmr-linux-checks --user "$uid:$gid" \
        -v "$app:/app:ro" "$img" timeout 30 "/app/$p" --version > "$logs/version-${img//[:\/]/_}-$p.txt" 2>&1 || rc=$?
      echo "  $p: exit $rc: $(head -1 "$logs/version-${img//[:\/]/_}-$p.txt")"
      if [ "$rc" -eq 124 ] || [ "$rc" -eq 126 ] || [ "$rc" -eq 127 ] || [ "$rc" -ge 128 ]; then bad="$bad $p($rc)"; fi
    done
    if [ -z "$bad" ]; then pass "versions: 9/9 programs start in $img"; else fail "versions: $img:$bad"; fi
  done
fi

# ---------------------------------------------------------------------- e2e
if want e2e; then
  section "e2e: scripts/ci/e2e.sh from $app in ubuntu:24.04"
  # Why the e2e run cannot start, if it cannot: then e2e FAILs with it, and
  # squatter and orphans FAIL for lack of an e2e data folder (VR5-2).
  prep=""
  if [ ! -x "$repo/scripts/ci/e2e.sh" ]; then
    prep="scripts/ci/e2e.sh is missing (W02)"
  else
    img=ubuntu:24.04
    if [ "$e2e_apt" = auto ]; then
      # Only what e2e.sh itself calls; the app's programs get nothing extra
      # (the versions check above ran them in the bare images).
      e2e_apt=""
      for t in python3 curl jq; do
        if grep -rqw "$t" "$repo/scripts/ci/e2e.sh" "$repo/scripts/ci/e2e" 2>/dev/null; then e2e_apt="$e2e_apt $t"; fi
      done
    fi
    if [ -n "${e2e_apt// /}" ]; then
      echo "e2e: adding to $img for e2e.sh:$e2e_apt"
      docker rm -f xmr-linux-checks-prep >/dev/null 2>&1 || true
      rc=0
      # shellcheck disable=SC2086 # a word list on purpose
      docker run --name xmr-linux-checks-prep "$img" sh -c \
        "apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends $e2e_apt" \
        > "$logs/e2e-apt.log" 2>&1 || rc=$?
      if [ "$rc" != 0 ]; then
        tail -20 "$logs/e2e-apt.log"
        prep="preparing the image: docker run of apt-get install ${e2e_apt# } in $img: exit $rc, see e2e-apt.log"
      else
        docker commit xmr-linux-checks-prep xmr-linux-checks-e2e > "$logs/e2e-commit.log" 2>&1 || rc=$?
        if [ "$rc" != 0 ]; then
          tail -5 "$logs/e2e-commit.log"
          prep="preparing the image: docker commit: exit $rc, see e2e-commit.log"
        fi
      fi
      docker rm -f xmr-linux-checks-prep >/dev/null 2>&1 || echo "NOTE docker rm of the container xmr-linux-checks-prep failed"
      img=xmr-linux-checks-e2e
    fi
  fi
  if [ -n "$prep" ]; then
    fail "e2e: $prep"
  else
    prev=$(recorded_e2e_dir)
    if [ -n "$prev" ]; then rm -rf "$prev"; fi
    e2e_dir=$(mktemp -d /tmp/xmr-linux-checks-e2e.XXXXXX)
    data="$e2e_dir/data"
    echo "$e2e_dir" > "$e2e_rec"
    echo "e2e: data folder $data (temporary; logs in $logs)"
    # The same absolute paths inside and out: deployment.json records them,
    # and the squatter and orphan checks reuse this data folder on the host.
    rc=0
    start=$(date +%s)
    docker run --rm --network none --label xmr-linux-checks --user "$uid:$gid" \
      -e HOME=/nonexistent -e PATH=/usr/bin:/bin \
      -v "$repo:$repo:ro" -v "$app:$app:ro" -v "$e2e_dir:$e2e_dir" \
      "$img" "$repo/scripts/ci/e2e.sh" --pilot "$app" --data "$data" --port-base "$base" \
      > "$logs/e2e-container.log" 2>&1 || rc=$?
    tail -30 "$logs/e2e-container.log"
    echo "e2e in $img: exit $rc after $(( $(date +%s) - start )) s"
    if [ "$rc" -eq 0 ]; then pass "e2e: dev start through consume in ubuntu:24.04 from $app"; else fail "e2e: exit $rc"; fi
  fi
fi

# squatter and orphans: this run's e2e data folder; with no e2e in --only,
# the one the last e2e run recorded.
if ! want e2e && { want squatter || want orphans; }; then
  e2e_dir=$(recorded_e2e_dir)
  if [ -n "$e2e_dir" ]; then data="$e2e_dir/data"; echo "NOTE squatter and orphans use the recorded e2e data folder $data"; fi
fi

# ----------------------------------------------------------------- squatter
if want squatter; then
  section "squatter: DEP-4 with a second uid"
  dep="$data/dev/lez/dev/deployment.json"
  if [ -z "$data" ]; then
    fail "squatter: no e2e data folder (run e2e first)"
  elif [ ! -f "$dep" ]; then
    fail "squatter: no dev deployment from the e2e run ($dep)"
  else
    port=$(python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1]))["port"])' "$dep")
    zone=$(python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1])).get("zone_id") or "00"*32)' "$dep")
    home=$(python3 -I -c 'import json,os,sys; print(os.path.realpath(json.load(open(sys.argv[1]))["sequencer_home"]))' "$dep")
    # The second uid: nobody (65534), never this runner user.
    squat_uid=65534
    [ "$squat_uid" != "$uid" ] || { fail "squatter: the runner user is uid 65534"; squat_uid=""; }
    if [ -n "$squat_uid" ]; then
      squat_dir=$(mktemp -d /tmp/xmr-squat.XXXXXX)
      install -m 0755 "$here/linux/squatter.py" "$squat_dir/sequencer_service"
      chmod 0755 "$squat_dir"
      # shellcheck disable=SC2024 # the log is the runner's own file, on purpose
      sudo setpriv --reuid="$squat_uid" --regid="$squat_uid" --clear-groups -- \
        "$squat_dir/sequencer_service" start "$home" --rpc-listen-address "127.0.0.1:$port" --zone "$zone" \
        > "$logs/squatter.log" 2>&1 &
      for _ in $(seq 50); do
        squat_pid=$(pgrep -u "$squat_uid" -f "$squat_dir/sequencer_service" | head -1 || true)
        if [ -n "$squat_pid" ] && ss -Htln "sport = :$port" | grep -q . && ss -Htln "sport = :$((port + 1))" | grep -q .; then break; fi
        sleep 0.2
      done
      echo "squatter pid ${squat_pid:-none} (uid $squat_uid) on 127.0.0.1:$port and $((port + 1)): $(tr '\0' ' ' < "/proc/$squat_pid/cmdline" 2>/dev/null)"
      for c in nopid pid; do
        if python3 -I "$here/linux/checks.py" dep4 --pilot-dir "$app" --data "$data" --squatter-pid "${squat_pid:-0}" --case "$c" \
             > "$logs/dep4-$c.log" 2>&1; then
          grep -E '^(PASS|FAIL)' "$logs/dep4-$c.log"; pass "squatter: DEP-4 [$c] every tool reports unknown"
        else
          cat "$logs/dep4-$c.log"; fail "squatter: DEP-4 [$c]"
        fi
      done
      sudo kill "$squat_pid" 2>/dev/null || true
      for _ in $(seq 50); do [ -d "/proc/$squat_pid" ] || break; sleep 0.1; done
      squat_pid=""
      sudo rm -rf "$squat_dir"; squat_dir=""
    fi
  fi
fi

# ------------------------------------------------------------------ orphans
if want orphans; then
  section "orphans: SIGKILL under a child subreaper, then start again"
  if [ -z "$data" ]; then
    fail "orphans: no e2e data folder (run e2e first)"
  elif [ ! -f "$data/dev/setup.json" ]; then
    fail "orphans: no dev setup from the e2e run in $data"
  else
    # On the runner itself (not a container): Linux is a must for prctl and
    # /proc. /nix stays readable here; the e2e check covered its absence.
    if env -i HOME=/nonexistent PATH=/usr/bin:/bin python3 -I "$here/linux/checks.py" orphans \
         --pilot-dir "$app" --data "$data" --port-base "$base" --log "$logs" > "$logs/orphans.log" 2>&1; then
      grep -E '^(PASS|FAIL|  )' "$logs/orphans.log"; pass "orphans: the next start swept the leftovers and started"
    else
      cat "$logs/orphans.log"; fail "orphans: see above"
    fi
  fi
fi

section "end"
left=$(listeners)
if [ -z "$left" ]; then pass "end: nothing listens on $base-$((base + 99))"; else fail "end: still listening: $left"; fi
finished=1
if [ ${#fails[@]} -eq 0 ]; then
  echo "linux-checks: all passed ($only)"
else
  echo "linux-checks: ${#fails[@]} failed:"; printf '  %s\n' "${fails[@]}"
  exit 1
fi
