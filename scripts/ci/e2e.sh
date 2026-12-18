#!/usr/bin/env bash
# The headless end-to-end run of the extracted package (phase G design T6;
# review-security L1). W02. Called by .github/workflows/ci.yml (step "Headless
# end-to-end"), and by the local hand-off checks (W03, LC3).
#
# Usage:
#   e2e.sh --pilot DIR --data DIR --port-base B [--deny-nix]
#          [--slow-observer N [--delay-ms D]]
#
#   --pilot DIR     the extracted variant: the folder with xmr-pilot and every
#                   program it starts. It is also the pilot's --resources.
#   --data DIR      an empty (or not yet existing) folder: the run's --data.
#   --port-base B   the test port base; the run uses B..B+99 (CI: 19800).
#   --deny-nix      macOS: /nix (so /nix/store) is unreadable for the pilot
#                   and everything it starts. On Linux, CI runs this whole
#                   script without /nix instead (ci.yml's nonix wrapper).
#   --slow-observer N  observer N (1-5) reaches the regtest monerod through
#                   the driver's loopback delay proxy on B+50, D ms a request
#                   (--delay-ms, default 3300: boldsuck's 3.3 s on 16 Dec), as
#                   XMR_PILOT_TEST_OBSERVER_DAEMON=N=http://127.0.0.1:<B+50>.
#                   The pilot honours that only with a test base, so B must
#                   be 19000-19999 (0.2.1 design 3, T6). The run then also
#                   requires that requests reached the proxy.
#
# The clean environment:
#   - the pilot gets only HOME, TMPDIR and PATH=/usr/bin:/bin. HOME and
#     TMPDIR are new empty folders next to --data (no ~/.cargo, no ~/.risc0,
#     no ~/.shared-ringdb), and its working folder is that HOME;
#   - macOS: the pilot runs under sandbox-exec with macos-deny.sb, which
#     allows writes only inside --data (and /dev), and with --deny-nix denies
#     /nix. sandbox-exec cannot be nested: do not wrap this script in one;
#   - afterwards, the run fails if any file appeared outside --data: HOME and
#     TMPDIR must still be empty, and the package folder must hold no new
#     file; on Linux, where no sandbox stops the write itself, /tmp, /var/tmp
#     and /dev/shm must hold no new file of this user either. --data may lie
#     in one of them (CI: mktemp under /tmp); its own files and HOME and
#     TMPDIR are left out, and the folder that holds them is scanned too.
#
# The run (scripts/ci/e2e/driver.py, as E1's dev_e2e): hello, status,
# set_mode dev, start (the dev LEZ setup from the bundled guests), create,
# pay (auto-mine to attested), lez_publish, lez_consume, lez_status, stop,
# shutdown, then nothing listening, no process left, and every wallet RPC on
# <data>/dev/secrets/ringdb.
#
# Needs only /bin, /usr/bin and /usr/bin/python3 (standard library); on
# Linux no ps either (the driver reads /proc; ubuntu:24.04 has no procps).
# Progress on stderr, the pilot's diagnostics included (a failed LEZ setup
# step says its cause there, in its notice and in the result's reason); the
# last stdout line is "E2E RESULT PASS|FAIL ...".
# Exit 0 when every step and check passed, 1 when one failed, 2 on bad usage.
set -euo pipefail
export LC_ALL=C
PATH=/usr/bin:/bin

die() { echo "e2e: $*" >&2; exit 2; }

here=$(cd "$(dirname "$0")" && pwd -P)
pilot="" data="" base="" deny_nix=0 slow="" delay=""
usage="usage: e2e.sh --pilot DIR --data DIR --port-base B [--deny-nix] [--slow-observer N [--delay-ms D]]"
while [ $# -gt 0 ]; do
  case "$1" in
    --pilot) [ $# -ge 2 ] || die "--pilot needs a folder"; pilot=$2; shift 2 ;;
    --data) [ $# -ge 2 ] || die "--data needs a folder"; data=$2; shift 2 ;;
    --port-base) [ $# -ge 2 ] || die "--port-base needs a number"; base=$2; shift 2 ;;
    --deny-nix) deny_nix=1; shift ;;
    --slow-observer) [ $# -ge 2 ] || die "--slow-observer needs a number"; slow=$2; shift 2 ;;
    --delay-ms) [ $# -ge 2 ] || die "--delay-ms needs a number"; delay=$2; shift 2 ;;
    *) die "unknown argument: $1 ($usage)" ;;
  esac
done
[ -n "$pilot" ] && [ -n "$data" ] && [ -n "$base" ] || die "$usage"
case "$base" in *[!0-9]*|"") die "--port-base must be a number" ;; esac
slow_args=()
if [ -n "$slow" ]; then
  case "$slow" in [1-5]) ;; *) die "--slow-observer must be 1 to 5" ;; esac
  delay=${delay:-3300}
  case "$delay" in *[!0-9]*) die "--delay-ms must be a number" ;; esac
  if [ "${#delay}" -gt 6 ] || [ "$delay" -gt 600000 ]; then die "--delay-ms must be 0 to 600000"; fi
  if [ "$base" -lt 19000 ] || [ "$base" -gt 19999 ]; then
    die "--slow-observer needs a test port base (19000-19999): the pilot honours its override only there"
  fi
  slow_args=(--slow-observer "$slow" --delay-ms "$delay")
elif [ -n "$delay" ]; then
  die "--delay-ms goes with --slow-observer"
fi
[ "$base" -ge 1024 ] && [ "$base" -le 65436 ] || die "--port-base must be from 1024 to 65436"
# Never the app's default block (18700-18799) or the real LEZ deployments'
# ports (18840-18849): not even the free-port probe may touch them.
if [ "$base" -le 18849 ] && [ $((base + 99)) -ge 18700 ]; then
  die "--port-base $base: the block $base-$((base + 99)) overlaps 18700-18849 (the app's default block and the real LEZ ports)"
fi
[ -x "$pilot/xmr-pilot" ] || die "no executable xmr-pilot in $pilot"
[ -x /usr/bin/python3 ] || die "/usr/bin/python3 is missing"
os=$(uname -s)
if [ "$deny_nix" = 1 ] && [ "$os" != Darwin ]; then
  die "--deny-nix is for macOS; on Linux run this script without /nix (ci.yml's nonix)"
fi

mkdir -p "$data"
[ -z "$(ls -A "$data")" ] || die "--data must be empty: $data"
pilot=$(cd "$pilot" && pwd -P)
data=$(cd "$data" && pwd -P)
case "$data/" in "$pilot"/*) die "--data must not be inside --pilot" ;; esac
case "$pilot/" in "$data"/*) die "--pilot must not be inside --data" ;; esac

# The empty HOME and TMPDIR, next to --data and outside it.
env_dir=$(mktemp -d "$(dirname "$data")/e2e-env.XXXXXX")
env_dir=$(cd "$env_dir" && pwd -P)
mkdir -m 0700 "$env_dir/home" "$env_dir/tmp"
marker="$env_dir/marker"
: > "$marker"
cleanup() { rm -rf "$env_dir"; }
trap cleanup EXIT

sandbox_args=()
if [ "$os" = Darwin ]; then
  [ -x /usr/bin/sandbox-exec ] || die "/usr/bin/sandbox-exec is missing"
  nix=/nonexistent-e2e-no-deny
  [ "$deny_nix" = 1 ] && nix=/nix
  sandbox_args=(--sandbox "$here/macos-deny.sb" --nix "$nix")
  # The profile itself must work: no write outside DATA, /nix as asked.
  /usr/bin/sandbox-exec -f "$here/macos-deny.sb" -D "DATA=$data" -D "NIX=$nix" /usr/bin/touch "$data/.sb-probe" \
    || die "the sandbox profile does not run"
  rm -f "$data/.sb-probe"
  if /usr/bin/sandbox-exec -f "$here/macos-deny.sb" -D "DATA=$data" -D "NIX=$nix" /usr/bin/touch "$env_dir/home/probe" 2>/dev/null; then
    die "the sandbox profile allows a write outside --data"
  fi
  if [ "$deny_nix" = 1 ] && [ -d /nix/store ] \
     && /usr/bin/sandbox-exec -f "$here/macos-deny.sb" -D "DATA=$data" -D "NIX=$nix" /bin/ls /nix/store >/dev/null 2>&1; then
    die "the sandbox profile leaves /nix/store readable"
  fi
  echo "e2e: macOS sandbox: writes only in --data$([ "$deny_nix" = 1 ] && echo ', /nix unreadable')" >&2
elif [ -d /nix/store ] && ls /nix/store >/dev/null 2>&1; then
  echo "e2e: note: /nix/store is readable here (CI runs this script without /nix)" >&2
fi

rc=0
env -i PATH=/usr/bin:/bin LC_ALL=C /usr/bin/python3 -I -B "$here/e2e/driver.py" \
  --pilot "$pilot" --data "$data" --port-base "$base" \
  --home "$env_dir/home" --tmp "$env_dir/tmp" ${sandbox_args[@]+"${sandbox_args[@]}"} \
  ${slow_args[@]+"${slow_args[@]}"} || rc=$?

# No file outside --data.
outside=0
for d in home tmp; do
  if [ -n "$(ls -A "$env_dir/$d")" ]; then
    echo "e2e: FAIL: files appeared in the run's empty $(echo $d | tr a-z A-Z):" >&2
    (cd "$env_dir/$d" && find . | head -20) >&2
    outside=1
  fi
done
scan=("$pilot")
[ "$os" = Darwin ] || scan+=(/tmp /var/tmp /dev/shm)
# When --data lies inside a scanned folder, the folder that holds --data,
# HOME and TMPDIR is scanned on its own as well: find -xdev does not enter it
# when it is another mount (linux-checks.sh bind-mounts it under /tmp).
parent=$(dirname "$data")
for d in "${scan[@]}"; do
  d=$(cd "$d" 2>/dev/null && pwd -P) || continue
  case "$parent/" in "$d"/*) [ "$parent" = "$d" ] || scan+=("$parent"); break ;; esac
done
# -path takes a pattern: escape the paths' pattern characters.
pat() { printf '%s\n' "$1" | sed 's/[][*?\\]/\\&/g'; }
data_pat=$(pat "$data") env_pat=$(pat "$env_dir")
for d in "${scan[@]}"; do
  # The real path, like --data's, so that the pruned paths match.
  d=$(cd "$d" 2>/dev/null && pwd -P) || continue
  # --data and the run's HOME and TMPDIR are pruned, not entered.
  new=$(find "$d" -xdev \( -path "$data_pat" -o -path "$env_pat" \) -prune \
          -o -newer "$marker" -user "$(id -u)" \( -type f -o -type l -o -type s \) -print 2>/dev/null | head -20 || true)
  if [ -n "$new" ]; then
    echo "e2e: FAIL: new files outside --data, in $d:" >&2
    echo "$new" >&2
    outside=1
  fi
done
if [ "$outside" = 0 ]; then
  echo "e2e: no file appeared outside --data (HOME and TMPDIR empty; $(printf '%s ' "${scan[@]}")scanned)" >&2
else
  rc=1
fi
echo "E2E EXIT $rc"
exit "$rc"
