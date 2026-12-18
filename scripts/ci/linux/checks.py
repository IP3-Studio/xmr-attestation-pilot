#!/usr/bin/env python3
"""Helpers of scripts/ci/linux-checks.sh (phase G design T7). Run with -I.

  checks.py modes LGX VARIANT DIR
      The installed folder DIR keeps the variant's file modes (RF L4,
      catalogue F18: lgpm restores each mode and adds owner-write).
  checks.py pin LOCK --basecamp V --commit C --rev R --nar H
      Basecamp V's flake.lock LOCK (read at its tag's commit C) pins the
      root input logos-package-manager at R with narHash H (0.2.1 B42a).
  checks.py same-tree A B
      Folders A and B hold the same paths, types, modes, symlink targets
      and file contents (two lgpm installs of one .lgx; 0.2.1 B42a).
  checks.py dep4 --pilot-dir V --data D --squatter-pid N [--case nopid|pid]
      DEP-4 with a second uid (RS M3): every tool reports `sequencer:
      unknown`, fails and reports no stage as success.
  checks.py orphans --pilot-dir V --data D --port-base B --log DIR
      RS M4: under a child subreaper the pilot is SIGKILLed; the next start
      sweeps its leftovers and starts (Linux only).

Each prints PASS/FAIL lines and exits 0 only when everything passed.
"""
import argparse
import hashlib
import json
import os
import queue
import signal
import stat
import subprocess
import sys
import tarfile
import threading
import time

FAILS = []


def check(ok, what, detail=""):
    print(f"{'PASS' if ok else 'FAIL'} {what}{': ' + detail if detail else ''}", flush=True)
    if not ok:
        FAILS.append(what)
    return ok


# ---------------------------------------------------------------- modes
def cmd_modes(a):
    prefix = f"variants/{a.variant}/"
    seen = 0
    with tarfile.open(a.lgx, "r:gz") as t:
        for m in t.getmembers():
            if not m.name.startswith(prefix) or m.name == prefix or not m.isfile():
                continue
            rel = m.name[len(prefix):]
            p = os.path.join(a.dir, rel)
            seen += 1
            try:
                st = os.lstat(p)
            except OSError as e:
                check(False, f"installed {rel}", str(e))
                continue
            want = (m.mode | 0o200) & 0o7777
            got = stat.S_IMODE(st.st_mode)
            if got != want:
                check(False, f"mode of {rel}", f"{oct(got)} installed, {oct(m.mode)} in the .lgx (want {oct(want)})")
            if got & 0o022:
                check(False, f"no g+w/o+w on {rel}", oct(got))
    check(seen > 0, f"the .lgx has files under {prefix}", f"{seen} files compared")
    for p in ("xmr-pilot", "xmr-observer", "xmr-coordinator", "xmr-lez-relayer", "xmr-lez-admin",
              "sequencer_service", "wallet", "monerod", "monero-wallet-rpc"):
        check(os.access(os.path.join(a.dir, p), os.X_OK), f"installed {p} is executable")
    if not FAILS:
        print(f"PASS all {seen} file modes kept (owner-write added)")


# ---------------------------------------------------------------- pin
def cmd_pin(a):
    with open(a.lock) as f:
        lock = json.load(f)
    nodes = lock["nodes"]
    name = nodes[lock["root"]]["inputs"].get("logos-package-manager")
    what = f"Basecamp {a.basecamp} ({a.commit[:7]}) pins lgpm {a.rev[:7]}"
    if not isinstance(name, str):
        check(False, what, f"root input logos-package-manager is {name!r}")
        return
    got = nodes[name].get("locked", {})
    want = {"type": "github", "owner": "logos-co", "repo": "logos-package-manager",
            "rev": a.rev, "narHash": a.nar}
    bad = {k: got.get(k) for k in want if got.get(k) != want[k]}
    check(not bad, what, f"its flake.lock has {bad}" if bad else f"narHash {a.nar}")


# ---------------------------------------------------------------- same-tree
def tree(root):
    out = {}
    for d, dirs, files in os.walk(root):
        for n in dirs + files:
            p = os.path.join(d, n)
            st = os.lstat(p)
            mode = oct(stat.S_IMODE(st.st_mode))
            if stat.S_ISLNK(st.st_mode):
                out[os.path.relpath(p, root)] = ("link", os.readlink(p))
            elif stat.S_ISDIR(st.st_mode):
                out[os.path.relpath(p, root)] = ("dir", mode)
            elif stat.S_ISREG(st.st_mode):
                h = hashlib.sha256()
                with open(p, "rb") as f:
                    for b in iter(lambda: f.read(1 << 20), b""):
                        h.update(b)
                out[os.path.relpath(p, root)] = ("file", mode, h.hexdigest())
            else:
                out[os.path.relpath(p, root)] = ("other", mode)
    return out


def cmd_same_tree(a):
    ta, tb = tree(a.a), tree(a.b)
    diff = sorted(k for k in set(ta) | set(tb) if ta.get(k) != tb.get(k))
    for k in diff[:20]:
        check(False, f"same {k}", f"{ta.get(k, 'absent')} in {a.a}, {tb.get(k, 'absent')} in {a.b}")
    check(len(ta) > 0 and not diff, "the same files",
          f"{len(ta)} entries in each" if not diff else f"{len(diff)} differ")


# ---------------------------------------------------------------- dep4
SUCCESS_STAGES = {"applied", "already_applied", "published", "consumed", "ok", "done", "accepted"}


def walk(v, key=None):
    if isinstance(v, dict):
        for k, x in v.items():
            yield from walk(x, k)
    elif isinstance(v, list):
        for x in v:
            yield from walk(x, key)
    else:
        yield key, v


def listener_uids(port):
    """uids of the LISTEN rows on 127.0.0.1/0.0.0.0/:: port, from /proc/net."""
    uids = set()
    for f in ("/proc/net/tcp", "/proc/net/tcp6"):
        try:
            rows = open(f).read().splitlines()[1:]
        except OSError:
            continue
        for r in rows:
            c = r.split()
            if len(c) > 7 and c[3] == "0A" and int(c[1].rsplit(":", 1)[1], 16) == port:
                uids.add(int(c[7]))
    return uids


def cmd_dep4(a):
    data, v = a.data, a.pilot_dir
    root = os.path.join(data, "dev", "lez")
    dep = json.load(open(os.path.join(root, "dev", "deployment.json")))
    home, port, app = dep["sequencer_home"], int(dep["port"]), dep["app_id"]
    me = os.getuid()
    uids = listener_uids(port) | listener_uids(port + 1)
    check(bool(uids) and me not in uids, f"P={port} and P+1 are held by another uid only",
          f"listener uids {sorted(uids)}, this uid {me}")
    pidfile = os.path.join(home, "sequencer.pid")
    saved = pidfile + ".w03-saved"
    if os.path.exists(pidfile):
        # A stale pid file of the stopped run is set aside and put back.
        os.rename(pidfile, saved)
    if a.case == "pid":
        # The home vouches for the squatter's pid (cmdline matches): only the
        # owner and listener checks stand between it and `ok`.
        with open(pidfile, "w") as f:
            f.write(f"{a.squatter_pid}\n")
    agr_dir = os.path.join(data, "dev", "coordinator", "agreements")
    agrs = sorted(d for d in (os.listdir(agr_dir) if os.path.isdir(agr_dir) else [])
                  if os.path.exists(os.path.join(agr_dir, d, "attestation.json")))
    tools = [
        ("admin show", [f"{v}/xmr-lez-admin", "show", "--deployment", "dev", "--root", root, "--app-id", app]),
        ("admin consumer-pause", [f"{v}/xmr-lez-admin", "consumer-pause", "--deployment", "dev", "--root", root,
                                  "--app-id", app, "--reason", "dep4"]),
    ]
    rel = [f"{v}/xmr-lez-relayer", "--deployment", os.path.join(root, "dev")]
    if check(bool(agrs), "an agreement with attestation.json from the dev run", agr_dir):
        pkg = os.path.join(agr_dir, agrs[0], "attestation.json")
        tools += [
            ("relayer status", rel + ["status", "--app-id", app, "--agreement-id", agrs[0]]),
            ("relayer publish", rel + ["publish", "--package", pkg]),
            ("relayer consume", rel + ["consume", "--package", pkg]),
        ]
    try:
        for name, argv in tools:
            p = subprocess.run(argv, capture_output=True, text=True, timeout=60)
            out = p.stdout.strip()
            print(f"  [{a.case}] {name}: exit {p.returncode}: {out[:400]}", flush=True)
            try:
                vals = list(walk(json.loads(out)))
            except ValueError:
                vals = []
            unknown = any(k in ("sequencer", "stage") and x == "unknown" for k, x in vals) \
                or "sequencer: unknown" in out
            seq_ok = any(k == "sequencer" and x == "ok" for k, x in vals)
            success = sorted({x for k, x in vals if k == "stage" and x in SUCCESS_STAGES})
            check(p.returncode != 0 and unknown and not seq_ok and not success,
                  f"DEP-4 [{a.case}] {name}: sequencer unknown, nothing reported as success",
                  f"exit {p.returncode}, unknown={unknown}, sequencer_ok={seq_ok}, success stages={success}")
    finally:
        if a.case == "pid":
            os.unlink(pidfile)
        if os.path.exists(saved):
            os.rename(saved, pidfile)


# ---------------------------------------------------------------- orphans
def proc_stat(pid):
    try:
        s = open(f"/proc/{pid}/stat").read()
    except OSError:
        return None
    rest = s[s.rindex(")") + 2:].split()
    return {"state": rest[0], "ppid": int(rest[1]), "start": rest[19]}


def cmdline(pid):
    try:
        return open(f"/proc/{pid}/cmdline", "rb").read().replace(b"\0", b" ").decode(errors="replace").strip()
    except OSError:
        return ""


def all_stats():
    out = {}
    for d in os.listdir("/proc"):
        if d.isdigit():
            s = proc_stat(int(d))
            if s:
                out[int(d)] = s
    return out


def descendants(root):
    st = all_stats()
    kids = {}
    for p, s in st.items():
        kids.setdefault(s["ppid"], []).append(p)
    found, todo = {}, [root]
    while todo:
        for c in kids.get(todo.pop(), []):
            if st[c]["state"] not in "ZX":
                found[c] = st[c]["start"]
            todo.append(c)
    return found


def alive(pid, start):
    s = proc_stat(pid)
    return bool(s) and s["start"] == start and s["state"] not in "ZX"


def reap(keep):
    """Reap zombie children adopted by this subreaper, except `keep`."""
    me = os.getpid()
    for p, s in all_stats().items():
        if s["ppid"] == me and s["state"] == "Z" and p not in keep:
            try:
                os.waitpid(p, os.WNOHANG)
            except ChildProcessError:
                pass


class Pilot:
    def __init__(self, a, n):
        self.log = open(os.path.join(a.log, f"orphans-pilot-{n}.stderr"), "w")
        self.out = open(os.path.join(a.log, f"orphans-pilot-{n}.stdout"), "w")
        argv = [f"{a.pilot_dir}/xmr-pilot", "serve", "--data", a.data, "--resources", a.pilot_dir,
                "--port-base", str(a.port_base)]
        self.p = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=self.log, text=True)
        self.q, self.replies, self.state, self.n = queue.Queue(), {}, {}, 0
        threading.Thread(target=self._read, daemon=True).start()

    def _read(self):
        for line in self.p.stdout:
            self.out.write(line)
            self.out.flush()
            self.q.put(line)
        self.q.put(None)

    def pump(self, wait):
        try:
            line = self.q.get(timeout=wait)
        except queue.Empty:
            return
        if line is None:
            raise RuntimeError(f"the pilot ended (exit {self.p.poll()})")
        try:
            v = json.loads(line)
        except ValueError:
            return
        if v.get("event") == "state":
            self.state = v.get("state") or {}
        elif "id" in v and "ok" in v:
            self.replies[v["id"]] = v

    def cmd(self, name, wait=60, **fields):
        self.n += 1
        cid = f"w03-{self.n}"
        self.p.stdin.write(json.dumps({"id": cid, "cmd": name, **fields}) + "\n")
        self.p.stdin.flush()
        end = time.time() + wait
        while time.time() < end:
            if cid in self.replies:
                r = self.replies.pop(cid)
                if name == "status" and r.get("ok"):
                    self.state = r.get("result") or {}
                return r
            self.pump(0.2)
        raise RuntimeError(f"no reply to {name} within {wait} s")

    def wait_ready(self, wait):
        end, asked = time.time() + wait, 0
        while time.time() < end:
            s = self.state
            if (s.get("stack") or {}).get("phase") == "running" and (s.get("lez") or {}).get("ready") is True:
                return True
            if (s.get("stack") or {}).get("phase") == "error":
                raise RuntimeError(f"stack error: {(s.get('stack') or {}).get('detail')}")
            if time.time() - asked > 5:
                asked = time.time()
                self.cmd("status", 30)
            self.pump(0.5)
        raise RuntimeError(f"not running with LEZ ready within {wait} s: {json.dumps(self.state)[:600]}")

    def start(self, wait):
        self.pump(10)  # the hello line
        r = self.cmd("status", 30)
        if not r.get("ok"):
            raise RuntimeError(f"status refused: {r.get('error')}")
        r = self.cmd("set_mode", 30, mode="dev")
        if not r.get("ok"):
            raise RuntimeError(f"set_mode dev refused: {r.get('error')}")
        r = self.cmd("start", 120)
        if not r.get("ok"):
            raise RuntimeError(f"start refused: {r.get('error')}")
        return self.wait_ready(wait)


def cmd_orphans(a):
    import ctypes
    libc = ctypes.CDLL(None, use_errno=True)
    PR_SET_CHILD_SUBREAPER = 36
    check(libc.prctl(PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0) == 0, "this driver is a child subreaper",
          f"pid {os.getpid()}, errno {ctypes.get_errno()}")
    os.makedirs(a.log, exist_ok=True)
    p1 = p2 = None
    try:
        p1 = Pilot(a, 1)
        t = time.time()
        p1.start(a.timeout)
        print(f"  pilot 1 (pid {p1.p.pid}) running with LEZ ready after {time.time() - t:.0f} s", flush=True)
        time.sleep(5)
        # Everything under this subreaper but the pilot: its children and
        # any daemon that double-forked and is already adopted by us.
        before = descendants(os.getpid())
        before.pop(p1.p.pid, None)
        print(f"  pilot 1 has {len(before)} live descendants:", flush=True)
        for pid in sorted(before):
            print(f"    {pid}: {cmdline(pid)[:160]}")
        check(len(before) > 0, "pilot 1 started children")
        os.kill(p1.p.pid, signal.SIGKILL)
        p1.p.wait(30)
        time.sleep(10)  # PR_SET_PDEATHSIG (SIGTERM) and shutdown of direct children
        reap({})
        left = {p: s for p, s in before.items() if alive(p, s)}
        print(f"  after SIGKILL: {len(left)} leftovers still run", flush=True)
        for pid in sorted(left):
            s = proc_stat(pid)
            print(f"    {pid} (ppid {s['ppid'] if s else '?'}, subreaper {os.getpid()}): {cmdline(pid)[:160]}")
        p2 = Pilot(a, 2)
        t = time.time()
        p2.start(a.timeout)
        print(f"  pilot 2 (pid {p2.p.pid}) running with LEZ ready after {time.time() - t:.0f} s", flush=True)
        check(True, "the next start starts after the SIGKILL")
        reap({p2.p.pid})
        still = sorted(p for p, s in left.items() if alive(p, s))
        check(not still, "the next start swept every leftover of pilot 1",
              f"{len(left)} leftovers, {len(still)} still running: {[cmdline(p)[:100] for p in still]}")
        p2.cmd("shutdown", 300)
        p2.p.wait(300)
        check(True, "pilot 2 shut down", f"exit {p2.p.returncode}")
    except Exception as e:  # noqa: BLE001 - every failure is a FAIL line
        check(False, "orphan case ran to the end", repr(e))
    finally:
        for p in (p1, p2):
            if p and p.p.poll() is None:
                p.p.kill()
                p.p.wait(30)
        time.sleep(5)
        reap({})
        rest = descendants(os.getpid())
        check(not rest, "nothing left running after the shutdown", str({p: cmdline(p)[:100] for p in rest}))
        for pid in rest:
            try:
                os.kill(pid, signal.SIGKILL)
            except OSError:
                pass
        time.sleep(1)
        reap({})


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    m = sub.add_parser("modes")
    m.add_argument("lgx")
    m.add_argument("variant")
    m.add_argument("dir")
    p = sub.add_parser("pin")
    p.add_argument("lock")
    for k in ("--basecamp", "--commit", "--rev", "--nar"):
        p.add_argument(k, required=True)
    s = sub.add_parser("same-tree")
    s.add_argument("a")
    s.add_argument("b")
    d = sub.add_parser("dep4")
    d.add_argument("--pilot-dir", required=True)
    d.add_argument("--data", required=True)
    d.add_argument("--squatter-pid", required=True, type=int)
    d.add_argument("--case", choices=["nopid", "pid"], default="nopid")
    o = sub.add_parser("orphans")
    o.add_argument("--pilot-dir", required=True)
    o.add_argument("--data", required=True)
    o.add_argument("--port-base", required=True, type=int)
    o.add_argument("--log", required=True)
    o.add_argument("--timeout", type=int, default=1800)
    a = ap.parse_args()
    {"modes": cmd_modes, "pin": cmd_pin, "same-tree": cmd_same_tree,
     "dep4": cmd_dep4, "orphans": cmd_orphans}[a.cmd](a)
    if FAILS:
        print(f"FAILED {len(FAILS)}: {FAILS}")
        sys.exit(1)


if __name__ == "__main__":
    main()
