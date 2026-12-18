"""The headless end-to-end run of the extracted pilot (design T6, W02).

Run by scripts/ci/e2e.sh, which prepares the clean environment; see its
header for the interface. This file drives `xmr-pilot serve` over its stdin
and stdout (spec/APP-v1-alpha.md sections 2 to 4) the way the Basecamp
backend does, in dev mode, through:

  hello, status, set_mode dev, start (the dev LEZ setup), create (the LEZ
  agreement read back before bootstrap), pay (auto-mine to attested, the
  package verified), lez_publish, lez_consume, lez_status, stop, shutdown,

then checks what is left: nothing listens on the block, no process of the
run, every process group the pilot reported is empty, HOME and TMPDIR are
still empty, and no file appeared outside --data. Every wallet RPC of the
run gets --shared-ringdb-dir <data>/dev/secrets/ringdb (RS L1).

With --slow-observer N [--delay-ms D] (0.2.1 design 3, T6; a test port base
only), observer N's daemon is a loopback delay proxy on B+50 in front of
the regtest monerod (DelayProxy, D ms a request, default 3300), given to the
pilot as XMR_PILOT_TEST_OBSERVER_DAEMON=N=http://127.0.0.1:<B+50>. The run
then also requires that requests reached the proxy, and the attested step
names the signers and what observer N's row showed (health, busy).

It uses only Python's standard library and runs as `/usr/bin/python3 -I -B`
(no site packages, no .pyc). It writes nothing: progress goes to stderr, and
a summary line "E2E RESULT ..." to stdout. Exit 0 when every step and check
passed, 1 when one failed, 2 on bad arguments.
"""

import argparse
import json
import os
import queue
import re
import signal
import socket
import subprocess
import sys
import threading
import time

AMOUNT = "1234567890123"
AFTER_BOOTSTRAP = ("bootstrapped", "waiting_payment", "in_pool", "confirming", "attesting", "attested")
# The variant's programs, for the process checks.
PROGRAMS = ("xmr-pilot", "xmr-observer", "xmr-coordinator", "xmr-lez-relayer", "xmr-lez-admin",
            "monerod", "monero-wallet-rpc", "sequencer_service", "wallet")
T0 = time.monotonic()


class Failed(Exception):
    pass


def log(msg):
    sys.stderr.write("[e2e %7.1fs] %s\n" % (time.monotonic() - T0, msg))
    sys.stderr.flush()


def check(cond, what):
    if not cond:
        raise Failed(what)


def is_hex64(v):
    return isinstance(v, str) and len(v) == 64 and all(c in "0123456789abcdefABCDEF" for c in v)


def read_json(path):
    try:
        with open(path, "rb") as f:
            return json.load(f)
    except (OSError, ValueError):
        return None


def open_ports(base):
    """Ports of the block B..B+99 that accept a connection on 127.0.0.1."""
    found = []
    for p in range(base, base + 100):
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(0.2)
        try:
            if s.connect_ex(("127.0.0.1", p)) == 0:
                found.append(p)
        finally:
            s.close()
    return found


# Linux reads /proc: the ubuntu:24.04 image linux-checks.sh runs this in has
# no procps, so no /bin/ps (CI2, R5-D3). macOS has no /proc and runs /bin/ps.
LINUX = sys.platform.startswith("linux")


def proc_cmdline(pid, root="/proc"):
    """The argument vector of /proc/<pid>/cmdline joined with single spaces
    (as ps -o args= shows it); "" when it is gone, a zombie or a kernel
    thread."""
    try:
        with open("%s/%d/cmdline" % (root, pid), "rb") as f:
            raw = f.read()
    except OSError:
        return ""
    return b" ".join(raw.rstrip(b"\0").split(b"\0")).decode("utf-8", "replace").strip()


def proc_ppid(pid, root="/proc"):
    """The parent of pid from /proc/<pid>/stat (the field after the state,
    read after the last ")", since the command name may hold one)."""
    try:
        with open("%s/%d/stat" % (root, pid), "rb") as f:
            stat = f.read().decode("utf-8", "replace")
        return int(stat[stat.rfind(")") + 1:].split()[1])
    except (OSError, ValueError, IndexError):
        return None


def proc_pids(root="/proc"):
    try:
        return sorted(int(n) for n in os.listdir(root) if n.isdigit())
    except OSError:
        return []


def processes(root="/proc"):
    """(pid, command line) of every process: /proc on Linux, /bin/ps
    elsewhere."""
    if LINUX:
        rows = []
        for pid in proc_pids(root):
            cmd = proc_cmdline(pid, root)
            if cmd:
                rows.append((pid, cmd))
        return rows
    out = subprocess.run(["/bin/ps", "-A", "-ww", "-o", "pid=", "-o", "args="],
                         stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, check=False).stdout
    rows = []
    for line in out.decode("utf-8", "replace").splitlines():
        line = line.strip()
        if not line:
            continue
        pid, _, cmd = line.partition(" ")
        if pid.isdigit():
            rows.append((int(pid), cmd.strip()))
    return rows


def ancestors(root="/proc"):
    """This driver and its ancestors: their command lines may name --data
    (e.g. the shell that started e2e.sh), and they are not the run's.

    PID 1 is always one of them: every chain of parents ends there, and no
    process of the run is ever PID 1. In linux-checks' container (docker run
    without --init) PID 1 is e2e.sh itself, whose command line names --data
    (VR6-2); with --init it would be tini, whose command line names it too.
    An orphan of the run, reparented to PID 1, is still the run's."""
    parent = {}
    if LINUX:
        for pid in proc_pids(root):
            pp = proc_ppid(pid, root)
            if pp is not None:
                parent[pid] = pp
    else:
        out = subprocess.run(["/bin/ps", "-A", "-o", "pid=", "-o", "ppid="],
                             stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, check=False).stdout
        for line in out.decode().splitlines():
            f = line.split()
            if len(f) == 2 and f[0].isdigit() and f[1].isdigit():
                parent[int(f[0])] = int(f[1])
    mine, pid = set(), os.getpid()
    while pid > 1 and pid not in mine:
        mine.add(pid)
        pid = parent.get(pid, 1)
    mine.add(1)
    return mine


def leftovers(data, root="/proc"):
    """(pid, command line) of every process whose command line names data
    and that is neither this driver nor one of its ancestors: the run's
    processes still alive. Step 7 fails on any; cleanup() kills them."""
    me = ancestors(root)
    return [(pid, c) for pid, c in processes(root) if data in c and pid not in me]


# --slow-observer (0.2.1 design 3, T6): the delay proxy listens on B+50, a
# port of the block that neither mode's stack binds (dev B+0..B+41,
# stagenet B+60..B+91), in front of the regtest monerod's RPC (B+0).
SLOW_PROXY_OFFSET = 50
OBSERVERS = 5


def observer_daemon_override(n, port):
    """The pilot's test-only override (shared input E2E; honoured only with
    a test port base 19000-19999): observer n's daemon is the proxy."""
    return "%d=http://127.0.0.1:%d" % (n, port)


class DelayProxy:
    """A loopback TCP proxy that holds each request `delay` seconds before
    forwarding it, as a slow public node does (boldsuck, 3.3 s a request on
    16 Dec). A request is the first bytes the client sends after it
    connected or after the daemon's last reply bytes, so a kept-alive HTTP
    connection is delayed once per request, never per chunk. Replies pass
    at once. Port 0 takes a free port (the self-test)."""

    def __init__(self, listen_port, target_port, delay, host="127.0.0.1"):
        self.target, self.delay = (host, target_port), delay
        self.lock = threading.Lock()
        self.connections = self.requests = self.refused = 0
        self.closed = threading.Event()
        self.socks = set()
        self.srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.srv.bind((host, listen_port))
        self.srv.listen(64)
        # accept() wakes up to see close(): closing a listening socket from
        # another thread does not wake accept() on Linux.
        self.srv.settimeout(0.2)
        self.port = self.srv.getsockname()[1]
        threading.Thread(target=self._accept, daemon=True).start()

    def _accept(self):
        while not self.closed.is_set():
            try:
                c, _ = self.srv.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            c.settimeout(None)
            threading.Thread(target=self._serve, args=(c,), daemon=True).start()

    def _serve(self, c):
        try:
            u = socket.create_connection(self.target, timeout=10)
            u.settimeout(None)
        except OSError:
            # The daemon is not there (e.g. the stack stopped): the client
            # sees its connection closed, as with the daemon itself.
            with self.lock:
                self.refused += 1
            c.close()
            return
        with self.lock:
            if self.closed.is_set():
                c.close()
                u.close()
                return
            self.connections += 1
            self.socks.update((c, u))
        turn = {"request": True}
        back = threading.Thread(target=self._pipe, args=(u, c, turn, False), daemon=True)
        back.start()
        self._pipe(c, u, turn, True)
        back.join()
        with self.lock:
            self.socks.discard(c)
            self.socks.discard(u)
        c.close()
        u.close()

    def _pipe(self, src, dst, turn, upstream):
        while True:
            try:
                data = src.recv(65536)
            except OSError:
                data = b""
            if not data:
                break
            if upstream:
                if turn["request"]:
                    turn["request"] = False
                    with self.lock:
                        self.requests += 1
                    if self.closed.wait(self.delay):
                        break
            else:
                turn["request"] = True
            try:
                dst.sendall(data)
            except OSError:
                break
        try:
            dst.shutdown(socket.SHUT_WR)
        except OSError:
            pass

    def counts(self):
        with self.lock:
            return {"connections": self.connections, "requests": self.requests, "refused": self.refused}

    def close(self):
        """Stops listening and ends every connection (a held request is
        dropped); idempotent."""
        self.closed.set()
        try:
            self.srv.close()
        except OSError:
            pass
        with self.lock:
            socks = list(self.socks)
        for s in socks:
            try:
                s.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass


def group_alive(g):
    if g <= 1:
        return False
    try:
        os.killpg(g, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True


class Pilot:
    def __init__(self, argv, env, cwd, data):
        self.data = data
        self.proc = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=None,
                                     env=env, cwd=cwd, start_new_session=True)
        self.lines = queue.Queue()
        self.replies = {}
        self.state = {}
        self.pgids = []
        self.all_pgids = set()
        self.saw_children = False
        self.notices = []
        self.violations = []
        self.leaks = []
        self.events = {}
        self.next_id = 1
        self.eof = False
        self.shown = {}
        # --slow-observer: that observer's id ("observer-4"), and what its
        # row showed: the health texts and the busy values, in order.
        self.slow = None
        self.slow_health, self.slow_busy = [], []
        threading.Thread(target=self._reader, daemon=True).start()

    def _reader(self):
        for raw in self.proc.stdout:
            self.lines.put(raw.decode("utf-8", "replace").rstrip("\n"))
        self.lines.put(None)

    def raw_line(self, wait):
        try:
            line = self.lines.get(timeout=wait)
        except queue.Empty:
            return ""
        if line is None:
            self.eof = True
            return None
        return line

    def pump(self, wait):
        if self.eof:
            time.sleep(min(wait, 0.05))
            return
        line = self.raw_line(wait)
        if not line:
            return
        for bad in ("/Users/", "/home/", "/private/", "/tmp/", "/var/folders/", "/nix/store", self.data):
            if bad in line:
                self.leaks.append("a stdout line holds %r" % bad)
        try:
            v = json.loads(line)
        except ValueError:
            self.violations.append("a stdout line is not JSON")
            return
        ev = v.get("event")
        key = ev if isinstance(ev, str) else "reply"
        self.events[key] = self.events.get(key, 0) + 1
        if ev == "state":
            self.apply_state(v.get("state") or {})
        elif ev == "notice":
            lv, text = v.get("level", "?"), v.get("text", "")
            log("notice %s: %s" % (lv, text))
            self.notices.append((lv, text))
        elif ev == "children":
            self.pgids = [int(p) for p in v.get("pgids") or [] if isinstance(p, int)]
            self.all_pgids.update(self.pgids)
            self.saw_children = True
            log("children: %d process groups" % len(self.pgids))
        elif ev is None:
            rid = v.get("id")
            if isinstance(rid, str):
                self.replies[rid] = v
            else:
                self.violations.append("a reply without an id")
        else:
            # Events this script does not act on (e.g. node_pin_mismatch,
            # which dev never sends) are counted and shown.
            log("event %s" % ev)

    def apply_state(self, s):
        for a in s.get("agreements") or []:
            stage = a.get("stage", "")
            agr = (((a.get("lez") or {}).get("agreement") or {}).get("stage"))
            agr_ok = agr in ("applied", "already_applied")
            pay = (a.get("pay") or {}).get("state", "none")
            id8 = str(a.get("agreement_id", ""))[:8]
            if stage in AFTER_BOOTSTRAP and not agr_ok:
                self.violations.append("agreement %s is %s before its LEZ agreement read back" % (id8, stage))
            if pay not in ("none", None) and not agr_ok:
                self.violations.append("agreement %s has pay %s before its LEZ agreement read back" % (id8, pay))
            lez = a.get("lez") or {}
            self.show("agreement " + id8, "stage %s | LEZ agreement %s | pay %s | conf %s | verified %s | publish %s | consume %s" % (
                stage, agr, pay, a.get("confirmations"), (a.get("package") or {}).get("verified"),
                (lez.get("publish") or {}).get("stage"), (lez.get("consume") or {}).get("stage")))
        st, lez = s.get("stack") or {}, s.get("lez") or {}
        setup = lez.get("setup") or {}
        self.show("stack", "stack %s | LEZ sequencer %s height %s | setup %s step %s | ready %s" % (
            st.get("phase"), lez.get("sequencer"), lez.get("height"), setup.get("phase"), setup.get("step"), lez.get("ready")))
        if self.slow:
            for o in st.get("observers") or []:
                if isinstance(o, dict) and o.get("id") == self.slow:
                    h, b = o.get("health"), o.get("busy")
                    if h and (not self.slow_health or self.slow_health[-1] != h):
                        self.slow_health.append(h)
                    if b and b not in self.slow_busy:
                        self.slow_busy.append(b)
                    self.show("slow " + self.slow, "%s: health %s | busy %s | waiting_for %s" % (
                        self.slow, h, json.dumps(b), json.dumps(o.get("waiting_for"))))
        self.state = s

    def show(self, key, line):
        if self.shown.get(key) != line:
            log("%s: %s" % (key, line))
            self.shown[key] = line

    def cmd(self, name, fields=None, wait=30):
        rid = "e2e-%d" % self.next_id
        self.next_id += 1
        c = {"id": rid, "cmd": name}
        c.update(fields or {})
        try:
            self.proc.stdin.write((json.dumps(c) + "\n").encode())
            self.proc.stdin.flush()
        except (BrokenPipeError, ValueError):
            raise Failed("the pilot's stdin is closed before %s" % name)
        end = time.monotonic() + wait
        while True:
            if rid in self.replies:
                return self.replies.pop(rid)
            check(not self.eof, "the pilot ended before replying to %s" % name)
            check(time.monotonic() < end, "no reply to %s within %d s" % (name, wait))
            self.pump(0.2)

    def ok(self, name, fields=None, wait=30):
        r = self.cmd(name, fields, wait)
        check(r.get("ok") is True, "%s was refused: %s" % (name, r.get("error")))
        return r.get("result")

    def wait_state(self, what, wait, pred):
        end = time.monotonic() + wait
        asked = time.monotonic()
        while True:
            s = self.state
            if pred(s):
                return s
            st = s.get("stack") or {}
            check(st.get("phase") != "error", "the stack is in error while waiting for %s: %s" % (what, st.get("detail")))
            setup = (s.get("lez") or {}).get("setup") or {}
            check(setup.get("phase") != "failed", "LEZ setup failed while waiting for %s: %s" % (what, setup))
            for a in s.get("agreements") or []:
                check(a.get("stage") != "failed", "the agreement failed while waiting for %s: %s %s" % (what, a.get("detail"), a.get("alerts")))
            check(time.monotonic() < end, "timed out after %d s waiting for %s" % (wait, what))
            check(not self.eof, "the pilot ended while waiting for %s" % what)
            if time.monotonic() - asked > 5:
                asked = time.monotonic()
                self.apply_state(self.ok("status") or {})
                continue
            self.pump(0.25)

    def wait_exit(self, wait):
        end = time.monotonic() + wait
        while time.monotonic() < end:
            rc = self.proc.poll()
            if rc is not None:
                return rc
            self.pump(0.05)
        return None

    def cleanup(self):
        """After a failure: the end of stdin stops everything (APP 2); then
        every group the pilot reported is killed, as the backend does."""
        if self.proc.poll() is None:
            log("cleanup: closing the pilot's stdin")
            try:
                self.proc.stdin.close()
            except OSError:
                pass
            if self.wait_exit(10) is None:
                log("cleanup: the pilot did not exit in 10 s; killing it")
                self.proc.kill()
                self.proc.wait()
        for g in [self.proc.pid] + sorted(self.all_pgids):
            if group_alive(g):
                log("cleanup: killing process group %d" % g)
                try:
                    os.killpg(g, signal.SIGKILL)
                except OSError:
                    pass
        # A process the pilot no longer reported (e.g. a sequencer it would
        # not vouch for) is still the run's when its command line names
        # --data: kill it too, and report it.
        try:
            left = leftovers(self.data)
        except Exception as e:  # never hide the failure that led here
            log("cleanup: the process list could not be read: %r" % (e,))
            left = []
        for pid, c in left:
            log("cleanup: killing left-over pid %d: %s" % (pid, c.split(" ")[0][-60:]))
            try:
                os.kill(pid, signal.SIGKILL)
            except OSError:
                pass


def agreement(s, aid):
    for a in s.get("agreements") or []:
        if a.get("agreement_id") == aid:
            return a
    return {}


def ls_all(d):
    """Every path below d, relative; [] when d is empty."""
    out = []
    for root, dirs, files in os.walk(d):
        for n in dirs + files:
            out.append(os.path.relpath(os.path.join(root, n), d))
    return sorted(out)


class WalletWatch:
    """Every monero-wallet-rpc of the run, sampled from the process list
    ([processes]) twice a second while the run lasts: pid -> command line. The coordinator's
    wallet RPC runs only while it works, so one look is not enough."""

    def __init__(self, data):
        self.data, self.seen, self.done = data, {}, threading.Event()
        threading.Thread(target=self._loop, daemon=True).start()

    def _loop(self):
        while not self.done.wait(0.5):
            for pid, c in processes():
                i = c.find("monero-wallet-rpc")
                if 0 <= i < c.find(" --") and self.data in c:
                    self.seen.setdefault(pid, c)

    def check(self, ringdb, steps):
        seen = dict(self.seen)
        check(seen, "no monero-wallet-rpc of the run was seen")
        want = "--shared-ringdb-dir " + ringdb + " "
        bad = [pid for pid, c in seen.items() if (c + " ").count(want) != 1]
        check(not bad, "%d of %d wallet RPCs lack exactly one --shared-ringdb-dir <data>/dev/secrets/ringdb" % (len(bad), len(seen)))
        kinds = {}
        for c in seen.values():
            k = "coordinator" if "/coordinator/" in c else "observer" if "/observers/" in c else "payer" if "/payer" in c else "other"
            kinds[k] = kinds.get(k, 0) + 1
        what = ", ".join("%s %d" % kv for kv in sorted(kinds.items()))
        log("ring database: %d wallet RPCs seen (%s), each with --shared-ringdb-dir <data>/dev/secrets/ringdb" % (len(seen), what))
        steps.append(("wallet RPCs on <data>/dev/secrets/ringdb: %d of %d (%s)" % (len(seen), len(seen), what), 0.0, time.monotonic() - T0))


def run(a, steps, findings):
    data, base = a.data, a.port_base
    ringdb = os.path.join(data, "dev", "secrets", "ringdb")
    busy = open_ports(base)
    check(not busy, "the block %d-%d is in use before the run: %s" % (base, base + 99, busy))
    env = {"HOME": a.home, "TMPDIR": a.tmp, "PATH": "/usr/bin:/bin"}
    argv = [os.path.join(a.pilot, "xmr-pilot"), "serve", "--data", data, "--resources", a.pilot, "--port-base", str(base)]
    if a.sandbox:
        argv = ["/usr/bin/sandbox-exec", "-f", a.sandbox, "-D", "DATA=" + data, "-D", "NIX=" + a.nix] + argv
    log("pilot: %s" % " ".join(argv[-8:]))
    proxy = None
    if a.slow_observer:
        # After the block check above, so that the proxy is the only thing
        # of the run listening before the start.
        proxy = DelayProxy(base + SLOW_PROXY_OFFSET, base, a.delay_ms / 1000.0)
        env["XMR_PILOT_TEST_OBSERVER_DAEMON"] = observer_daemon_override(a.slow_observer, proxy.port)
        log("slow observer: observer-%d's daemon is a delay proxy, 127.0.0.1:%d -> monerod 127.0.0.1:%d, %d ms a request (XMR_PILOT_TEST_OBSERVER_DAEMON=%s)" % (
            a.slow_observer, proxy.port, base, a.delay_ms, env["XMR_PILOT_TEST_OBSERVER_DAEMON"]))
    try:
        p = Pilot(argv, env, a.home, data)
    except BaseException:
        if proxy:
            proxy.close()
        raise
    if proxy:
        p.slow = "observer-%d" % a.slow_observer
    watch = WalletWatch(data)
    clock = [time.monotonic()]

    def step(name):
        now = time.monotonic()
        steps.append((name, now - clock[0], now - T0))
        log("STEP passed: %s (%.1f s)" % (name, now - clock[0]))
        clock[0] = now

    try:
        # hello, status, set_mode
        hello = p.raw_line(15)
        check(hello, "the pilot ended or wrote no hello line within 15 s")
        h = json.loads(hello)
        log("hello: %s" % hello)
        check(h.get("event") == "hello" and h.get("protocol") == 2 and h.get("fake") is False, "hello: %s" % hello)
        check(h.get("resources") == "bundled", "hello: resources is %r, not bundled" % h.get("resources"))
        st = p.ok("status") or {}
        p.apply_state(st)
        check(st.get("missing") in (None, []), "status: missing %s" % st.get("missing"))
        p.ok("set_mode", {"mode": "dev"})
        step("hello (protocol 2, resources bundled), status, set_mode dev")

        # 1. start: the Monero stack and the dev LEZ setup
        p.ok("start")
        s = p.wait_state("the stack running with LEZ ready", 25 * 60,
                         lambda s: (s.get("stack") or {}).get("phase") == "running" and (s.get("lez") or {}).get("ready") is True)
        lez = s.get("lez") or {}
        check(s.get("mode") == "dev", "mode %s" % s.get("mode"))
        check((lez.get("setup") or {}).get("phase") == "done", "LEZ setup %s" % lez.get("setup"))
        check(lez.get("sequencer") == "ok" and lez.get("deployment") == "dev", "LEZ %s/%s" % (lez.get("deployment"), lez.get("sequencer")))
        check(is_hex64(lez.get("zone_id")), "zone_id %s" % lez.get("zone_id"))
        cons = lez.get("consumer") or {}
        check(cons.get("configured") is True and cons.get("paused") is False, "consumer %s" % cons)
        setup = read_json(os.path.join(data, "dev", "setup.json")) or {}
        check(setup.get("port_base") == base, "setup.json's port base is %s, not %d" % (setup.get("port_base"), base))
        dep = read_json(os.path.join(data, "dev", "lez", "dev", "deployment.json")) or {}
        check(dep.get("port") == base + 40, "the dev sequencer's port is %s, not B+40" % dep.get("port"))
        obs = (s.get("stack") or {}).get("observers") or []
        check(len(obs) == 5, "%d observers, not 5" % len(obs))
        check(p.saw_children and p.pgids, "no children event with the stack running")
        height0 = int((s.get("stack") or {}).get("chain", {}).get("height") or 0)
        step("start: Monero stack running, dev LEZ setup done, lez.ready")

        # 2. create: the LEZ agreement reads back before bootstrap
        p.ok("create", {"amount_atomic": AMOUNT})
        s = p.wait_state("the agreement in state", 5 * 60, lambda s: bool(s.get("agreements")))
        aid = s["agreements"][0].get("agreement_id")
        check(is_hex64(aid), "agreement id %r" % aid)
        s = p.wait_state("the LEZ agreement and bootstrap", 10 * 60, lambda s: (
            ((agreement(s, aid).get("lez") or {}).get("agreement") or {}).get("stage") in ("applied", "already_applied")
            and agreement(s, aid).get("stage") in AFTER_BOOTSTRAP))
        agr = agreement(s, aid)["lez"]["agreement"]
        check(str(agr.get("block", "")).isdigit(), "LEZ agreement block %s" % agr)
        check(os.path.isfile(os.path.join(data, "dev", "coordinator", "agreements", aid, "lez-agreement.json")), "no lez-agreement.json")
        step("create: LEZ agreement applied, then bootstrapped")

        # 3. pay; auto-mine to attested; the package verified
        p.ok("pay", {"agreement_id": aid})
        again = p.cmd("pay", {"agreement_id": aid})
        check(again.get("ok") is False, "a second pay was accepted")
        s = p.wait_state("the payment sent", 5 * 60, lambda s: (agreement(s, aid).get("pay") or {}).get("state") == "sent")
        check(is_hex64((agreement(s, aid).get("pay") or {}).get("txid")), "pay txid %s" % agreement(s, aid).get("pay"))
        step("pay: sent (a second pay refused)")
        s = p.wait_state("attested with a verified package", 15 * 60, lambda s: (
            agreement(s, aid).get("stage") == "attested" and (agreement(s, aid).get("package") or {}).get("verified") is True))
        a1 = agreement(s, aid)
        pkg = a1.get("package") or {}
        check((pkg.get("approvals") or 0) >= 3, "approvals %s" % pkg)
        check(is_hex64(pkg.get("statement_hash")), "statement hash %s" % pkg)
        k = a1.get("k") or 10
        check((a1.get("confirmations") or 0) >= k, "confirmations %s of k = %s" % (a1.get("confirmations"), k))
        height1 = int((s.get("stack") or {}).get("chain", {}).get("height") or 0)
        check(height1 > height0, "auto-mine: the chain did not grow (%d to %d)" % (height0, height1))
        check(os.path.isfile(os.path.join(data, "dev", "coordinator", "agreements", aid, "attestation.json")), "no attestation.json")
        slow = ""
        if proxy:
            # The override must have reached the slow observer, or this run
            # was a normal one (I1 compares the two runs' times).
            n = proxy.counts()
            check(n["requests"] > 0, "slow observer: no request reached the delay proxy on 127.0.0.1:%d, so %s did not use it "
                  "(the pilot honours XMR_PILOT_TEST_OBSERVER_DAEMON only with a test port base, 19000-19999)" % (proxy.port, p.slow))
            row = next((o for o in (s.get("stack") or {}).get("observers") or [] if isinstance(o, dict) and o.get("id") == p.slow), {})
            slow = "; %s's daemon %d ms a request (%d requests, %d connections so far), at attested: health %s, busy %s; signed by %s; %s busy seen: %s" % (
                p.slow, a.delay_ms, n["requests"], n["connections"], row.get("health"), json.dumps(row.get("busy")),
                ",".join(pkg.get("observers") or []) or "?", p.slow, json.dumps(p.slow_busy) if p.slow_busy else "never")
        step("auto-mine to k confirmations, attested, package verified" + slow)

        # Every wallet RPC of the run so far (payer, observers, coordinator)
        # uses the mode's ring database under --data (RS L1).
        # 4. publish, then again
        p.ok("lez_publish", {"agreement_id": aid})
        s = p.wait_state("published", 10 * 60, lambda s: (
            ((agreement(s, aid).get("lez") or {}).get("publish") or {}).get("stage") == "published"
            and ((agreement(s, aid).get("lez") or {}).get("publish") or {}).get("running") is False))
        pb = agreement(s, aid)["lez"]["publish"]
        check(is_hex64(pb.get("tx")) and str(pb.get("block", "")).isdigit(), "publish %s" % pb)
        check(pb.get("can_send") is False, "publish can_send %s" % pb.get("can_send"))
        r = p.cmd("lez_publish", {"agreement_id": aid})
        check(r.get("ok") is False, "a second lez_publish was accepted")
        step("lez_publish: published at LEZ block %s (a second one refused)" % pb.get("block"))

        # 5. consume, then again
        p.ok("lez_consume", {"agreement_id": aid})
        s = p.wait_state("consumed", 10 * 60, lambda s: (
            ((agreement(s, aid).get("lez") or {}).get("consume") or {}).get("stage") == "consumed"
            and ((agreement(s, aid).get("lez") or {}).get("consume") or {}).get("running") is False))
        cs = agreement(s, aid)["lez"]["consume"]
        act = cs.get("act") or {}
        check(is_hex64(cs.get("tx")), "consume tx %s" % cs)
        check(is_hex64(act.get("action_reference")), "act %s" % act)
        check(act.get("statement_hash") == pkg.get("statement_hash"), "act's statement hash")
        check(act.get("beneficiary") == ((s.get("lez") or {}).get("accounts") or {}).get("admin"), "the beneficiary is not the admin account")
        r = p.cmd("lez_consume", {"agreement_id": aid})
        check(r.get("ok") is False, "a second lez_consume was accepted")
        step("lez_consume: consumed at LEZ height %s, act filled in (a second one refused)" % act.get("completed_at_lez_height"))

        # 6. lez_status, stop, shutdown
        l = p.ok("lez_status", {"agreement_id": aid}, 60) or {}
        check((l.get("consume") or {}).get("stage") in ("consumed", "already_consumed"), "lez_status consume %s" % l.get("consume"))
        d = p.ok("lez_status", {}, 60) or {}
        check(d.get("sequencer") == "ok" and d.get("ready") is True, "lez_status: %s ready %s" % (d.get("sequencer"), d.get("ready")))
        step("lez_status: agreement and deployment")

        p.ok("stop")
        s = p.wait_state("stopped", 60, lambda s: (s.get("stack") or {}).get("phase") == "stopped")
        # The driver's own delay proxy still listens (it closes after the
        # shutdown, before step 7).
        busy = [x for x in open_ports(base) if not proxy or x != proxy.port]
        check(not busy, "after stop, ports still accept connections: %s" % busy)
        check(not p.pgids, "after stop the children list is not empty: %s" % p.pgids)
        step("stop: stack stopped, the block free")

        t = time.monotonic()
        r = p.ok("shutdown")
        check(r == {}, "shutdown replied %r" % r)
        rc = p.wait_exit(15)
        took = time.monotonic() - t
        check(rc == 0, "the pilot's exit after shutdown: %s" % rc)
        check(took < 8.0, "shutdown took %.2f s; the backend waits 8 s" % took)
        step("shutdown: reply {} and exit 0 in %.2f s" % took)
        if proxy:
            proxy.close()
            log("slow observer: delay proxy closed (%s)" % json.dumps(proxy.counts(), sort_keys=True))
    except BaseException:
        if proxy:
            proxy.close()
        watch.done.set()
        # R5-D2: the pilot's error notices (a LEZ setup failure carries its
        # cause) are repeated with the result, and a failing cleanup never
        # replaces the failure that led to it.
        findings.extend(text for level, text in p.notices if level == "error")
        try:
            p.cleanup()
        except Exception as e:
            log("cleanup failed: %r" % (e,))
        raise

    # 7. nothing left
    time.sleep(0.5)
    busy = open_ports(base)
    check(not busy, "something listens on %d-%d after shutdown: %s" % (base, base + 99, busy))
    left = [(pid, c[:120]) for pid, c in leftovers(data)]
    check(not left, "processes of the run are left: %s" % left)
    alive = [g for g in [p.proc.pid] + sorted(p.all_pgids) if group_alive(g)]
    check(not alive, "reported process groups still have processes: %s" % alive)
    check(not p.violations, "protocol or order violations: %s" % p.violations[:5])
    check(not p.leaks, "absolute paths on stdout: %s" % sorted(set(p.leaks)))
    errors = [n for n in p.notices if n[0] == "error"]
    check(not errors, "error notices: %s" % errors)
    watch.done.set()
    watch.check(ringdb, steps)
    check(os.path.isdir(ringdb) and ls_all(ringdb), "the ring database <data>/dev/secrets/ringdb is empty or missing")
    step("afterwards: block free, no process of the run, %d reported groups empty, stdout clean" % len(p.all_pgids))
    log("events seen: %s" % json.dumps(p.events, sort_keys=True))


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--pilot", required=True)
    ap.add_argument("--data", required=True)
    ap.add_argument("--port-base", type=int, required=True)
    ap.add_argument("--home", required=True)
    ap.add_argument("--tmp", required=True)
    ap.add_argument("--sandbox", default="")
    ap.add_argument("--nix", default="/nonexistent-e2e-no-deny")
    ap.add_argument("--slow-observer", type=int, default=0, metavar="N",
                    help="observer N (1-5) gets its daemon through a delay proxy (needs a test base 19000-19999)")
    ap.add_argument("--delay-ms", type=int, default=3300, metavar="D", help="the proxy's delay a request (default 3300)")
    a = ap.parse_args()
    if not 0 <= a.slow_observer <= OBSERVERS:
        ap.error("--slow-observer must be 1 to %d" % OBSERVERS)
    if not 0 <= a.delay_ms <= 600000:
        ap.error("--delay-ms must be 0 to 600000")
    if a.slow_observer and not 19000 <= a.port_base <= 19999:
        ap.error("--slow-observer needs a test port base (19000-19999): the pilot honours its override only there")
    steps, findings = [], []
    ok, why = True, ""
    try:
        run(a, steps, findings)
    except Failed as e:
        ok, why = False, str(e)
    except Exception as e:  # a driver error is a failure too, never a pass
        ok, why = False, "driver error: %r" % (e,)
    sys.stderr.write("\n[e2e] steps (took, at), in seconds:\n")
    for name, took, at in steps:
        sys.stderr.write("  %7.1f %7.1f  %s\n" % (took, at, name))
    if findings:
        sys.stderr.write("[e2e] the pilot's error notices:\n")
        for text in findings[-5:]:
            sys.stderr.write("  %s\n" % text)
    slow = " slow_observer=%d delay_ms=%d" % (a.slow_observer, a.delay_ms) if a.slow_observer else ""
    print("E2E RESULT %s steps_passed=%d total=%.1fs%s%s" % ("PASS" if ok else "FAIL", len(steps), time.monotonic() - T0, slow,
                                                         "" if ok else " reason=" + json.dumps(why)))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
