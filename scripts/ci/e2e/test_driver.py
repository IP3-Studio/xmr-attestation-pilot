"""Self-test of driver.py's Linux process readers (R5-D3, L1), on a made-up
/proc tree, so it runs on any system, and of its --slow-observer delay proxy
(0.2.1 design 3, T6) on 127.0.0.1 with ports the system picks (port 0):

    /usr/bin/python3 -I -B scripts/ci/e2e/test_driver.py

The ubuntu:24.04 image that linux-checks.sh runs e2e.sh in has no procps, so
on Linux the driver reads /proc instead of running /bin/ps. It also checks
what step 7 counts as left by the run in that container, where e2e.sh is
PID 1 and names --data (VR6-2). Exit 0 when every check passed, 1
otherwise. Standard library only; it writes only a temporary folder, which
it removes.
"""

import importlib.util
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))


def load_driver():
    spec = importlib.util.spec_from_file_location("e2e_driver", os.path.join(HERE, "driver.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def main():
    d = load_driver()
    root = tempfile.mkdtemp(prefix="e2e-driver-proc.")
    fails = []

    def mk(pid, cmdline, stat, top=root):
        os.makedirs(os.path.join(top, str(pid)))
        with open(os.path.join(top, str(pid), "cmdline"), "wb") as f:
            f.write(cmdline)
        with open(os.path.join(top, str(pid), "stat"), "wb") as f:
            f.write(stat)

    def check(ok, what):
        print(("PASS " if ok else "FAIL ") + what)
        if not ok:
            fails.append(what)

    try:
        mk(1, b"/sbin/init\0", b"1 (init) S 0 1 1 0")
        mk(100, b"/v/monero-wallet-rpc\0--wallet-dir\0/data dir/dev/x\0--shared-ringdb-dir\0/data dir/dev/secrets/ringdb\0",
           b"100 (monero-wallet) S 1 100 100")
        mk(200, b"", b"200 (zz) Z 1 200 200")  # a zombie: no command line
        mk(300, b"python3\0-I\0driver.py\0", b"300 (a b) c) S 100 300 300")  # ") " inside the name
        os.makedirs(os.path.join(root, "self"))
        d.LINUX = True
        rows = d.processes(root)
        check(rows == [(1, "/sbin/init"),
                       (100, "/v/monero-wallet-rpc --wallet-dir /data dir/dev/x --shared-ringdb-dir /data dir/dev/secrets/ringdb"),
                       (300, "python3 -I driver.py")],
              "processes(): each cmdline joined with single spaces; zombies and non-pid entries skipped")
        check(d.proc_ppid(300, root) == 100, "proc_ppid() reads after the last ')' of stat")
        check(d.proc_ppid(100, root) == 1 and d.proc_ppid(999, root) is None, "proc_ppid(): the parent, None for a gone pid")
        c = rows[1][1] if len(rows) > 1 else ""
        i = c.find("monero-wallet-rpc")
        check(0 <= i < c.find(" --") and ("--shared-ringdb-dir /data dir/dev/secrets/ringdb ") in (c + " "),
              "WalletWatch's match and the ring database needle work on the /proc form")
        check(d.processes(os.path.join(root, "missing")) == [] and d.ancestors(os.path.join(root, "missing")) == {os.getpid(), 1},
              "an unreadable /proc gives no rows, and ancestors() still holds this driver and PID 1")

        # VR6-2: linux-checks' container (docker run without --init). PID 1
        # is e2e.sh, whose command line names --data, and the driver is its
        # child. Neither is the run's; an orphan of the run, reparented to
        # PID 1, still is, and a process that does not name --data is not.
        def argv(*args):
            return "".join(a + "\0" for a in args).encode()

        def stat(pid, name, ppid):
            return ("%d (%s) S %d %d %d 0" % (pid, name, ppid, pid, pid)).encode()

        me = os.getpid()
        data = "/tmp/xmr-linux-checks-e2e.Ab12Cd/data"
        seq = data + "/dev/lez/secrets/dev/sequencer"
        orphan, other = [p for p in (4242, 4243, 4300, 4301) if p != me][:2]
        box = os.path.join(root, "container")
        mk(1, argv("bash", "/repo/scripts/ci/e2e.sh", "--pilot", "/app", "--data", data, "--port-base", "19800"),
           stat(1, "bash", 0), box)
        mk(me, argv("/usr/bin/python3", "-I", "-B", "/repo/scripts/ci/e2e/driver.py", "--pilot", "/app", "--data", data),
           stat(me, "python3", 1), box)
        mk(orphan, argv("/app/sequencer_service", "start", seq), stat(orphan, "sequencer_servi", 1), box)
        mk(other, argv("sleep", "1000"), stat(other, "sleep", 1), box)
        check(d.ancestors(box) == {me, 1}, "ancestors() in the container: the driver and PID 1 (e2e.sh), not PID 1's other children")
        left = d.leftovers(data, box)
        check(left == [(orphan, "/app/sequencer_service start " + seq)],
              "leftovers() (step 7, cleanup) in the container: the run's orphan, not PID 1 (e2e.sh names --data) nor the driver: %r" % (left,))
        os.remove(os.path.join(box, str(orphan), "cmdline"))  # the orphan gone: a green run
        left = d.leftovers(data, box)
        check(left == [], "a green run in the container leaves no leftovers, its own PID 1 included: %r" % (left,))
    finally:
        shutil.rmtree(root, ignore_errors=True)
    slow_observer_checks(d, check)
    print("test_driver: %d failed" % len(fails))
    return 1 if fails else 0


class LineEcho:
    """A stand-in daemon on 127.0.0.1 (a port the system picks): every
    complete line it receives is sent back, on kept-alive connections."""

    def __init__(self):
        self.srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.srv.bind(("127.0.0.1", 0))
        self.srv.listen(16)
        self.srv.settimeout(0.2)
        self.port = self.srv.getsockname()[1]
        self.stop = threading.Event()
        self.conns = []
        threading.Thread(target=self._accept, daemon=True).start()

    def _accept(self):
        while not self.stop.is_set():
            try:
                c, _ = self.srv.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            c.settimeout(None)
            self.conns.append(c)
            threading.Thread(target=self._serve, args=(c,), daemon=True).start()

    def _serve(self, c):
        buf = b""
        while True:
            try:
                data = c.recv(65536)
            except OSError:
                return
            if not data:
                c.close()
                return
            buf += data
            while b"\n" in buf:
                line, buf = buf.split(b"\n", 1)
                try:
                    c.sendall(line + b"\n")
                except OSError:
                    return

    def close(self):
        self.stop.set()
        self.srv.close()
        for c in self.conns:
            try:
                c.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass


def ask(sock, payload):
    """Sends payload (one line) and reads its echo; (reply, seconds)."""
    t = time.monotonic()
    sock.sendall(payload)
    got = b""
    while len(got) < len(payload):
        data = sock.recv(65536)
        if not data:
            break
        got += data
    return got, time.monotonic() - t


def slow_observer_checks(d, check):
    """--slow-observer: the override's form, the argument rules, and the
    delay proxy (once per request on a kept-alive connection, data intact,
    a closed daemon, close() ending held requests and the listener)."""
    check(d.observer_daemon_override(4, 19850) == "4=http://127.0.0.1:19850",
          "observer_daemon_override(): N=http://127.0.0.1:P, the shared input E2E's form")
    check(d.SLOW_PROXY_OFFSET == 50, "the proxy's port is B+50, outside both modes' ports")

    drv = os.path.join(HERE, "driver.py")
    common = ["--pilot", "/nonexistent", "--data", "/nonexistent", "--home", "/nonexistent", "--tmp", "/nonexistent"]
    for args, what in ((["--port-base", "19850", "--slow-observer", "6"], "--slow-observer 6"),
                       (["--port-base", "19850", "--slow-observer", "4", "--delay-ms", "-1"], "--delay-ms -1"),
                       (["--port-base", "18000", "--slow-observer", "4"], "--slow-observer outside a test base")):
        r = subprocess.run([sys.executable, "-I", "-B", drv] + common + args,
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30)
        check(r.returncode == 2 and b"E2E RESULT" not in r.stdout, "driver.py refuses %s (exit 2, no run): exit %s" % (what, r.returncode))

    delay = 0.4
    up = proxy = None
    socks = []
    try:
        up = LineEcho()
        proxy = d.DelayProxy(0, up.port, delay)
        c = socket.create_connection(("127.0.0.1", proxy.port), timeout=10)
        socks.append(c)
        times = []
        for i in range(3):
            reply, took = ask(c, b"ping %d\n" % i)
            times.append(took)
            check(reply == b"ping %d\n" % i, "proxy: request %d's reply intact on a kept-alive connection" % i)
        check(all(delay <= t < delay + 1.5 for t in times),
              "proxy: each of 3 requests on one connection held about %.1f s: %s" % (delay, ["%.2f" % t for t in times]))
        blob = b"x" * 300000 + b"\n"
        reply, took = ask(c, blob)
        check(reply == blob and delay <= took < 2 * delay, "proxy: a 300 kB request (many chunks) is held once, not per chunk, and arrives intact (%.2f s)" % took)
        n = proxy.counts()
        check(n == {"connections": 1, "requests": 4, "refused": 0}, "proxy: 4 requests on 1 connection counted: %s" % n)

        c2 = socket.create_connection(("127.0.0.1", proxy.port), timeout=10)
        socks.append(c2)
        reply, took = ask(c2, b"second\n")
        check(reply == b"second\n" and took >= delay and proxy.counts()["connections"] == 2,
              "proxy: a second connection is held as well (%.2f s)" % took)

        # A request held when close() comes: the client sees its connection
        # end at once, not after the delay, and nothing listens any more.
        slow = d.DelayProxy(0, up.port, 30)
        c3 = socket.create_connection(("127.0.0.1", slow.port), timeout=10)
        socks.append(c3)
        c3.sendall(b"held\n")
        time.sleep(0.3)
        t = time.monotonic()
        slow.close()
        try:
            end = c3.recv(100)
        except OSError:
            end = b""
        took = time.monotonic() - t
        check(end == b"" and took < 3, "proxy: close() ends a held request's connection (EOF in %.2f s, not 30 s)" % took)
        time.sleep(0.4)
        probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        probe.settimeout(2)
        refused = probe.connect_ex(("127.0.0.1", slow.port)) != 0
        probe.close()
        check(refused, "proxy: after close() nothing listens on its port")
        slow.close()  # idempotent

        # The daemon gone (the stack stopped): a new client is closed.
        up.close()
        time.sleep(0.3)
        c4 = socket.create_connection(("127.0.0.1", proxy.port), timeout=10)
        socks.append(c4)
        try:
            end = c4.recv(100)
        except OSError:
            end = b""
        check(end == b"" and proxy.counts()["refused"] >= 1, "proxy: with the daemon gone a client's connection is closed: %s" % proxy.counts())
    except Exception as e:  # a broken proxy fails the test, never hangs or passes it
        check(False, "proxy: unexpected %r" % (e,))
    finally:
        if proxy:
            proxy.close()
        if up:
            up.close()
        for s in socks:
            s.close()


if __name__ == "__main__":
    sys.exit(main())
