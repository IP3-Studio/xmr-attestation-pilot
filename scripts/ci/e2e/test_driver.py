"""Self-test of driver.py's Linux process readers (R5-D3, L1), on a made-up
/proc tree, so it runs on any system:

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
import sys
import tempfile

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
    print("test_driver: %d failed" % len(fails))
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
