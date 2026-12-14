#!/usr/bin/env python3
"""LEZ integration runner (design spec/LEZ-PROGRAMS-v1-alpha.md 9.2) on a programs-ABI-v2 deployment
(phase G design T3). Run with the sandbox off.

  python3 -I lez/tests/phase_d_standalone.py --ports 19600,19602 --tools-dir DIR --lez-bin-dir DIR
        [--cases all|ID,ID…] [--root DIR] [--block-seconds 2] [--evidence PATH] [--label runner] [--keep-root]
        [--released-lez-bin-dir DIR]

--tools-dir holds the v2 xmr-lez-admin, xmr-lez-relayer and xmr-coordinator (the Nix build's
alpha-programs bin/); --lez-bin-dir holds sequencer_service and wallet (the Nix LEZ build, patches
0001 and 0002). The guests are lez/programs/prebuilt/v2 (install-programs). v1 is frozen: the v2
tools refuse a v1 deployment, so no v1 case is run here. --released-lez-bin-dir is LEZ as released
(its published test accounts funded), for DEP-6's beaten sweep; without it DEP-6 checks only that
the Nix LEZ funds nothing.

Sets up one app-dev deployment (8.2) on the first port pair, runs the selected cases of every
pd/cases_*.py on that one chain (cases that leave shared state alone first, then those that change
it, each group in table order), writes the evidence file (9.4), and always stops every sequencer it
started, Ctrl-C included. The second port is for a fallback chain a case may ask for
(ctx.runner.second_chain(block_seconds=15), CON-003). See lez/tests/README.md.
"""
import argparse
import os
import shutil
import signal
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.dont_write_bytecode = True
sys.path.insert(0, HERE)

from pd import cases as cases_mod  # noqa: E402
from pd.chain import ALPHA, Ctx  # noqa: E402
from pd.evidence import Evidence, default_path  # noqa: E402
from pd.setup import SetupError, setup  # noqa: E402
from pd import ref  # noqa: E402

def tmp_base():
    # $TMPDIR. It can differ inside and outside a sandbox: give --root, --lez-bin-dir
    # and the labels' folders explicitly when sandboxed and unsandboxed commands share them.
    return os.path.realpath(os.environ.get("TMPDIR", "/tmp"))


# Ports: P and P+1 for each chain, all inside one block outside 18800-18899 (app-dev's rule).
PORT_LO, PORT_HI = 19600, 19699


def log(msg):
    print(msg, flush=True)


def check_tools(tools_dir, lez_bin_dir):
    need = [os.path.join(tools_dir, b) for b in ("xmr-lez-admin", "xmr-lez-relayer", "xmr-coordinator")]
    need += [os.path.join(lez_bin_dir, b) for b in ("sequencer_service", "wallet")]
    missing = [p for p in need if not os.access(p, os.X_OK)]
    if missing:
        raise SystemExit(f"missing programs: {missing} (build them first: nix build .#alpha-programs .#lez)")


class Runner:
    def __init__(self, args, ev):
        self.args = args
        self.ev = ev
        self.ctxs = []
        base = tmp_base()
        self.label = args.label
        self.cargo_target = None
        self.build_root = None     # v2: the guests are installed from prebuilt/v2, nothing is built
        self.tools_dir = args.tools_dir
        stamp = time.strftime("%Y%m%d-%H%M%S")
        self.root = args.root or os.path.join(base, f"xmr-lez-it-{self.label}-{stamp}")
        self.ports = args.ports

    def make_ctx(self, port, block_seconds, suffix):
        root = os.path.join(self.root, suffix)
        os.makedirs(root, mode=0o700, exist_ok=True)
        ctx = Ctx(root=root, name=f"it-{self.label}-{suffix}", port=port, tools_dir=self.tools_dir,
                  lez_bin_dir=self.args.lez_bin_dir, block_seconds=block_seconds, evidence=self.ev, label=self.label,
                  build_root=self.build_root, cargo_target=self.cargo_target)
        ctx.runner = self
        self.ctxs.append(ctx)
        return ctx

    def second_chain(self, block_seconds=15):
        """The fallback chain on the second port pair, set up on first use (CON-003's 15 s home)."""
        main = self.ctxs[0]
        if main.second is not None:
            return main.second
        if len(self.ports) < 2:
            raise RuntimeError("no second port given (--ports A,B)")
        ctx = self.make_ctx(self.ports[1], block_seconds, "b")
        main.second = ctx
        saved = main.case
        setup(ctx, log)
        ctx.case = saved
        return ctx

    def stop_all(self):
        for ctx in self.ctxs:
            if ctx.sequencer_started or os.path.exists(os.path.join(ctx.seq_home, "sequencer.pid")):
                try:
                    c = ctx.stop()
                    log(f"stopped sequencer of {ctx.name} (rc {c.rc})")
                except Exception as e:  # keep stopping the others
                    log(f"stop {ctx.name}: {e}")
            left = ctx.listeners()
            self.ev.chain(ctx)["listeners_after_stop"] = left.strip() or "none"
            if left.strip():
                log(f"WARNING: still listening on {ctx.port}-{ctx.port + 1}:\n{left}")


def parse_args(argv):
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--ports", required=True, help="A,B: RPC ports of the main and the fallback chain (each uses P and P+1)")
    p.add_argument("--root", help="the runs' root (default <tmp>/xmr-lez-it-<label>-<time>)")
    p.add_argument("--cases", default="all", help="all, or a comma-separated list of ids")
    p.add_argument("--block-seconds", type=int, default=2)
    p.add_argument("--evidence", help="evidence path (default <tmp>/xmr-lez-it-evidence-<date>.json)")
    p.add_argument("--label", default="runner", help="names target and build dirs, roots and deployments (one per agent)")
    p.add_argument("--tools-dir", required=True, help="folder with the v2 xmr-lez-admin, xmr-lez-relayer, xmr-coordinator")
    p.add_argument("--lez-bin-dir", required=True, help="sequencer_service and wallet (the Nix LEZ build)")
    p.add_argument("--released-lez-bin-dir", help="LEZ as released (test accounts funded), for DEP-6's beaten sweep")
    p.add_argument("--keep-root", action="store_true", help="keep the root after the run")
    p.add_argument("--list", action="store_true", help="list the registered cases and exit")
    a = p.parse_args(argv)
    a.ports = [int(x) for x in a.ports.split(",") if x]
    for port in a.ports:
        if not (PORT_LO <= port < PORT_HI):
            p.error(f"port {port}: this runner uses {PORT_LO}-{PORT_HI} (P and P+1)")
    return a


def main(argv=None):
    args = parse_args(sys.argv[1:] if argv is None else argv)
    registry = cases_mod.discover(os.path.join(HERE, "pd"))
    if args.list:
        for cid in cases_mod.order(list(registry), registry):
            fn, mut, mod = registry[cid]
            log(f"{cid:10} {mod:22} {'mutates_shared' if mut else ''}")
        return 0
    if args.cases == "all":
        ids = list(registry)
    else:
        ids = [x.strip() for x in args.cases.split(",") if x.strip()]
        unknown = [i for i in ids if i not in registry]
        if unknown:
            raise SystemExit(f"unknown case ids: {unknown}")
    ids = cases_mod.order(ids, registry)

    ev = Evidence(os.path.abspath(args.evidence) if args.evidence else default_path(), sys.argv)
    runner = Runner(args, ev)

    def on_signal(signum, frame):
        raise KeyboardInterrupt(f"signal {signum}")
    signal.signal(signal.SIGTERM, on_signal)
    signal.signal(signal.SIGINT, on_signal)

    results = {}
    status = 1
    try:
        check_tools(runner.tools_dir, args.lez_bin_dir)
        ref.use_run_keys(os.urandom(16))
        ctx = runner.make_ctx(args.ports[0], args.block_seconds, "a")
        log(f"root {runner.root}; cases: {', '.join(ids)}")
        try:
            setup(ctx, log)
        except SetupError as e:
            ev.doc["setup_error"] = str(e)
            log(f"SETUP FAILED: {e}")
            raise
        for cid in ids:
            rec = cases_mod.run_case(ctx, cid, registry, log)
            results[cid] = rec.status
        status = 0 if all(v == "passed" for v in results.values()) else 1
    except KeyboardInterrupt:
        log("interrupted: stopping everything")
        ev.doc["interrupted"] = True
        status = 130
    except SetupError:
        status = 2
    finally:
        signal.signal(signal.SIGINT, signal.SIG_IGN)   # a second Ctrl-C must not cut the stop short
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
        runner.stop_all()
        counts = {"passed": sum(v == "passed" for v in results.values()),
                  "failed": sum(v != "passed" for v in results.values()),
                  "not_run": len([i for i in ids if i not in results])}
        ev.doc["summary"] = {"counts": counts, "results": results, "exit": status}
        ev.write()
        log(f"evidence: {ev.path}")
        log(f"passed {counts['passed']}, failed {counts['failed']}, not run {counts['not_run']}")
        if not args.keep_root and os.path.isdir(runner.root):
            shutil.rmtree(runner.root, ignore_errors=True)
            log(f"removed {runner.root}")
    return status


if __name__ == "__main__":
    sys.exit(main())
