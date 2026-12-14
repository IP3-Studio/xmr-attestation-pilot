"""The evidence file of design 9.4: <$TMPDIR>/xmr-lez-it-evidence-<date +%F>.json by default (pass
--evidence to keep it elsewhere; spec/evidence is the docs' folder, not a run's default).

Holds the LEZ commit, binary and .bin sha256s, image ids, program ids, set id, every command with
its exit status, and per case its checks (expected vs actual), exit codes, receipts, gas, fees
and readbacks. No secrets: the output of commands marked secret (a wallet's first run) is not
kept. Paths inside alpha/ are written relative to it. Local paths remain; sanitize before sharing.
"""
import hashlib
import json
import os
import time

from . import common as cm
from .chain import ALPHA, rel


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def default_path():
    base = os.path.realpath(os.environ.get("TMPDIR", "/tmp"))
    return os.path.join(base, f"xmr-lez-it-evidence-{time.strftime('%Y-%m-%d')}.json")


class Evidence:
    def __init__(self, path, argv):
        self.path = path
        self.doc = {
            "format": "xmr-lez-phase-d-standalone/v2",
            "design": "spec/LEZ-PROGRAMS-v1-alpha.md section 9.2",
            "lez_commit": cm.LEZ_COMMIT,
            "started": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "runner_argv": [rel(a) for a in argv],
            "chains": {},
            "cases": {},
            "commands": [],
            "summary": {},
            "notice": "Throwaway deployments with test keys only. Contains local paths: sanitize before sharing.",
        }

    def chain(self, ctx) -> dict:
        return self.doc["chains"].setdefault(ctx.name, {"port": ctx.port, "block_seconds": ctx.block_seconds,
                                                        "root": rel(ctx.root)})

    def command(self, ctx, c, started, secret):
        e = {"i": len(self.doc["commands"]) + 1, "chain": ctx.name, "case": ctx.case, "label": c.label,
             "argv": [rel(a) for a in c.argv], "started": started, "secs": c.secs, "rc": c.rc}
        if secret:
            e["output"] = "not kept (holds wallet secrets)"
        else:
            e["stdout"] = c.json if c.json is not None else c.stdout[-4000:]
            if c.stderr.strip():
                e["stderr"] = c.stderr[-2000:]
        self.doc["commands"].append(e)

    def case(self, rec):
        self.doc["cases"][rec.id] = rec.to_json()

    def write(self):
        self.doc["finished"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        os.makedirs(os.path.dirname(os.path.abspath(self.path)), exist_ok=True)
        tmp = self.path + ".tmp"
        with open(tmp, "w") as f:
            json.dump(self.doc, f, indent=1, sort_keys=False, default=str)
            f.write("\n")
        os.replace(tmp, self.path)
