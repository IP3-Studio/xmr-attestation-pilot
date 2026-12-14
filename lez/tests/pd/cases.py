"""Case records and the case registry.

A case module is pd/cases_<name>.py and exports CASES = [(id, function, mutates_shared), ...].
A case function is `fn(ctx, rec)`: it makes its own agreements, records checks with
rec.check(...), and returns. An exception fails the case (with its traceback) but not the run.
A case with mutates_shared=True must restore the shared state it changed before it returns;
the runner runs those cases after all others, in table order.
"""
import glob
import importlib
import os
import time
import traceback

# Design 9.2's table order; ids not listed sort after, by name.
TABLE_ORDER = [
    "DEP-1", "DEP-5", "DEP-6", "B1-1", "B1-2",
    "ATT-001", "ATT-002", "ATT-003", "ATT-004", "ATT-005", "ATT-006", "ATT-007", "ATT-008", "ATT-009", "ATT-010",
    "ATT-011", "ATT-012", "ATT-013", "ATT-014", "ATT-015", "ATT-016", "ATT-017", "OUT-1", "OUT-2",
    "EXP-1", "EXP-2", "EXP-3",
    "CON-001", "CON-002", "CON-003", "CON-004", "CON-005", "CON-006", "CON-007", "CON-008", "CON-009", "CON-010",
    "CON-012", "NP-1", "NP-2",
    "ADM-1", "ADM-2", "ADM-3", "ADM-4", "ADM-5", "ADM-6", "ADM-7", "MAL-1", "MAL-2",
    "LIVE-001", "LIVE-002", "LIVE-003", "LIVE-004", "LIVE-008",
    "DEP-2", "DEP-3", "DEP-4",
]


def table_key(case_id):
    return (TABLE_ORDER.index(case_id), "") if case_id in TABLE_ORDER else (len(TABLE_ORDER), case_id)


class CaseRecord:
    def __init__(self, case_id, module, mutates_shared):
        self.id = case_id
        self.module = module
        self.mutates_shared = mutates_shared
        self.checks = []
        self.data = {}
        self.error = None
        self.started = self.finished = None
        self.chain = None

    def check(self, name, expected, actual, ok=None, **detail):
        """Records one check; ok defaults to expected == actual. Returns ok."""
        ok = (expected == actual) if ok is None else bool(ok)
        e = {"check": name, "ok": ok, "expected": expected, "actual": actual}
        if detail:
            e.update(detail)
        self.checks.append(e)
        return ok

    def note(self, key, value):
        self.data[key] = value
        return value

    @property
    def status(self):
        if self.error:
            return "failed"
        if not self.checks:
            return "no_checks"
        return "passed" if all(c["ok"] for c in self.checks) else "failed"

    def to_json(self):
        return {"status": self.status, "module": self.module, "mutates_shared": self.mutates_shared,
                "chain": self.chain, "started": self.started, "finished": self.finished,
                "checks": self.checks, "data": self.data, "error": self.error}


def discover(pkg_dir):
    """{id: (function, mutates_shared, module)} from every pd/cases_*.py."""
    found = {}
    for path in sorted(glob.glob(os.path.join(pkg_dir, "cases_*.py"))):
        mod_name = "pd." + os.path.basename(path)[:-3]
        mod = importlib.import_module(mod_name)
        for case_id, fn, mutates in getattr(mod, "CASES", []):
            if case_id in found:
                raise SystemExit(f"case {case_id} defined twice ({found[case_id][2]} and {mod_name})")
            found[case_id] = (fn, bool(mutates), mod_name)
    return found


def order(ids, registry):
    """Cases that leave shared state alone first, then the mutating ones; each group in table order."""
    plain = sorted([i for i in ids if not registry[i][1]], key=table_key)
    mut = sorted([i for i in ids if registry[i][1]], key=table_key)
    return plain + mut


def run_case(ctx, case_id, registry, log=print):
    fn, mutates, module = registry[case_id]
    rec = CaseRecord(case_id, module, mutates)
    rec.chain = ctx.name
    rec.started = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    ctx.case = case_id
    t0 = time.time()
    try:
        fn(ctx, rec)
    except KeyboardInterrupt:
        rec.error = "interrupted"
        raise
    except Exception as e:  # a failing case does not stop the run
        rec.error = f"{type(e).__name__}: {e}\n{traceback.format_exc(limit=6)}"
    finally:
        ctx.case = None
        rec.finished = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        rec.data.setdefault("secs", round(time.time() - t0, 1))
        ctx.ev.case(rec)
    bad = [c for c in rec.checks if not c["ok"]]
    log(f"[{rec.status:>9}] {case_id} ({rec.data['secs']}s)" + (f": {rec.error.splitlines()[0]}" if rec.error else "")
        + "".join(f"\n            {c['check']}: expected {c['expected']!r}, actual {c['actual']!r}" for c in bad))
    return rec
