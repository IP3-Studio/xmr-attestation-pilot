#!/usr/bin/env python3
"""Tests of the fake pilot (spec/APP-v1-alpha.md section 8, draft 4: 0.2.0; 0.2.1 design draft 2).

    /usr/bin/python3 -I basecamp/fake-pilot/test_fake_pilot.py

Each scenario runs the fake in its own scratch root under $TMPDIR (data
folder, alpha folder, HOME, TMPDIR, working folder, control file), with a
short tick. Scenarios run in parallel. At the end each root is compared with
its snapshot: only the data folder and the control file (written by the test)
may change, and the fake-pilot folder itself must be unchanged.
No network, no ports; the sandbox may stay on.
"""
import json
import os
import queue
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
import traceback

# fake_constants() loads the fake as a module: no bytecode cache may land in
# the fake-pilot folder (every scenario checks that folder is unchanged).
sys.dont_write_bytecode = True

HERE = os.path.dirname(os.path.abspath(__file__))
FAKE = os.path.join(HERE, "xmr-pilot-fake")
TICK = "0.1"
WAIT = 20.0
ADDRESS_RE = re.compile(r"\b5[1-9A-HJ-NP-Za-km-z]{94}\b")
HEX64_RE = re.compile(r"[0-9a-f]{64}")
STEPS = ["init", "install-programs", "deploy", "register-set", "allow-set",
         "consumer-config", "consumer-unpause", "show"]
# Round 3 (U02): the repository files the fake must agree with, when this runs
# from a checkout (the backend-tests build copies only src, native-tests and
# fake-pilot, so there these two checks say they were skipped).
REPO = os.path.dirname(os.path.dirname(HERE))
EXPECTED_IMAGES_RS = os.path.join(REPO, "crates", "xmr-lez-admin", "src", "expected_images.rs")
PINS_RS = os.path.join(REPO, "crates", "xmr-pilot", "src", "pins.rs")


def xmr_atomic(text):
    whole, _, frac = text.partition(".")
    return str(int(whole) * 10 ** 12 + int((frac + "0" * 12)[:12]))


def snapshot(root):
    out = {}
    for d, dirs, files in os.walk(root):
        for name in dirs + files:
            p = os.path.join(d, name)
            try:
                st = os.lstat(p)
            except OSError:
                continue
            out[p] = (st.st_mtime_ns, st.st_size, st.st_mode)
    return out


class Failure(Exception):
    pass


class Fake:
    def __init__(self, root, env=None, name="fake", args=None):
        self.root = root
        self.name = name
        # The arguments after --data D: the alpha folder by default (a
        # developer override); a scenario may pass --resources instead.
        self.args = args or ["--alpha", os.path.join(root, "alpha")]
        self.data = os.path.join(root, "data")
        self.control = os.path.join(root, "control.json")
        for d in ("data", "alpha", "home", "tmp", "cwd"):
            os.makedirs(os.path.join(root, d), exist_ok=True)
        self.env = {"PATH": "/usr/bin:/bin", "HOME": os.path.join(root, "home"),
                    "TMPDIR": os.path.join(root, "tmp"), "XMR_FAKE_TICK": TICK,
                    "XMR_FAKE_CONTROL": self.control, "XMR_PILOT_PORT_BASE": "19000"}
        self.env.update(env or {})
        self.start()

    def start(self):
        self.lock = threading.Condition()
        self.hello = None
        self.states = []  # (time, state)
        self.notices = []
        self.children = []  # pgid lists, in order
        self.pins = []  # node_pin_mismatch events (R3-D3)
        self.replies = {}
        self.other = []
        self.next_id = 0
        self.proc = subprocess.Popen(
            [sys.executable, "-I", FAKE, "serve", "--data", self.data] + self.args,
            cwd=os.path.join(self.root, "cwd"), env=self.env, stdin=subprocess.PIPE,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        self.stderr = []
        threading.Thread(target=self._read, daemon=True).start()
        threading.Thread(target=lambda: self.stderr.extend(self.proc.stderr), daemon=True).start()

    def _read(self):
        for raw in self.proc.stdout:
            try:
                obj = json.loads(raw)
            except ValueError:
                obj = {"_raw": raw}
            with self.lock:
                if obj.get("event") == "hello":
                    self.hello = obj
                elif obj.get("event") == "state":
                    self.states.append((time.monotonic(), obj["state"]))
                elif obj.get("event") == "notice":
                    self.notices.append(obj)
                elif obj.get("event") == "children":
                    self.children.append(obj["pgids"])
                elif obj.get("event") == "node_pin_mismatch":
                    self.pins.append(obj)
                elif "id" in obj:
                    if obj["id"] in self.replies:
                        self.other.append(("duplicate reply", obj))
                    self.replies[obj["id"]] = obj
                else:
                    self.other.append(obj)
                self.lock.notify_all()

    def cmd(self, name, **fields):
        self.next_id += 1
        cid = "%s-%d" % (name, self.next_id)
        msg = dict(fields, id=cid, cmd=name)
        self.proc.stdin.write((json.dumps(msg) + "\n").encode())
        self.proc.stdin.flush()
        end = time.monotonic() + 5
        with self.lock:
            while cid not in self.replies:
                left = end - time.monotonic()
                if left <= 0:
                    raise Failure("%s: no reply to %s" % (self.name, name))
                self.lock.wait(left)
            return self.replies[cid]

    def ok(self, name, **fields):
        r = self.cmd(name, **fields)
        if not r.get("ok"):
            raise Failure("%s: %s refused: %s" % (self.name, name, r.get("error")))
        return r.get("result")

    def refused(self, name, **fields):
        r = self.cmd(name, **fields)
        if r.get("ok"):
            raise Failure("%s: %s was accepted, expected a refusal" % (self.name, name))
        return r.get("error")

    def latest(self):
        with self.lock:
            return self.states[-1][1] if self.states else None

    def wait(self, pred, what, timeout=WAIT, since=0):
        """Wait for a state event (index >= since) for which pred holds."""
        end = time.monotonic() + timeout
        i = since
        with self.lock:
            while True:
                while i < len(self.states):
                    s = self.states[i][1]
                    i += 1
                    try:
                        if pred(s):
                            return s
                    except (KeyError, IndexError, TypeError):
                        pass
                left = end - time.monotonic()
                if left <= 0 or self.proc.poll() is not None:
                    raise Failure("%s: timed out waiting for %s (last state: %s)" % (
                        self.name, what, json.dumps(self.states[-1][1])[:600] if self.states else None))
                self.lock.wait(min(left, 0.2))

    def count(self):
        with self.lock:
            return len(self.states)

    def agreement(self, s, aid):
        for a in s["agreements"]:
            if a["agreement_id"] == aid:
                return a
        raise KeyError(aid)

    def wait_agreement(self, aid, pred, what, timeout=WAIT, since=0):
        s = self.wait(lambda s: pred(self.agreement(s, aid)), what, timeout, since)
        return self.agreement(s, aid)

    def set_control(self, knobs):
        tmp = self.control + ".tmp"
        with open(tmp, "w") as f:
            json.dump(knobs, f)
        os.replace(tmp, self.control)
        return time.monotonic()

    def shutdown(self):
        r = self.cmd("shutdown")
        try:
            code = self.proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            raise Failure("%s: shutdown did not exit within 5 s" % self.name)
        if not r.get("ok") or code != 0:
            raise Failure("%s: shutdown exit code %s" % (self.name, code))
        return code

    def kill(self):
        if self.proc.poll() is None:
            self.proc.kill()
            self.proc.wait()


# ------------------------------------------------------------------ helpers
def start_dev(f):
    f.ok("start")
    return f.wait(lambda s: s["stack"]["phase"] == "running" and s["lez"]["ready"], "stack running, LEZ ready")


def create(f, amount_xmr):
    since = f.count()
    aid = f.ok("create", amount_atomic=xmr_atomic(amount_xmr))["agreement_id"]
    return aid, since


def to_attested(f, amount_xmr):
    aid, since = create(f, amount_xmr)
    f.wait_agreement(aid, lambda a: a["stage"] in ("bootstrapped", "waiting_payment"), "payable", since=since)
    f.ok("pay", agreement_id=aid)
    a = f.wait_agreement(aid, lambda a: a["stage"] == "attested", "attested", since=since)
    return aid, a


def stages_seen(f, aid, side, since):
    seen = []
    with f.lock:
        states = [s for _, s in f.states[since:]]
    for s in states:
        for a in s["agreements"]:
            if a["agreement_id"] == aid:
                st = a["lez"][side]["stage"]
                if not seen or seen[-1] != st:
                    seen.append(st)
    return seen


def in_order(seen, order, last):
    """The sampled stages are an ordered subsequence of `order` ending in
    `last`. State events are throttled to four a second, so a short stage may
    be merged into the next one (review-app L7): never require every stage."""
    pos = -1
    for st in seen:
        if st not in order or order.index(st) < pos:
            return False
        pos = order.index(st)
    return bool(seen) and seen[-1] == last


def wait_children(f, pred, what, timeout=3.0):
    """The children event can follow the state event that says stopped."""
    end = time.monotonic() + timeout
    with f.lock:
        while not (f.children and pred(f.children[-1])):
            left = end - time.monotonic()
            if left <= 0:
                raise Failure("%s: %s" % (what, list(f.children)))
            f.lock.wait(left)
        return list(f.children)


def stages_seen_agreement(f, aid):
    with f.lock:
        return [x["stage"] for _, s in f.states for x in s["agreements"] if x["agreement_id"] == aid]


def expect(cond, text):
    if not cond:
        raise Failure(text)


def setup_steps_seen(f):
    """Every lez.setup.step the state events showed, in order, without repeats."""
    with f.lock:
        steps = [s["lez"]["setup"]["step"] for _, s in f.states if s["lez"]["setup"]["step"]]
    return [x for i, x in enumerate(steps) if i == 0 or steps[i - 1] != x]


def find_addresses(obj):
    return ADDRESS_RE.findall(json.dumps(obj))


# ---------------------------------------------------------------- scenarios
def sc_hello_and_shape(f):
    s = f.wait(lambda s: True, "first state")
    h = f.hello
    expect(h and h["protocol"] == 2 and h["fake"] is True and h["version"] == "0.2.1-fake",
           "hello is not protocol 2 with fake true and version 0.2.1-fake: %s" % h)
    # 0.2.0 hello fields (0.2.1 values); --alpha is a developer override.
    expect(h.get("package_version") == "0.2.1" and h.get("resources") == "override"
           and re.fullmatch(r"(darwin|linux)-(arm64|aarch64|x86_64)", h.get("platform", "")),
           "hello lacks the 0.2.0 fields: %s" % h)
    keys = {"mode", "fake", "alpha_dir_ok", "missing", "port_base", "stack", "lez", "agreements"}
    expect(keys <= set(s), "state lacks keys: %s" % (keys - set(s)))
    expect(s["fake"] is True and s["port_base"] == 19000, "fake flag or port base wrong")
    lez_keys = {"deployment", "sequencer", "started_here", "height", "block_interval", "zone_id", "programs",
                "accounts", "setup", "set", "app_paused", "consumer", "ready", "sequencer_reason"}
    expect(lez_keys <= set(s["lez"]), "lez lacks keys: %s" % (lez_keys - set(s["lez"])))
    # 0.2.1 (STATE): stack.nodes (null in dev), lez.sequencer_reason.
    expect("nodes" in s["stack"] and s["stack"]["nodes"] is None, "dev stack.nodes: %s" % s["stack"].get("nodes"))
    expect(s["lez"]["sequencer_reason"] == "never_started", "sequencer_reason before a start: %s"
           % s["lez"]["sequencer_reason"])
    expect(f.cmd("no_such_command")["ok"] is False, "an unknown command was accepted")
    return "hello %s" % json.dumps(h)


def sc_resources(f):
    s = f.wait(lambda s: True, "first state")
    h = f.hello
    expect(h.get("resources") == "bundled" and h.get("package_version") == "0.2.1",
           "hello with --resources: %s" % h)
    expect(s["port_base"] == 19050, "--port-base not used: %s" % s["port_base"])
    return "hello %s; port_base %s from --port-base" % (json.dumps(h), s["port_base"])


def sc_default_flow(f):
    f.ok("start")
    s = f.wait(lambda s: s["lez"]["setup"]["phase"] == "running", "dev setup running")
    steps = setup_steps_seen(f)
    expect("build-programs" not in steps, "dev setup still says build-programs: %s" % steps)
    with f.lock:
        kids = list(f.children)
    s = f.wait(lambda s: s["lez"]["ready"] and s["stack"]["phase"] == "running", "LEZ ready")
    seen = setup_steps_seen(f)
    expect(seen and in_order(seen, STEPS, seen[-1]), "dev setup steps: %s" % seen)
    progs = s["lez"]["programs"]
    expect(HEX64_RE.fullmatch(progs.get("attest_image", "")) and HEX64_RE.fullmatch(progs.get("consumer_image", ""))
           and progs["attest_image"] != progs["consumer_image"], "image ids: %s" % progs)
    with f.lock:
        kids = list(f.children)
    expect(kids and kids[-1], "no children event with a pgid after start: %s" % kids)
    pgid = kids[-1][0]
    os.killpg(pgid, 0)  # alive
    aid, since = create(f, "0.25")
    a = f.wait_agreement(aid, lambda a: a["stage"] == "bootstrapped", "bootstrapped", since=since)
    seen = stages_seen(f, aid, "agreement", since)
    expect(in_order(seen, ["not_submitted", "submitted", "included", "applied"], "applied"),
           "agreement stages: %s" % seen)
    # As the real pilot: bootstrapped lasts until pay or reveal (B06 finding 1).
    time.sleep(1.0)
    expect(f.agreement(f.latest(), aid)["stage"] == "bootstrapped", "left bootstrapped by itself")
    expect(a["lez"]["agreement"]["created_at_lez_height"] == a["lez"]["agreement"]["block"], "created_at")
    for k in ("pay", "marks", "lez"):
        expect(k in a, "agreement lacks %s" % k)
    expect("read_at_height" in a["lez"], "no lez.read_at_height")
    expect(f.refused("lez_publish", agreement_id=aid), "publish before the package was accepted")
    f.ok("pay", agreement_id=aid)
    f.refused("pay", agreement_id=aid)  # a double click pays once
    a = f.wait_agreement(aid, lambda a: a["stage"] == "attested" and a["package"]["verified"], "attested",
                         since=since)
    expect(a["pay"]["state"] == "sent" and a["pay"]["txid"], "pay state %s" % a["pay"])
    # VR2-2: the real pilot's words (agreement.rs attested_detail).
    expect(a["detail"] == "attested: 3 observers signed one statement; pre-checked here",
           "attested detail %r" % a["detail"])
    expect(f.refused("pay", agreement_id=aid), "a second pay was accepted")
    expect(f.refused("lez_consume", agreement_id=aid), "consume before publish was accepted")
    p_since = f.count()
    f.ok("lez_publish", agreement_id=aid)
    expect(f.refused("lez_publish", agreement_id=aid), "a second publish while running was accepted")
    a = f.wait_agreement(aid, lambda a: a["lez"]["publish"]["stage"] == "published", "published", since=p_since)
    seen = stages_seen(f, aid, "publish", p_since)
    expect(in_order(seen, ["not_submitted", "submitted", "included", "published"], "published"),
           "publish stages: %s" % seen)
    pub = a["lez"]["publish"]
    expect(pub["shown_as"].startswith("accepted by LEZ") and pub["tx"] and pub["fee"] and not pub["can_send"],
           "publish step %s" % pub)
    # VR2-2: the real pilot's words (wording.rs ACCEPTED, R3-D4).
    expect(pub["shown_as"] == "accepted by LEZ (one sequencer on this computer), block %s" % pub["block"],
           "publish shown_as %r" % pub["shown_as"])
    c_since = f.count()
    f.ok("lez_consume", agreement_id=aid)
    a = f.wait_agreement(aid, lambda a: a["lez"]["consume"]["stage"] == "consumed", "consumed", since=c_since)
    seen = stages_seen(f, aid, "consume", c_since)
    expect(in_order(seen, ["not_submitted", "submitted", "included", "consumed"], "consumed"),
           "consume stages: %s" % seen)
    act = a["lez"]["consume"]["act"]
    expect(act and act["statement_hash"] == a["package"]["statement_hash"]
           and act["completed_at_lez_height"] == a["lez"]["consume"]["block"], "act %s" % act)
    st = f.ok("lez_status", agreement_id=aid)
    expect(st["consume"]["stage"] == "consumed", "lez_status with id")
    st = f.ok("lez_status")
    expect(st["ready"] is True and st["deployment"] == "dev", "lez_status without id")
    f.wait(lambda s: int(f.agreement(s, aid)["lez"]["publish"]["depth"]) >= 2, "depth grows")
    expect(not find_addresses(f.latest()), "an address in state")
    # stop: children reported gone and the child is gone
    f.ok("stop")
    f.wait(lambda s: s["stack"]["phase"] == "stopped", "stopped")
    wait_children(f, lambda last: last == [], "children after stop")
    try:
        os.killpg(pgid, 0)
        raise Failure("child group %d alive after stop" % pgid)
    except ProcessLookupError:
        pass
    # state events at most four a second. The fake sends them at least 0.25 s
    # apart; these times are when this test read them, and one late read
    # shortens one gap (round 4, T2: 0.117 s once in a loaded Nix build, with
    # every scenario running at once). So count them per second instead: any
    # 1 s holds at most 6 (4, and late reads of up to 0.5 s at the edges).
    # Without the throttle (MIN_STATE_GAP 0) this flow sends far more.
    with f.lock:
        times = [t for t, _ in f.states]
    most = max(sum(1 for u in times if t <= u < t + 1.0) for t in times)
    gaps = [b - a for a, b in zip(times, times[1:])]
    expect(most <= 6, "%d state events within 1 s (shortest gap %.3f s)" % (most, min(gaps)))
    # start again, then shutdown with the stack running: child gone, exit 0
    since = f.count()
    f.ok("start")
    f.wait(lambda s: s["stack"]["phase"] == "running", "running again", since=since)
    with f.lock:
        pgid2 = f.children[-1][0]
    f.shutdown()
    time.sleep(0.2)
    try:
        os.killpg(pgid2, 0)
        raise Failure("child group alive after shutdown")
    except ProcessLookupError:
        pass
    return "agreement %s; publish %s; consume ...%s" % (
        "not_submitted>submitted>included>applied", "submitted>included>published", ">".join(seen[-3:]))


def sc_404(f):
    start_dev(f)
    aid, since = create(f, "0.404")
    a = f.wait_agreement(aid, lambda a: a["stage"] == "failed", "failed", since=since)
    ag = a["lez"]["agreement"]
    expect(ag["stage"] == "refused_locally" and ag["code_name"] == "AddressNotWithheld", "agreement step %s" % ag)
    expect(any(x["level"] == "error" for x in a["alerts"]), "no red alert")
    expect(f.refused("pay", agreement_id=aid), "pay accepted")
    expect(not any(st == "bootstrapped" for st in stages_seen_agreement(f, aid)), "bootstrapped")
    return "failed, create-agreement refused_locally AddressNotWithheld, red alert"


def sc_503(f):
    start_dev(f)
    aid, a = to_attested(f, "0.503")
    since = f.count()
    f.ok("lez_publish", agreement_id=aid)
    a = f.wait_agreement(aid, lambda a: a["lez"]["publish"]["stage"] == "refused_locally"
                         and not a["lez"]["publish"]["running"], "refused", since=since)
    p = a["lez"]["publish"]
    expect(p["code_name"] == "SetNotAllowed" and p["can_send"] is True, "publish %s" % p)
    return "publish refused_locally SetNotAllowed, can_send true"


def sc_555(f):
    start_dev(f)
    aid, a = to_attested(f, "0.555")
    since = f.count()
    f.ok("lez_publish", agreement_id=aid)
    a = f.wait_agreement(aid, lambda a: a["lez"]["publish"]["stage"] == "published", "published", since=since)
    seen = stages_seen(f, aid, "publish", since)
    expect("dropped" in seen and seen.index("dropped") < len(seen) - 1
           and seen[seen.index("dropped") + 1] == "submitted", "stages %s" % seen)
    expect(a["lez"]["publish"]["resends"] == 1, "resends %s" % a["lez"]["publish"]["resends"])
    return ">".join(seen) + ", resends 1"


def sc_777(f):
    start_dev(f)
    aid, a = to_attested(f, "0.777")
    since = f.count()
    f.ok("lez_publish", agreement_id=aid)
    s = f.wait(lambda s: s["lez"]["sequencer"] == "unknown", "sequencer unknown", since=since)
    a = f.agreement(s, aid)
    expect(a["lez"]["publish"]["running"] and a["lez"]["publish"]["stage"] == "submitted",
           "publish during unknown %s" % a["lez"]["publish"])
    u = f.count()
    s = f.wait(lambda s: s["lez"]["sequencer"] == "ok", "sequencer ok again", since=u)
    a = f.wait_agreement(aid, lambda a: a["lez"]["publish"]["stage"] == "published", "published", since=u)
    return "sequencer ok>unknown>ok during publish; " + ">".join(stages_seen(f, aid, "publish", since))


def sc_607(f):
    start_dev(f)
    aid, a = to_attested(f, "0.607")
    rows = {o["reply"]: o["friendly"] for o in a["observers"]}
    expect(rows.get("retryable AmountDisagreement") == "can't check right now (retrying)", "rows %s" % a["observers"])
    expect(not a["alerts"], "alerts %s" % a["alerts"])
    return "attested; AmountDisagreement reads can't check right now (retrying), no alert"


def sc_820(f):
    start_dev(f)
    aid, a = to_attested(f, "0.82")
    since = f.count()
    f.ok("lez_publish", agreement_id=aid)
    f.wait_agreement(aid, lambda a: a["lez"]["publish"]["stage"] == "published", "published", since=since)
    f.ok("lez_consume", agreement_id=aid)
    a = f.wait_agreement(aid, lambda a: a["lez"]["consume"]["stage"] == "blocked", "blocked", since=since)
    c = a["lez"]["consume"]
    expect(c["can_send"] is False and not c["running"] and c["code_name"] == "AgreementBlocked", "consume %s" % c)
    expect(f.refused("lez_consume", agreement_id=aid), "consume again accepted")
    return "published, consume blocked (AgreementBlocked), can_send false"


def sc_880(f):
    start_dev(f)
    aid, a = to_attested(f, "0.88")
    s = f.wait(lambda s: f.agreement(s, aid)["marks"]["pause"] == "applied" and s["lez"]["consumer"]["paused"],
               "pause applied")
    a = f.agreement(s, aid)
    expect(a["marks"]["suspect_reorg"] and any("SUSPECT_REORG" in x["text"] for x in a["alerts"]),
           "marks %s" % a["marks"])
    expect(any(aid in o["suspect"] for o in s["stack"]["observers"]), "no observer suspect mark")
    expect(f.refused("lez_publish", agreement_id=aid), "publish accepted after SUSPECT_REORG")
    return "SUSPECT_REORG mark, pause requested>applied, consumer paused, publish refused"


def sc_890(f):
    start_dev(f)
    aid, a = to_attested(f, "0.89")
    since = f.count()
    f.ok("lez_publish", agreement_id=aid)
    s = f.wait(lambda s: f.agreement(s, aid)["marks"]["pause"] == "applied" and s["lez"]["consumer"]["paused"],
               "pause applied", since=since)
    a = f.agreement(s, aid)
    p = a["lez"]["publish"]
    expect(p["stage"] == "refused_locally" and p["code_name"] == "AlreadyPublished" and not p["can_send"],
           "publish %s" % p)
    expect(a["marks"]["equivocation"], "no equivocation mark")
    expect(f.refused("lez_consume", agreement_id=aid), "consume accepted")
    return "publish AlreadyPublished, equivocation mark, consumer paused"


def sc_pause_fail(f):
    start_dev(f)
    f.set_control({"XMR_FAKE_PAUSE_FAIL": "1"})
    aid, a = to_attested(f, "0.88")
    s = f.wait(lambda s: f.agreement(s, aid)["marks"]["pause"] == "failed", "pause failed")
    expect(not s["lez"]["consumer"]["paused"], "consumer paused although the pause failed")
    time.sleep(1.0)
    s = f.latest()
    expect(f.agreement(s, aid)["marks"]["pause"] == "failed" and not s["lez"]["consumer"]["paused"],
           "the failed pause was sent again")
    return "XMR_FAKE_PAUSE_FAIL: marks.pause failed, consumption stays open, not sent again"


def sc_gate_at_execution(f):
    # Run with a 0.4 s tick (env below): a LEZ step (three ticks) outlasts the
    # control file's 0.25 s poll many times over, so the pause set right
    # after lez_consume is accepted is always read before "submitted".
    start_dev(f)
    aid, a = to_attested(f, "0.25")
    f.ok("lez_publish", agreement_id=aid)
    f.wait_agreement(aid, lambda a: a["lez"]["publish"]["stage"] == "published", "published")
    f.ok("lez_consume", agreement_id=aid)
    f.set_control({"XMR_FAKE_LEZ_PAUSED": "1"})  # after the command was accepted
    end = time.monotonic() + 10
    with f.lock:
        while not any("Consume held" in n.get("text", "") for n in f.notices):
            left = end - time.monotonic()
            if left <= 0:
                raise Failure("no held notice; consume %s" % f.agreement(f.states[-1][1], aid)["lez"]["consume"])
            f.lock.wait(left)
    s = f.wait(lambda s: not f.agreement(s, aid)["lez"]["consume"]["running"], "consume not running",
               since=max(0, f.count() - 1))
    c = f.agreement(s, aid)["lez"]["consume"]
    expect(c["stage"] == "not_submitted" and not c["running"], "consume ran although paused: %s" % c)
    return "a pause set after lez_consume was accepted holds it before submitted"


def sc_pay_only_bootstrapped(f):
    start_dev(f)
    aid, since = create(f, "0.25")
    f.wait_agreement(aid, lambda a: a["stage"] == "bootstrapped", "bootstrapped", since=since)
    since = f.count()
    f.ok("pay", agreement_id=aid)
    a = f.wait_agreement(aid, lambda a: a["stage"] != "bootstrapped", "left bootstrapped", since=since)
    expect(a["stage"] in ("in_pool", "confirming", "attesting", "attested"), "stage after pay %s" % a["stage"])
    expect(f.refused("pay", agreement_id=aid), "pay accepted after leaving bootstrapped")
    return "pay accepted at bootstrapped only"


def sc_606(f):
    start_dev(f)
    aid, since = create(f, "0.606")
    f.wait_agreement(aid, lambda a: a["stage"] in ("bootstrapped", "waiting_payment"), "payable", since=since)
    f.ok("pay", agreement_id=aid)
    f.wait_agreement(aid, lambda a: a["pay"]["state"] == "uncertain", "uncertain", since=since)
    expect(f.refused("pay", agreement_id=aid), "pay accepted while uncertain")
    a = f.wait_agreement(aid, lambda a: a["pay"]["state"] == "sent" and a["pay"]["txid"], "found", since=since)
    a = f.wait_agreement(aid, lambda a: a["stage"] == "attested", "attested", since=since)
    return "pay intent>uncertain>sent (found), then attested"


def sc_666(f):
    start_dev(f)
    aid, since = create(f, "0.666")
    f.wait_agreement(aid, lambda a: a["stage"] in ("bootstrapped", "waiting_payment"), "payable", since=since)
    f.ok("pay", agreement_id=aid)
    a = f.wait_agreement(aid, lambda a: a["stage"] == "failed", "failed", since=since)
    expect(all(o["reply"] == "rejected WrongAmount" for o in a["observers"]), "observers %s" % a["observers"])
    return "failed, every observer rejected WrongAmount"


def sc_999(f):
    start_dev(f)
    r = None
    try:
        r = f.cmd("create", amount_atomic="999999999999")
    except Failure:
        pass
    code = f.proc.wait(timeout=5)
    expect(code == 70 and r is None, "crash exit %s, reply %s" % (code, r))
    f.start()
    f.wait(lambda s: True, "restarted")
    expect(f.hello and f.hello["fake"], "hello after restart")
    start_dev(f)
    aid = f.ok("create", amount_atomic="999999999999")["agreement_id"]
    expect(len(aid) == 64, "second create")
    return "exit 70 once; after restart the same amount creates"


def sc_mode_stagenet(f):
    s = f.wait(lambda s: True, "first state")
    expect(s["mode"] == "stagenet" and s["lez"]["deployment"] == "stagenet", "mode %s" % s["mode"])
    expect("address" not in s["stack"]["funder"], "funder address in state")
    # 0.2.0: the install's own stagenet chain is not set up before the first start.
    expect(s["lez"]["setup"]["phase"] == "not_started" and "about 4-5 minutes" in s["lez"]["setup"]["detail"],
           "stagenet setup before the first start: %s" % s["lez"]["setup"])
    d = f.ok("funder_details")
    expect(ADDRESS_RE.fullmatch(d["address"]), "funder_details address shape")
    expect(d["uri"] == "monero:" + d["address"] and d["qr"]["size"] == 33 and len(d["qr"]["rows"]) == 33,
           "funder_details uri or qr: %s" % {k: d[k] for k in ("uri",)})
    expect(d["network"] == "stagenet" and d["note"] == "stagenet coins only; they have no value"
           and d["balance"] == s["stack"]["funder"]["unlocked_xmr"] and d["balance_atomic"].isdigit(),
           "funder_details fields: %s" % {k: d[k] for k in ("network", "note", "balance", "balance_atomic")})
    f.ok("start")
    s = f.wait(lambda s: s["stack"]["phase"] == "running" and s["lez"]["ready"], "stagenet running")
    seen = setup_steps_seen(f)
    expect(len(seen) >= 3 and in_order(seen, STEPS, seen[-1]), "stagenet setup steps: %s" % seen)
    expect(HEX64_RE.fullmatch(s["lez"]["programs"]["attest_image"]), "stagenet image ids")
    aid, since = create(f, "0.3")
    f.wait_agreement(aid, lambda a: a["stage"] in ("bootstrapped", "waiting_payment"), "payable", since=since)
    rev = f.ok("reveal_payment", agreement_id=aid)
    expect(ADDRESS_RE.fullmatch(rev["address"]) and rev["uri"].startswith("monero:") and rev["qr"]["size"] == 33,
           "reveal result")
    f.wait_agreement(aid, lambda a: a["pay"]["state"] == "external" and a["stage"] == "waiting_payment",
                     "external, waiting_payment", since=since)
    expect(f.refused("pay", agreement_id=aid), "pay accepted after reveal")
    expect(f.ok("reveal_payment", agreement_id=aid)["address"] == rev["address"], "a second reveal")
    aid2, since = create(f, "0.2")
    f.wait_agreement(aid2, lambda a: a["stage"] in ("bootstrapped", "waiting_payment"), "payable", since=since)
    f.ok("pay", agreement_id=aid2)
    f.wait_agreement(aid2, lambda a: a["stage"] == "attested", "stagenet attested", since=since)
    expect(not find_addresses([s for _, s in f.states]), "an address in some state event")
    expect(not find_addresses(f.notices), "an address in a notice")
    # XMR_FAKE_MODE through the control file
    t = f.set_control({"XMR_FAKE_MODE": "dev"})
    f.wait(lambda s: s["mode"] == "dev" and s["stack"]["phase"] == "stopped", "mode dev by control", timeout=1.0)
    dt = time.monotonic() - t
    expect(f.refused("funder_details"), "funder_details accepted in dev")
    return "stagenet at start; funder_details; reveal then pay refused; funder pay attested; control to dev in %.2f s" % dt


def fake_constants():
    """IMAGE_IDS, SHIPPED_PINS, NODES and new_certificate as the fake has them."""
    import importlib.machinery
    import importlib.util
    loader = importlib.machinery.SourceFileLoader("xmr_pilot_fake_module", FAKE)
    spec = importlib.util.spec_from_loader("xmr_pilot_fake_module", loader)
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


def sh_words(text):
    """The words a POSIX shell makes of `text` (quotes and escapes only)."""
    import shlex
    return shlex.split(text, posix=True)


def sc_node_pin(f):
    """R3-D3 and R3-D5: a stagenet node's new certificate is shown, refused
    and pinned only after accept_node_pin; lez.admin in stagenet only.
    0.2.1 (D1): boldsuck serves observers 1, 3 and 4, so alone it stops the
    start (2 of 5 can run)."""
    mod = fake_constants()
    node = "boldsuck"
    s = f.wait(lambda s: True, "first state")
    expect(s["mode"] == "stagenet", "mode %s" % s["mode"])
    admin = s["lez"].get("admin")
    expect(isinstance(admin, dict) and set(admin) == {"prefix", "args"}, "stagenet lez.admin: %s" % admin)
    plugin = os.path.join(f.root, "plugin")
    words = sh_words(admin["prefix"])
    expect(words == ["PATH=/usr/bin:/bin", os.path.join(plugin, "xmr-lez-admin")], "lez.admin prefix words: %s" % words)
    words = sh_words(admin["args"])
    expect(words == ["--deployment", "stagenet", "--root", os.path.join(f.data, "stagenet", "lez"),
                     "--app-id", "xmr-attestation-pilot-alpha"], "lez.admin args words: %s" % words)
    accepted = os.path.join(f.data, "stagenet", "node-pins-accepted.json")
    since = f.count()
    f.ok("start")
    s = f.wait(lambda s: s["stack"]["phase"] == "error", "start failed", since=since)
    with f.lock:
        pins = list(f.pins)
        notices = list(f.notices)
    expect(len(pins) == 1, "node_pin_mismatch events: %s" % pins)
    ev = pins[0]
    got = mod.new_certificate(node)
    expect(ev == {"event": "node_pin_mismatch", "mode": "stagenet", "node": node,
                  "host": "xmr-lux.boldsuck.org:38081", "expected": mod.SHIPPED_PINS[node], "got": got},
           "event: %s" % ev)
    expect(any(n["level"] == "warning" and "Nothing was pinned" in n["text"] and "then start again" in n["text"]
               for n in notices), "no warning notice")
    want = ("Start failed: Only 2 of 5 observers can run: the certificate of boldsuck changed (observers 1, 3 "
            "and 4 use it). Answer the question below, then start again.")
    expect(s["stack"]["detail"] == want, "detail: %s" % s["stack"]["detail"])
    expect(any(n["level"] == "error" and n["text"] == "The stagenet stack did not start: " + want[len("Start failed: "):]
               for n in notices), "no error notice naming the waiting node")
    expect(s["stack"]["nodes"] is None, "stack.nodes after a failed start: %s" % s["stack"]["nodes"])
    expect(s["lez"]["setup"]["phase"] == "not_started", "setup ran despite the mismatch: %s" % s["lez"]["setup"])
    expect(not os.path.exists(accepted), "something was accepted without an answer")
    # pins.rs parse_command and accept, strictly.
    for fields, want in (({"node": node, "fingerprint": "ab" * 32}, "not the certificate shown"),
                         ({"node": "kernal", "fingerprint": got}, "waiting"),
                         ({"node": node, "fingerprint": got.upper()}, "fingerprint:"),
                         ({"node": node, "fingerprint": got, "x": 1}, "takes no field"),
                         ({"fingerprint": got}, "needs the field"),
                         ({"node": "mainnet", "fingerprint": got}, "node:")):
        e = f.refused("accept_node_pin", **fields)
        expect(want in e, "accept_node_pin %s: %s" % (fields, e))
    expect(not os.path.exists(accepted), "a refused answer was recorded")
    r = f.ok("accept_node_pin", node=node, fingerprint=got)
    expect(r == {"node": node, "fingerprint": got}, "accept reply: %s" % r)
    expect("waiting" in f.refused("accept_node_pin", node=node, fingerprint=got), "answered twice")
    with open(accepted) as fh:
        expect(json.load(fh) == {node: got}, "accepted file")
    expect(os.stat(accepted).st_mode & 0o777 == 0o600, "accepted file mode %o" % (os.stat(accepted).st_mode & 0o777))
    # The next start pins it silently and runs.
    since = f.count()
    f.ok("start")
    s = f.wait(lambda s: s["stack"]["phase"] == "running" and s["lez"]["ready"], "stagenet running", since=since)
    with f.lock:
        expect(len(f.pins) == 1, "asked again after the answer")
    progs = s["lez"]["programs"]
    expect((progs["attest_image"], progs["consumer_image"]) == mod.IMAGE_IDS["stage-a"], "stagenet image ids %s" % progs)
    since = f.count()
    f.ok("stop")
    f.wait(lambda s: s["stack"]["phase"] == "stopped", "stopped", since=since)
    since = f.count()
    f.ok("set_mode", mode="dev")
    s = f.wait(lambda s: s["mode"] == "dev", "dev", since=since)
    expect("admin" not in s["lez"], "dev sends lez.admin: %s" % s["lez"].get("admin"))
    since = f.count()
    f.ok("start")
    s = f.wait(lambda s: s["stack"]["phase"] == "running" and s["lez"]["ready"], "dev running", since=since)
    progs = s["lez"]["programs"]
    expect((progs["attest_image"], progs["consumer_image"]) == mod.IMAGE_IDS["development"], "dev image ids %s" % progs)
    return "mismatch shown (event, warning, Start failed), 6 bad answers refused, the right one recorded 0600, next start silent; lez.admin %s" % json.dumps(admin)


def sc_build_programs_alias(f):
    """R3-D7: a saved step build-programs is read as install-programs."""
    f.wait(lambda s: True, "first state")
    f.shutdown()
    path = os.path.join(f.data, "dev", "pilot-state.json")
    with open(path) as fh:
        saved = json.load(fh)
    saved["lez"]["setup"] = {"phase": "failed", "step": "build-programs", "code_name": None, "detail": "x"}
    with open(path, "w") as fh:
        json.dump(saved, fh)
    f.start()
    s = f.wait(lambda s: True, "first state after the restart")
    expect(s["lez"]["setup"]["step"] == "install-programs", "saved build-programs read as %s" % s["lez"]["setup"])
    # R4-D4: the start itself resumes the failed setup (no lez_setup needed).
    since = f.count()
    f.ok("start")
    f.wait(lambda s: s["stack"]["phase"] == "running" and s["lez"]["ready"], "set up from install-programs",
           since=since)
    seen = setup_steps_seen(f)
    expect("build-programs" not in seen and "install-programs" in seen, "steps: %s" % seen)
    return "build-programs from saved data resumes as install-programs: %s" % seen[-4:]


def sc_repo_agreement(f):
    """The fake's image ids are expected_images.rs's and its shipped node
    certificates pins.rs's (R3-D8, R3-D3), read from the checkout."""
    f.wait(lambda s: True, "first state")
    mod = fake_constants()
    if not (os.path.isfile(EXPECTED_IMAGES_RS) and os.path.isfile(PINS_RS)):
        return "skipped: not run from a checkout (no crates/ next to basecamp/)"
    with open(EXPECTED_IMAGES_RS) as fh:
        rs = fh.read()
    found = {}
    for policy, program, image in re.findall(
            r'policy: "([a-z-]+)",\s*program: "([a-z_]+)",\s*image_id: "([0-9a-f]{64})"', rs):
        found.setdefault(policy, {})[program] = image
    want = {p: (v["xmr_attest"], v["xmr_consumer"]) for p, v in found.items()}
    expect(want == mod.IMAGE_IDS, "IMAGE_IDS %s, expected_images.rs %s" % (mod.IMAGE_IDS, want))
    with open(PINS_RS) as fh:
        rs = fh.read()
    pins = dict(re.findall(r'\("([a-z0-9-]+)", "([0-9a-f]{64})"\)', rs.split("pub const EXPECTED", 1)[1].split("];", 1)[0]))
    expect(pins == mod.SHIPPED_PINS, "SHIPPED_PINS differ from pins.rs: %s" % pins)
    return "4 image ids equal expected_images.rs; 5 shipped fingerprints equal pins.rs"


def sc_knob_lez_runtime(f):
    start_dev(f)
    out = []
    expected = {
        "down": lambda s: s["lez"]["sequencer"] == "down" and not s["lez"]["ready"],
        "unknown": lambda s: s["lez"]["sequencer"] == "unknown" and not s["lez"]["ready"],
        "setting_up": lambda s: s["lez"]["setup"]["phase"] == "running" and not s["lez"]["ready"],
        "setup_failed": lambda s: s["lez"]["setup"]["phase"] == "failed" and s["lez"]["setup"]["code_name"],
        "not_registered": lambda s: not s["lez"]["set"]["registered"] and not s["lez"]["ready"],
        "ok": lambda s: s["lez"]["sequencer"] == "ok" and s["lez"]["ready"],
    }
    for value in ("down", "ok", "unknown", "ok", "setting_up", "ok", "setup_failed", "ok", "not_registered"):
        since = f.count()
        t = f.set_control({"XMR_FAKE_LEZ": value})
        f.wait(expected[value], "XMR_FAKE_LEZ=%s by control" % value, timeout=1.0, since=since)
        out.append("%s %.2fs" % (value, time.monotonic() - t))
    # setup_failed then lez_setup resumes; not_registered then lez_setup registers
    since = f.count()
    f.ok("lez_setup")
    f.wait(expected["ok"], "lez_setup registers", since=since)
    since = f.count()
    f.set_control({"XMR_FAKE_LEZ": "setup_failed"})
    f.wait(expected["setup_failed"], "failed again", timeout=1.0, since=since)
    since = f.count()
    f.ok("lez_setup")
    f.wait(lambda s: s["lez"]["setup"]["phase"] == "running", "lez_setup running", since=since)
    f.wait(expected["ok"], "lez_setup resumes", since=since)
    # removing the key falls back to the environment (unset): no change
    f.set_control({})
    time.sleep(0.6)
    expect(f.latest()["lez"]["ready"], "removing the knob changed the state")
    return "; ".join(out) + "; lez_setup resumes after setup_failed and registers after not_registered"


def make_env_knob_scenario(value):
    def sc(f):
        if value in ("setup_failed", "not_registered"):
            # The knob from the environment fails the setup before the first
            # start; R4-D4: the start resumes it from that step, as the real
            # pilot's start does, and LEZ gets ready.
            s = f.wait(lambda s: True, "first state")
            setup = s["lez"]["setup"]
            want = {"setup_failed": "deploy", "not_registered": "register-set"}[value]
            expect(setup["phase"] == "failed" and setup["step"] == want and not s["lez"]["ready"],
                   "env %s before the start: %s" % (value, setup))
            since = f.count()
            f.ok("start")
            s = f.wait(lambda s: s["stack"]["phase"] == "running" and s["lez"]["ready"],
                       "the start resumes the setup failed by env %s" % value, since=since)
            with f.lock:
                after = [st["lez"]["setup"]["step"] for _, st in f.states[since:] if st["lez"]["setup"]["step"]]
            earlier = STEPS[:STEPS.index(want)]
            expect(after and not any(x in after for x in earlier), "steps after the start: %s" % after)
            t = f.set_control({"XMR_FAKE_LEZ": "down"})
            f.wait(lambda s: s["lez"]["sequencer"] == "down", "control change after env %s" % value, timeout=1.0)
            return "env %s: failed at %s; the start resumed it there (steps %s); control changed it in %.2f s" % (
                value, want, after, time.monotonic() - t)
        s = start_dev(f) if value in ("ok",) else None
        if s is None:
            f.ok("start")
            if value == "setting_up":
                pred = lambda s: s["stack"]["phase"] == "running" and s["lez"]["setup"]["phase"] == "running"
            elif value == "setup_failed":
                pred = lambda s: s["stack"]["phase"] == "running" and s["lez"]["setup"]["phase"] == "failed"
            elif value == "not_registered":
                pred = lambda s: s["stack"]["phase"] == "running" and not s["lez"]["set"]["registered"]
            else:
                pred = lambda s: s["stack"]["phase"] == "running" and s["lez"]["sequencer"] == value
            s = f.wait(pred, "XMR_FAKE_LEZ=%s from the environment" % value)
            expect(not s["lez"]["ready"], "ready under %s" % value)
            expect(f.refused("create", amount_atomic="250000000000"), "create accepted under %s" % value)
        t = f.set_control({"XMR_FAKE_LEZ": "ok" if value != "ok" else "down"})
        want = (lambda s: s["lez"]["ready"]) if value != "ok" else (lambda s: s["lez"]["sequencer"] == "down")
        f.wait(want, "control change after env %s" % value, timeout=1.0)
        return "env %s; control changed it in %.2f s" % (value, time.monotonic() - t)
    return sc


def sc_knob_paused(f):
    s = start_dev(f)
    expect(s["lez"]["consumer"]["paused"] is True, "env XMR_FAKE_LEZ_PAUSED=1 not paused")
    aid, a = to_attested(f, "0.25")
    since = f.count()
    f.ok("lez_publish", agreement_id=aid)
    f.wait_agreement(aid, lambda a: a["lez"]["publish"]["stage"] == "published", "published", since=since)
    expect(f.refused("lez_consume", agreement_id=aid), "consume accepted while paused")
    t = f.set_control({"XMR_FAKE_LEZ_PAUSED": "0"})
    f.wait(lambda s: s["lez"]["consumer"]["paused"] is False, "unpaused by control", timeout=1.0)
    d1 = time.monotonic() - t
    t = f.set_control({"XMR_FAKE_LEZ_PAUSED": "1"})
    f.wait(lambda s: s["lez"]["consumer"]["paused"] is True, "paused by control", timeout=1.0)
    d2 = time.monotonic() - t
    f.set_control({"XMR_FAKE_LEZ_PAUSED": "0"})
    f.wait(lambda s: s["lez"]["consumer"]["paused"] is False, "unpaused", timeout=1.0)
    f.ok("lez_consume", agreement_id=aid)
    f.wait_agreement(aid, lambda a: a["lez"]["consume"]["stage"] == "consumed", "consumed after unpause")
    return "env paused; control unpause %.2f s, pause %.2f s; consume refused while paused, consumed after" % (d1, d2)


def sc_knob_ledger(f):
    s = f.wait(lambda s: True, "first state")
    expect(s["mode"] == "stagenet" and not s["lez"]["set"]["registered"], "stagenet not registered")
    f.ok("start")
    f.wait(lambda s: s["stack"]["phase"] == "running", "running")
    # 0.2.0: not_registered stops the setup before register-set in both modes;
    # lez_setup resumes there and is refused.
    since = f.count()
    f.ok("lez_setup")
    s = f.wait(lambda s: s["lez"]["setup"]["phase"] == "failed" and s["lez"]["setup"]["code_name"],
               "lez_setup refused", since=since)
    expect(s["lez"]["setup"]["code_name"] == "SetRegisteredElsewhere" and not s["lez"]["ready"],
           "setup %s" % s["lez"]["setup"])
    t = f.set_control({"XMR_FAKE_LEZ_LEDGER": "none"})
    time.sleep(0.6)
    since = f.count()
    f.ok("lez_setup")
    s = f.wait(lambda s: s["lez"]["ready"], "registered after the ledger knob changed", since=since)
    expect(s["lez"]["set"]["ledger"] == "before_send", "ledger %s" % s["lez"]["set"]["ledger"])
    # A knob acts when its value changes: XMR_FAKE_LEZ goes to ok, then back to not_registered.
    f.set_control({"XMR_FAKE_LEZ_LEDGER": "none", "XMR_FAKE_LEZ": "ok"})
    time.sleep(0.6)
    since = f.count()
    f.set_control({"XMR_FAKE_LEZ_LEDGER": "elsewhere", "XMR_FAKE_LEZ": "not_registered"})
    f.wait(lambda s: not s["lez"]["set"]["registered"], "not registered again", timeout=1.0, since=since)
    since = f.count()
    f.ok("lez_setup")
    f.wait(lambda s: s["lez"]["setup"]["code_name"] == "SetRegisteredElsewhere", "refused again by control",
           since=since)
    return "env elsewhere: SetRegisteredElsewhere; control none: registered (ledger before_send); control elsewhere: refused"


def sc_knob_before_command(f):
    """I03 B3: a knob written to the control file just before a command is in
    force for that command (the fake reads the file before each command), so
    a UI test's control() then click never races the 250 ms poll."""
    f.wait(lambda s: True, "first state")
    f.ok("start")
    f.wait(lambda s: s["stack"]["phase"] == "running", "running")
    for i in range(6):
        f.set_control({"XMR_FAKE_LEZ": "ok"})
        time.sleep(0.6)
        since = f.count()
        # The setup reset to before register-set and the refusal knob, both
        # written right before the command.
        f.set_control({"XMR_FAKE_LEZ": "not_registered", "XMR_FAKE_LEZ_LEDGER": "elsewhere"})
        f.ok("lez_setup")
        s = f.wait(lambda s: s["lez"]["setup"]["phase"] == "failed" and s["lez"]["setup"]["code_name"],
                   "refused (%d)" % i, since=since)
        expect(s["lez"]["setup"]["code_name"] == "SetRegisteredElsewhere", "round %d: %s" % (i, s["lez"]["setup"]))
        since = f.count()
        f.set_control({"XMR_FAKE_LEZ": "not_registered", "XMR_FAKE_LEZ_LEDGER": "none"})
        f.ok("lez_setup")  # at once: no sleep after the knob
        s = f.wait(lambda s: s["lez"]["ready"] or (s["lez"]["setup"]["phase"] == "failed"
                                                   and s["lez"]["setup"]["code_name"]),
                   "an outcome (%d)" % i, since=since)
        expect(s["lez"]["ready"], "round %d: the knob written before lez_setup was not seen: %s" % (i, s["lez"]["setup"]))
    with open(f.command_log) as fh:
        cmds = [json.loads(l)["cmd"] for l in fh]
    expect(cmds.count("lez_setup") == 12, "command log: %s" % cmds)
    return "6 of 6: knob then lez_setup at once, set up; command log %d lines" % len(cmds)


def notices_after(f, n, part):
    with f.lock:
        return [x["level"] + ": " + x["text"] for x in f.notices[n:] if part in x.get("text", "")]


def stop_stack(f):
    since = f.count()
    f.ok("stop")
    return f.wait(lambda s: s["stack"]["phase"] == "stopped", "stopped", since=since)


SET_UP = "LEZ is set up"
NOT_STARTED = "LEZ setup did not start"


def sc_start_resumes_failed_setup_dev(f):
    """R4-D4 (VB3-1): in dev a start resumes a failed setup from its failed
    step, as engine.rs start_lez_sequencer does; the old fake kept it failed."""
    start_dev(f)
    since = f.count()
    f.set_control({"XMR_FAKE_LEZ": "setup_failed"})
    f.wait(lambda s: s["lez"]["setup"]["phase"] == "failed", "setup failed by control", timeout=1.0, since=since)
    s = stop_stack(f)
    expect(s["lez"]["setup"]["phase"] == "failed" and s["lez"]["setup"]["step"] == "deploy",
           "after the stop: %s" % s["lez"]["setup"])
    n, since = len(f.notices), f.count()
    f.ok("start")
    f.wait(lambda s: s["stack"]["phase"] == "running" and s["lez"]["ready"], "the start resumes the failed setup",
           since=since)
    with f.lock:
        after = [st["lez"]["setup"]["step"] for _, st in f.states[since:] if st["lez"]["setup"]["step"]]
    expect(after and "init" not in after and "install-programs" not in after, "resumed from deploy? %s" % after)
    expect(len(notices_after(f, n, SET_UP)) == 1 and not notices_after(f, n, NOT_STARTED),
           "notices: %s" % notices_after(f, n, ""))
    return "failed at deploy, Stop, Start: resumed there (steps %s), one \"%s\" notice" % (after, SET_UP)


def sc_start_resumes_failed_setup_stagenet(f):
    """R4-D4 (VB3-1, fake-1's stagenet case): a setup refused at register-set
    (SetRegisteredElsewhere) is resumed by the next start: refused again while
    the set is registered elsewhere, set up once it is not."""
    f.wait(lambda s: True, "first state")
    f.ok("start")
    f.wait(lambda s: s["stack"]["phase"] == "running" and s["lez"]["ready"], "stagenet set up at the first start")
    since = f.count()
    f.set_control({"XMR_FAKE_LEZ": "not_registered", "XMR_FAKE_LEZ_LEDGER": "elsewhere"})
    f.ok("lez_setup")
    s = f.wait(lambda s: s["lez"]["setup"]["code_name"] == "SetRegisteredElsewhere", "Try again refused", since=since)
    stop_stack(f)
    # Still registered elsewhere: the start resumes the setup, which is refused again.
    n, since = len(f.notices), f.count()
    f.ok("start")
    f.wait(lambda s: s["stack"]["phase"] == "running", "running", since=since)
    end = time.monotonic() + WAIT
    while not notices_after(f, n, "SetRegisteredElsewhere") and time.monotonic() < end:
        time.sleep(0.1)
    refused = notices_after(f, n, "SetRegisteredElsewhere")
    expect(len(refused) == 1, "the resumed setup was not refused again: %s" % notices_after(f, n, ""))
    s = f.wait(lambda s: s["lez"]["setup"]["phase"] == "failed", "failed again", since=since)
    expect(not s["lez"]["ready"], "ready while registered elsewhere")
    # VB3's probe: the ledger knob to none, Stop, Start: set up, no lez_setup.
    f.set_control({"XMR_FAKE_LEZ": "not_registered", "XMR_FAKE_LEZ_LEDGER": "none"})
    stop_stack(f)
    n, since = len(f.notices), f.count()
    f.ok("start")
    s = f.wait(lambda s: s["stack"]["phase"] == "running" and s["lez"]["ready"],
               "the start resumes the refused setup", since=since)
    expect(s["lez"]["set"]["registered"] and s["lez"]["set"]["ledger"] == "before_send", "set %s" % s["lez"]["set"])
    with f.lock:
        after = [st["lez"]["setup"]["step"] for _, st in f.states[since:] if st["lez"]["setup"]["step"]]
    expect(not any(x in after for x in STEPS[:3]), "resumed from register-set? %s" % after)
    expect(len(notices_after(f, n, SET_UP)) == 1 and not notices_after(f, n, NOT_STARTED),
           "notices: %s" % notices_after(f, n, ""))
    return "refused at register-set; Start resumed it (refused again: %d notice); ledger none, Start: set up (steps %s)" % (
        len(refused), after)


CUT = "LEZ setup stopped with the stack; it resumes at the next start"


def setup_cut_and_still(f, s, n, what):
    """The setup in state s was cut by a stop (lez_setup.rs stopped_by_stop):
    not_started at a step past install-programs, the real detail; then
    nothing moves for longer than a whole walk (9 ticks): no step, no
    "LEZ is set up" (the round-4 fake walked on while stopped)."""
    cut = s["lez"]["setup"]
    expect(cut["phase"] == "not_started" and cut["step"] in STEPS[2:] and cut["detail"] == CUT
           and cut["code_name"] is None, "%s: the setup after the stop: %s" % (what, cut))
    since = f.count()
    time.sleep(9 * float(f.env["XMR_FAKE_TICK"]))
    with f.lock:
        later = [(st["stack"]["phase"], st["lez"]["setup"]) for _, st in f.states[since:]]
    expect(all(x == ("stopped", cut) for x in later), "%s: moved while stopped: %s" % (what, later[-1:]))
    expect(not notices_after(f, n, SET_UP), "%s: set up while stopped: %s" % (what, notices_after(f, n, SET_UP)))
    return cut


def resumed_from(f, cut, n, since):
    """The start resumed the cut setup from its step: no earlier step, no
    warning, one "LEZ is set up"."""
    f.wait(lambda s: s["stack"]["phase"] == "running" and s["lez"]["ready"], "the start resumes the cut setup",
           since=since)
    with f.lock:
        after = [st["lez"]["setup"]["step"] for _, st in f.states[since:] if st["lez"]["setup"]["step"]]
    after = [x for i, x in enumerate(after) if i == 0 or after[i - 1] != x]
    expect(after and after[0] == cut["step"] and not any(x in after for x in STEPS[:STEPS.index(cut["step"])]),
           "resumed from %s? %s" % (cut["step"], after))
    expect(not notices_after(f, n, NOT_STARTED), "warnings: %s" % notices_after(f, n, NOT_STARTED))
    expect(len(notices_after(f, n, SET_UP)) == 1, "set-up notices: %s" % notices_after(f, n, SET_UP))
    return after


def sc_stop_cuts_setup(f):
    """VR4-2: a Stop during the setup cuts it, as the real stop does (it waits
    for the setup's thread, engine.rs lez_setup; lez_setup.rs
    stopped_by_stop): not_started at its step with the real detail, nothing
    set up while stopped. The next Start resumes it from that step with no
    warning (the real start never meets a running setup after a stop)."""
    f.wait(lambda s: True, "first state")
    n, since = len(f.notices), f.count()
    f.ok("start")
    f.wait(lambda s: s["lez"]["setup"]["phase"] == "running" and s["lez"]["setup"]["step"] in STEPS[2:],
           "setup running past install-programs", since=since)
    cut = setup_cut_and_still(f, stop_stack(f), n, "stop")
    since = f.count()
    f.ok("start")
    after = resumed_from(f, cut, n, since)
    return "Start, Stop at %s: not_started there, still for 9 ticks; Start: resumed (steps %s), no warning, one \"%s\"" % (
        cut["step"], after, SET_UP)


def sc_mode_switch_cuts_setup(f):
    """VR4-2: the control file's mode switch stops the stack, so it cuts the
    setup as the stop does; back in that mode, Start resumes it."""
    f.wait(lambda s: True, "first state")
    n, since = len(f.notices), f.count()
    f.ok("start")
    f.wait(lambda s: s["lez"]["setup"]["phase"] == "running" and s["lez"]["setup"]["step"] in STEPS[2:],
           "dev setup running past install-programs", since=since)
    f.set_control({"XMR_FAKE_MODE": "stagenet"})
    f.wait(lambda s: s["mode"] == "stagenet" and s["stack"]["phase"] == "stopped", "stagenet by control", since=since)
    saved = json.load(open(os.path.join(f.data, "dev", "pilot-state.json")))["lez"]["setup"]
    expect(saved["phase"] == "not_started" and saved["detail"] == CUT, "dev's saved setup: %s" % saved)
    since = f.count()
    f.set_control({"XMR_FAKE_MODE": "dev"})
    s = f.wait(lambda s: s["mode"] == "dev", "dev again by control", since=since)
    cut = setup_cut_and_still(f, s, n, "mode switch")
    since = f.count()
    f.ok("start")
    after = resumed_from(f, cut, n, since)
    return "dev setup cut at %s by the switch to stagenet; back in dev, Start resumed it (steps %s)" % (cut["step"], after)


def sc_node_pin_after_accept(f):
    """I03 B1 (pins.rs recheck): after the user accepted a node's new
    certificate, a later change asks with expected = that accepted pin.
    0.2.1: kernal serves observers 2 and 5, so the stack runs with 3 and
    each answer, given while it runs, starts them (D4)."""
    mod = fake_constants()
    node = "kernal"
    f.wait(lambda s: True, "first state")
    since = f.count()
    f.ok("start")
    s = f.wait(lambda s: s["stack"]["phase"] == "running", "running with 3 after the first mismatch", since=since)
    expect([o["health"] for o in s["stack"]["observers"]] == ["ok", "waiting", "ok", "ok", "waiting"],
           "rows: %s" % [o["health"] for o in s["stack"]["observers"]])
    expect(s["stack"]["nodes"] == {"coordinator": "boldsuck", "funder": "monerodevs-3", "waiting": ["kernal"]},
           "D2 fallback: %s" % s["stack"]["nodes"])
    first = mod.new_certificate(node)
    f.ok("accept_node_pin", node=node, fingerprint=first)
    f.wait(lambda s: all(o["health"] == "ok" for o in s["stack"]["observers"])
           and s["stack"]["nodes"]["waiting"] == [], "observers 2 and 5 joined", since=since)
    since = f.count()
    f.ok("stop")
    f.wait(lambda s: s["stack"]["phase"] == "stopped", "stopped", since=since)
    f.set_control({"XMR_FAKE_NODE_PIN": node + ":2"})
    since = f.count()
    f.ok("start")
    s = f.wait(lambda s: s["stack"]["phase"] == "running", "running with 3 after the second mismatch", since=since)
    with f.lock:
        pins = list(f.pins)
        notices = list(f.notices)
    second = mod.new_certificate(node + " 2")
    expect(len(pins) == 2, "node_pin_mismatch events: %s" % pins)
    expect(pins[1] == {"event": "node_pin_mismatch", "mode": "stagenet", "node": node,
                       "host": "stagenet.xmr.kernal.eu:38089", "expected": first, "got": second},
           "second event: %s" % pins[1])
    expect(any("changed since it was pinned" in n["text"] and "observer-2 and observer-5" in n["text"]
               for n in notices), "no recheck notice naming the observers")
    expect(s["stack"]["detail"] == "The stagenet stack is running with 3 of 5 observers.", "detail: %s"
           % s["stack"]["detail"])
    f.ok("accept_node_pin", node=node, fingerprint=second)
    s = f.wait(lambda s: all(o["health"] == "ok" for o in s["stack"]["observers"]), "joined again", since=since)
    with open(os.path.join(f.data, "stagenet", "node-pins-accepted.json")) as fh:
        expect(json.load(fh) == {node: second}, "accepted file after the second answer")
    since = f.count()
    f.ok("stop")
    f.wait(lambda s: s["stack"]["phase"] == "stopped", "stopped", since=since)
    since = f.count()
    f.ok("start")
    s = f.wait(lambda s: s["stack"]["phase"] == "running", "running after the second accept", since=since)
    expect(s["stack"]["nodes"]["waiting"] == [] and len(f.pins) == 2, "asked again after the answer")
    return "second change asked against the accepted pin (expected %s…); each answer joined observers 2 and 5" % first[:8]


def sc_knob_funder(f):
    s = f.wait(lambda s: True, "first state")
    expect(s["stack"]["funder"]["unlocked_xmr"] == "5.000000000000", "funder %s" % s["stack"]["funder"])
    t = f.set_control({"XMR_FAKE_FUNDER_ATOMIC": "1000"})
    f.wait(lambda s: s["stack"]["funder"]["unlocked_xmr"] == "0.000000001000"
           and s["stack"]["funder"]["ok_to_pay"] is False, "funder by control", timeout=1.0)
    return "env 5 XMR; control 1000 atomic in %.2f s, ok_to_pay false" % (time.monotonic() - t)


def sc_mode_env_dev_control_stagenet(f):
    s = f.wait(lambda s: True, "first state")
    expect(s["mode"] == "dev", "mode %s" % s["mode"])
    start_dev(f)
    t = f.set_control({"XMR_FAKE_MODE": "stagenet"})
    f.wait(lambda s: s["mode"] == "stagenet" and s["stack"]["phase"] == "stopped", "stagenet by control",
           timeout=1.0)
    with f.lock:
        kids = list(f.children)
    expect(kids[-1] == [], "children not stopped on the mode switch: %s" % kids)
    return "env dev; control stagenet in %.2f s (stack stopped, children [])" % (time.monotonic() - t)


def sc_other_commands(f):
    s = start_dev(f)
    expect(f.refused("reset_dev"), "reset_dev accepted while running")
    expect(f.refused("funder_details"), "funder_details accepted in dev")
    expect(f.refused("mine", blocks=0) and f.refused("mine", blocks=101), "mine bounds")
    f.ok("mine", blocks=2)
    f.ok("set_auto_mine", on=False)
    f.wait(lambda s: s["stack"]["auto_mine"] is False, "auto-mine off")
    f.ok("check_observers")
    aid, since = create(f, "0.1")
    f.ok("close", agreement_id=aid)
    f.wait_agreement(aid, lambda a: a["stage"] == "closed", "closed", since=since)
    expect(f.refused("create", amount_atomic="10000000000001"), "create above 10 XMR")
    since = f.count()
    f.ok("stop")
    f.wait(lambda s: s["stack"]["phase"] == "stopped", "stopped", since=since)
    expect(os.path.isdir(os.path.join(f.data, "dev")), "no dev folder")
    since = f.count()
    f.ok("reset_dev")
    s = f.wait(lambda s: s["agreements"] == [] and s["lez"]["setup"]["phase"] == "not_started", "dev reset",
               since=since)
    since = f.count()
    f.ok("start")
    f.wait(lambda s: s["lez"]["setup"]["phase"] == "running", "setup again", since=since)
    f.wait(lambda s: s["lez"]["ready"], "ready again", since=since)
    return "mine, auto-mine, check_observers, close, create cap, reset_dev then setup again"


def sc_child_outlives_nothing(f):
    start_dev(f)
    with f.lock:
        pgid = f.children[-1][0]
    f.proc.kill()
    f.proc.wait()
    end = time.monotonic() + 3
    while time.monotonic() < end:
        try:
            os.killpg(pgid, 0)
        except ProcessLookupError:
            return "the child group exited within %.1f s of a SIGKILL of the fake" % (3 - (end - time.monotonic()))
        time.sleep(0.1)
    os.killpg(pgid, signal.SIGKILL)
    raise Failure("the child group outlived the fake by 3 s")


def sc_child_stays(f):
    start_dev(f)
    with f.lock:
        pgid = f.children[-1][0]
    f.proc.kill()
    f.proc.wait()
    time.sleep(1.5)
    try:
        os.killpg(pgid, 0)
    except ProcessLookupError:
        raise Failure("XMR_FAKE_CHILD_STAYS: the child group exited with the fake")
    os.killpg(pgid, signal.SIGKILL)
    return "XMR_FAKE_CHILD_STAYS=1: the child group outlived a SIGKILLed fake (then killed by the test)"


# ------------------------------------------------------- 0.2.1 (F1)
ROW_KEYS = {"id", "health", "friendly", "daemon_height", "cross_check", "open", "signed", "suspect",
            "waiting_for", "busy", "as_of"}
LEZ_DETAIL_CAUSE = re.compile(r"^LEZ setup stopped at deploy \((.*)\)$")


def healths(s):
    return [o["health"] for o in s["stack"]["observers"]]


def sc_rules_d1_d2(f):
    """D1 and D2 over all 32 pass/wait subsets of the five nodes, from the
    fake's own tables: observer i runs iff both its nodes pass; the
    coordinator always finds a node when at least 3 run; no node takes more
    than 3 wallet connections; the PLAN examples hold."""
    f.wait(lambda s: True, "first state")
    mod = fake_constants()
    names = [n for n, _, _ in mod.NODES]
    started = 0
    for bits in range(32):
        waiting = {n for k, n in enumerate(names) if bits >> k & 1}
        runnable = mod.runnable_with(waiting)
        want = [i for i, (m, c) in enumerate(mod.ASSIGN) if m not in waiting and c not in waiting]
        expect(runnable == want, "runnable %s for %s" % (runnable, sorted(waiting)))
        if len(runnable) < mod.THRESHOLD:
            continue
        started += 1
        coord, funder = mod.choose_nodes(waiting, runnable)
        expect(coord is not None and coord not in waiting, "no coordinator for %s" % sorted(waiting))
        expect(funder is None or funder not in waiting, "funder on a waiting node for %s" % sorted(waiting))
        count = {n: 0 for n in names}
        for i in runnable:
            count[mod.ASSIGN[i][0]] += 1
        for n in (coord, funder):
            if n:
                count[n] += 1
        expect(max(count.values()) <= mod.WALLET_CONNECTIONS_PER_NODE, "budget %s for %s" % (count, sorted(waiting)))
    expect(mod.runnable_with({"monerodevs-2"}) == [0, 2, 3] and mod.runnable_with({"boldsuck"}) == [1, 4],
           "PLAN's examples")
    expect(mod.choose_nodes({"monerodevs-3"}, [0, 1, 3, 4]) == ("kernal", "boldsuck"), "funder fallback")
    expect(mod.choose_nodes(set(), list(range(5))) == ("kernal", "monerodevs-3"), "the 0.2.0 choice")
    for node in names:
        expect(mod.users_of(node) == [i for i, pair in enumerate(mod.ASSIGN) if node in pair], node)
    return "32 subsets: runnable per D1, %d start; coordinator always found, budget <= 3" % started


def sc_pin_runs_with_three(f):
    """D1: monerodevs-2 waits; observers 2 and 5 wait, 1, 3 and 4 run;
    agreements go with the three (D3); check_observers says so."""
    f.wait(lambda s: True, "first state")
    since = f.count()
    f.ok("start")
    s = f.wait(lambda s: s["stack"]["phase"] == "running" and s["lez"]["ready"], "running with 3", since=since)
    with f.lock:
        pins = list(f.pins)
        notices = list(f.notices)
    expect([p["node"] for p in pins] == ["monerodevs-2"], "events: %s" % pins)
    expect(any(n["level"] == "warning" and "Nothing was pinned, and the observers that use this node "
               "(observer-2 and observer-5) wait." in n["text"] and "start again" not in n["text"]
               for n in notices), "warning: %s" % notices)
    rows = s["stack"]["observers"]
    expect(all(set(o) == ROW_KEYS for o in rows), "row keys: %s" % [sorted(o) for o in rows][:1])
    expect(healths(s) == ["ok", "waiting", "ok", "ok", "waiting"], "rows: %s" % healths(s))
    w = rows[1]
    expect(w["waiting_for"] == ["monerodevs-2"] and w["friendly"] == "waiting: the certificate of monerodevs-2 changed"
           and w["busy"] is None and w["as_of"] is None and w["daemon_height"] is None, "waiting row: %s" % w)
    expect(rows[4]["waiting_for"] == ["monerodevs-2"] and rows[0]["waiting_for"] == [], "waiting_for")
    expect(s["stack"]["nodes"] == {"coordinator": "kernal", "funder": "monerodevs-3", "waiting": ["monerodevs-2"]},
           "nodes: %s" % s["stack"]["nodes"])
    expect(s["stack"]["detail"] == "The stagenet stack is running with 3 of 5 observers.", "detail %s"
           % s["stack"]["detail"])
    n = len(f.notices)
    f.ok("check_observers")
    f.wait(lambda s: True, "a state")
    time.sleep(0.2)
    with f.lock:
        texts = [x["text"] for x in f.notices[n:]]
    expect(any(t.startswith("3 of 5 observers answered (cross-check nodes included); observer-2 and observer-5 "
                            "are waiting") for t in texts), "check_observers: %s" % texts)
    aid, since = create(f, "0.3")
    a = f.wait_agreement(aid, lambda a: a["stage"] == "bootstrapped", "bootstrapped with 3", since=since)
    expect(a["detail"].startswith("3 of 5 observers have the agreement (observer-2 and observer-5 are waiting)"),
           "bootstrap detail: %s" % a["detail"])
    expect([o["reply"] for o in a["observers"]] == ["accepted", None, "accepted", "accepted", None]
           and a["observers"][1]["friendly"] == "waiting: the certificate of monerodevs-2 changed",
           "bootstrap replies: %s" % a["observers"])
    f.ok("pay", agreement_id=aid)
    a = f.wait_agreement(aid, lambda a: a["stage"] == "attested", "attested with 1, 3 and 4", since=since)
    expect(a["package"]["observers"] == ["observer-1", "observer-3", "observer-4"], "package %s" % a["package"])
    expect(a["observers"][1]["reply"] is None and a["observers"][4]["reply"] is None,
           "a waiting observer was asked: %s" % a["observers"])
    s = f.latest()
    expect(s["stack"]["observers"][1]["open"] == 0 and s["stack"]["observers"][0]["open"] == 1, "open counts")
    return "monerodevs-2: rows %s, nodes %s; agreement attested by 1, 3, 4" % (healths(s), s["stack"]["nodes"])


def sc_pin_two_stop(f):
    """D1: monerodevs-1 and monerodevs-2 leave only observer 3: the start
    stops, naming both nodes; both questions are open, each answer is taken."""
    mod = fake_constants()
    f.wait(lambda s: True, "first state")
    since = f.count()
    f.ok("start")
    s = f.wait(lambda s: s["stack"]["phase"] == "error", "the start stops", since=since)
    want = ("Start failed: Only 1 of 5 observers can run: the certificates of monerodevs-1 and monerodevs-2 changed "
            "(monerodevs-1: observers 1 and 4; monerodevs-2: observers 2 and 5). Answer the questions below, "
            "then start again.")
    expect(s["stack"]["detail"] == want, "detail: %s" % s["stack"]["detail"])
    with f.lock:
        pins = list(f.pins)
    expect([p["node"] for p in pins] == ["monerodevs-1", "monerodevs-2"], "events %s" % pins)
    for p in pins:
        r = f.ok("accept_node_pin", node=p["node"], fingerprint=mod.new_certificate(p["node"]))
        expect(r["node"] == p["node"], "accept %s" % r)
    since = f.count()
    f.ok("start")
    s = f.wait(lambda s: s["stack"]["phase"] == "running", "running after both answers", since=since)
    expect(healths(s) == ["ok"] * 5 and s["stack"]["nodes"]["waiting"] == [], "rows %s" % healths(s))
    expect(len(f.pins) == 2, "asked again")
    return "two waiting nodes stop the start (1 of 5); both answers taken while stopped; next start 5 of 5"


def sc_pin_two_accept_while_running(f):
    """D4: monerodevs-2 and kernal wait (observers 2 and 5 need both); the
    coordinator falls back to boldsuck; the answer for monerodevs-2 starts no
    one and keeps kernal's question; kernal's answer starts 2 and 5, and the
    open agreement takes them (D3)."""
    mod = fake_constants()
    f.wait(lambda s: True, "first state")
    since = f.count()
    f.ok("start")
    s = f.wait(lambda s: s["stack"]["phase"] == "running" and s["lez"]["ready"], "running with 3", since=since)
    rows = s["stack"]["observers"]
    expect(rows[1]["waiting_for"] == ["monerodevs-2", "kernal"] and rows[4]["waiting_for"] == ["kernal", "monerodevs-2"],
           "waiting_for: %s" % [o["waiting_for"] for o in rows])
    expect(rows[1]["friendly"] == "waiting: the certificates of monerodevs-2 and kernal changed", rows[1]["friendly"])
    expect(s["stack"]["nodes"] == {"coordinator": "boldsuck", "funder": "monerodevs-3",
                                   "waiting": ["monerodevs-2", "kernal"]}, "nodes %s" % s["stack"]["nodes"])
    aid, asince = create(f, "0.2")
    f.wait_agreement(aid, lambda a: a["stage"] == "bootstrapped", "bootstrapped with 3", since=asince)
    since = f.count()
    f.ok("accept_node_pin", node="monerodevs-2", fingerprint=mod.new_certificate("monerodevs-2"))
    s = f.wait(lambda s: s["stack"]["nodes"]["waiting"] == ["kernal"], "monerodevs-2 passes", since=since)
    expect(s["stack"]["observers"][1]["waiting_for"] == ["kernal"] and healths(s)[1] == "waiting",
           "after the first answer: %s" % s["stack"]["observers"][1])
    n = len(f.notices)
    f.ok("accept_node_pin", node="kernal", fingerprint=mod.new_certificate("kernal"))
    s = f.wait(lambda s: healths(s) == ["ok"] * 5, "5 of 5", since=since)
    expect(s["stack"]["detail"] == "Five observers and the coordinator are running", s["stack"]["detail"])
    expect(s["stack"]["nodes"] == {"coordinator": "boldsuck", "funder": "monerodevs-3", "waiting": []},
           "the coordinator stays as chosen: %s" % s["stack"]["nodes"])
    a = f.wait_agreement(aid, lambda a: a["detail"] == "All five observers accepted the agreement",
                         "the open agreement takes the joined observers", since=since)
    expect([o["reply"] for o in a["observers"]] == ["accepted"] * 5, "replies %s" % a["observers"])
    with f.lock:
        texts = [x["text"] for x in f.notices[n:]]
    expect(any(t == "observer-2 and observer-5 started with the new certificate of kernal; the stagenet stack "
                    "runs with 5 of 5 observers." for t in texts), "join notice: %s" % texts)
    with open(os.path.join(f.data, "stagenet", "node-pins-accepted.json")) as fh:
        expect(set(json.load(fh)) == {"monerodevs-2", "kernal"}, "accepted file")
    f.ok("pay", agreement_id=aid)
    a = f.wait_agreement(aid, lambda a: a["stage"] == "attested", "attested", since=asince)
    expect(a["package"]["observers"] == ["observer-1", "observer-2", "observer-3"], "package %s" % a["package"])
    return "two questions; the first answer kept the second; the second started 2 and 5 (5 of 5), agreement merged"


def sc_observer_busy_env(f):
    """D13: XMR_FAKE_OBSERVER_BUSY=4 from the environment: busy since the
    stack ran; it takes no agreement until it is free, then joins it."""
    t0 = time.time()
    start_dev(f)
    s = f.wait(lambda s: s["stack"]["phase"] == "running", "running")
    row = s["stack"]["observers"][3]
    since = row["busy"]["since"] if row["busy"] else None
    expect(row["busy"] is not None and row["busy"]["what"] == "attest" and isinstance(since, int)
           and int(t0) - 1 <= since <= time.time() + 1, "busy row %s" % row)
    expect(row["health"] == "busy attest %d" % since and row["as_of"] == since
           and row["friendly"] == "busy checking the payment (since %s)" % time.strftime("%H:%M", time.localtime(since)),
           "busy row words %s" % row)
    expect(all(o["busy"] is None and o["as_of"] is None for i, o in enumerate(s["stack"]["observers"]) if i != 3),
           "other rows busy")
    expect(not any("not answering" in o["friendly"] for o in s["stack"]["observers"]), "not answering shown")
    aid, asince = create(f, "0.2")
    a = f.wait_agreement(aid, lambda a: a["stage"] == "bootstrapped", "bootstrapped", since=asince)
    expect(a["detail"].startswith("4 of 5 observers have the agreement (observer-4 did not answer in time)"),
           "detail %s" % a["detail"])
    expect(a["observers"][3]["friendly"] == "busy checking the payment", "row %s" % a["observers"][3])
    since2 = f.count()
    f.set_control({"XMR_FAKE_OBSERVER_BUSY": "none"})
    a = f.wait_agreement(aid, lambda a: a["observers"][3]["reply"] == "accepted", "observer-4 merged", since=since2)
    expect(a["detail"] == "All five observers accepted the agreement", a["detail"])
    s = f.latest()
    expect(s["stack"]["observers"][3]["busy"] is None and s["stack"]["observers"][3]["health"] == "ok", "free row")
    return "observer-4 busy since %s; bootstrap with 4; free, then merged" % since


def sc_observer_busy_attest(f):
    """D11/D13: three observers busy while attesting: 2 of 3 signatures so
    far, naming what each is doing; free again, three sign. An <age> older
    than 2 minutes adds "(as of HH:MM)"."""
    start_dev(f)
    aid, asince = create(f, "0.2")
    f.wait_agreement(aid, lambda a: a["stage"] == "bootstrapped" and a["detail"].startswith("All five"),
                     "bootstrapped with 5", since=asince)
    since = f.count()
    f.set_control({"XMR_FAKE_OBSERVER_BUSY": "1:attest,2:prescan,3:close:300"})
    s = f.wait(lambda s: [o["busy"] and o["busy"]["what"] for o in s["stack"]["observers"]]
               == ["attest", "prescan", "close", None, None], "three busy", since=since)
    rows = s["stack"]["observers"]
    expect(rows[1]["friendly"].startswith("busy pre-scanning a payment's wallet (since ")
           and "(as of" not in rows[1]["friendly"], rows[1]["friendly"])
    expect(rows[2]["friendly"].startswith("busy closing an agreement (since ") and rows[2]["friendly"].endswith(
        "(as of %s)" % time.strftime("%H:%M", time.localtime(rows[2]["as_of"]))), rows[2]["friendly"])
    expect(time.time() - rows[2]["busy"]["since"] >= 299 and rows[2]["as_of"] == rows[2]["busy"]["since"],
           "age %s" % rows[2])
    f.ok("pay", agreement_id=aid)
    a = f.wait_agreement(aid, lambda a: a["detail"].startswith("2 of 3 signatures so far"), "2 of 3", since=asince)
    expect(a["detail"] == "2 of 3 signatures so far; observer-1 is busy checking the payment; observer-2 is busy "
                          "pre-scanning a payment's wallet; observer-3 is busy closing an agreement", a["detail"])
    expect(a["stage"] == "attesting" and [o["reply"] for o in a["observers"]][3:] == ["signed", "signed"],
           "replies %s" % a["observers"])
    f.set_control({"XMR_FAKE_OBSERVER_BUSY": "2:bootstrap"})
    a = f.wait_agreement(aid, lambda a: a["stage"] == "attested", "attested", since=asince)
    expect(a["package"]["observers"] == ["observer-1", "observer-3", "observer-4"], "package %s" % a["package"])
    s = f.latest()
    expect(s["stack"]["observers"][1]["friendly"].startswith("busy setting up an agreement (since "),
           s["stack"]["observers"][1]["friendly"])
    return "2 of 3 while three were busy; attested by 1, 3, 4 once two were free; as of shown at 300 s"


def sc_older_chain_dev(f):
    """Change 6 (D17): the dev chain is older: no setup, no sequencer, the
    message at the start, the Monero side runs; Start dev over makes a new
    chain, which a restarted fake does not mark older again."""
    s = f.wait(lambda s: True, "first state")
    setup = s["lez"]["setup"]
    want = ("This Dev chain was made by an earlier version of the app. Press Start dev over to make a new one "
            "(Dev holds test data only).")
    expect(setup == {"phase": "older_version", "step": None, "code_name": None, "detail": want}, "setup %s" % setup)
    expect(s["lez"]["sequencer"] == "down" and s["lez"]["sequencer_reason"] == "older_version", "lez %s" % s["lez"])
    n = len(f.notices)
    since = f.count()
    f.ok("start")
    s = f.wait(lambda s: s["stack"]["phase"] == "running", "Monero side running", since=since)
    time.sleep(0.5)
    with f.lock:
        texts = [(x["level"], x["text"]) for x in f.notices[n:]]
        phases = {st["lez"]["setup"]["phase"] for _, st in f.states[since:]}
    expect(("warning", want) in texts, "notices %s" % texts)
    expect(phases == {"older_version"}, "setup phases while running: %s" % phases)
    s = f.latest()
    expect(s["lez"]["sequencer"] == "down" and s["lez"]["sequencer_reason"] == "older_version"
           and s["lez"]["started_here"] is False and not s["lez"]["ready"], "lez while running %s" % s["lez"])
    expect(healths(s) == ["ok"] * 5, "the Monero side: %s" % healths(s))
    expect(f.refused("create", amount_atomic="200000000000"), "create on an older chain")
    expect(f.refused("lez_setup"), "lez_setup on an older chain")
    stop_stack(f)
    since = f.count()
    f.ok("reset_dev")
    s = f.wait(lambda s: s["lez"]["setup"]["phase"] == "not_started", "a new chain", since=since)
    expect(s["lez"]["sequencer_reason"] is None, "reason after a stop: %s" % s["lez"]["sequencer_reason"])
    f.shutdown()
    f.start()
    s = f.wait(lambda s: True, "first state after a restart")
    expect(s["lez"]["setup"]["phase"] == "not_started", "the new chain marked older again: %s" % s["lez"]["setup"])
    since = f.count()
    f.ok("start")
    f.wait(lambda s: s["lez"]["ready"], "set up", since=since)
    return "older_version: message, no setup, Monero side runs; Start dev over then set up (kept after a restart)"


def sc_older_chain_stagenet(f):
    """Change 6 in stagenet: the message, no button (reset_dev is dev only);
    the control file's 0 clears the knob's mark."""
    s = f.wait(lambda s: True, "first state")
    want = ("This stagenet chain was made by an earlier version of the app. The app does not delete stagenet "
            "chains, which hold keys and may hold coins; see the README, 'A stagenet chain from an earlier version'.")
    expect(s["lez"]["setup"]["phase"] == "older_version" and s["lez"]["setup"]["detail"] == want, s["lez"]["setup"])
    since = f.count()
    f.ok("start")
    s = f.wait(lambda s: s["stack"]["phase"] == "running", "running", since=since)
    expect(s["lez"]["sequencer"] == "down" and s["lez"]["setup"]["phase"] == "older_version", "lez %s" % s["lez"])
    stop_stack(f)
    expect(f.refused("reset_dev"), "reset_dev in stagenet")
    since = f.count()
    f.set_control({"XMR_FAKE_LEZ_OLD_CHAIN": "0"})
    s = f.wait(lambda s: s["lez"]["setup"]["phase"] == "not_started", "cleared", since=since)
    return "stagenet older_version message; reset_dev refused; 0 clears it"


def sc_sequencer_reasons(f):
    """D18: each XMR_FAKE_SEQUENCER_REASON value, with its sequencer state;
    the fake's own reasons (never_started, unreadable, null)."""
    mod = fake_constants()
    s = f.wait(lambda s: True, "first state")
    expect(s["lez"]["sequencer_reason"] == "never_started", "before the start %s" % s["lez"]["sequencer_reason"])
    start_dev(f)
    expect(f.latest()["lez"]["sequencer_reason"] is None, "reason while ok")
    out = []
    for reason in mod.IDENTITY_REASONS + mod.NOT_STARTED_REASONS:
        since = f.count()
        f.set_control({"XMR_FAKE_SEQUENCER_REASON": reason})
        want = "unknown" if reason in mod.IDENTITY_REASONS else "down"
        s = f.wait(lambda s: s["lez"]["sequencer_reason"] == reason, reason, timeout=1.0, since=since)
        expect(s["lez"]["sequencer"] == want and not s["lez"]["ready"] and s["lez"]["started_here"] is False,
               "%s: %s" % (reason, {k: s["lez"][k] for k in ("sequencer", "ready", "started_here")}))
        out.append("%s/%s" % (reason, want))
    since = f.count()
    f.set_control({"XMR_FAKE_SEQUENCER_REASON": "none"})
    f.wait(lambda s: s["lez"]["sequencer"] == "ok" and s["lez"]["sequencer_reason"] is None and s["lez"]["ready"],
           "back to ok", timeout=1.0, since=since)
    since = f.count()
    f.set_control({"XMR_FAKE_SEQUENCER_REASON": "none", "XMR_FAKE_LEZ": "unknown"})
    f.wait(lambda s: s["lez"]["sequencer"] == "unknown" and s["lez"]["sequencer_reason"] == "unreadable",
           "XMR_FAKE_LEZ=unknown reads unreadable", timeout=1.0, since=since)
    return "; ".join(out) + "; none -> ok/null; XMR_FAKE_LEZ=unknown -> unreadable"


def sc_causes_texts(f):
    """6.3: the three forms of lez_setup.rs Causes::text in the failed
    step's detail (and the same templates as the Rust source, in a checkout)."""
    mod = fake_constants()
    start_dev(f)
    last = "xmr-lez-admin deploy exited 2, refused_locally CountMismatch: the deployment lists 2 programs and the chain holds 1"
    first = "xmr-lez-admin deploy exited 1, unknown (sequencer down): no pid"
    cases = [("setup_failed", "cause: " + last),
             ("setup_failed:3", "cause, the same in each of 3 attempts: " + last),
             ("setup_failed:2:differ", "first cause: %s; last cause, attempt 2: %s" % (first, last))]
    for value, clause in cases:
        since = f.count()
        f.set_control({"XMR_FAKE_LEZ": value})
        s = f.wait(lambda s: s["lez"]["setup"]["phase"] == "failed" and LEZ_DETAIL_CAUSE.match(s["lez"]["setup"]["detail"])
                   and LEZ_DETAIL_CAUSE.match(s["lez"]["setup"]["detail"]).group(1) == clause,
                   "XMR_FAKE_LEZ=%s" % value, timeout=1.0, since=since)
        expect(s["lez"]["setup"]["code_name"] == "CountMismatch", "code %s" % s["lez"]["setup"])
        since = f.count()
        f.set_control({"XMR_FAKE_LEZ": "ok"})
        f.wait(lambda s: s["lez"]["ready"], "ok after %s" % value, timeout=1.0, since=since)
    rs_path = os.path.join(REPO, "crates", "xmr-pilot", "src", "lez_setup.rs")
    if not os.path.isfile(rs_path):
        return "3 forms; Rust templates skipped (not a checkout)"
    with open(rs_path) as fh:
        rs = fh.read()
    templates = re.findall(r'format!\("((?:first )?cause[^"]*)"', rs)
    want = ["cause: {}", "cause, the same in each of {} attempts: {}", "first cause: {}; last cause, attempt {}: {}"]
    expect(all(t in templates for t in want), "lez_setup.rs Causes::text templates: %s" % templates)
    expect(mod.causes_text("A", "B", 1) == "cause: B" and mod.causes_text("B", "B", 4) ==
           "cause, the same in each of 4 attempts: B" and mod.causes_text("A", "B", 2) ==
           "first cause: A; last cause, attempt 2: B", "causes_text")
    return "3 forms in the detail; templates equal lez_setup.rs Causes::text"


def sc_old_agreement_record(f):
    """D3: an agreement saved without observers_in (0.2.0 data) means all
    five: every running observer counts it as open and is asked to sign."""
    start_dev(f)
    aid, since = create(f, "0.2")
    f.wait_agreement(aid, lambda a: a["stage"] == "bootstrapped", "bootstrapped", since=since)
    f.shutdown()
    path = os.path.join(f.data, "dev", "pilot-state.json")
    with open(path) as fh:
        saved = json.load(fh)
    expect(saved["agreements"][0].get("_observers_in") == [0, 1, 2, 3, 4], "saved %s" % saved["agreements"][0].keys())
    del saved["agreements"][0]["_observers_in"]
    with open(path, "w") as fh:
        json.dump(saved, fh)
    f.start()
    s = start_dev(f)
    expect([o["open"] for o in s["stack"]["observers"]] == [1] * 5, "open %s" % [o["open"] for o in s["stack"]["observers"]])
    since = f.count()
    f.ok("pay", agreement_id=aid)
    a = f.wait_agreement(aid, lambda a: a["stage"] == "attested", "attested", since=since)
    expect(a["package"]["observers"] == ["observer-1", "observer-2", "observer-3"], "package %s" % a["package"])
    return "a record without observers_in: all five open, attested by 1-3"


SCENARIOS = [
    ("other commands and reset_dev", sc_other_commands, {}),
    ("children exit with a killed fake", sc_child_outlives_nothing, {}),
    ("XMR_FAKE_CHILD_STAYS", sc_child_stays, {"XMR_FAKE_CHILD_STAYS": "1"}),
    ("hello protocol 2, fake true, state shape", sc_hello_and_shape, {}),
    ("--resources and --port-base: hello resources bundled", sc_resources, {"__args__": "resources"}),
    ("default flow to consumed; children; stop; shutdown", sc_default_flow, {}),
    ("amount 0.404", sc_404, {}),
    ("amount 0.503", sc_503, {}),
    # A 0.3 s tick: `dropped` lasts one LEZ step (three ticks), far above the
    # 0.25 s state throttle, so the sampled states always show it (L7).
    ("amount 0.555", sc_555, {"XMR_FAKE_TICK": "0.3"}),
    ("amount 0.777", sc_777, {}),
    ("amount 0.82", sc_820, {}),
    ("amount 0.88", sc_880, {}),
    ("amount 0.89", sc_890, {}),
    ("amount 0.606", sc_606, {}),
    ("amount 0.607", sc_607, {}),
    ("XMR_FAKE_PAUSE_FAIL through the control file", sc_pause_fail, {}),
    ("gate at execution: a pause after lez_consume", sc_gate_at_execution, {"XMR_FAKE_TICK": "0.4"}),
    ("pay only at bootstrapped", sc_pay_only_bootstrapped, {}),
    ("amount 0.666", sc_666, {}),
    ("amount 0.999999999999", sc_999, {}),
    ("XMR_FAKE_MODE=stagenet, funder_details, control to dev", sc_mode_stagenet, {"XMR_FAKE_MODE": "stagenet"}),
    ("XMR_FAKE_MODE=dev, control to stagenet", sc_mode_env_dev_control_stagenet, {"XMR_FAKE_MODE": "dev"}),
    ("XMR_FAKE_LEZ through the control file", sc_knob_lez_runtime, {}),
    ("XMR_FAKE_LEZ_PAUSED", sc_knob_paused, {"XMR_FAKE_LEZ_PAUSED": "1"}),
    ("XMR_FAKE_LEZ_LEDGER", sc_knob_ledger, {"XMR_FAKE_MODE": "stagenet", "XMR_FAKE_LEZ": "not_registered",
                                             "XMR_FAKE_LEZ_LEDGER": "elsewhere"}),
    ("XMR_FAKE_FUNDER_ATOMIC", sc_knob_funder, {"XMR_FAKE_MODE": "stagenet",
                                                "XMR_FAKE_FUNDER_ATOMIC": "5000000000000"}),
    # Round 3 (U02).
    ("XMR_FAKE_NODE_PIN: mismatch, accept_node_pin, start again; lez.admin; image ids", sc_node_pin,
     {"XMR_FAKE_MODE": "stagenet", "XMR_FAKE_NODE_PIN": "boldsuck", "__args__": "resources"}),
    ("a saved build-programs step reads as install-programs", sc_build_programs_alias, {}),
    # Repair R4-1-U02 (I03 B3, B1).
    ("a knob written just before a command is in force for it; command log", sc_knob_before_command,
     {"XMR_FAKE_MODE": "stagenet", "__command_log__": True}),
    ("XMR_FAKE_NODE_PIN=<node>:2 after an accept: expected is the accepted pin", sc_node_pin_after_accept,
     {"XMR_FAKE_MODE": "stagenet", "XMR_FAKE_NODE_PIN": "kernal"}),
    ("image ids and shipped certificates agree with the repository", sc_repo_agreement, {}),
    # Round 4 (T2: R4-D4, VB3-1): the start resumes a setup that is not done.
    ("dev: Stop, Start resumes a failed setup from its step", sc_start_resumes_failed_setup_dev, {}),
    ("stagenet: Stop, Start resumes a setup refused at register-set", sc_start_resumes_failed_setup_stagenet,
     {"XMR_FAKE_MODE": "stagenet"}),
    # Repair R5-T2 (VR4-2): the stop cuts the setup. A 0.4 s tick: the walk
    # lasts about 3.6 s, so the stop surely comes while it runs.
    ("Stop during the setup cuts it; Start resumes it from its step, no warning", sc_stop_cuts_setup,
     {"XMR_FAKE_TICK": "0.4"}),
    ("the control file's mode switch cuts the setup too; Start resumes it", sc_mode_switch_cuts_setup,
     {"XMR_FAKE_TICK": "0.4", "XMR_FAKE_MODE": "dev"}),
    # 0.2.1 (F1, design 1.8, 3.6, 5.2-5.3, 6.3).
    ("D1/D2 over the 32 pass/wait subsets", sc_rules_d1_d2, {}),
    ("XMR_FAKE_NODE_PIN=monerodevs-2 runs with 3; agreements with the three", sc_pin_runs_with_three,
     {"XMR_FAKE_MODE": "stagenet", "XMR_FAKE_NODE_PIN": "monerodevs-2"}),
    ("XMR_FAKE_NODE_PIN=monerodevs-1,monerodevs-2 stops (1 of 5); both answers", sc_pin_two_stop,
     {"XMR_FAKE_MODE": "stagenet", "XMR_FAKE_NODE_PIN": "monerodevs-1,monerodevs-2"}),
    ("XMR_FAKE_NODE_PIN=monerodevs-2,kernal: accept while running, Join, coordinator fallback",
     sc_pin_two_accept_while_running, {"XMR_FAKE_MODE": "stagenet", "XMR_FAKE_NODE_PIN": "monerodevs-2,kernal"}),
    ("XMR_FAKE_OBSERVER_BUSY=4 from the environment", sc_observer_busy_env, {"XMR_FAKE_OBSERVER_BUSY": "4"}),
    ("XMR_FAKE_OBSERVER_BUSY while attesting; as of", sc_observer_busy_attest, {}),
    ("XMR_FAKE_LEZ_OLD_CHAIN=1 dev; Start dev over", sc_older_chain_dev, {"XMR_FAKE_LEZ_OLD_CHAIN": "1"}),
    ("XMR_FAKE_LEZ_OLD_CHAIN=1 stagenet", sc_older_chain_stagenet,
     {"XMR_FAKE_MODE": "stagenet", "XMR_FAKE_LEZ_OLD_CHAIN": "1"}),
    ("XMR_FAKE_SEQUENCER_REASON, each reason", sc_sequencer_reasons, {}),
    ("LEZ failure texts: the three (cause: ...) forms", sc_causes_texts, {}),
    ("a 0.2.0 agreement record (no observers_in) means all five", sc_old_agreement_record, {}),
] + [("XMR_FAKE_LEZ=%s from the environment" % v, make_env_knob_scenario(v), {"XMR_FAKE_LEZ": v})
     for v in ("ok", "down", "unknown", "setting_up", "setup_failed", "not_registered")]


def run_one(base, index, title, fn, env, results):
    root = os.path.join(base, "s%02d" % index)
    os.makedirs(root)
    for d in ("data", "alpha", "plugin", "home", "tmp", "cwd"):
        os.makedirs(os.path.join(root, d))
    before = snapshot(root)
    fake_dir_before = snapshot(HERE)
    f = None
    try:
        env = dict(env)
        args = None
        command_log = None
        if env.pop("__command_log__", None):
            command_log = os.path.join(root, "data", "commands.log")
            env["XMR_FAKE_COMMAND_LOG"] = command_log
        if env.pop("__args__", None) == "resources":
            args = ["--resources", os.path.join(root, "plugin"), "--port-base", "19050"]
        f = Fake(root, env, name=title, args=args)
        f.command_log = command_log
        detail = fn(f)
        if f.proc.poll() is None:
            f.shutdown()
            expect(f.proc.returncode == 0, "exit code %s" % f.proc.returncode)
        with f.lock:
            expect(not f.other, "unexpected lines: %s" % f.other[:3])
        ok, msg = True, detail
    except Exception as e:  # noqa: BLE001 - report every failure
        ok = False
        msg = "%s: %s" % (type(e).__name__, e)
        if not isinstance(e, Failure):
            msg += "\n" + traceback.format_exc()
        if f is not None:
            msg += "\nstderr: " + b"".join(f.stderr[-5:]).decode(errors="replace")
    finally:
        if f is not None:
            f.kill()
    results.append((index, title, ok, msg))
    # writes: only the data folder and the control file (written by the test)
    time.sleep(0.1)
    after = snapshot(root)
    data = os.path.join(root, "data")
    control = os.path.join(root, "control.json")
    stray = [p for p, v in after.items()
             if before.get(p) != v and p != data and not p.startswith(data + os.sep)
             and p not in (control, control + ".tmp")]
    stray += [p for p in before if p not in after]
    fake_dir_after = snapshot(HERE)
    changed_here = [p for p in set(fake_dir_before) | set(fake_dir_after)
                    if fake_dir_before.get(p) != fake_dir_after.get(p)]
    results.append((index + 0.5, "writes of: " + title, not stray and not changed_here,
                    "only the data folder and the control file changed" if not stray and not changed_here
                    else "outside writes: %s %s" % (stray[:5], changed_here[:5])))


def main():
    base = tempfile.mkdtemp(prefix="xmr-fake-pilot-test-")
    results = []
    threads = []
    t0 = time.monotonic()
    for i, (title, fn, env) in enumerate(SCENARIOS):
        t = threading.Thread(target=run_one, args=(base, i, title, fn, env, results))
        t.start()
        threads.append(t)
    for t in threads:
        t.join()
    # the fake-pilot folder as a whole after every run (no __pycache__)
    results.sort()
    passed = sum(1 for r in results if r[2])
    failed = len(results) - passed
    for _, title, ok, msg in results:
        print("%s  %s: %s" % ("PASS" if ok else "FAIL", title, msg))
    print("\n%d passed, %d failed (%.1f s)" % (passed, failed, time.monotonic() - t0))
    if failed == 0:
        shutil.rmtree(base, ignore_errors=True)
    else:
        print("scratch roots kept in %s" % base)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
