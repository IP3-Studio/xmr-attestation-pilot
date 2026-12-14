#!/usr/bin/env python3
"""Tests of the fake pilot (spec/APP-v1-alpha.md section 8, draft 4: 0.2.0).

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
    expect(h and h["protocol"] == 2 and h["fake"] is True and h["version"].startswith("0.2.0"),
           "hello is not protocol 2 with fake true: %s" % h)
    # 0.2.0 hello fields; --alpha is a developer override.
    expect(h.get("package_version") == "0.2.0" and h.get("resources") == "override"
           and re.fullmatch(r"(darwin|linux)-(arm64|aarch64|x86_64)", h.get("platform", "")),
           "hello lacks the 0.2.0 fields: %s" % h)
    keys = {"mode", "fake", "alpha_dir_ok", "missing", "port_base", "stack", "lez", "agreements"}
    expect(keys <= set(s), "state lacks keys: %s" % (keys - set(s)))
    expect(s["fake"] is True and s["port_base"] == 19000, "fake flag or port base wrong")
    lez_keys = {"deployment", "sequencer", "started_here", "height", "block_interval", "zone_id", "programs",
                "accounts", "setup", "set", "app_paused", "consumer", "ready"}
    expect(lez_keys <= set(s["lez"]), "lez lacks keys: %s" % (lez_keys - set(s["lez"])))
    expect(f.cmd("no_such_command")["ok"] is False, "an unknown command was accepted")
    return "hello %s" % json.dumps(h)


def sc_resources(f):
    s = f.wait(lambda s: True, "first state")
    h = f.hello
    expect(h.get("resources") == "bundled" and h.get("package_version") == "0.2.0",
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
    and pinned only after accept_node_pin; lez.admin in stagenet only."""
    mod = fake_constants()
    node = "monerodevs-1"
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
                  "host": "node.monerodevs.org:38089", "expected": mod.SHIPPED_PINS[node], "got": got},
           "event: %s" % ev)
    expect(any(n["level"] == "warning" and "Nothing was pinned" in n["text"] for n in notices), "no warning notice")
    expect(s["stack"]["detail"].startswith("Start failed: The certificate of the stagenet node monerodevs-1"),
           "detail: %s" % s["stack"]["detail"])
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
    certificate, a later change asks with expected = that accepted pin."""
    mod = fake_constants()
    node = "kernal"
    f.wait(lambda s: True, "first state")
    since = f.count()
    f.ok("start")
    f.wait(lambda s: s["stack"]["phase"] == "error", "first mismatch", since=since)
    first = mod.new_certificate(node)
    f.ok("accept_node_pin", node=node, fingerprint=first)
    since = f.count()
    f.ok("start")
    f.wait(lambda s: s["stack"]["phase"] == "running", "running after the accept", since=since)
    since = f.count()
    f.ok("stop")
    f.wait(lambda s: s["stack"]["phase"] == "stopped", "stopped", since=since)
    f.set_control({"XMR_FAKE_NODE_PIN": node + ":2"})
    since = f.count()
    f.ok("start")
    s = f.wait(lambda s: s["stack"]["phase"] == "error", "second mismatch", since=since)
    with f.lock:
        pins = list(f.pins)
        notices = list(f.notices)
    second = mod.new_certificate(node + " 2")
    expect(len(pins) == 2, "node_pin_mismatch events: %s" % pins)
    expect(pins[1] == {"event": "node_pin_mismatch", "mode": "stagenet", "node": node,
                       "host": "stagenet.xmr.kernal.eu:38089", "expected": first, "got": second},
           "second event: %s" % pins[1])
    expect(any("changed since it was pinned" in n["text"] for n in notices), "no recheck notice")
    f.ok("accept_node_pin", node=node, fingerprint=second)
    since = f.count()
    f.ok("start")
    f.wait(lambda s: s["stack"]["phase"] == "running", "running after the second accept", since=since)
    return "second change asked against the accepted pin (expected %s…), then accepted" % first[:8]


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
     {"XMR_FAKE_MODE": "stagenet", "XMR_FAKE_NODE_PIN": "monerodevs-1", "__args__": "resources"}),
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
