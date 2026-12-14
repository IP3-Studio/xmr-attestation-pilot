"""The context every case gets: one app-stagenet deployment (programs ABI v2) on one standalone sequencer.

`Ctx` runs the admin and relayer CLIs and parses their JSON, reads LEZ over JSON-RPC, makes
wallet homes and funded payers, sends raw instructions or dry runs through LEZ's `wallet`,
and builds agreements and packages with the independent reference (pd.ref). Every command it
runs is logged for the evidence file (pd.evidence), tagged with the running case.
"""
import base64
import dataclasses
import json
import os
import re
import subprocess
import time
import urllib.request

from . import common as cm
from . import ref

ALPHA = ref.ALPHA


def rel(p: str) -> str:
    """A path relative to alpha/ when it is inside it."""
    p = str(p)
    return os.path.relpath(p, ALPHA) if p.startswith(ALPHA + os.sep) else p


@dataclasses.dataclass
class Cmd:
    label: str
    argv: list
    rc: int
    secs: float
    stdout: str
    stderr: str
    json: object = None

    @property
    def stage(self):
        return self.json.get("stage") if isinstance(self.json, dict) else None

    @property
    def code(self):
        return self.json.get("code") if isinstance(self.json, dict) else None


@dataclasses.dataclass
class Payer:
    label: str
    home: str
    account_id: str
    initial_key: str


@dataclasses.dataclass
class Call:
    """A `wallet program call`: program (base58), Borsh message, root (`--to`) and other actors."""
    program: str
    message: bytes
    to: str
    actors: list

    def args(self):
        a = ["program", "call", "--program", self.program, "--message-hex", self.message.hex(), "--to", self.to]
        for x in self.actors:
            a += ["--actor", x]
        return a


@dataclasses.dataclass
class Agreement:
    label: str
    id: bytes
    app_id: str
    amount: int
    not_after: int
    set_id: bytes
    record_path: str
    create: Cmd = None

    @property
    def hex(self):
        return self.id.hex()


@dataclasses.dataclass
class Package:
    agreement: Agreement
    label: str
    st: object            # ref.Statement
    sb: bytes             # statement bytes
    sh: bytes             # statement hash
    approvals: list       # [(observer_id, sig)]
    path: str
    pkg: dict


DRY_FIELDS = {
    "declared gas:": "declared_gas", "metered cycles:": "metered_cycles", "wire bytes:": "wire_bytes",
    "fee at head:": "fee_at_head", "reserve at head:": "reserve_at_head",
}
CODE_RE = re.compile(r"non-zero code (\d+)")


def parse_dry_run(text: str) -> dict:
    d = {"applies": None, "code": None, "code_name": None, "reason": None,
         "cannot_pay": "Can not pay for operation" in text}
    for line in text.splitlines():
        s = line.strip()
        for k, name in DRY_FIELDS.items():
            if s.startswith(k):
                m = re.match(r"(\d+)", s[len(k):].strip())
                if m:
                    d[name] = int(m.group(1))
        if s.startswith("action REVERTS:"):
            d["applies"] = False
            d["reason"] = s[len("action REVERTS:"):].strip()
        elif s.startswith("action:") and "appl" in s:
            d["applies"] = True
    if d["reason"]:
        m = CODE_RE.search(d["reason"])
        if m:
            d["code"] = int(m.group(1))
            d["code_name"] = cm.EXIT_NAME.get(d["code"])
    return d


class ChainError(RuntimeError):
    pass


class Ctx:
    def __init__(self, *, root, name, port, tools_dir, lez_bin_dir, block_seconds, evidence, label="runner",
                 build_root=None, cargo_target=None):
        self.root = root
        self.name = name
        self.port = port
        self.tools_dir = tools_dir
        self.lez_bin_dir = lez_bin_dir
        self.block_seconds = block_seconds
        self.ev = evidence
        self.label = label
        self.build_root = build_root
        self.cargo_target = cargo_target
        self.dep_dir = os.path.join(root, name)
        self.secrets = os.path.join(root, "secrets", name)
        self.seq_home = os.path.join(self.secrets, "sequencer")
        self.coord_dir = os.path.join(root, "coordinator")
        self.work = os.path.join(root, "work")
        self.app_id = cm.APP_ID
        self.case = None          # id of the running case (tags commands)
        self.dep = {}             # deployment.json once init ran
        self.setup = {}           # outputs of the setup steps (pd.setup)
        self.P = self.C = None    # program ids, base58
        self.set_id = None        # bytes, the 3-of-5 test set
        self.payer = None         # the runner's own funded payer for raw calls
        self._n = 0
        self.sequencer_started = False
        self.second = None        # set by the runner when a case asks for the fallback chain
        self.runner = None

    # ------------------------------------------------------------ ids from init

    @property
    def admin_id(self) -> str:
        return self.setup["init"]["accounts"]["admin"]["account_id"]

    @property
    def relayer_id(self) -> str:
        return self.setup["init"]["accounts"]["relayer"]["account_id"]

    @property
    def zone_id(self) -> str:
        return self.setup["init"]["zone_id"]

    # ------------------------------------------------------------ commands

    def unique(self, label: str) -> str:
        self._n += 1
        return f"{self.name}/{self.case or 'setup'}/{label}/{self._n}"

    def run(self, argv, label, *, env=None, secret=False, timeout=600, stdin=subprocess.DEVNULL) -> Cmd:
        """Runs one command, logs it (stdout and stderr dropped when `secret`), parses stdout as JSON if it is."""
        started = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        t0 = time.time()
        try:
            p = subprocess.run([str(a) for a in argv], env=env, stdin=stdin, capture_output=True, text=True,
                               timeout=timeout, cwd=ALPHA)
            rc, out, err = p.returncode, p.stdout, p.stderr
        except subprocess.TimeoutExpired as e:
            rc, out, err = -9, (e.stdout or b"").decode(errors="replace") if isinstance(e.stdout, bytes) else (e.stdout or ""), "timeout"
        secs = round(time.time() - t0, 2)
        js = None
        s = out.strip()
        if s.startswith("{"):
            try:
                js = json.loads(s)
            except ValueError:
                js = None
        c = Cmd(label, list(argv), rc, secs, out, err, js)
        self.ev.command(self, c, started, secret)
        return c

    def admin(self, cmd, *args, label=None, timeout=900) -> Cmd:
        """The v2 admin tool. No --alpha and no XMR_ALPHA_DIR: an app-dev deployment lives at --root only."""
        argv = [os.path.join(self.tools_dir, "xmr-lez-admin"), cmd, "--deployment", self.name, "--root", self.root, *args]
        env = {k: v for k, v in os.environ.items() if k not in ("XMR_ALPHA_DIR", "XMR_LEZ_BUILD_ROOT")}
        return self.run(argv, label or f"admin {cmd}", env=env, timeout=timeout)

    def relayer(self, cmd, *args, label=None, timeout=600) -> Cmd:
        argv = [os.path.join(self.tools_dir, "xmr-lez-relayer"), "--deployment", self.dep_dir, *cmd.split(), *args]
        return self.run(argv, label or f"relayer {cmd}", timeout=timeout)

    # ------------------------------------------------------------ JSON-RPC

    def rpc(self, method, params=None, timeout=10):
        body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params if params is not None else []}).encode()
        req = urllib.request.Request(f"http://127.0.0.1:{self.port}", body, {"content-type": "application/json"})
        with urllib.request.urlopen(req, timeout=timeout) as r:
            reply = json.loads(r.read())
        if "error" in reply:
            raise ChainError(f"{method}: {reply['error']}")
        return reply["result"]

    def height(self) -> int:
        return int(self.rpc("getLastBlockId"))

    def wait_height(self, h: int, timeout: float = None) -> int:
        timeout = timeout or max(60, 10 * self.block_seconds)
        end = time.time() + timeout
        while time.time() < end:
            cur = self.height()
            if cur >= h:
                return cur
            time.sleep(min(1.0, self.block_seconds / 2))
        raise ChainError(f"height {h} not reached in {timeout}s")

    def wait_blocks(self, n: int = 1) -> int:
        return self.wait_height(self.height() + n)

    def balance(self, account_b58: str) -> int:
        return int(self.rpc("getAccountBalance", [account_b58]))

    def nonce(self, account_b58: str) -> int:
        r = self.rpc("getAccountsNonces", [[account_b58]])
        return int(r[0]) if isinstance(r, list) else int(r)

    def view_state(self, account, program):
        """The actor state of `account` for `program` (bytes), or None when absent (2.4 item 4)."""
        a, p = cm.b58encode(cm.as_bytes32(account)), cm.b58encode(cm.as_bytes32(program))
        v = self.rpc("getAccountView", [{"account_id": a, "program_account_id": p}])
        if not v:
            return None
        st = (v.get("data") or {}).get("actor_states", {}).get(p) if isinstance(v, dict) else None
        return bytes(st) if st else None

    def record(self, program, sd: bytes):
        """Decoded record at PDA(program, seed), or None when absent."""
        st = self.view_state(cm.pda(program, sd), program)
        return cm.decode_record(st) if st else None

    def header(self, program_b58: str) -> dict:
        st = self.view_state(cm.as_bytes32(program_b58), cm.LOADER)
        return cm.decode_header(st) if st else None

    def records(self, app_id, agreement_id, *, txid=None, output_index=None, xmr_network=1, tries=5) -> dict:
        """VP, OUT (when txid is given), AGR, USED, ACT for one agreement, as one consistent read
        (the height is the same before and after, 2.4 item 4)."""
        for _ in range(tries):
            h0 = self.height()
            out = {
                "vp": self.record(self.P, cm.vp_seed(app_id, agreement_id)),
                "agr": self.record(self.C, cm.agr_seed(app_id, agreement_id)),
                "used": self.record(self.C, cm.used_seed(app_id, agreement_id)),
                "act": self.record(self.C, cm.act_seed(app_id, agreement_id)),
            }
            if txid is not None:
                out["out"] = self.record(self.P, cm.out_seed(xmr_network, txid, output_index))
            if self.height() == h0:
                out["height"] = h0
                return out
        raise ChainError("records: height kept moving")

    def pkg_records(self, pk: Package) -> dict:
        return self.records(pk.st.app_id, pk.st.agreement_id, txid=pk.st.txid, output_index=pk.st.output_index)

    def tx(self, tx_hex: str):
        """(block, tx_bytes_len) or None."""
        t = self.rpc("getTransaction", [tx_hex])
        if not t:
            return None
        return {"block": int(t[1]), "tx_bytes": len(base64.b64decode(t[0]))}

    def receipt(self, tx_hex: str, wait: float = 30):
        end = time.time() + wait
        while True:
            r = self.rpc("getTransactionReceipt", [tx_hex])
            if r is not None or time.time() > end:
                return r
            time.sleep(0.5)

    # ------------------------------------------------------------ wallets and payers

    def wallet_env(self, home: str) -> dict:
        return {"PATH": "/usr/bin:/bin", "HOME": os.environ.get("HOME", "/tmp"), "LEE_WALLET_HOME_DIR": home,
                "LEE_WALLET_PASSWORD": "", "SUPPRESS_VERBOSE_PRINTS": "1"}

    def wallet_argv(self, args):
        return [os.path.join(self.lez_bin_dir, "wallet"), *args]

    def new_wallet_home(self, label: str) -> str:
        """A fresh wallet home under secrets/<name>/it-wallets/, its config pinned to this port and zone."""
        home = os.path.join(self.secrets, "it-wallets", re.sub(r"[^A-Za-z0-9_-]", "-", label))
        if os.path.exists(home):
            raise ChainError(f"wallet home {home} exists")
        parent = os.path.dirname(home)
        if not os.path.isdir(parent):
            os.mkdir(parent, 0o700)       # makedirs would give intermediates the umask's mode
        os.mkdir(home, 0o700)
        cfg = {"sequencer": {"sequencer_addr": f"http://127.0.0.1:{self.port}"}, "seq_poll_timeout": "1s",
               "seq_tx_poll_max_blocks": 120, "seq_poll_max_retries": 10, "seq_block_poll_max_amount": 100,
               "zone_id": self.zone_id}
        ref.write_private(os.path.join(home, "wallet_config.json"), json.dumps(cfg, indent=2) + "\n")
        return home

    def admin_wallet(self) -> Payer:
        """The admin's own wallet home as a payer: pays and signs raw admin instructions (`ctx.admin_call`)."""
        return Payer("admin", os.path.join(self.secrets, "admin-wallet"), self.admin_id, self.setup["init"]["accounts"]["admin"]["initial_key"])

    def relayer_wallet(self) -> Payer:
        """The relayer's wallet home as a payer (for instructions signed by the relayer's key, e.g. NotAdmin cases)."""
        return Payer("relayer", os.path.join(self.secrets, "relayer-wallet"), self.relayer_id, self.setup["init"]["accounts"]["relayer"]["initial_key"])

    def new_payer(self, label: str, amount: int = 10 ** 11) -> Payer:
        """A new public account in its own wallet home, funded by the admin by its initial key (`fund`, 7.2).
        The wallet's first-run output (it holds a recovery phrase) goes only to a 0600 file beside the home."""
        home = self.new_wallet_home(label)
        c = self.run(self.wallet_argv(["account", "new", "public", "--label", label]), f"wallet account new ({label})",
                     env=self.wallet_env(home), secret=True, timeout=120)
        ref.write_private(home + ".first-run.txt", c.stdout + c.stderr)
        m_id = re.search(r"Generated new account with account_id Public/(\w+)", c.stdout)
        m_key = re.search(r"With initial key (00[0-9a-f]{64})\b", c.stdout)
        if c.rc != 0 or not m_id or not m_key:
            raise ChainError(f"account new failed for {label} (rc {c.rc})")
        p = Payer(label, home, m_id.group(1), m_key.group(1))
        f = self.admin("fund", "--initial-key", p.initial_key, "--amount", str(amount), label=f"admin fund ({label})")
        if f.rc != 0:
            raise ChainError(f"fund {label}: rc {f.rc} {f.stdout[:300]}")
        return p

    # ------------------------------------------------------------ raw calls

    def dry_run(self, call: Call, payer: Payer = None, label="dry run", gas_limit=None) -> dict:
        payer = payer or self.payer
        args = ["--dry-run"] + (["--gas-limit", str(gas_limit)] if gas_limit is not None else [])
        args += call.args() + ["--payer", f"Public/{payer.account_id}"]
        c = self.run(self.wallet_argv(args), label, env=self.wallet_env(payer.home), timeout=180)
        d = parse_dry_run(c.stdout + "\n" + c.stderr)
        d["rc"] = c.rc
        return d

    def send(self, call: Call, payer: Payer = None, label="send", allow_revert=True, gas_limit=None,
             receipt=True) -> dict:
        """Sends a raw call. Returns tx, block, receipt (success, fee) and the wallet's rc."""
        payer = payer or self.payer
        args = (["--allow-revert"] if allow_revert else []) + (["--gas-limit", str(gas_limit)] if gas_limit is not None else [])
        args += call.args() + ["--payer", f"Public/{payer.account_id}"]
        c = self.run(self.wallet_argv(args), label, env=self.wallet_env(payer.home), timeout=300)
        return self._send_result(c, receipt)

    def send_argv(self, call: Call, payer: Payer, allow_revert=True, gas_limit=None):
        """(argv, env) of a send, for cases that start several at once (CON-003, LIVE-004)."""
        args = (["--allow-revert"] if allow_revert else []) + (["--gas-limit", str(gas_limit)] if gas_limit is not None else [])
        args += call.args() + ["--payer", f"Public/{payer.account_id}"]
        return self.wallet_argv(args), self.wallet_env(payer.home)

    def run_parallel(self, jobs, timeout=300):
        """Starts every (argv, env, label) at the same moment and waits for all; returns their Cmds (logged)."""
        started = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        t0 = time.time()
        procs = [subprocess.Popen([str(a) for a in argv], env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                  stderr=subprocess.PIPE, text=True, cwd=ALPHA) for argv, env, _ in jobs]
        out = []
        try:
            for p, (argv, env, label) in zip(procs, jobs):
                so, se = p.communicate(timeout=max(1, timeout - (time.time() - t0)))
                c = Cmd(label, list(argv), p.returncode, round(time.time() - t0, 2), so, se, None)
                self.ev.command(self, c, started, False)
                out.append(c)
        finally:
            for p in procs:
                if p.poll() is None:
                    p.kill()
        return out

    def send_parallel(self, sends, timeout=300):
        """sends: [(Call, Payer, label)], started together with --allow-revert. Returns send results."""
        jobs = []
        for call, payer, label in sends:
            argv, env = self.send_argv(call, payer)
            jobs.append((argv, env, label))
        return [self._send_result(c) for c in self.run_parallel(jobs, timeout)]

    def _send_result(self, c: Cmd, receipt=True) -> dict:
        text = c.stdout + "\n" + c.stderr
        m = re.search(r"Transaction hash is ([0-9a-f]{64})", text)
        res = {"rc": c.rc, "tx": m.group(1) if m else None, "block": None, "receipt": None,
               "simulated_revert": None}
        m2 = re.search(r"reverts when simulated and would still pay its fee, so it was not sent: (.*)", text)
        if m2:
            res["simulated_revert"] = m2.group(1).strip()
        if res["tx"] and receipt:
            r = self.receipt(res["tx"], wait=max(30, 10 * self.block_seconds))
            res["receipt"] = r
            t = self.tx(res["tx"])
            res["block"] = t["block"] if t else None
            res["tx_bytes"] = t["tx_bytes"] if t else None
        return res

    def publish_call(self, statement_bytes: bytes, approvals, *, app_id=None, agreement_id=None, xmr_network=1,
                     txid=None, output_index=None, message: bytes = None) -> Call:
        """A raw Publish (3.4). Keys default to the decoded statement's; pass them for statements that do not decode."""
        if agreement_id is None or txid is None:
            st = ref.ref.decode_statement(statement_bytes)
            app_id = app_id or st.app_id
            agreement_id = agreement_id or st.agreement_id
            txid = txid or st.txid
            output_index = st.output_index if output_index is None else output_index
            xmr_network = st.xmr_network
        app_id = app_id or self.app_id
        msg = message if message is not None else cm.msg_publish(statement_bytes, approvals)
        return Call(self.P, msg, cm.seed_arg(cm.vp_seed(app_id, agreement_id)),
                    [cm.seed_arg(cm.out_seed(xmr_network, txid, output_index)), cm.seed_arg(cm.app_seed(app_id)), cm.CLOCK_ARG])

    def consume_call(self, statement_bytes: bytes, action_ref: bytes = None, *, app_id=None, agreement_id=None,
                     message: bytes = None, attest_program=None) -> Call:
        """A raw Consume (3.4); action_ref defaults to 2.3's hash for the agreement; the message names
        `attest_program` (default this deployment's P, ABI v2)."""
        if agreement_id is None:
            st = ref.ref.decode_statement(statement_bytes)
            app_id = app_id or st.app_id
            agreement_id = st.agreement_id
        app_id = app_id or self.app_id
        action_ref = action_ref if action_ref is not None else cm.action_reference(agreement_id)
        msg = message if message is not None else cm.msg_consume(statement_bytes, action_ref, attest_program or self.P)
        return Call(self.C, msg, cm.seed_arg(cm.used_seed(app_id, agreement_id)),
                    [cm.seed_arg(cm.cfg_seed(app_id)), cm.seed_arg(cm.agr_seed(app_id, agreement_id)),
                     cm.foreign_pda_arg(self.P, cm.vp_seed(app_id, agreement_id)),
                     cm.seed_arg(cm.act_seed(app_id, agreement_id)), cm.CLOCK_ARG])

    def admin_call(self, program: str, message: bytes, to_seed: bytes, *, extra=(), signer=None) -> Call:
        """A raw admin instruction (3.4): root pda:<to_seed>, `extra` actors, then `<signer>@<program>:sign`.
        ABI v2 (A1): the admin is the program's own header account, so signer defaults to `program`
        (its key is in the admin's wallet home, which pays); give another id for NotAdmin cases."""
        signer = signer or program
        return Call(program, message, cm.seed_arg(to_seed), list(extra) + [f"{signer}@{program}:sign"])

    # ------------------------------------------------------------ agreements and packages

    def agreement(self, label: str, *, amount=ref.DEFAULT_AMOUNT, not_after=ref.DEFAULT_NOT_AFTER, app_id=None,
                  set_id=None, create=True, beneficiary=None) -> Agreement:
        """A fresh agreement: coordinator record written with the reference; `create-agreement` run unless create=False."""
        u = self.unique(label)
        aid = ref.h(f"agreement/{u}")
        sid = set_id or self.set_id
        app_id = app_id or self.app_id
        path = ref.agreement_record(self.coord_dir, aid, sid, u, app_id=app_id, amount=amount, not_after=not_after)
        a = Agreement(u, aid, app_id, amount, not_after, sid, path)
        if create:
            extra = ["--beneficiary", beneficiary] if beneficiary else []
            a.create = self.admin("create-agreement", "--coordinator-data", self.coord_dir, "--agreement", aid.hex(), *extra,
                                  label=f"admin create-agreement ({label})")
        return a

    def package(self, agr: Agreement, label: str = "pkg", *, signers=(1, 2, 3, 4, 5), path=None,
                approvals=None, statement_bytes=None, **stmt_over) -> Package:
        """A package for `agr`: statement from the reference (fields overridable), signed by observer indices
        `signers` (or the given `approvals`), written to agreements/<id>/attestation.json unless `path`."""
        u = self.unique(label)
        st = ref.statement(agr.id, u, agr.set_id, app_id=agr.app_id, amount=agr.amount, not_after=agr.not_after, **stmt_over)
        sb = statement_bytes if statement_bytes is not None else ref.encode(st)
        sh = ref.statement_hash(sb)
        apps = approvals if approvals is not None else ref.sign(sh, signers, u)
        path = path or os.path.join(self.coord_dir, "agreements", agr.hex, "attestation.json")
        pkg = ref.package(path, st, apps, statement_bytes=sb)
        return Package(agr, u, st, sb, sh, apps, path, pkg)

    def publish(self, pk: Package, label="relayer publish") -> Cmd:
        return self.relayer("publish", "--package", pk.path, label=label)

    def consume(self, pk: Package, label="relayer consume") -> Cmd:
        return self.relayer("consume", "--package", pk.path, label=label)

    # ------------------------------------------------------------ the sequencer

    def stop(self) -> Cmd:
        c = self.run(["python3", "-I", os.path.join(ALPHA, "lez/standalone/lez_standalone.py"), "stop", "--home", self.seq_home],
                     "lez_standalone stop", timeout=60)
        self.sequencer_started = False
        return c

    def listeners(self) -> str:
        p = subprocess.run(["lsof", "-nP", f"-iTCP:{self.port}-{self.port + 1}", "-sTCP:LISTEN"], capture_output=True, text=True)
        return p.stdout
