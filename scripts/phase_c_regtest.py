"""Phase C scenario tests on a private Monero regtest network.

Runs the real pieces together: seven official monerod v0.18.5.5 processes
(a hub "A" that mines, a rival miner "B" for the reorg, and one daemon per
observer), five xmr-observer processes each with its own monero-wallet-rpc,
the xmr-coordinator CLI, and a payer wallet. Every daemon binds to 127.0.0.1
and peers only with the others (--add-exclusive-node); nothing touches a
public network.

Some checks act as a misbehaving coordinator and call the observer API
directly; statements for those are encoded with the independent Python
reference (reference/python/xmr_attest_ref.py). Like the coordinator, the
harness reaches each observer API over TLS 1.3 pinned to the certificate
`xmr-observer api-fingerprint` reports (api_request below).

Usage: python3 -I scripts/phase_c_regtest.py [--keep]
Writes run/phase-c/report.json (public regtest data only) and prints one
PASS/FAIL line per check. --keep leaves run/phase-c in place afterwards.
"""
import concurrent.futures
import hashlib
import http.client
import json
import os
import shutil
import signal
import socket
import ssl
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from walletrpc import ALPHA, MONERO, WalletRpc  # noqa: E402
from regtest import DaemonRpc  # noqa: E402

sys.path.insert(0, os.path.join(ALPHA, "reference", "python"))
import xmr_attest_ref as ref  # noqa: E402

RUN = os.path.join(ALPHA, "run", "phase-c")
OBSERVER = os.path.join(ALPHA, "target", "debug", "xmr-observer")
COORD = os.path.join(ALPHA, "target", "debug", "xmr-coordinator")
MONEROD = os.path.join(MONERO, "monerod")
WALLET_RPC = os.path.join(MONERO, "monero-wallet-rpc")
APP_ID = "xmr-attestation-pilot-alpha"
K = 10
XMR = 10**12
N_OBS = 5

PORT_A, PORT_B = 18510, 18512
PORT_OBS_DAEMON = {i: 18520 + 2 * i for i in range(1, N_OBS + 1)}
PORT_TESTNET = 18540
PORT_PAYER, PORT_HELPER, PORT_COORD_WALLET = 18550, 18551, 18552
PORT_OBS_WALLET = {i: 18560 + i for i in range(1, N_OBS + 1)}
PORT_OBS_API = {i: 18570 + i for i in range(1, N_OBS + 1)}

RESULTS = []
PROCS = []


def check(name, ok, detail=""):
    RESULTS.append({"check": name, "pass": bool(ok), "detail": detail})
    print(f"{'PASS' if ok else 'FAIL'}  {name}" + (f"  ({detail})" if detail and not ok else ""), flush=True)
    return ok


def port_free(port):
    s = socket.socket()
    try:
        s.bind(("127.0.0.1", port))
        return True
    except OSError:
        return False
    finally:
        s.close()


# ----- daemons -------------------------------------------------------------------

class Daemon:
    def __init__(self, name, rpc_port, peers):
        self.name, self.rpc_port, self.p2p_port = name, rpc_port, rpc_port + 1
        self.peers = peers
        self.dir = os.path.join(RUN, "daemons", name)
        self.url = f"http://127.0.0.1:{rpc_port}"
        self.rpc = DaemonRpc(self.url)
        self.proc = None

    def start(self, offline=False, testnet=False):
        os.makedirs(self.dir, exist_ok=True)
        args = [MONEROD, "--testnet" if testnet else "--regtest"]
        if not testnet:
            args += ["--fixed-difficulty", "1", "--keep-fakechain"]
        args += [
            "--data-dir", self.dir, "--rpc-bind-ip", "127.0.0.1", "--rpc-bind-port", str(self.rpc_port),
            "--p2p-bind-ip", "127.0.0.1", "--p2p-bind-port", str(self.p2p_port),
            "--no-zmq", "--non-interactive", "--disable-dns-checkpoints", "--check-updates", "disabled",
            "--no-igd", "--allow-local-ip", "--log-level", "0", "--log-file", os.path.join(self.dir, "monerod.log"),
        ]
        if offline or testnet:
            args.append("--offline")
        else:
            for p in self.peers:
                args += ["--add-exclusive-node", f"127.0.0.1:{p + 1}"]
        self.proc = subprocess.Popen(args, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        PROCS.append(self.proc)
        deadline = time.time() + 120
        while True:
            try:
                self.rpc.json_rpc("get_info", timeout=5)
                return self
            except Exception:
                if time.time() > deadline or self.proc.poll() is not None:
                    raise RuntimeError(f"monerod {self.name} did not start (see {self.dir}/monerod.log)")
                time.sleep(0.5)

    def stop(self):
        if self.proc is None:
            return
        try:
            self.rpc.other("stop_daemon", timeout=10)
        except Exception:
            pass
        try:
            self.proc.wait(timeout=60)
        except Exception:
            self.proc.kill()
            self.proc.wait()
        self.proc = None

    def info(self):
        return self.rpc.json_rpc("get_info")

    def height(self):
        return self.info()["height"]

    def top_hash(self):
        return self.rpc.json_rpc("get_last_block_header")["block_header"]["hash"]

    def hash_at(self, h):
        return self.rpc.json_rpc("get_block_header_by_height", {"height": h})["block_header"]["hash"]

    def mine(self, n, address):
        return self.rpc.json_rpc("generateblocks", {"amount_of_blocks": n, "wallet_address": address})

    def pop_blocks(self, n):
        return self.rpc.other("pop_blocks", {"nblocks": n})

    def flush_pool(self):
        return self.rpc.json_rpc("flush_txpool")

    def tx(self, txid):
        r = self.rpc.other("get_transactions", {"txs_hashes": [txid], "decode_as_json": True})
        txs = r.get("txs") or []
        if not txs:
            return None
        t = txs[0]
        t["decoded"] = json.loads(t["as_json"])
        return t


def wait_same_tip(nodes, timeout=120):
    deadline = time.time() + timeout
    while True:
        try:
            tips = {n.top_hash() for n in nodes}
            if len(tips) == 1:
                return
        except Exception:
            pass
        if time.time() > deadline:
            raise RuntimeError("daemons did not converge: " + ", ".join(f"{n.name}={n.height()}" for n in nodes))
        time.sleep(0.5)


# ----- observers, coordinator, wallets ---------------------------------------------

def obs_dir(i):
    return os.path.join(RUN, f"observer-{i}")


class PinMismatch(Exception):
    """The observer API presented another certificate than the pinned one; nothing was sent."""


def api_tls_context():
    """TLS for observer APIs: 1.3 only, with the pin as the whole trust decision. CERT_NONE
    turns off only the CA and host name checks; OpenSSL still checks the handshake signature
    against the presented certificate's key, so a server showing the pinned certificate
    holds its key."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    return ctx


API_TLS = api_tls_context()


def api_request(port, pin, method, path, body=None, headers=None, timeout=900):
    """One request to the observer API at 127.0.0.1:port; returns (HTTP status, body bytes).
    `pin` is the SHA-256 of the API certificate's DER encoding. The handshake completes and
    the certificate is compared with the pin before any request byte is written, so a process
    that took the port while the observer was down receives neither the token nor a view key."""
    conn = http.client.HTTPSConnection("127.0.0.1", port, timeout=timeout, context=API_TLS)
    try:
        conn.connect()
        der = conn.sock.getpeercert(binary_form=True)
        got = hashlib.sha256(der).hexdigest() if der else None
        if got != pin:
            raise PinMismatch(f"127.0.0.1:{port} presented certificate {got}, pinned {pin}")
        conn.request(method, path, body=body, headers=headers or {})
        resp = conn.getresponse()
        return resp.status, resp.read()
    finally:
        conn.close()


def api_fingerprint(data_dir):
    """The observer's API certificate pin (`xmr-observer api-fingerprint`), which creates the
    certificate if the observer has none yet."""
    out = subprocess.run([OBSERVER, "api-fingerprint", "--data", data_dir], capture_output=True, text=True, check=True).stdout
    lines = out.splitlines()
    if len(lines) != 1 or len(lines[0]) != 64 or any(c not in "0123456789abcdef" for c in lines[0]):
        raise RuntimeError(f"api-fingerprint --data {data_dir} printed {out!r}")
    return lines[0]


def write_json(path, value, mode=0o600):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    with os.fdopen(fd, "w") as f:
        json.dump(value, f, indent=2)


class ObserverProc:
    def __init__(self, i):
        self.i = i
        self.id = f"observer-{i}"
        self.dir = obs_dir(i)
        self.proc = None
        self.port = PORT_OBS_API[i]
        self.url = f"https://127.0.0.1:{self.port}"
        self.pin = None  # the API certificate's SHA-256, recorded at setup

    @property
    def token(self):
        with open(os.path.join(self.dir, "secrets", "api.token")) as f:
            return f.read().strip()

    def start(self):
        log = open(os.path.join(self.dir, "observer.log"), "a")
        self.proc = subprocess.Popen([OBSERVER, "serve", "--data", self.dir], stdout=subprocess.PIPE, stderr=log, text=True)
        PROCS.append(self.proc)
        line = self.proc.stdout.readline()
        if not line:
            raise RuntimeError(f"{self.id} did not start; see {self.dir}/observer.log")
        ready = json.loads(line)
        assert ready["event"] == "ready", ready
        return ready

    def shutdown(self):
        if self.proc is None:
            return
        try:
            self.call("POST", "/v1/shutdown", {})
        except Exception:
            pass
        try:
            self.proc.wait(timeout=60)
        except Exception:
            self.proc.kill()
        self.proc = None

    def kill9(self):
        self.proc.send_signal(signal.SIGKILL)
        self.proc.wait()
        self.proc = None

    def call_raw(self, method, path, body_bytes=None, token=None, pin=None):
        headers = {"Content-Type": "application/json"}
        tok = self.token if token is None else token
        if tok is not False:
            headers["Authorization"] = f"Bearer {tok}"
        status, raw = api_request(self.port, self.pin if pin is None else pin, method, path, body_bytes, headers)
        return status, (json.loads(raw) if raw else {})

    def call(self, method, path, body=None, token=None):
        data = None if body is None else json.dumps(body).encode()
        return self.call_raw(method, path, data, token)[1]

    def attest(self, agreement_id, statement_bytes):
        return self.call("POST", f"/v1/agreements/{agreement_id}/attest", {"statement": statement_bytes.hex()})

    def candidate(self, agreement_id, txid, index):
        return self.call("POST", f"/v1/agreements/{agreement_id}/candidate", {"txid": txid, "output_index": str(index)})


def coord(*args):
    r = subprocess.run([COORD, *args, "--data", os.path.join(RUN, "coordinator")] if args[0] != "deployment" else [COORD, *args],
                       capture_output=True, text=True, timeout=1800)
    lines = r.stdout.strip().splitlines()
    out = json.loads(lines[-1]) if lines else {}
    if r.returncode != 0:
        raise RuntimeError(f"coordinator {args[0]} failed: {out} {r.stderr[-500:]}")
    return out


def reason(reply):
    return f"{reply.get('status')} {reply.get('reason', '')}".strip()


class Harness:
    def __init__(self):
        self.A = Daemon("A", PORT_A, [PORT_B] + list(PORT_OBS_DAEMON.values()))
        self.B = Daemon("B", PORT_B, [PORT_A])
        self.D = {i: Daemon(f"obs{i}", PORT_OBS_DAEMON[i], [PORT_A]) for i in PORT_OBS_DAEMON}
        self.obs = {i: ObserverProc(i) for i in range(1, N_OBS + 1)}
        self.payer = None
        self.helper = None
        self.daemon_entry = {}

    # -- chain helpers --
    def all_daemons(self):
        return [self.A] + list(self.D.values()) + ([self.B] if self.B.proc else [])

    def sync(self):
        wait_same_tip(self.all_daemons())

    def mine(self, n, address=None):
        self.A.mine(n, address or self.payer_address)
        self.sync()

    def pay(self, destinations):
        self.payer.call("refresh")
        r = self.payer.call("transfer", {"destinations": [{"amount": a, "address": addr} for addr, a in destinations],
                                          "priority": 0})
        return r["tx_hash"]

    def statement(self, agreement, txid, index, height, block_hash, **over):
        fields = dict(
            version=1,
            agreement_id=bytes.fromhex(agreement["agreement_id"]),
            app_id=agreement["app_id"],
            xmr_network=ref.NETWORK_REGTEST,
            xmr_chain_id=bytes.fromhex(agreement["xmr_chain_id"]),
            recipient_commitment=bytes.fromhex(agreement["recipient_commitment"]),
            amount_atomic=int(agreement["amount_atomic"]),
            txid=bytes.fromhex(txid),
            output_index=index,
            deposit_height=height,
            deposit_block_hash=bytes.fromhex(block_hash),
            confirmations_required=int(agreement["confirmations_required"]),
            unlock_time_required=0,
            observer_set_id=bytes.fromhex(agreement["observer_set_id"]),
            not_after_lez_height=int(agreement["not_after_lez_height"]),
        )
        fields.update(over)
        return ref.encode_statement(ref.Statement(**fields))

    def agreement(self, agreement_id):
        with open(os.path.join(RUN, "coordinator", "agreements", agreement_id, "agreement.json")) as f:
            return json.load(f)

    def coordinator_secrets(self, agreement_id):
        with open(os.path.join(RUN, "coordinator", "secrets", "agreements", f"{agreement_id}.json")) as f:
            return json.load(f)

    def new_agreement(self, amount, bootstrap=True):
        a = coord("create", "--amount", str(amount))
        if bootstrap:
            b = coord("bootstrap", "--agreement", a["agreement_id"])
            check(f"bootstrap accepted by all observers ({a['agreement_id'][:8]})", b["accepted"] == N_OBS, json.dumps(b["results"]))
        return a

    def ask_all(self, agreement_id, statement_bytes):
        return {i: self.obs[i].attest(agreement_id, statement_bytes) for i in self.obs}

    def candidate_all(self, agreement_id, txid, index):
        return {i: self.obs[i].candidate(agreement_id, txid, index) for i in self.obs}

    # -- setup --
    def setup(self):
        busy = [p for p in [PORT_A, PORT_A + 1, PORT_B, PORT_B + 1, PORT_TESTNET, PORT_TESTNET + 1, PORT_PAYER, PORT_HELPER,
                            PORT_COORD_WALLET] + [p for i in PORT_OBS_DAEMON for p in (PORT_OBS_DAEMON[i], PORT_OBS_DAEMON[i] + 1)]
                + list(PORT_OBS_WALLET.values()) + list(PORT_OBS_API.values()) if not port_free(p)]
        if busy:
            raise RuntimeError(f"ports in use: {busy}; is an earlier run still alive?")
        shutil.rmtree(RUN, ignore_errors=True)
        os.makedirs(os.path.join(RUN, "secrets"), mode=0o700)
        self.A.start()
        self.B.start()
        for d in self.D.values():
            d.start()
        pw_file = os.path.join(RUN, "secrets", "rpc.password")
        with open(pw_file, "w") as f:
            f.write(os.urandom(16).hex())
        os.chmod(pw_file, 0o600)
        wallets = os.path.join(RUN, "wallets")
        os.makedirs(wallets, mode=0o700)
        self.payer = WalletRpc(wallets, pw_file, os.path.join(RUN, "payer-wallet-rpc.log"), self.A.url.removeprefix("http://"),
                               PORT_PAYER, network="regtest", trusted=True)
        PROCS.append(self.payer.proc)
        self.payer.call("create_wallet", {"filename": "payer", "password": "", "language": "English"})
        self.payer_address = self.payer.call("get_address")["address"]
        self.helper = WalletRpc(wallets, pw_file, os.path.join(RUN, "helper-wallet-rpc.log"), self.A.url.removeprefix("http://"),
                                PORT_HELPER, network="regtest", trusted=True)
        PROCS.append(self.helper.proc)
        self.A.mine(130, self.payer_address)
        self.sync()

        keys = {}
        for i, o in self.obs.items():
            out = subprocess.run([OBSERVER, "init", "--data", o.dir], capture_output=True, text=True, check=True)
            keys[i] = out.stdout.strip()
            o.pin = api_fingerprint(o.dir)
        dep_args = ["deployment", "--threshold", "3", "--set-epoch", "1"]
        for i in self.obs:
            dep_args += ["--observer", f"observer-{i}={keys[i]}"]
        self.deployment = coord(*dep_args)
        fp = subprocess.run([OBSERVER, "tls-fingerprint", f"127.0.0.1:{PORT_OBS_DAEMON[3]}"],
                            capture_output=True, text=True, check=True).stdout.strip()
        self.daemon_entry[3] = {"url": f"https://127.0.0.1:{PORT_OBS_DAEMON[3]}", "tls_fingerprint": fp}
        for i, o in self.obs.items():
            self.write_observer_config(i)
            o.start()
        cdir = os.path.join(RUN, "coordinator")
        os.makedirs(cdir, mode=0o700)
        write_json(os.path.join(cdir, "coordinator.json"), {
            "network": "regtest",
            "daemon": {"url": self.A.url, "tls_fingerprint": ""},
            "wallet_rpc_binary": WALLET_RPC,
            "wallet_rpc_port": PORT_COORD_WALLET,
            "app_id": APP_ID,
            "confirmations_required": str(K),
            "not_after_lez_height": "1000000",
            "deployment": self.deployment,
            "observers": [{"observer_id": o.id, "api_url": o.url, "tls_fingerprint": o.pin,
                           "token_file": os.path.join(o.dir, "secrets", "api.token")} for o in self.obs.values()],
        })

    def write_observer_config(self, i, **over):
        cfg = {
            "observer_id": f"observer-{i}",
            "network": "regtest",
            "daemon": self.daemon_entry.get(i, {"url": self.D[i].url, "tls_fingerprint": ""}),
            "cross_check_daemon": {"url": self.A.url, "tls_fingerprint": ""},
            "wallet_rpc_binary": WALLET_RPC,
            "wallet_rpc_port": PORT_OBS_WALLET[i],
            "api_port": PORT_OBS_API[i],
            "app_id": APP_ID,
            "min_confirmations": str(K),
            "max_amount_atomic": str(100 * XMR),
            "max_not_after_lez_height": "1000000",
            "max_tip_age_seconds": "0",
            "restore_span_blocks": "21600",
            "recheck_seconds": "5",
            "deployment": self.deployment,
            "notes": "phase C regtest harness",
        }
        cfg.update(over)
        write_json(os.path.join(obs_dir(i), "observer.json"), cfg)

    def teardown(self):
        for o in self.obs.values():
            o.shutdown()
        for w in (self.payer, self.helper):
            if w:
                try:
                    w.stop()
                except Exception:
                    pass
        for d in [self.A, self.B] + list(self.D.values()):
            d.stop()


# ----- scenarios -------------------------------------------------------------------------

def scenario_exact_payment(h):
    print("\n== exact payment, shallow then signed, pool ==", flush=True)
    a = h.new_agreement(1234567890123)
    aid = a["agreement_id"]
    txid = h.pay([(a["recipient_address"], 1234567890123)])
    # In the pool: an observer whose daemon has it says TxInPool; one whose
    # daemon has not seen it yet says TxNotFound. Both retryable.
    agr = h.agreement(aid)["agreement"]
    h.candidate_all(aid, txid, 0)
    st_pool = h.statement(agr, txid, 0, 1, "00" * 32)
    replies = h.ask_all(aid, st_pool)
    check("pool: every observer retryable (TxInPool or TxNotFound)",
          all(r["status"] == "retryable" and r["reason"] in ("TxInPool", "TxNotFound") for r in replies.values()),
          json.dumps({i: reason(r) for i, r in replies.items()}))
    h.mine(1)
    deposit_height = h.A.height() - 1
    c = coord("candidate", "--agreement", aid)
    check("coordinator finds the candidate and every observer stores it",
          all(v == "ok" for v in c["results"].values()), json.dumps(c))
    idx = int(c["candidate"]["output_index"])
    st = h.statement(agr, txid, idx, deposit_height, h.A.hash_at(deposit_height))
    replies = h.ask_all(aid, st)
    check("1 confirmation: every observer says Shallow (retryable)",
          all(reason(r) == "retryable Shallow" for r in replies.values()), json.dumps({i: reason(r) for i, r in replies.items()}))
    out = coord("attest", "--agreement", aid)
    check("coordinator does not ask any observer before K confirmations on its own daemon",
          out["status"] == "pending" and out["replies"] == {} and "not K deep" in out["detail"], json.dumps(out))
    h.mine(K - 2)
    replies = h.ask_all(aid, st)
    check("K-1 confirmations: every observer still says Shallow",
          all(reason(r) == "retryable Shallow" for r in replies.values()), json.dumps({i: reason(r) for i, r in replies.items()}))
    h.mine(1)
    # Several identical requests at once: each observer signs once.
    with concurrent.futures.ThreadPoolExecutor(max_workers=20) as pool:
        futs = [pool.submit(h.obs[i].attest, aid, st) for i in h.obs for _ in range(4)]
        burst = [f.result() for f in futs]
    by_obs = {}
    for (i, r) in zip([i for i in h.obs for _ in range(4)], burst):
        by_obs.setdefault(i, set()).add((r.get("status"), r.get("signature")))
    check("concurrent identical requests: every observer returns one signature",
          all(len(v) == 1 and next(iter(v))[0] == "signed" for v in by_obs.values()), json.dumps({i: sorted(map(str, v)) for i, v in by_obs.items()}))
    lines = {i: sum(1 for l in open(os.path.join(obs_dir(i), "signatures.jsonl")) if aid in l) for i in h.obs}
    check("one signature per observer in its signature log", all(n == 1 for n in lines.values()), json.dumps(lines))
    out = coord("attest", "--agreement", aid)
    check("K confirmations: attested", out["status"] == "attested", json.dumps(out))
    check("five observers signed the same statement hash (observer 3 over pinned TLS)",
          all(v == "signed" for v in out["replies"].values()) and len(out["replies"]) == N_OBS, json.dumps(out["replies"]))
    with open(out["package"]) as f:
        pkg = json.load(f)
    # Independently of the coordinator: the Python reference recomputes the
    # set id from the deployment and checks the approvals (distinct,
    # registered, valid, at least the threshold).
    dep = h.deployment
    reg_bytes = ref.encode_registry(dep["threshold"], [(o["observer_id"], bytes.fromhex(o["public_key"])) for o in dep["observers"]],
                                    int(dep["set_epoch"]))
    ref_count = ref.check_approvals(reg_bytes, bytes.fromhex(pkg["statement_hash"]),
                                    [(a["observer_id"], bytes.fromhex(a["signature"])) for a in pkg["approvals"]])
    check("package: the Python reference recomputes the set id and accepts the approvals",
          ref.observer_set_id(reg_bytes).hex() == pkg["observer_set_id"] == dep["observer_set_id"]
          and ref_count >= dep["threshold"] and ref_count == pkg["verified_approvals"], f"{ref_count} {pkg['verified_approvals']}")
    check("package statement matches the deposit",
          pkg["statement"]["deposit_height"] == str(deposit_height) and pkg["statement"]["txid"] == txid
          and pkg["statement"]["deposit_block_hash"] == h.A.hash_at(deposit_height), json.dumps(pkg["statement"]))
    # Cross-check the package with the independent Python reference.
    st_bytes = bytes.fromhex(pkg["statement_bytes"])
    decoded, digest = ref.decode_and_hash(st_bytes)
    check("Python reference decodes the package and gets the same hash", digest.hex() == pkg["statement_hash"])
    keys = {o["observer_id"]: bytes.fromhex(o["public_key"]) for o in h.deployment["observers"]}
    good = len(pkg["approvals"]) >= 3 and all(
        ref.verify(keys[a["observer_id"]], digest, bytes.fromhex(a["signature"])) for a in pkg["approvals"])
    check("Python reference verifies every approval signature", good)
    h.signed = {"aid": aid, "txid": txid, "idx": idx, "height": deposit_height, "statement": st, "agreement": agr,
                "hash": pkg["statement_hash"], "signatures": {a["observer_id"]: a["signature"] for a in pkg["approvals"]}}


def scenario_equivocation(h):
    print("\n== equivocation guard, restarts and a crash ==", flush=True)
    s = h.signed
    aid, agr = s["aid"], s["agreement"]
    other = h.statement(agr, s["txid"], s["idx"], s["height"], "ab" * 32)
    for i in (1, 2):
        o = h.obs[i]
        check(f"observer-{i}: a different candidate is CandidateLocked",
              reason(o.candidate(aid, s["txid"], 1 - s["idx"])) == "rejected CandidateLocked")
        check(f"observer-{i}: a different statement is Equivocation", reason(o.attest(aid, other)) == "rejected Equivocation")
    h.obs[1].shutdown()
    h.obs[1].start()
    h.obs[2].kill9()
    h.obs[2].start()
    for i, how in ((1, "restart"), (2, "kill -9 and restart")):
        o = h.obs[i]
        check(f"observer-{i} after {how}: different statement still Equivocation", reason(o.attest(aid, other)) == "rejected Equivocation")
        check(f"observer-{i} after {how}: candidate still locked",
              reason(o.candidate(aid, s["txid"], 1 - s["idx"])) == "rejected CandidateLocked")
        r = o.attest(aid, s["statement"])
        check(f"observer-{i} after {how}: same statement returns the stored signature",
              r.get("status") == "signed" and r.get("signature") == s["signatures"].get(o.id, r.get("signature")), reason(r))
    # The same output may not be attested for another agreement.
    b = h.new_agreement(1234567890123)
    agr_b = h.agreement(b["agreement_id"])["agreement"]
    h.candidate_all(b["agreement_id"], s["txid"], s["idx"])
    st_b = h.statement(agr_b, s["txid"], s["idx"], s["height"], h.A.hash_at(s["height"]))
    replies = h.ask_all(b["agreement_id"], st_b)
    check("one output, one statement: a second agreement for the same output is Equivocation",
          all(reason(r) == "rejected Equivocation" for r in replies.values()), json.dumps({i: reason(r) for i, r in replies.items()}))


def deep(h, txid):
    """Mine until txid has K confirmations; return (height, hash)."""
    tx = h.A.tx(txid)
    if tx.get("in_pool"):
        h.mine(1)
        tx = h.A.tx(txid)
    dh = tx["block_height"]
    need = dh + K - h.A.height()
    if need > 0:
        h.mine(need)
    return dh, h.A.hash_at(dh)


def scenario_wrong_payments(h):
    print("\n== wrong amount, split, ambiguous, coinbase, index, someone else's output, mismatched statement ==", flush=True)
    amount = 2 * XMR
    # Wrong amount: pay amount - 1.
    a = h.new_agreement(amount)
    agr = h.agreement(a["agreement_id"])["agreement"]
    txid = h.pay([(a["recipient_address"], amount - 1)])
    dh, bh = deep(h, txid)
    n = len(h.A.tx(txid)["decoded"]["vout"])
    outcomes = {}
    for idx in range(n):
        h.candidate_all(a["agreement_id"], txid, idx)
        outcomes[idx] = h.ask_all(a["agreement_id"], h.statement(agr, txid, idx, dh, bh))
    reasons = {idx: {reason(r) for r in rs.values()} for idx, rs in outcomes.items()}
    check("wrong amount: the agreement's output is WrongAmount at every observer",
          any(rs == {"rejected WrongAmount"} for rs in reasons.values()), json.dumps({k: sorted(v) for k, v in reasons.items()}))
    check("someone else's output (the payer's change) is NotPaidToAgreement",
          any(rs == {"rejected NotPaidToAgreement"} for rs in reasons.values()), json.dumps({k: sorted(v) for k, v in reasons.items()}))
    h.candidate_all(a["agreement_id"], txid, n)
    replies = h.ask_all(a["agreement_id"], h.statement(agr, txid, n, dh, bh))
    check("out of range output index is OutputIndexOutOfRange",
          {reason(r) for r in replies.values()} == {"rejected OutputIndexOutOfRange"})

    # Split: two outputs summing to the amount.
    a = h.new_agreement(amount)
    agr = h.agreement(a["agreement_id"])["agreement"]
    txid = h.pay([(a["recipient_address"], amount // 2), (a["recipient_address"], amount - amount // 2)])
    dh, bh = deep(h, txid)
    n = len(h.A.tx(txid)["decoded"]["vout"])
    seen = set()
    for idx in range(n):
        h.candidate_all(a["agreement_id"], txid, idx)
        seen |= {reason(r) for r in h.ask_all(a["agreement_id"], h.statement(agr, txid, idx, dh, bh)).values()}
    check("split payment: no output is signed (WrongAmount on the agreement's outputs)",
          "rejected WrongAmount" in seen and "signed" not in {s.split()[0] for s in seen}, json.dumps(sorted(seen)))

    # Ambiguous: two outputs each paying the exact amount.
    a = h.new_agreement(amount)
    agr = h.agreement(a["agreement_id"])["agreement"]
    txid = h.pay([(a["recipient_address"], amount), (a["recipient_address"], amount)])
    dh, bh = deep(h, txid)
    n = len(h.A.tx(txid)["decoded"]["vout"])
    seen = set()
    for idx in range(n):
        h.candidate_all(a["agreement_id"], txid, idx)
        seen |= {reason(r) for r in h.ask_all(a["agreement_id"], h.statement(agr, txid, idx, dh, bh)).values()}
    check("two exact outputs: AmbiguousOutputs, nothing signed",
          "rejected AmbiguousOutputs" in seen and not any(s.startswith("signed") for s in seen), json.dumps(sorted(seen)))
    try:
        coord("candidate", "--agreement", a["agreement_id"])
        check("coordinator refuses to pick between two exact outputs", False)
    except RuntimeError as e:
        check("coordinator refuses to pick between two exact outputs", "2 outputs" in str(e), str(e)[:200])

    # Coinbase paid to the agreement address.
    a = h.new_agreement(amount)
    agr = h.agreement(a["agreement_id"])["agreement"]
    h.A.mine(1, a["recipient_address"])
    hdr = h.A.rpc.json_rpc("get_last_block_header")["block_header"]
    h.sync()
    h.mine(K)
    h.candidate_all(a["agreement_id"], hdr["miner_tx_hash"], 0)
    replies = h.ask_all(a["agreement_id"], h.statement(agr, hdr["miner_tx_hash"], 0, hdr["height"], hdr["hash"]))
    check("coinbase to the agreement address is Coinbase",
          all(reason(r) == "rejected Coinbase" for r in replies.values()), json.dumps({i: reason(r) for i, r in replies.items()}))

    # Exact payment, but the coordinator's statement has a wrong field.
    a = h.new_agreement(amount)
    agr = h.agreement(a["agreement_id"])["agreement"]
    txid = h.pay([(a["recipient_address"], amount)])
    dh, bh = deep(h, txid)
    c = coord("candidate", "--agreement", a["agreement_id"])
    idx = int(c["candidate"]["output_index"])
    first = h.candidate_all(a["agreement_id"], txid, 1 - idx)
    back = coord("candidate", "--agreement", a["agreement_id"])
    check("a candidate may change before any signature",
          all(r.get("status") == "ok" for r in first.values()) and all(v == "ok" for v in back["results"].values()), json.dumps(back))
    for field, value, want in (("amount_atomic", amount + 1, "rejected StatementMismatch"),
                               ("confirmations_required", K + 1, "rejected StatementMismatch"),
                               ("deposit_block_hash", bytes(32), "retryable DepositViewMismatch"),
                               ("deposit_height", dh + 1, "retryable DepositViewMismatch")):
        replies = h.ask_all(a["agreement_id"], h.statement(agr, txid, idx, dh, bh, **{field: value}))
        check(f"coordinator statement with wrong {field}: {want}",
              all(reason(r) == want and field in r.get("detail", "") for r in replies.values()),
              json.dumps({i: [reason(r), r.get("detail")] for i, r in replies.items()}))
    out = coord("attest", "--agreement", a["agreement_id"])
    check("after the mismatches, the correct statement is attested", out["status"] == "attested", json.dumps(out))


def scenario_bootstrap(h):
    print("\n== bootstrap checks ==", flush=True)
    a = h.new_agreement(3 * XMR, bootstrap=False)
    aid = a["agreement_id"]
    rec = h.agreement(aid)
    sec = h.coordinator_secrets(aid)
    good = {"agreement": rec["agreement"], "recipient_address": rec["recipient_address"],
            "private_view_key": sec["view_key"], "restore_height": rec["restore_height"]}
    o = h.obs[3]

    def bs(body):
        return reason(o.call("POST", "/v1/agreements", body))

    wrong_vk = dict(good, private_view_key=sec["spend_key"])
    check("view key that does not match the address: ViewKeyMismatch", bs(wrong_vk) == "rejected ViewKeyMismatch")
    bad_c = json.loads(json.dumps(good))
    bad_c["agreement"]["recipient_commitment"] = "00" * 32
    check("commitment mismatch: CommitmentMismatch", bs(bad_c) == "rejected CommitmentMismatch")
    stagenet = json.loads(json.dumps(good))
    stagenet["agreement"]["xmr_network"] = "stagenet"
    check("stagenet agreement on a regtest observer: PolicyNetwork", bs(stagenet) == "rejected PolicyNetwork")
    future = dict(good, restore_height=str(h.D[3].height() + 5))
    check("restore height above the observer's daemon: retryable DaemonBehind", bs(future) == "retryable DaemonBehind")
    status, body = o.call_raw("POST", "/v1/agreements", json.dumps(dict(good, spend_key=sec["spend_key"])).encode())
    check("bootstrap carrying a spend key: HTTP 400 BadJson", status == 400 and body.get("reason") == "BadJson", f"{status} {body}")
    low_k = json.loads(json.dumps(good))
    low_k["agreement"]["confirmations_required"] = "1"
    check("K below the observer's floor: ConfirmationsBelowPolicy", bs(low_k) == "rejected ConfirmationsBelowPolicy")
    status, body = o.call_raw("POST", "/v1/agreements", json.dumps(good).replace('"restore_height"', '"restore_height": "1", "restore_height"', 1).encode())
    check("duplicate JSON key: HTTP 400 BadJson", status == 400 and body.get("reason") == "BadJson", f"{status} {body}")
    status, body = o.call_raw("POST", "/v1/agreements", json.dumps(good).encode(), token="0" * 64)
    check("wrong API token: HTTP 401", status == 401, f"{status}")
    status, body = o.call_raw("POST", "/v1/agreements", json.dumps(good).encode(), token=False)
    check("no API token: HTTP 401", status == 401, f"{status}")
    status, body = o.call_raw("POST", "/v1/agreements", b"{" + b" " * (17 * 1024) + b"}")
    check("oversized body: HTTP 413", status == 413, f"{status}")
    check("good bootstrap accepted", bs(good) == "ok")
    check("identical re-send accepted", bs(good) == "ok")
    check("a different bootstrap for the same agreement: AgreementConflict",
          bs(dict(good, restore_height=str(int(good["restore_height"]) - 1))) == "rejected AgreementConflict")
    # The GET view carries no secrets.
    view = o.call("GET", f"/v1/agreements/{aid}")
    text = json.dumps(view)
    check("public state has no view key, spend key or address",
          sec["view_key"] not in text and sec["spend_key"] not in text and rec["recipient_address"] not in text)

    # Subaddress payment: pay a subaddress of the agreement wallet.
    b = h.new_agreement(3 * XMR)
    rb = h.agreement(b["agreement_id"])
    sb = h.coordinator_secrets(b["agreement_id"])
    h.helper.call("generate_from_keys", {"filename": f"sub-{b['agreement_id'][:8]}", "address": rb["recipient_address"],
                                          "viewkey": sb["view_key"], "password": "", "restore_height": 0})
    sub = h.helper.call("create_address", {"account_index": 0})["address"]
    h.helper.call("close_wallet")
    txid = h.pay([(sub, 3 * XMR)])
    dh, bh = deep(h, txid)
    agr = rb["agreement"]
    n = len(h.A.tx(txid)["decoded"]["vout"])
    seen = set()
    for idx in range(n):
        h.candidate_all(b["agreement_id"], txid, idx)
        seen |= {reason(r) for r in h.ask_all(b["agreement_id"], h.statement(agr, txid, idx, dh, bh)).values()}
    check("payment to a subaddress: NotPaidToAgreement, nothing signed",
          seen == {"rejected NotPaidToAgreement"}, json.dumps(sorted(seen)))

    # Restore height above the deposit.
    c = h.new_agreement(3 * XMR, bootstrap=False)
    rc = h.agreement(c["agreement_id"])
    sc = h.coordinator_secrets(c["agreement_id"])
    txid = h.pay([(rc["recipient_address"], 3 * XMR)])
    dh, bh = deep(h, txid)
    late = {"agreement": rc["agreement"], "recipient_address": rc["recipient_address"],
            "private_view_key": sc["view_key"], "restore_height": str(dh + 1)}
    o4 = h.obs[4]
    check("bootstrap with a restore height above the deposit is accepted", reason(o4.call("POST", "/v1/agreements", late)) == "ok")
    n = len(h.A.tx(txid)["decoded"]["vout"])
    seen = set()
    for idx in range(n):
        o4.candidate(c["agreement_id"], txid, idx)
        seen.add(reason(o4.attest(c["agreement_id"], h.statement(rc["agreement"], txid, idx, dh, bh))))
    check("deposit below the restore height: RestoreHeightAboveDeposit", seen == {"rejected RestoreHeightAboveDeposit"}, json.dumps(sorted(seen)))


def scenario_daemon_problems(h):
    print("\n== daemon down, wrong network, stale tip ==", flush=True)
    o5 = h.obs[5]
    h.D[5].stop()
    r = o5.call("GET", "/v1/health")
    check("daemon down: health retryable DaemonUnreachable", reason(r) == "retryable DaemonUnreachable", reason(r))
    s = h.signed
    r = o5.attest(s["aid"], s["statement"])
    check("daemon down: an already-signed statement still returns its stored signature", r.get("status") == "signed", reason(r))
    h.D[5].start()
    h.sync()
    r = o5.call("GET", "/v1/health")
    check("daemon back: health ok", r.get("status") == "ok", reason(r))

    # Wrong network: observer 5 pointed at an offline testnet daemon.
    tn = Daemon("testnet", PORT_TESTNET, [])
    tn.start(testnet=True)
    o5.shutdown()
    h.write_observer_config(5, daemon={"url": tn.url, "tls_fingerprint": ""})
    o5.start()
    r = o5.call("GET", "/v1/health")
    check("testnet daemon behind a regtest observer: rejected WrongNetwork", reason(r) == "rejected WrongNetwork", reason(r))
    o5.shutdown()
    tn.stop()
    # Stale tip: regtest allows the check to be turned on.
    h.write_observer_config(5, max_tip_age_seconds="3")
    o5.start()
    time.sleep(5)
    r = o5.call("GET", "/v1/health")
    check("tip older than the limit: retryable StaleTip", reason(r) == "retryable StaleTip", reason(r))
    o5.shutdown()
    h.write_observer_config(5)
    o5.start()
    check("observer 5 healthy again", o5.call("GET", "/v1/health").get("status") == "ok")


def scenario_reorg(h):
    print("\n== reorg: the deposit block is orphaned ==", flush=True)
    a = h.new_agreement(4 * XMR)
    aid = a["agreement_id"]
    agr = h.agreement(aid)["agreement"]
    h.sync()
    fork_height = h.A.height()
    h.B.stop()
    txid = h.pay([(a["recipient_address"], 4 * XMR)])
    h.mine(1)
    dh = h.A.tx(txid)["block_height"]
    old_hash = h.A.hash_at(dh)
    h.mine(3)
    c = coord("candidate", "--agreement", aid)
    idx = int(c["candidate"]["output_index"])
    st_old = h.statement(agr, txid, idx, dh, old_hash)
    replies = h.ask_all(aid, st_old)
    check("before the reorg: Shallow everywhere", all(reason(r) == "retryable Shallow" for r in replies.values()),
          json.dumps({i: reason(r) for i, r in replies.items()}))
    # B extends the chain from the fork point, offline, past A's side.
    h.B.start(offline=True)
    blocks_a_side = h.A.height() - fork_height
    h.B.mine(blocks_a_side + 4, h.payer_address)
    h.B.stop()
    h.B.start()
    wait_same_tip([h.A, h.B] + list(h.D.values()), timeout=180)
    check("the network reorganized onto B's chain", h.A.hash_at(dh) != old_hash)
    replies = h.ask_all(aid, st_old)
    check("after the reorg: the orphaned block's transaction is back in every observer's pool (retryable TxInPool)",
          all(reason(r) == "retryable TxInPool" for r in replies.values()), json.dumps({i: reason(r) for i, r in replies.items()}))
    h.mine(K + 1)
    tx = h.A.tx(txid)
    check("the payment was mined again on the new chain", tx is not None and not tx.get("in_pool"), json.dumps(tx and {k: tx.get(k) for k in ("in_pool", "block_height")}))
    replies = h.ask_all(aid, st_old)
    check("the old statement is refused once the payment is in another block",
          all(r["status"] in ("rejected", "retryable") for r in replies.values()) and not any(r["status"] == "signed" for r in replies.values()),
          json.dumps({i: reason(r) for i, r in replies.items()}))
    out = coord("attest", "--agreement", aid)
    with open(out.get("package", "/dev/null")) as f:
        text = f.read()
    pkg = json.loads(text) if text else {}
    check("the new deposit block is attested", out["status"] == "attested"
          and pkg["statement"]["deposit_block_hash"] != old_hash, json.dumps(out))


def scenario_tls_pin(h):
    print("\n== pinned TLS ==", flush=True)
    # The observer API: a client pinned to another certificate (observer 2's)
    # completes the handshake with observer 1, sees observer 1's certificate,
    # and stops before writing the request, so it gets no reply.
    o1 = h.obs[1]
    try:
        status, _ = o1.call_raw("GET", "/v1/health", pin=h.obs[2].pin)
        got = f"a reply: HTTP {status}"
    except PinMismatch as e:
        got = f"no reply: {e}"
    except Exception as e:  # recorded by the check below
        got = f"{type(e).__name__}: {e}"
    check("observer API: a client pinned to another fingerprint gets no reply",
          got.startswith(f"no reply: 127.0.0.1:{o1.port} presented certificate {o1.pin},"), got)
    o3 = h.obs[3]
    r = o3.call("GET", "/v1/health")
    check("observer 3 reads its daemon over TLS pinned to the daemon's certificate", r.get("status") == "ok", reason(r))
    good = h.daemon_entry[3]
    o3.shutdown()
    h.daemon_entry[3] = dict(good, tls_fingerprint="00" * 32)
    h.write_observer_config(3)
    o3.start()
    r = o3.call("GET", "/v1/health")
    check("a wrong certificate pin: retryable DaemonUnreachable", reason(r) == "retryable DaemonUnreachable", reason(r))
    o3.shutdown()
    h.daemon_entry[3] = good
    h.write_observer_config(3)
    o3.start()
    check("observer 3 healthy again with the right pin", o3.call("GET", "/v1/health").get("status") == "ok")


def scenario_close(h):
    print("\n== closing an agreement ==", flush=True)
    s = h.signed
    aid = s["aid"]
    o = h.obs[4]
    secrets_path = os.path.join(obs_dir(4), "secrets", "agreements", f"{aid}.json")
    wallets = os.path.join(obs_dir(4), "wallets")
    before = [f for f in os.listdir(wallets) if f.startswith(aid)]
    r = o.call("POST", f"/v1/agreements/{aid}/close", {})
    check("close: the agreement is closed", r.get("phase") == "closed", reason(r))
    after = [f for f in os.listdir(wallets) if f.startswith(aid)]
    check("close: the view key file and the wallet files are deleted",
          before and not after and not os.path.exists(secrets_path), f"before={before} after={after}")
    r = o.attest(aid, s["statement"])
    check("close: the stored signature is still returned", r.get("status") == "signed", reason(r))
    check("close: the candidate cannot change", reason(o.candidate(aid, s["txid"], 1 - s["idx"])) == "rejected AgreementClosed")


def scenario_different_tips(h):
    print("\n== observers on different tips ==", flush=True)
    a = h.new_agreement(5 * XMR)
    aid = a["agreement_id"]
    h.pay([(a["recipient_address"], 5 * XMR)])
    h.mine(1)
    coord("candidate", "--agreement", aid)
    for i in (4, 5):
        h.D[i].stop()
    h.A.mine(K, h.payer_address)
    wait_same_tip([h.A, h.B] + [h.D[i] for i in (1, 2, 3)])
    out = coord("attest", "--agreement", aid)
    check("with two observers' daemons down, the other three reach the threshold",
          out["status"] == "attested" and out["verified_approvals"] == 3, json.dumps(out))
    check("the two observers without a daemon answered retryable",
          all(out["replies"][f"observer-{i}"] == "retryable DaemonUnreachable" for i in (4, 5)), json.dumps(out["replies"]))
    for i in (4, 5):
        h.D[i].start()
    h.sync()
    h.mine(3)
    with open(out["package"]) as f:
        pkg = json.load(f)
    later = {i: h.obs[i].attest(aid, bytes.fromhex(pkg["statement_bytes"])) for i in (4, 5)}
    check("three blocks later, the other two sign the same statement hash",
          all(r.get("status") == "signed" and r.get("statement_hash") == pkg["statement_hash"] for r in later.values()),
          json.dumps({i: reason(r) for i, r in later.items()}))


def scenario_reorg_after_signing(h):
    print("\n== reorg deeper than K after signing ==", flush=True)
    a = h.new_agreement(6 * XMR)
    aid = a["agreement_id"]
    txid = h.pay([(a["recipient_address"], 6 * XMR)])
    h.mine(1)
    dh = h.A.tx(txid)["block_height"]
    h.mine(K)
    coord("candidate", "--agreement", aid)
    out = coord("attest", "--agreement", aid)
    check("signed before the deep reorg", out["status"] == "attested", json.dumps(out))
    signed_hash = h.A.hash_at(dh)
    views = {i: h.obs[i].call("GET", f"/v1/agreements/{aid}") for i in h.obs}
    check("before the reorg every observer reports signed", all(v.get("phase") == "signed" for v in views.values()))
    # B rewrites history from just below the deposit, offline, and wins.
    h.B.stop()
    h.B.start(offline=True)
    top = h.B.height()
    h.B.pop_blocks(top - dh)
    h.B.flush_pool()
    h.B.mine(top - dh + 4, h.payer_address)
    h.B.stop()
    h.B.start()
    wait_same_tip([h.A, h.B] + list(h.D.values()), timeout=240)
    check("the signed deposit block was replaced (a reorg deeper than K)", h.A.hash_at(dh) != signed_hash)
    views = {i: h.obs[i].call("GET", f"/v1/agreements/{aid}") for i in h.obs}
    check("every observer reports SUSPECT_REORG", all(v.get("phase") == "suspect_reorg" for v in views.values()),
          json.dumps({i: [v.get("phase"), (v.get("suspect_reorg") or {}).get("detail")] for i, v in views.items()}))
    health = {i: h.obs[i].call("GET", "/v1/health") for i in h.obs}
    check("health lists the suspect agreement on every observer", all(aid in r.get("suspect_reorg", []) for r in health.values()),
          json.dumps({i: r.get("suspect_reorg") for i, r in health.items()}))


def main():
    keep = "--keep" in sys.argv
    for b in (OBSERVER, COORD):
        if not os.path.exists(b):
            raise SystemExit(f"{b} is missing; run cargo build first")
    h = Harness()
    started = time.time()
    try:
        h.setup()
        print(f"setup done in {time.time() - started:.0f} s: 7 daemons, 5 observers", flush=True)
        scenario_exact_payment(h)
        scenario_equivocation(h)
        scenario_wrong_payments(h)
        scenario_bootstrap(h)
        scenario_daemon_problems(h)
        scenario_tls_pin(h)
        scenario_close(h)
        scenario_different_tips(h)
        scenario_reorg(h)
        scenario_reorg_after_signing(h)
    except Exception as e:
        import traceback
        traceback.print_exc()
        check("harness completed without an exception", False, f"{type(e).__name__}: {e}")
    finally:
        h.teardown()
        for p in PROCS:
            if p.poll() is None:
                p.kill()
    failed = [r for r in RESULTS if not r["pass"]]
    report = {"run_seconds": round(time.time() - started), "checks": len(RESULTS), "failed": len(failed), "results": RESULTS}
    os.makedirs(RUN, exist_ok=True)
    with open(os.path.join(RUN, "report.json"), "w") as f:
        json.dump(report, f, indent=2)
    print(f"\n{len(RESULTS) - len(failed)}/{len(RESULTS)} checks passed in {report['run_seconds']} s")
    if not keep and not failed:
        for sub in ("daemons", "wallets"):
            shutil.rmtree(os.path.join(RUN, sub), ignore_errors=True)
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
