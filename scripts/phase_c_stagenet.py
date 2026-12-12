"""Phase C on public stagenet: five observers on public nodes over pinned TLS,
each cross-checked against a node of another operator, and the coordinator.

  python3 -I scripts/phase_c_stagenet.py setup      pin node certificates, create observers and configs
  python3 -I scripts/phase_c_stagenet.py dry-run    no coins needed: a real stagenet transaction that
                                                    does not pay the agreement must be refused by all five
  python3 -I scripts/phase_c_stagenet.py run --amount ATOMIC
                                                    the funder pays a fresh agreement, observers attest at K

Everything lives in run/stagenet/ (secrets 0600). Ports 18661-18680. The observers run only while a
command runs. The coordinator and this script reach each observer API over TLS pinned to the
observer's API certificate; setup also upgrades a setup made before that (it pins the certificates
in coordinator.json and deletes nothing). Honest limits, printed with every run: all five observers
and the coordinator run on this Mac as one user; the nodes' operators are trusted for chain facts;
with three TLS-capable operators online, two cooperating operators control the main and cross-check
nodes of three observers.
"""
import json
import os
import shutil
import subprocess
import sys
import time
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from walletrpc import ALPHA, MONERO, WalletRpc  # noqa: E402
# The pinned observer API client, shared with the regtest harness.
from phase_c_regtest import api_request  # noqa: E402

RUN = os.path.join(ALPHA, "run", "stagenet")
OBSERVER = os.path.join(ALPHA, "target", "debug", "xmr-observer")
COORD = os.path.join(ALPHA, "target", "debug", "xmr-coordinator")
WALLET_RPC = os.path.join(MONERO, "monero-wallet-rpc")
APP_ID = "xmr-attestation-pilot-alpha"
K = 10

# Public stagenet nodes that answer TLS on their RPC port (checked 9 Dec 2026), by operator.
NODES = {
    "monerodevs-1": ("monerodevs", "node.monerodevs.org", 38089),
    "monerodevs-2": ("monerodevs", "node2.monerodevs.org", 38089),
    "monerodevs-3": ("monerodevs", "node3.monerodevs.org", 38089),
    "boldsuck": ("boldsuck", "xmr-lux.boldsuck.org", 38081),
    "kernal": ("kernal", "stagenet.xmr.kernal.eu", 38089),
}
# observer -> (main node, cross-check node); every pair spans two operators.
ASSIGN = {
    1: ("monerodevs-1", "boldsuck"),
    2: ("monerodevs-2", "kernal"),
    3: ("monerodevs-3", "boldsuck"),
    4: ("boldsuck", "monerodevs-1"),
    5: ("kernal", "monerodevs-2"),
}
COORD_NODE = "kernal"
LIMITS = ("Alpha limits: all observers and the coordinator run on this Mac as one user; each observer "
          "trusts its nodes' operators for chain facts; two cooperating operators (monerodevs and "
          "boldsuck) control both nodes of three observers. This run shows the mechanics, not "
          "independent observation.")


def obs_dir(i):
    return os.path.join(RUN, f"observer-{i}")


def write_json(path, value):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump(value, f, indent=2)


def coord(*args):
    full = [COORD, *args] if args[0] == "deployment" else [COORD, *args, "--data", os.path.join(RUN, "coordinator")]
    r = subprocess.run(full, capture_output=True, text=True, timeout=7200)
    lines = r.stdout.strip().splitlines()
    out = json.loads(lines[-1]) if lines else {}
    if r.returncode != 0:
        raise RuntimeError(f"coordinator {args[0]}: {out} {r.stderr[-400:]}")
    return out


def endpoint(pins, name):
    _, host, port = NODES[name]
    return {"url": f"https://{host}:{port}", "tls_fingerprint": pins[name]}


def api_fingerprint(data_dir):
    """The observer's API certificate pin (`xmr-observer api-fingerprint`), which creates the
    certificate if the observer has none yet."""
    out = subprocess.run([OBSERVER, "api-fingerprint", "--data", data_dir], capture_output=True, text=True, check=True).stdout
    lines = out.splitlines()
    if len(lines) != 1 or len(lines[0]) != 64 or any(c not in "0123456789abcdef" for c in lines[0]):
        raise SystemExit(f"api-fingerprint --data {data_dir} printed {out!r}")
    return lines[0]


def upgrade_api_pins():
    """A setup made before the observer API moved to pinned TLS has http:// API URLs and no
    tls_fingerprint in coordinator.json. Pin each observer's API certificate there and switch
    its URL to https; nothing else in the file changes and nothing is deleted."""
    path = os.path.join(RUN, "coordinator", "coordinator.json")
    with open(path) as f:
        cfg = json.load(f)
    if all("tls_fingerprint" in o for o in cfg["observers"]):
        return
    entries = []
    for o in cfg["observers"]:
        oid, url = o["observer_id"], o["api_url"]
        number, port = oid.removeprefix("observer-"), url.rpartition(":")[2]
        if not (number.isdigit() and port.isdigit() and url in (f"http://127.0.0.1:{port}", f"https://127.0.0.1:{port}")):
            raise SystemExit(f"{path}: cannot upgrade the entry of {oid} ({url})")
        pin = o.get("tls_fingerprint") or api_fingerprint(obs_dir(int(number)))
        entries.append({"observer_id": oid, "api_url": f"https://127.0.0.1:{int(port)}", "tls_fingerprint": pin,
                        "token_file": o["token_file"]})
        print(f"pinned the API of {oid} at 127.0.0.1:{port}  sha256 {pin}")
    cfg["observers"] = entries
    write_json(path + ".tmp", cfg)
    os.replace(path + ".tmp", path)
    print("upgraded", path, "to the pinned observer API")


def api_endpoints():
    """{observer number: (API port, certificate pin)}, as coordinator.json lists them."""
    with open(os.path.join(RUN, "coordinator", "coordinator.json")) as f:
        observers = json.load(f)["observers"]
    return {int(o["observer_id"].removeprefix("observer-")): (int(o["api_url"].rpartition(":")[2]), o["tls_fingerprint"])
            for o in observers}


def setup():
    if os.path.exists(os.path.join(RUN, "deployment.json")):
        upgrade_api_pins()
        print("already set up:", RUN)
        return
    os.makedirs(RUN, mode=0o700, exist_ok=True)
    pins = {}
    for name, (_, host, port) in NODES.items():
        r = subprocess.run([OBSERVER, "tls-fingerprint", f"{host}:{port}"], capture_output=True, text=True, timeout=60)
        if r.returncode != 0:
            raise SystemExit(f"{name}: no TLS certificate ({r.stderr.strip()})")
        pins[name] = r.stdout.strip()
        print(f"pinned {name:13} {host}:{port}  sha256 {pins[name]}")
    keys, api_pins = {}, {}
    for i in ASSIGN:
        out = subprocess.run([OBSERVER, "init", "--data", obs_dir(i)], capture_output=True, text=True, check=True)
        keys[i] = out.stdout.strip()
        api_pins[i] = api_fingerprint(obs_dir(i))
    dep = coord("deployment", "--threshold", "3", "--set-epoch", "101", *sum((["--observer", f"observer-{i}={keys[i]}"] for i in ASSIGN), []))
    for i, (main, cross) in ASSIGN.items():
        write_json(os.path.join(obs_dir(i), "observer.json"), {
            "observer_id": f"observer-{i}",
            "network": "stagenet",
            "daemon": endpoint(pins, main),
            "cross_check_daemon": endpoint(pins, cross),
            "wallet_rpc_binary": WALLET_RPC,
            "wallet_rpc_port": 18660 + i,
            "api_port": 18670 + i,
            "app_id": APP_ID,
            "min_confirmations": str(K),
            "max_amount_atomic": str(10 * 10**12),
            "max_not_after_lez_height": "100000000",
            "max_tip_age_seconds": "1800",
            "restore_span_blocks": "21600",
            "recheck_seconds": "600",
            "deployment": dep,
            "notes": f"main {main} ({NODES[main][0]}), cross-check {cross} ({NODES[cross][0]})",
        })
    cdir = os.path.join(RUN, "coordinator")
    os.makedirs(cdir, mode=0o700, exist_ok=True)
    write_json(os.path.join(cdir, "coordinator.json"), {
        "network": "stagenet",
        "daemon": endpoint(pins, COORD_NODE),
        "wallet_rpc_binary": WALLET_RPC,
        "wallet_rpc_port": 18680,
        "app_id": APP_ID,
        "confirmations_required": str(K),
        "not_after_lez_height": "100000000",
        "deployment": dep,
        "observers": [{"observer_id": f"observer-{i}", "api_url": f"https://127.0.0.1:{18670 + i}",
                       "tls_fingerprint": api_pins[i],
                       "token_file": os.path.join(obs_dir(i), "secrets", "api.token")} for i in ASSIGN],
    })
    write_json(os.path.join(RUN, "deployment.json"), {"deployment": dep, "pins": pins, "assignment": ASSIGN})
    print("set up", RUN)


class Observers:
    def __enter__(self):
        self.api = api_endpoints()
        self.procs = {}
        for i in ASSIGN:
            log = open(os.path.join(obs_dir(i), "observer.log"), "a")
            p = subprocess.Popen([OBSERVER, "serve", "--data", obs_dir(i)], stdout=subprocess.PIPE, stderr=log, text=True)
            line = p.stdout.readline()
            if not line:
                self.__exit__()
                raise SystemExit(f"observer-{i} did not start; see {obs_dir(i)}/observer.log")
            self.procs[i] = p
        return self

    def call(self, i, method, path, body=None):
        port, pin = self.api[i]
        token = open(os.path.join(obs_dir(i), "secrets", "api.token")).read().strip()
        _, raw = api_request(port, pin, method, path, None if body is None else json.dumps(body).encode(),
                             {"Authorization": f"Bearer {token}", "Content-Type": "application/json"})
        return json.loads(raw or b"{}")

    def __exit__(self, *exc):
        for i, p in getattr(self, "procs", {}).items():
            try:
                self.call(i, "POST", "/v1/shutdown", {})
            except Exception:
                pass
            try:
                p.wait(timeout=60)
            except Exception:
                p.kill()


def health(obs):
    ok = True
    for i in ASSIGN:
        r = obs.call(i, "GET", "/v1/health")
        main, cross = ASSIGN[i]
        line = f"{r.get('status')} {r.get('reason', '')}".strip()
        cross_height = (r.get("cross_check_daemon") or {}).get("height")
        print(f"observer-{i}: {line:28} main {main} at {r.get('daemon', {}).get('height')}, cross-check {cross} at {cross_height}")
        ok &= r.get("status") == "ok" and cross_height is not None
    return ok


def recent_tx(node):
    """A transaction from a block about 12 deep on a public node (public data)."""
    _, host, port = NODES[node]
    def rpc(method, params=None):
        req = urllib.request.Request(f"https://{host}:{port}/json_rpc", method="POST",
                                     data=json.dumps({"jsonrpc": "2.0", "id": "0", "method": method, "params": params or {}}).encode(),
                                     headers={"Content-Type": "application/json"})
        import ssl
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE  # only to pick a public txid; the observers pin
        with urllib.request.urlopen(req, timeout=60, context=ctx) as r:
            return json.loads(r.read())["result"]
    tip = rpc("get_info")["height"]
    for back in range(12, 19):
        blk = rpc("get_block", {"height": tip - back})
        if blk.get("tx_hashes"):
            return blk["tx_hashes"][0], tip - back
    raise SystemExit("no recent transaction found")


def dry_run():
    setup()
    print(LIMITS)
    with Observers() as obs:
        if not health(obs):
            raise SystemExit("not every observer is healthy; see the reasons above")
        a = coord("create", "--amount", "1000000000000")
        aid = a["agreement_id"]
        b = coord("bootstrap", "--agreement", aid)
        print("bootstrap:", b["results"])
        txid, height = recent_tx(COORD_NODE)
        print(f"probe transaction {txid} at height {height} (not paid to the agreement)")
        c = coord("candidate", "--agreement", aid, "--txid", txid, "--output-index", "0")
        print("candidate:", c["results"])
        # Every observer must reach a final answer: an observer whose node or
        # wallet could not answer this round is retryable, and the
        # coordinator stops early once three have refused, so ask again
        # (a new coordinator run asks all five) until each has refused.
        final = {}
        good = False
        for attempt in range(1, 21):
            out = coord("attest", "--agreement", aid, "--wait", "0")
            replies = out.get("replies", {})
            print(f"attest round {attempt}: {json.dumps(replies)}")
            if any(v.startswith("signed") for v in replies.values()):
                print("an observer signed an output not paid to the agreement")
                break
            final.update({k: v for k, v in replies.items() if v.startswith("rejected")})
            if len(final) == 5:
                good = all(v == "rejected NotPaidToAgreement" for v in final.values())
                break
            time.sleep(30)
        print("final answers:", json.dumps(final))
        print("DRY RUN", "PASS: all five observers read the chain and their wallets over pinned TLS and refused an output not paid to the agreement"
              if good else "FAIL")
        for i in ASSIGN:
            obs.call(i, "POST", f"/v1/agreements/{aid}/close", {})
        return good


def funder_balance():
    run = os.path.join(ALPHA, "run")
    w = WalletRpc(os.path.join(run, "wallets"), os.path.join(run, "secrets", "funder-rpc.password"),
                  os.path.join(run, "logs", "funder-wallet-rpc.log"), "node2.monerodevs.org:38089", 38188)
    return w


def run_real(amount):
    setup()
    print(LIMITS)
    w = funder_balance()
    try:
        password = open(os.path.join(ALPHA, "run", "secrets", "funder.password")).read().strip()
        w.call("open_wallet", {"filename": "funder", "password": password})
        w.call("refresh")
        unlocked = w.call("get_balance", {"account_index": 0})["unlocked_balance"]
        if unlocked < amount + 10**10:
            raise SystemExit(f"funder unlocked balance {unlocked / 1e12:.6f} sXMR is not enough; ask a stagenet faucet first")
        with Observers() as obs:
            if not health(obs):
                raise SystemExit("not every observer is healthy")
            a = coord("create", "--amount", str(amount))
            aid = a["agreement_id"]
            print("bootstrap:", coord("bootstrap", "--agreement", aid)["results"])
            tx = w.call("transfer", {"destinations": [{"amount": amount, "address": a["recipient_address"]}], "priority": 0})
            print("paid:", tx["tx_hash"])
            deadline = time.time() + 3600
            while True:
                try:
                    c = coord("candidate", "--agreement", aid)
                    break
                except RuntimeError as e:
                    if time.time() > deadline:
                        raise
                    print("waiting for the payment to be mined:", str(e)[:120])
                    time.sleep(60)
            print("candidate:", c["candidate"])
            out = coord("attest", "--agreement", aid, "--wait", "3600")
            print("attest:", json.dumps(out, indent=1))
            return out.get("status") == "attested"
    finally:
        try:
            w.call("store")
        except Exception:
            pass
        w.stop()


def main():
    if len(sys.argv) < 2:
        raise SystemExit(__doc__)
    cmd = sys.argv[1]
    if cmd == "setup":
        setup()
    elif cmd == "dry-run":
        sys.exit(0 if dry_run() else 1)
    elif cmd == "run":
        amount = int(sys.argv[sys.argv.index("--amount") + 1])
        sys.exit(0 if run_real(amount) else 1)
    else:
        raise SystemExit(__doc__)


if __name__ == "__main__":
    main()
