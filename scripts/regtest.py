"""Private Monero regtest chain for development and scenario tests.

Starts the official monerod v0.18.5.5 with --regtest --fixed-difficulty 1,
bound to 127.0.0.1, and exposes its JSON-RPC and "other" endpoints. Blocks
come from generateblocks. Nothing here touches a public network.
"""
import json
import os
import shutil
import subprocess
import time
import urllib.request

from walletrpc import ALPHA, MONERO


class DaemonRpc:
    """Unauthenticated daemon RPC (JSON-RPC and the plain endpoints)."""

    def __init__(self, url):
        self.url = url.rstrip("/")

    def _post(self, path, payload, timeout=120):
        req = urllib.request.Request(f"{self.url}/{path}", data=json.dumps(payload).encode(),
                                     headers={"Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return json.loads(r.read())

    def json_rpc(self, method, params=None, timeout=120):
        reply = self._post("json_rpc", {"jsonrpc": "2.0", "id": "0", "method": method, "params": params or {}}, timeout)
        if "error" in reply:
            raise RuntimeError(f"{method}: {reply['error']}")
        return reply["result"]

    def other(self, path, payload=None, timeout=120):
        return self._post(path, payload or {}, timeout)


class RegtestNode:
    def __init__(self, name, rpc_port, p2p_port, fresh=True, peers=(), offline=True):
        self.dir = os.path.join(ALPHA, "run", "regtest", name)
        if fresh and os.path.isdir(self.dir):
            shutil.rmtree(self.dir)
        os.makedirs(self.dir, exist_ok=True)
        args = [
            os.path.join(MONERO, "monerod"), "--regtest", "--fixed-difficulty", "1", "--keep-fakechain",
            "--data-dir", self.dir, "--rpc-bind-ip", "127.0.0.1", "--rpc-bind-port", str(rpc_port),
            "--p2p-bind-ip", "127.0.0.1", "--p2p-bind-port", str(p2p_port),
            "--no-zmq", "--non-interactive", "--disable-dns-checkpoints", "--check-updates", "disabled",
            "--no-igd", "--log-level", "0", "--log-file", os.path.join(self.dir, "monerod.log"),
        ]
        if offline:
            args.append("--offline")
        for p in peers:
            args += ["--add-exclusive-node", p]
        self.proc = subprocess.Popen(args, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.rpc = DaemonRpc(f"http://127.0.0.1:{rpc_port}")
        self.address = f"127.0.0.1:{rpc_port}"
        deadline = time.time() + 90
        while True:
            try:
                self.rpc.json_rpc("get_info", timeout=5)
                return
            except Exception:
                if time.time() > deadline or self.proc.poll() is not None:
                    self.stop()
                    raise RuntimeError(f"monerod {name} did not start (see {self.dir}/monerod.log)")
                time.sleep(1)

    def mine(self, blocks, to_address):
        return self.rpc.json_rpc("generateblocks", {"amount_of_blocks": blocks, "wallet_address": to_address})

    def height(self):
        return self.rpc.json_rpc("get_info")["height"]

    def stop(self):
        try:
            self.rpc.other("stop_daemon", timeout=10)
        except Exception:
            pass
        try:
            self.proc.wait(timeout=60)
        except Exception:
            self.proc.kill()
