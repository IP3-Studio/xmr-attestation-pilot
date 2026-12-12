"""Minimal driver for one monero-wallet-rpc process (stagenet).

Starts the official monero-wallet-rpc bound to 127.0.0.1 with digest auth,
waits until it answers, and exposes call(method, params). Used by the alpha's
dev scripts; the observers get their own hardened client later.
"""
import hashlib
import http.client
import json
import os
import re
import secrets
import subprocess
import time

ALPHA = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MONERO = os.path.join(ALPHA, "tools", "monero-aarch64-apple-darwin11-v0.18.5.5")


class WalletRpcError(Exception):
    pass


class WalletRpc:
    """`network` is "stagenet" or "regtest". A regtest wallet runs with
    mainnet address rules against a fakechain daemon, so it needs
    --allow-mismatched-daemon-version and no network flag."""

    def __init__(self, wallet_dir, rpc_password_file, log_file, daemon, port,
                 network="stagenet", trusted=False):
        self.port = port
        self.login = ("alpha", open(rpc_password_file).read().strip())
        args = [os.path.join(MONERO, "monero-wallet-rpc")]
        if network == "stagenet":
            args.append("--stagenet")
        elif network == "regtest":
            args.append("--allow-mismatched-daemon-version")
        else:
            raise ValueError(f"unknown network {network}")
        args += [
            "--daemon-address", daemon, "--trusted-daemon" if trusted else "--untrusted-daemon",
            "--wallet-dir", wallet_dir,
            "--rpc-bind-ip", "127.0.0.1", "--rpc-bind-port", str(port),
            "--rpc-login", f"{self.login[0]}:{self.login[1]}",
            "--non-interactive", "--log-level", "0", "--log-file", log_file,
        ]
        self.proc = subprocess.Popen(args, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.nc = 0
        deadline = time.time() + 60
        while True:
            try:
                self.call("get_version")
                return
            except Exception:
                if time.time() > deadline or self.proc.poll() is not None:
                    self.stop()
                    raise WalletRpcError("monero-wallet-rpc did not start")
                time.sleep(1)

    # monero-wallet-rpc offers two digest challenges (MD5-sess and MD5) and
    # binds the nonce to the TCP connection, so the authenticated retry must
    # go out on the same connection. urllib does neither, so answer the plain
    # MD5 challenge here (RFC 7616, qop=auth).
    def _post(self, conn, body, auth):
        headers = {"Content-Type": "application/json"}
        if auth:
            headers["Authorization"] = auth
        conn.request("POST", "/json_rpc", body=body, headers=headers)
        resp = conn.getresponse()
        data = resp.read()
        return resp.status, data, resp.headers.get_all("WWW-Authenticate") or []

    def _digest(self, challenges):
        chosen = None
        for c in challenges:
            fields = dict(re.findall(r'(\w+)="?([^",]*)"?', c))
            if fields.get("algorithm", "MD5").upper() == "MD5":
                chosen = fields
                break
        if chosen is None:
            raise WalletRpcError(f"no MD5 digest challenge in {challenges}")
        md5 = lambda s: hashlib.md5(s.encode()).hexdigest()  # noqa: E731
        self.nc += 1
        nc, cnonce, uri = f"{self.nc:08x}", secrets.token_hex(8), "/json_rpc"
        ha1 = md5(f"{self.login[0]}:{chosen['realm']}:{self.login[1]}")
        ha2 = md5(f"POST:{uri}")
        resp = md5(f"{ha1}:{chosen['nonce']}:{nc}:{cnonce}:auth:{ha2}")
        return (f'Digest username="{self.login[0]}", realm="{chosen["realm"]}", nonce="{chosen["nonce"]}", '
                f'uri="{uri}", algorithm=MD5, response="{resp}", qop=auth, nc={nc}, cnonce="{cnonce}"')

    def call(self, method, params=None, timeout=600):
        body = json.dumps({"jsonrpc": "2.0", "id": "0", "method": method, "params": params or {}}).encode()
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=timeout)
        try:
            status, data, challenges = self._post(conn, body, None)
            if status == 401:
                status, data, challenges = self._post(conn, body, self._digest(challenges))
        finally:
            conn.close()
        if status != 200:
            raise WalletRpcError(f"{method}: HTTP {status}")
        reply = json.loads(data)
        if "error" in reply:
            raise WalletRpcError(f"{method}: {reply['error']}")
        return reply["result"]

    def stop(self):
        try:
            self.call("stop_wallet", timeout=30)
        except Exception:
            pass
        try:
            self.proc.wait(timeout=30)
        except Exception:
            self.proc.kill()
