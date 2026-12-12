"""Checks the alpha's Monero key derivation (crates/xmr-monero, keys.rs)
against the official monero-wallet-rpc v0.18.5.5, offline.

For each network, the official wallet creates fresh wallets; we read back
their spend and view secrets and address, derive the view secret and address
from the spend secret with our code, and require both to match. Then, in the
other direction, the official wallet must accept our derived
(address, spend, view) through generate_from_keys and report the same address.
Throwaway test wallets only; nothing leaves this machine."""
import os
import secrets
import shutil
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from walletrpc import ALPHA, MONERO  # noqa: E402
import walletrpc  # noqa: E402

N = int(sys.argv[1]) if len(sys.argv) > 1 else 10


class OfflineWallet(walletrpc.WalletRpc):
    """monero-wallet-rpc with --offline (no daemon needed for key work)."""

    def __init__(self, wallet_dir, pw_file, log, port, network):
        self.port = port
        self.login = ("alpha", open(pw_file).read().strip())
        self.nc = 0
        args = [os.path.join(MONERO, "monero-wallet-rpc"), "--offline"]
        if network == "stagenet":
            args.append("--stagenet")
        args += ["--wallet-dir", wallet_dir, "--rpc-bind-ip", "127.0.0.1", "--rpc-bind-port", str(port),
                 "--rpc-login", f"{self.login[0]}:{self.login[1]}", "--non-interactive",
                 "--log-level", "0", "--log-file", log]
        self.proc = subprocess.Popen(args, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        import time
        deadline = time.time() + 60
        while True:
            try:
                self.call("get_version")
                return
            except Exception:
                if time.time() > deadline or self.proc.poll() is not None:
                    raise RuntimeError("wallet-rpc did not start")
                time.sleep(0.5)


def derive(lines):
    out = subprocess.run(
        ["cargo", "run", "-q", "--offline", "-p", "xmr-monero", "--example", "derive"],
        input="\n".join(lines) + "\n", capture_output=True, text=True, cwd=ALPHA,
        env={**os.environ, "CARGO_HOME": os.path.join(ALPHA, ".cargo-home")}, check=True)
    return [l.split() for l in out.stdout.strip().splitlines()]


def main():
    work = os.path.join(os.environ.get("TMPDIR", "/tmp"), "xmr-key-check")
    shutil.rmtree(work, ignore_errors=True)
    os.makedirs(work, mode=0o700)
    pw_file = os.path.join(work, "rpc.pw")
    with open(pw_file, "w") as f:
        f.write(secrets.token_hex(16))
    failures = 0
    # "mainnet" covers regtest too: regtest wallets use mainnet address rules.
    for network, port in (("stagenet", 18391), ("mainnet", 18392)):
        w = OfflineWallet(work, pw_file, os.path.join(work, f"{network}.log"), port, network)
        try:
            official = []
            for i in range(N):
                name = f"{network}-{i}"
                w.call("create_wallet", {"filename": name, "password": "", "language": "English"})
                spend = w.call("query_key", {"key_type": "spend_key"})["key"]
                view = w.call("query_key", {"key_type": "view_key"})["key"]
                addr = w.call("get_address")["address"]
                official.append((spend, view, addr))
                w.call("close_wallet")
            ours = derive([f"{network} {s}" for s, _, _ in official])
            for (spend, view, addr), (our_view, our_addr) in zip(official, ours):
                if (our_view, our_addr) != (view, addr):
                    failures += 1
                    print(f"MISMATCH {network}: official {view} {addr} ours {our_view} {our_addr}")
            # Other direction: the official wallet accepts our derived keys.
            fresh = [secrets.token_bytes(32) for _ in range(N)]
            # Reduce to canonical scalars by letting our derivation use them as given;
            # only canonical ones are valid spend keys, so retry until canonical.
            lines, picked = [], []
            for b in fresh:
                b = bytearray(b)
                b[31] &= 0x0f  # below 2^252, hence below l: canonical
                if not any(b):
                    b[0] = 1
                picked.append(bytes(b).hex())
            for spend, (our_view, our_addr) in zip(picked, derive([f"{network} {s}" for s in picked])):
                name = f"{network}-ours-{spend[:8]}"
                r = w.call("generate_from_keys", {"filename": name, "address": our_addr, "spendkey": spend,
                                                  "viewkey": our_view, "password": "", "restore_height": 0})
                if r.get("address") != our_addr:
                    failures += 1
                    print(f"MISMATCH {network}: generate_from_keys returned {r.get('address')} for {our_addr}")
                w.call("close_wallet")
            print(f"{network}: {N} official wallets and {N} derived wallets checked")
        finally:
            w.stop()
    shutil.rmtree(work, ignore_errors=True)
    print("RESULT:", "PASS" if failures == 0 else f"FAIL ({failures})")
    sys.exit(1 if failures else 0)


if __name__ == "__main__":
    main()
