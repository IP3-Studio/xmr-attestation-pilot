"""Opens the alpha's stagenet funder wallet, syncs it and prints its public
address, sync height and balance (atomic units and XMR). No secrets printed."""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from walletrpc import ALPHA, WalletRpc  # noqa: E402

RUN = os.path.join(ALPHA, "run")
node = os.environ.get("FUNDER_NODE", "node2.monerodevs.org:38089")
w = WalletRpc(os.path.join(RUN, "wallets"), os.path.join(RUN, "secrets", "funder-rpc.password"),
              os.path.join(RUN, "logs", "funder-wallet-rpc.log"), node, 38188)
try:
    password = open(os.path.join(RUN, "secrets", "funder.password")).read().strip()
    w.call("open_wallet", {"filename": "funder", "password": password})
    address = w.call("get_address", {"account_index": 0})["address"]
    before = w.call("get_height")["height"]
    w.call("refresh")
    after = w.call("get_height")["height"]
    bal = w.call("get_balance", {"account_index": 0})
    print(f"address:  {address}")
    print(f"height:   {before} -> {after}")
    print(f"balance:  {bal['balance']} ({bal['balance'] / 1e12:.6f} sXMR), unlocked {bal['unlocked_balance'] / 1e12:.6f}")
    w.call("store")
    w.call("close_wallet")
finally:
    w.stop()
