"""Creates the alpha's stagenet "funder" wallet: the test payer that sends
stagenet XMR to each agreement's fresh address. Stagenet coins have no value.
The wallet file, its password and the RPC login stay under alpha/run/
(git-ignored, owner-only). Prints only the public address and the height."""
import os
import secrets
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from walletrpc import ALPHA, WalletRpc  # noqa: E402

RUN = os.path.join(ALPHA, "run")
WALLETS, SECRETS, LOGS = (os.path.join(RUN, d) for d in ("wallets", "secrets", "logs"))
for d in (WALLETS, SECRETS):
    os.makedirs(d, mode=0o700, exist_ok=True)
os.makedirs(LOGS, exist_ok=True)

if os.path.exists(os.path.join(WALLETS, "funder")):
    sys.exit("funder wallet already exists; not overwriting")


def write_secret(name):
    path = os.path.join(SECRETS, name)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(secrets.token_hex(24) + "\n")
    return path


password_file = write_secret("funder.password")
rpc_password_file = write_secret("funder-rpc.password")
node = os.environ.get("FUNDER_NODE", "node2.monerodevs.org:38089")
w = WalletRpc(WALLETS, rpc_password_file, os.path.join(LOGS, "funder-wallet-rpc.log"), node, 38188)
try:
    w.call("create_wallet", {"filename": "funder", "password": open(password_file).read().strip(),
                             "language": "English"})
    address = w.call("get_address", {"account_index": 0})["address"]
    height = w.call("get_height")["height"]
    w.call("store")
    w.call("close_wallet")
finally:
    w.stop()

with open(os.path.join(RUN, "funder.address"), "w") as f:
    f.write(address + "\n")
print("network: stagenet")
print(f"address: {address}")
print(f"created at height: {height}")
