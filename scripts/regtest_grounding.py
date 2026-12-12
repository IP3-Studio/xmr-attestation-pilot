"""Records what the official Monero v0.18.5.5 tools actually return for the
cases an observer must judge, on a fresh private regtest chain:
an exact single payment, a split payment (two outputs in one transaction)
and a coinbase reward paid to the agreement address, seen through a
view-only wallet restored from the address and view key alone.

Writes alpha/spec/grounding/regtest-v0.18.5.5.json with public data only
(no spend or view secret keys)."""
import json
import os
import secrets
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from regtest import RegtestNode  # noqa: E402
from walletrpc import ALPHA, WalletRpc  # noqa: E402

RUN = os.path.join(ALPHA, "run")
SECRETS = os.path.join(RUN, "secrets")
WALLETS = os.path.join(RUN, "regtest", "wallets")
OUT = os.path.join(ALPHA, "spec", "grounding", "regtest-v0.18.5.5.json")


def secret_file(name):
    path = os.path.join(SECRETS, name)
    if not os.path.exists(path):
        os.makedirs(SECRETS, mode=0o700, exist_ok=True)
        fd = os.open(path, os.O_WRONLY | os.O_CREAT, 0o600)
        with os.fdopen(fd, "w") as f:
            f.write(secrets.token_hex(24) + "\n")
    return path


def main():
    rec = {}
    node = RegtestNode("grounding", rpc_port=18181, p2p_port=18180)
    wallets = []
    try:
        d = node.rpc
        info = d.json_rpc("get_info")
        rec["get_info_fresh"] = {k: info.get(k) for k in (
            "nettype", "height", "target_height", "synchronized", "busy_syncing", "offline",
            "mainnet", "testnet", "stagenet", "version", "difficulty", "status", "restricted")}
        rec["genesis_hash"] = d.json_rpc("get_block_header_by_height", {"height": 0})["block_header"]["hash"]
        rec["hard_fork_info"] = d.json_rpc("hard_fork_info")

        os.makedirs(WALLETS, mode=0o700, exist_ok=True)
        pw = secrets.token_hex(16)
        rpcpw = secret_file("regtest-rpc.password")
        logs = os.path.join(RUN, "regtest")

        payer = WalletRpc(WALLETS, rpcpw, os.path.join(logs, "payer-wallet-rpc.log"), node.address, 18288,
                          network="regtest", trusted=True)
        wallets.append(payer)
        payer.call("create_wallet", {"filename": "payer", "password": pw, "language": "English"})
        payer_addr = payer.call("get_address")["address"]
        node.mine(100, payer_addr)
        payer.call("refresh")
        rec["payer_balance_after_100_blocks"] = payer.call("get_balance")

        # The agreement wallet: in the alpha the coordinator derives these
        # keys; here wallet-rpc creates them so the grounding is independent.
        payer.call("create_wallet", {"filename": "agreement", "password": pw, "language": "English"})
        agr_addr = payer.call("get_address")["address"]
        agr_view = payer.call("query_key", {"key_type": "view_key"})["key"]
        restore_height = node.height()
        payer.call("close_wallet")
        payer.call("open_wallet", {"filename": "payer", "password": pw})
        rec["agreement_address"] = agr_addr
        rec["restore_height"] = restore_height

        exact = 1234567890123
        tx_a = payer.call("transfer", {"destinations": [{"amount": exact, "address": agr_addr}],
                                       "priority": 0, "get_tx_key": True})
        tx_b = payer.call("transfer", {"destinations": [{"amount": 300000000000, "address": agr_addr},
                                                        {"amount": 400000000000, "address": agr_addr}],
                                       "priority": 0})
        rec["transfer_reply_fields"] = sorted(tx_a.keys())
        txid_a, txid_b = tx_a["tx_hash"], tx_b["tx_hash"]

        # Seen in the pool before any block.
        pool = d.other("get_transactions", {"txs_hashes": [txid_a], "decode_as_json": True})
        rec["daemon_get_transactions_in_pool"] = {k: v for k, v in pool["txs"][0].items() if k not in ("as_hex", "pruned_as_hex", "prunable_as_hex", "as_json")}

        node.mine(1, payer_addr)
        deposit_height = node.height() - 1
        coinbase_block = node.mine(1, agr_addr)
        node.mine(9, payer_addr)
        rec["generateblocks_reply"] = coinbase_block

        observer = WalletRpc(WALLETS, rpcpw, os.path.join(logs, "observer-wallet-rpc.log"), node.address, 18289,
                             network="regtest", trusted=True)
        wallets.append(observer)
        observer.call("generate_from_keys", {"filename": "observer-view", "address": agr_addr, "viewkey": agr_view,
                                             "restore_height": restore_height, "password": pw})
        observer.call("refresh")
        rec["view_only_get_transfers"] = observer.call("get_transfers", {"in": True, "pool": True})
        rec["view_only_get_transfer_by_txid_exact"] = observer.call("get_transfer_by_txid", {"txid": txid_a})
        rec["view_only_get_transfer_by_txid_split"] = observer.call("get_transfer_by_txid", {"txid": txid_b})
        rec["view_only_incoming_transfers"] = observer.call("incoming_transfers", {"transfer_type": "all"})
        rec["view_only_get_balance"] = observer.call("get_balance")
        rec["view_only_get_height"] = observer.call("get_height")

        txs = d.other("get_transactions", {"txs_hashes": [txid_a, txid_b], "decode_as_json": True})
        rec["daemon_get_transactions"] = []
        for t in txs["txs"]:
            entry = {k: v for k, v in t.items() if k not in ("as_hex", "pruned_as_hex", "prunable_as_hex")}
            entry["as_json"] = json.loads(t["as_json"]) if t.get("as_json") else None
            if entry["as_json"]:
                entry["as_json"].pop("rctsig_prunable", None)
            rec["daemon_get_transactions"].append(entry)

        hdr = d.json_rpc("get_block_header_by_height", {"height": deposit_height})["block_header"]
        rec["deposit_block_header"] = hdr
        blk = d.json_rpc("get_block", {"hash": hdr["hash"]})
        rec["deposit_block_tx_hashes"] = blk.get("tx_hashes")
        rec["deposit_block_miner_tx_hash"] = blk.get("miner_tx_hash")
        cb_hdr = d.json_rpc("get_block_header_by_height", {"height": deposit_height + 1})["block_header"]
        cb_blk = d.json_rpc("get_block", {"hash": cb_hdr["hash"]})
        cb = d.other("get_transactions", {"txs_hashes": [cb_blk["miner_tx_hash"]], "decode_as_json": True})
        cb_json = json.loads(cb["txs"][0]["as_json"])
        rec["coinbase_to_agreement"] = {"miner_tx_hash": cb_blk["miner_tx_hash"], "unlock_time": cb_json.get("unlock_time"),
                                        "vin": cb_json.get("vin"), "vout": cb_json.get("vout")}
        rec["get_last_block_header"] = d.json_rpc("get_last_block_header")["block_header"]
        rec["get_info_after"] = {k: d.json_rpc("get_info").get(k) for k in ("height", "target_height", "synchronized", "busy_syncing", "nettype")}
        rec["txids"] = {"exact": txid_a, "split": txid_b}
        rec["deposit_height"] = deposit_height
    finally:
        for w in wallets:
            w.stop()
        node.stop()

    os.makedirs(os.path.dirname(OUT), exist_ok=True)
    with open(OUT, "w") as f:
        json.dump(rec, f, indent=2, sort_keys=True)
    print(f"wrote {OUT}")


if __name__ == "__main__":
    main()
