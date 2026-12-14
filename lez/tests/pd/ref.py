"""Test inputs from the independent Python reference (alpha/reference/python), never from the
Rust code under test: the 3-of-5 set of the unit tests' fixed keys, statements, approvals,
coordinator agreement records and attestation packages.

Test values only. The runs are on an app-stagenet deployment (programs ABI v2), whose register-set
refuses every compiled-in test key (the vectors, [i; 32] and LEZ's published keys; A03). So
observer i's secret is derived from a per-run salt (`use_run_keys`): known to this runner, in no
list, and kept only in this process (the set file holds public keys only). `fixed_secret(i)` = [i; 32] is kept
for the case that checks the refusal. The recipient address is the vectors' synthetic stagenet address.
"""
import dataclasses
import hashlib
import json
import os
import sys
import time

ALPHA = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", ".."))
REF_DIR = os.path.join(ALPHA, "reference", "python")
VECTORS = os.path.join(ALPHA, "vectors", "v1-alpha.json")
if REF_DIR not in sys.path:
    sys.path.insert(0, REF_DIR)
import xmr_attest_ref as ref  # noqa: E402

from .common import APP_ID  # noqa: E402

THRESHOLD = 3
N = 5
SET_EPOCH = 1
NOTICE = "Alpha: every observer and the coordinator run on one operator's machine. Not a trustless bridge."
DEFAULT_AMOUNT = 1_000_000_000_000
DEFAULT_NOT_AFTER = 100_000_000


def h(label: str) -> bytes:
    """A deterministic 32-byte test value."""
    return hashlib.sha256(("xmr-lez-it/" + label).encode()).digest()


_RUN_SALT = None


def use_run_keys(salt: bytes) -> None:
    """Observer secrets for this run: SHA256("xmr-lez-it/observer-key" || salt || i)."""
    global _RUN_SALT
    _RUN_SALT = bytes(salt)


def fixed_secret(i: int) -> bytes:
    """The unit tests' fixed key [i; 32]: a compiled-in test key, refused by an app deployment."""
    return bytes([i]) * 32


def secret(i: int) -> bytes:
    if _RUN_SALT is None:
        raise RuntimeError("use_run_keys was not called: no observer keys for this run")
    return hashlib.sha256(b"xmr-lez-it/observer-key\0" + _RUN_SALT + bytes([i])).digest()


def observers(n: int = N, first: int = 1):
    """[(observer_id, x-only pubkey)] for observer-first .. observer-(first+n-1)."""
    return [(f"observer-{i}", ref.bip340_pubkey(secret(i))) for i in range(first, first + n)]


def registry_bytes(threshold: int = THRESHOLD, obs=None, epoch: int = SET_EPOCH) -> bytes:
    return ref.encode_registry(threshold, obs if obs is not None else observers(), epoch)


def set_id(reg: bytes = None) -> bytes:
    return ref.observer_set_id(reg if reg is not None else registry_bytes())


def observers_file(path: str, threshold: int = THRESHOLD, obs=None, epoch: int = SET_EPOCH) -> dict:
    """The bare set object `xmr-lez-admin register-set --observers` reads."""
    obs = obs if obs is not None else observers()
    reg = registry_bytes(threshold, obs, epoch)
    doc = {
        "threshold": threshold,
        "set_epoch": str(epoch),
        "observers": [{"observer_id": oid, "public_key": pk.hex()} for oid, pk in sorted(obs)],
        "observer_set_id": ref.observer_set_id(reg).hex(),
    }
    write_private(path, json.dumps(doc, indent=2) + "\n")
    return {"path": path, "observer_set_id": doc["observer_set_id"], "registry_hex": reg.hex()}


def write_private(path: str, text: str) -> None:
    os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
    fd = os.open(path + ".tmp", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(text)
    os.replace(path + ".tmp", path)


def synthetic_address() -> str:
    v = json.load(open(VECTORS))
    (e,) = [e for e in v["address_valid"] if e["name"] == "addr-valid-synthetic-stagenet"]
    return e["address"]


def statement(agreement_id: bytes, label: str, set_id_b: bytes, *, app_id: str = APP_ID,
              amount: int = DEFAULT_AMOUNT, not_after: int = DEFAULT_NOT_AFTER, txid: bytes = None,
              output_index: int = 1, confirmations: int = 10, **over) -> "ref.Statement":
    """A Stage A statement for an agreement; `over` replaces any other Statement field."""
    st = ref.Statement(
        version=1, agreement_id=agreement_id, app_id=app_id, xmr_network=ref.NETWORK_STAGENET,
        xmr_chain_id=ref.STAGENET_GENESIS_HASH,
        recipient_commitment=ref.recipient_commitment_for_address(agreement_id, synthetic_address(), ref.NETWORK_STAGENET),
        amount_atomic=amount, txid=txid if txid is not None else h(f"txid/{label}"), output_index=output_index,
        deposit_height=2_300_000, deposit_block_hash=h(f"deposit-block/{label}"),
        confirmations_required=confirmations, unlock_time_required=0, observer_set_id=set_id_b,
        not_after_lez_height=not_after)
    return dataclasses.replace(st, **over) if over else st


def encode(st) -> bytes:
    return ref.encode_statement(st)


def statement_hash(sb: bytes) -> bytes:
    return ref.statement_hash(sb)


def sign(sh: bytes, signers, label: str):
    """[(observer_id, sig)] for observer indices `signers` (signature by observer i's key, id observer-i)."""
    return [(f"observer-{i}", ref.sign(secret(i), sh, h(f"aux/{label}/{i}"))) for i in signers]


def check_approvals(sh: bytes, approvals, reg: bytes = None):
    """(count, None) or (None, error name), by the reference."""
    return ref.approvals_result(ref.decode_registry(reg if reg is not None else registry_bytes()), sh, approvals)


def statement_json(st) -> dict:
    return {
        "agreement_id": st.agreement_id.hex(), "amount_atomic": str(st.amount_atomic), "app_id": st.app_id,
        "confirmations_required": str(st.confirmations_required), "deposit_block_hash": st.deposit_block_hash.hex(),
        "deposit_height": str(st.deposit_height), "not_after_lez_height": str(st.not_after_lez_height),
        "observer_set_id": st.observer_set_id.hex(), "output_index": str(st.output_index),
        "protocol_version": ref.PROTOCOL_VERSION, "recipient_commitment": st.recipient_commitment.hex(),
        "txid": st.txid.hex(), "unlock_time_required": str(st.unlock_time_required),
        "xmr_chain_id": st.xmr_chain_id.hex(), "xmr_network": "stagenet",
    }


def agreement_record(coord_dir: str, agreement_id: bytes, set_id_b: bytes, label: str, *,
                     app_id: str = APP_ID, amount: int = DEFAULT_AMOUNT, not_after: int = DEFAULT_NOT_AFTER) -> str:
    """Writes <coord_dir>/agreements/<id>/agreement.json in the coordinator's shape
    (bootstrap {}, candidate null, and "address_withheld": true, which the coordinator writes when
    `create` ran with lez_agreement_required; create-agreement refuses a record without it,
    review-tools H1), as create-agreement reads it. Returns the path."""
    address = synthetic_address()
    fields = {
        "agreement_id": agreement_id.hex(), "amount_atomic": str(amount), "app_id": app_id,
        "confirmations_required": "10", "not_after_lez_height": str(not_after),
        "observer_set_id": set_id_b.hex(), "protocol_version": ref.PROTOCOL_VERSION,
        "recipient_commitment": ref.recipient_commitment_for_address(agreement_id, address, ref.NETWORK_STAGENET).hex(),
        "unlock_time_required": "0", "xmr_chain_id": ref.STAGENET_GENESIS_HASH.hex(), "xmr_network": "stagenet",
    }
    rec = {"agreement": fields, "bootstrap": {}, "candidate": None, "address_withheld": True, "created_at": int(time.time()),
           "recipient_address": address, "restore_height": "1", "wallet_file": "it-" + "".join(c if c.isalnum() else "-" for c in label)}
    path = os.path.join(coord_dir, "agreements", agreement_id.hex(), "agreement.json")
    write_private(path, json.dumps(rec, indent=2) + "\n")
    return path


def package(path: str, st, approvals, *, threshold: int = THRESHOLD, statement_bytes: bytes = None) -> dict:
    """Writes a coordinator package (OBSERVER 6 step 7) at `path`. `statement_bytes` overrides the
    encoded statement (for tampered packages). Returns the package dict."""
    sb = statement_bytes if statement_bytes is not None else ref.encode_statement(st)
    sh = ref.statement_hash(sb)
    set_hex = st.observer_set_id.hex()
    signed = {oid for oid, _ in approvals}
    pkg = {
        "approvals": [{"observer_id": oid, "observer_set_id": set_hex, "signature": sig.hex(), "statement_hash": sh.hex()}
                      for oid, sig in approvals],
        "created_at": int(time.time()),
        "format": "xmr-attestation-package/v1-alpha",
        "notice": NOTICE,
        "observer_replies": {f"observer-{i}": ("signed" if f"observer-{i}" in signed else "unreachable") for i in range(1, N + 1)},
        "observer_set_id": set_hex,
        "statement": statement_json(st),
        "statement_bytes": sb.hex(),
        "statement_hash": sh.hex(),
        "threshold": threshold,
        "verified_approvals": len(approvals),
    }
    write_private(path, json.dumps(pkg, indent=2, sort_keys=True) + "\n")
    return pkg
