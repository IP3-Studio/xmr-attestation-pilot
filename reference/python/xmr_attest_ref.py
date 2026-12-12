#!/usr/bin/env python3
"""Independent Python reference implementation of protocol addendum v1-alpha,
revision 2 (8 December 2026).

XMR attestation pilot: Monero stagenet payments attested by observers with
BIP-340 signatures and verified by LEZ programs.

Written only from:
  * alpha/spec/ADDENDUM-v1-alpha.md   (revision 2: layouts, check orders, error names)
  * alpha/spec/VECTORS-FORMAT.md      (revision 2: JSON shape used by gen/verify scripts)
  * the BIP-340 specification text    (bitcoin/bips, bip-0340.mediawiki)
  * Monero's published block Base58 and standard-address format.

Python 3 standard library only.  hashlib provides SHA-256.  Keccak-256 with the
original padding byte 0x01, Monero block Base58, secp256k1 arithmetic and
BIP-340 are implemented below.

The protocol API signs and verifies only 32-byte messages (section 2).  The
general BIP-340 functions over messages of any length, which the official
BIP-340 test vectors need, live in bip340_general.py.  Only the test runners
(gen_vectors.py, verify_vectors.py, test_ref.py) import that module.

This is a specification aid.  It is slow and NOT constant time: never let it
touch a real secret key.
"""

from __future__ import annotations

import hashlib
import json
import sys
from dataclasses import dataclass
from typing import Dict, Iterable, List, Optional, Sequence, Tuple, Union

BytesLike = Union[bytes, bytearray, memoryview]

#: The addendum revision this module implements.
ADDENDUM_REVISION = 2

# =============================================================================
# Errors (addendum section 9)
# =============================================================================

#: Every error name defined by the addendum, in the order section 9 lists them.
ERROR_NAMES: Tuple[str, ...] = (
    # Decoding
    "Truncated",
    "TrailingBytes",
    # Statement
    "BadVersion",
    "BadAppIdLength",
    "BadAppIdChars",
    "UnknownNetwork",
    "ZeroAmount",
    "ZeroDepositHeight",
    "BadConfirmations",
    "NonZeroUnlockTime",
    # Policy
    "PolicyNetwork",
    "PolicyChainId",
    # Address
    "BadBase58",
    "BadAddressLength",
    "BadChecksum",
    "WrongAddressPrefix",
    # Registry
    "BadRegistryVersion",
    "BadThreshold",
    "BadObserverCount",
    "BadObserverIdLength",
    "BadObserverIdChars",
    "ObserverIdsNotStrictlyIncreasing",
    "InvalidPublicKey",
    "DuplicatePublicKey",
    # Approvals
    "TooManyApprovals",
    "UnknownObserver",
    "DuplicateObserver",
    "BadSignature",
    "BelowThreshold",
    # JSON
    "BadJson",
    # LEZ (phase D); listed for completeness, never produced here
    "OutputAlreadyAttested",
)

DECODE_ERRORS = frozenset({"Truncated", "TrailingBytes"})
#: Rules of the statement table (section 1.1): what an encoder can report.
STATEMENT_RULE_ERRORS = frozenset(
    {
        "BadVersion",
        "BadAppIdLength",
        "BadAppIdChars",
        "UnknownNetwork",
        "ZeroAmount",
        "ZeroDepositHeight",
        "BadConfirmations",
        "NonZeroUnlockTime",
    }
)
#: What a statement decoder can report (section 1.2).
STATEMENT_ERRORS = DECODE_ERRORS | STATEMENT_RULE_ERRORS
#: What a statement encoder can report (section 1.3).
STATEMENT_ENCODE_ERRORS = STATEMENT_RULE_ERRORS
#: Errors the post-decoding policies can report (section 3).
POLICY_ERRORS = frozenset({"PolicyNetwork", "PolicyChainId"})
#: Errors the recipient-address decoder can report (section 4.1).
ADDRESS_ERRORS = frozenset({"BadBase58", "BadAddressLength", "BadChecksum", "WrongAddressPrefix"})
REGISTRY_RULE_ERRORS = frozenset(
    {
        "BadRegistryVersion",
        "BadThreshold",
        "BadObserverCount",
        "BadObserverIdLength",
        "BadObserverIdChars",
        "ObserverIdsNotStrictlyIncreasing",
        "InvalidPublicKey",
        "DuplicatePublicKey",
    }
)
#: What a registry decoder can report (section 5.1).
REGISTRY_ERRORS = DECODE_ERRORS | REGISTRY_RULE_ERRORS
#: What a registry encoder can report.  The encoder always writes version 1,
#: so BadRegistryVersion comes only from decoding.
REGISTRY_ENCODE_ERRORS = REGISTRY_RULE_ERRORS - {"BadRegistryVersion"}
#: Errors of the approval check (section 5.3), in check order.
APPROVAL_ERRORS = frozenset({"TooManyApprovals", "UnknownObserver", "DuplicateObserver", "BadSignature", "BelowThreshold"})
JSON_ERRORS = frozenset({"BadJson"})


class ProtocolError(Exception):
    """A protocol rejection carrying exactly one addendum error name in ``name``."""

    def __init__(self, name: str, detail: str = "") -> None:
        if name not in ERROR_NAMES:
            raise ValueError(f"not an addendum error name: {name!r}")
        self.name = name
        self.detail = detail
        super().__init__(f"{name}: {detail}" if detail else name)


class SigningError(RuntimeError):
    """A BIP-340 signature failed the signer's own verification (section 2).

    Not a protocol error name: the signer fails instead of returning anything.
    """


# =============================================================================
# Constants
# =============================================================================

STATEMENT_VERSION = 1
REGISTRY_VERSION = 1

STATEMENT_DOMAIN = b"LOGOS/XMR-PAYMENT-ATTESTATION/V1" + b"\x00"
RECIPIENT_DOMAIN = b"LOGOS/XMR-RECIPIENT/V1" + b"\x00"
SET_DOMAIN = b"LOGOS/XMR-OBSERVER-SET/V1" + b"\x00"
assert len(STATEMENT_DOMAIN) == 33
assert len(RECIPIENT_DOMAIN) == 23
assert len(SET_DOMAIN) == 26

# Protocol network codes (section 3).  NOT Monero's internal enum.
NETWORK_MAINNET = 0
NETWORK_STAGENET = 1
NETWORK_TESTNET = 2
NETWORK_REGTEST = 3
NETWORK_NAMES: Dict[int, str] = {0: "mainnet", 1: "stagenet", 2: "testnet", 3: "regtest"}
NETWORK_CODES = frozenset(NETWORK_NAMES)
STANDARD_ADDRESS_PREFIX: Dict[int, int] = {0: 18, 1: 24, 2: 53, 3: 18}

MAINNET_GENESIS_HASH = bytes.fromhex("418015bb9ae982a1975da7d79277c2705727a56894ba0fb246adaabb1f4632e3")
STAGENET_GENESIS_HASH = bytes.fromhex("76ee3cc98646292206cd3e86f74d88b4dcc1d937088645e9b0cbca84b7ce74eb")
#: Section 3 marks this one "confirm against a testnet daemon before use".
#: test_ref.py recomputes all three from Monero's genesis constants.
TESTNET_GENESIS_HASH = bytes.fromhex("48ca7cd3c8de5b6a4d53d2861fbdaedca141553559f9be9520068053cda8430b")
#: Section 3 table: each network's xmr_chain_id.  Regtest uses the mainnet hash.
CHAIN_IDS: Dict[int, bytes] = {
    NETWORK_MAINNET: MAINNET_GENESIS_HASH,
    NETWORK_STAGENET: STAGENET_GENESIS_HASH,
    NETWORK_TESTNET: TESTNET_GENESIS_HASH,
    NETWORK_REGTEST: MAINNET_GENESIS_HASH,
}

#: Section 3 observer rule: Monero get_info.nettype -> protocol network code.
NETTYPE_TO_NETWORK: Dict[str, int] = {"mainnet": 0, "stagenet": 1, "testnet": 2, "fakechain": 3}

APP_ID_MIN_LEN = 1
APP_ID_MAX_LEN = 128
CONFIRMATIONS_MIN = 1
CONFIRMATIONS_MAX = 1000
STATEMENT_FIXED_LEN = 237  # total length is 237 + L
STATEMENT_MIN_LEN = STATEMENT_FIXED_LEN + APP_ID_MIN_LEN  # 238
STATEMENT_MAX_LEN = STATEMENT_FIXED_LEN + APP_ID_MAX_LEN  # 365

MAX_OBSERVERS = 16
OBSERVER_ID_MIN_LEN = 1
OBSERVER_ID_MAX_LEN = 64

POLICY_STAGE_A = "stage_a"
POLICY_DEVELOPMENT = "development"
POLICIES = (POLICY_STAGE_A, POLICY_DEVELOPMENT)

U8_MAX = (1 << 8) - 1
U16_MAX = (1 << 16) - 1
U32_MAX = (1 << 32) - 1
U64_MAX = (1 << 64) - 1


def sha256(data: BytesLike) -> bytes:
    return hashlib.sha256(bytes(data)).digest()


def _show(data: bytes, limit: int = 48) -> str:
    """Short repr for error details (an app_id may be 64 KiB long)."""
    if len(data) <= limit:
        return repr(data)
    return f"{data[:limit]!r}... ({len(data)} bytes)"


# =============================================================================
# Typed values (the layer below the encoders: section 1.3, last sentence)
#
# Values that cannot be represented in their field's type at all never reach
# the encoders' rules.  In Python, an encoder receives plain objects, so it first
# checks that every input is representable and raises TypeError or ValueError
# if not; only then does it apply the protocol rules.  The JSON layer (section
# 7, below) turns the same failures into BadJson.
# =============================================================================


def _require_uint(value: object, bits: int, what: str) -> int:
    """``value`` must be an int (not a bool) that fits u<bits>."""
    if type(value) is not int:
        raise TypeError(f"{what} must be an int, got {type(value).__name__}")
    if value < 0 or value >> bits:
        raise ValueError(f"{what} = {value} does not fit in u{bits}")
    return value


def _require_bytes(value: object, length: int, what: str) -> bytes:
    if not isinstance(value, (bytes, bytearray, memoryview)):
        raise TypeError(f"{what} must be bytes, got {type(value).__name__}")
    out = bytes(value)
    if len(out) != length:
        raise ValueError(f"{what} must be {length} bytes, got {len(out)}")
    return out


def _text_bytes(value: object, what: str) -> bytes:
    """Text fields (app_id, observer_id) may be str or bytes.  A str is encoded
    as UTF-8 (section 0), strictly: a str holding a lone surrogate has no UTF-8
    form and is rejected as unrepresentable (ValueError)."""
    if isinstance(value, str):
        try:
            return value.encode("utf-8")
        except UnicodeEncodeError as err:
            raise ValueError(f"{what} has no UTF-8 encoding: {err}") from None
    if isinstance(value, (bytes, bytearray, memoryview)):
        return bytes(value)
    raise TypeError(f"{what} must be str or bytes, got {type(value).__name__}")


# =============================================================================
# ID strings (section 0)
# =============================================================================


def _is_id_first_byte(c: int) -> bool:
    """0x61-0x7A (a-z) or 0x30-0x39 (0-9)."""
    return 0x61 <= c <= 0x7A or 0x30 <= c <= 0x39


def _is_id_later_byte(c: int) -> bool:
    """A first-byte value, or 0x2E (.), 0x5F (_), 0x2D (-)."""
    return _is_id_first_byte(c) or c == 0x2E or c == 0x5F or c == 0x2D


def is_id_string(data: BytesLike) -> bool:
    """Section 0: a non-empty byte string, tested byte by byte against the
    allowed ranges.  No regular expression, so no end-of-line allowance: a
    trailing 0x0A, a 0x00 or any byte >= 0x80 fails like any other byte.

    Takes bytes only.  Callers encode text as UTF-8 first.
    """
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise TypeError("ID strings are tested as bytes; encode text as UTF-8 first")
    data = bytes(data)
    if len(data) == 0 or not _is_id_first_byte(data[0]):
        return False
    for c in data[1:]:
        if not _is_id_later_byte(c):
            return False
    return True


# =============================================================================
# Single-pass reader (section 1.2 rule 1: Truncated before reading a field)
# =============================================================================


class _Reader:
    """Reads fields front to back.  The only length-based decision it makes is
    "do fewer bytes remain than this field needs", taken just before each field,
    and "does any byte remain", taken after the last field."""

    def __init__(self, data: BytesLike) -> None:
        if not isinstance(data, (bytes, bytearray, memoryview)):
            raise TypeError("input must be bytes")
        self.data = bytes(data)
        self.pos = 0

    def remaining(self) -> int:
        return len(self.data) - self.pos

    def take(self, size: int, what: str) -> bytes:
        if self.remaining() < size:
            raise ProtocolError(
                "Truncated",
                f"{what} needs {size} bytes at offset {self.pos}, {self.remaining()} remain",
            )
        out = self.data[self.pos : self.pos + size]
        self.pos += size
        return out

    def uint(self, size: int, what: str) -> int:
        return int.from_bytes(self.take(size, what), "little")

    def finish(self) -> None:
        if self.remaining():
            raise ProtocolError("TrailingBytes", f"{self.remaining()} bytes after offset {self.pos}")


# =============================================================================
# Canonical statement (section 1)
# =============================================================================

#: Field names in section 1.1 order (also the JSON keys of VECTORS-FORMAT ``fields``).
STATEMENT_FIELDS: Tuple[str, ...] = (
    "version",
    "agreement_id",
    "app_id",
    "xmr_network",
    "xmr_chain_id",
    "recipient_commitment",
    "amount_atomic",
    "txid",
    "output_index",
    "deposit_height",
    "deposit_block_hash",
    "confirmations_required",
    "unlock_time_required",
    "observer_set_id",
    "not_after_lez_height",
)


@dataclass(frozen=True)
class Statement:
    """Typed statement values.  ``app_id`` is str after decoding; encoders also
    accept bytes."""

    version: int
    agreement_id: bytes
    app_id: str
    xmr_network: int
    xmr_chain_id: bytes
    recipient_commitment: bytes
    amount_atomic: int
    txid: bytes
    output_index: int
    deposit_height: int
    deposit_block_hash: bytes
    confirmations_required: int
    unlock_time_required: int
    observer_set_id: bytes
    not_after_lez_height: int

    def is_live_at(self, height: int) -> bool:
        """Section 6: publication and consumption are valid in a LEZ block of
        height ``height`` exactly when height <= not_after_lez_height."""
        return is_live_at(self.not_after_lez_height, height)

    def exclusive_end(self) -> Optional[int]:
        """Section 6: the exclusive end height for an API that needs one, or
        None (no end) when not_after_lez_height is 2**64 - 1."""
        return exclusive_end(self.not_after_lez_height)


def statement_field_offsets(app_id_len: int) -> Dict[str, int]:
    """Section 1.1 offset column, for a statement whose app_id is L bytes."""
    L = app_id_len
    return {
        "version": 0,
        "agreement_id": 2,
        "app_id_length": 34,
        "app_id": 36,
        "xmr_network": 36 + L,
        "xmr_chain_id": 37 + L,
        "recipient_commitment": 69 + L,
        "amount_atomic": 101 + L,
        "txid": 109 + L,
        "output_index": 141 + L,
        "deposit_height": 145 + L,
        "deposit_block_hash": 153 + L,
        "confirmations_required": 185 + L,
        "unlock_time_required": 189 + L,
        "observer_set_id": 197 + L,
        "not_after_lez_height": 229 + L,
        "end": 237 + L,
    }


def decode_statement(data: BytesLike) -> Statement:
    """Decode canonical statement bytes in one pass (section 1.2).

    Raises ProtocolError carrying the first failing rule's name.  No decision
    uses the total input length: the reader stops at the first failure, after
    reading at most 366 bytes' worth of fields.
    """
    r = _Reader(data)

    version = r.uint(2, "version")
    if version != STATEMENT_VERSION:
        raise ProtocolError("BadVersion", f"version {version}")

    agreement_id = r.take(32, "agreement_id")

    app_len = r.uint(2, "app_id length")
    # The length prefix is checked before testing whether L bytes remain.
    if not APP_ID_MIN_LEN <= app_len <= APP_ID_MAX_LEN:
        raise ProtocolError("BadAppIdLength", f"L = {app_len}")
    app_id = r.take(app_len, "app_id")
    if not is_id_string(app_id):
        raise ProtocolError("BadAppIdChars", f"app_id {_show(app_id)}")

    network = r.uint(1, "xmr_network")
    if network not in NETWORK_CODES:
        raise ProtocolError("UnknownNetwork", f"xmr_network {network}")

    chain_id = r.take(32, "xmr_chain_id")
    commitment = r.take(32, "recipient_commitment")

    amount = r.uint(8, "amount_atomic")
    if amount < 1:
        raise ProtocolError("ZeroAmount")

    txid = r.take(32, "txid")
    output_index = r.uint(4, "output_index")

    deposit_height = r.uint(8, "deposit_height")
    if deposit_height < 1:
        raise ProtocolError("ZeroDepositHeight")

    deposit_block_hash = r.take(32, "deposit_block_hash")

    k = r.uint(4, "confirmations_required")
    if not CONFIRMATIONS_MIN <= k <= CONFIRMATIONS_MAX:
        raise ProtocolError("BadConfirmations", f"K = {k}")

    unlock = r.uint(8, "unlock_time_required")
    if unlock != 0:
        raise ProtocolError("NonZeroUnlockTime", f"unlock_time_required {unlock}")

    observer_set = r.take(32, "observer_set_id")
    not_after = r.uint(8, "not_after_lez_height")
    r.finish()

    return Statement(
        version=version,
        agreement_id=agreement_id,
        app_id=app_id.decode("ascii"),
        xmr_network=network,
        xmr_chain_id=chain_id,
        recipient_commitment=commitment,
        amount_atomic=amount,
        txid=txid,
        output_index=output_index,
        deposit_height=deposit_height,
        deposit_block_hash=deposit_block_hash,
        confirmations_required=k,
        unlock_time_required=unlock,
        observer_set_id=observer_set,
        not_after_lez_height=not_after,
    )


def _statement_typed_values(st: Statement) -> Dict[str, object]:
    """Representability of every field, checked before any rule."""
    if not isinstance(st, Statement):
        raise TypeError("expected a Statement")
    return {
        "version": _require_uint(st.version, 16, "version"),
        "agreement_id": _require_bytes(st.agreement_id, 32, "agreement_id"),
        "app_id": _text_bytes(st.app_id, "app_id"),
        "xmr_network": _require_uint(st.xmr_network, 8, "xmr_network"),
        "xmr_chain_id": _require_bytes(st.xmr_chain_id, 32, "xmr_chain_id"),
        "recipient_commitment": _require_bytes(st.recipient_commitment, 32, "recipient_commitment"),
        "amount_atomic": _require_uint(st.amount_atomic, 64, "amount_atomic"),
        "txid": _require_bytes(st.txid, 32, "txid"),
        "output_index": _require_uint(st.output_index, 32, "output_index"),
        "deposit_height": _require_uint(st.deposit_height, 64, "deposit_height"),
        "deposit_block_hash": _require_bytes(st.deposit_block_hash, 32, "deposit_block_hash"),
        "confirmations_required": _require_uint(st.confirmations_required, 32, "confirmations_required"),
        "unlock_time_required": _require_uint(st.unlock_time_required, 64, "unlock_time_required"),
        "observer_set_id": _require_bytes(st.observer_set_id, 32, "observer_set_id"),
        "not_after_lez_height": _require_uint(st.not_after_lez_height, 64, "not_after_lez_height"),
    }


def encode_statement(st: Statement) -> bytes:
    """Encode a statement (section 1.3).

    1. Every field must be representable in its type (else TypeError or
       ValueError; the JSON layer reports these as BadJson).
    2. The rules are then checked in the table's field order, reporting the
       first failure with the decoder's error name: version, app_id byte length
       (UTF-8 bytes; anything over 65535 bytes is BadAppIdLength too), app_id
       bytes, xmr_network, amount, deposit height, K, unlock time.
    """
    v = _statement_typed_values(st)

    if v["version"] != STATEMENT_VERSION:
        raise ProtocolError("BadVersion", f"version {v['version']}")
    app = v["app_id"]
    if not APP_ID_MIN_LEN <= len(app) <= APP_ID_MAX_LEN:
        raise ProtocolError("BadAppIdLength", f"L = {len(app)} bytes")
    if not is_id_string(app):
        raise ProtocolError("BadAppIdChars", f"app_id {_show(app)}")
    if v["xmr_network"] not in NETWORK_CODES:
        raise ProtocolError("UnknownNetwork", f"xmr_network {v['xmr_network']}")
    if v["amount_atomic"] < 1:
        raise ProtocolError("ZeroAmount")
    if v["deposit_height"] < 1:
        raise ProtocolError("ZeroDepositHeight")
    k = v["confirmations_required"]
    if not CONFIRMATIONS_MIN <= k <= CONFIRMATIONS_MAX:
        raise ProtocolError("BadConfirmations", f"K = {k}")
    if v["unlock_time_required"] != 0:
        raise ProtocolError("NonZeroUnlockTime", f"unlock_time_required {v['unlock_time_required']}")

    out = b"".join(
        [
            v["version"].to_bytes(2, "little"),
            v["agreement_id"],
            len(app).to_bytes(2, "little"),
            app,
            bytes([v["xmr_network"]]),
            v["xmr_chain_id"],
            v["recipient_commitment"],
            v["amount_atomic"].to_bytes(8, "little"),
            v["txid"],
            v["output_index"].to_bytes(4, "little"),
            v["deposit_height"].to_bytes(8, "little"),
            v["deposit_block_hash"],
            k.to_bytes(4, "little"),
            v["unlock_time_required"].to_bytes(8, "little"),
            v["observer_set_id"],
            v["not_after_lez_height"].to_bytes(8, "little"),
        ]
    )
    if len(out) != STATEMENT_FIXED_LEN + len(app):
        raise AssertionError("statement layout length mismatch")
    return out


def validate_statement(st: Statement) -> None:
    """Raise the first ProtocolError the encoder (and so the decoder) would report."""
    encode_statement(st)


def statement_hash(statement_bytes: BytesLike) -> bytes:
    """Section 1.4: SHA256(STATEMENT_DOMAIN || statement_bytes).

    This is the bare formula.  Callers must hash the exact bytes they decoded;
    use ``decode_and_hash`` to do both in one step.
    """
    return sha256(STATEMENT_DOMAIN + bytes(statement_bytes))


def decode_and_hash(statement_bytes: BytesLike) -> Tuple[Statement, bytes]:
    st = decode_statement(statement_bytes)
    return st, statement_hash(statement_bytes)


# =============================================================================
# Expiry (section 6)
# =============================================================================


def is_live_at(not_after_lez_height: int, height: int) -> bool:
    """Inclusive expiry, compared directly: True exactly when
    height <= not_after_lez_height.  Both are u64 values."""
    limit = _require_uint(not_after_lez_height, 64, "not_after_lez_height")
    h = _require_uint(height, 64, "height")
    return h <= limit


def exclusive_end(not_after_lez_height: int) -> Optional[int]:
    """not_after_lez_height + 1 by checked addition, or None (no end) when
    not_after_lez_height is 2**64 - 1.  Never wraps, never raises for a u64."""
    limit = _require_uint(not_after_lez_height, 64, "not_after_lez_height")
    if limit == U64_MAX:
        return None
    return limit + 1


# =============================================================================
# Policies (section 3), applied only to statements that decoded without error
# =============================================================================

#: (required xmr_network, required xmr_chain_id) for each policy.
POLICY_REQUIREMENTS: Dict[str, Tuple[int, bytes]] = {
    POLICY_STAGE_A: (NETWORK_STAGENET, STAGENET_GENESIS_HASH),
    POLICY_DEVELOPMENT: (NETWORK_REGTEST, MAINNET_GENESIS_HASH),
}


def check_policy(st: Statement, policy: str) -> None:
    """Run the policy's two checks in order and report the first failure:
    (1) xmr_network, else PolicyNetwork; (2) xmr_chain_id, else PolicyChainId.
    A statement with both wrong reports PolicyNetwork."""
    if policy not in POLICY_REQUIREMENTS:
        raise ValueError(f"unknown policy {policy!r}")
    network, chain_id = POLICY_REQUIREMENTS[policy]
    if st.xmr_network != network:
        raise ProtocolError("PolicyNetwork", f"{policy} needs network {network}, got {st.xmr_network}")
    if st.xmr_chain_id != chain_id:
        raise ProtocolError("PolicyChainId", f"{policy} needs chain id {chain_id.hex()}, got {st.xmr_chain_id.hex()}")


def check_stage_a_policy(st: Statement) -> None:
    """Stage A: xmr_network = 1, then xmr_chain_id = stagenet genesis."""
    check_policy(st, POLICY_STAGE_A)


def check_development_policy(st: Statement) -> None:
    """Development (regtest runs only): xmr_network = 3, then xmr_chain_id =
    mainnet genesis."""
    check_policy(st, POLICY_DEVELOPMENT)


def policy_error(st: Statement, policy: str) -> Optional[str]:
    """Return None if ``policy`` accepts ``st``, else the error name."""
    try:
        check_policy(st, policy)
    except ProtocolError as err:
        return err.name
    return None


def check_policy_bytes(statement_bytes: BytesLike, policy: str) -> Statement:
    """Decode, then apply ``policy``.  A decoding error is reported as such:
    policies apply only to statements that decoded without error."""
    st = decode_statement(statement_bytes)
    check_policy(st, policy)
    return st


def observer_may_sign(st: Statement, daemon_nettype: object, daemon_block0_hash: BytesLike) -> bool:
    """Section 3 observer rule: True only if the observer's own daemon's
    get_info.nettype maps to the statement's xmr_network (mainnet 0, stagenet 1,
    testnet 2, fakechain 3) and its block-0 hash equals xmr_chain_id.  Anything
    else is a configuration failure for an operator, never a retry."""
    block0 = _require_bytes(daemon_block0_hash, 32, "daemon block-0 hash")
    if not isinstance(daemon_nettype, str) or daemon_nettype not in NETTYPE_TO_NETWORK:
        return False
    return NETTYPE_TO_NETWORK[daemon_nettype] == st.xmr_network and block0 == st.xmr_chain_id


# =============================================================================
# Keccak-256, original padding 0x01 (section 0)
# =============================================================================

_MASK64 = (1 << 64) - 1


def _keccak_rotation_offsets() -> List[List[int]]:
    """rho offsets r[x][y], computed from the Keccak reference definition."""
    r = [[0] * 5 for _ in range(5)]
    x, y = 1, 0
    for t in range(24):
        r[x][y] = ((t + 1) * (t + 2) // 2) % 64
        x, y = y, (2 * x + 3 * y) % 5
    return r


def _keccak_rc_bit(t: int) -> int:
    """rc(t): output of the LFSR x^8 + x^6 + x^5 + x^4 + 1."""
    if t % 255 == 0:
        return 1
    reg = 1  # bit j holds R[j]; R = 1000 0000
    for _ in range(t % 255):
        reg <<= 1  # R = 0 || R
        if reg & 0x100:  # R[0], R[4], R[5], R[6] ^= R[8]; truncate to 8 bits
            reg ^= 0x171
    return reg & 1


def _keccak_round_constants() -> List[int]:
    constants = []
    for i in range(24):
        rc = 0
        for j in range(7):
            if _keccak_rc_bit(j + 7 * i):
                rc |= 1 << ((1 << j) - 1)
        constants.append(rc)
    return constants


_KECCAK_ROT = _keccak_rotation_offsets()
_KECCAK_RC = _keccak_round_constants()
assert _KECCAK_RC[0] == 0x0000000000000001
assert _KECCAK_RC[1] == 0x0000000000008082
assert _KECCAK_RC[23] == 0x8000000080008008
assert _KECCAK_ROT[1][0] == 1 and _KECCAK_ROT[0][1] == 36 and _KECCAK_ROT[4][4] == 14


def _rol64(v: int, n: int) -> int:
    n %= 64
    if n == 0:
        return v
    return ((v << n) | (v >> (64 - n))) & _MASK64


def _keccak_f1600(lanes: List[int]) -> List[int]:
    """Keccak-f[1600] on 25 lanes indexed x + 5*y."""
    a = list(lanes)
    for rc in _KECCAK_RC:
        # theta
        c = [a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20] for x in range(5)]
        d = [c[(x - 1) % 5] ^ _rol64(c[(x + 1) % 5], 1) for x in range(5)]
        a = [a[i] ^ d[i % 5] for i in range(25)]
        # rho and pi: B[y, 2x + 3y] = rot(A[x, y], r[x, y])
        b = [0] * 25
        for x in range(5):
            for y in range(5):
                b[y + 5 * ((2 * x + 3 * y) % 5)] = _rol64(a[x + 5 * y], _KECCAK_ROT[x][y])
        # chi
        a = [
            b[i] ^ ((~b[(i % 5 + 1) % 5 + 5 * (i // 5)]) & b[(i % 5 + 2) % 5 + 5 * (i // 5)])
            for i in range(25)
        ]
        # iota
        a[0] ^= rc
    return a


def keccak_sponge(data: BytesLike, rate: int, pad_byte: int, out_len: int) -> bytes:
    """Keccak[c = 1600 - 8*rate] sponge with multi-rate padding: the message is
    followed by ``pad_byte``, zero bytes, and a final 0x80 bit."""
    if rate % 8 or not 0 < rate < 200 or out_len > rate:
        raise ValueError("unsupported sponge parameters")
    padded = bytearray(data)
    padded.append(pad_byte)
    while len(padded) % rate:
        padded.append(0)
    padded[-1] |= 0x80
    lanes = [0] * 25
    for off in range(0, len(padded), rate):
        for i in range(rate // 8):
            lanes[i] ^= int.from_bytes(padded[off + 8 * i : off + 8 * i + 8], "little")
        lanes = _keccak_f1600(lanes)
    out = b"".join(lane.to_bytes(8, "little") for lane in lanes[: rate // 8])
    return out[:out_len]


def keccak256(data: BytesLike) -> bytes:
    """Original Keccak-256 (padding byte 0x01), as used by Monero.  Not SHA3-256."""
    return keccak_sponge(data, 136, 0x01, 32)


# =============================================================================
# Monero block Base58 (section 4.1 step 1)
# =============================================================================

BASE58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
_B58_ALPHABET_BYTES = BASE58_ALPHABET.encode("ascii")
_B58_DIGIT = {byte: i for i, byte in enumerate(_B58_ALPHABET_BYTES)}  # byte -> digit
#: Encoded size of a block of k bytes, k = 0..8.
ENCODED_BLOCK_SIZES: Tuple[int, ...] = (0, 2, 3, 5, 6, 7, 9, 10, 11)
#: Decoded size of a final block of c characters (c = len mod 11, c != 0).
#: Section 4.1: 2, 3, 5, 6, 7, 9, 10 characters -> 1..7 bytes; 1, 4, 8 -> none.
_FINAL_BLOCK_BYTES = {2: 1, 3: 2, 5: 3, 6: 4, 7: 5, 9: 6, 10: 7}
_IMPOSSIBLE_FINAL_BLOCKS = (1, 4, 8)
FULL_BLOCK_SIZE = 8
FULL_ENCODED_BLOCK_SIZE = 11
assert len(BASE58_ALPHABET) == 58
assert all(ENCODED_BLOCK_SIZES[b] == c for c, b in _FINAL_BLOCK_BYTES.items())


def base58_encode(data: BytesLike) -> str:
    """Monero Base58: 8-byte blocks, each a big-endian number written in base 58
    and left-padded with '1' to its fixed encoded size."""
    data = bytes(data)
    out = []
    for off in range(0, len(data), FULL_BLOCK_SIZE):
        block = data[off : off + FULL_BLOCK_SIZE]
        num = int.from_bytes(block, "big")
        digits = []
        for _ in range(ENCODED_BLOCK_SIZES[len(block)]):
            num, rem = divmod(num, 58)
            digits.append(BASE58_ALPHABET[rem])
        if num != 0:
            raise AssertionError("Base58 block overflow while encoding")
        out.append("".join(reversed(digits)))
    return "".join(out)


def base58_decode(text: Union[str, BytesLike]) -> bytes:
    """Section 4.1 step 1, as Monero's tools::base58::decode does, on the
    string's UTF-8 bytes exactly as given (no trimming, no case folding).

    r = byte length mod 11.  r in {1, 4, 8} is BadBase58.  Otherwise there are
    (length div 11) full 11-byte blocks of 8 bytes each, then one final block of
    r bytes when r > 0.  A byte outside the alphabet, or a block whose value is
    at least 2^(8*b) for its decoded size b, is BadBase58.  The empty string
    decodes to zero bytes.
    """
    if isinstance(text, str):
        data = _text_bytes(text, "Base58 text")
    elif isinstance(text, (bytes, bytearray, memoryview)):
        data = bytes(text)
    else:
        raise TypeError("Base58 input must be str or bytes")
    r = len(data) % FULL_ENCODED_BLOCK_SIZE
    if r in _IMPOSSIBLE_FINAL_BLOCKS:
        raise ProtocolError("BadBase58", f"byte length {len(data)} leaves a final block of {r} characters")
    out = bytearray()
    for off in range(0, len(data), FULL_ENCODED_BLOCK_SIZE):
        block = data[off : off + FULL_ENCODED_BLOCK_SIZE]
        size = FULL_BLOCK_SIZE if len(block) == FULL_ENCODED_BLOCK_SIZE else _FINAL_BLOCK_BYTES[len(block)]
        num = 0
        for pos, byte in enumerate(block):
            digit = _B58_DIGIT.get(byte)
            if digit is None:
                raise ProtocolError("BadBase58", f"byte 0x{byte:02x} at index {off + pos} is outside the alphabet")
            num = num * 58 + digit
        if num >> (8 * size):
            raise ProtocolError("BadBase58", f"block at byte {off} has value {num} >= 2**{8 * size}")
        out += num.to_bytes(size, "big")
    return bytes(out)


# =============================================================================
# Recipient addresses and commitment (section 4)
# =============================================================================

ADDRESS_DATA_LEN = 69  # prefix 1 + spend 32 + view 32 + checksum 4
ADDRESS_PAYLOAD_LEN = 65  # checksum excluded


@dataclass(frozen=True)
class DecodedAddress:
    prefix: int
    spend_public_key: bytes
    view_public_key: bytes
    checksum: bytes

    @property
    def payload(self) -> bytes:
        """prefix || spend_public_key || view_public_key (65 bytes)."""
        return bytes([self.prefix]) + self.spend_public_key + self.view_public_key


def standard_address_prefix(network: int) -> int:
    """The caller's expected network must be a code 0..3, validated before
    decoding (a usage error, not an address error)."""
    if type(network) is not int or network not in STANDARD_ADDRESS_PREFIX:
        raise ValueError(f"unknown protocol network code {network!r}")
    return STANDARD_ADDRESS_PREFIX[network]


def address_checksum(payload: BytesLike) -> bytes:
    return keccak256(payload)[:4]


def decode_address(address: Union[str, BytesLike], network: int) -> DecodedAddress:
    """Section 4.1 steps 1-4, in order: BadBase58, BadAddressLength,
    BadChecksum, WrongAddressPrefix.  Nothing else is checked: the spend and
    view keys are opaque 32-byte strings, never tested as Ed25519 points."""
    expected_prefix = standard_address_prefix(network)
    data = base58_decode(address)
    if len(data) != ADDRESS_DATA_LEN:
        raise ProtocolError("BadAddressLength", f"decoded {len(data)} bytes, need {ADDRESS_DATA_LEN}")
    payload, checksum = data[:ADDRESS_PAYLOAD_LEN], data[ADDRESS_PAYLOAD_LEN:]
    if address_checksum(payload) != checksum:
        raise ProtocolError("BadChecksum")
    if payload[0] != expected_prefix:
        raise ProtocolError(
            "WrongAddressPrefix",
            f"prefix {payload[0]}, network {network} expects {expected_prefix}",
        )
    return DecodedAddress(payload[0], payload[1:33], payload[33:65], checksum)


def encode_address(prefix: int, spend_public_key: BytesLike, view_public_key: BytesLike) -> str:
    """Standard address with a one-byte prefix, as section 4.1 reads it."""
    prefix = _require_uint(prefix, 8, "prefix")
    payload = bytes([prefix]) + _require_bytes(spend_public_key, 32, "spend_public_key")
    payload += _require_bytes(view_public_key, 32, "view_public_key")
    return base58_encode(payload + address_checksum(payload))


def recipient_commitment(agreement_id: BytesLike, address_payload: BytesLike) -> bytes:
    """Section 4.2: SHA256(RECIPIENT_DOMAIN || agreement_id || address_payload)."""
    agreement_id = _require_bytes(agreement_id, 32, "agreement_id")
    address_payload = _require_bytes(address_payload, ADDRESS_PAYLOAD_LEN, "address_payload")
    return sha256(RECIPIENT_DOMAIN + agreement_id + address_payload)


def recipient_commitment_for_address(agreement_id: BytesLike, address: str, network: int) -> bytes:
    return recipient_commitment(agreement_id, decode_address(address, network).payload)


# =============================================================================
# secp256k1 and BIP-340 (section 2)
# =============================================================================

SECP256K1_P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
SECP256K1_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
SECP256K1_G = (
    0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
    0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8,
)

Point = Optional[Tuple[int, int]]  # None is the point at infinity


def _is_on_curve(pt: Point) -> bool:
    if pt is None:
        return True
    x, y = pt
    p = SECP256K1_P
    return 0 <= x < p and 0 <= y < p and (y * y - x * x * x - 7) % p == 0


assert _is_on_curve(SECP256K1_G)


def _point_add(p1: Point, p2: Point) -> Point:
    p = SECP256K1_P
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2 and y1 != y2:
        return None
    if p1 == p2:
        if y1 == 0:
            return None
        lam = (3 * x1 * x1 * pow(2 * y1 % p, -1, p)) % p
    else:
        lam = ((y2 - y1) * pow((x2 - x1) % p, -1, p)) % p
    x3 = (lam * lam - x1 - x2) % p
    return (x3, (lam * (x1 - x3) - y1) % p)


def _point_mul(pt: Point, k: int) -> Point:
    result: Point = None
    while k:
        if k & 1:
            result = _point_add(result, pt)
        pt = _point_add(pt, pt)
        k >>= 1
    return result


def _bytes_from_int(x: int) -> bytes:
    return x.to_bytes(32, "big")


def _int_from_bytes(b: bytes) -> int:
    return int.from_bytes(b, "big")


def _has_even_y(pt: Point) -> bool:
    if pt is None:
        raise ValueError("the point at infinity has no y")
    return pt[1] % 2 == 0


def lift_x(x: int) -> Point:
    """BIP-340 lift_x: the point with X coordinate x and even Y, or None."""
    p = SECP256K1_P
    if x >= p:
        return None
    c = (pow(x, 3, p) + 7) % p
    y = pow(c, (p + 1) // 4, p)
    if pow(y, 2, p) != c:
        return None
    return (x, y if y % 2 == 0 else p - y)


def is_valid_xonly_pubkey(public_key: BytesLike) -> bool:
    """Section 2: valid iff 32 bytes and lift_x succeeds (x < p, x^3 + 7 square)."""
    public_key = bytes(public_key)
    return len(public_key) == 32 and lift_x(_int_from_bytes(public_key)) is not None


def tagged_hash(tag: str, msg: BytesLike) -> bytes:
    tag_hash = sha256(tag.encode("utf-8"))
    return sha256(tag_hash + tag_hash + bytes(msg))


def _secret_scalar(secret_key: BytesLike) -> int:
    """Section 2: secret keys are in [1, n-1]."""
    d0 = _int_from_bytes(_require_bytes(secret_key, 32, "secret key"))
    if not 1 <= d0 <= SECP256K1_N - 1:
        raise ValueError("secret key must be an integer in 1..n-1")
    return d0


def bip340_pubkey(secret_key: BytesLike) -> bytes:
    """BIP-340 PubKey(sk): 32-byte x-only public key."""
    pt = _point_mul(SECP256K1_G, _secret_scalar(secret_key))
    if pt is None:
        raise AssertionError("d*G is never infinity for d in 1..n-1")
    return _bytes_from_int(pt[0])


def _bip340_sign_core(d0: int, msg: bytes, aux_rand: bytes) -> Tuple[bytes, bytes]:
    """BIP-340 default signing steps up to (not including) the final
    verification.  Returns (public key, signature).  Private: the protocol
    entry point is ``sign``; bip340_general.py wraps this for the official
    vectors whose messages are not 32 bytes."""
    n = SECP256K1_N
    pt = _point_mul(SECP256K1_G, d0)
    if pt is None:
        raise AssertionError("d*G is never infinity for d in 1..n-1")
    d = d0 if _has_even_y(pt) else n - d0
    t = bytes(a ^ b for a, b in zip(_bytes_from_int(d), tagged_hash("BIP0340/aux", aux_rand)))
    p_bytes = _bytes_from_int(pt[0])
    k0 = _int_from_bytes(tagged_hash("BIP0340/nonce", t + p_bytes + msg)) % n
    if k0 == 0:
        raise SigningError("BIP-340 signing failure: k' = 0")
    r_pt = _point_mul(SECP256K1_G, k0)
    if r_pt is None:
        raise AssertionError("k*G is never infinity for k in 1..n-1")
    k = k0 if _has_even_y(r_pt) else n - k0
    r_bytes = _bytes_from_int(r_pt[0])
    e = _int_from_bytes(tagged_hash("BIP0340/challenge", r_bytes + p_bytes + msg)) % n
    return p_bytes, r_bytes + _bytes_from_int((k + e * d) % n)


def _bip340_verify_core(public_key: bytes, msg: bytes, signature: bytes) -> bool:
    """BIP-340 Verify(pk, m, sig) exactly as the BIP specifies, for a message of
    any length.  Private: the protocol entry point is ``verify``."""
    p, n = SECP256K1_P, SECP256K1_N
    pk_pt = lift_x(_int_from_bytes(public_key))
    if pk_pt is None:
        return False
    r = _int_from_bytes(signature[:32])
    if r >= p:
        return False
    s = _int_from_bytes(signature[32:])
    if s >= n:
        return False
    e = _int_from_bytes(tagged_hash("BIP0340/challenge", signature[:32] + public_key + msg)) % n
    r_pt = _point_add(_point_mul(SECP256K1_G, s), _point_mul(pk_pt, n - e))
    if r_pt is None:
        return False
    if not _has_even_y(r_pt):
        return False
    if r_pt[0] != r:
        return False
    return True


def verify(public_key: BytesLike, msg32: BytesLike, signature: BytesLike) -> bool:
    """Protocol verification (section 2): BIP-340 over exactly 32 bytes,
    normally a statement_hash.  Any other message length is a usage error
    (ValueError), never a False."""
    pk = _require_bytes(public_key, 32, "public key")
    m = _require_bytes(msg32, 32, "message")
    sig = _require_bytes(signature, 64, "signature")
    return _bip340_verify_core(pk, m, sig)


def sign(secret_key: BytesLike, msg32: BytesLike, aux_rand: BytesLike) -> bytes:
    """Protocol signing (section 2): BIP-340 over exactly 32 bytes, normally a
    statement_hash.  Production uses fresh 32-byte aux_rand; vectors state
    theirs.

    BIP-340's final step runs in every build: the signature is verified with
    the protocol ``verify`` and SigningError is raised instead of returning a
    signature that does not verify.  (An explicit check, not an assert, so
    ``python -O`` keeps it.)
    """
    d0 = _secret_scalar(secret_key)
    m = _require_bytes(msg32, 32, "message")
    aux = _require_bytes(aux_rand, 32, "aux_rand")
    pk, sig = _bip340_sign_core(d0, m, aux)
    if not verify(pk, m, sig):
        raise SigningError("BIP-340 signature failed its own verification; nothing returned")
    return sig


# =============================================================================
# Observer-set registry (section 5)
# =============================================================================


@dataclass(frozen=True)
class ObserverRecord:
    observer_id: str
    public_key: bytes


@dataclass(frozen=True)
class Registry:
    threshold: int
    observers: Tuple[ObserverRecord, ...]  # canonical (sorted) order
    set_epoch: int
    version: int = REGISTRY_VERSION


def _check_threshold_and_count(t: int, n: int) -> None:
    """Section 5.1 rules on n, after t >= 1 was checked: 1 <= n <= 16
    (BadObserverCount), then t <= n and 2t > n (BadThreshold)."""
    if not 1 <= n <= MAX_OBSERVERS:
        raise ProtocolError("BadObserverCount", f"n = {n}")
    if t > n:
        raise ProtocolError("BadThreshold", f"t = {t} > n = {n}")
    if 2 * t <= n:
        raise ProtocolError("BadThreshold", f"2t = {2 * t} <= n = {n}")


def decode_registry(data: BytesLike) -> Registry:
    """Single-pass registry decoder (section 5.1).  Each record is three fields
    read in order (id_len, observer_id, public_key), each tested for Truncated
    just before it is read and checked just after."""
    r = _Reader(data)

    version = r.uint(2, "version")
    if version != REGISTRY_VERSION:
        raise ProtocolError("BadRegistryVersion", f"version {version}")

    t = r.uint(1, "threshold")
    if t < 1:
        raise ProtocolError("BadThreshold", "t = 0")

    n = r.uint(1, "count")
    _check_threshold_and_count(t, n)

    records: List[ObserverRecord] = []
    seen_keys = set()
    prev_id: Optional[bytes] = None
    for i in range(n):
        id_len = r.uint(1, f"record {i} id_len")
        if not OBSERVER_ID_MIN_LEN <= id_len <= OBSERVER_ID_MAX_LEN:
            raise ProtocolError("BadObserverIdLength", f"record {i}: id_len {id_len}")
        oid = r.take(id_len, f"record {i} observer_id")
        if not is_id_string(oid):
            raise ProtocolError("BadObserverIdChars", f"record {i}: {_show(oid)}")
        if prev_id is not None and not oid > prev_id:
            raise ProtocolError("ObserverIdsNotStrictlyIncreasing", f"record {i}: {oid!r} after {prev_id!r}")
        pk = r.take(32, f"record {i} public_key")
        if not is_valid_xonly_pubkey(pk):
            raise ProtocolError("InvalidPublicKey", f"record {i}: {pk.hex()}")
        if pk in seen_keys:
            raise ProtocolError("DuplicatePublicKey", f"record {i}: {pk.hex()}")
        seen_keys.add(pk)
        prev_id = oid
        records.append(ObserverRecord(oid.decode("ascii"), pk))

    set_epoch = r.uint(8, "set_epoch")
    r.finish()
    return Registry(threshold=t, observers=tuple(records), set_epoch=set_epoch, version=version)


def _record_parts(rec: object) -> Tuple[bytes, bytes]:
    if isinstance(rec, ObserverRecord):
        oid, pk = rec.observer_id, rec.public_key
    elif isinstance(rec, dict):
        if set(rec) != {"observer_id", "public_key"}:
            raise ValueError("an observer record has exactly observer_id and public_key")
        oid, pk = rec["observer_id"], rec["public_key"]
    elif isinstance(rec, (tuple, list)) and len(rec) == 2:
        oid, pk = rec
    else:
        raise TypeError("an observer record is an ObserverRecord, a dict or an (observer_id, public_key) pair")
    return _text_bytes(oid, "observer_id"), _require_bytes(pk, 32, "public_key")


def encode_registry(threshold: int, observers: Iterable[object], set_epoch: int) -> bytes:
    """Encode a registry (section 5.1).  Always writes version 1.

    1. Representability: threshold is a u8, set_epoch a u64, every observer_id
       text (str as UTF-8, or bytes) and every public key 32 bytes (else
       TypeError or ValueError; the JSON layer reports these as BadJson).
    2. Records, given in any order, are sorted by observer_id bytes, ties
       broken by public key bytes, both unsigned lexicographic.  The result
       depends neither on the input order nor on sort stability.
    3. t >= 1, then 1 <= n <= 16, then t <= n and 2t > n.
    4. The decoder's record rules, in sorted order.  An observer_id over 255
       bytes (too long for its u8 prefix) is BadObserverIdLength.
    """
    t = _require_uint(threshold, 8, "threshold")
    epoch = _require_uint(set_epoch, 64, "set_epoch")
    recs = sorted(_record_parts(rec) for rec in observers)

    if t < 1:
        raise ProtocolError("BadThreshold", "t = 0")
    n = len(recs)
    _check_threshold_and_count(t, n)

    out = bytearray()
    out += REGISTRY_VERSION.to_bytes(2, "little")
    out.append(t)
    out.append(n)
    seen_keys = set()
    prev_id: Optional[bytes] = None
    for i, (oid, pk) in enumerate(recs):
        if not OBSERVER_ID_MIN_LEN <= len(oid) <= OBSERVER_ID_MAX_LEN:
            raise ProtocolError("BadObserverIdLength", f"record {i}: id_len {len(oid)}")
        if not is_id_string(oid):
            raise ProtocolError("BadObserverIdChars", f"record {i}: {_show(oid)}")
        if prev_id is not None and not oid > prev_id:
            raise ProtocolError("ObserverIdsNotStrictlyIncreasing", f"record {i}: {oid!r} after {prev_id!r}")
        if not is_valid_xonly_pubkey(pk):
            raise ProtocolError("InvalidPublicKey", f"record {i}: {pk.hex()}")
        if pk in seen_keys:
            raise ProtocolError("DuplicatePublicKey", f"record {i}: {pk.hex()}")
        seen_keys.add(pk)
        prev_id = oid
        out.append(len(oid))
        out += oid
        out += pk
    out += epoch.to_bytes(8, "little")
    return bytes(out)


def observer_set_id(registry_bytes: BytesLike, *, validate: bool = True) -> bytes:
    """Section 5.2: SHA256(SET_DOMAIN || registry_bytes).  By default the bytes
    are decoded first, so an invalid registry never gets an identifier."""
    registry_bytes = bytes(registry_bytes)
    if validate:
        decode_registry(registry_bytes)
    return sha256(SET_DOMAIN + registry_bytes)


# =============================================================================
# Approvals (section 5.3)
# =============================================================================


@dataclass(frozen=True)
class Approval:
    observer_id: str
    signature: bytes


def _approval_parts(item: object) -> Tuple[bytes, bytes]:
    if isinstance(item, Approval):
        oid, sig = item.observer_id, item.signature
    elif isinstance(item, dict):
        if set(item) != {"observer_id", "signature"}:
            raise ValueError("an approval has exactly observer_id and signature")
        oid, sig = item["observer_id"], item["signature"]
    elif isinstance(item, (tuple, list)) and len(item) == 2:
        oid, sig = item
    else:
        raise TypeError("an approval is an Approval, a dict or an (observer_id, signature) pair")
    return _text_bytes(oid, "observer_id"), _require_bytes(sig, 64, "signature")


def check_approvals(registry: Union[Registry, BytesLike], statement_hash: BytesLike, approvals: Iterable[object]) -> int:
    """Check a submission of approvals (section 5.3) and return the number of
    valid approvals.  The first failure rejects the whole submission:

    1. more approvals than registered observers: TooManyApprovals;
    2. for each approval in the order supplied: an observer_id that is not
       byte-for-byte a registered one (text is compared as UTF-8): UnknownObserver;
       one already seen in this submission: DuplicateObserver; a signature that
       fails BIP-340 verification over statement_hash under that observer's
       key: BadSignature;
    3. fewer approvals than t, including none: BelowThreshold.

    ``registry`` is canonical registry bytes (decoded here) or a Registry
    (re-validated by encoding it).
    """
    if isinstance(registry, (bytes, bytearray, memoryview)):
        reg = decode_registry(registry)
    elif isinstance(registry, Registry):
        encode_registry(registry.threshold, registry.observers, registry.set_epoch)
        reg = registry
    else:
        raise TypeError("registry must be registry bytes or a Registry")
    h = _require_bytes(statement_hash, 32, "statement_hash")
    items = [_approval_parts(a) for a in approvals]
    keys = {_text_bytes(rec.observer_id, "observer_id"): bytes(rec.public_key) for rec in reg.observers}

    if len(items) > len(reg.observers):
        raise ProtocolError("TooManyApprovals", f"{len(items)} approvals for {len(reg.observers)} observers")
    seen = set()
    for i, (oid, sig) in enumerate(items):
        pk = keys.get(oid)
        if pk is None:
            raise ProtocolError("UnknownObserver", f"approval {i}: {_show(oid)}")
        if oid in seen:
            raise ProtocolError("DuplicateObserver", f"approval {i}: {_show(oid)}")
        if not verify(pk, h, sig):
            raise ProtocolError("BadSignature", f"approval {i}: {_show(oid)}")
        seen.add(oid)
    if len(items) < reg.threshold:
        raise ProtocolError("BelowThreshold", f"{len(items)} approvals, threshold {reg.threshold}")
    return len(items)


def approvals_result(registry: Union[Registry, BytesLike], statement_hash: BytesLike, approvals: Iterable[object]) -> Tuple[Optional[int], Optional[str]]:
    """(count, None) when accepted, (None, error name) when rejected: the
    shape of a VECTORS-FORMAT approvals entry."""
    try:
        return check_approvals(registry, statement_hash, approvals), None
    except ProtocolError as err:
        if err.name not in APPROVAL_ERRORS:
            raise
        return None, err.name


# =============================================================================
# JSON (section 7)
#
# Stage 1 parses the whole document and converts every field to its binary
# type; any failure is BadJson.  Stage 2 (the encoders, decoders and checks
# above) applies the binary rules.  Every string is checked against its
# pattern before any integer or hex parser sees it.
# =============================================================================

#: Section 7: the statement JSON of the observer API names networks and
#: carries this protocol_version.  (The vectors' ``fields`` object uses the
#: integer codes instead, as VECTORS-FORMAT.md specifies.)
STATEMENT_JSON_NETWORKS: Dict[str, int] = {"mainnet": 0, "stagenet": 1, "testnet": 2, "regtest": 3}
PROTOCOL_VERSION = "xmr-lez-attestation-pilot/0.1"

_HEX_CHARS = frozenset("0123456789abcdef")
_DEC_MAX_TEXT = {32: str(U32_MAX), 64: str(U64_MAX)}


def _bad_json(detail: str) -> ProtocolError:
    return ProtocolError("BadJson", detail)


class _StrictJsonReject(ValueError):
    pass


def _json_object_pairs(pairs: List[Tuple[str, object]]) -> Dict[str, object]:
    out: Dict[str, object] = {}
    for key, value in pairs:
        if key in out:
            raise _StrictJsonReject(f"duplicate key {key!r}")
        out[key] = value
    return out


def _json_int_token(token: str) -> int:
    # The parser hands over every integer token, -?(0|[1-9][0-9]*).  Section 7
    # allows no sign, so '-1' and '-0' fail here (int('-0') would be 0).
    if not token or token[0] == "-":
        raise _StrictJsonReject(f"signed integer {token}")
    return int(token)


def _json_float_token(token: str) -> float:
    raise _StrictJsonReject(f"number with a fraction or an exponent: {token}")


def _json_constant(name: str) -> float:
    raise _StrictJsonReject(f"non-standard constant {name}")


def _check_json_strings(value: object) -> None:
    """Every string and key must have a UTF-8 form (no lone surrogates from
    \\ud800-style escapes)."""
    if isinstance(value, str):
        value.encode("utf-8")
    elif isinstance(value, dict):
        for key, item in value.items():
            key.encode("utf-8")
            _check_json_strings(item)
    elif isinstance(value, list):
        for item in value:
            _check_json_strings(item)


def parse_json_strict(data: Union[str, BytesLike]) -> object:
    """Parse one JSON document under section 7, or raise BadJson: invalid JSON
    or UTF-8, a duplicate key in any object, a number with a sign, fraction or
    exponent, NaN/Infinity, or a string with no UTF-8 form."""
    try:
        if isinstance(data, (bytes, bytearray, memoryview)):
            text = bytes(data).decode("utf-8")
        elif isinstance(data, str):
            text = data
        else:
            raise TypeError("JSON input must be str or bytes")
        doc = json.loads(
            text,
            object_pairs_hook=_json_object_pairs,
            parse_int=_json_int_token,
            parse_float=_json_float_token,
            parse_constant=_json_constant,
        )
        _check_json_strings(doc)
    except (ValueError, RecursionError) as err:  # JSONDecodeError and UnicodeError are ValueErrors
        raise _bad_json(f"{type(err).__name__}: {err}") from None
    return doc


def json_uint(value: object, bits: int, what: str) -> int:
    """u8 and u16: a JSON integer (not a boolean) in range."""
    if bits not in (8, 16):
        raise ValueError("JSON integers carry u8 and u16 values only")
    if type(value) is not int or value < 0 or value >> bits:
        raise _bad_json(f"{what} must be a u{bits} JSON integer, got {value!r}")
    return value


def json_u8(value: object, what: str) -> int:
    return json_uint(value, 8, what)


def json_u16(value: object, what: str) -> int:
    return json_uint(value, 16, what)


def json_dec(value: object, bits: int, what: str) -> int:
    """u32 and u64: a decimal string matching 0|[1-9][0-9]* exactly in ASCII,
    at most 2**bits - 1.  The pattern is checked before int() is called."""
    if bits not in _DEC_MAX_TEXT:
        raise ValueError("decimal strings carry u32 and u64 values only")
    if type(value) is not str:
        raise _bad_json(f"{what} must be a decimal string, got {value!r}")
    if not 1 <= len(value) <= len(_DEC_MAX_TEXT[bits]):
        raise _bad_json(f"{what} is not a u{bits} decimal string: {value!r}")
    if any(not "0" <= c <= "9" for c in value) or (len(value) > 1 and value[0] == "0"):
        raise _bad_json(f"{what} is not a canonical decimal string: {value!r}")
    number = int(value)
    if number >> bits:
        raise _bad_json(f"{what} exceeds u{bits}: {value}")
    return number


def json_u32(value: object, what: str) -> int:
    return json_dec(value, 32, what)


def json_u64(value: object, what: str) -> int:
    return json_dec(value, 64, what)


def json_hex(value: object, length: Optional[int] = None, what: str = "value") -> bytes:
    """Lowercase hex: exactly 2*length characters from 0-9a-f when ``length``
    is given, else an even number of them.  Checked before bytes.fromhex."""
    if type(value) is not str:
        raise _bad_json(f"{what} must be a hex string, got {type(value).__name__}")
    if length is not None and len(value) != 2 * length:
        raise _bad_json(f"{what} must be {2 * length} hex characters, got {len(value)}")
    if len(value) % 2 or any(c not in _HEX_CHARS for c in value):
        raise _bad_json(f"{what} is not an even number of lowercase hex characters")
    return bytes.fromhex(value)


def json_string(value: object, what: str) -> str:
    if type(value) is not str:
        raise _bad_json(f"{what} must be a string, got {type(value).__name__}")
    try:
        value.encode("utf-8")
    except UnicodeEncodeError:
        raise _bad_json(f"{what} has no UTF-8 form") from None
    return value


def json_bool(value: object, what: str) -> bool:
    if type(value) is not bool:
        raise _bad_json(f"{what} must be a JSON boolean, got {value!r}")
    return value


def json_object(value: object, keys: Sequence[str], what: str) -> Dict[str, object]:
    """A JSON object with exactly ``keys`` (none missing, none unknown)."""
    if not isinstance(value, dict):
        raise _bad_json(f"{what} must be a JSON object")
    missing = [k for k in keys if k not in value]
    unknown = sorted(k for k in value if k not in keys)
    if missing or unknown:
        raise _bad_json(f"{what}: missing keys {missing}, unknown keys {unknown}")
    return value


def json_list(value: object, what: str) -> list:
    if not isinstance(value, list):
        raise _bad_json(f"{what} must be a JSON array")
    return value


def network_from_json_name(value: object) -> int:
    """Statement JSON of the observer API: xmr_network as a name."""
    name = json_string(value, "xmr_network")
    if name not in STATEMENT_JSON_NETWORKS:
        raise _bad_json(f"xmr_network {name!r} is not one of {sorted(STATEMENT_JSON_NETWORKS)}")
    return STATEMENT_JSON_NETWORKS[name]


def check_json_protocol_version(value: object) -> str:
    if value != PROTOCOL_VERSION or type(value) is not str:
        raise _bad_json(f"protocol_version must be exactly {PROTOCOL_VERSION!r}")
    return value


def statement_to_json_fields(st: Statement) -> Dict[str, object]:
    """VECTORS-FORMAT ``fields``: integer codes for version and xmr_network,
    decimal strings for u32/u64, lowercase hex for 32-byte values."""
    app_id = st.app_id if isinstance(st.app_id, str) else bytes(st.app_id).decode("utf-8")
    return {
        "version": st.version,
        "agreement_id": st.agreement_id.hex(),
        "app_id": app_id,
        "xmr_network": st.xmr_network,
        "xmr_chain_id": st.xmr_chain_id.hex(),
        "recipient_commitment": st.recipient_commitment.hex(),
        "amount_atomic": str(st.amount_atomic),
        "txid": st.txid.hex(),
        "output_index": str(st.output_index),
        "deposit_height": str(st.deposit_height),
        "deposit_block_hash": st.deposit_block_hash.hex(),
        "confirmations_required": str(st.confirmations_required),
        "unlock_time_required": str(st.unlock_time_required),
        "observer_set_id": st.observer_set_id.hex(),
        "not_after_lez_height": str(st.not_after_lez_height),
    }


def statement_from_json_fields(fields: object) -> Statement:
    """Stage 1 for a VECTORS-FORMAT ``fields`` object: exact keys, version a
    u16 integer, xmr_network a u8 integer, app_id any string, u32/u64 decimal
    strings, 32-byte hex.  Raises BadJson; the rules are the encoder's job."""
    f = json_object(fields, STATEMENT_FIELDS, "fields")
    return Statement(
        version=json_u16(f["version"], "version"),
        agreement_id=json_hex(f["agreement_id"], 32, "agreement_id"),
        app_id=json_string(f["app_id"], "app_id"),
        xmr_network=json_u8(f["xmr_network"], "xmr_network"),
        xmr_chain_id=json_hex(f["xmr_chain_id"], 32, "xmr_chain_id"),
        recipient_commitment=json_hex(f["recipient_commitment"], 32, "recipient_commitment"),
        amount_atomic=json_u64(f["amount_atomic"], "amount_atomic"),
        txid=json_hex(f["txid"], 32, "txid"),
        output_index=json_u32(f["output_index"], "output_index"),
        deposit_height=json_u64(f["deposit_height"], "deposit_height"),
        deposit_block_hash=json_hex(f["deposit_block_hash"], 32, "deposit_block_hash"),
        confirmations_required=json_u32(f["confirmations_required"], "confirmations_required"),
        unlock_time_required=json_u64(f["unlock_time_required"], "unlock_time_required"),
        observer_set_id=json_hex(f["observer_set_id"], 32, "observer_set_id"),
        not_after_lez_height=json_u64(f["not_after_lez_height"], "not_after_lez_height"),
    )


def observers_from_json(observers: object) -> List[Tuple[str, bytes]]:
    """Stage 1 for a list of {observer_id: any string, public_key: 64 hex}."""
    out = []
    for i, ob in enumerate(json_list(observers, "observers")):
        ob = json_object(ob, ("observer_id", "public_key"), f"observers[{i}]")
        out.append(
            (
                json_string(ob["observer_id"], f"observers[{i}].observer_id"),
                json_hex(ob["public_key"], 32, f"observers[{i}].public_key"),
            )
        )
    return out


def approvals_from_json(approvals: object) -> List[Tuple[str, bytes]]:
    """Stage 1 for a list of {observer_id: any string, signature: 128 hex}."""
    out = []
    for i, ap in enumerate(json_list(approvals, "approvals")):
        ap = json_object(ap, ("observer_id", "signature"), f"approvals[{i}]")
        out.append(
            (
                json_string(ap["observer_id"], f"approvals[{i}].observer_id"),
                json_hex(ap["signature"], 64, f"approvals[{i}].signature"),
            )
        )
    return out


# =============================================================================
# Minimal command line, for poking at bytes by hand
# =============================================================================

_USAGE = """usage: python3 -I xmr_attest_ref.py COMMAND ARGS
  decode-statement HEX            decode, print fields, statement_hash, policies
  decode-address ADDRESS NETWORK  decode for protocol network code 0..3
  decode-registry HEX             decode, print records and observer_set_id
  verify PUBKEY_HEX MSG32_HEX SIG_HEX   protocol verify (32-byte message only)
"""


def _main(argv: Sequence[str]) -> int:
    if not argv:
        sys.stderr.write(_USAGE)
        return 2
    cmd, args = argv[0], list(argv[1:])
    try:
        if cmd == "decode-statement" and len(args) == 1:
            data = bytes.fromhex(args[0])
            st, h = decode_and_hash(data)
            for key, value in statement_to_json_fields(st).items():
                print(f"{key}: {value}")
            print(f"statement_hash: {h.hex()}")
            for pol in POLICIES:
                print(f"policy {pol}: {policy_error(st, pol) or 'accepted'}")
        elif cmd == "decode-address" and len(args) == 2:
            dec = decode_address(args[0], int(args[1]))
            print(f"prefix: {dec.prefix}")
            print(f"spend_public_key: {dec.spend_public_key.hex()}")
            print(f"view_public_key: {dec.view_public_key.hex()}")
            print(f"payload: {dec.payload.hex()}")
        elif cmd == "decode-registry" and len(args) == 1:
            data = bytes.fromhex(args[0])
            reg = decode_registry(data)
            print(f"threshold: {reg.threshold}  count: {len(reg.observers)}  set_epoch: {reg.set_epoch}")
            for rec in reg.observers:
                print(f"  {rec.observer_id}: {rec.public_key.hex()}")
            print(f"observer_set_id: {observer_set_id(data).hex()}")
        elif cmd == "verify" and len(args) == 3:
            ok = verify(bytes.fromhex(args[0]), bytes.fromhex(args[1]), bytes.fromhex(args[2]))
            print("valid" if ok else "invalid")
            return 0 if ok else 1
        else:
            sys.stderr.write(_USAGE)
            return 2
    except ProtocolError as err:
        print(f"error: {err.name} ({err.detail})" if err.detail else f"error: {err.name}")
        return 1
    except ValueError as err:
        print(f"usage error: {err}")
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(_main(sys.argv[1:]))
