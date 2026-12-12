#!/usr/bin/env python3
"""Generate the shared v1-alpha test vectors (addendum revision 2) from the
Python reference.

    python3 -I gen_vectors.py [OUTPUT]      (default: ../../vectors/v1-alpha.json)

Everything is deterministic.  Test keys and 32-byte values are
SHA256(LABEL_PREFIX + label) for the fixed labels below.  Every invalid
vector's expected error is written here by hand and the generator asserts
that the reference implementation reports exactly that error, so a
disagreement between the hand reasoning and the code stops generation.
"""

from __future__ import annotations

import csv
import hashlib
import json
import os
import sys

sys.dont_write_bytecode = True
HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

import bip340_general  # noqa: E402  (test-runner only: messages of any length)
import xmr_attest_ref as ref  # noqa: E402
from xmr_attest_ref import ProtocolError  # noqa: E402

FORMAT = "xmr-attest-vectors/v1-alpha"
ADDENDUM_REVISION = 2
GENERATOR = "python-reference"
DEFAULT_OUTPUT = os.path.normpath(os.path.join(HERE, "..", "..", "vectors", "v1-alpha.json"))
OFFICIAL_CSV = os.path.join(HERE, "data", "bip340-test-vectors.csv")
OFFICIAL_CSV_HEADER = [
    "index",
    "secret key",
    "public key",
    "aux_rand",
    "message",
    "signature",
    "verification result",
    "comment",
]
LABEL_PREFIX = "xmr-attest-vectors/v1-alpha/"

#: VECTORS-FORMAT.md revision 2, in its order.
SECTIONS = (
    "statement_valid",
    "statement_invalid",
    "statement_encode_invalid",
    "statement_policy",
    "address_valid",
    "address_invalid",
    "registry_valid",
    "registry_invalid",
    "registry_encode_invalid",
    "approvals",
    "bip340_sign",
    "bip340_verify",
    "attestation_examples",
)

#: A synthetic stagenet address made from public test keys
#: (monero_public_keys("placeholder/stagenet-funder")). It stands in for the
#: alpha's funder address, a real stagenet address created by the official
#: monero-wallet-rpc v0.18.5.5, which the published repository leaves out.
#: The vector names that say "real-stagenet" are kept.
REAL_STAGENET_ADDRESS = (
    "5AzcQbQ2PnceVArcbKZCXeLM3NUdndCcM8fA2HLXWHumHhhzSDGMXMi7fTraRku2HBBVegC7ZV1UzGpbGfvCTy1TC4r7vuy"
)
#: Monero's public donation address (mainnet standard address).
REAL_MAINNET_ADDRESS = (
    "4AdUndXHHZ6cfufTMvppY6JwXNouMBzSkbLYfpAV5Usx3skxNgYeYTRj5UzqtReoS44qo9mtmXCqY45DJ852K5Jv2684Rge"
)

U32_MAX = ref.U32_MAX
U64_MAX = ref.U64_MAX
P = ref.SECP256K1_P
N = ref.SECP256K1_N
ZERO32 = bytes(32)
FF32 = b"\xff" * 32


def derive(label: str) -> bytes:
    """SHA256 of a fixed ASCII label: the only source of test values."""
    return hashlib.sha256((LABEL_PREFIX + label).encode("ascii")).digest()


def derive_secret(label: str) -> bytes:
    sk = derive(label)
    assert 1 <= int.from_bytes(sk, "big") < N, label
    return sk


def u16(v: int) -> bytes:
    return v.to_bytes(2, "little")


def u32(v: int) -> bytes:
    return v.to_bytes(4, "little")


def u64(v: int) -> bytes:
    return v.to_bytes(8, "little")


def int32(v: int) -> bytes:
    return v.to_bytes(32, "big")


def utf8(text) -> bytes:
    return text.encode("utf-8") if isinstance(text, str) else bytes(text)


# =============================================================================
# Ed25519, only to derive realistic Monero public keys for synthetic addresses
# (Monero convention: spend = sc_reduce32(seed), view = sc_reduce32(Keccak256(spend))).
# The protocol itself never checks these points.
# =============================================================================

ED_Q = 2**255 - 19
ED_L = 2**252 + 27742317777372353535851937790883648493
ED_D = (-121665 * pow(121666, -1, ED_Q)) % ED_Q
ED_SQRT_M1 = pow(2, (ED_Q - 1) // 4, ED_Q)


def _ed_recover_x(y: int, sign: int):
    if y >= ED_Q:
        return None
    x2 = (y * y - 1) * pow(ED_D * y * y + 1, -1, ED_Q) % ED_Q
    if x2 == 0:
        return None if sign else 0
    x = pow(x2, (ED_Q + 3) // 8, ED_Q)
    if (x * x - x2) % ED_Q:
        x = x * ED_SQRT_M1 % ED_Q
    if (x * x - x2) % ED_Q:
        return None
    if (x & 1) != sign:
        x = ED_Q - x
    return x


_ED_BY = 4 * pow(5, -1, ED_Q) % ED_Q
_ED_BX = _ed_recover_x(_ED_BY, 0)
ED_B = (_ED_BX, _ED_BY, 1, _ED_BX * _ED_BY % ED_Q)


def _ed_add(p1, p2):
    a = (p1[1] - p1[0]) * (p2[1] - p2[0]) % ED_Q
    b = (p1[1] + p1[0]) * (p2[1] + p2[0]) % ED_Q
    c = 2 * p1[3] * p2[3] * ED_D % ED_Q
    d = 2 * p1[2] * p2[2] % ED_Q
    e, f, g, h = b - a, d - c, d + c, b + a
    return (e * f % ED_Q, g * h % ED_Q, f * g % ED_Q, e * h % ED_Q)


def _ed_mul(k: int, pt):
    acc = (0, 1, 1, 0)
    while k:
        if k & 1:
            acc = _ed_add(acc, pt)
        pt = _ed_add(pt, pt)
        k >>= 1
    return acc


def ed25519_compress(pt) -> bytes:
    zinv = pow(pt[2], -1, ED_Q)
    x = pt[0] * zinv % ED_Q
    y = pt[1] * zinv % ED_Q
    return (y | ((x & 1) << 255)).to_bytes(32, "little")


def ed25519_is_point(encoded: bytes) -> bool:
    """True iff ``encoded`` is a canonical compressed Edwards25519 point."""
    y = int.from_bytes(encoded, "little")
    sign = y >> 255
    y &= (1 << 255) - 1
    return _ed_recover_x(y, sign) is not None


assert ed25519_compress(ED_B).hex() == "58" + "66" * 31


def monero_public_keys(label: str):
    """(spend_public_key, view_public_key) for a deterministic synthetic wallet."""
    spend_sec = int.from_bytes(derive(label), "little") % ED_L
    view_sec = int.from_bytes(ref.keccak256(spend_sec.to_bytes(32, "little")), "little") % ED_L
    assert spend_sec and view_sec
    return ed25519_compress(_ed_mul(spend_sec, ED_B)), ed25519_compress(_ed_mul(view_sec, ED_B))


def not_an_ed25519_point(label: str) -> bytes:
    for i in range(1000):
        cand = bytearray(derive(f"{label}/{i}"))
        cand[31] &= 0x7F
        if not ed25519_is_point(bytes(cand)):
            return bytes(cand)
    raise AssertionError("no non-point found")


def not_a_secp256k1_x(label: str) -> bytes:
    for i in range(1000):
        cand = derive(f"{label}/{i}")
        if int.from_bytes(cand, "big") < P and not ref.is_valid_xonly_pubkey(cand):
            return cand
    raise AssertionError("no invalid x found")


# =============================================================================
# Collector with global name uniqueness
# =============================================================================


class Vectors:
    def __init__(self) -> None:
        self.sections = {s: [] for s in SECTIONS}
        self.names = set()

    def add(self, section: str, entry: dict) -> None:
        name = entry["name"]
        if name in self.names:
            raise AssertionError(f"duplicate vector name {name}")
        self.names.add(name)
        self.sections[section].append(entry)


def expect_error(fn, expected: str, label: str) -> None:
    try:
        fn()
    except ProtocolError as err:
        if err.name != expected:
            raise AssertionError(f"{label}: reference reports {err.name}, vector expects {expected}") from err
        return
    raise AssertionError(f"{label}: reference accepted the input, vector expects {expected}")


# =============================================================================
# Fixed test material
# =============================================================================

PILOT_IDS = [f"observer-{i}" for i in range(1, 6)]
PILOT_SECRETS = {oid: derive_secret(f"observer-secret/{oid}") for oid in PILOT_IDS}
PILOT_PUBKEYS = {oid: ref.bip340_pubkey(sk) for oid, sk in PILOT_SECRETS.items()}
PILOT_THRESHOLD = 3
PILOT_EPOCH = 1
PILOT_REGISTRY = ref.encode_registry(
    PILOT_THRESHOLD, [(oid, PILOT_PUBKEYS[oid]) for oid in PILOT_IDS], PILOT_EPOCH
)
PILOT_SET_ID = ref.observer_set_id(PILOT_REGISTRY)


def reg_secret(label: str) -> bytes:
    return derive_secret(f"registry-key/{label}")


def reg_key(label: str) -> bytes:
    return ref.bip340_pubkey(reg_secret(label))


SIXTEEN_IDS = [f"obs-{i:02d}" for i in range(16)]
SIXTEEN_KEYS = {oid: reg_key(oid) for oid in SIXTEEN_IDS}
SIXTEEN = [(oid, SIXTEEN_KEYS[oid]) for oid in SIXTEEN_IDS]
#: 1-of-1, the smallest registry ("reg-valid-n1-t1").
SOLO = [("solo", reg_key("solo"))]
SOLO_REGISTRY = ref.encode_registry(1, SOLO, 0)
#: 2-of-2 with observer_id lengths 1 and 64 ("reg-valid-id-length-64-and-1").
PAIR = [("b", reg_key("len/b")), ("a" * 64, reg_key("len/a64"))]
PAIR_SECRETS = {"b": reg_secret("len/b"), "a" * 64: reg_secret("len/a64")}
PAIR_REGISTRY = ref.encode_registry(2, PAIR, 2)
#: 9-of-16: the smallest threshold with 2t > n for n = 16.
SIXTEEN_T9_REGISTRY = ref.encode_registry(9, list(reversed(SIXTEEN)), 10)

REAL_STAGENET = ref.decode_address(REAL_STAGENET_ADDRESS, ref.NETWORK_STAGENET)
REAL_MAINNET = ref.decode_address(REAL_MAINNET_ADDRESS, ref.NETWORK_MAINNET)

AGREEMENT_1 = derive("agreement/1")
APP_ID_PILOT = b"logos.xmr_attestation.pilot"  # L = 27
#: 128 bytes using every allowed ID-string character.
APP_ID_128_ALL = b"x" + (b"0123456789abcdefghijklmnopqrstuvwxyz._-" * 4)[:127]
APP_ID_128_MAX = b"9" + b"z_" * 63 + b"."
assert len(APP_ID_PILOT) == 27 and len(APP_ID_128_ALL) == 128 and len(APP_ID_128_MAX) == 128

BASE = {
    "version": 1,
    "agreement_id": AGREEMENT_1,
    "app_id": APP_ID_PILOT,
    "xmr_network": ref.NETWORK_STAGENET,
    "xmr_chain_id": ref.STAGENET_GENESIS_HASH,
    "recipient_commitment": ref.recipient_commitment(AGREEMENT_1, REAL_STAGENET.payload),
    "amount_atomic": 420000000000,
    "txid": derive("txid/1"),
    "output_index": 1,
    "deposit_height": 1827400,
    "deposit_block_hash": derive("deposit-block-hash/1"),
    "confirmations_required": 10,
    "unlock_time_required": 0,
    "observer_set_id": PILOT_SET_ID,
    "not_after_lez_height": 920000,
}


def fields(**over) -> dict:
    """Typed statement values (app_id as bytes or str) with overrides."""
    out = dict(BASE)
    for key, value in over.items():
        if key not in out:
            raise KeyError(key)
        out[key] = value
    return out


def to_statement(f: dict) -> ref.Statement:
    kw = dict(f)
    kw["app_id"] = f["app_id"].decode("ascii") if isinstance(f["app_id"], bytes) else f["app_id"]
    return ref.Statement(**kw)


def json_fields(f: dict) -> dict:
    """VECTORS-FORMAT ``fields`` for typed values: integers for version and
    xmr_network, decimal strings for u32/u64, hex for bytes, app_id as text."""
    out = {}
    for key in ref.STATEMENT_FIELDS:
        value = f[key]
        if key == "app_id":
            out[key] = value if isinstance(value, str) else value.decode("utf-8")
        elif key in ("version", "xmr_network"):
            out[key] = value
        elif isinstance(value, bytes):
            out[key] = value.hex()
        else:
            out[key] = str(value)
    return out


def raw_statement(f: dict, *, app_len=None, trailing: bytes = b"") -> bytes:
    """Byte layout of section 1.1 without any validation (for invalid vectors)."""
    app = utf8(f["app_id"])
    return b"".join(
        [
            u16(f["version"]),
            f["agreement_id"],
            u16(len(app) if app_len is None else app_len),
            app,
            bytes([f["xmr_network"]]),
            f["xmr_chain_id"],
            f["recipient_commitment"],
            u64(f["amount_atomic"]),
            f["txid"],
            u32(f["output_index"]),
            u64(f["deposit_height"]),
            f["deposit_block_hash"],
            u32(f["confirmations_required"]),
            u64(f["unlock_time_required"]),
            f["observer_set_id"],
            u64(f["not_after_lez_height"]),
            trailing,
        ]
    )


def statement_layout(app_len: int):
    """(field, offset, size) in section 1.1 order, computed from field sizes."""
    sizes = [
        ("version", 2),
        ("agreement_id", 32),
        ("app_id_length", 2),
        ("app_id", app_len),
        ("xmr_network", 1),
        ("xmr_chain_id", 32),
        ("recipient_commitment", 32),
        ("amount_atomic", 8),
        ("txid", 32),
        ("output_index", 4),
        ("deposit_height", 8),
        ("deposit_block_hash", 32),
        ("confirmations_required", 4),
        ("unlock_time_required", 8),
        ("observer_set_id", 32),
        ("not_after_lez_height", 8),
    ]
    out, off = [], 0
    for name, size in sizes:
        out.append((name, off, size))
        off += size
    assert off == 237 + app_len
    return out


def field_end(f: dict, field: str) -> int:
    """Offset just after ``field`` in raw_statement(f)."""
    for name, off, size in statement_layout(len(utf8(f["app_id"]))):
        if name == field:
            return off + size
    raise KeyError(field)


# =============================================================================
# statement_valid
# =============================================================================


def gen_statement_valid(v: Vectors) -> None:
    all_zero = dict(
        agreement_id=ZERO32,
        xmr_chain_id=ZERO32,
        recipient_commitment=ZERO32,
        txid=ZERO32,
        deposit_block_hash=ZERO32,
        observer_set_id=ZERO32,
    )
    all_ff = dict(
        agreement_id=FF32,
        xmr_chain_id=FF32,
        recipient_commitment=FF32,
        txid=FF32,
        deposit_block_hash=FF32,
        observer_set_id=FF32,
    )
    cases = [
        ("stmt-valid-stage-a-typical-app-id-len-27", fields()),
        ("stmt-valid-app-id-len-1-letter", fields(app_id=b"a")),
        ("stmt-valid-app-id-len-1-digit", fields(app_id=b"7")),
        ("stmt-valid-app-id-len-128-every-allowed-char", fields(app_id=APP_ID_128_ALL)),
        ("stmt-valid-app-id-dot-underscore-hyphen", fields(app_id=b"logos.test_app-1")),
        ("stmt-valid-app-id-consecutive-specials", fields(app_id=b"x--y..z__w")),
        ("stmt-valid-app-id-trailing-hyphen", fields(app_id=b"app-")),
        ("stmt-valid-app-id-trailing-dot", fields(app_id=b"app.")),
        ("stmt-valid-app-id-trailing-underscore", fields(app_id=b"9_")),
        ("stmt-valid-app-id-all-digits", fields(app_id=b"0123456789")),
        ("stmt-valid-amount-1", fields(amount_atomic=1)),
        ("stmt-valid-amount-max-u64", fields(amount_atomic=U64_MAX)),
        ("stmt-valid-amount-2pow63", fields(amount_atomic=1 << 63)),
        ("stmt-valid-amount-byte-order-probe", fields(amount_atomic=0x0102030405060708)),
        ("stmt-valid-output-index-0", fields(output_index=0)),
        ("stmt-valid-output-index-max-u32", fields(output_index=U32_MAX)),
        ("stmt-valid-output-index-byte-order-probe", fields(output_index=0x01020304)),
        ("stmt-valid-confirmations-1", fields(confirmations_required=1)),
        ("stmt-valid-confirmations-1000", fields(confirmations_required=1000)),
        ("stmt-valid-confirmations-256", fields(confirmations_required=256)),
        ("stmt-valid-network-0-mainnet", fields(xmr_network=0, xmr_chain_id=ref.MAINNET_GENESIS_HASH)),
        ("stmt-valid-network-1-stagenet", fields(output_index=0, amount_atomic=1000000000000)),
        ("stmt-valid-network-2-testnet", fields(xmr_network=2, xmr_chain_id=ref.TESTNET_GENESIS_HASH)),
        ("stmt-valid-network-3-regtest", fields(xmr_network=3, xmr_chain_id=ref.MAINNET_GENESIS_HASH)),
        ("stmt-valid-deposit-height-1", fields(deposit_height=1)),
        ("stmt-valid-deposit-height-max-u64", fields(deposit_height=U64_MAX)),
        ("stmt-valid-not-after-0", fields(not_after_lez_height=0)),
        ("stmt-valid-not-after-max-u64", fields(not_after_lez_height=U64_MAX)),
        ("stmt-valid-not-after-byte-order-probe", fields(not_after_lez_height=0x8000000000000001)),
        ("stmt-valid-all-32-byte-fields-zero", fields(**all_zero)),
        ("stmt-valid-all-32-byte-fields-ff", fields(**all_ff)),
        (
            "stmt-valid-minimum-everything-238-bytes",
            fields(
                app_id=b"0",
                xmr_network=0,
                amount_atomic=1,
                output_index=0,
                deposit_height=1,
                confirmations_required=1,
                not_after_lez_height=0,
                **all_zero,
            ),
        ),
        (
            "stmt-valid-maximum-everything-365-bytes",
            fields(
                app_id=APP_ID_128_MAX,
                xmr_network=3,
                amount_atomic=U64_MAX,
                output_index=U32_MAX,
                deposit_height=U64_MAX,
                confirmations_required=1000,
                not_after_lez_height=U64_MAX,
                **all_ff,
            ),
        ),
    ]
    for name, f in cases:
        st = to_statement(f)
        data = ref.encode_statement(st)
        assert data == raw_statement(f), name
        assert ref.decode_statement(data) == st, name
        entry_fields = ref.statement_to_json_fields(st)
        assert entry_fields == json_fields(f) and ref.statement_from_json_fields(entry_fields) == st, name
        v.add(
            "statement_valid",
            {
                "name": name,
                "fields": entry_fields,
                "bytes": data.hex(),
                "statement_hash": ref.statement_hash(data).hex(),
            },
        )

    got = [ref.statement_from_json_fields(e["fields"]) for e in v.sections["statement_valid"]]
    need = {
        "app_id length": ({len(s.app_id) for s in got}, {1, 27, 128}),
        "amount_atomic": ({s.amount_atomic for s in got}, {1, 420000000000, U64_MAX}),
        "output_index": ({s.output_index for s in got}, {0, U32_MAX}),
        "confirmations_required": ({s.confirmations_required for s in got}, {1, 1000}),
        "xmr_network": ({s.xmr_network for s in got}, {0, 1, 2, 3}),
        "deposit_height": ({s.deposit_height for s in got}, {1, U64_MAX}),
        "not_after_lez_height": ({s.not_after_lez_height for s in got}, {0, U64_MAX}),
    }
    for what, (have, want) in need.items():
        assert want <= have, (what, want - have)
    for ch in ".-_":
        assert any(ch in s.app_id for s in got), ch
    sizes = {len(bytes.fromhex(e["bytes"])) for e in v.sections["statement_valid"]}
    assert {238, 365} <= sizes


# =============================================================================
# statement_invalid
# =============================================================================


def gen_statement_invalid(v: Vectors) -> None:
    def add(name, data, expected, *, fixed=None, second=None):
        name = "stmt-invalid-" + name
        expect_error(lambda: ref.decode_statement(data), expected, name)
        if fixed is not None:
            # First-error-wins: repairing the first failing rule exposes the second.
            expect_error(lambda: ref.decode_statement(fixed), second, name + " (repaired)")
        v.add("statement_invalid", {"name": name, "bytes": data.hex(), "error": expected})

    base = raw_statement(fields())
    header = u16(1) + AGREEMENT_1  # 34 bytes, up to the app_id length prefix

    # --- Truncated: empty input and truncation inside every field ---------------
    add("empty-input", b"", "Truncated")
    for label, f in (("", fields()), ("L128-", fields(app_id=APP_ID_128_ALL)), ("L1-", fields(app_id=b"a"))):
        data = raw_statement(f)
        for field, off, size in statement_layout(len(f["app_id"])):
            if label and field not in ("app_id", "xmr_network", "observer_set_id", "not_after_lez_height"):
                continue
            cuts = sorted({0, 1, size // 2, size - 1} & set(range(size)))
            for k in cuts:
                if off + k == 0:
                    continue  # the empty input, added above
                add(f"{label}truncated-{field}-{k}-of-{size}-bytes", data[: off + k], "Truncated")

    # --- BadVersion -------------------------------------------------------------
    for ver, tag in ((0, "0"), (2, "2"), (256, "256-big-endian-1"), (65535, "65535")):
        add(f"version-{tag}", raw_statement(fields(version=ver)), "BadVersion")

    # --- BadAppIdLength (the length is checked before testing remaining bytes) ---
    add("app-id-length-0", raw_statement(fields(app_id=b"")), "BadAppIdLength")
    add("app-id-length-129", raw_statement(fields(app_id=b"a" * 129)), "BadAppIdLength")
    add("app-id-length-65535", raw_statement(fields(), app_len=65535), "BadAppIdLength")
    add("app-id-length-256-big-endian-1", raw_statement(fields(), app_len=256), "BadAppIdLength")
    # Lengths are UTF-8 byte lengths: 100 x U+00E9 is 200 bytes, 65 of them 130.
    add("app-id-length-200-bytes-e-acute-x100", raw_statement(fields(app_id="é" * 100)), "BadAppIdLength")
    add("app-id-length-130-bytes-e-acute-x65", raw_statement(fields(app_id="é" * 65)), "BadAppIdLength")

    # --- L larger than the remaining bytes --------------------------------------
    add("app-id-length-128-only-127-bytes-remain", header + u16(128) + APP_ID_128_ALL[:127], "Truncated")
    add("app-id-length-100-only-3-bytes-remain", header + u16(100) + b"abc", "Truncated")
    add("app-id-length-27-nothing-follows", header + u16(27), "Truncated")

    # --- length prefix that disagrees with the app_id actually present ----------
    # L = 26: app_id 'logos.xmr_attestation.pilo', then 't' (0x74) is read as network.
    add("app-id-length-understated-shifts-fields", raw_statement(fields(), app_len=26), "UnknownNetwork")
    # L = 28: the network byte 0x01 is read as the 28th app_id byte.
    add("app-id-length-overstated-reads-binary", raw_statement(fields(), app_len=28), "BadAppIdChars")

    # --- BadAppIdChars ------------------------------------------------------------
    bad_ids = [
        ("uppercase-single", b"A"),
        ("uppercase-middle", b"logos.Xmr"),
        ("uppercase-all", b"APP"),
        ("uppercase-last-of-128", APP_ID_128_ALL[:-1] + b"Z"),
        ("space", b"app id"),
        ("byte-0x80", b"app\x80"),
        ("byte-0xff", b"app\xff"),
        ("utf8-e-acute", "café".encode("utf-8")),
        ("leading-byte-0xc3", "éapp".encode("utf-8")),
        ("leading-dot", b".app"),
        ("leading-hyphen", b"-app"),
        ("leading-underscore", b"_app"),
        ("only-dot", b"."),
        ("only-hyphen", b"-"),
        ("only-underscore", b"_"),
        ("trailing-newline", b"app\n"),
        ("leading-newline", b"\napp"),
        ("nul-byte", b"app\x00"),
        ("tab", b"app\tx"),
        ("plus-0x2b", b"app+x"),
        ("comma-0x2c", b"app,x"),
        ("slash-0x2f", b"app/x"),
        ("colon-0x3a", b"app:x"),
        ("at-0x40", b"app@x"),
        ("bracket-0x5b", b"app[x"),
        ("caret-0x5e", b"app^x"),
        ("backtick-0x60", b"app`x"),
        ("brace-0x7b", b"app{x"),
        ("tilde-0x7e", b"app~x"),
        ("del-0x7f", b"app\x7f"),
        # Revision 2, section 0: byte ranges, no end-of-line allowance.
        ("abc-then-newline-0x0a", b"abc\n"),
        ("newline-0x0a-then-abc", b"\nabc"),
        ("ab-then-nul-0x00", b"ab\x00"),
        ("e-acute-only-2-bytes", "é".encode("utf-8")),
        ("e-acute-x64-128-bytes", ("é" * 64).encode("utf-8")),
    ]
    for tag, app in bad_ids:
        add(f"app-id-chars-{tag}", raw_statement(fields(app_id=app)), "BadAppIdChars")

    # --- UnknownNetwork -----------------------------------------------------------
    for net in (4, 128, 255):
        add(f"network-{net}", raw_statement(fields(xmr_network=net)), "UnknownNetwork")

    # --- per-field rules ----------------------------------------------------------
    add("amount-zero", raw_statement(fields(amount_atomic=0)), "ZeroAmount")
    add("deposit-height-zero", raw_statement(fields(deposit_height=0)), "ZeroDepositHeight")
    for k, tag in ((0, "0"), (1001, "1001"), (0x0001000A, "65546-low-u16-is-10"), (U32_MAX, "max-u32")):
        add(f"confirmations-{tag}", raw_statement(fields(confirmations_required=k)), "BadConfirmations")
    for t, tag in ((1, "1"), (1 << 32, "2pow32-low-u32-is-0"), (1 << 56, "2pow56"), (U64_MAX, "max-u64")):
        add(f"unlock-time-{tag}", raw_statement(fields(unlock_time_required=t)), "NonZeroUnlockTime")

    # --- TrailingBytes ------------------------------------------------------------
    add("trailing-one-zero-byte", base + b"\x00", "TrailingBytes")
    add("trailing-one-ff-byte", base + b"\xff", "TrailingBytes")
    add("trailing-32-bytes", base + derive("trailing/32"), "TrailingBytes")
    add("trailing-two-statements-concatenated", base + base, "TrailingBytes")
    maximum = raw_statement(
        fields(
            app_id=APP_ID_128_MAX,
            xmr_network=3,
            amount_atomic=U64_MAX,
            output_index=U32_MAX,
            deposit_height=U64_MAX,
            confirmations_required=1000,
            not_after_lez_height=U64_MAX,
        )
    )
    add("trailing-366-bytes-maximum-plus-one", maximum + b"\x00", "TrailingBytes")

    # --- whole-buffer patterns ----------------------------------------------------
    add("all-zero-238-bytes", bytes(238), "BadVersion")
    add("all-ff-365-bytes", b"\xff" * 365, "BadVersion")
    add("version-1-then-236-zero-bytes", u16(1) + bytes(236), "BadAppIdLength")

    # --- first error wins: at least two rules fail, the earlier one is reported ---
    add("first-error-bad-version-then-truncated", u16(2), "BadVersion", fixed=u16(1), second="Truncated")
    add(
        "first-error-bad-version-and-zero-amount",
        raw_statement(fields(version=2, amount_atomic=0)),
        "BadVersion",
        fixed=raw_statement(fields(amount_atomic=0)),
        second="ZeroAmount",
    )
    every_rule = dict(
        app_id=b"BAD",
        xmr_network=7,
        amount_atomic=0,
        deposit_height=0,
        confirmations_required=0,
        unlock_time_required=5,
    )
    add(
        "first-error-every-rule-fails",
        raw_statement(fields(version=0, **every_rule), trailing=b"\x00"),
        "BadVersion",
        fixed=raw_statement(fields(**every_rule), trailing=b"\x00"),
        second="BadAppIdChars",
    )
    add(
        "first-error-every-rule-but-version-fails",
        raw_statement(fields(**every_rule), trailing=b"\x00"),
        "BadAppIdChars",
        fixed=raw_statement(fields(**dict(every_rule, app_id=b"ok")), trailing=b"\x00"),
        second="UnknownNetwork",
    )
    add(
        "first-error-app-id-length-0-then-end",
        header + u16(0),
        "BadAppIdLength",
        fixed=header + u16(27),
        second="Truncated",
    )
    add(
        "first-error-app-id-length-129-then-short",
        header + u16(129) + b"abc",
        "BadAppIdLength",
        fixed=header + u16(3) + b"abc",
        second="Truncated",
    )
    tail_after_app = base[field_end(fields(), "app_id") :]
    add(
        "first-error-truncated-app-id-beats-bad-chars",
        header + u16(10) + b"ABC",
        "Truncated",
        fixed=header + u16(10) + b"ABCDEFGHIJ" + tail_after_app,
        second="BadAppIdChars",
    )
    add(
        "first-error-bad-chars-and-unknown-network",
        raw_statement(fields(app_id=b"Bad", xmr_network=9)),
        "BadAppIdChars",
        fixed=raw_statement(fields(app_id=b"bad", xmr_network=9)),
        second="UnknownNetwork",
    )
    add(
        "first-error-unknown-network-and-zero-amount",
        raw_statement(fields(xmr_network=4, amount_atomic=0)),
        "UnknownNetwork",
        fixed=raw_statement(fields(amount_atomic=0)),
        second="ZeroAmount",
    )
    f_net4 = fields(xmr_network=4)
    add(
        "first-error-unknown-network-then-truncated",
        raw_statement(f_net4)[: field_end(f_net4, "xmr_network")],
        "UnknownNetwork",
        fixed=base[: field_end(fields(), "xmr_network")],
        second="Truncated",
    )
    add(
        "first-error-zero-amount-and-zero-height",
        raw_statement(fields(amount_atomic=0, deposit_height=0)),
        "ZeroAmount",
        fixed=raw_statement(fields(deposit_height=0)),
        second="ZeroDepositHeight",
    )
    f_amt0 = fields(amount_atomic=0)
    add(
        "first-error-zero-amount-then-truncated",
        raw_statement(f_amt0)[: field_end(f_amt0, "amount_atomic")],
        "ZeroAmount",
        fixed=base[: field_end(fields(), "amount_atomic")],
        second="Truncated",
    )
    add(
        "first-error-truncated-amount-beats-zero-amount",
        raw_statement(f_amt0)[: field_end(f_amt0, "amount_atomic") - 4],
        "Truncated",
        fixed=raw_statement(f_amt0),
        second="ZeroAmount",
    )
    add(
        "first-error-zero-height-and-bad-confirmations",
        raw_statement(fields(deposit_height=0, confirmations_required=0)),
        "ZeroDepositHeight",
        fixed=raw_statement(fields(confirmations_required=0)),
        second="BadConfirmations",
    )
    f_k0 = fields(confirmations_required=0)
    add(
        "first-error-bad-confirmations-then-truncated",
        raw_statement(f_k0)[: field_end(f_k0, "confirmations_required")],
        "BadConfirmations",
        fixed=base[: field_end(fields(), "confirmations_required")],
        second="Truncated",
    )
    add(
        "first-error-bad-confirmations-and-unlock-time",
        raw_statement(fields(confirmations_required=1001, unlock_time_required=1)),
        "BadConfirmations",
        fixed=raw_statement(fields(unlock_time_required=1)),
        second="NonZeroUnlockTime",
    )
    add(
        "first-error-unlock-time-and-trailing",
        raw_statement(fields(unlock_time_required=1), trailing=b"\x00"),
        "NonZeroUnlockTime",
        fixed=base + b"\x00",
        second="TrailingBytes",
    )
    f_unl = fields(unlock_time_required=1)
    add(
        "first-error-unlock-time-then-truncated",
        raw_statement(f_unl)[: field_end(f_unl, "observer_set_id") - 1],
        "NonZeroUnlockTime",
        fixed=base[: field_end(fields(), "observer_set_id") - 1],
        second="Truncated",
    )

    errors = {e["error"] for e in v.sections["statement_invalid"]}
    assert errors == set(ref.STATEMENT_ERRORS), set(ref.STATEMENT_ERRORS) ^ errors


# =============================================================================
# statement_encode_invalid (revision 2)
# =============================================================================


def gen_statement_encode_invalid(v: Vectors) -> None:
    def add(name, expected, over, *, repaired=None, then=None):
        name = "stmt-encode-invalid-" + name
        f = fields(**over)
        entry_fields = json_fields(f)
        st = ref.statement_from_json_fields(entry_fields)  # stage 1 passes
        expect_error(lambda: ref.encode_statement(st), expected, name)
        app = utf8(f["app_id"])
        if len(app) <= ref.U16_MAX:
            # The encoder reports the rule and error name the decoder applies.
            expect_error(lambda: ref.decode_statement(raw_statement(f)), expected, name + " (decoder)")
        if repaired is not None:
            st2 = ref.statement_from_json_fields(json_fields(fields(**dict(over, **repaired))))
            if then is None:
                ref.encode_statement(st2)
            else:
                expect_error(lambda: ref.encode_statement(st2), then, name + " (repaired)")
        v.add("statement_encode_invalid", {"name": name, "fields": entry_fields, "error": expected})

    # --- one rule at a time, in field order -------------------------------------------
    for ver, tag in ((0, "0"), (2, "2"), (256, "256"), (65535, "65535-max-u16")):
        add(f"version-{tag}", "BadVersion", dict(version=ver))

    add("app-id-empty", "BadAppIdLength", dict(app_id=""))
    add("app-id-129-bytes", "BadAppIdLength", dict(app_id="a" * 129))
    add("app-id-65537-bytes-u16-prefix-would-wrap-to-1", "BadAppIdLength", dict(app_id="a" * 65537))
    add("app-id-e-acute-x100-is-200-bytes", "BadAppIdLength", dict(app_id="é" * 100))
    add("app-id-e-acute-x65-is-130-bytes-65-chars", "BadAppIdLength", dict(app_id="é" * 65))
    add("app-id-emoji-x33-is-132-bytes-33-chars", "BadAppIdLength", dict(app_id="\U0001f600" * 33))
    add("app-id-129-uppercase-length-before-chars", "BadAppIdLength", dict(app_id="A" * 129))

    for tag, app in (
        ("abc-then-newline", "abc\n"),
        ("newline-then-abc", "\nabc"),
        ("ab-then-nul", "ab\x00"),
        ("e-acute-only-2-bytes", "é"),
        ("e-acute-x64-is-128-bytes", "é" * 64),
        ("emoji-x32-is-128-bytes", "\U0001f600" * 32),
        ("u0080-is-c2-80", "app\u0080"),
        ("fullwidth-a-u-ff41", "ａpp"),
        ("uppercase", "Logos.pilot"),
        ("uppercase-last-of-128", APP_ID_128_ALL[:-1].decode("ascii") + "Z"),
        ("space", "app id"),
        ("tab", "app\tx"),
        ("leading-dot", ".app"),
        ("leading-hyphen", "-app"),
        ("leading-underscore", "_app"),
        ("slash", "app/x"),
        ("del-0x7f", "app\x7f"),
    ):
        add(f"app-id-chars-{tag}", "BadAppIdChars", dict(app_id=app))

    for net, tag in ((4, "4"), (128, "128"), (255, "255-max-u8")):
        add(f"network-{tag}", "UnknownNetwork", dict(xmr_network=net))

    add("amount-0", "ZeroAmount", dict(amount_atomic=0))
    add("deposit-height-0", "ZeroDepositHeight", dict(deposit_height=0))
    for k, tag in ((0, "0"), (1001, "1001"), (0x0001000A, "65546-low-u16-is-10"), (U32_MAX, "max-u32")):
        add(f"confirmations-{tag}", "BadConfirmations", dict(confirmations_required=k))
    for t, tag in ((1, "1"), (1 << 32, "2pow32-low-u32-is-0"), (U64_MAX, "max-u64")):
        add(f"unlock-time-{tag}", "NonZeroUnlockTime", dict(unlock_time_required=t))

    # --- first error wins ---------------------------------------------------------------
    add(
        "first-error-version-2-and-amount-0",
        "BadVersion",
        dict(version=2, amount_atomic=0),
        repaired=dict(version=1),
        then="ZeroAmount",
    )
    add(
        "first-error-version-0-and-empty-app-id",
        "BadVersion",
        dict(version=0, app_id=""),
        repaired=dict(version=1),
        then="BadAppIdLength",
    )
    add(
        "first-error-network-4-and-bad-app-id-chars",
        "BadAppIdChars",
        dict(xmr_network=4, app_id="Bad"),
        repaired=dict(app_id="bad"),
        then="UnknownNetwork",
    )
    add(
        "first-error-network-4-and-empty-app-id",
        "BadAppIdLength",
        dict(xmr_network=4, app_id=""),
        repaired=dict(app_id="ok"),
        then="UnknownNetwork",
    )
    add(
        "first-error-network-4-and-app-id-e-acute",
        "BadAppIdChars",
        dict(xmr_network=4, app_id="é"),
        repaired=dict(app_id="e"),
        then="UnknownNetwork",
    )
    add(
        "first-error-network-255-and-app-id-abc-newline",
        "BadAppIdChars",
        dict(xmr_network=255, app_id="abc\n"),
        repaired=dict(app_id="abc"),
        then="UnknownNetwork",
    )
    add(
        "first-error-network-255-and-amount-0",
        "UnknownNetwork",
        dict(xmr_network=255, amount_atomic=0),
        repaired=dict(xmr_network=1),
        then="ZeroAmount",
    )
    add(
        "first-error-amount-0-and-height-0",
        "ZeroAmount",
        dict(amount_atomic=0, deposit_height=0),
        repaired=dict(amount_atomic=1),
        then="ZeroDepositHeight",
    )
    add(
        "first-error-height-0-and-confirmations-0",
        "ZeroDepositHeight",
        dict(deposit_height=0, confirmations_required=0),
        repaired=dict(deposit_height=1),
        then="BadConfirmations",
    )
    add(
        "first-error-confirmations-1001-and-unlock-1",
        "BadConfirmations",
        dict(confirmations_required=1001, unlock_time_required=1),
        repaired=dict(confirmations_required=10),
        then="NonZeroUnlockTime",
    )
    # Cascade: every rule fails; each step repairs the rule reported by the one before.
    broken = dict(
        version=2,
        app_id="",
        xmr_network=4,
        amount_atomic=0,
        deposit_height=0,
        confirmations_required=0,
        unlock_time_required=1,
    )
    steps = [
        ("1-every-rule-fails", "BadVersion", {}),
        ("2-version-repaired", "BadAppIdLength", dict(version=1)),
        ("3-app-id-length-repaired", "BadAppIdChars", dict(app_id="BAD")),
        ("4-app-id-chars-repaired", "UnknownNetwork", dict(app_id="ok")),
        ("5-network-repaired", "ZeroAmount", dict(xmr_network=1)),
        ("6-amount-repaired", "ZeroDepositHeight", dict(amount_atomic=1)),
        ("7-deposit-height-repaired", "BadConfirmations", dict(deposit_height=1)),
        ("8-confirmations-repaired", "NonZeroUnlockTime", dict(confirmations_required=10)),
    ]
    state = dict(broken)
    for tag, expected, repair in steps:
        state.update(repair)
        add(f"cascade-{tag}", expected, dict(state))
    state.update(unlock_time_required=0)
    ref.encode_statement(to_statement(fields(**state)))  # all repaired: encodes

    errors = {e["error"] for e in v.sections["statement_encode_invalid"]}
    assert errors == set(ref.STATEMENT_ENCODE_ERRORS), set(ref.STATEMENT_ENCODE_ERRORS) ^ errors


# =============================================================================
# statement_policy
# =============================================================================


def gen_statement_policy(v: Vectors) -> None:
    stagenet = ref.STAGENET_GENESIS_HASH
    mainnet = ref.MAINNET_GENESIS_HASH
    testnet = ref.TESTNET_GENESIS_HASH

    def flip_last_bit(h: bytes) -> bytes:
        return h[:31] + bytes([h[31] ^ 0x01])

    cases = [
        ("policy-stage-a-accepts-stagenet-typical", "stage_a", fields(), None),
        (
            "policy-stage-a-accepts-stagenet-maximum-values",
            "stage_a",
            fields(
                app_id=APP_ID_128_ALL,
                amount_atomic=U64_MAX,
                output_index=U32_MAX,
                deposit_height=U64_MAX,
                confirmations_required=1000,
                not_after_lez_height=U64_MAX,
            ),
            None,
        ),
        ("policy-stage-a-rejects-mainnet", "stage_a", fields(xmr_network=0, xmr_chain_id=mainnet), "PolicyNetwork"),
        (
            "policy-stage-a-rejects-network-0-with-stagenet-chain",
            "stage_a",
            fields(xmr_network=0),
            "PolicyNetwork",
        ),
        (
            "policy-stage-a-rejects-testnet",
            "stage_a",
            fields(xmr_network=2, xmr_chain_id=testnet),
            "PolicyNetwork",
        ),
        (
            "policy-stage-a-rejects-testnet-with-stagenet-chain",
            "stage_a",
            fields(xmr_network=2),
            "PolicyNetwork",
        ),
        ("policy-stage-a-rejects-regtest", "stage_a", fields(xmr_network=3, xmr_chain_id=mainnet), "PolicyNetwork"),
        (
            "policy-stage-a-rejects-regtest-with-stagenet-chain",
            "stage_a",
            fields(xmr_network=3),
            "PolicyNetwork",
        ),
        (
            "policy-stage-a-rejects-stagenet-with-mainnet-chain",
            "stage_a",
            fields(xmr_chain_id=mainnet),
            "PolicyChainId",
        ),
        (
            "policy-stage-a-rejects-stagenet-with-testnet-chain",
            "stage_a",
            fields(xmr_chain_id=testnet),
            "PolicyChainId",
        ),
        ("policy-stage-a-rejects-stagenet-with-zero-chain", "stage_a", fields(xmr_chain_id=ZERO32), "PolicyChainId"),
        (
            "policy-stage-a-rejects-stagenet-with-byte-reversed-chain",
            "stage_a",
            fields(xmr_chain_id=stagenet[::-1]),
            "PolicyChainId",
        ),
        (
            "policy-stage-a-rejects-stagenet-with-chain-last-bit-flipped",
            "stage_a",
            fields(xmr_chain_id=flip_last_bit(stagenet)),
            "PolicyChainId",
        ),
        (
            "policy-development-accepts-regtest-mainnet-genesis",
            "development",
            fields(xmr_network=3, xmr_chain_id=mainnet),
            None,
        ),
        (
            "policy-development-accepts-regtest-maximum-values",
            "development",
            fields(
                xmr_network=3,
                xmr_chain_id=mainnet,
                app_id=APP_ID_128_MAX,
                amount_atomic=U64_MAX,
                output_index=U32_MAX,
                deposit_height=U64_MAX,
                confirmations_required=1000,
                not_after_lez_height=U64_MAX,
            ),
            None,
        ),
        # Revision 2: the development policy also checks the chain id (mainnet genesis).
        (
            "policy-development-rejects-regtest-with-stagenet-chain",
            "development",
            fields(xmr_network=3),
            "PolicyChainId",
        ),
        (
            "policy-development-rejects-regtest-with-zero-chain",
            "development",
            fields(xmr_network=3, xmr_chain_id=ZERO32),
            "PolicyChainId",
        ),
        (
            "policy-development-rejects-regtest-with-testnet-chain",
            "development",
            fields(xmr_network=3, xmr_chain_id=testnet),
            "PolicyChainId",
        ),
        (
            "policy-development-rejects-regtest-with-mainnet-chain-last-bit-flipped",
            "development",
            fields(xmr_network=3, xmr_chain_id=flip_last_bit(mainnet)),
            "PolicyChainId",
        ),
        (
            "policy-development-rejects-regtest-with-byte-reversed-mainnet-chain",
            "development",
            fields(xmr_network=3, xmr_chain_id=mainnet[::-1]),
            "PolicyChainId",
        ),
        (
            "policy-development-rejects-mainnet",
            "development",
            fields(xmr_network=0, xmr_chain_id=mainnet),
            "PolicyNetwork",
        ),
        ("policy-development-rejects-stagenet", "development", fields(), "PolicyNetwork"),
        (
            "policy-development-rejects-stagenet-with-mainnet-chain",
            "development",
            fields(xmr_chain_id=mainnet),
            "PolicyNetwork",
        ),
        (
            "policy-development-rejects-testnet",
            "development",
            fields(xmr_network=2, xmr_chain_id=testnet),
            "PolicyNetwork",
        ),
        (
            "policy-development-rejects-testnet-with-mainnet-chain",
            "development",
            fields(xmr_network=2, xmr_chain_id=mainnet),
            "PolicyNetwork",
        ),
    ]
    for name, policy, f, expected in cases:
        st = to_statement(f)
        data = ref.encode_statement(st)
        assert ref.decode_statement(data) == st
        got = ref.policy_error(st, policy)
        assert got == expected, (name, got, expected)
        v.add("statement_policy", {"name": name, "bytes": data.hex(), "policy": policy, "error": expected})
    seen = {(e["policy"], e["error"]) for e in v.sections["statement_policy"]}
    assert {
        ("stage_a", None),
        ("stage_a", "PolicyNetwork"),
        ("stage_a", "PolicyChainId"),
        ("development", None),
        ("development", "PolicyNetwork"),
        ("development", "PolicyChainId"),
    } == seen


# =============================================================================
# address_valid / address_invalid
# =============================================================================


def synthetic_address(prefix: int, label: str) -> str:
    spend, view = monero_public_keys(label)
    return ref.encode_address(prefix, spend, view)


SYNTHETIC = {
    0: synthetic_address(18, "address/synthetic-mainnet"),
    1: synthetic_address(24, "address/synthetic-stagenet"),
    2: synthetic_address(53, "address/synthetic-testnet"),
    3: synthetic_address(18, "address/synthetic-regtest"),
}


def gen_address_valid(v: Vectors) -> None:
    nonpoint_spend = not_an_ed25519_point("address/not-a-point/spend")
    nonpoint_view = not_an_ed25519_point("address/not-a-point/view")
    nonpoint_addr = ref.encode_address(24, nonpoint_spend, nonpoint_view)
    # y = 2^255 - 19 (the field prime) and y = 2^255 - 1: non-canonical encodings
    # that strict Ed25519 parsers reject; the identity point is a point, but unusable.
    y_is_q = ((1 << 255) - 19).to_bytes(32, "little")
    identity = (1).to_bytes(32, "little")
    for key in (FF32, y_is_q, nonpoint_spend, nonpoint_view):
        assert not ed25519_is_point(key)
    assert ed25519_is_point(identity)
    cases = [
        ("addr-valid-real-stagenet-wallet-rpc", REAL_STAGENET_ADDRESS, 1, AGREEMENT_1),
        ("addr-valid-real-stagenet-zero-agreement", REAL_STAGENET_ADDRESS, 1, ZERO32),
        ("addr-valid-real-mainnet-donation", REAL_MAINNET_ADDRESS, 0, derive("agreement/address-mainnet")),
        ("addr-valid-real-mainnet-donation-as-regtest", REAL_MAINNET_ADDRESS, 3, derive("agreement/address-mainnet")),
        ("addr-valid-synthetic-mainnet", SYNTHETIC[0], 0, derive("agreement/address-synthetic-0")),
        ("addr-valid-synthetic-stagenet", SYNTHETIC[1], 1, derive("agreement/address-synthetic-1")),
        ("addr-valid-synthetic-testnet", SYNTHETIC[2], 2, derive("agreement/address-synthetic-2")),
        ("addr-valid-synthetic-regtest", SYNTHETIC[3], 3, derive("agreement/address-synthetic-3")),
        ("addr-valid-stagenet-keys-not-curve-points-unchecked", nonpoint_addr, 1, FF32),
        (
            "addr-valid-stagenet-keys-all-ff-not-canonical-points",
            ref.encode_address(24, FF32, FF32),
            1,
            derive("agreement/address-all-ff"),
        ),
        (
            "addr-valid-stagenet-key-y-equals-field-prime-not-canonical",
            ref.encode_address(24, y_is_q, nonpoint_view),
            1,
            derive("agreement/address-y-is-q"),
        ),
        (
            "addr-valid-mainnet-keys-identity-point-unchecked",
            ref.encode_address(18, identity, identity),
            0,
            derive("agreement/address-identity"),
        ),
    ]
    for name, address, network, agreement in cases:
        dec = ref.decode_address(address, network)
        assert dec.prefix == ref.STANDARD_ADDRESS_PREFIX[network]
        assert ref.base58_encode(dec.payload + dec.checksum) == address
        v.add(
            "address_valid",
            {
                "name": name,
                "address": address,
                "network": network,
                "prefix": dec.prefix,
                "spend_public_key": dec.spend_public_key.hex(),
                "view_public_key": dec.view_public_key.hex(),
                "agreement_id": agreement.hex(),
                "payload": dec.payload.hex(),
                "recipient_commitment": ref.recipient_commitment(agreement, dec.payload).hex(),
            },
        )
    assert {e["network"] for e in v.sections["address_valid"]} == {0, 1, 2, 3}


def gen_address_invalid(v: Vectors) -> None:
    def add(name, address, network, expected):
        name = "addr-invalid-" + name
        expect_error(lambda: ref.decode_address(address, network), expected, name)
        v.add("address_invalid", {"name": name, "address": address, "network": network, "error": expected})

    a = REAL_STAGENET_ADDRESS
    data = ref.base58_decode(a)
    assert len(a) == 95 and len(data) == 69
    payload, checksum = data[:65], data[65:]

    def with_checksum(pl: bytes) -> str:
        return ref.base58_encode(pl + ref.keccak256(pl)[:4])

    def replace_at(s: str, i: int, ch: str) -> str:
        return s[:i] + ch + s[i + 1 :]

    # --- BadBase58: characters outside the alphabet (length kept at 95) ----------
    for tag, ch in (
        ("zero", "0"),
        ("capital-o", "O"),
        ("capital-i", "I"),
        ("lowercase-l", "l"),
        ("plus", "+"),
        ("slash", "/"),
        ("space", " "),
        ("e-acute-non-ascii", "é"),
    ):
        add(f"bad-char-{tag}", replace_at(a, 10, ch), 1, "BadBase58")
    add("bad-char-last-position", replace_at(a, 94, "0"), 1, "BadBase58")
    add("leading-space", " " + a, 1, "BadBase58")
    add("trailing-space", a + " ", 1, "BadBase58")
    add("trailing-newline", a + "\n", 1, "BadBase58")
    # Byte length (UTF-8) decides the block split; non-ASCII bytes are outside the alphabet.
    add("non-ascii-e-acute-alone-2-bytes", "é", 1, "BadBase58")
    add("non-ascii-euro-sign-makes-97-bytes", replace_at(a, 10, "€"), 1, "BadBase58")
    add("non-ascii-fullwidth-digit-5", replace_at(a, 10, "５"), 1, "BadBase58")

    # --- BadBase58: encoded lengths matching no block sequence (len % 11 in 1, 4, 8)
    add("impossible-length-1", "1", 1, "BadBase58")
    add("impossible-length-4", "1111", 1, "BadBase58")
    add("impossible-length-8", "11111111", 1, "BadBase58")
    add("impossible-length-89", a[:89], 1, "BadBase58")
    add("impossible-length-92", a[:92], 1, "BadBase58")
    add("impossible-length-96", a + "1", 1, "BadBase58")

    # --- BadBase58: block value does not fit its byte size -------------------------
    add("overflow-first-full-block", "z" * 11 + a[11:], 1, "BadBase58")
    add("overflow-final-5-byte-block", a[:88] + "z" * 7, 1, "BadBase58")
    add("overflow-full-block-2pow64", "jpXCZedGfVR", 1, "BadBase58")
    add("overflow-1-byte-block-256", "5R", 1, "BadBase58")
    add("overflow-1-byte-block-zz", "zz", 1, "BadBase58")

    # --- BadAddressLength: valid Base58 of the wrong size ----------------------------
    add("empty-string-decodes-to-0-bytes", "", 1, "BadAddressLength")
    add("one-zero-byte", "11", 1, "BadAddressLength")
    add("65-byte-payload-without-checksum", ref.base58_encode(payload), 1, "BadAddressLength")
    add("68-bytes", ref.base58_encode(data[:68]), 1, "BadAddressLength")
    add("70-bytes", ref.base58_encode(data + b"\x00"), 1, "BadAddressLength")
    spend, view = monero_public_keys("address/integrated-stagenet")
    integrated = with_checksum(bytes([25]) + spend + view + derive("address/payment-id")[:8])
    assert len(integrated) == 106
    add("integrated-address-stagenet-77-bytes", integrated, 1, "BadAddressLength")
    spend_m, view_m = monero_public_keys("address/integrated-mainnet")
    integrated_m = with_checksum(bytes([19]) + spend_m + view_m + derive("address/payment-id-m")[:8])
    add("integrated-address-mainnet-77-bytes", integrated_m, 0, "BadAddressLength")
    # first error wins: integrated length and a broken checksum -> length reported
    broken = bytearray(ref.base58_decode(integrated))
    broken[-1] ^= 0x01
    add("first-error-integrated-length-beats-bad-checksum", ref.base58_encode(bytes(broken)), 1, "BadAddressLength")

    # --- BadChecksum ------------------------------------------------------------------
    def flipped(index: int, mask: int) -> str:
        d = bytearray(data)
        d[index] ^= mask
        return ref.base58_encode(bytes(d))

    add("checksum-last-bit-flipped", flipped(68, 0x01), 1, "BadChecksum")
    add("spend-key-bit-flipped", flipped(1, 0x80), 1, "BadChecksum")
    add("view-key-bit-flipped", flipped(64, 0x01), 1, "BadChecksum")
    add(
        "checksum-is-fips-sha3-256",
        ref.base58_encode(payload + hashlib.sha3_256(payload).digest()[:4]),
        1,
        "BadChecksum",
    )
    add(
        "checksum-over-keys-without-prefix",
        ref.base58_encode(payload + ref.keccak256(payload[1:])[:4]),
        1,
        "BadChecksum",
    )
    add("checksum-is-sha256", ref.base58_encode(payload + hashlib.sha256(payload).digest()[:4]), 1, "BadChecksum")
    add("all-ones-string-69-zero-bytes", "1" * 95, 1, "BadChecksum")
    # No case folding: one letter with its case swapped is another valid digit.
    pos = 20
    assert a[pos].swapcase() in ref.BASE58_ALPHABET and a[pos].swapcase() != a[pos]
    add("case-of-one-letter-swapped", replace_at(a, pos, a[pos].swapcase()), 1, "BadChecksum")
    # first error wins: prefix changed (wrong prefix) without fixing the checksum
    d = bytearray(data)
    d[0] = 25
    add("first-error-bad-checksum-beats-wrong-prefix", ref.base58_encode(bytes(d)), 1, "BadChecksum")

    # --- WrongAddressPrefix ---------------------------------------------------------
    add("real-stagenet-expected-mainnet", a, 0, "WrongAddressPrefix")
    add("real-stagenet-expected-testnet", a, 2, "WrongAddressPrefix")
    add("real-stagenet-expected-regtest", a, 3, "WrongAddressPrefix")
    add("real-mainnet-expected-stagenet", REAL_MAINNET_ADDRESS, 1, "WrongAddressPrefix")
    add("real-mainnet-expected-testnet", REAL_MAINNET_ADDRESS, 2, "WrongAddressPrefix")
    add("synthetic-testnet-expected-stagenet", SYNTHETIC[2], 1, "WrongAddressPrefix")
    add("synthetic-mainnet-expected-testnet", SYNTHETIC[0], 2, "WrongAddressPrefix")
    add("synthetic-regtest-expected-stagenet", SYNTHETIC[3], 1, "WrongAddressPrefix")
    for prefix, network, tag in (
        (36, 1, "stagenet-subaddress-prefix-36"),
        (42, 0, "mainnet-subaddress-prefix-42"),
        (63, 2, "testnet-subaddress-prefix-63"),
        (25, 1, "stagenet-integrated-prefix-25-at-standard-length"),
        (19, 0, "mainnet-integrated-prefix-19-at-standard-length"),
        (0, 1, "prefix-0"),
        (0x98, 1, "prefix-byte-0x98-not-parsed-as-varint"),
        (0xFF, 1, "prefix-byte-0xff"),
    ):
        s, w = monero_public_keys(f"address/{tag}")
        add(tag, with_checksum(bytes([prefix]) + s + w), network, "WrongAddressPrefix")

    errors = {e["error"] for e in v.sections["address_invalid"]}
    assert errors == set(ref.ADDRESS_ERRORS), errors
    texts = {e["address"] for e in v.sections["address_invalid"]}
    assert {"1", "1111", "11", "5R", ""} <= texts


# =============================================================================
# registry_valid / registry_invalid / registry_encode_invalid
# =============================================================================


def raw_registry(records, *, version=1, t=3, n=None, epoch=1, trailing=b"") -> bytes:
    """Section 5.1 layout without validation.  A record is raw bytes or
    (observer_id, public_key) or (observer_id, public_key, id_len)."""
    out = bytearray(u16(version))
    out.append(t)
    out.append(len(records) if n is None else n)
    for rec in records:
        if isinstance(rec, (bytes, bytearray)):
            out += rec
        else:
            oid, pk = utf8(rec[0]), rec[1]
            out.append(rec[2] if len(rec) > 2 else len(oid))
            out += oid + pk
    out += u64(epoch) + trailing
    return bytes(out)


PILOT_RECORDS = [(oid.encode(), PILOT_PUBKEYS[oid]) for oid in PILOT_IDS]


def gen_registry_valid(v: Vectors) -> None:
    def add(name, threshold, observers, epoch):
        data = ref.encode_registry(threshold, observers, epoch)
        reg = ref.decode_registry(data)
        assert reg.threshold == threshold and reg.set_epoch == epoch
        assert 2 * threshold > len(observers) >= threshold
        assert [(r.observer_id, r.public_key) for r in reg.observers] == sorted(
            observers, key=lambda o: (o[0].encode(), o[1])
        )
        v.add(
            "registry_valid",
            {
                "name": name,
                "threshold": threshold,
                "set_epoch": str(epoch),
                "observers": [{"observer_id": oid, "public_key": pk.hex()} for oid, pk in observers],
                "bytes": data.hex(),
                "observer_set_id": ref.observer_set_id(data).hex(),
            },
        )
        return data

    pilot = [(oid, PILOT_PUBKEYS[oid]) for oid in PILOT_IDS]
    unsorted = [pilot[2], pilot[0], pilot[4], pilot[1], pilot[3]]
    d1 = add("reg-valid-pilot-n5-t3-unsorted-input-epoch-1", 3, unsorted, 1)
    assert d1 == PILOT_REGISTRY
    d2 = add("reg-valid-pilot-n5-t3-sorted-input-epoch-1", 3, pilot, 1)
    assert d1 == d2
    add("reg-valid-pilot-n5-t3-epoch-0", 3, pilot, 0)
    add("reg-valid-pilot-n5-t3-epoch-max-u64", 3, list(reversed(pilot)), U64_MAX)
    add("reg-valid-pilot-n5-t5", 5, pilot, 1)
    add("reg-valid-pilot-n5-t4", 4, [pilot[4], pilot[3], pilot[0], pilot[2], pilot[1]], 1)
    assert add("reg-valid-n1-t1", 1, SOLO, 0) == SOLO_REGISTRY
    add("reg-valid-n16-t11-reverse-input", 11, list(reversed(SIXTEEN)), 7)
    add("reg-valid-n16-t16", 16, SIXTEEN, 8)
    assert add("reg-valid-n16-t9-smallest-t-with-2t-above-16", 9, list(reversed(SIXTEEN)), 10) == SIXTEEN_T9_REGISTRY
    add("reg-valid-n4-t3-smallest-t-with-2t-above-4", 3, pilot[1:], 1)
    add("reg-valid-n3-t2", 2, [pilot[4], pilot[0], pilot[2]], 1)
    prefix_ids = ["obs-1", "o", "obs0", "obs", "obs_1", "obs.1", "obsa"]
    add(
        "reg-valid-id-prefixes-sort-first",
        4,
        [(oid, reg_key(f"prefix/{oid}")) for oid in prefix_ids],
        0x0102030405060708,
    )
    assert add("reg-valid-id-length-64-and-1", 2, list(PAIR), 2) == PAIR_REGISTRY
    add(
        "reg-valid-digit-ids-sort-before-letters",
        2,
        [("a", reg_key("digit/a")), ("9", reg_key("digit/9")), ("0", reg_key("digit/0"))],
        3,
    )
    g_x = int32(ref.SECP256K1_G[0])
    add(
        "reg-valid-key-is-generator-x",
        2,
        [("gen", g_x), ("other", reg_key("gen/other"))],
        4,
    )

    entries = v.sections["registry_valid"]
    assert {len(e["observers"]) for e in entries} >= {1, 2, 3, 4, 5, 16}
    assert {int(e["set_epoch"]) for e in entries} >= {0, U64_MAX}


def gen_registry_invalid(v: Vectors) -> None:
    def add(name, data, expected, *, fixed=None, second=None):
        name = "reg-invalid-" + name
        expect_error(lambda: ref.decode_registry(data), expected, name)
        if fixed is not None:
            expect_error(lambda: ref.decode_registry(fixed), second, name + " (repaired)")
        v.add("registry_invalid", {"name": name, "bytes": data.hex(), "error": expected})

    recs = PILOT_RECORDS
    good = raw_registry(recs)
    assert good == PILOT_REGISTRY
    k1, k2, k3 = recs[0][1], recs[1][1], recs[2][1]
    seventeen = [(f"obs-{i:02d}".encode(), reg_key(f"obs-{i:02d}")) for i in range(17)]

    # --- Truncated ------------------------------------------------------------------
    add("empty-input", b"", "Truncated")
    add("truncated-version-1-of-2-bytes", good[:1], "Truncated")
    add("truncated-before-threshold", good[:2], "Truncated")
    add("truncated-before-count", good[:3], "Truncated")
    add("truncated-before-first-record", good[:4], "Truncated")
    rec0 = 1 + len(recs[0][0]) + 32
    add("truncated-inside-first-observer-id", good[: 4 + 1 + 5], "Truncated")
    add("truncated-inside-first-public-key-1-of-32", good[: 4 + 1 + len(recs[0][0]) + 1], "Truncated")
    add("truncated-inside-first-public-key-31-of-32", good[: 4 + rec0 - 1], "Truncated")
    add("truncated-before-second-record", good[: 4 + rec0], "Truncated")
    add("truncated-before-set-epoch", good[:-8], "Truncated")
    add("truncated-inside-set-epoch-7-of-8", good[:-1], "Truncated")
    add("truncated-inside-last-public-key", good[:-9], "Truncated")

    # --- count disagreeing with the records present ----------------------------------
    # n = 5 with 4 records: the 8 epoch bytes are read as record 5.
    add("count-5-but-4-records-epoch-1", raw_registry(recs[:4], n=5, epoch=1), "BadObserverIdChars")
    add("count-5-but-4-records-epoch-0", raw_registry(recs[:4], n=5, epoch=0), "BadObserverIdLength")
    # n = 4 with 5 records: record 5's first 8 bytes become the epoch.
    add("count-4-but-5-records", raw_registry(recs, n=4), "TrailingBytes")

    # --- TrailingBytes ----------------------------------------------------------------
    add("trailing-one-zero-byte", good + b"\x00", "TrailingBytes")
    add("trailing-registry-twice", good + good, "TrailingBytes")

    # --- BadRegistryVersion -------------------------------------------------------------
    for ver, tag in ((0, "0"), (2, "2"), (256, "256-big-endian-1"), (65535, "65535")):
        add(f"version-{tag}", raw_registry(recs, version=ver), "BadRegistryVersion")

    # --- BadThreshold ---------------------------------------------------------------------
    add("threshold-0", raw_registry(recs, t=0), "BadThreshold")
    add("threshold-6-of-5", raw_registry(recs, t=6), "BadThreshold")
    add("threshold-17-of-16", raw_registry(seventeen[:16], t=17), "BadThreshold")
    add("threshold-255-of-1", raw_registry(recs[:1], t=255), "BadThreshold")
    # Revision 2: 2t > n, so any two quorums share an observer.
    add("threshold-1-of-2-2t-equals-n", raw_registry(recs[:2], t=1), "BadThreshold")
    add("threshold-2-of-4-2t-equals-n", raw_registry(recs[:4], t=2), "BadThreshold")
    add("threshold-2-of-5", raw_registry(recs, t=2), "BadThreshold")
    add("threshold-1-of-5-pilot", raw_registry(recs, t=1), "BadThreshold")
    add("threshold-8-of-16-2t-equals-n", raw_registry(seventeen[:16], t=8, epoch=8), "BadThreshold")
    add("threshold-1-of-16", raw_registry(seventeen[:16], t=1, epoch=9), "BadThreshold")

    # --- BadObserverCount -------------------------------------------------------------------
    add("count-0", raw_registry([], t=1), "BadObserverCount")
    add("count-17", raw_registry(seventeen, t=3), "BadObserverCount")
    add("count-255", raw_registry(recs, t=3, n=255), "BadObserverCount")

    # --- BadObserverIdLength ------------------------------------------------------------------
    add("id-length-0-first-record", raw_registry([(b"", k1)] + recs[1:]), "BadObserverIdLength")
    add(
        "id-length-65",
        raw_registry([(b"a" * 65, k1)] + recs[1:]),
        "BadObserverIdLength",
    )
    add("id-length-255", raw_registry([(b"a" * 255, k1)] + recs[1:]), "BadObserverIdLength")
    add("id-length-0-third-record", raw_registry(recs[:2] + [(b"", k3)] + recs[3:]), "BadObserverIdLength")
    add(
        "id-length-66-e-acute-x33",
        raw_registry([("é" * 33, k1)] + recs[1:]),
        "BadObserverIdLength",
    )

    # --- BadObserverIdChars ----------------------------------------------------------------------
    for tag, oid in (
        ("uppercase", b"Observer-1"),
        ("space", b"observer 1"),
        ("byte-0x80", b"observer\x80"),
        ("leading-dot", b".observer"),
        ("leading-hyphen", b"-observer"),
        ("leading-underscore", b"_observer"),
        ("trailing-newline", b"observer\n"),
        ("slash", b"observer/1"),
        ("colon", b"observer:1"),
        ("utf8-e-acute", "observé".encode("utf-8")),
        # Revision 2, section 0: byte ranges, no end-of-line allowance.
        ("abc-then-newline-0x0a", b"abc\n"),
        ("newline-0x0a-then-abc", b"\nabc"),
        ("ab-then-nul-0x00", b"ab\x00"),
        ("e-acute-x32-64-bytes", ("é" * 32).encode("utf-8")),
    ):
        add(f"id-chars-{tag}", raw_registry([(oid, k1)] + recs[1:]), "BadObserverIdChars")
    add(
        "id-chars-second-record-uppercase",
        raw_registry([recs[0], (b"OBSERVER-2", k2)] + recs[2:]),
        "BadObserverIdChars",
    )

    # --- ObserverIdsNotStrictlyIncreasing ------------------------------------------------------------
    add("ids-duplicate", raw_registry([recs[0], (b"observer-1", k2)] + recs[2:]), "ObserverIdsNotStrictlyIncreasing")
    add("ids-decreasing", raw_registry([recs[1], recs[0]] + recs[2:]), "ObserverIdsNotStrictlyIncreasing")
    # Two-record registries use t = 2 (revision 2: 2t > n).
    add(
        "ids-longer-before-its-prefix",
        raw_registry([(b"obs-1", k1), (b"obs", k2)], t=2),
        "ObserverIdsNotStrictlyIncreasing",
    )
    add(
        "ids-digit-after-hyphen-order",
        raw_registry([(b"obs0", k1), (b"obs-1", k2)], t=2),
        "ObserverIdsNotStrictlyIncreasing",
    )
    add(
        "ids-dot-after-hyphen-order",
        raw_registry([(b"obs.1", k1), (b"obs-1", k2)], t=2),
        "ObserverIdsNotStrictlyIncreasing",
    )
    add(
        "ids-letter-before-digit",
        raw_registry([(b"a", k1), (b"9", k2)], t=2),
        "ObserverIdsNotStrictlyIncreasing",
    )
    add(
        "ids-underscore-after-letter",
        raw_registry([(b"obsa", k1), (b"obs_", k2)], t=2),
        "ObserverIdsNotStrictlyIncreasing",
    )
    add(
        "ids-equal-with-same-key",
        raw_registry([(b"obs", k1), (b"obs", k1)], t=2),
        "ObserverIdsNotStrictlyIncreasing",
    )

    # --- InvalidPublicKey ------------------------------------------------------------------------------
    bip340_not_on_curve = bytes.fromhex("eefdea4cdb677750a420fee807eacf21eb9898ae79b9768766e4faa04a2d4a34")
    for tag, key in (
        ("x-equals-p", int32(P)),
        ("x-equals-p-plus-1", int32(P + 1)),
        ("x-max-2pow256-minus-1", FF32),
        ("x-zero-not-on-curve", ZERO32),
        ("x-5-not-on-curve", int32(5)),
        ("bip340-vector-5-not-on-curve", bip340_not_on_curve),
        ("derived-x-not-on-curve", not_a_secp256k1_x("registry/not-on-curve")),
    ):
        assert not ref.is_valid_xonly_pubkey(key)
        add(f"public-key-{tag}", raw_registry([(b"observer-1", key)] + recs[1:]), "InvalidPublicKey")
    add(
        "public-key-third-record-x-equals-p",
        raw_registry(recs[:2] + [(b"observer-3", int32(P))] + recs[3:]),
        "InvalidPublicKey",
    )

    # --- DuplicatePublicKey ----------------------------------------------------------------------------
    add(
        "duplicate-key-second-record",
        raw_registry([recs[0], (b"observer-2", k1)] + recs[2:]),
        "DuplicatePublicKey",
    )
    add(
        "duplicate-key-last-record-repeats-first",
        raw_registry(recs[:4] + [(b"observer-5", k1)]),
        "DuplicatePublicKey",
    )

    # --- first error wins ---------------------------------------------------------------------------------
    add(
        "first-error-bad-version-and-threshold-0",
        raw_registry(recs, version=2, t=0),
        "BadRegistryVersion",
        fixed=raw_registry(recs, t=0),
        second="BadThreshold",
    )
    add(
        "first-error-threshold-0-and-count-0",
        raw_registry([], t=0),
        "BadThreshold",
        fixed=raw_registry([], t=1),
        second="BadObserverCount",
    )
    add(
        "first-error-threshold-0-beats-count-17",
        raw_registry(seventeen, t=0),
        "BadThreshold",
        fixed=raw_registry(seventeen, t=9),
        second="BadObserverCount",
    )
    add(
        "first-error-threshold-0-then-truncated",
        u16(1) + b"\x00",
        "BadThreshold",
        fixed=u16(1) + b"\x03",
        second="Truncated",
    )
    add(
        "first-error-count-17-beats-threshold-20",
        raw_registry(seventeen, t=20),
        "BadObserverCount",
        fixed=raw_registry(seventeen, t=20, n=16),
        second="BadThreshold",
    )
    add(
        "first-error-count-17-beats-2t-not-above-n",
        raw_registry(seventeen, t=1),
        "BadObserverCount",
        fixed=raw_registry(seventeen[:16], t=1),
        second="BadThreshold",
    )
    add(
        "first-error-2t-not-above-n-then-truncated",
        u16(1) + b"\x01\x02",
        "BadThreshold",
        fixed=u16(1) + b"\x02\x02",
        second="Truncated",
    )
    add(
        "first-error-2t-not-above-n-beats-bad-id-chars",
        raw_registry([(b"Observer-1", k1), recs[1]], t=1),
        "BadThreshold",
        fixed=raw_registry([(b"Observer-1", k1), recs[1]], t=2),
        second="BadObserverIdChars",
    )
    add(
        "first-error-2t-not-above-n-beats-invalid-key",
        raw_registry([(b"observer-1", int32(P))] + recs[1:], t=2),
        "BadThreshold",
        fixed=raw_registry([(b"observer-1", int32(P))] + recs[1:], t=3),
        second="InvalidPublicKey",
    )
    add(
        "first-error-count-0-then-truncated",
        u16(1) + b"\x01\x00",
        "BadObserverCount",
        fixed=u16(1) + b"\x01\x01",
        second="Truncated",
    )
    add(
        "first-error-id-length-0-then-truncated",
        u16(1) + b"\x01\x01\x00",
        "BadObserverIdLength",
        fixed=u16(1) + b"\x01\x01\x0a",
        second="Truncated",
    )
    add(
        "first-error-id-length-65-only-3-bytes-follow",
        u16(1) + b"\x01\x01" + bytes([65]) + b"abc",
        "BadObserverIdLength",
        fixed=u16(1) + b"\x01\x01" + bytes([3]) + b"abc",
        second="Truncated",
    )
    add(
        "first-error-truncated-id-beats-bad-chars",
        u16(1) + b"\x01\x01" + bytes([10]) + b"ABC",
        "Truncated",
        fixed=raw_registry([(b"ABCDEFGHIJ", k1)], t=1),
        second="BadObserverIdChars",
    )
    add(
        "first-error-bad-chars-beats-not-increasing",
        raw_registry([recs[1], (b"Observer-1", k1)] + recs[2:]),
        "BadObserverIdChars",
        fixed=raw_registry([recs[1], (b"observer-1", k1)] + recs[2:]),
        second="ObserverIdsNotStrictlyIncreasing",
    )
    add(
        "first-error-bad-chars-then-truncated-key",
        u16(1) + b"\x01\x01" + bytes([10]) + b"Observer-1" + k1[:5],
        "BadObserverIdChars",
        fixed=u16(1) + b"\x01\x01" + bytes([10]) + b"observer-1" + k1[:5],
        second="Truncated",
    )
    add(
        "first-error-not-increasing-beats-invalid-key",
        raw_registry([recs[1], (b"observer-1", int32(P))] + recs[2:]),
        "ObserverIdsNotStrictlyIncreasing",
        fixed=raw_registry([recs[1], (b"observer-3", int32(P))] + recs[3:]),
        second="InvalidPublicKey",
    )
    add(
        "first-error-invalid-key-then-trailing",
        raw_registry([(b"observer-1", int32(5))] + recs[1:], trailing=b"\x00"),
        "InvalidPublicKey",
        fixed=good + b"\x00",
        second="TrailingBytes",
    )
    dup = raw_registry([recs[0], (b"observer-2", k1)] + recs[2:])
    add(
        "first-error-duplicate-key-then-truncated-epoch",
        dup[:-3],
        "DuplicatePublicKey",
        fixed=good[:-3],
        second="Truncated",
    )
    add(
        "first-error-duplicate-key-and-trailing",
        dup + b"\x00",
        "DuplicatePublicKey",
        fixed=good + b"\x00",
        second="TrailingBytes",
    )
    add(
        "first-error-id-length-0-beats-later-invalid-key",
        raw_registry(recs[:2] + [(b"", k3), (b"observer-4", int32(P))] + recs[4:]),
        "BadObserverIdLength",
        fixed=raw_registry(recs[:2] + [(b"observer-3", k3), (b"observer-4", int32(P))] + recs[4:]),
        second="InvalidPublicKey",
    )

    errors = {e["error"] for e in v.sections["registry_invalid"]}
    assert errors == set(ref.REGISTRY_ERRORS), set(ref.REGISTRY_ERRORS) ^ errors


def gen_registry_encode_invalid(v: Vectors) -> None:
    def add(name, threshold, observers, epoch, expected):
        name = "reg-encode-invalid-" + name
        expect_error(lambda: ref.encode_registry(threshold, observers, epoch), expected, name)
        entry = {
            "name": name,
            "threshold": threshold,
            "set_epoch": str(epoch),
            "observers": [{"observer_id": oid, "public_key": pk.hex()} for oid, pk in observers],
            "error": expected,
        }
        # Stage 1 (JSON forms) passes and gives back exactly these inputs.
        assert ref.json_u8(entry["threshold"], "threshold") == threshold
        assert ref.json_u64(entry["set_epoch"], "set_epoch") == epoch
        assert ref.observers_from_json(entry["observers"]) == list(observers)
        v.add("registry_encode_invalid", entry)

    pilot = [(oid, PILOT_PUBKEYS[oid]) for oid in PILOT_IDS]
    k1, k2 = PILOT_PUBKEYS["observer-1"], PILOT_PUBKEYS["observer-2"]
    seventeen = [(f"obs-{i:02d}", reg_key(f"obs-{i:02d}")) for i in range(17)]
    x5, xp = int32(5), int32(P)
    assert not ref.is_valid_xonly_pubkey(x5) and not ref.is_valid_xonly_pubkey(FF32)

    # --- BadThreshold: t = 0 (checked before n) ------------------------------------------
    add("threshold-0", 0, pilot, 1, "BadThreshold")
    add("threshold-0-no-observers", 0, [], 1, "BadThreshold")
    add("threshold-0-17-observers", 0, seventeen, 1, "BadThreshold")
    # --- BadObserverCount ----------------------------------------------------------------
    add("no-observers", 1, [], 1, "BadObserverCount")
    add("17-observers", 9, seventeen, 1, "BadObserverCount")
    add("17-observers-beats-threshold-20", 20, seventeen, 1, "BadObserverCount")
    two_fifty_seven = [(f"o{i:03d}", reg_key(f"count-257/{i}")) for i in range(257)]
    add("257-observers-u8-count-would-wrap-to-1", 1, two_fifty_seven, 1, "BadObserverCount")
    # --- BadThreshold: t > n, then 2t <= n --------------------------------------------------
    add("threshold-6-of-5", 6, pilot, 1, "BadThreshold")
    add("threshold-255-of-1", 255, SOLO, 1, "BadThreshold")
    add("pilot-n5-t1-2t-not-above-n", 1, pilot, 1, "BadThreshold")
    add("pilot-n5-t2-2t-not-above-n", 2, list(reversed(pilot)), 1, "BadThreshold")
    add("n2-t1-2t-equals-n", 1, pilot[:2], 1, "BadThreshold")
    add("n4-t2-2t-equals-n", 2, pilot[:4], 1, "BadThreshold")
    add("n16-t1-2t-not-above-n", 1, SIXTEEN[8:] + SIXTEEN[:8], 9, "BadThreshold")
    add("n16-t8-2t-equals-n", 8, SIXTEEN, 8, "BadThreshold")
    add("2t-not-above-n-beats-invalid-key", 1, [("observer-1", x5), ("observer-2", k2)], 1, "BadThreshold")
    add("2t-not-above-n-beats-bad-id", 2, [("Observer-1", k1)] + pilot[1:4], 1, "BadThreshold")

    # --- BadObserverIdLength (UTF-8 bytes; over 255 too) ---------------------------------
    add("id-empty", 3, [("", k1)] + pilot[1:], 1, "BadObserverIdLength")
    add("id-65-bytes", 3, [("a" * 65, k1)] + pilot[1:], 1, "BadObserverIdLength")
    add("id-257-bytes-u8-prefix-would-wrap-to-1", 3, [("a" * 257, k1)] + pilot[1:], 1, "BadObserverIdLength")
    add("id-e-acute-x33-is-66-bytes-33-chars", 3, [("é" * 33, k1)] + pilot[1:], 1, "BadObserverIdLength")

    # --- BadObserverIdChars --------------------------------------------------------------------
    for tag, oid in (
        ("abc-then-newline", "abc\n"),
        ("newline-then-abc", "\nabc"),
        ("ab-then-nul", "ab\x00"),
        ("e-acute-only", "é"),
        ("e-acute-x32-is-64-bytes", "é" * 32),
        ("uppercase", "Observer-1"),
        ("space", "observer 1"),
        ("leading-hyphen", "-observer"),
        ("trailing-newline-on-registered-id", "observer-1\n"),
    ):
        add(f"id-chars-{tag}", 3, [(oid, k1)] + pilot[1:], 1, "BadObserverIdChars")

    # --- ObserverIdsNotStrictlyIncreasing --------------------------------------------------------
    add("same-id-twice-valid-keys", 2, [("obs", k1), ("obs", k2)], 1, "ObserverIdsNotStrictlyIncreasing")
    add("same-id-twice-valid-keys-other-order", 2, [("obs", k2), ("obs", k1)], 1, "ObserverIdsNotStrictlyIncreasing")
    add("same-id-and-same-key-twice", 2, [("obs", k1), ("obs", k1)], 1, "ObserverIdsNotStrictlyIncreasing")
    # Tie-break by public key: the error never depends on the input order.
    # x = 5 sorts before any valid key, so the invalid record is checked first.
    assert all(x5 < k for k in (k1, k2))
    add("tie-break-invalid-key-sorts-first-given-first", 2, [("obs", x5), ("obs", k1)], 1, "InvalidPublicKey")
    add("tie-break-invalid-key-sorts-first-given-second", 2, [("obs", k1), ("obs", x5)], 1, "InvalidPublicKey")
    # 0xff..ff sorts after any valid key: the equal id of the second record is reported.
    assert all(FF32 > k for k in (k1, k2))
    add(
        "tie-break-invalid-key-sorts-last-given-first",
        2,
        [("obs", FF32), ("obs", k1)],
        1,
        "ObserverIdsNotStrictlyIncreasing",
    )
    add(
        "tie-break-invalid-key-sorts-last-given-second",
        2,
        [("obs", k1), ("obs", FF32)],
        1,
        "ObserverIdsNotStrictlyIncreasing",
    )
    # The same inside the pilot set: n = 6, t = 4.
    k3 = PILOT_PUBKEYS["observer-3"]
    assert x5 < k3
    add(
        "tie-break-pilot-observer-3-twice-invalid-key-given-last",
        4,
        pilot + [("observer-3", x5)],
        1,
        "InvalidPublicKey",
    )
    add(
        "tie-break-pilot-observer-3-twice-invalid-key-given-first",
        4,
        [("observer-3", x5)] + pilot,
        1,
        "InvalidPublicKey",
    )

    # --- InvalidPublicKey --------------------------------------------------------------------------
    for tag, key in (("x-equals-p", xp), ("x-zero", ZERO32), ("x-5", x5), ("x-max", FF32)):
        add(f"public-key-{tag}", 3, [("observer-1", key)] + pilot[1:], 1, "InvalidPublicKey")

    # --- DuplicatePublicKey -------------------------------------------------------------------------
    add("duplicate-key", 3, [("observer-1", k1), ("observer-2", k1)] + pilot[2:], 1, "DuplicatePublicKey")
    add(
        "duplicate-key-given-unsorted",
        3,
        [pilot[4], ("observer-2", k1), pilot[2], ("observer-1", k1), pilot[3]],
        1,
        "DuplicatePublicKey",
    )

    # --- rules apply in sorted order, not input order ------------------------------------------------
    # "Observer-1" (0x4f) sorts before "observer-2" (0x6f): its bad id is reported first.
    add(
        "sorted-order-bad-id-sorts-before-invalid-key",
        2,
        [("observer-2", x5), ("Observer-1", k1)],
        1,
        "BadObserverIdChars",
    )
    # "zzz\n" sorts after "observer-1": the invalid key is reported first.
    add(
        "sorted-order-invalid-key-sorts-before-bad-id",
        2,
        [("zzz\n", k2), ("observer-1", x5)],
        1,
        "InvalidPublicKey",
    )
    add(
        "sorted-order-id-length-0-sorts-first",
        3,
        [pilot[0], pilot[1], ("observer-3", x5), ("", PILOT_PUBKEYS["observer-4"]), pilot[4]],
        1,
        "BadObserverIdLength",
    )

    errors = {e["error"] for e in v.sections["registry_encode_invalid"]}
    assert errors == set(ref.REGISTRY_ENCODE_ERRORS), set(ref.REGISTRY_ENCODE_ERRORS) ^ errors


# =============================================================================
# Statements used by approvals and attestation examples
# =============================================================================

SYNTHETIC_STAGENET_PAYLOAD = ref.decode_address(SYNTHETIC[1], 1).payload


def attestation_statements():
    a2 = derive("agreement/2")
    a3 = derive("agreement/3")
    return [
        ("typical", fields()),
        (
            "second-agreement",
            fields(
                agreement_id=a2,
                recipient_commitment=ref.recipient_commitment(a2, REAL_STAGENET.payload),
                amount_atomic=1250000000000,
                txid=derive("txid/2"),
                output_index=0,
                deposit_height=1830123,
                deposit_block_hash=derive("deposit-block-hash/2"),
                not_after_lez_height=950000,
            ),
        ),
        (
            "edge-values",
            fields(
                agreement_id=a3,
                app_id=b"x",
                recipient_commitment=ref.recipient_commitment(a3, SYNTHETIC_STAGENET_PAYLOAD),
                amount_atomic=U64_MAX,
                txid=derive("txid/3"),
                output_index=U32_MAX,
                deposit_height=U64_MAX,
                deposit_block_hash=derive("deposit-block-hash/3"),
                confirmations_required=1000,
                not_after_lez_height=U64_MAX,
            ),
        ),
    ]


def statement_for_set(label: str, set_id: bytes) -> bytes:
    """A Stage A statement naming ``set_id``, for approvals under other registries."""
    agreement = derive(f"agreement/approvals-{label}")
    return ref.encode_statement(
        to_statement(
            fields(
                agreement_id=agreement,
                recipient_commitment=ref.recipient_commitment(agreement, REAL_STAGENET.payload),
                txid=derive(f"txid/approvals-{label}"),
                deposit_block_hash=derive(f"deposit-block-hash/approvals-{label}"),
                observer_set_id=set_id,
            )
        )
    )


# =============================================================================
# approvals (revision 2, section 5.3)
# =============================================================================


def gen_approvals(v: Vectors) -> None:
    def add(name, registry, h, approvals, count, error):
        name = "approvals-" + name
        assert (count is None) != (error is None), name
        if error is None:
            assert ref.check_approvals(registry, h, approvals) == count, name
        else:
            expect_error(lambda: ref.check_approvals(registry, h, approvals), error, name)
        v.add(
            "approvals",
            {
                "name": name,
                "registry": registry.hex(),
                "statement_hash": h.hex(),
                "approvals": [{"observer_id": oid, "signature": sig.hex()} for oid, sig in approvals],
                "count": count,
                "error": error,
            },
        )

    stmts = {label: ref.encode_statement(to_statement(f)) for label, f in attestation_statements()}
    typical = stmts["typical"]
    h = ref.statement_hash(typical)
    h2 = ref.statement_hash(stmts["second-agreement"])

    def pilot_sig(oid, message=h, label="typical"):
        # Same aux_rand labels as the attestation examples, so these are their signatures.
        return ref.sign(PILOT_SECRETS[oid], message, derive(f"attestation/aux/{label}/{oid}"))

    sig = {oid: pilot_sig(oid) for oid in PILOT_IDS}

    def ok(*oids):
        return [(oid, sig[oid]) for oid in oids]

    def flip(b: bytes, index: int, mask: int) -> bytes:
        out = bytearray(b)
        out[index] ^= mask
        return bytes(out)

    s3 = sig["observer-3"]
    s3_int = int.from_bytes(s3[32:], "big")
    bad3 = {
        "s-bit-flipped": flip(s3, 63, 0x01),
        "r-bit-flipped": flip(s3, 31, 0x01),
        "all-zero": bytes(64),
        "s-equals-n": s3[:32] + int32(N),
        "r-equals-p": int32(P) + s3[32:],
        "s-negated": s3[:32] + int32(N - s3_int),
        "other-observers-signature": sig["observer-4"],
        "over-other-statement-hash": pilot_sig("observer-3", h2, "second-agreement"),
        "over-undomained-sha256-of-statement-bytes": ref.sign(
            PILOT_SECRETS["observer-3"],
            hashlib.sha256(typical).digest(),
            derive("approvals/aux/undomained/observer-3"),
        ),
    }
    bad1 = flip(sig["observer-1"], 63, 0x01)
    P5 = PILOT_REGISTRY

    # --- accepted ------------------------------------------------------------------------------
    add("valid-exactly-t-3-of-5", P5, h, ok("observer-1", "observer-2", "observer-3"), 3, None)
    add("valid-exactly-t-unsorted", P5, h, ok("observer-5", "observer-2", "observer-4"), 3, None)
    add("valid-t-plus-1", P5, h, ok("observer-1", "observer-3", "observer-4", "observer-5"), 4, None)
    add("valid-all-n-5-of-5", P5, h, ok(*PILOT_IDS), 5, None)
    add("valid-all-n-reverse-order", P5, h, ok(*reversed(PILOT_IDS)), 5, None)

    solo_stmt = statement_for_set("solo", ref.observer_set_id(SOLO_REGISTRY))
    h_solo = ref.statement_hash(solo_stmt)
    solo_sig = ref.sign(reg_secret("solo"), h_solo, derive("approvals/aux/solo"))
    add("valid-1-of-1", SOLO_REGISTRY, h_solo, [("solo", solo_sig)], 1, None)

    pair_stmt = statement_for_set("pair", ref.observer_set_id(PAIR_REGISTRY))
    h_pair = ref.statement_hash(pair_stmt)
    pair_sig = {oid: ref.sign(PAIR_SECRETS[oid], h_pair, derive(f"approvals/aux/pair/{oid}")) for oid in PAIR_SECRETS}
    add("valid-2-of-2-id-lengths-64-and-1", PAIR_REGISTRY, h_pair, [(o, pair_sig[o]) for o in ("a" * 64, "b")], 2, None)

    s16_stmt = statement_for_set("sixteen-t9", ref.observer_set_id(SIXTEEN_T9_REGISTRY))
    h16 = ref.statement_hash(s16_stmt)
    sig16 = {oid: ref.sign(reg_secret(oid), h16, derive(f"approvals/aux/sixteen-t9/{oid}")) for oid in SIXTEEN_IDS}
    order16 = SIXTEEN_IDS[7:] + SIXTEEN_IDS[:7]
    add("valid-9-of-16-exactly-t", SIXTEEN_T9_REGISTRY, h16, [(o, sig16[o]) for o in order16[:9]], 9, None)
    add("valid-16-of-16-all-n", SIXTEEN_T9_REGISTRY, h16, [(o, sig16[o]) for o in order16], 16, None)

    # --- TooManyApprovals: checked before anything else ---------------------------------------
    add(
        "too-many-6-for-5-beats-duplicate",
        P5,
        h,
        ok(*PILOT_IDS) + ok("observer-1"),
        None,
        "TooManyApprovals",
    )
    add(
        "too-many-6-unknown-observers-beats-unknown",
        P5,
        h,
        [(f"observer-{i}", sig["observer-1"]) for i in range(6, 12)],
        None,
        "TooManyApprovals",
    )
    add(
        "too-many-beats-bad-signature-in-first-approval",
        P5,
        h,
        [("observer-1", bad1)] + ok(*PILOT_IDS[1:]) + ok("observer-2"),
        None,
        "TooManyApprovals",
    )
    add("too-many-2-for-1-of-1", SOLO_REGISTRY, h_solo, [("solo", solo_sig), ("solo", solo_sig)], None, "TooManyApprovals")
    add(
        "too-many-17-for-16",
        SIXTEEN_T9_REGISTRY,
        h16,
        [(o, sig16[o]) for o in order16] + [("obs-00", sig16["obs-00"])],
        None,
        "TooManyApprovals",
    )

    # --- UnknownObserver: byte-for-byte comparison --------------------------------------------
    s3_ok = sig["observer-3"]
    for tag, oid in (
        ("observer-6", "observer-6"),
        ("uppercase", "Observer-3"),
        ("trailing-newline", "observer-3\n"),
        ("trailing-nul", "observer-3\x00"),
        ("leading-space", " observer-3"),
        ("empty", ""),
        ("non-ascii", "observer-3é"),
        ("fullwidth-digit", "observer-３"),
        ("id-of-another-registry", "solo"),
    ):
        add(f"unknown-{tag}", P5, h, ok("observer-1", "observer-2") + [(oid, s3_ok)], None, "UnknownObserver")
    add(
        "unknown-first-with-t-valid-after",
        P5,
        h,
        [("observer-9", s3_ok)] + ok("observer-1", "observer-2", "observer-3"),
        None,
        "UnknownObserver",
    )

    # --- DuplicateObserver ------------------------------------------------------------------------
    add("duplicate-same-signature", P5, h, ok("observer-1", "observer-2", "observer-1"), None, "DuplicateObserver")
    add(
        "duplicate-with-bad-signature-reports-duplicate",
        P5,
        h,
        ok("observer-1", "observer-2") + [("observer-1", bad1)],
        None,
        "DuplicateObserver",
    )
    add(
        "duplicate-after-t-valid",
        P5,
        h,
        ok("observer-1", "observer-2", "observer-3", "observer-3"),
        None,
        "DuplicateObserver",
    )
    add("duplicate-adjacent-at-start", P5, h, ok("observer-2", "observer-2", "observer-3"), None, "DuplicateObserver")

    # --- BadSignature -------------------------------------------------------------------------------
    for tag, bad in bad3.items():
        add(f"bad-signature-{tag}", P5, h, ok("observer-1", "observer-2") + [("observer-3", bad)], None, "BadSignature")
    add(
        "bad-signature-after-t-valid",
        P5,
        h,
        ok("observer-1", "observer-2", "observer-4") + [("observer-3", bad3["s-bit-flipped"])],
        None,
        "BadSignature",
    )
    add(
        "bad-signature-first-of-five",
        P5,
        h,
        [("observer-1", bad1)] + ok(*PILOT_IDS[1:]),
        None,
        "BadSignature",
    )
    add(
        "bad-signature-pilot-signature-under-solo-registry",
        SOLO_REGISTRY,
        h,
        [("solo", sig["observer-1"])],
        None,
        "BadSignature",
    )

    # --- BelowThreshold (only after every approval passed) -----------------------------------------
    add("below-threshold-zero-approvals", P5, h, [], None, "BelowThreshold")
    add("below-threshold-1-of-3", P5, h, ok("observer-1"), None, "BelowThreshold")
    add("below-threshold-t-minus-1", P5, h, ok("observer-4", "observer-5"), None, "BelowThreshold")
    add("below-threshold-zero-for-1-of-1", SOLO_REGISTRY, h_solo, [], None, "BelowThreshold")
    add("below-threshold-1-of-2", PAIR_REGISTRY, h_pair, [("b", pair_sig["b"])], None, "BelowThreshold")
    add(
        "below-threshold-8-of-9",
        SIXTEEN_T9_REGISTRY,
        h16,
        [(o, sig16[o]) for o in order16[:8]],
        None,
        "BelowThreshold",
    )

    # --- order between the errors -------------------------------------------------------------------
    add(
        "order-unknown-before-bad-signature",
        P5,
        h,
        [("observer-9", s3_ok), ("observer-1", bad1)],
        None,
        "UnknownObserver",
    )
    add(
        "order-bad-signature-before-unknown",
        P5,
        h,
        [("observer-1", bad1), ("observer-9", s3_ok)],
        None,
        "BadSignature",
    )
    add(
        "order-duplicate-before-unknown",
        P5,
        h,
        ok("observer-1", "observer-1") + [("observer-9", s3_ok)],
        None,
        "DuplicateObserver",
    )
    add(
        "order-unknown-before-duplicate",
        P5,
        h,
        ok("observer-1") + [("observer-9", s3_ok)] + ok("observer-1"),
        None,
        "UnknownObserver",
    )
    add(
        "order-bad-signature-before-duplicate",
        P5,
        h,
        [("observer-1", bad1)] + ok("observer-1"),
        None,
        "BadSignature",
    )
    add(
        "order-unknown-same-id-twice-reports-unknown",
        P5,
        h,
        [("observer-9", s3_ok), ("observer-9", s3_ok)],
        None,
        "UnknownObserver",
    )
    add("order-unknown-beats-below-threshold", P5, h, [("observer-9", s3_ok)], None, "UnknownObserver")
    add("order-duplicate-beats-below-threshold", P5, h, ok("observer-1", "observer-1"), None, "DuplicateObserver")
    add("order-bad-signature-beats-below-threshold", P5, h, [("observer-1", bad1)], None, "BadSignature")

    entries = v.sections["approvals"]
    errors = {e["error"] for e in entries}
    assert errors == set(ref.APPROVAL_ERRORS) | {None}, errors
    lengths = {(e["registry"], len(e["approvals"])) for e in entries}
    assert (P5.hex(), 0) in lengths and (P5.hex(), 3) in lengths and (P5.hex(), 5) in lengths and (P5.hex(), 6) in lengths


# =============================================================================
# BIP-340
# =============================================================================


def read_official_csv(path: str = OFFICIAL_CSV):
    """Parse the official CSV strictly (it is downloaded data, not code)."""
    if not os.path.exists(path):
        raise SystemExit(
            f"missing {path}; download it with\n  curl -fsSL "
            "https://raw.githubusercontent.com/bitcoin/bips/master/bip-0340/test-vectors.csv -o " + path
        )
    with open(path, newline="", encoding="ascii") as fh:
        reader = csv.reader(fh)
        header = next(reader)
        if header != OFFICIAL_CSV_HEADER:
            raise SystemExit(f"unexpected CSV header {header}")
        rows = []
        for raw in reader:
            if not raw:
                continue
            if len(raw) != len(OFFICIAL_CSV_HEADER):
                raise SystemExit(f"malformed CSV row {raw}")
            row = dict(zip(OFFICIAL_CSV_HEADER, raw))
            for key in ("secret key", "public key", "aux_rand", "message", "signature"):
                text = row[key]
                if len(text) % 2 or any(c not in "0123456789abcdefABCDEF" for c in text):
                    raise SystemExit(f"row {row['index']}: {key} is not hex")
                row[key] = text.lower()
            if not row["index"].isascii() or not row["index"].isdigit():
                raise SystemExit(f"bad index {row['index']!r}")
            if row["verification result"] not in ("TRUE", "FALSE"):
                raise SystemExit(f"bad result {row['verification result']!r}")
            rows.append(row)
    indices = [int(r["index"]) for r in rows]
    if indices != list(range(len(rows))):
        raise SystemExit(f"unexpected CSV indices {indices}")
    return rows


def _parities(secret: bytes, msg: bytes, aux: bytes):
    """(has_even_y(P), has_even_y(R)) for a default BIP-340 signature."""
    d0 = int.from_bytes(secret, "big")
    pt = ref._point_mul(ref.SECP256K1_G, d0)
    d = d0 if pt[1] % 2 == 0 else N - d0
    t = bytes(x ^ y for x, y in zip(int32(d), ref.tagged_hash("BIP0340/aux", aux)))
    k0 = int.from_bytes(ref.tagged_hash("BIP0340/nonce", t + int32(pt[0]) + msg), "big") % N
    r_pt = ref._point_mul(ref.SECP256K1_G, k0)
    return pt[1] % 2 == 0, r_pt[1] % 2 == 0


def general_verify(pk: bytes, msg: bytes, sig: bytes) -> bool:
    """The bip340_verify section's verify (any message length); for 32-byte
    messages the protocol verify must agree with it."""
    result = bip340_general.verify_any_length(pk, msg, sig)
    if len(msg) == 32:
        assert ref.verify(pk, msg, sig) == result
    return result


def gen_bip340(v: Vectors) -> None:
    rows = read_official_csv()
    sign_cases = []

    def add_sign(name, secret, msg, aux):
        pk = ref.bip340_pubkey(secret)
        sig = ref.sign(secret, msg, aux)  # protocol sign: 32-byte messages only
        assert ref.verify(pk, msg, sig)
        v.add(
            "bip340_sign",
            {
                "name": name,
                "secret_key": secret.hex(),
                "public_key": pk.hex(),
                "message": msg.hex(),
                "aux_rand": aux.hex(),
                "signature": sig.hex(),
            },
        )
        sign_cases.append((name, secret, pk, msg, aux, sig))
        return pk, sig

    # Official vectors that carry a secret key and a 32-byte message.
    for row in rows:
        if row["secret key"] and len(row["message"]) == 64:
            pk, sig = add_sign(
                f"bip340-sign-official-{row['index']}",
                bytes.fromhex(row["secret key"]),
                bytes.fromhex(row["message"]),
                bytes.fromhex(row["aux_rand"]),
            )
            assert pk.hex() == row["public key"] and sig.hex() == row["signature"], row["index"]

    for oid in PILOT_IDS:
        add_sign(
            f"bip340-sign-{oid}",
            PILOT_SECRETS[oid],
            derive(f"bip340/message/{oid}"),
            derive(f"bip340/aux/{oid}"),
        )
    msg_s = derive("bip340/message/edge-secrets")
    _, sig_1 = add_sign("bip340-sign-secret-1", int32(1), msg_s, ZERO32)
    _, sig_n1 = add_sign("bip340-sign-secret-n-minus-1", int32(N - 1), msg_s, ZERO32)
    assert sig_1 == sig_n1  # n-1 has odd-y P, so d = n - (n-1) = 1
    add_sign("bip340-sign-secret-2", int32(2), msg_s, ZERO32)
    add_sign("bip340-sign-secret-n-minus-2", int32(N - 2), msg_s, FF32)
    sk_aux = derive_secret("bip340/secret/aux-and-message-tests")
    msg_a = derive("bip340/message/aux-tests")
    add_sign("bip340-sign-aux-all-zero", sk_aux, msg_a, ZERO32)
    add_sign("bip340-sign-aux-all-ff", sk_aux, msg_a, FF32)
    add_sign("bip340-sign-aux-derived", sk_aux, msg_a, derive("bip340/aux/aux-tests"))
    add_sign("bip340-sign-message-all-zero", sk_aux, ZERO32, derive("bip340/aux/msg-zero"))
    add_sign("bip340-sign-message-all-ff", sk_aux, FF32, derive("bip340/aux/msg-ff"))
    add_sign(
        "bip340-sign-statement-hash-typical",
        PILOT_SECRETS["observer-1"],
        ref.statement_hash(raw_statement(fields())),
        derive("bip340/aux/statement-hash"),
    )
    for e in v.sections["bip340_sign"]:
        assert len(e["message"]) == 64 and 1 <= int(e["secret_key"], 16) <= N - 1, e["name"]

    par = [_parities(sk, m, a) for _, sk, _, m, a, _ in sign_cases]
    assert any(not p for p, _ in par), "need a signing key with odd-y P"
    assert any(p for p, _ in par), "need a signing key with even-y P"
    assert any(not r for _, r in par), "need a nonce with odd-y R"
    assert any(r for _, r in par), "need a nonce with even-y R"

    # --- bip340_verify: every official vector, then our own -------------------------
    for row in rows:
        pk = bytes.fromhex(row["public key"])
        msg = bytes.fromhex(row["message"])
        sig = bytes.fromhex(row["signature"])
        valid = row["verification result"] == "TRUE"
        assert general_verify(pk, msg, sig) == valid, row["index"]
        if row["secret key"]:
            sk = bytes.fromhex(row["secret key"])
            assert bip340_general.sign_any_length(sk, msg, bytes.fromhex(row["aux_rand"])) == sig, row["index"]
        v.add(
            "bip340_verify",
            {
                "name": f"bip340-official-{row['index']}",
                "public_key": row["public key"],
                "message": row["message"],
                "signature": row["signature"],
                "valid": valid,
            },
        )

    def add_verify(name, pk, msg, sig, valid):
        assert general_verify(pk, msg, sig) == valid, name
        v.add(
            "bip340_verify",
            {"name": name, "public_key": pk.hex(), "message": msg.hex(), "signature": sig.hex(), "valid": valid},
        )

    for name, _sk, pk, msg, _aux, sig in sign_cases:
        if "official" in name:
            continue
        add_verify(name.replace("bip340-sign-", "bip340-verify-valid-"), pk, msg, sig, True)

    _, _, pk1, m1, _, s1 = next(c for c in sign_cases if c[0] == "bip340-sign-observer-1")
    pk2 = PILOT_PUBKEYS["observer-2"]

    def flip(b: bytes, index: int, mask: int) -> bytes:
        out = bytearray(b)
        out[index] ^= mask
        return bytes(out)

    neg = "bip340-verify-invalid-"
    add_verify(neg + "message-bit-flipped", pk1, flip(m1, 31, 0x01), s1, False)
    add_verify(neg + "r-bit-flipped", pk1, m1, flip(s1, 0, 0x01), False)
    add_verify(neg + "s-bit-flipped", pk1, m1, flip(s1, 63, 0x01), False)
    add_verify(neg + "other-observer-key", pk2, m1, s1, False)
    add_verify(neg + "s-equals-n", pk1, m1, s1[:32] + int32(N), False)
    add_verify(neg + "s-max", pk1, m1, s1[:32] + FF32, False)
    add_verify(neg + "r-equals-p", pk1, m1, int32(P) + s1[32:], False)
    add_verify(neg + "r-max", pk1, m1, FF32 + s1[32:], False)
    add_verify(neg + "r-zero", pk1, m1, ZERO32 + s1[32:], False)
    add_verify(neg + "signature-all-zero", pk1, m1, bytes(64), False)
    add_verify(neg + "signature-halves-swapped", pk1, m1, s1[32:] + s1[:32], False)
    add_verify(neg + "pubkey-x-equals-p", int32(P), m1, s1, False)
    add_verify(neg + "pubkey-x-5-not-on-curve", int32(5), m1, s1, False)
    add_verify(neg + "pubkey-zero", ZERO32, m1, s1, False)
    # Messages that are not 32 bytes: only the general verify can take them.
    add_verify(neg + "message-31-byte-prefix", pk1, m1[:31], s1, False)
    add_verify(neg + "message-extended-to-33-bytes", pk1, m1 + b"\x00", s1, False)
    add_verify(neg + "empty-message", pk1, b"", s1, False)

    official_names = {e["name"] for e in v.sections["bip340_verify"] if e["name"].startswith("bip340-official-")}
    assert len(official_names) == len(rows)


# =============================================================================
# attestation_examples
# =============================================================================


def gen_attestations(v: Vectors) -> None:
    signed = {}
    for label, f in attestation_statements():
        st = to_statement(f)
        data = ref.encode_statement(st)
        ref.check_stage_a_policy(ref.decode_statement(data))
        h = ref.statement_hash(data)
        for oid in PILOT_IDS:
            sk = PILOT_SECRETS[oid]
            aux = derive(f"attestation/aux/{label}/{oid}")
            sig = ref.sign(sk, h, aux)
            assert ref.verify(PILOT_PUBKEYS[oid], h, sig)
            signed[(label, oid)] = (h, sig)
            v.add(
                "attestation_examples",
                {
                    "name": f"attest-{label}-{oid}",
                    "statement_bytes": data.hex(),
                    "statement_hash": h.hex(),
                    "signer_secret_key": sk.hex(),
                    "signer_public_key": PILOT_PUBKEYS[oid].hex(),
                    "aux_rand": aux.hex(),
                    "signature": sig.hex(),
                },
            )

    # Protocol-level negatives: a quorum signature does not carry over to
    # another statement or to another registered key.
    h_typ, sig_typ = signed[("typical", "observer-3")]
    h_two, _ = signed[("second-agreement", "observer-3")]
    for name, pk, msg in (
        ("bip340-verify-invalid-attestation-on-other-statement", PILOT_PUBKEYS["observer-3"], h_two),
        ("bip340-verify-invalid-attestation-under-other-observer-key", PILOT_PUBKEYS["observer-4"], h_typ),
    ):
        assert not general_verify(pk, msg, sig_typ)
        v.add(
            "bip340_verify",
            {"name": name, "public_key": pk.hex(), "message": msg.hex(), "signature": sig_typ.hex(), "valid": False},
        )


# =============================================================================
# Assembly
# =============================================================================


def build_vectors() -> dict:
    v = Vectors()
    gen_statement_valid(v)
    gen_statement_invalid(v)
    gen_statement_encode_invalid(v)
    gen_statement_policy(v)
    gen_address_valid(v)
    gen_address_invalid(v)
    gen_registry_valid(v)
    gen_registry_invalid(v)
    gen_registry_encode_invalid(v)
    gen_approvals(v)
    gen_bip340(v)
    gen_attestations(v)
    for section in SECTIONS:
        assert v.sections[section], f"empty section {section}"
    doc = {"format": FORMAT, "addendum_revision": ADDENDUM_REVISION, "generator": GENERATOR}
    doc.update(v.sections)
    return doc


def render(doc: dict) -> str:
    return json.dumps(doc, indent=2, ensure_ascii=True) + "\n"


def main(argv) -> int:
    if len(argv) > 1:
        sys.stderr.write("usage: python3 -I gen_vectors.py [OUTPUT]\n")
        return 2
    out_path = os.path.abspath(argv[0]) if argv else DEFAULT_OUTPUT
    if os.path.basename(out_path) == "v1-alpha.rust.json":
        sys.stderr.write("refusing to overwrite the Rust implementation's vector file\n")
        return 2
    text = render(build_vectors())
    # Written in place (no temporary sibling file): the output is deterministic,
    # so an interrupted write is repaired by running the generator again.
    with open(out_path, "w", encoding="ascii", newline="\n") as fh:
        fh.write(text)
    doc = json.loads(text)
    counts = ", ".join(f"{s}={len(doc[s])}" for s in SECTIONS)
    total = sum(len(doc[s]) for s in SECTIONS)
    print(f"wrote {out_path}")
    print(f"sha256 {hashlib.sha256(text.encode('ascii')).hexdigest()}")
    print(f"{total} vectors: {counts}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
