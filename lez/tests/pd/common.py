"""Independent encodings for the LEZ integration runner, programs ABI v2 (design 2.1, 2.3, 3.1, 3.2, 4.1;
phase G design 2.2: Consume and SetConfig name P, CFG 0x27, USED-pending 0x28, exit 83).

Python stdlib only. Nothing here imports or reads the Rust code under test: seeds, PDAs,
record decoders and message encoders are written from the design text, so a case that
compares them with the tools' output checks one implementation against another.
"""
import hashlib
import struct

B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"

APP_ID = "xmr-attestation-pilot-alpha"
LEZ_COMMIT = "347821138182b9daf09b5a8472ef003d959f51b2"

# The clock actor (design 3.4; lez/programs/clock/core/src/lib.rs:102), as the relayer's plan prints it.
CLOCK_ACCOUNT = "4BdcjoXkq786TMWcBGGHqcxeLYMZmn17rL4eM9ZyRWNT"
CLOCK_PROGRAM = "7timEoFDdtDAjQdKWNB5GFAHBAtZy6j1hfu6UKvjoki2"
CLOCK_ARG = f"{CLOCK_ACCOUNT}@{CLOCK_PROGRAM}"
LOADER = bytes([0xFE]) * 32

# Exit codes, design 4.1.
EXIT = {
    "BadMessage": 1, "MessageTooLarge": 2, "BadSender": 3, "BadAccount": 4, "BadRecord": 5, "BadState": 6,
    "ClockOverflow": 7, "NotAdmin": 8, "NoChange": 9,
    "Truncated": 10, "TrailingBytes": 11, "BadVersion": 12, "BadAppIdLength": 13, "BadAppIdChars": 14,
    "UnknownNetwork": 15, "ZeroAmount": 16, "ZeroDepositHeight": 17, "BadConfirmations": 18, "NonZeroUnlockTime": 19,
    "PolicyNetwork": 20, "PolicyChainId": 21,
    "BadBase58": 22, "BadAddressLength": 23, "BadChecksum": 24, "WrongAddressPrefix": 25,
    "BadRegistryVersion": 26, "BadThreshold": 27, "BadObserverCount": 28, "BadObserverIdLength": 29,
    "BadObserverIdChars": 30, "ObserverIdsNotStrictlyIncreasing": 31, "InvalidPublicKey": 32, "DuplicatePublicKey": 33,
    "TooManyApprovals": 40, "UnknownObserver": 41, "DuplicateObserver": 42, "BadSignature": 43, "BelowThreshold": 44,
    "AlreadyPublished": 50, "OutputAlreadyAttested": 51, "Expired": 52, "SetNotAllowed": 53, "Paused": 54,
    "ApprovalCapExceeded": 55,
    "SetAlreadyRegistered": 60, "UnknownObserverSet": 61, "ThresholdAboveCap": 62, "AllowListFull": 63, "UnknownApp": 64,
    "AlreadyConsumed": 70, "NotConfigured": 71, "NoAgreement": 72, "ActionMismatch": 73, "AgreementMismatch": 74,
    "NotPublished": 75, "StatementHashMismatch": 76, "BelowConsumerMinimum": 77, "AgreementTooLate": 78,
    "AmountAboveCap": 79, "AgreementExists": 80, "BadConfig": 81, "AgreementBlocked": 82,
    "AttestProgramMismatch": 83,
}
EXIT_NAME = {v: k for k, v in EXIT.items()}

# Seed domains, design 2.1.
D_SET = "LOGOS/XMR-LEZ/OBSERVER-SET/V1"
D_APP = "LOGOS/XMR-LEZ/APP/V1"
D_VP = "LOGOS/XMR-LEZ/VERIFIED-PAYMENT/V1"
D_OUT = "LOGOS/XMR-LEZ/OUTPUT/V1"
D_CFG = "LOGOS/XMR-LEZ/CONSUMER-CONFIG/V1"
D_AGR = "LOGOS/XMR-LEZ/CONSUMER-AGREEMENT/V1"
D_USED = "LOGOS/XMR-LEZ/USED-CONSUMPTION/V1"
D_ACT = "LOGOS/XMR-LEZ/WORKFLOW-COMPLETED/V1"


# ---------------------------------------------------------------- base58 / hex

def b58encode(b: bytes) -> str:
    n = int.from_bytes(b, "big")
    s = ""
    while n:
        n, r = divmod(n, 58)
        s = B58[r] + s
    return "1" * (len(b) - len(b.lstrip(b"\0"))) + s


def b58decode(s: str) -> bytes:
    n = 0
    for c in s:
        n = n * 58 + B58.index(c)
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big") if n else b""
    out = b"\0" * (len(s) - len(s.lstrip("1"))) + raw
    if len(out) != 32:
        raise ValueError(f"{s}: {len(out)} bytes, not 32")
    return out


def as_bytes32(x) -> bytes:
    """32 bytes from bytes, 64 hex digits or base58."""
    if isinstance(x, (bytes, bytearray)):
        b = bytes(x)
    elif isinstance(x, str) and len(x) == 64 and all(c in "0123456789abcdef" for c in x):
        b = bytes.fromhex(x)
    else:
        b = b58decode(x)
    if len(b) != 32:
        raise ValueError("not 32 bytes")
    return b


def sha256(*parts: bytes) -> bytes:
    h = hashlib.sha256()
    for p in parts:
        h.update(p)
    return h.digest()


# ---------------------------------------------------------------- seeds and PDAs (2.1)

def seed(domain: str, key: bytes) -> bytes:
    return sha256(domain.encode("ascii"), b"\0", key)


def pda(program, sd: bytes) -> bytes:
    """AccountId::for_public_pda (lee/state_machine/core/src/program/mod.rs:199-213)."""
    return sha256(b"/LEE/v0.2/AccountId/PDA/", b"\0" * 8, as_bytes32(program), sd)


def app_key(app_id: str) -> bytes:
    a = app_id.encode()
    return struct.pack("<H", len(a)) + a


def set_seed(set_id) -> bytes:
    return seed(D_SET, as_bytes32(set_id))


def app_seed(app_id: str) -> bytes:
    return seed(D_APP, app_key(app_id))


def vp_seed(app_id: str, agreement_id) -> bytes:
    return seed(D_VP, app_key(app_id) + as_bytes32(agreement_id))


def out_seed(xmr_network: int, txid, output_index: int) -> bytes:
    return seed(D_OUT, bytes([xmr_network]) + as_bytes32(txid) + struct.pack("<I", output_index))


def cfg_seed(app_id: str) -> bytes:
    return seed(D_CFG, app_key(app_id))


def agr_seed(app_id: str, agreement_id) -> bytes:
    return seed(D_AGR, app_key(app_id) + as_bytes32(agreement_id))


def used_seed(app_id: str, agreement_id) -> bytes:
    return seed(D_USED, app_key(app_id) + as_bytes32(agreement_id))


def act_seed(app_id: str, agreement_id) -> bytes:
    return seed(D_ACT, app_key(app_id) + as_bytes32(agreement_id))


def action_reference(agreement_id) -> bytes:
    """Design 2.3: SHA256("LOGOS/XMR-LEZ/ACTION/V1" || 0x00 || u16 18 || "workflow-completed" || agreement_id)."""
    return sha256(b"LOGOS/XMR-LEZ/ACTION/V1\0", struct.pack("<H", 18), b"workflow-completed", as_bytes32(agreement_id))


def seed_arg(sd: bytes) -> str:
    return "pda:0x" + sd.hex()


def foreign_pda_arg(owner, sd: bytes) -> str:
    o = b58encode(as_bytes32(owner))
    return f"pda:{o}/0x{sd.hex()}@{o}"


# ---------------------------------------------------------------- Borsh writer

class W:
    def __init__(self):
        self.b = bytearray()

    def u8(self, v):
        self.b += struct.pack("<B", v); return self

    def u16(self, v):
        self.b += struct.pack("<H", v); return self

    def u32(self, v):
        self.b += struct.pack("<I", v); return self

    def u64(self, v):
        self.b += struct.pack("<Q", v); return self

    def boolean(self, v):
        return self.u8(1 if v else 0)

    def fixed(self, v: bytes, n: int = 32):
        v = bytes(v)
        if len(v) != n:
            raise ValueError(f"fixed field of {len(v)} bytes, expected {n}")
        self.b += v; return self

    def vec(self, v: bytes):
        self.u32(len(v)); self.b += bytes(v); return self

    def string(self, s: str):
        return self.vec(s.encode())

    def bytes(self) -> bytes:
        return bytes(self.b)


def wire_approvals(w: W, approvals):
    """approvals: list of (observer_id, signature64)."""
    w.u32(len(approvals))
    for oid, sig in approvals:
        w.string(oid).fixed(sig, 64)
    return w


# AttestMsg (3.1)
def msg_read() -> bytes:
    return b"\x00"


def msg_publish(statement: bytes, approvals) -> bytes:
    return wire_approvals(W().u8(1).vec(statement), approvals).bytes()


def msg_register_set(registry: bytes) -> bytes:
    return W().u8(5).vec(registry).bytes()


def msg_allow_set(app_id: str, set_id) -> bytes:
    return W().u8(6).string(app_id).fixed(as_bytes32(set_id)).bytes()


def msg_disallow_set(app_id: str, set_id) -> bytes:
    return W().u8(8).string(app_id).fixed(as_bytes32(set_id)).bytes()


def msg_set_app_paused(app_id: str, paused: bool) -> bytes:
    return W().u8(9).string(app_id).boolean(paused).bytes()


# ConsumerMsg (3.2), ABI v2: Consume and SetConfig name the attest program P last (B1, P01).
def msg_consume(statement: bytes, action_ref: bytes, attest_program) -> bytes:
    return W().u8(1).vec(statement).fixed(action_ref).fixed(as_bytes32(attest_program)).bytes()


def msg_set_config(app_id: str, min_threshold: int, max_amount: int, sets, attest_program) -> bytes:
    w = W().u8(3).string(app_id).u8(min_threshold).u64(max_amount).u32(len(sets))
    for s in sets:
        w.fixed(as_bytes32(s))
    return w.fixed(as_bytes32(attest_program)).bytes()


def msg_set_paused(app_id: str, paused: bool) -> bytes:
    return W().u8(4).string(app_id).boolean(paused).bytes()


def msg_block_agreement(app_id: str, agreement_id) -> bytes:
    return W().u8(6).string(app_id).fixed(as_bytes32(agreement_id)).bytes()


# ---------------------------------------------------------------- record decoders (2.3)

class R:
    def __init__(self, b: bytes):
        self.b, self.i = bytes(b), 0

    def take(self, n):
        if self.i + n > len(self.b):
            raise ValueError("short record")
        v = self.b[self.i:self.i + n]
        self.i += n
        return v

    def u8(self): return self.take(1)[0]
    def u16(self): return struct.unpack("<H", self.take(2))[0]
    def u32(self): return struct.unpack("<I", self.take(4))[0]
    def u64(self): return struct.unpack("<Q", self.take(8))[0]
    def h32(self): return self.take(32).hex()
    def b58(self): return b58encode(self.take(32))
    def vec(self): return self.take(self.u32())
    def string(self): return self.vec().decode("utf-8")

    def boolean(self):
        v = self.u8()
        if v not in (0, 1):
            raise ValueError(f"bool {v}")
        return v == 1

    def end(self):
        if self.i != len(self.b):
            raise ValueError(f"{len(self.b) - self.i} trailing bytes")


def decode_record(state: bytes) -> dict:
    """Any P or C record, by its tag (2.2, 2.3). Raises ValueError on a bad record."""
    r = R(state)
    tag = r.u8()
    d = {"tag": tag}
    if tag == 0x01:
        d.update(kind="SET", registry=r.vec().hex())
    elif tag == 0x02:
        d.update(kind="APP", app_id=r.string(), paused=r.boolean(), sets=[])
        for _ in range(r.u32()):
            d["sets"].append({"observer_set_id": r.h32(), "registry": r.vec().hex()})
    elif tag == 0x10:
        d.update(kind="VP-pending", stage=r.u8(), app_id=r.string(), agreement_id=r.h32(), statement_hash=r.h32(),
                 observer_set_id=r.h32(), not_after_lez_height=r.u64(), published_at_lez_height=r.u64())
    elif tag == 0x11:
        d.update(kind="VP", protocol_version=r.u8(), app_id=r.string(), agreement_id=r.h32(), statement_hash=r.h32(),
                 observer_set_id=r.h32(), threshold=r.u8(), approval_count=r.u8(),
                 published_at_lez_height=r.u64(), not_after_lez_height=r.u64())
    elif tag == 0x12:
        d.update(kind="OUT", statement_hash=r.h32(), vp_account=r.b58())
    elif tag == 0x27:   # v2 CFG (P01): attest_program last; v1's 0x20 is an unknown tag here
        d.update(kind="CFG", app_id=r.string(), paused=r.boolean(), min_threshold=r.u8(), max_amount_atomic=r.u64(),
                 allowed_sets=[r.h32() for _ in range(r.u32())], attest_program=r.b58())
    elif tag in (0x21, 0x22):
        d.update(kind="AGR" if tag == 0x22 else "AGR-pending", app_id=r.string(), agreement_id=r.h32(),
                 recipient_commitment=r.h32(), amount_atomic=r.u64(), xmr_network=r.u8(), xmr_chain_id=r.h32(),
                 confirmations_required=r.u32(), observer_set_id=r.h32(), not_after_lez_height=r.u64(),
                 action_reference=r.h32(), beneficiary=r.b58(), created_at_lez_height=r.u64())
    elif tag == 0x28:   # v2 USED-pending (P01): attest_program last; v1's 0x23 is an unknown tag here
        d.update(kind="USED-pending", stage=r.u8(), statement=r.vec().hex(), statement_hash=r.h32(),
                 action_reference=r.h32(), min_threshold=r.u8(), created_at_lez_height=r.u64(), beneficiary=r.b58(),
                 attest_program=r.b58())
    elif tag == 0x24:
        d.update(kind="USED", statement_hash=r.h32(), action_reference=r.h32(), consumed_at_lez_height=r.u64())
    elif tag == 0x25:
        d.update(kind="ACT", app_id=r.string(), agreement_id=r.h32(), action_reference=r.h32(), beneficiary=r.b58(),
                 statement_hash=r.h32(), completed_at_lez_height=r.u64())
    elif tag == 0x26:
        d.update(kind="USED-blocked")
    else:
        raise ValueError(f"unknown tag {tag:#x}")
    r.end()
    return d


def decode_header(state: bytes) -> dict:
    """LoaderEntry::Header(ProgramHeader { image_id: [u32; 8], program_first_segment, immutable }) (2.5)."""
    st = bytes(state)
    if not st or st[0] != 0:
        raise ValueError("not a Header entry")
    if len(st) != 66 or st[65] not in (0, 1):
        raise ValueError(f"bad header layout ({len(st)} bytes)")
    return {"image_id": st[1:33].hex(), "program_first_segment": b58encode(st[33:65]), "immutable": st[65] == 1}
