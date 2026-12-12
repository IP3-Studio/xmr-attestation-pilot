#!/usr/bin/env python3
"""Unit tests for the Python reference (addendum revision 2), the vector
generator and the vector checker.

    python3 -I test_ref.py            (add -v for one line per test)
"""

from __future__ import annotations

import contextlib
import copy
import dataclasses
import hashlib
import io
import itertools
import json
import os
import re
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

sys.dont_write_bytecode = True
HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

import bip340_general  # noqa: E402
import gen_vectors as gen  # noqa: E402
import verify_vectors as vv  # noqa: E402
import xmr_attest_ref as ref  # noqa: E402
from xmr_attest_ref import ProtocolError  # noqa: E402

VECTORS_PATH = gen.DEFAULT_OUTPUT
P = ref.SECP256K1_P
N = ref.SECP256K1_N


def det_bytes(label: str, n: int) -> bytes:
    out = b""
    i = 0
    while len(out) < n:
        out += hashlib.sha256(f"{label}/{i}".encode()).digest()
        i += 1
    return out[:n]


class ErrorAssertions:
    def assertProtocolError(self, name, fn, *args):
        with self.assertRaises(ProtocolError) as ctx:
            fn(*args)
        self.assertEqual(ctx.exception.name, name, ctx.exception.detail)

    def assertBadJson(self, fn, *args):
        self.assertProtocolError("BadJson", fn, *args)


def base_statement(**over) -> ref.Statement:
    return gen.to_statement(gen.fields(**over))


def load_vectors_file():
    with open(VECTORS_PATH, "rb") as fh:
        data = fh.read()
    return data.decode("ascii"), ref.parse_json_strict(data)


# =============================================================================
# Errors
# =============================================================================


class TestErrorNames(unittest.TestCase):
    def test_section_9_list(self):
        self.assertEqual(len(ref.ERROR_NAMES), 31)
        self.assertEqual(len(set(ref.ERROR_NAMES)), 31)
        for group in (
            ref.STATEMENT_ERRORS,
            ref.POLICY_ERRORS,
            ref.ADDRESS_ERRORS,
            ref.REGISTRY_ERRORS,
            ref.APPROVAL_ERRORS,
            ref.JSON_ERRORS,
        ):
            self.assertLessEqual(group, set(ref.ERROR_NAMES))
        self.assertEqual(
            ref.APPROVAL_ERRORS,
            {"TooManyApprovals", "UnknownObserver", "DuplicateObserver", "BadSignature", "BelowThreshold"},
        )
        self.assertIn("OutputAlreadyAttested", ref.ERROR_NAMES)
        self.assertNotIn("BadRegistryVersion", ref.REGISTRY_ENCODE_ERRORS)
        self.assertEqual(ref.STATEMENT_ENCODE_ERRORS, ref.STATEMENT_ERRORS - {"Truncated", "TrailingBytes"})

    def test_unknown_name_refused(self):
        with self.assertRaises(ValueError):
            ProtocolError("NotAnError")


# =============================================================================
# Keccak-256
# =============================================================================


class TestKeccak(unittest.TestCase):
    def test_empty_string(self):
        self.assertEqual(
            ref.keccak256(b"").hex(), "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
        )

    def test_published_vectors(self):
        self.assertEqual(
            ref.keccak256(b"abc").hex(), "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45"
        )
        self.assertEqual(
            ref.keccak256(b"The quick brown fox jumps over the lazy dog").hex(),
            "4d741b6f1eb29cb2a9b9911c82f56fa8d73b04959d3d9d222895df6c0b28aa15",
        )

    def test_not_fips_sha3(self):
        self.assertNotEqual(ref.keccak256(b""), hashlib.sha3_256(b"").digest())

    def test_permutation_matches_hashlib_sha3_with_fips_padding(self):
        # The same sponge with padding byte 0x06 is FIPS SHA3; agreement with
        # hashlib on every length around the rate boundaries checks
        # Keccak-f[1600], absorption and padding placement.
        lengths = list(range(0, 300)) + [543, 544, 545, 1000, 4096]
        for n in lengths:
            msg = det_bytes("keccak", n)
            with self.subTest(n=n):
                self.assertEqual(ref.keccak_sponge(msg, 136, 0x06, 32), hashlib.sha3_256(msg).digest())
                self.assertEqual(ref.keccak_sponge(msg, 72, 0x06, 64), hashlib.sha3_512(msg).digest())
                self.assertEqual(ref.keccak_sponge(msg, 144, 0x06, 28), hashlib.sha3_224(msg).digest())

    def test_keccak_is_sponge_with_padding_01(self):
        for n in (0, 1, 135, 136, 137, 271, 272):
            msg = det_bytes("keccak01", n)
            self.assertEqual(ref.keccak256(msg), ref.keccak_sponge(msg, 136, 0x01, 32))


# =============================================================================
# Networks and genesis hashes (section 3)
# =============================================================================


def _varint(n: int) -> bytes:
    out = bytearray()
    while True:
        low = n & 0x7F
        n >>= 7
        if n:
            out.append(low | 0x80)
        else:
            out.append(low)
            return bytes(out)


class TestNetworkConstants(unittest.TestCase):
    # Monero's genesis constants (cryptonote_config.h): mainnet and testnet share
    # one genesis miner transaction, stagenet has its own; the nonces are
    # 10000, 10001 and 10002.
    GENESIS_TX = "013c01ff0001ffffffffffff03029b2e4c0281c0b02e7c53291a94d1d0cbff8883f8024f5142ee494ffbbd08807121017767aafcde9be00dcfd098715ebcf7f410daebc582fda69d24a28e9d0bc890d1"
    GENESIS_TX_STAGENET = "013c01ff0001ffffffffffff0302df5d56da0c7d643ddd1ce61901c7bdc5fb1738bfe39fbe69c28a3a7032729c0f2101168d0c4ca86fb55a4cf6a36d31431be1c53a3bd7411bb24e8832410289fa6f3b"

    @staticmethod
    def genesis_hash(tx_hex: str, nonce: int) -> bytes:
        """Monero block id of a genesis block: Keccak256 over the size-prefixed
        hashing blob = header (major 1, minor 0, timestamp 0, zero prev_id,
        nonce) || Merkle root of one v1 transaction (its Keccak hash) || count 1."""
        tx_hash = ref.keccak256(bytes.fromhex(tx_hex))
        header = _varint(1) + _varint(0) + _varint(0) + bytes(32) + nonce.to_bytes(4, "little")
        blob = header + tx_hash + _varint(1)
        return ref.keccak256(_varint(len(blob)) + blob)

    def test_genesis_hashes_recomputed_from_monero_constants(self):
        self.assertEqual(self.genesis_hash(self.GENESIS_TX, 10000), ref.MAINNET_GENESIS_HASH)
        self.assertEqual(self.genesis_hash(self.GENESIS_TX, 10001), ref.TESTNET_GENESIS_HASH)
        self.assertEqual(self.genesis_hash(self.GENESIS_TX_STAGENET, 10002), ref.STAGENET_GENESIS_HASH)

    def test_section_3_table(self):
        self.assertEqual(ref.CHAIN_IDS[0].hex(), "418015bb9ae982a1975da7d79277c2705727a56894ba0fb246adaabb1f4632e3")
        self.assertEqual(ref.CHAIN_IDS[1].hex(), "76ee3cc98646292206cd3e86f74d88b4dcc1d937088645e9b0cbca84b7ce74eb")
        self.assertEqual(ref.CHAIN_IDS[2].hex(), "48ca7cd3c8de5b6a4d53d2861fbdaedca141553559f9be9520068053cda8430b")
        self.assertEqual(ref.CHAIN_IDS[3], ref.MAINNET_GENESIS_HASH)
        self.assertEqual(ref.STANDARD_ADDRESS_PREFIX, {0: 18, 1: 24, 2: 53, 3: 18})
        self.assertEqual(ref.NETTYPE_TO_NETWORK, {"mainnet": 0, "stagenet": 1, "testnet": 2, "fakechain": 3})


# =============================================================================
# ID strings (section 0)
# =============================================================================


class TestIdString(unittest.TestCase):
    def test_examples(self):
        good = [b"a", b"0", b"a.b", b"a-b", b"a_b", b"app-", b"x--y..z__w", gen.APP_ID_128_ALL]
        bad = [
            b"",
            b"A",
            b".a",
            b"-a",
            b"_a",
            b"a\n",
            b"\na",
            b"a b",
            b"a\x80",
            b"a/b",
            b"a:b",
            b"a`",
            b"a{",
            b"abc\n",
            b"\nabc",
            b"ab\x00",
            b"\x00",
            "é".encode(),
        ]
        for s in good:
            self.assertTrue(ref.is_id_string(s), s)
        for s in bad:
            self.assertFalse(ref.is_id_string(s), s)

    def test_every_byte_against_the_ranges(self):
        first = set(range(0x61, 0x7B)) | set(range(0x30, 0x3A))
        later = first | {0x2E, 0x5F, 0x2D}
        for c in range(256):
            self.assertEqual(ref.is_id_string(bytes([c])), c in first, c)
            self.assertEqual(ref.is_id_string(b"a" + bytes([c])), c in later, c)
            self.assertEqual(ref.is_id_string(b"a" + bytes([c]) + b"z"), c in later, c)

    def test_text_must_be_encoded_first(self):
        with self.assertRaises(TypeError):
            ref.is_id_string("abc")

    def test_regex_end_of_line_allowance_is_the_pitfall(self):
        # The trap section 0 rules out: '$' accepts one trailing newline.
        loose = re.compile(rb"^[a-z0-9][a-z0-9._-]*$")
        self.assertIsNotNone(loose.match(b"abc\n"))
        self.assertFalse(ref.is_id_string(b"abc\n"))
        # re.fullmatch has no such allowance and agrees with the byte ranges.
        strict = re.compile(rb"[a-z0-9][a-z0-9._-]*")
        corpus = [det_bytes(f"id/{i}", i % 9) for i in range(300)]
        corpus += [bytes([a, b]) for a in range(0, 256, 3) for b in (0x0A, 0x2E, 0x61, 0x80)]
        for s in corpus:
            self.assertEqual(strict.fullmatch(s) is not None, ref.is_id_string(s), s)


# =============================================================================
# Monero Base58 (section 4.1 step 1)
# =============================================================================

# Block encodings of Monero's Base58 (fixed-width, left-padded with '1').
BLOCK_VECTORS = [
    ("00", "11"),
    ("39", "1z"),
    ("ff", "5Q"),
    ("0000", "111"),
    ("0039", "11z"),
    ("0100", "15R"),
    ("ffff", "LUv"),
    ("000000", "11111"),
    ("000039", "1111z"),
    ("010000", "11LUw"),
    ("ffffff", "2UzHL"),
    ("00000039", "11111z"),
    ("ffffffff", "7YXq9G"),
    ("0000000039", "111111z"),
    ("ffffffffff", "VtB5VXc"),
    ("000000000039", "11111111z"),
    ("ffffffffffff", "3CUsUpv9t"),
    ("00000000000039", "111111111z"),
    ("ffffffffffffff", "Ahg1opVcGW"),
    ("0000000000000039", "1111111111z"),
    ("ffffffffffffffff", "jpXCZedGfVQ"),
]


class TestBase58(unittest.TestCase, ErrorAssertions):
    def test_block_vectors(self):
        for hexdata, text in BLOCK_VECTORS:
            with self.subTest(hexdata=hexdata):
                self.assertEqual(ref.base58_encode(bytes.fromhex(hexdata)), text)
                self.assertEqual(ref.base58_decode(text), bytes.fromhex(hexdata))
                self.assertEqual(ref.base58_decode(text.encode("ascii")), bytes.fromhex(hexdata))

    def test_block_vectors_agree_with_integer_arithmetic(self):
        for hexdata, text in BLOCK_VECTORS:
            value = 0
            for ch in text:
                value = value * 58 + ref.BASE58_ALPHABET.index(ch)
            self.assertEqual(value, int(hexdata, 16))

    def test_section_4_1_examples(self):
        self.assertProtocolError("BadBase58", ref.base58_decode, "1")
        self.assertProtocolError("BadBase58", ref.base58_decode, "1111")
        self.assertEqual(ref.base58_decode("11"), b"\x00")
        self.assertProtocolError("BadBase58", ref.base58_decode, "5R")
        self.assertEqual(ref.base58_decode(""), b"")

    def test_round_trip_every_length(self):
        for n in range(0, 201):
            for data in (det_bytes("b58", n), bytes(n), b"\xff" * n):
                enc = ref.base58_encode(data)
                with self.subTest(n=n, data=data[:4].hex()):
                    self.assertEqual(len(enc), 11 * (n // 8) + ref.ENCODED_BLOCK_SIZES[n % 8])
                    self.assertTrue(all(c in ref.BASE58_ALPHABET for c in enc))
                    self.assertEqual(ref.base58_decode(enc), data)

    def test_encoding_is_canonical(self):
        # Any string that decodes must be the encoding of what it decodes to.
        alphabet = ref.BASE58_ALPHABET
        seed = det_bytes("b58-canonical", 4000)
        for i in range(400):
            length = [2, 3, 5, 6, 7, 9, 10, 11, 13, 22, 95][i % 11]
            s = "".join(alphabet[seed[(i * 7 + j) % len(seed)] % 58] for j in range(length))
            try:
                data = ref.base58_decode(s)
            except ProtocolError as err:
                self.assertEqual(err.name, "BadBase58")
                continue
            self.assertEqual(ref.base58_encode(data), s)

    def test_impossible_lengths(self):
        for length in range(0, 120):
            s = "2" * length
            if length % 11 in (1, 4, 8):
                self.assertProtocolError("BadBase58", ref.base58_decode, s)
            else:
                ref.base58_decode(s)

    def test_byte_length_decides_the_blocks(self):
        # 'é' is one character but two UTF-8 bytes; every such string fails
        # anyway, because bytes >= 0x80 are outside the alphabet.
        for s in ("é", "1" * 10 + "é", "1" * 9 + "é", "€", "1" * 94 + "é"):
            self.assertProtocolError("BadBase58", ref.base58_decode, s)
        self.assertEqual(len(("1" * 10 + "é").encode()), 12)

    def test_characters_outside_alphabet(self):
        for ch in "0OIl+/ =\né\x00":
            self.assertProtocolError("BadBase58", ref.base58_decode, "1" + ch)
            self.assertProtocolError("BadBase58", ref.base58_decode, ch + "1111111111")

    def test_no_case_folding_or_trimming(self):
        self.assertNotEqual(ref.base58_decode("1a"), ref.base58_decode("1A"))
        self.assertProtocolError("BadBase58", ref.base58_decode, " 11")
        self.assertProtocolError("BadBase58", ref.base58_decode, "11\n")

    def test_block_overflow(self):
        self.assertEqual(ref.base58_decode("5Q"), b"\xff")
        self.assertProtocolError("BadBase58", ref.base58_decode, "5R")
        self.assertProtocolError("BadBase58", ref.base58_decode, "zz")
        self.assertEqual(ref.base58_decode("jpXCZedGfVQ"), b"\xff" * 8)
        self.assertProtocolError("BadBase58", ref.base58_decode, "jpXCZedGfVR")
        self.assertProtocolError("BadBase58", ref.base58_decode, "z" * 11)
        self.assertEqual(ref.base58_decode("VtB5VXc"), b"\xff" * 5)
        self.assertProtocolError("BadBase58", ref.base58_decode, "VtB5VXd")
        # overflow in a later block of a longer string
        self.assertProtocolError("BadBase58", ref.base58_decode, "1" * 11 + "zz")


# =============================================================================
# Addresses and recipient commitment (section 4)
# =============================================================================


class TestAddress(unittest.TestCase, ErrorAssertions):
    def test_real_stagenet_address(self):
        dec = ref.decode_address(gen.REAL_STAGENET_ADDRESS, 1)
        self.assertEqual(dec.prefix, 24)
        self.assertEqual(len(gen.REAL_STAGENET_ADDRESS), 95)
        self.assertEqual(ref.keccak256(dec.payload)[:4], dec.checksum)
        self.assertTrue(gen.ed25519_is_point(dec.spend_public_key))
        self.assertTrue(gen.ed25519_is_point(dec.view_public_key))
        for other in (0, 2, 3):
            self.assertProtocolError("WrongAddressPrefix", ref.decode_address, gen.REAL_STAGENET_ADDRESS, other)

    def test_real_mainnet_address(self):
        for network in (0, 3):  # regtest uses mainnet prefixes
            dec = ref.decode_address(gen.REAL_MAINNET_ADDRESS, network)
            self.assertEqual(dec.prefix, 18)
        self.assertTrue(gen.ed25519_is_point(dec.spend_public_key))
        self.assertTrue(gen.ed25519_is_point(dec.view_public_key))
        for other in (1, 2):
            self.assertProtocolError("WrongAddressPrefix", ref.decode_address, gen.REAL_MAINNET_ADDRESS, other)

    def test_keys_are_opaque(self):
        for spend, view in ((b"\xff" * 32, b"\xff" * 32), (bytes(32), bytes(32)), (b"\x01" + bytes(31), b"\x02" * 32)):
            addr = ref.encode_address(24, spend, view)
            dec = ref.decode_address(addr, 1)
            self.assertEqual((dec.spend_public_key, dec.view_public_key), (spend, view))
        self.assertFalse(gen.ed25519_is_point(b"\xff" * 32))

    def test_error_order(self):
        data = ref.base58_decode(gen.REAL_STAGENET_ADDRESS)
        # Wrong length wins over a bad checksum.
        self.assertProtocolError("BadAddressLength", ref.decode_address, ref.base58_encode(data[:-1] + b"\x00\x00"), 1)
        # Bad checksum wins over a wrong prefix.
        bad = bytearray(data)
        bad[0] = 53
        self.assertProtocolError("BadChecksum", ref.decode_address, ref.base58_encode(bytes(bad)), 1)
        self.assertProtocolError("BadAddressLength", ref.decode_address, "", 1)

    def test_network_is_validated_before_decoding(self):
        for network in (4, -1, True, "1", None):
            with self.assertRaises(ValueError):
                ref.decode_address("1", network)  # not BadBase58: the caller's error comes first

    def test_prefix_is_one_byte_never_a_varint(self):
        s, w = gen.monero_public_keys("test/varint")
        for prefix in (0x80, 0x98, 0xFF):
            addr = ref.encode_address(prefix, s, w)
            self.assertEqual(len(ref.base58_decode(addr)), 69)
            self.assertProtocolError("WrongAddressPrefix", ref.decode_address, addr, 1)

    def test_commitment_formula(self):
        agreement = det_bytes("agreement", 32)
        payload = ref.decode_address(gen.REAL_STAGENET_ADDRESS, 1).payload
        want = hashlib.sha256(b"LOGOS/XMR-RECIPIENT/V1\x00" + agreement + payload).digest()
        self.assertEqual(ref.recipient_commitment(agreement, payload), want)
        self.assertEqual(ref.recipient_commitment_for_address(agreement, gen.REAL_STAGENET_ADDRESS, 1), want)
        with self.assertRaises(ValueError):
            ref.recipient_commitment(agreement, payload + b"\x00")  # checksum must be excluded

    def test_encode_address_round_trip(self):
        spend, view = gen.monero_public_keys("test/round-trip")
        for network, prefix in ref.STANDARD_ADDRESS_PREFIX.items():
            addr = ref.encode_address(prefix, spend, view)
            dec = ref.decode_address(addr, network)
            self.assertEqual((dec.spend_public_key, dec.view_public_key), (spend, view))


# =============================================================================
# Statement (section 1)
# =============================================================================

ADDENDUM_OFFSETS = [  # section 1.1 table, offsets as printed there
    ("version", lambda L: 0),
    ("agreement_id", lambda L: 2),
    ("app_id_length", lambda L: 34),
    ("app_id", lambda L: 36),
    ("xmr_network", lambda L: 36 + L),
    ("xmr_chain_id", lambda L: 37 + L),
    ("recipient_commitment", lambda L: 69 + L),
    ("amount_atomic", lambda L: 101 + L),
    ("txid", lambda L: 109 + L),
    ("output_index", lambda L: 141 + L),
    ("deposit_height", lambda L: 145 + L),
    ("deposit_block_hash", lambda L: 153 + L),
    ("confirmations_required", lambda L: 185 + L),
    ("unlock_time_required", lambda L: 189 + L),
    ("observer_set_id", lambda L: 197 + L),
    ("not_after_lez_height", lambda L: 229 + L),
    ("end", lambda L: 237 + L),
]


class TestStatement(unittest.TestCase, ErrorAssertions):
    def test_domains(self):
        self.assertEqual(ref.STATEMENT_DOMAIN, b"LOGOS/XMR-PAYMENT-ATTESTATION/V1\x00")
        self.assertEqual(len(ref.STATEMENT_DOMAIN), 33)
        self.assertEqual(len(ref.RECIPIENT_DOMAIN), 23)
        self.assertEqual(len(ref.SET_DOMAIN), 26)

    def test_offsets_match_addendum_table(self):
        for app in (b"a", gen.APP_ID_PILOT, gen.APP_ID_128_ALL):
            L = len(app)
            marks = {
                "agreement_id": det_bytes("agr", 32),
                "xmr_chain_id": det_bytes("chain", 32),
                "recipient_commitment": det_bytes("rc", 32),
                "txid": det_bytes("txid", 32),
                "deposit_block_hash": det_bytes("dbh", 32),
                "observer_set_id": det_bytes("osid", 32),
            }
            st = base_statement(
                app_id=app,
                xmr_network=2,
                amount_atomic=0x1112131415161718,
                output_index=0x21222324,
                deposit_height=0x3132333435363738,
                confirmations_required=0x3E7,
                not_after_lez_height=0x4142434445464748,
                **marks,
            )
            data = ref.encode_statement(st)
            off = {name: fn(L) for name, fn in ADDENDUM_OFFSETS}
            self.assertEqual(off, ref.statement_field_offsets(L))
            self.assertEqual(len(data), off["end"])
            self.assertEqual(data[0:2], b"\x01\x00")
            self.assertEqual(data[off["app_id_length"] : off["app_id_length"] + 2], struct.pack("<H", L))
            self.assertEqual(data[off["app_id"] : off["app_id"] + L], app)
            self.assertEqual(data[off["xmr_network"]], 2)
            for name, value in marks.items():
                self.assertEqual(data[off[name] : off[name] + 32], value, name)
            self.assertEqual(data[off["amount_atomic"] : off["amount_atomic"] + 8], bytes.fromhex("1817161514131211"))
            self.assertEqual(data[off["output_index"] : off["output_index"] + 4], bytes.fromhex("24232221"))
            self.assertEqual(data[off["deposit_height"] : off["deposit_height"] + 8], bytes.fromhex("3837363534333231"))
            self.assertEqual(
                data[off["confirmations_required"] : off["confirmations_required"] + 4], bytes.fromhex("e7030000")
            )
            self.assertEqual(data[off["unlock_time_required"] : off["unlock_time_required"] + 8], bytes(8))
            self.assertEqual(
                data[off["not_after_lez_height"] : off["not_after_lez_height"] + 8], bytes.fromhex("4847464544434241")
            )

    def test_struct_packing_matches_every_vector(self):
        # Independent packing path: one struct format string per app_id length.
        _, doc = load_vectors_file()
        for e in doc["statement_valid"]:
            f = e["fields"]
            app = f["app_id"].encode("ascii")
            packed = struct.pack(
                f"<H32sH{len(app)}sB32s32sQ32sIQ32sIQ32sQ",
                f["version"],
                bytes.fromhex(f["agreement_id"]),
                len(app),
                app,
                f["xmr_network"],
                bytes.fromhex(f["xmr_chain_id"]),
                bytes.fromhex(f["recipient_commitment"]),
                int(f["amount_atomic"]),
                bytes.fromhex(f["txid"]),
                int(f["output_index"]),
                int(f["deposit_height"]),
                bytes.fromhex(f["deposit_block_hash"]),
                int(f["confirmations_required"]),
                int(f["unlock_time_required"]),
                bytes.fromhex(f["observer_set_id"]),
                int(f["not_after_lez_height"]),
            )
            self.assertEqual(packed.hex(), e["bytes"], e["name"])
            self.assertEqual(
                hashlib.sha256(b"LOGOS/XMR-PAYMENT-ATTESTATION/V1\x00" + packed).hexdigest(), e["statement_hash"]
            )

    def test_size_bounds(self):
        self.assertEqual(len(ref.encode_statement(base_statement(app_id=b"a"))), 238)
        self.assertEqual(len(ref.encode_statement(base_statement(app_id=b"a" * 128))), 365)

    def test_round_trip(self):
        st = base_statement()
        self.assertEqual(ref.decode_statement(ref.encode_statement(st)), st)

    def test_every_proper_prefix_is_truncated(self):
        for app in (b"a", gen.APP_ID_PILOT):
            data = ref.encode_statement(base_statement(app_id=app))
            for cut in range(len(data)):
                with self.subTest(app=app, cut=cut):
                    self.assertProtocolError("Truncated", ref.decode_statement, data[:cut])

    def test_every_extension_is_trailing(self):
        data = ref.encode_statement(base_statement())
        for extra in (b"\x00", b"\x01", b"\xff", b"\x00" * 100, data):
            self.assertProtocolError("TrailingBytes", ref.decode_statement, data + extra)

    def test_no_total_length_decision(self):
        # A huge input fails on its first bad field, exactly like a short one.
        big = gen.raw_statement(gen.fields(version=2)) + bytes(10**6)
        self.assertProtocolError("BadVersion", ref.decode_statement, big)
        big = gen.raw_statement(gen.fields(), app_len=0) + bytes(10**6)
        self.assertProtocolError("BadAppIdLength", ref.decode_statement, big)

    def test_encoder_refuses_with_decoder_names(self):
        cases = [
            ("BadVersion", dict(version=2)),
            ("BadVersion", dict(version=0)),
            ("BadVersion", dict(version=65535)),
            ("BadAppIdLength", dict(app_id=b"")),
            ("BadAppIdLength", dict(app_id=b"a" * 129)),
            ("BadAppIdLength", dict(app_id="é" * 65)),
            ("BadAppIdChars", dict(app_id=b"A")),
            ("BadAppIdChars", dict(app_id=b"app\n")),
            ("BadAppIdChars", dict(app_id="abc\n")),
            ("BadAppIdChars", dict(app_id="\nabc")),
            ("BadAppIdChars", dict(app_id="ab\x00")),
            ("BadAppIdChars", dict(app_id=b".app")),
            ("BadAppIdChars", dict(app_id="é")),
            ("BadAppIdChars", dict(app_id="é" * 64)),
            ("UnknownNetwork", dict(xmr_network=4)),
            ("UnknownNetwork", dict(xmr_network=255)),
            ("ZeroAmount", dict(amount_atomic=0)),
            ("ZeroDepositHeight", dict(deposit_height=0)),
            ("BadConfirmations", dict(confirmations_required=0)),
            ("BadConfirmations", dict(confirmations_required=1001)),
            ("NonZeroUnlockTime", dict(unlock_time_required=1)),
            # first failing rule in field order wins
            ("BadVersion", dict(version=2, amount_atomic=0)),
            ("BadAppIdChars", dict(app_id=b"X", xmr_network=9)),
            ("BadAppIdLength", dict(app_id="", xmr_network=4)),
            ("BadAppIdLength", dict(app_id="A" * 129)),
            ("ZeroAmount", dict(amount_atomic=0, unlock_time_required=5)),
        ]
        for name, over in cases:
            with self.subTest(name=name, over=over):
                st = base_statement(**over)
                self.assertProtocolError(name, ref.encode_statement, st)
                self.assertProtocolError(name, ref.validate_statement, st)
                # and the decoder agrees on the same values
                self.assertProtocolError(name, ref.decode_statement, gen.raw_statement(gen.fields(**over)))

    def test_encoder_byte_lengths(self):
        for app, name in (
            ("é" * 64, "BadAppIdChars"),  # 128 bytes: the length passes, the bytes fail
            ("é" * 65, "BadAppIdLength"),  # 65 characters, 130 bytes
            ("é" * 100, "BadAppIdLength"),  # 200 bytes
            ("\U0001f600" * 32, "BadAppIdChars"),  # 128 bytes
            ("\U0001f600" * 33, "BadAppIdLength"),  # 33 characters, 66 UTF-16 units, 132 bytes
            ("a" * 65536, "BadAppIdLength"),  # a u16 prefix would wrap to 0
            ("a" * 65537, "BadAppIdLength"),  # ... and to 1, which a wrapped check would pass
        ):
            with self.subTest(app=app[:3], n=len(app)):
                self.assertProtocolError(name, ref.encode_statement, base_statement(app_id=app))

    def test_representability_is_checked_before_rules(self):
        # Unrepresentable values never reach the rules: TypeError/ValueError,
        # even when an earlier field breaks a rule.
        for over, exc in (
            (dict(version=2, agreement_id=b"\x00" * 31), ValueError),
            (dict(version=2, amount_atomic=-1), ValueError),
            (dict(version=0, not_after_lez_height=1 << 64), ValueError),
            (dict(app_id="", output_index=1 << 32), ValueError),
            (dict(xmr_network=256), ValueError),
            (dict(version=65536), ValueError),
            (dict(version=2, app_id="\ud800"), ValueError),  # lone surrogate: no UTF-8 form
            (dict(version=2, amount_atomic=True), TypeError),
            (dict(version=2, txid="00" * 32), TypeError),
        ):
            with self.subTest(over=over):
                with self.assertRaises(exc):
                    ref.encode_statement(base_statement(**over))

    def test_statement_hash_formula(self):
        data = ref.encode_statement(base_statement())
        self.assertEqual(
            ref.statement_hash(data),
            hashlib.sha256(b"LOGOS/XMR-PAYMENT-ATTESTATION/V1\x00" + data).digest(),
        )
        st, h = ref.decode_and_hash(data)
        self.assertEqual(h, ref.statement_hash(data))


# =============================================================================
# Expiry (section 6)
# =============================================================================


class TestExpiry(unittest.TestCase):
    def test_inclusive_and_direct(self):
        for limit in (0, 1, 920000, ref.U64_MAX - 1):
            self.assertTrue(ref.is_live_at(limit, limit))
            self.assertTrue(ref.is_live_at(limit, 0))
            self.assertFalse(ref.is_live_at(limit, limit + 1))
        self.assertTrue(ref.is_live_at(ref.U64_MAX, ref.U64_MAX))
        self.assertTrue(ref.is_live_at(ref.U64_MAX, 0))

    def test_statement_method(self):
        st = base_statement(not_after_lez_height=920000)
        self.assertTrue(st.is_live_at(920000))
        self.assertFalse(st.is_live_at(920001))
        self.assertTrue(base_statement(not_after_lez_height=ref.U64_MAX).is_live_at(ref.U64_MAX))

    def test_exclusive_end_checked_addition(self):
        self.assertEqual(ref.exclusive_end(0), 1)
        self.assertEqual(ref.exclusive_end(920000), 920001)
        self.assertEqual(ref.exclusive_end(ref.U64_MAX - 1), ref.U64_MAX)
        self.assertIsNone(ref.exclusive_end(ref.U64_MAX))  # no end, never a wrap to 0
        self.assertIsNone(base_statement(not_after_lez_height=ref.U64_MAX).exclusive_end())
        for limit in (0, 5, ref.U64_MAX - 1):
            end = ref.exclusive_end(limit)
            for h in (limit, limit + 1):
                self.assertEqual(ref.is_live_at(limit, h), h < end)

    def test_values_are_u64(self):
        for args in ((-1, 0), (0, -1), (1 << 64, 0), (0, 1 << 64), (True, 0), (0, 1.0)):
            with self.assertRaises((TypeError, ValueError)):
                ref.is_live_at(*args)
        with self.assertRaises(ValueError):
            ref.exclusive_end(1 << 64)


# =============================================================================
# Policies and the observer rule (section 3)
# =============================================================================


class TestPolicy(unittest.TestCase, ErrorAssertions):
    def test_stage_a(self):
        ref.check_policy(base_statement(), "stage_a")
        self.assertProtocolError("PolicyNetwork", ref.check_policy, base_statement(xmr_network=0), "stage_a")
        self.assertProtocolError(
            "PolicyChainId", ref.check_policy, base_statement(xmr_chain_id=ref.MAINNET_GENESIS_HASH), "stage_a"
        )
        both = base_statement(xmr_network=0, xmr_chain_id=ref.MAINNET_GENESIS_HASH)
        self.assertProtocolError("PolicyNetwork", ref.check_policy, both, "stage_a")
        reversed_chain = base_statement(xmr_chain_id=ref.STAGENET_GENESIS_HASH[::-1])
        self.assertProtocolError("PolicyChainId", ref.check_policy, reversed_chain, "stage_a")

    def test_development_checks_network_then_chain(self):
        ref.check_policy(base_statement(xmr_network=3, xmr_chain_id=ref.MAINNET_GENESIS_HASH), "development")
        for chain in (ref.STAGENET_GENESIS_HASH, ref.TESTNET_GENESIS_HASH, bytes(32)):
            self.assertProtocolError(
                "PolicyChainId", ref.check_policy, base_statement(xmr_network=3, xmr_chain_id=chain), "development"
            )
        for net in (0, 1, 2):
            for chain in (ref.MAINNET_GENESIS_HASH, ref.STAGENET_GENESIS_HASH):
                self.assertProtocolError(
                    "PolicyNetwork",
                    ref.check_policy,
                    base_statement(xmr_network=net, xmr_chain_id=chain),
                    "development",
                )

    def test_policies_apply_after_decoding(self):
        good = ref.encode_statement(base_statement())
        self.assertEqual(ref.check_policy_bytes(good, "stage_a"), base_statement())
        self.assertProtocolError("Truncated", ref.check_policy_bytes, good[:-1], "stage_a")
        regtest_bad = gen.raw_statement(gen.fields(xmr_network=3, amount_atomic=0))
        self.assertProtocolError("ZeroAmount", ref.check_policy_bytes, regtest_bad, "stage_a")

    def test_unknown_policy(self):
        with self.assertRaises(ValueError):
            ref.check_policy(base_statement(), "stage-a")

    def test_observer_daemon_rule(self):
        stage_a = base_statement()
        mainnet = base_statement(xmr_network=0, xmr_chain_id=ref.MAINNET_GENESIS_HASH)
        regtest = base_statement(xmr_network=3, xmr_chain_id=ref.MAINNET_GENESIS_HASH)
        self.assertTrue(ref.observer_may_sign(stage_a, "stagenet", ref.STAGENET_GENESIS_HASH))
        self.assertTrue(ref.observer_may_sign(mainnet, "mainnet", ref.MAINNET_GENESIS_HASH))
        self.assertTrue(ref.observer_may_sign(regtest, "fakechain", ref.MAINNET_GENESIS_HASH))
        # A regtest daemon never backs a mainnet statement, though both use block 0 of mainnet.
        self.assertFalse(ref.observer_may_sign(mainnet, "fakechain", ref.MAINNET_GENESIS_HASH))
        self.assertFalse(ref.observer_may_sign(regtest, "mainnet", ref.MAINNET_GENESIS_HASH))
        self.assertFalse(ref.observer_may_sign(stage_a, "testnet", ref.STAGENET_GENESIS_HASH))
        self.assertFalse(ref.observer_may_sign(stage_a, "stagenet", ref.TESTNET_GENESIS_HASH))
        # Monero's internal enum is never cast: get_info says "fakechain", not "regtest".
        self.assertFalse(ref.observer_may_sign(regtest, "regtest", ref.MAINNET_GENESIS_HASH))
        self.assertFalse(ref.observer_may_sign(stage_a, 1, ref.STAGENET_GENESIS_HASH))


# =============================================================================
# Registry (section 5.1, 5.2)
# =============================================================================


class TestRegistry(unittest.TestCase, ErrorAssertions):
    def pilot(self):
        return [(oid, gen.PILOT_PUBKEYS[oid]) for oid in gen.PILOT_IDS]

    def test_any_input_order_gives_canonical_bytes(self):
        recs = self.pilot()
        want = ref.encode_registry(3, recs, 1)
        for perm in itertools.permutations(recs):
            self.assertEqual(ref.encode_registry(3, list(perm), 1), want)

    def test_layout(self):
        data = ref.encode_registry(3, self.pilot(), 0x0102030405060708)
        self.assertEqual(data[:4], b"\x01\x00\x03\x05")
        self.assertEqual(data[4], 10)
        self.assertEqual(data[5:15], b"observer-1")
        self.assertEqual(data[15:47], gen.PILOT_PUBKEYS["observer-1"])
        self.assertEqual(data[-8:], bytes.fromhex("0807060504030201"))
        self.assertEqual(len(data), 4 + 5 * (1 + 10 + 32) + 8)

    def test_prefix_sorts_first(self):
        ids = ["obs-1", "o", "obs0", "obs", "obs_1", "obs.1", "obsa", "9", "0"]
        recs = [(oid, gen.reg_key(f"t/{oid}")) for oid in ids]
        reg = ref.decode_registry(ref.encode_registry(5, recs, 0))
        self.assertEqual(
            [r.observer_id for r in reg.observers], ["0", "9", "o", "obs", "obs-1", "obs.1", "obs0", "obs_1", "obsa"]
        )

    def test_threshold_rule_table(self):
        keys = [(f"k{i:02d}", gen.reg_key(f"tt/{i}")) for i in range(16)]
        for n in range(1, 17):
            for t in range(0, 18):
                if t == 0:
                    want = "BadThreshold"
                elif t > n or 2 * t <= n:
                    want = "BadThreshold"
                else:
                    want = None
                with self.subTest(n=n, t=t):
                    raw = gen.raw_registry([(oid.encode(), pk) for oid, pk in keys[:n]], t=t)
                    if want is None:
                        ref.decode_registry(raw)
                        self.assertEqual(ref.encode_registry(t, keys[:n], 1), raw)
                    else:
                        self.assertProtocolError(want, ref.decode_registry, raw)
                        self.assertProtocolError(want, ref.encode_registry, t, keys[:n], 1)

    def test_encoder_refusal_names(self):
        recs = self.pilot()
        k1, k2 = recs[0][1], recs[1][1]
        x5 = (5).to_bytes(32, "big")
        cases = [
            ("BadThreshold", lambda: ref.encode_registry(0, recs, 1)),
            ("BadThreshold", lambda: ref.encode_registry(6, recs, 1)),
            ("BadThreshold", lambda: ref.encode_registry(2, recs, 1)),  # 2t = 4 <= 5
            ("BadThreshold", lambda: ref.encode_registry(1, recs[:2], 1)),  # 2t = n
            ("BadObserverCount", lambda: ref.encode_registry(1, [], 1)),
            (
                "BadObserverCount",
                lambda: ref.encode_registry(9, [(f"o{i:02d}", gen.reg_key(f"c/{i}")) for i in range(17)], 1),
            ),
            ("BadObserverIdLength", lambda: ref.encode_registry(1, [("", k1)], 1)),
            ("BadObserverIdLength", lambda: ref.encode_registry(1, [("a" * 65, k1)], 1)),
            ("BadObserverIdLength", lambda: ref.encode_registry(1, [("a" * 257, k1)], 1)),
            ("BadObserverIdLength", lambda: ref.encode_registry(1, [("é" * 33, k1)], 1)),
            ("BadObserverIdChars", lambda: ref.encode_registry(1, [("Observer", k1)], 1)),
            ("BadObserverIdChars", lambda: ref.encode_registry(1, [("obs\n", k1)], 1)),
            ("BadObserverIdChars", lambda: ref.encode_registry(1, [("ab\x00", k1)], 1)),
            ("BadObserverIdChars", lambda: ref.encode_registry(1, [("\nabc", k1)], 1)),
            ("ObserverIdsNotStrictlyIncreasing", lambda: ref.encode_registry(2, [("a", k1), ("a", k2)], 1)),
            ("ObserverIdsNotStrictlyIncreasing", lambda: ref.encode_registry(2, [("a", k1), ("a", k1)], 1)),
            ("InvalidPublicKey", lambda: ref.encode_registry(1, [("a", P.to_bytes(32, "big"))], 1)),
            ("InvalidPublicKey", lambda: ref.encode_registry(1, [("a", x5)], 1)),
            ("DuplicatePublicKey", lambda: ref.encode_registry(2, [("a", k1), ("b", k1)], 1)),
            # t = 0 is reported before n is looked at
            ("BadThreshold", lambda: ref.encode_registry(0, [], 1)),
            # n out of range is reported before t <= n and 2t > n
            ("BadObserverCount", lambda: ref.encode_registry(20, [], 1)),
            ("BadObserverCount", lambda: ref.encode_registry(1, [(f"o{i:03d}", k1) for i in range(257)], 1)),
        ]
        for name, fn in cases:
            with self.subTest(name=name):
                self.assertProtocolError(name, fn)

    def test_tie_break_by_public_key_makes_order_irrelevant(self):
        k1, k2, k3 = (gen.PILOT_PUBKEYS[f"observer-{i}"] for i in (1, 2, 3))
        x5 = (5).to_bytes(32, "big")
        ff = b"\xff" * 32
        groups = [
            ([("obs", x5), ("obs", k1)], "InvalidPublicKey"),  # invalid key sorts first
            ([("obs", ff), ("obs", k1)], "ObserverIdsNotStrictlyIncreasing"),  # invalid key sorts last
            ([("obs", k1), ("obs", k2), ("zz", k3)], "ObserverIdsNotStrictlyIncreasing"),
        ]
        for recs, want in groups:
            for perm in itertools.permutations(recs):
                with self.subTest(perm=perm):
                    self.assertProtocolError(want, ref.encode_registry, len(recs), list(perm), 1)

    def test_rules_follow_sorted_order(self):
        k1 = gen.PILOT_PUBKEYS["observer-1"]
        x5 = (5).to_bytes(32, "big")
        # 'O' (0x4f) < 'o' (0x6f): the bad id is checked before the invalid key.
        self.assertProtocolError(
            "BadObserverIdChars", ref.encode_registry, 2, [("observer-2", x5), ("Observer-1", k1)], 1
        )
        self.assertProtocolError("InvalidPublicKey", ref.encode_registry, 2, [("zzz\n", k1), ("observer-1", x5)], 1)

    def test_encoder_representability(self):
        recs = self.pilot()
        for args, exc in (
            ((256, recs, 1), ValueError),  # threshold is a u8
            ((-1, recs, 1), ValueError),
            ((True, recs, 1), TypeError),
            ((3, recs, 1 << 64), ValueError),
            ((3, recs[:4] + [("observer-5", b"\x00" * 31)], 1), ValueError),
            ((0, recs[:4] + [("observer-5", b"\x00" * 31)], 1), ValueError),  # before BadThreshold
            ((3, recs[:4] + [("\udc80", recs[4][1])], 1), ValueError),  # no UTF-8 form
            ((3, recs[:4] + [(5, recs[4][1])], 1), TypeError),
        ):
            with self.subTest(args=args[0]):
                with self.assertRaises(exc):
                    ref.encode_registry(*args)
        with self.assertRaises(TypeError):
            ref.encode_registry(3, recs, 1, version=2)  # the encoder always writes version 1

    def test_records_are_three_fields(self):
        k1 = gen.PILOT_PUBKEYS["observer-1"]
        head = gen.u16(1) + b"\x01\x01"
        self.assertProtocolError("Truncated", ref.decode_registry, head)  # id_len missing
        self.assertProtocolError("Truncated", ref.decode_registry, head + b"\x0a" + b"observer")  # id short
        # The id is complete, so its rules run before the key is found short.
        self.assertProtocolError("BadObserverIdChars", ref.decode_registry, head + b"\x0aObserver-1" + k1[:3])
        self.assertProtocolError("Truncated", ref.decode_registry, head + b"\x0aobserver-1" + k1[:31])
        # id_len is checked before testing whether its bytes remain.
        self.assertProtocolError("BadObserverIdLength", ref.decode_registry, head + b"\x41")

    def test_every_proper_prefix_is_truncated(self):
        data = ref.encode_registry(3, self.pilot(), 1)
        for cut in range(len(data)):
            self.assertProtocolError("Truncated", ref.decode_registry, data[:cut])

    def test_observer_set_id(self):
        data = ref.encode_registry(3, self.pilot(), 1)
        self.assertEqual(
            ref.observer_set_id(data), hashlib.sha256(b"LOGOS/XMR-OBSERVER-SET/V1\x00" + data).digest()
        )
        other_epoch = ref.encode_registry(3, self.pilot(), 2)
        self.assertNotEqual(ref.observer_set_id(data), ref.observer_set_id(other_epoch))
        self.assertProtocolError("TrailingBytes", ref.observer_set_id, data + b"\x00")


# =============================================================================
# Approvals (section 5.3)
# =============================================================================


class TestApprovals(unittest.TestCase, ErrorAssertions):
    @classmethod
    def setUpClass(cls):
        cls.reg = gen.PILOT_REGISTRY
        cls.h = ref.statement_hash(ref.encode_statement(base_statement()))
        cls.sig = {
            oid: ref.sign(gen.PILOT_SECRETS[oid], cls.h, gen.derive(f"attestation/aux/typical/{oid}"))
            for oid in gen.PILOT_IDS
        }
        s1 = cls.sig["observer-1"]
        cls.bad1 = s1[:63] + bytes([s1[63] ^ 1])

    def ok(self, *nums):
        return [(f"observer-{i}", self.sig[f"observer-{i}"]) for i in nums]

    def check(self, approvals, registry=None):
        return ref.check_approvals(self.reg if registry is None else registry, self.h, approvals)

    def test_accepts_t_to_n(self):
        self.assertEqual(self.check(self.ok(1, 2, 3)), 3)
        self.assertEqual(self.check(self.ok(5, 1, 3, 2)), 4)
        self.assertEqual(self.check(self.ok(1, 2, 3, 4, 5)), 5)
        self.assertEqual(ref.approvals_result(self.reg, self.h, self.ok(1, 2, 3)), (3, None))

    def test_each_error(self):
        self.assertProtocolError("TooManyApprovals", self.check, self.ok(1, 2, 3, 4, 5, 1))
        self.assertProtocolError("UnknownObserver", self.check, self.ok(1, 2) + [("observer-6", self.sig["observer-1"])])
        self.assertProtocolError("DuplicateObserver", self.check, self.ok(1, 2, 1))
        self.assertProtocolError("BadSignature", self.check, self.ok(2, 3) + [("observer-1", self.bad1)])
        self.assertProtocolError("BelowThreshold", self.check, [])
        self.assertProtocolError("BelowThreshold", self.check, self.ok(4, 5))
        self.assertEqual(ref.approvals_result(self.reg, self.h, []), (None, "BelowThreshold"))

    def test_byte_for_byte_ids(self):
        s3 = self.sig["observer-3"]
        for oid in ("Observer-3", "observer-3\n", "observer-3\x00", " observer-3", "", "observer-3é", b"observer-3 "):
            self.assertProtocolError("UnknownObserver", self.check, self.ok(1, 2) + [(oid, s3)])
        # bytes and str forms of a registered id are the same id
        self.assertEqual(self.check(self.ok(1, 2) + [(b"observer-3", s3)]), 3)

    def test_order(self):
        unknown = ("observer-9", self.sig["observer-1"])
        bad = ("observer-1", self.bad1)
        self.assertProtocolError("TooManyApprovals", self.check, [unknown] * 6)
        self.assertProtocolError("TooManyApprovals", self.check, [bad] + self.ok(2, 3, 4, 5, 2))
        self.assertProtocolError("UnknownObserver", self.check, [unknown, bad])
        self.assertProtocolError("BadSignature", self.check, [bad, unknown])
        self.assertProtocolError("DuplicateObserver", self.check, self.ok(1, 1) + [unknown])
        self.assertProtocolError("UnknownObserver", self.check, [unknown, unknown])
        self.assertProtocolError("DuplicateObserver", self.check, self.ok(2, 3) + [("observer-2", self.bad1)])
        self.assertProtocolError("BadSignature", self.check, self.ok(1, 2, 3) + [("observer-4", self.bad1)])
        self.assertProtocolError("UnknownObserver", self.check, [unknown])  # beats BelowThreshold

    def test_signature_is_over_the_statement_hash(self):
        data = ref.encode_statement(base_statement())
        wrong = ref.sign(gen.PILOT_SECRETS["observer-3"], hashlib.sha256(data).digest(), bytes(32))
        self.assertProtocolError("BadSignature", self.check, self.ok(1, 2) + [("observer-3", wrong)])

    def test_inputs(self):
        with self.assertRaises(ValueError):
            self.check(self.ok(1, 2) + [("observer-3", self.sig["observer-3"][:63])])
        with self.assertRaises(ValueError):
            ref.check_approvals(self.reg, self.h[:31], self.ok(1, 2, 3))
        self.assertProtocolError("TrailingBytes", ref.check_approvals, self.reg + b"\x00", self.h, self.ok(1, 2, 3))
        reg = ref.decode_registry(self.reg)
        self.assertEqual(ref.check_approvals(reg, self.h, self.ok(1, 2, 3)), 3)
        broken = dataclasses.replace(reg, threshold=1)  # 2t <= n: re-validated
        self.assertProtocolError("BadThreshold", ref.check_approvals, broken, self.h, self.ok(1, 2, 3))


# =============================================================================
# BIP-340 (section 2)
# =============================================================================


class TestBip340(unittest.TestCase):
    def test_official_csv(self):
        rows = gen.read_official_csv()
        self.assertEqual(len(rows), 19)
        for row in rows:
            with self.subTest(index=row["index"]):
                pk = bytes.fromhex(row["public key"])
                msg = bytes.fromhex(row["message"])
                sig = bytes.fromhex(row["signature"])
                valid = row["verification result"] == "TRUE"
                self.assertEqual(bip340_general.verify_any_length(pk, msg, sig), valid)
                if len(msg) == 32:
                    self.assertEqual(ref.verify(pk, msg, sig), valid)
                else:
                    with self.assertRaises(ValueError):
                        ref.verify(pk, msg, sig)
                if row["secret key"]:
                    sk = bytes.fromhex(row["secret key"])
                    aux = bytes.fromhex(row["aux_rand"])
                    self.assertEqual(ref.bip340_pubkey(sk), pk)
                    self.assertEqual(bip340_general.sign_any_length(sk, msg, aux), sig)
                    if len(msg) == 32:
                        self.assertEqual(ref.sign(sk, msg, aux), sig)

    def test_official_csv_through_verify_vectors_parser(self):
        rows = vv.read_official_rows(gen.OFFICIAL_CSV)
        self.assertEqual([int(r["index"]) for r in rows], list(range(19)))

    def test_protocol_functions_take_only_32_byte_messages(self):
        sk = gen.PILOT_SECRETS["observer-1"]
        pk = gen.PILOT_PUBKEYS["observer-1"]
        msg = det_bytes("m32", 32)
        sig = ref.sign(sk, msg, bytes(32))
        for bad in (b"", msg[:31], msg + b"\x00", ref.encode_statement(base_statement())):
            with self.assertRaises(ValueError):
                ref.sign(sk, bad, bytes(32))
            with self.assertRaises(ValueError):
                ref.verify(pk, bad, sig)
        with self.assertRaises(ValueError):
            ref.sign(sk, msg, bytes(31))
        with self.assertRaises(TypeError):
            ref.verify(pk, msg.hex(), sig)

    def test_general_functions_are_test_runner_only(self):
        self.assertFalse(hasattr(ref, "bip340_verify"))
        self.assertFalse(hasattr(ref, "bip340_sign"))
        with open(os.path.join(HERE, "xmr_attest_ref.py"), encoding="utf-8") as fh:
            self.assertNotIn("import bip340_general", fh.read())
        code = (
            f"import sys; sys.path.insert(0, {HERE!r}); sys.dont_write_bytecode = True\n"
            "import xmr_attest_ref\n"
            "print('bip340_general' in sys.modules)\n"
        )
        res = subprocess.run([sys.executable, "-I", "-c", code], capture_output=True, text=True, check=True)
        self.assertEqual(res.stdout.strip(), "False")

    def test_signer_self_verification(self):
        sk = gen.PILOT_SECRETS["observer-2"]
        msg = det_bytes("self-check", 32)
        good = ref.sign(sk, msg, bytes(32))
        with mock.patch.object(ref, "_bip340_verify_core", return_value=False):
            with self.assertRaises(ref.SigningError):
                ref.sign(sk, msg, bytes(32))
        faulty = mock.Mock(return_value=(ref.bip340_pubkey(sk), good[:63] + bytes([good[63] ^ 1])))
        with mock.patch.object(ref, "_bip340_sign_core", faulty):
            with self.assertRaises(ref.SigningError):
                ref.sign(sk, msg, bytes(32))
        with mock.patch.object(ref, "_bip340_sign_core", faulty):
            with self.assertRaises(ref.SigningError):
                bip340_general.sign_any_length(sk, msg, bytes(32))
        self.assertEqual(ref.sign(sk, msg, bytes(32)), good)

    def test_signer_self_verification_survives_python_O(self):
        # "in every build": an explicit check, not an assert stripped by -O.
        code = (
            f"import sys; sys.path.insert(0, {HERE!r}); sys.dont_write_bytecode = True\n"
            "if sys.flags.optimize < 1:\n"
            "    sys.exit('not optimized')\n"
            "import xmr_attest_ref as r\n"
            "r._bip340_verify_core = lambda *a: False\n"
            "try:\n"
            "    r.sign(bytes(31) + b'\\x07', bytes(32), bytes(32))\n"
            "except r.SigningError:\n"
            "    print('refused')\n"
            "else:\n"
            "    print('returned')\n"
        )
        res = subprocess.run([sys.executable, "-I", "-O", "-c", code], capture_output=True, text=True, check=False)
        self.assertEqual(res.stdout.strip(), "refused", res.stdout + res.stderr)

    def test_secret_key_range(self):
        for bad in (0, N, N + 1, 2**256 - 1):
            with self.assertRaises(ValueError):
                ref.bip340_pubkey(bad.to_bytes(32, "big"))
            with self.assertRaises(ValueError):
                ref.sign(bad.to_bytes(32, "big"), bytes(32), bytes(32))
        self.assertEqual(ref.bip340_pubkey((N - 1).to_bytes(32, "big")), ref.SECP256K1_G[0].to_bytes(32, "big"))

    def test_negated_secret_signs_identically(self):
        msg = det_bytes("neg", 32)
        for d in (1, 2, 12345, int.from_bytes(gen.PILOT_SECRETS["observer-2"], "big")):
            a = d.to_bytes(32, "big")
            b = (N - d).to_bytes(32, "big")
            self.assertEqual(ref.bip340_pubkey(a), ref.bip340_pubkey(b))
            self.assertEqual(ref.sign(a, msg, bytes(32)), ref.sign(b, msg, bytes(32)))

    def test_xonly_key_validity(self):
        self.assertTrue(ref.is_valid_xonly_pubkey(ref.SECP256K1_G[0].to_bytes(32, "big")))
        for bad in (0, 5, P, P + 1, 2**256 - 1):
            self.assertFalse(ref.is_valid_xonly_pubkey(bad.to_bytes(32, "big")), bad)
        self.assertFalse(ref.is_valid_xonly_pubkey(b"\x02" * 31))

    def test_lift_x_returns_even_y_on_curve(self):
        for i in range(1, 30):
            pt = ref.lift_x(i)
            if pt is not None:
                self.assertEqual(pt[1] % 2, 0)
                self.assertEqual((pt[1] ** 2 - pt[0] ** 3 - 7) % P, 0)

    def test_sign_verify_many(self):
        for i in range(12):
            sk = gen.derive_secret(f"test/sign/{i}")
            msg = det_bytes(f"msg{i}", 32)
            aux = det_bytes(f"aux{i}", 32)
            pk = ref.bip340_pubkey(sk)
            sig = ref.sign(sk, msg, aux)
            self.assertTrue(ref.verify(pk, msg, sig))
            self.assertTrue(bip340_general.verify_any_length(pk, msg, sig))
            self.assertFalse(ref.verify(pk, msg[:-1] + bytes([msg[-1] ^ 1]), sig))
            self.assertFalse(ref.verify(pk, msg, sig[:-1] + bytes([sig[-1] ^ 1])))
            self.assertFalse(bip340_general.verify_any_length(pk, msg[:31], sig))


# =============================================================================
# JSON (section 7)
# =============================================================================


class TestJson(unittest.TestCase, ErrorAssertions):
    def test_strict_parse_accepts_plain_json(self):
        self.assertEqual(
            ref.parse_json_strict(b'{"a": [0, 1, 255, "x", true, null], "b": {"c": "\\u00e9\\ud83d\\ude00"}}'),
            {"a": [0, 1, 255, "x", True, None], "b": {"c": "é\U0001f600"}},
        )

    def test_strict_parse_rejections(self):
        for text in (
            b'{"a": 1, "a": 1}',  # duplicate key
            b'{"o": {"a": 1, "a": 2}}',  # duplicate key in a nested object
            b'{"a": -0}',  # sign (int('-0') would silently be 0)
            b'{"a": -1}',
            b'{"a": 1.0}',  # fraction
            b'{"a": 1e0}',  # exponent
            b'{"a": 1E+2}',
            b'{"a": NaN}',
            b'{"a": Infinity}',
            b'{"a": "\\ud800"}',  # lone surrogate: no UTF-8 form
            b'{"\\udc00": 1}',
            b'{"a": "\xff"}',  # invalid UTF-8
            b"\xef\xbb\xbf{}",  # byte order mark
            b'{"a": 01}',
            b'{"a": 1,}',
            b"",
            b"[" * 100000,
        ):
            with self.subTest(text=text[:20]):
                self.assertBadJson(ref.parse_json_strict, text)

    def test_integers(self):
        self.assertEqual(ref.json_u8(0, "x"), 0)
        self.assertEqual(ref.json_u8(255, "x"), 255)
        self.assertEqual(ref.json_u16(65535, "x"), 65535)
        for value in (256, -1, True, False, 1.0, "1", None):
            self.assertBadJson(ref.json_u8, value, "x")
        for value in (65536, -1, True, 2.0, "2"):
            self.assertBadJson(ref.json_u16, value, "x")

    def test_decimal_strings(self):
        self.assertEqual(ref.json_u64("0", "x"), 0)
        self.assertEqual(ref.json_u64("18446744073709551615", "x"), ref.U64_MAX)
        self.assertEqual(ref.json_u32("4294967295", "x"), ref.U32_MAX)
        for value in (
            "",
            "01",
            "00",
            "+1",
            "-1",
            "-0",
            " 1",
            "1 ",
            "1_000",
            "1,000",
            "1.0",
            "1e3",
            "0x10",
            "١",  # Arabic-Indic digit one: int() would accept it
            "１",  # fullwidth digit one
            "18446744073709551616",
            "99999999999999999999",
            "1" * 5000,
            1,
            True,
            None,
        ):
            with self.subTest(value=value if not isinstance(value, str) else value[:24]):
                self.assertBadJson(ref.json_u64, value, "x")
        self.assertBadJson(ref.json_u32, "4294967296", "x")
        self.assertBadJson(ref.json_u32, "04294967295", "x")

    def test_hex(self):
        self.assertEqual(ref.json_hex("", None, "x"), b"")
        self.assertEqual(ref.json_hex("00ff", None, "x"), b"\x00\xff")
        self.assertEqual(ref.json_hex("ab" * 32, 32, "x"), b"\xab" * 32)
        for value, length in (
            ("AB" * 32, 32),
            ("aB" * 32, 32),
            ("ab" * 31, 32),
            ("ab" * 33, 32),
            ("0x" + "ab" * 31, 32),
            ("abc", None),
            ("ab cd", None),
            (" abcd", None),
            ("abcd\n", None),
            ("gg", None),
            ("١٢", None),
            (b"ab", None),
            (12, None),
        ):
            with self.subTest(value=value, length=length):
                self.assertBadJson(ref.json_hex, value, length, "x")

    def test_statement_fields_stage_1(self):
        f = ref.statement_to_json_fields(base_statement())
        self.assertEqual(ref.statement_from_json_fields(f), base_statement())
        # Stage 1 takes any u16 version, any u8 network and any string app_id;
        # the rules belong to stage 2.
        loose = dict(f, version=65535, xmr_network=255, app_id="é\n")
        st = ref.statement_from_json_fields(loose)
        self.assertProtocolError("BadVersion", ref.encode_statement, st)
        for key, value in (
            ("amount_atomic", "0420000000000"),
            ("amount_atomic", " 1"),
            ("amount_atomic", "+1"),
            ("amount_atomic", "18446744073709551616"),
            ("amount_atomic", 1),
            ("output_index", "4294967296"),
            ("txid", f["txid"].upper()),
            ("txid", "0x" + f["txid"][2:]),
            ("version", "1"),
            ("version", 65536),
            ("version", True),
            ("xmr_network", True),
            ("xmr_network", 256),
            ("xmr_network", "stagenet"),  # VECTORS-FORMAT fields carry the integer code
            ("app_id", b"app"),
            ("app_id", "\ud800"),
            ("amount_atomic", "١"),
        ):
            bad = dict(f)
            bad[key] = value
            with self.subTest(key=key, value=value):
                self.assertBadJson(ref.statement_from_json_fields, bad)
        self.assertBadJson(ref.statement_from_json_fields, dict(f, extra=1))
        missing = dict(f)
        del missing["txid"]
        self.assertBadJson(ref.statement_from_json_fields, missing)
        # Stage 1 failures win over stage 2 rules: version 2 with a bad amount form.
        self.assertBadJson(ref.statement_from_json_fields, dict(f, version=2, amount_atomic="00"))

    def test_observers_and_approvals_stage_1(self):
        pk = "ab" * 32
        self.assertEqual(ref.observers_from_json([{"observer_id": "\nabc", "public_key": pk}]), [("\nabc", b"\xab" * 32)])
        for bad in (
            {},
            [{"observer_id": "a"}],
            [{"observer_id": "a", "public_key": pk, "x": 1}],
            [{"observer_id": 1, "public_key": pk}],
            [{"observer_id": "a", "public_key": pk.upper()}],
        ):
            self.assertBadJson(ref.observers_from_json, bad)
        sig = "cd" * 64
        self.assertEqual(ref.approvals_from_json([{"observer_id": "", "signature": sig}]), [("", b"\xcd" * 64)])
        for bad in ([{"observer_id": "a", "signature": sig[:-2]}], [{"observer_id": "a", "signature": sig, "n": 1}]):
            self.assertBadJson(ref.approvals_from_json, bad)

    def test_statement_json_names(self):
        self.assertEqual(ref.network_from_json_name("regtest"), 3)
        self.assertEqual(ref.network_from_json_name("stagenet"), 1)
        for bad in ("fakechain", "Stagenet", 1, "stagenet "):
            self.assertBadJson(ref.network_from_json_name, bad)
        self.assertEqual(ref.check_json_protocol_version("xmr-lez-attestation-pilot/0.1"), "xmr-lez-attestation-pilot/0.1")
        self.assertBadJson(ref.check_json_protocol_version, "xmr-lez-attestation-pilot/0.2")


# =============================================================================
# Second, table-driven implementations (different mechanisms on purpose: regex
# fullmatch for ID strings, Euler's criterion instead of lift_x, a separate
# rule table) cross-check every vector.
# =============================================================================

_ID_RE = re.compile(rb"[a-z0-9][a-z0-9._-]*")


class _Stop(Exception):
    def __init__(self, name):
        super().__init__(name)
        self.name = name


def _cursor(data):
    state = {"pos": 0}

    def take(n):
        if len(data) - state["pos"] < n:
            raise _Stop("Truncated")
        chunk = data[state["pos"] : state["pos"] + n]
        state["pos"] += n
        return chunk

    return take, state


def _id_ok(b):
    return _ID_RE.fullmatch(b) is not None


def _euler_valid_x(pk):
    x = int.from_bytes(pk, "big")
    if x >= P:
        return False
    c = (x * x * x + 7) % P
    return c == 0 or pow(c, (P - 1) // 2, P) == 1


STATEMENT_TABLE = [
    # (kind, size, rule, error)   kind: u = little-endian uint, b = bytes,
    # len = app_id length prefix, app = app_id bytes (size from len)
    ("u", 2, lambda v: v == 1, "BadVersion"),
    ("b", 32, None, None),
    ("len", 2, lambda v: 1 <= v <= 128, "BadAppIdLength"),
    ("app", None, _id_ok, "BadAppIdChars"),
    ("u", 1, lambda v: v in (0, 1, 2, 3), "UnknownNetwork"),
    ("b", 32, None, None),
    ("b", 32, None, None),
    ("u", 8, lambda v: v != 0, "ZeroAmount"),
    ("b", 32, None, None),
    ("u", 4, None, None),
    ("u", 8, lambda v: v != 0, "ZeroDepositHeight"),
    ("b", 32, None, None),
    ("u", 4, lambda v: 1 <= v <= 1000, "BadConfirmations"),
    ("u", 8, lambda v: v == 0, "NonZeroUnlockTime"),
    ("b", 32, None, None),
    ("u", 8, None, None),
]


def table_decode_statement(data):
    take, state = _cursor(data)
    app_len = None
    try:
        for kind, size, rule, error in STATEMENT_TABLE:
            chunk = take(app_len if kind == "app" else size)
            value = int.from_bytes(chunk, "little") if kind in ("u", "len") else chunk
            if kind == "len":
                app_len = value
            if rule is not None and not rule(value):
                return error
    except _Stop as stop:
        return stop.name
    return "TrailingBytes" if state["pos"] != len(data) else None


ENCODER_RULES = [  # section 1.3 order: (JSON field, typed rule, error)
    ("version", lambda v: v == 1, "BadVersion"),
    ("app_id", lambda b: 1 <= len(b) <= 128, "BadAppIdLength"),
    ("app_id", _id_ok, "BadAppIdChars"),
    ("xmr_network", lambda v: 0 <= v <= 3, "UnknownNetwork"),
    ("amount_atomic", lambda v: v >= 1, "ZeroAmount"),
    ("deposit_height", lambda v: v >= 1, "ZeroDepositHeight"),
    ("confirmations_required", lambda v: 1 <= v <= 1000, "BadConfirmations"),
    ("unlock_time_required", lambda v: v == 0, "NonZeroUnlockTime"),
]


def table_encode_statement(fields):
    typed = {
        "version": fields["version"],
        "app_id": fields["app_id"].encode("utf-8"),
        "xmr_network": fields["xmr_network"],
        "amount_atomic": int(fields["amount_atomic"]),
        "deposit_height": int(fields["deposit_height"]),
        "confirmations_required": int(fields["confirmations_required"]),
        "unlock_time_required": int(fields["unlock_time_required"]),
    }
    for key, rule, error in ENCODER_RULES:
        if not rule(typed[key]):
            return error
    return None


def table_decode_registry(data):
    take, state = _cursor(data)

    def u(n):
        return int.from_bytes(take(n), "little")

    try:
        if u(2) != 1:
            return "BadRegistryVersion"
        t = u(1)
        if t == 0:
            return "BadThreshold"
        n = u(1)
        if not 1 <= n <= 16:
            return "BadObserverCount"
        if not t <= n < 2 * t:
            return "BadThreshold"
        prev, keys = None, []
        for _ in range(n):
            id_len = u(1)
            if not 1 <= id_len <= 64:
                return "BadObserverIdLength"
            oid = take(id_len)
            if not _id_ok(oid):
                return "BadObserverIdChars"
            if prev is not None and oid <= prev:
                return "ObserverIdsNotStrictlyIncreasing"
            pk = take(32)
            if not _euler_valid_x(pk):
                return "InvalidPublicKey"
            if pk in keys:
                return "DuplicatePublicKey"
            keys.append(pk)
            prev = oid
        take(8)
    except _Stop as stop:
        return stop.name
    return "TrailingBytes" if state["pos"] != len(data) else None


def table_encode_registry(threshold, observers):
    records = sorted((o["observer_id"].encode("utf-8"), bytes.fromhex(o["public_key"])) for o in observers)
    if threshold == 0:
        return "BadThreshold"
    if not 1 <= len(records) <= 16:
        return "BadObserverCount"
    if not threshold <= len(records) < 2 * threshold:
        return "BadThreshold"
    prev, keys = None, set()
    for oid, pk in records:
        if not 1 <= len(oid) <= 64:
            return "BadObserverIdLength"
        if not _id_ok(oid):
            return "BadObserverIdChars"
        if prev is not None and oid <= prev:
            return "ObserverIdsNotStrictlyIncreasing"
        if not _euler_valid_x(pk):
            return "InvalidPublicKey"
        if pk in keys:
            return "DuplicatePublicKey"
        keys.add(pk)
        prev = oid
    return None


def table_check_approvals(registry_hex, hash_hex, approvals):
    data = bytes.fromhex(registry_hex)
    t, n, pos, keys = data[2], data[3], 4, {}
    for _ in range(n):
        id_len = data[pos]
        keys[data[pos + 1 : pos + 1 + id_len]] = data[pos + 1 + id_len : pos + 33 + id_len]
        pos += 33 + id_len
    if len(approvals) > n:
        return None, "TooManyApprovals"
    used = []
    for ap in approvals:
        oid = ap["observer_id"].encode("utf-8")
        if oid not in keys:
            return None, "UnknownObserver"
        if oid in used:
            return None, "DuplicateObserver"
        if not bip340_general.verify_any_length(keys[oid], bytes.fromhex(hash_hex), bytes.fromhex(ap["signature"])):
            return None, "BadSignature"
        used.append(oid)
    if len(used) < t:
        return None, "BelowThreshold"
    return len(used), None


class TestSecondImplementationAgrees(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        _, cls.doc = load_vectors_file()

    def test_statements(self):
        d = self.doc
        for e in d["statement_invalid"]:
            self.assertEqual(table_decode_statement(bytes.fromhex(e["bytes"])), e["error"], e["name"])
        for e in d["statement_valid"] + d["statement_policy"]:
            self.assertIsNone(table_decode_statement(bytes.fromhex(e["bytes"])), e["name"])
        for e in d["attestation_examples"]:
            self.assertIsNone(table_decode_statement(bytes.fromhex(e["statement_bytes"])), e["name"])

    def test_statement_encoder(self):
        for e in self.doc["statement_encode_invalid"]:
            self.assertEqual(table_encode_statement(e["fields"]), e["error"], e["name"])
        for e in self.doc["statement_valid"]:
            self.assertIsNone(table_encode_statement(e["fields"]), e["name"])

    def test_registries(self):
        for e in self.doc["registry_invalid"]:
            self.assertEqual(table_decode_registry(bytes.fromhex(e["bytes"])), e["error"], e["name"])
        for e in self.doc["registry_valid"]:
            data = bytes.fromhex(e["bytes"])
            self.assertIsNone(table_decode_registry(data), e["name"])
            self.assertIsNone(table_encode_registry(e["threshold"], e["observers"]), e["name"])
            self.assertEqual(
                hashlib.sha256(b"LOGOS/XMR-OBSERVER-SET/V1\x00" + data).hexdigest(), e["observer_set_id"]
            )
        for e in self.doc["registry_encode_invalid"]:
            self.assertEqual(table_encode_registry(e["threshold"], e["observers"]), e["error"], e["name"])

    def test_approvals(self):
        for e in self.doc["approvals"]:
            self.assertIsNone(table_decode_registry(bytes.fromhex(e["registry"])), e["name"])
            got = table_check_approvals(e["registry"], e["statement_hash"], e["approvals"])
            self.assertEqual(got, (e["count"], e["error"]), e["name"])

    def test_euler_criterion_matches_lift_x(self):
        for i in range(200):
            pk = det_bytes(f"euler/{i}", 32)
            self.assertEqual(_euler_valid_x(pk), ref.is_valid_xonly_pubkey(pk))


# =============================================================================
# The vectors file and the checker
# =============================================================================


def run_cli(path):
    return subprocess.run(
        [sys.executable, "-I", os.path.join(HERE, "verify_vectors.py"), path],
        capture_output=True,
        text=True,
        check=False,
    )


class TestVectorsFile(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.text, cls.doc = load_vectors_file()

    def run_checker(self, doc, rows=None):
        out = io.StringIO()
        _, mismatches = vv.verify_document(doc, rows, out=out)
        return mismatches

    def first(self, section, prefix=""):
        return copy.deepcopy(next(e for e in self.doc[section] if e["name"].startswith(prefix)))

    def test_file_is_current_and_generation_is_deterministic(self):
        first = gen.render(gen.build_vectors())
        second = gen.render(gen.build_vectors())
        self.assertEqual(first, second)
        self.assertEqual(first, self.text, "vectors file is stale: run gen_vectors.py")

    def test_shape(self):
        self.assertEqual(list(self.doc), list(vv.TOP_KEYS))
        self.assertEqual(len(vv.SECTION_KEYS), 13)
        self.assertEqual(tuple(vv.SECTION_KEYS), gen.SECTIONS)
        self.assertEqual(self.doc["format"], "xmr-attest-vectors/v1-alpha")
        self.assertIs(type(self.doc["addendum_revision"]), int)
        self.assertEqual(self.doc["addendum_revision"], 2)
        self.assertEqual(self.doc["generator"], "python-reference")
        for section in vv.SECTION_KEYS:
            self.assertTrue(self.doc[section], section)
            for e in self.doc[section]:
                self.assertEqual(tuple(e), vv.SECTION_KEYS[section], e["name"])
        names = [e["name"] for s in vv.SECTION_KEYS for e in self.doc[s]]
        self.assertEqual(len(names), len(set(names)))

    def test_every_error_name_is_exercised(self):
        def errors(section):
            return {e["error"] for e in self.doc[section]}

        self.assertEqual(errors("statement_invalid"), set(ref.STATEMENT_ERRORS))
        self.assertEqual(errors("statement_encode_invalid"), set(ref.STATEMENT_ENCODE_ERRORS))
        self.assertEqual(errors("statement_policy"), {None, "PolicyNetwork", "PolicyChainId"})
        self.assertEqual(errors("address_invalid"), set(ref.ADDRESS_ERRORS))
        self.assertEqual(errors("registry_invalid"), set(ref.REGISTRY_ERRORS))
        self.assertEqual(errors("registry_encode_invalid"), set(ref.REGISTRY_ENCODE_ERRORS))
        self.assertEqual(errors("approvals"), set(ref.APPROVAL_ERRORS) | {None})
        everything = set()
        for section in vv.SECTION_KEYS:
            if section in ("statement_valid", "address_valid", "registry_valid") or section.startswith("bip340"):
                continue
            if section == "attestation_examples":
                continue
            everything |= errors(section)
        # BadJson has no vector section (a vector must parse); OutputAlreadyAttested is phase D.
        self.assertEqual(everything - {None}, set(ref.ERROR_NAMES) - {"BadJson", "OutputAlreadyAttested"})

    def test_required_cases_present(self):
        enc = {e["fields"]["app_id"]: e["error"] for e in self.doc["statement_encode_invalid"]}
        for app in ("abc\n", "\nabc", "ab\x00", "é"):
            self.assertEqual(enc[app], "BadAppIdChars", repr(app))
        self.assertEqual(enc["é" * 100], "BadAppIdLength")
        dec = {bytes.fromhex(e["bytes"]): e["error"] for e in self.doc["statement_invalid"]}
        for app in (b"abc\n", b"\nabc", b"ab\x00"):
            self.assertEqual(dec[gen.raw_statement(gen.fields(app_id=app))], "BadAppIdChars")
        reg_enc_ids = {o["observer_id"] for e in self.doc["registry_encode_invalid"] for o in e["observers"]}
        self.assertLessEqual({"abc\n", "\nabc", "ab\x00"}, reg_enc_ids)
        addresses = {e["address"]: e["error"] for e in self.doc["address_invalid"]}
        self.assertEqual(
            {a: addresses[a] for a in ("1", "1111", "11", "5R", "")},
            {"1": "BadBase58", "1111": "BadBase58", "11": "BadAddressLength", "5R": "BadBase58", "": "BadAddressLength"},
        )
        lengths = {len(e["approvals"]) for e in self.doc["approvals"]}
        self.assertLessEqual({0, 3, 5, 6}, lengths)

    def test_official_vectors_present(self):
        names = [e["name"] for e in self.doc["bip340_verify"] if e["name"].startswith("bip340-official-")]
        self.assertEqual(names, [f"bip340-official-{i}" for i in range(19)])

    def test_checker_passes_file(self):
        rows = vv.read_official_rows(gen.OFFICIAL_CSV)
        self.assertEqual(self.run_checker(copy.deepcopy(self.doc), rows), [])

    def test_checker_cli(self):
        res = run_cli(VECTORS_PATH)
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertIn("RESULT: PASS", res.stdout)

    def test_checker_cli_fails_on_tampered_file(self):
        doc = copy.deepcopy(self.doc)
        doc["statement_invalid"][0]["error"] = "BadVersion"
        doc["bip340_verify"][0]["valid"] = False
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "tampered.json")
            with open(path, "w", encoding="ascii") as fh:
                json.dump(doc, fh)
            res = run_cli(path)
        # One statement mismatch; the official vector fails its own check and
        # the official-CSV coverage check.
        self.assertEqual(res.returncode, 1, res.stdout)
        self.assertIn("RESULT: FAIL (3 mismatches", res.stdout)
        self.assertEqual(res.stdout.count("MISMATCH"), 3)

    def test_checker_cli_rejects_non_strict_json(self):
        head = self.text[: self.text.index('"generator"')]
        tail = self.text[self.text.index('"generator"') :]
        variants = {
            "duplicate-key": '{"format": "a", "format": "b"}',
            "revision-as-float": self.text.replace('"addendum_revision": 2,', '"addendum_revision": 2.0,', 1),
            "revision-negative-zero": self.text.replace('"addendum_revision": 2,', '"addendum_revision": -0,', 1),
            "nan": head + '"extra": NaN, ' + tail,
            "lone-surrogate": self.text.replace('"python-reference"', '"python-\\ud800"', 1),
            "negative-threshold": self.text.replace('"threshold": 3,', '"threshold": -3,', 1),
            "duplicate-key-in-entry": self.text.replace(
                '"name": "stmt-valid-stage-a-typical-app-id-len-27",',
                '"name": "stmt-valid-stage-a-typical-app-id-len-27", "name": "x",',
                1,
            ),
        }
        with tempfile.TemporaryDirectory() as tmp:
            for label, text in variants.items():
                self.assertNotEqual(text, self.text, label)
                path = os.path.join(tmp, f"{label}.json")
                with open(path, "w", encoding="utf-8") as fh:
                    fh.write(text)
                res = run_cli(path)
                with self.subTest(label=label):
                    self.assertEqual(res.returncode, 2, res.stdout)
                    self.assertIn("BadJson", res.stdout)

    def test_checker_accepts_any_registry_input_order(self):
        e = self.first("registry_valid", "reg-valid-pilot-n5-t3-unsorted")
        e["observers"] = list(reversed(e["observers"]))
        self.assertEqual(vv.entry_mismatches("registry_valid", e), [])

    def test_checker_detects_mutations(self):
        def hexflip(s, i=0):
            c = s[i]
            return s[:i] + ("1" if c == "0" else "0") + s[i + 1 :]

        def sig_flip(e, i):
            ap = e["approvals"][i]
            ap["signature"] = hexflip(ap["signature"], 127)

        mutations = [
            ("statement_valid", "", lambda e: e.update(bytes=hexflip(e["bytes"], 300))),
            ("statement_valid", "", lambda e: e.update(statement_hash=hexflip(e["statement_hash"]))),
            ("statement_valid", "", lambda e: e["fields"].update(amount_atomic="420000000001")),
            ("statement_valid", "", lambda e: e["fields"].update(amount_atomic="0420000000000")),
            ("statement_valid", "", lambda e: e["fields"].update(txid=e["fields"]["txid"].upper())),
            ("statement_valid", "", lambda e: e["fields"].update(version="1")),
            ("statement_valid", "", lambda e: e["fields"].update(version=True)),
            ("statement_valid", "", lambda e: e["fields"].update(xmr_network="stagenet")),
            ("statement_valid", "", lambda e: e["fields"].update(app_id="logos.xmr_attestation.piloT")),
            ("statement_valid", "", lambda e: e["fields"].update(extra=1)),
            ("statement_valid", "", lambda e: e.update(extra=1)),
            ("statement_valid", "", lambda e: e.pop("statement_hash")),
            ("statement_invalid", "stmt-invalid-version-2", lambda e: e.update(error="ZeroAmount")),
            ("statement_invalid", "stmt-invalid-version-2", lambda e: e.update(error="Bogus")),
            ("statement_invalid", "stmt-invalid-version-2", lambda e: e.update(error="PolicyNetwork")),
            ("statement_invalid", "stmt-invalid-version-2", lambda e: e.update(error=None)),
            (
                "statement_invalid",
                "stmt-invalid-trailing-one-zero-byte",
                lambda e: e.update(bytes=e["bytes"][:-2]),  # now a valid statement
            ),
            ("statement_encode_invalid", "stmt-encode-invalid-version-2", lambda e: e.update(error="ZeroAmount")),
            ("statement_encode_invalid", "stmt-encode-invalid-version-2", lambda e: e.update(error="Truncated")),
            ("statement_encode_invalid", "stmt-encode-invalid-version-2", lambda e: e["fields"].update(version=1)),
            ("statement_encode_invalid", "stmt-encode-invalid-version-2", lambda e: e["fields"].update(version="2")),
            ("statement_encode_invalid", "stmt-encode-invalid-version-2", lambda e: e["fields"].update(version=65536)),
            (
                "statement_encode_invalid",
                "stmt-encode-invalid-app-id-chars-abc-then-newline",
                lambda e: e["fields"].update(app_id="abc"),
            ),
            (
                "statement_encode_invalid",
                "stmt-encode-invalid-first-error-version-2-and-amount-0",
                lambda e: e.update(error="ZeroAmount"),
            ),
            ("statement_encode_invalid", "stmt-encode-invalid-amount-0", lambda e: e["fields"].update(amount_atomic="00")),
            ("statement_encode_invalid", "stmt-encode-invalid-amount-0", lambda e: e["fields"].pop("txid")),
            ("statement_policy", "policy-stage-a-accepts", lambda e: e.update(error="PolicyNetwork")),
            ("statement_policy", "policy-stage-a-rejects-stagenet-with-mainnet", lambda e: e.update(error=None)),
            ("statement_policy", "policy-stage-a-accepts", lambda e: e.update(policy="stage-a")),
            (
                "statement_policy",
                "policy-development-rejects-regtest-with-stagenet-chain",
                lambda e: e.update(error=None),
            ),
            (
                "statement_policy",
                "policy-development-rejects-regtest-with-stagenet-chain",
                lambda e: e.update(error="PolicyNetwork"),
            ),
            ("address_valid", "", lambda e: e.update(recipient_commitment=hexflip(e["recipient_commitment"]))),
            ("address_valid", "", lambda e: e.update(network=0)),
            ("address_valid", "", lambda e: e.update(network=4)),
            ("address_valid", "", lambda e: e.update(prefix=18)),
            ("address_valid", "", lambda e: e.update(spend_public_key=hexflip(e["spend_public_key"]))),
            ("address_valid", "", lambda e: e.update(agreement_id=hexflip(e["agreement_id"]))),
            ("address_invalid", "addr-invalid-bad-char-zero", lambda e: e.update(error="BadChecksum")),
            ("address_invalid", "addr-invalid-real-stagenet-expected-mainnet", lambda e: e.update(network=1)),
            ("address_invalid", "addr-invalid-empty-string", lambda e: e.update(error="BadBase58")),
            ("address_invalid", "addr-invalid-one-zero-byte", lambda e: e.update(address="1")),
            ("registry_valid", "", lambda e: e.update(observer_set_id=hexflip(e["observer_set_id"]))),
            ("registry_valid", "", lambda e: e.update(set_epoch="2")),
            ("registry_valid", "", lambda e: e.update(set_epoch="01")),
            ("registry_valid", "", lambda e: e.update(threshold=4)),
            ("registry_valid", "", lambda e: e.update(threshold=1)),
            ("registry_valid", "", lambda e: e.update(threshold=3.0)),
            (
                "registry_valid",
                "",
                lambda e: e["observers"][0].update(public_key=hexflip(e["observers"][0]["public_key"], 63)),
            ),
            ("registry_valid", "", lambda e: e["observers"][0].update(extra="x")),
            ("registry_invalid", "reg-invalid-threshold-0", lambda e: e.update(error="BadObserverCount")),
            ("registry_invalid", "reg-invalid-ids-duplicate", lambda e: e.update(error="DuplicatePublicKey")),
            ("registry_invalid", "reg-invalid-threshold-1-of-2", lambda e: e.update(error="ObserverIdsNotStrictlyIncreasing")),
            ("registry_encode_invalid", "reg-encode-invalid-pilot-n5-t1", lambda e: e.update(threshold=3)),
            ("registry_encode_invalid", "reg-encode-invalid-pilot-n5-t1", lambda e: e.update(threshold=256)),
            ("registry_encode_invalid", "reg-encode-invalid-pilot-n5-t1", lambda e: e.update(error="BadRegistryVersion")),
            ("registry_encode_invalid", "reg-encode-invalid-pilot-n5-t1", lambda e: e.update(set_epoch=1)),
            (
                "registry_encode_invalid",
                "reg-encode-invalid-tie-break-invalid-key-sorts-first-given-first",
                lambda e: e.update(error="ObserverIdsNotStrictlyIncreasing"),
            ),
            (
                "registry_encode_invalid",
                "reg-encode-invalid-id-chars-ab-then-nul",
                lambda e: e["observers"][0].update(observer_id="ab"),
            ),
            (
                "registry_encode_invalid",
                "reg-encode-invalid-id-chars-ab-then-nul",
                lambda e: e["observers"][0].update(public_key=e["observers"][0]["public_key"].upper()),
            ),
            ("approvals", "approvals-valid-exactly-t-3-of-5", lambda e: e.update(count=4)),
            ("approvals", "approvals-valid-exactly-t-3-of-5", lambda e: e.update(count=None)),
            ("approvals", "approvals-valid-exactly-t-3-of-5", lambda e: e.update(count="3")),
            ("approvals", "approvals-valid-exactly-t-3-of-5", lambda e: e.update(error="BelowThreshold")),
            ("approvals", "approvals-valid-exactly-t-3-of-5", lambda e: sig_flip(e, 2)),
            ("approvals", "approvals-valid-exactly-t-3-of-5", lambda e: e.update(statement_hash=hexflip(e["statement_hash"]))),
            ("approvals", "approvals-valid-exactly-t-3-of-5", lambda e: e.update(registry=e["registry"] + "00")),
            ("approvals", "approvals-valid-exactly-t-3-of-5", lambda e: e["approvals"].pop()),
            ("approvals", "approvals-valid-exactly-t-3-of-5", lambda e: e["approvals"][0].update(extra=1)),
            ("approvals", "approvals-valid-exactly-t-3-of-5", lambda e: e["approvals"][0].update(observer_id=1)),
            ("approvals", "approvals-below-threshold-zero", lambda e: e.update(count=0, error=None)),
            ("approvals", "approvals-below-threshold-zero", lambda e: e.update(error="BadJson")),
            ("approvals", "approvals-order-unknown-before-bad-signature", lambda e: e["approvals"].reverse()),
            ("approvals", "approvals-too-many-6-for-5", lambda e: e["approvals"].pop()),
            ("approvals", "approvals-duplicate-with-bad-signature", lambda e: e.update(error="BadSignature")),
            ("bip340_sign", "", lambda e: e.update(signature=hexflip(e["signature"], 127))),
            ("bip340_sign", "", lambda e: e.update(aux_rand=hexflip(e["aux_rand"]))),
            ("bip340_sign", "", lambda e: e.update(public_key=hexflip(e["public_key"], 63))),
            ("bip340_sign", "", lambda e: e.update(message=e["message"] + "00")),
            ("bip340_sign", "", lambda e: e.update(secret_key="00" * 32)),
            ("bip340_verify", "bip340-official-0", lambda e: e.update(valid=False)),
            ("bip340_verify", "bip340-official-5", lambda e: e.update(valid=True)),
            ("bip340_verify", "bip340-official-0", lambda e: e.update(valid="true")),
            ("bip340_verify", "bip340-official-0", lambda e: e.update(valid=1)),
            ("bip340_verify", "bip340-official-18", lambda e: e.update(message=e["message"][:-2])),
            ("attestation_examples", "", lambda e: e.update(statement_hash=hexflip(e["statement_hash"]))),
            ("attestation_examples", "", lambda e: e.update(aux_rand=hexflip(e["aux_rand"]))),
            ("attestation_examples", "", lambda e: e.update(signer_public_key=hexflip(e["signer_public_key"], 63))),
        ]
        sections_covered = set()
        for section, prefix, mutate in mutations:
            entry = self.first(section, prefix)
            sections_covered.add(section)
            with self.subTest(section=section, entry=entry["name"], mutate=mutate):
                self.assertEqual(vv.entry_mismatches(section, copy.deepcopy(entry)), [], "baseline")
                mutate(entry)
                self.assertTrue(vv.entry_mismatches(section, entry), "mutation not detected")
        self.assertEqual(sections_covered, set(vv.SECTION_KEYS))

    def test_checker_detects_file_level_problems(self):
        rows = vv.read_official_rows(gen.OFFICIAL_CSV)
        base = copy.deepcopy(self.doc)
        cases = []

        def variant(label, change):
            d = copy.deepcopy(base)
            change(d)
            cases.append((label, d))

        variant("official vector removed", lambda d: d.update(bip340_verify=[e for e in d["bip340_verify"] if e["name"] != "bip340-official-7"]))
        variant("official vector altered", lambda d: d["bip340_verify"][3].update(message=d["bip340_verify"][4]["message"]))
        variant("duplicate name in a section", lambda d: d["statement_invalid"][1].update(name=d["statement_invalid"][0]["name"]))
        variant("duplicate name across sections", lambda d: d["approvals"][0].update(name=d["statement_valid"][0]["name"]))
        variant("wrong format", lambda d: d.update(format="xmr-attest-vectors/v2"))
        variant("revision 1", lambda d: d.update(addendum_revision=1))
        variant("revision 3", lambda d: d.update(addendum_revision=3))
        variant("revision as string", lambda d: d.update(addendum_revision="2"))
        variant("revision as boolean", lambda d: d.update(addendum_revision=True))
        variant("revision missing", lambda d: d.pop("addendum_revision"))
        variant("generator empty", lambda d: d.update(generator=""))
        variant("missing section", lambda d: d.pop("address_invalid"))
        variant("missing new section", lambda d: d.pop("approvals"))
        variant("empty section", lambda d: d.update(registry_encode_invalid=[]))
        variant("section not a list", lambda d: d.update(statement_encode_invalid={}))
        variant("unknown section", lambda d: d.update(comments=[]))
        variant("entry not an object", lambda d: d["approvals"].append([]))
        variant("entry without name", lambda d: d["approvals"][0].update(name=""))
        for label, doc in cases:
            with self.subTest(label=label):
                self.assertTrue(self.run_checker(doc, rows), label)
        self.assertTrue(self.run_checker([]))  # top level not an object

    def test_generator_never_writes_the_rust_file(self):
        # A temporary path with the Rust file's name: the guard is by name.
        with tempfile.TemporaryDirectory() as tmp:
            rust = os.path.join(tmp, "v1-alpha.rust.json")
            with contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(gen.main([rust]), 2)
            self.assertFalse(os.path.exists(rust))


if __name__ == "__main__":
    unittest.main()
