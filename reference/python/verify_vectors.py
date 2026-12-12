#!/usr/bin/env python3
"""Re-check every entry of an xmr-attest v1-alpha vectors file, addendum
revision 2.

    python3 -I verify_vectors.py FILE [--official-csv PATH | --no-official-csv]

The file may come from any implementation (for example the Rust suite).  Each
entry is recomputed with the Python reference: nothing in the file is trusted.
The consumer rules of VECTORS-FORMAT.md (revision 2) are all enforced:

  * "format" is "xmr-attest-vectors/v1-alpha" and "addendum_revision" is the
    JSON integer 2;
  * the top level has exactly format, addendum_revision, generator and the 13
    sections, and every section is a non-empty list;
  * no JSON object anywhere has a duplicate key, and no entry or nested object
    has a missing or unknown key;
  * every name is a non-empty string, unique across the whole file;
  * number and hex forms are exactly those of addendum section 7: u8 and u16
    as JSON integers with no sign, fraction or exponent; u32 and u64 as
    decimal strings matching 0|[1-9][0-9]* in range; lowercase hex of the
    stated length;
  * every entry is recomputed, and any difference fails the file, including
    an unexpected error name and an expected error where the input is
    accepted.  The bip340_verify section is checked with the general BIP-340
    verify of bip340_general.py (messages of any length), never part of the
    protocol API; for 32-byte messages the protocol verify must agree.

Exit status: 0 when everything matches, 1 on any mismatch, 2 when the file
cannot be read or is not strict JSON (invalid JSON or UTF-8, a duplicate key,
a number with a sign, fraction or exponent, NaN or Infinity, a string with no
UTF-8 form).
"""

from __future__ import annotations

import argparse
import csv
import os
import sys
from collections import OrderedDict

sys.dont_write_bytecode = True
HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

import bip340_general  # noqa: E402  (test-runner only: messages of any length)
import xmr_attest_ref as ref  # noqa: E402
from xmr_attest_ref import ProtocolError  # noqa: E402

FORMAT = "xmr-attest-vectors/v1-alpha"
ADDENDUM_REVISION = 2
DEFAULT_CSV = os.path.join(HERE, "data", "bip340-test-vectors.csv")

SECTION_KEYS = OrderedDict(
    [
        ("statement_valid", ("name", "fields", "bytes", "statement_hash")),
        ("statement_invalid", ("name", "bytes", "error")),
        ("statement_encode_invalid", ("name", "fields", "error")),
        ("statement_policy", ("name", "bytes", "policy", "error")),
        (
            "address_valid",
            (
                "name",
                "address",
                "network",
                "prefix",
                "spend_public_key",
                "view_public_key",
                "agreement_id",
                "payload",
                "recipient_commitment",
            ),
        ),
        ("address_invalid", ("name", "address", "network", "error")),
        ("registry_valid", ("name", "threshold", "set_epoch", "observers", "bytes", "observer_set_id")),
        ("registry_invalid", ("name", "bytes", "error")),
        ("registry_encode_invalid", ("name", "threshold", "set_epoch", "observers", "error")),
        ("approvals", ("name", "registry", "statement_hash", "approvals", "count", "error")),
        ("bip340_sign", ("name", "secret_key", "public_key", "message", "aux_rand", "signature")),
        ("bip340_verify", ("name", "public_key", "message", "signature", "valid")),
        (
            "attestation_examples",
            (
                "name",
                "statement_bytes",
                "statement_hash",
                "signer_secret_key",
                "signer_public_key",
                "aux_rand",
                "signature",
            ),
        ),
    ]
)
TOP_KEYS = ("format", "addendum_revision", "generator") + tuple(SECTION_KEYS)


class Bad(Exception):
    """An entry too malformed to check further (a stage-1, BadJson-type failure)."""


# ----------------------------------------------------------------------------- parsing


def load_vectors(path: str):
    """Read and parse strictly; raises OSError or ProtocolError(BadJson)."""
    with open(path, "rb") as fh:
        data = fh.read()
    return ref.parse_json_strict(data)


def stage1(fn, *args):
    """Run a JSON-layer conversion; its BadJson becomes Bad."""
    try:
        return fn(*args)
    except ProtocolError as err:
        if err.name != "BadJson":
            raise
        raise Bad(f"BadJson: {err.detail}") from None


def need_hex(e: dict, key: str, length=None) -> bytes:
    return stage1(ref.json_hex, e[key], length, key)


def need_u8(e: dict, key: str) -> int:
    return stage1(ref.json_u8, e[key], key)


def need_u64(e: dict, key: str) -> int:
    return stage1(ref.json_u64, e[key], key)


def need_network(e: dict) -> int:
    """The caller's expected network: a u8 that is a protocol code 0..3."""
    network = need_u8(e, "network")
    if network not in ref.NETWORK_CODES:
        raise Bad(f"network {network} is not a protocol network code (0..3)")
    return network


def need_error(e: dict, allowed, what: str, fail, nullable: bool = False):
    """The entry's expected error: a string naming one of ``allowed`` (or null
    when ``nullable``).  A name outside ``allowed`` is reported and returned,
    so the entry is still recomputed."""
    want = e["error"]
    if want is None and nullable:
        return None
    if type(want) is not str:
        raise Bad(f"error must be {'null or ' if nullable else ''}a string, got {want!r}")
    if want not in allowed:
        fail(f"error {want!r} is not {what}")
    return want


def first_difference(a: bytes, b: bytes) -> int:
    for i, (x, y) in enumerate(zip(a, b)):
        if x != y:
            return i
    return min(len(a), len(b))


def error_of(fn):
    """Return (error name or None, detail, result)."""
    try:
        result = fn()
    except ProtocolError as err:
        return err.name, err.detail, None
    return None, "", result


def compare_error(want, got, detail, verb, fail):
    if got is None:
        fail(f"expected {want}, {verb} accepts the input")
    elif got != want:
        fail(f"expected {want}, {verb} reports {got} ({detail})")


# ----------------------------------------------------------------------------- sections


def check_statement_valid(e, fail):
    data = need_hex(e, "bytes")
    want_hash = need_hex(e, "statement_hash", 32)
    from_fields = stage1(ref.statement_from_json_fields, e["fields"])
    got, detail, encoded = error_of(lambda: ref.encode_statement(from_fields))
    if got is not None:
        fail(f"encoder refuses fields with {got} ({detail})")
    elif encoded != data:
        fail(f"encoding of fields differs from bytes (first difference at byte {first_difference(encoded, data)})")
    got, detail, decoded = error_of(lambda: ref.decode_statement(data))
    if got is not None:
        fail(f"decoder rejects bytes with {got} ({detail})")
    elif decoded != from_fields:
        for key in ref.STATEMENT_FIELDS:
            if getattr(decoded, key) != getattr(from_fields, key):
                fail(f"decoded {key} differs from fields.{key}")
    got_hash = ref.statement_hash(data)
    if got_hash != want_hash:
        fail(f"statement_hash: file {want_hash.hex()}, computed {got_hash.hex()}")


def check_statement_invalid(e, fail):
    data = need_hex(e, "bytes")
    want = need_error(e, ref.STATEMENT_ERRORS, "a statement decoding error", fail)
    got, detail, _ = error_of(lambda: ref.decode_statement(data))
    compare_error(want, got, detail, "decoder", fail)


def check_statement_encode_invalid(e, fail):
    st = stage1(ref.statement_from_json_fields, e["fields"])
    want = need_error(e, ref.STATEMENT_ENCODE_ERRORS, "a statement encoder error", fail)
    got, detail, _ = error_of(lambda: ref.encode_statement(st))
    compare_error(want, got, detail, "encoder", fail)


def check_statement_policy(e, fail):
    data = need_hex(e, "bytes")
    policy = e["policy"]
    if type(policy) is not str or policy not in ref.POLICIES:
        raise Bad(f"policy must be one of {list(ref.POLICIES)}, got {policy!r}")
    want = need_error(e, ref.POLICY_ERRORS, "a policy error", fail, nullable=True)
    got, detail, st = error_of(lambda: ref.decode_statement(data))
    if got is not None:
        fail(f"bytes are not a statement that decodes: {got} ({detail})")
        return
    got = ref.policy_error(st, policy)
    if got != want:
        fail(f"policy {policy}: expected {want}, reference reports {got}")


def check_address_valid(e, fail):
    address = stage1(ref.json_string, e["address"], "address")
    network = need_network(e)
    prefix = need_u8(e, "prefix")
    spend = need_hex(e, "spend_public_key", 32)
    view = need_hex(e, "view_public_key", 32)
    agreement = need_hex(e, "agreement_id", 32)
    payload = need_hex(e, "payload", 65)
    commitment = need_hex(e, "recipient_commitment", 32)
    if prefix != ref.STANDARD_ADDRESS_PREFIX[network]:
        fail(f"prefix {prefix} is not the standard prefix of network {network}")
    if payload != bytes([prefix]) + spend + view:
        fail("payload is not prefix || spend_public_key || view_public_key")
    got, detail, dec = error_of(lambda: ref.decode_address(address, network))
    if got is not None:
        fail(f"decoder rejects the address with {got} ({detail})")
        return
    if dec.prefix != prefix:
        fail(f"decoded prefix {dec.prefix}, file {prefix}")
    if dec.spend_public_key != spend:
        fail("decoded spend_public_key differs")
    if dec.view_public_key != view:
        fail("decoded view_public_key differs")
    if dec.payload != payload:
        fail("decoded payload differs")
    if ref.base58_encode(dec.payload + dec.checksum) != address:
        fail("address is not the canonical Base58 encoding of its data")
    commit = ref.recipient_commitment(agreement, dec.payload)
    if commit != commitment:
        fail(f"recipient_commitment: file {commitment.hex()}, computed {commit.hex()}")


def check_address_invalid(e, fail):
    address = stage1(ref.json_string, e["address"], "address")
    network = need_network(e)
    want = need_error(e, ref.ADDRESS_ERRORS, "an address error", fail)
    got, detail, _ = error_of(lambda: ref.decode_address(address, network))
    compare_error(want, got, detail, "decoder", fail)


def check_registry_valid(e, fail):
    threshold = need_u8(e, "threshold")
    epoch = need_u64(e, "set_epoch")
    data = need_hex(e, "bytes")
    set_id = need_hex(e, "observer_set_id", 32)
    given = stage1(ref.observers_from_json, e["observers"])
    got, detail, encoded = error_of(lambda: ref.encode_registry(threshold, given, epoch))
    if got is not None:
        fail(f"encoder refuses the observers with {got} ({detail})")
    elif encoded != data:
        fail(f"canonical encoding differs from bytes (first difference at byte {first_difference(encoded, data)})")
    got, detail, reg = error_of(lambda: ref.decode_registry(data))
    if got is not None:
        fail(f"decoder rejects bytes with {got} ({detail})")
    else:
        if reg.threshold != threshold:
            fail(f"decoded threshold {reg.threshold}, file {threshold}")
        if reg.set_epoch != epoch:
            fail(f"decoded set_epoch {reg.set_epoch}, file {epoch}")
        want_records = sorted((oid.encode("utf-8"), pk) for oid, pk in given)
        got_records = [(r.observer_id.encode("ascii"), r.public_key) for r in reg.observers]
        if got_records != want_records:
            fail("decoded records are not the observers sorted by observer_id, then public key")
    got_id = ref.observer_set_id(data, validate=False)
    if got_id != set_id:
        fail(f"observer_set_id: file {set_id.hex()}, computed {got_id.hex()}")


def check_registry_invalid(e, fail):
    data = need_hex(e, "bytes")
    want = need_error(e, ref.REGISTRY_ERRORS, "a registry decoding error", fail)
    got, detail, _ = error_of(lambda: ref.decode_registry(data))
    compare_error(want, got, detail, "decoder", fail)


def check_registry_encode_invalid(e, fail):
    threshold = need_u8(e, "threshold")
    epoch = need_u64(e, "set_epoch")
    given = stage1(ref.observers_from_json, e["observers"])
    want = need_error(e, ref.REGISTRY_ENCODE_ERRORS, "a registry encoder error", fail)
    got, detail, _ = error_of(lambda: ref.encode_registry(threshold, given, epoch))
    compare_error(want, got, detail, "encoder", fail)


def check_approvals(e, fail):
    registry = need_hex(e, "registry")
    h = need_hex(e, "statement_hash", 32)
    approvals = stage1(ref.approvals_from_json, e["approvals"])
    count = e["count"]
    if count is not None:
        count = need_u8(e, "count")
    want = need_error(e, ref.APPROVAL_ERRORS, "an approval error", fail, nullable=True)
    if (count is None) == (want is None):
        fail("count must be an integer when error is null, and null otherwise")
    got, detail, _ = error_of(lambda: ref.decode_registry(registry))
    if got is not None:
        fail(f"registry bytes do not decode: {got} ({detail})")
        return
    try:
        got_count = ref.check_approvals(registry, h, approvals)
        got_error, detail = None, ""
    except ProtocolError as err:
        got_count, got_error, detail = None, err.name, err.detail
    if got_error != want:
        if got_error is None:
            fail(f"expected {want}, the approvals are accepted (count {got_count})")
        elif want is None:
            fail(f"expected acceptance with count {count}, reference reports {got_error} ({detail})")
        else:
            fail(f"expected {want}, reference reports {got_error} ({detail})")
    elif want is None and got_count != count:
        fail(f"count: file {count}, computed {got_count}")


def check_bip340_sign(e, fail):
    sk = need_hex(e, "secret_key", 32)
    pk = need_hex(e, "public_key", 32)
    msg = need_hex(e, "message", 32)  # bip340_sign holds only 32-byte messages
    aux = need_hex(e, "aux_rand", 32)
    sig = need_hex(e, "signature", 64)
    try:
        got_pk = ref.bip340_pubkey(sk)
    except ValueError as err:
        fail(f"secret key is not in [1, n-1]: {err}")
        return
    if got_pk != pk:
        fail(f"public_key: file {pk.hex()}, computed {got_pk.hex()}")
    got_sig = ref.sign(sk, msg, aux)
    if got_sig != sig:
        fail(f"signature: file {sig.hex()}, computed {got_sig.hex()}")
    if not ref.verify(pk, msg, sig):
        fail("signature in the file does not verify")


def check_bip340_verify(e, fail):
    pk = need_hex(e, "public_key", 32)
    msg = need_hex(e, "message")  # any length: general verify
    sig = need_hex(e, "signature", 64)
    valid = stage1(ref.json_bool, e["valid"], "valid")
    got = bip340_general.verify_any_length(pk, msg, sig)
    if got != valid:
        fail(f"expected valid={valid}, reference says {got}")
    if len(msg) == 32 and ref.verify(pk, msg, sig) != got:
        fail("protocol verify and general verify disagree on a 32-byte message")


def check_attestation(e, fail):
    data = need_hex(e, "statement_bytes")
    want_hash = need_hex(e, "statement_hash", 32)
    sk = need_hex(e, "signer_secret_key", 32)
    pk = need_hex(e, "signer_public_key", 32)
    aux = need_hex(e, "aux_rand", 32)
    sig = need_hex(e, "signature", 64)
    got, detail, _ = error_of(lambda: ref.decode_statement(data))
    if got is not None:
        fail(f"statement_bytes rejected with {got} ({detail})")
    h = ref.statement_hash(data)
    if h != want_hash:
        fail(f"statement_hash: file {want_hash.hex()}, computed {h.hex()}")
    try:
        got_pk = ref.bip340_pubkey(sk)
    except ValueError as err:
        fail(f"signer secret key is not in [1, n-1]: {err}")
        return
    if got_pk != pk:
        fail(f"signer_public_key: file {pk.hex()}, computed {got_pk.hex()}")
    got_sig = ref.sign(sk, h, aux)
    if got_sig != sig:
        fail(f"signature: file {sig.hex()}, computed {got_sig.hex()}")
    if not ref.verify(pk, h, sig):
        fail("signature does not verify over the recomputed statement_hash")


CHECKERS = {
    "statement_valid": check_statement_valid,
    "statement_invalid": check_statement_invalid,
    "statement_encode_invalid": check_statement_encode_invalid,
    "statement_policy": check_statement_policy,
    "address_valid": check_address_valid,
    "address_invalid": check_address_invalid,
    "registry_valid": check_registry_valid,
    "registry_invalid": check_registry_invalid,
    "registry_encode_invalid": check_registry_encode_invalid,
    "approvals": check_approvals,
    "bip340_sign": check_bip340_sign,
    "bip340_verify": check_bip340_verify,
    "attestation_examples": check_attestation,
}
assert tuple(CHECKERS) == tuple(SECTION_KEYS)


# ----------------------------------------------------------------------------- official CSV


def read_official_rows(path: str):
    """Strict parse of bitcoin/bips bip-0340/test-vectors.csv (data only)."""
    header_expected = [
        "index",
        "secret key",
        "public key",
        "aux_rand",
        "message",
        "signature",
        "verification result",
        "comment",
    ]
    rows = []
    with open(path, newline="", encoding="ascii") as fh:
        reader = csv.reader(fh)
        if next(reader) != header_expected:
            raise ValueError("unexpected CSV header")
        for raw in reader:
            if not raw:
                continue
            if len(raw) != len(header_expected):
                raise ValueError(f"malformed CSV row {raw!r}")
            row = dict(zip(header_expected, raw))
            for key in ("public key", "message", "signature"):
                text = row[key]
                if len(text) % 2 or any(c not in "0123456789abcdefABCDEF" for c in text):
                    raise ValueError(f"row {row['index']!r}: {key} is not hex")
                row[key] = text.lower()
            if row["verification result"] not in ("TRUE", "FALSE"):
                raise ValueError(f"bad verification result {row['verification result']!r}")
            if not (row["index"].isascii() and row["index"].isdigit()):
                raise ValueError(f"bad index {row['index']!r}")
            rows.append(row)
    return rows


def check_official_coverage(doc, rows, fail_named):
    entries = doc.get("bip340_verify")
    if not isinstance(entries, list):
        return
    by_name = {e["name"]: e for e in entries if isinstance(e, dict) and isinstance(e.get("name"), str)}
    official_names = set()
    for row in rows:
        name = f"bip340-official-{row['index']}"
        official_names.add(name)
        e = by_name.get(name)
        if e is None:
            fail_named("bip340_verify", name, "official BIP-340 vector missing from the file")
            continue
        want = {
            "public_key": row["public key"],
            "message": row["message"],
            "signature": row["signature"],
            "valid": row["verification result"] == "TRUE",
        }
        for key, value in want.items():
            if e.get(key) != value or type(e.get(key)) is not type(value):
                fail_named("bip340_verify", name, f"{key} differs from the official CSV")
    for name in by_name:
        if name.startswith("bip340-official-") and name not in official_names:
            fail_named("bip340_verify", name, "named as an official vector but absent from the official CSV")


# ----------------------------------------------------------------------------- driver


def check_entry(section, e, fail):
    """Exact key set and full recomputation of one entry.  (Names are checked
    for uniqueness by the caller, across the whole file.)"""
    keys = SECTION_KEYS[section]
    try:
        if not isinstance(e, dict):
            raise Bad("entry is not a JSON object")
        missing = [k for k in keys if k not in e]
        if missing:
            raise Bad(f"missing keys {missing}")
        unknown = [k for k in e if k not in keys]
        if unknown:
            fail(f"unknown keys {unknown}")
        if type(e["name"]) is not str or not e["name"]:
            fail("name must be a non-empty string")
        CHECKERS[section](e, fail)
    except Bad as err:
        fail(f"malformed entry: {err}")
    except Exception as err:  # never let one entry hide the others
        fail(f"checker crashed: {type(err).__name__}: {err}")


def entry_mismatches(section, e):
    """The mismatch messages for one entry (empty when it checks out)."""
    messages = []
    check_entry(section, e, messages.append)
    return messages


def verify_document(doc, official_rows=None, out=sys.stdout):
    """Check a parsed vectors document.  Returns (entries_checked, mismatches)."""
    mismatches = []

    def fail_named(section, name, msg):
        mismatches.append((section, name, msg))
        print(f"MISMATCH [{section}] {name}: {msg}", file=out)

    if not isinstance(doc, dict):
        fail_named("file", "-", "top level is not a JSON object")
        return 0, mismatches
    for key in TOP_KEYS:
        if key not in doc:
            fail_named("file", "-", f"missing top-level key {key!r}")
    for key in doc:
        if key not in TOP_KEYS:
            fail_named("file", "-", f"unknown top-level key {key!r}")
    if "format" in doc and (type(doc["format"]) is not str or doc["format"] != FORMAT):
        fail_named("file", "-", f"format is {doc['format']!r}, expected {FORMAT!r}")
    if "addendum_revision" in doc:
        revision = doc["addendum_revision"]
        if type(revision) is not int or revision != ADDENDUM_REVISION:
            fail_named("file", "-", f"addendum_revision is {revision!r}, expected the JSON integer {ADDENDUM_REVISION}")
    if "generator" in doc and (type(doc["generator"]) is not str or not doc["generator"]):
        fail_named("file", "-", "generator must be a non-empty string")

    names = {}
    checked = 0
    per_section = OrderedDict()
    for section, keys in SECTION_KEYS.items():
        if section not in doc:
            continue
        entries = doc[section]
        if not isinstance(entries, list):
            fail_named(section, "-", "section is not a JSON array")
            continue
        if not entries:
            fail_named(section, "-", "section is empty")
        before = len(mismatches)
        for i, e in enumerate(entries):
            name = e.get("name") if isinstance(e, dict) else None
            label = name if isinstance(name, str) and name else f"#{i}"

            def fail(msg, _section=section, _label=label):
                fail_named(_section, _label, msg)

            checked += 1
            if isinstance(name, str) and name:
                if name in names:
                    fail(f"name already used in {names[name]}")
                else:
                    names[name] = section
            check_entry(section, e, fail)
        per_section[section] = (len(entries), len(mismatches) - before)

    if official_rows is not None:
        check_official_coverage(doc, official_rows, fail_named)

    for section, (count, bad) in per_section.items():
        print(f"  {section:26s} {count:4d} entries  {bad:3d} mismatches", file=out)
    return checked, mismatches


def main(argv) -> int:
    ap = argparse.ArgumentParser(description="Re-check every entry of a v1-alpha (revision 2) vectors file.")
    ap.add_argument("file")
    group = ap.add_mutually_exclusive_group()
    group.add_argument("--official-csv", default=None, help=f"official BIP-340 CSV (default {DEFAULT_CSV})")
    group.add_argument("--no-official-csv", action="store_true", help="skip the official-coverage check")
    args = ap.parse_args(argv)

    try:
        doc = load_vectors(args.file)
    except OSError as err:
        print(f"ERROR: cannot read {args.file}: {err}")
        return 2
    except ProtocolError as err:
        print(f"ERROR: {args.file} is not strict JSON ({err.name}: {err.detail})")
        return 2

    rows = None
    if not args.no_official_csv:
        csv_path = args.official_csv or DEFAULT_CSV
        if os.path.exists(csv_path):
            try:
                rows = read_official_rows(csv_path)
            except (OSError, ValueError) as err:
                print(f"ERROR: cannot read official CSV {csv_path}: {err}")
                return 2
        elif args.official_csv:
            print(f"ERROR: official CSV {csv_path} not found")
            return 2
        else:
            print(f"note: {csv_path} not found; official BIP-340 coverage not checked")

    generator = doc.get("generator") if isinstance(doc, dict) else None
    revision = doc.get("addendum_revision") if isinstance(doc, dict) else None
    print(f"checking {args.file} (generator: {generator!r}, addendum_revision: {revision!r})")
    checked, mismatches = verify_document(doc, rows)
    if rows is not None:
        print(f"  official BIP-340 coverage: {len(rows)} CSV rows checked")
    if mismatches:
        print(f"RESULT: FAIL ({len(mismatches)} mismatches in {checked} entries)")
        return 1
    print(f"RESULT: PASS ({checked} entries, 0 mismatches)")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
