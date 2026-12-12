#!/usr/bin/env python3
"""General BIP-340 over messages of any length.  TEST RUNNERS ONLY.

Addendum section 2 (revision 2): the protocol's sign and verify take only
32-byte messages.  A general BIP-340 verify over messages of any length exists
only in test runners, for the official BIP-340 vectors (which include messages
of 0, 1, 17 and 100 bytes).  VECTORS-FORMAT.md: consumers check the
``bip340_verify`` section with such a general verify, which is not part of the
protocol API.

So xmr_attest_ref exposes only ``sign``/``verify`` over 32 bytes, and this
module, imported only by gen_vectors.py, verify_vectors.py and test_ref.py,
wraps the same BIP-340 steps for any message length.  Nothing in
xmr_attest_ref imports this module.
"""

from __future__ import annotations

import os
import sys

sys.dont_write_bytecode = True
HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

import xmr_attest_ref as ref  # noqa: E402


def _message_bytes(msg: object) -> bytes:
    if not isinstance(msg, (bytes, bytearray, memoryview)):
        raise TypeError(f"message must be bytes, got {type(msg).__name__}")
    return bytes(msg)


def verify_any_length(public_key: ref.BytesLike, msg: ref.BytesLike, signature: ref.BytesLike) -> bool:
    """BIP-340 Verify(pk, m, sig) for a message of any length."""
    pk = ref._require_bytes(public_key, 32, "public key")
    sig = ref._require_bytes(signature, 64, "signature")
    return ref._bip340_verify_core(pk, _message_bytes(msg), sig)


def sign_any_length(secret_key: ref.BytesLike, msg: ref.BytesLike, aux_rand: ref.BytesLike) -> bytes:
    """BIP-340 default signing for a message of any length, with the BIP's
    final self-verification (raises SigningError instead of returning a
    signature that does not verify)."""
    d0 = ref._secret_scalar(secret_key)
    m = _message_bytes(msg)
    aux = ref._require_bytes(aux_rand, 32, "aux_rand")
    pk, sig = ref._bip340_sign_core(d0, m, aux)
    if not verify_any_length(pk, m, sig):
        raise ref.SigningError("BIP-340 signature failed its own verification; nothing returned")
    return sig
