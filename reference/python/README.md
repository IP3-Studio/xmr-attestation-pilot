# Python reference for protocol addendum v1-alpha, revision 2

An independent implementation of `alpha/spec/ADDENDUM-v1-alpha.md` (revision 2, 8 December 2026). It generates the shared test vectors in `alpha/vectors/v1-alpha.json` in the format of `alpha/spec/VECTORS-FORMAT.md` (revision 2), and checks vector files from any implementation.

It was written only from:

- the addendum,
- `alpha/spec/VECTORS-FORMAT.md`,
- the BIP-340 specification text (`bitcoin/bips`, `bip-0340.mediawiki`),
- Monero's published block Base58 and standard-address format, and Monero's genesis constants (used only by a test that recomputes the section 3 genesis hashes).

No Rust code from this project and no k256/secp256k1 library source was read. It uses the Python 3 standard library only: `hashlib` for SHA-256, everything else is implemented here.

> This code is slow and not constant time. It exists to pin down bytes. Never give it a real secret key. The secret keys in the vectors are public test keys.

## Files

| File | Purpose |
|---|---|
| `xmr_attest_ref.py` | The reference. It covers: ID strings (byte ranges); statement encode, decode and validate with the addendum's error names and check order; `statement_hash`; expiry (`is_live_at`, `exclusive_end`); the Stage A and development policies; the observer daemon rule; Keccak-256 (padding `0x01`); Monero Base58; address decoding and `recipient_commitment`; registry encode (sorting with the public-key tie-break), decode and `observer_set_id`; approval checking; secp256k1 and the protocol's BIP-340 `sign` and `verify` over 32-byte messages; the strict JSON layer (`BadJson`). It also has a small CLI. |
| `bip340_general.py` | General BIP-340 sign and verify over messages of any length, for the official BIP-340 vectors only. Only the test runners import it; `xmr_attest_ref.py` does not. |
| `gen_vectors.py` | Writes `../../vectors/v1-alpha.json` with `"generator": "python-reference"` and `"addendum_revision": 2`, or the path given as its argument. It refuses a path named `v1-alpha.rust.json`. |
| `verify_vectors.py` | Recomputes every entry of any file in the revision 2 vector format and enforces the format's consumer rules. It exits non-zero on any mismatch. |
| `test_ref.py` | `unittest` suite. |
| `data/bip340-test-vectors.csv` | The official BIP-340 vectors, unchanged. Source: `https://raw.githubusercontent.com/bitcoin/bips/master/bip-0340/test-vectors.csv`, downloaded 8 Dec 2026, SHA-256 `34c9d1d9c3a88d524bc80778540dc43f8306ec249a7485293063c376db851c2d`. It is parsed strictly as data. |

## Running

Use Python 3.8 or later (tested on 3.9.6 and 3.11.2). Always run in isolated mode (`-I`). The scripts add their own directory to `sys.path` and write no bytecode.

```bash
cd alpha/reference/python
python3 -I gen_vectors.py                                  # regenerate ../../vectors/v1-alpha.json (about 4 s)
python3 -I verify_vectors.py ../../vectors/v1-alpha.json   # recheck it (about 2 s)
python3 -I verify_vectors.py /path/to/rust-vectors.json    # check another implementation's file
python3 -I test_ref.py                                     # unit tests, about 60 s (-v for detail)

python3 -I xmr_attest_ref.py decode-address ADDRESS NETWORK
python3 -I xmr_attest_ref.py decode-statement HEX
python3 -I xmr_attest_ref.py decode-registry HEX
python3 -I xmr_attest_ref.py verify PUBKEY_HEX MSG32_HEX SIG_HEX
```

`verify_vectors.py` prints one `MISMATCH [section] name: reason` line per problem, then `RESULT: PASS (...)` or `RESULT: FAIL (...)`. Exit codes:

- `0`: everything matches.
- `1`: at least one mismatch, including any file-level rule below.
- `2`: the file cannot be read or is not strict JSON (`BadJson`): invalid JSON or UTF-8, a duplicate key in any object, a number with a sign (including `-0`), fraction or exponent, `NaN` or `Infinity`, or a string with no UTF-8 form (a lone `\ud800`-style surrogate).

### What `verify_vectors.py` checks

- **File rules (VECTORS-FORMAT revision 2).**
  - `format` is `xmr-attest-vectors/v1-alpha` and `addendum_revision` is the JSON integer `2`; `generator` is a non-empty string.
  - The top level has exactly those three keys and the 13 sections; every section is a non-empty list.
  - Every entry and nested object (`fields`, `observers[]`, `approvals[]`) has exactly its keys.
  - Every `name` is a non-empty string, unique across the whole file.
  - Number and hex forms are those of addendum section 7: `version`, `xmr_network`, `network`, `prefix`, `threshold` and `count` are JSON integers in u8/u16 range; u32/u64 values are decimal strings matching `0|[1-9][0-9]*` in range; hex is lowercase with the stated length. Each string is checked against its pattern before any integer or hex parser sees it.
  - Each `error` names an error the section's operation can produce (for example, never `Truncated` in an encode-invalid section).
- **statement_valid.** The fields encode to `bytes`, the bytes decode to the fields, and the hash is recomputed.
- **statement_invalid.** The decoder reports exactly the stated error.
- **statement_encode_invalid.** The fields pass stage 1 (any u16 `version`, any u8 `xmr_network`, any string `app_id`), and the encoder reports exactly the stated error.
- **statement_policy.** The bytes decode, and the stated policy gives the stated result.
- **address_valid.** The address decodes for the network and matches the prefix, keys, payload and canonical Base58. The commitment is recomputed.
- **address_invalid.** The decoder reports exactly the stated error.
- **registry_valid.** The observers, in the given order, encode to `bytes`. The bytes decode to the same observers sorted. `observer_set_id` is recomputed.
- **registry_invalid.** The decoder reports exactly the stated error.
- **registry_encode_invalid.** The encoder, given the observers in the stated order, reports exactly the stated error.
- **approvals.** The registry decodes; the approval check gives the stated error, or no error and the stated `count`. `count` must be an integer exactly when `error` is null.
- **bip340_sign.** Only 32-byte messages and secret keys in [1, n−1]. The public key, the protocol signature (deterministic given `aux_rand`) and verification all match.
- **bip340_verify.** The result of the general BIP-340 verify (`bip340_general.py`, any message length) matches. For 32-byte messages, the protocol `verify` must agree.
- **attestation_examples.** The statement decodes; the hash, public key and signature are recomputed; the signature verifies.
- **Official coverage.** When `data/bip340-test-vectors.csv` is present, every CSV row must appear in `bip340_verify` as `bip340-official-<index>` with identical, lowercased data. Use `--official-csv PATH` or `--no-official-csv` to change this.

## How the vectors are built

- **Deterministic.** Every key and 32-byte value is `SHA256("xmr-attest-vectors/v1-alpha/" + label)`. Examples:
  - observer `i`'s secret key uses the label `observer-secret/observer-<i>`;
  - the first agreement ID uses `agreement/1`;
  - aux_rand for an attestation uses `attestation/aux/<statement>/<observer>`.

  Generating twice gives the same bytes, and `test_ref.py` checks that the file on disk is current.
- **Expected errors are stated by hand.** The generator asserts that the reference reports exactly that error, so a disagreement stops generation. Each first-error-wins case comes with a repaired variant, and the generator asserts that repairing the first failing rule exposes the stated second error. Each statement encode-invalid case whose `app_id` fits a u16 prefix is also laid out as bytes, and the decoder must report the same error.
- **Coherent test material.**
  - The pilot registry has `observer-1` to `observer-5`, t = 3 and epoch 1. Its `observer_set_id` is the one used in the statements.
  - Recipient commitments come from the real stagenet address with each statement's `agreement_id`.
  - Network-2 statements use the section 3 testnet genesis hash; regtest statements use the mainnet genesis hash.
  - The attestation examples are Stage A statements signed by all five observers. The pilot approvals use those same signatures; approvals under other registries sign a statement that names that registry's `observer_set_id`.
- **Synthetic addresses use real Ed25519 public keys,** derived the way a Monero wallet does: spend = sc_reduce32(seed), view = sc_reduce32(Keccak256(spend)). Four vectors deliberately use keys that are not usable points (not on the curve, non-canonical `y`, the identity); section 4.1 says the keys are opaque, so they must still decode.
- **Independent cross-checks in `test_ref.py`:**
  - a `struct.pack` layout written straight from the addendum table must reproduce every valid statement;
  - second, table-driven implementations of the statement decoder, the statement encoder's rules, the registry decoder, the registry encoder's rules and the approval check must reproduce every vector's result. They use `re.fullmatch` for ID strings and Euler's criterion in place of `lift_x`;
  - the section 3 genesis hashes, including the new testnet one, are recomputed from Monero's genesis constants (genesis transaction and nonces 10000, 10001, 10002).
- **The checker is tested against tampering.** It must report each of these: 87 single-entry mutations covering all 13 sections, 19 file-level problems and 7 non-strict JSON files. It must not report a registry whose observers were reordered.

## Interpretation choices

Where revision 2 leaves room, this implementation takes the reading below, and a vector or test pins it.

1. **`fields` in the vectors uses integer codes.** VECTORS-FORMAT gives `version` and `xmr_network` inside `fields` as JSON integers. Section 7's network names (`"stagenet"`, ...) and `protocol_version` are read as applying to the observer API's statement JSON, which this reference does not parse; it provides only `network_from_json_name` and `check_json_protocol_version`.
2. **Representability before rules.** Section 1.3 says unrepresentable values never reach the encoder. So both Python encoders first check that every input fits its type (`TypeError`/`ValueError`; the JSON layer reports `BadJson`) and only then apply rules. Version 2 with a 31-byte `agreement_id` is a representability failure, not `BadVersion`.
3. **Registry encoder inputs.**
   - `threshold` is a u8: 256 or more is unrepresentable, not `BadThreshold`.
   - An `observer_id` over 255 bytes is `BadObserverIdLength`, by analogy with section 1.3's sentence on `app_id` and its u16 prefix.
   - More than 255 observers is `BadObserverCount`: n is checked as a rule on the list length. Vector: 257 observers, which a wrapping u8 count would turn into 1.
   - There is no version input. The encoder always writes version 1, so `BadRegistryVersion` comes only from decoding.
4. **Text is UTF-8, strictly.** `app_id` and `observer_id` are measured and tested as UTF-8 bytes (section 0). A string with a lone surrogate has no UTF-8 form: `BadJson` in JSON, `ValueError` in Python.
5. **JSON number tokens.** "No sign" includes `-0`, which Python and other parsers silently read as 0, so the check is on the token. `2.0` and `1e0` are rejected although integral.
6. **Approvals.**
   - IDs are compared as UTF-8 bytes. Case, whitespace, NUL, newline and non-ASCII variants are `UnknownObserver`.
   - A repeated unknown ID reports `UnknownObserver` at its first occurrence, because the unknown check comes first.
   - `TooManyApprovals` compares the number of supplied approvals with n before looking at any of them.
   - When accepted, `count` is the number of approvals, all of which passed.
   - The check does not compare the statement's `observer_set_id` with the registry. Section 5.3 does not list it, and the vector format carries only the hash; it is the program's allowed-set check (section 8).
7. **General versus protocol BIP-340.** The protocol `sign` and `verify` take exactly 32-byte messages; anything else is a `ValueError`, never `False`. The whole `bip340_verify` section is checked with the general verify, including this implementation's own negative entries with 0-, 31- and 33-byte messages. The general functions live in `bip340_general.py`.
8. **Signer self-verification.** `sign` verifies its own signature with the protocol `verify` and raises `SigningError` (no addendum error name exists for this) instead of returning it. The check is an explicit `if`, so `python -O` keeps it; a test runs it under `-O`.
9. **Base58 on bytes.** The block split uses the UTF-8 byte length. This is never observable in outcomes: every non-ASCII byte is outside the alphabet, so such strings are `BadBase58` either way.
10. **Expiry.** `is_live_at(height)` (on `Statement`, and as `is_live_at(not_after, height)`) requires both values to be u64. `exclusive_end` returns `None` (no end) for 2^64−1 and never wraps.
11. **Observer daemon rule.** `observer_may_sign(statement, nettype, block0_hash)` returns a boolean. A nettype outside `mainnet`, `stagenet`, `testnet` and `fakechain` (including `"regtest"`, which `get_info` never reports) gives `False`.
12. **The expected network of an address vector must be 0 to 3.** The caller validates it before decoding (section 4.1), so another value makes the entry malformed rather than an address error.
13. **Error names per section.** A vector may only expect an error its operation can produce. Encode-invalid sections never expect `Truncated` or `TrailingBytes`, and `registry_encode_invalid` never expects `BadRegistryVersion`. `BadJson` has no vector section, because every vector must parse; unit tests cover it. `OutputAlreadyAttested` belongs to phase D.
14. **Carried over from revision 1 and now stated by revision 2:**
    - the empty address string decodes to 0 bytes and is `BadAddressLength`;
    - the prefix is one byte and never a varint (`encode_address` now accepts any u8 prefix);
    - address keys are opaque;
    - `id_len` is checked before its bytes are needed, and a field that cannot be read in full is `Truncated` even if the bytes present already break its rule;
    - registry ties are broken by public key;
    - names are unique across the whole file;
    - official vectors are lowercased.

## Changes from the revision 1 vectors

- `addendum_revision: 2` and three new sections: `statement_encode_invalid`, `registry_encode_invalid` and `approvals`.
- `policy-development-accepts-regtest-with-stagenet-chain` and `...-with-zero-chain` now expect `PolicyChainId`, and are renamed `policy-development-rejects-...`.
- `reg-valid-pilot-n5-t1` and `reg-valid-n16-t1` break 2t > n. They are now `reg-encode-invalid-pilot-n5-t1-2t-not-above-n` and `reg-encode-invalid-n16-t1-2t-not-above-n`, and their bytes are `reg-invalid-threshold-1-of-5-pilot` and `reg-invalid-threshold-1-of-16`.
- The five two-record ordering vectors (`reg-invalid-ids-*-order`, `...-longer-before-its-prefix`, `...-letter-before-digit`) keep their names and expected error but use t = 2. With t = 1 they would now fail `BadThreshold` first.
- `stmt-valid-network-2-testnet`, `policy-stage-a-rejects-testnet` and `policy-development-rejects-testnet` use the testnet genesis hash in place of revision 1's placeholder.
- Every other revision 1 entry is unchanged.

## Observations outside the addendum

These do not affect any bytes:

- The testnet genesis hash recomputes from Monero's genesis constants, but section 3 still asks for confirmation against a testnet daemon, which was not available here.
- `schemas/attestation.schema.json` was not consulted for revision 2. Section 7 lists its differences from the alpha's JSON.
