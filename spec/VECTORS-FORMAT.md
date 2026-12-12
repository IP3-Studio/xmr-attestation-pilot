# Test-vector file format, v1-alpha revision 2

One JSON object. Byte strings are lowercase hex with no prefix. `u32` and `u64` values are decimal strings; `u8` and `u16` values (`version`, `xmr_network`, `network`, `prefix`, `threshold`, `count`) are JSON integers. All number and hex forms follow `ADDENDUM-v1-alpha.md` section 7 exactly. Field names inside `fields` match the addendum's section 1.1.

## Top level

```json
{
  "format": "xmr-attest-vectors/v1-alpha",
  "addendum_revision": 2,
  "generator": "<implementation name>",
  "statement_valid": [], "statement_invalid": [], "statement_encode_invalid": [], "statement_policy": [],
  "address_valid": [], "address_invalid": [],
  "registry_valid": [], "registry_invalid": [], "registry_encode_invalid": [],
  "approvals": [],
  "bip340_sign": [], "bip340_verify": [],
  "attestation_examples": []
}
```

A consumer fails if `format` or `addendum_revision` differs, if a top-level key is unknown or missing, if any section is empty, if a JSON object has a duplicate key, or if two entries anywhere in the file share a `name`. It checks every entry and fails on any mismatch, including an unexpected error name and an expected error where the input is accepted.

## Sections

```json
"statement_valid": [
  { "name": "...",
    "fields": {
      "version": 1, "agreement_id": "<64 hex>", "app_id": "<ID string>", "xmr_network": 1,
      "xmr_chain_id": "<64 hex>", "recipient_commitment": "<64 hex>", "amount_atomic": "<dec>",
      "txid": "<64 hex>", "output_index": "<dec>", "deposit_height": "<dec>",
      "deposit_block_hash": "<64 hex>", "confirmations_required": "<dec>",
      "unlock_time_required": "<dec>", "observer_set_id": "<64 hex>", "not_after_lez_height": "<dec>" },
    "bytes": "<hex>", "statement_hash": "<64 hex>" } ],

"statement_invalid": [
  { "name": "...", "bytes": "<hex>", "error": "<error name>" } ],

"statement_encode_invalid": [
  { "name": "...", "fields": { "...": "as in statement_valid, except: version is any u16 integer,
      xmr_network any u8 integer, app_id any JSON string (encoded as UTF-8)" },
    "error": "<error name>" } ],

"statement_policy": [
  { "name": "...", "bytes": "<hex of a statement that decodes>",
    "policy": "stage_a" | "development", "error": null | "PolicyNetwork" | "PolicyChainId" } ],

"address_valid": [
  { "name": "...", "address": "<base58>", "network": 1, "prefix": 24,
    "spend_public_key": "<64 hex>", "view_public_key": "<64 hex>",
    "agreement_id": "<64 hex>", "payload": "<130 hex>", "recipient_commitment": "<64 hex>" } ],

"address_invalid": [
  { "name": "...", "address": "<any string>", "network": 1, "error": "<error name>" } ],

"registry_valid": [
  { "name": "...", "threshold": 3, "set_epoch": "<dec>",
    "observers": [ { "observer_id": "<ID string>", "public_key": "<64 hex>" } ],
    "bytes": "<hex>", "observer_set_id": "<64 hex>" } ],

"registry_invalid": [
  { "name": "...", "bytes": "<hex>", "error": "<error name>" } ],

"registry_encode_invalid": [
  { "name": "...", "threshold": 0, "set_epoch": "<dec>",
    "observers": [ { "observer_id": "<any JSON string>", "public_key": "<64 hex>" } ],
    "error": "<error name>" } ],

"approvals": [
  { "name": "...", "registry": "<hex of canonical registry bytes>", "statement_hash": "<64 hex>",
    "approvals": [ { "observer_id": "<any JSON string>", "signature": "<128 hex>" } ],
    "count": 3 | null, "error": null | "<approval error name>" } ],

"bip340_sign": [
  { "name": "...", "secret_key": "<64 hex>", "public_key": "<64 hex>",
    "message": "<64 hex>", "aux_rand": "<64 hex>", "signature": "<128 hex>" } ],

"bip340_verify": [
  { "name": "...", "public_key": "<64 hex>", "message": "<hex, any length>", "signature": "<128 hex>", "valid": true } ],

"attestation_examples": [
  { "name": "...", "statement_bytes": "<hex>", "statement_hash": "<64 hex>",
    "signer_secret_key": "<64 hex>", "signer_public_key": "<64 hex>",
    "aux_rand": "<64 hex>", "signature": "<128 hex>" } ]
```

## Notes

- `registry_valid[].observers` and `registry_encode_invalid[].observers` list observers in the order given to the encoder, which may be unsorted; `bytes` is the canonical encoding.
- `approvals[].count` is the number of valid approvals when `error` is null, and null otherwise.
- `bip340_sign` holds only 32-byte messages and secret keys in [1, n−1]. `bip340_verify` includes all official BIP-340 test vectors (`bitcoin/bips`, `bip-0340/test-vectors.csv`), named `bip340-official-<row index>`, with their hex lowercased and messages of any length. Consumers check this section with a general BIP-340 verify that is not part of the protocol API.
- Every secret key in a vector file is a test key, and keys from vector files are never registered on a deployment that holds real agreements.
