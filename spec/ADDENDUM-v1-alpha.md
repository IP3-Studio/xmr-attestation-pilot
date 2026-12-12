# Protocol addendum v1-alpha

Status: revision 2, binding for the alpha implementation, 8 December 2026. The changelog at the end lists what revision 2 changed.
Scope: closes the open points in `docs/02_Architecture_and_Protocol.md` sections 4.2 and 6 to 9 so that independent implementations produce identical bytes, hashes, identifiers and error names. Where this addendum and `docs/02` differ, this addendum governs the alpha. Where it adds rules for programs or observers, they add to `docs/02`; they do not replace it.

## 0. Notation

- `u8`, `u16`, `u32`, `u64`: unsigned integers, little-endian.
- `[u8; 32]`: 32 raw bytes. In JSON these are 64 lowercase hex characters. Monero RPC prints transaction and block hashes in this same byte order: the raw bytes are the hex decoded as written, with no reversal.
- `||`: byte concatenation.
- `SHA256`: FIPS 180-4 SHA-256. `Keccak256`: the original Keccak-256 as used by Monero (padding byte `0x01`), not FIPS SHA3-256.
- Lengths are byte lengths. Text is encoded as UTF-8 before its length is measured.
- An *ID string* is a non-empty byte string whose first byte is in `0x61`–`0x7A` (`a`–`z`) or `0x30`–`0x39` (`0`–`9`), and whose every other byte is in those ranges or is `0x2E` (`.`), `0x5F` (`_`) or `0x2D` (`-`). No other byte is allowed anywhere, including `0x0A` (newline), `0x00`, uppercase letters, spaces and every byte at or above `0x80`. Implementations test the bytes against these ranges. A regular expression, if used, must match the whole input with no end-of-line allowance (Python `re.fullmatch`, never `re.match` or `re.search` with `$`).

## 1. Canonical statement, version 1

### 1.1 Layout

`L` is the byte length of `app_id`.

| # | Field | Encoding | Offset | Rule | Error |
|---:|---|---|---|---|---|
| 1 | `version` | `u16` | 0 | must equal 1 | `BadVersion` |
| 2 | `agreement_id` | `[u8; 32]` | 2 | any value | |
| 3a | `app_id` length | `u16` | 34 | 1 ≤ L ≤ 128 | `BadAppIdLength` |
| 3b | `app_id` | L bytes | 36 | ID string | `BadAppIdChars` |
| 4 | `xmr_network` | `u8` | 36+L | 0, 1, 2 or 3 (section 3) | `UnknownNetwork` |
| 5 | `xmr_chain_id` | `[u8; 32]` | 37+L | any value; policies check it (section 3) | |
| 6 | `recipient_commitment` | `[u8; 32]` | 69+L | any value | |
| 7 | `amount_atomic` | `u64` | 101+L | at least 1 | `ZeroAmount` |
| 8 | `txid` | `[u8; 32]` | 109+L | any value | |
| 9 | `output_index` | `u32` | 141+L | any value: the output's 0-based position in the transaction's `vout` list | |
| 10 | `deposit_height` | `u64` | 145+L | at least 1 | `ZeroDepositHeight` |
| 11 | `deposit_block_hash` | `[u8; 32]` | 153+L | any value | |
| 12 | `confirmations_required` | `u32` | 185+L | 1 ≤ K ≤ 1000 | `BadConfirmations` |
| 13 | `unlock_time_required` | `u64` | 189+L | must equal 0 | `NonZeroUnlockTime` |
| 14 | `observer_set_id` | `[u8; 32]` | 197+L | any value | |
| 15 | `not_after_lez_height` | `u64` | 229+L | any value | |
| | end | | 237+L | no bytes may follow | `TrailingBytes` |

A valid statement is 238 to 365 bytes long.

### 1.2 Decoding

Decoders process the fields in the order above, in a single pass:

1. Before reading each field, if fewer bytes remain than the field needs, stop with `Truncated`. For `app_id`, the length prefix is read and checked (`BadAppIdLength`) before testing whether L bytes remain.
2. After reading a field, apply its rule. The first failing rule stops decoding with that rule's error.
3. After field 15, any remaining byte stops decoding with `TrailingBytes`.

Empty input is `Truncated`. No decision may be based on the total input length before or outside this pass: a decoder never reads more than 366 bytes of a statement before it stops, so no separate size guard is needed.

### 1.3 Encoding

Encoders take typed values and check them in the table's field order, reporting the first failure with the rule and error name the decoder would apply to that field: version, then `app_id` byte length, then `app_id` bytes, then `xmr_network`, then amount, deposit height, K and unlock time. An `app_id` too long for its `u16` prefix is `BadAppIdLength`. Values that cannot be represented in their field's type at all (a negative number, a number of 2^bits or more, a hex string of the wrong length) never reach the encoder; the JSON layer rejects them (section 7).

### 1.4 Statement hash

```text
STATEMENT_DOMAIN = ASCII("LOGOS/XMR-PAYMENT-ATTESTATION/V1") || 0x00     (33 bytes)
statement_hash   = SHA256(STATEMENT_DOMAIN || statement_bytes)
```

The hash is computed over the exact decoded bytes. It is never accepted from a relayer.

## 2. Signatures

- Scheme: BIP-340 Schnorr over secp256k1.
- Message: exactly the 32-byte `statement_hash`. The protocol's sign and verify functions take only 32-byte messages. A general BIP-340 verify over messages of any length exists only in test runners, for the official BIP-340 vectors, and must not be reachable from the LEZ programs.
- Public key: 32-byte x-only key, valid only if BIP-340 `lift_x` succeeds (x < p and x³ + 7 is a square modulo p).
- Signature: 64 bytes, `r || s`, verified exactly as BIP-340 specifies (r < p, s < n, R with even y and x(R) = r).
- Signing uses fresh 32-byte `aux_rand` in production and the stated `aux_rand` in vectors. A signer runs BIP-340's final step, verifying its own signature, in every build, and fails rather than return a signature that does not verify.
- Secret keys are in [1, n−1].

## 3. Networks, chain identity and policies

| Code | Network | Standard address prefix | `xmr_chain_id` (genesis block hash) |
|---:|---|---:|---|
| 0 | mainnet | 18 (`0x12`) | `418015bb9ae982a1975da7d79277c2705727a56894ba0fb246adaabb1f4632e3` |
| 1 | stagenet | 24 (`0x18`) | `76ee3cc98646292206cd3e86f74d88b4dcc1d937088645e9b0cbca84b7ce74eb` |
| 2 | testnet | 53 (`0x35`) | `48ca7cd3c8de5b6a4d53d2861fbdaedca141553559f9be9520068053cda8430b` (computed from Monero's genesis constants; confirm against a testnet daemon before use) |
| 3 | regtest (development only) | 18 (`0x12`) | the mainnet genesis hash |

These codes are this protocol's own. They are not Monero's internal enum, in which testnet is 1 and stagenet is 2; implementations never cast one to the other. The stagenet hash was read from five public stagenet nodes run by four operators on 8 December 2026, and the mainnet and stagenet hashes were also recomputed from Monero's genesis constants.

Policies apply only to a statement that decoded without error. Each runs two checks in this order and reports the first failure, so a statement with both the wrong network and the wrong chain reports `PolicyNetwork`:

- **Stage A policy** (every alpha deployment on stagenet): (1) `xmr_network` = 1, else `PolicyNetwork`; (2) `xmr_chain_id` = the stagenet hash, else `PolicyChainId`.
- **Development policy** (regtest runs only): (1) `xmr_network` = 3, else `PolicyNetwork`; (2) `xmr_chain_id` = the mainnet hash, else `PolicyChainId`.

An observer signs a statement only if its own daemon's `get_info.nettype` maps to the statement's `xmr_network` (mainnet → 0, stagenet → 1, testnet → 2, fakechain → 3) and its own daemon's block-0 hash equals `xmr_chain_id`. Any other combination is a configuration failure that needs an operator, not a retry. In particular a regtest daemon never backs a mainnet statement.

## 4. Recipient addresses and commitment

### 4.1 Address decoding

The caller chooses the expected network, a code from 0 to 3, and validates it before decoding. Decoding then runs these steps in order and reports the first failure:

1. **Base58**, applied to the string exactly as given (no trimming, no case folding), as Monero's `tools::base58::decode` does. The alphabet is `123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz`. Let `r` be the string's byte length mod 11. If `r` is 1, 4 or 8, fail with `BadBase58`. Otherwise the string is (length div 11) full blocks of 11 characters, followed by one final block of `r` characters when `r` > 0. A full block decodes to 8 bytes; a final block of 2, 3, 5, 6, 7, 9 or 10 characters decodes to 1, 2, 3, 4, 5, 6 or 7 bytes. Each block is a big-endian number in base 58. Fail with `BadBase58` on any byte outside the alphabet, or when a block's value is at least 2^(8·b) for its decoded size b. The empty string decodes to zero bytes. Examples: `1` and `1111` are `BadBase58`; `11` decodes to one byte; `5R` (256 in a 1-byte block) is `BadBase58`.
2. **Length**: the decoded data must be exactly 69 bytes, `prefix (1) || spend_public_key[32] || view_public_key[32] || checksum[4]`, else `BadAddressLength`. Integrated addresses (77 bytes) and the empty string fail here.
3. **Checksum**: `checksum` must equal the first 4 bytes of `Keccak256(prefix || spend_public_key || view_public_key)`, else `BadChecksum`.
4. **Prefix**: `prefix` must equal the expected network's standard address prefix, else `WrongAddressPrefix`. Subaddresses and other networks' standard addresses fail here. The prefix is one byte and is never read as a varint.

Nothing else is checked. `spend_public_key` and `view_public_key` are opaque 32-byte strings here: implementations must not test them for being Ed25519 points, even when a library parser would. An observer's view-only wallet rejects unusable keys in phase C.

### 4.2 Commitment

```text
RECIPIENT_DOMAIN     = ASCII("LOGOS/XMR-RECIPIENT/V1") || 0x00     (23 bytes)
address_payload      = prefix || spend_public_key || view_public_key   (65 bytes, checksum excluded)
recipient_commitment = SHA256(RECIPIENT_DOMAIN || agreement_id || address_payload)
```

## 5. Observer-set registry

### 5.1 Encoding

```text
registry_bytes = u16 version (= 1)
              || u8  threshold t
              || u8  count n
              || n records, each:  u8 id_len || observer_id (id_len bytes) || public_key[32]
              || u64 set_epoch
```

Decoding is a single pass with the rules of section 1.2: `Truncated` is tested before each field, the first failing rule wins, `TrailingBytes` follows `set_epoch`, and no decision is based on the total length. Each record is three fields read in order. Rules, in order:

| Field | Rule | Error |
|---|---|---|
| version | equals 1 | `BadRegistryVersion` |
| t | at least 1 (checked when read, before n) | `BadThreshold` |
| n | 1 ≤ n ≤ 16 | `BadObserverCount` |
| n | then t ≤ n and 2·t > n | `BadThreshold` |
| id_len | 1 ≤ id_len ≤ 64 | `BadObserverIdLength` |
| observer_id | ID string | `BadObserverIdChars` |
| observer_id | strictly greater than the previous record's `observer_id`, comparing bytes lexicographically (a proper prefix sorts first) | `ObserverIdsNotStrictlyIncreasing` |
| public_key | valid BIP-340 x-only key (section 2) | `InvalidPublicKey` |
| public_key | different from every earlier record's key | `DuplicatePublicKey` |
| set_epoch | any value | |

`2·t > n` makes any two quorums share an observer, so conflicting threshold signatures for one agreement always implicate at least one key. Stage A's 3-of-5 satisfies it. `set_epoch` lets an administrator register a new set containing previously used keys and still obtain a new identifier.

Encoders accept records in any order and sort them by `observer_id` bytes, breaking ties by `public_key` bytes (both unsigned and lexicographic). The result therefore depends neither on the input order nor on whether the sort is stable. The encoder then checks t and n as above and applies the decoder's record rules to the records in sorted order.

### 5.2 Identifier

```text
SET_DOMAIN      = ASCII("LOGOS/XMR-OBSERVER-SET/V1") || 0x00     (26 bytes)
observer_set_id = SHA256(SET_DOMAIN || registry_bytes)
```

The three domains (statement, recipient, observer set) differ in their first bytes and are each followed by `0x00`, so no input hashed under one can collide by construction with an input hashed under another.

### 5.3 Approvals

An approval is `(observer_id, signature[64])`. Checks run in this order, and the first failure rejects the whole submission:

1. More approvals than registered observers: `TooManyApprovals`.
2. For each approval, in the order supplied: an `observer_id` that is not byte-for-byte a registered `observer_id` is `UnknownObserver`; an `observer_id` already seen in this submission is `DuplicateObserver`; a signature that fails BIP-340 verification over `statement_hash` under that observer's key is `BadSignature`.
3. Fewer approvals than t (including none at all): `BelowThreshold`.

Registry keys are unique, so distinct observers always mean distinct keys. The binary form of the publication message belongs to the LEZ programs (phase D).

## 6. Expiry

`not_after_lez_height` is inclusive: publication and consumption are valid in a LEZ block of height h exactly when h ≤ `not_after_lez_height`. Programs compare h with the field directly. If a LEZ API needs an exclusive end, the program computes `not_after_lez_height + 1` with checked addition, and sets no end when `not_after_lez_height` is 2^64−1; it never wraps or panics. Phase D tests h = `not_after_lez_height`, h = `not_after_lez_height` + 1, and `not_after_lez_height` = 2^64−1.

## 7. JSON

In all of the alpha's JSON (vectors, observer API, configuration):

- `u8` and `u16` values are JSON integers written as `0` or `[1-9][0-9]*`, with no sign, fraction, exponent or boolean.
- `u32` and `u64` values are decimal strings matching `0|[1-9][0-9]*` exactly in ASCII, with no sign, whitespace, separator or non-ASCII digit, and at most 4294967295 or 18446744073709551615.
- 32-byte values are exactly 64 characters from `0123456789abcdef`; other byte strings are an even number of those characters.
- `xmr_network` in statement JSON is one of `"mainnet"`, `"stagenet"`, `"testnet"`, `"regtest"`; `protocol_version` is exactly `"xmr-lez-attestation-pilot/0.1"`.

Implementations check each string against these patterns before calling any integer or hex parser. (Python's `int()` accepts `'+1'`, `' 1'`, `'1_000'` and non-ASCII digits; `bytes.fromhex` accepts whitespace and uppercase; Rust's `u64::from_str` accepts `'+1'` and `'01'`.)

JSON input is processed in two stages. Stage 1 parses the whole document and converts every field to its binary type. It fails with `BadJson` on invalid JSON, a duplicate key in any object, a missing or unknown key, or any value that breaks the rules above. Stage 2 applies the binary rules of sections 1 to 5 in their order. A document that fails stage 1 reports `BadJson` even if a stage 2 rule would also fail.

The alpha does not validate its JSON against `schemas/*.schema.json`. Its statement object has the fields of `attestation.schema.json` `$defs/statement`, with these differences: `amount_atomic`, `deposit_height`, `not_after_lez_height`, `output_index` and `confirmations_required` are decimal strings; `xmr_network` also allows `"regtest"`; `deposit_height` is at least 1; every `observer_id` is an ID string of 1 to 64 bytes. The deployment configuration adds `set_epoch` as a decimal string, and a loader recomputes `observer_set_id` from the threshold, the observer list and `set_epoch` and refuses to start if it differs from the configured value.

## 8. Rules for observers and LEZ programs

These rules are enforced in phases C and D. They are fixed here because they decide what the protocol promises.

- **Who registers sets.** Only the alpha's admin key registers observer sets. The attestation program accepts a statement only if its `observer_set_id` is in the program's own allowed-set list for that `app_id`, which the admin key maintains; removing a set from the list pauses it. Sets built from test-vector keys are never registered on a deployment that holds real agreements.
- **One deployment per set.** Each observer set is registered on exactly one LEZ deployment. A deployment that reuses the same observers registers its own set with a different `set_epoch`, so a statement published on one deployment fails the set lookup on another.
- **One statement per agreement and per output.** An observer signs at most one statement hash per `agreement_id`, and at most one per `(xmr_network, txid, output_index)`, across all `app_id` values, and persists both facts before signing. The attestation program keeps a write-once marker per `(txid, output_index)` and rejects a second publication for the same output with `OutputAlreadyAttested`. Equivocation evidence includes two statements signed by one key that share an `agreement_id` or an output and have different hashes.
- **What the consumer checks.** The consumer receives the statement bytes, decodes them, recomputes `statement_hash` and requires it to equal `VerifiedPayment.statement_hash`. Against its own `ConsumerAgreement` it then requires equal `app_id`, `agreement_id`, `recipient_commitment`, `amount_atomic`, `xmr_network`, `xmr_chain_id` and `confirmations_required`; an allowed `observer_set_id`; and current LEZ height ≤ `not_after_lez_height`. These checks add to `docs/02` section 9.
- **Agreement before funding.** `ConsumerAgreement` records are created by the alpha's admin key before the recipient address is given to the funder, as `docs/02` section 4.1 requires. The consumer refuses to consume if the record's creation height is not lower than `VerifiedPayment.published_at_lez_height`.

## 9. Test vectors

`alpha/vectors/v1-alpha.json` is generated by the independent Python reference implementation and consumed by the Rust test suite. `alpha/vectors/v1-alpha.rust.json` is generated by the Rust crate from the same inputs plus seeded random and mutated cases, and consumed by the Python reference. Both directions must agree on every entry. The format is `spec/VECTORS-FORMAT.md`.

Error names, which implementations report exactly:

- Decoding: `Truncated`, `TrailingBytes`.
- Statement: `BadVersion`, `BadAppIdLength`, `BadAppIdChars`, `UnknownNetwork`, `ZeroAmount`, `ZeroDepositHeight`, `BadConfirmations`, `NonZeroUnlockTime`.
- Policy: `PolicyNetwork`, `PolicyChainId`.
- Address: `BadBase58`, `BadAddressLength`, `BadChecksum`, `WrongAddressPrefix`.
- Registry: `BadRegistryVersion`, `BadThreshold`, `BadObserverCount`, `BadObserverIdLength`, `BadObserverIdChars`, `ObserverIdsNotStrictlyIncreasing`, `InvalidPublicKey`, `DuplicatePublicKey`.
- Approvals: `TooManyApprovals`, `UnknownObserver`, `DuplicateObserver`, `BadSignature`, `BelowThreshold`.
- JSON: `BadJson`.
- LEZ (phase D): `OutputAlreadyAttested`.

## 10. Decisions recorded for the alpha

- t = 3 of n = 5 observers; K = 10.
- Consumer action: a valueless "workflow completed" record.
- Observer sets are immutable and content-addressed, registered and allow-listed by the admin key (section 8).
- The per-agreement recipient wallet is created by the coordinator; its spend key never leaves the coordinator.
- Statement fields are public on LEZ, accepted for stagenet as `docs/02` section 8.3 proposes.

## Changelog

Revision 2 (8 December 2026), after an adversarial review of revision 1 and a review of both implementations:

- ID strings defined by byte ranges; regex end-of-line allowances ruled out (section 0).
- Encoder check order and byte-length rules (1.3); no total-length guards in decoders (1.2, 5.1).
- Protocol signatures over exactly 32-byte messages; signer self-verification in every build (2).
- Policy check order fixed; the development policy also checks the chain id; testnet genesis added; observer daemon-to-network rule (3).
- Base58 length rules pinned to Monero's decoder; address keys opaque; integrated versus subaddress outcomes stated (4.1).
- Registry: `2·t > n`; records read as three fields; encoder ties broken by public key (5.1); approval order and names (5.3).
- Expiry compared directly, with checked addition for exclusive ends (6).
- JSON number and hex rules made exact; `BadJson`; schema differences stated (7).
- Program and observer rules added: set registration and allow-listing, one deployment per set, one statement per agreement and per output, the consumer's full check list, agreement before funding (8).
