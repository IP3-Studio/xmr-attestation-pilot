# xmr-lez-relayer

The relayer CLI of the XMR attestation pilot on LEZ (`spec/LEZ-PROGRAMS-v1-alpha.md`, revision 2, sections 7.3 to 7.5). It carries the coordinator's attestation package to the attestation program P (`publish`), triggers the consumer program C (`consume`), and reads both programs' records back (`status`, `registry`). `plan` prints a transaction for anyone to send with their own funded account (LEZ-307).

The relayer is untrusted transport: it can delay or drop, but it cannot change a statement (the hash binds it) or invent approvals. Everything that touches LEZ or the wallet goes through `xmr-lez-client`: the identity check of 8.1, JSON-RPC, the `wallet` subprocess, `tx-log.jsonl`, and the dry run, send, poll, receipt and readback steps.

## Commands

```text
xmr-lez-relayer --deployment DIR publish  --package attestation.json
xmr-lez-relayer --deployment DIR consume  --package attestation.json [--action-reference HEX]
xmr-lez-relayer --deployment DIR status   --app-id ID --agreement-id HEX
xmr-lez-relayer --deployment DIR registry (--app-id ID | --set-id HEX)
xmr-lez-relayer --deployment DIR plan     (publish | consume) --package attestation.json [--action-reference HEX]
common: [--expiry-margin BLOCKS (default 3)] [--wait-blocks N (default 60)]
```

- `DIR` is the deployment folder holding `deployment.json` (for example `alpha/run/lez/stagenet`, written by `xmr-lez-admin init`).
- `attestation.json` is the coordinator's package, `agreements/<id>/attestation.json` (`OBSERVER` 6 step 7).
- Hex values are exactly 64 lowercase hex digits. Numbers are decimal (`0|[1-9][0-9]*`). Options can come before or after the command, and each option can be given only once.
- `--expiry-margin` is the number of blocks that must remain before `not_after_lez_height` (R6, K5). `--wait-blocks` is how many blocks to wait for inclusion before reporting `dropped` (R12).
- `plan consume --action-reference` is an addition to 7.3's `plan` line. It lets someone plan a consume before `AGR` can be read.

Files:

| File | Read or written |
|---|---|
| `DIR/deployment.json` | read: port, zone, program ids, policy, the relayer account and its wallet home |
| `relayer.wallet_home` (else `<DIR>/../secrets/<name>/relayer-wallet`) | the relayer's own payer account; used only through the client's `Wallet` (lock, modes, config pinned to the deployment's port and zone) |
| `DIR/tx-log.jsonl` | appended (0600): every stage of a sent transaction, and the local results of R3 to R8 and K3 to K5 (refusals, `blocked`, `already_*`). A `BadPackage`, and a read that ends `transitional`, `lez_error` or `error`, are not logged. Holds ids, hashes, codes and fees only |
| `DIR/evidence/conflict-<agreement_id>.json` | written (0600, folder 0700) by `publish` when `VP` holds another statement's hash (R7) |

## Output and exit status

Every command prints one JSON object on one line. Heights, blocks, amounts, gas and fees are printed as decimal strings (`ADDENDUM` 7). Small counts and exit codes are printed as numbers. Hashes and ids are 64 hex digits, and account ids are base58. Every object has `command`. Once `deployment.json` has loaded, every object also has `deployment` and `sequencer`. `sequencer` is `ok`, or `unknown` when the sequencer failed the identity check of 8.1 or `checkHealth`; a stopped sequencer is `unknown` too. `publish` and `consume` also print `op`, `stage` (7.5), `shown_as` (the 7.5 text with its parameters), and `code` and `code_name` when there is a refusal.

| Exit | When | Stages |
|---:|---|---|
| 0 | the requested state holds | `published`, `already_published`, `consumed`, `already_consumed`; for `status` and `registry`, the records were read consistently; for `plan`, the call was printed |
| 2 | LEZ or a pre-check refused | `refused_locally` (R2 to R10 and K2 to K5; `BadPackage`, `PayerUnderfunded` and `GasAboveCeiling` have a name but no number), `refused_in_simulation`, `reverted`, `blocked`; for `plan`, the call cannot be built |
| 3 | the outcome is still open | `submitted`, `included`, `dropped`, `transitional` |
| 1 | any other error | `unknown` (the sequencer failed the identity check of 8.1, or did not answer `checkHealth`), `lez_error` (LEZ answered something impossible), `error` (bad arguments, an unreadable `deployment.json`, I/O, RPC unreachable, the wallet could not run) |

Only `published` and `consumed`, together with their `already_*` forms, count as success. Each of these comes from reading the record back with the expected statement hash. A hash, an inclusion or a receipt alone is not success.

## `publish`

The steps run in the design's order, with R9 moved to right after R2:

- **R1**: identity check and `checkHealth`.
- **R2**: the package, read strictly.
- **R9**: if the latest `tx-log.jsonl` entry for `Publish` and this agreement is `submitted` or `included` and has a hash, the relayer follows that hash (R12, R13) and stops there. It never sends a second time blindly, even if the app has been paused since.
  - One exception. If the logged transaction carried another statement for this agreement and `VP` now holds that statement's hash, the relayer records the logged transaction's outcome under `resumed_transaction` and continues to R3, where R7 refuses this package with `AlreadyPublished` and writes the evidence file.
  - Without the exception, a successful receipt whose record holds another hash would read as `lez_error` on every run. K6 does the same for a logged `Consume`, and K3 then refuses the package with `AlreadyConsumed`.
- **R3**: the deployment's policy.
- **R4**: `APP`, checked in P's order: absent gives `SetNotAllowed`, paused gives `Paused`, and a set not in the list gives `SetNotAllowed`. The registry comes from `APP`, never from a local file.
- **R5**: each envelope is checked alone. The valid ones are sorted by `observer_id` bytes and the first t are kept, then `verify_approvals` must return t. Invalid envelopes are listed under `approvals.invalid` and never submitted.
- **R6**: `N + 1 + margin ≤ not_after_lez_height`, computed in `u128`.
- **R7 and R8**: `VP` and `OUT`, read as one consistent read.
  - `VP` holds the same hash: `already_published`. Nothing is sent.
  - `VP` holds another hash: `AlreadyPublished`, and the conflict file is written. The published side is taken from the logged transaction (`getTransaction`), else from `getBlock(VP.published_at_lez_height)` and the blocks next to it. A `Publish` is found by trying every offset for a message whose statement hashes to `VP.statement_hash`.
  - `OUT` present: `OutputAlreadyAttested`, naming the `VP` account the marker points to.
- **R10 to R13**: dry run (a revert gives its code), gas ceiling of 3,000,000, payer balance of at least twice the reserve, send, poll `getTransaction` for at most `--wait-blocks` blocks, receipt, then `VP` read back. After a revert, the relayer simulates once more and reports the probable code with `code_learned_after_the_fact: true`.

Example, from the fake chain in the tests (`cargo test -p xmr-lez-relayer examples -- --ignored --nocapture`). Some fields are shortened:

```json
{"command":"publish","deployment":"relayer-test","sequencer":"ok","op":"Publish","stage":"published",
 "shown_as":"accepted by LEZ (one sequencer on this computer), block 41","block":"41",
 "tx":"7a7a…7a7a","app_id":"xmr-attestation-pilot-alpha","agreement_id":"4242…4242","statement_hash":"f7b5…62cd",
 "approvals":{"threshold":3,"submitted":["observer-1","observer-2","observer-3"],"unused":["observer-4","observer-5"],"invalid":[]},
 "expiry":{"last_block":"40","earliest_block":"41","margin":"3","not_after_lez_height":"100000000"},
 "dry_run":{"declared_gas":"1500000","metered_cycles":"1200000","wire_bytes":"1500","fee_at_head":"9612000","reserve_at_head":"12012000","height":"40"},
 "fee":{"gas_exec":"1200000","gas_stor":"1500","fee_base":"9612000","tip":"0","refund":"100"},
 "record":{"protocol_version":"xmr-lez-attestation-pilot/0.1","app_id":"xmr-attestation-pilot-alpha","agreement_id":"4242…4242",
           "statement_hash":"f7b5…62cd","observer_set_id":"1703…0870","threshold":3,"approval_count":3,
           "published_at_lez_height":"41","not_after_lez_height":"100000000"}}
```

Exit 0. Running it again gives `"stage":"already_published"`, `"shown_as":"already accepted by LEZ (one sequencer on this computer)"`, exit 0, with nothing sent.

On a live standalone sequencer (11 December, ports 18854-18855, no programs deployed), with the real stagenet package:

```json
{"agreement_id":"8df31436b1020ab6d83ea76c733488bd6ba9927b8b79573e57bbe6c5cef55bc0","app_id":"xmr-attestation-pilot-alpha",
 "code":53,"code_name":"SetNotAllowed","command":"publish","deployment":"relayer-smoke",
 "detail":"APP is absent for this app_id: it has no allowed set","op":"Publish","sequencer":"ok",
 "shown_as":"refused before sending: SetNotAllowed","stage":"refused_locally",
 "statement_hash":"30bb293ef4e6658998a9af67b963cad938624050cc31228b778637e2584bb7de"}
```

Exit 2. A bad package gives `{"stage":"refused_locally","code_name":"BadPackage","detail":"BadJson: package: missing key \"notice\"",…}`, exit 2, and is not logged. Another statement already published gives `"code":50,"code_name":"AlreadyPublished","evidence":"<DIR>/evidence/conflict-<agreement_id>.json","published_found":true,"observers_on_both_hashes":3`, exit 2.

Resuming a logged hash that never landed, live with `--wait-blocks 2`, gives `{"stage":"dropped","resumed":true,"tx":"abab…abab","shown_as":"not picked up; will retry","detail":"not in a block after 2 blocks",…}`, exit 3.

## `consume`

The steps:

- **K1**: as R1.
- **K2**: as R2.
- **K6**: right after K2, the same resume rule for `Consume`. A paused or blocked agreement does not hide the outcome of what was sent.
- **Policy**: C2's policy check, which comes before C's replay check, as in C.
- **K3**: `USED` and `ACT`, read as one consistent read.
  - `USED` holds the admin's block: `blocked` (`AgreementBlocked`, 82). Nothing is sent.
  - Both hold the hash: `already_consumed`.
  - Both hold another hash: `AlreadyConsumed`.
  - Only one of the two is present: `transitional` while blocks land, and `lez_error` if it persists at a stable height.
- **K4**: `CFG`, `AGR` and `VP` as one consistent read, then C8 to C19 locally in C's order. ABI v2 (phase G design 2.3): right after C8, a `CFG.attest_program` other than the deployment's P is refused with `AttestProgramMismatch` (83), as C's stage 1 does. `AgreementMismatch` names the first differing field (`field`) and all of them (`fields`). The action reference is `AGR.action_reference`, and an `--action-reference` that differs is refused with `ActionMismatch`.
- **K5**: expiry, as R6.
- **Submit**: dry run, ceiling of 1,000,000, balance check, send, poll and receipt. `consumed` only when `USED` (tag `0x24`) and `ACT` both read back with the statement hash.

Example, from the fake chain:

```json
{"command":"consume","deployment":"relayer-test","sequencer":"ok","op":"Consume","stage":"consumed",
 "shown_as":"accepted by LEZ (one sequencer on this computer), block 44","block":"44","tx":"6b6b…6b6b",
 "action_reference":"0d4c3f22…566e60","expiry":{…},"dry_run":{…},"fee":{…},
 "records":{"used":{"statement_hash":"f7b5…62cd","action_reference":"0d4c…6e60","consumed_at_lez_height":"44"},
            "act":{"app_id":"xmr-attestation-pilot-alpha","agreement_id":"4242…4242","action_reference":"0d4c…6e60",
                   "beneficiary":"DuWTLWwwwxjGeHmwK4JVaCQhdLBSe98ciwJL8bZRhdc2","statement_hash":"f7b5…62cd","completed_at_lez_height":"44"}}}
```

Exit 0. On the live chain with nothing configured: `{"stage":"refused_locally","code":71,"code_name":"NotConfigured",…}`, exit 2. When blocked (fake chain): `{"stage":"blocked","code":82,"code_name":"AgreementBlocked","shown_as":"blocked by the operator after review; will not be consumed",…}`, exit 2.

## `status`

`status` reads `VP`, `OUT`, `AGR`, `USED`, `ACT`, `APP` and `CFG` for one agreement as one consistent read. It prints:

- the current height;
- the latest `tx-log.jsonl` entry per op for the agreement;
- one stage of 7.5 for `publish` and one for `consume`, with `blocked` included. A record read back sets the stage, along with its `block` and `depth`. Depth is the number of blocks deep the record's block is, where 1 is the latest block (Assumption A6). Without a record, the latest logged stage is shown, else `not_submitted`. A logged success whose record does not read back is `lez_error`.

`OUT`'s key is taken from the publication transaction, as in R7, because the command line names no output.

Exit status:

- 0 when the records were read consistently. The stages carry the outcome.
- 3 when blocks kept landing.
- 1 when the sequencer is unknown or a record is impossible.

Live, before anything was published:

```json
{"accounts":{"act":"3X5aEPNZRjiyXAB26sGM5W6X3GrafgbXmcQGUnSLpTJA","agr":"615DdKE8Ns1iMYfFCanb5q9zicpG6k38jvSKL2ConEph",
             "used":"6fY8sYJ1f8fN83D7JEupE9izBnfXTj1sRi1b4TXDQDkY","vp":"FPB8YvzzEqrvfKceBjMYALDrHGs5VsmFQKCXahAosDgC"},
 "agreement_id":"8df31436b1020ab6d83ea76c733488bd6ba9927b8b79573e57bbe6c5cef55bc0","app_id":"xmr-attestation-pilot-alpha",
 "command":"status","consume":{"shown_as":"not consumed yet","stage":"not_submitted"},"deployment":"relayer-smoke","height":"12",
 "out_key":{"read":false,"why":"VP is absent, so no statement names the output"},
 "publish":{"shown_as":"not published yet","stage":"not_submitted"},
 "records":{"act":null,"agr":null,"app":null,"cfg":null,"out":null,"used":null,"vp":null},"sequencer":"ok","tx_log":[]}
```

After publishing and consuming on the fake chain: `"publish":{"stage":"published","block":"41","depth":"4",…}`, `"consume":{"stage":"consumed","block":"44","depth":"1","tx":"6b6b…",…}`, and every record decoded under `records`.

## `registry`

`registry --set-id HEX` decodes `SET` and requires its registry to hash to the id. `registry --app-id ID` decodes `APP`, with each allowed set's registry and `id_matches`. An absent record prints `"record": null` and exits 0. A record that does not decode is `lez_error`, exit 1.

```json
{"account":"64F1FKXG4qoo8hUVsoU7q7vo8MSGNztrxr2aCpT3a7Ak","command":"registry","deployment":"relayer-smoke","record":null,
 "sequencer":"ok","set_id":"9b609612f691fac1e2976f0dcce5679bf6f2ceed138d178ee881d0a32836fa25"}
```

With a `SET` present, `record` is `{"observer_set_id":"1703…0870","threshold":3,"set_epoch":"7","observers":[{"observer_id":"observer-1","public_key":"1b84…078f"},…]}`.

## `plan`

`plan` runs R1 and R2 and reads LEZ, because the selection of R5 needs the registry stored in `APP`, and a consume needs `AGR.action_reference` unless `--action-reference` is given. It prints:

- the message hex and its length;
- the program;
- the root and each declared actor, with its seed, owner, account id and wallet argument;
- the exact `wallet` argument list without `--payer`.

To send, append `--payer Public/<your funded account>` and run `wallet` with those arguments in your own wallet home.

The remaining pre-checks (policy, expiry, `VP`, `OUT`; K3 to K5) are listed under `prechecks` with `prechecks_pass`, and they do not stop the command. `plan` never runs the wallet and never writes `tx-log.jsonl`. Exit status:

- 0 when the call was printed;
- 2 when the call cannot be built (`BadPackage`, `SetNotAllowed` or `Paused` without a usable registry, `BelowThreshold`, `NoAgreement` without an action reference);
- 1 on an unknown sequencer.

```json
{"command":"plan","op":"Publish","program":"Bswb3UyeD1pUTaGiE6WvqwFpJZsQSEY1xhJePCDTHdvp","message_hex":"0108010000…","message_len":507,
 "to":{"kind":"pda","seed":"0x9626…c7c1","owner":"Bswb…Hdvp","account":"F1XDReCpSpGZLijJyFQjWhHZSKDea1J3QcRUNPPzWYZD","arg":"pda:0x9626…c7c1"},
 "actors":[{"kind":"pda","arg":"pda:0x9611…7750",…},{"kind":"pda","arg":"pda:0xdc7d…e68e",…},
           {"kind":"account","account":"4BdcjoXkq786TMWcBGGHqcxeLYMZmn17rL4eM9ZyRWNT","arg":"4Bdc…RWNT@7tim…oki2","signs":false}],
 "wallet_args":["program","call","--program","Bswb…Hdvp","--message-hex","0108…","--to","pda:0x9626…c7c1",
                "--actor","pda:0x9611…7750","--actor","pda:0xdc7d…e68e","--actor","4Bdc…RWNT@7tim…oki2"],
 "payer":"append --payer Public/<a funded account of yours>","gas_ceiling":"3000000",
 "approvals":{"threshold":3,"submitted":["observer-1","observer-2","observer-3"],"unused":["observer-4","observer-5"],"invalid":[]},
 "prechecks":[{"check":"policy","ok":true,…},{"check":"app","ok":true,…},{"check":"expiry","ok":true,…},{"check":"vp","ok":true,…},{"check":"out","ok":true,…}],
 "prechecks_pass":true,…}
```

The alpha's three-approval `Publish` is 507 bytes. Its `Consume` is 333 bytes under ABI v2 (phase G design 2.2): the v1 301 bytes plus `attest_program`, the deployment's P, as the last field. The P the message names is the P whose `VP` the call declares; the relayer sends only the v2 layout.

## Tests

```text
export CARGO_HOME=<alpha>/.cargo-home CARGO_TARGET_DIR=$TMPDIR/xmr-d-target-relayer
cargo test --offline --locked -p xmr-lez-relayer
```

The tests use no chain. A fake sequencer stands behind the client's `Transport`, and the client's `ScriptedWallet` stands in for the wallet. The tests cover:

- **Package reader**: the real stagenet package (`spec/evidence/phase-c-stagenet-attestation-2026-12-10.json`, read-only) and more than 70 `BadPackage` mutations.
- **Approval selection**: five approvals reduced to three in `observer_id` order; an invalid fourth envelope skipped and listed; unknown, duplicate and below-threshold envelopes.
- **Expiry (R6)**: the edges, `not_after = 2^64−1` included, both directly and through the command.
- **Evidence search (R7)**: extraction from random bytes with an embedded `Publish` and decoys, through the logged hash, the named block and the next block; the conflict file.
- **Resuming (R9 and K6)**:
  - from each of the 18 stages a `tx-log.jsonl` entry can hold. Only `submitted` and `included` with a hash are followed, and nothing is ever re-sent;
  - a logged transaction that carried another statement for the agreement.
- **K4**: C8 to C19 run locally, each refusal in C's order, with v2's `AttestProgramMismatch` after C8.
- **v2 `Consume`**: the message ends in P's id and the declared `VP` is P's; the dry run carries the same message.
- **`plan`**: its output and its refusals.
- **Exit statuses**: every one of 0, 1, 2 and 3 across the commands.
- **Recorded replies from a live chain** (`tests/fixtures/live-2026-12-11/`, `src/live_fixtures.rs`):
  - the relayer's own `Publish` and `Consume` transactions, the block holding the `Publish`, both receipts, and the receipt of a reverted `Consume`;
  - R7 finds the `Publish` in the real transaction and in the real block (design 9.1);
  - K6 recognizes the real `Consume`.

Two tests are ignored by default:

- `examples` prints the fake-chain outputs above.
- `write_live_inputs` writes the live check's inputs (below).

## Live check, 11 December 2026

The check ran on a throwaway deployment on ports 18854 and 18855, with the in-process LEZ build. Its inputs come from `XMR_RELAYER_LIVE_OUT=DIR cargo test -p xmr-lez-relayer write_live_inputs -- --ignored`, and all use test keys `[i; 32]`:

- `observers.json`: the fixed 3-of-5 set;
- `attestation.json`: signed by observers 5 to 1, in that order;
- `attestation-other.json`: another statement for the same agreement;
- `attestation-b.json`: a second agreement;
- `attestation-c.json` and `attestation-d.json`: two more agreements;
- `coord/agreements/<id>/agreement.json`: coordinator records, never bootstrapped, for the agreements `4242…`, `4444…` and `4545…`.

The deployment was set up with `xmr-lez-admin`:

```text
init --kind throwaway --port 18854 --root $TMPDIR/…
build-programs --build-root …
deploy --immutable
register-set --observers observers.json
allow-set
consumer-config --min-threshold 3 --max-amount 100000000000
consumer-unpause
create-agreement --coordinator-data DIR/coord
```

Then the relayer ran:

| Command | Result | Exit |
|---|---|---:|
| `plan publish` | 507-byte message; observers 1, 2 and 3 selected; pre-checks pass | 0 |
| `publish` | `published`, block 61. Dry run: declared gas 1,351,869, metered cycles 1,081,495, 1,305 wire bytes. Fee 8,662,400, refund 2,162,992 | 0 |
| `publish` again | `already_published`, nothing sent | 0 |
| `status` | `published` with depth; `OUT`'s key taken from the real transaction (`getTransaction`) | 0 |
| `consume` | `consumed`, block 67. Declared gas 239,454, cycles 191,563, 1,196 wire bytes, fee 1,542,072. `ACT.beneficiary` = `AGR.beneficiary` | 0 |
| `consume` again | `already_consumed` | 0 |
| `publish` with `attestation-other.json` | `AlreadyPublished` (50); the evidence file's published side comes from `getTransaction`; 3 observers on both hashes | 2 |
| the same, with a copy of the deployment whose `tx-log.jsonl` lacks the hash | the published side comes from `getBlock(61)` | 2 |
| `publish` and `consume` with a `submitted` entry naming each real hash | `published` and `consumed` with `resumed: true`, nothing sent | 0 |
| `plan publish` with `attestation-b.json`, sent by `wallet` with the admin as payer | then `status`: `published`, block 84 | 0 |
| `consume` with `attestation-b.json` | `NoAgreement` (72) | 2 |
| `attestation-c.json`: `create-agreement`, `publish`, then `xmr-lez-admin block-agreement`, then `consume` | `blocked`, `AgreementBlocked` (82), nothing sent; `status` shows `blocked` | 2 |
| `attestation-d.json`, published; `consumer-pause`; the `plan consume` arguments sent by `wallet --allow-revert` with the admin as payer; that hash logged as a `submitted` `Consume`; then `consume` (9.2 CON-012) | `reverted` in block 104, fee paid, probable code `Paused` (54) with `code_learned_after_the_fact: true`, `resumed: true`, nothing sent | 2 |
| `consumer-unpause`, then `consume` again | `consumed`, block 106 | 0 |
| `registry --app-id`, `registry --set-id` | the `APP` record, its set with `id_matches: true`, and the `SET` record | 0 |
| `status` with the sequencer stopped; `registry` with a `deployment.json` naming another zone | `sequencer: unknown`, every stage `unknown` | 1 |

A logged hash that never landed, followed with `--wait-blocks 2`, gives `dropped`, exit 3.
