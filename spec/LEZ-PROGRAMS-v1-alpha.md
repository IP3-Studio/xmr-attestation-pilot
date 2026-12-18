# LEZ programs, relayer and admin tool, v1-alpha, and ABI v2 for 0.2.0

**Revision 4 (12 December 2026, phase G, task D01): programs ABI v2, shipped prebuilt in the installable app 0.2.0.** It carries every change of section 5.2 of the phase G design (`build-reports/phase-g-installable-2026-12-12/design.md` draft 2, below `DESIGN`, as amended by the review findings its draft 2 accepted) and spike S0's result. **v2** marks the programs, tools and rules of 0.2.0; where a v2 statement and the revision 3 text differ, v2 governs for every deployment the v2 tools make. **v1** is the revision 3 text, kept because it describes the alpha's stagenet deployment (`alpha/run/lez/stagenet`, immutable, admin `FBWrnXSD…`, P `GowZnu8Z…`): that deployment is operated only with the frozen v1 binaries built from the tag `v1-alpha` (commit `4e6c29a`), and the v2 tools refuse it. The changelog's "Revision 4" lists each change.

**Revision 4, brought in line with the final build (13 December 2026, task D02).** Each fact below that the phase G build settled was checked against its build report and the code: the wire tags and exit 83, A1 and B1, the four image ids (2.5), the LEZ build's WAL bound and the removal of rapidsnark (8.1). The changelog's "Revision 4, D02" lists each change.

**Revision 4, round 3 (13 December 2026, task D03).** Brought in line with the round-3 fixes and tests, each checked against its build report or the code: the texts "this computer" (7.5, 8.4, 10.1), `show`'s `CFG` with `attest_program` and the usage text (7.6), the cap on RocksDB's info log (8.1), the equivocation commands on an install's own chain (8.3), and 9.2's v2 preamble with the cases DEP-6, B1-1 and B1-2. The changelog's "Revision 4, D03" lists each change.

**Revision 4, round 4 (14 December 2026, task D04).** Brought in line with round 4, each statement checked against the code: the relayer's and `xmr-lez-client`'s own `shown_as` say "this computer" too (7.5), and CI runs the host tests of 9.1 on Linux. The changelog's "Revision 4, D04" lists each change.

**Revision 5 (17 December 2026, the app's version 0.2.1, task DOC).** The programs, their ABI (v2) and their image ids do not change. It carries the LEZ-side changes of the 0.2.1 design (`build-reports/v0.2.1/design.md` draft 2, below `DESIGN-0.2.1`; decisions written `0.2.1-D…`):
- the package's `sequencer_service` and `wallet` are built without RISC Zero's recursion programs, so a proving call returns an error (8.1);
- each chain's copied binaries are checked against the sha256s it recorded at `init`; revision 4's "compiled-in list of accepted builds" was never built and is corrected (8.1; RS L2's status there);
- `-oso_prefix` makes the darwin LEZ binaries reproducible (8.1);
- the admin tool's usage text names every throwaway root (7.6);
- the identity check says which way it failed (8.4).

The changelog's "Revision 5" lists each change.

**S0 (12 December 2026, throwaway chain, PASS):** the wallet accepts `--actor <H>@<H>:sign` with `--payer <admin>`; header-signed admin instructions applied on P and C (9 of 9); the old admin, an admin compiled into the guests and the relayer exit `NotAdmin` (14 of 14); DEP-1 passes with guests built before the chain in another root; two instances of the same image on one chain cannot administer each other; and a transfer to a header account before `CreateHeader` does not block the deploy (`CreateHeader` checks only the loader's own actor state, `lee/program_loader/src/lib.rs:254-264`).

Revision 3 status: revision 3, 11 December 2026, design for phase D, corrected from what the phase D build (10 and 11 December), its tests and reviews (11 December) and the final run of 9.2 on a throwaway standalone chain (54 of 54 cases passed, `evidence/phase-d-standalone-2026-12-11.json`) found; changes in the changelog. Revision 2 applied a security review and a feasibility review of revision 1. Nothing has run on the stagenet deployment yet. It builds on `ADDENDUM-v1-alpha.md` (revision 2), `OBSERVER-v1-alpha.md` (revision 3), `APP-v1-alpha.md` (draft 1), `docs/02` sections 8 to 13, `docs/05` items LEZ-301 to LEZ-308, `docs/06`, `schemas/verified-payment.schema.json`, the phase B gate (`../gate/README.md`, whose "Rules for the phase D programs" are binding here) and the two phase D grounding reports: `grounding/lez-v0.4.1-programs.md` (below: the grounding note) and `../lez/standalone/README.md` (below: the standalone README). Where this document and `docs/02` differ, this document governs the alpha's LEZ side. It adds to the addendum and changes none of its bytes.

**How to read the citations.** A bare `path:line` is LEZ v0.4.1, commit `347821138182b9daf09b5a8472ef003d959f51b2`, relative to `alpha/gate/lez-bench/lez-src/`, read at that commit. **Assumption** marks a statement neither the source nor a measurement establishes; each is listed again in 10.4 with the test that settles it. **Derived** marks a conclusion that follows from the cited lines but is not written in them. Every cycle figure for the new programs in 6.2 is measured in 9.2's final run (`evidence/phase-d-standalone-2026-12-11.json`, `measured_6_2`). A path that starts with `alpha/` or `crates/` is alpha's own code (`crates/` is `alpha/crates/`).

## 1. Components and where their code lives

| Component | What it is | Code | Built with | Runs |
|---|---|---|---|---|
| Attestation program **P** | LEZ guest: observer-set registry, per-app allowed-set list and pause, `VerifiedPayment`, output markers | `alpha/lez/programs/guest/src/bin/xmr_attest.rs`, a thin wrapper over the logic crate | rzup rust 1.94.1, target `riscv32im-risc0-zkvm-elf`, risc0-build's flags reproduced as in `alpha/lez/standalone/build_guest.sh` | in the standalone sequencer |
| Consumer program **C** | LEZ guest: consumer configuration and pause, `ConsumerAgreement`, `UsedConsumption` and the valueless "workflow completed" record, written together, and the admin's per-agreement block | `alpha/lez/programs/guest/src/bin/xmr_consumer.rs` | same | same |
| Program logic | crate `xmr-lez-logic`: every handler of P and C as a plain function from lee_core's `ReceiveInput` to a `Response` or an exit code, plus the deployment parameters | `alpha/lez/programs/logic/` | host rust 1.94.1 for `cargo test`; the guest toolchain for the guests | host tests and both guests |
| Program workspace | its own `Cargo.toml` and `Cargo.lock`; path dependencies on `lez-src/lee/state_machine/core` and `lez-src/lez/programs/clock/core`; the vendored RISC Zero forks | `alpha/lez/programs/` | – | – |
| Program build | builds both guests, wraps them as `ProgramBinary` with `alpha/lez/standalone/make_program_bin.py`, prints image ids | `alpha/lez/programs/build.sh` | – | host, inside the sandbox |
| **v2:** prebuilt guests | `development` and `stage-a` builds of P and C, built once per policy by the developer with `build.sh`'s v2 mode (macOS, twice, from two roots and a second `HOME`/`CARGO_HOME`, byte-identical) and committed with `MANIFEST.json` (2.5) | `lez/programs/prebuilt/v2/{development,stage-a}/{xmr_attest,xmr_consumer}.bin` | rzup rust 1.94.1, cpp 2024.1.5 | shipped in the package's `programs/`; installed per deployment by `install-programs` (7.6) |
| **v2:** image-id tool | the RISC Zero image id of a `.bin`, in a one-crate workspace with its own `Cargo.lock`, so it builds without `gate/` | `lez/programs/image-id/` | host rust | CI and developers |
| **v2:** standalone module | the Rust port of `lez_standalone.py` (`setup`, `start`, `health`, `status`, `stop`, `wallet-config`) with LEZ's `local.json` template embedded; used by the admin tool and `xmr-pilot`; no Python at run time | `crates/xmr-lez-standalone` | std | host |
| Wire crate | crate `xmr-lez-wire`, `no_std` + `alloc`, no LEZ dependency: seeds, PDA derivation, message and record encodings, the exit-code table, the clock's ids | `alpha/crates/xmr-lez-wire/` (alpha workspace) | rust 1.94.1 | programs, tools, app |
| Client library | crate `xmr-lez-client`: JSON-RPC client, `wallet` subprocess driver, deployment manifest, secrets checks, readback decoding, the stage rules of 7.5 | `alpha/crates/xmr-lez-client/` | std | host |
| Relayer CLI | `xmr-lez-relayer`: `publish`, `consume`, `status`, `registry`, `plan`; pays with its own account | `alpha/crates/xmr-lez-relayer/` | std | host |
| Admin tool | `xmr-lez-admin`: deployment setup, funding, program deploys and their readback, set registration, allow lists, pauses, consumer configuration, agreements and agreement blocks; holds the one admin key | `alpha/crates/xmr-lez-admin/` | std | host |
| Standalone sequencer harness | the existing `lez_standalone.py` and `build.sh` (in-process build, `PROVE=1`); phase D adds the port check of 8.1 to its `start` and a genesis-key option to its `setup` (8.2) | `alpha/lez/standalone/` | – | host, sandbox off |
| Integration runner | starts a fresh sequencer, deploys, runs section 9.2, stops everything | `alpha/lez/tests/phase_d_standalone.py` | python3 stdlib, `alpha/reference/python` for test statements and signatures | host, sandbox off |
| Readback for the Basecamp app | `xmr-pilot` links `xmr-lez-client` (same code as the CLIs) and reports the stages of 7.5 | `alpha/wip` (phase E) | – | host |

**v2 (`DESIGN` 2.6, D8, RS M5).** The v2 programs ship prebuilt (2.5, 4.8), and the tools carry only v2: `DESIGN` 5.2's "the tools carry both v1 and v2" was amended by RS M5, so the relayer, the admin tool, the client and the wire crate in the repository know only v2. v1 lives on as the tag `v1-alpha` and the frozen binaries in `alpha/target/release` (with their `SHA256SUMS`), and `build.sh`'s v1 mode is run only from that tag, to reproduce the stagenet images on demand. `build.sh` in the repository has only the v2 mode.

Layout decisions:

- **Two workspaces.** The guests need lee_core and the patched crypto crates (gate rule 1). Patching `k256` in the alpha workspace would also change the observers' build, so the guests and the logic crate live in their own workspace, exactly as `gate/lez-model-2tx/bench/guest/Cargo.toml` did. The grounding note's compile check (`cargo check`, host target, Rust 1.94.1) passed for two scratch programs against lee_core and clock_core (grounding note 13.6), so the logic crate's host tests should need no new toolchain; the first `cargo test` confirms it, since no test build was tried.
- **The wire crate is in the alpha workspace**, like the protocol crate it extends: it is `no_std`, has no LEZ dependency, and is what the relayer, the admin tool and the app use to produce the bytes the programs check. A test in the program workspace checks its PDA function and clock ids against lee_core (9.1).
- **The host tools drive LEZ's own `wallet` binary** as a subprocess to build, sign, simulate and send transactions, and read state over JSON-RPC themselves. They do not link LEZ's host crates: the wallet crate needs Rust ≥ 1.95 (standalone README section 1), and a raw `sendTransaction` needs a Borsh `PublicTransaction` encoder plus per-nonce key rotation (`lee/state_machine/src/signature/signing_keys.rs:68-105`, `:147-188`), which the wallet already does and which was run end to end on this Mac. The cost is parsing the wallet's output (7.2).
- **One protocol crate change:** a public `statement::check_app_id(bytes) -> Result<(), Error>` that runs the existing private length and character checks in the existing order (`BadAppIdLength`, then `BadAppIdChars`). Admin instructions carry a bare `app_id` and must apply the same rule. Nothing else in the protocol crate changes.
- **One coordinator change** (`crates/xmr-coordinator`, phase C code): with `lez_agreement_required: true` in its configuration, `create` no longer prints the recipient address, a new `address --agreement ID` prints it, and both `address` and `bootstrap` refuse until `agreements/<id>/lez-agreement.json` exists, which only `xmr-lez-admin create-agreement` writes, after `AGR` reads back (7.6). Phase C's configurations leave the option off and behave as today.
- **Sequencer and wallet binaries** are the in-process build (`PROVE=1 ./build.sh host`): it listens only on the RPC port P and the ops port P+1, while the default build opens an ephemeral r0vm port for every execution (standalone README, "Start and ports"). It cannot prove; nothing in phase D proves (section 10).

## 2. Accounts, records and PDAs

### 2.1 Derivation

Every record is the owning program's own actor state on a program-derived account (PDA). A program writes only its own actor state (`lee/state_machine/core/src/execution_state.rs:1458-1463`), so P's records can be changed only by P's code and C's only by C's.

```text
seed(domain, key) = SHA256(ASCII(domain) || 0x00 || key)                       (32 bytes)
account(program, seed) = SHA256("/LEE/v0.2/AccountId/PDA/" || 0x00 * 8 || program[32] || seed[32])
```

The second line is `AccountId::for_public_pda` (`lee/state_machine/core/src/program/mod.rs:199-213`); a seed is exactly 32 bytes (`PdaSeed`, `:116`). In keys, `app_id` is encoded as in the statement (field 3, `ADDENDUM` 1.1): `u16` length, little-endian, then its bytes. `agreement_id`, `observer_set_id` and `txid` are 32 raw bytes, `xmr_network` is the protocol's one-byte code (`ADDENDUM` 3) and `output_index` is `u32` little-endian.

| Record | Program | Domain | Key |
|---|---|---|---|
| Observer set, `SET` | P | `LOGOS/XMR-LEZ/OBSERVER-SET/V1` | `observer_set_id` |
| App allow list, `APP` | P | `LOGOS/XMR-LEZ/APP/V1` | `u16 L ‖ app_id` |
| VerifiedPayment, `VP` | P | `LOGOS/XMR-LEZ/VERIFIED-PAYMENT/V1` | `u16 L ‖ app_id ‖ agreement_id` |
| Output marker, `OUT` | P | `LOGOS/XMR-LEZ/OUTPUT/V1` | `xmr_network ‖ txid ‖ u32 output_index` |
| Consumer config, `CFG` | C | `LOGOS/XMR-LEZ/CONSUMER-CONFIG/V1` | `u16 L ‖ app_id` |
| ConsumerAgreement, `AGR` | C | `LOGOS/XMR-LEZ/CONSUMER-AGREEMENT/V1` | `u16 L ‖ app_id ‖ agreement_id` |
| UsedConsumption, `USED` | C | `LOGOS/XMR-LEZ/USED-CONSUMPTION/V1` | `u16 L ‖ app_id ‖ agreement_id` |
| Workflow completed, `ACT` | C | `LOGOS/XMR-LEZ/WORKFLOW-COMPLETED/V1` | `u16 L ‖ app_id ‖ agreement_id` |

Every domain is ASCII without `0x00` and is followed by one `0x00`, so no domain is a prefix of another and no input under one domain equals an input under another. All of this document's domains (the eight above and the action-reference domain of 2.3) begin `LOGOS/XMR-LEZ/`, so they differ at byte 10 from the protocol's three, `LOGOS/XMR-PAYMENT-ATTESTATION/V1`, `LOGOS/XMR-RECIPIENT/V1` and `LOGOS/XMR-OBSERVER-SET/V1` (`ADDENDUM` 1.4, 4.2, 5.2). P's and C's accounts differ even for equal seeds, because the program address is hashed in. `VP` is keyed by `(app_id, agreement_id)` as `docs/02` 8.2 requires. `OUT` is keyed by `(xmr_network, txid, output_index)` across all `app_id` values, the same binding the observers' guard uses (`OBSERVER` 4.4 step 15; `ADDENDUM` 8). Its key has no `app_id` (`crates/xmr-lez-wire/src/pda.rs:101-103`), so a set allowed for any app can take any app's output marker first and block that output's publication for every other app: every set allowed on a deployment must be trusted by all its apps (10.2).

### 2.2 Records

All records are Borsh (2.3). Each starts with a tag byte, so no record is ever empty: an empty actor state is the same as no state (`lee/state_machine/core/src/account.rs:143-149`), and a record set to empty could be written again.

| Record | Tag | Written by | Rule | Size: alpha / largest |
|---|---|---|---|---|
| `SET` | `0x01` | `RegisterSet`, admin | write-once | 232 / 890 bytes |
| `APP` | `0x02` | `AddSet` (from `AllowSet`), `DisallowSet`, `SetAppPaused`; admin only | created by the first `AllowSet` for the app; afterwards updated, never emptied | 300 / 3,822 |
| `VP` pending | `0x10` | `Publish` | exists only inside a publication transaction (5.1) | 145 / 246 |
| `VP` | `0x11` | `Publish`, its last delivery | write-once | 147 / 248 |
| `OUT` | `0x12` | `MarkOutput` (from `Publish`) | write-once | 65 / 65 |
| `CFG` | `0x20` (v1); **`0x27` (v2)** | `SetConfig` (created paused, values only afterwards; v2: the first one also fixes `attest_program`), `SetPaused` (the flag only); admin only | updated, never emptied; v2: `attest_program` write-once | 78 / 275 (v1); **110 / 307 (v2)** |
| `AGR` pending | `0x21` | `CreateAgreement` | exists only inside its transaction | 253 / 354 |
| `AGR` | `0x22` | `CreateAgreement`, after the clock reply | write-once | 253 / 354 |
| `USED` pending | `0x23` (v1); **`0x28` (v2)** | `Consume` | exists only inside a consume transaction | 375 / 476 (v1); **407 / 508 (v2)** |
| `USED` | `0x24` | `Consume`, after the last reply | write-once | 73 / 73 |
| `USED` blocked | `0x26` | `BlockAgreement`, admin only | write-once; the agreement can never be consumed | 1 / 1 |
| `ACT` | `0x25` | `Complete` (from `Consume`) | write-once | 168 / 269 |

"Alpha" sizes use `app_id` = `xmr-attestation-pilot-alpha` (27 bytes, the value in the real stagenet package, `evidence/phase-c-stagenet-attestation-2026-12-10.json`), five observers with 10-byte ids and one allowed set. "Largest" uses a 128-byte `app_id`, four allowed sets and nine 64-byte observer ids (the most the threshold cap of 4.4 allows). Actor state is an unbounded byte vector (`lee/state_machine/core/src/account/actor_state.rs:24`; a test round-trips 100 KiB + 1 bytes, `:48-60`), but every delivery decodes its receiver's whole state, so size costs cycles: LEZ's own benchmark writes 4 KiB of state in 41,255 cycles (`docs/benchmarks/cycle_bench.md:27`). The largest record here is under 4 KiB.

**v2 tags.** v2 adds 32 bytes to `CFG` and `USED`-pending and gives them new tags, so a v1 record never decodes as v2 or the reverse (`BadRecord`); 0x20 and 0x23 are not reused. Every other record, tag and size is unchanged.

The pause flags are fields, not accounts: `APP.paused` stops publication for one app, `CFG.paused` stops consumption for one app. Each check therefore costs no extra delivery (section 6). PLAN's default puts pause and allow-listing in the consumer; `ADDENDUM` 8 also requires P to accept only sets in its own per-app allowed list ("removing a set from the list pauses it"), so both programs keep a list, under the same admin key. `APP.paused` is an addition: it stops every set of one app at once. The blocked `USED` record is the one control finer than an app: it stops consumption of one agreement for good (4.6, 8.3).

### 2.3 Byte layouts

Borsh, little-endian: `u8`, `u16`, `u32`, `u64` as fixed-width integers; `bool` one byte, 0 or 1 (any other value fails to decode); `[u8; N]` raw; `Vec<T>` and `String` a `u32` count then the items (a `String` must be UTF-8); a struct is its fields in order. Field order below is binding.

```text
SET  (0x01) { tag: u8, registry: Vec<u8> }                       registry = ADDENDUM 5.1 bytes
APP  (0x02) { tag: u8, app_id: String, paused: bool,
              sets: Vec<AllowedSet { observer_set_id: [u8;32], registry: Vec<u8> }> }   at most 4 sets
VP-pending (0x10) { tag: u8, stage: u8 (1 = awaiting clock, 2 = awaiting Verified),
              app_id: String, agreement_id: [u8;32], statement_hash: [u8;32],
              observer_set_id: [u8;32], not_after_lez_height: u64, published_at_lez_height: u64 (0 until stage 2) }
VP   (0x11) { tag: u8, protocol_version: u8 (= 1, "xmr-lez-attestation-pilot/0.1"),
              app_id: String, agreement_id: [u8;32], statement_hash: [u8;32], observer_set_id: [u8;32],
              threshold: u8, approval_count: u8, published_at_lez_height: u64, not_after_lez_height: u64 }
OUT  (0x12) { tag: u8, statement_hash: [u8;32], vp_account: [u8;32] }
CFG  (0x20) { tag: u8, app_id: String, paused: bool, min_threshold: u8,
              max_amount_atomic: u64, allowed_sets: Vec<[u8;32]> }                       1 to 4 sets; v1
CFG  (0x27) { tag: u8, app_id: String, paused: bool, min_threshold: u8,
              max_amount_atomic: u64, allowed_sets: Vec<[u8;32]>,
              attest_program: [u8;32] }                                                  v2: P's program id
AGR-pending (0x21) and AGR (0x22) { tag: u8, app_id: String, agreement_id: [u8;32],
              recipient_commitment: [u8;32], amount_atomic: u64, xmr_network: u8, xmr_chain_id: [u8;32],
              confirmations_required: u32, observer_set_id: [u8;32], not_after_lez_height: u64,
              action_reference: [u8;32], beneficiary: [u8;32], created_at_lez_height: u64 (0 while pending) }
USED-pending (0x23) { tag: u8, stage: u8 (1 config, 2 agreement, 3 publication, 4 clock),
              statement: Vec<u8>, statement_hash: [u8;32], action_reference: [u8;32],
              min_threshold: u8, created_at_lez_height: u64, beneficiary: [u8;32] }      v1
USED-pending (0x28) { the v1 fields in the same order, then attest_program: [u8;32] }    v2: P named by Consume
USED (0x24) { tag: u8, statement_hash: [u8;32], action_reference: [u8;32], consumed_at_lez_height: u64 }
USED-blocked (0x26) { tag: u8 }                                   the admin's block (4.6); never removed
ACT  (0x25) { tag: u8, app_id: String, agreement_id: [u8;32], action_reference: [u8;32],
              beneficiary: [u8;32], statement_hash: [u8;32], completed_at_lez_height: u64 }
```

`VP` carries every field of `schemas/verified-payment.schema.json`: `protocol_version` is stored as the code 1 and read back as the string; heights are written as decimal strings in the alpha's JSON (`ADDENDUM` 7). `CFG.min_threshold` is `docs/02` section 9 item 4, for both the threshold and the approval count: `VP.approval_count` is chosen by whoever publishes first (anyone may, 3.4) and P guarantees only `approval_count ≥ threshold` (4.3 step A7), so a separate approval minimum above the threshold could never be relied on and is not kept (C18). `AGR` holds the fields the addendum requires the consumer to compare (`ADDENDUM` 8) plus `observer_set_id` and `not_after_lez_height`, both fixed when the coordinator creates the agreement (`OBSERVER` 6 step 2), the `action_reference` and the `beneficiary` (LEZ-305). `beneficiary` is 32 opaque bytes; the alpha uses a LEZ account id chosen by the admin. `action_reference` is opaque to C; the admin tool sets it to `SHA256("LOGOS/XMR-LEZ/ACTION/V1" || 0x00 || u16 18 (little-endian) || "workflow-completed" || agreement_id)`.

### 2.4 How a program proves an account is the canonical one

1. **Its own receiver.** Every handler of a message recomputes the PDA its message is about from the message and requires `input.receiver.account_id` to equal it; otherwise it exits `BadAccount`. A continuation (4.2 step 2) does not check its receiver again: its pending record was staged only after that check, and exists only inside its own transaction (5.1). `input.receiver.program_account_id` is the running program itself, so the actor is canonical. A root call at any other account, which anyone can make by supplying admission evidence, is refused before it reads or writes anything.
2. **Its sender.** A handler that accepts a message only from a particular actor compares `input.from` with that actor, recomputed. `from` is filled in by the engine from the delivery envelope (`execution_state.rs:1429-1431`), and a public sender is the actor that emitted the message (`:1538-1551`), so it cannot be forged. Internal messages are accepted only from the one actor of the same program that sends them (4.2); replies only from the actor that was asked.
3. **Another program's record.** C reads `VP` only through P's `Read` reply and requires `from == Actor(account(P_ADDR, vp_seed), P_ADDR)`, with `P_ADDR` compiled into C (2.5). A reply from that actor was produced by P's code on that account (grounding note 4). **v2:** `P_ADDR` is not compiled in. It is the `attest_program` the `Consume` names, which C requires to equal `CFG.attest_program` (written once, by an admin-signed `SetConfig`) at stage 1, before P's `Read` is delivered, and keeps in `USED`-pending for C15 (4.5).
4. **Off chain.** The relayer, the admin tool and the app derive every account with `xmr-lez-wire` and read it with `getAccountView{account_id, program_account_id}` (`lez/sequencer/service/rpc/src/lib.rs:106-110`). Two rules, both in `xmr-lez-client`, apply to every read:
   - **Presence.** The view is null only when the account does not exist; for an account that exists it is the account projected onto the selected program, whose state may be empty (`lez/sequencer/actors/executor/src/actor.rs:552-576`; `lee/state_machine/core/src/account.rs:163-170`). Anyone can make a PDA exist without P or C state, for example by crediting it native tokens with `pda:` evidence (`lee/state_machine/src/validated_state_diff/public_backend.rs:110-113`), and an account a successful transaction reaches is registered even when its handler leaves it empty (`lee/state_machine/src/validated_state_diff/mod.rs:630-640`). A record is therefore **present** only when the view is non-null and holds a non-empty actor state for the selected program; a null view or an empty state is **absent**, exactly as the programs see it (2.2). A non-empty state that does not decode as the expected record is `BadRecord`, reported as `lez_error`.
   - **Consistent reads.** Each RPC call reads the head state on its own (`actor.rs:552-577`), so a block can land between two reads. A decision that combines several records (K3, R7, R13, `status`, the stages of 7.5) reads `getLastBlockId` (`rpc/src/lib.rs:79`) before and after the reads and uses them only when both heights are equal; otherwise it reads again, at most five times. A combination that cannot occur in one state (for example exactly one of `USED` and `ACT` present) is reported as `transitional` while the heights move, and as `lez_error` only when it persists at a stable height.
5. **Grants serve only the admin check.** A delivered actor's new state is staged without any grant check (`execution_state.rs:1458-1463`); a grant only tells a handler that the delivery carries authority over an actor (`lee/state_machine/core/src/program/mod.rs:448-452`). The programs therefore decide everything by `from`, by the receiver and by their own records, and read a grant only for the admin (2.5). No message in these flows lends or passes a grant.

### 2.5 Program addresses and the admin identity

**v2 (`DESIGN` 2.1-2.4, D6, D7; S0 passed).**

- **The admin of each program is its own header account.** An admin instruction requires `input.from == None` and that `input.grants` contains `Actor(own, own)`, where `own = input.receiver.program_account_id` (`require_admin(input)` in the logic crate). The transaction declares `<H>@<H>:sign`, H being the program the instruction goes to, and H's header account signs; the deployment's admin account stays the payer (3.4). The root's grants are exactly the declared `Signer` actors whose accounts signed (`execution_state.rs:1122-1157`), so only the holder of H's key can produce `Actor(H, H)`. The header accounts are created in the admin wallet (7.1), so the set of trusted parties does not grow. There is no initialisation window: the admin is fixed by the program's own address, which exists only once `CreateHeader` lands, and `CreateHeader` itself requires H's authorization (`lee/program_loader/src/lib.rs:254-282`). Two instances of the same image on one chain cannot administer each other (S0).
- **Only the policy is compiled in.** `XMR_LEZ_ADMIN` and `XMR_LEZ_ATTEST_PROGRAM` leave the build; `build.sh` refuses them if set. `XMR_LEZ_POLICY` stays (`stage-a` or `development`, as below). So one P/C pair per policy serves every install, and the guests carry no admin and no secret.
- **The mark** is `XMR-LEZ-PARAMS/2` followed by the policy byte, `D` for `development` and `S` for `stage-a`, so each shipped guest carries `XMR-LEZ-PARAMS/2D` or `XMR-LEZ-PARAMS/2S` exactly once (`lez/programs/guest/build.rs`) (v1: `XMR-LEZ-PARAMS/1 | admin | P | policy`).
- **C learns P from its configuration (B1).** The first `SetConfig` for an app stores P's program id in `CFG.attest_program`; a later `SetConfig` with another value exits `BadConfig`. `Consume` names P, and C refuses a different P at stage 1 with 83 `AttestProgramMismatch` (4.5). The admin tool binds only a verified P: before the first `SetConfig` it reads P's header on chain and requires `immutable` and a trusted image id (7.6, RS H1). The program itself accepts any 32 bytes as the first value (the zero id or C's own id included): binding only a verified P is the tool's job.
- **Every v2 deploy is immutable,** for every kind (D7). The header key can therefore never replace code: the loader refuses `UpdateHeader` on an immutable header (DEP-2; S0 rechecked it with the header that now holds the admin role).
- **Trusted image ids (RS H1).** The image ids of the four prebuilt guests are trusted only from reviewed source: the constants in `crates/xmr-lez-admin/src/expected_images.rs` (generated from `prebuilt/v2/MANIFEST.json` by a script committed beside it) and this table. `install-programs` checks every `.bin` against them as well as against the shipped manifest, and `deploy`'s readback compares the chain's image id with the same constants.

| Policy | Program | Image id | `.bin` sha256 |
|---|---|---|---|
| `development` | P `xmr_attest` | `0c2f9544e9b84112e17aa580a1cecf6223fb641b7e9d32604afc3a1ccafe8787` | `ef06891eb43a1caeb61a8f72a18a162bd10efa202294c3054484aee7ce6b03e1` |
| `development` | C `xmr_consumer` | `5e96f320fcc54c40b5e9253eef7a6112f8bd27d92f36e14b100b156a9238ece2` | `1c940355830be277d41a590f8a3bc736cd2f5c6531609f6eea3007df48f3949b` |
| `stage-a` | P `xmr_attest` | `43da885271bb591eda273dd1abd75412dbdd1ad9d2127382d82b39ae01b80403` | `2466e6c2b98589ab7799564f07b9ab32ad3d37a7996a7957ed1f8b490e9bebbd` |
| `stage-a` | C `xmr_consumer` | `a14676a555d42e0db2e576c4390a4fdb01a686a880d0c0766e2605a6be1dd25e` | `db988aa25622c44d07dac7856d8dec0e4e39aa1301b194c48179232a9f8de66f` |

The ids are lowercase hex, as the image-id tool prints them. Each equals the constant in `expected_images.rs` and the entry in `prebuilt/v2/MANIFEST.json`. The `.bin` files are 358,592 B (P, both policies), 346,644 B (C, `development`) and 346,636 B (C, `stage-a`), each with 4 segments. Each policy was built twice, from two build roots with a second `HOME` and `CARGO_HOME`, and all four pairs were byte-identical (4.8 row 6).

- **What does not change.** There are two admin keys (P's header and C's header) instead of one, both in the admin wallet; there is no admin rotation; a lost key still means a new deployment (8.3); this user's own processes can still do anything (10.2). B1 gives the admin key no new power: P's address enters `CFG` only through an admin-signed `SetConfig` and never changes for that app; a stolen admin key could bind a new app id to a fake P, but it can already register and allow a set of its own (10.2).

**v1 (revision 3; the alpha's stagenet deployment only):**

- A program's address is the header account its deployer chose, and each deploy is a distinct instance "for dispatch, PDA-derivation, and ownership purposes" (`lee/state_machine/core/src/program/mod.rs:576-580`), so a new deploy starts with no records (Derived). P's own PDAs are derived from `input.receiver.program_account_id`, so P needs no compiled-in address of its own.
- **Compiled-in parameters** (`build.rs` of the guest crate reads them from the environment and writes `params.rs`; `build.sh` refuses to build without them):
  - `XMR_LEZ_ADMIN`: the admin account id, in both programs;
  - `XMR_LEZ_ATTEST_PROGRAM`: P's header account id, in C only;
  - `XMR_LEZ_POLICY`: `stage-a` (`xmr_network` 1 and the stagenet genesis) or `development` (3 and the mainnet genesis), in both (`ADDENDUM` 3). A deployment accepts statements of one policy only.
- **The admin check** for an admin instruction: `input.from == None` and `input.grants` contains `Actor(ADMIN, own program)`. The transaction declares that actor with `Authority::Signer` and the admin account signs. The root's grants are exactly the declared `Signer` actors whose accounts signed (`execution_state.rs:1125-1157`), and a payer's signature authorizes nothing else (grounding note 5). The admin account id is fixed, while its signing key rotates with every nonce (`signing_keys.rs:68-105`).
- **Immutable deploys.** The stagenet deployment deploys both programs with `--immutable`; `deploy` refuses a `stagenet` deployment without it. The header's `immutable` flag means it "can never be updated again" (`lee/state_machine/core/src/program/mod.rs:587-588`) and the loader asserts it on `UpdateHeader` (`lee/program_loader/src/lib.rs:290-293`), although the wallet's help calls the flag "not protocol-enforced" (`lez/wallet/src/cli/programs/program_loader.rs:51`). DEP-2 settled it: an `UpdateHeader` on an immutable header is refused with the loader's panic, sent on chain it is charged the whole gas limit, and the header reads back unchanged, so the help text is wrong. Immutability is what keeps the holder of the header accounts (the admin wallet, 7.1) from replacing P or C: `UpdateHeader` needs only the header account's authorization (`lee/program_loader/src/lib.rs:283-296`). After deploying, the admin tool therefore reads each header back (`getAccountView` on the header account at the loader, `PROGRAM_LOADER_ACCOUNT_ID` = `[0xFE; 32]`, `program/mod.rs:27-29`), decodes `LoaderEntry::Header(ProgramHeader { image_id, program_first_segment, immutable })` (`lee/program_loader/src/lib.rs:77-81`; `program/mod.rs:582-590`), requires `immutable = true` and the image id its build recorded, and stores the result in `deployment.json`; `show` prints it. A fix after deployment is a new deployment (8.3).
- **The admin identity cannot change.** It is compiled into both immutable programs, so a lost or compromised admin key also means a new deployment (8.3). What a compromised admin key can do is stated in 10.2. (v2: it is the header account, which also cannot change; the same holds.)

## 3. Messages

### 3.1 P's messages, `AttestMsg`

Borsh enum: the variant index is one byte, then the fields in order (2.3). `WireApproval` is `{ observer_id: String, signature: [u8; 64] }`.

| # | Message | Fields | Sent by | To |
|---:|---|---|---|---|
| 0 | `Read` | none | any actor (never the root) | any P actor; reply is lee_core's `StateReply { state }` (`program/mod.rs:463-473`) |
| 1 | `Publish` | `statement: Vec<u8>`, `approvals: Vec<WireApproval>` | the transaction (root) | `VP` |
| 2 | `MarkOutput` | `vp_account: [u8;32]`, `xmr_network: u8`, `txid: [u8;32]`, `output_index: u32`, `statement_hash: [u8;32]` | `VP` | `OUT` |
| 3 | `Verify` | `app_id: String`, `agreement_id: [u8;32]`, `observer_set_id: [u8;32]`, `statement_hash: [u8;32]`, `approvals: Vec<WireApproval>` | `VP` | `APP` |
| 4 | `Verified` | `observer_set_id: [u8;32]`, `statement_hash: [u8;32]`, `threshold: u8`, `approval_count: u8` | `APP` | `VP` |
| 5 | `RegisterSet` | `registry: Vec<u8>` | root, admin | `SET` |
| 6 | `AllowSet` | `app_id: String`, `observer_set_id: [u8;32]` | root, admin | `SET` |
| 7 | `AddSet` | `app_id: String`, `observer_set_id: [u8;32]`, `registry: Vec<u8>` | `SET` | `APP` |
| 8 | `DisallowSet` | `app_id: String`, `observer_set_id: [u8;32]` | root, admin | `APP` |
| 9 | `SetAppPaused` | `app_id: String`, `paused: bool` | root, admin | `APP` |

The clock's reply to `ReadBlockId { granularity: 1 }` is `clock_core::Reply::BlockId(u64)` (`lez/programs/clock/core/src/lib.rs:54-61`), not an `AttestMsg`; the dispatch rule (4.2) tells them apart by sender.

### 3.2 C's messages, `ConsumerMsg`

| # | Message | Fields | Sent by | To |
|---:|---|---|---|---|
| 0 | `Read` | none | any actor (never the root) | any C actor; reply `StateReply` |
| 1 | `Consume` | `statement: Vec<u8>`, `action_reference: [u8;32]`; **v2:** then `attest_program: [u8;32]` | root, anyone | `USED` |
| 2 | `Complete` | `app_id: String`, `agreement_id: [u8;32]`, `statement_hash: [u8;32]`, `action_reference: [u8;32]`, `beneficiary: [u8;32]`, `completed_at_lez_height: u64` | `USED` | `ACT` |
| 3 | `SetConfig` | `app_id: String`, `min_threshold: u8`, `max_amount_atomic: u64`, `allowed_sets: Vec<[u8;32]>`; **v2:** then `attest_program: [u8;32]` | root, admin | `CFG` |
| 4 | `SetPaused` | `app_id: String`, `paused: bool` | root, admin | `CFG` |
| 5 | `CreateAgreement` | `app_id: String`, `agreement_id`, `recipient_commitment`, `amount_atomic: u64`, `xmr_network: u8`, `xmr_chain_id`, `confirmations_required: u32`, `observer_set_id`, `not_after_lez_height: u64`, `action_reference`, `beneficiary` (32-byte fields as `[u8;32]`) | root, admin | `AGR` |
| 6 | `BlockAgreement` | `app_id: String`, `agreement_id: [u8;32]` | root, admin | `USED` |

`Consume` carries no beneficiary and no action of its own: the caller can only name the `action_reference`, which must equal the stored one (LEZ-305, `docs/06` CON-005, CON-006). `SetConfig` carries no pause flag: only `SetPaused` changes `CFG.paused` (4.6). In v2 the new field is the last of each message, and the variant indices do not change; a v1 `Consume` or `SetConfig` does not decode as v2 (`BadMessage`: too short), and a v2 `Consume` sent to a v1 C fails with `BadMessage` because Borsh rejects trailing bytes, which the relayer's dry run catches before sending.

### 3.3 Limits

| Limit | Value | Where enforced | Why |
|---|---|---|---|
| Message bytes | at most 2,048 | first check of every delivery, both programs (`MessageTooLarge`) | the largest valid message, P's own `AddSet` carrying a 16-observer registry, is 1,605 + len(`app_id`) bytes: 1,632 for the alpha's `app_id`, 1,733 with a 128-byte one (a `RegisterSet` with that registry is 1,569; `crates/xmr-lez-wire/tests/wire.rs:845`, `:853`); a bound before any decoding |
| Approvals in `Publish` | at most 5 | P, before the statement is decoded (`ApprovalCapExceeded`) | gate rule 5; the protocol allows registries of 16 |
| Registered threshold | at most 5 | `RegisterSet` (`ThresholdAboveCap`) | a set with t > 5 could never publish under the cap; with `2t > n` it also bounds n ≤ 9 |
| Observers per registry | 1 to 16 | protocol decoder (`BadObserverCount`) | `ADDENDUM` 5.1 |
| Allowed sets per app | at most 4, in P and in C | `AddSet` (`AllowListFull`), `SetConfig` (`BadConfig`) | bounds `APP` and `CFG` sizes and the rotation overlap |
| `app_id`, observer ids, statement | 1-128 bytes, 1-64 bytes, 238-365 bytes | protocol rules | `ADDENDUM` 1, 5 |

Sizes for the alpha: `Publish` with three approvals is `1 + (4 + 264) + 4 + 3 × (4 + 10 + 64)` = 507 bytes, with five 663; the largest valid `Publish` is `1 + (4 + 365) + 4 + 5 × (4 + 64 + 64)` = 1,034. `Consume` is 301 bytes for the alpha and at most 402 (v1); **v2: 333 bytes for the alpha and at most 434.**

### 3.4 Transaction shapes

Every transaction declares every actor any delivery reaches: a delivery runs publicly only to a declared actor (`execution_state.rs:75-77`, `:1232-1238`), any other fails (`UndeclaredActor`, `:926-928`, `:1560-1563`), and that failure is charged the whole gas limit (`lee/state_machine/src/validated_state_diff/mod.rs:542-552`). Every PDA is declared through the wallet's `pda:` actor syntax, "admitted by its seed", which carries `PublicAccountEvidence::Pda` (`lee/state_machine/src/transaction_message.rs:17-24`; `lez/wallet/src/cli/programs/program.rs:20-22`, `:179-187`), so an account that does not exist yet is admitted (`lee/state_machine/src/validated_state_diff/public_backend.rs:110-113`) and never fails with `UnadmittedPublicActor` (`execution_state.rs:1242-1261`). Evidence for an account that already exists is harmless: admission is "exists or in the evidence set" (`public_backend.rs:110-113`; `validated_state_diff/mod.rs:657-670`). The clock actor is `clock_actor()` (`lez/programs/clock/core/src/lib.rs:102`); the wire crate holds its account and program ids in base58, checked against lee_core (9.1).

| Instruction | `--program` | Root (`--to`) | Other declared actors (`--actor`) | Signs | Pays |
|---|---|---|---|---|---|
| `Publish` | P | `pda:<vp_seed>` | `pda:<out_seed>`, `pda:<app_seed>`, `<CLOCK_ACCOUNT>@<CLOCK_PROGRAM>` | nobody beyond the payer | relayer |
| `Consume` | C | `pda:<used_seed>` | `pda:<cfg_seed>`, `pda:<agr_seed>`, `pda:<P>/<vp_seed>@<P>`, `pda:<act_seed>`, clock | nobody beyond the payer | relayer |
| `RegisterSet` | P | `pda:<set_seed>` | `<ADMIN>@<P>:sign` | admin | admin |
| `AllowSet` | P | `pda:<set_seed>` | `pda:<app_seed>`, `<ADMIN>@<P>:sign` | admin | admin |
| `DisallowSet`, `SetAppPaused` | P | `pda:<app_seed>` | `<ADMIN>@<P>:sign` | admin | admin |
| `SetConfig`, `SetPaused` | C | `pda:<cfg_seed>` | `<ADMIN>@<C>:sign` | admin | admin |
| `CreateAgreement` | C | `pda:<agr_seed>` | clock, `<ADMIN>@<C>:sign` | admin | admin |
| `BlockAgreement` | C | `pda:<used_seed>` | `<ADMIN>@<C>:sign` | admin | admin |

**v2 shapes.** The admin rows change only in the signer: `RegisterSet`, `AllowSet`, `DisallowSet` and `SetAppPaused` declare `<P>@<P>:sign`, signed by P's header account; `SetConfig`, `SetPaused`, `CreateAgreement` and `BlockAgreement` declare `<C>@<C>:sign`, signed by C's header account. The admin account still pays (`--payer`). `Consume`'s actor list does not change; its `pda:<P>/<vp_seed>@<P>` names the P the message names. `Publish` is unchanged.

The payer signs the fee only and is declared as no actor (`--payer`: it "signs, but authorizes only actors marked `:sign`", `lez/wallet/src/cli/programs/program.rs:39-40`, `:145-146`). Seeds are passed as `0x` and 64 hex digits (`program.rs:248-260`).

## 4. Checks, in order, and exit codes

### 4.1 Exit codes

A rejection is `risc0_zkvm::guest::env::exit(code)` with a non-zero `u8`, called before the transition is committed (the raw runner commits and exits 0 only when the handler returns, `lee/state_machine/core/src/program/mod.rs:779-784`). LEZ turns it into `ProgramExitedWithCode`, text "Program exited with non-zero code {code} after {cycles} cycles" (`lee/state_machine/src/error.rs:51`), charged only the cycles used. The cycles in that text are the failing delivery's alone; the charge adds every earlier delivery's (`lee/state_machine/src/validated_state_diff/mod.rs:542-552`), so a charge is reported from the metered figure, never from the text (measured: NP-1's dry run metered 130,935 cycles and its text said 15,352). A panic, running out of gas or a validity-window failure is charged the whole `gas_limit` (`lee/state_machine/src/validated_state_diff/mod.rs:542-552`). One table, in `xmr-lez-wire`, serves both programs, the tools and the tests. A code means the same condition in either program.

| Code | Name | Meaning |
|---:|---|---|
| 1 | `BadMessage` | the message does not decode as this program's message type (unknown variant, short input, trailing bytes, invalid `bool` or UTF-8), or a reply does not decode as the expected reply |
| 2 | `MessageTooLarge` | more than 2,048 message bytes |
| 3 | `BadSender` | `from` is not the actor this message must come from (a root-only message from an actor, an internal message from the root or another actor, an unexpected reply) |
| 4 | `BadAccount` | the receiver is not the canonical PDA for the message's key |
| 5 | `BadRecord` | a stored record, or the record inside a read reply, has an unexpected tag or does not decode (unreachable unless a program bug) |
| 6 | `BadState` | P only: at a pending `VP`, the clock's reply in stage 2 or the `APP` actor's in stage 1 (V1, F1); a `Verified` from an actor of P at an actor with no pending record (4.2 step 3); or a reply's hash or set differs from the pending record's (F2). Unreachable unless a program bug. C never exits `BadState`: each of its stages has its own sender, so a reply in the wrong stage exits `BadSender` |
| 7 | `ClockOverflow` | clock value + 1 overflows `u64` |
| 8 | `NotAdmin` | an admin instruction without the admin's grant at the root (v2: without `Actor(own, own)`, 2.5) |
| 9 | `NoChange` | an admin instruction that would change nothing |
| 10-19 | `Truncated`, `TrailingBytes`, `BadVersion`, `BadAppIdLength`, `BadAppIdChars`, `UnknownNetwork`, `ZeroAmount`, `ZeroDepositHeight`, `BadConfirmations`, `NonZeroUnlockTime` | the protocol's statement errors, in `xmr_attest_protocol::Error` order (`ADDENDUM` 1, 9) |
| 20, 21 | `PolicyNetwork`, `PolicyChainId` | the compiled-in policy fails (`ADDENDUM` 3) |
| 22-25 | `BadBase58`, `BadAddressLength`, `BadChecksum`, `WrongAddressPrefix` | reserved so that the mapping from the protocol's error enum is total; the programs never decode addresses |
| 26-33 | `BadRegistryVersion`, `BadThreshold`, `BadObserverCount`, `BadObserverIdLength`, `BadObserverIdChars`, `ObserverIdsNotStrictlyIncreasing`, `InvalidPublicKey`, `DuplicatePublicKey` | registry errors (`ADDENDUM` 5.1) |
| 40-44 | `TooManyApprovals`, `UnknownObserver`, `DuplicateObserver`, `BadSignature`, `BelowThreshold` | approval errors, `ApprovalError` order (`ADDENDUM` 5.3) |
| 50 | `AlreadyPublished` | a `VP` record exists for `(app_id, agreement_id)` |
| 51 | `OutputAlreadyAttested` | an `OUT` marker exists for `(xmr_network, txid, output_index)` (`ADDENDUM` 8) |
| 52 | `Expired` | h > `not_after_lez_height` (`ADDENDUM` 6) |
| 53 | `SetNotAllowed` | the statement's `observer_set_id` is not in the app's allowed list (P) or in the consumer's (C), or the app has no list |
| 54 | `Paused` | the app's publication (P, `APP.paused`) or consumption (C, `CFG.paused`) is paused |
| 55 | `ApprovalCapExceeded` | more than 5 approvals |
| 60 | `SetAlreadyRegistered` | `SET` exists |
| 61 | `UnknownObserverSet` | `AllowSet` for a set with no `SET` record |
| 62 | `ThresholdAboveCap` | a registry with t > 5 |
| 63 | `AllowListFull` | a fifth set for one app |
| 64 | `UnknownApp` | `DisallowSet` or `SetAppPaused` for an app without an `APP` record |
| 70 | `AlreadyConsumed` | a consumption `USED` record (tag `0x24`) or an `ACT` record exists |
| 71 | `NotConfigured` | no `CFG` record for the app |
| 72 | `NoAgreement` | no `AGR` record for `(app_id, agreement_id)` |
| 73 | `ActionMismatch` | the requested `action_reference` differs from the stored one |
| 74 | `AgreementMismatch` | a statement field differs from the agreement's (4.5 step C13) |
| 75 | `NotPublished` | no `VP` record |
| 76 | `StatementHashMismatch` | `VP.statement_hash` differs from the hash of the supplied statement |
| 77 | `BelowConsumerMinimum` | `VP.threshold` or `VP.approval_count` below `CFG.min_threshold` |
| 78 | `AgreementTooLate` | `AGR.created_at_lez_height` ≥ `VP.published_at_lez_height` (`ADDENDUM` 8) |
| 79 | `AmountAboveCap` | `amount_atomic` above `CFG.max_amount_atomic` |
| 80 | `AgreementExists` | `AGR` exists |
| 81 | `BadConfig` | `SetConfig` values out of range (4.6); **v2:** also a `SetConfig` whose `attest_program` differs from the one stored in `CFG` (B1) |
| 82 | `AgreementBlocked` | `USED` holds the admin's block (tag `0x26`, `BlockAgreement`) for `(app_id, agreement_id)` |
| 83 | `AttestProgramMismatch` | v2: the `attest_program` a `Consume` names differs from `CFG.attest_program` (4.5 step C9a) |

0 is success and is never used for a rejection; 255 is reserved. The code is visible only in a simulation's revert reason: a receipt is `{success, fee}` only (`lez/common/src/block.rs:64-72`; `lez/chain_state/src/apply.rs:819`).

### 4.2 Dispatch, both programs

Each program has one raw entry point, `actor_entrypoint!(raw handle)` (`program/mod.rs:14-25`), so no input can reach lee_core's typed decoder, which panics on a malformed message (`:768-775`). `handle` runs, in order:

1. `input.message.len() > 2048`: exit `MessageTooLarge`.
2. If `input.pre_state` starts with one of the program's pending tags (`0x10`; `0x21`, `0x23`; v2: `0x21`, `0x28`), the delivery is a reply in that flow: go to the continuation for that tag and stage (4.3, 4.5, 4.6). A continuation accepts exactly one sender per stage; any other `from` exits `BadSender`, except at P's pending `VP`, where the sender of the other stage exits `BadState` (V1, F1). Where the expected sender is computed from the pending record (F1, and C's `USED` stages, whose senders depend on the pending statement's keys), the record is decoded first (`BadRecord`) and the sender checked after it; at C's `AGR` pending the sender (the clock) is checked first. Only the program itself writes a pending tag, so the order is visible only to a program bug.
3. Otherwise decode the program's message enum with `borsh::from_slice`, which also rejects trailing bytes; failure exits `BadMessage`. A clock reply that reaches a non-pending actor fails here. Dispatch on the variant. A variant that is valid only as a continuation (`Verified`) has no pending record to name its expected actor, so it exits `BadState` if `from` is an actor of P and `BadSender` otherwise (the root, the clock, another program's actor).

No path that input can reach uses `expect`, `unwrap`, `assert!`, unchecked slice indexing, unchecked arithmetic, lee_core's `write_once` (an `assert!`, `program/mod.rs:787-793`) or `clock_core::Reply::from_message` (a panic, `lez/programs/clock/core/src/lib.rs:71-73`). The protocol crate, which input reaches, is outside the logic crate's lints and indexes slices at `crates/xmr-attest-protocol/src/approvals.rs:53` and `reader.rs:20`, `:26`, `:31`; each index is in range by a length check or by the loop that produces it, and cannot panic. The engine-built input frame is decoded by lee_core with `expect` (`program/mod.rs:779-781`); the sender does not control it. Neither program sets a block or timestamp validity window: a window failure is charged the whole `gas_limit` (grounding note 6), and the in-program height check makes it redundant.

Internal messages and who may send them:

| Message | Accepted only if `from ==` |
|---|---|
| `MarkOutput` at `OUT` | `Actor(msg.vp_account, P)` |
| `Verify` at `APP` | `Actor(account(P, vp_seed(msg.app_id, msg.agreement_id)), P)` |
| `Verified` at `VP` (stage 2) | `Actor(account(P, app_seed(pending.app_id)), P)` |
| `AddSet` at `APP` | `Actor(account(P, set_seed(msg.observer_set_id)), P)` |
| `Complete` at `ACT` | `Actor(account(C, used_seed(msg.app_id, msg.agreement_id)), C)` |
| clock reply at `VP` (stage 1), `AGR` pending, `USED` (stage 4) | `clock_actor()` |
| read replies at `USED`, stages 1, 2, 3 | `Actor(CFG, C)`, `Actor(AGR, C)`, `Actor(account(P_ADDR, vp_seed), P_ADDR)` for the pending statement's keys; v2: `P_ADDR` is `USED`-pending's `attest_program` |
| `Read` | any actor; `from == None` exits `BadSender` (a root has no one to reply to) |

### 4.3 Publish (P)

One transaction, six deliveries, in this order (sync messages run in the order sent, each subtree first: `execution_state.rs:429-431`, `:1531`). Deliveries 1 to 4 and checks A1 to A6 of delivery 5 run before any signature is verified (gate rule 3): a replay, an output reuse, an expired statement, a paused app and a set that is not allowed are each rejected at the cost of a few small deliveries.

**Delivery 1, `VP`, root `Publish`:**

- P1. `from == None`, else `BadSender`.
- P2. `approvals.len() ≤ 5`, else `ApprovalCapExceeded`.
- P3. `Statement::decode(statement)`, else its error (10-19).
- P4. `check_policy(POLICY)`, else `PolicyNetwork` or `PolicyChainId`.
- P5. `receiver == account(P, vp_seed(app_id, agreement_id))`, else `BadAccount`.
- P6. `pre_state` non-empty: `AlreadyPublished`. **Replay check, first.**
- P7. `statement_hash = SHA256(STATEMENT_DOMAIN || statement)` over the exact bytes (`ADDENDUM` 1.4).
- P8. Stage `VP-pending { stage 1, app_id, agreement_id, statement_hash, observer_set_id, not_after_lez_height }` and send, in this order:
  - a. `MarkOutput { vp_account: receiver, xmr_network, txid, output_index, statement_hash }` to `Actor(account(P, out_seed), P)` with `out_seed` attached;
  - b. `clock_core::Message::ReadBlockId { granularity: 1 }` to `clock_actor()` (granularity 0 panics in the clock, `lez/programs/clock/src/main.rs:57-60`);
  - c. `Verify { app_id, agreement_id, observer_set_id, statement_hash, approvals }` to `Actor(account(P, app_seed), P)` with `app_seed` attached.

  An attached seed from which the sending program derives the target admits it even if it does not exist yet (`execution_state.rs:1248-1253`).

**Delivery 2, `OUT`, `MarkOutput`:**

- O1. `from == Actor(vp_account, P)`, else `BadSender`.
- O2. `receiver == account(P, out_seed(xmr_network, txid, output_index))`, else `BadAccount`.
- O3. `pre_state` non-empty: `OutputAlreadyAttested`. **Output-reuse check, before any signature.**
- O4. Write `OUT { statement_hash, vp_account }`.

**Delivery 3, the clock** replies `Reply::BlockId(v)` to its sender (`lez/programs/clock/src/main.rs:38-41`, `:49-55`). It holds the previous block's id: "every other transaction sees the previous block's ID" (`lez/programs/clock/core/src/lib.rs:15-16`).

**Delivery 4, `VP`, clock reply (pending stage 1):**

- V1. `from == clock_actor()`, else `BadSender`; the pending record decodes with stage 1, else `BadRecord` or `BadState`.
- V2. The message decodes as `Reply::BlockId(v)`, else `BadMessage`.
- V3. `h = v.checked_add(1)`, else `ClockOverflow`. h is the height of the block this transaction is in (Derived from the clock's comment quoted above).
- V4. `h > not_after_lez_height`: `Expired`. Inclusive, compared directly (`ADDENDUM` 6); no addition is made to `not_after_lez_height`, so 2^64−1 needs no special case.
- V5. Stage `VP-pending { stage 2, published_at_lez_height: h, … }`.

**Delivery 5, `APP`, `Verify`:**

- A1. `from` as in 4.2, else `BadSender`.
- A2. `receiver == account(P, app_seed(app_id))`, else `BadAccount`.
- A3. `pre_state` empty: `SetNotAllowed`. Otherwise decode `APP`, else `BadRecord`.
- A4. `APP.paused`: `Paused`.
- A5. No entry for `observer_set_id`: `SetNotAllowed`. A disallowed set has been removed from the list (`ADDENDUM` 8).
- A6. `Registry::decode(entry.registry)`, else its error (26-33; unreachable, the bytes were checked at registration).
- A7. `verify_approvals(registry, statement_hash, approvals)`, else `TooManyApprovals`, `UnknownObserver`, `DuplicateObserver`, `BadSignature` or `BelowThreshold`, first failure in supplied order (`ADDENDUM` 5.3). **The only signature verification.** The hash comes from P's own `VP` actor, which computed it in P7; it is never taken from the relayer.
- A8. Keep the state and send `Verified { observer_set_id, statement_hash, threshold: registry.threshold(), approval_count }` back to `from`.

**Delivery 6, `VP`, `Verified` (pending stage 2):**

- F1. The pending record decodes, else `BadRecord`; `from == Actor(account(P, app_seed(pending.app_id)), P)`, else `BadSender`; stage 2, else `BadState`. Then the message decodes as `Verified`, else `BadMessage`.
- F2. `msg.statement_hash` and `msg.observer_set_id` equal the pending record's, else `BadState`.
- F3. Write `VP { protocol_version 1, app_id, agreement_id, statement_hash, observer_set_id, threshold, approval_count, published_at_lez_height: h, not_after_lez_height }`. It overwrites the pending record, so the pending record never outlives the transaction (5.1).

`docs/02` 8.2's gate is covered as follows: version and canonical decode (P3), field ranges and Stage A (P3, P4), the registered and allowed set (A3-A6), expiry (V4), uniqueness of observers and keys and every signature (A7), threshold (A7), write-once (P6). The relayer submits exactly t valid approvals, three for the alpha's set (7.3 R5, 7.4); P validates every record it is given.

### 4.4 P's admin instructions

Each starts with the dispatch of 4.2. The admin check comes first so that anyone else is refused at once. **v2:** the admin check is `require_admin(input)`: `from == None` and the grant `Actor(own, own)`, own being P (2.5); the steps are otherwise unchanged. The same holds for C's admin instructions (4.6), with own being C.

**`RegisterSet { registry }`, root at `SET`:**

1. Admin check (2.5), else `NotAdmin`.
2. `Registry::decode(registry)`, else its error (10, 11, 26-33).
3. `registry.threshold() ≤ 5`, else `ThresholdAboveCap`.
4. `id = observer_set_id()` (`ADDENDUM` 5.2); `receiver == account(P, set_seed(id))`, else `BadAccount`. The account's address therefore commits to the bytes stored there.
5. `pre_state` non-empty: `SetAlreadyRegistered`.
6. Write `SET { registry }`.

**`AllowSet { app_id, observer_set_id }`, root at `SET`, then `AddSet` at `APP`:**

1. Admin check, else `NotAdmin`.
2. `check_app_id(app_id)`, else `BadAppIdLength` or `BadAppIdChars`.
3. `receiver == account(P, set_seed(observer_set_id))`, else `BadAccount`.
4. `pre_state` empty: `UnknownObserverSet`. Decode `SET`, else `BadRecord`.
5. Keep the state; send `AddSet { app_id, observer_set_id, registry }` to `Actor(account(P, app_seed(app_id)), P)` with `app_seed` attached.
6. At `APP`: `from` as in 4.2, else `BadSender`; `receiver == account(P, app_seed(app_id))`, else `BadAccount`.
7. Empty `pre_state`: start `APP { app_id, paused: false, sets: [] }`; otherwise decode it, else `BadRecord`.
8. The set is already listed: `NoChange`. Four sets are listed: `AllowListFull`.
9. Append `{ observer_set_id, registry }` and write `APP`.

The copy of the registry bytes in `APP` lets a publication consult one actor instead of two; the bytes are copied by P's own code from the content-addressed `SET` record, so they are the registered set's.

**`DisallowSet { app_id, observer_set_id }`, root at `APP`:** admin check (`NotAdmin`); `check_app_id`; receiver `account(P, app_seed(app_id))` (`BadAccount`); empty `pre_state`: `UnknownApp`; decode (`BadRecord`); the set is not listed: `NoChange`; remove it and write `APP`, which may be left with no sets but is never empty.

**`SetAppPaused { app_id, paused }`, root at `APP`:** admin check; `check_app_id`; receiver; empty: `UnknownApp`; decode; `paused` already equal: `NoChange`; write.

Rotation (LEZ-301): register the new set (a new `set_epoch` or new keys give a new id), allow it in P and in C, point the coordinator's configuration at it for new agreements, and disallow the old set only once the agreements bound to it are consumed or expired. Records published under the old set keep their meaning; whether they can still be consumed is the consumer's allowed list (4.5 step C9; `docs/06` ATT-015). **Disallowing a set strands the agreements bound to it:** `AGR.observer_set_id` is fixed and C13 requires the statement's set to equal it, so an agreement whose statement is not yet published can never be published once P refuses the set (4.3 step A5), and a published one can never be consumed once C's list drops it (C9); neither can be re-created (`AgreementExists`). The admin tool therefore lists the agreements a `disallow-set` or a `consumer-config` would strand and refuses unless `--emergency` is given (7.6); after equivocation (8.3) the operator gives it.

### 4.5 Consume (C)

One transaction, ten deliveries, in this order.

**Delivery 1, `USED`, root `Consume { statement, action_reference }`:**

- C1. `from == None`, else `BadSender`.
- C2. `Statement::decode(statement)`, else its error; `check_policy(POLICY)`, else `PolicyNetwork` or `PolicyChainId`.
- C3. `receiver == account(C, used_seed(app_id, agreement_id))`, else `BadAccount`.
- C4. `pre_state` non-empty: `AgreementBlocked` if it starts with the blocked tag `0x26` (4.6), otherwise `AlreadyConsumed`. **Replay check, first.**
- C5. `statement_hash = SHA256(STATEMENT_DOMAIN || statement)`; the consumer recomputes it itself (`ADDENDUM` 8).
- C6. Stage `USED-pending { stage 1, statement, statement_hash, action_reference }` (v2: also `attest_program` from the message) and send, in this order: `Read` to `Actor(account(C, cfg_seed(app_id)), C)` with `cfg_seed`; `Read` to `Actor(account(C, agr_seed(app_id, agreement_id)), C)` with `agr_seed`; `Read` to `Actor(account(P_ADDR, vp_seed(app_id, agreement_id)), P_ADDR)` (v2: `P_ADDR` = the message's `attest_program`; C cannot attach P's seed, because seed admission requires the sender to be P, `execution_state.rs:1248-1253`; the transaction carries the evidence instead, 3.4); `ReadBlockId { granularity: 1 }` to `clock_actor()`.

Deliveries 2, 4 and 6 are the `Read` handlers of `CFG`, `AGR` and P's `VP` (4.7). An absent record replies with an empty state.

**Delivery 3, `USED`, config reply (stage 1):**

- C7. Sender as in 4.2, else `BadSender`. Decode `StateReply`, else `BadMessage`.
- C8. Empty: `NotConfigured`. Decode `CFG`, else `BadRecord`.
- C9. `CFG.paused`: `Paused` (`docs/02` 9 item 7). `amount_atomic > CFG.max_amount_atomic`: `AmountAboveCap` (item 6, its per-agreement cap; there is no global cap, 10.2). The statement's `observer_set_id` not in `CFG.allowed_sets`: `SetNotAllowed` (item 3; `ADDENDUM` 8).
- C9a. **v2, the binding check (B1):** the pending `attest_program` differs from `CFG.attest_program`: `AttestProgramMismatch` (83). It runs at stage 1, before P's `Read` (delivery 6) is delivered, so a `Consume` naming another program exits with no delivery to that program, and the whole transaction is discarded (5.1).
- C10. Keep `min_threshold`; stage 2.

**Delivery 5, `USED`, agreement reply (stage 2):**

- C11. Sender as in 4.2, else `BadSender`. Decode `StateReply`, else `BadMessage`. Empty: `NoAgreement`. Decode `AGR` with tag `0x22`, else `BadRecord`.
- C12. `AGR.action_reference != action_reference`: `ActionMismatch`.
- C13. Any of `app_id`, `agreement_id`, `recipient_commitment`, `amount_atomic`, `xmr_network`, `xmr_chain_id`, `confirmations_required`, `observer_set_id`, `not_after_lez_height` differs from the statement's: `AgreementMismatch` (`ADDENDUM` 8; `docs/02` 9 item 1). Comparing `observer_set_id` and `not_after_lez_height` too is stricter than `ADDENDUM` 8, which asks only for an allowed set and an unexpired height; both fields come from the agreement (`OBSERVER` 6 step 2), so an honest statement always matches. The relayer reports which field differs (7.3).
- C14. Keep `created_at_lez_height` and `beneficiary`; stage 3.

**Delivery 7, `USED`, publication reply (stage 3):**

- C15. `from == Actor(account(P_ADDR, vp_seed(app_id, agreement_id)), P_ADDR)`, else `BadSender`, with `P_ADDR` the pending record's `attest_program` in v2 (equal to `CFG.attest_program` by C9a). Decode `StateReply`, else `BadMessage`.
- C16. Empty: `NotPublished`. Decode `VP` with tag `0x11`, else `BadRecord`.
- C17. `VP.statement_hash != statement_hash`: `StatementHashMismatch` (`docs/02` 9 item 2). Equal hashes also make `VP`'s `app_id`, `agreement_id`, `observer_set_id` and `not_after_lez_height` the statement's.
- C18. `VP.threshold < min_threshold` or `VP.approval_count < min_threshold`: `BelowConsumerMinimum` (item 4). The second test is implied by the first and P's step A7; it is kept as a check on P's record.
- C19. `AGR.created_at_lez_height ≥ VP.published_at_lez_height`: `AgreementTooLate` (`ADDENDUM` 8). Equal heights are too late.
- C20. Stage 4.

**Delivery 9, `USED`, clock reply (stage 4):**

- C21. `from == clock_actor()`, else `BadSender`; decode `Reply::BlockId(v)`, else `BadMessage`; `h = v.checked_add(1)`, else `ClockOverflow`.
- C22. `h > not_after_lez_height`: `Expired` (item 5; `ADDENDUM` 6).
- C23. Write `USED { statement_hash, action_reference, consumed_at_lez_height: h }` and send `Complete { app_id, agreement_id, statement_hash, action_reference, beneficiary: AGR.beneficiary, completed_at_lez_height: h }` to `Actor(account(C, act_seed(app_id, agreement_id)), C)` with `act_seed` attached.

**Delivery 10, `ACT`, `Complete`:**

- C24. `from` as in 4.2, else `BadSender`; `receiver == account(C, act_seed(app_id, agreement_id))`, else `BadAccount`.
- C25. `pre_state` non-empty: `AlreadyConsumed` (unreachable: `ACT` is written only together with `USED`).
- C26. Write `ACT { app_id, agreement_id, action_reference, beneficiary, statement_hash, completed_at_lez_height: h }`. This is the valueless "workflow completed" action (`ADDENDUM` 10).

The order puts the cheap, likely refusals first: replay at the root, then pause and caps, then the agreement, then the publication, then expiry. Nothing in `Consume` verifies a signature.

### 4.6 C's admin instructions

**`SetConfig`, root at `CFG`:** admin check (`NotAdmin`); `check_app_id`; receiver `account(C, cfg_seed(app_id))` (`BadAccount`); `1 ≤ min_threshold ≤ 5` (the registration cap of 4.4, so a minimum above it could never be met), `max_amount_atomic ≥ 1`, 1 to 4 distinct `allowed_sets`, else `BadConfig`. Empty `pre_state`: write `CFG` with these values and `paused: true`, so consumption starts closed until an explicit `SetPaused(false)`. Otherwise decode it (`BadRecord`); values equal to the stored ones: `NoChange` (`allowed_sets` is compared as an ordered list, so the same sets in another order are a change and are written); write `CFG` with the new values and the **stored** `paused`. `SetConfig` never changes the pause flag, so reconfiguring during an incident (8.3) cannot reopen consumption. **v2:** the admin check is `Actor(C, C)` (2.5). On an empty `pre_state` the message's `attest_program` is stored in `CFG`; on an existing `CFG`, an `attest_program` that differs from the stored one exits `BadConfig` (81), so P's address is write-once per app, and an equal one takes part in the `NoChange` comparison as any other field.

**`SetPaused`, root at `CFG`:** admin check; `check_app_id`; receiver; empty: `NotConfigured`; decode (`BadRecord`); equal: `NoChange`; write. It changes the flag only, and is the only instruction that does (`docs/02` 12 `pause` and `resume`).

**`BlockAgreement { app_id, agreement_id }`, root at `USED`:** admin check (`NotAdmin`); `check_app_id`; receiver `account(C, used_seed(app_id, agreement_id))` (`BadAccount`); `pre_state` starting with `0x26`: `NoChange`; any other non-empty `pre_state`: `AlreadyConsumed` (there is nothing left to block); write `USED-blocked { 0x26 }`. From then on `Consume` for that agreement exits `AgreementBlocked` at C4, before any other check, and nothing can remove the record: no instruction writes `USED` again, and `Consume` writes it only when C4 found it empty. This is the targeted incident control for one agreement (8.3): it blocks consumption only, and changes neither `AGR` nor P's `VP`, so it declares nothing about the payment (`docs/02` 10.1). It reads neither `AGR` nor the clock, so it is one delivery; blocking an id that has no agreement is harmless. It is irreversible: a block found to be a false alarm costs that agreement, and the payer is served by a new agreement (the coordinator keeps the spend key, so the test coins can be swept back, PLAN "Defaults").

**`CreateAgreement`, root at `AGR`, then the clock reply:**

1. Admin check, else `NotAdmin`.
2. The fields pass the statement field rules in table order: build a `RawStatement` from them, with placeholders that pass for the fields an agreement lacks (`version` 1, `txid` and `deposit_block_hash` zero, `output_index` 0, `deposit_height` 1, `unlock_time_required` 0), and call `into_statement` (`crates/xmr-attest-protocol/src/statement.rs`), else that rule's code (13-16, 18); then `check_policy(POLICY)`, else 20-21.
3. `receiver == account(C, agr_seed(app_id, agreement_id))`, else `BadAccount`.
4. `pre_state` non-empty: `AgreementExists`. Agreements are never changed (LEZ-305; `docs/06` CON-007).
5. Stage `AGR-pending` and send `ReadBlockId { granularity: 1 }` to the clock.
6. Clock reply: `from == clock_actor()`, else `BadSender`; the `AGR-pending` record decodes, else `BadRecord`; the message decodes as `Reply::BlockId(v)`, else `BadMessage`; `h = v + 1` checked, else `ClockOverflow`; `h > not_after_lez_height`: `Expired` (an expired agreement could never be consumed); write `AGR` with tag `0x22` and `created_at_lez_height: h`.

### 4.7 Read (both programs)

`Read` at any actor of either program: `from == None` exits `BadSender`; otherwise keep the state and send `StateReply::from(input)` (`lee/state_machine/core/src/program/mod.rs:463-473`) to `from` with `with_lent_grant(input)` (`:376-381`; a no-op when nothing was lent), exactly as the native token's `ReadState` does (`lee/state_machine/core/src/native_token.rs:80-87`). Every record is public through the RPC anyway; `Read` is how another program reads it. Both programs ship it from their first deployment, because an immutable program cannot gain it later (grounding note 4).

### 4.8 The gate rules, checked

| Gate rule (`gate/README.md`) | Where |
|---|---|
| 1. RISC Zero's accelerated `k256` fork, with LEZ's `crypto-bigint` patch and `RISC0_FEATURE_bigint2` | `alpha/lez/programs/Cargo.toml` patches `k256`, `crypto-bigint`, `keccak` and `curve25519-dalek` from `gate/lez-bench/vendor` and `sha2` with RISC Zero's `sha2-v0.10.9-risczero.0` from `gate/risc0-bench/vendor` (phase B measured the statement hash at 2,307 cycles with it and 21,760 without). `build.sh` refuses to wrap a guest unless `cargo metadata` resolves `k256`, `crypto-bigint` and `sha2`, as linked into the guests, to the vendored paths, and builds with the flags `build_guest.sh` reproduces from risc0-build. |
| 2. Reject with an exit code, never a panic | 4.1, 4.2. The logic crate denies `clippy::unwrap_used`, `expect_used`, `panic`, `indexing_slicing` and `arithmetic_side_effects`; the host tests feed mutated and random messages to every handler and require an exit code, never an unwind (9.1). |
| 3. Replay before signatures | P6 and O3 run before A7. |
| 4. Expiry in the relayer before submitting, and in the program | relayer step R6 (7.3); program V4, C22 and step 6 of `CreateAgreement`, inclusive, no validity windows. Tests at h = N, N+1 and `not_after` = 2^64−1 (9.1, 9.2). |
| 5. At most five approvals | P2, and `ThresholdAboveCap` at registration. |
| 6. Reproducible image ids | `build.sh` copies the source to a build root (default `$TMPDIR/xmr-lez-programs/src`; `build-programs` uses `$TMPDIR/xmr-lez-programs-<admin>/src`) and makes the top of the copy the cargo workspace root, because cargo hashes a path dependency outside the workspace root into `-C metadata` by its absolute path, so the copy as revision 2 described it gave different image ids from two roots (measured, foundation build report). It builds with `--remap-path-prefix` for the source root, `CARGO_HOME` and the target folder, and computes each image id with `risc0_binfmt::compute_image_id` (`alpha/lez/programs/image-id`). Each guest carries the mark `XMR-LEZ-PARAMS/1` \| admin \| P id \| policy (`alpha/lez/programs/guest/build.rs`; **v2:** `XMR-LEZ-PARAMS/2` \| policy, from `XMR_LEZ_POLICY` alone, and `build.sh` records the sha256s of the rzup rust 1.94.1 and cpp 2024.1.5 archives it used); `build.sh` runs under a lock on `<base>/.build.lock` and, like `build-programs`, refuses a binary that does not hold its own build's mark exactly once, so the parameters recorded beside the image id are the compiled ones. It records each image id, the `.bin` sha256 and the mark in `programs.json` and the deployment manifest. **v2:** the committed guests (`prebuilt/v2/`) are built twice per policy, from two roots and with a second `HOME`/`CARGO_HOME`, and all builds must be byte-identical; their `MANIFEST.json` records per file the sha256, image id, user ELF length, segment count and mark, and the build inputs (guest source tree hash, rzup archive sha256s, risc0 versions, the v1compat kernel's sha256). `prebuilt/v2/source_tree_hash.py` computes the source tree hash. `prebuilt/v2/gen_expected_images.py` writes `expected_images.rs` from the manifest, and with `--check` it fails on any difference. The local part passed on 12 December 2026: four builds, and all 8 `.elf`/`.bin` pairs were byte-identical. A blocking macOS CI job rebuilds them on every tag and on any change under `prebuilt/`, `guest/`, `logic/`, `xmr-lez-wire` or `build.sh`; no Linux rebuild is compared (the rzup std embeds host paths). |

## 5. Atomicity

### 5.1 The mechanism

- **One root call per transaction** (`lee/state_machine/src/public_transaction/message.rs:19-22`). Each handler's sync messages are pushed so they run in the order sent, each subtree completing before the next sibling (`execution_state.rs:429-431`, `:1531`).
- **State carries over inside the transaction.** Each delivery's `pre_state` is the actor's staged state (`execution_state.rs:1429-1438`) and each `post_state` is staged at once (`:1458-1463`). That is how `VP`, `AGR` and `USED` keep a pending record between their deliveries.
- **All or nothing.** Any chargeable error anywhere in the tree, a non-zero exit included, discards every staged write; only the fee and the signers' nonce advance remain (`lee/state_machine/src/validated_state_diff/mod.rs:187-199`). A handler cannot observe a callee's failure and carry on (grounding note 8).
- **Pending records never persist.** Each flow ends by overwriting its pending record with the final one (F3, step 6 of `CreateAgreement`, C23). If any delivery exits, nothing persists. The only way a pending record could persist is a flow that ends without its last delivery, which no code path does; the host tests assert that every successful flow leaves only final tags (9.1). If one ever did persist, the next `Publish` would exit `AlreadyPublished` and a consumer would exit `BadRecord`, so a bug fails closed.

### 5.2 Publication

`VP` and `OUT` are written in one transaction: `OUT` in delivery 2, `VP` in delivery 6. If the signatures fail in delivery 5, or the statement has expired in delivery 4, the marker written in delivery 2 is discarded with everything else. So a marker exists exactly when a `VerifiedPayment` that names it exists (`OUT.vp_account`).

### 5.3 Consumption

`USED` (C23) and `ACT` (C26) are written in one transaction, after every check. If the action fails, for example by running out of gas in delivery 10, neither is written: no consumption marker without its action and no action without its marker (`docs/02` 9: "commit all writes in the same LEZ state transition or roll back all"; `docs/06` CON-004). Two `Consume` transactions for one agreement cannot both succeed: the second one's root sees the first one's `USED` and exits `AlreadyConsumed`. **Assumption A1:** the sequencer applies the transactions of a block one after another, each against the state the previous left. The source supports it: the block builder applies each mempool transaction to one working state in turn (`lez/sequencer/core/src/lib.rs:1547-1557`). Test CON-003 checks it on chain, and counts only a run in which both transactions landed in the same block (9.2).

## 6. Gas and fees

### 6.1 How LEZ charges (phase B and the grounding)

- Execution gas is the user cycles of every delivery, summed; `MAX_GAS_EXEC` is 10,000,000 per transaction and per block (`lez/programs/fee/core/src/market.rs:10`, `:15`; gate README). A non-zero exit pays the cycles used, a panic or out-of-gas the whole `gas_limit` (4.1).
- Storage gas is the transaction's serialized size, at most 1,000,000 bytes (`market.rs:27`; grounding note 9).
- At the idle base fees of 8 and 8, `fee = (gas_exec + gas_stor) × 8`, and the payer must hold the reserve `(gas_limit + bytes) × 8 + tip` first (standalone README, "Gas charged": the rule matched every receipt; `lez/programs/fee/core/src/assess.rs:62-79`).
- The sequencer admits a transaction only if its declared `gas_limit` fits what is left of the block's 10M (`lez/sequencer/core/src/lib.rs:110-113`).

### 6.2 Per instruction

Measured in 9.2's final run on a throwaway chain (`evidence/phase-d-standalone-2026-12-11.json`, `measured_6_2`: every successful admin and relayer send, ATT-017, and the receipts of the refusals sent on chain). Cycles are `gas_exec`; transaction bytes are `gas_stor`, which equals the dry run's wire bytes; the declared `gas_limit` is the wallet's cycles × 1.25 (6.3); the cap is 10,000,000. Revision 2's estimates, built from phase B's two-transition model (`evidence/phase-b-gate-2026-12-10.json`), were 5-7% high for `Publish`, and the small instructions and the refusal at P6 (estimated 40k-60k) came in at or below the lower bounds of their ranges.

| Instruction | Deliveries | n | Measured cycles | Declared `gas_limit` (max) | % of cap | Transaction bytes |
|---|---:|---:|---:|---:|---:|---:|
| `Publish`, 3 approvals | 6 | 26 | 1,071,548-1,082,693 | 1,353,367 | 13.5 | 1,207-1,305 |
| `Publish`, 5 approvals (ATT-017) | 6 | 1 | 1,629,819 | 2,037,274 | 20.4 | 1,428 |
| `Publish`, 5 approvals, largest ids (ATT-017) | 6 | 1 | 1,643,276 | 2,054,095 | 20.5 | 1,799 |
| `Publish` refused at P6 (`AlreadyPublished`), on chain (ATT-011) | 1 | 1 | 16,424 | not sent by the relayer (7.3) | - | 1,142 |
| `Consume` | 10 | 10 | 191,598-191,599 | 239,499 | 2.4 | 1,131-1,196 |
| `Consume` refused at C4 (`AlreadyConsumed`), on chain (CON-002) | 1 | 1 | 13,520 | not sent by the relayer | - | 1,066 |
| `RegisterSet`, n = 5 | 1 | 10 | 166,409-171,933 | 214,917 | 2.1 | 802-1,072 |
| `AllowSet` | 2 | 11 | 39,941-50,769 | 63,462 | 0.6 | 615-800 |
| `DisallowSet` | 1 | 4 | 16,838-20,745 | 25,932 | 0.3 | 550-569 |
| `SetAppPaused` | 1 | 2 | 18,153 | 22,692 | 0.2 | 538 |
| `SetConfig` | 1 | 8 | 14,074-16,578 | 20,723 | 0.2 | 563-660 |
| `SetPaused` | 1 | 7 | 14,615-15,747 | 19,684 | 0.2 | 519-538 |
| `BlockAgreement` | 1 | 1 | 13,699 | 17,124 | 0.2 | 634 |
| `CreateAgreement` | 3 | 26 | 45,870-45,882 | 57,353 | 0.6 | 861-880 |
| native transfer (`fund`) | - | 8 | 0 (declared 0) | 0 | 0 | 588 |

Every instruction stays under 25% of the cap; the largest `Publish` at its declared limit is 20.5% of it. Phase B measured 5,306,761 for 16 approvals; the cap of 5 makes that unreachable. **Assumption A2** (a small delivery costs 10,000 to 40,000 cycles) was high: a one-delivery admin transaction costs 13,699 to 20,745, a root `Read` that exits at once 5,463 (P) and 5,750 (C) (`evidence/phase-d-smoke-2026-12-11.json`), and `Consume` about 19,000 per delivery, so a small delivery costs about 5,500 to 20,000.

Storage gas: the alpha's `Publish` message is 507 bytes, with five approvals 663 and at most 1,034 (3.3, ATT-017). **Assumption A3** holds: a `Publish` transaction is 1,207 to 1,305 bytes with three approvals, 1,428 with five and 1,799 with the largest ids; a `Consume` is 1,131 to 1,196. At base fee 8 a three-approval publication costs 8.58M to 8.67M fee units, so the relayer's funding of 10^12 pays for about 1.15 × 10^5 of them (the deployment's genesis gives the admin 3 × 10^13, the sum of the two public supplies in `lez/sequencer/service/networks/local.json:21-40`, 8.2). A native transfer declares no execution gas, so its fee is its bytes × 8 (4,704 for `fund`).

### 6.3 The gas limit the relayer declares

The relayer does not pass `--gas-limit`: the wallet simulates, measures the cycles and declares `ceil(cycles × (100 + margin) / 100)` with the default 25% margin (`lez/wallet/src/lib.rs:2431-2435`, `:2683`; `lez/wallet/src/config.rs:58`), and simulates again at that limit (grounding note 7). The success path is the most expensive path of every instruction (every refusal exits earlier), so a transaction that passed simulation and meets changed state on chain can only exit sooner, never run out of gas. The relayer refuses to send when the dry run declares more than a ceiling per instruction: 3,000,000 for `Publish`, 1,000,000 for `Consume` and for every admin instruction. That means something unexpected ran. The ceiling and R10's reserve check apply to the dry run only: the wallet's send simulates again and declares its own gas, which the tools do not see before sending. It never declares 10,000,000, which would reserve 80M fee units and fit only an empty block (`lez/sequencer/core/src/lib.rs:110-113`). At the measured declared limits (6.2) a block holds seven three-approval publications or four five-approval ones (Derived from the limits; block packing was not measured); it holds at most 20 transactions of any kind (`lez/sequencer/service/networks/local.json:3`).

## 7. The relayer and admin CLIs

### 7.1 Files, keys and logs

```text
alpha/run/lez/                         0700
  bin/                                 sequencer_service, wallet, SHA256SUMS (8.1)
  registered-sets.jsonl                0600, append-only, never pruned: the "one deployment per set" ledger
                                       of every stagenet and dev deployment (7.6); outside every deployment
  <deployment>/                        0700
    deployment.json                    0600, no secrets: ports, zone id, program ids, image ids, the header
                                       readback (2.5), .bin sha256s, segment accounts, the admin's and the
                                       relayer's account ids and initial keys, policy, app_id, LEZ commit,
                                       block interval
    tx-log.jsonl                       0600, one line per transaction: time, op, agreement_id, tx hash,
                                       stage (7.5), exit code, block, fee; no secrets
    agreements.jsonl                   0600, one line per CreateAgreement: app_id, agreement_id,
                                       observer_set_id, not_after_lez_height, AGR block (7.6)
    evidence/                          0700; conflict files (R7) and `show` outputs; no secrets
  secrets/                             0700
    <deployment>/                      0700
      sequencer/                       0700; the lez_standalone.py home: config, channel_signing_key,
                                       RocksDB, sequencer.log; every file 0600
      admin-wallet/                    0700; LEE_WALLET_HOME_DIR of the admin: the admin account, which
                                       receives the genesis supply (8.2), and the deploy header and
                                       segment accounts; every file 0600. v2: P's and C's header
                                       keys here are the programs' admin keys (2.5)
      admin-wallet.first-run.txt       0600; the wallet's first output, which holds the recovery phrase
      relayer-wallet/                  0700; the relayer's own payer account only
      relayer-wallet.first-run.txt     0600
```

- **v2, where this tree lives.** For an install, the tree above is a deployment root under `<data>` (`APP` 3): `<data>/dev/lez` (kind `app-dev`) and `<data>/stagenet/lez` (kind `app-stagenet`), each with its ledger at `<root>/registered-sets.jsonl` and its binaries copied to `<root>/bin` at `init` (`--copy-binaries`). `deployment.json` gains `"programs_abi": "v2"` and `"lez_version": "0.4.1-3478211"`, and records the installed programs as `programs_build` (7.6). The admin wallet holds the admin account and the P and C header accounts: the header keys are the admin keys, in the same wallet. `alpha/run/lez` keeps the v1 layout and is used only with the v1 binaries.
- **Keys are created inside the wallet** with `wallet account new public --label …`, so no secret of ours ever appears on a command line, where any local process could read it with `ps`. The deployment's genesis funds a fresh admin account (8.2). That alone does not keep LEZ's published test keys from holding funds: LEZ v0.4.1 funds the two published test accounts, `7VDm7YRPvimbZgCzuFqCGf6RwPsTV3XY5W9DzT71oain` (10^13) and `6AtC7ekAeMXh9QgiBoUnsb69SVEnCy9DMhCy4nmJDbkh` (2 × 10^13), in the pre-genesis state of every chain, whatever the genesis actions (`lez/testnet_initial_state/src/lib.rs:14-23`, `:36-37`, `:144-166`, `:217-221`, `:266-267`; `lez/sequencer/genesis/src/lib.rs:126-127`, `:169`; measured on a fresh-key chain on 10 December). `init` therefore sweeps both into the admin right after the chain starts (8.2 step 1). Their secrets go only into a temporary wallet home that the sweep deletes; they are published, so their appearing on that wallet's command line reveals nothing.
- **The sequencer home is a secret.** It holds `channel_signing_key` (`lez/sequencer/core/src/lib.rs:71-73`), created or kept by `setup` (`lez/sequencer/service/src/setup.rs:98-101`) and self-staked at genesis when the genesis lists no founding stake (`setup.rs:111-125`), so it is the whole committee of this zone (Derived: the only staked key). A committee approval schedules upgrades of the system programs (`lez/programs/system_upgrader/core/src/lib.rs:1-4`), the clock among them (`lez/programs/clock/core/src/lib.rs:12-13`), and LEZ ships a tool that signs such an approval from `<home>/channel_signing_key` (`lez/sequencer/service/src/bin/approve_system_change.rs:1-7`). Every height check here reads that clock (V3-V4, C19, C21-C22, step 6 of `CreateAgreement`). The home therefore lives under `secrets/<deployment>/`, gets the same 0700/0600 checks as the wallets, and never goes into an evidence bundle; `sequencer.log` is copied out only through the sanitizing step of 9.4.
- **Storage is not encrypted.** The tools set `LEE_WALLET_PASSWORD` (`lez/wallet/src/lib.rs:83`) to empty, which means unencrypted storage and no prompt (`lez/wallet/src/utils.rs:13-33`), and point `LEE_WALLET_HOME_DIR` (`lib.rs:80`) at the wallet home. They create every directory 0700 and, before and after every wallet run, check that every file in the wallet home is 0600 and the directory 0700, fixing and warning when the wallet left wider modes (**Assumption A9:** the wallet's own file modes are not known). The same OS user can read every key; that is the observers' alpha gap too (`OBSERVER` 2).
- **`wallet_config.json` is written first**, with `sequencer_addr = http://127.0.0.1:<port>`, 1 s polling and a count of 120 (`lez_standalone.py wallet-config`), and, once the chain exists, `zone_id` set to the deployment's zone (8.1); the tools refuse to run the wallet if it names anything else or lacks the zone, except for `init`'s account creations, which run before the chain exists (8.2). Without the file the first wallet command contacts the public testnet (`lez/wallet/src/config.rs:74`); without `zone_id` the wallet signs for whatever zone the server on that port reports ("Unset, the sequencer's is trusted", `config.rs:41-43`; `lez/wallet/src/lib.rs:1275-1289`).
- **Nothing secret is logged.** The wallet runs with `SUPPRESS_VERBOSE_PRINTS` set, which drops its transaction dump (`lez/wallet/src/lib.rs:78`, `:1398-1400`). Its stdout and stderr are parsed in memory; the first run's output (the recovery phrase) goes only to the `first-run.txt` file; logs and `tx-log.jsonl` carry ids, hashes, codes and fees only.
- **One process per wallet home.** Each tool holds an exclusive lock on `<wallet home>/.xmr-lez.lock` for every wallet run, because two concurrent wallet processes on one account would race for its nonce.

Every command prints one JSON object (u64 values as decimal strings, `ADDENDUM` 7) and exits 0 when the requested state holds (`published`, `already_published`, `consumed`, …), 2 when LEZ or a pre-check refused (`blocked` included), 3 when the outcome is still open (`submitted`, `dropped`, `transitional`), 1 on any other error, including a sequencer that fails the identity check of 8.1 (`sequencer: unknown`). Commands that request no state: `status` exits 0 on a consistent read (its stages carry the outcome), 3 while it is `transitional`, and 1 for an unknown sequencer or an impossible record, a logged success whose record does not read back included; `registry` exits 0 also for an absent record (`record: null`) and 1 for one that does not decode; `plan` exits 0 when it printed the call, 2 when the call cannot be built, and 1 on error.

### 7.2 Driving the wallet

| Purpose | Command (from the tool) | Parsed |
|---|---|---|
| simulate | `wallet --dry-run program call --program P --message-hex H --to … --actor … --payer ACC` | the dry-run report (`fee payer`, `declared gas`, `metered cycles`, `wire bytes`, `base fees`, `fee at head`, `reserve at head`, `signer authority`, `action: applies` or the revert reason; printed by `lez/wallet/src/fees.rs:126-147` from the report built at `lez/wallet/src/lib.rs:2737-2770`) |
| send | the same without `--dry-run` | `Transaction hash is <hash>` (`lib.rs:1395`), read as the wallet's output streams: the wallet prints it and then waits for inclusion before it exits (`lib.rs:1391-1402`; `lez/wallet/src/cli/programs/program.rs:75-78`); a simulated revert stops before sending with "…reverts when simulated and would still pay its fee, so it was not sent: <reason>" (`lib.rs:205-211`, `:2439-2442`) |
| deploy | `wallet program-loader deploy --elf X.bin --header H --segments S… [--immutable] --payer ADMIN` | "Program deployed. Header account id: …" (`lez/wallet/src/cli/programs/program_loader.rs:75-120`, `:224`) |
| create account | `wallet account new public --label L` | the account id and its initial key, the 66 hex digits of "With initial key <hex>" (`lez/wallet/src/cli/account.rs:188-189`; the 33-byte `SigningKeyState`, `lee/state_machine/core/src/signing_key.rs:41-48`); the key is public and goes into `deployment.json` |
| fund | `wallet auth-transfer send --from ADMIN --to-initial-key K --amount N`, run in the admin's wallet home | the transaction hash (`lez/wallet/src/cli/programs/native_token_transfer.rs:14-45`); then `getAccountBalance` must show the amount. A sender whose balance is below the amount gets no dry-run report and no transaction: the wallet's own pre-check exits 1 with "Can not pay for operation" (`lez/wallet/src/program_facades/native_token_transfer/mod.rs:84-93`; text at `lez/wallet/src/lib.rs:180`), which the tools report as `refused_locally`, `PayerUnderfunded`. A balance of at least the amount passes that pre-check even when it cannot also pay the fee |

**A recipient is named by its initial key**, never by `--to`, whenever its key lives in another wallet home, which is every funding here (the relayer, extra test payers). `--to Public/<id>` becomes an actor without a signature (`lez/wallet/src/cli/mod.rs:184-192`, `:230-235`, `:439`), for which the wallet attaches admission evidence only from a key it holds itself (`lez/wallet/src/account_manager.rs:1104-1122`); an account that does not exist yet then has none (`:343-349`, `:698-711`), the credit's delivery fails `UnadmittedPublicActor` (`lee/state_machine/core/src/execution_state.rs:1242-1261`), and the wallet refuses to send the reverting simulation (`lez/wallet/src/lib.rs:2439-2447`). `--to-initial-key` carries the key as evidence; it is documented "for a public account that has not been used yet" (`native_token_transfer.rs:38-41`), and LEZ's own tests draw the same line (`integration_tests/tests/native_transfer/public.rs:108-166`).

The exit code is parsed from the revert reason with the pattern `non-zero code (\d+)` (`lee/state_machine/src/error.rs:51`) and named from the table in 4.1. Any other revert reason (`UndeclaredActor`, `UnadmittedPublicActor`, `OutOfGas`, a panic) is reported as `lez_error` with its text: it means a tool or program bug, never an expected refusal. **The wallet's own exit status is never trusted for a public call**: after inclusion it does not read the receipt of a public transaction (`lez/wallet/src/lib.rs:1406-1440`), so a public revert after inclusion looks like success. The wallet also stops waiting after a fixed number of polls, whatever the blocks (standalone README, "Wallet polling gotcha"), so its timeout is not a failure either. The tools take the hash from its first line as soon as it prints, log `submitted` then (R11), then poll `getTransaction` and read `getTransactionReceipt` themselves; a wallet failure after the hash printed is followed from the hash. A crash between the send and the hash's printing still leaves nothing logged. **Assumption A10:** these output strings are stable at the pinned v0.4.1; the client's parser has fixture tests built from the outputs recorded in the standalone README.

### 7.3 `xmr-lez-relayer`

The relayer is untrusted transport (`docs/02` 2): it can delay or drop, but it cannot change a statement (the hash binds it) or invent approvals. Anyone with a funded account can do what it does (`plan`).

```text
xmr-lez-relayer --deployment DIR publish  --package attestation.json
xmr-lez-relayer --deployment DIR consume  --package attestation.json [--action-reference HEX]
xmr-lez-relayer --deployment DIR status   --app-id ID --agreement-id HEX
xmr-lez-relayer --deployment DIR registry (--app-id ID | --set-id HEX)
xmr-lez-relayer --deployment DIR plan     (publish | consume) --package attestation.json [--action-reference HEX]
common: [--expiry-margin BLOCKS (default 3)] [--wait-blocks N (default 60)]
```

**v2:** `consume` builds the v2 `Consume` with the deployment's P id as `attest_program`; `publish` is unchanged. The relayer refuses a deployment without `programs_abi: "v2"`.

**`publish`**, in this order, except that R9 is checked right after R2. R1 to R10 send nothing and cost nothing; only R11 sends, and only a sent transaction pays a fee.

- R1. Load `deployment.json`; the sequencer must pass the identity check of 8.1 (its process owns the listening port and `getZoneId` is the deployment's zone) and answer `checkHealth` (`lez/sequencer/service/rpc/src/lib.rs:61`). A failed identity check stops the command with `sequencer: unknown`.
- R2. Read the coordinator's package (`OBSERVER` 6 step 7) with the alpha's strict JSON rules (`ADDENDUM` 7; `crates/xmr-pilot-json`): `format` must be `xmr-attestation-package/v1-alpha`. Hex-decode `statement_bytes`, `Statement::decode` them, recompute the hash, and require it to equal `statement_hash` and every approval envelope's `statement_hash`, and the package's `observer_set_id` to equal the statement's and every envelope's. The `statement` object must encode to the same bytes. One exception to the strict rules: `created_at` is accepted as a JSON integer, because the coordinator writes it so (`crates/xmr-coordinator/src/main.rs:537`) and the real stagenet package has it in that form; it is not used (7.4). Any failure: `BadPackage`, nothing sent.
- R3. The deployment's policy (P4's check), else that code.
- R4. Read `APP` for the statement's `app_id` (`getAccountView`). Absent, paused, or without the statement's set: refuse with `SetNotAllowed` or `Paused`. The registry the relayer checks against is the one P will use, read from LEZ, never a local file.
- R5. Check each approval alone: its observer is in the registry and its signature verifies over the hash (`bip340::verify`). Sort the valid ones by `observer_id` bytes, keep the first t, and run `verify_approvals` on that selection, which must return t. Fewer than t valid: refuse `BelowThreshold`. Invalid envelopes are listed in the output and never submitted (`docs/02` 8.2: "submit exactly three valid approvals"; `docs/06` ATT-006).
- R6. **Expiry before submitting** (gate rule 4): read `getLastBlockId` = N (`rpc/src/lib.rs:79`); the earliest block this transaction can land in is N + 1; refuse `Expired` unless N + 1 + margin ≤ `not_after_lez_height`, computed in `u128` so that 2^64−1 never wraps.
- R7. Read `VP`. Present with the same hash: return `already_published` with the record, send nothing (`docs/02` 8.2: "treat the original publication as the result"). Present with another hash: refuse `AlreadyPublished` and assemble the equivocation evidence (`docs/02` 10.2; `docs/06` ATT-012). `VP` holds only the hash, so the published statement and approvals are taken from the publication transaction: from `getTransaction` with the hash in `tx-log.jsonl` if this relayer sent it (`rpc/src/lib.rs:85-89`), otherwise from the public transactions of `getBlock(VP.published_at_lez_height)` (`rpc/src/lib.rs:69-70`; a block body carries its transactions, `lez/common/src/block.rs`, `BlockBody`), scanning the adjacent blocks too if it is not there (which would contradict the Derived reading of V3 that ATT-001 checks). Inside a transaction's Borsh bytes the relayer finds the `Publish` message by trying, at each offset, to decode an `AttestMsg::Publish` whose statement hashes to `VP.statement_hash`; the hash rules out a false match, so the client needs no parser for LEZ's transaction layout. It verifies both sides' approvals against the registry and writes `<deployment>/evidence/conflict-<agreement_id>.json`: both statements, both approval lists, which approvals verify, and the observers whose valid signatures are on both hashes. With `2t > n` (`ADDENDUM` 5.1) two quorums always share an observer, so the file holds at least one such pair whenever both sides reached the threshold; if no publication transaction is found, the file says so and holds only the package's side.
- R8. Read `OUT`. Present (2.4 item 4): refuse `OutputAlreadyAttested`, naming the `VP` account it points to.
- R9. Checked right after R2, before R3 to R8 can refuse: if `tx-log.jsonl` holds an earlier `Publish` for this agreement in stage `submitted` or `included`, go to R12 with that hash first. A crashed relayer therefore never sends twice blindly (`docs/06` LIVE-008), and the outcome of what it sent is read even if, say, the app was paused since. If the logged transaction carried another statement for the same agreement and `VP` holds that statement's hash, its outcome is reported under `resumed_transaction` and the run continues at R3, where R7 refuses this package `AlreadyPublished`; without this rule R13 could never hold for this package, and the open entry would be followed on every run.
- R10. Build `Publish { statement, approvals }` (3.1) and the actor list (3.4). Dry-run it. A revert: report its code and name, send nothing. A declared gas above the ceiling (6.3): refuse. A payer balance (`getAccountBalance`, `rpc/src/lib.rs:82`) under twice the reserve: refuse `PayerUnderfunded`.
- R11. Re-run the identity check of 8.1, requiring the same pid as R1 (on failure nothing is sent). Send it (same arguments) and record `submitted` with the hash as soon as the wallet prints it, before the wallet has waited for inclusion (7.2).
- R12. Poll `getTransaction(hash)` (`rpc/src/lib.rs:85-89`) until it returns a block id, at most `--wait-blocks` blocks: `included`. Never included: `dropped` (the sequencer screens out a transaction whose payer cannot cover the reserve, grounding note 9); the next run starts again at R7.
- R13. Read `getTransactionReceipt(hash)` (`rpc/src/lib.rs:92-96`). Then read `VP`: present with the hash, `published` (with `published_at_lez_height`, the block and the fee). `success: false` and `VP` present with the hash: `already_published` (another submission won). `success: false` otherwise: `reverted`, and simulate once more to report the probable code, labelled as learned after the fact.

**`consume`**: K1 load, as R1; K2 read the package's statement as in R2; then the deployment's policy, as R3 (C checks it at C2, before its replay check); K3 read `USED` and `ACT` together (consistent reads, 2.4 item 4): `USED` holds the blocked tag `0x26`, return `blocked` (`AgreementBlocked`, nothing sent); both present with the hash, return `already_consumed`; exactly one present, retry as `transitional`, and `lez_error` only if it persists at a stable height (5.3 makes it impossible in one state); K4 read `CFG`, `AGR` and `VP` and run C8 to C19 locally, naming the first differing field for `AgreementMismatch`; the action reference is `AGR.action_reference`, and an `--action-reference` that differs is refused `ActionMismatch` without sending; K5 expiry as R6; K6, like R9 and likewise checked right after K2, before K3 to K5 can refuse: if `tx-log.jsonl` holds an earlier `Consume` for this agreement in stage `submitted` or `included`, go to R12 with that hash first, so a crashed relayer never sends a second consume blindly (`docs/06` LIVE-008), with R9's rule for a logged transaction that carried another statement (`USED` and `ACT` holding that statement's hash; K3 then refuses `AlreadyConsumed`); then dry run, send, poll and receipt as R10 to R13, with `consumed` only when `USED` (tag `0x24`) and `ACT` both read back with the statement hash, `already_consumed` for `success: false` when they do, and `reverted` otherwise.

**`status`** reads `VP`, `OUT`, `AGR`, `USED`, `ACT`, `APP` and `CFG` for one agreement as one consistent read (2.4 item 4), decodes them, adds the current height and the latest `tx-log.jsonl` entries, and reports the stages of 7.5, `blocked` included. `OUT`'s key is not on its command line and `VP` holds only the hash, so `status` takes the key from the publication transaction, found as R7 finds it (the logged `Publish` hash, else `getBlock` at `VP.published_at_lez_height` and the blocks next to it); if none is found, `OUT` is reported as not read. **`registry`** decodes `SET` or `APP`. These are `docs/02` 12's `get_verified_payment`, `get_registry` and `get_consumption`.

**`plan`** prints, without sending, the message hex, the seeds, the account ids and the exact `wallet program call` argument list (no payer), so that anyone can submit with any funded account: the alternate and direct submission path of LEZ-307 and `docs/06` LIVE-001. It runs R1 and R2 and reads LEZ, because R5 needs the registry stored in `APP` and a consume needs `AGR.action_reference` unless `--action-reference` gives it (absent `AGR` without it: `NoAgreement`). The other pre-checks are listed in its output and do not stop it. It never runs the wallet and never writes `tx-log.jsonl`.

### 7.4 From the coordinator's package to `Publish`

| Package field (`OBSERVER` 6 step 7) | Becomes |
|---|---|
| `statement_bytes` (hex) | `Publish.statement`, the exact bytes; the `statement` object is only cross-checked (R2) |
| `statement_hash` | nothing: P recomputes it (P7); the relayer only checks it (R2) |
| `observer_set_id`, `threshold` | nothing: P uses the statement's set id and the registry stored in `APP` |
| `approvals[]` `{observer_id, observer_set_id, statement_hash, signature}` | the t selected by R5, each as `WireApproval { observer_id, signature }`, in ascending `observer_id` order |
| `observer_replies`, `verified_approvals`, `notice`, `created_at` | nothing |

The real stagenet package has five approvals (`evidence/phase-c-stagenet-attestation-2026-12-10.json`); the relayer submits observers 1, 2 and 3 from it. A relayer that reorders approvals changes nothing (`docs/06` ATT-013): P counts every supplied approval and stores only the count.

### 7.5 Readback and what counts as success (LEZ-308)

| Stage | Means | Shown as |
|---|---|---|
| `not_submitted` | nothing sent | "not published yet"; for the consume side "not consumed yet" |
| `refused_locally` (code) | a pre-check refused (R2 to R10, K3 to K5); no fee | "refused before sending: <name>" |
| `blocked` | `USED` holds the admin's block (4.6); this agreement will never be consumed | "blocked by the operator after review; will not be consumed" |
| `refused_in_simulation` (code) | the wallet's simulation reverted; no fee | "LEZ would refuse: <name>" |
| `submitted` (hash) | `sendTransaction` returned a hash. It only passed a stateless check; nothing was executed (`lez/sequencer/actors/rpc_server/src/actor/service.rs:40-70`). | "sent, not confirmed" |
| `included` (block) | in a block; outcome not read yet | "in block N, checking" |
| `reverted` (block, fee, probable code) | receipt `success: false` | "LEZ refused it in block N; fee paid" |
| `dropped` | not in a block after the wait | "not picked up; will retry" |
| `published` / `consumed` | the record read back from the sequencer's state with the expected statement hash (`VP`; `USED` and `ACT`) | "accepted by LEZ (one sequencer on this computer), block N" |
| `already_published` / `already_consumed` | the record was already there with this statement's hash (R7, K3, R13) | "already accepted by LEZ (one sequencer on this computer)" |
| `applied` / `already_applied` | an admin instruction's record read back with the requested value, written now or already there | as `published` and `already_published` |
| `transitional` | the records read are not consistent yet (2.4 item 4) | "blocks are landing; reading again" |
| `lez_error` | an unexpected revert reason or a record that cannot be (7.2, 2.4 item 4) | "LEZ answered something impossible" |
| `unknown` | the sequencer failed the identity check of 8.1 | "sequencer: unknown" |
| `error` | the wallet could not run, an RPC call failed or no hash was printed | "error" |

**0.2.0 (the app ships for Linux too).** Every copy of the two "accepted" texts says "this computer", as the table above: the view's own (`basecamp/src/qml/alpha.js`); the pilot's (`crates/xmr-pilot/src/wording.rs`, `ACCEPTED` and `ALREADY_ACCEPTED`), which fills in `shown_as` in its state, so the agreement, publish and consume lines read "this computer"; and, since round 4, the tools' own command-line `shown_as` (the relayer, `crates/xmr-lez-relayer/src/common.rs`, and `xmr-lez-client`, `crates/xmr-lez-client/src/submit.rs`). The pilot still never copies a tool's `shown_as` (`crates/xmr-pilot/src/lez.rs`). "this Mac" is left only in the v1 tools of the tag `v1-alpha` and in their outputs recorded on 11 December (`evidence/phase-d-*.json`, and the pilot's test fixtures from those runs in `crates/xmr-pilot/tests/fixtures/lez/live/`).

Only `published` and `consumed` (and their `already_` forms), which come from reading the record back, are success. A transport acceptance, a hash, an inclusion or a receipt alone is not (`docs/06` CON-012; `docs/02` 12). Readback counts only from a sequencer that passed the identity check of 8.1, at the start of the run and again, with the same pid, before each send, before `dropped` is logged and after each readback, before any final stage; otherwise every stage shows as unknown, nothing counts as success, nothing final is logged and the transaction stays resumable. There are no events to subscribe to on the sequencer (`rpc/src/lib.rs`; grounding note 10), so the app polls `status`. **Assumption A6:** a standalone block is not reverted once produced (`finality_depth` 35 in `local.json:17` was not traced; `lez/sequencer/core/src/lib.rs:1297` mentions block reverts); `status` reports how many blocks deep each record's transaction is.

### 7.6 `xmr-lez-admin`

The admin tool holds the one admin key on this Mac. Each command reads back the record it wrote and prints it. Every command starts with R1's identity check (8.1).

```text
xmr-lez-admin init           --deployment NAME --port P [--block-interval 15s] [--kind stagenet|dev|throwaway]
xmr-lez-admin build-programs --deployment NAME              # needs the header ids: run after init
xmr-lez-admin deploy         --deployment NAME [--immutable]          # required for kind stagenet
xmr-lez-admin fund           --deployment NAME --initial-key HEX --amount N   # from the admin account
xmr-lez-admin register-set   --deployment NAME --observers FILE      # threshold, set_epoch, observers
xmr-lez-admin allow-set      --deployment NAME --app-id ID --set-id HEX
xmr-lez-admin disallow-set   --deployment NAME --app-id ID --set-id HEX [--emergency]
xmr-lez-admin pause-app | unpause-app        --deployment NAME --app-id ID
xmr-lez-admin consumer-config --deployment NAME --app-id ID --allowed-set HEX… --min-threshold T
                              --max-amount ATOMIC [--emergency]
xmr-lez-admin consumer-pause | consumer-unpause --deployment NAME --app-id ID [--reason TEXT]
xmr-lez-admin create-agreement --deployment NAME --coordinator-data DIR --agreement HEX [--beneficiary ACCOUNT]
xmr-lez-admin block-agreement  --deployment NAME --app-id ID --agreement HEX --reason TEXT
xmr-lez-admin show           --deployment NAME [--app-id ID]
```

**v2 commands** (`DESIGN` 2.3; the tool carries only v2, RS M5):

```text
xmr-lez-admin init --deployment NAME --kind app-dev|app-stagenet --root R --port P --policy POLICY
                   --block-interval I --bin-dir D --copy-binaries
xmr-lez-admin install-programs --deployment NAME --from DIR      # replaces build-programs
xmr-lez-admin deploy --deployment NAME --immutable                # --immutable required for every kind
(register-set, allow-set, consumer-config, consumer-unpause, show and the rest as above, with --root R)
```

- **Every command requires `programs_abi: "v2"`** in `deployment.json` and refuses anything else, an absent field included (fail closed). `build-programs` is gone.
- **`init`** runs the sequencer through the Rust standalone module (no `python3`, no alpha folder), copies `sequencer_service` and `wallet` from `--bin-dir` into the deployment (`--copy-binaries`, which the pilot always passes) and records their sha256s, and writes `programs_abi` and `lez_version`. **Its sweep refuses a beaten race (RS M2):** it compares each published test account's balance before the sweep with its `initial_balance`, and the admin's rise with the swept sum; any difference ends `init` with `InitIncomplete`. The package's LEZ build also removes the two accounts' funding (a patch), so on an install's chain there is normally nothing to sweep.
- **Kinds `app-dev` and `app-stagenet`.** Both take an absolute `--root` (never under `run/`), keep their ledger at `<root>/registered-sets.jsonl`, refuse test keys, accept only ports outside 18800-18899 and refuse 18840-18849 by name. `app-dev` takes only policy `development`, `app-stagenet` only `stage-a`. Kinds `stagenet` and `dev` (root `run/lez`) are v1 and exist only in the frozen v1 tools.
- **`install-programs --from DIR`** reads `DIR/MANIFEST.json`; for each `.bin` checks its sha256 against the manifest **and** its image id against the constants compiled into the tool (`expected_images.rs`, 2.5; RS H1), checks the v2 mark and that its policy byte equals the deployment's policy, computes the user ELF length and segment count with the checks `build-programs` used, and writes `programs_build` exactly as `build-programs` did, so `deploy` changes only as below.
- **`deploy`** requires `--immutable` for every v2 kind (D7), skips v1's "C was built for another P" check (C no longer carries P), and its readback requires `immutable = true` and the image id in `expected_images.rs`.
- **`register-set`** compiles in its test-key list, generated at build time from `vectors/*.json`, the unit tests' fixed secrets and LEZ's published keys; nothing is read from `alpha/vectors` at run time.
- **`consumer-config`** sends the deployment's P id in `SetConfig` (`attest_program`). Before the first `SetConfig` for an app it reads P's header on chain and requires `immutable` and the compiled-in image id, else refuses: it binds only a verified P (RS H1).
- **`create-agreement`** also checks that `CFG.attest_program` equals the deployment's P.
- **The printed `CFG`** (`show`, `consumer-config`, `consumer-pause`, `consumer-unpause`) includes `attest_program`, in base58 (`rjson.rs` `cfg`).
- **The usage text** lists the kinds `stagenet`, `dev`, `app-dev`, `app-stagenet` and `throwaway`. `--root` is for `throwaway` (under `$TMPDIR`, `/tmp`, `/private/tmp` or `/private/var/folders`; **0.2.1:** the usage text now names all four, as `layout::temp_roots` accepts them and the admin tool's README lists them), `app-dev` and `app-stagenet` (absolute, never under `alpha/run`). `stagenet` and `dev` take no `--root`: they live in `<alpha>/run/lez` and need `--alpha DIR` or `$XMR_ALPHA_DIR`, with no default (`main.rs` `USAGE`).
- **Admin instructions** are sent with `<H>@<H>:sign` (H = P or C, signed by H's header key in the admin wallet) and the admin account as payer (3.4).

Local checks before any admin transaction (revision 3; v1, and v2 unless the list above changes them):

- **`deploy`** refuses a deployment of kind `stagenet` without `--immutable`. It creates the segment accounts itself, after `build-programs`: it decodes each `.bin`, takes its user ELF, computes `ceil(len / 98,304)` (`segment_count`, `lee/program_loader/src/lib.rs:138-141`; 96 KiB is a client-side chunk size, `:21-24`), creates exactly that many fresh accounts in the admin wallet, passes them in order and records them in `deployment.json`. The wallet refuses any other count before uploading anything (`CountMismatch`, `lee/program_loader/src/lib.rs:194-204`; `lez/wallet/src/program_facades/program_loader.rs:171-181`). After a deploy that failed part-way it creates a fresh set of exactly that size (8.2 step 3). Then it reads both headers back and checks them (2.5).
- **`register-set`** builds the registry with `Registry::new` and requires its id to equal the observers' configured `observer_set_id`. On a deployment of kind `stagenet` or `dev` it refuses any public key that appears in `alpha/vectors/*.json` or comes from the unit tests' fixed secrets, so test-vector keys never reach a deployment with real agreements (`ADDENDUM` 8); on kind `throwaway` it accepts **only** such keys, so a real set can never be registered on a throwaway chain. Each set is registered on one deployment only (`ADDENDUM` 8): `alpha/run/lez/registered-sets.jsonl` (7.1) holds one line per registration on a `stagenet` or `dev` deployment (set id, deployment name, zone id, P's and C's program ids, time), lines are only ever appended, and deleting or re-initializing a deployment never removes them. `register-set` refuses a set id that the ledger lists for another zone; a second deployment with the same observers needs a new `set_epoch`. It holds an exclusive lock on `alpha/run/lez/.xmr-lez.lock` from the ledger check until the send's outcome is known, and appends its line before the send, so a line means the set may be registered on that zone.
- **`disallow-set`** and a **`consumer-config`** that drops a set list the agreements the change would strand (4.4), from `<deployment>/agreements.jsonl` and a consistent read of their `VP` and `USED`: for `disallow-set`, every agreement bound to the set that is not expired (`not_after_lez_height` ≥ the next height) and has no `VP`, except one whose `USED` holds the admin's block (it can never be consumed anyway); for `consumer-config`, every such agreement with no `USED`, with or without a `VP` (an unpublished one can still be published, but C9 would refuse its consumption). If the list is not empty they refuse unless `--emergency` is given, and print it either way.
- **`consumer-config`** refuses an allowed set that P has no `SET` for, or whose registered threshold is below `--min-threshold` (that set's publications could never be consumed). It never sends a pause flag: `SetConfig` keeps the stored one, and the first `SetConfig` for an app creates `CFG` paused (4.6), so a new configuration opens only with an explicit `consumer-unpause`. It prints the stored flag.
- **`create-agreement`** reads the coordinator's agreement record and refuses unless it shows the agreement was never bootstrapped (`bootstrap` empty) and has no candidate. That alone cannot prove that no payment was made: the coordinator's `create` returns the recipient address to its caller (`create_reply`, `crates/xmr-coordinator/src/main.rs:356`), and a payment needs nothing else. The address is therefore held back by the coordinator itself: with `lez_agreement_required` (section 1), `create` omits it, and `address` and `bootstrap` refuse until `agreements/<id>/lez-agreement.json` exists; `create-agreement` writes that file (the deployment's name and zone id, C's program id, the `AGR` block and `created_at_lez_height`) only after `AGR` reads back. The option is off by default, so the coordinator also marks each agreement record it wrote with the option on with `"address_withheld": true` (`create_record`, `crates/xmr-coordinator/src/main.rs:336`), and `create-agreement` refuses any record without it (`AddressNotWithheld`). So the address of an agreement that `create-agreement` accepts does not leave the coordinator's commands before the agreement exists on LEZ (`ADDENDUM` 8; `docs/02` 4.1). The coordinator's agreement record still holds it, because `bootstrap` needs it; the gate keeps the tools' order right, and is no defence against this user's own processes (10.2). LEZ itself can enforce only "before publication" (C19). `create-agreement` also reads `CFG` and refuses an agreement that consumption would refuse anyway: no configuration, a set the consumer does not allow, or an amount above the cap. C does not repeat these checks at creation; `Consume` makes them (C8, C9). Each created agreement is appended to `<deployment>/agreements.jsonl`.
- **`block-agreement`** requires `--reason`, records it in `tx-log.jsonl`, and refuses an agreement whose `USED` already holds a consumption (it would exit `AlreadyConsumed` anyway).
- **`fund`** sends from the admin account to the account named by its initial key (7.2) and waits for `getAccountBalance` to show the amount.
- Every admin command that sends an instruction runs the same dry run, gas ceiling, send, poll, receipt and readback steps as the relayer (R10 to R13), with the admin account paying. Two exceptions: `deploy`, whose `wallet program-loader deploy` sends its n + 1 transactions itself, so the tool follows each one's inclusion and receipt and then reads the headers back (2.5); and the sweep of 8.2 step 1, which leaves no reserve behind by design, so R10's twice-the-reserve rule is replaced there by a dry run of the swept amount that must not revert and must hold the same reserve.

## 8. The standalone deployment and the Basecamp app

### 8.1 One sequencer on this computer

The stagenet deployment, `alpha/run/lez/stagenet`, is one standalone sequencer (Bedrock mocked, `lez/sequencer/service/Cargo.toml:81-82`), in-process build, RPC on 127.0.0.1:18840 and ops on 18841 (`lez_standalone.py`: gossip off, ops server on loopback). Its RPC has no caller authentication (`lez/sequencer/service/src/start.rs:62`), so it stays on loopback. Block interval: the default 15 s (`lez/sequencer/service/networks/local.json:5`), LEZ's own default; 2 s was tested on a throwaway home and must stay below `posting_timeout`, 25 s (`lez/sequencer/core/src/config.rs:240-253`) (open question 2). A home is a chain: restarting it resumes the stored chain, and a new home is a new zone with a random genesis salt (`lez/sequencer/service/src/setup.rs:91-93`). Losing the home loses every record and resets heights to 1, so the deployment's `not_after_lez_height` values (100,000,000 in the coordinator's stagenet configuration) mean "on this chain". The home is `secrets/<deployment>/sequencer/` (7.1).

**Which process answers on the port.** Any local process, another OS user's included, can bind 127.0.0.1:18840 and 18841 while the sequencer is down, and before phase D `lez_standalone.py start` returned success on the first `checkHealth` and `/health` answers from those ports, checking only that its own child had not exited yet (`start` is now `cmd_start`, `alpha/lez/standalone/lez_standalone.py:259-300`). Such a listener could serve forged `VP`, `USED` and `ACT` views. The observers defend the same port squatting for their wallet RPC with pinned TLS (`OBSERVER` 2); the sequencer's RPC is plain HTTP, so the defence here is to tie the port to our process:

1. `init` reads `getZoneId` (`lez/sequencer/service/rpc/src/lib.rs:157-159`) once the chain exists and stores it in `deployment.json`. The zone is SHA-256 of the channel id and the genesis hash (`lez/sequencer/service/protocol/src/lib.rs:25-30`), so it also pins the genesis. It is written as `zone_id` into every `wallet_config.json` (7.1), so the wallets sign for this zone whatever answers on the port.
2. `start` (a phase D change to `lez_standalone.py`) refuses when anything accepts a connection on P or P+1 before it spawns the sequencer (`refuse_taken_ports`, `lez_standalone.py:110`).
3. After `start`, and at the start of every tool run and of every `xmr-pilot` poll, the client takes the pid from `sequencer.pid`, requires `our_process()` to vouch for it (a `sequencer_service` whose command line has an argument equal to this home, `vouches_for` and `our_process`, `lez_standalone.py:197-211`; the client's `identity::vouches_for` applies the same rule) and its owner to be this user, requires that pid to own both listeners (`lsof -a -p <pid> -iTCP:<P> -sTCP:LISTEN`, the same for P+1), and then requires `getZoneId` to equal `deployment.json`. Because such a listener can appear in the middle of a run, the tools repeat the check, requiring the same pid, before each send, before `dropped` is logged, after each readback before any final stage (7.5), and before the admin tool writes its files.

Any failure reports `sequencer: unknown`: the tools send nothing, and the app shows no stage as success (7.5). The zone id is public, so comparing it catches a wrong home on the port, not a deliberate impostor; owning the listening socket is what an impostor cannot fake while our process holds it. Processes of this OS user can still do anything (10.2).

**v2 (0.2.0).**

- **The binaries come from the package** (LEZ v0.4.1 `3478211`, in-process variant, built in Nix with LEZ's published test accounts unfunded and a RocksDB WAL cap, and without rapidsnark) and are copied into each deployment at `init` (`<root>/bin`, sha256s in `deployment.json`). An upgrade of the app, which replaces the plugin folder, never changes a chain's binaries. Before it starts a chain's sequencer, the pilot checks both copies against the sha256s the chain recorded at `init` (`SequencerDeployment::check_binaries`) and refuses a chain whose copies differ. **Corrected in revision 5 (0.2.1-D16):** revision 4 said the pilot also refuses copies that are not on a compiled-in list of accepted builds (RS L2). No such list exists. RS L2 was accepted in part in 0.2.0's design, but not built; it is not in 0.2.1 (`DESIGN-0.2.1` 4.2), and it is queued with a way to mark a build vulnerable, for when a LEZ build must be retired. The file it guards against, one planted in `<root>/bin` together with its recorded hash, needs a writer with this OS user's rights, which 10.2 leaves out of scope. So a chain made by 0.2.0 keeps running on its 0.2.0 copies after an upgrade to 0.2.1.
- **The WAL bound.** Patch `nix/lez/patches/0002-wal-cap.patch` sets RocksDB's `max_total_wal_size` to 64 MiB (`MAX_TOTAL_WAL_SIZE`; the database's `OPTIONS` file shows `max_total_wal_size=67108864`). Unpatched, the setting is 0, and RocksDB's implicit cap is about 3.6 GiB. The limit triggers a flush and is not a hard ceiling. So the stated bound is the setting plus one write burst: **a WAL under 80 MB.** Over 20 minutes of a 2 s chain, the patched WAL peaked at 68.77 MB. The unpatched WAL reached 1.09 GB and was still growing.
- **The info log cap.** Patch `nix/lez/patches/0003-info-log-cap.patch` sets `keep_log_file_num` = 3 and `max_log_file_size` = 8 MiB on the sequencer's RocksDB database (`Database::new`, the only database the sequencer opens), so its info logs stay under about 24 MiB. The database's `OPTIONS` file shows `keep_log_file_num=3` and `max_log_file_size=8388608`. Unpatched, the info `LOG` grew by about 4.5 MB per hour without bound, and RocksDB kept up to 1,000 old files. RocksDB starts a new `LOG` at every open; with the cap, 5 restarts held the count at 3. The storage test `a_new_database_caps_its_info_log` checks the `OPTIONS` file, as 0002's test does.
- **No rapidsnark.** LEZ reaches `rust-rapidsnark` 0.1.3 only through `logos-blockchain-circuits-prover`, which enables static linking. The vendored crate is patched (`nix/lez/patches/vendor/rust-rapidsnark-0.1.3/0001-no-native-rapidsnark.patch`): its build script links no native library, and its five `groth16_*` calls return an error and never abort. So `sequencer_service` and `wallet` link no rapidsnark, no ffiasm field code and no GMP (0 `__gmp*` symbols; 116 before), and they carry no rapidsnark rpath. A standalone chain with this build still makes blocks every 2 s. If LEZ's PoC/PoL proving were ever called, it would fail with "rapidsnark is not linked in this build". The package's `THIRD-PARTY-NOTICES.txt` needs no rapidsnark entry.
- **0.2.1: no RISC Zero proving data (0.2.1-D15-A).** Two crates.io crates, `risc0-circuit-recursion-zkrs` and `risc0-circuit-recursion-control-zkrs` 4.1.0, embed RISC Zero's recursion programs, about 38 MiB of each binary's constants; only local proving reads them. Two vendor patches (`nix/lez/patches/vendor/<crate>-4.1.0/0001-empty-zkr-table.patch`) give both an empty table, and a third (`risc0-zkvm-3.1.0/0001-no-local-proving.patch`) makes `risc0-zkvm`'s local prover return an error before it would use them. `nix/lez.nix` applies them through the vendored crates. LEZ's source patches, its features, `Cargo.lock`, `RISC0_SKIP_BUILD_KERNELS` and the prover stubs (`nix/lez/prover_stubs.c`) do not change; a test shows that no path reaches the stubs. The sequencer still executes the programs in process; nothing in the app proves.
  - **Effect** (darwin-arm64, spike S-LEZ, confirmed by the build, task N2): `sequencer_service` 80.0 → 39.8 MiB, `wallet` 55.3 → 15.1 MiB, the platform `.lgx` 122.8 → 48.4 MiB with 0.2.0's other files (48.9 MiB, 51.2 MB, for the whole 0.2.1 package built on 17 December 2026), so each mode's copy is about 55 MiB instead of 135 MiB (CI: darwin-arm64 48.9 MiB, linux-aarch64 53.4 MiB, linux-x86_64 56.6 MiB; 0.2.0: 122.8, 126.9, 130.1 MiB).
  - The LEZ integration suite (57 of 57), `.#lez.tests.storage` (61 of 61) and `.#lez.tests.testnet-initial-state` (8 of 8) pass on the patched build, and the dev end-to-end run passes 12 of 12.
  - **A proving call** through the sequencer or the wallet exits non-zero with an error text, where 0.2.0's aborted (SIGABRT).
  - The patches pin `risc0-zkvm` 3.1.0 and the two crates at 4.1.0; a LEZ version that moves them needs them rebased.
  - Chains made by 0.2.0 keep their 0.2.0 copies; new chains copy the new pair.
- **0.2.1: reproducible darwin binaries (0.2.1-D19).** On darwin, LEZ's link goes through a wrapper (`nix/lez/oso-link.sh`) that adds `-Wl,-oso_prefix,$NIX_BUILD_TOP/`, so no build folder is recorded in the binaries. The wrapper is a store path, so LEZ's RUSTFLAGS stay one constant string and the dependencies' build is reused. A local rebuild gives bit-identical `sequencer_service` and `wallet` (`nix build .#lez.sequencer --rebuild` still reports a difference, but only in crane's `target.tar.zst`, intermediate artifacts that are never shipped). A local rebuild without the wrapper was bit-identical too, so whether the wrapper is what removed 0.2.0's difference between CI's darwin binaries and a local build (their LC_UUID, RC1 of 0.2.0) stays open; but the difference is gone: CI's darwin build of afae6cf equals a local build: the `lez` output's narHash `sha256-z6dTHCnq…KFg=`, the packaged `sequencer_service` `fd437740…2ee2` and `wallet` `ff2cae98…ddc1`, and the whole darwin `.lgx` `992a8875…dbdd9` (CI1).
- **No Python.** `start`, `stop`, `status`, `health`, `setup` and `wallet-config` are the Rust standalone module (`crates/xmr-lez-standalone`), with the same rules as `lez_standalone.py`: the taken-port refusal of item 2 and the vouching of item 3.
- **Linux identity check.** On Linux, the vouched pid's command line, its owner and its listeners come from `/proc` (`<pid>/cmdline`, the `Uid:` line of `<pid>/status`, the socket inodes of `<pid>/fd` matched against the LISTEN rows of `net/tcp` and `net/tcp6`) instead of `ps` and `lsof`. Every listener that could take a connection to 127.0.0.1:P must be the pid's. An fd, uid or inode that cannot be read gives `unknown`, never `ours` (fail closed, RS M3); DEP-4 runs with a second uid in CI.
- **A11** is retested with `/nix/store` unreadable (the package's `LBC_ROOT_DIR` names a store path users do not have; T6 in `APP` 8).

The binaries (v1): `PROVE=1 ./alpha/lez/standalone/build.sh host` builds into `$TMPDIR/lez-standalone-d/target-prove/release`. For a deployment that outlives `$TMPDIR`, `sequencer_service` and `wallet` are copied to `alpha/run/lez/bin/` with their sha256 in `SHA256SUMS` and in `deployment.json`. **Assumption A11:** the copied binaries run while `$TMPDIR` is cleaned; `LBC_ROOT_DIR` is compiled in (standalone README section 1) and is not needed for public execution. Test DEP-3 runs them with the original build tree renamed.

### 8.2 Setting it up, in order

**v2 setup order** (each install, per mode; `APP` 4): `init` (kind `app-dev` or `app-stagenet`, `--copy-binaries`), `install-programs --from <resources>/programs/<policy>`, `deploy --immutable`, `register-set`, `allow-set`, `consumer-config` (sends P's id; verifies P's header first), `consumer-unpause`, then `show`. Step 1 below holds for v2 with the changes of 7.6 (the Rust module instead of `lez_standalone.py`, the sweep check); step 2 is `install-programs`; step 3 needs no "header ids compiled into C" check.

Revision 3 (v1, the alpha's stagenet deployment):

1. `xmr-lez-admin init --deployment stagenet --port 18840 --kind stagenet`:
   - writes each wallet's `wallet_config.json` and creates the admin account, P's and C's header accounts and the relayer account, each in its own wallet home (7.1). The sequencer is not running yet; a wallet's first run then only warns that it cannot read the chain tip (`lez/wallet/src/main.rs:61-66`). The tool records each account id and initial key.
   - has `lez_standalone.py setup` write the sequencer template as today (`local.json` with this deployment's ports, `cmd_setup`, `lez_standalone.py:214-256`) but, through a new `--genesis-key HEX --genesis-balance N` option, with its genesis `actions` replaced by one `supply_account` of 3 × 10^13 to the admin's initial key (`{"identified": {"key": "<hex>"}}`, the form of `local.json:21-30`; `GenesisAction::SupplyAccount`, `lez/sequencer/genesis/src/lib.rs:78-82`, whose recipient is `DepositRecipient::Identified(PublicAccountEvidence::Key(…))`, `:432`). The private supply then funds nothing on this chain, but LEZ's pre-genesis state still funds the two published test accounts (7.1); the sweep below empties them. **Assumption A12:** a genesis whose only action is this one supply sets up, self-stakes and produces blocks; DEP-1 checks it, since every throwaway run uses the same template. The source points that way: the self-stake is funded by its own genesis deposit, not by a supply action (`lez/sequencer/genesis/src/lib.rs:419-445`).
   - runs that `setup` and then `start` with the copied binaries; reads `getZoneId` and pins it in every `wallet_config.json` (8.1).
   - **sweeps the published test accounts** (the user's decision, 11 December). For each of the two published secrets (`Justfile:178-179`): a temporary wallet home under `secrets/<deployment>/` imports it (`wallet account import public --secret …`), and `auth-transfer send` moves to the admin, named by `--to Public/<admin>` (the admin account exists, so it is admitted; 7.2's rule is for recipients that do not exist yet), the largest amount the wallet's reserve check allows: the balance less the reserve a one-unit dry run reports (the wallet holds the reserve from the payer, `lez/wallet/src/lib.rs:2701-2725`); it repeats once if what is left still pays for a transaction. A transfer declares no execution gas, so the reserve is its fee (measured 4,696) and the residue is 0. Then each account must be unable to pay for a one-unit transfer: its dry run is refused (residue 0, 7.2's pre-check), or, for a residue of 1 or more, which passes that pre-check, the residue is below the reserve the report shows. Both residues go into `deployment.json`, and the temporary home is deleted. If the sweep or any later step of `init` does not complete, `init` stops its sequencer and the deployment is not used: `deployment.json` records `init` with `complete: true` only at the end, and every command that sends, and `build-programs`, refuse a deployment without it (`InitIncomplete`).
   - funds the relayer with 10^12 from the admin by its initial key (`fund`, 7.2), and checks its balance.
   - writes `deployment.json`. Segment accounts are not created here: their number depends on the built ELF (step 3).
2. `build-programs`: `alpha/lez/programs/build.sh` with `XMR_LEZ_ADMIN`, `XMR_LEZ_ATTEST_PROGRAM` (P's header id) and `XMR_LEZ_POLICY=stage-a`; records both image ids and `.bin` sha256s.
3. `deploy --immutable`: P first, then C, each with `wallet program-loader deploy`, paid by the admin, to exactly `segment_count(user_elf)` fresh segment accounts created for it (7.6; at most 20, `lee/program_loader/src/lib.rs:19`). The reported header ids must equal the ones compiled into C. A deploy that fails part-way cannot be resumed (`lez/wallet/src/program_facades/program_loader.rs:183`): the tool deploys again to a fresh set of exactly that size. Then both headers are read back: `immutable = true` and the recorded image ids (2.5).
4. `register-set --observers` the stagenet observers' deployment file in `alpha/run/stagenet` (the real 3-of-5 set; the real package names set `9b609612…36fa25`), then `allow-set --app-id xmr-attestation-pilot-alpha --set-id 9b609612…`.
5. `consumer-config --app-id xmr-attestation-pilot-alpha --allowed-set 9b609612… --min-threshold 3 --max-amount 10000000000000` (10 XMR, the observers' limit, `APP` 6). This creates `CFG` paused (4.6).
6. `show`: every record read back, the header readback included; the output goes into the deployment's evidence. Once it has been checked, `consumer-unpause --app-id xmr-attestation-pilot-alpha` opens consumption.

A dev deployment for the app's regtest mode, if wanted, is the same with `--kind dev`, `XMR_LEZ_POLICY=development`, ports 18844 and 18845 and the dev observers' set (open question 3). Throwaway deployments for tests live under `$TMPDIR/xmr-lez-it-<run>/` on ports 18850 to 18869, with 2 s blocks and the same fresh-key genesis, and are stopped and deleted by the runner.

### 8.3 Operating rules

- Port use: 18840-18841 stagenet, 18844-18845 dev, 18850-18869 tests; all inside 18800-18899, and clear of the app's 18700-18799 (`APP` 3).
- **v2: one deployment per install and mode.** Each install runs its own deployments, `<data>/dev/lez` on B+40 and B+41 (2 s blocks, `development`) and `<data>/stagenet/lez` on B+90 and B+91 (15 s blocks, `stage-a`), with B the app's port base (default 18700, so 18740-18741 and 18790-18791); none uses 18800-18899. The app starts and stops both sequencers. Their admin, relayer and header keys never leave `<data>`. All installs share the same prebuilt programs, each deployed as its own instance with its own header accounts, so no install can administer another's (2.5).
- Every process the tools or the runner start is stopped by them: the sequencer with SIGTERM (`lez_standalone.py stop`), each wallet run ends by itself.
- A reorg suspicion (`OBSERVER` 4.5, `SUSPECT_REORG`) for an agreement that is not consumed yet makes `xmr-pilot` run `consumer-pause` for the app with the reason (`docs/02` 10.1: "pause new consumer actions"; `docs/06` CON-011; open question 5). The pause is reversible and holds until an operator reviews the agreement. A false alarm: `consumer-unpause`. A confirmed reorg: `block-agreement` for that one agreement (4.6), then `consumer-unpause`, so every other agreement of the app goes on while the suspect statement, whose bytes are public in its publication transaction, can never be consumed by anyone. The block is irreversible and stays an operator's decision, never automatic. LEZ cannot verify the claim, so nothing is reversed: published and consumed records stay, and the block declares nothing about the payment.
- Equivocation (`docs/02` 10.2): a conflicting statement for a published agreement is refused (P6) and its evidence kept (R7); the admin pauses consumption, then disallows the set in P and drops it from C with `--emergency` (4.4: this strands the agreements bound to the set, which is intended for a set that signed two statements), then unpauses. If it was C's only allowed set, consumption stays paused until a new set is registered and allowed, because `CFG` needs at least one (4.6). **v2:** an install's own stagenet chain has exactly one set (epoch 202), so for an equivocation the app's view offers only `disallow-set --set-id <the set> --emergency`, and says that consumption stays paused (`APP` 6). The commands the view shows work only while the app's stagenet stack runs: every admin command except `init` refuses while the sequencer is down (`sequencer: down`, 7.6 and 8.1), and the app starts and stops the stagenet sequencer with its stack.
- Reconfiguring C never reopens consumption: `consumer-config` keeps the pause flag (4.6).
- A program bug found after an immutable deploy, or a lost or compromised admin key, means a new deployment: new P and C instances with empty state, a new set registration with a new `set_epoch`, and new agreements. Earlier records stay readable on the old instances but nothing links them.

### 8.4 How the Basecamp app calls it

`xmr-pilot` (`APP` 2) links `xmr-lez-client`, so the app uses the same code as the CLIs, and runs the admin tool as a subprocess for admin actions.

- **Lifecycle:** in stagenet mode `start` also starts the deployment's sequencer if it is not running, and `stop` stops it if `xmr-pilot` started it. Each poll runs the identity check of 8.1. State gains `"lez": {"sequencer": "ok|down|unknown", "height": "…", "deployment": "stagenet", "programs": {…ids}}`; under `unknown` no LEZ stage turns green. **0.2.1 (0.2.1-D18):** `xmr-lez-client`'s `unknown` says which way the check failed: `port_held` (a stranger accepts on P or P+1), `not_ours` (another uid, or the vouched pid does not hold the listener), `other_chain` (`getZoneId` differs) or `unreadable` (the owner, the listener or the zone could not be read). The app shows it as `lez.sequencer_reason` (`APP` 4); the stages and their rules do not change.
- **Before funding (BASE-404):** `create` runs `create-agreement` right after the coordinator's `create` and before `bootstrap`. With `lez_agreement_required` (7.6) the coordinator itself keeps the address and refuses `bootstrap` until `AGR` has read back; `reveal_payment` and `pay` take the address from the coordinator's `address`, which refuses until then too.
- **New commands:** `lez_publish {agreement_id}` (once the package is pre-checked) and `lez_consume {agreement_id}`, both answered once accepted, with progress in state; `lez_status`.
- **State per agreement:** `"lez": {"publish": {"stage": "…", "code": "…", "tx": "…", "block": "…", "published_at": "…"}, "consume": {…}}`, with the stages of 7.5.
- **The view:** the stage lane's "Publish on LEZ" and "Consume" become real and turn green only on `published` and `consumed`. The header badge reads `LEZ: STANDALONE · ONE SEQUENCER · THIS MAC` (**0.2.0:** `LEZ: STANDALONE · ONE SEQUENCER · THIS COMPUTER`). "Pre-checked here" (the pilot's own `verify_approvals`) and "accepted by LEZ" (readback) stay separate.

## 9. Tests

### 9.1 Host tests (`cargo test`, inside the sandbox)

**CI (0.2.0, round 4).** The job `unit-tests` of `.github/workflows/ci.yml` runs these tests on Linux (ubuntu-24.04, x86_64): the root workspace's `cargo test --locked --workspace` (the wire crate, `xmr-lez-client`, the relayer and the admin tool among them), and, after `scripts/fetch-third-party.sh`, `cargo test --locked` in `lez/programs`, which builds only the logic crate (the per-handler tests, the cross-check and the flow simulator).

- **`xmr-lez-wire`:** every seed and PDA against fixed vectors; every record and message round-trips and rejects a short input, a trailing byte, an unknown tag or variant and a `bool` of 2; the exit-code table is total and injective over the protocol's error enums.
- **Cross-check, in the program workspace:** the wire crate's `account(program, seed)` equals `AccountId::for_public_pda` on 1,000 seeded random inputs; its clock ids equal `clock_actor()`; its Borsh encodings of `StateReply` and `Reply::BlockId` decode with lee_core's and clock_core's types.
- **`xmr-lez-logic`, per handler:** each step of 4.3 to 4.7, in order, with an input that fails exactly that step, asserting its exit code and that nothing earlier would have caught it; every refusal before A7 is checked to reach no signature verification (a counting verifier in test builds).
- **Flow simulator:** a test-only router that runs P's and C's handlers and a fake clock that replies like `lez/programs/clock/src/main.rs:49-55`; delivers sync messages in emission order, each subtree first (`execution_state.rs:429-431`); stages states and drops them all on the first exit (`validated_state_diff/mod.rs:187-199`); and requires every target to be declared and admitted, existing, carried as evidence or seeded by the sender's program (`execution_state.rs:1242-1261`). It checks whole flows: publish, consume, every admin instruction, that each leaves only final tags, and that a failure injected into any delivery leaves no write at all. It is a test aid, not evidence about LEZ; 9.2 is.
- **Expiry edges:** h = `not_after` (accepted), h = `not_after` + 1 (`Expired`), `not_after` = 2^64−1 with a clock value of 2^64−2 (accepted), and a clock value of 2^64−1 (`ClockOverflow`), for P, C and `CreateAgreement`; the relayer's R6 at the same edges.
- **No panics:** every handler gets 10,000 seeded random and mutated messages, states and senders; each must return a response or an exit code (`std::panic::catch_unwind` finds none).
- **Tools:** the package reader (every `BadPackage` case, five approvals reduced to three, an invalid fourth envelope skipped), the approval selection, the wallet-output parser on fixtures from the standalone README plus the "With initial key <hex>" line of `account new public`, the stage machine of 7.5 against a scripted RPC, idempotent reruns from each stage of `tx-log.jsonl` for `publish` and `consume` (R9, K6), the secrets checks (a 0644 file is fixed and warned about) and the logs' freedom from secrets.
- **Readback rules (2.4 item 4):** a scripted RPC returns a view that has the account but no state for the program, which reads as absent, and a non-empty state that does not decode, which is `BadRecord`; a block that lands between two reads (`USED` absent, then `ACT` present) gives `transitional` and a retry, and the same pair at a stable height gives `lez_error`.
- **Other client pieces:** the header decoder (`LoaderEntry::Header`, both `immutable` values); the extraction of a `Publish` from transaction bytes (R7) on the bytes of ATT-001's own transaction once 9.2 has recorded them, and on random bytes with an embedded `Publish`; the stranding check of `disallow-set` and `consumer-config` (7.6) against a scripted `agreements.jsonl` and RPC; the ledger rules of `register-set` against a scratch ledger (a set listed for another zone is refused, also after that deployment's directory was deleted; a throwaway deployment accepts only test keys and is never listed).

### 9.2 Integration on a fresh standalone sequencer (`alpha/lez/tests/phase_d_standalone.py`, sandbox off)

The runner builds nothing it does not need, sets up a throwaway deployment (8.2 with `--kind throwaway`, 2 s blocks, ports from 18850, the fresh-key genesis), deploys P and C, registers a 3-of-5 set made from the unit tests' fixed keys (the only keys a throwaway deployment accepts), configures and unpauses the consumer, and produces statements and signatures with the independent Python reference (`alpha/reference/python`), so the programs are checked against the other implementation. Every extra payer a case needs (CON-003, CON-006, LIVE-001) gets its own wallet home and is funded by the admin by its initial key (`fund`, 7.2). Unless a case says "on chain", a refusal is checked by simulation (exit code from the dry run, no fee); "on chain" cases are sent with `--allow-revert` (`lez/wallet/src/cli/mod.rs:127-129`) and checked by receipt (`success: false`), fee and unchanged readback. Every case records its exit code, receipt, `gas_exec`, `gas_stor`, fee and readback.

**v2 (0.2.0; `lez/tests/README.md`).** The runner sets up an **`app-stagenet`** deployment instead of a throwaway one: `init --kind app-stagenet --block-interval 2s --copy-binaries` (policy `stage-a`, so the table's stagenet statements apply), `install-programs --from lez/programs/prebuilt/v2`, `deploy --immutable`, `register-set`, `allow-set`, `consumer-config` (the setup checks that `CFG` names P), `show`, then `consumer-unpause`.
- **Ports** lie inside 19600-19699 (`--ports A,B`: chain A on A and A+1, the fallback chain on B and B+1, DEP-6's chain on A+4 and A+5).
- **Keys.** App kinds refuse every compiled-in test key, so observer i's secret is derived from a random per-run salt and lives only in the runner's process (`pd/ref.py`, `use_run_keys`); the fixed keys remain only for ADM-4.
- **Programs.** Nothing is built: `--tools-dir` names the v2 `xmr-lez-admin`, `xmr-lez-relayer` and `xmr-coordinator`, and `--lez-bin-dir` the Nix LEZ (patch 0001: no funded test accounts). `--released-lez-bin-dir` names LEZ as released, for DEP-6 only.
- **No v1.** v1's throwaway kind, `build-programs` and v1 tags appear only as cases that must be refused. The evidence goes to `$TMPDIR` by default.
- **Changed cases:** DEP-1 also requires `CFG` tag 0x27 with `attest_program` = P, and the installed and header image ids equal to `expected_images.rs`; DEP-3's block is the run's port block, not 18800-18899; DEP-5 on the Nix LEZ finds both published test accounts at 0 with nonce 0, so nothing is swept; ADM-2 adds v1's admin grant `<admin>@<H>:sign` and the other program's header, for all 8 admin instructions; ADM-4 has `register-set` refuse the fixed `[i; 32]` set and a set holding one LEZ published key, each `TestKeyOnRealDeployment`, on the app deployment.
- **Added cases:** DEP-6, B1-1 and B1-2, the last rows of the table.

| Id | Case | Expected |
|---|---|---|
| ATT-001 | 3 valid distinct approvals | `published`; `VP` fields equal the statement's, `published_at` = inclusion block; `OUT` names this `VP` |
| ATT-002 | 2 valid approvals | `BelowThreshold` (44) |
| ATT-003 | 3 records, two from one observer | `DuplicateObserver` (42) |
| ATT-004 | 3 records using two keys | a registry in which two observers share a key is refused at registration, `DuplicatePublicKey` (33); 3 records in which one observer's record carries another's signature: `BadSignature` (43) |
| ATT-005 | one statement byte changed, original signatures | `BadSignature` (43); on chain too: no record |
| ATT-006 | one invalid signature among 3 | `BadSignature`; the relayer drops it locally and publishes with 3 valid ones from 5 |
| ATT-007 | an observer not in the set | `UnknownObserver` (41) |
| ATT-008 | app paused; set disallowed; set never allowed | `Paused` (54); `SetNotAllowed` (53); `SetNotAllowed` |
| ATT-009 | statement version 2; trailing byte; truncated | `BadVersion` (12); `TrailingBytes` (11); `Truncated` (10) |
| ATT-010 | `not_after` < h | `Expired` (52), on chain too |
| ATT-011 | the same package again | relayer `already_published`, nothing sent; forced on chain: `AlreadyPublished` (50), record unchanged, charge about one delivery |
| ATT-012 | another validly signed statement for a published agreement, the published one sent by a second payer so that this relayer's `tx-log.jsonl` does not have it | `AlreadyPublished`; the evidence file holds both statements, both approval lists and at least one observer whose valid signatures are on both hashes, all re-verified by the Python reference |
| ATT-013 | approvals in reverse order; the same with one approval repeated | `published` (fresh agreement); `DuplicateObserver` (42) |
| ATT-014 | 6 approvals; a 3 KB message | `ApprovalCapExceeded` (55); `MessageTooLarge` (2) |
| ATT-015 | rotation: register and allow set 2, disallow set 1 | set-1 statements `SetNotAllowed`; set-1 records still read back; consumable only while C allows set 1 |
| ATT-016 | inspect `getTransaction` of a publication | statement bytes and approvals only; no address, view key or secret (scan for the test agreement's address and keys) |
| ATT-017 | measured cycles for 3 and 5 approvals and the largest ids | replace 6.2's estimates; each under 25% of the cap |
| OUT-1 | a second agreement whose statement reuses a published `(txid, output_index)` | `OutputAlreadyAttested` (51), on chain too |
| OUT-2 | the same output under a second `app_id` with the set allowed | `OutputAlreadyAttested` |
| EXP-1 | `not_after` = last block + 1, simulated at once (repeated if a block lands between reading the height and simulating) | accepted (h = `not_after`). **Assumption A5:** a dry run simulates at the head state, so h = last block + 1; this case checks it |
| EXP-2 | `not_after` = last block | `Expired` (h = `not_after` + 1) |
| EXP-3 | `not_after` = 2^64−1 | published and consumed |
| CON-001 | valid statement, agreement created before publication | `consumed`; `USED` and `ACT` read back; `ACT.beneficiary` = `AGR.beneficiary`. This is also the on-chain check of `Read`: deliveries 2, 4 and 6 are C's and P's `Read` handlers replying to another program's actor (4.5) |
| CON-002 | the same consume again | relayer `already_consumed`; forced on chain: `AlreadyConsumed` (70), records unchanged |
| CON-003 | two consumes by two payers in one block. The relayer cannot choose blocks and re-reads state before sending (K3, R10), so the runner prepares both consumes and sends them at the same moment from two wallet homes with raw `wallet program call --allow-revert`, then reads `getTransaction` for both hashes. The case counts only if both block ids are equal; otherwise it retries with a fresh agreement, at most five times, and then once on a second throwaway home with 15 s blocks | one `consumed`, the other `success: false` with `AlreadyConsumed` (70) as its re-simulated code; exactly one `USED` and one `ACT`. The evidence records both block ids, both receipts and the re-simulated code (Assumption A1) |
| CON-004 | consume whose action runs out of gas, on chain: `--gas-limit` = measured cycles − 1,000, so the gas runs out in delivery 10 after `USED` was staged | receipt `success: false`, charged that `gas_limit`; neither `USED` nor `ACT` |
| CON-005 | another `action_reference` | `ActionMismatch` (73) |
| CON-006 | consume sent by a third account | `ACT.beneficiary` is still `AGR.beneficiary` |
| CON-007 | agreement created after publication; the coordinator with `lez_agreement_required` | `AgreementTooLate` (78); the admin tool refuses an agreement whose coordinator record shows a bootstrap or a candidate; before `create-agreement`, the coordinator's `create` prints no address and its `address` and `bootstrap` refuse, and after it they work; a second `CreateAgreement` is `AgreementExists` (80) |
| CON-008 | expired statement, `VP` present | `Expired` |
| CON-009 | statement of another agreement; set not allowed in C; amount above cap; `min_threshold` 4 for a 3-of-5 set (refused by `consumer-config`, then forced with a raw `SetConfig`) | `AgreementMismatch` (74) or `NoAgreement` (72); `SetNotAllowed`; `AmountAboveCap` (79); `BelowConsumerMinimum` (77) |
| CON-010 | consumer paused, then unpaused (publication pause is ATT-008) | `Paused`; then `consumed`; earlier records unchanged |
| CON-012 | consume that reverts on chain. The relayer never sends a consume whose dry run reverts (R10), so the runner pauses the consumer, sends the consume itself with raw `wallet program call --allow-revert`, logs its hash in `tx-log.jsonl` as a `submitted` `Consume` (what a relayer that crashed after sending leaves), and runs `xmr-lez-relayer consume`, which must resume from that hash (K6) | relayer stage `reverted` with probable code `Paused` (54), never `consumed`; nothing sent again |
| NP-1 | consume before publication, also on chain | `NotPublished` (75): P's `Read` of an absent `VP` replies with an empty state; on chain charged the cycles used, not the whole limit (the `VP` evidence admits the absent account) |
| NP-2 | an absent `OUT` PDA and an absent `USED` PDA each credited 1 native unit first (a native token `Transfer`, `lee/state_machine/core/src/native_token.rs:12-15`, sent with `wallet program call`, the PDA declared with `pda:` evidence at the native token program) | the accounts exist with no P or C state; `status` reads both as absent; then publish and consume give `published` and `consumed` (2.4 item 4). If LEZ refuses the credit itself, the case records that, and the 9.1 test of the rule stands alone |
| ADM-1 | `RegisterSet` by the admin | `SET` read back. Checks **Assumption A4:** a declared signer actor that receives no message is accepted |
| ADM-2 | every admin instruction signed by the relayer's key | `NotAdmin` (8) |
| ADM-3 | register twice; registry with t = 6 of n = 11; allow an unregistered set; a fifth set; disallow or pause an unknown app; an unchanged pause | `SetAlreadyRegistered` (60); `ThresholdAboveCap` (62); `UnknownObserverSet` (61); `AllowListFull` (63); `UnknownApp` (64); `NoChange` (9) |
| ADM-4 | test-vector keys on a `stagenet` deployment; a non-test key on a `throwaway` deployment (the ledger's own cases, a set listed for another zone also after that deployment's directory was deleted, are host tests, 9.1) | refused by the admin tool before sending |
| ADM-5 | `consumer-config` creates `CFG`; then `consumer-unpause`, `consumer-pause`, and `consumer-config` with new values | `CFG.paused` reads back `true` after the first `consumer-config`, and still `true` after the last; only `consumer-unpause` clears it |
| ADM-6 | `block-agreement` for a published, unconsumed agreement; again; for a consumed agreement; a raw `BlockAgreement` signed by the relayer | `USED` reads back tag `0x26`; `consume` returns `blocked` without sending, forced on chain `AgreementBlocked` (82); `status` shows `blocked`; again: `NoChange` (9); consumed: refused locally, forced `AlreadyConsumed` (70); relayer-signed: `NotAdmin` (8) |
| ADM-7 | `disallow-set` while an unexpired agreement bound to the set has no `VP`; `consumer-config` dropping a set while one has a `VP` and no `USED` | both refused with the stranded agreements listed; both go through with `--emergency` |
| MAL-1 | message not Borsh; unknown variant; `Read` as root; an internal message (`Verified`, `Complete`, `AddSet`) sent as root | `BadMessage` (1); `BadMessage`; `BadSender` (3); `BadSender` |
| MAL-2 | `Publish` at the `VP` account of another agreement | `BadAccount` (4) |
| LIVE-001 | relayer withholds; `plan` output submitted from a third wallet home with its own funded account as payer | `published` |
| LIVE-002 | relayer waits past expiry | refused locally `Expired`; forced: `Expired` on chain; no record |
| LIVE-003 | a signature byte or a statement byte changed in transit | `BadSignature`; no state change |
| LIVE-004 | publish twice concurrently, sent as in CON-003 and counted only when both land in one block | one `published`, one `success: false` with `AlreadyPublished` (50) as its re-simulated code, which the relayer reports as `already_published`; no second `USED` or `ACT` effect |
| LIVE-008 | relayer killed after `submitted`, for `publish` and for `consume` | rerun polls the logged hash and reports `published` or `consumed` without sending again |
| DEP-1 | init and deploy | the fresh-key genesis sets up and produces blocks (A12); each guest deployed to exactly `segment_count(user_elf)` segment accounts; header ids as precomputed; both headers read back `immutable = true` (the runner deploys with `--immutable`, as stagenet does) and the recorded image ids; a root `Read` dry run of each program exits `BadSender` (3), which shows its image is loaded and dispatches (a root call has `from = None`, `lee/state_machine/core/src/execution_state.rs:1098-1101`; `Read`'s replies are checked in CON-001 and NP-1) |
| DEP-2 | `UpdateHeader` on an immutable header | refused (settles the help-text discrepancy, 2.5) |
| DEP-3 | port and process hygiene | `lsof` shows only P and P+1 during the run; after `stop` nothing listens on 18800-18899 and no `sequencer_service`, `wallet` or `r0vm` process is left; the copied binaries run with the build tree renamed (A11) |
| DEP-4 | port squatting (8.1): the runner listens on P before `start`; then, with the sequencer stopped, serves `checkHealth` and the deployment's zone id from a plain listener on P | `start` refuses; every tool reports `sequencer: unknown`, sends nothing and reports no stage as success; the runner stops its listener |
| DEP-5 | the sweep of 8.2 step 1 | after `init`, each published test account is unable to pay for a one-unit transfer (8.2 step 1; with the residue of 0 the sweep leaves, its dry run is refused for want of funds); `deployment.json` holds both residues; the temporary wallet home is gone |
| DEP-6 | **v2,** the beaten sweep (RS M2): on LEZ as released, a second process that holds a published test account's secret empties it after the chain starts and before `init`'s sweep sends (a wrapper `wallet` holds the sweep's first `account import` until that transfer is in a block); on the Nix LEZ (patch 0001), both published accounts and a one-unit transfer from one | LEZ as released: `init` refuses `InitIncomplete`, naming the account and its nonce; `deployment.json` has `init.complete: false`; `show` refuses the deployment; `init` stopped its sequencer. Nix LEZ: both accounts 0 with nonce 0, "nothing to sweep", and the transfer cannot be paid |
| B1-1 | **v2,** a second `SetConfig` that names another P (C's header, an id with no program, the admin), with the current `CFG` values; also on chain | `BadConfig` (81) in simulation for all three; on chain `success: false` and `CFG` unchanged; the same `SetConfig` naming P: `NoChange` (9) |
| B1-2 | **v2,** a `Consume` of a published package that names C, an unused id or the zero id as `attest_program`; also on chain (naming C) | `AttestProgramMismatch` (83) in simulation for all three; on chain `success: false`, no `USED`, no `ACT`, `VP` unchanged; the relayer's own `Consume` (naming P) then consumes |

PLAN's phase D exit ("valid quorums publish; duplicate, invalid, expired and replayed inputs fail; the consumer acts once") is met when ATT-001, ATT-003, ATT-005, ATT-010, ATT-011, CON-001, CON-002, CON-003 and CON-004 pass on one fresh chain (CON-003 on its 15 s fallback home if the 2 s chain never put both consumes in one block), with the rest of the table run and its results recorded.

### 9.2a v2 tests (`DESIGN` 5.3, T1-T4)

| Id | What | Blocks |
|---|---|---|
| T1 | Spike S0 on a throwaway chain: `<H>@<H>:sign` with the admin as payer; header-signed admin instructions apply; the old admin, a compiled-in admin and the relayer exit `NotAdmin`; DEP-1 with prebuilt `.bin` files; a transfer to a header account before `CreateHeader`. **Passed 12 December 2026** (S0 report). B1 on chain was not part of S0 and is covered by T3 | everything after it |
| T2 | Host tests: the logic tests moved to v2 (`Tx::admin(&P, &P)`; S0 counted 45 tests that grant the v1 `Actor(ADMIN, P)`); `require_admin(own)` refuses the v1 grant; B1: a `Consume` naming another program exits 83 at stage 1 with no delivery to that program, a `SetConfig` changing `attest_program` exits `BadConfig`, C15 checks the pending value; the wire tags 0x27 and 0x28 and the refusal of v1 records and messages; v2 shape tests in the tools. **Host part passed on 12 December 2026:** wire tests 18 of 18; logic lib 96 of 96, with each of five mutations of `consume.rs` caught | the v2 merge |
| T3 | `lez/tests/phase_d_standalone.py`: the whole 9.2 table on a v2 deployment (prebuilt guests through `install-programs`, header-signed admin, ADM-2 with the old admin, the relayer and another instance's header), B1 on chain, plus the beaten-sweep case (a published test account's balance changed before `init`'s sweep: `InitIncomplete`, RS M2). The v1 subset is dropped: the v2 tools refuse v1. 9.2's v2 preamble gives the setup; the added cases are DEP-6, B1-1 and B1-2 | the release |
| T4 | Guest reproducibility: two macOS roots and a second `HOME`/`CARGO_HOME` must give the committed bytes; then the blocking macOS CI job (4.8 row 6). No Linux rebuild. **The local part passed on 12 December 2026** (8 of 8 identical); the CI job is still to run | the guest commit and every release |

**0.2.1 adds:** a proving call through the sequencer's prove path and through the wallet exits non-zero with an error text, not SIGABRT; the integration suite of 9.2, `.#lez.tests.storage` and `.#lez.tests.testnet-initial-state` pass on the new build; `xmr-lez-client` maps each failure of the identity check to its kind; the admin tool's usage text, its README and `layout::temp_roots` name the same throwaway roots.

### 9.3 Not covered here

`docs/06` CON-011 (a reorg alert) is tested at the app level in phase E (8.3); OBS cases and LIVE-005 to LIVE-007 (observers offline or partitioned) are phase C's; the end-to-end stagenet run (`docs/06` 9) is phase F: publish the real package of agreement `8df31436…` (it cannot be consumed: no agreement existed before its funding, so `create-agreement` refuses, which is CON-007 on real data), then a new agreement through the whole flow.

### 9.4 Evidence

`alpha/spec/evidence/phase-d-standalone-<date>.json`: the LEZ commit, binary and `.bin` sha256s, image ids, program ids, set id, every command with its exit status, and per case the exit code, receipt, gas, fee and readback; it updates 6.2 with measured cycles and the transaction sizes (A2, A3). Logs and evidence contain local paths and are sanitized before they leave this Mac: identity rewritten to anonymous handles, a scan for secrets, and a manifest saying so. Nothing under `secrets/` is ever bundled, the sequencer home included; its `sequencer.log` is copied out through this step only.

## 10. Limits, alpha gaps and open questions

### 10.1 Shown to the user (app and CLI output)

- "LEZ here is one standalone sequencer on this Mac. It runs the programs for real, but nobody else re-executes or proves them, and its operator could rewrite its database or, with the sequencer's own key, change the clock its height checks read. 'Accepted by LEZ' means accepted by this sequencer."
- "LEZ checks that three registered observers signed this statement. It does not check Monero. Three colluding observers could attest a false payment."
- "The approval count LEZ records is what the first publisher submitted, never less than the set's threshold; anyone can publish."
- "One admin key on this Mac registers observer sets, allows them, pauses publication and consumption, creates agreements and can block one agreement for good. It is built into the programs: replacing it means a new deployment." **v2:** "One admin wallet on this computer registers observer sets, allows them, pauses publication and consumption, creates agreements and can block one agreement for good. The admin of each program is the program's own header account, whose key is in that wallet: replacing it means a new deployment."
- "The statement's fields (agreement, amount, transaction id, deposit block) are public on LEZ."
- "LEZ enforces that the consumer agreement existed before publication. That it existed before the payment address was handed out is enforced by these tools, which release the address only after the agreement reads back from LEZ, not by LEZ."
- "The consumer's action is a valueless 'workflow completed' record. No token is minted and nothing can be redeemed."
- "A reorg warning pauses consumption. After review the operator either resumes it or blocks that one agreement for good; nothing on LEZ is reversed."
- "Nothing on this Mac is private or proven."

**0.2.0:** the app ships for Linux too, so the view says "this computer" where these texts say "this Mac", and is otherwise word for word: the first text reads "LEZ here is one standalone sequencer on this computer. …", the v2 admin text above already says "on this computer", and the last reads "Nothing on this computer is private or proven." (`basecamp/src/qml/Main.qml`, `lezLimits`).

### 10.2 Alpha gaps, stated plainly

The admin key, the relayer's payer key and the sequencer's channel key are unencrypted files of one OS user, like the observers' keys; a compromise of that account controls registration, pauses and agreements. With the admin key alone an attacker can also register and allow a set of its own (any `t ≥ 1` with `2t > n`, so 1-of-1) and publish a statement under it for every agreement not yet published, which takes each one's write-once `VP` slot for good (P never reads `AGR`), and can create new agreements bound to its own set and complete them with no payment; C13 keeps it from consuming an existing agreement under a forged set. Output markers are shared by all apps (2.1), so a set allowed for one app can block the publication of any app's output; every set allowed on a deployment must be trusted by all its apps, or a deployment serves one app. The admin identity is compiled into the immutable programs and cannot be rotated: a lost or compromised admin key means a new deployment (8.3). (v2: the admin identity is each program's header account, whose keys sit in the admin wallet; it cannot be rotated either. A stolen header key of C could also bind a new app id to a fake P, which adds nothing to what it can already do.) A second, separately protected registry identity was considered and not adopted for the alpha: the same OS account holds all five observer signing keys (`OBSERVER` 2), with which an attacker already takes any unpublished agreement's `VP` slot, and completes it, under the real set. The channel key is this zone's whole committee: with it a process of this user can approve an upgrade of the clock (7.1), which every height check reads, so the heights here are only as trustworthy as that key. Any local process, another user's included, can reach the sequencer's unauthenticated RPC on loopback; it cannot sign as the admin or the relayer, the published test accounts are swept at `init` and can no longer pay a fee (8.2), and the identity check of 8.1 keeps a listener that squats the port while the sequencer is down from being taken for it. There is no global cap across agreements (`docs/02` 9 item 6 asks for per-agreement and global test caps): C checks only the per-agreement amount cap (C9), because the action is valueless (`ADDENDUM` 10); a value-bearing action needs a new consumer with a global cap and `docs/06`'s mint cases, which is a new deployment anyway. Exit codes are visible only by simulating; a transaction that reverts after inclusion shows only `success: false`, and the code reported for it is re-learned by simulating against a later state. There are no events; the app learns everything by polling. The binaries cannot prove (`prover_stubs.c` aborts), so private execution is unavailable. Program fixes need new deployments. The standalone chain's finality is assumed, not traced (A6).

### 10.3 Open questions for you

1. **Immutable deploys** for the stagenet deployment (recommended, 2.5; the admin tool requires `--immutable` for kind `stagenet`, so choosing mutable deploys means lifting that rule and trusting the holder of the header keys). A bug then means a new deployment: new program ids, a new set epoch and new agreements.
2. **Block interval** for the stagenet deployment: 15 s (default, tested) or 2 s (faster app steps, tested only on a throwaway chain).
3. **A dev deployment** (development policy) for the app's regtest mode, so LEZ can be exercised without stagenet's 20-minute confirmations?
4. **Stagenet coins.** The real package `8df31436…` can be published but never consumed. A consumed real agreement needs a new stagenet payment from the funder wallet, whose balance after the 10 December run is not known here.
5. **Reorg pause:** should `xmr-pilot` pause consumption by itself on `SUSPECT_REORG` (proposed), or only alert? Either way, blocking the one agreement (`block-agreement`, irreversible) stays an operator's decision after review (8.3).
6. **Persistent binaries:** copy the 83.7 MB and 58.0 MB in-process binaries into `alpha/run/lez/bin`, or rebuild them into a stable folder with `LBC_ROOT_DIR` there (about 6 minutes)?

### 10.4 Assumptions, and what settles each

| # | Assumption | Settled by |
|---|---|---|
| A1 | the sequencer applies a block's transactions one after another, each against the state the previous left (the source supports it, `lez/sequencer/core/src/lib.rs:1547-1557`) | CON-003, counted only when both consumes land in one block |
| A2 | a small delivery costs 10,000 to 40,000 cycles | ATT-017 and every case's gas (9.2). Measured: high; a small delivery costs about 5,500 to 20,000 (6.2) |
| A3 | a `Publish` transaction is 1.2-1.8 KB | ATT-001's `gas_stor`. Measured: holds, 1,207 to 1,799 bytes (6.2) |
| A4 | a declared signer actor that receives no message is accepted | ADM-1 |
| A5 | a dry run simulates at the head state, so h = last block + 1 | EXP-1 |
| A6 | a standalone block is not reverted once produced | not testable here; open, reported as depth (7.5) |
| A7 | nothing but the loader can replace a program header, and the loader refuses an immutable one | DEP-2 (the second half; it passed: refused, charged the whole gas limit, header unchanged, 2.5). The first half is Derived: the loader is native code (`lee/state_machine/core/src/program/mod.rs:27-29`) and a program writes only its own actor state (`execution_state.rs:1458-1463`), so only the loader writes a header; `system_upgrader` changes the system programs at its own PDAs (`lez/programs/system_upgrader/core/src/lib.rs:1-2`), not user headers. Its limit: the committee (the channel key, 7.1) can upgrade the clock that every height check reads |
| A8 | each guest fits the loader's limits (at most 20 segments, 8 loadable segments, 4 MiB) (`lee/program_loader/src/lib.rs:18-30`) | DEP-1 |
| A9 | the wallet's file modes | 7.1's checks enforce 0600 regardless |
| A10 | the wallet's output strings are stable at v0.4.1 | parser fixtures (9.1), every 9.2 case |
| A11 | the copied binaries run after `$TMPDIR` is cleaned | DEP-3 |
| A12 | a genesis whose only action is one `supply_account` to a fresh key sets up, self-stakes and produces blocks (8.2) | DEP-1 (every throwaway run uses it) |

## Changelog

Revision 5 (17 December 2026, the app's version 0.2.1, task DOC), from `DESIGN-0.2.1` draft 2.

- **Header:** the revision 5 note.
- **7.6:** the usage text names `$TMPDIR`, `/tmp`, `/private/tmp` and `/private/var/folders` for `throwaway`, as the admin README and `layout::temp_roots` do.
- **8.1:**
  - corrected: each chain's copies are checked against the sha256s it recorded at `init`; no list of accepted builds exists, and RS L2's status is stated (0.2.1-D16);
  - LEZ built without RISC Zero's recursion programs, a proving call returns an error, and the sizes (0.2.1-D15-A);
  - `-oso_prefix` through a link wrapper (0.2.1-D19).
- **8.4:** the identity check's four kinds of `unknown` (0.2.1-D18).
- **9:** the 0.2.1 tests.
- **Changelog, revision 4:** 8.1's entry corrected the same way.
- **Brought in line with the built code (18 December 2026, task DOC2):** 8.1's sizes confirmed by the build (N2) with the whole package's darwin size, the LEZ suites that pass on it, and the `-oso_prefix` claim limited to what a local rebuild shows (CI1 compares CI's darwin binaries with a local build).

Revision 4, D04 (14 December 2026, phase G round 4, task D04): in line with the round-4 changes T1 and T4, each statement checked against the code.

- **Header:** the D04 note.
- **7.5:** the relayer's and `xmr-lez-client`'s command-line `shown_as` say "this computer" (R4-D6), so the table shows "this computer" and the 0.2.0 note says where "this Mac" is left (the v1 tools and their recorded outputs). D03's entry below keeps its history.
- **9.1:** CI runs the host tests on Linux x86_64 (ci.yml `unit-tests`, R4-D1).
- **Checked and unchanged:** 7.6's two `--kind` lists (v1 `stagenet|dev|throwaway`, v2 `app-dev|app-stagenet`); the admin tool's USAGE lists all five kinds, and a new test (`setup.rs`, R4-D7) keeps it and the parser's refusal to exactly the accepted kinds.

Revision 4, D03 (13 December 2026, phase G round 3, task D03): in line with the round-3 reports (F02, U02, N07, SF1) and the tests V01 and K02. Measured test numbers are left for the hand-off.

- **Header:** the D03 note.
- **7.5:** the view's "this computer" texts.
- **7.5 (repair R3-2-D03):** the pilot's copy now says "this computer" too (R3-1-F02), so the 0.2.0 note no longer marks it open; only the relayer's and `xmr-lez-client`'s own command-line `shown_as` still say "this Mac", and the pilot never copies them.
- **7.6:** the printed `CFG` includes `attest_program`; the usage text's kinds and what `--root` and `--alpha` are for.
- **8.1:** the info log cap of patch 0003 (3 files of up to 8 MiB).
- **8.3:** on an install's own chain, an equivocation gets only `disallow-set --emergency`, and consumption stays paused.
- **8.4:** the 0.2.0 badge `THIS COMPUTER`.
- **9.2:** the v2 preamble (app-stagenet at 2 s, ports 19600-19699, per-run observer keys, prebuilt guests, no v1), the changed cases, and the new rows DEP-6, B1-1 and B1-2; 9.2a T3 points to them.
- **10.1:** the view's "this computer" wording.
- **Fix VF-D03 (13 December 2026, after the verification VJ):** 7.1's wallet storage, 8.1 (its title and text) and 10.2 say "this computer" and "OS user", since 0.2.0 ships for Linux too (VD-10); 8.3: the operator commands the app shows work only while its stagenet stack runs (VD-8).

Revision 4, D02 (13 December 2026, phase G task D02): in line with the final build reports and code. Measured test numbers (T3, the package tests) are left for the hand-off.

- **Header:** the D02 note.
- **2.5:**
  - the mark's policy byte is `D` or `S` (`XMR-LEZ-PARAMS/2D`, `/2S`);
  - the program accepts any first P; binding a verified one is the tool's job;
  - the image-id table is filled in: four ids and `.bin` sha256s, equal to `expected_images.rs` and `MANIFEST.json`, with sizes and segments.
- **4.1:** `BadConfig` (81) also covers a changed `attest_program`.
- **4.8 row 6:** the helper scripts (`source_tree_hash.py`, `gen_expected_images.py --check`), and the local reproducibility result (8 of 8 identical).
- **8.1:**
  - the WAL bound: a 64 MiB setting, stated as a WAL under 80 MB (setting plus one write burst);
  - no rapidsnark: the vendored crate is patched, so no rapidsnark, ffiasm or GMP is linked and there is no rapidsnark rpath.
- **9.2a:** T2's host part passed; T4's local part passed.
- **Checked and unchanged:**
  - 2.2-2.3: tags 0x27 and 0x28, and the sizes 110 / 307 and 407 / 508;
  - 3.3: `Consume` is 333 / 434 bytes;
  - 4.1: 83 `AttestProgramMismatch`;
  - 4.5: C9a after C9 and before C10, and C15 against the pending P;
  - 4.6: `SetConfig` writes P once;
  - 2.5: A1 (`Actor(own, own)` and `from == None`).

Revision 4 (12 December 2026, phase G task D01): programs ABI v2 for the installable app 0.2.0, from `DESIGN` 5.2 as amended by its draft 2 (RS, RF) and spike S0 (PASS).

- **Header:** v2 and v1 marked; v1 kept for the alpha's stagenet deployment, operated only with the frozen v1 binaries of the tag `v1-alpha`; S0's results.
- **1:** v2 programs ship prebuilt (`prebuilt/v2/`); the image-id tool's own workspace; the Rust standalone module. `DESIGN` 5.2's "the tools carry both v1 and v2" is replaced, per RS M5, by "the tools carry only v2".
- **2.2-2.3:** v2 `CFG` (tag 0x27, 110 / 307 bytes) and `USED`-pending (tag 0x28, 407 / 508), each with `attest_program` last; old tags not reused.
- **2.4:** C's read of `VP` uses the P the `Consume` names, bound to `CFG` (B1).
- **2.5:** for v2 the admin is the program's own header account (A1); only the policy is compiled in; mark version 2; every v2 deploy immutable (D7); trusted image ids in reviewed source (RS H1; table to be filled from P05); v1 text kept.
- **3.2-3.4:** `Consume` and `SetConfig` gain `attest_program`; `Consume` is 333 bytes for the alpha (434 at most); v2 admin shapes are `<P>@<P>:sign` or `<C>@<C>:sign`, signed by the header account, with the admin as payer.
- **4.1:** exit code 83 `AttestProgramMismatch`; `NotAdmin` in v2 terms.
- **4.2, 4.4, 4.6:** `require_admin(own)`; v2 pending tags; `SetConfig` writes `attest_program` once, a change exits `BadConfig`.
- **4.5:** C9a, the stage-1 binding check, before P's `Read`; C15 against the pending value.
- **4.8 row 6:** the v2 mark, the rzup archive hashes, the committed guests built twice and byte-identical, the blocking macOS CI rebuild.
- **7.1:** v2 deployment roots under `<data>`; the header keys are the admin keys, in the same wallet; `programs_abi` and `lez_version`.
- **7.3:** the relayer's v2 `Consume`.
- **7.6:** `install-programs` (sha256 and compiled-in image ids, mark, policy), kinds `app-dev` and `app-stagenet`, compiled-in test keys, `consumer-config` sending P's id and binding only a verified P, `create-agreement` checking `CFG.attest_program`, immutable v2 deploys, `programs_abi` required, `init`'s sweep check (RS M2) and `--copy-binaries`; `build-programs` gone.
- **8.1:** binaries from the package, copied per deployment and checked against an accepted list (RS L2; revision 5 corrects this: they are checked against the sha256s the chain recorded at `init`, and the list was never built, 0.2.1-D16); the Rust standalone module, no Python; the Linux `/proc` identity check, failing closed (RS M3); A11 retested with `/nix/store` unreadable.
- **8.2:** the v2 setup order.
- **8.3:** per-install deployments and their ports.
- **9:** T1-T4 (9.2a); T1 passed.
- **10.1, 10.2:** the admin text for v2 ("the program's own header account").


Revision 3 (11 December 2026): what the phase D build (`../lez/build-reports/phase-d-build-2026-12-10/*.json`), its tests and reviews (`../lez/build-reports/phase-d-test-2026-12-11/*.md`) and the final run (`evidence/phase-d-standalone-2026-12-11.json`) found. Each item was checked against the code and the LEZ line it cites; rejected items are listed in `../lez/build-reports/phase-d-test-2026-12-11/spec.md`. Behaviour changes only where `fix.md` changed the code to match.

- **Published test keys** (harness.json design_errors 0-2): LEZ funds the two published test accounts on every chain, so `init` sweeps them into the admin (7.1, 8.2 step 1, 10.2; DEP-5); the claim of D-07(a) below is wrong; the secrets are at `Justfile:178-179`.
- **Sweep and R10** (admin.json design_error 3, deviations 0 and 3): the sweep and `deploy` are exempt from R10's dry run and twice-the-reserve rule, and the sweep's own check is stated (7.6, 8.2 step 1).
- **Unable to pay** (admin.json design_error 2, deviation 1; client.json design_error 2): a residue of 1 or more passes the wallet's balance ≥ amount pre-check, which refuses below it with "Can not pay for operation" and no report (7.2, 8.2 step 1, DEP-5).
- **Init marker** (admin.json deviation 2): `init` records `complete: true` only at the end and other commands refuse without it (8.2 step 1).
- **Stranding lists** (admin.json design_errors 0 and 1): `consumer-config` also lists unpublished agreements; `disallow-set` leaves out blocked ones (7.6).
- **BadState** (c-logic.json design_error 0; p-logic.json design_errors 0 and 1): only P exits `BadState`, for the other stage's sender at a pending `VP`, a `Verified` from P's own actor at a non-pending actor, and F2; C never does (4.1, 4.2 steps 2 and 3).
- **Order in continuations** (c-logic.json deviation 0; p-logic.json deviation 0): where the expected sender comes from the pending record, the record is decoded first (4.2 step 2, F1).
- **Receiver in continuations** (c-logic.json design_error 1; p-logic.json design_error 3): continuations do not re-check the receiver; the parenthesis in 2.4 item 1 is gone (2.4).
- **C11** (c-logic.json design_error 2): states the sender check and the `StateReply` decode (4.5).
- **CreateAgreement step 6** (c-logic.json design_error 3): states the `AGR-pending` and `Reply::BlockId` decodes (4.6).
- **F1** (p-logic.json design_error 2): the `Verified` message is decoded after F1, else `BadMessage` (4.3).
- **SetConfig order** (c-logic.json deviation 5): `allowed_sets` is compared as an ordered list (4.6).
- **Largest message** (foundation.json design_error 0): P's `AddSet`, 1,632 bytes for the alpha and 1,733 at most, not `RegisterSet`'s 1,569 (3.3).
- **Reproducible image ids** (foundation.json design_error 1, deviations 0-2): the build root is the workspace root, `sha2` is checked too, and image ids come from `alpha/lez/programs/image-id` (4.8 rows 1 and 6).
- **Build parameters** (review-programs.md design error 2; fix.md design error 5, M-1): each binary carries its parameter mark and builds are locked per base folder, so the recorded parameters are the compiled ones (4.8 row 6).
- **Slice indexing** (review-programs.md design error 1; fix.md design error 7): the protocol crate's guarded indexing is stated (4.2).
- **Output markers across apps** (fix.md design error 6, L-1): any allowed set can block any app's output; all allowed sets must be trusted by all apps (2.1, 10.2).
- **Withheld address** (review-tools.md design error 3; fix.md design error 1, H1): the coordinator marks a withheld address with `address_withheld` and `create-agreement` refuses `AddressNotWithheld` otherwise (7.6).
- **Identity re-checks** (review-tools.md design error 4; fix.md design error 2, H2): the check of 8.1 is repeated with the same pid before each send, before `dropped`, after each readback and before the admin writes its files (7.3 R11, 7.5, 8.1 item 3).
- **Hash before inclusion** (review-tools.md design error 5; fix.md design error 3, M2): the wallet prints the hash and then waits for inclusion, so `submitted` is logged as the hash streams (7.2, 7.3 R11).
- **Ledger write-ahead** (review-tools.md design error 6; fix.md design error 4, M1): `register-set` writes its ledger line before the send under `run/lez/.xmr-lez.lock` (7.6).
- **Gas ceiling** (fix.md design error 8, L9): the ceiling and the reserve check apply to the dry run only (6.3).
- **Stale citations** (client.json design_errors 0 and 1; review-tools.md design errors 1 and 2; fix.md design error 9): `lez_standalone.py` and the coordinator lines, and the dry-run report's printer `lez/wallet/src/fees.rs:126-147` with its `fee payer`, `base fees` and `signer authority` lines (7.2, 7.6, 8.1, 8.2); D-06 below cites the coordinator before it moved.
- **Stage names** (client.json design_error 3, deviation 1; relayer.json deviation 7): 7.5 lists `already_published`, `already_consumed`, `applied`, `already_applied`, `transitional`, `lez_error`, `unknown` and `error` (7.5).
- **not_submitted on the consume side** (relayer.json design_error 2): "not consumed yet" (7.5).
- **created_at** (relayer.json design_error 0): R2 accepts the package's `created_at` as a JSON integer, as the coordinator writes it (7.3).
- **Exits of status, registry and plan** (relayer.json design_error 1): stated (7.1).
- **R9 and K6 with another statement** (relayer.json design_error 3): the other transaction's outcome is reported under `resumed_transaction` and the run goes on to its refusal (7.3).
- **K4** (relayer.json design_error 4): runs C8 to C19 (7.3).
- **Policy in consume** (relayer.json design_error 5): checked after K2, as C2 does (7.3).
- **status and OUT** (relayer.json design_error 6): `OUT`'s key comes from the publication transaction (7.3).
- **plan** (relayer.json design_error 7): reads LEZ and takes `--action-reference` (7.3).
- **Revert text** (smoke.json design_error 2): its cycle count is the failing delivery's only; charges are reported from the metered figure (4.1).
- **Gas and sizes** (smoke.json design_errors 0 and 1; final.md design errors 1 and 2): 6.2 now holds the measured cycles, declared limits and transaction bytes; the largest `Publish` is 20.5% of the cap; a three-approval publication costs about 8.6M fee units; A2 was high, A3 holds (6.2, 10.4).
- **Block capacity** (final.md design error 3): seven three-approval or four five-approval publications per block at the measured limits, derived, not measured (6.3).
- **Immutable headers** (cases-adm.md design errors): DEP-2 settled 2.5: the loader enforces `immutable` and the wallet's help text is wrong (2.5, 10.4 A7).

Revision 2 (10 December 2026): applies a security review (D-01 to D-11) and a feasibility review (LEZD-1 to LEZD-6) of revision 1. Each finding was checked against the spec sources and the LEZ source at `3478211` before it was applied or rejected; nothing was run on a chain. The grounding note is unchanged: no finding showed it wrong (its `getAccountView` row, "the nonce and that actor's state", is correct; what was missing was this document's presence rule, LEZD-2). Both reviews' source-level support for A1 is now cited (5.3, 10.4).

- **D-01 applied.** `SetConfig` no longer carries `paused`: the first `SetConfig` for an app creates `CFG` paused, later ones keep the stored flag, and only `SetPaused` changes it, so reconfiguring during an incident cannot reopen consumption (3.2, 4.6, 7.6, 8.2 steps 5-6, 8.3; ADM-5).
- **D-02 applied, with two changes to the proposed fix.** New admin instruction `BlockAgreement`, which writes a write-once blocked `USED` record (tag `0x26`); `Consume` then exits the new code 82 `AgreementBlocked` at C4; the relayer, `status` and the app report `blocked`; new command `block-agreement` (2.2, 2.3, 3.2, 3.4, 4.1, 4.5, 4.6, 6.2, 7.3, 7.5, 7.6; ADM-6). 4.4 now says that disallowing a set strands the agreements bound to it, and `disallow-set` and a set-dropping `consumer-config` refuse while they would strand any, unless `--emergency` is given (ADM-7). Changes: the block is irreversible, so it stays an operator's decision after review and `xmr-pilot` never sends it by itself (8.3, open question 5); and the stranding check reads the admin tool's own `agreements.jsonl` (the tool creates every `AGR`) and LEZ, not the coordinator's records.
- **D-03 applied.** `init` records the zone id and pins it as `zone_id` in every wallet config; `lez_standalone.py start` refuses a port that is already taken; every tool run and every app poll checks that the pid `our_process()` vouches for owns both listeners and that `getZoneId` matches, and reports `sequencer: unknown` otherwise, with no stage shown as success (7.1, 7.3 R1, 7.5, 8.1, 8.4; DEP-4). The genesis hash is not stored separately: the zone id is SHA-256 of the channel id and the genesis hash (`lez/sequencer/service/protocol/src/lib.rs:25-30`). The text states the limit: the zone id is public, so its comparison catches a wrong home, not a deliberate impostor; the listener check is the defence.
- **D-04 applied (the first option).** `min_approvals` is removed from `CFG`, `SetConfig` and `USED-pending`; C18 compares `VP.threshold` and `VP.approval_count` with `min_threshold`, which `SetConfig` bounds to 1-5; `consumer-config` refuses an allowed set whose threshold is below it; 2.3 and 10.1 say the publisher chooses the approval count (2.2, 2.3, 3.2, 4.1, 4.5, 4.6, 7.6, 8.2; CON-009). The second option, a relayer that submits more than t approvals, was not taken: `docs/02` 8.2 asks relayers for exactly three, and anyone can publish first with exactly t.
- **D-05 applied in part.** `deploy` refuses kind `stagenet` without `--immutable`; both headers are read back and must show `immutable = true` and the recorded image ids, stored in `deployment.json` and printed by `show` (2.5, 7.6, 8.2 step 3; DEP-1); 2.5, 8.3, 10.1 and 10.2 now state that the admin identity cannot be rotated and what a compromised admin key can do, including taking every unpublished agreement's `VP` slot through a set of its own. **Rejected: the split into an operator identity and a password-protected registry identity.** Reason: in the alpha one macOS account holds the admin wallet and all five observer signing keys (`OBSERVER` 2). With the observer keys alone an attacker already takes any unpublished agreement's `VP` slot under the real set, and can even complete it, since every field C13 compares is public in the `CreateAgreement` transaction. The split would add a second compiled-in identity and per-instruction permissions to both immutable programs without raising the bar for that attacker. It belongs with independent observers, which means a new deployment anyway (8.3).
- **D-06 applied, extended.** `create-agreement` now requires a coordinator record that was never bootstrapped and has no candidate, and no longer claims that this proves no payment was made. The proposed fix assumed the address stays inside the coordinator until bootstrap or reveal, but `xmr-coordinator create` returns it to its caller (`crates/xmr-coordinator/src/main.rs:271-277`). So the coordinator change of section 1 also withholds the address from `create` and adds `address`; `address` and `bootstrap` refuse until `create-agreement` has written `lez-agreement.json`, with the `AGR` block, after `AGR` read back (1, 7.6, 8.4, 10.1; CON-007).
- **D-07 applied, with a different mechanism for (a).** (a) The deployment's genesis funds a fresh admin key instead of LEZ's published keys, on every kind of deployment, so no published key holds funds and there is no genesis wallet (7.1, 8.2, 9.2; Assumption A12; LIVE-001 uses its own funded account). Sweeping the published accounts after funding, the proposed alternative, was not taken because it would leave the published private supply. (b) The sequencer home, with `channel_signing_key`, moves under `secrets/<deployment>/` and is never bundled (7.1, 8.1, 9.4); 7.1, 10.2 and A7 state that the channel key is the zone's whole committee and can approve an upgrade of the clock that every height check reads.
- **D-08 applied.** R7 takes the published side from the publication transaction (`getTransaction` with the logged hash, or the public transactions of `getBlock(VP.published_at_lez_height)`), finds the `Publish` in its bytes by the statement hash, verifies both sides and names the observers whose signatures are on both hashes; ATT-012 requires such a pair (7.3, 9.1, 9.2).
- **D-09 applied.** Multi-record decisions use consistent reads bracketed by `getLastBlockId`, report `transitional` while blocks land, and raise `lez_error` only for a contradiction at a stable height (2.4 item 4, 7.1, 7.3 K3 and `status`; 9.1).
- **D-10 applied, with a different rule for throwaway runs.** One append-only `alpha/run/lez/registered-sets.jsonl`, outside every deployment and never pruned, records each registration on a `stagenet` or `dev` deployment with its zone and program ids; `register-set` refuses a set listed for another zone (7.1, 7.6; 9.1, ADM-4). Throwaway runs are not appended. Instead a throwaway deployment accepts only test keys, so a real set can never be registered on one; that closes the same gap without every test run growing the ledger.
- **D-11 applied (the second option).** C9 now cites only item 6's per-agreement cap, and 10.2 records the missing global cap, justified by the valueless action; a value-bearing action needs a new consumer, and so a new deployment, anyway.
- **LEZD-1 applied.** Funding names the recipient by its initial key (`--to-initial-key`), never `--to`; initial keys are parsed from `account new` and recorded; balances are checked after funding; new `fund` command; extra test payers are funded the same way (7.2, 7.6, 8.2, 9.1, 9.2).
- **LEZD-2 applied.** "Present" is defined once in 2.4 item 4: a non-null view with a non-empty state for the selected program; R4, R7, R8, K3 and `status` use it (9.1; NP-2).
- **LEZD-3 applied.** `deploy` creates exactly `segment_count(user_elf)` fresh segment accounts per guest after the build, records them, and uses a fresh set of that size after a partial failure; `init` creates only the header accounts (7.6, 8.2; DEP-1).
- **LEZD-4 applied.** CON-003 and LIVE-004 send both transactions at once from two wallet homes with raw `--allow-revert`, count only runs in which both land in one block, retry at most five times and then use a home with 15 s blocks, and record both block ids, both receipts and the loser's re-simulated code (5.3, 9.2, 10.4).
- **LEZD-5 applied (the first option).** `consume` gains K6, the resume from a logged hash, and both resume steps (R9, K6) now run right after the package is read, so that a later pause cannot hide the outcome of what was sent; CON-012 is produced from a logged consume that reverted on chain (7.3, 9.1, 9.2; LIVE-008 now covers `consume`).
- **LEZD-6 applied.** DEP-1 now expects a root `Read` to exit `BadSender`; `Read` replies are checked on chain in CON-001 (deliveries 2, 4 and 6; the review said 5-6) and NP-1.

Revision 1 (10 December 2026): first design for phase D, from the two grounding reports (`grounding/lez-v0.4.1-programs.md`; `../lez/standalone/README.md`) and a re-reading of the LEZ v0.4.1 source lines cited above. Departures from the grounding note's sketch (its section 13): the per-app allowed-set list is a separate `APP` record holding copies of registry bytes from content-addressed `SET` records, so that sets stay content-addressed and immutable while a publication still consults one actor; `APP` and `CFG` carry the pause flags; the output marker is keyed by `(xmr_network, txid, output_index)`; `APP` receives the statement hash from P's own `VP` actor instead of re-hashing the statement; consumption writes a separate `ACT` record so that the check-and-mark and the action are two writes in one transaction; registration refuses thresholds above five; the relayer drives LEZ's wallet binary and reads receipts and records itself. Departures from other documents: allow lists and pauses exist in P as well as in C (2.2, against PLAN's default), and the consumer also requires the agreement's `observer_set_id` and `not_after_lez_height` (4.5 C13, stricter than `ADDENDUM` 8).
