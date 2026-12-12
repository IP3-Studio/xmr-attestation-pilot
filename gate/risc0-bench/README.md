# Phase B gate: RISC Zero cycles for the attestation check (BIP-340)

This folder measures, in the RISC Zero executor that LEZ v0.4.1 uses, how many cycles the
LEZ attestation program's own work costs:

1. read the input frame (like LEZ's `read_input_frame`)
2. decode the observer registry (`Registry::decode`, which lifts all 5 x-only keys)
3. decode the statement, check the Stage A policy and expiry, compare the registry's
   `observer_set_id` with the statement's, and compute `statement_hash`
4. run `xmr_attest_protocol::verify_approvals` (BIP-340, k256) over the approvals

The code under test is the protocol crate itself (`alpha/crates/xmr-attest-protocol`); the
inputs are the real vectors in `alpha/vectors/v1-alpha.json` (cross-checked against
`reference/python`). The host checks every case natively first, then checks that the guest
returns the result the vector expects.

The guest is built twice from one source (`guests/guest-core`):

- **accelerated** (`guests/guest-accel`): `[patch.crates-io]` swaps in RISC Zero's forks of
  `k256`, `sha2` and `crypto-bigint`, so the secp256k1 arithmetic runs on the zkVM's bigint
  precompile and SHA-256 on its SHA precompile;
- **plain** (`guests/guest-plain`): the same crates straight from crates.io.

The host only executes (no proving), with `risc0_zkvm::default_executor()`, which without the
`prove` feature is r0vm 3.1.0. It also reruns the 3- and 5-approval cases with
`session_limit(Some(10_000_000))`, which is how LEZ meters a call at a 10M gas limit.

## Verdict

**The gate passes; the alpha keeps BIP-340.** With the accelerated forks, the whole check costs
978,386 user cycles for 3 approvals (9.8% of the 10M per-transaction and per-block cap) and
1,521,343 for 5 approvals (15.2%). Both ran to completion under the 10M session limit.

Without the forks it does not fit: plain crates.io k256 needs 17,528,786 user cycles for 3
approvals and stops at the 10M session limit. The accelerated forks are therefore required,
not optional.

## Results

Every number comes from `./run-bench.sh run` (2026-12-10, Apple Silicon, r0vm 3.1.0). The full
output is in `results/` (`results.json`, `host-output.txt`, `r0vm-info.log`,
`r0vm-info-summary.txt`, `elf-and-tools.txt`).

- *User cycles* are `SessionInfo::cycles()`, the cycles LEZ meters and charges as gas.
- *Total cycles* are the sum of 2^po2 over segments, which is what proving pays for. LEZ gas
  does not count them.

For every one of the 28 runs (7 cases × 2 builds × 2 modes), r0vm's own `RISC0_INFO` report gives the
same user and total counts as the host (`results/r0vm-info-summary.txt`, `match_host=True`).

### Whole check, protocol mode (the real `verify_approvals`)

| Build | Case (vector) | Guest result (exit code) | User cycles | % of 10M | Total cycles | Segments (po2) |
|---|---|---|---:|---:|---:|---|
| accelerated | 0 approvals (`approvals-below-threshold-zero-approvals`) | BelowThreshold (5) | 162,261 | 1.6% | 262,144 | 1 (18) |
| accelerated | 1 approval (`approvals-below-threshold-1-of-3`) | BelowThreshold (5) | 433,334 | 4.3% | 524,288 | 1 (19) |
| accelerated | **3 approvals** (`approvals-valid-exactly-t-3-of-5`) | accepted (0) | **978,386** | **9.8%** | 1,048,576 | 1 (20) |
| accelerated | 4 approvals (`approvals-valid-t-plus-1`) | accepted (0) | 1,247,536 | 12.5% | 1,572,864 | 2 (20, 19) |
| accelerated | **5 approvals** (`approvals-valid-all-n-5-of-5`) | accepted (0) | **1,521,343** | **15.2%** | 2,097,152 | 2 (20, 20) |
| accelerated | 3 approvals, 3rd forged: s bit flipped (`approvals-bad-signature-s-bit-flipped`) | BadSignature (4) | 978,580 | 9.8% | 1,048,576 | 1 (20) |
| accelerated | 3 approvals, 3rd signs another hash (`approvals-bad-signature-over-other-statement-hash`) | BadSignature (4) | 979,322 | 9.8% | 1,048,576 | 1 (20) |
| plain | 0 approvals | BelowThreshold (5) | 1,299,366 | 13.0% | 1,572,864 | 2 (20, 19) |
| plain | 1 approval | BelowThreshold (5) | 6,708,914 | 67.1% | 7,340,032 | 7 (20 ×7) |
| plain | 3 approvals | accepted (0) | 17,528,786 | 175.3% | 18,874,368 | 18 (20 ×18) |
| plain | 4 approvals | accepted (0) | 22,939,172 | 229.4% | 24,117,248 | 23 (20 ×23) |
| plain | 5 approvals | accepted (0) | 28,349,103 | 283.5% | 29,884,416 | 29 (20 ×28, 19) |
| plain | 3 approvals, 3rd forged: s bit flipped | BadSignature (4) | 17,528,781 | 175.3% | 18,874,368 | 18 (20 ×18) |
| plain | 3 approvals, 3rd signs another hash | BadSignature (4) | 17,528,382 | 175.3% | 18,874,368 | 18 (20 ×18) |

How the 0- and 1-approval cases were measured: they run exactly like the others, using the
vectors' below-threshold cases. `verify_approvals` verifies the approvals it gets (none, or one
valid one) and then returns `BelowThreshold`. The guest exits with code 5, and the host checks
that the exit is `Halted(5)`. They are rejection runs, not a cost model with the signatures
subtracted.

For the forged cases, the numbers are the cycles until failure. `verify_approvals` stops at
the first bad signature, and in these vectors the bad one is the third, so failure comes
after three verifications. A forged signature in first position was not measured.

### Where the cycles go (guest `env::cycle_count()` deltas, protocol mode)

| Step | accelerated | plain |
|---|---:|---:|
| before `main` (cycle count at entry) | 365 | 365 |
| read frame + parse approvals (0 → 5 approvals) | 535 → 2,227 | 535 → 2,227 |
| `Registry::decode` (5 keys, each `lift_x`) | 147,497 | 1,245,642 |
| statement decode | 3,324 | 3,324 |
| Stage A policy + expiry | 319 | 319 |
| `observer_set_id` of registry == statement's | 4,613 | 24,120 |
| `statement_hash` | 2,307 | 21,760 |
| `verify_approvals`, 0 / 1 / 3 / 4 / 5 approvals | 103 / 270,915 / 815,154 / 1,083,928 / 1,357,494 | 103 / 5,409,390 / 16,228,449 / 21,638,459 / 27,048,149 |
| after last checkpoint (journal commit + exit) | 3,197–3,198 | 3,197–3,198 |

The deltas add up exactly to the executor's user cycles. For example, accelerated with 3
approvals: 365 + 1,610 + 147,497 + 3,324 + 319 + 4,613 + 2,307 + 815,154 + 3,197 = 978,386.

Everything except `verify_approvals` costs 163,232 cycles accelerated (978,386 − 815,154). Most
of that is the registry decode.

### One BIP-340 verification (per-signature mode)

Per-signature mode follows `verify_approvals` rule for rule, but reads `cycle_count()` around
each `bip340::verify`:

| Build | Case | Cycles per `bip340::verify` | Run's user cycles |
|---|---|---|---:|
| accelerated | 1 approval | 270,797 | 433,648 |
| accelerated | 3 approvals | 270,797, 273,148, 270,576 | 979,109 |
| accelerated | 4 approvals | 270,797, 270,576, 270,191, 270,993 | 1,248,475 |
| accelerated | 5 approvals | 270,797, 273,148, 270,576, 270,191, 270,993 | 1,522,830 |
| accelerated | 3rd forged (s bit flipped) | 270,797, 273,148, **270,775 (fails)** | 979,303 |
| accelerated | 3rd signs another hash | 270,797, 273,148, **271,517 (fails)** | 980,045 |
| plain | 1 / 3 / 4 / 5 approvals | 5,409,272 each | 6,709,228 / 17,529,509 / 22,940,111 / 28,350,590 |
| plain | 3rd forged (s bit flipped) | 5,409,272 ×2, **5,409,272 (fails)** | 17,529,504 |
| plain | 3rd signs another hash | 5,409,272 ×2, **5,408,873 (fails)** | 17,529,105 |

The precompiles are in use. In the accelerated build, r0vm reports these ecalls in protocol
mode (calls / cycles):

| Approvals | BigInt | Sha2 |
|---|---|---|
| 0 | 1,355 / 46,070 | 12 / 1,092 |
| 1 | 3,208 / 184,417 | 16 / 1,388 |
| 3 | 6,925 / 462,649 | 24 / 1,980 |
| 4 | 8,764 / 599,009 | 28 / 2,276 |
| 5 | 10,629 / 739,009 | 32 / 2,572 |

The plain build makes no BigInt calls. Its only Sha2 calls are the zkVM's own, 5 calls
(370 cycles) in protocol mode; the `sha2` crate runs in software there.

### At LEZ's cap: `session_limit(Some(10_000_000))`

| Build | 3 approvals | 5 approvals |
|---|---|---|
| accelerated | ran to completion, `Halted(0)`, 978,386 user cycles | ran to completion, `Halted(0)`, 1,521,343 user cycles |
| plain | `Session limit exceeded: 10000000 >= 10000000` | `Session limit exceeded: 10000000 >= 10000000` |

In LEZ, the plain build would run out of gas, revert, and be charged its full `gas_limit`.

### Guest ELF against the LEZ program loader limits

The ELF is the user ELF, which is what gets deployed. LEZ attaches the v1compat kernel when it
runs the program. PT_LOAD count and memory use LEZ's own `loadable_memory` logic, and
`riscv32-unknown-elf-readelf -lW` gives the same values (`results/elf-and-tools.txt`).

| | accelerated | plain | LEZ limit |
|---|---:|---:|---|
| user ELF bytes | 220,240 | 255,560 | — |
| segment accounts at 96 KiB chunks | 3 | 3 | ≤ 20 (`MAX_PROGRAM_SEGMENTS`) |
| PT_LOAD segments | 4 | 4 | ≤ 8 (`MAX_LOAD_SEGMENTS`) |
| Σ p_memsz (loadable memory) | 146,924 | 182,404 | ≤ 4,194,304 (`MAX_LOADABLE_MEMORY`) |
| `ProgramBinary` with v1compat kernel | 252,664 | 287,984 | — |
Image ids and ELF hashes (also in `results/results.json` and `results/elf-and-tools.txt`):

- accelerated
  - image id `7c94029d17bfd8f61ad8fc141bdb31762ed7466c6f5573272894ce7983cd1a72`
  - ELF sha256 `19f3212796c88d249772df23b61749e2239594776a87fb403b4bd1e7e51d15f8`
- plain
  - image id `98080ddf7e1f4b168abc185116f244a45c45402bc35aa86f2684eeeea4244898`
  - ELF sha256 `4e40f6b62b6cd5480af940cb5afa2d9faa6a75ce7f54eeae61989a2a7c9f9bba`

The limits are in `lee/program_loader/src/lib.rs` at :19, :24, :27 and :30. The resolver
asserts them at :377-387. The 96 KiB chunk size is documented there as a client-side choice,
not an enforced limit.

## LEZ v0.4.1 metering

Paths are in LEZ at tag v0.4.1, commit `347821138182b9daf09b5a8472ef003d959f51b2`.

- **Gas = user cycles.**
  - `lee/state_machine/src/program/mod.rs:107-119` runs a call with
    `session_limit(Some(cycle_budget))`.
  - `:124-165` (`execute_session`) returns `info.cycles()` and maps a hit limit to out-of-gas.
    `SessionInfo::cycles()` is the sum of segment user cycles (risc0-zkvm-3.1.0
    `src/host/api/mod.rs:388-421`, `src/host/api/server.rs:1111-1114`), with no paging and no
    po2 padding.
  - `:83-91` (`handle_message`) calls `run` with the budget that is left, and `:93-105`
    (`handle_message_metered`) adds the cycles to the transaction's running count.
  - A deployed program is loaded and then metered the same way
    (`lee/state_machine/src/validated_state_diff/public_backend.rs:89-95`). Calling it adds no
    per-byte loader charge; `LOADER_CYCLES_PER_BYTE` (`validated_state_diff/mod.rs:31-33`)
    applies to messages sent to the loader itself (`public_backend.rs:75-84`).
- **Per transaction.**
  - `lez/chain_state/src/apply.rs:729-751` (`settle_charged_transaction`) runs a public
    transaction metered at its declared `gas_limit`
    (`validated_state_diff/mod.rs:160-187`, `from_public_transaction_metered`).
  - `:752` charges `cycles.min(gas_limit)`.
  - `lez/programs/fee/core/src/validity.rs:56` rejects any `gas_limit` above `MAX_GAS_EXEC`.
  - `MAX_GAS_EXEC = 2 × TARGET_GAS_EXEC = 10,000,000`
    (`lez/programs/fee/core/src/market.rs:10, :13-15`).
- **Per block.**
  - `apply.rs:754-760` adds each charge to the block total through `accumulate_exec_gas`,
    which errors above `MAX_GAS_EXEC` (`validity.rs:102-108`).
  - The sequencer packs transactions by declared `gas_limit` against the same 10M
    (`lez/sequencer/core/src/lib.rs:105-122`), then snaps the total to what was charged
    (`:124-130`).
- **What a failure costs** (`validated_state_diff/mod.rs:538-552`, `charged_cycles`):
  - success: the metered cycles;
  - non-zero exit (`ProgramExitedWithCode`, `program/mod.rs:184-203`): the metered cycles,
    including the failing call;
  - panic or session limit: the full budget.

  The attestation program should therefore reject by exiting non-zero, never by panicking.
- **`DEFAULT_PUBLIC_CYCLE_BUDGET` (32M)** is defined at `program/mod.rs:23-26` for "public
  execution paths that do not carry a transaction-specific budget". No charged transaction
  gets it. Its non-test uses are:
  - `from_public_transaction` (`validated_state_diff/mod.rs:106-122`), which the chain uses for
    genesis transactions and for each block's fee and clock transactions (`apply.rs:215-221`,
    `:286-287`, `:296-297`);
  - `from_fee_settlement_invocation` (`:223`), for the fee reserve and refund invocations;
  - the unmetered `from_privacy_preserving_transaction` (`:323`);
  - the wallet-side simulation that prepares a private transaction's proof
    (`lee/state_machine/src/privacy_preserving_transaction/circuit/mod.rs:609-631`,
    `simulate_whole`).

  The wallet's public dry run does not use it. It simulates at the declared or configured gas
  limit, capped at `MAX_GAS_EXEC` (`lez/wallet/src/lib.rs:2660-2663`, `:2845`).
  `DEFAULT_GAS_LIMIT = MAX_GAS_EXEC` (`:87`), and a measured limit adds
  `public_gas_margin_percent` (`:2431-2435`).

  A charged private transaction runs at most the block's remaining exec gas
  (`apply.rs:535-563`). So for the attestation call, the binding limit is 10M.
- **Storage gas** is a separate dimension: a transaction's serialized `data_bytes`, at most
  `MAX_GAS_STOR = 1,000,000` per transaction and per block (`market.rs:25, :27`;
  `validity.rs:51, :112-118`; `apply.rs:761-767`). This benchmark does not touch it.

Applied to these numbers, the exec gas of an attestation call is its user cycles: 978,386 for
3 approvals and 1,521,343 for 5, plus whatever the real program adds around this work (see
Caveats).

## Versions and provenance

Versions follow LEZ v0.4.1:

- The root `Cargo.toml:146-149` names risc0-zkvm 3.1.0, risc0-build 3.0.7, risc0-binfmt 3.0.6
  and risc0-zkos-v1compat =2.2.3.
- `Cargo.lock:10442` resolves risc0-zkvm to 3.1.0, checksum `e204f853…`.
- `lez/docker/risc0-base.Dockerfile:34-37` installs rust 1.94.1, cpp 2024.1.5, r0vm 3.1.0 and
  cargo-risczero 3.1.0.

This folder's lock files have the same version and checksum as LEZ's `Cargo.lock` for these
crates: risc0-zkvm 3.1.0, risc0-zkvm-platform 2.2.3, risc0-binfmt 3.0.6, risc0-build 3.0.7
(host), risc0-circuit-rv32im/-keccak/-recursion 4.1.0, risc0-core 3.0.2, risc0-zkp 3.0.6,
risc0-groth16 3.0.6, risc0-zkos-v1compat 2.2.3, ecdsa 0.16.9, elliptic-curve 0.13.8 and
signature 2.2.0. The plain build's crates.io `k256` 0.13.4 and `sha2` 0.10.9 also match.

Two entries have no counterpart in LEZ's lock:

- `risc0-bigint2` 1.4.14, which only the accelerated guest uses, because the `k256` fork pulls
  it in. LEZ itself does not patch `k256`.
- The plain build's crates.io `crypto-bigint` 0.5.5. LEZ's root `Cargo.toml:282-285` patches
  `crypto-bigint` (together with `keccak` and `curve25519-dalek`) for its whole workspace, but
  not `k256` or `sha2`.

So a program built inside LEZ's workspace still has to add the `k256` and `sha2` patches itself.
The in-between case, LEZ's patched `crypto-bigint` with crates.io `k256`, was not measured.

Toolchain, all installed by rzup already, with nothing installed or changed:

- rustc 1.94.1-dev (06e01cb0d 2026-04-09) at `~/.risc0/toolchains/v1.94.1-rust-aarch64-apple-darwin`
- C toolchain v2024.1.5 (riscv32im-osx-arm64)
- r0vm 3.1.0, cargo-risczero 3.1.0
- host cargo 1.94.1

The accelerated forks are the ones the RISC Zero 3.1 docs list ("Precompiles" > "Patched
Crates"). `crypto-bigint`'s fork is the same commit LEZ itself patches in (root
`Cargo.toml:282-285`).

| Crate | Fork tag | Commit | codeload tarball SHA-256 |
|---|---|---|---|
| k256 0.13.4 | `risc0/RustCrypto-elliptic-curves` `k256/v0.13.4-risczero.1` | `7d4a8d6477e258ce4169ee4669cf92aee0582c39` | `800d05a46291b0dc1b8cfeb8d25b74c71925969c477a9df7e27f3c074dded153` |
| sha2 0.10.9 | `risc0/RustCrypto-hashes` `sha2-v0.10.9-risczero.0` | `8631fabdea7bdffa97b11868e04e73491d8e5bcf` | `f31a5b008bb68ceffaf9cc9400a3c8717fa88603bdef4b3ca3682a1d91c82eb9` |
| crypto-bigint 0.5.5 | `risc0/RustCrypto-crypto-bigint` `v0.5.5-risczero.0` | `3ab63a6f1048833f7047d5a50532e4a4cc789384` | `730a60cab7cafab391f146078df74b0ad2bcbb6d56bc1ae7fc26d13753b919bd` |

The tarballs are in `vendor/dl/` and are extracted next to them. The forks are patched in by
`path`, not `git = …, tag = …`, because cargo's git checkout could not write `.git/hooks`
inside the agent sandbox. `guests/guest-accel/Cargo.lock` shows `k256`, `sha2` and
`crypto-bigint` resolved to the path forks, with the fork `k256` pulling in
`risc0-bigint2 1.4.14`.

## How to rerun

Prerequisites: the rzup toolchains listed above in `~/.risc0` (or `$RISC0_HOME`), and `r0vm`
3.1.0 on `PATH`.

```sh
cd alpha/gate/risc0-bench
export CARGO_HOME="$PWD/../../.cargo-home"            # the alpha's shared cargo cache
export CARGO_TARGET_DIR="$TMPDIR/risc0-bench-target"
./run-bench.sh build   # guests (build-guests.sh) + host
./run-bench.sh run     # all cases; writes results/
```

- `build-guests.sh` runs the same `cargo build` command, with the same environment, that
  risc0-build 3.0.7 uses for a guest package: the rzup `RUSTC` and `CC`,
  `CFLAGS_riscv32im_risc0_zkvm_elf`, `RISC0_FEATURE_bigint2` (which the bigint2 fork needs at
  compile time) and the same `CARGO_ENCODED_RUSTFLAGS`, with `--locked`. The one difference:
  it keeps `CARGO_HOME`. risc0-build strips it, which would send the inner cargo to
  `~/.cargo`.
- The host is `host/` (`xmr-gate-host <accel ELF> <plain ELF> [--vectors FILE] [--json FILE]`).
  It wraps the user ELF in the v1compat kernel as LEZ's `attach_kernel` does
  (`ProgramBinary::new(elf, V1COMPAT_ELF)`). It writes each case's frame and calls
  `default_executor().execute`. It records user cycles, total cycles, segments and po2, the
  guest's checkpoints and the per-signature cycles. It asserts both the result and the exit
  code against the vector.
- `run` also reruns the host with `RISC0_INFO=1 RUST_LOG=info` and pairs r0vm's own reports
  with each case (`tools/summarize_r0vm_info.py`).
- Inside the Claude agent sandbox, two things needed help:
  - Cargo could not unpack two crates (`wasi-0.11.1` has a `.gitmodules`, `embedded-io-0.4.0`
    a `.vscode/`). `tools/unpack_crates.sh "$CARGO_HOME"` unpacks them without those entries.
  - The `run` step needs a local socket between the host and r0vm, so it was run with the
    sandbox disabled.

  Neither is needed in a normal terminal.

Guest input frame: `u32` LE length, then:

- `u8` mode: 0 is protocol, which calls `verify_approvals`; 1 is per-signature;
- `u64` LEZ height;
- `u32` length + registry bytes;
- `u32` length + statement bytes;
- `u8 n`, then n × (`u8` id length, id, 64-byte signature).

Journal: mode, status, approval count, the checkpoint values and the per-signature cycles.

## Caveats and what this does not measure

- It measures the attestation work, not a whole LEZ program. The real program also does a
  borsh `ReceiveInput` decode, account state reads and writes, and the `Transition` commit,
  so its gas will be higher than these numbers by that amount. That part is not measured
  here. For a sense of scale only, LEZ's own `docs/benchmarks/cycle_bench.md:21-26` lists one
  guest transition of its small system programs (clock `Tick`, fee `Distribute` and `Refund`)
  at 6,697–30,373 user cycles. That is not a measurement of this program.
- Rejections must exit non-zero, as this guest does, so they are charged their metered
  cycles. A panic is charged the full `gas_limit`.
- The registry decode (147,497 cycles) is the largest fixed cost. Checking the registry bytes
  against a stored `observer_set_id`, without lifting the keys again, would remove most of it.
  That is a design option and was not measured.
- The forks were patched by `path` to their tag commits, not by `git`, and the guests were
  built by a script that mirrors risc0-build, not by risc0-build itself.
- The bigint2 precompile sits behind `risc0-bigint2`'s `unstable` feature. That does not affect
  public execution, but it matters for the private, proving path.
- Proving was not run. Two full runs (the first to `$TMPDIR`, the second to `results/`)
  produced identical `results.json` cycle data.
- The results files contain this machine's local paths. Sanitize them before sharing them
  outside.
