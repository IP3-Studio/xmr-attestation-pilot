# Phase B LEZ gate: BIP-340 threshold approvals on LEZ v0.4.1

**Verdict: the gate passes. The alpha keeps BIP-340 and does not need to switch to Ed25519.**

The test publication does four things:

- decodes the 3-of-5 registry and the 264-byte statement;
- checks the statement against the registry and the Stage A policy;
- hashes the statement;
- verifies the BIP-340 approvals with `verify_approvals`.

It ran on LEZ v0.4.1's own public-execution path. LEZ charges:

- **1,070,661 gas** with 3 approvals, 10.7% of the 10,000,000 per-transaction cap (`MAX_GAS_EXEC`);
- **1,646,919 gas** with 5 approvals, 16.5% of the cap.

Each verification past the third adds 288,129 gas. This is a difference of two measurements, (1,646,919 − 1,070,661) / 2.

The numbers are identical on both executors LEZ uses:

- r0vm 3.1.0 over IPC, as in the Justfile's standalone sequencer;
- the in-process executor with the `prove` feature, as in the sequencer's Docker image.

Without RISC Zero's accelerated k256, 3 approvals do not fit at all: the run fails at the 10,000,000-cycle limit.

All numbers were measured on 10 Dec 2026, 12:30–12:31 GMT. The raw output is in `results/`, and each log's first line is the command that produced it.

---

## 1. How LEZ meters and caps public execution

The LEZ source is v0.4.1, commit `347821138182b9daf09b5a8472ef003d959f51b2`, fetched into `lez-src/` by `setup-lez.sh`. LEZ paths below are relative to `lez-src/`. risc0 paths are relative to `../../.cargo-home/registry/src/index.crates.io-1949cf8c6b5b557f/`.

### How gas comes out of the executor

| Where | What it does |
|---|---|
| `lee/state_machine/src/program/mod.rs:107-119` (`Program::run`) | Builds a fresh `ExecutorEnv`. The only setting is `session_limit(Some(cycle_budget))` (:113), plus the input. |
| same file, :93-105 (`handle_message_metered`) | Passes the remaining budget, `cycle_budget - cycles_used` (:100). |
| same file, :124-165 (`execute_session`), `prove` feature on | Runs `image_cache::execute` (:130), an in-process `ExecutorImpl` (`image_cache/mod.rs:149-160`). Cycles are `session.user_cycles` (`image_cache/mod.rs:173`). |
| same function, `prove` feature off | Runs `default_executor().execute(env, elf)` and takes `info.cycles()` (:132-134). |
| same function, on error | An error that starts with `"Session limit exceeded:"` becomes `LeeError::OutOfGas` (:149-151). |
| same file, :184-203 (`check_exit_code`) | `Halted(0)` is success (:190). Any other code becomes `ProgramExitedWithCode { code, cycles }` (:191). |
| `lee/state_machine/src/validated_state_diff/mod.rs:542-552` (`charged_cycles`) | Success: cycles used. Non-zero exit: cycles used plus that call's cycles (:549). **Any other error (panic, out of gas, bad output): the whole budget** (:550). |
| same file, :160-214 (`from_public_transaction_metered`) | The metered entry point. The charge is computed at :187. |
| `.../validated_state_diff/public_backend.rs:88-95` | A call to a deployed program goes through `load_program` (`program/mod.rs:213-227`: loader header plus segment chain, then `attach_kernel` at :207-209), then `handle_message_metered` (:95). |
| `.../validated_state_diff/mod.rs:33`, :554-577 | **Loading the program for a call is not charged.** `LOADER_CYCLES_PER_BYTE` applies only to messages sent to the program loader itself (`run_program_loader`). |
| `lez/chain_state/src/apply.rs:729-760`, :821 (`settle_charged_transaction`) | The transaction's `gas_limit` (:729) is the budget for `from_public_transaction_metered` (:732-734). Then `charged_cycles = charge.cycles.saturating_add(verify_gas).min(gas_limit)` (:752), with `verify_gas` = 0 for public transactions. The block total goes through `accumulate_exec_gas` (:755), and the receipt records `gas_exec: charged_cycles` (:821). |

### What `session_limit` is compared against, and what the gas number counts

These are in risc0-zkvm 3.1.0 and risc0-circuit-rv32im 4.1.0, the versions in LEZ's Cargo.lock.

- **The limit becomes a hard cap.** `risc0-zkvm-3.1.0/src/host/server/exec/executor.rs:191-192` turns `Some(limit)` into `CycleLimit::Hard(limit)`, which is passed to `exec.run` at :212.
- **The check runs before every step.** `risc0-circuit-rv32im-4.1.0/src/execute/executor.rs:241-249` runs `if self.cycles.user >= max_cycles { bail!("Session limit exceeded: …") }`.
- **Precompile cycles count as user cycles.** `cycles.user` is raised by `inc_user_cycles` (:460-461), which also counts precompile ecalls: the bigint ecall adds its cycles with `inc_user_cycles(cycles, Some(EcallKind::BigInt))` (:664-667).
- **Overhead is kept separately.** Paging cycles, reserved cycles and the power-of-two padding of each segment are tracked apart (:302-307) and are never compared with the limit.
- **The reported total is the same count.** `risc0-zkvm-3.1.0/src/host/api/mod.rs:402-408` defines `SessionInfo::cycles()` as the sum of segment user cycles, "without any overhead for continuations or po2 padding". Each segment's count comes from `segment.user_cycles()`: `api/server.rs:1114` for r0vm, `client/prove/local.rs:67` in process.

**So LEZ gas equals RISC Zero user cycles, including precompile cycles and excluding paging, reserved cycles and padding.** The bench confirms this case by case:

- each case is also run once directly on `default_executor()`;
- LEZ's charge equals that run's `info.cycles()` and its summed segment user cycles (the `direct executor:` lines in the logs);
- the power-of-two segment sizes, which are not charged, are listed beside them.

### Caps and budgets

| Item | Value | Source |
|---|---|---|
| `TARGET_GAS_EXEC` | 5,000,000 | `lez/programs/fee/core/src/market.rs:10` |
| `MAX_GAS_EXEC` = 2 × target | **10,000,000** | `market.rs:15`. The comment at :13 says it caps action-phase gas only; the reserve/refund and the fee/clock tail run unmetered. |
| Per-transaction cap | `gas_limit > MAX_GAS_EXEC` is rejected | `lez/programs/fee/core/src/validity.rs:56` |
| Per-block cap | summed charged exec gas ≤ `MAX_GAS_EXEC` (10,000,000) | `validity.rs:102-104` (`accumulate_exec_gas`), called at `apply.rs:755` |
| `MAX_GAS_STOR` | 1,000,000 bytes | `market.rs:27` |
| Unmetered budget, `DEFAULT_PUBLIC_CYCLE_BUDGET` | 1024·1024·32 = 33,554,432 | `lee/state_machine/src/program/mod.rs:26` |

**Where the 33.5M unmetered budget applies.** It is used only by `ValidatedStateDiff::from_public_transaction` (`validated_state_diff/mod.rs:105-122`, budget at :119), for two kinds of work:

- **Fee-exempt transactions.** `apply.rs:439-441` runs them through `LeeTransaction::compute_state_diff` (`lez/common/src/transaction.rs:177-191`). They are genesis, system injections and sequencer-stake operations (`lez/chain_state/src/classify.rs:153-154`, 215-222). Every other public transaction must declare a fee (`classify.rs:226-227`), so it is metered against its own `gas_limit`, which can be at most 10M.
- **The fee settlement tail** (`validated_state_diff/mod.rs:232-244`).

**The dry-run budget is also capped at 10M.**

- **Budget.** The wallet simulates with `budget = gas_limit.unwrap_or(config.gas_limit).min(MAX_GAS_EXEC)` (`lez/wallet/src/lib.rs:2661-2663`). The default `config.gas_limit` is `DEFAULT_GAS_LIMIT = MAX_GAS_EXEC` (`lib.rs:88`, `config.rs:191-193`).
- **Same metering as settlement.** `PublicRun::simulate` (`lib.rs:264-283`) calls `lee::simulate_public_transaction`. That function (`lee/state_machine/src/privacy_preserving_transaction/circuit/mod.rs:566-606`) runs programs through the same `handle_message_metered` (:287) and charges with the same `charged_cycles` (:605).
- **Declared gas limit.** The wallet sets it to `with_gas_margin(cycles).min(budget)` (`lib.rs:2683`), with a default `public_gas_margin_percent` of 25 (`config.rs:196-198`). For our publications that gives 1,338,327 with 3 approvals and 2,058,649 with 5. These are ceil(1.25 × measured), arithmetic only.

### risc0 versions and features used by LEZ

**Workspace pins** (`Cargo.toml:146-149`):

- `risc0-zkvm 3.1.0`, `default-features = false, features = ['std']`;
- `risc0-build 3.0.7`;
- `risc0-binfmt 3.0.6`;
- `risc0-zkos-v1compat =2.2.3`.

Cargo.lock resolves `risc0-circuit-rv32im` to 4.1.0.

**Host features:**

- `lee/state_machine/Cargo.toml:16` adds `client`.
- `:44` defines `prove = ["risc0-zkvm/prove", "dep:semver"]`.
- `prove` is forwarded by `lez/chain_state/Cargo.toml:34`, `lez/sequencer/core/Cargo.toml:57` and `lez/sequencer/service/Cargo.toml:80`.

**Which executor each sequencer build gets:**

| Build | Features | Executor |
|---|---|---|
| Docker sequencer (`lez/sequencer/service/Dockerfile`) | `ARG FEATURES="prove"` (:16, :27); also sets `RISC0_SERVER_PATH=/usr/local/bin/r0vm` (:72) | in process |
| `just run-sequencer-standalone` (`Justfile:141-144`) | `--features standalone`, no `prove` | `default_executor()` resolves to r0vm over IPC (`risc0-zkvm-3.1.0/src/host/client/prove/mod.rs:230-247`) |

**Guest patches** (`Cargo.toml:282-285`):

- `keccak` → logos-blockchain/sponges `3a56e997`;
- `curve25519-dalek` → risc0 `385adda1`;
- `crypto-bigint` → risc0/RustCrypto-crypto-bigint `3ab63a6f`.

LEZ does not patch `k256` or `sha2`. LEZ's guest programs are members of the root workspace (`Cargo.toml:6-79`, e.g. `examples/program_deployment/methods/guest` at :68), so they get these patches and the guest profile at `Cargo.toml:267-272`: `lto = "fat"`, `codegen-units = 1`.

**Toolchains:**

- Host: `rust-toolchain.toml`, Rust 1.98.1.
- Guest: `lez/docker/risc0-base.Dockerfile:34-37` installs rzup rust 1.94.1, cpp 2024.1.5, r0vm 3.1.0 and cargo-risczero 3.1.0.
- LEZ's own programs are built with `cargo risczero build` in Docker (`Justfile:24-35`).

**Nothing in LEZ disables the precompiles.**

- `Program::run` sets only `session_limit` and the input. The in-process path is a plain `ExecutorImpl::new(env, image)`.
- `grep -rn 'segment_limit_po2\|enable_syscall\|unstable\|RISC0_FEATURE\|bigint2\|coprocessor\|RISC0_DEV_MODE\|segment_limit' --include='*.rs' --include='*.toml' lee lez` finds only `sort_unstable` calls.
- `RISC0_DEV_MODE=1` appears only in the Justfile's test recipe (`Justfile:46`). It affects proving, not execution.
- The bigint2 precompile that the k256 fork uses has to be enabled when the guest is built, through `RISC0_FEATURE_bigint2`. Without it, `risc0-bigint2-1.4.14/src/lib.rs:49-60` fails compilation.
- risc0-build sets that variable both locally (`risc0-build-3.0.7/src/lib.rs:434`) and in Docker (`src/docker.rs:158`).
- The plain-k256 ablation (section 3) shows the effect on LEZ's own path.

### Program loader limits (`lee/program_loader/src/lib.rs`)

| Constant | Value | Where enforced |
|---|---|---|
| `MAX_PROGRAM_SEGMENTS` | 20 (:19) | `build_segments` (:205) and when the chain is walked (`get_program_via`, :172-189, check at :181) |
| `MAX_SEGMENT_DATA_LEN` | 96 KiB (:24) | Chunk size for the user ELF (:141, :209). The source calls it a "client-side batching choice, not a limit enforced by the program" (:23). At 20 standard chunks, that is 1,966,080 bytes of ELF. |
| `MAX_LOAD_SEGMENTS` | 8 PT_LOAD (:27) | asserted on deploy (:381) |
| `MAX_LOADABLE_MEMORY` | 4 MiB = 4,194,304, summed `p_memsz` (:30) | asserted on deploy (:385); computed by `loadable_memory` (:147-166) |

---

## 2. The test program

**Source.** `bench/guest/src/bin/xmr_attest_bench.rs` is a lee_core actor. It uses `lee_core::actor_entrypoint!` (`lee/state_machine/core/src/program/mod.rs:14`) and `run_actor` (:768-784). Its borsh message is either `Null` or `Attest { registry, statement, approvals, reject_by_panic }`.

**What `Attest` does:**

1. Decodes the registry and the statement.
2. Checks that the statement names this registry and passes `Policy::StageA`.
3. Computes `statement_hash`.
4. Runs `verify_approvals(&registry, &hash, &approvals)` against the registry's threshold, which is 3 of 5.
5. On success, writes `hash || count` (33 bytes) into the receiving actor's state with `write_once`. On rejection, it exits with code 10–13 or 20 + error code, or panics if `reject_by_panic` is set.

All protocol logic comes from the alpha's own crate, `alpha/crates/xmr-attest-protocol`. BIP-340 goes through `k256::schnorr`, which calls `ProjectivePoint::lincomb`; the tagged hashes go through `sha2`.

**Inputs are the alpha's vectors**, `alpha/vectors/v1-alpha.json`:

- The registry and the 3-signature set come from `approvals-valid-exactly-t-3-of-5`.
- The 5-signature set comes from `approvals-valid-all-n-5-of-5`.
- The forged set is `approvals-bad-signature-s-bit-flipped`, where the third signature has a flipped bit in s.
- The 264-byte statement is `attest-typical-observer-1`.
- The 1-approval case is the first approval of the 3-of-5 set.

**Off-guest checks.** Before running anything, the host checks with the protocol crate that:

- the registry is 3-of-5;
- the statement decodes, names the registry and passes Stage A;
- the statement hash is `a35acdaea7281dce4f29cdec4e91b9505ba853f5dadff1c6d7a4f891c197e397`, matching the vectors;
- each of the 5 signatures verifies with `bip340::verify`;
- the forged set verifies as [ok, ok, bad];
- the native `verify_approvals` result of every case is what the case expects.

**How the guest is built.**

- `build-guest.sh` reproduces risc0-build 3.0.7's guest build (`risc0-build-3.0.7/src/lib.rs:394-498`). risc0-build itself could not be used because it strips `CARGO_*` variables (`lib.rs:355-357`), so it lost the shared `CARGO_HOME`.
- It uses rzup rustc 1.94.1, target `riscv32im-risc0-zkvm-elf` and `RISC0_FEATURE_bigint2`.
- Rustflags: `passes=lower-atomic`, `-Ttext=0x00200800`, `--fatal-warnings`, `panic=abort`, `--cfg getrandom_backend="custom"`.
- C build: `CC=riscv32-unknown-elf-gcc`, `CFLAGS=-march=rv32im -nostdlib`.
- Profile: LEZ's guest release profile.

**The three variants:**

| Variant | Patches | Role |
|---|---|---|
| `lez` | LEZ's three patches, plus `k256` → risc0/RustCrypto-elliptic-curves `k256/v0.13.4-risczero.1` (`7d4a8d64`) | **the configuration the gate is judged on**: a LEZ program using RISC Zero's accelerated k256 |
| `sha2` | as `lez`, plus `sha2` → risc0/RustCrypto-hashes `sha2-v0.10.9-risczero.0` (`8631fabd`) | shows what accelerated SHA-256 adds |
| `plain-k256` | LEZ's three patches only (crates.io k256 0.13.4) | ablation with no EC acceleration |

**How the fork accelerates.** Field and scalar multiplication go through `crypto_bigint::risc0::modmul_u256_denormalized`, which is the `sys_bigint` ecall (`vendor/crypto-bigint/src/risc0.rs:83`); that is why the fork needs LEZ's crypto-bigint patch. Point arithmetic goes through `risc0_bigint2::ec` (`vendor/elliptic-curves/k256/src/arithmetic/projective.rs:28-29`).

**What the host does** (`bench/host/src/main.rs`):

1. Attaches the v1compat kernel as `attach_kernel` does.
2. Builds a genesis state with `GenesisBuilder::with_programs_at`. That places a loader header and a segment chain "chunked the same way a live `program_loader` deploy would" (`lee/state_machine/src/state/genesis.rs:59-63`), plus a receiving account.
3. Builds a `PublicTransaction` whose root call delivers the message to an actor of the program.
4. Calls `ValidatedStateDiff::from_public_transaction_metered(&tx, &state, 1, 0, MAX_GAS_EXEC)` and applies the clamp from `apply.rs:752`.

---

## 3. Results

**The gas limit (the budget) is `MAX_GAS_EXEC` = 10,000,000 in every run.** "Gas charged" means `min(charge.cycles + 0, gas_limit)`.

### `lez` variant: LEZ patches plus RISC Zero's accelerated k256

**Program:**

- image ID `[6ee82447, 4bb0ba8d, 1a74bf2a, 583faedf, 3047bc74, 510994e8, 8acb7164, b0eb94f8]`;
- user ELF 284,224 bytes; with the kernel attached, 316,648 bytes.

**Both executor paths, same numbers.** The r0vm IPC run is in `results/lez-ipc.{log,json}`; the in-process `prove` run is in `results/lez-prove-inprocess.{log,json}`.

| Case | Approvals | Message bytes | **Gas charged** | Share of 10M | Outcome | Segments (po2, user cycles) | Σ 2^po2 (not charged) |
|---|---|---|---|---|---|---|---|
| null message | 0 | 1 | **5,929** | 0.06% | success | (15, 5929) | 32,768 |
| 1 valid approval (below threshold) | 1 | 583 | **489,725** | 4.9% | exit 24 (BelowThreshold), charged as used | (20, 489725) | 1,048,576 |
| 3 valid approvals | 3 | 739 | **1,070,661** | 10.7% | success; record `a35acdae…e397 ‖ 03` written | (20, 979967), (17, 90694) | 1,179,648 |
| 5 valid approvals | 5 | 895 | **1,646,919** | 16.5% | success; record `… ‖ 05` written | (20, 979278), (20, 667641) | 2,097,152 |
| forged (3rd of 3 has a bit flipped in s) | 3 | 739 | **1,067,661** | 10.7% | exit 23 (BadSignature), charged as used | (20, 979955), (17, 87706) | 1,179,648 |
| forged, program panics instead of exiting | 3 | 739 | **10,000,000** | 100% | `Guest panicked: attestation rejected, code 23`; charged the full gas limit (`charged_cycles` :550) | n/a | n/a |

**Arithmetic on the measurements above:**

- Each extra verification costs 288,129.
- One block's 10M holds 9 three-approval publications (9,635,949) or 6 five-approval ones (9,881,514).
- Extrapolating linearly, about 33 approvals would fit under one transaction's 10M. This is not measured: the vectors only have 5 signers.

### `sha2` variant: also RISC Zero's sha2 fork

**Program:**

- image ID `[2d747796, 9d86c7b9, 056f9fb6, 02f97799, 86775ce6, 6fd50654, e691d184, 03ca076c]`;
- user ELF 268,264 bytes; with the kernel, 300,688 bytes.

Results are in `results/lez-ipc-sha2.{log,json}`.

| Case | Gas charged | Outcome | Segments |
|---|---|---|---|
| null message | 5,929 | success | (16, 5929) |
| 1 approval | 434,828 | exit 24 | (19, 434828) |
| 3 approvals | **984,028** | success | (20, 981500), (15, 2528) |
| 5 approvals | **1,528,550** | success | (20, 984515), (20, 544035) |
| forged (exit) | 981,028 | exit 23 | (20, 980147), (14, 881) |
| forged (panic) | 10,000,000 | panic, full gas limit charged | n/a |

Accelerated SHA-256 saves 86,633 gas at 3 approvals and 118,369 at 5. The extra cost per verification drops to 272,261.

### `plain-k256` ablation: crates.io k256, no EC acceleration

**Program:**

- image ID `[2e6e3154, cef10a33, 99ff6b59, 44f77163, f3784df0, fca3aaa2, 177f79d7, 692ed8c8]`;
- user ELF 303,892 bytes; with the kernel, 336,316 bytes.

Results are in `results/lez-ipc-plain-k256.{log,json}`.

| Case | Gas charged | Outcome |
|---|---|---|
| null message | 5,929 | success |
| 1 approval | 6,710,790 | exit 24, 7 segments |
| 3 approvals | 10,000,000 | out of gas: `Execution exceeded its cycle budget of 10000000 cycles` (direct run: `Session limit exceeded: 10000000 >= 10000000`) |
| 5 approvals | 10,000,000 | out of gas |
| forged (exit) | 10,000,000 | out of gas |
| forged (panic) | 10,000,000 | out of gas |

So the accelerated k256 fork is active on LEZ's path, and it is required.

### The ELF against the loader limits

| | `lez` | `sha2` | `plain-k256` | LEZ cap |
|---|---|---|---|---|
| user ELF bytes (unstripped) | 284,224 | 268,264 | 303,892 | none in bytes |
| deploy segments at 96 KiB | 3 | 3 | 4 | 20 |
| PT_LOAD segments | 4 | 4 | 4 | 8 |
| loadable memory (Σ p_memsz) | 195,800 | 179,848 | 215,644 | 4,194,304 |
| ProgramBinary with v1compat kernel | 316,648 | 300,688 | 336,316 | none |

Notes on the `lez` ELF:

- Stripped with `riscv32-unknown-elf-strip`, it is 198,084 bytes.
- Its PT_LOAD segments are R 0x114 at 0x10000, RX 0x28b5c at 0x200800, R 0x6f40, and RW 0x58/0x128.
- For comparison, LEZ's own program binaries in `lez-src/artifacts/lez/programs/*.bin` are 265,336 to 513,640 bytes.

---

## 4. How to rerun

`./run.sh` does every step below. Under Claude Code's sandbox, the r0vm runs (step 4) need the sandbox disabled, because r0vm talks to its client over a local socket. Everything else, including the in-process step 5, runs inside the sandbox.

```sh
cd alpha/gate/lez-bench
export CARGO_HOME=$PWD/../../.cargo-home              # shared cache
./setup-lez.sh                                        # LEZ 3478211 + patched crates, fixed commits, no .git
./build-guest.sh lez; ./build-guest.sh sha2; ./build-guest.sh plain-k256   # -> results/elf/*.elf
(cd bench && CARGO_TARGET_DIR=$TMPDIR/lezbench/target ../cargo-sandboxed.sh build --release -p xmr_attest_lez_bench)
$TMPDIR/lezbench/target/release/xmr_attest_lez_bench results/elf/xmr_attest_bench-lez.elf ../../vectors/v1-alpha.json results/lez-ipc.json
# in-process (LEZ's `prove` feature); RISC0_SKIP_BUILD_KERNELS only skips GPU proving kernels
(cd bench && RISC0_SKIP_BUILD_KERNELS=1 CARGO_TARGET_DIR=$TMPDIR/lezbench/target-prove ../cargo-sandboxed.sh build --release -p xmr_attest_lez_bench --features prove)
$TMPDIR/lezbench/target-prove/release/xmr_attest_lez_bench results/elf/xmr_attest_bench-lez.elf ../../vectors/v1-alpha.json results/lez-prove-inprocess.json
```

The scripts:

- **`setup-lez.sh`** downloads each repository at one commit and checks the hash. It never runs `rzup` and never writes to `~/.risc0`.
- **`cargo-sandboxed.sh`** wraps cargo. When the sandbox refuses to unpack a `.crate` because of a `.gitmodules` or `.vscode` entry, it extracts the crate from the cache without those entries, writes `.cargo-ok`, and retries. Those entries are never compiled.

The builds need:

- the rzup toolchain already installed: rust 1.94.1, cpp 2024.1.5, r0vm 3.1.0;
- network access to github.com and crates.io the first time.

---

## 5. Caveats

1. **What the bench transaction leaves out.** It has no fee declaration and no signers, and it calls `from_public_transaction_metered` directly, without `classify`. It therefore leaves out the reserve/refund and the fee/clock tail, which `market.rs:13-14` says run unmetered. It also leaves out storage gas, which is the serialized transaction bytes counted against `MAX_GAS_STOR`. The message is 739 bytes with 3 approvals and 895 with 5. The exec charge it reports is the one `apply.rs:752` computes for a public transaction (`verify_gas` = 0).
2. **How the program was placed.** It was put in place at genesis with `GenesisBuilder::with_programs_at`, which uses the same header and segment-chain layout as a loader deploy. The deploy transactions themselves were not run.
3. **The receiving account was also seeded at genesis.** The program does not check statement expiry or anything else time-based.
4. **Patches were vendored, not fetched by cargo.** The sandbox refused libgit2's checkout (`.git/hooks`), so LEZ's git patches and the k256/sha2 forks were vendored at the same commits (`vendor/`) and patched in by path. `bench/Cargo.lock` was seeded from LEZ's Cargo.lock.
5. **Side effects on the shared `CARGO_HOME`:**
   - six crates were unpacked without their `.gitmodules`/`.vscode` files: `wasi-0.11.1+wasi-snapshot-preview1`, `embedded-io-0.4.0`, `bit-vec-0.8.0`, `yaml-rust2-0.10.4`, `twox-hash-1.6.3`, `liblzma-0.4.6`;
   - a bare git db was left at `.cargo-home/git/db/rustcrypto-crypto-bigint-f5411ce8eb834006`.
6. **The guest build was reproduced, not run.** risc0-build was replicated by `build-guest.sh`, because risc0-build drops `CARGO_HOME`. The guest was built locally with rzup rust 1.94.1, which is the version LEZ's Docker base installs, not in `cargo risczero build`'s Docker image (LEZ uses tag r0.1.91.1 for its own programs). Image IDs therefore differ from a Docker build, and a different compiler could shift cycle counts slightly.
7. **The host was built with rustc 1.94.1**, not LEZ's pinned 1.98.1. This affects only host code, not guest cycles.
8. **The `prove` host was built with `RISC0_SKIP_BUILD_KERNELS=1`.** That skips the GPU proving kernels, which execution does not use.
9. **The direct breakdown used a hand-built input.** The `direct executor:` breakdown builds its `ReceiveInput` by hand. It matched LEZ's charge exactly in every completed case.
10. **The r0vm path needs the sandbox off.** Run inside the sandbox, r0vm's IPC is refused and LEZ charges the full 10,000,000 for every case, as an execution error. The numbers above come from runs with the sandbox disabled for that binary only. The in-process run did not need that and gives the same numbers.
11. **Design note: reject by exit code, not by panic.** A program that panics is charged the whole gas limit; one that rejects with a non-zero exit code is charged only what it used.
12. **Only execution is measured.** LEZ charges gas for execution, not proving, so proving cost was not measured.
