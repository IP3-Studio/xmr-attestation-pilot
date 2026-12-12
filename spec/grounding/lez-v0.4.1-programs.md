# LEZ v0.4.1: what the alpha's programs need

Grounding note for phase D: the attestation program, the consumer program and the relayer. Written 10 December 2026.

## Sources and how to read the citations

- **LEZ.** Tag v0.4.1, commit `347821138182b9daf09b5a8472ef003d959f51b2`, checked out at `alpha/gate/lez-bench/lez-src/`. A bare `path:line` is relative to that folder and was read at that commit. `:N` repeats the last path named.
- **SPEL.** logos-co/spel at `2258072f167dbde78ce0d5566bcc5b06ed8b4675` (release v0.8.1, 4 December 2026). Paths start `spel:`. It was downloaded to a scratch folder and is not part of the bundle.
- **risc0-zkvm 3.1.0**, the version LEZ pins (`Cargo.toml:146`). Paths start `risc0-zkvm-3.1.0/` and are relative to `alpha/.cargo-home/registry/src/index.crates.io-1949cf8c6b5b557f/`.
- **The alpha's own documents.** `docs/…` is relative to the bundle root; `alpha/…` is the alpha folder.

How this was checked: by reading the source, plus a host-side `cargo check` of two scratch programs that use every program API this note recommends (section 13.6). No sequencer was run, so nothing here was measured on a chain.

- **Assumption** marks a statement the source does not establish.
- **Derived** marks a conclusion that follows from the cited lines but is not written in them.

---

## 1. Program structure and the actor model

### Accounts and actors

- **What an account holds.** A nonce and a map of actor states keyed by program address, `AccountData.actor_states` (`lee/state_machine/core/src/account.rs:127-149`). A missing entry reads as empty. Setting a state to empty removes the entry (`account.rs:143-149`).
- **What an actor is.** The pair (account id, program account id) (`account.rs:195-213`). One program has a separate state on every account.
- **Native balance.** It is the native token program's actor state. That program's id is `[0; 32]` (`lee/state_machine/core/src/native_token.rs:9`; `examples/program_deployment/README.md:558`).
- **Who can write.** "A program can modify its own actor state on any account" (`examples/program_deployment/README.md:558`). The engine stages a handler's `post_state` under the receiving actor only (`lee/state_machine/core/src/execution_state.rs:1458-1463`), so no program can write another program's state.

### What a program receives and returns

Each delivery of a message is one guest execution.

- **Input.** `ReceiveInput { receiver, from, grants, pre_state, message }` (`lee/state_machine/core/src/program/mod.rs:431-445`):
  - `from` is `None` when the transaction itself submitted the message, that is, for the root call (`:436-438`).
  - `pre_state` is the receiving actor's own state and nothing else (`:441-442`).
  - `is_authorized()` is true when the receiver is in `grants` (`:450-452`).
  - `from_own_program()` compares the sender's and receiver's program addresses (`:456-459`).
- **Output.** `Response { post_state, sync_messages, async_messages, events, validity }` (`program/mod.rs:490-504`). It is built with `keep_state`, `set_state`, `send_sync`, `send`, `event`, `block_window`, `try_block_window` and `timestamp_window` (`:507-566`).
- **Entry points.** There are two forms, `actor_entrypoint!(handler)` and `actor_entrypoint!(raw handler)` (`program/mod.rs:13-25`):
  - The typed runner decodes the message with `.expect("message must decode from borsh")` (`:768-775`), so a malformed message is a panic.
  - The raw runner passes the whole `ReceiveInput` to the handler, commits the transition, then calls `env::exit(0)` (`:779-784`).
- **No memory between deliveries.** A run reads one input frame (`program/mod.rs:757-764`) and exits. Only staged actor state survives from one delivery to the next (section 8).

### Programs are deployed instances

- A program is a `ProgramHeader { image_id, program_first_segment, immutable }`. It "lives at whatever account address the deployer chose", so the same bytecode deployed twice gives two programs with separate state and separate PDAs (`program/mod.rs:578-590`; `examples/program_deployment/README.md:102`).
- The program address used in `Actor` and in PDA derivation is that header account. The image id is a `ProgramId = [u32; 8]` (`program/mod.rs:34`).
- A mutable header can be replaced by its authorized key holder (`lee/program_loader/src/lib.rs:283-296`). An immutable one cannot (`:290-293`).

### Account data size

- An actor state is an unbounded `Vec<u8>` (`lee/state_machine/core/src/account/actor_state.rs:24`). The test at `actor_state.rs:48-60` round-trips a state of 100 KiB + 1 byte, "beyond the former limit".
- I found no cap on the size of an actor state in v0.4.1.
- In practice the size is bounded by cycles, because each delivery's input carries the receiver's whole state. Storage gas is charged on transaction bytes, not on state (section 9).
- **Assumption:** no other cap applies. This was not tested.

## 2. PDAs

- **Derivation.** `AccountId::for_public_pda(program, seed)` = SHA-256 of `"/LEE/v0.2/AccountId/PDA/"` zero-padded to 32 bytes, then the program address, then the seed (`program/mod.rs:196-214`).
- **Seeds.** A `PdaSeed` is exactly 32 bytes (`program/mod.rs:116-146`), so a variable key must be hashed into one first. The bridge does this:
  - `deposit_receipt_seed = SHA-256(domain ‖ op_id)` (`lez/programs/bridge/core/src/lib.rs:62-77`);
  - its domains are chosen so they cannot collide (`:11-12`, test `:106-117`).
- **Admission of an account that does not exist yet.** A message can reach a public account only once the account is admitted; otherwise it fails with `UnadmittedPublicActor` (`execution_state.rs:1242-1262`). The account is admitted in any of these cases:
  - the delivery carries a seed from which the *sending* program derives the target (`:1248-1253`);
  - it was already admitted earlier in the same transaction (`:1254`);
  - the environment admits it, which means it exists already or the transaction carries evidence for it (`lee/state_machine/src/validated_state_diff/public_backend.rs:110-113`). Evidence is the signers plus `admission_evidence` (`lee/state_machine/src/validated_state_diff/mod.rs:657-670`), and admission evidence may be `PublicAccountEvidence::Pda { program, seed }` (`lee/state_machine/src/transaction_message.rs:15-35`).
- **What this means in practice:**
  - A fresh PDA that its own program reaches by sync message is admitted by the seed the program attaches with `SyncMessage::with_pda_seeds` (`program/mod.rs:365-369`).
  - A fresh PDA used as the **root** actor needs `Pda` admission evidence in the transaction. The bridge's deposit transaction does exactly this (`lez/sequencer/bridge/src/lib.rs:42-74`).
- **PDA grant.** When the delivery's seed derives the receiver from the sender's program, the receiver is granted itself, so `is_authorized()` is true (`execution_state.rs:1564-1571`, `:1594-1597`). Examples: `examples/program_deployment/README.md:568-604` and `examples/program_deployment/methods/guest/src/bin/tail_call_with_pda.rs:20-30`.
- **Deriving PDAs off chain.**
  - SPEL: `spel --program P pda <SEED>` (`spel:docs/reference/cli.md:790-800`).
  - Wallet: the actor syntax `pda:[<owner>/]<seed>[@program]` admits a PDA by its seed (`lez/wallet/src/cli/programs/program.rs:18-26`). A seed is `0x` plus 64 hex digits, or base58 (`:248-260`).

## 3. Write-once records

LEZ has no write-once primitive. A program enforces it itself by checking `pre_state`.

- **The library helper.** `lee_core::program::write_once(pre_state, data)` asserts `pre_state.is_empty() || pre_state == data` (`program/mod.rs:786-793`). It has two problems for the alpha:
  - it is an `assert!`, so a violation is a panic, which is charged the whole gas limit (section 7);
  - it accepts an identical second write.
- **The bridge's deposit receipt** (`lez/programs/bridge/src/main.rs`):
  - it accepts only a root call (`:13-16`);
  - the receiver must equal the receipt PDA for the operation (`:30-34`);
  - `pre_state` must be empty (`:35-38`);
  - it then writes a one-byte marker (`:7-8`, `:40-55`);
  - the test at `:120-126` shows a replay is rejected.
- **Never store an empty value.** Empty state and no state are the same thing (`account.rs:143-149`). A record that is ever set to empty disappears and can be written again.
- **Write-once is only as strong as the code that runs.**
  - The loader refuses `UpdateHeader` on an immutable header (`lee/program_loader/src/lib.rs:290-293`). Updating a mutable header requires the header's authorization (`:294-296`).
  - The wallet's help for `--immutable` says it "self-declares as immutable (not protocol-enforced)" (`lez/wallet/src/cli/programs/program_loader.rs:51-53`), which contradicts the loader code above. I rely on the loader code.
  - **Assumption:** no other path, such as the system upgrader, can replace a user program's header. I did not trace this.

## 4. Reading another program's state: cost and forgery

### There is no read API

A handler sees only its receiver's `pre_state` (`program/mod.rs:441-442`). To read any other actor's state it must ask, by sending a sync message to that actor. The owning program then replies with a sync message to `from`.

- **The model to follow** is the native token's `ReadState`. It replies `StateReply::from(input)`, which is the receiver's `pre_state` (`program/mod.rs:462-473`), to the sender and returns the lent grant (`native_token.rs:62-90`, reply at `:80-87`).
- The clock works the same way (`lez/programs/clock/src/main.rs:38-55`).
- **Derived:** a program whose state others must read has to ship a read message. An immutable program deployed without one can never be read by another program.

### Forgery

- **`from` cannot be forged.** The engine fills it in; the sending program does not:
  - a sync message's sender is the actor that emitted it (`execution_state.rs:1477-1502`), and for a public actor that is the actor itself (`sender`, `:1538-1551`);
  - the receiving handler's `from` is taken from the delivery envelope (`:1429-1431`).
- **What a reply proves.** A reply whose `from` is `Actor(X, P)` was produced by program P's code running on account X.
- **What the reader must check.**
  - `input.from == Some(Actor::new(expected_account, P))`, with P's address fixed inside the reader.
  - Then it can trust P's code, either because P's header is immutable or because the reader trusts whoever holds P's header key.

### Cost

- **Each read adds two deliveries:** the owner's handler, then the reader's handling of the reply. Each is a separate guest execution, charged its user cycles (section 9).
- **Loading a deployed program for a call is not charged.** This is from the phase B gate, `alpha/gate/lez-bench/README.md` §1, which cites `validated_state_diff/mod.rs:33` and `:554-577`.
- **Measured once: a small delivery costs about 35k cycles.** Phase B ran a two-transition model of the publication (`alpha/gate/lez-model-2tx`). Its second transition checks the sender and the PDA and writes the record. Run alone it cost 34,701 cycles (32,116 in another case), and the two transitions sum exactly to LEZ's charge, 1,075,427 + 34,701 = 1,110,128 (`alpha/spec/evidence/phase-b-gate-2026-12-10.json:427`).
- **Assumption:** other small deliveries, such as a read handler, a reply or the clock, cost about the same. The cost grows with the size of `ReceiveInput` (pre_state plus message), which every delivery decodes.
- **Failures that cost the whole gas limit.** The target must be declared in the transaction, or the call fails with `UndeclaredActor` (`execution_state.rs:1560-1563`). It must also be admitted (section 2), or the call fails with `UnadmittedPublicActor`. Both failures are charged the whole gas limit (section 7).

## 5. Authorization: admin key, signer versus payer

### How authority is declared and granted

- Each declared actor carries `Authority::None` or `Authority::Signer` (`execution_state.rs:44-49`), in the transaction's `public_context.actors` (`:51-78`).
- **Signatures authorize the root call only.** The root's grants are the declared `Signer` actors whose accounts signed (`execution_state.rs:1122-1157`). The tutorial says: "A signature or `ask` grants only the root call. A program passes a grant on only by attaching…" (`examples/program_deployment/README.md:333-334`).
- **Grants pass on only by attaching.** A handler can attach only grants it holds; otherwise the call fails with `UnheldGrant` (`attach`, `execution_state.rs:1316-1337`; error at `:284`).
- **The stateless check.** The nonces map must equal the authorized accounts, and every `Signer` actor's account must sign (`lee/state_machine/src/transaction_message.rs:117-133`). The signed bytes include the zone (`:98-102`).
- **How a program checks.** Either `input.is_authorized()`, as `examples/program_deployment/methods/guest/src/bin/hello_world_with_authorization.rs:15` does, or by testing `input.grants` for a named actor.

### Payer versus signer

- The payer must sign: `is_fee_authorized` requires the payer to be in the nonces (`lee/state_machine/src/fees.rs:34-46`). Without it the block is invalid (`lez/chain_state/src/apply.rs:690-694`).
- The payer's signature does not authorize anything else. "The fee payer's signature only covers the fee" (`examples/program_deployment/README.md:376`). The wallet gives a co-signing payer's actors no authority (`lez/wallet/src/lib.rs:2563-2572`).
- SPEL warns that a payer who is also declared a signer lets the called programs act for it, for example spend `PAYER@native` (`spel:docs/reference/cli.md:187-200`).

### The admin is an account id

- A public account's id comes from its nonce-0 key (`account.rs:255-279`).
- The key at each nonce is derived from the account's secret and commits to the next key (`lee/state_machine/src/signature/signing_keys.rs:68-105`, `:147-188`; `examples/program_deployment/src/lib.rs:82-101`).
- So the admin's identity is a fixed account id, while the key that signs changes with every nonce.

### Patterns from LEZ's own programs

- **Root-only messages.** `sequencer_stake` refuses non-root calls (`lez/programs/sequencer_stake/src/main.rs:444-446`), and the bridge asserts `from.is_none()` (`lez/programs/bridge/src/main.rs:13-16`).
- **Derived admin check.** An admin-only message passes when both of these hold:
  - `input.from.is_none()`;
  - `input.grants.contains(&Actor::new(ADMIN, own_program))`, where the transaction declares `ADMIN@own_program` as `Signer` and ADMIN signs.

  It compiles (section 13.6) but has not been run on a chain.

## 6. Block height, clock, freshness and validity windows

### The clock

- **Where it lives.** The clock is a system program on one account. Its account is `CLOCK_PROGRAM_ACCOUNT_ID = "/LEZ/ClockProgramAccount/0000000"` and its program address is `from_system_program_name("clock")`; `clock_actor()` is that pair (`lez/programs/clock/core/src/lib.rs:9-13`, `:95-104`).
- **How it advances.** The sequencer ticks it once per block:
  - a block's last transaction must be `clock_invocation(header.block_id, timestamp)` (`lez/chain_state/src/apply.rs:160-174`; `lez/common/src/transaction.rs:306-322`);
  - each tick must advance the block id by exactly one (`lez/programs/clock/src/main.rs:21-36`).
- **Users can read it but not write it.** A user transaction cannot write the clock account (`lez/common/src/transaction.rs:157-171`, `:624-641`). The sequencer test drops a user transaction that ticks the clock and includes one that reads it (`lez/sequencer/core/src/tests.rs:1417`, `:1524-1551`).
- **What a reader sees.** "every other transaction sees the previous block's ID and timestamp" (`clock/core/src/lib.rs:15-16`). **Derived:** a user transaction included in block h reads h − 1, so the current height is the clock's value + 1.

### How to read it

- **Request.** Send `Message::ReadBlockId { granularity }` or `ReadTimestamp { granularity }` to `clock_actor()` (`clock/core/src/lib.rs:18-49`). A granularity of 0 panics (`clock/src/main.rs:57-60`); use 1.
- **No reads from the root.** The clock replies to `input.from`, so a root call cannot read it (`clock/src/main.rs:49-55`).
- **Reply.** `Reply::BlockId(u64)` or `Reply::Timestamp(ms)` (`clock/core/src/lib.rs:54-61`). Timestamps are Unix milliseconds (`lee/state_machine/core/src/lib.rs:45-46`).
- **The reader needs a raw entry point.** The typed entry point would decode the reply as the reader's own message type (`clock/core/src/lib.rs:51-52`). Decode the reply with `borsh::from_slice` and an exit code: `Reply::from_message` panics on bad input (`:63-73`).
- **Examples:** `test_programs/guest/src/bin/clock_reader.rs:1-22` and `test_programs/guest/src/bin/cooldown.rs:40-68`.
- **Declare it.** The clock actor must be declared in the transaction; the sequencer test declares it (`lez/sequencer/core/src/tests.rs:1509-1514`).

### Validity windows

- A handler can put `block_window(..)`, `try_block_window(..)` or `timestamp_window(..)` on its response (`program/mod.rs:542-566`).
- A window is half-open, `[from, to)` (`program/mod.rs:620-625`); `..end` means no lower bound (`:692-699`).
- All windows in a transaction are intersected. An empty intersection is an error (`execution_state.rs:1453-1456`).
- After execution the result is checked against the including block's id and timestamp (`validated_state_diff/mod.rs:625-628`). Failure is `OutOfValidityWindow` (`lee/state_machine/src/error.rs:81-82`).

### Cost

- **A window failure is expensive.** It is not a program exit, so it is charged the whole gas limit (`validated_state_diff/mod.rs:550`).
- **An in-program check is cheap.** Comparing with the clock's height inside the program rejects with an exit code and pays only the cycles used.
- **A clock read** costs two deliveries: the clock program, then the reply. **Assumption:** about 35k cycles each, like the small delivery measured in section 4. Not measured.

### Do not copy sequencer_stake's window

`sequencer_stake` ends its window with `..valid_until.saturating_add(1)` (`lez/programs/sequencer_stake/src/main.rs:558`). When `valid_until = u64::MAX` this gives `..u64::MAX`, which excludes `u64::MAX`. The alpha forbids that: no end at 2^64−1, and checked addition (`alpha/spec/ADDENDUM-v1-alpha.md:164-166`).

## 7. Rejecting with an exit code

### How the code is produced and charged

- **Guest side.** `risc0_zkvm::guest::env::exit(exit_code: u8) -> !` (`risc0-zkvm-3.1.0/src/guest/env/mod.rs:180`). A code is one byte, and 0 means success: the raw runner itself exits with 0 (`program/mod.rs:783`).
- **Host side.** `check_exit_code` (`lee/state_machine/src/program/mod.rs:178-203`):
  - `Halted(0)` is success;
  - `Halted(code ≠ 0)` becomes `LeeError::ProgramExitedWithCode { code, cycles }`;
  - any other way of stopping is a plain failure.

  The error's text is "Program exited with non-zero code {code} after {cycles} cycles" (`error.rs:51-52`). A guest that runs out of cycles becomes `OutOfGas` (`program/mod.rs:121-165`).
- **Charge** (`validated_state_diff/mod.rs:542-552`):

  | Outcome | Charged |
  |---|---|
  | Success | the cycles used |
  | Non-zero exit | the cycles used so far plus that call's cycles |
  | Anything else: panic, out of gas, validity window, an undeclared or unadmitted actor reached during execution | **the whole budget, that is, `gas_limit`** |

- **Revert.** A chargeable error reverts the action but keeps the fee and the signers' nonce advance. Every error is chargeable except malformed input and an unknown program at the root (`error.rs:95-111`). Those two are not charged; they make the block invalid, so a correct sequencer never includes them. An undeclared root actor is one of them: `InvalidInput("Root actor is not declared")` (`validated_state_diff/mod.rs:291-294`, `:201-210`). The reason is kept in memory as `revert = err.to_string()` (`validated_state_diff/mod.rs:160-214`; `ExecutionCharge`, `:87-103`). A reverted action emits no events (test `apply.rs:1502-1581`).

### What the sequencer and the wallet report

- **The receipt has no exit code.** A block's receipt is `TransactionReceipt { success, fee }` (`lez/common/src/block.rs:64-72`), with `success = revert.is_none()` (`apply.rs:819`). The code appears in no receipt, block or RPC response.
- **The node logs.**
  - I found no log statement that prints a revert reason in `lez/sequencer/core/src` or `lez/chain_state/src`.
  - The tutorial says a panic shows "on the node logs" while its runner finishes without error (`examples/program_deployment/README.md:388`). **Assumption:** that output is the guest's own panic message, not the revert string.
- **Submission proves nothing.** `sendTransaction` runs a stateless check and refuses sequencer-only programs at the root. It does not execute the transaction (`lez/sequencer/actors/rpc_server/src/actor/service.rs:40-70`). Accepted means accepted, nothing more.
- **The wallet simulates before it sends.** It:
  - measures the cycles (`lez/wallet/src/lib.rs:2673-2679`);
  - sets `gas_limit` to the measured cycles times a margin (`:2680-2687`); the margin is 25% (`lez/wallet/src/config.rs:195-198`);
  - simulates again at that limit (`:2701-2727`);
  - refuses to send a reverting transaction, with `SimulatedRevert`: "…reverts when simulated and would still pay its fee, so it was not sent: {reason}" (`lib.rs:205-211`; gate at `:2439-2448`, `:2772`).

  `--allow-revert` sends it anyway (`lez/wallet/src/cli/mod.rs:127-129`). `--dry-run` simulates and reports the cost without sending (`:124-126`); its report carries the simulation's `revert_reason` (`lez/wallet/src/lib.rs:2737-2770`).
- **The wallet does not report a public revert after inclusion.** It prints "Transaction is included in block {block_id}" (`lib.rs:1391-1402`), but `finish_transaction` checks the receipt only for privacy-preserving transactions (`lib.rs:1406-1440`, check at `:1417-1431`). **A public call that reverts after inclusion looks like a success in `wallet program call`.**
- **SPEL does report it.**
  - `send` exits 2 when the simulation refuses, when the transaction reverts after inclusion, or when it changes nothing (`spel:docs/reference/cli.md:375-405`).
  - `spel tx HASH` reads the receipt, shows `applied` or `reverted`, and exits 0, 2 or 1 (`:456-510`).

### How a client reads the code (Derived)

- Only a simulation gives the code. Its revert string contains "Program exited with non-zero code N after M cycles"; parse N.
- After inclusion a client sees only `success: false`. To learn why, simulate the same call again against current state, which may itself have changed again.

## 8. Atomicity, multiple transitions, tail calls and rollback

- **One root call.** A transaction has one root call, `PublicExecution { root }` (`lee/state_machine/src/public_transaction/message.rs:19-24`). Handlers may send sync messages.
- **Order.** Sync messages run depth-first from a LIFO work stack: "Each transition runs in order and its subtree completes before the next sibling starts" (`execution_state.rs:429-431`). Siblings run in the order they were sent. **Derived:** errors propagate with `?` out of `process_actor_message` (`execution_state.rs:1416`, `:1444`), so a failure in one sibling's subtree stops the transaction before the next sibling runs.
- **State carries over within the transaction.** A delivery's `pre_state` is the actor's staged state (`execution_state.rs:1429-1438`), and each `post_state` is staged immediately (`:1458-1463`). So one actor can receive several messages in one transaction and keep data between them in its own state. `lee/state_machine/test_methods/guest/src/bin/flash_swap_initiator.rs:1-23` uses this read, then callback, then read pattern.
- **All or nothing.**
  - Any chargeable error anywhere reverts the whole action; only the fee and the nonce advance remain (`validated_state_diff/mod.rs:160-214`; `apply.rs:720-779`).
  - There are no partial commits, and a handler cannot observe a callee's failure and carry on.
- **Budget.** Each transition runs on what is left of the transaction's budget (`lee/state_machine/src/program/mod.rs:93-105`).
- **Tail calls.**
  - `examples/program_deployment/methods/guest/src/bin/simple_tail_call.rs:16-20` sends to another program, whose address is known only at deploy time (`:11-12`).
  - `examples/program_deployment/methods/guest/src/bin/tail_call_with_pda.rs:20-30` sends with a PDA seed.
- **Async messages** are publications to a mailbox and need a bound destination (`validated_state_diff/mod.rs:650-653`; `UnboundAsyncDestination`, `:548`). **Assumption:** they are no use for the alpha's synchronous public flows. Not explored.

## 9. Fees

### The declaration

- **Shape.** `FeeDeclaration { payer, gas_limit, tip, max_fee }` (`lee/state_machine/src/fees.rs:7-20`).
- **Who must declare one.** Every user public transaction. System injections are exempt (`lez/chain_state/src/classify.rs:215-217`, `:225-230`).
- **Checks before execution** (`lez/programs/fee/core/src/validity.rs:43-69`):
  - 0 < transaction bytes ≤ `MAX_GAS_STOR`;
  - `gas_limit` ≤ `MAX_GAS_EXEC`;
  - reserve ≤ `max_fee`.

### Settlement

`settle_charged_transaction` (`apply.rs:673-829`) runs these steps:

1. **Payer authorization.** If it is missing, the block is invalid (`:690-694`).
2. **Reserve.** It holds `gas_limit·base_fee_exec + bytes·base_fee_stor + tip` from the payer (`:696-718`; formula at `lez/programs/fee/core/src/assess.rs:62-79`). If the payer cannot pay, the transaction is invalid and its nonce does not advance. The wallet notes that the sequencer then drops it during fee screening rather than including a revert (`lez/wallet/src/lib.rs:2717-2721`).
3. **Action.** It is metered at `gas_limit`, and the charged cycles are clamped to it (`apply.rs:720-767`). The block's total goes through `accumulate_exec_gas` (`:755`; `validity.rs:102-106`).
4. **Refund.** The unspent reserve goes back to the payer (`apply.rs:781-807`).
5. **Receipt.** `FeeReceipt { gas_exec, gas_stor, fee_base, tip, refund }` (`:818-827`; `lez/common/src/block.rs:53-62`).

### Prices

- **Storage gas is the transaction's serialized size** (`assess.rs:35-41`; `lez/common/src/transaction.rs:46-60`). The state a transaction writes is not priced by size.
- **Base fees** start at the minimum, 8 per execution gas and 8 per byte (`lez/programs/fee/core/src/state.rs:40-46`; `market.rs:17`, `:29`). They move with demand toward targets of 5M execution gas and 500k bytes per block (`market.rs:10`, `:25`).

### Wallet defaults

- `gas_limit` is the simulated cycles times 1.25 (section 7).
- `max_fee` is sized for a base fee of 64 and 100,000 bytes (`lez/wallet/src/lib.rs:88-98`).
- The overrides are `--gas-limit`, `--max-fee` and a tip flag (`lez/wallet/src/cli/mod.rs:130-140`).
- The tutorial builds `FeeDeclaration::new(payer, gas_limit, 0, max_fee_for(gas_limit))` (`examples/program_deployment/src/lib.rs:68-80`).

### The sequencer's pre-screen

- A transaction's declared gas must fit what remains of the block's cap; otherwise it is deferred or dropped (`lez/sequencer/core/src/lib.rs:97-131`, fit test at `:110-113`, screen at `:1491-1535`).
- The budget accounting counts a panic or out-of-gas at the full declared budget (`:124-130`).
- **Derived:** a transaction that declares 10M gas fits only in an otherwise empty block.

### The genesis-funded account

- `lez/sequencer/service/networks/local.json` funds two public accounts with 10^13 and 2·10^13 (`:28`, `:38`) and two private accounts (`:44`, `:50`).
- The Justfile imports their secrets into the wallet (`Justfile:178-179`), and the tutorial imports the first one (`examples/program_deployment/README.md:38-52`).
- These are published test keys, for the throwaway local sequencer only.

### Worked estimate (Assumption: genesis base fees, not run on a chain)

| Item | Value |
|---|---|
| Publication size | about 1.3M cycles and 1,000 bytes |
| Declared `gas_limit` | 1.6M |
| Reserved | 1.6M·8 + 1,000·8 ≈ 12.8M |
| Paid | about 10.4M |
| Publications the 10^13 account can pay for | about 10^6 |

## 10. Tools: wallet CLI, SPEL, JSON-RPC, confirming inclusion

### Wallet CLI (`lez/wallet`)

**Deploy:** `wallet program-loader deploy --elf … --header … --segments … [--immutable] [--payer …]` (`lez/wallet/src/cli/programs/program_loader.rs:20-120`).

- It accepts only binaries built with the default V1COMPAT kernel (`lez/wallet/src/program_facades/program_loader.rs:172-178`).
- It splits the user ELF into segments and uploads them one transaction each, last segment first, waiting for each. Then it creates the header (`:180-208`).
- A partial upload cannot be resumed (FIXME at `:183`).
- Size limits (`lee/program_loader/src/lib.rs:18-30`):
  - at most 20 segments;
  - 96 KiB per segment is a client-side choice, not a protocol limit;
  - at most 8 loadable ELF segments;
  - at most 4 MiB of loadable memory.
- The program's address is the header account, and every deploy creates a new instance (`examples/program_deployment/README.md:92-105`).
- `cargo risczero build` needs Docker. Without it, build with the local RISC Zero toolchain (`examples/program_deployment/README.md:55-76`, `:72`).

**Call:** `wallet program call --program <P> --message-hex <HEX> --to <ACTOR> [--actor …] [--payer …]` (`lez/wallet/src/cli/programs/program.rs:15-45`).

- Actor syntax: `<account>[@program][:sign]`, `pda:[<owner>/]<seed>[@program]` and `ik:<hex>` (`:18-26`).
- The payer authorizes only actors marked `:sign` (`:40-43`).
- The hex may start with `0x` (`:68-69`).
- After sending it runs `finish_transaction` (`:75-78`), which does not check public receipts (section 7).

**Inspect:** `wallet account get [--raw] --account-id … --scope balance|all|<program id>` (`lez/wallet/src/cli/account.rs:48-63`).

**Config:** the sequencer address is `sequencer_addr` (`lez/wallet/src/config.rs:12`). **Its default is the public testnet, `https://testnet.lez.logos.co` (`config.rs:74`).** The alpha must set it explicitly to its local sequencer.

### SPEL at 2258072 (v0.8.1)

- **Version.** It pins LEZ v0.4.1 (`spel:spel-cli/Cargo.toml:14-23`, `:45`).
- **What it is.** An IDL-driven CLI, not a guest framework: programs stay plain actor programs (`spel:README.md:9-13`).
- **Commands** (`spel:README.md:65-85`):
  - `encode`: the Borsh hex of a message (`spel:docs/reference/cli.md:563-575`);
  - `send --root …`: access list, signers, fees, simulation and a before/after diff (`:114-405`);
  - `inspect ACCOUNT@PROGRAM`: decodes an actor state through the IDL (`:512-561`);
  - `tx HASH [--wait] [--format json]`: looks up a transaction and its receipt (`:456-510`);
  - `deploy`, `upgrade`, `finalize`, `pda` (`:790-800`) and `program-info`.
- **Wallet environment.** `LEE_WALLET_HOME_DIR` and `LEE_WALLET_PASSWORD` (`spel:README.md:27-28`).
- **Access list.** "LEZ loads only the actors a transaction declares; a message to an undeclared actor fails the whole transaction." Actors reached only through state must be added with `--actor` (`spel:docs/reference/cli.md:146-166`). This matches `execution_state.rs:1560-1563`.
- **Events.** Showing events in `send` output is not yet ported (`spel:README.md:164-166`).

### JSON-RPC

**Sequencer methods** (`lez/sequencer/service/rpc/src/lib.rs`):

| Method | Line | Returns |
|---|---|---|
| `sendTransaction` | `:52` | |
| `getFeeState` | `:57` | |
| `checkHealth` | `:61` | |
| `getBlock`, `getBlockRange` | `:69`, `:72` | |
| `getLastBlockId` | `:79` | |
| `getAccountBalance` | `:82` | |
| `getTransaction` | `:85-89` | `(transaction, block_id)` or null |
| `getTransactionReceipt` | `:91-96` | `{success, fee}`, or null for an unknown transaction and for a block's trailing fee and clock transactions |
| `getAccountsNonces` | `:98` | |
| `getAccountView(Actor)` | `:104-110` | the nonce and that actor's state |
| `getPublications`, `getMessagePath`, `getRecoveryBinding`, `getProofsAndRoot` | `:112`, `:119`, `:125`, `:133` | |
| `getAccount` | `:147` | |
| `getProgramIds` | `:151` | only the privacy circuit (`lez/sequencer/actors/rpc_server/src/actor/service.rs:272-280`) |
| `getChannelId`, `getZoneId`, `getSequencerStatus` | `:154`, `:158`, `:162` | |
| `submitSystemApproval`, `getSystemProposals` | `:167`, `:170` | |

Error codes are −31900 to −31902 (`:18-27`).

**No `getEvents` on the sequencer.**

- The separate indexer service has `getEvents(GetEventsFilter { from_block, to_block, tx_hash, program_account_id, selector })` (`lez/indexer/service/rpc/src/lib.rs:121-125`; `lez/indexer/service/protocol/src/lib.rs:745-751`).
- But the indexer reads L2 blocks from the Bedrock channel (`lez/indexer/core/src/lib.rs:29-35`; `lez/indexer/core/src/config.rs:30`), and in standalone mode Bedrock is mocked (`lez/sequencer/service/Cargo.toml:81-82`).
- **Assumption:** the alpha's standalone setup therefore has no indexer events.

**Where answers come from.** Account reads come from the sequencer's head state (`lez/sequencer/actors/executor/src/actor.rs:535-575`). Transactions and receipts come from storage (`:443-473`).

**Listen address.**

- `--rpc-listen-address`, or the `SEQUENCER_RPC_LISTEN_ADDRESS` environment variable. The default is 127.0.0.1:3040 (`lez/sequencer/service/src/start.rs:21-23`, `:62-69`).
- "The RPC has no caller auth" (`start.rs:62`).
- The pilot's port range, 18800-18899, means passing this flag.
- The standalone recipe is `just run-sequencer-standalone` (`Justfile:141-144`).

### Confirming inclusion and success (Derived)

1. Call `getTransaction(hash)` until it returns a block id. The wallet's poller does this (`lez/wallet/src/poller.rs:33-64`).
2. Call `getTransactionReceipt(hash)` and read `success`.
3. Call `getAccountView` on the record's actor and decode the bytes. This is the authoritative answer to "is it recorded", and it also covers a record that someone else's transaction wrote first.

## 11. Limits

| Limit | Value | Source |
|---|---|---|
| Execution gas per transaction (`gas_limit`) | ≤ 10,000,000 | `lez/programs/fee/core/src/market.rs:11-15`; `validity.rs:56` |
| Execution gas charged per block | ≤ 10,000,000 | `validity.rs:102-106`, called at `apply.rs:755` |
| Execution gas target per block | 5,000,000 | `market.rs:10` |
| Storage gas per transaction (its bytes) | 1 to 1,000,000 | `market.rs:27`; `validity.rs:51` |
| Storage target per block | 500,000 | `market.rs:25` |
| Minimum base fees (execution / storage) | 8 / 8 | `market.rs:17`, `:29` |
| Exit code | `u8`; 0 is success | `risc0-zkvm-3.1.0/src/guest/env/mod.rs:180`; `lee/state_machine/src/program/mod.rs:178-203` |
| Actor state size | no cap found | `actor_state.rs:24`, `:48-60` |
| PDA seed | 32 bytes | `program/mod.rs:116-146` |
| Program | ≤ 20 segments, ≤ 8 loadable ELF segments, ≤ 4 MiB loadable memory | `lee/program_loader/src/lib.rs:18-30` |
| User transactions per block (local network) | 20, not counting the clock transaction | `local.json:3`; `lez/sequencer/core/src/config.rs:74-75` |
| Block interval (local) | 15 s | `local.json:5`; `config.rs:249-253` |
| Block size (local) | 1,048,576 bytes | `local.json:16` |
| Mempool (local) | 1,000 | `local.json:4` |
| Unmetered budget, fee-exempt paths only | 33,554,432 cycles | `lee/state_machine/src/program/mod.rs:23-26` |

`local.json` is `lez/sequencer/service/networks/local.json`. Its `finality_depth` of 35 (`:17`) was not traced; I do not know what it means in standalone mode.

## 12. Patterns worth copying

1. **The bridge's write-once receipt.**
   - Source: `lez/programs/bridge/src/main.rs:7-55`; `lez/programs/bridge/core/src/lib.rs:62-89`; the transaction that carries `Pda` admission evidence, `lez/sequencer/bridge/src/lib.rs:42-74`.
   - Copy: the domain-separated seed, the receiver-equals-PDA check, the empty-`pre_state` check, and the root call at a fresh PDA with `Pda` evidence.
   - Change: exit codes instead of `assert!`.
2. **`sequencer_stake`'s threshold check, `verify_signatures`** (`lez/programs/sequencer_stake/src/main.rs:563-591`).
   - What it checks, in order:
     1. the key is accredited (`:570-573`);
     2. "the same key approved twice" (`:574`);
     3. an Ed25519 `verify_strict` (`:576-582`; import at `:12`);
     4. count ≥ threshold (`:587-590`).
   - Its thresholds are ⌈2n/3⌉ (`lez/programs/sequencer_stake/core/src/lib.rs:376-389`). The window comes after the checks (`main.rs:522-559`).
   - Copy: the shape, with every check before anything is written.
   - Change:
     - exit codes instead of asserts;
     - the ADDENDUM §5.3 order and error names (`alpha/spec/ADDENDUM-v1-alpha.md:154-162`);
     - BIP-340 instead of Ed25519;
     - checked arithmetic instead of `saturating_add` (section 6).
3. **The clock reader** (`test_programs/guest/src/bin/clock_reader.rs:1-22`; `cooldown.rs:40-68`): a raw entry point that dispatches on `input.from == Some(clock_actor())`.
4. **The native token's `ReadState`** (`native_token.rs:62-90`): reply `StateReply::from(input)` to the sender. Every program whose state others read needs this.
5. **`flash_swap_initiator`'s continuation state** (`lee/state_machine/test_methods/guest/src/bin/flash_swap_initiator.rs:1-60`): keep pending work in the actor's own staged state between replies.
6. **The tutorial guests**, in `examples/program_deployment/methods/guest/src/bin/`:
   - `hello_world_with_authorization.rs:15` (`is_authorized`);
   - `hello_world_with_move_function.rs:28-50` (`from_own_program`);
   - `tail_call_with_pda.rs:20-30`.

---

## 13. What this means for the alpha's programs

The spec requirements this section implements:

- the publication gate, `docs/02_Architecture_and_Protocol.md:250-293` (`docs/02` below);
- the consumer, `:301-332`;
- the statement layout and hash, `alpha/spec/ADDENDUM-v1-alpha.md:17-64`;
- the registry and approvals, `:114-162`;
- expiry, `:164-166`;
- the program rules, `:183-191`;
- the decisions, `:208-214`;
- the gate rules, `alpha/PLAN.md:69`: accelerated k256; reject by exit code, never by panic; check for replay before verifying signatures; check expiry before submitting; at most five approvals.

Everything below is a recommendation derived from sections 1 to 12. The cost figures are assumptions until phase D measures them.

### 13.1 Rules for both programs

1. **Raw entry point everywhere.** Decode with `borsh::from_slice` and reject with `env::exit(code)`. Never put `expect`, `unwrap`, `assert!`, `write_once`, `Reply::from_message`, indexing or unchecked arithmetic on any path that input can reach: each is a panic, charged the whole gas limit (section 7).
2. **One fixed exit-code table**, shared by the programs, the relayer and the tests. Give one `u8` to each spec error name (`ADDENDUM-v1-alpha.md:197-206`) and to each phase D error: `AlreadyPublished`, `OutputAlreadyAttested`, `Expired`, `NotAdmin`, `UnknownObserverSet`, `SetPaused`, `BadSender`, `NotPublished`, `AlreadyConsumed`, `AgreementMismatch`, `AgreementTooLate`, `Paused`, and so on. The code is the only rejection detail a client can get, and only by simulating (section 7).
3. **Every record is the program's own actor state on a domain-separated PDA**, with seed = SHA-256(domain ‖ key) as the bridge does (section 2). Every record encoding is non-empty and starts with a version byte (section 3).
4. **Height = clock reply + 1**, computed with checked addition. Compare it with `not_after_lez_height` inclusively, as `ADDENDUM-v1-alpha.md:164-166` requires. A `block_window` adds nothing once the program checks the clock, because both use the same h (Derived from section 6). If one is added anyway, compute its end with `checked_add`, and set no end at `u64::MAX`.
5. **Fix the addresses before compiling.**
   - A program's address is its header account, which the deployer chooses: generate those keys first. Then compile in P's address (in C) and the admin's account id (in both).
   - Every redeploy is a new instance with empty state. Redeploying P orphans every VerifiedPayment record, and C must be rebuilt to point at the new P.
   - Deploy with `--immutable` once the code is final; the loader enforces it (section 3).
6. **Ship read handlers from the first deployment.** P must answer `Read` by replying `StateReply::from(input)` to `from` (and rejecting `from == None`), because C reads VerifiedPayment through it (section 4). An immutable P cannot gain one later. C also needs a `Read` handler, because one of C's actors can see another C actor's record only by asking it.

### 13.2 The attestation program, P

**Records.** All are P's actor states, and all are written once except the set's status byte.

| Record | Account | Written by | Content |
|---|---|---|---|
| Observer set, allowed for an app | `PDA(P, SHA-256(D_SET ‖ app_id ‖ observer_set_id))` | admin, in a root call as `Signer` | status byte (active or paused) and `registry_bytes` |
| VerifiedPayment | `PDA(P, SHA-256(D_VP ‖ app_id ‖ agreement_id))` | publication | the fields of `docs/02:277-288`, with `published_at_lez_height` = h |
| Output marker, per `ADDENDUM-v1-alpha.md:189` | `PDA(P, SHA-256(D_OUT ‖ txid ‖ output_index))` | publication | `statement_hash` |

Keying the set record by `(app_id, observer_set_id)` folds the ADDENDUM's per-app allowed-set list (`ADDENDUM-v1-alpha.md:187`) into the set record. Publication then consults one actor, not two.

- On registration P recomputes `observer_set_id = SHA-256(SET_DOMAIN ‖ registry_bytes)` and refuses a mismatch. It decodes the registry with the §5.1 rules.
- Pausing changes the status byte; it never empties the record (section 3).
- The alternative, a content-addressed set record plus a separate allow record, costs one more read per publication (about 2 deliveries).

**The publication transaction, built by the relayer.**

- **Root:** `Actor(VP_pda, P)`. Message: `Publish { statement, approvals }`. Admission evidence: `Pda { P, vp_seed }`, the bridge pattern.
- **Declared actors, all `Authority::None`:** `VP_pda@P`, `OUT_pda@P`, `SET_pda@P` and `clock_actor()`.
- **Signer:** none. The relayer's funded account pays and signs for the fee only (section 5).

**The flow.** Steps 1, 2 and 3 run before any signature is verified (step 4), which meets the gate rule. All writes happen in one atomic transaction (section 8).

1. **At `VP_pda`, root call:**
   - require `from == None`;
   - decode the statement, with spec errors;
   - check the Stage A policy;
   - require at most 5 approvals, the gate cap (`alpha/PLAN.md:69`), so the costly step has a known bound;
   - require `receiver == PDA(P, vp_seed(app_id, agreement_id))`;
   - **if `pre_state` is non-empty, exit `AlreadyPublished`** (the first replay check);
   - `set_state(Pending { record fields })`;
   - send three sync messages, in this order:
     - a. `MarkOutput` to `OUT_pda@P`, with its seed;
     - b. `ReadBlockId { granularity: 1 }` to the clock;
     - c. `Verify { statement, approvals }` to `SET_pda@P`, with its seed.
2. **At `OUT_pda`:**
   - require `from_own_program()`;
   - require the receiver to equal the PDA recomputed from `(txid, output_index)`;
   - **if `pre_state` is non-empty, exit `OutputAlreadyAttested`** (the second replay check);
   - otherwise `set_state(statement_hash)`.
3. **The clock's reply, at `VP_pda`:**
   - require `from == clock_actor()`;
   - require `pre_state` to be `Pending`;
   - decode the reply;
   - compute h = value + 1 with checked addition;
   - **if h > `not_after_lez_height`, exit `Expired`**;
   - store h in `Pending`.
4. **At `SET_pda`:**
   - require `from_own_program()`;
   - if `pre_state` is empty, exit `UnknownObserverSet`. The account was admitted by its seed, so an unregistered set gets this exit code rather than `UnadmittedPublicActor`;
   - if the set is paused, exit `SetPaused`;
   - compute `statement_hash = SHA-256(STATEMENT_DOMAIN ‖ statement)`;
   - run the §5.3 checks in order: `TooManyApprovals`, `UnknownObserver`, `DuplicateObserver`, `BadSignature`, `BelowThreshold`;
   - `keep_state`, then send `Record { statement_hash, threshold, approval_count }` back to `from`.
5. **At `VP_pda` again:**
   - require `from == Actor(SET_pda for the statement's app_id and set, P)`;
   - require `pre_state` to be `Pending` with h set;
   - `set_state(VerifiedPayment { …, published_at_lez_height: h })`.

**Other messages.**

- `Read` on any P actor (rule 6).
- `RegisterSet { app_id, registry_bytes }`: a root call at a fresh `SET_pda`, with `Pda` evidence and the admin check of section 5. It is write-once.
- `SetStatus`: admin only.

**Cost.** Assumption. Phase B's two-transition model cost 1,110,128 cycles with 3 approvals and 1,686,425 with 5; with maximum-size ids, 1,151,342 and 1,726,991 (`alpha/spec/evidence/phase-b-gate-2026-12-10.json:417`). This flow has 6 deliveries instead of 2, so about 4 more at roughly 35k cycles each. Estimate: about 1.25M to 1.3M with 3 approvals and 1.85M to 1.9M with 5. With the wallet's 25% margin, `gas_limit` is about 1.6M to 2.4M, so the per-block cap of 10M fits about 4 to 6 publications. Phase D must measure the real figures.

### 13.3 The consumer program, C

**Records.** All are C's actor states.

| Record | Account | Written by | Content |
|---|---|---|---|
| Config | `PDA(C, SHA-256(D_CFG))` | admin | paused flag, allowed `observer_set_id`s, minimum threshold |
| ConsumerAgreement | `PDA(C, SHA-256(D_AGR ‖ app_id ‖ agreement_id))` | admin, before funding | the fields of `ADDENDUM-v1-alpha.md:190`, `action_reference`, and `created_at` = h read from the clock |
| UsedConsumption, which is the valueless "workflow completed" action record (`ADDENDUM-v1-alpha.md:211`) | `PDA(C, SHA-256(D_USED ‖ app_id ‖ agreement_id))` | consume | `statement_hash`, `consumed_at` = h, `action_reference` |

**The consume transaction.**

- **Root:** `Actor(USED_pda, C)`. Message: `Consume { statement, action_reference }`. Admission evidence: `Pda { C, used_seed }` and `Pda { P, vp_seed }`.
  - The second piece of evidence matters. Without it, consuming before publication reaches an account that does not exist and fails with `UnadmittedPublicActor`, charged the whole gas limit.
  - C cannot attach P's seed itself, because seed admission requires the sender to be P (section 2). With the evidence, P's `Read` replies with an empty state, and C exits `NotPublished` at the cost of cycles used.
- **Declared actors:** `USED_pda@C`, `CFG_pda@C`, `AGR_pda@C`, `VP_pda@P` and `clock_actor()`.

**The flow.**

1. **At `USED_pda`, root call:**
   - require `from == None`;
   - decode the statement and recompute `statement_hash`, as `ADDENDUM-v1-alpha.md:190` requires;
   - require the receiver to equal the recomputed PDA;
   - **if `pre_state` is non-empty, exit `AlreadyConsumed`**;
   - `set_state(Pending { … })`;
   - send, in order: `Read` to `CFG_pda@C`, `Read` to `AGR_pda@C`, `Read` to `VP_pda@P`, and `ReadBlockId` to the clock.
2. **Each reply arrives at `USED_pda`.** It must come from exactly the expected actor, recomputed; anything else exits `BadSender`. Each check below adds its result to `Pending`:
   - **Config:** exit `Paused` if paused.
   - **Agreement:**
     - it must exist;
     - `app_id`, `agreement_id`, `recipient_commitment`, `amount_atomic`, `xmr_network`, `xmr_chain_id` and `confirmations_required` must equal the statement's, and `action_reference` must equal the requested one (`docs/02:301-332`).
   - **VerifiedPayment:**
     - `from` must be `Actor(PDA(P, vp_seed), P)`, with P's address compiled in;
     - the reply must be non-empty, else exit `NotPublished`;
     - its `statement_hash` must equal the recomputed hash;
     - its `observer_set_id` must be allowed by the config;
     - `threshold` and `approval_count` must meet the minimum;
     - `agreement.created_at < published_at_lez_height` (`ADDENDUM-v1-alpha.md:191`).
   - **Clock:** h = value + 1 with checked addition, and h ≤ `not_after_lez_height`.
3. **After the last reply:** `set_state(UsedConsumption { statement_hash, consumed_at: h, action_reference })`.

**Admin messages.**

- `CreateAgreement`: a root call at a fresh `AGR_pda`, with `Pda` evidence and the admin check. It reads the clock for `created_at` and is write-once.
- `SetConfig`.

**Cost.** Assumption: about 9 deliveries, one SHA-256 over at most 365 bytes, and no signature checks. That should be well under 1M cycles. Not measured.

### 13.4 The relayer

1. **Before submitting** (gate rule: check expiry before submitting):
   - decode the statement locally;
   - require `getLastBlockId() + 1 ≤ not_after_lez_height`, leaving a margin of a few 15 s blocks for queueing;
   - read `getAccountView(VP_pda@P)` and `getAccountView(OUT_pda@P)`. If the VerifiedPayment exists with the same `statement_hash`, treat it as the result and send nothing (`docs/02:291`).
2. **Build the transaction.**
   - Encode the Borsh message with the shared protocol crate. SPEL `encode` can cross-check it.
   - Declare the actors and evidence of 13.2. With the wallet CLI, a `pda:<seed>@P` actor is admitted by its seed (`lez/wallet/src/cli/programs/program.rs:18-26`).
   - The payer is the relayer's own funded account. On the local sequencer that may be a published test key, nowhere else.
   - Submit exactly three valid approvals (`docs/02:293`; `alpha/PLAN.md:60`).
3. **Simulate first.** Use `wallet --dry-run`, `spel send --dry-run` or the wallet library's measurement. If it reverts, parse "Program exited with non-zero code N", map N to the error name, report it, and do not send: a reverted transaction still pays its fee.
4. **Send, then confirm** as in section 10:
   1. Poll `getTransaction` for the block id, with a timeout: a dropped transaction (for example, a payer that cannot cover the reserve, section 9) never appears.
   2. Read `getTransactionReceipt.success`.
   3. Read `getAccountView(VP_pda@P)` and compare its `statement_hash`.
   4. If `success` is false, simulate again to learn the code. If a record with the same hash exists, report "already published".
5. **What not to trust.**
   - The exit status of `wallet program call` for a public call, which hides reverts.
   - Events: the sequencer serves none.
   - A finished submission, which proves nothing (section 7).
6. **Configuration.**
   - Set `sequencer_addr` explicitly; the wallet's default is the public testnet.
   - Run the sequencer with `--rpc-listen-address 127.0.0.1:<port in 18800-18899>`. Its RPC has no authentication.
7. **Gas.** Let the wallet declare the measured cycles plus 25%. Declaring 10M would reserve 10M times the base fee and would fit only an otherwise empty block (section 9).

### 13.5 LEZ limitations that force a design choice

| LEZ limitation | Source | Forced choice |
|---|---|---|
| A panic, out-of-gas, validity-window failure, or an undeclared or unadmitted actor reached during execution is charged the whole `gas_limit`; a non-zero exit pays only the cycles used | `validated_state_diff/mod.rs:542-552` | Raw entry points and exit codes throughout; in-program clock checks rather than windows; declare every actor and carry admission evidence; simulate before sending |
| The receipt is only `{success, fee}`; exit codes are visible only in a simulation's revert string | `block.rs:64-72`; `apply.rs:819`; `wallet/src/lib.rs:205-211` | The relayer simulates to learn codes and confirms by reading state; one shared exit-code table |
| `wallet program call` does not report a public revert after inclusion | `wallet/src/lib.rs:1406-1440` | The relayer checks `getTransactionReceipt` and the record itself, or uses SPEL `send` or `tx` |
| A handler sees only its receiver's state; reading another actor takes a request and a reply; `from` is set by the engine | `program/mod.rs:431-445`; `execution_state.rs:1477-1502`, `:1538-1551` | P ships `Read`; C pins P's address and checks `from`; every check that needs a record is one more hop, so related data shares a record (set and allow) |
| No memory between deliveries; later deliveries see staged state | `program/mod.rs:779-784`; `execution_state.rs:1429-1438` | A coordinator actor (VP_pda in P, USED_pda in C) keeps `Pending` in its own staged state and overwrites it with the final record |
| The root actor's `pre_state` is free to inspect, and a fresh PDA can be the root with `Pda` evidence | `transaction_message.rs:15-35`; `public_backend.rs:110-113`; bridge | Root each flow at its write-once record, so the replay check is the first thing the program does, before any verification |
| The clock replies to its sender, so a root call cannot read it; the reply needs a raw entry point; the value is the previous block | `clock/src/main.rs:49-55`; `clock/core/src/lib.rs:15-16`, `:51-52` | Read the clock from a non-root delivery; h = value + 1; a raw entry point |
| Each deploy is a new instance at a deployer-chosen address with empty state; a mutable header can be replaced by its key holder | `program/mod.rs:578-590`; `program_loader/src/lib.rs:283-296` | Fix addresses before compiling; deploy final code immutable; a redeploy means a new P and a rebuilt C |
| Empty state equals absence | `account.rs:143-149` | No record or flag ever stores an empty value |
| Seeds are 32 bytes and the derivation is public | `program/mod.rs:116-146`, `:196-214` | SHA-256 seeds with distinct domains; the relayer and C derive PDAs with the shared crate |
| 10M execution gas per transaction and per block; exit codes are one byte | `market.rs:11-15`; `validity.rs:56`, `:102-106`; risc0 `env/mod.rs:180` | At most 5 approvals; accurate `gas_limit`; about 4 to 6 publications per block; at most 255 distinct rejection codes |
| No events on the sequencer RPC; the indexer needs Bedrock | `rpc/src/lib.rs`; `indexer/core/src/lib.rs:29-35` | The relayer and app poll `getAccountView`; events are optional extras |
| The wallet defaults to the public testnet; the sequencer RPC has no authentication | `wallet/src/config.rs:74`; `sequencer/service/src/start.rs:62` | Explicit local configuration, bound to 127.0.0.1 in the pilot's port range |
| Async messages need bound destinations | `validated_state_diff/mod.rs:650-653` | Synchronous messages only |
| Deploys go one transaction per segment and cannot resume | `program_facades/program_loader.rs:180-208`, `:183` | Keep the guests small; fund the deployer for every segment; on failure, deploy again to new segment accounts |

### 13.6 Compile check of the APIs used above

- **What was checked.** `$TMPDIR/scratchpad/apicheck` has two scratch binaries, `attest_skeleton` and `consumer_skeleton`, with path dependencies on `lee_core` and `clock_core` at v0.4.1. Together they use:
  - `actor_entrypoint!(raw …)`, `env::exit`, `borsh::from_slice`;
  - `AccountId::for_public_pda`, `PdaSeed::new`, `const AccountId::new`;
  - `SyncMessage::new(..).with_pda_seeds(..)` and a `SyncMessage` struct literal;
  - `Response::keep_state().send(..)` and `Response::set_state(..).send_sync(clock_actor(), &ReadBlockId { granularity: 1 })`;
  - `clock_core::Reply::BlockId` and `block_window(..end)`;
  - `StateReply::from(input)`, `input.from_own_program()` and `input.grants.contains(..)`.
- **Result.** `cargo check --offline --bins` on the host target with Rust 1.94.1 finished in 15.76 s with no errors and no warnings.
- **What it does not show.** It checks names and types only. It is not a RISC-V guest build, and nothing was executed.

### 13.7 Not established here; phase D must measure or check

- The real cycle cost of a sync delivery, a clock read, and the full P and C flows (section 13.2 and 13.3 estimates).
- The cost of a deploy and the exact storage gas of each transaction.
- That `UpdateHeader` really is refused on an immutable header on a live chain, given the wallet's contradicting help text.
- What `finality_depth = 35` means in standalone mode, and whether a standalone block can be reverted (`lez/sequencer/core/src/lib.rs:1297` mentions reverting a block and its receipts).
- Whether anything besides the loader can replace a user program's header.
- The end-to-end behaviour on a standalone sequencer bound to a port in 18800-18899.
