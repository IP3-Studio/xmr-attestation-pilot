# XMR attestation pilot: alpha build plan

Status: draft, 8 December 2026. Basis: the bundle's docs/01 to 06, a four-part research pass against upstream code (LEZ v0.4.1, Monero v0.18.5.5, Basecamp 0.4.0, logos-module-builder c1572d8) and hands-on checks on this Mac.

## Progress

| Phase | State (9 December 2026) |
|---|---|
| A. Protocol core | **Done.** `spec/ADDENDUM-v1-alpha.md` revision 2; Rust crate `crates/xmr-attest-protocol` (`no_std`); independent Python reference `reference/python`. Both directions agree with 0 mismatches: Rust accepts all 654 Python vectors, and Python verifies all 5,544 Rust vectors (including seeded random and mutated inputs); the 19 official BIP-340 vectors pass in both. |
| B. LEZ gate | **Passed** (10 December). On LEZ v0.4.1's own execution path, three approvals cost about 1.1M of the 10M gas allowed per transaction and per block, and five about 1.7M, with RISC Zero's accelerated `k256`. BIP-340 stays. Two independent checks reproduced it (`gate/README.md`, `spec/evidence/phase-b-gate-2026-12-10.json`). |
| C. Observers | **Done** (10 December). `spec/OBSERVER-v1-alpha.md` revision 3 (two verification rounds of the code after revision 2), after a two-lens adversarial review of revision 1 (22 findings, all applied). Rust: `crates/xmr-monero` (keys, daemon and wallet RPC clients, pinned TLS), `crates/xmr-observer` (the observer service), `crates/xmr-coordinator` (CLI), `crates/xmr-pilot-json`. Key derivation matches the official wallet for 40 wallets. 31 observer unit tests against scripted chains; `scripts/phase_c_regtest.py` runs seven official monerod processes, five observers and the coordinator through exact, wrong, ambiguous and coinbase payments, equivocation with restarts and `kill -9`, pinned TLS, different tips, a reorg before K and one after signing: 93 of 93 checks pass with the observer API over pinned TLS (`spec/evidence/phase-c-regtest-2026-12-09.json`); the stagenet dry run on public nodes passes (`spec/evidence/phase-c-stagenet-dryrun-2026-12-09.log`). **Exit met 10 December:** a real stagenet payment of 0.05 sXMR from the funder was checked on their own public nodes and signed by all five observers over one statement hash; the independent Python reference verifies the package (`spec/evidence/phase-c-stagenet-real-2026-12-10.log`, `spec/evidence/phase-c-stagenet-attestation-2026-12-10.json`). The stagenet run needs stagenet coins in the funder wallet (balance 0). |
| D. LEZ programs | **Done** (11 December; design 10 December). `spec/LEZ-PROGRAMS-v1-alpha.md` revision 2, after a security review and a feasibility review (17 findings, none critical or high, all dispositioned). Grounding: `spec/grounding/lez-v0.4.1-programs.md` and `lez/standalone/` (LEZ v0.4.1's standalone sequencer and wallet built and run on this Mac). Build paused 10 December 17:34 at your request and resumed 11 December about 10:30, with LEZ's pre-funded test accounts now swept at setup (your call): the attestation and consumer programs, the shared wire crate, the client library and the harness changes are built and their tests pass; the relayer and admin tools are built too. **First end-to-end run passed 11 December** on a throwaway local chain: deploy, publish (1.07M gas, 3 approvals), consume (0.19M), replays refused, test keys swept (`spec/evidence/phase-d-smoke-2026-12-11.json`). **Full test table and review done 11 December:** all 54 cases of design 9.2 passed on one fresh chain, so the exit is met (`spec/evidence/phase-d-standalone-2026-12-11.json`). Two adversarial reviews found no critical issue; 2 high and 14 other findings were fixed with tests, 8 minor ones are listed in `lez/build-reports/phase-d-test-2026-12-11/fix.md`. Design revision 3 is done. **Deployed on stagenet 11 December** (`alpha/run/lez/`, ports 18840-18841, sequencer stopped between uses): both programs immutable, your real 3-of-5 set registered, consumption open, and the real attestation of agreement 8df31436 published in block 43 (`spec/evidence/phase-d-stagenet-deploy-2026-12-11.json`, `...-publish-2026-12-11.json`). An independent check passed 75 of 75 before consumption opened. Known gap: the deploy transactions are not in the tool's tx log (`lez/build-reports/phase-d-build-2026-12-10/README.md`). |
| E. Basecamp app | **Started early** (9 December), on your go-ahead, against the observers, with the LEZ steps shown as not built: `spec/APP-v1-alpha.md`. The installed Monero Wallet 0.2.0 has no send intent (only the unreleased 0.2.1 does), so the app pays from the alpha's own wallets or shows the payment for any stagenet wallet. Paused 10 December, resumed 11 December: the saved code compiles; design draft 3 adds LEZ after two reviews; the build (31 tasks) started 11 December and was paused at 15:15 at your request, during wave 2 of 11, and resumed 12 December at 11:25 (`build-reports/phase-e-2026-12-11/README.md`). |
| F | Not started. |

## What the alpha is

Every step that the mock fakes becomes real:

| Step | Alpha |
|---|---|
| Agreement | A fresh stagenet wallet per agreement (new spend key, view key derived from it). The address, view key and restore height go to the observers. The spend key never leaves the coordinator. |
| Observe | Five observer services, each with its own `monero-wallet-rpc` view-only wallets and a public stagenet node reached over TLS, checked against its pinned certificate or, for kernal and boldsuck, its certificate authority (0.2.1); cross-checked against a node of another operator. Five nodes of three operators (monerodevs ×3, boldsuck, kernal); xmr-tw is not used. Each observer checks the exact output, amount, chain, unlock time and 10-block depth itself, and flags a signed deposit that a later reorg removes. The observers trust their nodes for chain facts. |
| Attest | Each observer signs the canonical statement with its own BIP-340 key. Signatures are real, and statement bytes match shared test vectors. |
| Publish | A LEZ program on a standalone LEZ v0.4.1 sequencer checks registration, three distinct signatures, policy and expiry, then writes `VerifiedPayment` once. |
| Consume | A separate LEZ consumer program reads that record, rechecks the statement and acts once. Replay fails. |
| Basecamp | A new app, separate from the mock, with a C++ backend that drives the real flow and shows only read-back state. |

What it does not claim, and says on screen:

- The five observers run on one Mac, by one operator. They prove the mechanics of 3-of-5, not its security, which needs independent operators.
- LEZ checks that registered observers signed. It does not check Monero. Three colluding observers could attest a false payment.
- Stagenet only, no mainnet value, not RFP-003, not a trustless bridge.
- Stagenet's 10 confirmations are not reorg-safe: its whole network hashes at about 30 kH/s, so a few desktop CPUs could rewrite that depth.
- The standalone LEZ is one sequencer on this Mac. It executes the programs for real, but nobody else re-executes or proves them. The public testnet adds a committee that re-executes public transactions.
- LEZ execution stays public; nothing is private or proven on this Mac.

## Reuse, not reinvent

| Need | Reused | Built new |
|---|---|---|
| Paying an agreement | The alpha's funder wallet, or any stagenet wallet (the Basecamp Monero Wallet included) from the address and QR the app shows. The Wallet's `monero.wallet.send` intent exists only in its unreleased 0.2.1, not in the installed 0.2.0. | |
| Chain status shown in the app | `monero_node_module` (`get_info`, node health, Tor routing) | |
| Observer scanning | Official `monero-wallet-rpc` v0.18.5.5 (signed release, verified) | Rust observer service around it |
| Stagenet access | Public nodes: monerodevs (×3), boldsuck, kernal; xmr-tw was checked and is not used | |
| LEZ runtime | LEZ v0.4.1 standalone sequencer, wallet CLI, SPEL; the bridge program's write-once pattern; the staking program's threshold check | Attestation and consumer programs |
| LEZ calls from Basecamp | Readback over the sequencer's JSON-RPC. Not `lez_core` 0.8.0 for the alpha: it holds one wallet for all of Basecamp (shared with the LEZ Wallet app, opened with your password) and cannot attach the evidence a new program-owned account needs | Relayer CLI with its own payer key, bundled with the app |
| BIP-340 and SHA-256 | `k256` (RISC Zero's accelerated fork inside the program), `sha2` | One shared Rust protocol crate |
| App shell | The current mock's view and tests; module-builder's `ui-qml-backend` template | Backend, `.rep` contract |

The Logos wallet modules cannot be the observers: they restore watch-only wallets only for the wallet app itself, hold one wallet at a time and do not expose the output index or block hash the statement signs.

## Phases

Each phase ends with tests that pass on this Mac.

**A. Protocol core (spec milestone M1).** One `no_std` Rust crate: statement encoder and decoder, domain-separated SHA-256, recipient commitment, observer-set registry encoding, BIP-340 sign and verify. An independent Python implementation generates the test vectors. A short addendum closes the spec's open points (below).
Exit: both implementations agree on every valid and invalid vector, and the official BIP-340 vectors pass.

**B. LEZ gate (LEZ-302).** A RISC Zero guest that verifies 1, 3 and 5 BIP-340 signatures, measured in cycles. LEZ charges gas equal to the program's user cycles and allows 10M per transaction and also per block. The spec allows up to five approval records; the relayer will submit exactly three. The nearest published figure, secp256k1 ECDSA with RISC Zero's accelerated `k256`, is about 870k cycles.
Exit: three verifications plus decoding and overhead fit with margin, and five still fit. If not, switch the signature scheme to Ed25519 (LEZ measures about 1M cycles each) before writing the programs.
Result, 10 December: passed, at about 11% of the cap for three approvals and 17% for five (`gate/README.md`).

**C. Observers (M2).** One observer against stagenet first, then five. Each observer adds the checks `monero-wallet-rpc` skips: the view key must match the address, the address must be a standard one with no payment ID, the output index comes from the transaction itself, coinbase and unlock time are checked explicitly, and the restore height is bounded. Wallet RPC runs with a login, never in restricted mode (which blocks the needed calls) and never open (its `query_key` would hand out the view key). A private regtest chain runs the cases stagenet cannot produce on demand: reorgs, stale daemons, coinbase and split payments. During real runs the Mac must stay awake, or the observers go stale and refuse to sign.
Exit: five observers reach the same statement hash for a real stagenet payment, and the negative cases refuse to sign.

**D. LEZ programs (M3).** Attestation program (registry, threshold, write-once `VerifiedPayment`), consumer program (pre-created agreement record, atomic check-and-mark), relayer, all on a standalone sequencer.
Exit: valid quorums publish; duplicate, invalid, expired and replayed inputs fail; the consumer acts once.
Rules from the gate (`gate/README.md`): RISC Zero's accelerated `k256` fork; reject by exit code, never by panic (a panic is charged the whole gas limit); check for a replay before verifying signatures; check expiry before submitting; at most five approvals.

**E. Basecamp app (M4).** `xmr_attestation_pilot` becomes the alpha with a backend; the current mock is renamed `xmr_attestation_pilot_mock`. The view gains per-observer states, alerts and "pre-checked here" versus "accepted by LEZ".
Exit: the real flow runs through the app; UI tests pass at phone, tablet and desktop widths.

**F. End to end (M5, single operator).** Real stagenet payment → five observers → standalone LEZ → consumer, plus the adversarial matrix the alpha can run. Then optionally LEZ testnet.

## Defaults this plan takes

Change any of these before Phase A ends; most only affect bytes in the test vectors.

- 3-of-5 observers, K = 10 confirmations (about 20 minutes per run on stagenet).
- Consumer action: a valueless "workflow completed" record. No token mint.
- Standalone LEZ first; the public testnet only after it passes (it needs bridged L1 tokens, which take hours to arrive).
- BIP-340 signatures, falling back to Ed25519 only if Phase B fails.
- The consumer receives the statement bytes and rechecks the hash, amount and chain itself.
- Observer sets are content-addressed and immutable; pause and allow-listing live in the consumer, under one admin key kept on this Mac.
- The per-agreement spend key stays with the coordinator on this Mac, so test coins can be swept back to the funder after each run.
- Stagenet statement data (agreement ID, amount, txid, block) is public on LEZ, as the spec proposes.
- Spec addendum: the registry encoding and observer_set_id derivation proposed in the research; `observer_id` as length-prefixed ASCII; `app_id` per the schema's character rule; standard addresses only; output_index is the position in the transaction's outputs; `not_after` is inclusive.

## What only you can do

1. **Install the RISC Zero toolchain** (needed from Phase B). Done 10 December. Nix cannot provide it on macOS. In your own terminal:
   ```bash
   curl -L https://risczero.com/install | bash
   ```
   then, in a new terminal, the same four versions LEZ v0.4.1's own build image installs (`lez/docker/risc0-base.Dockerfile`):
   ```bash
   rzup install rust 1.94.1
   rzup install cpp 2024.1.5
   rzup install r0vm 3.1.0
   rzup install cargo-risczero 3.1.0
   ```
2. **Fund the funder wallet** (0.1 sXMR sent 10 December) with stagenet XMR, from the XMR-TW stagenet faucet or your own stagenet wallet, to:
   `<funder-stagenet-address>`
3. **Later, for the public LEZ testnet only:** L1 testnet tokens. There is no faucet: they are mined with Basecamp's blockchain node, then deposited to LEZ with a deposit code the LEZ Wallet app does not show yet (it can be computed). Crediting takes hours, and testnet blocks come about every 70 to 80 seconds.

## Effort and waiting

The research, after its skeptical second pass, put a human engineer at roughly 16 to 23 weeks for all of it: protocol 2, Monero 4 to 6, LEZ 5 to 7, Basecamp 5 to 8. Agent-built, the code goes much faster, but some waits are fixed: about 20 minutes of stagenet confirmations per real run, LEZ guest builds, and hours for testnet funds. Each phase is a working checkpoint.

## Risks

- BIP-340 cost inside a LEZ program is unmeasured (Phase B decides).
- LEZ is young: v0.4.0 and v0.4.1 shipped three days apart, and its token programs are not yet ported. Everything pins v0.4.1.
- Public stagenet nodes come and go; three operators run the five nodes; each observer's two nodes belong to two operators.
- Running Monero services, the LEZ sequencer and even LEZ's wallet simulation needs local port binding, which the agent sandbox blocks. LEZ builds also download toolchains and prebuilt circuit bundles and write to `~/.cargo`, `~/.rustup` and `~/.risc0`. Those commands run outside the sandbox, or in your terminal.
- LEZ has no backward compatibility yet. A testnet upgrade could strand deployed programs and accounts, so testnet runs are repeatable demos, not lasting deployments.
- An alternative observer engine exists: monero-oxide's Rust `monero-wallet` scanner, which reports the output index directly and scans many agreements in one process. The plan keeps the official wallet RPC and uses monero-oxide as a cross-check in tests.
