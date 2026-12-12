# Phase B: the LEZ gate (10 December 2026)

**Verdict: passed.** Inside a LEZ v0.4.1 program, checking three observer approvals costs about 1.1 million gas of the 10 million LEZ allows per transaction and per block (11%). Five approvals cost about 1.7 million (17%). The alpha keeps BIP-340; no switch to Ed25519 is needed.

| Approvals | LEZ gas, on LEZ's own execution path | Share of the 10M cap |
|---|---|---|
| 3 | 1,070,661 (one transition) to 1,110,128 (two-transition model of the real program) | 10.7% to 11.1% |
| 5 | 1,646,919 to 1,686,425 | 16.5% to 16.9% |

How LEZ v0.4.1 (commit 3478211) meters a program:
- Gas is the user cycles the RISC Zero executor reports for the program.
- The cap is `MAX_GAS_EXEC` = 10,000,000 per transaction, and the same per block.
- A program that exits with a non-zero code is charged the cycles it used. One that panics or runs out is charged its whole gas limit.

## Folders

- `risc0-bench/`: the check as a bare RISC Zero guest, with and without RISC Zero's accelerated crates, with a per-step breakdown. It gives a lower bound, not a LEZ charge.
- `lez-bench/`: the check as a LEZ v0.4.1 program, run through LEZ's own public-execution function. It holds the LEZ source at v0.4.1 and the vendored forks, because the sandbox blocked git checkouts.
- `lez-model-2tx/`: an independent verifier's model closer to the real program: Publish at the observer-set record, then a write-once VerifiedPayment record. It includes maximum-size inputs and a 16-observer worst case (5.3M).

Each folder's README says how to rerun it. Their `results/` logs and the builds' `Cargo.toml` paths contain local absolute paths; sanitize them before sharing.

The evidence is in `../spec/evidence/phase-b-gate-2026-12-10.json`. Two verifiers checked the result:
- One re-ran both benches. The numbers matched within 23 cycles; the difference comes from build paths embedded in the binary.
- The other re-read LEZ's and RISC Zero's source on its own to confirm the metering rule.

## Rules for the phase D programs

1. **Use the accelerated `k256` fork.** That is RISC Zero's `k256/v0.13.4-risczero.1` with LEZ's `crypto-bigint` patch, built with `RISC0_FEATURE_bigint2` (risc0-build sets it).
   - Without it, one signature check costs 5.4M and three run out of gas.
   - The program must patch `k256` itself; LEZ's workspace patches only keccak, curve25519-dalek and crypto-bigint.
   - RISC Zero's `sha2` fork saves another 8% and is optional.
2. **Reject with a non-zero exit code, never a panic or assert.** A panic is charged the whole gas limit.
   - lee_core's `write_once` helper asserts, so the program writes its record itself.
   - lee_core's message decode panics on a malformed message, which charges the sender the whole limit. Only our relayer sends these messages, so it must encode them correctly.
3. **Check for a replay before verifying signatures.** That means checking whether the VerifiedPayment record already exists; otherwise a replay costs as much as a publication.
4. **Check expiry in the relayer before submitting, and in the program.** A statement that fails LEZ's block validity window is charged the whole gas limit.
5. **Cap approvals at five in the program.** Five is the spec's maximum. The protocol crate allows registries of up to 16 observers; 16 approvals cost 5.3M, still under the cap.
6. **For reproducible image IDs, build at a fixed path or remap paths.** Panic locations embed the build path in the binary.

## Not measured

- A full sequencer submission with a fee declaration and settlement.
- Deploy gas.
- Storage gas. The messages are 739 and 895 bytes, against a 1,000,000 cap.
- Proving, which public execution does not use.
- A forged signature in first position.
