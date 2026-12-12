# Phase D LEZ programs

The attestation program P (`xmr_attest`) and the consumer program C
(`xmr_consumer`) of `alpha/spec/LEZ-PROGRAMS-v1-alpha.md`, built against LEZ
v0.4.1 (`gate/lez-bench/lez-src`, commit 3478211). This is its own cargo
workspace with its own `Cargo.lock`, separate from the alpha workspace.

| Path | What |
|---|---|
| `logic/` | package `xmr-lez-logic`: every handler as a plain function, host-testable |
| `logic/src/common.rs` | size check, dispatch skeleton, sender, receiver-PDA and admin checks, `Read`, clock and reply helpers, sync messages with a seed |
| `logic/src/attest.rs`, `consumer.rs` | `attest::handle` and `consumer::handle` (stubs until filled in) |
| `logic/src/sim.rs` | the test-only flow simulator of design 9.1 (`cfg(test)` or feature `sim`) |
| `logic/src/crosscheck.rs` | the wire crate against lee_core and clock_core |
| `guest/` | the two guest bins: raw actor entry, one logic call, `env::exit(code)` on a refusal; `build.rs` compiles in `XMR_LEZ_ADMIN`, `XMR_LEZ_ATTEST_PROGRAM` and `XMR_LEZ_POLICY` |
| `image-id/` | host tool: the RISC Zero image id of a `.bin` (risc0-binfmt 3.0.6) |
| `build.sh` | builds and wraps both guests and records their ids |

Both programs implement

```rust
fn handle(input: &lee_core::program::ReceiveInput, params: &Params) -> Result<Response, ExitCode>
```

with `Params` = `common::AttestParams { admin, policy }` for P and
`common::ConsumerParams { admin, attest_program, policy }` for C. Code that
runs in a guest never panics on input (gate rules 2 and 3); clippy denies
`unwrap`, `expect`, `panic!`, indexing and unchecked arithmetic outside tests.

## Test (sandbox on)

```sh
cd alpha/lez/programs
export CARGO_HOME=<alpha>/.cargo-home CARGO_TARGET_DIR=$TMPDIR/xmr-d-target-<label>
cargo test --offline --locked
```

`cargo test` builds the logic crate only (`default-members`): the guest's
`build.rs` refuses to build without its three parameters.

Lints, with the rzup toolchain (stable has no clippy here):

```sh
tc=~/.risc0/toolchains/v1.94.1-rust-aarch64-apple-darwin/bin
env -u RUSTUP_TOOLCHAIN PATH=$tc:$PATH RUSTC=$tc/rustc $tc/cargo clippy --offline -p xmr-lez-logic
env -u RUSTUP_TOOLCHAIN PATH=$tc:$PATH RUSTC=$tc/rustc $tc/cargo clippy --offline -p xmr-lez-logic --features=sim
```

## Build (sandbox on)

```sh
XMR_LEZ_ADMIN=<admin account id> XMR_LEZ_ATTEST_PROGRAM=<P's header id> \
XMR_LEZ_POLICY=stage-a alpha/lez/programs/build.sh [out.json]
```

Ids are base58 or 64 hex digits. The script refuses without all three. It
copies the sources to `$XMR_LEZ_BUILD_ROOT` (default
`$TMPDIR/xmr-lez-programs/src`), refuses unless `cargo metadata` resolves
`k256`, `crypto-bigint` and `sha2` to the vendored forks, builds both guests
with `alpha/lez/standalone/build_guest.sh`'s flags plus `--remap-path-prefix`,
and wraps each with `make_program_bin.py`. Then it writes `out.json` (default
`<root>/../out/programs.json`) and prints it. For each program the record holds
the image id (hex and `u32` words), the `.bin` path, size and sha256, the user
ELF size and sha256, and `segments` = ceil(user ELF / 98,304) (design 7.6).

The image ids do not depend on the build root. `build.sh` makes the top of its
copy the cargo workspace root, so that cargo hashes path dependencies by
relative path. Two roots gave identical ids and `.bin` files.
`--remap-path-prefix` alone did not achieve this.

## The simulator, in short

```rust
use xmr_lez_logic::sim::{pda_actor, Sim, Tx};
let mut sim = Sim::new();                       // clock account exists, block id 0
sim.add_program(P, move |i| xmr_lez_logic::attest::handle(i, &params));
sim.set_clock(41);                              // handlers see h = 42
sim.seed_record(pda_actor(&P, &set_seed), &set_record);
let tx = Tx::root_pda(&P, &vp_seed, msg.encode()).pda(&P, &out_seed).clock();
let receipt = sim.execute(&tx)?;                // commits only on success
assert!(sim.tags_of(&P).iter().all(|t| ATTEST_FINAL_TAGS.contains(t)));
let err = sim.execute(&tx.clone().fail_at(2, ExitCode::BadState)).unwrap_err();
```

`Tx::admin(&ADMIN, &P)` adds the admin's signature, `Tx::declare` declares
an actor without evidence, and `sim.snapshot()` compares whole states.
`sim::Rng` is a seeded PRNG with `mutate` for the no-panic tests.
`sim::fixture` has the fixed observer keys, registries, statements and
approvals.
