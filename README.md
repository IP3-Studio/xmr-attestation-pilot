<img src="basecamp/src/icons/icon.png" width="96" alt="XMR attestation pilot icon">

# XMR attestation pilot (alpha)

> **Disclaimer.** This is not an official Logos application or product. It is an experimental alpha for demonstration and research purposes only. It runs on Monero stagenet and a local, standalone LEZ sequencer and must not be used with real funds. It is provided "as is", without warranty of any kind, and gives no guarantee of security, correctness, availability or fitness for any purpose. It has not been audited. Use it at your own risk.

## What this is

An alpha of a threshold attestation of Monero payments, checked by programs on LEZ (the Logos Execution Zone) and driven from a Logos Basecamp app:

| Step | What the alpha does |
|---|---|
| Agreement | A fresh Monero stagenet wallet per agreement. Its address, view key and restore height go to the observers; the spend key never leaves the coordinator. |
| Observe | Five observer services, each with its own view-only `monero-wallet-rpc` wallets and its own stagenet node reached over pinned TLS, check the exact output, amount, chain, unlock time and a 10-block depth. |
| Attest | Each observer signs one canonical statement with its own BIP-340 key; the coordinator collects a 3-of-5 package. |
| Publish | The attestation program on a standalone LEZ v0.4.1 sequencer checks the registered observer set, three distinct signatures, the policy and the expiry, then writes the verified payment once. |
| Consume | A separate consumer program reads that record, rechecks the statement and acts once. A replay fails. |
| Basecamp | The app `xmr_attestation_alpha` (Basecamp 0.4.0) runs the flow through a supervisor, `xmr-pilot`, and shows only state it has read back. |

The design and its reasoning are in [PLAN.md](PLAN.md) and the specs below.

## Status (12 December 2026) and limits

| Phase | State |
|---|---|
| A. Protocol core | Done. The Rust crate and the independent Python reference agree on every shared vector in both directions (654 reference vectors, 5,544 Rust vectors), and the official BIP-340 vectors pass in both. |
| B. LEZ gate | Passed. On LEZ v0.4.1's own execution path, 3 approvals cost 1,070,661 gas and 5 cost 1,646,919, of the 10,000,000 allowed per transaction ([gate/README.md](gate/README.md)). |
| C. Observers | Done. A regtest harness (seven official `monerod` processes, five observers, the coordinator) and a real stagenet payment attested by all five observers. |
| D. LEZ programs | Done. 54 test cases on a throwaway standalone chain; deployed on the alpha's own standalone LEZ sequencer. |
| E. Basecamp app | Done. The full dev flow runs through the app (create, pay, attest, publish, consume), with UI tests at phone, tablet and desktop widths. |
| F | Not started. |

What the alpha does not claim (the app says so on screen):

- The five observers run on one machine, by one operator. They show the mechanics of 3-of-5, not its security, which needs independent operators.
- LEZ checks that registered observers signed. It does not check Monero: three colluding observers could attest a payment that never happened.
- Stagenet only, no mainnet value, and not a trustless bridge.
- Stagenet's 10 confirmations are not reorg-safe: the whole network's hash rate is small enough for a few desktop CPUs to rewrite that depth.
- The standalone LEZ is one sequencer on one machine. It executes the programs for real, but nobody else re-executes or proves them, and LEZ execution is public.
- Built and tested on macOS on Apple silicon only. Paths and toolchains below are for that platform.

## Directory map

| Path | What |
|---|---|
| `Cargo.toml`, `Cargo.lock` | The Rust workspace (ten crates) and the exact versions and checksums of every crate it uses |
| `crates/xmr-attest-protocol` | Canonical statement, observer registry, recipient commitment and BIP-340 rules (`no_std`) |
| `crates/xmr-monero` | Monero keys, addresses and the daemon and wallet RPC clients (pinned TLS) |
| `crates/xmr-pilot-json` | Strict JSON, agreement fields and observer sets for the off-chain services |
| `crates/xmr-observer` | The observer service |
| `crates/xmr-coordinator` | The coordinator: agreements, bootstrap, candidate, attestation package |
| `crates/xmr-lez-wire` | Seeds, PDAs, Borsh records, messages and exit codes of the LEZ programs |
| `crates/xmr-lez-client` | LEZ JSON-RPC, wallet driver, deployment manifest and readback |
| `crates/xmr-lez-relayer` | Relayer CLI: publish, consume, status |
| `crates/xmr-lez-admin` | Admin CLI: deployment setup, deploys, observer sets, pauses, consumer configuration |
| `crates/xmr-pilot` | The supervisor behind the Basecamp app (dev regtest chain or stagenet, observers, coordinator, LEZ) |
| `lez/programs` | The attestation and consumer programs: their own cargo workspace and `Cargo.lock`; `build.sh` builds the RISC Zero guests |
| `lez/standalone` | Builds and runs LEZ v0.4.1's standalone sequencer and wallet without Docker |
| `lez/tests` | Integration tests of the programs on a throwaway standalone chain |
| `basecamp` | The Basecamp app: C++ backend, QML view, `.rep` contract, a fake pilot, native, node and UI tests, nix flake |
| `gate` | The phase B gas gate: benches, results and the third-party pins they build against |
| `reference/python` | Independent Python reference of the protocol; generates `vectors/v1-alpha.json` |
| `vectors` | Shared test vectors: the reference's and the Rust crate's |
| `scripts` | Regtest and stagenet harnesses (Python) and `fetch-third-party.sh` |
| `spec` | Specifications, grounding notes and run evidence |
| `PLAN.md` | The alpha's build plan and progress |

## Getting the dependencies

**Rust crates.** `Cargo.lock` (and `lez/programs/Cargo.lock`) pins every crate. The alpha builds offline from a cargo home inside the repository; several scripts and tests expect it at `.cargo-home`:

```sh
export CARGO_HOME=$PWD/.cargo-home
cargo fetch --locked                                    # once, online
```

**Third-party sources.** LEZ v0.4.1 (commit `3478211`) and the RISC Zero and LEZ forks of `keccak`, `curve25519-dalek`, `crypto-bigint`, `k256` and `sha2` are not in the repository. Fetch them once:

```sh
scripts/fetch-third-party.sh            # downloads, checks the pinned SHA-256s, unpacks
scripts/fetch-third-party.sh --verify   # rechecks what is in place
```

The script pins each source by commit and by SHA-256 (see its header) and unpacks it where the builds look for it: `gate/lez-bench/lez-src`, `gate/lez-bench/vendor/*` and `gate/risc0-bench/vendor/*`. `lez/programs/Cargo.toml` depends on LEZ's `lee_core` and `clock_core` by path and patches the crypto crates by path to these folders, so nothing else has to be set. Then fetch the programs' crates too:

```sh
(cd lez/programs && cargo fetch --locked)
```

**Toolchains.** Rust stable (the workspace was tested with 1.94.1), Python 3.9 or later, Node.js (the app's node tests) and nix (the Basecamp app). The RISC Zero guests need rzup's `rust 1.94.1`, `cpp 2024.1.5`, `r0vm 3.1.0` and `cargo-risczero 3.1.0` (`curl -L https://risczero.com/install | bash`, then `rzup install ...`). LEZ's standalone sequencer needs Rust 1.95 or later (LEZ pins 1.98.1).

**Monero binaries.** The harnesses and the app's supervisor use the official Monero CLI v0.18.5.5 for macOS on Apple silicon, unpacked at `tools/monero-aarch64-apple-darwin11-v0.18.5.5/`:

```sh
mkdir -p tools && cd tools
curl -fLO https://downloads.getmonero.org/cli/monero-mac-armv8-v0.18.5.5.tar.bz2
echo "4a485d50ffe30bcf1db92e841c554b00ef2a1eec5b134eacec5281aff00bf16c  monero-mac-armv8-v0.18.5.5.tar.bz2" | shasum -a 256 -c -
tar -xjf monero-mac-armv8-v0.18.5.5.tar.bz2
```

That SHA-256 is the one in the release's signed `hashes.txt` (https://www.getmonero.org/downloads/hashes.txt, signed by binaryFate; his key is `utils/gpg_keys/binaryfate.asc` in the Monero source repository). Check the signature as well before you trust the binaries. The same file lists the other platforms, for example `monero-linux-x64-v0.18.5.5.tar.bz2`, SHA-256 `143522112e46ff2a878e96986302da732fa51a34411e4a3a75e75c3775f82978`; only the macOS build was tested.

## Build and test

```sh
export CARGO_HOME=$PWD/.cargo-home

cargo test --offline --workspace                     # the ten crates
cargo run --offline -p xmr-attest-protocol --example emit_vectors    # rewrites vectors/v1-alpha.rust.json

cd reference/python
python3 -I test_ref.py                               # about 60 s
python3 -I verify_vectors.py ../../vectors/v1-alpha.json
python3 -I verify_vectors.py ../../vectors/v1-alpha.rust.json
cd ../..

(cd lez/programs && cargo test --offline --locked)  # the programs' logic (after fetch-third-party.sh)
```

- Some workspace tests start local services on loopback ports; the observer and coordinator tests use 47900-47999.
- The RISC Zero guests are built by `lez/programs/build.sh`, which needs `XMR_LEZ_ADMIN`, `XMR_LEZ_ATTEST_PROGRAM` and `XMR_LEZ_POLICY` and builds in its own root (`XMR_LEZ_BUILD_ROOT`); see [lez/programs/README.md](lez/programs/README.md). The admin tool runs it for you when it sets up a deployment ([crates/xmr-lez-admin/README.md](crates/xmr-lez-admin/README.md)).
- The regtest and stagenet harnesses are in `scripts/` (for example `scripts/phase_c_regtest.py`); they need the Monero binaries above.
- The LEZ integration tests are in [lez/tests/README.md](lez/tests/README.md).

The app's tests, from `basecamp/`:

```sh
for t in node-tests/*-tests.mjs; do node "$t"; done   # view logic, no Basecamp needed
python3 -I -B fake-pilot/test_fake_pilot.py
nix run .#ui-tests -- --user-dir "$TMPDIR/xmr-ui-tests"   # every tests/*.mjs inside Basecamp 0.4.0
```

## Run the LEZ standalone sequencer

```sh
scripts/fetch-third-party.sh                 # LEZ v0.4.1 source in gate/lez-bench/lez-src
cd lez/standalone
RUST_BIN=/path/to/rust-1.98/bin ./build.sh   # sequencer_service and wallet in $TMPDIR/lez-standalone-d/target/release
                                             # PROVE=1 ./build.sh host: the in-process build the app uses (target-prove)
H=$TMPDIR/lez-home; P=18840
./lez_standalone.py setup  --home $H --port $P
./lez_standalone.py start  --home $H         # RPC on P, ops server on P+1
./lez_standalone.py health --home $H
./lez_standalone.py stop   --home $H
```

`build.sh` downloads LEZ's crates and git dependencies and two prebuilt native libraries, each checked against a pinned SHA-256. A chain lives in its home folder; for a fresh chain, use a new folder. Details, timings and the wallet commands are in [lez/standalone/README.md](lez/standalone/README.md).

## Run the Basecamp app (standalone mode)

The app is a Basecamp 0.4.0 module. Basecamp's standalone mode loads it from an install folder, with its own profile, beside (not inside) your everyday Basecamp:

```sh
export CARGO_HOME=$PWD/.cargo-home
cargo build --offline --release -p xmr-pilot -p xmr-observer -p xmr-coordinator -p xmr-lez-relayer -p xmr-lez-admin
(cd basecamp && nix build .#install-portable -o "$TMPDIR/xmr-app/install")

XMR_ALPHA_DIR=$PWD \
XMR_PILOT_PROGRAMS=$PWD/target/release \
XMR_LEZ_BIN_DIR=$TMPDIR/lez-standalone-d/target-prove/release \
  /Applications/LogosBasecamp.app/Contents/MacOS/LogosBasecamp \
    --module "$TMPDIR/xmr-app/install" --user-dir "$TMPDIR/xmr-app/user-dir"
```

- `XMR_ALPHA_DIR` is this repository; `XMR_PILOT_PROGRAMS` holds the five release binaries; `XMR_LEZ_BIN_DIR` holds LEZ's in-process `sequencer_service` and `wallet` (above).
- Dev mode runs everything locally: a regtest Monero chain, five observers, the coordinator and a throwaway LEZ chain. It needs the Monero binaries, `.cargo-home`, `cargo` and the RISC Zero toolchain.
- The app's ports come from `XMR_PILOT_PORT_BASE` (default 18700).
- Stagenet mode needs a deployment under `run/`, which is never part of the repository (spec/APP-v1-alpha.md).

## Specifications and evidence

- [spec/ADDENDUM-v1-alpha.md](spec/ADDENDUM-v1-alpha.md): the protocol (statement, registry, recipient commitment, BIP-340 approvals, strict JSON).
- [spec/VECTORS-FORMAT.md](spec/VECTORS-FORMAT.md): the shared test-vector format.
- [spec/OBSERVER-v1-alpha.md](spec/OBSERVER-v1-alpha.md): the observers and the coordinator.
- [spec/LEZ-PROGRAMS-v1-alpha.md](spec/LEZ-PROGRAMS-v1-alpha.md): the LEZ programs, the relayer and the admin tool.
- [spec/APP-v1-alpha.md](spec/APP-v1-alpha.md): the Basecamp app and its supervisor.
- [spec/grounding/](spec/grounding/): upstream behaviour checked by hand (LEZ v0.4.1's programs, Monero v0.18.5.5 on regtest).
- [spec/evidence/](spec/evidence/): what each phase's runs produced.

**What was left out or changed for publication.** The repository leaves out the deployments and their wallets, keys and secrets (`run/`), the Monero binaries (`tools/`), build output, internal working reports and the third-party sources above. Logs and evidence were scrubbed: user and host names and local paths were rewritten (`<repo>`, `$TMPDIR`, `user_1`), and the alpha's own Monero addresses were replaced with placeholders. The funder address used as a test input was replaced with a synthetic stagenet address made from public test keys, and both vector files were regenerated with it. Transaction ids and block heights of public stagenet transactions were kept. Some documents still name files that were left out, such as earlier build reports.

## License

Licensed under either of

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE)), or
- MIT license ([LICENSE-MIT](LICENSE-MIT)),

at your option. Copyright 2026 IP3Studio.

Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in the work by you, as defined in the Apache-2.0 license, shall be dual licensed as above, without any additional terms or conditions.

Third-party code keeps its own license: the sources fetched by `scripts/fetch-third-party.sh` (LEZ: MIT or Apache-2.0; the RustCrypto and sponges forks: MIT or Apache-2.0; curve25519-dalek: BSD-3-Clause), the crates pinned by `Cargo.lock`, the Monero binaries (BSD-3-Clause) and `reference/python/data/bip340-test-vectors.csv`, the official BIP-340 test vectors (from `bitcoin/bips`, BSD-2-Clause).
