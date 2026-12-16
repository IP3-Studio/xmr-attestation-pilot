<img src="basecamp/src/icons/icon.png" width="96" alt="XMR attestation pilot icon">

# XMR attestation pilot (alpha)

> **Disclaimer.** This is not an official Logos application or product. It is an experimental alpha for demonstration and research purposes only. It runs on Monero stagenet and a local, standalone LEZ sequencer and must not be used with real funds. It is provided "as is", without warranty of any kind, and gives no guarantee of security, correctness, availability or fitness for any purpose. It has not been audited. Use it at your own risk.

## Install the app (0.2.0)

Version 0.2.0 is the first one you can install from inside Basecamp. You need nothing else: every program the app runs is in the package, and it needs no Rust, Python, compiler or copy of this repository.

**What you need**

- Logos Basecamp **0.4.0** or newer.
- macOS on an Apple chip, or 64-bit Linux (x86_64 or ARM64) with **glibc 2.39 or later**: Ubuntu 24.04 or newer, Debian 13 or newer, Fedora 40 or newer. Not Windows, not Intel Macs, not older Linux releases.
- **A download of about 375 MB.** Basecamp downloads the package for all three platforms in one file and gives up after 10 minutes, so you need a connection of about **6 Mbit/s** or faster. Installed, the app takes about 225 MB, and Basecamp needs about 0.7 GB of memory while it installs.
- Free disk space for the local chains the app runs. Each mode's first start adds about 190 MB to `<data>` (see **Disk** below), so about 0.5-0.6 GB once both modes have run, and the chains then grow while the app runs.

**Steps**

1. Add the **Basecamp apps by thehat** catalogue to Basecamp, as its page explains: <https://github.com/roxanneen/basecamp-apps#add-the-catalogue-to-basecamp>. In short: **Applications**, **Manage Repositories**, then add `https://raw.githubusercontent.com/roxanneen/basecamp-apps/main/logos-repo.json`.
2. In **Applications**, under **Basecamp apps by thehat**, install **XMR Attestation (Alpha)**.
3. Check the publisher fingerprint and accept **Trust & install** for the publisher **thehat**.
4. Open the app, choose **Dev · regtest** or **Stagenet**, and press **Start the stack**.

The signature says who published the package. It does not say that the app is safe or reviewed.

**What it runs.** Nothing runs until you press Start for a mode. Then, on this computer:

- **Dev** (no network): a private Monero regtest chain, five observers, a coordinator and a private LEZ chain. The first start creates their keys and sets the LEZ chain up, in about a minute.
- **Stagenet**: five observers that talk to five public Monero stagenet nodes, a coordinator, a funder wallet that you fund with stagenet coins (they have no value), and the app's own private LEZ chain. The first stagenet start sets that chain up, which takes about 4 to 5 minutes. The app connects only to those five nodes; every other connection stays on this computer. It ships the fingerprints of the five nodes' TLS certificates and checks each node's certificate at every stagenet start, before the node is used, against those fingerprints and any you accepted. If a node shows a different certificate, the start stops with a warning, and nothing is pinned. The app then shows the node, the pinned fingerprint and the new one, and says that this may be a routine renewal or an attack. It trusts the new certificate only if you confirm, and the next start pins it.

**Where your data is.** The app keeps everything it creates in one folder, called `<data>` in the specs:

```text
<Basecamp's data folder>/module_data/xmr_attestation_alpha_backend/<instance>/
```

On macOS, Basecamp's data folder is `~/Library/Application Support/Logos/LogosBasecamp`. On Linux it is Basecamp's own data folder in your home folder (usually `~/.local/share/Logos/LogosBasecamp`). `<data>` is readable by your user only (mode 0700). It holds every key the app made: the observers' keys, the coordinator's agreement wallets, the payer and funder Monero wallets and their passwords, the LEZ admin and relayer wallets, and the two LEZ chains. It also holds the Monero wallets' shared ring database, in `<data>/<mode>/secrets/ringdb`. The app does not use `~/.shared-ringdb`. The app writes nothing outside `<data>` and never writes into its own install folder.

**Uninstalling does not delete `<data>`.** After an uninstall, or an upgrade, your keys and any stagenet coins in the funder wallet or in an agreement wallet stay in that folder. Move the coins out first if you want them, then delete the folder yourself. An upgrade replaces only the app's programs: the data, the keys and both local chains carry on.

**If the app's background control program is killed** (its supervisor, `xmr-pilot`, ended with SIGKILL), the programs it started keep running until the app opens again, which stops them. Uninstalling does not stop them: log out or restart to stop them. This was seen on macOS; Linux has not been checked yet, and a crash or force quit of Basecamp itself has not been tested.

**Disk.** Each mode's first start adds about 190 MB to `<data>`: the mode's own copy of LEZ's sequencer and wallet (about 140 MB) plus its chain. With the write-ahead log at its bound and the capped info logs below, that is up to about 0.3 GB per mode, so about 0.5-0.6 GB for both modes, before growth. The local chains grow while the app runs. The LEZ build in the package caps its write-ahead log at 64 MiB, so the log stays under about 80 MB, and keeps at most 3 info log files of up to 8 MiB each; the rest of each chain grows with its blocks. Dev makes a LEZ block every 2 seconds, and in a 40-minute test of idle dev `<data>` grew by about 13 MB per hour (measured before the info log cap: about 4.5 MB per hour of that was the info log, which now stops growing at about 24 MiB). Dev mode can be started over from inside the app ("Start dev over"), which deletes all of `<data>/dev`. There is no reset for stagenet in 0.2.0, because its wallets can hold coins.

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
| G. Installable app (0.2.0) | In progress. One signed package per version from the thehat catalogue, with every program inside it; each install runs its own LEZ chains with programs v2 (each program's own header account is its admin), shipped prebuilt; builds for macOS and Linux in CI. The v1 programs deployed in phase D stay as they are (tag `v1-alpha`). |

What the alpha does not claim (the app says so on screen):

- The five observers run on one machine, by one operator. They show the mechanics of 3-of-5, not its security, which needs independent operators.
- LEZ checks that registered observers signed. It does not check Monero: three colluding observers could attest a payment that never happened.
- Stagenet only, no mainnet value, and not a trustless bridge.
- Stagenet's 10 confirmations are not reorg-safe: the whole network's hash rate is small enough for a few desktop CPUs to rewrite that depth.
- The standalone LEZ is one sequencer on one machine. It executes the programs for real, but nobody else re-executes or proves them, and LEZ execution is public.
- Keys are files readable by your user only, not encrypted. Any program running as your user can read them.
- Phases A to F were built and tested on macOS on Apple silicon only, and the developer paths and toolchains below are for that platform. The 0.2.0 package is built in CI for macOS (Apple silicon) and Linux (x86_64 and ARM64, glibc 2.39 or later), and CI also runs the unit tests on Linux x86_64.

## Directory map

| Path | What |
|---|---|
| `Cargo.toml`, `Cargo.lock` | The Rust workspace (eleven crates) and the exact versions and checksums of every crate it uses |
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
| `crates/xmr-lez-standalone` | Sets up, starts, checks and stops a standalone LEZ sequencer from Rust (replaces `lez_standalone.py` at run time) |
| `lez/programs` | The attestation and consumer programs: their own cargo workspace and `Cargo.lock`; `build.sh` builds the RISC Zero guests; `prebuilt/v2/` holds the committed v2 guests and their `MANIFEST.json` |
| `lez/standalone` | Builds and runs LEZ v0.4.1's standalone sequencer and wallet without Docker (developer tools) |
| `flake.nix`, `nix/` | The package build: the five programs, LEZ's sequencer and wallet, the official Monero binaries and the guests, flat beside the plugin; and the devShell `tests`, the unit tests' toolchains |
| `lez/tests` | Integration tests of the programs on a fresh standalone chain (an `app-stagenet` deployment with 2 s blocks) |
| `basecamp` | The Basecamp app: C++ backend, QML view, `.rep` contract, a fake pilot, native, node and UI tests, nix flake |
| `gate` | The phase B gas gate: benches, results and the third-party pins they build against |
| `reference/python` | Independent Python reference of the protocol; generates `vectors/v1-alpha.json` |
| `vectors` | Shared test vectors: the reference's and the Rust crate's |
| `scripts` | Regtest and stagenet harnesses (Python) and `fetch-third-party.sh` |
| `spec` | Specifications, grounding notes and run evidence |
| `PLAN.md` | The alpha's build plan and progress |

## Getting the dependencies

**Rust crates.** `Cargo.lock` (and `lez/programs/Cargo.lock`) pins every crate. The alpha builds offline from a cargo home inside the repository, which several scripts expect at `.cargo-home` (for example `lez/programs/build.sh` and `lez/standalone/build.sh`):

```sh
export CARGO_HOME=$PWD/.cargo-home
cargo fetch --locked                                    # once, online
```

The tests do not need it: they also run online with cargo's default home, as CI runs them ("Build and test" below).

**Third-party sources.** LEZ v0.4.1 (commit `3478211`) and the RISC Zero and LEZ forks of `keccak`, `curve25519-dalek`, `crypto-bigint`, `k256` and `sha2` are not in the repository. Fetch them once:

```sh
scripts/fetch-third-party.sh            # downloads, checks the pinned SHA-256s, unpacks
scripts/fetch-third-party.sh --verify   # rechecks what is in place
```

The script pins each source by commit and by SHA-256 (see its header) and unpacks it where the builds look for it: `gate/lez-bench/lez-src`, `gate/lez-bench/vendor/*` and `gate/risc0-bench/vendor/*`. `lez/programs/Cargo.toml` depends on LEZ's `lee_core` and `clock_core` by path and patches the crypto crates by path to these folders, so nothing else has to be set. Then fetch the programs' crates too:

```sh
(cd lez/programs && cargo fetch --locked)
```

**Toolchains.** Rust stable (the workspace was tested with 1.94.1), Python 3.9 or later (the harnesses and the reference), Node.js (the app's node tests) and nix (the package and the Basecamp app). The installed app needs none of these. `nix develop .#tests` gives the unit tests' toolchains, pinned by the flake: Rust 1.94.1 from the pinned rust-overlay (the compiler the package's programs are built with), and Node.js 22.19.0 and Python 3.13.7 from the pinned nixpkgs. Tests that start `/usr/bin/python3` by its path (some pilot and node tests) still use the system's Python. Only rebuilding the RISC Zero guests needs rzup's `rust 1.94.1`, `cpp 2024.1.5`, `r0vm 3.1.0` and `cargo-risczero 3.1.0` (`curl -L https://risczero.com/install | bash`, then `rzup install ...`). LEZ's standalone sequencer needs Rust 1.95 or later (LEZ pins 1.98.1).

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

cargo test --offline --workspace                     # the eleven crates
cargo run --offline -p xmr-attest-protocol --example emit_vectors    # rewrites vectors/v1-alpha.rust.json

cd reference/python
python3 -I test_ref.py                               # about 60 s
python3 -I verify_vectors.py ../../vectors/v1-alpha.json
python3 -I verify_vectors.py ../../vectors/v1-alpha.rust.json
cd ../..

(cd lez/programs && cargo test --offline --locked)  # the programs' logic (after fetch-third-party.sh)
```

- Some workspace tests start local services on loopback ports; the observer and coordinator tests use 47900-47999.
- The v2 RISC Zero guests are prebuilt and committed in `lez/programs/prebuilt/v2/{development,stage-a}/` with `MANIFEST.json` (sha256, image id, mark and build inputs of each). `lez/programs/build.sh` rebuilds them from source; it takes only `XMR_LEZ_POLICY`, refuses `XMR_LEZ_ADMIN` and `XMR_LEZ_ATTEST_PROGRAM`, and builds in its own root (`XMR_LEZ_BUILD_ROOT`); see [lez/programs/README.md](lez/programs/README.md). A rebuild from two roots must give the committed bytes; CI checks this on macOS. The trusted image ids are compiled into the admin tool (`crates/xmr-lez-admin/src/expected_images.rs`; the four ids are also listed in spec/LEZ-PROGRAMS-v1-alpha.md, section 2.5), and `xmr-lez-admin install-programs` checks a deployment's guests against them ([crates/xmr-lez-admin/README.md](crates/xmr-lez-admin/README.md)).
- The v1 programs of phase D (the alpha's stagenet deployment) are the tag `v1-alpha`; build and operate them only from that tag.
- The regtest and stagenet harnesses are in `scripts/` (for example `scripts/phase_c_regtest.py`); they need the Monero binaries above.
- The LEZ integration tests are in [lez/tests/README.md](lez/tests/README.md).

The app's tests, from `basecamp/`:

```sh
for t in node-tests/*-tests.mjs; do node "$t"; done   # view logic, no Basecamp needed
python3 -I -B fake-pilot/test_fake_pilot.py
nix run .#ui-tests -- --user-dir "$TMPDIR/xmr-ui-tests"   # every tests/*.mjs inside Basecamp 0.4.0
```

**In CI.** The job `unit-tests` of `.github/workflows/ci.yml` runs the unit suites on Linux (ubuntu-24.04, x86_64) through `nix develop .#tests`, with cargo's default home and the crates from crates.io: `cargo test --locked --workspace`, the `lez/programs` tests after `scripts/fetch-third-party.sh`, the node tests, the fake pilot test and the e2e driver's `/proc` self-test (`scripts/ci/e2e/test_driver.py`). It does not run the ignored tests, the Python reference, the LEZ integration tests or the UI tests. One `build.sh` test skips itself there, with its reason printed, because `lez/programs/build.sh` gets past its first checks only on macOS. Two node tests skip only their zsh runs there, with the reason printed, because the runner has no zsh. When a step fails, or the job is cancelled or reaches its 90-minute limit, the job uploads its logs as the artifact `logs-unit-tests`. The same works locally, online and without `.cargo-home`:

```sh
nix develop .#tests --command env -u CARGO_HOME cargo test --locked --workspace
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

## Build the package

The root flake builds the installable package for the platform it runs on (sandbox off for nix):

```sh
nix build .#lgx-portable        # xmr_attestation_alpha-<platform>.lgx
```

It puts the five programs, LEZ's `sequencer_service` and `wallet` (built from LEZ v0.4.1 `3478211` with the patches in `nix/lez/patches/`: no funded test accounts, a capped write-ahead log, capped info logs, and the vendored `rust-rapidsnark` patched to link no native library, so no rapidsnark, ffiasm or GMP code is linked), the official Monero v0.18.5.5 `monerod` and `monero-wallet-rpc` (checked against the signed hash list), the prebuilt guests (`programs/`), the licences and `THIRD-PARTY-NOTICES.txt` flat beside the plugin. On macOS the platform file is about 129 MB, and its unpacked variant about 222 MB. The build fails a platform file above 150 MB and a variant above 300 MB. CI builds the three platform files for a draft release; the publisher merges and signs them for the catalogue (spec/APP-v1-alpha.md, section 9, D17-D19).

## Run the Basecamp app from source (developers)

Basecamp's standalone mode loads the app from an install folder, with its own profile, beside (not inside) your everyday Basecamp. With no `XMR_*` variable set, the app uses the programs beside its plugin, as the installed package does. For a development build, the overrides below point it elsewhere; the app then shows a "developer override" badge:

```sh
export CARGO_HOME=$PWD/.cargo-home
cargo build --offline --release -p xmr-pilot -p xmr-observer -p xmr-coordinator -p xmr-lez-relayer -p xmr-lez-admin
(cd basecamp && nix build .#install-portable -o "$TMPDIR/xmr-app/install")

XMR_PILOT_PROGRAMS=$PWD/target/release \
XMR_LEZ_BIN_DIR=$TMPDIR/lez-standalone-d/target-prove/release \
  /Applications/LogosBasecamp.app/Contents/MacOS/LogosBasecamp \
    --module "$TMPDIR/xmr-app/install" --user-dir "$TMPDIR/xmr-app/user-dir"
```

- The backend looks for the pilot as `XMR_PILOT_BIN`, else `$XMR_PILOT_PROGRAMS/xmr-pilot`, else `$XMR_ALPHA_DIR/target/release/xmr-pilot` (only when `XMR_ALPHA_DIR` is set), else beside the plugin. `XMR_LEZ_BIN_DIR` holds LEZ's in-process `sequencer_service` and `wallet` (above). The Monero binaries and the guests come from the folder the pilot is given with `--resources`. `XMR_PILOT_RESOURCES` points both the pilot lookup and `--resources` at another folder, for example a built package's extracted variant, so the app runs that package's own programs.
- The app's ports come from one base, 18700 unless `XMR_PILOT_PORT_BASE` (or the pilot's `--port-base`) says otherwise. Tests use bases from 19000 to 21900, in steps of 100.
- Dev and stagenet each set up their own LEZ chain inside `<data>` at the first start. The alpha's own stagenet deployment of phase D (`run/`, never part of the repository) is operated only with the v1 tools of the tag `v1-alpha`, from a terminal.

## Specifications and evidence

- [spec/ADDENDUM-v1-alpha.md](spec/ADDENDUM-v1-alpha.md): the protocol (statement, registry, recipient commitment, BIP-340 approvals, strict JSON).
- [spec/VECTORS-FORMAT.md](spec/VECTORS-FORMAT.md): the shared test-vector format.
- [spec/OBSERVER-v1-alpha.md](spec/OBSERVER-v1-alpha.md): the observers and the coordinator.
- [spec/LEZ-PROGRAMS-v1-alpha.md](spec/LEZ-PROGRAMS-v1-alpha.md): the LEZ programs, the relayer and the admin tool. Revision 4 describes the v2 programs of 0.2.0; the v1 text is in the tag `v1-alpha`.
- [spec/APP-v1-alpha.md](spec/APP-v1-alpha.md): the Basecamp app and its supervisor. Draft 4 describes the installable 0.2.0; the file keeps its name so that links stay valid.
- [spec/grounding/](spec/grounding/): upstream behaviour checked by hand (LEZ v0.4.1's programs, Monero v0.18.5.5 on regtest).
- [spec/evidence/](spec/evidence/): what each phase's runs produced.

**What was left out or changed for publication.** The repository leaves out the deployments and their wallets, keys and secrets (`run/`), the Monero binaries (`tools/`), build output, internal working reports and the third-party sources above. Logs and evidence were scrubbed: user and host names and local paths were rewritten (`<repo>`, `$TMPDIR`, `user_1`), and the alpha's own Monero addresses were replaced with placeholders. The funder address used as a test input was replaced with a synthetic stagenet address made from public test keys, and both vector files were regenerated with it. Transaction ids and block heights of public stagenet transactions were kept. Some documents still name files that were left out, such as earlier build reports.

## Acknowledgements

Thanks to [spirobel](https://github.com/spirobel) for the recommendations on attesting Monero (XMR) payments.

## License

Licensed under either of

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE)), or
- MIT license ([LICENSE-MIT](LICENSE-MIT)),

at your option. Copyright 2026 IP3Studio.

Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in the work by you, as defined in the Apache-2.0 license, shall be dual licensed as above, without any additional terms or conditions.

Third-party code keeps its own license: the sources fetched by `scripts/fetch-third-party.sh` (LEZ: MIT or Apache-2.0; the RustCrypto and sponges forks: MIT or Apache-2.0; curve25519-dalek: BSD-3-Clause), the crates pinned by `Cargo.lock`, the Monero binaries (BSD-3-Clause), LEZ's `sequencer_service` and `wallet` in the package (MIT or Apache-2.0; the package's `THIRD-PARTY-NOTICES.txt` lists every licence it carries) and `reference/python/data/bip340-test-vectors.csv`, the official BIP-340 test vectors (from `bitcoin/bips`, BSD-2-Clause).
