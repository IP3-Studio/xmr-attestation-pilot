# LEZ v0.4.1 standalone sequencer and wallet on this Mac

Phase D groundwork, 10 December 2026. The standalone sequencer (Bedrock mocked) and the wallet CLI from LEZ v0.4.1 were built natively on this Mac (Apple silicon, macOS 26). They ran end to end:

1. The sequencer started on port 18840.
2. The wallet imported the genesis-funded test account.
3. It deployed the tutorial's hello_world program, built locally without Docker, and called it.
4. The resulting account state was read back over the sequencer's JSON-RPC: `Hola mundo!`, once per call.

Everything ran from `$TMPDIR` and was stopped afterwards.

| File | What it is |
|---|---|
| `build.sh` | Reproducible build: source copy, fetch, checksum-verified prebuilt libraries, host build, guest build |
| `build_guest.sh` | Builds one LEZ workspace guest (default hello_world) without Docker and wraps it into the `.bin` the wallet deploys |
| `make_program_bin.py` | Writes RISC Zero's `ProgramBinary` (user ELF + v1compat kernel); reproduces LEZ's own `artifacts/lez/programs/*.bin` byte for byte |
| `lez_standalone.py` | `setup` (optionally with a fresh-key genesis, `--genesis-key`), `start` (refuses ports that are already taken), `health`, `status`, `stop`, plus `rpc` and `wallet-config`, for any home directory and port (stdlib only); `setup --app-dev` makes a home for the app's dev deployment on a recorded port pair outside 18800-18899 (see "App-dev homes") |
| `prover_stubs.c` | Only for the optional in-process build (`PROVE=1`): abort-only stand-ins for eight RISC Zero proving symbols, see "In-process variant" |

LEZ paths below are relative to the v0.4.1 source, `alpha/gate/lez-bench/lez-src`, commit `347821138182b9daf09b5a8472ef003d959f51b2`.

## Quick start

All commands below ran on this Mac, with the results shown. Under Claude Code's sandbox, every command that binds or reaches a loopback port, spawns r0vm, or signals an earlier process needs the sandbox off. That covers `start`, `health`, `status`, `stop`, `rpc` and every wallet command.

```sh
cd alpha/lez/standalone
./build.sh                      # cold: about 8.5 min (sum of the measured steps below); binaries in $TMPDIR/lez-standalone-d/target/release
H=$TMPDIR/lez-home; P=18840     # RPC on P, ops server on P+1; both in 18800-18899 (an --app-dev home: both outside it)
./lez_standalone.py setup  --home $H --port $P [--app-dev] [--block-interval 2s] \
                           [--genesis-key HEX --genesis-balance N]   # one genesis supply instead of local.json's
./lez_standalone.py start  --home $H            # refuses if P or P+1 is taken; detached; waits until RPC and /health answer
./lez_standalone.py health --home $H            # exit 0 healthy, 1 not
./lez_standalone.py status --home $H            # exit 0 running, 3 not
./lez_standalone.py rpc    --home $H getLastBlockId
./lez_standalone.py stop   --home $H            # SIGTERM, clean shutdown
```

A home holds:

- the sequencer's config;
- its keys;
- its RocksDB store;
- `sequencer.log`;
- `sequencer.pid`;
- `lez_standalone.json`, the port and binaries (for an app-dev home also `"app_dev": true` and `"ports": [P, P+1]`).

Restarting the same home resumes the stored chain. For a fresh chain, stop it and use a new folder: `setup` refuses a home that is already set up.

## 1. Build

### Commands and timings (10 Dec 2026)

| Step | Command (as run) | Time | Result |
|---|---|---|---|
| copy | `rsync` of `lez-src` to `$TMPDIR/lez-standalone-d/src` (the original stays pristine) | <1 s | identical (`diff -rq`) |
| fetch | `cargo fetch --locked`, sandbox off | 158.7 s | 11 git checkouts plus crates into `alpha/.cargo-home` |
| host build 1 | `cargo build --locked --release -p sequencer_service --features sequencer_service/standalone -p wallet` with rustc 1.94.1 | 31.5 s | **failed**: rust-rapidsnark's build script downloads a prebuilt library from GitHub releases; the sandbox proxy answered 403 for `release-assets.githubusercontent.com` |
| host build 2 | same, with `RAPIDSNARK_LIB_DIR` and `LBC_ROOT_DIR` set | 31.5 s | **failed**: `error[E0658]: use of unstable library feature cfg_select` in `logos-blockchain-utils` 0.4.0 (`utils/src/tokio/mod.rs:67, 90, 114`). Rust 1.94.1 is too old; LEZ pins 1.98.1 (`rust-toolchain.toml`) |
| host build 3 | same, with Rust 1.98.1 | **310.5 s** (5 min 10 s; 1,310 s CPU) | `sequencer_service` 38.8 MB, `wallet` 13.0 MB |
| guest | `build_guest.sh` for hello_world | **28.0 s** | `hello_world.bin`, 248,232 bytes (user ELF 215,808) |
| rerun | `./build.sh host guest` | 1.8 s | nothing rebuilt; the same `.bin` (sha256 `579140c5…c07d`) |

`build.sh` is the cleaned-up form of these steps; its `native` step re-downloaded and checked both archives in 6.6 s, and `host guest` on the built tree finished in 1.8 s. A full cold run of `build.sh` was not timed; the steps above add up to about 8.5 min.

### What the build needed

- **Rust ≥ 1.95 for the host.** The host build needs `cfg_select!`, which is stable only from 1.95. LEZ pins 1.98.1; rustup here has stable (1.94.1), 1.93.0 and rzup's `risc0` link.
  - A complete Rust 1.98.1 was already in the nix store: `/nix/store/s6bnk5scdqx0cp9rynzc1h0qg80h23xr-rust-default-1.98.1`. `build.sh` uses it directly, read-only. Nothing was installed and nothing touched `~/.rustup`.
  - Calling the nix `cargo` directly also bypasses `rust-toolchain.toml`. Through the rustup proxy, that file would try to sync 1.98.1, which fails in the sandbox.
  - Elsewhere, set `RUST_BIN` to any cargo/rustc ≥ 1.95.
- **Two prebuilt native libraries, fetched from GitHub releases.** Each build script downloads its library itself, unless an environment variable points to a local copy. `build.sh` downloads both once and checks a sha256. Both hashes match the hashes pinned in their own repositories.
  - The circuit hash matches `circuits-nix-hashes.json` (a flat sha256 of the file).
  - The rapidsnark hash matches `nix-hashes.json`. That pin is a NAR hash of the unpacked tree, recomputed here.

  | Library | Pulled in by | Variable | Where its build script would put it |
  |---|---|---|---|
  | rapidsnark v0.0.8, macOS arm64 zip (sha256 `dbd2c149…990d`) | `rust-rapidsnark` (`.cargo-home/git/checkouts/logos-blockchain-rust-rapidsnark-*/e91187f/crates/build.rs:21-27`) | `RAPIDSNARK_LIB_DIR` | `OUT_DIR` |
  | logos-blockchain-circuits v0.5.7, macos-aarch64 tarball (sha256 `75a52885…4b25`) | `logos-blockchain-circuits-*-sys` (`…/logos-blockchain-circuits-*/ebf7ddf/rust/logos-blockchain-circuits-build/src/lib.rs:20-24, 76-81, 131-164`) | `LBC_ROOT_DIR` | `~/Library/Caches/logos/blockchain` |

  - **`LBC_ROOT_DIR` is compiled into the binary.** It is set with `cargo:rustc-env`, so keep that folder where it is.
  - **Neither binary loads `librapidsnark.dylib` at run time.** `otool -L` lists only system libraries. The link flags in `build.sh` add an rpath anyway.
- **Native toolchain.** Xcode Command Line Tools only (Apple clang 17.0.0; no full Xcode). `librocksdb-sys` and `aws-lc-sys` compile C/C++ with it, and `librocksdb-sys` runs bindgen, which needs libclang; it built with no setting (the Command Line Tools ship `usr/lib/libclang.dylib`; which copy bindgen loaded was not checked). Not needed: OpenSSL (`openssl-sys` is not in these binaries' dependency tree). Absent and not needed: cmake, protoc, pkg-config, Docker, `just`.
- **The guest uses RISC Zero's rzup toolchain**: rust 1.94.1 and cpp 2024.1.5, as in phase B. `cargo risczero build` needs Docker. The tutorial's no-Docker alternative, `cargo build -p example_program_deployment_methods`, goes through risc0-build, which strips `CARGO_HOME` (phase B). `build_guest.sh` therefore reproduces risc0-build's flags, exactly as `gate/lez-bench/build-guest.sh` does.
- **The wallet deploys a `ProgramBinary`.** That is the user ELF followed by RISC Zero's v1compat kernel (`lez/wallet/src/program_facades/program_loader.rs:172-178` decodes it and refuses any other kernel).
  - `make_program_bin.py` writes that format: `R0BF`, format version 1, a header, then the user ELF and the kernel ELF (`risc0-binfmt-3.0.6/src/elf.rs:131-132, 325-389`).
  - On LEZ's own `clock.bin`, `fee.bin` and `bridge.bin`, it splits the file into user ELF and kernel and re-encodes them identically, byte for byte. Their kernel equals `risc0-zkos-v1compat-2.2.3/elfs/v1compat.elf`.
- **Network:** crates.io, github.com (11 git dependencies) and `release-assets.githubusercontent.com` (the two release downloads).

### Where the binaries are

`$TMPDIR/lez-standalone-d/target/release/{sequencer_service,wallet}`. A cleaned `$TMPDIR` means running `./build.sh` again.

`lez_standalone.py` finds the binaries through `--bin-dir`, else `$LEZ_BIN_DIR`, else that path.

## 2. The sequencer

### Configuration

`lez_standalone.py setup` copies `lez/sequencer/service/networks/local.json` and changes three things, four with `--genesis-key`.

1. **Gossip is removed.**
   - `local.json:55-58` would bind QUIC on a random UDP port, `/ip4/0.0.0.0/udp/0/quic-v1`.
   - An absent gossip section disables it (`lez/sequencer/core/src/config.rs:95-97`).
2. **`metrics_listen_address` is set to `127.0.0.1:P+1`.**
   - When the field is absent, it defaults to `0.0.0.0:9000` (`config.rs:92-94, 145-148, 280-283`).
   - That address serves `/ping`, `/health` and `/metrics` (`lez/sequencer/service/src/ops.rs:1-2, 109-113`).
3. **`block_create_timeout` changes only if `--block-interval` is given.**
4. **The genesis `actions` change only if `--genesis-key HEX --genesis-balance N` are given** (always both). `local.json:20-53` lists four supplies, two public and two private. They are replaced by exactly one, a public supply of N to the account whose initial key is HEX, in the form of `local.json:21-30`:

   ```json
   "actions": [
       {"supply_account": {"recipient": {"identified": {"key": "<HEX>"}}, "balance": N}}
   ]
   ```

   - It deserializes as `GenesisAction::SupplyAccount` (`lez/sequencer/genesis/src/lib.rs:78-82`). The recipient is `DepositRecipient::Identified(PublicAccountEvidence::Key(…))`, serde `snake_case` (`lez/programs/bridge/core/src/deposit.rs:5-11`; `lee/state_machine/src/transaction_message.rs:15-24`), the form the genesis builder itself uses for the stake deposit (`genesis/src/lib.rs:432-434`).
   - HEX is the 66 lowercase hex digits that `wallet account new public` prints after `With initial key`: the 33-byte borsh `SigningKeyState`, key type `00` (Schnorr, the only type) and then the 32-byte commitment (`lee/state_machine/core/src/signing_key.rs:14-47`). Anything else is refused.
   - N is 1 to 2^64−1: the supply is a bridge deposit and `BridgeAmount` is `u64` (`lez/programs/bridge/core/src/lib.rs:17`).
   - The sequencer's self-stake needs no supply action. It is funded by its own genesis deposit to a fixed pass-through key (`genesis/src/lib.rs:419-445`).
   - `lez_standalone.json` records the supply as `genesis_supply`. Without the two options, the template and `lez_standalone.json` are exactly as before.
   - **It does not stop LEZ's published test keys from holding funds** (section "Fresh-key genesis, checked").

Then it runs what the Justfile's `run-sequencer-standalone` runs:

```
sequencer_service setup <home> --config <home>/local-template.json \
  --funding-public-key 2e03b2eff5a45478e7e79668d2a146cf2c5c7925bce927f2b1c67f2ab4fc0d26 --create-channel
```

The key is `BEDROCK_FUNDING_PUBLIC_KEY` (`Justfile:9`, `:141-144`). `setup` demands one even though Bedrock is mocked. It also gives each home a fresh random genesis salt (`lez/sequencer/service/src/setup.rs:91-93`), so every new home is a new zone.

### Start and ports

`start` runs `sequencer_service start <home> --rpc-listen-address 127.0.0.1:P --metrics-listen-address 127.0.0.1:P+1`. It runs detached, in its own session, with `RUST_LOG=info,risc0_zkvm=warn,kameo=warn` (`Justfile:144`). It strips any `SEQUENCER_*` environment variables: every start option also reads one (`start.rs:25-27`).

**`start` refuses ports that are already taken.** Its readiness check counts the first `checkHealth` and `/health` answers on P and P+1, and checks only that its own child is still running. So any process that already listens there, another sequencer or a squatter, would be taken for the new sequencer (`spec/LEZ-PROGRAMS-v1-alpha.md` 8.1). Before it spawns anything, `start` therefore opens a TCP connection to 127.0.0.1:P and to 127.0.0.1:P+1:

- Both refused: the ports are free and it starts.
- Either accepted: it exits 1 and names the port, `error: refusing to start: 127.0.0.1:18850 accepts TCP connections; … Nothing was started.` No pid file or log is written.
- Any other result, such as a timeout or `Operation not permitted` inside a sandbox: it refuses the same way, with "could not be probed".

This check runs after `already running as pid …`, which covers this home's own sequencer. It narrows the window but cannot close it: a process that binds between the check and the sequencer's own bind is not caught by `start` (not tested). The design's client check covers that and the time after `start`: the pid must own both listeners, then `getZoneId` must match (`spec/LEZ-PROGRAMS-v1-alpha.md` 8.1 item 3).

### App-dev homes (11 Dec 2026, phase E, `spec/APP-v1-alpha.md` 9 (a))

The app's dev deployment (kind `app-dev` of the admin tool) runs its sequencer on B+40 and B+41, for example 18740 and 18741, outside the LEZ tools' 18800-18899.

- `setup --home H --port P --app-dev` records `"app_dev": true` and `"ports": [P, P+1]` in `H/lez_standalone.json`. It refuses, before it creates anything:
  - P or P+1 in 18840-18849, by name: `error: port 18840: 18840-18849 are kept for the real LEZ deployments (run/lez); an app-dev home never uses them`;
  - P or P+1 in 18800-18899: `error: port 18800: an app-dev home's RPC port P and ops port P+1 must both lie outside 18800-18899 (the LEZ tools' range)`;
  - P below 1024 or P+1 above 65535.
- For such a home `start`, `health`, `status`, `rpc --home H` and `wallet-config --home H` accept the recorded pair and no other: a `--port` that differs is refused (`this app-dev home accepts only its recorded port pair [P, P+1]`), and the pair is checked again on every use. `start` still refuses taken ports.
- A home without `--app-dev` keeps the 18800-18899 rule; `setup --port 19050` is refused with the old message. `wallet-config --port P` without `--home` keeps it too; for an app-dev home use `wallet-config --wallet-home W --home H`.

### Which process a home vouches for

`status`, `stop` and `start`'s "already running" check act only on the pid in `sequencer.pid` when its command line (`ps -ww -o command=`) contains ` start <home> --rpc-listen-address `, the exact form `start` builds, and the text before that is `sequencer_service` or a path ending in `/sequencer_service`. Nothing is split on whitespace, so a home with a space (a Basecamp data folder under "Application Support") vouches; the trailing ` --rpc-listen-address ` keeps `/x/home` from vouching for a sequencer started on `/x/home2`, `/x/home extra` or `/x/home dev/sequencer`. `crates/xmr-lez-client/src/identity.rs` `vouches_for` applies the same rule. The home is compared after `Path.resolve()`: on macOS `/tmp/...` becomes `/private/tmp/...`, so a caller comparing on its own must resolve the home the same way.

Where each port is set:

| Port | Set by | Default |
|---|---|---|
| JSON-RPC | `--rpc-listen-address` or `SEQUENCER_RPC_LISTEN_ADDRESS` (`lez/sequencer/service/src/start.rs:62-69`) | `127.0.0.1:3040` (`start.rs:21-23`). The RPC has no caller authentication (`:62`). |
| Ops server | config `metrics_listen_address`, or `--metrics-listen-address` (`start.rs:70-72, 150-152`) | `0.0.0.0:9000` |
| Gossip | config `gossip.listen_addr`, or `--gossip-listen-addr`, which turns it on (`start.rs:73-75`) | `local.json`: UDP port 0 |
| Bedrock node | `bedrock_config.node_url`: `local.json:9` gives `http://localhost:18080` | Never contacted in standalone mode (next paragraph). |
| **r0vm IPC** (default build only) | **Fixed in risc0-zkvm and not configurable.** `ParentProcessConnector` binds `127.0.0.1:0` (`risc0-zkvm-3.1.0/src/host/api/mod.rs:161-166`) and spawns `r0vm --port <that port>` (`:223-228`), for every execution, in both the sequencer and the wallet. | ephemeral |

The standalone build swaps in a mock Bedrock actor:

- `standalone = ["sequencer_bedrock_actor/mock"]` (`lez/sequencer/service/Cargo.toml:81-82`);
- `lez/sequencer/service/src/lib.rs:55-59`;
- its argument builder ignores the node URL (`lib.rs:667-669`).

**Observed.** `lsof` on the running sequencer showed exactly two listeners, `127.0.0.1:18840` and `127.0.0.1:18841`. A wrapper set as `RISC0_SERVER_PATH` logged `r0vm --port 57240` during one wallet simulation (13:37:43). That port is outside 18800-18899, chosen by the OS, loopback only, and open only for the length of one execution. **So the default build does not keep to the 18800-18899 rule:** every execution, in the sequencer and in the wallet, briefly listens on one such port. The default-build runs recorded here did.

The in-process variant (below) avoids that port.

### Facts recorded

**Block interval: 15 s** (`local.json:5`, `block_create_timeout`).

- It is a fixed timer: `SetInterval` with `start_delay(block_timeout)` and `MissedTickBehavior::Delay` (`lez/sequencer/service/src/lib.rs:270, 416-426`). The first block after genesis comes one interval after start.
- Measured: the wallet saw block 3 at 13:30:20 for a 13:29:41 start, and the transactions of one deploy landed in consecutive blocks.
- `--block-interval 2s` gave blocks 1→5 in about 8 s. It must stay below `posting_timeout`, 25 s in `local.json:15` (`lez/sequencer/core/src/config.rs:240-253`).

**Funded test accounts: two sources, not one** (corrected 10 Dec 2026, from the source and a run).

- **The published test secrets fund accounts of the pre-genesis state, not of `local.json`.** `Justfile:178-179` (and the tutorial, `examples/program_deployment/README.md:39-42`) publish `10a26a9aec7d34b82364eeae45c5294dbb0a764b000b94eeb9b58511dc487c4d` and `717940b1…be1b`. These are `PRIVATE_KEY_PUB_ACC_A` and `_B` (`lez/testnet_initial_state/src/lib.rs:14-23`).
  - Their accounts are `Public/7VDm7YRPvimbZgCzuFqCGf6RwPsTV3XY5W9DzT71oain` with 10¹³ and `Public/6AtC7ekAeMXh9QgiBoUnsb69SVEnCy9DMhCy4nmJDbkh` with 2×10¹³ (`:36-37`, `:266-267`).
  - Derived from the secrets in Python, without importing them: `10a26a9a…` has initial key `00f00d1e62fa5278307fbde46d84a022f571caff20c157b2831884cc3cc2ae4c29` and gives `7VDm…`; `717940b1…` has `000223ea30d102c2f066dca058325ee30af21c23cf4dd9a16c3e4ab190ba0b49cb` and gives `6AtC…`. The steps are key seed, keygen and commitment (`lee/state_machine/src/signature/signing_keys.rs:147-180`, `schnorr.rs:8-9, 23-33, 53-58`, `public_key.rs:45-57`), then `AccountId::for_initial_key`.
  - Both are funded with `Account::funded` in the pre-genesis state (`:144-166`, `:217-221`), which every chain starts from, whatever its genesis actions (`lez/sequencer/genesis/src/lib.rs:126-127`).
  - The first secret imported here as `7VDm…`, with balance 10,000,000,000,000 and nonce 0. The second was not imported.
- **`local.json:21-40` supplies two other accounts.** Its keys `00346980…f84c` and `001ad39d…99a6` derive to `CcW7moBaTvevSPRaSVh7MWobnDkReSjb7Bnvdaqk7oaP` and `D2c6uvpxM7wVUTZsxbc6gdeqiPWfSU5WkE6ymPRh276F`. The derivation is `AccountId::for_initial_key`, `lee/state_machine/core/src/account.rs:258-278`; reproduced in Python, it matches the source's test vector (`:320-328`) and two keys the wallet created. Neither key's secret appears in the LEZ source (searched by key).
- So a default chain funds four public accounts (Derived from the source: the two `local.json` accounts were not read back on a default chain). An earlier version of this README said `local.json:21-30` funds the published secret's key. That was wrong: the import read back 10¹³ because of the pre-genesis state.
- All of these keys are for a throwaway local sequencer only.

**JSON-RPC** (`lez/sequencer/service/rpc/src/lib.rs`). This is jsonrpsee over HTTP POST to `http://127.0.0.1:P/`. Positional parameters worked, e.g. `{"jsonrpc":"2.0","id":1,"method":"getAccount","params":["<base58>"]}`.

| Need | Method (line) | Returns, as seen here |
|---|---|---|
| health | `checkHealth` (:61-62) | `null` |
| | `getSequencerStatus` (:162-163) | `{"state":"online","height":N,"isOurTurn":true}` |
| chain | `getLastBlockId` (:79-80) | a number |
| | `getBlock` (:69-70), `getTransaction` (:85-89) | borsh bytes as base64 (`getTransaction` adds the block id) |
| accounts | `getAccount` (:147-148) | `{"nonce":N,"data":{"actor_states":{"<program id>":[bytes]}}}`. The balance is the actor state under the native program `11111111111111111111111111111111`, a u128 in little-endian. |
| | `getAccountView` (:106-110), parameter `{"account_id":…,"program_account_id":…}` | the same, limited to that program's actor state |
| | `getAccountBalance` (:82-83) | a number |
| | `getAccountsNonces` (:98-103) | an array of nonces; the parameter is an array of ids, `[["<base58>"]]` |
| zone | `getZoneId` (:157-159) | a JSON string of 64 lowercase hex digits; the wallet accepts it as `zone_id` in `wallet_config.json` |
| transaction status | `getTransactionReceipt` (:92-96) | `{"success":bool,"fee":{"gas_exec","gas_stor","fee_base","tip","refund"}}`, or `null` while unknown (`lez/common/src/block.rs:53-72`) |
| fees | `getFeeState` (:57-58) | `base_fee_exec` and `base_fee_stor` were 8 throughout (the minimum, `lez/programs/fee/core/src/market.rs:17, 29`); `max_gas_exec` 10,000,000; `max_gas_stor` 1,000,000 |
| sending | `sendTransaction` (:52-53) | a borsh-encoded transaction |

### Start, stop and restart, measured

| Action | Result |
|---|---|
| fresh `start` | healthy (RPC `checkHealth` and ops `/health` 200) after **1.06 s**, at block 1 |
| `stop` (SIGTERM, `main.rs:241-266`) | 0.27 s, log ends `Sequencer shutdown complete` |
| `start` again on the same home | healthy after 5.97 s at block 29 (and 6.77 s at block 94 later), all account state intact (`Channel holds nothing to bootstrap from; resuming on the stored chain`) |
| `start` while running | refused: `already running as pid …` |
| `start` of a second home on the same port, the first running (18850, 10 Dec 15:44) | refused, exit 1: `127.0.0.1:18850 accepts TCP connections; 127.0.0.1:18851 accepts TCP connections`; no pid file, no log, the first sequencer unaffected |
| `start` with a plain listener on P+1 only, then on P only (sequencer stopped) | refused, exit 1, naming only `127.0.0.1:18851`, then only `127.0.0.1:18850`; nothing listened on either port afterwards |
| `setup` on a set-up home | refused |
| `setup --port 18899` | refused, because P+1 is out of range |
| app-dev home with a space, `$TMPDIR/xmr-e-T01/app dev/sequencer`, in-process build, 2 s blocks (11 Dec): `setup --app-dev --port 19040`, `start`, `status`, `health`, `stop`, `status` | exits 0, 0, 0, 0, 0, 3; healthy after 0.78 s; `lsof` showed the pid owning 127.0.0.1:19040 and :19041; the process was gone after `stop` (0.22 s, not forced) |
| a second app-dev home `$TMPDIR/xmr-e-T01/app` (a prefix of the first) holding the running sequencer's pid in its `sequencer.pid` | `status` exit 3 (`running: false`), `stop` printed "was not running" and the sequencer stayed up |
| `setup --app-dev --port 18840`, `--app-dev --port 18800`, `--port 19050` | each refused, exit 1, no home created |

## 3. Wallet end to end

### Wallet home and first command

```sh
W=$TMPDIR/lez-standalone-d
export LEE_WALLET_HOME_DIR=$W/wallet-home LEE_WALLET_PASSWORD=   # set but empty: unencrypted, no prompt
./lez_standalone.py wallet-config --wallet-home $LEE_WALLET_HOME_DIR --port 18840   # before the first wallet command
wallet check-health                 # creates storage.json, prints a recovery phrase, "✅All looks good!"
```

**Write `wallet_config.json` first.** Without it, the first wallet command creates a default config pointing at the public testnet, `https://testnet.lez.logos.co` (`lez/wallet/src/config.rs:71-79`, `:90-120`). The first command also syncs at the chain tip (`lez/wallet/src/main.rs:50-80`), so it would contact the testnet.

**The password.** `LEE_WALLET_PASSWORD` set but empty means unencrypted storage with no prompt (`lez/wallet/src/utils.rs:13-33`). Unset, the wallet prompts on the TTY.

### Commands, outputs and timings

Run against the sequencer on 18840 (15 s blocks).

```sh
wallet account import public --secret 10a26a9a…7c4d
#  Imported public account Public/7VDm7YRPvimbZgCzuFqCGf6RwPsTV3XY5W9DzT71oain   (balance 10000000000000, nonce 0)
for l in hello-target hw-header hw-seg0 hw-seg1 hw-seg2; do wallet account new public --label $l; done
wallet program-loader deploy --elf $W/programs/hello_world.bin --header Public/61VQ… \
    --segments Public/CeUh… Public/7TNS… Public/51Cd… --payer Public/7VDm…
#  "Program deployed. Header account id: 61VQiKqxvxcR27ti88t3AWNbgP3bEDbtNVzgCgvXgEci"
wallet program call --program Public/61VQ… --message-hex 0b000000486f6c61206d756e646f21 \
    --to Public/HPsaBPk4pzvVhaAwrdWoyNeiPEZPctjzj7xmjoGpBNkE:sign --payer Public/7VDm…
```

**The program id is the header account.** A deployed program is addressed by its header account id, here `61VQ…`.

**Segments.** A deploy needs one empty account per 96 KiB chunk of the user ELF (`lee/program_loader/src/lib.rs:24, 141`). This ELF needs 3. The wallet uploads them last to first, waits for each to be included, then writes the header (`program_facades/program_loader.rs:183-207`).

**The message is borsh-encoded.** `--message-hex` takes the raw borsh bytes of the program's message type. hello_world takes a `Vec<u8>` and appends it to the account's state (`examples/program_deployment/methods/guest/src/bin/hello_world.rs:10-12`), so the message is a u32 length in little-endian followed by the bytes: `0b000000` + `Hola mundo!` (`Program::serialize_message`, `lee/state_machine/src/program/mod.rs:79-81`).

**The target account signs.** An actor is `<account>[@program][:sign]`; `:sign` means the account signs and authorizes that actor (`lez/wallet/src/cli/programs/program.rs:17-45, 90`). With it, the call on the fresh account succeeded. The tutorial says that a call on a fresh account without admission evidence reverts with `UnadmittedPublicActor` and is still charged (`examples/program_deployment/README.md:218`). That was not tried here.

**Reading the state back.**

```sh
./lez_standalone.py rpc --home $H getAccountView '[{"account_id":"HPsa…","program_account_id":"61VQ…"}]'
#  {"nonce":1,"data":{"actor_states":{"61VQ…":[72,111,108,97,32,109,117,110,100,111,33]}}}   = "Hola mundo!"
```

- After four calls, the actor state was `Hola mundo!` four times (44 bytes) and the nonce was 4. hello_world appends.
- `getAccount` also showed a 33-byte actor state under program `4bfm5whUyngutaHD2uj1kwa6PWtKK6U7URfwq3vHypry`, which first appeared when the account signed. It starts `00 e1 7c 41`, so it is not the account's initial key (`001f016b…`, printed by `account new`). `getProgramIds` lists only `privacy_preserving_circuit`, so it does not name that program. What the state holds was not established.
- `wallet account get --raw` without `--scope all` printed `"actor_states": {}`. Use RPC, or `--scope all`.

### Latency

| Operation | Wallet polling | Wall time | Blocks |
|---|---|---|---|
| deploy (3 segments + header) | 30 s, the value in `lez/wallet/configs/debug` | **120.1 s** | 6, 8, 10, 12 (each transaction waited one 30 s poll) |
| deploy, second instance | 1 s, count 120 | **58.3 s** | 22, 23, 24, 25: one block each, sequential |
| call | 1 s | **6.1, 7.2, 15.3, 14.5 s** | the next block. Back-to-back calls wait nearly a full interval. |
| `check-health`, `account new` | – | 0.02 s each | – |
| `--dry-run program call` | – | 0.05 s | – |
| deploy / call on 2 s blocks (in-process build, port 18860) | 1 s | **7.09 s / 2.03 s** | – |

Latency is bounded by the block interval: up to one interval per call, and one interval per deploy transaction. With `--block-interval 2s`, the in-process run below measured 7.09 s for a deploy and 2.03 s for a call.

**Wallet polling gotcha.** The poller gives up after `seq_tx_poll_max_blocks − 1` polls spaced `seq_poll_timeout` apart, whatever the blocks (`lez/wallet/src/poller.rs:34-63`). With 1 s polling and the default count of 15, a deploy failed: `segment 1 transaction did not finalize: Transaction not found in preconfigured amount of blocks`. That deploy left a partial upload, and the wallet cannot resume one (`program_loader.rs:183`, FIXME); the failed instance's segment accounts were abandoned. `wallet-config` therefore writes poll 1 s and count 120.

### Gas charged

The fee is `fee_base = gas_exec × base_fee_exec + gas_stor × base_fee_stor`, with both base fees at 8 throughout. That rule matched every receipt exactly, but it was not checked against the fee program's source.

| Transaction | gas_exec | gas_stor | fee_base | refund of reserve |
|---|---|---|---|---|
| segment 2 (last chunk, 19,200 B) | 0 | 19,925 | 159,400 | 0 |
| segment 1 (98,304 B) | 19,206 | 99,028 | 945,872 | 38,416 |
| segment 0 (98,304 B) | 98,342 | 99,028 | 1,578,960 | 196,688 |
| header | 215,890 | 720 | 1,732,880 | 431,784 |
| **deploy total** | **333,438** | **218,701** | **4,417,112** | |
| call 1 (fresh account, signs) | 8,306 | 701 | 72,056 | 16,616 |
| calls 2–4 (state 11→33 bytes) | 8,546 / 8,706 / 8,852 | 668 | 73,712 / 74,992 / 76,160 | |

How the deploy charges add up:

- **Execution gas.** The program loader runs as native Rust and charges 1 gas per byte it reads (`LOADER_CYCLES_PER_BYTE = 1`, `lee/state_machine/src/validated_state_diff/mod.rs:33, 554-577`).
  - Writing a segment reads its successor: 19,206 ≈ 19,200 + 6.
  - The header reads the whole chain: 215,890 ≈ 215,808 + 82.
- **Storage gas** is roughly the transaction's size in bytes.
- **The payer's balance confirms it.** It fell by exactly 4,417,112 over the deploy (10,000,000,000,000 → 9,999,995,582,888), and by 72,056 over call 1.

**The dry run.** The same call on another fresh account, simulated with `wallet --dry-run program call --program Public/61VQ… --message-hex 0b000000486f6c61206d756e646f21 --to dryrun-target:sign --payer Public/7VDm…` at height 72, printed:

```
Dry run: nothing sent
  declared gas:     10383
  metered cycles:   8306
  wire bytes:       701
  base fees:        exec 8 / stor 8 (height 72)
  fee at head:      72056 (tip 0)
  reserve at head:  88672 (max fee 144092)
  action:           applies
```

- Metered cycles, wire bytes and fee equal call 1's receipt.
- The declared gas is ceil(1.25 × cycles), from the 25% margin (`lez/wallet/src/config.rs:194-197`, `lez/wallet/src/lib.rs:2431-2435`).
- The reserve is (declared gas + wire bytes) × 8 = 88,672. Each refund in the table above equals reserve − `fee_base` (16,616 for call 1). That rule is inferred from the numbers, not read in the fee program.

## In-process variant (`prove` feature)

`PROVE=1 ./build.sh host` builds `sequencer_service --features standalone,prove` and the wallet into `$TMPDIR/lez-standalone-d/target-prove/release`. Built in the same cargo invocation, the wallet gets `lee`'s `prove` feature too.

- `prove` is the feature LEZ's own sequencer Docker image builds with (`lez/sequencer/service/Dockerfile:13-16`; `lez/sequencer/service/Cargo.toml:79-80`).
- It runs guests in process, with no r0vm and no ephemeral port: `risc0-zkvm-3.1.0/src/host/client/prove/mod.rs:230-247`.
- Phase B measured identical cycle counts on both executors (`../../gate/lez-bench/README.md:19-22`).

**Building it on this Mac takes a workaround.**

1. Without `RISC0_SKIP_BUILD_KERNELS`, the build stops in `risc0-sys` 1.5.1: on macOS it always compiles Metal kernels (`risc0-sys-1.5.1/build.rs:35-41`). Inside the sandbox it failed after 11 s, on creating its cache under `~/Library/Caches` (`risc0-build-kernel-2.0.1/src/lib.rs:301-303`, `Operation not permitted`). Outside the sandbox it was not tried, because the next step needs Xcode's `metal` compiler: this Mac has only the Command Line Tools, and `xcrun -sdk macosx -f metal` answers `unable to find utility "metal"`.
2. With `RISC0_SKIP_BUILD_KERNELS=1`, as phase B used for its bench, the Metal kernels are skipped, but so are the CPU proving kernels (`risc0-build-kernel-2.0.1/src/lib.rs:134-137`). The build compiled for 349 s, then both links failed on eight undefined symbols (`_risc0_circuit_{rv32im,recursion,keccak}_cpu_*`). The sequencer and wallet reference the prover; phase B's bench linked without these symbols.
3. Compiling those kernels separately means 56 MB of generated C++ (15 MB rv32im, 4.1 MB recursion, 37 MB keccak). That was not attempted.
4. `build.sh` therefore sets `RISC0_SKIP_BUILD_KERNELS=1` and links `prover_stubs.c`. That file defines the eight symbols as functions that print a message and `abort()`. **These binaries execute guests in process but cannot prove.** In the run below, the deploy, dry run and call never reached a stub. Private transactions are proved by the wallet (`examples/program_deployment/README.md:247`), so they would abort with this build; that was not tried.

**Measured, 13:46-13:53.**

- `PROVE=1 ./build.sh host` took 355.7 s (1,538.5 s CPU), the full rebuild that a change of `RUSTFLAGS` forces. It produced `sequencer_service` (83.7 MB) and `wallet` (58.0 MB). `nm -gU` shows the eight stub symbols defined.
- Then, with the sandbox off, on a fresh home, port pair and wallet. `RISC0_SERVER_PATH` pointed at a wrapper that logs every r0vm start; the same wrapper had logged the default build's r0vm start.

```sh
B=$TMPDIR/lez-standalone-d/target-prove/release; H=$TMPDIR/lez-standalone-d/seq-home-prove
./lez_standalone.py --bin-dir $B setup --home $H --port 18860 --block-interval 2s
./lez_standalone.py start --home $H          # ready after 0.53 s, block 1
export LEE_WALLET_HOME_DIR=$TMPDIR/lez-standalone-d/wallet-home-prove LEE_WALLET_PASSWORD=
./lez_standalone.py wallet-config --wallet-home $LEE_WALLET_HOME_DIR --port 18860
$B/wallet check-health; $B/wallet account import public --secret 10a26a9a…7c4d
# 5 x `account new public`, then the same deploy, dry run and call as in section 3
```

| Check | Result |
|---|---|
| listeners (`lsof -nP -a -p <pid> -i`, after start and again after the call) | only `127.0.0.1:18860` and `127.0.0.1:18861` |
| r0vm | the wrapper logged nothing; `pgrep r0vm` found none |
| deploy (2 s blocks) | 7.09 s; `Program deployed. Header account id: 4i9mb72h…` |
| dry run | 0.02 s; declared gas 10,383, metered cycles 8,306, wire bytes 701, fee at head 72,056, reserve 88,672: the same as the r0vm build |
| call | 2.03 s; receipt `success: true`, gas_exec 8,306, gas_stor 701, fee_base 72,056, refund 16,616: identical to call 1 on the r0vm build |
| readback (`getAccountView`) | `Hola mundo!` under `4i9mb72h…`, nonce 1 |
| `stop` | clean, log ends `Sequencer shutdown complete` |

So this build listens on nothing outside 18800-18899: only the RPC and ops ports. It also gives the same metering as the r0vm build, for this program.

## Fresh-key genesis, checked (10 Dec 2026, 15:41-15:45)

This is the check of Assumption A12 (`spec/LEZ-PROGRAMS-v1-alpha.md` 8.2, 10.4). It ran on a throwaway home with the in-process binaries, port 18850 and 2 s blocks. Every wallet and sequencer command ran with the sandbox off. Everything was stopped and deleted afterwards.

```sh
B=$TMPDIR/lez-standalone-d/target-prove/release; R=$TMPDIR/xmr-d-harness-a12   # absolute paths: gotcha 12
./lez_standalone.py wallet-config --wallet-home $R/wallet-admin  --port 18850    # 1 s polling, 120 polls
./lez_standalone.py wallet-config --wallet-home $R/wallet-second --port 18850
LEE_WALLET_HOME_DIR=$R/wallet-admin LEE_WALLET_PASSWORD= SUPPRESS_VERBOSE_PRINTS=1 \
  $B/wallet account new public --label admin > $R/wallet-admin.first-run.txt  # holds the recovery phrase
#   Generated new account with account_id Public/FT615jciBs3YNutuuVT4fGgWVJxZkydZcd5e6m4oHPN4 at path /0
#   With initial key 00e07694e5b1dfba6941723448e204c631b4aaa81bb1dfd4d894dbdbabe3542910
# the same in $R/wallet-second with --label second: Public/4itd2zhF…N1UFq75, initial key 00c0b5b3…c3bb1ece
./lez_standalone.py --bin-dir $B setup --home $R/seq-home --port 18850 --block-interval 2s \
  --genesis-key 00e07694…542910 --genesis-balance 30000000000000
#   "Creating the channel stakes that key at genesis."
./lez_standalone.py start --home $R/seq-home     # ready after 0.78 s at block 1
# then "zone_id": <getZoneId> added to $R/wallet-admin/wallet_config.json
LEE_WALLET_HOME_DIR=$R/wallet-admin LEE_WALLET_PASSWORD= SUPPRESS_VERBOSE_PRINTS=1 \
  $B/wallet auth-transfer send --from Public/FT615j…oHPN4 --to-initial-key 00c0b5b3…c3bb1ece --amount 1000000000000
#   Transaction hash is 739b612f…2fce6dc9
#   Transaction is included in block 27
```

The first wallet run, made before the chain existed, printed twelve lines, in this order:

1. `Persistent storage not found, need to execute setup`, then `The wallet storage will not be encrypted.`
2. One long line where `lez/wallet/src/main.rs:62-66` prints `Could not read the chain tip, syncing from block 0: …`. It was masked together with the phrase when the output was read, so its text was not seen.
3. The recovery phrase block.
4. The two lines above.

A parser should take the account id and initial key from those two patterns, wherever they appear. The whole output goes only to the first-run file.

| Check | Result |
|---|---|
| generated genesis | `"actions": [{"supply_account": {"recipient": {"identified": {"key": "00e07694…542910"}}, "balance": 30000000000000}}]`; `setup` randomized the salt |
| sets up and self-stakes | `setup` printed "Creating the channel stakes that key at genesis." The log shows `Producer reward account (stake ownership)`, and every block names `producer=a1c14992…`, the channel signing public key `setup` printed. No WARN or ERROR line. |
| blocks | `getLastBlockId` 1 at start, then 3, 7, 9, 26, 33, and 59 at the end, 2 s apart in the log; `getSequencerStatus` `{"state":"online","height":3,"isOurTurn":true}` |
| admin balance | `getAccountBalance` 30,000,000,000,000; `getAccount` nonce 0 |
| `local.json`'s keys (`CcW7…`, `D2c6…`) | `getAccount` null, balance 0: their supplies are gone |
| **published test accounts** | **`7VDm…` (secret `Justfile:178`) holds 10,000,000,000,000 and `6AtC…` (`Justfile:179`) 20,000,000,000,000, nonce 0.** The pre-genesis state funds them on every chain (section 2, "Funded test accounts"). The ids were derived from the secrets; nothing was imported. |
| transfer by initial key | receipt `{"success":true,"fee":{"gas_exec":0,"gas_stor":621,"fee_base":4968,"tip":0,"refund":0}}`, block 27, 2.06 s. Admin 28,999,999,995,032 (3×10¹³ − 10¹² − 4,968), nonce 1; second account 1,000,000,000,000, nonce 0 |
| wallet with `zone_id` pinned | the transfer above ran with `zone_id` = `getZoneId` (64 hex digits) in `wallet_config.json` |
| restart | `stop`, then `start`: ready at block 37, balances unchanged |

So A12 holds: a genesis whose only action is that supply sets up, self-stakes and produces blocks. But the fresh-key genesis does **not** keep published keys from holding funds: the accounts of LEZ's two published secrets hold 3×10¹³ on this chain, as on every chain. Removing those funds needs another step, for example sweeping both accounts right after `start`. That was not tried here, because it needs the published secrets imported into a wallet.

## Gotchas, in one list

1. **Rust:** the host needs ≥ 1.95. Rust 1.94.1 fails on `cfg_select`.
2. **Two prebuilt libraries:** the build scripts download them from GitHub releases into `OUT_DIR` and `~/Library/Caches`. Provide them with `RAPIDSNARK_LIB_DIR` and `LBC_ROOT_DIR` (`build.sh` does). The circuits path is compiled in.
3. **Fetch with the sandbox off:** git checkouts write `.git/hooks`. Afterwards, everything builds inside the sandbox.
4. **Loopback is blocked by the sandbox:** even `health` fails with `Operation not permitted` inside it.
5. **`local.json` opens more than the RPC port:** it binds UDP gossip on a random port, and its ops server defaults to `0.0.0.0:9000`. The script switches gossip off and pins the ops server to 127.0.0.1:P+1.
6. **r0vm's IPC port is ephemeral** in the default build, outside 18800-18899. Use the in-process build to avoid it. On this Mac that build needs `prover_stubs.c`: Xcode's `metal` compiler is missing, and skipping the kernels breaks the link.
7. **Write `wallet_config.json` before any wallet command;** otherwise the wallet talks to the public testnet. Set `LEE_WALLET_PASSWORD=` (empty) for an unencrypted, prompt-free wallet. The first command prints a recovery phrase: keep wallet logs local.
8. **Wallet polling:** the debug config's 30 s polling doubles the latency. 1 s polling needs a high `seq_tx_poll_max_blocks`, or long waits give up.
9. **Deploy failures strand accounts:** a deploy that fails midway cannot be resumed. Use fresh header and segment accounts.
10. **Programs are deployed as `.bin`** (user ELF + v1compat kernel), not as a bare ELF. Guest ELFs embed their build path, so build at a fixed path for stable image IDs (`../../gate/README.md:39`, rule 6). `build.sh` builds the guest from `$TMPDIR/lez-standalone-d/src`.
11. **Every deploy is a new program instance** with its own id, the header account.
12. **`$TMPDIR` differs with the sandbox off.** Under Claude Code a sandboxed command sees `TMPDIR=/tmp/claude-<uid>`, an unsandboxed one `/var/folders/…/T/`. Give homes that both kinds of command use as absolute paths.
13. **LEZ's published test keys hold funds on every chain:** 10¹³ and 2×10¹³, from the pre-genesis state, whatever the genesis actions. `--genesis-key` removes only `local.json`'s four supplies.

## Not done

- No transaction was sent with raw `sendTransaction` from outside the wallet. The relayer for phase D will need borsh encoding of `PublicTransaction`.
- The `UnadmittedPublicActor` revert path was not tried.
- Private execution and proving were not tried. The in-process build cannot prove at all.
- A full cold run of `build.sh` was not timed; its steps were.
- The second published secret was not imported.
- Sweeping the published test accounts (`7VDm…`, `6AtC…`) after `start` was not tried.
- A process that binds P or P+1 between `start`'s port check and the sequencer's own bind was not tried.
- The `4bfm5whU…` actor state was not explained.
- Whether hello_world's image ID is the same as a Docker (`cargo risczero build`) build was not checked. Docker is not installed.
