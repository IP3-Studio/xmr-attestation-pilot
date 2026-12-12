# The alpha's Basecamp app, v1-alpha

Status: draft 3, 11 December 2026; corrected 12 December by fix-pilot (the changelog's "Corrections" lists each). It applies the accepted findings of the two reviews of draft 2 (`build-reports/phase-e-2026-12-11/plan.md` lists each finding, accepted or rejected, with its reason). Draft 2 replaced draft 1 (9 December), which showed the LEZ steps as not built. LEZ now exists: phase D built the attestation program P, the consumer program C, the relayer and the admin tool, and deployed them on stagenet on 11 December (`LEZ-PROGRAMS-v1-alpha.md` revision 3, below `LEZ`; `alpha/run/lez/README.md`). It builds on `OBSERVER-v1-alpha.md` revision 3 (below `OBSERVER`) and on the coordinator's `lez_agreement_required` option (`crates/xmr-coordinator/src/main.rs`). Section 9 records this draft's decisions, each with its reason and the alternatives; the changelog lists what changed. Paths below are relative to the alpha folder unless they start with `<data>`.

## 1. What the app is

`xmr_attestation_alpha` ("XMR Attestation (Alpha)") is a Basecamp 0.4.0 `ui_qml` app with a module backend (`"backend": "module"`), built with logos-module-builder c1572d8 (the builder Basecamp 0.4.0 pins). It is separate from the mock, which stays installed as `xmr_attestation_pilot`.

The app lets one operator run the whole flow of an agreement on this Mac and watch it: start five observers, the coordinator and a LEZ sequencer; create an agreement, on LEZ first and only then at the observers; pay it; watch each observer check the payment; see the 3-of-5 attestation package verified here ("pre-checked here"); publish it on LEZ; and consume it, which writes C's valueless "workflow completed" record. Only a record read back from LEZ counts as LEZ success ("accepted by LEZ").

Two modes:

- **Dev:** a local regtest chain and the app's own dev LEZ deployment. No coins are needed, and the whole flow, publish and consume included, runs in minutes.
- **Stagenet:** public stagenet nodes, the alpha's funder wallet and the alpha's stagenet LEZ deployment (`run/lez/stagenet`).

Every screen states the alpha's limits (section 7).

## 2. Process model

```text
Basecamp (UI process)
  └─ view: qml/Main.qml (sandboxed: no network, no processes)
       │ Qt Remote Objects (.rep, section 5)
  logos_host: xmr_attestation_alpha_backend (C++, module backend, no OS sandbox)
       │ stdin/stdout, one JSON object per line (section 4)
       └─ xmr-pilot (Rust supervisor, one process; links xmr-lez-client for reads)
            ├─ dev:      monerod --regtest, payer monero-wallet-rpc, 5 × xmr-observer serve,
            │            the dev LEZ sequencer (sequencer_service, started by lez_standalone.py)
            ├─ stagenet: funder monero-wallet-rpc, 5 × xmr-observer serve (public nodes, pinned TLS),
            │            the stagenet LEZ sequencer, only when it was not running already
            ├─ xmr-coordinator   (CLI, one process per command)
            ├─ xmr-lez-admin     (CLI, one process per command; runs LEZ's wallet in the admin's wallet home)
            └─ xmr-lez-relayer   (CLI, one process per command; runs LEZ's wallet in the relayer's wallet home)
```

- The C++ backend is a thin bridge. It starts `xmr-pilot`, forwards the view's calls as commands, and publishes the supervisor's state to the view. It holds no secret and runs no Monero or LEZ logic.
- `xmr-pilot` owns every child process, polls their state, and runs the CLIs. It reuses `xmr-monero` (wallet RPC client, daemon client) and the observers', coordinator's, relayer's and admin tool's CLI contracts.
- **Reads and writes on LEZ.** The pilot reads LEZ in process with `xmr-lez-client`: the identity check of `LEZ` 8.1, the height, `APP`, `CFG`, `SET` and the relayer's balance. Reads need no key. Everything that sends a LEZ transaction, and every per-agreement status, runs a CLI: the relayer for `publish`, `consume` and `status`, the admin tool for setup, `create-agreement` and `consumer-pause`. So the app runs exactly the commands phase D tested, and the pilot never opens a LEZ wallet home itself.
- **Two LEZ lanes per deployment.** The admin lane runs `xmr-lez-admin` commands, the relayer lane runs `xmr-lez-relayer publish` and `consume`; each runs one command at a time, in the order asked, and the tools also lock each wallet home (`LEZ` 7.1). `xmr-lez-relayer status` (it takes no lock) and the in-process reads run outside both lanes. A `consumer-pause` goes to the head of the admin lane and never waits behind a relayer run. Identical queued commands are merged.
- **Gate at execution.** Every publish or consume run is checked again just before it starts, whether the operator asked for it, it is an exit-3 rerun, or a `dropped` resend: the pilot GETs `/v1/agreements/{id}` from all five observers (this also runs their recheck, `OBSERVER` 4.5) and re-reads `CFG` in process. It runs only if all five answered, none marks the agreement SUSPECT_REORG or reports `Equivocation`, and (for consume) `CFG.paused` is false. An observer that does not answer holds the run, with the reason shown. A rerun that only follows an already logged hash sends nothing and is not held; it counts as one only while the deployment's `tx-log.jsonl` still has `submitted` or `included` with the step's hash as its latest entry for that op and agreement, the entry the relayer itself resumes from (R9, K6). Otherwise (a `dropped` logged before a kill or an exit-1 `error`) the relayer may send, so the rerun is gated.
- **Timeouts.** A relayer or admin command gets `(wait_blocks + 10) × block interval + 60 s` (dev blocks are 2 s, stagenet blocks 15 s); the pilot passes `--wait-blocks 20` on stagenet and the default (60) in dev. `build-programs` gets 20 minutes. On timeout the pilot kills the tool's process group. A transaction already sent stays in the deployment's `tx-log.jsonl`, and the next run of the same command follows its hash (`LEZ` 7.3 R9 and K6); nothing is sent twice blindly. A tool exit caused only by a busy wallet-home lock is retried and does not count as a try.
- **Children's input, output and environment.** Every child gets stdin `/dev/null`. Its stdout is piped and parsed and never logged (for `xmr-coordinator address` it is the agreement address). Its stderr goes to a 0600 log under `<data>/<mode>/secrets/logs/`, or is dropped; nothing is inherited, so no child writes on the protocol channel. Every child runs with a cleared environment plus only the variables it needs (`PATH`, `HOME`, `TMPDIR`, `CARGO_HOME` for the admin tool's builds, and the tool's own). Error replies and the pilot's own stderr are built only from the pilot's own sentences and code names, never from a tool's text.
- **Lifetime.** `xmr-pilot` stops everything it started when it receives `shutdown`, and also when its stdin reaches end of file (the backend died; macOS has no parent-death signal). Long-running children run in their own process group. Observers are stopped with `POST /v1/shutdown` (an observer has no SIGTERM handler, so SIGTERM would orphan its wallet RPC); monerod with `stop_daemon`; wallet RPCs with `stop_wallet`. A stack left by a crash is found and stopped on the next start (observers by their `observer.lock` and API, wallet RPCs by the observers' own stale-process rule, monerod by its RPC port and data dir).
- **The LEZ sequencers.** Each is started with `python3 -I lez/standalone/lez_standalone.py --bin-dir <LEZ bin> start --home <home>` and stopped with `… stop --home <home>` (SIGTERM to the process the home vouches for, `LEZ` 8.1 item 3).
  - Dev: `start` starts the dev sequencer; `stop`, `shutdown` and the end of stdin stop it. One left by a crash is found through its home's `sequencer.pid` and stopped on the next start.
  - Stagenet: `start` starts the deployment's sequencer only when `lez_standalone.py status` says it is not running, and records its pid and process start time in `stagenet/pilot-state.json`. `stop` and `shutdown` stop it only if the pilot started it (also after a crash: the recorded pid, vouched for, with the same start time). A sequencer that was already running, the operator's own, is used and left running.
  - Vouching matches the home as one exact argument of the sequencer's command line (the form `lez_standalone.py start` builds), never by splitting the command line on whitespace, so homes with spaces work (`<data>` is under "Application Support").
- **In-process reads are bracketed** by the identity check of `LEZ` 8.1, before and after, with the same pid. A read whose bracket fails is discarded and sets `lez.sequencer` to `unknown`.
- **Shutdown fits one 6 s budget.** On `shutdown` or end of stdin the pilot first kills the process groups of running LEZ CLIs (their sends resume from `tx-log.jsonl`), then stops everything else in parallel, the dev sequencer included (`lez_standalone.py stop --timeout 3`), and sends SIGKILL to every child group still alive at 6.5 s. A wallet RPC with a transfer in flight is stopped only after its payment intent is marked uncertain (section 4).
- **The backend knows the children.** The pilot reports the process group ids of its long-running children in a `children` event (section 4; not secret): monerod, the observers (from their spawn, before they are ready), the sequencer it owns, and every LEZ CLI while it runs (setup's `build-programs` runs up to 20 minutes). The backend's `aboutToUnload` sends `shutdown`, waits up to 8 seconds (Basecamp allows 10), then kills the supervisor's process group and every reported group.
- **The next start sweeps** what a crash left: observers by their `observer.lock` and API, wallet RPCs by the observers' own stale-process rule, monerod by its RPC port and data dir, the dev sequencer by its `sequencer.pid` (vouched), and LEZ CLIs and their `wallet` children by their `--deployment` or `--root` argument under `<data>` and ppid 1, or by the run's record of each CLI (pid and start time, in `<data>/<mode>/lez-clis/`, written while it runs). Stagenet's CLIs name `run/lez/stagenet` or `stagenet`, not `<data>`, so only the record finds them.

## 3. Where things live

**Programs.** All are in the alpha folder on this Mac (`XMR_ALPHA_DIR`, default `~/logos-standalone/XMR_Attestation_Pilot_Basecamp_Bundle/alpha`). They are not bundled into the `.lgx` (alpha, one Mac).

- `target/release/`: `xmr-pilot`, `xmr-observer`, `xmr-coordinator`, `xmr-lez-relayer`, `xmr-lez-admin`. `XMR_PILOT_PROGRAMS=<dir>` replaces this folder for all five (tests point it at their own `$CARGO_TARGET_DIR/release`). Agents never build into `alpha/target`: `target/release` holds a copy of a release build made in the agent's own target folder, with its `SHA256SUMS` (R01 made it on 12 December; later fixes copy in a new build). The backend looks for the pilot as `XMR_PILOT_BIN`, else `$XMR_PILOT_PROGRAMS/xmr-pilot`, else `target/release/xmr-pilot`.
- `tools/monero-aarch64-apple-darwin11-v0.18.5.5/`: `monerod`, `monero-wallet-rpc`.
- `lez/standalone/lez_standalone.py`, run with `/usr/bin/python3 -I`.
- LEZ's `sequencer_service` and `wallet` (the in-process build, `LEZ` 8.1). Stagenet uses its deployment's own `bin_dir` (`run/lez/bin`). Dev's `init` takes `XMR_LEZ_BIN_DIR`, default `run/lez/bin`, which it only reads, and records it as its `bin_dir`; tests always pass their own. Before each sequencer start the pilot checks both binaries against the sha256s the deployment recorded at `init` (`binaries_sha256` in its `deployment.json`).
- Dev setup only: `lez/programs/build.sh`, which needs the RISC Zero toolchain (`PLAN` "What only you can do", item 1), `.cargo-home` and `cargo`. An app started from the Dock has launchd's `PATH`, without `~/.cargo/bin`. So, when dev starts, the pilot resolves `cargo` (`$CARGO`, else `~/.cargo/bin/cargo`) and the two `~/.risc0` paths build.sh checks, lists any that are missing in `missing`, and runs the admin tool with that `cargo`'s folder first on `PATH`.

The backend checks that `xmr-pilot` exists. The pilot checks the rest when it starts a mode and names what is missing, relative to the alpha folder (`alpha_dir_ok: false`, `missing`). The view shows an error card naming the folder it looked in as `~/…` when it is under the home folder, and otherwise only as "the folder `XMR_ALPHA_DIR` names" (never a path outside the home folder).

**The view's files** are `basecamp/src/qml/` (`metadata.json` `"view": "qml/Main.qml"`); the build packages the whole folder, and the salvage probe passed with it at three widths.

**Data.** The backend's instance persistence path, `<Basecamp user dir>/module_data/xmr_attestation_alpha_backend/<instance>/` (below `<data>`, mode 0700):

```text
<data>/
  pilot.lock                      held by the running xmr-pilot
  dev/                            0700; removed only as a whole, by reset_dev (one exception: a failed LEZ init, section 4)
    pilot-state.json              the pilot's state for dev (no secret)
    setup.json                    the observer set (under "deployment"), API pins, the port base
    chain/  payer/  secrets/      monerod --regtest data, the payer wallet, its password and log
    observers/observer-N/         each observer's data folder
    coordinator/                  coordinator.json ("lez_agreement_required": true) and agreements/
    lez/                          the dev LEZ deployment's root (admin tool kind app-dev, section 9 (a))
      registered-sets.jsonl       this root's own set ledger
      dev/                        deployment.json, tx-log.jsonl, agreements.jsonl, evidence/, programs/
      secrets/dev/                sequencer/ (the dev LEZ chain), admin-wallet/, relayer-wallet/, *.first-run.txt
  stagenet/                       0700
    pilot-state.json, setup.json, secrets/, observers/, coordinator/   (as dev, without chain, payer and lez)
```

**Outside `<data>` the app writes only:**

- stagenet: the funder wallet `run/wallets/funder`. Its wallet RPC is started with `--wallet-dir run/wallets` and opens the wallet with `open_wallet` (not `--wallet-file`: `xmr-monero` has no such start, and wallet-rpc v0.18 refuses `--wallet-file` beside `--wallet-dir` and would need the password at start). Its runtime files (RPC login, TLS key and certificate) are in `<data>/stagenet/secrets/funder-rpc/`, not in `run/wallets` (`xmr-monero`'s `WalletRpc::start_in` with a runtime folder; without one the files stay in the wallet folder, so the observers are unchanged). It stays open while the stagenet stack runs, to show the balance, so its cache file is rewritten at each store;
- stagenet LEZ, only through the admin tool, the relayer and the sequencer: `run/lez/stagenet/` (`tx-log.jsonl`, `agreements.jsonl`, `evidence/`), the wallet homes and the sequencer home under `run/lez/secrets/stagenet/`, and one line of the ledger `run/lez/registered-sets.jsonl` at stagenet LEZ setup;
- dev LEZ setup: the admin tool's build root, `--build-root $TMPDIR/xmr-pilot-build-<instance>/src`, whose parent the pilot deletes after the build; and cargo's caches in `.cargo-home` (`.package-cache`, `.global-cache`), which cargo writes even offline.

State never holds an absolute path (section 4), so none of these paths reach the view.

**Ports.** Every port of a run comes from one port base B: `XMR_PILOT_PORT_BASE` in the pilot's environment, default 18700. The backend passes on only `XMR_ALPHA_DIR`, `XMR_PILOT_PORT_BASE`, `XMR_LEZ_BIN_DIR`, `XMR_PILOT_PROGRAMS`, `XMR_PILOT_BIN` and `XMR_FAKE_*`; no other `XMR_*` variable. A pilot named by `XMR_PILOT_BIN` that says `"fake": true` in its hello is shown as fake (section 6).

| Port | Use |
|---|---|
| B+0, B+1 | dev monerod RPC, P2P |
| B+2 | dev payer wallet RPC |
| B+3 | dev coordinator wallet RPC |
| B+11 to B+15 | dev observers' wallet RPCs |
| B+21 to B+25 | dev observers' APIs |
| B+40, B+41 | dev LEZ sequencer: RPC, ops |
| B+60 | stagenet funder wallet RPC |
| B+61 | stagenet coordinator wallet RPC |
| B+71 to B+75 | stagenet observers' wallet RPCs |
| B+81 to B+85 | stagenet observers' APIs |

- With the default base, dev uses 18700-18759 and stagenet 18760-18799, as in draft 1. That is clear of the regtest harness (18500-18599), the stagenet scripts (18661-18688), the LEZ tools (18800-18899) and the funder tool (38188).
- The stagenet LEZ sequencer is the deployment's own, 127.0.0.1:18840 and 18841 (`LEZ` 8.1). The base does not move it.
- B is a decimal from 1024 to 65436. The pilot refuses a base whose block, B to B+99, overlaps 18500-18599, 18661-18688, 18800-18899, 38188, 47900-47999 (the observers' socket tests), or Monero's default ports 18080-18083, 28080-28083 and 38080-38083.
- Before a mode starts, the pilot probes every port of the mode's part of the block. A taken port refuses the start with the port's use ("port 18721, observer-1's API, is in use"); the pilot never stops a process it cannot prove its own. This also keeps a second app instance, or a second data folder on the same base, from starting a second stack on the same ports.
- monerod runs with `--no-zmq`, `--p2p-bind-ip 127.0.0.1` and `--offline` (as the salvaged code does), so it listens only on B+0 and B+1.
- **Test runs** use a base from 19000 to 19900, in steps of 100, given by their task: one block per run, so a test never collides with the app's own ranges or with another test. Only the app's own runs use the default.
- **Keeping tests off stagenet.** A temporary folder below is one under `$TMPDIR`, `/tmp`, `/private/tmp`, `/var/folders` or `/private/var/folders`. The pilot refuses `set_mode stagenet` (and a stagenet `start`) when the base is not 18700 or when `--data` lies in a temporary folder. It refuses a base from 19000 to 19999 when `--data` lies outside a temporary folder, so a stray `XMR_PILOT_PORT_BASE` can never become a real profile's recorded base.
- A mode records its base in `setup.json` at its first start. The pilot refuses to start that mode with another base ("this mode was set up with port base N"), because the dev LEZ deployment holds its ports.

## 4. Protocol between the backend and `xmr-pilot`

`xmr-pilot serve --data <dir> --alpha <alpha dir>` reads commands on stdin and writes JSON lines on stdout; diagnostics go to stderr (no secrets, no addresses). Every line is one JSON object.

**Hello.** First stdout line: `{"event":"hello","protocol":2,"version":"0.2.0","fake":false}`. The backend refuses any other protocol number. Draft 1's protocol was 1. The fake pilot says `"fake": true`, and the backend copies the flag into `stateJson` as `"fake": true`.

**Commands** (backend → pilot): `{"id":"<string>","cmd":"<name>",...}`. Every command gets exactly one reply: `{"id":"<same>","ok":true,"result":{...}}` or `{"id":"<same>","ok":false,"error":"<short sentence>"}`. Commands that start long work reply once the work is accepted, not when it ends; progress shows in state.

| Command | Fields | Effect |
|---|---|---|
| `status` | | Replies with the current state (as in the `state` event). |
| `set_mode` | `mode`: `"dev"` or `"stagenet"` | Only while the stack is stopped. |
| `start` | | Sets up the mode's environment on first use: observer keys, the set, configurations (the coordinator's with `lez_agreement_required`), node pins for stagenet, and in dev the dev LEZ deployment ("LEZ setup" below). Then starts the stack and the mode's sequencer. A failed LEZ setup leaves the Monero side running, with `lez.ready` false. |
| `stop` | | Stops the stack (agreements stay on disk) and the sequencer as section 2 says. |
| `create` | `amount_atomic`: decimal string | Creates an agreement in the create order below. Refused unless `lez.ready`. |
| `pay` | `agreement_id` | Dev: the payer pays the exact amount. Stagenet: the funder pays it, if its unlocked balance covers it. Preconditions and the once-only rule: "Payments" below. |
| `reveal_payment` | `agreement_id` | Stagenet only. Reply `result`: `{address, amount_xmr, amount_atomic, uri, qr: {size, rows: [string of "0"/"1"]}}`. Never part of state, never logged. Dev mode refuses: its addresses use mainnet prefixes. Preconditions: "Payments" below. |
| `funder_details` | | Stagenet only. Reply `result`: `{address}`, the funder's own address, so the operator can fund it. Never part of state, never logged. |
| `mine` | `blocks`: 1-100 | Dev only: mines to the payer. |
| `set_auto_mine` | `on`: bool | Dev only (default on): while an agreement waits for its payment or confirmations, mine one block every 2 seconds. |
| `check_observers` | | Asks every observer's health now (stagenet: includes the cross-check nodes). |
| `close` | `agreement_id` | Closes the agreement at every observer (deletes their view keys and wallets). It changes nothing on LEZ. |
| `lez_setup` | | Dev: runs or resumes the dev LEZ setup (normally part of the first `start`). Stagenet: registers this mode's observer set on the stagenet deployment, once, on the operator's request. Needs the stack running, and on stagenet `lez.sequencer` `ok`. |
| `lez_publish` | `agreement_id` | Publishes the agreement's package. Only when `package.verified`, `lez.ready`, the publish stage's `can_send`, and the agreement has no SUSPECT_REORG or equivocation mark; checked again at execution (section 2). |
| `lez_consume` | `agreement_id` | Consumes it: C's action. Only when the publish stage is `published` or `already_published` with the package's statement hash, the consume stage's `can_send`, consumption is not paused (`lez.consumer.paused` false), and no SUSPECT_REORG or equivocation mark; checked again at execution (section 2). |
| `lez_status` | `agreement_id` (optional) | Reads LEZ now. With an id: that agreement (`xmr-lez-relayer --deployment <dir> status --app-id xmr-attestation-pilot-alpha --agreement-id <hex>`). Without: the deployment (identity, height, `APP`, `CFG`, `SET`, balances). Reply `result`: the `lez` object it refreshed, as in state. |
| `reset_dev` | | Dev only, while the stack is stopped: deletes `<data>/dev` as a whole (chain, payer, observers, coordinator, the dev LEZ deployment and its ledger). The next `start` sets dev up again with new keys. First it runs the stale sweep (section 2) and `lez_standalone.py stop --home` for the dev sequencer; it refuses, deleting nothing, while any process tied to `<data>/dev` is alive (a vouched pid, a held lock) or anything listens on B to B+99, and names the problem. |
| `shutdown` | | Stops the stack and exits. |

**The create order (BASE-404).** Every coordinator the pilot configures has `"lez_agreement_required": true`. `create` runs these steps on the agreement's lane, in order:

1. Pre-checks: the stack is running, `lez.ready` is true, and the amount is at most `lez.consumer.max_amount_atomic` and at most 10 XMR. Otherwise the command is refused and nothing is created.
2. `xmr-coordinator create --data <coordinator> --amount A`. The reply must hold `"lez_agreement_required": true` and no `recipient_address`. Any other reply fails the agreement with "the coordinator did not withhold the address", and the pilot never pays it, reveals it or creates it on LEZ.
3. `xmr-lez-admin create-agreement --deployment <name> [--root <root>] --coordinator-data <coordinator> --agreement ID`, with no `--beneficiary`, so the beneficiary is the admin account. The tool sends `CreateAgreement`, reads `AGR` back, appends `agreements.jsonl` and writes `agreements/ID/lez-agreement.json` in the coordinator's folder (`LEZ` 7.6).
   - Exit 0 (`applied`, `already_applied`): `lez.agreement` takes the stage, the block and `created_at_lez_height`. Go on.
   - Exit 3 (`submitted`, `included`, `dropped`, `transitional`): the same command runs again at the next poll. A rerun finds `AGR`, sends nothing and writes the file.
   - Exit 1 with `unknown` (the identity check failed, at the start or mid-run): the command runs again once a poll finds the sequencer `ok`. Exit 1 with `error`: the same, at most 3 times; then the agreement fails.
   - Exit 2: the agreement fails with the refusal's name and a plain sentence. `AddressNotWithheld`: "this coordinator handed out the address before LEZ; the app will not use this agreement" (a red alert: the coordinator ran without `lez_agreement_required`). `NotConfigured`, `SetNotAllowed`: "LEZ is not set up for this observer set". `AmountAboveCap`, `Expired`. `AgreementBootstrapped`, `CandidateExists`, `AgreementExists`: a red alert, because this order makes them impossible.
   - Exit 1 with `lez_error`: the agreement fails, with a red alert.
4. The pilot reads `lez-agreement.json` and requires its `deployment`, `zone_id` and `consumer_program` to be this mode's deployment's, and its `created_at_lez_height` to equal that of the `AGR` record the admin tool printed; otherwise the agreement fails with a red alert. (The coordinator checks only the file's shape, `fix.md` L13.) The pass is recorded in `pilot-state.json` (`lez_agreement_checked`). Then `xmr-coordinator bootstrap --agreement ID`; the coordinator refuses without the file.
5. From here as before. `pay` and `reveal_payment` take the address only from `xmr-coordinator address --agreement ID`, which refuses until step 3 has written its file. Before each `address` call the pilot repeats step 4's field check against the `lez_agreement` object that `address` prints, and refuses if `coordinator.json` lacks `lez_agreement_required`. The pilot never reads the address from the coordinator's agreement record (no code path reads `recipient_address`; a unit test checks this).

So funding instructions appear only after the consumer agreement reads back from LEZ (`BASE-404`), by the pilot's order and by the coordinator's own gate. An agreement whose step 3 never succeeds is never bootstrapped, paid or shown an address.

**Payments.** `pay` and `reveal_payment` are refused unless all of these hold: the stage is `bootstrapped` (for `reveal_payment`, also `waiting_payment`); `lez.agreement` is `applied` or `already_applied`; and `lez_agreement_checked` is recorded. They are never allowed for `failed` or `closed`. In addition, each agreement is paid at most once:

1. `pay` is refused after any `reveal_payment` for the agreement, while a payment intent has no outcome, and once a payment has an outcome.
2. Before the transfer the pilot writes a durable `pay_intent` (agreement, amount, time) to `pilot-state.json`. It then calls `transfer` with `do_not_relay: true` and `get_tx_metadata: true`, saves the tx hash, calls `relay_tx`, and saves the outcome.
3. An intent without an outcome (a crash, a kill, a timeout, a stop) makes the agreement "payment uncertain" (`pay.state: "uncertain"`). It stays so until the pilot finds the saved hash in `get_transfers` (`out`, `pending`, `pool`), which makes it paid. An intent without a saved hash relayed nothing (`relay_tx` runs only after the hash is saved): one good refresh makes it failed and the agreement payable again. An intent with a saved hash may have been relayed: a wallet RPC killed before it stored its cache does not list its own pool transaction, so its absence from `get_transfers` proves nothing. It stays uncertain, never payable, and is checked again until the wallet sees it.
4. During a stop, a wallet RPC with a transfer in flight is killed only after its intent is marked uncertain.
5. On stagenet the view sends `pay` only from its confirmation (section 6).
6. In state, each agreement's `pay` object is `{"state": "none|intent|sent|uncertain|failed|external", "txid": "64 hex or null"}`; `external` is set by `reveal_payment`.

**Publish and consume.**

- `lez_publish`: `xmr-lez-relayer --deployment <dir> publish --package <coordinator>/agreements/ID/attestation.json`, with the default `--expiry-margin`, and `--wait-blocks` as section 2 says.
- `lez_consume`: `xmr-lez-relayer --deployment <dir> consume --package <same>`, without `--action-reference` (the relayer takes `AGR.action_reference`, K4).
- Exit 0 is final: `published`, `already_published`, `consumed`, `already_consumed`.
- Exit 3: the pilot runs the same command again at each new LEZ block until the stage is final; it follows the logged hash. A `dropped` transaction is sent again at most 3 times; after that it waits for the operator's next `lez_publish` or `lez_consume`. Every rerun and resend passes the gate at execution (section 2) first. A new mark drops the agreement's queued publish and consume runs.
- Exit 1 with `unknown`: as in create step 3. While the sequencer is `unknown`, no LEZ step is green. Exit 1 with `error` (the wallet could not run, the RPC was unreachable, I/O): run again, at most 3 times; then the step stays as it was with `can_send` true.
- `fee` in state is the tool's `fee_base` (fee units), with the refund shown beside it when the tool prints one.
- Exit 2 ends that request. The stage's `can_send` says whether another request may help:
  - false (permanent): `blocked`, and the codes `AlreadyPublished`, `OutputAlreadyAttested`, `AlreadyConsumed`, `NoAgreement`, `AgreementMismatch`, `ActionMismatch`, `Expired`, `BadPackage`, `BelowThreshold`;
  - true (may succeed later): `Paused`, `SetNotAllowed`, `NotConfigured`, `PayerUnderfunded`, `GasAboveCeiling`, other `refused_in_simulation` codes, and `reverted`.
- Exit 1 with `lez_error`: the step fails with a red alert, and `can_send` is false.

**Polling LEZ.** Every 5 s the pilot runs the identity check of `LEZ` 8.1 and reads the height; while dev setup's `init` runs it skips the identity poll. On each new LEZ block, it runs `status` (outside the lanes) only for agreements with a LEZ step that is running or open (`submitted`, `included`, `dropped`, `transitional`). Failed, closed and never-attested agreements count as final. Depths are refreshed once a minute, for at most 100 blocks after a record lands. `APP`, `CFG`, `SET` and the relayer's balance are read every 30 s. There are no LEZ events (`LEZ` 7.5). A `status` that exits 3 (`transitional`) keeps the last values. One that exits 1 with `unknown` makes the pilot run its own identity check and set `lez.sequencer` from it (the relayer reports a stopped sequencer as `unknown`, the client as `down`); `lez_error` raises a red alert. Each agreement keeps `lez.read_at_height`, the height of its last good read.

**Trusting `status`.** `status` takes no package, so it reports `published` for any `VP` and `consumed` for any `USED` and `ACT`. The pilot accepts `published` only when `records.vp.statement_hash` equals the verified package's `package.statement_hash`, and `consumed` only when the `records.used` and `records.act` hashes equal it too. Otherwise the stage becomes `AlreadyPublished` or `AlreadyConsumed` (red, `can_send` false, section 4's wording), and, with a verified package, that is a trigger of the reorg and equivocation rule below, as a publish ending `AlreadyPublished` is. With no verified package yet, a `VP` shows "another statement was published for this agreement", never green.

**LEZ setup.**

Dev, at the first `start`, after the observers' keys and set exist and before the observers start. Each step is `xmr-lez-admin <command> --deployment dev --root <data>/dev/lez …`:

1. `init --kind app-dev --port B+40 --block-interval 2s --policy development --bin-dir <LEZ bin>`. It creates the admin and relayer accounts in their wallet homes, starts the sequencer, sweeps LEZ's published test accounts and funds the relayer with 10^12 (`LEZ` 8.2 step 1).
2. `build-programs --build-root $TMPDIR/xmr-pilot-build-<instance>/src`: both guests, with this deployment's admin compiled in. About 30 s; the build root is new each time, so every build is cold (phase D measured 29.5 s cold). The pilot deletes the build root's parent afterwards.
3. `deploy --immutable`.
4. `register-set --observers <data>/dev/setup.json`, then `allow-set --app-id xmr-attestation-pilot-alpha --set-id S`.
5. `consumer-config --app-id xmr-attestation-pilot-alpha --allowed-set S --min-threshold 3 --max-amount 10000000000000`, then `consumer-unpause --app-id xmr-attestation-pilot-alpha --reason "dev setup"`.
6. `show`, once (its output goes to the dev deployment's own `evidence/`).

Each step must read back (exit 0) before the next, and a step whose readback already holds is skipped (on a resume or rerun). Exit 3 reruns the step. Any other exit stops setup with `lez.setup.phase: "failed"`, the step and its code name; `lez_setup` resumes from that step. A failed `init` leaves its deployment unusable (`InitIncomplete`): the pilot runs `lez_standalone.py stop --home <data>/dev/lez/secrets/dev/sequencer`, requires B+40 and B+41 to be free, and only then deletes `dev/lez/dev` and `dev/lez/secrets/dev` and runs `init` once more. If the ports are not free and nothing vouches for the listener, it deletes nothing and names the problem. A second failure, and any failure that needs a new `init` after `register-set` has written its ledger line, needs `reset_dev`.

The dev coordinator's agreements carry `not_after_lez_height` 100,000,000, as on stagenet, and the dev observers' `max_not_after_lez_height` equals it.

Stagenet, on `lez_setup` only, with `--deployment stagenet` (the tool's root is `run/lez`). Before step 1 the pilot checks that the observers file is `<data>/stagenet/setup.json`, that its network is stagenet and that its set epoch is 201; a step whose readback already holds is skipped.

1. `register-set --observers <data>/stagenet/setup.json`. The tool writes the ledger line before it sends (`ledger`: `before_send` or `already_listed`). `SetRegisteredElsewhere` stops setup: this set is registered on another zone, and only a new `set_epoch`, which means new stagenet observers, gets past it.
2. `allow-set --app-id xmr-attestation-pilot-alpha --set-id S`. Refused with `AllowListFull` once the app has four sets.
3. `consumer-config --app-id xmr-attestation-pilot-alpha --expect-allowed-set <the list read>`, with `--allowed-set` for every set `CFG` allows now, in its order, then S (never S twice), and with `CFG`'s own `--min-threshold` and `--max-amount`. It adds S, changes nothing else and keeps the pause flag (`LEZ` 7.6). `--expect-allowed-set` is a compare-and-set: the admin tool re-reads `CFG` under its lock just before sending and refuses if the list differs, so an operator's emergency change in the meantime is never undone. On that refusal the pilot re-reads `CFG`, retries once, and raises an alert. (This option is new in the admin tool, section 9 (a).)

On stagenet the pilot never runs `init`, `build-programs`, `deploy`, `fund`, `disallow-set`, `pause-app`, `unpause-app`, `consumer-unpause`, `block-agreement`, or anything with `--emergency`.

**Reorg and equivocation rule** (`LEZ` 8.3, `BASE-408`). The triggers are: an observer reports SUSPECT_REORG for an agreement that is not consumed; an observer replies `Equivocation`; or a publish ends `AlreadyPublished` (whose run writes `evidence/conflict-<id>.json`), or `status` finds another statement's `VP`, `USED` or `ACT` for a verified agreement. The last two are equivocation: two statements for one agreement, each with 3 of the set's 5 approvals, share an observer that signed both. They set the agreement's equivocation mark and pause with `EQUIVOCATION`. On a trigger the pilot:

1. drops the agreement's queued publish and consume runs, and refuses `lez_publish` and `lez_consume` for it from then on (the mark is permanent, `OBSERVER` 4.5);
2. records "pause requested" for that agreement in `pilot-state.json`, before it sends anything;
3. runs `xmr-lez-admin consumer-pause --deployment <name> [--root <root>] --app-id xmr-attestation-pilot-alpha --reason "<SUSPECT_REORG|EQUIVOCATION> <first 16 hex digits of the agreement id>"` at the head of the admin lane;
4. retries only on exit 3, exit 1 `unknown` and exit 1 `error`. On exit 2, `reverted` included, it stops and raises a red alert;
5. records "pause applied" once it reads back (`applied` or `already_applied`).

It pauses once per agreement: a recorded request that may have left is never sent again after a restart, so an operator's later unpause stands. The record says "sent" on disk just before the first `consumer-pause` is spawned; a request recorded but never sent (the pilot stopped in between) is sent after the restart. The alert names the observer and its node. The app never unpauses consumption and never blocks an agreement. After review, the operator runs one of these in a terminal: `consumer-unpause` (a false alarm), or `block-agreement` and then `consumer-unpause` (a confirmed reorg). For equivocation the view shows `LEZ` 8.3's sequence: pause, `disallow-set --emergency`, `consumer-config` without the set plus `--emergency`, unpause. Whether the pilot should pause by itself on a single observer's mark, or only alert, is `LEZ` 10.3 question 5, still open for the user; this draft takes the proposed answer (pause on one mark).

**Events** (pilot → backend), unsolicited:

- `{"event":"state","state":{...}}` whenever state changes (at most 4 per second).
- `{"event":"notice","level":"info"|"warning"|"error","text":"..."}` for things the person should see once.
- `{"event":"children","pgids":[123,456]}` whenever the set of long-running child process groups changes (section 2). The backend keeps the last list and does not forward it to the view.

**State** (no secret, no address, no absolute path, no user name):

```json
{
  "mode": "dev",
  "alpha_dir_ok": true,
  "missing": [],
  "port_base": 18700,
  "stack": {
    "phase": "stopped|starting|running|stopping|error",
    "detail": "short sentence",
    "chain": {"network": "regtest|stagenet", "height": "123"},
    "auto_mine": true,
    "funder": {"unlocked_xmr": "0.000000000000", "ok_to_pay": false},
    "observers": [
      {"id": "observer-1", "health": "ok|retryable DaemonUnreachable|...", "friendly": "…",
       "daemon_height": "123", "cross_check": "node name or null", "open": 1, "signed": 0, "suspect": []}
    ]
  },
  "lez": {
    "deployment": "dev|stagenet",
    "sequencer": "ok|down|unknown",
    "started_here": true,
    "height": "1234",
    "block_interval": "2s",
    "zone_id": "64 hex",
    "programs": {"attest": "base58", "consumer": "base58"},
    "accounts": {"admin": "base58", "relayer": "base58", "relayer_balance": "999991394776"},
    "setup": {"phase": "not_started|running|done|failed", "step": "init|build-programs|deploy|register-set|allow-set|consumer-config|consumer-unpause|show|null",
              "code_name": "null or a name", "detail": "short sentence"},
    "set": {"observer_set_id": "64 hex", "registered": true, "allowed": true, "in_consumer": true,
            "ledger": "before_send|already_listed|null"},
    "app_paused": false,
    "consumer": {"configured": true, "paused": false, "min_threshold": 3, "max_amount_atomic": "10000000000000"},
    "ready": true
  },
  "agreements": [
    {
      "agreement_id": "64 hex", "amount_atomic": "1234567890123", "amount_xmr": "1.234567890123",
      "created_at": 1796823000, "stage": "created|bootstrapped|waiting_payment|in_pool|confirming|attesting|attested|failed|closed",
      "detail": "short sentence",
      "txid": "64 hex or null", "confirmations": 3, "k": 10,
      "pay": {"state": "sent", "txid": "64 hex or null"},
      "marks": {"suspect_reorg": false, "equivocation": false, "pause": "none|requested|applied|failed"},
      "observers": [{"id": "observer-1", "reply": "retryable Shallow", "friendly": "3 of 10 confirmations"}],
      "package": {"statement_hash": "64 hex", "approvals": 3, "verified": true, "observers": ["observer-1","..."]},
      "alerts": [{"level": "error", "text": "..."}],
      "lez": {
        "read_at_height": "67",
        "agreement": {"stage": "not_submitted|applied|already_applied|…", "code": null, "code_name": null,
                      "block": "57", "created_at_lez_height": "57"},
        "publish": {"stage": "published", "shown_as": "accepted by LEZ (one sequencer on this Mac), block 61",
                    "code": null, "code_name": null, "tx": "64 hex", "block": "61", "depth": "4", "fee": "8662400",
                    "resends": 0, "can_send": false, "running": false},
        "consume": {"stage": "consumed", "shown_as": "accepted by LEZ (one sequencer on this Mac), block 67",
                    "code": null, "code_name": null, "tx": "64 hex", "block": "67", "depth": "1", "fee": "1542072",
                    "resends": 0, "can_send": false, "running": false,
                    "act": {"action_reference": "64 hex", "beneficiary": "base58", "statement_hash": "64 hex",
                            "completed_at_lez_height": "67"}}
      }
    }
  ]
}
```

- No Monero address appears in state. The funder's address comes only in a `funder_details` reply, agreement addresses only in a `reveal_payment` reply. Nothing on LEZ holds a Monero address.
- `lez.sequencer` is the result of the identity check: `ok`; `down` (not running, nothing listens); `unknown` (something failed the check of `LEZ` 8.1). `started_here` says whether the pilot started it. While the stack is stopped the pilot reads nothing: `stop` sets `sequencer` to `down` (the dev sequencer stops with the stack), `height` to null and `started_here` to false, so `ready` is false until the next start's first read.
- `port_base` is the run's base B (`XMR_PILOT_PORT_BASE`, else 18700), and `missing` names, relative to the alpha folder, what the current mode needs and does not find (dev adds `.cargo-home`, `cargo` and the RISC Zero files).
- `pilot-state.json` is read fail-closed: a file that exists but cannot be read, is not a JSON object, has another `format`, or holds an agreement entry this build cannot parse is never taken as "no agreements" and never overwritten. The mode shows the error and does not start; an agreement adopted from the coordinator's record would otherwise lose its payment record and become payable again.
- `lez.ready` is true only when the sequencer is `ok`, setup is `done`, and the mode's set is registered, allowed and in the consumer.
- LEZ stages are the stages of `LEZ` 7.5; for `lez.agreement`, success is `applied` or `already_applied`. `shown_as` comes from the pilot's own copy of the 7.5 table, filled in with block numbers and code names. The pilot never copies a tool's free text (`detail`, `evidence`, a refusal message) into state or a notice: those can hold absolute paths. It keeps `code`, `code_name`, the stage, ids, hashes, blocks, depths and fees.
- `act` is null until the consume stage is `consumed` or `already_consumed`.
- `xmr-lez-relayer status` shows only the latest `tx-log.jsonl` entry per op. So the pilot keeps each step's `tx`, `block` and `fee` from the run that sent it, in `pilot-state.json`, and a later `status` or `already_*` result without them does not clear them.
- Under `unknown`, LEZ stages keep their last values, but the view marks them unconfirmed and shows none as success (section 6).

**Friendly wording** for observer replies: `TxNotFound`, `TxInPool`: "waiting for the payment to be mined"; `Shallow`: "c of K confirmations"; daemon, wallet, cross-check and deposit-view reasons: "can't check right now (retrying)"; payment-mismatch reasons (`NotPaidToAgreement`, `WrongAmount`, `AmbiguousOutputs`, `Coinbase`, `NonZeroUnlockTime`, `OutputIndexOutOfRange`, `RestoreHeightAboveDeposit`, `DoubleSpendSeen`): "this payment doesn't match the agreement"; `WrongNetwork`, `WrongChain`, `UnsupportedHardFork`: "observer misconfigured"; `Equivocation`, `CandidateLocked`, `SuspectReorg` and a SUSPECT_REORG mark: a red alert.

**Friendly wording for LEZ refusals:**

| Code name | Shown as |
|---|---|
| `SetNotAllowed` | "this observer set is not allowed for the app on LEZ" |
| `Paused` | "paused on LEZ" |
| `NotConfigured` | "the consumer is not configured on LEZ" |
| `NoAgreement` | "LEZ has no consumer agreement for this payment" |
| `AgreementMismatch` | "the statement differs from the consumer agreement: <field>" |
| `AlreadyPublished` | "another statement was published for this agreement; the evidence is kept" |
| `OutputAlreadyAttested` | "this Monero output was already attested for another agreement" |
| `AlreadyConsumed` | "another statement was consumed for this agreement" |
| `Expired` | "expired on LEZ" |
| `PayerUnderfunded` | "the relayer's account cannot pay the fee" |
| `AgreementBlocked` (`blocked`) | "blocked by the operator after review; will not be consumed" |
| `AddressNotWithheld` | "this coordinator handed out the address before LEZ" |
| any other | the code name |

**Pre-checked here.** When the coordinator writes a package, `xmr-pilot` re-checks it itself before reporting it: decode the statement bytes, recompute the hash, and verify every approval against the deployment's registry with `verify_approvals` (`xmr-attest-protocol`). Only then `package.verified` is true. This is not LEZ's check: "accepted by LEZ" comes only from a readback (`LEZ` 7.5), and the two are never merged.

## 5. Backend contract (`src/xmr_attestation_alpha.rep`)

```
class XmrAttestationAlpha
{
    PROP(QString stateJson READONLY);
    PROP(bool pilotRunning READONLY);
    PROP(QString pilotError READONLY);
    SLOT(void setMode(QString mode));
    SLOT(void startStack());
    SLOT(void stopStack());
    SLOT(void createAgreement(QString amountAtomic));
    SLOT(void pay(QString agreementId));
    SLOT(void revealPayment(QString agreementId));
    SLOT(void mine(int blocks));
    SLOT(void setAutoMine(bool on));
    SLOT(void checkObservers());
    SLOT(void closeAgreement(QString agreementId));
    SLOT(void lezSetup());
    SLOT(void lezPublish(QString agreementId));
    SLOT(void lezConsume(QString agreementId));
    SLOT(void lezStatus(QString agreementId));
    SLOT(void resetDev());
    SLOT(void revealFunder());
    SIGNAL(paymentDetails(QString agreementId, QString json));
    SIGNAL(notice(QString level, QString text));
}
```

- Each new slot forwards one command: `lez_setup`, `lez_publish`, `lez_consume`, `lez_status` (an empty `agreementId` reads the deployment), `reset_dev` and `funder_details`. A refused command comes back as an error `notice`; progress comes through `stateJson`.
- `revealPayment` answers through `paymentDetails`, which the view shows only while that panel is open and never stores. `revealFunder` answers through `paymentDetails` with `agreementId` `"funder"`, shown the same way.
- The backend logs the pilot's stderr with the home folder and every absolute path redacted, and never logs a reply's `result`.
- `stateJson` is the supervisor's latest state, unchanged. LEZ state holds nothing secret, so no new `PROP` is needed.

## 6. The view

One page, built from the mock's layout and components.

**Header.** Badges:

- the mode: `DEV · REGTEST` or `STAGENET`;
- `ALPHA · ONE OPERATOR · ONE MAC`;
- `LEZ: STANDALONE · ONE SEQUENCER · THIS MAC` (`xmrAlpha.lezBadge`), always this text;
- `FAKE PILOT · NOTHING IS ON LEZ` (`xmrAlpha.fakeBadge`), in the error colour, whenever state says `"fake": true`;
- the LEZ state (`xmrAlpha.lezStateBadge`), exactly one of, in this order of precedence:
  - `LEZ SETTING UP` while dev setup runs (`lez.setup.phase` `running`), above the sequencer states, because the sequencer is still starting;
  - `SEQUENCER UNKNOWN` for `unknown`, in the error colour;
  - `SEQUENCER STOPPED` for `down`;
  - `LEZ SETUP FAILED`;
  - `SET NOT REGISTERED` on stagenet, until the set is registered, allowed and in the consumer;
  - `SEQUENCER OK` when `lez.ready`;
- `CONSUMPTION PAUSED` (`xmrAlpha.lezPausedBadge`), in the error colour, whenever `lez.consumer.paused`.

Then the limits notice (section 7), which cannot be dismissed.

**Environment card.** As draft 1: mode switch (only while stopped), Start and Stop, the five observers (health, friendly reason, heights, open and signed counts, suspect marks), the chain height; dev: auto-mine switch and Mine 1 / Mine 10; stagenet: the funder's balance, "Show funder address" (`revealFunder`; the address with a copy button, only while shown), Check observers. It gains a LEZ part:

- the sequencer state, height and block interval; the deployment (`dev` or `stagenet`); the zone id, P's and C's ids, and the admin's and relayer's account ids, each shortened (`abcd…wxyz`) with a copy button; the relayer's balance;
- dev: the setup steps of section 4, the current one busy, a failed one red with its code name and "Try again" (`lez_setup`); "Start dev over" (`reset_dev`, only while stopped), behind a confirmation that lists what is deleted;
- stagenet: whether this mode's set is registered, allowed and in the consumer. While any is missing: "Register on LEZ" (`lez_setup`), behind a confirmation that says it sends three admin transactions to the stagenet deployment, adds a line to the set ledger, cannot be undone, and uses one of at most four sets for the app;
- consumption paused: a red notice with the reason. On stagenet it also shows the terminal commands of section 4's reorg and equivocation rule (for an equivocation, `LEZ` 8.3's four-step sequence), as text to copy. In dev it says "Start dev over" clears it.

**New agreement.** Amount in XMR (converted to atomic units exactly; at most 10 XMR, the observers' limit and C's cap), Create. Create is enabled only while `lez.ready`; otherwise it says why: "LEZ is setting up", "register the observer set on LEZ first", "the sequencer is stopped", "sequencer: unknown".

**Agreements.** Each with a stage lane: Agreement → Payment → Observers → Package → Publish on LEZ → Consume. Below 900 px the last two read "Publish" and "Consume".

- **Agreement**: busy "Creating on LEZ…" until `lez.agreement` reads back, then "Setting up…" until the observers accept; done at `bootstrapped`. Its line says "on LEZ since block N".
- **Payment, Observers, Package**: as draft 1.
- **Publish on LEZ**: reachable once `package.verified`. Busy for `submitted`, `included`, `dropped`, `transitional`, and while the command runs. Done (green) only for `published` and `already_published`. Red for a permanent refusal (`can_send` false) or `lez_error`.
- **Consume**: reachable once Publish is done. Done only for `consumed` and `already_consumed`. `blocked` is red.
- Under `lez.sequencer` `unknown`, no LEZ step is green: each shows "sequencer: unknown" in the warning colour. Under `down`, read stages stay in the neutral colour, never green, as "accepted by LEZ at block N; last read at height H; sequencer stopped" (H is `lez.read_at_height`).
- Under each LEZ step: its `shown_as` text; the tx hash (short, copy), block, depth ("N blocks deep") and fee; a refusal in plain words with its code name.
- Actions:
  - "Publish on LEZ" (`lez_publish`), while the publish stage's `can_send`;
  - "Consume" (`lez_consume`), while the consume stage's `can_send` and consumption is not paused;
  - "Read LEZ again" (`lez_status`);
  - as draft 1: Pay (dev payer or stagenet funder), Pay from another wallet (stagenet: reveals address, amount, `monero:` link and a QR drawn with rectangles; copy buttons), Close.
  - Pay is offered only while section 4's payment preconditions hold: never after "Pay from another wallet", never while the payment is uncertain. On stagenet it opens a confirmation that names the amount, the fee reserve and the funder's balance afterwards, and says it cannot be undone.
  - "Payment uncertain" (`pay.state` `uncertain`) shows in the warning colour with "checking the funder's wallet for this payment"; no Pay button.
  
  A button shows busy while its command runs, and a second click does nothing.
- **Copied addresses.** When the payment panel or the funder address closes, the view clears the clipboard if it still holds the address it copied.
- "Pre-checked here" (the package) and "Accepted by LEZ" (the publish readback) are two separate lines.
- **Consumed:** a panel, "Workflow completed on LEZ": "C wrote its valueless 'workflow completed' record for this agreement in block N. No token was minted, and nothing can be redeemed." It shows the action reference (short), the beneficiary ("the admin account", with its id), the statement hash and the depth.
- **SUSPECT_REORG or equivocation:** the red alert of draft 1, naming the observer and its node, plus "Publish and Consume are off for this agreement", and "consumption is paused for the app" once it is (or "the pause failed: run it from a terminal" for `marks.pause` `failed`).
- A waiting state is shown as busy, never as failed.

**What the view may show from LEZ:** public ids and numbers only: the zone id, program ids, account ids, set ids, agreement ids, statement hashes, tx hashes, blocks, depths, fees, balances, code names and the 7.5 texts. **What it never shows:** a key of any kind (initial keys included, though public), a recovery phrase, anything under a `secrets/` folder, a path, a tool's raw output or free text, or a Monero address on any LEZ surface.

**Sizes.** The page works at 1600×900, 768×1024 and 560×1100. At 560 px the LEZ details stack under the lane, ids stay shortened, `LogosPageHeader` shows `shortTitle`, and combo boxes open as bottom sheets.

## 7. Limits shown in the app

The limits notice opens with the approved disclaimer, word for word, on its own line; `metadata.json`'s description opens with it too:

"Not an official Logos app. Demo and research only, test coins only, no guarantees: use at your own risk."

All five observers and the coordinator run on this Mac as one user: this shows the 3-of-5 mechanics, not independent observation. Secrets are files with owner-only permissions, not encrypted; that includes the LEZ admin, relayer and sequencer keys. On stagenet, observers trust their nodes' operators, and two cooperating operators cover three observers. In dev mode one local chain serves all observers, and the dev LEZ deployment is the app's own. Ten stagenet confirmations are not reorg-safe. Not a trustless bridge; test coins only. Reorg checks run only while the app runs.

LEZ (`LEZ` 10.1, word for word):

- "LEZ here is one standalone sequencer on this Mac. It runs the programs for real, but nobody else re-executes or proves them, and its operator could rewrite its database or, with the sequencer's own key, change the clock its height checks read. 'Accepted by LEZ' means accepted by this sequencer."
- "LEZ checks that three registered observers signed this statement. It does not check Monero. Three colluding observers could attest a false payment."
- "The approval count LEZ records is what the first publisher submitted, never less than the set's threshold; anyone can publish."
- "One admin key on this Mac registers observer sets, allows them, pauses publication and consumption, creates agreements and can block one agreement for good. It is built into the programs: replacing it means a new deployment."
- "The statement's fields (agreement, amount, transaction id, deposit block) are public on LEZ."
- "LEZ enforces that the consumer agreement existed before publication. That it existed before the payment address was handed out is enforced by these tools, which release the address only after the agreement reads back from LEZ, not by LEZ."
- "The consumer's action is a valueless 'workflow completed' record. No token is minted and nothing can be redeemed."
- "A reorg warning pauses consumption. After review the operator either resumes it or blocks that one agreement for good; nothing on LEZ is reversed."
- "Nothing on this Mac is private or proven."

## 8. Tests

Every test that binds a port, starts a sequencer or runs Basecamp runs outside the sandbox, with its own port base (section 3) and a scratch data folder or `--user-dir` under `$TMPDIR`. Each stops everything it started. No test writes to `run/lez`, `run/stagenet` or `run/wallets`, sends a stagenet payment, or publishes or consumes on the stagenet LEZ deployment: until phase F, stagenet's LEZ steps are tested only against the fake pilot.

- **`xmr-pilot` unit tests** (in the sandbox):
  - its state model, `lez` parts included; protocol parsing (protocol 2, the new commands, strict fields); friendly wording, the LEZ table included; the package re-check;
  - the port base: the offsets, the refused overlaps, the recorded base;
  - the relayer's and admin tool's JSON and exit codes, from fixtures built from their READMEs' examples and the phase D live fixtures: every stage of `LEZ` 7.5 maps to the lane, `can_send` and `shown_as`;
  - the create order with fake coordinator and admin programs: `AGR` before `bootstrap`; `AddressNotWithheld`, `NotConfigured`, exit 3 and `unknown`; and the address read only through `xmr-coordinator address`;
  - the dev setup sequence, its resume from each step and the one `init` retry; the stagenet `consumer-config` arguments (existing sets kept, in order); the reorg rule (one `consumer-pause`, then publish and consume refused);
  - scrubbing: no tool text, absolute path, user name or address in state, notices, error replies or the pilot's stderr; no code path reads `recipient_address` from the coordinator's record;
  - payments: a double click, reveal then pay, a kill during the transfer, a restart with an open intent; `pay` and `reveal_payment` refused for every stage but the allowed ones and without `lez_agreement_checked`;
  - the lanes and the gate at execution: a mark arriving while a consume is queued, during an exit-3 consume and during a `dropped` resend (expected: no further send, the pause first); an observer that does not answer holds the run; `status` with a foreign `VP`, and with a foreign `USED`/`ACT`; the equivocation triggers; the pause's record-ahead and bounded retries;
  - the stagenet `lez_setup` checks: the setup file's path, network and epoch; `--expect-allowed-set`; no duplicate S; skipped steps;
  - the test-base and stagenet refusals of section 3; the block probe; `cargo` resolution with `PATH=/usr/bin:/bin:/usr/sbin:/sbin`;
  - process supervision (with fake child programs): the dev sequencer stopped on `stop`, `shutdown` and end of stdin; a stagenet sequencer the pilot did not start left running; shutdown within 6.5 s with an observer that ignores its shutdown request; the `children` event; the stale sweep finds a sequencer and an orphaned LEZ CLI; the `init` retry and `reset_dev` refuse while a listener or a vouched pid is alive.
- **The fake pilot** (`basecamp/fake-pilot/xmr-pilot-fake`, selected with `XMR_PILOT_BIN`) speaks protocol 2 and scripts LEZ:
  - by default every agreement runs through to `consumed`, with `lez.agreement`, `publish` and `consume` moving through `submitted` and `included`;
  - scripted amounts:
    - 0.404 XMR (`404000000000`): `create-agreement` refused `AddressNotWithheld`;
    - 0.503 (`503000000000`): publish `refused_locally` `SetNotAllowed`, `can_send` true;
    - 0.555 (`555000000000`): publish `dropped`, then sent again, then `published`;
    - 0.777 (`777000000000`): the sequencer turns `unknown` during publish, then `ok`, and `published` reads back;
    - 0.82 (`820000000000`): consume `blocked`;
    - 0.88 (`880000000000`): SUSPECT_REORG after the package, then consumption paused;
    - 0.89 (`890000000000`): publish `AlreadyPublished` (equivocation), then consumption paused;
    - 0.606 (`606000000000`): the payment becomes uncertain, then found;
    - draft 1's 0.666 (mismatch) and 0.999999999999 (crash) stay;
  - knobs: `XMR_FAKE_LEZ=ok|down|unknown|setting_up|setup_failed|not_registered` (the deployment's state), `XMR_FAKE_LEZ_LEDGER=elsewhere` (stagenet `lez_setup` refused `SetRegisteredElsewhere`), `XMR_FAKE_LEZ_PAUSED=1`, `XMR_FAKE_MODE=dev|stagenet` (the mode it starts in);
  - **knobs at run time:** the UI framework starts Basecamp once per test file, with the environment of `nix run .#ui-tests`, so a test cannot set a knob. With `XMR_FAKE_CONTROL=<file>`, the fake re-reads that JSON file (the same knob names) every 250 ms, and a test changes the knobs by writing it;
  - its hello says `"fake": true`;
  - like draft 1's fake, it writes nothing outside its data folder and the control file.
- **Backend native tests** (`nix build .#backend-tests`): `pilot_protocol` (path resolution with `XMR_PILOT_BIN` and `XMR_PILOT_PROGRAMS`, the environment allow list, input validation, line parsing, the redaction) and the bridge's restart, timeout, `children` and shutdown-kill paths against the fake; and `fake-pilot/test_fake_pilot.py`.
- **Dev end-to-end with LEZ** (`cargo test -p xmr-pilot -- --ignored`, sandbox off, `XMR_PILOT_PORT_BASE`, `XMR_LEZ_BIN_DIR` and `XMR_PILOT_PROGRAMS` from the task, a scratch data folder whose path contains a space). It drives `xmr-pilot serve` over stdin and stdout:
  - `start`: dev setup with LEZ, all six steps read back;
  - `create`: `AGR` reads back before `bootstrap`, and `xmr-coordinator address` refuses before `lez-agreement.json` exists;
  - pay, auto-mine, attest, package verified;
  - `lez_publish` (`published`); a second `lez_publish` is refused by the pilot (the stage's `can_send` is false, section 4), and the relayer's own command run again by hand gives `already_published`, nothing sent;
  - `lez_consume` (`consumed`, `act` filled in); a second `lez_consume` is refused the same way, and the relayer's rerun gives `already_consumed`;
  - `lez_status`; `stop`; `shutdown`;
  - then: nothing listens on B to B+99, no `sequencer_service`, `monerod` or observer process of the run is left, and nothing outside the data folder, `$TMPDIR` and `.cargo-home`'s caches changed.
- **UI tests** (`nix run .#ui-tests`, the dev Basecamp, sandbox off), at 1600×900, 768×1024 and 560×1100, against the fake pilot. The pilot is chosen by `XMR_PILOT_BIN`, `XMR_ALPHA_DIR` and `XMR_FAKE_CONTROL` exported in the environment of `nix run` itself; a test file cannot choose it. Every click first scrolls its item into view. Test files that need the fake skip themselves when state lacks `"fake": true`, and the real-pilot file skips itself when it is present:
  - every header badge state, the fake badge included; Create disabled with its reason;
  - Pay: gone after "Pay from another wallet", the stagenet confirmation, "payment uncertain";
  - the lane for every scripted amount: green only for readback stages, never green under `unknown`, `blocked` red;
  - "Pre-checked here" and "Accepted by LEZ" as two lines; the consumed panel's text;
  - the stagenet "Register on LEZ" confirmation and the ledger refusal; the paused notice with its commands; "Start dev over";
  - no text item in the view holds `/Users/` or `/private/`, and no LEZ surface holds a Monero address.
  
  Then one run against the real pilot in dev mode through consume (`XMR_PILOT_BIN` unset, `XMR_PILOT_PROGRAMS` and `XMR_LEZ_BIN_DIR` from the task, a test base), with a `--user-dir` whose path contains a space if the framework honours it (otherwise the cargo end-to-end covers the space); and the tab close under `nix run .#ui-tests`: the pilot and every child gone within 10 s, nothing listening on the test block.
- **Standalone Basecamp run**: the release Basecamp 0.4.0 with `--module <install root> --user-dir $TMPDIR/…`, never the everyday profile, with a test port base and the real pilot (idle in dev mode: the release app has no inspector, so nothing presses Start). The everyday Basecamp's processes are listed (read only) before and after, and must be unchanged. It checks that:
  - the module loads, and the log has no "Failed to compile ui_qml view";
  - the pilot says hello with protocol 2 (the backend logs one line with the protocol number);
  - quitting Basecamp (SIGTERM; the release app has no inspector to close a tab) stops the pilot and every child within 10 s, and nothing is left listening on the test block or on any port a process of the run opened.
- **Phase F's first step is read only:** start in stagenet mode, check the sequencer's identity and the reads of `APP`, `CFG` and `SET`, then stop. Only after that, and with the user's go-ahead: `lez_setup` and a payment. No phase E test runs the real pilot in stagenet mode (section 3 refuses it on a test base or a temporary data folder).

## 9. Decisions in drafts 2 and 3

- **(a) Dev mode gets its own LEZ deployment.**
  - What: one per data folder, in `<data>/dev/lez`, kind `app-dev`, policy `development`, 2 s blocks, ports B+40 and B+41. Dev setup registers the dev observer set automatically, as section 4 says.
  - Reason: the whole flow, publish and consume included, then runs in minutes with no stagenet coins. It keeps draft 1's rule that the app writes in its data folder, and test runs on their own base and folder never touch `run/lez`.
  - Cost: a guest build per dev setup (the admin id is compiled in), a RISC Zero toolchain on this Mac, and phase D code changes:
    - the admin tool's kind `app-dev`. That kind takes `--root` (absolute, never under `run/`), takes only the `development` policy, accepts only ports outside 18800-18899 (and refuses 18840-18849 by name), refuses test keys as kind `dev` does, and keeps its ledger at `<root>/registered-sets.jsonl`. The port, the policy and the sequencer and wallet homes are checked against the kind and the root on every command, before anything reaches the port `deployment.json` names, not only at `init`; an app-dev root outside the temporary folders never lies inside the alpha folder. That ledger suffices because the dev keys never leave `<data>/dev`, and `reset_dev` removes both together;
    - `lez_standalone.py`: a home created for kind `app-dev` records its allowed port pair outside 18800-18899, and `setup`, `start`, `status`, `health` and `wallet-config` accept that pair (today `PORT_MIN, PORT_MAX = 18800, 18899` refuses it). `start` still refuses taken ports;
    - vouching by exact argument, not whitespace tokens, in both copies: `lez_standalone.py` `vouches_for` and `crates/xmr-lez-client/src/identity.rs` (section 2);
    - the admin tool's `consumer-config --expect-allowed-set` (section 4, stagenet setup), a compare-and-set under the tool's lock.
  - `LEZ` 7.6, 8.1, 8.2 and 8.3 and `lez/standalone/README.md` need matching text; that is for the user or the LEZ spec's owner (phase E agents do not edit other specs).
  - Alternatives: `LEZ` 8.2's one shared `dev` deployment in `run/lez/dev` on 18844-18845 (writes outside the data folder; four sets fill its allow list after four data folders; tests could not use it) / dev without LEZ (publish and consume only on stagenet, with coins and 20-minute runs).
- **(b) Stagenet runs the app's own observers and coordinator.**
  - What: in `<data>/stagenet`, set epoch 201, as draft 1 and the salvaged code do. The set is registered and allowed on the stagenet LEZ deployment, and added to C's allowed sets, by `lez_setup`: an explicit, confirmed operator action, run once (section 4).
  - Reason: the app writes only its own Monero deployment. Phase C's coordinator has no `lez_agreement_required`, so every agreement it makes is refused `AddressNotWithheld`, and `scripts/phase_c_stagenet.py` drives it. Registration is irreversible (a write-once `SET`, an append-only ledger, one of four sets), so it is never automatic on stagenet.
  - Alternatives: phase C's set in `run/stagenet` (already registered, but needs a write to its `coordinator.json`, ports outside the app's ranges, and two drivers for one deployment) / registration only from the terminal (the app would then need the set id copied out by hand).
- **(c) LEZ keys.**
  - What:
    - The admin key is used only through `xmr-lez-admin`, for: dev setup; stagenet `lez_setup`; `create-agreement` for every agreement (beneficiary: the admin account); and `consumer-pause` on SUSPECT_REORG.
    - The relayer key is used only through `xmr-lez-relayer publish` and `consume`.
    - Reads use `xmr-lez-client` in process, and no key.
    - Outside dev setup (whose `init` funds the relayer and whose last step unpauses its own consumer), unpausing, blocking, disallowing, `--emergency`, funding and stagenet deploys stay with the operator's terminal.
    - The view shows public ids, hashes and numbers, never keys, phrases, paths or tool text (section 6).
  - Reason: the same tested commands as phase D; the tools keep the wallet locks, modes and resume rules; and nothing secret crosses into the pilot or the view. Irreversible or security decisions stay outside the UI (`BASE-408`).
  - Alternatives: linking the relayer and admin crates into the pilot (same code, but a wallet hang or panic would take the supervisor down, and the tools' locks would be shared with it) / a beneficiary per agreement or the relayer as beneficiary (needs an extra account for a valueless record).
- **(d) Consume is the operator acting as the consumer.**
  - What: an explicit "Consume" once the package is published. C checks it against the agreement made before funding and writes `USED` and the valueless `ACT` record. It counts as done only when both read back with the statement hash. The operator then sees the "Workflow completed on LEZ" panel (section 6). Publish is explicit too.
  - Reason: each costs a fee, publishing and consuming are separate acts in the protocol, a pause must be visible before anyone acts (`BASE-408`), and phase F's stagenet writes wait for the user's go-ahead.
  - Alternatives: automatic publish and consume after the package (no operator step; the stagenet writes would happen unasked) / showing consume as unlocking something of value (the action is valueless by design, `ADDENDUM` 10).
- **Port base.**
  - What: one base for every port, from `XMR_PILOT_PORT_BASE`, recorded per mode.
  - Reason: tests get whole blocks that never meet the app's ranges, and the backend already forwards `XMR_*` variables.
  - Alternatives: fixed ports with a test offset in code / a `--port-base` flag (needs a backend change and a second path).
- **`reset_dev`.**
  - What: deletes all of dev at once.
  - Reason: the one-deployment-per-set rule means a dev LEZ deployment can be replaced only together with the dev observers' keys.
  - Alternatives: bumping the dev set epoch in place (rewrites observer and coordinator configurations under existing agreements).

Added in draft 3, from the reviews:

- **Two LEZ lanes and a gate at execution.**
  - What: an admin lane and a relayer lane per deployment, `status` and reads outside both, the pause at the head of the admin lane, and every publish or consume run re-checked against all five observers and `CFG` just before it starts (section 2).
  - Reason: with one FIFO lane a consume queued or resent before a SUSPECT_REORG mark could land before the pause (a false consumption).
  - Alternatives: killing a running consume when a mark arrives (rejected: the pause now runs in parallel, and C refuses a consume once `CFG` reads paused).
- **Pay at most once.**
  - What: a durable intent before every transfer, the transfer split into create and relay, "payment uncertain" until resolved, and Pay refused after "Pay from another wallet" (section 4, Payments).
  - Reason: four paths paid one agreement twice; stagenet coins are scarce.
  - Alternatives: rely on the stage check alone (it lets `External` through).
- **Tests stay off stagenet by construction.** The test-base and temporary-folder refusals of section 3, and the environment allow list.
  - Reason: only a rule kept a test from reaching the funder and the stagenet LEZ deployment.
  - Alternatives: a compile-time test build that alone honours `XMR_PILOT_BIN` (rejected: the UI tests and the installed module are one build; the visible fake badge and the allow list cover the risk).
- **Programs folder override.** `XMR_PILOT_PROGRAMS`.
  - Reason: agents and tests build only into their own `$TMPDIR` target folders; `alpha/target/release` is a copied snapshot (since R01, 12 December), so a test must name the build it tests.
  - Alternatives: a stub alpha folder of symlinks (more moving parts, and build.sh's own paths would need checking).

## 10. Research behind this design

From 9 December 2026:

- The installed and published Monero Wallet (0.2.0) offers `monero.wallet.unlock` and `monero.accounts.manage` only; `monero.wallet.send` exists only in unreleased 0.2.1. It can hold stagenet wallets. So the app pays from the alpha's own wallets, or shows the payment for the operator to make from any stagenet wallet, the Basecamp one included.
- The Basecamp wallet cannot work on a regtest chain (wallet2's fork-version check), and regtest addresses use mainnet prefixes, so dev mode never shows an address.
- A module backend runs as its own `logos_host` process without an OS sandbox; it may start processes and use loopback; closing the app's tab unloads it (SIGTERM, `aboutToUnload` within 10 seconds, then SIGKILL); its destructor may never run; children of a killed backend are orphaned.
- The view reaches the backend through Qt Remote Objects; `PROP`s are copied into the UI process, so nothing secret may be a `PROP`.

From 11 December 2026 (phase D's code, reports and evidence):

- The stagenet LEZ deployment: P `GowZnu8Z…`, C `6W3N4MVC…`, zone `0fae7f83…`, ports 18840-18841, 15 s blocks. Phase C's set `9b609612…` is registered and allowed. Consumption was opened at block 41 (`spec/evidence/phase-d-stagenet-publish-2026-12-11.json`), and agreement `8df31436…`'s package was published at block 43. That agreement can never be consumed: it has no `AGR`. The sequencer is stopped between uses.
- The admin tool fixes the root of kinds `stagenet` and `dev` at `run/lez` and their ports at 18800-18899. It accepts kind `throwaway` only under a temporary folder and only with test keys. Its set ledger is `run/lez/registered-sets.jsonl` for both real kinds (`crates/xmr-lez-admin/src/layout.rs`, `README.md`).
- With `lez_agreement_required`, the coordinator's `create` omits the address and marks its record `"address_withheld": true`. Its `address` and `bootstrap` refuse until `lez-agreement.json` exists, and the coordinator checks only that file's shape (fix.md L13). The coordinator's refusal text names an absolute path, and so does the relayer's `evidence` field.
- `xmr-lez-relayer status` shows only the latest `tx-log.jsonl` entry per op, so after a rerun the log shows `already_published`, not the send (stagenet `publish.md`).
- Publish costs about 8.6 M fee units and consume about 1.5 M. The relayer starts with 10^12 (`LEZ` 6.2; the relayer README's live check).

## Changelog

Draft 2 (11 December 2026), now that LEZ exists:

- **1:** the flow now runs to consume. There are two modes, each with its own LEZ deployment.
- **2:** adds the LEZ sequencers, the admin tool and the relayer to the process model. Adds in-process reads, CLI writes, the LEZ lane, the tools' timeouts, and the sequencers' lifetime.
- **3:** adds the LEZ programs and binaries, and the `<data>/dev/lez` tree. Lists every write outside `<data>`. Adds the port base B, the port table and the test bases.
- **4:**
  - protocol 2;
  - new commands: `lez_setup`, `lez_publish`, `lez_consume`, `lez_status`, `reset_dev`;
  - the create order of `BASE-404` with `lez_agreement_required`, and the address taken only from `xmr-coordinator address`;
  - publish and consume runs, retries and `can_send`; LEZ polling; LEZ setup for dev and stagenet; the reorg rule;
  - state's `lez` parts; the new errors (`AddressNotWithheld`, `unknown`, `SetRegisteredElsewhere` and the ledger); LEZ wording.
- **5:** new slots `lezSetup`, `lezPublish`, `lezConsume`, `lezStatus`, `resetDev`.
- **6:** the badge `LEZ: STANDALONE · ONE SEQUENCER · THIS MAC` and a state badge; the LEZ part of the environment card. The lane's Publish and Consume are now real, and green only on readback. Adds the consumed panel, and what the view may and may not show.
- **7:** "LEZ is not connected" is replaced by `LEZ` 10.1's texts.
- **8:** adds LEZ unit tests, the fake pilot's LEZ script, a dev end-to-end run with LEZ, LEZ UI checks, and a standalone Basecamp run. All tests run on test port bases, with no writes to `run/`.
- **9:** new: the decisions. Section 9 of draft 1 is now 10, with the 11 December facts added.

Draft 3 (11 December 2026), the accepted findings of `review-security` (F) and `review-feasibility` (C, H, M, L); `build-reports/phase-e-2026-12-11/plan.md` gives each decision and its reason:

- **2:**
  - two LEZ lanes, `status` outside them, the pause first, and the gate at execution (C1, F2, M8);
  - `--wait-blocks 20` on stagenet (C1); lock waits not counted as tries (F5);
  - children's stdin, stdout, stderr and environment (F4, F11);
  - vouching by exact argument and by start time (M2, F17); in-process reads bracketed by the identity check (F14);
  - a 6 s shutdown budget, the `children` event, the backend's group kills, a wider stale sweep (M6, F5).
- **3:**
  - `XMR_PILOT_PROGRAMS` (M3); resolving `cargo` and the RISC Zero paths (M4); the error card's folder wording (L8); the view's real path, `basecamp/src/qml/` (L16, rejected as a move);
  - the funder wallet's real writes, its RPC runtime folder in `<data>`, and the cargo-home and build-root writes (F7, L7, L5);
  - the environment allow list and the visible fake (F4);
  - Monero's default ports refused, the block probe, monerod's flags (F15, L13);
  - test bases and temporary folders refused for stagenet, and test bases refused outside temporary folders (F9).
- **4:**
  - hello `fake`; `funder_details`; the funder's address out of state (F4, F13);
  - `pay` and `reveal_payment` preconditions and the once-only payment with intent, relay and "payment uncertain" (F1, F10, H1);
  - `address` re-checked against step 4 before every call; no code reads `recipient_address` (H1, F10);
  - reruns and resends gated; exit 1 `error` retries; `fee` is `fee_base`; the full `status` line (C1, F2, L3);
  - polling only open steps, no identity poll during `init`, the pilot's own identity check after a relayer `unknown`, `read_at_height` (M8, L4, L14, L9);
  - `status` results accepted only with the package's statement hash (F3);
  - dev setup: `--build-root`, about 30 s, skipped steps, stop before delete on the `init` retry, the corrected failure sentence, dev's `not_after_lez_height` 100,000,000 (L5, L1, M5, F6, L12, L2);
  - stagenet setup: the setup-file checks, no duplicate S, `--expect-allowed-set` (F16, L1, F12);
  - `reset_dev` refused while anything of dev runs (M5, F6);
  - the reorg rule also covers equivocation, records its request first, and bounds its retries (M7, F8);
  - state: `pay`, `marks`, `read_at_height`; the `children` event.
- **5:** slot `revealFunder`; the backend's log redaction (F13, F11).
- **6:** the fake badge; `LEZ SETTING UP` above the sequencer states; "Show funder address"; equivocation commands; neutral stale stages under `down`; Pay's preconditions, stagenet confirmation and "payment uncertain"; clearing copied addresses (F4, L4, F13, M7, F17, F1).
- **8:** the new unit tests; the fake's new amounts, `XMR_FAKE_MODE`, `XMR_FAKE_CONTROL` and `"fake": true`; backend native tests; a data path with a space; the tab close under `ui-tests` and SIGTERM in the release app; phase F's read-only first step (L6, L10, L15, M2, M3).
- **9:** `app-dev` now also needs the `lez_standalone.py` port and vouching changes, the client's vouching change and `--expect-allowed-set` (M1, M2, F12, F16); the four draft 3 decisions.

Corrections (fix-pilot, 12 December 2026; draft 3 stays the binding draft; `build-reports/phase-e-2026-12-11/fix-pilot.md` gives each finding):

- **2:** a rerun is follow-only (not gated) only while the deployment's `tx-log.jsonl` follows the same hash (review-pilot M1).
- **2:** `children` names the LEZ CLIs while they run and the observers from their spawn (review-pilot H2, H3).
- **2:** the stale sweep also finds LEZ CLIs by the run's pid and start-time records in `<data>/<mode>/lez-clis/`; stagenet's CLIs name no folder under `<data>` (review-pilot H4).
- **3:** `alpha/target/release` exists since R01, as a copied build with `SHA256SUMS` (R01's spec error).
- **3:** the funder's wallet RPC uses `--wallet-dir run/wallets` and `open_wallet`, not `--wallet-file`, which `xmr-monero` does not support (T06).
- **4, Payments item 3:** an uncertain intent with a saved hash is never made failed on the wallet's word alone (review-pilot C1).
- **4, Trusting `status`:** another statement found by `status` for a verified agreement is a trigger of the reorg and equivocation rule (review-pilot M2).
- **4, reorg and equivocation rule:** `AlreadyPublished` and a foreign record set the equivocation mark and pause with `EQUIVOCATION` (review-pilot M3); a request recorded but never sent is sent after a restart (review-pilot M5).
- **4, state:** the LEZ part after `stop`, `port_base` and `missing` (E1 Findings 1, 2 and 6); `pilot-state.json` read fail-closed (review-pilot H1).
- **8:** the second `lez_publish` and `lez_consume` are refused by the pilot under section 4's `can_send`; `already_*` comes from the relayer's own rerun (E1's spec error 1).
- **9:** the programs folder override's reason no longer says `alpha/target/release` does not exist (R01's spec error); app-dev's port, policy and homes are checked on every command, and its root never lies inside alpha (review-tools M1, L7).

Disclaimer (12 December 2026; draft 3 stays the binding draft): **7:** the approved app disclaimer from `build-reports/phase-e-2026-12-11/PUBLISH-RULES.md` heads the limits notice and `metadata.json`'s description.
