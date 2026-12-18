# The alpha's Basecamp app, v1-alpha, and the installable 0.2.0 and 0.2.1

**Draft 4 (12 December 2026, phase G, task D01): the installable package 0.2.0.** It carries every change of section 5.1 of the phase G design (`build-reports/phase-g-installable-2026-12-12/design.md` draft 2, below `DESIGN`, with the review findings its draft 2 accepted, and spike S0's result). Where a draft 3 statement below and a **0.2.0** marked statement differ, the 0.2.0 statement governs; draft 3's text for the alpha folder and the alpha's own stagenet deployment is kept only where it still describes the developer path. The v1-alpha text as published is the tag `v1-alpha`. The file keeps its name so that links stay valid. The changelog's "Draft 4" lists each change.

**Draft 4, brought in line with the final build (13 December 2026, task D02).** Each fact below that the phase G build settled was checked against its build report and the code: the ring database and the node certificates (sections 3 and 4), the LEZ build's WAL bound and the removal of rapidsnark (sections 2, 7 and 9), and the measured macOS sizes (section 10). The changelog's "Draft 4, D02" lists each change.

**Draft 4, round 3 (13 December 2026, task D03).** Brought in line with the round-3 fixes, each checked against its build report or the code: a start during the startup sweep and the sequencer's spawn record (section 2), `XMR_PILOT_RESOURCES` (sections 3 and 5), the view's answer to a changed node certificate, the image ids and `lez.admin` in state, and `install-programs` (sections 4-6), "this computer" (sections 6 and 7), the info log cap and dev's measured growth (section 7), and the new tests (section 8). The changelog's "Draft 4, D03" lists each change.

**Draft 4, round 4 (14 December 2026, task D04).** Brought in line with the round-4 changes, each checked against the code: the test port bases (sections 3 and 8), every `start` running or resuming a LEZ setup that is not done (section 4), the fake pilot's `start` and its control file (section 8), and CI's Linux unit-test job (sections 8 and 9, D17). The changelog's "Draft 4, D04" lists each change.

**Draft 4, round 5 (14 December 2026, task D06).** Brought in line with what CI2 found on Linux and its fixes, each checked against the code: the glibc floor 2.39 and Fedora 40 (sections 7, 8 and 10), a failed LEZ setup step showing its cause (sections 2, 4, 6 and 8), and the Linux e2e driver, linux-checks.sh and the unit-tests job's logs (section 8). The changelog's "Draft 4, D06" lists each change.

**Draft 5 (17 December 2026, task DOC): the installable package 0.2.1.** It carries the changes of the 0.2.1 design (`build-reports/v0.2.1/design.md` draft 2, below `DESIGN-0.2.1`; its decisions are written `0.2.1-D1` to `0.2.1-D27` here, to keep them apart from section 9's). Where a **0.2.1** marked statement and earlier text differ, the 0.2.1 statement governs:
- node certificates are checked per node, and kernal and boldsuck by their certificate authority and host name; the stack runs while at least 3 observers can, and waiting observers join when their node is trusted (sections 3-6, 8);
- agreements are set up and closed with the observers that run (section 4);
- a busy observer answers health with what it is doing, and the timeouts are shorter (sections 2, 4, 6);
- a chain this version cannot use gets a plain message, and the sequencer line says why it is not running (sections 4, 6);
- there is no list of accepted LEZ builds: draft 4 described one, but 0.2.0 never had it (sections 3, 9);
- LEZ is built without RISC Zero's proving data (sections 3, 7, 9), and the version is 0.2.1 (section 4).

The changelog's "Draft 5" lists each change.

Draft 3 status: draft 3, 11 December 2026; corrected 12 December by fix-pilot (the changelog's "Corrections" lists each). It applies the accepted findings of the two reviews of draft 2 (`build-reports/phase-e-2026-12-11/plan.md` lists each finding, accepted or rejected, with its reason). Draft 2 replaced draft 1 (9 December), which showed the LEZ steps as not built. LEZ now exists: phase D built the attestation program P, the consumer program C, the relayer and the admin tool, and deployed them on stagenet on 11 December (`LEZ-PROGRAMS-v1-alpha.md` revision 3, below `LEZ`; `alpha/run/lez/README.md`). It builds on `OBSERVER-v1-alpha.md` revision 3 (below `OBSERVER`) and on the coordinator's `lez_agreement_required` option (`crates/xmr-coordinator/src/main.rs`). Section 9 records this draft's decisions, each with its reason and the alternatives; the changelog lists what changed. Paths below are relative to the alpha folder unless they start with `<data>`.

## 1. What the app is

`xmr_attestation_alpha` ("XMR Attestation (Alpha)") is a Basecamp 0.4.0 `ui_qml` app with a module backend (`"backend": "module"`), built with logos-module-builder c1572d8 (the builder Basecamp 0.4.0 pins). It is separate from the mock, which stays installed as `xmr_attestation_pilot`. **0.2.1:** tested in Basecamp 0.4.0 and 0.4.2. In the released 0.4.2 (17 December 2026, a scratch profile) the app's QML loads inside 0.4.2's plugin sandbox with no refusal (it imports only `QtQuick`, `QtQuick.Layouts` and `Logos.*`, and opens no OS links), the dev flow runs, and 0.2.1 installed over 0.2.0 keeps its data folder, chain and agreements. 0.4.2 serves `Logos.*` QML modules from its own design-system folder; the app ships none. Not yet tested: installing through 0.4.2's own package manager (there the package was put in place by 0.4.0's `lgpm`).

The app lets one operator run the whole flow of an agreement on this computer and watch it: start five observers, the coordinator and a LEZ sequencer; create an agreement, on LEZ first and only then at the observers; pay it; watch each observer check the payment; see the 3-of-5 attestation package verified here ("pre-checked here"); publish it on LEZ; and consume it, which writes C's valueless "workflow completed" record. Only a record read back from LEZ counts as LEZ success ("accepted by LEZ").

Two modes:

- **Dev:** a local regtest chain and the app's own dev LEZ deployment. No coins are needed, and the whole flow, publish and consume included, runs in minutes.
- **Stagenet:** public stagenet nodes, the alpha's funder wallet and the alpha's stagenet LEZ deployment (`run/lez/stagenet`).

**0.2.0.** The app is installed from the thehat catalogue as one signed package, `xmr_attestation_alpha` 0.2.0, and every program it runs is in the package (section 3, D1). It needs no alpha folder, toolchain or Python. Each mode gets its own LEZ chain in `<data>`: stagenet no longer uses the alpha's stagenet deployment but the install's own local chain (kind `app-stagenet`, D3), and its own funder wallet in `<data>/stagenet/funder` (D2). Stagenet's Monero side still uses the public stagenet nodes. The alpha's `run/lez/stagenet` deployment is never reached by an install (section 9, D3; `LEZ` 2.5).

**0.2.1.** The same package at version 0.2.1 (`metadata.json` `"version": "0.2.1"`, category `monero`, 0.2.1-D21, D23), installed from the same catalogue or as an upgrade of 0.2.0, which keeps `<data>` (`DESIGN-0.2.1` 9). Going back to 0.2.0 is not supported: 0.2.0 refuses a `setup.json` in which a node pin is missing.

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
            │            the dev LEZ sequencer (sequencer_service, started by the Rust standalone module)
            ├─ stagenet: funder monero-wallet-rpc, 5 × xmr-observer serve (public nodes, pinned TLS),
            │            the install's own stagenet LEZ sequencer (0.2.0; draft 3: the alpha's, if not running)
            ├─ xmr-coordinator   (CLI, one process per command)
            ├─ xmr-lez-admin     (CLI, one process per command; runs LEZ's wallet in the admin's wallet home)
            └─ xmr-lez-relayer   (CLI, one process per command; runs LEZ's wallet in the relayer's wallet home)
```

- The C++ backend is a thin bridge. It starts `xmr-pilot`, forwards the view's calls as commands, and publishes the supervisor's state to the view. It holds no secret and runs no Monero or LEZ logic.
- `xmr-pilot` owns every child process, polls their state, and runs the CLIs. It reuses `xmr-monero` (wallet RPC client, daemon client) and the observers', coordinator's, relayer's and admin tool's CLI contracts.
- **Reads and writes on LEZ.** The pilot reads LEZ in process with `xmr-lez-client`: the identity check of `LEZ` 8.1, the height, `APP`, `CFG`, `SET` and the relayer's balance. Reads need no key. Everything that sends a LEZ transaction, and every per-agreement status, runs a CLI: the relayer for `publish`, `consume` and `status`, the admin tool for setup, `create-agreement` and `consumer-pause`. So the app runs exactly the commands phase D tested, and the pilot never opens a LEZ wallet home itself.
- **Two LEZ lanes per deployment.** The admin lane runs `xmr-lez-admin` commands, the relayer lane runs `xmr-lez-relayer publish` and `consume`; each runs one command at a time, in the order asked, and the tools also lock each wallet home (`LEZ` 7.1). `xmr-lez-relayer status` (it takes no lock) and the in-process reads run outside both lanes. A `consumer-pause` goes to the head of the admin lane and never waits behind a relayer run. Identical queued commands are merged.
- **Gate at execution.** Every publish or consume run is checked again just before it starts, whether the operator asked for it, it is an exit-3 rerun, or a `dropped` resend: the pilot GETs `/v1/agreements/{id}` from all five observers (this also runs their recheck, `OBSERVER` 4.5) and re-reads `CFG` in process. It runs only if all five answered, none marks the agreement SUSPECT_REORG or reports `Equivocation`, and (for consume) `CFG.paused` is false. An observer that does not answer holds the run, with the reason shown. A rerun that only follows an already logged hash sends nothing and is not held; it counts as one only while the deployment's `tx-log.jsonl` still has `submitted` or `included` with the step's hash as its latest entry for that op and agreement, the entry the relayer itself resumes from (R9, K6). Otherwise (a `dropped` logged before a kill or an exit-1 `error`) the relayer may send, so the rerun is gated. **0.2.1 (her decision of 17 December 2026, `DESIGN-0.2.1` section 17):** the gate asks the observers of the agreement's `observers_in` (section 4, "Agreements with fewer than five running observers"), not all five. Every one of them must answer and none may mark the agreement, as at close; an observer outside the set is not asked, so its silence or its mark does not count. A record without `observers_in` (0.2.0 data), or with an empty one, keeps 0.2.0's rule: all five. An agreement the pilot does not hold is gated against all five. Busy observers are not skipped: the gate waits for each observer of the agreement, up to 35 s plus one observer request's bound (`observer_timeout_seconds`), so 95 s in dev and 155 s on stagenet, because since 0.2.1-D11 a slow observer may still be finishing its own attest after "attested". Its held reasons: "held: observer-4 did not answer", "held: only 3 of 4 observers are configured" (counted against the agreement's set) and, when the set has fewer than 3 members, "held: only 2 observers have the agreement". A held run is not retried by itself, as before.
- **Timeouts.** A relayer or admin command gets `(wait_blocks + 10) × block interval + 60 s` (dev blocks are 2 s, stagenet blocks 15 s); the pilot passes `--wait-blocks 20` on stagenet and the default (60) in dev. **0.2.0:** every step timeout, setup's included, derives from the deployment's own block interval (RS/RF L3); `build-programs` and its 20-minute timeout are gone, because no guest is built at run time (`install-programs` replaces it). On timeout the pilot kills the tool's process group. A transaction already sent stays in the deployment's `tx-log.jsonl`, and the next run of the same command follows its hash (`LEZ` 7.3 R9 and K6); nothing is sent twice blindly. A tool exit caused only by a busy wallet-home lock is retried and does not count as a try. **0.2.1 (0.2.1-D12, `DESIGN-0.2.1` 3.5):** the pilot writes `observer_timeout_seconds` into `coordinator.json`, 120 on stagenet and 60 in dev: the coordinator's limit for each request to one observer, which it asks in parallel (`OBSERVER` 6). The `attest` command's own timeout drops from 3,600 s to 600 s on stagenet and from 300 s to 180 s in dev. The health timeout per observer drops from 90 s to 20 s on stagenet and from 15 s to 10 s in dev, because an observer now answers health within 15 s (5 s in dev) even while it is busy (`OBSERVER` 3); a timeout still shows "not answering" and restarts nothing.
- **Children's input, output and environment.** Every child gets stdin `/dev/null`. Its stdout is piped and parsed and never logged (for `xmr-coordinator address` it is the agreement address). Its stderr goes to a 0600 log under `<data>/<mode>/secrets/logs/`, or is dropped; nothing is inherited, so no child writes on the protocol channel. Every child runs with a cleared environment plus only the variables it needs (`PATH`, `HOME`, `TMPDIR` and the tool's own; **0.2.0:** no child gets `CARGO_HOME`, since nothing is built at run time). Error replies and the pilot's own stderr are built only from the pilot's own sentences and code names, never from a tool's text. **0.2.0, round 5, the one exception (R5-D2):** a failed LEZ setup step's state detail and notice, and the pilot's stderr diagnostics of each failed attempt, end with its cause: the admin tool's exit status, stage, code name and own `detail`, plus the tail of what that try wrote to its stderr log (section 4, "LEZ setup"). All of it is scrubbed (the data, alpha and home folders, every other path, the user name, addresses), runs of 64 or more hex digits are masked, a stderr line holding a secret word (such as mnemonic, seed, password or private key) is withheld, and it is cut to length.
- **Lifetime.** `xmr-pilot` stops everything it started when it receives `shutdown`, and also when its stdin reaches end of file (the backend died; macOS has no parent-death signal). **0.2.0 on Linux:** every child also gets `PR_SET_PDEATHSIG`, so it dies with the pilot (RS M4). Long-running children run in their own process group. Observers are stopped with `POST /v1/shutdown` (an observer has no SIGTERM handler, so SIGTERM would orphan its wallet RPC); monerod with `stop_daemon`; wallet RPCs with `stop_wallet`. A stack left by a crash is found and stopped on the next start (observers by their `observer.lock` and API, wallet RPCs by the observers' own stale-process rule, monerod by its RPC port and data dir).
- **The LEZ sequencers.** Draft 3: each is started with `python3 -I lez/standalone/lez_standalone.py --bin-dir <LEZ bin> start --home <home>` and stopped with `… stop --home <home>` (SIGTERM to the process the home vouches for, `LEZ` 8.1 item 3). **0.2.0:** the pilot and the admin tool start, check and stop the sequencer through the Rust standalone module (`crates/xmr-lez-standalone`: `setup`, `start`, `health`, `status`, `stop`, `wallet-config`), with the same rules and no `python3` (D11). The sequencer runs the binaries copied into its deployment at `init` (`<data>/<mode>/lez/bin`, D12). Both modes' sequencers are the install's own: the pilot starts the mode's sequencer with the stack and stops it on `stop`, `shutdown` and the end of stdin, as dev does below (RS L7).
  - Dev: `start` starts the dev sequencer; `stop`, `shutdown` and the end of stdin stop it. One left by a crash is found through its home's `sequencer.pid` and stopped on the next start.
  - Stagenet, draft 3 (the alpha's deployment; not in 0.2.0): `start` starts the deployment's sequencer only when `lez_standalone.py status` says it is not running, and records its pid and process start time in `stagenet/pilot-state.json`. `stop` and `shutdown` stop it only if the pilot started it (also after a crash: the recorded pid, vouched for, with the same start time). A sequencer that was already running, the operator's own, is used and left running.
  - Vouching matches the home as one exact argument of the sequencer's command line (the form `lez_standalone.py start` builds), never by splitting the command line on whitespace, so homes with spaces work (`<data>` is under "Application Support").
- **In-process reads are bracketed** by the identity check of `LEZ` 8.1, before and after, with the same pid. A read whose bracket fails is discarded and sets `lez.sequencer` to `unknown`.
- **Shutdown fits one 6 s budget.** On `shutdown` or end of stdin the pilot first kills the process groups of running LEZ CLIs (their sends resume from `tx-log.jsonl`), then stops everything else in parallel, the dev sequencer included (`lez_standalone.py stop --timeout 3`), and sends SIGKILL to every child group still alive at 6.5 s. A wallet RPC with a transfer in flight is stopped only after its payment intent is marked uncertain (section 4).
- **The backend knows the children.** The pilot reports the process group ids of its long-running children in a `children` event (section 4; not secret): monerod, the observers (from their spawn, before they are ready), the sequencer it owns, and every LEZ CLI while it runs (setup's `build-programs` runs up to 20 minutes). The backend's `aboutToUnload` sends `shutdown`, waits up to 8 seconds (Basecamp allows 10), then kills the supervisor's process group and every reported group.
- **The next start sweeps** what a crash left: observers by their `observer.lock` and API, wallet RPCs by the observers' own stale-process rule, monerod by its RPC port and data dir, the dev sequencer by its `sequencer.pid` (vouched), and LEZ CLIs and their `wallet` children by their `--deployment` or `--root` argument under `<data>` and ppid 1, or by the run's record of each CLI (pid and start time, in `<data>/<mode>/lez-clis/`, written while it runs). Stagenet's CLIs name `run/lez/stagenet` or `stagenet`, not `<data>`, so only the record finds them. **0.2.0:** orphans are found by run records (pid and start time) only, never by `ppid == 1`, because on Linux systemd's user manager adopts orphans (RS M4); wallet RPCs get run records too. On Linux, process inspection reads `/proc` instead of `/bin/ps` and `lsof`, and the sequencer identity check fails closed when an fd, uid or inode cannot be read (RS M3; `LEZ` 8.1). A sequencer record whose home is not under `<data>` is ignored (RS L6).
- **0.2.0: a start during the startup sweep (Y01 F1).** A `start` the pilot accepted is never dropped. While the startup sweep runs, a `start` is accepted, also when the sweep shows `stopping`; the sweep's progress then only shows as the detail, the phase stays `starting` ("Starting…"), and the start runs when the sweep ends. A user's `stop` still refuses a `start` while it runs. Each accepted start has a number: a queued start runs only if it is the latest one accepted, and a stop leaves a start accepted after it alone, so start, stop, start ends running. A queued start that does not run (after a stop, the exit, or a data folder held by another pilot) is logged.
- **0.2.0: the sequencer's spawn record (W02 F2).** Every start of a sequencer, by the pilot or by the bundled admin tool's `init`, goes through `xmr_lez_standalone::run::start`, which writes `<home>/sequencer.spawned.json` (0600) right after the spawn: `{"pid", "start", "pgid", "uid"}`, read with system calls (`proc_pidinfo` on macOS, `/proc/<pid>/stat` and the boot id on Linux), never `ps`. If the record cannot be written, the start kills its child and fails. On a stop, a failed `init` (before its one retry and after a final failure) or a failed start, the pilot stops the process the home vouches for; when nothing vouches for it (for example when `/bin/ps` is denied), it stops the recorded process, but only while that pid still has the recorded start time, process group and owner, and the owner is this user (SIGTERM, a 0.2 s poll with the same check, then SIGKILL). A record that no longer matches is dropped and its pid is never signalled. A process that is neither vouched for nor recorded is never touched. Alpha mode's `lez_standalone.py` writes no record.

## 3. Where things live

**Programs, 0.2.0 (bundled; D1, D9, D10).** Every program ships in the package, flat in the plugin's own folder, `plugins/xmr_attestation_alpha/` beside `xmr_attestation_alpha_backend_plugin.dylib` (`.so` on Linux), which an install from the catalogue creates and an upgrade replaces as a whole:

- `xmr-pilot`, `xmr-observer`, `xmr-coordinator`, `xmr-lez-relayer`, `xmr-lez-admin` (built in Nix from `crates/`, Rust 1.94.1);
- `monerod`, `monero-wallet-rpc` and `LICENSE.monero` (the official v0.18.5.5 binaries on every platform, their sha256s checked against the signed `hashes.txt`, D13);
- `sequencer_service`, `wallet` and LEZ's licence (LEZ v0.4.1 `3478211`, the in-process build, built in Nix with LEZ's published test accounts left unfunded a RocksDB WAL cap (a 64 MiB setting, so a WAL under 80 MB) and no rapidsnark, D14; `LEZ` 8.1; **0.2.1:** also without RISC Zero's recursion programs, so a proving call returns an error, 0.2.1-D15);
- `programs/{development,stage-a}/{xmr_attest,xmr_consumer}.bin` and `programs/MANIFEST.json` (the prebuilt v2 guests, D16; `LEZ` 2.5);
- `THIRD-PARTY-NOTICES.txt`.

How they are found:

- **The backend** looks for the pilot as `XMR_PILOT_BIN`, else `$XMR_PILOT_PROGRAMS/xmr-pilot`, else `$XMR_ALPHA_DIR/target/release/xmr-pilot` (only when `XMR_ALPHA_DIR` is set), else `modulePath()/xmr-pilot` (the SDK's "directory the module's plugin file lives in"; fallback `dladdr` on a symbol of the plugin). The compiled-in default alpha folder is gone. It starts `xmr-pilot serve --data <data> --resources <plugin folder>`.
- **The pilot**, given `--resources DIR`: every program is `DIR/<name>`, the Monero folder and the LEZ bin folder are `DIR`, and the guests are `DIR/programs/<policy>`. The macOS-only Monero folder name is gone, and launchd's `PATH` is used only on macOS. It passes `--resources` (not `--alpha`) to the admin tool, and `--bin-dir DIR --copy-binaries` to its `init`.
- **Each chain runs on its own copy** of `sequencer_service` and `wallet` in `<data>/<mode>/lez/bin`, with their sha256s in `deployment.json`, so an upgrade, which replaces the plugin folder, never changes a chain's binaries (D12). Before it starts a chain's sequencer, the pilot checks both copies against the sha256s the chain recorded at `init` (`SequencerDeployment::check_binaries`) and refuses a chain whose copies differ (**0.2.1:** with the reason `binaries_changed`, section 4). **0.2.1 (0.2.1-D16):** there is no compiled-in list of accepted LEZ builds. Draft 4 said the pilot carries one (RS L2), but it was never built. RS L2 was accepted in part in 0.2.0's design, but not built; it is not in 0.2.1, and it is queued with a way to retire a vulnerable build, for when a LEZ build must be retired. So a chain made by 0.2.0 keeps running on its own 0.2.0 copies after an upgrade, and a new chain copies the package's pair.
- **Run-time mode check (RS L8).** Before the first spawn of a session, the pilot requires each bundled program to be a regular file owned by the user with no `g+w` or `o+w`; otherwise it reports it in `missing`.
- **No toolchain.** `cargo`, rzup, `build.sh`, `.cargo-home`, `python3` and the alpha folder are no longer needed or listed in `missing`; `missing` names package files, relative to the plugin folder.
- **Developer overrides (D5, RS M5).** `XMR_ALPHA_DIR`, `XMR_PILOT_PROGRAMS`, `XMR_PILOT_BIN` and `XMR_LEZ_BIN_DIR` keep working, so tests and a development tree still run. **Round 3:** `XMR_PILOT_RESOURCES` names a folder, for example a built package's extracted variant, used in place of the plugin folder: the backend looks for the pilot there (after `XMR_PILOT_BIN`, `XMR_PILOT_PROGRAMS` and `XMR_ALPHA_DIR`, before the plugin folder) and passes it as `--resources`. The real UI test runs the built package's programs this way, without a shim; it adds no power, since `XMR_PILOT_BIN` can already run any program. Any of them set makes the backend add `"override": true` and the variables' names (never their values) to `stateJson`, and the view shows the override badge (section 6). With every `XMR_*` unset the pilot's hello says `"resources": "bundled"`.

Draft 3 (the developer path through the alpha folder; superseded for installs):

**Programs.** All are in the alpha folder on this Mac (`XMR_ALPHA_DIR`, default `~/logos-standalone/XMR_Attestation_Pilot_Basecamp_Bundle/alpha`). They are not bundled into the `.lgx` (alpha, one Mac).

- `target/release/`: `xmr-pilot`, `xmr-observer`, `xmr-coordinator`, `xmr-lez-relayer`, `xmr-lez-admin`. `XMR_PILOT_PROGRAMS=<dir>` replaces this folder for all five (tests point it at their own `$CARGO_TARGET_DIR/release`). Agents never build into `alpha/target`: `target/release` holds a copy of a release build made in the agent's own target folder, with its `SHA256SUMS` (R01 made it on 12 December; later fixes copy in a new build). The backend looks for the pilot as `XMR_PILOT_BIN`, else `$XMR_PILOT_PROGRAMS/xmr-pilot`, else `target/release/xmr-pilot`.
- `tools/monero-aarch64-apple-darwin11-v0.18.5.5/`: `monerod`, `monero-wallet-rpc`.
- `lez/standalone/lez_standalone.py`, run with `/usr/bin/python3 -I`.
- LEZ's `sequencer_service` and `wallet` (the in-process build, `LEZ` 8.1). Stagenet uses its deployment's own `bin_dir` (`run/lez/bin`). Dev's `init` takes `XMR_LEZ_BIN_DIR`, default `run/lez/bin`, which it only reads, and records it as its `bin_dir`; tests always pass their own. Before each sequencer start the pilot checks both binaries against the sha256s the deployment recorded at `init` (`binaries_sha256` in its `deployment.json`).
- Dev setup only: `lez/programs/build.sh`, which needs the RISC Zero toolchain (`PLAN` "What only you can do", item 1), `.cargo-home` and `cargo`. An app started from the Dock has launchd's `PATH`, without `~/.cargo/bin`. So, when dev starts, the pilot resolves `cargo` (`$CARGO`, else `~/.cargo/bin/cargo`) and the two `~/.risc0` paths build.sh checks, lists any that are missing in `missing`, and runs the admin tool with that `cargo`'s folder first on `PATH`.

The backend checks that `xmr-pilot` exists. The pilot checks the rest when it starts a mode and names what is missing, relative to the alpha folder (`alpha_dir_ok: false`, `missing`). The view shows an error card naming the folder it looked in as `~/…` when it is under the home folder, and otherwise only as "the folder `XMR_ALPHA_DIR` names" (never a path outside the home folder). **0.2.0:** relative to the plugin folder for bundled programs; the error card names the app's package ("reinstall XMR Attestation (Alpha)") instead of "Build the alpha there", and names an override's folder as before; for `XMR_PILOT_RESOURCES` it says to point it at a built package's variant folder or unset it, naming the folder as `~/…` or as "the folder XMR_PILOT_RESOURCES names".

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
    coordinator/                  coordinator.json ("lez_agreement_required": true) and agreements/; 0.2.0: wallet-rpc.json (the ring database below)
    lez/                          the dev LEZ deployment's root (admin tool kind app-dev, section 9 (a))
      registered-sets.jsonl       this root's own set ledger
      dev/                        deployment.json, tx-log.jsonl, agreements.jsonl, evidence/, programs/
      secrets/dev/                sequencer/ (the dev LEZ chain; 0.2.0: also sequencer.spawned.json, section 2), admin-wallet/, relayer-wallet/, *.first-run.txt
      bin/                        0.2.0: the copied sequencer_service and wallet (D12)
    secrets/ringdb/               0.2.0: every wallet RPC's --shared-ringdb-dir (RS L1)
  stagenet/                       0700
    pilot-state.json, setup.json, secrets/, observers/, coordinator/   (as dev, without chain, payer and lez)
    funder/                       0.2.0: the install's funder wallet (D2)
    node-pins-accepted.json       0.2.0: node certificates the user accepted (section 4, "Node certificates")
    setup.json                    0.2.1: node_pins may lack a node that waited at the first setup; node_trust {"kernal":"ca","boldsuck":"ca"} (section 4)
    secrets/                      0.2.0: also holds the funder's random password, 0600
    secrets/ringdb/               0.2.0: as dev
    lez/                          0.2.0: the install's own stagenet LEZ deployment's root (kind app-stagenet, D3)
      registered-sets.jsonl, stagenet/, secrets/stagenet/, bin/   (as dev's lez/)
```

**0.2.0: nothing is written outside `<data>` (D4).** The app writes nothing in the plugin folder, because an upgrade replaces it (catalogue F17), and nothing elsewhere: the funder wallet, the stagenet LEZ deployment and the wallet RPCs' ring database all live under `<data>`, and no build root or cargo cache exists. Every key stays in `<data>`: the observer keys, the coordinator's agreement wallets, the payer and funder wallets with their passwords, the LEZ admin wallet (the admin, P-header and C-header keys), the relayer wallet and the sequencer homes. **After an uninstall `<data>`, its keys and any stagenet coins in its wallets stay** (RS L7); the README says where `<data>` is. The headless end-to-end test (section 8, T6) fails if any file appears outside `--data`.

**0.2.0: the ring database (RS L1).** Every `monero-wallet-rpc` the app starts in a mode gets `--shared-ringdb-dir <data>/<mode>/secrets/ringdb` (mode 0700). That covers the payer (dev) or the funder (stagenet), the five observers' and the coordinator's. So up to seven wallet RPCs share one LMDB folder, which is what Monero's shared ring database is for, and none uses `~/.shared-ringdb`.
- The pilot starts the payer and the funder itself (`WalletRpc::start_with`).
- It passes the folder to each observer as `xmr-observer serve --data <data>/<mode>/observers/observer-N --ringdb-dir <data>/<mode>/secrets/ringdb`.
- It passes the folder to the coordinator in `<data>/<mode>/coordinator/wallet-rpc.json`, `{"shared_ringdb_dir": "<absolute path>"}`. The file is mode 0600 and written at every start. The coordinator refuses a file that is not exactly one absolute string under that key, before anything starts.
- An observer or coordinator started by hand without them uses `wallets/ringdb` inside its own data folder.

On stagenet, wallet2 adds its own `stagenet/` subfolder, so the files sit in `<data>/stagenet/secrets/ringdb/stagenet/`. A live run with all seven wallet RPCs is T6's.

**Draft 3 (the alpha's developer path): outside `<data>` the app writes only:**

- stagenet: the funder wallet `run/wallets/funder`. Its wallet RPC is started with `--wallet-dir run/wallets` and opens the wallet with `open_wallet` (not `--wallet-file`: `xmr-monero` has no such start, and wallet-rpc v0.18 refuses `--wallet-file` beside `--wallet-dir` and would need the password at start). Its runtime files (RPC login, TLS key and certificate) are in `<data>/stagenet/secrets/funder-rpc/`, not in `run/wallets` (`xmr-monero`'s `WalletRpc::start_in` with a runtime folder; without one the files stay in the wallet folder, so the observers are unchanged). It stays open while the stagenet stack runs, to show the balance, so its cache file is rewritten at each store;
- stagenet LEZ, only through the admin tool, the relayer and the sequencer: `run/lez/stagenet/` (`tx-log.jsonl`, `agreements.jsonl`, `evidence/`), the wallet homes and the sequencer home under `run/lez/secrets/stagenet/`, and one line of the ledger `run/lez/registered-sets.jsonl` at stagenet LEZ setup;
- dev LEZ setup: the admin tool's build root, `--build-root $TMPDIR/xmr-pilot-build-<instance>/src`, whose parent the pilot deletes after the build; and cargo's caches in `.cargo-home` (`.package-cache`, `.global-cache`), which cargo writes even offline.

State never holds an absolute path (section 4), so none of these paths reach the view.

**Ports.** Every port of a run comes from one port base B: `XMR_PILOT_PORT_BASE` in the pilot's environment, default 18700. The backend passes on only `XMR_ALPHA_DIR`, `XMR_PILOT_PORT_BASE`, `XMR_LEZ_BIN_DIR`, `XMR_PILOT_PROGRAMS`, `XMR_PILOT_BIN`, `XMR_PILOT_RESOURCES` (round 3) and `XMR_FAKE_*`; no other `XMR_*` variable. A pilot named by `XMR_PILOT_BIN` that says `"fake": true` in its hello is shown as fake (section 6).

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
| B+90, B+91 | 0.2.0: the install's stagenet LEZ sequencer: RPC, ops (D3) |

- With the default base, dev uses 18700-18759 and stagenet 18760-18799, as in draft 1. That is clear of the regtest harness (18500-18599), the stagenet scripts (18661-18688), the LEZ tools (18800-18899) and the funder tool (38188).
- The stagenet LEZ sequencer is the deployment's own, 127.0.0.1:18840 and 18841 (`LEZ` 8.1). The base does not move it. **0.2.0:** the install's stagenet sequencer is on B+90 and B+91, so with the default base stagenet uses 18760-18799 and 18790-18791 lies inside it; 18840-18849 is never used by an install.
- **0.2.0:** the pilot also takes the base as `serve --port-base B`, which takes the place of `XMR_PILOT_PORT_BASE` when given; the same checks apply.
- B is a decimal from 1024 to 65436. The pilot refuses a base whose block, B to B+99, overlaps 18500-18599, 18661-18688, 18800-18899, 38188, 47900-47999 (the observers' socket tests), or Monero's default ports 18080-18083, 28080-28083 and 38080-38083.
- Before a mode starts, the pilot probes every port of the mode's part of the block. A taken port refuses the start with the port's use ("port 18721, observer-1's API, is in use"); the pilot never stops a process it cannot prove its own. This also keeps a second app instance, or a second data folder on the same base, from starting a second stack on the same ports.
- monerod runs with `--no-zmq`, `--p2p-bind-ip 127.0.0.1` and `--offline` (as the salvaged code does), so it listens only on B+0 and B+1.
- **Test runs** use a base from 19000 to 21900, in steps of 100, given by their task: one block per run, so a test never collides with the app's own ranges or with another test. Only the app's own runs use the default.
- **Keeping tests off stagenet.** A temporary folder below is one under `$TMPDIR`, `/tmp`, `/private/tmp`, `/var/folders` or `/private/var/folders`. The pilot refuses `set_mode stagenet` (and a stagenet `start`) when the base is not 18700 or when `--data` lies in a temporary folder. It refuses a base from 19000 to 19999 when `--data` lies outside a temporary folder, so a stray `XMR_PILOT_PORT_BASE` in that range can never become a real profile's recorded base. The test bases from 20000 to 21900 are outside this refusal (`crates/xmr-pilot/src/layout.rs`, `TEST_BASES`).
- A mode records its base in `setup.json` at its first start. The pilot refuses to start that mode with another base ("this mode was set up with port base N"), because the dev LEZ deployment holds its ports.

## 4. Protocol between the backend and `xmr-pilot`

`xmr-pilot serve --data <dir> --alpha <alpha dir>` (**0.2.0:** `xmr-pilot serve --data <dir> --resources <plugin folder> [--port-base B]`; `--alpha` stays as a developer override and the two are exclusive) reads commands on stdin and writes JSON lines on stdout; diagnostics go to stderr (no secrets, no addresses). Every line is one JSON object.

**Hello.** First stdout line: `{"event":"hello","protocol":2,"version":"0.2.0","fake":false}`. The backend refuses any other protocol number. Draft 1's protocol was 1. The fake pilot says `"fake": true`, and the backend copies the flag into `stateJson` as `"fake": true`.

**0.2.0 hello.** `{"event":"hello","protocol":2,"version":"0.2.0","fake":false,"package_version":"0.2.0","platform":"darwin-arm64","resources":"bundled"}`. `package_version` is the Basecamp package's version (`metadata.json`), `platform` the package variant's name (`darwin-arm64`, `linux-x86_64`, `linux-aarch64`), and `resources` is `bundled` when the programs are the package's own and `override` when a developer override chose them (D5). The protocol number stays 2: the new fields are additions.

**0.2.1:** `version` and `package_version` are `"0.2.1"`; nothing else in the hello changes, and the protocol stays 2. The backend logs one line for it, `xmr-pilot said hello: protocol 2, version 0.2.1, package 0.2.1, platform darwin-arm64, resources bundled` (0.2.1-D24). It reads `package_version`, `platform` and `resources` as optional strings, capped in length and limited to `[0-9a-z.-]`, and logs a bad value as `?`.

**Commands** (backend → pilot): `{"id":"<string>","cmd":"<name>",...}`. Every command gets exactly one reply: `{"id":"<same>","ok":true,"result":{...}}` or `{"id":"<same>","ok":false,"error":"<short sentence>"}`. Commands that start long work reply once the work is accepted, not when it ends; progress shows in state.

| Command | Fields | Effect |
|---|---|---|
| `status` | | Replies with the current state (as in the `state` event). |
| `set_mode` | `mode`: `"dev"` or `"stagenet"` | Only while the stack is stopped. |
| `start` | | Sets up the mode's environment on first use: observer keys, the set, configurations (the coordinator's with `lez_agreement_required`), node pins for stagenet, and in dev the dev LEZ deployment ("LEZ setup" below). Then starts the stack and the mode's sequencer. A failed LEZ setup leaves the Monero side running, with `lez.ready` false. **0.2.1, stagenet:** each node's certificate is checked on its own, and the stack starts with the observers whose two nodes pass, when at least 3 can run ("Node certificates" below). **0.2.1:** a chain this version cannot use starts nothing on the LEZ side ("A chain this version cannot use" below). |
| `stop` | | Stops the stack (agreements stay on disk) and the sequencer as section 2 says. |
| `create` | `amount_atomic`: decimal string | Creates an agreement in the create order below. Refused unless `lez.ready`. |
| `pay` | `agreement_id` | Dev: the payer pays the exact amount. Stagenet: the funder pays it, if its unlocked balance covers it. Preconditions and the once-only rule: "Payments" below. |
| `reveal_payment` | `agreement_id` | Stagenet only. Reply `result`: `{address, amount_xmr, amount_atomic, uri, qr: {size, rows: [string of "0"/"1"]}}`. Never part of state, never logged. Dev mode refuses: its addresses use mainnet prefixes. Preconditions: "Payments" below. |
| `funder_details` | | Stagenet only. Reply `result`: `{address}`, the funder's own address, so the operator can fund it. Never part of state, never logged. **0.2.0:** `{address, balance}`, the install's own funder (D2); the address goes through the stagenet address parse and the command is refused in dev, where no funder exists (RS L4). |
| `mine` | `blocks`: 1-100 | Dev only: mines to the payer. |
| `set_auto_mine` | `on`: bool | Dev only (default on): while an agreement waits for its payment or confirmations, mine one block every 2 seconds. |
| `check_observers` | | Asks every observer's health now (stagenet: includes the cross-check nodes). |
| `close` | `agreement_id` | Closes the agreement at every observer (deletes their view keys and wallets). It changes nothing on LEZ. |
| `lez_setup` | | Dev: runs or resumes the dev LEZ setup (normally part of the first `start`). Stagenet: registers this mode's observer set on the stagenet deployment, once, on the operator's request. Needs the stack running, and on stagenet `lez.sequencer` `ok`. **0.2.0:** in both modes it runs or resumes the mode's own LEZ setup ("LEZ setup" below), which every `start` of the mode also runs or resumes by itself until it is done, a failed setup too (Q2). |
| `lez_publish` | `agreement_id` | Publishes the agreement's package. Only when `package.verified`, `lez.ready`, the publish stage's `can_send`, and the agreement has no SUSPECT_REORG or equivocation mark; checked again at execution (section 2). |
| `lez_consume` | `agreement_id` | Consumes it: C's action. Only when the publish stage is `published` or `already_published` with the package's statement hash, the consume stage's `can_send`, consumption is not paused (`lez.consumer.paused` false), and no SUSPECT_REORG or equivocation mark; checked again at execution (section 2). |
| `lez_status` | `agreement_id` (optional) | Reads LEZ now. With an id: that agreement (`xmr-lez-relayer --deployment <dir> status --app-id xmr-attestation-pilot-alpha --agreement-id <hex>`). Without: the deployment (identity, height, `APP`, `CFG`, `SET`, balances). Reply `result`: the `lez` object it refreshed, as in state. |
| `reset_dev` | | Dev only, while the stack is stopped: deletes `<data>/dev` as a whole (chain, payer, observers, coordinator, the dev LEZ deployment and its ledger). The next `start` sets dev up again with new keys. First it runs the stale sweep (section 2) and `lez_standalone.py stop --home` for the dev sequencer; it refuses, deleting nothing, while any process tied to `<data>/dev` is alive (a vouched pid, a held lock) or anything listens on B to B+99, and names the problem. |
| `shutdown` | | Stops the stack and exits. |
| `accept_node_pin` | `node`: a node name; `fingerprint`: 64 hex | **0.2.0, stagenet:** the answer to a shown certificate mismatch ("Node certificates" below). Taken only when it names exactly the certificate the pilot showed for that node in this session. Reply `result`: `{node, fingerprint}`. **0.2.1:** while the stack of that mode runs, an ok answer also starts the observers that were waiting for that node and whose two nodes now pass (0.2.1-D4). |

**0.2.0: node certificates (RS L5).** The pilot ships the SHA-256 fingerprints of the five stagenet nodes' TLS certificates, from the check of 9 December 2026 (`crates/xmr-pilot/src/pins.rs`). No certificate is pinned on first use.
- **A new stagenet setup** fetches each node's certificate in turn, before the node is used, with `xmr-observer tls-fingerprint`, which only reads the certificate.
  - A certificate equal to the shipped one, or to one the user accepted, is pinned silently.
  - Any other certificate stops the setup at that node. The pilot emits `{"event":"node_pin_mismatch","mode":…,"node":…,"host":"H:P","expected":HEX|null,"got":HEX}` and a warning notice. It fetches no further node and writes no `setup.json`, so nothing is pinned.
- **A loaded `setup.json`: at every stagenet start** each node's certificate is fetched again, all five at once, before any node is used (`pins::recheck`, VB2-1). The shipped certificate or one the user accepted is pinned silently, and `setup.json` is rewritten when a pin changed. Any other certificate stops the start with `node_pin_mismatch`, and nothing is written; its `expected` is the recorded pin, or the shipped value when the node still shows a recorded pin that is neither shipped nor accepted (a pin an earlier version took on first use). A node that cannot be reached keeps its recorded pin, so the start gains no new way to fail; as before, a recorded pin that is neither shipped nor accepted stops the start, with "Start again when the node can be reached."
- **An accepted certificate** (`accept_node_pin`) is recorded in `<data>/stagenet/node-pins-accepted.json`, and the next start pins it.
- Dev has no node pins.

**0.2.1: node certificates, per node (0.2.1-D1 to D4, D7 to D10).** Where it differs from the 0.2.0 text above, this governs.
- **Two ways to check.** kernal (`stagenet.xmr.kernal.eu`) and boldsuck (`xmr-lux.boldsuck.org`) are checked by their certificate authority and host name. `xmr-observer tls-verify HOST:PORT --roots kernal|boldsuck` makes one TLS handshake that checks the chain against a root set compiled into the programs, the validity dates and the host name. kernal's set is Mozilla's (`webpki-roots`); boldsuck's is CAcert's class 1 and class 3 roots, which boldsuck's certificate chains to. It prints one line, `{"valid":true|false,"fingerprint":HEX,"reason":null|"unknown_issuer"|"not_valid_for_name"|"expired"|"…"}`. The three monerodevs nodes, which make their own certificates, are pinned as in 0.2.0, with `tls-fingerprint`.
- **A node passes** when it shows its shipped certificate (`pins.rs`; kernal's and boldsuck's shipped pins are kept as a second way to pass), a certificate the user accepted (`node-pins-accepted.json`), or, for kernal and boldsuck, a certificate valid for its host under its roots. A pin recorded only in `setup.json` never passes on its own, as in 0.2.0.
  - A pinned node that cannot be reached passes when its recorded pin is shipped or accepted, as in 0.2.0.
  - kernal or boldsuck that cannot be reached passes too. With a recorded pin that is shipped or accepted it runs in pin mode for this run, like a monerodevs node, so the run never depends on the CA check of a node it did not reach; without one it runs in CA mode, because nothing uses the node before verifying it.
  - Any other node **waits**: the pilot sends `node_pin_mismatch` for it (one event per waiting node) and pins nothing for it. For kernal and boldsuck the pilot's warning notice says why the CA check refused it ("…its certificate authority refuses it (not valid for H)"; or expired, or unknown issuer). The event itself carries no reason in 0.2.1, so the view's question for a CA node reads as for a pinned node (section 6).
- **Observers.** Observer i runs when both nodes of its pair (main, cross-check) pass, and the stack starts when at least 3 of the 5 can run. With fewer, the start stops with one message that names every waiting node and the observers it holds: "Only 2 of 5 observers can run: the certificate of boldsuck changed (observers 1, 3 and 4 use it). Answer the question below, then start again." Every pair holds one monerodevs node, and a unit test keeps it so: a certificate that an authority issued wrongly can then move at most observers 4 and 5, fewer than the threshold.
- **The coordinator's and the funder's nodes.** Each takes the first passing node in its order whose wallet connections from this computer stay at most 3:
  - coordinator: kernal, boldsuck, monerodevs-1, monerodevs-3, monerodevs-2;
  - funder: monerodevs-3, boldsuck, monerodevs-1, kernal, monerodevs-2.

  The coordinator picks first, and the pilot's own reads use its node. Each prefers a node whose certificate was seen at this start, and takes one that could not be reached only when no reached node fits; so with kernal down at the start, the coordinator runs on boldsuck. Both are chosen at each start and stay for the run. With no node for the funder, the funder is "unavailable" and the stack still runs.
- **Every wallet RPC keeps a pin.** `monero-wallet-rpc` v0.18.5.5 checks no host name with `--daemon-ssl-ca-certificates`, so no wallet RPC gets a CA file. Each is pinned to the certificate that passed the CA check at its start: the funder's from the pilot's check, the observers' and the coordinator's from their own (`OBSERVER` 4.1).
- **`setup.json` keeps 0.2.0's shape (0.2.1-D10).** `node_pins` has one entry per node that passed at some start (for kernal and boldsuck, the last certificate seen), and may lack a node that waited at the first setup. A new `node_trust` map holds `{"kernal":"ca","boldsuck":"ca"}`. A 0.2.0 file loads unchanged. A recorded pin is context for a question, never a reason to pass.
- **Joining while running (0.2.1-D4).** When the user trusts a waiting node's certificate while the stack of that mode runs, the pilot checks that node again, updates `setup.json`, writes `observer.json` for each observer whose two nodes now pass, and starts them. It never clears the other waiting nodes' questions. The coordinator's and funder's nodes stay as chosen. When the stack is not running, the next start uses the answer.

**The answer, in the view (R3-D3).** The backend parses `node_pin_mismatch` strictly (any bad field drops the event), keeps the waiting certificates (the newest per node, at most 16) and adds them to `stateJson` as `"node_pins": [{mode, node, host, expected, got}]` (section 5). The view then shows the warning "A stagenet node's certificate changed" (section 6): the node and its host, the pinned fingerprint and the new one, and that this may be a routine renewal or an attack. Only the user's explicit confirmation sends `accept_node_pin` with exactly the certificate the pilot showed; nothing is ever accepted automatically. The backend drops a question on the reply to its answer, when a stack of that mode runs, and when the pilot stops or says hello again (the pilot keeps the question in memory only). On an ok reply the backend's notice reads "The new certificate of the stagenet node N is trusted now. Start the stack again: the next start pins it." The fingerprint labelled "pinned" is the event's `expected`: the shipped one at a new setup, the recorded pin at a later start.

**0.2.1 (0.2.1-D1, D4).** The backend keeps one question per (mode, node): a new mismatch replaces only that node's question, still at most 16 in all. A stack of that mode running no longer drops them, because its waiting observers need the answer while it runs. A `start` still drops the mode's questions, since it checks every node again, and so do the reply to an answer and a new hello. On an ok reply while that mode's stack runs, the notice reads "The new certificate of the stagenet node N is trusted. The observers that waited only for it start now." (an observer that also waits for another node keeps waiting; the pilot's own notice names the observers that started); while it is stopped, "The new certificate of the stagenet node N is trusted. The next start uses it."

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

**0.2.1: agreements with fewer than five running observers (0.2.1-D3).** An agreement is set up with, and closed at, the observers that run.
- **`observers_in`.** The pilot's agreement record gains `observers_in`, the observers that accepted the bootstrap. A record without it (0.2.0 data) means all five, because 0.2.0 reached `bootstrapped` only with five.
- **Bootstrap** is done when at least 3 observers have accepted it and every running observer has answered or timed out once, with the detail "4 of 5 observers have the agreement (observer-2 is waiting); pay it…". Until the candidate is posted, each later pass posts the bootstrap again to running observers that lack it, and their oks join `observers_in`. A late bootstrap is safe, because the restore height is fixed when the agreement is made.
- **A refused bootstrap (her decision of 17 December 2026, `DESIGN-0.2.1` section 17).** In the first pass, which is every pass before the agreement is `bootstrapped` (while fewer than 3 have taken it), a `rejected …` answer still fails the agreement, as in 0.2.0, however many others accepted, with 0.2.0's red alert "The agreement cannot reach five observers: refused by observer-2 (AgreementConflict)." In a later pass (the merge passes above, from `bootstrapped` until the candidate is posted, possibly after payment) a refusal does not fail it: that observer is never merged into `observers_in`, is recorded in the agreement's `refused_later` (`pilot-state.json`), is not asked again for this agreement (`xmr-coordinator bootstrap --skip observer-N`, `OBSERVER` 6), and a red alert, also raised as a notice, names it: "observer-2 refused the agreement (AgreementConflict); it is left out of this agreement and not asked again, and the agreement carries on with the observers that took it". The other observers' oks of that pass still merge in. Its row reads "refused (AgreementConflict)", and while the agreement is `bootstrapped` its detail names it: "4 of 5 observers have the agreement (observer-2 refused it); pay it".
- **Candidate.** `candidate_posted` is set once at least 3 observers of `observers_in` have accepted the candidate, and the confirming step waits only for that.
- **Candidate and attest** ask only the observers of `observers_in`. The coordinator keeps its bootstrap results across runs (once ok, an observer stays ok), and `attest` first posts the candidate again to any of them without an accepted one (`OBSERVER` 6). The pilot raises no alert for an observer outside `observers_in`.
- **Close** is done when every observer of `observers_in` has closed the agreement (a 404 counts, as before). One that waits keeps it "closing", with "closed at 3 of 4; observer-2 closes it when it runs". The close asks the observers in parallel.
- **Below 3 running,** an agreement that is already set up waits ("waiting: only 2 observers run") instead of failing.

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

1. `init --kind app-dev --port B+40 --block-interval 2s --policy development --bin-dir <LEZ bin>`. It creates the admin and relayer accounts in their wallet homes, starts the sequencer, sweeps LEZ's published test accounts and funds the relayer with 10^12 (`LEZ` 8.2 step 1). **0.2.0:** `--bin-dir <resources> --copy-binaries`; `deployment.json` records `"programs_abi": "v2"` and `"lez_version": "0.4.1-3478211"`; the sweep refuses a beaten race (`InitIncomplete`, `LEZ` 8.2).
2. Draft 3: `build-programs --build-root $TMPDIR/xmr-pilot-build-<instance>/src`: both guests, with this deployment's admin compiled in. About 30 s; the build root is new each time, so every build is cold (phase D measured 29.5 s cold). The pilot deletes the build root's parent afterwards. **0.2.0:** `install-programs --from <resources>/programs/development`. It checks each prebuilt `.bin` against `MANIFEST.json` (sha256) and against the image ids compiled into the admin tool, checks the v2 mark and its policy byte, and records the programs as `build-programs` did (`LEZ` 7.6). No compiler runs, and setup takes about 40 s from Start to ready (I; E2 measured 68.5 s with a 27-29 s guest build).
3. `deploy --immutable`.
4. `register-set --observers <data>/dev/setup.json`, then `allow-set --app-id xmr-attestation-pilot-alpha --set-id S`.
5. `consumer-config --app-id xmr-attestation-pilot-alpha --allowed-set S --min-threshold 3 --max-amount 10000000000000`, then `consumer-unpause --app-id xmr-attestation-pilot-alpha --reason "dev setup"`.
6. `show`, once (its output goes to the dev deployment's own `evidence/`).

Each step must read back (exit 0) before the next, and a step whose readback already holds is skipped (on a resume or rerun). Exit 3 reruns the step. Any other exit stops setup with `lez.setup.phase: "failed"`, the step and its code name; `lez_setup` (**0.2.0:** or the mode's next `start`) resumes from that step. A failed `init` leaves its deployment unusable (`InitIncomplete`): the pilot runs `lez_standalone.py stop --home <data>/dev/lez/secrets/dev/sequencer`, requires B+40 and B+41 to be free, and only then deletes `dev/lez/dev` and `dev/lez/secrets/dev` and runs `init` once more. If the ports are not free and nothing vouches for the listener, it deletes nothing and names the problem. A second failure, and any failure that needs a new `init` after `register-set` has written its ledger line, needs `reset_dev`.

**0.2.0, round 5: a failure shows its cause (R5-D2; `crates/xmr-pilot/src/lez_setup.rs`).**

- **The cause of one attempt.** `xmr-lez-admin <command> exited N` (or `timed out`, or `was ended by a signal`); then its stage and code name (`, refused_locally NotBuilt`), unless the stage is a bare `error`, and the sequencer's state when the tool found it `down` or `unknown`; then `: <the tool's own detail>`, cut to 170 characters, or in brackets why its reply could not be read; then `; stderr: <tail>`. The tail is what this try appended to `<data>/<mode>/secrets/logs/xmr-lez-admin.log` (at most its last 4 KiB): terminal escapes removed, each line scrubbed, a line holding a secret word withheld as `(a line withheld)`, and the last three non-empty lines joined with ` | ` and cut to 150 characters. A tool that does not start gives `xmr-lez-admin did not start (<the error>)`, and a step still open after its reruns gives the pilot's own sentence. Hex runs of 64 or more digits become `<hex>`, and the whole cause is scrubbed and at most 240 characters (section 2).
- **Diag.** Each failed or stuck attempt is diagged at once: `LEZ setup: the <mode> <command> attempt failed: <cause>`. Before the `init` retry and after a failed `init`, a sequencer home that was never set up is diagged as `no sequencer to stop (its home was never set up)`, not as a failed stop.
- **Detail and notice.** A failed step's detail ends with its causes: `(cause: …)` after one failed attempt, `(cause, the same in each of N attempts: …)` when the first and the last cause are the same, or else `(first cause: …; last cause, attempt N: …)`. That covers "init failed twice", the `init` retry that cannot clear the failed one, a refused, reverted or unknown step, `SetRegisteredElsewhere`, and a step stuck after an earlier failed attempt ("<command> did not finish"); a step stuck at its first failed attempt has that cause as its whole detail. The notice is `LEZ setup stopped: <detail>.`, cut at 240 characters, so it keeps the start of the causes; the state detail keeps them whole.
- **Kept across runs.** `pilot-state.json`'s `lez_setup` gains `causes`, `{"step", "first", "last", "attempts"}`. The first cause stays while the same step keeps failing, across runs too; the last is replaced at each failure; the record is dropped when that step reads back. A file without it, or with one that cannot be read, has none.
- **0.2.1: the per-attempt line keeps a long cause (`DESIGN-0.2.1` 6.3).** The diag `LEZ setup: the <mode> <command> attempt failed: <cause>` is capped at 2,000 characters, still scrubbed and on one line. Every other diag line keeps the 240-character cap.

**0.2.1: a chain this version cannot use (0.2.1-D17, D18).** Before the pilot starts a mode's sequencer or runs its setup, it checks the mode's chain (`lez_setup::chain_compat`). The chain is from an earlier, pre-release version when any of these holds:
1. its `deployment.json` has no `programs_abi: "v2"`;
2. its `bin_dir` is missing, relative, or not the deployment's own `<data>/<mode>/lez/bin`, compared as the same folder: by device and inode when both exist, by canonical path when neither does, and as different when only one does;
3. the mode's raw `lez_setup` record in `pilot-state.json` names the old step `build-programs`.

The `format` string cannot tell the versions apart: both write `xmr-lez-deployment/v1-alpha`. Rules 1 and 2 need a readable `deployment.json`; without one they leave the chain to the setup as before. Rule 3 applies only when a `deployment.json` exists (readable or not), and the pilot reads the raw record before it saves the mode's setup progress, which would rewrite the old name. With no chain at all (no `deployment.json`, no deployment folder, no secrets folder), a stored setup record with any step done belongs to a chain that is gone: the pilot replaces it with a clean record, with the diag "the dev LEZ setup record named steps of a chain that is gone: the setup starts afresh", and the setup runs (a record with nothing done, such as a first `init` that failed, is kept with its one retry).
- **A moved data folder (known limitation).** `deployment.json` and the sequencer's home record absolute paths, and the admin tool refuses a deployment whose homes are not its own. So `<data>` moved, copied or restored to another path fails rule 2 and reads as a chain from an earlier version. 0.2.0 refused it too. Dev: **Start dev over**. Stagenet: move the folder back.
- **Dev:** nothing starts on the LEZ side and no setup runs. `lez.setup.phase` and `lez.sequencer_reason` are `older_version`, and the notice says "This Dev chain was made by an earlier version of the app. Press Start dev over to make a new one (Dev holds test data only)." The Monero side runs. `reset_dev` then sets up a new chain on the package's LEZ programs.
- **Stagenet:** the same check. The notice says "This stagenet chain was made by an earlier version of the app. The app does not delete stagenet chains, which hold keys and may hold coins; see the README, 'A stagenet chain from an earlier version'." No button is offered. No 0.2.x install should have one: the alpha's pre-release stagenet chain lived outside `<data>`.
- **Changed binaries are not "older".** A chain whose copied binaries differ from its recorded sha256s is refused by `check_binaries`, as before, with the reason `binaries_changed`.

The dev coordinator's agreements carry `not_after_lez_height` 100,000,000, as on stagenet, and the dev observers' `max_not_after_lez_height` equals it.

**Stagenet, 0.2.0 (D3, Q2).** At the first stagenet `start`, after the observers' keys and set exist, the pilot sets up the install's own stagenet LEZ chain with the same six steps as dev, each `xmr-lez-admin <command> --deployment stagenet --root <data>/stagenet/lez …`:

1. `init --kind app-stagenet --port B+90 --block-interval 15s --policy stage-a --bin-dir <resources> --copy-binaries`;
2. `install-programs --from <resources>/programs/stage-a`;
3. `deploy --immutable`;
4. `register-set --observers <data>/stagenet/setup.json`, then `allow-set`;
5. `consumer-config` (as dev), then `consumer-unpause --reason "stagenet setup"`;
6. `show`.

The rules of dev's setup apply (readback before the next step, skipped steps, resume with `lez_setup`, the one `init` retry). On 15 s blocks it takes about 4 to 5 minutes, and the view says so; each step's timeout derives from the block interval (RF L3). The chain is local and costs no coins, so it needs no confirmation. The stagenet observer set of 0.2.0 is new, with set epoch 202: a 0.1.0 `setup.json` (epoch 201) is not reused (RS L6). The draft 3 text below, which registers the set on the alpha's stagenet deployment, describes the developer path of 0.1.0 only; 0.2.0 has no path to that deployment (Q3).

Draft 3, stagenet, on `lez_setup` only, with `--deployment stagenet` (the tool's root is `run/lez`). Before step 1 the pilot checks that the observers file is `<data>/stagenet/setup.json`, that its network is stagenet and that its set epoch is 201; a step whose readback already holds is skipped.

1. `register-set --observers <data>/stagenet/setup.json`. The tool writes the ledger line before it sends (`ledger`: `before_send` or `already_listed`). `SetRegisteredElsewhere` stops setup: this set is registered on another zone, and only a new `set_epoch`, which means new stagenet observers, gets past it.
2. `allow-set --app-id xmr-attestation-pilot-alpha --set-id S`. Refused with `AllowListFull` once the app has four sets.
3. `consumer-config --app-id xmr-attestation-pilot-alpha --expect-allowed-set <the list read>`, with `--allowed-set` for every set `CFG` allows now, in its order, then S (never S twice), and with `CFG`'s own `--min-threshold` and `--max-amount`. It adds S, changes nothing else and keeps the pause flag (`LEZ` 7.6). `--expect-allowed-set` is a compare-and-set: the admin tool re-reads `CFG` under its lock just before sending and refuses if the list differs, so an operator's emergency change in the meantime is never undone. On that refusal the pilot re-reads `CFG`, retries once, and raises an alert. (This option is new in the admin tool, section 9 (a).)

On stagenet (draft 3, the alpha's deployment) the pilot never runs `init`, `build-programs`, `deploy`, `fund`, `disallow-set`, `pause-app`, `unpause-app`, `consumer-unpause`, `block-agreement`, or anything with `--emergency`.

**Reorg and equivocation rule** (`LEZ` 8.3, `BASE-408`). The triggers are: an observer reports SUSPECT_REORG for an agreement that is not consumed; an observer replies `Equivocation`; or a publish ends `AlreadyPublished` (whose run writes `evidence/conflict-<id>.json`), or `status` finds another statement's `VP`, `USED` or `ACT` for a verified agreement. The last two are equivocation: two statements for one agreement, each with 3 of the set's 5 approvals, share an observer that signed both. They set the agreement's equivocation mark and pause with `EQUIVOCATION`. On a trigger the pilot:

1. drops the agreement's queued publish and consume runs, and refuses `lez_publish` and `lez_consume` for it from then on (the mark is permanent, `OBSERVER` 4.5);
2. records "pause requested" for that agreement in `pilot-state.json`, before it sends anything;
3. runs `xmr-lez-admin consumer-pause --deployment <name> [--root <root>] --app-id xmr-attestation-pilot-alpha --reason "<SUSPECT_REORG|EQUIVOCATION> <first 16 hex digits of the agreement id>"` at the head of the admin lane;
4. retries only on exit 3, exit 1 `unknown` and exit 1 `error`. On exit 2, `reverted` included, it stops and raises a red alert;
5. records "pause applied" once it reads back (`applied` or `already_applied`).

It pauses once per agreement: a recorded request that may have left is never sent again after a restart, so an operator's later unpause stands. The record says "sent" on disk just before the first `consumer-pause` is spawned; a request recorded but never sent (the pilot stopped in between) is sent after the restart. The alert names the observer and its node. The app never unpauses consumption and never blocks an agreement. After review, the operator runs one of these in a terminal: `consumer-unpause` (a false alarm), or `block-agreement` and then `consumer-unpause` (a confirmed reorg). For equivocation the view shows `LEZ` 8.3's sequence: pause, `disallow-set --emergency`, `consumer-config` without the set plus `--emergency`, unpause. **0.2.0:** the install's own stagenet chain has exactly one set, and C's configuration needs at least one, so the view shows only `disallow-set --set-id <the set> --emergency` and says that consumption stays paused (section 6). Whether the pilot should pause by itself on a single observer's mark, or only alert, is `LEZ` 10.3 question 5, still open for the user; this draft takes the proposed answer (pause on one mark).

**Events** (pilot → backend), unsolicited:

- `{"event":"state","state":{...}}` whenever state changes (at most 4 per second).
- `{"event":"notice","level":"info"|"warning"|"error","text":"..."}` for things the person should see once.
- **0.2.0, stagenet:** `{"event":"node_pin_mismatch",...}` when a node shows a certificate that is neither shipped nor accepted (section 4, "Node certificates"). **0.2.1:** one event per waiting node, so several can come at one start; for kernal and boldsuck, one whose certificate also failed the CA check.
- `{"event":"children","pgids":[123,456]}` whenever the set of long-running child process groups changes (section 2). The backend keeps the last list and does not forward it to the view.

**State** (no secret, no address, no absolute path, no user name; **0.2.0:** one exception, stagenet's `lez.admin` below):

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
    "programs": {"attest": "base58", "consumer": "base58", "attest_image": "64 hex or null", "consumer_image": "64 hex or null"},
    "accounts": {"admin": "base58", "relayer": "base58", "relayer_balance": "999991394776"},
    "setup": {"phase": "not_started|running|done|failed", "step": "init|install-programs|deploy|register-set|allow-set|consumer-config|consumer-unpause|show|null",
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
        "publish": {"stage": "published", "shown_as": "accepted by LEZ (one sequencer on this computer), block 61",
                    "code": null, "code_name": null, "tx": "64 hex", "block": "61", "depth": "4", "fee": "8662400",
                    "resends": 0, "can_send": false, "running": false},
        "consume": {"stage": "consumed", "shown_as": "accepted by LEZ (one sequencer on this computer), block 67",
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
- `port_base` is the run's base B (`XMR_PILOT_PORT_BASE`, else 18700), and `missing` names, relative to the alpha folder, what the current mode needs and does not find (dev adds `.cargo-home`, `cargo` and the RISC Zero files). **0.2.0:** `--port-base`, else `XMR_PILOT_PORT_BASE`, else 18700; `missing` names package files relative to the plugin folder and never a toolchain; `lez.setup.step` takes `install-programs` instead of `build-programs`; `lez.programs` gains the mode's trusted image ids, `{"attest": "base58", "consumer": "base58", "attest_image": "64 hex", "consumer_image": "64 hex"}`, compiled into the pilot and set once each program is deployed (R3-D8 below), which the view shows (RS H1); the funder's `balance` is in state on stagenet only.
- **0.2.0, round 3:**
  - **The step name (R3-D7).** Step 2 is `install-programs` in `lez.setup.step`, in `lez_setup.done` and `failed` in `pilot-state.json`, and in the protocol text. Every reader also accepts the old `build-programs` (data from 0.1.x and test runs), and the view shows both under one label.
  - **The image ids (R3-D8).** `lez.programs.attest_image` and `consumer_image` are 64 lowercase hex, set once that program is deployed and `null` before. They are the mode's ids from `crates/xmr-lez-admin/src/expected_images.rs`, compiled into the pilot: `development` in dev, `stage-a` in stagenet (`LEZ` 2.5). The admin tool deploys no other image.
  - **`lez.admin` (R3-D5), stagenet only:** `{"prefix": P, "args": A}`. P is `env -i`, the pilot's own `PATH`, `HOME` and `TMPDIR` (those it gives its admin runs), and the absolute path of the installed `xmr-lez-admin`; A is `--deployment stagenet --root <data>/stagenet/lez --app-id xmr-attestation-pilot-alpha`. Each word is shell-quoted (single quotes unless it holds only `A-Za-z0-9_-./:=@%+,`). A command is `P + " " + subcommand + " " + A + " " + its own options`, and it runs verbatim from any folder, whatever the terminal's environment holds. It carries absolute paths and the home folder, the one exception to the rule above. Dev sends none: Start dev over resets dev.
- **0.2.1 (0.2.1-D1, D2, D13, D17, D18):**
  - each `stack.observers[i]` gains `waiting_for` (the waiting nodes it needs, `[]` when none), `busy` (`{"what": "attest|candidate|bootstrap|close|prescan", "since": unix seconds}`, or null) and `as_of` (the time of the observer's last computed health, or null). `health` may be `waiting` (the observer did not start, because a node of its pair waits) or `busy <route> <since>`;
  - `stack.nodes` (stagenet): `{"coordinator": node, "funder": node or null, "waiting": [node]}`, the nodes chosen at the start and the nodes that wait;
  - `lez.sequencer_reason`: `never_started` (no deployment, or not started in this session), `older_version`, `binaries_changed`, `port_held` (another program accepts on its port), `not_ours` (the process is not this app's sequencer: another user's, or not the one that holds the port), `other_chain` (it serves another zone), `unreadable` (it could not be checked), or null while it is `ok`;
  - `lez.setup.phase` gains `older_version`;
  - the backend's `node_pins` may hold several questions of one mode, one per node;
  - `pilot-state.json`'s agreement record gains `observers_in` and `refused_later` (the observers that refused a later bootstrap pass, section 4); neither is in the protocol state.
- `pilot-state.json` is read fail-closed: a file that exists but cannot be read, is not a JSON object, has another `format`, or holds an agreement entry this build cannot parse is never taken as "no agreements" and never overwritten. The mode shows the error and does not start; an agreement adopted from the coordinator's record would otherwise lose its payment record and become payable again.
- `lez.ready` is true only when the sequencer is `ok`, setup is `done`, and the mode's set is registered, allowed and in the consumer.
- LEZ stages are the stages of `LEZ` 7.5; for `lez.agreement`, success is `applied` or `already_applied`. `shown_as` comes from the pilot's own copy of the 7.5 table, filled in with block numbers and code names. The pilot never copies a tool's free text (`detail`, `evidence`, a refusal message) into state or a notice: those can hold absolute paths. It keeps `code`, `code_name`, the stage, ids, hashes, blocks, depths and fees. **0.2.0, round 5 (R5-D2):** the one exception is the cause that a failed LEZ setup step's `lez.setup.detail` and its notice end with ("LEZ setup" above): it quotes the admin tool's own `detail` and the tail of its stderr, scrubbed, with long hex masked and stderr lines holding a secret word withheld (section 2).
- `act` is null until the consume stage is `consumed` or `already_consumed`.
- `xmr-lez-relayer status` shows only the latest `tx-log.jsonl` entry per op. So the pilot keeps each step's `tx`, `block` and `fee` from the run that sent it, in `pilot-state.json`, and a later `status` or `already_*` result without them does not clear them.
- Under `unknown`, LEZ stages keep their last values, but the view marks them unconfirmed and shows none as success (section 6).

**Friendly wording** for observer replies: `TxNotFound`, `TxInPool`: "waiting for the payment to be mined"; `Shallow`: "c of K confirmations"; daemon, wallet, cross-check and deposit-view reasons: "can't check right now (retrying)"; payment-mismatch reasons (`NotPaidToAgreement`, `WrongAmount`, `AmbiguousOutputs`, `Coinbase`, `NonZeroUnlockTime`, `OutputIndexOutOfRange`, `RestoreHeightAboveDeposit`, `DoubleSpendSeen`): "this payment doesn't match the agreement"; `WrongNetwork`, `WrongChain`, `UnsupportedHardFork`: "observer misconfigured"; `Equivocation`, `CandidateLocked`, `SuspectReorg` and a SUSPECT_REORG mark: a red alert. **0.2.1:** a waiting observer: "waiting: the certificate of N changed"; a busy one: "busy checking the payment (since 18:58)" (attest and candidate), "busy setting up an agreement (since …)", "busy closing an agreement (since …)" or "busy pre-scanning a payment's wallet (since …)", with "(as of 18:57)" added when its last health is more than 2 minutes old. An observer that does not answer within the health timeout is still "not answering". `AmountDisagreement`: "can't check right now (retrying)", as the other cross-check reasons.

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
    SLOT(void acceptNodePin(QString node, QString fingerprint));
    SIGNAL(paymentDetails(QString agreementId, QString json));
    SIGNAL(notice(QString level, QString text));
}
```

- Each new slot forwards one command: `lez_setup`, `lez_publish`, `lez_consume`, `lez_status` (an empty `agreementId` reads the deployment), `reset_dev` and `funder_details`. A refused command comes back as an error `notice`; progress comes through `stateJson`.
- `revealPayment` answers through `paymentDetails`, which the view shows only while that panel is open and never stores. `revealFunder` answers through `paymentDetails` with `agreementId` `"funder"`, shown the same way.
- The backend logs the pilot's stderr with the home folder and every absolute path redacted, and never logs a reply's `result`.
- `stateJson` is the supervisor's latest state, unchanged. LEZ state holds nothing secret, so no new `PROP` is needed.
- **0.2.0:** still no new `PROP` (I). The only exception to "unchanged": when a developer override is set (section 3), the backend adds `"override": true` and `"overrides": [variable names]` to `stateJson`, last, so the pilot's state cannot clear them. The backend passes `--resources <plugin folder>` (or `XMR_PILOT_RESOURCES`, section 3) to the pilot.
- **0.2.0, round 3 (R3-D3):** `acceptNodePin(node, fingerprint)` sends `{"cmd":"accept_node_pin","node":N,"fingerprint":HEX}` only for exactly a certificate the pilot showed; anything else gets an error notice and sends nothing. The waiting certificates travel in `stateJson` as `"node_pins"`, added last as the override flag is (section 4, "Node certificates"). Still no new `PROP`.
- **0.2.1:** `node_pins` holds one question per (mode, node), and a running stack of that mode no longer drops them (section 4). The backend's log line for the hello names the package version, the platform and the resources (0.2.1-D24). Still no new `PROP`.

## 6. The view

One page, built from the mock's layout and components.

**Header.** Badges:

- the mode: `DEV · REGTEST` or `STAGENET`;
- `ALPHA · ONE OPERATOR · ONE MAC`; **0.2.0:** `ALPHA · ONE OPERATOR · ONE COMPUTER` (R3-D4: the app also ships for Linux);
- `LEZ: STANDALONE · ONE SEQUENCER · THIS MAC` (`xmrAlpha.lezBadge`), always this text; **0.2.0:** `LEZ: STANDALONE · ONE SEQUENCER · THIS COMPUTER`;
- `FAKE PILOT · NOTHING IS ON LEZ` (`xmrAlpha.fakeBadge`), in the error colour, whenever state says `"fake": true`;
- **0.2.0:** `DEVELOPER OVERRIDE`, whenever state says `"override": true` (section 5), so a build that does not run the package's own programs is always visible (D5, RS M5);
- the LEZ state (`xmrAlpha.lezStateBadge`), exactly one of, in this order of precedence:
  - `LEZ SETTING UP` while dev setup runs (`lez.setup.phase` `running`), above the sequencer states, because the sequencer is still starting;
  - `SEQUENCER UNKNOWN` for `unknown`, in the error colour;
  - `SEQUENCER STOPPED` for `down`;
  - `LEZ SETUP FAILED`;
  - `SET NOT REGISTERED` on stagenet, until the set is registered, allowed and in the consumer (**0.2.0:** stagenet's setup registers it by itself, so `LEZ SETTING UP` or `LEZ SETUP FAILED` show instead);
  - `SEQUENCER OK` when `lez.ready`;
- `CONSUMPTION PAUSED` (`xmrAlpha.lezPausedBadge`), in the error colour, whenever `lez.consumer.paused`.

Then the limits notice (section 7), which cannot be dismissed.

**Environment card.** As draft 1: mode switch (only while stopped), Start and Stop, the five observers (health, friendly reason, heights, open and signed counts, suspect marks), the chain height; dev: auto-mine switch and Mine 1 / Mine 10; stagenet: the funder's balance, "Show funder address" (`revealFunder`; the address with a copy button, only while shown), Check observers. **0.2.0, the funder card (stagenet only, D2, RS L4):** the install's funder address with a QR code drawn with rectangles and a copy button (from `funder_details`, only while shown), its balance, and the line "stagenet coins only; they have no value". Fund it from a stagenet faucet or another stagenet wallet. The card does not exist in dev. It gains a LEZ part:

- the sequencer state, height and block interval; the deployment (`dev` or `stagenet`); the zone id, P's and C's ids, and the admin's and relayer's account ids, each shortened (`abcd…wxyz`) with a copy button; the relayer's balance;
- dev: the setup steps of section 4, the current one busy, a failed one red with its code name and "Try again" (`lez_setup`); "Start dev over" (`reset_dev`, only while stopped), behind a confirmation that lists what is deleted;
- stagenet: whether this mode's set is registered, allowed and in the consumer. While any is missing: "Register on LEZ" (`lez_setup`), behind a confirmation that says it sends three admin transactions to the stagenet deployment, adds a line to the set ledger, cannot be undone, and uses one of at most four sets for the app; **0.2.0:** instead, stagenet shows the setup steps as dev does, with "about 4-5 minutes" while they run and "Try again" on a failure; no "Start over" for stagenet (Q5);
- **0.2.0:** P's and C's image ids (shortened, copy): the mode's trusted ids, compiled into the pilot (R3-D8, section 4) and shown once that program is deployed, so anyone can compare them with the ids in the release notes and `LEZ` 2.5 (RS H1). They are not read from the chain: the deployed images are checked by the admin tool, at `install-programs` and in `consumer-config`'s readback of the programs' headers (`LEZ` 7.6);
- consumption paused: a red notice with the reason. On stagenet it also shows the terminal commands of section 4's reorg and equivocation rule (for an equivocation, `LEZ` 8.3's four-step sequence), as text to copy. In dev it says "Start dev over" clears it.
  - **0.2.0, round 3 (R3-D5).** The commands are composed from state's `lez.admin` (section 4) and run verbatim in a terminal, but only while the stagenet stack runs: the admin tool refuses every command except `init` while the sequencer is down (`sequencer: down`; `LEZ` 7.6, 8.1), and the app starts and stops the stagenet sequencer with its stack (`LEZ` 8.3); with no `lez.admin`, and always in dev, no command is shown. The view takes `lez.admin` only as two printable lines of at most 4,096 characters each, with no control character and no Monero address, a prefix ending in `xmr-lez-admin` and args starting with an option. The paused notice says "The app never unpauses.", then "After review, run one of these in a terminal:", and shows one group per choice, each with its title, only command lines (no comment line, no placeholder) and its own copy button:
    - an agreement's SUSPECT_REORG: "A false alarm, after review: resume consumption." (`consumer-unpause --reason "false alarm"`) and "A confirmed reorg: block that one agreement for good, then resume." (`block-agreement --agreement <id> --reason "confirmed reorg"`, then `consumer-unpause --reason "agreement blocked"`);
    - paused by someone else: "After review: resume consumption." (`consumer-unpause --reason "after review"`);
    - an equivocation: "Equivocation: stop this observer set from publishing. Consumption stays paused: it is this install's only set, and the consumer needs at least one (LEZ 8.3)." (`disallow-set --set-id <the set> --emergency`).
  - When the app's own pause failed (stagenet), the notice says "Consume is held for every agreement. Run this in a terminal:" and shows the `consumer-pause … --reason "SUSPECT_REORG <16 hex>"` (or `EQUIVOCATION`) command.
  - No text names an alpha folder.
- **0.2.0, round 3: a node's certificate changed (R3-D3, stagenet).** A warning notice, "A stagenet node's certificate changed": "The stagenet node N (H:P) showed a certificate that is not the one pinned for it, so the stack did not start and nothing was pinned. This may be a routine renewal of the node's certificate, or an attack: someone between this computer and the node showing their own certificate. Trust the new one only if you are sure of the network you are on." Below it: "Node: N · H:P", "Pinned, SHA-256:" with the pinned fingerprint (the one shipped with the app, or one the user trusted earlier), and "New, shown by the node now, SHA-256:" with the new one, each in groups of four hex digits and selectable. "Trust the new certificate…" only opens a confirmation: "Trust the new certificate of N (H:P)? The app records it, and the next start pins it and uses the node with it. If it is an attacker's, whoever holds it can see and change what the observers that use this node read from it. Nothing is trusted until you confirm." "Trust it" is the only path to `acceptNodePin`; "Keep it refused" closes the confirmation and leaves the question. After the accept, the user starts the stack again.
- **0.2.1: several nodes, and observers that wait (0.2.1-D1 to D4).**
  - One card per waiting node, in the order monerodevs-1, monerodevs-2, monerodevs-3, boldsuck, kernal. Each has its own "Trust the new certificate…" and its own confirmation.
  - While at least three observers can run, a card says: "The stagenet node N (H:P) showed a certificate that is not the one pinned for it. Nothing was pinned, and the observers that use this node (observer-2 and observer-5) wait. The stack runs with the other three, which is enough to attest. This may be a routine renewal of the node's certificate, or an attack: someone between this computer and the node showing their own certificate. Trust the new one only if you are sure of the network you are on." When fewer than three could run, it says "…wait. Fewer than three observers could run, so the stack did not start." instead of the sentence about the other three.
  - For kernal and boldsuck, the first sentence is to read "…showed a certificate that its certificate authority does not vouch for (reason: not valid for H | expired | unknown issuer)." The view has this form, keyed on a question's `reason`, but in 0.2.1 neither the `node_pin_mismatch` event nor the backend's `node_pins` carries a reason, so every card shows the pinned-node sentence above; the CA check's reason is in the pilot's warning notice (section 4). Not yet covered by a UI test.
  - The confirmation says "…The app records it, and the observers that use this node start with it now (or at the next start). …"; the rest is unchanged.
  - The environment card says "Observers: 3 of 5 running · 2 waiting for an answer about monerodevs-2's certificate" and names the chosen nodes: "Coordinator on boldsuck (kernal is waiting) · funder on monerodevs-3", or "· funder unavailable (no node can take it)". The running detail names the count: "The stagenet stack is running with 3 of 5 observers."
  - A waiting observer's row has a neutral `waiting` tone, never the error colour. A busy one says what it is doing and since when ("busy checking the payment (since 18:58)", section 4) and never "not answering"; "(as of 18:57)" is added when its last health is more than 2 minutes old.
- **0.2.1: the sequencer line (0.2.1-D18).** "Sequencer: not started yet"; "Sequencer: not started: this chain was made by an earlier version of the app"; "Sequencer: not started: its programs are not the ones this chain was set up with"; "Sequencer: failed its identity check: another program holds its port"; "…: the process is not this app's sequencer"; "…: it serves a different chain"; "…: it could not be checked". "Failed its identity check" stays only for the last four. "unknown (failed its identity check)" is gone.
- **0.2.1: a chain from an earlier version (0.2.1-D17).** The notice of section 4 shows on the LEZ part, in place of the setup steps. In dev, "Start dev over" sits beside it (enabled while the stack is stopped, behind its usual confirmation); stagenet offers no button.

**New agreement.** Amount in XMR (converted to atomic units exactly; at most 10 XMR, the observers' limit and C's cap), Create. Create is enabled only while `lez.ready`; otherwise it says why: "LEZ is setting up", "register the observer set on LEZ first", "the sequencer is stopped", "sequencer: unknown".

**Agreements.** Each with a stage lane: Agreement → Payment → Observers → Package → Publish on LEZ → Consume. Below 900 px the last two read "Publish" and "Consume".

- **Agreement**: busy "Creating on LEZ…" until `lez.agreement` reads back, then "Setting up…" until the observers accept; done at `bootstrapped`. Its line says "on LEZ since block N".
- **Payment, Observers, Package**: as draft 1. **0.2.1:** while the observers attest, the detail says "2 of 3 signatures so far; observer-4 is busy checking the payment", and "3 of 3 signatures; attested" as soon as the third arrives.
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

**What the view may show from LEZ:** public ids and numbers only: the zone id, program ids, image ids (0.2.0), account ids, set ids, agreement ids, statement hashes, tx hashes, blocks, depths, fees, balances, code names and the 7.5 texts. **What it never shows:** a key of any kind (initial keys included, though public), a recovery phrase, anything under a `secrets/` folder, a path, a tool's raw output or free text, or a Monero address on any LEZ surface. **0.2.0, the one exception for paths (R3-D5):** stagenet's operator commands carry the install's absolute paths and home folder, because they must run verbatim; the UI tests' path scan leaves those command items out by name and counts them. **0.2.0, round 5, the one exception for a tool's text (R5-D2):** a failed LEZ setup's detail, which the view shows under the setup steps, ends with its cause (section 4, "LEZ setup"), which quotes the admin tool's own error text and the tail of its stderr. The pilot has scrubbed it, and the view passes it through the same path and address filter as every LEZ text (`alpha.js` `lezText`).

**Sizes.** The page works at 1600×900, 768×1024 and 560×1100. At 560 px the LEZ details stack under the lane, ids stay shortened, `LogosPageHeader` shows `shortTitle`, and combo boxes open as bottom sheets.

## 7. Limits shown in the app

The limits notice opens with the approved disclaimer, word for word, on its own line; `metadata.json`'s description opens with it too:

"Not an official Logos app. Demo and research only, test coins only, no guarantees: use at your own risk."

All five observers and the coordinator run on this Mac as one user: this shows the 3-of-5 mechanics, not independent observation. Secrets are files with owner-only permissions, not encrypted; that includes the LEZ admin, relayer and sequencer keys. On stagenet, observers trust their nodes' operators, and two cooperating operators cover three observers. In dev mode one local chain serves all observers, and the dev LEZ deployment is the app's own. Ten stagenet confirmations are not reorg-safe. Not a trustless bridge; test coins only. Reorg checks run only while the app runs.

**0.2.0 (R3-D4):** the view says "All five observers and the coordinator run on this computer as one user: …", and is otherwise word for word; so do the LEZ texts below ("on this computer" in the first, "Nothing on this computer is private or proven." in the last). The agreement card's lines say "This computer's re-check of the package did not pass…" and "Pre-checked here: N observer approvals verified on this computer", and `metadata.json`'s description says "on this computer" twice.

**0.2.0 adds** (shown on the app's catalogue page and in the README):

- The download is about 375 MB (one file for all three platforms, about 225 MB installed), and Basecamp allows 10 minutes for it, so it needs about 6 Mbit/s. Installing holds about 0.7 GB in memory. **0.2.1:** about [CI1: merged package size] MB, [CI1: installed variant size] MB installed, so about [CI1: size in MB × 8 ÷ 600] Mbit/s (0.2.1-D15; the 0.2.0 package measured 398,157,040 bytes; the local darwin-arm64 build of 17 December 2026, to be confirmed by CI1: a 51.2 MB platform file, 138.5 MB installed).
- Each mode's first start adds about 190 MB to `<data>`: its own copy of LEZ's sequencer and wallet (138,536 KiB measured, K02) plus its chain; with the WAL at its bound and the capped info logs, up to about 0.3 GB per mode, about 0.5-0.6 GB for both, before growth. **0.2.1:** about 110 MB, with a copy of about 55 MiB (54.84 MiB measured on darwin-arm64, spike S-LEZ); up to about 0.2 GB per mode and 0.4-0.5 GB for both. A chain made by 0.2.0 keeps its 0.2.0 copy.
- The local LEZ chains and the regtest chain grow on disk while the app runs (`<data>/<mode>/lez`, `<data>/dev/chain`); the LEZ build in the package caps RocksDB's write-ahead log (R7). The setting is 64 MiB, and RocksDB flushes only after crossing it, so the stated bound is a WAL under 80 MB. The rest of the chain's database still grows with its blocks. RocksDB's info log is capped too, at 3 files of up to 8 MiB (patch 0003, `LEZ` 8.1). Measured over 40 minutes of idle dev on 2 s blocks (T11, K02, with the WAL cap and before the info log cap), `<data>` grew by about 13 MB per hour, about 4.5 MB of it the then uncapped info log, which now stops at about 24 MiB; the block interval is the user's product choice (R3-D10). "Start dev over" deletes dev; stagenet has no reset in 0.2.0 (Q5).
- Stagenet mode connects out to the five public stagenet nodes, and to nothing else; dev mode uses no network. LEZ RPCs stay on loopback.
- Uninstalling leaves `<data>`, with every key and any stagenet coins, in place.
- Linux needs glibc 2.39 or later (Ubuntu 24.04+, Debian 13+, Fedora 40+), x86_64 or ARM64 (Q7, R5-D1: the five programs and LEZ's `sequencer_service` and `wallet`, built against nixpkgs' glibc 2.40, need `GLIBC_2.39`, as CI2's check 10 found).

LEZ (`LEZ` 10.1, word for word):

- "LEZ here is one standalone sequencer on this Mac. It runs the programs for real, but nobody else re-executes or proves them, and its operator could rewrite its database or, with the sequencer's own key, change the clock its height checks read. 'Accepted by LEZ' means accepted by this sequencer."
- "LEZ checks that three registered observers signed this statement. It does not check Monero. Three colluding observers could attest a false payment."
- "The approval count LEZ records is what the first publisher submitted, never less than the set's threshold; anyone can publish."
- "One admin key on this Mac registers observer sets, allows them, pauses publication and consumption, creates agreements and can block one agreement for good. It is built into the programs: replacing it means a new deployment." **0.2.0 (`LEZ` 10.1, v2):** "One admin wallet on this computer registers observer sets, allows them, pauses publication and consumption, creates agreements and can block one agreement for good. The admin of each program is the program's own header account, whose key is in that wallet: replacing it means a new deployment."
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
  - scrubbing: no tool text, absolute path, user name or address in state, notices, error replies or the pilot's stderr; no code path reads `recipient_address` from the coordinator's record; **round 5 (R5-D2):** the one tool text allowed, a failed LEZ setup step's cause (section 4), carries the exit, the tool's own text and a stderr tail, scrubbed, with long hex masked and lines holding a secret word withheld, and keeps the first and the last cause of a step that keeps failing, also across runs;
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
    - **0.2.1:** 0.607 (`607000000000`): attested, and the observer that did not sign answers `retryable AmountDisagreement` ("can't check right now (retrying)");
    - draft 1's 0.666 (mismatch) and 0.999999999999 (crash) stay;
  - knobs: `XMR_FAKE_LEZ=ok|down|unknown|setting_up|setup_failed|not_registered` (the deployment's state), `XMR_FAKE_LEZ_LEDGER=elsewhere` (stagenet `lez_setup` refused `SetRegisteredElsewhere`), `XMR_FAKE_LEZ_PAUSED=1`, `XMR_FAKE_MODE=dev|stagenet` (the mode it starts in);
  - **knobs at run time:** the UI framework starts Basecamp once per test file, with the environment of `nix run .#ui-tests`, so a test cannot set a knob. With `XMR_FAKE_CONTROL=<file>`, the fake re-reads that JSON file (the same knob names) every 250 ms and before every command, so a knob written before a command is in force for it, and a test changes the knobs by writing it;
  - its hello says `"fake": true`;
  - **0.2.0, round 3:** `XMR_FAKE_NODE_PIN=<node>` (environment or control file) makes that node show a new certificate at a stagenet start: the fake sends `node_pin_mismatch` in `pins.rs`'s shape with its warning, goes to `error` and pins nothing. It takes `accept_node_pin` only for the certificate shown in this run, as strictly as `pins.rs`, records it in `<data>/stagenet/node-pins-accepted.json` (0600), and pins it silently at the next start. It sends `lez.admin` in stagenet only, the real image ids from `expected_images.rs`, and reads a saved `build-programs` step as `install-programs`;
  - **0.2.0, round 4:** every `start` runs or resumes a LEZ setup that is not done, a failed one too, from the step it stopped at, as the real pilot's `start` does (section 4, `lez_setup`); a setup held by the knob `setting_up` is left as it is. So `XMR_FAKE_LEZ=setup_failed` and `not_registered` show a failed setup until a `start` (or `lez_setup`) resumes it. As the real `stop` does (`lez_setup.rs` `stopped_by_stop`), the fake's `stop`, and a mode switch through the control file, cut a setup that is running (not one the knob `setting_up` holds): it is left `not_started` at the step it reached, with the detail "LEZ setup stopped with the stack; it resumes at the next start". Nothing more is set up while the stack is stopped, and the next `start` resumes the setup from that step with no warning;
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
  - no text item in the view holds `/Users/` or `/private/` (stagenet's operator command items, section 6, are left out by name and counted), and no LEZ surface holds a Monero address;
  - **0.2.0, round 3:** a stagenet certificate case: the mismatch shown, a confirmation required, the accept sent, then a start that runs; the paused card's commands composed from `lez.admin`.
  
  Then one run against the real pilot in dev mode through consume (`XMR_PILOT_BIN` unset, `XMR_PILOT_PROGRAMS` and `XMR_LEZ_BIN_DIR` from the task, a test base; **0.2.0, round 3:** only `XMR_PILOT_RESOURCES=<an extracted variant>` and a test base, so the variant's own `xmr-pilot` runs with `--resources` the variant and no shim), with a `--user-dir` whose path contains a space if the framework honours it (otherwise the cargo end-to-end covers the space); and the tab close under `nix run .#ui-tests`: the pilot and every child gone within 10 s, nothing listening on the test block.
- **Standalone Basecamp run**: the release Basecamp 0.4.0 with `--module <install root> --user-dir $TMPDIR/…`, never the everyday profile, with a test port base and the real pilot (idle in dev mode: the release app has no inspector, so nothing presses Start). The everyday Basecamp's processes are listed (read only) before and after, and must be unchanged. It checks that:
  - the module loads, and the log has no "Failed to compile ui_qml view";
  - the pilot says hello with protocol 2 (the backend logs one line with the protocol number);
  - quitting Basecamp (SIGTERM; the release app has no inspector to close a tab) stops the pilot and every child within 10 s, and nothing is left listening on the test block or on any port a process of the run opened.
- **0.2.0, the package tests (`DESIGN` 5.3; T1-T4 are `LEZ` 9).** Ports: a test port base from 19000 to 21900, never 18700-18799 or 18840-18849.

| Id | What | Blocks |
|---|---|---|
| T5 | Static bundle check per platform, in Nix (no execution): the file list and exec bits, the manifest's sha256s and image ids, no `/Users/` string, no `g+w`/`o+w` (RS L8), the highest `GLIBC_` symbol at most 2.39 (RF M1, R5-D1; `GLIBCXX_` is recorded, not gated), no rapidsnark symbols or libraries (since `LEZ` 8.1's patch, `sequencer_service` and `wallet` link none, and they carry no rapidsnark rpath), and the size gates (one platform `.lgx`: warning at 135 MB, failure at 150 MB; one variant uncompressed: 250 MB and 300 MB; **0.2.1:** 55 and 60 MB, and 145 and 160 MB, see below). Its `--self-test` runs first: the version comparison and the floor, then the `GLIBC_` and `GLIBCXX_` scan on 7 fixtures, 6 of them recorded from real Linux ELFs | each asset |
| T6 | Headless end-to-end per platform on the runner: the extracted pilot with `--resources`, an empty `--data`, a test base and dev mode, through setup, an agreement, pay, publish and consume (`scripts/ci/e2e.sh`). `--data` is a new `mktemp` folder in a temporary folder (macOS: under `$TMPDIR` when that lies under `/var/folders` or `/tmp`, else under `/tmp`; Linux: under `/tmp`), because the pilot takes a base from 19000 to 19999 (CI's is 19800) only with its data in a temporary folder (section 3). `HOME` has no `~/.cargo` or `~/.risc0`, `PATH` is `/usr/bin:/bin`, `/nix/store` is unreadable (macOS: a `sandbox-exec` deny profile; Linux: `ci.yml`'s `nonix`, a private mount namespace with an empty read-only tmpfs over `/nix`, then the runner's own uid; T7's dev start: a container without `/nix`, its `--data` in a new `mktemp` folder under `/tmp`); it fails if any file appears outside `--data` (RS L1), or if a process whose command line names `--data` is left after the shutdown. The driver and its ancestors are not the run's, and PID 1 always counts among them, because in the container of T7's dev start PID 1 is `e2e.sh`, whose command line names `--data` (VR6-2). On Linux its driver reads `/proc` and needs no `ps`, because the ubuntu:24.04 image has no procps (R5-D3); `scripts/ci/e2e/test_driver.py` tests those readers and the PID 1 rule on a made-up `/proc` tree, on any system, and CI's `unit-tests` job runs it on Linux (VR6-4). When a run fails, e2e repeats the pilot's error notices after its step table; when LEZ setup failed, its result's reason carries the setup's detail with its cause (section 4, R5-D2) | each asset |
| T7 | Linux containers `ubuntu:24.04`, `debian:13`, `fedora` latest: each program's `--version`; a dev start; DEP-4 with a second uid (RS M3); SIGKILL under a subreaper, then restart (RS M4); the Linux variant installed with Linux `lgpm` and run from the installed folder (RF L4). `scripts/ci/linux-checks.sh` prints PASS or FAIL for each check: a failed `docker pull`, or a failed `docker run` or `docker commit` while it prepares the e2e image, is that check's FAIL, and the other checks still run; it never stops without a FAIL line and its summary (VR5-2) | the Linux claim (Q7) |
| T8 | On the publisher's Mac with the publisher's keys unreadable (RS H2): the draft release's three files merged and signed with a throwaway test key into a local catalogue; `lgpm --require-signatures` installs into a scratch `--user-dir`; the release Basecamp loads it with every `XMR_*` unset (`resources: bundled`); the dev flow runs through consume from the installed folder. Again after the publisher's signing, from the real catalogue | the release |
| T9 | Upgrade over a running install: the data survives, the dev chain restarts on its copied binaries, the observers keep their keys. SIGKILL then uninstall; a synthetic 0.1.0 `<data>` (RS L6, L7) | the release |
| T10 | Stagenet smoke, only with the publisher's OK (needs coins): own chain, public nodes, the funder created and funded, a small payment, publish and consume | the release note |
| T11 | Disk soak: dev for at least 40 minutes, the growth of `<data>` against the stated bound, a WAL under 80 MB (the 64 MiB setting plus one write burst, R7), and the block count against the expected 2 s rate | the release |
| T12 | Size gates in CI (section 9, D18) | each asset |
| T13 | `release.sh --check` and an unsigned merge and verify; then the publisher's signed run | the publication |

- **Round 3 adds:** a regression test for the start accepted before or during the startup sweep (it fails on the earlier engine); the record-based stop, which never signals a reused pid or another group; `lez.admin` split by `/bin/sh` into the expected words; the view's composed commands run verbatim by `sh`, `zsh` and `bash` (`sh` must be there; a missing `zsh` or `bash`, such as zsh on the ubuntu-24.04 CI runner, is skipped with its reason printed) from another folder against a stand-in tool in a path with a space and a quote; the backend's strict `node_pin_mismatch` parse and the confirm-only accept; the dev end-to-end test (`crates/xmr-pilot/tests/dev_e2e.rs`) run as the installed app runs, with `XMR_E2E_RESOURCES=<variant folder>`.
- **Changed for 0.2.0:** the unit tests drop the `cargo` resolution and the `build-programs` timeout, and add the resources lookup, the hello fields, `install-programs` in dev setup, the stagenet own-chain setup with epoch 202, the funder (stagenet only), run-record sweeps and the Linux `/proc` paths; the backend native tests cover the D10 lookup order, `--resources` and the override flag; the fake pilot speaks the new hello and `funder_details` fields; the UI tests add the funder card, the override badge, `THIS COMPUTER` and the image ids.
- **Round 4: the unit tests in CI.** The job `unit-tests` of `ci.yml` runs, on ubuntu-24.04 (x86_64), through the flake's devShell `tests` (Rust 1.94.1 from the pinned rust-overlay, Node.js and Python 3 from the pinned nixpkgs) and with cargo's default home: the root workspace's `cargo test --locked --workspace` (the `xmr-pilot` unit and supervision tests above among them), the `lez/programs` tests after `scripts/fetch-third-party.sh`, the node tests, `fake-pilot/test_fake_pilot.py` and, since round 5, `scripts/ci/e2e/test_driver.py` (VR6-4). So the Linux-only paths (the `/proc` reads, `PR_SET_PDEATHSIG`) run there; Linux on ARM64 and macOS run the unit tests only locally. The ignored tests, the backend native tests, the UI tests and the Basecamp runs above are not part of that job. When a step fails, or the job is cancelled or reaches its 90-minute limit, it uploads its logs as the artifact `logs-unit-tests` (VR5-1).
- **0.2.1 adds** (`DESIGN-0.2.1` 1.10, 2.8, 3.7, 4.5, 5.4 and 11):
  - **pins and nodes:** each node passes or waits (shipped, accepted, recorded only in `setup.json`, another; for kernal and boldsuck valid, invalid with their shipped or an accepted pin, or invalid); several questions at once; the check at each start clears the mode's questions, a join never does; every observer's pair holds a monerodevs node; over all 32 pass/wait subsets of the five nodes, the runnable observers follow the rule, the stack starts or stops at the threshold, and the coordinator's and funder's nodes never exceed 3 wallet connections and always exist when 3 observers can run; a `setup.json` with a missing node pin, and 0.2.0's shape, load;
  - **agreements:** bootstrap, candidate and close with four and with three observers running; a 0.2.0 record without `observers_in`; a join starts the waiting observers and new agreements include them; two waiting nodes, accepted one after the other while the stack runs; bootstrap and candidate at the threshold with one observer hung; candidate and attest only for `observers_in`, with no alert for the others; a first-pass refusal (AgreementConflict, ViewKeyMismatch, WrongObserverSet) fails the agreement even with four oks; a later-pass refusal leaves that observer out (`refused_later`, one alert, `bootstrap --skip`, kept across a restart); the gate asks only the agreement's observers (three, four, and a 0.2.0 record with all five); the coordinator and funder prefer nodes reached at this start, and an unreached CA node with a usable pin runs in pin mode; `show --skip` for busy observers and "attested" before `show`; a stale setup record without its chain is dropped and the setup runs;
  - **busy observers:** `health_line` with `busy`, the wording, and the shorter health timeout; in `OBSERVER` 7, the observer's health while busy and the coordinator's parallel asks;
  - **older chains:** the 16 December Dev shape as a fixture with no keys (`crates/xmr-pilot/tests/fixtures/old-dev-chain/`): the notice, no setup, no sequencer, the Monero side running, then Start dev over; a test per rule; a 0.2.0-shaped chain is accepted; each sequencer reason in the client, the engine, the view's node tests and the fake pilot;
  - **the per-attempt line:** a cause of 1,000 characters reaches the log whole, still scrubbed;
  - **the fake pilot:** `XMR_FAKE_NODE_PIN` takes a comma list (`monerodevs-2` runs with 3 observers, `boldsuck` stops, `monerodevs-2,kernal` with an accept while running); new knobs `XMR_FAKE_OBSERVER_BUSY=<i>[:<what>]`, `XMR_FAKE_LEZ_OLD_CHAIN=1` and `XMR_FAKE_SEQUENCER_REASON=<reason>`; its LEZ failure texts take the three `(cause: …)` forms;
  - **the view and the backend:** the waiting rows, two question cards, an accept, then 5 of 5; the native tests keep two questions, also while the stack runs; the hello log line;
  - **LEZ:** a proving call through the sequencer and through the wallet exits non-zero with an error text, never SIGABRT; the LEZ integration suite and `e2e.sh` (12 of 12) on the new build; a local rebuild gives bit-identical darwin binaries (`-oso_prefix`, 0.2.1-D19; whether CI's match a local build is CI1's check, `LEZ` 8.1);
  - **T5 and T12:** the size gates are set from CI's measured sizes: a warning at the largest × 1.04 and a failure at × 1.15, rounded up to 5 MB (0.2.1-D20; [CI1: the new gates]). Until CI1 they are placeholders from S-LEZ's darwin-arm64 build, the same in `check-static.sh` and `ci.yml`: one platform `.lgx` 55 / 60 MB, one variant uncompressed 145 / 160 MB, the merged file 160 / 180 MB and merged uncompressed 430 / 475 MB (MB = 10^6 bytes). The local darwin-arm64 build of 17 December 2026 measured 51.2 MB and 138.5 MB;
  - **T6:** `e2e.sh --slow-observer 4 --delay-ms 3300` puts a delay proxy in front of observer 4's daemon (3.3 s per request, as boldsuck on 16 December). The pilot honours `XMR_PILOT_TEST_OBSERVER_DAEMON=i=URL` only with a test port base. The design aimed at a whole run within 10% of a normal one. Measured on darwin-arm64 (17 December 2026, the final code): pay → attested 21.2 s, equal to a normal run, so the attestation no longer waits for the slow observer; but the whole run took 188 s against 72.5 s, because `create` still waits for every running observer's bootstrap (+9 s, 0.2.1-D3) and LEZ publish and consume wait at the gate for each observer of the agreement (+107 s; section 2 and her decision of 17 December). This is a known limit of 0.2.1, not a test failure;
  - **T9:** `scripts/test/upgrade/t9.py --v1 <v0.2.0 .lgx> --v2 <0.2.1 .lgx>` (`--expect-v1 0.2.0 --expect-v2 0.2.1`, the defaults): dev keeps its chain on its 0.2.0 binaries and its agreements, and stagenet loads its setup;
  - **stagenet, no coins:** a node that shows a certificate that is neither shipped nor accepted (tested with a build whose shipped monerodevs-2 pin is 0.2.0's): observers 1, 3 and 4 run, the question is shown, nothing is pinned. A wrong pin recorded only in `setup.json` does not make a node wait when the node shows its shipped certificate: that passes, and the start records it again. kernal and boldsuck pass the CA check live, and their wallet RPCs are pinned to the verified certificates. An unreachable main node for one observer (a test-base-only override): the stack runs, and that observer shows "can't check right now (retrying)" (`retryable DaemonUnreachable`); "busy" and "not answering" are the slow-node cases. These ran on 17 December 2026 from a scratch build that allowed stagenet on a test base, since the product refuses stagenet there (section 3).
- **Phase F's first step is read only:** start in stagenet mode, check the sequencer's identity and the reads of `APP`, `CFG` and `SET`, then stop. Only after that, and with the user's go-ahead: `lez_setup` and a payment. No phase E test runs the real pilot in stagenet mode (section 3 refuses it on a test base or a temporary data folder).

## 9. Decisions in drafts 2 to 5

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
  - What: an admin lane and a relayer lane per deployment, `status` and reads outside both, the pause at the head of the admin lane, and every publish or consume run re-checked against all five observers and `CFG` just before it starts (section 2; **0.2.1:** against the agreement's `observers_in`, all five for 0.2.0 records).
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

Added in draft 4 (0.2.0, phase G). `DESIGN` gives each decision's alternatives and reasons at length; the rejected alternatives are listed here briefly.

- **D1. What ships:** one package, `xmr_attestation_alpha` 0.2.0, type `ui_qml` with a module backend, with every program beside the plugin. Alternatives: an alpha folder on the user's machine (0.1.0); a separate LEZ package (still about 250-270 MB, RF L1).
- **D2. A funder wallet per install** in `<data>/stagenet/funder`, created with `create_wallet`, password in a 0600 file. Alternative: only "Pay from another wallet" (loses the Pay button and the pay-once machinery, Q6).
- **D3. The install's own stagenet LEZ chain,** kind `app-stagenet`, policy `stage-a`, 15 s blocks, B+90 and B+91, immutable deploys, set up automatically at the first stagenet start (Q2). Alternatives: the alpha's stagenet deployment (one machine only); a developer path to it (Q3: no, RS M5).
- **D4. Everything under `<data>`;** nothing in the plugin folder; `<data>` stays after uninstall. Alternative: draft 3's writes in the alpha folder (no alpha folder exists on a user's machine).
- **D5. The developer overrides stay,** visible as a badge; the compiled-in alpha folder goes. Alternative: compile them out of the release build (rejected: the UI tests drive the built module with `XMR_PILOT_BIN`).
- **D6. LEZ admin A1 + B1:** each program's admin is its own header account; C learns P's address from its admin-written `CFG`; only the policy is compiled in (`LEZ` 2.5). Alternatives: `DESIGN` 2.1's table (A2-A5, B2-B4, a run-time policy, a published admin key).
- **D7. Every v2 deploy is immutable,** for every kind. Alternative: mutable dev deploys (the header key could then replace code).
- **D8. Two program ABIs, v1 frozen** at the tag `v1-alpha`; the tools carry only v2. Alternative: a feature flag (any edit to the shared crates changes the v1 images).
- **D9. Programs flat at the top of the plugin's `lib/`,** guests in `lib/programs/`. Alternative: a Nix closure as in chess (ships nothing to a catalogue user).
- **D10. The lookup order** of section 3 and `--resources`. Alternative: the compiled-in alpha folder.
- **D11. No Python and no alpha files at run time:** the standalone sequencer driver in Rust, LEZ's `local.json` template embedded, the test public keys compiled into the admin tool. Alternative: ship the scripts and require Python 3 (NixOS has no `/usr/bin/python3`).
- **D12. Each chain runs on its own copy of the LEZ binaries,** checked against the sha256s the chain recorded at `init`. (Draft 4 said "against a compiled-in list of accepted builds"; that list was never built, and 0.2.1 does not add it: 0.2.1-D16.) Cost: about 142 MB per mode on macOS (`sequencer_service` 83.9 MB and `wallet` 58.0 MB in the Nix build without rapidsnark); in 0.2.1 about 55 MiB (39.8 and 15.1 MiB, measured on S-LEZ's build). Alternative: run from the plugin folder (an upgrade would change a running chain's binaries).
- **D13. Official Monero v0.18.5.5 binaries on every platform,** fetched by sha256 checked against the clearsigned `hashes.txt`. Alternative: nixpkgs' `monero-cli` (Linux only, other versions).
- **D14. LEZ built in Nix from LEZ's own flake,** in-process variant, without funded test accounts, with a WAL cap (64 MiB, so under 80 MB) and without rapidsnark (the vendored `rust-rapidsnark` is patched to link no native library, `LEZ` 8.1). Alternative: the official `lez_core` package (another version, a library, not these CLIs).
- **D15. The five programs built in Nix from `crates/`,** Rust 1.94.1, with the Linux changes of section 2. Alternative: binaries from a developer's machine (local paths inside, macOS only).
- **D16. Prebuilt v2 guests committed with a manifest;** checked by sha256, by image id against reviewed source, by a blocking macOS rebuild in CI, and by the chain's own read-back after deploy. Alternative: build guests in CI (needs rzup, which Nix lacks) or per install (a toolchain on every machine).
- **D17. A root flake and CI workflows:** a read-only `ci.yml` (jobs: the per-platform `build`, `merge-check` and, since round 4, `unit-tests`, the unit suites on Linux x86_64 with no secrets and no cache), and a `release.yml` that builds the three platform files for a draft release with provenance, one upload job holding write rights. Alternative: build on the publisher's Mac (no Linux builds).
- **D18. Size gates** in CI: one variant fails above 300 MB, one platform file above 150 MB, the merged file above 450 MB, merged uncompressed above 900 MB (**0.2.1:** reset from CI's measured sizes, 0.2.1-D20). Alternative: no gate (Basecamp's 10-minute download and 1 GiB decompression caps would fail in the field).
- **D19. The signing hand-off:** CI stops at unsigned files on a draft release; the publisher checks them (T8, `check-candidate.sh`) and merges, signs and publishes with `release.sh`, unchanged. Alternative: signing in CI (puts the publisher key on a runner).

Added in draft 5 (0.2.1). `DESIGN-0.2.1` gives each decision's alternatives and reasons at length; in brief:

- **0.2.1-D1 to D4. One node's certificate no longer stops the stack:** each node is checked on its own, an observer runs when both its nodes pass, the stack starts at 3; the coordinator and funder fall back by fixed orders within 3 wallet connections per node; agreements are set up and closed with the observers that run (`observers_in`); a trusted node's observers join at once. Alternatives: stop when the coordinator's or funder's node waits; join only at the next start.
- **0.2.1-D5-B to D9. kernal and boldsuck by their certificate authority:** roots compiled into xmr-monero (no CA file shipped); `DaemonTls` beside the pin mode; `tls-verify`; every wallet RPC pinned to the certificate verified at that start, because `monero-wallet-rpc` checks no host name with a CA file; the shipped pins kept as a second way to pass. Alternatives: give the wallet RPC a CA file (any public certificate for any host would pass); drop the shipped pins (the upgrade would depend on two live chains).
- **0.2.1-D10. `setup.json` keeps 0.2.0's shape,** plus `node_trust`.
- **0.2.1-D11 to D14. One slow observer no longer holds up the attestation itself:** parallel asks that stop at t signatures; a per-request timeout of 120 s (60 s in dev); health from a cache while busy, a skipped job whose client left, request lines with time and duration; a bounded pre-scan of open agreements; "attested" before `show`, which skips busy observers. Measured: pay → attested as fast as with no slow observer. A slow observer still delays `create` (the bootstrap waits for every running observer, D3) and LEZ publish and consume (the gate waits for each observer of the agreement, section 2): about 2 minutes in all in the dev test, at 3.3 s per daemon request (section 8, T6). Alternative: keep 900 s with parallel asks.
- **Her decisions of 17 December 2026 (`DESIGN-0.2.1` section 17).** The LEZ gate asks the agreement's `observers_in`, and busy observers are not skipped. A refusal in the first bootstrap pass (every pass before `bootstrapped`) fails the agreement; one in a later pass (a merge pass, from `bootstrapped` until the candidate is posted) leaves that observer out, with a red alert (section 4). Alternatives: keep the gate at all five (a stack with a waiting observer could never publish); fail on any refusal (an agreement already paid could fail).
- **0.2.1-D15-A. LEZ without RISC Zero's proving data:** the vendored recursion crates carry an empty table and `risc0-zkvm` returns an error for local proving (spike S-LEZ: 74.4 MiB less per platform, gzipped). Alternative: keep the data and only `-oso_prefix`.
- **0.2.1-D16. No accepted-builds list:** each chain stays checked against its own recorded sha256s. Alternative: draft 4's list (it guards only against a same-user writer, out of scope; it could refuse a stagenet chain the app may not delete; it adds a step to every release).
- **0.2.1-D17, D18. Older chains and the sequencer's reason** (section 4).
- **0.2.1-D19. `-oso_prefix` for LEZ** through a link wrapper, so LEZ's RUSTFLAGS stay one constant string and the darwin binaries reproduce.
- **0.2.1-D20. Size gates from measured sizes** (× 1.04 warning, × 1.15 failure).
- **0.2.1-D21. Version 0.2.1** wherever the app's version is stated or checked; the crates stay 0.1.0, because the guests' inputs must not change.
- **0.2.1-D22 to D24.** The README's install heading keeps the anchor `install-the-app-020`; the catalogue category is `monero`; the hello log line.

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

From 12 December 2026 (phase G; `DESIGN` and its sources `catalogue.md` and `app-deps.md`):

- A catalogue entry is one `.lgx` per version holding all three platform variants. Basecamp downloads the whole file with a 600 s cap on the transfer, then installs only the host's variant (catalogue F16, F17). An upgrade replaces the plugin folder, and nothing in it is carried over (F17). File modes survive extraction (F18). Decompression is capped at 1 GiB (F19).
- Only `$out/lib` and asset folders enter a package. The chess app bundles no executable: its Stockfish path points into a Nix store the user does not have (F4-F6, F11).
- `modulePath()` is the folder of the plugin file, declared in the SDK beside `instancePersistencePath()` (`logos_module_context.h:105-107`).
- nix-bundle-dir traces only the files at the top of `lib/` and leaves glibc, libstdc++ and libgcc_s to the host on Linux; the catalogue's other Linux apps already need glibc 2.38. **Round 5 (14 December 2026):** that still holds: the linux-amd64 plugins of four other catalogue packages, and the `libcrypto.so.3` each bundles, need `GLIBC_2.38` and nothing higher, and the plugins `GLIBCXX_3.4.29` (D06, `llvm-readelf --version-info`). This app needs more: `GLIBC_2.39` (R5-D1, section 7) and `GLIBCXX_3.4.30` (LEZ's `sequencer_service`: the libstdc++ of GCC 12 or later), which Ubuntu 24.04, Debian 13 and Fedora 40 meet with GCC 14's libstdc++.
- Measured on macOS: the nine programs are about 213 MB uncompressed (190 MB stripped) and about 122-125 MB compressed; the merged package for three platforms is estimated at about 375 MB.
- Measured on macOS, 13 December 2026: a local build of the integrated tree, with the one-line fix of the build's file set (`vectors/`) that is now in the tree. The darwin-arm64 `.lgx` is 128.7 MB (128,698,067 B). Its variant is 221.9 MB uncompressed (221,906,640 B, 37 files). Both are under the warning gates of 135 MB and 250 MB. The Linux files and the merged file are measured in CI.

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

Draft 4 (12 December 2026, phase G task D01): the installable package 0.2.0, from `DESIGN` 5.1 as amended by its draft 2 (review findings RS and RF) and spike S0 (PASS: a header account works as its program's admin). Each item names its design decision.

- **Header:** draft 4 status; 0.2.0 statements govern; v1-alpha text at the tag `v1-alpha`.
- **1:** installed from the thehat catalogue with every program in the package; stagenet gets its own LEZ chain and funder per install (D1-D3).
- **2:** the sequencer is driven by the Rust standalone module, no `python3` (D11); the stagenet sequencer is always the install's own and the app stops it (D3, RS L7); children lose `CARGO_HOME`; the `build-programs` timeout goes and step timeouts follow the block interval (RF L3); run-record sweeps and `PR_SET_PDEATHSIG` on Linux (RS M4); Linux `/proc` inspection failing closed (RS M3); foreign sequencer records ignored (RS L6).
- **3:** "Programs" rewritten: bundled, found through `modulePath()` and `--resources`, overrides for developers with a badge (D5, D9, D10); no toolchain; LEZ binaries copied per chain and checked against an accepted list (D12, RS L2; draft 5 corrects this: each chain's copies are checked against the sha256s it recorded at `init`, and the list was never built, 0.2.1-D16); run-time mode check (RS L8); the data tree gains `stagenet/lez/`, `stagenet/funder/`, `<mode>/lez/bin/` and `<mode>/secrets/ringdb/` (RS L1); outside `<data>` becomes nothing; `<data>` stays after uninstall (D4, RS L7); ports B+90 and B+91; `--port-base`; nothing written in the plugin folder.
- **4:** `serve --resources`; hello gains `package_version`, `platform` and `resources`; `missing` names package files; dev step 2 becomes `install-programs`; the stagenet own-chain setup with epoch 202 replaces the registration on the alpha's deployment (D3, Q2, RS L6); `lez_setup` changes meaning on stagenet; `funder_details` gains the balance and is stagenet only (D2, RS L4); state gains the image ids.
- **5:** no new `PROP`; the override flag travels in `stateJson`.
- **6:** the error card names the package; the funder card; `THIS COMPUTER`; the override badge; the image ids; stagenet's setup steps.
- **7:** download size and speed, disk growth, stagenet's outbound connections, uninstall, the Linux floor; the admin limit text for v2 (`LEZ` 10.1).
- **8:** T5-T13.
- **9:** D1-D19 with their alternatives.
- **10:** the catalogue and bundling facts.

Draft 4, D02 (13 December 2026, phase G task D02): in line with the final build reports and code. Measured test numbers (T6-T13) are left for the hand-off.

- **Header:** the D02 note.
- **2:** the LEZ binaries' WAL bound (a 64 MiB setting, a WAL under 80 MB) and no rapidsnark.
- **3:**
  - the data tree gains `coordinator/wallet-rpc.json` and `stagenet/node-pins-accepted.json`;
  - a new paragraph says how each wallet RPC gets the ring database (`serve --ringdb-dir`, `wallet-rpc.json`), the fallbacks, and stagenet's `stagenet/` subfolder.
- **4:**
  - the command `accept_node_pin`;
  - a new paragraph on node certificates: checked before first use, a match pins silently, and a mismatch emits `node_pin_mismatch` and pins nothing; loaded setups are checked too; the view's answer is still open;
  - the `node_pin_mismatch` event.
- **7:** the WAL bound.
- **8:**
  - T5: no rapidsnark libraries or rpath, and the size gate values;
  - T11: the 80 MB bound and the block count.
- **9:** D12's measured binary sizes; D14 without rapidsnark.
- **10:** the measured darwin-arm64 sizes.

Draft 4, D03 (13 December 2026, phase G round 3, task D03): in line with the round-3 reports F02, U02, N07, SF1 and the tests Y01, V01 and K02. Measured test numbers (T6-T13) stay for the hand-off, except dev's growth rate, which the README states (R3-D10).

- **Header:** the D03 note.
- **2:** a start accepted before or during the startup sweep runs after it (R3-D1); the sequencer's spawn record and the record-based stop (R3-D2).
- **3:** `XMR_PILOT_RESOURCES` (lookup order, `--resources`, the error card, the forwarded list); the spawn record in the data tree.
- **4:** the view's answer to a changed certificate replaces "not offered yet"; equivocation on the install's one set; state: `install-programs` with `build-programs` still read, the image ids (example and prose), `lez.admin` and its exception to the no-path rule.
- **5:** `SLOT acceptNodePin`; `node_pins` in `stateJson`.
- **6:** `ONE COMPUTER`; the operator command groups and their texts; the certificate notice and confirmation; the path exception for the operator commands.
- **7:** "this computer" in the view's limits; the info log cap; dev's measured growth.
- **8:** the fake's `XMR_FAKE_NODE_PIN`, `accept_node_pin`, `lez.admin` and real ids; the UI certificate case; the real UI run with `XMR_PILOT_RESOURCES`; round 3's new unit and node tests.
- **4 (repair R3-2-D03):** the State example's publish and consume `shown_as` say "this computer", as the 0.2.0 pilot writes them (`crates/xmr-pilot/src/wording.rs`, R3-1-F02).
- **Fix VF-D03 (13 December 2026, after the verification VJ):**
  - **1:** "on this computer" (VD-10).
  - **4:** node certificates are fetched and checked at every stagenet start, as VF-F02 implements (VD-6, VB2-1), and the "pinned" fingerprint is the recorded one after the first setup; `lez.programs`' image ids are the mode's trusted ids, compiled in (VD-3).
  - **6:** the image ids are compiled in, not read back by `show`, and the admin tool checks the deployed images (VD-3); the operator commands work only while the stagenet stack runs (VD-8).
  - **7:** the 0.2.0 list is on the catalogue page and in the README, not in the limits notice (VD-12); the disk each mode takes at its first start (VD-2).
  - **8:** T8 and T13 name the publisher (VP-2).

Draft 4, D04 (14 December 2026, phase G round 4, task D04): in line with the round-4 changes T1, T2 and T4, each statement checked against the code.

- **Header:** the D04 note.
- **3:** test bases from 19000 to 21900 (the bound of `crates/xmr-pilot/tests/supervision.rs` and `basecamp/tests/real-dev-e2e.mjs`, R4-D5); the pilot's refusal of a test base with a real `--data` still covers 19000-19999 only.
- **4:** every `start` runs or resumes a LEZ setup that is not done, a failed one too (`engine.rs` `start_lez_sequencer`), in the `lez_setup` row and in dev's setup rules.
- **8:**
  - the fake pilot's `start` resumes a setup that is not done and warns while one still runs (R4-D4, VB3-1); it re-reads its control file before every command too;
  - CI's job `unit-tests`: the unit suites on Linux x86_64 (R4-D1);
  - the package tests' port bases.
- **9:** D17 names `ci.yml`'s three jobs.
- **Checked and unchanged:** section 4's State example. `the_copy_matches_the_spec` (`crates/xmr-pilot/src/state.rs`) now compares its values too, so an edit to the example needs the same edit in the pilot's copy.

Draft 4, R5-D04 (14 December 2026, phase G round 4, after the repair R5-T2): each statement checked against the code.

- **8:**
  - the fake pilot's `stop`, and a mode switch through its control file, cut a running setup as the real `stop` does, and the next `start` resumes it with no warning (VR4-2); this replaces D04's "warns while one still runs";
  - round 3's node tests run the composed commands in `sh`, which must be there, and in `zsh` and `bash` where installed, and print why they skip a missing one (VR4-1).

Draft 4, D05 (14 December 2026, phase G round 4, after the CI1 fixes CF1 and CF2): each statement checked against the code.

- **8:** T6's `--data` is a new `mktemp` folder in a temporary folder (macOS under `$TMPDIR`, else `/tmp`; Linux under `/tmp`), because the pilot takes a base from 19000 to 19999 only with its data in one (section 3); CI1 put it under the runner's `$RUNNER_TEMP`, and the pilot refused the start. On Linux, `ci.yml`'s own run hides `/nix` with `nonix`, and the container without `/nix` is T7's dev start.

Draft 4, D06 (14 December 2026, phase G round 5, after L1 and L2): what CI2 found on Linux, each statement checked against the code.

- **Header:** the round 5 note.
- **2:** the one exception to "never from a tool's text": a failed LEZ setup step's detail, notice and diag end with its scrubbed cause (R5-D2).
- **4:** in "LEZ setup", the cause of one attempt, the diag `LEZ setup: the <mode> <command> attempt failed: <cause>`, the init retry's diag on a home never set up, the detail formats `(cause: …)`, `(cause, the same in each of N attempts: …)` and `(first cause: …; last cause, attempt N: …)`, and `pilot-state.json`'s `lez_setup.causes` `{step, first, last, attempts}` (`lez_setup.rs`); the same exception in the state notes.
- **6:** the view shows that cause in a failed setup's detail, through `lezText`; R3-D5 is the one exception for paths.
- **7:** Linux needs glibc 2.39 or later: Ubuntu 24.04+, Debian 13+, Fedora 40+ (Q7, R5-D1; CI2's check 10 found `GLIBC_2.39` in the five programs and LEZ's `sequencer_service` and `wallet`).
- **8:**
  - the scrubbing unit tests allow only that cause;
  - T5's floor is 2.39 (`check-static.sh` `GLIBC_FLOOR`), `GLIBCXX_` is recorded, not gated, and the self-test runs first on 7 fixtures, 6 of them from real ELFs;
  - T6's driver reads `/proc` on Linux and needs no `ps` (R5-D3), `test_driver.py` tests it, and a failed run repeats the pilot's error notices;
  - T7's `linux-checks.sh` turns a failed `docker pull`, `run` or `commit` into a FAIL and never stops without one (VR5-2);
  - the unit-tests job uploads `logs-unit-tests` on a failure, a cancellation or its timeout (VR5-1).
- **10:** the catalogue's 2.38 fact rechecked on its four Linux packages; this app needs `GLIBC_2.39` and `GLIBCXX_3.4.30`.
- **Not changed:** the admin tool's temporary folders. L1's fix that adds `/tmp` (`crates/xmr-lez-admin/src/layout.rs`) has not landed, and no list of them is in this file, the README or `LEZ`.

Draft 4, R7-D06 (14 December 2026, phase G round 5, after the repairs R7-L1 and R7-L2): each statement checked against the code.

- **8:**
  - T6: a process whose command line names `--data` and is left after the shutdown fails the run; the driver counts itself, its ancestors and always PID 1 as not the run's, because in the container of T7's dev start PID 1 is `e2e.sh`, which names `--data` (VR6-2; `driver.py` `ancestors`, `leftovers`), and `test_driver.py` checks that rule too;
  - CI's `unit-tests` job runs `scripts/ci/e2e/test_driver.py` (VR6-4), in T6 and in round 4's list of what the job runs.
- **Not changed:** the admin tool's temporary folders. L1's fix has now landed (R7-L1: `temp_roots` in `crates/xmr-lez-admin/src/layout.rs` lists `/tmp`, so on Linux a root under `/tmp` counts as temporary whatever `TMPDIR` is), so D06's "has not landed" no longer holds. This file lists only the pilot's temporary folders (section 3, `/tmp` among them); the admin's are listed in `crates/xmr-lez-admin/README.md`, and `LEZ` 7.6 quotes the usage text's "under `$TMPDIR`".

Disclaimer (12 December 2026; draft 3 stays the binding draft): **7:** the approved app disclaimer from `build-reports/phase-e-2026-12-11/PUBLISH-RULES.md` heads the limits notice and `metadata.json`'s description.

Draft 5 (17 December 2026, task DOC): the installable package 0.2.1, from `DESIGN-0.2.1` draft 2. Each item names its decision.

- **Header and title:** the draft 5 note; 0.2.1 statements govern.
- **2:** the coordinator's per-observer timeout (`observer_timeout_seconds`, 120 s stagenet, 60 s dev), the `attest` timeout (600 s, 180 s) and the health timeout (20 s, 10 s) (0.2.1-D12).
- **3:** LEZ built without RISC Zero's proving data (0.2.1-D15); each chain's copies are checked against its own recorded sha256s, and no list of accepted builds exists, correcting draft 4 (0.2.1-D16, RS L2); `setup.json`'s `node_trust` in the data layout (0.2.1-D10).
- **4:**
  - the hello's version 0.2.1 and the backend's hello log line (0.2.1-D21, D24);
  - `start` and `accept_node_pin` for per-node checks and joining while running;
  - "Node certificates": each node checked on its own, the CA check of kernal and boldsuck through `tls-verify`, the shipped pins kept, the stack at 3 of 5, the coordinator's and funder's fallback orders, wallet RPCs pinned to the verified certificate, `setup.json`'s shape, the join (0.2.1-D1 to D4, D7 to D10);
  - the backend's one question per (mode, node), kept while the stack runs, and the new notices;
  - agreements with fewer than five running observers, `observers_in` (0.2.1-D3);
  - the per-attempt diag line capped at 2,000 characters (`DESIGN-0.2.1` 6.3);
  - a chain this version cannot use, and `binaries_changed` (0.2.1-D17, D18);
  - `node_pin_mismatch` per waiting node; state's `waiting_for`, `busy`, `as_of`, `nodes`, `lez.sequencer_reason` and the setup phase `older_version`; the waiting and busy wording.
- **5:** `node_pins` per (mode, node); the hello log line.
- **6:** one card per waiting node with the new wording, the observer summary and the coordinator's and funder's nodes, waiting and busy rows, the attesting detail, the seven sequencer lines, the older-chain notice.
- **7:** the 0.2.1 download and disk figures ([CI1] placeholders until CI measures them).
- **8:** the 0.2.1 tests.
- **9:** D12 corrected (no accepted-builds list) and its 0.2.1 size; D18's gates reset; the 0.2.1 decisions in brief.
- **Changelog, draft 4:** section 3's entry corrected the same way (0.2.1-D16).
- **Brought in line with the built code (18 December 2026, task DOC2):**
  - **1:** tested in Basecamp 0.4.0 and 0.4.2 (0.4.2's own installer not yet).
  - **2:** the gate at execution asks the agreement's `observers_in` (all five for 0.2.0 records), waits 95 s in dev and 155 s on stagenet, and its held texts (her decision of 17 December 2026).
  - **4:** a CA node that cannot be reached runs in pin mode when it has a shipped or accepted pin; the coordinator and funder prefer nodes reached at this start; the CA check's reason is in the warning notice, not in the event; the accept notice "…waited only for it start now."; a first-pass bootstrap refusal fails the agreement, a later one leaves that observer out (`refused_later`, its red alert and detail); older-chain rule 3 only with a `deployment.json`, a stale record without its chain dropped, a moved `<data>` as a known limitation; `stack.nodes`.
  - **6:** the CA form of the question is not shown in 0.2.1 (no reason in the event).
  - **7:** the local darwin-arm64 sizes.
  - **8:** fake amount 0.607; T5's 0.2.1 gates (placeholders until CI1); T6's measured result; the stagenet tests as they ran; the new pilot tests.
  - **9:** D11-D14 worded as measured (the attestation itself no longer waits; `create` and LEZ publish and consume still do); her decisions of 17 December.
