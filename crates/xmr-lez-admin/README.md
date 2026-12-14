# xmr-lez-admin

The admin CLI of the XMR attestation pilot on LEZ (`spec/LEZ-PROGRAMS-v1-alpha.md`, sections 7.1, 7.6 and 8.2). It sets up a deployment (a standalone LEZ sequencer on this Mac, its wallets and accounts), builds and deploys the two programs P and C, and sends every admin instruction: set registration, allow lists, pauses, consumer configuration, agreements and agreement blocks. It holds the one admin key.

Everything that touches LEZ or the wallet goes through `xmr-lez-client`: the identity check of 8.1, JSON-RPC, the `wallet` subprocess (lock, file modes, a config pinned to the deployment's port and zone), `tx-log.jsonl`, and the dry run, gas ceiling, send, poll, receipt and readback steps (`submit`), with the admin paying.

## Output and exit status

Every command prints one JSON object on stdout (u64 values as decimal strings, ids as base58 or lowercase hex) and exits:

| Status | When | `stage` |
|---:|---|---|
| 0 | the requested state holds, read back from LEZ | `applied`, `already_applied`, `ok` (`show`) |
| 2 | a local check or LEZ refused | `refused_locally` (with `code_name`, and `code` when the name is in the exit-code table), `refused_in_simulation`, `reverted` |
| 3 | the outcome is still open | `submitted`, `included`, `dropped`, `transitional` |
| 1 | any other error, including a sequencer that fails the identity check | `error`, `lez_error`, `unknown` (with `sequencer: down` or `unknown`) |

An admin instruction's object carries `outcome` (the client's: stage, op, tx, block, fee, dry run, code), the record read back, and `mode_warnings` (files the tool found wider than 0600/0700 and fixed).

## Deployments and roots

`--deployment NAME` (`[a-z0-9][a-z0-9_-]{0,47}`, not `secrets`, `bin` or `evidence`) names a deployment. Its files follow design 7.1:

```text
<root>/<NAME>/                deployment.json, tx-log.jsonl, agreements.jsonl, evidence/, programs/   (0700, files 0600)
<root>/secrets/<NAME>/        sequencer/, admin-wallet/, relayer-wallet/, *.first-run.txt, lez_standalone.log
alpha/run/lez/registered-sets.jsonl   the ledger of stagenet and dev registrations (never for throwaway)
<root>/registered-sets.jsonl          an app-dev root's own ledger
```

- Kinds `stagenet` and `dev`: `<root>` is `alpha/run/lez`. `--root` is refused.
- Kind `throwaway`: `--root DIR` is required, must be absolute and must resolve inside a temporary folder (`$TMPDIR`, `/tmp`, `/private/tmp`, `/private/var/folders`), never under `alpha/run`. Every command of a throwaway deployment takes the same `--root`. Commands that reach the sequencer or run `wallet` (all but `build-programs`) bind or reach loopback ports, so under Claude Code they run with the sandbox off; pass `--bin-dir` to `init` explicitly, since `$TMPDIR` differs inside and outside the sandbox. Convention: `--root $TMPDIR/xmr-lez-<label>` with an absolute path (inside and outside Claude Code's sandbox `$TMPDIR` differ, so write `$TMPDIR/…` out in full).
- Kind `app-dev` (`spec/APP-v1-alpha.md` 9 (a), the app's dev mode): see "Kind app-dev" below.
- Ports (8.3): P and P+1 inside 18800-18899; stagenet and dev outside 18849-18869; throwaway P in 18850-18868 (P+1 ≤ 18869). App-dev: P and P+1 outside 18800-18899 (below).
- `--alpha DIR` (or `$XMR_ALPHA_DIR`) points at `alpha/` when the binary runs from elsewhere; the default is the tree it was built from.

### Kind app-dev

One deployment per app data folder, for the app's dev mode (`spec/APP-v1-alpha.md` 3, 4 "LEZ setup" and 9 (a); review-security F16). The app runs every step as `xmr-lez-admin <command> --deployment dev --root <data>/dev/lez …`, starting with `init --kind app-dev --port B+40 --block-interval 2s --policy development --bin-dir <LEZ bin>`.

- **Root.** `--root DIR` is required, on every command, and must be absolute, with no `..`. It must not lie under `alpha/run` nor contain it. Unlike throwaway, it need not be temporary. A root under a temporary folder is created and must resolve inside one (tests). Any other root (the app's `<data>/dev/lez`) is not created by the layout check: it must exist, or its parent must, and `init` creates it. The root is used in canonical form (on macOS `/tmp/…` becomes `/private/tmp/…`; on Linux `/tmp` is itself canonical and counts as temporary whatever `TMPDIR` is), which is the form `lez_standalone.py` and the client's identity check compare (T01).
- **Policy.** Only `development` (the default for app-dev). `stage-a` is refused.
- **Ports.** P and P+1 must both lie outside 18800-18899. 18840-18849, kept for the real LEZ deployments in `run/lez`, are refused by name (so P = 18839 is refused too). P is at least 1024 and P+1 at most 65535. This is the same rule as `lez_standalone.py setup --app-dev` (`check_app_dev_ports`).
- **Block interval.** Defaults to 2 s.
- **Sequencer home.** `init` runs `lez_standalone.py setup … --app-dev`, so the home records `app_dev: true` and its port pair, and `start`, `status`, `health` and `wallet-config` accept only that pair.
- **Test keys.** `register-set` refuses, as on `dev`, any key from `alpha/vectors/*.json` or the unit tests' fixed secrets. It also refuses the public keys of LEZ's two published test secrets (`Justfile:178-179`); the other kinds' key sets are unchanged. `init` sweeps LEZ's published test accounts, as for every kind.
- **Ledger.** `register-set` writes ahead to `<root>/registered-sets.jsonl`, under a lock on `<root>/.xmr-lez.lock`, never to `alpha/run/lez/registered-sets.jsonl`. That ledger suffices because the dev keys never leave `<data>/dev`, and the app's `reset_dev` removes the keys and the ledger together. Ledger lines carry `"kind": "app-dev"`.
- **On disk.** `deployment.json` holds `"kind": "dev"` and `"app_dev": true`, because `DeploymentKind` belongs to `xmr-lez-client`, which has no `app-dev` variant. Readers of the file other than this tool see kind `dev`. This tool reads the pair as kind `app-dev`. It refuses the marker on any other kind, or with any value but `true`, and it refuses a plain `dev` deployment under `--root`. `init` and `show` print `"kind": "app-dev"`.
- **Deploy.** `--immutable` is not required (the app passes it).
- Under Claude Code, app-dev commands that reach the sequencer run with the sandbox off, as for throwaway. Tests use their own port block and a root under `$TMPDIR/…`.

Every command that sends (`deploy`, `fund` and the admin instructions) starts with R1: it loads `deployment.json`, checks the kind against the root, refuses a deployment whose `init` did not complete (`InitIncomplete`), fixes and reports wider file modes under `secrets/<NAME>`, and runs the identity check of 8.1. A sequencer that fails it stops the command (`stage: unknown`, exit 1, nothing sent). The check runs again, with the same pid required, just before each send, after each readback, and before `create-agreement` and `deploy` write their files (review-tools H2); a failure there gives `stage: unknown` and leaves the transaction for the next run to resume. `build-programs` checks the kind and the init marker (it does not touch LEZ); `show` runs the identity check and prints the init marker instead of refusing.

## Commands

```text
xmr-lez-admin init           --deployment NAME --port P [--kind stagenet|dev|app-dev|throwaway] [--root DIR]
                             [--block-interval 15s] [--bin-dir DIR] [--copy-binaries] [--policy stage-a|development]
                             [--app-id ID] [--genesis-balance N] [--relayer-funding N]
xmr-lez-admin build-programs --deployment NAME [--root DIR] [--build-root DIR]
xmr-lez-admin deploy         --deployment NAME [--root DIR] [--immutable]
xmr-lez-admin fund           --deployment NAME [--root DIR] --initial-key HEX --amount N
xmr-lez-admin register-set   --deployment NAME [--root DIR] --observers FILE
xmr-lez-admin allow-set      --deployment NAME [--root DIR] --app-id ID --set-id HEX
xmr-lez-admin disallow-set   --deployment NAME [--root DIR] --app-id ID --set-id HEX [--emergency]
xmr-lez-admin pause-app | unpause-app            --deployment NAME [--root DIR] --app-id ID
xmr-lez-admin consumer-config --deployment NAME [--root DIR] --app-id ID --allowed-set HEX… --min-threshold T
                              --max-amount ATOMIC [--emergency] [--expect-allowed-set HEX…|none]
xmr-lez-admin consumer-pause | consumer-unpause  --deployment NAME [--root DIR] --app-id ID [--reason TEXT]
xmr-lez-admin create-agreement --deployment NAME [--root DIR] --coordinator-data DIR --agreement HEX [--beneficiary ACCOUNT]
xmr-lez-admin block-agreement  --deployment NAME [--root DIR] --app-id ID --agreement HEX --reason TEXT
xmr-lez-admin show           --deployment NAME [--root DIR] [--app-id ID]
```

### `init` (8.2 step 1)

Defaults: kind `stagenet`, policy `stage-a` (stagenet takes only `stage-a`, dev and app-dev only `development`, throwaway either), block interval 15 s (2 s for throwaway and app-dev), app id `xmr-attestation-pilot-alpha`, genesis 3 × 10^13 to the admin, relayer funding 10^12. `--bin-dir` is the in-process build (`PROVE=1`), default `$LEZ_BIN_DIR`, else `$TMPDIR/lez-standalone-d/target-prove/release`; `--copy-binaries` copies `sequencer_service` and `wallet` to `<root>/bin` with `SHA256SUMS` (8.1). Steps:

1. Refuses if `<root>/<NAME>/deployment.json` or `<root>/secrets/<NAME>` exists (`AlreadyInitialized`).
2. Writes each wallet's `wallet_config.json` and creates, each inside its wallet home, the admin, P's header and C's header accounts (admin wallet) and the relayer account (relayer wallet). A first run's output, with the recovery phrase, goes only to `<wallet>.first-run.txt`. Each account id is checked to derive from its initial key.
3. `lez_standalone.py setup --genesis-key <admin initial key> --genesis-balance N` (plus `--app-dev` for kind app-dev), then `start` (output to `secrets/<NAME>/lez_standalone.log`).
4. Reads `getZoneId`, stores it and pins it as `zone_id` in every wallet config; runs the identity check; requires the admin to hold exactly the genesis supply.
5. **Sweeps LEZ's published test accounts** (`7VDm7YRP…` and `6AtC7ekA…`, funded on every chain by the pre-genesis state): imports both published secrets (`Justfile:178-179`) into a temporary wallet home `secrets/<NAME>/sweep-wallet`, moves from each the largest amount the reserve allows (`balance − reserve`, the reserve read from a one-unit dry run) to the admin with `auth-transfer send --to Public/<admin>`, once more if what is left still pays, then requires that a one-unit transfer from each can no longer pay (its dry run is refused with `Can not pay for operation`, or its balance is below that transfer's reserve). Each transfer is logged in `tx-log.jsonl` and followed to its receipt and the admin's balance. The temporary home and its first-run file are deleted whatever happened. Both residues and the fees go into `deployment.json` (`published_test_accounts_sweep`).
6. Funds the relayer by its initial key (as `fund`) and checks its balance.
7. Marks `deployment.json` `"init": {"complete": true}`.

If any step after `start` fails, `init` stops the sequencer, leaves the deployment marked incomplete (so no other command uses it) and says to remove both folders and run `init` again. Output: the accounts and initial keys, the zone, the sweep (per account: balance before, amounts, transactions, fees, residue, how it was shown unable to pay), the relayer funding, the admin's balance.

### `build-programs` (8.2 step 2)

Runs `alpha/lez/programs/build.sh` with `XMR_LEZ_ADMIN` (the admin), `XMR_LEZ_ATTEST_PROGRAM` (P's header account) and `XMR_LEZ_POLICY` from `deployment.json`, `XMR_LEZ_OUT_DIR=<root>/<NAME>/programs` and `CARGO_HOME=alpha/.cargo-home`. `--build-root` sets `XMR_LEZ_BUILD_ROOT` (the app passes `$TMPDIR/xmr-pilot-build-<instance>/src`; default `$TMPDIR/xmr-lez-programs-<admin>/src`, this deployment's own; fix agent, 11 December, review-programs M-1). build.sh holds a lock on the root's folder for its whole run, and refuses a binary that does not carry this build's parameters. Checks that `programs.json` carries this deployment's admin, P id and policy, that each `.bin` carries the same as its parameter mark (`XMR-LEZ-PARAMS/1` | admin | P id | policy, written by `guest/build.rs`), that each `.bin`'s sha256 matches, and that each user ELF needs 1 to 20 segments. Records image ids and sha256s in `deployment.json`; refuses a different image for a program already deployed (`AlreadyDeployed`). The build log goes to `evidence/build-programs.log`. Output: per program the image id, `.bin` path and sha256, user ELF size and segment count.

### `deploy` (8.2 step 3)

Refuses kind `stagenet` without `--immutable` (`ImmutableRequired`) and a deployment not built (`NotBuilt`). P first, then C: unless the header already reads back, creates exactly `segment_count(user ELF)` = ceil(len / 98,304) fresh segment accounts in the admin wallet, records them, runs `wallet program-loader deploy --elf … --header … --segments … [--immutable] --payer <admin>`, waits for every transaction's inclusion and receipt (n + 1 transactions) and requires the printed header id to be the recorded one. A deploy that failed part-way uses a fresh set of the same size on the next run. Then reads each header back at the loader (`LoaderEntry::Header`) and requires the recorded image id, the requested `immutable` flag and the first recorded segment; stores the readback in `deployment.json`. Output: per program the segments, transactions (block, fee, success) and the header readback.

### `fund`

A transfer of `--amount` from the admin to the account whose initial key is `--initial-key` (`00` and 64 lowercase hex digits; never the admin itself), sent as `wallet auth-transfer send --to-initial-key` (7.2: a recipient whose key lives in another wallet home is named by its key), read back as the recipient's balance grown by the amount. Output: recipient id, balances before and after, the outcome.

### `register-set`

`--observers FILE`: the observers' deployment file (the set under `deployment`) or a bare set object `{threshold, set_epoch, observers: [{observer_id, public_key}], observer_set_id}`. Builds the registry with `Registry::new` and requires its id to equal `observer_set_id`. Refuses `ThresholdAboveCap` (t > 5); on `stagenet`, `dev` and `app-dev` any key from `alpha/vectors/*.json` or from the unit tests' fixed secrets `[i; 32]`, and on `app-dev` also LEZ's published test keys (`TestKeyOnRealDeployment`); on `throwaway` any other key (`NonTestKeyOnThrowaway`); on `stagenet`, `dev` and `app-dev` a set its ledger lists for another zone (`SetRegisteredElsewhere`). On stagenet and dev the ledger line (set id, deployment, kind, zone, P and C ids, time) is appended to `alpha/run/lez/registered-sets.jsonl` before the send, under an exclusive lock on `alpha/run/lez/.xmr-lez.lock`; on app-dev the same happens with `<root>/registered-sets.jsonl` and `<root>/.xmr-lez.lock`. The lock is held until the send's outcome is known (fix agent, review-tools M1): a line means "this set may be registered on this zone", so an interrupted registration still blocks the set elsewhere. A registry that the protocol refuses is reported under its own name when the exit-code table has one (`DuplicatePublicKey`, code 33), else `BadObservers`. Output: the set as read back, the ledger action.

### `allow-set`, `disallow-set`, `pause-app`, `unpause-app`

`AllowSet` refuses a set without a `SET` record (`UnknownObserverSet`) and a fifth set (`AllowListFull`). `DisallowSet`, `SetAppPaused` refuse an app without `APP` (`UnknownApp`). `disallow-set` lists the agreements it would strand (from `agreements.jsonl`: bound to the set, not expired at the next height, no `VP` and not blocked, as one consistent read) and refuses `WouldStrandAgreements` unless `--emergency`; the list is printed either way. Output: the `APP` record read back.

### `consumer-config`, `consumer-pause`, `consumer-unpause`

`consumer-config` refuses values `SetConfig` would refuse (`BadConfig`: 1 ≤ T ≤ 5, max ≥ 1, 1 to 4 distinct sets), a set without `SET` (`UnknownObserverSet`) or whose threshold is below T (`BelowConsumerMinimum`), and, unless `--emergency`, a change that drops a set while agreements bound to it are unexpired and have no `USED` (`WouldStrandAgreements`). It never sends a pause flag: the first `SetConfig` creates `CFG` paused, later ones keep the stored flag, which it prints. `consumer-pause` and `consumer-unpause` refuse an app without `CFG` (`NotConfigured`) and record `--reason` in `tx-log.jsonl`. Output: the `CFG` record read back.

**`--expect-allowed-set HEX…|none` (compare-and-set; review-security F12, design `APP` 4 stagenet setup step 3).** The allowed-set list the caller read from `CFG`, every id in `CFG`'s order, or `none` when it read no `CFG` record (`none` stands alone). `consumer-config` replaces the whole list, so a caller that reads `CFG`, adds a set and sends the result would undo an operator's emergency change made in between (`LEZ` 8.3: a set dropped with `--emergency`). With the option the change is a compare-and-set:

- Every `consumer-config` on a deployment, with or without the option, holds an exclusive lock on `<deployment>/.consumer-config.lock` from its first `CFG` read until its send's outcome is known. A second one waits up to ten minutes, then stops with exit 1.
- Under the lock it reads `CFG` and compares its list with the option's, exactly: the same ids in the same order. It compares again right before the send: after an earlier open `consumer-config` transaction in `tx-log.jsonl` is followed to its end and after the "already holds" check, before the dry run.
- If either compare differs it refuses with `AllowedSetChanged` (exit 2, `stage` `refused_locally`; the output adds `expected_allowed_sets` and `stored_allowed_sets`). Nothing is simulated, logged or sent. The caller reads `CFG` again and decides; the pilot retries once and raises an alert.
- A configuration that already holds in full sends nothing (`already_applied`), whatever the option says: that cannot undo anything, and makes a retry after an applied send safe.
- Without the option nothing is compared and the command behaves as before, except that it takes the lock.
- The output adds `expect_allowed_set` (the list, or `null` for `none`) when the option is given.

The lock serializes `consumer-config` runs of this tool on this Mac only. A `SetConfig` sent some other way with the admin key is not covered; the compare right before the send narrows that window to the dry run and the send.

### `create-agreement`

Reads `<coordinator data>/agreements/<HEX>/agreement.json` strictly (never its recipient address) and refuses unless `bootstrap` is `{}` and `candidate` is `null` (`AgreementBootstrapped`, `CandidateExists`, `NoCoordinatorRecord`, `BadCoordinatorRecord`), and unless the record carries `"address_withheld": true`, which the coordinator writes only when its `create` ran with `lez_agreement_required` and so withheld the address (`AddressNotWithheld`; fix agent, review-tools H1). Applies the statement field rules and the deployment's policy, reads `CFG` and refuses what consumption would refuse (`NotConfigured`, `SetNotAllowed`, `AmountAboveCap`) and an agreement already expired at the next height (`Expired`); an existing `AGR` with other fields is `AgreementExists`. Sends `CreateAgreement` with `action_reference` = 2.3's hash and `beneficiary` = `--beneficiary` (default the admin). After `AGR` reads back and the identity check passes again, it appends `agreements.jsonl` and then writes `agreements/<HEX>/lez-agreement.json` (0600, atomically: `deployment`, `zone_id`, `consumer_program`, `agr_block`, `created_at_lez_height`), in that order so that the stranding checks see every agreement whose address may be released (review-tools L11). A rerun after a crash finds `AGR`, sends nothing and writes the file. Output: the `AGR` record, the file written.

### `block-agreement`

Requires `--reason` (recorded in `tx-log.jsonl`), refuses an agreement whose `USED` holds a consumption (`AlreadyConsumed`), sends `BlockAgreement` and reads `USED` back as blocked (tag `0x26`). Irreversible. Output: `USED` read back.

### `show` (8.2 step 6)

Reads, as one consistent read: both headers at the loader, `APP`, `CFG`, every set they name, and for each agreement in `agreements.jsonl` (of `--app-id`, default the deployment's) `AGR`, `VP`, `USED` and `ACT`; the admin's, the relayer's and the published test accounts' balances. Prints them with the deployment's ids, image ids, header readbacks, the sweep record and the init marker, and writes the same object to `evidence/show-<time>.json`. A sequencer that fails the identity check gives `stage: unknown`, exit 1, and no records.

## Tests

```text
cd alpha && CARGO_HOME=$PWD/.cargo-home cargo test --offline -p xmr-lez-admin
```

Host tests, no chain: arguments, the layout and its roots, ports and names, kind app-dev (its roots, policy, ports with 18840-18849 refused by name, its ledger path, its key set, the `--app-dev` setup arguments, `init`'s refusals before anything is created, and `build-programs` honouring `--build-root` with a stand-in `build.sh` in a scratch alpha folder), the test-key rules (with the real vectors and the real stagenet set, read-only), the registered-sets ledger on a scratch file, the stranding lists, the consumer-config checks, `--expect-allowed-set` (its values, the exact compare, the lock, and `consumer-config`'s send against a scripted sequencer and wallet: it proceeds with the current list, refuses any other with `AllowedSetChanged` and exit 2 sending nothing, compares after an open transaction settles, and changes nothing without the option), the agreement field and `CFG` checks, the coordinator's record rules (every real stagenet record is refused, read-only) and the `lez-agreement.json` contract, the account id of an initial key, the `ProgramBinary` parser and segment count, the pre-checks on records read from LEZ (`ThresholdAboveCap`, `UnknownObserverSet`, `AllowListFull`, `UnknownApp`, `NotConfigured`, `AlreadyConsumed`, `AgreementExists` field by field), the init marker (`InitIncomplete`), numbers and intervals, resuming an open transaction from `tx-log.jsonl`, and the sweep (its secrets against LEZ's own source, one and two rounds, every way it stops, the record holding no secret).
