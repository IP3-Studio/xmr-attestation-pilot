# LEZ integration runner (design 9.2), programs ABI v2

`phase_d_standalone.py` sets up one **app-stagenet** deployment (programs ABI v2, policy stage-a, 2 s
blocks) on a fresh standalone sequencer, runs the cases of design 9.2 on that one chain, writes the
evidence file of 9.4, and stops every sequencer it started (Ctrl-C included). Cases live in modules
`pd/cases_*.py`; the runner finds them by name.

v1 is frozen (tag v1-alpha, the alpha's `target/release`): the v2 tools refuse a v1 deployment, so no v1
case runs here (phase G design T3). The setup is ADMIN_CLI_V2: `init --kind app-stagenet --copy-binaries`,
`install-programs --from lez/programs/prebuilt/v2`, `deploy --immutable`, `register-set`, `allow-set`,
`consumer-config`, `show`, `consumer-unpause`. An app deployment refuses every compiled-in test key, so
the observer set is this run's own: observer i's secret is derived from a random per-run salt
(`pd/ref.py: use_run_keys`).

The v2 cases (`pd/cases_v2.py`): **DEP-6** the beaten sweep (review-security M2 fix 3), **B1-1** a second
`SetConfig` naming another P is `BadConfig` on chain, **B1-2** a `Consume` naming another program exits
83 `AttestProgramMismatch` on chain.

## Running

From the repository root, **with the sandbox off** (it binds loopback ports and runs `sequencer_service` and `wallet`):

```text
python3 -I lez/tests/phase_d_standalone.py --ports 19600,19602 --tools-dir DIR --lez-bin-dir DIR
        [--released-lez-bin-dir DIR] [--cases all|ID,ID…] [--block-seconds 2]
        [--root DIR] [--evidence PATH] [--label NAME] [--keep-root] [--list]
```

- `--ports A,B`: each chain uses P and P+1, inside 19600-19699 (outside 18800-18899, as app kinds
  require). A is the main chain; B is used only if a case asks for the fallback chain (CON-003's 15 s home).
  DEP-6 uses A+4 and A+5 for its own chain on LEZ as released.
- `--tools-dir`: the v2 `xmr-lez-admin`, `xmr-lez-relayer`, `xmr-coordinator` (the `bin/` of
  `nix build .#alpha-programs`). Nothing is built here.
- `--lez-bin-dir`: `sequencer_service` and `wallet` of `nix build .#lez` (patches 0001 and 0002).
- `--released-lez-bin-dir`: LEZ v0.4.1 as released (its published test accounts funded), for DEP-6's
  beaten sweep. Without it DEP-6 fails its "LEZ as released given" check after the Nix part.
- `--cases`: `all` (default) or ids. `--list` prints the registered cases in run order.
- `--label`: names your root and deployments. **Use your agent label.**
- `--root`: the root (default `$TMPDIR/xmr-lez-it-<label>-<time>`); deleted at the end unless
  `--keep-root`. Chain A is `<root>/a`, chain B `<root>/b`, DEP-6's `<root>/sweep-released`.
- `--evidence`: default `$TMPDIR/xmr-lez-it-evidence-<date +%F>.json`.

Exit status: 0 all selected cases passed; 1 a case failed; 2 setup failed; 130 interrupted. Each case
prints one line `[status] ID (secs)` plus every failed check as expected vs actual.

## Adding a case module

Create `pd/cases_<name>.py` (only that file; do not edit the runner's files):

```python
from . import common as cm
from . import ref

def att_002(ctx, rec):
    agr = ctx.agreement("att002", create=False)          # Publish does not need AGR
    pk = ctx.package(agr, "att002", signers=(1, 2))      # 2 valid approvals
    dr = ctx.dry_run(ctx.publish_call(pk.sb, pk.approvals), label="dry run Publish (2 approvals)")
    rec.note("dry_run", dr)
    rec.check("simulated exit code", cm.EXIT["BelowThreshold"], dr["code"], reason=dr["reason"])

CASES = [("ATT-002", att_002, False)]   # (id, function, mutates_shared)
```

Rules:

- A case makes its own agreements (`ctx.agreement` gives each a unique id) and never relies on another case.
- `mutates_shared=True` when it changes shared state (app pause, `DisallowSet`, rotation, consumer config or
  pause). It must restore that state before it returns, also on failure (`try/finally`). The runner runs
  these after all others, in table order (`pd/cases.py: TABLE_ORDER`).
- A failing check does not stop the case; an exception fails the case, not the run.
- `rec.check(name, expected, actual, ok=None, **detail)` records one check (ok defaults to `expected == actual`);
  `rec.note(key, value)` stores data for the evidence (exit codes, receipts, gas, fees, readbacks).
  A case with no checks is reported `no_checks`, which counts as failed.
- Never put secrets in notes. Use only the unit tests' fixed keys (`ref.secret(i)`) or `alpha/vectors` keys.

## Helper API (`ctx` is a `pd.chain.Ctx`)

**Deployment:** `ctx.P`, `ctx.C` (program ids, base58), `ctx.app_id`, `ctx.set_id` (bytes, the 3-of-5 set of
observers 1-5, keys `[i;32]`), `ctx.admin_id`, `ctx.relayer_id`, `ctx.zone_id`, `ctx.payer` (the runner's
funded payer), `ctx.setup` (JSON of every setup step: `init`, `build`, `deploy`, `register_set`, …),
`ctx.dep_dir`, `ctx.secrets`, `ctx.coord_dir`, `ctx.work`, `ctx.port`, `ctx.block_seconds`.

**CLIs** (return `Cmd`: `.rc`, `.json`, `.stage`, `.code`, `.stdout`, `.stderr`; every run is logged):
- `ctx.admin(cmd, *args, label=)`: `xmr-lez-admin <cmd> --deployment … --root … args`.
- `ctx.relayer(cmd, *args, label=)`: `xmr-lez-relayer --deployment <dir> <cmd> args` (`cmd` may be `"plan publish"`).
- `ctx.publish(pk)`, `ctx.consume(pk)`: the relayer on a package.
- `ctx.run(argv, label, env=, secret=)`: any command (`secret=True` keeps its output out of the evidence).

**Test inputs** (independent reference, `alpha/reference/python`; module `pd.ref` wraps it as `ref.ref`):
- `ctx.agreement(label, amount=, not_after=, app_id=, set_id=, create=True, beneficiary=)` → `Agreement`
  (`.id`, `.hex`, `.create` = the `create-agreement` Cmd). Writes the coordinator record; `create=False` skips `CreateAgreement`.
- `ctx.package(agr, label, signers=(1..5), approvals=, statement_bytes=, path=, **statement_fields)` → `Package`
  (`.st` statement, `.sb` bytes, `.sh` hash, `.approvals` [(observer_id, sig)], `.path`, `.pkg`). Any statement
  field can be overridden (`txid=`, `output_index=`, `version=`, …).
- `ref.sign(sh, signers, label)`, `ref.check_approvals(sh, approvals, reg=None)` → `(count, None)` or `(None, error)`,
  `ref.statement(...)`, `ref.encode(st)`, `ref.statement_hash(sb)`, `ref.registry_bytes(threshold, observers, epoch)`,
  `ref.observers(n, first)`, `ref.observers_file(path, ...)` (for `register-set`), `ref.set_id(reg)`, `ref.h(label)`.

**Raw instructions through the wallet** (`Call(program, message, to, actors)`):
- `ctx.publish_call(sb, approvals, app_id=, agreement_id=, txid=, output_index=, message=)`,
  `ctx.consume_call(sb, action_ref=None, app_id=, agreement_id=, message=)`,
  `ctx.admin_call(program, message, to_seed, extra=(), signer=None)` (signer defaults to the admin). Send it
  with `payer=ctx.admin_wallet()` (the admin's wallet home holds the signing key); for a relayer-signed call use
  `signer=ctx.relayer_id` and `payer=ctx.relayer_wallet()`. Never run a raw call in a wallet home while a CLI uses it.
- Messages: `cm.msg_read/publish/register_set/allow_set/disallow_set/set_app_paused/consume/set_config/
  set_paused/block_agreement`, or `cm.W()` to write any Borsh.
- `ctx.dry_run(call, payer=None, label=, gas_limit=)` → `{applies, code, code_name, reason, declared_gas,
  metered_cycles, wire_bytes, fee_at_head, reserve_at_head, cannot_pay, rc}`.
- `ctx.send(call, payer=None, label=, allow_revert=True, gas_limit=None)` → `{tx, block, receipt{success, fee},
  tx_bytes, simulated_revert, rc}`.
- `ctx.send_parallel([(call, payer, label), …])`: starts all sends at once (same-block cases).
- `ctx.new_payer(label, amount=10**11)` → `Payer(home, account_id, initial_key)`: own wallet home, funded by
  the admin by its initial key. `ctx.new_wallet_home(label)` for a bare home.

**Reading LEZ** (independent decoders, `pd.common`):
- `ctx.height()`, `ctx.wait_height(h)`, `ctx.wait_blocks(n)`, `ctx.balance(b58)`, `ctx.rpc(method, params)`.
- `ctx.record(program, seed)` → decoded record or `None` (absent = null view or empty state).
- `ctx.records(app_id, agreement_id, txid=, output_index=)` / `ctx.pkg_records(pk)` → `{vp, out, agr, used, act, height}`,
  one consistent read.
- `ctx.header(program)` → `{image_id, program_first_segment, immutable}`; `ctx.tx(hash)` → `{block, tx_bytes}`;
  `ctx.receipt(hash)`.
- Seeds and PDAs: `cm.set_seed/app_seed/vp_seed/out_seed/cfg_seed/agr_seed/used_seed/act_seed`, `cm.pda(program, seed)`,
  `cm.seed_arg(seed)`, `cm.foreign_pda_arg(owner, seed)`, `cm.action_reference(agreement_id)`, `cm.decode_record(bytes)`,
  `cm.EXIT` / `cm.EXIT_NAME` (4.1), `cm.b58encode/b58decode`.

**Fallback chain:** `ctx.runner.second_chain(block_seconds=15)` sets up a second deployment on the second port
(once) and returns its `Ctx`; set `chain.case = ctx.case` while using it so its commands are tagged.
