# old-dev-chain: a Dev chain made by the pre-release alpha (no keys)

The shape of the Dev data the user's everyday Basecamp still held on 16 December
2026, after the upgrade to 0.2.0 (0.2.1 PLAN 6, design 5.4). Made by hand from
the code (P6a, 17 Dec); nothing was copied from a real data folder, and it holds
no keys, wallets or secrets.

- `dev/lez/dev/deployment.json`: format `xmr-lez-deployment/v1-alpha`, **no
  `programs_abi`**, `bin_dir` in the alpha's build folder (`…/alpha/run/lez/bin`),
  not the deployment's own `dev/lez/bin`. `init.complete` is true, so 0.2.0 tried
  to start its sequencer. Account ids and keys are placeholders.
- `dev/pilot-state.json`: the pilot's state with `lez_setup.done` naming every
  step, step 2 by its old name `build-programs`.

`@DATA@` stands for the data folder: a test copies `dev/` into a scratch data
folder and replaces `@DATA@` with that folder
(`lez_setup::test_support::install_old_dev_chain`). `chain_compat` finds this chain older by rules 1, 2
and 4 (design D17), each on its own.
