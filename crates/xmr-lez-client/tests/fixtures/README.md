# Fixtures of xmr-lez-client

LEZ v0.4.1 at commit 3478211; the in-process build
(`$TMPDIR/lez-standalone-d/target-prove/release/{sequencer_service,wallet}`).

## `rpc/`: recorded on a live throwaway sequencer (10 Dec 2026, 17:00 UTC)

`lez_standalone.py setup --home $TMPDIR/xmr-d-client-live/seq-home --port 18852
--block-interval 2s` (default genesis template), `start`, then
`tests/live.rs` (`XMR_LEZ_LIVE_RECORD=1 cargo test -p xmr-lez-client --test live
-- --ignored`, sandbox off; see its header for the other variables) posted
each request and saved the raw reply body. Without `XMR_LEZ_LIVE_RECORD` the
same test only checks a live chain and writes nothing. Then `stop`;
the home was deleted. That chain only recorded shapes; nothing was funded or
sent. `7VDm7YRP…` is LEZ's published test account `PRIVATE_KEY_PUB_ACC_A`,
funded by the pre-genesis state on every chain (standalone README); it was only
read.

| File | Request |
|---|---|
| `checkHealth.json` | `checkHealth []` |
| `getZoneId.json` | `getZoneId []` |
| `getLastBlockId.json` | `getLastBlockId []` |
| `getBlock.json`, `getBlock-unknown.json` | `getBlock [1]`, `getBlock [18446744073709551615]` |
| `getTransaction-unknown.json` | `getTransaction ["0707…07"]` |
| `getTransactionReceipt-unknown.json` | `getTransactionReceipt ["0707…07"]` |
| `getFeeState.json`, `getSequencerStatus.json` | `[]` |
| `getAccount-absent.json`, `getAccount-test-account.json` | `getAccount ["<base58>"]` |
| `getAccountBalance-test-account.json` | `getAccountBalance ["7VDm…"]` |
| `getAccountsNonces.json` | `getAccountsNonces [["7VDm…"]]` |
| `getAccountView-native.json` | `getAccountView [{"account_id":"7VDm…","program_account_id":"1111…"}]` |
| `getAccountView-other-program.json` | the same account at the loader `JAQ5…`: exists, empty state `[]` (the presence rule's "absent") |
| `getAccountView-absent.json` | an account that does not exist: `null` |
| `getAccountView-clock.json` | the clock actor `4Bdc…@7tim…`: the wire crate's clock ids name a state (block id 3, then a timestamp) |

Not recorded live (no user transaction was sent): `getTransaction` and
`getTransactionReceipt` for a known hash. Their shapes are the source's
(`Option<(LeeTransaction, BlockId)>` as `["<base64>", n]`; `TransactionReceipt`)
with the receipt values of `lez/standalone/README.md` ("Fresh-key genesis,
checked"), in `rpc.rs`'s `documented_shapes_parse`.

## `wallet/`

| File | Source |
|---|---|
| `dry-run-applies-readme.txt` | `lez/standalone/README.md` section 3 ("The dry run"), as printed there (it omits the `fee payer` and `signer authority` lines the source prints) |
| `dry-run-reverts-exit-code.txt` | constructed from the format strings of `lez/wallet/src/fees.rs:126-147` and `lee/state_machine/src/error.rs:51` (code 50) |
| `dry-run-live.txt`, `dry-run-live.stderr.txt` | live: `wallet --dry-run program call --program <clock program> --message-hex ff --to <clock account>@<clock program> --payer Public/<fresh account>`; the clock panics |
| `dry-run-live-transfer.txt`, `…stderr.txt` | live: `wallet --dry-run auth-transfer send` from the fresh, unfunded account: no report, `Error: Can not pay for operation`, exit status 1 |
| `account-new-live.txt` | live: `wallet account new public --label shapes` (a first run): the two lines the driver keeps; the rest, with the recovery phrase, went to the first-run file only (deleted with the throwaway wallet home) |
| `account-new-readme.txt` | `lez/standalone/README.md`, "Fresh-key genesis, checked" |
| `send-readme.txt` | the two lines of `lez/wallet/src/lib.rs:1395-1396`; the README elides the hash (`739b612f…2fce6dc9`), so the middle digits here are zeros |
| `simulated-revert.txt` | constructed from `lez/wallet/src/lib.rs:205-210` with an exit-code reason (code 54) |
| `deploy-readme.txt` | constructed: four `Transaction hash is` / `included in block` pairs (`program_facades/program_loader.rs:190, :206`, blocks 22-25 as in the README) and `Program deployed. Header account id: 61VQ…` (`cli/programs/program_loader.rs:224`, the README's id); synthetic hashes |
