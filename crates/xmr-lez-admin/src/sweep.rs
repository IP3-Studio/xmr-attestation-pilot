//! The sweep of LEZ's published test accounts into the admin (design 7.1,
//! 8.2 step 1, 10.2; DEP-5; the user's decision of 11 December).
//!
//! LEZ v0.4.1 funds two accounts whose secrets it publishes
//! (`Justfile:178-179`) in the pre-genesis state of every chain, whatever the
//! genesis actions (`lez/testnet_initial_state/src/lib.rs:14-23`, `:36-37`).
//! `init` imports both secrets into a temporary wallet home under the
//! deployment's secrets folder, moves all it can to the admin, checks that
//! neither account can still pay for a one-unit transfer, records both
//! residues in `deployment.json` and deletes the temporary home. The secrets
//! are public test data, so their appearing on that wallet's command line
//! reveals nothing (7.1); they never go anywhere else.
//!
//! How much "all it can" is: a transfer's sender pays its own fee, and the
//! sequencer holds the fee reserve from the payer before the transfer runs
//! (`lez/wallet/src/lib.rs:2701-2725`), so the largest amount the wallet's
//! reserve check lets through is `balance - reserve`. A transfer's size does
//! not depend on its amount (a fixed-width `u128`), so a one-unit dry run
//! gives the reserve of the real one.

use serde_json::{json, Value};
use xmr_lez_client::files::TxLogEntry;
use xmr_lez_client::rpc::{Rpc, Transport};
use xmr_lez_client::submit::{self, Op, Readback, Stage, SubmitEnv};
use xmr_lez_client::wallet::{self, DryRun, Purpose, SendResult, WalletExec};
use xmr_lez_client::wire::ids;

/// One of LEZ's published test accounts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Published {
    /// The constant's name in `lez/testnet_initial_state/src/lib.rs`.
    pub name: &'static str,
    pub account_id: &'static str,
    /// The secret as `Justfile:178-179` imports it (published test data).
    pub secret: &'static str,
    /// What the pre-genesis state funds it with (`lib.rs:36-37`).
    pub initial_balance: u128,
}

pub const PUBLISHED: [Published; 2] = [
    Published {
        name: "PRIVATE_KEY_PUB_ACC_A",
        account_id: "7VDm7YRPvimbZgCzuFqCGf6RwPsTV3XY5W9DzT71oain",
        secret: "10a26a9aec7d34b82364eeae45c5294dbb0a764b000b94eeb9b58511dc487c4d",
        initial_balance: 10_000_000_000_000,
    },
    Published {
        name: "PRIVATE_KEY_PUB_ACC_B",
        account_id: "6AtC7ekAeMXh9QgiBoUnsb69SVEnCy9DMhCy4nmJDbkh",
        secret: "717940b1cc55e5d6b2066dbf1d9a3f26f212f4db08d02388177fcfedd8a9be1b",
        initial_balance: 20_000_000_000_000,
    },
];

/// The first transfer, and once more if what is left still pays (8.2).
pub const MAX_ROUNDS: usize = 2;

/// `account import public --secret S`.
pub fn import_args(secret: &str) -> Vec<String> {
    ["account", "import", "public", "--secret", secret].iter().map(|s| s.to_string()).collect()
}

/// `auth-transfer send --from Public/<from> --to Public/<to> --amount N`. The
/// recipient is the admin, which exists by then, so it is admitted without
/// key evidence; 7.2's initial-key rule is for recipients that do not exist
/// yet (8.2 step 1).
pub fn sweep_args(from: &[u8; 32], to: &[u8; 32], amount: u128, dry_run: bool) -> Vec<String> {
    let mut a = Vec::new();
    if dry_run {
        a.push("--dry-run".to_owned());
    }
    a.extend(
        ["auth-transfer", "send", "--from", &wallet::public(from), "--to", &wallet::public(to), "--amount", &amount.to_string()]
            .iter()
            .map(|s| s.to_string()),
    );
    a
}

/// A transfer's dry run.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Probe {
    /// The wallet refused before simulating: `Can not pay for operation`
    /// (the sender holds less than the amount).
    CannotPay,
    Report(DryRun),
}

/// Dry-runs a transfer of `amount` from `from` to `to`. A report must name
/// `from` as its fee payer: a wallet that does not hold `from`'s key cannot
/// simulate it at all, so a report also shows that the import worked.
pub fn probe<W: WalletExec>(w: &W, from: &[u8; 32], to: &[u8; 32], amount: u128) -> Result<Probe, String> {
    let out = w.run(&sweep_args(from, to, amount, true), Purpose::Transact).map_err(|e| e.to_string())?;
    if let Some(d) = wallet::parse_dry_run(&out.stdout) {
        let payer = ids::to_base58(from);
        let named = out.stdout.lines().any(|l| l.trim_start().strip_prefix("fee payer:").is_some_and(|p| p.trim() == payer));
        if !named {
            return Err(format!("the dry run of a transfer from {payer} does not name it as the fee payer"));
        }
        return Ok(Probe::Report(d));
    }
    if wallet::is_cannot_pay(&out) {
        return Ok(Probe::CannotPay);
    }
    Err(format!("the wallet printed no dry-run report (exit status {:?}; output not kept)", out.status))
}

/// What the sweep did to one account.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccountSweep {
    pub account: Published,
    pub balance_before: u128,
    /// Each transfer: round, amount, tx, block, receipt fee, stage.
    pub transfers: Vec<Value>,
    /// The sum of the amounts the admin received.
    pub swept: u128,
    /// What the account paid: `balance_before - swept - residue`.
    pub fees: u128,
    pub residue: u128,
    /// How the final one-unit dry run showed that it cannot pay.
    pub unable_to_pay: String,
}

impl AccountSweep {
    pub fn to_json(&self) -> Value {
        json!({
            "name": self.account.name,
            "account_id": self.account.account_id,
            "balance_before": self.balance_before.to_string(),
            "swept_to_admin": self.swept.to_string(),
            "fees": self.fees.to_string(),
            "residue": self.residue.to_string(),
            "transfers": self.transfers,
            "unable_to_pay": self.unable_to_pay,
        })
    }
}

fn rpc_err(what: &str) -> impl Fn(xmr_lez_client::rpc::RpcError) -> String + '_ {
    move |e| format!("{what}: {e}")
}

/// Sweeps one account (already imported into `env.wallet`) into `admin`.
pub fn sweep_account<T: Transport, W: WalletExec>(
    env: &SubmitEnv<'_, T, W>,
    account: &Published,
    admin: &[u8; 32],
) -> Result<AccountSweep, String> {
    let id = ids::account_id_from_base58(account.account_id).ok_or_else(|| format!("{}: not a base58 account id", account.account_id))?;
    let rpc = env.rpc;
    let balance_of = |who: &[u8; 32]| rpc.get_account_balance(who).map_err(rpc_err("getAccountBalance"));
    let balance_before = balance_of(&id)?;
    let mut transfers = Vec::new();
    let mut swept: u128 = 0;
    for round in 1..=MAX_ROUNDS {
        let balance = balance_of(&id)?;
        if balance == 0 {
            break;
        }
        // The reserve of a transfer from this account, from a one-unit dry run.
        let reserve = match probe(env.wallet, &id, admin, 1)? {
            Probe::CannotPay => break,
            Probe::Report(d) => {
                if let Some(r) = d.revert_reason {
                    return Err(format!("a one-unit transfer from {} reverts when simulated: {r}", account.account_id));
                }
                d.reserve_at_head
            }
        };
        // What is left cannot pay the reserve and move one unit.
        let Some(amount) = balance.checked_sub(reserve).filter(|a| *a >= 1) else { break };
        let d = match probe(env.wallet, &id, admin, amount)? {
            Probe::Report(d) => d,
            Probe::CannotPay => return Err(format!("the wallet refused to move {amount} of {balance} from {}", account.account_id)),
        };
        if let Some(r) = &d.revert_reason {
            return Err(format!("moving {amount} from {} reverts when simulated: {r}", account.account_id));
        }
        if d.declared_gas > Op::Fund.gas_ceiling() {
            return Err(format!("the sweep transfer declares {} gas, above the ceiling {}", d.declared_gas, Op::Fund.gas_ceiling()));
        }
        if d.reserve_at_head != reserve {
            return Err(format!(
                "the reserve of a transfer from {} moved from {reserve} to {} between two dry runs; nothing was sent",
                account.account_id, d.reserve_at_head
            ));
        }
        let admin_before = balance_of(admin)?;
        let out = env.wallet.run(&sweep_args(&id, admin, amount, false), Purpose::Transact).map_err(|e| e.to_string())?;
        let hash = match wallet::parse_send(&out) {
            SendResult::Sent { hash } => hash,
            SendResult::SimulatedRevert(r) => return Err(format!("the wallet's own simulation of the sweep transfer reverted ({r:?}); nothing was sent")),
            SendResult::NotSent { status } => {
                return Err(format!("the wallet printed no transaction hash for the sweep transfer (exit status {status:?}); nothing known sent"))
            }
        };
        // Logged as sent, then followed like any logged transaction (R12,
        // R13): inclusion, receipt and the admin's balance read back.
        let mut e = TxLogEntry::new(Op::Fund.as_str(), Stage::Submitted.as_str());
        e.tx = Some(ids::to_hex(&hash));
        e.declared_gas = Some(d.declared_gas);
        e.note = Some(format!("sweep round {round}: {amount} from published test account {} to the admin (design 8.2)", account.account_id));
        env.log.append(&e).map_err(|e| e.to_string())?;
        let target = admin_before.saturating_add(amount);
        let mut check = |rpc: &Rpc<T>| match rpc.get_account_balance(admin) {
            Ok(b) if b >= target => Readback::Holds,
            Ok(_) => Readback::NotHeld,
            Err(e) => Readback::Transitional(format!("getAccountBalance: {e}")),
        };
        let o = submit::resume(env, Op::Fund, None, None, None, &mut check)
            .map_err(|e| e.to_string())?
            .ok_or_else(|| "the sweep transfer just logged is not open in tx-log.jsonl".to_owned())?;
        let mut t = o.to_json();
        // Followed from the hash just logged, not resumed after a crash.
        if let Some(m) = t.as_object_mut() {
            m.remove("resumed");
        }
        t["round"] = json!(round);
        t["amount"] = json!(amount.to_string());
        t["reserve"] = json!(reserve.to_string());
        transfers.push(t);
        if o.stage != Stage::Applied {
            return Err(format!(
                "the sweep transfer {} from {} ended {}{}",
                ids::to_hex(&hash),
                account.account_id,
                o.stage.as_str(),
                o.detail.map(|d| format!(": {d}")).unwrap_or_default()
            ));
        }
        swept = swept.saturating_add(amount);
    }
    // DEP-5: the account can no longer pay for a one-unit transfer.
    let residue = balance_of(&id)?;
    let unable_to_pay = match probe(env.wallet, &id, admin, 1)? {
        Probe::CannotPay => "a one-unit transfer's dry run is refused: Can not pay for operation".to_owned(),
        Probe::Report(d) if residue < d.reserve_at_head => format!(
            "a one-unit transfer's dry run prints a report, but the balance {residue} is below its reserve {}, so the sequencer's fee screening drops it",
            d.reserve_at_head
        ),
        Probe::Report(d) => {
            return Err(format!(
                "{} still holds {residue}, which pays for a one-unit transfer (reserve {}); the sweep did not complete",
                account.account_id, d.reserve_at_head
            ))
        }
    };
    let fees = balance_before.saturating_sub(swept).saturating_sub(residue);
    Ok(AccountSweep { account: *account, balance_before, transfers, swept, fees, residue, unable_to_pay })
}

/// Imports every published secret into `env.wallet` (a fresh wallet home:
/// the first import creates its storage), then sweeps each account. The
/// caller deletes the wallet home whatever this returns.
pub fn sweep_all<T: Transport, W: WalletExec>(env: &SubmitEnv<'_, T, W>, admin: &[u8; 32]) -> Result<Vec<AccountSweep>, String> {
    for (i, account) in PUBLISHED.iter().enumerate() {
        // `CreateAccount`: the first import is the wallet's first run, whose
        // output (the throwaway home's own recovery phrase) goes only to the
        // first-run file, deleted with the home.
        let out = env.wallet.run(&import_args(account.secret), Purpose::CreateAccount).map_err(|e| e.to_string())?;
        if out.status != Some(0) {
            return Err(format!("importing {} failed (exit status {:?}; output not kept)", account.name, out.status));
        }
        // A later run prints the id; the first run's output is not kept, and
        // the dry runs below show its key is held.
        let printed = out.stdout.lines().find_map(|l| l.trim().strip_prefix("Imported public account Public/").map(str::to_owned));
        if i > 0 && printed.as_deref() != Some(account.account_id) {
            return Err(format!("importing {} printed {printed:?}, not {}", account.name, account.account_id));
        }
    }
    PUBLISHED.iter().map(|a| sweep_account(env, a, admin)).collect()
}

/// The `deployment.json` record of a complete sweep.
pub fn record(sweeps: &[AccountSweep], home_deleted: bool) -> Value {
    json!({
        "complete": true,
        "accounts": sweeps.iter().map(AccountSweep::to_json).collect::<Vec<_>>(),
        "residues": sweeps.iter().map(|s| (s.account.account_id.to_owned(), json!(s.residue.to_string()))).collect::<serde_json::Map<_, _>>(),
        "fees": sweeps.iter().map(|s| s.fees).fold(0u128, u128::saturating_add).to_string(),
        "swept_to_admin": sweeps.iter().map(|s| s.swept).fold(0u128, u128::saturating_add).to_string(),
        "temporary_wallet_home_deleted": home_deleted,
        "source": "LEZ Justfile:178-179; lez/testnet_initial_state/src/lib.rs:14-23, :36-37",
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::time::Duration;
    use xmr_lez_client::files::TxLog;
    use xmr_lez_client::rpc::ScriptedTransport;
    use xmr_lez_client::submit::{PollPolicy, ScriptedWallet};

    const ADMIN: [u8; 32] = [0xAD; 32];

    /// The LEZ source the constants come from (read-only).
    fn lez_src() -> PathBuf {
        crate::layout::alpha_dir(None).join("gate/lez-bench/lez-src")
    }

    /// `const NAME: [u8; 32] = [ 16, 162, … ];` as hex.
    fn const_hex(src: &str, name: &str) -> String {
        let at = src.find(&format!("const {name}: [u8; 32] = [")).expect(name);
        let rest = &src[at..];
        let body = &rest[rest.find("= [").unwrap() + 3..rest.find("];").unwrap()];
        body.split(',').map(str::trim).filter(|s| !s.is_empty()).map(|b| format!("{:02x}", b.parse::<u8>().unwrap())).collect()
    }

    #[test]
    fn published_secrets_are_lezs_own() {
        let root = lez_src();
        let Ok(state) = std::fs::read_to_string(root.join("lez/testnet_initial_state/src/lib.rs")) else { return };
        let justfile = std::fs::read_to_string(root.join("Justfile")).unwrap();
        let lines: Vec<&str> = justfile.lines().collect();
        for (i, p) in PUBLISHED.iter().enumerate() {
            assert_eq!(const_hex(&state, p.name), p.secret, "{}", p.name);
            // Justfile:178-179, one import line each.
            assert!(lines[177 + i].contains(&format!("account import public --secret {}", p.secret)), "Justfile:{}", 178 + i);
            assert!(ids::account_id_from_base58(p.account_id).is_some());
        }
        assert!(state.contains("PUB_ACC_A_INITIAL_BALANCE: u128 = 10_000_000_000_000"));
        assert!(state.contains("PUB_ACC_B_INITIAL_BALANCE: u128 = 20_000_000_000_000"));
        assert_eq!(PUBLISHED[0].initial_balance, 10_000_000_000_000);
        assert_eq!(PUBLISHED[1].initial_balance, 20_000_000_000_000);
    }

    #[test]
    fn transfer_arguments() {
        let from = ids::account_id_from_base58(PUBLISHED[0].account_id).unwrap();
        let a = sweep_args(&from, &ADMIN, 7, true);
        assert_eq!(a[..5], ["--dry-run", "auth-transfer", "send", "--from", &format!("Public/{}", PUBLISHED[0].account_id)]);
        assert_eq!(a[5..], ["--to", &format!("Public/{}", ids::to_base58(&ADMIN)), "--amount", "7"]);
        assert_eq!(sweep_args(&from, &ADMIN, 7, false)[0], "auth-transfer");
        assert_eq!(import_args("ab"), ["account", "import", "public", "--secret", "ab"]);
    }

    /// The wallet's dry-run report of a native transfer: no execution gas,
    /// so the reserve is the wire bytes at base fee 8.
    fn report(payer: &[u8; 32], wire: u64, revert: Option<&str>) -> String {
        let reserve = wire * 8;
        let action = match revert {
            None => "  action:           applies".to_owned(),
            Some(r) => format!("  action REVERTS:   {r} (fee is still charged)"),
        };
        format!(
            "Dry run: nothing sent\n  fee payer:        {}\n  declared gas:     0\n  metered cycles:   0\n  wire bytes:       {wire}\n  base fees:        exec 8 / stor 8 (height 9)\n  fee at head:      {reserve} (tip 0)\n  reserve at head:  {reserve} (max fee {})\n  signer authority: none\n{action}\n",
            ids::to_base58(payer),
            reserve * 2
        )
    }

    fn receipt(success: bool, wire: u64) -> String {
        format!("{{\"success\":{success},\"fee\":{{\"gas_exec\":0,\"gas_stor\":{wire},\"fee_base\":{},\"tip\":0,\"refund\":0}}}}", wire * 8)
    }

    struct World {
        rpc: Rpc<ScriptedTransport>,
        wallet: ScriptedWallet,
        log: TxLog,
        dir: PathBuf,
    }

    impl World {
        fn new(label: &str) -> World {
            let dir = std::env::temp_dir().join(format!("xmr-lez-admin-sweep-{label}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            let w = World { rpc: Rpc::new(ScriptedTransport::new()), wallet: ScriptedWallet::new(), log: TxLog::in_dir(&dir), dir };
            w.rpc.transport().set("getLastBlockId", "9");
            w
        }

        fn env(&self) -> SubmitEnv<'_, ScriptedTransport, ScriptedWallet> {
            static NOSLEEP: fn(Duration) = |_| {};
            SubmitEnv {
                rpc: &self.rpc,
                wallet: &self.wallet,
                log: &self.log,
                poll: PollPolicy { wait_blocks: 3, interval: Duration::ZERO, max_polls: 20, receipt_tries: 2 },
                sleep: &NOSLEEP,
                identity: &xmr_lez_client::submit::no_recheck,
            }
        }

        /// One account swept in one round to residue 0: balances read in
        /// the order sweep_account reads them.
        fn script_one_round(&self, id: &[u8; 32], balance: u128, wire: u64, hash: [u8; 32], admin_before: u128) {
            let t = self.rpc.transport();
            let reserve = u128::from(wire) * 8;
            let amount = balance - reserve;
            for b in [balance, balance] {
                t.push("getAccountBalance", &b.to_string()); // before, round 1
            }
            self.wallet.push(&report(id, wire, None), "", 1); // probe of 1 unit
            self.wallet.push(&report(id, wire, None), "", 1); // dry run of the amount
            t.push("getAccountBalance", &admin_before.to_string()); // the admin before
            self.wallet.push(&format!("Transaction hash is {}\nTransaction is included in block 11\n", ids::to_hex(&hash)), "", 0);
            t.push("getTransaction", &format!("[\"AAAA\", 11]"));
            t.push("getTransactionReceipt", &receipt(true, wire));
            t.push("getAccountBalance", &(admin_before + amount).to_string()); // readback
            t.push("getAccountBalance", "0"); // round 2: nothing left
            t.push("getAccountBalance", "0"); // residue
            self.wallet.push("", "Error: Can not pay for operation\n", 1); // final probe
        }
    }

    impl Drop for World {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    fn id(i: usize) -> [u8; 32] {
        ids::account_id_from_base58(PUBLISHED[i].account_id).unwrap()
    }

    #[test]
    fn one_account_is_swept_to_zero_and_cannot_pay() {
        let w = World::new("one");
        let a = id(0);
        w.script_one_round(&a, 10_000_000_000_000, 554, [0x51; 32], 30_000_000_000_000);
        let s = sweep_account(&w.env(), &PUBLISHED[0], &ADMIN).unwrap();
        assert_eq!((s.balance_before, s.swept, s.residue, s.fees), (10_000_000_000_000, 10_000_000_000_000 - 4432, 0, 4432));
        assert!(s.unable_to_pay.contains("Can not pay"), "{}", s.unable_to_pay);
        assert_eq!(s.transfers.len(), 1);
        assert_eq!(s.transfers[0]["stage"], json!("applied"));
        assert_eq!(s.transfers[0]["amount"], json!((10_000_000_000_000u128 - 4432).to_string()));
        // Dry run, dry run, send, final dry run; the send carries the amount.
        let runs = w.wallet.runs();
        assert_eq!(runs.len(), 4);
        assert_eq!(runs[2], sweep_args(&a, &ADMIN, 10_000_000_000_000 - 4432, false));
        assert_eq!(runs[3], sweep_args(&a, &ADMIN, 1, true));
        let stages: Vec<String> = w.log.entries().unwrap().into_iter().map(|e| e.stage).collect();
        assert_eq!(stages, ["submitted", "included", "applied"]);
        assert!(w.log.entries().unwrap()[0].note.as_deref().unwrap().contains("sweep round 1"));
    }

    #[test]
    fn a_residue_that_still_pays_is_swept_once_more_and_then_refused() {
        let w = World::new("two");
        let a = id(1);
        let t = w.rpc.transport();
        let (wire, reserve) = (554u64, 4432u128);
        // Round 1 leaves 5000 behind (say the base fee fell between the dry
        // run and the block): round 2 moves 5000 - 4432 = 568.
        for b in ["20000000000000", "20000000000000"] {
            t.push("getAccountBalance", b);
        }
        w.wallet.push(&report(&a, wire, None), "", 1).push(&report(&a, wire, None), "", 1);
        t.push("getAccountBalance", "100");
        w.wallet.push(&format!("Transaction hash is {}\n", ids::to_hex(&[1; 32])), "", 0);
        t.push("getTransaction", "[\"AAAA\", 11]").push("getTransactionReceipt", &receipt(true, wire));
        t.push("getAccountBalance", &(100 + 20_000_000_000_000u128 - reserve).to_string());
        t.push("getAccountBalance", "5000"); // round 2
        w.wallet.push(&report(&a, wire, None), "", 1).push(&report(&a, wire, None), "", 1);
        t.push("getAccountBalance", "7");
        w.wallet.push(&format!("Transaction hash is {}\n", ids::to_hex(&[2; 32])), "", 0);
        t.push("getTransaction", "[\"AAAA\", 12]").push("getTransactionReceipt", &receipt(true, wire));
        t.push("getAccountBalance", "575");
        t.push("getAccountBalance", "0");
        w.wallet.push("", "Error: Can not pay for operation\n", 1);
        let s = sweep_account(&w.env(), &PUBLISHED[1], &ADMIN).unwrap();
        assert_eq!(s.transfers.len(), 2);
        assert_eq!(s.transfers[1]["amount"], json!("568"));
        assert_eq!(s.swept, 20_000_000_000_000 - reserve + 568);
        assert_eq!(s.residue, 0);
    }

    #[test]
    fn an_account_that_can_still_pay_stops_the_sweep() {
        // Two rounds leave enough for a one-unit transfer each time (the
        // reserve moved): the sweep does not complete.
        let w = World::new("stuck");
        let a = id(0);
        let t = w.rpc.transport();
        t.push("getAccountBalance", "9000"); // before
        t.push("getAccountBalance", "9000"); // round 1
        w.wallet.push(&report(&a, 554, None), "", 1); // reserve 4432
        w.wallet.push(&report(&a, 600, None), "", 1); // the reserve moved: refused, nothing sent
        let e = sweep_account(&w.env(), &PUBLISHED[0], &ADMIN).unwrap_err();
        assert!(e.contains("moved"), "{e}");
        assert_eq!(w.wallet.sends(), 0);

        // A residue at or above a one-unit transfer's reserve fails DEP-5.
        let w = World::new("rich");
        let t = w.rpc.transport();
        t.push("getAccountBalance", "4432"); // before
        t.push("getAccountBalance", "4432"); // round 1: balance == reserve, nothing to move
        w.wallet.push(&report(&a, 554, None), "", 1);
        t.push("getAccountBalance", "4432"); // residue
        w.wallet.push(&report(&a, 554, None), "", 1);
        let e = sweep_account(&w.env(), &PUBLISHED[0], &ADMIN);
        // 4432 cannot move a unit after its reserve of 4432, so the loop
        // stops; the final check: a report whose reserve equals the
        // balance means it can still pay the fee: refused.
        assert!(e.unwrap_err().contains("did not complete"));
        assert_eq!(w.wallet.sends(), 0);

        // Below the reserve, a report is not a refusal but still cannot pay.
        let w = World::new("poor");
        let t = w.rpc.transport();
        t.push("getAccountBalance", "3000").push("getAccountBalance", "3000");
        w.wallet.push(&report(&a, 554, None), "", 1);
        t.push("getAccountBalance", "3000");
        w.wallet.push(&report(&a, 554, None), "", 1);
        let s = sweep_account(&w.env(), &PUBLISHED[0], &ADMIN).unwrap();
        assert_eq!((s.residue, s.swept, s.transfers.len()), (3000, 0, 0));
        assert!(s.unable_to_pay.contains("below its reserve"), "{}", s.unable_to_pay);
    }

    #[test]
    fn a_failed_or_reverting_send_stops_the_sweep() {
        let a = id(0);
        // The receipt fails: reverted, and the sweep stops.
        let w = World::new("reverted");
        let t = w.rpc.transport();
        t.push("getAccountBalance", "10000").push("getAccountBalance", "10000");
        w.wallet.push(&report(&a, 554, None), "", 1).push(&report(&a, 554, None), "", 1);
        t.push("getAccountBalance", "1");
        w.wallet.push(&format!("Transaction hash is {}\n", ids::to_hex(&[3; 32])), "", 0);
        t.push("getTransaction", "[\"AAAA\", 11]").push("getTransactionReceipt", &receipt(false, 554));
        t.set("getAccountBalance", "1");
        let e = sweep_account(&w.env(), &PUBLISHED[0], &ADMIN).unwrap_err();
        assert!(e.contains("ended reverted"), "{e}");
        // A dry run that reverts, and a wallet without the key (no report).
        let w = World::new("dry-revert");
        w.rpc.transport().push("getAccountBalance", "10000").push("getAccountBalance", "10000");
        w.wallet.push(&report(&a, 554, Some("UnadmittedPublicActor")), "", 1);
        assert!(sweep_account(&w.env(), &PUBLISHED[0], &ADMIN).unwrap_err().contains("reverts"));
        let w = World::new("no-key");
        w.rpc.transport().push("getAccountBalance", "10000").push("getAccountBalance", "10000");
        w.wallet.push("", "Error: Public transaction has no signing account to pay its fees\n", 1);
        assert!(sweep_account(&w.env(), &PUBLISHED[0], &ADMIN).unwrap_err().contains("no dry-run report"));
        // A report naming another payer.
        let w = World::new("other-payer");
        w.rpc.transport().push("getAccountBalance", "10000").push("getAccountBalance", "10000");
        w.wallet.push(&report(&ADMIN, 554, None), "", 1);
        assert!(sweep_account(&w.env(), &PUBLISHED[0], &ADMIN).unwrap_err().contains("fee payer"));
    }

    #[test]
    fn imports_then_both_accounts() {
        let w = World::new("all");
        // The first import is the wallet's first run (output not kept); the
        // second prints its id.
        w.wallet.push("", "", 0);
        w.wallet.push(&format!("Imported public account Public/{}\n", PUBLISHED[1].account_id), "", 0);
        w.script_one_round(&id(0), 10_000_000_000_000, 554, [0x51; 32], 30_000_000_000_000);
        w.script_one_round(&id(1), 20_000_000_000_000, 554, [0x52; 32], 40_000_000_000_000 - 4432);
        let all = sweep_all(&w.env(), &ADMIN).unwrap();
        assert_eq!(all.len(), 2);
        assert!(all.iter().all(|s| s.residue == 0));
        let runs = w.wallet.runs();
        assert_eq!(runs[0], import_args(PUBLISHED[0].secret));
        assert_eq!(runs[1], import_args(PUBLISHED[1].secret));
        let r = record(&all, true);
        assert_eq!(r["residues"][PUBLISHED[0].account_id], json!("0"));
        assert_eq!(r["residues"][PUBLISHED[1].account_id], json!("0"));
        assert_eq!(r["fees"], json!("8864"));
        assert_eq!(r["complete"], json!(true));
        // The record holds ids, amounts and hashes, never a secret.
        let text = r.to_string();
        assert!(PUBLISHED.iter().all(|p| !text.contains(p.secret)));

        // An import that fails, or names another account, stops it.
        let w = World::new("bad-import");
        w.wallet.push("", "", 1);
        assert!(sweep_all(&w.env(), &ADMIN).unwrap_err().contains("importing"));
        let w = World::new("wrong-import");
        w.wallet.push("", "", 0).push("Imported public account Public/11111111111111111111111111111111\n", "", 0);
        assert!(sweep_all(&w.env(), &ADMIN).unwrap_err().contains("not 6AtC"));
    }
}
