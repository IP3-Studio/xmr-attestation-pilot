//! What the coordinator reads from its own daemon ([`Chain`]), and the
//! statement those reads support ([`expected_statement`]). A trait, as the
//! observer's, so the classification of every answer can be tested against
//! scripted chains.

use xmr_attest_protocol::Statement;
use xmr_monero::daemon::{BlockHeader, DaemonClient, DaemonError, DaemonInfo, TxInfo};
use xmr_pilot_json::Agreement;

use crate::attest::ViewError;

pub trait Chain {
    fn info(&mut self) -> Result<DaemonInfo, DaemonError>;
    fn block_header_at(&mut self, height: u64) -> Result<BlockHeader, DaemonError>;
    fn block_tx_hashes(&mut self, block_hash: &[u8; 32]) -> Result<Vec<[u8; 32]>, DaemonError>;
    fn transaction(&mut self, txid: &[u8; 32]) -> Result<Option<TxInfo>, DaemonError>;
}

impl Chain for DaemonClient {
    fn info(&mut self) -> Result<DaemonInfo, DaemonError> {
        DaemonClient::info(self)
    }
    fn block_header_at(&mut self, height: u64) -> Result<BlockHeader, DaemonError> {
        DaemonClient::block_header_at(self, height)
    }
    fn block_tx_hashes(&mut self, block_hash: &[u8; 32]) -> Result<Vec<[u8; 32]>, DaemonError> {
        DaemonClient::block_tx_hashes(self, block_hash)
    }
    fn transaction(&mut self, txid: &[u8; 32]) -> Result<Option<TxInfo>, DaemonError> {
        DaemonClient::transaction(self, txid)
    }
}

/// The statement the coordinator's daemon supports, once it has K
/// confirmations; `Ok(None)` while the transaction is not mined, not in the
/// block its header names, or not deep enough. `nettype` and `chain_id` are
/// the deployment's: a daemon on another network or chain is
/// [`ViewError::Config`] and stops the attest loop. Every other failure
/// (a read error, an unsynchronized daemon, an implausible depth) is
/// [`ViewError::Transient`] and only skips the round: a public node refuses
/// a connection now and then, and one refusal must not end `attest --wait`.
/// The header's `depth` is bounded by a tip read after it (a reorg between
/// monerod's two reads can wrap it), as in the observer.
pub fn expected_statement(
    chain: &mut dyn Chain,
    nettype: &str,
    chain_id: &[u8; 32],
    agreement: &Agreement,
    txid: &[u8; 32],
    output_index: u32,
) -> Result<Option<Statement>, ViewError> {
    let t = |e: DaemonError| ViewError::Transient(format!("daemon: {e:?}"));
    let info = chain.info().map_err(t)?;
    if info.nettype != nettype {
        return Err(ViewError::Config(format!("daemon nettype {:?}, expected {nettype:?}", info.nettype)));
    }
    if chain.block_header_at(0).map_err(t)?.hash != *chain_id {
        return Err(ViewError::Config("daemon is on another chain (block 0 differs)".into()));
    }
    if !info.synchronized || info.busy_syncing {
        return Err(ViewError::Transient("daemon is not synchronized".into()));
    }
    let Some(tx) = chain.transaction(txid).map_err(t)? else { return Ok(None) };
    let Some(deposit_height) = tx.block_height.filter(|_| !tx.in_pool) else { return Ok(None) };
    let header = chain.block_header_at(deposit_height).map_err(t)?;
    let tip = chain.info().map_err(t)?.height;
    let confirmations = header
        .depth
        .checked_add(1)
        .filter(|n| deposit_height.checked_add(*n).is_some_and(|end| end <= tip))
        .ok_or_else(|| ViewError::Transient(format!("implausible depth {} at height {deposit_height}", header.depth)))?;
    let txs = chain.block_tx_hashes(&header.hash).map_err(t)?;
    if !txs.contains(txid) {
        return Ok(None);
    }
    if confirmations < u64::from(agreement.confirmations_required) {
        return Ok(None);
    }
    Ok(Some(agreement.statement(*txid, output_index, deposit_height, header.hash)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use xmr_attest_protocol::{Network, MAINNET_GENESIS};

    const TXID: [u8; 32] = [9; 32];
    const DEPOSIT: u64 = 150;
    const BLOCK: [u8; 32] = [5; 32];
    const K: u32 = 10;

    fn agreement() -> Agreement {
        Agreement {
            agreement_id: [7; 32],
            app_id: "xmr-pilot-test".into(),
            xmr_network: Network::Regtest,
            xmr_chain_id: MAINNET_GENESIS,
            recipient_commitment: [8; 32],
            amount_atomic: 1_000_000,
            confirmations_required: K,
            unlock_time_required: 0,
            observer_set_id: [6; 32],
            not_after_lez_height: 1000,
        }
    }

    #[derive(Debug, Clone, Copy, PartialEq)]
    enum Read {
        Info,
        Genesis,
        Transaction,
        Header,
        TipAfterHeader,
        BlockTxs,
    }

    /// A regtest daemon whose chain has `height` blocks, with the deposit
    /// at `DEPOSIT` in block `BLOCK`.
    struct Scripted {
        nettype: &'static str,
        genesis: [u8; 32],
        synchronized: bool,
        busy_syncing: bool,
        height: u64,
        /// The height `get_info` reports once the deposit's header was read.
        height_after_header: Option<u64>,
        tx: Option<TxInfo>,
        /// Replaces the depth the height implies.
        depth: Option<u64>,
        block_txs: Vec<[u8; 32]>,
        fail: Option<(Read, DaemonError)>,
        header_read: bool,
    }

    impl Scripted {
        fn read(&self, r: Read) -> Result<(), DaemonError> {
            match &self.fail {
                Some((f, e)) if *f == r => Err(e.clone()),
                _ => Ok(()),
            }
        }
    }

    impl Chain for Scripted {
        fn info(&mut self) -> Result<DaemonInfo, DaemonError> {
            let after = self.header_read;
            self.read(if after { Read::TipAfterHeader } else { Read::Info })?;
            Ok(DaemonInfo {
                nettype: self.nettype.into(),
                height: if after { self.height_after_header.unwrap_or(self.height) } else { self.height },
                target_height: 0,
                synchronized: self.synchronized,
                busy_syncing: self.busy_syncing,
            })
        }
        fn block_header_at(&mut self, height: u64) -> Result<BlockHeader, DaemonError> {
            if height == 0 {
                self.read(Read::Genesis)?;
                return Ok(BlockHeader { hash: self.genesis, depth: self.height - 1 });
            }
            assert_eq!(height, DEPOSIT);
            self.read(Read::Header)?;
            self.header_read = true;
            // monerod: depth = its tip height - h - 1.
            Ok(BlockHeader { hash: BLOCK, depth: self.depth.unwrap_or(self.height - DEPOSIT - 1) })
        }
        fn block_tx_hashes(&mut self, block_hash: &[u8; 32]) -> Result<Vec<[u8; 32]>, DaemonError> {
            assert_eq!(*block_hash, BLOCK);
            self.read(Read::BlockTxs)?;
            Ok(self.block_txs.clone())
        }
        fn transaction(&mut self, txid: &[u8; 32]) -> Result<Option<TxInfo>, DaemonError> {
            assert_eq!(*txid, TXID);
            self.read(Read::Transaction)?;
            Ok(self.tx.clone())
        }
    }

    /// The deposit exactly K deep.
    fn chain() -> Scripted {
        Scripted {
            nettype: "fakechain",
            genesis: MAINNET_GENESIS,
            synchronized: true,
            busy_syncing: false,
            height: DEPOSIT + u64::from(K),
            height_after_header: None,
            tx: Some(TxInfo {
                in_pool: false,
                double_spend_seen: false,
                block_height: Some(DEPOSIT),
                output_indices: vec![40, 41],
                unlock_time: 0,
                is_coinbase: false,
                output_keys: vec![[1; 32], [2; 32]],
            }),
            depth: None,
            block_txs: vec![[3; 32], TXID],
            fail: None,
            header_read: false,
        }
    }

    fn view(c: &mut Scripted) -> Result<Option<Statement>, ViewError> {
        expected_statement(c, "fakechain", &MAINNET_GENESIS, &agreement(), &TXID, 1)
    }

    fn transient(r: Result<Option<Statement>, ViewError>, what: &str) -> String {
        match r {
            Err(ViewError::Transient(d)) => d,
            other => panic!("{what}: expected Transient, got {other:?}"),
        }
    }

    #[test]
    fn k_deep_gives_the_statement_and_below_k_none() {
        assert_eq!(view(&mut chain()), Ok(Some(agreement().statement(TXID, 1, DEPOSIT, BLOCK))));
        let mut c = chain();
        c.height -= 1;
        assert_eq!(view(&mut c), Ok(None), "K - 1 confirmations");
    }

    #[test]
    fn every_daemon_error_only_skips_the_round() {
        let errors = [
            DaemonError::Unreachable("connection refused".into()),
            DaemonError::Rpc("get_info: status \"BUSY\"".into()),
            DaemonError::Untrusted("reply relayed from a bootstrap daemon".into()),
            DaemonError::Malformed("block_header.hash".into()),
        ];
        for read in [Read::Info, Read::Genesis, Read::Transaction, Read::Header, Read::TipAfterHeader, Read::BlockTxs] {
            for e in &errors {
                let mut c = chain();
                c.fail = Some((read, e.clone()));
                transient(view(&mut c), &format!("{read:?} {e:?}"));
            }
        }
    }

    #[test]
    fn an_unsynchronized_daemon_only_skips_the_round() {
        let mut c = chain();
        c.synchronized = false;
        assert!(transient(view(&mut c), "not synchronized").contains("not synchronized"));
        let mut c = chain();
        c.busy_syncing = true;
        assert!(transient(view(&mut c), "busy syncing").contains("not synchronized"));
    }

    #[test]
    fn another_network_or_chain_stops() {
        for nettype in ["mainnet", "testnet", "stagenet"] {
            let mut c = chain();
            c.nettype = nettype;
            assert!(matches!(view(&mut c), Err(ViewError::Config(d)) if d.contains("nettype")), "{nettype}");
        }
        let mut c = chain();
        c.genesis = [0xee; 32];
        assert!(matches!(view(&mut c), Err(ViewError::Config(d)) if d.contains("another chain")));
    }

    #[test]
    fn not_mined_or_not_in_its_block_is_no_statement_yet() {
        let mut c = chain();
        c.tx = None;
        assert_eq!(view(&mut c), Ok(None), "unknown transaction");
        let mut c = chain();
        c.tx = c.tx.map(|t| TxInfo { in_pool: true, block_height: None, output_indices: Vec::new(), ..t });
        assert_eq!(view(&mut c), Ok(None), "in the pool");
        // Defensive: DaemonClient reports no height for a pool transaction.
        let mut c = chain();
        c.tx = c.tx.map(|t| TxInfo { in_pool: true, ..t });
        assert_eq!(view(&mut c), Ok(None), "in the pool with a height");
        // The header at h names a block without the transaction: a reorg
        // between the reads.
        let mut c = chain();
        c.block_txs = vec![[3; 32]];
        assert_eq!(view(&mut c), Ok(None), "not in the header's block");
    }

    #[test]
    fn the_depth_is_bounded_by_a_tip_read_after_the_header() {
        // Wrapped depths, as monerod reports one when its tip falls below h
        // between its two reads (18446744073709551613 was seen at h = 150
        // with the tip at 148).
        for depth in [u64::MAX, u64::MAX - 2, u64::MAX - DEPOSIT, u64::MAX - DEPOSIT - 1] {
            let mut c = chain();
            c.depth = Some(depth);
            assert!(transient(view(&mut c), &format!("depth {depth}")).contains("implausible depth"));
        }
        // h + depth + 1 may reach the later tip but not pass it.
        let mut c = chain();
        c.height_after_header = Some(c.height - 1);
        assert!(transient(view(&mut c), "tip lowered after the header").contains("implausible depth"));
        let mut c = chain();
        c.height_after_header = Some(c.height + 1);
        assert!(view(&mut c).unwrap().is_some(), "a block arriving after the header read is fine");
    }
}
