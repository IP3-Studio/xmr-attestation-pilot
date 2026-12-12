//! The pilot's own reads of its daemon (the dev monerod, or the stagenet
//! coordinator's pinned node), for the confirmation count the coordinator
//! CLI does not print; and, in dev mode, mining and stopping monerod.
//!
//! Confirmations follow the observers and the coordinator exactly: the
//! header's `depth` + 1, bounded by a tip read after the header, because
//! monerod computes `depth` from a second, unlocked read of its tip and a
//! reorg between the two reads can wrap it (`OBSERVER` section 4.4 step 8).

use std::time::Duration;

use serde_json::{json, Value};
use xmr_monero::daemon::{BlockHeader, DaemonClient, DaemonError, TxInfo};

/// What the pilot needs from a daemon, so that the classification can be
/// tested against scripted chains.
pub trait Reads {
    fn height(&mut self) -> Result<u64, DaemonError>;
    fn header_at(&mut self, height: u64) -> Result<BlockHeader, DaemonError>;
    fn transaction(&mut self, txid: &[u8; 32]) -> Result<Option<TxInfo>, DaemonError>;
}

impl Reads for DaemonClient {
    fn height(&mut self) -> Result<u64, DaemonError> {
        Ok(self.info()?.height)
    }
    fn header_at(&mut self, height: u64) -> Result<BlockHeader, DaemonError> {
        self.block_header_at(height)
    }
    fn transaction(&mut self, txid: &[u8; 32]) -> Result<Option<TxInfo>, DaemonError> {
        DaemonClient::transaction(self, txid)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TxState {
    /// The daemon does not know the transaction.
    Unknown,
    InPool,
    Mined { height: u64, confirmations: u64 },
}

/// Where `txid` is, and how deep.
pub fn tx_state(chain: &mut dyn Reads, txid: &[u8; 32]) -> Result<TxState, String> {
    let e = |e: DaemonError| format!("the daemon did not answer ({})", short(&e));
    let Some(tx) = chain.transaction(txid).map_err(e)? else { return Ok(TxState::Unknown) };
    let Some(height) = tx.block_height.filter(|_| !tx.in_pool) else { return Ok(TxState::InPool) };
    let header = chain.header_at(height).map_err(e)?;
    let tip = chain.height().map_err(e)?;
    let confirmations = header
        .depth
        .checked_add(1)
        .filter(|c| height.checked_add(*c).is_some_and(|end| end <= tip))
        .ok_or_else(|| format!("the daemon reported an implausible depth at height {height}"))?;
    Ok(TxState::Mined { height, confirmations })
}

fn short(e: &DaemonError) -> &'static str {
    match e {
        DaemonError::Unreachable(_) => "unreachable",
        DaemonError::Rpc(_) => "an RPC error",
        DaemonError::Untrusted(_) => "a relayed reply",
        DaemonError::Malformed(_) => "an unexpected reply",
    }
}

/// The dev monerod's loopback RPC, for what `DaemonClient` does not do.
#[derive(Debug, Clone)]
pub struct DevDaemon {
    /// `http://127.0.0.1:PORT`
    pub url: String,
}

impl DevDaemon {
    fn agent(timeout: Duration) -> ureq::Agent {
        ureq::AgentBuilder::new().timeout(timeout).redirects(0).max_idle_connections(0).max_idle_connections_per_host(0).build()
    }

    fn post(&self, path: &str, body: Value, timeout: Duration) -> Result<Value, String> {
        let resp = Self::agent(timeout).post(&format!("{}/{path}", self.url)).send_json(body).map_err(|e| match e {
            ureq::Error::Status(code, _) => format!("HTTP {code}"),
            ureq::Error::Transport(t) => format!("{:?}", t.kind()),
        })?;
        resp.into_json::<Value>().map_err(|e| e.to_string())
    }

    /// Mine `n` blocks to `address` (regtest `generateblocks`); the new
    /// height.
    pub fn generate_blocks(&self, n: u64, address: &str) -> Result<u64, String> {
        let r = self.post(
            "json_rpc",
            json!({"jsonrpc": "2.0", "id": "0", "method": "generateblocks", "params": {"amount_of_blocks": n, "wallet_address": address}}),
            Duration::from_secs(120),
        )?;
        if let Some(e) = r.get("error") {
            return Err(format!("generateblocks: {}", e["message"].as_str().unwrap_or("refused")));
        }
        r["result"]["height"].as_u64().ok_or_else(|| "generateblocks: no height in the answer".into())
    }

    /// Ask monerod to stop (it saves its database and exits).
    pub fn stop_daemon(&self, timeout: Duration) -> Result<(), String> {
        let r = self.post("stop_daemon", json!({}), timeout)?;
        match r["status"].as_str() {
            Some("OK") => Ok(()),
            other => Err(format!("stop_daemon: status {other:?}")),
        }
    }

    pub fn client(&self) -> Result<DaemonClient, String> {
        DaemonClient::new(&self.url, Duration::from_secs(10), None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A chain with `tip` blocks; the transaction is unknown, in the pool or
    /// mined at `at` with the header reporting `depth`.
    struct Scripted {
        tip: u64,
        tx: Option<Option<u64>>,
        depth: u64,
        fail_header: bool,
    }

    impl Reads for Scripted {
        fn height(&mut self) -> Result<u64, DaemonError> {
            Ok(self.tip)
        }
        fn header_at(&mut self, _: u64) -> Result<BlockHeader, DaemonError> {
            if self.fail_header {
                return Err(DaemonError::Unreachable("down".into()));
            }
            Ok(BlockHeader { hash: [1; 32], depth: self.depth })
        }
        fn transaction(&mut self, _: &[u8; 32]) -> Result<Option<TxInfo>, DaemonError> {
            Ok(self.tx.map(|at| TxInfo {
                in_pool: at.is_none(),
                double_spend_seen: false,
                block_height: at,
                output_indices: vec![],
                unlock_time: 0,
                is_coinbase: false,
                output_keys: vec![],
            }))
        }
    }

    #[test]
    fn states_and_the_depth_bound() {
        let mut c = Scripted { tip: 120, tx: None, depth: 0, fail_header: false };
        assert_eq!(tx_state(&mut c, &[0; 32]), Ok(TxState::Unknown));
        c.tx = Some(None);
        assert_eq!(tx_state(&mut c, &[0; 32]), Ok(TxState::InPool));
        // Mined at 110, tip 120 (heights 0..=119): depth 9 is 10 confirmations.
        c.tx = Some(Some(110));
        c.depth = 9;
        assert_eq!(tx_state(&mut c, &[0; 32]), Ok(TxState::Mined { height: 110, confirmations: 10 }));
        // A depth that would put the deposit's confirmations past the tip,
        // and one that wrapped: refused, never counted.
        c.depth = 10;
        assert!(tx_state(&mut c, &[0; 32]).unwrap_err().contains("implausible"));
        c.depth = u64::MAX;
        assert!(tx_state(&mut c, &[0; 32]).unwrap_err().contains("implausible"));
        c.fail_header = true;
        assert!(tx_state(&mut c, &[0; 32]).unwrap_err().contains("did not answer"));
    }
}
