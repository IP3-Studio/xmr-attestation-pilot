//! The two things an observer reads: its daemons ([`Chain`]) and its
//! view-only wallets ([`Wallets`]). Traits, so the checks can be tested
//! against scripted chains; the real implementations wrap `xmr-monero`.

use std::fs;
use std::path::PathBuf;

use xmr_monero::daemon::{BlockHeader, DaemonClient, DaemonError, DaemonInfo, TxInfo};
use xmr_monero::wallet::{OwnedOutput, WalletError, WalletRpc, WalletTransfer};

pub trait Chain {
    fn info(&mut self) -> Result<DaemonInfo, DaemonError>;
    fn hard_fork_version(&mut self) -> Result<u64, DaemonError>;
    fn last_block_timestamp(&mut self) -> Result<u64, DaemonError>;
    fn block_header_at(&mut self, height: u64) -> Result<BlockHeader, DaemonError>;
    fn block_tx_hashes(&mut self, block_hash: &[u8; 32]) -> Result<Vec<[u8; 32]>, DaemonError>;
    fn transaction(&mut self, txid: &[u8; 32]) -> Result<Option<TxInfo>, DaemonError>;
}

impl Chain for DaemonClient {
    fn info(&mut self) -> Result<DaemonInfo, DaemonError> {
        DaemonClient::info(self)
    }
    fn hard_fork_version(&mut self) -> Result<u64, DaemonError> {
        DaemonClient::hard_fork_version(self)
    }
    fn last_block_timestamp(&mut self) -> Result<u64, DaemonError> {
        DaemonClient::last_block_timestamp(self)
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

pub trait Wallets {
    /// Create an agreement's view-only wallet file (it is left open).
    fn create(&mut self, file: &str, address: &str, view_key_hex: &str, restore_height: u64, password: &str)
        -> Result<(), WalletError>;
    /// Open `file` (closing any other), scan to the daemon's tip, and return
    /// the number of blocks the wallet has scanned.
    fn sync(&mut self, file: &str, password: &str) -> Result<u64, WalletError>;
    /// The open wallet's primary address.
    fn address(&mut self) -> Result<String, WalletError>;
    fn transfers_by_txid(&mut self, txid: &[u8; 32]) -> Result<Option<Vec<WalletTransfer>>, WalletError>;
    fn incoming(&mut self) -> Result<Vec<OwnedOutput>, WalletError>;
    /// Close `file` if it is open and delete it.
    fn remove(&mut self, file: &str) -> Result<(), WalletError>;
}

/// One `monero-wallet-rpc` process serving every agreement's wallet, one
/// open at a time. The observer handles one request at a time, so wallet
/// calls for different agreements never interleave.
pub struct ManagedWallets {
    pub rpc: WalletRpc,
    dir: PathBuf,
    open: Option<String>,
}

impl ManagedWallets {
    pub fn new(rpc: WalletRpc, dir: PathBuf) -> Self {
        ManagedWallets { rpc, dir, open: None }
    }
}

impl Wallets for ManagedWallets {
    fn create(&mut self, file: &str, address: &str, view_key_hex: &str, restore_height: u64, password: &str)
        -> Result<(), WalletError> {
        self.open = None;
        self.rpc.generate_view_only(file, address, view_key_hex, restore_height, password)?;
        self.open = Some(file.to_string());
        self.rpc.disable_auto_refresh()
    }

    fn sync(&mut self, file: &str, password: &str) -> Result<u64, WalletError> {
        if self.open.as_deref() != Some(file) {
            self.open = None;
            self.rpc.open(file, password)?;
            self.open = Some(file.to_string());
            self.rpc.disable_auto_refresh()?;
        }
        self.rpc.refresh()?;
        self.rpc.height()
    }

    fn address(&mut self) -> Result<String, WalletError> {
        self.rpc.address()
    }

    fn transfers_by_txid(&mut self, txid: &[u8; 32]) -> Result<Option<Vec<WalletTransfer>>, WalletError> {
        self.rpc.transfers_by_txid(txid)
    }

    fn incoming(&mut self) -> Result<Vec<OwnedOutput>, WalletError> {
        self.rpc.incoming_transfers()
    }

    fn remove(&mut self, file: &str) -> Result<(), WalletError> {
        if self.open.as_deref() == Some(file) {
            self.rpc.close()?;
            self.open = None;
        }
        for name in [file.to_string(), format!("{file}.keys"), format!("{file}.address.txt")] {
            let path = self.dir.join(name);
            if path.exists() {
                fs::remove_file(&path).map_err(|e| WalletError::Spawn(format!("{}: {e}", path.display())))?;
            }
        }
        Ok(())
    }
}
