//! Reads lines `<network> <spend secret hex>` from stdin and prints
//! `<view secret hex> <address>` for each, using this crate's derivation.
//! Used by `scripts/check_key_derivation.py` to compare against the official
//! monero-wallet-rpc. Test keys only.

use std::io::BufRead;
use xmr_attest_protocol::{hex, Network};
use xmr_monero::keys::keys_from_spend;

fn main() {
    for line in std::io::stdin().lock().lines() {
        let line = line.expect("stdin");
        let mut parts = line.split_whitespace();
        let (Some(net), Some(spend)) = (parts.next(), parts.next()) else { continue };
        let network = Network::from_name(net).expect("network name");
        let spend = hex::decode32(spend).expect("spend hex");
        match keys_from_spend(network, spend) {
            Ok(k) => println!("{} {}", hex::encode(&*k.view_secret), k.address.to_base58()),
            Err(e) => println!("error {e:?}"),
        }
    }
}
