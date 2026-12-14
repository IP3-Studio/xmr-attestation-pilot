//! The `reveal_payment` reply (`APP` section 4): a stagenet agreement's
//! address, amount, `monero:` URI and the URI as a QR matrix.
//!
//! The view cannot paint a Canvas or load a data: URI inside Basecamp, so
//! it draws the matrix with rectangles, as the Basecamp Monero wallet does;
//! like that wallet, the matrix comes from nayuki's qrcodegen with error
//! correction level M. Rows are strings of '0' (light) and '1' (dark), top
//! to bottom, without the quiet zone (the view leaves four modules of
//! margin).

use qrcodegen::{QrCode, QrCodeEcc};
use serde_json::{json, Value};
use xmr_attest_protocol::{Address, Network};

use crate::protocol::format_xmr;

/// `monero:<address>?tx_amount=<XMR>`, the URI form Monero's own wallets
/// write and read (`wallet2::make_uri`, `print_money` amounts).
pub fn monero_uri(address: &str, amount_atomic: u64) -> String {
    format!("monero:{address}?tx_amount={}", format_xmr(amount_atomic))
}

/// The QR matrix of `text`: (size, rows).
pub fn matrix(text: &str) -> Result<(usize, Vec<String>), String> {
    let qr = QrCode::encode_text(text, QrCodeEcc::Medium).map_err(|_| "the payment URI is too long for a QR code".to_string())?;
    let size = qr.size();
    let rows = (0..size).map(|y| (0..size).map(|x| if qr.get_module(x, y) { '1' } else { '0' }).collect()).collect();
    Ok((usize::try_from(size).map_err(|_| "QR size")?, rows))
}

/// The one address guard of every address the view shows with a QR code
/// (`reveal_payment` and the funder card, review RS L4): a standard
/// stagenet address, or an error naming `whose` address it is. A regtest
/// address would look like a mainnet one, so nothing else is accepted.
pub fn stagenet_only(address: &str, whose: &str) -> Result<(), String> {
    Address::parse(address, Network::Stagenet).map(|_| ()).map_err(|_| format!("{whose} address is not a standard stagenet address"))
}

/// The reply's `result`. `address` must be a standard stagenet address: the
/// agreement's, read from the coordinator's record ([`stagenet_only`]).
pub fn payment_details(address: &str, amount_atomic: u64) -> Result<Value, String> {
    stagenet_only(address, "the agreement's")?;
    let uri = monero_uri(address, amount_atomic);
    let (size, rows) = matrix(&uri)?;
    Ok(json!({
        "address": address,
        "amount_xmr": format_xmr(amount_atomic),
        "amount_atomic": amount_atomic.to_string(),
        "uri": uri,
        "qr": {"size": size, "rows": rows},
    }))
}

/// The funder card's address, URI and QR (design D2): `monero:<address>`
/// with no amount, since the user chooses what to send from a faucet or
/// another stagenet wallet. Through the same guard as `reveal_payment`.
pub fn address_card(address: &str) -> Result<Value, String> {
    stagenet_only(address, "the funder's")?;
    let uri = format!("monero:{address}");
    let (size, rows) = matrix(&uri)?;
    Ok(json!({"address": address, "uri": uri, "qr": {"size": size, "rows": rows}}))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A synthetic stagenet address from public test keys, standing in for the
    /// alpha's funder address (left out of the repository).
    const STAGENET: &str = "5AzcQbQ2PnceVArcbKZCXeLM3NUdndCcM8fA2HLXWHumHhhzSDGMXMi7fTraRku2HBBVegC7ZV1UzGpbGfvCTy1TC4r7vuy";
    const MAINNET: &str = "4AdUndXHHZ6cfufTMvppY6JwXNouMBzSkbLYfpAV5Usx3skxNgYeYTRj5UzqtReoS44qo9mtmXCqY45DJ852K5Jv2684Rge";

    #[test]
    fn details_and_matrix() {
        let v = payment_details(STAGENET, 1_234_567_890_123).expect("details");
        assert_eq!(v["uri"], format!("monero:{STAGENET}?tx_amount=1.234567890123"));
        assert_eq!((v["amount_xmr"].as_str(), v["amount_atomic"].as_str()), (Some("1.234567890123"), Some("1234567890123")));
        let size = v["qr"]["size"].as_u64().unwrap() as usize;
        let rows = v["qr"]["rows"].as_array().unwrap();
        // 126 bytes at level M: version 8, 49 modules.
        assert_eq!(size, 49);
        assert_eq!(rows.len(), size);
        assert!(rows.iter().all(|r| r.as_str().is_some_and(|r| r.len() == size && r.bytes().all(|b| b == b'0' || b == b'1'))));
        // The three finder patterns: a dark 7-module border at the corners.
        let row = |y: usize| rows[y].as_str().unwrap();
        assert_eq!(&row(0)[..7], "1111111");
        assert_eq!(&row(0)[size - 7..], "1111111");
        assert_eq!(&row(size - 1)[..7], "1111111");
        assert_eq!(&row(1)[..7], "1000001");
        // The same URI always gives the same matrix.
        assert_eq!(payment_details(STAGENET, 1_234_567_890_123).unwrap(), v);
    }

    #[test]
    fn only_stagenet_addresses() {
        assert!(payment_details(MAINNET, 1).is_err());
        assert!(payment_details("5abc", 1).is_err());
        assert_eq!(address_card(MAINNET).unwrap_err(), "the funder's address is not a standard stagenet address");
        assert!(address_card("5abc").is_err());
        assert!(address_card("").is_err());
    }

    #[test]
    fn the_funder_card_has_no_amount() {
        let v = address_card(STAGENET).expect("card");
        assert_eq!(v["uri"], format!("monero:{STAGENET}"));
        assert_eq!(v["address"], STAGENET);
        let size = v["qr"]["size"].as_u64().unwrap() as usize;
        assert_eq!(v["qr"]["rows"].as_array().unwrap().len(), size);
        assert_eq!(&v["qr"]["rows"][0].as_str().unwrap()[..7], "1111111");
    }
}
