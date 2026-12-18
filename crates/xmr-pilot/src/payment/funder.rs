//! The install's stagenet funder wallet (design D2, review RS L4).
//!
//! - **Where.** `<data>/stagenet/funder/funder{,.keys}`, created with the
//!   wallet RPC's `create_wallet` at the first stagenet start. Its random
//!   password is a 0600 file, `<data>/stagenet/secrets/funder.password`
//!   (both paths: `Layout::funder_wallet_dir`, `funder_password_file`).
//! - **Only an install's own.** The pilot creates a funder only in
//!   resources mode (`serve --resources`). Alpha mode (`--alpha`, the
//!   developer override) keeps the alpha's own `run/wallets/funder` and
//!   never creates one there.
//! - **Stagenet only (RS L4).** Dev has no funder: nothing here runs in
//!   dev, and `funder_details` is refused there. The address the view shows
//!   goes through the same stagenet parse as `reveal_payment`
//!   ([`qr::stagenet_only`]), so a regtest (mainnet-format) address never
//!   reaches a QR code. The card says the coins have no value.
//! - **Order.** The password file is written (0600, synced) before
//!   `create_wallet` runs, so a crash between the two leaves a password and
//!   no wallet, and the next start creates the wallet with that password.
//!   A crash after `create_wallet` leaves both. A wallet without its
//!   password file is never replaced: the start refuses it (`stack.rs`).
//!
//! The wallet RPC that creates the wallet is a short-lived one on the
//! funder's own port, started just before `stack::start_wallet` opens the
//! wallet ([`create_if_missing`]); its pid is recorded as the run's wallet
//! RPC while it lives, so a stop or a crash sweep finds it.

use std::fs;
use std::path::Path;

use serde_json::{json, Value};
use xmr_monero::wallet::{WalletNetwork, WalletRpc, WalletRpcConfig};
use zeroize::Zeroizing;

use super::{Fault, PayWallet};
use crate::layout::{self, Layout, Ports};
use crate::protocol::{format_xmr, Mode};
use crate::qr;
use crate::stack::{self, Run, Setup};
use crate::util::{private_dir, scrub, write_private};

/// The wallet's file name in its folder (`funder` and `funder.keys`).
pub const FILE: &str = "funder";

/// What the card says beside the address (design 1.2, RS L4).
pub const NO_VALUE: &str = "stagenet coins only; they have no value";

/// The refusal of `funder_details` outside stagenet.
pub const STAGENET_ONLY: &str = "funder_details is for stagenet only";

/// Whether the pilot creates (and owns) the funder for this run: stagenet
/// in resources mode only. Never in dev (RS L4); never in alpha mode, whose
/// funder is the alpha's own.
pub fn is_installs_own(mode: Mode, layout: &Layout) -> bool {
    mode == Mode::Stagenet && layout.programs.is_resources()
}

/// The funder's password: read from its 0600 file, or, when there is none,
/// 24 random bytes from the OS (hex) written to a new 0600 file in a 0700
/// folder. A file that others may read is refused, never rewritten.
pub fn ensure_password(file: &Path) -> Result<Zeroizing<String>, String> {
    if !file.exists() {
        let dir = file.parent().ok_or("the funder's password file has no folder")?;
        private_dir(dir)?;
        let mut b = Zeroizing::new([0u8; 24]);
        random_fill(&mut b[..])?;
        let hex = Zeroizing::new(xmr_attest_protocol::hex::encode(&b[..]));
        write_private(file, hex.as_bytes())?;
    }
    stack::read_secret(file).map_err(|e| format!("the funder's password file cannot be read: {}", scrub(&e)))
}

/// The OS random source, through /dev/urandom (as `stack.rs` does for the
/// payer: getrandom is not a dependency of this crate).
fn random_fill(b: &mut [u8]) -> Result<(), String> {
    use std::io::Read;
    fs::File::open("/dev/urandom").and_then(|mut f| f.read_exact(b)).map_err(|e| format!("random source: {e}"))
}

/// Open the funder in `wallet_dir` (the RPC's `--wallet-dir`), creating it
/// with `create_wallet` when its keys file is not there. Returns its
/// primary address, which must be a standard stagenet address.
pub fn open_or_create(w: &mut dyn PayWallet, wallet_dir: &Path, password: &str) -> Result<String, String> {
    let fault = |what: &str, f: Fault| format!("{what}: {}", scrub(f.text()));
    let keys = wallet_dir.join(format!("{FILE}.keys"));
    if keys.exists() {
        w.call("open_wallet", json!({"filename": FILE, "password": password})).map_err(|f| fault("the funder wallet did not open", f))?;
    } else {
        if wallet_dir.join(FILE).exists() {
            // A cache without keys: not ours to replace, and create_wallet
            // would refuse it anyway.
            return Err("the funder folder has a wallet cache but no keys file; move it away to create a new funder".into());
        }
        w.call("create_wallet", json!({"filename": FILE, "password": password, "language": "English"}))
            .map_err(|f| fault("the funder wallet was not created", f))?;
    }
    let a = w.call("get_address", json!({"account_index": 0})).map_err(|f| fault("the funder wallet has no address", f))?;
    let address = a["address"].as_str().ok_or("the funder wallet has no address")?.to_string();
    qr::stagenet_only(&address, "the funder's")?;
    Ok(address)
}

/// The wallet RPC that creates the funder: the funder's own configuration
/// (this start's funder node, the funder's port and folder, its log in
/// `<data>/stagenet/secrets/funder-rpc`), as `stack::start_wallet` opens it
/// next. The node and its certificate come from this start's plan (design
/// D2, D8: the shipped or accepted pin, or the CA-valid certificate checked
/// at this start), never from the pin recorded in `setup.json` alone (D1).
pub(crate) fn creating_config(run: &Run, setup: &Setup) -> Result<WalletRpcConfig, String> {
    let (name, pin) = stack::funder_node(&run.plan.lock().unwrap_or_else(|e| e.into_inner()))?;
    let (_, _, host, port) = layout::node(name).ok_or("unknown node")?;
    let runtime = stack::wallet_runtime_dir(&run.md).ok_or("no runtime folder")?;
    Ok(WalletRpcConfig {
        binary: run.layout.programs.wallet_rpc.clone(),
        network: WalletNetwork::Stagenet,
        daemon_address: format!("{host}:{port}"),
        daemon_tls_pin: Some(pin),
        trusted_daemon: false,
        wallet_dir: run.layout.funder_wallet_dir(),
        port: Ports::at(Mode::Stagenet, setup.base()).wallet,
        log_file: runtime.join("funder-wallet-rpc.log"),
    })
}

/// Create the install's funder if it does not exist yet: the password file
/// first, then `create_wallet` on a short-lived wallet RPC, which closes
/// (stores) the wallet and stops. `Ok(false)` when there is nothing to do:
/// not the install's own funder ([`is_installs_own`]), or its keys exist.
pub fn create_if_missing(run: &Run, setup: &Setup, progress: &dyn Fn(&str)) -> Result<bool, String> {
    if !is_installs_own(run.mode, &run.layout) {
        return Ok(false);
    }
    let dir = run.layout.funder_wallet_dir();
    if dir.join(format!("{FILE}.keys")).exists() {
        return Ok(false);
    }
    progress("Creating this install's funder wallet…");
    private_dir(&run.md.secrets_dir())?;
    private_dir(&dir)?;
    let password = ensure_password(&run.layout.funder_password_file())?;
    let cfg = creating_config(run, setup)?;
    let runtime = stack::wallet_runtime_dir(&run.md);
    let mut rpc = WalletRpc::start_with(&cfg, runtime.as_deref(), &run.md.ringdb_dir())
        .map_err(|e| format!("the wallet RPC did not start: {}", scrub(&format!("{e:?}"))))?;
    let pid_file = run.md.wallet_pid_file();
    let recorded = write_private(&pid_file, rpc.pid().to_string().as_bytes());
    *run.wallet_pid.lock().unwrap_or_else(|e| e.into_inner()) = Some(rpc.pid());
    let made = recorded.and_then(|_| {
        rpc.wait_ready().map_err(|e| format!("the wallet RPC did not answer: {}", scrub(&format!("{e:?}"))))?;
        open_or_create(&mut rpc, &dir, &password)?;
        rpc.close().map_err(|e| format!("the funder wallet was not stored: {}", scrub(&format!("{e:?}"))))
    });
    rpc.stop();
    let _ = fs::remove_file(&pid_file);
    *run.wallet_pid.lock().unwrap_or_else(|e| e.into_inner()) = None;
    made?;
    if !dir.join(format!("{FILE}.keys")).exists() {
        return Err("the funder wallet's keys file was not written".into());
    }
    crate::diag!("the funder wallet was created in <data>/stagenet/funder");
    Ok(true)
}

/// `funder_details`' reply (design D2, the view's funder card): the
/// address, its `monero:` URI and QR, the unlocked balance once known, and
/// the no-value note. Refused outside stagenet, and for any address that
/// is not a standard stagenet address (RS L4).
pub fn details(mode: Mode, address: Option<&str>, unlocked_atomic: Option<u64>) -> Result<Value, String> {
    if mode != Mode::Stagenet {
        return Err(STAGENET_ONLY.into());
    }
    let address = address.ok_or("the funder wallet is not open")?;
    let mut v = qr::address_card(address)?;
    v["network"] = json!("stagenet");
    v["balance"] = json!(unlocked_atomic.map(format_xmr));
    v["balance_atomic"] = json!(unlocked_atomic.map(|u| u.to_string()));
    v["note"] = json!(NO_VALUE);
    Ok(v)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::layout::Programs;
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU32, Ordering};

    const STAGENET: &str = "5AzcQbQ2PnceVArcbKZCXeLM3NUdndCcM8fA2HLXWHumHhhzSDGMXMi7fTraRku2HBBVegC7ZV1UzGpbGfvCTy1TC4r7vuy";
    const MAINNET: &str = "4AdUndXHHZ6cfufTMvppY6JwXNouMBzSkbLYfpAV5Usx3skxNgYeYTRj5UzqtReoS44qo9mtmXCqY45DJ852K5Jv2684Rge";
    static N: AtomicU32 = AtomicU32::new(0);

    fn scratch(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("xmr-x03-{tag}-{}-{}", std::process::id(), N.fetch_add(1, Ordering::SeqCst)));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    /// A faked wallet RPC with `--wallet-dir dir`: `create_wallet` writes
    /// the two files as monero-wallet-rpc does, `open_wallet` checks the
    /// password, `get_address` answers `address`. Every call is recorded.
    struct FakeRpc {
        dir: PathBuf,
        address: String,
        password: Option<String>,
        calls: Vec<(String, Value)>,
    }

    impl PayWallet for FakeRpc {
        fn call(&mut self, method: &str, params: Value) -> Result<Value, Fault> {
            self.calls.push((method.to_string(), params.clone()));
            let name = params["filename"].as_str().unwrap_or_default().to_string();
            match method {
                "create_wallet" => {
                    if self.dir.join(&name).exists() || self.dir.join(format!("{name}.keys")).exists() {
                        return Err(Fault::Refused("Wallet already exists.".into()));
                    }
                    fs::write(self.dir.join(format!("{name}.keys")), b"k").unwrap();
                    fs::write(self.dir.join(&name), b"c").unwrap();
                    self.password = params["password"].as_str().map(str::to_string);
                    Ok(json!({}))
                }
                "open_wallet" => match params["password"].as_str() == self.password.as_deref() {
                    true => Ok(json!({})),
                    false => Err(Fault::Refused("invalid password".into())),
                },
                "get_address" => Ok(json!({"address": self.address})),
                _ => Err(Fault::Refused("unknown method".into())),
            }
        }
    }

    fn resources_layout(root: &Path) -> Layout {
        Layout::with_programs(root.join("data"), root.join("res"), Programs::with_resources(&root.join("res"), None, None))
    }

    #[test]
    fn the_password_is_random_hex_in_a_0600_file_in_a_0700_folder() {
        let d = scratch("pw");
        let l = resources_layout(&d);
        let file = l.funder_password_file();
        assert_eq!(file, d.join("data/stagenet/secrets/funder.password"));
        let p1 = ensure_password(&file).unwrap();
        assert_eq!(p1.len(), 48);
        assert!(p1.bytes().all(|b| b.is_ascii_hexdigit()));
        assert_eq!(fs::metadata(&file).unwrap().permissions().mode() & 0o777, 0o600);
        assert_eq!(fs::metadata(file.parent().unwrap()).unwrap().permissions().mode() & 0o777, 0o700);
        // Read again, not replaced.
        assert_eq!(*ensure_password(&file).unwrap(), *p1);
        // Another install gets another password.
        let d2 = scratch("pw2");
        assert_ne!(*ensure_password(&d2.join("secrets/funder.password")).unwrap(), *p1);
        let _ = fs::remove_dir_all(&d2);
        // A file others may read is refused and left as it is.
        fs::set_permissions(&file, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(ensure_password(&file).is_err());
        assert_eq!(fs::read_to_string(&file).unwrap(), *p1);
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn created_with_create_wallet_in_data_stagenet_funder_then_opened() {
        let d = scratch("create");
        let l = resources_layout(&d);
        let dir = l.funder_wallet_dir();
        assert_eq!(dir, d.join("data/stagenet/funder"));
        private_dir(&dir).unwrap();
        let password = ensure_password(&l.funder_password_file()).unwrap();
        let mut w = FakeRpc { dir: dir.clone(), address: STAGENET.into(), password: None, calls: vec![] };
        assert_eq!(open_or_create(&mut w, &dir, &password).unwrap(), STAGENET);
        let methods: Vec<&str> = w.calls.iter().map(|(m, _)| m.as_str()).collect();
        assert_eq!(methods, ["create_wallet", "get_address"]);
        assert_eq!(w.calls[0].1, json!({"filename": "funder", "password": password.as_str(), "language": "English"}));
        assert!(dir.join("funder.keys").exists() && dir.join("funder").exists());
        // Nothing of the funder outside <data>; the password is not in the wallet folder.
        assert!(fs::read_dir(&dir).unwrap().all(|e| !e.unwrap().file_name().to_string_lossy().contains("password")));
        assert!(!d.join("res").exists());
        // The next start opens it with the same password: no second create.
        w.calls.clear();
        assert_eq!(open_or_create(&mut w, &dir, &ensure_password(&l.funder_password_file()).unwrap()).unwrap(), STAGENET);
        assert_eq!(w.calls.iter().map(|(m, _)| m.as_str()).collect::<Vec<_>>(), ["open_wallet", "get_address"]);
        // A wrong password is an error, not a new wallet.
        assert!(open_or_create(&mut w, &dir, "nope").unwrap_err().starts_with("the funder wallet did not open"));
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn a_cache_without_keys_is_not_replaced() {
        let d = scratch("cache");
        let dir = d.join("funder");
        private_dir(&dir).unwrap();
        fs::write(dir.join("funder"), b"old").unwrap();
        let mut w = FakeRpc { dir: dir.clone(), address: STAGENET.into(), password: None, calls: vec![] };
        assert!(open_or_create(&mut w, &dir, "pw").is_err());
        assert!(w.calls.is_empty());
        assert_eq!(fs::read(dir.join("funder")).unwrap(), b"old");
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn a_wallet_that_is_not_on_stagenet_is_refused() {
        let d = scratch("net");
        let mut w = FakeRpc { dir: d.clone(), address: MAINNET.into(), password: None, calls: vec![] };
        assert_eq!(open_or_create(&mut w, &d, "pw").unwrap_err(), "the funder's address is not a standard stagenet address");
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn the_install_owns_a_funder_only_in_stagenet_resources_mode() {
        let d = scratch("own");
        let res = resources_layout(&d);
        assert!(is_installs_own(Mode::Stagenet, &res));
        assert!(!is_installs_own(Mode::Dev, &res));
        let alpha = Layout::new(d.join("data"), d.join("alpha"));
        assert!(!is_installs_own(Mode::Stagenet, &alpha));
        assert!(!is_installs_own(Mode::Dev, &alpha));
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn funder_details_is_stagenet_only_and_goes_through_the_stagenet_parse() {
        // Never in dev, whatever address the run has (RS L4).
        assert_eq!(details(Mode::Dev, Some(STAGENET), Some(1)).unwrap_err(), STAGENET_ONLY);
        assert_eq!(details(Mode::Dev, Some(MAINNET), None).unwrap_err(), STAGENET_ONLY);
        assert_eq!(details(Mode::Dev, None, None).unwrap_err(), STAGENET_ONLY);
        // A regtest (mainnet-format) address never reaches a QR code.
        assert_eq!(details(Mode::Stagenet, Some(MAINNET), Some(1)).unwrap_err(), "the funder's address is not a standard stagenet address");
        assert_eq!(details(Mode::Stagenet, None, None).unwrap_err(), "the funder wallet is not open");
        let v = details(Mode::Stagenet, Some(STAGENET), Some(1_500_000_000_000)).unwrap();
        assert_eq!(v["address"], STAGENET);
        assert_eq!(v["uri"], format!("monero:{STAGENET}"));
        assert_eq!((v["balance"].as_str(), v["balance_atomic"].as_str()), (Some("1.500000000000"), Some("1500000000000")));
        assert_eq!(v["network"], "stagenet");
        assert_eq!(v["note"], NO_VALUE);
        assert!(v["qr"]["size"].as_u64().unwrap() > 20);
        let unknown = details(Mode::Stagenet, Some(STAGENET), None).unwrap();
        assert!(unknown["balance"].is_null() && unknown["balance_atomic"].is_null());
    }
}
