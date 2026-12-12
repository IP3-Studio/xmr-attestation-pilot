//! The deployment's files (design 7.1): `deployment.json` (0600, no
//! secrets), `tx-log.jsonl` (0600, one line per transaction stage) and
//! `agreements.jsonl` (0600, one line per `CreateAgreement`). u64 values are
//! decimal strings (`ADDENDUM` 7); ids are base58 (accounts) or lowercase
//! hex (hashes, seeds, zone, image ids).
//!
//! Unknown fields of `deployment.json` are kept on load and written back on
//! save (`extra`), so the admin tool can add fields without breaking readers.

use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::modes;
use crate::readback::Programs;
use crate::wire::ids;

pub const DEPLOYMENT_FILE: &str = "deployment.json";
pub const TX_LOG_FILE: &str = "tx-log.jsonl";
pub const AGREEMENTS_FILE: &str = "agreements.jsonl";
pub const DEPLOYMENT_FORMAT: &str = "xmr-lez-deployment/v1-alpha";

/// `stagenet`, `dev` or `throwaway` (design 7.6, 8.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DeploymentKind {
    Stagenet,
    Dev,
    Throwaway,
}

/// An account this deployment uses: its id, its initial key (public; the
/// fresh-key genesis and `fund` name accounts by it) and its wallet home.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountInfo {
    /// Base58 account id.
    pub account_id: String,
    /// 66 lowercase hex digits (`With initial key`).
    pub initial_key: String,
    /// The `LEE_WALLET_HOME_DIR` holding its key (under `secrets/`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wallet_home: Option<String>,
}

impl AccountInfo {
    pub fn id(&self) -> Option<[u8; 32]> {
        ids::account_id_from_base58(&self.account_id)
    }
}

/// The header readback of design 2.5.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeaderReadback {
    pub image_id: String,
    pub program_first_segment: String,
    pub immutable: bool,
    /// The height it was read at (decimal string).
    pub read_at_height: String,
}

/// One deployed program.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProgramInfo {
    /// The header account (base58): the program id.
    pub header_account: String,
    /// The header account's initial key, when created by the admin tool.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub header_initial_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bin_sha256: Option<String>,
    /// Segment accounts (base58), in chain order.
    #[serde(default)]
    pub segments: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub header_readback: Option<HeaderReadback>,
}

impl ProgramInfo {
    pub fn id(&self) -> Option<[u8; 32]> {
        ids::account_id_from_base58(&self.header_account)
    }
}

/// `deployment.json`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Deployment {
    pub format: String,
    pub name: String,
    pub kind: DeploymentKind,
    /// The RPC port P; the ops port is P+1.
    pub port: u16,
    /// 64 hex digits, set by `init` once the chain exists (8.1).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub zone_id: Option<String>,
    /// `stage-a` or `development`.
    pub policy: String,
    pub app_id: String,
    pub lez_commit: String,
    /// `block_create_timeout`, e.g. `15s`.
    pub block_interval: String,
    /// The `lez_standalone.py` home (under `secrets/`).
    pub sequencer_home: String,
    /// Folder of `sequencer_service` and `wallet`.
    pub bin_dir: String,
    /// sha256 of the binaries, by file name.
    #[serde(default)]
    pub binaries_sha256: BTreeMap<String, String>,
    pub admin: AccountInfo,
    pub relayer: AccountInfo,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attest: Option<ProgramInfo>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub consumer: Option<ProgramInfo>,
    /// Fields this version does not know, kept as they are.
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

/// Why a file could not be used.
#[derive(Debug)]
pub enum FileError {
    Io(PathBuf, io::Error),
    Bad(PathBuf, String),
}

impl std::fmt::Display for FileError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            FileError::Io(p, e) => write!(f, "{}: {e}", p.display()),
            FileError::Bad(p, why) => write!(f, "{}: {why}", p.display()),
        }
    }
}

impl std::error::Error for FileError {}

impl Deployment {
    /// Loads `<dir>/deployment.json` (fixing its mode to 0600 if wider).
    pub fn load(dir: &Path) -> Result<Deployment, FileError> {
        let path = dir.join(DEPLOYMENT_FILE);
        let text = fs::read_to_string(&path).map_err(|e| FileError::Io(path.clone(), e))?;
        let d: Deployment = serde_json::from_str(&text).map_err(|e| FileError::Bad(path.clone(), e.to_string()))?;
        if d.format != DEPLOYMENT_FORMAT {
            return Err(FileError::Bad(path, format!("format is {:?}, not {DEPLOYMENT_FORMAT}", d.format)));
        }
        if let Some(z) = &d.zone_id {
            if ids::bytes32_from_hex(z).is_none() || z.len() != 64 {
                return Err(FileError::Bad(path, "zone_id is not 64 hex digits".into()));
            }
        }
        let _ = modes::check_and_fix_tree(&path);
        Ok(d)
    }

    /// Writes `<dir>/deployment.json` at 0600 (the directory 0700).
    pub fn save(&self, dir: &Path) -> Result<(), FileError> {
        modes::create_private_dir(dir).map_err(|e| FileError::Io(dir.to_owned(), e))?;
        let path = dir.join(DEPLOYMENT_FILE);
        let text = serde_json::to_string_pretty(self).map_err(|e| FileError::Bad(path.clone(), e.to_string()))? + "\n";
        modes::write_private_file(&path, text.as_bytes()).map_err(|e| FileError::Io(path, e))
    }

    pub fn zone(&self) -> Option<[u8; 32]> {
        self.zone_id.as_deref().and_then(ids::bytes32_from_hex)
    }

    /// Both program ids, once both are deployed.
    pub fn programs(&self) -> Option<Programs> {
        Some(Programs { attest: self.attest.as_ref()?.id()?, consumer: self.consumer.as_ref()?.id()? })
    }

    pub fn ops_port(&self) -> u16 {
        self.port.saturating_add(1)
    }

    pub fn wallet_bin(&self) -> PathBuf {
        Path::new(&self.bin_dir).join("wallet")
    }
}

/// u64 as a decimal string in JSON (`ADDENDUM` 7).
pub mod dec {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(v: &Option<u64>, s: S) -> Result<S::Ok, S::Error> {
        match v {
            Some(v) => s.serialize_str(&v.to_string()),
            None => s.serialize_none(),
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Option<u64>, D::Error> {
        let s: Option<String> = Option::deserialize(d)?;
        s.map(|s| {
            if s.is_empty() || !s.bytes().all(|c| c.is_ascii_digit()) || (s.len() > 1 && s.starts_with('0')) {
                return Err(serde::de::Error::custom("not a canonical decimal string"));
            }
            s.parse().map_err(serde::de::Error::custom)
        })
        .transpose()
    }
}

/// A fee as logged: every value a decimal string.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LoggedFee {
    pub gas_exec: String,
    pub gas_stor: String,
    pub fee_base: String,
    pub tip: String,
    pub refund: String,
}

impl From<&crate::rpc::FeeReceipt> for LoggedFee {
    fn from(f: &crate::rpc::FeeReceipt) -> LoggedFee {
        LoggedFee {
            gas_exec: f.gas_exec.to_string(),
            gas_stor: f.gas_stor.to_string(),
            fee_base: f.fee_base.to_string(),
            tip: f.tip.to_string(),
            refund: f.refund.to_string(),
        }
    }
}

/// One `tx-log.jsonl` line: time, op, agreement, tx hash, stage, exit code,
/// block, fee; ids, hashes, codes and fees only.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TxLogEntry {
    pub time: String,
    /// The instruction (`Publish`, `Consume`, `RegisterSet`, …).
    pub op: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app_id: Option<String>,
    /// 64 hex digits.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agreement_id: Option<String>,
    /// The transaction hash, 64 hex digits.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tx: Option<String>,
    /// A stage of design 7.5 ([`crate::submit::Stage`]).
    pub stage: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "dec")]
    pub block: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fee: Option<LoggedFee>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "dec")]
    pub declared_gas: Option<u64>,
    /// A short reason (a code name, a refusal); never wallet output.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

impl TxLogEntry {
    pub fn new(op: &str, stage: &str) -> TxLogEntry {
        TxLogEntry {
            time: crate::time::now_utc(),
            op: op.to_owned(),
            app_id: None,
            agreement_id: None,
            tx: None,
            stage: stage.to_owned(),
            code: None,
            code_name: None,
            block: None,
            fee: None,
            declared_gas: None,
            note: None,
        }
    }

    pub fn tx_hash(&self) -> Option<[u8; 32]> {
        self.tx.as_deref().and_then(ids::bytes32_from_hex)
    }
}

/// `tx-log.jsonl`: append-only.
#[derive(Clone, Debug)]
pub struct TxLog {
    pub path: PathBuf,
}

impl TxLog {
    pub fn in_dir(dir: &Path) -> TxLog {
        TxLog { path: dir.join(TX_LOG_FILE) }
    }

    /// Opens the log for appending (creating it 0600) and writes nothing:
    /// checked before every send, because a `submitted` line that cannot be
    /// written leaves nothing for R9 and K6 to resume (review-tools L1).
    pub fn check_appendable(&self) -> Result<(), FileError> {
        modes::append_private_file(&self.path, b"").map_err(|e| FileError::Io(self.path.clone(), e))
    }

    pub fn append(&self, entry: &TxLogEntry) -> Result<(), FileError> {
        let mut line = serde_json::to_string(entry).map_err(|e| FileError::Bad(self.path.clone(), e.to_string()))?;
        line.push('\n');
        modes::append_private_file(&self.path, line.as_bytes()).map_err(|e| FileError::Io(self.path.clone(), e))
    }

    /// Every entry, in order; a missing file is empty. A line that does not
    /// parse is an error (the log is ours; it is never silently skipped).
    pub fn entries(&self) -> Result<Vec<TxLogEntry>, FileError> {
        let text = match fs::read_to_string(&self.path) {
            Ok(t) => t,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(FileError::Io(self.path.clone(), e)),
        };
        text.lines()
            .enumerate()
            .filter(|(_, l)| !l.trim().is_empty())
            .map(|(i, l)| {
                serde_json::from_str(l).map_err(|e| FileError::Bad(self.path.clone(), format!("line {}: {e}", i + 1)))
            })
            .collect()
    }

    /// The latest entry for `op` and `agreement_id` (hex).
    pub fn latest(&self, op: &str, agreement_id: Option<&str>) -> Result<Option<TxLogEntry>, FileError> {
        Ok(self.entries()?.into_iter().rev().find(|e| e.op == op && e.agreement_id.as_deref() == agreement_id))
    }

    /// The resume rule of R9 and K6: the latest entry for `op` and
    /// `agreement_id`, if it is `submitted` or `included` (with a hash).
    pub fn pending(&self, op: &str, agreement_id: Option<&str>) -> Result<Option<TxLogEntry>, FileError> {
        Ok(self
            .latest(op, agreement_id)?
            .filter(|e| (e.stage == "submitted" || e.stage == "included") && e.tx_hash().is_some()))
    }

    /// The latest entry per `(op, agreement_id)`, in first-seen order (`status`).
    pub fn latest_per_op(&self) -> Result<Vec<TxLogEntry>, FileError> {
        let mut out: Vec<TxLogEntry> = Vec::new();
        for e in self.entries()? {
            match out.iter_mut().find(|o| o.op == e.op && o.agreement_id == e.agreement_id) {
                Some(slot) => *slot = e,
                None => out.push(e),
            }
        }
        Ok(out)
    }
}

/// One `agreements.jsonl` line (design 7.6).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgreementEntry {
    pub time: String,
    pub app_id: String,
    /// 64 hex digits.
    pub agreement_id: String,
    pub observer_set_id: String,
    #[serde(with = "dec")]
    pub not_after_lez_height: Option<u64>,
    /// The block `AGR` was read back in.
    #[serde(with = "dec")]
    pub agr_block: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "dec")]
    pub created_at_lez_height: Option<u64>,
}

/// `agreements.jsonl`: append-only.
#[derive(Clone, Debug)]
pub struct AgreementsLog {
    pub path: PathBuf,
}

impl AgreementsLog {
    pub fn in_dir(dir: &Path) -> AgreementsLog {
        AgreementsLog { path: dir.join(AGREEMENTS_FILE) }
    }

    pub fn append(&self, entry: &AgreementEntry) -> Result<(), FileError> {
        let mut line = serde_json::to_string(entry).map_err(|e| FileError::Bad(self.path.clone(), e.to_string()))?;
        line.push('\n');
        modes::append_private_file(&self.path, line.as_bytes()).map_err(|e| FileError::Io(self.path.clone(), e))
    }

    pub fn entries(&self) -> Result<Vec<AgreementEntry>, FileError> {
        let text = match fs::read_to_string(&self.path) {
            Ok(t) => t,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(FileError::Io(self.path.clone(), e)),
        };
        text.lines()
            .enumerate()
            .filter(|(_, l)| !l.trim().is_empty())
            .map(|(i, l)| {
                serde_json::from_str(l).map_err(|e| FileError::Bad(self.path.clone(), format!("line {}: {e}", i + 1)))
            })
            .collect()
    }
}

/// sha256 of a file, lowercase hex (binaries and `.bin`s, design 8.1).
pub fn sha256_file(path: &Path) -> io::Result<String> {
    use sha2::{Digest, Sha256};
    use std::io::Read;
    let mut f = fs::File::open(path)?;
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 1 << 16];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(ids::to_hex(&h.finalize()))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::modes::tests_support::scratch;
    use std::os::unix::fs::PermissionsExt;

    pub(crate) fn sample() -> Deployment {
        Deployment {
            format: DEPLOYMENT_FORMAT.into(),
            name: "throwaway-1".into(),
            kind: DeploymentKind::Throwaway,
            port: 18852,
            zone_id: Some("ab".repeat(32)),
            policy: "stage-a".into(),
            app_id: "xmr-attestation-pilot-alpha".into(),
            lez_commit: "347821138182b9daf09b5a8472ef003d959f51b2".into(),
            block_interval: "2s".into(),
            sequencer_home: "/tmp/x/sequencer".into(),
            bin_dir: "/tmp/x/bin".into(),
            binaries_sha256: BTreeMap::new(),
            admin: AccountInfo {
                account_id: ids::to_base58(&[0xAD; 32]),
                initial_key: format!("00{}", "11".repeat(32)),
                wallet_home: Some("/tmp/x/admin-wallet".into()),
            },
            relayer: AccountInfo { account_id: ids::to_base58(&[0xBE; 32]), initial_key: format!("00{}", "22".repeat(32)), wallet_home: None },
            attest: Some(ProgramInfo { header_account: ids::to_base58(&[0xA1; 32]), ..Default::default() }),
            consumer: Some(ProgramInfo { header_account: ids::to_base58(&[0xC1; 32]), ..Default::default() }),
            extra: BTreeMap::new(),
        }
    }

    #[test]
    fn deployment_round_trip_at_0600_keeps_unknown_fields() {
        let dir = scratch("deployment");
        let d = sample();
        d.save(&dir).unwrap();
        let path = dir.join(DEPLOYMENT_FILE);
        assert_eq!(fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
        assert_eq!(fs::metadata(&dir).unwrap().permissions().mode() & 0o777, 0o700);
        let loaded = Deployment::load(&dir).unwrap();
        assert_eq!(loaded, d);
        assert_eq!(loaded.programs().unwrap().attest, [0xA1; 32]);
        assert_eq!(loaded.zone(), Some([0xab; 32]));
        // An added field survives a load and save.
        let mut v: Value = serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
        v["registered_set"] = Value::String("9b60".into());
        fs::write(&path, v.to_string()).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        let loaded = Deployment::load(&dir).unwrap();
        assert_eq!(fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
        loaded.save(&dir).unwrap();
        assert!(fs::read_to_string(&path).unwrap().contains("registered_set"));
        // A wrong format is refused.
        v["format"] = Value::String("other".into());
        fs::write(&path, v.to_string()).unwrap();
        assert!(Deployment::load(&dir).is_err());
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn tx_log_latest_and_pending() {
        let dir = scratch("txlog");
        let log = TxLog::in_dir(&dir);
        assert!(log.pending("Publish", Some("aa")).unwrap().is_none());
        let mut e = TxLogEntry::new("Publish", "submitted");
        e.agreement_id = Some("aa".into());
        e.tx = Some("11".repeat(32));
        log.append(&e).unwrap();
        let mut other = TxLogEntry::new("Consume", "refused_in_simulation");
        other.agreement_id = Some("aa".into());
        other.code = Some(54);
        log.append(&other).unwrap();
        assert_eq!(log.pending("Publish", Some("aa")).unwrap().unwrap().tx_hash(), Some([0x11; 32]));
        assert!(log.pending("Publish", Some("bb")).unwrap().is_none());
        assert!(log.pending("Consume", Some("aa")).unwrap().is_none());
        let mut done = e.clone();
        done.stage = "published".into();
        done.block = Some(41);
        log.append(&done).unwrap();
        assert!(log.pending("Publish", Some("aa")).unwrap().is_none());
        let latest = log.latest_per_op().unwrap();
        assert_eq!(latest.len(), 2);
        assert_eq!(latest[0].stage, "published");
        // u64 as decimal strings.
        let text = fs::read_to_string(&log.path).unwrap();
        assert!(text.contains("\"block\":\"41\""), "{text}");
        assert_eq!(fs::metadata(&log.path).unwrap().permissions().mode() & 0o777, 0o600);
        // A corrupt line is an error, not skipped.
        modes::append_private_file(&log.path, b"{not json}\n").unwrap();
        assert!(log.entries().is_err());
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn agreements_log() {
        let dir = scratch("agreements");
        let log = AgreementsLog::in_dir(&dir);
        let e = AgreementEntry {
            time: crate::time::now_utc(),
            app_id: "xmr-attestation-pilot-alpha".into(),
            agreement_id: "42".repeat(32),
            observer_set_id: "9b".repeat(32),
            not_after_lez_height: Some(100_000_000),
            agr_block: Some(12),
            created_at_lez_height: Some(12),
        };
        log.append(&e).unwrap();
        log.append(&e).unwrap();
        assert_eq!(log.entries().unwrap(), vec![e.clone(), e]);
        assert!(fs::read_to_string(&log.path).unwrap().contains("\"not_after_lez_height\":\"100000000\""));
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn decimal_strings_are_canonical() {
        #[derive(Deserialize)]
        struct W {
            #[serde(with = "dec")]
            v: Option<u64>,
        }
        assert_eq!(serde_json::from_str::<W>(r#"{"v":"0"}"#).unwrap().v, Some(0));
        assert_eq!(serde_json::from_str::<W>(r#"{"v":null}"#).unwrap().v, None);
        for bad in [r#"{"v":"01"}"#, r#"{"v":"-1"}"#, r#"{"v":""}"#, r#"{"v":"18446744073709551616"}"#, r#"{"v":5}"#] {
            assert!(serde_json::from_str::<W>(bad).is_err(), "{bad}");
        }
    }
}
