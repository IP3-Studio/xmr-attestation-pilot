//! Persistent state (`OBSERVER` spec section 5).
//!
//! - `<data>/state.json`: agreements and the equivocation guard, rewritten
//!   atomically (temporary file, F_FULLFSYNC, rename, fsync of the directory;
//!   Rust's `sync_all` is F_FULLFSYNC on macOS).
//! - `<data>/signatures.jsonl`: append-only and fsynced, every signature
//!   issued with its statement bytes and one-time output key.
//! - `<data>/secrets/agreements/<agreement_id>.json`: the agreement's view
//!   key and wallet password, mode 0600, deleted when the agreement closes.
//!
//! The guard binds an agreement_id, a `(network, txid, output_index)` and a
//! `(network, one-time output key)` to the only statement hash the observer
//! will sign for each, and is written to state.json before the observer
//! signs. At start the guard is the union of state.json and the signature
//! log: missing entries are restored from the log, a contradiction stops the
//! observer, and a torn final log line (an append cut short, so its
//! signature was never released) is dropped, or, if it is complete but lost
//! its newline, kept and terminated. A failed append is cut back off.

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{FileExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::Value;
use zeroize::Zeroizing;

pub const STATE_FORMAT: u32 = 2;

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct CandidateRecord {
    pub txid: String,
    pub output_index: u32,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SignedRecord {
    pub statement_hash: String,
    pub statement: String,
    pub signature: String,
    pub signed_at: u64,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ResultRecord {
    pub status: String,
    pub reason: Option<String>,
    pub detail: Option<String>,
    pub at: u64,
}

/// Set when a signed deposit no longer stands as signed (`docs/02` 10.1).
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SuspectRecord {
    pub detected_at: u64,
    pub detail: String,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct AgreementRecord {
    /// The agreement's public fields as accepted at bootstrap.
    pub agreement: Value,
    /// Canonical address (kept for the identical-bootstrap, reuse and
    /// open-wallet checks; never returned by the API).
    pub recipient_address: String,
    pub restore_height: u64,
    pub wallet_file: String,
    pub created_at: u64,
    pub candidate: Option<CandidateRecord>,
    pub signed: Option<SignedRecord>,
    pub last_result: Option<ResultRecord>,
    pub suspect_reorg: Option<SuspectRecord>,
    pub closed_at: Option<u64>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct OutputGuard {
    pub agreement_id: String,
    pub statement_hash: String,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct State {
    pub format: u32,
    pub observer_id: String,
    pub agreements: BTreeMap<String, AgreementRecord>,
    /// agreement_id → the only statement hash this observer will sign for it.
    pub guard_agreements: BTreeMap<String, String>,
    /// "network/txid/output_index" → the only statement it will sign for it.
    pub guard_outputs: BTreeMap<String, OutputGuard>,
    /// "network/one-time key" → the only statement it will sign for it, so
    /// two transactions reusing one output key (one key image, spendable
    /// once) cannot back two statements.
    pub guard_keys: BTreeMap<String, OutputGuard>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SignatureLogEntry {
    pub observer_id: String,
    pub agreement_id: String,
    pub output: String,
    pub output_key: String,
    pub statement_hash: String,
    pub statement: String,
    pub signature: String,
    pub signed_at: u64,
}

/// An agreement's secrets, kept in their own 0600 file.
pub struct AgreementSecrets {
    pub private_view_key: Zeroizing<String>,
    pub wallet_password: Zeroizing<String>,
}

pub fn output_id(network_code: u8, txid_hex: &str, output_index: u32) -> String {
    format!("{network_code}/{txid_hex}/{output_index}")
}

pub fn key_id(network_code: u8, one_time_key_hex: &str) -> String {
    format!("{network_code}/{one_time_key_hex}")
}

/// Create (or truncate) `path` with mode 0600, write, sync.
pub fn write_private(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let mut f = OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(path)?;
    f.set_permissions(fs::Permissions::from_mode(0o600))?;
    f.write_all(bytes)?;
    f.sync_all()
}

/// Create `path` (and parents) and set mode 0700.
pub fn private_dir(path: &Path) -> std::io::Result<()> {
    fs::create_dir_all(path)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o700))
}

/// Read a secret file, refusing one that group or others can read or write.
pub fn read_secret(path: &Path) -> Result<Zeroizing<String>, String> {
    let meta = fs::metadata(path).map_err(|e| format!("{}: {e}", path.display()))?;
    if meta.permissions().mode() & 0o077 != 0 {
        return Err(format!("{}: mode must be 0600 (group or others have access)", path.display()));
    }
    let s = fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    Ok(Zeroizing::new(s.trim().to_string()))
}

pub struct Store {
    dir: PathBuf,
    pub state: State,
    /// Tests only: make the next append write this many bytes, then fail,
    /// as a full disk or an I/O error part-way through would.
    #[cfg(test)]
    pub fail_append_after: std::cell::Cell<Option<usize>>,
}

fn bind(map: &mut BTreeMap<String, OutputGuard>, key: &str, g: &OutputGuard, what: &str) -> Result<bool, String> {
    match map.get(key) {
        Some(existing) if existing != g => Err(format!(
            "the signature log binds {what} {key} to a statement that contradicts state.json; an operator must investigate"
        )),
        Some(_) => Ok(false),
        None => {
            map.insert(key.to_string(), g.clone());
            Ok(true)
        }
    }
}

impl Store {
    /// Load `<dir>/state.json` (or start empty) and reconcile it with the
    /// signature log.
    pub fn open(dir: &Path, observer_id: &str) -> Result<Store, String> {
        let path = dir.join("state.json");
        let state = if path.exists() {
            let bytes = fs::read(&path).map_err(|e| format!("{}: {e}", path.display()))?;
            let state: State = serde_json::from_slice(&bytes).map_err(|e| format!("{}: {e}", path.display()))?;
            if state.format != STATE_FORMAT || state.observer_id != observer_id {
                return Err(format!("{}: written by another observer or format", path.display()));
            }
            state
        } else {
            State {
                format: STATE_FORMAT,
                observer_id: observer_id.to_string(),
                agreements: BTreeMap::new(),
                guard_agreements: BTreeMap::new(),
                guard_outputs: BTreeMap::new(),
                guard_keys: BTreeMap::new(),
            }
        };
        let mut store = Store {
            dir: dir.to_path_buf(),
            state,
            #[cfg(test)]
            fail_append_after: std::cell::Cell::new(None),
        };
        if store.reconcile()? {
            store.save().map_err(|e| format!("saving reconciled state: {e}"))?;
        }
        Ok(store)
    }

    /// Returns true if the state changed.
    fn reconcile(&mut self) -> Result<bool, String> {
        let path = self.dir.join("signatures.jsonl");
        if !path.exists() {
            return Ok(false);
        }
        let raw = fs::read(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        let text = String::from_utf8_lossy(&raw);
        let complete = text.ends_with('\n');
        let lines: Vec<&str> = text.split_terminator('\n').collect();
        let mut changed = false;
        let mut dropped_torn_line = false;
        for (n, line) in lines.iter().enumerate() {
            if line.trim().is_empty() {
                continue;
            }
            let e: SignatureLogEntry = match serde_json::from_str(line) {
                Ok(e) => e,
                Err(err) if n + 1 == lines.len() && !complete => {
                    // The last append was cut short: its signature never
                    // left the process. Drop the fragment.
                    eprintln!("{}: dropping a torn final line ({err})", path.display());
                    let keep = raw.iter().rposition(|&b| b == b'\n').map_or(0, |i| i + 1);
                    let f = OpenOptions::new().write(true).open(&path).map_err(|e| e.to_string())?;
                    f.set_len(keep as u64).and_then(|_| f.sync_all()).map_err(|e| e.to_string())?;
                    dropped_torn_line = true;
                    break;
                }
                Err(err) => return Err(format!("{} line {}: {err}", path.display(), n + 1)),
            };
            if e.observer_id != self.state.observer_id {
                return Err(format!("{} line {}: another observer's signature", path.display(), n + 1));
            }
            match self.state.guard_agreements.get(&e.agreement_id) {
                Some(h) if *h != e.statement_hash => {
                    return Err(format!(
                        "{} line {}: the log binds agreement {} to a statement that contradicts state.json; an operator must investigate",
                        path.display(),
                        n + 1,
                        e.agreement_id
                    ))
                }
                Some(_) => {}
                None => {
                    self.state.guard_agreements.insert(e.agreement_id.clone(), e.statement_hash.clone());
                    changed = true;
                }
            }
            let g = OutputGuard { agreement_id: e.agreement_id.clone(), statement_hash: e.statement_hash.clone() };
            changed |= bind(&mut self.state.guard_outputs, &e.output, &g, "output")?;
            changed |= bind(&mut self.state.guard_keys, &e.output_key, &g, "one-time key")?;
            if let Some(rec) = self.state.agreements.get_mut(&e.agreement_id) {
                if rec.signed.is_none() {
                    rec.signed = Some(SignedRecord {
                        statement_hash: e.statement_hash.clone(),
                        statement: e.statement.clone(),
                        signature: e.signature.clone(),
                        signed_at: e.signed_at,
                    });
                    changed = true;
                }
            }
        }
        if !complete && !dropped_torn_line && !raw.is_empty() {
            // A complete record that lost its newline: keep it (the guard
            // above already holds it, which is stricter) and terminate it,
            // so the next append starts a new line.
            let mut f = OpenOptions::new().append(true).open(&path).map_err(|e| e.to_string())?;
            f.write_all(b"\n").and_then(|_| f.sync_all()).map_err(|e| format!("{}: {e}", path.display()))?;
        }
        Ok(changed)
    }

    pub fn save(&self) -> std::io::Result<()> {
        let tmp = self.dir.join("state.json.tmp");
        let bytes = serde_json::to_vec_pretty(&self.state).map_err(std::io::Error::other)?;
        write_private(&tmp, &bytes)?;
        fs::rename(&tmp, self.dir.join("state.json"))?;
        File::open(&self.dir)?.sync_all()
    }

    /// Append one record and sync it. A record always starts on a new line,
    /// and an append that fails part-way is cut back off, so no fragment
    /// stays in the middle of the log to stop the next start.
    pub fn append_signature(&self, entry: &SignatureLogEntry) -> std::io::Result<()> {
        let mut f = OpenOptions::new()
            .create(true)
            .read(true)
            .append(true)
            .mode(0o600)
            .open(self.dir.join("signatures.jsonl"))?;
        let start = f.metadata()?.len();
        let mut line = Vec::new();
        if start > 0 {
            let mut last = [0u8; 1];
            f.read_exact_at(&mut last, start - 1)?;
            if last[0] != b'\n' {
                line.push(b'\n');
            }
        }
        line.extend(serde_json::to_vec(entry).map_err(std::io::Error::other)?);
        line.push(b'\n');
        #[cfg(test)]
        let injected = self.fail_append_after.take();
        #[cfg(not(test))]
        let injected: Option<usize> = None;
        let written = match injected {
            // Tests: a write that stops part-way, then fails.
            Some(n) => f
                .write_all(&line[..n.min(line.len())])
                .and_then(|_| Err(std::io::Error::other("injected failure part-way through an append"))),
            None => f.write_all(&line).and_then(|_| f.sync_all()),
        };
        if written.is_err() {
            let _ = f.set_len(start).and_then(|_| f.sync_all());
        }
        written
    }

    fn secrets_path(&self, agreement_id_hex: &str) -> PathBuf {
        self.dir.join("secrets").join("agreements").join(format!("{agreement_id_hex}.json"))
    }

    pub fn write_agreement_secrets(&self, agreement_id_hex: &str, s: &AgreementSecrets) -> std::io::Result<()> {
        let dir = self.dir.join("secrets").join("agreements");
        private_dir(&dir)?;
        let body = Zeroizing::new(
            serde_json::json!({"private_view_key": s.private_view_key.as_str(), "wallet_password": s.wallet_password.as_str()})
                .to_string(),
        );
        write_private(&self.secrets_path(agreement_id_hex), body.as_bytes())
    }

    pub fn read_agreement_secrets(&self, agreement_id_hex: &str) -> Result<AgreementSecrets, String> {
        let raw = read_secret(&self.secrets_path(agreement_id_hex))?;
        let v: Value = serde_json::from_str(&raw).map_err(|_| "agreement secrets file is not JSON".to_string())?;
        let get = |k: &str| {
            v[k].as_str().map(|s| Zeroizing::new(s.to_string())).ok_or_else(|| format!("agreement secrets file lacks {k}"))
        };
        Ok(AgreementSecrets { private_view_key: get("private_view_key")?, wallet_password: get("wallet_password")? })
    }

    pub fn remove_agreement_secrets(&self, agreement_id_hex: &str) -> std::io::Result<()> {
        let p = self.secrets_path(agreement_id_hex);
        if p.exists() {
            fs::remove_file(p)?;
        }
        Ok(())
    }
}
