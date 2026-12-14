//! The local checks of design 7.6, as pure functions over values already
//! read (files, records), so that each is tested without a chain.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io;
use std::path::Path;

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use xmr_attest_protocol::{bip340, Policy, RawStatement, Registry};
use xmr_lez_client::files::{AgreementEntry, DeploymentKind};
use xmr_lez_client::wire::ids;
use xmr_lez_client::readback::UsedState;
use xmr_lez_client::wire::records::{AgrRecord, AppRecord, CfgRecord};

/// A local refusal: a name (the exit-code table's when it has one) and why.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Refusal {
    pub name: String,
    pub detail: String,
    pub extra: Value,
}

pub fn refusal(name: &str, detail: impl Into<String>) -> Refusal {
    Refusal { name: name.to_owned(), detail: detail.into(), extra: Value::Null }
}

impl Refusal {
    pub fn with(mut self, key: &str, value: Value) -> Refusal {
        if !self.extra.is_object() {
            self.extra = json!({});
        }
        self.extra[key] = value;
        self
    }
}

// ---------------------------------------------------------------------------
// Test keys (design 7.6 `register-set`, ADM-4).

/// Every public key of the test vectors (`vectors/*.json`: values of keys
/// ending in `public_key`, and the keys of values of keys ending in
/// `secret_key`), of the unit tests' fixed secrets (`[i; 32]`) and of LEZ's
/// published test accounts' secrets.
#[derive(Clone, Debug, Default)]
pub struct TestKeys {
    keys: BTreeSet<[u8; 32]>,
}

/// The vectors' keys as `build.rs` extracted them at build time (design
/// 2.3, DEPS 1.3): `VECTOR_FILES`, `VECTOR_PUBLIC_KEYS`, `VECTOR_SECRET_KEYS`.
mod compiled {
    include!(concat!(env!("OUT_DIR"), "/test_vectors.rs"));
}

/// The vector files the compiled-in list was built from.
pub fn compiled_vector_files() -> &'static [&'static str] {
    compiled::VECTOR_FILES
}

fn chunks32(bytes: &'static [u8]) -> impl Iterator<Item = [u8; 32]> {
    bytes.chunks_exact(32).map(|c| <[u8; 32]>::try_from(c).expect("32 bytes"))
}

/// The unit tests' fixed secrets: `[i; 32]` for observer `i` (the protocol
/// crate's tests, the coordinator's, `xmr-lez-logic`'s fixtures; registries
/// hold at most 16 observers). Every byte value is covered.
pub fn fixed_secret_public_keys() -> Vec<[u8; 32]> {
    (1..=255u8).filter_map(|i| bip340::public_key(&[i; 32]).ok()).collect()
}

/// The rule `build.rs` applies at build time; kept here so the tests can
/// check that the compiled-in list is what this walk finds.
#[cfg(test)]
fn walk(v: &Value, key: Option<&str>, out: &mut BTreeSet<[u8; 32]>) {
    match v {
        Value::Object(m) => m.iter().for_each(|(k, x)| walk(x, Some(k), out)),
        Value::Array(a) => a.iter().for_each(|x| walk(x, key, out)),
        Value::String(s) => {
            let Some(k) = key else { return };
            let Some(bytes) = (s.len() == 64).then(|| ids::bytes32_from_hex(s)).flatten() else { return };
            if k.ends_with("public_key") {
                out.insert(bytes);
            } else if k.ends_with("secret_key") {
                if let Ok(p) = bip340::public_key(&bytes) {
                    out.insert(p);
                }
            }
        }
        _ => {}
    }
}

impl TestKeys {
    /// From JSON documents (the vectors) plus the fixed secrets (tests).
    #[cfg(test)]
    pub fn from_documents<'a>(docs: impl IntoIterator<Item = &'a Value>) -> TestKeys {
        let mut keys: BTreeSet<[u8; 32]> = fixed_secret_public_keys().into_iter().collect();
        for d in docs {
            walk(d, None, &mut keys);
        }
        TestKeys { keys }
    }

    /// `register-set`'s list (design 2.3): compiled in, nothing read at run
    /// time. The vectors' public keys, the public keys of their secrets, the
    /// fixed secrets' and LEZ's published test keys.
    pub fn compiled() -> TestKeys {
        debug_assert_eq!(compiled::VECTOR_PUBLIC_KEYS.len(), 32 * compiled::VECTOR_PUBLIC_KEY_COUNT);
        debug_assert_eq!(compiled::VECTOR_SECRET_KEYS.len(), 32 * compiled::VECTOR_SECRET_KEY_COUNT);
        let mut keys: BTreeSet<[u8; 32]> = fixed_secret_public_keys().into_iter().collect();
        keys.extend(chunks32(compiled::VECTOR_PUBLIC_KEYS));
        keys.extend(chunks32(compiled::VECTOR_SECRET_KEYS).filter_map(|s| bip340::public_key(&s).ok()));
        keys.extend(lez_published_public_keys());
        TestKeys { keys }
    }

    /// Reads every `*.json` in `dir` (tests only: the tool itself uses
    /// [`TestKeys::compiled`]). A missing or unreadable folder is an error.
    #[cfg(test)]
    pub fn load(dir: &Path) -> Result<TestKeys, String> {
        let mut docs = Vec::new();
        let entries = fs::read_dir(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        let mut paths: Vec<_> = entries.filter_map(|e| e.ok().map(|e| e.path())).collect();
        paths.sort();
        for p in paths.into_iter().filter(|p| p.extension().is_some_and(|x| x == "json")) {
            let text = fs::read(&p).map_err(|e| format!("{}: {e}", p.display()))?;
            docs.push(serde_json::from_slice::<Value>(&text).map_err(|e| format!("{}: {e}", p.display()))?);
        }
        if docs.is_empty() {
            return Err(format!("{}: no test vectors found", dir.display()));
        }
        Ok(TestKeys::from_documents(docs.iter()))
    }

    pub fn contains(&self, key: &[u8; 32]) -> bool {
        self.keys.contains(key)
    }

    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.keys.len()
    }
}

/// The public keys of LEZ's published test accounts' secrets
/// (`crate::sweep::PUBLISHED`, `Justfile:178-179`): published, so never an
/// observer key on a real deployment.
pub fn lez_published_public_keys() -> Vec<[u8; 32]> {
    crate::sweep::PUBLISHED
        .iter()
        .filter_map(|p| ids::bytes32_from_hex(p.secret))
        .filter_map(|s| bip340::public_key(&s).ok())
        .collect()
}

impl TestKeys {
    /// Adds keys to the set (additive; the vectors' keys stay).
    #[cfg(test)]
    pub fn with_keys(mut self, keys: impl IntoIterator<Item = [u8; 32]>) -> TestKeys {
        self.keys.extend(keys);
        self
    }
}

/// The test keys `register-set` applies (design 2.3): one compiled-in list
/// for every kind. Real kinds (stagenet, dev, app-dev, app-stagenet) refuse
/// any key on it; throwaway accepts only keys on it.
pub fn test_keys() -> TestKeys {
    TestKeys::compiled()
}

/// `stagenet` and `dev` (and so app-stagenet and app-dev, stored as them)
/// refuse any test key; `throwaway` accepts only test keys.
pub fn check_test_key_rule(kind: DeploymentKind, registry: &Registry, keys: &TestKeys) -> Result<(), Refusal> {
    let observers = registry.observers();
    match kind {
        DeploymentKind::Stagenet | DeploymentKind::Dev => {
            let hits: Vec<&str> = observers.iter().filter(|o| keys.contains(&o.public_key)).map(|o| o.observer_id.as_str()).collect();
            if hits.is_empty() {
                Ok(())
            } else {
                Err(refusal("TestKeyOnRealDeployment", "these observers use a test-vector or unit-test key, which a stagenet or dev deployment refuses")
                    .with("observers", json!(hits)))
            }
        }
        DeploymentKind::Throwaway => {
            let misses: Vec<&str> = observers.iter().filter(|o| !keys.contains(&o.public_key)).map(|o| o.observer_id.as_str()).collect();
            if misses.is_empty() {
                Ok(())
            } else {
                Err(refusal("NonTestKeyOnThrowaway", "a throwaway deployment accepts only test-vector and unit-test keys; these observers use another key")
                    .with("observers", json!(misses)))
            }
        }
    }
}

// ---------------------------------------------------------------------------
// The registered-sets ledger (design 7.1, 7.6).

/// One ledger line: one registration on a `stagenet` or `dev` deployment.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LedgerEntry {
    pub time: String,
    pub observer_set_id: String,
    pub deployment: String,
    pub kind: String,
    pub zone_id: String,
    pub attest_program: String,
    pub consumer_program: String,
}

/// Every line; a missing file is empty, a line that does not parse is an error.
pub fn ledger_entries(path: &Path) -> Result<Vec<LedgerEntry>, String> {
    let text = match fs::read_to_string(path) {
        Ok(t) => t,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(format!("{}: {e}", path.display())),
    };
    text.lines()
        .enumerate()
        .filter(|(_, l)| !l.trim().is_empty())
        .map(|(i, l)| serde_json::from_str(l).map_err(|e| format!("{} line {}: {e}", path.display(), i + 1)))
        .collect()
}

/// Appends one line (0600; the folder 0700). Never rewrites the file.
pub fn ledger_append(path: &Path, entry: &LedgerEntry) -> Result<(), String> {
    if let Some(dir) = path.parent() {
        if !dir.exists() {
            xmr_lez_client::modes::create_private_dir(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        }
    }
    let mut line = serde_json::to_string(entry).map_err(|e| e.to_string())?;
    line.push('\n');
    xmr_lez_client::modes::append_private_file(path, line.as_bytes()).map_err(|e| format!("{}: {e}", path.display()))
}

/// The exclusive lock on the ledger's folder (an `flock` on
/// `run/lez/.xmr-lez.lock`), held by `register-set` from the ledger check
/// through the send (review-tools M1). Waits up to five minutes for another
/// registration's send.
pub fn ledger_lock(path: &Path) -> Result<xmr_lez_client::lock::HomeLock, String> {
    let dir = path.parent().ok_or_else(|| format!("{}: no folder", path.display()))?;
    if !dir.exists() {
        xmr_lez_client::modes::create_private_dir(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    }
    xmr_lez_client::lock::lock_home(dir, std::time::Duration::from_secs(300)).map_err(|e| format!("registered-sets ledger: {e}"))
}

/// `register-set`'s ledger step, before the send and under [`ledger_lock`]
/// (review-tools M1): refuses a set listed for another zone, else appends
/// `entry` unless the set is already listed for this zone. `Ok(true)` when
/// a line was appended.
pub fn ledger_write_ahead(path: &Path, entry: &LedgerEntry) -> Result<bool, crate::Fail> {
    let entries = ledger_entries(path).map_err(crate::Fail::Error)?;
    if check_ledger(&entries, &entry.observer_set_id, &entry.zone_id)? {
        return Ok(false);
    }
    ledger_append(path, entry).map_err(crate::Fail::Error)?;
    Ok(true)
}

/// A set listed for another zone is refused; `Ok(true)` when it is already
/// listed for this zone (no second line is needed).
pub fn check_ledger(entries: &[LedgerEntry], set_id_hex: &str, zone_hex: &str) -> Result<bool, Refusal> {
    let mine: Vec<&LedgerEntry> = entries.iter().filter(|e| e.observer_set_id == set_id_hex).collect();
    if let Some(other) = mine.iter().find(|e| e.zone_id != zone_hex) {
        return Err(refusal(
            "SetRegisteredElsewhere",
            format!(
                "set {set_id_hex} is registered on deployment {:?} (zone {}); each set is registered on one deployment only (ADDENDUM 8): use a new set_epoch",
                other.deployment, other.zone_id
            ),
        ));
    }
    Ok(!mine.is_empty())
}

// ---------------------------------------------------------------------------
// Stranding (design 4.4, 7.6; ADM-7).

/// What a consistent read found for one agreement.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct AgreementFacts {
    pub vp: bool,
    /// `USED` present: a consumption or the admin's block.
    pub used: bool,
}

/// The agreements of `app_id` bound to one of `sets` that are not expired
/// (`not_after_lez_height` ≥ `next_height`), from `agreements.jsonl`. Later
/// duplicate lines for one agreement are ignored.
pub fn bound_unexpired<'a>(entries: &'a [AgreementEntry], app_id: &str, sets: &[String], next_height: u64) -> Vec<&'a AgreementEntry> {
    let mut seen = BTreeSet::new();
    entries
        .iter()
        .filter(|e| e.app_id == app_id && sets.contains(&e.observer_set_id))
        .filter(|e| e.not_after_lez_height.is_some_and(|n| n >= next_height))
        .filter(|e| seen.insert(e.agreement_id.clone()))
        .collect()
}

fn stranded_json(e: &AgreementEntry, why: &str) -> Value {
    json!({
        "agreement_id": e.agreement_id,
        "app_id": e.app_id,
        "observer_set_id": e.observer_set_id,
        "not_after_lez_height": e.not_after_lez_height.map(|n| n.to_string()),
        "why": why,
    })
}

/// `disallow-set`: every bound, unexpired agreement without `VP`, except
/// one whose `USED` holds the admin's block: it can never be consumed
/// anyway, so disallowing its set strands nothing more.
pub fn stranded_by_disallow(cands: &[&AgreementEntry], facts: &BTreeMap<String, AgreementFacts>) -> Vec<Value> {
    cands
        .iter()
        .filter(|e| {
            let f = facts.get(&e.agreement_id).copied().unwrap_or_default();
            !f.vp && !f.used
        })
        .map(|e| stranded_json(e, "not published yet; P would refuse its set (A5)"))
        .collect()
}

/// `consumer-config` dropping sets: every bound, unexpired agreement with no
/// `USED`, published or not. Design 7.6 names only those with a `VP`; one
/// not yet published is stranded the same way: P still publishes it, then
/// `Consume` refuses its set (C9), and it cannot be re-created.
pub fn stranded_by_config(cands: &[&AgreementEntry], facts: &BTreeMap<String, AgreementFacts>) -> Vec<Value> {
    cands
        .iter()
        .filter_map(|e| {
            let f = facts.get(&e.agreement_id).copied().unwrap_or_default();
            (!f.used).then(|| {
                let why = if f.vp {
                    "published, not consumed; C would refuse its set (C9)"
                } else {
                    "not published yet; once published, C would refuse its set (C9)"
                };
                stranded_json(e, why)
            })
        })
        .collect()
}

/// Refuses unless the list is empty or `--emergency` was given.
pub fn check_stranding(stranded: &[Value], emergency: bool) -> Result<(), Refusal> {
    if stranded.is_empty() || emergency {
        return Ok(());
    }
    Err(refusal("WouldStrandAgreements", format!("{} agreement(s) would be stranded; give --emergency to go ahead", stranded.len()))
        .with("stranded", json!(stranded)))
}

// ---------------------------------------------------------------------------
// consumer-config (design 4.6, 7.6).

// ---------------------------------------------------------------------------
// Pre-checks on records read from LEZ (R5: what the program would refuse is
// refused before anything is sent).

/// The threshold cap of 3.3: `register-set` refuses t > 5.
pub const THRESHOLD_CAP: u8 = 5;

pub fn check_threshold_cap(threshold: u8) -> Result<(), Refusal> {
    if threshold > THRESHOLD_CAP {
        return Err(refusal("ThresholdAboveCap", format!("threshold {threshold} is above the cap of {THRESHOLD_CAP} (3.3)")));
    }
    Ok(())
}

/// `allow-set`: P must hold the set's `SET` (`UnknownObserverSet`), and an
/// `APP` that already allows four other sets takes no fifth (`AllowListFull`).
/// Allowing a set already listed is not refused: it already holds.
pub fn check_allow_set(set_known: bool, app: Option<&AppRecord>, app_id: &str, set: &[u8; 32]) -> Result<(), Refusal> {
    if !set_known {
        return Err(refusal("UnknownObserverSet", format!("P has no SET record for {}: run register-set first", ids::to_hex(set))));
    }
    if let Some(rec) = app {
        if rec.entry(set).is_none() && rec.sets.len() >= 4 {
            return Err(refusal("AllowListFull", format!("app {app_id:?} already allows four sets")));
        }
    }
    Ok(())
}

/// `disallow-set`, `pause-app`, `unpause-app`: P must hold `APP`.
pub fn check_app_known(app: Option<&AppRecord>, app_id: &str) -> Result<(), Refusal> {
    match app {
        Some(_) => Ok(()),
        None => Err(refusal("UnknownApp", format!("P has no APP record for {app_id:?}: allow a set first"))),
    }
}

/// `consumer-pause`, `consumer-unpause`: C must hold `CFG`.
pub fn check_cfg_known(cfg: Option<&CfgRecord>, app_id: &str) -> Result<(), Refusal> {
    match cfg {
        Some(_) => Ok(()),
        None => Err(refusal("NotConfigured", format!("C has no CFG record for {app_id:?}: run consumer-config first"))),
    }
}

/// `block-agreement`: once `USED` holds a consumption there is nothing left
/// to block. Absent is blocked; blocked again already holds.
pub fn check_blockable(used: &UsedState) -> Result<(), Refusal> {
    match used {
        UsedState::Consumed(_) => Err(refusal("AlreadyConsumed", "USED already holds a consumption: there is nothing left to block")),
        UsedState::Absent | UsedState::Blocked => Ok(()),
    }
}

/// `create-agreement`: an `AGR` that exists must carry every field of the
/// one being created (then nothing is sent); other fields are refused,
/// since agreements never change (CON-007). `created_at_lez_height` is the
/// program's, not compared.
pub fn check_existing_agr(existing: Option<&AgrRecord>, want: &AgrRecord) -> Result<bool, Refusal> {
    let Some(rec) = existing else { return Ok(false) };
    let (g, w) = (&rec.0, &want.0);
    let same = g.app_id == w.app_id
        && g.agreement_id == w.agreement_id
        && g.recipient_commitment == w.recipient_commitment
        && g.amount_atomic == w.amount_atomic
        && g.xmr_network == w.xmr_network
        && g.xmr_chain_id == w.xmr_chain_id
        && g.confirmations_required == w.confirmations_required
        && g.observer_set_id == w.observer_set_id
        && g.not_after_lez_height == w.not_after_lez_height
        && g.action_reference == w.action_reference
        && g.beneficiary == w.beneficiary;
    if same {
        Ok(true)
    } else {
        Err(refusal("AgreementExists", "an AGR record with other fields exists; agreements are never changed (CON-007)"))
    }
}

/// `SetConfig`'s ranges (C's `BadConfig`): 1 ≤ T ≤ 5, max ≥ 1, 1-4 distinct sets.
pub fn check_config_values(min_threshold: u8, max_amount: u64, sets: &[[u8; 32]]) -> Result<(), Refusal> {
    let distinct: BTreeSet<_> = sets.iter().collect();
    if !(1..=5).contains(&min_threshold) {
        return Err(refusal("BadConfig", "--min-threshold must be 1 to 5 (the registration cap of 4.4)"));
    }
    if max_amount == 0 {
        return Err(refusal("BadConfig", "--max-amount must be at least 1"));
    }
    if sets.is_empty() || sets.len() > 4 || distinct.len() != sets.len() {
        return Err(refusal("BadConfig", "--allowed-set takes 1 to 4 distinct set ids"));
    }
    Ok(())
}

/// Each allowed set must be registered in P, with a threshold ≥ T.
/// `registered[i]` is the registry stored in P's `SET` for `sets[i]`.
pub fn check_config_sets(min_threshold: u8, sets: &[[u8; 32]], registered: &[Option<Registry>]) -> Result<(), Refusal> {
    for (set, reg) in sets.iter().zip(registered) {
        match reg {
            None => {
                return Err(refusal("UnknownObserverSet", format!("set {} has no SET record in P", ids::to_hex(set))));
            }
            Some(r) if r.threshold() < min_threshold => {
                return Err(refusal(
                    "BelowConsumerMinimum",
                    format!(
                        "set {} has threshold {}, below --min-threshold {min_threshold}: its publications could never be consumed",
                        ids::to_hex(set),
                        r.threshold()
                    ),
                ));
            }
            Some(_) => {}
        }
    }
    Ok(())
}

/// `consumer-config --expect-allowed-set` (review-security F12; design
/// `APP` 4, stagenet setup step 3): the allowed-set list the caller read
/// from `CFG`, in `CFG`'s order, or `none` when it read no `CFG` record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ExpectedSets {
    /// `--expect-allowed-set none`: C holds no `CFG` record for the app.
    NoConfig,
    /// `--expect-allowed-set HEX…`: `CFG`'s list, exactly, in its order.
    Sets(Vec<[u8; 32]>),
}

impl ExpectedSets {
    /// `None` without the option. `none` stands alone; every other value
    /// is a 32-byte hex set id.
    pub fn parse(values: &[String]) -> Result<Option<ExpectedSets>, String> {
        match values {
            [] => Ok(None),
            [one] if one == "none" => Ok(Some(ExpectedSets::NoConfig)),
            many => {
                let mut sets = Vec::with_capacity(many.len());
                for v in many {
                    if v == "none" {
                        return Err("--expect-allowed-set: `none` stands alone".into());
                    }
                    let id = ids::bytes32_from_hex(v)
                        .filter(|_| v.len() == 64)
                        .ok_or_else(|| format!("--expect-allowed-set {v:?}: expected 64 hex digits or `none`"))?;
                    sets.push(id);
                }
                Ok(Some(ExpectedSets::Sets(sets)))
            }
        }
    }

    pub fn to_json(&self) -> Value {
        match self {
            ExpectedSets::NoConfig => Value::Null,
            ExpectedSets::Sets(s) => json!(s.iter().map(|x| ids::to_hex(x)).collect::<Vec<_>>()),
        }
    }
}

/// The compare of the compare-and-set (F12): the allowed-set list of the
/// `CFG` just read must equal the expected one exactly (same ids, same
/// order), or the refusal `AllowedSetChanged` stops the command before
/// anything is sent. Without the option nothing is compared.
pub fn check_expected_sets(expect: Option<&ExpectedSets>, stored: Option<&CfgRecord>) -> Result<(), Refusal> {
    let Some(expect) = expect else { return Ok(()) };
    let same = match (expect, stored) {
        (ExpectedSets::NoConfig, None) => true,
        (ExpectedSets::Sets(want), Some(c)) => &c.allowed_sets == want,
        _ => false,
    };
    if same {
        return Ok(());
    }
    let stored_json = stored.map(|c| json!(c.allowed_sets.iter().map(|s| ids::to_hex(s)).collect::<Vec<_>>())).unwrap_or(Value::Null);
    Err(refusal(
        "AllowedSetChanged",
        "CFG's allowed-set list is not the one given in --expect-allowed-set (someone changed it since it was read); nothing was sent: read CFG again",
    )
    .with("expected_allowed_sets", expect.to_json())
    .with("stored_allowed_sets", stored_json))
}

/// The lock file of `consumer-config` in the deployment's folder.
pub const CONFIG_LOCK_FILE: &str = ".consumer-config.lock";

/// How long `consumer-config` waits for another one's send.
pub const CONFIG_LOCK_WAIT: std::time::Duration = std::time::Duration::from_secs(600);

/// An exclusive `flock` on `<deployment>/.consumer-config.lock`, held until
/// dropped.
#[derive(Debug)]
pub struct ConfigLock {
    file: fs::File,
}

impl Drop for ConfigLock {
    fn drop(&mut self) {
        use std::os::unix::io::AsRawFd;
        // SAFETY: flock on a descriptor this guard owns.
        unsafe {
            libc::flock(self.file.as_raw_fd(), libc::LOCK_UN);
        }
    }
}

/// `consumer-config`'s lock (F12): every `consumer-config` on a deployment,
/// the operator's `--emergency` one included, holds it from its first `CFG`
/// read until the send's outcome is known, so the `CFG` it compares is the
/// one its own send replaces. Waits up to `wait` for another holder.
pub fn config_lock(dep_dir: &Path, wait: std::time::Duration) -> Result<ConfigLock, String> {
    use std::os::unix::fs::OpenOptionsExt;
    use std::os::unix::io::AsRawFd;
    let path = dep_dir.join(CONFIG_LOCK_FILE);
    let file = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open(&path)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    let start = std::time::Instant::now();
    loop {
        // SAFETY: flock on a valid descriptor.
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
            return Ok(ConfigLock { file });
        }
        let err = io::Error::last_os_error();
        if err.raw_os_error() != Some(libc::EWOULDBLOCK) {
            return Err(format!("{}: {err}", path.display()));
        }
        if start.elapsed() >= wait {
            return Err(format!("another consumer-config holds {}; run again once it has finished", path.display()));
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
}

/// The sets a new configuration drops from the stored one.
pub fn dropped_sets(stored: Option<&CfgRecord>, new: &[[u8; 32]]) -> Vec<String> {
    stored
        .map(|c| c.allowed_sets.iter().filter(|s| !new.contains(s)).map(|s| ids::to_hex(s)).collect())
        .unwrap_or_default()
}

// ---------------------------------------------------------------------------
// create-agreement (design 4.6, 7.6).

/// The statement field rules for an agreement's fields (4.6 step 2), with
/// the placeholders of 4.6, then the deployment's policy.
pub fn check_agreement_fields(a: &xmr_pilot_json::Agreement, policy: Policy) -> Result<(), Refusal> {
    let raw = RawStatement {
        version: 1,
        agreement_id: a.agreement_id,
        app_id: a.app_id.clone(),
        xmr_network: a.xmr_network.code(),
        xmr_chain_id: a.xmr_chain_id,
        recipient_commitment: a.recipient_commitment,
        amount_atomic: a.amount_atomic,
        txid: [0; 32],
        output_index: 0,
        deposit_height: 1,
        deposit_block_hash: [0; 32],
        confirmations_required: a.confirmations_required,
        unlock_time_required: a.unlock_time_required,
        observer_set_id: a.observer_set_id,
        not_after_lez_height: a.not_after_lez_height,
    };
    let st = raw.into_statement().map_err(|e| refusal(e.name(), "the agreement fails the statement field rules"))?;
    st.check_policy(policy).map_err(|e| refusal(e.name(), "the agreement fails the deployment's policy"))
}

// ---------------------------------------------------------------------------
// B1 binding (design 2.3, review-security H1 fix 5).

/// `consumer-config` binds C only to a verified P (RS H1 fix 5): just before
/// the first `SetConfig` (and every later one) P's header at the loader must
/// exist, be immutable and carry the compiled-in image id of `policy`'s
/// `xmr_attest` (`expected_images.rs`, never the shipped manifest). C's
/// header is held to the same rule, since `SetConfig` goes to C. B1's
/// binding is write-once per app and stagenet has no reset (Q5), so a
/// binding to a wrong P could never be undone on that install.
pub fn check_bound_programs(
    policy: &str,
    attest: Option<&xmr_lez_client::readback::LoaderHeader>,
    consumer: Option<&xmr_lez_client::readback::LoaderHeader>,
) -> Result<(), Refusal> {
    for (which, program, header) in [("attest (P)", "xmr_attest", attest), ("consumer (C)", "xmr_consumer", consumer)] {
        let Some(image) = crate::expected_images::expected(policy, program) else {
            return Err(refusal("UnverifiedProgram", format!("no compiled-in image id for {program} under policy {policy:?}")));
        };
        let Some(h) = header else {
            return Err(refusal("UnverifiedProgram", format!("{which} has no header at the loader; deploy --immutable first"))
                .with("program", json!(which)));
        };
        if h.image_id != image.words || h.image_id_hex() != image.image_id || !h.immutable {
            return Err(refusal(
                "UnverifiedProgram",
                format!(
                    "{which}'s header reads image {} immutable {}; consumer-config binds only the compiled-in {} {} immutable true (expected_images.rs, review-security H1)",
                    h.image_id_hex(),
                    h.immutable,
                    policy,
                    image.image_id
                ),
            )
            .with("program", json!(which))
            .with("read_image_id", json!(h.image_id_hex()))
            .with("read_immutable", json!(h.immutable))
            .with("expected_image_id", json!(image.image_id)));
        }
    }
    Ok(())
}

/// B1: `CFG.attest_program` is written once. A stored CFG that names
/// another P than this deployment's would make C refuse the `SetConfig`
/// (`BadConfig`); it is refused here first, before anything is sent.
pub fn check_cfg_rebind(stored: Option<&CfgRecord>, p: &[u8; 32]) -> Result<(), Refusal> {
    match stored {
        Some(c) if c.attest_program != *p => Err(refusal(
            "BadConfig",
            format!(
                "CFG for app {:?} is bound to attest program {}, not this deployment's {}; the binding is write-once (B1)",
                c.app_id,
                ids::to_base58(&c.attest_program),
                ids::to_base58(p)
            ),
        )),
        _ => Ok(()),
    }
}

/// `create-agreement` (design 2.3, ADM 4 B1): `CFG.attest_program` must be
/// this deployment's P, else every `Consume` naming P would exit 83 at
/// stage 1. No CFG is `NotConfigured`.
pub fn check_cfg_attest_program(cfg: Option<&CfgRecord>, app_id: &str, p: &[u8; 32]) -> Result<(), Refusal> {
    let Some(c) = cfg else {
        return Err(refusal("NotConfigured", format!("no CFG record for app {app_id:?}: run consumer-config first")));
    };
    if c.attest_program != *p {
        return Err(refusal(
            "AttestProgramMismatch",
            format!(
                "CFG for app {app_id:?} names attest program {}, not this deployment's {}",
                ids::to_base58(&c.attest_program),
                ids::to_base58(p)
            ),
        ));
    }
    Ok(())
}

/// What consumption would refuse anyway (C8, C9), and expiry at creation
/// (4.6 step 6).
pub fn check_agreement_against_cfg(a: &xmr_pilot_json::Agreement, cfg: Option<&CfgRecord>, next_height: u64) -> Result<(), Refusal> {
    let Some(cfg) = cfg else {
        return Err(refusal("NotConfigured", format!("no CFG record for app {:?}: run consumer-config first", a.app_id)));
    };
    if !cfg.allowed_sets.contains(&a.observer_set_id) {
        return Err(refusal("SetNotAllowed", format!("C does not allow set {}", ids::to_hex(&a.observer_set_id))));
    }
    if a.amount_atomic > cfg.max_amount_atomic {
        return Err(refusal(
            "AmountAboveCap",
            format!("amount {} is above the consumer's cap {}", a.amount_atomic, cfg.max_amount_atomic),
        ));
    }
    if next_height > a.not_after_lez_height {
        return Err(refusal(
            "Expired",
            format!("the next block {next_height} is past not_after_lez_height {}", a.not_after_lez_height),
        ));
    }
    Ok(())
}

/// The coordinator's record: never bootstrapped, no candidate (design 7.6).
pub fn check_coordinator_state(bootstrap: &Value, candidate: &Value) -> Result<(), Refusal> {
    match bootstrap.as_object() {
        Some(m) if m.is_empty() => {}
        Some(_) => {
            return Err(refusal(
                "AgreementBootstrapped",
                "the coordinator has already bootstrapped this agreement: its address may have left the coordinator, so no LEZ agreement can be created before payment for it",
            ))
        }
        None => return Err(refusal("BadCoordinatorRecord", "agreement.json: bootstrap is not an object")),
    }
    if !candidate.is_null() {
        return Err(refusal("CandidateExists", "the coordinator has a candidate payment for this agreement"));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Accounts and programs.

/// The public account id of an initial key (`00` + 32-byte commitment):
/// `SHA256("/LEE/v0.3/AccountId/Public/" + 5 zero bytes ||
/// SHA256("/LEE/v0.3/AccountId/Public/Schn/" || commitment))`.
pub fn account_id_from_initial_key(key_hex: &str) -> Option<[u8; 32]> {
    if key_hex.len() != 66 || !key_hex.starts_with("00") {
        return None;
    }
    let commitment = ids::bytes32_from_hex(key_hex.get(2..)?)?;
    let inner = Sha256::new().chain_update(b"/LEE/v0.3/AccountId/Public/Schn/").chain_update(commitment).finalize();
    let mut prefix = [0u8; 32];
    let tag = b"/LEE/v0.3/AccountId/Public/";
    prefix.get_mut(..tag.len())?.copy_from_slice(tag);
    Some(Sha256::new().chain_update(prefix).chain_update(inner).finalize().into())
}

/// `^00[0-9a-f]{64}$`.
pub fn is_initial_key(s: &str) -> bool {
    s.len() == 66 && s.starts_with("00") && s.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'))
}

/// The user ELF's length inside a `ProgramBinary`:
/// `"R0BF" | u32 1 | u32 hlen | header | u32 ulen | user_elf | kernel_elf`.
pub fn user_elf_len(bin: &[u8]) -> Option<usize> {
    if bin.get(..4)? != b"R0BF" {
        return None;
    }
    let u32_at = |at: usize| -> Option<usize> { Some(u32::from_le_bytes(bin.get(at..at.checked_add(4)?)?.try_into().ok()?) as usize) };
    if u32_at(4)? != 1 {
        return None;
    }
    let hlen = u32_at(8)?;
    let at = 12usize.checked_add(hlen)?;
    let ulen = u32_at(at)?;
    let end = at.checked_add(4)?.checked_add(ulen)?;
    (end <= bin.len()).then_some(ulen)
}

/// `segment_count` (`lee/program_loader/src/lib.rs:138-141`): ceil(len / 98,304).
pub const SEGMENT_BYTES: usize = 98_304;
pub const MAX_SEGMENTS: usize = 20;

pub fn segment_count(user_elf_len: usize) -> usize {
    user_elf_len.div_ceil(SEGMENT_BYTES)
}

#[cfg(test)]
mod tests {
    use super::*;
    use xmr_attest_protocol::{Network, Observer, STAGENET_GENESIS};

    fn reg(secrets: &[u8], t: u8, epoch: u64) -> Registry {
        let observers = secrets
            .iter()
            .enumerate()
            .map(|(i, s)| Observer { observer_id: format!("observer-{}", i + 1), public_key: bip340::public_key(&[*s; 32]).unwrap() })
            .collect();
        Registry::new(t, observers, epoch).unwrap()
    }

    fn real_like(t: u8) -> Registry {
        // Keys from secrets no test uses (not [i; 32]).
        let observers = (1..=5u8)
            .map(|i| {
                let mut s = [0x5au8; 32];
                s[0] = i;
                Observer { observer_id: format!("observer-{i}"), public_key: bip340::public_key(&s).unwrap() }
            })
            .collect();
        Registry::new(t, observers, 101).unwrap()
    }

    /// The repository's vectors, read by the tests only (the tool never
    /// reads them: [`TestKeys::compiled`]).
    fn repo_vectors() -> std::path::PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../vectors")
    }

    /// Design 2.3: the compiled-in list is exactly what the run-time read of
    /// `vectors/*.json` gave, plus LEZ's published keys; built from every
    /// vector file.
    #[test]
    fn the_compiled_in_list_is_the_vectors_plus_lezs_published_keys() {
        let compiled = TestKeys::compiled();
        let read = TestKeys::load(&repo_vectors()).unwrap();
        let published = lez_published_public_keys();
        assert_eq!(published.len(), 2);
        assert!(published.iter().all(|k| compiled.contains(k) && !read.contains(k)));
        assert_eq!(compiled.keys, read.clone().with_keys(published).keys, "build.rs extracts exactly what walk() finds");
        assert!(compiled.len() > 4000, "{}", compiled.len());
        let mut files: Vec<String> = fs::read_dir(repo_vectors())
            .unwrap()
            .filter_map(|e| e.ok().map(|e| e.file_name().to_string_lossy().into_owned()))
            .filter(|n| n.ends_with(".json"))
            .collect();
        files.sort();
        assert_eq!(compiled_vector_files(), files.as_slice());
        assert_eq!(test_keys().len(), compiled.len());
    }

    /// Design 2.3: no run-time read of `vectors/` or the alpha folder. The
    /// tool's sources name no `vectors` path outside tests and build.rs.
    #[test]
    fn no_run_time_read_of_vectors() {
        let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        for e in fs::read_dir(&src).unwrap() {
            let p = e.unwrap().path();
            let text = fs::read_to_string(&p).unwrap();
            // Only the part before the file's tests.
            let code = text.split("#[cfg(test)]\nmod tests").next().unwrap();
            for (i, line) in code.lines().enumerate() {
                let l = line.trim_start();
                if l.starts_with("//") {
                    continue;
                }
                assert!(!l.contains("\"vectors\"") && !l.contains("vectors_dir") && !l.contains("TestKeys::load("), "{}:{}: {line}", p.display(), i + 1);
            }
        }
    }

    /// spec/APP-v1-alpha.md 9 (a), design 2.3: app-dev and app-stagenet
    /// refuse test keys (stored as dev and stagenet), LEZ's published test
    /// keys and the vectors' keys included.
    #[test]
    fn app_kinds_refuse_test_keys_and_lezs_published_keys() {
        use crate::layout::Kind;
        let keys = test_keys();
        let published = lez_published_public_keys();
        let fixed = fixed_secret_public_keys();
        let vector_only: Vec<[u8; 32]> = TestKeys::load(&repo_vectors()).unwrap().keys.into_iter().filter(|k| !fixed.contains(k)).collect();
        assert!(!vector_only.is_empty(), "the vectors hold keys of their own");
        // (Some vector keys are invalid on purpose; use one the registry takes.)
        let with_vector = vector_only
            .iter()
            .find_map(|k| {
                let mut obs: Vec<Observer> = real_like(3).observers().to_vec();
                obs[0].public_key = *k;
                Registry::new(3, obs, 9).ok()
            })
            .expect("a valid vector key");
        let mut obs: Vec<Observer> = real_like(3).observers().to_vec();
        obs[2].public_key = published[0];
        let with_published = Registry::new(3, obs, 7).unwrap();
        let test_set = reg(&[1, 2, 3, 4, 5], 3, 0);
        for kind in [Kind::AppDev, Kind::AppStagenet, Kind::Stagenet, Kind::Dev] {
            assert_eq!(check_test_key_rule(kind.stored(), &test_set, &keys).unwrap_err().name, "TestKeyOnRealDeployment", "{kind:?}");
            assert!(check_test_key_rule(kind.stored(), &real_like(3), &keys).is_ok(), "{kind:?}");
            let e = check_test_key_rule(kind.stored(), &with_published, &keys).unwrap_err();
            assert_eq!((e.name.as_str(), &e.extra["observers"]), ("TestKeyOnRealDeployment", &json!(["observer-3"])), "{kind:?}");
            assert_eq!(check_test_key_rule(kind.stored(), &with_vector, &keys).unwrap_err().name, "TestKeyOnRealDeployment", "{kind:?}");
        }
        // Throwaway accepts only keys on the list.
        assert!(check_test_key_rule(Kind::Throwaway.stored(), &test_set, &keys).is_ok());
        assert_eq!(check_test_key_rule(Kind::Throwaway.stored(), &real_like(3), &keys).unwrap_err().name, "NonTestKeyOnThrowaway");
    }

    #[test]
    fn test_key_rules_by_kind() {
        let keys = TestKeys::from_documents(std::iter::empty());
        let test_set = reg(&[1, 2, 3, 4, 5], 3, 0);
        let real = real_like(3);
        assert!(check_test_key_rule(DeploymentKind::Throwaway, &test_set, &keys).is_ok());
        assert_eq!(check_test_key_rule(DeploymentKind::Throwaway, &real, &keys).unwrap_err().name, "NonTestKeyOnThrowaway");
        assert_eq!(check_test_key_rule(DeploymentKind::Stagenet, &test_set, &keys).unwrap_err().name, "TestKeyOnRealDeployment");
        assert_eq!(check_test_key_rule(DeploymentKind::Dev, &test_set, &keys).unwrap_err().name, "TestKeyOnRealDeployment");
        assert!(check_test_key_rule(DeploymentKind::Stagenet, &real, &keys).is_ok());
        // One test key among real ones is enough to refuse on stagenet, and
        // one real key among test ones on throwaway.
        let mut mixed: Vec<Observer> = real.observers().to_vec();
        mixed[4].public_key = bip340::public_key(&[9; 32]).unwrap();
        let mixed = Registry::new(3, mixed, 1).unwrap();
        let e = check_test_key_rule(DeploymentKind::Stagenet, &mixed, &keys).unwrap_err();
        assert_eq!(e.extra["observers"], json!(["observer-5"]));
        assert!(check_test_key_rule(DeploymentKind::Throwaway, &mixed, &keys).is_err());
    }

    #[test]
    fn test_keys_from_vectors_documents_and_files() {
        let pk = bip340::public_key(&{
            let mut s = [0x33u8; 32];
            s[31] = 7;
            s
        })
        .unwrap();
        let sk = {
            let mut s = [0x44u8; 32];
            s[0] = 1;
            s
        };
        let doc = json!({"registry_valid": [{"observers": [{"observer_id": "a", "public_key": ids::to_hex(&pk)}]}],
                         "bip340_sign": [{"secret_key": ids::to_hex(&sk), "message": "00".repeat(32)}],
                         "other": {"agreement_id": "11".repeat(32)}});
        let keys = TestKeys::from_documents([&doc]);
        assert!(keys.contains(&pk));
        assert!(keys.contains(&bip340::public_key(&sk).unwrap()));
        assert!(!keys.contains(&[0x11; 32]), "only *public_key and *secret_key values count");
        // The real vectors load and hold the protocol tests' keys.
        let all = TestKeys::load(&repo_vectors()).unwrap();
        assert!(all.contains(&bip340::public_key(&[1; 32]).unwrap()));
        assert!(all.len() > 300, "{}", all.len());
        assert!(TestKeys::load(&repo_vectors().join("no-such-folder")).is_err());
    }

    #[test]
    fn real_stagenet_set_is_not_a_test_set() {
        // The stagenet observers' public set (deployment.json, read-only)
        // passes the stagenet rule and is refused on a throwaway deployment.
        let alpha = crate::layout::alpha_dir(None);
        let path = alpha.join("run/stagenet/deployment.json");
        let Ok(bytes) = fs::read(&path) else { return };
        let v = xmr_pilot_json::strict_json::parse(&bytes).unwrap();
        let reg = xmr_pilot_json::parse_registry(&v["deployment"], "deployment").unwrap();
        let keys = test_keys();
        assert!(check_test_key_rule(DeploymentKind::Stagenet, &reg, &keys).is_ok());
        assert!(check_test_key_rule(DeploymentKind::Throwaway, &reg, &keys).is_err());
    }

    fn entry(set: &str, zone: &str, dep: &str) -> LedgerEntry {
        LedgerEntry {
            time: "2026-12-10T00:00:00Z".into(),
            observer_set_id: set.into(),
            deployment: dep.into(),
            kind: "stagenet".into(),
            zone_id: zone.into(),
            attest_program: "P".into(),
            consumer_program: "C".into(),
        }
    }

    #[test]
    fn ledger_rules_on_a_scratch_ledger() {
        let dir = std::env::temp_dir().join(format!("xmr-admin-ledger-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let path = dir.join("lez").join("registered-sets.jsonl");
        let (s1, s2) = ("9b".repeat(32), "aa".repeat(32));
        let (z1, z2) = ("01".repeat(32), "02".repeat(32));
        assert!(ledger_entries(&path).unwrap().is_empty());
        assert_eq!(check_ledger(&[], &s1, &z1), Ok(false));
        ledger_append(&path, &entry(&s1, &z1, "stagenet")).unwrap();
        let mode = {
            use std::os::unix::fs::PermissionsExt;
            fs::metadata(&path).unwrap().permissions().mode() & 0o777
        };
        assert_eq!(mode, 0o600);
        let e = ledger_entries(&path).unwrap();
        assert_eq!(check_ledger(&e, &s1, &z1), Ok(true), "listed for this zone: no second line");
        assert_eq!(check_ledger(&e, &s1, &z2).unwrap_err().name, "SetRegisteredElsewhere");
        assert_eq!(check_ledger(&e, &s2, &z2), Ok(false));
        // The deployment's directory being deleted changes nothing: the
        // ledger lives outside it and is only appended to.
        let dep_dir = dir.join("lez").join("stagenet");
        fs::create_dir_all(&dep_dir).unwrap();
        fs::remove_dir_all(&dep_dir).unwrap();
        let e = ledger_entries(&path).unwrap();
        assert_eq!(check_ledger(&e, &s1, &z2).unwrap_err().name, "SetRegisteredElsewhere");
        ledger_append(&path, &entry(&s2, &z2, "dev")).unwrap();
        assert_eq!(ledger_entries(&path).unwrap().len(), 2);
        // A corrupt line is an error, not skipped.
        xmr_lez_client::modes::append_private_file(&path, b"{nope\n").unwrap();
        assert!(ledger_entries(&path).is_err());
        // review-tools M1: the line is written ahead of the send, so a
        // registration interrupted after it still blocks the set on another
        // zone; once listed, nothing more is appended.
        let ahead = dir.join("ahead").join("registered-sets.jsonl");
        assert_eq!(ledger_write_ahead(&ahead, &entry(&s1, &z1, "stagenet")).ok(), Some(true));
        assert_eq!(ledger_entries(&ahead).unwrap().len(), 1, "listed before any send");
        assert_eq!(ledger_write_ahead(&ahead, &entry(&s1, &z1, "stagenet")).ok(), Some(false));
        match ledger_write_ahead(&ahead, &entry(&s1, &z2, "dev")) {
            Err(crate::Fail::Refused(r)) => assert_eq!(r.name, "SetRegisteredElsewhere"),
            other => panic!("{other:?}"),
        }
        assert_eq!(ledger_entries(&ahead).unwrap().len(), 1);
        // review-tools M1: the ledger lock is exclusive; a second register-set
        // waits until the first one's send is over.
        let held = ledger_lock(&path).unwrap();
        let p2 = path.clone();
        let waiter = std::thread::spawn(move || {
            let start = std::time::Instant::now();
            let _g = ledger_lock(&p2).unwrap();
            start.elapsed()
        });
        std::thread::sleep(std::time::Duration::from_millis(300));
        drop(held);
        assert!(waiter.join().unwrap() >= std::time::Duration::from_millis(250));
        fs::remove_dir_all(&dir).unwrap();
    }

    fn agr(id: u8, set: &str, not_after: u64) -> AgreementEntry {
        AgreementEntry {
            time: "t".into(),
            app_id: "xmr-attestation-pilot-alpha".into(),
            agreement_id: format!("{id:02x}").repeat(32),
            observer_set_id: set.into(),
            not_after_lez_height: Some(not_after),
            agr_block: Some(5),
            created_at_lez_height: Some(5),
        }
    }

    #[test]
    fn stranding_lists_and_emergency() {
        let (s1, s2) = ("9b".repeat(32), "aa".repeat(32));
        let app = "xmr-attestation-pilot-alpha";
        let entries = vec![
            agr(1, &s1, 100), // unpublished, unexpired: stranded by both
            agr(2, &s1, 100), // published, unconsumed: stranded by config
            agr(3, &s1, 100), // published and consumed: never stranded
            agr(4, &s1, 9),   // expired at next height 10: never
            agr(5, &s2, 100), // another set
            agr(1, &s1, 100), // a duplicate line
            agr(6, &s1, 100), // unpublished but blocked by the admin: never
        ];
        let mut facts = BTreeMap::new();
        facts.insert(entries[1].agreement_id.clone(), AgreementFacts { vp: true, used: false });
        facts.insert(entries[2].agreement_id.clone(), AgreementFacts { vp: true, used: true });
        facts.insert(entries[6].agreement_id.clone(), AgreementFacts { vp: false, used: true });
        let cands = bound_unexpired(&entries, app, std::slice::from_ref(&s1), 10);
        assert_eq!(cands.len(), 4);
        let d = stranded_by_disallow(&cands, &facts);
        assert_eq!(d.len(), 1);
        assert_eq!(d[0]["agreement_id"], json!("01".repeat(32)));
        // Config: published-unconsumed (the design's ADM-7 case) and
        // unpublished alike; consumed never.
        let c = stranded_by_config(&cands, &facts);
        assert_eq!(c.len(), 2);
        assert_eq!((c[0]["agreement_id"].clone(), c[1]["agreement_id"].clone()), (json!("01".repeat(32)), json!("02".repeat(32))));
        assert!(c[0]["why"].as_str().unwrap().starts_with("not published yet"));
        assert!(c[1]["why"].as_str().unwrap().starts_with("published, not consumed"));
        let r = check_stranding(&d, false).unwrap_err();
        assert_eq!(r.name, "WouldStrandAgreements");
        assert_eq!(r.extra["stranded"].as_array().unwrap().len(), 1);
        assert!(check_stranding(&d, true).is_ok());
        assert!(check_stranding(&[], false).is_ok());
        // not_after equal to the next height is still live (h ≤ not_after).
        assert_eq!(bound_unexpired(&entries, app, std::slice::from_ref(&s1), 100).len(), 4);
        assert_eq!(bound_unexpired(&entries, app, std::slice::from_ref(&s1), 101).len(), 0);
        assert!(bound_unexpired(&entries, "other-app", &[s1], 10).is_empty());
    }

    #[test]
    fn consumer_config_checks() {
        let s = [[1u8; 32], [2; 32]];
        assert!(check_config_values(3, 10, &s).is_ok());
        for (t, max, sets) in [(0u8, 10u64, &s[..]), (6, 10, &s[..]), (3, 0, &s[..]), (3, 10, &[][..]), (3, 10, &[[1; 32], [1; 32]][..])] {
            assert_eq!(check_config_values(t, max, sets).unwrap_err().name, "BadConfig");
        }
        assert!(check_config_values(3, 10, &[[1; 32], [2; 32], [3; 32], [4; 32], [5; 32]]).is_err());
        let r3 = reg(&[1, 2, 3, 4, 5], 3, 0);
        assert!(check_config_sets(3, &s, &[Some(r3.clone()), Some(r3.clone())]).is_ok());
        assert_eq!(check_config_sets(3, &s, &[Some(r3.clone()), None]).unwrap_err().name, "UnknownObserverSet");
        assert_eq!(check_config_sets(4, &s, &[Some(r3.clone()), Some(r3)]).unwrap_err().name, "BelowConsumerMinimum");
        let stored = CfgRecord { app_id: "a".into(), paused: true, min_threshold: 3, max_amount_atomic: 9, allowed_sets: vec![[1; 32], [2; 32]], attest_program: [0x50; 32] };
        assert_eq!(dropped_sets(Some(&stored), &[[2; 32]]), vec!["01".repeat(32)]);
        assert!(dropped_sets(Some(&stored), &[[1; 32], [2; 32], [3; 32]]).is_empty());
        assert!(dropped_sets(None, &[[1; 32]]).is_empty());
    }

    fn agreement() -> xmr_pilot_json::Agreement {
        xmr_pilot_json::Agreement {
            agreement_id: [0x42; 32],
            app_id: "xmr-attestation-pilot-alpha".into(),
            xmr_network: Network::Stagenet,
            xmr_chain_id: STAGENET_GENESIS,
            recipient_commitment: [7; 32],
            amount_atomic: 1_000_000_000,
            confirmations_required: 10,
            unlock_time_required: 0,
            observer_set_id: [0x9b; 32],
            not_after_lez_height: 100_000_000,
        }
    }

    #[test]
    fn agreement_rules_policy_and_cfg() {
        let a = agreement();
        assert!(check_agreement_fields(&a, Policy::StageA).is_ok());
        assert_eq!(check_agreement_fields(&a, Policy::Development).unwrap_err().name, "PolicyNetwork");
        let mut zero = a.clone();
        zero.amount_atomic = 0;
        assert_eq!(check_agreement_fields(&zero, Policy::StageA).unwrap_err().name, "ZeroAmount");
        let mut conf = a.clone();
        conf.confirmations_required = 0;
        assert_eq!(check_agreement_fields(&conf, Policy::StageA).unwrap_err().name, "BadConfirmations");
        let mut bad_app = a.clone();
        bad_app.app_id = "Bad App".into();
        assert_eq!(check_agreement_fields(&bad_app, Policy::StageA).unwrap_err().name, "BadAppIdChars");
        let mut chain = a.clone();
        chain.xmr_chain_id = [1; 32];
        assert_eq!(check_agreement_fields(&chain, Policy::StageA).unwrap_err().name, "PolicyChainId");

        let cfg = CfgRecord {
            app_id: a.app_id.clone(),
            paused: true,
            min_threshold: 3,
            max_amount_atomic: 10_000_000_000_000,
            allowed_sets: vec![[0x9b; 32]],
            attest_program: [0x50; 32],
        };
        assert!(check_agreement_against_cfg(&a, Some(&cfg), 10).is_ok(), "a paused CFG does not stop creation");
        assert_eq!(check_agreement_against_cfg(&a, None, 10).unwrap_err().name, "NotConfigured");
        let mut other = cfg.clone();
        other.allowed_sets = vec![[1; 32]];
        assert_eq!(check_agreement_against_cfg(&a, Some(&other), 10).unwrap_err().name, "SetNotAllowed");
        let mut cap = cfg.clone();
        cap.max_amount_atomic = a.amount_atomic - 1;
        assert_eq!(check_agreement_against_cfg(&a, Some(&cap), 10).unwrap_err().name, "AmountAboveCap");
        let mut exp = a.clone();
        exp.not_after_lez_height = 10;
        assert!(check_agreement_against_cfg(&exp, Some(&cfg), 10).is_ok(), "h = not_after is accepted");
        assert_eq!(check_agreement_against_cfg(&exp, Some(&cfg), 11).unwrap_err().name, "Expired");
    }

    #[test]
    fn coordinator_state_rule() {
        assert!(check_coordinator_state(&json!({}), &Value::Null).is_ok());
        assert_eq!(check_coordinator_state(&json!({"observer-1": "ok"}), &Value::Null).unwrap_err().name, "AgreementBootstrapped");
        assert_eq!(
            check_coordinator_state(&json!({}), &json!({"txid": "00".repeat(32), "output_index": "0"})).unwrap_err().name,
            "CandidateExists"
        );
        assert_eq!(check_coordinator_state(&json!([]), &Value::Null).unwrap_err().name, "BadCoordinatorRecord");
    }

    #[test]
    fn account_id_from_key_matches_the_wallet() {
        // Both lines printed by `wallet account new public` (client fixtures).
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../xmr-lez-client/tests/fixtures/wallet");
        for f in ["account-new-readme.txt", "account-new-live.txt"] {
            let text = fs::read_to_string(dir.join(f)).unwrap();
            let acct = xmr_lez_client::wallet::parse_account_new(&text).unwrap();
            assert_eq!(account_id_from_initial_key(&acct.initial_key), Some(acct.account_id), "{f}");
        }
        assert!(account_id_from_initial_key("01".repeat(33).as_str()).is_none());
        assert!(account_id_from_initial_key("00").is_none());
        assert!(is_initial_key(&format!("00{}", "ab".repeat(32))));
        assert!(!is_initial_key(&format!("00{}", "AB".repeat(32))));
        assert!(!is_initial_key(&format!("01{}", "ab".repeat(32))));
    }

    #[test]
    fn program_binary_and_segments() {
        let user = vec![0x7fu8; 205_216];
        let mut bin = b"R0BF".to_vec();
        bin.extend(1u32.to_le_bytes());
        let header = [1u8, 0, 0, 0, 8, 0, 0, 0, 0, 0, 5, b'1', b'.', b'0', b'.', b'0'];
        bin.extend((header.len() as u32).to_le_bytes());
        bin.extend(header);
        bin.extend((user.len() as u32).to_le_bytes());
        bin.extend(&user);
        bin.extend([0x7f, b'E', b'L', b'F']);
        assert_eq!(user_elf_len(&bin), Some(205_216));
        assert_eq!(segment_count(205_216), 3);
        assert_eq!(segment_count(98_304), 1);
        assert_eq!(segment_count(98_305), 2);
        assert_eq!(user_elf_len(&bin[..100]), None);
        assert_eq!(user_elf_len(b"ELF!"), None);
        let mut v2 = bin.clone();
        v2[4] = 2;
        assert_eq!(user_elf_len(&v2), None);
    }

    #[test]
    fn pre_checks_on_records_read_from_lez() {
        use xmr_lez_client::wire::records::{Agreement, AllowedSet, UsedRecord};
        let app_id = "xmr-attestation-pilot-alpha";
        // ThresholdAboveCap: 5 is the cap.
        for t in 1..=5u8 {
            assert!(check_threshold_cap(t).is_ok());
        }
        for t in [6u8, 16, 255] {
            assert_eq!(check_threshold_cap(t).unwrap_err().name, "ThresholdAboveCap");
        }
        // allow-set: SET must exist; a fifth set is refused, a listed one is not.
        let set = |i: u8| [i; 32];
        let app = |n: u8| AppRecord {
            app_id: app_id.into(),
            paused: false,
            sets: (1..=n).map(|i| AllowedSet { observer_set_id: set(i), registry: vec![i] }).collect(),
        };
        assert_eq!(check_allow_set(false, None, app_id, &set(1)).unwrap_err().name, "UnknownObserverSet");
        assert_eq!(check_allow_set(false, Some(&app(4)), app_id, &set(1)).unwrap_err().name, "UnknownObserverSet");
        assert!(check_allow_set(true, None, app_id, &set(1)).is_ok());
        assert!(check_allow_set(true, Some(&app(3)), app_id, &set(9)).is_ok());
        assert!(check_allow_set(true, Some(&app(4)), app_id, &set(4)).is_ok());
        assert_eq!(check_allow_set(true, Some(&app(4)), app_id, &set(9)).unwrap_err().name, "AllowListFull");
        // APP and CFG must exist.
        assert_eq!(check_app_known(None, app_id).unwrap_err().name, "UnknownApp");
        assert!(check_app_known(Some(&app(1)), app_id).is_ok());
        let cfg = CfgRecord { app_id: app_id.into(), paused: true, min_threshold: 3, max_amount_atomic: 1, allowed_sets: vec![set(1)], attest_program: [0x50; 32] };
        assert_eq!(check_cfg_known(None, app_id).unwrap_err().name, "NotConfigured");
        assert!(check_cfg_known(Some(&cfg), app_id).is_ok());
        // block-agreement: refused only once consumed.
        assert!(check_blockable(&UsedState::Absent).is_ok());
        assert!(check_blockable(&UsedState::Blocked).is_ok());
        let consumed = UsedState::Consumed(UsedRecord { statement_hash: [1; 32], action_reference: [2; 32], consumed_at_lez_height: 9 });
        assert_eq!(check_blockable(&consumed).unwrap_err().name, "AlreadyConsumed");
        // create-agreement: an AGR with every field the same holds already;
        // any other field is AgreementExists; the creation height is not compared.
        let want = AgrRecord(Agreement {
            app_id: app_id.into(),
            agreement_id: [0xA1; 32],
            recipient_commitment: [0x77; 32],
            amount_atomic: 1_000_000_000,
            xmr_network: 2,
            xmr_chain_id: [0x76; 32],
            confirmations_required: 10,
            observer_set_id: set(1),
            not_after_lez_height: 100_000_000,
            action_reference: [0xAC; 32],
            beneficiary: [0xAD; 32],
            created_at_lez_height: 0,
        });
        assert_eq!(check_existing_agr(None, &want).ok(), Some(false));
        let mut stored = want.clone();
        stored.0.created_at_lez_height = 80;
        assert_eq!(check_existing_agr(Some(&stored), &want).ok(), Some(true));
        let changes: [fn(&mut Agreement); 11] = [
            |g| g.app_id.push('x'),
            |g| g.agreement_id[0] ^= 1,
            |g| g.recipient_commitment[0] ^= 1,
            |g| g.amount_atomic += 1,
            |g| g.xmr_network = 1,
            |g| g.xmr_chain_id[31] ^= 1,
            |g| g.confirmations_required += 1,
            |g| g.observer_set_id[0] ^= 1,
            |g| g.not_after_lez_height -= 1,
            |g| g.action_reference[0] ^= 1,
            |g| g.beneficiary[0] ^= 1,
        ];
        for (i, change) in changes.iter().enumerate() {
            let mut other = stored.clone();
            change(&mut other.0);
            assert_eq!(check_existing_agr(Some(&other), &want).unwrap_err().name, "AgreementExists", "field {i}");
        }
    }

    /// F12: `--expect-allowed-set`'s values, and the compare.
    #[test]
    fn expected_sets_parse_and_compare() {
        let (a, b, c) = ([0xa1u8; 32], [0xb2u8; 32], [0xc3u8; 32]);
        let v = |xs: &[&[u8; 32]]| xs.iter().map(|x| ids::to_hex(*x)).collect::<Vec<_>>();
        assert_eq!(ExpectedSets::parse(&[]).unwrap(), None);
        assert_eq!(ExpectedSets::parse(&["none".into()]).unwrap(), Some(ExpectedSets::NoConfig));
        assert_eq!(ExpectedSets::parse(&v(&[&a, &b])).unwrap(), Some(ExpectedSets::Sets(vec![a, b])));
        for bad in [vec!["none".to_string(), ids::to_hex(&a)], vec![ids::to_hex(&a), "none".into()], vec!["abc".into()], vec![format!("0x{}", &ids::to_hex(&a)[2..])]] {
            assert!(ExpectedSets::parse(&bad).is_err(), "{bad:?}");
        }

        let cfg = |sets: Vec<[u8; 32]>| CfgRecord { app_id: "a".into(), paused: false, min_threshold: 3, max_amount_atomic: 9, allowed_sets: sets, attest_program: [0x50; 32] };
        let stored = cfg(vec![a, b]);
        // Without the option: nothing is compared.
        assert!(check_expected_sets(None, Some(&stored)).is_ok());
        assert!(check_expected_sets(None, None).is_ok());
        // Equal: same ids, same order.
        assert!(check_expected_sets(Some(&ExpectedSets::Sets(vec![a, b])), Some(&stored)).is_ok());
        assert!(check_expected_sets(Some(&ExpectedSets::NoConfig), None).is_ok());
        // Anything else is refused, with both lists.
        for (expect, st) in [
            (ExpectedSets::Sets(vec![b, a]), Some(&stored)),
            (ExpectedSets::Sets(vec![a]), Some(&stored)),
            (ExpectedSets::Sets(vec![a, b, c]), Some(&stored)),
            (ExpectedSets::Sets(vec![a, c]), Some(&stored)),
            (ExpectedSets::NoConfig, Some(&stored)),
            (ExpectedSets::Sets(vec![a, b]), None),
        ] {
            let r = check_expected_sets(Some(&expect), st).unwrap_err();
            assert_eq!(r.name, "AllowedSetChanged", "{expect:?}");
            assert_eq!(r.extra["expected_allowed_sets"], expect.to_json());
            assert_eq!(r.extra["stored_allowed_sets"], st.map(|c| json!(v(&c.allowed_sets.iter().collect::<Vec<_>>()))).unwrap_or(Value::Null));
        }
    }

    /// F12: the consumer-config lock is exclusive until dropped, and its
    /// file is private.
    #[test]
    fn config_lock_is_exclusive() {
        let dir = std::env::temp_dir().join(format!("xmr-lez-admin-cfg-lock-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let held = config_lock(&dir, std::time::Duration::ZERO).unwrap();
        let busy = config_lock(&dir, std::time::Duration::from_millis(120)).unwrap_err();
        assert!(busy.contains("another consumer-config holds"), "{busy}");
        let d2 = dir.clone();
        let waiter = std::thread::spawn(move || config_lock(&d2, std::time::Duration::from_secs(5)).map(|_| ()));
        std::thread::sleep(std::time::Duration::from_millis(150));
        drop(held);
        waiter.join().unwrap().unwrap();
        let mode = std::os::unix::fs::PermissionsExt::mode(&fs::metadata(dir.join(CONFIG_LOCK_FILE)).unwrap().permissions());
        assert_eq!(mode & 0o777, 0o600);
        fs::remove_dir_all(&dir).unwrap();
    }
    fn loader_header(words: [u32; 8], immutable: bool) -> xmr_lez_client::readback::LoaderHeader {
        xmr_lez_client::readback::LoaderHeader { image_id: words, program_first_segment: [7; 32], immutable }
    }

    /// RS H1 fix 5: only an immutable P (and C) with the compiled-in image
    /// id of the deployment's policy is bound; anything else is refused.
    #[test]
    fn consumer_config_binds_only_a_verified_p() {
        use crate::expected_images::{expected, ALL};
        for policy in ["development", "stage-a"] {
            let p = expected(policy, "xmr_attest").unwrap();
            let c = expected(policy, "xmr_consumer").unwrap();
            let (hp, hc) = (loader_header(p.words, true), loader_header(c.words, true));
            assert!(check_bound_programs(policy, Some(&hp), Some(&hc)).is_ok(), "{policy}");
            let name = |r: Result<(), Refusal>| r.unwrap_err().name;
            // No header, mutable, another image (the other policy's, C's, one word off).
            assert_eq!(name(check_bound_programs(policy, None, Some(&hc))), "UnverifiedProgram");
            assert_eq!(name(check_bound_programs(policy, Some(&loader_header(p.words, false)), Some(&hc))), "UnverifiedProgram");
            let other = ALL.iter().find(|e| e.program == "xmr_attest" && e.policy != policy).unwrap();
            let e = check_bound_programs(policy, Some(&loader_header(other.words, true)), Some(&hc)).unwrap_err();
            assert_eq!((e.name.as_str(), e.extra["program"].as_str()), ("UnverifiedProgram", Some("attest (P)")));
            assert_eq!(e.extra["expected_image_id"], json!(p.image_id));
            assert_eq!(name(check_bound_programs(policy, Some(&loader_header(c.words, true)), Some(&hc))), "UnverifiedProgram");
            let mut w = p.words;
            w[7] ^= 1;
            assert_eq!(name(check_bound_programs(policy, Some(&loader_header(w, true)), Some(&hc))), "UnverifiedProgram");
            // C is held to the same rule.
            let e = check_bound_programs(policy, Some(&hp), Some(&loader_header(c.words, false))).unwrap_err();
            assert_eq!(e.extra["program"], json!("consumer (C)"));
            assert!(check_bound_programs(policy, Some(&hp), None).is_err());
        }
        assert_eq!(check_bound_programs("prod", None, None).unwrap_err().name, "UnverifiedProgram");
        // The refusal exits 2 (refused_locally), with the read and expected ids.
        let f: crate::Fail = check_bound_programs("stage-a", None, None).unwrap_err().into();
        let (v, status) = crate::failure_json("consumer-config", Some("d"), &f);
        assert_eq!((status, v["stage"].as_str(), v["code_name"].as_str()), (2, Some("refused_locally"), Some("UnverifiedProgram")));
    }

    /// B1: CFG names P once; consumer-config refuses a rebind before sending,
    /// create-agreement refuses a CFG bound to another P (exit code 83's name).
    #[test]
    fn cfg_attest_program_binding() {
        let p = [0x50; 32];
        let cfg = |ap: [u8; 32]| CfgRecord { app_id: "a".into(), paused: true, min_threshold: 3, max_amount_atomic: 9, allowed_sets: vec![[1; 32]], attest_program: ap };
        assert!(check_cfg_rebind(None, &p).is_ok());
        assert!(check_cfg_rebind(Some(&cfg(p)), &p).is_ok());
        assert_eq!(check_cfg_rebind(Some(&cfg([0x51; 32])), &p).unwrap_err().name, "BadConfig");
        assert!(check_cfg_attest_program(Some(&cfg(p)), "a", &p).is_ok());
        assert_eq!(check_cfg_attest_program(None, "a", &p).unwrap_err().name, "NotConfigured");
        let e = check_cfg_attest_program(Some(&cfg([0x51; 32])), "a", &p).unwrap_err();
        assert_eq!(e.name, "AttestProgramMismatch");
        assert_eq!(xmr_lez_client::wire::ExitCode::from_name(&e.name).map(|c| c.code()), Some(83));
    }
}
