//! Running the coordinator CLI (`OBSERVER` section 6), one command at a time.
//!
//! Every command prints one JSON object on its last stdout line; errors are
//! `{"status":"error","detail":...}` with exit status 1, while `attest`'s
//! `pending` and `failed` and a partial `bootstrap` exit 0, so the pilot
//! reads the JSON, never the exit status alone. `create` prints the
//! agreement's address, so stdout is parsed and dropped, never logged.
//!
//! `create` and `candidate` both start the coordinator's own wallet RPC on
//! its one configured port, so commands of one deployment must not overlap:
//! the [`Lane`] lets one run at a time. Each runs in its own process group
//! and is registered while it runs, so stopping the stack can end it, and
//! the wallet RPC it started, with one signal.

use std::io::Read;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use serde_json::Value;

use crate::procs::{self, Proc};
use crate::util::scrub;

/// The one coordinator command running now, if any.
#[derive(Default)]
pub struct Lane {
    turn: Mutex<()>,
    running: Mutex<Option<u32>>,
    stopped: std::sync::atomic::AtomicBool,
}

impl Lane {
    /// End the running command (and its wallet RPC) and refuse new ones.
    pub fn stop(&self, grace: Duration) {
        self.stopped.store(true, std::sync::atomic::Ordering::SeqCst);
        let pid = *self.running.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(pid) = pid {
            procs::stop_group(pid, grace);
        }
    }

    pub fn is_stopped(&self) -> bool {
        self.stopped.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// The pid of the command running now.
    pub fn running(&self) -> Option<u32> {
        *self.running.lock().unwrap_or_else(|e| e.into_inner())
    }
}

#[derive(Debug, Clone)]
pub struct Coordinator {
    pub bin: PathBuf,
    /// The coordinator's data folder.
    pub dir: PathBuf,
}

/// Why a command gave no JSON answer, or its `{"status":"error"}` detail.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CoordError {
    /// The command ran and refused: its detail, scrubbed.
    Refused(String),
    /// It could not run, timed out, was stopped, or printed no JSON.
    Failed(String),
}

impl CoordError {
    pub fn text(&self) -> &str {
        match self {
            CoordError::Refused(s) | CoordError::Failed(s) => s,
        }
    }
}

impl Coordinator {
    /// `xmr-coordinator <cmd> --data <dir> <args...>`.
    pub fn run(&self, lane: &Lane, cmd: &str, args: &[&str], timeout: Duration) -> Result<Value, CoordError> {
        let mut full = vec![cmd.to_string(), "--data".into(), self.dir.display().to_string()];
        full.extend(args.iter().map(|s| s.to_string()));
        run_cli(&self.bin, &full, lane, timeout)
    }

    /// `xmr-coordinator deployment ...` (no data folder).
    pub fn deployment(&self, lane: &Lane, args: &[String], timeout: Duration) -> Result<Value, CoordError> {
        let mut full = vec!["deployment".to_string()];
        full.extend(args.iter().cloned());
        run_cli(&self.bin, &full, lane, timeout)
    }
}

/// Run a CLI of the alpha in its own process group, registered in `lane`,
/// and return the JSON object of its last stdout line.
pub fn run_cli(bin: &PathBuf, args: &[String], lane: &Lane, timeout: Duration) -> Result<Value, CoordError> {
    let _turn = lane.turn.lock().unwrap_or_else(|e| e.into_inner());
    if lane.is_stopped() {
        return Err(CoordError::Failed("the stack is stopping".into()));
    }
    let (status, stdout) = run_captured(bin, args, lane, timeout)?;
    let last = stdout.lines().rev().find(|l| !l.trim().is_empty()).unwrap_or("");
    let v: Value = serde_json::from_str(last).map_err(|_| CoordError::Failed(format!("{} printed no JSON answer", name_of(bin))))?;
    if status {
        Ok(v)
    } else {
        Err(CoordError::Refused(scrub(v["detail"].as_str().unwrap_or("refused without a reason"))))
    }
}

fn name_of(bin: &PathBuf) -> String {
    bin.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_else(|| "the program".into())
}

/// Run `bin args` in its own process group, registered in `lane`; returns
/// whether it exited 0 and its stdout. Stderr is read and dropped.
pub fn run_captured(bin: &PathBuf, args: &[String], lane: &Lane, timeout: Duration) -> Result<(bool, String), CoordError> {
    let mut cmd = Command::new(bin);
    cmd.args(args).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
    let child = procs::spawn_in_own_group(&mut cmd).map_err(|e| CoordError::Failed(format!("{} did not start: {e}", name_of(bin))))?;
    let mut p = Proc { name: name_of(bin), child };
    *lane.running.lock().unwrap_or_else(|e| e.into_inner()) = Some(p.pid());
    let mut out_pipe = p.child.stdout.take().expect("piped");
    let mut err_pipe = p.child.stderr.take().expect("piped");
    let reader = thread::spawn(move || {
        let mut s = String::new();
        let _ = out_pipe.read_to_string(&mut s);
        s
    });
    let drain = thread::spawn(move || {
        let mut sink = Vec::new();
        let _ = err_pipe.read_to_end(&mut sink);
    });
    let deadline = Instant::now() + timeout;
    let status = loop {
        match p.child.try_wait() {
            Ok(Some(s)) => break Some(s),
            Ok(None) if Instant::now() >= deadline => break None,
            Ok(None) => thread::sleep(Duration::from_millis(25)),
            Err(_) => break None,
        }
    };
    let result = match status {
        Some(s) => Ok(s),
        None => {
            p.terminate_group(Duration::from_secs(2));
            Err(CoordError::Failed(format!("{} did not finish within {} s", p.name, timeout.as_secs())))
        }
    };
    *lane.running.lock().unwrap_or_else(|e| e.into_inner()) = None;
    let stdout = reader.join().unwrap_or_default();
    let _ = drain.join();
    let status = result?;
    if lane.is_stopped() && !status.success() {
        return Err(CoordError::Failed("stopped with the stack".into()));
    }
    Ok((status.success(), stdout))
}

/// A bootstrap's or candidate's per-observer results: `{id: "ok" | ...}`.
pub fn results(v: &Value) -> Vec<(String, String)> {
    v["results"]
        .as_object()
        .map(|m| m.iter().map(|(k, r)| (k.clone(), r.as_str().unwrap_or("unexpected reply").to_string())).collect())
        .unwrap_or_default()
}

/// What `attest --wait 0` reported.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AttestReport {
    Attested {
        replies: Vec<(String, String)>,
    },
    /// Not K deep on the coordinator's daemon yet, or below the threshold.
    Pending {
        not_deep: bool,
        signatures: u64,
        replies: Vec<(String, String)>,
    },
    /// Fewer than the threshold can still sign the statement.
    Failed {
        replies: Vec<(String, String)>,
    },
}

pub fn attest_report(v: &Value) -> Result<AttestReport, String> {
    let replies = v["replies"]
        .as_object()
        .map(|m| m.iter().map(|(k, r)| (k.clone(), r.as_str().unwrap_or("unexpected reply").to_string())).collect())
        .unwrap_or_default();
    match v["status"].as_str() {
        Some("attested") => Ok(AttestReport::Attested { replies }),
        Some("pending") => Ok(AttestReport::Pending {
            not_deep: v["detail"].as_str().is_some_and(|d| d.contains("not mined or not K deep")),
            signatures: v["signatures"].as_u64().unwrap_or(0),
            replies,
        }),
        Some("failed") => Ok(AttestReport::Failed { replies }),
        _ => Err("the coordinator's attest answer has no known status".into()),
    }
}

/// One observer's view of an agreement in `show`'s answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShowView {
    /// "status reason", "signed", "closed", "unreachable", or `None` while
    /// the observer has no answer about the payment yet.
    pub reply: Option<String>,
    pub detail: Option<String>,
    pub suspect: bool,
    pub closed: bool,
}

/// `show`'s answer, per observer.
pub fn show_views(v: &Value) -> Vec<(String, ShowView)> {
    let Some(m) = v["observers"].as_object() else { return Vec::new() };
    m.iter().map(|(id, o)| (id.clone(), show_view(o))).collect()
}

fn show_view(o: &Value) -> ShowView {
    let none = ShowView { reply: None, detail: None, suspect: false, closed: false };
    // Not asked (`show --skip`, the observer was busy): its last answer stays.
    if o.get("skipped").is_some() {
        return none;
    }
    if o.get("error").is_some() {
        return ShowView { reply: Some("unreachable".into()), ..none };
    }
    if o["status"].as_str() == Some("rejected") {
        let reason = o["reason"].as_str().unwrap_or("UnexpectedReply");
        return ShowView { reply: Some(format!("rejected {reason}")), ..none };
    }
    let suspect = !o["suspect_reorg"].is_null() || o["phase"].as_str() == Some("suspect_reorg");
    let closed = o["phase"].as_str() == Some("closed");
    if suspect {
        return ShowView { reply: Some("rejected SuspectReorg".into()), detail: None, suspect, closed };
    }
    if !o["signed"].is_null() || o["phase"].as_str() == Some("signed") {
        return ShowView { reply: Some("signed".into()), detail: None, suspect, closed };
    }
    let last = &o["last_result"];
    let reply = match (last["status"].as_str(), last["reason"].as_str()) {
        (Some("signed"), _) => Some("signed".to_string()),
        (Some(s), Some(r)) => Some(format!("{s} {r}")),
        _ => None,
    };
    ShowView { reply, detail: last["detail"].as_str().map(str::to_string), suspect, closed }
}

pub type SharedLane = Arc<Lane>;

// ----- the create order and the address (`APP` section 4; H1, F10) ----------------

/// The one key of `xmr-coordinator address`'s reply that holds the address.
/// The pilot reads it from that reply only (create step 5), never from the
/// coordinator's agreement record, which it never opens for the address.
const ADDRESS_REPLY_KEY: &str = "recipient_address";

/// What the create order's step 2 refuses.
pub const NOT_WITHHELD: &str = "the coordinator did not withhold the address";

/// Create step 2: `create`'s reply must hold `"lez_agreement_required":
/// true` and no address. Returns the agreement id; `Err((id, why))` names
/// the id when the reply had one, so that agreement can be failed.
pub fn check_create_reply(v: &Value) -> Result<String, (Option<String>, &'static str)> {
    let id = v["agreement_id"].as_str().filter(|s| xmr_attest_protocol::hex::decode32(s).is_ok() && s.len() == 64).map(str::to_string);
    let withheld = v["lez_agreement_required"] == Value::Bool(true) && v.get(ADDRESS_REPLY_KEY).is_none();
    match (id, withheld) {
        (Some(id), true) => Ok(id),
        (id @ Some(_), false) => Err((id, NOT_WITHHELD)),
        (None, _) => Err((None, "the coordinator's answer has no agreement id")),
    }
}

/// What the mode's LEZ deployment says the consumer agreement must name
/// (create step 4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LezExpect {
    pub deployment: String,
    pub zone_id: String,
    pub consumer_program: String,
}

impl LezExpect {
    /// From the deployment's own `deployment.json` (its `name`, `zone_id`
    /// and the consumer program's id, base58 as the admin tool writes it).
    pub fn from_deployment_dir(dir: &std::path::Path) -> Result<LezExpect, String> {
        let d = xmr_lez_client::files::Deployment::load(dir).map_err(|_| "the LEZ deployment file cannot be read".to_string())?;
        let zone_id = d.zone_id.clone().ok_or("the LEZ deployment has no zone id")?;
        let programs = d.programs().ok_or("the LEZ deployment has no consumer program")?;
        Ok(LezExpect { deployment: d.name.clone(), zone_id, consumer_program: xmr_lez_client::wire::ids::to_base58(&programs.consumer) })
    }
}

/// Create step 4's check of a `lez-agreement.json` object (the file, or
/// the `lez_agreement` object `address` prints): `deployment`, `zone_id`
/// and `consumer_program` are this mode's deployment's, and
/// `created_at_lez_height` equals that of the `AGR` record the admin tool
/// printed. The error names the first field that differs.
pub fn check_lez_agreement(v: &Value, expect: &LezExpect, created_at_lez_height: Option<u64>) -> Result<(), String> {
    let s = |k: &str| v[k].as_str().unwrap_or("");
    for (k, want) in [("deployment", &expect.deployment), ("zone_id", &expect.zone_id), ("consumer_program", &expect.consumer_program)] {
        if s(k).is_empty() || s(k) != want.as_str() {
            return Err(format!("the agreement's LEZ record names another {k} than this mode's deployment"));
        }
    }
    let have = xmr_pilot_json::strict_json::dec_u64(s("created_at_lez_height"));
    match (have, created_at_lez_height) {
        (Some(h), Some(w)) if h == w => Ok(()),
        _ => Err("the agreement's LEZ record has another created_at_lez_height than the AGR record LEZ returned".into()),
    }
}

/// `<coordinator>/agreements/<id>/lez-agreement.json`, as written by the
/// admin tool.
pub fn read_lez_agreement(coordinator_dir: &std::path::Path, id: &str) -> Result<Value, String> {
    if xmr_attest_protocol::hex::decode32(id).is_err() {
        return Err("not an agreement id".into());
    }
    crate::util::read_json(&coordinator_dir.join("agreements").join(id).join("lez-agreement.json"))
        .map_err(|_| "the agreement's LEZ record (lez-agreement.json) cannot be read".to_string())
}

/// Whether `coordinator.json` has `"lez_agreement_required": true`.
pub fn requires_lez_agreement(coordinator_dir: &std::path::Path) -> bool {
    crate::util::read_json(&coordinator_dir.join("coordinator.json"))
        .map(|c| c["lez_agreement_required"] == Value::Bool(true))
        .unwrap_or(false)
}

/// The address out of `address`'s reply, after create step 5's checks:
/// the reply names this agreement and carries a `lez_agreement` object that
/// passes [`check_lez_agreement`].
pub fn address_from_reply(
    v: &Value,
    id: &str,
    expect: &LezExpect,
    created_at_lez_height: Option<u64>,
) -> Result<zeroize::Zeroizing<String>, String> {
    if v["agreement_id"].as_str() != Some(id) {
        return Err("the coordinator's address answer names another agreement".into());
    }
    if !v["lez_agreement"].is_object() {
        return Err("the coordinator released the address without the agreement's LEZ record".into());
    }
    check_lez_agreement(&v["lez_agreement"], expect, created_at_lez_height)?;
    v[ADDRESS_REPLY_KEY]
        .as_str()
        .filter(|a| !a.is_empty())
        .map(|a| zeroize::Zeroizing::new(a.to_string()))
        .ok_or_else(|| "the coordinator's address answer has no address".to_string())
}

impl Coordinator {
    /// The agreement's address, for `pay` and `reveal_payment` only (create
    /// step 5): refused unless `coordinator.json` has
    /// `lez_agreement_required`, then `xmr-coordinator address --agreement
    /// ID`, whose `lez_agreement` object is checked again. Never stored,
    /// logged or put into state; the reply's text never reaches an error.
    pub fn address(
        &self,
        lane: &Lane,
        id: &str,
        expect: &LezExpect,
        created_at_lez_height: Option<u64>,
        timeout: Duration,
    ) -> Result<zeroize::Zeroizing<String>, String> {
        if xmr_attest_protocol::hex::decode32(id).is_err() {
            return Err("not an agreement id".into());
        }
        if !requires_lez_agreement(&self.dir) {
            return Err("the coordinator is not configured with lez_agreement_required; the app will not use its addresses".into());
        }
        let v = self.run(lane, "address", &["--agreement", id], timeout).map_err(|e| match e {
            CoordError::Refused(_) => "the coordinator refused to release the address (the agreement is not on LEZ yet)".to_string(),
            CoordError::Failed(d) => d,
        })?;
        address_from_reply(&v, id, expect, created_at_lez_height)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn attest_answers() {
        let v = json!({"status": "pending", "detail": "the deposit is not mined or not K deep on the coordinator's daemon", "signatures": 0, "replies": {}});
        assert_eq!(attest_report(&v), Ok(AttestReport::Pending { not_deep: true, signatures: 0, replies: vec![] }));
        let v = json!({"status": "pending", "detail": "below the threshold so far", "signatures": 2,
                       "replies": {"observer-1": "signed", "observer-2": "retryable WalletSyncing"}});
        let AttestReport::Pending { not_deep, signatures, replies } = attest_report(&v).unwrap() else { panic!() };
        assert_eq!((not_deep, signatures, replies.len()), (false, 2, 2));
        assert!(matches!(attest_report(&json!({"status": "failed", "replies": {}})), Ok(AttestReport::Failed { .. })));
        assert!(matches!(
            attest_report(&json!({"status": "attested", "replies": {"observer-1": "signed"}})),
            Ok(AttestReport::Attested { .. })
        ));
        assert!(attest_report(&json!({"status": "error"})).is_err());
    }

    #[test]
    fn show_answers() {
        let v = json!({"observers": {
            "observer-1": {"status": "ok", "phase": "signed", "signed": {"statement_hash": "ab", "signature": "cd"}, "suspect_reorg": null, "last_result": {"status": "signed"}},
            "observer-2": {"status": "ok", "phase": "candidate", "signed": null, "suspect_reorg": null,
                           "last_result": {"status": "retryable", "reason": "Shallow", "detail": "4 of 10 confirmations", "at": 1}},
            "observer-3": {"error": "observer-3: Io: connection refused"},
            "observer-4": {"status": "rejected", "reason": "UnknownAgreement", "detail": "no bootstrap for this agreement_id"},
            "observer-5": {"status": "ok", "phase": "suspect_reorg", "signed": {"statement_hash": "ab", "signature": null},
                           "suspect_reorg": {"at": 5, "reason": "the block changed"}, "last_result": null},
        }});
        let views: std::collections::BTreeMap<String, ShowView> = show_views(&v).into_iter().collect();
        assert_eq!(views["observer-1"].reply.as_deref(), Some("signed"));
        assert_eq!(
            (views["observer-2"].reply.as_deref(), views["observer-2"].detail.as_deref()),
            (Some("retryable Shallow"), Some("4 of 10 confirmations"))
        );
        assert_eq!(views["observer-3"].reply.as_deref(), Some("unreachable"));
        assert_eq!(views["observer-4"].reply.as_deref(), Some("rejected UnknownAgreement"));
        assert!(views["observer-5"].suspect);
        assert_eq!(views["observer-5"].reply.as_deref(), Some("rejected SuspectReorg"));
    }

    const ID: &str = "abababababababababababababababababababababababababababababababab";

    fn expect() -> LezExpect {
        LezExpect { deployment: "dev".into(), zone_id: "11".repeat(32), consumer_program: "Cons1111".into() }
    }

    fn lez(h: &str) -> Value {
        json!({"deployment": "dev", "zone_id": "11".repeat(32), "consumer_program": "Cons1111", "agr_block": h, "created_at_lez_height": h})
    }

    #[test]
    fn create_replies_must_withhold_the_address() {
        let ok = json!({"agreement_id": ID, "amount_atomic": "5", "restore_height": "1", "xmr_network": "regtest", "lez_agreement_required": true});
        assert_eq!(check_create_reply(&ok), Ok(ID.to_string()));
        let mut named = ok.clone();
        named[ADDRESS_REPLY_KEY] = json!("x");
        assert_eq!(check_create_reply(&named), Err((Some(ID.to_string()), NOT_WITHHELD)));
        let mut off = ok.clone();
        off.as_object_mut().unwrap().remove("lez_agreement_required");
        assert_eq!(check_create_reply(&off), Err((Some(ID.to_string()), NOT_WITHHELD)));
        off["lez_agreement_required"] = json!("true");
        assert_eq!(check_create_reply(&off), Err((Some(ID.to_string()), NOT_WITHHELD)));
        assert!(matches!(check_create_reply(&json!({"lez_agreement_required": true})), Err((None, _))));
    }

    #[test]
    fn the_step_4_check_names_each_field() {
        assert_eq!(check_lez_agreement(&lez("57"), &expect(), Some(57)), Ok(()));
        for (k, bad) in [
            ("deployment", json!("stagenet")),
            ("zone_id", json!("22".repeat(32))),
            ("consumer_program", json!("Other")),
            ("deployment", Value::Null),
        ] {
            let mut v = lez("57");
            v[k] = bad;
            let e = check_lez_agreement(&v, &expect(), Some(57)).unwrap_err();
            assert!(e.contains(k), "{k}: {e}");
        }
        assert!(check_lez_agreement(&lez("58"), &expect(), Some(57)).unwrap_err().contains("created_at_lez_height"));
        assert!(check_lez_agreement(&lez("57"), &expect(), None).is_err());
        assert!(check_lez_agreement(&lez("x"), &expect(), Some(57)).is_err());
    }

    #[test]
    fn the_address_comes_from_the_address_reply_after_the_check() {
        let mut reply = json!({"agreement_id": ID, "amount_atomic": "5", "xmr_network": "regtest", "lez_agreement": lez("57")});
        reply[ADDRESS_REPLY_KEY] = json!("ADDR");
        assert_eq!(address_from_reply(&reply, ID, &expect(), Some(57)).unwrap().as_str(), "ADDR");
        // Another agreement, no lez_agreement object, a field that differs.
        assert!(address_from_reply(&reply, &"cd".repeat(32), &expect(), Some(57)).is_err());
        assert!(address_from_reply(&reply, ID, &expect(), Some(56)).is_err());
        let mut bare = reply.clone();
        bare.as_object_mut().unwrap().remove("lez_agreement");
        let e = address_from_reply(&bare, ID, &expect(), Some(57)).unwrap_err();
        assert!(!e.contains("ADDR"));
    }

    /// H1: no code path reads the address from the coordinator's record.
    /// Outside tests, the only line of the crate that names the key is the
    /// constant for `address`'s reply, and `CoordRecord` has no address
    /// reader.
    #[test]
    fn no_code_path_reads_recipient_address() {
        let needle = concat!("recipient", "_address");
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let mut hits = Vec::new();
        for e in std::fs::read_dir(&dir).unwrap() {
            let path = e.unwrap().path();
            if path.extension().and_then(|x| x.to_str()) != Some("rs") {
                continue;
            }
            let text = std::fs::read_to_string(&path).unwrap();
            let code = text.split("#[cfg(test)]").next().unwrap();
            for line in code.lines() {
                let t = line.trim_start();
                if t.starts_with("//") {
                    continue;
                }
                if t.contains(needle) {
                    hits.push(format!("{}: {t}", path.file_name().unwrap().to_string_lossy()));
                }
            }
            if path.ends_with("agreement.rs") {
                assert!(!code.contains("pub fn address("), "CoordRecord::address is back");
            }
        }
        assert_eq!(hits, [format!("coordinator.rs: const ADDRESS_REPLY_KEY: &str = \"{needle}\";")]);
        // The constant is used only by the create check (absence) and the
        // address reply.
        let me = include_str!("coordinator.rs").split("#[cfg(test)]").next().unwrap().to_string();
        let uses: Vec<&str> = me.lines().filter(|l| l.contains("ADDRESS_REPLY_KEY") && !l.trim_start().starts_with("//")).collect();
        assert_eq!(uses.len(), 3, "{uses:?}");
        assert!(uses[1].contains(".get(ADDRESS_REPLY_KEY).is_none()"));
        assert!(uses[2].contains("v[ADDRESS_REPLY_KEY]"));
    }
}
