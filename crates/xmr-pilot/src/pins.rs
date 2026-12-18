//! The five public stagenet nodes' expected certificates (X05, review RS
//! L5, design draft 2 section 1.2 "Node certificates"), and from 0.2.1 the
//! check of each node on its own (P1a, 0.2.1 design D1, D4, D9, D10).
//!
//! Before phase G the pilot pinned whatever certificate each node showed at
//! the first stagenet start (trust on first use). On hostile Wi-Fi or behind
//! a TLS-inspecting proxy that pins the attacker's certificates for all five
//! nodes, and with them everything the five observers see. Now:
//!
//! - The fingerprints ship in [`EXPECTED`] (9 December; monerodevs-2's
//!   from its 15 December certificate, fetched on 17 December, Q6).
//! - kernal and boldsuck are also checked by their certificate authority
//!   and host name (`xmr-observer tls-verify --roots NAME`, change 2): a
//!   valid certificate passes in CA mode ([`Trust::Ca`]).
//! - At every stagenet start each node is checked on its own ([`check_nodes`],
//!   D1). A node **passes** when it shows its shipped certificate, one the
//!   user accepted (`<data>/stagenet/node-pins-accepted.json`), or (CA
//!   nodes) a certificate its CA vouches for. The pin recorded in
//!   `setup.json` alone never passes (R1-H1, as 0.2.0): it is context for a
//!   question. A pinned node that cannot be reached passes when its
//!   recorded pin is shipped or accepted; so does a CA node (VR V7, pin
//!   mode), and one without such a pin passes in CA mode, since every
//!   program verifies it before use (D8). The coordinator and the funder
//!   prefer the nodes reached at this start (`NodeCheck::reached`, VR V2).
//! - Any other node **waits**: the certificate it showed is shown (a
//!   `node_pin_mismatch` event and a warning notice) and never pinned
//!   silently. The user may answer with
//!   `{"id":…,"cmd":"accept_node_pin","node":N,"fingerprint":HEX}`
//!   ([`parse_command`], answered by the serve loop), which is taken only
//!   when it names exactly the certificate the pilot showed for that node
//!   in this session ([`accept`]). Several questions can be open at once,
//!   one per node.
//! - Each start's check forgets the questions of the checks before it, so
//!   only a question the latest start asked can be answered. The check of
//!   some nodes while the stack runs ([`check_some`], D4's join) forgets
//!   nothing: the other waiting nodes' questions stay answerable (R1-M2).
//!
//! Which observers run, and the coordinator's and funder's nodes, follow
//! from the outcome (`stack::StartPlan`).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Mutex, OnceLock};

use serde_json::{json, Value};
use xmr_attest_protocol::hex;
use xmr_pilot_json::{strict_json, TlsRoots};

use crate::layout::{self, ModeDir, NODES, THRESHOLD};
use crate::protocol::Mode;

/// Each node's certificate (SHA-256 of the DER, as `xmr-observer
/// tls-fingerprint` prints it). The 9 December check, except monerodevs-2:
/// its certificate of 15 December 06:43 GMT, fetched on 17 December from
/// this Mac with `tls-fingerprint` and OpenSSL (Q6, design D9). kernal's
/// and boldsuck's stay beside their CA check (D9, R1-H2): an exact pin is
/// never weaker, and the upgrade does not depend on the CA check.
pub const EXPECTED: [(&str, &str); 5] = [
    ("monerodevs-1", "1490714500eb04ffc91fd7b7e6844f85c2771583868cddfbafebca469522d65b"),
    ("monerodevs-2", "f7dfea72ead737fb295563b5ad268152528cc7f73ab3a0d0151948c3d9730817"),
    ("monerodevs-3", "0889b1a1d4b68dd7febf1af056af4e5b6026b06b967557fb312340f107138244"),
    ("boldsuck", "9d830cdf56a0df0cbbe8c9676cc5512a7c59544941ce3e63391c6ff936fe320a"),
    ("kernal", "4e2e2b4dca36a1839788bb9efaf7c9816439be8cc4781541f30862cb48224e63"),
];

/// The command that answers a shown mismatch.
pub const ACCEPT_CMD: &str = "accept_node_pin";
/// The event that shows one.
pub const MISMATCH_EVENT: &str = "node_pin_mismatch";

/// The shipped fingerprint of node `name`.
pub fn expected(name: &str) -> Option<[u8; 32]> {
    EXPECTED.iter().find(|e| e.0 == name).and_then(|e| hex::decode32(e.1).ok())
}

/// How a fetched certificate compares with the shipped and accepted ones.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    /// The shipped one.
    Match,
    /// Not the shipped one, but the user accepted exactly this one earlier.
    Accepted,
    /// A CA node's certificate that its CA vouches for, for its host.
    CaValid { fingerprint: [u8; 32] },
    /// None of these: show it and ask.
    Mismatch { expected: Option<[u8; 32]> },
}

/// The fingerprints the user accepted, by node, from the mode's file.
fn accepted(md: &ModeDir) -> BTreeMap<String, [u8; 32]> {
    let Ok(v) = crate::util::read_json(&md.node_pins_accepted_file()) else { return BTreeMap::new() };
    let mut out = BTreeMap::new();
    if let Some(m) = v.as_object() {
        for (k, p) in m {
            if let Some(pin) = p.as_str().and_then(|s| hex::decode32(s).ok()) {
                out.insert(k.clone(), pin);
            }
        }
    }
    out
}

/// A certificate `got` of node `name` against the shipped and the accepted
/// pins (never the recorded one).
pub fn verdict(md: &ModeDir, name: &str, got: &[u8; 32]) -> Verdict {
    let want = expected(name);
    if want.as_ref() == Some(got) {
        Verdict::Match
    } else if accepted(md).get(name) == Some(got) {
        Verdict::Accepted
    } else {
        Verdict::Mismatch { expected: want }
    }
}

/// What a node showed at a check (design 1.6).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NodeSeen {
    /// `xmr-observer tls-fingerprint HOST:PORT` (the pinned nodes): the
    /// certificate's SHA-256.
    Pinless { fingerprint: [u8; 32] },
    /// `xmr-observer tls-verify HOST:PORT --roots NAME` (the CA nodes):
    /// whether the certificate is valid for the host under the node's
    /// roots, its SHA-256, and the refusal's reason when it is not
    /// (`unknown_issuer`, `not_valid_for_name`, `expired` or a text).
    Checked { valid: bool, fingerprint: [u8; 32], reason: Option<String> },
    /// Not reached; the text says why (for the diagnostics log only).
    Unreachable(String),
}

/// How a node that passed is used at this start.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Trust {
    /// Exactly this certificate: the shipped or an accepted one.
    Pin([u8; 32]),
    /// The node's CA check under `roots`: the certificate seen at this
    /// start was valid for its host (`seen`), or the node could not be
    /// reached (`None`). Every program checks it again before use (D8).
    Ca { roots: TlsRoots, seen: Option<[u8; 32]> },
}

impl Trust {
    /// The certificate a wallet RPC can be pinned to at this start (D8):
    /// the pin, or the CA-valid certificate just seen. `None` for a CA node
    /// not reached at this start.
    pub fn wallet_pin(&self) -> Option<[u8; 32]> {
        match *self {
            Trust::Pin(p) => Some(p),
            Trust::Ca { seen, .. } => seen,
        }
    }

    /// The certificate seen or pinned, which `setup.json` records (D10).
    fn recorded(&self) -> Option<[u8; 32]> {
        self.wallet_pin()
    }
}

/// A node that waits.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Waiting {
    /// `true`: it showed a certificate, which was shown and asked about
    /// (`node_pin_mismatch`). `false`: it could not be reached and has no
    /// usable pin.
    pub asked: bool,
    /// The warning shown for it.
    pub text: String,
}

/// The outcome of a check (design D1): every node passes or waits.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NodeCheck {
    pub pass: BTreeMap<String, Trust>,
    pub wait: BTreeMap<String, Waiting>,
    /// The passing nodes that showed a certificate at this check (VR V2):
    /// the coordinator and the funder prefer them. A node that passed
    /// without being reached (by its pin, or a CA node in CA mode) is not
    /// in it.
    pub reached: BTreeSet<String>,
}

impl NodeCheck {
    /// Every node passes with `trust`'s answer (tests, and the 0.2.0 entry
    /// points).
    #[cfg(test)]
    pub fn passing(trust: impl Fn(&str) -> Option<Trust>) -> NodeCheck {
        let mut c = NodeCheck::default();
        for (name, ..) in NODES {
            match trust(name) {
                Some(t) => {
                    c.pass.insert(name.to_string(), t);
                }
                None => {
                    c.wait.insert(name.to_string(), Waiting { asked: false, text: format!("nothing is pinned for the stagenet node {name}") });
                }
            }
        }
        c
    }

    /// The observers (1 to 5) whose two nodes pass (D1).
    pub fn runnable(&self) -> std::collections::BTreeSet<usize> {
        layout::runnable_with(&|n| self.pass.contains_key(n))
    }
}

/// Why a shown certificate was refused, for the question: `None` for a
/// pinned node; for a CA node, its CA check's reason.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Shown {
    got: [u8; 32],
    expected: Option<[u8; 32]>,
    /// The recorded pin, when the node showed another certificate.
    pinned: Option<[u8; 32]>,
    reason: Option<String>,
}

/// What node `name` showed against the shipped and accepted pins and, for
/// a CA node, its CA check (design D9). Never the recorded pin.
pub fn verdict_seen(md: &ModeDir, name: &str, seen: &NodeSeen) -> Verdict {
    match seen {
        NodeSeen::Checked { valid: true, fingerprint, .. } if layout::ca_roots(name).is_some() => Verdict::CaValid { fingerprint: *fingerprint },
        NodeSeen::Checked { fingerprint, .. } | NodeSeen::Pinless { fingerprint } => verdict(md, name, fingerprint),
        NodeSeen::Unreachable(_) => Verdict::Mismatch { expected: expected(name) },
    }
}

/// One node's outcome: `Ok` passes; `Err(Ok)` showed a certificate to ask
/// about; `Err(Err(why))` not reached with no usable pin.
fn judge(md: &ModeDir, name: &str, recorded: Option<[u8; 32]>, seen: &NodeSeen) -> Result<Trust, Result<Shown, String>> {
    let (got, reason) = match seen {
        NodeSeen::Checked { fingerprint, reason, .. } => (*fingerprint, reason.clone()),
        NodeSeen::Pinless { fingerprint } => (*fingerprint, None),
        NodeSeen::Unreachable(why) => {
            crate::diag!("the certificate of the stagenet node {name} could not be fetched: {why}");
            // D1 (draft 2): a pinned node passes by a recorded pin that is
            // shipped or accepted, as 0.2.0. A CA node does too when it has
            // such a pin (VR V7: pin mode, as for the monerodevs nodes, so
            // the run never depends on the CA check of a node it did not
            // reach); without one it passes in CA mode, since nothing uses
            // it before verifying it (D8).
            let usable = recorded.filter(|p| !matches!(verdict(md, name, p), Verdict::Mismatch { .. }));
            if let Some(roots) = layout::ca_roots(name) {
                return Ok(usable.map_or(Trust::Ca { roots, seen: None }, Trust::Pin));
            }
            return match recorded {
                Some(p) if !matches!(verdict(md, name, &p), Verdict::Mismatch { .. }) => Ok(Trust::Pin(p)),
                Some(_) => Err(Err("its recorded pin is neither the one shipped with the app nor one you accepted".into())),
                None => Err(Err("nothing is pinned for it".into())),
            };
        }
    };
    match verdict_seen(md, name, seen) {
        Verdict::CaValid { fingerprint } => Ok(Trust::Ca { roots: layout::ca_roots(name).expect("a CA node"), seen: Some(fingerprint) }),
        Verdict::Match | Verdict::Accepted => Ok(Trust::Pin(got)),
        Verdict::Mismatch { expected } => Err(Ok(match recorded {
            // The node shows another certificate than the recorded one:
            // asked against the recorded pin, as 0.2.0.
            Some(p) if p != got => Shown { got, expected: Some(p), pinned: Some(p), reason },
            // It shows the recorded one, neither shipped nor accepted
            // (R1-H1): asked against the shipped value.
            _ => Shown { got, expected, pinned: None, reason },
        })),
    }
}

/// A mismatch shown in this session and not yet answered: (mode folder,
/// the certificate shown), by node.
static PENDING: Mutex<BTreeMap<String, (ModeDir, [u8; 32])>> = Mutex::new(BTreeMap::new());

fn pending() -> std::sync::MutexGuard<'static, BTreeMap<String, (ModeDir, [u8; 32])>> {
    PENDING.lock().unwrap_or_else(|e| e.into_inner())
}

/// Forget the unanswered questions of `mode` (VR2-1): called as each
/// start's check begins ([`check_nodes`]), so an answer to a question that
/// the latest start no longer asks is refused. Never called by
/// [`check_some`] (D4's join, R1-M2).
pub fn clear_pending(mode: Mode) {
    pending().retain(|_, (md, _)| md.mode != mode);
}

/// The nodes with an open question.
#[cfg(test)]
pub(crate) fn pending_nodes(mode: Mode) -> Vec<String> {
    pending().iter().filter(|(_, (md, _))| md.mode == mode).map(|(k, _)| k.clone()).collect()
}

/// Tests that use the process-wide list of questions hold this.
#[cfg(test)]
pub(crate) static TEST_LOCK: Mutex<()> = Mutex::new(());

#[cfg(test)]
pub(crate) fn test_lock() -> std::sync::MutexGuard<'static, ()> {
    TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner())
}

type Sink = Box<dyn Fn(&Value) + Send + Sync>;
/// Where the event and the notice go: the outbox, set by `serve`.
static SINK: OnceLock<Sink> = OnceLock::new();

/// Send shown mismatches to `sink` (the serve loop's outbox). Once.
pub fn set_sink(sink: impl Fn(&Value) + Send + Sync + 'static) {
    let _ = SINK.set(Box::new(sink));
}

/// The serve loop's outbox (the default `out` of the checks).
pub fn emit(v: &Value) {
    if let Some(s) = SINK.get() {
        s(v);
    }
}

/// `{"event":"node_pin_mismatch","mode":…,"node":…,"host":"H:P",
/// "expected":HEX|null,"got":HEX}`.
pub fn mismatch_event(mode: Mode, name: &str, host: &str, port: u16, expected: Option<&[u8; 32]>, got: &[u8; 32]) -> Value {
    json!({
        "event": MISMATCH_EVENT,
        "mode": mode.name(),
        "node": name,
        "host": format!("{host}:{port}"),
        "expected": expected.map(|e| hex::encode(e)),
        "got": hex::encode(got),
    })
}

fn short(p: &[u8; 32]) -> String {
    hex::encode(&p[..6])
}

/// "a", "a and b", "a, b and c".
pub fn and_list(items: &[String]) -> String {
    match items {
        [] => String::new(),
        [one] => one.clone(),
        [rest @ .., last] => format!("{} and {last}", rest.join(", ")),
    }
}

/// "observer-2 and observer-5".
fn observer_names(users: &[usize]) -> String {
    and_list(&users.iter().map(|i| format!("observer-{i}")).collect::<Vec<_>>())
}

/// A CA check's reason in words: "not valid for HOST", "expired", "unknown
/// issuer", or the text itself (printable, at most 30 characters).
fn reason_words(reason: &str, host: &str) -> String {
    match reason {
        "not_valid_for_name" => format!("not valid for {host}"),
        "unknown_issuer" => "unknown issuer".into(),
        "expired" => "expired".into(),
        other => other.chars().filter(|c| !c.is_control()).take(30).collect(),
    }
}

/// The warning for a node that waits (design 1.9). `runs`: whether the
/// stack runs (at least [`THRESHOLD`] observers can), so its observers
/// wait while the others run; otherwise the start stops. Notices are cut at
/// `util::SCRUB_CHARS` (240): every text fits, and the `node_pin_mismatch`
/// event carries the host and the full certificates.
fn wait_text(name: &str, host: &str, port: u16, shown: &Result<Shown, String>, runs: bool) -> String {
    let users = observer_names(&layout::users_of(name));
    match shown {
        Ok(s) => {
            let detail = match (&s.reason, s.pinned) {
                (Some(r), _) => format!("its certificate authority refuses it ({})", reason_words(r, host)),
                (None, Some(p)) => format!("it is not the pinned one (sha256 {}…, pinned {}…)", short(&s.got), short(&p)),
                (None, None) => format!(
                    "it is not the shipped one (sha256 {}…, shipped {})",
                    short(&s.got),
                    s.expected.as_ref().map(|e| format!("{}…", short(e))).unwrap_or_else(|| "none".into()),
                ),
            };
            if runs {
                format!("The stagenet node {name} shows a new certificate, so {users} wait: {detail}. Nothing was pinned. Accept it only if you trust this network.")
            } else {
                format!("The stagenet node {name} shows a new certificate: {detail}. Nothing was pinned. Accept it only if you trust this network, then start again.")
            }
        }
        Err(why) => {
            if runs {
                format!("The stagenet node {name} ({host}:{port}) could not be reached, so {users} wait: {why}.")
            } else {
                format!("The stagenet node {name} ({host}:{port}) could not be reached, and {why}. Start again when the node can be reached.")
            }
        }
    }
}

/// Judge the nodes in `seen` (each against its recorded pin in `pins`),
/// starting from `base`, and record each passing node's certificate in
/// `pins` (D10). Returns the outcome and the waiting nodes' details.
fn judge_all(md: &ModeDir, pins: &mut BTreeMap<String, [u8; 32]>, seen: &BTreeMap<String, NodeSeen>, base: NodeCheck) -> (NodeCheck, BTreeMap<String, Result<Shown, String>>) {
    let mut check = base;
    let mut why = BTreeMap::new();
    for (name, ..) in NODES {
        let Some(s) = seen.get(name) else { continue };
        check.pass.remove(name);
        check.wait.remove(name);
        check.reached.remove(name);
        match judge(md, name, pins.get(name).copied(), s) {
            Ok(t) => {
                if let Some(p) = t.recorded() {
                    pins.insert(name.to_string(), p);
                }
                if !matches!(s, NodeSeen::Unreachable(_)) {
                    check.reached.insert(name.to_string());
                }
                // A question about this node is answered by the node itself.
                pending().remove(name);
                check.pass.insert(name.to_string(), t);
            }
            Err(w) => {
                why.insert(name.to_string(), w);
            }
        }
    }
    (check, why)
}

/// Show each node in `why` (event, notice) and remember the shown
/// certificate for [`accept`], with the text for whether the stack runs.
fn ask_all(md: &ModeDir, mut check: NodeCheck, why: BTreeMap<String, Result<Shown, String>>, out: &dyn Fn(&Value)) -> NodeCheck {
    // Whether the stack runs follows from every node's outcome, so the
    // questions are asked once all are judged.
    let runs = layout::runnable_with(&|n| check.pass.contains_key(n)).len() >= usize::from(THRESHOLD);
    for (name, w) in why {
        let Some((_, _, host, port)) = layout::node(&name) else { continue };
        let text = wait_text(&name, host, port, &w, runs);
        if let Ok(s) = &w {
            pending().insert(name.clone(), (md.clone(), s.got));
            out(&mismatch_event(md.mode, &name, host, port, s.expected.as_ref(), &s.got));
        }
        out(&crate::protocol::notice(crate::protocol::Level::Warning, &text));
        check.wait.insert(name, Waiting { asked: w.is_ok(), text });
    }
    check
}

/// A start's check of the five nodes (design D1): `seen` is what each node
/// showed (a node missing from it counts as not reached), `pins` the
/// recorded pins, updated for every node that passes (D10). Each waiting
/// node with a certificate is shown and asked; the questions of earlier
/// checks of the mode are forgotten first (VR2-1).
pub fn check_nodes(md: &ModeDir, pins: &mut BTreeMap<String, [u8; 32]>, seen: &BTreeMap<String, NodeSeen>, out: &dyn Fn(&Value)) -> NodeCheck {
    clear_pending(md.mode);
    let all: BTreeMap<String, NodeSeen> = NODES
        .iter()
        .map(|n| (n.0.to_string(), seen.get(n.0).cloned().unwrap_or_else(|| NodeSeen::Unreachable("not checked".into()))))
        .collect();
    let (check, why) = judge_all(md, pins, &all, NodeCheck::default());
    ask_all(md, check, why, out)
}

/// D4's join while the stack runs: only the nodes in `seen` are judged
/// again, on top of the start's outcome `current`. It never forgets a
/// question (no [`clear_pending`], R1-M2): a node that still waits is asked
/// again, which replaces only that node's question.
pub fn check_some(md: &ModeDir, pins: &mut BTreeMap<String, [u8; 32]>, seen: &BTreeMap<String, NodeSeen>, current: &NodeCheck, out: &dyn Fn(&Value)) -> NodeCheck {
    let (check, why) = judge_all(md, pins, seen, current.clone());
    ask_all(md, check, why, out)
}

/// The answer to a shown mismatch: record `fingerprint` for `node` when it
/// is exactly what the pilot showed for it in this session.
pub fn accept(node: &str, fingerprint: &[u8; 32]) -> Result<Value, String> {
    let mut pending = PENDING.lock().unwrap_or_else(|e| e.into_inner());
    let Some((md, shown)) = pending.get(node).cloned() else {
        return Err(format!("no certificate of the node {node} is waiting for an answer"));
    };
    if &shown != fingerprint {
        return Err(format!("that is not the certificate shown for the node {node}"));
    }
    let file = md.node_pins_accepted_file();
    let mut all: serde_json::Map<String, Value> = accepted(&md).into_iter().map(|(k, p)| (k, json!(hex::encode(&p)))).collect();
    all.insert(node.to_string(), json!(hex::encode(fingerprint)));
    crate::util::private_dir(&md.root)?;
    crate::util::write_json_atomic(&file, &Value::Object(all))?;
    pending.remove(node);
    Ok(json!({"node": node, "fingerprint": hex::encode(fingerprint)}))
}

/// `accept_node_pin`, answered by the serve loop before the protocol's own
/// parse (whose file is not X05's). `None` for any other line. Otherwise
/// the id, node and fingerprint, or (id if readable, error).
#[allow(clippy::type_complexity)]
pub fn parse_command(line: &str) -> Option<Result<(String, String, [u8; 32]), (Option<String>, String)>> {
    let v = strict_json::parse(line.as_bytes()).ok()?;
    let map = v.as_object()?;
    if map.get("cmd").and_then(Value::as_str) != Some(ACCEPT_CMD) {
        return None;
    }
    let id = match map.get("id") {
        Some(Value::String(s)) if !s.is_empty() && s.len() <= 128 && !s.chars().any(char::is_control) => s.clone(),
        _ => return Some(Err((None, "id: expected 1 to 128 printable characters".into()))),
    };
    let fail = |e: &str| Some(Err((Some(id.clone()), e.to_string())));
    for k in map.keys() {
        if !["id", "cmd", "node", "fingerprint"].contains(&k.as_str()) {
            return fail(&format!("{ACCEPT_CMD} takes no field {:?}", k.chars().take(32).collect::<String>()));
        }
    }
    let node = match map.get("node").and_then(Value::as_str) {
        Some(n) if NODES.iter().any(|x| x.0 == n) => n.to_string(),
        Some(_) => return fail("node: not one of the five stagenet nodes"),
        None => return fail(&format!("{ACCEPT_CMD} needs the field \"node\"")),
    };
    let fp = match map.get("fingerprint").and_then(Value::as_str) {
        Some(s) if s.len() == 64 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) => hex::decode32(s).ok(),
        _ => None,
    };
    match fp {
        Some(fp) => Some(Ok((id, node, fp))),
        None => fail("fingerprint: expected 64 lowercase hex characters"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex as M;

    fn scratch(tag: &str) -> ModeDir {
        let p = std::env::temp_dir().join(format!("xmr-pilot-pins-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        ModeDir { root: p.join("stagenet"), mode: Mode::Stagenet }
    }

    fn rm(md: &ModeDir) {
        let _ = std::fs::remove_dir_all(md.root.parent().unwrap());
    }

    /// What a node shows: its shipped certificate (CA nodes: valid).
    fn shipped_seen(name: &str) -> NodeSeen {
        let fingerprint = expected(name).unwrap();
        match layout::ca_roots(name) {
            Some(_) => NodeSeen::Checked { valid: true, fingerprint, reason: None },
            None => NodeSeen::Pinless { fingerprint },
        }
    }

    fn all_seen(f: &dyn Fn(&str) -> NodeSeen) -> BTreeMap<String, NodeSeen> {
        NODES.iter().map(|n| (n.0.to_string(), f(n.0))).collect()
    }

    fn shipped_pins() -> BTreeMap<String, [u8; 32]> {
        EXPECTED.iter().map(|e| (e.0.to_string(), expected(e.0).unwrap())).collect()
    }

    #[test]
    fn the_five_nodes_ship_their_fingerprints() {
        // One expected value per node of the list, and nothing else.
        let names: Vec<&str> = NODES.iter().map(|n| n.0).collect();
        let shipped: Vec<&str> = EXPECTED.iter().map(|e| e.0).collect();
        assert_eq!(names, shipped);
        for (name, h) in EXPECTED {
            assert_eq!(expected(name).map(|p| hex::encode(&p)), Some(h.to_string()), "{name}");
        }
        // The 9 December values, monerodevs-2's of 15 December (fetched
        // 17 December, Q6), and kernal's and boldsuck's kept (D9).
        assert_eq!(EXPECTED[0].1, "1490714500eb04ffc91fd7b7e6844f85c2771583868cddfbafebca469522d65b");
        assert_eq!(EXPECTED[1].1, "f7dfea72ead737fb295563b5ad268152528cc7f73ab3a0d0151948c3d9730817");
        assert_eq!(EXPECTED[2].1, "0889b1a1d4b68dd7febf1af056af4e5b6026b06b967557fb312340f107138244");
        assert_eq!(EXPECTED[3].1, "9d830cdf56a0df0cbbe8c9676cc5512a7c59544941ce3e63391c6ff936fe320a");
        assert_eq!(EXPECTED[4].1, "4e2e2b4dca36a1839788bb9efaf7c9816439be8cc4781541f30862cb48224e63");
        assert_eq!(expected("nobody"), None);
    }

    /// T14 (design D1, D9): each node passes or waits on its own. A pin
    /// recorded only in `setup.json` never passes (R1-H1).
    #[test]
    fn each_node_passes_or_waits_on_its_own() {
        let _l = test_lock();
        let md = scratch("judge");
        let seen: M<Vec<Value>> = M::new(Vec::new());
        let out = |v: &Value| seen.lock().unwrap().push(v.clone());
        let (odd, other, acc) = ([0x0d; 32], [0x0e; 32], [0x0a; 32]);
        // Accepted earlier: monerodevs-3 and boldsuck.
        crate::util::private_dir(&md.root).unwrap();
        crate::util::write_json_atomic(&md.node_pins_accepted_file(), &json!({"monerodevs-3": hex::encode(&acc), "boldsuck": hex::encode(&acc)})).unwrap();
        // Recorded: shipped for all, except monerodevs-2 (a pin recorded
        // only in setup.json).
        let mut pins = shipped_pins();
        pins.insert("monerodevs-2".into(), odd);
        let now = all_seen(&|n| match n {
            "monerodevs-1" => shipped_seen(n),
            // Shows its recorded pin, which is neither shipped nor accepted.
            "monerodevs-2" => NodeSeen::Pinless { fingerprint: odd },
            "monerodevs-3" => NodeSeen::Pinless { fingerprint: acc },
            // CA-invalid, but the accepted certificate.
            "boldsuck" => NodeSeen::Checked { valid: false, fingerprint: acc, reason: Some("expired".into()) },
            // CA-valid with a renewed certificate.
            _ => NodeSeen::Checked { valid: true, fingerprint: other, reason: None },
        });
        let c = check_nodes(&md, &mut pins, &now, &out);
        assert_eq!(c.pass.get("monerodevs-1"), Some(&Trust::Pin(expected("monerodevs-1").unwrap())));
        assert_eq!(c.pass.get("monerodevs-3"), Some(&Trust::Pin(acc)));
        assert_eq!(c.pass.get("boldsuck"), Some(&Trust::Pin(acc)), "an invalid CA certificate passes by its accepted pin");
        assert_eq!(c.pass.get("kernal"), Some(&Trust::Ca { roots: TlsRoots::Kernal, seen: Some(other) }));
        assert_eq!(c.wait.keys().collect::<Vec<_>>(), ["monerodevs-2"]);
        assert!(c.wait["monerodevs-2"].asked);
        // Asked against the shipped value; the recorded pin is kept.
        {
            let s = seen.lock().unwrap();
            assert_eq!(s.len(), 2, "{s:?}");
            assert_eq!(s[0], mismatch_event(Mode::Stagenet, "monerodevs-2", "node2.monerodevs.org", 38089, expected("monerodevs-2").as_ref(), &odd));
            assert_eq!(s[1]["level"], "warning");
        }
        // The certificates that passed are recorded (D10), kernal's the
        // last one seen; the waiting node's recorded pin stays.
        assert_eq!(pins.get("kernal"), Some(&other));
        assert_eq!(pins.get("monerodevs-3"), Some(&acc));
        assert_eq!(pins.get("monerodevs-2"), Some(&odd));
        // 2 and 5 wait; 1, 3 and 4 run, so the text says the stack runs.
        assert_eq!(c.runnable(), std::collections::BTreeSet::from([1, 3, 4]));
        let t = &c.wait["monerodevs-2"].text;
        assert_eq!(t, "The stagenet node monerodevs-2 shows a new certificate, so observer-2 and observer-5 wait: it is not the shipped one (sha256 0d0d0d0d0d0d…, shipped f7dfea72ead7…). Nothing was pinned. Accept it only if you trust this network.");

        // Invalid CA certificates that are neither shipped nor accepted,
        // and a pinned node showing another certificate than its recorded
        // one: all wait, asked with the CA's reason or the recorded pin.
        seen.lock().unwrap().clear();
        let mut pins = shipped_pins();
        let now = all_seen(&|n| match n {
            "kernal" => NodeSeen::Checked { valid: false, fingerprint: other, reason: Some("not_valid_for_name".into()) },
            "boldsuck" => NodeSeen::Checked { valid: false, fingerprint: other, reason: Some("unknown_issuer".into()) },
            "monerodevs-1" => NodeSeen::Pinless { fingerprint: other },
            n => shipped_seen(n),
        });
        let c = check_nodes(&md, &mut pins, &now, &out);
        assert_eq!(c.wait.keys().collect::<Vec<_>>(), ["boldsuck", "kernal", "monerodevs-1"]);
        assert_eq!(c.runnable().len(), 0);
        let k = &c.wait["kernal"].text;
        assert_eq!(k, "The stagenet node kernal shows a new certificate: its certificate authority refuses it (not valid for stagenet.xmr.kernal.eu). Nothing was pinned. Accept it only if you trust this network, then start again.");
        assert!(c.wait["boldsuck"].text.contains("(unknown issuer)"));
        assert!(c.wait["monerodevs-1"].text.contains("it is not the pinned one (sha256"));
        assert_eq!(pins, shipped_pins(), "nothing that waits is recorded");
        assert_eq!(seen.lock().unwrap().len(), 6);
        let ev: Vec<Value> = seen.lock().unwrap().iter().filter(|v| v["event"] == MISMATCH_EVENT).cloned().collect();
        assert_eq!(ev[2]["expected"], EXPECTED[0].1, "asked against the recorded pin");
        // The shipped pins of the CA nodes pass when their CA check refuses.
        let now = all_seen(&|n| match layout::ca_roots(n) {
            Some(_) => NodeSeen::Checked { valid: false, fingerprint: expected(n).unwrap(), reason: Some("expired".into()) },
            None => shipped_seen(n),
        });
        let c = check_nodes(&md, &mut pins, &now, &out);
        assert!(c.wait.is_empty());
        assert_eq!(c.pass.get("kernal"), Some(&Trust::Pin(expected("kernal").unwrap())));
        assert_eq!(verdict_seen(&md, "kernal", &now["kernal"]), Verdict::Match);
        assert_eq!(verdict_seen(&md, "kernal", &shipped_seen("kernal")), Verdict::CaValid { fingerprint: expected("kernal").unwrap() });
        // A pinned node never passes by a CA answer.
        assert!(matches!(verdict_seen(&md, "monerodevs-1", &NodeSeen::Checked { valid: true, fingerprint: other, reason: None }), Verdict::Mismatch { .. }));
        clear_pending(Mode::Stagenet);
        rm(&md);
    }

    /// D1: unreachable nodes. A pinned node passes by a recorded pin that
    /// is shipped or accepted, and waits (no question) otherwise; a CA node
    /// passes by such a pin too (VR V7: pin mode), and in CA mode with
    /// nothing seen only without one. None of them counts as reached (V2).
    #[test]
    fn unreachable_nodes_pass_only_by_a_usable_pin_or_in_ca_mode() {
        let _l = test_lock();
        let md = scratch("unreachable");
        let seen: M<Vec<Value>> = M::new(Vec::new());
        let out = |v: &Value| seen.lock().unwrap().push(v.clone());
        let down = |_: &str| NodeSeen::Unreachable("connection refused".into());
        let mut pins = shipped_pins();
        let c = check_nodes(&md, &mut pins, &all_seen(&down), &out);
        assert!(c.wait.is_empty());
        assert!(c.reached.is_empty(), "nothing was reached: {:?}", c.reached);
        assert_eq!(c.pass.get("monerodevs-2"), Some(&Trust::Pin(expected("monerodevs-2").unwrap())));
        // V7: an unreached CA node with its shipped pin runs in pin mode.
        assert_eq!(c.pass.get("boldsuck"), Some(&Trust::Pin(expected("boldsuck").unwrap())));
        assert_eq!(c.pass.get("kernal"), Some(&Trust::Pin(expected("kernal").unwrap())));
        assert_eq!(pins, shipped_pins(), "nothing changes");
        // V7: with an accepted pin too.
        let mut accepted_pins = pins.clone();
        accepted_pins.insert("kernal".into(), [0x4c; 32]);
        std::fs::create_dir_all(&md.root).unwrap();
        std::fs::write(md.node_pins_accepted_file(), json!({"kernal": hex::encode(&[0x4c; 32])}).to_string()).unwrap();
        let c = check_nodes(&md, &mut accepted_pins, &all_seen(&down), &out);
        assert_eq!(c.pass.get("kernal"), Some(&Trust::Pin([0x4c; 32])));
        std::fs::remove_file(md.node_pins_accepted_file()).unwrap();
        // Without a usable pin (recorded neither shipped nor accepted, or
        // none): CA mode with nothing seen.
        let mut ca_pins = pins.clone();
        ca_pins.insert("boldsuck".into(), [0xb5; 32]);
        ca_pins.remove("kernal");
        let c = check_nodes(&md, &mut ca_pins, &all_seen(&down), &out);
        assert_eq!(c.pass.get("boldsuck"), Some(&Trust::Ca { roots: TlsRoots::Boldsuck, seen: None }));
        assert_eq!(c.pass.get("kernal"), Some(&Trust::Ca { roots: TlsRoots::Kernal, seen: None }));
        assert_eq!(c.pass["boldsuck"].wallet_pin(), None, "nothing to pin a wallet RPC to");
        assert!(seen.lock().unwrap().is_empty());
        // A recorded pin neither shipped nor accepted, and no pin at all:
        // both wait, without a question (nothing was shown).
        pins.insert("monerodevs-1".into(), [0x66; 32]);
        pins.remove("monerodevs-3");
        let c = check_nodes(&md, &mut pins, &all_seen(&down), &out);
        assert_eq!(c.wait.keys().collect::<Vec<_>>(), ["monerodevs-1", "monerodevs-3"]);
        assert!(c.wait.values().all(|w| !w.asked));
        assert_eq!(c.wait["monerodevs-1"].text, "The stagenet node monerodevs-1 (node.monerodevs.org:38089) could not be reached, and its recorded pin is neither the one shipped with the app nor one you accepted. Start again when the node can be reached.");
        assert!(c.wait["monerodevs-3"].text.contains("nothing is pinned for it"));
        // Observers 1, 3 and 4 wait; 2 and 5 cannot carry the stack.
        assert_eq!(c.runnable(), std::collections::BTreeSet::from([2, 5]));
        assert!(c.wait["monerodevs-3"].text.contains("Start again when the node can be reached"));
        let s = seen.lock().unwrap();
        assert!(s.iter().all(|v| v["event"] == "notice"), "no node_pin_mismatch: {s:?}");
        assert!(pending_nodes(Mode::Stagenet).is_empty());
        drop(s);
        rm(&md);
    }

    /// VR V2: the nodes that showed a certificate count as reached; the
    /// join's re-check of a node updates it.
    #[test]
    fn nodes_that_showed_a_certificate_count_as_reached() {
        let _l = test_lock();
        let md = scratch("reached");
        let out = |_: &Value| {};
        let mut pins = shipped_pins();
        let down = ["kernal", "monerodevs-3"];
        let seen = all_seen(&|n| if down.contains(&n) { NodeSeen::Unreachable("refused".into()) } else { shipped_seen(n) });
        let c = check_nodes(&md, &mut pins, &seen, &out);
        assert!(c.wait.is_empty());
        assert_eq!(c.reached, ["boldsuck", "monerodevs-1", "monerodevs-2"].map(String::from).into());
        let c2 = check_some(&md, &mut pins, &BTreeMap::from([("kernal".to_string(), shipped_seen("kernal"))]), &c, &out);
        assert!(c2.reached.contains("kernal") && !c2.reached.contains("monerodevs-3"), "{:?}", c2.reached);
        clear_pending(Mode::Stagenet);
        rm(&md);
    }

    /// Several questions at once; each answerable; the join (D4) never
    /// forgets the others (R1-M2); a stale question is refused after a
    /// later start's check (VR2-1).
    #[test]
    fn several_questions_and_a_join_that_forgets_none() {
        let _l = test_lock();
        let md = scratch("join");
        let out = |_: &Value| {};
        let (new2, newk) = ([0x22; 32], [0x4b; 32]);
        let mut pins = shipped_pins();
        // monerodevs-2 and kernal show new certificates: observers 2 and 5
        // wait, 1, 3 and 4 run.
        let now = all_seen(&|n| match n {
            "monerodevs-2" => NodeSeen::Pinless { fingerprint: new2 },
            "kernal" => NodeSeen::Checked { valid: false, fingerprint: newk, reason: Some("expired".into()) },
            n => shipped_seen(n),
        });
        let start = check_nodes(&md, &mut pins, &now, &out);
        assert_eq!(start.wait.len(), 2);
        assert_eq!(start.runnable(), std::collections::BTreeSet::from([1, 3, 4]));
        assert_eq!(pending_nodes(Mode::Stagenet), ["kernal", "monerodevs-2"]);
        // She trusts monerodevs-2's; the join checks only that node.
        accept("monerodevs-2", &new2).unwrap();
        let only2: BTreeMap<String, NodeSeen> = [("monerodevs-2".to_string(), NodeSeen::Pinless { fingerprint: new2 })].into();
        let joined = check_some(&md, &mut pins, &only2, &start, &out);
        assert_eq!(joined.pass.get("monerodevs-2"), Some(&Trust::Pin(new2)));
        assert_eq!(joined.wait.keys().collect::<Vec<_>>(), ["kernal"]);
        assert_eq!(pins.get("monerodevs-2"), Some(&new2));
        // kernal's question is still open: her later answer is taken.
        assert_eq!(pending_nodes(Mode::Stagenet), ["kernal"]);
        // A join of a node that still waits asks again, replacing only its
        // own question.
        let newer = [0x4c; 32];
        let onlyk: BTreeMap<String, NodeSeen> = [("kernal".to_string(), NodeSeen::Checked { valid: false, fingerprint: newer, reason: Some("expired".into()) })].into();
        let again = check_some(&md, &mut pins, &onlyk, &joined, &out);
        assert_eq!(again.wait.keys().collect::<Vec<_>>(), ["kernal"]);
        assert!(again.wait["kernal"].text.contains("observer-2 and observer-5"), "{}", again.wait["kernal"].text);
        assert!(accept("kernal", &newk).unwrap_err().contains("not the certificate shown"));
        accept("kernal", &newer).unwrap();
        let onlyk: BTreeMap<String, NodeSeen> = [("kernal".to_string(), NodeSeen::Checked { valid: false, fingerprint: newer, reason: Some("expired".into()) })].into();
        let all = check_some(&md, &mut pins, &onlyk, &again, &out);
        assert!(all.wait.is_empty());
        assert_eq!(all.runnable().len(), 5);
        // A later start forgets the questions of the earlier one.
        let bad = [0x44; 32];
        let now = all_seen(&|n| if n == "monerodevs-1" { NodeSeen::Pinless { fingerprint: bad } } else { shipped_seen(n) });
        check_nodes(&md, &mut pins, &now, &out);
        assert_eq!(pending_nodes(Mode::Stagenet), ["monerodevs-1"]);
        check_nodes(&md, &mut pins, &all_seen(&shipped_seen), &out);
        assert!(accept("monerodevs-1", &bad).unwrap_err().contains("waiting"));
        // A dev clear does not forget a stagenet question.
        check_nodes(&md, &mut pins, &now, &out);
        clear_pending(Mode::Dev);
        assert!(accept("monerodevs-1", &bad).is_ok());
        clear_pending(Mode::Stagenet);
        rm(&md);
    }

    /// X05: only the certificate shown is taken, once, for that node; the
    /// accepted file is private.
    #[test]
    fn an_answer_takes_only_the_certificate_shown() {
        let _l = test_lock();
        let md = scratch("flow");
        let out = |_: &Value| {};
        let name = "boldsuck";
        let bad = [7u8; 32];
        let mut pins = shipped_pins();
        assert!(accept(name, &expected(name).unwrap()).is_err());
        let now = all_seen(&|n| if n == name { NodeSeen::Checked { valid: false, fingerprint: bad, reason: Some("expired".into()) } } else { shipped_seen(n) });
        let c = check_nodes(&md, &mut pins, &now, &out);
        assert!(c.wait[name].asked);
        assert!(!md.node_pins_accepted_file().exists());
        assert!(accept(name, &[8u8; 32]).unwrap_err().contains("not the certificate shown"));
        assert!(accept("kernal", &bad).unwrap_err().contains("waiting"));
        let r = accept(name, &bad).unwrap();
        assert_eq!(r["fingerprint"], hex::encode(&bad));
        assert!(accept(name, &bad).is_err(), "answered once");
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(md.node_pins_accepted_file()).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        assert_eq!(verdict(&md, name, &bad), Verdict::Accepted);
        assert!(check_nodes(&md, &mut pins, &now, &out).wait.is_empty());
        assert_eq!(pins.get(name), Some(&bad));
        assert_eq!(verdict(&md, name, &expected(name).unwrap()), Verdict::Match);
        assert!(matches!(verdict(&md, name, &[9u8; 32]), Verdict::Mismatch { .. }));
        rm(&md);
    }

    /// Every waiting text fits a notice (`util::SCRUB_CHARS`), for every
    /// node, with the longest values.
    #[test]
    fn every_waiting_text_fits_a_notice() {
        let long_reason = "x".repeat(200);
        for (name, _, host, port) in NODES {
            let shown = [
                Ok(Shown { got: [1; 32], expected: Some([2; 32]), pinned: None, reason: None }),
                Ok(Shown { got: [1; 32], expected: Some([2; 32]), pinned: Some([2; 32]), reason: None }),
                Ok(Shown { got: [1; 32], expected: None, pinned: None, reason: Some("not_valid_for_name".into()) }),
                Ok(Shown { got: [1; 32], expected: None, pinned: None, reason: Some(long_reason.clone()) }),
                Err("its recorded pin is neither the one shipped with the app nor one you accepted".into()),
                Err("nothing is pinned for it".into()),
            ];
            for w in &shown {
                for runs in [true, false] {
                    let t = wait_text(name, host, port, w, runs);
                    assert!(t.chars().count() <= crate::util::SCRUB_CHARS, "{} chars: {t}", t.chars().count());
                    assert_eq!(crate::util::scrub(&t), t, "nothing scrubbed");
                }
            }
        }
    }

    #[test]
    fn lists_read_as_words() {
        assert_eq!(and_list(&[]), "");
        assert_eq!(and_list(&["a".into()]), "a");
        assert_eq!(and_list(&["a".into(), "b".into()]), "a and b");
        assert_eq!(and_list(&["a".into(), "b".into(), "c".into()]), "a, b and c");
        assert_eq!(observer_names(&[1, 3, 4]), "observer-1, observer-3 and observer-4");
        assert_eq!(reason_words("expired", "h"), "expired");
        assert_eq!(reason_words("bad\nthing", "h"), "badthing");
    }

    #[test]
    fn the_accept_command_is_parsed_strictly() {
        let fp = "ab".repeat(32);
        let ok = parse_command(&format!(r#"{{"id":"7","cmd":"accept_node_pin","node":"kernal","fingerprint":"{fp}"}}"#));
        assert_eq!(ok, Some(Ok(("7".into(), "kernal".into(), [0xab; 32]))));
        // Other commands and non-JSON are not ours.
        assert_eq!(parse_command(r#"{"id":"1","cmd":"status"}"#), None);
        assert_eq!(parse_command("not json"), None);
        for (line, want) in [
            (format!(r#"{{"cmd":"accept_node_pin","node":"kernal","fingerprint":"{fp}"}}"#), "id:"),
            (format!(r#"{{"id":"1","cmd":"accept_node_pin","node":"mainnet","fingerprint":"{fp}"}}"#), "node:"),
            (r#"{"id":"1","cmd":"accept_node_pin","node":"kernal","fingerprint":"AB"}"#.to_string(), "fingerprint:"),
            (format!(r#"{{"id":"1","cmd":"accept_node_pin","node":"kernal","fingerprint":"{}"}}"#, "AB".repeat(32)), "fingerprint:"),
            (format!(r#"{{"id":"1","cmd":"accept_node_pin","fingerprint":"{fp}"}}"#), "needs the field"),
            (format!(r#"{{"id":"1","cmd":"accept_node_pin","node":"kernal","fingerprint":"{fp}","x":1}}"#), "takes no field"),
        ] {
            let e = parse_command(&line).unwrap().unwrap_err();
            assert!(e.1.contains(want), "{line}: {e:?}");
        }
    }
}
