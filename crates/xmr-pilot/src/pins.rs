//! The five public stagenet nodes' expected certificates (X05, review RS
//! L5, design draft 2 section 1.2 "Node certificates").
//!
//! Before phase G the pilot pinned whatever certificate each node showed at
//! the first stagenet start (trust on first use). On hostile Wi-Fi or behind
//! a TLS-inspecting proxy that pins the attacker's certificates for all five
//! nodes, and with them everything the five observers see. Now:
//!
//! - The fingerprints from the 9 December check ship in [`EXPECTED`].
//! - A fetched certificate that matches is pinned silently ([`pin_node`]).
//! - One that does not is never pinned silently: the pilot shows it (a
//!   `node_pin_mismatch` event and a warning notice), the setup stops with
//!   an error, and nothing is written to `setup.json`. The user is asked:
//!   the view answers with
//!   `{"id":…,"cmd":"accept_node_pin","node":N,"fingerprint":HEX}`
//!   ([`parse_command`], answered by the serve loop), which is taken only
//!   when it names exactly the certificate the pilot showed for that node
//!   in this session. It is recorded in
//!   `<data>/stagenet/node-pins-accepted.json`, and the next start pins it.
//!
//! - At every later stagenet start the certificates are fetched again and
//!   compared with the recorded pins ([`recheck`]): an unchanged one goes
//!   on; a change to the shipped or an accepted value is pinned silently
//!   and `setup.json` is rewritten; any other change is shown and asked as
//!   above, with the recorded pin as the expected value, and the start
//!   stops. A node that cannot be reached keeps its recorded pin.
//! - Each check forgets the questions of the checks before it, so only a
//!   question the latest start asked can be answered.
//!
//! The setup that fetches the certificates is `stack::ensure_setup_at`: it
//! calls [`pin_node`] in place of taking the fetched value as it is, and
//! [`recheck`] on a loaded `setup.json`.

use std::collections::BTreeMap;
use std::sync::{Mutex, OnceLock};

use serde_json::{json, Value};
use xmr_attest_protocol::hex;
use xmr_pilot_json::strict_json;

use crate::layout::{ModeDir, NODES};
use crate::protocol::Mode;

/// Each node's certificate (SHA-256 of the DER, as `xmr-observer
/// tls-fingerprint` prints it) from the 9 December check.
pub const EXPECTED: [(&str, &str); 5] = [
    ("monerodevs-1", "1490714500eb04ffc91fd7b7e6844f85c2771583868cddfbafebca469522d65b"),
    ("monerodevs-2", "bfd0fc640504e03be049cb1be63d27fda6cb1d09d81e191ef8913f80aed402f5"),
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

/// How a fetched certificate compares.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    /// The shipped one.
    Match,
    /// Not the shipped one, but the user accepted exactly this one earlier.
    Accepted,
    /// Neither: show it and ask.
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

/// A mismatch shown in this session and not yet answered: (mode folder,
/// the certificate shown), by node.
static PENDING: Mutex<BTreeMap<String, (ModeDir, [u8; 32])>> = Mutex::new(BTreeMap::new());

fn pending() -> std::sync::MutexGuard<'static, BTreeMap<String, (ModeDir, [u8; 32])>> {
    PENDING.lock().unwrap_or_else(|e| e.into_inner())
}

/// Forget the unanswered questions of `mode` (VR2-1): called as each of
/// its certificate checks begins, so an answer to a question that the
/// latest start no longer asks is refused.
pub fn clear_pending(mode: Mode) {
    pending().retain(|_, (md, _)| md.mode != mode);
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

fn emit(v: &Value) {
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
    hex::encode(&p[..8])
}

/// The certificate `got` that node `name` at `host:port` showed, checked
/// before it is pinned: the shipped one or one the user accepted is
/// returned and pinned silently; any other is shown (event and notice),
/// remembered for [`accept`], and refused, so the setup stops and pins
/// nothing.
pub fn pin_node(md: &ModeDir, name: &str, host: &str, port: u16, got: [u8; 32]) -> Result<[u8; 32], String> {
    pin_node_with(md, name, host, port, got, &emit)
}

pub fn pin_node_with(md: &ModeDir, name: &str, host: &str, port: u16, got: [u8; 32], out: &dyn Fn(&Value)) -> Result<[u8; 32], String> {
    match verdict(md, name, &got) {
        Verdict::Match | Verdict::Accepted => {
            // A question about this node is answered by the node itself.
            pending().remove(name);
            Ok(got)
        }
        Verdict::Mismatch { expected } => Err(ask(md, name, host, port, expected, got, None, out)),
    }
}

/// Show `got` (event and notice), remember it for [`accept`], and return
/// the text that stops the start. `pinned` is the recorded pin when the
/// node's certificate changed after the setup.
#[allow(clippy::too_many_arguments)]
fn ask(md: &ModeDir, name: &str, host: &str, port: u16, expected: Option<[u8; 32]>, got: [u8; 32], pinned: Option<[u8; 32]>, out: &dyn Fn(&Value)) -> String {
    pending().insert(name.to_string(), (md.clone(), got));
    let text = match pinned {
        Some(p) => format!(
            "The certificate of the stagenet node {name} ({host}:{port}) changed since it was pinned (sha256 {}…, pinned {}…), and it is not the one shipped with the app. Nothing was pinned. Accept it only if you trust this network, then start again.",
            short(&got),
            short(&p),
        ),
        None => format!(
            "The certificate of the stagenet node {name} ({host}:{port}) is not the one shipped with the app (sha256 {}…, expected {}). Nothing was pinned. Accept it only if you trust this network, then start again.",
            short(&got),
            expected.as_ref().map(|e| format!("{}…", short(e))).unwrap_or_else(|| "none".into()),
        ),
    };
    out(&mismatch_event(md.mode, name, host, port, expected.as_ref(), &got));
    out(&crate::protocol::notice(crate::protocol::Level::Warning, &text));
    text
}

/// A loaded `setup.json`'s node pins against the certificates the nodes
/// show now (`now`: by node, `None` when the node could not be reached),
/// at every stagenet start (VB2-1):
///
/// - the recorded pin shown again: go on;
/// - the shipped or an accepted certificate: pinned silently (`pins` is
///   updated and `true` returned, so the caller rewrites `setup.json`);
/// - any other: shown and asked as in [`pin_node`], with the recorded pin
///   as `expected`, and the start stops with `pins` unchanged;
/// - a node that cannot be reached keeps its recorded pin. Only a recorded
///   pin that is neither shipped nor accepted (made outside this version's
///   setup) stops the start then, as before, without a question: what the
///   node shows is unknown.
pub fn recheck(md: &ModeDir, pins: &mut BTreeMap<String, [u8; 32]>, now: &BTreeMap<String, Option<[u8; 32]>>) -> Result<bool, String> {
    recheck_with(md, pins, now, &emit)
}

pub fn recheck_with(md: &ModeDir, pins: &mut BTreeMap<String, [u8; 32]>, now: &BTreeMap<String, Option<[u8; 32]>>, out: &dyn Fn(&Value)) -> Result<bool, String> {
    clear_pending(md.mode);
    let mut next = pins.clone();
    for (name, _, host, port) in NODES {
        let recorded = pins.get(name).copied();
        match now.get(name).copied().flatten() {
            Some(got) => match verdict(md, name, &got) {
                Verdict::Match | Verdict::Accepted => {
                    next.insert(name.to_string(), got);
                }
                // The node shows the recorded pin, which is neither shipped
                // nor accepted: asked against the shipped value.
                Verdict::Mismatch { expected } if recorded == Some(got) => return Err(ask(md, name, host, port, expected, got, None, out)),
                Verdict::Mismatch { expected } => {
                    return Err(match recorded {
                        Some(p) => ask(md, name, host, port, Some(p), got, Some(p), out),
                        None => ask(md, name, host, port, expected, got, None, out),
                    });
                }
            },
            None => {
                if let Some(p) = recorded {
                    if matches!(verdict(md, name, &p), Verdict::Mismatch { .. }) {
                        return Err(format!(
                            "The certificate of the stagenet node {name} ({host}:{port}) could not be fetched, and its recorded pin is neither the one shipped with the app nor one you accepted. Start again when the node can be reached."
                        ));
                    }
                }
            }
        }
    }
    let changed = next != *pins;
    *pins = next;
    Ok(changed)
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

    #[test]
    fn the_five_nodes_ship_the_9_december_fingerprints() {
        // One expected value per node of the list, and nothing else.
        let names: Vec<&str> = NODES.iter().map(|n| n.0).collect();
        let shipped: Vec<&str> = EXPECTED.iter().map(|e| e.0).collect();
        assert_eq!(names, shipped);
        for (name, h) in EXPECTED {
            assert_eq!(expected(name).map(|p| hex::encode(&p)), Some(h.to_string()), "{name}");
        }
        // The 9 December values.
        assert_eq!(EXPECTED[4].1, "4e2e2b4dca36a1839788bb9efaf7c9816439be8cc4781541f30862cb48224e63");
        assert_eq!(expected("nobody"), None);
    }

    #[test]
    fn a_match_pins_silently_and_a_mismatch_is_shown_asked_and_never_pinned() {
        let _l = test_lock();
        let md = scratch("flow");
        let seen: M<Vec<Value>> = M::new(Vec::new());
        let out = |v: &Value| seen.lock().unwrap().push(v.clone());
        let (name, host, port) = ("boldsuck", "xmr-lux.boldsuck.org", 38081);
        let good = expected(name).unwrap();
        // Match: returned as is, nothing shown, nothing waiting.
        assert_eq!(pin_node_with(&md, name, host, port, good, &out), Ok(good));
        assert!(seen.lock().unwrap().is_empty());
        assert!(accept(name, &good).is_err());
        // Mismatch: refused, shown as an event and a warning, not pinned.
        let bad = [7u8; 32];
        let e = pin_node_with(&md, name, host, port, bad, &out).unwrap_err();
        assert!(e.contains("not the one shipped") && e.contains("Nothing was pinned"), "{e}");
        {
            let s = seen.lock().unwrap();
            assert_eq!(s.len(), 2);
            assert_eq!(s[0], mismatch_event(Mode::Stagenet, name, host, port, Some(&good), &bad));
            assert_eq!(s[0]["event"], MISMATCH_EVENT);
            assert_eq!(s[0]["got"], hex::encode(&bad));
            assert_eq!(s[0]["expected"], hex::encode(&good));
            assert_eq!(s[1]["event"], "notice");
            assert_eq!(s[1]["level"], "warning");
        }
        assert!(!md.node_pins_accepted_file().exists());
        // Asked again on the next try while unanswered.
        assert!(pin_node_with(&md, name, host, port, bad, &out).is_err());
        assert_eq!(seen.lock().unwrap().len(), 4);
        // Only the certificate shown is taken, and only for that node.
        assert!(accept(name, &[8u8; 32]).unwrap_err().contains("not the certificate shown"));
        assert!(accept("kernal", &bad).unwrap_err().contains("waiting"));
        let r = accept(name, &bad).unwrap();
        assert_eq!(r["fingerprint"], hex::encode(&bad));
        assert!(accept(name, &bad).is_err(), "answered once");
        // The accepted file is private and the next start pins it silently.
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(md.node_pins_accepted_file()).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        assert_eq!(verdict(&md, name, &bad), Verdict::Accepted);
        assert_eq!(pin_node_with(&md, name, host, port, bad, &out), Ok(bad));
        assert_eq!(seen.lock().unwrap().len(), 4);
        // The shipped one still matches; a third one is asked again.
        assert_eq!(verdict(&md, name, &good), Verdict::Match);
        assert!(matches!(verdict(&md, name, &[9u8; 32]), Verdict::Mismatch { .. }));
        rm(&md);
    }

    /// VB2-1: a loaded setup's pins against what the nodes show now.
    #[test]
    fn recorded_pins_are_checked_against_what_the_nodes_show_now() {
        let _l = test_lock();
        let md = scratch("recorded");
        let seen: M<Vec<Value>> = M::new(Vec::new());
        let out = |v: &Value| seen.lock().unwrap().push(v.clone());
        let shipped: BTreeMap<String, [u8; 32]> = EXPECTED.iter().map(|e| (e.0.to_string(), expected(e.0).unwrap())).collect();
        let all = |f: &dyn Fn(&str) -> Option<[u8; 32]>| -> BTreeMap<String, Option<[u8; 32]>> { NODES.iter().map(|n| (n.0.to_string(), f(n.0))).collect() };
        // Unchanged: nothing to write, nothing shown.
        let mut pins = shipped.clone();
        assert_eq!(recheck_with(&md, &mut pins, &all(&|n| expected(n)), &out), Ok(false));
        assert_eq!(pins, shipped);
        // Unreachable nodes keep their recorded pins.
        assert_eq!(recheck_with(&md, &mut pins, &all(&|_| None), &out), Ok(false));
        assert_eq!(pins, shipped);
        assert!(seen.lock().unwrap().is_empty());
        // monerodevs-2 renews its certificate: shown with the recorded pin
        // as expected, the start stops, the pins stay.
        let new = [3u8; 32];
        let now = all(&|n| if n == "monerodevs-2" { Some(new) } else { expected(n) });
        let e = recheck_with(&md, &mut pins, &now, &out).unwrap_err();
        assert!(e.contains("monerodevs-2") && e.contains("node2.monerodevs.org:38089") && e.contains("changed since it was pinned"), "{e}");
        assert_eq!(pins, shipped);
        {
            let s = seen.lock().unwrap();
            assert_eq!(s.len(), 2);
            assert_eq!(s[0], mismatch_event(Mode::Stagenet, "monerodevs-2", "node2.monerodevs.org", 38089, shipped.get("monerodevs-2"), &new));
            assert_eq!(s[1]["level"], "warning");
        }
        // Accepted: the next check pins it silently and says to save.
        accept("monerodevs-2", &new).unwrap();
        assert_eq!(recheck_with(&md, &mut pins, &now, &out), Ok(true));
        assert_eq!(pins.get("monerodevs-2"), Some(&new));
        assert_eq!(seen.lock().unwrap().len(), 2);
        // The node goes back to the shipped one: pinned silently.
        assert_eq!(recheck_with(&md, &mut pins, &all(&|n| expected(n)), &out), Ok(true));
        assert_eq!(pins, shipped);
        // A recorded pin that is neither shipped nor accepted is never
        // shown as the node's new certificate: unreachable, the start stops
        // without a question; shown again, it is asked against the shipped.
        let mut odd = shipped.clone();
        odd.insert("kernal".into(), [6u8; 32]);
        let e = recheck_with(&md, &mut odd.clone(), &all(&|_| None), &out).unwrap_err();
        assert!(e.contains("kernal") && e.contains("could not be fetched"), "{e}");
        assert_eq!(seen.lock().unwrap().len(), 2);
        let now = all(&|n| if n == "kernal" { Some([6u8; 32]) } else { expected(n) });
        assert!(recheck_with(&md, &mut odd, &now, &out).is_err());
        assert_eq!(seen.lock().unwrap()[2]["expected"], EXPECTED[4].1);
        clear_pending(Mode::Stagenet);
        rm(&md);
    }

    /// VR2-1: only a question the latest check asked can be answered.
    #[test]
    fn a_stale_question_is_refused_after_a_later_check() {
        let _l = test_lock();
        let md = scratch("stale");
        let out = |_: &Value| {};
        let (name, host, port) = ("monerodevs-1", "node.monerodevs.org", 38089);
        let bad = [0x44u8; 32];
        // Asked; then the node shows the shipped one again: answered by it.
        assert!(pin_node_with(&md, name, host, port, bad, &out).is_err());
        assert_eq!(pin_node_with(&md, name, host, port, expected(name).unwrap(), &out), Ok(expected(name).unwrap()));
        assert!(accept(name, &bad).unwrap_err().contains("waiting"));
        // Asked; then a later check of the mode begins: forgotten.
        assert!(pin_node_with(&md, name, host, port, bad, &out).is_err());
        let mut pins: BTreeMap<String, [u8; 32]> = EXPECTED.iter().map(|e| (e.0.to_string(), expected(e.0).unwrap())).collect();
        let now: BTreeMap<String, Option<[u8; 32]>> = NODES.iter().map(|n| (n.0.to_string(), None)).collect();
        assert_eq!(recheck_with(&md, &mut pins, &now, &out), Ok(false));
        assert!(accept(name, &bad).unwrap_err().contains("waiting"));
        // A dev check would not forget a stagenet question.
        assert!(pin_node_with(&md, name, host, port, bad, &out).is_err());
        clear_pending(Mode::Dev);
        assert!(accept(name, &bad).is_ok());
        rm(&md);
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
