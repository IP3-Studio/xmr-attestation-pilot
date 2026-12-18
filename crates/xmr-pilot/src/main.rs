//! `xmr-pilot serve --data <dir> --resources <dir> [--port-base <B>]`: the
//! supervisor behind the alpha's Basecamp app (`spec/APP-v1-alpha.md`
//! sections 2 to 4). `--resources` is the installed package's plugin folder,
//! where every program and the prebuilt guests are (design D10). The
//! developer override `--alpha <alpha dir>` takes its place and finds the
//! programs in the alpha folder as before (design D5). `--port-base`
//! replaces `XMR_PILOT_PORT_BASE`.
//!
//! The serve loop is the only reader of stdin. It reads one command per
//! line, hands it to the engine ([`engine::Pilot::handle_any`]) and writes
//! exactly one reply through the [`outbox::Outbox`], the only writer of
//! stdout (the hello line first, then replies, notices, `children` and the
//! state). A line that is not a command gets an error reply whose id is the
//! line's own when it could be read, and `null` otherwise. `shutdown` is
//! answered here, then everything the pilot started is stopped and the
//! process exits 0; the end of stdin does the same without a reply, and so
//! does a stdout the backend no longer reads. Diagnostics go to stderr,
//! scrubbed ([`diag!`]).
//!
//! The data folder's lock (`<data>/pilot.lock`) is taken by the engine's
//! stack worker before anything else: a second pilot on the same folder
//! waits 10 s for a predecessor that is still stopping, then refuses every
//! command but `status` with "another xmr-pilot is using this data folder".
//!
//! Salvage (11 December): the 9 December main.rs was only `fn main() {}`;
//! the module declarations were added then, and `serve` by task P09
//! (12 December).
// With `serve` wired, 38 items in the ten modules marked below are still
// used only by tests or by nothing (P09's report lists them: e.g.
// `protocol::route`, `stack::StopCause::Shutdown`, `lez_setup::MemoryStore`).
// Their files belong to other tasks, so the allowance sits here; remove a
// module's line once its owner has removed or `cfg(test)`-gated them.
mod agreement;
mod chain;
#[allow(dead_code)]
mod coordinator;
#[allow(dead_code)]
mod engine;
#[allow(dead_code)]
mod lanes;
#[allow(dead_code)]
mod layout;
#[allow(dead_code)]
mod lez;
#[allow(dead_code)]
mod lez_setup;
mod observer_api;
mod outbox;
mod package;
mod payment;
mod pins;
mod procs;
#[allow(dead_code)]
mod protocol;
mod qr;
#[allow(dead_code)]
mod stack;
#[allow(dead_code)]
mod state;
mod util;
#[allow(dead_code)]
mod wording;

use std::ffi::OsString;
use std::io::{self, BufRead};
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use serde_json::json;

use crate::engine::Pilot;
use crate::layout::Layout;
use crate::outbox::Outbox;
use crate::protocol::{AnyCommand, Command, MAX_LINE};

const USAGE: &str = "usage: xmr-pilot serve --data <dir> (--resources <dir> | --alpha <alpha dir>) [--port-base <B>]";

/// How long the last lines may take to reach stdout before the exit.
const FLUSH_LIMIT: Duration = Duration::from_secs(1);

/// Where the programs are.
#[derive(Debug, PartialEq, Eq)]
enum Source {
    /// `--resources <dir>`: the package's folder.
    Resources(PathBuf),
    /// `--alpha <dir>`: the developer override.
    Alpha(PathBuf),
}

/// The arguments of `serve`.
#[derive(Debug, PartialEq, Eq)]
struct ServeArgs {
    data: PathBuf,
    source: Source,
    port_base: Option<u16>,
}

/// `serve --data <dir> (--resources <dir> | --alpha <dir>) [--port-base B]`,
/// each option once, in any order.
fn parse_args(args: &[OsString]) -> Result<ServeArgs, String> {
    let mut it = args.iter();
    match it.next().and_then(|a| a.to_str()) {
        Some("serve") => {}
        Some(other) => return Err(format!("unknown command {:?}", other.chars().take(32).collect::<String>())),
        None => return Err("no command given".into()),
    }
    let (mut data, mut alpha, mut resources, mut base) = (None, None, None, None);
    while let Some(flag) = it.next() {
        let slot = match flag.to_str() {
            Some("--data") => &mut data,
            Some("--alpha") => &mut alpha,
            Some("--resources") => &mut resources,
            Some("--port-base") => &mut base,
            Some(other) => return Err(format!("serve takes no argument {:?}", other.chars().take(32).collect::<String>())),
            None => return Err("serve takes no argument that is not UTF-8".into()),
        };
        let name = flag.to_string_lossy();
        if slot.is_some() {
            return Err(format!("{name} is given twice"));
        }
        match it.next() {
            Some(v) if !v.is_empty() => *slot = Some(v.clone()),
            _ if name == "--port-base" => return Err("--port-base needs a number".into()),
            _ => return Err(format!("{name} needs a folder")),
        }
    }
    let port_base = match base {
        None => None,
        Some(b) => Some(parse_port_base(&b)?),
    };
    let source = match (alpha, resources) {
        (Some(_), Some(_)) => return Err("serve takes --resources or --alpha, not both".into()),
        (Some(a), None) => Source::Alpha(PathBuf::from(a)),
        (None, Some(r)) => Source::Resources(PathBuf::from(r)),
        (None, None) => return Err("serve needs --resources (or --alpha)".into()),
    };
    match data {
        Some(data) => Ok(ServeArgs { data: PathBuf::from(data), source, port_base }),
        None => Err("serve needs --data".into()),
    }
}

/// `--port-base`: a decimal from 1024 to 65436 whose block is clear of the
/// refused ranges ([`layout::check_base`]).
fn parse_port_base(v: &std::ffi::OsStr) -> Result<u16, String> {
    let bad = || "--port-base must be a decimal from 1024 to 65436".to_string();
    let v = v.to_str().ok_or_else(bad)?;
    if v.is_empty() || v.len() > 5 || !v.bytes().all(|c| c.is_ascii_digit()) {
        return Err(bad());
    }
    let n: u32 = v.parse().map_err(|_| bad())?;
    let n = u16::try_from(n).map_err(|_| bad())?;
    layout::check_base(n)?;
    Ok(n)
}

/// One line of stdin, at most [`MAX_LINE`] bytes plus its newline.
#[derive(Debug, PartialEq, Eq)]
enum Input {
    Line(String),
    /// Longer than [`MAX_LINE`]; the rest of the line was skipped.
    TooLong,
    NotUtf8,
    Eof,
}

/// Read the next line without holding more than [`MAX_LINE`] bytes of it.
/// A last line without a newline still counts.
fn read_input(r: &mut impl BufRead) -> io::Result<Input> {
    let mut line = Vec::new();
    let mut too_long = false;
    let mut any = false;
    loop {
        let buf = match r.fill_buf() {
            Ok(b) => b,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        if buf.is_empty() {
            if !any {
                return Ok(Input::Eof);
            }
            break;
        }
        any = true;
        let (chunk, used, end) = match buf.iter().position(|b| *b == b'\n') {
            Some(i) => (&buf[..i], i + 1, true),
            None => (buf, buf.len(), false),
        };
        if !too_long {
            if line.len() + chunk.len() > MAX_LINE {
                too_long = true;
                line.clear();
            } else {
                line.extend_from_slice(chunk);
            }
        }
        r.consume(used);
        if end {
            break;
        }
    }
    if too_long {
        return Ok(Input::TooLong);
    }
    if line.last() == Some(&b'\r') {
        line.pop();
    }
    match String::from_utf8(line) {
        Ok(s) => Ok(Input::Line(s)),
        Err(_) => Ok(Input::NotUtf8),
    }
}

/// What one input line asks of the serve loop.
#[derive(Debug, PartialEq)]
enum Step {
    /// Nothing (a blank line).
    Skip,
    /// Write this reply.
    Reply(serde_json::Value),
    /// Write this reply to an ok `accept_node_pin`, then let the waiting
    /// observers of this node join (design D4, `Job::Join`).
    Join(serde_json::Value, String),
    /// Run this request through the engine.
    Engine(protocol::AnyRequest),
    /// Reply to `shutdown` (this id), stop everything, exit.
    Shutdown(String),
    /// Stop everything and exit, without a reply.
    End,
}

fn step(input: Input) -> Step {
    let line = match input {
        Input::Eof => return Step::End,
        Input::TooLong => return Step::Reply(protocol::reply_err(None, &format!("the command is longer than {MAX_LINE} bytes"))),
        Input::NotUtf8 => return Step::Reply(protocol::reply_err(None, "not a JSON command (the line is not UTF-8)")),
        Input::Line(l) => l,
    };
    if line.trim().is_empty() {
        return Step::Skip;
    }
    // X05 (RS L5): the answer to a shown node certificate mismatch.
    match pins::parse_command(&line) {
        Some(Ok((id, node, fp))) => {
            let r = pins::accept(&node, &fp);
            let ok = r.is_ok();
            let reply = protocol::reply(&id, r);
            return if ok { Step::Join(reply, node) } else { Step::Reply(reply) };
        }
        Some(Err((id, e))) => return Step::Reply(protocol::reply_err(id.as_deref(), &e)),
        None => {}
    }
    match protocol::parse_any(&line) {
        Err(bad) => Step::Reply(protocol::reply_err(bad.id.as_deref(), &bad.error)),
        Ok(req) if req.command == AnyCommand::Engine(Command::Shutdown) => Step::Shutdown(req.id),
        Ok(req) => Step::Engine(req),
    }
}

/// The commands that reply from a worker thread: `lez_status` (the relayer's
/// `status`, up to 20 s, or the in-process reads) and `reveal_payment`
/// (`xmr-coordinator address`, up to 60 s on stagenet).
fn slow(c: &AnyCommand) -> bool {
    matches!(c, AnyCommand::Added(protocol::AddedCommand::LezStatus { .. }) | AnyCommand::Engine(Command::RevealPayment { .. }))
}

/// Set once everything the pilot started has been stopped.
static STOPPED: Mutex<bool> = Mutex::new(false);

/// Stop everything, once: the stdin loop and a broken stdout may both ask,
/// and the second waits until the first has finished.
fn stop_all(pilot: &Pilot) {
    let mut done = STOPPED.lock().unwrap_or_else(|e| e.into_inner());
    if !*done {
        pilot.exit();
        *done = true;
    }
}

fn serve(args: ServeArgs) -> Result<(), String> {
    let (folder, what) = match &args.source {
        Source::Resources(r) => (r, "resources"),
        Source::Alpha(a) => (a, "alpha"),
    };
    let folder = folder.canonicalize().map_err(|_| format!("the {what} folder does not exist"))?;
    if !folder.is_dir() {
        return Err(format!("the {what} folder is not a folder"));
    }
    if let Some(b) = args.port_base {
        layout::set_base_arg(b)?;
    }
    // An upgrade replaces the plugin folder (design D4): no data in it, and
    // nothing made there. Checked before the data folder is made, and again
    // once it is real.
    let apart = |data: &std::path::Path| !(data.starts_with(&folder) || folder.starts_with(data));
    if matches!(args.source, Source::Resources(_)) && !apart(&layout::resolve(&args.data)) {
        return Err("the data folder and the resources folder must not contain each other".into());
    }
    util::private_dir(&args.data).map_err(|e| format!("the data folder cannot be made: {e}"))?;
    let data = args.data.canonicalize().map_err(|e| format!("the data folder cannot be read: {e}"))?;
    if matches!(args.source, Source::Resources(_)) && !apart(&data) {
        return Err("the data folder and the resources folder must not contain each other".into());
    }
    // From here on every diagnostic, notice and error names <data> and
    // <alpha> (the resources folder too), never the folders themselves.
    util::set_private_paths(&data, &folder);

    let layout = match args.source {
        Source::Resources(_) => Layout::in_resources(data, folder),
        Source::Alpha(_) => Layout::new(data, folder),
    };
    let kind = match layout::resources_kind(&layout.programs, |k| std::env::var_os(k)) {
        "bundled" => protocol::Resources::Bundled,
        _ => protocol::Resources::Override,
    };
    protocol::set_hello_resources(kind);
    let pilot = Pilot::new(layout);
    let for_state = pilot.clone();
    let for_broken = pilot.clone();
    let (out, _writer) = Outbox::start(
        Box::new(io::stdout()),
        move || for_state.state_json(),
        move || {
            // The backend no longer reads stdout: stop as at the end of
            // stdin. A thread, so the writer is never blocked by the stop.
            let pilot = for_broken.clone();
            let _ = thread::Builder::new().name("broken-stdout".into()).spawn(move || {
                diag!("stdout is closed; stopping");
                stop_all(&pilot);
                std::process::exit(0);
            });
        },
    );
    // A node certificate that is not the shipped one is shown to the view
    // (X05, RS L5).
    let for_pins = out.clone();
    pins::set_sink(move |v| for_pins.line(v));
    pilot.start(out.clone());

    let stdin = io::stdin();
    let mut input = stdin.lock();
    loop {
        let next = read_input(&mut input).unwrap_or_else(|e| {
            diag!("stdin cannot be read ({}); stopping", e.kind());
            Input::Eof
        });
        match step(next) {
            Step::Skip => {}
            Step::Reply(v) => out.line(&v),
            Step::Join(v, node) => {
                out.line(&v);
                pilot.join(&node);
            }
            // fix-pilot (review-pilot M4): a command that can wait on a tool
            // or an RPC (up to 20 or 60 s) replies from its own thread, so
            // `shutdown` and the end of stdin are read at once.
            Step::Engine(req) if slow(&req.command) => {
                let (p, o, id) = (pilot.clone(), out.clone(), req.id.clone());
                let started = thread::Builder::new().name("slow-command".into()).spawn(move || o.reply(&req.id, p.handle_any(&req)));
                if started.is_err() {
                    out.reply(&id, Err("the pilot could not run the command now; try again".into()));
                }
            }
            Step::Engine(req) => out.reply(&req.id, pilot.handle_any(&req)),
            Step::Shutdown(id) => {
                out.reply(&id, Ok(json!({})));
                out.flush(FLUSH_LIMIT);
                finish(&pilot, &out);
                return Ok(());
            }
            Step::End => {
                finish(&pilot, &out);
                return Ok(());
            }
        }
    }
}

/// Stop everything and let the last state reach stdout.
fn finish(pilot: &Arc<Pilot>, out: &Outbox) {
    stop_all(pilot);
    out.flush(FLUSH_LIMIT);
}

fn main() -> ExitCode {
    let args: Vec<OsString> = std::env::args_os().skip(1).collect();
    let args = match parse_args(&args) {
        Ok(a) => a,
        Err(e) => {
            diag!("{e}");
            eprintln!("{USAGE}");
            return ExitCode::from(2);
        }
    };
    match serve(args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            diag!("{e}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn os(v: &[&str]) -> Vec<OsString> {
        v.iter().map(OsString::from).collect()
    }

    #[test]
    fn serve_args() {
        let alpha = |d: &str, a: &str| ServeArgs { data: d.into(), source: Source::Alpha(a.into()), port_base: None };
        let a = parse_args(&os(&["serve", "--data", "/d x", "--alpha", "/a"])).unwrap();
        assert_eq!(a, alpha("/d x", "/a"));
        let b = parse_args(&os(&["serve", "--alpha", "/a", "--data", "/d"])).unwrap();
        assert_eq!(b, alpha("/d", "/a"));
        // Phase G: --resources, and --port-base.
        let r = parse_args(&os(&["serve", "--data", "/d", "--resources", "/p/xmr_attestation_alpha"])).unwrap();
        assert_eq!(r, ServeArgs { data: "/d".into(), source: Source::Resources("/p/xmr_attestation_alpha".into()), port_base: None });
        let r = parse_args(&os(&["serve", "--port-base", "19800", "--resources", "/p", "--data", "/d"])).unwrap();
        assert_eq!(r, ServeArgs { data: "/d".into(), source: Source::Resources("/p".into()), port_base: Some(19800) });
        assert_eq!(parse_args(&os(&["serve", "--data", "/d", "--alpha", "/a", "--port-base", "18700"])).unwrap().port_base, Some(18700));
        for bad in [
            &[][..],
            &["run"][..],
            &["serve"][..],
            &["serve", "--data", "/d"][..],
            &["serve", "--alpha", "/a"][..],
            &["serve", "--resources", "/r"][..],
            &["serve", "--data"][..],
            &["serve", "--data", "", "--alpha", "/a"][..],
            &["serve", "--data", "/d", "--resources", ""][..],
            &["serve", "--data", "/d", "--data", "/e", "--alpha", "/a"][..],
            &["serve", "--data", "/d", "--alpha", "/a", "--port", "1"][..],
            &["serve", "--data", "/d", "--alpha", "/a", "--resources", "/r"][..],
            &["serve", "--data", "/d", "--resources", "/r", "--resources", "/s"][..],
            &["serve", "--data", "/d", "--resources", "/r", "--port-base"][..],
            &["serve", "--data", "/d", "--resources", "/r", "--port-base", "18800"][..],
            &["serve", "--data", "/d", "--resources", "/r", "--port-base", "1023"][..],
            &["serve", "--data", "/d", "--resources", "/r", "--port-base", "+19000"][..],
            &["serve", "--data", "/d", "--resources", "/r", "--port-base", "65437"][..],
            &["serve", "--data", "/d", "--resources", "/r", "--port-base", "99999"][..],
            &["serve", "--data", "/d", "--resources", "/r", "--port-base", "19000", "--port-base", "19100"][..],
        ] {
            assert!(parse_args(&os(bad)).is_err(), "{bad:?}");
        }
        let e = parse_args(&os(&["serve", "--data", "/d", "--resources", "/r", "--port-base", "18845"])).unwrap_err();
        assert!(e.contains("the real LEZ deployments"), "{e}");
    }

    #[test]
    fn lines_are_capped_and_the_last_one_counts() {
        let long = "x".repeat(MAX_LINE + 1);
        let text = format!("{{\"id\":\"1\"}}\r\n{long}\nok\n\u{0}\n\u{ff}\nlast");
        let mut bytes = text.into_bytes();
        // A byte that is not UTF-8, on its own line.
        let at = bytes.iter().rposition(|b| *b == 0xc3).unwrap();
        bytes[at] = 0xff;
        let mut r = io::BufReader::with_capacity(64, Cursor::new(bytes));
        assert_eq!(read_input(&mut r).unwrap(), Input::Line("{\"id\":\"1\"}".into()));
        assert_eq!(read_input(&mut r).unwrap(), Input::TooLong);
        assert_eq!(read_input(&mut r).unwrap(), Input::Line("ok".into()));
        assert_eq!(read_input(&mut r).unwrap(), Input::Line("\u{0}".into()));
        assert_eq!(read_input(&mut r).unwrap(), Input::NotUtf8);
        assert_eq!(read_input(&mut r).unwrap(), Input::Line("last".into()));
        assert_eq!(read_input(&mut r).unwrap(), Input::Eof);
        // A line of exactly MAX_LINE bytes is read whole.
        let exact = "y".repeat(MAX_LINE);
        let mut r = io::BufReader::with_capacity(100, Cursor::new(format!("{exact}\n")));
        assert_eq!(read_input(&mut r).unwrap(), Input::Line(exact));
    }

    /// X05: `accept_node_pin` is answered here; with no mismatch shown it
    /// is refused, and a bad one gets its id back.
    #[test]
    fn accept_node_pin_is_answered_by_the_serve_loop() {
        let fp = "cd".repeat(32);
        let line = format!(r#"{{"id":"p1","cmd":"accept_node_pin","node":"monerodevs-3","fingerprint":"{fp}"}}"#);
        match step(Input::Line(line)) {
            Step::Reply(v) => {
                assert_eq!(v["id"], "p1");
                assert_eq!(v["ok"], false);
                assert!(v["error"].as_str().unwrap().contains("waiting for an answer"), "{v}");
            }
            other => panic!("{other:?}"),
        }
        match step(Input::Line(r#"{"id":"p2","cmd":"accept_node_pin","node":"x","fingerprint":"00"}"#.into())) {
            Step::Reply(v) => assert_eq!((v["id"].as_str(), v["ok"].as_bool()), (Some("p2"), Some(false))),
            other => panic!("{other:?}"),
        }
        // Other commands still go to the protocol's parse.
        assert!(matches!(step(Input::Line(r#"{"id":"s","cmd":"status"}"#.into())), Step::Engine(_)));
    }

    /// 0.2.1 (design D4): an ok answer to a shown mismatch is replied to,
    /// then the node's waiting observers join (`Step::Join`).
    #[test]
    fn an_ok_accept_node_pin_lets_the_waiting_observers_join() {
        let _pins = pins::test_lock();
        let dir = std::env::temp_dir().join(format!("xmr-p1b-accept-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let md = Layout::new(dir.join("data"), dir.join("alpha")).mode(protocol::Mode::Stagenet);
        std::fs::create_dir_all(&md.root).unwrap();
        let got = [0x22; 32];
        let seen = [("monerodevs-2".to_string(), pins::NodeSeen::Pinless { fingerprint: got })].into_iter().collect();
        let mut recorded = std::collections::BTreeMap::new();
        let _ = pins::check_nodes(&md, &mut recorded, &seen, &|_| {});
        let line = format!(r#"{{"id":"j1","cmd":"accept_node_pin","node":"monerodevs-2","fingerprint":"{}"}}"#, "22".repeat(32));
        match step(Input::Line(line)) {
            Step::Join(v, node) => {
                assert_eq!((v["id"].as_str(), v["ok"].as_bool(), node.as_str()), (Some("j1"), Some(true), "monerodevs-2"));
            }
            other => panic!("{other:?}"),
        }
        pins::clear_pending(protocol::Mode::Stagenet);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn bad_lines_get_an_error_reply_with_their_id_or_null() {
        let Step::Reply(v) = step(Input::Line("not json".into())) else { panic!() };
        assert_eq!(v["id"], serde_json::Value::Null);
        assert_eq!(v["ok"], false);
        assert!(v["error"].as_str().unwrap().starts_with("not a JSON command"));
        let Step::Reply(v) = step(Input::Line(r#"{"id":"7","cmd":"fly"}"#.into())) else { panic!() };
        assert_eq!(v["id"], "7");
        assert_eq!(v["ok"], false);
        for input in [Input::TooLong, Input::NotUtf8] {
            let Step::Reply(v) = step(input) else { panic!() };
            assert_eq!(v["id"], serde_json::Value::Null);
            assert_eq!(v["ok"], false);
        }
        assert_eq!(step(Input::Line("  ".into())), Step::Skip);
        assert_eq!(step(Input::Eof), Step::End);
        assert_eq!(step(Input::Line(r#"{"id":"s","cmd":"shutdown"}"#.into())), Step::Shutdown("s".into()));
        // fix-pilot, review-pilot M4: the commands that may block for long
        // reply from a worker; the others stay in order on this thread.
        let cmd = |l: &str| match step(Input::Line(l.into())) {
            Step::Engine(r) => r.command,
            s => panic!("{s:?}"),
        };
        assert!(slow(&cmd(&format!(r#"{{"id":"1","cmd":"lez_status","agreement_id":"{}"}}"#, "ab".repeat(32)))));
        assert!(slow(&cmd(r#"{"id":"2","cmd":"lez_status"}"#)));
        assert!(slow(&cmd(&format!(r#"{{"id":"3","cmd":"reveal_payment","agreement_id":"{}"}}"#, "ab".repeat(32)))));
        for l in [r#"{"id":"4","cmd":"status"}"#, r#"{"id":"5","cmd":"start"}"#, r#"{"id":"6","cmd":"stop"}"#] {
            assert!(!slow(&cmd(l)), "{l}");
        }
        assert!(matches!(step(Input::Line(r#"{"id":"1","cmd":"status"}"#.into())), Step::Engine(_)));
        assert!(matches!(step(Input::Line(r#"{"id":"2","cmd":"lez_setup"}"#.into())), Step::Engine(_)));
    }
}
