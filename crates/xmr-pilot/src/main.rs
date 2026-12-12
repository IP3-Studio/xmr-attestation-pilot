//! `xmr-pilot serve --data <dir> --alpha <alpha dir>`: the supervisor behind
//! the alpha's Basecamp app (`spec/APP-v1-alpha.md` sections 2 to 4).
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

const USAGE: &str = "usage: xmr-pilot serve --data <dir> --alpha <alpha dir>";

/// How long the last lines may take to reach stdout before the exit.
const FLUSH_LIMIT: Duration = Duration::from_secs(1);

/// The arguments of `serve`.
#[derive(Debug, PartialEq, Eq)]
struct ServeArgs {
    data: PathBuf,
    alpha: PathBuf,
}

/// `serve --data <dir> --alpha <dir>`, each option once, in any order.
fn parse_args(args: &[OsString]) -> Result<ServeArgs, String> {
    let mut it = args.iter();
    match it.next().and_then(|a| a.to_str()) {
        Some("serve") => {}
        Some(other) => return Err(format!("unknown command {:?}", other.chars().take(32).collect::<String>())),
        None => return Err("no command given".into()),
    }
    let (mut data, mut alpha) = (None, None);
    while let Some(flag) = it.next() {
        let slot = match flag.to_str() {
            Some("--data") => &mut data,
            Some("--alpha") => &mut alpha,
            Some(other) => return Err(format!("serve takes no argument {:?}", other.chars().take(32).collect::<String>())),
            None => return Err("serve takes no argument that is not UTF-8".into()),
        };
        let name = flag.to_string_lossy();
        if slot.is_some() {
            return Err(format!("{name} is given twice"));
        }
        match it.next() {
            Some(v) if !v.is_empty() => *slot = Some(PathBuf::from(v)),
            _ => return Err(format!("{name} needs a folder")),
        }
    }
    match (data, alpha) {
        (Some(data), Some(alpha)) => Ok(ServeArgs { data, alpha }),
        (None, _) => Err("serve needs --data".into()),
        (_, None) => Err("serve needs --alpha".into()),
    }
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
    let alpha = args.alpha.canonicalize().map_err(|_| "the alpha folder does not exist".to_string())?;
    if !alpha.is_dir() {
        return Err("the alpha folder is not a folder".into());
    }
    util::private_dir(&args.data).map_err(|e| format!("the data folder cannot be made: {e}"))?;
    let data = args.data.canonicalize().map_err(|e| format!("the data folder cannot be read: {e}"))?;
    // From here on every diagnostic, notice and error names <data> and
    // <alpha>, never the folders themselves.
    util::set_private_paths(&data, &alpha);

    let pilot = Pilot::new(Layout::new(data, alpha));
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
        let a = parse_args(&os(&["serve", "--data", "/d x", "--alpha", "/a"])).unwrap();
        assert_eq!(a, ServeArgs { data: "/d x".into(), alpha: "/a".into() });
        let b = parse_args(&os(&["serve", "--alpha", "/a", "--data", "/d"])).unwrap();
        assert_eq!(b, ServeArgs { data: "/d".into(), alpha: "/a".into() });
        for bad in [
            &[][..],
            &["run"][..],
            &["serve"][..],
            &["serve", "--data", "/d"][..],
            &["serve", "--alpha", "/a"][..],
            &["serve", "--data"][..],
            &["serve", "--data", "", "--alpha", "/a"][..],
            &["serve", "--data", "/d", "--data", "/e", "--alpha", "/a"][..],
            &["serve", "--data", "/d", "--alpha", "/a", "--port", "1"][..],
        ] {
            assert!(parse_args(&os(bad)).is_err(), "{bad:?}");
        }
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
