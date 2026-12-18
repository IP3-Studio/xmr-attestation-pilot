//! The protocol between the app's backend and `xmr-pilot`
//! (`spec/APP-v1-alpha.md` section 4): one JSON object per line, commands on
//! stdin; the hello line, replies, state events and notices on stdout.
//!
//! Commands are parsed strictly, in the alpha's JSON style: duplicate keys,
//! missing fields, fields a command does not take and values of the wrong
//! type are refused with a short sentence, so a backend that drifts from the
//! contract hears about it at once instead of having a field ignored. A line
//! that is not a command still gets its one reply; when no id can be read
//! from it, the reply's id is `null` (the contract does not cover lines
//! without an id; see the crate README).
//!
//! Protocol 2 (draft 3 of the spec) adds `lez_setup`, `lez_publish`,
//! `lez_consume`, `lez_status`, `reset_dev` and `funder_details`. They parse
//! into [`AddedCommand`], not [`Command`], so the engine's exhaustive match
//! on [`Command`] keeps compiling: [`parse`] answers them under their id
//! with "... is not built yet", and [`parse_any`] with [`route`] hands the
//! engine's commands to the engine and answers the added ones the same way
//! until the engine takes them (task P08).

use serde_json::{json, Value};
use xmr_attest_protocol::hex;
use xmr_pilot_json::strict_json;

/// The protocol number in the hello line (`APP` section 4: draft 1's was 1).
pub const PROTOCOL: u64 = 2;
/// This program's version, in the hello line. Written out, not taken from
/// the crate's `Cargo.toml` (still 0.1.0), because the spec fixes the hello
/// line.
pub const VERSION: &str = "0.2.1";
/// The Basecamp package's version, in the hello line (design 5.1, `APP`
/// section 4). The package build may set it with `XMR_PACKAGE_VERSION` at
/// compile time (from `basecamp/metadata.json`); else 0.2.1, this release's
/// package version (0.2.1 design D21).
pub const PACKAGE_VERSION: &str = match option_env!("XMR_PACKAGE_VERSION") {
    Some(v) => v,
    None => "0.2.1",
};
/// The platform, as the package's variant names it (`darwin-arm64`,
/// `linux-x86_64`, `linux-aarch64`; catalogue.md F17).
pub const PLATFORM: &str = if cfg!(all(target_os = "macos", target_arch = "aarch64")) {
    "darwin-arm64"
} else if cfg!(all(target_os = "macos", target_arch = "x86_64")) {
    "darwin-x86_64"
} else if cfg!(all(target_os = "linux", target_arch = "x86_64")) {
    "linux-x86_64"
} else if cfg!(all(target_os = "linux", target_arch = "aarch64")) {
    "linux-aarch64"
} else {
    "unknown"
};
/// The most process groups one `children` event lists (the backend's
/// `kMaxChildGroups`).
pub const MAX_CHILD_GROUPS: usize = 256;
/// One XMR in atomic units.
pub const XMR: u64 = 1_000_000_000_000;
/// The observers' amount limit (`max_amount_atomic` in every observer
/// configuration this program writes), and so the largest agreement.
pub const MAX_AMOUNT_ATOMIC: u64 = 10 * XMR;
/// The longest command line read; a longer one is refused unread.
pub const MAX_LINE: usize = 16 * 1024;
/// The longest id echoed back.
const MAX_ID: usize = 128;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Mode {
    Dev,
    Stagenet,
}

impl Mode {
    pub fn name(self) -> &'static str {
        match self {
            Mode::Dev => "dev",
            Mode::Stagenet => "stagenet",
        }
    }

    pub fn parse(s: &str) -> Option<Mode> {
        match s {
            "dev" => Some(Mode::Dev),
            "stagenet" => Some(Mode::Stagenet),
            _ => None,
        }
    }

    /// The chain's network name in state.
    pub fn network(self) -> &'static str {
        match self {
            Mode::Dev => "regtest",
            Mode::Stagenet => "stagenet",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    Status,
    SetMode(Mode),
    Start,
    Stop,
    Create { amount_atomic: u64 },
    Pay { agreement_id: String },
    RevealPayment { agreement_id: String },
    Mine { blocks: u32 },
    SetAutoMine { on: bool },
    CheckObservers,
    Close { agreement_id: String },
    Shutdown,
}

impl Command {
    pub fn name(&self) -> &'static str {
        match self {
            Command::Status => "status",
            Command::SetMode(_) => "set_mode",
            Command::Start => "start",
            Command::Stop => "stop",
            Command::Create { .. } => "create",
            Command::Pay { .. } => "pay",
            Command::RevealPayment { .. } => "reveal_payment",
            Command::Mine { .. } => "mine",
            Command::SetAutoMine { .. } => "set_auto_mine",
            Command::CheckObservers => "check_observers",
            Command::Close { .. } => "close",
            Command::Shutdown => "shutdown",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    pub id: String,
    pub command: Command,
}

/// The commands protocol 2 adds (`APP` section 4). Kept apart from
/// [`Command`] so that adding them does not break the engine's match.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AddedCommand {
    LezSetup,
    LezPublish { agreement_id: String },
    LezConsume { agreement_id: String },
    /// Without an id: the deployment (identity, height, `APP`, `CFG`,
    /// `SET`, balances).
    LezStatus { agreement_id: Option<String> },
    ResetDev,
    FunderDetails,
}

impl AddedCommand {
    pub fn name(&self) -> &'static str {
        match self {
            AddedCommand::LezSetup => "lez_setup",
            AddedCommand::LezPublish { .. } => "lez_publish",
            AddedCommand::LezConsume { .. } => "lez_consume",
            AddedCommand::LezStatus { .. } => "lez_status",
            AddedCommand::ResetDev => "reset_dev",
            AddedCommand::FunderDetails => "funder_details",
        }
    }
}

/// Any command of protocol 2.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AnyCommand {
    Engine(Command),
    Added(AddedCommand),
}

impl AnyCommand {
    pub fn name(&self) -> &'static str {
        match self {
            AnyCommand::Engine(c) => c.name(),
            AnyCommand::Added(c) => c.name(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnyRequest {
    pub id: String,
    pub command: AnyCommand,
}

/// The error an added command gets while the engine does not take it.
pub fn not_built(cmd: &str) -> String {
    format!("{cmd} is not built yet in this pilot")
}

/// Hand a request to `engine` when it is one of the engine's commands;
/// answer an added command with [`not_built`]. The reply's result or error.
pub fn route(req: &AnyRequest, engine: impl FnOnce(&Request) -> Result<Value, String>) -> Result<Value, String> {
    match &req.command {
        AnyCommand::Engine(c) => engine(&Request { id: req.id.clone(), command: c.clone() }),
        AnyCommand::Added(c) => Err(not_built(c.name())),
    }
}

/// A line that is not a valid command. `id` is the line's id when one could
/// be read, so the reply still reaches the command it answers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BadRequest {
    pub id: Option<String>,
    pub error: String,
}

/// `[1-9][0-9]*` atomic units, from 1 to [`MAX_AMOUNT_ATOMIC`].
pub fn parse_amount_atomic(s: &str) -> Result<u64, String> {
    let n = strict_json::dec_u64(s).ok_or("amount_atomic: expected a decimal string of atomic units")?;
    if n == 0 {
        return Err("amount_atomic: the amount must be more than zero".into());
    }
    if n > MAX_AMOUNT_ATOMIC {
        return Err(format!("amount_atomic: at most {} XMR, the observers' limit", MAX_AMOUNT_ATOMIC / XMR));
    }
    Ok(n)
}

/// Atomic units as XMR with all twelve decimals: `1234567890123` is
/// `"1.234567890123"` (Monero's own `print_money` form, which `monero:`
/// URIs accept).
pub fn format_xmr(atomic: u64) -> String {
    format!("{}.{:012}", atomic / XMR, atomic % XMR)
}

fn is_agreement_id(s: &str) -> bool {
    hex::decode32(s).is_ok()
}

/// Parse one command line into the engine's [`Command`]. An added command
/// (protocol 2) that parses is refused under its id with [`not_built`].
pub fn parse(line: &str) -> Result<Request, BadRequest> {
    match parse_any(line)? {
        AnyRequest { id, command: AnyCommand::Engine(command) } => Ok(Request { id, command }),
        AnyRequest { id, command: AnyCommand::Added(c) } => Err(BadRequest { id: Some(id), error: not_built(c.name()) }),
    }
}

/// Parse one command line, every command of protocol 2 included.
pub fn parse_any(line: &str) -> Result<AnyRequest, BadRequest> {
    let bad = |id: Option<&str>, error: String| BadRequest { id: id.map(str::to_string), error };
    if line.len() > MAX_LINE {
        return Err(bad(None, format!("the command is longer than {MAX_LINE} bytes")));
    }
    let v = strict_json::parse(line.as_bytes()).map_err(|e| bad(None, format!("not a JSON command ({})", e.0)))?;
    let map = v.as_object().ok_or_else(|| bad(None, "a command is a JSON object".into()))?;
    let id = match map.get("id") {
        Some(Value::String(s)) if !s.is_empty() && s.len() <= MAX_ID && !s.chars().any(char::is_control) => s.as_str(),
        Some(Value::String(_)) => return Err(bad(None, format!("id: expected 1 to {MAX_ID} printable characters"))),
        Some(_) => return Err(bad(None, "id: expected a string".into())),
        None => return Err(bad(None, "missing field \"id\"".into())),
    };
    let fail = |error: String| bad(Some(id), error);
    let cmd = match map.get("cmd") {
        Some(Value::String(s)) => s.as_str(),
        Some(_) => return Err(fail("cmd: expected a string".into())),
        None => return Err(fail("missing field \"cmd\"".into())),
    };
    let fields: &[&str] = match cmd {
        "status" | "start" | "stop" | "check_observers" | "shutdown" | "lez_setup" | "reset_dev" | "funder_details" => &[],
        "set_mode" => &["mode"],
        "create" => &["amount_atomic"],
        "pay" | "reveal_payment" | "close" | "lez_publish" | "lez_consume" => &["agreement_id"],
        "lez_status" => &["agreement_id"],
        "mine" => &["blocks"],
        "set_auto_mine" => &["on"],
        other => return Err(fail(format!("unknown command {:?}", truncate(other, 32)))),
    };
    for k in map.keys() {
        if k != "id" && k != "cmd" && !fields.contains(&k.as_str()) {
            return Err(fail(format!("{cmd} takes no field {:?}", truncate(k, 32))));
        }
    }
    // lez_status's agreement_id is optional; every other field is required.
    let optional: &[&str] = if cmd == "lez_status" { &["agreement_id"] } else { &[] };
    for f in fields {
        if !map.contains_key(*f) && !optional.contains(f) {
            return Err(fail(format!("{cmd} needs the field {f:?}")));
        }
    }
    let agreement_id = || -> Result<String, BadRequest> {
        match map["agreement_id"].as_str() {
            Some(s) if is_agreement_id(s) => Ok(s.to_string()),
            _ => Err(fail("agreement_id: expected 64 lowercase hex characters".into())),
        }
    };
    let added = match cmd {
        "lez_setup" => Some(AddedCommand::LezSetup),
        "reset_dev" => Some(AddedCommand::ResetDev),
        "funder_details" => Some(AddedCommand::FunderDetails),
        "lez_publish" => Some(AddedCommand::LezPublish { agreement_id: agreement_id()? }),
        "lez_consume" => Some(AddedCommand::LezConsume { agreement_id: agreement_id()? }),
        "lez_status" => Some(AddedCommand::LezStatus {
            agreement_id: if map.contains_key("agreement_id") { Some(agreement_id()?) } else { None },
        }),
        _ => None,
    };
    if let Some(c) = added {
        return Ok(AnyRequest { id: id.to_string(), command: AnyCommand::Added(c) });
    }
    let command = match cmd {
        "status" => Command::Status,
        "start" => Command::Start,
        "stop" => Command::Stop,
        "check_observers" => Command::CheckObservers,
        "shutdown" => Command::Shutdown,
        "set_mode" => match map["mode"].as_str().and_then(Mode::parse) {
            Some(m) => Command::SetMode(m),
            None => return Err(fail("mode: expected \"dev\" or \"stagenet\"".into())),
        },
        "create" => {
            let s = map["amount_atomic"].as_str().ok_or_else(|| fail("amount_atomic: expected a decimal string".into()))?;
            Command::Create { amount_atomic: parse_amount_atomic(s).map_err(fail)? }
        }
        "pay" => Command::Pay { agreement_id: agreement_id()? },
        "reveal_payment" => Command::RevealPayment { agreement_id: agreement_id()? },
        "close" => Command::Close { agreement_id: agreement_id()? },
        "mine" => match map["blocks"].as_u64() {
            Some(n @ 1..=100) => Command::Mine { blocks: n as u32 },
            _ => return Err(fail("blocks: expected a whole number from 1 to 100".into())),
        },
        "set_auto_mine" => match map["on"].as_bool() {
            Some(on) => Command::SetAutoMine { on },
            None => return Err(fail("on: expected true or false".into())),
        },
        _ => unreachable!("every command name is matched above"),
    };
    Ok(AnyRequest { id: id.to_string(), command: AnyCommand::Engine(command) })
}

fn truncate(s: &str, n: usize) -> String {
    s.chars().take(n).collect()
}

/// Where the programs came from, for the hello line: the package's own
/// (`bundled`) or a developer override (`override`; design D5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Resources {
    Bundled,
    Override,
}

impl Resources {
    pub fn name(self) -> &'static str {
        match self {
            Resources::Bundled => "bundled",
            Resources::Override => "override",
        }
    }
}

/// Set once by `serve`, before the hello line is written.
static HELLO_RESOURCES: std::sync::OnceLock<Resources> = std::sync::OnceLock::new();

/// Record where the programs came from; the hello line then carries the
/// package version, the platform and `resources`. Once only.
pub fn set_hello_resources(r: Resources) {
    let _ = HELLO_RESOURCES.set(r);
}

/// The first stdout line. The real pilot is never fake.
pub fn hello() -> Value {
    hello_for(HELLO_RESOURCES.get().copied())
}

/// The hello line for `resources`: with `None` (no `serve`, e.g. a unit
/// test) the protocol 2 line of draft 3, without the phase G fields.
pub fn hello_for(resources: Option<Resources>) -> Value {
    let mut v = json!({"event": "hello", "protocol": PROTOCOL, "version": VERSION, "fake": false});
    if let Some(r) = resources {
        v["package_version"] = json!(PACKAGE_VERSION);
        v["platform"] = json!(PLATFORM);
        v["resources"] = json!(r.name());
    }
    v
}

/// The hello line as written, keys in the spec's order:
/// `{"event":"hello","protocol":2,"version":"0.2.1","fake":false,`
/// `"package_version":"0.2.1","platform":"darwin-arm64","resources":"bundled"}`
/// (the last three once `serve` has set [`set_hello_resources`]).
pub fn hello_line() -> String {
    hello_line_for(HELLO_RESOURCES.get().copied())
}

pub fn hello_line_for(resources: Option<Resources>) -> String {
    let base = format!(r#"{{"event":"hello","protocol":{PROTOCOL},"version":"{VERSION}","fake":false"#);
    match resources {
        None => format!("{base}}}"),
        Some(r) => {
            let s = |v: &str| Value::from(v).to_string();
            format!(r#"{base},"package_version":{},"platform":{},"resources":{}}}"#, s(PACKAGE_VERSION), s(PLATFORM), s(r.name()))
        }
    }
}

pub fn reply_ok(id: &str, result: Value) -> Value {
    json!({"id": id, "ok": true, "result": result})
}

/// An error reply; the error is scrubbed (no path, user name or address).
pub fn reply_err(id: Option<&str>, error: &str) -> Value {
    json!({"id": id, "ok": false, "error": crate::util::scrub(error)})
}

/// The reply to `id` for a command's outcome.
pub fn reply(id: &str, outcome: Result<Value, String>) -> Value {
    match outcome {
        Ok(result) => reply_ok(id, result),
        Err(e) => reply_err(Some(id), &e),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Level {
    Info,
    Warning,
    Error,
}

impl Level {
    pub fn name(self) -> &'static str {
        match self {
            Level::Info => "info",
            Level::Warning => "warning",
            Level::Error => "error",
        }
    }
}

/// A notice; the text is scrubbed (no path, user name or address).
pub fn notice(level: Level, text: &str) -> Value {
    json!({"event": "notice", "level": level.name(), "text": crate::util::scrub(text)})
}

/// The long-running child process groups, as the backend accepts them:
/// each above 1 and within `pid_t`, no repeats, sorted, at most
/// [`MAX_CHILD_GROUPS`].
pub fn child_groups(pgids: &[i32]) -> Vec<i32> {
    let mut v: Vec<i32> = pgids.iter().copied().filter(|p| *p > 1).collect();
    v.sort_unstable();
    v.dedup();
    v.truncate(MAX_CHILD_GROUPS);
    v
}

/// `{"event":"children","pgids":[...]}` (`APP` section 2 and 4).
pub fn children(pgids: &[i32]) -> Value {
    json!({"event": "children", "pgids": child_groups(pgids)})
}

pub fn state_event(state: Value) -> Value {
    json!({"event": "state", "state": state})
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ok(line: &str) -> Command {
        parse(line).unwrap_or_else(|e| panic!("{line}: {e:?}")).command
    }

    fn err(line: &str) -> BadRequest {
        parse(line).expect_err(line)
    }

    const ID: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    #[test]
    fn every_command() {
        assert_eq!(ok(r#"{"id":"1","cmd":"status"}"#), Command::Status);
        assert_eq!(ok(r#"{"id":"1","cmd":"set_mode","mode":"stagenet"}"#), Command::SetMode(Mode::Stagenet));
        assert_eq!(ok(r#"{"id":"1","cmd":"start"}"#), Command::Start);
        assert_eq!(ok(r#"{"id":"1","cmd":"stop"}"#), Command::Stop);
        assert_eq!(ok(r#"{"id":"1","cmd":"create","amount_atomic":"1234567890123"}"#), Command::Create { amount_atomic: 1_234_567_890_123 });
        assert_eq!(ok(&format!(r#"{{"id":"1","cmd":"pay","agreement_id":"{ID}"}}"#)), Command::Pay { agreement_id: ID.into() });
        assert_eq!(
            ok(&format!(r#"{{"id":"1","cmd":"reveal_payment","agreement_id":"{ID}"}}"#)),
            Command::RevealPayment { agreement_id: ID.into() }
        );
        assert_eq!(ok(r#"{"id":"1","cmd":"mine","blocks":100}"#), Command::Mine { blocks: 100 });
        assert_eq!(ok(r#"{"id":"1","cmd":"set_auto_mine","on":false}"#), Command::SetAutoMine { on: false });
        assert_eq!(ok(r#"{"id":"1","cmd":"check_observers"}"#), Command::CheckObservers);
        assert_eq!(ok(&format!(r#"{{"id":"1","cmd":"close","agreement_id":"{ID}"}}"#)), Command::Close { agreement_id: ID.into() });
        assert_eq!(ok(r#"{"id":"1","cmd":"shutdown"}"#), Command::Shutdown);
    }

    #[test]
    fn refusals_keep_the_id_when_there_is_one() {
        // No id to read: the reply's id is null.
        for line in ["", "not json", "[1]", r#"{"cmd":"status"}"#, r#"{"id":7,"cmd":"status"}"#, r#"{"id":"","cmd":"status"}"#] {
            assert_eq!(err(line).id, None, "{line}");
        }
        assert_eq!(err(r#"{"id":"a\nb","cmd":"status"}"#).id, None);
        // Duplicate keys are refused before the id is trusted.
        assert_eq!(err(r#"{"id":"1","id":"2","cmd":"status"}"#).id, None);
        // With an id, every other fault is answered under it.
        for line in [
            r#"{"id":"9"}"#,
            r#"{"id":"9","cmd":5}"#,
            r#"{"id":"9","cmd":"launch"}"#,
            r#"{"id":"9","cmd":"start","mode":"dev"}"#,
            r#"{"id":"9","cmd":"set_mode"}"#,
            r#"{"id":"9","cmd":"set_mode","mode":"mainnet"}"#,
            r#"{"id":"9","cmd":"create","amount_atomic":1234}"#,
            r#"{"id":"9","cmd":"create","amount_atomic":"01234"}"#,
            r#"{"id":"9","cmd":"create","amount_atomic":"0"}"#,
            r#"{"id":"9","cmd":"create","amount_atomic":"1.5"}"#,
            r#"{"id":"9","cmd":"create","amount_atomic":"10000000000001"}"#,
            r#"{"id":"9","cmd":"pay","agreement_id":"AB"}"#,
            r#"{"id":"9","cmd":"mine","blocks":0}"#,
            r#"{"id":"9","cmd":"mine","blocks":101}"#,
            r#"{"id":"9","cmd":"mine","blocks":"5"}"#,
            r#"{"id":"9","cmd":"mine","blocks":2.5}"#,
            r#"{"id":"9","cmd":"set_auto_mine","on":"yes"}"#,
        ] {
            let e = err(line);
            assert_eq!(e.id.as_deref(), Some("9"), "{line}");
            assert!(!e.error.is_empty());
        }
        assert_eq!(parse(&format!(r#"{{"id":"1","cmd":"pay","agreement_id":"{}"}}"#, ID.to_uppercase())).unwrap_err().id.as_deref(), Some("1"));
        assert!(err(&"x".repeat(MAX_LINE + 1)).error.contains("longer"));
    }

    #[test]
    fn amounts() {
        assert_eq!(parse_amount_atomic("10000000000000"), Ok(MAX_AMOUNT_ATOMIC));
        assert!(parse_amount_atomic("10000000000001").unwrap_err().contains("at most 10 XMR"));
        assert_eq!(format_xmr(1_234_567_890_123), "1.234567890123");
        assert_eq!(format_xmr(1), "0.000000000001");
        assert_eq!(format_xmr(10 * XMR), "10.000000000000");
        assert_eq!(format_xmr(0), "0.000000000000");
    }

    #[test]
    fn output_lines() {
        assert_eq!(hello(), json!({"event": "hello", "protocol": 2, "version": "0.2.1", "fake": false}));
        assert_eq!(hello_line(), r#"{"event":"hello","protocol":2,"version":"0.2.1","fake":false}"#);
        assert_eq!(serde_json::from_str::<Value>(&hello_line()).unwrap(), hello());
        // Phase G (X01): with `serve`'s resources the line gains the package
        // version, the platform and `resources`, in that order.
        assert_eq!(
            hello_line_for(Some(Resources::Bundled)),
            format!(r#"{{"event":"hello","protocol":2,"version":"0.2.1","fake":false,"package_version":"{PACKAGE_VERSION}","platform":"{PLATFORM}","resources":"bundled"}}"#)
        );
        for r in [Resources::Bundled, Resources::Override] {
            let v: Value = serde_json::from_str(&hello_line_for(Some(r))).unwrap();
            assert_eq!(v, hello_for(Some(r)));
            assert_eq!(v["resources"], r.name());
            assert_eq!(v["package_version"], PACKAGE_VERSION);
            assert_eq!(v["platform"], PLATFORM);
            assert_eq!(v["protocol"], 2);
        }
        assert_eq!(hello_for(None), json!({"event": "hello", "protocol": 2, "version": "0.2.1", "fake": false}));
        #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
        assert_eq!(PLATFORM, "darwin-arm64");
        assert!(["darwin-arm64", "linux-x86_64", "linux-aarch64"].contains(&PLATFORM), "{PLATFORM}");
        assert_eq!(reply_ok("4", json!({})), json!({"id": "4", "ok": true, "result": {}}));
        assert_eq!(reply_err(None, "no"), json!({"id": null, "ok": false, "error": "no"}));
        assert_eq!(reply("5", Err("no".into())), json!({"id": "5", "ok": false, "error": "no"}));
        assert_eq!(reply("5", Ok(json!({"a": 1}))), json!({"id": "5", "ok": true, "result": {"a": 1}}));
        assert_eq!(notice(Level::Warning, "w"), json!({"event": "notice", "level": "warning", "text": "w"}));
    }

    /// Notices and error replies carry no absolute path, user name, address
    /// or tool text, whatever the text handed in.
    #[test]
    fn notices_and_error_replies_are_scrubbed() {
        let home = std::env::var("HOME").unwrap_or_default();
        let user = std::env::var("USER").unwrap_or_default();
        crate::util::set_private_paths(std::path::Path::new("/nonexistent/p02-data"), std::path::Path::new("/nonexistent/p02-alpha"));
        let addr = "4AdUndXHHZ6cfufTMvppY6JwXNouMBzSkbLYfpAV5Usx3skxNgYeYTRj5UzqtReoS44qo9mtmXCqY45DJ852K5Jv2684Rge";
        let raw = format!(
            "wallet at {home}/x/w failed for {user} paying {addr}; /nonexistent/p02-data/dev/c.json; /private/var/folders/q/T/t\nnext"
        );
        // Tool text: the relayer's detail is never turned into words.
        let tool = json!({"stage": "refused_locally", "code_name": "Paused", "detail": raw.clone(), "evidence": raw.clone()});
        let (_, words) = crate::wording::lez_shown_as_from_tool(crate::wording::LezSide::Consume, &tool);
        for line in [
            notice(Level::Error, &raw),
            reply_err(Some("3"), &raw),
            reply_err(None, &raw),
            reply("4", Err(raw.clone())),
            notice(Level::Warning, &words),
        ] {
            let text = line.get("text").or_else(|| line.get("error")).and_then(Value::as_str).unwrap().to_string();
            assert!(!text.contains(&addr[..40]), "{text}");
            assert!(!text.contains("/nonexistent") && !text.contains("/private/") && !text.contains("/Users/"), "{text}");
            if home.len() > 1 {
                assert!(!text.contains(&home), "{text}");
            }
            if user.len() >= 3 && !["dev", "user", "test", "root"].contains(&user.as_str()) {
                assert!(!text.to_lowercase().contains(&user.to_lowercase()), "{text}");
            }
            assert!(!text.chars().any(char::is_control), "{text}");
        }
        assert_eq!(notice(Level::Warning, &words)["text"], "refused before sending: paused on LEZ (Paused)");
        assert!(notice(Level::Error, &raw)["text"].as_str().unwrap().contains("<data>/dev/c.json"));
    }

    #[test]
    fn children_event_line() {
        assert_eq!(children(&[456, 123]).to_string(), r#"{"event":"children","pgids":[123,456]}"#);
        assert_eq!(children(&[]), json!({"event": "children", "pgids": []}));
        // 0, 1 and negatives would reach this group or every process.
        assert_eq!(child_groups(&[0, 1, -5, 7, 7, 3]), vec![3, 7]);
        assert_eq!(child_groups(&(2..1000).collect::<Vec<_>>()).len(), MAX_CHILD_GROUPS);
    }

    fn any(line: &str) -> AnyCommand {
        parse_any(line).unwrap_or_else(|e| panic!("{line}: {e:?}")).command
    }

    #[test]
    fn added_commands_parse_strictly() {
        use AddedCommand::*;
        let added = |c| AnyCommand::Added(c);
        assert_eq!(any(r#"{"id":"1","cmd":"lez_setup"}"#), added(LezSetup));
        assert_eq!(any(&format!(r#"{{"id":"1","cmd":"lez_publish","agreement_id":"{ID}"}}"#)), added(LezPublish { agreement_id: ID.into() }));
        assert_eq!(any(&format!(r#"{{"id":"1","cmd":"lez_consume","agreement_id":"{ID}"}}"#)), added(LezConsume { agreement_id: ID.into() }));
        assert_eq!(any(&format!(r#"{{"id":"1","cmd":"lez_status","agreement_id":"{ID}"}}"#)), added(LezStatus { agreement_id: Some(ID.into()) }));
        assert_eq!(any(r#"{"id":"1","cmd":"lez_status"}"#), added(LezStatus { agreement_id: None }));
        assert_eq!(any(r#"{"id":"1","cmd":"reset_dev"}"#), added(ResetDev));
        assert_eq!(any(r#"{"id":"1","cmd":"funder_details"}"#), added(FunderDetails));
        // The engine's commands come through parse_any unchanged.
        assert_eq!(any(r#"{"id":"1","cmd":"mine","blocks":3}"#), AnyCommand::Engine(Command::Mine { blocks: 3 }));
        let upper = ID.to_uppercase();
        for line in [
            // Unknown fields.
            r#"{"id":"9","cmd":"lez_setup","mode":"dev"}"#.to_string(),
            r#"{"id":"9","cmd":"reset_dev","force":true}"#.to_string(),
            r#"{"id":"9","cmd":"funder_details","agreement_id":"x"}"#.to_string(),
            format!(r#"{{"id":"9","cmd":"lez_publish","agreement_id":"{ID}","wait_blocks":5}}"#),
            format!(r#"{{"id":"9","cmd":"lez_consume","agreement_id":"{ID}","action_reference":"{ID}"}}"#),
            format!(r#"{{"id":"9","cmd":"lez_status","agreement_id":"{ID}","app_id":"x"}}"#),
            // Missing or malformed ids.
            r#"{"id":"9","cmd":"lez_publish"}"#.to_string(),
            r#"{"id":"9","cmd":"lez_consume"}"#.to_string(),
            format!(r#"{{"id":"9","cmd":"lez_publish","agreement_id":"{upper}"}}"#),
            r#"{"id":"9","cmd":"lez_consume","agreement_id":7}"#.to_string(),
            r#"{"id":"9","cmd":"lez_status","agreement_id":null}"#.to_string(),
            r#"{"id":"9","cmd":"lez_status","agreement_id":""}"#.to_string(),
            r#"{"id":"9","cmd":"lez_status","agreement_id":"ab"}"#.to_string(),
            // Unknown commands, near misses included.
            r#"{"id":"9","cmd":"lez_unpause"}"#.to_string(),
            r#"{"id":"9","cmd":"consumer_pause"}"#.to_string(),
            r#"{"id":"9","cmd":"LEZ_SETUP"}"#.to_string(),
            r#"{"id":"9","cmd":"reveal_funder"}"#.to_string(),
        ] {
            let e = parse_any(&line).expect_err(&line);
            assert!(!e.error.is_empty(), "{line}");
            assert_eq!(e.id.as_deref(), Some("9"), "{line}");
        }
        // A duplicate key is refused before the id is trusted.
        assert!(parse_any(&format!(r#"{{"id":"9","cmd":"lez_publish","agreement_id":"{ID}","agreement_id":"{ID}"}}"#)).is_err());
        assert!(parse_any(r#"{"id":"9","cmd":"lez_unpause"}"#).unwrap_err().error.contains("unknown command"));
        assert!(parse_any(r#"{"id":"9","cmd":"lez_setup","x":1}"#).unwrap_err().error.contains("takes no field"));
    }

    #[test]
    fn parse_answers_added_commands_as_not_built() {
        for (line, cmd) in [
            (r#"{"id":"7","cmd":"lez_setup"}"#.to_string(), "lez_setup"),
            (format!(r#"{{"id":"7","cmd":"lez_publish","agreement_id":"{ID}"}}"#), "lez_publish"),
            (format!(r#"{{"id":"7","cmd":"lez_consume","agreement_id":"{ID}"}}"#), "lez_consume"),
            (r#"{"id":"7","cmd":"lez_status"}"#.to_string(), "lez_status"),
            (r#"{"id":"7","cmd":"reset_dev"}"#.to_string(), "reset_dev"),
            (r#"{"id":"7","cmd":"funder_details"}"#.to_string(), "funder_details"),
        ] {
            let e = parse(&line).expect_err(&line);
            assert_eq!((e.id.as_deref(), e.error), (Some("7"), not_built(cmd)));
        }
    }

    /// The added commands reach the existing engine (`engine.rs`, not
    /// edited) through `route`, and come back as "not built yet"; the
    /// engine's own commands still reach it.
    #[test]
    fn added_commands_reach_the_engine_as_not_built() {
        let base = std::env::temp_dir().join(format!("xmr-pilot-protocol-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(base.join("data")).unwrap();
        std::fs::create_dir_all(base.join("alpha")).unwrap();
        let pilot = crate::engine::Pilot::new(crate::layout::Layout::new(base.join("data"), base.join("alpha")));
        let mut engine_calls = 0;
        for line in [
            r#"{"id":"1","cmd":"lez_setup"}"#.to_string(),
            format!(r#"{{"id":"2","cmd":"lez_publish","agreement_id":"{ID}"}}"#),
            format!(r#"{{"id":"3","cmd":"lez_consume","agreement_id":"{ID}"}}"#),
            r#"{"id":"4","cmd":"lez_status"}"#.to_string(),
            format!(r#"{{"id":"5","cmd":"lez_status","agreement_id":"{ID}"}}"#),
            r#"{"id":"6","cmd":"reset_dev"}"#.to_string(),
            r#"{"id":"7","cmd":"funder_details"}"#.to_string(),
        ] {
            let req = parse_any(&line).unwrap();
            let out = route(&req, |r| {
                engine_calls += 1;
                pilot.handle(r)
            });
            let reply = reply(&req.id, out);
            assert_eq!(reply["ok"], false, "{line}");
            assert_eq!(reply["error"].as_str(), Some(not_built(req.command.name()).as_str()));
        }
        assert_eq!(engine_calls, 0);
        let status = parse_any(r#"{"id":"8","cmd":"status"}"#).unwrap();
        let out = route(&status, |r| pilot.handle(r)).expect("status reaches the engine");
        assert_eq!(out["mode"], "dev");
        let _ = std::fs::remove_dir_all(&base);
    }
}
