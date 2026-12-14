//! The LEZ v0.4.1 standalone sequencer home, in Rust (phase G design 3.6,
//! D11): a port of `lez/standalone/lez_standalone.py`, shared by the admin
//! tool and the pilot, so that neither needs Python nor LEZ's source tree at
//! run time.
//!
//! - [`home`]: `setup` and `wallet-config`, the port rules and the
//!   `lez_standalone.json` state (L01). They write the same home files as the
//!   Python, byte for byte; `src/template/golden/` holds the Python's outputs
//!   the tests compare with.
//! - `run` (L02): `start`, `stop`, `health` and `status`.
//! - [`TEMPLATE`]: LEZ's `local.json`, embedded (`src/template/SOURCE.md`).
//! - [`pyjson`]: an ordered JSON value that parses and prints as Python's
//!   `json.loads` and `json.dumps(indent=N)` do, so the files match.
//!
//! Differences from the Python, by design:
//! - `lez_standalone.json`'s `lez_src` names the embedded template
//!   ([`EMBEDDED_TEMPLATE`]) instead of a source folder; nothing reads it.
//! - Failures are returned as [`Error`] (the Python's message, without its
//!   `error: ` prefix) instead of exiting; the caller prints and exits 1.
//! - The sequencer's `setup` output is captured and returned instead of
//!   being passed through.

use std::ffi::OsString;
use std::fmt;
use std::path::{Component, Path, PathBuf};

pub mod home;
pub mod run;

/// LEZ's `lez/sequencer/service/networks/local.json` at v0.4.1 (`3478211`),
/// 1942 bytes (`src/template/SOURCE.md`).
pub const TEMPLATE: &str = include_str!("template/local.json");
/// What `lez_standalone.json` records as `lez_src`: the embedded template.
pub const EMBEDDED_TEMPLATE: &str =
    "embedded: logos-execution-zone 347821138182b9daf09b5a8472ef003d959f51b2 lez/sequencer/service/networks/local.json";
/// The template's sha256 (checked by a test).
pub const TEMPLATE_SHA256: &str = "2e7506816a5196d194dfdd97cb35ba220738e17cfeab4c7dad6ec7901162570f";

/// Justfile:9, `BEDROCK_FUNDING_PUBLIC_KEY`; `sequencer_service setup`
/// requires one even though standalone mode mocks Bedrock.
pub const FUNDING_PUBLIC_KEY: &str = "2e03b2eff5a45478e7e79668d2a146cf2c5c7925bce927f2b1c67f2ab4fc0d26";
/// The LEZ tools' range: a standard home's P and P+1 lie in it.
pub const PORT_MIN: i64 = 18800;
pub const PORT_MAX: i64 = 18899;
/// Kept for the real LEZ deployments (spec/LEZ-PROGRAMS-v1-alpha.md 8.1):
/// never an app home's pair.
pub const RESERVED_MIN: i64 = 18840;
pub const RESERVED_MAX: i64 = 18849;
/// An app home's pair (app-dev and app-stagenet) lies outside
/// PORT_MIN-PORT_MAX, among the unprivileged ports.
pub const APP_DEV_MIN: i64 = 1024;
pub const APP_DEV_MAX: i64 = 65535;
pub const STATE_FILE: &str = "lez_standalone.json";
pub const PID_FILE: &str = "sequencer.pid";
/// What `start` spawned (R3-D2): pid, start time, process group and owner.
pub const SPAWN_FILE: &str = "sequencer.spawned.json";
pub const LOG_FILE: &str = "sequencer.log";
pub const CONFIG_FILE: &str = "sequencer_config.json";
pub const TEMPLATE_FILE: &str = "local-template.json";
/// Justfile:144.
pub const DEFAULT_RUST_LOG: &str = "info,risc0_zkvm=warn,kameo=warn";
/// Every file and folder the module and the sequencer it runs create is
/// private (the Python's `os.umask(0o077)`; design 7.1).
pub const UMASK: libc::mode_t = 0o077;
pub const DIR_MODE: u32 = 0o700;
pub const FILE_MODE: u32 = 0o600;

/// A refusal or failure. Its `Display` is the Python's message without the
/// `error: ` prefix; the Python exits 1 on each.
#[derive(Debug)]
pub enum Error {
    /// Refused: bad ports, options or state.
    Refused(String),
    /// A file or process could not be read, written or started.
    Io(String),
    /// `sequencer_service setup` exited non-zero.
    SequencerSetup { message: String, stdout: Vec<u8>, stderr: Vec<u8> },
}

impl Error {
    pub fn message(&self) -> &str {
        match self {
            Error::Refused(m) | Error::Io(m) => m,
            Error::SequencerSetup { message, .. } => message,
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.message())
    }
}

impl std::error::Error for Error {}

pub(crate) fn refused<T>(msg: impl Into<String>) -> Result<T, Error> {
    Err(Error::Refused(msg.into()))
}

pub(crate) fn io_err(path: &Path, e: std::io::Error) -> Error {
    Error::Io(format!("{}: {e}", path.display()))
}

/// A path as text; the Python's `str(Path)`. Non-UTF-8 paths are refused.
pub fn path_str(p: &Path) -> Result<&str, Error> {
    p.to_str().ok_or_else(|| Error::Refused(format!("{}: the path is not UTF-8", p.display())))
}

/// `Path(p).expanduser().resolve()` (non-strict), as Python 3.9's pathlib
/// does it: `~` or `~/...` becomes `$HOME`; a relative path is taken from
/// the current folder; then each component is walked in turn, a symbolic
/// link replaced by its target (resolved the same way), `..` dropping the
/// last component of what is resolved so far, and a missing component kept
/// as it is.
pub fn resolve_path(p: &Path) -> Result<PathBuf, Error> {
    let p = expanduser(p);
    let abs = if p.is_absolute() {
        p
    } else {
        std::env::current_dir().map_err(|e| Error::Io(format!("current folder: {e}")))?.join(p)
    };
    let mut hops = 0;
    let out = resolve_into(PathBuf::from("/"), &abs, &mut hops)?;
    Ok(out)
}

fn expanduser(p: &Path) -> PathBuf {
    let mut comps = p.components();
    if let Some(Component::Normal(first)) = comps.next() {
        if first == "~" {
            if let Some(home) = std::env::var_os("HOME").filter(|h| !h.is_empty()) {
                return PathBuf::from(home).join(comps.as_path());
            }
        }
    }
    p.to_path_buf()
}

fn resolve_into(mut out: PathBuf, rest: &Path, hops: &mut u32) -> Result<PathBuf, Error> {
    for comp in rest.components() {
        match comp {
            Component::RootDir => out = PathBuf::from("/"),
            Component::CurDir | Component::Prefix(_) => {}
            Component::ParentDir => {
                out.pop();
            }
            Component::Normal(name) => {
                let next = out.join(name);
                match std::fs::read_link(&next) {
                    Ok(target) => {
                        *hops += 1;
                        if *hops > 40 {
                            return refused(format!("Symlink loop from {}", next.display()));
                        }
                        out = resolve_into(out, &target, hops)?;
                    }
                    Err(_) => out = next,
                }
            }
        }
    }
    Ok(out)
}

/// The folder holding `sequencer_service` and `wallet`: `flag`, else
/// `$LEZ_BIN_DIR` (both resolved), else `$TMPDIR/lez-standalone-d/target/release`.
pub fn bin_dir(flag: Option<&Path>) -> Result<PathBuf, Error> {
    if let Some(f) = flag.filter(|f| !f.as_os_str().is_empty()) {
        return resolve_path(f);
    }
    if let Some(env) = std::env::var_os("LEZ_BIN_DIR").filter(|v| !v.is_empty()) {
        return resolve_path(Path::new(&env));
    }
    let tmp = std::env::var_os("TMPDIR").unwrap_or_else(|| OsString::from("/tmp"));
    Ok(PathBuf::from(tmp).join("lez-standalone-d").join("target").join("release"))
}

/// `<bin_dir>/sequencer_service`, which must be a file.
pub fn sequencer_bin(bin_dir: &Path) -> Result<PathBuf, Error> {
    let path = bin_dir.join("sequencer_service");
    if !path.is_file() {
        return refused(format!("{} not found; build it (README.md) or pass --bin-dir / set LEZ_BIN_DIR", path.display()));
    }
    Ok(path)
}

/// The sequencer's environment (the Python's `env_with_r0vm`): this
/// process's, without any `SEQUENCER_<OPTION>` variable (`start.rs:25-27`
/// reads them, and a stray one would change what binds), with
/// `$HOME/.cargo/bin` appended to `PATH` (for `r0vm`), and `RUST_LOG`
/// defaulting to [`DEFAULT_RUST_LOG`].
pub fn child_env() -> Vec<(OsString, OsString)> {
    child_env_from(std::env::vars_os(), std::env::var_os("HOME"))
}

/// [`child_env`] from the given variables. One deliberate difference from
/// the Python: an empty or missing `PATH` gives only the cargo folder, not
/// `:<cargo folder>` (whose empty entry would mean the current folder).
pub fn child_env_from(vars: impl IntoIterator<Item = (OsString, OsString)>, home: Option<OsString>) -> Vec<(OsString, OsString)> {
    let mut env: Vec<(OsString, OsString)> =
        vars.into_iter().filter(|(k, _)| !k.to_string_lossy().starts_with("SEQUENCER_")).collect();
    let cargo_bin = PathBuf::from(home.unwrap_or_default()).join(".cargo").join("bin").into_os_string();
    let path = match env.iter().position(|(k, _)| k == "PATH") {
        Some(i) => env.remove(i).1,
        None => OsString::new(),
    };
    let new_path = if path.is_empty() {
        cargo_bin
    } else {
        let mut p = path;
        p.push(":");
        p.push(cargo_bin);
        p
    };
    env.push((OsString::from("PATH"), new_path));
    if !env.iter().any(|(k, _)| k == "RUST_LOG") {
        env.push((OsString::from("RUST_LOG"), OsString::from(DEFAULT_RUST_LOG)));
    }
    env
}

/// The local time as `time.strftime("%Y-%m-%dT%H:%M:%S%z")` gives it,
/// e.g. `2026-12-12T21:03:05+0100`.
pub fn local_timestamp() -> String {
    // SAFETY: time and localtime_r only write the given locals.
    let tm = unsafe {
        let now = libc::time(std::ptr::null_mut());
        let mut tm: libc::tm = std::mem::zeroed();
        if libc::localtime_r(&now, &mut tm).is_null() {
            return String::from("1970-01-01T00:00:00+0000");
        }
        tm
    };
    format_tm(&tm)
}

fn format_tm(tm: &libc::tm) -> String {
    let off = tm.tm_gmtoff as i64;
    let sign = if off < 0 { '-' } else { '+' };
    let mins = off.abs() / 60;
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}{}{:02}{:02}",
        tm.tm_year as i64 + 1900,
        tm.tm_mon + 1,
        tm.tm_mday,
        tm.tm_hour,
        tm.tm_min,
        tm.tm_sec,
        sign,
        mins / 60,
        mins % 60
    )
}

/// An ordered JSON value that reads as Python's `json.loads` and prints as
/// `json.dumps(v, indent=N)` (ASCII only, `", "`-free item separators,
/// `": "` between key and value). Only integers are numbers: neither LEZ's
/// template nor the state file holds any other, and a float would print
/// differently from Python's `repr`.
pub mod pyjson {
    use std::fmt::Write as _;

    #[derive(Clone, Debug, PartialEq, Eq)]
    pub enum Value {
        Null,
        Bool(bool),
        Int(i128),
        Str(String),
        Array(Vec<Value>),
        /// Keys in order; a duplicate key keeps its first place and takes the
        /// last value, as Python's `dict` does.
        Object(Vec<(String, Value)>),
    }

    impl Value {
        pub fn get(&self, key: &str) -> Option<&Value> {
            match self {
                Value::Object(m) => m.iter().find(|(k, _)| k == key).map(|(_, v)| v),
                _ => None,
            }
        }
        pub fn get_mut(&mut self, key: &str) -> Option<&mut Value> {
            match self {
                Value::Object(m) => m.iter_mut().find(|(k, _)| k == key).map(|(_, v)| v),
                _ => None,
            }
        }
        /// `d[key] = v`: in place when the key exists, else appended.
        pub fn set(&mut self, key: &str, v: Value) {
            if let Value::Object(m) = self {
                match m.iter_mut().find(|(k, _)| k == key) {
                    Some(slot) => slot.1 = v,
                    None => m.push((key.to_owned(), v)),
                }
            }
        }
        /// `d.pop(key, None)`.
        pub fn remove(&mut self, key: &str) -> Option<Value> {
            match self {
                Value::Object(m) => m.iter().position(|(k, _)| k == key).map(|i| m.remove(i).1),
                _ => None,
            }
        }
        pub fn as_str(&self) -> Option<&str> {
            match self {
                Value::Str(s) => Some(s),
                _ => None,
            }
        }
        pub fn as_int(&self) -> Option<i128> {
            match self {
                Value::Int(n) => Some(*n),
                _ => None,
            }
        }
        pub fn str(s: impl Into<String>) -> Value {
            Value::Str(s.into())
        }
        /// Python's `repr` of the value (for messages).
        pub fn py_repr(&self) -> String {
            match self {
                Value::Null => "None".into(),
                Value::Bool(true) => "True".into(),
                Value::Bool(false) => "False".into(),
                Value::Int(n) => n.to_string(),
                Value::Str(s) => format!("'{}'", s.replace('\\', "\\\\").replace('\'', "\\'")),
                Value::Array(a) => format!("[{}]", a.iter().map(Value::py_repr).collect::<Vec<_>>().join(", ")),
                Value::Object(m) => format!(
                    "{{{}}}",
                    m.iter().map(|(k, v)| format!("'{}': {}", k, v.py_repr())).collect::<Vec<_>>().join(", ")
                ),
            }
        }
    }

    /// `json.dumps(v, indent=indent)`.
    pub fn dumps(v: &Value, indent: usize) -> String {
        let mut out = String::new();
        write_value(&mut out, v, indent, 0);
        out
    }

    fn write_value(out: &mut String, v: &Value, indent: usize, level: usize) {
        match v {
            Value::Null => out.push_str("null"),
            Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
            Value::Int(n) => {
                let _ = write!(out, "{n}");
            }
            Value::Str(s) => write_str(out, s),
            Value::Array(a) if a.is_empty() => out.push_str("[]"),
            Value::Object(m) if m.is_empty() => out.push_str("{}"),
            Value::Array(a) => {
                out.push('[');
                for (i, item) in a.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    newline(out, indent, level + 1);
                    write_value(out, item, indent, level + 1);
                }
                newline(out, indent, level);
                out.push(']');
            }
            Value::Object(m) => {
                out.push('{');
                for (i, (k, item)) in m.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    newline(out, indent, level + 1);
                    write_str(out, k);
                    out.push_str(": ");
                    write_value(out, item, indent, level + 1);
                }
                newline(out, indent, level);
                out.push('}');
            }
        }
    }

    fn newline(out: &mut String, indent: usize, level: usize) {
        out.push('\n');
        out.extend(std::iter::repeat_n(' ', indent * level));
    }

    /// Python's `ensure_ascii` string: `"` and `\` escaped, `\n \r \t \b \f`
    /// by name, everything else outside space..`~` as `\uXXXX` (lowercase;
    /// a surrogate pair above U+FFFF).
    fn write_str(out: &mut String, s: &str) {
        out.push('"');
        for c in s.chars() {
            match c {
                '"' => out.push_str("\\\""),
                '\\' => out.push_str("\\\\"),
                '\n' => out.push_str("\\n"),
                '\r' => out.push_str("\\r"),
                '\t' => out.push_str("\\t"),
                '\u{8}' => out.push_str("\\b"),
                '\u{c}' => out.push_str("\\f"),
                ' '..='~' => out.push(c),
                _ => {
                    let mut buf = [0u16; 2];
                    for unit in c.encode_utf16(&mut buf) {
                        let _ = write!(out, "\\u{unit:04x}");
                    }
                }
            }
        }
        out.push('"');
    }

    /// `json.loads(text)` for the values above.
    pub fn loads(text: &str) -> Result<Value, String> {
        let mut p = Parser { s: text.as_bytes(), i: 0 };
        p.ws();
        let v = p.value(0)?;
        p.ws();
        if p.i != p.s.len() {
            return Err(format!("extra data at byte {}", p.i));
        }
        Ok(v)
    }

    struct Parser<'a> {
        s: &'a [u8],
        i: usize,
    }

    impl Parser<'_> {
        fn ws(&mut self) {
            while self.i < self.s.len() && matches!(self.s[self.i], b' ' | b'\t' | b'\n' | b'\r') {
                self.i += 1;
            }
        }
        fn err<T>(&self, what: &str) -> Result<T, String> {
            Err(format!("{what} at byte {}", self.i))
        }
        fn eat(&mut self, lit: &str) -> bool {
            if self.s[self.i..].starts_with(lit.as_bytes()) {
                self.i += lit.len();
                true
            } else {
                false
            }
        }
        fn value(&mut self, depth: usize) -> Result<Value, String> {
            if depth > 128 {
                return self.err("nested too deeply");
            }
            match self.s.get(self.i) {
                None => self.err("expecting a value"),
                Some(b'{') => {
                    self.i += 1;
                    let mut m: Vec<(String, Value)> = Vec::new();
                    self.ws();
                    if self.eat("}") {
                        return Ok(Value::Object(m));
                    }
                    loop {
                        self.ws();
                        if self.s.get(self.i) != Some(&b'"') {
                            return self.err("expecting a property name");
                        }
                        let k = self.string()?;
                        self.ws();
                        if !self.eat(":") {
                            return self.err("expecting ':'");
                        }
                        self.ws();
                        let v = self.value(depth + 1)?;
                        match m.iter_mut().find(|(key, _)| *key == k) {
                            Some(slot) => slot.1 = v,
                            None => m.push((k, v)),
                        }
                        self.ws();
                        if self.eat(",") {
                            continue;
                        }
                        if self.eat("}") {
                            return Ok(Value::Object(m));
                        }
                        return self.err("expecting ',' or '}'");
                    }
                }
                Some(b'[') => {
                    self.i += 1;
                    let mut a = Vec::new();
                    self.ws();
                    if self.eat("]") {
                        return Ok(Value::Array(a));
                    }
                    loop {
                        self.ws();
                        a.push(self.value(depth + 1)?);
                        self.ws();
                        if self.eat(",") {
                            continue;
                        }
                        if self.eat("]") {
                            return Ok(Value::Array(a));
                        }
                        return self.err("expecting ',' or ']'");
                    }
                }
                Some(b'"') => Ok(Value::Str(self.string()?)),
                Some(b't') if self.eat("true") => Ok(Value::Bool(true)),
                Some(b'f') if self.eat("false") => Ok(Value::Bool(false)),
                Some(b'n') if self.eat("null") => Ok(Value::Null),
                Some(b'-' | b'0'..=b'9') => self.number(),
                Some(_) => self.err("expecting a value"),
            }
        }
        fn number(&mut self) -> Result<Value, String> {
            let start = self.i;
            if self.s[self.i] == b'-' {
                self.i += 1;
            }
            let digits = self.i;
            while self.i < self.s.len() && self.s[self.i].is_ascii_digit() {
                self.i += 1;
            }
            let n = self.i - digits;
            if n == 0 || (n > 1 && self.s[digits] == b'0') {
                return self.err("bad number");
            }
            if matches!(self.s.get(self.i), Some(b'.' | b'e' | b'E')) {
                return self.err("only integers are accepted");
            }
            let text = std::str::from_utf8(&self.s[start..self.i]).map_err(|e| e.to_string())?;
            text.parse::<i128>().map(Value::Int).map_err(|_| format!("number out of range at byte {start}"))
        }
        fn hex4(&mut self) -> Result<u32, String> {
            let h = self.s.get(self.i..self.i + 4).ok_or_else(|| format!("bad \\u escape at byte {}", self.i))?;
            let h = std::str::from_utf8(h).map_err(|e| e.to_string())?;
            let v = u32::from_str_radix(h, 16).map_err(|_| format!("bad \\u escape at byte {}", self.i))?;
            self.i += 4;
            Ok(v)
        }
        fn string(&mut self) -> Result<String, String> {
            self.i += 1; // the opening quote
            let mut out = String::new();
            loop {
                let start = self.i;
                while self.i < self.s.len() && !matches!(self.s[self.i], b'"' | b'\\') && self.s[self.i] >= 0x20 {
                    self.i += 1;
                }
                out.push_str(std::str::from_utf8(&self.s[start..self.i]).map_err(|e| e.to_string())?);
                match self.s.get(self.i) {
                    Some(b'"') => {
                        self.i += 1;
                        return Ok(out);
                    }
                    Some(b'\\') => {
                        self.i += 1;
                        let c = *self.s.get(self.i).ok_or("unterminated string")?;
                        self.i += 1;
                        match c {
                            b'"' => out.push('"'),
                            b'\\' => out.push('\\'),
                            b'/' => out.push('/'),
                            b'b' => out.push('\u{8}'),
                            b'f' => out.push('\u{c}'),
                            b'n' => out.push('\n'),
                            b'r' => out.push('\r'),
                            b't' => out.push('\t'),
                            b'u' => {
                                let hi = self.hex4()?;
                                let cp = if (0xd800..0xdc00).contains(&hi) && self.eat("\\u") {
                                    let lo = self.hex4()?;
                                    if !(0xdc00..0xe000).contains(&lo) {
                                        return self.err("lone surrogate");
                                    }
                                    0x10000 + ((hi - 0xd800) << 10) + (lo - 0xdc00)
                                } else {
                                    hi
                                };
                                out.push(char::from_u32(cp).ok_or_else(|| format!("lone surrogate at byte {}", self.i))?);
                            }
                            _ => return self.err("bad escape"),
                        }
                    }
                    Some(_) => return self.err("control character in a string"),
                    None => return self.err("unterminated string"),
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::pyjson::{dumps, loads, Value};
    use super::*;
    use sha2::{Digest, Sha256};

    #[test]
    fn the_embedded_template_is_lezs_local_json() {
        assert_eq!(TEMPLATE.len(), 1942);
        let sum: String = Sha256::digest(TEMPLATE.as_bytes()).iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(sum, TEMPLATE_SHA256);
        // Python's json.dumps(json.loads(local.json), indent=4) is the file
        // itself bar the final newline: the printer matches on LEZ's own text.
        assert_eq!(dumps(&loads(TEMPLATE).unwrap(), 4) + "\n", TEMPLATE);
    }

    #[test]
    fn strings_print_as_python_ensure_ascii() {
        let v = Value::str("a\"b\\c\n\t\u{7f}é☃𝄞 ~");
        assert_eq!(dumps(&v, 2), r#""a\"b\\c\n\t\u007f\u00e9\u2603\ud834\udd1e ~""#);
        assert_eq!(loads(&dumps(&v, 2)).unwrap(), v);
        assert_eq!(dumps(&loads("[[], {}, [1]]").unwrap(), 2), "[\n  [],\n  {},\n  [\n    1\n  ]\n]");
    }

    #[test]
    fn duplicate_keys_keep_the_first_place_and_the_last_value() {
        let v = loads(r#"{"a": 1, "b": 2, "a": 3}"#).unwrap();
        assert_eq!(dumps(&v, 1), "{\n \"a\": 3,\n \"b\": 2\n}");
    }

    #[test]
    fn floats_and_junk_are_refused() {
        for bad in ["1.5", "1e3", "01", "NaN", "[1,]", "{\"a\" 1}", "\"\\ud800\"", "1 2"] {
            assert!(loads(bad).is_err(), "{bad}");
        }
        assert_eq!(loads("-0").unwrap(), Value::Int(0));
        assert_eq!(loads("18446744073709551615").unwrap(), Value::Int(u64::MAX as i128));
    }

    #[test]
    fn the_child_env_drops_sequencer_options_and_adds_cargo_bin() {
        let vars = vec![
            (OsString::from("PATH"), OsString::from("/usr/bin:/bin")),
            (OsString::from("SEQUENCER_GOSSIP_LISTEN_ADDR"), OsString::from("x")),
            (OsString::from("KEEP"), OsString::from("1")),
        ];
        let env = child_env_from(vars, Some(OsString::from("/h")));
        let get = |k: &str| env.iter().find(|(key, _)| key == k).map(|(_, v)| v.to_str().unwrap().to_owned());
        assert_eq!(get("PATH").as_deref(), Some("/usr/bin:/bin:/h/.cargo/bin"));
        assert_eq!(get("RUST_LOG").as_deref(), Some(DEFAULT_RUST_LOG));
        assert_eq!(get("KEEP").as_deref(), Some("1"));
        assert!(get("SEQUENCER_GOSSIP_LISTEN_ADDR").is_none());
        let env = child_env_from(vec![(OsString::from("RUST_LOG"), OsString::from("debug"))], Some(OsString::from("/h")));
        assert_eq!(env.iter().find(|(k, _)| k == "RUST_LOG").unwrap().1, "debug");
        assert_eq!(env.iter().find(|(k, _)| k == "PATH").unwrap().1, "/h/.cargo/bin");
    }

    #[test]
    fn resolve_follows_links_and_keeps_missing_parts() {
        let base = std::env::temp_dir().join(format!("xmr-lez-standalone-resolve-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(base.join("real/sub")).unwrap();
        std::os::unix::fs::symlink(base.join("real"), base.join("link")).unwrap();
        let canon = std::fs::canonicalize(&base).unwrap();
        assert_eq!(resolve_path(&base.join("link/sub")).unwrap(), canon.join("real/sub"));
        assert_eq!(resolve_path(&base.join("link/missing/../x")).unwrap(), canon.join("real/x"));
        assert_eq!(resolve_path(&base.join("./real//sub/")).unwrap(), canon.join("real/sub"));
        std::os::unix::fs::symlink(base.join("loop"), base.join("loop")).unwrap();
        assert!(resolve_path(&base.join("loop/x")).is_err());
        std::fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn the_timestamp_has_pythons_form() {
        let t = local_timestamp();
        let b = t.as_bytes();
        assert_eq!(t.len(), 24, "{t}");
        assert!(b[4] == b'-' && b[7] == b'-' && b[10] == b'T' && b[13] == b':' && b[16] == b':', "{t}");
        assert!(matches!(b[19], b'+' | b'-'), "{t}");
        let mut tm: libc::tm = unsafe { std::mem::zeroed() };
        tm.tm_year = 126;
        tm.tm_mon = 11;
        tm.tm_mday = 12;
        tm.tm_hour = 9;
        tm.tm_min = 5;
        tm.tm_sec = 7;
        tm.tm_gmtoff = -(3 * 3600 + 30 * 60);
        assert_eq!(format_tm(&tm), "2026-12-12T09:05:07-0330");
    }
}
