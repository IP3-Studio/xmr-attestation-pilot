//! Small shared pieces: private files and folders, the clock, and the
//! scrubbing of text that leaves the pilot.

use std::fs;
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::Value;

pub fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// Create `path` (and parents) with mode 0700.
pub fn private_dir(path: &Path) -> Result<(), String> {
    fs::create_dir_all(path).map_err(|e| format!("{}: {e}", path.display()))?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o700)).map_err(|e| format!("{}: {e}", path.display()))
}

/// Write a file only this user can read, and make it durable.
pub fn write_private(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    f.set_permissions(fs::Permissions::from_mode(0o600)).map_err(|e| format!("{}: {e}", path.display()))?;
    f.write_all(bytes).and_then(|_| f.sync_all()).map_err(|e| format!("{}: {e}", path.display()))
}

/// Write JSON through a temporary file and a rename, so a reader (or a
/// crash) never sees half a file.
pub fn write_json_atomic(path: &Path, value: &Value) -> Result<(), String> {
    let tmp = path.with_extension("tmp");
    let text = serde_json::to_string_pretty(value).map_err(|e| e.to_string())?;
    write_private(&tmp, text.as_bytes())?;
    fs::rename(&tmp, path).map_err(|e| format!("{}: {e}", path.display()))
}

pub fn read_json(path: &Path) -> Result<Value, String> {
    let bytes = fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
    serde_json::from_slice(&bytes).map_err(|e| format!("{}: {e}", path.display()))
}

/// What must never leave the pilot: the data, alpha and home folders (each
/// replaced by a placeholder) and the user's login name.
#[derive(Debug, Clone, Default)]
pub struct Private {
    /// Longest first, so the data folder inside the home folder is named as
    /// the data folder.
    pub prefixes: Vec<(String, &'static str)>,
    /// Login names, replaced as whole words, ignoring ASCII case.
    pub names: Vec<String>,
}

/// Names too short, or too much part of the pilot's own vocabulary, to be
/// replaced as words: a user called "dev" must not turn every mode name into
/// a placeholder. Paths under such a home folder are still replaced.
const NOT_A_NAME: [&str; 12] =
    ["dev", "stagenet", "admin", "user", "test", "root", "observer", "pilot", "wallet", "data", "alpha", "home"];

impl Private {
    pub fn new(data: &Path, alpha: &Path, home: Option<&Path>, names: &[&str]) -> Private {
        let mut prefixes = vec![(clean(data), "<data>"), (clean(alpha), "<alpha>")];
        if let Some(home) = home.filter(|h| h.components().count() > 1) {
            prefixes.push((clean(home), "~"));
        }
        prefixes.retain(|(p, _)| p.len() > 1);
        prefixes.sort_by_key(|(p, _)| std::cmp::Reverse(p.len()));
        let mut v: Vec<String> = Vec::new();
        let home_name = home.and_then(|h| h.file_name()).map(|n| n.to_string_lossy().into_owned());
        for n in names.iter().map(|n| n.to_string()).chain(home_name) {
            let ok = n.chars().count() >= 3
                && n.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
                && !NOT_A_NAME.contains(&n.to_ascii_lowercase().as_str());
            if ok && !v.iter().any(|x| x.eq_ignore_ascii_case(&n)) {
                v.push(n);
            }
        }
        Private { prefixes, names: v }
    }
}

fn clean(p: &Path) -> String {
    let s = p.to_string_lossy();
    let t = s.trim_end_matches('/');
    if t.is_empty() { s.into_owned() } else { t.to_string() }
}

static PRIVATE: OnceLock<Private> = OnceLock::new();

/// Register the data and alpha folders, once, at start; the home folder and
/// the login name come from `HOME`, `USER` and `LOGNAME`.
pub fn set_private_paths(data: &Path, alpha: &Path) {
    let home = std::env::var_os("HOME").map(PathBuf::from);
    let names: Vec<String> = ["USER", "LOGNAME"].iter().filter_map(|k| std::env::var(k).ok()).collect();
    let names: Vec<&str> = names.iter().map(String::as_str).collect();
    let _ = PRIVATE.set(Private::new(data, alpha, home.as_deref(), &names));
}

fn is_base58(c: char) -> bool {
    c.is_ascii_alphanumeric() && !matches!(c, '0' | 'O' | 'I' | 'l')
}

/// A character that may continue a name or a path component.
fn word_char(c: char) -> bool {
    c.is_alphanumeric() || matches!(c, '_' | '-' | '.')
}

/// Replace `prefix` by `with` where it ends at a boundary: "/Users/al" must
/// not turn "/Users/alice" into "~ice" (the backend's `redactHome` rule).
fn replace_prefix(s: &str, prefix: &str, with: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut from = 0;
    while let Some(rel) = s[from..].find(prefix) {
        let at = from + rel;
        let end = at + prefix.len();
        let boundary = s[end..].chars().next().map_or(true, |c| !word_char(c));
        out.push_str(&s[from..at]);
        out.push_str(if boundary { with } else { prefix });
        from = end;
    }
    out.push_str(&s[from..]);
    out
}

/// Replace `name` as a whole word, ignoring ASCII case.
fn replace_word(s: &str, name: &str) -> String {
    let lower = s.to_ascii_lowercase();
    let needle = name.to_ascii_lowercase();
    let mut out = String::with_capacity(s.len());
    let mut from = 0;
    while let Some(rel) = lower[from..].find(&needle) {
        let at = from + rel;
        let end = at + needle.len();
        let before = s[..at].chars().next_back().map_or(true, |c| !c.is_alphanumeric() && c != '_');
        let after = s[end..].chars().next().map_or(true, |c| !c.is_alphanumeric() && c != '_');
        out.push_str(&s[from..at]);
        out.push_str(if before && after { "<user>" } else { &s[at..end] });
        from = end;
    }
    out.push_str(&s[from..]);
    out
}

/// Characters that may open an absolute path, besides the start of the
/// text (the backend's `opensPath`): white space, quotes, "=", ":", ",",
/// and opening brackets.
fn opens_path(c: char) -> bool {
    c.is_whitespace() || matches!(c, '"' | '\'' | '=' | '(' | '[' | '{' | '<' | ',' | '`' | ':')
}

/// Characters that end a path (the backend's `endsPath`).
fn ends_path(c: char) -> bool {
    c.is_whitespace() || matches!(c, '"' | '\'' | '`' | ')' | ']' | '}' | '>' | ',' | ';')
}

/// Every absolute path left becomes `<path>`, by the backend's own rule
/// (`basecamp/src/pilot_protocol.cpp`, `redactPaths`), so the pilot's text
/// and the backend's log agree: a path opens after white space, a quote,
/// "=", ":", ",", or a bracket, never inside a URL ("scheme://"), and runs
/// on across a space while the next word holds another "/" ("Application
/// Support/..."). A trailing full stop or colon stays.
fn redact_paths(s: &str) -> String {
    let c: Vec<char> = s.chars().collect();
    let n = c.len();
    let mut out = String::with_capacity(s.len());
    let mut i = 0;
    while i < n {
        let starts = c[i] == '/' && (i == 0 || opens_path(c[i - 1])) && i + 1 < n && !ends_path(c[i + 1]) && c[i + 1] != '/';
        if !starts {
            out.push(c[i]);
            i += 1;
            continue;
        }
        let mut end = i + 1;
        loop {
            while end < n && !ends_path(c[end]) {
                end += 1;
            }
            if end < n && c[end] == ' ' {
                let mut next = end + 1;
                let mut slash = false;
                while next < n && !ends_path(c[next]) {
                    slash |= c[next] == '/';
                    next += 1;
                }
                if slash && next > end + 1 {
                    end = next;
                    continue;
                }
            }
            break;
        }
        let mut keep = end;
        while keep > i + 1 && matches!(c[keep - 1], '.' | ':') {
            keep -= 1;
        }
        out.push_str("<path>");
        out.extend(&c[keep..end]);
        i = end;
    }
    out
}

/// Text that is about to go into state, a notice, an error reply or stderr:
/// the data, alpha and home folders become `<data>`, `<alpha>` and `~`;
/// every other absolute path becomes `<path>`; any `/Users/<name>` left
/// inside a word is cut to `/Users/…`; the login name becomes `<user>`;
/// anything that looks like a Monero address (90 or more Base58 characters
/// in a row) becomes `<address>`; control characters go; the length is
/// capped at 240 characters. Errors from the coordinator and the wallets
/// name files under the data folder, and a wallet error could name an
/// address. Scrubbing twice changes nothing more.
pub fn scrub(text: &str) -> String {
    scrub_with(text, PRIVATE.get().unwrap_or(&Private::default()))
}

/// The most characters [`scrub`] keeps.
pub const SCRUB_CHARS: usize = 240;

/// The most characters of the one diag line that is exempt from
/// [`SCRUB_CHARS`]: the LEZ setup's per-attempt line, `LEZ setup: the
/// <mode> <command> attempt failed: <cause>` (0.2.1 design 6.3), so a long
/// cause reaches the log whole. Still scrubbed.
pub const LONG_DIAG_CHARS: usize = 2_000;

/// [`scrub_with`] with an explicit [`Private`] (tests; `scrub` uses the one
/// [`set_private_paths`] registered).
pub fn scrub_with(text: &str, private: &Private) -> String {
    scrub_capped(text, private, SCRUB_CHARS)
}

/// [`scrub_with`], capped at `cap` characters instead of [`SCRUB_CHARS`].
pub fn scrub_capped(text: &str, private: &Private, cap: usize) -> String {
    let mut s = text.to_string();
    for (p, name) in &private.prefixes {
        s = replace_prefix(&s, p, name);
    }
    s = redact_paths(&s);
    // Any user's folder left inside a word ("x/Users/bob").
    let mut from = 0;
    while let Some(rel) = s[from..].find("/Users/") {
        let start = from + rel + "/Users/".len();
        let rest = &s[start..];
        let end = rest.find(['/', ' ', '"', '\'', ':', '\n']).unwrap_or(rest.len());
        if end == 0 || &rest[..end] == "…" {
            from = start;
            continue;
        }
        s = format!("{}…{}", &s[..start], &rest[end..]);
        from = start + "…".len();
    }
    for n in &private.names {
        s = replace_word(&s, n);
    }
    let mut out = String::with_capacity(s.len());
    let mut run = String::new();
    for c in s.chars() {
        if is_base58(c) {
            run.push(c);
            continue;
        }
        out.push_str(if run.chars().count() >= 90 { "<address>" } else { &run });
        run.clear();
        if !c.is_control() {
            out.push(c);
        }
    }
    out.push_str(if run.chars().count() >= 90 { "<address>" } else { &run });
    if out.chars().count() > cap {
        out = out.chars().take(cap.saturating_sub(1)).collect::<String>() + "…";
    }
    out
}

/// The line [`diag!`] writes to stderr for `text`: scrubbed, one line, at
/// most [`SCRUB_CHARS`] characters of text.
pub fn diag_line(text: &str) -> String {
    diag_line_capped(text, SCRUB_CHARS)
}

/// [`diag_line`] capped at `cap` characters of text (the LEZ setup's
/// per-attempt line, `lez_setup::attempt_line`).
pub fn diag_line_capped(text: &str, cap: usize) -> String {
    format!("xmr-pilot: {}\n", scrub_capped(text, PRIVATE.get().unwrap_or(&Private::default()), cap))
}

/// One diagnostic line on stderr, scrubbed. Never pass a secret here.
#[macro_export]
macro_rules! diag {
    ($($arg:tt)*) => {{
        let line = $crate::util::diag_line(&format!($($arg)*));
        let _ = std::io::Write::write_all(&mut std::io::stderr().lock(), line.as_bytes());
    }};
}

#[cfg(test)]
mod tests {
    use super::*;

    const ADDR: &str = "4AdUndXHHZ6cfufTMvppY6JwXNouMBzSkbLYfpAV5Usx3skxNgYeYTRj5UzqtReoS44qo9mtmXCqY45DJ852K5Jv2684Rge";

    fn private() -> Private {
        Private::new(
            Path::new("/Users/someone/Library/Application Support/x/data"),
            Path::new("/Users/someone/alpha"),
            Some(Path::new("/Users/someone")),
            &["someone", "dev"],
        )
    }

    fn s(text: &str) -> String {
        scrub_with(text, &private())
    }

    /// No absolute path, user name or address survives, and nothing that
    /// was scrubbed changes on a second pass.
    pub(crate) fn assert_clean(out: &str) {
        assert!(!out.contains("someone") && !out.contains("Someone"), "{out}");
        assert!(!out.contains("/Users/") || out.contains("/Users/…"), "{out}");
        for root in ["/private/", "/var/", "/tmp/", "/nix/", "/Volumes/", "/home/", "/opt/"] {
            assert!(!out.contains(root), "{root} in {out}");
        }
        assert!(!out.contains(&ADDR[..40]), "{out}");
        assert!(!out.chars().any(char::is_control), "{out}");
        assert!(out.chars().count() <= 240);
    }

    #[test]
    fn scrub_removes_paths_addresses_and_controls() {
        let out = s(&format!(
            "/Users/someone/Library/Application Support/x/data/dev/coordinator/secrets/a.json: mode must be 0600; pay {ADDR}\n/Users/other/f"
        ));
        assert_eq!(out, "<data>/dev/coordinator/secrets/a.json: mode must be 0600; pay <address><path>");
        assert_eq!(s("/Users/someone/alpha/target/release/xmr-observer"), "<alpha>/target/release/xmr-observer");
        assert_eq!(s("see /Users/someone/.cargo/bin/cargo."), "see ~/.cargo/bin/cargo.");
        // "/Users/someone" must not eat "/Users/someone2".
        assert_eq!(s("/Users/someone2/x"), "<path>");
        // A txid (64 hex) and a LEZ account (base58, 44) are public and stay.
        let txid = "ab".repeat(32);
        assert_eq!(s(&txid), txid);
        let acct = "9xQeWvG816bUx9EPjHmaT23yvVM2ZWbrrpZb9PusVFin";
        assert_eq!(s(acct), acct);
        assert!(s(&"x".repeat(500)).chars().count() <= 240);
    }

    #[test]
    fn scrub_other_paths_like_the_backend() {
        assert_eq!(s("open /var/folders/ab/T/x.json: denied"), "open <path>: denied");
        assert_eq!(s("cwd=/private/tmp/xmr"), "cwd=<path>");
        assert_eq!(s("(\"/nix/store/abc-wallet/bin/wallet\")"), "(\"<path>\")");
        assert_eq!(s("ran /opt/a b/c/d now"), "ran <path> now");
        // URLs and relative paths stay.
        assert_eq!(s("GET https://127.0.0.1:18721/v1/health failed"), "GET https://127.0.0.1:18721/v1/health failed");
        assert_eq!(s("coordinator/agreements/x.json"), "coordinator/agreements/x.json");
        assert_eq!(s("x/Users/bob/y"), "x/Users/…/y");
    }

    #[test]
    fn scrub_the_user_name_as_a_word() {
        assert_eq!(s("owned by someone, not SOMEONE-else"), "owned by <user>, not <user>-else");
        assert_eq!(s("someones"), "someones");
        // A name that is a pilot word is not replaced as a word.
        assert_eq!(s("dev mode"), "dev mode");
        let p = Private::new(Path::new("/d"), Path::new("/a"), Some(Path::new("/Users/jo")), &["jo"]);
        assert!(p.names.is_empty(), "too short: {:?}", p.names);
    }

    #[test]
    fn scrub_is_idempotent_and_stderr_is_scrubbed() {
        for t in [
            format!("/Users/someone/alpha/x: {ADDR} /tmp/y\u{7}"),
            "fine text".to_string(),
            format!("{} /Users/someone/z", "w".repeat(300)),
        ] {
            let once = s(&t);
            assert_clean(&once);
            assert_eq!(s(&once), once);
        }
        // diag! writes diag_line; with nothing registered globally, generic
        // paths and addresses still go.
        let line = diag_line(&format!("wallet failed at /Users/someone/w: {ADDR}\nnext"));
        assert!(line.starts_with("xmr-pilot: ") && line.ends_with('\n'));
        assert_eq!(line.matches('\n').count(), 1, "{line:?}");
        assert!(!line.contains("/Users/someone") && !line.contains(&ADDR[..40]), "{line}");
    }

    /// 0.2.1 design 6.3: the long cap keeps 2,000 characters, still
    /// scrubbed; every other line keeps 240.
    #[test]
    fn the_long_diag_cap() {
        // Words, not one run of Base58 letters (that would be an address).
        let words = |n: usize| "cause ".repeat(n / 6);
        let text = format!("{} /Users/someone/w {ADDR}", words(1_000));
        let long = scrub_capped(&text, &private(), LONG_DIAG_CHARS);
        assert_eq!(long, format!("{} ~/w <address>", words(1_000)));
        assert_eq!(s(&text).chars().count(), SCRUB_CHARS);
        let huge = scrub_capped(&words(5_000), &private(), LONG_DIAG_CHARS);
        assert_eq!(huge.chars().count(), LONG_DIAG_CHARS);
        assert!(huge.ends_with('…'));
        // diag_line_capped: one line; diag_line: 240.
        let line = diag_line_capped(&format!("{}\n{}", words(1_500), words(100)), LONG_DIAG_CHARS);
        assert_eq!(line, format!("xmr-pilot: {}{}\n", words(1_500), words(100)));
        assert_eq!(diag_line(&words(1_500)).chars().count(), "xmr-pilot: \n".len() + SCRUB_CHARS);
    }
}
