//! A sequencer home: `setup`, `wallet-config`, the port rules and the state
//! file (`lez/standalone/lez_standalone.py:102-121, 163-181, 265-313, 441-470`).
//!
//! Ports: the JSON-RPC server listens on 127.0.0.1:P and the ops server on
//! 127.0.0.1:P+1. A standard home's P and P+1 lie in 18800-18899. An app
//! home (`app_dev`: the app's dev and stagenet chains, kinds `app-dev` and
//! `app-stagenet`) records `"app_dev": true` and `"ports": [P, P+1]`; P and
//! P+1 then lie outside 18800-18899 (and in 1024-65535), and 18840-18849,
//! kept for the real LEZ deployments, are refused by name. Later commands on
//! an app home accept only the recorded pair ([`resolve_port`]).

use std::fs;
use std::io::Write as _;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use crate::pyjson::{self, Value};
use crate::{
    bin_dir, child_env, io_err, local_timestamp, path_str, refused, resolve_path, sequencer_bin, Error, APP_DEV_MAX,
    APP_DEV_MIN, CONFIG_FILE, EMBEDDED_TEMPLATE, FILE_MODE, DIR_MODE, FUNDING_PUBLIC_KEY, PORT_MAX, PORT_MIN, RESERVED_MAX,
    RESERVED_MIN, STATE_FILE, TEMPLATE, TEMPLATE_FILE, UMASK,
};

/// A standard home's rule: P and P+1 both in 18800-18899.
pub fn check_ports(port: i64) -> Result<(), Error> {
    if !(PORT_MIN <= port && port + 1 <= PORT_MAX) {
        return refused(format!("port {port}: the RPC port P and the ops port P+1 must both lie in {PORT_MIN}-{PORT_MAX}"));
    }
    Ok(())
}

/// An app home's rule (spec/APP-v1-alpha.md 9 (a)): P and P+1 both outside
/// 18800-18899, never in 18840-18849, and in 1024-65535.
pub fn check_app_dev_ports(port: i64) -> Result<(), Error> {
    let pair = [port, port + 1];
    if pair.iter().any(|p| (RESERVED_MIN..=RESERVED_MAX).contains(p)) {
        return refused(format!(
            "port {port}: {RESERVED_MIN}-{RESERVED_MAX} are kept for the real LEZ deployments (run/lez); an app-dev home never uses them"
        ));
    }
    if !(APP_DEV_MIN <= port && port + 1 <= APP_DEV_MAX) {
        return refused(format!("port {port}: the RPC port P and the ops port P+1 must both lie in {APP_DEV_MIN}-{APP_DEV_MAX}"));
    }
    if pair.iter().any(|p| (PORT_MIN..=PORT_MAX).contains(p)) {
        return refused(format!(
            "port {port}: an app-dev home's RPC port P and ops port P+1 must both lie outside {PORT_MIN}-{PORT_MAX} (the LEZ tools' range)"
        ));
    }
    Ok(())
}

/// `state.get("app_dev") is True`.
pub fn is_app_dev(state: &Value) -> bool {
    state.get("app_dev") == Some(&Value::Bool(true))
}

/// A public account's initial key as `wallet account new public` prints it:
/// `00` then 64 lowercase hex digits.
pub fn is_initial_key(key: &str) -> bool {
    key.len() == 66 && key.starts_with("00") && key.bytes().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}

/// `GenesisAction::SupplyAccount` to the public account with this initial
/// key, in the serde form of `local.json:21-30`.
pub fn genesis_supply_action(key: &str, balance: u64) -> Value {
    let obj = |k: &str, v: Value| Value::Object(vec![(k.to_owned(), v)]);
    obj(
        "supply_account",
        Value::Object(vec![
            ("recipient".into(), obj("identified", obj("key", Value::str(key)))),
            ("balance".into(), Value::Int(balance as i128)),
        ]),
    )
}

/// `<home>/lez_standalone.json`, which `home` must be (already resolved).
pub fn load_state(home: &Path) -> Result<Value, Error> {
    let path = home.join(STATE_FILE);
    if !path.is_file() {
        return refused(format!("{} was not set up by this script (no {STATE_FILE}); run setup first", home.display()));
    }
    let text = fs::read_to_string(&path).map_err(|e| io_err(&path, e))?;
    let v = pyjson::loads(&text).map_err(|e| Error::Refused(format!("{}: {e}", path.display())))?;
    if !matches!(v, Value::Object(_)) {
        return refused(format!("{}: not a JSON object", path.display()));
    }
    Ok(v)
}

fn state_port(state: &Value) -> Result<Option<i64>, Error> {
    match state.get("port") {
        None => Ok(None),
        Some(Value::Int(n)) => i64::try_from(*n).map(Some).map_err(|_| Error::Refused(format!("{STATE_FILE}: port {n} is out of range"))),
        Some(other) => refused(format!("{STATE_FILE}: port {} is not a number", other.py_repr())),
    }
}

/// The port a command on this home uses: `port`, else the recorded one. An
/// app home accepts only its recorded pair (checked again: a hand edit must
/// not reach 18840-18849 or 18800-18899); a standard home the standard rule.
pub fn resolve_port(port: Option<i64>, state: &Value) -> Result<i64, Error> {
    let recorded_port = state_port(state)?;
    let port = match (port, recorded_port) {
        (Some(p), _) | (None, Some(p)) => p,
        (None, None) => return refused(format!("{STATE_FILE} records no port")),
    };
    if is_app_dev(state) {
        let expected = Value::Array(match recorded_port {
            Some(p) => vec![Value::Int(p.into()), Value::Int((p + 1).into())],
            None => vec![Value::Null, Value::Int(1)],
        });
        let recorded = state.get("ports").cloned().unwrap_or(Value::Null);
        if recorded != expected || Some(port) != recorded_port {
            return refused(format!("port {port}: this app-dev home accepts only its recorded port pair {}", recorded.py_repr()));
        }
        check_app_dev_ports(port)?;
    } else {
        check_ports(port)?;
    }
    Ok(port)
}

/// `mkdir -p` with every created folder 0700 (the Python's umask 077).
pub fn create_private_dirs(dir: &Path) -> Result<(), Error> {
    fs::DirBuilder::new().recursive(true).mode(DIR_MODE).create(dir).map_err(|e| io_err(dir, e))
}

/// `path.write_text(text)` under umask 077: created 0600, else truncated
/// with its mode kept.
pub fn write_private(path: &Path, text: &str) -> Result<(), Error> {
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(FILE_MODE)
        .open(path)
        .map_err(|e| io_err(path, e))?;
    f.write_all(text.as_bytes()).map_err(|e| io_err(path, e))
}

/// `setup`'s options (the Python's `setup` arguments).
#[derive(Clone, Debug, Default)]
pub struct SetupOptions {
    /// The sequencer home (`--home`), resolved as the Python does.
    pub home: PathBuf,
    /// The RPC port P (`--port`); the ops port is P+1.
    pub port: u16,
    /// An app home (`--app-dev`): the app's dev or stagenet chain.
    pub app_dev: bool,
    /// `block_create_timeout`, e.g. `2s` (`--block-interval`; template: 15s).
    pub block_interval: Option<String>,
    /// `--genesis-key`: one supply to this initial key replaces local.json's
    /// four. Goes with `genesis_balance`.
    pub genesis_key: Option<String>,
    /// `--genesis-balance`: that supply's amount, 1 to 2^64-1.
    pub genesis_balance: Option<u64>,
    /// `--bin-dir`; else `$LEZ_BIN_DIR`, else `$TMPDIR/lez-standalone-d/target/release`.
    pub bin_dir: Option<PathBuf>,
}

/// What `setup` did.
#[derive(Clone, Debug)]
pub struct SetupDone {
    pub home: PathBuf,
    /// The `sequencer_service setup ...` command line it ran.
    pub command: Vec<String>,
    /// Its captured output.
    pub sequencer_stdout: Vec<u8>,
    pub sequencer_stderr: Vec<u8>,
    /// `lez_standalone.json` as written.
    pub state: Value,
    /// `{"home": ..., **state}`, printed with indent 2 (the Python's last output).
    pub summary: String,
}

impl SetupDone {
    /// What the Python prints on stdout around the sequencer's own output:
    /// `+ <command>` and the summary.
    pub fn transcript(&self) -> String {
        format!("+ {}\n{}\n", self.command.join(" "), self.summary)
    }
}

/// `lez_standalone.py setup`: checks the ports and options, writes
/// `<home>/local-template.json` from the embedded `local.json` (gossip off,
/// the ops server on 127.0.0.1:P+1, the optional block interval and genesis
/// supply), runs `sequencer_service setup <home> --config <template>
/// --funding-public-key <K> --create-channel` (umask 077, the
/// [`child_env`]), then writes `<home>/lez_standalone.json`.
///
/// Refusals before anything is created: the port rules, the genesis
/// options, and a home already set up. A missing `sequencer_service` is
/// found after the template is written, as in the Python.
pub fn setup(opts: &SetupOptions) -> Result<SetupDone, Error> {
    let home = resolve_path(&opts.home)?;
    let home_s = path_str(&home)?.to_owned();
    let port = i64::from(opts.port);
    if opts.app_dev {
        check_app_dev_ports(port)?;
    } else {
        check_ports(port)?;
    }
    if opts.genesis_key.is_none() != opts.genesis_balance.is_none() {
        return refused("--genesis-key and --genesis-balance go together");
    }
    if let (Some(key), Some(balance)) = (&opts.genesis_key, opts.genesis_balance) {
        if !is_initial_key(key) {
            return refused(
                "--genesis-key: expected a public account's initial key, the 66 lowercase hex digits `wallet account new public` prints after 'With initial key' (00, then 64 more)",
            );
        }
        if balance == 0 {
            return refused(format!("--genesis-balance: expected 1 to {} (a genesis supply is a u64 bridge deposit)", u64::MAX));
        }
    }
    if home.join(CONFIG_FILE).exists() {
        return refused(format!("{home_s} is already set up; stop it and remove the folder for a fresh chain"));
    }

    // Only what must change for ports, plus the optional block interval and genesis.
    let mut template = pyjson::loads(TEMPLATE).map_err(|e| Error::Io(format!("the embedded local.json: {e}")))?;
    template.remove("gossip"); // SequencerConfig.gossip: None disables gossip (config.rs:95-97)
    template.set("metrics_listen_address", Value::str(format!("127.0.0.1:{}", port + 1))); // default 0.0.0.0:9000
    if let Some(interval) = opts.block_interval.as_deref().filter(|s| !s.is_empty()) {
        template.set("block_create_timeout", Value::str(interval));
    }
    if let (Some(key), Some(balance)) = (&opts.genesis_key, opts.genesis_balance) {
        // local.json:20-53's four supplies become this one; LEZ's published
        // test accounts stay funded by the pre-genesis state (README.md).
        let genesis = template.get_mut("genesis").ok_or_else(|| Error::Io("the embedded local.json has no genesis".into()))?;
        genesis.set("actions", Value::Array(vec![genesis_supply_action(key, balance)]));
    }
    create_private_dirs(&home)?;
    let template_path = home.join(TEMPLATE_FILE);
    write_private(&template_path, &(pyjson::dumps(&template, 4) + "\n"))?;

    let bins = bin_dir(opts.bin_dir.as_deref())?;
    let seq = sequencer_bin(&bins)?;
    let command: Vec<String> = vec![
        path_str(&seq)?.to_owned(),
        "setup".into(),
        home_s.clone(),
        "--config".into(),
        path_str(&template_path)?.to_owned(),
        "--funding-public-key".into(),
        FUNDING_PUBLIC_KEY.into(),
        "--create-channel".into(),
    ];
    let mut cmd = Command::new(&command[0]);
    cmd.args(&command[1..]).env_clear().envs(child_env()).stdin(Stdio::null());
    // SAFETY: umask is async-signal-safe and touches only the child.
    unsafe {
        cmd.pre_exec(|| {
            libc::umask(UMASK);
            Ok(())
        });
    }
    let out = cmd.output().map_err(|e| Error::Io(format!("cannot run {}: {e}", command[0])))?;
    if !out.status.success() {
        // Python's returncode: the exit code, or minus the signal.
        let code = out.status.code().map(i64::from).or_else(|| out.status.signal().map(|s| -i64::from(s))).unwrap_or(-1);
        return Err(Error::SequencerSetup {
            message: format!("sequencer_service setup failed with {code}"),
            stdout: out.stdout,
            stderr: out.stderr,
        });
    }

    let block_create_timeout = template.get("block_create_timeout").cloned().unwrap_or(Value::Null);
    let mut state = Value::Object(vec![
        ("port".into(), Value::Int(port.into())),
        ("ops_port".into(), Value::Int((port + 1).into())),
        ("bin_dir".into(), Value::str(path_str(&bins)?)),
        ("lez_src".into(), Value::str(EMBEDDED_TEMPLATE)),
        ("block_create_timeout".into(), block_create_timeout),
        ("set_up_at".into(), Value::str(local_timestamp())),
    ]);
    if opts.app_dev {
        state.set("app_dev", Value::Bool(true));
        state.set("ports", Value::Array(vec![Value::Int(port.into()), Value::Int((port + 1).into())]));
    }
    if let (Some(key), Some(balance)) = (&opts.genesis_key, opts.genesis_balance) {
        state.set(
            "genesis_supply",
            Value::Object(vec![("key".into(), Value::str(key.as_str())), ("balance".into(), Value::Int(balance.into()))]),
        );
    }
    write_private(&home.join(STATE_FILE), &(pyjson::dumps(&state, 2) + "\n"))?;
    let mut summary = vec![("home".to_owned(), Value::str(home_s))];
    if let Value::Object(m) = &state {
        summary.extend(m.iter().cloned());
    }
    Ok(SetupDone {
        home,
        command,
        sequencer_stdout: out.stdout,
        sequencer_stderr: out.stderr,
        state,
        summary: pyjson::dumps(&Value::Object(summary), 2),
    })
}

/// Which sequencer a wallet config points at.
#[derive(Clone, Debug)]
pub enum WalletSequencer {
    /// `--port P`: a standard port (18800-18899).
    Port(u16),
    /// `--home H [--port P]`: the home's port, checked by its rule; an app
    /// home's recorded pair is accepted only this way.
    Home { home: PathBuf, port: Option<u16> },
}

/// `wallet-config`'s options.
#[derive(Clone, Debug)]
pub struct WalletConfigOptions {
    /// `--wallet-home`: the wallet's `LEE_WALLET_HOME_DIR`.
    pub wallet_home: PathBuf,
    pub sequencer: WalletSequencer,
    /// `seq_poll_timeout` (default `1s`).
    pub poll: String,
    /// `seq_tx_poll_max_blocks` (default 120: about two minutes at 1 s).
    pub poll_count: u64,
    /// Overwrite an existing `wallet_config.json`.
    pub force: bool,
}

impl WalletConfigOptions {
    pub fn new(wallet_home: impl Into<PathBuf>, sequencer: WalletSequencer) -> WalletConfigOptions {
        WalletConfigOptions { wallet_home: wallet_home.into(), sequencer, poll: "1s".into(), poll_count: 120, force: false }
    }
}

/// What `wallet-config` wrote.
#[derive(Clone, Debug)]
pub struct WalletConfigDone {
    pub wallet_home: PathBuf,
    pub port: i64,
    pub config: Value,
    /// `{"LEE_WALLET_HOME_DIR": ..., "wallet_config": ...}`, indent 2 (the Python's output).
    pub summary: String,
}

/// `lez_standalone.py wallet-config`: writes `<wallet home>/wallet_config.json`
/// before the wallet's first run (without it the wallet points itself at the
/// public testnet, `lez/wallet/src/config.rs:71-79`).
pub fn wallet_config(opts: &WalletConfigOptions) -> Result<WalletConfigDone, Error> {
    let port = match &opts.sequencer {
        WalletSequencer::Home { home, port } if !home.as_os_str().is_empty() => {
            let home = resolve_path(home)?;
            resolve_port(port.map(i64::from), &load_state(&home)?)?
        }
        WalletSequencer::Home { port: Some(p), .. } | WalletSequencer::Port(p) => {
            check_ports(i64::from(*p))?;
            i64::from(*p)
        }
        WalletSequencer::Home { port: None, .. } => return refused("give --port, or --home with the sequencer home"),
    };
    let home = resolve_path(&opts.wallet_home)?;
    let home_s = path_str(&home)?.to_owned();
    create_private_dirs(&home)?;
    let config = Value::Object(vec![
        ("sequencer".into(), Value::Object(vec![("sequencer_addr".into(), Value::str(format!("http://127.0.0.1:{port}")))])),
        ("seq_poll_timeout".into(), Value::str(opts.poll.as_str())),
        ("seq_tx_poll_max_blocks".into(), Value::Int(opts.poll_count.into())),
        ("seq_poll_max_retries".into(), Value::Int(10)),
        ("seq_block_poll_max_amount".into(), Value::Int(100)),
    ]);
    let path = home.join("wallet_config.json");
    if path.exists() && !opts.force {
        return refused(format!("{} exists (use --force to overwrite)", path.display()));
    }
    write_private(&path, &(pyjson::dumps(&config, 4) + "\n"))?;
    let summary = pyjson::dumps(
        &Value::Object(vec![("LEE_WALLET_HOME_DIR".into(), Value::str(home_s)), ("wallet_config".into(), config.clone())]),
        2,
    );
    Ok(WalletConfigDone { wallet_home: home, port, config, summary })
}

#[cfg(test)]
mod tests {
    //! The golden tests: `src/template/golden/*.golden` hold what
    //! `lez_standalone.py` printed and wrote for each case (made by
    //! `golden/make_golden.py` with a fake `sequencer_service`); each case's
    //! steps run here through [`setup`] and [`wallet_config`] and must give
    //! the same exit codes, output and files, byte for byte, with the same
    //! modes.
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    const FAKE_SEQUENCER: &str = include_str!("template/golden/fake_sequencer_service.sh");

    struct Step {
        args: Vec<String>,
        exit: String,
        stdout: String,
        stderr: String,
    }

    struct Golden {
        steps: Vec<Step>,
        tree: String,
        files: Vec<(String, String)>,
    }

    /// The blocks of a golden file: `== <header>` then the content up to the next `== ` line.
    fn blocks(text: &str) -> Vec<(String, String)> {
        let mut out: Vec<(String, String)> = Vec::new();
        for line in text.split_inclusive('\n') {
            if let Some(h) = line.strip_prefix("== ") {
                out.push((h.trim_end_matches('\n').to_owned(), String::new()));
            } else if let Some(last) = out.last_mut() {
                last.1.push_str(line);
            }
        }
        out
    }

    fn parse_golden(text: &str) -> Golden {
        let mut g = Golden { steps: Vec::new(), tree: String::new(), files: Vec::new() };
        for (h, body) in blocks(text) {
            if let Some(args) = h.strip_prefix("step ") {
                let v = pyjson::loads(args).unwrap();
                let Value::Array(a) = v else { panic!("step args") };
                let args = a.iter().map(|s| s.as_str().unwrap().to_owned()).collect();
                g.steps.push(Step { args, exit: String::new(), stdout: String::new(), stderr: String::new() });
            } else if let Some(code) = h.strip_prefix("exit ") {
                g.steps.last_mut().unwrap().exit = code.to_owned();
            } else if h == "stdout" {
                g.steps.last_mut().unwrap().stdout = body;
            } else if h == "stderr" {
                g.steps.last_mut().unwrap().stderr = body;
            } else if h == "tree" {
                g.tree = body;
            } else if let Some(name) = h.strip_prefix("file ") {
                g.files.push((name.to_owned(), body));
            } else if h == "end" {
            } else {
                panic!("unknown block {h}");
            }
        }
        g
    }

    struct Paths {
        base: String,
        bin: String,
        binfail: String,
        user_home: String,
    }

    impl Paths {
        fn fill(&self, s: &str) -> String {
            s.replace("@BINFAIL@", &self.binfail).replace("@BIN@", &self.bin).replace("@BASE@", &self.base)
        }
        /// The generator's masking: machine paths, the time and the template's origin.
        fn mask(&self, s: &str) -> String {
            let mut s = s.replace(&self.binfail, "@BINFAIL@").replace(&self.bin, "@BIN@").replace(&self.base, "@BASE@");
            s = s.replace(EMBEDDED_TEMPLATE, "@LEZ_SRC@");
            if !self.user_home.is_empty() {
                s = s.replace(&format!("{}/.cargo/bin", self.user_home), "@USERHOME@/.cargo/bin");
            }
            let key = "\"set_up_at\": \"";
            let mut out = String::new();
            let mut rest = s.as_str();
            while let Some(at) = rest.find(key) {
                out.push_str(&rest[..at + key.len()]);
                let after = &rest[at + key.len()..];
                let end = after.find('"').unwrap();
                out.push_str("@TIME@");
                rest = &after[end..];
            }
            out.push_str(rest);
            out
        }
    }

    /// One `lez_standalone.py` command line through the Rust port: (exit, stdout, stderr).
    fn run_step(args: &[String]) -> (String, String, String) {
        let mut it = args.iter().map(String::as_str).peekable();
        let mut bin_dir = None;
        if it.peek() == Some(&"--bin-dir") {
            it.next();
            bin_dir = Some(PathBuf::from(it.next().unwrap()));
        }
        let command = it.next().unwrap();
        let rest: Vec<&str> = it.collect();
        let flag = |name: &str| rest.iter().position(|a| *a == name).map(|i| rest[i + 1].to_owned());
        let switch = |name: &str| rest.contains(&name);
        let fail = |e: Error| ("1".to_owned(), String::new(), format!("error: {e}\n"));
        match command {
            "setup" => {
                let opts = SetupOptions {
                    home: PathBuf::from(flag("--home").unwrap()),
                    port: flag("--port").unwrap().parse().unwrap(),
                    app_dev: switch("--app-dev"),
                    block_interval: flag("--block-interval"),
                    genesis_key: flag("--genesis-key"),
                    genesis_balance: flag("--genesis-balance").map(|b| b.parse().unwrap()),
                    bin_dir,
                };
                match setup(&opts) {
                    Ok(done) => {
                        assert!(done.sequencer_stdout.is_empty() && done.sequencer_stderr.is_empty());
                        ("0".into(), done.transcript(), String::new())
                    }
                    Err(Error::SequencerSetup { message, .. }) => {
                        // The Python printed the command before it failed.
                        let home = resolve_path(&opts.home).unwrap();
                        let seq = crate::bin_dir(opts.bin_dir.as_deref()).unwrap().join("sequencer_service");
                        let line = format!(
                            "+ {} setup {} --config {} --funding-public-key {FUNDING_PUBLIC_KEY} --create-channel\n",
                            seq.display(),
                            home.display(),
                            home.join(TEMPLATE_FILE).display()
                        );
                        ("1".into(), line, format!("error: {message}\n"))
                    }
                    Err(e) => fail(e),
                }
            }
            "wallet-config" => {
                let port = flag("--port").map(|p| p.parse().unwrap());
                let sequencer = match flag("--home") {
                    Some(h) => WalletSequencer::Home { home: h.into(), port },
                    None => match port {
                        Some(p) => WalletSequencer::Port(p),
                        None => WalletSequencer::Home { home: PathBuf::new(), port: None },
                    },
                };
                let mut opts = WalletConfigOptions::new(flag("--wallet-home").unwrap(), sequencer);
                if let Some(p) = flag("--poll") {
                    opts.poll = p;
                }
                if let Some(n) = flag("--poll-count") {
                    opts.poll_count = n.parse().unwrap();
                }
                opts.force = switch("--force");
                match wallet_config(&opts) {
                    Ok(done) => ("0".into(), done.summary + "\n", String::new()),
                    Err(e) => fail(e),
                }
            }
            other => panic!("no such command {other}"),
        }
    }

    /// `<rel>/ <mode>` for folders and `<rel> <mode>` for files, sorted, and
    /// the files' contents.
    fn tree(base: &Path) -> (String, Vec<(String, String)>) {
        fn walk(dir: &Path, base: &Path, out: &mut Vec<(String, PathBuf, bool, u32)>) {
            for e in fs::read_dir(dir).unwrap() {
                let p = e.unwrap().path();
                let md = fs::symlink_metadata(&p).unwrap();
                let rel = p.strip_prefix(base).unwrap().to_str().unwrap().to_owned();
                let mode = md.permissions().mode() & 0o7777;
                out.push((rel, p.clone(), md.is_dir(), mode));
                if md.is_dir() {
                    walk(&p, base, out);
                }
            }
        }
        let mut all = Vec::new();
        walk(base, base, &mut all);
        all.sort_by(|a, b| a.0.cmp(&b.0));
        let mut listing = String::new();
        let mut files = Vec::new();
        for (rel, p, is_dir, mode) in all {
            if is_dir {
                listing.push_str(&format!("{rel}/ {mode:o}\n"));
            } else {
                listing.push_str(&format!("{rel} {mode:o}\n"));
                files.push((rel, fs::read_to_string(&p).unwrap()));
            }
        }
        (listing, files)
    }

    fn write_script(path: &Path, text: &str) {
        fs::write(path, text).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
    }

    #[test]
    fn setup_and_wallet_config_match_the_python_goldens() {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/template/golden");
        let mut names: Vec<PathBuf> =
            fs::read_dir(&dir).unwrap().map(|e| e.unwrap().path()).filter(|p| p.extension().is_some_and(|x| x == "golden")).collect();
        names.sort();
        assert!(names.len() >= 20, "{} goldens", names.len());
        let root = std::env::temp_dir().join(format!("xmr-lez-standalone-golden-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("bin")).unwrap();
        fs::create_dir_all(root.join("binfail")).unwrap();
        fs::create_dir_all(root.join("cases")).unwrap();
        let root = fs::canonicalize(&root).unwrap();
        write_script(&root.join("bin/sequencer_service"), FAKE_SEQUENCER);
        write_script(&root.join("binfail/sequencer_service"), "#!/bin/sh\nexit 7\n");
        let mut failures = Vec::new();
        for path in &names {
            let case = path.file_stem().unwrap().to_str().unwrap();
            let golden = parse_golden(&fs::read_to_string(path).unwrap());
            let base = root.join("cases").join(case);
            fs::create_dir_all(&base).unwrap();
            let paths = Paths {
                base: base.to_str().unwrap().to_owned(),
                bin: root.join("bin").to_str().unwrap().to_owned(),
                binfail: root.join("binfail").to_str().unwrap().to_owned(),
                user_home: std::env::var("HOME").unwrap_or_default(),
            };
            for (i, step) in golden.steps.iter().enumerate() {
                let args: Vec<String> = step.args.iter().map(|a| paths.fill(a)).collect();
                let (exit, stdout, stderr) = run_step(&args);
                let got = (exit, paths.mask(&stdout), paths.mask(&stderr));
                let want = (step.exit.clone(), step.stdout.clone(), step.stderr.clone());
                if got != want {
                    failures.push(format!("{case} step {i}:\n got {got:?}\nwant {want:?}"));
                }
            }
            let (listing, files) = tree(&base);
            if paths.mask(&listing) != golden.tree {
                failures.push(format!("{case} tree:\n got {listing}\nwant {}", golden.tree));
            }
            let files: Vec<(String, String)> = files.into_iter().map(|(n, c)| (n, paths.mask(&c))).collect();
            if files != golden.files {
                failures.push(format!("{case} files:\n got {files:?}\nwant {:?}", golden.files));
            }
        }
        fs::remove_dir_all(&root).unwrap();
        assert!(failures.is_empty(), "{} mismatches:\n{}", failures.len(), failures.join("\n\n"));
    }

    /// With LEZ's real `sequencer_service` (`XMR_LEZ_REAL_BIN_DIR`, e.g. a
    /// copy of the prove build): `lez_standalone.py setup` and [`setup`] on
    /// two fresh homes give the same files and modes, and the same contents
    /// once the home path, the time and `lez_src` are masked; only what the
    /// sequencer draws fresh for each chain may differ (the genesis `salt` in
    /// `sequencer_config.json` and the `channel_signing_key`). Needs
    /// /usr/bin/python3; binds nothing.
    #[test]
    #[ignore = "needs XMR_LEZ_REAL_BIN_DIR and /usr/bin/python3"]
    fn a_real_setup_matches_the_python() {
        let bins = PathBuf::from(std::env::var_os("XMR_LEZ_REAL_BIN_DIR").expect("XMR_LEZ_REAL_BIN_DIR"));
        let root = std::env::temp_dir().join(format!("xmr-lez-standalone-real-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("py")).unwrap();
        fs::create_dir_all(root.join("rs")).unwrap();
        let root = fs::canonicalize(&root).unwrap();
        let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../lez/standalone/lez_standalone.py");
        let key = format!("00{}", "ab".repeat(32));
        for (port, app_dev) in [(19140u16, true), (18856, false)] {
            let tag = format!("{port}");
            let (py_home, rs_home) = (root.join("py").join(&tag), root.join("rs").join(&tag));
            let mut args = vec!["--port".to_owned(), tag.clone(), "--block-interval".into(), "2s".into()];
            args.extend(["--genesis-key".into(), key.clone(), "--genesis-balance".into(), "30000000000000".into()]);
            if app_dev {
                args.push("--app-dev".into());
            }
            let out = Command::new("/usr/bin/python3")
                .args(["-I", "-B"])
                .arg(&script)
                .arg("--bin-dir")
                .arg(&bins)
                .args(["setup", "--home"])
                .arg(&py_home)
                .args(&args)
                .output()
                .unwrap();
            assert!(out.status.success(), "python setup: {}", String::from_utf8_lossy(&out.stderr));
            let opts = SetupOptions {
                home: rs_home.clone(),
                port,
                app_dev,
                block_interval: Some("2s".into()),
                genesis_key: Some(key.clone()),
                genesis_balance: Some(30_000_000_000_000),
                bin_dir: Some(bins.clone()),
            };
            setup(&opts).unwrap();
            let (py_list, py_files) = tree_bytes(&py_home);
            let (rs_list, rs_files) = tree_bytes(&rs_home);
            assert_eq!(py_list, rs_list, "{tag}: files and modes");
            assert_eq!(py_files.len(), 5, "{tag}: {py_list}");
            for ((name, py), (_, rs)) in py_files.iter().zip(rs_files.iter()) {
                if name == "channel_signing_key" {
                    assert_eq!(py.len(), rs.len(), "{tag}: {name} length");
                    continue;
                }
                let norm = |b: &[u8], home: &Path| {
                    let mut s = String::from_utf8(b.to_vec()).unwrap().replace(home.to_str().unwrap(), "@HOME@");
                    // The time, and the genesis salt the sequencer draws fresh for each chain.
                    for key in ["\"set_up_at\": \"", "\"salt\": \""] {
                        if let Some(at) = s.find(key) {
                            let from = at + key.len();
                            let end = s[from..].find('"').unwrap() + from;
                            s.replace_range(from..end, "@MASKED@");
                        }
                    }
                    s.replace(EMBEDDED_TEMPLATE, "@LEZ_SRC@")
                        .replace(fs::canonicalize(Path::new(env!("CARGO_MANIFEST_DIR")).join("../../gate/lez-bench/lez-src")).unwrap_or_default().to_str().unwrap(), "@LEZ_SRC@")
                };
                assert_eq!(norm(py, &py_home), norm(rs, &rs_home), "{tag}: {name}");
            }
        }
        fs::remove_dir_all(&root).unwrap();
    }

    fn tree_bytes(base: &Path) -> (String, Vec<(String, Vec<u8>)>) {
        let (list, files) = tree_names(base);
        (list, files.into_iter().map(|n| (n.clone(), fs::read(base.join(&n)).unwrap())).collect())
    }

    fn tree_names(base: &Path) -> (String, Vec<String>) {
        let mut names: Vec<(String, u32, bool)> = fs::read_dir(base)
            .unwrap()
            .map(|e| {
                let p = e.unwrap().path();
                let md = fs::symlink_metadata(&p).unwrap();
                (p.file_name().unwrap().to_str().unwrap().to_owned(), md.permissions().mode() & 0o7777, md.is_dir())
            })
            .collect();
        names.sort();
        let list = names.iter().map(|(n, m, d)| format!("{n}{} {m:o}\n", if *d { "/" } else { "" })).collect();
        (list, names.into_iter().filter(|(_, _, d)| !d).map(|(n, _, _)| n).collect())
    }

    #[test]
    fn port_rules() {
        for p in [18800, 18840, 18897, 18898] {
            assert!(check_ports(p).is_ok(), "{p}");
        }
        for p in [18799, 18899, 19140, 0, -1] {
            assert!(check_ports(p).is_err(), "{p}");
        }
        for p in [1024, 18740, 18790, 18798, 18900, 19140, 65534] {
            assert!(check_app_dev_ports(p).is_ok(), "{p}");
        }
        for p in [1023, 18799, 18800, 18839, 18840, 18849, 18850, 18899, 65535] {
            assert!(check_app_dev_ports(p).is_err(), "{p}");
        }
        assert!(check_app_dev_ports(18839).unwrap_err().to_string().contains("kept for the real LEZ deployments"));
    }

    #[test]
    fn an_app_home_accepts_only_its_recorded_pair() {
        let state = pyjson::loads(r#"{"port": 19140, "app_dev": true, "ports": [19140, 19141]}"#).unwrap();
        assert_eq!(resolve_port(None, &state).unwrap(), 19140);
        assert_eq!(resolve_port(Some(19140), &state).unwrap(), 19140);
        let e = resolve_port(Some(19142), &state).unwrap_err().to_string();
        assert_eq!(e, "port 19142: this app-dev home accepts only its recorded port pair [19140, 19141]");
        // A hand edit to the reserved range is refused by the rule itself.
        let edited = pyjson::loads(r#"{"port": 18840, "app_dev": true, "ports": [18840, 18841]}"#).unwrap();
        assert!(resolve_port(None, &edited).unwrap_err().to_string().contains("18840-18849"));
        let missing = pyjson::loads(r#"{"port": 19140, "app_dev": true}"#).unwrap();
        assert!(resolve_port(None, &missing).unwrap_err().to_string().ends_with("pair None"));
        // "app_dev": 1 is not True: the standard rule applies.
        let not_true = pyjson::loads(r#"{"port": 18856, "app_dev": 1}"#).unwrap();
        assert_eq!(resolve_port(None, &not_true).unwrap(), 18856);
    }

    #[test]
    fn initial_keys() {
        let k = format!("00{}", "ab".repeat(32));
        assert!(is_initial_key(&k));
        assert!(!is_initial_key(&k.to_uppercase()));
        assert!(!is_initial_key(&format!("01{}", "ab".repeat(32))));
        assert!(!is_initial_key(&k[..65]));
    }
}
