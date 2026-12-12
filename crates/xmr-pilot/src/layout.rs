//! Where things live and which ports they use (`APP` section 3), and the
//! stagenet nodes (`scripts/phase_c_stagenet.py`).
//!
//! ```text
//! <data>/                      the backend's instance folder, 0700
//!   pilot.lock                 held by the running xmr-pilot
//!   dev/                       one folder per mode, 0700
//!     pilot-state.json         this program's non-secret state
//!     setup.json               the deployment, API pins (and node pins)
//!     chain/                   monerod --regtest data (dev)
//!     payer/                   the payer wallet (dev)
//!     wallet-rpc.pid           the payer's (or funder's) wallet RPC
//!     secrets/                 payer.password, the wallet RPC's log
//!     observers/observer-N/    each observer's data folder
//!     coordinator/             the coordinator's data folder
//!   stagenet/                  the same, without chain/ and payer/
//! ```
//!
//! The stagenet funder is the alpha's own wallet, `alpha/run/wallets/funder`
//! with its password in `alpha/run/secrets/funder.password`.
//!
//! Phase E (P01, 11 December, `APP` draft 3 section 3): the port base B
//! (`XMR_PILOT_PORT_BASE`) and its refused overlaps, the block probe list,
//! the test-base and stagenet refusals, `XMR_PILOT_PROGRAMS`, the LEZ
//! programs, and `cargo` resolved without `PATH`. Added beside the salvaged
//! API, which keeps its signatures (`Ports::of` is `Ports::at` the default
//! base).

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use crate::protocol::Mode;

pub const MONERO_DIR: &str = "tools/monero-aarch64-apple-darwin11-v0.18.5.5";
/// The `app_id` every agreement carries, as in the phase C scripts.
pub const APP_ID: &str = "xmr-attestation-pilot-alpha";
/// Confirmations required (K).
pub const K: u32 = 10;
pub const THRESHOLD: u8 = 3;
pub const OBSERVERS: usize = 5;
/// The chain height dev setup mines to: coinbase outputs unlock after 60
/// blocks, so this leaves about fifty spendable outputs for the payer.
pub const DEV_MATURE_HEIGHT: u64 = 110;

/// The default folder of the five release programs, below the alpha folder.
pub const RELEASE_DIR: &str = "target/release";
/// LEZ's `sequencer_service` and `wallet`: stagenet's deployment `bin_dir`,
/// and dev's default (`XMR_LEZ_BIN_DIR` replaces it for dev).
pub const LEZ_BIN_DIR: &str = "run/lez/bin";
pub const LEZ_STANDALONE: &str = "lez/standalone/lez_standalone.py";
pub const BUILD_SH: &str = "lez/programs/build.sh";
pub const CARGO_HOME_DIR: &str = ".cargo-home";
/// `lez_standalone.py` runs as `/usr/bin/python3 -I` (`APP` section 3).
pub const PYTHON3: &str = "/usr/bin/python3";
/// The RISC Zero files `lez/programs/build.sh` checks, below the home
/// folder: the toolchain's `cargo` and `rustc`, and the C compiler.
pub const RISC0_FILES: [&str; 3] = [
    ".risc0/toolchains/v1.94.1-rust-aarch64-apple-darwin/bin/cargo",
    ".risc0/toolchains/v1.94.1-rust-aarch64-apple-darwin/bin/rustc",
    ".risc0/cpp/bin/riscv32-unknown-elf-gcc",
];
/// `PATH` as launchd gives it to an app started from the Dock.
pub const LAUNCHD_PATH: &str = "/usr/bin:/bin:/usr/sbin:/sbin";

/// `path` is an executable file.
pub fn is_executable(path: &Path) -> bool {
    std::fs::metadata(path).is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
}

/// The alpha's programs, in the alpha folder (`APP` section 3).
#[derive(Debug, Clone)]
pub struct Programs {
    pub observer: PathBuf,
    pub coordinator: PathBuf,
    pub monerod: PathBuf,
    pub wallet_rpc: PathBuf,
    /// The folder of the five release programs: `$XMR_PILOT_PROGRAMS`, else
    /// `<alpha>/target/release`.
    pub release: PathBuf,
    /// `release` came from `XMR_PILOT_PROGRAMS`.
    pub release_from_env: bool,
    pub pilot: PathBuf,
    pub relayer: PathBuf,
    pub admin: PathBuf,
    pub lez_standalone: PathBuf,
    pub build_sh: PathBuf,
    pub python3: PathBuf,
    /// Dev's LEZ bin folder: `$XMR_LEZ_BIN_DIR`, else `<alpha>/run/lez/bin`.
    pub lez_bin_dev: PathBuf,
    /// `lez_bin_dev` came from `XMR_LEZ_BIN_DIR`.
    pub lez_bin_dev_from_env: bool,
    /// Stagenet's LEZ bin folder, the deployment's `bin_dir`
    /// (`<alpha>/run/lez/bin`); `XMR_LEZ_BIN_DIR` never moves it.
    pub lez_bin_stagenet: PathBuf,
}

impl Programs {
    /// The defaults, with no environment override.
    pub fn in_alpha(alpha: &Path) -> Programs {
        Programs::with_dirs(alpha, None, None)
    }

    /// The defaults, with `XMR_PILOT_PROGRAMS` and `XMR_LEZ_BIN_DIR` from
    /// the environment when they are set and not empty.
    pub fn from_env(alpha: &Path) -> Programs {
        let var = |k: &str| std::env::var_os(k).filter(|v| !v.is_empty()).map(PathBuf::from);
        Programs::with_dirs(alpha, var("XMR_PILOT_PROGRAMS"), var("XMR_LEZ_BIN_DIR"))
    }

    /// `programs` replaces `<alpha>/target/release` for all five release
    /// programs; `lez_bin` replaces dev's `<alpha>/run/lez/bin`.
    pub fn with_dirs(alpha: &Path, programs: Option<PathBuf>, lez_bin: Option<PathBuf>) -> Programs {
        let release_from_env = programs.is_some();
        let release = programs.unwrap_or_else(|| alpha.join(RELEASE_DIR));
        let lez_bin_dev_from_env = lez_bin.is_some();
        let lez_bin_dev = lez_bin.unwrap_or_else(|| alpha.join(LEZ_BIN_DIR));
        let monero = alpha.join(MONERO_DIR);
        Programs {
            observer: release.join("xmr-observer"),
            coordinator: release.join("xmr-coordinator"),
            monerod: monero.join("monerod"),
            wallet_rpc: monero.join("monero-wallet-rpc"),
            pilot: release.join("xmr-pilot"),
            relayer: release.join("xmr-lez-relayer"),
            admin: release.join("xmr-lez-admin"),
            release,
            release_from_env,
            lez_standalone: alpha.join(LEZ_STANDALONE),
            build_sh: alpha.join(BUILD_SH),
            python3: PathBuf::from(PYTHON3),
            lez_bin_dev,
            lez_bin_dev_from_env,
            lez_bin_stagenet: alpha.join(LEZ_BIN_DIR),
        }
    }

    /// Every program of the salvaged Monero stack is an executable file.
    pub fn all_present(&self) -> bool {
        [&self.observer, &self.coordinator, &self.monerod, &self.wallet_rpc].iter().all(|p| is_executable(p))
    }

    /// The mode's LEZ bin folder.
    pub fn lez_bin(&self, mode: Mode) -> &Path {
        match mode {
            Mode::Dev => &self.lez_bin_dev,
            Mode::Stagenet => &self.lez_bin_stagenet,
        }
    }

    /// LEZ's `sequencer_service` for the mode.
    pub fn sequencer_service(&self, mode: Mode) -> PathBuf {
        self.lez_bin(mode).join("sequencer_service")
    }

    /// LEZ's `wallet` for the mode.
    pub fn lez_wallet(&self, mode: Mode) -> PathBuf {
        self.lez_bin(mode).join("wallet")
    }

    /// The programs a mode needs, each with the name `missing` gives it.
    /// Dev also needs build.sh, `.cargo-home` and the toolchain (see
    /// [`Toolchain`]), which [`Programs::missing`] adds.
    pub fn needed(&self, mode: Mode) -> Vec<(PathBuf, String)> {
        let rel = |dir: &str, name: &str| format!("{dir}/{name}");
        let release_name = |name: &str| {
            if self.release_from_env {
                rel("$XMR_PILOT_PROGRAMS", name)
            } else {
                rel(RELEASE_DIR, name)
            }
        };
        let lez_bin_name = |name: &str| {
            if mode == Mode::Dev && self.lez_bin_dev_from_env {
                rel("$XMR_LEZ_BIN_DIR", name)
            } else {
                rel(LEZ_BIN_DIR, name)
            }
        };
        let mut v = vec![
            (self.observer.clone(), release_name("xmr-observer")),
            (self.coordinator.clone(), release_name("xmr-coordinator")),
            (self.relayer.clone(), release_name("xmr-lez-relayer")),
            (self.admin.clone(), release_name("xmr-lez-admin")),
        ];
        if mode == Mode::Dev {
            v.push((self.monerod.clone(), rel(MONERO_DIR, "monerod")));
        }
        v.push((self.wallet_rpc.clone(), rel(MONERO_DIR, "monero-wallet-rpc")));
        v.push((self.lez_standalone.clone(), LEZ_STANDALONE.to_string()));
        v.push((self.sequencer_service(mode), lez_bin_name("sequencer_service")));
        v.push((self.lez_wallet(mode), lez_bin_name("wallet")));
        if mode == Mode::Dev {
            v.push((self.build_sh.clone(), BUILD_SH.to_string()));
        }
        v
    }

    /// What the mode needs and does not find, named relative to the alpha
    /// folder (`$XMR_PILOT_PROGRAMS/…`, `$XMR_LEZ_BIN_DIR/…` and `~/…` for
    /// the overrides and the home folder): never an absolute path. Scripts
    /// must exist; programs must be executable. Dev adds `.cargo-home`,
    /// `cargo` and the RISC Zero files (`toolchain`, from
    /// [`Toolchain::resolve`]).
    pub fn missing(&self, alpha: &Path, mode: Mode, toolchain: Option<&Toolchain>) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        for (path, name) in self.needed(mode) {
            let script = path == self.lez_standalone || path == self.build_sh;
            let ok = if script { path.is_file() } else { is_executable(&path) };
            if !ok {
                out.push(name);
            }
        }
        if !is_executable(&self.python3) {
            out.push(PYTHON3.to_string());
        }
        if mode == Mode::Dev {
            if !alpha.join(CARGO_HOME_DIR).is_dir() {
                out.push(CARGO_HOME_DIR.to_string());
            }
            if let Some(t) = toolchain {
                out.extend(t.missing.iter().cloned());
            }
        }
        out
    }
}

/// `cargo` and the RISC Zero files for dev's `build-programs`, resolved
/// without `PATH`: an app started from the Dock has launchd's `PATH`
/// ([`LAUNCHD_PATH`]), without `~/.cargo/bin` (`APP` section 3, M4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Toolchain {
    /// `$CARGO`, else `~/.cargo/bin/cargo`, when it is an executable file.
    pub cargo: Option<PathBuf>,
    /// The RISC Zero files build.sh checks, below the home folder.
    pub risc0: Vec<PathBuf>,
    /// What is missing: `cargo ($CARGO)`, `~/.cargo/bin/cargo`, or a
    /// `~/.risc0/…` file. Never an absolute path.
    pub missing: Vec<String>,
}

impl Toolchain {
    /// From the process environment.
    pub fn from_env() -> Toolchain {
        Toolchain::resolve(|k| std::env::var_os(k))
    }

    /// `env` looks up a variable (only `CARGO` and `HOME` are read; `PATH`
    /// never is).
    pub fn resolve(env: impl Fn(&str) -> Option<std::ffi::OsString>) -> Toolchain {
        let home = env("HOME").filter(|h| !h.is_empty()).map(PathBuf::from).filter(|h| h.is_absolute());
        let mut missing = Vec::new();
        let cargo = match env("CARGO").filter(|c| !c.is_empty()).map(PathBuf::from) {
            Some(c) => {
                if c.is_absolute() && is_executable(&c) {
                    Some(c)
                } else {
                    missing.push("cargo ($CARGO)".to_string());
                    None
                }
            }
            None => match home.as_ref().map(|h| h.join(".cargo/bin/cargo")) {
                Some(c) if is_executable(&c) => Some(c),
                _ => {
                    missing.push("~/.cargo/bin/cargo".to_string());
                    None
                }
            },
        };
        let mut risc0 = Vec::new();
        for f in RISC0_FILES {
            match home.as_ref().map(|h| h.join(f)) {
                Some(p) if is_executable(&p) => risc0.push(p),
                _ => missing.push(format!("~/{f}")),
            }
        }
        Toolchain { cargo, risc0, missing }
    }

    /// The `PATH` the admin tool runs with: the resolved `cargo`'s folder
    /// first, then `path` (empty: [`LAUNCHD_PATH`]).
    pub fn admin_path(&self, path: &str) -> String {
        let rest = if path.is_empty() { LAUNCHD_PATH } else { path };
        match self.cargo.as_ref().and_then(|c| c.parent()).and_then(|d| d.to_str()) {
            Some(dir) => format!("{dir}:{rest}"),
            None => rest.to_string(),
        }
    }
}

/// The default port base, and the only one the app's own runs use.
pub const DEFAULT_BASE: u16 = 18700;
/// A base's block: B to B+99.
pub const BLOCK: u16 = 100;
/// The lowest and highest base (`APP` section 3).
pub const MIN_BASE: u16 = 1024;
pub const MAX_BASE: u16 = 65436;
/// Test bases: one 100-port block per test run.
pub const TEST_BASES: std::ops::RangeInclusive<u16> = 19000..=19999;

/// The ranges a base's block may not overlap: (first, last, whose).
pub const REFUSED: [(u16, u16, &str); 9] = [
    (18500, 18599, "the regtest harness"),
    (18661, 18688, "the stagenet scripts"),
    (18800, 18899, "the LEZ tools"),
    (38188, 38188, "the funder tool"),
    (47900, 47999, "the observers' socket tests"),
    (18080, 18083, "Monero's mainnet default ports"),
    (28080, 28083, "Monero's testnet default ports"),
    (38080, 38083, "Monero's stagenet default ports"),
    // 18840-18849 lie inside the LEZ tools' range; named again so that the
    // refusal names the real LEZ deployments.
    (18840, 18849, "the real LEZ deployments"),
];

/// Checks a base: 1024 to 65436, and its block clear of [`REFUSED`].
pub fn check_base(base: u16) -> Result<(), String> {
    if !(MIN_BASE..=MAX_BASE).contains(&base) {
        return Err(format!("port base {base} is outside 1024-65436"));
    }
    let (lo, hi) = (u32::from(base), u32::from(base) + u32::from(BLOCK) - 1);
    // The most specific range first (the real deployments within the LEZ
    // tools' range).
    let mut hits: Vec<&(u16, u16, &str)> =
        REFUSED.iter().filter(|(a, b, _)| u32::from(*a) <= hi && lo <= u32::from(*b)).collect();
    hits.sort_by_key(|(a, b, _)| b - a);
    match hits.first() {
        Some((a, b, whose)) => {
            let range = if a == b { a.to_string() } else { format!("{a}-{b}") };
            Err(format!("port base {base}: its block {lo}-{hi} overlaps {range}, {whose}"))
        }
        None => Ok(()),
    }
}

/// `XMR_PILOT_PORT_BASE` (unset or empty: 18700): a decimal, checked by
/// [`check_base`].
pub fn parse_base(value: Option<&str>) -> Result<u16, String> {
    let v = match value {
        None => return Ok(DEFAULT_BASE),
        Some(v) if v.is_empty() => return Ok(DEFAULT_BASE),
        Some(v) => v,
    };
    if v.len() > 5 || !v.bytes().all(|c| c.is_ascii_digit()) {
        return Err("XMR_PILOT_PORT_BASE must be a decimal from 1024 to 65436".to_string());
    }
    let base: u32 = v.parse().map_err(|_| "XMR_PILOT_PORT_BASE must be a decimal from 1024 to 65436".to_string())?;
    let base = u16::try_from(base).map_err(|_| format!("port base {base} is outside 1024-65436"))?;
    check_base(base)?;
    Ok(base)
}

/// The base from the process environment.
pub fn base_from_env() -> Result<u16, String> {
    let v = std::env::var("XMR_PILOT_PORT_BASE").ok();
    parse_base(v.as_deref())
}

/// The folders that count as temporary (`APP` section 3): `$TMPDIR`, `/tmp`,
/// `/private/tmp`, `/var/folders`, `/private/var/folders`, each also in its
/// canonical form.
pub fn temp_roots() -> Vec<PathBuf> {
    let mut v: Vec<PathBuf> = Vec::new();
    let mut add = |p: PathBuf| {
        if p.is_absolute() && p.parent().is_some() && !v.contains(&p) {
            v.push(p);
        }
    };
    let mut raw = vec![PathBuf::from("/tmp"), PathBuf::from("/private/tmp"), PathBuf::from("/var/folders"), PathBuf::from("/private/var/folders")];
    if let Some(t) = std::env::var_os("TMPDIR").filter(|t| !t.is_empty()) {
        raw.push(PathBuf::from(t));
    }
    raw.push(std::env::temp_dir());
    for p in raw {
        let p = normalize(&p);
        if let Ok(c) = p.canonicalize() {
            add(c);
        }
        add(p);
    }
    v
}

/// `path` made absolute (against the current folder) with `.` and `..`
/// removed, textually.
fn normalize(path: &Path) -> PathBuf {
    use std::path::Component;
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir().map(|d| d.join(path)).unwrap_or_else(|_| path.to_path_buf())
    };
    let mut out = PathBuf::new();
    for c in abs.components() {
        match c {
            Component::ParentDir => {
                out.pop();
            }
            Component::CurDir => {}
            other => out.push(other),
        }
    }
    out
}

/// `path` with its deepest existing ancestor canonicalized (symbolic links
/// resolved) and the rest appended.
fn resolve(path: &Path) -> PathBuf {
    let p = normalize(path);
    let mut head = p.clone();
    let mut tail: Vec<std::ffi::OsString> = Vec::new();
    loop {
        if let Ok(c) = head.canonicalize() {
            let mut r = c;
            for t in tail.iter().rev() {
                r.push(t);
            }
            return r;
        }
        match (head.file_name().map(|f| f.to_os_string()), head.parent().map(Path::to_path_buf)) {
            (Some(f), Some(parent)) => {
                tail.push(f);
                head = parent;
            }
            _ => return p,
        }
    }
}

fn strictly_under(path: &Path, roots: &[PathBuf]) -> bool {
    roots.iter().any(|r| path.starts_with(r) && path != r.as_path())
}

/// `path` lies in a temporary folder, as written or once resolved. Used to
/// refuse stagenet: either form is enough.
pub fn looks_temporary(path: &Path) -> bool {
    let roots = temp_roots();
    strictly_under(&normalize(path), &roots) || strictly_under(&resolve(path), &roots)
}

/// `path` lies in a temporary folder once resolved (symbolic links
/// followed). Used to allow a test base: only the real location counts.
pub fn is_temporary(path: &Path) -> bool {
    strictly_under(&resolve(path), &temp_roots())
}

/// The base and the data folder go together: a test base (19000-19999)
/// only with data in a temporary folder, so a stray `XMR_PILOT_PORT_BASE`
/// never becomes a real profile's recorded base (`APP` section 3, F9).
pub fn check_base_for_data(base: u16, data: &Path) -> Result<(), String> {
    check_base(base)?;
    if TEST_BASES.contains(&base) && !is_temporary(data) {
        return Err(format!("port base {base} is a test base, and the data folder is not a temporary folder"));
    }
    Ok(())
}

/// Stagenet only with the default base and data outside temporary folders
/// (`set_mode stagenet` and a stagenet `start`; `APP` section 3, F9).
pub fn check_stagenet(base: u16, data: &Path) -> Result<(), String> {
    if base != DEFAULT_BASE {
        return Err(format!("stagenet runs only with port base {DEFAULT_BASE}, not {base}"));
    }
    if looks_temporary(data) {
        return Err("stagenet does not run with a data folder in a temporary folder".to_string());
    }
    Ok(())
}

/// Every check of a mode's start that the layout decides: the base, the
/// base with the data folder, and stagenet's own.
pub fn check_mode_start(mode: Mode, base: u16, data: &Path) -> Result<(), String> {
    check_base_for_data(base, data)?;
    if mode == Mode::Stagenet {
        check_stagenet(base, data)?;
    }
    Ok(())
}

/// A mode records its base in `setup.json` at its first start, and never
/// starts with another (`APP` section 3).
pub fn check_recorded_base(recorded: Option<u16>, base: u16) -> Result<(), String> {
    match recorded {
        Some(r) if r != base => Err(format!("this mode was set up with port base {r}")),
        _ => Ok(()),
    }
}

/// A mode's ports: with the default base, dev 18700-18759 and stagenet
/// 18760-18799 (`APP` section 3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ports {
    /// monerod's RPC and P2P ports (dev only; 0 on stagenet).
    pub monerod_rpc: u16,
    pub monerod_p2p: u16,
    /// The payer's (dev) or the funder's (stagenet) wallet RPC.
    pub wallet: u16,
    pub coordinator_wallet: u16,
    pub observer_wallet: [u16; OBSERVERS],
    pub observer_api: [u16; OBSERVERS],
    /// The dev LEZ sequencer's RPC and ops ports, B+40 and B+41 (0 on
    /// stagenet, whose sequencer is the deployment's own, 18840 and 18841).
    pub lez_rpc: u16,
    pub lez_ops: u16,
}

impl Ports {
    /// The default base's ports.
    pub fn of(mode: Mode) -> Ports {
        Ports::at(mode, DEFAULT_BASE)
    }

    /// The ports of base `b` (checked by [`check_base`], so B+99 fits).
    pub fn at(mode: Mode, b: u16) -> Ports {
        let o = |n: u16| b + n;
        match mode {
            Mode::Dev => Ports {
                monerod_rpc: o(0),
                monerod_p2p: o(1),
                wallet: o(2),
                coordinator_wallet: o(3),
                observer_wallet: [o(11), o(12), o(13), o(14), o(15)],
                observer_api: [o(21), o(22), o(23), o(24), o(25)],
                lez_rpc: o(40),
                lez_ops: o(41),
            },
            Mode::Stagenet => Ports {
                monerod_rpc: 0,
                monerod_p2p: 0,
                wallet: o(60),
                coordinator_wallet: o(61),
                observer_wallet: [o(71), o(72), o(73), o(74), o(75)],
                observer_api: [o(81), o(82), o(83), o(84), o(85)],
                lez_rpc: 0,
                lez_ops: 0,
            },
        }
    }

    /// Every port the mode's stack binds.
    pub fn all(&self) -> Vec<u16> {
        self.probe_list().into_iter().map(|(p, _)| p).collect()
    }

    /// Every port the mode's stack binds, with its use as the start's
    /// refusal names it ("observer-1's API").
    pub fn probe_list(&self) -> Vec<(u16, String)> {
        let mut v: Vec<(u16, String)> = Vec::new();
        let stagenet = self.monerod_rpc == 0;
        v.push((self.monerod_rpc, "monerod's RPC".into()));
        v.push((self.monerod_p2p, "monerod's P2P".into()));
        let wallet = if stagenet { "the funder's wallet RPC" } else { "the payer's wallet RPC" };
        v.push((self.wallet, wallet.into()));
        v.push((self.coordinator_wallet, "the coordinator's wallet RPC".into()));
        for (i, p) in self.observer_wallet.iter().enumerate() {
            v.push((*p, format!("observer-{}'s wallet RPC", i + 1)));
        }
        for (i, p) in self.observer_api.iter().enumerate() {
            v.push((*p, format!("observer-{}'s API", i + 1)));
        }
        v.push((self.lez_rpc, "the dev LEZ sequencer's RPC".into()));
        v.push((self.lez_ops, "the dev LEZ sequencer's ops port".into()));
        v.retain(|(p, _)| *p != 0);
        v
    }
}

/// The block probe: the first port of `list` that `free` says is taken,
/// as the refusal of the start ("port 18721, observer-1's API, is in
/// use"). The pilot never stops a process it cannot prove its own.
pub fn probe(list: &[(u16, String)], free: impl Fn(u16) -> bool) -> Result<(), String> {
    match list.iter().find(|(p, _)| !free(*p)) {
        Some((p, what)) => Err(format!("port {p}, {what}, is in use")),
        None => Ok(()),
    }
}

/// The `set_epoch` of each mode's observer set: its own keys and its own
/// epoch, apart from the phase C scripts' sets (1 and 101).
pub fn set_epoch(mode: Mode) -> u64 {
    match mode {
        Mode::Dev => 200,
        Mode::Stagenet => 201,
    }
}

/// A public stagenet node: (name, operator, host, port).
pub type Node = (&'static str, &'static str, &'static str, u16);

/// The stagenet nodes that answer TLS on their RPC port, as
/// `scripts/phase_c_stagenet.py` lists them (checked 9 December 2026).
pub const NODES: [Node; 5] = [
    ("monerodevs-1", "monerodevs", "node.monerodevs.org", 38089),
    ("monerodevs-2", "monerodevs", "node2.monerodevs.org", 38089),
    ("monerodevs-3", "monerodevs", "node3.monerodevs.org", 38089),
    ("boldsuck", "boldsuck", "xmr-lux.boldsuck.org", 38081),
    ("kernal", "kernal", "stagenet.xmr.kernal.eu", 38089),
];

/// Each observer's (main node, cross-check node); every pair spans two
/// operators. The same assignment as the stagenet script.
pub const ASSIGN: [(&str, &str); OBSERVERS] = [
    ("monerodevs-1", "boldsuck"),
    ("monerodevs-2", "kernal"),
    ("monerodevs-3", "boldsuck"),
    ("boldsuck", "monerodevs-1"),
    ("kernal", "monerodevs-2"),
];

/// The coordinator's node, as in the stagenet script; the pilot reads its
/// confirmations from the same node.
pub const COORD_NODE: &str = "kernal";

/// The funder wallet's node. The script used node2 unpinned; here the
/// funder is pinned too, on the monerodevs node that serves one observer
/// wallet only, so that no node carries more than three of this Mac's
/// wallet connections (monerod's default per-address limit).
pub const FUNDER_NODE: &str = "monerodevs-3";

pub fn node(name: &str) -> Option<Node> {
    NODES.iter().copied().find(|n| n.0 == name)
}

/// The data folder and the alpha folder.
#[derive(Debug, Clone)]
pub struct Layout {
    pub data: PathBuf,
    pub alpha: PathBuf,
    pub programs: Programs,
}

impl Layout {
    /// The programs honour `XMR_PILOT_PROGRAMS` and `XMR_LEZ_BIN_DIR`
    /// ([`Programs::from_env`]).
    pub fn new(data: PathBuf, alpha: PathBuf) -> Layout {
        let programs = Programs::from_env(&alpha);
        Layout { data, alpha, programs }
    }

    /// The same, with the programs given (tests).
    pub fn with_programs(data: PathBuf, alpha: PathBuf, programs: Programs) -> Layout {
        Layout { data, alpha, programs }
    }

    pub fn lock_file(&self) -> PathBuf {
        self.data.join("pilot.lock")
    }

    pub fn mode(&self, mode: Mode) -> ModeDir {
        ModeDir { root: self.data.join(mode.name()), mode }
    }

    pub fn funder_wallet_dir(&self) -> PathBuf {
        self.alpha.join("run").join("wallets")
    }

    pub fn funder_password_file(&self) -> PathBuf {
        self.alpha.join("run").join("secrets").join("funder.password")
    }
}

/// One mode's folder.
#[derive(Debug, Clone)]
pub struct ModeDir {
    pub root: PathBuf,
    pub mode: Mode,
}

impl ModeDir {
    pub fn state_file(&self) -> PathBuf {
        self.root.join("pilot-state.json")
    }
    pub fn setup_file(&self) -> PathBuf {
        self.root.join("setup.json")
    }
    pub fn chain_dir(&self) -> PathBuf {
        self.root.join("chain")
    }
    pub fn payer_dir(&self) -> PathBuf {
        self.root.join("payer")
    }
    pub fn secrets_dir(&self) -> PathBuf {
        self.root.join("secrets")
    }
    pub fn wallet_pid_file(&self) -> PathBuf {
        self.root.join("wallet-rpc.pid")
    }
    pub fn observers_dir(&self) -> PathBuf {
        self.root.join("observers")
    }
    /// `i` from 1 to 5.
    pub fn observer_dir(&self, i: usize) -> PathBuf {
        self.observers_dir().join(format!("observer-{i}"))
    }
    pub fn coordinator_dir(&self) -> PathBuf {
        self.root.join("coordinator")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ports_stay_in_the_contracts_ranges() {
        let dev = Ports::of(Mode::Dev).all();
        let stage = Ports::of(Mode::Stagenet).all();
        assert!(dev.iter().all(|p| (18700..=18759).contains(p)), "{dev:?}");
        assert!(stage.iter().all(|p| (18760..=18799).contains(p)), "{stage:?}");
        for v in [&dev, &stage] {
            let mut sorted = v.clone();
            sorted.sort();
            sorted.dedup();
            assert_eq!(sorted.len(), v.len(), "a port is used twice: {v:?}");
        }
    }

    #[test]
    fn every_observer_spans_two_operators() {
        for (main, cross) in ASSIGN {
            let (m, c) = (node(main).unwrap(), node(cross).unwrap());
            assert_ne!(m.1, c.1, "{main} and {cross} have one operator");
        }
        assert!(node(COORD_NODE).is_some() && node(FUNDER_NODE).is_some());
    }

    /// A scratch folder under the temporary folder, removed on drop.
    struct Scratch(PathBuf);
    impl Scratch {
        fn new(tag: &str) -> Scratch {
            let p = std::env::temp_dir().join(format!("xmr-pilot-layout-{tag}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&p);
            std::fs::create_dir_all(&p).unwrap();
            Scratch(p)
        }
    }
    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn touch(path: &Path, exec: bool) {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, b"#!/bin/sh\n").unwrap();
        let mode = if exec { 0o755 } else { 0o644 };
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    #[test]
    fn base_18700_is_draft_1s_table_plus_the_dev_sequencer() {
        let dev = Ports::at(Mode::Dev, 18700);
        assert_eq!(dev, Ports::of(Mode::Dev));
        assert_eq!(
            dev,
            Ports {
                monerod_rpc: 18700,
                monerod_p2p: 18701,
                wallet: 18702,
                coordinator_wallet: 18703,
                observer_wallet: [18711, 18712, 18713, 18714, 18715],
                observer_api: [18721, 18722, 18723, 18724, 18725],
                lez_rpc: 18740,
                lez_ops: 18741,
            }
        );
        let stage = Ports::at(Mode::Stagenet, 18700);
        assert_eq!(
            stage,
            Ports {
                monerod_rpc: 0,
                monerod_p2p: 0,
                wallet: 18760,
                coordinator_wallet: 18761,
                observer_wallet: [18771, 18772, 18773, 18774, 18775],
                observer_api: [18781, 18782, 18783, 18784, 18785],
                lez_rpc: 0,
                lez_ops: 0,
            }
        );
        // Every offset moves with the base, and stays in the block.
        for b in [19000u16, 19900, 1024, 65436] {
            for mode in [Mode::Dev, Mode::Stagenet] {
                let at = Ports::at(mode, b).all();
                let def = Ports::of(mode).all();
                assert_eq!(at.len(), def.len());
                for (p, q) in at.iter().zip(&def) {
                    assert_eq!(p - b, q - 18700);
                    assert!(*p >= b && u32::from(*p) < u32::from(b) + 100);
                }
            }
        }
        assert_eq!(Ports::at(Mode::Dev, 19300).lez_rpc, 19340);
        assert_eq!(Ports::at(Mode::Dev, 19300).lez_ops, 19341);
    }

    #[test]
    fn base_bounds_and_parsing() {
        assert_eq!(parse_base(None), Ok(18700));
        assert_eq!(parse_base(Some("")), Ok(18700));
        assert_eq!(parse_base(Some("19300")), Ok(19300));
        assert_eq!(parse_base(Some("1024")), Ok(1024));
        assert_eq!(parse_base(Some("65436")), Ok(65436));
        for bad in ["1023", "65437", "0", "65535", "70000", "999999", "-1", "+19000", " 19000", "19000 ", "0x4a38", "19e3", "1.9"] {
            assert!(parse_base(Some(bad)).is_err(), "{bad}");
        }
        assert!(check_base(1023).is_err());
        assert!(check_base(65437).is_err());
        assert!(check_base(1024).is_ok());
        assert!(check_base(65436).is_ok());
    }

    #[test]
    fn every_overlap_of_section_3_is_refused() {
        // (first, last) of each range section 3 names, Monero's defaults included.
        let ranges: [(u16, u16); 8] = [
            (18500, 18599),
            (18661, 18688),
            (18800, 18899),
            (38188, 38188),
            (47900, 47999),
            (18080, 18083),
            (28080, 28083),
            (38080, 38083),
        ];
        for (a, b) in ranges {
            // The block ends on the range's first port, starts on its last,
            // and sits inside or around it.
            for base in [a - 99, b, a, a.saturating_sub(50), b - (b - a) / 2] {
                let e = check_base(base).expect_err(&format!("base {base} overlaps {a}-{b}"));
                assert!(e.contains("overlaps"), "{e}");
            }
        }
        // The real LEZ deployments are named.
        assert!(check_base(18800).unwrap_err().contains("18800-18899"));
        assert!(check_base(18845).unwrap_err().contains("the real LEZ deployments"));
        assert!(check_base(18080).unwrap_err().contains("Monero's mainnet"));
        // Blocks that touch none of them.
        for ok in [18700u16, 18400, 18900, 19000, 19100, 19900, 19999, 1024, 65436, 38084, 38189, 47800, 48000] {
            assert!(check_base(ok).is_ok(), "{ok}: {:?}", check_base(ok));
        }
        // 18701's block reaches 18800.
        assert!(check_base(18701).is_err());
        // The default base's two halves stay where draft 1 had them.
        assert!(Ports::of(Mode::Dev).all().iter().all(|p| (18700..=18759).contains(p)));
        assert!(Ports::of(Mode::Stagenet).all().iter().all(|p| (18760..=18799).contains(p)));
    }

    #[test]
    fn block_probe_names_the_taken_port_and_its_use() {
        let list = Ports::of(Mode::Dev).probe_list();
        assert_eq!(list.len(), 16);
        let all: Vec<u16> = list.iter().map(|(p, _)| *p).collect();
        assert_eq!(all, Ports::of(Mode::Dev).all());
        let mut sorted = all.clone();
        sorted.sort();
        sorted.dedup();
        assert_eq!(sorted.len(), all.len());
        assert!(list.contains(&(18740, "the dev LEZ sequencer's RPC".to_string())));
        assert!(list.contains(&(18741, "the dev LEZ sequencer's ops port".to_string())));
        assert_eq!(probe(&list, |_| true), Ok(()));
        assert_eq!(probe(&list, |p| p != 18721), Err("port 18721, observer-1's API, is in use".to_string()));
        assert_eq!(probe(&list, |p| p != 18740), Err("port 18740, the dev LEZ sequencer's RPC, is in use".to_string()));
        let stage = Ports::at(Mode::Stagenet, 18700).probe_list();
        assert_eq!(stage.len(), 12);
        assert!(stage.iter().all(|(p, _)| (18760..=18799).contains(p)));
        assert_eq!(probe(&stage, |p| p != 18760), Err("port 18760, the funder's wallet RPC, is in use".to_string()));
        // A fake layout: any list, e.g. an ephemeral port another test holds.
        let fake = vec![(54321u16, "observer-3's API".to_string())];
        assert_eq!(probe(&fake, |_| false), Err("port 54321, observer-3's API, is in use".to_string()));
    }

    #[test]
    fn test_bases_and_stagenet_are_refused_by_data_folder() {
        let tmp = Scratch::new("data");
        let data_tmp = tmp.0.join("Application Support/xmr data");
        let home = std::env::var_os("HOME").map(PathBuf::from).unwrap_or_else(|| PathBuf::from("/Users/nobody"));
        let data_real = home.join("Library/Application Support/Logos/LogosBasecamp/module_data/xmr_attestation_alpha_backend/x");
        assert!(is_temporary(&data_tmp) && looks_temporary(&data_tmp));
        assert!(!is_temporary(&data_real) && !looks_temporary(&data_real));
        for p in ["/tmp/x", "/private/tmp/x", "/var/folders/ab/x", "/private/var/folders/ab/x"] {
            assert!(looks_temporary(Path::new(p)), "{p}");
        }
        // The temporary roots themselves are not "in" a temporary folder.
        assert!(!looks_temporary(Path::new("/tmp")));
        assert!(!looks_temporary(Path::new("/private/var/folders")));
        assert!(!looks_temporary(Path::new("/tmpfoo/x")));
        // `..` cannot climb out.
        assert!(!looks_temporary(Path::new("/tmp/../Users/x")));

        // A test base needs temporary data.
        for b in [19000u16, 19300, 19900, 19999] {
            assert!(check_base_for_data(b, &data_tmp).is_ok(), "{b}");
            let e = check_base_for_data(b, &data_real).unwrap_err();
            assert!(e.contains("test base"), "{e}");
            assert!(check_mode_start(Mode::Dev, b, &data_real).is_err());
        }
        assert!(check_base_for_data(18700, &data_real).is_ok());
        assert!(check_base_for_data(18700, &data_tmp).is_ok());
        assert!(check_base_for_data(20000, &data_real).is_ok());

        // A path through a symbolic link in a temporary folder is temporary
        // for stagenet's refusal (its written form is enough).
        let real = Scratch::new("real-target");
        let link = tmp.0.join("link");
        std::os::unix::fs::symlink(&real.0, &link).unwrap();
        assert!(looks_temporary(&link.join("d")));

        // Stagenet: the default base and real data only.
        assert!(check_stagenet(18700, &data_real).is_ok());
        assert!(check_mode_start(Mode::Stagenet, 18700, &data_real).is_ok());
        for b in [19000u16, 19300, 20000, 1024] {
            let e = check_stagenet(b, &data_real).unwrap_err();
            assert!(e.contains("18700"), "{e}");
        }
        let e = check_stagenet(18700, &data_tmp).unwrap_err();
        assert!(e.contains("temporary"), "{e}");
        assert!(check_stagenet(18700, Path::new("/tmp/x")).is_err());
        assert!(check_mode_start(Mode::Stagenet, 19300, &data_tmp).is_err());
        assert!(check_mode_start(Mode::Dev, 19300, &data_tmp).is_ok());

        // The recorded base.
        assert!(check_recorded_base(None, 19300).is_ok());
        assert!(check_recorded_base(Some(19300), 19300).is_ok());
        assert_eq!(check_recorded_base(Some(18700), 19300), Err("this mode was set up with port base 18700".to_string()));
    }

    #[test]
    fn xmr_pilot_programs_replaces_target_release_for_all_five() {
        let alpha = PathBuf::from("/Users/nobody/alpha");
        let def = Programs::in_alpha(&alpha);
        let rel = alpha.join("target/release");
        for p in [&def.pilot, &def.observer, &def.coordinator, &def.relayer, &def.admin] {
            assert_eq!(p.parent().unwrap(), rel);
        }
        let dir = PathBuf::from("/tmp/xmr-e-R01/release");
        let o = Programs::with_dirs(&alpha, Some(dir.clone()), None);
        let five = [&o.pilot, &o.observer, &o.coordinator, &o.relayer, &o.admin];
        let names: Vec<_> = five.iter().map(|p| p.file_name().unwrap().to_str().unwrap().to_string()).collect();
        assert_eq!(names, ["xmr-pilot", "xmr-observer", "xmr-coordinator", "xmr-lez-relayer", "xmr-lez-admin"]);
        for p in five {
            assert_eq!(p.parent().unwrap(), dir);
        }
        // Monero and LEZ stay in the alpha folder.
        assert_eq!(o.monerod, alpha.join(MONERO_DIR).join("monerod"));
        assert_eq!(o.lez_standalone, alpha.join("lez/standalone/lez_standalone.py"));
        assert_eq!(o.lez_bin_dev, alpha.join("run/lez/bin"));
        // XMR_LEZ_BIN_DIR moves dev's LEZ bin only.
        let lb = PathBuf::from("/tmp/lez-standalone-d/target-prove/release");
        let o = Programs::with_dirs(&alpha, None, Some(lb.clone()));
        assert_eq!(o.sequencer_service(Mode::Dev), lb.join("sequencer_service"));
        assert_eq!(o.lez_wallet(Mode::Dev), lb.join("wallet"));
        assert_eq!(o.sequencer_service(Mode::Stagenet), alpha.join("run/lez/bin/sequencer_service"));
        assert_eq!(o.lez_wallet(Mode::Stagenet), alpha.join("run/lez/bin/wallet"));
    }

    #[test]
    fn programs_list_the_lez_programs_and_name_what_is_missing() {
        let alpha_s = Scratch::new("alpha");
        let alpha = alpha_s.0.clone();
        let progs_s = Scratch::new("programs");
        let lezbin_s = Scratch::new("lezbin");
        let p = Programs::with_dirs(&alpha, Some(progs_s.0.clone()), Some(lezbin_s.0.clone()));

        let names = |m| p.needed(m).into_iter().map(|(_, n)| n).collect::<Vec<_>>();
        let dev = names(Mode::Dev);
        for n in [
            "$XMR_PILOT_PROGRAMS/xmr-lez-relayer",
            "$XMR_PILOT_PROGRAMS/xmr-lez-admin",
            "$XMR_PILOT_PROGRAMS/xmr-observer",
            "$XMR_PILOT_PROGRAMS/xmr-coordinator",
            "lez/standalone/lez_standalone.py",
            "$XMR_LEZ_BIN_DIR/sequencer_service",
            "$XMR_LEZ_BIN_DIR/wallet",
            "lez/programs/build.sh",
        ] {
            assert!(dev.contains(&n.to_string()), "{n} not in {dev:?}");
        }
        let st = names(Mode::Stagenet);
        assert!(st.contains(&"run/lez/bin/sequencer_service".to_string()), "{st:?}");
        assert!(st.contains(&"run/lez/bin/wallet".to_string()));
        assert!(st.contains(&"$XMR_PILOT_PROGRAMS/xmr-lez-relayer".to_string()));
        assert!(!st.iter().any(|n| n.contains("build.sh") || n.ends_with("/monerod")));

        // Nothing there: everything is named, never by an absolute path.
        let tc = Toolchain::resolve(|_| None);
        let m = p.missing(&alpha, Mode::Dev, Some(&tc));
        assert!(m.iter().all(|n| !n.starts_with('/') || n == PYTHON3), "{m:?}");
        assert!(m.contains(&".cargo-home".to_string()) && m.contains(&"~/.cargo/bin/cargo".to_string()), "{m:?}");
        // Everything there.
        for f in ["xmr-pilot", "xmr-observer", "xmr-coordinator", "xmr-lez-relayer", "xmr-lez-admin"] {
            touch(&progs_s.0.join(f), true);
        }
        for f in ["sequencer_service", "wallet"] {
            touch(&lezbin_s.0.join(f), true);
            touch(&alpha.join("run/lez/bin").join(f), true);
        }
        touch(&alpha.join(MONERO_DIR).join("monerod"), true);
        touch(&alpha.join(MONERO_DIR).join("monero-wallet-rpc"), true);
        touch(&alpha.join(LEZ_STANDALONE), false);
        touch(&alpha.join(BUILD_SH), false);
        std::fs::create_dir_all(alpha.join(".cargo-home")).unwrap();
        assert_eq!(p.missing(&alpha, Mode::Dev, None), Vec::<String>::new());
        assert_eq!(p.missing(&alpha, Mode::Stagenet, None), Vec::<String>::new());
        assert!(p.all_present());
        // A program that is not executable is missing.
        touch(&progs_s.0.join("xmr-lez-admin"), false);
        assert_eq!(p.missing(&alpha, Mode::Stagenet, None), vec!["$XMR_PILOT_PROGRAMS/xmr-lez-admin".to_string()]);
        // Without the overrides the names are relative to the alpha folder.
        let d = Programs::in_alpha(&alpha);
        let m = d.missing(&alpha, Mode::Dev, None);
        assert!(m.contains(&"target/release/xmr-lez-relayer".to_string()), "{m:?}");
        assert!(!m.iter().any(|n| n.contains("sequencer_service")), "{m:?}");
    }

    #[test]
    fn cargo_resolves_without_path_from_cargo_or_the_home_folder() {
        let home_s = Scratch::new("home");
        let home = home_s.0.clone();
        let env = |cargo: Option<PathBuf>, home: Option<PathBuf>| {
            move |k: &str| -> Option<std::ffi::OsString> {
                match k {
                    "PATH" => Some(LAUNCHD_PATH.into()),
                    "CARGO" => cargo.clone().map(Into::into),
                    "HOME" => home.clone().map(Into::into),
                    _ => None,
                }
            }
        };
        // Nothing installed: every item is named, as `~/…`.
        let t = Toolchain::resolve(env(None, Some(home.clone())));
        assert_eq!(t.cargo, None);
        let mut want = vec!["~/.cargo/bin/cargo".to_string()];
        want.extend(RISC0_FILES.iter().map(|f| format!("~/{f}")));
        assert_eq!(t.missing, want);
        assert_eq!(t.admin_path(LAUNCHD_PATH), LAUNCHD_PATH);
        assert_eq!(t.admin_path(""), LAUNCHD_PATH);

        // ~/.cargo/bin/cargo, found with launchd's PATH.
        touch(&home.join(".cargo/bin/cargo"), true);
        for f in RISC0_FILES {
            touch(&home.join(f), true);
        }
        let t = Toolchain::resolve(env(None, Some(home.clone())));
        assert_eq!(t.cargo.as_deref(), Some(home.join(".cargo/bin/cargo").as_path()));
        assert!(t.missing.is_empty(), "{:?}", t.missing);
        assert_eq!(t.risc0.len(), 3);
        assert_eq!(t.admin_path(LAUNCHD_PATH), format!("{}:{LAUNCHD_PATH}", home.join(".cargo/bin").display()));

        // $CARGO wins over ~/.cargo/bin.
        let other = home.join("rustup/toolchains/x/bin/cargo");
        touch(&other, true);
        let t = Toolchain::resolve(env(Some(other.clone()), Some(home.clone())));
        assert_eq!(t.cargo.as_deref(), Some(other.as_path()));
        assert!(t.admin_path(LAUNCHD_PATH).starts_with(&format!("{}:", other.parent().unwrap().display())));

        // A $CARGO that is not there is named, and not replaced.
        let t = Toolchain::resolve(env(Some(home.join("nope/cargo")), Some(home.clone())));
        assert_eq!(t.cargo, None);
        assert_eq!(t.missing, vec!["cargo ($CARGO)".to_string()]);
        // A relative $CARGO is refused too.
        let t = Toolchain::resolve(env(Some(PathBuf::from("cargo")), Some(home.clone())));
        assert_eq!(t.missing, vec!["cargo ($CARGO)".to_string()]);

        // A RISC Zero file missing, or not executable.
        std::fs::remove_file(home.join(RISC0_FILES[2])).unwrap();
        touch(&home.join(RISC0_FILES[0]), false);
        let t = Toolchain::resolve(env(None, Some(home.clone())));
        assert_eq!(t.missing, vec![format!("~/{}", RISC0_FILES[0]), format!("~/{}", RISC0_FILES[2])]);

        // No HOME at all.
        let t = Toolchain::resolve(env(None, None));
        assert_eq!(t.missing.len(), 4);
        assert!(t.missing.iter().all(|m| m.starts_with('~')));
    }
}
