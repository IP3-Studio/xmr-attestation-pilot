//! Where things live and which ports they use (`APP` section 3), and the
//! stagenet nodes (`scripts/phase_c_stagenet.py`).
//!
//! ```text
//! <data>/                      the backend's instance folder, 0700
//!   pilot.lock                 held by the running xmr-pilot
//!   dev/                       one folder per mode, 0700
//!     pilot-state.json         this program's non-secret state
//!     setup.json               the deployment, API pins (and node pins)
//!     node-pins-accepted.json  stagenet: node certificates the user accepted
//!                              after a mismatch with the shipped ones (X05)
//!     chain/                   monerod --regtest data (dev)
//!     payer/                   the payer wallet (dev)
//!     wallet-rpc.pid           the payer's (or funder's) wallet RPC
//!     secrets/                 payer.password, the wallet RPC's log
//!       ringdb/                every wallet RPC's --shared-ringdb-dir (RS L1)
//!     observers/observer-N/    each observer's data folder
//!     coordinator/             the coordinator's data folder
//!     lez/                     the mode's own LEZ chain (admin root)
//!       bin/                   its copy of sequencer_service and wallet (D12)
//!   stagenet/                  the same, without chain/ and payer/, plus
//!     funder/                  the install's funder wallet (D2)
//! ```
//!
//! Phase G (X01, 12 December, design draft 2 D10): the programs come from
//! one of two places.
//! - **Resources** (`serve --resources DIR`, the installed app): every
//!   program is `DIR/<name>`, Monero and LEZ included, and the prebuilt
//!   guests are in `DIR/programs/<policy>`. No `cargo`, rzup, `build.sh`,
//!   `.cargo-home` or Python is needed. The funder lives in
//!   `<data>/stagenet/funder`. Nothing is written in `DIR`, which an
//!   upgrade replaces.
//! - **Alpha** (`serve --alpha DIR`, the developer override): the alpha
//!   folder as before (`target/release`, `tools/monero-…`, `run/lez/bin`,
//!   `lez_standalone.py`, `build.sh`), until the LEZ setup moves to
//!   `install-programs` (X02) and the Rust standalone module (X02, X04).
//!
//! `XMR_PILOT_PROGRAMS` and `XMR_LEZ_BIN_DIR` override either; any override
//! makes `hello` say `resources: override` ([`resources_kind`]).
//!
//! Without `--resources` the stagenet funder is the alpha's own wallet,
//! `alpha/run/wallets/funder` with its password in
//! `alpha/run/secrets/funder.password`.
//!
//! Phase E (P01, 11 December, `APP` draft 3 section 3): the port base B
//! (`XMR_PILOT_PORT_BASE`) and its refused overlaps, the block probe list,
//! the test-base and stagenet refusals, `XMR_PILOT_PROGRAMS`, the LEZ
//! programs, and `cargo` resolved without `PATH`. Added beside the salvaged
//! API, which keeps its signatures (`Ports::of` is `Ports::at` the default
//! base).
//!
//! 0.2.1 (P1a, design D1, D2, D5-B, D9): the CA-checked nodes and their
//! compiled-in root sets ([`CA_NODES`]), the coordinator's and funder's node
//! orders with the wallet-connection budget ([`COORD_ORDER`],
//! [`FUNDER_ORDER`], [`WALLET_CONNECTIONS_PER_NODE`]), which observers run
//! when some nodes wait ([`runnable_with`]), and the test-only daemon
//! override ([`test_observer_daemons`]). The roots are compiled into
//! xmr-monero, so there is no CA folder (D5-B).

use std::collections::{BTreeMap, BTreeSet};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use xmr_pilot_json::TlsRoots;

use crate::protocol::Mode;

/// The official Monero release folder inside the alpha folder (alpha mode
/// only; in resources mode Monero is in the resources folder itself).
#[cfg(target_os = "macos")]
pub const ALPHA_MONERO_DIR: &str = "tools/monero-aarch64-apple-darwin11-v0.18.5.5";
#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
pub const ALPHA_MONERO_DIR: &str = "tools/monero-aarch64-linux-gnu-v0.18.5.5";
#[cfg(not(any(target_os = "macos", all(target_os = "linux", target_arch = "aarch64"))))]
pub const ALPHA_MONERO_DIR: &str = "tools/monero-x86_64-linux-gnu-v0.18.5.5";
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
/// `PATH` as launchd gives it to an app started from the Dock (macOS only).
#[cfg(target_os = "macos")]
pub const LAUNCHD_PATH: &str = "/usr/bin:/bin:/usr/sbin:/sbin";
/// The `PATH` children get: launchd's on macOS, the plain system one on
/// Linux. Every program is started by its absolute path; this is only for
/// what a child itself may look up.
#[cfg(target_os = "macos")]
pub const CHILD_PATH: &str = LAUNCHD_PATH;
#[cfg(not(target_os = "macos"))]
pub const CHILD_PATH: &str = "/usr/bin:/bin";

/// The five release programs, by file name.
pub const RELEASE_PROGRAMS: [&str; 5] = ["xmr-pilot", "xmr-observer", "xmr-coordinator", "xmr-lez-relayer", "xmr-lez-admin"];
/// The guests' folder below the resources folder (`programs/<policy>`).
pub const GUESTS_DIR: &str = "programs";
/// The same below the alpha folder (P05's committed v2 guests).
pub const ALPHA_GUESTS_DIR: &str = "lez/programs/prebuilt/v2";
/// The two guests in each policy's folder.
pub const GUESTS: [&str; 2] = ["xmr_attest.bin", "xmr_consumer.bin"];
/// The guests' manifest, beside the policy folders.
pub const GUEST_MANIFEST: &str = "MANIFEST.json";

/// The LEZ programs' policy for a mode: `development` for dev, `stage-a`
/// for stagenet (design D3).
pub fn policy(mode: Mode) -> &'static str {
    match mode {
        Mode::Dev => "development",
        Mode::Stagenet => "stage-a",
    }
}

/// `path` is an executable file.
pub fn is_executable(path: &Path) -> bool {
    std::fs::metadata(path).is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
}

/// Why a bundled file or folder may not be used (RS L8, design D12 note,
/// X05): it must be a regular file (or a real folder, `dir`), not a
/// symbolic link, owned by this user (or by root, who can replace anything
/// anyway: a Nix store path), and neither group- nor world-writable.
/// `None` when it may be used, or when it does not exist (then `missing`
/// names it already).
pub fn mode_problem(path: &Path, dir: bool) -> Option<&'static str> {
    use std::os::unix::fs::MetadataExt;
    let m = std::fs::symlink_metadata(path).ok()?;
    let kind_ok = if dir { m.file_type().is_dir() } else { m.file_type().is_file() };
    if !kind_ok {
        return Some(if dir { "not a folder" } else { "not a regular file" });
    }
    // SAFETY: getuid(2) cannot fail and touches no memory.
    let me = unsafe { libc::getuid() };
    if m.uid() != me && m.uid() != 0 {
        return Some("not owned by this user");
    }
    if m.mode() & 0o022 != 0 {
        return Some("writable by group or others");
    }
    None
}

/// The app's programs: in the resources folder (`--resources`), or in the
/// alpha folder (`--alpha`, `APP` section 3).
#[derive(Debug, Clone)]
pub struct Programs {
    pub observer: PathBuf,
    pub coordinator: PathBuf,
    pub monerod: PathBuf,
    pub wallet_rpc: PathBuf,
    /// The folder of the five release programs: `$XMR_PILOT_PROGRAMS`, else
    /// the resources folder, else `<alpha>/target/release`.
    pub release: PathBuf,
    /// `release` came from `XMR_PILOT_PROGRAMS`.
    pub release_from_env: bool,
    pub pilot: PathBuf,
    pub relayer: PathBuf,
    pub admin: PathBuf,
    /// Alpha mode only; empty in resources mode (no Python there).
    pub lez_standalone: PathBuf,
    /// Alpha mode only; empty in resources mode (no guest build there).
    pub build_sh: PathBuf,
    /// Alpha mode only; empty in resources mode.
    pub python3: PathBuf,
    /// Dev's LEZ bin folder: `$XMR_LEZ_BIN_DIR`, else the resources folder,
    /// else `<alpha>/run/lez/bin`. In resources mode this is the source
    /// `init --bin-dir … --copy-binaries` copies into
    /// [`ModeDir::lez_bin_dir`]; the chain runs from the copy.
    pub lez_bin_dev: PathBuf,
    /// `lez_bin_dev` came from `XMR_LEZ_BIN_DIR`.
    pub lez_bin_dev_from_env: bool,
    /// Stagenet's LEZ bin folder. Resources mode: as dev's (the install's
    /// own chain, design D3). Alpha mode: the deployment's `bin_dir`
    /// (`<alpha>/run/lez/bin`), which `XMR_LEZ_BIN_DIR` never moves.
    pub lez_bin_stagenet: PathBuf,
    /// `lez_bin_stagenet` came from `XMR_LEZ_BIN_DIR` (resources mode only).
    pub lez_bin_stagenet_from_env: bool,
    /// The folder holding `<policy>/{xmr_attest,xmr_consumer}.bin` and
    /// `MANIFEST.json`: `<resources>/programs`, or
    /// `<alpha>/lez/programs/prebuilt/v2`.
    pub guests: PathBuf,
    /// The resources folder (`--resources`); `None` in alpha mode.
    pub resources: Option<PathBuf>,
}

/// `XMR_PILOT_PROGRAMS` and `XMR_LEZ_BIN_DIR` from `env`, when set and not
/// empty.
fn overrides(env: impl Fn(&str) -> Option<std::ffi::OsString>) -> (Option<PathBuf>, Option<PathBuf>) {
    let var = |k: &str| env(k).filter(|v| !v.is_empty()).map(PathBuf::from);
    (var("XMR_PILOT_PROGRAMS"), var("XMR_LEZ_BIN_DIR"))
}

impl Programs {
    /// The defaults, with no environment override.
    pub fn in_alpha(alpha: &Path) -> Programs {
        Programs::with_dirs(alpha, None, None)
    }

    /// The defaults, with `XMR_PILOT_PROGRAMS` and `XMR_LEZ_BIN_DIR` from
    /// the environment when they are set and not empty.
    pub fn from_env(alpha: &Path) -> Programs {
        let (programs, lez_bin) = overrides(|k| std::env::var_os(k));
        Programs::with_dirs(alpha, programs, lez_bin)
    }

    /// `programs` replaces `<alpha>/target/release` for all five release
    /// programs; `lez_bin` replaces dev's `<alpha>/run/lez/bin`.
    pub fn with_dirs(alpha: &Path, programs: Option<PathBuf>, lez_bin: Option<PathBuf>) -> Programs {
        let release_from_env = programs.is_some();
        let release = programs.unwrap_or_else(|| alpha.join(RELEASE_DIR));
        let lez_bin_dev_from_env = lez_bin.is_some();
        let lez_bin_dev = lez_bin.unwrap_or_else(|| alpha.join(LEZ_BIN_DIR));
        let monero = alpha.join(ALPHA_MONERO_DIR);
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
            lez_bin_stagenet_from_env: false,
            guests: alpha.join(ALPHA_GUESTS_DIR),
            resources: None,
        }
    }

    /// Resources mode with no environment override: every program is
    /// `<resources>/<name>` (design D10).
    pub fn in_resources(resources: &Path) -> Programs {
        Programs::with_resources(resources, None, None)
    }

    /// Resources mode, with `XMR_PILOT_PROGRAMS` and `XMR_LEZ_BIN_DIR` from
    /// the environment when they are set and not empty.
    pub fn from_env_resources(resources: &Path) -> Programs {
        let (programs, lez_bin) = overrides(|k| std::env::var_os(k));
        Programs::with_resources(resources, programs, lez_bin)
    }

    /// Resources mode: the five release programs, Monero's two and LEZ's two
    /// are files in `resources`, and the guests are in
    /// `resources/programs/<policy>`. `programs` replaces the folder of the
    /// five release programs; `lez_bin` that of LEZ's two, for both modes.
    pub fn with_resources(resources: &Path, programs: Option<PathBuf>, lez_bin: Option<PathBuf>) -> Programs {
        let release_from_env = programs.is_some();
        let release = programs.unwrap_or_else(|| resources.to_path_buf());
        let lez_from_env = lez_bin.is_some();
        let lez_bin = lez_bin.unwrap_or_else(|| resources.to_path_buf());
        Programs {
            observer: release.join("xmr-observer"),
            coordinator: release.join("xmr-coordinator"),
            monerod: resources.join("monerod"),
            wallet_rpc: resources.join("monero-wallet-rpc"),
            pilot: release.join("xmr-pilot"),
            relayer: release.join("xmr-lez-relayer"),
            admin: release.join("xmr-lez-admin"),
            release,
            release_from_env,
            lez_standalone: PathBuf::new(),
            build_sh: PathBuf::new(),
            python3: PathBuf::new(),
            lez_bin_dev: lez_bin.clone(),
            lez_bin_dev_from_env: lez_from_env,
            lez_bin_stagenet: lez_bin,
            lez_bin_stagenet_from_env: lez_from_env,
            guests: resources.join(GUESTS_DIR),
            resources: Some(resources.to_path_buf()),
        }
    }

    /// Started with `--resources`.
    pub fn is_resources(&self) -> bool {
        self.resources.is_some()
    }

    /// An environment variable moved a program folder.
    pub fn env_override(&self) -> bool {
        self.release_from_env || self.lez_bin_dev_from_env || self.lez_bin_stagenet_from_env
    }

    /// Every program of the salvaged Monero stack is an executable file.
    /// Resources mode adds the mode check of every bundled file and folder
    /// ([`Programs::unsafe_files`]): the engine reads this when it is made
    /// and again at each start, before anything is spawned, and refuses to
    /// start while it is false (RS L8, X05).
    pub fn all_present(&self) -> bool {
        [&self.observer, &self.coordinator, &self.monerod, &self.wallet_rpc].iter().all(|p| is_executable(p)) && self.unsafe_files().is_empty()
    }

    /// Resources mode: each bundled program, guest, manifest and folder
    /// that fails [`mode_problem`], as `missing` names it plus the reason,
    /// e.g. `monerod (writable by group or others)`. Both modes' files are
    /// checked, so either mode's start is refused. Alpha mode: empty (the
    /// developer's own folders).
    pub fn unsafe_files(&self) -> Vec<String> {
        let Some(res) = &self.resources else { return Vec::new() };
        let mut seen = std::collections::BTreeSet::new();
        let mut out = Vec::new();
        let mut folders = vec![(res.clone(), "the plugin folder".to_string())];
        if self.guests.starts_with(res) {
            folders.push((self.guests.clone(), format!("{GUESTS_DIR}/")));
            for mode in [Mode::Dev, Mode::Stagenet] {
                folders.push((self.guests_dir(mode), format!("{GUESTS_DIR}/{}/", policy(mode))));
            }
        }
        for (path, name) in folders {
            if let Some(why) = mode_problem(&path, true) {
                out.push(format!("{name} ({why})"));
            }
        }
        for mode in [Mode::Dev, Mode::Stagenet] {
            for (path, name) in self.needed(mode) {
                if !seen.insert(path.clone()) {
                    continue;
                }
                if let Some(why) = mode_problem(&path, false) {
                    out.push(format!("{name} ({why})"));
                }
            }
        }
        out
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

    /// The mode's prebuilt guests: `<guests>/<policy>` (`install-programs
    /// --from`).
    pub fn guests_dir(&self, mode: Mode) -> PathBuf {
        self.guests.join(policy(mode))
    }

    /// The guests' manifest, `<guests>/MANIFEST.json`.
    pub fn guest_manifest(&self) -> PathBuf {
        self.guests.join(GUEST_MANIFEST)
    }

    /// The programs a mode needs, each with the name `missing` gives it.
    /// Alpha mode: dev also needs build.sh, `.cargo-home` and the toolchain
    /// (see [`Toolchain`]), which [`Programs::missing`] adds. Resources
    /// mode: the package's files by their names in the package (the
    /// guests and their manifest included), and nothing else.
    pub fn needed(&self, mode: Mode) -> Vec<(PathBuf, String)> {
        if self.is_resources() {
            return self.needed_in_resources(mode);
        }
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
            v.push((self.monerod.clone(), rel(ALPHA_MONERO_DIR, "monerod")));
        }
        v.push((self.wallet_rpc.clone(), rel(ALPHA_MONERO_DIR, "monero-wallet-rpc")));
        v.push((self.lez_standalone.clone(), LEZ_STANDALONE.to_string()));
        v.push((self.sequencer_service(mode), lez_bin_name("sequencer_service")));
        v.push((self.lez_wallet(mode), lez_bin_name("wallet")));
        if mode == Mode::Dev {
            v.push((self.build_sh.clone(), BUILD_SH.to_string()));
        }
        v
    }

    fn needed_in_resources(&self, mode: Mode) -> Vec<(PathBuf, String)> {
        let release_name = |name: &str| if self.release_from_env { format!("$XMR_PILOT_PROGRAMS/{name}") } else { name.to_string() };
        let lez_from_env = match mode {
            Mode::Dev => self.lez_bin_dev_from_env,
            Mode::Stagenet => self.lez_bin_stagenet_from_env,
        };
        let lez_bin_name = |name: &str| if lez_from_env { format!("$XMR_LEZ_BIN_DIR/{name}") } else { name.to_string() };
        let mut v = vec![
            (self.observer.clone(), release_name("xmr-observer")),
            (self.coordinator.clone(), release_name("xmr-coordinator")),
            (self.relayer.clone(), release_name("xmr-lez-relayer")),
            (self.admin.clone(), release_name("xmr-lez-admin")),
        ];
        if mode == Mode::Dev {
            v.push((self.monerod.clone(), "monerod".to_string()));
        }
        v.push((self.wallet_rpc.clone(), "monero-wallet-rpc".to_string()));
        v.push((self.sequencer_service(mode), lez_bin_name("sequencer_service")));
        v.push((self.lez_wallet(mode), lez_bin_name("wallet")));
        let dir = self.guests_dir(mode);
        for g in GUESTS {
            v.push((dir.join(g), format!("{GUESTS_DIR}/{}/{g}", policy(mode))));
        }
        v.push((self.guest_manifest(), format!("{GUESTS_DIR}/{GUEST_MANIFEST}")));
        v
    }

    /// `path` is a data file (a script, a guest or the manifest), which
    /// must exist but need not be executable.
    fn is_data_file(&self, path: &Path) -> bool {
        path == self.lez_standalone || path == self.build_sh || path == self.guest_manifest() || path.extension().is_some_and(|e| e == "bin")
    }

    /// What the mode needs and does not find, never as an absolute path.
    /// Resources mode: names in the package (`xmr-observer`, `monerod`,
    /// `programs/development/xmr_attest.bin`, …, or `$XMR_PILOT_PROGRAMS/…`
    /// and `$XMR_LEZ_BIN_DIR/…` for the overrides); `alpha` and `toolchain`
    /// are not used, and no `cargo`, rzup file, `build.sh`, `.cargo-home` or
    /// Python is ever named. Alpha mode: relative to the alpha folder
    /// (`~/…` for the home folder); scripts must exist; programs must be
    /// executable; dev adds `.cargo-home`, `cargo` and the RISC Zero files
    /// (`toolchain`, from [`Toolchain::resolve`]).
    pub fn missing(&self, alpha: &Path, mode: Mode, toolchain: Option<&Toolchain>) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        for (path, name) in self.needed(mode) {
            let ok = if self.is_data_file(&path) { path.is_file() } else { is_executable(&path) };
            if !ok {
                out.push(name);
            }
        }
        if self.is_resources() {
            out.extend(self.unsafe_files());
            return out;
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

/// `hello`'s `resources`: `bundled` only in resources mode with no
/// developer override, i.e. none of `XMR_ALPHA_DIR`, `XMR_PILOT_PROGRAMS`,
/// `XMR_PILOT_BIN` and `XMR_LEZ_BIN_DIR` set (design D5, RS M5; T8 asserts
/// `bundled` with every `XMR_*` unset). `env` looks up a variable.
pub fn resources_kind(programs: &Programs, env: impl Fn(&str) -> Option<std::ffi::OsString>) -> &'static str {
    let set = |k: &str| env(k).is_some_and(|v| !v.is_empty());
    let env_override = ["XMR_ALPHA_DIR", "XMR_PILOT_PROGRAMS", "XMR_PILOT_BIN", "XMR_LEZ_BIN_DIR"].iter().any(|k| set(k));
    if programs.is_resources() && !programs.env_override() && !env_override {
        "bundled"
    } else {
        "override"
    }
}

/// `cargo` and the RISC Zero files for alpha mode's guest builds, resolved
/// without `PATH`: an app started from the Dock has launchd's `PATH`
/// (`LAUNCHD_PATH`), without `~/.cargo/bin` (`APP` section 3, M4). Alpha
/// mode only: resources mode needs no toolchain.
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
    /// first, then `path` (empty: [`CHILD_PATH`]).
    pub fn admin_path(&self, path: &str) -> String {
        let rest = if path.is_empty() { CHILD_PATH } else { path };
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

/// `serve --port-base B`, set once at start; it wins over
/// `XMR_PILOT_PORT_BASE`.
static BASE_ARG: std::sync::OnceLock<u16> = std::sync::OnceLock::new();

/// Record `serve --port-base B` (checked by [`check_base`]). Once only.
pub fn set_base_arg(base: u16) -> Result<(), String> {
    check_base(base)?;
    BASE_ARG.set(base).map_err(|_| "the port base is already set".to_string())
}

/// The base: `serve --port-base`, else `XMR_PILOT_PORT_BASE` from the
/// process environment (unset or empty: 18700).
pub fn base_from_env() -> Result<u16, String> {
    if let Some(b) = BASE_ARG.get() {
        return Ok(*b);
    }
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
pub fn resolve(path: &Path) -> PathBuf {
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
    /// The mode's own LEZ sequencer's RPC and ops ports ([`lez_ports`]):
    /// dev B+40 and B+41, stagenet B+90 and B+91 (the install's own
    /// stagenet chain, design D3).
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
                lez_rpc: o(90),
                lez_ops: o(91),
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
        let lez = if stagenet { "stagenet" } else { "dev" };
        v.push((self.lez_rpc, format!("the {lez} LEZ sequencer's RPC")));
        v.push((self.lez_ops, format!("the {lez} LEZ sequencer's ops port")));
        v.retain(|(p, _)| *p != 0);
        v
    }
}

/// The RPC and ops ports of the mode's own LEZ chain: dev B+40 and B+41,
/// stagenet B+90 and B+91 (design D3, the install's own stagenet chain).
/// [`Ports`] carries the same two, so the start's block probe covers them.
pub fn lez_ports(mode: Mode, base: u16) -> (u16, u16) {
    match mode {
        Mode::Dev => (base + 40, base + 41),
        Mode::Stagenet => (base + 90, base + 91),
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
/// epoch, apart from the phase C scripts' sets (1 and 101). Stagenet's is
/// this version's set, [`crate::stack::STAGENET_SET_EPOCH`] (202; 0.1.0's
/// was 201), so there is one source for it.
pub fn set_epoch(mode: Mode) -> u64 {
    match mode {
        Mode::Dev => 200,
        Mode::Stagenet => crate::stack::STAGENET_SET_EPOCH,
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

/// The nodes checked by their certificate authority and host name (change
/// 2, design D5-B, 2.7), each with its root set compiled into xmr-monero:
/// kernal under Mozilla's set, boldsuck under CAcert's roots (C2a read
/// both live chains on 17 Dec 2026: kernal CA-checked, boldsuck-OK). The
/// monerodevs nodes make their own certificates and stay pinned.
pub const CA_NODES: [(&str, TlsRoots); 2] = [("boldsuck", TlsRoots::Boldsuck), ("kernal", TlsRoots::Kernal)];

/// The root set node `name` is checked under, if it is a CA node.
pub fn ca_roots(name: &str) -> Option<TlsRoots> {
    CA_NODES.iter().find(|c| c.0 == name).map(|c| c.1)
}

/// The coordinator's node, by preference (design D2): the first node that
/// passes the start's check and stays within
/// [`WALLET_CONNECTIONS_PER_NODE`]. The pilot reads its confirmations from
/// the same node. The other operator comes second: the coordinator's
/// statement is liveness only, since observers verify with their own nodes.
pub const COORD_ORDER: [&str; 5] = ["kernal", "boldsuck", "monerodevs-1", "monerodevs-3", "monerodevs-2"];

/// The funder wallet's node, by preference (design D2), chosen after the
/// coordinator's. monerodevs-3 first: it serves one observer wallet only.
pub const FUNDER_ORDER: [&str; 5] = ["monerodevs-3", "boldsuck", "monerodevs-1", "kernal", "monerodevs-2"];

/// The funder's first choice. A start's funder node, for creating the
/// install's funder and for opening it, is `stack::StartPlan::nodes`
/// (`stack::funder_node`).
pub const FUNDER_NODE: &str = FUNDER_ORDER[0];

/// At most this many of this computer's wallet connections per public node
/// (monerod's default per-address limit): one per running observer on its
/// main node, the coordinator's and the funder's.
pub const WALLET_CONNECTIONS_PER_NODE: usize = 3;

pub fn node(name: &str) -> Option<Node> {
    NODES.iter().copied().find(|n| n.0 == name)
}

/// The observers (1 to 5) that use node `name`, as main or cross-check node.
pub fn users_of(name: &str) -> Vec<usize> {
    (1..=OBSERVERS).filter(|i| ASSIGN[i - 1].0 == name || ASSIGN[i - 1].1 == name).collect()
}

/// Design D1: observer `i` runs iff both nodes of `ASSIGN[i]` pass.
pub fn runnable_with(passes: &dyn Fn(&str) -> bool) -> BTreeSet<usize> {
    (1..=OBSERVERS).filter(|i| passes(ASSIGN[i - 1].0) && passes(ASSIGN[i - 1].1)).collect()
}

/// The test-only daemon override (design 3.7, shared input E2E): observer
/// `i`'s main daemon replaced by a loopback URL, for the e2e run with one
/// slow observer.
pub const TEST_OBSERVER_DAEMON_ENV: &str = "XMR_PILOT_TEST_OBSERVER_DAEMON";

/// [`TEST_OBSERVER_DAEMON_ENV`]'s value `i=URL[,i=URL…]`, by observer.
/// Honoured only with a test base ([`TEST_BASES`]) and a data folder in a
/// temporary folder: otherwise it is ignored (`Ok` and empty), so a stray
/// variable never changes a real profile's configuration. With a test base
/// a malformed value is an error. Each URL is `http://127.0.0.1:PORT`.
pub fn test_observer_daemons(value: Option<&str>, base: u16, data: &Path) -> Result<BTreeMap<usize, String>, String> {
    let Some(value) = value.filter(|v| !v.is_empty()) else { return Ok(BTreeMap::new()) };
    if !TEST_BASES.contains(&base) || !is_temporary(data) {
        crate::diag!("{TEST_OBSERVER_DAEMON_ENV} is ignored: it is honoured only with a test port base and a temporary data folder");
        return Ok(BTreeMap::new());
    }
    let bad = || format!("{TEST_OBSERVER_DAEMON_ENV}: expected i=http://127.0.0.1:PORT[,…] with i from 1 to {OBSERVERS}");
    let mut out = BTreeMap::new();
    for item in value.split(',') {
        let (i, url) = item.split_once('=').ok_or_else(bad)?;
        let i: usize = i.parse().ok().filter(|i| (1..=OBSERVERS).contains(i)).ok_or_else(bad)?;
        if xmr_pilot_json::loopback_http_port(url).is_none() || out.insert(i, url.to_string()).is_some() {
            return Err(bad());
        }
    }
    Ok(out)
}

/// The data folder and the programs' folder.
#[derive(Debug, Clone)]
pub struct Layout {
    pub data: PathBuf,
    /// The alpha folder (`--alpha`), or in resources mode the resources
    /// folder (`--resources`; read only, never written).
    pub alpha: PathBuf,
    pub programs: Programs,
}

impl Layout {
    /// Alpha mode. The programs honour `XMR_PILOT_PROGRAMS` and
    /// `XMR_LEZ_BIN_DIR` ([`Programs::from_env`]).
    pub fn new(data: PathBuf, alpha: PathBuf) -> Layout {
        let programs = Programs::from_env(&alpha);
        Layout { data, alpha, programs }
    }

    /// Resources mode (`serve --resources`), with the same overrides
    /// ([`Programs::from_env_resources`]).
    pub fn in_resources(data: PathBuf, resources: PathBuf) -> Layout {
        let programs = Programs::from_env_resources(&resources);
        Layout { data, alpha: resources, programs }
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

    /// The funder wallet's folder: `<data>/stagenet/funder` in resources
    /// mode (design D2), else the alpha's `run/wallets`.
    pub fn funder_wallet_dir(&self) -> PathBuf {
        match self.programs.is_resources() {
            true => self.data.join(Mode::Stagenet.name()).join("funder"),
            false => self.alpha.join("run").join("wallets"),
        }
    }

    /// The funder's password file: `<data>/stagenet/secrets/funder.password`
    /// in resources mode, else the alpha's `run/secrets/funder.password`.
    pub fn funder_password_file(&self) -> PathBuf {
        match self.programs.is_resources() {
            true => self.mode(Mode::Stagenet).secrets_dir().join("funder.password"),
            false => self.alpha.join("run").join("secrets").join("funder.password"),
        }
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
    /// The mode's own LEZ chain: the admin tool's `--root` (dev: kind
    /// `app-dev`; stagenet: kind `app-stagenet`, design D3).
    pub fn lez_dir(&self) -> PathBuf {
        self.root.join("lez")
    }
    /// The chain's copy of `sequencer_service` and `wallet`
    /// (`init --copy-binaries`, design D12): `<mode>/lez/bin`.
    pub fn lez_bin_dir(&self) -> PathBuf {
        self.lez_dir().join("bin")
    }
    /// Every wallet RPC's `--shared-ringdb-dir`, so nothing lands in
    /// `~/.shared-ringdb` (RS L1): `<mode>/secrets/ringdb`.
    /// The node certificates the user accepted after a mismatch with the
    /// shipped ones was shown (X05, RS L5; [`crate::pins`]).
    pub fn node_pins_accepted_file(&self) -> PathBuf {
        self.root.join("node-pins-accepted.json")
    }
    pub fn ringdb_dir(&self) -> PathBuf {
        self.secrets_dir().join("ringdb")
    }
    /// The install's funder wallet folder, `stagenet/funder` (design D2);
    /// `None` in dev, which has no funder (RS L4).
    pub fn funder_dir(&self) -> Option<PathBuf> {
        (self.mode == Mode::Stagenet).then(|| self.root.join("funder"))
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
    }

    /// Design D2: both orders name every node once; each node is the main
    /// node of exactly one observer, so the coordinator, the funder and one
    /// observer wallet fit the budget on any node.
    #[test]
    fn the_coordinator_and_funder_orders_name_every_node_once() {
        let names: BTreeSet<&str> = NODES.iter().map(|n| n.0).collect();
        for order in [COORD_ORDER, FUNDER_ORDER] {
            assert_eq!(order.iter().copied().collect::<BTreeSet<_>>(), names, "{order:?}");
        }
        assert_eq!(COORD_ORDER[0], "kernal");
        assert_eq!(FUNDER_NODE, "monerodevs-3");
        for n in &names {
            assert_eq!(ASSIGN.iter().filter(|a| a.0 == *n).count(), 1, "{n} is the main node of one observer");
        }
        assert!(1 + 1 + 1 <= WALLET_CONNECTIONS_PER_NODE);
        assert_eq!(users_of("boldsuck"), vec![1, 3, 4]);
        assert_eq!(users_of("monerodevs-2"), vec![2, 5]);
        assert_eq!(runnable_with(&|n| n != "monerodevs-2"), BTreeSet::from([1, 3, 4]));
        assert_eq!(runnable_with(&|n| n != "boldsuck"), BTreeSet::from([2, 5]));
        assert_eq!(runnable_with(&|_| true).len(), OBSERVERS);
    }

    /// Design 2.7, D9, R1-L1: kernal and boldsuck are the CA nodes, each
    /// with its own compiled-in root set; every observer's (main,
    /// cross-check) pair holds a pinned node, so an attacker with a
    /// mis-issued CA certificate for kernal or boldsuck can make at most
    /// observers 4 and 5 read a lying main node: below the threshold.
    #[test]
    fn every_observer_pair_holds_a_pinned_node() {
        assert_eq!(ca_roots("kernal"), Some(TlsRoots::Kernal));
        assert_eq!(ca_roots("boldsuck"), Some(TlsRoots::Boldsuck));
        for n in NODES {
            assert_eq!(ca_roots(n.0).is_some(), n.1 != "monerodevs", "{}", n.0);
        }
        for (main, cross) in ASSIGN {
            assert!(ca_roots(main).is_none() || ca_roots(cross).is_none(), "observer ({main}, {cross}) has no pinned node");
        }
        let ca_main = ASSIGN.iter().filter(|a| ca_roots(a.0).is_some()).count();
        assert!(ca_main < THRESHOLD as usize, "{ca_main} observers read a CA node as their main node");
        // The root set names agree with xmr-monero's.
        for r in TlsRoots::ALL {
            assert_eq!(xmr_monero::tls::Roots::from_name(r.name()).map(|x| x.name()), Some(r.name()));
        }
        assert_eq!(xmr_monero::tls::Roots::ALL.len(), TlsRoots::ALL.len());
    }

    /// Shared input E2E: the override is honoured only with a test base and
    /// temporary data; then it is parsed strictly.
    #[test]
    fn the_test_observer_daemon_override_needs_a_test_base() {
        let s = Scratch::new("override");
        let tmp = s.0.clone();
        let real = PathBuf::from("/Users/nobody/Library/Application Support/x");
        let one = Some("4=http://127.0.0.1:19850");
        assert_eq!(test_observer_daemons(one, 19800, &tmp).unwrap(), BTreeMap::from([(4, "http://127.0.0.1:19850".to_string())]));
        assert_eq!(test_observer_daemons(Some("4=http://127.0.0.1:19850,2=http://127.0.0.1:19851"), 19800, &tmp).unwrap().len(), 2);
        // Ignored without a test base or with real data, and when unset.
        assert!(test_observer_daemons(one, 18700, &tmp).unwrap().is_empty());
        assert!(test_observer_daemons(one, 20000, &tmp).unwrap().is_empty());
        assert!(test_observer_daemons(one, 19800, &real).unwrap().is_empty());
        assert!(test_observer_daemons(None, 19800, &tmp).unwrap().is_empty());
        assert!(test_observer_daemons(Some(""), 19800, &tmp).unwrap().is_empty());
        for bad in ["4", "0=http://127.0.0.1:1", "6=http://127.0.0.1:1", "4=https://127.0.0.1:1", "4=http://10.0.0.1:1", "4=http://127.0.0.1:1,4=http://127.0.0.1:2", "x=http://127.0.0.1:1"] {
            assert!(test_observer_daemons(Some(bad), 19800, &tmp).unwrap_err().contains(TEST_OBSERVER_DAEMON_ENV), "{bad}");
        }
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
                lez_rpc: 18790,
                lez_ops: 18791,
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
        // The install's own stagenet chain is in the stagenet probe, by its use.
        let list = Ports::at(Mode::Stagenet, 19300).probe_list();
        assert!(list.contains(&(19390, "the stagenet LEZ sequencer's RPC".into())), "{list:?}");
        assert!(list.contains(&(19391, "the stagenet LEZ sequencer's ops port".into())), "{list:?}");
        assert!(Ports::at(Mode::Dev, 19300).probe_list().contains(&(19340, "the dev LEZ sequencer's RPC".into())));
        let taken = |p: u16| p != 19391;
        assert_eq!(probe(&list, taken), Err("port 19391, the stagenet LEZ sequencer's ops port, is in use".into()));
    }

    #[test]
    fn set_epochs_are_this_versions() {
        assert_eq!(set_epoch(Mode::Dev), 200);
        assert_eq!(set_epoch(Mode::Stagenet), 202);
        assert_eq!(set_epoch(Mode::Stagenet), crate::stack::STAGENET_SET_EPOCH);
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
        // 12 of the stack plus the install's own LEZ chain, B+90 and B+91.
        assert_eq!(stage.len(), 14);
        assert!(stage.iter().all(|(p, _)| (18760..=18799).contains(p)));
        assert_eq!(probe(&stage, |p| p != 18760), Err("port 18760, the funder's wallet RPC, is in use".to_string()));
        assert_eq!(probe(&stage, |p| p != 18790), Err("port 18790, the stagenet LEZ sequencer's RPC, is in use".to_string()));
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
        assert_eq!(o.monerod, alpha.join(ALPHA_MONERO_DIR).join("monerod"));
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
        touch(&alpha.join(ALPHA_MONERO_DIR).join("monerod"), true);
        touch(&alpha.join(ALPHA_MONERO_DIR).join("monero-wallet-rpc"), true);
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
                    "PATH" => Some(CHILD_PATH.into()),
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
        assert_eq!(t.admin_path(CHILD_PATH), CHILD_PATH);
        assert_eq!(t.admin_path(""), CHILD_PATH);

        // ~/.cargo/bin/cargo, found with launchd's PATH.
        touch(&home.join(".cargo/bin/cargo"), true);
        for f in RISC0_FILES {
            touch(&home.join(f), true);
        }
        let t = Toolchain::resolve(env(None, Some(home.clone())));
        assert_eq!(t.cargo.as_deref(), Some(home.join(".cargo/bin/cargo").as_path()));
        assert!(t.missing.is_empty(), "{:?}", t.missing);
        assert_eq!(t.risc0.len(), 3);
        assert_eq!(t.admin_path(CHILD_PATH), format!("{}:{CHILD_PATH}", home.join(".cargo/bin").display()));

        // $CARGO wins over ~/.cargo/bin.
        let other = home.join("rustup/toolchains/x/bin/cargo");
        touch(&other, true);
        let t = Toolchain::resolve(env(Some(other.clone()), Some(home.clone())));
        assert_eq!(t.cargo.as_deref(), Some(other.as_path()));
        assert!(t.admin_path(CHILD_PATH).starts_with(&format!("{}:", other.parent().unwrap().display())));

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

    // ----- phase G (X01): resources mode, data tree, hello's resources -----

    #[test]
    fn resources_mode_finds_every_program_in_the_resources_folder() {
        let res = PathBuf::from("/Users/nobody/Library/Logos/plugins/xmr_attestation_alpha");
        let p = Programs::in_resources(&res);
        assert!(p.is_resources() && !p.env_override());
        for (path, name) in [
            (&p.pilot, "xmr-pilot"),
            (&p.observer, "xmr-observer"),
            (&p.coordinator, "xmr-coordinator"),
            (&p.relayer, "xmr-lez-relayer"),
            (&p.admin, "xmr-lez-admin"),
            (&p.monerod, "monerod"),
            (&p.wallet_rpc, "monero-wallet-rpc"),
        ] {
            assert_eq!(*path, res.join(name));
        }
        assert_eq!(p.release, res);
        for mode in [Mode::Dev, Mode::Stagenet] {
            // Monero and LEZ bins are in the resources folder itself.
            assert_eq!(p.lez_bin(mode), res.as_path());
            assert_eq!(p.sequencer_service(mode), res.join("sequencer_service"));
            assert_eq!(p.lez_wallet(mode), res.join("wallet"));
        }
        assert_eq!(p.guests_dir(Mode::Dev), res.join("programs/development"));
        assert_eq!(p.guests_dir(Mode::Stagenet), res.join("programs/stage-a"));
        assert_eq!(p.guest_manifest(), res.join("programs/MANIFEST.json"));
        // No Python, script or alpha path at all.
        for e in [&p.python3, &p.lez_standalone, &p.build_sh] {
            assert_eq!(*e, PathBuf::new());
        }
        let all = format!("{p:?}");
        assert!(!all.contains("tools/monero") && !all.contains("target/release") && !all.contains("run/lez"), "{all}");
        // The overrides move the release programs and both modes' LEZ bins.
        let (o, l) = (PathBuf::from("/tmp/o"), PathBuf::from("/tmp/l"));
        let p = Programs::with_resources(&res, Some(o.clone()), Some(l.clone()));
        assert!(p.env_override() && p.release_from_env && p.lez_bin_dev_from_env && p.lez_bin_stagenet_from_env);
        assert_eq!(p.admin, o.join("xmr-lez-admin"));
        assert_eq!(p.monerod, res.join("monerod"));
        assert_eq!(p.sequencer_service(Mode::Stagenet), l.join("sequencer_service"));
        assert_eq!(p.guests_dir(Mode::Dev), res.join("programs/development"));
        // Alpha mode's guests: P05's committed ones.
        assert_eq!(Programs::in_alpha(Path::new("/a")).guests_dir(Mode::Stagenet), PathBuf::from("/a/lez/programs/prebuilt/v2/stage-a"));
        assert_eq!(policy(Mode::Dev), "development");
        assert_eq!(policy(Mode::Stagenet), "stage-a");
    }

    #[test]
    fn resources_mode_missing_names_package_files_and_no_toolchain() {
        let res_s = Scratch::new("resources");
        let res = res_s.0.clone();
        let p = Programs::in_resources(&res);
        // A toolchain with everything missing is ignored.
        let tc = Toolchain::resolve(|_| None);
        assert!(!tc.missing.is_empty());
        let dev = p.missing(&res, Mode::Dev, Some(&tc));
        assert_eq!(
            dev,
            [
                "xmr-observer",
                "xmr-coordinator",
                "xmr-lez-relayer",
                "xmr-lez-admin",
                "monerod",
                "monero-wallet-rpc",
                "sequencer_service",
                "wallet",
                "programs/development/xmr_attest.bin",
                "programs/development/xmr_consumer.bin",
                "programs/MANIFEST.json",
            ]
        );
        let st = p.missing(&res, Mode::Stagenet, Some(&tc));
        assert!(!st.contains(&"monerod".to_string()), "{st:?}");
        assert!(st.contains(&"programs/stage-a/xmr_attest.bin".to_string()), "{st:?}");
        for m in dev.iter().chain(&st) {
            assert!(!m.starts_with('/') && !m.starts_with('~'), "{m}");
            for gone in ["cargo", "risc0", "build.sh", ".cargo-home", "python", "lez_standalone"] {
                assert!(!m.contains(gone), "{m} names {gone}");
            }
        }
        // Everything there: programs executable, guests and manifest files.
        for f in RELEASE_PROGRAMS.iter().chain(&["monerod", "monero-wallet-rpc", "sequencer_service", "wallet"]) {
            touch(&res.join(f), true);
        }
        for pol in ["development", "stage-a"] {
            for g in GUESTS {
                touch(&res.join("programs").join(pol).join(g), false);
            }
        }
        touch(&res.join("programs/MANIFEST.json"), false);
        // No .cargo-home, no HOME toolchain, no python: nothing missing.
        assert_eq!(p.missing(&res, Mode::Dev, Some(&tc)), Vec::<String>::new());
        assert_eq!(p.missing(&res, Mode::Stagenet, None), Vec::<String>::new());
        assert!(p.all_present());
        // A program that is not executable is missing; a guest need not be.
        touch(&res.join("wallet"), false);
        assert_eq!(p.missing(&res, Mode::Dev, None), ["wallet"]);
        std::fs::remove_file(res.join("programs/stage-a/xmr_consumer.bin")).unwrap();
        assert_eq!(p.missing(&res, Mode::Stagenet, None), ["wallet", "programs/stage-a/xmr_consumer.bin"]);
        // Overrides are named by their variable.
        let o = Scratch::new("res-override");
        let p = Programs::with_resources(&res, Some(o.0.clone()), Some(o.0.clone()));
        let m = p.missing(&res, Mode::Dev, None);
        assert!(m.contains(&"$XMR_PILOT_PROGRAMS/xmr-lez-admin".to_string()) && m.contains(&"$XMR_LEZ_BIN_DIR/wallet".to_string()), "{m:?}");
        assert!(!m.contains(&"monerod".to_string()), "{m:?}");
    }

    /// X05 (RS L8): before the first spawn each bundled file must be a
    /// regular file owned by this user with no g+w or o+w; otherwise the
    /// engine's start is refused (`all_present`) and `missing` names it.
    #[test]
    fn bundled_files_with_a_loose_mode_are_missing_and_block_the_start() {
        let res_s = Scratch::new("modes");
        let res = res_s.0.clone();
        std::fs::set_permissions(&res, std::fs::Permissions::from_mode(0o755)).unwrap();
        for f in RELEASE_PROGRAMS.iter().chain(&["monerod", "monero-wallet-rpc", "sequencer_service", "wallet"]) {
            touch(&res.join(f), true);
        }
        for pol in ["development", "stage-a"] {
            for g in GUESTS {
                touch(&res.join("programs").join(pol).join(g), false);
            }
        }
        touch(&res.join("programs/MANIFEST.json"), false);
        let p = Programs::in_resources(&res);
        assert!(p.all_present());
        assert_eq!(p.unsafe_files(), Vec::<String>::new());
        let chmod = |rel: &str, mode: u32| std::fs::set_permissions(res.join(rel), std::fs::Permissions::from_mode(mode)).unwrap();
        // g+w on a program.
        chmod("monerod", 0o775);
        assert!(!p.all_present());
        assert_eq!(p.unsafe_files(), ["monerod (writable by group or others)"]);
        // Both modes' starts are refused, though stagenet never runs monerod.
        assert_eq!(p.missing(&res, Mode::Stagenet, None), ["monerod (writable by group or others)"]);
        chmod("monerod", 0o755);
        // o+w on a guest, and on a folder.
        chmod("programs/stage-a/xmr_attest.bin", 0o646);
        chmod("programs/development", 0o757);
        assert_eq!(p.missing(&res, Mode::Dev, None), ["programs/development/ (writable by group or others)", "programs/stage-a/xmr_attest.bin (writable by group or others)"]);
        chmod("programs/stage-a/xmr_attest.bin", 0o644);
        chmod("programs/development", 0o755);
        // A symbolic link is not a regular file, even to a good file.
        std::fs::rename(res.join("wallet"), res.join("wallet.real")).unwrap();
        std::os::unix::fs::symlink(res.join("wallet.real"), res.join("wallet")).unwrap();
        assert!(!p.all_present());
        assert_eq!(p.unsafe_files(), ["wallet (not a regular file)"]);
        std::fs::remove_file(res.join("wallet")).unwrap();
        std::fs::rename(res.join("wallet.real"), res.join("wallet")).unwrap();
        // The plugin folder itself.
        std::fs::set_permissions(&res, std::fs::Permissions::from_mode(0o777)).unwrap();
        assert_eq!(p.unsafe_files(), ["the plugin folder (writable by group or others)"]);
        std::fs::set_permissions(&res, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(p.all_present());
        assert_eq!(p.missing(&res, Mode::Dev, None), Vec::<String>::new());
        // Ownership: root's files pass (a Nix store), another user's fail.
        // A root-owned file and folder, by their real paths: on Linux /bin
        // is a link to usr/bin and /bin/sh one to dash, and a link is never
        // a regular file or a folder here (CI2, F3). Resolved, /bin/sh and
        // /bin are a real file and folder of root's on macOS and Linux.
        use std::os::unix::fs::MetadataExt;
        let sh = std::fs::canonicalize("/bin/sh").unwrap();
        let bin = std::fs::canonicalize("/bin").unwrap();
        for p in [&sh, &bin] {
            assert_eq!(std::fs::symlink_metadata(p).unwrap().uid(), 0, "{} must be root's for this case", p.display());
        }
        assert_eq!(mode_problem(&sh, false), None, "{}", sh.display());
        assert_eq!(mode_problem(&bin, true), None, "{}", bin.display());
        assert_eq!(mode_problem(Path::new("/nonexistent-x05"), false), None, "missing is missing, not unsafe");
        assert_eq!(mode_problem(&bin, false), Some("not a regular file"));
        assert_eq!(mode_problem(&sh, true), Some("not a folder"));
        // Where /bin is a link (Linux), it is refused as a folder.
        if std::fs::symlink_metadata("/bin").unwrap().file_type().is_symlink() {
            assert_eq!(mode_problem(Path::new("/bin"), true), Some("not a folder"));
        }
        // Alpha mode: the developer's folders are not checked.
        let a = Programs::in_alpha(&res);
        assert!(a.unsafe_files().is_empty());
    }

    #[test]
    fn resources_kind_is_bundled_only_without_any_override() {
        let res = PathBuf::from("/r");
        let none = |_: &str| None;
        assert_eq!(resources_kind(&Programs::in_resources(&res), none), "bundled");
        // Empty variables are unset.
        assert_eq!(resources_kind(&Programs::in_resources(&res), |_: &str| Some("".into())), "bundled");
        for k in ["XMR_ALPHA_DIR", "XMR_PILOT_PROGRAMS", "XMR_PILOT_BIN", "XMR_LEZ_BIN_DIR"] {
            let env = move |q: &str| (q == k).then(|| std::ffi::OsString::from("/x"));
            assert_eq!(resources_kind(&Programs::in_resources(&res), env), "override", "{k}");
        }
        // XMR_PILOT_PORT_BASE is no override.
        let env = |q: &str| (q == "XMR_PILOT_PORT_BASE").then(|| std::ffi::OsString::from("19000"));
        assert_eq!(resources_kind(&Programs::in_resources(&res), env), "bundled");
        assert_eq!(resources_kind(&Programs::with_resources(&res, Some("/o".into()), None), none), "override");
        assert_eq!(resources_kind(&Programs::with_resources(&res, None, Some("/l".into())), none), "override");
        assert_eq!(resources_kind(&Programs::in_alpha(&res), none), "override");
    }

    #[test]
    fn the_data_tree_keeps_every_write_under_data() {
        let data = PathBuf::from("/Users/nobody/Library/Application Support/x/data");
        let res = PathBuf::from("/Users/nobody/Library/x/plugins/xmr_attestation_alpha");
        let l = Layout::with_programs(data.clone(), res.clone(), Programs::in_resources(&res));
        let (dev, st) = (l.mode(Mode::Dev), l.mode(Mode::Stagenet));
        assert_eq!(dev.lez_dir(), data.join("dev/lez"));
        assert_eq!(dev.lez_bin_dir(), data.join("dev/lez/bin"));
        assert_eq!(st.lez_dir(), data.join("stagenet/lez"));
        assert_eq!(st.lez_bin_dir(), data.join("stagenet/lez/bin"));
        assert_eq!(dev.ringdb_dir(), data.join("dev/secrets/ringdb"));
        assert_eq!(st.ringdb_dir(), data.join("stagenet/secrets/ringdb"));
        assert_eq!(st.funder_dir(), Some(data.join("stagenet/funder")));
        assert_eq!(dev.funder_dir(), None);
        assert_eq!(l.funder_wallet_dir(), data.join("stagenet/funder"));
        assert_eq!(l.funder_password_file(), data.join("stagenet/secrets/funder.password"));
        for w in [l.funder_wallet_dir(), l.funder_password_file(), l.lock_file(), dev.lez_bin_dir(), st.ringdb_dir(), st.coordinator_dir()] {
            assert!(w.starts_with(&data) && !w.starts_with(&res), "{w:?}");
        }
        // Alpha mode keeps the alpha's funder (the developer override).
        let a = Layout::with_programs(data.clone(), PathBuf::from("/a"), Programs::in_alpha(Path::new("/a")));
        assert_eq!(a.funder_wallet_dir(), PathBuf::from("/a/run/wallets"));
        assert_eq!(a.funder_password_file(), PathBuf::from("/a/run/secrets/funder.password"));
    }

    #[test]
    fn launchd_path_is_macos_only() {
        #[cfg(target_os = "macos")]
        assert_eq!(CHILD_PATH, LAUNCHD_PATH);
        #[cfg(not(target_os = "macos"))]
        assert_eq!(CHILD_PATH, "/usr/bin:/bin");
        assert!(CHILD_PATH.split(':').all(|d| d.starts_with('/')));
    }

    #[test]
    fn each_modes_lez_chain_has_its_own_ports_in_the_block() {
        assert_eq!(lez_ports(Mode::Dev, 18700), (18740, 18741));
        assert_eq!(lez_ports(Mode::Stagenet, 18700), (18790, 18791));
        let dev = Ports::at(Mode::Dev, 19300);
        assert_eq!(lez_ports(Mode::Dev, 19300), (dev.lez_rpc, dev.lez_ops));
        for b in [1024u16, 19000, 65436] {
            let (r, o) = lez_ports(Mode::Stagenet, b);
            assert!(u32::from(o) < u32::from(b) + u32::from(BLOCK) && r > b);
            // `Ports` carries them, each once, clear of every other port.
            let st = Ports::at(Mode::Stagenet, b);
            assert_eq!((st.lez_rpc, st.lez_ops), (r, o));
            let all = st.all();
            assert_eq!(all.iter().filter(|p| **p == r || **p == o).count(), 2);
            let mut uniq = all.clone();
            uniq.sort_unstable();
            uniq.dedup();
            assert_eq!(uniq.len(), all.len());
        }
    }
}
