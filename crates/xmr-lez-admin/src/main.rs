//! `xmr-lez-admin` (spec/LEZ-PROGRAMS-v1-alpha.md 7.6, 8.2): deployment
//! setup, funding, program deploys and their readback, set registration,
//! allow lists, pauses, consumer configuration, agreements and agreement
//! blocks. Every command prints one JSON object and exits 0 when the
//! requested state holds, 2 when LEZ or a local check refused, 3 when the
//! outcome is still open, 1 on any other error (design 7.1).
//!
//! Program ABI v2 only (phase G design 2.3, review-security M5): every
//! command but `init` refuses a deployment whose `deployment.json` lacks
//! `"programs_abi": "v2"`, before anything else (fail closed; an absent
//! field is not v1). v1 deployments are operated only with the frozen v1
//! binaries built from commit 4e6c29a (design 2.5, 2.6).

mod admin;
mod args;
mod checks;
mod coord;
mod expected_images;
mod layout;
mod rjson;
mod run;
mod setup;
mod show;
mod sweep;

use std::path::PathBuf;

use serde_json::{json, Value};
use xmr_lez_client::connect::{connect, Connection};
use xmr_lez_client::rpc::HttpTransport;
use xmr_lez_client::wallet::Wallet;

use crate::args::Args;
use crate::checks::Refusal;
use crate::layout::Layout;

/// The program ABI these tools operate (design 2.3), and its key in
/// `deployment.json`.
pub const PROGRAMS_ABI: &str = "v2";
pub const PROGRAMS_ABI_KEY: &str = "programs_abi";

/// Why a command stopped.
#[derive(Debug)]
pub enum Fail {
    /// Bad arguments (exit 1).
    Usage(String),
    /// Any other error (exit 1).
    Error(String),
    /// A local check refused; nothing was sent (exit 2).
    Refused(Refusal),
    /// The sequencer failed the identity check of 8.1 (exit 1).
    Sequencer { label: String, reason: String },
}

impl Fail {
    pub fn usage(s: impl Into<String>) -> Fail {
        Fail::Usage(s.into())
    }

    /// The message of a usage or error failure (the others' kind name).
    pub fn text(&self) -> String {
        match self {
            Fail::Usage(s) | Fail::Error(s) => s.clone(),
            Fail::Refused(_) => "refused".into(),
            Fail::Sequencer { label, .. } => format!("sequencer {label}"),
        }
    }
}

impl From<Refusal> for Fail {
    fn from(r: Refusal) -> Fail {
        Fail::Refused(r)
    }
}

/// A command's result: its JSON and its exit status.
pub type Out = Result<(Value, i32), Fail>;

pub const USAGE: &str = "\
xmr-lez-admin <command> --deployment NAME [--root DIR | --alpha DIR] …
  init            --port P [--kind stagenet|dev|app-dev|app-stagenet|throwaway] [--block-interval 15s] [--bin-dir DIR] [--copy-binaries]
                  [--policy stage-a|development] [--app-id ID] [--genesis-balance N] [--relayer-funding N]
  install-programs --from DIR      (DIR holds MANIFEST.json and <policy>/*.bin; DIR=<that>/<policy> also works)
  deploy          --immutable
  fund            --initial-key HEX --amount N
  register-set    --observers FILE
  allow-set       --app-id ID --set-id HEX
  disallow-set    --app-id ID --set-id HEX [--emergency]
  pause-app | unpause-app            --app-id ID
  consumer-config --app-id ID --allowed-set HEX… --min-threshold T --max-amount ATOMIC [--emergency]
                  [--expect-allowed-set HEX…|none]
  consumer-pause | consumer-unpause  --app-id ID [--reason TEXT]
  create-agreement --coordinator-data DIR --agreement HEX [--beneficiary ACCOUNT]
  block-agreement  --app-id ID --agreement HEX --reason TEXT
  show            [--app-id ID]
--root DIR: throwaway (under $TMPDIR, /tmp, /private/tmp or /private/var/folders), app-dev and app-stagenet (absolute, never under alpha/run) only.
stagenet and dev take no --root: they live in <alpha>/run/lez and need --alpha DIR or $XMR_ALPHA_DIR (no default).
Every command but init refuses a deployment without \"programs_abi\": \"v2\" (v1 deployments: the frozen v1 tools).";

/// The deployment's layout from `--deployment`, `--root` and `--alpha`.
pub fn layout(a: &Args) -> Result<Layout, Fail> {
    Layout::new(layout::alpha_dir(a.get("--alpha")), a.get("--root"), a.req("--deployment")?)
}

/// R1 (design 7.6: every command starts with it): load `deployment.json`,
/// check kind against root, that `init` completed (8.2 step 1: a deployment
/// whose sweep did not complete is not used), the secrets tree's modes and
/// the sequencer's identity (8.1). Anything but `ok` stops the command.
pub fn open(l: &Layout) -> Result<(Connection<HttpTransport>, Vec<String>), Fail> {
    let (c, warnings) = open_any(l)?;
    require_init(&c.deployment)?;
    Ok((c, warnings))
}

/// Refuses a deployment whose `deployment.json` does not say
/// `"programs_abi": "v2"` (design 2.3, review-security M5): absent, another
/// value or another type are all refused, never read as v1.
pub fn require_abi(d: &xmr_lez_client::files::Deployment) -> Result<(), Fail> {
    match d.extra.get(PROGRAMS_ABI_KEY) {
        Some(Value::String(s)) if s == PROGRAMS_ABI => Ok(()),
        other => Err(checks::refusal(
            "UnsupportedProgramsAbi",
            format!(
                "deployment.json has programs_abi {}; this tool operates only ABI v2 deployments (\"programs_abi\": \"v2\"). A v1 deployment is operated only with the frozen v1 binaries built from 4e6c29a (design 2.5, 2.6)",
                other.map(Value::to_string).unwrap_or_else(|| "absent".into())
            ),
        )
        .into()),
    }
}

/// [`require_abi`] on `--deployment`'s `deployment.json`, read from disk
/// only (no port is reached first).
pub fn require_abi_of(a: &Args) -> Result<(), Fail> {
    let l = layout(a)?;
    let d = xmr_lez_client::files::Deployment::load(&l.dep_dir()).map_err(|e| Fail::Error(e.to_string()))?;
    require_abi(&d)
}

/// Refuses a deployment whose `init` did not complete (8.2 step 1).
pub fn require_init(d: &xmr_lez_client::files::Deployment) -> Result<(), Fail> {
    if setup::init_complete(d) {
        return Ok(());
    }
    Err(checks::refusal(
        "InitIncomplete",
        "init did not complete on this deployment (deployment.json has no complete init marker), so it is not used; remove its folders and run init again",
    )
    .into())
}

/// [`open`] without the init marker: `init` itself, before it is complete.
pub fn open_any(l: &Layout) -> Result<(Connection<HttpTransport>, Vec<String>), Fail> {
    // The kind, root, port, policy and homes are checked before anything
    // reaches the port deployment.json names (fix-pilot, review-tools M1).
    let d = xmr_lez_client::files::Deployment::load(&l.dep_dir()).map_err(|e| Fail::Error(e.to_string()))?;
    require_abi(&d)?;
    l.check_deployment(&d)?;
    let c = connect(&l.dep_dir()).map_err(|e| Fail::Error(e.to_string()))?;
    require_abi(&c.deployment)?;
    l.check_deployment(&c.deployment)?;
    let warnings = xmr_lez_client::modes::check_and_fix_tree(&l.secrets())
        .map_err(|e| Fail::Error(format!("{}: {e}", l.secrets().display())))?
        .iter()
        .map(|w| w.to_string())
        .collect();
    if !c.is_ok() {
        return Err(Fail::Sequencer {
            label: c.sequencer.label().to_owned(),
            reason: c.sequencer.reason().unwrap_or("").to_owned(),
        });
    }
    Ok((c, warnings))
}

/// The admin's wallet driver, pinned to the deployment's port and zone.
pub fn admin_wallet(c: &Connection<HttpTransport>) -> Result<Wallet, Fail> {
    let home = c.deployment.admin.wallet_home.clone().ok_or_else(|| Fail::Error("deployment.json has no admin wallet home".into()))?;
    Ok(c.wallet(PathBuf::from(home)))
}

type Command = fn(&Args) -> Out;

fn pause_app(a: &Args) -> Out {
    admin::app_paused(a, true)
}
fn unpause_app(a: &Args) -> Out {
    admin::app_paused(a, false)
}
fn consumer_pause(a: &Args) -> Out {
    admin::consumer_paused(a, true)
}
fn consumer_unpause(a: &Args) -> Out {
    admin::consumer_paused(a, false)
}

/// Every command. All but `init` (which creates the deployment) operate an
/// existing one, so [`dispatch`] checks its ABI first.
const COMMANDS: [(&str, Command); 15] = [
    ("init", setup::init),
    ("install-programs", setup::install_programs),
    ("deploy", setup::deploy),
    ("fund", setup::fund),
    ("register-set", admin::register_set),
    ("allow-set", admin::allow_set),
    ("disallow-set", admin::disallow_set),
    ("pause-app", pause_app),
    ("unpause-app", unpause_app),
    ("consumer-config", admin::consumer_config),
    ("consumer-pause", consumer_pause),
    ("consumer-unpause", consumer_unpause),
    ("create-agreement", admin::create_agreement),
    ("block-agreement", admin::block_agreement),
    ("show", show::show),
];

fn dispatch(a: &Args) -> Out {
    let Some((name, run)) = COMMANDS.iter().find(|(n, _)| *n == a.command) else {
        if a.command == "build-programs" {
            return Err(Fail::usage(
                "build-programs is gone: ABI v2 guests are prebuilt and verified by install-programs --from DIR (design 2.3)",
            ));
        }
        return Err(Fail::usage(format!("unknown command {:?}", a.command)));
    };
    if *name != "init" {
        // RS M5: fail closed on anything but an ABI v2 deployment, before
        // the command reaches its sequencer, wallets or files.
        require_abi_of(a)?;
    }
    run(a)
}

fn failure_json(command: &str, deployment: Option<&str>, f: &Fail) -> (Value, i32) {
    let mut v = json!({"command": command});
    if let Some(d) = deployment {
        v["deployment"] = json!(d);
    }
    let status = match f {
        Fail::Usage(why) => {
            v["stage"] = json!("error");
            v["detail"] = json!(why);
            v["usage"] = json!(USAGE);
            1
        }
        Fail::Error(why) => {
            v["stage"] = json!("error");
            v["detail"] = json!(why);
            1
        }
        Fail::Refused(r) => {
            v["stage"] = json!("refused_locally");
            v["code_name"] = json!(r.name);
            if let Some(code) = xmr_lez_client::wire::ExitCode::from_name(&r.name) {
                v["code"] = json!(code.code());
            }
            v["detail"] = json!(r.detail);
            if let Some(extra) = r.extra.as_object() {
                for (k, x) in extra {
                    v[k] = x.clone();
                }
            }
            2
        }
        Fail::Sequencer { label, reason } => {
            v["stage"] = json!("unknown");
            v["sequencer"] = json!(label);
            v["detail"] = json!(format!("the sequencer failed the identity check (design 8.1); nothing was sent: {reason}"));
            1
        }
    };
    (v, status)
}

fn main() {
    // Every file the tool or its children (wallet, sequencer, build) create
    // is private (design 7.1).
    // SAFETY: umask has no preconditions.
    unsafe {
        libc::umask(0o077);
    }
    let argv: Vec<String> = std::env::args().skip(1).collect();
    let (value, status) = match Args::parse(&argv) {
        Err(f) => failure_json(argv.first().map(String::as_str).unwrap_or(""), None, &f),
        Ok(a) if a.command == "help" || a.command == "--help" => (json!({"usage": USAGE}), 0),
        Ok(a) => match dispatch(&a) {
            Ok((mut v, status)) => {
                if v.get("command").is_none() {
                    v["command"] = json!(a.command);
                }
                (v, status)
            }
            Err(f) => failure_json(&a.command, a.get("--deployment"), &f),
        },
    };
    println!("{}", serde_json::to_string_pretty(&value).unwrap_or_else(|_| "{}".into()));
    std::process::exit(status);
}

#[cfg(test)]
mod tests {
    use super::*;
    use xmr_lez_client::files::{Deployment, DEPLOYMENT_FORMAT};
    use xmr_lez_client::wire::ids;

    fn args(v: &[&str]) -> Args {
        Args::parse(&v.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>()).unwrap()
    }

    /// A complete-init throwaway deployment.json under `$TMPDIR` with `abi`.
    fn on_disk(tag: &str, abi: Option<Value>) -> (std::path::PathBuf, String) {
        let dir = std::env::temp_dir().join(format!("xmr-a01-main-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        xmr_lez_client::modes::create_private_dir(&dir).unwrap();
        let root = dir.canonicalize().unwrap().join("lez");
        let root_s = root.to_str().unwrap().to_owned();
        let l = Layout::new(layout::alpha_dir(None), Some(&root_s), "t").unwrap();
        let mut v = json!({
            "format": DEPLOYMENT_FORMAT, "name": "t", "kind": "throwaway", "port": 18856,
            "zone_id": "ab".repeat(32), "policy": "stage-a", "app_id": setup::DEFAULT_APP_ID, "lez_commit": setup::LEZ_COMMIT,
            "block_interval": "2s", "sequencer_home": l.sequencer_home().display().to_string(), "bin_dir": "/nonexistent/bin",
            "admin": {"account_id": ids::to_base58(&[0xAD; 32]), "initial_key": format!("00{}", "11".repeat(32))},
            "relayer": {"account_id": ids::to_base58(&[0xBE; 32]), "initial_key": format!("00{}", "22".repeat(32))},
            "init": {"complete": true, "at": "t"},
        });
        if let Some(abi) = abi {
            v[PROGRAMS_ABI_KEY] = abi;
        }
        let d: Deployment = serde_json::from_value(v).unwrap();
        xmr_lez_client::modes::create_private_dir(&l.dep_dir()).unwrap();
        d.save(&l.dep_dir()).unwrap();
        (dir, root_s)
    }

    /// RS M5: every command but init refuses a deployment without
    /// `"programs_abi": "v2"` before it reaches anything (no sequencer runs
    /// here: a command that got further would fail differently).
    #[test]
    fn every_command_but_init_refuses_a_deployment_without_abi_v2() {
        assert_eq!(COMMANDS.len(), 15);
        for abi in [None, Some(json!("v1")), Some(json!(2)), Some(json!(null))] {
            let (dir, root) = on_disk("abi", abi.clone());
            for (name, _) in COMMANDS.iter().filter(|(n, _)| *n != "init") {
                match dispatch(&args(&[name, "--deployment", "t", "--root", &root])) {
                    Err(Fail::Refused(r)) => {
                        assert_eq!(r.name, "UnsupportedProgramsAbi", "{name} {abi:?}");
                        let (v, status) = failure_json(name, Some("t"), &Fail::Refused(r));
                        assert_eq!((status, v["stage"].as_str()), (2, Some("refused_locally")));
                    }
                    other => panic!("{name} {abi:?}: {other:?}"),
                }
            }
            std::fs::remove_dir_all(&dir).unwrap();
        }
        // With v2 the gate passes, and the command goes on to its own checks
        // (install-programs: its --from).
        let (dir, root) = on_disk("v2", Some(json!("v2")));
        match dispatch(&args(&["install-programs", "--deployment", "t", "--root", &root, "--from", "/nonexistent/programs"])) {
            Err(Fail::Usage(why)) => assert!(why.contains("no MANIFEST.json"), "{why}"),
            other => panic!("{other:?}"),
        }
        match dispatch(&args(&["deploy", "--deployment", "t", "--root", &root])) {
            Err(Fail::Refused(r)) => assert_eq!(r.name, "ImmutableRequired"),
            other => panic!("{other:?}"),
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// build-programs is gone; the usage names install-programs and no
    /// build-programs line.
    #[test]
    fn build_programs_is_gone() {
        match dispatch(&args(&["build-programs", "--deployment", "t"])) {
            Err(Fail::Usage(why)) => assert!(why.contains("install-programs"), "{why}"),
            other => panic!("{other:?}"),
        }
        assert!(!USAGE.contains("build-programs") && USAGE.contains("install-programs --from DIR") && USAGE.contains("deploy          --immutable"));
        assert!(USAGE.contains("app-dev|app-stagenet|throwaway") && USAGE.contains("--alpha DIR or $XMR_ALPHA_DIR"));
        for (name, _) in COMMANDS {
            assert!(USAGE.contains(name), "{name} is not in the usage");
        }
        assert!(matches!(dispatch(&args(&["nonsense"])), Err(Fail::Usage(_))));
    }

    /// 0.2.1 design 6.3: the usage names every temporary folder a throwaway
    /// root may lie in, as `layout::temp_roots` accepts and README:32 lists.
    #[test]
    fn usage_names_the_throwaway_roots() {
        let line = USAGE.lines().find(|l| l.starts_with("--root DIR:")).expect("a --root line");
        assert_eq!(
            line,
            "--root DIR: throwaway (under $TMPDIR, /tmp, /private/tmp or /private/var/folders), app-dev and app-stagenet (absolute, never under alpha/run) only."
        );
        let readme = include_str!("../README.md");
        let bullet = readme.lines().find(|l| l.starts_with("- Kind `throwaway`:")).expect("README's throwaway bullet");
        assert!(bullet.contains("`$TMPDIR`"), "{bullet}");
        // The folders layout accepts besides $TMPDIR (temp_dir()) are these
        // three, and both texts name each.
        let fixed = ["/tmp", "/private/tmp", "/private/var/folders"];
        let roots = layout::temp_roots();
        assert!(roots.ends_with(&fixed.map(std::path::PathBuf::from)), "{roots:?}");
        for t in fixed {
            assert!(line.contains(&format!(" {t}")), "{t} is not in the usage");
            assert!(bullet.contains(&format!("`{t}`")), "{t} is not in README's throwaway bullet");
        }
    }
}
