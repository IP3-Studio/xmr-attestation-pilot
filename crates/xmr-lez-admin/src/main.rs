//! `xmr-lez-admin` (spec/LEZ-PROGRAMS-v1-alpha.md 7.6, 8.2): deployment
//! setup, funding, program deploys and their readback, set registration,
//! allow lists, pauses, consumer configuration, agreements and agreement
//! blocks. Every command prints one JSON object and exits 0 when the
//! requested state holds, 2 when LEZ or a local check refused, 3 when the
//! outcome is still open, 1 on any other error (design 7.1).

mod admin;
mod args;
mod checks;
mod coord;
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
xmr-lez-admin <command> --deployment NAME [--root DIR] …
  init            --port P [--kind stagenet|dev|app-dev|throwaway] [--block-interval 15s] [--bin-dir DIR] [--copy-binaries]
                  [--policy stage-a|development] [--app-id ID] [--genesis-balance N] [--relayer-funding N]
  build-programs  [--build-root DIR]
  deploy          [--immutable]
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
--root DIR: throwaway (under $TMPDIR) and app-dev (absolute, never under alpha/run) only; stagenet and dev live in alpha/run/lez.";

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
    l.check_deployment(&d)?;
    let c = connect(&l.dep_dir()).map_err(|e| Fail::Error(e.to_string()))?;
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

fn dispatch(a: &Args) -> Out {
    match a.command.as_str() {
        "init" => setup::init(a),
        "build-programs" => setup::build_programs(a),
        "deploy" => setup::deploy(a),
        "fund" => setup::fund(a),
        "register-set" => admin::register_set(a),
        "allow-set" => admin::allow_set(a),
        "disallow-set" => admin::disallow_set(a),
        "pause-app" => admin::app_paused(a, true),
        "unpause-app" => admin::app_paused(a, false),
        "consumer-config" => admin::consumer_config(a),
        "consumer-pause" => admin::consumer_paused(a, true),
        "consumer-unpause" => admin::consumer_paused(a, false),
        "create-agreement" => admin::create_agreement(a),
        "block-agreement" => admin::block_agreement(a),
        "show" => show::show(a),
        other => Err(Fail::usage(format!("unknown command {other:?}"))),
    }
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
