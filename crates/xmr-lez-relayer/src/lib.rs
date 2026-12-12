//! `xmr-lez-relayer` (spec/LEZ-PROGRAMS-v1-alpha.md, revision 2, sections
//! 7.3 to 7.5): `publish`, `consume`, `status`, `registry` and `plan`.
//!
//! The relayer is untrusted transport: it can delay or drop, but it cannot
//! change a statement (the hash binds it) or invent approvals. Everything
//! that touches LEZ or the wallet goes through `xmr-lez-client`.
//!
//! - [`args`]: the command line of 7.3.
//! - [`package`]: R2, the coordinator's package read with the alpha's strict
//!   JSON rules (`ADDENDUM` 7, `xmr-pilot-json`).
//! - [`approvals`]: R5, the approval selection (the valid ones sorted by
//!   `observer_id` bytes, the first t).
//! - [`common`]: R1, R6 and the shared output rules (one JSON object, u64 as
//!   decimal strings, exit 0 / 2 / 3 / 1 as 7.1 says).
//! - [`publish`] (R1 to R13), [`consume`] (K1 to K6 and the submit steps),
//!   [`status`], [`registry`], [`plan`].
//! - [`evidence`]: R7's equivocation evidence, built from the publication
//!   transaction.
//! - [`render`]: the JSON form of every record.

pub mod approvals;
pub mod args;
pub mod common;
pub mod consume;
pub mod evidence;
pub mod package;
pub mod plan;
pub mod publish;
pub mod registry;
pub mod render;
pub mod status;

#[cfg(test)]
pub(crate) mod testkit;

#[cfg(test)]
mod examples;
#[cfg(test)]
mod live_fixtures;

use std::path::{Path, PathBuf};
use std::time::Duration;

use serde_json::json;
use xmr_lez_client::{connect, PollPolicy};

pub use common::{Env, Report};

/// The relayer's wallet home: `deployment.json`'s `relayer.wallet_home`, or
/// the layout of design 7.1, `<run>/secrets/<deployment>/relayer-wallet`,
/// where `<run>` is the folder holding the deployment folder.
pub fn relayer_wallet_home(dir: &Path, d: &xmr_lez_client::Deployment) -> PathBuf {
    match &d.relayer.wallet_home {
        Some(home) => PathBuf::from(home),
        None => dir.parent().unwrap_or(Path::new(".")).join("secrets").join(&d.name).join("relayer-wallet"),
    }
}

/// The whole CLI: parse, connect (R1's file part), run, and return what to
/// print and the exit status.
pub fn run_cli(argv: &[String]) -> Report {
    let cli = match args::parse(argv) {
        Ok(c) => c,
        Err(why) => return Report::usage(&why),
    };
    let conn = match connect(&cli.deployment) {
        Ok(c) => c,
        Err(e) => {
            return Report {
                json: json!({"command": cli.command.name(), "stage": "error",
                             "detail": format!("cannot load deployment.json: {e}")}),
                exit: 1,
            }
        }
    };
    let wallet = conn.wallet(relayer_wallet_home(&cli.deployment, &conn.deployment));
    let sleep = |d: Duration| std::thread::sleep(d);
    let identity = || conn.recheck();
    let env = Env {
        conn: &conn,
        wallet: &wallet,
        common: cli.common,
        poll: PollPolicy { wait_blocks: cli.common.wait_blocks, ..PollPolicy::default() },
        sleep: &sleep,
        identity: &identity,
    };
    run(&env, &cli.command)
}

/// Runs one parsed command against a connection (tests use a scripted one).
pub fn run<T: xmr_lez_client::Transport, W: xmr_lez_client::WalletExec>(env: &Env<'_, T, W>, cmd: &args::Command) -> Report {
    use args::{Command, PlanOp};
    match cmd {
        Command::Publish { package } => publish::publish(env, package),
        Command::Consume { package, action_reference } => consume::consume(env, package, *action_reference),
        Command::Status { app_id, agreement_id } => status::status(env, app_id, agreement_id),
        Command::Registry(target) => registry::registry(env, target),
        Command::Plan { op: PlanOp::Publish, package, .. } => plan::plan_publish(env, package),
        Command::Plan { op: PlanOp::Consume, package, action_reference } => {
            plan::plan_consume(env, package, *action_reference)
        }
    }
}
