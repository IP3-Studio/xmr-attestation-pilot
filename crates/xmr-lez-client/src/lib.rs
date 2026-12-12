//! LEZ client for the XMR attestation pilot (spec/LEZ-PROGRAMS-v1-alpha.md,
//! revision 2: section 1 "Client library", 2.4 item 4, 6.3, 7.1, 7.2, 7.5, 8.1).
//! The relayer, the admin tool and the Basecamp app (`xmr-pilot`) share it.
//!
//! - [`rpc`]: JSON-RPC over plain HTTP to `127.0.0.1` (positional params,
//!   `lez/sequencer/service/rpc/src/lib.rs`), behind a [`rpc::Transport`]
//!   trait; [`rpc::ScriptedTransport`] scripts replies for tests.
//! - [`readback`]: the presence rule and the consistent reads of 2.4 item 4,
//!   and one reader per record kind (decoding with `xmr-lez-wire`).
//! - [`wallet`]: the `wallet` subprocess driver of 7.1 and 7.2: config,
//!   environment, lock, file modes, argument builders and output parsers.
//! - [`shapes`]: the transaction shapes of 3.4 as [`wallet::ProgramCall`]s.
//! - [`files`]: `deployment.json`, `tx-log.jsonl`, `agreements.jsonl`.
//! - [`identity`]: the sequencer identity check of 8.1 (`ok`, `down`, `unknown`).
//! - [`connect`]: R1 and K1: load `deployment.json`, open the client, check
//!   the sequencer.
//! - [`extract`]: R7's search for a `Publish` inside transaction bytes.
//! - [`submit`]: the dry run, send, poll, receipt and readback steps R10 to
//!   R13, the resume rule of R9 and K6, and the stages of 7.5.
//! - [`modes`], [`lock`]: the 0700/0600 checks and the per-home lock (7.1).
//!
//! Nothing secret is logged: wallet output is parsed in memory and never put
//! into an error message, a log line or a `Debug` string (see
//! [`wallet::WalletOutput`]); the first run's output, which holds the
//! recovery phrase, goes only to the first-run file.

pub use xmr_lez_wire as wire;

pub mod b64;
pub mod connect;
pub mod extract;
pub mod files;
pub mod identity;
pub mod lock;
pub mod modes;
pub mod readback;
pub mod rpc;
pub mod shapes;
pub mod submit;
pub mod time;
pub mod wallet;

pub use connect::{connect, Connection};
pub use extract::{find_publish, FoundPublish};
pub use files::{AgreementsLog, Deployment, TxLog, TxLogEntry};
pub use identity::{check_sequencer, SequencerState, SystemProbe};
pub use readback::{consistent_read, Consistent, Presence, Reader, Verdict};
pub use rpc::{HttpTransport, Rpc, RpcError, ScriptedTransport, Transport};
pub use submit::{resume, submit, Op, Outcome, Plan, PollPolicy, Readback, Stage, SubmitEnv};
pub use wallet::{ProgramCall, Wallet, WalletExec, WalletOutput};
