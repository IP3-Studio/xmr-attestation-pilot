//! The command line of design 7.3:
//!
//! ```text
//! xmr-lez-relayer --deployment DIR publish  --package attestation.json
//! xmr-lez-relayer --deployment DIR consume  --package attestation.json [--action-reference HEX]
//! xmr-lez-relayer --deployment DIR status   --app-id ID --agreement-id HEX
//! xmr-lez-relayer --deployment DIR registry (--app-id ID | --set-id HEX)
//! xmr-lez-relayer --deployment DIR plan     (publish | consume) --package attestation.json
//! common: [--expiry-margin BLOCKS (default 3)] [--wait-blocks N (default 60)]
//! ```
//!
//! Options may come before or after the command. Hex values are exactly 64
//! lowercase hex digits and numbers decimal (`ADDENDUM` 7's patterns); each
//! option may be given once.

use std::collections::BTreeMap;
use std::path::PathBuf;

use xmr_attest_protocol::hex;
use xmr_pilot_json::strict_json::dec_u64;

pub const USAGE: &str = "usage: xmr-lez-relayer --deployment DIR <command> [options]
  publish  --package attestation.json
  consume  --package attestation.json [--action-reference HEX]
  status   --app-id ID --agreement-id HEX
  registry (--app-id ID | --set-id HEX)
  plan     (publish | consume) --package attestation.json [--action-reference HEX]
common: [--expiry-margin BLOCKS (default 3)] [--wait-blocks N (default 60)]";

pub const DEFAULT_EXPIRY_MARGIN: u64 = 3;
pub const DEFAULT_WAIT_BLOCKS: u64 = 60;

/// `--expiry-margin` and `--wait-blocks`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Common {
    pub expiry_margin: u64,
    pub wait_blocks: u64,
}

impl Default for Common {
    fn default() -> Common {
        Common { expiry_margin: DEFAULT_EXPIRY_MARGIN, wait_blocks: DEFAULT_WAIT_BLOCKS }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PlanOp {
    Publish,
    Consume,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RegistryTarget {
    AppId(String),
    SetId([u8; 32]),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Command {
    Publish { package: PathBuf },
    Consume { package: PathBuf, action_reference: Option<[u8; 32]> },
    Status { app_id: String, agreement_id: [u8; 32] },
    Registry(RegistryTarget),
    Plan { op: PlanOp, package: PathBuf, action_reference: Option<[u8; 32]> },
}

impl Command {
    pub fn name(&self) -> &'static str {
        match self {
            Command::Publish { .. } => "publish",
            Command::Consume { .. } => "consume",
            Command::Status { .. } => "status",
            Command::Registry(_) => "registry",
            Command::Plan { .. } => "plan",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Cli {
    pub deployment: PathBuf,
    pub command: Command,
    pub common: Common,
}

const OPTIONS: [&str; 8] = [
    "--deployment",
    "--package",
    "--action-reference",
    "--app-id",
    "--agreement-id",
    "--set-id",
    "--expiry-margin",
    "--wait-blocks",
];

fn hex32(name: &str, v: &str) -> Result<[u8; 32], String> {
    hex::decode32(v).map_err(|_| format!("{name}: expected 64 lowercase hex digits"))
}

fn number(name: &str, v: &str) -> Result<u64, String> {
    dec_u64(v).ok_or_else(|| format!("{name}: expected a decimal number (0|[1-9][0-9]*, at most 2^64-1)"))
}

/// Parses the arguments after the program name.
pub fn parse(argv: &[String]) -> Result<Cli, String> {
    let mut opts: BTreeMap<&str, String> = BTreeMap::new();
    let mut positional: Vec<&str> = Vec::new();
    let mut it = argv.iter();
    while let Some(a) = it.next() {
        if a == "--help" || a == "-h" {
            return Err(USAGE.into());
        }
        if a.starts_with("--") {
            let name = OPTIONS.iter().find(|o| **o == a.as_str()).ok_or_else(|| format!("unknown option {a}\n{USAGE}"))?;
            let value = it.next().ok_or_else(|| format!("{a} needs a value"))?;
            if opts.insert(name, value.clone()).is_some() {
                return Err(format!("{a} given twice"));
            }
        } else {
            positional.push(a.as_str());
        }
    }
    let deployment = PathBuf::from(opts.remove("--deployment").ok_or_else(|| format!("--deployment DIR is required\n{USAGE}"))?);
    let mut common = Common::default();
    if let Some(v) = opts.remove("--expiry-margin") {
        common.expiry_margin = number("--expiry-margin", &v)?;
    }
    if let Some(v) = opts.remove("--wait-blocks") {
        common.wait_blocks = number("--wait-blocks", &v)?;
        // 0 would log `dropped`, which is final, for a transaction not seen
        // on the very first poll (review-tools L4).
        if common.wait_blocks == 0 {
            return Err(format!("--wait-blocks must be at least 1\n{USAGE}"));
        }
    }
    let (cmd, rest) = positional.split_first().ok_or_else(|| format!("no command\n{USAGE}"))?;
    let mut take = |name: &str| opts.remove(name);
    let package = |v: Option<String>| v.map(PathBuf::from).ok_or_else(|| format!("--package is required\n{USAGE}"));
    let command = match (*cmd, rest) {
        ("publish", []) => Command::Publish { package: package(take("--package"))? },
        ("consume", []) => Command::Consume {
            package: package(take("--package"))?,
            action_reference: take("--action-reference").map(|v| hex32("--action-reference", &v)).transpose()?,
        },
        ("status", []) => Command::Status {
            app_id: take("--app-id").ok_or("status needs --app-id ID")?,
            agreement_id: hex32("--agreement-id", &take("--agreement-id").ok_or("status needs --agreement-id HEX")?)?,
        },
        ("registry", []) => match (take("--app-id"), take("--set-id")) {
            (Some(app), None) => Command::Registry(RegistryTarget::AppId(app)),
            (None, Some(set)) => Command::Registry(RegistryTarget::SetId(hex32("--set-id", &set)?)),
            _ => return Err(format!("registry needs exactly one of --app-id ID and --set-id HEX\n{USAGE}")),
        },
        ("plan", [op]) => {
            let op = match *op {
                "publish" => PlanOp::Publish,
                "consume" => PlanOp::Consume,
                other => return Err(format!("plan publish|consume, not {other:?}")),
            };
            let action_reference = take("--action-reference").map(|v| hex32("--action-reference", &v)).transpose()?;
            if op == PlanOp::Publish && action_reference.is_some() {
                return Err("--action-reference applies to consume only".into());
            }
            Command::Plan { op, package: package(take("--package"))?, action_reference }
        }
        _ => return Err(format!("unknown command {:?}\n{USAGE}", positional.join(" "))),
    };
    if let Some(extra) = opts.keys().next() {
        return Err(format!("{extra} does not apply to {}", command.name()));
    }
    Ok(Cli { deployment, command, common })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v(s: &str) -> Vec<String> {
        s.split_whitespace().map(str::to_owned).collect()
    }

    #[test]
    fn every_command_and_the_common_options() {
        let agr = "42".repeat(32);
        let c = parse(&v("--deployment /d publish --package p.json")).unwrap();
        assert_eq!(c.command, Command::Publish { package: "p.json".into() });
        assert_eq!(c.common, Common { expiry_margin: 3, wait_blocks: 60 });
        let c = parse(&v(&format!("consume --package p.json --deployment /d --action-reference {agr} --wait-blocks 7 --expiry-margin 0"))).unwrap();
        assert_eq!(c.command, Command::Consume { package: "p.json".into(), action_reference: Some([0x42; 32]) });
        assert_eq!(c.common, Common { expiry_margin: 0, wait_blocks: 7 });
        let c = parse(&v(&format!("--deployment /d status --app-id a --agreement-id {agr}"))).unwrap();
        assert_eq!(c.command, Command::Status { app_id: "a".into(), agreement_id: [0x42; 32] });
        let c = parse(&v(&format!("--deployment /d registry --set-id {agr}"))).unwrap();
        assert_eq!(c.command, Command::Registry(RegistryTarget::SetId([0x42; 32])));
        let c = parse(&v("--deployment /d registry --app-id a")).unwrap();
        assert_eq!(c.command, Command::Registry(RegistryTarget::AppId("a".into())));
        let c = parse(&v("--deployment /d plan consume --package p.json")).unwrap();
        assert_eq!(c.command, Command::Plan { op: PlanOp::Consume, package: "p.json".into(), action_reference: None });
        assert_eq!(c.deployment, PathBuf::from("/d"));
    }

    #[test]
    fn refusals() {
        let agr = "42".repeat(32);
        for bad in [
            "publish --package p.json".to_owned(),                                   // no --deployment
            "--deployment /d".to_owned(),                                            // no command
            "--deployment /d publish".to_owned(),                                    // no --package
            "--deployment /d publish --package a --package b".to_owned(),            // twice
            "--deployment /d publish --package a --app-id x".to_owned(),             // does not apply
            "--deployment /d publish --package a --bogus 1".to_owned(),              // unknown
            "--deployment /d registry --app-id a --set-id 00".to_owned(),            // both
            "--deployment /d registry".to_owned(),                                   // neither
            format!("--deployment /d status --app-id a --agreement-id {}", "ab".repeat(32).to_uppercase()),
            "--deployment /d status --app-id a --agreement-id 42".to_owned(),        // short
            "--deployment /d plan --package p".to_owned(),                           // no op
            "--deployment /d plan settle --package p".to_owned(),
            format!("--deployment /d plan publish --package p --action-reference {agr}"),
            "--deployment /d publish --package p --expiry-margin 01".to_owned(),
            "--deployment /d publish --package p --wait-blocks -1".to_owned(),
            "--deployment /d publish --package p --wait-blocks 0".to_owned(),
            "--deployment /d publish --package p --wait-blocks 18446744073709551616".to_owned(),
            "--deployment /d frobnicate".to_owned(),
            "--deployment /d publish extra --package p".to_owned(),
        ] {
            assert!(parse(&v(&bad)).is_err(), "{bad}");
        }
        assert!(parse(&v("--deployment /d publish --package p --expiry-margin 18446744073709551615")).is_ok());
    }
}
