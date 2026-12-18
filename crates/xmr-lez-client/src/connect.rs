//! R1 and K1 (design 7.3), every admin command's start (7.6) and every app
//! poll (8.4): load `deployment.json`, open the RPC client on its port and
//! run the identity check of 8.1. Nothing may be sent, and no stage shown as
//! success, unless [`Connection::is_ok`].

use std::path::{Path, PathBuf};

use crate::files::{Deployment, FileError, TxLog};
use crate::identity::{check_sequencer, ProcessProbe, SequencerState, SystemProbe};
use crate::readback::Reader;
use crate::rpc::{HttpTransport, Rpc, Transport};
use crate::wallet::Wallet;

/// A loaded deployment and its checked sequencer.
pub struct Connection<T> {
    pub dir: PathBuf,
    pub deployment: Deployment,
    pub rpc: Rpc<T>,
    pub sequencer: SequencerState,
}

/// Loads `<dir>/deployment.json` and checks the sequencer with the real probe.
pub fn connect(dir: &Path) -> Result<Connection<HttpTransport>, FileError> {
    let deployment = Deployment::load(dir)?;
    let rpc = Rpc::loopback(deployment.port);
    Ok(connect_with(dir, deployment, rpc, &SystemProbe))
}

/// [`connect`] with a given transport and probe (tests).
pub fn connect_with<T: Transport, P: ProcessProbe>(
    dir: &Path,
    deployment: Deployment,
    rpc: Rpc<T>,
    probe: &P,
) -> Connection<T> {
    let sequencer = match deployment.zone() {
        None => SequencerState::Unknown {
            kind: crate::identity::UnknownKind::Unreadable,
            reason: "deployment.json has no zone_id yet".into(),
        },
        Some(zone) => check_sequencer(probe, &rpc, Path::new(&deployment.sequencer_home), deployment.port, &zone),
    };
    Connection { dir: dir.to_owned(), deployment, rpc, sequencer }
}

impl<T: Transport> Connection<T> {
    /// The identity check passed.
    pub fn is_ok(&self) -> bool {
        self.sequencer.is_ok()
    }

    /// Runs the identity check of 8.1 again (review-tools H2): just before a
    /// send, after a readback, and before any success is logged or any file
    /// written ([`crate::submit::SubmitEnv::identity`]). It passes only when
    /// the run started `ok` and the same pid still passes: a sequencer that
    /// restarted during the run may have left a window in which a stranger
    /// answered on the port.
    pub fn recheck(&self) -> Result<(), String> {
        self.recheck_with(&SystemProbe)
    }

    /// [`Connection::recheck`] with a given probe (tests).
    pub fn recheck_with<P: ProcessProbe>(&self, probe: &P) -> Result<(), String> {
        let SequencerState::Ok { pid, zone_id } = &self.sequencer else {
            return Err(format!("the run started with sequencer {}", self.sequencer.label()));
        };
        let home = Path::new(&self.deployment.sequencer_home);
        match check_sequencer(probe, &self.rpc, home, self.deployment.port, zone_id) {
            SequencerState::Ok { pid: now, .. } if now == *pid => Ok(()),
            SequencerState::Ok { pid: now, .. } => Err(format!("the sequencer restarted during this run (pid {pid}, now {now})")),
            other => Err(format!("sequencer {}: {}", other.label(), other.reason().unwrap_or(""))),
        }
    }

    /// The record reader, once both programs are deployed.
    pub fn reader(&self) -> Option<Reader<'_, T>> {
        Some(Reader::new(&self.rpc, self.deployment.programs()?))
    }

    pub fn tx_log(&self) -> TxLog {
        TxLog::in_dir(&self.dir)
    }

    /// A wallet driver for `home`, pinned to this deployment's port and zone.
    pub fn wallet(&self, home: impl Into<PathBuf>) -> Wallet {
        Wallet::new(self.deployment.wallet_bin(), home, self.deployment.port, self.deployment.zone())
    }

    /// `"lez": {"sequencer": "ok|down|unknown", …}` for the app's state (8.4).
    pub fn summary(&self) -> serde_json::Value {
        let mut v = serde_json::json!({
            "sequencer": self.sequencer.label(),
            "deployment": self.deployment.name,
            "programs": {
                "attest": self.deployment.attest.as_ref().map(|p| p.header_account.clone()),
                "consumer": self.deployment.consumer.as_ref().map(|p| p.header_account.clone()),
            },
        });
        if let Some(reason) = self.sequencer.reason() {
            v["reason"] = serde_json::Value::String(reason.to_owned());
        }
        if self.is_ok() {
            if let Ok(h) = self.rpc.get_last_block_id() {
                v["height"] = serde_json::Value::String(h.to_string());
            }
        }
        v
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rpc::ScriptedTransport;

    #[test]
    fn no_zone_is_unknown_and_nothing_is_asked() {
        let mut d = crate::files::tests::sample();
        d.zone_id = None;
        let rpc = Rpc::new(ScriptedTransport::new());
        let c = connect_with(Path::new("/nonexistent"), d, rpc, &SystemProbe);
        assert_eq!(c.sequencer.label(), "unknown");
        assert!(!c.is_ok());
        assert!(c.rpc.transport().calls().is_empty());
        let s = c.summary();
        assert_eq!(s["sequencer"], "unknown");
        assert!(s.get("height").is_none(), "no height from a sequencer that failed the check");
        assert!(c.reader().is_some());
        // A run that did not start ok never passes a re-check.
        assert!(c.recheck().is_err());
    }

    /// review-tools H2: the re-check passes only for the same pid.
    #[test]
    fn recheck_needs_the_same_pid() {
        struct Probe {
            alive: bool,
            home: String,
        }
        impl ProcessProbe for Probe {
            fn command_of(&self, _: u32) -> Option<String> {
                // The argv form `lez_standalone.py start` builds (T02).
                self.alive.then(|| {
                    format!(
                        "/b/sequencer_service start {} --rpc-listen-address 127.0.0.1:18852 --metrics-listen-address 127.0.0.1:18853",
                        self.home
                    )
                })
            }
            fn uid_of(&self, _: u32) -> Option<u32> {
                Some(501)
            }
            fn my_uid(&self) -> u32 {
                501
            }
            fn listens(&self, _: u32, _: u16) -> Result<bool, String> {
                Ok(self.alive)
            }
            fn port_accepts(&self, _: u16) -> bool {
                true
            }
        }
        let home = std::fs::canonicalize(crate::modes::tests_support::scratch("recheck")).unwrap();
        std::fs::write(home.join("sequencer.pid"), "4242\n").unwrap();
        let mut d = crate::files::tests::sample();
        d.sequencer_home = home.display().to_string();
        let zone = d.zone().unwrap();
        let t = ScriptedTransport::new();
        t.set("getZoneId", &format!("\"{}\"", crate::wire::ids::to_hex(&zone)));
        let probe = Probe { alive: true, home: home.display().to_string() };
        let c = connect_with(&home, d, Rpc::new(t), &probe);
        assert!(c.is_ok());
        assert_eq!(c.recheck_with(&probe), Ok(()));
        // Restarted: another pid in the pid file.
        std::fs::write(home.join("sequencer.pid"), "4243\n").unwrap();
        assert!(c.recheck_with(&probe).unwrap_err().contains("restarted"));
        // Gone, a stranger on the port.
        std::fs::write(home.join("sequencer.pid"), "4242\n").unwrap();
        let gone = Probe { alive: false, home: home.display().to_string() };
        assert!(c.recheck_with(&gone).unwrap_err().starts_with("sequencer unknown"));
        std::fs::remove_dir_all(&home).unwrap();
    }
}
