//! `registry` (design 7.3): `SET` for `--set-id` or `APP` for `--app-id`,
//! decoded (`docs/02` 12's `get_registry`). An absent record prints
//! `"record": null` and exits 0; a record that does not decode, or a `SET`
//! whose registry does not hash to the requested id, is `lez_error`.

use serde_json::{json, Value};
use xmr_attest_protocol::Registry;
use xmr_lez_client::readback::{ReadError, Reader};
use xmr_lez_client::wire::{ids, pda};
use xmr_lez_client::{Stage, Transport, WalletExec};

use crate::args::RegistryTarget;
use crate::common::{Env, Report};
use crate::render;

const CMD: &str = "registry";

fn lez_error<T: Transport, W: WalletExec>(env: &Env<'_, T, W>, why: String) -> Report {
    let mut m = env.base(CMD);
    m.insert("stage".into(), json!(Stage::LezError.as_str()));
    m.insert("shown_as".into(), json!(Stage::LezError.shown_as()));
    m.insert("detail".into(), json!(why));
    Report { json: Value::Object(m), exit: 1 }
}

pub fn registry<T: Transport, W: WalletExec>(env: &Env<'_, T, W>, target: &RegistryTarget) -> Report {
    let ids_ = match env.r1(CMD) {
        Ok(i) => i,
        Err(r) => return r,
    };
    let reader = Reader::new(&env.conn.rpc, ids_.programs);
    let mut m = env.base(CMD);
    let record = match target {
        RegistryTarget::SetId(id) => {
            m.insert("set_id".into(), json!(ids::to_hex(id)));
            m.insert("account".into(), json!(ids::to_base58(&pda::account(&ids_.programs.attest, &pda::set_seed(id)))));
            match reader.set(id) {
                Ok(None) => Value::Null,
                Ok(Some(set)) => match Registry::decode(&set.registry) {
                    Ok(reg) if &reg.observer_set_id() == id => render::registry(&reg),
                    Ok(_) => return lez_error(env, "SET's registry does not hash to the requested set id".into()),
                    Err(e) => return lez_error(env, format!("SET's registry does not decode: {}", e.name())),
                },
                Err(e @ ReadError::BadRecord { .. }) => return lez_error(env, e.to_string()),
                Err(ReadError::Rpc(e)) => return env.error(CMD, format!("SET not read: {e}")),
            }
        }
        RegistryTarget::AppId(app) => {
            if let Err(e) = xmr_attest_protocol::statement::check_app_id(app.as_bytes()) {
                return env.error(CMD, format!("--app-id is not an ID string: {}", e.name()));
            }
            m.insert("app_id".into(), json!(app));
            m.insert("account".into(), json!(ids::to_base58(&pda::account(&ids_.programs.attest, &pda::app_seed(app)))));
            match reader.app(app) {
                Ok(None) => Value::Null,
                Ok(Some(rec)) => render::app_full(&rec),
                Err(e @ ReadError::BadRecord { .. }) => return lez_error(env, e.to_string()),
                Err(ReadError::Rpc(e)) => return env.error(CMD, format!("APP not read: {e}")),
            }
        }
    };
    m.insert("record".into(), record);
    Report { json: Value::Object(m), exit: 0 }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testkit::{self, World};
    use xmr_lez_client::wire::records::SetRecord;

    #[test]
    fn set_app_absent_and_bad() {
        let w = World::new("reg");
        let set = w.registry.observer_set_id();
        let r = registry(&w.env(), &RegistryTarget::SetId(set));
        assert_eq!((r.exit, &r.json["record"]), (0, &Value::Null));
        w.chain.put_record(testkit::P, pda::set_seed(&set), &SetRecord { registry: w.registry.encode() });
        let r = registry(&w.env(), &RegistryTarget::SetId(set));
        assert_eq!(r.exit, 0);
        assert_eq!(r.json["record"]["observer_set_id"], ids::to_hex(&set));
        assert_eq!(r.json["record"]["threshold"], 3);
        // A SET at another id's account: its registry does not hash to that id.
        w.chain.put_record(testkit::P, pda::set_seed(&[9; 32]), &SetRecord { registry: w.registry.encode() });
        let r = registry(&w.env(), &RegistryTarget::SetId([9; 32]));
        assert_eq!((r.exit, r.json["stage"].as_str()), (1, Some("lez_error")));
        // APP.
        w.allow(true);
        let r = registry(&w.env(), &RegistryTarget::AppId(testkit::APP_ID.into()));
        assert_eq!(r.exit, 0);
        assert_eq!(r.json["record"]["paused"], true);
        assert_eq!(r.json["record"]["sets"][0]["id_matches"], true);
        assert_eq!(r.json["record"]["sets"][0]["observer_set_id"], ids::to_hex(&set));
        // A state that is not a record.
        w.chain.put(pda::account(&testkit::P, &pda::app_seed("other")), testkit::P, vec![0x02, 1, 2]);
        let r = registry(&w.env(), &RegistryTarget::AppId("other".into()));
        assert_eq!((r.exit, r.json["stage"].as_str()), (1, Some("lez_error")));
        let r = registry(&w.env(), &RegistryTarget::AppId("Bad App".into()));
        assert_eq!(r.exit, 1);
    }
}
