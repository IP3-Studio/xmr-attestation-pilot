//! The transaction shapes of design 3.4 as [`ProgramCall`]s: which program,
//! which root (`--to`), which other declared actors (`--actor`), who signs
//! and who pays. Every PDA is declared with `pda:` evidence; the payer signs
//! the fee only and is declared as no actor.

use crate::wallet::{ActorArg, ProgramCall};
use crate::wire::{pda, AttestMsg, ConsumerMsg};

/// The keys a `Publish` needs from its statement.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StatementKeys {
    pub app_id: String,
    pub agreement_id: [u8; 32],
    pub xmr_network: u8,
    pub txid: [u8; 32],
    pub output_index: u32,
}

/// `Publish`: P; root `pda:<vp_seed>`; `pda:<out_seed>`, `pda:<app_seed>`,
/// the clock; nobody signs beyond the payer.
pub fn publish(p: &[u8; 32], keys: &StatementKeys, msg: &AttestMsg, payer: &[u8; 32]) -> ProgramCall {
    ProgramCall {
        program: *p,
        message: msg.encode(),
        to: ActorArg::pda(pda::vp_seed(&keys.app_id, &keys.agreement_id)),
        actors: vec![
            ActorArg::pda(pda::out_seed(keys.xmr_network, &keys.txid, keys.output_index)),
            ActorArg::pda(pda::app_seed(&keys.app_id)),
            ActorArg::clock(),
        ],
        payer: Some(*payer),
    }
}

/// `Consume`: C; root `pda:<used_seed>`; `pda:<cfg_seed>`, `pda:<agr_seed>`,
/// `pda:<P>/<vp_seed>@<P>`, `pda:<act_seed>`, the clock.
pub fn consume(
    c: &[u8; 32],
    p: &[u8; 32],
    app_id: &str,
    agreement_id: &[u8; 32],
    msg: &ConsumerMsg,
    payer: &[u8; 32],
) -> ProgramCall {
    ProgramCall {
        program: *c,
        message: msg.encode(),
        to: ActorArg::pda(pda::used_seed(app_id, agreement_id)),
        actors: vec![
            ActorArg::pda(pda::cfg_seed(app_id)),
            ActorArg::pda(pda::agr_seed(app_id, agreement_id)),
            ActorArg::foreign_pda(*p, pda::vp_seed(app_id, agreement_id)),
            ActorArg::pda(pda::act_seed(app_id, agreement_id)),
            ActorArg::clock(),
        ],
        payer: Some(*payer),
    }
}

fn admin_call(program: &[u8; 32], admin: &[u8; 32], message: Vec<u8>, root: [u8; 32], mut more: Vec<ActorArg>) -> ProgramCall {
    more.push(ActorArg::signer(*admin, *program));
    ProgramCall { program: *program, message, to: ActorArg::pda(root), actors: more, payer: Some(*admin) }
}

/// `RegisterSet`: P; root `pda:<set_seed>`; `<ADMIN>@<P>:sign`; the admin pays.
pub fn register_set(p: &[u8; 32], admin: &[u8; 32], observer_set_id: &[u8; 32], msg: &AttestMsg) -> ProgramCall {
    admin_call(p, admin, msg.encode(), pda::set_seed(observer_set_id), vec![])
}

/// `AllowSet`: P; root `pda:<set_seed>`; `pda:<app_seed>`, `<ADMIN>@<P>:sign`.
pub fn allow_set(p: &[u8; 32], admin: &[u8; 32], app_id: &str, observer_set_id: &[u8; 32], msg: &AttestMsg) -> ProgramCall {
    admin_call(p, admin, msg.encode(), pda::set_seed(observer_set_id), vec![ActorArg::pda(pda::app_seed(app_id))])
}

/// `DisallowSet` and `SetAppPaused`: P; root `pda:<app_seed>`; `<ADMIN>@<P>:sign`.
pub fn app_admin(p: &[u8; 32], admin: &[u8; 32], app_id: &str, msg: &AttestMsg) -> ProgramCall {
    admin_call(p, admin, msg.encode(), pda::app_seed(app_id), vec![])
}

/// `SetConfig` and `SetPaused`: C; root `pda:<cfg_seed>`; `<ADMIN>@<C>:sign`.
pub fn consumer_config(c: &[u8; 32], admin: &[u8; 32], app_id: &str, msg: &ConsumerMsg) -> ProgramCall {
    admin_call(c, admin, msg.encode(), pda::cfg_seed(app_id), vec![])
}

/// `CreateAgreement`: C; root `pda:<agr_seed>`; the clock, `<ADMIN>@<C>:sign`.
pub fn create_agreement(c: &[u8; 32], admin: &[u8; 32], app_id: &str, agreement_id: &[u8; 32], msg: &ConsumerMsg) -> ProgramCall {
    admin_call(c, admin, msg.encode(), pda::agr_seed(app_id, agreement_id), vec![ActorArg::clock()])
}

/// `BlockAgreement`: C; root `pda:<used_seed>`; `<ADMIN>@<C>:sign`.
pub fn block_agreement(c: &[u8; 32], admin: &[u8; 32], app_id: &str, agreement_id: &[u8; 32], msg: &ConsumerMsg) -> ProgramCall {
    admin_call(c, admin, msg.encode(), pda::used_seed(app_id, agreement_id), vec![])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::ids;

    const P: [u8; 32] = [0xA1; 32];
    const C: [u8; 32] = [0xC1; 32];
    const ADMIN: [u8; 32] = [0xAD; 32];
    const APP: &str = "xmr-attestation-pilot-alpha";

    #[test]
    fn publish_and_consume_shapes() {
        let keys = StatementKeys { app_id: APP.into(), agreement_id: [0x42; 32], xmr_network: 1, txid: [9; 32], output_index: 1 };
        let msg = AttestMsg::Publish { statement: vec![1; 264], approvals: vec![] };
        let call = publish(&P, &keys, &msg, &[0xBB; 32]);
        let args = call.args(false);
        assert_eq!(args[7], format!("pda:{}", ids::seed_arg(&pda::vp_seed(APP, &[0x42; 32]))));
        let actors: Vec<_> = args.iter().enumerate().filter(|(_, a)| *a == "--actor").map(|(i, _)| args[i + 1].clone()).collect();
        assert_eq!(actors.len(), 3);
        assert_eq!(actors[0], format!("pda:{}", ids::seed_arg(&pda::out_seed(1, &[9; 32], 1))));
        assert_eq!(actors[2], format!("{}@{}", ids::CLOCK_ACCOUNT_ID_B58, ids::CLOCK_PROGRAM_ID_B58));
        assert!(!args.iter().any(|a| a.ends_with(":sign")));
        assert_eq!(AttestMsg::decode(&call.message).unwrap(), msg);

        let cmsg = ConsumerMsg::Consume { statement: vec![1; 264], action_reference: pda::action_reference(&[0x42; 32]) };
        let call = consume(&C, &P, APP, &[0x42; 32], &cmsg, &[0xBB; 32]);
        let args = call.args(false);
        assert_eq!(args[3], ids::to_base58(&C));
        assert!(args.contains(&format!(
            "pda:{}/{}@{}",
            ids::to_base58(&P),
            ids::seed_arg(&pda::vp_seed(APP, &[0x42; 32])),
            ids::to_base58(&P)
        )));
        assert_eq!(args.iter().filter(|a| *a == "--actor").count(), 5);
    }

    #[test]
    fn admin_shapes_sign_with_the_admin_at_their_program() {
        let msg = ConsumerMsg::BlockAgreement { app_id: APP.into(), agreement_id: [0x42; 32] };
        let call = block_agreement(&C, &ADMIN, APP, &[0x42; 32], &msg);
        let args = call.args(false);
        assert!(args.contains(&format!("{}@{}:sign", ids::to_base58(&ADMIN), ids::to_base58(&C))));
        assert_eq!(args.last().unwrap(), &crate::wallet::public(&ADMIN));
        let msg = AttestMsg::AllowSet { app_id: APP.into(), observer_set_id: [3; 32] };
        let call = allow_set(&P, &ADMIN, APP, &[3; 32], &msg);
        assert_eq!(call.to, ActorArg::pda(pda::set_seed(&[3; 32])));
        assert_eq!(call.actors[0], ActorArg::pda(pda::app_seed(APP)));
        assert_eq!(call.actors[1], ActorArg::signer(ADMIN, P));
        let msg = ConsumerMsg::Read;
        let call = create_agreement(&C, &ADMIN, APP, &[0x42; 32], &msg);
        assert_eq!(call.actors[0], ActorArg::clock());
    }
}
