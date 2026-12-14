//! The transaction shapes of design 3.4 as [`ProgramCall`]s: which program,
//! which root (`--to`), which other declared actors (`--actor`), who signs
//! and who pays. Every PDA is declared with `pda:` evidence; the payer signs
//! the fee only and is declared as no actor.
//!
//! ABI v2 only (phase G design 2.1-2.3; v1 lives in tag v1-alpha):
//! - every admin instruction is signed by the program's own header account,
//!   `<H>@<H>:sign` where H is the program it goes to (A1); the deployment's
//!   admin account still pays the fee;
//! - `Consume` carries P's id in its message (B1), the same P whose `VP` it
//!   declares; the actor list is unchanged.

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

/// The v2 `Consume` message: the statement, the action reference and P's id
/// (B1). C compares P's id with `CFG.attest_program` at stage 1.
pub fn consume_msg(p: &[u8; 32], statement: Vec<u8>, action_reference: [u8; 32]) -> ConsumerMsg {
    ConsumerMsg::Consume { statement, action_reference, attest_program: *p }
}

/// `Consume`: C; root `pda:<used_seed>`; `pda:<cfg_seed>`, `pda:<agr_seed>`,
/// `pda:<P>/<vp_seed>@<P>`, `pda:<act_seed>`, the clock. The message is built
/// here from P, so the P it names is always the P whose `VP` it declares.
pub fn consume(
    c: &[u8; 32],
    p: &[u8; 32],
    app_id: &str,
    agreement_id: &[u8; 32],
    statement: Vec<u8>,
    action_reference: [u8; 32],
    payer: &[u8; 32],
) -> ProgramCall {
    ProgramCall {
        program: *c,
        message: consume_msg(p, statement, action_reference).encode(),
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

/// An admin instruction to `program` (H): the extra actors, then
/// `<H>@<H>:sign`, the program's own header account (A1); `admin` pays.
fn admin_call(program: &[u8; 32], admin: &[u8; 32], message: Vec<u8>, root: [u8; 32], mut more: Vec<ActorArg>) -> ProgramCall {
    more.push(ActorArg::signer(*program, *program));
    ProgramCall { program: *program, message, to: ActorArg::pda(root), actors: more, payer: Some(*admin) }
}

/// `RegisterSet`: P; root `pda:<set_seed>`; `<P>@<P>:sign`; the admin pays.
pub fn register_set(p: &[u8; 32], admin: &[u8; 32], observer_set_id: &[u8; 32], msg: &AttestMsg) -> ProgramCall {
    admin_call(p, admin, msg.encode(), pda::set_seed(observer_set_id), vec![])
}

/// `AllowSet`: P; root `pda:<set_seed>`; `pda:<app_seed>`, `<P>@<P>:sign`;
/// the admin pays.
pub fn allow_set(p: &[u8; 32], admin: &[u8; 32], app_id: &str, observer_set_id: &[u8; 32], msg: &AttestMsg) -> ProgramCall {
    admin_call(p, admin, msg.encode(), pda::set_seed(observer_set_id), vec![ActorArg::pda(pda::app_seed(app_id))])
}

/// `DisallowSet` and `SetAppPaused`: P; root `pda:<app_seed>`; `<P>@<P>:sign`;
/// the admin pays.
pub fn app_admin(p: &[u8; 32], admin: &[u8; 32], app_id: &str, msg: &AttestMsg) -> ProgramCall {
    admin_call(p, admin, msg.encode(), pda::app_seed(app_id), vec![])
}

/// `SetConfig` and `SetPaused`: C; root `pda:<cfg_seed>`; `<C>@<C>:sign`; the
/// admin pays.
pub fn consumer_config(c: &[u8; 32], admin: &[u8; 32], app_id: &str, msg: &ConsumerMsg) -> ProgramCall {
    admin_call(c, admin, msg.encode(), pda::cfg_seed(app_id), vec![])
}

/// `CreateAgreement`: C; root `pda:<agr_seed>`; the clock, `<C>@<C>:sign`;
/// the admin pays.
pub fn create_agreement(c: &[u8; 32], admin: &[u8; 32], app_id: &str, agreement_id: &[u8; 32], msg: &ConsumerMsg) -> ProgramCall {
    admin_call(c, admin, msg.encode(), pda::agr_seed(app_id, agreement_id), vec![ActorArg::clock()])
}

/// `BlockAgreement`: C; root `pda:<used_seed>`; `<C>@<C>:sign`; the admin
/// pays.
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
    const PAYER: [u8; 32] = [0xBB; 32];
    const AGR: [u8; 32] = [0x42; 32];
    const APP: &str = "xmr-attestation-pilot-alpha";

    fn actor_args(args: &[String]) -> Vec<String> {
        args.iter().enumerate().filter(|(_, a)| *a == "--actor").map(|(i, _)| args[i + 1].clone()).collect()
    }

    fn signs(args: &[String]) -> Vec<String> {
        args.iter().filter(|a| a.ends_with(":sign")).cloned().collect()
    }

    #[test]
    fn publish_shape() {
        let keys = StatementKeys { app_id: APP.into(), agreement_id: AGR, xmr_network: 1, txid: [9; 32], output_index: 1 };
        let msg = AttestMsg::Publish { statement: vec![1; 264], approvals: vec![] };
        let call = publish(&P, &keys, &msg, &PAYER);
        let args = call.args(false);
        assert_eq!(args[3], ids::to_base58(&P));
        assert_eq!(args[7], format!("pda:{}", ids::seed_arg(&pda::vp_seed(APP, &AGR))));
        let actors = actor_args(&args);
        assert_eq!(
            actors,
            vec![
                format!("pda:{}", ids::seed_arg(&pda::out_seed(1, &[9; 32], 1))),
                format!("pda:{}", ids::seed_arg(&pda::app_seed(APP))),
                format!("{}@{}", ids::CLOCK_ACCOUNT_ID_B58, ids::CLOCK_PROGRAM_ID_B58),
            ]
        );
        assert!(signs(&args).is_empty());
        assert_eq!(args.last().unwrap(), &crate::wallet::public(&PAYER));
        assert_eq!(AttestMsg::decode(&call.message).unwrap(), msg);
    }

    /// B1: the v2 `Consume` names P in its message; the actor list is the
    /// v1 list (design 2.3, ADM 4 B1), and nobody signs beyond the payer.
    #[test]
    fn consume_carries_p_and_keeps_its_actors() {
        let action = pda::action_reference(&AGR);
        let call = consume(&C, &P, APP, &AGR, vec![1; 264], action, &PAYER);
        let args = call.args(false);
        assert_eq!(args[3], ids::to_base58(&C));
        assert_eq!(args[7], format!("pda:{}", ids::seed_arg(&pda::used_seed(APP, &AGR))));
        assert_eq!(
            actor_args(&args),
            vec![
                format!("pda:{}", ids::seed_arg(&pda::cfg_seed(APP))),
                format!("pda:{}", ids::seed_arg(&pda::agr_seed(APP, &AGR))),
                format!("pda:{}/{}@{}", ids::to_base58(&P), ids::seed_arg(&pda::vp_seed(APP, &AGR)), ids::to_base58(&P)),
                format!("pda:{}", ids::seed_arg(&pda::act_seed(APP, &AGR))),
                format!("{}@{}", ids::CLOCK_ACCOUNT_ID_B58, ids::CLOCK_PROGRAM_ID_B58),
            ]
        );
        assert!(signs(&args).is_empty());
        assert_eq!(args.last().unwrap(), &crate::wallet::public(&PAYER));

        let decoded = ConsumerMsg::decode(&call.message).unwrap();
        assert_eq!(decoded, ConsumerMsg::Consume { statement: vec![1; 264], action_reference: action, attest_program: P });
        assert_eq!(decoded, consume_msg(&P, vec![1; 264], action));
        // 333 bytes for a 264-byte statement (design 2.2): v1's 301 plus P.
        assert_eq!(call.message.len(), 333);
        // P's id is the message's last 32 bytes.
        assert_eq!(call.message[call.message.len() - 32..], P);

        // Another P changes both the message and the declared VP, together.
        let other = [0xA2; 32];
        let call2 = consume(&C, &other, APP, &AGR, vec![1; 264], action, &PAYER);
        assert_eq!(call2.message[call2.message.len() - 32..], other);
        assert!(call2.args(false).contains(&format!(
            "pda:{}/{}@{}",
            ids::to_base58(&other),
            ids::seed_arg(&pda::vp_seed(APP, &AGR)),
            ids::to_base58(&other)
        )));
    }

    /// A1: every admin shape declares `<H>@<H>:sign` for the program H it
    /// goes to, last among the actors; the admin pays and is no actor.
    #[test]
    fn admin_shapes_sign_with_the_header_and_the_admin_pays() {
        let h = |x: &[u8; 32]| format!("{}@{}:sign", ids::to_base58(x), ids::to_base58(x));
        let pay = crate::wallet::public(&ADMIN);
        let set = [3; 32];
        let cfg = ConsumerMsg::SetConfig {
            app_id: APP.into(),
            min_threshold: 2,
            max_amount_atomic: 1,
            allowed_sets: vec![set],
            attest_program: P,
        };
        let cases: Vec<(ProgramCall, [u8; 32], [u8; 32], Vec<ActorArg>)> = vec![
            (
                register_set(&P, &ADMIN, &set, &AttestMsg::RegisterSet { registry: vec![7; 40] }),
                P,
                pda::set_seed(&set),
                vec![],
            ),
            (
                allow_set(&P, &ADMIN, APP, &set, &AttestMsg::AllowSet { app_id: APP.into(), observer_set_id: set }),
                P,
                pda::set_seed(&set),
                vec![ActorArg::pda(pda::app_seed(APP))],
            ),
            (app_admin(&P, &ADMIN, APP, &AttestMsg::SetAppPaused { app_id: APP.into(), paused: true }), P, pda::app_seed(APP), vec![]),
            (consumer_config(&C, &ADMIN, APP, &cfg), C, pda::cfg_seed(APP), vec![]),
            (
                create_agreement(&C, &ADMIN, APP, &AGR, &ConsumerMsg::Read),
                C,
                pda::agr_seed(APP, &AGR),
                vec![ActorArg::clock()],
            ),
            (
                block_agreement(&C, &ADMIN, APP, &AGR, &ConsumerMsg::BlockAgreement { app_id: APP.into(), agreement_id: AGR }),
                C,
                pda::used_seed(APP, &AGR),
                vec![],
            ),
        ];
        for (call, program, root, more) in cases {
            assert_eq!(call.program, program);
            assert_eq!(call.to, ActorArg::pda(root));
            let mut want = more;
            want.push(ActorArg::signer(program, program));
            assert_eq!(call.actors, want);
            assert_eq!(call.payer, Some(ADMIN));
            let args = call.args(false);
            assert_eq!(signs(&args), vec![h(&program)]);
            assert_eq!(args[args.len() - 2..], ["--payer".to_owned(), pay.clone()]);
            // No v1 shape: the admin account is never a declared actor.
            assert!(!args.iter().any(|a| a.starts_with(&ids::to_base58(&ADMIN))));
        }
        // SetConfig carries P's id (B1) through the shape unchanged.
        let call = consumer_config(&C, &ADMIN, APP, &cfg);
        assert_eq!(ConsumerMsg::decode(&call.message).unwrap(), cfg);
    }
}
