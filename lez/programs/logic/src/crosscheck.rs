//! Cross-checks of design 9.1 (second bullet): the wire crate against lee_core
//! and clock_core, which only this workspace links.

use std::str::FromStr;

use lee_core::account::{AccountId, Actor, ActorState};
use lee_core::program::{PdaSeed, ReceiveInput, StateReply as LeeStateReply};
use xmr_lez_wire::clock::{read_block_id, ClockMessage, ClockReply, StateReply};
use xmr_lez_wire::{ids, pda};

use crate::common;
use crate::sim::Rng;

#[test]
fn pda_equals_lee_core_on_1000_seeded_random_inputs() {
    let mut rng = Rng::new(0x5EED_0001);
    for _ in 0..1000 {
        let program = rng.bytes32();
        let seed = rng.bytes32();
        let lee = AccountId::for_public_pda(&AccountId::new(program), &PdaSeed::new(seed));
        assert_eq!(&pda::account(&program, &seed), lee.value());
    }
    // And the per-record seeds through common::pda_actor.
    let program = rng.bytes32();
    let seed = pda::vp_seed("xmr-attestation-pilot-alpha", &rng.bytes32());
    let actor = common::pda_actor(&program, &seed);
    assert_eq!(actor.account_id, AccountId::for_public_pda(&AccountId::new(program), &PdaSeed::new(seed)));
    assert_eq!(actor.program_account_id, AccountId::new(program));
}

#[test]
fn clock_and_system_ids_equal_lee_core_and_clock_core() {
    let actor = clock_core::clock_actor();
    assert_eq!(actor, common::clock_actor());
    assert_eq!(actor, Actor::new(AccountId::new(ids::CLOCK_ACCOUNT_ID), AccountId::new(ids::CLOCK_PROGRAM_ID)));
    assert_eq!(clock_core::CLOCK_PROGRAM_ACCOUNT_ID.value(), &ids::CLOCK_ACCOUNT_ID);
    assert_eq!(clock_core::clock_account_id().value(), &ids::CLOCK_PROGRAM_ID);
    assert_eq!(
        PdaSeed::for_system_program(&clock_core::CLOCK_NAME).as_bytes(),
        &pda::system_program_seed(b"clock").unwrap()
    );
    assert_eq!(lee_core::program::PROGRAM_LOADER_ACCOUNT_ID.value(), &ids::PROGRAM_LOADER_ACCOUNT_ID);
    assert_eq!(lee_core::program::SYSTEM_UPGRADER_ACCOUNT_ID.value(), &ids::SYSTEM_UPGRADER_ACCOUNT_ID);
    assert_eq!(lee_core::native_token::NATIVE_TOKEN_PROGRAM_ID.value(), &ids::NATIVE_TOKEN_PROGRAM_ID);
    // Base58 as lee_core prints and parses account ids (the wallet's form).
    for (bytes, b58) in [
        (ids::CLOCK_ACCOUNT_ID, ids::CLOCK_ACCOUNT_ID_B58),
        (ids::CLOCK_PROGRAM_ID, ids::CLOCK_PROGRAM_ID_B58),
        (ids::PROGRAM_LOADER_ACCOUNT_ID, ids::PROGRAM_LOADER_ACCOUNT_ID_B58),
        (ids::SYSTEM_UPGRADER_ACCOUNT_ID, ids::SYSTEM_UPGRADER_ACCOUNT_ID_B58),
        (ids::NATIVE_TOKEN_PROGRAM_ID, ids::NATIVE_TOKEN_PROGRAM_ID_B58),
    ] {
        assert_eq!(AccountId::new(bytes).to_string(), b58);
        assert_eq!(AccountId::from_str(b58).unwrap(), AccountId::new(bytes));
    }
    let mut rng = Rng::new(0x5EED_0002);
    for _ in 0..200 {
        let mut bytes = rng.bytes32();
        let zeros = rng.below(3) as usize;
        bytes[..zeros].fill(0);
        let lee = AccountId::new(bytes).to_string();
        assert_eq!(ids::to_base58(&bytes), lee);
        assert_eq!(ids::account_id_from_base58(&lee), Some(bytes));
    }
}

#[test]
fn state_reply_bytes_equal_lee_core() {
    let mut rng = Rng::new(0x5EED_0003);
    for len in [0usize, 1, 65, 147, 253, 3822] {
        let state = rng.bytes(len);
        let input = ReceiveInput {
            receiver: Actor::new(AccountId::new([1; 32]), AccountId::new([2; 32])),
            from: Some(Actor::new(AccountId::new([3; 32]), AccountId::new([4; 32]))),
            grants: Default::default(),
            pre_state: ActorState::from(state.clone()),
            message: vec![0],
        };
        let lee = LeeStateReply::from(&input);
        let lee_bytes = borsh::to_vec(&lee).unwrap();
        let wire_bytes = StateReply { state: state.clone() }.encode();
        assert_eq!(wire_bytes, lee_bytes, "len {len}");
        assert_eq!(borsh::from_slice::<LeeStateReply>(&wire_bytes).unwrap(), lee);
        assert_eq!(StateReply::decode(&lee_bytes).unwrap().state, state);
        // common::handle_read sends exactly lee_core's StateReply bytes.
        let response = common::handle_read(&input).unwrap();
        assert_eq!(response.sync_messages[0].message, lee_bytes);
    }
}

#[test]
fn clock_message_and_reply_bytes_equal_clock_core() {
    use clock_core::{Message, Reply};
    assert_eq!(read_block_id(), borsh::to_vec(&Message::ReadBlockId { granularity: 1 }).unwrap());
    let mut rng = Rng::new(0x5EED_0004);
    let mut values: Vec<u64> = (0..200).map(|_| rng.next_u64()).collect();
    values.extend([0, 1, u64::MAX - 1, u64::MAX]);
    for v in values {
        let lee = borsh::to_vec(&Reply::BlockId(v)).unwrap();
        assert_eq!(ClockReply::BlockId(v).encode(), lee);
        assert_eq!(ClockReply::decode(&lee), Ok(ClockReply::BlockId(v)));
        assert_eq!(borsh::from_slice::<Reply>(&ClockReply::BlockId(v).encode()).unwrap(), Reply::BlockId(v));
        let ts = borsh::to_vec(&Reply::Timestamp(v)).unwrap();
        assert_eq!(ClockReply::Timestamp(v).encode(), ts);
        assert_eq!(borsh::from_slice::<Reply>(&ts).unwrap(), Reply::Timestamp(v));
        for (wire, lee) in [
            (ClockMessage::ReadBlockId { granularity: v }, Message::ReadBlockId { granularity: v }),
            (ClockMessage::ReadTimestamp { granularity: v }, Message::ReadTimestamp { granularity: v }),
            (ClockMessage::Tick { timestamp: v, block_id: !v }, Message::Tick { timestamp: v, block_id: !v }),
        ] {
            let lee_bytes = borsh::to_vec(&lee).unwrap();
            assert_eq!(wire.encode(), lee_bytes);
            assert_eq!(ClockMessage::decode(&lee_bytes), Ok(wire));
            assert_eq!(borsh::from_slice::<Message>(&wire.encode()).unwrap(), lee);
        }
    }
}

#[test]
fn sync_messages_from_common_equal_lee_core_constructors() {
    // common::sync_to_own_pda builds what SyncMessage::new(..).with_pda_seeds(..) builds.
    let program = [0x50; 32];
    let input = ReceiveInput {
        receiver: common::pda_actor(&program, &[1; 32]),
        from: None,
        grants: Default::default(),
        pre_state: ActorState::empty(),
        message: vec![],
    };
    let seed = [7u8; 32];
    let msg = xmr_lez_wire::AttestMsg::Verified { observer_set_id: [1; 32], statement_hash: [2; 32], threshold: 3, approval_count: 3 };
    let ours = common::sync_to_own_pda(&input, seed, msg.encode());
    let lee = lee_core::program::SyncMessage::new(common::pda_actor(&program, &seed), &msg).with_pda_seeds([PdaSeed::new(seed)]);
    assert_eq!(ours, lee);
    let clock = lee_core::program::SyncMessage::new(clock_core::clock_actor(), &clock_core::Message::ReadBlockId { granularity: 1 });
    assert_eq!(common::read_clock(), clock);
}
