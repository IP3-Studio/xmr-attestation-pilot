//! Tests of the wire crate (design 9.1, first bullet): seeds and PDAs against
//! fixed vectors, every record and message round-tripped and rejected for a
//! short input, a trailing byte, an unknown tag or variant, a `bool` of 2 and
//! bad UTF-8, the exit-code table total and injective, and the sizes of 2.2
//! and 3.3.

use std::collections::BTreeSet;
use std::fmt::Debug;

use xmr_attest_protocol::{bip340, Network, Observer, Registry, Statement, STAGENET_GENESIS};
use xmr_lez_wire::clock::{decode_block_id, read_block_id, ClockMessage, ClockReply, StateReply};
use xmr_lez_wire::exit::{name_of, APPROVAL_ERRORS, PROTOCOL_ERRORS};
use xmr_lez_wire::ids::{self, account_id_from_base58, bytes32_from_hex, from_base58, to_base58};
use xmr_lez_wire::limits::*;
use xmr_lez_wire::pda::{self, *};
use xmr_lez_wire::records::*;
use xmr_lez_wire::{AttestMsg, ConsumerMsg, ExitCode, Record, WireApproval, WireError};

const ALPHA: &str = "xmr-attestation-pilot-alpha";

fn h32(s: &str) -> [u8; 32] {
    bytes32_from_hex(s).unwrap()
}

fn seq(start: u8) -> [u8; 32] {
    core::array::from_fn(|i| start.wrapping_add(i as u8))
}

// ---------------------------------------------------------------- seeds, PDAs

/// Vectors computed independently with python3 hashlib:
///
/// ```text
/// H=lambda b: hashlib.sha256(b).digest()
/// seed=lambda d,k: H(d.encode()+b"\0"+k)
/// pda=lambda p,s: H(b"/LEE/v0.2/AccountId/PDA/"+b"\0"*8+p+s)
/// app=lambda a: struct.pack("<H",len(a))+a.encode()
/// P=bytes(range(32)); C=bytes(range(32,64)); AG=bytes(range(0xA0,0xC0))
/// SETID=bytes(range(0x60,0x80)); TX=bytes(range(0x80,0xA0)); A="xmr-attestation-pilot-alpha"
/// set:  seed("LOGOS/XMR-LEZ/OBSERVER-SET/V1", SETID), pda(P, ...)
/// app:  seed("LOGOS/XMR-LEZ/APP/V1", app(A)), P
/// vp:   seed("LOGOS/XMR-LEZ/VERIFIED-PAYMENT/V1", app(A)+AG), P
/// out:  seed("LOGOS/XMR-LEZ/OUTPUT/V1", bytes([1])+TX+struct.pack("<I",1)), P
/// cfg:  seed("LOGOS/XMR-LEZ/CONSUMER-CONFIG/V1", app(A)), C
/// agr:  seed("LOGOS/XMR-LEZ/CONSUMER-AGREEMENT/V1", app(A)+AG), C
/// used: seed("LOGOS/XMR-LEZ/USED-CONSUMPTION/V1", app(A)+AG), C
/// act:  seed("LOGOS/XMR-LEZ/WORKFLOW-COMPLETED/V1", app(A)+AG), C
/// action_reference: H(b"LOGOS/XMR-LEZ/ACTION/V1\0"+struct.pack("<H",18)+b"workflow-completed"+AG)
/// ```
#[test]
fn seeds_and_pdas_match_independent_vectors() {
    let p = seq(0x00);
    let c = seq(0x20);
    let ag = seq(0xA0);
    let set_id = seq(0x60);
    let txid = seq(0x80);
    let rows: [(&str, [u8; 32], [u8; 32], &str, &str); 8] = [
        (
            "set",
            set_seed(&set_id),
            p,
            "3b589ff8a792c82cef9b9c57b74362a20a32088d017398cfdbd617aa4b9e97f6",
            "834aa143e6107520c173db42d66721f314ba72acc7977509f2978549b997d946",
        ),
        (
            "app",
            app_seed(ALPHA),
            p,
            "dc7dfbc105dd62f7bcec2bf52f8cf5f6b642b52f14060e0c6d6d41f09c8fe68e",
            "e6373c481e526fdd29708cb7bf7f091e3abc233ac6d7376778dc2df2014bb46b",
        ),
        (
            "vp",
            vp_seed(ALPHA, &ag),
            p,
            "afa677632a671f9c244cec65928b098dd33b89978fca93d4bb39d8cf6a6e5af0",
            "9d13f889109cbbd1cdac7497e56ec0167c54f2718dd09f3a918569b7ddb29852",
        ),
        (
            "out",
            out_seed(1, &txid, 1),
            p,
            "637e104ab132b44fd1ab832f484686a302b83f62aa9184e404d52a911d58b031",
            "377cd1080cfff97ce4457e91a060b6752e2daae2f8f988100bdd74ea6d382c75",
        ),
        (
            "cfg",
            cfg_seed(ALPHA),
            c,
            "0632cb88a2c52a55a48ce073967573d1d7a56213a266416d672237a6cab2a18f",
            "db1547dc9168ed619dd68b0f4c043528bbd3aa512ac0113b4925c8849aa2ca86",
        ),
        (
            "agr",
            agr_seed(ALPHA, &ag),
            c,
            "01a52eaf0c06056ee6a37ef688ed9925796fdf2e08e37607500d424795d87839",
            "c166ac6dd74b5edf0623e72504a5ad2f845488f872dd5f96403f4a33d64ccf3e",
        ),
        (
            "used",
            used_seed(ALPHA, &ag),
            c,
            "e986f9d0d98986f9e98f7f52f63e57f2bcb061ffaffdc2645c42bc6f8ec05960",
            "dcd05016b2751757cec7f8092afca0898d577d6ff1001a63c433c3494e61580d",
        ),
        (
            "act",
            act_seed(ALPHA, &ag),
            c,
            "57bf96ff9f647814478b1ab2269b5a0c605947dc59a6be630ba8949c980df89f",
            "1254b05a766bbb6657568304812d7b43014c23ab6520aaaff72b6b8d3660f63d",
        ),
    ];
    for (name, s, program, want_seed, want_pda) in rows {
        assert_eq!(s, h32(want_seed), "{name} seed");
        assert_eq!(account(&program, &s), h32(want_pda), "{name} pda");
        assert_eq!(Pda::new(&program, s).account, h32(want_pda), "{name} Pda");
    }
    assert_eq!(
        action_reference(&ag),
        h32("c73a77928c70429d2e4fca4a2ce5e72b196b403a27b3080a73d20949d476bb1c")
    );
    // seed() is the generic form of every per-record function.
    let mut key = Vec::from((ALPHA.len() as u16).to_le_bytes());
    key.extend_from_slice(ALPHA.as_bytes());
    assert_eq!(seed(DOMAIN_APP, &key), app_seed(ALPHA));
    key.extend_from_slice(&ag);
    assert_eq!(seed(DOMAIN_VP, &key), vp_seed(ALPHA, &ag));
}

#[test]
fn seeds_separate_programs_domains_and_keys() {
    let ag = seq(0xA0);
    // The same key under the four domains that share it gives four seeds.
    let seeds: BTreeSet<[u8; 32]> =
        [vp_seed(ALPHA, &ag), agr_seed(ALPHA, &ag), used_seed(ALPHA, &ag), act_seed(ALPHA, &ag)].into();
    assert_eq!(seeds.len(), 4);
    assert_ne!(app_seed(ALPHA), cfg_seed(ALPHA));
    // Equal seeds under P and C give different accounts.
    let s = vp_seed(ALPHA, &ag);
    assert_ne!(account(&seq(0), &s), account(&seq(0x20), &s));
    // The length prefix separates ("ab", id) from ("a", "b" || id').
    assert_ne!(app_seed("ab"), app_seed("a"));
    // Every domain: ASCII, no NUL, starts LOGOS/XMR-LEZ/, none a prefix of another.
    for d in ALL_DOMAINS {
        assert!(d.is_ascii() && !d.contains('\0') && d.starts_with("LOGOS/XMR-LEZ/"), "{d}");
        assert_eq!(d.as_bytes()[10], b'L', "differs from LOGOS/XMR-PAYMENT... at byte 10: {d}");
    }
    let domains: BTreeSet<&str> = ALL_DOMAINS.into();
    assert_eq!(domains.len(), ALL_DOMAINS.len());
}

#[test]
fn clock_and_system_ids() {
    // clock_core's clock_account_id(), computed as lee_core does.
    assert_eq!(pda::system_program_account(b"clock"), Some(ids::CLOCK_PROGRAM_ID));
    assert_eq!(
        pda::system_program_seed(b"clock"),
        Some(h32("ac682cce8f2761c9fedb785f685a3cdf9ec09c5115d02a905c868347c24c9354"))
    );
    assert_eq!(ids::CLOCK_PROGRAM_ID, h32("6665f6ce0a5369cce2cc5a6fd71fb08e4a4404d58420b1f82d690fd343f66147"));
    assert_eq!(pda::system_program_seed(b""), None);
    assert_eq!(pda::system_program_seed(&[b'a'; 33]), None);
    for (bytes, b58) in [
        (ids::CLOCK_ACCOUNT_ID, ids::CLOCK_ACCOUNT_ID_B58),
        (ids::CLOCK_PROGRAM_ID, ids::CLOCK_PROGRAM_ID_B58),
        (ids::PROGRAM_LOADER_ACCOUNT_ID, ids::PROGRAM_LOADER_ACCOUNT_ID_B58),
        (ids::SYSTEM_UPGRADER_ACCOUNT_ID, ids::SYSTEM_UPGRADER_ACCOUNT_ID_B58),
        (ids::NATIVE_TOKEN_PROGRAM_ID, ids::NATIVE_TOKEN_PROGRAM_ID_B58),
    ] {
        assert_eq!(to_base58(&bytes), b58);
        assert_eq!(account_id_from_base58(b58), Some(bytes));
    }
}

#[test]
fn base58_and_hex() {
    // python: the Bitcoin-alphabet big-integer form (vectors.py in the handoff).
    assert_eq!(to_base58(&seq(0)), "1thX6LZfHDZZKUs92febYZhYRcXddmzfzF2NvTkPNE");
    assert_eq!(to_base58(&seq(0x20)), "3ARMH9zfVCnU2TKiphU4xcEyWdA45fc1sjKEtYMdf3gr");
    assert_eq!(
        to_base58(&account(&seq(0), &vp_seed(ALPHA, &seq(0xA0)))),
        "BaAfunDLY4VUtN2XgbDejwkXRm7VcSe2oS1irirQpjFP"
    );
    assert_eq!(to_base58(&[]), "");
    assert_eq!(to_base58(&[0, 0, 1]), "112");
    assert_eq!(from_base58("112"), Some(vec![0, 0, 1]));
    assert_eq!(from_base58("0OIl"), None);
    assert_eq!(account_id_from_base58("112"), None);
    let mut x = 0x1234_5678_9abc_def0_u64;
    for _ in 0..200 {
        let bytes: [u8; 32] = core::array::from_fn(|i| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            if i < (x % 4) as usize { 0 } else { x as u8 }
        });
        assert_eq!(account_id_from_base58(&to_base58(&bytes)), Some(bytes));
        assert_eq!(bytes32_from_hex(&ids::to_hex(&bytes)), Some(bytes));
        assert_eq!(bytes32_from_hex(&ids::seed_arg(&bytes)), Some(bytes));
    }
    assert_eq!(bytes32_from_hex("0x00"), None);
    assert_eq!(bytes32_from_hex(&"g".repeat(64)), None);
    assert_eq!(ids::seed_arg(&[0xab; 32]), format!("0x{}", "ab".repeat(32)));
}

// ------------------------------------------------------------------- records

fn check_record<R: Record + PartialEq + Debug>(r: &R) -> Vec<u8> {
    let bytes = r.encode();
    assert_eq!(bytes[0], R::TAG);
    assert_eq!(&R::decode(&bytes).unwrap(), r, "round trip");
    assert_eq!(R::decode(&[]), Err(WireError::Empty));
    for cut in 1..bytes.len() {
        assert_eq!(R::decode(&bytes[..cut]), Err(WireError::Malformed), "short at {cut}");
    }
    let mut trailing = bytes.clone();
    trailing.push(0);
    assert_eq!(R::decode(&trailing), Err(WireError::Malformed), "trailing byte");
    for tag in 0..=255u8 {
        if tag != R::TAG {
            let mut other = bytes.clone();
            other[0] = tag;
            assert_eq!(R::decode(&other), Err(WireError::BadTag), "tag {tag:#04x}");
        }
    }
    bytes
}

fn set_byte(bytes: &[u8], at: usize, value: u8) -> Vec<u8> {
    let mut out = bytes.to_vec();
    out[at] = value;
    out
}

fn registry(n: usize, t: u8, id_len: usize) -> Registry {
    let observers = (0..n)
        .map(|i| {
            let mut id = format!("{:0width$}", i, width = id_len);
            id.truncate(id_len);
            Observer { observer_id: id, public_key: bip340::public_key(&[i as u8 + 1; 32]).unwrap() }
        })
        .collect();
    Registry::new(t, observers, 0).unwrap()
}

/// Five observers with 10-byte ids, threshold 3 (the alpha's set shape).
fn alpha_registry() -> Registry {
    let observers = (1..=5u8)
        .map(|i| Observer {
            observer_id: format!("observer-{i}"),
            public_key: bip340::public_key(&[i; 32]).unwrap(),
        })
        .collect();
    Registry::new(3, observers, 0).unwrap()
}

fn statement(app_id: &str) -> Statement {
    Statement {
        agreement_id: seq(0xA0),
        app_id: app_id.to_string(),
        xmr_network: Network::Stagenet,
        xmr_chain_id: STAGENET_GENESIS,
        recipient_commitment: [0x22; 32],
        amount_atomic: 1_000_000_000_000,
        txid: seq(0x80),
        output_index: 1,
        deposit_height: 2_267_600,
        deposit_block_hash: [0x44; 32],
        confirmations_required: 10,
        unlock_time_required: 0,
        observer_set_id: seq(0x60),
        not_after_lez_height: 100_000_000,
    }
}

fn agreement(app_id: &str) -> Agreement {
    Agreement {
        app_id: app_id.to_string(),
        agreement_id: seq(0xA0),
        recipient_commitment: [0x22; 32],
        amount_atomic: 1_000_000_000_000,
        xmr_network: 1,
        xmr_chain_id: STAGENET_GENESIS,
        confirmations_required: 10,
        observer_set_id: seq(0x60),
        not_after_lez_height: 100_000_000,
        action_reference: action_reference(&seq(0xA0)),
        beneficiary: [0xBE; 32],
        created_at_lez_height: 42,
    }
}

#[test]
fn set_record() {
    let r = SetRecord { registry: alpha_registry().encode() };
    let bytes = check_record(&r);
    // tag, u32 length, the registry bytes.
    assert_eq!(&bytes[1..5], &227u32.to_le_bytes());
    assert_eq!(&bytes[5..], &r.registry[..]);
}

#[test]
fn app_record() {
    let r = AppRecord {
        app_id: ALPHA.into(),
        paused: false,
        sets: vec![AllowedSet { observer_set_id: seq(0x60), registry: alpha_registry().encode() }],
    };
    let bytes = check_record(&r);
    let paused_at = 1 + 4 + ALPHA.len();
    assert_eq!(bytes[paused_at], 0);
    assert_eq!(AppRecord::decode(&set_byte(&bytes, paused_at, 1)).unwrap().paused, true);
    assert_eq!(AppRecord::decode(&set_byte(&bytes, paused_at, 2)), Err(WireError::Malformed), "bool 2");
    assert_eq!(AppRecord::decode(&set_byte(&bytes, 5, 0xFF)), Err(WireError::Malformed), "bad UTF-8");
    assert_eq!(AppRecord::decode(&set_byte(&bytes, 5, b'X')), Err(WireError::Limit), "app_id rules");
    assert!(r.entry(&seq(0x60)).is_some() && r.entry(&seq(0x61)).is_none());
    let mut five = r.clone();
    for i in 0..4u8 {
        five.sets.push(AllowedSet { observer_set_id: seq(i), registry: vec![] });
    }
    assert_eq!(AppRecord::decode(&five.encode()), Err(WireError::Limit), "five sets");
    five.sets.pop();
    assert!(AppRecord::decode(&five.encode()).is_ok(), "four sets");
}

#[test]
fn vp_records() {
    let p = VpPending {
        stage: VP_STAGE_AWAITING_CLOCK,
        app_id: ALPHA.into(),
        agreement_id: seq(0xA0),
        statement_hash: [0x5A; 32],
        observer_set_id: seq(0x60),
        not_after_lez_height: 100_000_000,
        published_at_lez_height: 0,
    };
    let bytes = check_record(&p);
    assert_eq!(VpPending::decode(&set_byte(&bytes, 1, 2)).unwrap().stage, VP_STAGE_AWAITING_VERIFIED);
    assert_eq!(VpPending::decode(&set_byte(&bytes, 1, 0)), Err(WireError::Limit), "stage 0");
    assert_eq!(VpPending::decode(&set_byte(&bytes, 1, 3)), Err(WireError::Limit), "stage 3");
    assert_eq!(VpPending::decode(&set_byte(&bytes, 6, 0xC3)), Err(WireError::Malformed), "bad UTF-8");

    let v = VpRecord {
        protocol_version: VP_PROTOCOL_VERSION,
        app_id: ALPHA.into(),
        agreement_id: seq(0xA0),
        statement_hash: [0x5A; 32],
        observer_set_id: seq(0x60),
        threshold: 3,
        approval_count: 3,
        published_at_lez_height: 7,
        not_after_lez_height: u64::MAX,
    };
    let bytes = check_record(&v);
    // Hand-assembled layout (design 2.3).
    let mut want = vec![TAG_VP, 1];
    want.extend_from_slice(&(ALPHA.len() as u32).to_le_bytes());
    want.extend_from_slice(ALPHA.as_bytes());
    for f in [seq(0xA0), [0x5A; 32], seq(0x60)] {
        want.extend_from_slice(&f);
    }
    want.extend_from_slice(&[3, 3]);
    want.extend_from_slice(&7u64.to_le_bytes());
    want.extend_from_slice(&u64::MAX.to_le_bytes());
    assert_eq!(bytes, want);
    assert_eq!(VpRecord::decode(&set_byte(&bytes, 1, 2)), Err(WireError::Limit), "protocol_version 2");
    assert_eq!(VpRecord::decode(&set_byte(&bytes, 6, 0xFF)), Err(WireError::Malformed), "bad UTF-8");
    // A pending record is not a VP and the reverse.
    assert_eq!(VpRecord::decode(&p.encode()), Err(WireError::BadTag));
    assert_eq!(VpPending::decode(&v.encode()), Err(WireError::BadTag));
}

#[test]
fn out_record() {
    let r = OutRecord { statement_hash: [0x5A; 32], vp_account: [0x77; 32] };
    let bytes = check_record(&r);
    let mut want = vec![TAG_OUT];
    want.extend_from_slice(&[0x5A; 32]);
    want.extend_from_slice(&[0x77; 32]);
    assert_eq!(bytes, want);
}

#[test]
fn cfg_record() {
    let r = CfgRecord {
        app_id: ALPHA.into(),
        paused: true,
        min_threshold: 3,
        max_amount_atomic: 10_000_000_000_000,
        allowed_sets: vec![seq(0x60)],
        attest_program: seq(0),
    };
    let bytes = check_record(&r);
    // attest_program is the last 32 bytes.
    assert_eq!(&bytes[bytes.len() - 32..], &seq(0));
    let paused_at = 1 + 4 + ALPHA.len();
    assert_eq!(bytes[paused_at], 1);
    assert_eq!(CfgRecord::decode(&set_byte(&bytes, paused_at, 2)), Err(WireError::Malformed), "bool 2");
    assert_eq!(CfgRecord::decode(&set_byte(&bytes, 7, 0x80)), Err(WireError::Malformed), "bad UTF-8");
    let mut none = r.clone();
    none.allowed_sets.clear();
    assert_eq!(CfgRecord::decode(&none.encode()), Err(WireError::Limit), "no sets");
    let mut five = r.clone();
    five.allowed_sets = vec![seq(1), seq(2), seq(3), seq(4), seq(5)];
    assert_eq!(CfgRecord::decode(&five.encode()), Err(WireError::Limit), "five sets");
}

#[test]
fn agr_records() {
    let pending = AgrPending(Agreement { created_at_lez_height: 0, ..agreement(ALPHA) });
    let bytes = check_record(&pending);
    assert_eq!(AgrPending::decode(&set_byte(&bytes, 5, 0xFF)), Err(WireError::Malformed), "bad UTF-8");
    let fin = AgrRecord(agreement(ALPHA));
    let bytes = check_record(&fin);
    assert_eq!(AgrRecord::decode(&pending.encode()), Err(WireError::BadTag));
    assert_eq!(AgrPending::decode(&bytes), Err(WireError::BadTag));
    // Same body, different tag.
    assert_eq!(&AgrPending(agreement(ALPHA)).encode()[1..], &bytes[1..]);
    assert_eq!(AgrRecord::decode(&set_byte(&bytes, 5, 0xFF)), Err(WireError::Malformed), "bad UTF-8");
}

#[test]
fn used_and_act_records() {
    let stmt = statement(ALPHA).encode().unwrap();
    let p = UsedPending {
        stage: USED_STAGE_CONFIG,
        statement: stmt.clone(),
        statement_hash: [0x5A; 32],
        action_reference: [0xAC; 32],
        min_threshold: 0,
        created_at_lez_height: 0,
        beneficiary: [0; 32],
        attest_program: seq(0),
    };
    let bytes = check_record(&p);
    assert_eq!(&bytes[bytes.len() - 32..], &seq(0));
    for stage in [0u8, 5, 255] {
        assert_eq!(UsedPending::decode(&set_byte(&bytes, 1, stage)), Err(WireError::Limit), "stage {stage}");
    }
    let mut short = p.clone();
    short.statement.truncate(STATEMENT_MIN_LEN - 1);
    assert_eq!(UsedPending::decode(&short.encode()), Err(WireError::Limit), "statement too short");

    let u = UsedRecord { statement_hash: [0x5A; 32], action_reference: [0xAC; 32], consumed_at_lez_height: 9 };
    let bytes = check_record(&u);
    let mut want = vec![TAG_USED];
    want.extend_from_slice(&[0x5A; 32]);
    want.extend_from_slice(&[0xAC; 32]);
    want.extend_from_slice(&9u64.to_le_bytes());
    assert_eq!(bytes, want);

    let b = UsedBlocked;
    assert_eq!(check_record(&b), vec![TAG_USED_BLOCKED]);
    assert_eq!(UsedBlocked::decode(&u.encode()), Err(WireError::BadTag));
    assert_eq!(UsedRecord::decode(&b.encode()), Err(WireError::BadTag));

    let a = ActRecord {
        app_id: ALPHA.into(),
        agreement_id: seq(0xA0),
        action_reference: [0xAC; 32],
        beneficiary: [0xBE; 32],
        statement_hash: [0x5A; 32],
        completed_at_lez_height: 9,
    };
    let bytes = check_record(&a);
    assert_eq!(ActRecord::decode(&set_byte(&bytes, 5, 0xFF)), Err(WireError::Malformed), "bad UTF-8");
    assert_eq!(tag_of(&bytes), Some(TAG_ACT));
    assert_eq!(tag_of(&[]), None);
}

#[test]
fn tags_are_distinct_and_pending_sets_right() {
    let all = [
        TAG_SET,
        TAG_APP,
        TAG_VP_PENDING,
        TAG_VP,
        TAG_OUT,
        TAG_CFG,
        TAG_AGR_PENDING,
        TAG_AGR,
        TAG_USED_PENDING,
        TAG_USED,
        TAG_ACT,
        TAG_USED_BLOCKED,
    ];
    assert_eq!(all.iter().collect::<BTreeSet<_>>().len(), all.len());
    assert!(!all.contains(&0) && !all.contains(&xmr_lez_wire::codec::INVALID));
    assert_eq!(ATTEST_PENDING_TAGS, [0x10]);
    assert_eq!(CONSUMER_PENDING_TAGS, [0x21, TAG_USED_PENDING]);
    // v2 tags (B1); v1's CFG 0x20 and USED-pending 0x23 are retired.
    assert_eq!((TAG_CFG, TAG_USED_PENDING), (0x27, 0x28));
    for retired in [0x20u8, 0x23] {
        assert!(!all.contains(&retired), "v1 tag {retired:#04x} reused");
    }
}

/// The v1 layouts (tag v1-alpha, 4e6c29a), built by hand: tag 0x20 / 0x23 and
/// no attest_program. Neither decodes as any v2 record, and v1 `Consume` and
/// `SetConfig` bytes do not decode as v2 messages.
#[test]
fn v1_records_and_messages_do_not_decode() {
    fn borsh_str(out: &mut Vec<u8>, s: &str) {
        out.extend_from_slice(&(s.len() as u32).to_le_bytes());
        out.extend_from_slice(s.as_bytes());
    }
    // v1 CFG body: app_id, paused, min_threshold, max_amount_atomic, allowed_sets.
    let mut v1_cfg_body = Vec::new();
    borsh_str(&mut v1_cfg_body, ALPHA);
    v1_cfg_body.extend_from_slice(&[1, 3]);
    v1_cfg_body.extend_from_slice(&10_000_000_000_000u64.to_le_bytes());
    v1_cfg_body.extend_from_slice(&1u32.to_le_bytes());
    v1_cfg_body.extend_from_slice(&seq(0x60));
    let v1_cfg = [&[0x20u8][..], &v1_cfg_body].concat();
    assert_eq!(v1_cfg.len(), 78, "v1 CFG size");
    // v1 USED-pending body: stage, statement, statement_hash, action_reference,
    // min_threshold, created_at_lez_height, beneficiary.
    let stmt = statement(ALPHA).encode().unwrap();
    let mut v1_used_body = vec![USED_STAGE_CONFIG];
    v1_used_body.extend_from_slice(&(stmt.len() as u32).to_le_bytes());
    v1_used_body.extend_from_slice(&stmt);
    v1_used_body.extend_from_slice(&[0x5A; 32]);
    v1_used_body.extend_from_slice(&[0xAC; 32]);
    v1_used_body.push(0);
    v1_used_body.extend_from_slice(&0u64.to_le_bytes());
    v1_used_body.extend_from_slice(&[0; 32]);
    let v1_used = [&[0x23u8][..], &v1_used_body].concat();
    assert_eq!(v1_used.len(), 375, "v1 USED-pending size");

    // v1 tags are not v2 tags.
    assert_eq!(CfgRecord::decode(&v1_cfg), Err(WireError::BadTag));
    assert_eq!(UsedPending::decode(&v1_used), Err(WireError::BadTag));
    assert_eq!(CfgRecord::decode(&v1_used), Err(WireError::BadTag));
    assert_eq!(UsedPending::decode(&v1_cfg), Err(WireError::BadTag));
    // A v1 body under a v2 tag is short by 32 bytes: Malformed, never a value.
    assert_eq!(CfgRecord::decode(&[&[TAG_CFG][..], &v1_cfg_body].concat()), Err(WireError::Malformed));
    assert_eq!(UsedPending::decode(&[&[TAG_USED_PENDING][..], &v1_used_body].concat()), Err(WireError::Malformed));
    // And no other v2 record takes either v1 record.
    assert_eq!(AgrPending::decode(&v1_cfg), Err(WireError::BadTag));
    assert_eq!(AgrRecord::decode(&v1_used), Err(WireError::BadTag));
    assert_eq!(UsedRecord::decode(&v1_used), Err(WireError::BadTag));
    assert_eq!(ActRecord::decode(&v1_used), Err(WireError::BadTag));
    assert_eq!(UsedBlocked::decode(&v1_used), Err(WireError::BadTag));
    // A v2 record's body under a v1 tag does not decode as v2 either.
    let v2 = CfgRecord {
        app_id: ALPHA.into(),
        paused: true,
        min_threshold: 3,
        max_amount_atomic: 10_000_000_000_000,
        allowed_sets: vec![seq(0x60)],
        attest_program: seq(0),
    }
    .encode();
    assert_eq!(&v2[1..v2.len() - 32], &v1_cfg_body[..], "v2 CFG = v1 body + attest_program");
    assert_eq!(CfgRecord::decode(&set_byte(&v2, 0, 0x20)), Err(WireError::BadTag));

    // v1 messages: Consume (variant 1: statement, action_reference) and
    // SetConfig (variant 3: app_id, min_threshold, max_amount_atomic, sets).
    let mut v1_consume = vec![1u8];
    v1_consume.extend_from_slice(&(stmt.len() as u32).to_le_bytes());
    v1_consume.extend_from_slice(&stmt);
    v1_consume.extend_from_slice(&[0xAC; 32]);
    assert_eq!(v1_consume.len(), 301, "v1 Consume size");
    assert_eq!(ConsumerMsg::decode(&v1_consume), Err(WireError::Malformed));
    let mut v1_set_config = vec![3u8];
    borsh_str(&mut v1_set_config, ALPHA);
    v1_set_config.push(3);
    v1_set_config.extend_from_slice(&10_000_000_000_000u64.to_le_bytes());
    v1_set_config.extend_from_slice(&1u32.to_le_bytes());
    v1_set_config.extend_from_slice(&seq(0x60));
    assert_eq!(ConsumerMsg::decode(&v1_set_config), Err(WireError::Malformed));
}

// ------------------------------------------------------------------ messages

fn approvals(n: usize, id_len: usize) -> Vec<WireApproval> {
    (0..n)
        .map(|i| WireApproval {
            observer_id: format!("{:0width$}", i, width = id_len)[..id_len].to_string(),
            signature: [i as u8; 64],
        })
        .collect()
}

fn alpha_approvals(n: usize) -> Vec<WireApproval> {
    (1..=n).map(|i| WireApproval { observer_id: format!("observer-{i}"), signature: [i as u8; 64] }).collect()
}

fn check_message<M: PartialEq + Debug>(
    m: &M,
    encode: impl Fn(&M) -> Vec<u8>,
    decode: impl Fn(&[u8]) -> Result<M, WireError>,
    variant: u8,
    variants: u8,
) -> Vec<u8> {
    let bytes = encode(m);
    assert_eq!(bytes[0], variant);
    assert!(bytes.len() <= MAX_MESSAGE_BYTES);
    assert_eq!(&decode(&bytes).unwrap(), m);
    for cut in 0..bytes.len() {
        assert_eq!(decode(&bytes[..cut]), Err(WireError::Malformed), "short at {cut}");
    }
    let mut trailing = bytes.clone();
    trailing.push(0);
    assert_eq!(decode(&trailing), Err(WireError::Malformed), "trailing byte");
    for v in variants..=255 {
        assert_eq!(decode(&set_byte(&bytes, 0, v)), Err(WireError::Malformed), "variant {v}");
    }
    let mut big = bytes.clone();
    big.resize(MAX_MESSAGE_BYTES + 1, 0);
    assert_eq!(decode(&big), Err(WireError::TooLarge));
    bytes
}

fn attest(m: &AttestMsg) -> Vec<u8> {
    check_message(m, AttestMsg::encode, AttestMsg::decode, m.variant(), AttestMsg::VARIANTS)
}

fn consumer(m: &ConsumerMsg) -> Vec<u8> {
    check_message(m, ConsumerMsg::encode, ConsumerMsg::decode, m.variant(), ConsumerMsg::VARIANTS)
}

#[test]
fn attest_messages() {
    let stmt = statement(ALPHA).encode().unwrap();
    assert_eq!(attest(&AttestMsg::Read), vec![0]);
    let publish = AttestMsg::Publish { statement: stmt.clone(), approvals: alpha_approvals(3) };
    let bytes = attest(&publish);
    // Hand-assembled layout of Publish (design 3.1).
    let mut want = vec![1u8];
    want.extend_from_slice(&(stmt.len() as u32).to_le_bytes());
    want.extend_from_slice(&stmt);
    want.extend_from_slice(&3u32.to_le_bytes());
    for a in alpha_approvals(3) {
        want.extend_from_slice(&(a.observer_id.len() as u32).to_le_bytes());
        want.extend_from_slice(a.observer_id.as_bytes());
        want.extend_from_slice(&a.signature);
    }
    assert_eq!(bytes, want);
    // Bad UTF-8 in the first observer id.
    let id_at = 1 + 4 + stmt.len() + 4 + 4;
    assert_eq!(AttestMsg::decode(&set_byte(&bytes, id_at, 0xFF)), Err(WireError::Malformed));
    // Six approvals decode: the cap is P's check (ApprovalCapExceeded).
    let six = AttestMsg::Publish { statement: stmt.clone(), approvals: alpha_approvals(6) };
    assert_eq!(AttestMsg::decode(&six.encode()), Ok(six));

    attest(&AttestMsg::MarkOutput {
        vp_account: [7; 32],
        xmr_network: 1,
        txid: seq(0x80),
        output_index: 1,
        statement_hash: [0x5A; 32],
    });
    let verify = AttestMsg::Verify {
        app_id: ALPHA.into(),
        agreement_id: seq(0xA0),
        observer_set_id: seq(0x60),
        statement_hash: [0x5A; 32],
        approvals: alpha_approvals(3),
    };
    let bytes = attest(&verify);
    assert_eq!(AttestMsg::decode(&set_byte(&bytes, 5, 0xFF)), Err(WireError::Malformed), "bad UTF-8");
    attest(&AttestMsg::Verified { observer_set_id: seq(0x60), statement_hash: [0x5A; 32], threshold: 3, approval_count: 3 });
    attest(&AttestMsg::RegisterSet { registry: alpha_registry().encode() });
    let bytes = attest(&AttestMsg::AllowSet { app_id: ALPHA.into(), observer_set_id: seq(0x60) });
    assert_eq!(AttestMsg::decode(&set_byte(&bytes, 5, 0xFF)), Err(WireError::Malformed), "bad UTF-8");
    attest(&AttestMsg::AddSet { app_id: ALPHA.into(), observer_set_id: seq(0x60), registry: alpha_registry().encode() });
    attest(&AttestMsg::DisallowSet { app_id: ALPHA.into(), observer_set_id: seq(0x60) });
    let bytes = attest(&AttestMsg::SetAppPaused { app_id: ALPHA.into(), paused: true });
    let paused_at = 1 + 4 + ALPHA.len();
    assert_eq!(bytes[paused_at], 1);
    assert_eq!(AttestMsg::decode(&set_byte(&bytes, paused_at, 2)), Err(WireError::Malformed), "bool 2");
    // Structural decoding only: an app_id the protocol refuses still decodes.
    let long = AttestMsg::AllowSet { app_id: "A".repeat(500), observer_set_id: seq(0x60) };
    assert_eq!(AttestMsg::decode(&long.encode()), Ok(long));
}

#[test]
fn consumer_messages() {
    let stmt = statement(ALPHA).encode().unwrap();
    assert_eq!(consumer(&ConsumerMsg::Read), vec![0]);
    let bytes = consumer(&ConsumerMsg::Consume { statement: stmt.clone(), action_reference: [0xAC; 32], attest_program: seq(0) });
    let mut want = vec![1u8];
    want.extend_from_slice(&(stmt.len() as u32).to_le_bytes());
    want.extend_from_slice(&stmt);
    want.extend_from_slice(&[0xAC; 32]);
    want.extend_from_slice(&seq(0));
    assert_eq!(bytes, want);
    let bytes = consumer(&ConsumerMsg::Complete {
        app_id: ALPHA.into(),
        agreement_id: seq(0xA0),
        statement_hash: [0x5A; 32],
        action_reference: [0xAC; 32],
        beneficiary: [0xBE; 32],
        completed_at_lez_height: 9,
    });
    assert_eq!(ConsumerMsg::decode(&set_byte(&bytes, 5, 0xFF)), Err(WireError::Malformed), "bad UTF-8");
    let bytes = consumer(&ConsumerMsg::SetConfig {
        app_id: ALPHA.into(),
        min_threshold: 3,
        max_amount_atomic: 10_000_000_000_000,
        allowed_sets: vec![seq(0x60)],
        attest_program: seq(0),
    });
    let mut want = vec![3u8];
    want.extend_from_slice(&(ALPHA.len() as u32).to_le_bytes());
    want.extend_from_slice(ALPHA.as_bytes());
    want.push(3);
    want.extend_from_slice(&10_000_000_000_000u64.to_le_bytes());
    want.extend_from_slice(&1u32.to_le_bytes());
    want.extend_from_slice(&seq(0x60));
    want.extend_from_slice(&seq(0));
    assert_eq!(bytes, want);
    let bytes = consumer(&ConsumerMsg::SetPaused { app_id: ALPHA.into(), paused: false });
    let paused_at = 1 + 4 + ALPHA.len();
    assert_eq!(ConsumerMsg::decode(&set_byte(&bytes, paused_at, 2)), Err(WireError::Malformed), "bool 2");
    let a = agreement(ALPHA);
    let create = ConsumerMsg::CreateAgreement {
        app_id: a.app_id.clone(),
        agreement_id: a.agreement_id,
        recipient_commitment: a.recipient_commitment,
        amount_atomic: a.amount_atomic,
        xmr_network: a.xmr_network,
        xmr_chain_id: a.xmr_chain_id,
        confirmations_required: a.confirmations_required,
        observer_set_id: a.observer_set_id,
        not_after_lez_height: a.not_after_lez_height,
        action_reference: a.action_reference,
        beneficiary: a.beneficiary,
    };
    let bytes = consumer(&create);
    // Same field order as the AGR body without created_at_lez_height.
    let body = AgrRecord(a).encode();
    assert_eq!(&bytes[1..], &body[1..body.len() - 8]);
    consumer(&ConsumerMsg::BlockAgreement { app_id: ALPHA.into(), agreement_id: seq(0xA0) });
    // Five allowed sets decode: the limit is C's check (BadConfig).
    let five = ConsumerMsg::SetConfig {
        app_id: ALPHA.into(),
        min_threshold: 3,
        max_amount_atomic: 1,
        allowed_sets: vec![[0; 32]; 5],
        attest_program: [0; 32],
    };
    assert_eq!(ConsumerMsg::decode(&five.encode()), Ok(five));
}

#[test]
fn clock_and_state_reply() {
    // clock_core::Message::ReadBlockId { granularity: 1 } is variant 1, u64 LE.
    assert_eq!(read_block_id(), vec![1, 1, 0, 0, 0, 0, 0, 0, 0]);
    assert_eq!(ClockMessage::decode(&read_block_id()), Ok(ClockMessage::ReadBlockId { granularity: 1 }));
    let tick = ClockMessage::Tick { timestamp: 5, block_id: 6 };
    assert_eq!(ClockMessage::decode(&tick.encode()), Ok(tick));
    // Reply::BlockId(v) is variant 0, u64 LE.
    let v = 0x0102_0304_0506_0708u64;
    let bytes = ClockReply::BlockId(v).encode();
    assert_eq!(bytes, [&[0u8][..], &v.to_le_bytes()].concat());
    assert_eq!(decode_block_id(&bytes), Ok(v));
    assert_eq!(decode_block_id(&ClockReply::BlockId(u64::MAX).encode()), Ok(u64::MAX));
    assert_eq!(decode_block_id(&ClockReply::Timestamp(v).encode()), Err(WireError::Malformed), "timestamp reply");
    for cut in 0..bytes.len() {
        assert_eq!(decode_block_id(&bytes[..cut]), Err(WireError::Malformed), "short at {cut}");
    }
    assert_eq!(decode_block_id(&[bytes.clone(), vec![0]].concat()), Err(WireError::Malformed), "trailing");
    for variant in 2..=255u8 {
        assert_eq!(decode_block_id(&set_byte(&bytes, 0, variant)), Err(WireError::Malformed), "variant {variant}");
    }
    // StateReply { state } is a u32 length and the bytes.
    let rec = OutRecord { statement_hash: [1; 32], vp_account: [2; 32] }.encode();
    let reply = StateReply { state: rec.clone() };
    let bytes = reply.encode();
    assert_eq!(bytes, [&(rec.len() as u32).to_le_bytes()[..], &rec].concat());
    assert_eq!(StateReply::decode(&bytes), Ok(reply));
    assert_eq!(StateReply::decode(&StateReply { state: vec![] }.encode()), Ok(StateReply { state: vec![] }));
    assert_eq!(StateReply { state: vec![] }.encode(), vec![0, 0, 0, 0]);
    for cut in 0..bytes.len() {
        assert_eq!(StateReply::decode(&bytes[..cut]), Err(WireError::Malformed), "short at {cut}");
    }
    assert_eq!(StateReply::decode(&[bytes, vec![0]].concat()), Err(WireError::Malformed), "trailing");
}

// ---------------------------------------------------------------- exit codes

#[test]
fn exit_code_table_total_and_injective() {
    let all = ExitCode::ALL;
    assert_eq!(all.len(), 63);
    let codes: BTreeSet<u8> = all.iter().map(|c| c.code()).collect();
    let names: BTreeSet<&str> = all.iter().map(|c| c.name()).collect();
    assert_eq!(codes.len(), all.len(), "codes are distinct");
    assert_eq!(names.len(), all.len(), "names are distinct");
    assert!(!codes.contains(&0) && !codes.contains(&255), "0 is success, 255 reserved");
    for c in all {
        assert_eq!(ExitCode::from_code(c.code()), Some(*c));
        assert_eq!(ExitCode::from_name(c.name()), Some(*c));
        assert_eq!(name_of(c.code()), Some(c.name()));
    }
    for v in 0..=255u8 {
        assert_eq!(ExitCode::from_code(v).is_some(), codes.contains(&v));
    }
    // The protocol's Error: total (exhaustive match), injective, 10-33 in order, names equal.
    let mapped: Vec<ExitCode> = PROTOCOL_ERRORS.iter().map(|e| ExitCode::from(*e)).collect();
    assert_eq!(mapped.iter().collect::<BTreeSet<_>>().len(), PROTOCOL_ERRORS.len());
    for (i, (e, c)) in PROTOCOL_ERRORS.iter().zip(&mapped).enumerate() {
        assert_eq!(c.code() as usize, 10 + i, "{e:?}");
        assert_eq!(c.name(), e.name());
    }
    // ApprovalError: 40-44 in order, names equal.
    for (i, e) in APPROVAL_ERRORS.iter().enumerate() {
        let c = ExitCode::from(*e);
        assert_eq!(c.code() as usize, 40 + i, "{e:?}");
        assert_eq!(c.name(), e.name());
    }
    // The two mappings do not overlap.
    let protocol: BTreeSet<u8> = mapped.iter().map(|c| c.code()).collect();
    assert!(APPROVAL_ERRORS.iter().all(|e| !protocol.contains(&ExitCode::from(*e).code())));
    // Spot checks against design 4.1.
    assert_eq!(xmr_lez_wire::exit::code::BAD_MESSAGE, 1);
    assert_eq!(ExitCode::AgreementBlocked.code(), 82);
    assert_eq!(ExitCode::AttestProgramMismatch.code(), 83);
    assert_eq!(xmr_lez_wire::exit::code::ATTEST_PROGRAM_MISMATCH, 83);
    assert_eq!(name_of(83), Some("AttestProgramMismatch"));
    assert_eq!(ExitCode::ApprovalCapExceeded.code(), 55);
    assert_eq!(ExitCode::UnknownApp.code(), 64);
    assert_eq!(ExitCode::BadConfig.code(), 81);
}

// --------------------------------------------------------------------- sizes

/// Design 2.2 ("alpha / largest") and 3.3. Alpha: app_id
/// `xmr-attestation-pilot-alpha` (27 bytes), five observers with 10-byte ids,
/// one allowed set. Largest: 128-byte app_id, four allowed sets, nine 64-byte
/// observer ids.
#[test]
fn sizes_of_design_2_2_and_3_3() {
    assert_eq!(ALPHA.len(), 27);
    let big_app = "a".repeat(128);
    let reg = alpha_registry().encode();
    let big_reg = registry(9, 5, 64).encode();
    assert_eq!(reg.len(), 227);
    assert_eq!(big_reg.len(), 885);
    let stmt = statement(ALPHA).encode().unwrap();
    let big_stmt = statement(&big_app).encode().unwrap();
    assert_eq!((stmt.len(), big_stmt.len()), (264, STATEMENT_MAX_LEN));
    assert_eq!(STATEMENT_MIN_LEN, 238);

    let set = |r: &[u8]| SetRecord { registry: r.to_vec() }.encode().len();
    assert_eq!((set(&reg), set(&big_reg)), (232, 890), "SET");

    let app = |a: &str, r: &[u8], n: usize| {
        AppRecord {
            app_id: a.into(),
            paused: false,
            sets: (0..n).map(|i| AllowedSet { observer_set_id: seq(i as u8), registry: r.to_vec() }).collect(),
        }
        .encode()
        .len()
    };
    assert_eq!((app(ALPHA, &reg, 1), app(&big_app, &big_reg, 4)), (300, 3_822), "APP");

    let vpp = |a: &str| {
        VpPending {
            stage: 1,
            app_id: a.into(),
            agreement_id: [0; 32],
            statement_hash: [0; 32],
            observer_set_id: [0; 32],
            not_after_lez_height: 0,
            published_at_lez_height: 0,
        }
        .encode()
        .len()
    };
    assert_eq!((vpp(ALPHA), vpp(&big_app)), (145, 246), "VP pending");

    let vp = |a: &str| {
        VpRecord {
            protocol_version: 1,
            app_id: a.into(),
            agreement_id: [0; 32],
            statement_hash: [0; 32],
            observer_set_id: [0; 32],
            threshold: 3,
            approval_count: 3,
            published_at_lez_height: 0,
            not_after_lez_height: 0,
        }
        .encode()
        .len()
    };
    assert_eq!((vp(ALPHA), vp(&big_app)), (147, 248), "VP");
    assert_eq!(OutRecord { statement_hash: [0; 32], vp_account: [0; 32] }.encode().len(), 65, "OUT");

    let cfg = |a: &str, n: usize| {
        CfgRecord {
            app_id: a.into(),
            paused: true,
            min_threshold: 3,
            max_amount_atomic: 1,
            allowed_sets: vec![[0; 32]; n],
            attest_program: [0; 32],
        }
        .encode()
        .len()
    };
    // v2 (B1): v1's 78 and 275 plus 32.
    assert_eq!((cfg(ALPHA, 1), cfg(&big_app, 4)), (110, 307), "CFG");

    let agr_p = |a: &str| AgrPending(agreement(a)).encode().len();
    let agr = |a: &str| AgrRecord(agreement(a)).encode().len();
    assert_eq!((agr_p(ALPHA), agr_p(&big_app)), (253, 354), "AGR pending");
    assert_eq!((agr(ALPHA), agr(&big_app)), (253, 354), "AGR");

    let usedp = |s: &[u8]| {
        UsedPending {
            stage: 1,
            statement: s.to_vec(),
            statement_hash: [0; 32],
            action_reference: [0; 32],
            min_threshold: 0,
            created_at_lez_height: 0,
            beneficiary: [0; 32],
            attest_program: [0; 32],
        }
        .encode()
        .len()
    };
    // v2 (B1): v1's 375 and 476 plus 32.
    assert_eq!((usedp(&stmt), usedp(&big_stmt)), (407, 508), "USED pending");
    assert_eq!(
        UsedRecord { statement_hash: [0; 32], action_reference: [0; 32], consumed_at_lez_height: 0 }.encode().len(),
        73,
        "USED"
    );
    assert_eq!(UsedBlocked.encode().len(), 1, "USED blocked");
    let act = |a: &str| {
        ActRecord {
            app_id: a.into(),
            agreement_id: [0; 32],
            action_reference: [0; 32],
            beneficiary: [0; 32],
            statement_hash: [0; 32],
            completed_at_lez_height: 0,
        }
        .encode()
        .len()
    };
    assert_eq!((act(ALPHA), act(&big_app)), (168, 269), "ACT");

    // 3.3: Publish with 3 and 5 alpha approvals, the largest valid Publish,
    // Consume, and the largest RegisterSet (16 observers, 64-byte ids).
    let publish = |s: &[u8], a: Vec<WireApproval>| AttestMsg::Publish { statement: s.to_vec(), approvals: a }.encode().len();
    assert_eq!(publish(&stmt, alpha_approvals(3)), 507);
    assert_eq!(publish(&stmt, alpha_approvals(5)), 663);
    assert_eq!(publish(&big_stmt, approvals(5, 64)), 1_034);
    let consume = |s: &[u8]| {
        ConsumerMsg::Consume { statement: s.to_vec(), action_reference: [0; 32], attest_program: [0; 32] }.encode().len()
    };
    // v2 (B1): v1's 301 and 402 plus 32.
    assert_eq!((consume(&stmt), consume(&big_stmt)), (333, 434));
    let reg16 = registry(16, 9, 64).encode();
    assert_eq!(AttestMsg::RegisterSet { registry: reg16.clone() }.encode().len(), 1_569);
    // 3.3 calls that RegisterSet the largest message that decodes. P's own
    // AddSet (SET -> APP) carries the same registry plus app_id and the set id,
    // so it is 1,605 + len(app_id) bytes: 1,632 for the alpha, 1,733 at most.
    // Still under the 2,048-byte limit.
    let add_set = |app: &str| {
        AttestMsg::AddSet { app_id: app.into(), observer_set_id: [0; 32], registry: reg16.clone() }.encode().len()
    };
    assert_eq!((add_set(ALPHA), add_set(&big_app)), (1_632, 1_733));
    assert!(add_set(&big_app) <= xmr_lez_wire::limits::MAX_MESSAGE_BYTES);
}
