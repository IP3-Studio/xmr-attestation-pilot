//! Writes `alpha/vectors/v1-alpha.rust.json` (revision 2 format): this crate's
//! verdict on every input in the Python reference's vector file, plus seeded
//! random and mutated cases. Each input is filed by this crate's own result
//! (valid, or invalid with an error name), never by the reference's, so the
//! Python reference's `verify_vectors.py` independently re-checks every
//! verdict. Run: cargo run -p xmr-attest-protocol --example emit_vectors [seed]

#[path = "../tests/common/mod.rs"]
mod common;

use common::*;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use xmr_attest_protocol::{
    bip340, hex, recipient_commitment, statement_hash, verify_approvals, Address, Approval, Network, Observer,
    Policy, RawStatement, Registry, Statement, MAINNET_GENESIS, STAGENET_GENESIS,
};

struct Rng {
    seed: [u8; 32],
    counter: u64,
    pool: Vec<u8>,
}

impl Rng {
    fn new(label: &str) -> Self {
        Rng { seed: Sha256::digest(label.as_bytes()).into(), counter: 0, pool: Vec::new() }
    }
    fn bytes(&mut self, n: usize) -> Vec<u8> {
        while self.pool.len() < n {
            let mut h = Sha256::new();
            h.update(self.seed);
            h.update(self.counter.to_le_bytes());
            self.counter += 1;
            self.pool.extend_from_slice(&h.finalize());
        }
        self.pool.drain(..n).collect()
    }
    fn b32(&mut self) -> [u8; 32] {
        self.bytes(32).try_into().unwrap()
    }
    fn u64(&mut self) -> u64 {
        u64::from_le_bytes(self.bytes(8).try_into().unwrap())
    }
    fn below(&mut self, n: u64) -> u64 {
        self.u64() % n
    }
    fn range(&mut self, lo: u64, hi: u64) -> u64 {
        lo + self.below(hi - lo + 1)
    }
    fn pick<'a, T>(&mut self, xs: &'a [T]) -> &'a T {
        &xs[self.below(xs.len() as u64) as usize]
    }
    fn chance(&mut self, one_in: u64) -> bool {
        self.below(one_in) == 0
    }
}

const ID_FIRST: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789";
const ID_REST: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789._-";
const B58: &[u8] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
const BAD_ID_STRINGS: &[&str] = &["", "A", "abc\n", "\nabc", "ab\u{0}", ".a", "-a", "_a", "a b", "é", "a/b"];

fn id_string(rng: &mut Rng, max_len: u64) -> String {
    let len = rng.range(1, max_len);
    let mut s = String::new();
    s.push(*rng.pick(ID_FIRST) as char);
    for _ in 1..len {
        s.push(*rng.pick(ID_REST) as char);
    }
    s
}

fn u64_val(rng: &mut Rng, min: u64) -> u64 {
    match rng.below(6) {
        0 => min,
        1 => u64::MAX,
        2 => min.max(1) << rng.below(63),
        _ => rng.u64().max(min),
    }
}

fn valid_secret(rng: &mut Rng) -> ([u8; 32], [u8; 32]) {
    loop {
        let sk = rng.b32();
        if let Ok(pk) = bip340::public_key(&sk) {
            return (sk, pk);
        }
    }
}

fn random_raw(rng: &mut Rng) -> RawStatement {
    let net = rng.below(4) as u8;
    RawStatement {
        version: 1,
        agreement_id: rng.b32(),
        app_id: id_string(rng, 128),
        xmr_network: net,
        xmr_chain_id: match rng.below(3) {
            0 => STAGENET_GENESIS,
            1 => MAINNET_GENESIS,
            _ => rng.b32(),
        },
        recipient_commitment: rng.b32(),
        amount_atomic: u64_val(rng, 1),
        txid: rng.b32(),
        output_index: if rng.chance(3) { u32::MAX } else { rng.u64() as u32 },
        deposit_height: u64_val(rng, 1),
        deposit_block_hash: rng.b32(),
        confirmations_required: rng.range(1, 1000) as u32,
        unlock_time_required: 0,
        observer_set_id: rng.b32(),
        not_after_lez_height: u64_val(rng, 0),
    }
}

/// Apply one rule violation to a raw statement.
fn break_raw(rng: &mut Rng, r: &mut RawStatement) {
    match rng.below(9) {
        0 => r.version = *rng.pick(&[0u16, 2, 0xffff]),
        1 => r.app_id = if rng.chance(2) { String::new() } else { "a".repeat(rng.range(129, 300) as usize) },
        2 => r.app_id = rng.pick(BAD_ID_STRINGS).to_string(),
        3 => r.app_id = "é".repeat(rng.range(1, 100) as usize),
        4 => r.xmr_network = rng.range(4, 255) as u8,
        5 => r.amount_atomic = 0,
        6 => r.deposit_height = 0,
        7 => r.confirmations_required = *rng.pick(&[0u32, 1001, u32::MAX]),
        _ => r.unlock_time_required = rng.range(1, u64::MAX),
    }
}

fn mutate_bytes(rng: &mut Rng, mut b: Vec<u8>, sixteen_bit_positions: &[usize]) -> Vec<u8> {
    match rng.below(6) {
        0 => {
            let cut = rng.below(b.len() as u64 + 1) as usize;
            b.truncate(cut);
        }
        1 => {
            let n = rng.range(1, 3) as usize;
            let extra = rng.bytes(n);
            b.extend_from_slice(&extra);
        }
        2 | 3 => {
            if !b.is_empty() {
                let i = rng.below(b.len() as u64) as usize;
                b[i] = rng.bytes(1)[0];
            }
        }
        4 => {
            let pos = *rng.pick(sixteen_bit_positions);
            if b.len() >= pos + 2 {
                let v = rng.bytes(2);
                b[pos] = v[0];
                b[pos + 1] = v[1];
            }
        }
        _ => {
            if b.len() > 4 {
                let i = 4 + rng.below((b.len() - 4) as u64) as usize;
                b[i] = *rng.pick(&[b'A', b' ', 0x80, b'.', b'-', b'_', 0x00, b'\n', b'/']);
            }
        }
    }
    b
}

fn random_registry(rng: &mut Rng) -> (u8, Vec<Observer>, u64, Vec<[u8; 32]>) {
    let n = rng.range(1, 16) as usize;
    let t = rng.range(n as u64 / 2 + 1, n as u64) as u8;
    let mut obs: Vec<Observer> = Vec::new();
    let mut secrets = Vec::new();
    while obs.len() < n {
        let max = if rng.chance(3) { 64 } else { 12 };
        let id = id_string(rng, max);
        if obs.iter().any(|o| o.observer_id == id) {
            continue;
        }
        let (sk, pk) = valid_secret(rng);
        if obs.iter().any(|o| o.public_key == pk) {
            continue;
        }
        obs.push(Observer { observer_id: id, public_key: pk });
        secrets.push(sk);
    }
    (t, obs, u64_val(rng, 0), secrets)
}

struct Out {
    sections: serde_json::Map<String, Value>,
    names: std::collections::BTreeSet<String>,
}

impl Out {
    fn new() -> Self {
        let mut sections = serde_json::Map::new();
        for s in SECTIONS {
            sections.insert(s.into(), Value::Array(vec![]));
        }
        Out { sections, names: Default::default() }
    }
    fn push(&mut self, section: &str, mut entry: Value) {
        let mut name = entry["name"].as_str().unwrap().to_string();
        let base = name.clone();
        let mut i = 1;
        while !self.names.insert(name.clone()) {
            i += 1;
            name = format!("{base}~{i}");
        }
        entry["name"] = Value::String(name);
        self.sections[section].as_array_mut().unwrap().push(entry);
    }
}

fn file_statement_raw(out: &mut Out, name: String, raw: RawStatement) {
    let fields = raw_fields(&raw);
    match raw.into_statement() {
        Ok(st) => {
            let b = st.encode().expect("typed statement encodes");
            out.push("statement_valid", json!({"name": name, "fields": fields, "bytes": hex::encode(&b),
                "statement_hash": hex::encode(&statement_hash(&b))}));
        }
        Err(e) => out.push("statement_encode_invalid", json!({"name": name, "fields": fields, "error": e.name()})),
    }
}

fn file_statement_bytes(out: &mut Out, name: String, b: &[u8]) {
    match Statement::decode(b) {
        Err(e) => out.push("statement_invalid", json!({"name": name, "bytes": hex::encode(b), "error": e.name()})),
        Ok(st) => out.push("statement_valid", json!({"name": name, "fields": statement_fields(&st),
            "bytes": hex::encode(b), "statement_hash": hex::encode(&statement_hash(b))})),
    }
}

fn file_address(out: &mut Out, name: String, text: &str, net: Network, agreement: [u8; 32]) {
    match Address::parse(text, net) {
        Err(e) => out.push("address_invalid", json!({"name": name, "address": text, "network": net.code(), "error": e.name()})),
        Ok(a) => out.push("address_valid", json!({"name": name, "address": text, "network": net.code(), "prefix": a.prefix(),
            "spend_public_key": hex::encode(&a.spend_public_key), "view_public_key": hex::encode(&a.view_public_key),
            "agreement_id": hex::encode(&agreement), "payload": hex::encode(&a.payload()),
            "recipient_commitment": hex::encode(&recipient_commitment(&agreement, &a))})),
    }
}

fn file_registry_input(out: &mut Out, name: String, t: u8, obs: Vec<Observer>, epoch: u64) {
    let obs_json = observers_json(&obs);
    match Registry::new(t, obs, epoch) {
        Ok(r) => out.push("registry_valid", json!({"name": name, "threshold": t, "set_epoch": epoch.to_string(),
            "observers": obs_json, "bytes": hex::encode(&r.encode()), "observer_set_id": hex::encode(&r.observer_set_id())})),
        Err(e) => out.push("registry_encode_invalid", json!({"name": name, "threshold": t, "set_epoch": epoch.to_string(),
            "observers": obs_json, "error": e.name()})),
    }
}

fn file_registry_bytes(out: &mut Out, name: String, b: &[u8]) {
    match Registry::decode(b) {
        Err(e) => out.push("registry_invalid", json!({"name": name, "bytes": hex::encode(b), "error": e.name()})),
        Ok(r) => out.push("registry_valid", json!({"name": name, "threshold": r.threshold(), "set_epoch": r.set_epoch().to_string(),
            "observers": observers_json(r.observers()), "bytes": hex::encode(b), "observer_set_id": hex::encode(&r.observer_set_id())})),
    }
}

fn file_approvals(out: &mut Out, name: String, reg: &Registry, hash: &[u8; 32], list: &[(String, [u8; 64])]) {
    let approvals: Vec<Approval> = list.iter().map(|(id, sig)| Approval { observer_id: id, signature: *sig }).collect();
    let (count, error) = match verify_approvals(reg, hash, &approvals) {
        Ok(n) => (json!(n), Value::Null),
        Err(e) => (Value::Null, json!(e.name())),
    };
    out.push("approvals", json!({"name": name, "registry": hex::encode(&reg.encode()), "statement_hash": hex::encode(hash),
        "approvals": list.iter().map(|(id, sig)| json!({"observer_id": id, "signature": hex::encode(sig)})).collect::<Vec<_>>(),
        "count": count, "error": error}));
}

fn main() {
    let seed = std::env::args().nth(1).unwrap_or_else(|| "xmr-attest-v1-alpha-r2".into());
    let mut rng = Rng::new(&seed);
    let input = parse_strict(&std::fs::read_to_string(vectors_dir().join("v1-alpha.json")).expect("reference vectors"));
    let sec = |k: &str| input[k].as_array().cloned().unwrap_or_default();
    let mut out = Out::new();

    // 1. This crate's verdict on every reference input.
    for t in sec("statement_valid").into_iter().chain(sec("statement_encode_invalid")) {
        file_statement_raw(&mut out, s(&t, "name").into(), raw_statement(&t["fields"]));
    }
    for t in sec("statement_invalid") {
        file_statement_bytes(&mut out, s(&t, "name").into(), &bytes(&t, "bytes"));
    }
    for t in sec("statement_policy") {
        let b = bytes(&t, "bytes");
        match Statement::decode(&b) {
            Ok(st) => {
                let p = if s(&t, "policy") == "stage_a" { Policy::StageA } else { Policy::Development };
                out.push("statement_policy", json!({"name": s(&t, "name"), "bytes": hex::encode(&b), "policy": s(&t, "policy"),
                    "error": st.check_policy(p).err().map(|e| e.name())}));
            }
            Err(_) => file_statement_bytes(&mut out, s(&t, "name").into(), &b),
        }
    }
    for t in sec("address_valid").into_iter().chain(sec("address_invalid")) {
        let agreement = if t.get("agreement_id").is_some() { b32(&t, "agreement_id") } else { [0u8; 32] };
        file_address(&mut out, s(&t, "name").into(), s(&t, "address"), network_at(&t, "network"), agreement);
    }
    for t in sec("registry_valid").into_iter().chain(sec("registry_encode_invalid")) {
        file_registry_input(&mut out, s(&t, "name").into(), int_u8(&t, "threshold"), observers(&t["observers"]), dec(&t, "set_epoch"));
    }
    for t in sec("registry_invalid") {
        file_registry_bytes(&mut out, s(&t, "name").into(), &bytes(&t, "bytes"));
    }
    for t in sec("approvals") {
        if let Ok(reg) = Registry::decode(&bytes(&t, "registry")) {
            let list: Vec<(String, [u8; 64])> = t["approvals"].as_array().unwrap().iter()
                .map(|a| (s(a, "observer_id").to_string(), b64(a, "signature"))).collect();
            file_approvals(&mut out, s(&t, "name").into(), &reg, &b32(&t, "statement_hash"), &list);
        }
    }
    for t in sec("bip340_sign") {
        let sk = b32(&t, "secret_key");
        if let (Ok(pk), Ok(sig)) = (bip340::public_key(&sk), bip340::sign(&sk, &b32(&t, "message"), &b32(&t, "aux_rand"))) {
            out.push("bip340_sign", json!({"name": s(&t, "name"), "secret_key": hex::encode(&sk), "public_key": hex::encode(&pk),
                "message": s(&t, "message"), "aux_rand": s(&t, "aux_rand"), "signature": hex::encode(&sig)}));
        }
    }
    for t in sec("bip340_verify") {
        let ok = bip340::verify_general(&b32(&t, "public_key"), &bytes(&t, "message"), &b64(&t, "signature"));
        out.push("bip340_verify", json!({"name": s(&t, "name"), "public_key": s(&t, "public_key"),
            "message": s(&t, "message"), "signature": s(&t, "signature"), "valid": ok}));
    }
    for t in sec("attestation_examples") {
        let sb = bytes(&t, "statement_bytes");
        let h = statement_hash(&sb);
        let sk = b32(&t, "signer_secret_key");
        if Statement::decode(&sb).is_ok() {
            if let (Ok(pk), Ok(sig)) = (bip340::public_key(&sk), bip340::sign(&sk, &h, &b32(&t, "aux_rand"))) {
                out.push("attestation_examples", json!({"name": s(&t, "name"), "statement_bytes": hex::encode(&sb),
                    "statement_hash": hex::encode(&h), "signer_secret_key": hex::encode(&sk), "signer_public_key": hex::encode(&pk),
                    "aux_rand": s(&t, "aux_rand"), "signature": hex::encode(&sig)}));
            }
        }
    }

    // 2. Seeded random and mutated cases.
    let mut valid_statement_bytes: Vec<Vec<u8>> = Vec::new();
    for i in 0..300 {
        let raw = random_raw(&mut rng);
        if let Ok(st) = raw.clone().into_statement() {
            let b = st.encode().unwrap();
            valid_statement_bytes.push(b.clone());
            if i % 4 == 0 {
                for (p, pn) in [(Policy::StageA, "stage_a"), (Policy::Development, "development")] {
                    out.push("statement_policy", json!({"name": format!("rust-policy-{i}-{pn}"), "bytes": hex::encode(&b),
                        "policy": pn, "error": st.check_policy(p).err().map(|e| e.name())}));
                }
            }
        }
        file_statement_raw(&mut out, format!("rust-statement-{i}"), raw);
    }
    for i in 0..400 {
        let mut raw = random_raw(&mut rng);
        for _ in 0..rng.range(1, 3) {
            break_raw(&mut rng, &mut raw);
        }
        file_statement_raw(&mut out, format!("rust-statement-encode-{i}"), raw);
    }
    for i in 0..1500 {
        let base = valid_statement_bytes[rng.below(valid_statement_bytes.len() as u64) as usize].clone();
        let m = mutate_bytes(&mut rng, base, &[0, 34]);
        file_statement_bytes(&mut out, format!("rust-statement-mutated-{i}"), &m);
    }

    let nets = [Network::Mainnet, Network::Stagenet, Network::Testnet, Network::Regtest];
    let mut addrs: Vec<Address> = Vec::new();
    for i in 0..150 {
        let a = Address { network: *rng.pick(&nets), spend_public_key: rng.b32(), view_public_key: rng.b32() };
        let agreement = rng.b32();
        file_address(&mut out, format!("rust-address-{i}"), &a.to_base58(), a.network, agreement);
        addrs.push(a);
    }
    for i in 0..600 {
        let a = rng.pick(&addrs).clone();
        let mut chars: Vec<u8> = a.to_base58().into_bytes();
        match rng.below(6) {
            0 => {
                let j = rng.below(chars.len() as u64) as usize;
                chars[j] = *rng.pick(B58);
            }
            1 => {
                let j = rng.below(chars.len() as u64) as usize;
                chars[j] = *rng.pick(b"0OIl+/ \n");
            }
            2 => {
                let j = rng.below(chars.len() as u64) as usize;
                chars.remove(j);
            }
            3 => chars.push(*rng.pick(B58)),
            4 => {
                let keep = rng.below(chars.len() as u64) as usize;
                chars.truncate(keep);
            }
            _ => {}
        }
        let net = *rng.pick(&nets);
        let agreement = rng.b32();
        file_address(&mut out, format!("rust-address-mutated-{i}"), &String::from_utf8(chars).unwrap(), net, agreement);
    }

    let mut regs: Vec<(Registry, Vec<[u8; 32]>)> = Vec::new();
    for i in 0..120 {
        let (t, obs, epoch, secrets) = random_registry(&mut rng);
        // Pair each secret with its observer before sorting changes the order.
        let mut pairs: Vec<(Observer, [u8; 32])> = obs.clone().into_iter().zip(secrets).collect();
        pairs.sort_by(|a, b| a.0.observer_id.as_bytes().cmp(b.0.observer_id.as_bytes()));
        let reg = Registry::new(t, obs.clone(), epoch).unwrap();
        regs.push((reg, pairs.into_iter().map(|p| p.1).collect()));
        file_registry_input(&mut out, format!("rust-registry-{i}"), t, obs, epoch);
    }
    for i in 0..300 {
        let (mut t, mut obs, epoch, _) = random_registry(&mut rng);
        match rng.below(8) {
            0 => t = 0,
            1 => t = rng.range(obs.len() as u64 + 1, 255) as u8,
            2 => t = (obs.len() / 2) as u8,
            3 => obs.clear(),
            4 => {
                while obs.len() < 17 + rng.below(4) as usize {
                    let (_, pk) = valid_secret(&mut rng);
                    obs.push(Observer { observer_id: format!("x{}", obs.len()), public_key: pk });
                }
            }
            5 => {
                let j = rng.below(obs.len() as u64) as usize;
                obs[j].observer_id = if rng.chance(2) { rng.pick(BAD_ID_STRINGS).to_string() } else { "a".repeat(65) };
            }
            6 => {
                let j = rng.below(obs.len() as u64) as usize;
                let id = obs[j].observer_id.clone();
                let key = if rng.chance(2) { [0u8; 32] } else { valid_secret(&mut rng).1 };
                obs.push(Observer { observer_id: id, public_key: key });
            }
            _ => {
                let j = rng.below(obs.len() as u64) as usize;
                obs[j].public_key = if rng.chance(2) { obs[0].public_key } else { [0xff; 32] };
            }
        }
        file_registry_input(&mut out, format!("rust-registry-encode-{i}"), t, obs, epoch);
    }
    for i in 0..800 {
        let base = regs[rng.below(regs.len() as u64) as usize].0.encode();
        let m = mutate_bytes(&mut rng, base, &[0, 2]);
        file_registry_bytes(&mut out, format!("rust-registry-mutated-{i}"), &m);
    }

    for i in 0..300 {
        let (reg, secrets) = &regs[rng.below(regs.len() as u64) as usize];
        let hash = rng.b32();
        let n = reg.observers().len();
        let mut idx: Vec<usize> = (0..n).collect();
        for j in (1..n).rev() {
            let k = rng.below(j as u64 + 1) as usize;
            idx.swap(j, k);
        }
        let k = match rng.below(4) {
            0 => reg.threshold() as usize,
            1 => n,
            2 => rng.below(n as u64 + 1) as usize,
            _ => rng.range(reg.threshold() as u64, n as u64) as usize,
        };
        let mut list: Vec<(String, [u8; 64])> = idx[..k]
            .iter()
            .map(|&j| (reg.observers()[j].observer_id.clone(), bip340::sign(&secrets[j], &hash, &rng.b32()).unwrap()))
            .collect();
        match rng.below(6) {
            0 if !list.is_empty() => {
                let j = rng.below(list.len() as u64) as usize;
                list[j].1[rng.below(64) as usize] ^= 1;
            }
            1 if !list.is_empty() => {
                let j = rng.below(list.len() as u64) as usize;
                list[j].0 = format!("{}-unknown", list[j].0);
            }
            2 if !list.is_empty() => {
                let dup = list[rng.below(list.len() as u64) as usize].clone();
                let at = rng.below(list.len() as u64 + 1) as usize;
                list.insert(at, dup);
            }
            3 => {
                while list.len() <= n {
                    let j = rng.below(n as u64) as usize;
                    list.push((reg.observers()[j].observer_id.clone(), bip340::sign(&secrets[j], &hash, &rng.b32()).unwrap()));
                }
            }
            _ => {}
        }
        file_approvals(&mut out, format!("rust-approvals-{i}"), reg, &hash, &list);
    }

    for i in 0..60 {
        let (sk, pk) = valid_secret(&mut rng);
        let msg = rng.b32();
        let aux = if i % 3 == 0 { [0u8; 32] } else { rng.b32() };
        let sig = bip340::sign(&sk, &msg, &aux).unwrap();
        out.push("bip340_sign", json!({"name": format!("rust-sign-{i}"), "secret_key": hex::encode(&sk), "public_key": hex::encode(&pk),
            "message": hex::encode(&msg), "aux_rand": hex::encode(&aux), "signature": hex::encode(&sig)}));
        let mut bad_sig = sig;
        bad_sig[rng.below(64) as usize] ^= 1 << rng.below(8);
        let mut bad_msg = msg;
        bad_msg[rng.below(32) as usize] ^= 1;
        for (tag, m, sg) in [("ok", msg, sig), ("sigflip", msg, bad_sig), ("msgflip", bad_msg, sig)] {
            out.push("bip340_verify", json!({"name": format!("rust-verify-{i}-{tag}"), "public_key": hex::encode(&pk),
                "message": hex::encode(&m), "signature": hex::encode(&sg), "valid": bip340::verify(&pk, &m, &sg)}));
        }
    }

    for i in 0..30 {
        let st = loop {
            if let Ok(st) = random_raw(&mut rng).into_statement() {
                break st;
            }
        };
        let b = st.encode().unwrap();
        let h = statement_hash(&b);
        let (sk, pk) = valid_secret(&mut rng);
        let aux = rng.b32();
        out.push("attestation_examples", json!({"name": format!("rust-attestation-{i}"), "statement_bytes": hex::encode(&b),
            "statement_hash": hex::encode(&h), "signer_secret_key": hex::encode(&sk), "signer_public_key": hex::encode(&pk),
            "aux_rand": hex::encode(&aux), "signature": hex::encode(&bip340::sign(&sk, &h, &aux).unwrap())}));
    }

    let mut doc = serde_json::Map::new();
    doc.insert("format".into(), json!("xmr-attest-vectors/v1-alpha"));
    doc.insert("addendum_revision".into(), json!(2));
    doc.insert("generator".into(), json!("rust-xmr-attest-protocol"));
    let mut summary = Vec::new();
    for s in SECTIONS {
        let n = out.sections[s].as_array().unwrap().len();
        assert!(n > 0, "section {s} came out empty");
        summary.push(format!("{s}={n}"));
        doc.insert(s.into(), out.sections.remove(s).unwrap());
    }
    let path = std::env::var("XMR_EMIT_OUT")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|_| vectors_dir().join("v1-alpha.rust.json"));
    std::fs::write(&path, serde_json::to_string_pretty(&Value::Object(doc)).unwrap()).unwrap();
    eprintln!("wrote {}: {}", path.display(), summary.join(" "));
}
