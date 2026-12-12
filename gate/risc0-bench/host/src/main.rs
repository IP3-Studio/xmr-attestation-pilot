//! Phase B gate host. Executes (no proving) the two guest builds on the alpha's
//! cross-checked test vectors with risc0-zkvm 3.1.0's `default_executor()`
//! (r0vm over IPC, as LEZ v0.4.1's non-`prove` path does) and reports cycles.
//!
//! Usage:
//!   xmr-gate-host <accel user ELF> <plain user ELF> [--vectors v1-alpha.json] [--json out.json]
//!
//! The user ELFs come from build-guests.sh. Each is run the way LEZ runs a
//! deployed program: the v1compat kernel is attached to the user ELF
//! (`ProgramBinary::new(user_elf, V1COMPAT_ELF).encode()`, LEZ's `attach_kernel`)
//! and the input is one length-prefixed frame written with `write_slice`.

use std::collections::BTreeMap;

use anyhow::{anyhow, bail, ensure, Context, Result};
use risc0_zkvm::{default_executor, ExecutorEnv, ExitCode, SessionInfo};
use serde_json::{json, Value};
use xmr_attest_protocol::{
    bip340, hex, statement_hash, verify_approvals, Approval, Policy, Registry, Statement,
};

/// LEZ v0.4.1 `lez/programs/fee/core/src/market.rs`: MAX_GAS_EXEC = 2 * 5_000_000.
const MAX_GAS_EXEC: u64 = 10_000_000;
/// LEZ v0.4.1 `lee/program_loader/src/lib.rs`.
const MAX_PROGRAM_SEGMENTS: usize = 20;
const MAX_SEGMENT_DATA_LEN: usize = 96 * 1024;
const MAX_LOAD_SEGMENTS: usize = 8;
const MAX_LOADABLE_MEMORY: u64 = 4 << 20;

/// A LEZ block height inside the statement's validity window (not_after = 920000).
const LEZ_HEIGHT: u64 = 900_000;

const MODE_PROTOCOL: u8 = 0;
const MODE_PER_SIGNATURE: u8 = 1;

const CP_NAMES: [&str; 9] = [
    "start", "read", "parse", "registry", "stmt_decode", "policy", "set_id", "hash", "verify",
];

struct Case {
    label: &'static str,
    vector: &'static str,
    note: &'static str,
}

const CASES: &[Case] = &[
    Case {
        label: "0 approvals",
        vector: "approvals-below-threshold-zero-approvals",
        note: "3-of-5 registry; cost up to the BelowThreshold rejection",
    },
    Case {
        label: "1 approval",
        vector: "approvals-below-threshold-1-of-3",
        note: "3-of-5 registry; 1 verification, then BelowThreshold",
    },
    Case {
        label: "3 approvals",
        vector: "approvals-valid-exactly-t-3-of-5",
        note: "3-of-5 registry; accepted (what the relayer submits)",
    },
    Case {
        label: "4 approvals",
        vector: "approvals-valid-t-plus-1",
        note: "3-of-5 registry; accepted",
    },
    Case {
        label: "5 approvals",
        vector: "approvals-valid-all-n-5-of-5",
        note: "3-of-5 registry; accepted (the spec's maximum)",
    },
    Case {
        label: "3 approvals, 3rd forged (s bit flipped)",
        vector: "approvals-bad-signature-s-bit-flipped",
        note: "must fail BadSignature after 2 valid verifications",
    },
    Case {
        label: "3 approvals, 3rd signs another hash",
        vector: "approvals-bad-signature-over-other-statement-hash",
        note: "must fail BadSignature after 2 valid verifications",
    },
];

fn h(s: &str) -> Result<Vec<u8>> {
    hex::decode(s).map_err(|e| anyhow!("bad hex: {e:?}"))
}

fn arr64(s: &str) -> Result<[u8; 64]> {
    h(s)?.try_into().map_err(|_| anyhow!("not 64 bytes"))
}

fn str_field<'a>(v: &'a Value, k: &str) -> Result<&'a str> {
    v.get(k).and_then(Value::as_str).with_context(|| format!("missing string field {k}"))
}

fn find<'a>(doc: &'a Value, section: &str, key: &str, want: &str) -> Result<&'a Value> {
    doc[section]
        .as_array()
        .with_context(|| format!("no section {section}"))?
        .iter()
        .find(|e| e.get(key).and_then(Value::as_str) == Some(want))
        .with_context(|| format!("{section}: no entry with {key} = {want}"))
}

/// One case, resolved from the vector file.
struct Input {
    registry: Vec<u8>,
    statement: Vec<u8>,
    approvals: Vec<(String, [u8; 64])>,
    expect: std::result::Result<u8, String>,
}

fn load_case(doc: &Value, vector: &str) -> Result<(Input, Value)> {
    let a = find(doc, "approvals", "name", vector)?;
    let registry = h(str_field(a, "registry")?)?;
    let shash = str_field(a, "statement_hash")?;
    let st = find(doc, "statement_valid", "statement_hash", shash)?;
    let statement = h(str_field(st, "bytes")?)?;
    let reg_entry = doc["registry_valid"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["bytes"].as_str() == Some(str_field(a, "registry").unwrap()))
        .context("approvals registry is not a registry_valid vector")?;
    let mut approvals = Vec::new();
    for x in a["approvals"].as_array().unwrap() {
        approvals.push((str_field(x, "observer_id")?.to_string(), arr64(str_field(x, "signature")?)?));
    }
    let expect = match a["error"].as_str() {
        Some(e) => Err(e.to_string()),
        None => Ok(a["count"].as_u64().context("count")? as u8),
    };
    let provenance = json!({
        "approvals_vector": vector,
        "statement_vector": str_field(st, "name")?,
        "registry_vector": str_field(reg_entry, "name")?,
        "statement_hash": shash,
        "observer_set_id": str_field(reg_entry, "observer_set_id")?,
    });
    Ok((Input { registry, statement, approvals, expect }, provenance))
}

/// Off-guest check with the same protocol crate, natively: every value the
/// guest will see is re-derived and compared with the vector file.
fn check_native(inp: &Input, prov: &Value) -> Result<Value> {
    let reg = Registry::decode(&inp.registry).map_err(|e| anyhow!("registry decode: {e:?}"))?;
    ensure!(hex::encode(&reg.observer_set_id()) == prov["observer_set_id"].as_str().unwrap());
    let st = Statement::decode(&inp.statement).map_err(|e| anyhow!("statement decode: {e:?}"))?;
    st.check_policy(Policy::StageA).map_err(|e| anyhow!("policy: {e:?}"))?;
    ensure!(st.is_live_at(LEZ_HEIGHT));
    ensure!(st.observer_set_id == reg.observer_set_id(), "statement names another observer set");
    let hsh = statement_hash(&inp.statement);
    ensure!(hex::encode(&hsh) == prov["statement_hash"].as_str().unwrap());
    let mut each = Vec::new();
    for (id, sig) in &inp.approvals {
        let ok = reg.public_key_of(id).map(|k| bip340::verify(k, &hsh, sig));
        each.push(json!({"observer_id": id, "valid": ok}));
    }
    let approvals: Vec<Approval<'_>> =
        inp.approvals.iter().map(|(id, sig)| Approval { observer_id: id, signature: *sig }).collect();
    let got = verify_approvals(&reg, &hsh, &approvals).map_err(|e| e.name().to_string());
    ensure!(got == inp.expect, "native verify_approvals {got:?} != vector {:?}", inp.expect);
    Ok(json!({
        "threshold": reg.threshold(),
        "observers": reg.observers().len(),
        "signatures_individually": each,
        "verify_approvals": match &got { Ok(c) => json!({"ok": c}), Err(e) => json!({"err": e}) },
    }))
}

fn frame(inp: &Input, mode: u8) -> Vec<u8> {
    let mut p = vec![mode];
    p.extend_from_slice(&LEZ_HEIGHT.to_le_bytes());
    p.extend_from_slice(&(inp.registry.len() as u32).to_le_bytes());
    p.extend_from_slice(&inp.registry);
    p.extend_from_slice(&(inp.statement.len() as u32).to_le_bytes());
    p.extend_from_slice(&inp.statement);
    p.push(inp.approvals.len() as u8);
    for (id, sig) in &inp.approvals {
        p.push(id.len() as u8);
        p.extend_from_slice(id.as_bytes());
        p.extend_from_slice(sig);
    }
    // lee_core::to_frame: u32 LE length, then the payload.
    let mut f = (p.len() as u32).to_le_bytes().to_vec();
    f.extend_from_slice(&p);
    f
}

fn status_name(s: u8) -> &'static str {
    match s {
        0 => "accepted",
        1 => "TooManyApprovals",
        2 => "UnknownObserver",
        3 => "DuplicateObserver",
        4 => "BadSignature",
        5 => "BelowThreshold",
        11 => "registry decode failed",
        12 => "statement decode failed",
        13 => "policy failed",
        14 => "expired",
        15 => "observer_set_id mismatch",
        16 => "malformed input",
        _ => "?",
    }
}

struct Journal {
    mode: u8,
    status: u8,
    count: u8,
    cp: Vec<u64>,
    sigs: Vec<(u64, bool)>,
}

fn parse_journal(j: &[u8]) -> Result<Journal> {
    ensure!(j.len() >= 4, "short journal");
    let (mode, status, count, n) = (j[0], j[1], j[2], j[3] as usize);
    let mut at = 4;
    let u64_at = |at: &mut usize| -> Result<u64> {
        let v = u64::from_le_bytes(j.get(*at..*at + 8).context("short journal")?.try_into()?);
        *at += 8;
        Ok(v)
    };
    let mut cp = Vec::new();
    for _ in 0..n {
        cp.push(u64_at(&mut at)?);
    }
    let m = *j.get(at).context("short journal")? as usize;
    at += 1;
    let mut sigs = Vec::new();
    for _ in 0..m {
        let c = u64_at(&mut at)?;
        let ok = *j.get(at).context("short journal")? != 0;
        at += 1;
        sigs.push((c, ok));
    }
    ensure!(at == j.len(), "trailing journal bytes");
    Ok(Journal { mode, status, count, cp, sigs })
}

struct Run {
    info: SessionInfo,
    journal: Journal,
}

fn exec(binary: &[u8], input: &[u8], limit: Option<u64>) -> Result<Run> {
    let mut b = ExecutorEnv::builder();
    b.write_slice(input);
    if let Some(l) = limit {
        b.session_limit(Some(l));
    }
    let env = b.build()?;
    let info = default_executor().execute(env, binary)?;
    let journal = parse_journal(&info.journal.bytes)?;
    Ok(Run { info, journal })
}

fn exit_str(e: &ExitCode) -> String {
    format!("{e:?}")
}

fn run_json(r: &Run) -> Value {
    let user: u64 = r.info.cycles();
    let total: u64 = r.info.segments.iter().map(|s| 1u64 << s.po2).sum();
    let cp = &r.journal.cp;
    let mut steps = BTreeMap::new();
    for i in 1..cp.len() {
        steps.insert(format!("{:02}_{}", i, CP_NAMES[i]), json!(cp[i] - cp[i - 1]));
    }
    json!({
        "exit_code": exit_str(&r.info.exit_code),
        "result": status_name(r.journal.status),
        "count": r.journal.count,
        "user_cycles": user,
        "total_cycles": total,
        "segments": r.info.segments.len(),
        "segment_po2": r.info.segments.iter().map(|s| s.po2).collect::<Vec<_>>(),
        "segment_user_cycles": r.info.segments.iter().map(|s| s.cycles).collect::<Vec<_>>(),
        "guest_cycle_count_at": cp.iter().zip(CP_NAMES).map(|(c, n)| (n.to_string(), json!(c))).collect::<BTreeMap<_,_>>(),
        "guest_step_cycles": steps,
        "after_last_checkpoint": user.saturating_sub(*cp.last().unwrap_or(&0)),
        "per_signature_cycles": r.journal.sigs.iter().map(|(c, ok)| json!({"cycles": c, "valid": ok})).collect::<Vec<_>>(),
    })
}

/// LEZ v0.4.1 `program_loader_core::loadable_memory` (lee/program_loader/src/lib.rs),
/// re-implemented: PT_LOAD count and summed p_memsz of an ELF32.
fn loadable_memory(elf: &[u8]) -> Option<(usize, u64)> {
    const PT_LOAD: u32 = 1;
    let bytes = |at: usize, len: usize| elf.get(at..at.checked_add(len)?);
    let u16_at = |at| Some(u16::from_le_bytes(bytes(at, 2)?.try_into().ok()?));
    let u32_at = |at| Some(u32::from_le_bytes(bytes(at, 4)?.try_into().ok()?));
    let table = usize::try_from(u32_at(28)?).ok()?;
    let entry_len = usize::from(u16_at(42)?);
    let mut segments = 0_usize;
    let mut memory = 0_u64;
    for index in 0..usize::from(u16_at(44)?) {
        let header = table.checked_add(index.checked_mul(entry_len)?)?;
        if u32_at(header)? == PT_LOAD {
            segments = segments.checked_add(1)?;
            memory = memory.checked_add(u64::from(u32_at(header.checked_add(20)?)?))?;
        }
    }
    Some((segments, memory))
}

fn elf_json(user_elf: &[u8], binary: &[u8]) -> Result<Value> {
    let (pt_load, memsz) = loadable_memory(user_elf).context("ELF program headers do not parse")?;
    let segs = user_elf.len().div_ceil(MAX_SEGMENT_DATA_LEN);
    let image_id = risc0_binfmt::compute_image_id(binary)?;
    Ok(json!({
        "user_elf_bytes": user_elf.len(),
        "program_binary_bytes_with_v1compat_kernel": binary.len(),
        "image_id": image_id.to_string(),
        "pt_load_segments": pt_load,
        "loadable_memory_bytes": memsz,
        "loader_segment_accounts_at_96KiB": segs,
        "limits": {
            "MAX_PROGRAM_SEGMENTS": MAX_PROGRAM_SEGMENTS,
            "MAX_SEGMENT_DATA_LEN": MAX_SEGMENT_DATA_LEN,
            "MAX_LOAD_SEGMENTS": MAX_LOAD_SEGMENTS,
            "MAX_LOADABLE_MEMORY": MAX_LOADABLE_MEMORY,
        },
        "fits": segs <= MAX_PROGRAM_SEGMENTS && pt_load <= MAX_LOAD_SEGMENTS && memsz <= MAX_LOADABLE_MEMORY,
    }))
}

fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().collect();
    let mut pos = Vec::new();
    let mut vectors = format!("{}/../../../vectors/v1-alpha.json", env!("CARGO_MANIFEST_DIR"));
    let mut json_out: Option<String> = None;
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--vectors" => {
                vectors = args.get(i + 1).context("--vectors needs a path")?.clone();
                i += 2;
            }
            "--json" => {
                json_out = Some(args.get(i + 1).context("--json needs a path")?.clone());
                i += 2;
            }
            a => {
                pos.push(a.to_string());
                i += 1;
            }
        }
    }
    if pos.len() != 2 {
        bail!("usage: xmr-gate-host <accel user ELF> <plain user ELF> [--vectors FILE] [--json FILE]");
    }

    let doc: Value = serde_json::from_slice(&std::fs::read(&vectors).with_context(|| vectors.clone())?)?;
    println!("vectors: {vectors} (format {}, generator {})", doc["format"], doc["generator"]);

    // Off-guest: resolve and natively re-verify every case first.
    let mut inputs = Vec::new();
    let mut native = Vec::new();
    for c in CASES {
        let (inp, prov) = load_case(&doc, c.vector)?;
        let nat = check_native(&inp, &prov)?;
        println!("native  {:<42} {} | {}", c.label, nat["verify_approvals"], nat["signatures_individually"]);
        native.push(json!({"case": c.label, "note": c.note, "provenance": prov, "native": nat}));
        inputs.push(inp);
    }

    let mut out = json!({
        "risc0_zkvm": "3.1.0 (default_executor, r0vm over IPC; RISC0_EXECUTOR unset)",
        "lez_height": LEZ_HEIGHT,
        "cases": native,
        "variants": {},
    });

    for (vname, path) in [("accelerated", &pos[0]), ("plain", &pos[1])] {
        let user_elf = std::fs::read(path).with_context(|| path.clone())?;
        // LEZ's attach_kernel (lee/state_machine/src/program/mod.rs).
        let binary =
            risc0_binfmt::ProgramBinary::new(&user_elf, risc0_zkos_v1compat::V1COMPAT_ELF).encode();
        let elf = elf_json(&user_elf, &binary)?;
        println!("\n== {vname}: {path}\n   ELF {}", elf);

        let mut runs = Vec::new();
        for (c, inp) in CASES.iter().zip(&inputs) {
            let mut per_mode = serde_json::Map::new();
            for mode in [MODE_PROTOCOL, MODE_PER_SIGNATURE] {
                let r = exec(&binary, &frame(inp, mode), None)?;
                ensure!(r.journal.mode == mode);
                let want = match &inp.expect {
                    Ok(cnt) => (0u8, *cnt),
                    Err(e) => (
                        (1..=5).find(|s| status_name(*s) == e).context("unexpected error name")?,
                        0,
                    ),
                };
                ensure!(
                    (r.journal.status, r.journal.count) == want,
                    "{vname} {}: guest result {} differs from the vector",
                    c.label,
                    status_name(r.journal.status)
                );
                ensure!(r.info.exit_code == ExitCode::Halted(r.journal.status as u32));
                let j = run_json(&r);
                println!(
                    "   {:<42} mode {}  {:<16} user {:>10}  total {:>10}  segs {} po2 {}  steps {}  per-sig {}",
                    c.label,
                    if mode == 0 { "protocol" } else { "per-sig " },
                    j["result"].as_str().unwrap(),
                    j["user_cycles"],
                    j["total_cycles"],
                    j["segments"],
                    j["segment_po2"],
                    j["guest_step_cycles"],
                    j["per_signature_cycles"],
                );
                per_mode.insert(if mode == 0 { "protocol".into() } else { "per_signature".into() }, j);
            }
            runs.push(json!({"case": c.label, "runs": per_mode}));
        }

        // The LEZ cap applied the way LEZ applies it: session_limit = gas_limit <= MAX_GAS_EXEC.
        let mut cap = Vec::new();
        for (c, inp) in CASES.iter().zip(&inputs) {
            if !matches!(c.label, "3 approvals" | "5 approvals") {
                continue;
            }
            let res = exec(&binary, &frame(inp, MODE_PROTOCOL), Some(MAX_GAS_EXEC));
            let v = match res {
                Ok(r) => json!({"case": c.label, "session_limit": MAX_GAS_EXEC, "outcome": "ran to completion",
                                "exit_code": exit_str(&r.info.exit_code), "user_cycles": r.info.cycles()}),
                Err(e) => json!({"case": c.label, "session_limit": MAX_GAS_EXEC, "outcome": format!("error: {:#}", e)}),
            };
            println!("   LEZ cap check: {v}");
            cap.push(v);
        }

        out["variants"][vname] = json!({
            "user_elf": path,
            "elf": elf,
            "cases": runs,
            "lez_cap_check": cap,
        });
    }

    if let Some(p) = json_out {
        std::fs::write(&p, serde_json::to_string_pretty(&out)?)?;
        println!("\nwrote {p}");
    }
    Ok(())
}
