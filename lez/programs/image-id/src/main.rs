//! `xmr-lez-image-id <program.bin>`: prints the RISC Zero image id of a
//! `ProgramBinary` (user ELF + v1compat kernel, the file `wallet
//! program-loader deploy --elf` takes) as one JSON object:
//!
//! - `image_id`: 64 hex digits, the digest's bytes; these are also the Borsh
//!   bytes of LEZ's `ProgramId = [u32; 8]` (eight little-endian words), the
//!   `image_id` of the loader's `ProgramHeader`
//!   (`lee/state_machine/core/src/program/mod.rs:34`, `:582-590`);
//! - `image_id_words`: the eight `u32` words of LEZ's `ProgramId`;
//! - `image_id_words_hex`: the same words as the phase B gate recorded them
//!   (`gate/lez-bench/results/lez-ipc.json`: `[6ee82447, 4bb0ba8d, ...]`).
//!
//! The loader recomputes the id from the segment chain at deploy time and
//! never trusts a caller's value (`program/mod.rs:583-584`), so this is what a
//! deploy's header readback must show.

use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    let [_, path] = args.as_slice() else {
        eprintln!("usage: xmr-lez-image-id <program.bin>");
        return ExitCode::from(2);
    };
    let blob = match std::fs::read(path) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("xmr-lez-image-id: cannot read {path}: {e}");
            return ExitCode::from(1);
        }
    };
    let digest = match risc0_binfmt::compute_image_id(&blob) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("xmr-lez-image-id: {path} is not a ProgramBinary: {e}");
            return ExitCode::from(1);
        }
    };
    let hex: String = digest.as_bytes().iter().map(|b| format!("{b:02x}")).collect();
    let words: Vec<String> = digest.as_words().iter().map(|w| w.to_string()).collect();
    let words_hex: Vec<String> = digest.as_words().iter().map(|w| format!("{w:08x}")).collect();
    println!(
        "{{\"image_id\":\"{hex}\",\"image_id_words\":[{}],\"image_id_words_hex\":\"[{}]\"}}",
        words.join(","),
        words_hex.join(", ")
    );
    ExitCode::SUCCESS
}
