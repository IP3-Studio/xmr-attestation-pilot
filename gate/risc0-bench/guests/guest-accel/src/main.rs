#![no_main]

risc0_zkvm::guest::entry!(main);

fn main() {
    xmr_gate_guest_core::run()
}
