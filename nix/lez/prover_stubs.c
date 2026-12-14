/* Abort-only stand-ins for the eight RISC Zero CPU proving-kernel entry points that LEZ v0.4.1's
 * `prove` build of sequencer_service and wallet references (risc0-circuit-rv32im-sys,
 * -recursion-sys and -keccak-sys 4.1.0). Used by nix/lez.nix (the installable app's LEZ build, on
 * every platform) and by `PROVE=1 lez/standalone/build.sh host`, which has its own copy:
 *
 * On macOS risc0-sys 1.5.1 always compiles Metal kernels (build.rs:35-41), which needs Xcode's
 * `metal` compiler (this Mac has the Command Line Tools only) and writes ~/Library/Caches.
 * RISC0_SKIP_BUILD_KERNELS=1 skips them, but it also skips the CPU proving kernels
 * (risc0-build-kernel-2.0.1/src/lib.rs:134-137), 56 MB of generated C++, so the link fails on
 * exactly these symbols. Executing guests never calls them; proving would. A binary linked with
 * this file executes in process and aborts with a message if anything tries to prove.
 */
#include <stdio.h>
#include <stdlib.h>

#define STUB(name)                                                                        \
    const char *name(void)                                                                \
    {                                                                                     \
        fputs("lez-standalone: " #name " called, but this build cannot prove "           \
              "(prover_stubs.c, see nix/lez.nix)\n", stderr);                             \
        abort();                                                                          \
    }

STUB(risc0_circuit_rv32im_cpu_witgen)
STUB(risc0_circuit_rv32im_cpu_accum)
STUB(risc0_circuit_rv32im_cpu_poly_fp)
STUB(risc0_circuit_recursion_cpu_witgen)
STUB(risc0_circuit_recursion_cpu_accum)
STUB(risc0_circuit_recursion_cpu_eval_check)
STUB(risc0_circuit_keccak_cpu_witgen)
STUB(risc0_circuit_keccak_cpu_poly_fp)
