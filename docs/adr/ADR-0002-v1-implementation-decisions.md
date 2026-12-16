# ADR-0002: v1 implementation decisions (blocks, sim, ROM, sequencer)

- Status: accepted (2026-12-16)
- Related: BRIEF.md §4 (architecture), §5 (toolchain), §8 (M1/M2 done-conditions)

## Decisions

1. **NTT engine: serial v1.** One butterfly per cycle through the 5-stage
   pipelined modmul (~1.6k cycles per transform). The brief's 4-butterfly
   parallel unit (Adams-Bridge-class ~312 cycles/NTT) is a v1.1 optimization.
   Rationale: M1/M2 done-conditions are ACVP correctness + *recorded* cycle
   counts, not the cycle target; a correct serial engine unblocks integration
   while the parallel one is designed. Cycle counts are recorded per block.

2. **Samplers are byte-stream consumers, not self-contained.** Each sampler
   pulls squeezed bytes from the single shared folded Keccak (via the top
   level's FIFOs), per BRIEF §4 "streaming from Keccak through small FIFOs".
   Self-contained sampler+Keccak blocks were rejected: 4-5 extra folded
   Keccaks (1600 FF each) is the dominant-area mistake the brief warns about.

3. **Unit simulation on Icarus 12; Verilator 5.032 lint-only.** cocotb 2.1
   requires Verilator >= 5.036; the system has 5.032 and apt installs are not
   viable unattended. Icarus runs the full cocotb suites; `verilator
   --lint-only -Wall` gates every file. Follow-up: build Verilator >= 5.036
   under /tmp (home partition is near-full) and re-run suites on it.

4. **Zeta ROM via generated case-function include** (rtl/core/zetas.vh from
   scripts/gen_zetas_vh.py). Avoids `$readmemh`/`initial` (forbidden in logic
   by the portability rules), works identically in Icarus/Verilator/Yosys,
   and the 256-entry mux tree is acceptable at v1. Block-RAM/ROM macro
   conversion is an M5 concern. Note: FIPS 204 uses zetas[1..255] only;
   zetas[0] is unused.

5. **Top-level control: hard-wired FSM for v1, opcode-ROM sequencer deferred.**
   The brief prefers a sequencer running SHAKE/NTT/INTT/pointwise/pack
   programs. For the M2/M3 delivery path (Verify first, then KeyGen/Sign) a
   small FSM per operation is faster to verify against the same cocotb
   harness; the instruction ROM can be layered over the FSM later without
   changing block interfaces. Recorded here as a deliberate, revisitable
   deviation from BRIEF §4 "Control" row.

6. **Test vectors vendored** (vectors/acvp 54 MiB NIST public-domain JSON,
   vectors/wycheproof 9.8 MiB Apache-2.0/CC0 JSON, vectors/*.json generated
   by model/vector_gen.py from the ACVP-validated golden model). Repo stays
   reproducible offline; CI can re-download instead if size becomes a problem.

7. **mu-injection internal interfaces.** The golden model and runners support
   ACVP/CAVP-style tests that inject the message representative mu directly
   (sign_internal/verify_internal `mu=` kwarg). This mirrors FIPS 204 §6's
   statement that internal interfaces exist for CAVP testing. The v1
   register interface will NOT expose mu injection except through the
   lifecycle-gated `test_mode` (BRIEF §6).

## Consequences

- Block contracts (docs/block_contracts.md) are frozen; agents/humans implement
  against them in parallel without cross-dependencies.
- Perf targets (>= 100 MHz Artix-7) are unmeasured until M4; the serial NTT
  will likely miss Adams-Bridge cycle counts but the clock target is about
  the critical path (modmul pipeline), not throughput.