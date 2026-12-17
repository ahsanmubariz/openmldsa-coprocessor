# OpenMLDSA: development brief

Open-source ML-DSA (FIPS 204) secure co-processor.
Path: Verilog RTL + simulation-based validation. No FPGA or ASIC hardware targets in v1.

Status: research brief, 2026-12-16 (rev 2026-12-17: FPGA and ASIC milestones removed — software validation only). Numbers marked *(verify)* come from secondary sources or memory and must be checked before they drive a decision.
Nature: **personal, open-source research project** (single maintainer). Not a product, not on any certification path, and it contains no employer or partner material.

---

## 1. Goal and scope

**v1 deliverable:** a portable, synthesizable Verilog/SystemVerilog ML-DSA co-processor with these properties:

- **Algorithm:** KeyGen, Sign and Verify for ML-DSA-44/65/87, selectable at runtime. ML-DSA-65 is the primary target.
- **Correctness:** bit-exact against NIST ACVP vectors (keyGen, sigGen, sigVer), with the pure interface and ctx.
- **Validation:** simulation-only (cocotb on Icarus + Verilator) against NIST ACVP and Wycheproof vectors. No FPGA or ASIC hardware in v1; the RTL stays synthesizable-clean so a future hardware phase could reuse it, but nothing in v1 targets hardware.
- **Security:** v1 baseline security (§6). It is **not** side-channel hardened. Masking is v2.

**Non-goals (whole project):** production silicon, certification (CAVP / FIPS 140-3 / CC), and any claim of side-channel security before v2 has passed TVLA.

**Out of v1 scope:** HashML-DSA (pre-hash), ML-KEM, masking and shuffling, fault sensors, CPU/SoC integration beyond a bus wrapper, and certification.

**Build order:** Verify, then KeyGen, then Sign. Verify is the workload a passport-class chip needs most. It has no rejection loop and no secrets, so it is the easiest to bring up.

---

## 2. Standard essentials (FIPS 204, Aug 2024)

- **Shared constants:** q = 8380417 = 2²³ − 2¹³ + 1, n = 256, d = 13, ζ = 1753.

| Set | (k,l) | η | τ | γ1 | γ2 | β | ω | c̃ B | pk B | sk B | sig B | avg sign loops |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| 44 | 4,4 | 2 | 39 | 2¹⁷ | (q−1)/88 | 78 | 80 | 32 | 1312 | 2560 | 2420 | 4.25 |
| 65 | 6,5 | 4 | 49 | 2¹⁹ | (q−1)/32 | 196 | 55 | 48 | 1952 | 4032 | 3309 | 5.1 |
| 87 | 8,7 | 2 | 60 | 2¹⁹ | (q−1)/32 | 120 | 75 | 64 | 2592 | 4896 | 4627 | 3.85 |

**Traps: old round-3 Dilithium cores and KATs are NOT FIPS 204 compliant.**
- The external message is M′ = 0x00 ‖ len(ctx) ‖ ctx ‖ M, and ctx can be up to 255 B.
- tr is 64 B.
- KeyGen hashes ξ ‖ k ‖ l.
- c̃ length depends on the parameter set, and SampleInBall consumes all of c̃.
- Hedged signing (random `rnd`) is the default. Deterministic signing uses `rnd` = 0³².
- Before RTL freeze, read the NIST errata list: https://csrc.nist.gov/files/pubs/fips/204/final/docs/fips-204-potential-updates.xlsx

**Test oracles:**
- NIST ACVP-Server JSON (`gen-val/json-files/ML-DSA-*-FIPS204/`): https://github.com/usnistgov/ACVP-Server
- Wycheproof ML-DSA verify vectors.
- `mldsa-native` (PQCA, formally verified C) as the golden full-flow model, called through ctypes.
- `dilithium-py` for per-stage intermediate values. It is readable and pure Python.

---

## 3. Reuse decision (Phase 0 gate)

| Candidate | License | Why it matters | Caveat |
|---|---|---|---|
| **KU Leuven ML-DSA-OSH**: https://github.com/KULeuven-COSIC/ML-DSA-OSH | MIT | FIPS 204, all 3 sets at runtime, KeyGen/Sign/Verify, Python model, Verilator CI, ePrint 2025/2337 | Keccak core is **VHDL**, and LibreLane/Yosys needs Verilog, so it must be replaced. Check NOTICE for code inherited from Beckwith/GMU. No ACVP run yet. |
| Caliptra Adams Bridge: https://github.com/chipsalliance/adams-bridge | Apache-2.0 | Best-documented architecture (spec, cycle counts) | ML-DSA-87 only. Published CPA/SCA attacks on it, so it is not a security baseline. |
| OpenTitan KMAC: `hw/ip/kmac` | Apache-2.0 | Silicon-proven SV Keccak with optional DOM masking | Heavy OpenTitan dependencies (prim library) to strip. |

**Recommendation:** spend at most 2 weeks evaluating ML-DSA-OSH, then decide to **fork** or **rewrite clean-room using the same architecture**. Fork if all of these hold:
1. Its simulation passes the ACVP vectors.
2. Yosys can synthesize it once the Keccak core is swapped for a Verilog one.
3. The license chain is clean.

Otherwise write it fresh, following §4 and using OSH and Adams Bridge as references.

---

## 4. Target architecture (v1)

```
            ┌──────────── mldsa_top ────────────────────────────┐
 bus  ──►   │ regs/mailbox ─► sequencer (opcode ROM/program)    │
(Wishbone,  │                    │                              │
 UART br.)  │   ┌────────┬───────┼─────────┬──────────┐         │
            │   ▼        ▼       ▼         ▼          ▼         │
            │ Keccak   samplers  NTT/INTT  pointwise   pack/    │
            │ (folded) RejNTT,   4 butterfly mul/add,   unpack,  │
            │ SHAKE128 RejBnd,   CT fwd /   Decompose,  w1Encode │
            │ /256     ExpMask,  GS inv,    Power2Round,         │
            │          SIBall    shift-add  Make/UseHint, norm   │
            │   └────────┴───────┴─────────┴──────────┘         │
            │              mem_wrap (1R1W banks, 4 coeff/word)   │
            └───────────────────────────────────────────────────┘
```

| Block | v1 choice | Rationale |
|---|---|---|
| NTT/INTT | One unified unit with 4 radix-2 butterflies (2×2 pipeline). Cooley–Tukey forward, Gentleman–Sande inverse, so no bit-reversal. | About 312 cycles per NTT in Adams Bridge. Small and regular. |
| Modular reduction | Shift-add special reduction for q = 2²³ − 2¹³ + 1, with no DSP dependence | Best for ASIC, and FPGA DSPs stay optional. |
| Keccak | One shared, folded Keccak-f[1600] core of a few cycles per round, written in plain Verilog | Area first. A 1-round-per-cycle core is a later upgrade at about 2× the logic. |
| Samplers | Streaming from Keccak through small FIFOs | Fixed-latency where FIPS allows it. |
| Control | Small sequencer that runs an opcode program (SHAKE / NTT / INTT / pointwise / pack) | Easier to verify and change than a hard-wired FSM. KeyGen, Sign and Verify are separate programs. |
| Memory | 1R1W synchronous SRAM banks, 4 coefficients per word, behind `mem_wrap` | About 57 KB for -87 in Adams Bridge *(verify)*. Size for -65 first and measure. This is the dominant ASIC area. |
| Interface | Register file plus mailbox: CMD, STATUS, PARAM_SET, key slot, message stream FIFO, result FIFO | See §6 for security rules. |

**Performance target** *(Adams Bridge-class, -87, 4 butterflies, verify)*: KeyGen ≈ 16k cycles, Verify ≈ 19k cycles, Sign ≈ 27k cycles per loop (≈ 105k on average). Cycle counts are measured in simulation; v1 has no clock-frequency target (no hardware).

---

## 5. Toolchain and flow

| Stage | Tools | Notes |
|---|---|---|
| Lint | Verilator `--lint-only -Wall` | Must pass for every target. |
| Unit and integration sim | Verilator 5 + **cocotb**, Icarus 12 as a second simulator | Python testbenches call `dilithium-py` and `mldsa-native`. |
| Formal (small blocks) | SymbiYosys | FSMs, sequencer, memory arbiter, address generators. Not the datapath. |
| Coverage | `verilator --coverage`, cocotb-coverage | |
| CI | GitHub Actions | Each push runs lint, unit tests and a fast ACVP subset. Nightly runs the full ACVP + Wycheproof sets on both simulators. |

**Local machine today:** Verilator 5.032, Icarus 12 and Python 3.14 are present; cocotb runs from a venv under /tmp (chip-design-env314). Yosys, Nix and LibreLane are not needed — no hardware targets.

### Synthesizability rules (kept so a future hardware phase stays cheap)
- Every RAM goes through `mem_wrap`. v1 validates the default simulation branch (flop array); the `ifdef FPGA` / `ifdef ASIC` branches exist but are untested.
- No vendor primitives (BRAM36, DSP48, PLL) outside wrappers. Write plain `*` and use your own reduction.
- One reset style across the design: synchronous, active-low. Large memories are not reset.
- No latches, tristates, `initial` blocks in logic, or clock gating in shared RTL.
- The same cocotb tests run on RTL under both simulators (Icarus and Verilator).
- Masked logic (v2) needs `keep` / don't-touch constraints so Yosys does not merge shares. Plan the hierarchy for this now.

---

## 6. Security baseline

| Topic | v1 (must) | v2+ |
|---|---|---|
| Control flow | Data-independent schedule. Only the rejection-loop count varies, and that is public by design. One generic error code with constant timing. | Formal information-flow / constant-time proof |
| Signing | Hedged mode with `rnd` from a TRNG input port. Deterministic mode only as a test-only, lifecycle-gated command for KAT replay. | |
| Fault | **Verify-after-sign** before release. Duplicate the z / r0 / ct0 / hint-weight checks. Zeroize on any error. | Rejection-sampling blinding, glitch/clock sensors |
| Keys | Key slots or handles. sk never readable over the bus. Zeroize command plus zeroize on abort or reset. | Wrapped/masked provisioning, 2-share key store |
| Side channel | None claimed. Document this as "unprotected reference" in the README. | First-order masking of key unpack, c·s1, NTT/INTT, samplers and comparisons. NTT shuffling as defense in depth. |
| Entropy | TRNG and DRBG are **external inputs** in v1, with a defined interface | On-chip SP 800-90B source + SP 800-90A DRBG + health tests |
| Lifecycle | `debug_en` / `test_mode` input that disables deterministic mode and the debug read-back when low | Full lifecycle state machine |

**Known attacks to design against (read before v2):**
- **Secret-key unpacking:** single-trace attacks on unpacking (ePrint 2023/1931).
- **c·s1 / z:** template attacks on c·s1 and z (ePrint 2024/512).
- **Adams Bridge:** CPA on Caliptra's ML-DSA hardware (ePrint 2025/009), plus 2026 reports that its partial masking is bypassable.
- **Fault attacks:** fault on deterministic signing (ePrint 2023/1074), skipping the rejection test (ePrint 2025/195), loop-abort (TCHES 2023).

All IDs come from search summaries, so read the papers before relying on them.

**Leakage assessment (v2, deferred):** TVLA requires physical hardware (ChipWhisperer + a dev board); no hardware exists for this project, so v2 masking validation stays at RTL/simulation level unless hardware becomes available.

---

## 7. Repo layout

```
openmldsa/
  rtl/            core/ (ntt, keccak, samplers, pointwise, pack, seq), mem/ (mem_wrap + targets), top/
  model/          python golden helpers, vector loaders (ACVP, Wycheproof)
  tb/cocotb/      per-block and top-level tests
  formal/         sby files
  docs/           architecture.md, register map, security.md, ADRs
  .github/workflows/
```

---

## 8. Milestones and done-conditions

| # | Milestone | Done when |
|---|---|---|
| M0 | Setup and reuse gate (≤ 2 wk) | Toolchain in Docker/venv. ML-DSA-OSH evaluated. Fork-or-rewrite ADR written. Python golden model passes ACVP for all 3 sets. |
| M1 | Building blocks | Keccak (SHAKE128/256), NTT/INTT, reduction, samplers and pack/unpack each pass cocotb tests against the golden model with randomized vectors. Formal on the sequencer and FSMs. Verilator lint clean. |
| M2 | **Verify** | Top-level Verify passes all ACVP sigVer and Wycheproof vectors for -44/65/87. Cycle count recorded. |
| M3 | KeyGen + Sign | ACVP keyGen and sigGen pass (deterministic and hedged-with-injected-rnd, with ctx). Verify-after-sign and zeroize tested, including negative tests. |
| M4 | Validation closeout | Full matrix green: ACVP keyGen/sigGen/sigVer + Wycheproof for -44/65/87 on both simulators (Icarus + Verilator), lint clean, cycle counts recorded, negative/error-path tests included. |

**v2 (future, unscheduled):** first-order masking and TRNG design at RTL level, validated in simulation. TVLA and any FPGA/ASIC hardware phase are out of scope unless hardware becomes available.

---

## 9. Decisions

Decided (2026-12-16):
- **Scope:** research only, solo maintainer, public from day one.
- **Licence:** Apache-2.0 for project code (it includes a patent grant). If code is forked from ML-DSA-OSH, keep its MIT notice in `LICENSES/` and in file headers.
- **Bus:** Wishbone B4 classic slave register interface. Driven directly by the cocotb testbenches in v1; simple to bridge to APB or a host later.

Open (owner: maintainer):
1. **Fork ML-DSA-OSH or clean-room rewrite?** Decided at the M0 gate (clean-room, ADR-0001).
2. **Primary parameter set:** -65 is assumed. -87 is needed if CNSA 2.0-style requirements apply.

## 10. Unverified items to close in M0
- FIPS 204 errata contents. ACVP keyGen/sigVer folder paths.
- ML-DSA-OSH resource and cycle tables (ePrint 2025/2337) and its NOTICE/license chain.
- Attack-paper IDs and claims in §6.
