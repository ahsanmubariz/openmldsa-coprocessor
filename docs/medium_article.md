# I Implemented NIST's New Post-Quantum Signature Standard in Verilog — Here's What Broke Along the Way

*Building OpenMLDSA: an open-source ML-DSA (Dilithium) secure co-processor, from FIPS 204 spec to 631/631 Wycheproof vectors*

By Ahsan Mubariz · Independent researcher

---

In August 2024, NIST finalized FIPS 204 — the standard that makes ML-DSA (based on CRYSTALS-Dilithium, the runner-up of the PQC competition) the go-to digital signature algorithm for the post-quantum era. Most of the conversation around it is software: libraries, SDKs, migration guides.

I went one layer deeper. I wanted to know what it actually takes to put ML-DSA into **hardware** — a synthesizable Verilog co-processor that a chip designer could drop into a secure element, an smart-card die, or an SoC. This article is the story of building **OpenMLDSA**: the architecture, the validation campaign that broke it in four fascinating ways, and the final numbers.

## The goal

A pure-RTL ML-DSA implementation supporting all three parameter sets (ML-DSA-44, -65, -87), with:

- **KeyGen, Sign, and Verify** as three top-level finite state machines
- A **byte-stream external interface** (ready/valid), so it plugs into any bus wrapper without firmware
- **Synthesizable-clean Verilog** — no behavioral tricks, memory macros isolated behind ifdefs
- Validation against **NIST ACVP vectors** and **Wycheproof's adversarial test suite**

One honest scope note up front: this is a **simulation-validated** design. I don't have FPGA hardware, so the validation matrix runs on Icarus Verilog with cocotb, plus Verilator for lint. No silicon promises — just a thoroughly tested RTL core that's ready for the next step.

## Architecture: small blocks, serial engines, zero magic

The design principle was *deep modules, shallow surface*: a handful of well-understood blocks, each verified in isolation before integration.

- **Keccak** — the SHAKE256/128/256 engine that hashes everything (message, ρ, σ masks, hints)
- **NTT** — Number Theoretic Transform over q = 8,380,417, serial engine with a precomputed zeta table
- **ModMul** — modular multiplication with conditional reduction against q
- **Pointwise ops** — Power2Round, Decompose, HighBits/LowBits, MakeHint
- **Samplers** — the rejection samplers that make ML-DSA... well, ML-DSA ( rejNTT, rejBnd, uniform, expand-mask)
- **Stream FIFOs** — decoupling producer and consumer blocks without global control

Three tops orchestrate them: `mldsa_keygen_top`, `mldsa_sign_top`, `mldsa_verify_top`. Each operation is a state machine streaming bytes in and bytes out — no microcode, no processors, just FSMs and datapath.

## Golden model first: test the test

Before writing a single line of RTL integration, I built a **Python golden model** of the full FIPS 204 algorithms and validated *it* against all NIST ACVP vectors. Only when the model was byte-exact did it become the oracle for the hardware. This paid for itself immediately: every RTL divergence during bring-up was unambiguously an RTL bug, not a misunderstanding of the spec.

## What broke (the good part)

Validation is where hardware projects go to die — and where the interesting stories live. Four bugs stand out:

### 1. The test that passed for the wrong reason

ML-DSA-87 Verify appeared to pass its "expected failure" vectors... while producing wrong results. Root cause: an FSM loop counter (`lp`) wasn't reset between pipeline stages, so the -87 datapath ran one polynomial instead of five — and the comparison "passed" vacuously because both sides were garbage. The -44 set masked it through counter wraparound. **Lesson: a passing negative test is only as good as the mechanism that makes it fail.** I hardened the compare operators and audited every loop-counter handoff in the design.

### 2. An empty message that wasn't empty

Wycheproof's ML-DSA suite includes zero-length messages. My byte-stream interface used `valid + last` to delimit transfers — but `valid=1, last=1` is indistinguishable from "final byte of a one-byte message." The RTL absorbed a stale byte into the hash, corrupting μ, and every valid empty-message vector was rejected. The fix lives in the contract: **a zero-length stream is one cycle with `last=1` and `valid=0`** — the terminator carries no data. Stream protocols need explicit empty semantics, not just end markers.

### 3. A 12-bit register that couldn't hold a 13-bit secret

Sign worked for -44 and -65. Every -87 signature failed with a bogus length error. The secret key for -87 is 4,896 bytes — and the register latching the key length was 12 bits wide. 4,896 needs bit 12. The tell was a Verilator `UNUSEDSIGNAL` lint warning on the unused upper bits of that register: *a width warning on a latched config register can mean your comparison silently drops a needed bit.* Fixed by widening; now all 90 -87 sign vectors pass byte-exact.

### 4. The hint that was "too canonical"

FIPS 204 allows slack in how hint bytes encode "unused" positions. Wycheproof's tcId=17 mutates exactly that slack region and expects rejection. My design caught the error condition but the error pulse fired one FSM phase too late to be sampled — the signature was accepted anyway. The fix: latch the error unconditionally, every cycle. I also made a deliberate spec decision here: **canonicalize** — reject non-zero padding in the hint encoding rather than tolerate it. Being strict about encoding canonicality is the safer default for a security core.

## The final numbers

After the fixes, the full validation matrix went green in one pass:

| Gate | Result |
|---|---|
| Verilator lint (`-Wall`, 14 RTL files) | clean |
| ACVP KeyGen (DUT, Icarus) | **75/75** byte-exact |
| ACVP SigVer (external + internal interfaces) | **135/135** |
| ACVP SigGen full sweep | **270/270** byte-exact |
| Wycheproof Verify (-44/-65/-87) | **631/631** |
| Golden-model crosschecks + negative tests | all green |

Measured performance (Icarus cycle counts, 10 ns clock):

| Operation | ML-DSA-44 | ML-DSA-65 | ML-DSA-87 |
|---|---|---|---|
| KeyGen | 78k cycles | 127k | 194k |
| Sign (avg) | 508k | 1,002k | 1,092k |
| Verify (avg) | 143k | 219k | 340k |

Sign variance is dominated by rejection sampling: the worst -87 signature took 4.0M cycles, the best 505k. That's the algorithm, not the hardware — and it's exactly why a deterministic cycle budget matters when you size a secure element for it.

## How it was built (yes, with an agent swarm)

Full disclosure: this was developed with a **multi-agent AI workflow** — a human architect setting milestones, contracts, and decisions, while specialized agents implemented blocks, wrote testbenches, debugged divergences, and ran validation sweeps in parallel git worktrees. The human loop made every architectural call (like the hint-canonicalization decision above) and reviewed every merge.

The experiment worked better than expected, for a boring reason: hardware verification is *empirical*. An agent that proposes a fix either makes 631 vectors pass or it doesn't — the simulator is an uncompromising reviewer. Contracts between blocks (documented before implementation) kept the swarm coherent.

## What's next

- **FPGA bring-up** — the memory macros already have FPGA/ASIC ifdef branches, untested and explicitly not counted on until hardware exists
- **Side-channel hardening** — masking and hiding for real secure-element use (TVLA-validated, v2 scope)
- **Open source** — the full repo, docs, block contracts, and validation logs are public: [github.com/ahsanmubariz/openmldsa-coprocessor](https://github.com/ahsanmubariz/openmldsa-coprocessor)

If you're working on PQC in hardware, I'd love to hear what broke for you. The bugs above are all documented with commits — the history is the tutorial.

---

*Ahsan Mubariz is an independent researcher working on secure hardware and post-quantum cryptography. OpenMLDSA is open source under the repo above.*