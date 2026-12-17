# Architecture (v1)

Target architecture per BRIEF.md §4; implementation decisions that deviate or
clarify it live in [docs/adr/ADR-0002](adr/ADR-0002-v1-implementation-decisions.md).

```
            ┌──────────── mldsa_top ────────────────────────────┐
 bus  ──►   │ regs/mailbox ─► control (FSM v1; opcode-ROM later)│
(Wishbone,  │                    │                              │
 UART br.)  │   ┌────────┬───────┼─────────┬──────────┐         │
            │   ▼        ▼       ▼         ▼          ▼         │
            │ keccak   sampler_*  ntt    pointwise  packunpack  │
            │ (folded, (byte-stream (serial, (pointwise (bit pack/│
            │  SHAKE    consumers, (CT fwd/ (ops 0-8, unpack,    │
            │  128/256) shared    GS inv,  const-div hints,      │
            │  one per  Keccak)   4-coeff  DECOMPOSE w1Encode)   │
            │  design)            words)                         │
            │              mem_wrap (1R1W banks, 4 coeff/word)   │
            └────────────────────────────────────────────────────┘
```

## Blocks

| Block | File | Contract | Status |
|---|---|---|---|
| Keccak-f[1600] SHAKE128/256, folded, 1 round/cycle | `rtl/core/keccak.v` | block_contracts §1 | M1 (agent-built, pending review) |
| Modular multiplier (shift-add, no DSP), 5-stage pipe | `rtl/core/modmul.v` | §2 | M1 (agent-built, pending review) |
| Unified NTT/INTT, serial v1, zeta case-ROM | `rtl/core/ntt.v`, `rtl/core/zetas.vh` | §3 | M1 (agent-built, pending review) |
| RejNTTPoly / RejBoundedPoly / ExpandMask / SampleInBall | `rtl/core/sampler_*.v` | §4 | M1 (agent-built, pending review) |
| Pointwise ops (ADD/SUB/MUL/P2R/DEC/HB/LB/MakeHint/UseHint) | `rtl/core/pointwise.v` | §5 | M1 (agent-built, pending review) |
| Bit pack/unpack + hint pack/unpack + w1Encode | `rtl/core/packunpack.v` | §6 | M1 (agent-built, pending review) |
| 1R1W memory wrapper (4 coeff/word; FPGA/ASIC/sim ifdef branches) | `rtl/mem/mem_wrap.v` | BRIEF §5 | done (sim path validated; hw branches untested) |
| Top + control | `rtl/top/` | this doc | M2/M3 |

## Data flow highlights (FIPS 204 literal)

- KeyGen: ξ → SHAKE256(ξ‖k‖l, 128) → ρ‖ρ′‖K; Â = ExpandA(ρ); s1,s2 =
  ExpandS(ρ′); **t = INTT(Â ∘ NTT(s1)) + s2 in the natural domain** (FIPS 204
  differs from round-3 Dilithium here); Power2Round → t1,t0; pk/sk encodings.
- Sign: μ = H(tr‖M′, 64); ρ″ = H(K‖rnd‖μ, 64); rejection loop with κ += ℓ;
  checks ‖z‖∞ < γ1−β, ‖r0‖∞ < γ2−β, ‖ct0‖∞ < γ2, weight(h) ≤ ω;
  σ = c̃‖BitPack(z)‖HintBitPack(h).
- Verify: pkDecode/sigDecode (⊥ on malformed hint); w′Approx =
  INTT(Â∘NTT(z) − ĉ∘NTT(t1·2^d)); w′1 = UseHint(h, w′Approx); accept iff
  ‖z‖∞ < γ1−β ∧ c̃ = H(μ‖w1Encode(w′1), λ/4).
- M′ = 0x00 ‖ len(ctx) ‖ ctx ‖ M (pure ML-DSA; HashML-DSA out of v1 scope).

## Performance record (fill in as blocks land)

| Block | Metric | Value |
|---|---|---|
| keccak | cycles/permute | _pending_ |
| modmul | latency / throughput | 5 / 1 per cycle |
| ntt | cycles fwd / inv | _pending_ |
| samplers | worst-case bytes consumed | _pending_ |
| top | KeyGen / Verify / Sign cycles | M2/M3 |

Clock targets (BRIEF §4): ≥ 100 MHz Artix-7, ≥ 50 MHz 130 nm open PDK —
measured at M4/M5, not assumed.