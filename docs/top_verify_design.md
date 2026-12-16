# M2 design: top-level Verify (mldsa_verify_top)

Status: design — implementation follows block review/integration.
Goal (BRIEF M2): top-level Verify passes all ACVP sigVer + Wycheproof
verify vectors for -44/-65/-87; cycle count recorded.

## Interface (v1 top; Wishbone register file lands at M4)

Simple control/stream ports so the M2 gate is reachable without the bus:

```
input  clk, rst_n
input  start                 // 1-cycle pulse
input  ps_sel[1:0]           // 0:-44 1:-65 2:-87 (runtime selectable)
input  test_mode             // gates mu injection + deterministic paths
// pk input: 32 + 320*k bytes, streamed
input  [7:0] pk_byte; input pk_valid; input pk_last
// msg input: raw M bytes; ctx via ctx_len + ctx stream (M' built internally)
input  [7:0] msg_byte; input msg_valid; input msg_last
input  [7:0] ctx_byte; input ctx_valid; input ctx_first   // ctx precedes M
// signature input: lambda/4 + l*zbytes + omega + k bytes
input  [7:0] sig_byte; input sig_valid; input sig_last
// test-only mu injection (test_mode=1): 64 bytes replace M'->mu hashing
input  [7:0] mu_byte; input mu_valid; input mu_last; input mu_en
// results
output result_valid          // 1 = signature valid, 0 = invalid (generic)
output busy, done            // done pulses with result_valid
output [31:0] cycles         // cycle counter of this operation
```

Error handling: any malformed input (bad hint encoding, wrong lengths,
mu_en without test_mode) -> result_valid=0 with the *same* timing path
(no observable sub-codes; one generic invalid result).

## Datapath wiring

- One `keccak` (SHAKE128 for ExpandA/G, SHAKE256 for tr/mu/c̃′/siball) with
  a mode mux; samplers pull squeezed bytes through a small skid FIFO
  (`stream_fifo`, 4-deep) because keccak has no back-pressure.
- `ntt` instances: one shared unit (time-multiplexed) — transforms needed:
  ẑ (l), ĉ (1), t̂1·2^d (k), w_acc→w_approx INTT (k). ~l+1+k+k transforms.
- `pointwise`: matrix-vector accumulation (MUL+ADD streaming), USEHINT pass,
  t1<<13 pre-scale is a plain shift (t1 ≤ 1023 => t1·2^13 ≤ q-1, no wrap).
- `packunpack`: pkDecode (SIMPLE_BIT_UNPACK ×k), sigDecode (BIT_UNPACK ×l,
  HINT_BIT_UNPACK), w1Encode (SIMPLE_BIT_PACK with b=m1).
- Samplers: rejntt (Â), siball (c from c̃). rejbnd/mask unused by Verify
  (they are KeyGen/Sign blocks) — but present in rtl/core for M3.
- `mem_wrap` banks: A-matrix storage is the dominant memory: k·l polys ×
  256 coeffs. Word = 4 coeffs (92 bits) => k·l·64 words. -87: 56·64 = 3584
  words ≈ 41 KB (matches Adams Bridge ~57 KB ballpark, *(verify)* per BRIEF).
  Working polys (z, t1, c, ŵ, w1, μ, tr, c̃): small register files / one
  shared bank. v1 sizes for -65 first (BRIEF §4), measure, then -87.

## FSM outline (states)

1. `S_PK`    stream pk: ρ regs; t1 unpack -> mem (SIMPLE_BIT_UNPACK per poly)
2. `S_TR`    keccak SHAKE256(pk) -> tr (64 B) -> mem
3. `S_MU`    keccak(tr ‖ M′): ctx first (M′ = 00‖len‖ctx‖M), then msg
             -> μ (64 B) -> mem.  (mu_en & test_mode: μ = injected bytes.)
4. `S_SIG`   sig decode: c̃ regs/mem; z unpack -> mem (track ‖z‖∞ live:
             any |z| ≥ γ1−β => mark invalid-continue, still compute for
             constant-time path); h unpack -> mem (err => invalid-continue)
5. `S_A`     for r,s: seed=ρ‖s‖r -> rejntt -> Â mem (k·l iterations)
6. `S_C`     siball(c̃) -> c; ntt(c) -> ĉ mem
7. `S_ZNTT`  for j: ntt(z_j) -> ẑ mem
8. `S_TNTT`  for i: t1_i<<13; ntt -> t̂1d mem
9. `S_MV`    w_acc[i] = Σ_j Â[i,j]∘ẑ[j] − ĉ∘t̂1d[i] (pointwise stream)
10. `S_INTT` intt(w_acc[i]) -> w_approx mem
11. `S_HINT` pointwise USEHINT(h[i], w_approx[i]) -> w1 mem
12. `S_C2`   keccak(μ ‖ w1Encode(w1)) -> c̃′; compare with c̃
13. `S_RES`  result = (‖z‖∞ < γ1−β) ∧ (c̃ = c̃′) ∧ hint-not-malformed
             && lengths-OK; cycles counter out; done pulse.

Invalid-input handling never short-circuits the datapath timing: malformed
cases run the same states (or a fixed-length dummy path) so bus observers
cannot distinguish — v1 simplification: run full datapath, force result 0.
(Recorded as a deliberate v1 trade: constant *bus-visible* timing; internal
power/timing side channels remain out of scope per docs/security.md.)

## Integration test plan (tb/cocotb/top/)

- Vectors: ACVP sigVer pure groups (external interface: 45 tests; internal
  'message' groups: 45; internal 'mu' groups with test_mode=1: 45) +
  Wycheproof verify (all, incl. negative/edge cases).
- Drive pk/msg/ctx/sig streams from JSON; compare result_valid vs expected;
  record cycles per parameter set into docs/architecture.md perf table.
- Negative tests: bit-flipped sig byte, wrong ctx, wrong pk length,
  malformed hint -> all must yield result_valid=0.

## Risks

- Shared `ntt` time-multiplexing creates a single long-latency resource; if
  verification of the FSM reveals throughput pain, duplicate the NTT unit
  (area vs cycles trade, measure first).
- A-matrix memory at -87 (3584 words) may exceed comfortable BRAM inference
  on Artix-100T alongside everything else — M4 will tell; fallback is
  re-generating Â per use (ExpandA twice) at ~2× keccak time.
- byte_ready/skid FIFO interplay between keccak (no back-pressure) and
  samplers (pull) is the most likely integration bug; test the FIFO alone
  first.