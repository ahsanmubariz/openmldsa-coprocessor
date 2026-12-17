# OpenMLDSA block contracts (v1)

Frozen interfaces for the M1 building blocks. Implement **exactly** these port
lists and semantics; test against `vectors/*.json` (generated from the
ACVP-validated golden model `model/mldsa_ref.py`).

## Global rules (all blocks)

- **Verilog-2001 only.** No SystemVerilog (`logic`, `always_ff`, `always_comb`,
  packages, interfaces, `$fatal`). Plain `wire`/`reg`, `always @(...)`,
  `` `include `` guards. Yosys/LibreLane must synthesize it later.
- **Reset:** synchronous, active-low `rst_n`. Every register resets (or is
  documented as intentionally unreset). No asynchronous resets, no clock gating.
- **No latches** (complete assignments in every combinational branch), no
  tristates, no `initial` blocks, no vendor primitives, no DSP inference
  requirements, no `$display` in RTL.
- **Widths explicit.** `verilator --lint-only -Wall` must be clean (zero
  warnings) for every file, with `-I rtl/core` on the include path.
- File header: SPDX + Apache-2.0 notice, one-line purpose.
- q = 8380417 (23-bit). Coefficients are `[22:0]`. Signed values use two's
  complement in the documented width.
- Handshake convention: `valid`/`ready`-less streaming is used here — sources
  assert `valid` for exactly one cycle per item; sinks in this project never
  back-pressure except where `byte_ready` is specified. `busy` high from start
  until `done`. `done` is a one-cycle pulse. `*_last` marks the final item of
  a 256-coefficient (or ω+k byte) group.

## Test harness (all blocks)

Each block gets `tb/cocotb/<block>/` with a `Makefile` and `test_*.py`:

```make
SIM ?= icarus
TOPLEVEL_LANG ?= verilog
# NOTE: from tb/cocotb/<block>/ the repo root is ../../../ (THREE levels up)
VERILOG_SOURCES = $(PWD)/../../../rtl/core/<files>.v
TOPLEVEL = <toplevel>
MODULE = test_<block>
include $(shell cocotb-config --makefiles)/Makefile.sim
```

(Earlier revision of this document showed `../../` — that was wrong and
causes "No rule to make target"; use `../../../`.)

Run with `PATH=/tmp/oml314/bin:$PATH make -C tb/cocotb/<block> SIM=icarus`
(cocotb 2.1 on Python 3.14; Verilator sim is unavailable — cocotb 2.1 needs
Verilator >= 5.036, system has 5.032 — so **Icarus is the sim, Verilator is
lint-only**). Lint:
`verilator --lint-only -Wall -I rtl/core rtl/core/<file>.v --top-module <t>`.

Tests must: load the block's vector file(s) from `vectors/` (repo root,
`os.path.join(os.path.dirname(__file__), "..", "..", "..", "vectors")`),
pass **every** case, and add at least one randomized test that imports
`model/mldsa_ref.py` (add repo `model/` to `sys.path`) to generate fresh
cases beyond the fixed vectors. Clock: `cocotb.clock.Clock(dut.clk, 10, units="ns").start()`
— a DUT without a driven clock makes the sim end prematurely.

Definition of done for a block: all cocotb tests PASS on Icarus, lint clean,
and the final report includes the `TESTS=... PASS=... FAIL=0` line and the
empty lint output.

---

## 1. `rtl/core/keccak.v` — folded Keccak-f[1600], SHAKE128/SHAKE256

```verilog
module keccak (
  input  wire        clk,
  input  wire        rst_n,
  input  wire        start,        // 1-cycle pulse; latches mode/out_bytes
  input  wire        shake128,     // 1: SHAKE128 (rate 168 B), 0: SHAKE256 (rate 136 B)
  input  wire [31:0] out_bytes,    // bytes to squeeze, 1..2^32-1 (tests use <= 8400)
  // message absorb stream (bytes arrive after start, in order)
  input  wire [7:0]  msg_byte,
  input  wire        msg_valid,
  input  wire        msg_last,     // ends message; Keccak padding (0x06..0x80) applied
  // squeeze stream
  output reg  [7:0]  out_byte,
  output reg         out_valid,
  output reg         busy,
  output reg         done          // 1-cycle pulse after the last out_byte
);
```

Semantics: standard Keccak sponge with domain 0x06 (SHAKE). Absorb: XOR each
rate-aligned chunk of message bytes into the state (little-endian lane order),
permute after each full rate chunk; on `msg_last` apply padding and permute.
Squeeze: permute, emit up to rate bytes, repeat until `out_bytes` emitted.
Zero-length messages are legal (`msg_last` with no preceding bytes).
Microarchitecture free: folded 1-round-per-cycle Keccak-f[1600] recommended
(24 rounds/permute). State = 25 x 64-bit regs. Round constants per FIPS 202.

Vectors: `vectors/keccak_shake.json` — list of
`{mode:"128"|"256", msg:hex, outlen:int, expect:hex}` (lengths 0..4096,
outlens spanning rate boundaries).

---

## 2. `rtl/core/modmul.v` — modular multiplier, q = 2^23 - 2^13 + 1

```verilog
module modmul (
  input  wire        clk,
  input  wire        rst_n,
  input  wire        valid,       // accept a[22:0]*b[22:0]
  input  wire [22:0] a,
  input  wire [22:0] b,
  output reg  [22:0] product,     // (a*b) mod q
  output reg         out_valid    // valid delayed by exactly LATENCY cycles
);
  parameter integer LATENCY = 5;  // fixed: 1 cycle product + 4 reduce steps
```

Fully pipelined: accepts one pair per cycle, `out_valid`/`product` appear
exactly LATENCY cycles later (count with a shift register of valids).
Reduction (document it in comments): with p = a*b < 2^46 and 2^23 ≡ 2^13 - 1
(mod q):

```
s1 = p[22:0]              + (p[45:23] << 13) - p[45:23]   // < 2^37
s2 = s1[22:0]             + (s1[36:23] << 13) - s1[36:23] // < 2^28
s3 = s2[22:0]             + (s2[27:23] << 13) - s2[27:23] // < 2^23 + 2^18
s4 = (s3 >= q) ? s3 - q : s3                              // < q
```

Give each step its own registered stage (that is the 4 reduce cycles).
Vectors: `vectors/modmul.json` — `{a, b, expect}` incl. edge values (0, 1,
q-1, q-1 squared...). Randomized test: >= 200 random pairs.

---

## 3. `rtl/core/ntt.v` — unified NTT / INTT (FIPS 204 Algorithms 41/42)

```verilog
module ntt (
  input  wire        clk,
  input  wire        rst_n,
  input  wire        start,       // 1-cycle pulse
  input  wire        inverse,     // 0: forward NTT, 1: INTT
  // input stream: 256 coefficients (one per cycle while in_valid)
  input  wire [22:0] coeff_in,
  input  wire        in_valid,
  input  wire        in_last,     // asserts with the 256th coefficient
  // output stream: 256 results
  output reg  [22:0] coeff_out,
  output reg         out_valid,
  output reg         out_last,    // with the 256th result
  output reg         busy,
  output reg         done         // 1-cycle pulse after last out
);
```

Behavior: buffer the 256 input coefficients, compute, then stream the 256
results (input phase and output phase do not overlap in v1).

- Forward = Algorithm 41: stages len = 128..1, zeta index m increments per
  butterfly block (m = 1..255); butterfly: t = z*w[j+len]; w[j+len] = w[j]-t;
  w[j] = w[j]+t (all mod q).
- Inverse = Algorithm 42: stages len = 1..128, m decrements from 256 per block
  (m = 255..1); z = -zetas[m] mod q; t = w[j]; w[j] = t + w[j+len];
  w[j+len] = (t - w[j+len])*z; finally multiply every coefficient by
  f_inv = 8347681 mod q.
- Zeta table: `` `include "zetas.vh" `` provides `zeta_of(addr)` and
  `neg_zeta_of(addr)` functions (addr = m[7:0]). Do not regenerate it.
- Microarchitecture free: a serial engine issuing one butterfly per cycle into
  a pipelined modmul (instantiate `modmul` from rtl/core/modmul.v — contract
  above) is acceptable for v1; total runtime must be <= 20000 cycles per
  transform so tests stay fast. 4-parallel-butterfly is a later optimization.
- Internal coefficient storage: `reg [22:0] mem [0:255]` is fine.

Vectors: `vectors/ntt.json` — `{q, zeta, f_inv, zetas[256], vecs:[{in, ntt,
intt_in, intt_out}, ...]}` (9 vectors: zeros, ones, q-1, impulses, random).
Test both directions for every vector, plus >= 20 randomized polys via
mldsa_ref.ntt/intt. Also verify the zeta table in the file matches
`zetas_of` values used (spot-check a few).

---

## 4. `rtl/core/sampler_*.v` — four byte-stream samplers

All four share this interface shape (no internal Keccak — the top level feeds
a shared folded Keccak through FIFOs; testbenches feed hashlib-generated
streams):

```verilog
module sampler_X (
  input  wire        clk,
  input  wire        rst_n,
  input  wire        start,
  // squeezed-byte stream pulled from the (external) Keccak
  input  wire [7:0]  byte_in,
  input  wire        byte_valid,
  output wire        byte_ready,   // assert when a byte can be consumed this cycle
  // coefficient output stream
  output reg  [...]   coeff_out,
  output reg         coeff_valid,
  output reg         coeff_last,   // final coefficient of the whole sample
  output reg         busy,
  output reg         done
);
```

The byte source must not run ahead more than the block can buffer if
`byte_ready` is low — simplest correct pattern: block pulls one byte per
cycle when it needs one (`byte_ready` = need), source holds `byte_valid`
until accepted.

### 4a. `sampler_rejntt.v` — RejNTTPoly (Algorithm 30)
Consumes 3-byte little-endian draws; per draw: b2' = b2 & 0x7F;
z = b2'*2^16 + b1*2^8 + b0; accept iff z < q. Emits 256 coeffs [22:0],
`coeff_last` with the 256th. (TB feeds SHAKE128(seed) bytes.)
Vectors: `vectors/sampler_rejntt.json` — `{seed:hex(34B), coeffs[256]}`.

### 4b. `sampler_rejbnd.v` — RejBoundedPoly (Algorithm 31)
Extra input `eta4` (1: eta=4, 0: eta=2). Per consumed byte: low nibble first
then high nibble through CoeffFromHalfByte (eta=2: b<15 -> 2-(b mod 5);
eta=4: b<9 -> 4-b; else reject). Accept order: z0 then z1 (z1 only while
count < 256). Output coeffs signed [7:0] two's complement (range [-4,4]).
(TB feeds SHAKE256(seed) bytes.) Vectors: `vectors/sampler_rejbnd.json`
— `{seed:hex(66B), eta, coeffs[256]}`.

### 4c. `sampler_expandmask.v` — ExpandMask (Algorithm 34)
Extra inputs: `kappa[15:0]` (rejection-loop counter), `ps_sel[1:0]`
(00: -44 γ1=2^17 c=18 l=4; 01: -65 γ1=2^19 c=20 l=5; 10: -87 c=20 l=7;
11 reserved -> -44). The seed source re-seeds Keccak per polynomial r:
SHAKE256(rho_dd || LE16(kappa + r)) squeezed for 32*c bytes; `poly_kappa`
outputs (kappa + r) mod 2^16 for the polynomial being consumed so the Sign
top builds each seed. BitUnpack: chunk = c bits little-endian;
y = gamma1 - chunk in [-gamma1+1, gamma1], output signed [22:0];
`coeff_last` with the final coefficient of the final polynomial; no
rejection sampling — every chunk yields one coefficient. Pull policy:
`byte_ready` high exactly while the FSM waits for a byte; source holds
byte_in/byte_valid stable until the handshake edge. Replaces the retired
`sampler_mask.v` (same algorithm, dummy-kappa/[21:0] interface).
Vectors: generated in-TB from `mldsa_ref.expand_mask` (LE16-wrap and
range-extreme cases included) — no static vector file.

### 4d. `sampler_siball.v` — SampleInBall (Algorithm 29)
Extra input `tau[7:0]` (39/49/60). Consumes 8 sign bytes -> h bits (h[k] =
bit k of byte k//8... define: h[i] = (s[i/8] >> (i%8)) & 1 for i = 0..63).
Then for i = 256-tau .. 255: consume 1 byte j; while j > i consume another;
c[i] = c[j] (copy previous state, init 0); c[j] = h[i+tau-256] ? -1 : +1.
Output signed [2:0] (-1/0/+1), `coeff_last` with c[255]. (TB feeds
SHAKE256(seed) bytes.) Vectors: `vectors/sampler_siball.json` —
`{seed:hex, ps, tau, coeffs[256]}`.

Randomized tests: >= 10 random seeds per sampler via hashlib streams.

---

## 5. `rtl/core/pointwise.v` — NTT-domain pointwise ops (Algorithms 35-40, 44-45)

Streams of 256 (a, b) coefficient pairs; `op` held constant per stream;
`in_last` marks the 256th pair.

```verilog
module pointwise (
  input  wire        clk,
  input  wire        rst_n,
  input  wire        start,
  input  wire [2:0]  op,
  input  wire [17:0] gamma2_sel,  // 0: gamma2 = 95232 (-44); 1: gamma2 = 261888 (-65/-87)
  input  wire [22:0] a,           // operand A (see op table; signed where noted)
  input  wire [22:0] b,           // operand B
  input  wire        in_valid,
  input  wire        in_last,
  output reg  [22:0] r_out,       // primary result
  output reg  [22:0] r0_out,      // valid for op 3/4 only (signed low part)
  output reg         h_out,       // valid for op 7 only
  output reg         out_valid,   // in-order, same latency for all ops
  output reg         busy,
  output reg         done
);
```

| op | name | r_out | r0_out | h_out |
|----|------|-------|--------|-------|
| 0 | ADD | (a+b) mod q | – | – |
| 1 | SUB | (a-b) mod q | – | – |
| 2 | MUL | (a*b) mod q | – | – |
| 3 | POWER2ROUND (d=13) | r1 = (a mod q - r0)/2^13 | r0 = mod_pm(a mod q, 2^13), signed [22:0] | – |
| 4 | DECOMPOSE(alpha=2*gamma2) | r1 | r0 = mod_pm(a mod q, alpha) signed; special case: if (a mod q) - r0 == q-1 then r1=0, r0=r0-1 | – |
| 5 | HIGHBITS | r1 of DECOMPOSE | – | – |
| 6 | LOWBITS | – | r0 of DECOMPOSE (also drive r_out = 0) | – |
| 7 | MAKEHINT | – | – | (HighBits(b) != HighBits(b + a_signed))? 1 : 0; a is signed two's-complement [22:0] (z = -ct0 case) |
| 8 | USEHINT | h = a[0]; (r1,r0) = DECOMPOSE(b); if h&&r0>0: (r1+1) mod m; if h&&r0<=0: (r1-1) mod m; else r1; m = (q-1)/alpha (44 or 16) | – | – |

mod_pm(x, M): unique r with -ceil(M/2) < r <= floor(M/2), r == x mod M.
Division by alpha in DECOMPOSE: alpha is one of two constants (190464,
523776) selected by gamma2_sel — implement as constant division (multiply-
shift or mux of two folders), not a generic divider. Latency: fixed, >= 1,
uniform across ops (a shift-register of valids + result muxes is fine).

Vectors: `vectors/pointwise.json` — entries carry string op names and map to
ports as follows (gamma2 95232 -> gamma2_sel=0, 261888 -> gamma2_sel=1):

| JSON op | JSON fields | a | b | expect |
|---------|-------------|---|---|--------|
| add / sub / mul | a, b | a | b | scalar |
| power2_round | a | a (b unused) | – | [r1, r0] |
| decompose | a, gamma2 | a | – | [r1, r0] |
| make_hint | z (signed, may be negative), r | z as two's complement [22:0] | r | h bit |
| use_hint | h (0/1), r | a = zero-extended h (bit 0) | r | r1 |

`expect` for ops 3/4 is `[r1, r0]` where r0 is signed. Randomized: >= 100
pairs per op.

---

## 6. `rtl/core/packunpack.v` — bit packing / unpacking (Algorithms 16-21, 28)

Byte-stream block; `op` constant per stream.

```verilog
module packunpack (
  input  wire        clk,
  input  wire        rst_n,
  input  wire        start,
  input  wire [2:0]  op,
  // coefficient input stream (ops 0,2,3,5) / byte input stream (ops 1,4,6)
  input  wire [22:0] coeff_in,
  input  wire        coeff_valid,
  input  wire [7:0]  byte_in,
  input  wire        byte_valid,
  input  wire        in_last,     // last coeff / last byte of the group
  // parameters
  input  wire [15:0] p_a,         // BIT_PACK/UNPACK a; HINT ops: omega
  input  wire [15:0] p_b,         // BIT_PACK/UNPACK b; SIMPLE ops: b; HINT: k
  // byte output stream (ops 0,2,5) / coefficient output stream (ops 1,3,4,6)
  output reg  [7:0]  byte_out,
  output reg         byte_valid,
  output reg  [22:0] coeff_out,
  output reg         coeff_valid,
  output reg         out_last,
  output reg         err,         // op 6 only: 1-cycle pulse on malformed hint
  output reg         busy,
  output reg         done
);
```

| op | name | in | out |
|----|------|----|-----|
| 0 | SIMPLE_BIT_PACK | 256 coeffs [0..b], b = p_b | 256*bitlen(b)/8 bytes, bitlen(b) bits per coeff, LSB-first within byte, coeffs in order |
| 1 | SIMPLE_BIT_UNPACK | bytes | 256 coeffs |
| 2 | BIT_PACK | 256 coeffs [-a..b], a=p_a, b=p_b; packs (b - w_i) in bitlen(a+b) bits | bytes |
| 3 | BIT_UNPACK | bytes | w_i = b - chunk |
| 4 | HINT_BIT_PACK | k*p_b... see below | omega + k bytes |
| 5 | HINT_BIT_UNPACK | omega+k bytes | k*256 coeff bits + err |

op 4 (HINT_BIT_PACK): input is k*p_b... precisely: consume k groups of 256
hint bits (coeff_in[i] != 0 means position i set in poly i); p_a = omega,
p_b = k. Output: for each poly i, the positions j (ascending) as bytes; then
byte y[omega+i] = cumulative count after poly i. Total omega+k bytes.
op 5 (HINT_BIT_UNPACK): p_a = omega, p_b = k. Rebuild k polys of 256 bits.
Malformed rules (err pulse, still emit done): y[omega+i] < running index or
> omega; positions within a poly not strictly increasing; bytes from final
index to omega-1 nonzero. Output coeff stream: poly 0 bits 0..255, then poly
1, ... (coeff_out = bit value 0/1), out_last with the final bit.
Note: W1_ENCODE is op 0 with b = m1 = (q-1)/(2*gamma2) - 1 (43 or 16...
compute from vectors; do not hardcode).

Vectors: `vectors/packunpack.json` — `{op, w|v|h|..., a, b, omega, k, expect}`
covering all ops incl. the malformed-hint case (`expect: null` -> err=1 and
output ignored). Randomized: >= 20 cases per op via mldsa_ref pack functions.

---

## Out of scope for block agents

Do not modify: `model/`, `vectors/`, `scripts/`, other blocks' directories,
`rtl/top/`, `rtl/mem/`. Do not create top-level wiring. If a vector file
seems wrong, report it — do not edit it.