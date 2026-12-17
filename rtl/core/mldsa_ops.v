// SPDX-License-Identifier: Apache-2.0
// mldsa_ops: per-coefficient combinational datapath operations for ML-DSA
// Sign (FIPS 204 Algorithm 4). Pure combinational — no clock, no registers,
// no latches — so the Sign FSM can apply one op per coefficient per cycle
// in a software-like loop. (The pipelined streaming equivalent of some of
// these ops lives in rtl/core/pointwise.v; this unit is deliberately
// separate so pointwise stays a stream engine.)
//
// Ops (golden oracle: model/mldsa_ref.py — match bit-exactly):
//   op 0 CENTER       centered reduction mod q: residue [0,q) -> (−q/2, q/2].
//                     center = u if u <= (q−1)/2 else u − q.
//                     (golden: poly_center / vecs_center via mod_pm)
//   op 1 POWER2ROUND  FIPS 204 Algorithm 35 (early-draft Algorithm 5),
//                     d = 13: r1 = (r − r0)/2^13, r0 = mod_pm(r, 2^13).
//                     (golden: power2_round)
//   op 2 DECOMPOSE    FIPS 204 Algorithm 36 (early-draft Algorithm 11
//                     context): alpha = 2*gamma2, r0 = mod_pm(r, alpha),
//                     with the special case (r − r0 == q−1 -> r1 = 0,
//                     r0 = r0 − 1).  (golden: decompose)
//   op 3 HIGHBITS     r1 of DECOMPOSE (FIPS 204 Algorithm 37; early-draft
//                     Algorithm 12 context).  (golden: high_bits)
//   op 4 LOWBITS      r0 of DECOMPOSE (FIPS 204 Algorithm 38).
//                     (golden: low_bits)
//   op 5 MAKEHINT     FIPS 204 Algorithm 39: h = (HighBits(x) !=
//                     HighBits(x + y)) — i.e. adding y changes the high
//                     bits.  (golden: make_hint(z, r, gamma2); x plays r,
//                     y plays z)
//   op 6/7 reserved: all outputs 0.
//
// Parameter select (FIPS 204 Table 1; q = 8380417 = 2^23 − 2^13 + 1):
//   ps44 = 1 -> ML-DSA-44:   gamma2 = 95232  = (q−1)/88,
//                             alpha = 190464 = 93·2^11,    m = 44
//   ps44 = 0 -> ML-DSA-65/87: gamma2 = 261888 = (q−1)/32,
//                             alpha = 523776 = 1023·2^9,  m = 16
//
// Input convention (coefficients are 23 bits; signed values are
// two's-complement in 23 bits):
//   x_signed = 0: x is an unsigned value in [0, 2^23). It is pre-reduced
//     mod q by one conditional subtraction (x < 2^23 < 2q), so passing a
//     plain residue [0, q) is the normal case and any x in [0, 2^23)
//     still yields the mathematically correct residue.
//   x_signed = 1: x is two's-complement signed in [−2^22, 2^22). It is
//     mapped to its residue mod q (for negative x this is x − 8191, since
//     2^23 − q = 8191).
//   y: always two's-complement signed in [−2^22, 2^22) — the z operand of
//     MAKEHINT (the golden model passes z = −ct0, a centered value). All
//     other ops ignore y.
//   Every golden function reduces mod q first (r % Q) before acting, so
//   residues and signed values both work; the module reproduces that by
//   canonicalizing x to a residue u ∈ [0, q) before every op.
//
// Outputs per op (r_out / r0_out / h_out):
//   CENTER:      r_out = centered residue (signed two's-complement)
//   POWER2ROUND: r_out = r1 (0..1023),      r0_out = r0 (signed, −4095..4096)
//   DECOMPOSE:   r_out = r1 (0..m−1),       r0_out = r0 (signed, centered)
//   HIGHBITS:    r_out = r1 (0..m−1)
//   LOWBITS:     r0_out = r0 (signed, centered); r_out = 0
//   MAKEHINT:    h_out = hint bit
//   reserved:    all 0
//
// Division by alpha (DECOMPOSE family) is CONSTANT division, not a generic
// divider: with alpha = c·2^s ((c,s) = (93,11) or (1023,9)),
//   floor(x / alpha) = floor(((x >> s) * RECIP) >> SH)
// with RECIP/SH verified exhaustively over every reachable dividend in
// rtl/core/pointwise.v (sel 0: RECIP=2819, SH=18; sel 1: RECIP=16401,
// SH=24). The dec_core function below is that verified scheme.

module mldsa_ops (
  input  wire [2:0]  op,        // operation select (see header)
  input  wire        ps44,      // 1: ML-DSA-44 gamma2; 0: ML-DSA-65/87 gamma2
  input  wire        x_signed,  // x interpretation: 0 unsigned, 1 signed
  input  wire [22:0] x,         // primary operand (see header convention)
  input  wire [22:0] y,         // secondary operand, signed (MAKEHINT only)
  output reg  [22:0] r_out,     // primary result (see per-op table)
  output reg  [22:0] r0_out,    // secondary result (signed; POWER2ROUND/
                                // DECOMPOSE/LOWBITS, else 0)
  output reg         h_out      // hint bit (MAKEHINT, else 0)
);

  localparam [22:0] Q     = 23'd8380417;  // q = 2^23 − 2^13 + 1
  localparam [22:0] QHALF = 23'd4190208;  // (q−1)/2 = floor(q/2)
  localparam [22:0] QM23  = 23'd8191;     // 2^23 − q

  // ---------------------------------------------------- canonicalization
  // Unsigned path: one conditional subtraction (x < 2^23 < 2q).
  // Signed path:   u = x[22] ? x − 8191 : x  (== (x − 2^23) + q < 0).
  wire [22:0] x_red = (x >= Q) ? (x - Q) : x;
  wire [22:0] x_sgn = x[22] ? (x - QM23) : x;
  wire [22:0] u     = x_signed ? x_sgn : x_red;   // residue in [0, q)

  // ------------------------------------------- DECOMPOSE core (shared)
  // dec_core(xv, gsel) = {j[5:0], r0[22:0]} with r0 = mod_pm(xv, alpha)
  // centered and j = (xv − r0)/alpha in [0, m]. Verified scheme lifted
  // from rtl/core/pointwise.v (see header for the reciprocal constants).
  function [28:0] dec_core;
    input [22:0] xv;
    input        gsel;
    /* verilator lint_off UNUSEDSIGNAL */
    reg [31:0] xx, t0, q0, um, raw, r0, v, tv, jr, c, half;  // jr upper bits unused
    /* verilator lint_on UNUSEDSIGNAL */
    begin
      xx   = {9'b0, xv};
      c    = gsel ? 32'd1023 : 32'd93;
      half = c << (gsel ? 8 : 10);             // alpha/2: 261888 / 95232
      // r0 = xv mod alpha, centered:
      t0   = xx >> (gsel ? 9 : 11);            // floor(xv / 2^s)
      q0   = (t0 * (gsel ? 32'd16401 : 32'd2819)) >> (gsel ? 24 : 18); // floor(t0/c)
      um   = t0 - c * q0;                      // t0 mod c  (< c)
      raw  = (um << (gsel ? 9 : 11)) |
             (xx & ((32'd1 << (gsel ? 9 : 11)) - 32'd1)); // xv mod alpha in [0,alpha)
      r0   = (raw > half) ? (raw - (c << (gsel ? 9 : 11))) : raw;      // centered
      // j = floor((xv − r0)/alpha); xv − r0 is a non-negative multiple of
      // alpha (wraps correctly in 32-bit unsigned when r0 < 0):
      v    = xx - r0;
      tv   = v >> (gsel ? 9 : 11);
      jr   = (tv * (gsel ? 32'd16401 : 32'd2819)) >> (gsel ? 24 : 18);
      dec_core = {jr[5:0], r0[22:0]};
    end
  endfunction

  // gsel follows the rtl/core/pointwise.v convention: 1 -> gamma2 = 261888
  // (alpha = 1023·2^9); ps44 = 1 (gamma2 = 95232 = 93·2^11) is gsel = 0.
  wire        gsel    = ~ps44;

  wire [28:0] du = dec_core(u, gsel);          // DECOMPOSE(u)
  wire [5:0]  m_sel = ps44 ? 6'd44 : 6'd16;    // m = (q−1)/alpha
  // FIPS special case: (u − r0) == q−1  <=>  j == m.
  wire        sp_u  = (du[28:23] == m_sel);
  wire [5:0]  r1    = sp_u ? 6'd0 : du[28:23];
  wire [22:0] r0    = sp_u ? (du[22:0] - 23'd1) : du[22:0];

  // ---------------------------------------------- op 0: CENTER
  wire [22:0] c_res = (u > QHALF) ? (u - Q) : u;

  // ------------------------------------------- op 1: POWER2ROUND (d = 13)
  wire [12:0] p_low  = u[12:0];
  wire [23:0] p_r0   = {11'd0, p_low} - ((p_low > 13'd4096) ? 24'd8192 : 24'd0);
  /* verilator lint_off UNUSEDSIGNAL */
  wire [23:0] p_diff = {1'b0, u} - p_r0;  // multiple of 2^13; bit 23 always 0
  /* verilator lint_on UNUSEDSIGNAL */
  wire [9:0]  p_r1   = p_diff[22:13];     // in [0, 1023]

  // ---------------------------------------------- op 5: MAKEHINT
  // s = u + y (y signed); s in [−2^22, q−1 + 2^22) — one conditional
  // add/sub of q suffices. h = (HighBits(u) != HighBits(s mod q)).
  wire [24:0] mh_sum  = {2'b00, u} + {{2{y[22]}}, y};
  /* verilator lint_off UNUSEDSIGNAL */
  wire [24:0] mh_corr = mh_sum[24] ? (mh_sum + {2'b00, Q}) :
                       ((mh_sum >= {2'b00, Q}) ? (mh_sum - {2'b00, Q}) : mh_sum);
  /* verilator lint_on UNUSEDSIGNAL */
  /* verilator lint_off UNUSEDSIGNAL */
  wire [28:0] ds     = dec_core(mh_corr[22:0], gsel);  // r0 half unused here
  /* verilator lint_on UNUSEDSIGNAL */
  wire        sp_s   = (ds[28:23] == m_sel);
  wire [5:0]  r1_s   = sp_s ? 6'd0 : ds[28:23];
  wire        hint   = (r1 != r1_s);

  // ---------------------------------------------------- output muxes
  // Every branch assigns all outputs; defaults above the case make this
  // latch-free for the reserved op codes 6/7 as well.
  always @* begin
    r_out  = 23'd0;
    r0_out = 23'd0;
    h_out  = 1'b0;
    case (op)
      3'd0:    r_out  = c_res;
      3'd1:    begin r_out  = {13'd0, p_r1}; r0_out = p_r0[22:0]; end
      3'd2:    begin r_out  = {17'd0, r1};   r0_out = r0;         end
      3'd3:    r_out  = {17'd0, r1};
      3'd4:    r0_out = r0;                  // r_out stays 0 (LOWBITS)
      3'd5:    h_out  = hint;
      default: ;                             // ops 6/7: all outputs 0
    endcase
  end

endmodule
