// SPDX-License-Identifier: Apache-2.0
// pointwise: NTT-domain pointwise operations for ML-DSA (FIPS 204
// Algorithms 35-40, 44-45). Streams of (a, b) coefficient pairs; op is
// held constant per stream; in_last marks the final pair.
//
// NOTE on op width: the contract lists 9 ops (0..8) but declares op as
// [2:0], which cannot encode op 8 (USEHINT). op is widened to [3:0] here;
// values 0..8 are as below. (Contract ambiguity resolved toward function.)
//
// Ops (docs/block_contracts.md section 5):
//   0 ADD            r = (a+b) mod q
//   1 SUB            r = (a-b) mod q
//   2 MUL            r = (a*b) mod q
//   3 POWER2ROUND    d=13: r1 = (a-r0)/2^13, r0 = mod_pm(a, 2^13) signed
//   4 DECOMPOSE      alpha = 2*gamma2: (r1, r0 = mod_pm(a, alpha)), with
//                    the FIPS special case (a-r0 == q-1 -> r1=0, r0=r0-1)
//   5 HIGHBITS       r1 of DECOMPOSE
//   6 LOWBITS        r0 of DECOMPOSE (special-cased, matching the model's
//                    low_bits); r_out driven to 0
//   7 MAKEHINT       h = (HighBits(b) != HighBits((b + a_signed) mod q))
//   8 USEHINT        h = a[0]; (r1,r0) = DECOMPOSE(b); h&&r0>0 -> (r1+1)
//                    mod m, h&&r0<=0 -> (r1-1) mod m, else r1;
//                    m = (q-1)/alpha = 44 (gamma2_sel=0) or 16 (=1)
//
// gamma2_sel: 0 -> gamma2 = 95232 (alpha = 190464 = 93 * 2^11, m = 44)
//             1 -> gamma2 = 261888 (alpha = 523776 = 1023 * 2^9, m = 16)
// Only bit 0 of the 18-bit gamma2_sel port is meaningful per the contract;
// all bits are read (OR-reduced) so lint stays clean, semantics for the
// documented values 0/1 are unchanged.
//
// Division by alpha (DECOMPOSE and friends) is CONSTANT division, not a
// generic divider: with alpha = c * 2^s (c = 93 or 1023, s = 11 or 9),
//   floor(x / alpha) = floor( ((x >> s) * RECIP) >> SH )
// using multiply-by-reciprocal constants verified exhaustively over every
// reachable dividend (x <= q-1+alpha/2-1):
//   sel 0: x>>11 <= 4138:   RECIP=2819  (= floor(2^18/93)+1),  SH=18
//   sel 1: x>>9  <= 16879:  RECIP=16401 (= floor(2^24/1023)+1), SH=24
//
// Latency: fixed LATENCY = 5 cycles for every op (valid shift register +
// result registers). The MUL path uses all five cycles (46-bit product +
// the 4 fold steps of q = 2^23 - 2^13 + 1, same scheme as rtl/core/modmul.v);
// all other ops compute combinationally in cycle 1 and ride idle pipeline
// stages, so out_valid timing is identical across ops.

module pointwise (
  input  wire        clk,
  input  wire        rst_n,
  input  wire        start,
  input  wire [3:0]  op,          // widened from the contract's [2:0] (see header)
  input  wire [17:0] gamma2_sel,  // 0: gamma2 = 95232; 1: gamma2 = 261888
  input  wire [22:0] a,           // operand A (signed two's complement for op 7)
  input  wire [22:0] b,           // operand B
  input  wire        in_valid,
  input  wire        in_last,
  output reg  [22:0] r_out,       // primary result
  output reg  [22:0] r0_out,      // valid for ops 3/4/6 (signed low part)
  output reg         h_out,       // valid for op 7
  output reg         out_valid,   // in-order, same latency for all ops
  output reg         busy,
  output reg         done         // 1-cycle pulse when the last pair exits
);

  localparam [23:0] Q = 24'd8380417;

  // ------------------------------------------------- gamma2 / alpha select
  wire       g2s_any = |gamma2_sel;      // reads all 18 bits (lint hygiene)
  wire       sel     = g2s_any & gamma2_sel[0];

  // ------------------------------------------------- constant-division core
  // dec_core(x, gsel) = { j[6:0], r0[22:0] } for DECOMPOSE of x:
  //   r0 = mod_pm(x, alpha), j = floor((x - r0)/alpha), both two's-complement
  //   safe in 32-bit unsigned/signed arithmetic for x < q (see header).
  function [29:0] dec_core;
    input [22:0] x;
    input        gsel;
    /* verilator lint_off UNUSEDSIGNAL */
    reg [31:0] xx, t0, q0, u, raw, r0, v, tv, jr, c, half;  // jr upper bits unused
    /* verilator lint_on UNUSEDSIGNAL */
    begin
      xx   = {9'b0, x};
      c    = gsel ? 32'd1023 : 32'd93;
      half = c << (gsel ? 8 : 10);             // alpha/2: 261888 (=1023<<8) / 95232 (=93<<10)
      // r0 = x mod alpha, centered:
      t0   = xx >> (gsel ? 9 : 11);            // floor(x / 2^s)
      q0   = (t0 * (gsel ? 32'd16401 : 32'd2819)) >> (gsel ? 24 : 18); // floor(t0/c)
      u    = t0 - c * q0;                      // t0 mod c  (< c)
      raw  = (u << (gsel ? 9 : 11)) |
             (xx & ((32'd1 << (gsel ? 9 : 11)) - 32'd1)); // x mod alpha in [0,alpha)
      r0   = (raw > half) ? (raw - (c << (gsel ? 9 : 11))) : raw;      // centered
      // j = floor((x - r0)/alpha); x - r0 is a non-negative multiple of alpha:
      v    = xx - r0;                          // wraps correctly when r0 < 0
      tv   = v >> (gsel ? 9 : 11);
      jr   = (tv * (gsel ? 32'd16401 : 32'd2819)) >> (gsel ? 24 : 18);
      dec_core = {jr[6:0], r0[22:0]};
    end
  endfunction

  wire [29:0] da = dec_core(a, sel);   // DECOMPOSE(a)  (ops 3-6 operand path)
  wire [29:0] db = dec_core(b, sel);   // DECOMPOSE(b)  (ops 7/8)

  // FIPS special case: (x - r0) == q-1  <=>  j == m (m = 44 or 16).
  wire [6:0]  m_sel = sel ? 7'd16 : 7'd44;
  wire        sp_a  = (da[29:23] == m_sel);
  wire        sp_b  = (db[29:23] == m_sel);
  wire [6:0]  r1a   = sp_a ? 7'd0 : da[29:23];
  wire [6:0]  r1b   = sp_b ? 7'd0 : db[29:23];
  wire [22:0] r0a   = sp_a ? (da[22:0] - 23'd1) : da[22:0];
  wire [22:0] r0b   = sp_b ? (db[22:0] - 23'd1) : db[22:0];

  // ------------------------------------------- op 7: MAKEHINT (b + z mod q)
  // z = a as signed 23-bit; b + z in [-2^22, q-1+2^22-1] -> one conditional
  // add/sub of q suffices.
  wire [24:0] z25   = {{2{a[22]}}, a};
  wire [24:0] sum25 = {2'b00, b} + z25;
  /* verilator lint_off UNUSEDSIGNAL */
  wire [24:0] corr  = sum25[24] ? (sum25 + {1'b0, Q}) :
                      ((sum25 >= {1'b0, Q}) ? (sum25 - {1'b0, Q}) : sum25);
  /* verilator lint_on UNUSEDSIGNAL */
  /* verilator lint_off UNUSEDSIGNAL */
  wire [29:0] dm    = dec_core(corr[22:0], sel);  // r0 half unused by op 7
  /* verilator lint_on UNUSEDSIGNAL */
  wire        sp_m  = (dm[29:23] == m_sel);
  /* verilator lint_off UNUSEDSIGNAL */
  wire [6:0]  r1m   = sp_m ? 7'd0 : dm[29:23];   // dm's r0 half is unused here
  /* verilator lint_on UNUSEDSIGNAL */
  wire        h_make = (r1m != r1b);

  // ---------------------------------------------- op 8: USEHINT (wrap logic)
  // r1 is always in [0, m-1] (j == m occurs only in the special case, which
  // is mapped to 0), so (r1+1) mod m and (r1-1) mod m each wrap at exactly
  // one boundary.
  wire        hbit   = a[0];
  wire        r0bpos = (r0b != 23'd0) && !r0b[22];
  wire [6:0]  r8_inc = sel ? ((r1b + 7'd1) & 7'd15) :
                           ((r1b == 7'd43) ? 7'd0 : (r1b + 7'd1));
  wire [6:0]  r8_dec = sel ? ((r1b + 7'd15) & 7'd15) :
                           ((r1b == 7'd0) ? 7'd43 : (r1b - 7'd1));
  wire [6:0]  r8     = !hbit ? r1b : (r0bpos ? r8_inc : r8_dec);

  // ---------------------------------------------- ops 0-2: add / sub / mul
  wire [23:0] sum24 = {1'b0, a} + {1'b0, b};          // < 2q
  /* verilator lint_off UNUSEDSIGNAL */
  wire [23:0] add_c = (sum24 >= Q) ? (sum24 - Q) : sum24;  // < q: bit 23 always 0
  wire [23:0] sub_c = d24[23] ? (d24 + Q) : d24;           // < q: bit 23 always 0
  /* verilator lint_on UNUSEDSIGNAL */
  wire [22:0] add_r = add_c[22:0];
  wire [22:0] sub_r = sub_c[22:0];
  wire [23:0] d24   = {1'b0, a} - {1'b0, b};          // signed, |d| <= q-1

  // MUL reduction (same scheme as modmul.v): p = a*b < 2^46, fold x*2^23 ->
  // x*2^13 - x three times, then one conditional subtraction.
  wire [36:0] p_hi  = {14'd0, p_r[45:23]};
  wire [36:0] s1_c  = {14'd0, p_r[22:0]} + (p_hi << 13) - p_hi;

  /* verilator lint_off UNUSEDSIGNAL */
  wire [36:0] s1_hi = {23'd0, s1_r[36:23]};
  wire [36:0] s2_w  = {13'd0, s1_r[22:0]} + (s1_hi << 13) - s1_hi;
  wire [27:0] s2_c  = s2_w[27:0];

  wire [36:0] s2_hi = {32'd0, s2_r[27:23]};
  wire [36:0] s3_w  = {13'd0, s2_r[22:0]} + (s2_hi << 13) - s2_hi;
  wire [23:0] s3_c  = s3_w[23:0];

  wire [23:0] s4_c  = (s3_r >= Q) ? (s3_r - Q) : s3_r;
  /* verilator lint_on UNUSEDSIGNAL */

  // ---------------------------------------------- op 3: POWER2ROUND (d = 13)
  wire [12:0] low   = a[12:0];
  wire [23:0] r0p24 = {11'd0, low} - ((low > 13'd4096) ? 24'd8192 : 24'd0);
  /* verilator lint_off UNUSEDSIGNAL */
  wire [23:0] pr24  = {1'b0, a} - r0p24;  // multiple of 2^13; low 13 bits always 0
  /* verilator lint_on UNUSEDSIGNAL */
  wire [10:0] r1p   = pr24[23:13];        // in [0, 1023]

  // -------------------------------------------------- cycle-1 result muxes
  reg [22:0] rA_c, r0A_c;
  reg        hA_c;
  always @* begin
    rA_c  = 23'd0;
    r0A_c = 23'd0;
    hA_c  = 1'b0;
    case (op)
      4'd0:    rA_c  = add_r;
      4'd1:    rA_c  = sub_r;
      4'd2:    rA_c  = 23'd0;             // MUL arrives via the fold chain
      4'd3:    begin rA_c = {12'd0, r1p}; r0A_c = r0p24[22:0]; end
      4'd4:    begin rA_c = {16'd0, r1a}; r0A_c = r0a; end
      4'd5:    rA_c  = {16'd0, r1a};
      4'd6:    r0A_c = r0a;               // r_out stays 0
      4'd7:    hA_c  = h_make;
      4'd8:    rA_c  = {16'd0, r8};
      default: ;                          // op is 4 bits, values 9..15 unused
    endcase
  end

  // ------------------------------------------------------- pipeline (LAT 5)
  reg [45:0] p_r;    // stage 1: product
  reg [36:0] s1_r;   // stage 2
  reg [27:0] s2_r;   // stage 3
  reg [23:0] s3_r;   // stage 4 (s4_c = conditional subtraction, combinational,
                     // captured directly by the output registers)

  reg [22:0] rA1, rA2, rA3, rA4;     // non-MUL result delayed to the output edge
  reg [22:0] r0A1, r0A2, r0A3, r0A4;
  reg        hA1, hA2, hA3, hA4;
  reg [3:0]  od1, od2, od3, od4;     // op delayed to the output edge
  reg [3:0]  v_r;                    // valid chain (modmul convention)
  reg [3:0]  l_r;                    // in_last chain

  always @(posedge clk) begin
    if (!rst_n) begin
      p_r       <= 46'd0;
      s1_r      <= 37'd0;
      s2_r      <= 28'd0;
      s3_r      <= 24'd0;
      rA1       <= 23'd0; rA2 <= 23'd0; rA3 <= 23'd0; rA4 <= 23'd0;
      r0A1      <= 23'd0; r0A2 <= 23'd0; r0A3 <= 23'd0; r0A4 <= 23'd0;
      hA1       <= 1'b0; hA2 <= 1'b0; hA3 <= 1'b0; hA4 <= 1'b0;
      od1       <= 4'd0; od2 <= 4'd0; od3 <= 4'd0; od4 <= 4'd0;
      v_r       <= 4'd0;
      l_r       <= 4'd0;
      r_out     <= 23'd0;
      r0_out    <= 23'd0;
      h_out     <= 1'b0;
      out_valid <= 1'b0;
      busy      <= 1'b0;
      done      <= 1'b0;
    end else begin
      // stage 1
      p_r   <= {23'd0, a} * {23'd0, b};
      rA1   <= rA_c;
      r0A1  <= r0A_c;
      hA1   <= hA_c;
      od1   <= op;
      // stages 2-4: MUL fold + delays
      s1_r  <= s1_c;
      s2_r  <= s2_c;
      s3_r  <= s3_c;
      rA2  <= rA1;   rA3 <= rA2;   rA4 <= rA3;
      r0A2 <= r0A1;  r0A3 <= r0A2; r0A4 <= r0A3;
      hA2  <= hA1;   hA3 <= hA2;   hA4 <= hA3;
      od2  <= od1;   od3 <= od2;   od4 <= od3;
      // valid / last chains
      v_r  <= {v_r[2:0], in_valid};
      l_r  <= {l_r[2:0], in_last};
      // output stage (5 cycles after the input edge)
      out_valid <= v_r[3];
      r_out     <= (od4 == 4'd2) ? s4_c[22:0] : rA4;
      r0_out    <= r0A4;
      h_out     <= hA4;
      done      <= v_r[3] & l_r[3];
      busy      <= start ? 1'b1 : (done ? 1'b0 : busy);
    end
  end

endmodule
