// SPDX-License-Identifier: Apache-2.0
// modmul: fully pipelined modular multiplier, q = 2^23 - 2^13 + 1 = 8380417.
//
// Latency = LATENCY (default 5): 1 cycle for the 46-bit product, then 4
// registered reduction stages. One (a, b) pair is accepted per cycle;
// out_valid is asserted exactly LATENCY cycles after the cycle in which
// valid was presented (input sampled on the first edge, product register
// updated on the fifth edge after that sample edge).
//
// Reduction (see docs/block_contracts.md section 2): with p = a*b < 2^46
// and 2^23 = (2^13 - 1) + 1 = (2^13 - 1) + q  =>  2^23 = 2^13 - 1 (mod q),
// split p = hi*2^23 + lo and fold the high part in:
//
//   s1 = p[22:0] + (p[45:23] << 13) - p[45:23]   // < 2^37
//   s2 = s1[22:0] + (s1[36:23] << 13) - s1[36:23] // < 2^28
//   s3 = s2[22:0] + (s2[27:23] << 13) - s2[27:23] // < 2^23 + 2^18 < 2q
//   s4 = (s3 >= q) ? s3 - q : s3                  // < q
//
// Each shift-add step owns one pipeline register; s4 needs a single
// conditional subtraction because s3 < 2^23 + 31*2^13 < 2q.
module modmul #(
  parameter integer LATENCY = 5   // fixed: 1 cycle product + 4 reduce steps
) (
  input  wire        clk,
  input  wire        rst_n,
  input  wire        valid,       // accept a[22:0]*b[22:0]
  input  wire [22:0] a,
  input  wire [22:0] b,
  output reg  [22:0] product,     // (a*b) mod q
  output reg         out_valid    // valid delayed by exactly LATENCY cycles
);

  localparam [23:0] Q = 24'd8380417;

  // ---------------------------------------------------------- data pipeline
  reg [45:0] p_r;    // stage 1: full 46-bit product
  reg [36:0] s1_r;   // stage 2
  reg [27:0] s2_r;   // stage 3
  reg [23:0] s3_r;   // stage 4

  // Stages 2-4: fold the high bits (x*2^23 = x*(2^13-1) + x*q  ->  x*2^13 - x).
  // Intermediates are carried at 37 bits and truncated by part-select; the
  // true values are < 2^37 / < 2^28 / < 2^24 respectively (see header).
  wire [36:0] p_hi = {14'd0, p_r[45:23]};
  wire [36:0] s1_c = {14'd0, p_r[22:0]} + (p_hi << 13) - p_hi;

  // s2 < 2^28 and s3 < 2^24 by the bounds above; the wide intermediates'
  // upper bits are therefore provably unused.
  /* verilator lint_off UNUSEDSIGNAL */
  wire [36:0] s1_hi = {23'd0, s1_r[36:23]};
  wire [36:0] s2_w  = {13'd0, s1_r[22:0]} + (s1_hi << 13) - s1_hi;
  wire [27:0] s2_c  = s2_w[27:0];

  wire [36:0] s2_hi = {32'd0, s2_r[27:23]};
  wire [36:0] s3_w  = {13'd0, s2_r[22:0]} + (s2_hi << 13) - s2_hi;
  wire [23:0] s3_c  = s3_w[23:0];
  /* verilator lint_on UNUSEDSIGNAL */

  // Stage 5: single conditional subtraction (s3 < 2^23 + 31*2^13 < 2q).
  // Result is always < q < 2^23, so bit 23 is permanently zero.
  /* verilator lint_off UNUSEDSIGNAL */
  wire [23:0] s4_c = (s3_r >= Q) ? (s3_r - Q) : s3_r;
  /* verilator lint_on UNUSEDSIGNAL */

  // ------------------------------------------------------- valid pipeline
  // v_r[0] marks the input sample edge; out_valid is set LATENCY edges
  // after the input was presented, i.e. exactly LATENCY cycles later.
  reg [LATENCY-2:0] v_r;

  always @(posedge clk) begin
    if (!rst_n) begin
      p_r       <= 46'd0;
      s1_r      <= 37'd0;
      s2_r      <= 28'd0;
      s3_r      <= 24'd0;
      v_r       <= 4'd0;
      product   <= 23'd0;
      out_valid <= 1'b0;
    end else begin
      p_r       <= {23'd0, a} * {23'd0, b};
      s1_r      <= s1_c;
      s2_r      <= s2_c;
      s3_r      <= s3_c;
      v_r       <= {v_r[LATENCY-3:0], valid};
      product   <= s4_c[22:0];   // s4 < q < 2^23, upper bit always 0
      out_valid <= v_r[LATENCY-2];
    end
  end

endmodule
