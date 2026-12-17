// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2025 OpenMLDSA contributors
// sampler_mask - ML-DSA ExpandMask (FIPS 204 Algorithm 34): BitUnpack of
// num_polys polynomials of 256 c-bit little-endian chunks each, y = gamma1 -
// chunk (signed [21:0], range [-gamma1+1, gamma1]). gamma1_19: 1 -> gamma1 =
// 2^19 (c = 20 bits, 640 bytes/poly), 0 -> gamma1 = 2^17 (c = 18 bits, 576
// bytes/poly). coeff_last asserts with the final coefficient of the final
// polynomial. kappa is consumed by the top-level seed scheduler (not here);
// it is referenced only to keep lint quiet.
//
// Pull policy: byte_ready is high exactly while the FSM eats bytes for the
// current polynomial (one byte per cycle max). The source holds byte_in/
// byte_valid stable until the cycle where byte_valid && byte_ready are both
// high at a rising edge; bytes are never consumed while byte_ready is low.

`default_nettype none

module sampler_mask (
  input  wire        clk,
  input  wire        rst_n,
  input  wire        start,
  input  wire [15:0] kappa,        // seed scheduler input (unused in-block)
  input  wire        gamma1_19,    // 1: gamma1=2^19 (c=20); 0: gamma1=2^17 (c=18)
  input  wire [3:0]  num_polys,    // l = 4 / 5 / 7
  // squeezed-byte stream pulled from the (external) Keccak
  input  wire [7:0]  byte_in,
  input  wire        byte_valid,
  output wire        byte_ready,
  // coefficient output stream, signed two's complement [21:0]
  output reg  [21:0] coeff_out,
  output reg         coeff_valid,
  output reg         coeff_last,
  output reg         busy,
  output reg         done          // 1-cycle pulse after last coeff
);

  // Keep kappa "used" for lint only; it does not influence block behavior.
  wire unused_kappa = ~(&{16'hFFFF, kappa});

  localparam [2:0] ST_IDLE    = 3'd0,
                   ST_EAT     = 3'd1,
                   ST_EXTRACT = 3'd2,
                   ST_DONE    = 3'd3;

  localparam [21:0] G1_17 = 22'd131072;  // 2^17
  localparam [21:0] G1_19 = 22'd524288;  // 2^19

  reg   [2:0]  state;
  reg   [31:0] acc;             // bit accumulator (LSB = next bit in stream)
  reg   [4:0]  bitcnt;          // valid bits in acc (max 27)
  reg   [9:0]  byte_idx;        // bytes eaten for current poly (0..32*c-1)
  reg   [7:0]  coeff_idx;       // coefficients emitted for current poly
  reg   [3:0]  poly_idx;        // current polynomial index
  reg          lastb;           // last byte of current poly consumed

  wire [4:0]  cbits       = gamma1_19 ? 5'd20 : 5'd18;
  wire [19:0] cmask       = gamma1_19 ? 20'hF_FFFF : 20'h3_FFFF;
  wire [21:0] g1val       = gamma1_19 ? G1_19 : G1_17;
  wire [9:0]  bytes_pp    = gamma1_19 ? 10'd640 : 10'd576;  // 32*c
  wire [3:0]  last_poly   = num_polys - 4'd1;

  wire        is_last_poly = (poly_idx == last_poly);
  wire [19:0] chunk        = acc[19:0] & cmask;
  wire [21:0] yval         = g1val - {2'd0, chunk};  // mod 2^22 two's comp

  assign byte_ready = (state == ST_EAT);

  always @(posedge clk) begin
    if (!rst_n) begin
      state       <= ST_IDLE;
      busy        <= 1'b0;
      done        <= 1'b0;
      acc         <= 32'd0;
      bitcnt      <= 5'd0;
      byte_idx    <= 10'd0;
      coeff_idx   <= 8'd0;
      poly_idx    <= 4'd0;
      lastb       <= 1'b0;
      coeff_out   <= 22'd0;
      coeff_valid <= 1'b0;
      coeff_last  <= 1'b0;
    end else begin
      done        <= 1'b0;
      coeff_valid <= 1'b0;
      case (state)
        ST_IDLE: begin
          if (start) begin
            busy      <= 1'b1;
            acc       <= 32'd0;
            bitcnt    <= 5'd0;
            byte_idx  <= 10'd0;
            coeff_idx <= 8'd0;
            poly_idx  <= 4'd0;
            lastb     <= 1'b0;
            state     <= ST_EAT;
          end
        end
        ST_EAT: begin
          // Always hop to ST_EXTRACT after a byte so full c-bit chunks are
          // extracted as they become available (bitcnt must not accumulate
          // past 31 bits); ST_EXTRACT returns here when bitcnt < cbits.
          if (byte_valid) begin
            acc     <= acc | ({24'd0, byte_in} << bitcnt);
            bitcnt  <= bitcnt + 5'd8;
            if (byte_idx == bytes_pp - 10'd1) begin
              lastb   <= 1'b1;
              byte_idx <= 10'd0;
            end else begin
              byte_idx <= byte_idx + 10'd1;
            end
            state <= ST_EXTRACT;
          end
        end
        ST_EXTRACT: begin
          if (bitcnt >= cbits) begin
            // emit one BitUnpack coefficient: y = gamma1 - chunk
            coeff_out   <= yval;
            coeff_valid <= 1'b1;
            coeff_last  <= (coeff_idx == 8'd255) && is_last_poly;
            acc         <= acc >> cbits;
            bitcnt      <= bitcnt - cbits;
            coeff_idx   <= coeff_idx + 8'd1;
            if ((coeff_idx == 8'd255) && is_last_poly) begin
              state <= ST_DONE;   // final coefficient of final polynomial
            end
          end else if (lastb) begin
            if (is_last_poly) begin
              state <= ST_DONE;
            end else begin
              // next polynomial: fresh accumulator and counters
              poly_idx  <= poly_idx + 4'd1;
              coeff_idx <= 8'd0;
              acc       <= 32'd0;
              bitcnt    <= 5'd0;
              lastb     <= 1'b0;
              state     <= ST_EAT;
            end
          end else begin
            state <= ST_EAT;
          end
        end
        ST_DONE: begin
          done  <= 1'b1;
          busy  <= 1'b0;
          state <= ST_IDLE;
        end
        default: state <= ST_IDLE;
      endcase
    end
  end

  // unused_kappa is intentionally unused; reference it to silence lint.
  wire unused_kappa_ok = unused_kappa;

endmodule

`default_nettype wire
