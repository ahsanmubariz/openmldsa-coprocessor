// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2025 OpenMLDSA contributors
// sampler_expandmask - ML-DSA ExpandMask (FIPS 204 Algorithm 34, per the
// docstring of model/mldsa_ref.py::expand_mask): BitUnpack of l polynomials
// of 256 coefficients each from a squeezed byte stream. For every polynomial
// r = 0..l-1 the external Keccak is re-seeded with rho_dd || LE16(kappa + r)
// and squeezed for 32*c bytes (c = 18 bits/coeff for gamma1 = 2^17, c = 20
// for gamma1 = 2^19); each c-bit little-endian chunk z becomes the signed
// coefficient gamma1 - z in [-gamma1+1, gamma1]. ExpandMask has NO rejection
// sampling: every c-bit chunk yields exactly one coefficient.
//
// ps_sel selects the parameter set:
//   2'b00 -> ML-DSA-44 (gamma1 = 2^17, c = 18, l = 4)
//   2'b01 -> ML-DSA-65 (gamma1 = 2^19, c = 20, l = 5)
//   2'b10 -> ML-DSA-87 (gamma1 = 2^19, c = 20, l = 7)
//   2'b11 -> reserved, treated as ML-DSA-44
// kappa and ps_sel must be held stable from start until done.
//
// poly_kappa = kappa + poly_idx (mod 2^16) is the LE16 seed suffix of the
// polynomial whose bytes are currently being consumed; the seed scheduler
// (Sign top) uses it to build the SHAKE256 input rho_dd || LE16(kappa + r)
// of every re-seed. It updates combinationally with the internal polynomial
// index, which advances one cycle after the 256th coefficient of the
// previous polynomial is emitted, i.e. before the first byte of the next
// polynomial can be accepted.
//
// Pull policy: byte_ready is high exactly while the FSM waits for a byte (one
// byte per cycle max). The source holds byte_in/byte_valid stable until the
// cycle where byte_valid && byte_ready are both high at a rising edge; bytes
// are never consumed while byte_ready is low.

`default_nettype none

module sampler_expandmask (
  input  wire        clk,
  input  wire        rst_n,
  input  wire        start,
  input  wire [15:0] kappa,        // rejection-loop counter; suffix = kappa + poly index
  input  wire [1:0]  ps_sel,       // 00: -44, 01: -65, 10: -87 (11 reserved -> -44)
  // squeezed-byte stream pulled from the (external) Keccak
  input  wire [7:0]  byte_in,
  input  wire        byte_valid,
  output wire        byte_ready,
  // LE16 seed suffix (kappa + poly_idx) of the polynomial being consumed
  output wire [15:0] poly_kappa,
  // coefficient output stream, signed two's complement [22:0],
  // range [-gamma1+1, gamma1] = [-524287, 524288] worst case
  output reg  [22:0] coeff_out,
  output reg         coeff_valid,
  output reg         coeff_last,   // with the final coefficient of the final poly
  output reg         busy,
  output reg         done          // 1-cycle pulse after last coeff
);

  localparam [2:0] ST_IDLE    = 3'd0,
                   ST_EAT     = 3'd1,
                   ST_EXTRACT = 3'd2,
                   ST_DONE    = 3'd3;

  wire        ps65     = (ps_sel == 2'b01);
  wire        ps87     = (ps_sel == 2'b10);
  wire [4:0]  cbits    = (ps65 | ps87) ? 5'd20 : 5'd18;   // bits per coefficient
  wire [9:0]  bytes_pp = (ps65 | ps87) ? 10'd640 : 10'd576;  // 32*c bytes per poly
  wire [22:0] g1val    = (ps65 | ps87) ? 23'd524288 : 23'd131072;  // gamma1
  wire [3:0]  last_poly = ps65 ? 4'd4 : (ps87 ? 4'd6 : 4'd3);      // l - 1

  reg   [2:0]  state;
  reg   [31:0] acc;             // bit accumulator (acc[0] = next stream bit)
  reg   [4:0]  bitcnt;          // valid bits in acc (max 27: c-1 + 8)
  reg   [9:0]  byte_idx;        // bytes eaten for the current poly (0..32*c-1)
  reg   [7:0]  coeff_idx;       // coefficients emitted for the current poly (0..255)
  reg   [3:0]  poly_idx;        // current polynomial index r
  reg          lastb;           // last byte of the current poly consumed

  wire        is_last_poly = (poly_idx == last_poly);
  wire [19:0] cmask   = (ps65 | ps87) ? 20'hF_FFFF : 20'h3_FFFF;
  wire [19:0] chunk   = acc[19:0] & cmask;       // next c-bit LE chunk
  wire [22:0] yval    = g1val - {3'd0, chunk};   // gamma1 - chunk (two's comp)

  assign byte_ready = (state == ST_EAT);
  assign poly_kappa = kappa + {12'd0, poly_idx};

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
      coeff_out   <= 23'd0;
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
              lastb    <= 1'b1;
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
              state <= ST_DONE;   // final coefficient of the final polynomial
            end else begin
              state <= ST_EXTRACT;
            end
          end else if (lastb) begin
            if (is_last_poly) begin
              state <= ST_DONE;   // defensive: unreachable (256 coeffs already out)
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

endmodule

`default_nettype wire
