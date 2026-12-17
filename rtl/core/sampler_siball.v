// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2025 OpenMLDSA contributors
// sampler_siball - ML-DSA SampleInBall (FIPS 204 Algorithm 29): 8 sign bytes
// give h[i] = (s[i/8] >> (i%8)) & 1 for i = 0..63; then for i = 256-tau..255
// draw bytes j (redraw while j > i), copy c[i] = c[j], set c[j] = h[i+tau-256]
// ? -1 : +1. Outputs 256 coefficients signed [2:0] (-1/0/+1), coeff_last with
// c[255]. cmem is intentionally unreset by rst_n but is zeroed by the ST_CLR
// phase after every start (unwritten entries must read 0, per the model's
// c = [0]*256 initial state).
//
// Pull policy: byte_ready is high exactly while the FSM eats sign bytes or
// index bytes (one byte per cycle max). The source holds byte_in/byte_valid
// stable until the cycle where byte_valid && byte_ready are both high at a
// rising edge; bytes are never consumed while byte_ready is low.

`default_nettype none

module sampler_siball (
  input  wire        clk,
  input  wire        rst_n,
  input  wire        start,
  input  wire [7:0]  tau,          // 39 / 49 / 60
  // squeezed-byte stream pulled from the (external) Keccak
  input  wire [7:0]  byte_in,
  input  wire        byte_valid,
  output wire        byte_ready,
  // coefficient output stream, signed two's complement [2:0]
  output reg  [2:0]  coeff_out,
  output reg         coeff_valid,
  output reg         coeff_last,   // with c[255]
  output reg         busy,
  output reg         done          // 1-cycle pulse after last coeff
);

  localparam [2:0] ST_IDLE  = 3'd0,
                   ST_CLR   = 3'd1,
                   ST_SIGN  = 3'd2,
                   ST_J     = 3'd3,
                   ST_APPLY = 3'd4,
                   ST_OUT   = 3'd5,
                   ST_DONE  = 3'd6;

  reg          [2:0] state;
  reg signed   [2:0] cmem [0:255]; // intentionally unreset; zeroed by ST_CLR
  reg          [7:0] sbuf [0:7];   // the 8 sign bytes
  reg          [2:0] sidx;         // sign-byte write index
  reg          [7:0] clr_idx;
  reg          [7:0] ii;           // current coefficient index i (256-tau..255)
  reg          [7:0] jj;           // accepted draw j
  reg          [7:0] hcnt;         // sign-bit index 0..tau-1
  reg          [7:0] ko;           // output stream index

  wire [2:0] cjj   = cmem[jj];
  wire       hbit  = sbuf[hcnt[5:3]][hcnt[2:0]]; // h[hcnt]

  assign byte_ready = (state == ST_SIGN) || (state == ST_J);

  always @(posedge clk) begin
    if (!rst_n) begin
      state       <= ST_IDLE;
      busy        <= 1'b0;
      done        <= 1'b0;
      sidx        <= 3'd0;
      clr_idx     <= 8'd0;
      ii          <= 8'd0;
      jj          <= 8'd0;
      hcnt        <= 8'd0;
      ko          <= 8'd0;
      coeff_out   <= 3'd0;
      coeff_valid <= 1'b0;
      coeff_last  <= 1'b0;
      // cmem intentionally NOT reset here; ST_CLR zeroes it after start.
    end else begin
      done        <= 1'b0;
      coeff_valid <= 1'b0;
      case (state)
        ST_IDLE: begin
          if (start) begin
            busy    <= 1'b1;
            clr_idx <= 8'd0;
            state   <= ST_CLR;
          end
        end
        ST_CLR: begin
          cmem[clr_idx] <= 3'd0;
          if (clr_idx == 8'd255) begin
            sidx  <= 3'd0;
            hcnt  <= 8'd0;
            // i starts at 256 - tau == -tau (mod 256)
            ii    <= 8'd0 - tau;
            state <= ST_SIGN;
          end else begin
            clr_idx <= clr_idx + 8'd1;
          end
        end
        ST_SIGN: begin
          if (byte_valid) begin
            sbuf[sidx] <= byte_in;
            if (sidx == 3'd7) begin
              state <= ST_J;
            end else begin
              sidx <= sidx + 3'd1;
            end
          end
        end
        ST_J: begin
          if (byte_valid) begin
            if (byte_in > ii) begin
              ; // j > i: reject this draw, pull another byte next cycle
            end else begin
              jj    <= byte_in;
              state <= ST_APPLY;
            end
          end
        end
        ST_APPLY: begin
          // c[i] = c[j] then c[j] = +/-1; nonblocking order makes j == i
          // resolve to c[j] = +/-1, matching the model.
          cmem[ii] <= cjj;
          cmem[jj] <= hbit ? 3'sd7 : 3'sd1; // -1 or +1 (3-bit two's complement)
          hcnt     <= hcnt + 8'd1;
          if (ii == 8'd255) begin
            ko    <= 8'd0;
            state <= ST_OUT;
          end else begin
            ii    <= ii + 8'd1;
            state <= ST_J;
          end
        end
        ST_OUT: begin
          coeff_out   <= cmem[ko];
          coeff_valid <= 1'b1;
          coeff_last  <= (ko == 8'd255);
          if (ko == 8'd255) begin
            state <= ST_DONE;
          end else begin
            ko <= ko + 8'd1;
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
