// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2025 OpenMLDSA contributors
// sampler_rejntt - ML-DSA RejNTTPoly (FIPS 204 Algorithm 30): rejection-sample
// 256 coefficients [22:0] from 3-byte little-endian draws of a squeezed stream.
//
// Pull policy: byte_ready is high exactly while the FSM waits for a draw byte
// (max one byte consumed per cycle). The byte source must hold byte_in/
// byte_valid stable until the cycle where byte_valid && byte_ready are both
// high at a rising clock edge; no byte is consumed while byte_ready is low,
// so a source that waits for acceptance neither deadlocks nor loses bytes.

`default_nettype none

module sampler_rejntt (
  input  wire        clk,
  input  wire        rst_n,
  input  wire        start,
  // squeezed-byte stream pulled from the (external) Keccak
  input  wire [7:0]  byte_in,
  input  wire        byte_valid,
  output wire        byte_ready,
  // coefficient output stream
  output reg  [22:0] coeff_out,
  output reg         coeff_valid,
  output reg         coeff_last,   // with the 256th coefficient
  output reg         busy,
  output reg         done          // 1-cycle pulse after last coeff
);

  localparam [22:0] QVAL = 23'd8380417;

  localparam [2:0] ST_IDLE  = 3'd0,
                   ST_B0    = 3'd1,
                   ST_B1    = 3'd2,
                   ST_B2    = 3'd3,
                   ST_EVAL  = 3'd4,
                   ST_DONE  = 3'd5;

  reg   [2:0]  state;
  reg   [7:0]  b0, b1;
  reg   [6:0]  b2;                 // b2 & 0x7F (top bit masked at capture)
  reg   [7:0]  cnt;                // accepted coefficients so far (0..255)

  // z = (b2 & 0x7F)*2^16 + b1*2^8 + b0
  wire  [22:0] z_val = {b2, b1, b0};

  assign byte_ready = (state == ST_B0) || (state == ST_B1) || (state == ST_B2);

  always @(posedge clk) begin
    if (!rst_n) begin
      state       <= ST_IDLE;
      busy        <= 1'b0;
      done        <= 1'b0;
      cnt         <= 8'd0;
      b0          <= 8'd0;
      b1          <= 8'd0;
      b2          <= 7'd0;
      coeff_out   <= 23'd0;
      coeff_valid <= 1'b0;
      coeff_last  <= 1'b0;
    end else begin
      done        <= 1'b0;
      coeff_valid <= 1'b0;
      case (state)
        ST_IDLE: begin
          if (start) begin
            busy  <= 1'b1;
            cnt   <= 8'd0;
            state <= ST_B0;
          end
        end
        ST_B0: begin
          if (byte_valid) begin
            b0    <= byte_in;
            state <= ST_B1;
          end
        end
        ST_B1: begin
          if (byte_valid) begin
            b1    <= byte_in;
            state <= ST_B2;
          end
        end
        ST_B2: begin
          if (byte_valid) begin
            b2    <= byte_in[6:0];  // b2' = b2 & 0x7F
            state <= ST_EVAL;
          end
        end
        ST_EVAL: begin
          if (z_val < QVAL) begin
            coeff_out   <= z_val;
            coeff_valid <= 1'b1;
            coeff_last  <= (cnt == 8'd255);
            if (cnt == 8'd255) begin
              state <= ST_DONE;
            end else begin
              cnt   <= cnt + 8'd1;
              state <= ST_B0;
            end
          end else begin
            state <= ST_B0;       // rejected draw, pull another 3 bytes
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

