// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2025 OpenMLDSA contributors
// sampler_rejbnd - ML-DSA RejBoundedPoly (FIPS 204 Algorithm 31): rejection-
// sample 256 coefficients in [-eta, eta] (signed [7:0]) from a byte stream,
// low nibble first (z0) then high nibble (z1, only while count < 256) through
// CoeffFromHalfByte (Algorithm 15). eta4: 1 -> eta=4, 0 -> eta=2.
//
// Pull policy: byte_ready is high exactly while the FSM waits for a byte (one
// byte per cycle max). The source holds byte_in/byte_valid stable until the
// cycle where byte_valid && byte_ready are both high at a rising edge; bytes
// are never consumed while byte_ready is low.

`default_nettype none

module sampler_rejbnd (
  input  wire        clk,
  input  wire        rst_n,
  input  wire        start,
  input  wire        eta4,         // 1: eta=4, 0: eta=2
  // squeezed-byte stream pulled from the (external) Keccak
  input  wire [7:0]  byte_in,
  input  wire        byte_valid,
  output wire        byte_ready,
  // coefficient output stream, signed two's complement [7:0] (range [-4, 4])
  output reg  [7:0]  coeff_out,
  output reg         coeff_valid,
  output reg         coeff_last,   // with the 256th coefficient
  output reg         busy,
  output reg         done          // 1-cycle pulse after last coeff
);

  localparam [2:0] ST_IDLE = 3'd0,
                   ST_BYTE = 3'd1,
                   ST_Z0   = 3'd2,
                   ST_Z1   = 3'd3,
                   ST_DONE = 3'd4;

  reg   [2:0] state;
  reg   [7:0] zreg;
  reg   [7:0] cnt;                 // accepted coefficients so far (0..255)

  // CoeffFromHalfByte (Algorithm 15). rN = {accept, value[7:0]}.
  // eta=2: b<15 -> 2-(b%5); eta=4: b<9 -> 4-b; else reject.
  // r0 evaluates the low nibble (accepted first), r1 the high nibble.
  reg [8:0] r0, r1;
  reg [8:0] ev;
  reg [3:0] nib;
  integer   k;

  always @(*) begin
    for (k = 0; k < 2; k = k + 1) begin
      nib = (k == 0) ? zreg[3:0] : zreg[7:4];
      ev  = 9'd0;
      if (!eta4) begin
        case (nib)
          4'd0, 4'd5, 4'd10: ev = {1'b1, 8'd2};
          4'd1, 4'd6, 4'd11: ev = {1'b1, 8'd1};
          4'd2, 4'd7, 4'd12: ev = {1'b1, 8'd0};
          4'd3, 4'd8, 4'd13: ev = {1'b1, 8'hFF}; // -1
          4'd4, 4'd9, 4'd14: ev = {1'b1, 8'hFE}; // -2
          default:           ev = 9'd0;          // 15 -> reject
        endcase
      end else begin
        case (nib)
          4'd0:    ev = {1'b1, 8'd4};
          4'd1:    ev = {1'b1, 8'd3};
          4'd2:    ev = {1'b1, 8'd2};
          4'd3:    ev = {1'b1, 8'd1};
          4'd4:    ev = {1'b1, 8'd0};
          4'd5:    ev = {1'b1, 8'hFF}; // -1
          4'd6:    ev = {1'b1, 8'hFE}; // -2
          4'd7:    ev = {1'b1, 8'hFD}; // -3
          4'd8:    ev = {1'b1, 8'hFC}; // -4
          default: ev = 9'd0;          // 9..15 -> reject
        endcase
      end
      if (k == 0) begin
        r0 = ev;
      end else begin
        r1 = ev;
      end
    end
  end

  assign byte_ready = (state == ST_BYTE);

  always @(posedge clk) begin
    if (!rst_n) begin
      state       <= ST_IDLE;
      busy        <= 1'b0;
      done        <= 1'b0;
      zreg        <= 8'd0;
      cnt         <= 8'd0;
      coeff_out   <= 8'd0;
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
            state <= ST_BYTE;
          end
        end
        ST_BYTE: begin
          if (byte_valid) begin
            zreg  <= byte_in;
            state <= ST_Z0;
          end
        end
        ST_Z0: begin
          if (r0[8]) begin
            coeff_out   <= r0[7:0];
            coeff_valid <= 1'b1;
            coeff_last  <= (cnt == 8'd255);
            if (cnt == 8'd255) begin
              state <= ST_DONE;      // 256th coeff: z1 not evaluated
            end else begin
              cnt   <= cnt + 8'd1;
              state <= ST_Z1;
            end
          end else begin
            state <= ST_Z1;          // z0 rejected, try z1
          end
        end
        ST_Z1: begin
          // count < 256 always holds here (we go to ST_DONE at 256), so the
          // "z1 only while count < 256" rule of Algorithm 31 is satisfied.
          if (r1[8]) begin
            coeff_out   <= r1[7:0];
            coeff_valid <= 1'b1;
            coeff_last  <= (cnt == 8'd255);
            if (cnt == 8'd255) begin
              state <= ST_DONE;
            end else begin
              cnt   <= cnt + 8'd1;
              state <= ST_BYTE;
            end
          end else begin
            state <= ST_BYTE;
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
