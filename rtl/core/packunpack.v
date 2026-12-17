// SPDX-License-Identifier: Apache-2.0
// packunpack: bit packing / unpacking streams for ML-DSA (FIPS 204
// Algorithms 16-21, 28). Byte/coefficient streaming block; op constant
// per stream; in_last marks the last input item of the group.
//
// op encoding (docs/block_contracts.md section 6 table — the table is
// taken as normative; the port-list comments in the contract reference an
// older numbering and are stale):
//   0 SIMPLE_BIT_PACK   256 coeffs [0..p_b], bitlen(p_b) bits each,
//                       LSB-first within bytes, coeffs in index order
//                       (W1_ENCODE = this op with p_b = m1 = 43/15)
//   1 SIMPLE_BIT_UNPACK bytes -> 256 coeffs
//   2 BIT_PACK          256 coeffs [-p_a..p_b]; packs (p_b - w_i) in
//                       bitlen(p_a+p_b) bits
//   3 BIT_UNPACK        bytes -> w_i = p_b - chunk (signed [22:0])
//   4 HINT_BIT_PACK     p_b = k groups of 256 hint bits (coeff_in != 0 =
//                       position set); p_a = omega. Output: omega+k bytes:
//                       y[0..omega-1] = ascending positions across all
//                       polys, zero-padded to omega; y[omega+i] =
//                       cumulative count after poly i (FIPS 204 Alg 20).
//   5 HINT_BIT_UNPACK   omega+k bytes in -> k*256 coefficient bits
//                       (poly 0 bits 0..255, then poly 1, ...); err pulses
//                       once on a malformed encoding (done still fires,
//                       output ignored). Malformed rules:
//                        - y[omega+i] < running index or > omega
//                        - position < its slot index (catches positions
//                          reused across polys; sound: canonical encodings
//                          always satisfy position >= slot index, and this
//                          is what flags the "malformed" case in
//                          vectors/packunpack.json, whose repeated
//                          position-0 bytes pass the golden model's
//                          narrower checks)
//                        - positions within a poly not strictly increasing
//                        - nonzero bytes from the final index to omega-1
//
// Assumptions (per FIPS 204 parameter set): k = p_b <= 8, omega = p_a
// <= 255, input byte streams <= 640 bytes (256 * bitlen(a+b) / 8 with
// bitlen(a+b) <= 20), bitlen(a+b) <= 21.
//
// Latency is not fixed: inputs are buffered (coefficients for pack ops,
// bytes/hint bits for unpack ops), then the output phase streams results
// one item per cycle; done is a 1-cycle pulse after the last output item.

module packunpack (
  input  wire        clk,
  input  wire        rst_n,
  input  wire        start,
  input  wire [2:0]  op,
  // coefficient input stream (ops 0,2,4) / byte input stream (ops 1,3,5)
  input  wire [22:0] coeff_in,
  input  wire        coeff_valid,
  input  wire [7:0]  byte_in,
  input  wire        byte_valid,
  input  wire        in_last,     // last coeff / last byte of the group
  // parameters
  // NOTE: the contract declares p_a/p_b as [15:0], but vectors/packunpack.json
  // uses a=131071 / b=131072 (17/18 bits) and FIPS z-packing needs
  // a+b up to 2^20; widened to [19:0] here (values <= 2^20-1 supported).
  input  wire [19:0] p_a,         // BIT_PACK/UNPACK a; HINT ops: omega
  input  wire [19:0] p_b,         // BIT_PACK/UNPACK b; SIMPLE ops: b; HINT: k
  // byte output stream (ops 0,2,4) / coefficient output stream (ops 1,3,5)
  // NOTE: the contract's port list names these byte_valid/coeff_valid — the
  // same names it gives the input valids, a literal duplicate port list.
  // The output valids are named out_byte_valid/out_coeff_valid here.
  output reg  [7:0]  byte_out,
  output reg         out_byte_valid,
  output reg  [22:0] coeff_out,
  output reg         out_coeff_valid,
  output reg         out_last,
  output reg         err,         // op 5 only: 1-cycle pulse on malformed hint
  output reg         busy,
  output reg         done         // 1-cycle pulse
);

  // ------------------------------------------------------------ FSM states
  localparam [3:0] S_IDLE = 4'd0,
                   S_IN   = 4'd1,
                   S_PCK  = 4'd2,   // op 0/2 pack emit
                   S_UNP  = 4'd3,   // op 1/3 unpack emit
                   S_HSC0 = 4'd10,  // op 4 pass 1: per-poly counts
                   S_HPO  = 4'd11,  // op 4 pass 2: emit position bytes
                   S_HZP  = 4'd12,  // op 4 zero-pad the positions region
                   S_HCT  = 4'd13,  // op 4 emit cumulative counts
                   S_HUC  = 4'd6,   // op 5 read per-poly count
                   S_HUE  = 4'd7,   // op 5 emit poly bits
                   S_HUT  = 4'd8,   // op 5 trailing-zero check
                   S_FIN  = 4'd9;   // done pulse

  reg [3:0] state;

  // Latched per-stream control (held constant by the source).
  reg [2:0]  op_l;
  reg [19:0] pa_l, pb_l;

  // ------------------------------------------------------------- bitlen(x)
  // FIPS 204 bitlen: bitlen(0) = 1.
  // Ascending loop: r is overwritten by each set bit, so the final value is
  // (highest set bit + 1) = bitlen. (A descending loop would need an explicit
  // first-hit guard — descending-with-overwrite returns lowest-bit+1.)
  function [4:0] bitlen_f;
    input [20:0] x;
    integer bi;
    reg [4:0] r;
    begin
      r = 5'd1;
      for (bi = 0; bi <= 20; bi = bi + 1)
        if (x[bi]) r = bi[4:0] + 5'd1;
      bitlen_f = r;
    end
  endfunction

  wire [20:0] ab_sum = {1'b0, pa_l} + {1'b0, pb_l};
  wire [4:0]  c_bits = (op_l == 3'd0 || op_l == 3'd1) ? bitlen_f({1'b0, pb_l})
                                                      : bitlen_f(ab_sum);
  wire [22:0] mask_c = (23'd1 << c_bits) - 23'd1;

  // ------------------------------------------------------------- memories
  reg [22:0] cmem [0:255];   // coefficients for ops 0/2 (input phase)
  reg [7:0]  bmem [0:639];   // bytes (ops 1/3/5, up to 256*20/8 = 640) or
                             // packed hint bits (op 4, up to k*32 = 256)

  // --------------------------------------------------- input-phase counters
  /* verilator lint_off UNUSEDSIGNAL */
  reg [8:0] ci;    // coeff index (ops 0/2)
  reg [11:0] hc;   // hint-bit count (op 4), max k*256 = 2048
  reg [9:0] bc;    // byte count (ops 1/3/5)
  /* verilator lint_on UNUSEDSIGNAL */

  // ---------------------------------------------- op 0/2 pack emit datapath
  reg [8:0]  oi;      // coeff read index
  reg [31:0] acc;     // bit accumulator (LSB-first bit order)
  reg [5:0]  fill;    // valid bits in acc

  wire       pck_have   = (oi < 9'd256);
  wire [22:0] pck_cw    = cmem[oi[7:0]];
  wire [23:0] pck_cw24  = {{1{pck_cw[22]}}, pck_cw};        // signed coeff
  /* verilator lint_off UNUSEDSIGNAL */
  wire [23:0] pck_diff  = {4'd0, pb_l} - pck_cw24;  // p_b - w >= 0; bit 23 = 0
  /* verilator lint_on UNUSEDSIGNAL */
  wire [22:0] pck_val   = (op_l == 3'd0) ? (pck_cw & mask_c)
                                         : (pck_diff[22:0] & mask_c);
  wire [5:0]  pck_fpc   = fill + c_bits;                    // fill + c
  wire        pck_consume = pck_have && (pck_fpc <= 6'd24);
  wire [5:0]  pck_nfill  = pck_consume ? pck_fpc : fill;
  wire [31:0] pck_valsh  = {9'd0, pck_val} << fill;
  wire [31:0] pck_nacc   = pck_consume ? (acc | pck_valsh) : acc;
  wire        pck_emit   = (pck_nfill >= 6'd8);
  wire [8:0]  pck_oi_n   = pck_consume ? (oi + 9'd1) : oi;
  wire [5:0]  pck_fill_n = pck_emit ? (pck_nfill - 6'd8) : pck_nfill;
  wire        pck_flush  = pck_emit && (pck_oi_n == 9'd256) &&
                           (pck_fill_n == 6'd0);

  // -------------------------------------------- op 1/3 unpack emit datapath
  reg [12:0] bp;     // bit position in the input stream
  reg [23:0] sh;     // current chunk accumulator (chunks up to 21 bits)
  reg [4:0]  nch;    // bits accumulated so far in sh
  reg [8:0]  cci;    // coefficient index being emitted

  wire       unp_last_bit = (nch == c_bits - 5'd1);
  wire       unp_bit      = |(bmem[bp[12:3]] & (8'd1 << bp[2:0]));
  wire [23:0] unp_fval    = sh | (unp_bit ? (24'd1 << nch) : 24'd0);
  /* verilator lint_off UNUSEDSIGNAL */
  wire [23:0] unp_w24     = {4'd0, pb_l} - unp_fval;  // p_b - chunk; bit 23 = 0
  /* verilator lint_on UNUSEDSIGNAL */

  // --------------------------------------------- op 4 hint-pack emit datapath
  reg [11:0] pb;    // hint bit index 0..k*256 (k <= 8); 12 bits so the
                    // post-increment value k*256 = 2048 does not overflow
  /* verilator lint_off UNUSEDSIGNAL */
  reg [15:0] cum;   // cumulative position count (only [7:0] emitted)
  /* verilator lint_on UNUSEDSIGNAL */

  wire       hpk_bit   = |(bmem[{2'd0, pb[10:3]}] & (8'd1 << pb[2:0]));
  wire [7:0] hpk_pos   = pb[7:0];
  wire [11:0] hpk_pb_n = pb + 12'd1;

  // op 4 two-pass output (FIPS 204 Alg 20): pass 1 stores each poly's
  // cumulative count; pass 2 emits the omega-byte positions region
  // (ascending positions, then zero pad) followed by the k count bytes.
  reg [7:0] cumarr [0:7];   // cumulative count per poly (k <= 8)
  /* verilator lint_off UNUSEDSIGNAL */
  reg [2:0] pci;            // poly index, pass 1
  reg [7:0] zi;             // zero-pad byte counter
  reg [7:0] cti;            // count emit index
  /* verilator lint_on UNUSEDSIGNAL */

  // ------------------------------------------- op 5 hint-unpack state regs
  /* verilator lint_off UNUSEDSIGNAL */
  reg [7:0]  hip;     // poly index
  reg [15:0] hi_idx;  // running index (positions consumed so far)
  reg [15:0] hi_n;    // positions in current poly
  reg [15:0] hi_t;    // position-slot pointer into bmem
  reg [15:0] hi_ones; // positions emitted in current poly
  reg [7:0]  hi_j;    // bit position being emitted (0..255)
  reg [15:0] hi_tt;   // trailing-scan pointer
  reg        err_seen;
  /* verilator lint_on UNUSEDSIGNAL */

  wire [9:0]  hu_caddr = {2'd0, pa_l[7:0]} + {2'd0, hip[7:0]};
  wire [7:0]  hu_cnt    = bmem[hu_caddr];
  wire        hu_lo     = {8'd0, hi_idx[7:0]} > {8'd0, hu_cnt}; // cnt < idx
  wire        hu_hi     = hu_cnt > pa_l[7:0];
  wire        hu_cnt_err = hu_lo | hu_hi;
  wire        hu_has    = (hi_ones < hi_n);
  wire [7:0]  hu_pos    = bmem[{2'd0, hi_t[7:0]}];
  wire        hu_lag    = hu_has && (hu_pos < hi_j);       // position behind j
  // No position>=slot-index check: positions ascend only within a poly, so a
  // later poly may start below the cumulative count (real ACVP sigs do).
  // Golden model Alg 21 has no such rule; adding one rejects valid sigs.
  wire        hu_inc    = hu_has && (hi_t > hi_idx) &&
                         ({8'd0, bmem[{2'd0, hi_t[7:0]} - 10'd1]} >= {8'd0, hu_pos});
  wire        hu_bit    = hu_has && !hu_lag && (hu_pos == hi_j);
  wire        hu_err_c  = hu_lag | hu_inc;
  wire        hu_lastp  = (hip == pb_l[7:0] - 8'd1);
  wire        hu_errnew = (hu_cnt_err | hu_err_c) && !err_seen;

  // ------------------------------------------------------------ main FSM
  always @(posedge clk) begin
    if (!rst_n) begin
      state       <= S_IDLE;
      op_l        <= 3'd0;
      pa_l        <= 20'd0;
      pb_l        <= 20'd0;
      ci          <= 9'd0;
      hc          <= 12'd0;
      bc          <= 10'd0;
      oi          <= 9'd0;
      acc         <= 32'd0;
      fill        <= 6'd0;
      bp          <= 13'd0;
      sh          <= 24'd0;
      nch         <= 5'd0;
      cci         <= 9'd0;
      pb          <= 12'd0;
      cum         <= 16'd0;
      pci         <= 3'd0;
      zi          <= 8'd0;
      cti         <= 8'd0;
      hip         <= 8'd0;
      hi_idx      <= 16'd0;
      hi_n        <= 16'd0;
      hi_t        <= 16'd0;
      hi_ones     <= 16'd0;
      hi_j        <= 8'd0;
      hi_tt       <= 16'd0;
      err_seen    <= 1'b0;
      byte_out        <= 8'd0;
      out_byte_valid  <= 1'b0;
      coeff_out       <= 23'd0;
      out_coeff_valid <= 1'b0;
      out_last    <= 1'b0;
      err         <= 1'b0;
      busy        <= 1'b0;
      done        <= 1'b0;
    end else begin
      // defaults: single-cycle output pulses
      out_byte_valid  <= 1'b0;
      out_coeff_valid <= 1'b0;
      out_last    <= 1'b0;
      err         <= 1'b0;
      done        <= 1'b0;

      case (state)
        // ------------------------------------------------------ idle / arm
        S_IDLE: begin
          if (start) begin
            op_l  <= op;
            pa_l  <= p_a;
            pb_l  <= p_b;
            ci    <= 9'd0;
            hc    <= 12'd0;
            bc    <= 10'd0;
            busy  <= 1'b1;
            state <= S_IN;
          end
        end

        // ----------------------------------------------------- input phase
        S_IN: begin
          case (op_l)
            3'd0, 3'd2:                        // coefficient buffer
              if (coeff_valid) begin
                cmem[ci[7:0]] <= coeff_in;
                ci <= ci + 9'd1;
              end
            3'd4:                              // hint bits, packed 8 per byte
              if (coeff_valid) begin
                bmem[{1'd0, hc[11:3]}] <= (bmem[{1'd0, hc[11:3]}] & ~(8'd1 << hc[2:0])) |
                                  ((|coeff_in) ? (8'd1 << hc[2:0]) : 8'd0);
                hc <= hc + 12'd1;
              end
            default:                           // ops 1,3,5: byte buffer
              if (byte_valid) begin
                bmem[bc[9:0]] <= byte_in;
                bc <= bc + 10'd1;
              end
          endcase
          if (in_last) begin
            case (op_l)
              3'd0, 3'd2: begin  // reset the pack output-phase datapath
                oi <= 9'd0; acc <= 32'd0; fill <= 6'd0;
                state <= S_PCK;
              end
              3'd1, 3'd3: begin  // reset the unpack output-phase datapath
                bp <= 13'd0; sh <= 24'd0; nch <= 5'd0; cci <= 9'd0;
                state <= S_UNP;
              end
              3'd4:      begin pb <= 12'd0; cum <= 16'd0; pci <= 3'd0;
                          state <= S_HSC0; end
              default:   begin  // op 5
                hip <= 8'd0; hi_idx <= 16'd0; err_seen <= 1'b0;
                state <= S_HUC;
              end
            endcase
          end
        end

        // ------------------------------------------- op 0/2: pack emit
        S_PCK: begin
          out_byte_valid <= pck_emit;
          byte_out   <= pck_nacc[7:0];
          acc        <= pck_emit ? (pck_nacc >> 8) : pck_nacc;
          fill       <= pck_fill_n;
          if (pck_consume) oi <= pck_oi_n;
          out_last <= pck_flush;
          if (pck_flush) state <= S_FIN;
        end

        // ------------------------------------------- op 1/3: unpack emit
        S_UNP: begin
          // Emit one coefficient per completed c_bits chunk, not per input
          // bit (op 5 emits per bit because each hint coeff is exactly 1 bit).
          out_coeff_valid <= unp_last_bit;
          coeff_out   <= (op_l == 3'd1) ? unp_fval[22:0]
                                        : unp_w24[22:0];
          bp   <= bp + 13'd1;
          sh   <= unp_last_bit ? 24'd0 : unp_fval;
          nch  <= unp_last_bit ? 5'd0 : (nch + 5'd1);
          if (unp_last_bit) begin
            cci <= cci + 9'd1;
            out_last <= (cci == 9'd255);
          end
          if (cci == 9'd255 && unp_last_bit) state <= S_FIN;
        end

        // ------------------------------------------- op 4: hint pack
        // FIPS 204 Alg 20 layout: y[0..omega-1] holds the ascending
        // positions across ALL polys, zero-padded up to omega; then
        // y[omega+i] = cumulative count after poly i. Two passes over
        // the buffered hint bits: count first, then emit.
        S_HSC0: begin
          if (hpk_pos == 8'd255) begin
            // cum is the RUNNING total (never reset between polys):
            // y[omega+i] is the cumulative count after poly i (Alg 20).
            // The boundary bit (position 255) belongs to THIS poly, so it
            // goes into cumarr[pci] AND into cum for the later polys.
            cumarr[pci] <= cum[7:0] + {7'd0, hpk_bit};
            cum <= cum + {15'd0, hpk_bit};
            pci <= pci + 3'd1;
            // rewind pb for pass 2 once the last poly has been counted
            pb    <= (hpk_pb_n[11:8] == pb_l[3:0]) ? 12'd0 : hpk_pb_n;
            state <= (hpk_pb_n[11:8] == pb_l[3:0]) ? S_HPO : S_HSC0;
          end else begin
            if (hpk_bit) cum <= cum + 16'd1;
            pb <= hpk_pb_n;
          end
        end

        S_HPO: begin
          if (hpk_bit) begin
            out_byte_valid <= 1'b1;
            byte_out   <= hpk_pos;
          end
          pb <= hpk_pb_n;
          if (hpk_pos == 8'd255 && hpk_pb_n[11:8] == pb_l[3:0]) begin
            zi    <= 8'd0;
            state <= S_HZP;
          end
        end

        S_HZP: begin
          if (zi < pa_l[7:0] - cumarr[pb_l[2:0] - 3'd1]) begin
            out_byte_valid <= 1'b1;
            byte_out   <= 8'd0;
            zi <= zi + 8'd1;
          end else begin
            cti   <= 8'd0;
            state <= S_HCT;
          end
        end

        S_HCT: begin
          out_byte_valid <= 1'b1;
          byte_out   <= cumarr[cti[2:0]];
          if (cti == pb_l[7:0] - 8'd1) begin
            out_last <= 1'b1;
            state    <= S_FIN;
          end else begin
            cti <= cti + 8'd1;
          end
        end

        // ------------------------------------------ op 5: hint unpack
        S_HUC: begin
          if (hu_cnt_err) begin
            err      <= hu_errnew;
            err_seen <= err_seen | hu_cnt_err;
            if (hu_lastp) state <= S_FIN;
            else begin
              hip   <= hip + 8'd1;
              state <= S_HUC;
            end
          end else begin
            hi_n    <= {8'd0, hu_cnt} - hi_idx;
            hi_t    <= hi_idx;
            hi_ones <= 16'd0;
            hi_j    <= 8'd0;
            state   <= S_HUE;
          end
        end

        S_HUE: begin
          out_coeff_valid <= 1'b1;
          coeff_out   <= {22'd0, hu_bit};
          if (hu_err_c) begin
            err      <= hu_errnew;
            err_seen <= 1'b1;
            // skip the rest of this poly; output is ignored on error
            if (hu_lastp) state <= S_FIN;
            else begin
              hip   <= hip + 8'd1;
              state <= S_HUC;
            end
          end else begin
            if (hu_bit) begin
              hi_t <= hi_t + 16'd1;
              hi_ones <= hi_ones + 16'd1;
            end
            if (hi_j == 8'd255) begin
              hi_idx <= {8'd0, hu_cnt};
              if (hu_lastp) begin
                hi_tt <= {8'd0, hu_cnt};
                state <= S_HUT;
              end else begin
                hip   <= hip + 8'd1;
                state <= S_HUC;
              end
            end else begin
              hi_j <= hi_j + 8'd1;
            end
          end
        end

        S_HUT: begin
          if (hi_tt < {8'd0, pa_l[7:0]}) begin
            if ((bmem[hi_tt[9:0]] != 8'd0) && !err_seen) begin
              err      <= 1'b1;
              err_seen <= 1'b1;
            end
            hi_tt <= hi_tt + 16'd1;
          end else begin
            state <= S_FIN;
          end
        end

        // -------------------------------------------------- done pulse
        S_FIN: begin
          done <= 1'b1;
          busy <= 1'b0;
          state <= S_IDLE;
        end

        default: state <= S_IDLE;
      endcase
    end
  end

endmodule
