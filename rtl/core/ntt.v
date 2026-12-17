// SPDX-License-Identifier: Apache-2.0
// ntt: unified ML-DSA NTT/INTT engine (FIPS 204 Algorithms 41/42).
//
// Serial v1 microarchitecture: buffers 256 input coefficients, then issues
// one butterfly per cycle into the 5-stage pipelined modmul (results return
// in order through a 6-deep address pipeline), then streams the 256 results.
// Phases: IDLE -> LOAD (256 coeffs) -> butterfly stages -> [inverse only:
// scale by f_inv] -> OUTPUT (256 coeffs) -> DONE pulse. busy covers the
// whole operation. ~1900 cycles per transform, well under the 20000 budget.
//
// Forward (Algorithm 41, Cooley-Tukey): stages len = 128..1, zeta index m
// increments per butterfly block (m = 1..255); per butterfly:
//   t = z*w[j+len]; w[j+len] = w[j]-t; w[j] = w[j]+t   (all mod q).
// Inverse (Algorithm 42, Gentleman-Sande): stages len = 1..128, m
// decrements per block (block k uses z = -zetas[255-k], i.e. m = 255..1);
// per butterfly: t = w[j]; w[j] = t + w[j+len]; w[j+len] = (t-w[j+len])*z;
// then every coefficient is multiplied by f_inv = 8347681.
//
// The pipeline drain (8 idle cycles) between butterfly stages guarantees
// all read-modify-write updates of a stage are committed before the next
// stage reads any coefficient. Internal memory is intentionally unreset:
// every entry is loaded during the input phase before it is ever read.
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

  `include "zetas.vh"

  localparam [22:0] Q     = 23'd8380417;
  localparam [22:0] F_INV = 23'd8347681;

  localparam [2:0] S_IDLE   = 3'd0,
                   S_LOAD   = 3'd1,
                   S_BFLY   = 3'd2,
                   S_DRAIN  = 3'd3,
                   S_SCALE  = 3'd4,
                   S_SDRAIN = 3'd5,
                   S_OUT    = 3'd6,
                   S_FIN    = 3'd7;

  reg [2:0] state;
  reg [7:0] icnt;        // next input coefficient index
  reg [7:0] ocnt;        // output coefficient index
  reg [6:0] bf;          // butterfly index within current stage (0..127)
  reg [2:0] lnl;         // log2(len): forward 7..0, inverse 0..7
  reg [7:0] mcnt;        // zeta block counter: fwd m = mcnt (1..255),
                         // inv m = mcnt (0 means 256; index used is mcnt-1)
  reg [3:0] dcnt;        // drain counter
  reg [3:0] gcnt;        // issue-gap counter (see S_BFLY)
  reg [7:0] scnt;        // scale coefficient index (0..255)
  reg       mode_inv;    // latched direction
  reg       mode_scale;  // 1 during the f_inv scaling phase

  reg [22:0] mem [0:255];   // intentionally unreset (loaded before first read)

  integer i;

  // ------------------------------------------- current-butterfly decode
  // All butterfly decode values fit in 8 bits: blk <= 127, bbase <= 127,
  // a_lo <= 254, a_hi <= 255. (In scale mode whi wraps harmlessly unused.)
  wire [7:0] lnv   = 8'd1 << lnl;            // len
  wire [7:0] blk   = {1'b0, bf} >> lnl;      // block index within stage
  wire [7:0] bbase = blk << lnl;             // block base = blk*len
  wire [7:0] jj    = {1'b0, bf} - bbase;     // butterfly offset in block
  wire [7:0] a_lo  = {1'b0, bf} + bbase;     // j
  wire [7:0] a_hi  = a_lo + lnv;             // j+len
  wire       bnd   = (jj == lnv - 8'd1);     // last butterfly of block

  // ------------------------------------------------- modmul issue (comb.)
  // Stages with ln >= 8 issue one butterfly per cycle: a butterfly's
  // read-modify-write commits 6 cycles after issue (modmul latency 5 +
  // writeback edge), and the next butterfly that reads a coefficient this
  // butterfly wrote is ln >= 8 issues later, so the write is long gone.
  // For ln < 6 (1, 2, 4) butterfly i+ln would read butterfly i's result
  // while it is still in flight, so those stages insert a 6-cycle issue
  // gap (issue-to-issue gap G samples operands at edge +G+1 > +6). The
  // gap keeps every stage at 128 issues * 6 cycles = 768 cycles worst
  // case; the whole transform stays around 3800 cycles, far below the
  // 20000-cycle budget.
  wire       iss_bf = (state == S_BFLY) && (gcnt == 4'd0);
  wire       iss_sc = (state == S_SCALE);
  wire       mm_valid_w = iss_bf | iss_sc;

  // inverse issue operand: (w[j] - w[j+len]) mod q. When the 24-bit
  // difference is negative, its low 23 bits plus q give the correct
  // representative (2^24 = 0 mod 2^23 and the true value is in (0, q)).
  wire [23:0] idiff   = {1'b0, mem[a_lo]} - {1'b0, mem[a_hi]};
  wire [22:0] idiff_c = idiff[22:0] + Q;
  wire [22:0] inv_a   = idiff[23] ? idiff_c : idiff[22:0];

  wire [22:0] z_fwd     = zeta_of(mcnt);
  wire [22:0] z_inv     = neg_zeta_of(mcnt - 8'd1);

  wire [22:0] mm_a = iss_sc ? mem[scnt] : (mode_inv ? inv_a : z_fwd);
  wire [22:0] mm_b = iss_sc ? F_INV     : (mode_inv ? z_inv : mem[a_hi]);

  wire [22:0] mm_prod;
  wire        mm_ov;

  modmul #(.LATENCY(5)) u_mm (
    .clk       (clk),
    .rst_n     (rst_n),
    .valid     (mm_valid_w),
    .a         (mm_a),
    .b         (mm_b),
    .product   (mm_prod),
    .out_valid (mm_ov)
  );

  // Address pipeline: a time-based 5-deep delay line, shifted every cycle
  // and loaded at position 0 on every issue. The modmul result for an
  // issue in cycle c is visible in cycle c+5, when its address sits at
  // position 4 — independent of issue spacing (gap stages issue every
  // 6th cycle; free-run stages every cycle).
  reg [7:0] addr_pipe [0:4];

  wire [7:0] waddr = addr_pipe[4];
  wire [7:0] whi   = waddr + lnv;            // partner address (compute mode)

  // writeback datapath (uses current lnv; lnv is frozen during drain).
  // Sums are in [0, 2q) and differences in (-q, q); note 2q > 2^23, so the
  // sum reduction must compare against q, not test the top bit. The 23-bit
  // corrected values below are exact for the same modular reason as idiff_c.
  wire [22:0] wj   = mem[waddr];
  wire [22:0] wjl  = mem[whi];
  wire [23:0] fsum = {1'b0, wj} + {1'b0, mm_prod};        // fwd: w[j]+t
  wire        fsub = fsum >= {1'b0, Q};
  wire [22:0] fsum_c = fsum[22:0] - Q;
  wire [23:0] fdif = {1'b0, wj} - {1'b0, mm_prod};        // fwd: w[j]-t
  wire [22:0] fdif_c = fdif[22:0] + Q;
  wire [22:0] fwd_lo = fsub   ? fsum_c : fsum[22:0];
  wire [22:0] fwd_hi = fdif[23] ? fdif_c : fdif[22:0];
  wire [23:0] isum  = {1'b0, wj} + {1'b0, wjl};           // inv: t+w[j+len]
  wire        isub  = isum >= {1'b0, Q};
  wire [22:0] isum_c = isum[22:0] - Q;
  wire [22:0] inv_lo = isub ? isum_c : isum[22:0];

  // --------------------------------------------------------- memory writes
  always @(posedge clk) begin
    if (rst_n) begin
      if (state == S_LOAD && in_valid) begin
        mem[icnt] <= coeff_in;
      end else if (mm_ov) begin
        if (mode_scale) begin
          mem[waddr] <= mm_prod;               // scale: mem[i] *= f_inv
        end else if (!mode_inv) begin
          mem[waddr] <= fwd_lo;                // fwd: w[j]   = w[j]+t
          mem[whi]   <= fwd_hi;                // fwd: w[j+len] = w[j]-t
        end else begin
          mem[waddr] <= inv_lo;                // inv: w[j] = t+w[j+len]
          mem[whi]   <= mm_prod;               // inv: w[j+len] = (t-w[j+len])*z
        end
      end
    end
  end

  // ------------------------------------------------------------- main FSM
  always @(posedge clk) begin
    if (!rst_n) begin
      state      <= S_IDLE;
      busy       <= 1'b0;
      done       <= 1'b0;
      out_valid  <= 1'b0;
      out_last   <= 1'b0;
      coeff_out  <= 23'd0;
      icnt       <= 8'd0;
      ocnt       <= 8'd0;
      bf         <= 7'd0;
      lnl        <= 3'd7;
      mcnt       <= 8'd1;
      dcnt       <= 4'd0;
      gcnt       <= 4'd0;
      scnt       <= 8'd0;
      mode_inv   <= 1'b0;
      mode_scale <= 1'b0;
      for (i = 0; i < 5; i = i + 1)
        addr_pipe[i] <= 8'd0;
    end else begin
      done <= 1'b0;
      // address delay line: shift every cycle, load on issue
      for (i = 4; i > 0; i = i - 1)
        addr_pipe[i] <= addr_pipe[i - 1];
      if (mm_valid_w)
        addr_pipe[0] <= iss_sc ? scnt : a_lo;

      case (state)
        S_IDLE: begin
          out_valid <= 1'b0;
          out_last  <= 1'b0;
          if (start) begin
            busy       <= 1'b1;
            mode_inv   <= inverse;
            mode_scale <= 1'b0;
            icnt       <= 8'd0;
            state      <= S_LOAD;
          end
        end

        S_LOAD: begin
          if (in_valid) begin
            icnt <= icnt + 8'd1;
            if (in_last) begin
              // initialise the butterfly engine for this direction
              bf         <= 7'd0;
              lnl        <= mode_inv ? 3'd0 : 3'd7;
              mcnt       <= mode_inv ? 8'd0 : 8'd1;
              state      <= S_BFLY;
            end
          end
        end

        S_BFLY: begin
          if (gcnt != 4'd0) begin
            // waiting for in-flight writebacks (ln < 6 stages only)
            gcnt <= gcnt - 4'd1;
          end else begin
            // issue cycle (operand via comb. mm_a/mm_b)
            if (bnd)
              mcnt <= mode_inv ? (mcnt - 8'd1) : (mcnt + 8'd1);
            gcnt <= (lnv < 8'd6) ? 4'd5 : 4'd0;
            if (bf == 7'd127) begin
              state <= S_DRAIN;
              dcnt  <= 4'd0;
              bf    <= 7'd0;
              gcnt  <= 4'd0;
            end else begin
              bf <= bf + 7'd1;
            end
          end
        end

        S_DRAIN: begin
          // let the modmul pipeline empty and all stage writes commit
          if (dcnt == 4'd7) begin
            dcnt <= 4'd0;
            if (mode_inv ? (lnl == 3'd7) : (lnl == 3'd0)) begin
              if (mode_inv) begin
                mode_scale <= 1'b1;
                scnt       <= 8'd0;
                state      <= S_SCALE;
              end else begin
                ocnt <= 8'd0;
                state <= S_OUT;
              end
            end else begin
              lnl   <= mode_inv ? (lnl + 3'd1) : (lnl - 3'd1);
              state <= S_BFLY;
            end
          end else begin
            dcnt <= dcnt + 4'd1;
          end
        end

        S_SCALE: begin
          // forward INTT epilogue: multiply every coefficient by f_inv
          if (scnt == 8'd255) begin
            state <= S_SDRAIN;
            dcnt  <= 4'd0;
          end else begin
            scnt <= scnt + 8'd1;
          end
        end

        S_SDRAIN: begin
          if (dcnt == 4'd7) begin
            ocnt <= 8'd0;
            state <= S_OUT;
          end else begin
            dcnt <= dcnt + 4'd1;
          end
        end

        S_OUT: begin
          coeff_out <= mem[ocnt];
          out_valid <= 1'b1;
          out_last  <= (ocnt == 8'd255);
          if (ocnt == 8'd255) begin
            ocnt  <= 8'd0;
            state <= S_FIN;
          end else begin
            ocnt <= ocnt + 8'd1;
          end
        end

        S_FIN: begin
          done      <= 1'b1;
          busy      <= 1'b0;
          out_valid <= 1'b0;
          out_last  <= 1'b0;
          state     <= S_IDLE;
        end

        default: begin
          state <= S_IDLE;
        end
      endcase
    end
  end

endmodule
