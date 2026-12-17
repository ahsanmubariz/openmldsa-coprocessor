// SPDX-License-Identifier: Apache-2.0
// keccak.v — folded Keccak-f[1600] core with SHAKE128/SHAKE256 sponge
// (FIPS 202): one Keccak-f round per cycle, 24 rounds per permutation.
//
// Interpretation notes (per docs/block_contracts.md section 1):
//  - Standard Keccak sponge. SHAKE domain separator is 0x1F per FIPS 202
//    (XOF suffix 1111), not the 0x06 mentioned in the block contract (that
//    is the SHA-3 suffix); the ACVP-validated vectors confirm 0x1F.
//  - msg bytes are XORed into the state rate-aligned as they arrive; a
//    full-rate block triggers a permutation. There is no back-pressure
//    signal on the input stream: the source must only present msg_valid
//    while phase == S_ABSORB (internal FSM state, observable hierarchically).
//  - msg_last always accompanies the final message byte; a zero-length
//    message is a single cycle with msg_last=1 and msg_valid=0.
//  - On msg_last, padding is applied in a dedicated cycle (0x1F at the
//    buffer position, 0x80 at rate-1; both coincide -> 0x9F), then the
//    final permutation runs and squeezing emits out_bytes bytes, one per
//    cycle, re-permuting every rate bytes.
//  - done is a single-cycle pulse one cycle AFTER the last out_byte;
//    busy is high from start until that done pulse.

module keccak (
  input  wire        clk,
  input  wire        rst_n,
  input  wire        start,        // 1-cycle pulse; latches mode/out_bytes
  input  wire        shake128,     // 1: SHAKE128 (rate 168 B), 0: SHAKE256 (rate 136 B)
  input  wire [31:0] out_bytes,    // bytes to squeeze, 1..2^32-1 (tests use <= 8400)
  // message absorb stream (bytes arrive after start, in order)
  input  wire [7:0]  msg_byte,
  input  wire        msg_valid,
  input  wire        msg_last,     // ends message; Keccak padding (0x06..0x80) applied
  // squeeze stream
  output reg  [7:0]  out_byte,
  output reg         out_valid,
  output reg         busy,
  output reg         done,         // 1-cycle pulse after the last out_byte
  // Source-side feed permission. The contract requires msg_valid to be
  // presented only while phase == S_ABSORB; a source with a registered
  // feed (byte appears one cycle after its decision edge) needs a
  // NEXT-cycle guarantee, so absorb_ok asserts only when a byte pushed
  // now will be absorbed without the block leaving S_ABSORB — i.e. the
  // byte currently presented (if any) is neither the rate-boundary byte
  // nor the msg_last byte.
  output wire        absorb_ok
);

  // ------------------------------------------------------------------
  // FSM states
  // ------------------------------------------------------------------
  localparam [2:0] S_IDLE  = 3'd0;
  localparam [2:0] S_ABSORB = 3'd1; // accepting msg bytes
  localparam [2:0] S_PAD   = 3'd2; // apply 0x1F/0x80 padding (1 cycle)
  localparam [2:0] S_PERM  = 3'd3; // 24 rounds, one per cycle
  localparam [2:0] S_SQ    = 3'd4; // emitting squeezed bytes
  localparam [2:0] S_FIN   = 3'd5; // emit done pulse

  // post-permutation destinations
  localparam [1:0] PP_ABS = 2'd0; // back to absorb (full mid-message block)
  localparam [1:0] PP_PAD = 2'd1; // full block + msg_last -> pad new block
  localparam [1:0] PP_SQ  = 2'd2; // squeeze (padding permute done / refill)

  // ------------------------------------------------------------------
  // State and control registers
  // ------------------------------------------------------------------
  reg [63:0] st [0:24];      // Keccak state, lane index = x + 5*y
  reg [2:0]  phase;
  reg [1:0]  post_perm;      // where to go when S_PERM finishes
  reg [4:0]  rounds;         // 0..23
  reg [7:0]  bc;             // byte position within current rate block
  reg [31:0] rem;            // remaining squeeze bytes
  reg        shake_l;        // latched mode

  // rate helpers (rate is always a multiple of 8, rate-1 ends a lane)
  wire [7:0] rate_w    = shake_l ? 8'd168 : 8'd136;
  wire [7:0] rate_m1   = rate_w - 8'd1;

  // See absorb_ok port description: safe for registered-feed sources.
  assign absorb_ok = (phase == S_ABSORB) &&
                     !(msg_valid && (msg_last || (bc == rate_m1)));
  wire [4:0] pad_lane  = rate_w[7:3] - 5'd1;     // lane holding byte rate-1
  wire [5:0] bc_sh     = {bc[2:0], 3'b000};      // byte shift inside lane
  wire [63:0] msg_ext  = {56'd0, msg_byte};

  // ------------------------------------------------------------------
  // Keccak-f[1600] round constants (FIPS 202)
  // ------------------------------------------------------------------
  function [63:0] rc_of;
    input [4:0] r;
    begin
      case (r)
        5'd0:  rc_of = 64'h0000000000000001;
        5'd1:  rc_of = 64'h0000000000008082;
        5'd2:  rc_of = 64'h800000000000808A;
        5'd3:  rc_of = 64'h8000000080008000;
        5'd4:  rc_of = 64'h000000000000808B;
        5'd5:  rc_of = 64'h0000000080000001;
        5'd6:  rc_of = 64'h8000000080008081;
        5'd7:  rc_of = 64'h8000000000008009;
        5'd8:  rc_of = 64'h000000000000008A;
        5'd9:  rc_of = 64'h0000000000000088;
        5'd10: rc_of = 64'h0000000080008009;
        5'd11: rc_of = 64'h000000008000000A;
        5'd12: rc_of = 64'h000000008000808B;
        5'd13: rc_of = 64'h800000000000008B;
        5'd14: rc_of = 64'h8000000000008089;
        5'd15: rc_of = 64'h8000000000008003;
        5'd16: rc_of = 64'h8000000000008002;
        5'd17: rc_of = 64'h8000000000000080;
        5'd18: rc_of = 64'h000000000000800A;
        5'd19: rc_of = 64'h800000008000000A;
        5'd20: rc_of = 64'h8000000080008081;
        5'd21: rc_of = 64'h8000000000008080;
        5'd22: rc_of = 64'h0000000080000001;
        default: rc_of = 64'h8000000080008008; // 23
      endcase
    end
  endfunction

  // rho offsets r[x][y], source lane index i = x + 5*y
  function [5:0] rho_of;
    input [4:0] i;
    begin
      case (i)
        5'd0:  rho_of = 6'd0;
        5'd1:  rho_of = 6'd1;
        5'd2:  rho_of = 6'd62;
        5'd3:  rho_of = 6'd28;
        5'd4:  rho_of = 6'd27;
        5'd5:  rho_of = 6'd36;
        5'd6:  rho_of = 6'd44;
        5'd7:  rho_of = 6'd6;
        5'd8:  rho_of = 6'd55;
        5'd9:  rho_of = 6'd20;
        5'd10: rho_of = 6'd3;
        5'd11: rho_of = 6'd10;
        5'd12: rho_of = 6'd43;
        5'd13: rho_of = 6'd25;
        5'd14: rho_of = 6'd39;
        5'd15: rho_of = 6'd41;
        5'd16: rho_of = 6'd45;
        5'd17: rho_of = 6'd15;
        5'd18: rho_of = 6'd21;
        5'd19: rho_of = 6'd8;
        5'd20: rho_of = 6'd18;
        5'd21: rho_of = 6'd2;
        5'd22: rho_of = 6'd61;
        5'd23: rho_of = 6'd56;  // r[x=3][y=4] = 56 (FIPS 202 / tiny_sha3)
        default: rho_of = 6'd14; // 24
      endcase
    end
  endfunction

  // rho-pi permutation: source lane i maps to target lane B[y][(2x+3y)%5]
  function [4:0] perm_of;
    input [4:0] i;
    begin
      case (i)
        5'd0:  perm_of = 5'd0;
        5'd1:  perm_of = 5'd10;
        5'd2:  perm_of = 5'd20;
        5'd3:  perm_of = 5'd5;
        5'd4:  perm_of = 5'd15;
        5'd5:  perm_of = 5'd16;
        5'd6:  perm_of = 5'd1;
        5'd7:  perm_of = 5'd11;
        5'd8:  perm_of = 5'd21;
        5'd9:  perm_of = 5'd6;
        5'd10: perm_of = 5'd7;
        5'd11: perm_of = 5'd17;
        5'd12: perm_of = 5'd2;
        5'd13: perm_of = 5'd12;
        5'd14: perm_of = 5'd22;
        5'd15: perm_of = 5'd23;
        5'd16: perm_of = 5'd8;
        5'd17: perm_of = 5'd18;
        5'd18: perm_of = 5'd3;
        5'd19: perm_of = 5'd13;
        5'd20: perm_of = 5'd14;
        5'd21: perm_of = 5'd24;
        5'd22: perm_of = 5'd9;
        5'd23: perm_of = 5'd19;
        default: perm_of = 5'd4; // 24
      endcase
    end
  endfunction

  function [63:0] rotl64;
    input [63:0] x;
    input [5:0]  n;
    begin
      if (n == 6'd0)
        rotl64 = x;
      else
        rotl64 = (x << n) | (x >> (7'd64 - {1'b0, n}));
    end
  endfunction

  // ------------------------------------------------------------------
  // Combinational round: theta / rho-pi / chi / iota for `rounds`
  // ------------------------------------------------------------------
  reg [63:0] c  [0:4];
  reg [63:0] d  [0:4];
  reg [63:0] tt [0:24];
  reg [63:0] bb [0:24];
  reg [63:0] nx [0:24];
  integer j;

  always @(*) begin : round_blk
    // theta
    for (j = 0; j < 5; j = j + 1)
      c[j] = st[j] ^ st[j+5] ^ st[j+10] ^ st[j+15] ^ st[j+20];
    for (j = 0; j < 5; j = j + 1)
      d[j] = c[(j == 0) ? 4 : (j - 1)] ^ rotl64(c[(j == 4) ? 0 : (j + 1)], 1);
    for (j = 0; j < 25; j = j + 1)
      tt[j] = st[j] ^ d[j % 5];
    // rho-pi
    for (j = 0; j < 25; j = j + 1)
      bb[perm_of(j[4:0])] = rotl64(tt[j[4:0]], rho_of(j[4:0]));
    // chi (neighbors within the same row y: x+1, x+2 mod 5)
    for (j = 0; j < 25; j = j + 1) begin
      case (j % 5)
        0, 1, 2: nx[j] = bb[j] ^ (~bb[j+1] & bb[j+2]);
        3:       nx[j] = bb[j] ^ (~bb[j+1] & bb[j-3]);
        default: nx[j] = bb[j] ^ (~bb[j-4] & bb[j-3]); // x == 4
      endcase
    end
    // iota
    nx[0] = nx[0] ^ rc_of(rounds);
  end

  // ------------------------------------------------------------------
  // Sequential control
  // ------------------------------------------------------------------
  always @(posedge clk) begin : seq_blk
    if (!rst_n) begin
      for (j = 0; j < 25; j = j + 1)
        st[j] <= 64'd0;
      phase     <= S_IDLE;
      post_perm <= PP_ABS;
      rounds    <= 5'd0;
      bc        <= 8'd0;
      rem       <= 32'd0;
      shake_l   <= 1'b0;
      busy      <= 1'b0;
      done      <= 1'b0;
      out_valid <= 1'b0;
      out_byte  <= 8'd0;
    end else begin
      done      <= 1'b0;
      out_valid <= 1'b0;
      case (phase)
        S_IDLE: begin
          busy <= 1'b0;
          if (start) begin
            busy      <= 1'b1;
            shake_l   <= shake128;
            rem       <= out_bytes;
            bc        <= 8'd0;
            rounds    <= 5'd0;
            post_perm <= PP_ABS;
            for (j = 0; j < 25; j = j + 1)
              st[j] <= 64'd0;
            phase <= S_ABSORB;
          end
        end

        S_ABSORB: begin
          if (!msg_valid && msg_last) begin
            // zero-length message: msg_last without a byte pads the
            // (empty) current block at position bc
            phase <= S_PAD;
          end else if (msg_valid) begin
            st[bc[7:3]] <= st[bc[7:3]] ^ (msg_ext << bc_sh);
            if (msg_last) begin
              if (bc == rate_m1) begin
                // last byte filled the block: permute, then pad a fresh block
                post_perm <= PP_PAD;
                rounds    <= 5'd0;
                phase     <= S_PERM;
              end else begin
                bc    <= bc + 8'd1;
                phase <= S_PAD;
              end
            end else if (bc == rate_m1) begin
              // full block mid-message: permute, keep absorbing
              post_perm <= PP_ABS;
              rounds    <= 5'd0;
              phase     <= S_PERM;
            end else begin
              bc <= bc + 8'd1;
            end
          end
        end

        S_PAD: begin
          // SHAKE domain separator is 0x1F per FIPS 202 (XOF suffix 1111,
          // byte form M||0x1F||0x00..||0x80) — NOT 0x06 (that is the SHA-3
          // fixed-length hash suffix). Vectors/ACVP confirm 0x1F.
          if (bc[7:3] == pad_lane) begin
            // 0x1F and 0x80 land in the same lane (may be same byte -> 0x9F)
            st[bc[7:3]] <= st[bc[7:3]] ^ (64'h1F << bc_sh) ^ (64'h80 << 56);
          end else begin
            st[bc[7:3]]     <= st[bc[7:3]] ^ (64'h1F << bc_sh);
            st[pad_lane]    <= st[pad_lane] ^ (64'h80 << 56);
          end
          post_perm <= PP_SQ;
          rounds    <= 5'd0;
          phase     <= S_PERM;
        end

        S_PERM: begin
          for (j = 0; j < 25; j = j + 1)
            st[j] <= nx[j];
          if (rounds == 5'd23) begin
            rounds <= 5'd0;
            bc     <= 8'd0;
            case (post_perm)
              PP_ABS: phase <= S_ABSORB;
              PP_PAD: phase <= S_PAD;
              default: phase <= S_SQ;
            endcase
          end else begin
            rounds <= rounds + 5'd1;
          end
        end

        S_SQ: begin
          out_valid <= 1'b1;
          out_byte  <= st[bc[7:3]][bc_sh +: 8];
          if (rem == 32'd1) begin
            rem   <= 32'd0;
            phase <= S_FIN;
          end else begin
            rem <= rem - 32'd1;
            if (bc == rate_m1) begin
              // block exhausted: permute, then continue squeezing
              post_perm <= PP_SQ;
              rounds    <= 5'd0;
              phase     <= S_PERM;
            end else begin
              bc <= bc + 8'd1;
            end
          end
        end

        S_FIN: begin
          done  <= 1'b1;
          busy  <= 1'b0;  // busy stays high until the done pulse
          phase <= S_IDLE;
        end

        default: begin
          phase <= S_IDLE;
        end
      endcase
    end
  end

endmodule
