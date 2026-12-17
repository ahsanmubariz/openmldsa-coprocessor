// SPDX-License-Identifier: Apache-2.0
// mldsa_keygen_top: ML-DSA (FIPS 204) KeyGen datapath + control FSM (v1).
//
// Implements FIPS 204 Algorithm 6 (KeyGen_internal); golden oracle is
// model/mldsa_ref.py keygen_internal():
//   exp  = SHAKE256(xi || k || l, 128) -> rho (32B), rho' (64B), K (32B)
//   A_hat = ExpandA(rho)                    (SHAKE128 + RejNTT, Alg 30/32)
//   (s1, s2) = ExpandS(rho')                (SHAKE256 + RejBnd, Alg 31/33)
//   t_hat = A_hat * NTT(s1)                 (matrix-vector, Alg 48)
//   t     = INTT(t_hat) + s2                (Alg 42)
//   (t1, t0) = Power2Round(t, 13)           (Alg 35)
//   pk = rho || SimpleBitPack(t1_i, 1023)   (Alg 16/22)
//   tr = SHAKE256(pk, 64)
//   sk = rho || K || tr || BitPack(s1_i, eta, eta) || BitPack(s2_i)
//                          || BitPack(t0_i, 4095, 4096)   (Alg 17/23)
//
// v1 notes (house style = mldsa_verify_top.v, docs/adr/ADR-0002):
//  - Single shared keccak/ntt/pointwise/packunpack, time-multiplexed by the
//    master FSM; register-file storage (BRAM migration via mem_wrap is M4).
//  - ExpandA is stored in full (a_mem); the matrix-vector product runs
//    row-by-row: MUL into acc/prod, the final ADD of each row lands in
//    thatch_mem (t_hat row), then INTT + s2 -> t_mem.
//  - Output streams (pk first, then sk) are registered valid/ready sources
//    that hold a byte until accepted; `done` pulses after the sk stream.
//  - Unit `done` pulses are latched into *_seen flags (1-cycle pulse safety).
//  - Keccak byte feeds are gated by absorb_ok (rate-boundary permutations
//    drop msg_valid; see keccak.v header).
//  - Reset policy (ADR-0002): control state + stream handshakes reset;
//    config regs (k_r/l_r/...) load-on-use at start; datapath memories are
//    loaded before first read (intentionally unreset, like ntt.v).

`ifndef MLDSA_KEYGEN_TOP_V
`define MLDSA_KEYGEN_TOP_V

module mldsa_keygen_top #(
    parameter integer MAX_PK  = 2592,  // 32 + 8*320
    parameter integer MAX_SK  = 4896,  // 128 + 15*96 + 8*416 (worst set)
    parameter integer A_POLYS = 56,    // k*l max (8*7)
    parameter integer P_POLYS = 8      // k max
) (
    input  wire        clk,
    input  wire        rst_n,          // synchronous, active-low
    input  wire        start,          // 1-cycle pulse
    input  wire [1:0]  ps_sel,         // 0: -44, 1: -65, 2: -87
    // seed stream xi (32 bytes)
    input  wire [7:0]  seed_byte,
    input  wire        seed_valid,
    output wire        seed_ready,
    input  wire        seed_last,      // qualifies the final seed_valid cycle
    // public-key output stream: 32 + 320*k bytes
    output reg  [7:0]  pk_byte,
    output reg         pk_valid,
    output reg         pk_last,        // with the final pk byte
    input  wire        pk_ready,
    // secret-key output stream: 128 + (l+k)*sbytes + k*416 bytes
    output reg  [7:0]  sk_byte,
    output reg         sk_valid,
    output reg         sk_last,        // with the final sk byte
    input  wire        sk_ready,
    // results
    output reg         done,           // 1-cycle pulse: both streams emitted
    output reg  [31:0] cycles
`ifdef OPENMLODSA_DEBUG
    ,
    output wire [5:0]  dbg_state
`endif
);

    // ------------------------------------------------------------ constants
    localparam [22:0] Q = 23'd8380417;

    // --------------------------------------------- latched parameters
    // (loaded on start before first use; documented per ADR-0002 reset
    //  policy: config regs load-on-use)
    reg [3:0]  k_r, l_r;
    reg        eta4_r;
    reg [9:0]  sbytes_r;     // bytes per s polynomial: 96 (eta=2) / 128 (eta=4)
    reg [15:0] pklen_r;
    reg [15:0] sklen_r;
    reg [7:0]  kb_r, lb_r;   // k, l bytes for the exp seed (Alg 6 step 1)

    always @(posedge clk) begin
        if (start) begin
            case (ps_sel)
                2'd0: begin k_r <= 4'd4; l_r <= 4'd4; eta4_r <= 1'b0;
                            sbytes_r <= 10'd96;  pklen_r <= 16'd1312;
                            sklen_r <= 16'd2560; kb_r <= 8'd4; lb_r <= 8'd4; end
                2'd1: begin k_r <= 4'd6; l_r <= 4'd5; eta4_r <= 1'b1;
                            sbytes_r <= 10'd128; pklen_r <= 16'd1952;
                            sklen_r <= 16'd4032; kb_r <= 8'd6; lb_r <= 8'd5; end
                default: begin k_r <= 4'd8; l_r <= 4'd7; eta4_r <= 1'b0;
                            sbytes_r <= 10'd96;  pklen_r <= 16'd2592;
                            sklen_r <= 16'd4896; kb_r <= 8'd8; lb_r <= 8'd7; end
            endcase
        end
    end

    wire [3:0] eta_r = eta4_r ? 4'd4 : 4'd2;

    // ------------------------------------------------------------- storage
    reg [7:0]   xi_buf   [0:31];
    reg [7:0]   pk_buf   [0:MAX_PK-1];
    reg [7:0]   sk_buf   [0:MAX_SK-1];
    reg [255:0] rho_r;
    reg [511:0] rhop_r;
    reg [255:0] K_r;
    reg [511:0] tr_r;
    reg [22:0]  a_mem    [0:A_POLYS*256-1];   // A_hat, row-major (r*l + s)
    reg [7:0]   s1_mem   [0:P_POLYS*256-1];   // signed [-eta, eta]
    reg [7:0]   s2_mem   [0:P_POLYS*256-1];   // signed [-eta, eta]
    reg [22:0]  s1hat_mem[0:P_POLYS*256-1];   // NTT(s1), residues [0, q)
    reg [22:0]  thatch_mem[0:P_POLYS*256-1];  // t_hat rows (NTT domain)
    reg [22:0]  t_mem    [0:P_POLYS*256-1];   // standard domain, residues
    reg [9:0]   t1_mem   [0:P_POLYS*256-1];   // [0, 1023]
    reg [22:0]  t0_mem   [0:P_POLYS*256-1];   // signed [-4095, 4096]
    reg [22:0]  acc_mem  [0:255];
    reg [22:0]  prod_mem [0:255];

    // --------------------------------------------------------- keccak inst
    wire        k_done, k_out_valid;
    wire [7:0]  k_out_byte;
    wire        k_absorb_ok;
    reg         k_start;
    reg         k_shake128;
    reg [31:0]  k_out_bytes;
    reg [7:0]   k_msg_byte;
    reg         k_msg_valid, k_msg_last;

    // Some block pins (busy/last flags) are intentionally unconnected at the
    // top level; the FSM drives/polls via done pulses only.
    /* verilator lint_off PINCONNECTEMPTY */
    keccak u_keccak (
        .clk(clk), .rst_n(rst_n), .start(k_start), .shake128(k_shake128),
        .out_bytes(k_out_bytes),
        .msg_byte(k_msg_byte), .msg_valid(k_msg_valid), .msg_last(k_msg_last),
        .out_byte(k_out_byte), .out_valid(k_out_valid),
        .busy(), .done(k_done), .absorb_ok(k_absorb_ok)
    );

    // ------------------------------------------------------ keccak -> FIFO
    // DEPTH 512 (>= 2*168 + margin): the Keccak emits a full rate burst
    // between permutes while rejbnd consumes ~1 B / 2-3 cycles.
    wire        fifo_pop_ready, fifo_empty;
    reg         fifo_push_valid;
    reg [7:0]   fifo_push_data;   // registered WITH push_valid (see default)
    wire        fifo_pop_en;
    wire [7:0]  fifo_pop_data;

    stream_fifo #(.DW(8), .DEPTH(512), .AW(9)) u_fifo (
        .clk(clk), .rst_n(rst_n),
        .push_valid(fifo_push_valid), .push_data(fifo_push_data),
        .pop_ready(fifo_pop_ready), .pop_data(fifo_pop_data),
        .pop_en(fifo_pop_en), .empty(fifo_empty), .level()
    );

    // --------------------------------------------------------- NTT instance
    wire        n_done, n_out_valid;
    wire [22:0] n_out_coeff;
    reg         n_start, n_inverse;
    reg         n_in_valid, n_in_last;
    reg [7:0]   n_src;      // 0: s1_mem (signed), 1: thatch_mem (residues)
    reg [10:0]  n_base;
    reg [22:0]  n_in_coeff;
    reg [8:0]   nt;

    ntt u_ntt (
        .clk(clk), .rst_n(rst_n), .start(n_start), .inverse(n_inverse),
        .coeff_in(n_in_coeff), .in_valid(n_in_valid), .in_last(n_in_last),
        .coeff_out(n_out_coeff), .out_valid(n_out_valid), .out_last(),
        .busy(), .done(n_done)
    );

    // --------------------------------------------------- pointwise instance
    wire        pw_done, pw_out_valid;
    wire [22:0] pw_r_out, pw_r0_out;
    reg         pw_start;
    reg [3:0]   pw_op;
    wire [22:0] pw_a, pw_b;
    reg         pw_in_valid, pw_in_last;
    reg [2:0]   a_sel, b_sel, dst_sel;
    reg [8:0]   pt;
    reg [22:0]  pw_a_mux, pw_b_mux;

    pointwise u_pw (
        .clk(clk), .rst_n(rst_n), .start(pw_start), .op(pw_op),
        .gamma2_sel(18'd0), .a(pw_a), .b(pw_b),
        .in_valid(pw_in_valid), .in_last(pw_in_last),
        .r_out(pw_r_out), .r0_out(pw_r0_out), .h_out(),
        .out_valid(pw_out_valid), .busy(), .done(pw_done)
    );

    // ------------------------------------------------- packunpack instance
    wire        pu_done;
    wire [7:0]  pu_byte_out;
    wire        pu_byte_valid;
    reg         pu_start;
    reg [2:0]   pu_op;
    reg [19:0]  pu_pa, pu_pb;
    reg [22:0]  pu_coeff_in;
    reg         pu_coeff_valid_in;
    reg         pu_in_last;

    packunpack u_pu (
        .clk(clk), .rst_n(rst_n), .start(pu_start), .op(pu_op),
        .coeff_in(pu_coeff_in), .coeff_valid(pu_coeff_valid_in),
        .byte_in(8'd0), .byte_valid(1'b0),
        .in_last(pu_in_last), .p_a(pu_pa), .p_b(pu_pb),
        .byte_out(pu_byte_out), .out_byte_valid(pu_byte_valid),
        .coeff_out(), .out_coeff_valid(),
        .out_last(), .err(), .busy(), .done(pu_done)
    );

    // ------------------------------------------------------- sampler insts
    wire        rn_done, rn_byte_ready, rn_coeff_valid;
    wire [22:0] rn_coeff;
    reg         rn_start;
    wire        rb_done, rb_byte_ready, rb_coeff_valid;
    wire [7:0]  rb_coeff;
    reg         rb_start;
    reg         sampler_sel;   // 0: rejntt (ExpandA), 1: rejbnd (ExpandS)
    wire        byte_ready_m = sampler_sel ? rb_byte_ready : rn_byte_ready;
    reg         drain_en;

    sampler_rejntt u_rejntt (
        .clk(clk), .rst_n(rst_n), .start(rn_start),
        .byte_in(fifo_pop_data), .byte_valid(fifo_pop_ready),
        .byte_ready(rn_byte_ready),
        .coeff_out(rn_coeff), .coeff_valid(rn_coeff_valid),
        .coeff_last(), .busy(), .done(rn_done)
    );

    sampler_rejbnd u_rejbnd (
        .clk(clk), .rst_n(rst_n), .start(rb_start), .eta4(eta4_r),
        .byte_in(fifo_pop_data), .byte_valid(fifo_pop_ready),
        .byte_ready(rb_byte_ready),
        .coeff_out(rb_coeff), .coeff_valid(rb_coeff_valid),
        .coeff_last(), .busy(), .done(rb_done)
    );
    /* verilator lint_on PINCONNECTEMPTY */

    assign fifo_pop_en = drain_en ? fifo_pop_ready
                                  : (byte_ready_m && fifo_pop_ready);

    // ------------------------------------------------------ operand muxes
    always @(*) begin
        case (a_sel)
            3'd0:   pw_a_mux = a_mem[b_a[13:0]   + {6'b0, pt[7:0]}];
            3'd1:   pw_a_mux = acc_mem[pt[7:0]];
            default: pw_a_mux = t_mem[b_t[10:0]  + {3'b0, pt[7:0]}];
        endcase
        case (b_sel)
            3'd0:   pw_b_mux = s1hat_mem[b_s[10:0] + {3'b0, pt[7:0]}];
            3'd1:   pw_b_mux = prod_mem[pt[7:0]];
            default: pw_b_mux = 23'd0;
        endcase
    end
    assign pw_a = pw_a_mux;
    assign pw_b = pw_b_mux;

    // NTT feed: s1 coefficients are signed [-eta, eta]. Negatives must map
    // to q + c, NOT the 23-bit two's complement 2^23 + c: fixed-width logic
    // wraps at 2^23 == 8191 (mod q), so plain sign extension would be off
    // by 8191 per negative coeff (same family as the neg-zeta pitfall).
    // |c| for a negative 8-bit value is 128 - c[6:0], so q + c = q - |c|.
    // Thatch rows are plain residues. Pipelined one cycle so the registered
    // n_in_valid/n_in_last stay aligned with the coefficient (verify_top
    // pattern: the combinational feed would run one index ahead).
    wire [7:0]  n_s1v  = s1_mem[n_base[10:0] + {2'b0, nt}];
    reg [22:0]  n_feed;
    always @(*) begin
        case (n_src)
            8'd0: n_feed = n_s1v[7] ? (Q - {15'd0, (8'd128 - n_s1v[6:0])})
                                    : {15'd0, n_s1v};
            default: n_feed = thatch_mem[n_base[10:0] + {2'b0, nt}];
        endcase
    end
    always @(posedge clk) n_in_coeff <= n_feed;

    // INTT output + s2: sum in [0, 2q), one conditional subtract corrects.
    // isum < 2q <= 2^24 so the corrected value fits in 23 bits (bit 23 is
    // always 0; declared 23-bit to keep lint quiet about the unused MSB).
    // s2 negatives map to q + c the same way as the NTT feed above.
    wire [7:0]   s2c     = s2_mem[n_base[10:0] + {2'b0, oc[8:0]}];
    wire [22:0]  s2e     = s2c[7] ? (Q - {15'd0, (8'd128 - s2c[6:0])})
                                  : {15'd0, s2c};
    wire [23:0]  isum24  = {1'b0, n_out_coeff} + {1'b0, s2e};
    wire [22:0]  icorr24 = (isum24 >= {1'b0, Q}) ? (isum24[22:0] - Q)
                                                 : isum24[22:0];
    wire [22:0]  t_corr  = icorr24;

    // ------------------------------------------------------ derived widths
    wire [6:0]  rs_end = k_r * l_r;          // k*l <= 56
    // ExpandS s2 seed index: r = l + lp (Alg 33: s2 polys follow s1)
    wire [7:0]  s2idx  = {4'b0, lp[3:0]} + {4'b0, l_r};

    // ------------------------------------------------------ stream readiness
    assign seed_ready = (state_r == S_SEED);

    // =========================================================================
    // Master FSM
    // =========================================================================
    localparam [4:0] S_IDLE = 5'd0,
                     S_SEED = 5'd1,
                     S_EXP  = 5'd2,
                     S_S1   = 5'd3,
                     S_S2   = 5'd4,
                     S_S1N  = 5'd5,
                     S_A    = 5'd6,
                     S_MV   = 5'd7,
                     S_INTT = 5'd8,
                     S_P2R  = 5'd9,
                     S_PKb  = 5'd10,
                     S_TR   = 5'd11,
                     S_PKo  = 5'd12,
                     S_SKb  = 5'd13,
                     S_SKo  = 5'd14,
                     S_FIN  = 5'd15;

    localparam [1:0] MV_MUL = 2'd0, MV_ADD = 2'd1;
    localparam [2:0] A_AMEM = 3'd0, A_ACC = 3'd1, A_TMEM = 3'd2;
    localparam [2:0] B_S1H = 3'd0, B_PROD = 3'd1, B_ZERO = 3'd2;
    localparam [2:0] D_ACC = 3'd0, D_PROD = 3'd1, D_THATCH = 3'd2;

    reg [4:0]  state_r;
    reg [2:0]  ph_r;
    reg [1:0]  mv_step;
    reg [6:0]  lp, rs_cnt, ec, tc;
    reg [3:0]  s_cnt, r_cnt;
    reg [5:0]  xi_cnt;
    reg [9:0]  cc;
    reg [15:0] fc, b_a, b_s, b_t, b_w, b_t1, b_pk, b_sk, b_src, pk_oc, sk_oc;
    reg [10:0] b_sm, b_th;
    reg [9:0]  sec_len_r;
    reg [8:0]  oc;
    reg [1:0]  src_sel;     // sk pack source: 0 s1, 1 s2, 2 t0
    reg        pk_gh, sk_gh;   // output byte held, awaiting ready

    // done-seen latches (1-cycle pulses never missed)
    reg k_seen, n_seen, pw_seen, pu_seen, rn_seen, rb_seen;

`ifdef OPENMLODSA_DEBUG
    reg [5:0] dbg_state_r;
    assign dbg_state = dbg_state_r;

    // One-shot datapath dump at S_PKb entry (t_hat/t1/t0/s1hat/t all final
    // by then): used to localize X sources during bring-up.
    reg dbg_dumped_r;
    always @(posedge clk) begin
        if (!rst_n) begin
            dbg_dumped_r <= 1'b0;
        end else if ((state_r == S_PKb) && (ph_r == 3'd0) && (fc == 16'd0)
                     && !dbg_dumped_r) begin
            dbg_dumped_r <= 1'b1;
            $writememh("/tmp/oml_dbg_s1hat.hex", s1hat_mem);
            $writememh("/tmp/oml_dbg_thatch.hex", thatch_mem);
            $writememh("/tmp/oml_dbg_tmem.hex", t_mem);
            $writememh("/tmp/oml_dbg_t1.hex", t1_mem);
            $writememh("/tmp/oml_dbg_t0.hex", t0_mem);
            $writememh("/tmp/oml_dbg_a.hex", a_mem);
            $writememh("/tmp/oml_dbg_s1.hex", s1_mem);
            $writememh("/tmp/oml_dbg_s2.hex", s2_mem);
        end
    end
`endif

    always @(posedge clk) begin
        if (!rst_n) begin
            state_r  <= S_IDLE;
            cycles   <= 32'd0;
            pk_valid <= 1'b0;
            pk_gh    <= 1'b0;
            sk_valid <= 1'b0;
            sk_gh    <= 1'b0;
        end else begin
            // ---------------- default: idle all unit control ----------------
            k_start          <= 1'b0;
            k_msg_valid      <= 1'b0;
            k_msg_last       <= 1'b0;
            fifo_push_valid  <= 1'b0;
            // keccak's out_valid/out_byte are aligned one-byte-per-cycle,
            // but push_valid is registered below; the data must be
            // registered on the SAME edge or the stream shifts by one byte.
            fifo_push_data   <= k_out_byte;
            drain_en         <= 1'b0;
            rn_start         <= 1'b0;
            rb_start         <= 1'b0;
            n_start          <= 1'b0;
            n_in_valid       <= 1'b0;
            n_in_last        <= 1'b0;
            pw_start         <= 1'b0;
            pw_in_valid      <= 1'b0;
            pw_in_last       <= 1'b0;
            pu_start         <= 1'b0;
            pu_coeff_valid_in<= 1'b0;
            pu_in_last       <= 1'b0;
            done             <= 1'b0;
`ifdef OPENMLODSA_DEBUG
            dbg_state_r      <= {1'b0, state_r};
`endif

            // global done-latch sets (case below may clear at op starts)
            if (k_done)  k_seen  <= 1'b1;
            if (n_done)  n_seen  <= 1'b1;
            if (pw_done) pw_seen <= 1'b1;
            if (pu_done) pu_seen <= 1'b1;
            if (rn_done) rn_seen <= 1'b1;
            if (rb_done) rb_seen <= 1'b1;

            if (state_r != S_IDLE) cycles <= cycles + 32'd1;

            case (state_r)
            // ------------------------------------------------------- idle
            S_IDLE: begin
                if (start) begin
                    state_r  <= S_SEED;
                    ph_r     <= 3'd0;
                    xi_cnt   <= 6'd0;
                    k_seen   <= 1'b0;    n_seen   <= 1'b0;
                    pw_seen  <= 1'b0;    pu_seen  <= 1'b0;
                    rn_seen  <= 1'b0;    rb_seen  <= 1'b0;
                    pk_valid <= 1'b0;    pk_last  <= 1'b0;
                    pk_gh    <= 1'b0;    pk_oc    <= 16'd0;
                    sk_valid <= 1'b0;    sk_last  <= 1'b0;
                    sk_gh    <= 1'b0;    sk_oc    <= 16'd0;
                end
            end

            // --------------------------------------- seed capture (S_SEED)
            S_SEED: begin
                if (seed_valid) begin
                    xi_buf[xi_cnt[4:0]] <= seed_byte;
                    if (seed_last || xi_cnt == 6'd31) begin
                        state_r <= S_EXP;
                        xi_cnt  <= 6'd0;
                        fc      <= 16'd0;
                        ec      <= 7'd0;
                    end else begin
                        xi_cnt <= xi_cnt + 6'd1;
                    end
                end
            end

            // ------------------- exp = SHAKE256(xi||k||l, 128) (S_EXP) -----
            S_EXP: begin
                case (ph_r)
                3'd0: begin
                    k_start     <= 1'b1;
                    k_shake128  <= 1'b0;
                    k_out_bytes <= 32'd128;
                    k_seen      <= 1'b0;
                    fc          <= 16'd0;
                    ec          <= 7'd0;
                    ph_r        <= 3'd1;
                end
                3'd1: begin                   // feed xi || k || l (34 B)
                    if (k_absorb_ok) begin
                        k_msg_valid <= 1'b1;
                        k_msg_byte  <= (fc < 16'd32)  ? xi_buf[fc[4:0]]
                                       : (fc == 16'd32 ? kb_r : lb_r);
                        k_msg_last  <= (fc == 16'd33);
                        fc <= fc + 16'd1;
                        if (fc == 16'd33) ph_r <= 3'd2;
                    end
                end
                default: begin                // collect 128 squeezed bytes
                    if (k_out_valid) begin
                        if (ec < 7'd32)
                            rho_r[8*ec[4:0] +: 8] <= k_out_byte;
                        else if (ec < 7'd96)
                            rhop_r[8*(ec - 7'd32) +: 8] <= k_out_byte;
                        else
                            K_r[8*(ec - 7'd96) +: 8] <= k_out_byte;
                        ec <= ec + 7'd1;
                    end
                    if (k_seen) begin
                        k_seen  <= 1'b0;
                        state_r <= S_S1;
                        ph_r    <= 3'd0;
                        lp      <= 7'd0;
                        b_sm    <= 11'd0;
                        fc      <= 16'd0;
                        cc      <= 10'd0;
                    end
                end
                endcase
            end

            // --------------- ExpandS s1: rho'||LE16(r) (S_S1) --------------
            // Keccak SHAKE256 ceiling 512 B: eta=4 needs ~228 B on average
            // (+30 sigma of margin); the drain discards the remainder.
            S_S1: begin
                case (ph_r)
                3'd0: begin
                    k_start     <= 1'b1;
                    k_shake128  <= 1'b0;
                    k_out_bytes <= 32'd512;
                    rb_start    <= 1'b1;
                    sampler_sel <= 1'b1;
                    k_seen      <= 1'b0;
                    rb_seen     <= 1'b0;
                    fc          <= 16'd0;
                    cc          <= 10'd0;
                    ph_r        <= 3'd1;
                end
                3'd1: begin                   // seed = rho' || LE16(r) (66 B)
                    if (k_absorb_ok) begin
                        k_msg_valid <= 1'b1;
                        k_msg_byte  <= (fc < 16'd64)  ? rhop_r[8*fc[5:0] +: 8]
                                       : (fc == 16'd64 ? {1'b0, lp[6:0]}
                                                        : 8'd0);
                        k_msg_last  <= (fc == 16'd65);
                        fc <= fc + 16'd1;
                        if (fc == 16'd65) ph_r <= 3'd2;
                    end
                end
                3'd2: begin                   // run: squeeze -> FIFO -> rejbnd
                    fifo_push_valid <= k_out_valid;
                    if (rb_coeff_valid) begin
                        s1_mem[b_sm[10:0] + {2'b0, cc[8:0]}] <= rb_coeff;
                        cc <= cc + 10'd1;
                    end
                    if (rb_seen) begin
                        rb_seen <= 1'b0;
                        ph_r    <= 3'd3;
                    end
                end
                default: begin                // drain FIFO, wait keccak done
                    drain_en        <= 1'b1;
                    fifo_push_valid <= 1'b0;
                    if (k_seen && fifo_empty) begin
                        k_seen <= 1'b0;
                        b_sm   <= b_sm + 11'd256;
                        lp     <= lp + 7'd1;
                        fc     <= 16'd0;
                        cc     <= 10'd0;
                        if (lp == {3'b0, l_r} - 7'd1) begin
                            state_r <= S_S2;
                            ph_r    <= 3'd0;
                            lp      <= 7'd0;
                            b_sm    <= 11'd0;
                        end else begin
                            ph_r <= 3'd0;
                        end
                    end
                end
                endcase
            end

            // --------------- ExpandS s2: rho'||LE16(l+r) (S_S2) ------------
            S_S2: begin
                case (ph_r)
                3'd0: begin
                    k_start     <= 1'b1;
                    k_shake128  <= 1'b0;
                    k_out_bytes <= 32'd512;
                    rb_start    <= 1'b1;
                    sampler_sel <= 1'b1;
                    k_seen      <= 1'b0;
                    rb_seen     <= 1'b0;
                    fc          <= 16'd0;
                    cc          <= 10'd0;
                    ph_r        <= 3'd1;
                end
                3'd1: begin                   // seed = rho' || LE16(l + r)
                    if (k_absorb_ok) begin
                        k_msg_valid <= 1'b1;
                        k_msg_byte  <= (fc < 16'd64)  ? rhop_r[8*fc[5:0] +: 8]
                                       : (fc == 16'd64 ? s2idx : 8'd0);
                        k_msg_last  <= (fc == 16'd65);
                        fc <= fc + 16'd1;
                        if (fc == 16'd65) ph_r <= 3'd2;
                    end
                end
                3'd2: begin
                    fifo_push_valid <= k_out_valid;
                    if (rb_coeff_valid) begin
                        s2_mem[b_sm[10:0] + {2'b0, cc[8:0]}] <= rb_coeff;
                        cc <= cc + 10'd1;
                    end
                    if (rb_seen) begin
                        rb_seen <= 1'b0;
                        ph_r    <= 3'd3;
                    end
                end
                default: begin                // drain FIFO, wait keccak done
                    drain_en        <= 1'b1;
                    fifo_push_valid <= 1'b0;
                    if (k_seen && fifo_empty) begin
                        k_seen <= 1'b0;
                        b_sm   <= b_sm + 11'd256;
                        lp     <= lp + 7'd1;
                        fc     <= 16'd0;
                        cc     <= 10'd0;
                        if (lp == {3'b0, k_r} - 7'd1) begin
                            state_r <= S_S1N;
                            ph_r    <= 3'd0;
                            lp      <= 7'd0;
                            b_sm    <= 11'd0;
                            nt      <= 9'd0;
                            oc      <= 9'd0;
                            n_base  <= 11'd0;
                            n_src   <= 8'd0;
                            n_inverse <= 1'b0;
                            n_seen  <= 1'b0;
                        end else begin
                            ph_r <= 3'd0;
                        end
                    end
                end
                endcase
            end

            // ------------------- s1hat_j = NTT(s1_j) (S_S1N) ---------------
            S_S1N: begin
                case (ph_r)
                3'd0: begin
                    n_start  <= 1'b1;
                    n_seen   <= 1'b0;
                    nt       <= 9'd0;
                    ph_r     <= 3'd1;
                end
                3'd1: begin                   // feed 256 signed coeffs
                    n_in_valid <= 1'b1;
                    n_in_last  <= (nt == 9'd255);
                    if (nt == 9'd255) begin
                        ph_r <= 3'd2;
                        nt   <= 9'd0;
                        oc   <= 9'd0;
                    end else begin
                        nt <= nt + 9'd1;
                    end
                end
                3'd2: begin                   // collect 256 -> s1hat_mem
                    if (n_out_valid) begin
                        s1hat_mem[n_base[10:0] + {2'b0, oc[8:0]}] <= n_out_coeff;
                        oc <= oc + 9'd1;
                    end
                    if (oc == 9'd256) ph_r <= 3'd3;
                end
                default: begin
                    if (n_seen) begin
                        n_seen <= 1'b0;
                        n_base <= n_base + 11'd256;
                        lp     <= lp + 7'd1;
                        nt     <= 9'd0;
                        if (lp == {3'b0, l_r} - 7'd1) begin
                            state_r <= S_A;
                            ph_r    <= 3'd0;
                            rs_cnt  <= 7'd0;
                            s_cnt   <= 4'd0;
                            r_cnt   <= 4'd0;
                            b_a     <= 16'd0;
                            fc      <= 16'd0;
                            cc      <= 10'd0;
                        end else begin
                            ph_r <= 3'd0;
                        end
                    end
                end
                endcase
            end

            // ------------- ExpandA poly: seed feed (S_A) ----------------
            // Keccak SHAKE128 ceiling 1024 B: RejNTT needs ~769 B on average
            // (accept prob q/2^23); 1024 leaves ~85 extra draws of margin.
            S_A: begin
                case (ph_r)
                3'd0: begin
                    k_start     <= 1'b1;
                    k_shake128  <= 1'b1;
                    k_out_bytes <= 32'd1024;
                    rn_start    <= 1'b1;
                    sampler_sel <= 1'b0;
                    k_seen      <= 1'b0;
                    rn_seen     <= 1'b0;
                    fc          <= 16'd0;
                    cc          <= 10'd0;
                    ph_r        <= 3'd1;
                end
                3'd1: begin                   // seed = rho || s || r (34 B)
                    if (k_absorb_ok) begin
                        k_msg_valid <= 1'b1;
                        k_msg_byte  <= (fc < 16'd32)  ? rho_r[8*fc[4:0] +: 8]
                                       : (fc == 16'd32 ? {4'b0, s_cnt}
                                                        : {4'b0, r_cnt});
                        k_msg_last  <= (fc == 16'd33);
                        fc <= fc + 16'd1;
                        if (fc == 16'd33) ph_r <= 3'd2;
                    end
                end
                3'd2: begin                   // run: squeeze -> FIFO -> rejntt
                    fifo_push_valid <= k_out_valid;
                    if (rn_coeff_valid) begin
                        a_mem[b_a[13:0] + {5'b0, cc[8:0]}] <= rn_coeff;
                        cc <= cc + 10'd1;
                    end
                    // rejntt.done pulses one cycle AFTER its last coeff_valid
                    // (house pattern: leave ph on the done-latch alone).
                    if (rn_seen) begin
                        rn_seen <= 1'b0;
                        ph_r    <= 3'd3;
                    end
                end
                default: begin                // drain FIFO, wait keccak done
                    drain_en        <= 1'b1;
                    fifo_push_valid <= 1'b0;
                    if (k_seen && fifo_empty) begin
                        k_seen <= 1'b0;
                        b_a <= b_a + 16'd256;
                        if (s_cnt == l_r - 4'd1) begin
                            s_cnt <= 4'd0;
                            r_cnt <= r_cnt + 4'd1;
                        end else begin
                            s_cnt <= s_cnt + 4'd1;
                        end
                        rs_cnt <= rs_cnt + 7'd1;
                        fc     <= 16'd0;
                        cc     <= 10'd0;
                        if (rs_cnt == rs_end - 7'd1) begin
                            // b_a leaked the A-write base into the MV read
                            // path: RESET it here (M2 lesson #1).
                            state_r <= S_MV;
                            ph_r    <= 3'd0;
                            lp      <= 7'd0;
                            b_a     <= 16'd0;
                            b_s     <= 16'd0;
                            b_th    <= 11'd0;
                            pt      <= 9'd0;
                            oc      <= 9'd0;
                            mv_step <= MV_MUL;
                        end else begin
                            ph_r <= 3'd0;
                        end
                    end
                end
                endcase
            end

            // ---------------- matrix-vector (S_MV) --------------------------
            // Row i: acc = A[i][0] (*) s1hat[0], then for j = 1..l-1:
            // prod = A[i][j] (*) s1hat[j]; acc += prod. The LAST column's
            // ADD writes thatch_mem (the row's t_hat) instead of acc.
            // s_cnt doubles as the column index; b_a advances 256 per MUL
            // (l MULs per row = one row stride), b_s resets per row.
            // Valid leads pt and the oc != 256 stray guard are the proven
            // verify_top S_MV pattern (operand 0 is re-fed during drain).
            S_MV: begin
                case (ph_r)
                3'd0: begin
                    pw_start    <= 1'b1;
                    pw_seen     <= 1'b0;
                    pt          <= 9'd0;
                    oc          <= 9'd0;
                    pw_in_valid <= 1'b1;
                    case (mv_step)
                    MV_MUL: begin
                        pw_op   <= 4'd2;          // MUL
                        a_sel   <= A_AMEM;
                        b_sel   <= B_S1H;
                        dst_sel <= (s_cnt == 4'd0) ? D_ACC : D_PROD;
                    end
                    default: begin                // MV_ADD
                        pw_op   <= 4'd0;          // ADD
                        a_sel   <= A_ACC;
                        b_sel   <= B_PROD;
                        dst_sel <= (s_cnt == l_r - 4'd1) ? D_THATCH
                                                         : D_ACC;
                    end
                    endcase
                    ph_r <= 3'd1;
                end
                3'd1: begin                   // concurrent feed + collect
                    pw_in_valid <= 1'b1;
                    pw_in_last  <= (pt == 9'd255);
                    if (pw_out_valid && (oc != 9'd256)) begin
                        case (dst_sel)
                        D_ACC:   acc_mem[oc[7:0]] <= pw_r_out;
                        D_PROD:  prod_mem[oc[7:0]] <= pw_r_out;
                        default: thatch_mem[b_th[10:0] + {2'b0, oc[8:0]}]
                                 <= pw_r_out;
                        endcase
                        oc <= oc + 9'd1;
                    end
                    if (pt == 9'd255) begin
                        ph_r <= 3'd2;
                        pt   <= 9'd0;
                    end else begin
                        pt <= pt + 9'd1;
                    end
                end
                3'd2: begin                   // drain pipeline outputs
                    if (pw_out_valid && (oc != 9'd256)) begin
                        case (dst_sel)
                        D_ACC:   acc_mem[oc[7:0]] <= pw_r_out;
                        D_PROD:  prod_mem[oc[7:0]] <= pw_r_out;
                        default: thatch_mem[b_th[10:0] + {2'b0, oc[8:0]}]
                                 <= pw_r_out;
                        endcase
                        oc <= oc + 9'd1;
                    end
                    if (oc == 9'd256) ph_r <= 3'd3;
                end
                default: begin
                    if (pw_seen) begin
                        pw_seen <= 1'b0;
                        case (mv_step)
                        MV_MUL: begin
                            b_a <= b_a + 16'd256;
                            b_s <= b_s + 16'd256;
                            if (s_cnt == 4'd0) begin
                                mv_step <= MV_MUL;
                                s_cnt   <= s_cnt + 4'd1;
                            end else begin
                                mv_step <= MV_ADD;
                            end
                            ph_r <= 3'd0;
                        end
                        default: begin                // MV_ADD
                            if (s_cnt == l_r - 4'd1) begin
                                // row complete
                                lp   <= lp + 7'd1;
                                b_s  <= 16'd0;
                                b_th <= b_th + 11'd256;
                                if (lp == {3'b0, k_r} - 7'd1) begin
                                    state_r <= S_INTT;
                                    ph_r    <= 3'd0;
                                    lp      <= 7'd0;
                                    b_th    <= 11'd0;
                                    nt      <= 9'd0;
                                    oc      <= 9'd0;
                                    n_src   <= 8'd1;
                                    n_base  <= 11'd0;
                                    n_inverse <= 1'b1;
                                    n_seen  <= 1'b0;
                                end else begin
                                    mv_step <= MV_MUL;
                                    s_cnt   <= 4'd0;
                                    ph_r    <= 3'd0;
                                end
                            end else begin
                                mv_step <= MV_MUL;
                                s_cnt   <= s_cnt + 4'd1;
                                ph_r    <= 3'd0;
                            end
                        end
                        endcase
                    end
                end
                endcase
            end

            // --------------- t_i = INTT(t_hat_i) + s2_i (S_INTT) -----------
            S_INTT: begin
                case (ph_r)
                3'd0: begin
                    n_start <= 1'b1;
                    n_seen  <= 1'b0;
                    nt      <= 9'd0;
                    ph_r    <= 3'd1;
                end
                3'd1: begin
                    n_in_valid <= 1'b1;
                    n_in_last  <= (nt == 9'd255);
                    if (nt == 9'd255) begin
                        ph_r <= 3'd2;
                        nt   <= 9'd0;
                        oc   <= 9'd0;
                    end else begin
                        nt <= nt + 9'd1;
                    end
                end
                3'd2: begin                   // collect INTT + s2 -> t_mem
                    if (n_out_valid) begin
                        t_mem[n_base[10:0] + {2'b0, oc[8:0]}] <= t_corr;
                        oc <= oc + 9'd1;
                    end
                    if (oc == 9'd256) ph_r <= 3'd3;
                end
                default: begin
                    if (n_seen) begin
                        n_seen <= 1'b0;
                        n_base <= n_base + 11'd256;
                        lp     <= lp + 7'd1;
                        nt     <= 9'd0;
                        if (lp == {3'b0, k_r} - 7'd1) begin
                            state_r <= S_P2R;
                            ph_r    <= 3'd0;
                            lp      <= 7'd0;
                            b_t     <= 16'd0;
                            b_w     <= 16'd0;
                            pt      <= 9'd0;
                            oc      <= 9'd0;
                            a_sel   <= A_TMEM;
                            b_sel   <= B_ZERO;
                            pw_seen <= 1'b0;
                        end else begin
                            ph_r <= 3'd0;
                        end
                    end
                end
                endcase
            end

            // -------- (t1_i, t0_i) = Power2Round(t_i, 13) (S_P2R) ----------
            S_P2R: begin
                case (ph_r)
                3'd0: begin
                    pw_start    <= 1'b1;
                    pw_op       <= 4'd3;          // POWER2ROUND d=13
                    pw_seen     <= 1'b0;
                    pt          <= 9'd0;
                    oc          <= 9'd0;
                    pw_in_valid <= 1'b1;
                    ph_r        <= 3'd1;
                end
                3'd1: begin
                    pw_in_valid <= 1'b1;
                    pw_in_last  <= (pt == 9'd255);
                    if (pw_out_valid && (oc != 9'd256)) begin
                        t1_mem[b_w[10:0] + {2'b0, oc[8:0]}] <= pw_r_out[9:0];
                        t0_mem[b_w[10:0] + {2'b0, oc[8:0]}] <= pw_r0_out;
                        oc <= oc + 9'd1;
                    end
                    if (pt == 9'd255) begin
                        ph_r <= 3'd2;
                        pt   <= 9'd0;
                    end else begin
                        pt <= pt + 9'd1;
                    end
                end
                3'd2: begin
                    if (pw_out_valid && (oc != 9'd256)) begin
                        t1_mem[b_w[10:0] + {2'b0, oc[8:0]}] <= pw_r_out[9:0];
                        t0_mem[b_w[10:0] + {2'b0, oc[8:0]}] <= pw_r0_out;
                        oc <= oc + 9'd1;
                    end
                    if (oc == 9'd256) ph_r <= 3'd3;
                end
                default: begin
                    if (pw_seen) begin
                        pw_seen <= 1'b0;
                        b_t  <= b_t + 16'd256;
                        b_w  <= b_w + 16'd256;
                        lp   <= lp + 7'd1;
                        pt   <= 9'd0;
                        oc   <= 9'd0;
                        if (lp == {3'b0, k_r} - 7'd1) begin
                            state_r <= S_PKb;
                            ph_r    <= 3'd0;
                            fc      <= 16'd0;
                            b_pk    <= 16'd32;
                            b_t1    <= 16'd0;
                            lp      <= 7'd0;
                            pu_seen <= 1'b0;
                        end else begin
                            ph_r <= 3'd0;
                        end
                    end
                end
                endcase
            end

            // --------------- pk_buf = rho || Pack(t1_i, 1023) (S_PKb) ------
            S_PKb: begin
                case (ph_r)
                3'd0: begin                   // pk_buf[0..31] = rho
                    pk_buf[fc[11:0]] <= rho_r[8*fc[4:0] +: 8];
                    fc <= fc + 16'd1;
                    if (fc == 16'd31) begin
                        ph_r     <= 3'd1;
                        fc       <= 16'd0;
                        cc       <= 10'd0;
                        pu_start <= 1'b1;      // SIMPLE_BIT_PACK, b = 1023
                        pu_op    <= 3'd0;
                        pu_pa    <= 20'd0;
                        pu_pb    <= 20'd1023;
                    end
                end
                3'd1: begin                   // feed 256 t1 coeffs
                    pu_coeff_valid_in <= 1'b1;
                    pu_coeff_in      <= {13'd0,
                                         t1_mem[b_t1[10:0] + {2'b0, fc[7:0]}]};
                    pu_in_last       <= (fc == 16'd255);
                    if (fc == 16'd255) begin
                        ph_r <= 3'd2;
                        fc   <= 16'd0;
                    end else begin
                        fc <= fc + 16'd1;
                    end
                end
                3'd2: begin                   // collect 320 bytes
                    if (pu_byte_valid) begin
                        pk_buf[b_pk[11:0] + {2'b0, cc[8:0]}] <= pu_byte_out;
                        cc <= cc + 10'd1;
                        if (cc == 10'd319) begin
                            ph_r <= 3'd3;
                            cc   <= 10'd0;
                        end
                    end
                end
                default: begin                // wait done, advance
                    if (pu_seen) begin
                        pu_seen <= 1'b0;
                        b_pk <= b_pk + 16'd320;
                        b_t1 <= b_t1 + 16'd256;
                        lp   <= lp + 7'd1;
                        fc   <= 16'd0;
                        if (lp == {3'b0, k_r} - 7'd1) begin
                            state_r <= S_TR;
                            ph_r    <= 3'd0;
                            tc      <= 7'd0;
                            k_seen  <= 1'b0;
                        end else begin
                            ph_r     <= 3'd1;
                            pu_start <= 1'b1;
                            pu_op    <= 3'd0;
                            pu_pa    <= 20'd0;
                            pu_pb    <= 20'd1023;
                        end
                    end
                end
                endcase
            end

            // ------------------- tr = SHAKE256(pk, 64) (S_TR) --------------
            // pk (up to 2592 B) crosses SHAKE256 rate boundaries: the feed
            // MUST be gated on absorb_ok (M2 lesson #2).
            S_TR: begin
                case (ph_r)
                3'd0: begin
                    k_start     <= 1'b1;
                    k_shake128  <= 1'b0;
                    k_out_bytes <= 32'd64;
                    k_seen      <= 1'b0;
                    fc          <= 16'd0;
                    tc          <= 7'd0;
                    ph_r        <= 3'd1;
                end
                3'd1: begin                   // feed pk_buf
                    if (k_absorb_ok) begin
                        k_msg_valid <= 1'b1;
                        k_msg_byte  <= pk_buf[fc[11:0]];
                        k_msg_last  <= (fc == pklen_r - 16'd1);
                        fc <= fc + 16'd1;
                        if (fc == pklen_r - 16'd1) ph_r <= 3'd2;
                    end
                end
                default: begin                // collect tr
                    if (k_out_valid && (tc < 7'd64)) begin
                        tr_r[8*tc[5:0] +: 8] <= k_out_byte;
                        tc <= tc + 7'd1;
                    end
                    if (k_seen) begin
                        k_seen   <= 1'b0;
                        state_r  <= S_PKo;
                        pk_oc    <= 16'd0;
                        pk_gh    <= 1'b0;
                        pk_valid <= 1'b0;
                        pk_last  <= 1'b0;
                    end
                end
                endcase
            end

            // --------------------- pk output stream (S_PKo) ----------------
            S_PKo: begin
                if (!pk_gh || pk_ready) begin
                    if (pk_oc == pklen_r) begin
                        pk_valid <= 1'b0;
                        pk_last  <= 1'b0;
                        pk_gh    <= 1'b0;
                        state_r  <= S_SKb;
                        ph_r     <= 3'd0;
                        fc       <= 16'd0;
                        lp       <= 7'd0;
                        b_sk     <= 16'd128;
                        b_src    <= 16'd0;
                        src_sel  <= 2'd0;
                        pu_seen  <= 1'b0;
                    end else begin
                        pk_valid <= 1'b1;
                        pk_byte  <= pk_buf[pk_oc[11:0]];
                        pk_last  <= (pk_oc == pklen_r - 16'd1);
                        pk_oc    <= pk_oc + 16'd1;
                        pk_gh    <= 1'b1;
                    end
                end
            end

            // --------------- sk_buf build: rho||K||tr + packs (S_SKb) ------
            // Sections by lp: s1 (0..l-1), s2 (l..l+k-1), t0 (l+k..l+2k-1).
            // b_sk runs continuously over the s1/s2 sections (both sbytes);
            // b_src resets at each section boundary.
            S_SKb: begin
                case (ph_r)
                3'd0: begin                   // sk_buf[0..127] = rho||K||tr
                    sk_buf[fc[12:0]] <= (fc < 16'd32)
                                         ? rho_r[8*fc[4:0] +: 8]
                                        : (fc < 16'd64)
                                         ? K_r[8*(fc - 16'd32) +: 8]
                                         : tr_r[8*(fc - 16'd64) +: 8];
                    fc <= fc + 16'd1;
                    if (fc == 16'd127) begin
                        ph_r    <= 3'd1;
                        fc      <= 16'd0;
                        pu_seen <= 1'b0;
                    end
                end
                3'd1: begin                   // arm BIT_PACK for poly lp
                    pu_start <= 1'b1;
                    pu_op    <= 3'd2;         // packs (p_b - w_i)
                    if (lp < {3'b0, l_r}) begin
                        src_sel   <= 2'd0;    // s1
                        pu_pa     <= {16'd0, eta_r};
                        pu_pb     <= {16'd0, eta_r};
                        sec_len_r <= sbytes_r;
                    end else if (lp < {3'b0, l_r} + {3'b0, k_r}) begin
                        src_sel   <= 2'd1;    // s2
                        pu_pa     <= {16'd0, eta_r};
                        pu_pb     <= {16'd0, eta_r};
                        sec_len_r <= sbytes_r;
                    end else begin
                        src_sel   <= 2'd2;    // t0: a = 4095, b = 4096
                        pu_pa     <= 20'd4095;
                        pu_pb     <= 20'd4096;
                        sec_len_r <= 10'd416;
                    end
                    fc   <= 16'd0;
                    cc   <= 10'd0;
                    ph_r <= 3'd2;
                end
                3'd2: begin                   // feed 256 coeffs
                    pu_coeff_valid_in <= 1'b1;
                    case (src_sel)
                        2'd0: pu_coeff_in <= {{15{s1_mem[b_src[10:0]
                                                          + {3'd0, fc[7:0]}][7]}},
                                              s1_mem[b_src[10:0] + {3'd0, fc[7:0]}]};
                        2'd1: pu_coeff_in <= {{15{s2_mem[b_src[10:0]
                                                          + {3'd0, fc[7:0]}][7]}},
                                              s2_mem[b_src[10:0] + {3'd0, fc[7:0]}]};
                        default: pu_coeff_in <=
                                 t0_mem[b_src[10:0] + {3'd0, fc[7:0]}];
                    endcase
                    pu_in_last <= (fc == 16'd255);
                    if (fc == 16'd255) begin
                        ph_r <= 3'd3;
                        fc   <= 16'd0;
                    end else begin
                        fc <= fc + 16'd1;
                    end
                end
                3'd3: begin                   // collect sec_len_r bytes
                    if (pu_byte_valid) begin
                        sk_buf[b_sk[12:0] + {4'd0, cc[8:0]}] <= pu_byte_out;
                        cc <= cc + 10'd1;
                        if (cc == sec_len_r - 10'd1) begin
                            ph_r <= 3'd4;
                            cc   <= 10'd0;
                        end
                    end
                end
                default: begin                // wait done, advance
                    if (pu_seen) begin
                        pu_seen <= 1'b0;
                        b_sk  <= b_sk + {6'b0, sec_len_r};
                        b_src <= ((lp == {3'b0, l_r} - 7'd1) ||
                                  (lp == {3'b0, l_r} + {3'b0, k_r} - 7'd1))
                                 ? 16'd0 : b_src + 16'd256;
                        lp    <= lp + 7'd1;
                        fc    <= 16'd0;
                        if (lp == {3'b0, l_r} + {2'b0, k_r, 1'b0} - 7'd1) begin
                            state_r  <= S_SKo;
                            ph_r     <= 3'd0;
                            sk_oc    <= 16'd0;
                            sk_gh    <= 1'b0;
                            sk_valid <= 1'b0;
                            sk_last  <= 1'b0;
                        end else begin
                            ph_r <= 3'd1;
                        end
                    end
                end
                endcase
            end

            // --------------------- sk output stream (S_SKo) ----------------
            S_SKo: begin
                if (!sk_gh || sk_ready) begin
                    if (sk_oc == sklen_r) begin
                        sk_valid <= 1'b0;
                        sk_last  <= 1'b0;
                        sk_gh    <= 1'b0;
                        state_r  <= S_FIN;
                    end else begin
                        sk_valid <= 1'b1;
                        sk_byte  <= sk_buf[sk_oc[12:0]];
                        sk_last  <= (sk_oc == sklen_r - 16'd1);
                        sk_oc    <= sk_oc + 16'd1;
                        sk_gh    <= 1'b1;
                    end
                end
            end

            // ------------------------- finish ------------------------------
            S_FIN: begin
                done     <= 1'b1;
                state_r  <= S_IDLE;
            end

            default: state_r <= S_IDLE;
            endcase
        end
    end

endmodule

`endif // MLDSA_KEYGEN_TOP_V
