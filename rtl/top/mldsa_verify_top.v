// SPDX-License-Identifier: Apache-2.0
// mldsa_verify_top: ML-DSA (FIPS 204) Verify datapath + control FSM (v1).
//
// Implements ML-DSA.Verify_internal per docs/top_verify_design.md:
//   pkDecode -> tr -> mu -> sigDecode -> ExpandA -> SampleInBall ->
//   NTTs -> matrix-vector -> INTT -> UseHint -> w1Encode -> c2' compare.
//
// v1 notes (docs/adr/ADR-0002, docs/top_verify_design.md):
//  - Register-file storage (flat arrays); BRAM migration via mem_wrap is M4.
//  - Single shared keccak/ntt/pointwise/packunpack, time-multiplexed by the
//    master FSM.
//  - Invalid/malformed inputs run the FULL datapath and force result=0
//    (bus-visible constant timing; internal side channels out of scope v1).
//  - mu injection (mu_en) is test-only, gated by test_mode.
//  - Streams use valid/ready: source holds a byte with valid high until
//    ready is high at a rising edge.
//  - Unit `done` pulses are latched into *_seen flags so a 1-cycle pulse is
//    never missed between FSM phases.

`ifndef MLDSA_VERIFY_TOP_V
`define MLDSA_VERIFY_TOP_V

module mldsa_verify_top #(
    parameter integer MAX_PK  = 2592,  // 32 + 8*320
    parameter integer MAX_SIG = 4627,  // 64 + 7*640 + 83
    parameter integer A_POLYS = 56,    // k*l max (8*7)
    parameter integer P_POLYS = 8      // k max
) (
    input  wire        clk,
    input  wire        rst_n,          // synchronous, active-low
    input  wire        start,          // 1-cycle pulse
    input  wire [1:0]  ps_sel,         // 0: -44, 1: -65, 2: -87
    input  wire        test_mode,      // lifecycle gate for mu injection
    input  wire        mu_en,          // 1: inject mu instead of hashing M'
    input  wire [7:0]  ctx_len,        // context length (<= 255)
    // public key stream: 32 + 320*k bytes
    input  wire [7:0]  pk_byte,
    input  wire        pk_valid,
    output wire        pk_ready,
    input  wire        pk_last,        // qualifies the final pk_valid cycle
    // context stream (consumed after pk_last; ctx_len bytes)
    input  wire [7:0]  ctx_byte,
    input  wire        ctx_valid,
    output wire        ctx_ready,
    // message stream (raw M; consumed after ctx)
    input  wire [7:0]  msg_byte,
    input  wire        msg_valid,
    output wire        msg_ready,
    input  wire        msg_last,
    // signature stream: clen + l*zbytes + omega + k bytes
    input  wire [7:0]  sig_byte,
    input  wire        sig_valid,
    output wire        sig_ready,
    input  wire        sig_last,       // qualifies the final sig_valid cycle
    // mu injection stream (test_mode only): 64 bytes
    input  wire [7:0]  mu_byte,
    input  wire        mu_valid,
    output wire        mu_ready,
    // results
    output reg         result_valid,   // held until next start
    output reg         done,           // 1-cycle pulse (final result valid)
    output reg  [31:0] cycles
`ifdef OPENMLODSA_DEBUG
    ,
    output wire [5:0]  dbg_state
`endif
);

    // ------------------------------------------------------------ constants
    localparam [22:0] Q     = 23'd8380417;
    localparam [22:0] Q_M1  = 23'd8380416;
    localparam [22:0] G1_17 = 23'd131072;   // gamma1 for -44
    localparam [22:0] G1_19 = 23'd524288;   // gamma1 for -65/-87

    // ------------------------------------------------- latched parameters
    // (loaded on start before first use; no reset needed — documented per
    //  ADR-0002 reset policy: functional regs reset, config regs load-on-use)
    reg [3:0]  k_r, l_r;
    reg [7:0]  tau_r;
    reg [7:0]  clen_r;
    reg [15:0] zbytes_r;
    reg [22:0] zlim_r;   // gamma1 - beta (up to 524168: needs >16 bits)
    reg [7:0]  omega_r;
    reg [15:0] m1_r;
    reg [15:0] encb_r;
    reg [15:0] pklen_r;
    reg [15:0] siglen_r;
    reg        g1_19_r;
    reg        g2sel_r;

    always @(posedge clk) begin
        if (start) begin
            case (ps_sel)
                2'd0: begin k_r <= 4'd4; l_r <= 4'd4; tau_r <= 8'd39; clen_r <= 8'd32;
                            zbytes_r <= 16'd576; zlim_r <= 23'd130994; omega_r <= 8'd80;
                            m1_r <= 16'd43; encb_r <= 16'd192;
                            pklen_r <= 16'd1312; siglen_r <= 16'd2420;
                            g1_19_r <= 1'b0; g2sel_r <= 1'b0; end
                2'd1: begin k_r <= 4'd6; l_r <= 4'd5; tau_r <= 8'd49; clen_r <= 8'd48;
                            zbytes_r <= 16'd640; zlim_r <= 23'd524092; omega_r <= 8'd55;
                            m1_r <= 16'd15; encb_r <= 16'd128;
                            pklen_r <= 16'd1952; siglen_r <= 16'd3309;
                            g1_19_r <= 1'b1; g2sel_r <= 1'b1; end
                default: begin k_r <= 4'd8; l_r <= 4'd7; tau_r <= 8'd60; clen_r <= 8'd64;
                            zbytes_r <= 16'd640; zlim_r <= 23'd524168; omega_r <= 8'd75;
                            m1_r <= 16'd15; encb_r <= 16'd128;
                            pklen_r <= 16'd2592; siglen_r <= 16'd4627;
                            g1_19_r <= 1'b1; g2sel_r <= 1'b1; end
            endcase
        end
    end

    // gamma1 and gamma1-1 for the BIT_UNPACK bounds. gamma1 is 2^17 (for -44)
    // or 2^19 (for -65/-87), so we need 20 bits to represent them losslessly.
    wire [19:0] gamma1_r   = g1_19_r ? G1_19[19:0] : G1_17[19:0];
    wire [19:0] gamma1m1_r = gamma1_r - 20'd1;

    // ------------------------------------------------------------- storage
    reg [7:0]   pk_buf  [0:MAX_PK-1];
    reg [7:0]   sig_buf [0:MAX_SIG-1];
    reg [255:0] rho_r;
    reg [511:0] tr_r;     // tr = SHAKE256(pk): mu = SHAKE256(tr || M')
    reg [511:0] mu_r;
    reg [511:0] ctilde_r;
    reg [22:0]  a_mem   [0:A_POLYS*256-1];
    reg [22:0]  z_mem   [0:P_POLYS*256-1];
    reg [22:0]  zhat_mem[0:P_POLYS*256-1];
    reg [9:0]   t1_mem  [0:P_POLYS*256-1];
    reg [22:0]  t1d_mem [0:P_POLYS*256-1];
    reg [22:0]  wacc_mem[0:P_POLYS*256-1];
    reg [22:0]  wapp_mem[0:P_POLYS*256-1];
    reg [22:0]  w1_mem  [0:P_POLYS*256-1];
    reg         h_mem   [0:P_POLYS*256-1];
    reg [22:0]  chat_mem[0:255];
    reg [22:0]  prod_mem[0:255];
    reg [22:0]  acc_mem [0:255];
    reg [2:0]   c_mem   [0:255];
    reg [7:0]   w1enc_buf [0:1023];

    // --------------------------------------------------------- keccak inst
    wire        k_done, k_out_valid;
    wire [7:0]  k_out_byte;
    reg         k_start;
    reg         k_shake128;
    reg [31:0]  k_out_bytes;
    reg [7:0]   k_msg_byte;
    reg         k_msg_valid, k_msg_last;

    // Some block pins (busy/last flags) are intentionally unconnected at the
    // top level; the FSM drives/polls via done pulses only.
    /* verilator lint_off PINCONNECTEMPTY */
    wire k_absorb_ok;
    keccak u_keccak (
        .clk(clk), .rst_n(rst_n), .start(k_start), .shake128(k_shake128),
        .out_bytes(k_out_bytes),
        .msg_byte(k_msg_byte), .msg_valid(k_msg_valid), .msg_last(k_msg_last),
        .out_byte(k_out_byte), .out_valid(k_out_valid),
        .busy(), .done(k_done), .absorb_ok(k_absorb_ok)
    );

    // ------------------------------------------------------ keccak -> FIFO
    wire        fifo_pop_ready, fifo_empty;
    reg         fifo_push_valid;
    reg [7:0]   fifo_push_data;   // registered WITH push_valid (see default)
    wire        fifo_pop_en;
    wire [7:0]  fifo_pop_data;

    stream_fifo #(.DW(8), .DEPTH(352), .AW(9)) u_fifo (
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
    reg [7:0]   n_src;      // 0: c_mem, 1: z_mem, 2: t1_mem, 3: wacc_mem
    reg [10:0]  n_base;
    reg [22:0]  n_in_coeff;
    reg [22:0]  n_feed;
    reg [8:0]   nt;

    ntt u_ntt (
        .clk(clk), .rst_n(rst_n), .start(n_start), .inverse(n_inverse),
        .coeff_in(n_in_coeff), .in_valid(n_in_valid), .in_last(n_in_last),
        .coeff_out(n_out_coeff), .out_valid(n_out_valid), .out_last(),
        .busy(), .done(n_done)
    );

    // --------------------------------------------------- pointwise instance
    wire        pw_done, pw_out_valid;
    wire [22:0] pw_r_out;
    reg         pw_start;
    reg [3:0]   pw_op;
    wire [17:0] pw_g2sel = {17'b0, g2sel_r};
    wire [22:0] pw_a, pw_b;
    reg         pw_in_valid, pw_in_last;
    reg [2:0]   a_sel, b_sel, dst_sel;
    reg [8:0]   pt;
    reg [22:0]  pw_a_mux, pw_b_mux;

    pointwise u_pw (
        .clk(clk), .rst_n(rst_n), .start(pw_start), .op(pw_op),
        .gamma2_sel(pw_g2sel), .a(pw_a), .b(pw_b),
        .in_valid(pw_in_valid), .in_last(pw_in_last),
        .r_out(pw_r_out), .r0_out(), .h_out(),
        .out_valid(pw_out_valid), .busy(), .done(pw_done)
    );

    // ------------------------------------------------- packunpack instance
    wire        pu_done, pu_err;
    wire [7:0]  pu_byte_out;
    wire        pu_byte_valid;
    wire [22:0] pu_coeff_out;
    wire        pu_coeff_valid;
    reg         pu_start;
    reg [2:0]   pu_op;
    reg [19:0]  pu_pa, pu_pb;
    reg [22:0]  pu_coeff_in;
    reg         pu_coeff_valid_in;
    reg [7:0]   pu_byte_in;
    reg         pu_byte_valid_in;
    reg         pu_in_last;

    packunpack u_pu (
        .clk(clk), .rst_n(rst_n), .start(pu_start), .op(pu_op),
        .coeff_in(pu_coeff_in), .coeff_valid(pu_coeff_valid_in),
        .byte_in(pu_byte_in), .byte_valid(pu_byte_valid_in),
        .in_last(pu_in_last), .p_a(pu_pa), .p_b(pu_pb),
        .byte_out(pu_byte_out), .out_byte_valid(pu_byte_valid),
        .coeff_out(pu_coeff_out), .out_coeff_valid(pu_coeff_valid),
        .out_last(), .err(pu_err), .busy(), .done(pu_done)
    );

    // ------------------------------------------------------- sampler insts
    wire        rn_done, rn_byte_ready, rn_coeff_valid;
    wire [22:0] rn_coeff;
    reg         rn_start;
    wire        sb_done, sb_byte_ready, sb_coeff_valid;
    wire [2:0]  sb_coeff;
    reg         sb_start;
    wire [7:0]  sb_tau = tau_r;
    reg         sampler_sel;   // 0: rejntt, 1: siball
    wire        byte_ready_m = sampler_sel ? sb_byte_ready : rn_byte_ready;
    reg         drain_en;

    sampler_rejntt u_rejntt (
        .clk(clk), .rst_n(rst_n), .start(rn_start),
        .byte_in(fifo_pop_data), .byte_valid(fifo_pop_ready),
        .byte_ready(rn_byte_ready),
        .coeff_out(rn_coeff), .coeff_valid(rn_coeff_valid),
        .coeff_last(), .busy(), .done(rn_done)
    );

    sampler_siball u_siball (
        .clk(clk), .rst_n(rst_n), .start(sb_start), .tau(sb_tau),
        .byte_in(fifo_pop_data), .byte_valid(fifo_pop_ready),
        .byte_ready(sb_byte_ready),
        .coeff_out(sb_coeff), .coeff_valid(sb_coeff_valid),
        .coeff_last(), .busy(), .done(sb_done)
    );
    /* verilator lint_on PINCONNECTEMPTY */

    assign fifo_pop_en = drain_en ? fifo_pop_ready
                                  : (byte_ready_m && fifo_pop_ready);

    // ------------------------------------------------------ operand muxes
    always @(*) begin
        case (a_sel)
            3'd0:       pw_a_mux = a_mem[b_a_r[13:0]  + {6'b0, pt[7:0]}];
            3'd1:       pw_a_mux = acc_mem[pt[7:0]];
            3'd2:       pw_a_mux = chat_mem[pt[7:0]];
            3'd3:       pw_a_mux = prod_mem[pt[7:0]];
            default:    pw_a_mux = {22'b0, h_mem[b_w1_r[10:0] + {3'b0, pt[7:0]}]};
        endcase
        case (b_sel)
            3'd0:       pw_b_mux = zhat_mem[b_zh_r[10:0] + {3'b0, pt[7:0]}];
            3'd1:       pw_b_mux = t1d_mem[b_w1_r[10:0] + {3'b0, pt[7:0]}];
            3'd2:       pw_b_mux = prod_mem[pt[7:0]];
            3'd3:       pw_b_mux = wapp_mem[b_w1_r[10:0] + {3'b0, pt[7:0]}];
            default:    pw_b_mux = chat_mem[pt[7:0]];
        endcase
    end
    assign pw_a = pw_a_mux;
    assign pw_b = pw_b_mux;

    reg [8:0]  oc, cc;
    reg [15:0] b_a_r, b_zh_r, b_w1_r;   // pointwise operand bases
    reg [15:0] b_a, b_z, b_t1, b_w1;  // loop bases (separate names to
                                      // avoid mux/loop aliasing bugs)
    always @(*) begin
        case (n_src)
            8'd0: n_feed = c_mem[nt[7:0]][2] ? Q_M1
                                            : {21'b0, c_mem[nt[7:0]][1:0]};
            8'd1: n_feed = z_mem[n_base + {3'b0, nt[7:0]}][22]
                        ? (z_mem[n_base + {3'b0, nt[7:0]}] + Q)
                        :  z_mem[n_base + {3'b0, nt[7:0]}];
            8'd2: n_feed = {t1_mem[n_base + {3'b0, nt[7:0]}], 13'b0};
            default: n_feed = wacc_mem[n_base + {3'b0, nt[7:0]}];
        endcase
    end
    // Pipeline the coefficient by one cycle. n_in_valid/n_in_last are
    // registered (they lag nt by one cycle) and ntt spends one cycle
    // leaving S_IDLE after start, so the combinational n_feed would run
    // one index ahead of the valid window: the first coefficient would be
    // skipped and the 256th slot would receive coefficient 0 again (the
    // whole polynomial rotated by one). Registering aligns them.
    always @(posedge clk) n_in_coeff <= n_feed;

    // --------------------------------------------------- derived constants
    wire [6:0]  rs_end = k_r * l_r;
    wire [15:0] hk    = {8'b0, omega_r} + {12'b0, k_r};
    wire [15:0] ctot   = 16'd64 + k_r * encb_r;
    wire [22:0] zabs   = pu_coeff_out[22] ? (~pu_coeff_out + 23'd1)
                                          :  pu_coeff_out;
    wire        zbig   = (zabs >= zlim_r);

    // ------------------------------------------------------ stream readiness
    // Ready gating must also honor keccak's absorb phase: msg_valid is
    // ignored outside S_ABSORB (rate-boundary permutations, padding), and
    // the k_msg feed is registered, so absorb_ok is the next-cycle-safe
    // permission. Without this, bytes presented during a permutation are
    // silently dropped (pk and ctx/msg streams both cross rate boundaries).
    assign pk_ready  = (state_r == S_PK) && k_absorb_ok;
    assign ctx_ready = (state_r == S_MU && ph_r == 3'd3) && k_absorb_ok;
    assign msg_ready = (state_r == S_MU && ph_r == 3'd4) && k_absorb_ok;
    assign sig_ready = (state_r == S_SIG_CAP);
    assign mu_ready  = (state_r == S_MU_INJ);

    // =========================================================================
    // Master FSM
    // =========================================================================
    localparam [4:0] S_IDLE    = 5'd0,
                     S_PK      = 5'd1,
                     S_T1      = 5'd2,
                     S_TR      = 5'd3,
                     S_MU_SEL  = 5'd4,
                     S_MU      = 5'd5,
                     S_MU_INJ  = 5'd6,
                     S_SIG_CAP = 5'd7,
                     S_SIG_C   = 5'd8,
                     S_SIG_Z   = 5'd9,
                     S_SIG_H   = 5'd10,
                     S_A_SEED  = 5'd11,
                     S_A_DRAIN = 5'd13,
                     S_C_SEED  = 5'd14,
                     S_C_DRAIN = 5'd16,
                     S_C_NTT   = 5'd17,
                     S_Z       = 5'd18,
                     S_T       = 5'd19,
                     S_MV      = 5'd20,
                     S_INTT    = 5'd21,
                     S_HINT    = 5'd22,
                     S_WE      = 5'd23,
                     S_C2      = 5'd24,
                     S_RES     = 5'd25;

    localparam [1:0] MV_MUL = 2'd0, MV_ADD = 2'd1, MV_MULF = 2'd2, MV_SUBF = 2'd3;
    localparam [2:0] A_A = 3'd0, A_ACC = 3'd1, A_CHAT = 3'd2, A_HBIT = 3'd4;
    localparam [2:0] B_ZH = 3'd0, B_T1D = 3'd1, B_PROD = 3'd2, B_WAPP = 3'd3;
    localparam [2:0] D_ACC = 3'd0, D_PROD = 3'd1, D_WACC = 3'd2, D_W1 = 3'd3;

    reg [4:0]  state_r;
    reg [2:0]  ph_r;
    reg [1:0]  mv_step;
    reg [6:0]  lp, rs_cnt;
    reg [3:0]  s_cnt, r_cnt;
    reg [15:0] pk_cnt, sig_cnt, fc, b_sig, b_pk, b_we;
    wire [9:0] w1_addr = fc[9:0] - 10'd64;  // w1enc_buf index (fc >= 64 branch)
    reg [7:0]  mu_cnt;
    reg [6:0]  tr_cnt;
    reg [11:0] ht;
    reg        len_err, z_err, h_err, illegal_mu, c_match;
    reg [7:0]  ctxlen_r;

    // done-seen latches (1-cycle pulses never missed)
    reg k_seen, n_seen, pw_seen, pu_seen, rn_seen, sb_seen;

`ifdef OPENMLODSA_DEBUG
    reg [5:0] dbg_state_r;
    reg [15:0] k_abs_cnt;
    reg [15:0] k_abs_last;
    assign dbg_state = dbg_state_r;
`endif

    always @(posedge clk) begin
        if (!rst_n) begin
            state_r <= S_IDLE;
            cycles  <= 32'd0;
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
            sb_start         <= 1'b0;
            n_start          <= 1'b0;
            n_in_valid       <= 1'b0;
            n_in_last        <= 1'b0;
            pw_start         <= 1'b0;
            pw_in_valid      <= 1'b0;
            pw_in_last       <= 1'b0;
            pu_start         <= 1'b0;
            pu_byte_valid_in <= 1'b0;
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
            if (sb_done) sb_seen <= 1'b1;

            if (state_r != S_IDLE) cycles <= cycles + 32'd1;

            // ------- background keccak squeeze collectors --------------------
            // op #1 squeezes tr = SHAKE256(pk) while the FSM unpacks t1
            // (S_T1) and waits (S_TR); op #2 squeezes mu in S_MU.
            if (k_out_valid) begin
                if ((state_r == S_T1 || state_r == S_TR) && tr_cnt < 7'd64) begin
                    tr_r[8*tr_cnt[5:0] +: 8] <= k_out_byte;
                    tr_cnt <= tr_cnt + 7'd1;
                end else if (state_r == S_MU && mu_cnt < 8'd64) begin
                    mu_r[8*mu_cnt[5:0] +: 8] <= k_out_byte;
                    mu_cnt <= mu_cnt + 8'd1;
                end
            end
`ifdef OPENMLODSA_DEBUG
            // op#1 absorb diagnostics: count pk bytes fed to keccak and
            // record whether msg_last ever accompanied a byte.
            if (state_r == S_PK && k_msg_valid) begin
                k_abs_cnt <= k_abs_cnt + 16'd1;
                if (k_msg_last) k_abs_last <= 16'd1;
            end
            if (state_r == S_IDLE) begin
                k_abs_cnt <= 16'd0;
                k_abs_last <= 16'd0;
            end
`endif

            case (state_r)
            // ------------------------------------------------------- idle
            S_IDLE: begin
                result_valid <= 1'b0;
                if (start) begin
                    state_r <= S_PK;
                    ph_r    <= 3'd0;
                    pk_cnt  <= 16'd0;
                    mu_cnt  <= 8'd0;   tr_cnt  <= 7'd0;
                    sig_cnt <= 16'd0;
                    fc      <= 16'd0;  cc      <= 9'd0;
                    nt      <= 9'd0;   oc      <= 9'd0;
                    pt      <= 9'd0;   lp      <= 7'd0;
                    rs_cnt  <= 7'd0;   s_cnt   <= 4'd0;
                    r_cnt   <= 4'd0;
                    ht      <= 12'd0;
                    b_sig   <= 16'd0;  b_pk    <= 16'd0;
                    b_we    <= 16'd0;
                    b_a     <= 16'd0;  b_z     <= 16'd0;
                    b_t1    <= 16'd0;  b_w1    <= 16'd0;
                    b_a_r   <= 16'd0;  b_zh_r  <= 16'd0;
                    b_w1_r  <= 16'd0;
                    a_sel   <= A_A;    b_sel   <= B_ZH;
                    dst_sel <= D_ACC;  mv_step <= MV_MUL;
                    n_src   <= 8'd0;   n_base  <= 11'd0;
                    len_err <= 1'b0;   z_err   <= 1'b0;
                    h_err   <= 1'b0;   illegal_mu <= mu_en & ~test_mode;
                    c_match <= 1'b1;   ctxlen_r <= ctx_len;
                    sampler_sel <= 1'b0;
                    k_seen <= 1'b0;    n_seen <= 1'b0;
                    pw_seen<= 1'b0;    pu_seen <= 1'b0;
                    rn_seen<= 1'b0;    sb_seen <= 1'b0;
                    // keccak op #1: tr = SHAKE256(pk, 64); msg = pk stream
                    k_start     <= 1'b1;
                    k_shake128  <= 1'b0;
                    k_out_bytes <= 32'd64;
                end
            end

            // ------------------------------------------- pk capture (S_PK)
            S_PK: begin
                if (pk_valid) begin
                    if (pk_cnt < MAX_PK[15:0])
                        pk_buf[pk_cnt[11:0]] <= pk_byte;
                    if (pk_cnt < 32)
                        rho_r[8*pk_cnt[5:0] +: 8] <= pk_byte;
                    pk_cnt <= pk_cnt + 16'd1;
                    k_msg_valid <= 1'b1;      // live absorb
                    k_msg_byte  <= pk_byte;
                    k_msg_last  <= pk_last;
                    if (pk_last) begin
                        if ((pk_cnt + 16'd1) != pklen_r) len_err <= 1'b1;
                        state_r <= S_T1;
                        ph_r    <= 3'd0;
                        fc      <= 16'd0;
                        b_pk    <= 16'd32;
                        b_t1    <= 16'd0;
                        lp      <= 7'd0;
                    end
                end
            end

            // --------------------- t1 unpack from pk_buf (S_T1) -------------
            S_T1: begin
                case (ph_r)
                3'd0: begin
                    pu_start <= 1'b1;         // SIMPLE_BIT_UNPACK, b=1023
                    pu_op    <= 3'd1;
                    pu_pa    <= 20'd0;
                    pu_pb    <= 20'd1023;
                    fc       <= 16'd0;
                    cc       <= 9'd0;
                    ph_r     <= 3'd1;
                end
                3'd1: begin                   // feed 320 bytes of poly lp
                    pu_byte_valid_in <= 1'b1;
                    pu_byte_in       <= pk_buf[b_pk[11:0] + {1'b0, fc[10:0]}];
                    pu_in_last       <= (fc == 16'd319);
                    if (fc == 16'd319) begin
                        ph_r <= 3'd2;
                        fc   <= 16'd0;
                    end else begin
                        fc <= fc + 16'd1;
                    end
                end
                3'd2: begin                   // collect 256 coeffs -> t1_mem
                    if (pu_coeff_valid) begin
                        t1_mem[b_t1[10:0] + {2'b0, cc[8:0]}] <= pu_coeff_out[9:0];
                        cc <= cc + 9'd1;
                        if (cc == 9'd255) ph_r <= 3'd3;
                    end
                end
                default: begin                // wait done, advance
                    if (pu_seen) begin
                        pu_seen <= 1'b0;
                        b_pk <= b_pk + 16'd320;
                        b_t1 <= b_t1 + 16'd256;
                        lp   <= lp + 7'd1;
                        if (lp == {3'b0, k_r} - 7'd1) state_r <= S_TR;
                        else                  ph_r    <= 3'd0;
                    end
                end
                endcase
            end

            // ------------------------- tr wait (S_TR) -----------------------
            S_TR: begin
                if (k_seen) begin
                    k_seen <= 1'b0;
                    state_r <= S_MU_SEL;
                end
            end

            // ------------------------- mu path select -----------------------
            S_MU_SEL: begin
                if (mu_en && test_mode && !illegal_mu) begin
                    // mu injection: mu arrives on the mu stream; NO mu-hash
                    // session. Starting keccak here would open an absorb
                    // session that never gets msg_last (S_MU is skipped),
                    // so the core stays busy in S_ABSORB forever and every
                    // later k_start (ExpandA, c~ check) is ignored -> the
                    // FSM hangs waiting for k_seen. (tg7 first-test hang.)
                    state_r <= S_MU_INJ;
                    mu_cnt  <= 8'd0;
                end else begin
                    k_start     <= 1'b1;      // mu = SHAKE256(tr || M', 64)
                    k_shake128  <= 1'b0;
                    k_out_bytes <= 32'd64;
                    state_r <= S_MU;
                    ph_r    <= 3'd0;
                    fc      <= 16'd0;
                    mu_cnt  <= 8'd0;
                end
            end

            // ---------- mu = H(tr || 0x00 || len(ctx) || ctx || M) (S_MU) ---
            S_MU: begin
                case (ph_r)
                3'd0: begin                   // tr (64 bytes)
                    k_msg_valid <= 1'b1;
                    k_msg_byte  <= tr_r[8*fc[5:0] +: 8];
                    fc <= fc + 16'd1;
                    if (fc == 16'd63) begin
                        ph_r <= 3'd1;
                        fc   <= 16'd0;
                    end
                end
                3'd1: begin                   // M' header byte 0: 0x00
                    k_msg_valid <= 1'b1;
                    k_msg_byte  <= 8'h00;
                    ph_r <= 3'd2;
                end
                3'd2: begin                   // M' header byte 1: len(ctx)
                    k_msg_valid <= 1'b1;
                    k_msg_byte  <= ctxlen_r;
                    fc          <= 16'd0;
                    ph_r        <= (ctxlen_r == 8'd0) ? 3'd4 : 3'd3;
                end
                3'd3: begin                   // ctx
                    if (ctx_valid) begin
                        k_msg_valid <= 1'b1;
                        k_msg_byte  <= ctx_byte;
                        fc <= fc + 16'd1;
                        if (fc == {8'b0, ctxlen_r} - 16'd1) ph_r <= 3'd4;
                    end
                end
                3'd4: begin                   // M
                    if (msg_valid) begin
                        k_msg_valid <= 1'b1;
                        k_msg_byte  <= msg_byte;
                        k_msg_last  <= msg_last;
                        if (msg_last) ph_r <= 3'd5;
                    end else if (msg_last) begin
                        // Zero-length message: the Keccak absorb contract
                        // (keccak.v header) is a single cycle with
                        // msg_last=1 and msg_valid=0 — NO byte. k_msg_valid
                        // stays at its per-cycle default 0; pulse k_msg_last
                        // so Keccak pads right after the len(ctx) byte. (If
                        // this branch is missing, a valid+last terminator is
                        // absorbed as a stale message byte and mu is wrong.)
                        k_msg_last <= 1'b1;
                        ph_r       <= 3'd5;
                    end
                end
                default: begin                // wait for the mu squeeze
                    if (k_seen) begin
                        k_seen  <= 1'b0;
                        state_r <= S_SIG_CAP;
                        sig_cnt <= 16'd0;
                    end
                end
                endcase
            end

            // -------------------- mu injection (test only) ------------------
            S_MU_INJ: begin
                if (mu_valid) begin
                    mu_r[8*mu_cnt[5:0] +: 8] <= mu_byte;
                    mu_cnt <= mu_cnt + 8'd1;
                    if (mu_cnt == 8'd63) begin
                        state_r <= S_SIG_CAP;
                        sig_cnt <= 16'd0;
                    end
                end
            end

            // ------------------------ sig capture ---------------------------
            S_SIG_CAP: begin
                if (sig_valid) begin
                    if (sig_cnt < MAX_SIG[15:0])
                        sig_buf[sig_cnt[12:0]] <= sig_byte;
                    sig_cnt <= sig_cnt + 16'd1;
                    if (sig_last) begin
                        if ((sig_cnt + 16'd1) != siglen_r) len_err <= 1'b1;
                        state_r <= S_SIG_C;
                        fc      <= 16'd0;
                    end
                end
            end

            // --------------------- c~ capture from sig_buf ------------------
            S_SIG_C: begin
                ctilde_r[8*fc[5:0] +: 8] <= sig_buf[fc[12:0]];
                if (fc == {8'b0, clen_r} - 16'd1) begin
                    state_r <= S_SIG_Z;
                    ph_r    <= 3'd0;
                    fc      <= 16'd0;
                    cc      <= 9'd0;
                    lp      <= 7'd0;
                    b_sig   <= {8'b0, clen_r};
                    b_z     <= 16'd0;
                end else begin
                    fc <= fc + 16'd1;
                end
            end

            // --------------- z unpack per poly (S_SIG_Z) --------------------
            S_SIG_Z: begin
                case (ph_r)
                3'd0: begin
                    pu_start <= 1'b1;         // BIT_UNPACK a=gamma1-1, b=gamma1
                    pu_op    <= 3'd3;
                    pu_pa    <= gamma1m1_r;
                    pu_pb    <= gamma1_r;
                    fc       <= 16'd0;
                    cc       <= 9'd0;
                    ph_r     <= 3'd1;
                end
                3'd1: begin
                    pu_byte_valid_in <= 1'b1;
                    pu_byte_in       <= sig_buf[b_sig[12:0] + {2'b0, fc[10:0]}];
                    pu_in_last       <= (fc == zbytes_r - 16'd1);
                    if (fc == zbytes_r - 16'd1) begin
                        ph_r <= 3'd2;
                        fc   <= 16'd0;
                    end else begin
                        fc <= fc + 16'd1;
                    end
                end
                3'd2: begin
                    if (pu_coeff_valid) begin
                        z_mem[b_z[10:0] + {2'b0, cc[8:0]}] <= pu_coeff_out;
                        if (zbig) z_err <= 1'b1;
                        cc <= cc + 9'd1;
                        if (cc == 9'd255) ph_r <= 3'd3;
                    end
                end
                default: begin
                    if (pu_seen) begin
                        pu_seen <= 1'b0;
                        b_sig <= b_sig + zbytes_r;
                        b_z   <= b_z + 16'd256;
                        lp    <= lp + 7'd1;
                        if (lp == {3'b0, l_r} - 7'd1) begin
                            state_r <= S_SIG_H;
                            ph_r    <= 3'd0;
                            fc      <= 16'd0;
                            ht      <= 12'd0;
                        end else begin
                            ph_r <= 3'd0;
                            fc   <= 16'd0;
                            cc   <= 9'd0;
                        end
                    end
                end
                endcase
            end

            // ------------------- hint unpack (S_SIG_H) ----------------------
            S_SIG_H: begin
                // op-5's err can pulse in ANY phase: the S_HUT trailing check
                // runs AFTER the final coeff bit is emitted, by which time
                // phase 2 has exited to phase 3 (wycheproof tcId=17
                // trailing-nonzero slipped through until this covered all
                // phases). Latch unconditionally, every cycle of S_SIG_H.
                if (pu_err) h_err <= 1'b1;
                case (ph_r)
                3'd0: begin
                    pu_start <= 1'b1;         // HINT_BIT_UNPACK a=omega, b=k
                    pu_op    <= 3'd5;
                    pu_pa    <= {12'b0, omega_r};
                    pu_pb    <= {16'b0, k_r};
                    fc       <= 16'd0;
                    cc       <= 9'd0;
                    ht       <= 12'd0;
                    ph_r     <= 3'd1;
                end
                3'd1: begin
                    pu_byte_valid_in <= 1'b1;
                    pu_byte_in       <= sig_buf[b_sig[12:0] + {2'b0, fc[10:0]}];
                    pu_in_last       <= (fc == hk - 16'd1);
                    if (fc == hk - 16'd1) begin
                        ph_r <= 3'd2;
                        fc   <= 16'd0;
                    end else begin
                        fc <= fc + 16'd1;
                    end
                end
                3'd2: begin
                    if (pu_coeff_valid) begin
                        h_mem[ht[10:0]] <= pu_coeff_out[0];
                        ht <= ht + 12'd1;
                        if (ht == {k_r, 8'b0} - 12'd1) ph_r <= 3'd3;
                    end
                    // op 5's error path bails early without emitting all
                    // k*256 bits (done still fires): exit on the done-latch;
                    // h_err (latched above) forces result_valid=0 in S_RES.
                    if (pu_seen) begin
                        pu_seen <= 1'b0;
                        state_r <= S_A_SEED;
                        ph_r    <= 3'd0;
                        fc      <= 16'd0;
                        cc      <= 9'd0;
                        rs_cnt  <= 7'd0;
                        s_cnt   <= 4'd0;
                        r_cnt   <= 4'd0;
                        b_a     <= 16'd0;
                    end
                end
                default: begin
                    if (pu_seen) begin
                        pu_seen <= 1'b0;
                        state_r <= S_A_SEED;
                        ph_r    <= 3'd0;
                        fc      <= 16'd0;
                        cc      <= 9'd0;
                        rs_cnt  <= 7'd0;
                        s_cnt   <= 4'd0;
                        r_cnt   <= 4'd0;
                        b_a     <= 16'd0;
                    end
                end
                endcase
            end

            // ------------- ExpandA poly: seed feed (S_A_SEED) ---------------
            S_A_SEED: begin
                case (ph_r)
                3'd0: begin
                    k_start     <= 1'b1;      // SHAKE128, 2048-byte ceiling
                    k_shake128  <= 1'b1;
                    k_out_bytes <= 32'd2048;
                    rn_start    <= 1'b1;
                    sampler_sel <= 1'b0;
                    k_seen      <= 1'b0;
                    rn_seen     <= 1'b0;
                    fc          <= 16'd0;
                    cc          <= 9'd0;
                    ph_r        <= 3'd1;
                end
                3'd1: begin                   // seed = rho || s || r (34 B)
                    k_msg_valid <= 1'b1;
                    k_msg_byte  <= (fc < 16'd32)  ? rho_r[8*fc[5:0] +: 8]
                                     : (fc == 16'd32 ? {4'b0, s_cnt}
                                                      : {4'b0, r_cnt});
                    k_msg_last  <= (fc == 16'd33);
                    if (fc == 16'd33) begin
                        ph_r <= 3'd2;
                        fc   <= 16'd0;
                    end else begin
                        fc <= fc + 16'd1;
                    end
                end
                default: begin                // run: squeeze->FIFO->rejntt
                    fifo_push_valid <= k_out_valid;
                    if (rn_coeff_valid) begin
                        a_mem[b_a[13:0] + {5'b0, cc[8:0]}] <= rn_coeff;
                        cc <= cc + 9'd1;
                    end
                    // rejntt.done pulses one cycle AFTER its last coeff_valid,
                    // so rn_seen and rn_coeff_valid never coincide; leave ph=2
                    // on rn_seen alone (all 256 coeffs are already stored).
                    if (rn_seen) state_r <= S_A_DRAIN;
                end
                endcase
            end

            S_A_DRAIN: begin
                drain_en        <= 1'b1;
                fifo_push_valid <= 1'b0;  // stop squeezing; drain the FIFO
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
                    if (rs_cnt == rs_end - 7'd1) begin
                        state_r <= S_C_SEED;
                    end else begin
                        state_r <= S_A_SEED;
                    end
                    ph_r <= 3'd0;
                    fc   <= 16'd0;
                    cc   <= 9'd0;
                end
            end

            // ------------- challenge: siball seed feed (S_C_SEED) -----------
            S_C_SEED: begin
                case (ph_r)
                3'd0: begin
                    k_start     <= 1'b1;      // SHAKE256, 168-byte ceiling
                    k_shake128  <= 1'b0;
                    k_out_bytes <= 32'd168;
                    sb_start    <= 1'b1;
                    sampler_sel <= 1'b1;
                    k_seen      <= 1'b0;
                    sb_seen     <= 1'b0;
                    fc          <= 16'd0;
                    cc          <= 9'd0;
                    ph_r        <= 3'd1;
                end
                3'd1: begin                   // feed c~ bytes
                    k_msg_valid <= 1'b1;
                    k_msg_byte  <= ctilde_r[8*fc[5:0] +: 8];
                    k_msg_last  <= (fc == {8'b0, clen_r} - 16'd1);
                    fc <= fc + 16'd1;
                    if (fc == {8'b0, clen_r} - 16'd1) ph_r <= 3'd2;
                end
                default: begin
                    fifo_push_valid <= k_out_valid;
                    if (sb_coeff_valid) begin
                        c_mem[cc[7:0]] <= sb_coeff;
                        cc <= cc + 9'd1;
                    end
                    if (sb_seen) begin
                        sb_seen <= 1'b0;
                        state_r <= S_C_DRAIN;
                    end
                end
                endcase
            end

            S_C_DRAIN: begin
                drain_en        <= 1'b1;
                fifo_push_valid <= 1'b0;  // stop squeezing; drain the FIFO
                if (k_seen && fifo_empty) begin
                    k_seen  <= 1'b0;
                    state_r <= S_C_NTT;
                    ph_r    <= 3'd0;
                    nt      <= 9'd0;
                    oc      <= 9'd0;
                    n_src   <= 8'd0;
                    n_base  <= 11'd0;
                    n_inverse <= 1'b0;
                    n_seen  <= 1'b0;
                end
            end

            // ------------------- chat = NTT(c) (S_C_NTT) --------------------
            S_C_NTT: begin
                case (ph_r)
                3'd0: begin
                    n_start <= 1'b1;
                    n_seen  <= 1'b0;
                    nt      <= 9'd0;
                    ph_r    <= 3'd1;
                end
                3'd1: begin                   // feed 256 coeffs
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
                3'd2: begin                   // collect 256 -> chat_mem
                    if (n_out_valid) begin
                        chat_mem[oc[7:0]] <= n_out_coeff;
                        oc <= oc + 9'd1;
                    end
                    if (oc == 9'd256) ph_r <= 3'd3;
                end
                default: begin
                    if (n_seen) begin
                        n_seen  <= 1'b0;
                        state_r <= S_Z;
                        ph_r    <= 3'd0;
                        nt      <= 9'd0;
                        lp      <= 7'd0;
                        b_z     <= 16'd0;
                        n_src   <= 8'd1;
                        n_base  <= 11'd0;
                    end
                end
                endcase
            end

            // ------------------- zhat_j = NTT(z_j) (S_Z) --------------------
            S_Z: begin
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
                3'd2: begin
                    if (n_out_valid) begin
                        zhat_mem[b_z[10:0] + {2'b0, oc[8:0]}] <= n_out_coeff;
                        oc <= oc + 9'd1;
                    end
                    if (oc == 9'd256) ph_r <= 3'd3;
                end
                default: begin
                    if (n_seen) begin
                        n_seen <= 1'b0;
                        b_z    <= b_z + 16'd256;
                        n_base <= n_base + 11'd256;   // next z poly feed base
                        lp     <= lp + 7'd1;
                        nt     <= 9'd0;
                        if (lp == {3'b0, l_r} - 7'd1) begin
                            // S_T reuses lp as its own k-iteration counter:
                            // reset here, else it inherits l_r and either
                            // exits early (-65/-87: t1d left X) or runs
                            // ~128 wasted NTTs until lp wraps (-44).
                            state_r <= S_T;
                            ph_r    <= 3'd0;
                            lp      <= 7'd0;
                            b_t1    <= 16'd0;
                            n_src   <= 8'd2;
                            n_base  <= 11'd0;
                        end else begin
                            ph_r <= 3'd0;
                        end
                    end
                end
                endcase
            end

            // ------------------- t1d_i = NTT(t1_i << 13) (S_T) --------------
            S_T: begin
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
                3'd2: begin
                    if (n_out_valid) begin
                        t1d_mem[b_t1[10:0] + {2'b0, oc[8:0]}] <= n_out_coeff;
                        oc <= oc + 9'd1;
                    end
                    if (oc == 9'd256) ph_r <= 3'd3;
                end
                default: begin
                    if (n_seen) begin
                        n_seen <= 1'b0;
                        b_t1    <= b_t1 + 16'd256;
                        n_base  <= n_base + 11'd256;  // next t1 poly feed base
                        lp      <= lp + 7'd1;
                        nt      <= 9'd0;
                        if (lp == {3'b0, k_r} - 7'd1) begin
                            state_r <= S_MV;
                            ph_r    <= 3'd0;
                            lp      <= 7'd0;
                            mv_step <= MV_MUL;
                            s_cnt   <= 4'd0;   // reused as lj (column idx)
                            b_a_r   <= 16'd0;
                            b_zh_r  <= 16'd0;
                            b_w1_r  <= 16'd0;
                            a_sel   <= A_A;
                            b_sel   <= B_ZH;
                            dst_sel <= D_ACC;
                            pt      <= 9'd0;
                            oc      <= 9'd0;
                            n_src   <= 8'd3;
                            n_base  <= 11'd0;
                            n_inverse <= 1'b1;
                        end else begin
                            ph_r <= 3'd0;
                        end
                    end
                end
                endcase
            end

            // ---------------- matrix-vector (S_MV) --------------------------
            // s_cnt doubles as the column index lj within the row.
            S_MV: begin
                case (ph_r)
                3'd0: begin
                    pw_start <= 1'b1;
                    pw_seen  <= 1'b0;
                    pt       <= 9'd0;
                    oc       <= 9'd0;
                    // Raise valid BEFORE the first ph=1 cycle: the
                    // registered valid would otherwise lag pt by one, so
                    // operand 0 would never be processed. Operand 0 is
                    // re-fed once during the ph=2 drain (valid is still
                    // high on the first drain cycle); the oc != 256 guard
                    // in ph=1/ph=2 drops that stray result, which matters
                    // for read-modify-write passes (MV_ADD re-reads acc).
                    pw_in_valid <= 1'b1;
                    case (mv_step)
                    MV_MUL: begin
                        pw_op  <= 4'd2;
                        a_sel  <= A_A;
                        b_sel  <= B_ZH;
                        dst_sel<= (s_cnt == 4'd0) ? D_ACC : D_PROD;
                    end
                    MV_ADD: begin
                        pw_op  <= 4'd0;
                        a_sel  <= A_ACC;
                        b_sel  <= B_PROD;
                        dst_sel<= D_ACC;
                    end
                    MV_MULF: begin
                        pw_op  <= 4'd2;
                        a_sel  <= A_CHAT;
                        b_sel  <= B_T1D;
                        dst_sel<= D_PROD;
                    end
                    default: begin  // MV_SUBF
                        pw_op  <= 4'd1;
                        a_sel  <= A_ACC;
                        b_sel  <= B_PROD;
                        dst_sel<= D_WACC;
                    end
                    endcase
                    ph_r <= 3'd1;
                end
                3'd1: begin                   // concurrent feed + collect
                    pw_in_valid <= 1'b1;
                    pw_in_last  <= (pt == 9'd255);
                    // oc guard drops the 257th (stray) result: operand 0 is
                    // re-fed during the ph=2 drain, and for read-modify-write
                    // passes (MV_ADD) its re-read of acc[0] would double-apply
                    // the op when the stray lands back on oc[7:0] == 0.
                    if (pw_out_valid && (oc != 9'd256)) begin
                        case (dst_sel)
                        D_ACC:  acc_mem[oc[7:0]]       <= pw_r_out;
                        D_PROD: prod_mem[oc[7:0]]     <= pw_r_out;
                        D_WACC: wacc_mem[b_w1_r[10:0] + {2'b0, oc[8:0]}] <= pw_r_out;
                        default: w1_mem[b_w1_r[10:0] + {2'b0, oc[8:0]}]  <= pw_r_out;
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
                    if (pw_out_valid && (oc != 9'd256)) begin  // see ph=1 guard
                        case (dst_sel)
                        D_ACC:  acc_mem[oc[7:0]]       <= pw_r_out;
                        D_PROD: prod_mem[oc[7:0]]     <= pw_r_out;
                        D_WACC: wacc_mem[b_w1_r[10:0] + {2'b0, oc[8:0]}] <= pw_r_out;
                        default: w1_mem[b_w1_r[10:0] + {2'b0, oc[8:0]}]  <= pw_r_out;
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
                            b_a_r  <= b_a_r + 16'd256;
                            b_zh_r <= b_zh_r + 16'd256;
                            if (s_cnt == 4'd0) begin
                                mv_step <= MV_MUL;
                                s_cnt   <= s_cnt + 4'd1;
                            end else begin
                                mv_step <= MV_ADD;
                            end
                        end
                        MV_ADD: begin
                            if (s_cnt == l_r - 4'd1) begin
                                mv_step <= MV_MULF;
                            end else begin
                                mv_step <= MV_MUL;
                                s_cnt   <= s_cnt + 4'd1;
                            end
                        end
                        MV_MULF: mv_step <= MV_SUBF;
                        default: begin       // MV_SUBF: row complete
                            b_w1_r <= b_w1_r + 16'd256;
                            b_zh_r <= 16'd0;
                            lp     <= lp + 7'd1;
                            if (lp == {3'b0, k_r} - 7'd1) begin
                                state_r <= S_INTT;
                                ph_r    <= 3'd0;
                                nt      <= 9'd0;
                                oc      <= 9'd0;
                                lp      <= 7'd0;
                                b_w1_r  <= 16'd0;
                                n_seen  <= 1'b0;
                            end else begin
                                mv_step <= MV_MUL;
                                s_cnt   <= 4'd0;
                            end
                        end
                        endcase
                        if (mv_step != MV_SUBF || lp != {3'b0, k_r} - 7'd1)
                            ph_r <= 3'd0;
                    end
                end
                endcase
            end

            // ------------------- wapp_i = INTT(wacc_i) (S_INTT) -------------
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
                3'd2: begin
                    if (n_out_valid) begin
                        wapp_mem[b_w1[10:0] + {2'b0, oc[8:0]}] <= n_out_coeff;
                        oc <= oc + 9'd1;
                    end
                    if (oc == 9'd256) ph_r <= 3'd3;
                end
                default: begin
                    if (n_seen) begin
                        n_seen <= 1'b0;
                        b_w1   <= b_w1 + 16'd256;
                        n_base <= n_base + 11'd256;  // next wacc poly feed base
                        lp     <= lp + 7'd1;
                        nt     <= 9'd0;
                        if (lp == {3'b0, k_r} - 7'd1) begin
                            state_r <= S_HINT;
                            ph_r    <= 3'd0;
                            lp      <= 7'd0;
                            b_w1_r  <= 16'd0;
                            pt      <= 9'd0;
                            oc      <= 9'd0;
                            a_sel   <= A_HBIT;
                            b_sel   <= B_WAPP;
                            dst_sel <= D_W1;
                            pw_op   <= 4'd8;
                        end else begin
                            ph_r <= 3'd0;
                        end
                    end
                end
                endcase
            end

            // ------------------- w1 = USEHINT(h, wapp) (S_HINT) -------------
            S_HINT: begin
                case (ph_r)
                3'd0: begin
                    pw_start <= 1'b1;
                    pw_seen  <= 1'b0;
                    pt       <= 9'd0;
                    oc       <= 9'd0;
                    pw_in_valid <= 1'b1;   // see S_MV ph=0: valid leads pt
                    ph_r     <= 3'd1;
                end
                3'd1: begin
                    pw_in_valid <= 1'b1;
                    pw_in_last  <= (pt == 9'd255);
                    if (pw_out_valid && (oc != 9'd256)) begin  // stray guard
                        w1_mem[b_w1_r[10:0] + {2'b0, oc[8:0]}] <= pw_r_out;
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
                    if (pw_out_valid && (oc != 9'd256)) begin  // stray guard
                        w1_mem[b_w1_r[10:0] + {2'b0, oc[8:0]}] <= pw_r_out;
                        oc <= oc + 9'd1;
                    end
                    if (oc == 9'd256) ph_r <= 3'd3;
                end
                default: begin
                    if (pw_seen) begin
                        pw_seen <= 1'b0;
                        b_w1_r <= b_w1_r + 16'd256;
                        lp     <= lp + 7'd1;
                        pt     <= 9'd0;
                        oc     <= 9'd0;
                        if (lp == {3'b0, k_r} - 7'd1) begin
                            state_r <= S_WE;
                            ph_r    <= 3'd0;
                            fc      <= 16'd0;
                            cc      <= 9'd0;
                            b_w1    <= 16'd0;
                            b_we    <= 16'd0;
                            lp      <= 7'd0;
                            pu_seen <= 1'b0;
                        end else begin
                            ph_r <= 3'd0;
                        end
                    end
                end
                endcase
            end

            // ------------------- w1Encode (S_WE) ----------------------------
            S_WE: begin
                case (ph_r)
                3'd0: begin
                    pu_start <= 1'b1;         // SIMPLE_BIT_PACK, b = m1
                    pu_op    <= 3'd0;
                    pu_pa    <= 20'd0;
                    pu_pb    <= {4'b0, m1_r[15:0]};
                    fc       <= 16'd0;
                    cc       <= 9'd0;
                    ph_r     <= 3'd1;
                end
                3'd1: begin                   // feed 256 coeffs
                    pu_coeff_valid_in <= 1'b1;
                    pu_coeff_in      <= w1_mem[b_w1[10:0] + {3'b0, fc[7:0]}];
                    pu_in_last       <= (fc == 16'd255);
                    if (fc == 16'd255) begin
                        ph_r <= 3'd2;
                        fc   <= 16'd0;
                    end else begin
                        fc <= fc + 16'd1;
                    end
                end
                3'd2: begin                   // collect encb_r bytes
                    if (pu_byte_valid) begin
                        w1enc_buf[b_we[9:0] + {1'b0, cc[8:0]}] <= pu_byte_out;
                        cc <= cc + 9'd1;
                        if (cc == encb_r[8:0] - 9'd1) begin
                            ph_r <= 3'd3;
                            cc   <= 9'd0;
                        end
                    end
                end
                default: begin
                    if (pu_seen) begin
                        pu_seen <= 1'b0;
                        b_we <= b_we + encb_r;
                        b_w1 <= b_w1 + 16'd256;
                        lp   <= lp + 7'd1;
                        fc   <= 16'd0;
                        if (lp == {3'b0, k_r} - 7'd1) begin
                            state_r <= S_C2;
                            ph_r    <= 3'd0;
                            fc      <= 16'd0;
                            cc      <= 9'd0;
                            k_seen  <= 1'b0;
                        end else begin
                            ph_r <= 3'd0;
                        end
                    end
                end
                endcase
            end

            // ------------------- c2' hash + compare (S_C2) ------------------
            S_C2: begin
                case (ph_r)
                3'd0: begin
                    k_start     <= 1'b1;      // SHAKE256(mu || w1enc, clen)
                    k_shake128  <= 1'b0;
                    k_out_bytes <= {24'b0, clen_r};
                    fc          <= 16'd0;
                    cc          <= 9'd0;
                    ph_r        <= 3'd1;
                end
                3'd1: begin                   // feed mu_r || w1enc_buf
                    // Gated on absorb_ok: mu||w1enc (64+encb > rate) crosses
                    // rate boundaries, and an ungated registered feed would
                    // lose bytes presented during the boundary permutations.
                    if (k_absorb_ok) begin
                        k_msg_valid <= 1'b1;
                        k_msg_byte  <= (fc < 16'd64) ? mu_r[8*fc[5:0] +: 8]
                                                     : w1enc_buf[w1_addr];
                        k_msg_last  <= (fc == ctot - 16'd1);
                        fc <= fc + 16'd1;
                        if (fc == ctot - 16'd1) ph_r <= 3'd2;
                    end
                end
                default: begin                // compare squeezed vs ctilde_r
                    if (k_out_valid) begin
                        // Case-inequality: an X squeezed byte (unwritten
                        // w1enc_buf, X propagation) must FAIL, not evaluate
                        // to X — plain != would leave c_match untouched and
                        // vacuously pass expected-FAIL vectors.
                        if (k_out_byte !== ctilde_r[8*cc[5:0] +: 8])
                            c_match <= 1'b0;
                        cc <= cc + 9'd1;
                    end
                    if (k_seen) begin
                        k_seen <= 1'b0;
                        state_r <= S_RES;
                    end
                end
                endcase
            end

            // ------------------------- result -------------------------------
            S_RES: begin
                result_valid <= ~(len_err | z_err | h_err | illegal_mu)
                                 & c_match;
                done   <= 1'b1;
                state_r <= S_IDLE;
            end

            default: state_r <= S_IDLE;
            endcase
        end
    end

`ifdef OPENMLODSA_TRACE
    // Trace the first S_MV window (row 0, passes MUL j=0 + ADD j=1 ...) to
    // localise the acc[0] corruption. Simulation-only; lint-excluded.
    reg [31:0] tr_cyc;
    reg        tr_on;
    always @(posedge clk) begin
        if (!rst_n) begin
            tr_cyc <= 32'd0;
            tr_on  <= 1'b0;
        end else begin
            if (!tr_on && state_r == S_MV) begin
                tr_on  <= 1'b1;
                tr_cyc <= 32'd0;
            end else if (tr_on) begin
                tr_cyc <= tr_cyc + 32'd1;
                if (tr_cyc < 32'd300)
                    $display("TR %0d ph=%0d mv=%0d sc=%0d pt=%0d oc=%0d iv=%b il=%b op=%0d as=%0d bs=%0d ds=%0d ov=%b ua=%h ub=%h or=%h",
                             tr_cyc, ph_r, mv_step, s_cnt, pt, oc,
                             pw_in_valid, pw_in_last, pw_op,
                             a_sel, b_sel, dst_sel, pw_out_valid,
                             pw_a_mux, pw_b_mux, pw_r_out);
                if (tr_cyc >= 32'd299)
                    tr_on <= 1'b0;
            end
        end
    end
`endif

`ifdef OPENMLODSA_DEBUG
    // lp provenance trace: S_Z->S_T handoff and S_T per-iteration values
    always @(posedge clk) begin
        if (rst_n) begin
            if (state_r == S_Z && ph_r == 3'd3 && n_seen)
                $display("OML_LP S_Z exit: lp=%0d l_r=%0d k_r=%0d",
                         lp, l_r, k_r);
            if (state_r == S_T && ph_r == 3'd3 && n_seen)
                $display("OML_LP S_T iter: lp=%0d exitcond=%0d",
                         lp, (lp == {3'b0, k_r} - 7'd1));
        end
    end

    // Debug-only datapath dump: on the done pulse, write every pipeline
    // memory to /tmp via $writememh (Icarus) so a cocotb test can compare
    // each stage against the golden model intermediate-by-intermediate.
    // Excluded from verilator lint (the define is simulation-only).
    always @(posedge clk) begin
        if (rst_n && done) begin
            $writememh("/tmp/oml_dbg_a.hex",     a_mem);
            $writememh("/tmp/oml_dbg_acc.hex",   acc_mem);
            $writememh("/tmp/oml_dbg_prod.hex",  prod_mem);
            $writememh("/tmp/oml_dbg_z.hex",     z_mem);
            $writememh("/tmp/oml_dbg_zhat.hex",  zhat_mem);
            $writememh("/tmp/oml_dbg_t1.hex",    t1_mem);
            $writememh("/tmp/oml_dbg_t1d.hex",   t1d_mem);
            $writememh("/tmp/oml_dbg_wacc.hex",  wacc_mem);
            $writememh("/tmp/oml_dbg_wapp.hex",  wapp_mem);
            $writememh("/tmp/oml_dbg_w1.hex",    w1_mem);
            $writememh("/tmp/oml_dbg_h.hex",     h_mem);
            $writememh("/tmp/oml_dbg_chat.hex",  chat_mem);
            $writememh("/tmp/oml_dbg_c.hex",     c_mem);
            $writememh("/tmp/oml_dbg_w1enc.hex", w1enc_buf);
            $display("OML_ABS cnt=%0d last_seen=%0d", k_abs_cnt, k_abs_last);
        end
    end
`endif

endmodule

`endif // MLDSA_VERIFY_TOP_V
