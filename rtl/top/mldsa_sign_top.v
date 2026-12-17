// SPDX-License-Identifier: Apache-2.0
// mldsa_sign_top: ML-DSA (FIPS 204) Sign datapath + control FSM (v1).
//
// Implements FIPS 204 Algorithm 7 (sign_internal); golden oracle is
// model/mldsa_ref.py::sign_internal():
//   (rho,K,tr,s1,s2,t0) = skDecode(sk)
//   s1_hat/s2_hat/t0_hat = NTT(s1/s2/t0);  A_hat = ExpandA(rho)
//   mu  = SHAKE256(tr || M', 64)            (or injected mu, test-only)
//   rho_dd = SHAKE256(K || rnd || mu, 64)
//   loop (kappa += l on rejection):
//     y = ExpandMask(rho_dd, kappa)         per-poly SHAKE256(rho_dd||LE16(kappa+r))
//     w_hat = A_hat * NTT(y);  w = INTT(w_hat)
//     c~ = SHAKE256(mu || W1Encode(HighBits(w)), clen)
//     c = SampleInBall(c~);  c_hat = NTT(c)
//     cs1 = Center(INTT(c_hat*s1_hat));  cs2 = Center(INTT(c_hat*s2_hat))
//     z = y + cs1 (signed, NOT reduced);  r0 = LowBits(w - cs2)
//     reject if ||z||inf >= gamma1-beta or ||r0||inf >= gamma2-beta
//     ct0 = Center(INTT(c_hat*t0_hat))
//     h = MakeHint(-ct0, w - cs2 + ct0)
//     reject if ||ct0||inf >= gamma2 or weight(h) > omega
//   sigma = c~ || BitPack(z, gamma1-1, gamma1) || HintBitPack(h, omega)
//
// v1 notes (house style = mldsa_verify_top.v / mldsa_keygen_top.v,
// docs/adr/ADR-0002):
//  - Single shared keccak/ntt/pointwise/packunpack + three byte-stream
//    samplers (rejntt/siball/expandmask), time-multiplexed by the FSM;
//    register-file storage (BRAM migration via mem_wrap is M4).
//  - Verify-after-sign (BRIEF section 6): S_VFY re-computes all four
//    rejection statistics from the stored arrays with SEPARATE
//    accumulators before any sigma byte is released; fault_en (test_mode-
//    gated) forces the failure path for negative tests. A rejection-loop
//    cap (MAX_LOOP) bounds pathological inputs. Any error -> S_ZERO.
//  - Zeroize (S_ZERO): every secret-storage array and scalar is cleared on
//    BOTH the success and the error path. a_mem is public (rho is carried
//    in pk) and sig_buf holds the released sigma (or is never written on
//    error): neither is cleared. sec_zeroed observes completion.
//  - Deterministic signing (rnd == 0^32) is lifecycle-gated: without
//    test_mode it runs the full datapath (constant timing) but forces
//    result_ok=0. mu injection (mu_en) and fault_en are test_mode-only.
//  - Unit `done` pulses are latched into *_seen flags (1-cycle pulse
//    safety). Keccak byte feeds are gated by absorb_ok (rate-boundary
//    permutations drop ungated msg_valid).
//  - Every FSM loop state re-arms its counters at entry (M2 S_Z->S_T lp
//    leak lesson); group transitions in S_NTT/S_CXYZ reset lp explicitly.
//  - Reset policy (ADR-0002): control state + stream handshakes reset;
//    config regs load-on-use at start; datapath memories are loaded before
//    first read (intentionally unreset, like ntt.v).

`default_nettype none

`ifndef MLDSA_SIGN_TOP_V
`define MLDSA_SIGN_TOP_V

module mldsa_sign_top #(
    parameter integer MAX_SK   = 4896, // 128 + 15*96 + 8*416 (worst set)
    parameter integer MAX_SIG  = 4627, // 64 + 7*640 + 83
    parameter integer A_POLYS  = 56,   // k*l max (8*7)
    parameter integer P_POLYS  = 8,    // k max
    parameter integer MAX_LOOP = 256   // rejection-loop cap (error path)
) (
    input  wire        clk,
    input  wire        rst_n,          // synchronous, active-low
    input  wire        start,          // 1-cycle pulse
    input  wire [1:0]  ps_sel,         // 0: -44, 1: -65, 2: -87
    input  wire        test_mode,      // lifecycle gate: det-rnd, mu inj, fault
    input  wire        mu_en,          // test_mode only: inject mu (no M' hash)
    input  wire        fault_en,       // test_mode only: force verify-after-sign fail
    input  wire [7:0]  ctx_len,        // context length (<= 255)
    // secret-key input stream: 128 + (l+k)*sbytes + k*416 bytes
    input  wire [7:0]  sk_byte,
    input  wire        sk_valid,
    output wire        sk_ready,
    input  wire        sk_last,        // qualifies the final sk_valid cycle
    // randomness input stream (TRNG interface): 32 bytes
    input  wire [7:0]  rnd_byte,
    input  wire        rnd_valid,
    output wire        rnd_ready,
    // context stream (hash path; consumed after the sk/rnd streams)
    input  wire [7:0]  ctx_byte,
    input  wire        ctx_valid,
    output wire        ctx_ready,
    // message stream (raw M; hash path)
    input  wire [7:0]  msg_byte,
    input  wire        msg_valid,
    output wire        msg_ready,
    input  wire        msg_last,
    // mu injection stream (test_mode only): 64 bytes
    input  wire [7:0]  mu_byte,
    input  wire        mu_valid,
    output wire        mu_ready,
    // signature output stream: clen + l*zbytes + omega + k bytes
    output reg  [7:0]  sig_byte,
    output reg         sig_valid,
    output reg         sig_last,       // with the final sig byte
    input  wire        sig_ready,
    // results
    output reg         busy,           // high from start until done
    output reg         done,           // 1-cycle pulse (final result valid)
    output reg         result_valid,   // held until next start
    output reg         result_ok,      // 1: sigma released; 0: error
    output reg         sec_zeroed,     // 1: zeroize completed (any path)
    output reg  [31:0] cycles
`ifdef OPENMLODSA_DEBUG
    ,
    output wire [5:0]  dbg_state
`endif
);

    // ------------------------------------------------------------ constants
    localparam [22:0] Q    = 23'd8380417;
    localparam [22:0] Q_M1 = 23'd8380416;
    localparam [22:0] Q_H  = 23'd4190208;   // (q-1)/2: centered-reduction bound
    localparam [24:0] Q25  = 25'd8380417;

    // --------------------------------------------- latched parameters
    // (loaded on start before first use; ADR-0002 reset policy: config regs
    //  load-on-use). Canonical constants per model/mldsa_ref.py PARAMS.
    reg [3:0]  k_r, l_r;
    reg [3:0]  eta_r;        // 2 or 4
    reg [9:0]  sbytes_r;     // sk bytes per s polynomial: 96 / 128
    reg [12:0] sklen_r;      // max 4896 (-87): 13 bits
    reg [7:0]  clen_r;       // c~ bytes: 32 / 48 / 64
    reg [9:0]  zbytes_r;     // sig bytes per z polynomial: 576 / 640
    reg [7:0]  omega_r;
    reg [7:0]  tau_r;
    reg [12:0] siglen_r;     // max 4627 (-87): 13 bits
    reg [19:0] gamma1_r;     // 2^17 / 2^19
    reg [19:0] gamma1m1_r;
    reg [9:0]  em_bytes_r;   // ExpandMask bytes per poly: 576 / 640
    reg [22:0] zlim_r;       // gamma1 - beta
    reg [22:0] r0lim_r;      // gamma2 - beta
    reg [22:0] g2lim_r;      // gamma2
    reg [15:0] m1_r;         // W1Encode bound: 43 / 15
    reg [9:0]  we_bpc_r;     // w1enc bytes per poly: 192 / 128
    reg        g2sel_r;      // gamma2 select for pointwise: 0 (-44) / 1
    reg [7:0]  ctxlen_r;

    always @(posedge clk) begin
        if (start) begin
            case (ps_sel)
                2'd0: begin k_r <= 4'd4; l_r <= 4'd4; eta_r <= 4'd2;
                            sbytes_r <= 10'd96;  sklen_r <= 13'd2560;
                            clen_r <= 8'd32; zbytes_r <= 10'd576;
                            omega_r <= 8'd80; tau_r <= 8'd39;
                            siglen_r <= 13'd2420;
                            gamma1_r <= 20'd131072; gamma1m1_r <= 20'd131071;
                            em_bytes_r <= 10'd576;
                            zlim_r <= 23'd130994; r0lim_r <= 23'd95154;
                            g2lim_r <= 23'd95232;
                            m1_r <= 16'd43; we_bpc_r <= 10'd192;
                            g2sel_r <= 1'b0; end
                2'd1: begin k_r <= 4'd6; l_r <= 4'd5; eta_r <= 4'd4;
                            sbytes_r <= 10'd128; sklen_r <= 13'd4032;
                            clen_r <= 8'd48; zbytes_r <= 10'd640;
                            omega_r <= 8'd55; tau_r <= 8'd49;
                            siglen_r <= 13'd3309;
                            gamma1_r <= 20'd524288; gamma1m1_r <= 20'd524287;
                            em_bytes_r <= 10'd640;
                            zlim_r <= 23'd524092; r0lim_r <= 23'd261692;
                            g2lim_r <= 23'd261888;
                            m1_r <= 16'd15; we_bpc_r <= 10'd128;
                            g2sel_r <= 1'b1; end
                default: begin k_r <= 4'd8; l_r <= 4'd7; eta_r <= 4'd2;
                            sbytes_r <= 10'd96;  sklen_r <= 13'd4896;
                            clen_r <= 8'd64; zbytes_r <= 10'd640;
                            omega_r <= 8'd75; tau_r <= 8'd60;
                            siglen_r <= 13'd4627;
                            gamma1_r <= 20'd524288; gamma1m1_r <= 20'd524287;
                            em_bytes_r <= 10'd640;
                            zlim_r <= 23'd524168; r0lim_r <= 23'd261768;
                            g2lim_r <= 23'd261888;
                            m1_r <= 16'd15; we_bpc_r <= 10'd128;
                            g2sel_r <= 1'b1; end
            endcase
            ctxlen_r <= ctx_len;
        end
    end

    // ------------------------------------------------------------- storage
    reg [7:0]   sk_buf   [0:MAX_SK-1];
    reg [7:0]   sig_buf  [0:MAX_SIG-1];
    reg [7:0]   rnd_buf  [0:31];
    reg [255:0] rho_r;
    reg [255:0] K_r;
    reg [511:0] tr_r;
    reg [511:0] mu_r;
    reg [511:0] rho_dd_r;
    reg [511:0] ctilde_r;
    reg [22:0]  a_mem    [0:A_POLYS*256-1];   // ExpandA (public: rho is in pk)
    reg [22:0]  s1_mem   [0:P_POLYS*256-1];   // signed [-eta, eta]
    reg [22:0]  s2_mem   [0:P_POLYS*256-1];   // signed [-eta, eta]
    reg [22:0]  t0_mem   [0:P_POLYS*256-1];   // signed [-4095, 4096]
    reg [22:0]  s1hat_mem[0:P_POLYS*256-1];   // NTT(s1), residues
    reg [22:0]  s2hat_mem[0:P_POLYS*256-1];
    reg [22:0]  t0hat_mem[0:P_POLYS*256-1];
    reg [22:0]  y_mem    [0:P_POLYS*256-1];   // ExpandMask, signed
    reg [22:0]  yhat_mem [0:P_POLYS*256-1];   // NTT(y), residues
    reg [22:0]  whath_mem[0:P_POLYS*256-1];   // A*yhat, residues
    reg [22:0]  w_mem    [0:P_POLYS*256-1];   // INTT(w_hat), residues [0,q)
    reg [15:0]  w1_mem   [0:P_POLYS*256-1];   // HighBits(w), [0, m1]
    reg [2:0]   c_mem    [0:255];             // SampleInBall, signed {-1,0,1}
    reg [22:0]  chat_mem [0:255];             // NTT(c), residues
    reg [22:0]  prod_mem [0:255];             // pointwise scratch
    reg [22:0]  acc_mem  [0:255];             // matrix-vector accumulator
    reg [22:0]  cs1_mem  [0:P_POLYS*256-1];   // centered
    reg [22:0]  cs2_mem  [0:P_POLYS*256-1];   // centered
    reg [22:0]  ct0_mem  [0:P_POLYS*256-1];   // centered
    reg [22:0]  z_mem    [0:P_POLYS*256-1];   // signed y + cs1 (no mod-q)
    reg [22:0]  r0_mem   [0:P_POLYS*256-1];   // signed low bits
    reg         h_mem    [0:P_POLYS*256-1];   // hint bits
    reg [7:0]   w1enc_buf [0:1023];           // W1Encode bytes (k*192 max)

    // --------------------------------------------------------- keccak inst
    wire        k_done, k_out_valid;
    wire [7:0]  k_out_byte;
    wire        k_absorb_ok;
    reg         k_start;
    reg         k_shake128;
    reg [31:0]  k_out_bytes;
    reg [7:0]   k_msg_byte;
    reg         k_msg_valid, k_msg_last;

    // Some block pins (busy / coeff_last) are intentionally unconnected at
    // the top level; the FSM drives/polls via done pulses only.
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
    // between permutes while the samplers consume ~1 B/cycle.
    wire        fifo_pop_ready, fifo_empty;
    wire [7:0]  fifo_pop_data;
    reg         fifo_push_valid;
    reg [7:0]   fifo_push_data;   // registered WITH push_valid (see default)
    wire        fifo_pop_en;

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
    reg [2:0]   n_src;      // 0:s1 1:s2 2:t0 3:y (signed) 4:c 5:prod 6:whath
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
    wire        pw_h_out;
    reg         pw_start;
    reg [3:0]   pw_op;
    wire [17:0] pw_g2sel = {17'b0, g2sel_r};
    reg         pw_in_valid, pw_in_last;
    reg [2:0]   a_sel, b_sel, dst_sel;
    reg [8:0]   pt;
    wire [22:0] pw_a, pw_b;
    reg [22:0]  pw_a_mux, pw_b_mux;   // driven by the comb. mux below

    pointwise u_pw (
        .clk(clk), .rst_n(rst_n), .start(pw_start), .op(pw_op),
        .gamma2_sel(pw_g2sel), .a(pw_a), .b(pw_b),
        .in_valid(pw_in_valid), .in_last(pw_in_last),
        .r_out(pw_r_out), .r0_out(pw_r0_out), .h_out(pw_h_out),
        .out_valid(pw_out_valid), .busy(), .done(pw_done)
    );

    // ------------------------------------------------- packunpack instance
    wire        pu_done;
    /* verilator lint_off UNUSEDSIGNAL */
    wire        pu_err;  // err pulses on op 5 (HINT_UNPACK) only; the Sign
                         // FSM never issues op 5, so it is unreachable here.
    /* verilator lint_on UNUSEDSIGNAL */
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
    wire        em_done, em_byte_ready, em_coeff_valid;
    wire [22:0] em_coeff;
    reg         em_start;
    reg [1:0]   sampler_sel;   // 0: rejntt, 1: siball, 2: expandmask
    reg         drain_en;
    wire        byte_ready_m;

    sampler_rejntt u_rejntt (
        .clk(clk), .rst_n(rst_n), .start(rn_start),
        .byte_in(fifo_pop_data), .byte_valid(fifo_pop_ready),
        .byte_ready(rn_byte_ready),
        .coeff_out(rn_coeff), .coeff_valid(rn_coeff_valid),
        .coeff_last(), .busy(), .done(rn_done)
    );

    sampler_siball u_siball (
        .clk(clk), .rst_n(rst_n), .start(sb_start), .tau(tau_r),
        .byte_in(fifo_pop_data), .byte_valid(fifo_pop_ready),
        .byte_ready(sb_byte_ready),
        .coeff_out(sb_coeff), .coeff_valid(sb_coeff_valid),
        .coeff_last(), .busy(), .done(sb_done)
    );

    // The Sign top re-seeds the shared Keccak per polynomial with
    // SHAKE256(rho_dd || LE16(kappa + r)); the LE16 suffix is computed here
    // from kappa_r + lp (identical to the sampler's poly_kappa output, left
    // unconnected). kappa_r/ps_sel are held stable from em_start until
    // em_done per the sampler contract.
    sampler_expandmask u_emask (
        .clk(clk), .rst_n(rst_n), .start(em_start),
        .kappa(kappa_r), .ps_sel(ps_sel),
        .byte_in(fifo_pop_data), .byte_valid(fifo_pop_ready),
        .byte_ready(em_byte_ready), .poly_kappa(),
        .coeff_out(em_coeff), .coeff_valid(em_coeff_valid),
        .coeff_last(), .busy(), .done(em_done)
    );
    /* verilator lint_on PINCONNECTEMPTY */

    assign byte_ready_m = (sampler_sel == 2'd0) ? rn_byte_ready
                         : (sampler_sel == 2'd1) ? sb_byte_ready
                         : em_byte_ready;
    assign fifo_pop_en = drain_en ? fifo_pop_ready
                                  : (byte_ready_m && fifo_pop_ready);

    // ------------------------------------------------------ operand muxes
    // d = (w - cs2) mod q: w in [0,q), |cs2| <= 2*tau*eta <= 392, so one
    // conditional add/sub of q corrects (25-bit signed intermediates).
    wire [22:0] w_c    = w_mem[b_w[10:0]   + {3'b0, pt[7:0]}];
    wire [22:0] cs2_c  = cs2_mem[b_cs[10:0] + {3'b0, pt[7:0]}];
    wire [24:0] d25    = {2'b00, w_c} - {{2{cs2_c[22]}}, cs2_c};
    /* verilator lint_off UNUSEDSIGNAL */
    wire [24:0] dcorr  = d25[24] ? (d25 + Q25)
                      : ((d25 >= Q25) ? (d25 - Q25) : d25);
    /* verilator lint_on UNUSEDSIGNAL */
    wire [22:0] d_res  = dcorr[22:0];
    // (d + ct0) mod q for the MakeHint operand b (|ct0| <= 2*tau*4096 < q).
    wire [22:0] ct0_c  = ct0_mem[b_ct[10:0]  + {3'b0, pt[7:0]}];
    wire [24:0] dc25   = {2'b00, d_res} + {{2{ct0_c[22]}}, ct0_c};
    /* verilator lint_off UNUSEDSIGNAL */
    wire [24:0] dccorr = dc25[24] ? (dc25 + Q25)
                      : ((dc25 >= Q25) ? (dc25 - Q25) : dc25);
    /* verilator lint_on UNUSEDSIGNAL */
    wire [22:0] dct0_res = dccorr[22:0];
    // -ct0 as 23-bit two's complement (MakeHint operand a, the z = -ct0 case).
    // Unconditional negation: the pointwise op 7 sign-extends operand a, so
    // plain two's-complement flip is the signed value -ct0 for both signs.
    wire [22:0] negct0 = ~ct0_c + 23'd1;

    always @(*) begin
        case (a_sel)
            3'd0:    pw_a_mux = a_mem[b_a[13:0]   + {6'b0, pt[7:0]}];
            3'd1:    pw_a_mux = acc_mem[pt[7:0]];
            3'd2:    pw_a_mux = chat_mem[pt[7:0]];
            3'd3:    pw_a_mux = d_res;
            3'd4:    pw_a_mux = negct0;
            default: pw_a_mux = w_c;                    // 5: HIGHBITS feed
        endcase
        case (b_sel)
            3'd0:    pw_b_mux = yhat_mem[b_s[10:0]  + {3'b0, pt[7:0]}];
            3'd1:    pw_b_mux = prod_mem[pt[7:0]];
            3'd2: begin                                  // B_HAT (cg selects)
                case (cg_r)
                    2'd0:    pw_b_mux = s1hat_mem[b_src[10:0] + {3'b0, pt[7:0]}];
                    2'd1:    pw_b_mux = s2hat_mem[b_src[10:0] + {3'b0, pt[7:0]}];
                    default: pw_b_mux = t0hat_mem[b_src[10:0] + {3'b0, pt[7:0]}];
                endcase
            end
            3'd3:    pw_b_mux = dct0_res;
            default: pw_b_mux = 23'd0;
        endcase
    end
    assign pw_a = pw_a_mux;
    assign pw_b = pw_b_mux;

    // NTT feed: signed sources map negatives to q + c via the 23-bit wrap
    // trick (23-bit two's complement + q == q - |v|); c is 3-bit signed;
    // prod/whath are plain residues. Pipelined one cycle so the registered
    // n_in_valid/n_in_last stay aligned with the coefficient (verify_top
    // pattern: a combinational feed would run one index ahead).
    wire [22:0] n_s1v  = s1_mem[n_base[10:0]  + {3'b0, nt[7:0]}];
    wire [22:0] n_s2v  = s2_mem[n_base[10:0]  + {3'b0, nt[7:0]}];
    wire [22:0] n_t0v  = t0_mem[n_base[10:0]  + {3'b0, nt[7:0]}];
    wire [22:0] n_yv   = y_mem[n_base[10:0]   + {3'b0, nt[7:0]}];
    reg [22:0]  n_feed;             // driven by the comb. feed mux below
    always @(*) begin
        case (n_src)
            3'd0: n_feed = n_s1v[22] ? (n_s1v + Q) : n_s1v;
            3'd1: n_feed = n_s2v[22] ? (n_s2v + Q) : n_s2v;
            3'd2: n_feed = n_t0v[22] ? (n_t0v + Q) : n_t0v;
            3'd3: n_feed = n_yv[22]  ? (n_yv + Q)  : n_yv;
            3'd4: n_feed = c_mem[nt[7:0]][2] ? Q_M1
                                             : {21'b0, c_mem[nt[7:0]][1:0]};
            3'd5: n_feed = prod_mem[nt[7:0]];
            default: n_feed = whath_mem[n_base[10:0] + {3'b0, nt[7:0]}];
        endcase
    end
    always @(posedge clk) n_in_coeff <= n_feed;

    // INTT output centering (residue -> signed): r > (q-1)/2 ? r - q : r.
    // Matches the golden mod_pm(., q) convention (r == (q-1)/2 stays +).
    wire [22:0] n_cent = (n_out_coeff > Q_H) ? (n_out_coeff - Q)
                                             : n_out_coeff;

    // z = y + cs1: signed 25-bit add, NO mod-q (z must keep its true value
    // for the ||z||inf check and BitPack). |y| <= gamma1, |cs1| <= 392, so
    // the sum fits the 23-bit two's complement storage exactly. Indexed by
    // the full flat coefficient index fc (y/cs1 are laid out contiguously).
    wire [22:0] y_z   = y_mem[fc[10:0]];
    wire [22:0] cs1_z = cs1_mem[fc[10:0]];
    /* verilator lint_off UNUSEDSIGNAL */
    wire [24:0] z25   = {{2{y_z[22]}}, y_z} + {{2{cs1_z[22]}}, cs1_z};
    /* verilator lint_on UNUSEDSIGNAL */

    // ------------------------------------------------------ derived widths
    // ExpandA polynomial count = k*l (rs_cnt counts 0..k*l-1).
    /* verilator lint_off UNUSEDSIGNAL */
    wire [15:0] kl_prod = {12'b0, k_r} * {12'b0, l_r};
    /* verilator lint_on UNUSEDSIGNAL */
    wire [6:0]  rs_end  = kl_prod[6:0];                 // = k*l (last idx rs_end-1)
    wire [15:0] ctot    = 16'd64 + {12'b0, k_r} * {6'b0, we_bpc_r};        // mu||w1enc len
    wire [12:0] hbits   = {1'b0, k_r, 8'b0};                               // k*256
    /* verilator lint_off UNUSEDSIGNAL */
    wire [15:0] sighint = {8'b0, omega_r} + {12'b0, k_r};                  // omega + k
    /* verilator lint_on UNUSEDSIGNAL */
    wire [9:0]  w1_addr = fc[9:0] - 10'd64;                                // w1enc idx (fc>=64)

    // ExpandMask LE16 seed suffix (kappa + r) mod 2^16 (golden int_to_bytes
    // wraps mod 2^16; the 16-bit adder wraps identically).
    wire [15:0] em_suf = kappa_r + {9'd0, lp};

    // sk unpack helpers (poly order: s1 (l), s2 (k), t0 (k))
    wire [1:0] up_grp = (up_cnt < {3'b0, l_r})                ? 2'd0 :
                        (up_cnt < {3'b0, l_r} + {3'b0, k_r})  ? 2'd1 : 2'd2;
    wire [6:0] up_local = (up_grp == 2'd0) ? up_cnt :
                          (up_grp == 2'd1) ? (up_cnt - {3'b0, l_r}) :
                                             (up_cnt - {3'b0, l_r} - {3'b0, k_r});
    wire [10:0] up_local_11 = {4'b0, up_local};
    wire [10:0] unp_dst = up_local_11 << 8;                 // = up_local*256
    wire [15:0] unp_flen = (up_grp == 2'd2) ? 16'd416 : {6'b0, sbytes_r};
    wire [6:0]  unp_last = {3'b0, l_r} + {3'b0, k_r} + {3'b0, k_r} - 7'd1;

    // ------------------------------------------------------ stream readiness
    // sk/rnd/mu feeds are plain register writes; ctx/msg feeds must honor
    // keccak's absorb phase (rate-boundary permutations drop msg_valid).
    assign sk_ready  = (state_r == S_SK);
    assign rnd_ready = (state_r == S_RND);
    assign mu_ready  = (state_r == S_MU_INJ);
    assign ctx_ready = (state_r == S_MU && ph_r == 4'd3) && k_absorb_ok;
    assign msg_ready = (state_r == S_MU && ph_r == 4'd4) && k_absorb_ok;

    // =========================================================================
    // Master FSM
    // =========================================================================
    localparam [4:0] S_IDLE   = 5'd0,
                     S_SK     = 5'd1,
                     S_RND    = 5'd2,
                     S_UNP    = 5'd3,
                     S_NTT    = 5'd4,
                     S_A      = 5'd5,
                     S_MU_SEL = 5'd6,
                     S_MU     = 5'd7,
                     S_MU_INJ = 5'd8,
                     S_RDD    = 5'd9,
                     S_EM     = 5'd10,
                     S_YN     = 5'd11,
                     S_MV     = 5'd12,
                     S_INTT   = 5'd13,
                     S_HB     = 5'd14,
                     S_WE     = 5'd15,
                     S_CT     = 5'd16,
                     S_SIB    = 5'd17,
                     S_CN     = 5'd18,
                     S_CXYZ   = 5'd19,
                     S_Z      = 5'd20,
                     S_R0     = 5'd21,
                     S_H      = 5'd22,
                     S_CHK    = 5'd23,
                     S_VFY    = 5'd24,
                     S_SIGB   = 5'd25,
                     S_OUT    = 5'd26,
                     S_ZERO   = 5'd27,
                     S_FIN    = 5'd28;

    localparam [1:0] MV_MUL = 2'd0, MV_ADD = 2'd1;
    localparam [2:0] A_AMEM = 3'd0, A_ACC = 3'd1, A_CHAT = 3'd2,
                     A_D = 3'd3, A_NEGC = 3'd4, A_W = 3'd5;
    localparam [2:0] B_YHAT = 3'd0, B_PROD = 3'd1, B_HAT = 3'd2, B_DCT0 = 3'd3;
    localparam [2:0] D_ACC = 3'd0, D_PROD = 3'd1, D_WHA = 3'd2,
                     D_R0 = 3'd4;
    localparam [3:0] PW_ADD = 4'd0, PW_MUL = 4'd2, PW_HB = 4'd5,
                     PW_LB = 4'd6, PW_MH = 4'd7;

    reg [4:0]  state_r;
    reg [3:0]  ph_r;
    reg [1:0]  mv_step;
    reg [6:0]  lp, rs_cnt;
    reg [3:0]  s_cnt, r_cnt;
    reg [15:0] fc;
    reg [13:0] b_a;
    reg [10:0] b_s, b_th, b_y, b_w, b_w1, b_cs, b_ct, b_r0, b_h, b_src, b_dst,
               b_we, b_z;
    reg [12:0] b_sig;
    reg [8:0]  oc_r;
    reg [12:0] sk_cnt, sig_oc, unp_byte_off, sc, iz;
    reg [9:0]  cc;
    reg [7:0]  mu_cnt, tc;
    reg [6:0]  up_cnt;
    reg [1:0]  cg_r;
    reg [2:0]  zp;
    reg [8:0]  it_cnt;
    reg [4:0]  rnd_cnt_idx;
    reg [7:0]  rnd_or;
    reg [22:0] zmax, r0max, ct0max;
    reg [11:0] hwt;
    reg [22:0] vfz, vfr0, vfct0;
    reg [11:0] vfhwt;
    reg [15:0] kappa_r;

    // error flags (BRIEF section 6: one generic error code, constant timing)
    reg op_err_l;     // loop-cap or verify-after-sign failure
    reg det_err;      // deterministic rnd without test_mode
    reg illegal_mu;   // mu_en without test_mode
    reg len_err;      // sk stream length mismatch

    // done-seen latches (1-cycle pulses never missed)
    reg k_seen, n_seen, pw_seen, pu_seen, rn_seen, sb_seen, em_seen;

    // output stream hold-until-ack
    reg sig_gh;

`ifdef OPENMLODSA_DEBUG
    reg [5:0] dbg_state_r;
    assign dbg_state = dbg_state_r;
`endif

    always @(posedge clk) begin
        if (!rst_n) begin
            state_r      <= S_IDLE;
            cycles       <= 32'd0;
            busy         <= 1'b0;
            sig_valid    <= 1'b0;
            sig_gh       <= 1'b0;
            sig_last     <= 1'b0;
            result_valid <= 1'b0;
            result_ok    <= 1'b0;
            sec_zeroed   <= 1'b0;
            zp           <= 3'd0;   // S_ZERO counters: X here would wedge
            iz           <= 13'd0;  // the zeroize case() on the first op
        end else begin
            // ---------------- default: idle all unit control ----------------
            k_start          <= 1'b0;
            k_msg_valid      <= 1'b0;
            k_msg_last       <= 1'b0;
            fifo_push_valid  <= 1'b0;
            // keccak out_valid/out_byte are byte-aligned; push_valid is
            // registered below, so the data must be registered on the SAME
            // edge or the stream shifts by one byte.
            fifo_push_data   <= k_out_byte;
            drain_en         <= 1'b0;
            rn_start         <= 1'b0;
            sb_start         <= 1'b0;
            em_start         <= 1'b0;
            n_start          <= 1'b0;
            n_in_valid       <= 1'b0;
            n_in_last        <= 1'b0;
            pw_start         <= 1'b0;
            pw_in_valid      <= 1'b0;
            pw_in_last       <= 1'b0;
            pu_start         <= 1'b0;
            pu_coeff_valid_in<= 1'b0;
            pu_byte_valid_in <= 1'b0;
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
            if (em_done) em_seen <= 1'b1;

            if (state_r != S_IDLE) cycles <= cycles + 32'd1;

            case (state_r)
            // ------------------------------------------------------- idle
            S_IDLE: begin
                if (start) begin
                    state_r      <= S_SK;
                    ph_r         <= 4'd0;
                    busy         <= 1'b1;
                    result_valid <= 1'b0;
                    result_ok    <= 1'b0;
                    sec_zeroed   <= 1'b0;
                    op_err_l     <= 1'b0;
                    det_err      <= 1'b0;
                    illegal_mu   <= mu_en & ~test_mode;
                    len_err      <= 1'b0;
                    k_seen       <= 1'b0;  n_seen  <= 1'b0;
                    pw_seen      <= 1'b0;  pu_seen <= 1'b0;
                    rn_seen      <= 1'b0;  sb_seen <= 1'b0;
                    em_seen      <= 1'b0;
                    sig_valid    <= 1'b0;
                    sig_last     <= 1'b0;
                    sig_gh       <= 1'b0;
                    sk_cnt       <= 13'd0;
                    rnd_cnt_idx  <= 5'd0;
                    rnd_or       <= 8'd0;
                    kappa_r      <= 16'd0;
                    it_cnt       <= 9'd0;
                end
            end

            // --------------------- sk capture (S_SK) -----------------------
            // rho(32) || K(32) || tr(64) are also lifted into registers here.
            S_SK: begin
                if (sk_valid) begin
                    sk_buf[sk_cnt[12:0]] <= sk_byte;
                    if (sk_cnt < 13'd32)
                        rho_r[8*sk_cnt[4:0] +: 8] <= sk_byte;
                    else if (sk_cnt < 13'd64)
                        K_r[8*sk_cnt[4:0] +: 8] <= sk_byte;
                    else if (sk_cnt < 13'd128)
                        tr_r[8*(sk_cnt[6:0] - 7'd64) +: 8] <= sk_byte;
                    sk_cnt <= sk_cnt + 13'd1;
                    if (sk_last) begin
                        if ((sk_cnt + 13'd1) != sklen_r)
                            len_err <= 1'b1;
                        state_r <= S_RND;
                        sk_cnt  <= 13'd0;
                    end
                end
            end

            // --------------------- rnd capture (S_RND) ---------------------
            // Deterministic signing (rnd == 0^32) is lifecycle-gated: the
            // datapath still runs (constant timing) but result_ok=0 unless
            // test_mode is high (BRIEF section 6).
            S_RND: begin
                if (rnd_valid) begin
                    rnd_buf[rnd_cnt_idx[4:0]] <= rnd_byte;
                    rnd_or <= rnd_or | rnd_byte;
                    if (rnd_cnt_idx == 5'd31) begin
                        if (!test_mode && ((rnd_or | rnd_byte) == 8'd0))
                            det_err <= 1'b1;
                        state_r <= S_UNP;
                        up_cnt  <= 7'd0;
                        unp_byte_off <= 13'd128;
                        fc      <= 16'd0;
                        cc      <= 10'd0;
                        oc_r    <= 9'd0;
                        ph_r    <= 4'd0;
                    end else begin
                        rnd_cnt_idx <= rnd_cnt_idx + 5'd1;
                    end
                end
            end

            // ------- sk parse: unpack s1/s2/t0 (S_UNP) ---------------------
            // BIT_UNPACK w = p_b - chunk (signed). s1/s2: a=b=eta; t0:
            // a=4095, b=4096. Poly order s1 (l), s2 (k), t0 (k). Byte offset
            // advances incrementally (sbytes for s polys, 416 for t0).
            S_UNP: begin
                case (ph_r)
                4'd0: ph_r <= 4'd1;           // entry (ph_r=0): proceed to arm
                4'd1: begin                   // arm BIT_UNPACK for poly up_cnt
                    pu_start <= 1'b1;
                    pu_op    <= 3'd3;         // BIT_UNPACK
                    if (up_grp == 2'd2) begin
                        pu_pa <= 20'd4095;
                        pu_pb <= 20'd4096;
                    end else begin
                        pu_pa <= {16'b0, eta_r};
                        pu_pb <= {16'b0, eta_r};
                    end
                    b_dst <= unp_dst;
                    fc    <= 16'd0;
                    cc    <= 10'd0;
                    oc_r  <= 9'd0;
                    ph_r  <= 4'd2;
                end
                4'd2: begin                   // feed bytes (1/cycle)
                    pu_byte_valid_in <= 1'b1;
                    pu_byte_in       <= sk_buf[unp_byte_off + fc[12:0]];
                    pu_in_last       <= (fc == unp_flen - 16'd1);
                    if (fc == unp_flen - 16'd1) begin
                        ph_r <= 4'd3;
                        fc   <= 16'd0;
                    end else begin
                        fc <= fc + 16'd1;
                    end
                end
                4'd3: begin                   // collect 256 coeffs
                    if (pu_coeff_valid) begin
                        case (up_grp)
                            2'd0: s1_mem[unp_dst + {3'b0, oc_r[7:0]}] <= pu_coeff_out;
                            2'd1: s2_mem[unp_dst + {3'b0, oc_r[7:0]}] <= pu_coeff_out;
                            default: t0_mem[unp_dst + {3'b0, oc_r[7:0]}] <= pu_coeff_out;
                        endcase
                        oc_r <= oc_r + 9'd1;
                        if (oc_r == 9'd255) ph_r <= 4'd4;
                    end
                end
                default: begin                // wait done, advance poly
                    if (pu_seen) begin
                        pu_seen <= 1'b0;
                        unp_byte_off <= unp_byte_off +
                                        ((up_grp == 2'd2) ? 13'd416
                                                         : {3'b0, sbytes_r});
                        up_cnt <= up_cnt + 7'd1;
                        fc     <= 16'd0;
                        cc     <= 10'd0;
                        oc_r   <= 9'd0;
                        if (up_cnt == unp_last) begin
                            state_r <= S_NTT;
                            ph_r    <= 4'd0;
                            cg_r    <= 2'd0;
                            lp      <= 7'd0;
                            nt      <= 9'd0;
                            oc_r    <= 9'd0;
                            n_base  <= 11'd0;
                            n_seen  <= 1'b0;
                        end else begin
                            ph_r <= 4'd1;
                        end
                    end
                end
                endcase
            end

            // -------- s1/s2/t0 -> NTT (S_NTT): groups 0:s1 1:s2 2:t0 -------
            // Every group transition resets lp (M2 lp-leak lesson).
            S_NTT: begin
                case (ph_r)
                4'd0: begin
                    n_start   <= 1'b1;        // forward NTT
                    n_inverse <= 1'b0;
                    n_src     <= {1'b0, cg_r}; // 0:s1 1:s2 2:t0 (signed)
                    n_seen    <= 1'b0;
                    nt        <= 9'd0;
                    oc_r      <= 9'd0;
                    n_base    <= {1'b0, lp} * 11'd256;
                    ph_r      <= 4'd1;
                end
                4'd1: begin                   // feed 256 signed coeffs
                    n_in_valid <= 1'b1;
                    n_in_last <= (nt == 9'd255);
                    if (nt == 9'd255) begin
                        ph_r <= 4'd2;
                        nt   <= 9'd0;
                        oc_r <= 9'd0;
                    end else begin
                        nt <= nt + 9'd1;
                    end
                end
                4'd2: begin                   // collect 256 -> hat mem
                    if (n_out_valid) begin
                        case (cg_r)
                            2'd0: s1hat_mem[n_base[10:0] + {3'b0, oc_r[7:0]}] <= n_out_coeff;
                            2'd1: s2hat_mem[n_base[10:0] + {3'b0, oc_r[7:0]}] <= n_out_coeff;
                            default: t0hat_mem[n_base[10:0] + {3'b0, oc_r[7:0]}] <= n_out_coeff;
                        endcase
                        oc_r <= oc_r + 9'd1;
                    end
                    if (oc_r == 9'd256) ph_r <= 4'd3;
                end
                default: begin                // wait done, advance
                    if (n_seen) begin
                        n_seen <= 1'b0;
                        nt     <= 9'd0;
                        oc_r   <= 9'd0;
                        n_base <= n_base + 11'd256;
                        lp     <= lp + 7'd1;
                        case (cg_r)
                            2'd0: if (lp == {3'b0, l_r} - 7'd1) begin
                                      cg_r <= 2'd1; lp <= 7'd0; n_base <= 11'd0;
                                  end
                            2'd1: if (lp == {3'b0, k_r} - 7'd1) begin
                                      cg_r <= 2'd2; lp <= 7'd0; n_base <= 11'd0;
                                  end
                            default: if (lp == {3'b0, k_r} - 7'd1) begin
                                      state_r <= S_A;
                                      lp      <= 7'd0;
                                      rs_cnt  <= 7'd0;
                                      s_cnt   <= 4'd0;
                                      r_cnt   <= 4'd0;
                                      b_a     <= 14'd0;
                                      fc      <= 16'd0;
                                      cc      <= 10'd0;
                                  end
                        endcase
                        ph_r <= 4'd0;
                    end
                end
                endcase
            end

            // ------------- ExpandA poly: seed feed (S_A) -------------------
            // SHAKE128 ceiling 2048 B: RejNTT needs ~769 B on average
            // (accept prob q/2^23); drain discards the remainder.
            S_A: begin
                case (ph_r)
                4'd0: begin
                    k_start     <= 1'b1;
                    k_shake128  <= 1'b1;
                    k_out_bytes <= 32'd2048;
                    rn_start    <= 1'b1;
                    sampler_sel <= 2'd0;
                    k_seen      <= 1'b0;
                    rn_seen     <= 1'b0;
                    fc          <= 16'd0;
                    cc          <= 10'd0;
                    ph_r        <= 4'd1;
                end
                4'd1: begin                   // seed = rho || s || r (34 B)
                    if (k_absorb_ok) begin
                        k_msg_valid <= 1'b1;
                        k_msg_byte  <= (fc < 16'd32)  ? rho_r[8*fc[4:0] +: 8]
                                       : (fc == 16'd32 ? {4'b0, s_cnt}
                                                        : {4'b0, r_cnt});
                        k_msg_last  <= (fc == 16'd33);
                        fc <= fc + 16'd1;
                        if (fc == 16'd33) ph_r <= 4'd2;
                    end
                end
                4'd2: begin                   // run: squeeze -> FIFO -> rejntt
                    fifo_push_valid <= k_out_valid;
                    if (rn_coeff_valid) begin
                        a_mem[b_a[13:0] + {5'b0, cc[8:0]}] <= rn_coeff;
                        cc <= cc + 10'd1;
                    end
                    // rejntt.done pulses one cycle AFTER its last coeff_valid
                    if (rn_seen) begin
                        rn_seen <= 1'b0;
                        ph_r    <= 4'd3;
                    end
                end
                default: begin                // drain FIFO, wait keccak done
                    drain_en        <= 1'b1;
                    fifo_push_valid <= 1'b0;
                    if (k_seen && fifo_empty) begin
                        k_seen <= 1'b0;
                        b_a <= b_a + 14'd256;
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
                            state_r <= S_MU_SEL;
                        end
                        ph_r <= 4'd0;
                    end
                end
                endcase
            end

            // ------------------------- mu path select ----------------------
            // mu_en is test-only; without test_mode the hash path runs and
            // illegal_mu forces result_ok=0 (constant timing, BRIEF s6).
            S_MU_SEL: begin
                if (mu_en && test_mode && !illegal_mu) begin
                    state_r <= S_MU_INJ;
                    mu_cnt  <= 8'd0;
                end else begin
                    k_start     <= 1'b1;      // mu = SHAKE256(tr || M', 64)
                    k_shake128  <= 1'b0;
                    k_out_bytes <= 32'd64;
                    k_seen      <= 1'b0;
                    state_r     <= S_MU;
                    ph_r        <= 4'd0;
                    fc          <= 16'd0;
                    mu_cnt      <= 8'd0;
                end
            end

            // ---------- mu = H(tr || 0x00 || len(ctx) || ctx || M) (S_MU) ---
            S_MU: begin
                case (ph_r)
                4'd0: begin                   // tr (64 bytes), absorb-gated
                    if (k_absorb_ok) begin
                        k_msg_valid <= 1'b1;
                        k_msg_byte  <= tr_r[8*fc[5:0] +: 8];
                        fc <= fc + 16'd1;
                        if (fc == 16'd63) begin
                            ph_r <= 4'd1;
                            fc   <= 16'd0;
                        end
                    end
                end
                4'd1: begin                   // M' header byte 0: 0x00
                    if (k_absorb_ok) begin
                        k_msg_valid <= 1'b1;
                        k_msg_byte  <= 8'h00;
                        ph_r <= 4'd2;
                    end
                end
                4'd2: begin                   // M' header byte 1: len(ctx)
                    if (k_absorb_ok) begin
                        k_msg_valid <= 1'b1;
                        k_msg_byte  <= ctxlen_r;
                        fc          <= 16'd0;
                        ph_r        <= (ctxlen_r == 8'd0) ? 4'd4 : 4'd3;
                    end
                end
                4'd3: begin                   // ctx
                    if (ctx_valid) begin
                        k_msg_valid <= 1'b1;
                        k_msg_byte  <= ctx_byte;
                        fc <= fc + 16'd1;
                        if (fc == {8'b0, ctxlen_r} - 16'd1) ph_r <= 4'd4;
                    end
                end
                4'd4: begin                   // M
                    if (msg_valid) begin
                        k_msg_valid <= 1'b1;
                        k_msg_byte  <= msg_byte;
                        k_msg_last  <= msg_last;
                        if (msg_last) ph_r <= 4'd5;
                    end
                end
                default: begin                // collect 64 squeezed bytes
                    if (k_out_valid && (mu_cnt < 8'd64)) begin
                        mu_r[8*mu_cnt[5:0] +: 8] <= k_out_byte;
                        mu_cnt <= mu_cnt + 8'd1;
                    end
                    if (k_seen) begin
                        k_seen  <= 1'b0;
                        state_r <= S_RDD;
                        fc      <= 16'd0;
                        tc      <= 8'd0;
                        ph_r    <= 4'd0;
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
                        state_r <= S_RDD;
                        fc      <= 16'd0;
                        tc      <= 8'd0;
                        ph_r    <= 4'd0;
                    end
                end
            end

            // --------------- rho_dd = H(K || rnd || mu, 64) (S_RDD) ---------
            S_RDD: begin
                case (ph_r)
                4'd0: begin
                    k_start     <= 1'b1;
                    k_shake128  <= 1'b0;
                    k_out_bytes <= 32'd64;
                    k_seen      <= 1'b0;
                    fc          <= 16'd0;
                    tc          <= 8'd0;
                    ph_r        <= 4'd1;
                end
                4'd1: begin                   // K (32) || rnd (32) || mu (64)
                    if (k_absorb_ok) begin
                        k_msg_valid <= 1'b1;
                        k_msg_byte  <= (fc < 16'd32)  ? K_r[8*fc[4:0] +: 8]
                                       : (fc < 16'd64) ? rnd_buf[fc[4:0]]
                                       : mu_r[8*fc[5:0] +: 8];
                        k_msg_last  <= (fc == 16'd127);
                        fc <= fc + 16'd1;
                        if (fc == 16'd127) ph_r <= 4'd2;
                    end
                end
                default: begin                // collect 64 squeezed bytes
                    if (k_out_valid && (tc < 8'd64)) begin
                        rho_dd_r[8*tc[5:0] +: 8] <= k_out_byte;
                        tc <= tc + 8'd1;
                    end
                    if (k_seen) begin
                        k_seen   <= 1'b0;
                        state_r  <= S_EM;
                        ph_r     <= 4'd0;
                        lp       <= 7'd0;
                        b_y      <= 11'd0;
                        fc       <= 16'd0;
                        cc       <= 10'd0;
                        em_seen  <= 1'b0;
                        em_start <= 1'b1;     // sampler: kappa=kappa_r, all l polys
                        sampler_sel <= 2'd2;
                    end
                end
                endcase
            end

            // ------- ExpandMask loop (S_EM): per-poly re-seed, l polys -----
            // Per poly r: SHAKE256(rho_dd || LE16(kappa+r), 32*c) squeezed
            // into the FIFO; sampler_expandmask consumes exactly 32*c bytes
            // and emits 256 signed coefficients. On the 256th coefficient of
            // poly r < l-1 the Keccak is re-armed for poly r+1 (the sampler's
            // internal poly_idx advances in lockstep via byte counts).
            S_EM: begin
                case (ph_r)
                4'd0: begin
                    k_start     <= 1'b1;
                    k_shake128  <= 1'b0;
                    k_out_bytes <= {22'b0, em_bytes_r};
                    k_seen      <= 1'b0;
                    fc          <= 16'd0;
                    cc          <= 10'd0;
                    ph_r        <= 4'd1;
                end
                4'd1: begin                   // seed = rho_dd || LE16(kappa+r)
                    if (k_absorb_ok) begin
                        k_msg_valid <= 1'b1;
                        k_msg_byte  <= (fc < 16'd64)  ? rho_dd_r[8*fc[5:0] +: 8]
                                       : (fc == 16'd64 ? em_suf[7:0]
                                                        : em_suf[15:8]);
                        k_msg_last  <= (fc == 16'd65);
                        fc <= fc + 16'd1;
                        if (fc == 16'd65) ph_r <= 4'd2;
                    end
                end
                4'd2: begin                   // run: squeeze -> FIFO -> expandmask
                    fifo_push_valid <= k_out_valid;
                    if (em_coeff_valid) begin
                        y_mem[b_y[10:0] + {3'b0, cc[7:0]}] <= em_coeff;
                        if (cc == 10'd255) begin
                            if (lp == {3'b0, l_r} - 7'd1) begin
                                ph_r <= 4'd3;   // wait sampler done + drain
                            end else begin
                                // re-seed for poly lp+1 (counters reset here)
                                lp   <= lp + 7'd1;
                                b_y  <= b_y + 11'd256;
                                ph_r <= 4'd0;
                            end
                        end else begin
                            cc <= cc + 10'd1;
                        end
                    end
                end
                default: begin                // final poly: drain, await done
                    drain_en        <= 1'b1;
                    fifo_push_valid <= 1'b0;
                    if (em_seen && k_seen && fifo_empty) begin
                        em_seen <= 1'b0;
                        k_seen  <= 1'b0;
                        state_r <= S_YN;
                        ph_r    <= 4'd0;
                        lp      <= 7'd0;
                        nt      <= 9'd0;
                        oc_r    <= 9'd0;
                        n_base  <= 11'd0;
                        n_src   <= 3'd3;      // y_mem (signed)
                        n_inverse <= 1'b0;
                        n_seen  <= 1'b0;
                    end
                end
                endcase
            end

            // ----------------- yhat_j = NTT(y_j) (S_YN) --------------------
            S_YN: begin
                case (ph_r)
                4'd0: begin
                    n_start <= 1'b1;
                    n_seen  <= 1'b0;
                    nt      <= 9'd0;
                    oc_r    <= 9'd0;
                    n_base  <= {1'b0, lp} * 11'd256;
                    ph_r    <= 4'd1;
                end
                4'd1: begin
                    n_in_valid <= 1'b1;
                    n_in_last <= (nt == 9'd255);
                    if (nt == 9'd255) begin
                        ph_r <= 4'd2;
                        nt   <= 9'd0;
                        oc_r <= 9'd0;
                    end else begin
                        nt <= nt + 9'd1;
                    end
                end
                4'd2: begin
                    if (n_out_valid) begin
                        yhat_mem[n_base[10:0] + {3'b0, oc_r[7:0]}] <= n_out_coeff;
                        oc_r <= oc_r + 9'd1;
                    end
                    if (oc_r == 9'd256) ph_r <= 4'd3;
                end
                default: begin
                    if (n_seen) begin
                        n_seen <= 1'b0;
                        nt     <= 9'd0;
                        oc_r   <= 9'd0;
                        n_base <= n_base + 11'd256;
                        lp     <= lp + 7'd1;
                        if (lp == {3'b0, l_r} - 7'd1) begin
                            state_r <= S_MV;
                            ph_r    <= 4'd0;
                            lp      <= 7'd0;
                            b_a     <= 14'd0;
                            b_s     <= 11'd0;
                            b_th    <= 11'd0;
                            pt      <= 9'd0;
                            oc_r    <= 9'd0;
                            mv_step <= MV_MUL;
                            pw_seen <= 1'b0;
                            s_cnt   <= 4'd0;
                        end else begin
                            ph_r <= 4'd0;
                        end
                    end
                end
                endcase
            end

            // ---------------- matrix-vector (S_MV): w_hat = A (*) yhat -----
            // Row i: acc = A[i][0] (*) yhat[0], then j = 1..l-1:
            // prod = A[i][j] (*) yhat[j]; acc += prod. The LAST column's
            // ADD writes whath_mem (the row's w_hat). verify_top S_MV pattern
            // (valid leads pt; oc != 256 stray guard).
            S_MV: begin
                case (ph_r)
                4'd0: begin
                    pw_start    <= 1'b1;
                    pw_seen     <= 1'b0;
                    pt          <= 9'd0;
                    oc_r        <= 9'd0;
                    pw_in_valid <= 1'b1;
                    case (mv_step)
                    MV_MUL: begin
                        pw_op   <= PW_MUL;        // 2: MUL
                        a_sel   <= A_AMEM;
                        b_sel   <= B_YHAT;
                        dst_sel <= (s_cnt == 4'd0) ? D_ACC : D_PROD;
                    end
                    default: begin                // MV_ADD
                        pw_op   <= PW_ADD;        // 0: ADD
                        a_sel   <= A_ACC;
                        b_sel   <= B_PROD;
                        dst_sel <= (s_cnt == l_r - 4'd1) ? D_WHA : D_ACC;
                    end
                    endcase
                    ph_r <= 4'd1;
                end
                4'd1: begin                   // concurrent feed + collect
                    pw_in_valid <= 1'b1;
                    pw_in_last  <= (pt == 9'd255);
                    if (pw_out_valid && (oc_r != 9'd256)) begin
                        case (dst_sel)
                        D_ACC:  acc_mem[oc_r[7:0]] <= pw_r_out;
                        D_PROD: prod_mem[oc_r[7:0]] <= pw_r_out;
                        default: whath_mem[b_th[10:0] + {2'b0, oc_r[8:0]}]
                                 <= pw_r_out;
                        endcase
                        oc_r <= oc_r + 9'd1;
                    end
                    if (pt == 9'd255) begin
                        ph_r <= 4'd2;
                        pt   <= 9'd0;
                    end else begin
                        pt <= pt + 9'd1;
                    end
                end
                4'd2: begin                   // drain pipeline outputs
                    if (pw_out_valid && (oc_r != 9'd256)) begin
                        case (dst_sel)
                        D_ACC:  acc_mem[oc_r[7:0]] <= pw_r_out;
                        D_PROD: prod_mem[oc_r[7:0]] <= pw_r_out;
                        default: whath_mem[b_th[10:0] + {2'b0, oc_r[8:0]}]
                                 <= pw_r_out;
                        endcase
                        oc_r <= oc_r + 9'd1;
                    end
                    if (oc_r == 9'd256) ph_r <= 4'd3;
                end
                default: begin
                    if (pw_seen) begin
                        pw_seen <= 1'b0;
                        case (mv_step)
                        MV_MUL: begin
                            b_a <= b_a + 14'd256;
                            b_s <= b_s + 11'd256;
                            if (s_cnt == 4'd0) begin
                                mv_step <= MV_MUL;
                                s_cnt   <= s_cnt + 4'd1;
                            end else begin
                                mv_step <= MV_ADD;
                            end
                            ph_r <= 4'd0;
                        end
                        default: begin                // MV_ADD
                            if (s_cnt == l_r - 4'd1) begin
                                // row complete
                                lp   <= lp + 7'd1;
                                b_s  <= 11'd0;
                                b_th <= b_th + 11'd256;
                                if (lp == {3'b0, k_r} - 7'd1) begin
                                    state_r <= S_INTT;
                                    ph_r    <= 4'd0;
                                    lp      <= 7'd0;
                                    b_th    <= 11'd0;
                                    nt      <= 9'd0;
                                    oc_r    <= 9'd0;
                                    n_src   <= 3'd6;  // whath_mem (residues)
                                    n_base  <= 11'd0;
                                    n_inverse <= 1'b1;
                                    n_seen  <= 1'b0;
                                end else begin
                                    mv_step <= MV_MUL;
                                    s_cnt   <= 4'd0;
                                    ph_r    <= 4'd0;
                                end
                            end else begin
                                mv_step <= MV_MUL;
                                s_cnt   <= s_cnt + 4'd1;
                                ph_r    <= 4'd0;
                            end
                        end
                        endcase
                    end
                end
                endcase
            end

            // ----------------- w_i = INTT(w_hat_i) (S_INTT) ----------------
            S_INTT: begin
                case (ph_r)
                4'd0: begin
                    n_start <= 1'b1;
                    n_seen  <= 1'b0;
                    nt      <= 9'd0;
                    oc_r    <= 9'd0;
                    n_base  <= {1'b0, lp} * 11'd256;
                    ph_r    <= 4'd1;
                end
                4'd1: begin
                    n_in_valid <= 1'b1;
                    n_in_last <= (nt == 9'd255);
                    if (nt == 9'd255) begin
                        ph_r <= 4'd2;
                        nt   <= 9'd0;
                        oc_r <= 9'd0;
                    end else begin
                        nt <= nt + 9'd1;
                    end
                end
                4'd2: begin
                    if (n_out_valid) begin
                        w_mem[n_base[10:0] + {3'b0, oc_r[7:0]}] <= n_out_coeff;
                        oc_r <= oc_r + 9'd1;
                    end
                    if (oc_r == 9'd256) ph_r <= 4'd3;
                end
                default: begin
                    if (n_seen) begin
                        n_seen <= 1'b0;
                        nt     <= 9'd0;
                        oc_r   <= 9'd0;
                        n_base <= n_base + 11'd256;
                        lp     <= lp + 7'd1;
                        if (lp == {3'b0, k_r} - 7'd1) begin
                            state_r <= S_HB;
                            ph_r    <= 4'd0;
                            lp      <= 7'd0;
                            b_w     <= 11'd0;
                            b_w1    <= 11'd0;
                            pt      <= 9'd0;
                            oc_r    <= 9'd0;
                            pw_seen <= 1'b0;
                        end else begin
                            ph_r <= 4'd0;
                        end
                    end
                end
                endcase
            end

            // -------- w1_i = HighBits(w_i, gamma2) (S_HB), pointwise op 5 ---
            S_HB: begin
                case (ph_r)
                4'd0: begin
                    pw_start    <= 1'b1;
                    pw_op       <= PW_HB;
                    pw_seen     <= 1'b0;
                    a_sel       <= A_W;         // w_mem feed (default a mux)
                    pt          <= 9'd0;
                    oc_r        <= 9'd0;
                    pw_in_valid <= 1'b1;
                    ph_r        <= 4'd1;
                end
                4'd1: begin
                    pw_in_valid <= 1'b1;
                    pw_in_last <= (pt == 9'd255);
                    if (pw_out_valid && (oc_r != 9'd256)) begin
                        w1_mem[b_w1[10:0] + {2'b0, oc_r[8:0]}] <= pw_r_out[15:0];
                        oc_r <= oc_r + 9'd1;
                    end
                    if (pt == 9'd255) begin
                        ph_r <= 4'd2;
                        pt   <= 9'd0;
                    end else begin
                        pt <= pt + 9'd1;
                    end
                end
                4'd2: begin
                    if (pw_out_valid && (oc_r != 9'd256)) begin
                        w1_mem[b_w1[10:0] + {2'b0, oc_r[8:0]}] <= pw_r_out[15:0];
                        oc_r <= oc_r + 9'd1;
                    end
                    if (oc_r == 9'd256) ph_r <= 4'd3;
                end
                default: begin
                    if (pw_seen) begin
                        pw_seen <= 1'b0;
                        b_w  <= b_w + 11'd256;
                        b_w1 <= b_w1 + 11'd256;
                        lp   <= lp + 7'd1;
                        pt   <= 9'd0;
                        oc_r <= 9'd0;
                        if (lp == {3'b0, k_r} - 7'd1) begin
                            state_r <= S_WE;
                            ph_r    <= 4'd0;
                            lp      <= 7'd0;
                            b_w1    <= 11'd0;
                            b_we    <= 11'd0;
                            fc      <= 16'd0;
                            cc      <= 10'd0;
                            pu_seen <= 1'b0;
                        end else begin
                            ph_r <= 4'd0;
                        end
                    end
                end
                endcase
            end

            // ------ W1Encode: w1enc = SimpleBitPack(w1_i, m1) (S_WE) -------
            // verify_top S_WE pattern: arm (ph0) / feed (ph1) / collect
            // (ph2) / done (ph3). b_we advances by we_bpc_r (not 256).
            S_WE: begin
                case (ph_r)
                4'd0: begin
                    pu_start <= 1'b1;         // SIMPLE_BIT_PACK, b = m1
                    pu_op    <= 3'd0;
                    pu_pa    <= 20'd0;
                    pu_pb    <= {4'b0, m1_r};
                    fc       <= 16'd0;
                    cc       <= 10'd0;
                    ph_r     <= 4'd1;
                end
                4'd1: begin                   // feed 256 coeffs
                    pu_coeff_valid_in <= 1'b1;
                    pu_coeff_in <= {7'b0, w1_mem[b_w1[10:0] + {3'b0, fc[7:0]}]};
                    pu_in_last  <= (fc == 16'd255);
                    if (fc == 16'd255) begin
                        ph_r <= 4'd2;
                        fc   <= 16'd0;
                    end else begin
                        fc <= fc + 16'd1;
                    end
                end
                4'd2: begin                   // collect we_bpc bytes
                    if (pu_byte_valid) begin
                        w1enc_buf[b_we[9:0] + {1'b0, cc[8:0]}] <= pu_byte_out;
                        cc <= cc + 10'd1;
                        if (cc == we_bpc_r - 10'd1) begin
                            ph_r <= 4'd3;
                            cc   <= 10'd0;
                        end
                    end
                end
                default: begin
                    if (pu_seen) begin
                        pu_seen <= 1'b0;
                        b_we <= b_we + {1'b0, we_bpc_r};
                        b_w1 <= b_w1 + 11'd256;
                        lp   <= lp + 7'd1;
                        fc   <= 16'd0;
                        cc   <= 10'd0;
                        if (lp == {3'b0, k_r} - 7'd1) begin
                            state_r <= S_CT;
                            ph_r    <= 4'd0;
                            fc      <= 16'd0;
                            tc      <= 8'd0;
                            k_seen  <= 1'b0;
                        end else begin
                            ph_r <= 4'd0;
                        end
                    end
                end
                endcase
            end

            // -------- c~ = SHAKE256(mu || w1enc, clen) (S_CT) --------------
            S_CT: begin
                case (ph_r)
                4'd0: begin
                    k_start     <= 1'b1;
                    k_shake128  <= 1'b0;
                    k_out_bytes <= {24'b0, clen_r};
                    k_seen      <= 1'b0;
                    fc          <= 16'd0;
                    tc          <= 8'd0;
                    ph_r        <= 4'd1;
                end
                4'd1: begin                   // mu (64) || w1enc (k*we_bpc)
                    // Gated on absorb_ok: mu||w1enc crosses rate boundaries.
                    if (k_absorb_ok) begin
                        k_msg_valid <= 1'b1;
                        k_msg_byte  <= (fc < 16'd64) ? mu_r[8*fc[5:0] +: 8]
                                                     : w1enc_buf[w1_addr];
                        k_msg_last  <= (fc == ctot - 16'd1);
                        fc <= fc + 16'd1;
                        if (fc == ctot - 16'd1) ph_r <= 4'd2;
                    end
                end
                default: begin                // collect clen bytes
                    if (k_out_valid && (tc < clen_r)) begin
                        ctilde_r[8*tc[5:0] +: 8] <= k_out_byte;
                        tc <= tc + 8'd1;
                    end
                    if (k_seen) begin
                        k_seen  <= 1'b0;
                        state_r <= S_SIB;
                        ph_r    <= 4'd0;
                        fc      <= 16'd0;
                        cc      <= 10'd0;
                        sb_seen <= 1'b0;
                    end
                end
                endcase
            end

            // ------- c = SampleInBall(c~) (S_SIB) -> c_mem -----------------
            // SHAKE256 ceiling 256 B: consumption averages ~51-78 B
            // (tau-dependent); drain discards the remainder.
            S_SIB: begin
                case (ph_r)
                4'd0: begin
                    k_start     <= 1'b1;
                    k_shake128  <= 1'b0;
                    k_out_bytes <= 32'd256;
                    sb_start    <= 1'b1;
                    sampler_sel <= 2'd1;
                    k_seen      <= 1'b0;
                    sb_seen     <= 1'b0;
                    fc          <= 16'd0;
                    cc          <= 10'd0;
                    ph_r        <= 4'd1;
                end
                4'd1: begin                   // feed c~ bytes
                    k_msg_valid <= 1'b1;
                    k_msg_byte  <= ctilde_r[8*fc[5:0] +: 8];
                    k_msg_last  <= (fc == {8'b0, clen_r} - 16'd1);
                    fc <= fc + 16'd1;
                    if (fc == {8'b0, clen_r} - 16'd1) ph_r <= 4'd2;
                end
                default: begin
                    fifo_push_valid <= k_out_valid;
                    if (sb_coeff_valid) begin
                        c_mem[cc[7:0]] <= sb_coeff;
                        cc <= cc + 10'd1;
                    end
                    if (sb_seen) begin
                        sb_seen <= 1'b0;
                        ph_r    <= 4'd3;
                    end
                end
                4'd3: begin                   // drain FIFO, wait keccak done
                    drain_en        <= 1'b1;
                    fifo_push_valid <= 1'b0;
                    if (k_seen && fifo_empty) begin
                        k_seen  <= 1'b0;
                        state_r <= S_CN;
                        ph_r    <= 4'd0;
                        nt      <= 9'd0;
                        oc_r    <= 9'd0;
                        n_src   <= 3'd4;      // c_mem (3-bit signed)
                        n_base  <= 11'd0;
                        n_inverse <= 1'b0;
                        n_seen  <= 1'b0;
                    end
                end
                endcase
            end

            // ------------------- chat = NTT(c) (S_CN) ----------------------
            S_CN: begin
                case (ph_r)
                4'd0: begin
                    n_start <= 1'b1;
                    n_seen  <= 1'b0;
                    nt      <= 9'd0;
                    oc_r    <= 9'd0;
                    n_base  <= 11'd0;
                    ph_r    <= 4'd1;
                end
                4'd1: begin
                    n_in_valid <= 1'b1;
                    n_in_last <= (nt == 9'd255);
                    if (nt == 9'd255) begin
                        ph_r <= 4'd2;
                        nt   <= 9'd0;
                        oc_r <= 9'd0;
                    end else begin
                        nt <= nt + 9'd1;
                    end
                end
                4'd2: begin
                    if (n_out_valid) begin
                        chat_mem[oc_r[7:0]] <= n_out_coeff;
                        oc_r <= oc_r + 9'd1;
                    end
                    if (oc_r == 9'd256) ph_r <= 4'd3;
                end
                default: begin
                    if (n_seen) begin
                        n_seen  <= 1'b0;
                        state_r <= S_CXYZ;
                        ph_r    <= 4'd0;
                        cg_r    <= 2'd0;
                        lp      <= 7'd0;
                        pt      <= 9'd0;
                        oc_r    <= 9'd0;
                        nt      <= 9'd0;
                        n_base  <= 11'd0;
                        b_src   <= 11'd0;
                        b_dst   <= 11'd0;
                        pw_seen <= 1'b0;
                    end
                end
                endcase
            end

            // --- cs1 (l, s1hat) / cs2 (k, s2hat) / ct0 (k, t0hat) (S_CXYZ) --
            // Per poly: prod = chat (*) hat_j (MUL stream); dest_j =
            // Center(INTT(prod_j)). Group transitions reset lp (M2 lesson).
            S_CXYZ: begin
                case (ph_r)
                4'd0: begin                   // arm MUL stream
                    pw_start    <= 1'b1;
                    pw_op       <= PW_MUL;
                    a_sel       <= A_CHAT;
                    b_sel       <= B_HAT;
                    dst_sel     <= D_PROD;
                    pt          <= 9'd0;
                    oc_r        <= 9'd0;
                    pw_in_valid <= 1'b1;
                    b_src       <= {1'b0, lp} * 11'd256;
                    ph_r        <= 4'd1;
                end
                4'd1: begin
                    pw_in_valid <= 1'b1;
                    pw_in_last <= (pt == 9'd255);
                    if (pw_out_valid && (oc_r != 9'd256)) begin
                        prod_mem[oc_r[7:0]] <= pw_r_out;
                        oc_r <= oc_r + 9'd1;
                    end
                    if (pt == 9'd255) begin
                        ph_r <= 4'd2;
                        pt   <= 9'd0;
                    end else begin
                        pt <= pt + 9'd1;
                    end
                end
                4'd2: begin
                    if (pw_out_valid && (oc_r != 9'd256)) begin
                        prod_mem[oc_r[7:0]] <= pw_r_out;
                        oc_r <= oc_r + 9'd1;
                    end
                    if (oc_r == 9'd256) begin
                        ph_r    <= 4'd3;
                        // arm INTT of prod
                        n_start   <= 1'b1;
                        n_inverse <= 1'b1;
                        n_src     <= 3'd5;  // prod_mem (residues)
                        n_base    <= 11'd0;
                        nt        <= 9'd0;
                        oc_r      <= 9'd0;
                        n_seen    <= 1'b0;
                    end
                end
                4'd3: begin                   // feed prod + collect centered
                    n_in_valid <= 1'b1;
                    n_in_last <= (nt == 9'd255);
                    if (n_out_valid) begin
                        case (cg_r)
                            2'd0: cs1_mem[b_dst[10:0] + {3'b0, oc_r[7:0]}] <= n_cent;
                            2'd1: cs2_mem[b_dst[10:0] + {3'b0, oc_r[7:0]}] <= n_cent;
                            default: ct0_mem[b_dst[10:0] + {3'b0, oc_r[7:0]}] <= n_cent;
                        endcase
                        oc_r <= oc_r + 9'd1;
                    end
                    if (nt == 9'd255) begin
                        nt <= 9'd0;
                    end else begin
                        nt <= nt + 9'd1;
                    end
                    if (oc_r == 9'd256) ph_r <= 4'd4;
                end
                default: begin                // wait INTT done, advance
                    if (n_seen) begin
                        n_seen <= 1'b0;
                        b_dst  <= b_dst + 11'd256;
                        lp     <= lp + 7'd1;
                        pt     <= 9'd0;
                        oc_r   <= 9'd0;
                        nt     <= 9'd0;
                        case (cg_r)
                            2'd0: if (lp == {3'b0, l_r} - 7'd1) begin
                                      cg_r <= 2'd1; lp <= 7'd0; b_dst <= 11'd0;
                                  end
                            2'd1: if (lp == {3'b0, k_r} - 7'd1) begin
                                      cg_r <= 2'd2; lp <= 7'd0; b_dst <= 11'd0;
                                  end
                            default: if (lp == {3'b0, k_r} - 7'd1) begin
                                      state_r <= S_Z;
                                      fc      <= 16'd0;
                                  end
                        endcase
                        ph_r <= 4'd0;
                    end
                end
                endcase
            end

            // ------------- z_i = y_i + cs1_i (S_Z), signed, no mod ---------
            S_Z: begin
                z_mem[fc[10:0]] <= z25[22:0];
                fc <= fc + 16'd1;
                if (fc == {3'b0, l_r} * 16'd256 - 16'd1) begin
                    state_r <= S_R0;
                    ph_r    <= 4'd0;
                    lp      <= 7'd0;
                    b_w     <= 11'd0;
                    b_cs    <= 11'd0;
                    b_r0    <= 11'd0;
                    pt      <= 9'd0;
                    oc_r    <= 9'd0;
                    pw_seen <= 1'b0;
                end
            end

            // ----- r0_i = LowBits((w - cs2) mod q) (S_R0), pointwise op 6 ---
            S_R0: begin
                case (ph_r)
                4'd0: begin
                    pw_start    <= 1'b1;
                    pw_op       <= PW_LB;
                    pw_seen     <= 1'b0;
                    a_sel       <= A_D;
                    dst_sel     <= D_R0;
                    pt          <= 9'd0;
                    oc_r        <= 9'd0;
                    pw_in_valid <= 1'b1;
                    ph_r        <= 4'd1;
                end
                4'd1: begin
                    pw_in_valid <= 1'b1;
                    pw_in_last <= (pt == 9'd255);
                    if (pw_out_valid && (oc_r != 9'd256)) begin
                        r0_mem[b_r0[10:0] + {2'b0, oc_r[8:0]}] <= pw_r0_out;
                        oc_r <= oc_r + 9'd1;
                    end
                    if (pt == 9'd255) begin
                        ph_r <= 4'd2;
                        pt   <= 9'd0;
                    end else begin
                        pt <= pt + 9'd1;
                    end
                end
                4'd2: begin
                    if (pw_out_valid && (oc_r != 9'd256)) begin
                        r0_mem[b_r0[10:0] + {2'b0, oc_r[8:0]}] <= pw_r0_out;
                        oc_r <= oc_r + 9'd1;
                    end
                    if (oc_r == 9'd256) ph_r <= 4'd3;
                end
                default: begin
                    if (pw_seen) begin
                        pw_seen <= 1'b0;
                        b_w  <= b_w + 11'd256;
                        b_cs <= b_cs + 11'd256;
                        b_r0 <= b_r0 + 11'd256;
                        lp   <= lp + 7'd1;
                        pt   <= 9'd0;
                        oc_r <= 9'd0;
                        if (lp == {3'b0, k_r} - 7'd1) begin
                            state_r <= S_H;
                            ph_r    <= 4'd0;
                            lp      <= 7'd0;
                            b_w     <= 11'd0;
                            b_cs    <= 11'd0;
                            b_ct    <= 11'd0;
                            b_h     <= 11'd0;
                            pt      <= 9'd0;
                            oc_r    <= 9'd0;
                            pw_seen <= 1'b0;
                        end else begin
                            ph_r <= 4'd0;
                        end
                    end
                end
                endcase
            end

            // ---- h_i = MakeHint(-ct0, (w - cs2 + ct0) mod q) (S_H), op 7 ---
            S_H: begin
                case (ph_r)
                4'd0: begin
                    pw_start    <= 1'b1;
                    pw_op       <= PW_MH;
                    pw_seen     <= 1'b0;
                    a_sel       <= A_NEGC;
                    b_sel       <= B_DCT0;
                    pt          <= 9'd0;
                    oc_r        <= 9'd0;
                    pw_in_valid <= 1'b1;
                    ph_r        <= 4'd1;
                end
                4'd1: begin
                    pw_in_valid <= 1'b1;
                    pw_in_last <= (pt == 9'd255);
                    if (pw_out_valid && (oc_r != 9'd256)) begin
                        h_mem[b_h[10:0] + {2'b0, oc_r[8:0]}] <= pw_h_out;
                        oc_r <= oc_r + 9'd1;
                    end
                    if (pt == 9'd255) begin
                        ph_r <= 4'd2;
                        pt   <= 9'd0;
                    end else begin
                        pt <= pt + 9'd1;
                    end
                end
                4'd2: begin
                    if (pw_out_valid && (oc_r != 9'd256)) begin
                        h_mem[b_h[10:0] + {2'b0, oc_r[8:0]}] <= pw_h_out;
                        oc_r <= oc_r + 9'd1;
                    end
                    if (oc_r == 9'd256) ph_r <= 4'd3;
                end
                default: begin
                    if (pw_seen) begin
                        pw_seen <= 1'b0;
                        b_w  <= b_w + 11'd256;
                        b_cs <= b_cs + 11'd256;
                        b_ct <= b_ct + 11'd256;
                        b_h  <= b_h + 11'd256;
                        lp   <= lp + 7'd1;
                        pt   <= 9'd0;
                        oc_r <= 9'd0;
                        if (lp == {3'b0, k_r} - 7'd1) begin
                            state_r <= S_CHK;
                            ph_r    <= 4'd0;
                            sc      <= 13'd0;
                            zmax    <= 23'd0;
                            r0max   <= 23'd0;
                            ct0max  <= 23'd0;
                            hwt     <= 12'd0;
                        end else begin
                            ph_r <= 4'd0;
                        end
                    end
                end
                endcase
            end

            // --------- in-loop rejection checks (S_CHK) --------------------
            // Parallel scan of z/r0/ct0/h with guarded accumulators. z has l
            // polys, r0/ct0/h have k polys; the z update is guarded by
            // sc < l*256. Fail -> kappa += l, retry (cap MAX_LOOP).
            // Pass -> S_VFY. X-safe: any X in a comparison makes the if()
            // false -> reject path -> loop cap -> error (fail-closed).
            S_CHK: begin
                case (ph_r)
                4'd0: begin
                    sc     <= 13'd0;
                    zmax   <= 23'd0;
                    r0max  <= 23'd0;
                    ct0max <= 23'd0;
                    hwt    <= 12'd0;
                    ph_r   <= 4'd1;
                end
                4'd1: begin                   // scan k*256 coefficients
                    if (sc < {1'b0, l_r, 8'b0}) begin
                        if (z_scan_abs > zmax) zmax <= z_scan_abs;
                    end
                    if (r0_scan_abs > r0max) r0max <= r0_scan_abs;
                    if (ct0_scan_abs > ct0max) ct0max <= ct0_scan_abs;
                    hwt <= hwt + {11'b0, h_scan};
                    sc  <= sc + 13'd1;
                    if (sc == hbits - 13'd1) ph_r <= 4'd2;
                end
                default: begin                // decide
                    if ((zmax  < zlim_r)  && (r0max  < r0lim_r) &&
                        (ct0max < g2lim_r) && (hwt <= {4'b0, omega_r})) begin
                        state_r <= S_VFY;
                        ph_r    <= 4'd0;
                        sc      <= 13'd0;
                        vfz     <= 23'd0;
                        vfr0    <= 23'd0;
                        vfct0   <= 23'd0;
                        vfhwt   <= 12'd0;
                    end else if (it_cnt == MAX_LOOP[8:0] - 9'd1) begin
                        op_err_l <= 1'b1;     // rejection-loop exhaustion
                        state_r  <= S_ZERO;
                    end else begin
                        kappa_r <= kappa_r + {12'd0, l_r};
                        it_cnt  <= it_cnt + 9'd1;
                        state_r <= S_EM;
                        ph_r    <= 4'd0;
                        lp      <= 7'd0;
                        b_y     <= 11'd0;
                        fc      <= 16'd0;
                        cc      <= 10'd0;
                        em_seen <= 1'b0;
                        em_start <= 1'b1;     // re-arm the sampler for new kappa
                        sampler_sel <= 2'd2;
                    end
                end
                endcase
            end

            // --------- verify-after-sign (S_VFY): recompute the four -------
            // statistics from the stored arrays with SEPARATE accumulators
            // (BRIEF section 6 fault defense); fault_en (test-only) forces
            // failure. Any early error flag also forces failure.
            S_VFY: begin
                case (ph_r)
                4'd0: begin
                    sc    <= 13'd0;
                    ph_r  <= 4'd1;
                end
                4'd1: begin
                    if (sc < {1'b0, l_r, 8'b0}) begin
                        if (vfz_scan_abs > vfz) vfz <= vfz_scan_abs;
                    end
                    if (vfr0_scan_abs > vfr0) vfr0 <= vfr0_scan_abs;
                    if (vfct0_scan_abs > vfct0) vfct0 <= vfct0_scan_abs;
                    vfhwt <= vfhwt + {11'b0, h_scan};
                    sc  <= sc + 13'd1;
                    if (sc == hbits - 13'd1) ph_r <= 4'd2;
                end
                default: begin
                    if ((vfz   < zlim_r)  && (vfr0  < r0lim_r) &&
                        (vfct0 < g2lim_r) && (vfhwt <= {4'b0, omega_r}) &&
                        !(fault_en & test_mode) &&
                        !op_err_l && !det_err && !illegal_mu && !len_err) begin
                        state_r <= S_SIGB;
                        ph_r    <= 4'd0;
                        fc      <= 16'd0;
                        b_sig   <= {5'b0, clen_r};   // z section starts after c~
                        b_z     <= 11'd0;
                        lp      <= 7'd0;
                        cc      <= 10'd0;
                        pu_seen <= 1'b0;
                    end else begin
                        op_err_l <= 1'b1;
                        state_r  <= S_ZERO;
                    end
                end
                endcase
            end

            // ------- sigma build: c~ || BitPack(z) || HintPack(h) (S_SIGB) --
            S_SIGB: begin
                case (ph_r)
                4'd0: begin                   // c~ (clen bytes)
                    sig_buf[fc[12:0]] <= ctilde_r[8*fc[5:0] +: 8];
                    fc <= fc + 16'd1;
                    if (fc == {8'b0, clen_r} - 16'd1) begin
                        ph_r    <= 4'd1;
                        fc      <= 16'd0;
                        pu_seen <= 1'b0;
                    end
                end
                4'd1: begin                   // arm BIT_PACK for z poly lp
                    pu_start <= 1'b1;
                    pu_op    <= 3'd2;         // packs (p_b - w_i)
                    pu_pa    <= gamma1m1_r;
                    pu_pb    <= gamma1_r;
                    fc       <= 16'd0;
                    cc       <= 10'd0;
                    ph_r     <= 4'd2;
                end
                4'd2: begin                   // feed 256 z coeffs (signed)
                    pu_coeff_valid_in <= 1'b1;
                    pu_coeff_in <= z_mem[b_z[10:0] + {3'b0, fc[7:0]}];
                    pu_in_last  <= (fc == 16'd255);
                    if (fc == 16'd255) begin
                        ph_r <= 4'd3;
                        fc   <= 16'd0;
                    end else begin
                        fc <= fc + 16'd1;
                    end
                end
                4'd3: begin                   // collect zbytes bytes
                    if (pu_byte_valid) begin
                        sig_buf[b_sig[12:0] + {3'b0, cc[9:0]}] <= pu_byte_out;
                        cc <= cc + 10'd1;
                        if (cc == zbytes_r - 10'd1) begin
                            ph_r <= 4'd4;
                            cc   <= 10'd0;
                        end
                    end
                end
                default: begin                // wait done, advance / hint pack
                    if (pu_seen) begin
                        pu_seen <= 1'b0;
                        b_z   <= b_z + 11'd256;
                        b_sig <= b_sig + {3'b0, zbytes_r};
                        lp    <= lp + 7'd1;
                        fc    <= 16'd0;
                        cc    <= 10'd0;
                        if (lp == {3'b0, l_r} - 7'd1) begin
                            // hint pack: op 4, p_a = omega, p_b = k. b_sig has
                            // accumulated to clen + l*zbytes = the hint offset.
                            pu_start <= 1'b1;
                            pu_op    <= 3'd4;
                            pu_pa    <= {12'b0, omega_r};
                            pu_pb    <= {16'b0, k_r};
                            ph_r     <= 4'd6;
                            fc       <= 16'd0;
                            cc       <= 10'd0;
                        end else begin
                            ph_r <= 4'd1;
                        end
                    end
                end
                4'd6: begin                   // feed k*256 hint bits
                    pu_coeff_valid_in <= 1'b1;
                    pu_coeff_in <= {22'd0, h_mem[fc[10:0]]};
                    pu_in_last  <= (fc == {3'b0, hbits} - 16'd1);
                    if (fc == {3'b0, hbits} - 16'd1) begin
                        ph_r <= 4'd7;
                        fc   <= 16'd0;
                    end else begin
                        fc <= fc + 16'd1;
                    end
                end
                4'd7: begin                   // collect omega+k bytes
                    if (pu_byte_valid) begin
                        sig_buf[b_sig[12:0] + {3'b0, cc[9:0]}] <= pu_byte_out;
                        cc <= cc + 10'd1;
                        if (cc == sighint[9:0] - 10'd1) begin
                            ph_r <= 4'd8;
                            cc   <= 10'd0;
                        end
                    end
                end
                4'd8: begin
                    if (pu_seen) begin
                        pu_seen   <= 1'b0;
                        state_r   <= S_OUT;
                        sig_oc    <= 13'd0;
                        sig_gh    <= 1'b0;
                        sig_valid <= 1'b0;
                        sig_last  <= 1'b0;
                    end
                end
                endcase
            end

            // --------------------- sig output stream (S_OUT) ----------------
            S_OUT: begin
                if (!sig_gh || sig_ready) begin
                    if (sig_oc == siglen_r) begin
                        sig_valid <= 1'b0;
                        sig_last  <= 1'b0;
                        sig_gh    <= 1'b0;
                        state_r   <= S_ZERO;
                    end else begin
                        sig_valid <= 1'b1;
                        sig_byte  <= sig_buf[sig_oc[12:0]];
                        sig_last  <= (sig_oc == siglen_r - 13'd1);
                        sig_oc    <= sig_oc + 13'd1;
                        sig_gh    <= 1'b1;
                    end
                end
            end

            // ------------------------- zeroize (S_ZERO) ---------------------
            // Clears every secret-storage array/scalar on BOTH paths (BRIEF
            // section 6: zeroize on abort; success path zeroizes after sigma
            // release). a_mem is public (rho is carried in pk) and sig_buf
            // holds the released sigma (or is never written on error): not
            // cleared. Banks run 4 arrays/cycle in parallel.
            S_ZERO: begin
                case (zp)
                3'd0: begin                   // sk_buf (4896 B)
                    sk_buf[iz[12:0]] <= 8'd0;
                    if (iz == MAX_SK[12:0] - 13'd1) begin
                        zp <= 3'd1; iz <= 13'd0;
                    end else begin
                        iz <= iz + 13'd1;
                    end
                end
                3'd1: begin                   // bank 0
                    s1_mem[iz[10:0]]    <= 23'd0;
                    s2_mem[iz[10:0]]    <= 23'd0;
                    t0_mem[iz[10:0]]    <= 23'd0;
                    s1hat_mem[iz[10:0]] <= 23'd0;
                    if (iz == P_POLYS[10:0] * 11'd256 - 13'd1) begin
                        zp <= 3'd2; iz <= 13'd0;
                    end else begin
                        iz <= iz + 13'd1;
                    end
                end
                3'd2: begin                   // bank 1
                    s2hat_mem[iz[10:0]] <= 23'd0;
                    t0hat_mem[iz[10:0]] <= 23'd0;
                    y_mem[iz[10:0]]    <= 23'd0;
                    yhat_mem[iz[10:0]] <= 23'd0;
                    if (iz == P_POLYS[10:0] * 11'd256 - 13'd1) begin
                        zp <= 3'd3; iz <= 13'd0;
                    end else begin
                        iz <= iz + 13'd1;
                    end
                end
                3'd3: begin                   // bank 2
                    whath_mem[iz[10:0]] <= 23'd0;
                    w_mem[iz[10:0]]    <= 23'd0;
                    cs1_mem[iz[10:0]]  <= 23'd0;
                    cs2_mem[iz[10:0]]  <= 23'd0;
                    if (iz == P_POLYS[10:0] * 11'd256 - 13'd1) begin
                        zp <= 3'd4; iz <= 13'd0;
                    end else begin
                        iz <= iz + 13'd1;
                    end
                end
                3'd4: begin                   // bank 3
                    ct0_mem[iz[10:0]] <= 23'd0;
                    z_mem[iz[10:0]]   <= 23'd0;
                    r0_mem[iz[10:0]]  <= 23'd0;
                    w1_mem[iz[10:0]]  <= 16'd0;
                    if (iz == P_POLYS[10:0] * 11'd256 - 13'd1) begin
                        zp <= 3'd5; iz <= 13'd0;
                    end else begin
                        iz <= iz + 13'd1;
                    end
                end
                3'd5: begin                   // bank 4 (h dominates; others guarded)
                    h_mem[iz[10:0]] <= 1'b0;
                    if (iz < 13'd256) begin
                        chat_mem[iz[7:0]] <= 23'd0;
                        c_mem[iz[7:0]]    <= 3'd0;
                        prod_mem[iz[7:0]] <= 23'd0;
                        acc_mem[iz[7:0]]  <= 23'd0;
                    end
                    if (iz == P_POLYS[10:0] * 11'd256 - 13'd1) begin
                        zp <= 3'd6; iz <= 13'd0;
                    end else begin
                        iz <= iz + 13'd1;
                    end
                end
                default: begin                // bank 5: w1enc + rnd + scalars
                    if (iz < 13'd1024)
                        w1enc_buf[iz[9:0]] <= 8'd0;
                    if (iz < 13'd32)
                        rnd_buf[iz[4:0]] <= 8'd0;
                    if (iz == 13'd1023) begin
                        rho_r     <= 256'd0;
                        K_r       <= 256'd0;
                        tr_r      <= 512'd0;
                        mu_r      <= 512'd0;
                        rho_dd_r  <= 512'd0;
                        ctilde_r  <= 512'd0;
                        kappa_r   <= 16'd0;
                        it_cnt    <= 9'd0;
                        state_r   <= S_FIN;
                        zp        <= 3'd0;
                        iz        <= 13'd0;
                    end else begin
                        iz <= iz + 13'd1;
                    end
                end
                endcase
            end

            // --------------------------- result (S_FIN) ---------------------
            S_FIN: begin
                result_valid <= 1'b1;
                result_ok    <= ~(op_err_l | det_err | illegal_mu | len_err);
                sec_zeroed   <= 1'b1;
                busy         <= 1'b0;
                done         <= 1'b1;
                state_r      <= S_IDLE;
                ph_r         <= 4'd0;
            end

            default: state_r <= S_IDLE;
            endcase
        end
    end

`ifdef OPENMLODSA_DEBUG
    // Debug-only datapath dump on the done pulse: post-zeroize state (all
    // secret arrays read back zero) for negative-test verification.
    // Simulation-only; excluded from lint by the define.
    always @(posedge clk) begin
        if (rst_n && done) begin
            $writememh("/tmp/oml_sign_dbg_sk.hex",     sk_buf);
            $writememh("/tmp/oml_sign_dbg_s1hat.hex",  s1hat_mem);
            $writememh("/tmp/omsn_sign_dbg_y.hex",     y_mem);
            $writememh("/tmp/oml_sign_dbg_z.hex",      z_mem);
            $writememh("/tmp/oml_sign_dbg_h.hex",      h_mem);
            $writememh("/tmp/oml_sign_dbg_sig.hex",    sig_buf);
        end
    end

    // Pre-zeroize datapath dump: fires once on entry to S_VFY (all arrays
    // populated, before S_ZERO clears them) so the sign datapath can be
    // bisected against the golden model. Scalars are emitted little-endian
    // (byte 0 first); memories via $writememh (index order, two's complement).
    reg     dbg_vfy_armed = 1'b1;
    integer dbg_fh;
    integer dbg_i;
    always @(posedge clk) begin
        if (!rst_n) begin
            dbg_vfy_armed <= 1'b1;
        end else if (state_r == S_IDLE) begin
            dbg_vfy_armed <= 1'b1;
        end else if (state_r == S_VFY && dbg_vfy_armed) begin
            dbg_vfy_armed <= 1'b0;
            $writememh("/tmp/oml_d_y.hex",     y_mem);
            $writememh("/tmp/oml_d_a.hex",     a_mem);
            $writememh("/tmp/oml_d_yhat.hex",  yhat_mem);
            $writememh("/tmp/oml_d_whath.hex", whath_mem);
            $writememh("/tmp/oml_d_w.hex",     w_mem);
            $writememh("/tmp/oml_d_w1enc.hex", w1enc_buf);
            $writememh("/tmp/oml_d_cs1.hex",   cs1_mem);
            $writememh("/tmp/oml_d_z.hex",     z_mem);
            $writememh("/tmp/oml_d_ct0.hex",   ct0_mem);
            $writememh("/tmp/oml_d_cs2.hex",   cs2_mem);
            $writememh("/tmp/oml_d_r0.hex",    r0_mem);
            $writememh("/tmp/oml_d_h.hex",     h_mem);
            $writememh("/tmp/oml_d_chat.hex",  chat_mem);
            dbg_fh = $fopen("/tmp/oml_d_scalars.txt", "w");
            $fwrite(dbg_fh, "MU=");
            for (dbg_i = 0; dbg_i < 64; dbg_i = dbg_i + 1)
                $fwrite(dbg_fh, "%02x", mu_r[8*dbg_i +: 8]);
            $fwrite(dbg_fh, "\nRHODD=");
            for (dbg_i = 0; dbg_i < 64; dbg_i = dbg_i + 1)
                $fwrite(dbg_fh, "%02x", rho_dd_r[8*dbg_i +: 8]);
            $fwrite(dbg_fh, "\nCTILDE=");
            for (dbg_i = 0; dbg_i < 64; dbg_i = dbg_i + 1)
                $fwrite(dbg_fh, "%02x", ctilde_r[8*dbg_i +: 8]);
            $fwrite(dbg_fh, "\nK=");
            for (dbg_i = 0; dbg_i < 32; dbg_i = dbg_i + 1)
                $fwrite(dbg_fh, "%02x", K_r[8*dbg_i +: 8]);
            $fwrite(dbg_fh, "\nRND=");
            for (dbg_i = 0; dbg_i < 32; dbg_i = dbg_i + 1)
                $fwrite(dbg_fh, "%02x", rnd_buf[dbg_i]);
            $fwrite(dbg_fh, "\n");
            $fclose(dbg_fh);
        end
    end
`endif

    // ================================================================
    // Helper signals (declared after the FSM for readability)
    // ================================================================
    // z-scan abs value (S_CHK)
    wire [22:0] z_scan_abs  = z_mem[sc[10:0]][22]
                              ? (~z_mem[sc[10:0]] + 23'd1) : z_mem[sc[10:0]];
    wire [22:0] r0_scan_abs = r0_mem[sc[10:0]][22]
                              ? (~r0_mem[sc[10:0]] + 23'd1) : r0_mem[sc[10:0]];
    wire [22:0] ct0_scan_abs = ct0_mem[sc[10:0]][22]
                              ? (~ct0_mem[sc[10:0]] + 23'd1) : ct0_mem[sc[10:0]];
    wire        h_scan      = h_mem[sc[10:0]];

    // verify-after-sign re-scan abs values (S_VFY, separate comparators)
    wire [22:0] vfz_scan_abs  = z_mem[sc[10:0]][22]
                              ? (~z_mem[sc[10:0]] + 23'd1) : z_mem[sc[10:0]];
    wire [22:0] vfr0_scan_abs = r0_mem[sc[10:0]][22]
                              ? (~r0_mem[sc[10:0]] + 23'd1) : r0_mem[sc[10:0]];
    wire [22:0] vfct0_scan_abs = ct0_mem[sc[10:0]][22]
                              ? (~ct0_mem[sc[10:0]] + 23'd1) : ct0_mem[sc[10:0]];

endmodule

`endif // MLDSA_SIGN_TOP_V

`default_nettype wire
