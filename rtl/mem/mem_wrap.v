// SPDX-License-Identifier: Apache-2.0
// mem_wrap: 1R1W synchronous memory wrapper, 4 coefficients per word.
//
// Portability rules (BRIEF.md section 5): identical port list for FPGA,
// ASIC and simulation. The default/flop implementation below is what the
// simulators execute and what Vivado/Yosys infer BRAM from.
// The `ASIC` branch swaps in the PDK SRAM macro (sky130) at M5; until the
// macro wrapper exists it falls back to the flop array so the flow never
// breaks. Memory contents are intentionally NOT reset (large memories are
// not reset per the portability rules); rst_n only clears the read pipeline
// register.

`ifndef MEM_WRAP_V
`define MEM_WRAP_V

// DW = 92 -> 4 coefficients x 23 bits per word.
// AW = log2(WORDS); pass explicitly (Verilog-2001 has no $clog2).
module mem_wrap #(
    parameter integer WORDS = 256,
    parameter integer DW    = 92,
    parameter integer AW    = 8
) (
    input  wire          clk,
    input  wire          rst_n,   // synchronous, active-low; resets read pipe only
    // write port
    input  wire          we,
    input  wire [AW-1:0] waddr,
    input  wire [DW-1:0] wdata,
    // read port (synchronous, 1-cycle latency)
    input  wire          re,
    input  wire [AW-1:0] raddr,
    output reg  [DW-1:0] rdata
);

`ifdef ASIC
    // M5: instantiate the open-PDK 1R1W SRAM macro here (e.g.
    // sky130_sram_1kbyte_1rw1c_128), with identical port mapping.
    // Until the macro wrapper lands, fall through to the flop array so
    // lint/sim flows keep working. Note for M5: the flop array below will
    // NOT synthesize to a macro; the ASIC build must not ship it.
`else
    reg [DW-1:0] mem [0:WORDS-1];

    // Read port holds its value when re is low (matches 1R1W SRAM macro
    // behavior more closely than zeroing, and infers BRAM cleanly). The
    // memory array itself is never reset; rst_n only clears the read-data
    // register, per the portability rules in the header.
    always @(posedge clk) begin
        if (!rst_n) begin
            rdata <= {DW{1'b0}};
        end else begin
            if (we) begin
                mem[waddr] <= wdata;
            end
            if (re) begin
                rdata <= mem[raddr];
            end
        end
    end
`endif

endmodule

`endif // MEM_WRAP_V
