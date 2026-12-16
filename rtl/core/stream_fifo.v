// SPDX-License-Identifier: Apache-2.0
// stream_fifo: synchronous FIFO, valid-only push / ready-pop.
//
// Used between the shared Keccak (out_valid with NO back-pressure, per the
// frozen contract) and the byte-stream samplers (pull one byte per cycle
// when needed). Overflow-safety is a SIZING invariant, not a handshake:
//
//   DEPTH must be >= 2 * max_rate_bytes (+ margin) because the Keccak
//   emits a full rate burst (168 B for SHAKE128) between permutes while a
//   compliant sampler consumes <= 1 B/cycle on average and never stalls
//   for a whole burst (contract: samplers pull greedily).
//
// The push side therefore has no ready: instantiating this with a source
// that CAN back-pressure is a contract violation; use a skid buffer there.

`ifndef STREAM_FIFO_V
`define STREAM_FIFO_V

module stream_fifo #(
    parameter integer DW    = 8,
    parameter integer DEPTH = 352,   // >= 2*168 + 16
    parameter integer AW    = 9      // >= ceil(log2(DEPTH))
) (
    input  wire          clk,
    input  wire          rst_n,
    // push side (valid only; sizing invariant above)
    input  wire          push_valid,
    input  wire [DW-1:0] push_data,
    // pop side
    output wire          pop_ready,  // high when data is available
    output wire [DW-1:0] pop_data,
    input  wire          pop_en,     // consumer accepts this cycle
    // status
    output wire          empty,
    output wire [AW:0]   level
);

    reg [DW-1:0] mem [0:DEPTH-1];
    reg [AW-1:0] wptr;
    reg [AW-1:0] rptr;
    reg [AW:0]   cnt;

    assign pop_ready = (cnt != 0);
    assign pop_data  = mem[rptr];
    assign empty     = (cnt == 0);
    assign level     = cnt;

    always @(posedge clk) begin
        if (!rst_n) begin
            wptr <= {AW{1'b0}};
            rptr <= {AW{1'b0}};
            cnt  <= {(AW+1){1'b0}};
        end else begin
            if (push_valid) begin
                mem[wptr] <= push_data;
                if (wptr == DEPTH[AW-1:0] - 1'b1)
                    wptr <= {AW{1'b0}};
                else
                    wptr <= wptr + 1'b1;
            end
            if (pop_en && (cnt != 0)) begin
                if (rptr == DEPTH[AW-1:0] - 1'b1)
                    rptr <= {AW{1'b0}};
                else
                    rptr <= rptr + 1'b1;
            end
            case ({push_valid, pop_en && (cnt != 0)})
                2'b10:   cnt <= cnt + 1'b1;
                2'b01:   cnt <= cnt - 1'b1;
                default: cnt <= cnt;
            endcase
        end
    end

endmodule

`endif // STREAM_FIFO_V
