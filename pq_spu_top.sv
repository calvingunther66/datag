/*
 * Proof of Humanity — PQ-SPU (Post-Quantum Secure Processing Unit)
 * Top Level Wrapper: pq_spu_top.sv
 *
 * Exposes a standard simplified Memory-Mapped I/O (MMIO) interface 
 * for a host CPU to offload Ring-LWE computations to the Butterfly core.
 * Features:
 *   - CMD and STATUS registers.
 *   - Internal Block RAM (BRAM) for Input A, Input B, and Output buffers.
 *   - Autonomous Finite State Machine (FSM) to orchestrate data movement.
 *   - HARDWARE SECURE LOCK: Ignores CPU writes while BUSY.
 */

module pq_spu_top #(
    parameter Q      = 12289,
    parameter WIDTH  = 14,
    parameter N_DIM  = 2048
)(
    input  logic         clk,
    input  logic         rst_n,

    // Simplified CPU Memory-Mapped I/O Bus
    input  logic [15:0]  cpu_addr,
    input  logic [15:0]  cpu_wdata,
    input  logic         cpu_we,      // Write Enable
    input  logic         cpu_re,      // Read Enable
    output logic [15:0]  cpu_rdata
);

    // ─────────────────────────────────────────────────────────────────────────
    // MEMORY MAP OFFSETS
    // ─────────────────────────────────────────────────────────────────────────
    localparam ADDR_CMD      = 16'h0000;
    localparam ADDR_STATUS   = 16'h0004;
    localparam ADDR_MEM_A    = 16'h1000; // 0x1000 -> 0x17FF
    localparam ADDR_MEM_B    = 16'h2000; // 0x2000 -> 0x27FF
    localparam ADDR_MEM_OUTA = 16'h3000; // 0x3000 -> 0x37FF
    localparam ADDR_MEM_OUTB = 16'h4000; // 0x4000 -> 0x47FF

    // ─────────────────────────────────────────────────────────────────────────
    // REGISTERS & BRAM
    // ─────────────────────────────────────────────────────────────────────────
    logic        cmd_start;
    logic        cmd_reset;
    
    logic        status_ready;
    logic        status_busy;
    logic        status_done;

    // BRAM blocks (implemented as registers array for simulation; 
    // synthesis tools will map these to FPGA block RAM)
    logic [WIDTH-1:0] mem_in_a  [0:N_DIM-1];
    logic [WIDTH-1:0] mem_in_b  [0:N_DIM-1];
    logic [WIDTH-1:0] mem_out_a [0:N_DIM-1];
    logic [WIDTH-1:0] mem_out_b [0:N_DIM-1];

    // Dummy Twiddle factors (for simulation only)
    logic [WIDTH-1:0] mem_w     [0:N_DIM-1];

    // Initialize twiddles (in real hardware this would be a ROM)
    initial begin
        for (int i=0; i<N_DIM; i++) mem_w[i] = i % Q;
    end

    // ─────────────────────────────────────────────────────────────────────────
    // FSM & PIPELINE CONTROL
    // ─────────────────────────────────────────────────────────────────────────
    typedef enum logic [1:0] {
        ST_IDLE   = 2'b00,
        ST_COMPUTE= 2'b01,
        ST_DRAIN  = 2'b10,
        ST_DONE   = 2'b11
    } state_t;

    state_t state, next_state;

    // FSM Counters
    logic [11:0] read_idx;   // 0 to 2047
    logic [11:0] write_idx;  // 0 to 2047
    
    // Connect to NTT Core
    logic             ntt_rst_n;
    logic [WIDTH-1:0] a_in, b_in, w_in;
    logic [WIDTH-1:0] a_out, b_out;
    
    assign ntt_rst_n = rst_n & ~cmd_reset;

    ntt_butterfly #(
        .Q(Q),
        .WIDTH(WIDTH)
    ) int_core (
        .clk(clk),
        .rst_n(ntt_rst_n),
        .a_in(a_in),
        .b_in(b_in),
        .w_in(w_in),
        .a_out(a_out),
        .b_out(b_out)
    );

    // ─────────────────────────────────────────────────────────────────────────
    // CPU WRITE LOGIC (WITH BUSY SECURE LOCK)
    // ─────────────────────────────────────────────────────────────────────────
    always_ff @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            cmd_start <= 1'b0;
            cmd_reset <= 1'b0;
            // Clear BRAM (optional for real physical SRAM, necessary for strictly defined sim)
        end else begin
            // Auto-clear start pulse
            if (cmd_start) cmd_start <= 1'b0;

            if (cpu_we) begin
                // STRICT HARDWARE LOCK: Only accept writes if NOT busy.
                // This prevents state corruption/fault injection during crypto ops.
                if (!status_busy) begin
                    if (cpu_addr == ADDR_CMD) begin
                        cmd_start <= cpu_wdata[0];
                        cmd_reset <= cpu_wdata[1];
                    end
                    else if (cpu_addr >= ADDR_MEM_A && cpu_addr < ADDR_MEM_A + N_DIM) begin
                        mem_in_a[cpu_addr - ADDR_MEM_A] <= cpu_wdata[WIDTH-1:0];
                    end
                    else if (cpu_addr >= ADDR_MEM_B && cpu_addr < ADDR_MEM_B + N_DIM) begin
                        mem_in_b[cpu_addr - ADDR_MEM_B] <= cpu_wdata[WIDTH-1:0];
                    end
                end
            end
        end
    end

    // ─────────────────────────────────────────────────────────────────────────
    // CPU READ LOGIC
    // ─────────────────────────────────────────────────────────────────────────
    always_comb begin
        cpu_rdata = 16'h0000;
        if (cpu_re) begin
            if (cpu_addr == ADDR_STATUS) begin
                cpu_rdata = {13'd0, status_done, status_busy, status_ready};
            end
            else if (cpu_addr >= ADDR_MEM_OUTA && cpu_addr < ADDR_MEM_OUTA + N_DIM) begin
                cpu_rdata = {2'b00, mem_out_a[cpu_addr - ADDR_MEM_OUTA]};
            end
            else if (cpu_addr >= ADDR_MEM_OUTB && cpu_addr < ADDR_MEM_OUTB + N_DIM) begin
                cpu_rdata = {2'b00, mem_out_b[cpu_addr - ADDR_MEM_OUTB]};
            end
        end
    end

    // ─────────────────────────────────────────────────────────────────────────
    // COMPUTATION FSM LOGIC
    // ─────────────────────────────────────────────────────────────────────────
    
    always_ff @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            state <= ST_IDLE;
        end else begin
            state <= next_state;
        end
    end
    
    always_comb begin
        next_state = state;
        case (state)
            ST_IDLE: begin
                if (cmd_start) next_state = ST_COMPUTE;
            end
            ST_COMPUTE: begin
                if (read_idx == N_DIM - 1) next_state = ST_DRAIN;
            end
            ST_DRAIN: begin
                if (write_idx == N_DIM - 1) next_state = ST_DONE;
            end
            ST_DONE: begin
                if (cmd_reset || cmd_start) next_state = ST_IDLE;
            end
        endcase
    end

    // ─────────────────────────────────────────────────────────────────────────
    // DATA PATH & COUNTERS
    // ─────────────────────────────────────────────────────────────────────────
    always_ff @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            read_idx  <= '0;
            write_idx <= '0;
            a_in      <= '0;
            b_in      <= '0;
            w_in      <= '0;
        end else begin
            if (state == ST_IDLE) begin
                read_idx  <= '0;
                write_idx <= '0;
            end 
            else if (state == ST_COMPUTE) begin
                // Feed data into pipeline
                a_in <= mem_in_a[read_idx];
                b_in <= mem_in_b[read_idx];
                w_in <= mem_w[read_idx];
                
                read_idx <= read_idx + 1;
                
                // 4-stage pipeline offset: Output starts writing 4 cycles later
                if (read_idx >= 4) begin
                    mem_out_a[write_idx] <= a_out;
                    mem_out_b[write_idx] <= b_out;
                    write_idx <= write_idx + 1;
                end
            end
            else if (state == ST_DRAIN) begin
                // Empty the pipeline
                mem_out_a[write_idx] <= a_out;
                mem_out_b[write_idx] <= b_out;
                if (write_idx < N_DIM - 1) begin
                    write_idx <= write_idx + 1;
                end
            end
        end
    end

    // ─────────────────────────────────────────────────────────────────────────
    // STATUS DRIVERS
    // ─────────────────────────────────────────────────────────────────────────
    assign status_ready = (state == ST_IDLE);
    assign status_busy  = (state == ST_COMPUTE || state == ST_DRAIN);
    assign status_done  = (state == ST_DONE);

endmodule
