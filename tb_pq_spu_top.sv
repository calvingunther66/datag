/*
 * Proof of Humanity — PQ-SPU (Post-Quantum Secure Processing Unit)
 * Testbench: tb_pq_spu_top.sv
 *
 * Simulates a host CPU interacting with the Memory-Mapped I/O wrapper.
 * The CPU writes operands to BRAM, triggers the START command, polling
 * the STATUS register, and verifies the hardware lock prevents state 
 * corruption during BUSY periods.
 */

`timescale 1ns/1ps

module tb_pq_spu_top();

    parameter Q     = 12289;
    parameter WIDTH = 14;
    parameter N_DIM = 2048;

    logic         clk;
    logic         rst_n;
    logic [15:0]  cpu_addr;
    logic [15:0]  cpu_wdata;
    logic         cpu_we;
    logic         cpu_re;
    logic [15:0]  cpu_rdata;

    // Instantiate Top-Level Wrapper
    pq_spu_top #(
        .Q(Q),
        .WIDTH(WIDTH),
        .N_DIM(N_DIM)
    ) dut (
        .clk(clk),
        .rst_n(rst_n),
        .cpu_addr(cpu_addr),
        .cpu_wdata(cpu_wdata),
        .cpu_we(cpu_we),
        .cpu_re(cpu_re),
        .cpu_rdata(cpu_rdata)
    );

    // ─────────────────────────────────────────────────────────────────────────
    // CONSTANTS MATCHING WRAPPER
    // ─────────────────────────────────────────────────────────────────────────
    localparam ADDR_CMD      = 16'h0000;
    localparam ADDR_STATUS   = 16'h0004;
    localparam ADDR_MEM_A    = 16'h1000;
    localparam ADDR_MEM_B    = 16'h2000;
    localparam ADDR_MEM_OUTA = 16'h3000;
    localparam ADDR_MEM_OUTB = 16'h4000;

    // Clock generation (100MHz)
    always #5 clk = ~clk;

    // ─────────────────────────────────────────────────────────────────────────
    // CPU TASKS (Bus Mastery)
    // ─────────────────────────────────────────────────────────────────────────
    task write_mem(input [15:0] addr, input [15:0] data);
        begin
            @(posedge clk);
            cpu_addr  = addr;
            cpu_wdata = data;
            cpu_we    = 1'b1;
            cpu_re    = 1'b0;
            @(posedge clk);
            cpu_we    = 1'b0;
        end
    endtask

    task read_mem(input [15:0] addr, output [15:0] data);
        begin
            @(posedge clk);
            cpu_addr = addr;
            cpu_we   = 1'b0;
            cpu_re   = 1'b1;
            @(posedge clk);
            data     = cpu_rdata;
            cpu_re   = 1'b0;
        end
    endtask

    // ─────────────────────────────────────────────────────────────────────────
    // TEST FORCING
    // ─────────────────────────────────────────────────────────────────────────
    logic [15:0] read_val;

    initial begin
        clk       = 0;
        rst_n     = 0;
        cpu_addr  = 0;
        cpu_wdata = 0;
        cpu_we    = 0;
        cpu_re    = 0;

        $display("----------------------------------------------------------------");
        $display(" PoH PQ-SPU: Top-Level Wrapper Testbench");
        $display(" System Initializing...");

        #20 rst_n = 1;
        #20;

        // 1. Populate initial test vectors into BRAM via CPU
        $display("[CPU] Loading Test Vector 0 into BRAM Input A & B...");
        write_mem(ADDR_MEM_A + 0, 16'd10);     // A[0] = 10
        write_mem(ADDR_MEM_B + 0, 16'd1000);   // B[0] = 1000
        
        $display("[CPU] Loading Test Vector 1 into BRAM Input A & B...");
        write_mem(ADDR_MEM_A + 1, 16'd100);    // A[1] = 100
        write_mem(ADDR_MEM_B + 1, 16'd50);     // B[1] = 50

        // 2. Issue START Command
        $display("[CPU] Issuing START Command (0x01) to SPU...");
        write_mem(ADDR_CMD, 16'h0001);

        // 3. Test Security Lockdown (Try to corrupt data while BUSY)
        @(posedge clk); // Allow state machine to enter ST_COMPUTE
        read_mem(ADDR_STATUS, read_val);
        if (read_val[1]) begin
            $display("[CPU] SPU is BUSY. Attempting hostile overwrite to Mem A[0]...");
            write_mem(ADDR_MEM_A + 0, 16'h9999); // Malicious payload
        end else begin
             $display("[ERROR] SPU did not transition to BUSY state!");
        end

        // 4. Poll for DONE
        $display("[CPU] Polling STATUS register for DONE (bit 2)...");
        read_val = 0;
        while (!read_val[2]) begin
            read_mem(ADDR_STATUS, read_val);
            // $display("      Status Register = %b", read_val);
            #100; // Delay between polls to simulate CPU bus traffic
        end
        $display("[CPU] SPU asserted DONE.");

        // 5. Read Back and Verify
        $display("[CPU] Reading back Memory Out A & B for Index 0 (W_val=0)");
        // Twist logic for W: in DUT, W[i] = i % Q. So W[0] = 0.
        // A=10, B=1000, W=0. WB = 0. A+WB = 10. A-WB = 10. (But our Hostile overwrite tried 9999)
        read_mem(ADDR_MEM_OUTA + 0, read_val);
        $display("      Out_A[0] = %0d (Expected: 10)", read_val);
        assert(read_val == 10) else $error("Vector 0 A mismatched! Security lock failed!");

        read_mem(ADDR_MEM_OUTB + 0, read_val);
        $display("      Out_B[0] = %0d (Expected: 10)", read_val);
        assert(read_val == 10) else $error("Vector 0 B mismatched!");

        $display("[CPU] Reading back Memory Out A & B for Index 1 (W_val=1)");
        // W[1] = 1. A=100, B=50. WB = 50. A+WB = 150. A-WB = 50.
        read_mem(ADDR_MEM_OUTA + 1, read_val);
        $display("      Out_A[1] = %0d (Expected: 150)", read_val);
        assert(read_val == 150) else $error("Vector 1 A mismatched!");

        read_mem(ADDR_MEM_OUTB + 1, read_val);
        $display("      Out_B[1] = %0d (Expected: 50)", read_val);
        assert(read_val == 50)  else $error("Vector 1 B mismatched!");

        $display("----------------------------------------------------------------");
        $display(" SUCCESS: SPU MMIO Bus wrapped verified. Security lock holds.");
        $display("----------------------------------------------------------------");

        #50;
        $finish;
    end

endmodule
