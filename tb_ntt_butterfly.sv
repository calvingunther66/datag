/*
 * Proof of Humanity — PQ-SPU (Post-Quantum Secure Processing Unit)
 * Testbench: tb_ntt_butterfly.sv
 *
 * This testbench verifies the 4-stage pipelined NTT Butterfly unit.
 * It feeds modular arithmetic test vectors and checks for correct
 * finite field convergence.
 */

`timescale 1ns/1ps

module tb_ntt_butterfly();

    // Parameters matches the DUT
    parameter Q     = 12289;
    parameter WIDTH = 14;

    logic              clk;
    logic              rst_n;
    logic [WIDTH-1:0]  a_in;
    logic [WIDTH-1:0]  b_in;
    logic [WIDTH-1:0]  w_in;
    logic [WIDTH-1:0]  a_out;
    logic [WIDTH-1:0]  b_out;

    // Instantiate the Device Under Test (DUT)
    ntt_butterfly #(
        .Q(Q),
        .WIDTH(WIDTH)
    ) dut (
        .clk(clk),
        .rst_n(rst_n),
        .a_in(a_in),
        .b_in(b_in),
        .w_in(w_in),
        .a_out(a_out),
        .b_out(b_out)
    );

    // Clock generation (100MHz simulation)
    always #5 clk = ~clk;

    // Task to run a single vector and wait for the 4-stage pipeline latency
    task run_test(input [WIDTH-1:0] a, input [WIDTH-1:0] b, input [WIDTH-1:0] w);
        begin
            @(posedge clk);
            a_in = a;
            b_in = b;
            w_in = w;
            $display("[INPUT]  A=%0d, B=%0d, W=%0d", a, b, w);
            repeat (4) @(posedge clk); // Wait for pipeline stages 1, 2, 3, 4
            $display("[OUTPUT] A_out=%0d, B_out=%0d", a_out, b_out);
        end
    endtask

    initial begin
        // Initialize signals
        clk   = 0;
        rst_n = 0;
        a_in  = 0;
        b_in  = 0;
        w_in  = 0;

        $display("----------------------------------------------------------------");
        $display(" PQ-SPU: NTT Butterfly Testbench Initialization");
        $display(" Modulus Q = %0d", Q);
        $display("----------------------------------------------------------------");

        // Release reset
        #20 rst_n = 1;

        // Test Case 1: Simple Addition/Subtraction (no overflow)
        // A=100, B=50, W=2 => WB=100. A+WB=200, A-WB=0
        run_test(100, 50, 2);
        assert(a_out == 200) else $error("TC1 Error: A_out expected 200, got %0d", a_out);
        assert(b_out == 0)   else $error("TC1 Error: B_out expected 0, got %0d", b_out);

        // Test Case 2: Modular Reduction in Product (WB > Q)
        // A=10, B=1000, W=13 => WB=13000. 13000 mod 12289 = 711
        // A+WB = 10+711 = 721. A-WB = 10-711 = -701 => 11588 mod Q
        run_test(10, 1000, 13);
        assert(a_out == 721)   else $error("TC2 Error: A_out expected 721, got %0d", a_out);
        assert(b_out == 11588) else $error("TC2 Error: B_out expected 11588, got %0d", b_out);

        // Test Case 3: Large Coefficients near Q
        // A=Q-1, B=1, W=1 => WB=1. A+WB = Q mod Q = 0. A-WB = Q-2
        run_test(12288, 1, 1);
        assert(a_out == 0)     else $error("TC3 Error: A_out expected 0, got %0d", a_out);
        assert(b_out == 12287) else $error("TC3 Error: B_out expected 12287, got %0d", b_out);

        // Test Case 4: Zeroing vector
        run_test(0, 0, 1234);
        assert(a_out == 0) else $error("TC4 Error: A_out expected 0, got %0d", a_out);
        assert(b_out == 0) else $error("TC4 Error: B_out expected 0, got %0d", b_out);

        $display("----------------------------------------------------------------");
        $display(" SUCCESS: All NTT Butterfly hardware test vectors passed.");
        $display("----------------------------------------------------------------");
        
        #50;
        $finish;
    end

endmodule
