/*
 * Proof of Humanity — PQ-SPU (Post-Quantum Secure Processing Unit)
 * Core Module: ntt_butterfly.sv
 *
 * This module implements a Cooley-Tukey (CT) Butterfly operation for NTT.
 * Operation:
 *   a_out = a_in + (w_in * b_in) mod Q
 *   b_out = a_in - (w_in * b_in) mod Q
 *
 * Optimized for synthesis with a 4-stage pipeline and Barrett modular reduction.
 * Barrett Reduction avoids slow division by using fixed-point multiplication.
 */

module ntt_butterfly #(
    parameter Q     = 12289,    // Primary modulus for 2048D Ring-LWE
    parameter WIDTH = 14,       // Bits required for coefficients (12289 is 14 bits)
    parameter M     = 21843,    // Barrett constant M = floor(2^(2*WIDTH) / Q)
    parameter K     = 28        // 2 * WIDTH
)(
    input  logic              clk,
    input  logic              rst_n,    // Active-low asynchronous reset
    input  logic [WIDTH-1:0]  a_in,     // Polynomial coefficient A
    input  logic [WIDTH-1:0]  b_in,     // Polynomial coefficient B 
    input  logic [WIDTH-1:0]  w_in,     // Twiddle factor (root of unity)
    output logic [WIDTH-1:0]  a_out,    // Result A'
    output logic [WIDTH-1:0]  b_out     // Result B'
);

    // ─────────────────────────────────────────────────────────────────────────
    // PIPELINE STAGE 1: Multiplication
    // ─────────────────────────────────────────────────────────────────────────
    logic [WIDTH-1:0]    a_s1;
    logic [2*WIDTH-1:0]  mul_s1;

    always_ff @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            a_s1   <= '0;
            mul_s1 <= '0;
        end else begin
            a_s1   <= a_in;
            mul_s1 <= w_in * b_in;
        end
    end

    // ─────────────────────────────────────────────────────────────────────────
    // PIPELINE STAGE 2: Barrett Part 1 - Multiplication by constant M
    // ─────────────────────────────────────────────────────────────────────────
    logic [WIDTH-1:0]    a_s2;
    logic [2*WIDTH-1:0]  mul_s2;
    logic [2*WIDTH+WIDTH-1:0] q_approx_s2; // Intermediate product for Barrett

    always_ff @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            a_s2        <= '0;
            mul_s2      <= '0;
            q_approx_s2 <= '0;
        end else begin
            a_s2        <= a_s1;
            mul_s2      <= mul_s1;
            q_approx_s2 <= mul_s1 * M; // Scale the product by precomputed constant
        end
    end

    // ─────────────────────────────────────────────────────────────────────────
    // PIPELINE STAGE 3: Barrett Part 2 - Complete Modular Reduction
    // ─────────────────────────────────────────────────────────────────────────
    logic [WIDTH-1:0]    a_s3;
    logic [WIDTH:0]      wb_mod_s3; // extra bit for comparison
    
    // Barrett reduction logic: x mod Q approx = x - ((x * M) >> K) * Q
    logic [2*WIDTH-1:0]  scaled_part;
    logic [2*WIDTH-1:0]  wb_reduced_tmp;

    always_ff @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            a_s3      <= '0;
            wb_mod_s3 <= '0;
        end else begin
            a_s3 <= a_s2;
            // Complete the Barrett subtraction
            // scaled_part = floor(x / Q) * Q
            // wb_reduced_tmp = x - scaled_part
            automatic logic [WIDTH-1:0] quot = q_approx_s2[K + WIDTH - 1 : K];
            automatic logic [2*WIDTH-1:0] product_back = quot * Q;
            automatic logic [2*WIDTH-1:0] diff = mul_s2 - product_back;
            
            // Final correction: Barrett can be off by +1 or +2 Q
            if (diff >= Q) begin
                if (diff >= (Q << 1))
                    wb_mod_s3 <= diff - (Q << 1);
                else
                    wb_mod_s3 <= diff - Q;
            end else begin
                wb_mod_s3 <= diff;
            end
        end
    end

    // ─────────────────────────────────────────────────────────────────────────
    // PIPELINE STAGE 4: Addition and Subtraction
    // ─────────────────────────────────────────────────────────────────────────
    // a_out = (a + wb_mod) mod Q
    // b_out = (a - wb_mod) mod Q
    
    always_ff @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            a_out <= '0;
            b_out <= '0;
        end else begin
            // Addition with modular wrap
            automatic logic [WIDTH:0] sum = a_s3 + wb_mod_s3[WIDTH-1:0];
            if (sum >= Q)
                a_out <= sum - Q;
            else
                a_out <= sum[WIDTH-1:0];

            // Subtraction with modular wrap
            if (a_s3 >= wb_mod_s3[WIDTH-1:0])
                b_out <= a_s3 - wb_mod_s3[WIDTH-1:0];
            else
                b_out <= (a_s3 + Q) - wb_mod_s3[WIDTH-1:0];
        end
    end

endmodule
