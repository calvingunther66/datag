package com.datag.humanityproof

import kotlin.math.roundToInt

/**
 * Module 4: Lattice Compression Math
 * A Kotlin implementation of Post-Quantum Ring-LWE Matrix compression.
 * Shrinks a large, dense ciphertext matrix so it can be safely written to EXIF metadata.
 */
object LatticeCompressor {

    /**
     * Function A: Modulus Dropping
     * Scales integers down from a large operational modulus scope (Q)
     * to a smaller storage modulus (P) to mathematically truncate low-order noise.
     * 
     * Formula: x' = round((P / Q) * x) % P
     * 
     * @param matrix 1024D operational vectors
     * @param q The large lattice modulus (e.g., 3329)
     * @param p The smaller compression modulus (e.g., 256)
     */
    fun modulusDrop(matrix: DoubleArray, q: Int, p: Int): IntArray {
        val scaleFactor = p.toDouble() / q.toDouble()
        
        return IntArray(matrix.size) { i ->
            // Scale down and round to nearest integer
            val scaled = (matrix[i] * scaleFactor).roundToInt()
            
            // Standardize the modulo logic to handle negative floats gracefully
            val dropped = scaled % p
            if (dropped < 0) dropped + p else dropped
        }
    }

    /**
     * Function B: CSR (Compressed Sparse Row) Encoding
     * Compresses the integer array by omitting zero-states or baseline values.
     * Ideal for sparse cryptographic lattices or high-dimensional arrays where 
     * null padding occurs.
     * 
     * @param flattenedMatrix The 1D IntArray output from Modulus Dropping.
     * @param numRows The number of original vectors containing `n_dimensions`.
     * @param nDimensions Standard 1024.
     * @return A CSRBundle containing the three dense 1D arrays defining a sparse matrix.
     */
    fun encodeCSR(flattenedMatrix: IntArray, numRows: Int, nDimensions: Int): CSRBundle {
        val values = mutableListOf<Int>()
        val colIndices = mutableListOf<Int>()
        val rowPointers = IntArray(numRows + 1)

        rowPointers[0] = 0
        var nonZeroCount = 0

        for (row in 0 until numRows) {
            for (col in 0 until nDimensions) {
                val index = (row * nDimensions) + col
                val value = flattenedMatrix[index]

                // Assuming 0 is our sparse baseline
                if (value != 0) {
                    values.add(value)
                    colIndices.add(col)
                    nonZeroCount++
                }
            }
            // Pointer to where the next row starts in the 'values' array
            rowPointers[row + 1] = nonZeroCount
        }

        return CSRBundle(
            values = values.toIntArray(),
            colIndices = colIndices.toIntArray(),
            rowPointers = rowPointers
        )
    }

    /**
     * Utility method: Reconstructs the Modulus-Dropped Dense Matrix from the CSR format.
     */
    fun decodeCSR(csr: CSRBundle, numRows: Int, nDimensions: Int): IntArray {
        val reconstructed = IntArray(numRows * nDimensions) { 0 }
        
        for (row in 0 until numRows) {
            val startIdx = csr.rowPointers[row]
            val endIdx = csr.rowPointers[row + 1]
            
            for (i in startIdx until endIdx) {
                val col = csr.colIndices[i]
                val value = csr.values[i]
                
                // Map back into the dense 1D flat space
                reconstructed[(row * nDimensions) + col] = value
            }
        }
        
        return reconstructed
    }
}

/**
 * Data class representing a Compressed Sparse Row (CSR) matrix.
 * In a production App, this class is serialized to JSON/Base64 and injected via ExifInterface.
 */
data class CSRBundle(
    val values: IntArray,       // The actual significant integers
    val colIndices: IntArray,   // The column (dimension) each value belongs to
    val rowPointers: IntArray   // Pointers mapping values to their respective vector row
) {
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (javaClass != other?.javaClass) return false
        other as CSRBundle
        if (!values.contentEquals(other.values)) return false
        if (!colIndices.contentEquals(other.colIndices)) return false
        if (!rowPointers.contentEquals(other.rowPointers)) return false
        return true
    }

    override fun hashCode(): Int {
        var result = values.contentHashCode()
        result = 31 * result + colIndices.contentHashCode()
        result = 31 * result + rowPointers.contentHashCode()
        return result
    }
}
