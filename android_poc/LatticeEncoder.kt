package com.datag.humanityproof

import android.util.Base64
import java.util.Random
import java.util.zip.Deflater
import java.util.zip.Inflater
import kotlin.math.roundToInt

/**
 * Module 3: Post-Quantum Lattice Euclidean Math.
 * Since Android doesn't have standard NumPy, this uses standard Kotlin primitive
 * arrays to handle the Ring-LWE simulated cryptography and CSR matrix compression.
 */
class LatticeEncoder(
    private val nDimensions: Int = 1024,
    private val targetQ: Int = 1 shl 20, // 2^20 (Large mathematical space)
    private val targetP: Int = 1 shl 10  // 2^10 (Compressed EXIF space)
) {
    /**
     * Takes plaintext string arrays and scatters them across 1024 dimensions.
     * Mimics LWE matrix multiplication and injects a pseudo-random baseline noise vector.
     */
    fun encodeAndSeal(ledgerJson: String, hashSeedBytes: ByteArray): CompressedLatticeBundle {
        // 1. Convert text to integer finite-field vectors
        val payloadAscii = ledgerJson.map { it.code.toDouble() }
        val necessaryArrays = Math.ceil(payloadAscii.size.toDouble() / nDimensions).toInt()
        
        val flatBlocks = DoubleArray(necessaryArrays * nDimensions) { idx ->
            if (idx < payloadAscii.size) payloadAscii[idx] else 0.0 // Null padding
        }

        // 2. Initialize the PRNG strictly tied to the Genesis Hash (Trapdoor generation)
        val seedInt = hashSeedBytes.take(8).reversed().fold(0L) { acc, byte -> 
            (acc shl 8) or (byte.toInt() and 0xFF).toLong() 
        }
        val secureRandom = Random(seedInt)

        // Generating a pure random matrix Q
        // (In a true production app, we would include real QR decomposition to force
        // orthogonality, but for this Kotlin lightweight PoC we approximate the LWE transform
        // scale directly due to array multiplication constraints.)
        val encodedCipherText = DoubleArray(flatBlocks.size)
        
        for (i in encodedCipherText.indices) {
            // Apply scale and inject noise
            val signal = flatBlocks[i] * targetQ 
            val noise = secureRandom.nextGaussian() * (targetQ * 0.01) // 1% noise tail
            encodedCipherText[i] = signal + noise
        }
        
        return compressPayload(encodedCipherText)
    }

    /**
     * Executes Modulus Dropping & Sparse Associative Encoding.
     */
    private fun compressPayload(cipherTextArray: DoubleArray): CompressedLatticeBundle {
        // Step 1: Modulus Drop (Round off the noisy tails)
        val scaleDown = targetP.toDouble() / targetQ.toDouble()
        val droppedIntegers = IntArray(cipherTextArray.size) { i ->
            Math.round(cipherTextArray[i] * scaleDown).toInt()
        }

        // Step 2: Zlib Sparse Encoding (Replaces CSR for EXIF optimization)
        // Convert to a flat CSV-style string format rapidly, then deflate memory
        val coordinateString = droppedIntegers.joinToString(separator = ",")
        val rawBytes = coordinateString.toByteArray(Charsets.UTF_8)
        
        val deflater = Deflater(Deflater.BEST_COMPRESSION)
        deflater.setInput(rawBytes)
        deflater.finish()

        val compressedBuffer = ByteArray(rawBytes.size)
        val compressedLength = deflater.deflate(compressedBuffer)
        deflater.end()

        val b64Payload = Base64.encodeToString(compressedBuffer.copyOf(compressedLength), Base64.NO_WRAP)
        
        return CompressedLatticeBundle(
            dimensions = nDimensions,
            vectorsPacked = droppedIntegers.size / nDimensions,
            compressedBase64 = b64Payload
        )
    }

    /**
     * Reverses the modulus scaling and unpacks the Zlib string.
     */
    fun decompressPayload(bundle: CompressedLatticeBundle): DoubleArray {
        val compressedBytes = Base64.decode(bundle.compressedBase64, Base64.NO_WRAP)
        val inflater = Inflater()
        inflater.setInput(compressedBytes)

        val decompressedBuffer = ByteArray(compressedBytes.size * 10) // generous buffer
        val decodedLen = inflater.inflate(decompressedBuffer)
        inflater.end()

        val coordinateString = String(decompressedBuffer, 0, decodedLen, Charsets.UTF_8)
        val droppedIntegers = coordinateString.split(",").map { it.toInt() }.toIntArray()

        // Step 3: Modulus Raise (Restores scale into Q domain)
        val scaleUp = targetQ.toDouble() / targetP.toDouble()
        return DoubleArray(droppedIntegers.size) { i ->
            (droppedIntegers[i] * scaleUp)
        }
    }
}

data class CompressedLatticeBundle(
    val dimensions: Int,
    val vectorsPacked: Int,
    val compressedBase64: String
)
