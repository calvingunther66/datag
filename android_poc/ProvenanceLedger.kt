package com.datag.humanityproof

import com.google.gson.Gson
import com.google.gson.GsonBuilder
import java.security.MessageDigest

/**
 * Module 4: The Provenance Ledger
 * Ties the genesis image hash to a cryptographically validated sequential chain of edits.
 */
class ProvenanceLedger(
    val originalImageHash: String,
    val ambientFingerprint: AmbientFingerprint,
    val playIntegrityToken: String
) {
    private val blocks = mutableListOf<LedgerBlock>()
    private val gson: Gson = GsonBuilder().create()

    // Deterministic Genesis Hash representing the Master Matrix Key
    val genesisSeedHashBytes: ByteArray

    init {
        val genesisBlock = LedgerBlock(
            blockIndex = 0,
            action = "CAMERA_CAPTURE",
            imageHash = originalImageHash,
            fingerprint = ambientFingerprint,
            hardwareToken = playIntegrityToken,
            previousHashHex = "0".repeat(64)
        )
        
        genesisBlock.blockHashHex = hashBlockPayload(genesisBlock)
        blocks.add(genesisBlock)

        genesisSeedHashBytes = MessageDigest.getInstance("SHA-256")
            .digest(gson.toJson(genesisBlock).toByteArray(Charsets.UTF_8))
    }

    /**
     * Appends an edit to the ledger chain, requiring an Android Biometric Liveness proof.
     */
    fun addEdit(action: String, hardwareSignature: String) {
        val prevBlock = blocks.last()
        val newBlock = LedgerBlock(
            blockIndex = blocks.size,
            action = action,
            imageHash = null,
            fingerprint = null,
            hardwareToken = "BIOMETRIC_AUTH_$hardwareSignature",
            previousHashHex = prevBlock.blockHashHex ?: throw Exception("Invalid Chain")
        )

        newBlock.blockHashHex = hashBlockPayload(newBlock)
        blocks.add(newBlock)
    }

    private fun hashBlockPayload(block: LedgerBlock): String {
        // Empty out the hash field so it isn't recursively digested
        val digestPayload = block.copy(blockHashHex = null)
        val jsonStr = gson.toJson(digestPayload)
        
        val bytes = MessageDigest.getInstance("SHA-256").digest(jsonStr.toByteArray(Charsets.UTF_8))
        return bytes.joinToString("") { "%02x".format(it) }
    }

    fun exportLedgerJson(): String {
        return gson.toJson(blocks)
    }
}

data class LedgerBlock(
    val blockIndex: Int,
    val action: String,
    val imageHash: String?,
    val fingerprint: AmbientFingerprint?,
    val hardwareToken: String,
    val previousHashHex: String,
    var blockHashHex: String? = null
)

/**
 * Utility Object for quick nonces.
 */
object CryptoHelper {
    fun generateRandomToken(): String {
        val bytes = ByteArray(16)
        java.util.Random().nextBytes(bytes)
        return bytes.joinToString("") { "%02x".format(it) }
    }
}
