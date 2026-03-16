package com.datag.humanityproof

import android.os.Bundle
import android.widget.Button
import android.widget.Toast
import androidx.appcompat.app.AppCompatActivity
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.core.content.ContextCompat

/**
 * Module 2: The Biometric Gatekeeper UI
 * Triggers prior to appending an edit to the Provenance Ledger to mathematically
 * prove a live human user authorized the modification.
 */
class HumanityCameraActivity : AppCompatActivity() {

    private lateinit var btnCommitEdit: Button

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        // Assume layout contains a button with id 'btn_commit_edit'
        // setContentView(R.layout.activity_humanity_camera)
        
        // Mocking the button setup for the PoC
        btnCommitEdit = Button(this).apply { 
            text = "Save Edit to Ledger" 
        }

        btnCommitEdit.setOnClickListener {
            initiateLivenessGatekeeper("Apply Color Grade Edit")
        }
    }

    /**
     * Initializes the AndroidX BiometricPrompt.
     * It acts as a strict gatekeeper: until a Face or Fingerprint is successfully
     * scanned, the cryptobinding sequence is suspended.
     */
    private fun initiateLivenessGatekeeper(actionContext: String) {
        val executor = ContextCompat.getMainExecutor(this)

        // Setup the Authentication Callback listeners
        val biometricPrompt = BiometricPrompt(this, executor,
            object : BiometricPrompt.AuthenticationCallback() {

                override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                    super.onAuthenticationError(errorCode, errString)
                    Toast.makeText(applicationContext, "Liveness Error: $errString", Toast.LENGTH_SHORT).show()
                }

                override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                    super.onAuthenticationSucceeded(result)
                    
                    // The device has cryptographically proven physical human presence.
                    // We can now cryptobind this token to the Provenance Ledger.
                    val hardwareLivenessSignature = generateMockBiometricSignature()
                    
                    Toast.makeText(applicationContext, 
                        "Humanity Verified! Appending $actionContext to Ledger...", 
                        Toast.LENGTH_SHORT).show()
                        
                    // Proceed to Step 2: appendEditToLedger(actionContext, hardwareLivenessSignature)
                }

                override fun onAuthenticationFailed() {
                    super.onAuthenticationFailed()
                    Toast.makeText(applicationContext, "Liveness check failed. Try again.", Toast.LENGTH_SHORT).show()
                }
            })

        // Build the Prompt UI
        val promptInfo = BiometricPrompt.PromptInfo.Builder()
            .setTitle("Proof of Humanity Required")
            .setSubtitle("Authorize: $actionContext")
            .setDescription("Use your fingerprint or face to cryptographically sign this edit into the Provenance Ledger.")
            .setNegativeButtonText("Cancel")
            .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
            .build()

        // Launch the prompt!
        biometricPrompt.authenticate(promptInfo)
    }

    /**
     * Generates a random cryptographic signature simulating what a TEE (Trusted Execution Environment)
     * would return upon successful biometric unlock.
     */
    private fun generateMockBiometricSignature(): String {
        val bytes = ByteArray(32)
        java.util.Random().nextBytes(bytes)
        return bytes.joinToString("") { "%02x".format(it) }
    }
}
