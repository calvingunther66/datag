package com.datag.humanityproof

import android.content.Context
import android.net.Uri
import android.util.Log
import androidx.camera.core.CameraSelector
import androidx.camera.core.ImageCapture
import androidx.camera.core.ImageCaptureException
import androidx.camera.lifecycle.ProcessCameraProvider
import androidx.core.content.ContextCompat
import androidx.exifinterface.media.ExifInterface
import androidx.fragment.app.FragmentActivity
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import java.io.File
import java.security.MessageDigest

/**
 * Module 4: CameraX & ExifInterface Injection
 * Orchestrates the capture flow, hardware/ambient attestations,
 * lattice sealing, and EXIF metadata injection.
 */
class CameraCaptureService(
    private val activity: FragmentActivity,
    private val entropyHarvester: EntropyHarvester,
    private val attestationEngine: AttestationEngine
) {
    private var imageCapture: ImageCapture? = null

    fun startCamera() {
        val cameraProviderFuture = ProcessCameraProvider.getInstance(activity)

        cameraProviderFuture.addListener({
            val cameraProvider = cameraProviderFuture.get()
            imageCapture = ImageCapture.Builder().build()
            
            val cameraSelector = CameraSelector.DEFAULT_BACK_CAMERA

            try {
                cameraProvider.unbindAll()
                cameraProvider.bindToLifecycle(
                    activity, cameraSelector, imageCapture
                )
                // Start capturing human tremor entropy
                entropyHarvester.startListening()
            } catch(exc: Exception) {
                Log.e("CameraCapture", "Use case binding failed", exc)
            }
        }, ContextCompat.getMainExecutor(activity))
    }

    /**
     * Executes the full Proof of Humanity Notary pipeline on shutter click.
     */
    fun takePhotographAndSealProof() {
        val imageCapture = imageCapture ?: return
        
        // Prepare storage
        val photoFile = File(
            activity.externalMediaDirs.firstOrNull(),
            "HumanityProof_${System.currentTimeMillis()}.jpg"
        )
        val outputOptions = ImageCapture.OutputFileOptions.Builder(photoFile).build()

        imageCapture.takePicture(
            outputOptions,
            ContextCompat.getMainExecutor(activity),
            object : ImageCapture.OnImageSavedCallback {
                override fun onImageSaved(output: ImageCapture.OutputFileResults) {
                    // Image successfully written. Stop entropy harvester to lock the state.
                    entropyHarvester.stopListening()

                    // Launch the heavy cryptography pipeline
                    CoroutineScope(Dispatchers.IO).launch {
                        processPhotoCryptography(photoFile)
                    }
                }

                override fun onError(exc: ImageCaptureException) {
                    entropyHarvester.stopListening()
                    Log.e("CameraCapture", "Photo capture failed: ${exc.message}", exc)
                }
            }
        )
    }

    private suspend fun processPhotoCryptography(photoFile: File) {
        try {
            // STEP 1: Derive Genuine Image Hash
            val photoBytes = photoFile.readBytes()
            val imageHashHex = MessageDigest.getInstance("SHA-256")
                .digest(photoBytes).joinToString("") { "%02x".format(it) }

            // STEP 2: Harvest the locked ambient space
            val ambientState = entropyHarvester.captureAmbientFingerprint()

            // STEP 3: Request Google Play Integrity (Hardware Secure Boot verification)
            // We use the photo's hash as the verification nonce to cryptographically 
            // bind the photo pixels against the OS token.
            val playIntegrityToken = attestationEngine.getPlayIntegrityToken(nonceString = imageHashHex)

            // STEP 4: Build Genesis Ledger Block
            val ledger = ProvenanceLedger(
                originalImageHash = imageHashHex,
                ambientFingerprint = ambientState,
                playIntegrityToken = playIntegrityToken
            )

            // STEP 5: Seal into Compressed Ring-LWE Lattice Space
            val encoder = LatticeEncoder(nDimensions = 1024)
            val jsonLedger = ledger.exportLedgerJson()
            
            // Generate matrix using the Genesis Hash as deterministic seed
            val compressedBundle = encoder.encodeAndSeal(jsonLedger, ledger.genesisSeedHashBytes)
            
            // Generate valid JSON representation of EXIF tag
            val exifPayloadJson = """
                {
                    "proof_of_humanity": "v1",
                    "genesis_hash": "${ledger.genesisSeedHashBytes.joinToString("") { "%02x".format(it) }}",
                    "lattice_dimensions": ${compressedBundle.dimensions},
                    "sparse_b64": "${compressedBundle.compressedBase64}"
                }
            """.trimIndent()

            // STEP 6: EXIF Metadata Injection
            injectLatticeIntoExif(photoFile, exifPayloadJson)
            
            Log.i("ProofOfHumanity", "Photo sealed successfully! File path: ${photoFile.absolutePath}")
            
        } catch (e: Exception) {
            Log.e("ProofOfHumanity", "Cryptobinding Failed", e)
        }
    }

    private fun injectLatticeIntoExif(imageFile: File, payloadStr: String) {
        // We use AndroidX ExifInterface which supports reading/writing JPEGs safely
        val exif = ExifInterface(imageFile.absolutePath)
        
        // UserComment or ImageDescription are historically standard fields for huge metadata blobs
        exif.setAttribute(ExifInterface.TAG_USER_COMMENT, payloadStr)
        exif.saveAttributes()
    }
}
