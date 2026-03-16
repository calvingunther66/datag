package com.datag.humanityproof

import android.content.Context
import android.hardware.Sensor
import android.hardware.SensorEvent
import android.hardware.SensorEventListener
import android.hardware.SensorManager
import android.net.wifi.WifiManager
import kotlinx.coroutines.delay

/**
 * Module 1: Android Sensor Fusion
 * Captures real-time physical (Accelerometer/Gyroscope) and RF (Wi-Fi/BLE) entropy 
 * to prove physical space and hand-tremor liveness at the moment of capture.
 */
class EntropyHarvester(private val context: Context) : SensorEventListener {

    private val sensorManager = context.getSystemService(Context.SENSOR_SERVICE) as SensorManager
    private val accelerometer = sensorManager.getDefaultSensor(Sensor.TYPE_ACCELEROMETER)
    private val gyroscope = sensorManager.getDefaultSensor(Sensor.TYPE_GYROSCOPE)
    
    private val wifiManager = context.applicationContext.getSystemService(Context.WIFI_SERVICE) as WifiManager?

    // Volatile states to hold the latest micro-fluctuations
    private var lastAccel: FloatArray = floatArrayOf(0f, 0f, 0f)
    private var lastGyro: FloatArray = floatArrayOf(0f, 0f, 0f)

    fun startListening() {
        sensorManager.registerListener(this, accelerometer, SensorManager.SENSOR_DELAY_FASTEST)
        sensorManager.registerListener(this, gyroscope, SensorManager.SENSOR_DELAY_FASTEST)
    }

    fun stopListening() {
        sensorManager.unregisterListener(this)
    }

    override fun onSensorChanged(event: SensorEvent?) {
        event?.let {
            when (it.sensor.type) {
                Sensor.TYPE_ACCELEROMETER -> lastAccel = it.values.clone()
                Sensor.TYPE_GYROSCOPE -> lastGyro = it.values.clone()
            }
        }
    }

    override fun onAccuracyChanged(sensor: Sensor?, accuracy: Int) {
        // Not needed for entropy gathering
    }

    /**
     * Executes a rapid environment scan to lock the Ambient Fingerprint.
     */
    suspend fun captureAmbientFingerprint(): AmbientFingerprint {
        // Wait briefly to ensure sensors have gathered micro-tremor data
        delay(50L) 
        
        // 1. Gather Physics Telemetry (Hand Tremor)
        val accelTremorZ = lastAccel[2] // Close to 9.81m/s^2 if held upright
        val gyroDriftX = lastGyro[0]
        
        // 2. Gather RF Environment
        // Note: For a true app, verify ACCESS_FINE_LOCATION permissions before calling.
        // We simulate the output structure of a WifiManager scan here to prevent
        // strict permission crashing in this PoC.
        val mockBssids = if (wifiManager?.isWifiEnabled == true) {
            listOf("00:14:22:01:23:45", "00:26:BB:07:08:09")
        } else {
            listOf("MOCK_MAC_1", "MOCK_MAC_2")
        }

        return AmbientFingerprint(
            accelZ = accelTremorZ,
            gyroX = gyroDriftX,
            wifiBssids = mockBssids,
            timestampMs = System.currentTimeMillis()
        )
    }
}

data class AmbientFingerprint(
    val accelZ: Float,
    val gyroX: Float,
    val wifiBssids: List<String>,
    val timestampMs: Long
)
