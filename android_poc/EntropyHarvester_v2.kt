package com.datag.humanityproof

import android.content.Context
import android.hardware.Sensor
import android.hardware.SensorEvent
import android.hardware.SensorEventListener
import android.hardware.SensorManager

/**
 * Module 1: Ambient Sensor Fusion
 * Hooks into the Android SensorManager to sample high-frequency 
 * Accelerometer and Gyroscope data. This captures the micro-fluctuations
 * (human hand tremors) proving the device is actively held by a human in physical space.
 */
class EntropyHarvester(context: Context) : SensorEventListener {

    private val sensorManager = context.getSystemService(Context.SENSOR_SERVICE) as SensorManager
    private val accelerometer = sensorManager.getDefaultSensor(Sensor.TYPE_ACCELEROMETER)
    private val gyroscope = sensorManager.getDefaultSensor(Sensor.TYPE_GYROSCOPE)

    // Volatile arrays holding the absolute latest physical state
    @Volatile private var latestAccel: FloatArray = floatArrayOf(0f, 0f, 0f)
    @Volatile private var latestGyro: FloatArray = floatArrayOf(0f, 0f, 0f)

    /**
     * Call this exactly when the camera shutter opens.
     * Uses SENSOR_DELAY_FASTEST to capture micro-jitter.
     */
    fun startGathering() {
        accelerometer?.let {
            sensorManager.registerListener(this, it, SensorManager.SENSOR_DELAY_FASTEST)
        }
        gyroscope?.let {
            sensorManager.registerListener(this, it, SensorManager.SENSOR_DELAY_FASTEST)
        }
    }

    /**
     * Call this the moment the shutter closes to lock the state.
     */
    fun stopGathering() {
        sensorManager.unregisterListener(this)
    }

    override fun onSensorChanged(event: SensorEvent?) {
        event?.let {
            when (it.sensor.type) {
                Sensor.TYPE_ACCELEROMETER -> latestAccel = it.values.clone()
                Sensor.TYPE_GYROSCOPE -> latestGyro = it.values.clone()
            }
        }
    }

    override fun onAccuracyChanged(sensor: Sensor?, accuracy: Int) {
        // Not necessary for raw entropy gathering
    }

    /**
     * Fuses the high-frequency physical telemetry with mock RF signatures.
     */
    fun fuseAmbientFingerprint(): AmbientState {
        // In a production app, we would make async calls to WifiManager.startScan()
        // and BluetoothLeScanner.startScan(). For this PoC, we mock the results.
        val mockWifiList = scanMockWifiNetworks()
        val mockBleList = scanMockBleBeacons()

        return AmbientState(
            timestampMs = System.currentTimeMillis(),
            accelTremor = Triple(latestAccel[0], latestAccel[1], latestAccel[2]),
            gyroDrift = Triple(latestGyro[0], latestGyro[1], latestGyro[2]),
            wifiBssids = mockWifiList,
            bleBeacons = mockBleList
        )
    }

    private fun scanMockWifiNetworks(): List<String> {
        // Pretends to return Wi-Fi router BSSID MACs and RSSI strengths
        return listOf("34:12:F9:8A:23:44 (-45dBm)", "00:A0:C6:11:22:33 (-70dBm)")
    }

    private fun scanMockBleBeacons(): List<String> {
        // Pretends to return nearby Bluetooth Low Energy devices
        return listOf("BLE_DEVICE_F8:A1 (-90dBm)")
    }
}

/**
 * Data class representing the environmental lock at a specific millisecond.
 */
data class AmbientState(
    val timestampMs: Long,
    val accelTremor: Triple<Float, Float, Float>,
    val gyroDrift: Triple<Float, Float, Float>,
    val wifiBssids: List<String>,
    val bleBeacons: List<String>
)
