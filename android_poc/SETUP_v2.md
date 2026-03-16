# Proof of Humanity: Android Project Configuration

To properly build the Android Proof of Humanity app, you need to configure your App-level `build.gradle.kts` and your `AndroidManifest.xml` to include the required dependencies and hardware permissions.

## 1. app/build.gradle.kts (App Level)

Place these dependencies inside the `dependencies { ... }` block of your app's `build.gradle.kts`.

```kotlin
dependencies {
    // ---------------------------------------------------------
    // CORE ANDROIDX & UI
    // ---------------------------------------------------------
    implementation("androidx.core:core-ktx:1.12.0")
    implementation("androidx.appcompat:appcompat:1.6.1")
    implementation("com.google.android.material:material:1.11.0")

    // ---------------------------------------------------------
    // MODULE 1: SENSOR FUSION & COROUTINES
    // ---------------------------------------------------------
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.7.3")

    // ---------------------------------------------------------
    // MODULE 2: BIOMETRICS & ATTESTATION
    // ---------------------------------------------------------
    // AndroidX Biometric API for human presence verification
    implementation("androidx.biometric:biometric:1.2.0-alpha05")
    
    // Google Play Integrity API for hardware and OS verification
    implementation("com.google.android.play:integrity:1.3.0")

    // ---------------------------------------------------------
    // MODULE 4: CAMERAX & EXIF
    // ---------------------------------------------------------
    val camerax_version = "1.3.1"
    implementation("androidx.camera:camera-core:${camerax_version}")
    implementation("androidx.camera:camera-camera2:${camerax_version}")
    implementation("androidx.camera:camera-lifecycle:${camerax_version}")
    implementation("androidx.camera:camera-view:${camerax_version}")
    
    // ExifInterface to inject our Lattice structure into JPG headers
    implementation("androidx.exifinterface:exifinterface:1.3.7")
}
```

## 2. AndroidManifest.xml Configurations

Place these `<uses-permission>` tags just above the `<application>` tag in your `src/main/AndroidManifest.xml`.

```xml
<manifest xmlns:android="http://schemas.android.com/apk/res/android"
    package="com.datag.humanityproof">

    <!-- 1. CAMERA PERMISSIONS -->
    <uses-feature android:name="android.hardware.camera.any" android:required="true" />
    <uses-permission android:name="android.permission.CAMERA" />

    <!-- 2. BIOMETRIC PERMISSIONS -->
    <!-- Required to use the AndroidX BiometricPrompt for Human Liveness -->
    <uses-permission android:name="android.permission.USE_BIOMETRIC" />

    <!-- 3. SENSOR & AMBIENT FINGERPRINT PERMISSIONS -->
    <!-- High-frequency accelerometer and gyroscope require HIGH_SAMPLING_RATE_SENSORS -->
    <uses-permission android:name="android.permission.HIGH_SAMPLING_RATE_SENSORS" />
    
    <!-- Wi-Fi API access to gather BSSID MACs -->
    <uses-permission android:name="android.permission.ACCESS_WIFI_STATE" />
    
    <!-- BLE beacon scanning requires Location and Bluetooth permissions -->
    <uses-permission android:name="android.permission.ACCESS_COARSE_LOCATION" />
    <uses-permission android:name="android.permission.ACCESS_FINE_LOCATION" />
    <uses-permission android:name="android.permission.BLUETOOTH_SCAN" android:usesPermissionFlags="neverForLocation" />

    <!-- 4. NETWORK ACCESS -->
    <!-- Required to fetch the Google Play Integrity API token -->
    <uses-permission android:name="android.permission.INTERNET" />
    <uses-permission android:name="android.permission.ACCESS_NETWORK_STATE" />

    <application>
        ...
    </application>
</manifest>
```
