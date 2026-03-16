# Proof of Humanity & Provenance: Android Setup Guide

To successfully run this architectural PoC in your Android Studio project, you must configure your `app/build.gradle.kts` file with the following dependencies.

## 1. Add Dependencies `build.gradle.kts` (App Level)

```kotlin
plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
}

android {
    namespace = "com.datag.humanityproof"
    compileSdk = 34

    defaultConfig {
        applicationId = "com.datag.humanityproof"
        minSdk = 26 // Required for certain Biometric and CameraX features
        targetSdk = 34
        versionCode = 1
        versionName = "1.0"
    }
    
    buildFeatures {
        viewBinding = true
    }
}

dependencies {
    // Core AndroidX
    implementation("androidx.core:core-ktx:1.12.0")
    implementation("androidx.appcompat:appcompat:1.6.1")
    implementation("com.google.android.material:material:1.11.0")

    // 1. Google Play Integrity API (Hardware Attestation)
    // Required to request device integrity tokens
    implementation("com.google.android.play:integrity:1.3.0")

    // 2. AndroidX Biometric (Liveness & Edit Authorization)
    // Required for BiometricPrompt (Fingerprint/Face Unlock)
    implementation("androidx.biometric:biometric:1.2.0-alpha05")

    // 3. CameraX (Image Capture & EXIF Injection)
    // Required for the camera preview and capturing images
    val camerax_version = "1.3.1"
    implementation("androidx.camera:camera-core:${camerax_version}")
    implementation("androidx.camera:camera-camera2:${camerax_version}")
    implementation("androidx.camera:camera-lifecycle:${camerax_version}")
    implementation("androidx.camera:camera-view:${camerax_version}")
    
    // 4. ExifInterface (Metadata Injection)
    // Required to write the Lattice String into the JPEG headers
    implementation("androidx.exifinterface:exifinterface:1.3.7")

    // 5. Coroutines & JSON (For Serialization)
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.7.3")
    implementation("com.google.code.gson:gson:2.10.1")
}
```

## 2. Add Required Permissions to `AndroidManifest.xml`

You must declare permissions for the camera, sensors, and network scanning.

```xml
<manifest xmlns:android="http://schemas.android.com/apk/res/android">
    
    <!-- Camera Permissions -->
    <uses-feature android:name="android.hardware.camera.any" />
    <uses-permission android:name="android.permission.CAMERA" />
    
    <!-- Biometric Permissions -->
    <uses-permission android:name="android.permission.USE_BIOMETRIC" />

    <!-- Ambient RF Permissions -->
    <uses-permission android:name="android.permission.ACCESS_WIFI_STATE" />
    <uses-permission android:name="android.permission.ACCESS_FINE_LOCATION" /> <!-- Required for BLE/Wifi scanning -->
    <uses-permission android:name="android.permission.BLUETOOTH_SCAN" android:usesPermissionFlags="neverForLocation" />
    <uses-permission android:name="android.permission.INTERNET" /> <!-- For Play Integrity API network calls -->

    <application>
        ...
    </application>
</manifest>
```

## 3. Project Structure
In your `src/main/java/com/datag/humanityproof/` folder, place the generated Kotlin files.
