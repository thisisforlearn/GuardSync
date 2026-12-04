plugins {
    id("com.android.application")
    kotlin("android")
}

android {
    namespace = "com.guardsync"
    compileSdk = 35

    defaultConfig {
        applicationId = "com.guardsync"
        minSdk = 24
        targetSdk = 35
        versionCode = 1
        versionName = "0.1.0"
    }

    buildTypes {
        release {
            isMinifyEnabled = false
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    kotlinOptions { jvmTarget = "17" }
}

kotlin { jvmToolchain(17) }
