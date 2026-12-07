import java.util.Properties

plugins {
    id("com.android.application")
}

// Release signing material is NEVER committed: keystore.properties + *.jks are git-ignored.
val keystorePropertiesFile = rootProject.file("keystore.properties")
val keystoreProperties = Properties().apply {
    if (keystorePropertiesFile.exists()) {
        keystorePropertiesFile.inputStream().use { load(it) }
    }
}
val releaseSigningKeys = listOf("storeFile", "storePassword", "keyAlias", "keyPassword")
fun releaseProp(key: String): String? = keystoreProperties.getProperty(key)?.trim()
val releaseStoreFile: File? = releaseProp("storeFile")?.let { rootProject.file(it) }
val hasReleaseSigning = keystorePropertiesFile.exists() &&
    releaseStoreFile?.isFile == true &&
    releaseSigningKeys.all { !releaseProp(it).isNullOrBlank() }

android {
    namespace = "com.guardsync"
    compileSdk = 35

    defaultConfig {
        applicationId = "com.guardsync"
        minSdk = 24
        targetSdk = 35
        versionCode = 2
        versionName = "0.2.0"
    }

    signingConfigs {
        create("release") {
            if (hasReleaseSigning) {
                // Deferred: never throw at configuration time (debug/test must still work).
                storeFile = releaseStoreFile
                storePassword = releaseProp("storePassword")
                keyAlias = releaseProp("keyAlias")
                keyPassword = releaseProp("keyPassword")
                enableV3Signing = true
                enableV4Signing = true
            }
        }
    }

    buildTypes {
        debug {
            applicationIdSuffix = ".debug"
            versionNameSuffix = "-debug"
        }
        release {
            isMinifyEnabled = true
            isShrinkResources = true
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro",
            )
            if (hasReleaseSigning) signingConfig = signingConfigs.findByName("release")
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    // Do not embed build-environment/VCS metadata in the APK.
    dependenciesInfo {
        includeInApk = false
        includeInBundle = false
    }

    lint {
        abortOnError = true
        checkReleaseBuilds = true
    }

    testOptions {
        unitTests.isIncludeAndroidResources = true
    }
}

kotlin {
    compilerOptions {
        jvmTarget.set(org.jetbrains.kotlin.gradle.dsl.JvmTarget.JVM_17)
    }
}

// Fail closed: never emit an unsigned release APK/AAB silently.
gradle.taskGraph.whenReady {
    val wantsReleaseArtifact = allTasks.any {
        it.name == "packageRelease" || it.name == "packageReleaseBundle"
    }
    if (wantsReleaseArtifact && !hasReleaseSigning) {
        throw GradleException(
            "Release signing material missing or keystore not found (keystore.properties); " +
                "refusing to build an unsigned release artifact.",
        )
    }
    val store = releaseStoreFile
    if (wantsReleaseArtifact && store != null) {
        val rootPath = rootDir.canonicalFile.toPath()
        if (store.canonicalFile.toPath().startsWith(rootPath)) {
            throw GradleException("Refusing to sign with a keystore inside the repository: $store")
        }
    }
}

dependencies {
    // Offline QR decoding (Apache-2.0, pure Java, no Play Services).
    implementation("com.google.zxing:core:3.5.3")

    testImplementation("junit:junit:4.13.2")
    testImplementation("org.robolectric:robolectric:4.18.1")
    testImplementation("androidx.test:core:1.6.1")
}
