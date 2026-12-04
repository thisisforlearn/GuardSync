# guardsync-android

Android app **GuardSync** (`com.guardsync`, Kotlin + Gradle + Android SDK 35, minSdk 24, Java 17). 

**Built APK:** `gradle assembleDebug` `BUILD SUCCESSFUL` -> `app/build/outputs/apk/debug/app-debug.apk`; `gradle test` `BUILD SUCCESSFUL`. Not committed (`*.apk`); not installed on a device; no secrets; no signing key.

Target addition: **Syncthing-Fork (MPL-2.0) fork**; this is a minimal **GuardSync** app + own AES-256/secret layer scaffold; **not** a verified full Syncthing-Fork build; no Rust-JNI; no Android NDK. Android Keystore wrapping + QR + safety number intended; no secrets in clear; no community-server secrets. GPLv3 new code; combined MPL-2.0.

Build: `JAVA_HOME=D:\andrio-thing\jbr ANDROID_HOME=D:\andrido-thing-sdk gradle -p guardsync-android assembleDebug`. `local.properties` ignored. No `gradlew`; use installed Gradle.
