# guardsync-android

Android app **GuardSync** (`com.guardsync`, Kotlin + Gradle + Android SDK 35, minSdk 24, Java 17).

- **QR pairing** (v1 random key, **v2 passphrase-derived** key with a salt in the QR).
- **Encrypted secret vault** wrapped by **Android Keystore** (StrongBox preferred, honest `KeyInfo`
  hardware reporting, name-bound AAD, v1/v2 legacy read + migration, locked-device hardening).
- **Local-only Syncthing REST bridge** (`SyncthingApi`, loopback only, pinned TLS, no redirects).
- **`GST1` courier envelopes** + authenticated replay guard (not yet wired into the UI).
- **About & licenses** screen with bundled GPL-3.0 and Apache-2.0 notices.

**Build (wrapper is committed):**

```sh
cd guardsync-android
./gradlew assembleDebug          # installable debug APK
./gradlew assembleRelease       # signed release; needs keystore.properties (git-ignored)
./gradlew testDebugUnitTest lint
```

`assembleRelease` fails closed without signing material; the keystore must live **outside** the
repository. Requires `JAVA_HOME` (JDK 17+) and the Android SDK (`ANDROID_HOME` or `local.properties`).

**Status:** 332 unit tests (0 failures, 3 honestly skipped: two hardware-keystore tests and one platform symlink test), lint passes with 0 errors, signed release APK produced. **Not installed on a physical device**: camera, real Keystore/StrongBox and on-device behavior are unverified. Not a full Syncthing-Fork fork; no Rust-JNI. GPL-3.0-only; Apache-2.0 third-party notices bundled.
