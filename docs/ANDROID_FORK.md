# Android fork + APK (honest status)

Target: **fork `researchxxl/syncthing-android` (Syncthing-Fork, MPL-2.0, Java)** + add GuardSync `guardsync-android`.

**Not built here.** No `java`/JDK, no Android SDK, no Android Studio installed copy on PATH/usual dirs, no `adb`, no Gradle found. (User said Android Studio was downloaded; not located.) **We will not silently install anything to C:/D: root.**

Unblock by EITHER:
- provide Android Studio install path / SDK path; OR
- grant permission to install JDK + Android SDK **inside `D:\passoerd-makes\GuardSync\.tools`** after testing fallbacks + valid reason; keep clean; nothing committed; `JAVA_HOME`/`ANDROID_HOME` set for build only.

Build (once toolchain present):

```sh
# clone fork as base, apply guardsync patches, add guardsync-android module
./gradlew :guardsync-android:assembleRelease
```

- Android Keystore/hardware wrapping; app-private storage; no secrets in clear; no backup of secrets unless encrypted; QR scan; safety number; local-first.
- Signing key read from `keystore.properties`/env; **never committed**; `.gitignore`.
- `.gitignore` ignores `*.apk`, `*.jks`, `*.keystore`, `local.properties`, `*.env`.
- No APK claimed until actually built + verified.
