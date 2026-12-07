# Android: standalone app, fork notes and APK status

Project decision (interview): **standalone GuardSync app**, package `com.guardsync`, not a build of
Syncthing-Fork. The app talks to a locally running Syncthing only through its loopback REST API
(`SyncthingApi`) - no Syncthing-Fork source is copied or bundled.

## The `fork/` directory

A local clone of `researchxxl/syncthing-android` (Syncthing-Fork, MPL-2.0, Java) may exist at
`fork/syncthing-android` for reference. It is **git-ignored and never committed** from this project
(a nested upstream clone is not a deliverable). If it is ever used, it must be pinned to a recorded
commit and its MPL-2.0 files kept under MPL-2.0 - they cannot be relicensed as GPL.

## Toolchain used

- JDK: Android Studio's JBR (JDK 25) via `JAVA_HOME`
- Android SDK: `ANDROID_HOME` (platform 35, build-tools 36.0.0, adb)
- Gradle: the committed wrapper (`guardsync-android/gradlew`, 9.9.3, SHA-256 pinned)
- AGP 9.0.0, compileSdk/targetSdk 35, minSdk 24

## Build

```sh
cd guardsync-android
./gradlew assembleDebug
./gradlew assembleRelease    # signed; keystore outside the repo, see keystore.properties
./gradlew testDebugUnitTest lint
```

Signing material is read from `guardsync-android/keystore.properties` (git-ignored). The build
**fails closed** if it is missing and refuses a keystore inside the repository. `*.apk`, `*.jks`,
`*.keystore`, `local.properties`, `keystore.properties` are never committed.

## Status

Built and unit-tested; signed release APK produced. **Not installed on a physical device** -
camera, real Android Keystore/StrongBox and on-device behavior remain unverified. No APK is
committed to git.
