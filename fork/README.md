# Syncthing-Fork fork base

GuardSync chooses **fork patching Syncthing-Fork (MPL-2.0 case)**.

- Upstream: `https://github.com/researchxxl/syncthing-android` (Syncthing-Fork, Android, Java, **MPL-2.0**, package `com.github.catfriend1.syncthingandroid`; formerly `Catfriend1/syncthing-android`, which 404s; F-Droid `Refactor4Green/syncthing-android-fdroid`). Core `syncthing/syncthing`.
- **Not cloned/built/verified here**: no JDK + Android SDK + Android Studio installed copy found; will not silently install. See `docs/ANDROID_FORK.md`.
- Existing Syncthing-Fork files remain **MPL-2.0**; GuardSync new files GPL-3.0; combined honestly; nothing relicensed; no upstream secrets.
- Patches target Syncthing-Fork's local Syncthing REST API + config + UI; nothing secret to community servers.
