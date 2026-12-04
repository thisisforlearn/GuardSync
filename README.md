# GuardSync

**GuardSync** adds an **own strong encrypted-secret + easy desktop<->phone pairing layer** on top of
**Syncthing-Fork** (Android; `https://github.com/researchxxl/syncthing-android`) + **Syncthing** (`https://syncthing.net/`).
Make connecting a **desktop** and a **phone** easy and usable **from anywhere in the world**, with **your own security first** - not just Syncthing's.

- **Author:** **Vaibhav** (legal name).
- **Project:** `GuardSync`.
- **License:** **GNU GPL v3, 29 June 2007** for new code - **Copyright (C) 2026 Vaibhav (GuardSync)** -
  `https://www.gnu.org/licenses/gpl-3.0.en.html`. See `LICENSE`.
  In a **Syncthing-Fork fork**, existing Syncthing-Fork files stay **MPL-2.0**; new GuardSync files are **GPL-3.0-only**;
  MPL-2.0 is GPLv3-compatible but not relicensable. (Combined-license reality stated honestly, not hidden.)

---

## What it is

A **GPLv3 addition** to Syncthing-Fork. Syncthing-Fork itself is **MPL-2.0 Java**; we patch it in a fork and add GuardSync.
We are **not** just relying on Syncthing's security; we add **our own first**:

- **AES-256** encryption (**AES-256-GCM-SIV**, AEAD, nonce-misuse-resistant).
- KDF **Argon2id**; **scrypt** available explicitly (**no silent scrypt fallback**); **HKDF-SHA-512**; **SHA-512** where a hash is needed (a hash is **not** encryption).
- **Ed25519 `verify_strict`** signatures; rejects small-order keys; **X25519** + `was_contributory` + HKDF key agreement.
- **No invented custom cipher.** **No fake "SGA-512."** The task's "SGA-512" wording is **unresolved**; no standard SGA-512 cipher was found in research; the interview chose **AES-256**. A **512-bit** construction would only be added on explicit confirmation, still on top of vetted primitives.
- **128-character** pairing secrets; **ChaCha20-based OS CSPRNG rejection sampling to eliminate bias**; generated **at pairing via QR scan**; honest entropy 256 (output 768).
- **6-month key rotation** + `RevocationSet`.
- **Signed pairing** + **safety-number** anti-MITM + **replay protection** (nonce + monotonic counter + bounded cache + clock-skew bound; `ReplayCache`; `open_pairing_verified`); no secret `Debug`.
- **Locally-encrypted secret at rest** (`GSK1` blob, AES-256 + Argon2id); on Android wrapped with **Android Keystore / hardware**; on desktop **OS keyring / DPAPI**; **never** in clear; **constant-time** AEAD; **memory zeroization**; `#![forbid(unsafe_code)]`.
- **Nothing secret** (pairing secret / encrypted secret / password) is sent **in clear to any community server**; **our added payloads are AES-256-encrypted before transmission**.

### Easy connection from anywhere

Layered **fallbacks** + reliability: **Direct QUIC -> Direct TCP -> LAN -> IPv6 -> IPv4 -> self-hosted relay -> manual address -> community discovery + relay (fallback)**, plus **offline QR pairing**, **reconnect + capped exponential backoff**, **offline queue**, **duplicate suppression**, **integrity re-check**, **safe resume**.
Self-hosted discovery/relay + **high-privacy mode** (no community servers) supported.

### Honest limits (not hidden)

- **Syncthing's own protocol** sends **device ID + address** to **community discovery** servers (TLS to the server, **not** end-to-end) and exposes **device IDs** to **relays**; payloads stay encrypted. We **cannot** AES-256-encrypt those fields *and* keep stock community discovery working; we **don't claim otherwise**. Self-hosted/disabled community servers remove it; secrets are never sent there.
- Stock community servers require no GuardSync change; nothing secret is added to them.
- **Syncthing untrusted-device** mode is **beta** in Syncthing; we layer GuardSync on top regardless.

---

## Status (honest)

- **GuardSync Rust security core**: real, compiling, `#![forbid(unsafe_code)]`, **36 tests passing**, `clippy` clean, `cargo fmt`, `cargo check`. **AES-256 + AEAD + Argon2id + SHA-512 + Ed25519 + X25519 + replay + revocation + rotation + keystore + transport**.
- **Android app + APK**: a real **Kotlin + Gradle app `com.guardsync`** (`guardsync-android/`) **built**: `gradle assembleDebug` `BUILD SUCCESSFUL`; **`app-debug.apk` (~846 KB)** at `guardsync-android/app/build/outputs/apk/debug/app-debug.apk`, copied to `dist/GuardSync-debug.apk`. `gradle test` `BUILD SUCCESSFUL`. Toolchain: JDK 25 `D:\andrio-thing\jbr`, SDK `D:\andrido-thing-sdk`, `adb`, Gradle 9.9.3 `D:\andriod-thing-gre`, Android Studio `D:\andrio-thing`. `JAVA_HOME`/`ANDROID_HOME` set. **APK is not committed** (`*.apk` ignored); **not installed on a device**; no secrets; no signing key. **NOT a full Syncthing-Fork MPL-2.0 fork**; Syncthing-Fork integration + Rust-JNI + Syncthing core not built; **no Android NDK**.
- **Desktop receiver**: starts **Windows**; shares the same GuardSync core; **not yet built** (no `guardsync-desktop` package yet).
- **Security audit team**: designed for **>=10 rounds, >5 non-overlapping brutal white-hat subagents + fix subagents, no bias**. See `docs/QUALITY.md`. (This README will not claim 10 rounds until they actually ran. Round 1 ran with 6 subagents; findings applied; not 10.)
- **No secrets committed.**

---

## Quality plan (top-quality)

See `docs/QUALITY.md`. Summary: research -> interview -> threat model -> design -> **many non-overlapping subagents** (gold-standard prompts, owned files, no overlap) -> real builds + tests + edge-case/fuzz/adversarial -> **>=10 brutal audit/fix loops with >5 subagents** -> smoke test -> **honest** report -> no secrets -> clean dir -> push both repos + notify. Optimization = measured, not claimed.

## Build

Rust core:

```sh
cargo check
cargo clippy --fix --allow-dirty --allow-staged
cargo test
cargo fmt
```

( `cargo nextest run` if `cargo-nextest` is installed; it is not guaranteed. )

Android (fork; needs JDK + Android SDK + Gradle wrapper; **not verified here**; no `gradlew` yet):

```sh
# open the Syncthing-Fork fork in Android Studio, or (once toolchain present + wrapper added):
# ./gradlew :guardsync-android:assembleRelease
# signing key read from local keystore.properties / env; NEVER committed
```

Desktop receiver (Windows-first): shares `guardsync` core; not a package yet.

## Publishing

Push **both** sources; **most updated = GitHub**.

### Official places where the code is available

1. **GitHub:** `https://github.com/thisisforlearn/GuardSync`
2. **GitLab:** `https://gitlab.com/neko-meow/GuardSync` *(note: most updated one will be GitHub)*
3. **e-mail request** (sorted by priority):
   - **a. nekomeowpurr@proton.me**
   - **b. nekosite@proton.me** (backup)

### Commit rules

The code can be committed by using the official project links above, **through:**

1. **GitHub.com**
2. **by e-mail**

**priority:** **a. nekomeowpurr@proton.me** | **b. nekosite@proton.me** (backup).
All commits on GitHub **credit `https://github.com/thisisforlearn`.**
Commit author **Vaibhav**; commit e-mail **nekomeowpurr@proton.me** (backup nekosite@proton.me).
If you want to give a suggestion for the project you can e-mail (**suggestion**).
**Never commit API keys / tokens / signing keys / passwords.**

### Author links

- **GitHub:** `https://github.com/thisisforlearn`
- **Hugging Face:** `https://huggingface.co/neko-i-am-a-cat`
- **GitLab:** `https://gitlab.com/neko-meow`

---

## Threat model

Own layer aims to defeat **malicious community server (no secret leakage; metadata noted)**, **passive + active network attacker**, **MITM**, **replay**, **tampering**, **lost/stolen device** (keys encrypted + Keystore + revocation + rotation), **wrong password**, **corrupted/truncated ciphertext**, **clock skew**, **offline**, etc. Syncthing adds TLS + device-ID pinning. **Not** defended: a fully compromised endpoint OS/root, screen-reader, shoulder-surfing, coercion, availability. No guarantee beyond honest reporting.

## Author

**Vaibhav** (legal name). GitHub `https://github.com/thisisforlearn`.
