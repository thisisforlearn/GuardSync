# GuardSync

**GuardSync** is a hardened **pairing + encrypted-secret layer** for syncing between a phone and a
desktop **without trusting the transport**. It is a **standalone Android app** (`com.guardsync`,
Kotlin) plus a **Rust security core** and a **Windows-first desktop CLI** (`guardsync-desktop`), with
an optional **Syncthing courier** that only ever carries sealed envelopes.

- **Author:** **Vaibhav** (legal name).
- **Project:** `GuardSync`.
- **License:** **GNU GPL v3, 29 June 2007** for new code - **Copyright (C) 2026 Vaibhav (GuardSync)** -
  `https://www.gnu.org/licenses/gpl-3.0.en.html`. See `LICENSE` (`GPL-3.0-only`).

---

## What it is

| Part | Language | What it does |
|------|----------|--------------|
| `src/` | Rust | Security core: **AES-256-GCM-SIV** AEAD, **Argon2id** KDF (explicit `scrypt` alternative, no silent fallback), **HKDF-SHA-512**, **SHA-512**, **Ed25519** signed pairing (`verify_strict`, small-order rejected), replay cache, 183-day rotation, revocation set, keystore `GSK1` blobs, transport fallback policy. `#![forbid(unsafe_code)]`. |
| `guardsync-android/` | Kotlin | The Android app: QR pairing (v1 random key, **v2 passphrase-derived** key), encrypted secret vault wrapped by **Android Keystore** (StrongBox preferred, honest `KeyInfo` reporting), local-only **Syncthing REST** bridge, `GST1` courier envelopes, replay guard, About/licenses screen. |
| `guardsync-desktop/` | Rust | Desktop CLI: `keygen`, `pair`, `verify`, `send`, `receive`, `safety`, `status`, `identity`, `receive-pairing`; sealed key files, persisted replay marks, OS advisory locks, terminal-safe output. |

### How pairing works

1. One device shows a QR; the other scans it. The payload contains only **public** routing facts
   (device id/name, identity/ephemeral public identifiers, nonce, timestamps).
2. The payload is sealed with AES-256. In **v2** the QR carries a random salt and both devices
   derive the same key from a **shared passphrase** (PBKDF2-HMAC-SHA256, 210 000 iterations,
   implemented in Kotlin so it is identical on every Android version).
3. The safety number is compared out-of-band. It is a fingerprint of the two identity keys, not a
   signature - a one-way QR cannot detect a MITM without a response step, and the UI says so.

### Cross-network transport (hardened courier)

Syncthing (already on both machines) solves crossing networks - discovery, NAT traversal, relays,
IPv6/IPv4, retries. GuardSync does **not** reimplement that: it stages **sealed** `GST1` envelopes in
a Syncthing folder and lets Syncthing move them. Relays and community servers never see our
plaintext (Syncthing's own device-ID/address metadata is a separate, documented caveat). See
`docs/TRANSPORT.md`.

**Honest limit:** the courier is implemented and unit-tested as a library, but it is **not yet
wired into the Android UI**, and the APK therefore does not request `INTERNET`. The direct
QUIC/TCP path is a typed fallback policy in `src/transport.rs`, **not implemented**. What works
end-to-end today is the Android pairing/vault UI and the desktop CLI.

---

## Status (honest)

- **Rust core:** compiles; **229 tests** (+1 doctest); `cargo fmt`, `cargo check`, `cargo clippy -- -D warnings` clean.
- **Desktop CLI:** **219 tests** (incl. GUI panel logic and QR interop); fmt/clippy clean; end-to-end CLI smoke test passed.
- **Android app:** builds with AGP 9 / Gradle 9.9.3 / JDK 25 on this machine; **332 unit tests, 0 failures, 3 skipped** (two hardware-keystore tests and one platform symlink test; Robolectric ships no `AndroidKeyStore` provider, so real Keystore stays unverified without a device); **lint passes with 0 errors** (warnings only); signed **release APK** produced (v2 + v3 signatures; key kept outside the repository).
- **Not installed on a physical device** - camera, real Android Keystore/StrongBox, and on-device behavior are **unverified**. No emulator was used.
- **Not a full Syncthing-Fork fork**, no Rust-JNI in the APK, no Android NDK build. The APK does not embed the Rust core.
- **Five audit rounds** with six non-overlapping reviewers each; findings and fixes are logged in
  `docs/AUDITS.md`. Remaining accepted backlog is listed there. This is not a proof of security.
- **No secrets committed** (keystore, passwords and API keys are git-ignored and live outside the repo).

---

## Build

Rust core:

```sh
cargo check
cargo clippy --all-targets -- -D warnings
cargo test
cargo fmt --all -- --check
```

Desktop CLI:

```sh
cargo test --manifest-path guardsync-desktop/Cargo.toml
cargo run --manifest-path guardsync-desktop/Cargo.toml -- --help
cargo run --manifest-path guardsync-desktop/Cargo.toml -- gui   # desktop GUI (QR pairing, courier, vault)
```

Android (Gradle wrapper is committed):

```sh
cd guardsync-android
./gradlew assembleDebug      # installable debug APK
./gradlew assembleRelease    # signed release; needs keystore.properties (git-ignored)
./gradlew testDebugUnitTest lint
```

`assembleRelease` **fails closed** without signing material. `guardsync-android/keystore.properties`
(git-ignored) points `storeFile` at a keystore **outside** the repository; the build refuses a
keystore inside it. Requires `JAVA_HOME` (JDK 17+) and the Android SDK (`ANDROID_HOME` /
`local.properties`).

CI: `.github/workflows/ci.yml` (Rust on Linux + Windows, Android lint/tests/debug APK, and a signed
release job with a throwaway key that also proves the fail-closed signing path).

---

## Publishing

### Official places where the code is available

1. **GitHub:** `https://github.com/thisisforlearn/GuardSync`
2. **GitLab:** `https://gitlab.com/neko-meow/GuardSync` *(note: the most updated one will be GitHub)*
3. **e-mail request** at the following e-mail (sorted by priority):
   - **a. nekomeowpurr@proton.me**
   - **b. nekosite@proton.me** (backup)

### Commit rules

The code can be committed by using the official project links above, **through:**

1. **GitHub.com**
2. **by e-mail**

**priority:** **a. nekomeowpurr@proton.me** | **b. nekosite@proton.me** (backup).
All commits on GitHub **credit `https://github.com/thisisforlearn`**. Commit author **Vaibhav**;
commit e-mail **nekomeowpurr@proton.me** (backup nekosite@proton.me).
If you want to give a suggestion for the project you can e-mail (**suggestion**).
**Never commit API keys / tokens / signing keys / passwords.**

### Author links

- **GitHub:** `https://github.com/thisisforlearn`
- **Hugging Face:** `https://huggingface.co/neko-i-am-a-cat`
- **GitLab:** `https://gitlab.com/neko-meow`

---

## Security model

Own layer aims to defeat: a malicious courier/relay (**our payloads are ciphertext only**), a passive or
active network attacker, MITM, replay (counter + cache + clock-skew bound), tampering (AEAD + AAD-bound
headers), a lost/stolen device (Keystore-wrapped secrets, revocation, rotation), wrong passwords,
truncated/oversized ciphertext, and clock skew. Secrets are never sent to community servers and
never written in clear.

**Honest metadata caveat:** Syncthing's own protocol (not GuardSync) sends the device ID and
address to community discovery servers over TLS, and relays see device IDs and connection
metadata. Payloads stay sealed. Self-hosted discovery/relay or disabling community servers removes
this; GuardSync cannot hide those fields and still use stock community discovery.

**Not defended:** a fully compromised endpoint OS/root, a malicious app with the same UID,
screen-readers/shoulder-surfing, coercion, availability/DoS, or a weak user passphrase. No guarantee
beyond honest reporting.

---

## Docs

- `docs/TRANSPORT.md` - hardened courier design and honest limits.
- `docs/DESKTOP_GUI.md` - desktop GUI + QR pairing build contract.
- `docs/AUDITS.md` - five-round audit log, fixes and accepted backlog.
- `docs/QUALITY.md` - the top-quality process.
- `docs/EDGE_CASES.md` - edge-case test matrix.
- `guardsync-android/README.md`, `guardsync-desktop/README.md` - component notes.

## Author

**Vaibhav** (legal name). GitHub `https://github.com/thisisforlearn`.
