# GuardSync Audit Log

Author: Vaibhav (legal name). License: GPL-3.0-only (see `LICENSE`).

Method: each round used **six non-overlapping, read-only reviewers** with deliberately adversarial
prompts (no praise, severity-rated findings, concrete scenarios required). Fix work was assigned
to separate agents with strict file ownership, then the whole tree was rebuilt and re-tested before
the next round. No finding is claimed fixed unless a build/test proves it.

## Round 1

Reviewers: crypto/envelope, Android security, Kotlin performance, Rust core + desktop CLI, test
quality, build/release/supply chain.

| Area | Result |
|------|--------|
| Rust core + desktop | 11 MEDIUM, ~19 LOW |
| Build/release | 4 HIGH (fail-open signing, signing material inside the repo tree, no Gradle wrapper, no CI), many MEDIUM |
| Kotlin performance | 1 HIGH (`drain()` materialized the whole queue), several MEDIUM |
| Android security | 2 MEDIUM, 13 LOW |
| Crypto/envelope | 3 MEDIUM, LOWs incl. the ambiguous KDF input |
| Test quality | 2 HIGH (a KDF-ambiguity test that could not fail; no executable coverage of the Keystore wrap path), many MEDIUM/LOW |

## Round 2

Re-checked the fixes (present != correct) and hunted regressions.

- Keystore: 2 MEDIUM races (key-generation TOCTOU, delete-vs-encrypt), LOWs (v1 unbound forever, null/empty AAD collision, writer/parser surrogate asymmetry).
- Transport: replay snapshot unauthenticated; `consume()` deleted before the caller durably handled bytes.
- QR: 0 HIGH/MEDIUM after fixes; LOWs (clock rollback re-arm, mutable pairing id, pre-trim bound, max-age seeding).
- Build: fixes verified; CI correctness, dependency verification and README staleness logged.
- Rust: `cargo fmt` failure, KDF ambiguity confirmed, missing KATs, weak tests.
- Crypto: all round-1 fixes verified; no auth bypass.

## Round 3

- QR crypto: no HIGH/MEDIUM; only LOW/API-contract items.
- Transport: six fixes verified; 2 MEDIUM (unauthenticated snapshot, two-phase consume) + LOWs.
- Keystore: locking verified correct; 1 HIGH versioning issue (v2 AAD changed in place) fixed with a real v3 format and legacy v2/v1 read + migration; 2 MEDIUM cross-process items; LOWs.
- UI/scanner: major fixes verified; 3 MEDIUM (cancel poisoned the replay cache, camera size not negotiated, no shared-key path for scanning), LOWs.
- Rust core/CLI: 1 HIGH (pairing replay state in the peer-writable inbox), 12 MEDIUM, LOWs.
- Tests/build: Rust fmt/clippy/tests independently re-verified; Android 244 tests / 0 failures at that point; APK contents and wrapper checksum verified.

## Round 4

- Keystore: 1 MEDIUM (historical v2 AAD generations unreadable) - fixed with read-only legacy candidates + migration.
- Transport: 4 MEDIUM (I/O misclassified as permanent, snapshot rollback across restart, processing-lease clock skew, guard-vs-ack ordering) + LOWs.
- QR/UI: **1 HIGH - cross-device pairing was impossible** (the QR key existed only in the sender's memory) - fixed with v2 passphrase-derived pairing (deterministic PBKDF2-HMAC-SHA256 implemented in Kotlin, salt carried in the QR); plus 6 MEDIUM (self-checksum safety number, cache-clearing on cancel, zero clock tolerance, unused max-age, uncaught background exceptions, no camera preview) + LOWs.
- Rust core: 3 MEDIUM (Argon2 working memory not zeroized, KDF amplification DoS, device-ID revocation fail-open) + LOWs.
- Desktop: 6 MEDIUM (replay state silently re-created, lock-file symlink truncation, stale replay sidecar, never-matching safety number, seal-out mark ordering, poison files) + LOWs.
- Build/docs: MEDIUMs (keyring claims, transport claims, missing app icon, incomplete notices, untested release variant).

## Round 5 (final adversarial pass)

- **Crypto:** could not break the AEAD/KDF/replay/AAD/bounds/parser/oracle properties (differential + property harness, exhaustive Unicode roundtrip). No HIGH/MEDIUM; 4 LOW.
- **Android runtime:** no HIGH/MEDIUM; 8 LOW lifecycle/disposal items.
- **Rust/desktop:** 0 Critical, 0 High, 3 MEDIUM (fast password verifier in persisted state, unauthenticated replay state, courier sidecar rollback), 8 LOW.
- **Test integrity:** counts verified (329 Android / 229 Rust core / 78 desktop at that time); no ignored tests and no false assertions. One MEDIUM: the hardware-Keystore tests can never execute here and their message implied device coverage - corrected to say real Keystore stays unverified.
- **Ship readiness:** no secrets; the only blocker class was the uncommitted tree (shipped at the end).
- **Pairing end-to-end:** Android<->Android pairing verified feasible in code (same PBKDF2 key, matching AAD, valid payload). **Android<->desktop pairing is NOT interoperable** (different wire formats, KDF and AEAD; no Rust-JNI) - documented, not hidden.

## Outcome

Across five rounds: **no CRITICAL finding survived**, and every HIGH/MEDIUM was either fixed and
re-validated or explicitly documented as a limit. Residual LOW items are recorded below rather
than silently dropped.

Final verified state (see `README.md` for live numbers): Android builds with lint at 0 errors and a
signed release APK; Rust core and desktop CLI pass with clippy `-D warnings` and fmt clean.

## Backlog / honest limits (accepted, documented)

- **Android <-> desktop pairing interop** is future work: it needs one shared wire format and either
  a Rust-JNI bridge (Android NDK) or a Kotlin port of the pairing protocol. Per-platform pairing
  (Android<->Android, desktop<->desktop) works.
- **No physical Android device** was available: camera, real Android Keystore/StrongBox and on-device
  behavior are unverified. Robolectric cannot provide `AndroidKeyStore`; those tests are visible
  skips, not coverage.
- Cross-process exclusion and the API 24-25 `Os.rename` path cannot be executed in JVM tests.
- Persisted replay state is authenticated but a full-directory rollback (identity + state together)
  cannot be detected without external monotonic storage; key directories must stay out of
  backups/sync.
- The Syncthing courier is a tested library but is not wired into the Android UI; the APK requests
  no `INTERNET` permission. The direct QUIC/TCP transport is a typed policy, not implemented.
- scrypt working memory, Polyval key material and the HKDF PRK cannot be zeroized through their
  upstream APIs (documented in code).
- Passphrase strength is the user's responsibility (length policy only; PBKDF2 cannot fix a weak
  passphrase).
- One one-off failure of the `beginConsume` concurrency test was observed twice in full-suite runs. The exact root cause was not proven, but `beginConsume` now verifies post-rename ownership (the source must be gone and the processing file present, otherwise the caller loses the race), and three consecutive full-suite runs passed afterwards. Recorded honestly rather than declared root-caused.
