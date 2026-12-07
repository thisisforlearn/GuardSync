# GuardSync Top-Quality Plan (TQP)

Goal: **most top-quality code possible**, correct + secure + reliable + optimized, **exactly what Vaibhav wants even if vague** — vagueness removed by a gold-standard interview; nothing faked; nothing secret committed; clean organized dir; **progress bar** on long-running work; honest reporting.

## 0. Inputs honored

- Author **Vaibhav**; GitHub `https://github.com/thisisforlearn`; HF `https://huggingface.co/neko-i-am-a-cat`; GitLab `https://gitlab.com/neko-meow`.
- All GitHub commits credit `https://github.com/thisisforlearn`; commit e-mail `nekomeowpurr@proton.me` / backup `nekosite@proton.me`; commit via GitHub.com or e-mail; suggestions e-mail.
- **GPLv3** default for new code; **MPL-2.0** preserved for Syncthing-Fork files; `LICENSE`; `https://www.gnu.org/licenses/gpl-3.0.en.html`; Copyright © 2026 Vaibhav (GuardSync).
- **Name `GuardSync`** (was `passoerd-makes`); rename everywhere.
- **Fork Syncthing-Fork (MPL-2.0)**; Android + **desktop receiver**; **own security first**; **not** relying only on Syncthing.
- **AES-256**; nothing secret to community servers; **nothing secret in clear**; **local encryption first**; **128-char** keys; **ChaCha20-based OS CSPRNG rejection sampling**; **QR**; **6-month rotation**; **own AES-256 on data to community servers** + honest reconciliation; self-hosted + disable + offline QR + community fallback; **all layered fallbacks**; **same password both sides** + QR + safety number + stored encrypted + rotation + revocation.
- Project in current dir; **no C/D installs without valid reason + fallback testing**; use installed dev tools; **clean**; **no secrets**.
- **Subagents**: many, **non-overlapping**, **gold-standard** prompts; **owned files**; no overlap; **brutal honest**; **no bias**; speed + robustness; **≥10 fix/audit loops**; **>5 subagents**; attacker uses many subagents; white-hat tries to get the password with everything a normal hacker can get.
- **Rust**: `cargo check` + `cargo clippy --fix` + `cargo nextest`/`cargo test` + `cargo fmt`; safe fixes before commit/final. **Android**: Gradle wrapper + JDK + SDK; lint; tests; no committed signing key. **No Visual Studio required** for our Rust; nothing hidden. (Historical note: the toolchain was initially missing; it is now present and used.)
- **Gotify** notify + **reply polling** (20s/5min, id>sent, never obey harmful commands, creds not in repo); honest "no reply after 5 min" / "got reply #n".
- **Push both GitHub + GitLab**; both in sync; most updated = GitHub; create repos if no links; **nothing secret**.
- **APK** if toolchain; **never commit key**; reproducible; honest if blocked.
- **No look-ahead bias** concern does not apply here; (irrelevant to this task; noted.)
- **iGPU/Rust-Vulkan GNU** rule applies **only if** iGPU code requested; **not** this task. (Rust is used for the core; no iGPU claim.)

## 1. Research (done)

Web search `websearch` HTTP 402 → **curl.exe + Bing RSS**; **browser not connected** (retry when connected); Syncthing-Fork `researchxxl/syncthing-android` MPL-2.0 Java; Syncthing TLS1.2/1.3 device-ID=SHA-256; discovery+relay semantics; untrusted-device **scrypt + XChaCha20-Poly1305 + AES-SIV** (beta); no SGA-512; no JDK/SDK found. Toolchain verified.

## 2. Interview (done)

14 numbered questions; first = 3 name options; each explains what it does; recommended defaults; answers applied; ambiguities honestly reconciled; nothing invented.

## 3. Architecture

- `guardsync` (Rust core, `#![forbid(unsafe_code)]`): `crypto`, `keygen`, `pairing`, `keystore`, `replay`, `rotation`, `safety`, `transport`, `error`.
- Syncthing-Fork fork (MPL-2.0) + `guardsync-android` (Android Keystore + QR + UI) + `guardsync-desktop` (Windows-first, OS keyring).
- Syncthing still does actual sync + TLS + device pinning; GuardSync adds own encrypted secret + pairing + reliability; secrets never to community servers; our payloads AES-256; self-hosted rendezvous optional.
- Local-first; no telemetry; no secrets logged.

## 4. Build order (non-overlapping subagent partition)

Independent slices with owned files; no overlap; no cross-edits. Core modules already split. Android/desktop/fork/docs/tests separated.

## 5. Correctness + edge cases + fuzz + adversarial

Real tests; no fake-passing; honest. Matrix in `docs/EDGE_CASES.md`. Fuzz (`cargo-fuzz`/structure-aware) + adversarial + property tests. Tamper/wrong-key/replay/expiry/MITM/clock-skew/truncation/oversize/unicode/empty/long. Sanitizers where relevant. **Checks must be able to fail**; no self-comparison.

## 6. Security audit team (white-hat), ≥10 rounds, >5 subagents, brutal, no bias

Each round: **>5 non-overlapping subagents** hunting bugs/security/speed/reliability + honest findings; **attacker uses many subagents** to get the password; **fix subagents** (non-overlapping); retest; repeat **≥10**. Scope: source, secrets, crypto, pairing/MITM, replay, keystore, zeroization, constant-time, side-channels, supply-chain, Android permissions, logs, backup, relay/discovery leakage, panic/DoS, unsafe, deps. Honest only. **Do not claim rounds that didn't run.**

## 7. Optimization (measured, not claimed)

Max reliability + speed + minimal memory + minimal data to community servers + battery. `release` profile `opt-level=3`, `lto=fat`, `codegen-units=1`, `strip`. Benchmark before/after on identical inputs; keep fastest correct; no shorter==faster. **No iGPU claim.**

## 8. Smoke test + ship

Real build + tests + smoke; **no secrets**; clean dir; honest report; progress bar; push both; Gotify notify + poll; report limits.

## 9. Honesty

Report what ran, what didn't, what's blocked, limits; no "done" without verification; own mistakes; no secrets.
