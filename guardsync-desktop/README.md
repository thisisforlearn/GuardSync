# guardsync-desktop

Windows-first desktop CLI. Shares the `guardsync` Rust core.

- **Crypto:** AES-256-GCM-SIV, Argon2id (explicit `scrypt` alternative), HKDF-SHA-512, Ed25519
  signed pairing, replay cache, rotation, revocation.
- **Storage:** the pairing secret is kept in a password-sealed `GSK1` file written with 0600
  permissions via atomic replace - **no OS keyring / DPAPI dependency**. The password comes from a
  file, stdin, `GUARDSYNC_PASSWORD`, or a no-echo terminal prompt - never argv.
- **Commands:** `keygen`, `pair`, `verify`, `send`, `receive`, `safety`, `status`, `identity`,
  `receive-pairing` (see `--help`).
- **Behaviour:** nothing secret is sent to community servers; sealed envelopes only; terminal output
  is escaped by default (`--raw` for message bytes); no secret is printed or logged.

```sh
cargo test --manifest-path guardsync-desktop/Cargo.toml
cargo run  --manifest-path guardsync-desktop/Cargo.toml -- --help
```

**Status:** builds and passes 219 tests on Windows; clippy/fmt clean. Includes the desktop GUI
(`guardsync-desktop gui`) with QR pairing interoperable with the Android app's v2 QR payload.
The Android app is a separate deliverable. GPL-3.0-only.
