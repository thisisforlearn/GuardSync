# GuardSync Transport (hardened courier)

Status: design, implemented incrementally. Author: Vaibhav (legal name). License: GPL-3.0-only for
this document; see `LICENSE`.

## Goal

Desktop and phone must exchange data **across different networks** while GuardSync stays a
**standalone app** (no Syncthing-Fork fork, no copied Syncthing code).

We do that by letting the networking that already exists on the system do what it is good at -
reaching the other device - and putting **our own hardened envelope** on top so the courier never
sees plaintext.

## Architecture

```
GuardSync app                                    GuardSync app
  plaintext                                        plaintext
     |                                                ^
     v                                                |
 [GST1 envelope]  -- o pac ue ---->  [GST1 envelope]
   AES-256-GCM                        AES-256-GCM
   counter, time, nonce               auth + replay check
     |                                                ^
     v                                                |
  courier dir  <------ Syncthing syncs ciphertext ------ courier dir
                        (discovery, NAT traversal,
                         relays, IPv6/IPv4, retries)
```

- **Courier = Syncthing** (already installed on both devices). Syncthing solves crossing networks:
  discovery, NAT traversal, relays, IPv6/IPv4, retries. GuardSync does not reimplement that.
- **GuardSync seals before anything leaves the app.** Syncthing, relays and community servers only
  ever see sealed envelopes and opaque random file names - never the pairing secret, never
  plaintext, never a real file name.
- The app talks to the local Syncthing only through its loopback REST API
  (`com.guardsync.syncthing.SyncthingApi`), with the API key sent only in the `X-API-Key` header to
  literal loopback.

## Envelope format (`GST1`)

AEAD note: this courier envelope uses **AES-256-GCM** (Android JCA has no GCM-SIV provider).
The Rust core (`src/crypto.rs`) uses **AES-256-GCM-SIV** with an Argon2id-derived key for
pairing/keystore. Both are AES-256 AEADs; the GCM-SIV construction is only available on the Rust
side. This document describes the courier envelope, not the Rust pairing envelope.

| field        | size      | notes                                        |
|--------------|-----------|----------------------------------------------|
| magic        | 4         | ASCII `GST1`                                 |
| version      | 1         | `1`                                          |
| counter      | 8         | big-endian, monotonic per sender             |
| createdUnix  | 8         | big-endian, seconds                          |
| nonce        | 12        | fresh `SecureRandom` per message             |
| ciphertext   | variable  | AES-256-GCM ciphertext + 16-byte tag         |

- AAD = `magic || version || counter || createdUnix` - header fields cannot be tampered with.
- Max plaintext 1 MiB; envelopes are length-bounded and rejected fail-closed.
- `ReplayGuard` tracks per-sender counter + a bounded cache, with a clock-skew bound.
- Errors never contain key material or plaintext.

## Keys and pairing

1. Pairing via **offline QR** (`guardsync-pair:v1:` sealed payload): identity public keys, device
   id/name, nonce, expiry - no secret key material in the QR.
2. Both sides derive the pairing key; **safety number** is compared out-of-band (anti-MITM).
3. Secrets live locally: Android Keystore-wrapped on the phone (`SecretStore` in
   `noBackupFilesDir`); on the desktop a password-sealed `GSK1` file written 0600 via atomic
   replace (no OS keyring/DPAPI dependency). Never in `SharedPreferences`, never in logs, never in
   the QR text.
4. 6-month rotation + `RevocationSet`; replay protection (counter + cache + skew bound).

## Fallback chain

`Direct QUIC -> Direct TCP -> LAN -> IPv6 -> IPv4 -> self-hosted relay -> manual address ->
community discovery + relay (fallback)` (`src/transport.rs::fallback_chain`).

The Syncthing courier is one transport in this chain, not the only one. What is implemented
today: the Syncthing courier (`transport/`) and offline QR pairing. The direct QUIC/TCP path is
planned in `src/transport.rs` (a typed fallback list) but not implemented yet; do not assume it
exists. If Syncthing is absent, offline QR pairing still works.

## Privacy

- High-privacy mode: no community servers (`fallback_chain(high_privacy = true)`).
- Self-hosted discovery/relay supported.
- Community relays see ciphertext + metadata only. Syncthing's own protocol exposes device ID and
  address to community discovery (documented honestly in the README); GuardSync secrets are never
  sent there.

## Honest limits

- Syncthing's metadata (device IDs, addresses) is visible to discovery/relay servers; payloads are
  not.
- A fully compromised endpoint OS, or a relay that can drop/deny service, is out of scope.
- The courier adds latency (sync interval); it is not a real-time channel.
- This is not a replacement for Syncthing's own TLS/device pinning - it is an additional layer.

## Verification plan

- Unit tests: envelope roundtrip, tamper, wrong key, truncation, oversize, counter replay, skew.
- Queue tests: atomic write, consume, prune, path-traversal rejection.
- Integration smoke test: two courier directories + Syncthing folder simulation.
- No secrets in any test vector; no plaintext ever written to disk.
