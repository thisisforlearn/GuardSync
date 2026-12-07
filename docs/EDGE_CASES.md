# GuardSync edge-case matrix (tested; no faking)

Crypto / keygen / pairing / keystore / replay / transport. Real tests where feasible; honest about not-yet-covered.

## Secret / keygen
- 128-char length; unambiguous base64url alphabet; rejection-sampled unbiased; no trivial repeat; CSPRNG not seeded predictably; no secret in logs/errors; zeroize; not in clear storage; not sent to community servers; not in committed files.
- pairing secret 128-char; wrong password rejected; rotated/revoked rejected; expired rejected.

## Password / KDF
- empty; very long; unicode; NUL; wrong password; salt random 16; Argon2id params; scrypt fallback; domain separation; no reuse across contexts.

## Ciphertext / AEAD (AES-256-GCM-SIV)
- tampered byte; truncated; extended/oversized; wrong key; wrong AAD; wrong name; wrong pairing_id; nonce random; version unsupported; malformed b64; invalid lengths; no panic on attacker input; tag verified before use; auth failure = no plaintext.

## Signature
- forged signer; signer/payload mismatch; tampered payload; wrong key; malleability; version.

## Replay / ordering
- duplicate id; stale/lower counter; equal counter; reorder; skew (>bound); bounded cache eviction; per-sender isolation; integer edges.

## Pairing
- MITM; safety-number mismatch; replay sealed blob; wrong pairing secret; wrong pairing id; expired; version; both-ends; QR malformed; offline QR; concurrent pairing; duplicate; `SignedPairing` field swap.

## Transport / reliability (POLICY ONLY - src/transport.rs is a typed fallback list, no networking is implemented; the Syncthing courier is the only network transport and direct QUIC/TCP is NOT implemented)
- fallback chain order; high-privacy drop community; backoff arithmetic; serde roundtrip. (LAN/WAN/IPv6/NAT/relay-down/discovery-down/captive-portal/safe-resume/offline-queue/duplicate-suppression are not implemented and not tested.)

## Syncthing interaction
- device ID; API key local-only encrypted; never to community; untrusted-device beta honest; folder ID note; no reliance only on Syncthing.

## Platform (Android app and desktop CLI built + unit-tested; on-device runtime still unverified)
- Android Keystore locked; hardware; backup/restore; app kill; device lost; revocation; keystore unavailable fallback; locale; low-end; battery; permissions; notification; screen-off; doze.

## Fuzz / adversarial
- fuzz sealed/blob/JSON; property roundtrips; attacker-subagent scenarios.

## Not covered (honest)
- Android runtime on a physical device, camera, hardware Keystore/StrongBox, Syncthing live sync, community server behavior in practice: require a device; not claimed.
