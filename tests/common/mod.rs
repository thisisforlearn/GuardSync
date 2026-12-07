//! Shared helpers for GuardSync integration tests.
//!
//! NOT a test target itself (lives in `tests/common/`). All secrets here are
//! synthetic, generated at runtime or clearly marked TEST-ONLY. Nothing real is
//! committed to the repo.
#![allow(dead_code)]

use guardsync::crypto::{Ephemeral, IdentityKey, b64e};
use guardsync::pairing::{PairingPayload, SignedPairing};
use guardsync::rotation::ROTATION_PERIOD_SECS;

/// Synthetic, clearly non-secret seal key used only in tests. NOT a real secret.
pub const TEST_SEAL_KEY: &[u8] = b"TEST-ONLY-not-a-real-pairing-secret-0123456789";

/// Synthetic, clearly non-secret password used only in tests. NOT a real secret.
pub const TEST_PASSWORD: &[u8] = b"TEST-ONLY-not-a-real-password";

/// Synthetic keystore name.
pub const TEST_NAME: &[u8] = b"TEST-ONLY-name";

/// Fixed epoch for deterministic time checks.
pub const NOW: i64 = 1_800_000_000;

/// Fresh Ed25519 identity from OS CSPRNG.
pub fn identity() -> IdentityKey {
    IdentityKey::generate().expect("identity generation must succeed on test host")
}

/// Fresh ephemeral X25519.
pub fn ephemeral() -> Ephemeral {
    Ephemeral::generate().expect("ephemeral generation must succeed on test host")
}

/// Build a well-formed payload for `id`, signed later.
pub fn make_payload(
    id: &IdentityKey,
    created_unix: i64,
    rotation_secs: i64,
    counter: u64,
) -> PairingPayload {
    let eph = ephemeral();
    PairingPayload::new(
        id,
        &eph.public,
        "SYNC-DEVICE-ID-TEST",
        "test phone",
        &guardsync::pairing::new_pairing_secret().expect("secret gen"),
        created_unix,
        rotation_secs,
        counter,
        None,
    )
    .expect("payload construction")
}

/// Build a signed payload with standard rotation at `created`, counter `counter`.
pub fn make_signed(id: &IdentityKey, created_unix: i64, counter: u64) -> SignedPairing {
    make_payload(id, created_unix, ROTATION_PERIOD_SECS, counter)
        .sign(id)
        .expect("signing")
}

/// Manually assemble a `PairingPayload` (all fields controlled) for adversarial tests.
#[allow(clippy::too_many_arguments)]
pub fn raw_payload(
    _id: &IdentityKey,
    created_unix: i64,
    expires_unix: i64,
    counter: u64,
    version: u8,
    nonce_b64: String,
    ephemeral_public_b64: String,
    identity_public_b64: String,
    pairing_secret: String,
    syncthing_device_id: String,
    device_name: String,
) -> PairingPayload {
    PairingPayload {
        version,
        pairing_secret: pairing_secret.into(),
        syncthing_device_id,
        device_name,
        identity_public_b64,
        ephemeral_public_b64,
        created_unix,
        expires_unix,
        nonce_b64,
        counter,
        syncthing_api_key_b64: None,
    }
}

/// Re-sign an arbitrary `PairingPayload` with `id` (attacker-controlled re-signing helper).
pub fn resign(id: &IdentityKey, payload: PairingPayload) -> SignedPairing {
    payload.sign(id).expect("re-signing")
}

/// Wrap an already-formed `payload_json` + signature into a `SignedPairing`.
pub fn wrap_raw_json(id: &IdentityKey, payload_json: String) -> SignedPairing {
    let sig = id.sign(payload_json.as_bytes());
    SignedPairing {
        payload_json: payload_json.into(),
        sig_b64: b64e(&sig),
        signer_public_b64: b64e(&id.public_bytes()),
    }
}

/// Seal `signed` with synthetic test seal key, fresh random salt, `pairing_id`.
pub fn seal(signed: &SignedPairing, pairing_id: &[u8]) -> String {
    let salt = guardsync::crypto::random_bytes::<16>().expect("rng");
    guardsync::pairing::seal_pairing(signed, TEST_SEAL_KEY, &salt, pairing_id).expect("seal")
}

/// Seal with explicit seal key + salt.
pub fn seal_with(
    signed: &SignedPairing,
    seal_key: &[u8],
    salt: [u8; 16],
    pairing_id: &[u8],
) -> String {
    guardsync::pairing::seal_pairing(signed, seal_key, &salt, pairing_id).expect("seal")
}

/// A canonical b64url 32-byte nonce for manual payloads.
pub fn canonical_nonce_b64() -> String {
    b64e(&[7u8; 32])
}
