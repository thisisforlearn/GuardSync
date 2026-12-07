//! Revocation: `RevocationSet` + enforcement in `open_pairing_verified`.
//! Fail-closed. Revoked signer key blocks; revoked syncthing device blocks;
//! revoking unrelated keys/devices does not; `open_pairing` (unverified) is
//! unaffected; replay isn't consumed by revocation-blocked attempts.

use guardsync::crypto::b64e;
use guardsync::error::Error;
use guardsync::pairing::{
    PairingPayload, RevocationSet, open_pairing, open_pairing_verified, seal_pairing,
};
use guardsync::replay::ReplayCache;

mod common;

const NOW: i64 = common::NOW;

struct Fixture {
    sealed: String,
    pid: [u8; 32],
    signer: [u8; 32],
    device: String,
}

fn fixture() -> Fixture {
    let id = common::identity();
    let device = "SYNC-DEVICE-ID-TEST".to_string();
    let created = NOW;
    // build a signed payload with a known syncthing device id
    let eph = common::ephemeral();
    let payload = guardsync::pairing::PairingPayload::new(
        &id,
        &eph.public,
        &device,
        "name",
        &guardsync::pairing::new_pairing_secret().unwrap(),
        created,
        guardsync::rotation::ROTATION_PERIOD_SECS,
        1,
        None,
    )
    .unwrap();
    let signed = payload.sign(&id).unwrap();
    let pid = [0x42u8; 32];
    let salt = [0x24u8; 16];
    let sealed = seal_pairing(&signed, common::TEST_SEAL_KEY, &salt, &pid).unwrap();
    Fixture {
        sealed,
        pid,
        signer: id.public_bytes(),
        device,
    }
}

#[test]
fn revocation_set_basic_api() {
    let mut r = RevocationSet::default();
    let key = [0xABu8; 32];
    assert!(!r.is_revoked_key(&key));
    assert!(!r.is_revoked_device("dev"));
    r.revoke_key(key);
    assert!(r.is_revoked_key(&key));
    assert!(!r.is_revoked_key(&[0xACu8; 32]));
    assert!(r.revoke_device("  dev ")); // valid shape; stored normalized
    assert!(r.is_revoked_device("dev"));
    assert!(r.is_revoked_device("DEV")); // case-insensitive match
    assert!(r.is_revoked_device(" dev ")); // trimmed match
    assert!(r.is_revoked_device("")); // non-normalizable => fail closed
    assert!(!r.is_revoked_device("other"));
    // invalid shapes are refused instead of stored (control chars, empty, punctuation)
    assert!(!r.revoke_device(""));
    assert!(!r.revoke_device("de\u{1b}v")); // interior control char is invalid
    assert!(!r.revoke_device("dev/1"));
    // clone
    let r2 = r.clone();
    assert!(r2.is_revoked_key(&key));
    assert!(r2.is_revoked_device("dev"));
    // revoking again idempotent
    r.revoke_key(key);
    assert!(r.revoke_device("DEV"));
    assert!(r.is_revoked_key(&key));
}

#[test]
fn revoked_signer_key_blocks_open_pairing_verified() {
    let f = fixture();
    let mut revoked = RevocationSet::default();
    revoked.revoke_key(f.signer);
    let mut replay = ReplayCache::new(100, 1_000_000);
    assert!(matches!(
        open_pairing_verified(
            &f.sealed,
            common::TEST_SEAL_KEY,
            &f.pid,
            NOW,
            &revoked,
            &mut replay
        ),
        Err(Error::Revoked)
    ));
}

#[test]
fn revoked_device_blocks_open_pairing_verified() {
    let f = fixture();
    let mut revoked = RevocationSet::default();
    revoked.revoke_device(&f.device);
    let mut replay = ReplayCache::new(100, 1_000_000);
    assert!(matches!(
        open_pairing_verified(
            &f.sealed,
            common::TEST_SEAL_KEY,
            &f.pid,
            NOW,
            &revoked,
            &mut replay
        ),
        Err(Error::Revoked)
    ));
}

#[test]
fn revoking_unrelated_key_or_device_does_not_block() {
    let f = fixture();
    let mut revoked = RevocationSet::default();
    revoked.revoke_key([0x99u8; 32]);
    revoked.revoke_device("SOME-OTHER-DEVICE");
    revoked.revoke_device("");
    let mut replay = ReplayCache::new(100, 1_000_000);
    assert!(
        open_pairing_verified(
            &f.sealed,
            common::TEST_SEAL_KEY,
            &f.pid,
            NOW,
            &revoked,
            &mut replay
        )
        .is_ok()
    );
}

#[test]
fn empty_revocation_set_allows() {
    let f = fixture();
    let revoked = RevocationSet::default();
    let mut replay = ReplayCache::new(100, 1_000_000);
    assert!(
        open_pairing_verified(
            &f.sealed,
            common::TEST_SEAL_KEY,
            &f.pid,
            NOW,
            &revoked,
            &mut replay
        )
        .is_ok()
    );
}

#[test]
fn revocation_applies_after_successful_open() {
    // revocation checked inside open_pairing_verified after cryptographic verify; revoked blocks.
    let f = fixture();
    // sanity: open_pairing (no revocation) succeeds
    assert!(open_pairing(&f.sealed, common::TEST_SEAL_KEY, &f.pid, NOW).is_ok());
    // but verified + revoked fails
    let mut revoked = RevocationSet::default();
    revoked.revoke_key(f.signer);
    let mut replay = ReplayCache::new(100, 1_000_000);
    assert!(matches!(
        open_pairing_verified(
            &f.sealed,
            common::TEST_SEAL_KEY,
            &f.pid,
            NOW,
            &revoked,
            &mut replay
        ),
        Err(Error::Revoked)
    ));
}

#[test]
fn revocation_blocked_attempt_does_not_record_replay() {
    let f = fixture();
    let mut revoked = RevocationSet::default();
    revoked.revoke_key(f.signer);
    let mut replay = ReplayCache::new(100, 1_000_000);
    // blocked by revocation...
    assert!(matches!(
        open_pairing_verified(
            &f.sealed,
            common::TEST_SEAL_KEY,
            &f.pid,
            NOW,
            &revoked,
            &mut replay
        ),
        Err(Error::Revoked)
    ));
    // ...and replay wasn't consumed: now with empty revocation on same cache it succeeds
    let revoked_empty = RevocationSet::default();
    assert!(
        open_pairing_verified(
            &f.sealed,
            common::TEST_SEAL_KEY,
            &f.pid,
            NOW,
            &revoked_empty,
            &mut replay
        )
        .is_ok()
    );
}

#[test]
fn non_normalizable_device_id_is_revoked_fail_closed() {
    let revoked = RevocationSet::default();
    assert!(revoked.is_revoked_device(""));
    assert!(revoked.is_revoked_device("bad\u{1b}id"));
    assert!(revoked.is_revoked_device(&"x".repeat(200)));
    assert!(!revoked.is_revoked_device("SYNC-DEVICE-ID"));

    // A payload carrying an invalid device id can no longer even be constructed: the
    // constructor validates the normalized device-id shape and fails closed. The direct
    // `is_revoked_device` assertions above keep the revocation predicate fail-closed too.
    let id = common::identity();
    let eph = common::ephemeral();
    let secret = "a".repeat(guardsync::keygen::SECRET_LEN);
    let built = PairingPayload::new(
        &id,
        &eph.public,
        "",
        "name",
        &secret,
        NOW,
        guardsync::rotation::ROTATION_PERIOD_SECS,
        1,
        None,
    );
    assert!(matches!(built, Err(Error::Malformed)));
}

#[test]
fn revoked_key_b64_decoded_matching() {
    // revocation matches DECODED 32-byte signer, not the string.
    let f = fixture();
    let mut revoked = RevocationSet::default();
    revoked.revoke_key(f.signer); // exact bytes
    let mut replay = ReplayCache::new(100, 1_000_000);
    assert!(matches!(
        open_pairing_verified(
            &f.sealed,
            common::TEST_SEAL_KEY,
            &f.pid,
            NOW,
            &revoked,
            &mut replay
        ),
        Err(Error::Revoked)
    ));
    // sanity check signer b64 is what's in payload
    let out = open_pairing(&f.sealed, common::TEST_SEAL_KEY, &f.pid, NOW).unwrap();
    assert_eq!(out.identity_public_b64, b64e(&f.signer));
}
