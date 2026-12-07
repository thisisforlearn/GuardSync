//! Cross-implementation known-answer vectors shared with the Kotlin port.
//!
//! The values are the ones committed in
//! `guardsync-android/.../qr/SafetyNumberTest.kt` and `QrPairingTest.kt`. Both ports
//! must produce exactly these strings, so a change in either implementation fails
//! here (or there) instead of drifting silently.

use guardsync::crypto::b64e;
use guardsync::pairing::pairing_id;
use guardsync::safety::safety_number;

/// Kotlin `ByteArray(32) { it.toByte() }`.
fn key_a() -> [u8; 32] {
    core::array::from_fn(|i| i as u8)
}

/// Kotlin `ByteArray(32) { (255 - it).toByte() }`.
fn key_b() -> [u8; 32] {
    core::array::from_fn(|i| (255 - i) as u8)
}

fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

#[test]
fn safety_number_matches_kotlin_port_vectors() {
    assert_eq!(
        safety_number(&key_a(), &key_b()),
        "00259 06107 09104 98392 73818 83023 30055 85178 05414 05941 88814 44148"
    );
    assert_eq!(
        safety_number(&[0u8; 32], &[0xFFu8; 32]),
        "34719 16204 44525 21570 08415 66881 48885 80421 58806 37591 81937 43122"
    );
    // Symmetry is part of the shared contract.
    assert_eq!(
        safety_number(&key_a(), &key_b()),
        safety_number(&key_b(), &key_a())
    );
}

#[test]
fn pairing_id_matches_kotlin_port_vectors() {
    assert_eq!(
        hex(&pairing_id(&b64e(&key_a()), &b64e(&key_b())).unwrap()),
        "56d134eb43c3f7d64e744c653236a88663a134b9870287e6a1f7ba087edd11f3"
    );
    assert_eq!(
        hex(&pairing_id(&b64e(&[0u8; 32]), &b64e(&[0xFFu8; 32])).unwrap()),
        "81c7c56b5e33d38b8831b33c303c2d7be79654a458fe60f6a87f638f9c5bf09d"
    );
    // Order independence is part of the shared contract.
    assert_eq!(
        pairing_id(&b64e(&key_a()), &b64e(&key_b())).unwrap(),
        pairing_id(&b64e(&key_b()), &b64e(&key_a())).unwrap()
    );
}
