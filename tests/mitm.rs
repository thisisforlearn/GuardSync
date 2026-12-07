//! Anti-MITM: safety number (`safety_number`, `pair_safety_number`), pairing id,
//! Ed25519 strict signature verification, and sealed-pairing key confidentiality.
//! Attacker key substitution must be detectable; nothing accepts attacker-forged
//! content silently. (X25519 is not used by the pairing protocol and has no
//! key-agreement API; see the `pairing` module docs.)

use guardsync::crypto::{self, b64e, verify_ed25519};
use guardsync::error::Error;
use guardsync::pairing::{pair_safety_number, pairing_id};
use guardsync::safety::{GROUP, SAFETY_DIGITS, safety_number};

mod common;

// ---------- safety number ----------

#[test]
fn safety_digits_constants() {
    assert_eq!(SAFETY_DIGITS, 60);
    assert_eq!(GROUP, 5);
}

#[test]
fn safety_number_shape() {
    let s = safety_number(&[1u8; 32], &[2u8; 32]);
    let digits: String = s.chars().filter(|c| c.is_ascii_digit()).collect();
    assert_eq!(digits.len(), SAFETY_DIGITS);
    // groups of 5 separated by single spaces: 12 groups
    let groups: Vec<&str> = s.split(' ').collect();
    assert_eq!(groups.len(), SAFETY_DIGITS / GROUP); // 12
    assert!(
        groups
            .iter()
            .all(|g| g.len() == GROUP && g.bytes().all(|b| b.is_ascii_digit()))
    );
    assert!(!s.starts_with(' ') && !s.ends_with(' '));
    assert!(!s.contains("  "));
}

#[test]
fn safety_number_symmetric() {
    let a = [3u8; 32];
    let b = [9u8; 32];
    assert_eq!(safety_number(&a, &b), safety_number(&b, &a));
    // A different key must produce a different number (not a tautological self-compare).
    assert_ne!(safety_number(&a, &b), safety_number(&a, &[10u8; 32]));
}

#[test]
fn safety_number_mitm_detection_any_key_change() {
    let a = [1u8; 32];
    let b = [2u8; 32];
    let base = safety_number(&a, &b);
    // flip one bit anywhere in either key -> different number
    for i in 0..32 {
        let mut a2 = a;
        a2[i] ^= 0x01;
        assert_ne!(base, safety_number(&a2, &b), "key A bit {i}");
        let mut b2 = b;
        b2[i] ^= 0x01;
        assert_ne!(base, safety_number(&a, &b2), "key B bit {i}");
    }
    // swapped-pair vs attacker key differs
    let attacker = [4u8; 32];
    assert_ne!(base, safety_number(&a, &attacker));
    assert_ne!(base, safety_number(&attacker, &b));
}

#[test]
fn safety_number_real_identities_mitm() {
    let alice = common::identity();
    let bob = common::identity();
    let attacker = common::identity();
    let honest = safety_number(&alice.public_bytes(), &bob.public_bytes());
    // MITM replaces bob with attacker key
    let mitm = safety_number(&alice.public_bytes(), &attacker.public_bytes());
    assert_ne!(honest, mitm);
    // both ends would compute different numbers -> human detects
    let alice_side = safety_number(&alice.public_bytes(), &attacker.public_bytes());
    let bob_side = safety_number(&attacker.public_bytes(), &bob.public_bytes());
    assert_ne!(alice_side, bob_side);
}

#[test]
fn pair_safety_number_malformed() {
    let a = b64e(&[1u8; 32]);
    assert!(matches!(
        pair_safety_number(&a, "not-b64!!"),
        Err(Error::Malformed)
    ));
    assert!(matches!(
        pair_safety_number(&a, &b64e(&[1u8; 31])),
        Err(Error::Malformed)
    ));
    assert!(matches!(
        pair_safety_number(&a, &b64e(&[1u8; 33])),
        Err(Error::Malformed)
    ));
    assert!(matches!(pair_safety_number("", &a), Err(Error::Malformed)));
}

// ---------- pairing id ----------

#[test]
fn pairing_id_mitm_separation() {
    let alice = common::identity();
    let bob = common::identity();
    let attacker = common::identity();
    let a = b64e(&alice.public_bytes());
    let b = b64e(&bob.public_bytes());
    let m = b64e(&attacker.public_bytes());
    let honest = pairing_id(&a, &b).unwrap();
    assert_ne!(honest, pairing_id(&a, &m).unwrap());
    assert_ne!(honest, pairing_id(&m, &b).unwrap());
    assert_eq!(honest, pairing_id(&b, &a).unwrap());
}

// ---------- Ed25519 strict verification (MITM/forgery) ----------

#[test]
fn ed25519_no_forgery_with_garbage_or_weak_keys() {
    let msg = b"pairing payload";
    // random garbage sig
    let id = common::identity();
    let garbage = [0u8; 64];
    assert!(!verify_ed25519(&id.public_bytes(), msg, &garbage));
    let garbage = [0xFFu8; 64];
    assert!(!verify_ed25519(&id.public_bytes(), msg, &garbage));
    // identity element public key (small order) rejected even with... can't forge anyway
    let mut identity_elem = [0u8; 32];
    identity_elem[0] = 1;
    assert!(!verify_ed25519(&identity_elem, msg, &garbage));
    // all-zero key
    assert!(!verify_ed25519(&[0u8; 32], msg, &garbage));
    // sig from one key can't verify under another
    let other = common::identity();
    let sig = id.sign(msg);
    assert!(!verify_ed25519(&other.public_bytes(), msg, &sig));
    // empty msg sig can't verify non-empty msg
    let sig_empty = id.sign(b"");
    assert!(!verify_ed25519(&id.public_bytes(), msg, &sig_empty));
}

// ---------- sealed pairing confidentiality under MITM ----------

#[test]
fn mitm_without_pairing_secret_cannot_open_or_tamper() {
    let id = common::identity();
    let signed = common::make_signed(&id, common::NOW, 1);
    let pid = [0x42u8; 32];
    let salt = [0x24u8; 16];
    let sealed =
        guardsync::pairing::seal_pairing(&signed, common::TEST_SEAL_KEY, &salt, &pid).unwrap();

    // MITM has the sealed blob but not the pairing seal key:
    //  - cannot open
    assert!(guardsync::pairing::open_pairing(&sealed, b"mitm-guess", &pid, common::NOW).is_err());
    //  - cannot tamper: any modification breaks AEAD
    let mut blob = crypto::b64d(&sealed).unwrap();
    let last = blob.len() - 1;
    blob[last] ^= 0x01; // flip tag
    let tampered = crypto::b64e(&blob);
    assert!(
        guardsync::pairing::open_pairing(&tampered, common::TEST_SEAL_KEY, &pid, common::NOW)
            .is_err()
    );
    //  - original still opens for the legitimate recipient
    assert!(
        guardsync::pairing::open_pairing(&sealed, common::TEST_SEAL_KEY, &pid, common::NOW).is_ok()
    );
}
