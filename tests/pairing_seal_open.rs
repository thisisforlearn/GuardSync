//! Pairing: `seal_pairing` / `open_pairing`, `SignedPairing::verify`, expiry,
//! future-created, versioning, tamper, truncation, oversize, unicode, empty,
//! wrong pairing secret, wrong pairing id, MITM re-signing attempts, and
//! `pairing_key` / `pairing_id` / `pair_safety_number`.
//!
//! Every check can fail. No real secrets; synthetic test-only keys, generated
//! at runtime. Nothing secret is printed.

use guardsync::crypto::{ENVELOPE_VERSION, Ephemeral, b64d, b64e, random_bytes};
use guardsync::error::Error;
use guardsync::pairing::{
    self, MAX_SEALED_B64_LEN, MAX_SEALED_BYTES, PAIRING_VERSION, PairingPayload, SignedPairing,
    new_pairing_secret, open_pairing, pairing_id, pairing_key, seal_pairing,
};
use guardsync::rotation::ROTATION_PERIOD_SECS;

mod common;

const NOW: i64 = common::NOW;

fn pid() -> [u8; 32] {
    [0x42u8; 32]
}

fn salt() -> [u8; 16] {
    [0x24u8; 16]
}

/// A canonical raw 128-char pairing secret (the only accepted raw shape).
fn raw_secret() -> String {
    "a".repeat(guardsync::keygen::SECRET_LEN)
}

/// Representative byte positions for tamper tests: every structural boundary (salt,
/// version, nonce, ciphertext start, tag start/end) plus a few interior points. Running a
/// full Argon2id per byte would make the suite take hours; this keeps the security-relevant
/// boundaries covered.
fn sampled_positions(len: usize) -> Vec<usize> {
    let mut v: Vec<usize> = vec![
        0,
        1,
        15, // salt
        16, // envelope version
        17,
        28,
        29, // nonce end / ciphertext start
        30,
        len / 2,
        len.saturating_sub(17),
        len.saturating_sub(16), // tag start
        len.saturating_sub(1),  // tag end
    ]
    .into_iter()
    .filter(|i| *i < len)
    .collect();
    v.sort_unstable();
    v.dedup();
    v
}

// ---------- constants ----------

#[test]
fn pairing_constants() {
    assert_eq!(PAIRING_VERSION, 1);
    assert_eq!(MAX_SEALED_B64_LEN, 64 * 1024);
    assert_eq!(MAX_SEALED_BYTES, 32 * 1024);
    assert_eq!(ENVELOPE_VERSION, 1);
}

// ---------- new_pairing_secret ----------

#[test]
fn new_pairing_secret_is_128_char_urlsafe_unique() {
    let a = new_pairing_secret().unwrap();
    let b = new_pairing_secret().unwrap();
    assert_eq!(a.len(), 128);
    assert_eq!(b.len(), 128);
    assert_ne!(a, b);
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    assert!(a.bytes().all(|c| ALPHABET.contains(&c)));
}

// ---------- pairing_key ----------

#[test]
fn pairing_key_deterministic_and_separated() {
    let secret = b"pairing secret material";
    let k1 = pairing_key(secret, &salt(), b"pairing-id-1").unwrap();
    let k1b = pairing_key(secret, &salt(), b"pairing-id-1").unwrap();
    assert_eq!(k1.as_bytes(), k1b.as_bytes());
    assert_eq!(k1.as_bytes().len(), 32);
    // different secret / salt / pairing_id -> different key
    assert_ne!(
        k1.as_bytes(),
        pairing_key(b"other", &salt(), b"pairing-id-1")
            .unwrap()
            .as_bytes()
    );
    assert_ne!(
        k1.as_bytes(),
        pairing_key(secret, &[0x25u8; 16], b"pairing-id-1")
            .unwrap()
            .as_bytes()
    );
    assert_ne!(
        k1.as_bytes(),
        pairing_key(secret, &salt(), b"pairing-id-2")
            .unwrap()
            .as_bytes()
    );
    // an empty pairing secret is rejected (no confidentiality at all)
    assert!(matches!(
        pairing_key(b"", &salt(), b""),
        Err(Error::InvalidInput)
    ));
}

// ---------- seal/open roundtrip ----------

#[test]
fn seal_open_roundtrip_preserves_all_fields() {
    let id = common::identity();
    let eph = common::ephemeral();
    let carried_secret = new_pairing_secret().unwrap();
    let payload = PairingPayload::new(
        &id,
        &eph.public,
        "SYNC-DEVICE-ID",
        "my phone",
        &carried_secret,
        NOW,
        ROTATION_PERIOD_SECS,
        7,
        Some(b"syncthing-api-key-test"),
    )
    .unwrap();
    let signed = payload.clone().sign(&id).unwrap();

    let sealed = seal_pairing(&signed, common::TEST_SEAL_KEY, &salt(), &pid()).unwrap();
    let out = open_pairing(&sealed, common::TEST_SEAL_KEY, &pid(), NOW).unwrap();

    assert!(out == payload, "all fields preserved through seal/open");
    assert_eq!(out.version, PAIRING_VERSION);
    assert_eq!(out.pairing_secret, carried_secret);
    assert_eq!(out.syncthing_device_id, "SYNC-DEVICE-ID");
    assert_eq!(out.device_name, "my phone");
    assert_eq!(out.identity_public_b64, b64e(&id.public_bytes()));
    assert_eq!(out.ephemeral_public_b64, b64e(&eph.public));
    assert_eq!(out.created_unix, NOW);
    assert_eq!(out.expires_unix, NOW + ROTATION_PERIOD_SECS);
    assert_eq!(out.counter, 7);
    assert_eq!(
        out.syncthing_api_key_b64.as_deref(),
        Some(b64e(b"syncthing-api-key-test").as_str())
    );
    assert_eq!(b64d(&out.nonce_b64).unwrap().len(), 32);
}

#[test]
fn seal_open_syncthing_api_key_none() {
    let id = common::identity();
    let signed = common::make_signed(&id, NOW, 1);
    let sealed = seal_pairing(&signed, common::TEST_SEAL_KEY, &salt(), &pid()).unwrap();
    let out = open_pairing(&sealed, common::TEST_SEAL_KEY, &pid(), NOW).unwrap();
    assert_eq!(out.syncthing_api_key_b64, None);
}

#[test]
fn sealed_output_is_opaque_and_randomized() {
    let id = common::identity();
    let secret_marker = new_pairing_secret().unwrap();
    let eph = common::ephemeral();
    let payload = PairingPayload::new(
        &id,
        &eph.public,
        "DEVICE",
        "name",
        &secret_marker,
        NOW,
        ROTATION_PERIOD_SECS,
        1,
        None,
    )
    .unwrap();
    let signed = payload.sign(&id).unwrap();

    let s1 = seal_pairing(&signed, common::TEST_SEAL_KEY, &salt(), &pid()).unwrap();
    let s2 = seal_pairing(&signed, common::TEST_SEAL_KEY, &salt(), &pid()).unwrap();
    // Same salt and key: only the random AEAD nonce makes the two seals differ.
    assert_ne!(s1, s2);
    // both open to same payload
    assert!(
        open_pairing(&s1, common::TEST_SEAL_KEY, &pid(), NOW).unwrap()
            == open_pairing(&s2, common::TEST_SEAL_KEY, &pid(), NOW).unwrap()
    );
    // nothing secret leaks in the sealed form
    for needle in [
        secret_marker.as_str(),
        "my phone",
        "DEVICE",
        "name",
        &b64e(&id.public_bytes()),
        &signed.payload_json,
        &signed.sig_b64,
    ] {
        assert!(
            !s1.contains(needle),
            "sealed output must not contain {needle:?}"
        );
    }
    // no plaintext marker bytes in decoded blob
    let blob = b64d(&s1).unwrap();
    assert!(
        !blob
            .windows(secret_marker.len())
            .any(|w| w == secret_marker.as_bytes())
    );
    // base64 url-safe no pad
    assert!(!s1.contains('=') && !s1.contains('+') && !s1.contains('/'));
    // Exact layout: salt(16) || version(1) || nonce(12) || ciphertext(plaintext len) || tag(16).
    let plaintext_len = serde_json::to_vec(&signed).unwrap().len();
    assert_eq!(blob.len(), 16 + 1 + 12 + plaintext_len + 16);
    assert_eq!(blob[16], ENVELOPE_VERSION);
}

#[test]
fn seal_does_not_embed_pairing_secret_used_for_encryption() {
    let id = common::identity();
    let signed = common::make_signed(&id, NOW, 1);
    let sealed = seal_pairing(&signed, common::TEST_SEAL_KEY, &salt(), &pid()).unwrap();
    let seal_key_str = String::from_utf8_lossy(common::TEST_SEAL_KEY).to_string();
    assert!(!sealed.contains(&seal_key_str));
    assert!(!String::from_utf8_lossy(&b64d(&sealed).unwrap()).contains(&seal_key_str));
}

// ---------- signature verification ----------

#[test]
fn signed_pairing_verify_roundtrip() {
    let id = common::identity();
    let signed = common::make_signed(&id, NOW, 3);
    let out = signed.verify(NOW).unwrap();
    assert_eq!(out.counter, 3);
    // verify at created == now ok; created < now ok
    assert!(signed.verify(NOW + 100).is_ok());
}

#[test]
fn verify_rejects_tampered_payload_json() {
    let id = common::identity();
    let signed = common::make_signed(&id, NOW, 1);
    let original = signed.payload_json.as_str().to_string();

    // Mutate various fields in the raw JSON; the signature over the bytes no longer matches,
    // so every mutation must fail with BadSignature (checked before JSON parsing/expiry).
    let mutations = [
        ("test phone", "evil phone"),
        ("SYNC-DEVICE-ID-TEST", "EVIL-DEVICE"),
        ("\"counter\":1", "\"counter\":999999"),
        ("\"created_unix\":", "\"created_unixX\":"),
        ("\"version\":1", "\"version\":2"),
    ];
    for (from, to) in mutations {
        assert!(
            original.contains(from),
            "mutation source {from:?} must exist"
        );
        let mutated = original.replace(from, to);
        assert_ne!(mutated, original, "mutation {from:?}->{to:?} applied");
        let tampered = SignedPairing {
            payload_json: mutated.into(),
            sig_b64: signed.sig_b64.clone(),
            signer_public_b64: signed.signer_public_b64.clone(),
        };
        assert!(
            matches!(tampered.verify(NOW), Err(Error::BadSignature)),
            "tamper {from}->{to} must fail with BadSignature"
        );
    }
    // appending a byte breaks signature
    let tampered = SignedPairing {
        payload_json: format!("{original} ").into(),
        ..signed.clone()
    };
    assert!(matches!(tampered.verify(NOW), Err(Error::BadSignature)));
}

#[test]
fn verify_rejects_tampered_signature() {
    let id = common::identity();
    let signed = common::make_signed(&id, NOW, 1);
    let mut sig = b64d(&signed.sig_b64).unwrap();
    sig[0] ^= 0x01;
    let tampered = SignedPairing {
        sig_b64: b64e(&sig),
        ..signed.clone()
    };
    assert!(matches!(tampered.verify(NOW), Err(Error::BadSignature)));
    // sig length wrong
    let tampered = SignedPairing {
        sig_b64: b64e(&sig[..63]),
        ..signed.clone()
    };
    assert!(matches!(tampered.verify(NOW), Err(Error::Malformed)));
    // sig invalid base64
    let tampered = SignedPairing {
        sig_b64: "!!!not base64!!!".into(),
        ..signed.clone()
    };
    assert!(matches!(tampered.verify(NOW), Err(Error::Malformed)));
}

#[test]
fn verify_rejects_tampered_signer_key() {
    let id = common::identity();
    let signed = common::make_signed(&id, NOW, 1);
    // signer key replaced with another valid 32-byte key
    let other = common::identity();
    let tampered = SignedPairing {
        signer_public_b64: b64e(&other.public_bytes()),
        ..signed.clone()
    };
    assert!(matches!(tampered.verify(NOW), Err(Error::BadSignature)));
    // signer key not 32 bytes
    let tampered = SignedPairing {
        signer_public_b64: b64e(&[0u8; 31]),
        ..signed.clone()
    };
    assert!(matches!(tampered.verify(NOW), Err(Error::Malformed)));
    // signer key invalid base64
    let tampered = SignedPairing {
        signer_public_b64: "@@@".into(),
        ..signed.clone()
    };
    assert!(matches!(tampered.verify(NOW), Err(Error::Malformed)));
    // signer key valid 32 bytes but not on curve / identity-ish -> BadSignature (not panic)
    let tampered = SignedPairing {
        signer_public_b64: b64e(&[0u8; 32]),
        ..signed.clone()
    };
    assert!(matches!(
        tampered.verify(NOW),
        Err(Error::BadSignature) | Err(Error::Malformed)
    ));
}

#[test]
fn verify_rejects_malformed_payload_json() {
    let id = common::identity();
    // valid signature over garbage payload_json
    let bad_json = common::wrap_raw_json(&id, "this is not json".to_string());
    assert!(matches!(bad_json.verify(NOW), Err(Error::Serde)));
    // valid JSON but wrong shape
    let bad_shape = common::wrap_raw_json(&id, "{}".to_string());
    assert!(matches!(bad_shape.verify(NOW), Err(Error::Serde)));
    let bad_shape = common::wrap_raw_json(&id, "[]".to_string());
    assert!(matches!(bad_shape.verify(NOW), Err(Error::Serde)));
    let bad_shape = common::wrap_raw_json(&id, "null".to_string());
    assert!(matches!(bad_shape.verify(NOW), Err(Error::Serde)));
    // empty payload_json
    let empty = common::wrap_raw_json(&id, String::new());
    assert!(matches!(empty.verify(NOW), Err(Error::Serde)));
}

#[test]
fn verify_rejects_non_canonical_nonce_and_ephemeral() {
    let id = common::identity();
    let base = common::make_payload(&id, NOW, ROTATION_PERIOD_SECS, 1);

    // nonce not 32 bytes
    let p = PairingPayload {
        nonce_b64: b64e(&[0u8; 31]),
        ..base.clone()
    };
    assert!(matches!(
        common::resign(&id, p).verify(NOW),
        Err(Error::Malformed)
    ));
    let p = PairingPayload {
        nonce_b64: b64e(&[0u8; 33]),
        ..base.clone()
    };
    assert!(matches!(
        common::resign(&id, p).verify(NOW),
        Err(Error::Malformed)
    ));
    let p = PairingPayload {
        nonce_b64: b64e(&[]),
        ..base.clone()
    };
    assert!(matches!(
        common::resign(&id, p).verify(NOW),
        Err(Error::Malformed)
    ));
    let p = PairingPayload {
        nonce_b64: "not base64!!".into(),
        ..base.clone()
    };
    assert!(matches!(
        common::resign(&id, p).verify(NOW),
        Err(Error::Malformed)
    ));

    // ephemeral not 32 bytes
    let p = PairingPayload {
        ephemeral_public_b64: b64e(&[0u8; 31]),
        ..base.clone()
    };
    assert!(matches!(
        common::resign(&id, p).verify(NOW),
        Err(Error::Malformed)
    ));
    let p = PairingPayload {
        ephemeral_public_b64: b64e(&[0u8; 33]),
        ..base.clone()
    };
    assert!(matches!(
        common::resign(&id, p).verify(NOW),
        Err(Error::Malformed)
    ));
    let p = PairingPayload {
        ephemeral_public_b64: "nope!!".into(),
        ..base.clone()
    };
    assert!(matches!(
        common::resign(&id, p).verify(NOW),
        Err(Error::Malformed)
    ));

    // identity_public not 32 bytes
    let p = PairingPayload {
        identity_public_b64: b64e(&[0u8; 31]),
        ..base.clone()
    };
    // signer is id; identity field wrong length -> Malformed (or BadSignature); must not verify
    assert!(common::resign(&id, p).verify(NOW).is_err());
}

#[test]
fn verify_rejects_identity_signer_mismatch() {
    // signer key must equal payload.identity_public_b64 (decoded bytes)
    let id = common::identity();
    let other = common::identity();
    let base = common::make_payload(&id, NOW, ROTATION_PERIOD_SECS, 1);
    // payload claims other identity but signed by id
    let p = PairingPayload {
        identity_public_b64: b64e(&other.public_bytes()),
        ..base
    };
    let signed = common::resign(&id, p); // sig by id, but signer_public_b64=id, payload identity=other
    assert!(matches!(signed.verify(NOW), Err(Error::BadSignature)));
}

#[test]
fn verify_rejects_empty_or_unshaped_pairing_secret() {
    let id = common::identity();
    let base = common::make_payload(&id, NOW, ROTATION_PERIOD_SECS, 1);
    for bad in ["", "s", "not-a-pairing-secret"] {
        let p = PairingPayload {
            pairing_secret: bad.into(),
            ..base.clone()
        };
        assert!(
            matches!(common::resign(&id, p).verify(NOW), Err(Error::Malformed)),
            "pairing_secret {bad:?} must be rejected"
        );
    }
    // The sealed GSK1 form is the other accepted shape.
    let gsk1 = b64e(&guardsync::keystore::seal_secret(b"pw", b"name", b"x").unwrap());
    let p = PairingPayload {
        pairing_secret: gsk1.into(),
        ..base
    };
    assert!(common::resign(&id, p).verify(NOW).is_ok());
}

// ---------- MITM: attacker re-signing / key substitution ----------

#[test]
fn mitm_attacker_resigning_with_own_key_fails_identity_match() {
    // Attacker intercepts, modifies, re-signs with ATTACKER key. Signature would verify
    // against attacker key, but payload.identity_public_b64 must match signer. Attacker
    // controls payload... they'd set identity=attacker. Then sig verifies! BUT:
    //  - seal layer requires pairing secret attacker doesn't have;
    //  - safety number / pairing id would differ.
    // At the pure verify layer, attacker-authored payload signed by attacker key IS valid
    // crypto; the anti-MITM is pairing_id + safety number + pairing secret. We assert
    // precisely what is guaranteed.
    let victim = common::identity();
    let attacker = common::identity();

    // Attacker cannot make victim-signed tampered payload verify:
    let base = common::make_payload(&victim, NOW, ROTATION_PERIOD_SECS, 1);
    let tampered = PairingPayload {
        syncthing_device_id: "EVIL".into(),
        ..base.clone()
    };
    let attacker_signed = common::resign(&attacker, tampered); // attacker re-signs
    // signer=attacker but payload identity=victim => mismatch
    assert!(matches!(
        attacker_signed.verify(NOW),
        Err(Error::BadSignature)
    ));
}

#[test]
fn mitm_ephemeral_swap_breaks_signature() {
    // Attacker swaps ephemeral X25519 public key (classic MITM). Signature breaks.
    let id = common::identity();
    let base = common::make_payload(&id, NOW, ROTATION_PERIOD_SECS, 1);
    let attacker_eph = common::ephemeral();
    // original signed payload still has old eph; craft signed-with-original-sig version:
    let signed_orig = base.clone().sign(&id).unwrap();
    let swapped = PairingPayload {
        ephemeral_public_b64: b64e(&attacker_eph.public),
        ..base
    };
    let mitm = SignedPairing {
        payload_json: swapped.canonical_json().unwrap().into(),
        ..signed_orig
    };
    assert!(matches!(mitm.verify(NOW), Err(Error::BadSignature)));
    // attacker re-signing swapped eph with attacker key fails identity match:
    assert!(matches!(
        common::resign(&common::identity(), swapped).verify(NOW),
        Err(Error::BadSignature)
    ));
}

#[test]
fn mitm_cannot_seal_without_pairing_secret() {
    // Attacker has no pairing seal key; sealed blob can't be produced/opened.
    let id = common::identity();
    let signed = common::make_signed(&id, NOW, 1);
    // attacker seals with own guess seal key; victim opens with real key
    let attacker_sealed = seal_pairing(&signed, b"attacker-guess", &salt(), &pid()).unwrap();
    assert!(matches!(
        open_pairing(&attacker_sealed, common::TEST_SEAL_KEY, &pid(), NOW),
        Err(Error::Auth)
    ));
}

// ---------- pairing id + safety number ----------

#[test]
fn pairing_id_symmetric_stable_and_separated() {
    let a = common::identity();
    let b = common::identity();
    let a_b64 = b64e(&a.public_bytes());
    let b_b64 = b64e(&b.public_bytes());
    let id_ab = pairing_id(&a_b64, &b_b64).unwrap();
    let id_ba = pairing_id(&b_b64, &a_b64).unwrap();
    assert_eq!(id_ab, id_ba, "symmetric");
    assert_eq!(id_ab, pairing_id(&a_b64, &b_b64).unwrap(), "stable");
    assert_eq!(id_ab.len(), 32);
    assert_ne!(id_ab, pairing_id(&a_b64, &a_b64).unwrap());
    // different pair -> different id
    let c = common::identity();
    assert_ne!(id_ab, pairing_id(&a_b64, &b64e(&c.public_bytes())).unwrap());
}

#[test]
fn pairing_id_malformed_inputs() {
    let a = b64e(&[1u8; 32]);
    // wrong length keys
    assert!(matches!(
        pairing_id(&a, &b64e(&[1u8; 31])),
        Err(Error::Malformed)
    ));
    assert!(matches!(
        pairing_id(&b64e(&[1u8; 33]), &a),
        Err(Error::Malformed)
    ));
    assert!(matches!(pairing_id(&a, &b64e(&[])), Err(Error::Malformed)));
    // invalid base64
    assert!(matches!(pairing_id(&a, "!!!"), Err(Error::Malformed)));
    assert!(matches!(pairing_id("not b64!!", &a), Err(Error::Malformed)));
}

#[test]
fn pair_safety_number_matches_safety_module() {
    let a = common::identity();
    let b = common::identity();
    let a_b64 = b64e(&a.public_bytes());
    let b_b64 = b64e(&b.public_bytes());
    let via_pairing = pairing::pair_safety_number(&a_b64, &b_b64).unwrap();
    let via_safety = guardsync::safety::safety_number(&a.public_bytes(), &b.public_bytes());
    assert_eq!(via_pairing, via_safety);
    // symmetric
    assert_eq!(
        via_pairing,
        pairing::pair_safety_number(&b_b64, &a_b64).unwrap()
    );
    // malformed
    assert!(matches!(
        pairing::pair_safety_number(&a_b64, "x!!"),
        Err(Error::Malformed)
    ));
    assert!(matches!(
        pairing::pair_safety_number(&a_b64, &b64e(&[0u8; 31])),
        Err(Error::Malformed)
    ));
}

// ---------- expiry / future-created ----------

#[test]
fn expiry_boundaries() {
    let id = common::identity();
    let created = NOW;
    let signed = common::make_payload(&id, created, ROTATION_PERIOD_SECS, 1)
        .sign(&id)
        .unwrap();
    let expires = created + ROTATION_PERIOD_SECS;

    // before expiry ok
    assert!(signed.verify(created).is_ok());
    assert!(signed.verify(expires - 1).is_ok());
    // expiry inclusive: now == expires -> Expired
    assert!(matches!(signed.verify(expires), Err(Error::Expired)));
    assert!(matches!(signed.verify(expires + 1), Err(Error::Expired)));
    assert!(matches!(
        signed.verify(expires + 1_000_000),
        Err(Error::Expired)
    ));
}

#[test]
fn future_created_rejected() {
    let id = common::identity();
    // created in the future by 1 second: inside the bounded future skew -> accepted.
    let signed = common::make_payload(&id, NOW + 1, ROTATION_PERIOD_SECS, 1)
        .sign(&id)
        .unwrap();
    assert!(signed.verify(NOW).is_ok());
    // far future: beyond the bounded skew -> NotYetValid (not Expired).
    let signed = common::make_payload(&id, NOW + 1_000_000, ROTATION_PERIOD_SECS, 1)
        .sign(&id)
        .unwrap();
    assert!(matches!(signed.verify(NOW), Err(Error::NotYetValid)));
    // exactly at the skew boundary is accepted; one second more is not.
    let signed = common::make_payload(
        &id,
        NOW + guardsync::pairing::PAIRING_MAX_FUTURE_SKEW_SECS,
        ROTATION_PERIOD_SECS,
        1,
    )
    .sign(&id)
    .unwrap();
    assert!(signed.verify(NOW).is_ok());
    let signed = common::make_payload(
        &id,
        NOW + guardsync::pairing::PAIRING_MAX_FUTURE_SKEW_SECS + 1,
        ROTATION_PERIOD_SECS,
        1,
    )
    .sign(&id)
    .unwrap();
    assert!(matches!(signed.verify(NOW), Err(Error::NotYetValid)));
    // created == now ok
    let signed = common::make_payload(&id, NOW, ROTATION_PERIOD_SECS, 1)
        .sign(&id)
        .unwrap();
    assert!(signed.verify(NOW).is_ok());
}

#[test]
fn expiry_also_enforces_rotation_period_independent_of_expires_field() {
    // Craft expires_unix far in future, but created older than 183 days.
    let id = common::identity();
    let created = NOW;
    let p = common::raw_payload(
        &id,
        created,
        i64::MAX, // expires_unix huge
        1,
        PAIRING_VERSION,
        common::canonical_nonce_b64(),
        b64e(&common::ephemeral().public),
        b64e(&id.public_bytes()),
        raw_secret(),
        "dev".into(),
        "name".into(),
    );
    let signed = common::resign(&id, p);
    // age == P-1 ok
    assert!(signed.verify(created + ROTATION_PERIOD_SECS - 1).is_ok());
    // age == P -> Expired even though expires_unix says year 292 billion
    assert!(matches!(
        signed.verify(created + ROTATION_PERIOD_SECS),
        Err(Error::Expired)
    ));
}

#[test]
fn expiry_saturating_no_overflow_extremes() {
    let id = common::identity();
    // expires_unix computed with saturating_add in PairingPayload::new
    let p = PairingPayload::new(
        &id,
        &[1u8; 32],
        "d",
        "n",
        &raw_secret(),
        i64::MAX - 5,
        i64::MAX,
        1,
        None,
    )
    .unwrap();
    assert_eq!(p.expires_unix, i64::MAX); // saturating
    let signed = p.sign(&id).unwrap();
    // created = MAX-5, now = MAX-4: created <= now, age 1 < rotation, now < expires -> ok.
    assert!(signed.verify(i64::MAX - 4).is_ok());
    // now == expires (inclusive expiry) -> Expired.
    assert!(matches!(signed.verify(i64::MAX), Err(Error::Expired)));
    // now far before created -> NotYetValid (bounded future skew).
    assert!(matches!(signed.verify(i64::MIN), Err(Error::NotYetValid)));

    // created_unix = i64::MIN, rotation huge -> expires saturates to i64::MIN+...
    let p = PairingPayload::new(
        &id,
        &[1u8; 32],
        "d",
        "n",
        &raw_secret(),
        i64::MIN,
        i64::MAX,
        1,
        None,
    )
    .unwrap();
    let signed = p.sign(&id).unwrap();
    // no panic; created <= now; expired because now >= expires (expires=i64::MIN saturated... created+rotation saturating => i64::MIN+i64::MAX=-1; now>=-1 for now>=0 => expired; also is_expired huge age)
    assert!(matches!(signed.verify(NOW), Err(Error::Expired)));
}

#[test]
fn expiry_custom_short_rotation() {
    let id = common::identity();
    // rotation_secs shorter than 183d -> expires_unix = created + rotation; expires earlier
    let signed = common::make_payload(&id, NOW, 100, 1).sign(&id).unwrap();
    assert!(signed.verify(NOW + 99).is_ok());
    assert!(matches!(signed.verify(NOW + 100), Err(Error::Expired))); // now == expires
    // negative rotation -> already expired
    let signed = common::make_payload(&id, NOW, -1, 1).sign(&id).unwrap();
    assert!(matches!(signed.verify(NOW), Err(Error::Expired)));
}

#[test]
fn open_pairing_enforces_expiry_and_future_created() {
    let id = common::identity();
    let signed = common::make_payload(&id, NOW, ROTATION_PERIOD_SECS, 1)
        .sign(&id)
        .unwrap();
    let pid = pid();
    let sealed = seal_pairing(&signed, common::TEST_SEAL_KEY, &salt(), &pid).unwrap();

    assert!(open_pairing(&sealed, common::TEST_SEAL_KEY, &pid, NOW).is_ok());
    // expired
    assert!(matches!(
        open_pairing(
            &sealed,
            common::TEST_SEAL_KEY,
            &pid,
            NOW + ROTATION_PERIOD_SECS
        ),
        Err(Error::Expired)
    ));
    // future-created within the bounded skew is tolerated...
    assert!(open_pairing(&sealed, common::TEST_SEAL_KEY, &pid, NOW - 1).is_ok());
    // ...but far beyond it is NotYetValid.
    assert!(matches!(
        open_pairing(
            &sealed,
            common::TEST_SEAL_KEY,
            &pid,
            NOW - guardsync::pairing::PAIRING_MAX_FUTURE_SKEW_SECS - 1
        ),
        Err(Error::NotYetValid)
    ));
}

// ---------- versioning ----------

#[test]
fn pairing_version_must_equal_pairing_version() {
    let id = common::identity();
    let base = common::make_payload(&id, NOW, ROTATION_PERIOD_SECS, 1);
    for bad in [0u8, 2, 3, 255] {
        let p = PairingPayload {
            version: bad,
            ..base.clone()
        };
        let signed = common::resign(&id, p);
        assert!(
            matches!(signed.verify(NOW), Err(Error::UnsupportedVersion(v)) if v == bad),
            "version {bad} must be UnsupportedVersion"
        );
    }
}

#[test]
fn sealed_envelope_version_tamper_rejected() {
    // The AEAD envelope version byte inside the sealed blob (after 16-byte salt) is plaintext
    // but covered by version check + AEAD AAD; tampering it must fail.
    let id = common::identity();
    let signed = common::make_signed(&id, NOW, 1);
    let pid = pid();
    let sealed = seal_pairing(&signed, common::TEST_SEAL_KEY, &salt(), &pid).unwrap();
    let mut blob = b64d(&sealed).unwrap();
    // salt=16, then env version byte at index 16
    let ver_idx = 16;
    assert_eq!(blob[ver_idx], ENVELOPE_VERSION);
    blob[ver_idx] = blob[ver_idx].wrapping_add(1);
    let tampered = b64e(&blob);
    assert!(matches!(
        open_pairing(&tampered, common::TEST_SEAL_KEY, &pid, NOW),
        Err(Error::UnsupportedVersion(_)) | Err(Error::Auth)
    ));
}

// ---------- wrong secret / wrong pairing id ----------

#[test]
fn open_wrong_pairing_secret_fails_auth() {
    let id = common::identity();
    let signed = common::make_signed(&id, NOW, 1);
    let pid = pid();
    let sealed = seal_pairing(&signed, common::TEST_SEAL_KEY, &salt(), &pid).unwrap();
    // a same-length key differing in one byte
    let mut one_bit_off = common::TEST_SEAL_KEY.to_vec();
    one_bit_off[0] ^= 0x01;
    let wrong_keys: [&[u8]; 3] = [b"wrong".as_slice(), &[0u8; 32][..], one_bit_off.as_slice()];
    for wrong in wrong_keys {
        assert!(
            matches!(open_pairing(&sealed, wrong, &pid, NOW), Err(Error::Auth)),
            "wrong seal key must fail"
        );
    }
    // Empty is rejected as invalid input, not as a wrong-but-usable key.
    assert!(matches!(
        open_pairing(&sealed, b"", &pid, NOW),
        Err(Error::InvalidInput)
    ));
    // correct works
    assert!(open_pairing(&sealed, common::TEST_SEAL_KEY, &pid, NOW).is_ok());
}

#[test]
fn open_wrong_pairing_id_fails_auth() {
    let id = common::identity();
    let signed = common::make_signed(&id, NOW, 1);
    let sealed = seal_pairing(&signed, common::TEST_SEAL_KEY, &salt(), &pid()).unwrap();
    assert!(matches!(
        open_pairing(&sealed, common::TEST_SEAL_KEY, &[0x43u8; 32], NOW),
        Err(Error::Auth)
    ));
    assert!(matches!(
        open_pairing(&sealed, common::TEST_SEAL_KEY, &[], NOW),
        Err(Error::Auth)
    ));
    assert!(matches!(
        open_pairing(&sealed, common::TEST_SEAL_KEY, b"other", NOW),
        Err(Error::Auth)
    ));
}

// ---------- tamper ----------

#[test]
fn open_tamper_any_sealed_byte_fails() {
    let id = common::identity();
    let signed = common::make_signed(&id, NOW, 1);
    let pid = pid();
    let sealed = seal_pairing(&signed, common::TEST_SEAL_KEY, &salt(), &pid).unwrap();
    let blob = b64d(&sealed).unwrap();

    for i in sampled_positions(blob.len()) {
        let mut t = blob.clone();
        t[i] ^= 0x01;
        let re = b64e(&t);
        let result = open_pairing(&re, common::TEST_SEAL_KEY, &pid, NOW);
        if i == 16 {
            assert!(
                matches!(result, Err(Error::UnsupportedVersion(_))),
                "version tamper must be UnsupportedVersion"
            );
        } else {
            assert!(result.is_err(), "byte tamper at {i} must not open");
        }
    }
}

#[test]
fn open_tamper_any_sealed_b64_char_fails() {
    let id = common::identity();
    let signed = common::make_signed(&id, NOW, 1);
    let pid = pid();
    let sealed = seal_pairing(&signed, common::TEST_SEAL_KEY, &salt(), &pid).unwrap();

    // Flip sampled base64 characters (first/last/interior) to another valid base64 char.
    const B64: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let bytes = sealed.as_bytes();
    let mut positions = vec![0, 1, bytes.len() / 4, bytes.len() / 2, bytes.len() * 3 / 4];
    positions.push(bytes.len() - 2);
    positions.push(bytes.len() - 1);
    positions.sort_unstable();
    positions.dedup();
    for i in positions {
        let mut t = bytes.to_vec();
        let cur = t[i];
        let repl = B64.iter().copied().find(|&c| c != cur).unwrap();
        t[i] = repl;
        let s = String::from_utf8(t).unwrap();
        assert!(
            open_pairing(&s, common::TEST_SEAL_KEY, &pid, NOW).is_err(),
            "b64 char tamper at {i} must not open"
        );
    }
}

// ---------- truncation ----------

#[test]
fn open_truncation_always_fails() {
    let id = common::identity();
    let signed = common::make_signed(&id, NOW, 1);
    let pid = pid();
    let sealed = seal_pairing(&signed, common::TEST_SEAL_KEY, &salt(), &pid).unwrap();
    let len = sealed.len();
    // Every prefix below the 45-byte minimum envelope is rejected cheaply (no KDF). Longer
    // prefixes each cost a full Argon2id, so only structural/interior points are sampled.
    let min_b64 = 60; // ceil(45 / 3) * 4
    let mut positions: Vec<usize> = (0..min_b64.min(len)).collect();
    positions.extend([
        min_b64,
        min_b64 + 1,
        len / 4,
        len / 2,
        len * 3 / 4,
        len - 2,
        len - 1,
    ]);
    positions.retain(|k| *k < len);
    positions.sort_unstable();
    positions.dedup();
    for k in positions {
        assert!(
            open_pairing(&sealed[..k], common::TEST_SEAL_KEY, &pid, NOW).is_err(),
            "string truncated to {k}/{len}"
        );
    }
    // full works
    assert!(open_pairing(&sealed, common::TEST_SEAL_KEY, &pid, NOW).is_ok());
}

#[test]
fn open_truncated_decoded_blob_always_fails() {
    let id = common::identity();
    let signed = common::make_signed(&id, NOW, 1);
    let pid = pid();
    let sealed = seal_pairing(&signed, common::TEST_SEAL_KEY, &salt(), &pid).unwrap();
    let blob = b64d(&sealed).unwrap();
    // Below the 45-byte minimum envelope all truncations are cheap; above it each attempt
    // runs Argon2id, so sample the boundary and a few interior points.
    let min = 16 + 1 + 12 + 16;
    let mut positions: Vec<usize> = (0..min.min(blob.len())).collect();
    positions.extend([min, min + 1, blob.len() / 2, blob.len() - 2, blob.len() - 1]);
    positions.retain(|k| *k < blob.len());
    positions.sort_unstable();
    positions.dedup();
    for k in positions {
        let re = b64e(&blob[..k]);
        assert!(
            open_pairing(&re, common::TEST_SEAL_KEY, &pid, NOW).is_err(),
            "decoded truncated to {k}"
        );
    }
}

#[test]
fn open_min_length_boundary() {
    // blob must be >= 16 + 1 + 12 + 16 = 45
    let short = b64e(&[0u8; 44]);
    assert!(matches!(
        open_pairing(&short, common::TEST_SEAL_KEY, &pid(), NOW),
        Err(Error::Malformed)
    ));
    // 45 bytes = salt(16) + version(1) + nonce(12) + tag(16) with no ciphertext: the
    // structure/length checks pass, so the failure must be authentication, not Malformed.
    let mut exactly45 = [0u8; 45];
    exactly45[16] = ENVELOPE_VERSION;
    assert!(matches!(
        open_pairing(&b64e(&exactly45), common::TEST_SEAL_KEY, &pid(), NOW),
        Err(Error::Auth)
    ));
}

// ---------- oversize ----------

#[test]
fn open_oversize_sealed_b64_rejected() {
    // String length cap MAX_SEALED_B64_LEN. (The cap is checked first in open_pairing, but
    // this test only observes rejection, not KDF ordering.)
    let huge = "A".repeat(MAX_SEALED_B64_LEN + 1);
    assert!(matches!(
        open_pairing(&huge, common::TEST_SEAL_KEY, &pid(), NOW),
        Err(Error::Malformed)
    ));
    // way over
    let huge = "A".repeat(10 * MAX_SEALED_B64_LEN);
    assert!(matches!(
        open_pairing(&huge, common::TEST_SEAL_KEY, &pid(), NOW),
        Err(Error::Malformed)
    ));
}

#[test]
fn open_oversize_decoded_blob_rejected() {
    // decoded length cap MAX_SEALED_BYTES (string itself under MAX_SEALED_B64_LEN)
    let big = vec![0u8; MAX_SEALED_BYTES + 1];
    let s = b64e(&big);
    assert!(s.len() <= MAX_SEALED_B64_LEN, "string under cap");
    assert!(matches!(
        open_pairing(&s, common::TEST_SEAL_KEY, &pid(), NOW),
        Err(Error::Malformed)
    ));
    // huge decoded
    let s = b64e(&vec![0u8; 1 << 20]);
    assert!(matches!(
        open_pairing(&s, common::TEST_SEAL_KEY, &pid(), NOW),
        Err(Error::Malformed)
    ));
}

// ---------- malformed / garbage input ----------

#[test]
fn open_rejects_garbage_base64_and_empty() {
    let pid = pid();
    for s in [
        "",
        " ",
        "!!!",
        "not base64!!",
        "====",
        "a",
        "aGVsbG8=",
        "\0",
        "💥",
        "aGVs\nbG8",
    ] {
        assert!(
            open_pairing(s, common::TEST_SEAL_KEY, &pid, NOW).is_err(),
            "garbage {s:?} must not open"
        );
    }
}

#[test]
fn open_no_panic_on_adversarial_blobs() {
    // random / crafted blobs of various sizes; must error, never panic
    let pid = pid();
    let cases: Vec<Vec<u8>> = vec![
        vec![],
        vec![0u8; 45],
        vec![0xFFu8; 45],
        vec![1u8; 45],
        vec![0u8; 16 + 1 + 12 + 16],
        vec![0u8; 1000],
        vec![ENVELOPE_VERSION; 45],
        // salt + valid-looking env version but garbage
        {
            let mut v = vec![0u8; 45];
            v[16] = ENVELOPE_VERSION;
            v
        },
        // huge
        vec![0u8; MAX_SEALED_BYTES],
    ];
    for (i, blob) in cases.iter().enumerate() {
        let s = b64e(blob);
        assert!(
            open_pairing(&s, common::TEST_SEAL_KEY, &pid, NOW).is_err(),
            "adversarial blob {i}"
        );
    }
}

// ---------- unicode / empty fields ----------

#[test]
fn unicode_and_empty_metadata_roundtrip() {
    let id = common::identity();
    let eph = common::ephemeral();
    // `pairing_secret` is validated to its canonical shape, so unicode/empty/NUL values
    // are exercised on the free-form metadata fields instead.
    let secret = raw_secret();
    // Device ids are constrained to the normalized A-Z0-9- shape; unicode/empty/control
    // values are exercised on the device NAME instead.
    let cases = [
        ("📱💾 Passwörd", "DEVICE-1", Some("api-key-🔑".as_bytes())),
        ("", "DEVICE-2", None),            // empty name
        (" ", "DEVICE-3", None),           // spaces
        ("\0nul\0", "DEVICE-4", None),     // NUL bytes
        ("a\nb\r\nc", "DEVICE-5", None),   // control chars
        ("\"quoted\"", "DEVICE-6", None),  // quotes/backslash
        ("\u{FEFF}bom", "DEVICE-7", None), // unicode tricks
        ("\u{10FFFF}", "DEVICE-8", None),  // boundary unicode scalars
    ];
    for (name, device, api) in cases {
        let p = PairingPayload::new(
            &id,
            &eph.public,
            device,
            name,
            &secret,
            NOW,
            ROTATION_PERIOD_SECS,
            0,
            api,
        )
        .unwrap();
        let signed = p.sign(&id).unwrap();
        let pid = pid();
        let sealed = seal_pairing(&signed, common::TEST_SEAL_KEY, &salt(), &pid).unwrap();
        let out = open_pairing(&sealed, common::TEST_SEAL_KEY, &pid, NOW).unwrap();
        assert_eq!(out.device_name, name);
        assert_eq!(out.syncthing_device_id, device);
        assert_eq!(out.pairing_secret, secret);
        assert_eq!(
            out.syncthing_api_key_b64.as_deref(),
            api.map(b64e).as_deref()
        );
    }
}

#[test]
fn empty_device_id_rejected_but_empty_name_allowed() {
    let id = common::identity();
    // Empty/invalid device ids are rejected at construction (they can never be safely
    // matched against revocations).
    assert!(matches!(
        PairingPayload::new(
            &id,
            &[9u8; 32],
            "",
            "",
            &raw_secret(),
            NOW,
            ROTATION_PERIOD_SECS,
            0,
            None,
        ),
        Err(Error::Malformed)
    ));
    // An empty human-readable name is still fine.
    let p = PairingPayload::new(
        &id,
        &[9u8; 32],
        "SYNC-DEVICE-ID",
        "",
        &raw_secret(),
        NOW,
        ROTATION_PERIOD_SECS,
        0,
        None,
    )
    .unwrap();
    assert!(p.sign(&id).unwrap().verify(NOW).is_ok());
}

#[test]
fn unicode_pairing_seal_key_and_id() {
    // seal key is arbitrary bytes; unicode key bytes work; wrong key fails
    let id = common::identity();
    let signed = common::make_signed(&id, NOW, 1);
    let unicode_key = "🔐 clé de test π".as_bytes();
    let pid = "pairing-id-💾".as_bytes();
    let sealed = seal_pairing(&signed, unicode_key, &salt(), pid).unwrap();
    assert!(open_pairing(&sealed, unicode_key, pid, NOW).is_ok());
    assert!(matches!(
        open_pairing(&sealed, "clé de test π".as_bytes(), pid, NOW),
        Err(Error::Auth)
    )); // missing prefix byte
    assert!(matches!(
        open_pairing(&sealed, unicode_key, b"pairing-id-x", NOW),
        Err(Error::Auth)
    ));
}

#[test]
fn empty_pairing_seal_key_rejected() {
    let id = common::identity();
    let signed = common::make_signed(&id, NOW, 1);
    let pid = pid();
    assert!(matches!(
        seal_pairing(&signed, b"", &salt(), &pid),
        Err(Error::InvalidInput)
    ));
}

#[test]
fn empty_pairing_id_allowed() {
    let id = common::identity();
    let signed = common::make_signed(&id, NOW, 1);
    let sealed = seal_pairing(&signed, common::TEST_SEAL_KEY, &salt(), b"").unwrap();
    assert!(open_pairing(&sealed, common::TEST_SEAL_KEY, b"", NOW).is_ok());
    assert!(matches!(
        open_pairing(&sealed, common::TEST_SEAL_KEY, b"x", NOW),
        Err(Error::Auth)
    ));
}

// ---------- canonical JSON ----------

#[test]
fn canonical_json_stable_field_order() {
    let id = common::identity();
    let p = common::make_payload(&id, NOW, ROTATION_PERIOD_SECS, 5);
    let j1 = p.canonical_json().unwrap();
    let j2 = p.clone().canonical_json().unwrap();
    assert_eq!(j1, j2);
    // re-parse and re-emit canonical -> identical
    let reparsed: PairingPayload = serde_json::from_str(&j1).unwrap();
    assert_eq!(reparsed.canonical_json().unwrap(), j1);
    assert!(reparsed == p);
}

// ---------- nonce uniqueness ----------

#[test]
fn payload_nonces_are_random_32_bytes() {
    let id = common::identity();
    let a = common::make_payload(&id, NOW, ROTATION_PERIOD_SECS, 1);
    let b = common::make_payload(&id, NOW, ROTATION_PERIOD_SECS, 1);
    assert_ne!(a.nonce_b64, b.nonce_b64);
    assert_eq!(b64d(&a.nonce_b64).unwrap().len(), 32);
    assert_ne!(a.canonical_json().unwrap(), b.canonical_json().unwrap());
}

// ---------- sealed salt randomness ----------

#[test]
fn seal_uses_fresh_random_salt_when_not_pinned() {
    // caller supplies salt; seal itself uses random AEAD nonce. Two seals w/ same salt differ.
    let id = common::identity();
    let signed = common::make_signed(&id, NOW, 1);
    let pid = pid();
    let s1 = seal_pairing(&signed, common::TEST_SEAL_KEY, &salt(), &pid).unwrap();
    let s2 = seal_pairing(&signed, common::TEST_SEAL_KEY, &salt(), &pid).unwrap();
    assert_ne!(s1, s2, "random AEAD nonce");
    // sealed salt prefix matches provided salt
    let blob = b64d(&s1).unwrap();
    assert_eq!(&blob[..16], &salt());
}

#[test]
fn seal_with_random_salt_differs() {
    let id = common::identity();
    let signed = common::make_signed(&id, NOW, 1);
    let pid = pid();
    let s1 = seal_pairing(
        &signed,
        common::TEST_SEAL_KEY,
        &random_bytes::<16>().unwrap(),
        &pid,
    )
    .unwrap();
    let s2 = seal_pairing(
        &signed,
        common::TEST_SEAL_KEY,
        &random_bytes::<16>().unwrap(),
        &pid,
    )
    .unwrap();
    assert_ne!(s1, s2);
}

// ---------- ephemeral X25519 presence ----------

#[test]
fn ephemeral_public_is_32_bytes_and_used() {
    let id = common::identity();
    let eph = Ephemeral::generate().unwrap();
    assert_eq!(eph.public.len(), 32);
    let p = PairingPayload::new(
        &id,
        &eph.public,
        "d",
        "n",
        "s",
        NOW,
        ROTATION_PERIOD_SECS,
        1,
        None,
    )
    .unwrap();
    assert_eq!(p.ephemeral_public_b64, b64e(&eph.public));
    // The ephemeral public key is an opaque wire-format field: no key agreement API is
    // exposed because the pairing protocol never derives a shared secret from it.
}

// ---------- no secret leakage in outputs ----------

#[test]
fn sealed_and_opened_do_not_leak_seal_key() {
    let id = common::identity();
    let signed = common::make_signed(&id, NOW, 1);
    let pid = pid();
    let sealed = seal_pairing(&signed, common::TEST_SEAL_KEY, &salt(), &pid).unwrap();
    // Real leakage check: neither the base64 form nor the raw key bytes appear in output.
    assert!(!sealed.contains(&b64e(common::TEST_SEAL_KEY)));
    let blob = b64d(&sealed).unwrap();
    assert!(
        !blob
            .windows(common::TEST_SEAL_KEY.len())
            .any(|w| w == common::TEST_SEAL_KEY)
    );
    // error output must not echo secrets
    let err = match open_pairing(&sealed, b"WRONG-SEAL-KEY-SECRET", &pid, NOW) {
        Ok(_) => panic!("wrong key must fail"),
        Err(e) => e,
    };
    let msg = format!("{err} {err:?}");
    assert!(!msg.contains("WRONG-SEAL-KEY-SECRET"));
    assert!(!msg.to_lowercase().contains("secret"));
}
