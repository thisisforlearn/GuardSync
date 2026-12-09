//! Black-box integration tests for the QR v2 passphrase-sealed pairing payload
//! (`guardsync_desktop::qr_interop`).
//!
//! Only the module's public API is used: [`seal_qr_v2`], [`open_qr_v2`], the
//! [`PairingQrPayload`] fields and the two wire constants. The tests pin the wire format
//! documented for Android interop:
//!
//! ```text
//! text     = "guardsync-pair:v2:" + base64url_nopad(salt16 || envelope)
//! envelope = version(1)=1 || nonce(12) || ciphertext || tag(16)   // AES-256-GCM
//! key      = PBKDF2-HMAC-SHA256(passphrase_utf8, salt, 210_000, 32)
//! ```
//!
//! The PBKDF2 known-answer vectors are the ones from the Android
//! `QrPairingTest.kt` (originally computed with Python
//! `hashlib.pbkdf2_hmac('sha256', ...)`); they are checked here with an independent
//! from-scratch PBKDF2 built on `hmac` + `sha2`, never by asking the module under test.
//!
//! No file I/O, no network, fixed timestamps only.

use guardsync::crypto::{b64d, b64e};
use guardsync_desktop::qr_interop::{
    open_qr_v2, open_qr_v2_with_pairing_id, open_qr_v2_with_seen_set, seal_qr_v2,
    seal_qr_v2_with_pairing_id, PairingQrPayload, QrReplaySeenSet, PBKDF2_ITERATIONS, QR_PREFIX_V2,
};

/// Fixed creation time for every payload (no wall clock in tests).
const CREATED: i64 = 1_700_000_000;
/// Default payload lifetime used by most tests.
const EXPIRES: i64 = CREATED + 3600;
/// Android `QrPairing.MAX_FUTURE_SKEW_SECS`: bounded clock skew allowed for `createdUnix`.
const MAX_FUTURE_SKEW_SECS: i64 = 300;
/// 183-day rotation bound, pinned numerically — deliberately NOT imported
/// from `guardsync::rotation`, so a core-side change cannot silently
/// re-pin this wire-format test.
const ROTATION_PERIOD_SECS: i64 = 183 * 86_400;

fn passphrase() -> Vec<char> {
    "correct horse battery staple".chars().collect()
}

fn payload() -> PairingQrPayload {
    PairingQrPayload {
        version: 1,
        device_id: "device-1".to_string(),
        device_name: "Test phone".to_string(),
        // Hardcoded base64url literals for [0x11;32] / [0x22;32] / [0x33;32]
        // (Python `base64.urlsafe_b64encode(...).rstrip(b'=')`), NOT produced
        // by any encoder under test.
        identity_public_b64: "ERERERERERERERERERERERERERERERERERERERERERE".to_string(),
        ephemeral_public_b64: "IiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiI".to_string(),
        created_unix: CREATED,
        expires_unix: EXPIRES,
        nonce_b64: "MzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzM".to_string(),
        counter: 0,
    }
}

/// Seal the standard payload with the standard passphrase.
fn sealed() -> String {
    seal_qr_v2(&payload(), &passphrase()).expect("seal standard payload")
}

/// Decode the base64url body of a v2 QR text (the part after the prefix).
fn body_bytes(text: &str) -> Vec<u8> {
    let body = text.strip_prefix(QR_PREFIX_V2).expect("v2 prefix present");
    b64d(body).expect("body is base64url")
}

/// (Time rejections are pinned to their *exact* error variants at each call
/// site below — `Expired` for expiry/rotation/max-age, `NotYetValid` for
/// future-skew — never "any time-ish error".)

// ---------------------------------------------------------------------------
// Wire constants
// ---------------------------------------------------------------------------

#[test]
fn constants_pin_the_android_wire_format() {
    assert_eq!(QR_PREFIX_V2, "guardsync-pair:v2:");
    // Android `QrPairing.PBKDF2_ITERATIONS`; changing it silently breaks interop.
    assert_eq!(PBKDF2_ITERATIONS, 210_000);
    assert_eq!(ROTATION_PERIOD_SECS, 15_811_200);
}

// ---------------------------------------------------------------------------
// Seal / open
// ---------------------------------------------------------------------------

#[test]
fn seal_open_roundtrip_preserves_every_field() {
    let p = payload();
    let text = seal_qr_v2(&p, &passphrase()).expect("seal");
    assert!(text.starts_with(QR_PREFIX_V2), "v2 prefix must be present");
    let opened = open_qr_v2(&text, &passphrase(), CREATED + 1, None).expect("open");
    assert_eq!(opened, p);

    // Non-ASCII device strings must survive the JSON + UTF-8 roundtrip unchanged.
    let unicode = PairingQrPayload {
        device_id: "device-😀".to_string(),
        device_name: "Phone 😀🚀".to_string(),
        ..payload()
    };
    let text = seal_qr_v2(&unicode, &passphrase()).expect("seal unicode");
    assert_eq!(
        open_qr_v2(&text, &passphrase(), CREATED + 1, None).expect("open unicode"),
        unicode
    );
}

#[test]
fn body_is_unpadded_base64url_with_salt_and_versioned_envelope() {
    let raw = body_bytes(&sealed());

    // salt16 || version(1) || nonce(12) || ciphertext || tag(16)
    assert!(
        raw.len() > 16 + 1 + 12 + 16,
        "body must carry salt, envelope and a non-empty ciphertext, got {} bytes",
        raw.len()
    );
    // Envelope version byte, bound as AAD by the AEAD.
    assert_eq!(raw[16], 1, "envelope version must be 1");

    let body = sealed();
    let body = body.strip_prefix(QR_PREFIX_V2).expect("prefix");
    assert!(
        body.chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_'),
        "body must be base64url-only (no padding, no '+' or '/'): {body}"
    );
    assert!(!body.contains('='), "base64url must be unpadded");
}

#[test]
fn salt_is_fresh_per_seal() {
    let a = body_bytes(&sealed());
    let b = body_bytes(&sealed());
    assert_ne!(&a[..16], &b[..16], "each seal must use a fresh random salt");
    // Full bodies (and the GCM nonce at salt||version offset) must differ
    // across seals, not just the salt prefix.
    assert_ne!(a, b, "full sealed bodies must differ across seals");
    assert_ne!(
        &a[17..29],
        &b[17..29],
        "each seal must use a fresh random GCM nonce"
    );
}

// ---------------------------------------------------------------------------
// Authentication failures
// ---------------------------------------------------------------------------

#[test]
fn wrong_passphrase_fails_with_auth() {
    let text = sealed();
    let wrong: Vec<char> = "wrong passphrase".chars().collect();
    assert!(
        matches!(
            open_qr_v2(&text, &wrong, CREATED + 1, None),
            Err(guardsync::Error::Auth)
        ),
        "a wrong passphrase must fail AEAD authentication with Auth"
    );
}

#[test]
fn flipped_body_byte_fails() {
    let raw = body_bytes(&sealed());

    // Flip a nonce byte (first and last nonce bytes: salt16 || ver1 || nonce12).
    for idx in [17usize, 28] {
        let mut tampered = raw.clone();
        tampered[idx] ^= 0x01;
        let text = format!("{QR_PREFIX_V2}{}", b64e(&tampered));
        assert!(
            matches!(
                open_qr_v2(&text, &passphrase(), CREATED + 1, None),
                Err(guardsync::Error::Auth)
            ),
            "flipped nonce byte at {idx} must fail authentication"
        );
    }

    // Flip a ciphertext/tag byte.
    let mut tampered = raw.clone();
    let last = tampered.len() - 1;
    tampered[last] ^= 0x01;
    let text = format!("{QR_PREFIX_V2}{}", b64e(&tampered));
    assert!(
        matches!(
            open_qr_v2(&text, &passphrase(), CREATED + 1, None),
            Err(guardsync::Error::Auth)
        ),
        "flipped ciphertext/tag byte must fail authentication"
    );

    // Flip a salt byte: a different key must not authenticate either.
    let mut tampered = raw;
    tampered[0] ^= 0x01;
    let text = format!("{QR_PREFIX_V2}{}", b64e(&tampered));
    assert!(
        matches!(
            open_qr_v2(&text, &passphrase(), CREATED + 1, None),
            Err(guardsync::Error::Auth)
        ),
        "flipped salt byte must derive a different key and fail authentication"
    );
}

#[test]
fn truncated_body_fails() {
    let raw = body_bytes(&sealed());
    // Structural truncation (decoded body < salt16 + minimum envelope 29 =
    // 45 bytes): Malformed, before any key derivation.
    for keep in [0usize, 1, 15, 16, 29, 44] {
        let text = format!("{QR_PREFIX_V2}{}", b64e(&raw[..keep]));
        assert!(
            matches!(
                open_qr_v2(&text, &passphrase(), CREATED + 1, None),
                Err(guardsync::Error::Malformed)
            ),
            "body truncated to {keep} of {} bytes must be Malformed",
            raw.len()
        );
    }
    // Tag-only / mid-ciphertext truncation: structurally intact envelope,
    // so AEAD authentication fails with Auth.
    for keep in [raw.len() - 1, raw.len() / 2] {
        assert!(
            keep >= 45,
            "test premise: {keep} must retain a structurally valid envelope"
        );
        let text = format!("{QR_PREFIX_V2}{}", b64e(&raw[..keep]));
        assert!(
            matches!(
                open_qr_v2(&text, &passphrase(), CREATED + 1, None),
                Err(guardsync::Error::Auth)
            ),
            "body truncated to {keep} of {} bytes must be Auth",
            raw.len()
        );
    }
}

#[test]
fn open_rejects_missing_prefix_and_empty_body() {
    let pp = passphrase();
    for text in [
        "not-a-guardsync-qr".to_string(),
        "guardsync-pair:v1:AAAA".to_string(),
        QR_PREFIX_V2.to_string(),
        format!("{QR_PREFIX_V2}!!!"),
    ] {
        assert!(
            matches!(
                open_qr_v2(&text, &pp, CREATED + 1, None),
                Err(guardsync::Error::Malformed)
            ),
            "malformed input must be Malformed: {text:?}"
        );
    }

    // Oversized bodies are refused with Malformed (DoS bound) before any
    // expensive key derivation: over the encoded cap, and over the decoded
    // 32 KiB cap while still under the encoded cap.
    let oversized = format!("{QR_PREFIX_V2}{}", "A".repeat(70_000));
    assert!(matches!(
        open_qr_v2(&oversized, &pp, CREATED + 1, None),
        Err(guardsync::Error::Malformed)
    ));
    let decoded_oversized = format!("{QR_PREFIX_V2}{}", "A".repeat(43_692));
    assert!(matches!(
        open_qr_v2(&decoded_oversized, &pp, CREATED + 1, None),
        Err(guardsync::Error::Malformed)
    ));
}

// ---------------------------------------------------------------------------
// Time boundaries (fixed now)
// ---------------------------------------------------------------------------

#[test]
fn expiry_boundary_is_exclusive() {
    let text = sealed();
    assert!(open_qr_v2(&text, &passphrase(), CREATED, None).is_ok());
    assert!(open_qr_v2(&text, &passphrase(), EXPIRES - 1, None).is_ok());
    assert!(
        matches!(
            open_qr_v2(&text, &passphrase(), EXPIRES, None),
            Err(guardsync::Error::Expired)
        ),
        "expiresUnix reached must be exactly Expired"
    );
}

#[test]
fn rotation_boundary_is_exclusive() {
    // Expiry far beyond the rotation bound so rotation is the binding constraint.
    let p = PairingQrPayload {
        expires_unix: CREATED + 2 * ROTATION_PERIOD_SECS,
        ..payload()
    };
    let text = seal_qr_v2(&p, &passphrase()).expect("seal");
    assert!(open_qr_v2(
        &text,
        &passphrase(),
        CREATED + ROTATION_PERIOD_SECS - 1,
        None
    )
    .is_ok());
    assert!(
        matches!(
            open_qr_v2(&text, &passphrase(), CREATED + ROTATION_PERIOD_SECS, None),
            Err(guardsync::Error::Expired)
        ),
        "183-day rotation period elapsed must be exactly Expired"
    );
}

#[test]
fn created_in_future_allowed_only_within_clock_skew() {
    let text = sealed();
    // Exactly at the documented skew bound: createdUnix == now + MAX_FUTURE_SKEW_SECS.
    assert!(open_qr_v2(&text, &passphrase(), CREATED - MAX_FUTURE_SKEW_SECS, None).is_ok());
    // One second beyond it is rejected with exactly NotYetValid.
    assert!(matches!(
        open_qr_v2(
            &text,
            &passphrase(),
            CREATED - MAX_FUTURE_SKEW_SECS - 1,
            None,
        ),
        Err(guardsync::Error::NotYetValid)
    ));
}

#[test]
fn max_age_boundary() {
    let text = sealed();
    assert!(open_qr_v2(&text, &passphrase(), CREATED, Some(100)).is_ok());
    // Age == max_age is still accepted; one second more is not.
    assert!(open_qr_v2(&text, &passphrase(), CREATED + 100, Some(100)).is_ok());
    assert!(
        matches!(
            open_qr_v2(&text, &passphrase(), CREATED + 101, Some(100)),
            Err(guardsync::Error::Expired)
        ),
        "older than maxAgeSecs must be exactly Expired"
    );
    // Zero max age only accepts the creation second itself.
    assert!(open_qr_v2(&text, &passphrase(), CREATED, Some(0)).is_ok());
    assert!(matches!(
        open_qr_v2(&text, &passphrase(), CREATED + 1, Some(0)),
        Err(guardsync::Error::Expired)
    ));
    // `None` applies no extra age bound; the payload expiry still does.
    assert!(open_qr_v2(&text, &passphrase(), EXPIRES - 1, None).is_ok());
}

// ---------------------------------------------------------------------------
// Passphrase policy
// ---------------------------------------------------------------------------

#[test]
fn empty_passphrase_rejected() {
    let empty: Vec<char> = Vec::new();
    assert!(
        matches!(
            seal_qr_v2(&payload(), &empty),
            Err(guardsync::Error::InvalidInput)
        ),
        "sealing with an empty passphrase must be exactly InvalidInput"
    );
    let text = sealed();
    assert!(
        matches!(
            open_qr_v2(&text, &empty, CREATED + 1, None),
            Err(guardsync::Error::InvalidInput)
        ),
        "opening with an empty passphrase must be exactly InvalidInput"
    );
}

#[test]
fn seven_char_passphrase_rejected() {
    let short: Vec<char> = "abcdefg".chars().collect();
    assert_eq!(short.len(), 7);
    assert!(
        matches!(
            seal_qr_v2(&payload(), &short),
            Err(guardsync::Error::InvalidInput)
        ),
        "sealing with a 7-char passphrase must be InvalidInput (minimum is 8)"
    );
    let text = sealed();
    assert!(
        matches!(
            open_qr_v2(&text, &short, CREATED + 1, None),
            Err(guardsync::Error::InvalidInput)
        ),
        "opening with a 7-char passphrase must be InvalidInput (minimum is 8)"
    );
}

#[test]
fn eight_char_passphrase_accepted() {
    // Android documents MIN_PASSPHRASE_CHARS = 8; interop requires the desktop module
    // to accept the same minimum, so this is the shortest accepted passphrase.
    let min: Vec<char> = "abcdefgh".chars().collect();
    assert_eq!(min.len(), 8);
    let text = seal_qr_v2(&payload(), &min).expect("8-char passphrase is the documented minimum");
    assert_eq!(
        open_qr_v2(&text, &min, CREATED + 1, None).expect("open with 8-char passphrase"),
        payload()
    );
}

// ---------------------------------------------------------------------------
// Independently derived AEAD / full-QR known-answer vectors
// ---------------------------------------------------------------------------
//
// Derivation (Python 3.12, `cryptography` 50.0.2 AESGCM +
// `hashlib.pbkdf2_hmac`; NO expected value was produced by the Rust module):
//   salt = bytes(range(16)), nonce = bytes(range(0x10, 0x1c))
//   key  = pbkdf2_hmac('sha256', b'correct horse battery staple', salt,
//                      210_000, 32)
//        = 18465cade096c185b5f60765891fca3f74477e23fd9b6fc88faf7831a91753ac
//   plain= canonical JSON below (314 bytes, hardcoded b64 fields)
//   ct   = AESGCM(key).encrypt(nonce, plain, aad=b'\x01' [+ pairing_id])
//   qr   = 'guardsync-pair:v2:' + b64url_nopad(salt||\x01||nonce||ct||tag)
const KAT_QR: &str = "guardsync-pair:v2:AAECAwQFBgcICQoLDA0ODwEQERITFBUWFxgZGhtizcOcwuED9qmh1u-pIvKLlSbZynpV4XrVa0CUel4Mwmy7ysOQ8G6LOShVh3osoTm1617-0PB8bDftiOphTaGXj_PWfSHjq8lVErIo3O8QDhbeaf88G7AuhjPiVUwucHNJbQdTmBCMwwljLSGbE-dMOyVZArE6yz042OL_8wOYvu554lcuo56KvyD4rX5a3bK8-RWYyYe_8_-CxWTJKJuIN_bTTPeEJKAT5xVgABWheJQQRJUta2LSMNc602jgwVI6gOB44xe8tQa_imBdOkJWjYHnHucyusIu4UNx2wjsOMFWIqtbsbtZJ0FaFh0btK6zXqjrfMBVPJnHc6dd7bb0a1mGHMEOXTE7ysAhTEl0sZclTs3C8jh3nw0vH-jrE03Iz-VZKnZpOy51jhZweu3KKPw2v8edmxZKopz5A5Bv4PICMz6knxhFERQ";
const KAT_QR_WITH_PAIRING_ID: &str = "guardsync-pair:v2:AAECAwQFBgcICQoLDA0ODwEQERITFBUWFxgZGhtizcOcwuED9qmh1u-pIvKLlSbZynpV4XrVa0CUel4Mwmy7ysOQ8G6LOShVh3osoTm1617-0PB8bDftiOphTaGXj_PWfSHjq8lVErIo3O8QDhbeaf88G7AuhjPiVUwucHNJbQdTmBCMwwljLSGbE-dMOyVZArE6yz042OL_8wOYvu554lcuo56KvyD4rX5a3bK8-RWYyYe_8_-CxWTJKJuIN_bTTPeEJKAT5xVgABWheJQQRJUta2LSMNc602jgwVI6gOB44xe8tQa_imBdOkJWjYHnHucyusIu4UNx2wjsOMFWIqtbsbtZJ0FaFh0btK6zXqjrfMBVPJnHc6dd7bb0a1mGHMEOXTE7ysAhTEl0sZclTs3C8jh3nw0vH-jrE03Iz-VZKnZpOy51jhZweu3KKPw2v8edmxZKoprGexFbdKM_U1PYxBsSlgE";

fn kat_payload() -> PairingQrPayload {
    PairingQrPayload {
        version: 1,
        device_id: "device-kat".to_string(),
        device_name: "KAT Phone".to_string(),
        identity_public_b64: "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE".to_string(),
        ephemeral_public_b64: "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI".to_string(),
        created_unix: CREATED,
        expires_unix: CREATED + 3600,
        nonce_b64: "AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM".to_string(),
        counter: 7,
    }
}

#[test]
fn python_derived_full_qr_known_answer_opens() {
    // End-to-end: this exact string was produced by Python, never by
    // `seal_qr_v2`, so opening it pins PBKDF2 + AES-256-GCM + AAD layout +
    // base64url + JSON parsing against an independent implementation.
    assert_eq!(
        open_qr_v2(KAT_QR, &passphrase(), CREATED + 1, None).expect("open python-derived QR"),
        kat_payload()
    );
    assert!(matches!(
        open_qr_v2(
            KAT_QR,
            &"wrong passphrase".chars().collect::<Vec<_>>(),
            CREATED + 1,
            None
        ),
        Err(guardsync::Error::Auth)
    ));
}

#[test]
fn python_derived_pairing_id_known_answer_binds_aad() {
    let pairing_id: Vec<u8> = (0u8..16).collect();
    assert_eq!(
        open_qr_v2_with_pairing_id(
            KAT_QR_WITH_PAIRING_ID,
            &passphrase(),
            CREATED + 1,
            None,
            &pairing_id
        )
        .expect("open python pairing-id QR"),
        kat_payload()
    );
    // Without the pairing id, or with a wrong one, AEAD must fail.
    assert!(matches!(
        open_qr_v2(KAT_QR_WITH_PAIRING_ID, &passphrase(), CREATED + 1, None),
        Err(guardsync::Error::Auth)
    ));
    assert!(matches!(
        open_qr_v2_with_pairing_id(
            KAT_QR_WITH_PAIRING_ID,
            &passphrase(),
            CREATED + 1,
            None,
            &[9u8; 16]
        ),
        Err(guardsync::Error::Auth)
    ));
    // Empty pairing id == no pairing id (AAD is exactly [1]).
    assert_eq!(
        open_qr_v2_with_pairing_id(KAT_QR, &passphrase(), CREATED + 1, None, &[])
            .expect("empty pairing id"),
        kat_payload()
    );
    // Wrapper roundtrip cross-check.
    let sealed = seal_qr_v2_with_pairing_id(&kat_payload(), &passphrase(), &pairing_id)
        .expect("seal with pairing id");
    assert!(matches!(
        open_qr_v2(&sealed, &passphrase(), CREATED + 1, None),
        Err(guardsync::Error::Auth)
    ));
    assert_eq!(
        open_qr_v2_with_pairing_id(&sealed, &passphrase(), CREATED + 1, None, &pairing_id)
            .expect("open wrapper"),
        kat_payload()
    );
}

#[test]
fn exactly_max_sealed_bytes_with_version2_is_unsupported_version() {
    // Pins `>` (not `>=`): exactly 32 KiB decoded reaches the version check.
    let mut raw = vec![0u8; 32 * 1024];
    raw[16] = 2;
    let text = format!("{QR_PREFIX_V2}{}", b64e(&raw));
    assert!(
        matches!(
            open_qr_v2(&text, &passphrase(), CREATED + 1, None),
            Err(guardsync::Error::UnsupportedVersion(2))
        ),
        "exactly MAX_SEALED_BYTES with envelope version 2 must be UnsupportedVersion(2)"
    );
    // One byte over the decoded cap is Malformed.
    let mut raw = vec![0u8; 32 * 1024 + 1];
    raw[16] = 2;
    let text = format!("{QR_PREFIX_V2}{}", b64e(&raw));
    assert!(matches!(
        open_qr_v2(&text, &passphrase(), CREATED + 1, None),
        Err(guardsync::Error::Malformed)
    ));
}

/// Seal raw JSON with a test-local, independent sealer (own PBKDF2 below +
/// the `aes_gcm` crate directly, fixed salt/nonce, AAD `[1]`). Used to craft
/// authentic-but-invalid JSON without the module under test.
fn seal_json_independently(json: &str) -> String {
    use aes_gcm::aead::{consts::U12, Aead, Payload};
    use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
    let salt: Vec<u8> = (0u8..16).collect();
    let nonce_bytes: Vec<u8> = (0x10u8..0x1c).collect();
    let key = pbkdf2_hmac_sha256(b"correct horse battery staple", &salt, 210_000, 32);
    let cipher = Aes256Gcm::new_from_slice(&key).expect("test key");
    let nonce: &Nonce<U12> = <&Nonce<U12>>::try_from(nonce_bytes.as_slice()).expect("test nonce");
    let aad = [1u8];
    let ciphertext = cipher
        .encrypt(
            nonce,
            Payload {
                msg: json.as_bytes(),
                aad: &aad,
            },
        )
        .expect("test encrypt");
    let mut body = Vec::new();
    body.extend_from_slice(&salt);
    body.push(1);
    body.extend_from_slice(&nonce_bytes);
    body.extend_from_slice(&ciphertext);
    format!("{QR_PREFIX_V2}{}", b64e(&body))
}

#[test]
fn json_strictness_is_enforced_on_open() {
    let base = format!(
        "{{\"version\":1,\"deviceId\":\"device-1\",\"deviceName\":\"Test phone\",\
         \"identityPublicB64\":\"ERERERERERERERERERERERERERERERERERERERERERE\",\
         \"ephemeralPublicB64\":\"IiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiI\",\
         \"createdUnix\":{},\"expiresUnix\":{},\
         \"nonceB64\":\"MzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzM\",\"counter\":0}}",
        CREATED, EXPIRES
    );
    assert_eq!(
        open_qr_v2(
            &seal_json_independently(&base),
            &passphrase(),
            CREATED + 1,
            None
        )
        .expect("independently sealed base json opens"),
        payload()
    );
    let cases: Vec<(&str, String)> = vec![
        (
            "duplicate known key",
            base.replace("\"counter\":0}", "\"counter\":0,\"counter\":1}"),
        ),
        ("trailing content", format!("{base} {{\"x\":1}}")),
        (
            "wrong type (counter string)",
            base.replace("\"counter\":0", "\"counter\":\"0\""),
        ),
        (
            "missing field (counter)",
            base.replace(",\"counter\":0}", "}"),
        ),
        ("array root", "[1,2,3]".to_string()),
    ];
    for (name, json) in cases {
        let text = seal_json_independently(&json);
        assert!(
            matches!(
                open_qr_v2(&text, &passphrase(), CREATED + 1, None),
                Err(guardsync::Error::Malformed)
            ),
            "{name} must be Malformed"
        );
    }
}

#[test]
fn noncanonical_base64url_trailing_bits_are_rejected() {
    // The payload nonce [0x33;32] canonically ends in 'M' (sextet 12 =
    // 001100, 2 trailing bits zero). 'N' (13 = 001101) decodes to the same
    // bytes in a lenient decoder but has non-zero trailing bits: strict
    // base64url (Android parity) must reject it as Malformed.
    let json = format!(
        "{{\"version\":1,\"deviceId\":\"device-1\",\"deviceName\":\"Test phone\",\
         \"identityPublicB64\":\"ERERERERERERERERERERERERERERERERERERERERERE\",\
         \"ephemeralPublicB64\":\"IiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiI\",\
         \"createdUnix\":{},\"expiresUnix\":{},\
         \"nonceB64\":\"MzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzN\",\"counter\":0}}",
        CREATED, EXPIRES
    );
    let text = seal_json_independently(&json);
    assert!(
        matches!(
            open_qr_v2(&text, &passphrase(), CREATED + 1, None),
            Err(guardsync::Error::Malformed)
        ),
        "non-canonical trailing bits in nonceB64 must be Malformed"
    );
}

#[test]
fn replay_seen_set_records_only_after_validation() {
    let text = sealed();
    let mut seen = QrReplaySeenSet::new();
    // Failed validation (wrong passphrase / expired) records nothing.
    assert!(matches!(
        open_qr_v2_with_seen_set(
            &text,
            &"wrong passphrase".chars().collect::<Vec<_>>(),
            CREATED + 1,
            None,
            &mut seen
        ),
        Err(guardsync::Error::Auth)
    ));
    assert_eq!(seen.len(), 0);
    assert!(matches!(
        open_qr_v2_with_seen_set(&text, &passphrase(), EXPIRES, None, &mut seen),
        Err(guardsync::Error::Expired)
    ));
    assert_eq!(seen.len(), 0);
    // Success records; a second open of the same QR is exactly Replay.
    assert_eq!(
        open_qr_v2_with_seen_set(&text, &passphrase(), CREATED + 1, None, &mut seen)
            .expect("first open"),
        payload()
    );
    assert_eq!(seen.len(), 1);
    assert!(matches!(
        open_qr_v2_with_seen_set(&text, &passphrase(), CREATED + 2, None, &mut seen),
        Err(guardsync::Error::Replay)
    ));
    // The plain functions keep their historical (non-recording) behaviour:
    // no process-global seen-set was introduced.
    assert!(open_qr_v2(&text, &passphrase(), CREATED + 2, None).is_ok());
}

// ---------------------------------------------------------------------------
// PBKDF2-HMAC-SHA256 cross-language vectors
// ---------------------------------------------------------------------------

/// Independent PBKDF2-HMAC-SHA256 (RFC 8018) built directly on `hmac` + `sha2`.
///
/// Deliberately *not* a call into the module under test: the Android vectors are checked
/// against this implementation, not against the code they are meant to pin. (The
/// `pbkdf2` crate's default feature set has no SHA-256 implementation wired up, so the
/// block function is written out here.)
fn pbkdf2_hmac_sha256(password: &[u8], salt: &[u8], iterations: u32, dk_len: usize) -> Vec<u8> {
    use hmac::{Hmac, Mac};
    use sha2::Sha256;

    fn prf(key: &[u8], data: &[u8]) -> [u8; 32] {
        type HmacSha256 = Hmac<Sha256>;
        let mut mac = HmacSha256::new_from_slice(key).expect("HMAC accepts any key length");
        mac.update(data);
        let digest = mac.finalize().into_bytes();
        let mut out = [0u8; 32];
        out.copy_from_slice(&digest);
        out
    }

    assert!(iterations > 0, "PBKDF2 needs at least one iteration");
    let mut out = Vec::with_capacity(dk_len);
    let mut block_index: u32 = 1;
    while out.len() < dk_len {
        let mut salt_block = salt.to_vec();
        salt_block.extend_from_slice(&block_index.to_be_bytes());

        let mut u = prf(password, &salt_block);
        let mut t = u;
        for _ in 1..iterations {
            u = prf(password, &u);
            for (a, b) in t.iter_mut().zip(u.iter()) {
                *a ^= *b;
            }
        }
        out.extend_from_slice(&t);
        block_index += 1;
    }
    out.truncate(dk_len);
    out
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(s, "{b:02x}");
    }
    s
}

#[test]
fn pbkdf2_hmac_sha256_matches_android_known_answers() {
    // Reused verbatim from the Android `QrPairingTest.pbkdf2KnownAnswers` (which
    // computed them independently with Python hashlib.pbkdf2_hmac('sha256', ...)).
    // They pin the KDF the v2 QR wire format depends on.

    // Single 32-byte block, one iteration.
    assert_eq!(
        hex(&pbkdf2_hmac_sha256(b"password", b"salt", 1, 32)),
        "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b"
    );
    // Many iterations over the same block.
    assert_eq!(
        hex(&pbkdf2_hmac_sha256(b"password", b"salt", 4096, 32)),
        "c5e478d59288c841aa530db6845c4c8d962893a001ce4e11a4963873aa98134a"
    );
    // UTF-8 passphrase (non-ASCII + emoji) exercises the passphrase encoder.
    assert_eq!(
        hex(&pbkdf2_hmac_sha256(
            "pässwörd🔑".as_bytes(),
            &(0u8..16).collect::<Vec<u8>>(),
            1000,
            32,
        )),
        "339eab60dcacd656b47c0438e67be0995b1857004689c42dbea50df1b2a75a9d"
    );
    // dkLen=64 spans two SHA-256 blocks.
    assert_eq!(
        hex(&pbkdf2_hmac_sha256(b"password", b"salt", 2, 64)),
        "ae4d0c95af6b46d32d0adff928f06dd02a303f8ef3c251dfd6e2d85a95474c43\
         830651afcb5c862f0b249bd031f7a67520d136470f5ec271ece91c07773253d9"
    );
}
