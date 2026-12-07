//! Keystore: `seal_secret` / `open_secret`. Encrypted-at-rest GSK1 blob.
//! Wrong password, wrong name, tamper, truncation, oversize, unicode, empty,
//! nothing-in-clear, versioning, MAX caps, no secret leakage. All checks can fail.

use guardsync::crypto::NONCE_LEN;
use guardsync::error::Error;
use guardsync::keystore::{
    self, BLOB_VER_LEN, BLOB_VERSION, ENV_VER_LEN, MAGIC, MAGIC_LEN, MAX_NAME_LEN,
    MAX_PASSWORD_LEN, MAX_SECRET_LEN, MIN_BLOB_LEN, TAG_LEN, open_secret, seal_secret, zeroize_buf,
};

mod common;

const PW: &[u8] = common::TEST_PASSWORD;
const NAME: &[u8] = common::TEST_NAME;

// ---------- constants ----------

#[test]
fn keystore_constants() {
    assert_eq!(MAGIC, b"GSK1");
    assert_eq!(MAGIC_LEN, 4);
    assert_eq!(BLOB_VER_LEN, 1);
    assert_eq!(BLOB_VERSION, 1);
    assert_eq!(ENV_VER_LEN, 1);
    assert_eq!(TAG_LEN, 16);
    assert_eq!(
        MIN_BLOB_LEN,
        MAGIC_LEN + BLOB_VER_LEN + guardsync::crypto::SALT_LEN + ENV_VER_LEN + NONCE_LEN + TAG_LEN
    );
    assert_eq!(MIN_BLOB_LEN, 50);
    assert_eq!(MAX_NAME_LEN, 4096);
    assert_eq!(MAX_PASSWORD_LEN, 4096);
    assert_eq!(MAX_SECRET_LEN, 16 * 1024 * 1024);
}

// ---------- roundtrip ----------

#[test]
fn roundtrip_basic() {
    let secret = b"my 128-char pairing secret would go here...";
    let blob = seal_secret(PW, NAME, secret).unwrap();
    let out = open_secret(PW, NAME, &blob).unwrap();
    assert_eq!(out.as_slice(), secret);
}

#[test]
fn blob_format_magic_version_salt() {
    let blob = seal_secret(PW, NAME, b"secret").unwrap();
    assert!(blob.len() >= MIN_BLOB_LEN);
    assert_eq!(&blob[..MAGIC_LEN], MAGIC); // magic GSK1
    assert_eq!(blob[MAGIC_LEN], BLOB_VERSION); // version
    // salt random at offset 5..21, env follows
    assert_eq!(blob.len(), MIN_BLOB_LEN + 6); // secret len 6
}

#[test]
fn empty_secret_roundtrip() {
    let blob = seal_secret(PW, NAME, b"").unwrap();
    assert_eq!(blob.len(), MIN_BLOB_LEN);
    let out = open_secret(PW, NAME, &blob).unwrap();
    assert!(out.is_empty());
}

#[test]
fn empty_password_rejected() {
    // An empty password gives no protection; the keystore rejects it explicitly.
    assert!(matches!(
        seal_secret(b"", NAME, b"secret"),
        Err(Error::InvalidInput)
    ));
    let blob = seal_secret(PW, NAME, b"secret").unwrap();
    assert!(matches!(
        open_secret(b"", NAME, &blob),
        Err(Error::InvalidInput)
    ));
    // non-empty wrong password still fails authentication
    assert!(matches!(open_secret(b"x", NAME, &blob), Err(Error::Auth)));
}

#[test]
fn empty_name_allowed() {
    let blob = seal_secret(PW, b"", b"secret").unwrap();
    let out = open_secret(PW, b"", &blob).unwrap();
    assert_eq!(out.as_slice(), b"secret");
    assert!(matches!(open_secret(PW, b"x", &blob), Err(Error::Auth)));
}

#[test]
fn binary_secret_roundtrip_including_nul_and_0xff() {
    let secret: Vec<u8> = (0u16..=255)
        .map(|b| b as u8)
        .chain([0, 0, 255, 0])
        .collect();
    let blob = seal_secret(PW, NAME, &secret).unwrap();
    let out = open_secret(PW, NAME, &blob).unwrap();
    assert_eq!(out.as_slice(), secret.as_slice());
}

#[test]
fn large_secret_roundtrip() {
    let secret = vec![0xABu8; 1 << 20]; // 1 MiB
    let blob = seal_secret(PW, NAME, &secret).unwrap();
    let out = open_secret(PW, NAME, &blob).unwrap();
    assert_eq!(out.as_slice(), secret.as_slice());
}

#[test]
fn unicode_password_name_secret_roundtrip() {
    let pw = "pässwörd-🔐-密码".as_bytes();
    let name = "näme-名前-💾".as_bytes();
    let secret = "sëcret-🔑-秘密".as_bytes();
    let blob = seal_secret(pw, name, secret).unwrap();
    let out = open_secret(pw, name, &blob).unwrap();
    assert_eq!(out.as_slice(), secret);
    // exact-match required
    assert!(matches!(
        open_secret("pässwörd-🔐-密码 ".as_bytes(), name, &blob),
        Err(Error::Auth)
    ));
    assert!(matches!(
        open_secret(pw, "näme-名前-x".as_bytes(), &blob),
        Err(Error::Auth)
    ));
}

// ---------- randomization ----------

#[test]
fn two_seals_differ_random_salt_and_nonce() {
    let a = seal_secret(PW, NAME, b"secret").unwrap();
    let b = seal_secret(PW, NAME, b"secret").unwrap();
    assert_ne!(a, b);
    // both open
    assert_eq!(open_secret(PW, NAME, &a).unwrap().as_slice(), b"secret");
    assert_eq!(open_secret(PW, NAME, &b).unwrap().as_slice(), b"secret");
    // salt region differs (offset 5..21)
    assert_ne!(&a[5..21], &b[5..21]);
}

// ---------- wrong password ----------

#[test]
fn wrong_password_fails_auth() {
    let blob = seal_secret(PW, NAME, b"secret").unwrap();
    for wrong in [
        b"wrong".as_slice(),
        b"TEST-ONLY-not-a-real-password ".as_slice(),
        &[0u8; 4096][..],
    ] {
        assert!(
            matches!(open_secret(wrong, NAME, &blob), Err(Error::Auth)),
            "wrong password must fail"
        );
    }
    // one byte different
    let mut pw = PW.to_vec();
    pw[0] ^= 0x01;
    assert!(matches!(open_secret(&pw, NAME, &blob), Err(Error::Auth)));
    // correct works
    assert!(open_secret(PW, NAME, &blob).is_ok());
}

#[test]
fn wrong_name_fails_auth() {
    let blob = seal_secret(PW, NAME, b"secret").unwrap();
    for wrong in [
        b"other".as_slice(),
        b"".as_slice(),
        b"TEST-ONLY-name ".as_slice(),
        &[0u8; 4096][..],
    ] {
        assert!(matches!(open_secret(PW, wrong, &blob), Err(Error::Auth)));
    }
    assert!(matches!(
        open_secret(PW, b"test-only-name", &blob),
        Err(Error::Auth)
    )); // case-sensitive
}

// ---------- tamper ----------

#[test]
fn tamper_any_byte_fails() {
    let blob = seal_secret(PW, NAME, b"secret data here").unwrap();
    let n = blob.len();
    for i in 0..n {
        let mut t = blob.clone();
        t[i] ^= 0x01;
        assert!(
            open_secret(PW, NAME, &t).is_err(),
            "tamper byte {i} must fail"
        );
    }
}

#[test]
fn tamper_magic_fails_malformed() {
    let blob = seal_secret(PW, NAME, b"secret").unwrap();
    for bad in [
        b"XXXX".as_slice(),
        b"GSK2".as_slice(),
        b"gsk1".as_slice(),
        b"GSK1".as_slice(),
    ] {
        let mut t = blob.clone();
        t[..4].copy_from_slice(bad);
        let r = open_secret(PW, NAME, &t);
        if bad == b"GSK1" {
            assert!(r.is_ok()); // unchanged magic ok
        } else {
            assert!(
                matches!(r, Err(Error::Malformed)),
                "magic {bad:?} must be Malformed"
            );
        }
    }
}

#[test]
fn tamper_version_fails_unsupported() {
    let blob = seal_secret(PW, NAME, b"secret").unwrap();
    for bad in [0u8, 2, 255] {
        let mut t = blob.clone();
        t[MAGIC_LEN] = bad;
        assert!(matches!(open_secret(PW, NAME, &t), Err(Error::UnsupportedVersion(v)) if v == bad));
    }
}

#[test]
fn tamper_salt_fails_auth() {
    let blob = seal_secret(PW, NAME, b"secret").unwrap();
    let salt_start = MAGIC_LEN + BLOB_VER_LEN;
    for i in salt_start..salt_start + guardsync::crypto::SALT_LEN {
        let mut t = blob.clone();
        t[i] ^= 0xFF;
        assert!(matches!(open_secret(PW, NAME, &t), Err(Error::Auth)));
    }
}

#[test]
fn tamper_aead_envelope_version_fails() {
    let blob = seal_secret(PW, NAME, b"secret").unwrap();
    let env_ver_idx = MAGIC_LEN + BLOB_VER_LEN + guardsync::crypto::SALT_LEN; // ==21
    let mut t = blob.clone();
    t[env_ver_idx] = t[env_ver_idx].wrapping_add(1);
    assert!(matches!(
        open_secret(PW, NAME, &t),
        Err(Error::UnsupportedVersion(_)) | Err(Error::Auth)
    ));
}

#[test]
fn tamper_tag_and_ciphertext_fails_auth() {
    let blob = seal_secret(PW, NAME, b"secret").unwrap();
    let n = blob.len();
    // last byte is tag; flip
    let mut t = blob.clone();
    t[n - 1] ^= 0x01;
    assert!(matches!(open_secret(PW, NAME, &t), Err(Error::Auth)));
}

// ---------- truncation ----------

#[test]
fn truncation_always_fails() {
    let blob = seal_secret(PW, NAME, b"secret").unwrap();
    let n = blob.len();
    for k in 0..n {
        assert!(
            open_secret(PW, NAME, &blob[..k]).is_err(),
            "truncated to {k}/{n}"
        );
    }
    // full works
    assert!(open_secret(PW, NAME, &blob).is_ok());
}

#[test]
fn min_len_boundary() {
    // exactly MIN_BLOB_LEN-1 -> Malformed
    let blob = seal_secret(PW, NAME, b"").unwrap();
    assert_eq!(blob.len(), MIN_BLOB_LEN);
    assert!(matches!(
        open_secret(PW, NAME, &blob[..MIN_BLOB_LEN - 1]),
        Err(Error::Malformed)
    ));
}

#[test]
fn oversized_blob_rejected_before_kdf() {
    // Valid magic/version/salt but larger than the maximum possible secret: rejected as
    // Malformed by the size bound (without it this would run the KDF and fail Auth).
    let mut blob = seal_secret(PW, NAME, b"x").unwrap();
    blob.resize(MIN_BLOB_LEN + MAX_SECRET_LEN + 1, 0);
    assert!(matches!(
        open_secret(PW, NAME, &blob),
        Err(Error::Malformed)
    ));
}

#[test]
fn appended_byte_fails() {
    let blob = seal_secret(PW, NAME, b"secret").unwrap();
    let mut t = blob.clone();
    t.push(0x00);
    assert!(matches!(open_secret(PW, NAME, &t), Err(Error::Auth)));
    let mut t = blob.clone();
    t.extend_from_slice(&[0u8; 100]);
    assert!(matches!(open_secret(PW, NAME, &t), Err(Error::Auth)));
}

// ---------- oversize / malformed ----------

#[test]
fn oversize_password_rejected() {
    let big_pw = vec![b'a'; MAX_PASSWORD_LEN + 1];
    assert!(matches!(
        seal_secret(&big_pw, NAME, b"secret"),
        Err(Error::Malformed)
    ));
    let blob = seal_secret(PW, NAME, b"secret").unwrap();
    assert!(matches!(
        open_secret(&big_pw, NAME, &blob),
        Err(Error::Malformed)
    ));
    // boundary: exactly MAX works
    let max_pw = vec![b'a'; MAX_PASSWORD_LEN];
    let blob = seal_secret(&max_pw, NAME, b"secret").unwrap();
    assert!(open_secret(&max_pw, NAME, &blob).is_ok());
}

#[test]
fn oversize_name_rejected() {
    let big_name = vec![b'a'; MAX_NAME_LEN + 1];
    assert!(matches!(
        seal_secret(PW, &big_name, b"secret"),
        Err(Error::Malformed)
    ));
    let blob = seal_secret(PW, NAME, b"secret").unwrap();
    assert!(matches!(
        open_secret(PW, &big_name, &blob),
        Err(Error::Malformed)
    ));
    // boundary
    let max_name = vec![b'a'; MAX_NAME_LEN];
    let blob = seal_secret(PW, &max_name, b"secret").unwrap();
    assert!(open_secret(PW, &max_name, &blob).is_ok());
}

#[test]
fn oversize_secret_rejected() {
    let big_secret = vec![0u8; MAX_SECRET_LEN + 1];
    assert!(matches!(
        seal_secret(PW, NAME, &big_secret),
        Err(Error::Malformed)
    ));
    // boundary: exactly MAX roundtrips
    let max_secret = vec![0xCDu8; MAX_SECRET_LEN];
    let blob = seal_secret(PW, NAME, &max_secret).unwrap();
    assert_eq!(
        open_secret(PW, NAME, &blob).unwrap().as_slice(),
        max_secret.as_slice()
    );
}

#[test]
fn malformed_blobs_rejected_no_panic() {
    let cases: Vec<Vec<u8>> = vec![
        vec![],
        vec![0u8; 4],
        vec![0u8; 50],
        b"GSK1".to_vec(),
        {
            let mut v = vec![0u8; 50];
            v[..4].copy_from_slice(MAGIC);
            v
        },
        {
            let mut v = seal_secret(PW, NAME, b"s").unwrap();
            v[4] = 9;
            v
        },
    ];
    for (i, b) in cases.iter().enumerate() {
        assert!(open_secret(PW, NAME, b).is_err(), "malformed blob {i}");
    }
    // huge garbage blob (>= MIN) errors not panic
    let huge = vec![0u8; 1 << 20];
    assert!(open_secret(PW, NAME, &huge).is_err());
    let mut huge = seal_secret(PW, NAME, b"s").unwrap();
    huge.extend_from_slice(&vec![0u8; 1 << 20]);
    assert!(open_secret(PW, NAME, &huge).is_err());
}

// ---------- nothing in clear ----------

#[test]
fn nothing_secret_in_clear() {
    let secret = b"PLAINTEXT_MARKER_12345_UNIQUE";
    let pw_marker = b"PASSWORD_MARKER_UNIQUE_67890";
    let name_marker = b"NAME_MARKER_UNIQUE";
    let blob = seal_secret(pw_marker, name_marker, secret).unwrap();
    let s = String::from_utf8_lossy(&blob);
    assert!(!s.contains("PLAINTEXT_MARKER_12345_UNIQUE"));
    assert!(!s.contains("PASSWORD_MARKER_UNIQUE_67890")); // password not stored
    assert!(!blob.windows(secret.len()).any(|w| w == secret));
    assert!(!blob.windows(pw_marker.len()).any(|w| w == pw_marker));
    // name is AAD + KDF context, NOT stored in clear in blob
    assert!(!blob.windows(name_marker.len()).any(|w| w == name_marker));
    // secret marker not in error output either
    let err = open_secret(pw_marker, name_marker, &blob[..blob.len() - 1])
        .expect_err("truncated must fail");
    assert!(!format!("{err} {err:?}").contains("PLAINTEXT_MARKER"));
}

// ---------- no secret leakage in errors ----------

#[test]
fn errors_carry_no_secret() {
    let blob = seal_secret(PW, NAME, b"secret").unwrap();
    let err = open_secret(b"WRONG-PW-MARKER", NAME, &blob).expect_err("wrong pw must fail");
    let msg = format!("{err} {err:?}").to_lowercase();
    assert!(!msg.contains("wrong-pw-marker"));
    assert!(!msg.contains("secret"));
}

// ---------- zeroize helpers ----------

#[test]
fn zeroize_buf_zeroes() {
    let mut b = *b"sensitive-data";
    zeroize_buf(&mut b);
    assert!(b.iter().all(|&x| x == 0));
}

#[test]
fn fill_random_fills() {
    let mut buf = [0u8; 32];
    keystore::fill_random(&mut buf).unwrap();
    assert!(buf.iter().any(|&x| x != 0));
}

// ---------- name as AAD context separation ----------

#[test]
fn name_domain_separation() {
    // same secret sealed under name A can't open under name B; and two names produce independent keys
    let a = seal_secret(PW, b"name-a", b"secret").unwrap();
    let b = seal_secret(PW, b"name-b", b"secret").unwrap();
    assert!(open_secret(PW, b"name-a", &a).is_ok());
    assert!(open_secret(PW, b"name-b", &a).is_err());
    assert!(open_secret(PW, b"name-a", &b).is_err());
}
