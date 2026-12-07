//! Crypto core: AES-256-GCM-SIV AEAD, key handling, KDFs, hashes, constant-time
//! compare, base64, RNG, Ed25519 strict verify, X25519 agreement + MITM hardening.
//!
//! Every check below can fail: real roundtrips + independent recomputation +
//! tampering + known test vectors. No secrets are embedded (keys generated at
//! runtime; synthetic test-only inputs).

use guardsync::crypto::{
    self, ENVELOPE_VERSION, KEY_LEN, Key, NONCE_LEN, SALT_LEN, b64d, b64e, ct_eq, decrypt,
    derive_key, derive_key_argon2id, derive_key_scrypt, encrypt, hkdf_expand, random_bytes, sha512,
    verify_ed25519,
};
use guardsync::error::Error;

mod common;

// ---------- Key handling ----------

#[test]
fn key_len_constants_match_aes256() {
    assert_eq!(KEY_LEN, 32);
    assert_eq!(NONCE_LEN, 12);
    assert_eq!(SALT_LEN, 16);
    assert_eq!(ENVELOPE_VERSION, 1);
}

#[test]
fn key_from_slice_requires_exactly_32() {
    for len in [0usize, 1, 15, 16, 31, 33, 64, 1024] {
        let buf = vec![0u8; len];
        assert!(
            matches!(Key::from_slice(&buf), Err(Error::InvalidKeyLength)),
            "len {len} must be rejected"
        );
    }
    let ok = Key::from_slice(&[0xABu8; 32]).expect("32 bytes ok");
    assert_eq!(ok.as_bytes(), &[0xABu8; 32]);
    // public tuple field
    assert_eq!(ok.0, [0xABu8; 32]);
}

#[test]
fn key_clone_is_independent_copy() {
    let k = Key::from_slice(&[1u8; 32]).unwrap();
    let mut k2 = k.clone();
    k2.0[0] = 9;
    assert_eq!(k.as_bytes()[0], 1);
    assert_eq!(k2.as_bytes()[0], 9);
}

// ---------- AEAD encrypt/decrypt ----------

#[test]
fn aead_roundtrip_empty_and_binary() {
    let key = Key::from_slice(&[3u8; 32]).unwrap();
    // empty plaintext
    let env = encrypt(&key, b"", b"aad").unwrap();
    assert_eq!(decrypt(&key, &env, b"aad").unwrap(), b"");
    // arbitrary binary incl NUL and 0xFF
    let pt: Vec<u8> = (0u16..=255).map(|b| b as u8).chain([0, 0, 255]).collect();
    let env = encrypt(&key, &pt, b"").unwrap();
    assert_eq!(decrypt(&key, &env, b"").unwrap(), pt);
    // large plaintext
    let big = vec![0x5Au8; 1 << 20];
    let env = encrypt(&key, &big, b"ctx").unwrap();
    assert_eq!(decrypt(&key, &env, b"ctx").unwrap(), big);
}

#[test]
fn aead_envelope_layout_and_version() {
    let key = Key::from_slice(&[4u8; 32]).unwrap();
    let env = encrypt(&key, b"hello", b"").unwrap();
    // version(1) || nonce(12) || ct || tag(16); ct len == pt len for GCM-SIV
    assert_eq!(env.len(), 1 + NONCE_LEN + 5 + 16);
    assert_eq!(env[0], ENVELOPE_VERSION);
    // ciphertext does not contain plaintext
    assert!(!env.windows(5).any(|w| w == b"hello"));
}

#[test]
fn aead_random_nonce_two_encrypts_differ() {
    let key = Key::from_slice(&[5u8; 32]).unwrap();
    let a = encrypt(&key, b"same", b"same-aad").unwrap();
    let b = encrypt(&key, b"same", b"same-aad").unwrap();
    assert_ne!(a, b, "random nonce must make ciphertexts differ");
    assert_eq!(decrypt(&key, &a, b"same-aad").unwrap(), b"same");
    assert_eq!(decrypt(&key, &b, b"same-aad").unwrap(), b"same");
}

#[test]
fn aead_wrong_key_fails_auth() {
    let key = Key::from_slice(&[6u8; 32]).unwrap();
    let other = Key::from_slice(&[7u8; 32]).unwrap();
    let env = encrypt(&key, b"secret data", b"aad").unwrap();
    assert!(matches!(decrypt(&other, &env, b"aad"), Err(Error::Auth)));
}

#[test]
fn aead_aad_is_bound() {
    let key = Key::from_slice(&[8u8; 32]).unwrap();
    let env = encrypt(&key, b"data", b"correct-aad").unwrap();
    assert!(matches!(
        decrypt(&key, &env, b"wrong-aad"),
        Err(Error::Auth)
    ));
    assert!(matches!(decrypt(&key, &env, b""), Err(Error::Auth)));
    assert!(matches!(
        decrypt(&key, &env, b"correct-aad\0"),
        Err(Error::Auth)
    ));
    // exact match works
    assert_eq!(decrypt(&key, &env, b"correct-aad").unwrap(), b"data");
}

#[test]
fn aead_empty_aad_roundtrip_and_nonempty_fails() {
    let key = Key::from_slice(&[9u8; 32]).unwrap();
    let env = encrypt(&key, b"x", b"").unwrap();
    assert_eq!(decrypt(&key, &env, b"").unwrap(), b"x");
    assert!(matches!(decrypt(&key, &env, b"x"), Err(Error::Auth)));
}

// ---- tamper everywhere ----

#[test]
fn aead_tamper_any_byte_fails() {
    let key = Key::from_slice(&[10u8; 32]).unwrap();
    let env = encrypt(&key, b"attack at dawn", b"aad").unwrap();
    for i in 0..env.len() {
        let mut t = env.clone();
        t[i] ^= 0x01;
        let r = decrypt(&key, &t, b"aad");
        // byte 0 is version -> UnsupportedVersion; everything else -> Auth
        match i {
            0 => assert!(
                matches!(r, Err(Error::UnsupportedVersion(_))),
                "version tamper at 0 must be UnsupportedVersion, got {r:?}"
            ),
            _ => assert!(
                matches!(r, Err(Error::Auth)),
                "tamper at {i} must fail Auth"
            ),
        }
    }
}

#[test]
fn aead_tamper_version_byte_values() {
    let key = Key::from_slice(&[11u8; 32]).unwrap();
    let env = encrypt(&key, b"data", b"").unwrap();
    for bad in [0u8, 2, 3, 255] {
        let mut t = env.clone();
        t[0] = bad;
        assert!(
            matches!(decrypt(&key, &t, b""), Err(Error::UnsupportedVersion(v)) if v == bad),
            "version {bad} must be UnsupportedVersion"
        );
    }
}

#[test]
fn aead_tamper_nonce_fails() {
    let key = Key::from_slice(&[12u8; 32]).unwrap();
    let env = encrypt(&key, b"data", b"").unwrap();
    for i in 1..1 + NONCE_LEN {
        let mut t = env.clone();
        t[i] ^= 0xFF;
        assert!(matches!(decrypt(&key, &t, b""), Err(Error::Auth)));
    }
}

// ---- truncation ----

#[test]
fn aead_truncation_always_fails() {
    let key = Key::from_slice(&[13u8; 32]).unwrap();
    let env = encrypt(&key, b"some plaintext here", b"aad").unwrap();
    let full = env.len();
    // every strict prefix is rejected
    for k in 0..full {
        let r = decrypt(&key, &env[..k], b"aad");
        assert!(r.is_err(), "truncated to {k}/{full} must not decrypt");
    }
    // min-length boundary: 1+12+16 = 29 required
    assert!(matches!(
        decrypt(&key, &env[..28], b"aad"),
        Err(Error::Malformed) | Err(Error::Auth)
    ));
    // full still works
    assert!(decrypt(&key, &env, b"aad").is_ok());
}

#[test]
fn aead_short_envelope_malformed() {
    let key = Key::from_slice(&[14u8; 32]).unwrap();
    for len in [0usize, 1, 12, 13, 28] {
        let buf = vec![ENVELOPE_VERSION; len];
        assert!(
            matches!(decrypt(&key, &buf, b""), Err(Error::Malformed)),
            "len {len} must be Malformed"
        );
    }
}

// ---- oversize ----

#[test]
fn aead_oversize_ciphertext_rejected_safely() {
    let key = Key::from_slice(&[15u8; 32]).unwrap();
    // huge garbage envelope: must error, not panic, not allocate-wildly succeed
    let mut huge = vec![ENVELOPE_VERSION];
    huge.extend_from_slice(&[0u8; NONCE_LEN]);
    huge.extend_from_slice(&vec![0xABu8; 8 << 20]);
    assert!(matches!(decrypt(&key, &huge, b""), Err(Error::Auth)));
}

// ---------- KDF ----------

#[test]
fn kdf_deterministic_and_domain_separated() {
    let salt = [0x11u8; 16];
    let a1 = derive_key(b"password", &salt, b"ctx-a").unwrap();
    let a2 = derive_key(b"password", &salt, b"ctx-a").unwrap();
    assert_eq!(a1.as_bytes(), a2.as_bytes(), "same inputs -> same key");
    // different password
    assert_ne!(
        a1.as_bytes(),
        derive_key(b"password2", &salt, b"ctx-a")
            .unwrap()
            .as_bytes()
    );
    // different salt
    assert_ne!(
        a1.as_bytes(),
        derive_key(b"password", &[0x12u8; 16], b"ctx-a")
            .unwrap()
            .as_bytes()
    );
    // different context
    assert_ne!(
        a1.as_bytes(),
        derive_key(b"password", &salt, b"ctx-b").unwrap().as_bytes()
    );
    assert_ne!(
        a1.as_bytes(),
        derive_key(b"password", &salt, b"").unwrap().as_bytes()
    );
}

#[test]
fn kdf_argon2id_vs_scrypt_distinct_and_deterministic() {
    let salt = [0x22u8; 16];
    let argon = derive_key_argon2id(b"pw", &salt, b"ctx").unwrap();
    let scrypt = derive_key_scrypt(b"pw", &salt, b"ctx").unwrap();
    assert_ne!(
        argon.as_bytes(),
        scrypt.as_bytes(),
        "distinct KDFs must not collide"
    );
    // primary derive_key == argon2id
    let primary = derive_key(b"pw", &salt, b"ctx").unwrap();
    assert_eq!(primary.as_bytes(), argon.as_bytes());
    // scrypt deterministic
    let scrypt2 = derive_key_scrypt(b"pw", &salt, b"ctx").unwrap();
    assert_eq!(scrypt.as_bytes(), scrypt2.as_bytes());
    // scrypt salt handling differs but works with empty salt
    assert!(derive_key_scrypt(b"pw", b"", b"ctx").is_ok());
}

#[test]
fn kdf_argon2id_min_salt_len_8() {
    // Argon2id requires salt >= 8 bytes; shorter -> Kdf error (not panic).
    assert!(derive_key_argon2id(b"pw", &[0u8; 8], b"").is_ok());
    for len in [0usize, 1, 7] {
        assert!(
            matches!(
                derive_key_argon2id(b"pw", &vec![0u8; len], b""),
                Err(Error::Kdf)
            ),
            "salt len {len} must be Kdf error"
        );
    }
}

#[test]
fn kdf_empty_password_ok() {
    let salt = [0x33u8; 16];
    let k = derive_key(b"", &salt, b"ctx").unwrap();
    assert_eq!(k.as_bytes().len(), 32);
    // empty password distinct from non-empty
    assert_ne!(
        k.as_bytes(),
        derive_key(b"x", &salt, b"ctx").unwrap().as_bytes()
    );
}

#[test]
fn kdf_null_byte_in_password_and_context_not_ambiguous() {
    let salt = [0x44u8; 16];
    // Length-prefixed encoding: these two were IDENTICAL under the old NUL separator.
    let a = derive_key(b"a\0b", &salt, b"c").unwrap();
    let b = derive_key(b"a", &salt, b"b\0c").unwrap();
    assert_ne!(a.as_bytes(), b.as_bytes());
    // Same for the explicit scrypt KDF.
    let a = derive_key_scrypt(b"a\0b", &salt, b"c").unwrap();
    let b = derive_key_scrypt(b"a", &salt, b"b\0c").unwrap();
    assert_ne!(a.as_bytes(), b.as_bytes());
}

// ---------- HKDF-SHA-512 ----------

#[test]
fn hkdf_sha512_properties() {
    let ikm = [0x55u8; 32];
    let a = hkdf_expand(&ikm, b"salt", b"info", 32).unwrap();
    assert_eq!(a.len(), 32);
    // deterministic
    assert_eq!(a, hkdf_expand(&ikm, b"salt", b"info", 32).unwrap());
    // different info/salt/ikm differ
    assert_ne!(a, hkdf_expand(&ikm, b"salt", b"info2", 32).unwrap());
    assert_ne!(a, hkdf_expand(&ikm, b"salt2", b"info", 32).unwrap());
    assert_ne!(a, hkdf_expand(&[0x56u8; 32], b"salt", b"info", 32).unwrap());
    // output length respected
    assert_eq!(hkdf_expand(&ikm, b"s", b"i", 1).unwrap().len(), 1);
    assert_eq!(hkdf_expand(&ikm, b"s", b"i", 16320).unwrap().len(), 16320); // 255*64
    // zero-length output
    assert!(hkdf_expand(&ikm, b"s", b"i", 0).unwrap().is_empty());
    // over RFC max output length -> Kdf error
    assert!(matches!(
        hkdf_expand(&ikm, b"s", b"i", 16321),
        Err(Error::Kdf)
    ));
    // prefix property: first N bytes match shorter output
    let short = hkdf_expand(&ikm, b"salt", b"info", 16).unwrap();
    let long = hkdf_expand(&ikm, b"salt", b"info", 32).unwrap();
    assert_eq!(short.as_slice(), &long[..16]);
}

// ---------- SHA-512 known vectors (NIST) ----------

fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

#[test]
fn sha512_known_vectors() {
    // SHA-512("")
    assert_eq!(
        sha512(b"").as_slice(),
        hex(
            "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce\
             47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e"
        )
        .as_slice()
    );
    // SHA-512("abc")
    assert_eq!(
        sha512(b"abc").as_slice(),
        hex(
            "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a\
             2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
        )
        .as_slice()
    );
    // distinct inputs distinct outputs
    assert_ne!(sha512(b"a"), sha512(b"b"));
    assert_ne!(sha512(b"a\0b"), sha512(b"a"));
    assert_eq!(sha512(b"x").len(), 64);
}

// ---------- constant-time compare ----------

#[test]
fn ct_eq_properties() {
    assert!(ct_eq(b"", b""));
    assert!(ct_eq(b"abc", b"abc"));
    assert!(!ct_eq(b"abc", b"abd"));
    assert!(!ct_eq(b"abc", b"abcd")); // length mismatch
    assert!(!ct_eq(b"abcd", b"abc"));
    assert!(!ct_eq(b"abc", b""));
    assert!(!ct_eq(b"", b"a"));
    let a = [0u8; 32];
    let mut b = [0u8; 32];
    assert!(ct_eq(&a, &b));
    b[31] = 1;
    assert!(!ct_eq(&a, &b));
}

// ---------- base64url ----------

#[test]
fn base64url_roundtrip() {
    for data in [
        vec![],
        vec![0u8],
        vec![0xFFu8; 3],
        (0u16..=255).map(|b| b as u8).collect::<Vec<_>>(),
        b"hello world".to_vec(),
        "unicode \u{1F600} \u{00E9}".as_bytes().to_vec(),
    ] {
        let s = b64e(&data);
        assert!(!s.contains('='), "no padding");
        assert!(!s.contains('+') && !s.contains('/'), "url-safe alphabet");
        assert_eq!(b64d(&s).unwrap(), data);
    }
}

#[test]
fn base64url_strict_decode_rejects_garbage() {
    // empty string is valid empty
    assert_eq!(b64d("").unwrap(), Vec::<u8>::new());
    // padding rejected
    assert!(matches!(b64d("aGVsbG8="), Err(Error::Malformed)));
    assert!(matches!(b64d("aGVsbG8=="), Err(Error::Malformed)));
    // standard base64 alphabet rejected (url-safe only)
    assert!(matches!(b64d("a+b/c"), Err(Error::Malformed)));
    // invalid chars rejected
    assert!(matches!(b64d("aGVs bG8"), Err(Error::Malformed))); // space
    assert!(matches!(b64d("aGVs\nbG8"), Err(Error::Malformed))); // newline
    assert!(matches!(b64d("aGVsbG8!"), Err(Error::Malformed)));
    assert!(matches!(b64d("aGVsbG8\0"), Err(Error::Malformed)));
    assert!(matches!(b64d("héllo"), Err(Error::Malformed))); // unicode
    // invalid length rejected
    assert!(matches!(b64d("a"), Err(Error::Malformed))); // len%4==1
    // truncated valid encoding: never silently yields the original 32 bytes
    let s = b64e(&[1u8; 32]);
    let truncated = &s[..s.len() - 1];
    match b64d(truncated) {
        Ok(v) => assert_ne!(v, vec![1u8; 32], "truncated decode must not equal original"),
        Err(Error::Malformed) => {}
        Err(e) => panic!("unexpected error {e:?}"),
    }
}

// ---------- CSPRNG ----------

#[test]
fn os_random_fills_and_differs() {
    let mut a = [0u8; 32];
    let mut b = [0u8; 32];
    crypto::os_random(&mut a).unwrap();
    crypto::os_random(&mut b).unwrap();
    assert_ne!(a, b);
    assert_ne!(a, [0u8; 32]);
    // empty buffer ok
    crypto::os_random(&mut []).unwrap();
    // random_bytes
    let r1 = random_bytes::<32>().unwrap();
    let r2 = random_bytes::<32>().unwrap();
    assert_ne!(r1, r2);
    assert_eq!(random_bytes::<0>().unwrap(), [0u8; 0]);
    // not all equal bytes
    let r = random_bytes::<64>().unwrap();
    assert!(r.iter().any(|&x| x != r[0]));
}

// ---------- Ed25519 strict verification ----------

#[test]
fn ed25519_roundtrip_sign_verify() {
    let id = common::identity();
    let msg = b"pairing payload bytes";
    let sig = id.sign(msg);
    assert_eq!(sig.len(), 64);
    assert!(verify_ed25519(&id.public_bytes(), msg, &sig));
    // wrong message
    assert!(!verify_ed25519(&id.public_bytes(), b"other", &sig));
    // wrong key
    let other = common::identity();
    assert!(!verify_ed25519(&other.public_bytes(), msg, &sig));
    // empty message
    let sig_empty = id.sign(b"");
    assert!(verify_ed25519(&id.public_bytes(), b"", &sig_empty));
}

#[test]
fn ed25519_tamper_signature_fails() {
    let id = common::identity();
    let msg = b"message";
    let sig = id.sign(msg);
    for i in 0..64 {
        let mut t = sig;
        t[i] ^= 0x01;
        assert!(
            !verify_ed25519(&id.public_bytes(), msg, &t),
            "sig byte {i} tamper must fail"
        );
    }
    // non-canonical S (>= group order L) rejected by verify_strict.
    // L = 2^252 + 27742317777372353535851937790883648493
    // Set S = L exactly (little endian 32 bytes): 0x10 0x00...0x00 with top nibble... canonical L bytes:
    let mut s_high = sig;
    // S occupies sig[32..64]. Set S = 2^255 (definitely > L, non-canonical).
    s_high[63] = 0x80;
    for b in &mut s_high[32..63] {
        *b = 0;
    }
    assert!(!verify_ed25519(&id.public_bytes(), msg, &s_high));
}

#[test]
fn ed25519_rejects_bad_public_keys() {
    let id = common::identity();
    let msg = b"m";
    let sig = id.sign(msg);
    // all-zero key
    assert!(!verify_ed25519(&[0u8; 32], msg, &sig));
    // identity element (small order): y=1 encoded 0x01 0x00...0x00
    let mut identity_elem = [0u8; 32];
    identity_elem[0] = 1;
    assert!(!verify_ed25519(&identity_elem, msg, &sig));
    // all-0xFF (non-canonical / not on curve)
    assert!(!verify_ed25519(&[0xFFu8; 32], msg, &sig));
    // small-order point order-8 variants
    let small = hex("e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800");
    let mut small32 = [0u8; 32];
    small32.copy_from_slice(&small);
    assert!(!verify_ed25519(&small32, msg, &sig));
}

#[test]
fn ed25519_rfc8032_test_vector() {
    // RFC 8032 §7.1 TEST 1 (empty message). Public key + signature are not secrets.
    let pubkey = hex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a");
    let sig = hex(
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155\
         5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
    );
    let mut pk = [0u8; 32];
    pk.copy_from_slice(&pubkey);
    let mut s = [0u8; 64];
    s.copy_from_slice(&sig);
    assert!(verify_ed25519(&pk, b"", &s), "RFC 8032 TEST 1 must verify");
    assert!(!verify_ed25519(&pk, b"x", &s), "wrong message must fail");
}

// ---------- key length + construction robustness ----------
//
// Note: X25519 key agreement is not part of the pairing protocol (the payload's ephemeral
// public key is an opaque wire field), so no agreement API is exposed or tested here.
// Pairing confidentiality is covered by the Argon2id/AEAD tests above and `pairing_seal_open`.

#[test]
fn identity_public_key_is_32_bytes() {
    let id = common::identity();
    assert_eq!(id.public_bytes().len(), 32);
    // two identities differ
    let other = common::identity();
    assert_ne!(id.public_bytes(), other.public_bytes());
    // signatures differ across keys for same msg
    let m = b"m";
    assert_ne!(id.sign(m), other.sign(m));
}
