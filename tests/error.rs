//! `Error` type: variants, Display strings, no secret material in messages,
//! `Result` alias, serde-error mapping. Every check can fail.

use guardsync::crypto::{Key, b64d, decrypt, encrypt};
use guardsync::error::{Error, Result};
use guardsync::keystore::{open_secret, seal_secret};
use guardsync::pairing::{SignedPairing, open_pairing};

mod common;

fn err_of<T>(r: Result<T>) -> Error {
    r.err().expect("expected Err")
}

#[test]
fn all_variants_construct_and_display() {
    let variants = [
        (Error::Auth, "authentication failed"),
        (Error::Kdf, "key derivation failed"),
        (Error::Rng, "secure randomness unavailable"),
        (Error::Malformed, "malformed input"),
        (Error::UnsupportedVersion(7), "unsupported version 7"),
        (Error::BadSignature, "signature verification failed"),
        (Error::Replay, "replayed message"),
        (
            Error::StaleTimestamp,
            "message timestamp outside allowed clock skew",
        ),
        (Error::NotYetValid, "message timestamp is not valid yet"),
        (Error::Revoked, "sender is revoked"),
        (Error::InvalidInput, "invalid input"),
        (Error::RotationRequired, "key rotation required"),
        (Error::Serde, "serialization failed"),
        (Error::InvalidKeyLength, "invalid key length"),
        (Error::Expired, "pairing payload expired"),
    ];
    for (e, expected) in variants {
        assert_eq!(format!("{e}"), expected);
        assert!(!format!("{e}").is_empty());
        // Debug also non-empty
        assert!(!format!("{e:?}").is_empty());
    }
}

#[test]
fn unsupported_version_carries_byte() {
    for v in [0u8, 1, 2, 200, 255] {
        let e = Error::UnsupportedVersion(v);
        assert_eq!(format!("{e}"), format!("unsupported version {v}"));
    }
}

#[test]
#[allow(clippy::unnecessary_literal_unwrap)] // deliberately exercises the Result alias
fn result_alias_works() {
    let ok: Result<u32> = Ok(1);
    let err: Result<u32> = Err(Error::Auth);
    assert!(ok.is_ok() && err.is_err());
    assert_eq!(ok.unwrap(), 1);
    // From<serde_json::Error> -> Serde
    let serde_err = serde_json::from_str::<serde_json::Value>("not json").unwrap_err();
    let mapped: Error = serde_err.into();
    assert!(matches!(mapped, Error::Serde));
}

#[test]
fn errors_never_contain_secret_material() {
    // Trigger each error kind with a marked secret in scope; message must not echo it.
    const SECRET: &[u8] = b"TOPSECRET_MARKER_DEADBEEF";
    let key = Key::from_slice(&[1u8; 32]).unwrap();

    let cases: Vec<Error> = vec![
        // wrong password
        err_of(open_secret(
            SECRET,
            b"name",
            &seal_secret(b"real", b"name", b"x").unwrap(),
        )),
        // wrong name
        err_of(open_secret(
            b"real",
            SECRET,
            &seal_secret(b"real", b"name", b"x").unwrap(),
        )),
        // wrong key AEAD
        {
            let env = encrypt(&key, b"x", b"").unwrap();
            err_of(decrypt(&Key::from_slice(&[2u8; 32]).unwrap(), &env, b""))
        },
        // wrong AAD
        {
            let env = encrypt(&key, b"x", SECRET).unwrap();
            err_of(decrypt(&key, &env, b""))
        },
        // invalid key length
        err_of(Key::from_slice(SECRET)),
        // malformed base64
        err_of(b64d("!!!")),
        // malformed sealed
        err_of(open_pairing("!!!", SECRET, b"pid", 0)),
        // bad signature
        err_of(
            SignedPairing {
                payload_json: "{}".into(),
                sig_b64: "AAAA".into(),
                signer_public_b64: "AAAA".into(),
            }
            .verify(0),
        ),
    ];

    let marker = String::from_utf8_lossy(SECRET).to_string();
    for e in &cases {
        let display = format!("{e}");
        let debug = format!("{e:?}");
        assert!(
            !display.contains(&marker),
            "Display leaked secret: {display}"
        );
        assert!(!debug.contains(&marker), "Debug leaked secret: {debug}");
        assert!(!display.contains("TOPSECRET"), "Display leaked marker");
        assert!(!debug.contains("TOPSECRET"), "Debug leaked marker");
    }
}

#[test]
fn serde_error_maps_to_serde_variant_not_raw_message() {
    // malformed payload_json (but valid sig structure) -> Serde, message generic
    let id = common::identity();
    let signed = common::wrap_raw_json(&id, "definitely not json".into());
    match signed.verify(0) {
        Err(Error::Serde) => {}
        Err(e) => panic!("expected Serde, got Err {e:?}"),
        Ok(_) => panic!("expected Serde, got Ok"),
    }
}
