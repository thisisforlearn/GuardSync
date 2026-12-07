//! Locally-encrypted secret storage format.
//!
//! The secret is encrypted with **AES-256-GCM-SIV** under a key derived with **Argon2id**
//! (the explicit `scrypt` alternative lives in `crypto`) from a user password + random salt.
//! Nothing secret is written in clear.
//! On Android the resulting blob is stored in app-private storage AND wrapped with an
//! Android Keystore/hardware key by the platform layer; on desktop in the OS keyring.
//! This module produces the portable encrypted blob; it never stores plaintext.
//!
//! Hardening: `zeroize::Zeroizing`; `zeroize_buf` uses `Zeroize`; length caps; no `unwrap` on
//! attacker-controlled slices; named constants; no key/secret in `Error`. Caller should zeroize
//! `master_password` and not log it; `name` is not secret but is AAD + KDF context.

use zeroize::{Zeroize, Zeroizing};

use crate::crypto::{Key, NONCE_LEN, SALT_LEN, decrypt, encrypt, os_random, random_bytes};
use crate::error::{Error, Result};

/// Blob magic.
pub const MAGIC: &[u8; 4] = b"GSK1";
/// Blob version.
pub const BLOB_VERSION: u8 = 1;
/// AEAD tag length.
pub const TAG_LEN: usize = 16;
/// envelope version length.
pub const ENV_VER_LEN: usize = 1;
/// magic length.
pub const MAGIC_LEN: usize = 4;
/// blob version length.
pub const BLOB_VER_LEN: usize = 1;
/// Minimum sealed blob length.
pub const MIN_BLOB_LEN: usize =
    MAGIC_LEN + BLOB_VER_LEN + SALT_LEN + ENV_VER_LEN + NONCE_LEN + TAG_LEN;
/// Max sizes (DoS resistance).
/// Max name (AAD/KDF context) length.
pub const MAX_NAME_LEN: usize = 4096;
/// Max secret length (DoS resistance).
pub const MAX_SECRET_LEN: usize = 16 * 1024 * 1024;
/// Max password length.
pub const MAX_PASSWORD_LEN: usize = 4096;

/// Encrypt `secret` under `master_password`, binding `name` as AAD.
/// Output: `MAGIC(4) || version(1) || salt(16) || envelope`.
pub fn seal_secret(master_password: &[u8], name: &[u8], secret: &[u8]) -> Result<Vec<u8>> {
    check_lengths(master_password, name, secret)?;
    let salt = random_bytes::<SALT_LEN>()?;
    let key = derive(master_password, &salt, name)?;
    let env = encrypt(&key, secret, name)?;
    let mut out = Vec::with_capacity(MAGIC_LEN + BLOB_VER_LEN + SALT_LEN + env.len());
    out.extend_from_slice(MAGIC);
    out.push(BLOB_VERSION);
    out.extend_from_slice(&salt);
    out.extend_from_slice(&env);
    Ok(out)
}

/// Decrypt a blob produced by [`seal_secret`]. Returns `Zeroizing<Vec<u8>>`.
pub fn open_secret(master_password: &[u8], name: &[u8], blob: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    check_password(master_password)?;
    if master_password.len() > MAX_PASSWORD_LEN || name.len() > MAX_NAME_LEN {
        return Err(Error::Malformed);
    }
    if blob.len() < MIN_BLOB_LEN {
        return Err(Error::Malformed);
    }
    // Hard upper bound before the KDF (an attacker-supplied blob could otherwise be huge).
    if blob.len() > MIN_BLOB_LEN.saturating_add(MAX_SECRET_LEN) {
        return Err(Error::Malformed);
    }
    if &blob[..MAGIC_LEN] != MAGIC {
        return Err(Error::Malformed);
    }
    let ver = blob[MAGIC_LEN];
    if ver != BLOB_VERSION {
        return Err(Error::UnsupportedVersion(ver));
    }
    let salt_start = MAGIC_LEN + BLOB_VER_LEN;
    let salt: [u8; SALT_LEN] = blob[salt_start..salt_start + SALT_LEN]
        .try_into()
        .map_err(|_| Error::Malformed)?;
    let env = &blob[salt_start + SALT_LEN..];
    let key = derive(master_password, &salt, name)?;
    let plain = decrypt(&key, env, name)?;
    Ok(Zeroizing::new(plain))
}

fn check_lengths(master_password: &[u8], name: &[u8], secret: &[u8]) -> Result<()> {
    check_password(master_password)?;
    if master_password.len() > MAX_PASSWORD_LEN {
        return Err(Error::Malformed);
    }
    if name.len() > MAX_NAME_LEN {
        return Err(Error::Malformed);
    }
    if secret.len() > MAX_SECRET_LEN {
        return Err(Error::Malformed);
    }
    Ok(())
}

/// An empty password is rejected here (not left to the caller): an empty password offers no
/// protection and made `seal`/`open` trivially usable with no user input.
fn check_password(master_password: &[u8]) -> Result<()> {
    if master_password.is_empty() {
        return Err(Error::InvalidInput);
    }
    Ok(())
}

fn derive(master_password: &[u8], salt: &[u8], name: &[u8]) -> Result<Key> {
    let mut ctx = Vec::with_capacity(name.len() + 16);
    ctx.extend_from_slice(b"guardsync-keystore");
    ctx.extend_from_slice(name);
    crate::crypto::derive_key(master_password, salt, &ctx)
}

/// Zero-fill helper using `zeroize` (not elidable).
pub fn zeroize_buf(b: &mut [u8]) {
    b.zeroize();
}

/// Fill buffer with OS randomness (re-export).
pub fn fill_random(b: &mut [u8]) -> Result<()> {
    os_random(b)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip() {
        let blob = seal_secret(b"pw", b"pairing_secret", b"top secret 128char...").unwrap();
        let out = open_secret(b"pw", b"pairing_secret", &blob).unwrap();
        assert_eq!(out.as_slice(), b"top secret 128char...".as_slice());
    }

    #[test]
    fn empty_secret_roundtrip() {
        let blob = seal_secret(b"pw", b"name", b"").unwrap();
        assert_eq!(blob.len(), MIN_BLOB_LEN);
        let out = open_secret(b"pw", b"name", &blob).unwrap();
        assert!(out.is_empty());
    }

    #[test]
    fn wrong_password_fails() {
        let blob = seal_secret(b"pw", b"name", b"secret").unwrap();
        assert!(matches!(
            open_secret(b"nope", b"name", &blob),
            Err(Error::Auth)
        ));
    }

    #[test]
    fn wrong_name_fails() {
        let blob = seal_secret(b"pw", b"name", b"secret").unwrap();
        assert!(matches!(
            open_secret(b"pw", b"other", &blob),
            Err(Error::Auth)
        ));
    }

    #[test]
    fn tamper_fails() {
        let mut blob = seal_secret(b"pw", b"name", b"secret").unwrap();
        let n = blob.len();
        blob[n - 1] ^= 0x01;
        assert!(matches!(
            open_secret(b"pw", b"name", &blob),
            Err(Error::Auth)
        ));
    }

    #[test]
    fn truncated_fails() {
        let blob = seal_secret(b"pw", b"name", b"secret").unwrap();
        assert!(matches!(
            open_secret(b"pw", b"name", &blob[..blob.len() - 1]),
            Err(Error::Auth)
        ));
        assert!(matches!(
            open_secret(b"pw", b"name", &blob[..5]),
            Err(Error::Malformed)
        ));
    }

    #[test]
    fn nothing_in_clear() {
        let blob = seal_secret(b"pw", b"name", b"PLAINTEXT_MARKER_12345").unwrap();
        let s = String::from_utf8_lossy(&blob);
        assert!(!s.contains("PLAINTEXT_MARKER_12345"));
    }

    #[test]
    fn zeroize_buf_works() {
        let mut b = *b"secret";
        zeroize_buf(&mut b);
        assert_eq!(b, [0u8; 6]);
    }
}
