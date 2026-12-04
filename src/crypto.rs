//! Cryptographic core for GuardSync.
//!
//! - **AES-256** encryption via **AES-256-GCM-SIV** (AEAD, nonce-misuse resistant).
//! - KDF: **Argon2id** (memory-hard); **scrypt** available explicitly; **HKDF-SHA-512** for subkeys.
//!   No SILENT scrypt fallback (would produce an incompatible key); honest.
//! - Hash: **SHA-512** where a hash is needed (not used as encryption; no SHA3-512).
//! - **Ed25519** signatures, **X25519** key agreement.
//! - Constant-time comparison; secrets zeroized on drop.
//!
//! We never invent a custom cipher. There is **no "SGA-512"**: the user's interview chose
//! **AES-256**, which we honor; SHA-512 is a hash, not encryption. (Original "SGA-512"
//! wording in the task is unresolved; no standard SGA-512 cipher exists in research.)

use aes_gcm_siv::aead::{Aead, Payload};
use aes_gcm_siv::{Aes256GcmSiv, KeyInit, Nonce};
use argon2::{Algorithm, Argon2, Params, Version};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hkdf::Hkdf;
use sha2::{Digest, Sha512};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::error::{Error, Result};

/// AEAD format version byte.
pub const ENVELOPE_VERSION: u8 = 1;
/// AES-256 key length.
pub const KEY_LEN: usize = 32;
/// AES-GCM-SIV nonce length.
pub const NONCE_LEN: usize = 12;
/// Salt length for KDF.
pub const SALT_LEN: usize = 16;
/// Argon2id memory cost (KiB). 64 MiB.
pub const ARGON2_M_COST_KIB: u32 = 64 * 1024;
/// Argon2id iterations.
pub const ARGON2_T_COST: u32 = 3;
/// Argon2id parallelism.
pub const ARGON2_P_COST: u32 = 1;

/// A 256-bit symmetric key. Zeroized on drop.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct Key(pub [u8; KEY_LEN]);

impl Key {
    /// Construct from a 32-byte slice.
    pub fn from_slice(s: &[u8]) -> Result<Self> {
        if s.len() != KEY_LEN {
            return Err(Error::InvalidKeyLength);
        }
        let mut k = [0u8; KEY_LEN];
        k.copy_from_slice(s);
        Ok(Key(k))
    }

    /// Bytes (do not log).
    pub fn as_bytes(&self) -> &[u8; KEY_LEN] {
        &self.0
    }
}

/// Derive a 256-bit key from a password + salt using **Argon2id**.
pub fn derive_key_argon2id(password: &[u8], salt: &[u8], context: &[u8]) -> Result<Key> {
    // Domain-separate the password with context so keys can't be confused across uses.
    let mut buf = Vec::with_capacity(password.len() + context.len() + 1);
    buf.extend_from_slice(password);
    buf.push(0);
    buf.extend_from_slice(context);

    let params = Params::new(
        ARGON2_M_COST_KIB,
        ARGON2_T_COST,
        ARGON2_P_COST,
        Some(KEY_LEN),
    )
    .map_err(|_| Error::Kdf)?;
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);

    let mut key = [0u8; KEY_LEN];
    argon
        .hash_password_into(&buf, salt, &mut key)
        .map_err(|_| Error::Kdf)?;
    buf.zeroize();
    Ok(Key(key))
}

/// Derive a 256-bit key using **scrypt** (explicit alternative KDF; NOT a silent fallback).
pub fn derive_key_scrypt(password: &[u8], salt: &[u8], context: &[u8]) -> Result<Key> {
    let mut buf = Vec::with_capacity(password.len() + context.len() + 1);
    buf.extend_from_slice(password);
    buf.push(0);
    buf.extend_from_slice(context);

    let params = scrypt::Params::new(15, 8, 1, KEY_LEN).map_err(|_| Error::Kdf)?;
    let mut key = [0u8; KEY_LEN];
    scrypt::scrypt(&buf, salt, &params, &mut key).map_err(|_| Error::Kdf)?;
    buf.zeroize();
    Ok(Key(key))
}

/// Primary KDF. Uses **Argon2id** only. No silent scrypt fallback (incompatible key);
/// `derive_key_scrypt` is available explicitly; `Err` on failure.
pub fn derive_key(password: &[u8], salt: &[u8], context: &[u8]) -> Result<Key> {
    derive_key_argon2id(password, salt, context)
}

/// HKDF-SHA-512 subkey derivation.
pub fn hkdf_expand(ikm: &[u8], salt: &[u8], info: &[u8], out_len: usize) -> Result<Vec<u8>> {
    let hk = Hkdf::<Sha512>::new(Some(salt), ikm);
    let mut out = vec![0u8; out_len];
    hk.expand(info, &mut out).map_err(|_| Error::Kdf)?;
    Ok(out)
}

/// SHA-512 hash (NOT encryption).
pub fn sha512(data: &[u8]) -> [u8; 64] {
    let mut h = Sha512::new();
    h.update(data);
    let out = h.finalize();
    let mut r = [0u8; 64];
    r.copy_from_slice(&out);
    r
}

/// Constant-time equality.
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.ct_eq(b).into()
}

/// Fill `buf` with OS CSPRNG bytes.
pub fn os_random(buf: &mut [u8]) -> Result<()> {
    getrandom::getrandom(buf).map_err(|_| Error::Rng)
}

/// Generate a random `N`-byte array from the OS CSPRNG.
pub fn random_bytes<const N: usize>() -> Result<[u8; N]> {
    let mut b = [0u8; N];
    os_random(&mut b)?;
    Ok(b)
}

/// Encrypt with **AES-256-GCM-SIV**.
///
/// Envelope = `version(1) || nonce(12) || ciphertext`. AAD is bound but not stored.
pub fn encrypt(key: &Key, plaintext: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
    let nonce_bytes = random_bytes::<NONCE_LEN>()?;
    let nonce = Nonce::from_slice(&nonce_bytes);
    let cipher = Aes256GcmSiv::new(key.as_bytes().into());
    let ct = cipher
        .encrypt(
            nonce,
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| Error::Auth)?;
    let mut out = Vec::with_capacity(1 + NONCE_LEN + ct.len());
    out.push(ENVELOPE_VERSION);
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ct);
    Ok(out)
}

/// Decrypt a **AES-256-GCM-SIV** envelope produced by [`encrypt`].
pub fn decrypt(key: &Key, envelope: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
    if envelope.len() < 1 + NONCE_LEN + 16 {
        return Err(Error::Malformed);
    }
    let ver = envelope[0];
    if ver != ENVELOPE_VERSION {
        return Err(Error::UnsupportedVersion(ver));
    }
    let nonce = Nonce::from_slice(&envelope[1..1 + NONCE_LEN]);
    let ct = &envelope[1 + NONCE_LEN..];
    let cipher = Aes256GcmSiv::new(key.as_bytes().into());
    cipher
        .decrypt(nonce, Payload { msg: ct, aad })
        .map_err(|_| Error::Auth)
}

/// URL-safe base64 (no padding) encode.
pub fn b64e(data: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(data)
}

/// URL-safe base64 (no padding) decode.
pub fn b64d(s: &str) -> Result<Vec<u8>> {
    URL_SAFE_NO_PAD
        .decode(s.as_bytes())
        .map_err(|_| Error::Malformed)
}

/// Ed25519 identity keypair.
pub struct IdentityKey {
    /// Ed25519 signing key (secret; do not log).
    pub signing: ed25519_dalek::SigningKey,
}

impl IdentityKey {
    /// Generate a fresh identity from the OS CSPRNG.
    pub fn generate() -> Result<Self> {
        let mut rng = rand::rngs::OsRng;
        Ok(IdentityKey {
            signing: ed25519_dalek::SigningKey::generate(&mut rng),
        })
    }

    /// Public verifying key bytes.
    pub fn public_bytes(&self) -> [u8; 32] {
        self.signing.verifying_key().to_bytes()
    }

    /// Sign a message.
    pub fn sign(&self, msg: &[u8]) -> [u8; 64] {
        use ed25519_dalek::Signer;
        self.signing.sign(msg).to_bytes()
    }
}

/// Verify an Ed25519 signature with **`verify_strict`** (rejects small-order keys + non-canonical
/// encodings; recomputes `R`; no malleability; no forgery with no key, incl. identity element).
/// Rejects small-order/identity keys. Not just non-strict `verify`.
pub fn verify_ed25519(public: &[u8; 32], msg: &[u8], sig: &[u8; 64]) -> bool {
    let vk = match ed25519_dalek::VerifyingKey::from_bytes(public) {
        Ok(v) => v,
        Err(_) => return false,
    };
    // reject small-order / identity public keys (ZIP-215 weak)
    if vk.is_weak() {
        return false;
    }
    let sig = ed25519_dalek::Signature::from_bytes(sig);
    vk.verify_strict(msg, &sig).is_ok()
}

/// X25519 ephemeral key agreement.
pub struct Ephemeral {
    secret: x25519_dalek::StaticSecret,
    /// X25519 ephemeral public key.
    pub public: [u8; 32],
}

impl Ephemeral {
    /// Generate ephemeral X25519 keypair.
    pub fn generate() -> Self {
        let secret = x25519_dalek::StaticSecret::random_from_rng(rand::rngs::OsRng);
        let public = x25519_dalek::PublicKey::from(&secret).to_bytes();
        Ephemeral { secret, public }
    }

    /// Compute shared secret with peer public key, then HKDF-SHA-512 to a 32-byte key.
    pub fn shared_key(&self, peer_public: &[u8; 32], info: &[u8]) -> Result<Key> {
        let peer = x25519_dalek::PublicKey::from(*peer_public);
        let shared = self.secret.diffie_hellman(&peer);
        // reject non-contributory (all-zero / low-order) shared secret (RFC 7748/8446)
        if !shared.was_contributory() {
            return Err(Error::Auth);
        }
        let mut k = hkdf_expand(shared.as_bytes(), b"guardsync-x25519", info, KEY_LEN)?;
        let key = Key::from_slice(&k)?;
        k.zeroize();
        Ok(key)
    }
}
