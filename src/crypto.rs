//! Cryptographic core for GuardSync.
//!
//! - **AES-256** encryption via **AES-256-GCM-SIV** (AEAD, nonce-misuse resistant).
//! - KDF: **Argon2id** (memory-hard); **scrypt** available explicitly; **HKDF-SHA-512** for subkeys.
//!   No SILENT scrypt fallback (would produce an incompatible key); honest.
//! - Hash: **SHA-512** where a hash is needed (not used as encryption; no SHA3-512).
//! - **Ed25519** signatures. X25519 is not used for pairing confidentiality (see [`Ephemeral`]).
//! - Constant-time comparison; secrets zeroized on drop.
//!
//! We never invent a custom cipher. There is **no "SGA-512"**: the user's interview chose
//! **AES-256**, which we honor; SHA-512 is a hash, not encryption. (Original "SGA-512"
//! wording in the task is unresolved; no standard SGA-512 cipher exists in research.)
//!
//! ## Key-material lifetime
//! - Argon2's working memory is caller-allocated as `Zeroizing` and scrubbed on drop.
//! - The AES key schedule is zeroized via the `aes/zeroize` feature (enabled in Cargo.toml).
//! - **Limitation:** Polyval (the GCM-SIV authenticator) has no zeroize support upstream, and
//!   the `scrypt` crate allocates its working memory internally (see [`derive_key_scrypt`]).
//! - HKDF output is returned as an ordinary `Vec`: callers must zeroize it (documented on
//!   [`hkdf_expand`]).

use aes_gcm_siv::aead::{Aead, Payload};
use aes_gcm_siv::{Aes256GcmSiv, KeyInit, Nonce};
use argon2::{Algorithm, Argon2, Params, Version};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hkdf::Hkdf;
use sha2::{Digest, Sha512};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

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

/// A UTF-8 secret string that is **zeroized on drop**.
///
/// This is the secret-bearing string type used by pairing payloads. Clones are
/// independent allocations and each is zeroized when dropped. Equality compares the
/// bytes in constant time (length mismatch is not constant time, but the length of a
/// pairing field is not a secret). `Debug` is redacted.
#[derive(Clone, Default)]
pub struct SecretString(Zeroizing<String>);

impl SecretString {
    /// Wrap `value` as a secret string.
    pub fn new(value: impl Into<String>) -> Self {
        SecretString(Zeroizing::new(value.into()))
    }

    /// Borrow as `&str` (do not log).
    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }

    /// Move the secret out into a [`Zeroizing`] string, leaving `self` empty.
    pub fn take(&mut self) -> Zeroizing<String> {
        Zeroizing::new(std::mem::take(&mut *self.0))
    }
}

impl std::ops::Deref for SecretString {
    type Target = str;
    fn deref(&self) -> &str {
        self.0.as_str()
    }
}

impl AsRef<str> for SecretString {
    fn as_ref(&self) -> &str {
        self.0.as_str()
    }
}

impl From<String> for SecretString {
    fn from(value: String) -> Self {
        SecretString::new(value)
    }
}

impl From<&str> for SecretString {
    fn from(value: &str) -> Self {
        SecretString::new(value)
    }
}

impl std::fmt::Debug for SecretString {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("<secret>")
    }
}

impl PartialEq for SecretString {
    fn eq(&self, other: &Self) -> bool {
        ct_eq(self.as_bytes(), other.as_bytes())
    }
}

impl Eq for SecretString {}

impl PartialEq<str> for SecretString {
    fn eq(&self, other: &str) -> bool {
        ct_eq(self.as_bytes(), other.as_bytes())
    }
}

impl PartialEq<&str> for SecretString {
    fn eq(&self, other: &&str) -> bool {
        ct_eq(self.as_bytes(), other.as_bytes())
    }
}

impl PartialEq<String> for SecretString {
    fn eq(&self, other: &String) -> bool {
        ct_eq(self.as_bytes(), other.as_bytes())
    }
}

impl serde::Serialize for SecretString {
    fn serialize<S>(&self, serializer: S) -> core::result::Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> serde::Deserialize<'de> for SecretString {
    fn deserialize<D>(deserializer: D) -> core::result::Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        Ok(SecretString::new(String::deserialize(deserializer)?))
    }
}

/// Encode KDF inputs unambiguously: `u32le(len(password)) || password ||
/// u32le(len(context)) || context`.
///
/// **Pre-release format change:** this replaced the NUL-separated
/// `password || 0x00 || context`, which was not injective: `("a\0b", "c")` and
/// `("a", "b\0c")` produced identical KDF input (and therefore identical keys).
/// Keys derived with the old encoding are incompatible; GuardSync has no released
/// version, so no migration path is provided.
fn kdf_input(password: &[u8], context: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    let password_len = u32::try_from(password.len()).map_err(|_| Error::InvalidInput)?;
    let context_len = u32::try_from(context.len()).map_err(|_| Error::InvalidInput)?;
    let mut buf = Zeroizing::new(Vec::with_capacity(
        8usize
            .saturating_add(password.len())
            .saturating_add(context.len()),
    ));
    buf.extend_from_slice(&password_len.to_le_bytes());
    buf.extend_from_slice(password);
    buf.extend_from_slice(&context_len.to_le_bytes());
    buf.extend_from_slice(context);
    Ok(buf)
}

/// Derive a 256-bit key from a password + salt using **Argon2id**.
///
/// The password/context input is length-prefixed (see [`kdf_input`]) and, like the output
/// key, wrapped in [`Zeroizing`] so it is scrubbed on **every** exit path, including KDF
/// errors.
pub fn derive_key_argon2id(password: &[u8], salt: &[u8], context: &[u8]) -> Result<Key> {
    // Domain-separate the password with context so keys can't be confused across uses.
    let buf = kdf_input(password, context)?;

    let params = Params::new(
        ARGON2_M_COST_KIB,
        ARGON2_T_COST,
        ARGON2_P_COST,
        Some(KEY_LEN),
    )
    .map_err(|_| Error::Kdf)?;
    let block_count = params.block_count();
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);

    // The 64 MiB Argon2 working memory holds password-derived material: allocate it
    // ourselves as Zeroizing and use the explicit-memory API so it is scrubbed on every
    // exit path (including KDF errors).
    let mut memory = Zeroizing::new(vec![argon2::Block::default(); block_count]);
    let mut key = Zeroizing::new([0u8; KEY_LEN]);
    argon
        .hash_password_into_with_memory(&buf, salt, key.as_mut(), &mut memory[..])
        .map_err(|_| Error::Kdf)?;
    Ok(Key(*key))
}

/// Derive a 256-bit key using **scrypt** (explicit alternative KDF; NOT a silent fallback).
///
/// Uses the same length-prefixed input encoding as [`derive_key_argon2id`] (see
/// [`kdf_input`]) and zeroizes our own buffers on error as well as success (see
/// [`Zeroizing`]).
///
/// **Known limitation:** the `scrypt` crate allocates its internal working memory (N*r
/// blocks) itself and exposes no zeroize hook, so that memory is *not* scrubbed when
/// dropped. Prefer `derive_key_argon2id` for secret-bearing derivations; use scrypt only
/// where its memory lifetime is acceptable.
pub fn derive_key_scrypt(password: &[u8], salt: &[u8], context: &[u8]) -> Result<Key> {
    let buf = kdf_input(password, context)?;

    let params = scrypt::Params::new(15, 8, 1, KEY_LEN).map_err(|_| Error::Kdf)?;
    let mut key = Zeroizing::new([0u8; KEY_LEN]);
    scrypt::scrypt(&buf, salt, &params, key.as_mut()).map_err(|_| Error::Kdf)?;
    Ok(Key(*key))
}

/// Primary KDF. Uses **Argon2id** only. No silent scrypt fallback (incompatible key);
/// `derive_key_scrypt` is available explicitly; `Err` on failure.
pub fn derive_key(password: &[u8], salt: &[u8], context: &[u8]) -> Result<Key> {
    derive_key_argon2id(password, salt, context)
}

/// HKDF-SHA-512 subkey derivation.
///
/// The output buffer is zeroized if expansion fails (for example an out-of-range length).
///
/// **Caller obligation on success:** the returned `Vec` contains key material. Wrap it in
/// [`Zeroizing`] or call [`crate::keystore::zeroize_buf`] when done; this function cannot
/// zeroize the value it hands back.
///
/// **Limitation:** the intermediate PRK lives inside the `hkdf` crate and is not exposed for
/// zeroization; only our input/output buffers are handled here.
pub fn hkdf_expand(ikm: &[u8], salt: &[u8], info: &[u8], out_len: usize) -> Result<Vec<u8>> {
    let hk = Hkdf::<Sha512>::new(Some(salt), ikm);
    let mut out = Zeroizing::new(vec![0u8; out_len]);
    hk.expand(info, out.as_mut()).map_err(|_| Error::Kdf)?;
    Ok(std::mem::take(&mut *out))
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

/// Constant-time equality of the **contents**.
///
/// Lengths are compared first and a mismatch returns `false` immediately, so the comparison
/// leaks whether the lengths differ (never the bytes). For fixed-length values (keys, tags)
/// this leaks nothing useful.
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
    ///
    /// Fallible: an OS-RNG failure returns [`Error::Rng`] instead of panicking. The seed
    /// buffer is zeroized on every path.
    pub fn generate() -> Result<Self> {
        let mut seed = Zeroizing::new([0u8; 32]);
        getrandom::getrandom(seed.as_mut()).map_err(|_| Error::Rng)?;
        Ok(IdentityKey {
            signing: ed25519_dalek::SigningKey::from_bytes(&seed),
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

/// X25519 ephemeral **public key** carried as an opaque wire-format field.
///
/// Honesty: GuardSync's pairing confidentiality does **not** depend on X25519.
/// `PairingPayload::ephemeral_public_b64` exists because the wire format has the field,
/// but the pairing protocol never derives or exchanges a shared secret from it (the
/// ephemeral secret is discarded immediately and never transmitted or persisted).
/// Pairing confidentiality rests on **Argon2id over the pairing secret**, and payload
/// authenticity on the Ed25519 signature.
///
/// There is deliberately no key-agreement API here: nothing in the protocol can use one
/// without a wire-format/protocol change, so exposing one would only invite false claims.
pub struct Ephemeral {
    /// X25519 ephemeral public key (wire field only; contributes no confidentiality).
    pub public: [u8; 32],
}

impl Ephemeral {
    /// Generate a fresh X25519 keypair and **discard the secret** (zeroized on drop).
    ///
    /// Fallible: an OS-RNG failure returns [`Error::Rng`] instead of panicking; the seed
    /// buffer is zeroized on every path.
    pub fn generate() -> Result<Self> {
        let mut seed = Zeroizing::new([0u8; 32]);
        getrandom::getrandom(seed.as_mut()).map_err(|_| Error::Rng)?;
        let secret = x25519_dalek::StaticSecret::from(*seed);
        let public = x25519_dalek::PublicKey::from(&secret).to_bytes();
        // `StaticSecret` is zeroized on drop (x25519-dalek `zeroize` feature).
        Ok(Ephemeral { public })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_string_is_redacted_and_constant_time_comparable() {
        let s = SecretString::new("secret-value");
        assert_eq!(format!("{s:?}"), "<secret>");
        assert_eq!(s, "secret-value");
        assert_eq!(s, "secret-value".to_string());
        assert_ne!(s, "other");
        // clones are independent and still compare equal
        let c = s.clone();
        assert_eq!(s, c);
        // taking the value empties the source
        let mut s2 = s;
        let taken = s2.take();
        assert_eq!(taken.as_str(), "secret-value");
        assert!(s2.is_empty());
    }

    #[test]
    fn kdf_outputs_unchanged_by_zeroize_wrapping() {
        let salt = [0x11u8; 16];
        assert_eq!(
            derive_key_argon2id(b"pw", &salt, b"ctx")
                .unwrap()
                .as_bytes(),
            derive_key_argon2id(b"pw", &salt, b"ctx")
                .unwrap()
                .as_bytes()
        );
        assert_eq!(
            derive_key_scrypt(b"pw", &salt, b"ctx").unwrap().as_bytes(),
            derive_key_scrypt(b"pw", &salt, b"ctx").unwrap().as_bytes()
        );
        // empty password is still a valid KDF input (the keystore enforces policy).
        assert!(derive_key_argon2id(b"", &salt, b"").is_ok());
    }

    fn hex<const N: usize>(s: &str) -> [u8; N] {
        let s: String = s.chars().filter(|c| c.is_ascii_hexdigit()).collect();
        assert_eq!(s.len(), N * 2, "hex vector length");
        let mut out = [0u8; N];
        for (i, byte) in out.iter_mut().enumerate() {
            *byte = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).unwrap();
        }
        out
    }

    #[test]
    fn kdf_input_encoding_is_injective() {
        // NUL-separated concatenation made these two inputs identical; length prefixes
        // must keep them distinct for both KDFs.
        let salt = [0x11u8; 16];
        assert_ne!(
            derive_key(b"a\0b", &salt, b"c").unwrap().as_bytes(),
            derive_key(b"a", &salt, b"b\0c").unwrap().as_bytes()
        );
        assert_ne!(
            derive_key_scrypt(b"a\0b", &salt, b"c").unwrap().as_bytes(),
            derive_key_scrypt(b"a", &salt, b"b\0c").unwrap().as_bytes()
        );
        // The encoding itself is the documented length-prefixed form.
        assert_eq!(
            kdf_input(b"pw", b"ctx").unwrap().as_slice(),
            hex::<13>("02000000707703000000637478")
        );
    }

    #[test]
    fn argon2id_kat_rfc9106() {
        // RFC 9106 / argon2 reference KAT: m=32 KiB, t=3, p=4, tag=32, secret=0x03*8,
        // associated data=0x04*12, password=0x01*32, salt=0x02*16, Argon2id v0x13.
        let params = argon2::ParamsBuilder::new()
            .m_cost(32)
            .t_cost(3)
            .p_cost(4)
            .data(argon2::AssociatedData::new(&[0x04; 12]).unwrap())
            .output_len(32)
            .build()
            .unwrap();
        let ctx = Argon2::new_with_secret(&[0x03; 8], Algorithm::Argon2id, Version::V0x13, params)
            .unwrap();
        let mut out = [0u8; 32];
        ctx.hash_password_into(&[0x01; 32], &[0x02; 16], &mut out)
            .unwrap();
        assert_eq!(
            out,
            hex::<32>("0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659")
        );
    }

    #[test]
    fn derive_key_argon2id_known_answer() {
        // Independently computed with argon2-cffi (Argon2id v0x13, m=65536, t=3, p=1)
        // over kdf_input(b"pw", b"ctx") and salt 0x11*16.
        let salt = [0x11u8; 16];
        assert_eq!(
            derive_key_argon2id(b"pw", &salt, b"ctx")
                .unwrap()
                .as_bytes(),
            &hex::<32>("dba8ee986acc15e66954a3ccdbabd2f6e8ec12e1c5d3a37d2c0c18858186a8ec")
        );
        // Swapping salt or context changes the key (parameter-order guard).
        assert_ne!(
            derive_key_argon2id(b"pw", &salt, b"ctx")
                .unwrap()
                .as_bytes(),
            derive_key_argon2id(b"pw", &[0x12u8; 16], b"ctx")
                .unwrap()
                .as_bytes()
        );
        assert_ne!(
            derive_key_argon2id(b"pw", &salt, b"ctx")
                .unwrap()
                .as_bytes(),
            derive_key_argon2id(b"ctx", &salt, b"pw")
                .unwrap()
                .as_bytes()
        );
    }

    #[test]
    fn scrypt_known_answer() {
        // Independently computed with Python hashlib.scrypt over kdf_input(b"pw", b"ctx"),
        // salt 0x11*16, N=32768, r=8, p=1, dkLen=32.
        let salt = [0x11u8; 16];
        assert_eq!(
            derive_key_scrypt(b"pw", &salt, b"ctx").unwrap().as_bytes(),
            &hex::<32>("d7230b042c9065d091e959bc35cd0bd90a8902e9f9a0d8b86bdfdf547dddbfe4")
        );
    }

    #[test]
    fn aes256_gcm_siv_kat_rfc8452() {
        // RFC 8452 Appendix C.2 (AEAD_AES_256_GCM_SIV), fixed nonce.
        let key = Key(hex::<32>(
            "0100000000000000000000000000000000000000000000000000000000000000",
        ));
        let cipher = Aes256GcmSiv::new(key.as_bytes().into());
        let nonce_bytes = hex::<12>("030000000000000000000000");
        let nonce = Nonce::from_slice(&nonce_bytes);
        // Empty plaintext.
        let ct = cipher
            .encrypt(nonce, Payload { msg: b"", aad: b"" })
            .unwrap();
        assert_eq!(ct, hex::<16>("07f5f4169bbf55a8400cd47ea6fd400f"));
        // 8-byte plaintext.
        let pt = hex::<8>("0100000000000000");
        let ct = cipher
            .encrypt(nonce, Payload { msg: &pt, aad: b"" })
            .unwrap();
        assert_eq!(
            ct,
            hex::<24>("c2ef328e5c71c83b843122130f7364b761e0b97427e3df28")
        );
    }

    #[test]
    fn hkdf_sha512_known_answer() {
        // Independently computed with Python's hmac/hashlib HKDF extract+expand.
        assert_eq!(
            hkdf_expand(b"input key material", b"hkdf-salt", b"guardsync-kat", 42).unwrap(),
            hex::<42>(
                "bf9c12b17e0f68250d3fb40644f009c3949ea6dfcc1e9f654c8a063f2a6993bb\
                 fc4cbcd53592a9ba054f"
            )
            .to_vec()
        );
        // Salt/info swaps must not collide.
        assert_ne!(
            hkdf_expand(b"input key material", b"hkdf-salt", b"guardsync-kat", 42).unwrap(),
            hkdf_expand(b"input key material", b"guardsync-kat", b"hkdf-salt", 42).unwrap()
        );
    }
}
