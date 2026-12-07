//! Pairing: a new app-level pairing secret + signed, AES-256-encrypted pairing payload.
//!
//! Flow (user-initiated, QR-scan): both ends have an Ed25519 identity; the pairing payload is
//! encrypted locally with **AES-256-GCM-SIV** under a key derived by **Argon2id from the
//! pairing secret** BEFORE any community server can see it; nothing secret is sent to
//! discovery/relay/community servers; safety number verifies no MITM; message is signed with
//! `verify_strict`; replay protection (`ReplayCache`, used by `open_pairing_verified`);
//! 6-month rotation; `RevocationSet`. No secrets logged; not `Debug`.
//!
//! **X25519 honesty:** the payload carries `ephemeral_public_b64` because the wire format has
//! that field, but no shared secret is ever derived from it in the pairing protocol (the
//! ephemeral secret is discarded immediately). X25519 does **not** contribute to pairing
//! confidentiality; that rests on Argon2id over the pairing secret, plus the Ed25519 signature
//! for authenticity.
//!
//! **Two meanings of `pairing_secret`** (unchanged wire format, but callers must not confuse
//! them): in the QR-style flow it is a **raw 128-character secret**; the desktop `pair` flow
//! puts a **base64url GSK1 AES-256 keystore blob** there so the printed payload never shows the
//! raw secret. [`pairing_secret_kind`] classifies the field; each consumer must reject the
//! other kind with a clear error instead of misinterpreting it.

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::crypto::{
    ENVELOPE_VERSION, IdentityKey, Key, SecretString, b64d, b64e, decrypt, encrypt, random_bytes,
    sha512,
};
use crate::error::{Error, Result};
use crate::keygen::{ALPHABET, SECRET_LEN, generate_secret};
use crate::rotation::is_expired;
use crate::safety::safety_number;

/// Pairing payload version.
pub const PAIRING_VERSION: u8 = 1;
/// Max sealed base64 length (DoS).
pub const MAX_SEALED_B64_LEN: usize = 64 * 1024;
/// Max sealed decoded length (DoS).
pub const MAX_SEALED_BYTES: usize = 32 * 1024;
/// Max signed payload JSON length accepted by [`SignedPairing::verify`] (DoS).
pub const MAX_PAYLOAD_JSON_LEN: usize = 64 * 1024;
/// Bounded tolerance for a sender clock that is ahead of ours (seconds).
///
/// Without it, a payload created one second in the future was reported as `Expired`, which
/// is indistinguishable from a genuinely expired payload. Beyond this bound the payload is
/// [`Error::NotYetValid`].
pub const PAIRING_MAX_FUTURE_SKEW_SECS: i64 = 300;

/// Small dependency-free token bucket for bounding unauthenticated pairing attempts.
///
/// [`open_pairing`] performs one full Argon2id derivation (64 MiB, 3 passes) per call
/// before it can reject an unauthenticated blob. Any caller that accepts sealed payloads
/// from an untrusted source MUST rate-limit attempts (or otherwise bound them); this type is
/// provided for that purpose.
///
/// ```
/// use guardsync::pairing::PairingRateLimiter;
/// let mut limiter = PairingRateLimiter::new(2, 1); // burst 2, 1 per second
/// assert!(limiter.try_acquire());
/// assert!(limiter.try_acquire());
/// assert!(!limiter.try_acquire());
/// ```
pub struct PairingRateLimiter {
    capacity: u64,
    tokens: u64,
    refill_per_sec: u64,
    last: std::time::Instant,
}

impl PairingRateLimiter {
    /// New bucket starting full: `capacity` burst, refilled `refill_per_sec` per second.
    pub fn new(capacity: u64, refill_per_sec: u64) -> Self {
        PairingRateLimiter {
            capacity,
            tokens: capacity,
            refill_per_sec,
            last: std::time::Instant::now(),
        }
    }

    /// Take one token if available (monotonic clock).
    pub fn try_acquire(&mut self) -> bool {
        self.try_acquire_at(std::time::Instant::now())
    }

    /// Take one token at an explicit instant (deterministic for tests).
    pub fn try_acquire_at(&mut self, now: std::time::Instant) -> bool {
        let elapsed = now.saturating_duration_since(self.last).as_secs();
        if elapsed > 0 {
            self.tokens = self
                .tokens
                .saturating_add(elapsed.saturating_mul(self.refill_per_sec))
                .min(self.capacity);
            self.last += std::time::Duration::from_secs(elapsed);
        }
        if self.tokens == 0 {
            return false;
        }
        self.tokens -= 1;
        true
    }
}

/// What a pairing payload carries. The whole `SignedPairing` is AES-256-encrypted by
/// `seal_pairing` before transport; **not** `Debug`; secret fields are [`SecretString`]
/// (zeroized on drop); no logging.
///
/// `Clone` is retained but **zeroize-aware**: every clone owns independent
/// [`SecretString`] allocations that are zeroized when dropped. `PartialEq` compares the
/// secret fields in constant time.
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PairingPayload {
    /// Pairing payload version.
    pub version: u8,
    /// Pairing secret (raw 128-char secret or a GSK1 blob; see [`pairing_secret_kind`]).
    /// Never sent in clear to any server; zeroized on drop.
    pub pairing_secret: SecretString,
    /// Syncthing device ID of this end (not itself a secret, but protected anyway).
    pub syncthing_device_id: String,
    /// Human device name.
    pub device_name: String,
    /// Ed25519 identity public key (32 bytes, b64url).
    pub identity_public_b64: String,
    /// X25519 ephemeral public key (32 bytes, b64url).
    pub ephemeral_public_b64: String,
    /// created unix seconds.
    pub created_unix: i64,
    /// expires unix seconds (6-month rotation).
    pub expires_unix: i64,
    /// random 32-byte nonce (b64url) for replay + uniqueness.
    pub nonce_b64: String,
    /// monotonic counter.
    pub counter: u64,
    /// Syncthing API key for LOCAL control only? Optional; encrypted; never to community servers.
    /// Zeroized on drop.
    pub syncthing_api_key_b64: Option<SecretString>,
}

/// Signed wrapper. `sig` = Ed25519 over `payload_json`. **Not `Debug`**; seal before transport.
/// `payload_json` contains the secret-bearing payload, so it is a [`SecretString`] zeroized on
/// drop (clones are zeroize-aware as well).
#[derive(Clone, Serialize, Deserialize)]
pub struct SignedPairing {
    /// Canonical JSON of the payload (what is signed). Zeroized on drop.
    pub payload_json: SecretString,
    /// Ed25519 signature over `payload_json`, b64url.
    pub sig_b64: String,
    /// signer Ed25519 public key (b64url) = payload.identity_public_b64
    pub signer_public_b64: String,
}

impl PairingPayload {
    /// Build a new pairing payload for `self`.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        identity: &IdentityKey,
        ephemeral_public: &[u8; 32],
        syncthing_device_id: &str,
        device_name: &str,
        pairing_secret: &str,
        created_unix: i64,
        rotation_secs: i64,
        counter: u64,
        syncthing_api_key: Option<&[u8]>,
    ) -> Result<Self> {
        // The device id is rendered in the terminal and used for revocation matching:
        // reject anything that is not the canonical normalized shape.
        if normalize_device_id(syncthing_device_id).is_none() {
            return Err(Error::Malformed);
        }
        let nonce = random_bytes::<32>()?;
        Ok(PairingPayload {
            version: PAIRING_VERSION,
            pairing_secret: SecretString::from(pairing_secret),
            syncthing_device_id: syncthing_device_id.to_string(),
            device_name: device_name.to_string(),
            identity_public_b64: b64e(&identity.public_bytes()),
            ephemeral_public_b64: b64e(ephemeral_public),
            created_unix,
            expires_unix: created_unix.saturating_add(rotation_secs),
            nonce_b64: b64e(&nonce),
            counter,
            syncthing_api_key_b64: syncthing_api_key.map(|k| SecretString::new(b64e(k))),
        })
    }

    /// Canonical JSON for signing (field order fixed by serde struct order).
    ///
    /// The returned `String` contains the secret-bearing payload: callers that do not
    /// immediately hand it to [`PairingPayload::sign`] should wrap it in
    /// [`zeroize::Zeroizing`] and drop it as soon as possible.
    pub fn canonical_json(&self) -> Result<String> {
        Ok(serde_json::to_string(self)?)
    }

    /// Sign with `identity`.
    pub fn sign(self, identity: &IdentityKey) -> Result<SignedPairing> {
        // Wrap the canonical JSON so the temporary is zeroized on every exit path.
        let payload_json = SecretString::new(self.canonical_json()?);
        let sig = identity.sign(payload_json.as_bytes());
        Ok(SignedPairing {
            payload_json,
            sig_b64: b64e(&sig),
            signer_public_b64: b64e(&identity.public_bytes()),
        })
    }
}

/// How the `pairing_secret` field of a [`PairingPayload`] is encoded.
///
/// The wire format has one string field with two established meanings; this classifier lets
/// each consumer detect a mismatch instead of silently misinterpreting the value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PairingSecretKind {
    /// A raw pairing secret (the QR-style flow).
    Raw,
    /// A base64url `GSK1` AES-256 keystore blob (the desktop `pair` flow).
    SealedGsk1,
}

/// Classify a `pairing_secret` field value without decrypting anything.
///
/// A value that base64url-decodes to a `GSK1` blob is [`PairingSecretKind::SealedGsk1`];
/// everything else is treated as [`PairingSecretKind::Raw`] (consumers still validate it).
pub fn pairing_secret_kind(secret: &str) -> PairingSecretKind {
    match b64d(secret) {
        // The full decode is zeroized: it may be a raw pairing secret.
        Ok(bytes) => {
            let bytes = Zeroizing::new(bytes);
            if bytes.starts_with(crate::keystore::MAGIC) {
                PairingSecretKind::SealedGsk1
            } else {
                PairingSecretKind::Raw
            }
        }
        Err(_) => PairingSecretKind::Raw,
    }
}

/// Whether `secret` is a canonical raw 128-char pairing secret.
///
/// Mutually exclusive with [`PairingSecretKind::SealedGsk1`]: a base64url `GSK1` blob can
/// also be exactly 128 alphabet characters, so the kind is checked first.
pub fn is_raw_pairing_secret(secret: &str) -> bool {
    pairing_secret_kind(secret) == PairingSecretKind::Raw
        && secret.len() == SECRET_LEN
        && secret.bytes().all(|b| ALPHABET.contains(&b))
}

/// Whether `secret` is one of the two documented, structurally valid shapes.
fn pairing_secret_shape_valid(secret: &str) -> bool {
    match pairing_secret_kind(secret) {
        PairingSecretKind::Raw => is_raw_pairing_secret(secret),
        PairingSecretKind::SealedGsk1 => match b64d(secret) {
            Ok(blob) => {
                blob.len() >= crate::keystore::MIN_BLOB_LEN
                    && blob.len()
                        <= crate::keystore::MIN_BLOB_LEN
                            .saturating_add(crate::keystore::MAX_SECRET_LEN)
                    && blob[crate::keystore::MAGIC_LEN] == crate::keystore::BLOB_VERSION
            }
            Err(_) => false,
        },
    }
}

impl SignedPairing {
    /// Verify signature + version + expiry. Returns parsed payload.
    pub fn verify(&self, now_unix: i64) -> Result<PairingPayload> {
        // Length cap before signature verification / JSON parsing (DoS).
        if self.payload_json.len() > MAX_PAYLOAD_JSON_LEN {
            return Err(Error::Malformed);
        }
        let signer: [u8; 32] = b64d(&self.signer_public_b64)?
            .try_into()
            .map_err(|_| Error::Malformed)?;
        let sig: [u8; 64] = b64d(&self.sig_b64)?
            .try_into()
            .map_err(|_| Error::Malformed)?;
        if !crate::crypto::verify_ed25519(&signer, self.payload_json.as_bytes(), &sig) {
            return Err(Error::BadSignature);
        }
        let payload: PairingPayload = serde_json::from_str(self.payload_json.as_str())?;
        if payload.version != PAIRING_VERSION {
            return Err(Error::UnsupportedVersion(payload.version));
        }
        // The pairing_secret field must be non-empty and one of the two documented shapes:
        // a canonical raw 128-char secret or a valid base64url GSK1 blob. Anything else
        // cannot be interpreted unambiguously by the consumers.
        if payload.pairing_secret.is_empty()
            || !pairing_secret_shape_valid(payload.pairing_secret.as_str())
        {
            return Err(Error::Malformed);
        }
        // signer must match payload identity (compare DECODED bytes, not string)
        let id_pub = b64d(&payload.identity_public_b64)?;
        if id_pub.len() != 32 || id_pub.as_slice() != signer.as_slice() {
            return Err(Error::BadSignature);
        }
        // validate nonce is canonical 32-byte
        if b64d(&payload.nonce_b64)?.len() != 32 {
            return Err(Error::Malformed);
        }
        // validate ephemeral is canonical 32-byte
        if b64d(&payload.ephemeral_public_b64)?.len() != 32 {
            return Err(Error::Malformed);
        }
        // Bounded future skew: a slightly-ahead sender clock is tolerated, far-future is a
        // distinct NotYetValid (not Expired). Expiry is inclusive; saturating arithmetic.
        if payload.created_unix > now_unix.saturating_add(PAIRING_MAX_FUTURE_SKEW_SECS) {
            return Err(Error::NotYetValid);
        }
        if is_expired(payload.created_unix, now_unix) || now_unix >= payload.expires_unix {
            return Err(Error::Expired);
        }
        Ok(payload)
    }
}

/// A **new app-level pairing secret**, 128 chars, CSPRNG rejection-sampled.
pub fn new_pairing_secret() -> Result<String> {
    generate_secret()
}

/// Derive the pairing encryption key from the user-set pairing secret + salt + pairing id.
/// `salt` fixed 16. No silent scrypt fallback. Honest.
pub fn pairing_key(pairing_secret: &[u8], salt: &[u8; 16], pairing_id: &[u8]) -> Result<Key> {
    // An empty pairing secret offers no confidentiality and made seal/open trivially usable
    // with no secret at all.
    if pairing_secret.is_empty() {
        return Err(Error::InvalidInput);
    }
    let mut ctx = Zeroizing::new(Vec::with_capacity(pairing_id.len() + 8));
    ctx.extend_from_slice(b"guardsync-pairing");
    ctx.extend_from_slice(pairing_id);
    crate::crypto::derive_key(pairing_secret, salt, &ctx)
}

/// Encrypt a signed pairing payload with **AES-256** before any community server can see it.
/// `pairing_secret` = user pairing secret; `salt` random 16; `pairing_id` context.
/// Envelope wraps the `SignedPairing` JSON; AAD binds pairing_id + version.
pub fn seal_pairing(
    signed: &SignedPairing,
    pairing_secret: &[u8],
    salt: &[u8; 16],
    pairing_id: &[u8],
) -> Result<String> {
    let key = pairing_key(pairing_secret, salt, pairing_id)?;
    // Plaintext JSON contains the pairing secret: zeroized on every exit path.
    let json = Zeroizing::new(serde_json::to_vec(signed)?);
    let mut aad = Vec::with_capacity(pairing_id.len() + 1);
    aad.push(ENVELOPE_VERSION);
    aad.extend_from_slice(pairing_id);
    let env = encrypt(&key, &json, &aad)?;
    let mut blob = Vec::with_capacity(16 + env.len());
    blob.extend_from_slice(salt);
    blob.extend_from_slice(&env);
    Ok(b64e(&blob))
}

/// Decrypt + verify a sealed pairing payload.
///
/// # DoS
/// Each call derives the pairing key with **Argon2id** (64 MiB, 3 passes) before the AEAD
/// can reject an unauthenticated blob. Callers processing untrusted input MUST bound
/// attempts - for example with [`PairingRateLimiter`] - rather than calling this in a loop
/// over arbitrary files.
pub fn open_pairing(
    sealed_b64: &str,
    pairing_secret: &[u8],
    pairing_id: &[u8],
    now_unix: i64,
) -> Result<PairingPayload> {
    open_pairing_signed(sealed_b64, pairing_secret, pairing_id, now_unix)
        .map(|(_, payload)| payload)
}

/// Decrypt + verify, keeping the exact signed wrapper (whose `payload_json` bytes are the
/// replay identity). Internal so `open_pairing`'s public signature stays stable.
fn open_pairing_signed(
    sealed_b64: &str,
    pairing_secret: &[u8],
    pairing_id: &[u8],
    now_unix: i64,
) -> Result<(SignedPairing, PairingPayload)> {
    // length cap (DoS); reject before KDF
    if sealed_b64.len() > MAX_SEALED_B64_LEN {
        return Err(Error::Malformed);
    }
    let blob = b64d(sealed_b64)?;
    if blob.len() < 16 + 1 + 12 + 16 {
        return Err(Error::Malformed);
    }
    if blob.len() > MAX_SEALED_BYTES {
        return Err(Error::Malformed);
    }
    // no unwrap on attacker slice
    let (salt, env) = blob.split_first_chunk::<16>().ok_or(Error::Malformed)?;
    // Cheap structural pre-filter BEFORE the expensive Argon2id KDF: the envelope version
    // is the first plaintext byte after the salt. Wrong magic/version can never decrypt.
    let env_version = *env.first().ok_or(Error::Malformed)?;
    if env_version != ENVELOPE_VERSION {
        return Err(Error::UnsupportedVersion(env_version));
    }
    let key = pairing_key(pairing_secret, salt, pairing_id)?;
    let mut aad = Vec::with_capacity(pairing_id.len() + 1);
    aad.push(ENVELOPE_VERSION);
    aad.extend_from_slice(pairing_id);
    // Decrypted plaintext JSON contains the pairing secret: zeroized on drop.
    let json = Zeroizing::new(decrypt(&key, env, &aad)?);
    let signed: SignedPairing = serde_json::from_slice(&json)?;
    let payload = signed.verify(now_unix)?;
    Ok((signed, payload))
}

/// Revocation set (identity keys + syncthing device ids). Fail-closed.
#[derive(Default, Clone)]
pub struct RevocationSet {
    revoked_keys: std::collections::HashSet<[u8; 32]>,
    revoked_devices: std::collections::HashSet<String>,
}

/// Normalize a Syncthing device id for revocation matching: trimmed, ASCII-uppercase, and
/// restricted to the characters a device id may contain (`A-Z`, `0-9`, `-`).
///
/// Returns `None` for empty/oversized ids or ids with other characters (including control
/// characters, which would otherwise never match and could confuse terminal output).
pub fn normalize_device_id(device_id: &str) -> Option<String> {
    let normalized = device_id.trim().to_ascii_uppercase();
    if normalized.is_empty() || normalized.len() > 128 {
        return None;
    }
    if !normalized
        .bytes()
        .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'-')
    {
        return None;
    }
    Some(normalized)
}

impl RevocationSet {
    /// Revoke an identity public key.
    pub fn revoke_key(&mut self, key: [u8; 32]) {
        self.revoked_keys.insert(key);
    }
    /// Revoke a Syncthing device id (normalized: trim + uppercase). Returns `false` if the id
    /// is not a valid device-id shape and was therefore not revoked.
    pub fn revoke_device(&mut self, device_id: &str) -> bool {
        match normalize_device_id(device_id) {
            Some(id) => {
                self.revoked_devices.insert(id);
                true
            }
            None => false,
        }
    }
    /// Whether identity key revoked.
    pub fn is_revoked_key(&self, key: &[u8; 32]) -> bool {
        self.revoked_keys.contains(key)
    }
    /// Whether device id revoked (matched after the same trim + uppercase normalization).
    ///
    /// A non-normalizable id (empty, too long, control characters) is treated as **revoked**
    /// (fail closed). The device id is self-asserted by the sender; identity-key revocation
    /// is the enforceable control.
    pub fn is_revoked_device(&self, device_id: &str) -> bool {
        match normalize_device_id(device_id) {
            Some(id) => self.revoked_devices.contains(&id),
            None => true,
        }
    }
}

/// Decrypt + verify + enforce **revocation** + **replay**. Honest: not just `open_pairing`.
pub fn open_pairing_verified(
    sealed_b64: &str,
    pairing_secret: &[u8],
    pairing_id: &[u8],
    now_unix: i64,
    revoked: &RevocationSet,
    replay: &mut crate::replay::ReplayCache,
) -> Result<PairingPayload> {
    let (payload, id32) =
        open_pairing_checked(sealed_b64, pairing_secret, pairing_id, now_unix, revoked)?;
    let signer_vec = b64d(&payload.identity_public_b64)?;
    let signer: [u8; 32] = signer_vec.try_into().map_err(|_| Error::Malformed)?;
    replay.check_and_record(
        &id32,
        &signer,
        payload.counter,
        payload.created_unix,
        now_unix,
    )?;
    Ok(payload)
}

/// Decrypt, verify, enforce **revocation**, and return the payload together with its replay
/// id - **without** recording the message in a replay cache.
///
/// This exists so a batch receiver can authenticate everything first and then commit in
/// `(sender, counter)` order (a strictly monotonic cache must not see counter 5 before 4).
/// Callers must feed the returned id to [`crate::replay::ReplayCache::check_and_record`].
pub fn open_pairing_checked(
    sealed_b64: &str,
    pairing_secret: &[u8],
    pairing_id: &[u8],
    now_unix: i64,
    revoked: &RevocationSet,
) -> Result<(PairingPayload, [u8; 32])> {
    let (signed, payload) = open_pairing_signed(sealed_b64, pairing_secret, pairing_id, now_unix)?;
    let signer_vec = b64d(&payload.identity_public_b64)?;
    let signer: [u8; 32] = signer_vec.try_into().map_err(|_| Error::Malformed)?;
    if revoked.is_revoked_key(&signer) || revoked.is_revoked_device(&payload.syncthing_device_id) {
        return Err(Error::Revoked);
    }
    // Replay id = SHA-512 over the EXACT signed payload bytes (`payload_json`), never over a
    // re-serialized payload: two different byte strings must not collapse to one replay id.
    // `signed` is dropped at the end of this scope; its `payload_json` is zeroized.
    Ok((payload, pairing_replay_id(&signed)))
}

/// Replay identity of a signed pairing: SHA-512 of the **exact signed payload bytes**.
///
/// Deliberately not a hash of a re-serialized payload: whitespace, duplicate keys or
/// escaping differences must produce distinct replay ids.
pub fn pairing_replay_id(signed: &SignedPairing) -> [u8; 32] {
    let h = sha512(signed.payload_json.as_bytes());
    let mut id = [0u8; 32];
    id.copy_from_slice(&h[..32]);
    id
}

/// Compute safety number for two identities (after extracting from verified payloads).
pub fn pair_safety_number(a_identity_b64: &str, b_identity_b64: &str) -> Result<String> {
    let a: [u8; 32] = b64d(a_identity_b64)?
        .try_into()
        .map_err(|_| Error::Malformed)?;
    let b: [u8; 32] = b64d(b_identity_b64)?
        .try_into()
        .map_err(|_| Error::Malformed)?;
    Ok(safety_number(&a, &b))
}

/// Stable pairing id = sha512(sorted canonical 32-byte identities). No concatenation ambiguity.
pub fn pairing_id(a_identity_b64: &str, b_identity_b64: &str) -> Result<[u8; 32]> {
    let a = b64d(a_identity_b64)?;
    let b = b64d(b_identity_b64)?;
    if a.len() != 32 || b.len() != 32 {
        return Err(Error::Malformed);
    }
    let (lo, hi) = if a <= b { (a, b) } else { (b, a) };
    // fixed-length 32 each; no length-prefix needed; domain-separated
    let mut buf = Vec::with_capacity(13 + 64);
    buf.extend_from_slice(b"guardsync-pid");
    buf.extend_from_slice(&lo);
    buf.extend_from_slice(&hi);
    let h = sha512(&buf);
    let mut out = [0u8; 32];
    out.copy_from_slice(&h[..32]); // sha512 len 64; infallible
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::Ephemeral;
    use crate::rotation::ROTATION_PERIOD_SECS;

    fn make_payload(id: &IdentityKey, eph: &Ephemeral, created: i64) -> PairingPayload {
        PairingPayload::new(
            id,
            &eph.public,
            "SYNC-DEVICE-ID",
            "my phone",
            &new_pairing_secret().unwrap(),
            created,
            ROTATION_PERIOD_SECS,
            1,
            None,
        )
        .unwrap()
    }

    #[test]
    fn sign_verify_roundtrip() {
        let id = IdentityKey::generate().unwrap();
        let eph = Ephemeral::generate().unwrap();
        let p = make_payload(&id, &eph, 1000);
        let signed = p.sign(&id).unwrap();
        let out = signed.verify(1000).unwrap();
        assert_eq!(out.device_name, "my phone");
    }

    #[test]
    fn rejects_tamper() {
        let id = IdentityKey::generate().unwrap();
        let eph = Ephemeral::generate().unwrap();
        let signed = make_payload(&id, &eph, 1000).sign(&id).unwrap();
        let json = signed
            .payload_json
            .as_str()
            .replace("my phone", "evil phone");
        let bad = SignedPairing {
            payload_json: json.into(),
            ..signed
        };
        assert!(matches!(bad.verify(1000), Err(Error::BadSignature)));
    }

    #[test]
    fn seal_open_roundtrip_aes256() {
        let id = IdentityKey::generate().unwrap();
        let eph = Ephemeral::generate().unwrap();
        let secret = new_pairing_secret().unwrap();
        let signed = make_payload(&id, &eph, 1000).sign(&id).unwrap();
        let pid = pairing_id(&signed.signer_public_b64, &signed.signer_public_b64).unwrap();
        let salt = random_bytes::<16>().unwrap();
        let sealed = seal_pairing(&signed, secret.as_bytes(), &salt, &pid).unwrap();
        let out = open_pairing(&sealed, secret.as_bytes(), &pid, 1000).unwrap();
        assert_eq!(out.syncthing_device_id, "SYNC-DEVICE-ID");
    }

    #[test]
    fn open_wrong_secret_fails() {
        let id = IdentityKey::generate().unwrap();
        let eph = Ephemeral::generate().unwrap();
        let secret = new_pairing_secret().unwrap();
        let signed = make_payload(&id, &eph, 1000).sign(&id).unwrap();
        let pid = [0u8; 32];
        let salt = random_bytes::<16>().unwrap();
        let sealed = seal_pairing(&signed, secret.as_bytes(), &salt, &pid).unwrap();
        assert!(matches!(
            open_pairing(&sealed, b"wrong", &pid, 1000),
            Err(Error::Auth)
        ));
    }

    #[test]
    fn open_tampered_ciphertext_fails() {
        let id = IdentityKey::generate().unwrap();
        let eph = Ephemeral::generate().unwrap();
        let secret = new_pairing_secret().unwrap();
        let signed = make_payload(&id, &eph, 1000).sign(&id).unwrap();
        let pid = [0u8; 32];
        let salt = random_bytes::<16>().unwrap();
        let mut sealed = seal_pairing(&signed, secret.as_bytes(), &salt, &pid).unwrap();
        // flip a char near the end
        let mut bytes = sealed.into_bytes();
        let n = bytes.len();
        bytes[n - 2] = if bytes[n - 2] == b'A' { b'B' } else { b'A' };
        sealed = String::from_utf8(bytes).unwrap();
        assert!(matches!(
            open_pairing(&sealed, secret.as_bytes(), &pid, 1000),
            Err(Error::Auth) | Err(Error::Malformed)
        ));
    }

    #[test]
    fn expired_rejected() {
        let id = IdentityKey::generate().unwrap();
        let eph = Ephemeral::generate().unwrap();
        let signed = make_payload(&id, &eph, 1000).sign(&id).unwrap();
        assert!(matches!(
            signed.verify(1000 + ROTATION_PERIOD_SECS + 1),
            Err(Error::Expired)
        ));
    }

    #[test]
    fn replay_id_uses_exact_signed_bytes_not_reserialized_payload() {
        let id = IdentityKey::generate().unwrap();
        let eph = Ephemeral::generate().unwrap();
        let payload = make_payload(&id, &eph, 1000);
        let canonical = payload.canonical_json().unwrap();
        let signed = payload.sign(&id).unwrap();
        assert_eq!(pairing_replay_id(&signed), pairing_replay_id(&signed));

        // Same parsed payload, different exact bytes (trailing space), freshly signed.
        let spaced = format!("{canonical} ");
        let sig = id.sign(spaced.as_bytes());
        let alt = SignedPairing {
            payload_json: spaced.into(),
            sig_b64: b64e(&sig),
            signer_public_b64: b64e(&id.public_bytes()),
        };
        assert!(alt.verify(1000).is_ok());
        assert_ne!(
            pairing_replay_id(&signed),
            pairing_replay_id(&alt),
            "replay id must come from the exact signed bytes"
        );
    }

    #[test]
    fn pairing_secret_kind_distinguishes_flows() {
        let raw = new_pairing_secret().unwrap();
        assert_eq!(pairing_secret_kind(&raw), PairingSecretKind::Raw);
        assert!(is_raw_pairing_secret(&raw));
        let sealed = crate::keystore::seal_secret(b"pw", b"name", raw.as_bytes()).unwrap();
        let sealed_b64 = b64e(&sealed);
        assert_eq!(
            pairing_secret_kind(&sealed_b64),
            PairingSecretKind::SealedGsk1
        );
        assert!(!is_raw_pairing_secret(&sealed_b64));

        // A 96-byte GSK1 blob is exactly 128 base64url chars and every char is in the raw
        // alphabet; the predicates must still be mutually exclusive.
        let gsk1_96 = crate::keystore::seal_secret(b"pw", b"name", &[0u8; 46]).unwrap();
        assert_eq!(gsk1_96.len(), 96);
        let gsk1_96_b64 = b64e(&gsk1_96);
        assert_eq!(gsk1_96_b64.len(), SECRET_LEN);
        assert_eq!(
            pairing_secret_kind(&gsk1_96_b64),
            PairingSecretKind::SealedGsk1
        );
        assert!(!is_raw_pairing_secret(&gsk1_96_b64));
    }
}
