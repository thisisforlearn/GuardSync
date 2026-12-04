//! Pairing: a new app-level pairing secret + signed, AES-256-encrypted pairing payload.
//!
//! Flow (user-initiated, QR-scan): both ends generate identity + ephemeral X25519; the pairing
//! payload is encrypted locally BEFORE any community server can see it; nothing secret is sent
//! to discovery/relay/community servers; safety number verifies no MITM; message is signed with
//! `verify_strict`; replay protection (`ReplayCache`, used by `open_pairing_verified`);
//! 6-month rotation; `RevocationSet`. No secrets logged; not `Debug`.

use serde::{Deserialize, Serialize};

use crate::crypto::{
    ENVELOPE_VERSION, IdentityKey, Key, b64d, b64e, decrypt, encrypt, random_bytes, sha512,
};
use crate::error::{Error, Result};
use crate::keygen::generate_secret;
use crate::rotation::is_expired;
use crate::safety::safety_number;

/// Pairing payload version.
pub const PAIRING_VERSION: u8 = 1;
/// Max sealed base64 length (DoS).
pub const MAX_SEALED_B64_LEN: usize = 64 * 1024;
/// Max sealed decoded length (DoS).
pub const MAX_SEALED_BYTES: usize = 32 * 1024;

/// What a pairing payload carries. The whole `SignedPairing` is AES-256-encrypted by
/// `seal_pairing` before transport; **not** `Debug`; secrets zeroized by caller; no logging.
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PairingPayload {
    /// Pairing payload version.
    pub version: u8,
    /// Random 128-char pairing secret (the shared secret; never sent in clear to any server).
    pub pairing_secret: String,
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
    pub syncthing_api_key_b64: Option<String>,
}

/// Signed wrapper. `sig` = Ed25519 over `payload_json`. **Not `Debug`**; seal before transport.
#[derive(Clone, Serialize, Deserialize)]
pub struct SignedPairing {
    /// Canonical JSON of the payload (what is signed).
    pub payload_json: String,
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
        let nonce = random_bytes::<32>()?;
        Ok(PairingPayload {
            version: PAIRING_VERSION,
            pairing_secret: pairing_secret.to_string(),
            syncthing_device_id: syncthing_device_id.to_string(),
            device_name: device_name.to_string(),
            identity_public_b64: b64e(&identity.public_bytes()),
            ephemeral_public_b64: b64e(ephemeral_public),
            created_unix,
            expires_unix: created_unix.saturating_add(rotation_secs),
            nonce_b64: b64e(&nonce),
            counter,
            syncthing_api_key_b64: syncthing_api_key.map(b64e),
        })
    }

    /// Canonical JSON for signing (field order fixed by serde struct order).
    pub fn canonical_json(&self) -> Result<String> {
        Ok(serde_json::to_string(self)?)
    }

    /// Sign with `identity`.
    pub fn sign(self, identity: &IdentityKey) -> Result<SignedPairing> {
        let payload_json = self.canonical_json()?;
        let sig = identity.sign(payload_json.as_bytes());
        Ok(SignedPairing {
            payload_json,
            sig_b64: b64e(&sig),
            signer_public_b64: b64e(&identity.public_bytes()),
        })
    }
}

impl SignedPairing {
    /// Verify signature + version + expiry. Returns parsed payload.
    pub fn verify(&self, now_unix: i64) -> Result<PairingPayload> {
        let signer: [u8; 32] = b64d(&self.signer_public_b64)?
            .try_into()
            .map_err(|_| Error::Malformed)?;
        let sig: [u8; 64] = b64d(&self.sig_b64)?
            .try_into()
            .map_err(|_| Error::Malformed)?;
        if !crate::crypto::verify_ed25519(&signer, self.payload_json.as_bytes(), &sig) {
            return Err(Error::BadSignature);
        }
        let payload: PairingPayload = serde_json::from_str(&self.payload_json)?;
        if payload.version != PAIRING_VERSION {
            return Err(Error::UnsupportedVersion(payload.version));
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
        // reject future created (clock-skew safe direction); expiry inclusive; saturating
        if payload.created_unix > now_unix {
            return Err(Error::Expired);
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
    let mut ctx = Vec::with_capacity(pairing_id.len() + 8);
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
    let json = serde_json::to_vec(signed)?;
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
pub fn open_pairing(
    sealed_b64: &str,
    pairing_secret: &[u8],
    pairing_id: &[u8],
    now_unix: i64,
) -> Result<PairingPayload> {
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
    let key = pairing_key(pairing_secret, salt, pairing_id)?;
    let mut aad = Vec::with_capacity(pairing_id.len() + 1);
    aad.push(ENVELOPE_VERSION);
    aad.extend_from_slice(pairing_id);
    let json = decrypt(&key, env, &aad)?;
    let signed: SignedPairing = serde_json::from_slice(&json)?;
    signed.verify(now_unix)
}

/// Revocation set (identity keys + syncthing device ids). Fail-closed.
#[derive(Default, Clone)]
pub struct RevocationSet {
    revoked_keys: std::collections::HashSet<[u8; 32]>,
    revoked_devices: std::collections::HashSet<String>,
}

impl RevocationSet {
    /// Revoke an identity public key.
    pub fn revoke_key(&mut self, key: [u8; 32]) {
        self.revoked_keys.insert(key);
    }
    /// Revoke a Syncthing device id.
    pub fn revoke_device(&mut self, device_id: &str) {
        self.revoked_devices.insert(device_id.to_string());
    }
    /// Whether identity key revoked.
    pub fn is_revoked_key(&self, key: &[u8; 32]) -> bool {
        self.revoked_keys.contains(key)
    }
    /// Whether device id revoked.
    pub fn is_revoked_device(&self, device_id: &str) -> bool {
        self.revoked_devices.contains(device_id)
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
    let payload = open_pairing(sealed_b64, pairing_secret, pairing_id, now_unix)?;
    let signer_vec = b64d(&payload.identity_public_b64)?;
    let signer: [u8; 32] = signer_vec.try_into().map_err(|_| Error::Malformed)?;
    if revoked.is_revoked_key(&signer) || revoked.is_revoked_device(&payload.syncthing_device_id) {
        return Err(Error::BadSignature);
    }
    // replay id = sha512(canonical payload); sender; counter; created
    let h = sha512(payload.canonical_json()?.as_bytes());
    let mut id32 = [0u8; 32];
    id32.copy_from_slice(&h[..32]);
    replay.check_and_record(
        &id32,
        &signer,
        payload.counter,
        payload.created_unix,
        now_unix,
    )?;
    Ok(payload)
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
        let eph = Ephemeral::generate();
        let p = make_payload(&id, &eph, 1000);
        let signed = p.sign(&id).unwrap();
        let out = signed.verify(1000).unwrap();
        assert_eq!(out.device_name, "my phone");
    }

    #[test]
    fn rejects_tamper() {
        let id = IdentityKey::generate().unwrap();
        let eph = Ephemeral::generate();
        let signed = make_payload(&id, &eph, 1000).sign(&id).unwrap();
        let mut json = signed.payload_json.clone();
        json = json.replace("my phone", "evil phone");
        let bad = SignedPairing {
            payload_json: json,
            ..signed
        };
        assert!(matches!(bad.verify(1000), Err(Error::BadSignature)));
    }

    #[test]
    fn seal_open_roundtrip_aes256() {
        let id = IdentityKey::generate().unwrap();
        let eph = Ephemeral::generate();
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
        let eph = Ephemeral::generate();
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
        let eph = Ephemeral::generate();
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
        let eph = Ephemeral::generate();
        let signed = make_payload(&id, &eph, 1000).sign(&id).unwrap();
        assert!(matches!(
            signed.verify(1000 + ROTATION_PERIOD_SECS + 1),
            Err(Error::Expired)
        ));
    }
}
