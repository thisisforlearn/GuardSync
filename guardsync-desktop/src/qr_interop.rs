//! Android-compatible GuardSync QR pairing payload (**v2**, passphrase sealing).
//!
//! The wire format is the one produced by the Android app (`QrPairing.kt`,
//! `QrSealing.kt`, `MiniJson.kt`), reproduced here so a desktop QR can be scanned by
//! the phone and vice versa:
//!
//! ```text
//! text     = "guardsync-pair:v2:" || base64url_nopad( salt(16) || envelope )
//! envelope = version(1)=1 || nonce(12) || AES-256-GCM ciphertext || tag(16)
//! key      = PBKDF2-HMAC-SHA256(passphrase UTF-8, salt, 210_000, 32 bytes)
//! aad      = version byte (1) || pairing_id   // pairing_id empty in the app today
//! ```
//!
//! The optional Android pairing-id AAD binding is available via
//! [`seal_qr_v2_with_pairing_id`] / [`open_qr_v2_with_pairing_id`] (AAD =
//! `version || pairing_id`); the app passes **no** pairing id today, so
//! [`seal_qr_v2`] / [`open_qr_v2`] keep AAD exactly `[1]`.
//!
//! Replay protection is opt-in (the plain `open_*` functions keep their
//! historical behaviour): pass a [`QrReplaySeenSet`] to
//! [`open_qr_v2_with_seen_set`] / [`open_qr_v2_with_pairing_id_and_seen_set`].
//! The set records `(pairing_id, nonce_b64)` only after AEAD, JSON, structure
//! and time validation have all succeeded; entries expire at
//! `min(expires_unix, created_unix + 183 days)` under a monotonic clock
//! high-water mark, and the set is bounded (default 256, LRU eviction —
//! eviction can re-arm an evicted nonce, exactly like the Android cache).
//! It is per-process memory only; callers needing durability use
//! [`QrReplaySeenSet::snapshot`] / [`QrReplaySeenSet::seed`].
//!
//! The payload JSON is the canonical, fixed-order object emitted by
//! `QrPairingPayload.toCanonicalJson`:
//! `version, deviceId, deviceName, identityPublicB64, ephemeralPublicB64, createdUnix,
//! expiresUnix, nonceB64, counter`.
//!
//! JSON parsing on open is strict like Android `MiniJson` + `fromJson`:
//! duplicate object keys (known or unknown, including `\u`-escaped
//! spellings of a key) are rejected rather than last-wins, trailing
//! content after the top-level object is rejected, wrong-typed or missing
//! fields are rejected, and a non-object root is rejected. Unknown
//! single keys are ignored, as on Android.
//!
//! # Honest differences from the shared `guardsync` core
//! - The core uses **AES-256-GCM-SIV** and **Argon2id**; this module uses
//!   **AES-256-GCM** and **PBKDF2-HMAC-SHA256**, because that is what the Android app
//!   uses and interop is the point. Both are standard, vetted primitives - no custom
//!   cipher.
//! - PBKDF2 is computed directly from `hmac` + `sha2` (RFC 8018, exactly like the
//!   Android implementation's manual PBKDF2 loop). The `pbkdf2` crate in this
//!   dependency graph is built against `digest` 0.11 / `hmac` 0.13, while this crate
//!   declares `hmac` 0.12 / `sha2` 0.10; the two trait families cannot be mixed.
//!
//! # What the AEAD proves (and does not)
//! AES-256-GCM proves possession of the passphrase-derived key and integrity of the
//! ciphertext + AAD. It says nothing about *who* holds the passphrase, and the
//! identity keys inside are unsigned claims. Compare the safety number
//! out-of-band if you need peer authentication.
//!
//! # Secret hygiene
//! The UTF-8 passphrase bytes, the PBKDF2 accumulator blocks and the derived key
//! are wrapped in [`zeroize::Zeroizing`]. This is best-effort: the HMAC/AES
//! implementations and the caller's `&[char]` passphrase may retain copies this
//! module cannot reach. No key material ever appears in an error message (errors
//! are the field-less [`guardsync::Error`] variants).

use aes_gcm::aead::{consts::U12, Aead, Payload};
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
use guardsync::crypto::{b64d, b64e, random_bytes};
use guardsync::{Error, Result};
use hmac::{Hmac, Mac};
use serde::de::{self, IgnoredAny, MapAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize};
use sha2::Sha256;
use std::collections::{HashMap, VecDeque};
use zeroize::Zeroizing;

/// Prefix of the Android-compatible v2 QR text.
pub const QR_PREFIX_V2: &str = "guardsync-pair:v2:";

/// PBKDF2-HMAC-SHA256 iteration count (matches the Android app).
pub const PBKDF2_ITERATIONS: u32 = 210_000;

/// Maximum base64url characters accepted in the sealed body (after the prefix).
///
/// DoS bound; the decoded body is additionally capped at 32 KiB.
pub const MAX_SEALED_B64_LEN: usize = 64 * 1024;

/// Envelope version byte. It is also the only AAD byte (the app's pairing id is empty).
const ENVELOPE_VERSION: u8 = 1;

/// Pairing payload schema version carried in the JSON `version` field.
const PAIRING_VERSION: i64 = 1;

/// PBKDF2 salt length in bytes.
const SALT_LEN: usize = 16;

/// AES-GCM nonce length in bytes.
const NONCE_LEN: usize = 12;

/// AES-GCM authentication tag length in bytes.
const TAG_LEN: usize = 16;

/// `version || nonce || tag` with an empty ciphertext.
const MIN_ENVELOPE_LEN: usize = 1 + NONCE_LEN + TAG_LEN;

/// Maximum decoded bytes of `salt || envelope` (matches the Android app).
const MAX_SEALED_BYTES: usize = 32 * 1024;

/// 183-day rotation bound in seconds, pinned numerically (`183 * 86_400 =
/// 15_811_200`) rather than imported from the core crate, so this wire format
/// cannot silently drift if the core constant ever changes.
const ROTATION_PERIOD_SECS: i64 = 183 * 86_400;

/// Default capacity of [`QrReplaySeenSet`] (matches Android `MAX_REPLAY_ENTRIES`).
pub const MAX_REPLAY_ENTRIES: usize = 256;

/// Derived AES-256 key length in bytes.
const KEY_LEN: usize = 32;

/// Identity / ephemeral public key length in bytes.
const PUBKEY_LEN: usize = 32;

/// Payload nonce length in bytes.
const PAYLOAD_NONCE_LEN: usize = 32;

/// Max `deviceId` length in **UTF-16 code units** (Android `String.length`).
const MAX_DEVICE_ID_LEN: usize = 256;

/// Max `deviceName` length in **UTF-16 code units** (Android `String.length`).
const MAX_DEVICE_NAME_LEN: usize = 256;

/// Bounded clock skew tolerated for `createdUnix` (matches the Android app and core).
const MAX_FUTURE_SKEW_SECS: i64 = 300;

/// Minimum passphrase length in UTF-16 code units (Android `MIN_PASSPHRASE_CHARS`).
const MIN_PASSPHRASE_CHARS: usize = 8;

/// Maximum passphrase length in UTF-16 code units (Android `MAX_PASSPHRASE_CHARS`).
const MAX_PASSPHRASE_CHARS: usize = 1024;

/// The non-secret pairing payload carried inside a sealed v2 QR.
///
/// The two `*_b64` public keys and the `nonce_b64` are base64url-no-pad 32-byte
/// values. Times are unix seconds. This struct contains no secret key material.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PairingQrPayload {
    /// Payload schema version (must be `1`).
    pub version: i64,
    /// Sender device id (non-empty, at most 256 UTF-16 code units).
    pub device_id: String,
    /// Sender human-readable device name (at most 256 UTF-16 code units).
    pub device_name: String,
    /// base64url-no-pad 32-byte identity **public** key.
    pub identity_public_b64: String,
    /// base64url-no-pad 32-byte ephemeral **public** key.
    pub ephemeral_public_b64: String,
    /// Creation time, unix seconds.
    pub created_unix: i64,
    /// Expiry time, unix seconds (`now >= expires_unix` is rejected).
    pub expires_unix: i64,
    /// base64url-no-pad 32-byte replay/uniqueness nonce.
    pub nonce_b64: String,
    /// Informational counter (must be non-negative; not enforced monotonic here).
    pub counter: i64,
}

/// JSON wire shape: exact Android field names and declaration order.
///
/// Kept private so the public [`PairingQrPayload`] API stays exactly as specified
/// while serialization stays canonical.
#[derive(Serialize)]
struct WirePayload {
    version: i64,
    #[serde(rename = "deviceId")]
    device_id: String,
    #[serde(rename = "deviceName")]
    device_name: String,
    #[serde(rename = "identityPublicB64")]
    identity_public_b64: String,
    #[serde(rename = "ephemeralPublicB64")]
    ephemeral_public_b64: String,
    #[serde(rename = "createdUnix")]
    created_unix: i64,
    #[serde(rename = "expiresUnix")]
    expires_unix: i64,
    #[serde(rename = "nonceB64")]
    nonce_b64: String,
    counter: i64,
}

/// Strict `Deserialize` for [`WirePayload`].
///
/// `serde_json`'s derived struct handling already rejects a duplicate
/// *known* field, but it silently ignores a duplicated *unknown* key
/// (and generic `Value` parsing is last-wins). Android `MiniJson` rejects
/// **every** duplicate object key. This hand-written visitor therefore
/// tracks every decoded top-level key (escapes such as `device\u0049d`
/// decode to `deviceId` before comparison) and rejects any repeat, as
/// well as missing fields and wrong-typed values. Unknown keys are
/// otherwise ignored, exactly like Android's `fromJson`. A non-object
/// root (array, string, ...) fails via `Visitor`'s default `invalid_type`.
impl<'de> Deserialize<'de> for WirePayload {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct WireVisitor;
        impl<'de> Visitor<'de> for WireVisitor {
            type Value = WirePayload;

            fn expecting(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
                f.write_str("pairing payload JSON object")
            }

            fn visit_map<A>(self, mut map: A) -> std::result::Result<WirePayload, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut version: Option<i64> = None;
                let mut device_id: Option<String> = None;
                let mut device_name: Option<String> = None;
                let mut identity_public_b64: Option<String> = None;
                let mut ephemeral_public_b64: Option<String> = None;
                let mut created_unix: Option<i64> = None;
                let mut expires_unix: Option<i64> = None;
                let mut nonce_b64: Option<String> = None;
                let mut counter: Option<i64> = None;
                let mut seen_keys: Vec<String> = Vec::new();
                while let Some(key) = map.next_key::<String>()? {
                    if seen_keys.contains(&key) {
                        return Err(de::Error::custom("duplicate field"));
                    }
                    seen_keys.push(key.clone());
                    match key.as_str() {
                        "version" => version = Some(map.next_value()?),
                        "deviceId" => device_id = Some(map.next_value()?),
                        "deviceName" => device_name = Some(map.next_value()?),
                        "identityPublicB64" => identity_public_b64 = Some(map.next_value()?),
                        "ephemeralPublicB64" => ephemeral_public_b64 = Some(map.next_value()?),
                        "createdUnix" => created_unix = Some(map.next_value()?),
                        "expiresUnix" => expires_unix = Some(map.next_value()?),
                        "nonceB64" => nonce_b64 = Some(map.next_value()?),
                        "counter" => counter = Some(map.next_value()?),
                        _ => {
                            let _ = map.next_value::<IgnoredAny>()?;
                        }
                    }
                }
                Ok(WirePayload {
                    version: version.ok_or_else(|| de::Error::missing_field("version"))?,
                    device_id: device_id.ok_or_else(|| de::Error::missing_field("deviceId"))?,
                    device_name: device_name
                        .ok_or_else(|| de::Error::missing_field("deviceName"))?,
                    identity_public_b64: identity_public_b64
                        .ok_or_else(|| de::Error::missing_field("identityPublicB64"))?,
                    ephemeral_public_b64: ephemeral_public_b64
                        .ok_or_else(|| de::Error::missing_field("ephemeralPublicB64"))?,
                    created_unix: created_unix
                        .ok_or_else(|| de::Error::missing_field("createdUnix"))?,
                    expires_unix: expires_unix
                        .ok_or_else(|| de::Error::missing_field("expiresUnix"))?,
                    nonce_b64: nonce_b64.ok_or_else(|| de::Error::missing_field("nonceB64"))?,
                    counter: counter.ok_or_else(|| de::Error::missing_field("counter"))?,
                })
            }
        }
        deserializer.deserialize_map(WireVisitor)
    }
}

impl From<&PairingQrPayload> for WirePayload {
    fn from(p: &PairingQrPayload) -> Self {
        WirePayload {
            version: p.version,
            device_id: p.device_id.clone(),
            device_name: p.device_name.clone(),
            identity_public_b64: p.identity_public_b64.clone(),
            ephemeral_public_b64: p.ephemeral_public_b64.clone(),
            created_unix: p.created_unix,
            expires_unix: p.expires_unix,
            nonce_b64: p.nonce_b64.clone(),
            counter: p.counter,
        }
    }
}

impl From<WirePayload> for PairingQrPayload {
    fn from(w: WirePayload) -> Self {
        PairingQrPayload {
            version: w.version,
            device_id: w.device_id,
            device_name: w.device_name,
            identity_public_b64: w.identity_public_b64,
            ephemeral_public_b64: w.ephemeral_public_b64,
            created_unix: w.created_unix,
            expires_unix: w.expires_unix,
            nonce_b64: w.nonce_b64,
            counter: w.counter,
        }
    }
}

/// Seal `payload` into Android-compatible v2 QR text.
///
/// A fresh 16-byte salt and 12-byte GCM nonce are drawn from the OS CSPRNG per
/// call. The passphrase must be 8..=1024 UTF-16 code units (the Android app's
/// `MIN_PASSPHRASE_CHARS`..=`MAX_PASSPHRASE_CHARS`). The payload fields are
/// validated before anything is encrypted; an invalid payload is
/// `Error::InvalidInput`.
///
/// # Errors
/// `InvalidInput` for an out-of-range passphrase or invalid payload fields,
/// `Rng` if the OS CSPRNG fails, `Malformed` if AEAD encryption fails
/// (impossible for bounded input).
pub fn seal_qr_v2(payload: &PairingQrPayload, passphrase: &[char]) -> Result<String> {
    seal_qr_v2_inner(payload, passphrase, None)
}

/// Seal `payload` with an additional pairing-id AAD binding (Android
/// `pairingId`): effective AAD is `version(1) || pairing_id`.
///
/// The app passes **no** pairing id today, so production code should keep
/// using [`seal_qr_v2`] (AAD exactly `[1]`); this wrapper exists for Android
/// interop parity. An empty `pairing_id` yields AAD `[1]`, identical to
/// [`seal_qr_v2`]. Errors as [`seal_qr_v2`].
pub fn seal_qr_v2_with_pairing_id(
    payload: &PairingQrPayload,
    passphrase: &[char],
    pairing_id: &[u8],
) -> Result<String> {
    seal_qr_v2_inner(payload, passphrase, Some(pairing_id))
}

fn seal_qr_v2_inner(
    payload: &PairingQrPayload,
    passphrase: &[char],
    pairing_id: Option<&[u8]>,
) -> Result<String> {
    require_passphrase(passphrase)?;
    validate_structure(payload).map_err(|_| Error::InvalidInput)?;
    let json = payload_to_json(payload)?;
    seal_plaintext(&json[..], passphrase, pairing_id)
}

/// Open Android-compatible v2 QR text and validate the carried payload.
///
/// `text` may have surrounding whitespace (like the Android scanner input).
/// `now_unix` is the caller's clock; `max_age_secs`, when set, additionally
/// bounds `now_unix - created_unix` (must be non-negative; `now == created +
/// max_age` is still accepted).
///
/// Validation: payload `version == 1`; `deviceId` non-empty and at most 256
/// UTF-16 code units; `deviceName` at most 256; identity/ephemeral/nonce decode
/// to exactly 32 bytes of base64url; `counter >= 0`;
/// `createdUnix <= now + 300`; `now < expiresUnix`; `now < createdUnix + 183
/// days`; then the optional max age.
///
/// # Errors
/// `InvalidInput` for an out-of-range passphrase or negative `max_age_secs`;
/// `Malformed` for a bad prefix, encoding, envelope, UTF-8 or JSON;
/// `UnsupportedVersion` for an unknown envelope or payload version;
/// `Auth` if the passphrase is wrong or the salt/ciphertext/tag was tampered with;
/// `NotYetValid` / `Expired` for the time bounds.
pub fn open_qr_v2(
    text: &str,
    passphrase: &[char],
    now_unix: i64,
    max_age_secs: Option<i64>,
) -> Result<PairingQrPayload> {
    open_qr_v2_inner(text, passphrase, now_unix, max_age_secs, None, None)
}

/// Open a QR sealed with a pairing-id AAD binding (see
/// [`seal_qr_v2_with_pairing_id`]): effective AAD is `version(1) ||
/// pairing_id`. The app passes no pairing id today; an empty `pairing_id`
/// is identical to [`open_qr_v2`]. A mismatched (or missing/extra) pairing
/// id fails AEAD with `Error::Auth`. Errors otherwise as [`open_qr_v2`].
pub fn open_qr_v2_with_pairing_id(
    text: &str,
    passphrase: &[char],
    now_unix: i64,
    max_age_secs: Option<i64>,
    pairing_id: &[u8],
) -> Result<PairingQrPayload> {
    open_qr_v2_inner(
        text,
        passphrase,
        now_unix,
        max_age_secs,
        Some(pairing_id),
        None,
    )
}

/// Like [`open_qr_v2`], but additionally records the payload in `seen_set`
/// for replay detection. Recording happens **only after** full validation
/// (AEAD, JSON, structure and time); a duplicate (or a payload whose replay
/// expiry is already at/below the set's monotonic high-water mark) returns
/// `Error::Replay` and is not recorded again. See [`QrReplaySeenSet`].
pub fn open_qr_v2_with_seen_set(
    text: &str,
    passphrase: &[char],
    now_unix: i64,
    max_age_secs: Option<i64>,
    seen_set: &mut QrReplaySeenSet,
) -> Result<PairingQrPayload> {
    open_qr_v2_inner(
        text,
        passphrase,
        now_unix,
        max_age_secs,
        None,
        Some(seen_set),
    )
}

/// Like [`open_qr_v2_with_pairing_id`], plus replay recording in `seen_set`
/// keyed by `(pairing_id, nonce_b64)`. Recording happens only after full
/// validation, as in [`open_qr_v2_with_seen_set`].
pub fn open_qr_v2_with_pairing_id_and_seen_set(
    text: &str,
    passphrase: &[char],
    now_unix: i64,
    max_age_secs: Option<i64>,
    pairing_id: &[u8],
    seen_set: &mut QrReplaySeenSet,
) -> Result<PairingQrPayload> {
    open_qr_v2_inner(
        text,
        passphrase,
        now_unix,
        max_age_secs,
        Some(pairing_id),
        Some(seen_set),
    )
}

fn open_qr_v2_inner(
    text: &str,
    passphrase: &[char],
    now_unix: i64,
    max_age_secs: Option<i64>,
    pairing_id: Option<&[u8]>,
    seen_set: Option<&mut QrReplaySeenSet>,
) -> Result<PairingQrPayload> {
    require_passphrase(passphrase)?;
    if let Some(max_age) = max_age_secs {
        if max_age < 0 {
            return Err(Error::InvalidInput);
        }
    }
    // One owned snapshot: the same bytes bind the AEAD (AAD) and key any
    // replay record, even if the caller could mutate its slice concurrently.
    let pairing_id_owned: Option<Vec<u8>> = pairing_id.map(|p| p.to_vec());
    let body = sealed_body(text)?;
    // Cheap decoded-length bound before allocating (len <= 64 KiB, no overflow).
    if body.len() * 6 / 8 > MAX_SEALED_BYTES {
        return Err(Error::Malformed);
    }
    let decoded = b64url_decode(body)?;
    if decoded.len() < SALT_LEN + MIN_ENVELOPE_LEN || decoded.len() > MAX_SEALED_BYTES {
        return Err(Error::Malformed);
    }
    let (salt, envelope) = decoded.split_at(SALT_LEN);
    // Cheap public version check before the expensive KDF; the version byte is
    // also bound as AAD. Note `> MAX_SEALED_BYTES` above (not `>=`): a body of
    // exactly MAX_SEALED_BYTES with a bad version yields UnsupportedVersion.
    let envelope_version = envelope[0];
    if envelope_version != ENVELOPE_VERSION {
        return Err(Error::UnsupportedVersion(envelope_version));
    }
    let key = derive_key(passphrase, salt)?;
    let cipher = Aes256Gcm::new_from_slice(&key[..]).map_err(|_| Error::InvalidKeyLength)?;
    let nonce =
        <&Nonce<U12>>::try_from(&envelope[1..1 + NONCE_LEN]).map_err(|_| Error::Malformed)?;
    let ciphertext = &envelope[1 + NONCE_LEN..];
    let mut aad = Vec::with_capacity(1 + pairing_id_owned.as_ref().map_or(0, Vec::len));
    aad.push(ENVELOPE_VERSION);
    if let Some(pid) = &pairing_id_owned {
        aad.extend_from_slice(pid);
    }
    let plaintext = cipher
        .decrypt(
            nonce,
            Payload {
                msg: ciphertext,
                aad: &aad,
            },
        )
        .map_err(|_| Error::Auth)?;
    let plaintext = Zeroizing::new(plaintext);
    let json = core::str::from_utf8(&plaintext[..]).map_err(|_| Error::Malformed)?;
    let payload = payload_from_json(json)?;
    validate_structure(&payload)?;
    validate_time(&payload, now_unix, max_age_secs)?;
    // Full validation succeeded; only now may the replay set record it.
    if let Some(seen) = seen_set {
        let expiry = replay_expiry_unix(&payload);
        seen.record_owned(
            pairing_id_owned.as_deref(),
            &payload.nonce_b64,
            now_unix,
            expiry,
        )?;
    }
    Ok(payload)
}

/// Replay-entry lifetime: the earlier of the payload's own expiry and the
/// 183-day rotation bound (the moment validation stops accepting it).
fn replay_expiry_unix(p: &PairingQrPayload) -> i64 {
    core::cmp::min(
        p.expires_unix,
        p.created_unix.saturating_add(ROTATION_PERIOD_SECS),
    )
}

/// One non-secret replay entry (pairing-id / nonce are public routing
/// values; the empty `pairing_id_b64` means "no pairing id").
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QrReplayEntry {
    /// Owning pairing id, base64url (empty string means no pairing id).
    pub pairing_id_b64: String,
    /// Payload nonce, base64url (public routing value, not secret).
    pub nonce_b64: String,
    /// Unix seconds at which this entry stops protecting against replay.
    pub expires_unix: i64,
}

/// Non-secret snapshot of a [`QrReplaySeenSet`]: LRU-ordered entries plus
/// the monotonic clock high-water mark. Protect its integrity if you
/// persist it: tampering can suppress pairings or re-arm replays.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QrReplaySnapshot {
    /// Retained replay entries, least-recently-used first.
    pub entries: Vec<QrReplayEntry>,
    /// Monotonic clock high-water mark (unix seconds) at snapshot time.
    pub high_water_unix: i64,
}

/// Bounded in-memory replay seen-set for opened pairing payloads
/// (port of Android `QrReplayCache`).
///
/// Keyed by `(pairing_id, nonce_b64)`; `None` and `Some(&[])` pairing ids
/// share the empty key, as on Android. Entries expire at the caller-supplied
/// bound (computed internally via the `open_*_with_seen_set`
/// functions) and are purged under a **monotonic** high-water mark: once
/// time has been observed past an expiry, a clock rollback cannot revive
/// the entry (recording then returns `Error::Replay`). Capacity is bounded
/// (default [`MAX_REPLAY_ENTRIES`]); once full, the least-recently-used
/// entry is evicted, which can re-arm that nonce — the Android behaviour.
/// Per-process only unless snapshot/seeded by the caller.
#[derive(Clone, Debug)]
pub struct QrReplaySeenSet {
    max_entries: usize,
    high_water_unix: i64,
    seen: HashMap<(String, String), i64>,
    /// LRU -> MRU order of keys in `seen` (front = next eviction victim).
    order: VecDeque<(String, String)>,
}

/// Alias matching the descriptive name used for this seen-set.
pub type PairingReplaySeenSet = QrReplaySeenSet;

impl Default for QrReplaySeenSet {
    fn default() -> Self {
        Self::new()
    }
}

impl QrReplaySeenSet {
    /// New empty set with the default capacity ([`MAX_REPLAY_ENTRIES`]).
    pub fn new() -> Self {
        Self::with_capacity(MAX_REPLAY_ENTRIES)
    }

    /// New empty set holding at most `max_entries` entries (clamped to >= 1).
    pub fn with_capacity(max_entries: usize) -> Self {
        QrReplaySeenSet {
            max_entries: max_entries.max(1),
            high_water_unix: 0,
            seen: HashMap::new(),
            order: VecDeque::new(),
        }
    }

    /// Maximum entries retained.
    pub fn capacity(&self) -> usize {
        self.max_entries
    }

    /// Number of remembered entries.
    pub fn len(&self) -> usize {
        self.seen.len()
    }

    /// Whether no entries are remembered.
    pub fn is_empty(&self) -> bool {
        self.seen.is_empty()
    }

    /// Monotonic clock high-water mark (max `now_unix` ever recorded/seeded).
    pub fn high_water_unix(&self) -> i64 {
        self.high_water_unix
    }

    /// Record `(pairing_id, nonce_b64)` as seen at `now_unix`, retained until
    /// `expires_unix`. Returns `Error::Replay` for a duplicate, or when
    /// `expires_unix` is already at/below the high-water mark (a rolled-back
    /// clock must not revive it); a rejected record inserts nothing.
    /// Callers must only record payloads that have fully validated — the
    /// `open_*_with_seen_set` functions do this for you.
    pub fn record(
        &mut self,
        pairing_id: Option<&[u8]>,
        nonce_b64: &str,
        now_unix: i64,
        expires_unix: i64,
    ) -> Result<()> {
        self.record_owned(pairing_id, nonce_b64, now_unix, expires_unix)
    }

    /// Alias for [`QrReplaySeenSet::record`].
    pub fn check_and_record(
        &mut self,
        pairing_id: Option<&[u8]>,
        nonce_b64: &str,
        now_unix: i64,
        expires_unix: i64,
    ) -> Result<()> {
        self.record(pairing_id, nonce_b64, now_unix, expires_unix)
    }

    fn record_owned(
        &mut self,
        pairing_id: Option<&[u8]>,
        nonce_b64: &str,
        now_unix: i64,
        expires_unix: i64,
    ) -> Result<()> {
        // Snapshot the pairing id into its (non-secret) b64 key form now.
        let key = (
            pairing_id.map_or_else(String::new, b64url_encode),
            nonce_b64.to_string(),
        );
        self.record_key(key, now_unix, expires_unix)
    }

    fn record_key(
        &mut self,
        key: (String, String),
        now_unix: i64,
        expires_unix: i64,
    ) -> Result<()> {
        if now_unix > self.high_water_unix {
            self.high_water_unix = now_unix;
        }
        let effective_now = self.high_water_unix;
        self.purge_expired(effective_now);
        if expires_unix <= effective_now {
            return Err(Error::Replay);
        }
        if self.seen.contains_key(&key) {
            // Access-order LRU: a replay attempt keeps the entry warm.
            if let Some(pos) = self.order.iter().position(|k| k == &key) {
                if let Some(k) = self.order.remove(pos) {
                    self.order.push_back(k);
                }
            }
            return Err(Error::Replay);
        }
        self.seen.insert(key.clone(), expires_unix);
        self.order.push_back(key);
        while self.seen.len() > self.max_entries {
            match self.order.pop_front() {
                Some(old) => {
                    self.seen.remove(&old);
                }
                None => break,
            }
        }
        Ok(())
    }

    fn purge_expired(&mut self, effective_now: i64) {
        let expired: Vec<(String, String)> = self
            .seen
            .iter()
            .filter(|(_, exp)| **exp <= effective_now)
            .map(|(k, _)| k.clone())
            .collect();
        if expired.is_empty() {
            return;
        }
        for k in &expired {
            self.seen.remove(k);
        }
        self.order.retain(|k| !expired.contains(k));
    }

    /// Remove one entry (e.g. after the user cancels confirmation).
    /// Returns `true` iff it was present.
    pub fn discard(&mut self, pairing_id: Option<&[u8]>, nonce_b64: &str) -> bool {
        let key = (
            pairing_id.map_or_else(String::new, b64url_encode),
            nonce_b64.to_string(),
        );
        let removed = self.seen.remove(&key).is_some();
        if removed {
            self.order.retain(|k| k != &key);
        }
        removed
    }

    /// Forget all entries and reset the high-water mark to 0. Deliberately
    /// re-arms everything; for tests / an explicit fresh pairing session.
    pub fn clear(&mut self) {
        self.seen.clear();
        self.order.clear();
        self.high_water_unix = 0;
    }

    /// Non-secret snapshot (entries in LRU -> MRU order) for persistence.
    pub fn snapshot(&self) -> QrReplaySnapshot {
        QrReplaySnapshot {
            entries: self
                .order
                .iter()
                .filter_map(|k| {
                    self.seen.get(k).map(|exp| QrReplayEntry {
                        pairing_id_b64: k.0.clone(),
                        nonce_b64: k.1.clone(),
                        expires_unix: *exp,
                    })
                })
                .collect(),
            high_water_unix: self.high_water_unix,
        }
    }

    /// Restore a snapshot, advancing the high-water mark monotonically.
    /// All-or-nothing validation (never clamps): `high_water_unix` must lie
    /// in `[0, now_unix + 300]`, entries must fit this set's capacity, each
    /// nonce must decode to exactly 32 bytes and each non-empty pairing id
    /// must be valid base64url — otherwise `Error::Malformed` and nothing
    /// is applied. Entries already expired under the effective high-water
    /// mark are skipped.
    pub fn seed(&mut self, snapshot: &QrReplaySnapshot, now_unix: i64) -> Result<()> {
        if snapshot.entries.len() > self.max_entries {
            return Err(Error::Malformed);
        }
        if snapshot.high_water_unix < 0
            || snapshot.high_water_unix > now_unix.saturating_add(MAX_FUTURE_SKEW_SECS)
        {
            return Err(Error::Malformed);
        }
        for e in &snapshot.entries {
            if e.pairing_id_b64.len() > MAX_SEALED_B64_LEN || e.nonce_b64.len() > MAX_SEALED_B64_LEN
            {
                return Err(Error::Malformed);
            }
            if !e.pairing_id_b64.is_empty() {
                b64url_decode(&e.pairing_id_b64)?;
            }
            if b64url_decode(&e.nonce_b64)?.len() != PAYLOAD_NONCE_LEN {
                return Err(Error::Malformed);
            }
        }
        if snapshot.high_water_unix > self.high_water_unix {
            self.high_water_unix = snapshot.high_water_unix;
        }
        if now_unix > self.high_water_unix {
            self.high_water_unix = now_unix;
        }
        let effective_now = self.high_water_unix;
        self.purge_expired(effective_now);
        for e in &snapshot.entries {
            if e.expires_unix <= effective_now {
                continue;
            }
            let key = (e.pairing_id_b64.clone(), e.nonce_b64.clone());
            if let Some(pos) = self.order.iter().position(|k| k == &key) {
                if let Some(old) = self.order.remove(pos) {
                    self.order.push_back(old);
                }
            } else {
                self.order.push_back(key.clone());
            }
            self.seen.insert(key, e.expires_unix);
            while self.seen.len() > self.max_entries {
                match self.order.pop_front() {
                    Some(old) => {
                        self.seen.remove(&old);
                    }
                    None => break,
                }
            }
        }
        Ok(())
    }
}

/// Enforce the Android passphrase policy: 8..=1024 UTF-16 code units.
///
/// Counted in UTF-16 code units (not Rust `char`s) so a non-BMP passphrase is
/// measured exactly like the Android app measures its `CharArray` input.
fn require_passphrase(passphrase: &[char]) -> Result<()> {
    let units: usize = passphrase.iter().map(|c| c.len_utf16()).sum();
    if !(MIN_PASSPHRASE_CHARS..=MAX_PASSPHRASE_CHARS).contains(&units) {
        return Err(Error::InvalidInput);
    }
    Ok(())
}

/// Trim, check the v2 prefix, and return the bounded base64url body.
fn sealed_body(text: &str) -> Result<&str> {
    let text = text.trim();
    let body = text.strip_prefix(QR_PREFIX_V2).ok_or(Error::Malformed)?;
    if body.is_empty() || body.len() > MAX_SEALED_B64_LEN {
        return Err(Error::Malformed);
    }
    Ok(body)
}

/// Encrypt `plaintext` and wrap it as v2 QR text (`salt || envelope`),
/// drawing a fresh salt and nonce from the OS CSPRNG.
fn seal_plaintext(
    plaintext: &[u8],
    passphrase: &[char],
    pairing_id: Option<&[u8]>,
) -> Result<String> {
    let salt = random_bytes::<SALT_LEN>()?;
    let nonce_bytes = random_bytes::<NONCE_LEN>()?;
    seal_plaintext_deterministic(plaintext, passphrase, &salt, &nonce_bytes, pairing_id)
}

/// Deterministic sealing seam: same encryption as [`seal_plaintext`] but with
/// caller-pinned salt/nonce. Production always passes CSPRNG values; the
/// pinned form exists so tests can pin known-answer vectors derived
/// independently of this module (see the AEAD KAT test).
fn seal_plaintext_deterministic(
    plaintext: &[u8],
    passphrase: &[char],
    salt: &[u8],
    nonce_bytes: &[u8],
    pairing_id: Option<&[u8]>,
) -> Result<String> {
    if salt.len() != SALT_LEN || nonce_bytes.len() != NONCE_LEN {
        return Err(Error::Malformed);
    }
    // The decoded body is salt || envelope, and the envelope adds
    // MIN_ENVELOPE_LEN + plaintext. Cap the plaintext so the body can never
    // exceed MAX_SEALED_BYTES — the same bound `open` enforces, so anything
    // sealed here is openable there.
    if plaintext.len() > MAX_SEALED_BYTES - SALT_LEN - MIN_ENVELOPE_LEN {
        return Err(Error::InvalidInput);
    }
    let key = derive_key(passphrase, salt)?;
    let cipher = Aes256Gcm::new_from_slice(&key[..]).map_err(|_| Error::InvalidKeyLength)?;
    let nonce = <&Nonce<U12>>::try_from(nonce_bytes).map_err(|_| Error::Malformed)?;
    let mut aad = Vec::with_capacity(1 + pairing_id.map_or(0, |p| p.len()));
    aad.push(ENVELOPE_VERSION);
    if let Some(pid) = pairing_id {
        aad.extend_from_slice(pid);
    }
    let ciphertext = cipher
        .encrypt(
            nonce,
            Payload {
                msg: plaintext,
                aad: &aad,
            },
        )
        .map_err(|_| Error::Malformed)?;
    let mut body = Vec::with_capacity(SALT_LEN + MIN_ENVELOPE_LEN + ciphertext.len());
    body.extend_from_slice(salt);
    body.push(ENVELOPE_VERSION);
    body.extend_from_slice(nonce_bytes);
    body.extend_from_slice(&ciphertext);
    Ok(format!("{}{}", QR_PREFIX_V2, b64url_encode(&body)))
}

/// Serialize the payload to canonical JSON (fixed Android field order).
fn payload_to_json(payload: &PairingQrPayload) -> Result<Zeroizing<Vec<u8>>> {
    let json = serde_json::to_vec(&WirePayload::from(payload)).map_err(|_| Error::Serde)?;
    Ok(Zeroizing::new(json))
}

/// Strict parse of the canonical JSON payload.
fn payload_from_json(json: &str) -> Result<PairingQrPayload> {
    let wire: WirePayload = serde_json::from_str(json).map_err(|_| Error::Malformed)?;
    Ok(PairingQrPayload::from(wire))
}

/// Structural checks shared by seal and open (no time checks).
fn validate_structure(p: &PairingQrPayload) -> Result<()> {
    if p.version != PAIRING_VERSION {
        return Err(match u8::try_from(p.version) {
            Ok(v) => Error::UnsupportedVersion(v),
            Err(_) => Error::Malformed,
        });
    }
    if p.device_id.is_empty() || utf16_len(&p.device_id) > MAX_DEVICE_ID_LEN {
        return Err(Error::Malformed);
    }
    if utf16_len(&p.device_name) > MAX_DEVICE_NAME_LEN {
        return Err(Error::Malformed);
    }
    check_fixed_b64(&p.identity_public_b64, PUBKEY_LEN)?;
    check_fixed_b64(&p.ephemeral_public_b64, PUBKEY_LEN)?;
    check_fixed_b64(&p.nonce_b64, PAYLOAD_NONCE_LEN)?;
    if p.counter < 0 {
        return Err(Error::Malformed);
    }
    Ok(())
}

/// Time bounds, in the same order and with the same inclusivity as the app.
fn validate_time(p: &PairingQrPayload, now_unix: i64, max_age_secs: Option<i64>) -> Result<()> {
    // Bounded future skew: exactly +300 s is accepted, +301 s is not.
    if p.created_unix > now_unix.saturating_add(MAX_FUTURE_SKEW_SECS) {
        return Err(Error::NotYetValid);
    }
    // Expiry is exclusive at the end: now == expiresUnix is already expired.
    if now_unix >= p.expires_unix {
        return Err(Error::Expired);
    }
    // 183-day rotation bound, inclusive: now == created + period is expired.
    // (`ROTATION_PERIOD_SECS` is pinned locally as 183 * 86_400.)
    if p.created_unix.saturating_add(ROTATION_PERIOD_SECS) <= now_unix {
        return Err(Error::Expired);
    }
    if let Some(max_age) = max_age_secs {
        // Inclusive: now == created + maxAge is still inside the window.
        if now_unix > p.created_unix.saturating_add(max_age) {
            return Err(Error::Expired);
        }
    }
    Ok(())
}

/// Length of `s` in UTF-16 code units, matching Android `String.length`.
fn utf16_len(s: &str) -> usize {
    s.encode_utf16().count()
}

/// Decode a base64url value and require exactly `len` bytes.
fn check_fixed_b64(s: &str, len: usize) -> Result<()> {
    if b64url_decode(s)?.len() != len {
        return Err(Error::Malformed);
    }
    Ok(())
}

/// Base64url-no-pad encode.
///
/// `guardsync::crypto::b64e` is already URL-safe no-pad in this crate; the
/// translation is a defensive no-op that pins the wire format even if the core
/// helper ever switches to the standard alphabet.
fn b64url_encode(data: &[u8]) -> String {
    let mut s = b64e(data);
    s.retain(|c| c != '=');
    s.chars()
        .map(|c| match c {
            '+' => '-',
            '/' => '_',
            other => other,
        })
        .collect()
}

/// Value of a base64url sextet byte, if it is in the alphabet.
fn b64url_sextet(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'-' => Some(62),
        b'_' => Some(63),
        _ => None,
    }
}

/// Strict base64url-no-pad decode.
///
/// Rejects padding, characters outside the base64url alphabet, impossible
/// lengths (`len % 4 == 1`), and non-canonical non-zero trailing bits in a
/// partial final group (`len % 4 == 2`: low 4 bits of the last sextet;
/// `len % 4 == 3`: low 2 bits), exactly like the Android `Base64Url.decode`
/// (the underlying `base64` decoder does not reliably reject the latter).
fn b64url_decode(s: &str) -> Result<Vec<u8>> {
    if s.len() % 4 == 1 {
        return Err(Error::Malformed);
    }
    if !s.bytes().all(|b| b64url_sextet(b).is_some()) {
        return Err(Error::Malformed);
    }
    match s.len() % 4 {
        2 | 3 => {
            // Alphabet validated above and length is non-zero here.
            let last = b64url_sextet(*s.as_bytes().last().unwrap_or(&0)).unwrap_or(0);
            let trailing_mask: u8 = if s.len() % 4 == 2 { 0x0F } else { 0x03 };
            if last & trailing_mask != 0 {
                return Err(Error::Malformed);
            }
        }
        _ => {}
    }
    b64d(s).map_err(|_| Error::Malformed)
}

/// Derive the AES-256 key: PBKDF2-HMAC-SHA256(passphrase UTF-8, salt, 210_000, 32).
fn derive_key(passphrase: &[char], salt: &[u8]) -> Result<Zeroizing<[u8; KEY_LEN]>> {
    // UTF-8 encode into a Zeroizing byte buffer with capacity reserved at
    // the *exact* total encoded length (sum of `len_utf8`). Reserving only
    // `3 * chars` would under-reserve for 4-byte chars (e.g. emoji), forcing
    // a reallocation that frees the old buffer *without* zeroizing the
    // passphrase bytes it held. Exact reservation means no reallocation can
    // occur. Rust `char` is always a valid scalar value, so (unlike
    // Android's UTF-16 input) this cannot fail.
    let capacity: usize = passphrase.iter().map(|c| c.len_utf8()).sum();
    let mut password = Zeroizing::new(Vec::<u8>::with_capacity(capacity));
    let mut buf = [0u8; 4];
    for &c in passphrase {
        password.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
    }
    debug_assert_eq!(password.len(), capacity);
    let mut key = Zeroizing::new([0u8; KEY_LEN]);
    pbkdf2_hmac_sha256(&password[..], salt, PBKDF2_ITERATIONS, &mut key[..])?;
    Ok(key)
}

/// PBKDF2 (RFC 8018) with HMAC-SHA256, filling `out`.
///
/// Same construction as the Android app's manual loop: `U1 = PRF(P, S ||
/// INT_32_BE(i))`, `T = U1 xor U2 xor ... xor Uc`. The accumulator blocks are
/// zeroized; the HMAC internal key schedule is not reachable by this code.
fn pbkdf2_hmac_sha256(password: &[u8], salt: &[u8], iterations: u32, out: &mut [u8]) -> Result<()> {
    if iterations == 0 || out.is_empty() {
        return Err(Error::InvalidInput);
    }
    let prf = Hmac::<Sha256>::new_from_slice(password).map_err(|_| Error::Kdf)?;
    let mut u = Zeroizing::new([0u8; 32]);
    let mut t = Zeroizing::new([0u8; 32]);
    let mut pos = 0usize;
    let mut block: u32 = 1;
    while pos < out.len() {
        let mut mac = prf.clone();
        mac.update(salt);
        mac.update(&block.to_be_bytes());
        u.copy_from_slice(&mac.finalize().into_bytes());
        t.copy_from_slice(&u[..]);
        for _ in 1..iterations {
            let mut mac = prf.clone();
            mac.update(&u[..]);
            u.copy_from_slice(&mac.finalize().into_bytes());
            for (acc, cur) in t.iter_mut().zip(u.iter()) {
                *acc ^= *cur;
            }
        }
        let n = core::cmp::min(out.len() - pos, 32);
        out[pos..pos + n].copy_from_slice(&t[..n]);
        pos += n;
        block = block.checked_add(1).ok_or(Error::InvalidInput)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const PASS: &str = "correct horse battery staple";
    const NOW: i64 = 1_700_000_000;
    const DAY: i64 = 86_400;

    fn pass() -> Vec<char> {
        PASS.chars().collect()
    }

    fn wrong_pass() -> Vec<char> {
        "incorrect horse battery staple".chars().collect()
    }

    fn b64_32(fill: u8) -> String {
        b64url_encode(&[fill; 32])
    }

    fn payload_with_times(created: i64, expires: i64) -> PairingQrPayload {
        PairingQrPayload {
            version: PAIRING_VERSION,
            device_id: "device-1234".to_string(),
            device_name: "Pixel 9".to_string(),
            identity_public_b64: b64_32(1),
            ephemeral_public_b64: b64_32(2),
            created_unix: created,
            expires_unix: expires,
            nonce_b64: b64_32(3),
            counter: 7,
        }
    }

    fn payload(now: i64) -> PairingQrPayload {
        payload_with_times(now, now.saturating_add(DAY))
    }

    /// Seal arbitrary JSON through the low-level path (bypasses payload validation
    /// so tests can craft invalid-but-authentic payloads).
    fn seal_json(p: &PairingQrPayload) -> String {
        let json = payload_to_json(p).expect("serialize payload");
        seal_plaintext(&json[..], &pass(), None).expect("seal payload")
    }

    /// Seal a raw JSON string (invalid-but-authentic craft for parser tests).
    fn seal_raw_json(json: &str) -> String {
        seal_plaintext(json.as_bytes(), &pass(), None).expect("seal raw json")
    }

    fn body_of(text: &str) -> Vec<u8> {
        let body = text.strip_prefix(QR_PREFIX_V2).expect("v2 prefix");
        b64url_decode(body).expect("body decodes")
    }

    fn text_of(body: &[u8]) -> String {
        format!("{}{}", QR_PREFIX_V2, b64url_encode(body))
    }

    fn hex(s: &str) -> Vec<u8> {
        s.as_bytes()
            .as_chunks::<2>()
            .0
            .iter()
            .map(|pair| {
                let hi = (pair[0] as char).to_digit(16).expect("hex") as u8;
                let lo = (pair[1] as char).to_digit(16).expect("hex") as u8;
                (hi << 4) | lo
            })
            .collect()
    }

    #[test]
    fn roundtrip_and_whitespace() {
        let p = payload(NOW);
        let text = seal_qr_v2(&p, &pass()).expect("seal");
        assert!(text.starts_with(QR_PREFIX_V2));
        assert_eq!(open_qr_v2(&text, &pass(), NOW + 5, None).expect("open"), p);
        // Surrounding whitespace is tolerated, like the Android scanner input.
        let padded = format!("\n  {text} \t");
        assert_eq!(
            open_qr_v2(&padded, &pass(), NOW + 5, None).expect("open"),
            p
        );
    }

    #[test]
    fn wrong_passphrase_is_auth_error() {
        let text = seal_qr_v2(&payload(NOW), &pass()).expect("seal");
        assert!(matches!(
            open_qr_v2(&text, &wrong_pass(), NOW, None),
            Err(Error::Auth)
        ));
    }

    #[test]
    fn tampered_salt_or_body_is_rejected() {
        let text = seal_qr_v2(&payload(NOW), &pass()).expect("seal");

        // Flip one salt bit: a different key is derived, GCM authentication fails.
        let mut body = body_of(&text);
        body[0] ^= 1;
        assert!(matches!(
            open_qr_v2(&text_of(&body), &pass(), NOW, None),
            Err(Error::Auth)
        ));

        // Flip one nonce bit (first nonce byte, right after the version).
        let mut body = body_of(&text);
        body[SALT_LEN + 1] ^= 1;
        assert!(matches!(
            open_qr_v2(&text_of(&body), &pass(), NOW, None),
            Err(Error::Auth)
        ));
        let mut body = body_of(&text);
        body[SALT_LEN + 1 + NONCE_LEN - 1] ^= 1;
        assert!(matches!(
            open_qr_v2(&text_of(&body), &pass(), NOW, None),
            Err(Error::Auth)
        ));

        // Flip one ciphertext bit.
        let mut body = body_of(&text);
        body[SALT_LEN + MIN_ENVELOPE_LEN] ^= 1;
        assert!(matches!(
            open_qr_v2(&text_of(&body), &pass(), NOW, None),
            Err(Error::Auth)
        ));

        // Flip one tag bit.
        let mut body = body_of(&text);
        let last = body.len() - 1;
        body[last] ^= 1;
        assert!(matches!(
            open_qr_v2(&text_of(&body), &pass(), NOW, None),
            Err(Error::Auth)
        ));
    }

    #[test]
    fn truncated_input_is_rejected() {
        let text = seal_qr_v2(&payload(NOW), &pass()).expect("seal");
        let raw = body_of(&text);
        // Structural truncation: decoded body shorter than salt+minimum
        // envelope (16 + 29 = 45 bytes) is Malformed before any KDF.
        for keep in [0usize, 1, 15, 16, 29, SALT_LEN + MIN_ENVELOPE_LEN - 1] {
            assert!(
                matches!(
                    open_qr_v2(&text_of(&raw[..keep]), &pass(), NOW, None),
                    Err(Error::Malformed)
                ),
                "decoded body truncated to {keep} bytes must be Malformed"
            );
        }
        // Tag-only truncation (and mid-ciphertext truncation): the envelope
        // is structurally intact, so GCM authentication fails with Auth.
        for keep in [raw.len() - 1, raw.len() / 2] {
            assert!(
                keep >= SALT_LEN + MIN_ENVELOPE_LEN,
                "test premise: {keep} must retain a structurally valid envelope"
            );
            assert!(
                matches!(
                    open_qr_v2(&text_of(&raw[..keep]), &pass(), NOW, None),
                    Err(Error::Auth)
                ),
                "decoded body truncated to {keep} bytes must be Auth"
            );
        }
        assert!(matches!(
            open_qr_v2(QR_PREFIX_V2, &pass(), NOW, None),
            Err(Error::Malformed)
        ));
        assert!(matches!(
            open_qr_v2("not a pairing qr", &pass(), NOW, None),
            Err(Error::Malformed)
        ));
    }

    #[test]
    fn oversized_input_is_rejected() {
        // Over the encoded cap.
        let huge = format!("{}{}", QR_PREFIX_V2, "A".repeat(MAX_SEALED_B64_LEN + 1));
        assert!(matches!(
            open_qr_v2(&huge, &pass(), NOW, None),
            Err(Error::Malformed)
        ));
        // Within the encoded cap but over the 32 KiB decoded cap.
        let too_many_bytes = format!("{}{}", QR_PREFIX_V2, "A".repeat(MAX_SEALED_B64_LEN));
        assert!(matches!(
            open_qr_v2(&too_many_bytes, &pass(), NOW, None),
            Err(Error::Malformed)
        ));
    }

    #[test]
    fn bad_envelope_version_is_rejected() {
        let text = seal_qr_v2(&payload(NOW), &pass()).expect("seal");
        let mut body = body_of(&text);
        body[SALT_LEN] = 2;
        assert!(matches!(
            open_qr_v2(&text_of(&body), &pass(), NOW, None),
            Err(Error::UnsupportedVersion(2))
        ));
    }

    #[test]
    fn bad_payload_version_is_rejected() {
        let mut p = payload(NOW);
        p.version = 2;
        let text = seal_json(&p);
        assert!(matches!(
            open_qr_v2(&text, &pass(), NOW, None),
            Err(Error::UnsupportedVersion(2))
        ));
    }

    #[test]
    fn future_created_boundary() {
        let at = seal_json(&payload_with_times(NOW + MAX_FUTURE_SKEW_SECS, NOW + 1000));
        assert!(open_qr_v2(&at, &pass(), NOW, None).is_ok());
        let beyond = seal_json(&payload_with_times(
            NOW + MAX_FUTURE_SKEW_SECS + 1,
            NOW + 1000,
        ));
        assert!(matches!(
            open_qr_v2(&beyond, &pass(), NOW, None),
            Err(Error::NotYetValid)
        ));
    }

    #[test]
    fn expired_payload_is_rejected() {
        let at_expiry = seal_json(&payload_with_times(NOW - 100, NOW));
        assert!(matches!(
            open_qr_v2(&at_expiry, &pass(), NOW, None),
            Err(Error::Expired)
        ));
        let still_valid = seal_json(&payload_with_times(NOW - 100, NOW + 1));
        assert!(open_qr_v2(&still_valid, &pass(), NOW, None).is_ok());
    }

    #[test]
    fn rotation_period_is_enforced() {
        // Pinned numerically (183 days), not via any imported constant.
        let period: i64 = 183 * 86_400;
        assert_eq!(period, 15_811_200);
        assert_eq!(ROTATION_PERIOD_SECS, period);
        let at_rotation = seal_json(&payload_with_times(NOW - period, NOW + 100));
        assert!(matches!(
            open_qr_v2(&at_rotation, &pass(), NOW, None),
            Err(Error::Expired)
        ));
        let just_inside = seal_json(&payload_with_times(NOW - period + 1, NOW + 100));
        assert!(open_qr_v2(&just_inside, &pass(), NOW, None).is_ok());
    }

    #[test]
    fn max_age_applies_to_created() {
        let text = seal_json(&payload_with_times(NOW - 100, NOW + 100));
        assert!(matches!(
            open_qr_v2(&text, &pass(), NOW, Some(99)),
            Err(Error::Expired)
        ));
        // Inclusive boundary.
        assert!(open_qr_v2(&text, &pass(), NOW, Some(100)).is_ok());
        assert!(matches!(
            open_qr_v2(&text, &pass(), NOW, Some(-1)),
            Err(Error::InvalidInput)
        ));
    }

    #[test]
    fn canonical_json_field_order() {
        let p = payload(NOW);
        let json = payload_to_json(&p).expect("serialize");
        let json = String::from_utf8(json.to_vec()).expect("utf8");
        // Hardcoded base64url literals ([0x01;32], [0x02;32], [0x03;32],
        // derived independently with Python `base64.urlsafe_b64encode` —
        // deliberately NOT this module's own `b64url_encode`/`b64_32`).
        let expected = format!(
            "{{\"version\":1,\"deviceId\":\"device-1234\",\"deviceName\":\"Pixel 9\",\
             \"identityPublicB64\":\"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE\",\
             \"ephemeralPublicB64\":\"AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI\",\
             \"createdUnix\":{},\"expiresUnix\":{},\
             \"nonceB64\":\"AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM\",\"counter\":7}}",
            NOW,
            NOW + DAY,
        );
        assert_eq!(json, expected);
        // And it parses back losslessly.
        assert_eq!(payload_from_json(&json).expect("parse"), p);
    }

    #[test]
    fn malformed_base64url_is_rejected() {
        // Invalid character.
        assert!(matches!(
            open_qr_v2(&format!("{}abc!def", QR_PREFIX_V2), &pass(), NOW, None),
            Err(Error::Malformed)
        ));
        // Standard-alphabet chars are not base64url.
        assert!(matches!(
            open_qr_v2(&format!("{}ab+cd/", QR_PREFIX_V2), &pass(), NOW, None),
            Err(Error::Malformed)
        ));
        // Padding is not allowed.
        let text = seal_qr_v2(&payload(NOW), &pass()).expect("seal");
        assert!(matches!(
            open_qr_v2(&format!("{text}="), &pass(), NOW, None),
            Err(Error::Malformed)
        ));
        // Impossible length (len % 4 == 1).
        assert!(matches!(
            open_qr_v2(&format!("{}AAAAA", QR_PREFIX_V2), &pass(), NOW, None),
            Err(Error::Malformed)
        ));
    }

    #[test]
    fn malformed_payload_field_is_rejected() {
        let mut p = payload(NOW);
        p.identity_public_b64 = "not base64url!".to_string();
        let text = seal_json(&p);
        assert!(matches!(
            open_qr_v2(&text, &pass(), NOW, None),
            Err(Error::Malformed)
        ));
    }

    #[test]
    fn invalid_payload_fields_are_rejected_on_seal() {
        let mut p = payload(NOW);
        p.device_id = String::new();
        assert!(matches!(seal_qr_v2(&p, &pass()), Err(Error::InvalidInput)));

        let mut p = payload(NOW);
        p.device_name = "x".repeat(MAX_DEVICE_NAME_LEN + 1);
        assert!(matches!(seal_qr_v2(&p, &pass()), Err(Error::InvalidInput)));

        let mut p = payload(NOW);
        p.nonce_b64 = b64url_encode(&[0u8; 31]);
        assert!(matches!(seal_qr_v2(&p, &pass()), Err(Error::InvalidInput)));

        let mut p = payload(NOW);
        p.counter = -1;
        assert!(matches!(seal_qr_v2(&p, &pass()), Err(Error::InvalidInput)));

        assert!(matches!(
            seal_qr_v2(&payload(NOW), &[]),
            Err(Error::InvalidInput)
        ));
    }

    #[test]
    fn passphrase_policy_matches_android() {
        let seven: Vec<char> = "abcdefg".chars().collect();
        assert!(matches!(
            seal_qr_v2(&payload(NOW), &seven),
            Err(Error::InvalidInput)
        ));
        let too_long: Vec<char> = "a".repeat(MAX_PASSPHRASE_CHARS + 1).chars().collect();
        assert!(matches!(
            seal_qr_v2(&payload(NOW), &too_long),
            Err(Error::InvalidInput)
        ));
    }

    // --- Independently derived vectors -------------------------------------
    //
    // Derivation (Python 3.12, `cryptography` 50.0.2 + `hashlib`, run offline;
    // NO expected value below was produced by this Rust module):
    //   key  = hashlib.pbkdf2_hmac('sha256', b'correct horse battery staple',
    //                              salt=bytes(range(16)), 210_000, 32)
    //        = 18465cade096c185b5f60765891fca3f74477e23fd9b6fc88faf7831a91753ac
    //   ct   = AESGCM(key).encrypt(nonce=bytes(range(0x10,0x1c)), pt, aad)
    //   body = salt || 0x01 || nonce || ct||tag ; qr = prefix||b64url_nopad(body)
    // with aad = b'\x01' (plain) or b'\x01' + bytes(range(16)) (pairing-id KAT).
    const KAT_SALT_HEX: &str = "000102030405060708090a0b0c0d0e0f";
    const KAT_NONCE_HEX: &str = "101112131415161718191a1b";
    const KAT_KEY_HEX: &str = "18465cade096c185b5f60765891fca3f74477e23fd9b6fc88faf7831a91753ac";
    const KAT_JSON: &str = "{\"version\":1,\"deviceId\":\"device-kat\",\"deviceName\":\"KAT Phone\",\"identityPublicB64\":\"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE\",\"ephemeralPublicB64\":\"AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI\",\"createdUnix\":1700000000,\"expiresUnix\":1700003600,\"nonceB64\":\"AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM\",\"counter\":7}";
    const KAT_QR: &str = "guardsync-pair:v2:AAECAwQFBgcICQoLDA0ODwEQERITFBUWFxgZGhtizcOcwuED9qmh1u-pIvKLlSbZynpV4XrVa0CUel4Mwmy7ysOQ8G6LOShVh3osoTm1617-0PB8bDftiOphTaGXj_PWfSHjq8lVErIo3O8QDhbeaf88G7AuhjPiVUwucHNJbQdTmBCMwwljLSGbE-dMOyVZArE6yz042OL_8wOYvu554lcuo56KvyD4rX5a3bK8-RWYyYe_8_-CxWTJKJuIN_bTTPeEJKAT5xVgABWheJQQRJUta2LSMNc602jgwVI6gOB44xe8tQa_imBdOkJWjYHnHucyusIu4UNx2wjsOMFWIqtbsbtZJ0FaFh0btK6zXqjrfMBVPJnHc6dd7bb0a1mGHMEOXTE7ysAhTEl0sZclTs3C8jh3nw0vH-jrE03Iz-VZKnZpOy51jhZweu3KKPw2v8edmxZKopz5A5Bv4PICMz6knxhFERQ";
    const KAT_QR_WITH_PAIRING_ID: &str = "guardsync-pair:v2:AAECAwQFBgcICQoLDA0ODwEQERITFBUWFxgZGhtizcOcwuED9qmh1u-pIvKLlSbZynpV4XrVa0CUel4Mwmy7ysOQ8G6LOShVh3osoTm1617-0PB8bDftiOphTaGXj_PWfSHjq8lVErIo3O8QDhbeaf88G7AuhjPiVUwucHNJbQdTmBCMwwljLSGbE-dMOyVZArE6yz042OL_8wOYvu554lcuo56KvyD4rX5a3bK8-RWYyYe_8_-CxWTJKJuIN_bTTPeEJKAT5xVgABWheJQQRJUta2LSMNc602jgwVI6gOB44xe8tQa_imBdOkJWjYHnHucyusIu4UNx2wjsOMFWIqtbsbtZJ0FaFh0btK6zXqjrfMBVPJnHc6dd7bb0a1mGHMEOXTE7ysAhTEl0sZclTs3C8jh3nw0vH-jrE03Iz-VZKnZpOy51jhZweu3KKPw2v8edmxZKoprGexFbdKM_U1PYxBsSlgE";

    fn kat_payload() -> PairingQrPayload {
        PairingQrPayload {
            version: 1,
            device_id: "device-kat".to_string(),
            device_name: "KAT Phone".to_string(),
            identity_public_b64: "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE".to_string(),
            ephemeral_public_b64: "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI".to_string(),
            created_unix: 1_700_000_000,
            expires_unix: 1_700_003_600,
            nonce_b64: "AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM".to_string(),
            counter: 7,
        }
    }

    #[test]
    fn aead_known_answer_matches_python_cryptography() {
        let salt = hex(KAT_SALT_HEX);
        let nonce = hex(KAT_NONCE_HEX);
        // PBKDF2 output pinned against Python hashlib (see derivation above).
        let key = derive_key(&pass(), &salt).expect("derive key");
        assert_eq!(&key[..], &hex(KAT_KEY_HEX)[..]);

        // Short-plaintext AEAD KAT: AES-256-GCM(key, nonce, b"hello kat",
        // aad=b"\x01") -> ct||tag below (Python `cryptography` AESGCM).
        let short = seal_plaintext_deterministic(b"hello kat", &pass(), &salt, &nonce, None)
            .expect("deterministic seal");
        assert_eq!(
            body_of(&short),
            hex(concat!(
                "000102030405060708090a0b0c0d0e0f",
                "01",
                "101112131415161718191a1b",
                "718ad995dfb201f8b3ee83197ea99f0de2c45732cde88d4ce1"
            ))
        );

        // Full fixed QR string, derived end-to-end in Python (PBKDF2 +
        // AES-256-GCM + base64url). This fails if ANY of KDF, AEAD, AAD
        // layout or base64url encoding diverges from the Android format.
        let text = seal_plaintext_deterministic(KAT_JSON.as_bytes(), &pass(), &salt, &nonce, None)
            .expect("deterministic seal json");
        assert_eq!(text, KAT_QR);
        assert_eq!(
            open_qr_v2(KAT_QR, &pass(), NOW + 1, None).expect("open python qr"),
            kat_payload()
        );
    }

    #[test]
    fn pairing_id_known_answer_and_binding() {
        let salt = hex(KAT_SALT_HEX);
        let nonce = hex(KAT_NONCE_HEX);
        let pairing_id: Vec<u8> = (0u8..16).collect();
        // Python: AESGCM(key).encrypt(nonce, KAT_JSON, aad=b"\x01"+pairing_id).
        let text = seal_plaintext_deterministic(
            KAT_JSON.as_bytes(),
            &pass(),
            &salt,
            &nonce,
            Some(&pairing_id),
        )
        .expect("deterministic seal with pairing id");
        assert_eq!(text, KAT_QR_WITH_PAIRING_ID);
        assert_eq!(
            open_qr_v2_with_pairing_id(KAT_QR_WITH_PAIRING_ID, &pass(), NOW + 1, None, &pairing_id)
                .expect("open with pairing id"),
            kat_payload()
        );
        // Missing pairing id (plain open) or a wrong one must fail the AEAD.
        assert!(matches!(
            open_qr_v2(KAT_QR_WITH_PAIRING_ID, &pass(), NOW + 1, None),
            Err(Error::Auth)
        ));
        assert!(matches!(
            open_qr_v2_with_pairing_id(KAT_QR_WITH_PAIRING_ID, &pass(), NOW + 1, None, &[9u8; 16]),
            Err(Error::Auth)
        ));
        // Empty pairing id yields AAD [1]: identical to the plain functions.
        assert_eq!(
            open_qr_v2_with_pairing_id(KAT_QR, &pass(), NOW + 1, None, &[])
                .expect("empty pairing id == none"),
            kat_payload()
        );
        // Wrapper roundtrip: sealed with a pairing id, plain open fails.
        let sealed =
            seal_qr_v2_with_pairing_id(&kat_payload(), &pass(), &pairing_id).expect("seal wrapper");
        assert!(matches!(
            open_qr_v2(&sealed, &pass(), NOW + 1, None),
            Err(Error::Auth)
        ));
        assert_eq!(
            open_qr_v2_with_pairing_id(&sealed, &pass(), NOW + 1, None, &pairing_id)
                .expect("open wrapper"),
            kat_payload()
        );
    }

    #[test]
    fn base64url_known_answers_and_trailing_bits() {
        // Vectors derived independently (RFC 4648 §5 alphabet, Python
        // `base64.urlsafe_b64encode(...).rstrip(b'=')`).
        let cases: &[(&[u8], &str)] = &[
            (b"", ""),
            (&[0x00], "AA"),
            (&[0xFF], "_w"),
            (&[0xFB, 0xFF], "-_8"),
            (&[0xFB, 0xFF, 0xFE], "-__-"),
            (b"hello", "aGVsbG8"),
        ];
        for (raw, enc) in cases {
            assert_eq!(b64url_encode(raw), *enc, "encode {raw:?}");
            assert_eq!(b64url_decode(enc).expect("decode"), *raw, "decode {enc}");
        }
        assert_eq!(
            b64url_encode(&[1u8; 32]),
            "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE"
        );
        assert_eq!(
            b64url_encode(&[0x11u8; 32]),
            "ERERERERERERERERERERERERERERERERERERERERERE"
        );
        // Non-canonical trailing bits must be rejected (Android parity):
        // "_x" differs from "_w" only in the 4 trailing bits (75%4==2);
        // "-_9" differs from "-_8" only in the 2 trailing bits (75%4==3);
        // "AB"/"AAB" have the same defect in minimal form.
        for enc in ["_x", "-_9", "AB", "AAB", "AAD"] {
            assert!(
                matches!(b64url_decode(enc), Err(Error::Malformed)),
                "{enc} must be rejected as non-canonical"
            );
        }
        // Padding / standard alphabet remain rejected.
        for enc in ["AA==", "_w==", "ab+cd/", "abc!def"] {
            assert!(
                matches!(b64url_decode(enc), Err(Error::Malformed)),
                "{enc} must be rejected"
            );
        }
    }

    #[test]
    fn seal_plaintext_cap_accounts_for_salt() {
        // Decoded body = salt(16) || version/nonce/tag(29) || plaintext.
        let max_pt = MAX_SEALED_BYTES - SALT_LEN - MIN_ENVELOPE_LEN;
        assert_eq!(max_pt, 32_723);
        let ok = seal_plaintext(&vec![b'x'; max_pt], &pass(), None).expect("seal at cap");
        assert_eq!(body_of(&ok).len(), MAX_SEALED_BYTES);
        // One byte over must be refused at seal time (the previous cap,
        // MAX - MIN_ENVELOPE, wrongly allowed 16 more plaintext bytes here,
        // producing bodies `open` would reject as oversized).
        assert!(matches!(
            seal_plaintext(&vec![b'x'; max_pt + 1], &pass(), None),
            Err(Error::InvalidInput)
        ));
    }

    #[test]
    fn exactly_max_sealed_bytes_with_version2_is_unsupported_version() {
        // Pins `>` (not `>=`) on the decoded-length cap: exactly
        // MAX_SEALED_BYTES reaches the version check.
        let mut body = vec![0u8; MAX_SEALED_BYTES];
        body[SALT_LEN] = 2;
        assert!(matches!(
            open_qr_v2(&text_of(&body), &pass(), NOW, None),
            Err(Error::UnsupportedVersion(2))
        ));
        // One byte over is Malformed before the version is even considered.
        let mut body = vec![0u8; MAX_SEALED_BYTES + 1];
        body[SALT_LEN] = 2;
        assert!(matches!(
            open_qr_v2(&text_of(&body), &pass(), NOW, None),
            Err(Error::Malformed)
        ));
    }

    #[test]
    fn json_strictness_rejections() {
        let base = format!(
            "{{\"version\":1,\"deviceId\":\"device-1234\",\"deviceName\":\"Pixel 9\",\
             \"identityPublicB64\":\"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE\",\
             \"ephemeralPublicB64\":\"AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI\",\
             \"createdUnix\":{},\"expiresUnix\":{},\
             \"nonceB64\":\"AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM\",\"counter\":7}}",
            NOW,
            NOW + DAY
        );
        // Sanity: the unmutated base is accepted.
        assert_eq!(
            open_qr_v2(&seal_raw_json(&base), &pass(), NOW + 1, None)
                .expect("base json valid")
                .device_id,
            "device-1234"
        );
        let cases: Vec<(&str, String)> = vec![
            (
                "duplicate known key (counter)",
                base.replace("\"counter\":7}", "\"counter\":7,\"counter\":8}"),
            ),
            (
                "duplicate deviceId (last-wins must not apply)",
                base.replace(
                    "\"deviceId\":\"device-1234\"",
                    "\"deviceId\":\"device-1234\",\"deviceId\":\"evil\"",
                ),
            ),
            (
                "duplicate deviceId via \\u escape",
                base.replace(
                    "\"deviceId\":\"device-1234\"",
                    "\"deviceId\":\"device-1234\",\"device\\u0049d\":\"evil\"",
                ),
            ),
            (
                "duplicate unknown key",
                base.replace("\"counter\":7}", "\"counter\":7,\"extra\":1,\"extra\":2}"),
            ),
            ("trailing object content", format!("{base} {{}}")),
            ("trailing garbage", format!("{base}x")),
            (
                "wrong type: counter as string",
                base.replace("\"counter\":7", "\"counter\":\"7\""),
            ),
            (
                "wrong type: version as string",
                base.replace("\"version\":1", "\"version\":\"1\""),
            ),
            (
                "wrong type: deviceId as number",
                base.replace("\"deviceId\":\"device-1234\"", "\"deviceId\":1234"),
            ),
            ("missing counter", base.replace(",\"counter\":7}", "}")),
            (
                "missing deviceId",
                base.replace("\"deviceId\":\"device-1234\",", ""),
            ),
            ("array root", "[1,2,3]".to_string()),
            ("string root", "\"hello\"".to_string()),
            ("null root", "null".to_string()),
        ];
        for (name, json) in cases {
            let text = seal_raw_json(&json);
            assert!(
                matches!(
                    open_qr_v2(&text, &pass(), NOW + 1, None),
                    Err(Error::Malformed)
                ),
                "{name} must be Malformed"
            );
        }
    }

    #[test]
    fn passphrase_with_four_byte_utf8_chars_roundtrips() {
        // 3 emoji (4-byte UTF-8 / 2 UTF-16 units each) + 10 ASCII: exercises
        // the exact-capacity UTF-8 buffer in derive_key.
        let emoji_pass: Vec<char> = "🔑🔑🔑passphrase".chars().collect();
        let p = payload(NOW);
        let text = seal_qr_v2(&p, &emoji_pass).expect("seal emoji passphrase");
        assert_eq!(
            open_qr_v2(&text, &emoji_pass, NOW + 1, None).expect("open emoji passphrase"),
            p
        );
        let wrong: Vec<char> = "🔑🔑🔑passphrasf".chars().collect();
        assert!(matches!(
            open_qr_v2(&text, &wrong, NOW + 1, None),
            Err(Error::Auth)
        ));
    }

    #[test]
    fn replay_seen_set_records_only_after_full_validation() {
        let p = payload(NOW);
        let text = seal_qr_v2(&p, &pass()).expect("seal");
        let mut seen = QrReplaySeenSet::new();
        // Wrong passphrase: Auth, nothing recorded.
        assert!(matches!(
            open_qr_v2_with_seen_set(&text, &wrong_pass(), NOW + 5, None, &mut seen),
            Err(Error::Auth)
        ));
        assert_eq!(seen.len(), 0);
        // Expired: Expired, nothing recorded (and high-water untouched).
        assert!(matches!(
            open_qr_v2_with_seen_set(&text, &pass(), NOW + DAY, None, &mut seen),
            Err(Error::Expired)
        ));
        assert_eq!(seen.len(), 0);
        assert_eq!(seen.high_water_unix(), 0);
        // Valid: recorded.
        assert_eq!(
            open_qr_v2_with_seen_set(&text, &pass(), NOW + 5, None, &mut seen).expect("open"),
            p
        );
        assert_eq!(seen.len(), 1);
        // Same QR again: Replay.
        assert!(matches!(
            open_qr_v2_with_seen_set(&text, &pass(), NOW + 6, None, &mut seen),
            Err(Error::Replay)
        ));
        assert_eq!(seen.len(), 1);
        // A *different* QR (fresh salt) carrying the same payload nonce: Replay.
        let p2 = PairingQrPayload {
            counter: 8,
            device_id: "other-device".to_string(),
            ..payload(NOW)
        };
        let text2 = seal_qr_v2(&p2, &pass()).expect("seal same nonce");
        assert_ne!(text2, text);
        assert!(matches!(
            open_qr_v2_with_seen_set(&text2, &pass(), NOW + 6, None, &mut seen),
            Err(Error::Replay)
        ));
        // A fresh nonce is accepted.
        let mut p3 = payload(NOW);
        p3.nonce_b64 = b64_32(9);
        let text3 = seal_qr_v2(&p3, &pass()).expect("seal fresh nonce");
        assert!(open_qr_v2_with_seen_set(&text3, &pass(), NOW + 6, None, &mut seen).is_ok());
        assert_eq!(seen.len(), 2);
    }

    #[test]
    fn replay_seen_set_expiry_is_min_of_expires_and_rotation() {
        let mut seen = QrReplaySeenSet::new();
        // Expiry far beyond rotation: entry must expire at created+183d.
        let long = payload_with_times(NOW, NOW + 400 * DAY);
        let text = seal_qr_v2(&long, &pass()).expect("seal long");
        open_qr_v2_with_seen_set(&text, &pass(), NOW, None, &mut seen).expect("open long");
        assert_eq!(seen.snapshot().entries[0].expires_unix, NOW + 183 * 86_400);
        // Expiry sooner than rotation: entry expires at expiresUnix.
        let mut short = payload_with_times(NOW, NOW + DAY);
        short.nonce_b64 = b64_32(9);
        let text = seal_qr_v2(&short, &pass()).expect("seal short");
        open_qr_v2_with_seen_set(&text, &pass(), NOW, None, &mut seen).expect("open short");
        let snap = seen.snapshot();
        assert_eq!(snap.entries.len(), 2);
        assert_eq!(snap.entries[1].expires_unix, NOW + DAY);
    }

    #[test]
    fn replay_seen_set_high_water_survives_clock_rollback() {
        let mut seen = QrReplaySeenSet::new();
        let p1 = payload_with_times(NOW, NOW + 10_000);
        let text1 = seal_qr_v2(&p1, &pass()).expect("seal p1");
        open_qr_v2_with_seen_set(&text1, &pass(), NOW + 5_000, None, &mut seen).expect("open p1");
        assert_eq!(seen.high_water_unix(), NOW + 5_000);
        // p2 expires at NOW+4000: valid at the rolled-back clock NOW+1000
        // (plain open succeeds) but its replay expiry is already below the
        // high-water mark, so the seen-set open must Replay and not record.
        let mut p2 = payload_with_times(NOW, NOW + 4_000);
        p2.nonce_b64 = b64_32(9);
        let text2 = seal_qr_v2(&p2, &pass()).expect("seal p2");
        assert!(open_qr_v2(&text2, &pass(), NOW + 1_000, None).is_ok());
        assert!(matches!(
            open_qr_v2_with_seen_set(&text2, &pass(), NOW + 1_000, None, &mut seen),
            Err(Error::Replay)
        ));
        assert_eq!(seen.len(), 1);
    }

    #[test]
    fn replay_seen_set_is_bounded_lru() {
        let mut seen = QrReplaySeenSet::with_capacity(2);
        let mut texts = Vec::new();
        for fill in [3u8, 4, 5] {
            let mut p = payload(NOW);
            p.nonce_b64 = b64_32(fill);
            texts.push(seal_qr_v2(&p, &pass()).expect("seal"));
        }
        for t in &texts {
            open_qr_v2_with_seen_set(t, &pass(), NOW + 1, None, &mut seen).expect("open");
        }
        assert_eq!(seen.len(), 2);
        assert!(seen.len() <= seen.capacity());
        // Oldest (nonce 3) was evicted; the middle entry still replays.
        assert!(matches!(
            open_qr_v2_with_seen_set(&texts[1], &pass(), NOW + 2, None, &mut seen),
            Err(Error::Replay)
        ));
        // Eviction re-arms the evicted nonce (documented Android behaviour).
        assert!(open_qr_v2_with_seen_set(&texts[0], &pass(), NOW + 3, None, &mut seen).is_ok());
        assert_eq!(seen.len(), 2);
    }

    #[test]
    fn replay_seen_set_snapshot_seed_and_discard() {
        let nonce = b64_32(3);
        let mut seen = QrReplaySeenSet::new();
        seen.record(None, &nonce, NOW, NOW + 1_000).expect("record");
        assert!(matches!(
            seen.record(None, &nonce, NOW, NOW + 1_000),
            Err(Error::Replay)
        ));
        let snap = seen.snapshot();
        assert_eq!(snap.high_water_unix, NOW);
        assert_eq!(snap.entries.len(), 1);
        assert_eq!(snap.entries[0].pairing_id_b64, "");
        assert_eq!(snap.entries[0].nonce_b64, nonce);
        // Seed into a fresh set: the nonce is remembered.
        let mut seen2 = QrReplaySeenSet::new();
        seen2.seed(&snap, NOW).expect("seed");
        assert!(matches!(
            seen2.record(None, &nonce, NOW, NOW + 1_000),
            Err(Error::Replay)
        ));
        // Discard re-arms exactly that entry.
        assert!(seen2.discard(None, &nonce));
        assert!(!seen2.discard(None, &nonce));
        seen2
            .record(None, &nonce, NOW, NOW + 1_000)
            .expect("re-record");
        // Seed validation is all-or-nothing: future high-water rejected.
        let bad_hw = QrReplaySnapshot {
            entries: Vec::new(),
            high_water_unix: NOW + MAX_FUTURE_SKEW_SECS + 1,
        };
        let mut seen3 = QrReplaySeenSet::new();
        assert!(matches!(seen3.seed(&bad_hw, NOW), Err(Error::Malformed)));
        assert_eq!(seen3.len(), 0);
        assert_eq!(seen3.high_water_unix(), 0);
        // Seed validation: nonce must decode to exactly 32 bytes.
        let bad_nonce = QrReplaySnapshot {
            entries: vec![QrReplayEntry {
                pairing_id_b64: String::new(),
                nonce_b64: "AA".to_string(),
                expires_unix: NOW + 1_000,
            }],
            high_water_unix: NOW,
        };
        assert!(matches!(seen3.seed(&bad_nonce, NOW), Err(Error::Malformed)));
        assert_eq!(seen3.len(), 0);
        // Seed validation: more entries than capacity.
        let too_many = QrReplaySnapshot {
            entries: (0..3)
                .map(|i| QrReplayEntry {
                    pairing_id_b64: String::new(),
                    nonce_b64: b64_32(i),
                    expires_unix: NOW + 1_000,
                })
                .collect(),
            high_water_unix: NOW,
        };
        let mut tiny = QrReplaySeenSet::with_capacity(2);
        assert!(matches!(tiny.seed(&too_many, NOW), Err(Error::Malformed)));
        assert_eq!(tiny.len(), 0);
        // Record with expiry already at/below high-water inserts nothing.
        let mut seen4 = QrReplaySeenSet::new();
        assert!(matches!(
            seen4.record(None, &nonce, NOW + 5_000, NOW + 4_000),
            Err(Error::Replay)
        ));
        assert_eq!(seen4.len(), 0);
        // Clear forgets everything including the high-water mark.
        seen.clear();
        assert_eq!(seen.len(), 0);
        assert_eq!(seen.high_water_unix(), 0);
        seen.record(None, &nonce, NOW, NOW + 1_000)
            .expect("record after clear");
    }

    #[test]
    fn pairing_id_keys_the_replay_seen_set() {
        let pid = [7u8; 16];
        let p = payload(NOW);
        let mut seen = QrReplaySeenSet::new();
        let text_pid = seal_qr_v2_with_pairing_id(&p, &pass(), &pid).expect("seal with pid");
        open_qr_v2_with_pairing_id_and_seen_set(&text_pid, &pass(), NOW + 1, None, &pid, &mut seen)
            .expect("open with pid");
        assert!(matches!(
            open_qr_v2_with_pairing_id_and_seen_set(
                &text_pid,
                &pass(),
                NOW + 2,
                None,
                &pid,
                &mut seen
            ),
            Err(Error::Replay)
        ));
        // Same payload nonce sealed WITHOUT a pairing id is a different
        // replay key, so the plain seen-set open is accepted.
        let text_plain = seal_qr_v2(&p, &pass()).expect("seal plain");
        assert!(open_qr_v2_with_seen_set(&text_plain, &pass(), NOW + 2, None, &mut seen).is_ok());
        assert_eq!(seen.len(), 2);
    }

    #[test]
    fn pbkdf2_matches_rfc_vectors() {
        // PBKDF2-HMAC-SHA256("password", "salt", c) from RFC 7914 / RFC 6070 family.
        let mut out = [0u8; 32];
        pbkdf2_hmac_sha256(b"password", b"salt", 1, &mut out).expect("pbkdf2");
        assert_eq!(
            out.as_slice(),
            hex("120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b").as_slice()
        );
        let mut out = [0u8; 32];
        pbkdf2_hmac_sha256(b"password", b"salt", 2, &mut out).expect("pbkdf2");
        assert_eq!(
            out.as_slice(),
            hex("ae4d0c95af6b46d32d0adff928f06dd02a303f8ef3c251dfd6e2d85a95474c43").as_slice()
        );
    }
}
