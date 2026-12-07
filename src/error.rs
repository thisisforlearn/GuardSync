//! GuardSync error type. No secrets are ever included in error messages.

use thiserror::Error;

/// Result alias.
pub type Result<T> = core::result::Result<T, Error>;

/// Errors returned by GuardSync. Deliberately free of secret material.
#[derive(Debug, Error)]
pub enum Error {
    /// AEAD authentication failed (wrong key, tampered ciphertext, or wrong AAD).
    #[error("authentication failed")]
    Auth,
    /// Key derivation failed.
    #[error("key derivation failed")]
    Kdf,
    /// OS CSPRNG unavailable or failed.
    #[error("secure randomness unavailable")]
    Rng,
    /// Malformed input / encoding.
    #[error("malformed input")]
    Malformed,
    /// Unsupported version.
    #[error("unsupported version {0}")]
    UnsupportedVersion(u8),
    /// Signature verification failed.
    #[error("signature verification failed")]
    BadSignature,
    /// Replayed message (duplicate id, non-monotonic counter, or sender cap).
    #[error("replayed message")]
    Replay,
    /// Message timestamp is outside the allowed clock-skew window (not a replay).
    #[error("message timestamp outside allowed clock skew")]
    StaleTimestamp,
    /// Message timestamp is too far in the future (beyond the bounded future skew).
    #[error("message timestamp is not valid yet")]
    NotYetValid,
    /// Sender identity or device is revoked.
    #[error("sender is revoked")]
    Revoked,
    /// Invalid input (for example an empty password). Carries no secret material.
    #[error("invalid input")]
    InvalidInput,
    /// Key rotation required (older than 6 months).
    #[error("key rotation required")]
    RotationRequired,
    /// Serialization failed (no secret content in message).
    #[error("serialization failed")]
    Serde,
    /// Key is not a valid length.
    #[error("invalid key length")]
    InvalidKeyLength,
    /// Pairing payload expired.
    #[error("pairing payload expired")]
    Expired,
}

impl From<serde_json::Error> for Error {
    fn from(_: serde_json::Error) -> Self {
        Error::Serde
    }
}
