//! # GuardSync
//!
//! Own strong encrypted-secret + easy desktop<->phone pairing layer on top of **Syncthing-Fork**
//! (Android) + Syncthing. Security-first, reliability-first, privacy-first.
//!
//! ## Crypto (no custom invented cipher; no fake "SGA-512")
//! - **AES-256** encryption via **AES-256-GCM-SIV** (AEAD, nonce-misuse resistant).
//! - KDF **Argon2id** (explicit **scrypt** alternative); **HKDF-SHA-512**; **SHA-512** hash
//!   (not encryption).
//! - **Ed25519** signatures. **X25519** is *not* used by the pairing protocol for
//!   confidentiality: the payload's ephemeral public key is an opaque wire-format field,
//!   and pairing confidentiality rests on Argon2id over the pairing secret (see `pairing`).
//! - Constant-time compare; secrets **zeroized**.
//! - The user's interview chose **AES-256**; original "SGA-512" wording is unresolved and no
//!   standard SGA-512 cipher exists. SHA-512 is a hash. We do not claim a 512-bit cipher.
//!
//! ## Keygen
//! - **128-character** secrets; **OS CSPRNG with rejection sampling** (no modulo bias, no
//!   retained PRNG state).
//! - generated at pairing via QR; **6-month rotation**; revocation; rotation policy in `rotation`.
//!
//! ## Pairing
//! - new app-level pairing secret; signed; **AES-256-encrypted locally before any community
//!   server**; nothing secret to discovery/relay/community servers; **safety number** anti-MITM;
//!   **replay** protection; nonce + counter; expiry.
//!
//! ## Storage
//! - local encrypted secret blob `GSK1`; platform wraps with Android Keystore / OS keyring.
//!
//! ## Transport
//! - layered fallbacks; self-hosted; offline QR; reconnect/backoff; reliability.
//!
//! Author: Vaibhav. License: GPL-3.0-only for new code; in a Syncthing-Fork fork existing
//! Syncthing-Fork files remain MPL-2.0; no secrets committed.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod crypto;
pub mod error;
pub mod keygen;
pub mod keystore;
pub mod pairing;
pub mod replay;
pub mod rotation;
pub mod safety;
pub mod transport;

pub use error::{Error, Result};
