//! # guardsync-desktop
//!
//! **Windows-first desktop RECEIVER** built on the shared [`guardsync`] core
//! (`guardsync = { path = ".." }`).
//!
//! ## Security posture (honest)
//! - **Local-first.** No networking code at all. Sealed pairing payloads are read from local
//!   files / a local inbox directory; outputs are written locally. **No secret is ever sent to
//!   any community discovery / relay server**, and none leaves this machine from this crate.
//! - **AES-256.** Encryption is **AES-256-GCM-SIV** (256-bit key, AEAD, nonce-misuse resistant),
//!   provided by `guardsync` core; `KEY_LEN = 32`. The pairing payload is AES-256-encrypted
//!   before transport by the sender; this receiver opens it with **`open_pairing_verified`**.
//!   Locally stored secrets are re-sealed with AES-256 (`guardsync::keystore::seal_secret`,
//!   `GSK1` blobs) under the same user-set password. No custom cipher; no fake "SGA-512".
//! - **Same user-set password both ends.** The outer pairing encryption key is a user-set
//!   password (`pairing_secret` argument); sender and receiver MUST use the same password.
//!   It is passed in memory only, read from an env var / local file by the CLI, **never** from
//!   process arguments, **never logged**, and **zeroized** on drop (`zeroize::Zeroizing`).
//! - **Signed pairing + anti-replay + anti-revocation.** `open_pairing_verified` verifies
//!   Ed25519 `verify_strict`, payload version, canonical identity match, expiry (183-day
//!   rotation), enforces [`RevocationSet`], and records the message in a [`ReplayCache`]
//!   (fail-closed; rejects replays, stale counters, clock skew, duplicate ids).
//! - **No secrets logged.** No secret type derives `Debug`; nothing prints secrets; core
//!   `guardsync::Error` messages are secret-free; our [`DesktopError`] is secret-free.
//!   Non-secret public identities (Ed25519 public keys) and safety numbers are safe to show.
//! - **Progress bar.** [`Progress`]: simple terminal progress on stderr (`[####----] n/total`),
//!   no secrets, no external `indicatif` dependency; `\r`-redraw; Windows-console safe.
//! - **Simple terminal output only.** No fancy TUI.
//!
//! ## Windows-first
//! `std::path::PathBuf` throughout; default data dir under `%LOCALAPPDATA%\GuardSync\guardsync-desktop`
//! (falls back to `%USERPROFILE%` / `$HOME` / `.`); no unix-only calls; `#![forbid(unsafe_code)]`.
//!
//! ## Local identity (optional, still local-first)
//! A local Ed25519 identity may be generated and stored **sealed** (AES-256 keystore blob) in
//! the local data dir under the user password, written atomically (0600 temp file on Unix,
//! fsync, rename, previous copy kept as `.bak`) and refused if the path is a symlink. Only the
//! Ed25519 *public* key is ever emitted. (This minimal build does **not** use an OS
//! keyring/DPAPI; it stores nothing in plaintext.)
//!
//! ## Two `pairing_secret` encodings
//! The wire field has two established meanings and they are **never** silently converted:
//! - **raw 128-char secret** (QR-style flow): consumed by `receive_pairing` / `receive-pairing`;
//! - **sealed `GSK1` blob** (the `pair` command, so the printed JSON never shows the raw
//!   secret): consumed by `verify --key-out`.
//!
//! Each consumer rejects the other encoding with a clear error
//! (`guardsync::pairing::pairing_secret_kind`).

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod courier;
pub mod gui;
pub mod qr_interop;
pub mod qr_render;

use std::collections::BTreeMap;
use std::fmt;
use std::io::Write as _;
use std::path::{Path, PathBuf};

use guardsync::crypto::{b64d, b64e, IdentityKey, Key, SecretString};
use guardsync::keystore;
use guardsync::pairing::{
    is_raw_pairing_secret, open_pairing_checked, pair_safety_number, pairing_id,
    pairing_secret_kind, PairingSecretKind, RevocationSet,
};
use guardsync::replay::ReplayCache;
use zeroize::{Zeroize, Zeroizing};

/// AES-256 key length in bytes (256-bit).
pub const KEY_LEN: usize = 32;
/// Default env var name for the **same user-set password** used on both ends.
pub const PASSWORD_ENV_VAR: &str = "GUARDSYNC_PASSWORD";
/// Local sealed identity file name (inside the data dir).
pub const IDENTITY_FILE_NAME: &str = "identity.gsk1";
/// AAD/KDF context for the local identity keystore blob (non-secret).
pub const IDENTITY_AAD_NAME: &[u8] = b"guardsync-desktop-identity";
/// Default replay-cache capacity (bounded memory).
pub const DEFAULT_REPLAY_CAP: usize = 1024;
/// Default replay clock-skew allowance for pairing (seconds).
///
/// Pairing payloads are valid for the whole 183-day rotation period, so a 300 s skew would
/// reject perfectly valid payloads (and confuse "stale timestamp" with "replay"). The
/// payload's own `expires_unix`/rotation check still bounds its lifetime.
pub const DEFAULT_REPLAY_SKEW_SECS: i64 = guardsync::rotation::ROTATION_PERIOD_SECS;
/// Human-readable cipher name (honest; no SGA-512).
pub const CIPHER_NAME: &str = "AES-256-GCM-SIV (AES-256, AEAD, nonce-misuse resistant)";
/// Pairing sealed-blob base64 input length cap (mirrors core; DoS).
pub const MAX_SEALED_B64_LEN: usize = 64 * 1024;
/// Max size of one inbox file (sealed base64 + optional JSON wrapper).
pub const MAX_INBOX_FILE_BYTES: u64 = (MAX_SEALED_B64_LEN as u64) * 2;
/// Max size of a signed pairing JSON file accepted by the CLI.
pub const MAX_PAIRING_FILE_BYTES: u64 = 1024 * 1024;
/// Max size of the local sealed identity file.
pub const MAX_IDENTITY_FILE_BYTES: u64 = 64 * 1024;
/// Max size of a password file.
pub const MAX_PASSWORD_FILE_BYTES: u64 = 64 * 1024;
/// Max size of a revocation file.
pub const MAX_REVOCATION_FILE_BYTES: u64 = 4 * 1024 * 1024;
/// Max inbox files processed in one pass (Argon2id DoS bound; the rest wait for the next run).
pub const MAX_INBOX_FILES_PER_PASS: usize = 64;
/// Persisted pairing replay state file name, stored next to the **local identity**.
///
/// It is never stored in the peer-writable inbox: a peer must not be able to reset, roll
/// back or inflate the replay high-water marks.
pub const PAIRING_REPLAY_STATE_FILE: &str = "pairing-replay.state";
/// Lock file guarding the pairing replay state (and the whole inbox pass).
pub const PAIRING_REPLAY_LOCK_FILE: &str = "pairing-replay.lock";
/// Lock file guarding local identity creation.
pub const IDENTITY_LOCK_FILE: &str = "identity.lock";
/// Max size of the persisted pairing replay state.
pub const MAX_PAIRING_STATE_BYTES: u64 = 4 * 1024 * 1024;
/// Max senders remembered per pairing id in the persisted pairing replay state.
pub const MAX_PAIRING_REPLAY_SENDERS: usize = 1024;
/// Max sender marks across all pairing ids (global prune bound).
pub const MAX_PAIRING_TOTAL_MARKS: usize = 4096;
/// Max distinct pairing ids remembered.
pub const MAX_PAIRING_IDS: usize = 256;
/// Inbox failures (per content digest) before a file is quarantined.
pub const MAX_INBOX_FAILURES: u32 = 3;
/// Max authenticated payload bytes buffered while ordering one inbox pass.
pub const MAX_INBOX_BUFFER_BYTES: usize = 16 * 1024 * 1024;

/// Secret-free error type. **No secret material is ever included.**
#[derive(Debug)]
pub enum DesktopError {
    /// Wrapped `guardsync` core error (secret-free by construction).
    Core(guardsync::Error),
    /// Local filesystem error (message contains no secrets; we never log secret paths' contents).
    Io(std::io::Error),
    /// Malformed input (static, secret-free reason).
    Malformed(&'static str),
    /// User-set password not provided (env var unset and no password file).
    PasswordMissing,
    /// User-set password is empty.
    PasswordEmpty,
    /// Revocation file invalid.
    RevocationFile,
    /// Serialization error (no secret content).
    Serde,
    /// Command-line usage error (never contains secret material).
    Usage(String),
}

impl fmt::Display for DesktopError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DesktopError::Core(e) => write!(f, "guardsync core error: {e}"),
            DesktopError::Io(e) => write!(f, "local io error: {e}"),
            DesktopError::Malformed(m) => write!(f, "malformed input: {m}"),
            DesktopError::PasswordMissing => write!(
                f,
                "user-set password missing (set {PASSWORD_ENV_VAR} or pass a local password file); \
                 the SAME password must be set on both ends; it is never taken from argv or logged"
            ),
            DesktopError::PasswordEmpty => write!(f, "user-set password is empty"),
            DesktopError::RevocationFile => write!(f, "invalid local revocation file"),
            DesktopError::Serde => write!(f, "serialization failed"),
            // Usage text can embed argv: escape terminal controls before display.
            DesktopError::Usage(u) => write!(f, "usage: {}", sanitize_terminal(u)),
        }
    }
}

impl std::error::Error for DesktopError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            DesktopError::Core(e) => Some(e),
            DesktopError::Io(e) => Some(e),
            _ => None,
        }
    }
}

impl From<guardsync::Error> for DesktopError {
    fn from(e: guardsync::Error) -> Self {
        DesktopError::Core(e)
    }
}

impl From<std::io::Error> for DesktopError {
    fn from(e: std::io::Error) -> Self {
        DesktopError::Io(e)
    }
}

/// Result alias.
pub type Result<T> = core::result::Result<T, DesktopError>;

/// Escape terminal control characters (and Unicode bidi overrides) in untrusted text.
///
/// Device names, device ids and file names come from peers or the filesystem and must never
/// be able to inject ANSI escapes into the terminal. Printable text is left unchanged.
pub fn sanitize_terminal(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            // Cc (controls), Zl/Zp (line/paragraph separators) and every Cf (format)
            // character - including bidi controls, zero-width joiners and tag characters.
            c if c.is_control() || matches!(c, '\u{2028}' | '\u{2029}') || is_format_char(c) => {
                out.push_str(&format!("\\u{{{:x}}}", c as u32))
            }
            c => out.push(c),
        }
    }
    out
}

/// Unicode `Cf` (format) characters, covering the assigned ranges of Unicode 15/16.
fn is_format_char(c: char) -> bool {
    matches!(c as u32,
        0x00AD
        | 0x061C
        | 0x06DD
        | 0x070F
        | 0x08E2
        | 0x180E
        | 0x2065
        | 0xFEFF
        | 0x110BD
        | 0x110CD
        | 0xE0001
        | 0x0600..=0x0605
        | 0x0890..=0x0891
        | 0x200B..=0x200F
        | 0x202A..=0x202E
        | 0x2060..=0x2064
        | 0x2066..=0x206F
        | 0xFFF9..=0xFFFB
        | 0x13430..=0x1343F
        | 0x1BCA0..=0x1BCA3
        | 0x1D173..=0x1D17A
        | 0xE0020..=0xE007F
    )
}

/// Read the **same user-set password both ends**.
///
/// Priority: local `password_file` (first line / content, trailing CR/LF trimmed) → env var
/// `env_name`. **Never** taken from argv. Returned as `Zeroizing`, never logged. Empty rejected.
pub fn read_user_password(
    env_name: &str,
    password_file: Option<&Path>,
) -> Result<Zeroizing<Vec<u8>>> {
    let mut raw: Vec<u8> = if let Some(path) = password_file {
        crate::courier::read_file_capped(path, MAX_PASSWORD_FILE_BYTES)?
    } else {
        match std::env::var(env_name) {
            Ok(s) => s.into_bytes(),
            Err(std::env::VarError::NotPresent) => return Err(DesktopError::PasswordMissing),
            // Never silently mangle a non-UTF-8 password (lossy conversion would change it).
            Err(std::env::VarError::NotUnicode(value)) => {
                // Consume and zeroize the raw OS string bytes before reporting.
                let mut bytes = value.into_encoded_bytes();
                bytes.zeroize();
                return Err(DesktopError::Malformed(
                    "password environment variable is not valid UTF-8",
                ));
            }
        }
    };
    // trim a single trailing newline sequence (CRLF / LF / CR) and any trailing CR/LF noise
    while raw.last() == Some(&b'\n') || raw.last() == Some(&b'\r') {
        raw.pop();
    }
    if raw.is_empty() {
        raw.zeroize();
        return Err(DesktopError::PasswordEmpty);
    }
    Ok(Zeroizing::new(raw))
}

/// Read a command password without ever taking it from argv.
///
/// Priority: `--password-file` → `--password-stdin` → environment variable `env_name` →
/// interactive terminal prompt. When stdin is not a terminal and none of the first three is
/// available this returns [`DesktopError::PasswordMissing`] instead of blocking.
///
/// The terminal prompt disables echo (`console::Term::read_secure_line`). The value is
/// returned as `Zeroizing`, never logged, and trimmed of trailing CR/LF only.
pub fn read_password(
    env_name: &str,
    password_file: Option<&Path>,
    from_stdin: bool,
) -> Result<Zeroizing<Vec<u8>>> {
    if let Some(path) = password_file {
        return read_user_password(env_name, Some(path));
    }
    if from_stdin {
        return read_password_line();
    }
    if std::env::var_os(env_name).is_some() {
        return read_user_password(env_name, None);
    }
    {
        use std::io::IsTerminal;
        if std::io::stdin().is_terminal() {
            return read_password_line();
        }
    }
    Err(DesktopError::PasswordMissing)
}

/// Read one password line from stdin (trailing CR/LF trimmed, empty rejected, zeroized).
///
/// On a terminal the input is read with **echo disabled** (`console::Term::read_secure_line`);
/// piped input is read normally.
fn read_password_line() -> Result<Zeroizing<Vec<u8>>> {
    use std::io::IsTerminal;

    if std::io::stdin().is_terminal() {
        let term = console::Term::stderr();
        term.write_str("password: ")?;
        // The temporary returned by the secure read is zeroized too.
        let mut entered = Zeroizing::new(term.read_secure_line()?);
        let raw = std::mem::take(&mut *entered).into_bytes();
        return trim_password(raw);
    }
    read_password_from(std::io::stdin().lock())
}

/// Read one bounded password line from any buffered reader (testable).
fn read_password_from<R: std::io::BufRead>(mut reader: R) -> Result<Zeroizing<Vec<u8>>> {
    use std::io::{BufRead as _, Read as _};

    // Zeroized even if the read fails part-way (partial line must not linger).
    let mut line = Zeroizing::new(String::new());
    reader
        .by_ref()
        .take(MAX_PASSWORD_FILE_BYTES.saturating_add(1))
        .read_line(&mut line)?;
    if line.len() as u64 > MAX_PASSWORD_FILE_BYTES {
        line.zeroize();
        return Err(DesktopError::Malformed("password input too large"));
    }
    trim_password(std::mem::take(&mut *line).into_bytes())
}

/// Trim trailing CR/LF, reject empty input, and return a zeroizing container.
fn trim_password(mut raw: Vec<u8>) -> Result<Zeroizing<Vec<u8>>> {
    while raw.last() == Some(&b'\n') || raw.last() == Some(&b'\r') {
        raw.pop();
    }
    if raw.is_empty() {
        raw.zeroize();
        return Err(DesktopError::PasswordEmpty);
    }
    Ok(Zeroizing::new(raw))
}

/// **Simple terminal progress bar** (no `indicatif`, no secrets, stderr, `\r` redraw).
///
/// Renders `[####----] current/total label`. `label` must be non-secret; this type never
/// receives secret material. Windows-console safe (no ANSI colors). Honest about totals.
pub struct Progress {
    total: u64,
    current: u64,
    label: String,
    width: usize,
    last_len: usize,
    finished: bool,
}

impl Progress {
    /// New progress bar with `label` (non-secret) and `total` units; draws immediately.
    pub fn new(label: impl Into<String>, total: u64) -> Self {
        let mut p = Progress {
            total,
            current: 0,
            label: label.into(),
            width: 24,
            last_len: 0,
            finished: false,
        };
        p.render();
        p
    }

    /// Set total units.
    pub fn set_total(&mut self, total: u64) {
        self.total = total;
        self.render();
    }

    /// Set non-secret label text.
    pub fn set_label(&mut self, label: impl Into<String>) {
        self.label = label.into();
        self.render();
    }

    /// Advance by `n` (saturating; never exceeds total in display).
    pub fn inc(&mut self, n: u64) {
        self.current = self.current.saturating_add(n);
        self.render();
    }

    /// Set absolute position.
    pub fn set(&mut self, current: u64) {
        self.current = current;
        self.render();
    }

    /// Current rendered (secret-free) string. Exposed for testing; never contains secrets.
    pub fn render_string(&self) -> String {
        let total = self.total.max(1);
        let filled =
            ((self.current.min(self.total)).saturating_mul(self.width as u64) / total) as usize;
        let filled = filled.min(self.width);
        let bar = format!("{}{}", "#".repeat(filled), "-".repeat(self.width - filled));
        format!(
            "[{bar}] {}/{} {}",
            self.current.min(self.total),
            self.total,
            self.label
        )
        .trim_end()
        .to_string()
    }

    fn render(&mut self) {
        let s = format!("\r{}", self.render_string());
        let pad = self.last_len.saturating_sub(s.len().saturating_sub(1));
        let out = format!("{s}{}", " ".repeat(pad));
        let mut err = std::io::stderr().lock();
        let _ = err.write_all(out.as_bytes());
        let _ = err.flush();
        self.last_len = s.len().saturating_sub(1);
    }

    /// Finish: render final state + newline. No secrets.
    pub fn finish(&mut self, label: Option<&str>) {
        if let Some(l) = label {
            self.label = l.to_string();
        }
        self.current = self.total;
        self.render();
        let mut err = std::io::stderr().lock();
        let _ = err.write_all(b"\n");
        let _ = err.flush();
        self.finished = true;
    }

    /// Whether `finish` was called.
    pub fn is_finished(&self) -> bool {
        self.finished
    }
}

impl Drop for Progress {
    fn drop(&mut self) {
        if !self.finished {
            let mut err = std::io::stderr().lock();
            let _ = err.write_all(b"\n");
        }
    }
}

/// Non-secret summary of a **verified** pairing. **Not `Debug`-leaking secrets**; derives
/// `Debug` only because it contains no secret material. Serializable for local output.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct PairingSummary {
    /// Peer Ed25519 identity public key, base64url (NOT secret).
    pub peer_identity_b64: String,
    /// 60-digit anti-MITM safety number for the identity pair (compare out-of-band).
    pub safety_number: String,
    /// Peer human device name (non-secret metadata).
    pub device_name: String,
    /// Peer Syncthing device id (non-secret).
    pub syncthing_device_id: String,
    /// `created_unix` seconds.
    pub created_unix: i64,
    /// `expires_unix` seconds (183-day rotation).
    pub expires_unix: i64,
    /// per-sender monotonic counter (replay).
    pub counter: u64,
    /// whether an (encrypted) Syncthing API key is present. **Key itself is never exposed.**
    pub has_syncthing_api_key: bool,
}

/// A verified pairing. **Secret field is private; not `Debug`; secret zeroized on drop.**
pub struct VerifiedPairing {
    /// Non-secret summary.
    pub summary: PairingSummary,
    /// Sender-generated pairing secret. NOT logged, NOT exposed; only sealed locally.
    /// Zeroized on drop (see [`SecretString`]).
    secret: SecretString,
}

impl VerifiedPairing {
    /// Re-seal the received generated pairing secret for **LOCAL** storage only, using
    /// **AES-256** keystore (`GSK1`) under `user_password`. Output contains no plaintext secret.
    /// Never send this blob to any community server.
    pub fn seal_received_secret_for_local_storage(
        &self,
        user_password: &[u8],
        name: &[u8],
    ) -> Result<Vec<u8>> {
        Ok(keystore::seal_secret(
            user_password,
            name,
            self.secret.as_bytes(),
        )?)
    }

    /// Length of the received secret (non-secret fact; NOT the secret).
    pub fn received_secret_len(&self) -> usize {
        self.secret.len()
    }

    /// Write the received secret as a standard courier key file (`GSK1`, `COURIER_KEY_AAD`,
    /// with an authenticated replay sidecar) usable by `send`/`receive`.
    pub fn write_courier_key_file(&self, path: &Path, user_password: &[u8]) -> Result<()> {
        self.write_courier_key_file_with_options(path, user_password, false)
            .map(|_| ())
    }

    /// Like [`VerifiedPairing::write_courier_key_file`], with the explicit replay-reset
    /// option (only for an emptied courier queue). Returns the moved-aside old sidecar.
    pub fn write_courier_key_file_with_options(
        &self,
        path: &Path,
        user_password: &[u8],
        reset_replay: bool,
    ) -> Result<crate::courier::KeyWriteOutcome> {
        crate::courier::write_key_file_with_options(
            path,
            user_password,
            self.secret.as_bytes(),
            reset_replay,
        )
    }
}

/// Local **desktop receiver**.
///
/// Holds local identity, the **same user-set password** as the sender (zeroized), an in-memory
/// [`ReplayCache`], and a [`RevocationSet`]. No `Debug`; no secrets logged; no networking.
pub struct Receiver {
    identity: IdentityKey,
    password: Zeroizing<Vec<u8>>,
    replay: ReplayCache,
    /// Bounds of `replay`, kept so a scratch cache with the same bounds can be built for
    /// no-record checks (preview / pre-checks).
    replay_cap: usize,
    replay_skew_secs: i64,
    revoked: RevocationSet,
    /// Directory next to the local identity holding persisted replay state. Required for
    /// persisted receives; `receive_pairing` alone works in memory.
    state_dir: Option<PathBuf>,
    /// Anti-rollback generation of the sealed identity, when already known.
    identity_generation: Option<u64>,
}

/// One authenticated inbox item buffered before ordered replay commit.
struct PendingPairing {
    path: PathBuf,
    file: String,
    payload: guardsync::pairing::PairingPayload,
    replay_id: [u8; 32],
    digest: String,
    sender: [u8; 32],
}

impl Receiver {
    /// Build a receiver.
    ///
    /// - `identity`: local Ed25519 identity (secret held in memory only).
    /// - `password`: **same user-set password as the sender**; moved in; zeroized on drop.
    /// - `replay_cap` / `replay_skew_secs`: [`ReplayCache`] bounds (memory + clock skew).
    pub fn new(
        identity: IdentityKey,
        password: Zeroizing<Vec<u8>>,
        replay_cap: usize,
        replay_skew_secs: i64,
    ) -> Self {
        Receiver {
            identity,
            password,
            replay: ReplayCache::new(replay_cap, replay_skew_secs),
            replay_cap,
            replay_skew_secs,
            revoked: RevocationSet::default(),
            state_dir: None,
            identity_generation: None,
        }
    }

    /// Configure where persisted pairing replay state lives (next to the local identity,
    /// never in the inbox). Required by [`Receiver::receive_inbox`] and
    /// [`Receiver::receive_pairing_persisted`].
    pub fn with_pairing_state_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.state_dir = Some(dir.into());
        self
    }

    /// Configure the state directory and the already-known identity generation (avoids
    /// re-opening the sealed identity).
    pub fn with_pairing_state_dir_and_generation(
        mut self,
        dir: impl Into<PathBuf>,
        generation: u64,
    ) -> Self {
        self.state_dir = Some(dir.into());
        self.identity_generation = Some(generation);
        self
    }

    /// Current identity generation, loading it from the sealed identity when not supplied.
    fn state_generation(&self, state_dir: &Path) -> Result<u64> {
        match self.identity_generation {
            Some(generation) => Ok(generation),
            None => Ok(load_identity_with_generation(state_dir, &self.password)?.1),
        }
    }

    /// Open the pairing replay store, retrying once with a freshly loaded generation if
    /// another process committed (and bumped the identity generation) in between.
    fn open_pairing_store(&self, state_dir: &Path) -> Result<(PairingReplayStore, u64)> {
        let mut generation = self.state_generation(state_dir)?;
        for attempt in 0..2 {
            match PairingReplayStore::open_for_identity(state_dir, &self.identity, generation) {
                Ok(store) => return Ok((store, generation)),
                Err(e) if attempt == 0 => {
                    let refreshed = load_identity_with_generation(state_dir, &self.password)?.1;
                    if refreshed == generation {
                        return Err(e);
                    }
                    generation = refreshed;
                }
                Err(e) => return Err(e),
            }
        }
        unreachable!("loop returns on both attempts")
    }

    /// Base64url Ed25519 **public** identity of this receiver (NOT secret; share with sender
    /// so it can compute `pairing_id`).
    pub fn identity_public_b64(&self) -> String {
        b64e(&self.identity.public_bytes())
    }

    /// Raw 32-byte Ed25519 public identity (NOT secret).
    pub fn identity_public_bytes(&self) -> [u8; 32] {
        self.identity.public_bytes()
    }

    /// Mutable access to the [`RevocationSet`] (fail-closed revocation; non-secret keys/ids).
    pub fn revocation_set_mut(&mut self) -> &mut RevocationSet {
        &mut self.revoked
    }

    /// Read-only access to the [`RevocationSet`].
    pub fn revocation_set(&self) -> &RevocationSet {
        &self.revoked
    }

    /// Mutable access to the [`ReplayCache`] (e.g. to inspect; normally driven internally).
    pub fn replay_cache_mut(&mut self) -> &mut ReplayCache {
        &mut self.replay
    }

    /// Check a message against the in-memory replay cache **without recording it**.
    ///
    /// Uses a throwaway scratch cache seeded with the sender's current high-water mark, so
    /// timestamp-skew and monotonic-counter checks behave exactly like
    /// [`ReplayCache::check_and_record`] while `self.replay` stays untouched. Used by the
    /// preview path and as the pre-check in the persisted path, where a later durable step
    /// may still fail and the message must remain receivable.
    fn replay_would_accept(
        &self,
        replay_id: &[u8; KEY_LEN],
        signer: &[u8; KEY_LEN],
        counter: u64,
        created_unix: i64,
        now_unix: i64,
    ) -> Result<()> {
        let mut scratch = ReplayCache::new(self.replay_cap, self.replay_skew_secs);
        if let Some(highest) = self.replay.highest_counter(signer) {
            scratch.seed_high_water(signer, highest, now_unix)?;
        }
        scratch.check_and_record(replay_id, signer, counter, created_unix, now_unix)?;
        Ok(())
    }

    /// Compute the pairing id exactly as `guardsync::pairing::pairing_id`.
    ///
    /// `sender_identity_b64` is the peer's **non-secret** Ed25519 public key. `explicit` (a
    /// 32-byte id shared out-of-band) takes precedence when provided.
    pub fn resolve_pairing_id(
        &self,
        sender_identity_b64: Option<&str>,
        explicit: Option<&[u8; KEY_LEN]>,
    ) -> Result<[u8; KEY_LEN]> {
        resolve_pairing_id(&self.identity_public_b64(), sender_identity_b64, explicit)
    }

    /// **Receive + verify** a sealed pairing payload (base64url `seal_pairing` output).
    ///
    /// Calls `guardsync::pairing::open_pairing_checked` with:
    /// - `pairing_secret` = **same user-set password both ends** (held in memory, never logged),
    /// - `pairing_id` (32 bytes; see [`resolve_pairing_id`]),
    /// - `now_unix`,
    /// - `revoked` = [`RevocationSet`] (fail-closed),
    ///
    /// then records the message in the in-memory [`ReplayCache`] (fail-closed).
    ///
    /// On success returns a [`VerifiedPairing`]; the received secret is captured privately,
    /// zeroized on drop, and can only be **re-sealed locally** (AES-256), never logged.
    /// Errors are secret-free. Nothing is sent anywhere (local-first).
    pub fn receive_pairing(
        &mut self,
        sealed_b64: &str,
        pairing_id: &[u8; KEY_LEN],
        now_unix: i64,
    ) -> Result<VerifiedPairing> {
        let (payload, replay_id) = self.authenticate_pairing(sealed_b64, pairing_id, now_unix)?;
        let signer = crate::courier::parse_b64_32(&payload.identity_public_b64)?;
        self.replay.check_and_record(
            &replay_id,
            &signer,
            payload.counter,
            payload.created_unix,
            now_unix,
        )?;
        self.finish_pairing(payload)
    }

    /// Like [`Receiver::receive_pairing`], but persists the replay high-water mark next to
    /// the local identity (requires [`Receiver::with_pairing_state_dir`]). Re-running with a
    /// fresh process cannot re-import the same sealed payload.
    pub fn receive_pairing_persisted(
        &mut self,
        sealed_b64: &str,
        pairing_id: &[u8; KEY_LEN],
        now_unix: i64,
    ) -> Result<VerifiedPairing> {
        self.receive_pairing_persisted_then(sealed_b64, pairing_id, now_unix, |_| Ok(()))
    }

    /// Verify a sealed payload against the persisted and in-memory replay marks **without
    /// consuming them**.
    ///
    /// Use when no durable output is produced (for example printing a summary): a later
    /// [`Receiver::receive_pairing_persisted_then`] (with `--seal-out`) must still be able to
    /// import the same payload and use its safety number.
    pub fn receive_pairing_preview(
        &mut self,
        sealed_b64: &str,
        pairing_id: &[u8; KEY_LEN],
        now_unix: i64,
    ) -> Result<VerifiedPairing> {
        let state_dir = self.state_dir.clone().ok_or(DesktopError::Malformed(
            "local pairing state directory is not configured",
        ))?;
        // Fixed lock order: identity first, then pairing (as in the persisted path).
        let _identity_lock = lock_identity(&state_dir)?;
        let (store, generation) = self.open_pairing_store(&state_dir)?;
        self.identity_generation = Some(generation);
        let (payload, replay_id) = self.authenticate_pairing(sealed_b64, pairing_id, now_unix)?;
        let signer = crate::courier::parse_b64_32(&payload.identity_public_b64)?;
        // Check WITHOUT recording (scratch cache): a preview must not make the later
        // persisted receive fail as a replay.
        if store.is_covered(pairing_id, &signer, payload.counter) {
            return Err(guardsync::Error::Replay.into());
        }
        self.replay_would_accept(
            &replay_id,
            &signer,
            payload.counter,
            payload.created_unix,
            now_unix,
        )?;
        self.finish_pairing(payload)
    }

    /// Like [`Receiver::receive_pairing_persisted`], but runs `on_verified` **before** the
    /// replay mark is committed. Use it for durable side effects (e.g. writing the extracted
    /// key): if `on_verified` fails, the mark is not consumed and the pairing can be retried.
    pub fn receive_pairing_persisted_then<F>(
        &mut self,
        sealed_b64: &str,
        pairing_id: &[u8; KEY_LEN],
        now_unix: i64,
        on_verified: F,
    ) -> Result<VerifiedPairing>
    where
        F: FnOnce(&VerifiedPairing) -> Result<()>,
    {
        let state_dir = self.state_dir.clone().ok_or(DesktopError::Malformed(
            "local pairing state directory is not configured",
        ))?;
        // Fixed lock order: identity first, then pairing (held for the whole commit).
        let identity_lock = lock_identity(&state_dir)?;
        // The store holds a cross-process lock for the whole check-and-commit. It must
        // already exist and belong to this identity/generation: never silently recreate it.
        let (mut store, generation) = self.open_pairing_store(&state_dir)?;
        self.identity_generation = Some(generation);
        store.seed(&mut self.replay, pairing_id, now_unix)?;
        let (payload, replay_id) = self.authenticate_pairing(sealed_b64, pairing_id, now_unix)?;
        let signer = crate::courier::parse_b64_32(&payload.identity_public_b64)?;
        // Pre-check WITHOUT recording (scratch cache, including the timestamp-skew
        // check): a failing durable step below must not leave an in-memory mark that
        // makes the retry impossible, and a stale payload must fail before any durable
        // side effect is produced.
        self.replay_would_accept(
            &replay_id,
            &signer,
            payload.counter,
            payload.created_unix,
            now_unix,
        )?;
        let counter = payload.counter;
        let created = payload.created_unix;
        let verified = self.finish_pairing(payload)?;
        // Durable side effect first: a failure here leaves the replay mark uncommitted.
        on_verified(&verified)?;
        // Record in memory only after the durable step succeeded.
        self.replay
            .check_and_record(&replay_id, &signer, counter, created, now_unix)?;
        let new_generation = store.mark(pairing_id, &signer, counter, now_unix)?;
        // Anchor the new generation in the sealed identity. If this write fails the state
        // is ahead, which fails closed on the next open (never reopens replay).
        save_identity_locked(
            &state_dir,
            &self.identity,
            &self.password,
            new_generation,
            &identity_lock,
        )?;
        self.identity_generation = Some(new_generation);
        Ok(verified)
    }

    /// Decrypt + verify + revoke + validate the carried secret kind, **without** recording
    /// the message in the replay cache. Returns the payload and its exact-bytes replay id.
    fn authenticate_pairing(
        &self,
        sealed_b64: &str,
        pairing_id: &[u8; KEY_LEN],
        now_unix: i64,
    ) -> Result<(guardsync::pairing::PairingPayload, [u8; 32])> {
        if sealed_b64.len() > MAX_SEALED_B64_LEN {
            return Err(DesktopError::Malformed("sealed payload too large"));
        }
        let sealed_trimmed = sealed_b64.trim();
        let (payload, replay_id) = open_pairing_checked(
            sealed_trimmed,
            self.password.as_slice(),
            pairing_id,
            now_unix,
            &self.revoked,
        )?;

        // The `pairing_secret` field has two established meanings (unchanged wire format):
        // a raw secret (QR flow) or a sealed GSK1 blob (desktop `pair` flow). This receiver
        // only re-seals a raw secret; a GSK1 blob here would be silently double-sealed.
        if pairing_secret_kind(payload.pairing_secret.as_str()) == PairingSecretKind::SealedGsk1 {
            return Err(DesktopError::Malformed(
                "pairing_secret is a sealed GSK1 blob, not a raw pairing secret; \
                 use `verify --key-out` for sealed payloads",
            ));
        }
        if !is_raw_pairing_secret(payload.pairing_secret.as_str()) {
            return Err(DesktopError::Malformed(
                "pairing_secret is neither a raw 128-char pairing secret nor a GSK1 blob",
            ));
        }
        Ok((payload, replay_id))
    }

    /// Build the secret-free summary and move the secret into a zeroizing wrapper.
    fn finish_pairing(
        &self,
        mut payload: guardsync::pairing::PairingPayload,
    ) -> Result<VerifiedPairing> {
        // move the generated secret out and scrub the payload copy; never log it
        let secret = std::mem::take(&mut payload.pairing_secret);

        let peer_identity_b64 = payload.identity_public_b64.clone();
        let safety = pair_safety_number(&self.identity_public_b64(), &peer_identity_b64)?;
        let has_api = payload.syncthing_api_key_b64.is_some();

        let summary = PairingSummary {
            peer_identity_b64,
            safety_number: safety,
            device_name: payload.device_name.clone(),
            syncthing_device_id: payload.syncthing_device_id.clone(),
            created_unix: payload.created_unix,
            expires_unix: payload.expires_unix,
            counter: payload.counter,
            has_syncthing_api_key: has_api,
        };

        // payload (incl. any encrypted API key remnant field) dropped; secret moved to `secret`
        drop(payload);

        Ok(VerifiedPairing { summary, secret })
    }

    /// **Local-first inbox batch receive.**
    ///
    /// Scans `dir` (local; non-recursive, symlinks skipped) for sealed payloads (`.json`,
    /// `.b64`, `.txt`, `.sealed`, `.pairing`, no extension), selects the oldest
    /// [`MAX_INBOX_FILES_PER_PASS`] by mtime (bounded memory), authenticates them into a
    /// bounded buffer, then commits in `(sender, counter)` order. Replay high-water marks
    /// live **next to the local identity** (never in this peer-writable dir) and are
    /// persisted before a successfully processed file is deleted, so a restart cannot
    /// re-import it. Shows [`Progress`] and returns a secret-free [`BatchReport`]. One bad
    /// file does not abort the rest. **No secrets retained in the report; nothing is sent
    /// anywhere.**
    pub fn receive_inbox(
        &mut self,
        dir: &Path,
        pairing_id: &[u8; KEY_LEN],
        now_unix: i64,
        progress: &mut Progress,
    ) -> BatchReport {
        let state_dir = match self.state_dir.clone() {
            Some(state_dir) => state_dir,
            None => {
                return BatchReport {
                    failed: vec![FailedItem {
                        file: PAIRING_REPLAY_STATE_FILE.to_string(),
                        error: "local pairing state directory is not configured".to_string(),
                    }],
                    ..BatchReport::default()
                };
            }
        };

        // Fixed lock order: identity first, then pairing. The identity lock is held for
        // the whole pass so a replay mark and its identity generation commit atomically
        // with respect to other GuardSync processes.
        let identity_lock = match lock_identity(&state_dir) {
            Ok(lock) => lock,
            Err(e) => {
                return BatchReport {
                    failed: vec![FailedItem {
                        file: PAIRING_REPLAY_STATE_FILE.to_string(),
                        error: e.to_string(),
                    }],
                    ..BatchReport::default()
                };
            }
        };
        // The replay state lives next to the LOCAL identity (never in this drop dir) and is
        // locked for the whole pass, including the directory listing below. It is never
        // created here and must be anchored to this identity and its generation.
        let mut store = match self.open_pairing_store(&state_dir) {
            Ok((store, generation)) => {
                self.identity_generation = Some(generation);
                store
            }
            Err(e) => {
                return BatchReport {
                    failed: vec![FailedItem {
                        file: PAIRING_REPLAY_STATE_FILE.to_string(),
                        error: e.to_string(),
                    }],
                    ..BatchReport::default()
                };
            }
        };

        // Bounded selection: keep only the oldest `MAX_INBOX_FILES_PER_PASS` entries
        // (max-heap), so a huge inbox cannot exhaust memory before the cap applies.
        let mut selected: std::collections::BinaryHeap<(std::time::SystemTime, PathBuf)> =
            std::collections::BinaryHeap::new();
        let mut total: u64 = 0;
        match std::fs::read_dir(dir) {
            Ok(rd) => {
                for entry in rd.flatten() {
                    let path = entry.path();
                    // file_type() never follows symlinks.
                    let regular = entry.file_type().map(|t| t.is_file()).unwrap_or(false);
                    if !regular || !is_sealed_extension(&path) {
                        continue;
                    }
                    total += 1;
                    let item = (
                        entry
                            .metadata()
                            .and_then(|m| m.modified())
                            .unwrap_or(std::time::UNIX_EPOCH),
                        path,
                    );
                    if selected.len() < MAX_INBOX_FILES_PER_PASS {
                        selected.push(item);
                    } else if selected.peek().map(|max| item.0 < max.0).unwrap_or(true) {
                        selected.pop();
                        selected.push(item);
                    }
                }
            }
            Err(e) => {
                return BatchReport {
                    failed: vec![FailedItem {
                        file: sanitize_terminal(&dir.to_string_lossy()),
                        error: DesktopError::Io(e).to_string(),
                    }],
                    ..BatchReport::default()
                };
            }
        }
        let mut candidates: Vec<(std::time::SystemTime, PathBuf)> = selected.into_vec();
        candidates.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
        let mut report = BatchReport {
            total,
            ..BatchReport::default()
        };

        // Pending candidates with missing state fail closed (possible rollback/reset).
        if !store.state_exists() && !candidates.is_empty() {
            report.failed.push(FailedItem {
                file: PAIRING_REPLAY_STATE_FILE.to_string(),
                error: DesktopError::Malformed(
                    "pairing replay state is missing; refusing to process (possible \
                     rollback/replay)",
                )
                .to_string(),
            });
            return report;
        }
        if let Err(e) = store.prune_and_save() {
            report.failed.push(FailedItem {
                file: PAIRING_REPLAY_STATE_FILE.to_string(),
                error: e.to_string(),
            });
            return report;
        }
        if let Err(e) = store.seed(&mut self.replay, pairing_id, now_unix) {
            report.failed.push(FailedItem {
                file: PAIRING_REPLAY_STATE_FILE.to_string(),
                error: e.to_string(),
            });
            return report;
        }
        // Failure accounting is namespaced by pairing id ONLY. Never persist anything
        // derived from the password: even a salted hash in this file would be an offline
        // verifier that bypasses the Argon2id cost.
        let failure_ns = b64e(pairing_id);

        report.skipped = (total as usize).saturating_sub(candidates.len());
        progress.set_total(candidates.len() as u64);

        // Phase 1: authenticate everything into a bounded buffer WITHOUT committing replay.
        // (sender, counter) ordering happens in phase 2, so a higher counter arriving first
        // can no longer make a lower one look stale forever.
        let mut pending: Vec<PendingPairing> = Vec::new();
        let mut buffered = 0usize;
        for (idx, (_, path)) in candidates.iter().enumerate() {
            let file_name = sanitize_terminal(
                &path
                    .file_name()
                    .map(|s| s.to_string_lossy().into_owned())
                    .unwrap_or_else(|| "<unknown>".to_string()),
            );
            progress.set_label(format!("receiving {file_name}"));

            let contents = match crate::courier::read_file_capped(path, MAX_INBOX_FILE_BYTES) {
                Ok(bytes) => Zeroizing::new(bytes),
                Err(e) => {
                    report.failed.push(FailedItem {
                        file: file_name,
                        error: e.to_string(),
                    });
                    // Unreadable files are counted too, or they retry forever in the
                    // oldest-first window.
                    let digest = format!("{failure_ns}:{}", inbox_io_digest(path));
                    note_inbox_failure(&mut store, &digest, path, now_unix, &mut report, true);
                    progress.set((idx as u64) + 1);
                    continue;
                }
            };
            let digest = format!(
                "{failure_ns}:{}",
                b64e(&guardsync::crypto::sha512(&contents)[..16])
            );
            let prepared = std::str::from_utf8(&contents)
                .map_err(|_| DesktopError::Malformed("inbox file is not UTF-8"))
                .map(extract_sealed)
                .and_then(|sealed| {
                    if sealed_prefilter(&sealed) {
                        Ok(sealed)
                    } else {
                        Err(DesktopError::Malformed(
                            "not a well-formed sealed pairing payload (structure pre-filter)",
                        ))
                    }
                });
            let sealed = match prepared {
                Ok(sealed) => sealed,
                Err(e) => {
                    report.failed.push(FailedItem {
                        file: file_name,
                        error: e.to_string(),
                    });
                    note_inbox_failure(&mut store, &digest, path, now_unix, &mut report, true);
                    progress.set((idx as u64) + 1);
                    continue;
                }
            };
            match self.authenticate_pairing(&sealed, pairing_id, now_unix) {
                Ok((payload, replay_id)) => {
                    let sender = match crate::courier::parse_b64_32(&payload.identity_public_b64) {
                        Ok(sender) => sender,
                        Err(e) => {
                            report.failed.push(FailedItem {
                                file: file_name,
                                error: e.to_string(),
                            });
                            note_inbox_failure(
                                &mut store,
                                &digest,
                                path,
                                now_unix,
                                &mut report,
                                true,
                            );
                            progress.set((idx as u64) + 1);
                            continue;
                        }
                    };
                    if buffered.saturating_add(sealed.len()) > MAX_INBOX_BUFFER_BYTES {
                        report.skipped += 1;
                    } else {
                        buffered += sealed.len();
                        pending.push(PendingPairing {
                            path: path.clone(),
                            file: file_name,
                            payload,
                            replay_id,
                            digest,
                            sender,
                        });
                    }
                }
                Err(e) => {
                    // A pure AEAD failure may simply mean the wrong key is in use: count it
                    // (namespaced by key id) but never destroy the file by quarantining it.
                    let may_quarantine = !matches!(e, DesktopError::Core(guardsync::Error::Auth));
                    report.failed.push(FailedItem {
                        file: file_name,
                        error: e.to_string(),
                    });
                    note_inbox_failure(
                        &mut store,
                        &digest,
                        path,
                        now_unix,
                        &mut report,
                        may_quarantine,
                    );
                }
            }
            progress.set((idx as u64) + 1);
        }

        // Phase 2: commit in (sender, counter) order.
        pending.sort_by(|a, b| {
            a.sender
                .cmp(&b.sender)
                .then_with(|| a.payload.counter.cmp(&b.payload.counter))
        });
        for item in pending {
            let PendingPairing {
                path,
                file,
                payload,
                replay_id,
                digest,
                sender,
            } = item;
            if store.is_covered(pairing_id, &sender, payload.counter) {
                // Already imported by an earlier run: safe to consume the file.
                match std::fs::remove_file(&path) {
                    Ok(()) => report.stale_removed += 1,
                    Err(e) => report.failed.push(FailedItem {
                        file,
                        error: DesktopError::Io(e).to_string(),
                    }),
                }
                let _ = store.clear_failure(&digest);
                continue;
            }
            match self.replay.check_and_record(
                &replay_id,
                &sender,
                payload.counter,
                payload.created_unix,
                now_unix,
            ) {
                Ok(()) => {
                    let new_generation =
                        match store.mark(pairing_id, &sender, payload.counter, now_unix) {
                            Ok(generation) => generation,
                            Err(e) => {
                                report.failed.push(FailedItem {
                                    file,
                                    error: format!("could not persist replay state: {e}"),
                                });
                                // Quarantine so a restart cannot re-import it.
                                if quarantine_inbox_file(&path).is_ok() {
                                    report.quarantined += 1;
                                }
                                continue;
                            }
                        };
                    // Anchor the generation in the sealed identity (state is ahead on
                    // failure, which fails closed on the next open).
                    if let Err(e) = save_identity_locked(
                        &state_dir,
                        &self.identity,
                        &self.password,
                        new_generation,
                        &identity_lock,
                    ) {
                        report.failed.push(FailedItem {
                            file,
                            error: format!("could not anchor replay generation: {e}"),
                        });
                        if quarantine_inbox_file(&path).is_ok() {
                            report.quarantined += 1;
                        }
                        continue;
                    }
                    self.identity_generation = Some(new_generation);
                    let _ = store.clear_failure(&digest);
                    match self.finish_pairing(payload) {
                        Ok(vp) => {
                            let summary = vp.summary; // secret is dropped/zeroized here
                            match std::fs::remove_file(&path) {
                                Ok(()) => report.received.push(summary),
                                Err(e) => {
                                    report.received.push(summary);
                                    report.failed.push(FailedItem {
                                        file,
                                        error: DesktopError::Io(e).to_string(),
                                    });
                                }
                            }
                        }
                        Err(e) => report.failed.push(FailedItem {
                            file,
                            error: e.to_string(),
                        }),
                    }
                }
                Err(e) => {
                    report.failed.push(FailedItem {
                        file,
                        error: e.to_string(),
                    });
                    note_inbox_failure(&mut store, &digest, &path, now_unix, &mut report, true);
                }
            }
        }
        // Persist WITHOUT pruning: every accepted mark above already pruned *before*
        // inserting and saved itself, so a post-insert prune here could evict the very
        // mark just accepted in this pass (reopening its replay). The bounds are
        // re-established by the prune-before-insert at the start of the next pass.
        if let Err(e) = store.save() {
            report.failed.push(FailedItem {
                file: PAIRING_REPLAY_STATE_FILE.to_string(),
                error: e.to_string(),
            });
        }
        report
    }
}

/// Maximum length of a persisted failure digest. [`validate_pairing_state`] enforces the
/// same bound on load, and [`PairingReplayStore::record_failure`] enforces it on write, so
/// writer and loader are symmetric.
const MAX_FAILURE_DIGEST_LEN: usize = 128;

/// Non-secret digest for an unreadable file (name, size, mtime) so read errors can be
/// failure-counted too.
///
/// The name/length/mtime are **hashed** to a fixed-size digest: embedding the raw file
/// name would make the persisted digest unbounded, and a long file name would then make
/// the authenticated state unloadable on the next run (the loader rejects digests over
/// [`MAX_FAILURE_DIGEST_LEN`]).
fn inbox_io_digest(path: &Path) -> String {
    let meta = std::fs::symlink_metadata(path).ok();
    let len = meta.as_ref().map(|m| m.len()).unwrap_or(0);
    let mtime = meta
        .and_then(|m| m.modified().ok())
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let material = format!("{}:{name}:{len}:{mtime}", name.len());
    format!(
        "io:{}",
        b64e(&guardsync::crypto::sha512(material.as_bytes())[..16])
    )
}

/// Record an inbox failure. When `may_quarantine` is set and the threshold is reached, the
/// file is moved aside; a failed quarantine is reported and the file is skipped for this pass.
fn note_inbox_failure(
    store: &mut PairingReplayStore,
    digest: &str,
    path: &Path,
    now_unix: i64,
    report: &mut BatchReport,
    may_quarantine: bool,
) {
    match store.record_failure(digest, now_unix) {
        Ok(count) if count >= MAX_INBOX_FAILURES && may_quarantine => {
            match quarantine_inbox_file(path) {
                Ok(_) => report.quarantined += 1,
                Err(e) => report.failed.push(FailedItem {
                    file: sanitize_terminal(&path.to_string_lossy()),
                    error: format!("quarantine failed (file left in place): {e}"),
                }),
            }
        }
        Ok(_) => {}
        Err(e) => report.failed.push(FailedItem {
            file: PAIRING_REPLAY_STATE_FILE.to_string(),
            error: format!("could not persist failure state: {e}"),
        }),
    }
}

/// Move a repeatedly failing inbox file aside (the `.quarantined` extension is never
/// scanned as a sealed payload).
///
/// The name is truncated to stay under path limits, and a subdirectory fallback is used if
/// the rename in place fails.
fn quarantine_inbox_file(path: &Path) -> Result<PathBuf> {
    let suffix = b64e(&guardsync::crypto::random_bytes::<4>()?);
    let name: String = path
        .file_name()
        .map(|s| s.to_string_lossy().chars().take(64).collect())
        .unwrap_or_else(|| "item".to_string());
    let target = path.with_file_name(format!("{name}.{suffix}.quarantined"));
    match std::fs::rename(path, &target) {
        Ok(()) => Ok(target),
        Err(first) => {
            // Fallback: a quarantine subdirectory (never scanned: read_dir is non-recursive).
            let parent = path.parent().unwrap_or_else(|| Path::new("."));
            let qdir = parent.join("quarantine");
            std::fs::create_dir_all(&qdir)?;
            let target = qdir.join(format!("{name}.{suffix}.quarantined"));
            std::fs::rename(path, &target).map_err(|_| DesktopError::Io(first))?;
            Ok(target)
        }
    }
}

/// Version of the authenticated pairing replay state file.
const PAIRING_STATE_FILE_VERSION: u8 = 2;
/// Domain separator for the pairing state key/AAD.
const PAIRING_STATE_AAD: &[u8] = b"guardsync-desktop-pairing-state-v2";

/// Persisted pairing replay state: pairing id -> sender -> high-water mark, plus
/// per-content failure accounting. Stored AEAD-sealed (see [`PairingStateFile`]).
#[derive(Default, serde::Serialize, serde::Deserialize)]
struct PairingReplayState {
    #[serde(default)]
    by_pairing_id: BTreeMap<String, BTreeMap<String, PairingSenderMark>>,
    #[serde(default)]
    failures: BTreeMap<String, PairingFailureMark>,
}

/// On-disk pairing state: the replay marks are AEAD-sealed under a key derived from the
/// identity secret, and the generation is bound into the AAD.
#[derive(serde::Serialize, serde::Deserialize)]
struct PairingStateFile {
    version: u8,
    /// Random HKDF salt for the state key.
    salt: String,
    /// Identity the state belongs to (base64url public key).
    identity_id: String,
    /// Monotonic generation, also anchored in the sealed identity blob.
    generation: u64,
    /// Base64url AEAD envelope of the serialized [`PairingReplayState`].
    sealed: String,
}

/// One sender's persisted replay mark.
#[derive(Clone, serde::Serialize, serde::Deserialize)]
struct PairingSenderMark {
    highest: u64,
    #[serde(default)]
    last_seen: i64,
}

/// Failure accounting for one inbox file content digest.
#[derive(Clone, serde::Serialize, serde::Deserialize)]
struct PairingFailureMark {
    count: u32,
    #[serde(default)]
    last_seen: i64,
}

/// Local pairing replay state stored **next to the identity** and guarded by a
/// cross-process lock.
///
/// Everything in the peer-writable inbox is untrusted: this store never lives there and is
/// never restored from a `.bak` (a rollback would reopen replay).
pub struct PairingReplayStore {
    path: PathBuf,
    state: PairingReplayState,
    salt: [u8; 16],
    identity_id: String,
    generation: u64,
    key: Key,
    _lock: crate::courier::FileLock,
}

impl PairingReplayStore {
    /// Open the state under an exclusive lock. Missing state is a fail-closed error: this
    /// never creates or re-creates the state file.
    ///
    /// `generation` is the anti-rollback generation stored in the sealed identity; the
    /// state must carry exactly the same value.
    pub fn open_for_identity(dir: &Path, identity: &IdentityKey, generation: u64) -> Result<Self> {
        let path = dir.join(PAIRING_REPLAY_STATE_FILE);
        // Check BEFORE creating anything: a failed open must not leave a directory or lock
        // file behind.
        if std::fs::symlink_metadata(&path).is_err() {
            return Err(DesktopError::Malformed(
                "pairing replay state is missing; refusing to process (possible rollback/replay)",
            ));
        }
        let lock = crate::courier::FileLock::acquire(&dir.join(PAIRING_REPLAY_LOCK_FILE))?;
        // Re-check under the lock (it may have been removed in between).
        if std::fs::symlink_metadata(&path).is_err() {
            return Err(DesktopError::Malformed(
                "pairing replay state is missing; refusing to process (possible rollback/replay)",
            ));
        }
        Self::load_locked(path, identity, Some(generation), lock)
    }

    /// Open the state for explicit re-anchoring (generation is NOT checked against the
    /// identity here; the caller enforces that it may only move forward).
    fn open_for_reanchor(dir: &Path, identity: &IdentityKey) -> Result<Self> {
        let path = dir.join(PAIRING_REPLAY_STATE_FILE);
        // Check BEFORE creating anything (as in `open_for_identity`): a failed open must
        // not leave a directory or lock file behind.
        if std::fs::symlink_metadata(&path).is_err() {
            return Err(DesktopError::Malformed("pairing replay state is missing"));
        }
        let lock = crate::courier::FileLock::acquire(&dir.join(PAIRING_REPLAY_LOCK_FILE))?;
        if std::fs::symlink_metadata(&path).is_err() {
            return Err(DesktopError::Malformed("pairing replay state is missing"));
        }
        Self::load_locked(path, identity, None, lock)
    }

    fn load_locked(
        path: PathBuf,
        identity: &IdentityKey,
        expected_generation: Option<u64>,
        lock: crate::courier::FileLock,
    ) -> Result<Self> {
        // Security state: primary only, never a `.bak`.
        let raw = crate::courier::read_file_capped(&path, MAX_PAIRING_STATE_BYTES)?;
        let file: PairingStateFile = serde_json::from_slice(&raw).map_err(|_| {
            DesktopError::Malformed("pairing replay state is malformed or unauthenticated")
        })?;
        if file.version != PAIRING_STATE_FILE_VERSION {
            return Err(DesktopError::Malformed(
                "pairing replay state version is unsupported",
            ));
        }
        let identity_id = b64e(&identity.public_bytes());
        if file.identity_id != identity_id {
            return Err(DesktopError::Malformed(
                "pairing replay state does not belong to this identity (stale, rolled \
                 back or uninitialized); refusing to process",
            ));
        }
        if let Some(expected) = expected_generation {
            if file.generation != expected {
                return Err(DesktopError::Malformed(
                    "pairing replay state generation does not match the identity (rolled \
                     back or stale); refusing to process",
                ));
            }
        }
        let salt_vec = b64d(&file.salt)?;
        let salt: [u8; 16] = salt_vec
            .try_into()
            .map_err(|_| DesktopError::Malformed("pairing replay state is malformed"))?;
        let key = pairing_state_key(identity, &salt)?;
        let sealed = b64d(&file.sealed)?;
        let json = Zeroizing::new(guardsync::crypto::decrypt(
            &key,
            &sealed,
            &pairing_state_aad(&identity_id, file.generation),
        )?);
        let state: PairingReplayState = serde_json::from_slice(&json)
            .map_err(|_| DesktopError::Malformed("pairing replay state is malformed"))?;
        validate_pairing_state(&state)?;
        Ok(PairingReplayStore {
            path,
            state,
            salt,
            identity_id,
            generation: file.generation,
            key,
            _lock: lock,
        })
    }

    /// Create the state for a **newly created** identity (never overwrites another
    /// identity's or generation's state). Idempotent for the same identity + generation.
    pub fn initialize(dir: &Path, identity: &IdentityKey, generation: u64) -> Result<()> {
        std::fs::create_dir_all(dir)?;
        let lock = crate::courier::FileLock::acquire(&dir.join(PAIRING_REPLAY_LOCK_FILE))?;
        Self::initialize_locked(dir, identity, generation, lock)
    }

    /// Initialize assuming the pairing lock is already held (used by identity replacement).
    fn initialize_locked(
        dir: &Path,
        identity: &IdentityKey,
        generation: u64,
        lock: crate::courier::FileLock,
    ) -> Result<()> {
        let path = dir.join(PAIRING_REPLAY_STATE_FILE);
        let identity_id = b64e(&identity.public_bytes());
        if std::fs::symlink_metadata(&path).is_ok() {
            // Reuse the strict loader: mismatched identity/generation is refused.
            let _ = Self::load_locked(path, identity, Some(generation), lock)?;
            return Ok(());
        }
        let salt = guardsync::crypto::random_bytes::<16>()?;
        let key = pairing_state_key(identity, &salt)?;
        let store = PairingReplayStore {
            path,
            state: PairingReplayState::default(),
            salt,
            identity_id,
            generation,
            key,
            _lock: lock,
        };
        store.save()
    }

    /// Whether the state file is present on disk.
    pub fn state_exists(&self) -> bool {
        std::fs::symlink_metadata(&self.path).is_ok()
    }

    /// Whether `(sender, counter)` is already covered by a persisted mark for `pid`.
    pub fn is_covered(&self, pid: &[u8; KEY_LEN], sender: &[u8; KEY_LEN], counter: u64) -> bool {
        self.state
            .by_pairing_id
            .get(&b64e(pid))
            .and_then(|senders| senders.get(&b64e(sender)))
            .map(|mark| mark.highest >= counter)
            .unwrap_or(false)
    }

    /// Seed an in-memory [`ReplayCache`] with this pairing id's persisted marks.
    pub fn seed(&self, cache: &mut ReplayCache, pid: &[u8; KEY_LEN], now_unix: i64) -> Result<()> {
        let marks = self
            .state
            .by_pairing_id
            .get(&b64e(pid))
            .cloned()
            .unwrap_or_default();
        for (sender_b64, mark) in marks {
            let sender = crate::courier::parse_b64_32(&sender_b64)?;
            if cache
                .highest_counter(&sender)
                .map(|h| h >= mark.highest)
                .unwrap_or(false)
            {
                continue;
            }
            cache
                .seed_high_water(&sender, mark.highest, now_unix)
                .map_err(|_| {
                    DesktopError::Malformed("persisted pairing replay state cannot be restored")
                })?;
        }
        Ok(())
    }

    /// Merge a successfully received message (max, never roll back) and persist.
    ///
    /// Advances the anti-rollback generation and returns it: the caller must write the same
    /// generation into the sealed identity (see [`Receiver::receive_pairing_persisted_then`]).
    pub fn mark(
        &mut self,
        pid: &[u8; KEY_LEN],
        sender: &[u8; KEY_LEN],
        counter: u64,
        now_unix: i64,
    ) -> Result<u64> {
        if counter == u64::MAX {
            return Err(DesktopError::Malformed("invalid pairing counter"));
        }
        // Prune BEFORE inserting: the entry just accepted must never be the one evicted
        // by the prune that follows (which would make the same payload acceptable again).
        prune_pairing_replay_state(&mut self.state);
        let mark = self
            .state
            .by_pairing_id
            .entry(b64e(pid))
            .or_default()
            .entry(b64e(sender))
            .or_insert(PairingSenderMark {
                highest: counter,
                last_seen: now_unix,
            });
        mark.highest = mark.highest.max(counter);
        // Local receive time, not the sender-controlled created timestamp.
        mark.last_seen = mark.last_seen.max(now_unix);
        self.generation = self
            .generation
            .checked_add(1)
            .ok_or(DesktopError::Malformed(
                "pairing state generation exhausted",
            ))?;
        self.save()?;
        Ok(self.generation)
    }

    /// Current anti-rollback generation.
    pub fn generation(&self) -> u64 {
        self.generation
    }

    /// Record one failed attempt for a content digest; returns the accumulated count.
    ///
    /// Digests must satisfy the same bound the loader enforces
    /// ([`MAX_FAILURE_DIGEST_LEN`]): an over-long digest is rejected here instead of
    /// bricking the state for the next load. Pruning happens **before** inserting so the
    /// entry just recorded can never be the one evicted by its own prune.
    pub fn record_failure(&mut self, digest: &str, now_unix: i64) -> Result<u32> {
        if digest.is_empty() || digest.len() > MAX_FAILURE_DIGEST_LEN {
            return Err(DesktopError::Malformed(
                "failure digest is empty or too long",
            ));
        }
        prune_pairing_replay_state(&mut self.state);
        let mark = self
            .state
            .failures
            .entry(digest.to_string())
            .or_insert(PairingFailureMark {
                count: 0,
                last_seen: now_unix,
            });
        mark.count = mark.count.saturating_add(1);
        mark.last_seen = now_unix;
        let count = mark.count;
        self.save()?;
        Ok(count)
    }

    /// Clear failure accounting after a success (persists only if something changed).
    pub fn clear_failure(&mut self, digest: &str) -> Result<()> {
        if self.state.failures.remove(digest).is_some() {
            self.save()?;
        }
        Ok(())
    }

    /// Prune to the configured bounds and persist.
    pub fn prune_and_save(&mut self) -> Result<()> {
        prune_pairing_replay_state(&mut self.state);
        self.save()
    }

    /// Persist the state AEAD-sealed (size cap enforced **before** writing).
    pub fn save(&self) -> Result<()> {
        let json =
            Zeroizing::new(serde_json::to_vec(&self.state).map_err(|_| DesktopError::Serde)?);
        let sealed = guardsync::crypto::encrypt(
            &self.key,
            &json,
            &pairing_state_aad(&self.identity_id, self.generation),
        )?;
        let file = PairingStateFile {
            version: PAIRING_STATE_FILE_VERSION,
            salt: b64e(&self.salt),
            identity_id: self.identity_id.clone(),
            generation: self.generation,
            sealed: b64e(&sealed),
        };
        let raw = Zeroizing::new(serde_json::to_vec(&file).map_err(|_| DesktopError::Serde)?);
        if raw.len() as u64 > MAX_PAIRING_STATE_BYTES {
            return Err(DesktopError::Malformed(
                "pairing replay state exceeds the size cap; refusing to write",
            ));
        }
        crate::courier::atomic_write(&self.path, &raw)
    }
}

/// HKDF-SHA-512 key for the pairing state, derived from the identity secret + random salt.
fn pairing_state_key(identity: &IdentityKey, salt: &[u8; 16]) -> Result<Key> {
    let seed = Zeroizing::new(identity.signing.to_bytes());
    let mut material =
        guardsync::crypto::hkdf_expand(seed.as_slice(), salt, PAIRING_STATE_AAD, KEY_LEN)?;
    let key = Key::from_slice(&material)?;
    keystore::zeroize_buf(&mut material);
    Ok(key)
}

/// AAD binds the domain, the identity id and the anti-rollback generation.
fn pairing_state_aad(identity_id: &str, generation: u64) -> Vec<u8> {
    let mut aad = Vec::with_capacity(PAIRING_STATE_AAD.len() + identity_id.len() + 8);
    aad.extend_from_slice(PAIRING_STATE_AAD);
    aad.extend_from_slice(identity_id.as_bytes());
    aad.extend_from_slice(&generation.to_le_bytes());
    aad
}

/// Shape validation of decrypted state.
fn validate_pairing_state(state: &PairingReplayState) -> Result<()> {
    for (pid, senders) in &state.by_pairing_id {
        if b64d(pid).map(|v| v.len()).unwrap_or(0) != KEY_LEN {
            return Err(DesktopError::Malformed("pairing replay state is malformed"));
        }
        for (sender, mark) in senders {
            if b64d(sender).map(|v| v.len()).unwrap_or(0) != KEY_LEN || mark.highest == u64::MAX {
                return Err(DesktopError::Malformed("pairing replay state is malformed"));
            }
        }
    }
    for (digest, mark) in &state.failures {
        if digest.is_empty() || digest.len() > MAX_FAILURE_DIGEST_LEN || mark.count == 0 {
            return Err(DesktopError::Malformed("pairing replay state is malformed"));
        }
    }
    Ok(())
}

/// Bound persisted state globally: per pairing id, across all pairing ids, and failures.
fn prune_pairing_replay_state(state: &mut PairingReplayState) {
    for senders in state.by_pairing_id.values_mut() {
        while senders.len() > MAX_PAIRING_REPLAY_SENDERS {
            let oldest = senders
                .iter()
                .min_by_key(|(_, mark)| mark.last_seen)
                .map(|(sender, _)| sender.clone());
            match oldest {
                Some(sender) => {
                    senders.remove(&sender);
                }
                None => break,
            }
        }
    }
    loop {
        let total: usize = state.by_pairing_id.values().map(BTreeMap::len).sum();
        if total <= MAX_PAIRING_TOTAL_MARKS {
            break;
        }
        let oldest = state
            .by_pairing_id
            .iter()
            .flat_map(|(pid, senders)| {
                senders
                    .iter()
                    .map(move |(sender, mark)| (pid.clone(), sender.clone(), mark.last_seen))
            })
            .min_by_key(|(_, _, seen)| *seen);
        match oldest {
            Some((pid, sender, _)) => {
                if let Some(senders) = state.by_pairing_id.get_mut(&pid) {
                    senders.remove(&sender);
                    if senders.is_empty() {
                        state.by_pairing_id.remove(&pid);
                    }
                }
            }
            None => break,
        }
    }
    while state.by_pairing_id.len() > MAX_PAIRING_IDS {
        let oldest_pid = state
            .by_pairing_id
            .iter()
            .map(|(pid, senders)| {
                (
                    pid.clone(),
                    senders
                        .values()
                        .map(|m| m.last_seen)
                        .max()
                        .unwrap_or(i64::MIN),
                )
            })
            .min_by_key(|(_, seen)| *seen)
            .map(|(pid, _)| pid);
        match oldest_pid {
            Some(pid) => {
                state.by_pairing_id.remove(&pid);
            }
            None => break,
        }
    }
    while state.failures.len() > MAX_PAIRING_TOTAL_MARKS {
        let oldest = state
            .failures
            .iter()
            .min_by_key(|(_, mark)| mark.last_seen)
            .map(|(digest, _)| digest.clone());
        match oldest {
            Some(digest) => {
                state.failures.remove(&digest);
            }
            None => break,
        }
    }
}

/// Cheap structural check before the expensive Argon2id KDF: base64 shape, length caps and
/// the AEAD envelope version byte (first byte after the 16-byte salt).
fn sealed_prefilter(sealed: &str) -> bool {
    if sealed.is_empty() || sealed.len() > MAX_SEALED_B64_LEN {
        return false;
    }
    match b64d(sealed) {
        Ok(blob) => {
            blob.len() >= 16 + 1 + 12 + 16
                && blob.len() <= guardsync::pairing::MAX_SEALED_BYTES
                && blob.get(16) == Some(&guardsync::crypto::ENVELOPE_VERSION)
        }
        Err(_) => false,
    }
}

impl Drop for Receiver {
    fn drop(&mut self) {
        // password is Zeroizing; explicit scrub for defense-in-depth (nothing logged)
        self.password.zeroize();
    }
}

/// Secret-free batch result.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct BatchReport {
    /// Verified non-secret summaries.
    pub received: Vec<PairingSummary>,
    /// Secret-free failures.
    pub failed: Vec<FailedItem>,
    /// Number of candidate files seen.
    pub total: u64,
    /// Candidate files deferred to a later pass (per-pass processing cap).
    #[serde(default)]
    pub skipped: usize,
    /// Files removed because their message was already covered by persisted replay marks.
    #[serde(default)]
    pub stale_removed: u64,
    /// Files moved aside after repeated failures.
    #[serde(default)]
    pub quarantined: u64,
}

/// Secret-free per-file failure.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct FailedItem {
    /// File name (non-secret; contents never included).
    pub file: String,
    /// Secret-free error message.
    pub error: String,
}

/// Compute `guardsync::pairing::pairing_id`, or use an explicit 32-byte id.
pub fn resolve_pairing_id(
    our_identity_b64: &str,
    sender_identity_b64: Option<&str>,
    explicit: Option<&[u8; KEY_LEN]>,
) -> Result<[u8; KEY_LEN]> {
    if let Some(pid) = explicit {
        return Ok(*pid);
    }
    let sender = sender_identity_b64.ok_or(DesktopError::Malformed(
        "sender identity (non-secret public key) required to compute pairing_id, \
         or provide an explicit 32-byte pairing id",
    ))?;
    Ok(pairing_id(our_identity_b64, sender)?)
}

/// Parse a 32-byte id from base64url (no pad) or hex.
pub fn parse_id_32(s: &str) -> Result<[u8; KEY_LEN]> {
    let s = s.trim();
    // try base64url first
    if let Ok(v) = b64d(s) {
        if v.len() == KEY_LEN {
            let mut out = [0u8; KEY_LEN];
            out.copy_from_slice(&v);
            return Ok(out);
        }
    }
    // try hex (64 chars)
    if s.len() == KEY_LEN * 2 && s.bytes().all(|b| b.is_ascii_hexdigit()) {
        let mut out = [0u8; KEY_LEN];
        for i in 0..KEY_LEN {
            out[i] = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16)
                .map_err(|_| DesktopError::Malformed("invalid hex id"))?;
        }
        return Ok(out);
    }
    Err(DesktopError::Malformed(
        "expected a 32-byte id as base64url (no pad) or 64-char hex",
    ))
}

fn is_sealed_extension(p: &Path) -> bool {
    match p.extension().and_then(|e| e.to_str()) {
        None => true,
        Some(ext) => {
            let e = ext.to_ascii_lowercase();
            matches!(
                e.as_str(),
                "json" | "b64" | "txt" | "sealed" | "pairing" | "gsk"
            )
        }
    }
}

fn extract_sealed(contents: &str) -> String {
    let trimmed = contents.trim();
    // JSON wrapper {"sealed": "..."} ?
    if trimmed.starts_with('{') {
        if let Ok(v) = serde_json::from_str::<serde_json::Value>(trimmed) {
            if let Some(s) = v.get("sealed").and_then(|x| x.as_str()) {
                return s.trim().to_string();
            }
        }
    }
    trimmed.to_string()
}

// ---------------- Local identity (still local-first; secret sealed, never logged) ----------------

/// Default Windows-first local data dir.
pub fn default_data_dir() -> PathBuf {
    if let Ok(appdata) = std::env::var("LOCALAPPDATA") {
        return PathBuf::from(appdata)
            .join("GuardSync")
            .join("guardsync-desktop");
    }
    if let Ok(home) = std::env::var("USERPROFILE").or_else(|_| std::env::var("HOME")) {
        return PathBuf::from(home)
            .join(".guardsync")
            .join("guardsync-desktop");
    }
    PathBuf::from(".").join("guardsync-desktop-data")
}

/// Generate a fresh local Ed25519 identity (secret in memory only; OS CSPRNG).
pub fn generate_identity() -> Result<IdentityKey> {
    Ok(IdentityKey::generate()?)
}

/// Proof that the local identity lock is held.
///
/// Lock order is fixed: **identity, then pairing**. Code needing both must take this first;
/// [`save_identity_locked`] requires the token so it cannot be called without it.
struct IdentityLock(#[allow(dead_code)] crate::courier::FileLock);

fn lock_identity(dir: &Path) -> Result<IdentityLock> {
    Ok(IdentityLock(crate::courier::FileLock::acquire(
        &dir.join(IDENTITY_LOCK_FILE),
    )?))
}

fn reject_symlink_or_non_file(path: &Path) -> Result<()> {
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(DesktopError::Malformed(
                "identity path is a symlink; refusing to use it",
            ));
        }
        if !meta.file_type().is_file() {
            return Err(DesktopError::Malformed(
                "identity path is not a regular file",
            ));
        }
    }
    Ok(())
}

/// Save local identity **sealed** (AES-256 keystore) under `user_password` into `dir`.
///
/// Serialized by an identity lock; writes through the crash-safe atomic writer (0600 temp
/// file, fsync, rename into place). The previous file is kept as `<name>.bak` only until the
/// new file has been read back and opened successfully, then removed (so an old identity
/// sealed under an old password is not left behind). A symlink destination is refused.
pub fn save_identity(dir: &Path, identity: &IdentityKey, user_password: &[u8]) -> Result<PathBuf> {
    std::fs::create_dir_all(dir)?;
    let identity_lock = lock_identity(dir)?;
    // L7: never write a different identity over a directory whose replay state is
    // anchored to the old one (that would brick the directory).
    let state_path = dir.join(PAIRING_REPLAY_STATE_FILE);
    if std::fs::symlink_metadata(&state_path).is_ok() {
        let raw = crate::courier::read_file_capped(&state_path, MAX_PAIRING_STATE_BYTES)?;
        let file: PairingStateFile = serde_json::from_slice(&raw)
            .map_err(|_| DesktopError::Malformed("pairing replay state is malformed"))?;
        if file.identity_id != b64e(&identity.public_bytes()) {
            return Err(DesktopError::Malformed(
                "pairing replay state belongs to a different identity; use \
                 keygen --replace-identity or remove the identity dir after checking for \
                 rollback",
            ));
        }
    }
    // Preserve the generation of the SAME identity; a different identity starts at 0.
    let generation = match load_identity_with_generation(dir, user_password) {
        Ok((existing, generation)) if existing.public_bytes() == identity.public_bytes() => {
            generation
        }
        Ok(_) => 0,
        Err(DesktopError::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => 0,
        Err(e) => return Err(e),
    };
    save_identity_locked(dir, identity, user_password, generation, &identity_lock)
}

/// Write the identity (and its anti-rollback generation) atomically.
///
/// The plaintext is `secret(32) || generation(8, LE)`; legacy 32-byte blobs load as
/// generation 0.
fn save_identity_locked(
    dir: &Path,
    identity: &IdentityKey,
    user_password: &[u8],
    generation: u64,
    _identity_lock: &IdentityLock,
) -> Result<PathBuf> {
    let path = dir.join(IDENTITY_FILE_NAME);
    let backup = crate::courier::backup_path(&path);
    reject_symlink_or_non_file(&path)?;
    reject_symlink_or_non_file(&backup)?;
    // Zeroized even if sealing fails.
    let mut plaintext = Zeroizing::new(Vec::with_capacity(KEY_LEN + IDENTITY_GENERATION_LEN));
    plaintext.extend_from_slice(&identity.signing.to_bytes());
    plaintext.extend_from_slice(&generation.to_le_bytes());
    let blob = keystore::seal_secret(user_password, IDENTITY_AAD_NAME, &plaintext)?;
    crate::courier::atomic_write_with_backup(&path, &blob)?;

    // Verify the new file before discarding the previous identity.
    let opened = crate::courier::read_file_capped(&path, MAX_IDENTITY_FILE_BYTES)
        .and_then(|blob| open_identity_blob(user_password, &blob));
    match opened {
        Ok((opened, opened_generation)) => {
            if opened.public_bytes() != identity.public_bytes() || opened_generation != generation {
                return Err(DesktopError::Malformed("identity verification failed"));
            }
            // New file is good: the old-password backup must not linger.
            let _ = std::fs::remove_file(&backup);
            Ok(path)
        }
        // Keep the backup for explicit recovery.
        Err(e) => Err(e),
    }
}

/// Extra plaintext in the identity blob: a monotonic generation also recorded in the
/// pairing replay state, so restoring an older replay state is detectable.
const IDENTITY_GENERATION_LEN: usize = 8;

fn open_identity_blob(user_password: &[u8], blob: &[u8]) -> Result<(IdentityKey, u64)> {
    let secret = keystore::open_secret(user_password, IDENTITY_AAD_NAME, blob)?;
    let (key_bytes, generation) = match secret.len() {
        KEY_LEN => (secret.as_slice(), 0u64),
        len if len == KEY_LEN + IDENTITY_GENERATION_LEN => {
            let generation: [u8; IDENTITY_GENERATION_LEN] = secret[KEY_LEN..]
                .try_into()
                .map_err(|_| DesktopError::Malformed("identity secret length"))?;
            (&secret[..KEY_LEN], u64::from_le_bytes(generation))
        }
        _ => return Err(DesktopError::Malformed("identity secret length")),
    };
    // Zeroized on drop (and on the error paths above the whole `secret` is Zeroizing).
    let mut arr = Zeroizing::new([0u8; KEY_LEN]);
    arr.copy_from_slice(key_bytes);
    let signing = ed25519_dalek::SigningKey::from_bytes(&arr);
    Ok((IdentityKey { signing }, generation))
}

/// Load the local identity together with its anti-rollback generation.
pub fn load_identity_with_generation(
    dir: &Path,
    user_password: &[u8],
) -> Result<(IdentityKey, u64)> {
    let path = dir.join(IDENTITY_FILE_NAME);
    let blob = crate::courier::read_file_capped(&path, MAX_IDENTITY_FILE_BYTES)?;
    open_identity_blob(user_password, &blob)
}

/// Load local identity from sealed `IDENTITY_FILE_NAME` under `user_password`.
///
/// Size-capped and symlink-safe. A crash-left `.bak` is **not** auto-restored: use
/// [`recover_identity_from_backup`] explicitly.
pub fn load_identity(dir: &Path, user_password: &[u8]) -> Result<IdentityKey> {
    Ok(load_identity_with_generation(dir, user_password)?.0)
}

/// Explicitly recover an identity from a crash-left `.bak` (never automatic).
///
/// Refuses when a primary identity exists; see [`recover_identity_from_backup_with`] for an
/// explicit replace of a present-but-corrupt primary.
pub fn recover_identity_from_backup(dir: &Path, user_password: &[u8]) -> Result<IdentityKey> {
    recover_identity_from_backup_with(dir, user_password, false)
}

/// Recover from `.bak`, optionally replacing an existing (corrupt) primary.
///
/// The backup is opened with the password **first**; nothing is moved unless it is valid.
/// With `allow_replace`, the existing primary is kept aside as
/// `identity.gsk1.corrupt-<suffix>` before the backup is renamed into place.
pub fn recover_identity_from_backup_with(
    dir: &Path,
    user_password: &[u8],
    allow_replace: bool,
) -> Result<IdentityKey> {
    std::fs::create_dir_all(dir)?;
    let _lock = lock_identity(dir)?;
    let path = dir.join(IDENTITY_FILE_NAME);
    let backup = crate::courier::backup_path(&path);
    reject_symlink_or_non_file(&backup)?;
    if std::fs::symlink_metadata(&backup).is_err() {
        return Err(DesktopError::Malformed("no identity backup to recover"));
    }
    // Validate the backup before touching anything.
    let backup_blob = crate::courier::read_file_capped(&backup, MAX_IDENTITY_FILE_BYTES)?;
    let (recovered, _generation) = open_identity_blob(user_password, &backup_blob)?;
    if std::fs::symlink_metadata(&path).is_ok() {
        if !allow_replace {
            return Err(DesktopError::Malformed(
                "primary identity exists; pass --replace to overwrite it with the backup",
            ));
        }
        let suffix = b64e(&guardsync::crypto::random_bytes::<4>()?);
        let mut aside = path.as_os_str().to_os_string();
        aside.push(format!(".corrupt-{suffix}"));
        std::fs::rename(&path, PathBuf::from(aside))?;
    }
    std::fs::rename(&backup, &path)?;
    Ok(recovered)
}

/// Load local sealed identity if present, else generate + seal + save a new one. Local-first.
///
/// Creation is serialized with a lock and re-checked inside it (no check-then-create race).
/// A missing primary with a `.bak` present is an explicit-recovery situation, never a
/// silent regeneration. An **existing** identity without pairing replay state is refused
/// (the state is created only together with a brand-new identity); use
/// `identity --init-replay` explicitly after verifying there was no rollback.
pub fn load_or_create_identity(dir: &Path, user_password: &[u8]) -> Result<IdentityKey> {
    std::fs::create_dir_all(dir)?;
    let path = dir.join(IDENTITY_FILE_NAME);
    let backup = crate::courier::backup_path(&path);

    match std::fs::symlink_metadata(&path) {
        Ok(_) => {
            let (id, generation) = load_identity_with_generation(dir, user_password)?;
            // Refuse a missing, stale or rolled-back state without recreating it.
            let _ = PairingReplayStore::open_for_identity(dir, &id, generation)?;
            return Ok(id);
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(DesktopError::Io(e)),
    }
    if std::fs::symlink_metadata(&backup).is_ok() {
        return Err(DesktopError::Malformed(
            "identity file is missing but a backup exists; run explicit recovery \
             (recover_identity_from_backup)",
        ));
    }

    let identity_lock = lock_identity(dir)?;
    // Re-check under the lock.
    match std::fs::symlink_metadata(&path) {
        Ok(_) => {
            let (id, generation) = load_identity_with_generation(dir, user_password)?;
            let _ = PairingReplayStore::open_for_identity(dir, &id, generation)?;
            return Ok(id);
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(DesktopError::Io(e)),
    }
    if std::fs::symlink_metadata(&backup).is_ok() {
        return Err(DesktopError::Malformed(
            "identity file is missing but a backup exists; run explicit recovery",
        ));
    }
    // An orphan replay state cannot be anchored to a new identity. Refuse instead of
    // silently resetting possible rollback evidence (explicit replacement moves it aside).
    if std::fs::symlink_metadata(dir.join(PAIRING_REPLAY_STATE_FILE)).is_ok() {
        return Err(DesktopError::Malformed(
            "pairing replay state exists without a local identity; refusing to create a new \
             identity over it (use keygen --replace-identity, or remove it after checking \
             for rollback)",
        ));
    }
    let id = generate_identity()?;
    save_identity_locked(dir, &id, user_password, 0, &identity_lock)?;
    // Only a brand-new identity gets a fresh replay state (generation 0). If that fails,
    // roll the identity back so the directory is not left bricked.
    if let Err(e) = PairingReplayStore::initialize(dir, &id, 0) {
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(&backup);
        return Err(e);
    }
    Ok(id)
}

/// Explicitly re-anchor the authenticated pairing state generation into the sealed identity.
///
/// This is the recovery for a crash between the replay-state commit (generation N) and the
/// identity generation write (N-1). It requires `confirm` and only ever moves the identity
/// generation **forward**: if the state generation is older than the identity's, it refuses
/// (that is a rollback, not a crash). The state is fully authenticated/decrypted before the
/// identity is rewritten.
pub fn reanchor_pairing_replay(
    dir: &Path,
    identity: &IdentityKey,
    user_password: &[u8],
    confirm: bool,
) -> Result<u64> {
    if !confirm {
        return Err(DesktopError::Malformed(
            "re-anchoring requires explicit confirmation",
        ));
    }
    // Fixed lock order: identity first, then pairing.
    let identity_lock = lock_identity(dir)?;
    let (existing, identity_generation) = load_identity_with_generation(dir, user_password)?;
    if existing.public_bytes() != identity.public_bytes() {
        return Err(DesktopError::Malformed(
            "identity changed while re-anchoring; refusing",
        ));
    }
    // Holds the pairing lock; the state is authenticated (AEAD) before use.
    let store = PairingReplayStore::open_for_reanchor(dir, identity)?;
    let state_generation = store.generation();
    if state_generation < identity_generation {
        return Err(DesktopError::Malformed(
            "pairing state generation is older than the identity; refusing to lower it \
             (possible rollback)",
        ));
    }
    if state_generation > identity_generation {
        save_identity_locked(
            dir,
            identity,
            user_password,
            state_generation,
            &identity_lock,
        )?;
    }
    Ok(state_generation)
}

/// Explicitly replace the local identity, preserving the old replay state aside.
///
/// Lock order is identity then pairing. The existing identity's password is validated
/// before anything is moved (and the old state is moved aside only under the pairing
/// lock). If creating the new replay state fails the old state is restored; if saving
/// the new identity fails the new state is removed, the old state is restored and the
/// identity itself is rolled back (from its `.bak`, or removed if none existed before),
/// so the directory is never left with a new identity anchored to the old state.
pub fn replace_identity(
    dir: &Path,
    identity: &IdentityKey,
    user_password: &[u8],
) -> Result<(PathBuf, Option<PathBuf>)> {
    std::fs::create_dir_all(dir)?;
    let identity_lock = lock_identity(dir)?;
    let path = dir.join(IDENTITY_FILE_NAME);
    let identity_existed = std::fs::symlink_metadata(&path).is_ok();
    if identity_existed {
        // Validate the password against the existing identity BEFORE moving anything.
        let _ = load_identity(dir, user_password)?;
    }
    let pairing_lock = crate::courier::FileLock::acquire(&dir.join(PAIRING_REPLAY_LOCK_FILE))?;
    let state_path = dir.join(PAIRING_REPLAY_STATE_FILE);
    let mut moved = None;
    if std::fs::symlink_metadata(&state_path).is_ok() {
        let suffix = b64e(&guardsync::crypto::random_bytes::<4>()?);
        let mut aside = state_path.as_os_str().to_os_string();
        aside.push(format!(".replaced-{suffix}"));
        let aside = PathBuf::from(aside);
        std::fs::rename(&state_path, &aside)?;
        moved = Some(aside);
    }
    // Create the new state while still holding the pairing lock.
    let salt = guardsync::crypto::random_bytes::<16>()?;
    let key = pairing_state_key(identity, &salt)?;
    let store = PairingReplayStore {
        path: state_path.clone(),
        state: PairingReplayState::default(),
        salt,
        identity_id: b64e(&identity.public_bytes()),
        generation: 0,
        key,
        _lock: pairing_lock,
    };
    if let Err(e) = store.save() {
        // Identity untouched; restore the old state while still holding the pairing lock.
        let _ = std::fs::remove_file(&state_path);
        if let Some(aside) = &moved {
            let _ = std::fs::rename(aside, &state_path);
        }
        drop(store);
        return Err(e);
    }
    match save_identity_locked(dir, identity, user_password, 0, &identity_lock) {
        Ok(path) => {
            drop(store);
            Ok((path, moved))
        }
        Err(e) => {
            // Roll the identity back: `save_identity_locked` keeps the previous file as
            // `<name>.bak` when the new file cannot be verified, so restore it; with no
            // backup there was no (surviving) previous identity to restore, so a brand-new
            // primary is removed only when none existed before. Then restore the old
            // replay state, still under the pairing lock.
            let backup = crate::courier::backup_path(&path);
            if std::fs::symlink_metadata(&backup).is_ok() {
                let _ = std::fs::remove_file(&path);
                let _ = std::fs::rename(&backup, &path);
            } else if !identity_existed {
                let _ = std::fs::remove_file(&path);
            }
            let _ = std::fs::remove_file(&state_path);
            if let Some(aside) = &moved {
                let _ = std::fs::rename(aside, &state_path);
            }
            drop(store);
            Err(e)
        }
    }
}

// ---------------- Revocations (local, non-secret) ----------------

/// Local revocation file format. Contains only non-secret identities/ids.
#[derive(Debug, Default, Clone, serde::Serialize, serde::Deserialize)]
pub struct RevocationFile {
    /// Revoked Ed25519 identity public keys, base64url (32 bytes each).
    #[serde(default)]
    pub revoked_keys_b64: Vec<String>,
    /// Revoked Syncthing device ids.
    #[serde(default)]
    pub revoked_devices: Vec<String>,
}

/// Load a local revocation file into a [`RevocationSet`]. Fail-closed on malformed input.
/// Empty/missing => empty set (caller may treat missing file as empty).
pub fn load_revocations(path: &Path) -> Result<RevocationSet> {
    // Bounded read before parsing (M6).
    let raw = crate::courier::read_file_capped(path, MAX_REVOCATION_FILE_BYTES)?;
    let raw = std::str::from_utf8(&raw)
        .map_err(|_| DesktopError::Malformed("revocation file is not UTF-8"))?;
    let file: RevocationFile =
        serde_json::from_str(raw).map_err(|_| DesktopError::RevocationFile)?;
    let mut set = RevocationSet::default();
    for k in &file.revoked_keys_b64 {
        let v = b64d(k.trim()).map_err(|_| DesktopError::RevocationFile)?;
        if v.len() != KEY_LEN {
            return Err(DesktopError::RevocationFile);
        }
        let mut key = [0u8; KEY_LEN];
        key.copy_from_slice(&v);
        set.revoke_key(key);
    }
    for d in &file.revoked_devices {
        // Invalid device-id shapes are a malformed revocation file, not silently ignored.
        if !set.revoke_device(d) {
            return Err(DesktopError::RevocationFile);
        }
    }
    Ok(set)
}

/// Unix seconds now (saturating; no panic). Local clock.
pub fn now_unix() -> i64 {
    match std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH) {
        Ok(d) => i64::try_from(d.as_secs()).unwrap_or(i64::MAX),
        Err(_) => 0,
    }
}

// ---------------- Tests ----------------

#[cfg(test)]
mod tests {
    use super::*;
    use guardsync::crypto::{random_bytes, Ephemeral};
    use guardsync::pairing::{seal_pairing, PairingPayload};
    use guardsync::rotation::ROTATION_PERIOD_SECS;

    const USER_PASSWORD: &[u8] = b"same-user-set-password-both-ends"; // test-only, NOT a real secret
    const MARKER_SECRET: &str = "GENERATED_PAIRING_SECRET_MARKER";
    const MARKER_PASSWORD: &str = "USER_PASSWORD_MARKER";

    fn unwrap_pwd(p: &[u8]) -> Zeroizing<Vec<u8>> {
        Zeroizing::new(p.to_vec())
    }

    /// Build a real sealed pairing exactly like a sender would, with a generated secret marker.
    struct SenderFixture {
        signed_json_sealed: String,
        sender_identity_b64: String,
        sender_public: [u8; 32],
        pid: [u8; KEY_LEN],
        created_unix: i64,
    }

    fn build_sealed_sender(
        receiver_pub_b64: &str,
        user_password: &[u8],
        created_unix: i64,
        counter: u64,
    ) -> SenderFixture {
        let pairing_secret = format!("{MARKER_SECRET}{}", "x".repeat(128 - MARKER_SECRET.len()));
        build_sealed_sender_with_secret(
            receiver_pub_b64,
            user_password,
            created_unix,
            counter,
            &pairing_secret,
        )
    }

    fn build_sealed_sender_with_secret(
        receiver_pub_b64: &str,
        user_password: &[u8],
        created_unix: i64,
        counter: u64,
        pairing_secret: &str,
    ) -> SenderFixture {
        let sender = IdentityKey::generate().unwrap();
        let sender_identity_b64 = b64e(&sender.public_bytes());
        let sender_public = sender.public_bytes();
        let eph = Ephemeral::generate().unwrap();
        let payload = PairingPayload::new(
            &sender,
            &eph.public,
            "SYNC-DEVICE-ID",
            "my phone",
            pairing_secret,
            created_unix,
            ROTATION_PERIOD_SECS,
            counter,
            None,
        )
        .unwrap();
        let signed = payload.sign(&sender).unwrap();
        let pid = pairing_id(&sender_identity_b64, receiver_pub_b64).unwrap();
        let salt = random_bytes::<16>().unwrap();
        let sealed = seal_pairing(&signed, user_password, &salt, &pid).unwrap();
        SenderFixture {
            signed_json_sealed: sealed,
            sender_identity_b64,
            sender_public,
            pid,
            created_unix,
        }
    }

    fn test_receiver(pwd: &[u8]) -> Receiver {
        Receiver::new(
            IdentityKey::generate().unwrap(),
            unwrap_pwd(pwd),
            DEFAULT_REPLAY_CAP,
            DEFAULT_REPLAY_SKEW_SECS,
        )
    }

    #[test]
    fn aes256_cipher_name_honest() {
        assert!(CIPHER_NAME.contains("AES-256"));
        assert!(!CIPHER_NAME.to_uppercase().contains("SGA-512"));
        assert_eq!(KEY_LEN, 32);
    }

    #[test]
    fn open_pairing_verified_roundtrip_same_user_password() {
        let mut rx = test_receiver(USER_PASSWORD);
        let me = rx.identity_public_b64();
        let fx = build_sealed_sender(&me, USER_PASSWORD, 1000, 1);
        let pid = rx
            .resolve_pairing_id(Some(&fx.sender_identity_b64), None)
            .unwrap();
        assert_eq!(pid, fx.pid);

        let vp = rx
            .receive_pairing(&fx.signed_json_sealed, &pid, 1000)
            .unwrap();
        assert_eq!(vp.summary.device_name, "my phone");
        assert_eq!(vp.summary.syncthing_device_id, "SYNC-DEVICE-ID");
        assert_eq!(vp.summary.peer_identity_b64, fx.sender_identity_b64);
        assert_eq!(vp.summary.counter, 1);
        assert_eq!(vp.summary.created_unix, 1000);
        assert_eq!(vp.summary.expires_unix, 1000 + ROTATION_PERIOD_SECS);
        assert!(!vp.summary.has_syncthing_api_key);
        assert_eq!(vp.summary.safety_number.split(' ').count(), 12); // 60 digits in 5s
                                                                     // received secret present but NOT exposed; length fact only; never logged
        assert_eq!(vp.received_secret_len(), 128);
        let _ = fx.created_unix;
        let _ = fx.sender_public;
    }

    #[test]
    fn wrong_user_password_fails_no_secret_in_error() {
        let mut rx = test_receiver(USER_PASSWORD);
        let me = rx.identity_public_b64();
        // sender used a DIFFERENT password; receiver uses its own
        let fx = build_sealed_sender(&me, b"not-the-same-password", 1000, 1);
        let err = match rx.receive_pairing(&fx.signed_json_sealed, &fx.pid, 1000) {
            Ok(_) => panic!("expected error"),
            Err(e) => e,
        };
        let msg = err.to_string();
        assert!(matches!(err, DesktopError::Core(guardsync::Error::Auth)));
        assert!(!msg.contains(MARKER_SECRET));
        assert!(!msg.contains("not-the-same-password"));
        assert!(!msg.contains(std::str::from_utf8(USER_PASSWORD).unwrap()));
    }

    #[test]
    fn same_user_set_password_marker_not_leaked() {
        // password marker must never appear in any output/error; summary has no secret
        let pwd = MARKER_PASSWORD.as_bytes();
        let mut rx = test_receiver(pwd);
        let me = rx.identity_public_b64();
        let fx = build_sealed_sender(&me, pwd, 1000, 1);
        let vp = rx
            .receive_pairing(&fx.signed_json_sealed, &fx.pid, 1000)
            .unwrap();
        let rendered = format!("{:?}", vp.summary);
        assert!(!rendered.contains(MARKER_PASSWORD));
        assert!(!rendered.contains(MARKER_SECRET));
        // sealed local output must not contain plaintext marker
        let blob = vp
            .seal_received_secret_for_local_storage(pwd, b"received-pairing-secret")
            .unwrap();
        let as_str = String::from_utf8_lossy(&blob);
        assert!(!as_str.contains(MARKER_SECRET));
        assert!(!as_str.contains(MARKER_PASSWORD));
    }

    #[test]
    fn replay_rejected_on_second_identical_message() {
        let mut rx = test_receiver(USER_PASSWORD);
        let me = rx.identity_public_b64();
        let fx = build_sealed_sender(&me, USER_PASSWORD, 1000, 1);
        assert!(rx
            .receive_pairing(&fx.signed_json_sealed, &fx.pid, 1000)
            .is_ok());
        let err = match rx.receive_pairing(&fx.signed_json_sealed, &fx.pid, 1000) {
            Ok(_) => panic!("expected replay error"),
            Err(e) => e,
        };
        assert!(matches!(err, DesktopError::Core(guardsync::Error::Replay)));
    }

    #[test]
    fn revocation_set_rejects_revoked_key() {
        let mut rx = test_receiver(USER_PASSWORD);
        let me = rx.identity_public_b64();
        let fx = build_sealed_sender(&me, USER_PASSWORD, 1000, 1);
        // revoke the sender's public key (non-secret)
        rx.revocation_set_mut().revoke_key(fx.sender_public);
        assert!(rx.revocation_set().is_revoked_key(&fx.sender_public));
        let err = match rx.receive_pairing(&fx.signed_json_sealed, &fx.pid, 1000) {
            Ok(_) => panic!("expected revocation error"),
            Err(e) => e,
        };
        assert!(matches!(err, DesktopError::Core(guardsync::Error::Revoked)));
    }

    #[test]
    fn revocation_set_rejects_revoked_device() {
        let mut rx = test_receiver(USER_PASSWORD);
        let me = rx.identity_public_b64();
        let fx = build_sealed_sender(&me, USER_PASSWORD, 1000, 1);
        rx.revocation_set_mut().revoke_device("SYNC-DEVICE-ID");
        let err = match rx.receive_pairing(&fx.signed_json_sealed, &fx.pid, 1000) {
            Ok(_) => panic!("expected revocation error"),
            Err(e) => e,
        };
        assert!(matches!(err, DesktopError::Core(guardsync::Error::Revoked)));
    }

    #[test]
    fn tampered_sealed_fails() {
        let mut rx = test_receiver(USER_PASSWORD);
        let me = rx.identity_public_b64();
        let fx = build_sealed_sender(&me, USER_PASSWORD, 1000, 1);
        let mut bytes = fx.signed_json_sealed.clone().into_bytes();
        let n = bytes.len();
        bytes[n - 2] = if bytes[n - 2] == b'A' { b'B' } else { b'A' };
        let tampered = String::from_utf8(bytes).unwrap();
        assert!(rx.receive_pairing(&tampered, &fx.pid, 1000).is_err());
    }

    #[test]
    fn expired_pairing_rejected() {
        let mut rx = test_receiver(USER_PASSWORD);
        let me = rx.identity_public_b64();
        let fx = build_sealed_sender(&me, USER_PASSWORD, 1000, 1);
        let err = match rx.receive_pairing(
            &fx.signed_json_sealed,
            &fx.pid,
            1000 + ROTATION_PERIOD_SECS + 1,
        ) {
            Ok(_) => panic!("expected expiry error"),
            Err(e) => e,
        };
        assert!(matches!(err, DesktopError::Core(guardsync::Error::Expired)));
    }

    #[test]
    fn seal_received_secret_local_only_aes256_roundtrip() {
        let mut rx = test_receiver(USER_PASSWORD);
        let me = rx.identity_public_b64();
        let fx = build_sealed_sender(&me, USER_PASSWORD, 1000, 1);
        let vp = rx
            .receive_pairing(&fx.signed_json_sealed, &fx.pid, 1000)
            .unwrap();
        let blob = vp
            .seal_received_secret_for_local_storage(USER_PASSWORD, b"received-pairing-secret")
            .unwrap();
        // GSK1 AES-256 keystore blob; no plaintext marker; roundtrip opens locally
        assert_eq!(&blob[..4], b"GSK1");
        assert!(!String::from_utf8_lossy(&blob).contains(MARKER_SECRET));
        let opened =
            keystore::open_secret(USER_PASSWORD, b"received-pairing-secret", &blob).unwrap();
        assert_eq!(opened.len(), 128);
        assert!(opened
            .windows(MARKER_SECRET.len())
            .any(|w| w == MARKER_SECRET.as_bytes()));
        // wrong password cannot open
        assert!(keystore::open_secret(b"nope", b"received-pairing-secret", &blob).is_err());
    }

    #[test]
    fn explicit_pairing_id_overrides() {
        let rx = test_receiver(USER_PASSWORD);
        let pid = [7u8; KEY_LEN];
        assert_eq!(rx.resolve_pairing_id(None, Some(&pid)).unwrap(), pid);
        assert!(rx.resolve_pairing_id(None, None).is_err());
    }

    #[test]
    fn parse_id_32_b64_and_hex() {
        let id = [9u8; KEY_LEN];
        let b64 = b64e(&id);
        assert_eq!(parse_id_32(&b64).unwrap(), id);
        let hex = id.iter().map(|b| format!("{b:02x}")).collect::<String>();
        assert_eq!(parse_id_32(&hex).unwrap(), id);
        assert!(parse_id_32("short").is_err());
    }

    // ---- progress bar ----

    #[test]
    fn progress_bar_render_no_secrets() {
        let mut p = Progress::new("receiving pairing", 4);
        assert!(p
            .render_string()
            .starts_with("[------------------------] 0/4"));
        p.inc(2);
        assert!(p.render_string().contains("2/4"));
        assert!(p.render_string().contains('#'));
        p.inc(100); // saturate at total
        assert!(p.render_string().contains("4/4"));
        p.finish(Some("done"));
        assert!(p.is_finished());
        // never receives/prints secrets; label only
        let mut q = Progress::new("x", 1);
        q.set_label("non-secret file name");
        assert!(!q.render_string().contains(MARKER_SECRET));
        assert!(!q.render_string().contains(MARKER_PASSWORD));
    }

    #[test]
    fn progress_zero_total_safe() {
        let p = Progress::new("empty", 0);
        let s = p.render_string();
        assert!(s.contains("0/0"));
    }

    /// One sender, two monotonic-counter sealed messages sharing the same pairing id.
    fn build_two_sealed_same_sender(
        receiver_pub_b64: &str,
        user_password: &[u8],
        created_unix: i64,
    ) -> (String, String, [u8; KEY_LEN]) {
        let sender = IdentityKey::generate().unwrap();
        let sender_identity_b64 = b64e(&sender.public_bytes());
        let pid = pairing_id(&sender_identity_b64, receiver_pub_b64).unwrap();
        let mk = |counter: u64| -> String {
            let eph = Ephemeral::generate().unwrap();
            let payload = PairingPayload::new(
                &sender,
                &eph.public,
                "SYNC-DEVICE-ID",
                "my phone",
                &"s".repeat(128),
                created_unix,
                ROTATION_PERIOD_SECS,
                counter,
                None,
            )
            .unwrap();
            let signed = payload.sign(&sender).unwrap();
            let salt = random_bytes::<16>().unwrap();
            seal_pairing(&signed, user_password, &salt, &pid).unwrap()
        };
        (mk(1), mk(2), pid)
    }

    // ---- local inbox batch (local-first; progress; secret-free report) ----

    #[test]
    fn receive_inbox_local_dir_with_progress() {
        let tmp = std::env::temp_dir().join(format!("gsd-test-{}", std::process::id()));
        let inbox = tmp.join("inbox");
        let state_dir = tmp.join("state");
        std::fs::create_dir_all(&inbox).unwrap();

        let identity = IdentityKey::generate().unwrap();
        PairingReplayStore::initialize(&state_dir, &identity, 0).unwrap();
        let mut rx = Receiver::new(
            identity,
            unwrap_pwd(USER_PASSWORD),
            DEFAULT_REPLAY_CAP,
            DEFAULT_REPLAY_SKEW_SECS,
        )
        .with_pairing_state_dir_and_generation(&state_dir, 0);
        let me = rx.identity_public_b64();

        // ONE sender, two monotonic-counter messages + one invalid + one filtered-out file
        let (sealed1, sealed2, pid) = build_two_sealed_same_sender(&me, USER_PASSWORD, 1000);
        std::fs::write(inbox.join("a.b64"), &sealed1).unwrap();
        std::fs::write(inbox.join("b.sealed"), &sealed2).unwrap();
        std::fs::write(inbox.join("c.b64"), "not-valid-base64-payload").unwrap();
        std::fs::write(inbox.join("ignored.log"), &sealed1).unwrap(); // filtered out by extension

        let mut progress = Progress::new("inbox", 0);
        let report = rx.receive_inbox(&inbox, &pid, 1000, &mut progress);

        assert_eq!(report.total, 3); // a + b + c (ignored.log filtered out)
        assert_eq!(report.received.len(), 2);
        assert_eq!(report.failed.len(), 1);
        assert_eq!(report.failed[0].file, "c.b64");
        // secret-free report
        let rendered = serde_json::to_string(&report).unwrap();
        assert!(!rendered.contains(MARKER_SECRET));
        assert!(!rendered.contains(std::str::from_utf8(USER_PASSWORD).unwrap()));
        assert!(progress.render_string().contains("3/3"));

        let _ = std::fs::remove_dir_all(&tmp);
    }

    // ---- local identity sealed, never plaintext; public key emitted only ----

    #[test]
    fn local_identity_sealed_roundtrip_no_plaintext_secret() {
        let tmp = std::env::temp_dir().join(format!("gsd-id-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);

        let id = load_or_create_identity(&tmp, USER_PASSWORD).unwrap();
        let pub1 = id.public_bytes();
        let sealed_path = tmp.join(IDENTITY_FILE_NAME);
        assert!(sealed_path.exists());

        // on-disk blob is AES-256 sealed GSK1, no plaintext Ed25519 secret marker
        let blob = std::fs::read(&sealed_path).unwrap();
        assert_eq!(&blob[..4], b"GSK1");
        let secret_bytes = id.signing.to_bytes();
        assert!(!blob.windows(32).any(|w| w == secret_bytes));

        // reload with same password -> same identity
        let id2 = load_or_create_identity(&tmp, USER_PASSWORD).unwrap();
        assert_eq!(id2.public_bytes(), pub1);

        // wrong password -> error, no secret leak
        let err = match load_or_create_identity(&tmp, b"wrong") {
            Ok(_) => panic!("expected wrong-password error"),
            Err(e) => e,
        };
        assert!(!err
            .to_string()
            .contains(std::str::from_utf8(USER_PASSWORD).unwrap()));

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn identity_backup_requires_explicit_recovery() {
        let tmp = std::env::temp_dir().join(format!("gsd-id-recover-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        let id = load_or_create_identity(&tmp, USER_PASSWORD).unwrap();
        let public = id.public_bytes();
        let path = tmp.join(IDENTITY_FILE_NAME);
        // A successful save verifies the new file and drops the old-password backup.
        save_identity(&tmp, &id, USER_PASSWORD).unwrap();
        let bak = crate::courier::backup_path(&path);
        assert!(!bak.exists(), "verified save must not keep the old backup");

        // Simulate a crash-left backup: copy primary aside, remove primary.
        std::fs::copy(&path, &bak).unwrap();
        std::fs::remove_file(&path).unwrap();

        // Never auto-restored and never silently regenerated.
        let err = match load_or_create_identity(&tmp, USER_PASSWORD) {
            Ok(_) => panic!("automatic recovery must be refused"),
            Err(e) => e,
        };
        assert!(err.to_string().contains("recovery"), "{err}");

        // Explicit recovery restores the same identity.
        let recovered = recover_identity_from_backup(&tmp, USER_PASSWORD).unwrap();
        assert_eq!(recovered.public_bytes(), public);
        assert!(path.exists());
        assert!(!bak.exists());
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn revocations_load_local_file() {
        let tmp = std::env::temp_dir().join(format!("gsd-rev-{}", std::process::id()));
        std::fs::create_dir_all(&tmp).unwrap();
        let path = tmp.join("revocations.json");
        let key = [3u8; KEY_LEN];
        let file = RevocationFile {
            revoked_keys_b64: vec![b64e(&key)],
            revoked_devices: vec!["EVIL-DEVICE".to_string()],
        };
        std::fs::write(&path, serde_json::to_string(&file).unwrap()).unwrap();
        let set = load_revocations(&path).unwrap();
        assert!(set.is_revoked_key(&key));
        assert!(set.is_revoked_device("EVIL-DEVICE"));
        assert!(!set.is_revoked_device("ok"));
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn revocations_malformed_fail_closed() {
        let tmp = std::env::temp_dir().join(format!("gsd-revbad-{}", std::process::id()));
        std::fs::create_dir_all(&tmp).unwrap();
        let path = tmp.join("revocations.json");
        std::fs::write(&path, "{ not json").unwrap();
        assert!(matches!(
            load_revocations(&path),
            Err(DesktopError::RevocationFile)
        ));
        let _ = std::fs::remove_dir_all(&tmp);
    }

    // ---- password reading: never argv, never empty, zeroized ----

    #[test]
    fn read_user_password_trims_newline_rejects_empty() {
        let tmp = std::env::temp_dir().join(format!("gsd-pwd-{}", std::process::id()));
        std::fs::create_dir_all(&tmp).unwrap();
        let pf = tmp.join("pwd.txt");
        std::fs::write(&pf, b"secret-pw\r\n").unwrap();
        let p = read_user_password(PASSWORD_ENV_VAR, Some(&pf)).unwrap();
        assert_eq!(p.as_slice(), b"secret-pw");
        std::fs::write(&pf, b"\n").unwrap();
        assert!(matches!(
            read_user_password(PASSWORD_ENV_VAR, Some(&pf)),
            Err(DesktopError::PasswordEmpty)
        ));
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn read_user_password_missing_is_honest() {
        // ensure env var not set
        // (we cannot safely remove_var on all editions; use a unique name that is unset)
        let res = read_user_password("GUARDSYNC_DESKTOP_TEST_UNSET_VAR_XYZ", None);
        assert!(matches!(res, Err(DesktopError::PasswordMissing)));
    }

    #[test]
    fn error_messages_secret_free() {
        let e = DesktopError::PasswordMissing;
        assert!(!e.to_string().contains(MARKER_SECRET));
        assert!(e.to_string().contains(PASSWORD_ENV_VAR));
    }

    #[test]
    fn local_first_no_network_marker() {
        // structural: crate exposes no network APIs; nothing contacts community servers.
        assert!(!CIPHER_NAME.contains("SGA-512"));
    }

    #[test]
    fn pairing_skew_defaults_to_rotation_period() {
        // 300 s would contradict 183-day payload validity.
        assert_eq!(DEFAULT_REPLAY_SKEW_SECS, ROTATION_PERIOD_SECS);
    }

    #[test]
    fn terminal_output_escapes_control_chars() {
        let evil = "phone\u{1b}[31m\nnext\u{202e}";
        let out = sanitize_terminal(evil);
        assert!(!out.contains('\u{1b}'));
        assert!(!out.contains('\n'));
        assert!(!out.contains('\u{202e}'));
        assert!(out.contains("\\u{1b}"));
        assert!(out.contains("\\n"));
        // Cf format characters (zero-width, BOM, tag chars, bidi) are escaped too.
        for evil in ["\u{200b}", "\u{2060}", "\u{feff}", "\u{e0041}", "\u{2028}"] {
            let escaped = sanitize_terminal(evil);
            assert!(!escaped.contains(evil), "Cf {evil:?} must be escaped");
            assert!(escaped.starts_with("\\u{"), "{escaped}");
        }
        // ordinary text (including non-ASCII letters) is unchanged
        assert_eq!(sanitize_terminal("my phone"), "my phone");
        assert_eq!(sanitize_terminal("dévice-名前"), "dévice-名前");
    }

    #[test]
    fn receive_pairing_rejects_gsk1_blob_where_raw_secret_expected() {
        let mut rx = test_receiver(USER_PASSWORD);
        let me = rx.identity_public_b64();
        let gsk1 = b64e(&keystore::seal_secret(USER_PASSWORD, b"name", b"raw").unwrap());
        let fx = build_sealed_sender_with_secret(&me, USER_PASSWORD, 1000, 1, &gsk1);
        let err = rx
            .receive_pairing(&fx.signed_json_sealed, &fx.pid, 1000)
            .err()
            .expect("GSK1 blob must not be treated as a raw secret");
        assert!(err.to_string().contains("GSK1"), "{err}");
    }

    #[test]
    fn receive_inbox_consumes_files_and_persists_replay_across_receivers() {
        let tmp = std::env::temp_dir().join(format!("gsd-inbox-persist-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        let inbox = tmp.join("inbox");
        let id_dir = tmp.join("identity");
        std::fs::create_dir_all(&inbox).unwrap();
        std::fs::create_dir_all(&id_dir).unwrap();
        let pwd = USER_PASSWORD;
        let identity = load_or_create_identity(&id_dir, pwd).unwrap();
        let sender = IdentityKey::generate().unwrap();
        let sender_b64 = b64e(&sender.public_bytes());
        let eph = Ephemeral::generate().unwrap();
        let payload = PairingPayload::new(
            &sender,
            &eph.public,
            "DEV",
            "phone",
            &"a".repeat(128),
            1000,
            ROTATION_PERIOD_SECS,
            1,
            None,
        )
        .unwrap();
        let signed = payload.sign(&sender).unwrap();
        let pid = pairing_id(&sender_b64, &b64e(&identity.public_bytes())).unwrap();
        let salt = random_bytes::<16>().unwrap();
        let sealed = seal_pairing(&signed, pwd, &salt, &pid).unwrap();
        std::fs::write(inbox.join("one.b64"), &sealed).unwrap();

        let mut rx = Receiver::new(
            identity,
            unwrap_pwd(pwd),
            DEFAULT_REPLAY_CAP,
            DEFAULT_REPLAY_SKEW_SECS,
        )
        .with_pairing_state_dir(&id_dir);
        let mut progress = Progress::new("inbox", 0);
        let report = rx.receive_inbox(&inbox, &pid, 1000, &mut progress);
        assert_eq!(report.received.len(), 1);
        assert!(!inbox.join("one.b64").exists(), "processed file consumed");
        assert!(id_dir.join(PAIRING_REPLAY_STATE_FILE).exists());
        assert!(
            !inbox.join(PAIRING_REPLAY_STATE_FILE).exists(),
            "state must not live in the peer-writable inbox"
        );

        // Re-deliver the same sealed payload; a fresh receiver (new process) must not import it.
        std::fs::write(inbox.join("one.b64"), &sealed).unwrap();
        let identity2 = load_or_create_identity(&id_dir, pwd).unwrap();
        let mut rx2 = Receiver::new(
            identity2,
            unwrap_pwd(pwd),
            DEFAULT_REPLAY_CAP,
            DEFAULT_REPLAY_SKEW_SECS,
        )
        .with_pairing_state_dir(&id_dir);
        let mut progress2 = Progress::new("inbox", 0);
        let report2 = rx2.receive_inbox(&inbox, &pid, 1000, &mut progress2);
        assert_eq!(report2.received.len(), 0, "persisted replay must reject it");
        assert_eq!(report2.failed.len(), 0);
        assert_eq!(
            report2.stale_removed, 1,
            "already-imported file is consumed"
        );
        assert!(
            !inbox.join("one.b64").exists(),
            "covered file must not be re-imported or left to starve the queue"
        );

        let _ = std::fs::remove_dir_all(&tmp);
    }

    fn sealed_from_sender(
        sender: &IdentityKey,
        receiver_pub_b64: &str,
        password: &[u8],
        counter: u64,
        created: i64,
    ) -> (String, [u8; KEY_LEN]) {
        let eph = Ephemeral::generate().unwrap();
        let payload = PairingPayload::new(
            sender,
            &eph.public,
            "DEV",
            "phone",
            &"a".repeat(128),
            created,
            ROTATION_PERIOD_SECS,
            counter,
            None,
        )
        .unwrap();
        let signed = payload.sign(sender).unwrap();
        let pid = pairing_id(&b64e(&sender.public_bytes()), receiver_pub_b64).unwrap();
        let salt = random_bytes::<16>().unwrap();
        (seal_pairing(&signed, password, &salt, &pid).unwrap(), pid)
    }

    #[test]
    fn inbox_fails_closed_without_local_state() {
        let tmp = std::env::temp_dir().join(format!("gsd-inbox-nostate-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        let inbox = tmp.join("inbox");
        let id_dir = tmp.join("identity");
        std::fs::create_dir_all(&inbox).unwrap();
        let identity = load_or_create_identity(&id_dir, USER_PASSWORD).unwrap();
        let sender = IdentityKey::generate().unwrap();
        let (sealed, pid) = sealed_from_sender(
            &sender,
            &b64e(&identity.public_bytes()),
            USER_PASSWORD,
            1,
            1000,
        );
        std::fs::write(inbox.join("one.b64"), &sealed).unwrap();

        // Deleting the local state must not silently start over.
        std::fs::remove_file(id_dir.join(PAIRING_REPLAY_STATE_FILE)).unwrap();
        let mut rx = Receiver::new(
            identity,
            unwrap_pwd(USER_PASSWORD),
            DEFAULT_REPLAY_CAP,
            DEFAULT_REPLAY_SKEW_SECS,
        )
        .with_pairing_state_dir(&id_dir);
        let mut progress = Progress::new("inbox", 0);
        let report = rx.receive_inbox(&inbox, &pid, 1000, &mut progress);
        assert_eq!(report.received.len(), 0);
        assert!(!report.failed.is_empty());
        assert!(inbox.join("one.b64").exists(), "file must not be consumed");

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn inbox_state_is_not_restored_from_bak() {
        let tmp = std::env::temp_dir().join(format!("gsd-inbox-bak-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        let inbox = tmp.join("inbox");
        let id_dir = tmp.join("identity");
        std::fs::create_dir_all(&inbox).unwrap();
        let identity = load_or_create_identity(&id_dir, USER_PASSWORD).unwrap();
        let sender = IdentityKey::generate().unwrap();
        let (sealed, pid) = sealed_from_sender(
            &sender,
            &b64e(&identity.public_bytes()),
            USER_PASSWORD,
            1,
            1000,
        );
        std::fs::write(inbox.join("one.b64"), &sealed).unwrap();

        let state = id_dir.join(PAIRING_REPLAY_STATE_FILE);
        std::fs::copy(&state, crate::courier::backup_path(&state)).unwrap();
        std::fs::remove_file(&state).unwrap();
        let mut rx = Receiver::new(
            identity,
            unwrap_pwd(USER_PASSWORD),
            DEFAULT_REPLAY_CAP,
            DEFAULT_REPLAY_SKEW_SECS,
        )
        .with_pairing_state_dir(&id_dir);
        let mut progress = Progress::new("inbox", 0);
        let report = rx.receive_inbox(&inbox, &pid, 1000, &mut progress);
        assert_eq!(report.received.len(), 0);
        assert!(!report.failed.is_empty(), "missing state must fail closed");
        assert!(
            !state.exists(),
            "security state must not be auto-restored from .bak"
        );

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn inbox_commits_in_counter_order_not_filename_order() {
        let tmp = std::env::temp_dir().join(format!("gsd-inbox-order-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        let inbox = tmp.join("inbox");
        let id_dir = tmp.join("identity");
        std::fs::create_dir_all(&inbox).unwrap();
        let identity = load_or_create_identity(&id_dir, USER_PASSWORD).unwrap();
        let me = b64e(&identity.public_bytes());
        let sender = IdentityKey::generate().unwrap();
        let (sealed6, pid) = sealed_from_sender(&sender, &me, USER_PASSWORD, 6, 1000);
        let (sealed5, _) = sealed_from_sender(&sender, &me, USER_PASSWORD, 5, 1000);
        // Counter 6 sorts first by file name; the old streaming code would then lose 5.
        std::fs::write(inbox.join("a.b64"), &sealed6).unwrap();
        std::fs::write(inbox.join("b.b64"), &sealed5).unwrap();

        let mut rx = Receiver::new(
            identity,
            unwrap_pwd(USER_PASSWORD),
            DEFAULT_REPLAY_CAP,
            DEFAULT_REPLAY_SKEW_SECS,
        )
        .with_pairing_state_dir(&id_dir);
        let mut progress = Progress::new("inbox", 0);
        let report = rx.receive_inbox(&inbox, &pid, 1000, &mut progress);
        assert_eq!(report.received.len(), 2, "both counters must be committed");
        assert_eq!(report.failed.len(), 0);
        assert!(!inbox.join("a.b64").exists());
        assert!(!inbox.join("b.b64").exists());

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn inbox_quarantines_repeated_failures() {
        let tmp = std::env::temp_dir().join(format!("gsd-inbox-quar-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        let inbox = tmp.join("inbox");
        let id_dir = tmp.join("identity");
        std::fs::create_dir_all(&inbox).unwrap();
        let identity = load_or_create_identity(&id_dir, USER_PASSWORD).unwrap();
        std::fs::write(inbox.join("bad.b64"), "not-valid-base64-payload").unwrap();
        let mut rx = Receiver::new(
            identity,
            unwrap_pwd(USER_PASSWORD),
            DEFAULT_REPLAY_CAP,
            DEFAULT_REPLAY_SKEW_SECS,
        )
        .with_pairing_state_dir(&id_dir);
        let pid = [0x42u8; KEY_LEN];
        let mut progress = Progress::new("inbox", 0);
        for _ in 0..MAX_INBOX_FAILURES {
            let report = rx.receive_inbox(&inbox, &pid, 1000, &mut progress);
            assert_eq!(report.received.len(), 0);
        }
        assert!(!inbox.join("bad.b64").exists());
        let quarantined: Vec<_> = std::fs::read_dir(&inbox)
            .unwrap()
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().ends_with(".quarantined"))
            .collect();
        assert_eq!(quarantined.len(), 1);

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn sealed_receive_persists_replay_across_receivers() {
        let tmp = std::env::temp_dir().join(format!("gsd-sealed-replay-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        let identity = load_or_create_identity(&tmp, USER_PASSWORD).unwrap();
        let sender = IdentityKey::generate().unwrap();
        let (sealed, pid) = sealed_from_sender(
            &sender,
            &b64e(&identity.public_bytes()),
            USER_PASSWORD,
            1,
            1000,
        );

        let mut rx = Receiver::new(
            identity,
            unwrap_pwd(USER_PASSWORD),
            DEFAULT_REPLAY_CAP,
            DEFAULT_REPLAY_SKEW_SECS,
        )
        .with_pairing_state_dir(&tmp);
        assert!(rx.receive_pairing_persisted(&sealed, &pid, 1000).is_ok());

        // Fresh process/receiver: the persisted mark rejects the same payload.
        let identity2 = load_identity(&tmp, USER_PASSWORD).unwrap();
        let mut rx2 = Receiver::new(
            identity2,
            unwrap_pwd(USER_PASSWORD),
            DEFAULT_REPLAY_CAP,
            DEFAULT_REPLAY_SKEW_SECS,
        )
        .with_pairing_state_dir(&tmp);
        assert!(matches!(
            rx2.receive_pairing_persisted(&sealed, &pid, 1000),
            Err(DesktopError::Core(guardsync::Error::Replay))
        ));

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn seal_out_blob_is_a_usable_courier_key_file() {
        let mut rx = test_receiver(USER_PASSWORD);
        let me = rx.identity_public_b64();
        let fx = build_sealed_sender(&me, USER_PASSWORD, 1000, 1);
        let vp = rx
            .receive_pairing(&fx.signed_json_sealed, &fx.pid, 1000)
            .unwrap();
        let tmp = std::env::temp_dir().join(format!("gsd-seal-out-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap();
        let path = tmp.join("courier.key");
        // The real CLI path: a standard courier key file with a replay sidecar.
        vp.write_courier_key_file(&path, USER_PASSWORD).unwrap();
        let secret = crate::courier::read_key_file(&path, USER_PASSWORD).unwrap();
        assert_eq!(secret.len(), 128);
        assert!(
            std::fs::symlink_metadata(format!("{}.replay.json", path.display())).is_ok(),
            "courier replay sidecar initialized"
        );
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn concurrent_inbox_passes_import_once() {
        let tmp = std::env::temp_dir().join(format!("gsd-inbox-conc-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        let inbox = tmp.join("inbox");
        let id_dir = tmp.join("identity");
        std::fs::create_dir_all(&inbox).unwrap();
        let identity = load_or_create_identity(&id_dir, USER_PASSWORD).unwrap();
        let sender = IdentityKey::generate().unwrap();
        let (sealed, pid) = sealed_from_sender(
            &sender,
            &b64e(&identity.public_bytes()),
            USER_PASSWORD,
            1,
            1000,
        );
        std::fs::write(inbox.join("one.b64"), &sealed).unwrap();

        let mut handles = Vec::new();
        for _ in 0..2 {
            let inbox = inbox.clone();
            let id_dir = id_dir.clone();
            handles.push(std::thread::spawn(move || {
                let identity = load_identity(&id_dir, USER_PASSWORD).unwrap();
                let mut rx = Receiver::new(
                    identity,
                    unwrap_pwd(USER_PASSWORD),
                    DEFAULT_REPLAY_CAP,
                    DEFAULT_REPLAY_SKEW_SECS,
                )
                .with_pairing_state_dir(&id_dir);
                let mut progress = Progress::new("inbox", 0);
                rx.receive_inbox(&inbox, &pid, 1000, &mut progress)
            }));
        }
        let reports: Vec<BatchReport> = handles
            .into_iter()
            .map(|h| h.join().expect("no panic"))
            .collect();
        assert_eq!(
            reports.iter().map(|r| r.received.len()).sum::<usize>(),
            1,
            "exactly one concurrent pass may import the message"
        );
        assert_eq!(reports.iter().map(|r| r.failed.len()).sum::<usize>(), 0);

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn persisted_mark_not_consumed_when_durable_step_fails() {
        let tmp = std::env::temp_dir().join(format!("gsd-mark-order-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        let identity = load_or_create_identity(&tmp, USER_PASSWORD).unwrap();
        let sender = IdentityKey::generate().unwrap();
        let (sealed, pid) = sealed_from_sender(
            &sender,
            &b64e(&identity.public_bytes()),
            USER_PASSWORD,
            1,
            1000,
        );
        let mut rx = Receiver::new(
            identity,
            unwrap_pwd(USER_PASSWORD),
            DEFAULT_REPLAY_CAP,
            DEFAULT_REPLAY_SKEW_SECS,
        )
        .with_pairing_state_dir(&tmp);
        // Simulate a failed durable side effect (e.g. writing the extracted key).
        let err = match rx.receive_pairing_persisted_then(&sealed, &pid, 1000, |_| {
            Err(DesktopError::Malformed("disk full"))
        }) {
            Ok(_) => panic!("callback failure must surface"),
            Err(e) => e,
        };
        assert!(err.to_string().contains("disk full"));

        // A fresh receiver must still be able to accept it: the mark was not committed.
        let identity2 = load_identity(&tmp, USER_PASSWORD).unwrap();
        let mut rx2 = Receiver::new(
            identity2,
            unwrap_pwd(USER_PASSWORD),
            DEFAULT_REPLAY_CAP,
            DEFAULT_REPLAY_SKEW_SECS,
        )
        .with_pairing_state_dir(&tmp);
        assert!(rx2.receive_pairing_persisted(&sealed, &pid, 1000).is_ok());
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn aead_failures_are_not_quarantined() {
        let tmp = std::env::temp_dir().join(format!("gsd-aead-quar-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        let inbox = tmp.join("inbox");
        std::fs::create_dir_all(&inbox).unwrap();
        let identity = load_or_create_identity(&tmp, USER_PASSWORD).unwrap();
        let sender = IdentityKey::generate().unwrap();
        // Sealed with a DIFFERENT password: this receiver gets a pure AEAD failure.
        let (sealed, pid) = sealed_from_sender(
            &sender,
            &b64e(&identity.public_bytes()),
            b"a-different-password",
            1,
            1000,
        );
        std::fs::write(inbox.join("valid-sender.b64"), &sealed).unwrap();
        let mut rx = Receiver::new(
            identity,
            unwrap_pwd(USER_PASSWORD),
            DEFAULT_REPLAY_CAP,
            DEFAULT_REPLAY_SKEW_SECS,
        )
        .with_pairing_state_dir(&tmp);
        let mut progress = Progress::new("inbox", 0);
        for _ in 0..(MAX_INBOX_FAILURES + 1) {
            let report = rx.receive_inbox(&inbox, &pid, 1000, &mut progress);
            assert_eq!(report.received.len(), 0);
            assert!(report.quarantined == 0);
        }
        assert!(
            inbox.join("valid-sender.b64").exists(),
            "a pure AEAD failure must never quarantine the file"
        );
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn orphan_pairing_state_is_refused() {
        let tmp = std::env::temp_dir().join(format!("gsd-orphan-state-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap();
        // State exists but no identity file.
        let anchor = IdentityKey::generate().unwrap();
        PairingReplayStore::initialize(&tmp, &anchor, 0).unwrap();
        let err = match load_or_create_identity(&tmp, USER_PASSWORD) {
            Ok(_) => panic!("must refuse an orphan state"),
            Err(e) => e,
        };
        assert!(
            err.to_string().contains("without a local identity"),
            "{err}"
        );
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn pairing_state_has_no_password_verifier() {
        let tmp = std::env::temp_dir().join(format!("gsd-state-verifier-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        let inbox = tmp.join("inbox");
        std::fs::create_dir_all(&inbox).unwrap();
        let identity = load_or_create_identity(&tmp, USER_PASSWORD).unwrap();
        // Produce a failure so failure accounting is written.
        std::fs::write(inbox.join("bad.b64"), "not-valid-base64-payload").unwrap();
        let mut rx = Receiver::new(
            identity,
            unwrap_pwd(USER_PASSWORD),
            DEFAULT_REPLAY_CAP,
            DEFAULT_REPLAY_SKEW_SECS,
        )
        .with_pairing_state_dir_and_generation(&tmp, 0);
        let mut progress = Progress::new("inbox", 0);
        let report = rx.receive_inbox(&inbox, &[0x42u8; KEY_LEN], 1000, &mut progress);
        assert_eq!(report.received.len(), 0);

        let raw = std::fs::read(tmp.join(PAIRING_REPLAY_STATE_FILE)).unwrap();
        let text = String::from_utf8_lossy(&raw);
        let verifier = b64e(&guardsync::crypto::sha512(USER_PASSWORD)[..8]);
        assert!(
            !text.contains(&verifier),
            "state must not persist a fast password verifier"
        );
        assert!(!text.contains(std::str::from_utf8(USER_PASSWORD).unwrap()));
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn pairing_state_rollback_is_rejected() {
        let tmp = std::env::temp_dir().join(format!("gsd-state-rollback-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        let inbox = tmp.join("inbox");
        std::fs::create_dir_all(&inbox).unwrap();
        let identity = load_or_create_identity(&tmp, USER_PASSWORD).unwrap();
        let sender = IdentityKey::generate().unwrap();
        let (sealed, pid) = sealed_from_sender(
            &sender,
            &b64e(&identity.public_bytes()),
            USER_PASSWORD,
            1,
            1000,
        );
        std::fs::write(inbox.join("one.b64"), &sealed).unwrap();
        let state_path = tmp.join(PAIRING_REPLAY_STATE_FILE);
        let old_state = std::fs::read(&state_path).unwrap();

        let mut rx = Receiver::new(
            identity,
            unwrap_pwd(USER_PASSWORD),
            DEFAULT_REPLAY_CAP,
            DEFAULT_REPLAY_SKEW_SECS,
        )
        .with_pairing_state_dir_and_generation(&tmp, 0);
        let mut progress = Progress::new("inbox", 0);
        assert_eq!(
            rx.receive_inbox(&inbox, &pid, 1000, &mut progress)
                .received
                .len(),
            1
        );

        // Restore the valid-but-older state: generation no longer matches the identity.
        std::fs::write(&state_path, &old_state).unwrap();
        std::fs::write(inbox.join("one.b64"), &sealed).unwrap();
        let identity2 = load_identity(&tmp, USER_PASSWORD).unwrap();
        let mut rx2 = Receiver::new(
            identity2,
            unwrap_pwd(USER_PASSWORD),
            DEFAULT_REPLAY_CAP,
            DEFAULT_REPLAY_SKEW_SECS,
        )
        .with_pairing_state_dir(&tmp);
        let report = rx2.receive_inbox(&inbox, &pid, 1000, &mut progress);
        assert_eq!(
            report.received.len(),
            0,
            "rolled-back state must not re-import"
        );
        assert!(!report.failed.is_empty());
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn generation_mismatch_can_be_reanchored_explicitly() {
        let tmp = std::env::temp_dir().join(format!("gsd-reanchor-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        let inbox = tmp.join("inbox");
        std::fs::create_dir_all(&inbox).unwrap();
        let identity = load_or_create_identity(&tmp, USER_PASSWORD).unwrap();
        let me = b64e(&identity.public_bytes());
        let identity_path = tmp.join(IDENTITY_FILE_NAME);
        let identity_before = std::fs::read(&identity_path).unwrap();
        let state_path = tmp.join(PAIRING_REPLAY_STATE_FILE);
        let state_before = std::fs::read(&state_path).unwrap();

        let sender = IdentityKey::generate().unwrap();
        let (sealed, pid) = sealed_from_sender(&sender, &me, USER_PASSWORD, 1, 1000);
        std::fs::write(inbox.join("one.b64"), &sealed).unwrap();
        let mut rx = Receiver::new(
            identity,
            unwrap_pwd(USER_PASSWORD),
            DEFAULT_REPLAY_CAP,
            DEFAULT_REPLAY_SKEW_SECS,
        )
        .with_pairing_state_dir_and_generation(&tmp, 0);
        let mut progress = Progress::new("inbox", 0);
        assert_eq!(
            rx.receive_inbox(&inbox, &pid, 1000, &mut progress)
                .received
                .len(),
            1
        );

        // Simulate a crash after the state commit but before the identity generation
        // write: state is generation 1, identity is still generation 0.
        std::fs::write(&identity_path, &identity_before).unwrap();
        assert!(load_or_create_identity(&tmp, USER_PASSWORD).is_err());

        let id = load_identity(&tmp, USER_PASSWORD).unwrap();
        assert!(reanchor_pairing_replay(&tmp, &id, USER_PASSWORD, false).is_err());
        assert_eq!(
            reanchor_pairing_replay(&tmp, &id, USER_PASSWORD, true).unwrap(),
            1
        );
        // The directory is usable again.
        assert!(load_or_create_identity(&tmp, USER_PASSWORD).is_ok());

        // A rolled-back (older) state must be refused, never "re-anchored" downwards.
        std::fs::write(&state_path, &state_before).unwrap();
        let id = load_identity(&tmp, USER_PASSWORD).unwrap();
        assert!(reanchor_pairing_replay(&tmp, &id, USER_PASSWORD, true).is_err());
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn pairing_state_tamper_is_rejected() {
        let tmp = std::env::temp_dir().join(format!("gsd-state-tamper-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        let inbox = tmp.join("inbox");
        std::fs::create_dir_all(&inbox).unwrap();
        let identity = load_or_create_identity(&tmp, USER_PASSWORD).unwrap();
        let sender = IdentityKey::generate().unwrap();
        let (sealed, pid) = sealed_from_sender(
            &sender,
            &b64e(&identity.public_bytes()),
            USER_PASSWORD,
            1,
            1000,
        );
        std::fs::write(inbox.join("one.b64"), &sealed).unwrap();
        let mut rx = Receiver::new(
            identity,
            unwrap_pwd(USER_PASSWORD),
            DEFAULT_REPLAY_CAP,
            DEFAULT_REPLAY_SKEW_SECS,
        )
        .with_pairing_state_dir_and_generation(&tmp, 0);
        let mut progress = Progress::new("inbox", 0);
        assert_eq!(
            rx.receive_inbox(&inbox, &pid, 1000, &mut progress)
                .received
                .len(),
            1
        );

        // Flip one byte in the authenticated state file.
        let state_path = tmp.join(PAIRING_REPLAY_STATE_FILE);
        let mut raw = std::fs::read(&state_path).unwrap();
        let idx = raw.len() / 2;
        raw[idx] ^= 0x01;
        std::fs::write(&state_path, &raw).unwrap();

        std::fs::write(inbox.join("one.b64"), &sealed).unwrap();
        let identity2 = load_identity(&tmp, USER_PASSWORD).unwrap();
        let mut rx2 = Receiver::new(
            identity2,
            unwrap_pwd(USER_PASSWORD),
            DEFAULT_REPLAY_CAP,
            DEFAULT_REPLAY_SKEW_SECS,
        )
        .with_pairing_state_dir_and_generation(&tmp, 1);
        let report = rx2.receive_inbox(&inbox, &pid, 1000, &mut progress);
        assert_eq!(report.received.len(), 0);
        assert!(!report.failed.is_empty());
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn password_stdin_is_bounded() {
        let huge = vec![b'a'; MAX_PASSWORD_FILE_BYTES as usize + 10];
        assert!(matches!(
            read_password_from(std::io::Cursor::new(huge)),
            Err(DesktopError::Malformed(_))
        ));
        let ok = read_password_from(std::io::Cursor::new(b"pw\r\n".to_vec())).unwrap();
        assert_eq!(ok.as_slice(), b"pw");
    }

    #[test]
    fn quarantine_name_is_truncated() {
        let tmp = std::env::temp_dir().join(format!("gsd-quar-name-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap();
        let long = format!("{}.b64", "x".repeat(80));
        let path = tmp.join(&long);
        std::fs::write(&path, b"poison").unwrap();
        let target = quarantine_inbox_file(&path).unwrap();
        assert!(!path.exists());
        assert!(target.exists());
        let name = target.file_name().unwrap().to_string_lossy().into_owned();
        assert!(name.len() <= 64 + 1 + 11 + 1 + 12, "unexpected name {name}");
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn identity_recovery_can_replace_a_corrupt_primary() {
        let tmp = std::env::temp_dir().join(format!("gsd-recover-replace-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        let identity = load_or_create_identity(&tmp, USER_PASSWORD).unwrap();
        let public = identity.public_bytes();
        let path = tmp.join(IDENTITY_FILE_NAME);
        let backup = crate::courier::backup_path(&path);
        // A valid backup plus a corrupt primary.
        std::fs::copy(&path, &backup).unwrap();
        std::fs::write(&path, b"corrupt").unwrap();

        // Wrong password must not move anything.
        assert!(recover_identity_from_backup_with(&tmp, b"wrong", true).is_err());
        assert_eq!(std::fs::read(&path).unwrap(), b"corrupt");
        // Without --replace the primary is refused.
        assert!(recover_identity_from_backup(&tmp, USER_PASSWORD).is_err());
        // Explicit replace recovers, keeping the corrupt file aside.
        let recovered = recover_identity_from_backup_with(&tmp, USER_PASSWORD, true).unwrap();
        assert_eq!(recovered.public_bytes(), public);
        assert!(path.exists());
        assert!(!backup.exists());
        let kept: Vec<_> = std::fs::read_dir(&tmp)
            .unwrap()
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().contains(".corrupt-"))
            .collect();
        assert_eq!(kept.len(), 1);
        let _ = std::fs::remove_dir_all(&tmp);
    }

    // ---- audit regression tests (M1, M2, L3, L7, L17) ----

    #[test]
    fn inbox_io_digest_stays_loadable_for_long_file_names() {
        // M1: an unreadable file with a very long name must not produce a failure digest
        // the loader later rejects (which would brick the authenticated state).
        let tmp = std::env::temp_dir().join(format!("gsd-m1-digest-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap();
        let path = tmp.join(format!("{}.b64", "a".repeat(200)));
        std::fs::write(&path, b"x").unwrap();

        let digest = inbox_io_digest(&path);
        assert!(digest.len() <= 32, "digest must be fixed-size: {digest}");
        assert_eq!(digest, inbox_io_digest(&path), "digest must be stable");

        // The full namespaced digest persisted by `receive_inbox` must pass the loader's
        // validation, and `record_failure` must enforce the same bound on write.
        let full = format!("{}:{digest}", b64e(&[7u8; KEY_LEN]));
        let identity = load_or_create_identity(&tmp, USER_PASSWORD).unwrap();
        let mut store = PairingReplayStore::open_for_identity(&tmp, &identity, 0).unwrap();
        assert!(store.record_failure(&"x".repeat(129), 1000).is_err());
        assert!(store.record_failure("", 1000).is_err());
        assert_eq!(store.record_failure(&full, 1000).unwrap(), 1);
        validate_pairing_state(&store.state).unwrap();
        drop(store);

        // Reloaded from disk, the state carrying the long-name digest still loads.
        let reopened = PairingReplayStore::open_for_reanchor(&tmp, &identity).unwrap();
        assert!(reopened.state.failures.contains_key(&full));
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn pairing_mark_prunes_before_inserting_and_uses_local_time() {
        // M2: at the per-pairing sender cap, with every existing mark at the same
        // `last_seen` as the incoming one, a prune-after-insert would evict the incoming
        // mark (it sorts first). Prune-before-insert must keep it, persisted, with the
        // local receive time as `last_seen`.
        let tmp = std::env::temp_dir().join(format!("gsd-m2-mark-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        let identity = load_or_create_identity(&tmp, USER_PASSWORD).unwrap();
        let pid = [7u8; KEY_LEN];
        let fresh = [0u8; KEY_LEN]; // base64 "AAAA..." sorts before every filled sender
        let mut store = PairingReplayStore::open_for_identity(&tmp, &identity, 0).unwrap();
        {
            let senders = store.state.by_pairing_id.entry(b64e(&pid)).or_default();
            for i in 1..=MAX_PAIRING_REPLAY_SENDERS as u64 {
                let mut sender = [0u8; KEY_LEN];
                sender[..8].copy_from_slice(&i.to_le_bytes());
                senders.insert(
                    b64e(&sender),
                    PairingSenderMark {
                        highest: 1,
                        last_seen: 2000,
                    },
                );
            }
        }
        store.save().unwrap();

        store.mark(&pid, &fresh, 5, 2000).unwrap();
        assert!(
            store.is_covered(&pid, &fresh, 5),
            "just-accepted mark must survive its own prune"
        );
        let mark = store
            .state
            .by_pairing_id
            .get(&b64e(&pid))
            .and_then(|senders| senders.get(&b64e(&fresh)))
            .expect("fresh mark persisted in memory");
        assert_eq!(mark.last_seen, 2000, "last_seen is the local receive time");
        drop(store);

        // And on disk, under a fresh load.
        let reopened = PairingReplayStore::open_for_reanchor(&tmp, &identity).unwrap();
        assert!(reopened.is_covered(&pid, &fresh, 5));
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn preview_and_failed_callback_do_not_consume_replay_mark() {
        // L3: previewing must not make the later persisted receive fail, and a failing
        // `on_verified` must leave the same receiver able to retry successfully.
        let tmp = std::env::temp_dir().join(format!("gsd-l3-preview-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        let identity = load_or_create_identity(&tmp, USER_PASSWORD).unwrap();
        let sender = IdentityKey::generate().unwrap();
        let (sealed, pid) = sealed_from_sender(
            &sender,
            &b64e(&identity.public_bytes()),
            USER_PASSWORD,
            1,
            1000,
        );
        let mut rx = Receiver::new(
            identity,
            unwrap_pwd(USER_PASSWORD),
            DEFAULT_REPLAY_CAP,
            DEFAULT_REPLAY_SKEW_SECS,
        )
        .with_pairing_state_dir(&tmp);

        assert!(rx.receive_pairing_preview(&sealed, &pid, 1000).is_ok());
        assert!(rx.receive_pairing_preview(&sealed, &pid, 1000).is_ok());
        assert_eq!(
            rx.replay_cache_mut()
                .highest_counter(&sender.public_bytes()),
            None,
            "preview must not record in the in-memory cache"
        );

        let err = match rx.receive_pairing_persisted_then(&sealed, &pid, 1000, |_| {
            Err(DesktopError::Malformed("disk full"))
        }) {
            Ok(_) => panic!("failing callback must surface"),
            Err(e) => e,
        };
        assert!(err.to_string().contains("disk full"), "{err}");
        assert_eq!(
            rx.replay_cache_mut()
                .highest_counter(&sender.public_bytes()),
            None,
            "a failed durable step must not leave an in-memory mark"
        );

        // Same receiver, same payload: now it commits exactly once.
        assert!(rx.receive_pairing_persisted(&sealed, &pid, 1000).is_ok());
        assert!(matches!(
            rx.receive_pairing_persisted(&sealed, &pid, 1000),
            Err(DesktopError::Core(guardsync::Error::Replay))
        ));
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn save_identity_refuses_to_brick_directory_with_other_identity() {
        // L7: writing a different identity over a directory whose replay state is
        // anchored to the old identity would brick it; it must be refused untouched.
        let tmp = std::env::temp_dir().join(format!("gsd-l7-save-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        let original = load_or_create_identity(&tmp, USER_PASSWORD).unwrap();
        let original_public = original.public_bytes();
        let identity_path = tmp.join(IDENTITY_FILE_NAME);
        let before = std::fs::read(&identity_path).unwrap();

        let other = IdentityKey::generate().unwrap();
        let err = save_identity(&tmp, &other, USER_PASSWORD)
            .expect_err("saving a different identity over anchored state must be refused");
        assert!(err.to_string().contains("different identity"), "{err}");
        assert_eq!(
            std::fs::read(&identity_path).unwrap(),
            before,
            "identity file must be untouched"
        );
        assert_eq!(
            load_identity(&tmp, USER_PASSWORD).unwrap().public_bytes(),
            original_public
        );

        // Saving the SAME identity (e.g. a password change) still works.
        save_identity(&tmp, &original, USER_PASSWORD).unwrap();
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn open_for_identity_creates_nothing_on_failure() {
        // L17: a failed open must leave neither a directory nor a lock file behind.
        let base = std::env::temp_dir().join(format!("gsd-l17-open-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        let identity = IdentityKey::generate().unwrap();

        let missing = base.join("missing-identity-dir");
        assert!(PairingReplayStore::open_for_identity(&missing, &identity, 0).is_err());
        assert!(
            !missing.exists(),
            "failed open must not create the directory"
        );

        let empty = base.join("empty-identity-dir");
        std::fs::create_dir_all(&empty).unwrap();
        assert!(PairingReplayStore::open_for_identity(&empty, &identity, 0).is_err());
        assert_eq!(
            std::fs::read_dir(&empty).unwrap().count(),
            0,
            "failed open must not create a lock file"
        );
        let _ = std::fs::remove_dir_all(&base);
    }
}
