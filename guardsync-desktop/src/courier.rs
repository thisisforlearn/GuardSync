//! Courier envelopes: opaque, authenticated message files exchanged through a directory.
//!
//! A **courier directory** is a local drop folder (for example one synchronized by Syncthing).
//! The sender writes one envelope file per message; the receiver authenticates, prints and
//! deletes it. No networking code lives here: this crate only touches the local filesystem.
//!
//! ## Format
//! - Envelope file = `GSE1` magic + the `guardsync::crypto::encrypt` output
//!   (**AES-256-GCM-SIV**, AES-256, AEAD). The AAD is the fixed domain
//!   [`ENVELOPE_AAD`], so an envelope cannot be confused with another GuardSync payload.
//! - The encrypted body is a small JSON object carrying an authenticated sender id,
//!   a per-sender **monotonic counter**, a timestamp, a random message id and the message
//!   bytes (base64). Nothing outside the AEAD is trusted.
//! - The symmetric courier key is derived with **HKDF-SHA-512** from the 128-character
//!   pairing secret. The secret is stored only inside a `GSK1` AES-256 keystore blob
//!   ([`write_key_file`]); it is never written in plaintext and never printed.
//!
//! ## Replay protection
//! The receiver persists the highest accepted counter per sender next to the key file and
//! seeds a [`guardsync::replay::ReplayCache`] from it. Counters are authenticated inside the
//! AEAD, so a replayed or reordered envelope is rejected even across process restarts.
//! Envelopes are deleted only after they were authenticated, replay-checked and printed.

use std::collections::BTreeMap;
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use guardsync::crypto::{self, b64d, b64e, Key};
use guardsync::keystore;
use guardsync::replay::ReplayCache;
use zeroize::{Zeroize, Zeroizing};

use crate::{now_unix, DesktopError, Result, KEY_LEN};

/// AAD/KDF context for the courier key file (`GSK1` blob holding the 128-char secret).
pub const COURIER_KEY_AAD: &[u8] = b"guardsync-desktop-courier-key";
/// AAD/KDF context for the sealed pairing secret embedded in a pairing payload.
pub const PAIRING_SECRET_AAD: &[u8] = b"guardsync-desktop-pairing-secret";
/// Fixed AEAD associated data for courier envelopes (domain separation).
pub const ENVELOPE_AAD: &[u8] = b"guardsync-desktop-courier-envelope-v1";
/// Envelope file extension (lowercase; matching is case-insensitive).
pub const ENVELOPE_EXT: &str = "gsenv";
/// Envelope magic bytes (outside the AEAD; only a filter, never trusted for content).
pub const ENVELOPE_MAGIC: &[u8; 4] = b"GSE1";
/// Authenticated envelope body version.
pub const ENVELOPE_VERSION: u8 = 1;
/// Maximum accepted message size (bytes) when sending or receiving.
pub const MAX_MESSAGE_BYTES: usize = 8 * 1024 * 1024;
/// Maximum accepted envelope file size (base64 + JSON overhead included).
pub const MAX_ENVELOPE_BYTES: usize = 16 * 1024 * 1024;
/// Default clock-skew allowance for courier receive (30 days; envelopes may sit in a queue).
pub const DEFAULT_COURIER_SKEW_SECS: i64 = 30 * 24 * 60 * 60;
/// Default bounded replay-cache capacity.
pub const DEFAULT_COURIER_REPLAY_CAP: usize = 4096;
/// Sidecar suffix for the sender counter state.
const SEND_STATE_SUFFIX: &str = ".state.json";
/// Sidecar suffix for the receiver replay state.
const REPLAY_STATE_SUFFIX: &str = ".replay.json";
/// Sidecar suffix for the advisory lock.
const LOCK_SUFFIX: &str = ".lock";
/// Suffix of the crash-recovery backup left next to a replaced file (Windows backup dance).
const BACKUP_SUFFIX: &str = ".bak";
/// Maximum number of distinct senders kept in the persisted courier replay state.
pub const MAX_REPLAY_SENDERS: usize = 4096;
/// Maximum size of a courier key file / send state / replay state (DoS cap).
pub const MAX_KEY_FILE_BYTES: u64 = 64 * 1024;
/// Replay state can legitimately grow with senders; capped before deserialization.
pub const MAX_REPLAY_STATE_BYTES: u64 = 16 * 1024 * 1024;
/// Maximum size of a send-state sidecar.
pub const MAX_SEND_STATE_BYTES: u64 = 64 * 1024;
/// Maximum size of a file copied into a retained `.bak` (identity/key files are tiny).
pub const MAX_BACKUP_BYTES: u64 = 64 * 1024 * 1024;
/// Maximum envelopes processed per receive pass (mtime rotation keeps the rest for later).
pub const MAX_RECEIVE_FILES_PER_PASS: usize = 256;
/// Maximum envelope bytes read per receive pass.
pub const MAX_RECEIVE_BYTES_PER_PASS: u64 = 64 * 1024 * 1024;
/// Authentication failures before an envelope is quarantined (renamed `.quarantined`).
pub const MAX_ENVELOPE_FAILURES: u32 = 3;
/// AAD for the authenticated courier replay-state envelope.
const REPLAY_STATE_AAD: &[u8] = b"guardsync-desktop-replay-state-v1";

/// Decode a base64url (no padding) 32-byte value (identity key, sender id, message id).
pub fn parse_b64_32(s: &str) -> Result<[u8; 32]> {
    let v = b64d(s.trim())?;
    if v.len() != 32 {
        return Err(DesktopError::Malformed(
            "expected a 32-byte base64url value",
        ));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&v);
    Ok(out)
}

/// Lowercase hex encoding (file names only; never used for secrets).
fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(DIGITS[(b >> 4) as usize] as char);
        out.push(DIGITS[(b & 0x0f) as usize] as char);
    }
    out
}

/// Append a fixed suffix to a path (`key.gsk` + `.state.json`).
fn sidecar(path: &Path, suffix: &str) -> PathBuf {
    let mut s = path.as_os_str().to_os_string();
    s.push(suffix);
    PathBuf::from(s)
}

/// Backup path used by the crash-safe replace dance (`<path>.bak`, same directory).
pub fn backup_path(path: &Path) -> PathBuf {
    let mut s = path.as_os_str().to_os_string();
    s.push(BACKUP_SUFFIX);
    PathBuf::from(s)
}

/// Atomically write `data` to `path` (temp file in the same directory + crash-safe replace).
///
/// On Unix the temporary file is created with mode `0600`. On Windows the file inherits the
/// ACL of its directory (the user profile / data dir), which is the normal per-user default.
/// No partial file is ever visible under the final name.
///
/// **Windows replace:** `rename` cannot overwrite an existing destination, and the old
/// remove-then-rename lost the file on a crash in between. Instead the old file is renamed to
/// `<path>.bak`, the new file is renamed into place, and the backup is removed. A crash leaves
/// either the old file in place or a recoverable `.bak` (see [`read_recovering`]). The data
/// file is `fsync`ed before the rename; on Unix the parent directory is synced afterwards.
pub fn atomic_write(path: &Path, data: &[u8]) -> Result<()> {
    atomic_write_inner(path, data, false)
}

/// Like [`atomic_write`] but keeps the previous file as `<path>.bak` (used for the local
/// identity, so a damaged replacement cannot destroy the only copy).
pub fn atomic_write_with_backup(path: &Path, data: &[u8]) -> Result<()> {
    atomic_write_inner(path, data, true)
}

/// RAII temporary file: removed on drop unless it was renamed into place.
struct TempGuard<'a> {
    path: &'a Path,
    armed: bool,
}

impl Drop for TempGuard<'_> {
    fn drop(&mut self) {
        if self.armed {
            let _ = fs::remove_file(self.path);
        }
    }
}

fn atomic_write_inner(path: &Path, data: &[u8], keep_backup: bool) -> Result<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;
    path.file_name()
        .ok_or(DesktopError::Malformed("path has no file name"))?;
    // Short fixed stem + random suffix: never embeds the (possibly very long) destination
    // name, so the temp path cannot exceed path limits.
    let suffix = b64e(&crypto::random_bytes::<8>()?);
    let tmp = parent.join(format!(".gs-tmp-{suffix}"));
    // Any error path after creation removes the temp file. The guard is armed only once
    // *this* call has created the file, so a failed `create_new` (e.g. a suffix collision
    // with a live temp file) can never delete someone else's temp file.
    let mut temp = TempGuard {
        path: &tmp,
        armed: false,
    };
    {
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts.open(&tmp)?;
        temp.armed = true;
        file.write_all(data)?;
        file.sync_all()?;
    }

    let bak = backup_path(path);
    #[cfg(windows)]
    {
        // Recover a previous crash first: primary missing but backup present.
        if fs::symlink_metadata(path).is_err() && fs::symlink_metadata(&bak).is_ok() {
            fs::rename(&bak, path)?;
        }
        if fs::symlink_metadata(path).is_ok() {
            // Drop a stale backup, then move the current file aside.
            if fs::symlink_metadata(&bak).is_ok() {
                fs::remove_file(&bak)?;
            }
            fs::rename(path, &bak)?;
        }
        if let Err(e) = fs::rename(&tmp, path) {
            // Roll the old file back so the destination is never lost.
            let _ = fs::rename(&bak, path);
            return Err(DesktopError::Io(e));
        }
        // Renamed into place: the guard must not delete the destination.
        temp.armed = false;
    }
    #[cfg(not(windows))]
    {
        if keep_backup && fs::symlink_metadata(path).is_ok() {
            if fs::symlink_metadata(&bak).is_ok() {
                fs::remove_file(&bak)?;
            }
            // Read through a no-follow handle (never copy a symlink target), then write the
            // backup with 0600 instead of `fs::copy` following the link.
            let previous = Zeroizing::new(read_file_capped(path, MAX_BACKUP_BYTES)?);
            let mut opts = fs::OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            let mut backup = opts.open(&bak)?;
            backup.write_all(&previous)?;
            backup.sync_all()?;
        }
        fs::rename(&tmp, path)?;
        temp.armed = false;
        // Best-effort durability of the directory entry.
        if let Ok(dir) = fs::File::open(parent) {
            let _ = dir.sync_all();
        }
    }

    #[cfg(windows)]
    if !keep_backup {
        let _ = fs::remove_file(&bak);
    }
    Ok(())
}

/// Open a regular file without following a final symlink/reparse point.
///
/// Unix uses `O_NOFOLLOW`; Windows rejects reparse points both before opening and from the
/// opened handle's attributes. The size/type checks are done on the **handle** (`fstat`),
/// closing the check-then-open TOCTOU window.
pub fn open_regular_file(path: &Path) -> Result<fs::File> {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
        let pre = fs::symlink_metadata(path)?;
        if pre.file_type().is_symlink() || pre.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
        {
            return Err(DesktopError::Malformed(
                "refusing to read a symlink/reparse point",
            ));
        }
        // Windows has no O_NONBLOCK for files: reject non-regular entries before opening
        // so a pipe-like path cannot block the open.
        if !pre.file_type().is_file() {
            return Err(DesktopError::Malformed("not a regular file"));
        }
    }
    let mut opts = fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // O_NONBLOCK prevents a FIFO at this path from blocking forever; it has no effect
        // on regular-file reads, so it does not need to be cleared after fstat.
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = opts.open(path)?;
    let meta = file.metadata()?; // fstat on the opened handle
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
        if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(DesktopError::Malformed(
                "refusing to read a symlink/reparse point",
            ));
        }
    }
    if !meta.is_file() {
        return Err(DesktopError::Malformed("not a regular file"));
    }
    Ok(file)
}

/// Read at most `max` bytes from a regular file using the opened handle (no TOCTOU), with a
/// hard `Read::take` cap in addition to the handle's metadata length.
pub fn read_file_capped(path: &Path, max: u64) -> Result<Vec<u8>> {
    let file = open_regular_file(path)?;
    let len = file.metadata()?.len();
    if len > max {
        return Err(DesktopError::Malformed("file exceeds size limit"));
    }
    let mut buf = Vec::with_capacity(len as usize);
    file.take(max.saturating_add(1)).read_to_end(&mut buf)?;
    if buf.len() as u64 > max {
        return Err(DesktopError::Malformed("file exceeds size limit"));
    }
    Ok(buf)
}

/// Read `path`, recovering from a crash-interrupted replace: if the primary file is missing
/// but its `.bak` exists, the backup is read (and restored to the primary path).
pub fn read_recovering(path: &Path, max: u64) -> Result<Vec<u8>> {
    match read_file_capped(path, max) {
        Ok(data) => Ok(data),
        Err(DesktopError::Io(ref e)) if e.kind() == std::io::ErrorKind::NotFound => {
            let bak = backup_path(path);
            let data = read_file_capped(&bak, max)?;
            // Best effort restore; the data is valid either way.
            let _ = fs::rename(&bak, path);
            Ok(data)
        }
        Err(e) => Err(e),
    }
}

/// Cross-process advisory lock on a lock file.
///
/// Uses the **OS advisory lock on an open handle** (released automatically when the process
/// exits), so a crash can never leave a permanently held lock and there is no stale-PID
/// removal race. The lock file is intentionally **never unlinked**: removing it while
/// another process waits on the same inode would let a third process lock a fresh file at
/// the same path (split-brain). The owning PID is written inside the lock only for
/// diagnostics; the OS lock is authoritative.
pub struct FileLock {
    file: fs::File,
    path: PathBuf,
}

/// Open a lock file read/write without following a final symlink/reparse point.
///
/// `create_new` creates it exclusively; otherwise it must already exist. The type check is
/// done on the opened handle.
fn open_nofollow_rw(path: &Path, create_new: bool) -> Result<fs::File> {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
        if let Ok(pre) = fs::symlink_metadata(path) {
            if pre.file_type().is_symlink()
                || pre.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
            {
                return Err(DesktopError::Malformed(
                    "refusing to use a symlink/reparse point as a lock file",
                ));
            }
        }
    }
    let mut opts = fs::OpenOptions::new();
    opts.read(true).write(true);
    if create_new {
        opts.create_new(true);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    let file = opts.open(path)?;
    let meta = file.metadata()?;
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
        if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(DesktopError::Malformed(
                "refusing to use a reparse point as a lock file",
            ));
        }
    }
    if !meta.is_file() {
        return Err(DesktopError::Malformed("lock path is not a regular file"));
    }
    Ok(file)
}

impl FileLock {
    /// Acquire an exclusive lock, waiting up to 60 seconds.
    ///
    /// The holder may legitimately be running a slow Argon2id pass, so the timeout must be
    /// generous; the OS releases the lock automatically if the holder dies. The lock file is
    /// opened without following symlinks and the diagnostic PID is written **only when this
    /// process created the file** (an existing file is never truncated).
    pub fn acquire(path: &Path) -> Result<Self> {
        let deadline = Instant::now() + Duration::from_secs(60);
        let (file, created) = match open_nofollow_rw(path, true) {
            Ok(file) => (file, true),
            Err(DesktopError::Io(e)) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                (open_nofollow_rw(path, false)?, false)
            }
            Err(e) => return Err(e),
        };
        loop {
            match file.try_lock() {
                Ok(()) => {
                    // Diagnostics only, and only for a file we just created: never modify
                    // (truncate) a pre-existing path that could be someone else's file.
                    if created {
                        let _ = file.set_len(0);
                        let mut handle = &file;
                        let _ = writeln!(handle, "{}", std::process::id());
                        let _ = file.sync_all();
                    }
                    return Ok(FileLock {
                        file,
                        path: path.to_path_buf(),
                    });
                }
                Err(std::fs::TryLockError::WouldBlock) => {
                    if Instant::now() >= deadline {
                        return Err(DesktopError::Malformed(
                            "courier state is locked by another process",
                        ));
                    }
                    std::thread::sleep(Duration::from_millis(50));
                }
                Err(std::fs::TryLockError::Error(e)) => return Err(DesktopError::Io(e)),
            }
        }
    }

    /// Path of the lock file (diagnostics/tests).
    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for FileLock {
    fn drop(&mut self) {
        // Release only; never unlink (see the type docs). The OS also releases on exit.
        let _ = self.file.unlock();
    }
}

/// Seal the courier secret into a `GSK1` AES-256 keystore blob.
pub fn seal_key_file(password: &[u8], secret: &[u8]) -> Result<Vec<u8>> {
    if secret.is_empty() {
        return Err(DesktopError::Malformed("empty courier secret"));
    }
    Ok(keystore::seal_secret(password, COURIER_KEY_AAD, secret)?)
}

/// Open a courier key file (`GSK1` blob) with the user password. Zeroized on drop.
pub fn open_key_file(password: &[u8], blob: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    Ok(keystore::open_secret(password, COURIER_KEY_AAD, blob)?)
}

/// Read + open a courier key file (size-capped, crash-recovery aware). The returned secret is
/// zeroized on drop.
pub fn read_key_file(path: &Path, password: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    let blob = read_recovering(path, MAX_KEY_FILE_BYTES)?;
    open_key_file(password, &blob)
}

/// Result of writing a courier key file.
#[derive(Debug, Default)]
pub struct KeyWriteOutcome {
    /// A replay sidecar that belonged to a different key and was moved aside after the
    /// explicit `reset_replay` request (the path it was moved to).
    pub moved_replay_state: Option<PathBuf>,
}

/// Seal `secret` with `password` and atomically write it to `path` (never plaintext).
///
/// See [`write_key_file_with_options`]; this is the non-resetting form.
pub fn write_key_file(path: &Path, password: &[u8], secret: &[u8]) -> Result<()> {
    write_key_file_with_options(path, password, secret, false).map(|_| ())
}

/// Seal `secret` with `password`, write the key file, and initialize/validate its replay
/// sidecar.
///
/// The sidecar is created (empty, `create_new` under the lock) when absent. If it exists but
/// belongs to a **different** key (key reuse at the same path), this refuses by default
/// instead of leaving a sidecar that can never authenticate the new key. With `reset_replay`
/// (only for an emptied queue) the old sidecar is moved aside and replaced; its path is
/// returned. The parent directory is created before the lock is taken.
pub fn write_key_file_with_options(
    path: &Path,
    password: &[u8],
    secret: &[u8],
    reset_replay: bool,
) -> Result<KeyWriteOutcome> {
    let blob = seal_key_file(password, secret)?;
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent)?;
    }
    let _lock = FileLock::acquire(&sidecar(path, LOCK_SUFFIX))?;
    let replay_path = sidecar(path, REPLAY_STATE_SUFFIX);
    let (_, new_key_id) = replay_state_key(secret)?;
    let mut outcome = KeyWriteOutcome::default();

    // Inspect (and possibly move) the sidecar BEFORE touching the key file, so a mismatch
    // never leaves a new key next to an old replay state.
    let existing = match fs::symlink_metadata(&replay_path) {
        Ok(_) => {
            let raw = read_file_capped(&replay_path, MAX_REPLAY_STATE_BYTES)?;
            Some(
                serde_json::from_slice::<ReplayStateFile>(&raw).map_err(|_| {
                    DesktopError::Malformed(
                        "existing replay state is malformed; refusing to overwrite it",
                    )
                })?,
            )
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => return Err(DesktopError::Io(e)),
    };
    if let Some(existing) = &existing {
        if existing.key_id != new_key_id {
            if !reset_replay {
                return Err(DesktopError::Malformed(
                    "existing replay state belongs to a different key; empty the queue and \
                     pass --reset-replay to replace it (the key file was left unchanged)",
                ));
            }
            let suffix = b64e(&crypto::random_bytes::<8>()?);
            let mut aside = replay_path.as_os_str().to_os_string();
            aside.push(format!(".old-{suffix}"));
            let aside = PathBuf::from(aside);
            fs::rename(&replay_path, &aside)?;
            outcome.moved_replay_state = Some(aside);
        }
    }

    if let Err(e) = atomic_write(path, &blob) {
        // Restore the moved sidecar if the key write failed.
        if let Some(aside) = &outcome.moved_replay_state {
            let _ = fs::rename(aside, &replay_path);
        }
        return Err(e);
    }
    if outcome.moved_replay_state.is_some() || existing.is_none() {
        if let Err(e) = create_replay_state(&replay_path, secret) {
            let hint = outcome
                .moved_replay_state
                .as_ref()
                .map(|p| format!("; previous replay state kept at {}", p.display()))
                .unwrap_or_default();
            return Err(DesktopError::Io(std::io::Error::other(format!(
                "could not create replay state: {e}{hint}"
            ))));
        }
    }
    Ok(outcome)
}

/// Create a fresh authenticated replay sidecar (exclusive create; never clobbers).
fn create_replay_state(path: &Path, secret: &[u8]) -> Result<()> {
    let raw = Zeroizing::new(seal_replay_state(secret, &ReplayState::default())?);
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(path)?;
    f.write_all(&raw)?;
    f.sync_all()?;
    Ok(())
}

/// Derive the 256-bit courier key from the pairing secret with HKDF-SHA-512.
pub fn derive_courier_key(secret: &[u8]) -> Result<Key> {
    if secret.is_empty() {
        return Err(DesktopError::Malformed("empty courier secret"));
    }
    let mut material = crypto::hkdf_expand(
        secret,
        b"guardsync-desktop-courier-salt",
        b"guardsync-desktop-courier-key-v1",
        KEY_LEN,
    )?;
    let key = Key::from_slice(&material)?;
    keystore::zeroize_buf(&mut material);
    Ok(key)
}

/// Authenticated envelope body (inside the AEAD; never trusted before decryption).
#[derive(serde::Serialize, serde::Deserialize)]
struct EnvelopeBody {
    v: u8,
    sender: String,
    counter: u64,
    created: i64,
    id: String,
    /// Base64 plaintext: zeroized on drop (including partial serde results).
    message: Zeroizing<String>,
}

/// A successfully authenticated envelope.
pub struct Envelope {
    /// Authenticated sender id (32 bytes).
    pub sender: [u8; 32],
    /// Per-sender monotonic counter (authenticated).
    pub counter: u64,
    /// Sender timestamp in unix seconds (authenticated; checked for skew by the receiver).
    pub created_unix: i64,
    /// Random unique message id (32 bytes, authenticated).
    pub id: [u8; 32],
    /// Plaintext message (zeroized on drop).
    pub message: Zeroizing<Vec<u8>>,
}

/// Encrypt one envelope for `sender`/`counter`. Returns `GSE1` + AEAD envelope.
pub fn seal_envelope(
    key: &Key,
    sender: &[u8; 32],
    counter: u64,
    created_unix: i64,
    message: &[u8],
) -> Result<Vec<u8>> {
    if message.len() > MAX_MESSAGE_BYTES {
        return Err(DesktopError::Malformed("message too large"));
    }
    // u64::MAX is reserved by ReplayCache (no valid next counter); never emit it.
    if counter == u64::MAX {
        return Err(DesktopError::Malformed("counter exhausted"));
    }
    let id = crypto::random_bytes::<32>()?;
    let mut body = EnvelopeBody {
        v: ENVELOPE_VERSION,
        sender: b64e(sender),
        counter,
        created: created_unix,
        id: b64e(&id),
        message: Zeroizing::new(b64e(message)),
    };
    // The body carries the base64 plaintext: serialize, then scrub it on every path.
    let serialized = serde_json::to_vec(&body);
    body.message.zeroize();
    // The plaintext JSON is zeroized on drop (success or error).
    let json = Zeroizing::new(serialized.map_err(|_| DesktopError::Serde)?);
    let encrypted = crypto::encrypt(key, &json, ENVELOPE_AAD)?;
    let mut out = Vec::with_capacity(ENVELOPE_MAGIC.len() + encrypted.len());
    out.extend_from_slice(ENVELOPE_MAGIC);
    out.extend_from_slice(&encrypted);
    Ok(out)
}

/// Authenticate + decrypt one envelope. Malformed input returns an error, never a panic.
pub fn open_envelope(key: &Key, bytes: &[u8]) -> Result<Envelope> {
    if bytes.len() > MAX_ENVELOPE_BYTES {
        return Err(DesktopError::Malformed("envelope too large"));
    }
    if bytes.len() < ENVELOPE_MAGIC.len() + 1 + crypto::NONCE_LEN + 16 {
        return Err(DesktopError::Malformed("envelope too short"));
    }
    if &bytes[..ENVELOPE_MAGIC.len()] != ENVELOPE_MAGIC {
        return Err(DesktopError::Malformed("not a courier envelope"));
    }
    // Decrypted plaintext JSON: zeroized on drop.
    let json = Zeroizing::new(crypto::decrypt(
        key,
        &bytes[ENVELOPE_MAGIC.len()..],
        ENVELOPE_AAD,
    )?);
    let parsed: core::result::Result<EnvelopeBody, _> = serde_json::from_slice(&json);
    // `message` is a Zeroizing field: every early return below still scrubs it.
    let body = parsed.map_err(|_| DesktopError::Malformed("envelope body is malformed"))?;
    if body.v != ENVELOPE_VERSION {
        return Err(DesktopError::Malformed("unsupported envelope version"));
    }
    let sender = parse_b64_32(&body.sender)?;
    let id = parse_b64_32(&body.id)?;
    if body.counter == u64::MAX {
        return Err(DesktopError::Malformed("invalid envelope counter"));
    }
    let message = Zeroizing::new(b64d(&body.message)?);
    if message.len() > MAX_MESSAGE_BYTES {
        return Err(DesktopError::Malformed("message too large"));
    }
    Ok(Envelope {
        sender,
        counter: body.counter,
        created_unix: body.created,
        id,
        message,
    })
}

/// Sender state persisted next to the key file (sender id + monotonic counter).
#[derive(serde::Serialize, serde::Deserialize)]
struct SendState {
    sender_b64: String,
    counter: u64,
}

fn load_send_state(key_path: &Path) -> Result<SendState> {
    let path = sidecar(key_path, SEND_STATE_SUFFIX);
    // Security state (the send counter must never be rolled back): primary only, no .bak.
    match read_file_capped(&path, MAX_SEND_STATE_BYTES) {
        Ok(raw) => {
            let state: SendState = serde_json::from_slice(&raw)
                .map_err(|_| DesktopError::Malformed("send state is malformed"))?;
            parse_b64_32(&state.sender_b64)?;
            if state.counter == u64::MAX {
                return Err(DesktopError::Malformed("send counter exhausted"));
            }
            Ok(state)
        }
        Err(DesktopError::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => {
            let sender = crypto::random_bytes::<32>()?;
            let state = SendState {
                sender_b64: b64e(&sender),
                counter: 0,
            };
            save_send_state(key_path, &state)?;
            Ok(state)
        }
        Err(e) => Err(e),
    }
}

fn save_send_state(key_path: &Path, state: &SendState) -> Result<()> {
    let raw = serde_json::to_vec(state).map_err(|_| DesktopError::Serde)?;
    atomic_write(&sidecar(key_path, SEND_STATE_SUFFIX), &raw)
}

/// Receiver replay state persisted next to the key file (stored authenticated).
#[derive(Default, serde::Serialize, serde::Deserialize)]
struct ReplayState {
    #[serde(default)]
    highest: BTreeMap<String, u64>,
    /// Local receive time of the last accepted message per sender (unix seconds; never
    /// the sender-controlled timestamp); used only for pruning.
    #[serde(default)]
    last_seen: BTreeMap<String, i64>,
    /// Authentication failures per envelope content digest (quarantine after N).
    #[serde(default)]
    failures: BTreeMap<String, u32>,
}

/// On-disk wrapper: the replay state is AEAD-sealed under a key derived from the courier
/// secret, so editing the JSON cannot reset or forge replay marks.
///
/// **Rollback limitation:** the AEAD proves authenticity, not freshness. Restoring an older
/// *valid* copy of this sidecar (and the matching key file) can reprint old messages. There
/// is no trusted monotonic anchor available to a local-only file. Mitigations: keep the key
/// directory out of sync/backup/version-control systems, do not copy `.replay.json` around,
/// and delete the sidecar together with the key when retiring one.
#[derive(serde::Serialize, serde::Deserialize)]
struct ReplayStateFile {
    version: u8,
    /// Identifier derived from the courier secret (binds the state to this key file).
    key_id: String,
    sealed: String,
}

const REPLAY_STATE_FILE_VERSION: u8 = 1;

/// Derive the replay-state sealing key from the courier secret; returns (key, non-secret id).
fn replay_state_key(secret: &[u8]) -> Result<(Key, String)> {
    let mut material = crypto::hkdf_expand(
        secret,
        b"guardsync-desktop-replay-state",
        b"replay-state-key-v1",
        KEY_LEN,
    )?;
    let key = Key::from_slice(&material)?;
    keystore::zeroize_buf(&mut material);
    let id = b64e(&key.as_bytes()[..16]);
    Ok((key, id))
}

fn replay_state_aad(key_id: &str) -> Vec<u8> {
    let mut aad = Vec::with_capacity(REPLAY_STATE_AAD.len() + key_id.len());
    aad.extend_from_slice(REPLAY_STATE_AAD);
    aad.extend_from_slice(key_id.as_bytes());
    aad
}

fn load_replay_state(key_path: &Path, secret: &[u8]) -> Result<ReplayState> {
    let path = sidecar(key_path, REPLAY_STATE_SUFFIX);
    // Security state: never auto-restore a `.bak` (a rollback would reopen replay).
    let raw = match read_file_capped(&path, MAX_REPLAY_STATE_BYTES) {
        Ok(raw) => raw,
        Err(DesktopError::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => {
            return Ok(ReplayState::default());
        }
        Err(e) => return Err(e),
    };
    let file: ReplayStateFile = serde_json::from_slice(&raw)
        .map_err(|_| DesktopError::Malformed("replay state is malformed or unauthenticated"))?;
    if file.version != REPLAY_STATE_FILE_VERSION {
        return Err(DesktopError::Malformed("replay state version unsupported"));
    }
    let (key, key_id) = replay_state_key(secret)?;
    if !crypto::ct_eq(file.key_id.as_bytes(), key_id.as_bytes()) {
        return Err(DesktopError::Malformed(
            "replay state does not belong to this key file",
        ));
    }
    let sealed = b64d(&file.sealed)?;
    let json = Zeroizing::new(crypto::decrypt(&key, &sealed, &replay_state_aad(&key_id))?);
    let mut state: ReplayState = serde_json::from_slice(&json)
        .map_err(|_| DesktopError::Malformed("replay state is malformed"))?;
    for (sender, highest) in &state.highest {
        parse_b64_32(sender)?;
        if *highest == u64::MAX {
            return Err(DesktopError::Malformed("replay state is malformed"));
        }
    }
    // Unknown age (older format): keep conservatively instead of pruning at once.
    for sender in state.highest.keys() {
        state.last_seen.entry(sender.clone()).or_insert(i64::MAX);
    }
    state.last_seen.retain(|s, _| state.highest.contains_key(s));
    Ok(state)
}

fn seal_replay_state(secret: &[u8], state: &ReplayState) -> Result<Vec<u8>> {
    let (key, key_id) = replay_state_key(secret)?;
    let json = Zeroizing::new(serde_json::to_vec(state).map_err(|_| DesktopError::Serde)?);
    let sealed = crypto::encrypt(&key, &json, &replay_state_aad(&key_id))?;
    let file = ReplayStateFile {
        version: REPLAY_STATE_FILE_VERSION,
        key_id,
        sealed: b64e(&sealed),
    };
    serde_json::to_vec(&file).map_err(|_| DesktopError::Serde)
}

fn save_replay_state(key_path: &Path, secret: &[u8], state: &ReplayState) -> Result<()> {
    let raw = Zeroizing::new(seal_replay_state(secret, state)?);
    atomic_write(&sidecar(key_path, REPLAY_STATE_SUFFIX), &raw)
}

/// Bound persisted replay state (unbounded senders are a disk/memory DoS).
///
/// Entries whose last accepted timestamp is older than the receive skew window can no
/// longer be replayed successfully anyway (the `ReplayCache` rejects their timestamps), so
/// they are pruned first. If the cap is still exceeded, the oldest entries are dropped and
/// the residual replay risk for those idle senders is accepted (documented tradeoff).
fn prune_replay_state(state: &mut ReplayState, now: i64, skew_secs: i64) {
    let skew = skew_secs.max(0);
    let ReplayState {
        highest, last_seen, ..
    } = state;
    highest.retain(|sender, _| match last_seen.get(sender) {
        Some(&seen) if seen != i64::MAX => now.saturating_sub(seen) <= skew,
        _ => true,
    });
    last_seen.retain(|sender, _| highest.contains_key(sender));
    if highest.len() > MAX_REPLAY_SENDERS {
        let mut entries: Vec<(String, i64)> = highest
            .keys()
            .map(|sender| (sender.clone(), *last_seen.get(sender).unwrap_or(&0)))
            .collect();
        entries.sort_by_key(|(_, seen)| *seen);
        let excess = highest.len() - MAX_REPLAY_SENDERS;
        for (sender, _) in entries.into_iter().take(excess) {
            highest.remove(&sender);
            last_seen.remove(&sender);
        }
    }
    bound_replay_failures(state);
}

/// Bound only the failure-accounting map (keep the entries closest to quarantine).
///
/// Used for the final save of a receive pass: by then every accepted mark has already
/// pruned *before* inserting and saved itself, so pruning the high-water marks again
/// here could evict a mark accepted in this same pass.
fn bound_replay_failures(state: &mut ReplayState) {
    if state.failures.len() > MAX_REPLAY_SENDERS {
        let mut entries: Vec<(String, u32)> = state
            .failures
            .iter()
            .map(|(digest, count)| (digest.clone(), *count))
            .collect();
        entries.sort_by_key(|(_, count)| std::cmp::Reverse(*count));
        state.failures = entries.into_iter().take(MAX_REPLAY_SENDERS).collect();
    }
}

/// Record an accepted envelope's high-water mark.
///
/// Prunes **before** inserting, so the just-accepted entry can never be evicted by the
/// prune that follows its insertion (which would make the same envelope acceptable
/// again on the next pass). Retention uses the local receive time (`now_unix`), never
/// the sender-controlled envelope timestamp.
fn record_accepted_sender(
    state: &mut ReplayState,
    sender_b64: &str,
    counter: u64,
    now_unix: i64,
    skew_secs: i64,
) {
    prune_replay_state(state, now_unix, skew_secs);
    state.highest.insert(sender_b64.to_string(), counter);
    state.last_seen.insert(sender_b64.to_string(), now_unix);
}

/// Restore the persisted per-sender counters into a fresh [`ReplayCache`].
///
/// The counter high-water mark is seeded directly; failure to restore is fail-closed (an
/// error, never a reset).
fn seed_replay_cache(cache: &mut ReplayCache, state: &ReplayState, now: i64) -> Result<()> {
    for (sender_b64, highest) in &state.highest {
        let sender = parse_b64_32(sender_b64)?;
        cache
            .seed_high_water(&sender, *highest, now)
            .map_err(|_| DesktopError::Malformed("persisted replay state cannot be restored"))?;
    }
    Ok(())
}

/// Outcome of a successful send.
pub struct SendOutcome {
    /// Envelope file that was written.
    pub path: PathBuf,
    /// Authenticated counter used for this envelope.
    pub counter: u64,
}

/// Seal `message` and atomically write a random-named envelope into `dir`.
///
/// The sender counter is persisted **before** the envelope is written, under an advisory lock,
/// so a crash can skip a counter but can never reuse one.
pub fn send_message(
    dir: &Path,
    key_path: &Path,
    password: &[u8],
    message: &[u8],
) -> Result<SendOutcome> {
    if message.len() > MAX_MESSAGE_BYTES {
        return Err(DesktopError::Malformed("message too large"));
    }
    let secret = read_key_file(key_path, password)?;
    let key = derive_courier_key(&secret)?;
    fs::create_dir_all(dir)?;
    let _lock = FileLock::acquire(&sidecar(key_path, LOCK_SUFFIX))?;
    let mut state = load_send_state(key_path)?;
    let next = state
        .counter
        .checked_add(1)
        .ok_or(DesktopError::Malformed("counter exhausted"))?;
    // u64::MAX is reserved (no valid next counter): reject BEFORE persisting it.
    if next == u64::MAX {
        return Err(DesktopError::Malformed("counter exhausted"));
    }
    state.counter = next;
    save_send_state(key_path, &state)?;
    let sender = parse_b64_32(&state.sender_b64)?;
    let bytes = seal_envelope(&key, &sender, next, now_unix(), message)?;
    let name = format!(
        "gs-{}.{}",
        hex(&crypto::random_bytes::<16>()?),
        ENVELOPE_EXT
    );
    let path = dir.join(name);
    atomic_write(&path, &bytes)?;
    Ok(SendOutcome {
        path,
        counter: next,
    })
}

/// One failed envelope (file name + secret-free error text).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FailedEnvelope {
    /// File name (non-secret).
    pub file: String,
    /// Secret-free error description.
    pub error: String,
}

/// Secret-free result of a receive pass.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ReceiveReport {
    /// Envelopes authenticated, replay-checked and printed.
    pub received: usize,
    /// Envelopes that failed (wrong key, tampered, replayed, malformed, io).
    pub failed: usize,
    /// Envelopes kept because `--keep` was requested.
    pub kept: usize,
    /// Envelopes deleted after successful receive.
    pub deleted: usize,
    /// Envelopes deferred to a later pass (per-pass file/byte/ordering-buffer caps).
    pub skipped: usize,
    /// Envelopes moved aside after repeated failures.
    pub quarantined: usize,
    /// Per-file failures (secret-free).
    pub failures: Vec<FailedEnvelope>,
}

/// Whether a directory entry is a regular envelope file (never follows symlinks).
fn is_envelope_entry(entry: &fs::DirEntry) -> bool {
    let path = entry.path();
    let is_envelope = path
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| e.eq_ignore_ascii_case(ENVELOPE_EXT))
        .unwrap_or(false);
    // `file_type()` does not follow symlinks: a symlinked envelope is skipped.
    let regular = entry.file_type().map(|t| t.is_file()).unwrap_or(false);
    is_envelope && regular
}

/// List envelope files in `dir` (sorted; non-recursive).
///
/// Uses the directory entry's file type (never follows symlinks) and skips unreadable
/// entries instead of failing the whole scan.
pub fn list_envelopes(dir: &Path) -> Result<Vec<PathBuf>> {
    let mut out = Vec::new();
    for entry in fs::read_dir(dir)? {
        let entry = match entry {
            Ok(entry) => entry,
            Err(_) => continue,
        };
        if is_envelope_entry(&entry) {
            out.push(entry.path());
        }
    }
    out.sort();
    Ok(out)
}

/// Bounded selection of the oldest `limit` envelopes by mtime; returns them sorted plus the
/// total number of envelopes seen. Memory stays O(limit) regardless of queue size.
fn select_oldest_envelopes(
    dir: &Path,
    limit: usize,
) -> Result<(Vec<(std::time::SystemTime, PathBuf)>, usize)> {
    use std::collections::BinaryHeap;
    let mut selected: BinaryHeap<(std::time::SystemTime, PathBuf)> = BinaryHeap::new();
    let mut total = 0usize;
    for entry in fs::read_dir(dir)? {
        let entry = match entry {
            Ok(entry) => entry,
            Err(_) => continue,
        };
        if !is_envelope_entry(&entry) {
            continue;
        }
        total += 1;
        let item = (
            entry
                .metadata()
                .and_then(|m| m.modified())
                .unwrap_or(std::time::UNIX_EPOCH),
            entry.path(),
        );
        if selected.len() < limit {
            selected.push(item);
        } else if selected.peek().map(|max| item.0 < max.0).unwrap_or(true) {
            selected.pop();
            selected.push(item);
        }
    }
    let mut out = selected.into_vec();
    out.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    Ok((out, total))
}

/// Maximum total plaintext buffered during one receive pass (ordering by counter needs it).
const MAX_RECEIVE_BUFFER: usize = 64 * 1024 * 1024;

fn sanitized_file_name(path: &Path) -> String {
    crate::sanitize_terminal(
        &path
            .file_name()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_else(|| "<unknown>".to_string()),
    )
}

/// Non-secret digest identifying an envelope's content for failure accounting.
fn content_digest(bytes: &[u8]) -> String {
    b64e(&guardsync::crypto::sha512(bytes)[..16])
}

/// Increment the failure count for a namespaced digest; returns the new count.
fn note_envelope_failure(state: &mut ReplayState, digest: &str) -> u32 {
    let count = state.failures.entry(digest.to_string()).or_insert(0);
    *count = count.saturating_add(1);
    *count
}

/// Move a repeatedly failing envelope out of the queue (extension no longer matches).
///
/// The name is truncated to stay under path limits; a `quarantine/` subdirectory is the
/// fallback when the in-place rename fails.
fn quarantine(path: &Path) -> Result<PathBuf> {
    let suffix = b64e(&crypto::random_bytes::<4>()?);
    let name: String = path
        .file_name()
        .map(|s| s.to_string_lossy().chars().take(64).collect())
        .unwrap_or_else(|| "envelope".to_string());
    let target = path.with_file_name(format!("{name}.{suffix}.quarantined"));
    match fs::rename(path, &target) {
        Ok(()) => Ok(target),
        Err(first) => {
            let parent = path.parent().unwrap_or_else(|| Path::new("."));
            let qdir = parent.join("quarantine");
            fs::create_dir_all(&qdir)?;
            let target = qdir.join(format!("{name}.{suffix}.quarantined"));
            fs::rename(path, &target).map_err(|_| DesktopError::Io(first))?;
            Ok(target)
        }
    }
}

/// Receive envelopes from `dir`.
///
/// Plaintext is written to `out` **only after** AEAD authentication and replay acceptance.
/// Successfully received envelopes are deleted unless `keep` is set. One bad envelope never
/// aborts the pass: failures are reported secret-free and quarantined after
/// [`MAX_ENVELOPE_FAILURES`]. At most [`MAX_RECEIVE_FILES_PER_PASS`] /
/// [`MAX_RECEIVE_BYTES_PER_PASS`] are read per pass, oldest mtime first, so a cap can never
/// starve the queue forever. Envelopes are authenticated first and then committed per sender
/// in ascending counter order (a random file name must never make a valid message look
/// stale). Replay state is persisted before plaintext is printed.
///
/// `raw` writes message bytes verbatim; otherwise control characters are escaped.
///
/// Replay state is authenticated but **not rollback-proof** (see [`ReplayStateFile`]): keep
/// the key directory out of sync/backup systems.
#[allow(clippy::too_many_arguments)]
pub fn receive_envelopes<W: Write>(
    dir: &Path,
    key_path: &Path,
    password: &[u8],
    keep: bool,
    now_unix: i64,
    skew_secs: i64,
    raw: bool,
    out: &mut W,
) -> Result<ReceiveReport> {
    let secret = read_key_file(key_path, password)?;
    let key = derive_courier_key(&secret)?;
    // Failure accounting is namespaced by the key id: a different key file starts fresh.
    let (_, key_id) = replay_state_key(&secret)?;
    let _lock = FileLock::acquire(&sidecar(key_path, LOCK_SUFFIX))?;
    let state_path = sidecar(key_path, REPLAY_STATE_SUFFIX);
    let state_present = fs::symlink_metadata(&state_path).is_ok();
    // Bounded selection: memory stays O(MAX_RECEIVE_FILES_PER_PASS) even for a huge queue.
    let (rotated, total_files) = select_oldest_envelopes(dir, MAX_RECEIVE_FILES_PER_PASS)?;
    // Fail closed: a missing sidecar with pending envelopes means the replay high-water
    // marks vanished (deleted/corrupted/copied key without state) - accepting would reopen
    // replay for every queued envelope. Normal first use creates the sidecar in
    // `write_key_file`.
    if !state_present && total_files > 0 {
        return Err(DesktopError::Malformed(
            "replay state is missing while envelopes are pending; refusing to receive \
             (restore the .replay.json sidecar or discard the queue)",
        ));
    }
    let mut state = load_replay_state(key_path, &secret)?;
    prune_replay_state(&mut state, now_unix, skew_secs);

    let mut report = ReceiveReport {
        skipped: total_files.saturating_sub(rotated.len()),
        ..ReceiveReport::default()
    };
    // (path, display name, envelope, content digest)
    let mut pending: Vec<(PathBuf, String, Envelope, String)> = Vec::new();
    let mut buffered = 0usize;
    let mut bytes_read = 0u64;
    let mut state_dirty = false;

    for (_, path) in rotated {
        if bytes_read >= MAX_RECEIVE_BYTES_PER_PASS {
            report.skipped += 1;
            continue;
        }
        let file = sanitized_file_name(&path);
        let bytes = match read_file_capped(&path, MAX_ENVELOPE_BYTES as u64) {
            Ok(b) => b,
            Err(e) => {
                report.failed += 1;
                report.failures.push(FailedEnvelope {
                    file: file.clone(),
                    error: e.to_string(),
                });
                // Count unreadable files too so they cannot occupy the window forever.
                // Hash the name to a fixed-size digest: a raw file name is unbounded.
                let digest = format!("{key_id}:io:{}", content_digest(file.as_bytes()));
                let count = note_envelope_failure(&mut state, &digest);
                if count >= MAX_ENVELOPE_FAILURES && quarantine(&path).is_ok() {
                    report.quarantined += 1;
                }
                state_dirty = true;
                continue;
            }
        };
        bytes_read = bytes_read.saturating_add(bytes.len() as u64);
        let digest = format!("{key_id}:{}", content_digest(&bytes));
        match open_envelope(&key, &bytes) {
            Ok(envelope) => {
                if buffered.saturating_add(envelope.message.len()) > MAX_RECEIVE_BUFFER {
                    // Never abort a valid queue: leave it (and the rest) for the next pass.
                    report.skipped += 1;
                    continue;
                }
                buffered += envelope.message.len();
                pending.push((path, file, envelope, digest));
            }
            Err(e) => {
                // A pure AEAD failure can mean the WRONG KEY is in use: count it under
                // this key id, but never destroy the file by quarantining it.
                let pure_aead = matches!(e, DesktopError::Core(guardsync::Error::Auth));
                report.failed += 1;
                report.failures.push(FailedEnvelope {
                    file,
                    error: e.to_string(),
                });
                let count = note_envelope_failure(&mut state, &digest);
                if !pure_aead && count >= MAX_ENVELOPE_FAILURES && quarantine(&path).is_ok() {
                    report.quarantined += 1;
                }
                state_dirty = true;
            }
        }
    }

    // Counter order per sender: replay acceptance must not depend on random file names.
    pending.sort_by(|a, b| {
        a.2.sender
            .cmp(&b.2.sender)
            .then_with(|| a.2.counter.cmp(&b.2.counter))
    });

    let mut cache = ReplayCache::new(DEFAULT_COURIER_REPLAY_CAP, skew_secs);
    seed_replay_cache(&mut cache, &state, now_unix)?;
    for (path, file, envelope, digest) in pending {
        if let Err(e) = cache.check_and_record(
            &envelope.id,
            &envelope.sender,
            envelope.counter,
            envelope.created_unix,
            now_unix,
        ) {
            report.failed += 1;
            report.failures.push(FailedEnvelope {
                file,
                error: e.to_string(),
            });
            let count = note_envelope_failure(&mut state, &digest);
            if count >= MAX_ENVELOPE_FAILURES && quarantine(&path).is_ok() {
                report.quarantined += 1;
            }
            state_dirty = true;
            continue;
        }
        // Persist the high-water mark BEFORE printing, so a crash can lose a message but
        // can never make it replayable.
        let sender_b64 = b64e(&envelope.sender);
        // Prune BEFORE inserting (inside the helper) so the just-accepted mark can never
        // be evicted by the prune that follows, and retention uses the local receive
        // time, not the sender-controlled timestamp.
        record_accepted_sender(
            &mut state,
            &sender_b64,
            envelope.counter,
            now_unix,
            skew_secs,
        );
        state.failures.remove(&digest);
        state_dirty = true;
        if let Err(e) = save_replay_state(key_path, &secret, &state) {
            report.failed += 1;
            report.failures.push(FailedEnvelope {
                file,
                error: e.to_string(),
            });
            continue;
        }
        state_dirty = false;
        let wrote = if raw {
            out.write_all(&envelope.message)
                .and_then(|_| out.write_all(b"\n"))
        } else {
            let escaped = crate::sanitize_terminal(&String::from_utf8_lossy(&envelope.message));
            out.write_all(escaped.as_bytes())
                .and_then(|_| out.write_all(b"\n"))
        };
        if wrote.is_err() {
            report.failed += 1;
            report.failures.push(FailedEnvelope {
                file,
                error: "stdout write failed".to_string(),
            });
            continue;
        }
        // Do not delete an envelope whose plaintext was not fully flushed to the consumer.
        if let Err(e) = out.flush() {
            report.failed += 1;
            report.failures.push(FailedEnvelope {
                file,
                error: format!("stdout flush failed: {e}"),
            });
            continue;
        }
        report.received += 1;
        if keep {
            report.kept += 1;
        } else {
            match fs::remove_file(&path) {
                Ok(()) => report.deleted += 1,
                Err(e) => {
                    report.failed += 1;
                    report.failures.push(FailedEnvelope {
                        file,
                        error: DesktopError::Io(e).to_string(),
                    });
                }
            }
        }
    }
    if state_dirty {
        // Bound only the failure map here: accepted marks already pruned before
        // inserting (and saved) above, so a full prune now could evict a mark accepted
        // in this pass. The high-water bounds are re-established before the next insert.
        bound_replay_failures(&mut state);
        save_replay_state(key_path, &secret, &state)?;
    }
    Ok(report)
}

/// Queue status (non-secret): envelope count and oldest/newest age.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct QueueStatus {
    /// Number of envelope files.
    pub count: usize,
    /// Oldest envelope (by modification time), if any.
    pub oldest: Option<PathBuf>,
    /// Age of the oldest envelope in seconds.
    pub oldest_age_secs: Option<u64>,
    /// Newest envelope (by modification time), if any.
    pub newest: Option<PathBuf>,
    /// Age of the newest envelope in seconds.
    pub newest_age_secs: Option<u64>,
}

/// Scan a courier directory for queue count and envelope ages (mtime based).
pub fn queue_status(dir: &Path) -> Result<QueueStatus> {
    let files = list_envelopes(dir)?;
    let now = std::time::SystemTime::now();
    let mut status = QueueStatus {
        count: files.len(),
        ..QueueStatus::default()
    };
    for path in files {
        // Skip entries that vanished/became unreadable: status must not abort on one bad file.
        let modified = match fs::symlink_metadata(&path).and_then(|m| m.modified()) {
            Ok(modified) => modified,
            Err(_) => continue,
        };
        let age = now
            .duration_since(modified)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let replace_oldest = status.oldest_age_secs.map(|a| age > a).unwrap_or(true);
        if replace_oldest {
            status.oldest_age_secs = Some(age);
            status.oldest = Some(path.clone());
        }
        let replace_newest = status.newest_age_secs.map(|a| age < a).unwrap_or(true);
        if replace_newest {
            status.newest_age_secs = Some(age);
            status.newest = Some(path);
        }
    }
    Ok(status)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sender(i: u64) -> String {
        let mut s = [0u8; 32];
        s[..8].copy_from_slice(&i.to_le_bytes());
        b64e(&s)
    }

    #[test]
    fn oldest_envelope_selection_is_bounded() {
        let dir = std::env::temp_dir().join(format!("gsd-select-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let count = MAX_RECEIVE_FILES_PER_PASS + 20;
        for i in 0..count {
            fs::write(dir.join(format!("e-{i:04}.gsenv")), b"x").unwrap();
        }
        let (selected, total) = select_oldest_envelopes(&dir, MAX_RECEIVE_FILES_PER_PASS).unwrap();
        assert_eq!(total, count);
        assert_eq!(selected.len(), MAX_RECEIVE_FILES_PER_PASS);
        let unique: std::collections::HashSet<_> =
            selected.iter().map(|(_, path)| path.clone()).collect();
        assert_eq!(unique.len(), selected.len());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn replay_state_prunes_by_age_then_bound() {
        let mut state = ReplayState::default();
        for i in 0..(MAX_REPLAY_SENDERS as u64 + 10) {
            let s = sender(i);
            state.highest.insert(s.clone(), i + 1);
            state.last_seen.insert(s, i as i64);
        }
        // now = 2000, skew 30: only senders seen in [1970, 2000] survive the age prune.
        prune_replay_state(&mut state, 2000, 30);
        assert!(state.highest.len() < MAX_REPLAY_SENDERS);
        assert!(state
            .highest
            .keys()
            .all(|s| { state.last_seen.get(s).copied().unwrap_or(i64::MIN) >= 2000 - 30 }));

        // With a huge skew nothing is old, so the hard sender cap applies.
        let mut state = ReplayState::default();
        for i in 0..(MAX_REPLAY_SENDERS as u64 + 10) {
            let s = sender(i);
            state.highest.insert(s.clone(), i + 1);
            state.last_seen.insert(s, i as i64);
        }
        prune_replay_state(&mut state, 0, i64::MAX);
        assert_eq!(state.highest.len(), MAX_REPLAY_SENDERS);
        // The oldest senders were dropped, the newest kept.
        assert!(state
            .highest
            .contains_key(&sender(MAX_REPLAY_SENDERS as u64 + 9)));
        assert!(!state.highest.contains_key(&sender(0)));
    }

    // ---- audit regression tests (M2, L9, L10) ----

    #[test]
    fn accepted_sender_survives_its_own_prune() {
        // M2: at the sender cap with every mark at the same `last_seen` as the incoming
        // one, a prune-after-insert would evict the incoming mark (its key sorts first).
        // `record_accepted_sender` prunes before inserting and stamps the local
        // receive time, never a sender-controlled timestamp.
        let mut state = ReplayState::default();
        for i in 1..=MAX_REPLAY_SENDERS as u64 {
            let s = sender(i);
            state.highest.insert(s.clone(), 1);
            state.last_seen.insert(s, 2000);
        }
        let fresh = b64e(&[0u8; 32]);
        record_accepted_sender(&mut state, &fresh, 5, 2000, 30);
        assert_eq!(state.highest.get(&fresh), Some(&5));
        assert_eq!(state.last_seen.get(&fresh), Some(&2000));

        // A later acceptance re-stamps with that call's local time.
        record_accepted_sender(&mut state, &fresh, 6, 2500, 30);
        assert_eq!(state.highest.get(&fresh), Some(&6));
        assert_eq!(state.last_seen.get(&fresh), Some(&2500));
    }

    #[test]
    fn atomic_write_handles_long_destination_names_without_leaks() {
        // L9: the temp name must not embed the destination name, and no temp file may
        // be left behind on success.
        let dir = std::env::temp_dir().join(format!("gsd-l9-long-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        // Aim the full destination path just under the classic 260-char limit: with the
        // old embedded-name temp pattern the temp path would exceed it.
        let name_len = 240usize.saturating_sub(dir.as_os_str().len() + 1);
        assert!(name_len >= 50, "temp dir too long for this test: {dir:?}");
        let dest = dir.join("a".repeat(name_len));
        atomic_write(&dest, b"payload").unwrap();
        assert_eq!(fs::read(&dest).unwrap(), b"payload");
        let leftovers: Vec<_> = fs::read_dir(&dir)
            .unwrap()
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().starts_with(".gs-tmp-"))
            .collect();
        assert!(leftovers.is_empty(), "temp files leaked: {leftovers:?}");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn atomic_write_removes_temp_on_error() {
        // L9: a failing replace must clean up its temp file (the RAII guard), even on
        // the error paths that return early via `?`.
        let dir = std::env::temp_dir().join(format!("gsd-l9-err-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        // Destination is an existing directory (with a directory at its `.bak` path, so
        // the Windows replace dance fails early): the write must fail and clean up.
        let dest = dir.join("dest");
        fs::create_dir(&dest).unwrap();
        fs::create_dir(backup_path(&dest)).unwrap();
        assert!(atomic_write(&dest, b"x").is_err());
        let leftovers: Vec<_> = fs::read_dir(&dir)
            .unwrap()
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().starts_with(".gs-tmp-"))
            .collect();
        assert!(leftovers.is_empty(), "temp files leaked: {leftovers:?}");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn open_regular_file_rejects_non_regular_entries() {
        // L10: a directory (and, on Unix, a FIFO opened with O_NONBLOCK) must be
        // rejected from the opened handle's metadata instead of blocking or reading.
        let dir = std::env::temp_dir().join(format!("gsd-l10-open-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        assert!(matches!(
            open_regular_file(&dir),
            Err(DesktopError::Malformed(_))
        ));
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn open_regular_file_rejects_fifo_without_blocking() {
        let dir = std::env::temp_dir().join(format!("gsd-l10-fifo-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let fifo = dir.join("pipe");
        let status = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .unwrap();
        assert!(status.success());
        // With O_NONBLOCK the open returns immediately; fstat then rejects the FIFO.
        assert!(matches!(
            open_regular_file(&fifo),
            Err(DesktopError::Malformed(_))
        ));
        let _ = fs::remove_dir_all(&dir);
    }
}
