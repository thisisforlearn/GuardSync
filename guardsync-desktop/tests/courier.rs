//! Integration tests for the courier envelope flow.
//!
//! These use the library API directly (no process spawning, no secrets in argv):
//! roundtrip, replay rejection, tamper rejection, wrong key, malformed files and status.

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use guardsync_desktop::courier::{
    atomic_write_with_backup, list_envelopes, queue_status, read_key_file, read_recovering,
    receive_envelopes, send_message, write_key_file, write_key_file_with_options, FileLock,
    DEFAULT_COURIER_SKEW_SECS, MAX_ENVELOPE_FAILURES, MAX_KEY_FILE_BYTES,
    MAX_RECEIVE_FILES_PER_PASS,
};
use guardsync_desktop::{now_unix, DesktopError};

/// Test-only password (not a real secret).
const PASSWORD: &[u8] = b"courier-test-password";
/// Test-only 128-byte courier secret (not a real secret).
const SECRET_BYTE: u8 = 7;

fn temp_dir(tag: &str) -> PathBuf {
    static N: AtomicU64 = AtomicU64::new(0);
    let n = N.fetch_add(1, Ordering::SeqCst);
    let path =
        std::env::temp_dir().join(format!("gsd-courier-{}-{}-{}", std::process::id(), tag, n));
    let _ = fs::remove_dir_all(&path);
    fs::create_dir_all(&path).expect("temp dir");
    path
}

fn setup(tag: &str) -> (PathBuf, PathBuf) {
    let dir = temp_dir(tag);
    let key = dir.join("courier.key");
    write_key_file(&key, PASSWORD, &[SECRET_BYTE; 128]).expect("write key file");
    (dir, key)
}

fn receive(
    dir: &std::path::Path,
    key: &std::path::Path,
    keep: bool,
) -> (Vec<u8>, guardsync_desktop::courier::ReceiveReport) {
    let mut out = Vec::new();
    let report = receive_envelopes(
        dir,
        key,
        PASSWORD,
        keep,
        now_unix(),
        DEFAULT_COURIER_SKEW_SECS,
        true,
        &mut out,
    )
    .expect("receive");
    (out, report)
}

#[test]
fn send_receive_roundtrip_deletes_envelope() {
    let (dir, key) = setup("roundtrip");
    let sent = send_message(&dir, &key, PASSWORD, b"hello courier").expect("send");
    assert!(sent.path.exists());
    assert_eq!(sent.counter, 1);
    assert_eq!(list_envelopes(&dir).expect("list").len(), 1);

    let (out, report) = receive(&dir, &key, false);
    assert_eq!(out, b"hello courier\n");
    assert_eq!(report.received, 1);
    assert_eq!(report.deleted, 1);
    assert_eq!(report.kept, 0);
    assert_eq!(report.failed, 0);
    assert!(report.failures.is_empty());
    assert!(!sent.path.exists());
    assert!(list_envelopes(&dir).expect("list").is_empty());

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn counters_are_monotonic() {
    let (dir, key) = setup("counter");
    let a = send_message(&dir, &key, PASSWORD, b"one").expect("send a");
    let b = send_message(&dir, &key, PASSWORD, b"two").expect("send b");
    assert_eq!(a.counter, 1);
    assert_eq!(b.counter, 2);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn replay_rejected_after_keep() {
    let (dir, key) = setup("replay");
    send_message(&dir, &key, PASSWORD, b"once").expect("send");

    let (out1, report1) = receive(&dir, &key, true);
    assert_eq!(out1, b"once\n");
    assert_eq!(report1.received, 1);
    assert_eq!(report1.kept, 1);

    // Same envelope is still on disk; the persisted high-water mark must reject it.
    let (out2, report2) = receive(&dir, &key, true);
    assert!(out2.is_empty(), "replayed plaintext must not be printed");
    assert_eq!(report2.received, 0);
    assert_eq!(report2.failed, 1);
    assert!(report2.failures[0].error.contains("replayed"));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn tampered_envelope_rejected() {
    let (dir, key) = setup("tamper");
    let sent = send_message(&dir, &key, PASSWORD, b"authentic").expect("send");
    let mut bytes = fs::read(&sent.path).expect("read envelope");
    let last = bytes.len() - 1;
    bytes[last] ^= 0x01;
    fs::write(&sent.path, &bytes).expect("write tampered");

    let (out, report) = receive(&dir, &key, false);
    assert!(out.is_empty(), "tampered plaintext must not be printed");
    assert_eq!(report.received, 0);
    assert_eq!(report.failed, 1);
    assert!(sent.path.exists(), "failed envelope must not be deleted");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn wrong_key_rejected() {
    let (dir, key_a) = setup("wrong-key");
    send_message(&dir, &key_a, PASSWORD, b"for key A").expect("send");
    let key_b = dir.join("other.key");
    write_key_file(&key_b, PASSWORD, &[9u8; 128]).expect("write key B");

    let (out, report) = receive(&dir, &key_b, false);
    assert!(out.is_empty(), "wrong-key plaintext must not be printed");
    assert_eq!(report.received, 0);
    assert_eq!(report.failed, 1);
    assert_eq!(list_envelopes(&dir).expect("list").len(), 1);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn malformed_envelope_rejected_without_panic() {
    let (dir, key) = setup("malformed");
    fs::write(dir.join("junk.gsenv"), b"not an envelope").expect("write junk");
    fs::write(dir.join("empty.gsenv"), b"").expect("write empty");
    fs::write(dir.join("magic.gsenv"), b"GSE1deadbeef").expect("write bad magic body");

    let (out, report) = receive(&dir, &key, false);
    assert!(out.is_empty());
    assert_eq!(report.received, 0);
    assert_eq!(report.failed, 3);
    // Malformed files are left alone (never deleted without authentication).
    assert_eq!(list_envelopes(&dir).expect("list").len(), 3);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn wrong_password_rejected() {
    let (dir, key) = setup("password");
    assert!(read_key_file(&key, b"not-the-password").is_err());
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn status_counts_and_ages() {
    let (dir, key) = setup("status");
    let empty = queue_status(&dir).expect("status empty");
    assert_eq!(empty.count, 0);
    assert!(empty.oldest.is_none());
    assert!(empty.newest.is_none());

    let first = send_message(&dir, &key, PASSWORD, b"one").expect("send one");
    // Ensure the modification times differ by at least one whole second.
    std::thread::sleep(std::time::Duration::from_millis(1100));
    let second = send_message(&dir, &key, PASSWORD, b"two").expect("send two");
    let status = queue_status(&dir).expect("status two");
    assert_eq!(status.count, 2);
    assert_eq!(status.oldest.as_ref(), Some(&first.path));
    assert_eq!(status.newest.as_ref(), Some(&second.path));
    let oldest = status.oldest_age_secs.expect("oldest age");
    let newest = status.newest_age_secs.expect("newest age");
    // Real relationship: the first envelope is strictly older (1.1 s sleep), both are recent.
    assert!(
        oldest > newest,
        "oldest {oldest}s must exceed newest {newest}s"
    );
    assert!(oldest < 120, "unexpectedly old envelope: {oldest}s");

    let (out, report) = receive(&dir, &key, false);
    assert_eq!(report.received, 2);
    assert!(out.windows(b"one".len()).any(|w| w == b"one"));
    assert!(out.windows(b"two".len()).any(|w| w == b"two"));
    assert_eq!(queue_status(&dir).expect("status after").count, 0);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn envelope_contains_no_plaintext() {
    let (dir, key) = setup("opaque");
    let marker = b"PLAINTEXT_MARKER_123";
    let sent = send_message(&dir, &key, PASSWORD, marker).expect("send");
    let bytes = fs::read(&sent.path).expect("read");
    assert!(!bytes.windows(marker.len()).any(|w| w == marker));
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn missing_replay_state_with_pending_envelopes_fails_closed() {
    let (dir, key) = setup("failclosed");
    send_message(&dir, &key, PASSWORD, b"once").expect("send");
    let replay_state = PathBuf::from(format!("{}.replay.json", key.display()));
    fs::remove_file(&replay_state).expect("remove replay state");
    let mut out = Vec::new();
    let err = receive_envelopes(
        &dir,
        &key,
        PASSWORD,
        false,
        now_unix(),
        DEFAULT_COURIER_SKEW_SECS,
        true,
        &mut out,
    )
    .expect_err("missing replay state must fail closed");
    assert!(err.to_string().contains("replay state"), "{err}");
    assert!(out.is_empty());
    // The envelope was not consumed.
    assert_eq!(list_envelopes(&dir).expect("list").len(), 1);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn atomic_write_backup_recovers_after_crash() {
    let dir = temp_dir("recover");
    let path = dir.join("data.bin");
    atomic_write_with_backup(&path, b"v1").expect("write v1");
    atomic_write_with_backup(&path, b"v2").expect("write v2");
    assert_eq!(fs::read(&path).unwrap(), b"v2");
    // Simulate a crash after the old file was moved aside and before the new one landed.
    fs::remove_file(&path).expect("remove primary");
    let recovered = read_recovering(&path, 1024).expect("recover from backup");
    assert_eq!(recovered, b"v1");
    assert!(path.exists(), "backup restored to the primary path");
    assert_eq!(fs::read(&path).unwrap(), b"v1");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn stale_lock_file_with_dead_pid_is_reclaimed() {
    let (dir, key) = setup("stalelock");
    let lock = PathBuf::from(format!("{}.lock", key.display()));
    // Spawn a short-lived process, wait for it, then reuse its now-dead PID.
    #[cfg(windows)]
    let mut child = std::process::Command::new("cmd")
        .args(["/C", "exit 0"])
        .spawn()
        .expect("spawn");
    #[cfg(unix)]
    let mut child = std::process::Command::new("true").spawn().expect("spawn");
    let dead_pid = child.id();
    child.wait().expect("wait");
    fs::write(&lock, dead_pid.to_string()).expect("write stale lock");
    let sent = send_message(&dir, &key, PASSWORD, b"after stale lock")
        .expect("stale lock must be reclaimed");
    assert!(sent.path.exists());
    let _ = fs::remove_dir_all(&dir);
}

struct FlushFails {
    written: Vec<u8>,
}

impl std::io::Write for FlushFails {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.written.extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Err(std::io::Error::other("simulated flush failure"))
    }
}

#[test]
fn envelope_not_deleted_when_output_flush_fails() {
    let (dir, key) = setup("flush");
    let sent = send_message(&dir, &key, PASSWORD, b"keep me").expect("send");
    let mut out = FlushFails {
        written: Vec::new(),
    };
    let report = receive_envelopes(
        &dir,
        &key,
        PASSWORD,
        false,
        now_unix(),
        DEFAULT_COURIER_SKEW_SECS,
        true,
        &mut out,
    )
    .expect("receive");
    assert_eq!(report.received, 0);
    assert_eq!(report.failed, 1);
    assert!(report.failures[0].error.contains("flush"));
    assert!(sent.path.exists(), "unflushed envelope must not be deleted");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn replay_state_reset_is_rejected() {
    let (dir, key) = setup("state-reset");
    send_message(&dir, &key, PASSWORD, b"once").expect("send");
    let replay = PathBuf::from(format!("{}.replay.json", key.display()));
    fs::write(&replay, b"{}").expect("reset state");
    let mut out = Vec::new();
    let err = receive_envelopes(
        &dir,
        &key,
        PASSWORD,
        false,
        now_unix(),
        DEFAULT_COURIER_SKEW_SECS,
        true,
        &mut out,
    )
    .expect_err("a reset replay state must not be trusted");
    assert!(
        err.to_string().contains("malformed") || err.to_string().contains("unauthenticated"),
        "{err}"
    );
    assert!(out.is_empty());
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn replay_state_bak_is_not_restored() {
    let (dir, key) = setup("state-bak");
    send_message(&dir, &key, PASSWORD, b"once").expect("send");
    let replay = PathBuf::from(format!("{}.replay.json", key.display()));
    fs::copy(&replay, PathBuf::from(format!("{}.bak", replay.display()))).expect("copy backup");
    fs::remove_file(&replay).expect("remove primary");
    let mut out = Vec::new();
    let err = receive_envelopes(
        &dir,
        &key,
        PASSWORD,
        false,
        now_unix(),
        DEFAULT_COURIER_SKEW_SECS,
        true,
        &mut out,
    )
    .expect_err("missing state must fail closed");
    assert!(err.to_string().contains("replay state"), "{err}");
    assert!(out.is_empty());
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn message_control_chars_escaped_unless_raw() {
    let (dir, key) = setup("escape");
    let evil = b"a\x1b[31mb";
    send_message(&dir, &key, PASSWORD, evil).expect("send");
    let mut out = Vec::new();
    let report = receive_envelopes(
        &dir,
        &key,
        PASSWORD,
        false,
        now_unix(),
        DEFAULT_COURIER_SKEW_SECS,
        false,
        &mut out,
    )
    .expect("receive escaped");
    assert_eq!(report.received, 1);
    let escaped = String::from_utf8(out).expect("utf8");
    assert!(
        !escaped.contains('\u{1b}'),
        "raw ESC must not reach the terminal"
    );
    assert!(escaped.contains("\\u{1b}"));

    send_message(&dir, &key, PASSWORD, evil).expect("send again");
    let mut out = Vec::new();
    let report = receive_envelopes(
        &dir,
        &key,
        PASSWORD,
        false,
        now_unix(),
        DEFAULT_COURIER_SKEW_SECS,
        true,
        &mut out,
    )
    .expect("receive raw");
    assert_eq!(report.received, 1);
    assert!(
        out.windows(2).any(|w| w == b"\x1b["),
        "--raw keeps the bytes"
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn repeated_failures_are_quarantined() {
    let (dir, key) = setup("quarantine");
    fs::write(dir.join("bad.gsenv"), b"not an envelope").expect("write bad");
    for _ in 0..MAX_ENVELOPE_FAILURES {
        let (_out, report) = receive(&dir, &key, false);
        assert_eq!(report.received, 0);
    }
    assert!(
        !dir.join("bad.gsenv").exists(),
        "quarantined after N failures"
    );
    let quarantined = fs::read_dir(&dir)
        .expect("read dir")
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().ends_with(".quarantined"))
        .count();
    assert_eq!(quarantined, 1);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn per_pass_cap_does_not_abort_the_queue() {
    let (dir, key) = setup("cap");
    let sent = send_message(&dir, &key, PASSWORD, b"one").expect("send");
    let bytes = fs::read(&sent.path).expect("read envelope");
    // 1 original + 260 duplicates = 261 files; the cap is 256 per pass.
    for i in 0..(MAX_RECEIVE_FILES_PER_PASS + 4) {
        fs::write(dir.join(format!("dup-{i:04}.gsenv")), &bytes).expect("write copy");
    }
    let (out, report) = receive(&dir, &key, false);
    assert_eq!(report.received, 1, "exactly one unique message");
    assert_eq!(
        report.skipped,
        261 - MAX_RECEIVE_FILES_PER_PASS,
        "the rest is deferred, not lost"
    );
    assert!(out.windows(3).any(|w| w == b"one"));
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn write_key_file_creates_parent_directory() {
    let dir = temp_dir("parent-dirs");
    let key = dir.join("nested").join("deeper").join("courier.key");
    write_key_file(&key, PASSWORD, &[1u8; 128]).expect("nested write");
    let secret = read_key_file(&key, PASSWORD).expect("read back");
    assert_eq!(secret.as_slice(), &[1u8; 128]);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn existing_lock_file_is_not_truncated() {
    let dir = temp_dir("lock-content");
    let lock = dir.join("state.lock");
    fs::write(&lock, b"sentinel-not-a-pid").expect("write lock content");
    let guard = FileLock::acquire(&lock).expect("acquire");
    // The OS lock is held here; release it before reading the content back.
    drop(guard);
    assert_eq!(
        fs::read(&lock).expect("read lock"),
        b"sentinel-not-a-pid",
        "pre-existing lock content must not be truncated or overwritten"
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn key_reuse_with_foreign_replay_state_is_refused_then_resettable() {
    let (dir, key) = setup("key-reuse");
    // The sidecar now belongs to the first key.
    let err = write_key_file(&key, PASSWORD, &[9u8; 128])
        .expect_err("must refuse to keep another key's replay state");
    assert!(err.to_string().contains("different key"), "{err}");
    // Nothing was overwritten: the original key still opens.
    let unchanged = read_key_file(&key, PASSWORD).expect("original key still opens");
    assert_eq!(unchanged.as_slice(), &[7u8; 128]);

    // Explicit reset (only for an emptied queue) moves it aside and installs a new one.
    let outcome =
        write_key_file_with_options(&key, PASSWORD, &[9u8; 128], true).expect("explicit reset");
    assert!(outcome.moved_replay_state.is_some());
    let secret = read_key_file(&key, PASSWORD).expect("new key opens");
    assert_eq!(secret.as_slice(), &[9u8; 128]);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn oversized_key_file_rejected() {
    let dir = temp_dir("bigkey");
    let key = dir.join("big.key");
    fs::write(&key, vec![b'A'; (MAX_KEY_FILE_BYTES + 1) as usize]).expect("write big key");
    assert!(read_key_file(&key, PASSWORD).is_err());
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn receive_with_wrong_password_prints_nothing() {
    let (dir, key) = setup("wrong-password");
    send_message(&dir, &key, PASSWORD, b"top secret message").expect("send");
    let mut out = Vec::new();
    let err = receive_envelopes(
        &dir,
        &key,
        b"not-the-password",
        false,
        now_unix(),
        DEFAULT_COURIER_SKEW_SECS,
        true,
        &mut out,
    )
    .expect_err("wrong password must fail the pass");
    // The pass fails before any envelope is processed (no ReceiveReport exists), which is
    // stronger than a per-envelope `failed` count: nothing authenticated, nothing printed.
    assert!(matches!(err, DesktopError::Core(_)));
    assert!(err.to_string().contains("authentication failed"));
    assert!(out.is_empty(), "no plaintext may be printed");
    assert_eq!(list_envelopes(&dir).expect("list").len(), 1);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn counter_exhaustion_is_malformed_and_writes_nothing() {
    let (dir, key) = setup("counter-exhaust");
    send_message(&dir, &key, PASSWORD, b"first").expect("send first");
    let state_path = PathBuf::from(format!("{}.state.json", key.display()));
    let mut state: serde_json::Value =
        serde_json::from_slice(&fs::read(&state_path).expect("read state")).expect("parse state");
    state["counter"] = serde_json::json!(u64::MAX - 1);
    fs::write(&state_path, serde_json::to_vec(&state).unwrap()).expect("write state");

    let err = match send_message(&dir, &key, PASSWORD, b"second") {
        Ok(_) => panic!("counter exhausted must fail"),
        Err(e) => e,
    };
    assert!(matches!(err, DesktopError::Malformed(_)));
    // No second envelope was written.
    assert_eq!(list_envelopes(&dir).expect("list").len(), 1);

    // The next counter would be u64::MAX, which is reserved: still rejected, still no write.
    let err = match send_message(&dir, &key, PASSWORD, b"third") {
        Ok(_) => panic!("counter at MAX must fail"),
        Err(e) => e,
    };
    assert!(matches!(err, DesktopError::Malformed(_)));
    assert_eq!(list_envelopes(&dir).expect("list").len(), 1);
    let _ = fs::remove_dir_all(&dir);
}
