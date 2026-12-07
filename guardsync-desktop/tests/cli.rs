//! CLI behavior tests for flags that gate security-relevant actions.
//!
//! These spawn the real binary (no secrets in argv; a test-only password env var is used).

use std::path::{Path, PathBuf};
use std::process::Command;

use guardsync::crypto::{b64e, Ephemeral, IdentityKey};
use guardsync::pairing::{seal_pairing, PairingPayload};
use guardsync::rotation::ROTATION_PERIOD_SECS;

/// 32 zero bytes, base64url (a valid, non-secret test identity/pairing id).
const ZERO32_B64: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
/// Test-only password (not a real secret).
const PASSWORD: &str = "cli-test-password";

fn bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_guardsync-desktop"))
}

fn temp_dir(tag: &str) -> PathBuf {
    let path = std::env::temp_dir().join(format!("gsd-cli-{}-{tag}", std::process::id()));
    let _ = std::fs::remove_dir_all(&path);
    std::fs::create_dir_all(&path).expect("temp dir");
    path
}

/// Password file (never argv) for the spawned CLI.
fn password_file(dir: &Path) -> PathBuf {
    let path = dir.join("password.txt");
    std::fs::write(&path, PASSWORD).expect("write password file");
    path
}

#[test]
fn key_out_requires_explicit_safety_confirmation() {
    let tmp = temp_dir("verify-gate");
    let out = bin()
        .args([
            "verify",
            "--file",
            tmp.join("missing.json").to_str().unwrap(),
            "--peer",
            ZERO32_B64,
            "--key-out",
            tmp.join("key.gsk").to_str().unwrap(),
        ])
        .output()
        .expect("run");
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("confirm-safety-number"), "{stderr}");
    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn confirm_without_peer_is_rejected() {
    let tmp = temp_dir("verify-confirm");
    let out = bin()
        .args([
            "verify",
            "--file",
            tmp.join("missing.json").to_str().unwrap(),
            "--confirm-safety-number",
        ])
        .output()
        .expect("run");
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("requires --peer"), "{stderr}");
    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn seal_out_is_not_silently_ignored_in_inbox_mode() {
    let tmp = temp_dir("seal-out-gate");
    let out = bin()
        .env("GUARDSYNC_PASSWORD", PASSWORD)
        .args([
            "receive-pairing",
            "--inbox",
            tmp.join("inbox").to_str().unwrap(),
            "--identity-dir",
            tmp.join("identity").to_str().unwrap(),
            "--pairing-id",
            ZERO32_B64,
            "--seal-out",
            tmp.join("sealed.gsk").to_str().unwrap(),
        ])
        .output()
        .expect("run");
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("--seal-out requires --sealed"), "{stderr}");
    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn identity_recovery_is_explicit() {
    let tmp = temp_dir("identity-recover");
    let out = bin()
        .env("GUARDSYNC_PASSWORD", PASSWORD)
        .args(["identity", "--dir", tmp.to_str().unwrap(), "--recover"])
        .output()
        .expect("run");
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("no identity backup"), "{stderr}");
    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn receive_refuses_missing_pairing_state_and_never_recreates_it() {
    let tmp = temp_dir("state-missing");
    let id_dir = tmp.join("identity");
    let pw = password_file(&tmp);
    let created = bin()
        .args([
            "identity",
            "--dir",
            id_dir.to_str().unwrap(),
            "--password-file",
            pw.to_str().unwrap(),
        ])
        .output()
        .expect("create identity");
    assert!(created.status.success());
    let state = id_dir.join("pairing-replay.state");
    assert!(state.exists());
    std::fs::remove_file(&state).expect("remove state");

    let inbox = tmp.join("inbox");
    std::fs::create_dir_all(&inbox).unwrap();
    let out = bin()
        .args([
            "receive-pairing",
            "--inbox",
            inbox.to_str().unwrap(),
            "--identity-dir",
            id_dir.to_str().unwrap(),
            "--pairing-id",
            ZERO32_B64,
            "--password-file",
            pw.to_str().unwrap(),
        ])
        .output()
        .expect("run receive");
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("pairing replay state is missing"),
        "{stderr}"
    );
    assert!(
        !state.exists(),
        "the shipped path must not silently recreate replay state"
    );

    // Explicit recovery after checking for rollback.
    let init = bin()
        .args([
            "identity",
            "--dir",
            id_dir.to_str().unwrap(),
            "--password-file",
            pw.to_str().unwrap(),
            "--init-replay",
        ])
        .output()
        .expect("init replay");
    assert!(init.status.success());
    assert!(state.exists());
    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn receive_rejects_state_from_a_different_identity() {
    let tmp = temp_dir("state-other-identity");
    let id_a = tmp.join("a");
    let id_b = tmp.join("b");
    let pw = password_file(&tmp);
    for dir in [&id_a, &id_b] {
        let out = bin()
            .args([
                "identity",
                "--dir",
                dir.to_str().unwrap(),
                "--password-file",
                pw.to_str().unwrap(),
            ])
            .output()
            .expect("create identity");
        assert!(out.status.success());
    }
    // Replace A's identity with B's, keeping A's (valid but stale) replay state.
    std::fs::copy(id_b.join("identity.gsk1"), id_a.join("identity.gsk1")).expect("copy identity");

    let inbox = tmp.join("inbox");
    std::fs::create_dir_all(&inbox).unwrap();
    let out = bin()
        .args([
            "receive-pairing",
            "--inbox",
            inbox.to_str().unwrap(),
            "--identity-dir",
            id_a.to_str().unwrap(),
            "--pairing-id",
            ZERO32_B64,
            "--password-file",
            pw.to_str().unwrap(),
        ])
        .output()
        .expect("run receive");
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("does not belong to this identity"),
        "{stderr}"
    );
    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn verify_safety_number_uses_local_identity_and_reports_unconfirmed() {
    let tmp = temp_dir("verify-safety");
    let local = IdentityKey::generate().unwrap();
    let signer = IdentityKey::generate().unwrap();
    let eph = Ephemeral::generate().unwrap();
    let created = 1_700_000_000i64;
    let payload = PairingPayload::new(
        &signer,
        &eph.public,
        "DEV",
        "phone",
        &"a".repeat(128),
        created,
        ROTATION_PERIOD_SECS,
        1,
        None,
    )
    .unwrap();
    let signed = payload.sign(&signer).unwrap();
    let file = tmp.join("pairing.signed.json");
    std::fs::write(&file, serde_json::to_vec(&signed).unwrap()).unwrap();
    let state_dir = tmp.join("state");
    guardsync_desktop::PairingReplayStore::initialize(&state_dir, &local, 0).expect("init state");

    let out = bin()
        .args([
            "verify",
            "--file",
            file.to_str().unwrap(),
            "--peer",
            &b64e(&signer.public_bytes()),
            "--local-identity",
            &b64e(&local.public_bytes()),
            "--dir",
            state_dir.to_str().unwrap(),
            "--now-unix",
            &created.to_string(),
            "--json",
        ])
        .output()
        .expect("run verify");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let summary: serde_json::Value = serde_json::from_slice(&out.stdout).expect("json");
    assert_eq!(
        summary["safety_number"].as_str().unwrap(),
        guardsync::safety::safety_number(&local.public_bytes(), &signer.public_bytes())
    );
    assert_eq!(summary["safety_number_computed"], true);
    assert_eq!(summary["safety_number_confirmed"], false);

    // --peer must pin the signer, not some unrelated key.
    let third = IdentityKey::generate().unwrap();
    let out = bin()
        .args([
            "verify",
            "--file",
            file.to_str().unwrap(),
            "--peer",
            &b64e(&third.public_bytes()),
            "--local-identity",
            &b64e(&local.public_bytes()),
            "--dir",
            state_dir.to_str().unwrap(),
            "--now-unix",
            &created.to_string(),
        ])
        .output()
        .expect("run verify");
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("does not match"));
    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn keygen_refuses_to_replace_existing_identity() {
    let tmp = temp_dir("keygen-replace");
    let id_dir = tmp.join("identity");
    let pw = password_file(&tmp);
    let base = [
        "keygen",
        "--dir",
        id_dir.to_str().unwrap(),
        "--password-file",
        pw.to_str().unwrap(),
    ];
    assert!(bin().args(base).output().unwrap().status.success());
    let out = bin().args(base).output().unwrap();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("already exists"));
    let mut replace = base.to_vec();
    replace.push("--replace-identity");
    let out = bin().args(replace).output().unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    // The replaced identity directory is usable again (state reinitialized, not bricked).
    let inbox = tmp.join("inbox");
    std::fs::create_dir_all(&inbox).unwrap();
    let out = bin()
        .args([
            "receive-pairing",
            "--inbox",
            inbox.to_str().unwrap(),
            "--identity-dir",
            id_dir.to_str().unwrap(),
            "--pairing-id",
            ZERO32_B64,
            "--password-file",
            pw.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn unknown_command_escapes_terminal_controls() {
    let out = bin().arg("bogus\u{1b}[31m").output().expect("run");
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !stderr.contains('\u{1b}'),
        "raw ESC must not reach the terminal"
    );
    assert!(stderr.contains("\\u{1b}"), "{stderr}");
}

#[test]
fn seal_out_requires_confirmation_and_validation_precedes_identity() {
    let tmp = temp_dir("seal-out-confirm");
    let id_dir = tmp.join("identity");
    let pw = password_file(&tmp);
    let out = bin()
        .args([
            "receive-pairing",
            "--sealed",
            tmp.join("missing.b64").to_str().unwrap(),
            "--identity-dir",
            id_dir.to_str().unwrap(),
            "--pairing-id",
            ZERO32_B64,
            "--seal-out",
            tmp.join("sealed.gsk").to_str().unwrap(),
            "--password-file",
            pw.to_str().unwrap(),
        ])
        .output()
        .expect("run");
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("confirm-safety-number"));
    assert!(
        !id_dir.exists(),
        "argument validation must run before identity creation"
    );
    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn invalid_pairing_id_does_not_create_identity() {
    let tmp = temp_dir("bad-pid");
    let id_dir = tmp.join("identity");
    let inbox = tmp.join("inbox");
    std::fs::create_dir_all(&inbox).unwrap();
    let pw = password_file(&tmp);
    let out = bin()
        .args([
            "receive-pairing",
            "--inbox",
            inbox.to_str().unwrap(),
            "--identity-dir",
            id_dir.to_str().unwrap(),
            "--pairing-id",
            "not-a-valid-id",
            "--password-file",
            pw.to_str().unwrap(),
        ])
        .output()
        .expect("run");
    assert!(!out.status.success());
    assert!(!id_dir.exists(), "a bad id must not seal a new identity");
    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn identity_dir_inside_inbox_is_refused() {
    let tmp = temp_dir("overlap");
    let id_dir = tmp.join("identity");
    let pw = password_file(&tmp);
    let out = bin()
        .args([
            "receive-pairing",
            "--inbox",
            tmp.to_str().unwrap(),
            "--identity-dir",
            id_dir.to_str().unwrap(),
            "--pairing-id",
            ZERO32_B64,
            "--password-file",
            pw.to_str().unwrap(),
        ])
        .output()
        .expect("run");
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("peer-writable"));
    assert!(!id_dir.exists());
    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn courier_key_inside_courier_dir_is_refused() {
    let tmp = temp_dir("courier-overlap");
    let dir = tmp.join("queue");
    std::fs::create_dir_all(&dir).unwrap();
    let key = dir.join("courier.key");
    let out = bin()
        .args([
            "send",
            "--dir",
            dir.to_str().unwrap(),
            "--key-file",
            key.to_str().unwrap(),
            "--message",
            "x",
        ])
        .output()
        .expect("run");
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("key file must not be inside"));
    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn receive_rejects_rolled_back_pairing_state() {
    let tmp = temp_dir("state-rollback");
    let id_dir = tmp.join("identity");
    let inbox = tmp.join("inbox");
    std::fs::create_dir_all(&inbox).unwrap();
    let pw = password_file(&tmp);
    let created = bin()
        .args([
            "identity",
            "--dir",
            id_dir.to_str().unwrap(),
            "--password-file",
            pw.to_str().unwrap(),
        ])
        .output()
        .expect("create identity");
    assert!(created.status.success());
    let sender = IdentityKey::generate().unwrap();
    let eph = Ephemeral::generate().unwrap();
    let pid = [0x42u8; 32];
    let payload = PairingPayload::new(
        &sender,
        &eph.public,
        "DEVICE-1",
        "phone",
        &"a".repeat(128),
        1000,
        ROTATION_PERIOD_SECS,
        1,
        None,
    )
    .unwrap();
    let signed = payload.sign(&sender).unwrap();
    let sealed = seal_pairing(&signed, PASSWORD.as_bytes(), &[0x24u8; 16], &pid).unwrap();
    std::fs::write(inbox.join("one.b64"), &sealed).unwrap();

    let state = id_dir.join(guardsync_desktop::PAIRING_REPLAY_STATE_FILE);
    let old_state = std::fs::read(&state).unwrap();
    let pid_b64 = b64e(&pid);
    let run = || {
        bin()
            .args([
                "receive-pairing",
                "--inbox",
                inbox.to_str().unwrap(),
                "--identity-dir",
                id_dir.to_str().unwrap(),
                "--pairing-id",
                &pid_b64,
                "--password-file",
                pw.to_str().unwrap(),
                "--now-unix",
                "1000",
            ])
            .output()
            .expect("run receive")
    };

    let first = run();
    assert!(
        first.status.success(),
        "{}",
        String::from_utf8_lossy(&first.stderr)
    );
    // Restore the valid-but-older state (generation rollback).
    std::fs::write(&state, &old_state).unwrap();
    std::fs::write(inbox.join("one.b64"), &sealed).unwrap();
    let second = run();
    assert!(!second.status.success());
    let stderr = String::from_utf8_lossy(&second.stderr);
    assert!(stderr.contains("generation"), "{stderr}");
}

#[test]
fn verify_rejects_counter_max_before_writing_key() {
    let tmp = temp_dir("verify-max");
    let id_dir = tmp.join("identity");
    let pw = password_file(&tmp);
    let created = bin()
        .args([
            "identity",
            "--dir",
            id_dir.to_str().unwrap(),
            "--password-file",
            pw.to_str().unwrap(),
        ])
        .output()
        .expect("create identity");
    assert!(created.status.success());
    let local = guardsync_desktop::load_identity(&id_dir, PASSWORD.as_bytes()).unwrap();

    let signer = IdentityKey::generate().unwrap();
    let eph = Ephemeral::generate().unwrap();
    let inner = "a".repeat(128);
    let gsk1 = b64e(
        &guardsync::keystore::seal_secret(
            PASSWORD.as_bytes(),
            guardsync_desktop::courier::PAIRING_SECRET_AAD,
            inner.as_bytes(),
        )
        .unwrap(),
    );
    let payload = PairingPayload::new(
        &signer,
        &eph.public,
        "DEVICE-1",
        "phone",
        &gsk1,
        1000,
        ROTATION_PERIOD_SECS,
        u64::MAX,
        None,
    )
    .unwrap();
    let signed = payload.sign(&signer).unwrap();
    let file = tmp.join("pairing.signed.json");
    std::fs::write(&file, serde_json::to_vec(&signed).unwrap()).unwrap();
    let key_out = tmp.join("out.key");
    let out = bin()
        .args([
            "verify",
            "--file",
            file.to_str().unwrap(),
            "--dir",
            id_dir.to_str().unwrap(),
            "--peer",
            &b64e(&signer.public_bytes()),
            "--local-identity",
            &b64e(&local.public_bytes()),
            "--confirm-safety-number",
            "--key-out",
            key_out.to_str().unwrap(),
            "--password-file",
            pw.to_str().unwrap(),
            "--now-unix",
            "1000",
        ])
        .output()
        .expect("run verify");
    assert!(!out.status.success());
    assert!(!key_out.exists(), "no key may be written for counter MAX");
    assert!(String::from_utf8_lossy(&out.stderr).contains("replayed"));
}

#[test]
fn pair_requires_device_id() {
    let tmp = temp_dir("pair-device-id");
    let id_dir = tmp.join("identity");
    let pw = password_file(&tmp);
    assert!(bin()
        .args([
            "identity",
            "--dir",
            id_dir.to_str().unwrap(),
            "--password-file",
            pw.to_str().unwrap(),
        ])
        .output()
        .unwrap()
        .status
        .success());
    let peer = b64e(&[1u8; 32]);
    let out = bin()
        .args([
            "pair",
            "--peer",
            &peer,
            "--dir",
            id_dir.to_str().unwrap(),
            "--password-file",
            pw.to_str().unwrap(),
        ])
        .output()
        .expect("run pair");
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("--device-id is required"));
}

#[cfg(windows)]
#[test]
fn junction_overlap_is_refused() {
    let tmp = temp_dir("junction");
    let real = tmp.join("real");
    std::fs::create_dir_all(&real).unwrap();
    let link = tmp.join("link");
    let status = Command::new("cmd")
        .args([
            "/C",
            "mklink",
            "/J",
            link.to_str().unwrap(),
            real.to_str().unwrap(),
        ])
        .status()
        .expect("mklink");
    if !status.success() {
        return; // junctions unavailable on this host
    }
    let pw = password_file(&tmp);
    let out = bin()
        .args([
            "receive-pairing",
            "--inbox",
            link.to_str().unwrap(),
            "--identity-dir",
            real.to_str().unwrap(),
            "--pairing-id",
            ZERO32_B64,
            "--password-file",
            pw.to_str().unwrap(),
        ])
        .output()
        .expect("run receive");
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("peer-writable"));
}

#[test]
fn sealed_preview_does_not_consume_the_replay_mark() {
    let tmp = temp_dir("sealed-preview");
    let id_dir = tmp.join("identity");
    let pw = password_file(&tmp);
    assert!(bin()
        .args([
            "identity",
            "--dir",
            id_dir.to_str().unwrap(),
            "--password-file",
            pw.to_str().unwrap(),
        ])
        .output()
        .unwrap()
        .status
        .success());
    let sender = IdentityKey::generate().unwrap();
    let eph = Ephemeral::generate().unwrap();
    let pid = [0x42u8; 32];
    let payload = PairingPayload::new(
        &sender,
        &eph.public,
        "DEVICE-1",
        "phone",
        &"a".repeat(128),
        1000,
        ROTATION_PERIOD_SECS,
        1,
        None,
    )
    .unwrap();
    let signed = payload.sign(&sender).unwrap();
    let sealed = seal_pairing(&signed, PASSWORD.as_bytes(), &[0x24u8; 16], &pid).unwrap();
    let sealed_file = tmp.join("pairing.b64");
    std::fs::write(&sealed_file, &sealed).unwrap();
    let pid_b64 = b64e(&pid);
    let base_args = [
        "receive-pairing".to_string(),
        "--sealed".to_string(),
        sealed_file.to_str().unwrap().to_string(),
        "--identity-dir".to_string(),
        id_dir.to_str().unwrap().to_string(),
        "--pairing-id".to_string(),
        pid_b64,
        "--password-file".to_string(),
        pw.to_str().unwrap().to_string(),
        "--now-unix".to_string(),
        "1000".to_string(),
    ];
    // Preview: prints the summary but produces no durable output.
    let first = bin().args(&base_args).output().expect("run preview");
    assert!(
        first.status.success(),
        "{}",
        String::from_utf8_lossy(&first.stderr)
    );
    // The safety number from the preview can still be used: --seal-out must not be a replay.
    let key_out = tmp.join("courier.key");
    let mut with_out = base_args.to_vec();
    with_out.extend([
        "--seal-out".to_string(),
        key_out.to_str().unwrap().to_string(),
        "--confirm-safety-number".to_string(),
    ]);
    let second = bin().args(&with_out).output().expect("run seal-out");
    assert!(
        second.status.success(),
        "{}",
        String::from_utf8_lossy(&second.stderr)
    );
    assert!(key_out.exists());
}

#[test]
fn reanchor_requires_confirmation() {
    let tmp = temp_dir("reanchor-confirm");
    let pw = password_file(&tmp);
    let out = bin()
        .args([
            "identity",
            "--dir",
            tmp.to_str().unwrap(),
            "--password-file",
            pw.to_str().unwrap(),
            "--reanchor-replay",
        ])
        .output()
        .expect("run");
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("--confirm"));
}
