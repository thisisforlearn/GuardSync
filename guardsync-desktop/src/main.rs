//! `guardsync-desktop` CLI - local-first GuardSync courier / pairing / receiver tool.
//!
//! No networking code lives in this crate. No secret is taken from argv (passwords come from
//! a local file, stdin, an environment variable or a terminal prompt). No secret is printed.
//! AES-256-GCM-SIV via the shared `guardsync` core. See `lib.rs` and `courier.rs`.

#![forbid(unsafe_code)]

use std::path::PathBuf;
use std::process::ExitCode;

use guardsync::crypto::{b64d, b64e, sha512, Ephemeral};
use guardsync::pairing::{
    pair_safety_number, pairing_secret_kind, PairingPayload, PairingSecretKind, SignedPairing,
};
use guardsync::rotation::ROTATION_PERIOD_SECS;
use guardsync::safety::safety_number;
use zeroize::Zeroizing;

use guardsync_desktop::courier::{
    atomic_write, parse_b64_32, queue_status, read_file_capped, receive_envelopes, send_message,
    write_key_file_with_options, FileLock, DEFAULT_COURIER_SKEW_SECS, PAIRING_SECRET_AAD,
};
use guardsync_desktop::{
    default_data_dir, generate_identity, load_identity, load_identity_with_generation,
    load_or_create_identity, load_revocations, now_unix, parse_id_32, read_password,
    resolve_pairing_id, sanitize_terminal, DesktopError, Progress, Receiver, CIPHER_NAME,
    DEFAULT_REPLAY_CAP, DEFAULT_REPLAY_SKEW_SECS, KEY_LEN, MAX_PAIRING_FILE_BYTES,
    PASSWORD_ENV_VAR,
};

fn main() -> ExitCode {
    // `args()` panics on non-UTF-8 arguments; `args_os` never does. Reject non-UTF-8
    // explicitly instead of lossily converting it into a DIFFERENT path.
    let mut args: Vec<String> = Vec::new();
    for arg in std::env::args_os().skip(1) {
        match arg.into_string() {
            Ok(arg) => args.push(arg),
            Err(os) => {
                // Display only (sanitized); the offending OsString is never used as a path.
                eprintln!(
                    "error: argument is not valid UTF-8: {}",
                    sanitize_terminal(&os.to_string_lossy())
                );
                return ExitCode::FAILURE;
            }
        }
    }
    match run(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            // Secret-free error display only.
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}

fn run(args: &[String]) -> guardsync_desktop::Result<()> {
    let (cmd, rest) = match args.split_first() {
        Some((c, r)) => (c.as_str(), r),
        None => {
            print_global_help();
            return Ok(());
        }
    };
    match cmd {
        "keygen" => cmd_keygen(rest),
        "pair" => cmd_pair(rest),
        "verify" => cmd_verify(rest),
        "send" => cmd_send(rest),
        "receive" => cmd_receive(rest),
        "safety" => cmd_safety(rest),
        "status" => cmd_status(rest),
        "identity" => cmd_identity(rest),
        "receive-pairing" => cmd_receive_pairing(rest),
        "gui" | "--gui" => cmd_gui(rest),
        "help" | "--help" | "-h" => {
            print_global_help();
            Ok(())
        }
        other => {
            let other = sanitize_terminal(other);
            eprintln!("unknown command: {other}");
            eprintln!("run `guardsync-desktop --help` for the command list");
            Err(DesktopError::Usage(format!("unknown command `{other}`")))
        }
    }
}

fn print_global_help() {
    println!(
        "guardsync-desktop - local-first GuardSync courier and pairing CLI (Windows-first)\n\
         \n\
         cipher: {CIPHER_NAME}\n\
         keys:   GSK1 AES-256 keystore blobs sealed with your password; never plaintext\n\
         password sources (never argv):\n\
         \x20 --password-file PATH | --password-stdin | env {PASSWORD_ENV_VAR} | terminal prompt\n\
         \n\
         commands:\n\
         \x20 keygen           generate an identity + 128-char pairing secret; optionally seal it\n\
         \x20 pair             build/sign a pairing payload for a peer; prints safety number\n\
         \x20 verify           verify a signed pairing file; optionally extract the courier key\n\
         \x20 send             seal a message into a courier directory\n\
         \x20 receive          authenticate, print and delete courier envelopes\n\
         \x20 safety           print the safety number for two identities\n\
         \x20 status           queue count and envelope ages for a courier directory\n\
         \x20 identity         create/load the local sealed identity; print its public key\n\
         \x20 receive-pairing  verify sealed pairing payloads from a local file/inbox\n\
         \x20 gui              open the desktop GUI (also --gui); requires a graphical session\n\
         \x20 help             this text; every command also accepts --help\n\
         \n\
         Nothing is sent to any network or community server by this crate."
    );
}

/// Flag parsing: `--name value`, `--name=value` and `--flag`.
struct Flags {
    map: std::collections::BTreeMap<String, Option<String>>,
}

impl Flags {
    fn parse(args: &[String]) -> Self {
        let mut map = std::collections::BTreeMap::new();
        let mut i = 0;
        while i < args.len() {
            let a = &args[i];
            if let Some(name) = a.strip_prefix("--") {
                if let Some((n, v)) = name.split_once('=') {
                    map.insert(n.to_string(), Some(v.to_string()));
                } else if i + 1 < args.len() && !args[i + 1].starts_with("--") {
                    map.insert(name.to_string(), Some(args[i + 1].clone()));
                    i += 1;
                } else {
                    map.insert(name.to_string(), None);
                }
            } else {
                map.insert(a.clone(), None);
            }
            i += 1;
        }
        Flags { map }
    }

    fn get(&self, name: &str) -> Option<&str> {
        self.map.get(name).and_then(|v| v.as_deref())
    }

    fn flag(&self, name: &str) -> bool {
        self.map.contains_key(name)
    }

    fn path(&self, name: &str) -> Option<PathBuf> {
        self.get(name).map(PathBuf::from)
    }

    fn require(&self, name: &str) -> guardsync_desktop::Result<&str> {
        self.get(name)
            .ok_or_else(|| DesktopError::Usage(format!("missing required --{name}")))
    }

    fn num<T: std::str::FromStr>(&self, name: &str, default: T) -> guardsync_desktop::Result<T> {
        match self.get(name) {
            Some(s) => s
                .parse::<T>()
                .map_err(|_| DesktopError::Usage(format!("invalid value for --{name}"))),
            None => Ok(default),
        }
    }

    fn ensure_only(&self, allowed: &[&str]) -> guardsync_desktop::Result<()> {
        for key in self.map.keys() {
            if !allowed.contains(&key.as_str()) {
                return Err(DesktopError::Usage(format!("unknown option `{key}`")));
            }
        }
        Ok(())
    }
}

fn password(f: &Flags) -> guardsync_desktop::Result<Zeroizing<Vec<u8>>> {
    read_password(
        PASSWORD_ENV_VAR,
        f.path("password-file").as_deref(),
        f.flag("password-stdin"),
    )
}

/// Whether two paths are equal or one is nested in the other.
///
/// Canonicalizes the longest existing prefix (so junctions/symlinks and `..` aliases cannot
/// bypass the check) and compares case-insensitively on Windows.
fn paths_overlap(a: &std::path::Path, b: &std::path::Path) -> bool {
    fn canonical_existing_prefix(p: &std::path::Path) -> PathBuf {
        let mut existing = p.to_path_buf();
        let mut rest: Vec<std::ffi::OsString> = Vec::new();
        loop {
            match std::fs::canonicalize(&existing) {
                Ok(mut canonical) => {
                    for part in rest.iter().rev() {
                        canonical.push(part);
                    }
                    return canonical;
                }
                Err(_) => match existing.file_name() {
                    Some(name) => {
                        rest.push(name.to_os_string());
                        existing.pop();
                    }
                    None => return p.to_path_buf(),
                },
            }
        }
    }
    fn normalized(p: &std::path::Path) -> PathBuf {
        let canonical = canonical_existing_prefix(p);
        if cfg!(windows) {
            PathBuf::from(canonical.to_string_lossy().to_ascii_lowercase())
        } else {
            canonical
        }
    }
    let a = normalized(a);
    let b = normalized(b);
    a == b || a.starts_with(&b) || b.starts_with(&a)
}

/// Refuse an output path that overlaps the identity directory's protected state.
fn reject_protected_output(
    out: &std::path::Path,
    id_dir: &std::path::Path,
) -> guardsync_desktop::Result<()> {
    let identity = id_dir.join(guardsync_desktop::IDENTITY_FILE_NAME);
    let replay_state = id_dir.join(guardsync_desktop::PAIRING_REPLAY_STATE_FILE);
    let counter_state = id_dir.join("pairing-counter.state");
    let protected = [
        identity.clone(),
        guardsync_desktop::courier::backup_path(&identity),
        replay_state.clone(),
        guardsync_desktop::courier::backup_path(&replay_state),
        id_dir.join(guardsync_desktop::PAIRING_REPLAY_LOCK_FILE),
        id_dir.join(guardsync_desktop::IDENTITY_LOCK_FILE),
        counter_state.clone(),
        guardsync_desktop::courier::backup_path(&counter_state),
        id_dir.join("pairing-counter.lock"),
    ];
    for p in protected {
        if paths_overlap(out, &p) {
            return Err(DesktopError::Usage(format!(
                "output path {} overlaps protected identity state {}; choose another path",
                sanitize_terminal(&out.display().to_string()),
                sanitize_terminal(&p.display().to_string())
            )));
        }
    }
    Ok(())
}

/// Short non-secret fingerprint of a public identity (first 8 bytes of SHA-512, hex).
fn fingerprint(public: &[u8; 32]) -> String {
    let digest = sha512(public);
    let mut out = String::with_capacity(16);
    for b in &digest[..8] {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

// ---------------------------------------------------------------------------------------------
// keygen
// ---------------------------------------------------------------------------------------------

fn print_keygen_help() {
    println!(
        "keygen [--out FILE] [--dir DIR] [--password-file PATH | --password-stdin]\n\
         \n\
         Generates a fresh Ed25519 identity and a 128-character pairing secret.\n\
         Prints ONLY public information: the identity public key, its fingerprint and the\n\
         secret length. The secret itself is never printed.\n\
         \n\
         --out FILE   seal the pairing secret with your password (GSK1/AES-256) to FILE;\n\
         \x20            the resulting courier key file is used by `send` and `receive`\n\
         --reset-replay  with --out, replace a replay sidecar belonging to a DIFFERENT\n\
         \x20            key (only after emptying the courier queue)\n\
         --dir DIR    seal the identity with your password into DIR (identity.gsk1);\n\
         \x20            refuses to replace an existing identity unless --replace-identity\n\
         \n\
         Password sources: --password-file, --password-stdin, env {PASSWORD_ENV_VAR},\n\
         or a terminal prompt. Never argv."
    );
}

fn cmd_keygen(args: &[String]) -> guardsync_desktop::Result<()> {
    let f = Flags::parse(args);
    if f.flag("help") {
        print_keygen_help();
        return Ok(());
    }
    f.ensure_only(&[
        "out",
        "dir",
        "replace-identity",
        "reset-replay",
        "password-file",
        "password-stdin",
        "help",
    ])?;
    if f.flag("replace-identity") && f.path("dir").is_none() {
        return Err(DesktopError::Usage(
            "--replace-identity requires --dir".to_string(),
        ));
    }
    if f.flag("reset-replay") && f.path("out").is_none() {
        return Err(DesktopError::Usage(
            "--reset-replay requires --out".to_string(),
        ));
    }

    let identity = generate_identity()?;
    let public = identity.public_bytes();
    let secret = Zeroizing::new(guardsync::keygen::generate_secret()?);

    println!("identity (Ed25519 public, base64url): {}", b64e(&public));
    println!(
        "identity fingerprint (SHA-512/64-bit): {}",
        fingerprint(&public)
    );
    println!(
        "pairing secret: {} characters generated (never printed)",
        secret.len()
    );

    // Read the password exactly once, no matter how many outputs need it.
    let out = f.path("out");
    let dir = f.path("dir");
    let pwd = if out.is_some() || dir.is_some() {
        Some(password(&f)?)
    } else {
        None
    };
    if let (Some(out), Some(dir)) = (&out, &dir) {
        reject_protected_output(out, dir)?;
    }
    // Refuse (or, with --replace-identity, validate the existing password) BEFORE writing
    // anything: a rejected or mis-passworded replacement must not leave a stray key file
    // behind, and `replace_identity` re-validates under the locks before moving state.
    if let Some(dir) = &dir {
        let path = dir.join(guardsync_desktop::IDENTITY_FILE_NAME);
        let exists = std::fs::symlink_metadata(&path).is_ok()
            || std::fs::symlink_metadata(guardsync_desktop::courier::backup_path(&path)).is_ok()
            || std::fs::symlink_metadata(dir.join(guardsync_desktop::PAIRING_REPLAY_STATE_FILE))
                .is_ok();
        if exists && !f.flag("replace-identity") {
            return Err(DesktopError::Usage(format!(
                "identity already exists in {}; pass --replace-identity to overwrite it",
                sanitize_terminal(&dir.display().to_string())
            )));
        }
        if exists {
            if let Some(pwd) = &pwd {
                if std::fs::symlink_metadata(&path).is_ok() {
                    let _ = load_identity(dir, pwd)?;
                }
            }
        }
    }
    if let (Some(out), Some(pwd)) = (out, pwd.as_ref()) {
        let outcome =
            write_key_file_with_options(&out, pwd, secret.as_bytes(), f.flag("reset-replay"))?;
        if let Some(moved) = outcome.moved_replay_state {
            eprintln!(
                "old replay state moved aside to {} (empty queue assumed)",
                sanitize_terminal(&moved.display().to_string())
            );
        }
        println!(
            "sealed pairing secret (AES-256 keystore) written to {}",
            sanitize_terminal(&out.display().to_string())
        );
    }
    if let (Some(dir), Some(pwd)) = (dir, pwd.as_ref()) {
        // One locked identity+pairing transition: validates the old password, moves the
        // old replay state aside and rolls back if either write fails.
        let (path, moved) = guardsync_desktop::replace_identity(&dir, &identity, pwd)?;
        if let Some(aside) = moved {
            eprintln!(
                "old pairing replay state moved aside to {}",
                sanitize_terminal(&aside.display().to_string())
            );
        }
        println!(
            "sealed identity (AES-256 keystore) written to {}",
            sanitize_terminal(&path.display().to_string())
        );
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// pair / verify
// ---------------------------------------------------------------------------------------------

fn print_pair_help() {
    println!(
        "pair --peer <identity-b64> --device-id ID [--name NAME] [--counter N]\n\
         \x20    [--dir DIR] [--out FILE] [--now-unix N]\n\
         \x20    [--password-file PATH | --password-stdin]\n\
         \n\
         Builds a PairingPayload for the peer identity, signs it with your local identity and\n\
         prints the canonical payload JSON plus the safety number (compare it out-of-band).\n\
         The pairing secret inside the payload is sealed with AES-256 under your password, so\n\
         the printed JSON contains no plaintext secret (consume it with `verify --key-out`).\n\
         The signed payload is written to --out (default: <dir>/pairing.signed.json).\n\
         --counter defaults to the next persisted counter (never reused); an explicit value\n\
         must be greater than the persisted one."
    );
}

fn cmd_pair(args: &[String]) -> guardsync_desktop::Result<()> {
    let f = Flags::parse(args);
    if f.flag("help") {
        print_pair_help();
        return Ok(());
    }
    f.ensure_only(&[
        "peer",
        "name",
        "device-id",
        "counter",
        "dir",
        "out",
        "now-unix",
        "password-file",
        "password-stdin",
        "help",
    ])?;

    let peer_b64 = f.require("peer")?.to_string();
    parse_b64_32(&peer_b64)?;
    let pwd = password(&f)?;
    let dir = f.path("dir").unwrap_or_else(default_data_dir);
    // Reject an output overlapping protected identity state BEFORE creating/loading the
    // identity or advancing the persisted pairing counter.
    let out = f
        .path("out")
        .unwrap_or_else(|| dir.join("pairing.signed.json"));
    reject_protected_output(&out, &dir)?;
    let identity = load_or_create_identity(&dir, &pwd)?;
    let our_b64 = b64e(&identity.public_bytes());

    let name = f.get("name").unwrap_or("guardsync-desktop").to_string();
    // An empty device id is rejected by revocation matching (fail closed), so never sign
    // one by default: require the real Syncthing device id.
    let device_id = f
        .get("device-id")
        .ok_or_else(|| {
            DesktopError::Usage(
                "--device-id is required (your Syncthing device id, e.g. XXXXXXX-...)".to_string(),
            )
        })?
        .to_string();
    let now = f.num::<i64>("now-unix", now_unix())?;
    let explicit_counter = match f.get("counter") {
        Some(s) => Some(
            s.parse::<u64>()
                .map_err(|_| DesktopError::Usage("invalid value for --counter".to_string()))?,
        ),
        None => None,
    };
    // Persisted monotonic counter: each `pair` must use a greater counter or the receiver's
    // replay cache rejects it. Saved before the payload is written (a crash may skip one).
    let counter = next_pairing_counter(&dir, explicit_counter)?;

    let secret = Zeroizing::new(guardsync::keygen::generate_secret()?);
    let sealed = guardsync::keystore::seal_secret(&pwd, PAIRING_SECRET_AAD, secret.as_bytes())?;
    let sealed_b64 = b64e(&sealed);

    let ephemeral = Ephemeral::generate()?;
    let payload = PairingPayload::new(
        &identity,
        &ephemeral.public,
        &device_id,
        &name,
        &sealed_b64,
        now,
        ROTATION_PERIOD_SECS,
        counter,
        None,
    )?;
    // Canonical JSON contains the sealed secret: zeroize the temporary.
    let canonical = Zeroizing::new(payload.canonical_json()?);
    let signed = payload.sign(&identity)?;

    let safety = pair_safety_number(&our_b64, &peer_b64)?;
    let json = serde_json::to_vec_pretty(&signed).map_err(|_| DesktopError::Serde)?;
    atomic_write(&out, &json)?;

    println!("our identity (public): {our_b64}");
    println!("safety number (compare out-of-band): {safety}");
    println!("canonical payload JSON: {}", canonical.as_str());
    eprintln!(
        "signed pairing written to {} (secret sealed inside; never plaintext)",
        sanitize_terminal(&out.display().to_string())
    );
    Ok(())
}

/// File holding the last pairing counter used from an identity directory.
const PAIRING_COUNTER_STATE_FILE: &str = "pairing-counter.state";

/// Return the next monotonic pairing counter and persist it before use.
///
/// The read-modify-write is serialized by a cross-process lock, and the state is read from
/// the primary file only (a `.bak` rollback must not reuse an old counter).
fn next_pairing_counter(
    dir: &std::path::Path,
    explicit: Option<u64>,
) -> guardsync_desktop::Result<u64> {
    std::fs::create_dir_all(dir)?;
    let path = dir.join(PAIRING_COUNTER_STATE_FILE);
    let _lock = FileLock::acquire(&dir.join("pairing-counter.lock"))?;
    let parse_counter = |raw: &[u8]| -> guardsync_desktop::Result<u64> {
        std::str::from_utf8(raw)
            .ok()
            .and_then(|s| s.trim().parse().ok())
            .ok_or(DesktopError::Malformed(
                "pairing counter state is malformed",
            ))
    };
    let primary = read_file_capped(&path, 64);
    let backup = read_file_capped(&guardsync_desktop::courier::backup_path(&path), 64);
    let persisted: u64 = match (primary, backup) {
        // Never reuse a counter because the primary was rolled back.
        (Ok(p), Ok(b)) => parse_counter(&p)?.max(parse_counter(&b)?),
        (Ok(p), Err(DesktopError::Io(e))) if e.kind() == std::io::ErrorKind::NotFound => {
            parse_counter(&p)?
        }
        // Missing primary with a backup is a crash/rollback signal: require explicit action.
        (Err(DesktopError::Io(e)), Ok(_)) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(DesktopError::Malformed(
                "pairing counter primary is missing but a backup exists; refusing to \
                 guess (remove the backup only after checking for counter reuse)",
            ))
        }
        (Err(DesktopError::Io(e)), Err(DesktopError::Io(e2)))
            if e.kind() == std::io::ErrorKind::NotFound
                && e2.kind() == std::io::ErrorKind::NotFound =>
        {
            0
        }
        (Err(e), _) | (_, Err(e)) => return Err(e),
    };
    let next = match explicit {
        Some(c) => c,
        None => persisted
            .checked_add(1)
            .ok_or(DesktopError::Malformed("pairing counter exhausted"))?,
    };
    if next == u64::MAX {
        return Err(DesktopError::Malformed("pairing counter exhausted"));
    }
    if next <= persisted {
        return Err(DesktopError::Usage(format!(
            "pairing counter must increase (persisted {persisted}, requested {next})"
        )));
    }
    atomic_write(&path, next.to_string().as_bytes())?;
    Ok(next)
}

fn print_verify_help() {
    println!(
        "verify --file FILE [--peer <identity-b64>] [--dir DIR] [--revocations FILE]\n\
         \x20    [--confirm-safety-number] [--key-out FILE] [--json] [--now-unix N]\n\
         \x20    [--password-file PATH | --password-stdin]\n\
         \n\
         Verifies a signed pairing file (Ed25519 verify_strict, payload version, canonical\n\
         identity match, expiry, revocation, persisted replay marks) and prints a\n\
         secret-free summary.\n\
         --peer pins the expected signer identity and computes the safety number over\n\
         (local identity, signer) - the same pair the peer computes - but does NOT prove it\n\
         was compared out-of-band. --local-identity B64 supplies the local identity; without\n\
         it, --key-out's password is used to load it from --dir. --confirm-safety-number\n\
         asserts that you did compare it; it requires --peer and is required for --key-out.\n\
         --dir is the identity directory holding the persisted pairing replay state\n\
         (default: the local data dir). --pairing-id lets verify use the real pairing replay\n\
         namespace (base64url/hex 32-byte id); otherwise a per-sender verify namespace is used.\n\
         --revocations loads a local revocation file.\n\
         --key-out opens the sealed pairing secret with your password and writes a courier\n\
         key file (GSK1/AES-256) usable by `send`/`receive`; the secret is never printed.\n\
         A successful --key-out also records the replay mark (in the --pairing-id namespace\n\
         if given, else the per-sender verify namespace), so the same payload cannot be\n\
         extracted twice; without --key-out verify only checks and consumes nothing.\n\
         --reset-replay with --key-out replaces a replay sidecar belonging to a DIFFERENT key\n\
         (only after emptying the courier queue)."
    );
}

fn cmd_verify(args: &[String]) -> guardsync_desktop::Result<()> {
    let f = Flags::parse(args);
    if f.flag("help") {
        print_verify_help();
        return Ok(());
    }
    f.ensure_only(&[
        "file",
        "peer",
        "local-identity",
        "dir",
        "pairing-id",
        "revocations",
        "confirm-safety-number",
        "key-out",
        "reset-replay",
        "json",
        "now-unix",
        "password-file",
        "password-stdin",
        "help",
    ])?;

    let confirmed = f.flag("confirm-safety-number");
    if confirmed && f.get("peer").is_none() {
        return Err(DesktopError::Usage(
            "--confirm-safety-number requires --peer (there is nothing to confirm otherwise)"
                .to_string(),
        ));
    }
    let key_out = f.path("key-out");
    if f.flag("reset-replay") && key_out.is_none() {
        return Err(DesktopError::Usage(
            "--reset-replay requires --key-out".to_string(),
        ));
    }
    if key_out.is_some() && !confirmed {
        return Err(DesktopError::Usage(
            "refusing --key-out without --confirm-safety-number: compare the safety number \
             out-of-band first"
                .to_string(),
        ));
    }
    // Prompt once, before taking the state lock, when a key will be written.
    let key_password = if key_out.is_some() {
        Some(password(&f)?)
    } else {
        None
    };

    let file = f.require("file")?.to_string();
    // Bounded read before parsing (M6).
    let raw = Zeroizing::new(guardsync_desktop::courier::read_file_capped(
        std::path::Path::new(&file),
        MAX_PAIRING_FILE_BYTES,
    )?);
    let raw = std::str::from_utf8(&raw)
        .map_err(|_| DesktopError::Malformed("pairing file is not UTF-8"))?;
    let signed: SignedPairing = serde_json::from_str(raw)
        .map_err(|_| DesktopError::Malformed("pairing file is not a SignedPairing JSON object"))?;
    let now = f.num::<i64>("now-unix", now_unix())?;
    let payload = signed.verify(now)?;
    // u64::MAX is reserved (no valid next counter): reject before any key is written.
    if payload.counter == u64::MAX {
        return Err(guardsync::Error::Replay.into());
    }

    let signer = payload.identity_public_b64.clone();
    let signer_bytes = parse_b64_32(&signer)?;
    let fp = fingerprint(&signer_bytes);

    // Revocation is enforced here too (verify used to bypass it).
    let revocations = match f.path("revocations") {
        Some(path) => load_revocations(&path)?,
        None => guardsync::pairing::RevocationSet::default(),
    };
    if revocations.is_revoked_key(&signer_bytes)
        || revocations.is_revoked_device(&payload.syncthing_device_id)
    {
        return Err(guardsync::Error::Revoked.into());
    }

    // Persisted replay marks next to the identity (verify-local namespace per sender).
    let state_dir = f.path("dir").unwrap_or_else(default_data_dir);
    if let Some(out) = &key_out {
        reject_protected_output(out, &state_dir)?;
    }
    // Use the real pairing id if the caller knows it; otherwise a verify-local namespace
    // per sender. Only the explicit namespace is written by `receive-pairing`, so a check
    // there is meaningful on its own; the verify-local namespace becomes meaningful only
    // because a successful `--key-out` below records its mark there.
    let explicit_pairing_id = f.get("pairing-id").is_some();
    let verify_pid = match f.get("pairing-id") {
        Some(s) => parse_id_32(s)?,
        None => verify_pairing_namespace(&signer_bytes),
    };
    // The pairing state is authenticated under the identity secret: checking it requires
    // the password. Without one we say so instead of pretending it was checked.
    let state_identity = match &key_password {
        Some(pwd) => Some(load_identity_with_generation(&state_dir, pwd)?),
        None => {
            if let Some(local) = f.get("local-identity") {
                parse_b64_32(local)?;
            }
            None
        }
    };
    // Open (never create: missing state is a rollback signal) and check coverage. The
    // store is kept so a successful `--key-out` can record its mark in the same pass.
    let mut store_opt = match &state_identity {
        Some((identity, generation)) => {
            let store = guardsync_desktop::PairingReplayStore::open_for_identity(
                &state_dir,
                identity,
                *generation,
            )?;
            if store.is_covered(&verify_pid, &signer_bytes, payload.counter) {
                return Err(guardsync::Error::Replay.into());
            }
            Some(store)
        }
        None => None,
    };
    let store_consulted = store_opt.is_some();

    // The safety number must be computed over (LOCAL identity, signer) - the same pair the
    // peer computes. Using (--peer, signer) when --peer IS the signer produced
    // safety(peer, peer), which can never match what the peer printed.
    let safety = match f.get("peer") {
        Some(peer) => {
            let peer_bytes = parse_b64_32(peer)?;
            if peer_bytes != signer_bytes {
                return Err(DesktopError::Malformed(
                    "--peer does not match the payload signer identity",
                ));
            }
            let local_b64 = match f.get("local-identity") {
                Some(s) => {
                    parse_b64_32(s)?;
                    s.to_string()
                }
                None => match &state_identity {
                    Some((identity, _)) => b64e(&identity.public_bytes()),
                    None => {
                        return Err(DesktopError::Usage(
                            "computing the safety number requires --local-identity <b64> \
                             (or --key-out with a password to load the local identity from \
                             --dir)"
                                .to_string(),
                        ))
                    }
                },
            };
            Some(pair_safety_number(&local_b64, &signer)?)
        }
        None => None,
    };

    // `--key-out` is the durable consumption of this payload, so it happens (and its
    // replay mark is recorded) BEFORE the summary is printed: the printed
    // `replay_checked` then describes protection that actually exists. Without
    // `--key-out` verify only checks, and in the default verify-local namespace that
    // check alone cannot block a later run, so `replay_checked` honestly stays false
    // there. An explicit `--pairing-id` checks the namespace `receive-pairing` writes,
    // so it stays true even without `--key-out`.
    let mut replay_recorded = false;
    if let (Some(key_out_path), Some(pwd)) = (&key_out, &key_password) {
        // `pairing_secret` has two incompatible meanings; never guess.
        if pairing_secret_kind(payload.pairing_secret.as_str()) != PairingSecretKind::SealedGsk1 {
            return Err(DesktopError::Malformed(
                "pairing_secret is a raw pairing secret, not a sealed GSK1 blob; \
                 use receive-pairing for raw QR payloads",
            ));
        }
        let sealed = b64d(payload.pairing_secret.as_str())?;
        let secret = guardsync::keystore::open_secret(pwd, PAIRING_SECRET_AAD, &sealed)?;
        let outcome =
            write_key_file_with_options(key_out_path, pwd, &secret, f.flag("reset-replay"))?;
        if let Some(moved) = outcome.moved_replay_state {
            eprintln!(
                "old replay state moved aside to {} (empty queue assumed)",
                sanitize_terminal(&moved.display().to_string())
            );
        }
        // Record the mark only after the key file is durably written, then anchor the
        // new state generation in the sealed identity (the store is dropped first, so
        // re-anchoring takes the locks in the fixed identity-then-pairing order). If
        // anchoring fails the state is ahead and fails closed, like `receive-pairing`.
        if let (Some(store), Some((identity, _))) = (store_opt.as_mut(), &state_identity) {
            let new_generation = store.mark(&verify_pid, &signer_bytes, payload.counter, now)?;
            drop(store_opt.take());
            let anchored =
                guardsync_desktop::reanchor_pairing_replay(&state_dir, identity, pwd, true)?;
            if anchored != new_generation {
                return Err(DesktopError::Malformed(
                    "pairing replay generation could not be anchored in the identity",
                ));
            }
            replay_recorded = true;
        }
        eprintln!(
            "courier key file written to {}",
            sanitize_terminal(&key_out_path.display().to_string())
        );
    }
    let replay_checked = store_consulted && (explicit_pairing_id || replay_recorded);

    // A valid signature only proves the payload is self-consistent; it does not prove the
    // peer is who they claim. `--peer` merely computes the safety number - only an explicit
    // `--confirm-safety-number` (after an out-of-band comparison) marks it confirmed.
    let safety_number_computed = safety.is_some();
    let safety_number_confirmed = confirmed && safety_number_computed;
    if f.flag("json") {
        let summary = serde_json::json!({
            "signature_verified": true,
            "safety_number_computed": safety_number_computed,
            "safety_number_confirmed": safety_number_confirmed,
            "replay_checked": replay_checked,
            "peer_identity_b64": &signer,
            "fingerprint": fp,
            "device_name": &payload.device_name,
            "syncthing_device_id": &payload.syncthing_device_id,
            "created_unix": payload.created_unix,
            "expires_unix": payload.expires_unix,
            "counter": payload.counter,
            "has_syncthing_api_key": payload.syncthing_api_key_b64.is_some(),
            "safety_number": safety,
        });
        println!(
            "{}",
            serde_json::to_string_pretty(&summary).map_err(|_| DesktopError::Serde)?
        );
    } else {
        println!(
            "pairing from {} ({}) - signature verified{}",
            sanitize_terminal(&payload.device_name),
            sanitize_terminal(&payload.syncthing_device_id),
            if safety_number_confirmed {
                ", safety number CONFIRMED"
            } else if safety_number_computed {
                ", peer UNVERIFIED (safety number computed; compare it out-of-band, then \
                 pass --confirm-safety-number)"
            } else {
                ", peer UNVERIFIED (self-signed; compare the safety number out-of-band)"
            }
        );
        println!("peer identity (public): {}", sanitize_terminal(&signer));
        println!("identity fingerprint: {fp}");
        println!(
            "created={} expires={} counter={} has_syncthing_api_key={}",
            payload.created_unix,
            payload.expires_unix,
            payload.counter,
            payload.syncthing_api_key_b64.is_some()
        );
        if let Some(s) = &safety {
            println!("safety number (compare out-of-band): {s}");
        }
    }

    Ok(())
}

/// Verify-local replay namespace for one sender (verify has no pairing id in scope).
fn verify_pairing_namespace(signer: &[u8; KEY_LEN]) -> [u8; KEY_LEN] {
    let mut material = Vec::with_capacity(15 + KEY_LEN);
    material.extend_from_slice(b"guardsync-verify");
    material.extend_from_slice(signer);
    let digest = sha512(&material);
    let mut out = [0u8; KEY_LEN];
    out.copy_from_slice(&digest[..KEY_LEN]);
    out
}

// ---------------------------------------------------------------------------------------------
// send / receive / status
// ---------------------------------------------------------------------------------------------

fn print_send_help() {
    println!(
        "send --dir DIR --key-file FILE (--message TEXT | --message-file PATH)\n\
         \x20    [--password-file PATH | --password-stdin]\n\
         \n\
         Seals one message with AES-256-GCM-SIV and writes a random-named opaque envelope\n\
         into DIR atomically (temp file + rename). A monotonic sender counter is persisted\n\
         next to the key file before the envelope is written.\n\
         \n\
         TEXT messages appear in process argv / shell history; prefer --message-file for\n\
         sensitive content."
    );
}

fn cmd_send(args: &[String]) -> guardsync_desktop::Result<()> {
    let f = Flags::parse(args);
    if f.flag("help") {
        print_send_help();
        return Ok(());
    }
    f.ensure_only(&[
        "dir",
        "key-file",
        "message",
        "message-file",
        "password-file",
        "password-stdin",
        "help",
    ])?;

    let dir = PathBuf::from(f.require("dir")?);
    let key_file = PathBuf::from(f.require("key-file")?);
    if paths_overlap(&dir, &key_file) {
        return Err(DesktopError::Usage(
            "the key file must not be inside the courier directory".to_string(),
        ));
    }
    let message: Zeroizing<Vec<u8>> = match (f.get("message"), f.get("message-file")) {
        (Some(text), None) => Zeroizing::new(text.as_bytes().to_vec()),
        (None, Some(path)) => Zeroizing::new(guardsync_desktop::courier::read_file_capped(
            std::path::Path::new(path),
            guardsync_desktop::courier::MAX_MESSAGE_BYTES as u64,
        )?),
        _ => {
            return Err(DesktopError::Usage(
                "provide exactly one of --message TEXT or --message-file PATH".to_string(),
            ))
        }
    };
    let pwd = password(&f)?;
    let outcome = send_message(&dir, &key_file, &pwd, &message)?;
    println!(
        "envelope: {}",
        sanitize_terminal(&outcome.path.display().to_string())
    );
    println!("counter: {}", outcome.counter);
    Ok(())
}

fn print_receive_help() {
    println!(
        "receive --dir DIR --key-file FILE [--keep] [--raw] [--now-unix N]\n\
         \x20    [--replay-skew-secs N] [--password-file PATH | --password-stdin]\n\
         \n\
         Lists envelopes in DIR, authenticates each one, checks it against the persisted\n\
         and authenticated ReplayCache high-water mark, prints the message to stdout ONLY\n\
         after successful authentication, then deletes it. By default control characters in\n\
         the message are escaped; --raw writes the bytes verbatim. --keep leaves the file in\n\
         place (it will be rejected as a replay next time). Failures are reported on stderr;\n\
         no plaintext is printed for them."
    );
}

fn cmd_receive(args: &[String]) -> guardsync_desktop::Result<()> {
    let f = Flags::parse(args);
    if f.flag("help") {
        print_receive_help();
        return Ok(());
    }
    f.ensure_only(&[
        "dir",
        "key-file",
        "keep",
        "raw",
        "now-unix",
        "replay-skew-secs",
        "password-file",
        "password-stdin",
        "help",
    ])?;

    let dir = PathBuf::from(f.require("dir")?);
    let key_file = PathBuf::from(f.require("key-file")?);
    if paths_overlap(&dir, &key_file) {
        return Err(DesktopError::Usage(
            "the key file must not be inside the courier directory".to_string(),
        ));
    }
    let keep = f.flag("keep");
    let raw = f.flag("raw");
    let now = f.num::<i64>("now-unix", now_unix())?;
    let skew = f.num::<i64>("replay-skew-secs", DEFAULT_COURIER_SKEW_SECS)?;
    let pwd = password(&f)?;

    let mut stdout = std::io::stdout().lock();
    let report = receive_envelopes(&dir, &key_file, &pwd, keep, now, skew, raw, &mut stdout)?;
    eprintln!(
        "received {} failed {} kept {} deleted {} deferred {} quarantined {}",
        report.received,
        report.failed,
        report.kept,
        report.deleted,
        report.skipped,
        report.quarantined
    );
    for failure in &report.failures {
        eprintln!("failed: {}: {}", failure.file, failure.error);
    }
    if report.received == 0 && !report.failures.is_empty() {
        return Err(DesktopError::Malformed("no envelope received"));
    }
    Ok(())
}

fn print_status_help() {
    println!(
        "status --dir DIR\n\
         \n\
         Prints the number of envelope files in DIR and the age (seconds) of the oldest and\n\
         newest envelope (modification time). No secrets are read."
    );
}

fn cmd_status(args: &[String]) -> guardsync_desktop::Result<()> {
    let f = Flags::parse(args);
    if f.flag("help") {
        print_status_help();
        return Ok(());
    }
    f.ensure_only(&["dir", "help"])?;
    let dir = PathBuf::from(f.require("dir")?);
    let status = queue_status(&dir)?;
    println!(
        "courier directory: {}",
        sanitize_terminal(&dir.display().to_string())
    );
    println!("envelopes: {}", status.count);
    match (&status.oldest, status.oldest_age_secs) {
        (Some(path), Some(age)) => {
            println!(
                "oldest: {} ({} s old)",
                sanitize_terminal(&path.display().to_string()),
                age
            )
        }
        _ => println!("oldest: none"),
    }
    match (&status.newest, status.newest_age_secs) {
        (Some(path), Some(age)) => {
            println!(
                "newest: {} ({} s old)",
                sanitize_terminal(&path.display().to_string()),
                age
            )
        }
        _ => println!("newest: none"),
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// safety
// ---------------------------------------------------------------------------------------------

fn print_safety_help() {
    println!(
        "safety <a-b64> <b-b64>\n\
         \n\
         Prints the 60-digit safety number for two 32-byte Ed25519 identity public keys\n\
         (base64url, no padding). Compare it out-of-band; it is order-independent."
    );
}

fn cmd_safety(args: &[String]) -> guardsync_desktop::Result<()> {
    let mut positional = Vec::new();
    for a in args {
        if a == "--help" || a == "-h" {
            print_safety_help();
            return Ok(());
        }
        if a.starts_with("--") {
            return Err(DesktopError::Usage(format!("unknown option `{a}`")));
        }
        positional.push(a.as_str());
    }
    if positional.len() != 2 {
        return Err(DesktopError::Usage(
            "safety requires exactly two base64url identity keys".to_string(),
        ));
    }
    let a = parse_b64_32(positional[0])?;
    let b = parse_b64_32(positional[1])?;
    println!("{}", safety_number(&a, &b));
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// identity / receive-pairing (local-first receiver)
// ---------------------------------------------------------------------------------------------

fn print_identity_help() {
    println!(
        "identity [--dir DIR] [--password-file PATH | --password-stdin]\n\
         \x20    [--no-persist | --recover [--replace] | --init-replay\n\
         \x20     | --reanchor-replay --confirm]\n\
         \n\
         Creates or loads the local sealed identity (GSK1/AES-256 under your password) and\n\
         prints ONLY its non-secret Ed25519 public key (base64url).\n\
         --no-persist generates a throwaway identity in memory and prints its public key.\n\
         --recover explicitly restores a crash-left identity backup (never automatic);\n\
         \x20 --replace also replaces a present-but-corrupt primary (kept as .corrupt-<id>).\n\
         --init-replay explicitly creates missing pairing replay state for an existing\n\
         identity after you verified there was no rollback (never done automatically).\n\
         --reanchor-replay --confirm recovers a crash between a replay-state commit and the\n\
         identity generation write: it raises the identity generation to the (authenticated)\n\
         state generation. It refuses to lower it (a rollback is not a crash)."
    );
}

fn cmd_identity(args: &[String]) -> guardsync_desktop::Result<()> {
    let f = Flags::parse(args);
    if f.flag("help") {
        print_identity_help();
        return Ok(());
    }
    f.ensure_only(&[
        "dir",
        "password-file",
        "password-stdin",
        "no-persist",
        "recover",
        "replace",
        "init-replay",
        "reanchor-replay",
        "confirm",
        "help",
    ])?;
    let dir = f.path("dir").unwrap_or_else(default_data_dir);

    let no_persist = f.flag("no-persist");
    let recover = f.flag("recover");
    let replace = f.flag("replace");
    let init_replay = f.flag("init-replay");
    let reanchor = f.flag("reanchor-replay");
    let confirm = f.flag("confirm");
    if no_persist && (recover || init_replay || replace || reanchor) {
        return Err(DesktopError::Usage(
            "--no-persist is mutually exclusive with the recovery modes".to_string(),
        ));
    }
    if [recover, init_replay, reanchor]
        .iter()
        .filter(|flag| **flag)
        .count()
        > 1
    {
        return Err(DesktopError::Usage(
            "--recover, --init-replay and --reanchor-replay are mutually exclusive".to_string(),
        ));
    }
    if replace && !recover {
        return Err(DesktopError::Usage(
            "--replace requires --recover".to_string(),
        ));
    }
    if confirm && !reanchor {
        return Err(DesktopError::Usage(
            "--confirm requires --reanchor-replay".to_string(),
        ));
    }
    if reanchor && !confirm {
        return Err(DesktopError::Usage(
            "--reanchor-replay requires --confirm (it rewrites the identity generation)"
                .to_string(),
        ));
    }
    if no_persist {
        let id = generate_identity()?;
        println!("{}", b64e(&id.public_bytes()));
        return Ok(());
    }

    let pwd = password(&f)?;
    let id = if recover {
        guardsync_desktop::recover_identity_from_backup_with(&dir, &pwd, replace)?
    } else if init_replay {
        let (id, generation) = load_identity_with_generation(&dir, &pwd)?;
        guardsync_desktop::PairingReplayStore::initialize(&dir, &id, generation)?;
        id
    } else if reanchor {
        let id = load_identity(&dir, &pwd)?;
        let generation = guardsync_desktop::reanchor_pairing_replay(&dir, &id, &pwd, true)?;
        eprintln!("pairing replay state re-anchored at generation {generation}");
        id
    } else {
        load_or_create_identity(&dir, &pwd)?
    };
    println!("{}", b64e(&id.public_bytes()));
    eprintln!(
        "local identity sealed (AES-256) at {}",
        sanitize_terminal(
            &dir.join(guardsync_desktop::IDENTITY_FILE_NAME)
                .display()
                .to_string()
        )
    );
    Ok(())
}

fn print_receive_pairing_help() {
    println!(
        "receive-pairing [--sealed FILE | --inbox DIR] [--sender PUB_B64] [--pairing-id B64|HEX]\n\
         \x20    [--password-file PATH | --password-stdin] [--password-env NAME]\n\
         \x20    [--revocations FILE] [--identity-dir DIR] [--replay-cap N]\n\
         \x20    [--replay-skew-secs N] [--now-unix N] [--json]\n\
         \x20    [--seal-out FILE --confirm-safety-number]\n\
         \n\
         Verifies sealed pairing payload(s) locally (AES-256 open, Ed25519 verify_strict,\n\
         expiry, revocation, persisted replay marks) and prints non-secret summaries.\n\
         --sealed uses the persisted replay state next to --identity-dir. WITHOUT\n\
         --seal-out it verifies and prints only: no durable output is produced, so the\n\
         replay mark is NOT consumed and a later --seal-out run still works. --seal-out\n\
         writes the received secret as a standard courier key file (only with --sealed),\n\
         requires --confirm-safety-number (compare the printed safety number out-of-band\n\
         first), and commits the replay mark only after the key is durably written.\n\
         --reset-replay with --seal-out replaces a replay sidecar belonging to a\n\
         DIFFERENT key (only after emptying the courier queue).\n\
         Progress is drawn on stderr. Nothing is fetched from any server."
    );
}

fn cmd_receive_pairing(args: &[String]) -> guardsync_desktop::Result<()> {
    let f = Flags::parse(args);
    if f.flag("help") {
        print_receive_pairing_help();
        return Ok(());
    }
    f.ensure_only(&[
        "sealed",
        "inbox",
        "sender",
        "pairing-id",
        "password-file",
        "password-stdin",
        "password-env",
        "revocations",
        "identity-dir",
        "replay-cap",
        "replay-skew-secs",
        "now-unix",
        "seal-out",
        "confirm-safety-number",
        "reset-replay",
        "json",
        "help",
    ])?;

    // ---- validate every argument combination BEFORE creating/opening an identity ----
    let sealed_arg = f.path("sealed");
    let inbox_arg = f.path("inbox");
    match (&sealed_arg, &inbox_arg) {
        (Some(_), None) | (None, Some(_)) => {}
        _ => {
            return Err(DesktopError::Usage(
                "provide exactly one of --sealed FILE or --inbox DIR".to_string(),
            ))
        }
    }
    let seal_out = f.path("seal-out");
    if f.flag("reset-replay") && seal_out.is_none() {
        return Err(DesktopError::Usage(
            "--reset-replay requires --seal-out".to_string(),
        ));
    }
    if seal_out.is_some() && inbox_arg.is_some() {
        return Err(DesktopError::Usage(
            "--seal-out requires --sealed (one verified pairing); an inbox pass discards the \
             received secrets and cannot seal them"
                .to_string(),
        ));
    }
    if seal_out.is_some() && !f.flag("confirm-safety-number") {
        return Err(DesktopError::Usage(
            "--seal-out requires --confirm-safety-number: compare the printed safety number \
             out-of-band first"
                .to_string(),
        ));
    }
    let explicit_pid = match f.get("pairing-id") {
        Some(s) => Some(parse_id_32(s)?),
        None => None,
    };
    if let Some(sender) = f.get("sender") {
        parse_b64_32(sender)?;
    }
    let replay_cap = f.num::<usize>("replay-cap", DEFAULT_REPLAY_CAP)?;
    let replay_skew = f.num::<i64>("replay-skew-secs", DEFAULT_REPLAY_SKEW_SECS)?;
    let now = f.num::<i64>("now-unix", now_unix())?;

    // ---- same user-set password both ends; never argv; never logged ----
    let pwd_env = f
        .get("password-env")
        .unwrap_or(PASSWORD_ENV_VAR)
        .to_string();
    // Offers the terminal prompt too (no echo), matching the global help.
    let pwd = read_password(
        &pwd_env,
        f.path("password-file").as_deref(),
        f.flag("password-stdin"),
    )?;

    // ---- local identity (secret sealed locally; nothing sent out) ----
    let id_dir = f.path("identity-dir").unwrap_or_else(default_data_dir);
    if let Some(out) = &seal_out {
        reject_protected_output(out, &id_dir)?;
    }
    if let Some(inbox) = &inbox_arg {
        if paths_overlap(&id_dir, inbox) {
            return Err(DesktopError::Usage(
                "--identity-dir must not be the inbox (or inside it): replay state would be \
                 peer-writable"
                    .to_string(),
            ));
        }
    }
    let identity = load_or_create_identity(&id_dir, &pwd)?;
    let our_pub = b64e(&identity.public_bytes());

    // ---- pairing id: explicit 32-byte id, or pairing_id(our_pub, sender_pub) ----
    let sender_pub = f.get("sender");
    let pairing_id = resolve_pairing_id(&our_pub, sender_pub, explicit_pid.as_ref())?;

    // ---- revocations (local, non-secret) ----
    let revocations = match f.path("revocations") {
        Some(p) => load_revocations(&p)?,
        None => guardsync::pairing::RevocationSet::default(),
    };

    // keep a zeroized copy for optional LOCAL re-sealing; never logged; dropped at end
    let password_copy = pwd.clone();
    // Replay state is stored next to the local identity, never in the inbox.
    let mut rx =
        Receiver::new(identity, pwd, replay_cap, replay_skew).with_pairing_state_dir(&id_dir);
    *rx.revocation_set_mut() = revocations;

    let json_out = f.flag("json");

    match (sealed_arg, inbox_arg) {
        (Some(sealed_path), None) => {
            // Bounded read before parsing/KDF (M6).
            let raw = Zeroizing::new(guardsync_desktop::courier::read_file_capped(
                &sealed_path,
                guardsync_desktop::MAX_INBOX_FILE_BYTES,
            )?);
            let raw = std::str::from_utf8(&raw)
                .map_err(|_| DesktopError::Malformed("sealed file is not UTF-8"))?;
            let sealed = extract_sealed_public(raw);
            let mut progress = Progress::new("receiving pairing", 1);
            // Persisted replay marks: re-running cannot re-import the same payload. The
            // summary is shown BEFORE the seal-out, and the seal-out happens before the
            // mark is committed.
            let mut summary_printed = false;
            let result = if seal_out.is_some() {
                // Durable output: commit the replay mark only after the key is written.
                rx.receive_pairing_persisted_then(&sealed, &pairing_id, now, |vp| {
                    emit_summary(&vp.summary, json_out)?;
                    summary_printed = true;
                    maybe_seal_out(
                        vp,
                        &seal_out,
                        password_copy.as_slice(),
                        f.flag("reset-replay"),
                    )
                })
            } else {
                // No durable output: verify and check persisted marks WITHOUT consuming
                // them, so a later --seal-out run can still use this safety number.
                rx.receive_pairing_preview(&sealed, &pairing_id, now)
            };
            match result {
                Ok(vp) => {
                    progress.finish(Some("verified"));
                    if !summary_printed {
                        emit_summary(&vp.summary, json_out)?;
                    }
                }
                Err(e) => {
                    progress.finish(Some("failed"));
                    return Err(e);
                }
            }
        }
        (None, Some(inbox)) => {
            let mut progress = Progress::new("receiving inbox", 0);
            let report = rx.receive_inbox(&inbox, &pairing_id, now, &mut progress);
            progress.finish(Some("done"));
            if json_out {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&report).map_err(|_| DesktopError::Serde)?
                );
            } else {
                for s in &report.received {
                    emit_summary(s, false)?;
                }
                eprintln!(
                    "summary: {} received, {} failed, {} total, {} deferred, {} already \
                     imported, {} quarantined (local inbox; no secrets logged)",
                    report.received.len(),
                    report.failed.len(),
                    report.total,
                    report.skipped,
                    report.stale_removed,
                    report.quarantined
                );
                for failed in &report.failed {
                    eprintln!("failed: {}: {}", failed.file, failed.error);
                }
            }
            if !report.failed.is_empty() && report.received.is_empty() {
                return Err(DesktopError::Malformed("no pairing received"));
            }
        }
        _ => {
            return Err(DesktopError::Usage(
                "provide exactly one of --sealed FILE or --inbox DIR".to_string(),
            ))
        }
    }
    Ok(())
}

fn emit_summary(
    s: &guardsync_desktop::PairingSummary,
    json: bool,
) -> guardsync_desktop::Result<()> {
    if json {
        // serde_json escapes C0 controls but emits Cf characters (e.g. bidi overrides)
        // verbatim: this is machine-readable data, NOT guaranteed terminal-safe. Pipe it.
        let out = serde_json::to_string(s).map_err(|_| DesktopError::Serde)?;
        println!("{out}");
    } else {
        // Non-secret fields only; every peer-controlled string is escaped (M10).
        println!(
            "pairing from {} ({}) - signature verified; peer UNVERIFIED unless you compared \
             the safety number out-of-band",
            sanitize_terminal(&s.device_name),
            sanitize_terminal(&s.syncthing_device_id)
        );
        println!(
            "peer identity (public): {}",
            sanitize_terminal(&s.peer_identity_b64)
        );
        println!("safety number (compare out-of-band): {}", s.safety_number);
        println!(
            "created={} expires={} counter={} has_syncthing_api_key={}",
            s.created_unix, s.expires_unix, s.counter, s.has_syncthing_api_key
        );
    }
    Ok(())
}

fn maybe_seal_out(
    vp: &guardsync_desktop::VerifiedPairing,
    out: &Option<PathBuf>,
    user_password: &[u8],
    reset_replay: bool,
) -> guardsync_desktop::Result<()> {
    if let Some(path) = out {
        // Write a REAL courier key file (matching AAD + replay sidecar), so `send`/`receive`
        // can actually use it.
        let outcome = vp.write_courier_key_file_with_options(path, user_password, reset_replay)?;
        if let Some(moved) = outcome.moved_replay_state {
            eprintln!(
                "old replay state moved aside to {} (empty queue assumed)",
                sanitize_terminal(&moved.display().to_string())
            );
        }
        eprintln!(
            "sealed courier key file (AES-256, local) written to {}",
            sanitize_terminal(&path.display().to_string())
        );
    }
    Ok(())
}

fn extract_sealed_public(contents: &str) -> String {
    let trimmed = contents.trim();
    if trimmed.starts_with('{') {
        if let Ok(v) = serde_json::from_str::<serde_json::Value>(trimmed) {
            if let Some(s) = v.get("sealed").and_then(|x| x.as_str()) {
                return s.trim().to_string();
            }
        }
    }
    trimmed.to_string()
}

// ---------------------------------------------------------------------------------------------
// gui
// ---------------------------------------------------------------------------------------------

fn print_gui_help() {
    println!(
        "gui (or --gui)\n\
         \n\
         Opens the GuardSync desktop GUI. It opens a desktop window; requires a graphical\n\
         session. On a headless machine it reports an error on stderr and exits non-zero\n\
         instead of panicking. No options are accepted except --help."
    );
}

/// What `gui` does after its arguments are parsed.
#[derive(Debug, PartialEq, Eq)]
enum GuiAction {
    Launch,
    Help,
}

/// Parse `gui` arguments. Kept separate from launching so it is unit-testable without
/// opening a window.
fn parse_gui_args(args: &[String]) -> guardsync_desktop::Result<GuiAction> {
    // `-h` is help here, as at the top level and in `safety` (the generic flag parser
    // would otherwise treat it as an unknown `-h` option).
    if args.iter().any(|a| a == "-h") {
        return Ok(GuiAction::Help);
    }
    let f = Flags::parse(args);
    if f.flag("help") {
        return Ok(GuiAction::Help);
    }
    f.ensure_only(&["help"])?;
    Ok(GuiAction::Launch)
}

fn cmd_gui(args: &[String]) -> guardsync_desktop::Result<()> {
    match parse_gui_args(args)? {
        GuiAction::Help => {
            print_gui_help();
            Ok(())
        }
        GuiAction::Launch => launch_gui(),
    }
}

/// Launch the desktop GUI and turn any failure (headless session, eframe/winit error or
/// panic inside the GUI runtime) into a clear error instead of a panic.
fn launch_gui() -> guardsync_desktop::Result<()> {
    let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(
        guardsync_desktop::gui::run_gui,
    ));
    match outcome {
        Ok(Ok(())) => Ok(()),
        Ok(Err(e)) => Err(gui_start_error(&e.to_string())),
        Err(payload) => {
            let message = payload
                .downcast_ref::<&str>()
                .map(|s| (*s).to_string())
                .or_else(|| payload.downcast_ref::<String>().cloned())
                .unwrap_or_else(|| "unknown panic".to_string());
            Err(gui_start_error(&message))
        }
    }
}

fn gui_start_error(detail: &str) -> DesktopError {
    DesktopError::Io(std::io::Error::other(format!(
        "could not start the desktop GUI: {} (it opens a desktop window; a graphical session \
         is required)",
        sanitize_terminal(detail)
    )))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(tag: &str) -> PathBuf {
        let path = std::env::temp_dir().join(format!("gsd-main-{}-{tag}", std::process::id()));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).unwrap();
        path
    }

    #[test]
    fn pairing_counter_fails_closed_when_primary_missing_but_backup_exists() {
        let dir = temp_dir("counter-bak");
        let path = dir.join(PAIRING_COUNTER_STATE_FILE);
        std::fs::write(&path, b"5").unwrap();
        std::fs::copy(&path, guardsync_desktop::courier::backup_path(&path)).unwrap();
        std::fs::remove_file(&path).unwrap();
        assert!(
            next_pairing_counter(&dir, None).is_err(),
            "must not guess a counter when only the backup remains"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn pairing_counter_uses_max_of_primary_and_backup() {
        let dir = temp_dir("counter-max");
        let path = dir.join(PAIRING_COUNTER_STATE_FILE);
        std::fs::write(&path, b"3").unwrap();
        std::fs::write(guardsync_desktop::courier::backup_path(&path), b"5").unwrap();
        assert_eq!(next_pairing_counter(&dir, None).unwrap(), 6);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn gui_parsing_accepts_help_and_rejects_unknown_options() {
        assert_eq!(parse_gui_args(&[]).unwrap(), GuiAction::Launch);
        assert_eq!(
            parse_gui_args(&["--help".to_string()]).unwrap(),
            GuiAction::Help
        );
        // L11: `-h` is help for `gui`, as at the top level / in `safety`.
        assert_eq!(
            parse_gui_args(&["-h".to_string()]).unwrap(),
            GuiAction::Help
        );
        assert!(
            parse_gui_args(&["--bogus".to_string()]).is_err(),
            "the gui command must reject options it does not understand"
        );
    }

    #[test]
    fn gui_command_and_gui_flag_route_to_help_without_launching() {
        // Both spellings must reach the GUI command; --help keeps the test window-free.
        assert!(run(&["gui".to_string(), "--help".to_string()]).is_ok());
        assert!(run(&["--gui".to_string(), "--help".to_string()]).is_ok());
        assert!(run(&["gui".to_string(), "-h".to_string()]).is_ok());
        assert!(run(&["--gui".to_string(), "-h".to_string()]).is_ok());
    }

    #[test]
    fn protected_output_paths_are_rejected() {
        // L18: an output path must never overwrite the identity or its replay state
        // (e.g. `pair --out identity.gsk1` inside the identity directory).
        let id_dir = temp_dir("protected-out");
        let rejected = [
            id_dir.join(guardsync_desktop::IDENTITY_FILE_NAME),
            guardsync_desktop::courier::backup_path(
                &id_dir.join(guardsync_desktop::IDENTITY_FILE_NAME),
            ),
            id_dir.join(guardsync_desktop::PAIRING_REPLAY_STATE_FILE),
            id_dir.join(guardsync_desktop::PAIRING_REPLAY_LOCK_FILE),
            id_dir.join(guardsync_desktop::IDENTITY_LOCK_FILE),
            id_dir.join("pairing-counter.state"),
            id_dir.clone(), // the directory itself contains the protected files
            // `..` aliases must not bypass the check.
            id_dir.join("sub").join("..").join("identity.gsk1"),
        ];
        for out in &rejected {
            assert!(
                reject_protected_output(out, &id_dir).is_err(),
                "must reject protected output {out:?}"
            );
        }
        // Ordinary outputs elsewhere (and a sibling inside a subdirectory) are allowed.
        assert!(reject_protected_output(&id_dir.join("pairing.signed.json"), &id_dir).is_ok());
        let outside = id_dir
            .parent()
            .unwrap()
            .join(format!("gsd-outside-{}", std::process::id()))
            .join("identity.gsk1");
        assert!(reject_protected_output(&outside, &id_dir).is_ok());
        let _ = std::fs::remove_dir_all(&id_dir);
    }
}
