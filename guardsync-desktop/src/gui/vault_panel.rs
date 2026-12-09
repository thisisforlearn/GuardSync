//! Vault panel: local identity directory, lock status and explicit recovery hints.
//!
//! This panel is deliberately **read-only**: it never creates, replaces or repairs an
//! identity, and it never displays file contents. `identity.gsk1` is a sealed keystore
//! blob; only its metadata (size, modification time) is shown here.
//!
//! Validating the sealed identity requires the password and goes through the public
//! `guardsync-desktop` API (`load_identity_with_generation`). When no password is entered
//! the panel says so honestly and only checks file presence and shape.

use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, TryRecvError};
use std::time::Duration;

// `egui` is not a direct dependency of this crate: it comes through `eframe`.
use eframe::egui;
use zeroize::{Zeroize, Zeroizing};

use crate::gui::theme::Theme;
use crate::gui::widgets::clear_text_edit_undoer;
use crate::gui::{Status, StatusKind};

/// How often the UI repaints while a check worker is pending.
const POLL_INTERVAL: Duration = Duration::from_millis(100);

/// Stable id source for the password field (its undo history must be clearable on demand).
const VAULT_PASSWORD_ID_SOURCE: &str = "guardsync-vault-password";

/// Stable [`egui::Id`] of the vault password field.
fn vault_password_id() -> egui::Id {
    egui::Id::unique(VAULT_PASSWORD_ID_SOURCE)
}

/// One in-flight identity check; the channel disconnects when the worker exits.
struct CheckJob {
    /// Result channel polled by the UI: validated generation, or a secret-free error.
    rx: mpsc::Receiver<Result<u64, String>>,
    /// Directory snapshot taken when the check started (drives the recovery notes).
    info: DirInfo,
}

/// Non-secret metadata about one expected file in the identity directory.
///
/// Nothing in here is derived from file *contents*; it comes from `symlink_metadata`
/// only, so it can never leak a sealed secret.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FileInfo {
    /// Whether an entry with this name exists (of any type).
    pub exists: bool,
    /// Whether it is a regular file (symlinks are not followed).
    pub is_file: bool,
    /// Whether it is a symlink (the identity loader refuses those).
    pub is_symlink: bool,
    /// Size in bytes (`0` when missing or not meaningful).
    pub len: u64,
    /// Modification time as seconds since the Unix epoch, when the platform reports it.
    pub modified_unix: Option<u64>,
    /// Whether a regular file is larger than the size cap its reader enforces.
    pub oversized: bool,
}

/// Read-only snapshot of the files the vault panel cares about.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DirInfo {
    /// Whether the directory itself exists and is a directory.
    pub dir_exists: bool,
    /// `identity.gsk1` (sealed local identity).
    pub identity: FileInfo,
    /// `identity.gsk1.bak` (crash-left backup; recovery is always explicit).
    pub identity_backup: FileInfo,
    /// `pairing-replay.state` (anti-replay high-water marks anchored to the identity).
    pub replay_state: FileInfo,
}

/// Inspect the identity directory **without reading any file contents**.
///
/// Pure with respect to process state: it only stats the expected paths below `path`
/// (`identity.gsk1`, its `.bak` sibling and `pairing-replay.state`) and never creates,
/// opens for reading or modifies anything. Missing entries are reported as missing; an
/// unreadable or absent directory simply yields `dir_exists: false`.
pub fn inspect_dir(path: &std::path::Path) -> DirInfo {
    DirInfo {
        dir_exists: path.is_dir(),
        identity: inspect_file(
            &path.join(crate::IDENTITY_FILE_NAME),
            crate::MAX_IDENTITY_FILE_BYTES,
        ),
        identity_backup: inspect_file(
            &crate::courier::backup_path(&path.join(crate::IDENTITY_FILE_NAME)),
            crate::MAX_IDENTITY_FILE_BYTES,
        ),
        replay_state: inspect_file(
            &path.join(crate::PAIRING_REPLAY_STATE_FILE),
            crate::MAX_PAIRING_STATE_BYTES,
        ),
    }
}

/// Stat one path without following symlinks or reading contents.
fn inspect_file(path: &Path, cap: u64) -> FileInfo {
    match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            let file_type = meta.file_type();
            FileInfo {
                exists: true,
                is_file: file_type.is_file(),
                is_symlink: file_type.is_symlink(),
                len: meta.len(),
                modified_unix: meta
                    .modified()
                    .ok()
                    .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                    .map(|d| d.as_secs()),
                oversized: file_type.is_file() && meta.len() > cap,
            }
        }
        Err(_) => FileInfo::default(),
    }
}

/// Local vault / identity panel.
///
/// Holds only the text field buffers and the last inspected directory snapshot.
/// The password buffer is zeroized after a check starts and when the panel is dropped.
/// Validating the sealed identity runs the password KDF (Argon2id) on a worker thread,
/// mirroring the pairing panel's job pattern, so the UI never freezes on it.
pub struct VaultPanel {
    identity_dir: String,
    password: String,
    dir_info: DirInfo,
    /// Whether `identity_dir` was edited since the last inspection (stats are debounced:
    /// they only run on Enter, focus loss, Check or Open folder, never per keystroke).
    dir_dirty: bool,
    /// In-flight identity check, if any.
    job: Option<CheckJob>,
}

impl Default for VaultPanel {
    fn default() -> Self {
        Self::new()
    }
}

impl VaultPanel {
    /// Create the panel with the platform default identity directory.
    pub fn new() -> Self {
        let dir = crate::default_data_dir();
        Self {
            identity_dir: dir.display().to_string(),
            password: String::new(),
            dir_info: inspect_dir(&dir),
            dir_dirty: false,
            job: None,
        }
    }

    /// Whether an identity check worker is currently running.
    pub fn is_busy(&self) -> bool {
        self.job.is_some()
    }

    /// Poll the check worker without blocking, publishing the result when it lands.
    ///
    /// Called from the panel's own `ui` and from `GuiState::ui` regardless of the selected
    /// tab, so the status line never goes stale while the user is elsewhere.
    pub fn poll_pending(&mut self, status: &mut Status) {
        self.poll(status);
    }

    /// Draw the panel (inside a scroll area so nothing clips at the minimum window size).
    ///
    /// `theme` is part of the shared panel signature; the vault panel uses egui's active
    /// visuals for its few colored bits so it stays readable under any theme.
    pub fn ui(&mut self, ui: &mut egui::Ui, theme: &Theme, status: &mut Status) {
        self.poll(status);
        if self.job.is_some() {
            ui.ctx().request_repaint_after(POLL_INTERVAL);
        }
        egui::ScrollArea::vertical()
            .auto_shrink([false, false])
            .show(ui, |ui| self.contents(ui, theme, status));
    }

    /// Draw the panel body; [`VaultPanel::ui`] adds polling and scrolling.
    fn contents(&mut self, ui: &mut egui::Ui, theme: &Theme, status: &mut Status) {
        let _ = theme;
        let busy = self.job.is_some();

        ui.heading("Vault");
        ui.label(
            egui::RichText::new(
                "Local identity and pairing replay state. Nothing here leaves this machine.",
            )
            .small()
            .weak(),
        );
        ui.add_space(8.0);

        ui.label(egui::RichText::new("Identity directory").strong());
        let width = ui.available_width();
        let dir_response = ui.add_enabled(
            !busy,
            egui::TextEdit::singleline(&mut self.identity_dir)
                .hint_text("%LOCALAPPDATA%\\GuardSync\\guardsync-desktop")
                .desired_width(width),
        );
        // Debounced inspection: editing only marks the snapshot stale. The stats run on
        // Enter, on focus loss, or on an explicit Check/Open folder - never per keystroke.
        if dir_response.changed() {
            self.dir_dirty = true;
        }
        let dir_enter =
            dir_response.lost_focus() && ui.ctx().input(|i| i.key_pressed(egui::Key::Enter));
        let dir_trigger = if dir_enter {
            InspectTrigger::Enter
        } else if dir_response.lost_focus() {
            InspectTrigger::LostFocus
        } else {
            InspectTrigger::Edit
        };
        if should_inspect(dir_trigger, self.dir_dirty) {
            let dir = self.current_dir();
            self.refresh(&dir);
        }
        if self.dir_dirty {
            ui.label(
                egui::RichText::new(
                    "Directory edited: the listing below still shows the previous path \
                     until you press Enter, leave the field, or press Check.",
                )
                .small()
                .weak(),
            );
        }
        let mut submitted = dir_enter;

        ui.add_space(4.0);
        ui.label(egui::RichText::new("Password").strong());
        let password_id = vault_password_id();
        let password_response = ui.add_enabled(
            !busy,
            egui::TextEdit::singleline(&mut self.password)
                .password(true)
                .id(password_id)
                .hint_text("password that seals identity.gsk1")
                .desired_width(width),
        );
        if password_response.changed() {
            // Wipe the undo snapshot egui just took of the previous password text.
            clear_text_edit_undoer(ui.ctx(), password_id);
        }
        submitted |=
            password_response.lost_focus() && ui.ctx().input(|i| i.key_pressed(egui::Key::Enter));

        ui.add_space(6.0);
        ui.horizontal(|ui| {
            let clicked = ui.add_enabled(!busy, egui::Button::new("Check")).clicked();
            if clicked || submitted {
                self.check(ui.ctx(), status);
            }
            if ui.button("Open folder").clicked() {
                self.open_folder(status);
            }
            if busy {
                ui.add(egui::Spinner::new().size(14.0));
                ui.label(
                    egui::RichText::new("Validating the sealed identity (slow KDF)...")
                        .small()
                        .weak(),
                );
            }
        });

        ui.separator();
        ui.label(egui::RichText::new("On disk (read-only)").strong());
        let now = crate::now_unix();
        file_row(ui, crate::IDENTITY_FILE_NAME, &self.dir_info.identity, now);
        file_row(
            ui,
            crate::PAIRING_REPLAY_STATE_FILE,
            &self.dir_info.replay_state,
            now,
        );
        if self.dir_info.identity_backup.exists {
            file_row(ui, "identity.gsk1.bak", &self.dir_info.identity_backup, now);
        }

        ui.add_space(8.0);
        ui.separator();
        ui.label(
            egui::RichText::new(
                "Trust model: your identity is sealed with AES-256-GCM-SIV under your password, \
                 and the pairing replay state is anchored to that identity, so a rolled-back \
                 replay state is detectable. File contents are never shown here.",
            )
            .small()
            .weak(),
        );
    }

    /// Text field contents as a path (trimmed; may be empty).
    fn current_dir(&self) -> PathBuf {
        PathBuf::from(self.identity_dir.trim())
    }

    /// Re-stat `dir` into the current snapshot and mark the field as inspected.
    fn refresh(&mut self, dir: &Path) {
        self.dir_info = inspect_dir(dir);
        self.dir_dirty = false;
    }

    /// Validate the sealed identity through the public crate API, on a worker thread.
    ///
    /// The cheap shape checks run synchronously; the password KDF itself (Argon2id,
    /// deliberately slow) runs on a spawned thread so the window never freezes. The
    /// password is moved out of the widget buffer into a [`Zeroizing`] byte buffer handed
    /// to the worker, the field's undo history is cleared at the same moment, and the
    /// buffer is wiped when the worker finishes (or fails to spawn).
    fn check(&mut self, ctx: &egui::Context, status: &mut Status) {
        if self.job.is_some() {
            return;
        }
        let dir = self.current_dir();
        if dir.as_os_str().is_empty() {
            set_status(
                status,
                StatusKind::Error,
                "Enter an identity directory first.",
            );
            return;
        }
        if should_inspect(InspectTrigger::Explicit, self.dir_dirty) {
            self.refresh(&dir);
        }
        let info = self.dir_info;

        if !info.dir_exists {
            set_status(
                status,
                StatusKind::Warn,
                format!("Directory does not exist yet: {}", dir.display()),
            );
            return;
        }
        if !info.identity.exists {
            let note = if info.identity_backup.exists {
                " A backup identity.gsk1.bak exists; recovery is explicit, never automatic."
            } else {
                ""
            };
            set_status(
                status,
                StatusKind::Warn,
                format!("No identity.gsk1 in this directory.{note}"),
            );
            return;
        }
        if info.identity.is_symlink {
            set_status(
                status,
                StatusKind::Error,
                "identity.gsk1 is a symlink; the identity loader refuses it.",
            );
            return;
        }
        if !info.identity.is_file {
            set_status(
                status,
                StatusKind::Error,
                "identity.gsk1 is not a regular file; refusing to read it.",
            );
            return;
        }
        if info.identity.oversized {
            set_status(
                status,
                StatusKind::Error,
                format!(
                    "identity.gsk1 is {} bytes, above the {} byte limit; refusing to read it.",
                    info.identity.len,
                    crate::MAX_IDENTITY_FILE_BYTES
                ),
            );
            return;
        }
        if self.password.is_empty() {
            set_status(
                status,
                StatusKind::Warn,
                "identity.gsk1 is present, but no password was entered: only file presence and \
                 size were checked. The sealed identity can only be validated with your password.",
            );
            return;
        }

        // Move the password into a zeroizing byte buffer and hand it to the worker. The
        // buffer is wiped when the worker finishes, panics, or fails to spawn; the panel's
        // own String is empty from here on, and the field's undo history is cleared so
        // Ctrl+Z cannot restore the consumed password from an egui snapshot.
        let password = Zeroizing::new(std::mem::take(&mut self.password).into_bytes());
        clear_text_edit_undoer(ctx, vault_password_id());

        let (tx, rx) = mpsc::channel();
        let spawned = std::thread::Builder::new()
            .name("guardsync-vault-check".to_string())
            .spawn(move || {
                let outcome = crate::load_identity_with_generation(&dir, password.as_slice())
                    .map(|(_identity, generation)| generation)
                    .map_err(|e| e.to_string());
                // Never block the UI on a full/closed channel; the panel may be gone.
                let _ = tx.send(outcome);
            });
        match spawned {
            Ok(_handle) => {
                self.job = Some(CheckJob { rx, info });
                set_status(
                    status,
                    StatusKind::Info,
                    "Validating the sealed identity (the password KDF is deliberately slow)...",
                );
            }
            Err(error) => set_status(
                status,
                StatusKind::Error,
                format!("Could not start the identity check worker: {error}"),
            ),
        }
    }

    /// Poll the check worker without blocking and apply a finished result.
    fn poll(&mut self, status: &mut Status) {
        match self.job.as_ref().map(|job| job.rx.try_recv()) {
            None | Some(Err(TryRecvError::Empty)) => {}
            Some(Ok(result)) => {
                let job = self
                    .job
                    .take()
                    .expect("job present when its result arrived");
                self.apply_check(result, &job, status);
            }
            Some(Err(TryRecvError::Disconnected)) => {
                self.job = None;
                set_status(
                    status,
                    StatusKind::Error,
                    "The identity check worker stopped without a result.",
                );
            }
        }
    }

    /// Turn a finished worker result into a status message, with the recovery notes that
    /// describe the directory snapshot taken when the check started.
    fn apply_check(&self, result: Result<u64, String>, job: &CheckJob, status: &mut Status) {
        match result {
            Ok(generation) => {
                let note = replay_note(&job.info);
                let kind = if note.is_empty() {
                    StatusKind::Ok
                } else {
                    StatusKind::Warn
                };
                set_status(
                    status,
                    kind,
                    format!(
                        "Identity opened and validated with your password \
                         (AES-256 keystore, generation {generation}).{note}"
                    ),
                );
            }
            Err(error) => set_status(
                status,
                StatusKind::Error,
                format!("Identity check failed: {error}"),
            ),
        }
    }

    /// Open the identity directory in the platform file manager.
    fn open_folder(&mut self, status: &mut Status) {
        let dir = self.current_dir();
        if should_inspect(InspectTrigger::Explicit, self.dir_dirty) {
            self.refresh(&dir);
        }
        if !dir.is_dir() {
            set_status(
                status,
                StatusKind::Warn,
                format!("Directory does not exist yet: {}", dir.display()),
            );
            return;
        }

        #[cfg(windows)]
        {
            // `arg` (never a shell string): the path cannot be interpreted as a command.
            match std::process::Command::new("explorer.exe").arg(&dir).spawn() {
                Ok(_) => set_status(
                    status,
                    StatusKind::Info,
                    format!("Opened {}", dir.display()),
                ),
                Err(e) => set_status(
                    status,
                    StatusKind::Error,
                    format!("Could not open the folder: {e}"),
                ),
            }
        }
        #[cfg(not(windows))]
        {
            set_status(
                status,
                StatusKind::Warn,
                "Opening the folder is only supported on Windows in this build.",
            );
        }
    }
}

impl Drop for VaultPanel {
    fn drop(&mut self) {
        self.password.zeroize();
        // Note: egui's undo history for the password field cannot be cleared here because
        // `Drop` has no egui context; it is wiped on every edit and when a check consumes
        // the password, and the whole context is discarded with the window.
    }
}

/// What prompted a possible directory-stat refresh in the vault panel.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum InspectTrigger {
    /// A keystroke edited the directory field (never inspects immediately).
    Edit,
    /// The directory field lost focus.
    LostFocus,
    /// Enter was pressed in the directory field.
    Enter,
    /// An explicit action (Check or Open folder) always re-stats.
    Explicit,
}

/// Debounce decision: whether statting the directory now is worth it.
///
/// Keystrokes (`Edit`) only mark the snapshot stale; the 3-4 `symlink_metadata` calls run
/// at most on Enter, focus loss, or an explicit action.
fn should_inspect(trigger: InspectTrigger, dirty: bool) -> bool {
    match trigger {
        InspectTrigger::Edit => false,
        InspectTrigger::LostFocus | InspectTrigger::Enter => dirty,
        InspectTrigger::Explicit => true,
    }
}

/// Recovery hint (with its leading space) for a validated identity, from its snapshot.
///
/// Empty when the replay state looks healthy and no backup was left behind.
fn replay_note(info: &DirInfo) -> &'static str {
    if !info.replay_state.exists {
        " pairing-replay.state is missing: receives fail closed until it is \
         initialized explicitly (identity --init-replay)."
    } else if info.replay_state.is_symlink
        || !info.replay_state.is_file
        || info.replay_state.oversized
    {
        " pairing-replay.state has an unexpected shape (symlink, non-file or over \
         the size limit): receives will fail closed."
    } else if info.identity_backup.exists {
        " identity.gsk1.bak also exists: a crash may have left a backup; recovery \
         is explicit."
    } else {
        ""
    }
}

/// Assign a status in one place so the panel never forgets to set both parts.
fn set_status(status: &mut Status, kind: StatusKind, text: impl Into<String>) {
    status.kind = kind;
    status.text = text.into();
}

/// One read-only metadata row: name, size, age and shape warnings. Never contents.
fn file_row(ui: &mut egui::Ui, name: &str, info: &FileInfo, now_unix: i64) {
    ui.horizontal_wrapped(|ui| {
        ui.monospace(name);
        if !info.exists {
            ui.label(egui::RichText::new("missing").weak());
            return;
        }
        let weak = ui.visuals().weak_text_color();
        let warn = ui.visuals().warn_fg_color;
        let error = ui.visuals().error_fg_color;

        let mut facts = format!("{} bytes", info.len);
        if let Some(modified) = info.modified_unix {
            facts.push_str(&format!(", modified {}", format_age(modified, now_unix)));
        }
        ui.label(egui::RichText::new(facts).color(weak));

        if info.is_symlink {
            ui.label(egui::RichText::new("symlink - refused").color(error));
        } else if !info.is_file {
            ui.label(egui::RichText::new("not a regular file").color(error));
        }
        if info.oversized {
            ui.label(egui::RichText::new("over the size limit").color(warn));
        }
    });
}

/// Human-readable age of a modification time; honest about future timestamps.
fn format_age(modified_unix: u64, now_unix: i64) -> String {
    let now = u64::try_from(now_unix).unwrap_or(0);
    if modified_unix > now {
        return format!(
            "{} s in the future (check the system clock)",
            modified_unix - now
        );
    }
    let age = now - modified_unix;
    match age {
        0..=59 => format!("{age} s ago"),
        60..=3599 => format!("{} min ago", age / 60),
        3600..=86_399 => format!("{} h ago", age / 3600),
        _ => format!("{} d ago", age / 86_400),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    /// Minimal self-cleaning temp directory (no extra dev-dependency).
    struct TempDir(PathBuf);

    impl TempDir {
        fn new(tag: &str) -> Self {
            static NEXT: AtomicU64 = AtomicU64::new(0);
            let unique = NEXT.fetch_add(1, Ordering::Relaxed);
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            let path = std::env::temp_dir().join(format!(
                "guardsync-vault-panel-{}-{tag}-{nanos}-{unique}",
                std::process::id()
            ));
            std::fs::create_dir_all(&path).expect("create temp dir");
            Self(path)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn missing_directory_reports_nothing() {
        let tmp = TempDir::new("missing");
        let info = inspect_dir(&tmp.path().join("does-not-exist"));
        assert!(!info.dir_exists);
        assert!(!info.identity.exists);
        assert!(!info.replay_state.exists);
        assert!(!info.identity_backup.exists);
    }

    #[test]
    fn empty_directory_has_no_identity_or_state() {
        let tmp = TempDir::new("empty");
        let info = inspect_dir(tmp.path());
        assert!(info.dir_exists);
        assert!(!info.identity.exists);
        assert!(!info.replay_state.exists);
    }

    #[test]
    fn identity_size_and_modified_time_are_reported() {
        let tmp = TempDir::new("identity");
        std::fs::write(tmp.path().join(crate::IDENTITY_FILE_NAME), b"sealed-bytes").unwrap();
        let info = inspect_dir(tmp.path());
        assert!(info.identity.exists);
        assert!(info.identity.is_file);
        assert!(!info.identity.is_symlink);
        assert_eq!(info.identity.len, 12);
        assert!(!info.identity.oversized);
        assert!(info.identity.modified_unix.is_some());
    }

    #[test]
    fn oversized_identity_is_flagged_not_read() {
        let tmp = TempDir::new("oversized");
        let path = tmp.path().join(crate::IDENTITY_FILE_NAME);
        let file = std::fs::File::create(&path).unwrap();
        file.set_len(crate::MAX_IDENTITY_FILE_BYTES + 1).unwrap();
        drop(file);
        let info = inspect_dir(tmp.path());
        assert_eq!(info.identity.len, crate::MAX_IDENTITY_FILE_BYTES + 1);
        assert!(info.identity.oversized);
    }

    #[test]
    fn replay_state_uses_its_own_size_cap() {
        let tmp = TempDir::new("replay");
        std::fs::write(tmp.path().join(crate::PAIRING_REPLAY_STATE_FILE), b"{}").unwrap();
        let info = inspect_dir(tmp.path());
        assert!(info.replay_state.exists);
        assert_eq!(info.replay_state.len, 2);
        assert!(!info.replay_state.oversized);
    }

    #[test]
    fn replay_state_over_its_cap_is_flagged() {
        let tmp = TempDir::new("replay-big");
        let path = tmp.path().join(crate::PAIRING_REPLAY_STATE_FILE);
        let file = std::fs::File::create(&path).unwrap();
        file.set_len(crate::MAX_PAIRING_STATE_BYTES + 1).unwrap();
        drop(file);
        let info = inspect_dir(tmp.path());
        assert!(info.replay_state.oversized);
        // The identity cap is independent of the replay-state cap.
        assert!(!info.identity.oversized);
    }

    #[test]
    fn a_directory_named_like_the_identity_is_not_a_regular_file() {
        let tmp = TempDir::new("identity-dir");
        std::fs::create_dir(tmp.path().join(crate::IDENTITY_FILE_NAME)).unwrap();
        let info = inspect_dir(tmp.path());
        assert!(info.identity.exists);
        assert!(!info.identity.is_file);
        assert!(!info.identity.is_symlink);
    }

    #[test]
    fn backup_identity_is_reported() {
        let tmp = TempDir::new("backup");
        std::fs::write(
            tmp.path()
                .join(crate::courier::backup_path(Path::new("identity.gsk1"))),
            b"old",
        )
        .unwrap();
        let info = inspect_dir(tmp.path());
        assert!(info.identity_backup.exists);
        assert_eq!(info.identity_backup.len, 3);
    }

    #[test]
    fn inspection_is_debounced_until_enter_focus_loss_or_explicit_action() {
        // Keystrokes never stat.
        assert!(!should_inspect(InspectTrigger::Edit, true));
        assert!(!should_inspect(InspectTrigger::Edit, false));
        // Enter / focus loss stat only when the field actually changed.
        assert!(should_inspect(InspectTrigger::Enter, true));
        assert!(!should_inspect(InspectTrigger::Enter, false));
        assert!(should_inspect(InspectTrigger::LostFocus, true));
        assert!(!should_inspect(InspectTrigger::LostFocus, false));
        // Explicit actions always re-stat, even with an unchanged field.
        assert!(should_inspect(InspectTrigger::Explicit, true));
        assert!(should_inspect(InspectTrigger::Explicit, false));
    }

    #[test]
    fn replay_notes_cover_each_snapshot_shape() {
        let healthy = FileInfo {
            exists: true,
            is_file: true,
            is_symlink: false,
            len: 2,
            modified_unix: None,
            oversized: false,
        };
        let base = DirInfo {
            dir_exists: true,
            identity: healthy,
            identity_backup: FileInfo::default(),
            replay_state: healthy,
        };
        assert_eq!(replay_note(&base), "");

        let missing = DirInfo {
            replay_state: FileInfo::default(),
            ..base
        };
        assert!(replay_note(&missing).contains("pairing-replay.state is missing"));

        let backup = DirInfo {
            identity_backup: FileInfo {
                exists: true,
                ..healthy
            },
            ..base
        };
        assert!(replay_note(&backup).contains("identity.gsk1.bak also exists"));

        for bad in [
            FileInfo {
                is_symlink: true,
                ..healthy
            },
            FileInfo {
                is_file: false,
                ..healthy
            },
            FileInfo {
                oversized: true,
                ..healthy
            },
        ] {
            let info = DirInfo {
                replay_state: bad,
                ..base
            };
            assert!(replay_note(&info).contains("unexpected shape"), "{info:?}");
        }
        // The missing-state note wins over the backup note, as before.
        let both = DirInfo {
            identity_backup: FileInfo {
                exists: true,
                ..healthy
            },
            replay_state: FileInfo::default(),
            ..base
        };
        assert!(replay_note(&both).contains("is missing"));
    }

    #[test]
    fn disconnected_check_worker_reports_an_error() {
        let (tx, rx) = mpsc::channel();
        drop(tx);
        let mut panel = VaultPanel::new();
        panel.job = Some(CheckJob {
            rx,
            info: DirInfo::default(),
        });
        let mut status = Status::default();
        panel.poll(&mut status);
        assert!(panel.job.is_none());
        assert_eq!(status.kind, StatusKind::Error);
        assert!(status.text.contains("stopped without a result"));
    }

    #[test]
    fn age_formatting_is_honest_about_future_times() {
        assert_eq!(format_age(1_000, 1_000), "0 s ago");
        assert_eq!(format_age(1_000, 1_061), "1 min ago");
        assert_eq!(format_age(1_000, 1_000 + 7_200), "2 h ago");
        assert_eq!(format_age(1_000, 1_000 + 2 * 86_400), "2 d ago");
        assert!(format_age(1_100, 1_000).contains("future"));
    }
}
