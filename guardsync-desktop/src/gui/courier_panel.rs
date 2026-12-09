//! Courier panel: inspect the local courier directory.
//!
//! The panel is read-only by design. It counts `*.gsenv` envelope files and reports their
//! oldest/newest age, but it never encrypts, decrypts, moves or deletes anything, never reads
//! key material or asks for a password, and never starts the CLI as a subprocess. Sending and
//! receiving envelopes stays in the CLI (`guardsync-desktop send` / `receive`) until the
//! shared courier library is exposed to the GUI.

use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, TryRecvError};
use std::time::Duration;
use std::time::SystemTime;

use eframe::egui;

use crate::courier::ENVELOPE_EXT;
use crate::gui::theme::Theme;
use crate::gui::widgets::{heading, labeled_field_opts, subheading};
use crate::gui::Status;

/// How often the UI repaints while a scan worker is pending.
const POLL_INTERVAL: Duration = Duration::from_millis(100);

/// One in-flight directory scan; the channel disconnects when the worker exits.
struct ScanJob {
    /// Result channel polled by the UI.
    rx: mpsc::Receiver<Result<DirSummary, String>>,
    /// Directory text the scan was started for (used in the missing-directory message).
    display_path: String,
    /// `Some(raw path)` when the scan follows a successful create: the "created" message
    /// is shown only if that scan then succeeds, never over a scan error.
    created_note: Option<String>,
}

/// Maximum number of directory entries examined per scan.
///
/// Bounds the work a huge (or network-synced) courier directory can cause on the UI thread;
/// envelopes beyond the cap are simply not counted.
const MAX_LIST_ENTRIES: usize = 500;

/// Non-secret snapshot of one courier directory.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
struct DirSummary {
    /// Whether the directory exists.
    exists: bool,
    /// Number of regular `*.gsenv` files among the examined entries.
    envelopes: usize,
    /// Age (seconds) of the oldest envelope by modification time.
    oldest_age_secs: Option<u64>,
    /// Age (seconds) of the newest envelope by modification time.
    newest_age_secs: Option<u64>,
    /// Whether the directory held more entries than [`MAX_LIST_ENTRIES`].
    truncated: bool,
}

/// Courier tab state.
pub struct CourierPanel {
    /// Courier directory as typed by the user (not canonicalized).
    dir: String,
    /// Last successful scan, if any.
    summary: Option<DirSummary>,
    /// Whether a first scan already started (a missing directory is not rescanned every frame).
    scanned: bool,
    /// In-flight scan worker, if any. The up-to-500-entry stat scan runs there, never on
    /// the UI thread.
    job: Option<ScanJob>,
}

impl Default for CourierPanel {
    fn default() -> Self {
        Self::new()
    }
}

impl CourierPanel {
    /// Create the courier panel with the platform default courier directory.
    pub fn new() -> Self {
        Self {
            dir: default_courier_dir().display().to_string(),
            summary: None,
            scanned: false,
            job: None,
        }
    }

    /// Whether a scan worker is currently running.
    pub fn is_busy(&self) -> bool {
        self.job.is_some()
    }

    /// Poll the scan worker without blocking, publishing the result when it lands.
    ///
    /// Called from the panel's own `ui` and from `GuiState::ui` regardless of the selected
    /// tab, so the status line never goes stale while the user is elsewhere.
    pub fn poll_pending(&mut self, status: &mut Status) {
        self.poll(status);
    }

    /// Draw the courier panel.
    ///
    /// Short, secret-free messages are written into `status`, which the application's bottom
    /// bar renders. Nothing here reads envelope contents or key material.
    pub fn ui(&mut self, ui: &mut egui::Ui, theme: &Theme, status: &mut Status) {
        self.poll(status);
        if !self.scanned {
            self.kick_scan(status, None);
        }
        if self.job.is_some() {
            ui.ctx().request_repaint_after(POLL_INTERVAL);
        }

        egui::ScrollArea::vertical()
            .auto_shrink([false, false])
            .show(ui, |ui| {
                heading(ui, theme, "Courier");
                subheading(ui, theme, "Local drop directory for encrypted envelopes");

                ui.add_space(8.0);
                let busy = self.job.is_some();
                let field = labeled_field_opts(
                    ui,
                    theme,
                    "Courier directory",
                    &mut self.dir,
                    false,
                    !busy,
                    None,
                );
                if field.changed() {
                    // The listing no longer describes what is in the field.
                    self.summary = None;
                }
                let submitted =
                    field.lost_focus() && ui.ctx().input(|i| i.key_pressed(egui::Key::Enter));

                ui.add_space(4.0);
                ui.horizontal(|ui| {
                    if ui
                        .add_enabled(!busy, egui::Button::new("Refresh"))
                        .clicked()
                        || submitted
                    {
                        self.kick_scan(status, None);
                    }
                    if ui
                        .add_enabled(!busy, egui::Button::new("Use default"))
                        .clicked()
                    {
                        self.dir = default_courier_dir().display().to_string();
                        self.kick_scan(status, None);
                    }
                    let missing = self.summary.as_ref().map(|s| !s.exists).unwrap_or(false);
                    if missing
                        && ui
                            .add_enabled(!busy, egui::Button::new("Create directory"))
                            .clicked()
                    {
                        self.create_dir(status);
                    }
                    if busy {
                        ui.add(egui::Spinner::new().size(14.0));
                        ui.label(
                            egui::RichText::new("Scanning the courier directory...")
                                .small()
                                .weak(),
                        );
                    }
                });

                ui.add_space(8.0);
                ui.separator();
                ui.add_space(4.0);
                self.summary_ui(ui, theme);

                ui.add_space(8.0);
                ui.separator();
                ui.add_space(4.0);
                ui.label(
                    egui::RichText::new("Sending and receiving")
                        .strong()
                        .color(theme.text),
                );
                ui.label(
                    "The GUI does not send or receive envelopes. Until the shared courier \
                     library is exposed to the GUI, use the CLI:",
                );
                ui.monospace(
                    "guardsync-desktop send --dir <courier> --key-file <key> \
                     --message-file <file>",
                );
                ui.monospace("guardsync-desktop receive --dir <courier> --key-file <key>");
                ui.monospace("guardsync-desktop status --dir <courier>");
                ui.add_space(4.0);
                ui.label(
                    egui::RichText::new(
                        "This panel only inspects the directory: it does not encrypt or \
                         decrypt anything, never reads your key or password, and does not \
                         start the CLI for you (no subprocess is spawned). The CLI asks for \
                         your password itself.",
                    )
                    .small()
                    .weak(),
                );
            });
    }

    /// Start a scan of the directory in the text field on a worker thread.
    ///
    /// `summarize_dir` stats up to [`MAX_LIST_ENTRIES`] entries, which must not run on the
    /// UI thread (first frame and Refresh both used to stall on it). The result is applied
    /// by [`CourierPanel::poll`] when the worker sends it back. `created_note` is `Some`
    /// only for the scan that follows a successful create (see [`ScanJob::created_note`]).
    fn kick_scan(&mut self, status: &mut Status, created_note: Option<String>) {
        if self.job.is_some() {
            return;
        }
        self.scanned = true;
        let raw = self.dir.trim().to_string();
        if raw.is_empty() {
            self.summary = None;
            status.error("Enter a courier directory first.");
            return;
        }
        let path = PathBuf::from(&raw);
        let (tx, rx) = mpsc::channel();
        let spawned = std::thread::Builder::new()
            .name("guardsync-courier-scan".to_string())
            .spawn(move || {
                let outcome = summarize_dir(&path);
                // Never block the UI on a full/closed channel; the panel may be gone.
                let _ = tx.send(outcome);
            });
        match spawned {
            Ok(_handle) => {
                self.job = Some(ScanJob {
                    rx,
                    display_path: raw,
                    created_note,
                });
            }
            Err(error) => {
                self.summary = None;
                status.error(format!("Could not start the courier scan worker: {error}"));
            }
        }
    }

    /// Poll the scan worker without blocking and apply a finished result.
    fn poll(&mut self, status: &mut Status) {
        match self.job.as_ref().map(|job| job.rx.try_recv()) {
            None | Some(Err(TryRecvError::Empty)) => {}
            Some(Ok(result)) => {
                let job = self
                    .job
                    .take()
                    .expect("job present when its result arrived");
                self.apply_scan(result, &job, status);
            }
            Some(Err(TryRecvError::Disconnected)) => {
                self.job = None;
                self.summary = None;
                status.error("The courier scan worker stopped without a result.");
            }
        }
    }

    /// Publish a finished scan. The "created" message is shown only when the scan that
    /// follows a create succeeded with an existing directory; a scan error (or a still
    /// missing directory) keeps its own honest message and is never overwritten by it.
    fn apply_scan(
        &mut self,
        result: Result<DirSummary, String>,
        job: &ScanJob,
        status: &mut Status,
    ) {
        match result {
            Ok(summary) => {
                let exists = summary.exists;
                let envelopes = summary.envelopes;
                let truncated = summary.truncated;
                self.summary = Some(summary);
                if let Some(raw) = &job.created_note {
                    if exists {
                        status.ok(format!("Courier directory created: {raw}"));
                    } else {
                        status.warn(format!(
                            "Courier directory does not exist yet: {}",
                            job.display_path
                        ));
                    }
                } else if exists {
                    let capped = if truncated {
                        format!(" (listing capped at {MAX_LIST_ENTRIES} entries)")
                    } else {
                        String::new()
                    };
                    status.ok(format!(
                        "Courier directory: {} envelope file(s){capped}.",
                        envelopes
                    ));
                } else {
                    status.warn(format!(
                        "Courier directory does not exist yet: {}",
                        job.display_path
                    ));
                }
            }
            Err(error) => {
                self.summary = None;
                status.error(error);
            }
        }
    }

    /// Create the directory in the text field (on demand only, never on panel display).
    ///
    /// The follow-up scan carries the created note, so "created" is only reported once
    /// that scan confirms the directory (see [`CourierPanel::apply_scan`]).
    fn create_dir(&mut self, status: &mut Status) {
        // Owned copy: `self.kick_scan` below takes `&mut self`.
        let raw = self.dir.trim().to_string();
        if raw.is_empty() {
            status.error("Enter a courier directory first.");
            return;
        }
        match std::fs::create_dir_all(Path::new(&raw)) {
            Ok(()) => self.kick_scan(status, Some(raw)),
            Err(error) => status.error(format!("Could not create courier directory: {error}")),
        }
    }

    /// Read-only facts about the last scan.
    fn summary_ui(&self, ui: &mut egui::Ui, theme: &Theme) {
        if self.job.is_some() {
            ui.horizontal(|ui| {
                ui.add(egui::Spinner::new().size(14.0));
                ui.label(
                    egui::RichText::new("Scanning the courier directory...")
                        .small()
                        .weak(),
                );
            });
            return;
        }
        match &self.summary {
            Some(summary) if summary.exists => {
                fact(ui, theme, "Status", "directory exists");
                fact(
                    ui,
                    theme,
                    "Envelope files",
                    format!(
                        "{}{}",
                        summary.envelopes,
                        if summary.truncated {
                            format!(" (listing capped at {MAX_LIST_ENTRIES} entries)")
                        } else {
                            String::new()
                        }
                    ),
                );
                match (summary.oldest_age_secs, summary.newest_age_secs) {
                    (Some(oldest), Some(newest)) => {
                        fact(ui, theme, "Oldest envelope", format_age(oldest));
                        fact(ui, theme, "Newest envelope", format_age(newest));
                    }
                    _ => fact(ui, theme, "Envelope age", "no readable timestamps"),
                }
                if summary.envelopes == 0 {
                    ui.label(egui::RichText::new("The queue is empty.").small().weak());
                }
            }
            Some(_) => {
                fact(ui, theme, "Status", "directory does not exist yet");
                ui.label(
                    egui::RichText::new(
                        "Use \"Create directory\" above, or let the CLI create it on first send.",
                    )
                    .small()
                    .weak(),
                );
            }
            None => {
                ui.label(
                    egui::RichText::new("Not listed yet - press Refresh to scan the directory.")
                        .small()
                        .weak(),
                );
            }
        }
    }
}

/// Platform default courier directory.
///
/// `<data dir parent>\courier`, which is `%LOCALAPPDATA%\GuardSync\courier` on Windows and
/// follows the same fallback as [`crate::default_data_dir`] elsewhere.
fn default_courier_dir() -> PathBuf {
    match crate::default_data_dir().parent() {
        Some(base) => base.join("courier"),
        None => PathBuf::from("courier"),
    }
}

/// Summarize `path` without reading any file contents.
///
/// Only regular files whose extension is `gsenv` (case-insensitive) are counted, matching
/// the CLI courier; symlinks are never followed. At most [`MAX_LIST_ENTRIES`] directory
/// entries are examined, so a huge queue cannot stall the GUI. A missing directory is `Ok`
/// with `exists == false`; any other I/O error is a human-readable message. Unreadable
/// individual entries are skipped instead of failing the whole scan.
fn summarize_dir(path: &Path) -> Result<DirSummary, String> {
    let mut entries = match std::fs::read_dir(path) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Ok(DirSummary::default());
        }
        Err(error) => {
            return Err(format!(
                "cannot read courier directory {}: {error}",
                path.display()
            ));
        }
    };
    let now = SystemTime::now();
    let mut summary = DirSummary {
        exists: true,
        ..DirSummary::default()
    };
    for entry in entries.by_ref().take(MAX_LIST_ENTRIES) {
        let entry = match entry {
            Ok(entry) => entry,
            Err(_) => continue,
        };
        // `file_type` never follows symlinks: a symlinked envelope is not counted.
        if !entry.file_type().map(|t| t.is_file()).unwrap_or(false) {
            continue;
        }
        let is_envelope = entry
            .path()
            .extension()
            .and_then(|e| e.to_str())
            .map(|e| e.eq_ignore_ascii_case(ENVELOPE_EXT))
            .unwrap_or(false);
        if !is_envelope {
            continue;
        }
        summary.envelopes += 1;
        let modified = match entry.metadata().and_then(|m| m.modified()) {
            Ok(modified) => modified,
            Err(_) => continue,
        };
        let age = age_secs(now, modified);
        summary.oldest_age_secs = Some(summary.oldest_age_secs.map_or(age, |old| old.max(age)));
        summary.newest_age_secs = Some(summary.newest_age_secs.map_or(age, |new| new.min(age)));
    }
    // Any entry left after the cap means the listing was truncated.
    summary.truncated = entries.next().is_some();
    Ok(summary)
}

/// Whole seconds between `modified` and `now`; a future mtime (clock skew) counts as 0.
fn age_secs(now: SystemTime, modified: SystemTime) -> u64 {
    now.duration_since(modified)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Compact human-readable age (`45 s`, `12 min`, `3 h 05 min`, `2 d 4 h`).
fn format_age(secs: u64) -> String {
    const MINUTE: u64 = 60;
    const HOUR: u64 = 60 * MINUTE;
    const DAY: u64 = 24 * HOUR;
    if secs < MINUTE {
        format!("{secs} s")
    } else if secs < HOUR {
        format!("{} min", secs / MINUTE)
    } else if secs < DAY {
        format!("{} h {:02} min", secs / HOUR, (secs % HOUR) / MINUTE)
    } else {
        format!("{} d {} h", secs / DAY, (secs % DAY) / HOUR)
    }
}

/// One `label: value` row with a muted label and a monospace value.
fn fact(ui: &mut egui::Ui, theme: &Theme, label: &str, value: impl Into<String>) {
    let value: String = value.into();
    ui.horizontal_wrapped(|ui| {
        ui.label(egui::RichText::new(format!("{label}:")).color(theme.muted));
        ui.monospace(value);
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::Duration;

    /// Unique scratch directory per test (process id + counter, no external crates).
    fn unique_temp_dir(tag: &str) -> PathBuf {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir().join(format!(
            "guardsync-courier-panel-{tag}-{}-{n}",
            std::process::id()
        ))
    }

    #[test]
    fn missing_directory_is_reported_not_an_error() {
        let dir = unique_temp_dir("missing");
        let _ = std::fs::remove_dir_all(&dir);

        let summary = summarize_dir(&dir).expect("a missing directory is not an error");
        assert!(!summary.exists);
        assert_eq!(summary.envelopes, 0);
        assert_eq!(summary.oldest_age_secs, None);
        assert_eq!(summary.newest_age_secs, None);
        assert!(!summary.truncated);
    }

    #[test]
    fn counts_only_regular_gsenv_files() {
        let dir = unique_temp_dir("count");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("one.gsenv"), b"x").unwrap();
        std::fs::write(dir.join("TWO.GSENV"), b"x").unwrap();
        std::fs::write(dir.join("notes.txt"), b"x").unwrap();
        // A directory whose name ends in .gsenv is not an envelope file.
        std::fs::create_dir_all(dir.join("nested.gsenv")).unwrap();

        let summary = summarize_dir(&dir).unwrap();
        assert!(summary.exists);
        assert_eq!(summary.envelopes, 2);
        assert!(summary.oldest_age_secs.is_some());
        assert!(summary.newest_age_secs.is_some());
        assert!(!summary.truncated);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn listing_is_capped_at_the_entry_limit() {
        let dir = unique_temp_dir("cap");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        for i in 0..MAX_LIST_ENTRIES {
            std::fs::write(dir.join(format!("e-{i:04}.gsenv")), b"x").unwrap();
        }
        let summary = summarize_dir(&dir).unwrap();
        assert_eq!(summary.envelopes, MAX_LIST_ENTRIES);
        assert!(!summary.truncated);

        std::fs::write(dir.join("one-more.gsenv"), b"x").unwrap();
        let summary = summarize_dir(&dir).unwrap();
        assert!(summary.truncated);
        assert!(summary.envelopes <= MAX_LIST_ENTRIES);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn path_to_a_file_is_an_error() {
        let dir = unique_temp_dir("file");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("not-a-dir");
        std::fs::write(&path, b"x").unwrap();

        let error = summarize_dir(&path).unwrap_err();
        assert!(error.contains("cannot read courier directory"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Panel with a pre-loaded (already finished) scan job, for apply-path tests.
    fn panel_with_result(
        result: Result<DirSummary, String>,
        created_note: Option<String>,
    ) -> (CourierPanel, Status) {
        let (tx, rx) = mpsc::channel();
        tx.send(result).expect("preload scan result");
        let mut panel = CourierPanel::new();
        panel.scanned = true;
        panel.job = Some(ScanJob {
            rx,
            display_path: "some-dir".to_string(),
            created_note,
        });
        (panel, Status::default())
    }

    fn exists_summary() -> DirSummary {
        DirSummary {
            exists: true,
            envelopes: 3,
            oldest_age_secs: Some(10),
            newest_age_secs: Some(5),
            truncated: false,
        }
    }

    #[test]
    fn scan_worker_result_is_applied_through_the_channel() {
        let dir = unique_temp_dir("worker");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("one.gsenv"), b"x").unwrap();

        let mut panel = CourierPanel::new();
        panel.dir = dir.display().to_string();
        let mut status = Status::default();
        panel.kick_scan(&mut status, None);
        assert!(panel.is_busy());

        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while panel.is_busy() {
            panel.poll(&mut status);
            assert!(
                std::time::Instant::now() < deadline,
                "scan worker timed out"
            );
            std::thread::yield_now();
        }
        let summary = panel.summary.expect("scan result applied");
        assert!(summary.exists);
        assert_eq!(summary.envelopes, 1);
        assert_eq!(status.kind, crate::gui::StatusKind::Ok);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn created_message_replaces_a_successful_followup_scan() {
        let (mut panel, mut status) =
            panel_with_result(Ok(exists_summary()), Some("some-dir".to_string()));
        panel.poll(&mut status);
        assert_eq!(status.kind, crate::gui::StatusKind::Ok);
        assert_eq!(status.text, "Courier directory created: some-dir");
        assert!(panel.summary.is_some());
    }

    #[test]
    fn created_message_never_overwrites_a_scan_error() {
        let (mut panel, mut status) = panel_with_result(
            Err("cannot read courier directory some-dir: boom".to_string()),
            Some("some-dir".to_string()),
        );
        panel.poll(&mut status);
        assert_eq!(status.kind, crate::gui::StatusKind::Error);
        assert!(
            status.text.contains("cannot read courier directory"),
            "{}",
            status.text
        );
        assert!(!status.text.contains("created"), "{}", status.text);
        assert!(panel.summary.is_none());
    }

    #[test]
    fn created_message_never_hides_a_still_missing_directory() {
        let (mut panel, mut status) =
            panel_with_result(Ok(DirSummary::default()), Some("some-dir".to_string()));
        panel.poll(&mut status);
        assert_eq!(status.kind, crate::gui::StatusKind::Warn);
        assert!(
            status.text.contains("does not exist yet"),
            "{}",
            status.text
        );
        assert!(!status.text.contains("created"), "{}", status.text);
    }

    #[test]
    fn disconnected_scan_worker_reports_an_error() {
        let (tx, rx) = mpsc::channel();
        drop(tx);
        let mut panel = CourierPanel::new();
        panel.job = Some(ScanJob {
            rx,
            display_path: "some-dir".to_string(),
            created_note: None,
        });
        let mut status = Status::default();
        panel.poll(&mut status);
        assert!(panel.job.is_none());
        assert_eq!(status.kind, crate::gui::StatusKind::Error);
        assert!(status.text.contains("stopped without a result"));
    }

    #[test]
    fn ages_and_formatting_never_panic_on_clock_skew() {
        let now = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000);
        assert_eq!(age_secs(now, SystemTime::UNIX_EPOCH), 1_000);
        // A modification time in the future is clamped to zero, not an error.
        assert_eq!(age_secs(now, now + Duration::from_secs(60)), 0);

        assert_eq!(format_age(0), "0 s");
        assert_eq!(format_age(59), "59 s");
        assert_eq!(format_age(60), "1 min");
        assert_eq!(format_age(3_600), "1 h 00 min");
        assert_eq!(format_age(90_000), "1 d 1 h");
    }
}
