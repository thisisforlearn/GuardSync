//! Pairing panel: show our QR and open a peer's QR by pasted text.
//!
//! Both directions are passphrase-based (Android-compatible v2 QR):
//! PBKDF2-HMAC-SHA256 with the documented iteration count, and a random salt that
//! travels inside the QR text. The passphrase is never part of the QR, never shown,
//! never logged, and every copy this panel owns is zeroized.
//!
//! PBKDF2 is deliberately slow, so sealing and opening run on a worker thread and the
//! panel polls a channel from [`PairingPanel::ui`]; the UI never blocks on the KDF.
//!
//! Opening is replay-protected: the panel owns a [`QrReplaySeenSet`] that is moved into the
//! opening worker (`open_qr_v2_with_seen_set`) and restored from its result, so the same
//! QR cannot be accepted twice in a session unless its summary was dropped unaccepted
//! (edit/clear/reopen), which discards exactly that nonce.

use std::sync::mpsc::{self, TryRecvError};
use std::time::Duration;

use eframe::egui;
use zeroize::{Zeroize, Zeroizing};

use crate::gui::theme::Theme;
use crate::gui::widgets::{
    clear_text_edit_undoer, heading, labeled_field_opts, status_line, subheading, QrView,
};
use crate::gui::Status;
use crate::qr_interop::{
    open_qr_v2_with_seen_set, seal_qr_v2, PairingQrPayload, QrReplaySeenSet, PBKDF2_ITERATIONS,
    QR_PREFIX_V2,
};
use guardsync::crypto::{b64d, b64e, random_bytes, sha512};
use guardsync::rotation::ROTATION_PERIOD_SECS;
use guardsync::safety::safety_number;

/// Shortest passphrase accepted, in UTF-16 code units.
///
/// Counted exactly like the Android app (`String.length`) and `qr_interop`'s
/// `require_passphrase`: one non-BMP character (e.g. an emoji) counts as 2 units, so
/// four emoji already meet the minimum.
const MIN_PASSPHRASE_UTF16: usize = 8;
/// Longest passphrase accepted, in UTF-16 code units (mirrors `qr_interop`'s maximum).
const MAX_PASSPHRASE_UTF16: usize = 1024;

/// Stable [`egui::Id`] of the passphrase field (its undo history must be clearable).
fn pairing_passphrase_id() -> egui::Id {
    egui::Id::unique("guardsync-pairing-passphrase")
}

/// Stable [`egui::Id`] of the peer-QR field.
fn pairing_peer_qr_id() -> egui::Id {
    egui::Id::unique("guardsync-pairing-peer-qr")
}
/// DoS bound for pasted QR text, matching the Android `MAX_SEALED_B64_LEN` cap.
const MAX_PASTED_QR_LEN: usize = 64 * 1024;
/// Longest device name on the wire, in UTF-16 code units (Android validates the same bound).
const MAX_DEVICE_NAME_UTF16: usize = 256;
/// Pixels per QR module when showing our QR.
const QR_SCALE_PX: usize = 4;
/// Peer QRs are accepted only when created in the last ten minutes.
const PEER_MAX_AGE_SECS: i64 = 600;
/// How often the UI repaints while a worker thread is pending.
const POLL_INTERVAL: Duration = Duration::from_millis(100);

/// What a pending worker thread is doing (drives the spinner label).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum JobKind {
    /// Seal our payload with the passphrase.
    Seal,
    /// Open the peer's pasted QR text with the passphrase.
    Open,
}

impl JobKind {
    /// Short, secret-free progress label.
    fn busy_label(self) -> &'static str {
        match self {
            JobKind::Seal => "Deriving the key and sealing your QR...",
            JobKind::Open => "Deriving the key and opening the peer QR...",
        }
    }
}

/// Result sent back from the worker thread.
enum JobOutcome {
    /// Sealed QR text, or a secret-free error message.
    Sealed(Result<String, String>),
    /// Opened peer summary (or a secret-free error message) **plus the replay seen-set the
    /// worker used**, in both arms: it is restored into the panel before the result is
    /// handled, so replay records survive across jobs (see [`PairingPanel::seen_set`]).
    Opened(Result<PeerSummary, String>, Box<QrReplaySeenSet>),
}

/// One in-flight PBKDF2 job; the channel disconnects when the worker exits.
struct Job {
    /// What the worker is doing.
    kind: JobKind,
    /// Result channel polled by the UI.
    rx: mpsc::Receiver<JobOutcome>,
}

/// Non-secret facts about an opened peer QR, ready for display.
struct PeerSummary {
    /// Peer device name (sanitized for display).
    device_name: String,
    /// Peer device id (sanitized for display).
    device_id: String,
    /// Peer identity public key, base64url.
    identity_b64: String,
    /// First 8 bytes of SHA-512(identity), hex.
    fingerprint: String,
    /// Safety number over (peer identity, our identity), when both are known.
    safety: Option<String>,
    /// Payload creation time, unix seconds.
    created_unix: i64,
    /// Payload expiry time, unix seconds.
    expires_unix: i64,
    /// Payload nonce (base64url, non-secret; it travels inside the QR). Kept solely so the
    /// entry can be discarded from the replay seen-set when this summary is dropped
    /// without acceptance (edit / clear / reopen), re-arming that QR for a fresh open.
    nonce_b64: String,
}

/// Pairing panel state: text buffers, the last sealed QR and the pending job.
pub struct PairingPanel {
    /// Shared passphrase typed on both devices (wiped on drop).
    passphrase: String,
    /// Pasted peer QR text (`guardsync-pair:v2:...`).
    peer_qr: String,
    /// Last sealed QR text we produced.
    our_qr: Option<String>,
    /// Cached QR texture for `our_qr`.
    qr_view: QrView,
    /// Last opened peer summary.
    peer: Option<PeerSummary>,
    /// Replay protection: nonces of QRs already opened this session (`qr_interop` records
    /// each fully-validated open, rejecting repeats as `Error::Replay`). The set is taken
    /// out and moved into the opening worker, then restored from its result; individual
    /// entries are discarded when their summary is dropped unaccepted, never the whole set.
    seen_set: QrReplaySeenSet,
    /// Pending PBKDF2 job, if any.
    job: Option<Job>,
    /// Last error, repeated inside the panel (the status line is also updated).
    last_error: Option<String>,
    /// This session's identity public bytes (random; generated lazily).
    identity: Option<[u8; 32]>,
    /// Stable device id derived from the hostname.
    device_id: String,
    /// Human-readable device name (the hostname).
    device_name: String,
}

impl PairingPanel {
    /// Create an empty pairing panel for this session.
    pub fn new() -> Self {
        let hostname = hostname();
        Self {
            passphrase: String::new(),
            peer_qr: String::new(),
            our_qr: None,
            qr_view: QrView::new(),
            peer: None,
            seen_set: QrReplaySeenSet::new(),
            job: None,
            last_error: None,
            identity: None,
            device_id: hashed_device_id(&hostname),
            device_name: device_name(&hostname),
        }
    }

    /// Whether a sealing/opening worker is currently running.
    pub fn is_busy(&self) -> bool {
        self.job.is_some()
    }

    /// Poll the worker without blocking, publishing the result when it lands.
    ///
    /// Called from the panel's own `ui` and from `GuiState::ui` regardless of the selected
    /// tab, so the status line never goes stale while the user is elsewhere.
    pub fn poll_pending(&mut self, status: &mut Status) {
        self.poll(status);
    }

    /// Draw the pairing panel.
    ///
    /// `theme` colors the content, `status` is the shared one-line status channel.
    /// While a worker thread is running, the panel shows a spinner and polls it
    /// without ever blocking the UI thread.
    pub fn ui(&mut self, ui: &mut egui::Ui, theme: &Theme, status: &mut Status) {
        egui::ScrollArea::vertical()
            .auto_shrink([false, false])
            .show(ui, |ui| self.contents(ui, theme, status));
    }

    /// Draw the panel body; [`PairingPanel::ui`] adds scrolling.
    fn contents(&mut self, ui: &mut egui::Ui, theme: &Theme, status: &mut Status) {
        self.poll(status);
        if self.job.is_some() {
            ui.ctx().request_repaint_after(POLL_INTERVAL);
        }

        heading(ui, theme, "Pairing");
        subheading(ui, theme, "Show or open a pairing QR");
        ui.add_space(2.0);
        ui.label(
            egui::RichText::new(
                "QR pairing exchanges public identifiers only. The passphrase never leaves \
                 this machine and is not part of the QR.",
            )
            .small()
            .color(theme.muted),
        );

        ui.add_space(8.0);
        let busy = self.job.is_some();
        let passphrase_response = labeled_field_opts(
            ui,
            theme,
            "Passphrase (both devices type the same one)",
            &mut self.passphrase,
            true,
            !busy,
            Some(pairing_passphrase_id()),
        );
        if passphrase_response.changed() {
            // Every result on screen was produced with the previous passphrase.
            self.on_passphrase_edited();
        }
        // Length is counted in UTF-16 code units, matching Android/qr_interop exactly.
        let pass_units = passphrase_utf16_len(&self.passphrase);
        let (hint, hint_color) = match passphrase_problem(&self.passphrase) {
            Some(PassphraseProblem::TooShort) if pass_units == 0 => (
                format!(
                    "At least {MIN_PASSPHRASE_UTF16} UTF-16 code units (at most \
                     {MAX_PASSPHRASE_UTF16}). PBKDF2-HMAC-SHA256 ({PBKDF2_ITERATIONS} \
                     iterations) stretches it; the random salt travels in the QR."
                ),
                theme.muted,
            ),
            Some(PassphraseProblem::TooShort) => (
                format!(
                    "{} more UTF-16 code unit(s) needed (minimum {MIN_PASSPHRASE_UTF16}, \
                     maximum {MAX_PASSPHRASE_UTF16}).",
                    MIN_PASSPHRASE_UTF16 - pass_units
                ),
                theme.warn,
            ),
            Some(PassphraseProblem::TooLong) => (
                format!(
                    "Passphrase is too long: {pass_units} UTF-16 code units (maximum \
                     {MAX_PASSPHRASE_UTF16})."
                ),
                theme.error,
            ),
            None => (
                format!(
                    "{pass_units} UTF-16 code units (maximum {MAX_PASSPHRASE_UTF16}). \
                     PBKDF2-HMAC-SHA256 with {PBKDF2_ITERATIONS} iterations; the salt \
                     travels in the QR."
                ),
                theme.muted,
            ),
        };
        ui.label(egui::RichText::new(hint).small().color(hint_color));

        ui.add_space(6.0);
        status_line(ui, theme, status);
        if let Some(error) = &self.last_error {
            ui.label(egui::RichText::new(error).small().color(theme.error));
        }

        self.seal_section(ui, theme, status);
        self.open_section(ui, theme, status);
    }

    /// "Your QR" section: seal the payload and render it.
    fn seal_section(&mut self, ui: &mut egui::Ui, theme: &Theme, status: &mut Status) {
        ui.add_space(8.0);
        ui.separator();
        ui.add_space(4.0);
        subheading(ui, theme, "Your QR");
        ui.label(
            egui::RichText::new(
                "Seals a payload with this device's name, a stable hashed device id and a \
                 random identity for this session.",
            )
            .small()
            .color(theme.muted),
        );

        let busy = self.job.is_some();
        ui.horizontal(|ui| {
            if ui
                .add_enabled(!busy, egui::Button::new("Show my QR"))
                .clicked()
            {
                self.start_seal(ui.ctx(), status);
            }
            if self.our_qr.is_some() && ui.add_enabled(!busy, egui::Button::new("Clear")).clicked()
            {
                self.invalidate_seal_results();
            }
            if let Some(job) = &self.job {
                ui.add(egui::Spinner::new().size(14.0));
                ui.label(
                    egui::RichText::new(job.kind.busy_label())
                        .small()
                        .color(theme.muted),
                );
            }
        });

        if let Some(text) = self.our_qr.as_deref() {
            ui.add_space(4.0);
            let render_error = self.qr_view.show(ui, text, QR_SCALE_PX).err();
            ui.label(
                egui::RichText::new("Sealed QR text (selectable, nothing secret inside):")
                    .small()
                    .color(theme.muted),
            );
            ui.add(
                egui::Label::new(egui::RichText::new(text).monospace())
                    .selectable(true)
                    .wrap(),
            );
            if let Some(error) = render_error {
                self.report_error(status, format!("Could not render the QR: {error}"));
            }
        }
    }

    /// "Peer QR" section: paste, open, display the peer summary.
    fn open_section(&mut self, ui: &mut egui::Ui, theme: &Theme, status: &mut Status) {
        ui.add_space(8.0);
        ui.separator();
        ui.add_space(4.0);
        subheading(ui, theme, "Peer QR");
        ui.label(
            egui::RichText::new(
                "Paste the text behind the other device's QR. The same passphrase must be \
                 typed on both devices; peer QRs are accepted only if created in the last \
                 10 minutes.",
            )
            .small()
            .color(theme.muted),
        );

        let busy = self.job.is_some();
        let width = ui.available_width();
        let peer_response = ui.add_enabled(
            !busy,
            egui::TextEdit::multiline(&mut self.peer_qr)
                .id(pairing_peer_qr_id())
                .desired_rows(3)
                .desired_width(width)
                .hint_text("guardsync-pair:v2:..."),
        );
        if peer_response.changed() {
            // The opened summary (and its safety number) belongs to the previous text:
            // never show QR A's safety number next to QR B.
            self.on_peer_qr_edited();
        }

        ui.horizontal(|ui| {
            if ui
                .add_enabled(!busy, egui::Button::new("Open peer QR"))
                .clicked()
            {
                self.start_open(ui.ctx(), status);
            }
            if !self.peer_qr.is_empty()
                && ui.add_enabled(!busy, egui::Button::new("Clear")).clicked()
            {
                self.peer_qr.clear();
                self.on_peer_qr_edited();
            }
        });

        if let Some(peer) = &self.peer {
            ui.add_space(4.0);
            ui.group(|ui| {
                ui.label(
                    egui::RichText::new("Opened peer")
                        .strong()
                        .color(theme.text),
                );
                field_row(ui, theme, "Device name", &peer.device_name);
                field_row(ui, theme, "Device id", &peer.device_id);
                ui.horizontal_wrapped(|ui| {
                    ui.label(egui::RichText::new("Identity").small().color(theme.muted));
                    ui.add(
                        egui::Label::new(egui::RichText::new(&peer.identity_b64).monospace())
                            .selectable(true),
                    );
                });
                ui.horizontal_wrapped(|ui| {
                    ui.label(
                        egui::RichText::new("Identity fingerprint (SHA-512/64-bit)")
                            .small()
                            .color(theme.muted),
                    );
                    ui.label(egui::RichText::new(&peer.fingerprint).monospace());
                });
                match &peer.safety {
                    Some(number) => {
                        ui.horizontal_wrapped(|ui| {
                            ui.label(
                                egui::RichText::new("Safety number")
                                    .small()
                                    .color(theme.muted),
                            );
                            ui.add(
                                egui::Label::new(
                                    egui::RichText::new(number).strong().color(theme.accent),
                                )
                                .selectable(true)
                                .wrap(),
                            );
                        });
                    }
                    None => {
                        ui.label(
                            egui::RichText::new(
                                "Safety number unavailable: the peer identity could not be \
                                 decoded or this session has no local identity.",
                            )
                            .small()
                            .color(theme.warn),
                        );
                    }
                }
                field_row(
                    ui,
                    theme,
                    "Created / expires (unix)",
                    &format!("{} / {}", peer.created_unix, peer.expires_unix),
                );
                ui.add_space(2.0);
                ui.label(
                    egui::RichText::new(
                        "Local hint only: a safety number is meaningful only when compared \
                         out-of-band, and the other side must know your identity too (for \
                         example after opening your QR). A one-way QR flow cannot detect a \
                         man-in-the-middle that replaced the QR before you pasted it - \
                         verify through a separate channel.",
                    )
                    .small()
                    .color(theme.warn),
                );
            });
        }
    }

    /// Validate input, build the payload and start the sealing worker.
    ///
    /// Starting a seal first drops any previous QR, so a stale QR is never shown as if it
    /// were the one being produced now.
    fn start_seal(&mut self, ctx: &egui::Context, status: &mut Status) {
        if self.job.is_some() {
            return;
        }
        if let Some(problem) = passphrase_problem(&self.passphrase) {
            self.report_error(status, problem.message());
            return;
        }
        let Some(identity) = self.ensure_identity(status) else {
            return;
        };
        let ephemeral = match random_bytes::<32>() {
            Ok(bytes) => bytes,
            Err(error) => {
                self.report_error(
                    status,
                    format!("Could not generate the ephemeral key: {error}"),
                );
                return;
            }
        };
        let nonce = match random_bytes::<32>() {
            Ok(bytes) => bytes,
            Err(error) => {
                self.report_error(status, format!("Could not generate the QR nonce: {error}"));
                return;
            }
        };
        let payload = build_payload(
            self.device_id.clone(),
            self.device_name.clone(),
            &identity,
            &ephemeral,
            &nonce,
            crate::now_unix(),
        );
        self.invalidate_seal_results();
        let passphrase = self.passphrase.clone();
        // The passphrase is now copied into the worker; drop its egui undo snapshots.
        clear_text_edit_undoer(ctx, pairing_passphrase_id());
        self.last_error = None;
        let spawned = self.spawn(JobKind::Seal, passphrase, move |pass| {
            match seal_qr_v2(&payload, pass) {
                Ok(text) => JobOutcome::Sealed(Ok(text)),
                Err(error) => JobOutcome::Sealed(Err(error.to_string())),
            }
        });
        match spawned {
            Ok(()) => status.info("Sealing your pairing QR..."),
            Err(error) => self.report_error(status, error),
        }
    }

    /// Validate input and start the opening worker.
    ///
    /// Starting an open first drops any previous peer summary, so its safety number is
    /// never displayed for the QR currently being opened.
    fn start_open(&mut self, ctx: &egui::Context, status: &mut Status) {
        if self.job.is_some() {
            return;
        }
        if let Some(problem) = passphrase_problem(&self.passphrase) {
            self.report_error(status, problem.message());
            return;
        }
        let text = self.peer_qr.trim().to_string();
        if text.is_empty() {
            self.report_error(status, "Paste the peer QR text first.");
            return;
        }
        if text.len() > MAX_PASTED_QR_LEN {
            self.report_error(status, "The pasted QR text is too long.");
            return;
        }
        if !looks_like_v2_qr(&text) {
            self.report_error(
                status,
                format!(
                    "That does not look like a GuardSync v2 QR text (expected {QR_PREFIX_V2}...)."
                ),
            );
            return;
        }
        let Some(our_identity) = self.ensure_identity(status) else {
            return;
        };
        let now = crate::now_unix();
        // Invalidate BEFORE taking the seen-set out: this discards the previous peer's
        // nonce from the real set, so the set handed to the worker no longer contains it
        // (re-opening the same text is a fresh acceptance, not a replay).
        self.invalidate_open_results();
        let passphrase = self.passphrase.clone();
        // The passphrase is now copied into the worker; drop its egui undo snapshots.
        clear_text_edit_undoer(ctx, pairing_passphrase_id());
        self.last_error = None;
        // Take the replay seen-set out (leaving a fresh empty one in the panel) and move
        // it into the worker; it comes back inside `JobOutcome::Opened` in both arms.
        //
        // Spawn-failure caveat: if `spawn` cannot create the thread, the closure — and
        // with it the taken seen-set — is dropped, so the panel keeps the fresh empty set
        // and replay state resets. That is accepted (documented, not recovered): the
        // alternative would risk blocking the UI to rescue state on an already-failed path.
        let mut seen_set = std::mem::take(&mut self.seen_set);
        let spawned =
            self.spawn(
                JobKind::Open,
                passphrase,
                move |pass| match open_qr_v2_with_seen_set(
                    &text,
                    pass,
                    now,
                    Some(PEER_MAX_AGE_SECS),
                    &mut seen_set,
                ) {
                    Ok(payload) => JobOutcome::Opened(
                        Ok(summarize_peer(payload, Some(our_identity))),
                        Box::new(seen_set),
                    ),
                    Err(error) => JobOutcome::Opened(Err(error.to_string()), Box::new(seen_set)),
                },
            );
        match spawned {
            Ok(()) => status.info("Opening the peer QR (PBKDF2 is deliberately slow)..."),
            Err(error) => self.report_error(status, error),
        }
    }

    /// Return this session's identity, generating it on first use.
    fn ensure_identity(&mut self, status: &mut Status) -> Option<[u8; 32]> {
        if let Some(identity) = self.identity {
            return Some(identity);
        }
        match random_bytes::<32>() {
            Ok(identity) => {
                self.identity = Some(identity);
                Some(identity)
            }
            Err(error) => {
                self.report_error(
                    status,
                    format!("Could not generate the local identity: {error}"),
                );
                None
            }
        }
    }

    /// Spawn `work` on a thread with a zeroizing copy of the passphrase.
    ///
    /// The passphrase is converted to `Vec<char>` (the shape the QR API takes) and the
    /// intermediate `String` copy is wiped immediately. The characters are wrapped in
    /// [`Zeroizing`] *before* the closure moves, so they are wiped on normal return, on
    /// panic unwind, and even when the OS refuses to create the thread.
    fn spawn<F>(&mut self, kind: JobKind, mut passphrase: String, work: F) -> Result<(), String>
    where
        F: FnOnce(&[char]) -> JobOutcome + Send + 'static,
    {
        // `len()` is a byte count, so this capacity can never be too small and the
        // collected characters never leave a copy behind in a reallocated buffer.
        let mut chars: Vec<char> = Vec::with_capacity(passphrase.len());
        chars.extend(passphrase.chars());
        passphrase.zeroize();
        let chars = Zeroizing::new(chars);

        let (tx, rx) = mpsc::channel();
        let spawned = std::thread::Builder::new()
            .name("guardsync-pairing".to_string())
            .spawn(move || {
                let outcome = work(chars.as_slice());
                // Never block the UI on a full/closed channel; the panel may be gone.
                let _ = tx.send(outcome);
            });
        match spawned {
            Ok(_handle) => {
                self.job = Some(Job { kind, rx });
                Ok(())
            }
            // The closure (and with it the zeroizing passphrase buffer) was dropped.
            Err(error) => Err(format!("Could not start the pairing worker: {error}")),
        }
    }

    /// Poll the worker without blocking and apply a finished result.
    fn poll(&mut self, status: &mut Status) {
        let received = self.job.as_ref().map(|job| job.rx.try_recv());
        match received {
            None | Some(Err(TryRecvError::Empty)) => {}
            Some(Ok(outcome)) => {
                self.job = None;
                self.apply(outcome, status);
            }
            Some(Err(TryRecvError::Disconnected)) => {
                self.job = None;
                // The worker (and the seen-set it owned) is gone; the panel keeps the
                // fresh empty set installed when the job started, i.e. replay state resets
                // on this path too, exactly as on spawn failure in `start_open`.
                self.report_error(status, "The pairing worker stopped without a result.");
            }
        }
    }

    /// Turn a finished worker result into panel state and a status message.
    fn apply(&mut self, outcome: JobOutcome, status: &mut Status) {
        match outcome {
            JobOutcome::Sealed(Ok(text)) => {
                self.last_error = None;
                self.qr_view.clear();
                self.our_qr = Some(text);
                status.ok("Pairing QR sealed. Both devices still need the same passphrase.");
            }
            JobOutcome::Sealed(Err(error)) => {
                self.report_error(status, format!("Could not seal the QR: {error}"));
            }
            JobOutcome::Opened(result, returned_set) => {
                // Restore the worker's seen-set BEFORE handling either arm, so replay
                // records (including a just-recorded nonce) are never lost on error paths.
                self.seen_set = *returned_set;
                match result {
                    Ok(peer) => {
                        let has_safety = peer.safety.is_some();
                        // Replacing a previous peer: discard the OLD summary's nonce first
                        // so it can be opened again later. Guarded by nonce inequality —
                        // if the same QR was re-accepted, its entry was just recorded by
                        // the worker and must stay replay-protected.
                        if let Some(old) = self.peer.take() {
                            if old.nonce_b64 != peer.nonce_b64 {
                                self.seen_set.discard(None, &old.nonce_b64);
                            }
                        }
                        self.last_error = None;
                        self.peer = Some(peer);
                        if has_safety {
                            status.ok("Peer QR opened. Compare the safety number out-of-band.");
                        } else {
                            status.warn("Peer QR opened, but no safety number could be computed.");
                        }
                    }
                    Err(error) => {
                        self.report_error(status, format!("Could not open the peer QR: {error}"));
                    }
                }
            }
        }
    }

    /// Drop the sealed QR we produced (and its texture): it no longer matches the inputs.
    fn invalidate_seal_results(&mut self) {
        self.our_qr = None;
        self.qr_view.clear();
    }

    /// Drop the opened peer summary (which carries the safety number for one peer QR).
    ///
    /// This is the single funnel for every cancel path (peer-QR edit, passphrase edit,
    /// Clear button, starting a new open): the summary's nonce is discarded from the
    /// replay seen-set before the summary is dropped, so that QR can be opened afresh
    /// later. Only that one entry is removed — the whole set is never cleared.
    fn invalidate_open_results(&mut self) {
        if let Some(peer) = self.peer.take() {
            self.seen_set.discard(None, &peer.nonce_b64);
        }
    }

    /// The passphrase was edited: both directions' results were made with the old one.
    fn on_passphrase_edited(&mut self) {
        self.invalidate_seal_results();
        self.invalidate_open_results();
    }

    /// The peer QR text was edited: the summary/safety number describe the previous text.
    fn on_peer_qr_edited(&mut self) {
        self.invalidate_open_results();
    }

    /// Publish an error both to the shared status line and inside the panel.
    fn report_error(&mut self, status: &mut Status, message: impl Into<String>) {
        let message = message.into();
        status.error(message.clone());
        self.last_error = Some(message);
    }
}

impl Default for PairingPanel {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for PairingPanel {
    fn drop(&mut self) {
        self.passphrase.zeroize();
        // Note: egui's undo history for the passphrase field cannot be cleared here because
        // `Drop` has no egui context; it is wiped on every edit and when a job starts, and
        // the whole context is discarded with the window.
    }
}

/// One "label: value" row with untrusted (already sanitized) display text.
fn field_row(ui: &mut egui::Ui, theme: &Theme, label: &str, value: &str) {
    ui.horizontal_wrapped(|ui| {
        ui.label(egui::RichText::new(label).small().color(theme.muted));
        ui.label(egui::RichText::new(value).color(theme.text));
    });
}

/// Length of `passphrase` in UTF-16 code units (the unit Android and `qr_interop` use).
fn passphrase_utf16_len(passphrase: &str) -> usize {
    passphrase.encode_utf16().count()
}

/// Why a passphrase fails the shared policy (8..=1024 UTF-16 code units).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PassphraseProblem {
    /// Fewer than [`MIN_PASSPHRASE_UTF16`] UTF-16 code units.
    TooShort,
    /// More than [`MAX_PASSPHRASE_UTF16`] UTF-16 code units.
    TooLong,
}

impl PassphraseProblem {
    /// Secret-free, user-facing explanation.
    fn message(self) -> String {
        match self {
            PassphraseProblem::TooShort => format!(
                "Enter a passphrase of at least {MIN_PASSPHRASE_UTF16} UTF-16 code units \
                 (at most {MAX_PASSPHRASE_UTF16})."
            ),
            PassphraseProblem::TooLong => format!(
                "Passphrase is too long: at most {MAX_PASSPHRASE_UTF16} UTF-16 code units \
                 are accepted."
            ),
        }
    }
}

/// The passphrase policy violation, if any: 8..=1024 UTF-16 code units, exactly like
/// `qr_interop::require_passphrase` (4 emoji = 8 units are accepted).
fn passphrase_problem(passphrase: &str) -> Option<PassphraseProblem> {
    let units = passphrase_utf16_len(passphrase);
    if units < MIN_PASSPHRASE_UTF16 {
        Some(PassphraseProblem::TooShort)
    } else if units > MAX_PASSPHRASE_UTF16 {
        Some(PassphraseProblem::TooLong)
    } else {
        None
    }
}

/// Cheap pre-check before paying for PBKDF2: the text must carry the v2 prefix.
fn looks_like_v2_qr(text: &str) -> bool {
    text.trim_start().starts_with(QR_PREFIX_V2)
}

/// Lowercase hex encoding.
fn hex_lower(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

/// First 8 bytes of SHA-512(public key), hex: a short non-secret identity fingerprint.
fn fingerprint_hex(public: &[u8; 32]) -> String {
    hex_lower(&sha512(public)[..8])
}

/// Stable device id: a hash of the hostname, never the hostname itself.
fn hashed_device_id(hostname: &str) -> String {
    let digest = sha512(hostname.trim().to_ascii_lowercase().as_bytes());
    format!("gsdesk-{}", hex_lower(&digest[..16]))
}

/// Human-readable device name from the hostname, bounded for the wire format.
///
/// The bound counts UTF-16 code units, exactly like the QR payload validation
/// (Android `String.length`), so a name accepted here never fails sealing.
fn device_name(hostname: &str) -> String {
    let trimmed = hostname.trim();
    if trimmed.is_empty() {
        return "guardsync-desktop".to_string();
    }
    let mut out = String::new();
    let mut utf16_len = 0usize;
    for c in trimmed.chars() {
        let units = c.len_utf16();
        if utf16_len + units > MAX_DEVICE_NAME_UTF16 {
            break;
        }
        utf16_len += units;
        out.push(c);
    }
    out
}

/// Best-effort hostname without extra dependencies: environment first, then a fallback.
fn hostname() -> String {
    for key in ["COMPUTERNAME", "HOSTNAME"] {
        if let Ok(value) = std::env::var(key) {
            let value = value.trim();
            if !value.is_empty() {
                return value.to_string();
            }
        }
    }
    "guardsync-desktop".to_string()
}

/// Build the public QR payload (no secret material; the passphrase is applied by sealing).
fn build_payload(
    device_id: String,
    device_name: String,
    identity_public: &[u8; 32],
    ephemeral_public: &[u8; 32],
    nonce: &[u8; 32],
    created_unix: i64,
) -> PairingQrPayload {
    PairingQrPayload {
        version: 1,
        device_id,
        device_name,
        identity_public_b64: b64e(identity_public),
        ephemeral_public_b64: b64e(ephemeral_public),
        created_unix,
        expires_unix: created_unix.saturating_add(ROTATION_PERIOD_SECS),
        nonce_b64: b64e(nonce),
        counter: 0,
    }
}

/// Decode a base64url 32-byte identity, if it is well-formed.
fn identity_bytes(b64: &str) -> Option<[u8; 32]> {
    let bytes = b64d(b64).ok()?;
    <[u8; 32]>::try_from(bytes.as_slice()).ok()
}

/// Extract the non-secret display facts from an opened payload.
fn summarize_peer(payload: PairingQrPayload, our_identity: Option<[u8; 32]>) -> PeerSummary {
    let peer_identity = identity_bytes(&payload.identity_public_b64);
    let fingerprint = match peer_identity {
        Some(identity) => fingerprint_hex(&identity),
        None => "unavailable (invalid identity encoding)".to_string(),
    };
    let safety = match (peer_identity, our_identity) {
        (Some(peer), Some(ours)) => Some(safety_number(&peer, &ours)),
        _ => None,
    };
    PeerSummary {
        device_name: crate::sanitize_terminal(&payload.device_name),
        device_id: crate::sanitize_terminal(&payload.device_id),
        identity_b64: payload.identity_public_b64,
        fingerprint,
        safety,
        created_unix: payload.created_unix,
        expires_unix: payload.expires_unix,
        nonce_b64: payload.nonce_b64,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn payload_construction_matches_the_android_schema() {
        let created = 1_700_000_000i64;
        let payload = build_payload(
            "device-1".to_string(),
            "Test phone".to_string(),
            &[0x11; 32],
            &[0x22; 32],
            &[0x33; 32],
            created,
        );
        assert_eq!(payload.version, 1);
        assert_eq!(payload.device_id, "device-1");
        assert_eq!(payload.device_name, "Test phone");
        assert_eq!(payload.identity_public_b64, b64e(&[0x11; 32]));
        assert_eq!(payload.ephemeral_public_b64, b64e(&[0x22; 32]));
        assert_eq!(payload.nonce_b64, b64e(&[0x33; 32]));
        assert_eq!(payload.created_unix, created);
        assert_eq!(payload.expires_unix, created + ROTATION_PERIOD_SECS);
        assert_eq!(payload.counter, 0);
    }

    #[test]
    fn payload_expiry_saturates_instead_of_overflowing() {
        let payload = build_payload(
            "id".to_string(),
            "name".to_string(),
            &[0; 32],
            &[0; 32],
            &[0; 32],
            i64::MAX,
        );
        assert_eq!(payload.expires_unix, i64::MAX);
    }

    #[test]
    fn fingerprint_is_the_first_eight_sha512_bytes_in_hex() {
        let key = [7u8; 32];
        let expected = hex_lower(&sha512(&key)[..8]);
        assert_eq!(fingerprint_hex(&key), expected);
        assert_eq!(fingerprint_hex(&key).len(), 16);
        assert!(fingerprint_hex(&key)
            .chars()
            .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()));
        assert_ne!(fingerprint_hex(&key), fingerprint_hex(&[8u8; 32]));
    }

    #[test]
    fn device_id_is_a_stable_case_insensitive_hash() {
        let id = hashed_device_id("Workstation");
        assert_eq!(id, hashed_device_id("Workstation"));
        assert_eq!(id, hashed_device_id("workstation"));
        assert_eq!(id, hashed_device_id("  WORKSTATION  "));
        assert_ne!(id, hashed_device_id("other-pc"));
        assert!(id.starts_with("gsdesk-"));
        assert_eq!(id.len(), "gsdesk-".len() + 32);
        // The raw hostname is never part of the id.
        assert!(!id.contains("workstation"));
    }

    #[test]
    fn device_name_is_trimmed_bounded_and_falls_back() {
        assert_eq!(device_name("  "), "guardsync-desktop");
        assert_eq!(device_name(" PC "), "PC");
        let long = "x".repeat(MAX_DEVICE_NAME_UTF16 + 20);
        assert_eq!(device_name(&long).chars().count(), MAX_DEVICE_NAME_UTF16);
        // The bound is UTF-16 code units (one emoji is two), matching the QR validation.
        let emoji = "😀".repeat(MAX_DEVICE_NAME_UTF16);
        let bounded = device_name(&emoji);
        assert_eq!(bounded.encode_utf16().count(), MAX_DEVICE_NAME_UTF16);
        assert_eq!(bounded.chars().count(), MAX_DEVICE_NAME_UTF16 / 2);
    }

    #[test]
    fn passphrase_policy_counts_utf16_code_units() {
        // Below the minimum / at the minimum.
        assert_eq!(passphrase_problem(""), Some(PassphraseProblem::TooShort));
        assert_eq!(
            passphrase_problem("1234567"),
            Some(PassphraseProblem::TooShort)
        );
        assert_eq!(passphrase_problem("12345678"), None);
        // Not bytes and not `char`s: 8 BMP multi-byte characters are 8 units.
        assert_eq!(passphrase_problem("pässwörd"), None);
        assert_eq!(
            passphrase_problem("pässwö"),
            Some(PassphraseProblem::TooShort)
        );
        // Non-BMP characters count double: 4 emoji = 8 UTF-16 units, accepted.
        assert_eq!(passphrase_utf16_len("😀😀😀😀"), 8);
        assert_eq!(passphrase_problem("😀😀😀😀"), None);
        assert_eq!(
            passphrase_problem("😀😀😀"),
            Some(PassphraseProblem::TooShort)
        );
        // The 1024-unit maximum, on both sides of the boundary.
        assert_eq!(passphrase_problem(&"a".repeat(1024)), None);
        assert_eq!(
            passphrase_problem(&"a".repeat(1025)),
            Some(PassphraseProblem::TooLong)
        );
        assert_eq!(passphrase_problem(&"😀".repeat(512)), None);
        assert_eq!(
            passphrase_problem(&"😀".repeat(513)),
            Some(PassphraseProblem::TooLong)
        );
        // Messages state both bounds.
        assert!(PassphraseProblem::TooShort.message().contains("1024"));
        assert!(PassphraseProblem::TooLong.message().contains("1024"));
    }

    /// A panel carrying both a sealed QR and an opened peer summary.
    fn panel_with_results() -> PairingPanel {
        let mut panel = PairingPanel::new();
        panel.our_qr = Some("sealed-qr".to_string());
        panel.peer = Some(PeerSummary {
            device_name: "peer".to_string(),
            device_id: "peer-id".to_string(),
            identity_b64: "peer-key".to_string(),
            fingerprint: "00".to_string(),
            safety: Some("12345 67890".to_string()),
            created_unix: 1,
            expires_unix: 2,
            nonce_b64: "peer-nonce".to_string(),
        });
        panel
    }

    #[test]
    fn editing_the_passphrase_clears_both_results() {
        let mut panel = panel_with_results();
        panel.on_passphrase_edited();
        assert!(panel.our_qr.is_none());
        // The safety number must be gone with the summary it belonged to.
        assert!(panel.peer.is_none());
    }

    #[test]
    fn editing_the_peer_qr_clears_only_the_open_result() {
        let mut panel = panel_with_results();
        panel.on_peer_qr_edited();
        assert_eq!(panel.our_qr.as_deref(), Some("sealed-qr"));
        assert!(panel.peer.is_none());
    }

    #[test]
    fn invalidating_one_result_leaves_the_other_alone() {
        let mut panel = panel_with_results();
        panel.invalidate_seal_results();
        assert!(panel.our_qr.is_none());
        assert!(panel.peer.is_some());

        let mut panel = panel_with_results();
        panel.invalidate_open_results();
        assert!(panel.our_qr.is_some());
        assert!(panel.peer.is_none());
    }

    #[test]
    fn discard_removes_exactly_the_recorded_nonce() {
        let mut seen = QrReplaySeenSet::new();
        seen.record(None, "nonce-a", 100, 1_000).expect("record a");
        seen.record(None, "nonce-b", 100, 1_000).expect("record b");
        assert_eq!(seen.len(), 2);
        // A recorded nonce is replay-protected...
        assert!(seen.record(None, "nonce-a", 100, 1_000).is_err());
        // ...until it is discarded; the other entry is untouched.
        assert!(seen.discard(None, "nonce-a"));
        assert_eq!(seen.len(), 1);
        assert!(!seen.discard(None, "nonce-a"), "already gone");
        assert!(!seen.discard(None, "never-recorded"));
        assert_eq!(seen.len(), 1);
        // Discarding re-arms exactly that nonce; nonce-b stays protected throughout.
        assert!(seen.record(None, "nonce-a", 100, 1_000).is_ok());
        assert!(seen.record(None, "nonce-b", 100, 1_000).is_err());
        assert!(seen.discard(None, "nonce-b"));
        assert!(seen.record(None, "nonce-b", 100, 1_000).is_ok());
        assert_eq!(seen.len(), 2);
    }

    #[test]
    fn dropping_a_peer_summary_discards_only_its_nonce() {
        let mut panel = panel_with_results();
        panel
            .seen_set
            .record(None, "peer-nonce", 100, 1_000)
            .expect("record peer nonce");
        panel
            .seen_set
            .record(None, "unrelated-nonce", 100, 1_000)
            .expect("record unrelated nonce");
        assert_eq!(panel.seen_set.len(), 2);

        // Cancel path (peer-QR edit funnel): summary dropped, its nonce discarded,
        // the rest of the set survives (never a wholesale clear).
        panel.on_peer_qr_edited();
        assert!(panel.peer.is_none());
        assert_eq!(panel.seen_set.len(), 1);
        assert!(
            !panel.seen_set.discard(None, "peer-nonce"),
            "peer nonce gone"
        );
        assert!(
            panel
                .seen_set
                .record(None, "peer-nonce", 100, 1_000)
                .is_ok(),
            "discarded nonce can be recorded afresh"
        );
        assert!(
            panel
                .seen_set
                .record(None, "unrelated-nonce", 100, 1_000)
                .is_err(),
            "unrelated entry still replay-protected"
        );
    }

    #[test]
    fn passphrase_edit_also_discards_the_peer_nonce() {
        let mut panel = panel_with_results();
        panel
            .seen_set
            .record(None, "peer-nonce", 100, 1_000)
            .expect("record peer nonce");
        panel.on_passphrase_edited();
        assert!(panel.peer.is_none());
        assert!(panel.seen_set.is_empty());
    }

    #[test]
    fn apply_ok_restores_the_set_and_discards_the_replaced_peers_nonce() {
        let mut panel = panel_with_results(); // old peer nonce = "peer-nonce"
        let mut returned = QrReplaySeenSet::new();
        returned
            .record(None, "peer-nonce", 100, 1_000)
            .expect("old entry in returned set");
        returned
            .record(None, "new-nonce", 100, 1_000)
            .expect("new entry in returned set");

        let new_peer = PeerSummary {
            device_name: "new".to_string(),
            device_id: "new-id".to_string(),
            identity_b64: "new-key".to_string(),
            fingerprint: "11".to_string(),
            safety: Some("99999".to_string()),
            created_unix: 3,
            expires_unix: 4,
            nonce_b64: "new-nonce".to_string(),
        };
        let mut status = Status::default();
        panel.apply(
            JobOutcome::Opened(Ok(new_peer), Box::new(returned)),
            &mut status,
        );

        assert_eq!(status.kind, crate::gui::StatusKind::Ok);
        assert_eq!(
            panel.peer.as_ref().map(|p| p.nonce_b64.as_str()),
            Some("new-nonce")
        );
        // Returned set restored (2 entries), then old peer's nonce discarded (1 left):
        // the new nonce stays recorded, the old one is re-armed.
        assert_eq!(panel.seen_set.len(), 1);
        assert!(
            panel
                .seen_set
                .record(None, "peer-nonce", 100, 1_000)
                .is_ok(),
            "old nonce discarded"
        );
        assert!(
            panel
                .seen_set
                .record(None, "new-nonce", 100, 1_000)
                .is_err(),
            "new nonce replay-protected"
        );
    }

    #[test]
    fn apply_err_restores_the_set_without_a_summary() {
        let mut panel = PairingPanel::new();
        let mut returned = QrReplaySeenSet::new();
        returned
            .record(None, "kept-nonce", 100, 1_000)
            .expect("record kept nonce");
        let mut status = Status::default();
        panel.apply(
            JobOutcome::Opened(Err("bad passphrase".to_string()), Box::new(returned)),
            &mut status,
        );
        assert_eq!(status.kind, crate::gui::StatusKind::Error);
        assert!(panel.peer.is_none());
        assert_eq!(panel.seen_set.len(), 1);
        assert!(panel
            .seen_set
            .record(None, "kept-nonce", 100, 1_000)
            .is_err());
    }

    #[test]
    fn opening_records_the_nonce_in_the_panels_seen_set() {
        // End-to-end wiring (no window needed): seal a payload for a known passphrase,
        // open it through the panel worker, and verify replay recording landed back in
        // the panel's own set.
        let payload = build_payload(
            "peer-device".to_string(),
            "Peer phone".to_string(),
            &[0x42; 32],
            &[0x24; 32],
            &[0x33; 32],
            crate::now_unix(),
        );
        let passphrase_chars: Vec<char> = "passphrase".chars().collect();
        let text = seal_qr_v2(&payload, &passphrase_chars).expect("seal test payload");

        let ctx = egui::Context::default();
        let mut panel = PairingPanel::new();
        panel.passphrase = "passphrase".to_string();
        panel.peer_qr = text;
        let mut status = Status::default();
        panel.start_open(&ctx, &mut status);
        assert!(panel.is_busy());

        let deadline = std::time::Instant::now() + Duration::from_secs(15);
        while panel.is_busy() {
            panel.poll(&mut status);
            assert!(
                std::time::Instant::now() < deadline,
                "open worker did not finish in time (status: {} / {:?})",
                status.text,
                status.kind
            );
            std::thread::yield_now();
        }

        let peer = panel.peer.as_ref().expect("peer summary applied");
        assert_eq!(peer.nonce_b64, payload.nonce_b64);
        assert_eq!(status.kind, crate::gui::StatusKind::Ok);
        // The opened nonce is now replay-protected in the panel's restored set...
        assert_eq!(panel.seen_set.len(), 1);
        let now = crate::now_unix();
        assert!(
            panel
                .seen_set
                .record(None, &payload.nonce_b64, now, peer.expires_unix)
                .is_err(),
            "same nonce must read as a replay"
        );
        // ...and dropping the summary (cancel path) discards exactly it.
        panel.on_peer_qr_edited();
        assert!(panel.peer.is_none());
        assert!(panel.seen_set.is_empty());
    }

    #[test]
    fn qr_prefix_precheck_ignores_leading_whitespace_only() {
        assert!(looks_like_v2_qr("  guardsync-pair:v2:abc"));
        assert!(!looks_like_v2_qr("guardsync-pair:v1:abc"));
        assert!(!looks_like_v2_qr(""));
        assert!(!looks_like_v2_qr("not a qr"));
    }

    #[test]
    fn peer_summary_derives_fingerprint_and_safety_number() {
        let peer = [0x42u8; 32];
        let ours = [0x24u8; 32];
        let payload = PairingQrPayload {
            identity_public_b64: b64e(&peer),
            ..build_payload(
                "id".to_string(),
                "name".to_string(),
                &[1; 32],
                &[2; 32],
                &[3; 32],
                10,
            )
        };
        let summary = summarize_peer(payload, Some(ours));
        assert_eq!(summary.fingerprint, fingerprint_hex(&peer));
        let expected = safety_number(&peer, &ours);
        assert_eq!(summary.safety.as_deref(), Some(expected.as_str()));
        // The nonce is carried through verbatim for seen-set discard accounting.
        assert_eq!(summary.nonce_b64, b64e(&[3; 32]));
    }

    #[test]
    fn peer_summary_without_local_identity_has_no_safety_number() {
        let payload = build_payload(
            "id".to_string(),
            "name".to_string(),
            &[9; 32],
            &[2; 32],
            &[3; 32],
            10,
        );
        let summary = summarize_peer(payload, None);
        assert!(summary.safety.is_none());
    }

    #[test]
    fn peer_summary_marks_a_malformed_identity_unavailable() {
        let payload = PairingQrPayload {
            identity_public_b64: "not base64url!!!".to_string(),
            ..build_payload(
                "id".to_string(),
                "name".to_string(),
                &[1; 32],
                &[2; 32],
                &[3; 32],
                10,
            )
        };
        let summary = summarize_peer(payload, Some([7; 32]));
        assert!(summary.fingerprint.contains("unavailable"));
        assert!(summary.safety.is_none());
    }

    #[test]
    fn worker_result_is_delivered_through_the_channel() {
        let mut panel = PairingPanel::new();
        let mut status = Status::default();
        panel
            .spawn(JobKind::Seal, "passphrase".to_string(), |chars| {
                assert_eq!(
                    chars,
                    &['p', 'a', 's', 's', 'p', 'h', 'r', 'a', 's', 'e'][..]
                );
                JobOutcome::Sealed(Ok("sealed".to_string()))
            })
            .expect("spawn test worker");

        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while panel.job.is_some() {
            panel.poll(&mut status);
            assert!(
                std::time::Instant::now() < deadline,
                "worker did not finish in time"
            );
            std::thread::yield_now();
        }
        assert_eq!(panel.our_qr.as_deref(), Some("sealed"));
    }

    #[test]
    fn disconnected_worker_reports_an_error() {
        let (tx, rx) = mpsc::channel();
        drop(tx);
        let mut panel = PairingPanel::new();
        panel.job = Some(Job {
            kind: JobKind::Open,
            rx,
        });
        let mut status = Status::default();
        panel.poll(&mut status);
        assert!(panel.job.is_none());
        assert_eq!(status.kind, crate::gui::StatusKind::Error);
    }

    #[test]
    fn peer_strings_are_sanitized_for_display() {
        let payload = build_payload(
            "id\nwith\u{202e}controls".to_string(),
            "name\r\t".to_string(),
            &[1; 32],
            &[2; 32],
            &[3; 32],
            10,
        );
        let summary = summarize_peer(payload, None);
        assert!(!summary.device_id.contains('\n'));
        assert!(!summary.device_id.contains('\u{202e}'));
        assert!(summary.device_id.contains("\\n"));
        assert!(summary.device_name.contains("\\r"));
    }
}
