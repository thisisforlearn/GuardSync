//! Desktop GUI shell for `guardsync-desktop`.
//!
//! This module owns the shared application state and the native entry point:
//!
//! - [`GuiState`] holds the selected [`Tab`], the one-line [`Status`] message every panel can
//!   write into, the [`theme::Theme`] and one panel struct per tab.
//! - [`Status`] / [`StatusKind`] are the small, secret-free status channel shared by the
//!   panels; the bottom bar renders the latest message.
//! - [`run_gui`] starts the native window (called from `main.rs` for `--gui`).
//!
//! Nothing here stores secrets: panels own their own state and only publish short
//! user-facing messages through [`Status`].

pub mod about_panel;
pub mod courier_panel;
pub mod pairing_panel;
pub mod theme;
pub mod vault_panel;
pub mod widgets;

use eframe::egui;

/// Tabs shown in the top bar, in display order.
const TABS: [Tab; 4] = [Tab::Pairing, Tab::Courier, Tab::Vault, Tab::About];

/// Top-level tab of the main window; selects which panel is shown.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tab {
    /// Show or scan pairings (QR code or a pasted sealed payload).
    Pairing,
    /// Send and receive messages through a local courier directory.
    Courier,
    /// Local identity vault: directory, lock status, init/recover.
    Vault,
    /// Version, author, license and links.
    About,
}

impl Tab {
    /// Short button label for this tab.
    fn label(self) -> &'static str {
        match self {
            Tab::Pairing => "Pairing",
            Tab::Courier => "Courier",
            Tab::Vault => "Vault",
            Tab::About => "About",
        }
    }
}

/// Severity of a [`Status`] message; drives the color in the status bar.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum StatusKind {
    /// Neutral information.
    #[default]
    Info,
    /// The last action succeeded.
    Ok,
    /// Something looks off but did not fail.
    Warn,
    /// The last action failed.
    Error,
}

/// One secret-free status message shared by all panels.
///
/// Panels replace it after an action; the bottom bar always shows the latest one.
#[derive(Clone, Debug, Default)]
pub struct Status {
    /// Severity, used for the status bar color.
    pub kind: StatusKind,
    /// Short user-facing text. Never put secret material here.
    pub text: String,
}

impl Status {
    /// Replace the message with neutral information.
    pub fn info(&mut self, s: impl Into<String>) {
        self.set(StatusKind::Info, s);
    }

    /// Replace the message with a success report.
    pub fn ok(&mut self, s: impl Into<String>) {
        self.set(StatusKind::Ok, s);
    }

    /// Replace the message with a warning.
    pub fn warn(&mut self, s: impl Into<String>) {
        self.set(StatusKind::Warn, s);
    }

    /// Replace the message with an error.
    pub fn error(&mut self, s: impl Into<String>) {
        self.set(StatusKind::Error, s);
    }

    /// Set severity and text together.
    fn set(&mut self, kind: StatusKind, s: impl Into<String>) {
        self.kind = kind;
        self.text = s.into();
    }
}

/// Everything the GUI owns: selected tab, status line, theme and one panel per tab.
pub struct GuiState {
    /// Currently selected tab.
    pub tab: Tab,
    /// Latest status message, rendered in the bottom bar.
    pub status: Status,
    /// Active theme (colors, spacing, text styles).
    pub theme: theme::Theme,
    /// Pairing panel state.
    pub pairing: pairing_panel::PairingPanel,
    /// Courier panel state.
    pub courier: courier_panel::CourierPanel,
    /// Vault panel state.
    pub vault: vault_panel::VaultPanel,
    /// About panel state.
    pub about: about_panel::AboutPanel,
}

impl GuiState {
    /// Build the GUI state for a fresh window.
    ///
    /// Applies the theme to the egui context, creates every panel and sets the initial
    /// status message.
    pub fn new(cc: &eframe::CreationContext<'_>) -> Self {
        let theme = theme::Theme::dark();
        theme.apply(&cc.egui_ctx);
        let mut status = Status::default();
        status.info("Ready.");
        Self {
            tab: Tab::Pairing,
            status,
            theme,
            pairing: pairing_panel::PairingPanel::new(),
            courier: courier_panel::CourierPanel::new(),
            vault: vault_panel::VaultPanel::new(),
            about: about_panel::AboutPanel::new(),
        }
    }

    /// Top bar: application title and the tab buttons.
    fn top_bar(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            ui.heading("GuardSync");
            ui.separator();
            for tab in TABS {
                ui.selectable_value(&mut self.tab, tab, tab.label());
            }
        });
        ui.add_space(2.0);
    }

    /// Central area: dispatch to the panel of the selected tab.
    fn tab_content(&mut self, ui: &mut egui::Ui) {
        // Explicit field split so each panel borrows only what it needs: the panel itself
        // mutably, the theme shared, and (for most panels) the status line mutably.
        let Self {
            tab,
            status,
            theme,
            pairing,
            courier,
            vault,
            about,
        } = self;
        match *tab {
            Tab::Pairing => pairing.ui(ui, theme, status),
            Tab::Courier => courier.ui(ui, theme, status),
            Tab::Vault => vault.ui(ui, theme, status),
            Tab::About => about.ui(ui, theme),
        }
    }

    /// Bottom bar: the latest status message, colored by severity.
    ///
    /// Wrapped so long messages flow instead of clipping, truncated to
    /// [`STATUS_BAR_MAX_CHARS`] characters for display with the full text in a tooltip.
    fn status_line(&mut self, ui: &mut egui::Ui) {
        let color = match self.status.kind {
            StatusKind::Info => self.theme.muted,
            StatusKind::Ok => self.theme.ok,
            StatusKind::Warn => self.theme.warn,
            StatusKind::Error => self.theme.error,
        };
        ui.horizontal_wrapped(|ui| {
            let full = format!("{} {}", status_prefix(self.status.kind), self.status.text);
            let shown = truncate_status_bar(&full, STATUS_BAR_MAX_CHARS);
            ui.colored_label(color, shown).on_hover_text(full);
        });
    }
}

impl eframe::App for GuiState {
    // eframe/egui 0.38 hands the app the root `Ui` (the old `update(ctx, frame)` hook is gone).
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        // Poll every panel's background job regardless of the selected tab, so a worker
        // finishing while the user is on another tab still updates the status line (and
        // each panel's state) instead of going stale until the tab is revisited.
        {
            let Self {
                status,
                pairing,
                courier,
                vault,
                ..
            } = self;
            pairing.poll_pending(status);
            courier.poll_pending(status);
            vault.poll_pending(status);
            if pairing.is_busy() || courier.is_busy() || vault.is_busy() {
                ui.ctx()
                    .request_repaint_after(std::time::Duration::from_millis(100));
            }
        }

        egui::Panel::top("guardsync_top_bar").show(ui, |ui| self.top_bar(ui));
        egui::Panel::bottom("guardsync_status_bar").show(ui, |ui| self.status_line(ui));
        egui::CentralPanel::default().show(ui, |ui| self.tab_content(ui));
    }
}

/// Maximum characters shown inline in the bottom status bar (the rest lives in a tooltip).
const STATUS_BAR_MAX_CHARS: usize = 200;

/// Truncate `text` to at most `max_chars` characters, ending with `...` when truncated.
///
/// Counts Unicode scalar values (never bytes), so it cannot split a multi-byte character.
/// Degenerate caps are safe: `0` yields empty, `1..=3` yields a plain character prefix.
fn truncate_status_bar(text: &str, max_chars: usize) -> String {
    if text.chars().count() <= max_chars {
        return text.to_string();
    }
    if max_chars <= 3 {
        return text.chars().take(max_chars).collect();
    }
    let keep = max_chars - 3;
    let mut out: String = text.chars().take(keep).collect();
    out.push_str("...");
    out
}

/// Short, accessible prefix for a status severity (color alone is not enough).
fn status_prefix(kind: StatusKind) -> &'static str {
    match kind {
        StatusKind::Info => "info:",
        StatusKind::Ok => "ok:",
        StatusKind::Warn => "warning:",
        StatusKind::Error => "error:",
    }
}

/// Launch the desktop GUI.
///
/// Opens a native eframe window (about 1000x760, resizable down to a minimum size).
///
/// # Errors
///
/// Returns [`eframe::Error`] when the window or graphics context cannot be created (for
/// example in a headless session) or when the event loop fails.
pub fn run_gui() -> eframe::Result<()> {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("GuardSync")
            .with_inner_size(egui::vec2(1000.0, 760.0))
            .with_min_inner_size(egui::vec2(720.0, 520.0)),
        ..Default::default()
    };
    eframe::run_native(
        "GuardSync",
        options,
        Box::new(|cc| Ok(Box::new(GuiState::new(cc)))),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_bar_truncation_leaves_short_text_alone() {
        assert_eq!(truncate_status_bar("ready", 200), "ready");
        assert_eq!(truncate_status_bar("", 200), "");
        let exact = "x".repeat(10);
        assert_eq!(truncate_status_bar(&exact, 10), exact);
    }

    #[test]
    fn status_bar_truncation_bounds_length_and_marks_the_cut() {
        let long = "x".repeat(500);
        let shown = truncate_status_bar(&long, 200);
        assert_eq!(shown.chars().count(), 200);
        assert!(shown.ends_with("..."), "{shown}");
        assert!(shown.starts_with("xxx"));
    }

    #[test]
    fn status_bar_truncation_counts_chars_not_bytes() {
        // 4-byte emoji: a byte-based cut would split one and change the length.
        let text = "😀".repeat(20);
        let shown = truncate_status_bar(&text, 10);
        assert_eq!(shown.chars().count(), 10);
        assert!(shown.ends_with("..."));
        assert_eq!(shown.chars().take(7).count(), 7);
    }

    #[test]
    fn status_bar_truncation_handles_degenerate_caps() {
        assert_eq!(truncate_status_bar("hello", 0), "");
        assert_eq!(truncate_status_bar("hello", 1), "h");
        assert_eq!(truncate_status_bar("hello", 3), "hel");
        assert_eq!(truncate_status_bar("hello", 4), "h...");
        assert_eq!(truncate_status_bar("", 0), "");
    }
}
