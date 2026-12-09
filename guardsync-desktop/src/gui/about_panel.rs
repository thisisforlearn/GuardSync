//! About panel: version, author, license, project links and honest limits.

use eframe::egui::{self, RichText};

use crate::gui::theme::Theme;
use crate::gui::widgets::{heading, subheading};

/// Canonical license text link (the license itself is GPL-3.0-only).
const LICENSE_URL: &str = "https://www.gnu.org/licenses/gpl-3.0.en.html";

/// Project profiles shown in the about panel.
const LINKS: [(&str, &str); 3] = [
    ("GitHub", "https://github.com/thisisforlearn"),
    ("GitLab", "https://gitlab.com/neko-meow"),
    ("Hugging Face", "https://huggingface.co/neko-i-am-a-cat"),
];

/// Known gaps, stated plainly instead of being hidden.
const LIMITS: [&str; 3] = [
    "No device testing yet.",
    "The courier panel is not wired yet.",
    "Android <-> desktop interoperability is still pending.",
];

/// The "About" tab: version, author, license, links and honest limits.
pub struct AboutPanel;

impl Default for AboutPanel {
    fn default() -> Self {
        Self::new()
    }
}

impl AboutPanel {
    /// Create the about panel.
    pub fn new() -> Self {
        Self
    }

    /// Draw the about panel (inside a scroll area so nothing clips at minimum size).
    pub fn ui(&mut self, ui: &mut egui::Ui, theme: &Theme) {
        egui::ScrollArea::vertical()
            .auto_shrink([false, false])
            .show(ui, |ui| self.contents(ui, theme));
    }

    /// Draw the panel body; [`AboutPanel::ui`] adds scrolling.
    fn contents(&mut self, ui: &mut egui::Ui, theme: &Theme) {
        heading(ui, theme, "GuardSync");
        subheading(ui, theme, "About");
        ui.label(
            RichText::new(format!("Version {}", env!("CARGO_PKG_VERSION"))).color(theme.muted),
        );

        ui.add_space(6.0);
        ui.label(
            "Local-first desktop receiver for GuardSync pairing and courier messages, \
             built on the shared guardsync core. No networking code in this crate, and \
             no secrets are logged.",
        );

        ui.add_space(8.0);
        ui.separator();
        ui.add_space(8.0);

        ui.horizontal_wrapped(|ui| {
            ui.label(RichText::new("Author").color(theme.muted));
            ui.label("Vaibhav (legal name)");
        });
        ui.horizontal_wrapped(|ui| {
            ui.label(RichText::new("License").color(theme.muted));
            ui.label("GPL-3.0-only");
            ui.hyperlink(LICENSE_URL);
        });
        for (label, url) in LINKS {
            ui.horizontal_wrapped(|ui| {
                ui.label(RichText::new(label).color(theme.muted));
                ui.hyperlink(url);
            });
        }

        ui.add_space(8.0);
        ui.separator();
        ui.add_space(8.0);

        subheading(ui, theme, "Honest limits");
        for limit in LIMITS {
            ui.label(RichText::new(format!("- {limit}")).color(theme.warn));
        }
    }
}
