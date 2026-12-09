//! GuardSync desktop theme: brand palette, typography, spacing and widget styling.
//!
//! [`Theme`] exposes the brand colors as plain [`egui::Color32`] values so panels
//! and widgets can paint with them directly, while [`Theme::apply`] installs a
//! matching dark [`egui::Visuals`] (plus spacing and text styles) on the context.
//! Only `egui` is used here; the theme has no other dependencies.

use eframe::egui::{
    self,
    style::{WidgetVisuals, Widgets},
    vec2, Color32, CornerRadius, FontFamily, FontId, Margin, Stroke, TextStyle, Visuals,
};

/// GuardSync brand palette.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Theme {
    /// Application background (`#0B1220`).
    pub bg: Color32,
    /// Raised surfaces: windows, panels, buttons (`#111A2E`).
    pub panel: Color32,
    /// Primary text (`#E6EDF7`).
    pub text: Color32,
    /// Secondary text and inactive icons (`#8FA3BF`).
    pub muted: Color32,
    /// Brand accent (`#3DDC97`).
    pub accent: Color32,
    /// Success state (`#3DDC97`).
    pub ok: Color32,
    /// Warning state (`#F2C14E`).
    pub warn: Color32,
    /// Error state (`#FF6B6B`).
    pub error: Color32,
}

impl Theme {
    /// The GuardSync dark palette.
    pub fn dark() -> Self {
        Self {
            bg: Color32::from_rgb(0x0B, 0x12, 0x20),
            panel: Color32::from_rgb(0x11, 0x1A, 0x2E),
            text: Color32::from_rgb(0xE6, 0xED, 0xF7),
            muted: Color32::from_rgb(0x8F, 0xA3, 0xBF),
            accent: Color32::from_rgb(0x3D, 0xDC, 0x97),
            ok: Color32::from_rgb(0x3D, 0xDC, 0x97),
            warn: Color32::from_rgb(0xF2, 0xC1, 0x4E),
            error: Color32::from_rgb(0xFF, 0x6B, 0x6B),
        }
    }

    /// Install this palette as the active egui style.
    ///
    /// Sets dark visuals (window/panel fills, widget states including hover and
    /// active, text and selection colors, corner radii), comfortable spacing and
    /// readable default text sizes. Safe to call more than once: it always
    /// overwrites the same subset of style settings.
    pub fn apply(&self, ctx: &egui::Context) {
        // GuardSync is dark-only: pin the preference so the OS light mode cannot
        // swap in egui's light style behind our back.
        ctx.set_theme(egui::ThemePreference::Dark);

        let faint = blend(self.bg, self.panel, 0.60);
        let border = blend(self.panel, self.muted, 0.28);
        let raised = blend(self.panel, self.text, 0.07);
        let hover = blend(self.panel, self.accent, 0.16);
        let active = blend(self.panel, self.accent, 0.42);
        // Text edits and other "recessed" surfaces sit below the background.
        let inset = blend(self.bg, Color32::BLACK, 0.45);

        let mut visuals = Visuals::dark();
        // Text color comes from the widget states below (`noninteractive.fg_stroke`
        // for labels), so hover/active/selection keep their own foreground colors.
        // "Weak" text gets the muted brand color instead of a dimmed variant.
        visuals.weak_text_color = Some(self.muted);
        visuals.hyperlink_color = self.accent;
        visuals.warn_fg_color = self.warn;
        visuals.error_fg_color = self.error;

        visuals.panel_fill = self.bg;
        visuals.window_fill = self.panel;
        visuals.extreme_bg_color = inset;
        visuals.faint_bg_color = faint;
        visuals.window_stroke = Stroke::new(1.0, border);
        visuals.window_corner_radius = CornerRadius::same(10);
        visuals.menu_corner_radius = CornerRadius::same(8);

        // Selected text: dark ink on the bright accent reads well in both text
        // edits and selectable labels/rows.
        visuals.selection.bg_fill = self.accent;
        visuals.selection.stroke = Stroke::new(1.0, self.bg);
        visuals.text_cursor.stroke = Stroke::new(2.0, self.accent);

        visuals.widgets = Widgets {
            noninteractive: widget(self.panel, self.panel, border, self.text),
            inactive: widget(raised, raised, border, self.text),
            hovered: widget(hover, hover, self.accent, self.text),
            active: widget(active, active, self.accent, self.text),
            open: widget(self.panel, hover, self.accent, self.text),
        };

        visuals.grid.stripe_fill = Some(faint);
        visuals.table.striped = true;
        visuals.table.stripe_fill = Some(faint);
        visuals.table.header_fill = raised;
        visuals.table.hovered_row_fill = Some(hover);
        visuals.table.selected_row_fill = Some(active);
        visuals.table.outer_stroke = Stroke::new(1.0, border);

        visuals.code.bg_color = inset;
        visuals.code.stroke = Stroke::new(1.0, border);
        visuals.code.corner_radius = CornerRadius::same(4);

        visuals.slider_trailing_fill = true;

        visuals.window_shadow.offset = [0, 6];
        visuals.window_shadow.blur = 18;
        visuals.popup_shadow.offset = [0, 4];
        visuals.popup_shadow.blur = 12;

        let mut style = ctx.style_of(egui::Theme::Dark).as_ref().clone();
        style.visuals = visuals;
        // Make sure our text sizes below are actually the ones in effect.
        style.override_font_id = None;
        style.override_text_style = None;

        style.spacing.item_spacing = vec2(10.0, 8.0);
        style.spacing.button_padding = vec2(12.0, 6.0);
        style.spacing.window_margin = Margin::same(10);
        style.spacing.menu_margin = Margin::same(8);
        style.spacing.indent = 20.0;
        style.spacing.interact_size = vec2(48.0, 26.0);
        style.spacing.slider_width = 140.0;
        style.spacing.combo_width = 160.0;
        style.spacing.text_edit_width = 320.0;
        style.spacing.icon_width = 16.0;
        style.spacing.icon_width_inner = 9.0;
        style.spacing.icon_spacing = 6.0;
        style.spacing.scroll.content_margin = Margin::same(4);
        style.animation_time = 0.15;

        style.text_styles = [
            (
                TextStyle::Small,
                FontId::new(11.0, FontFamily::Proportional),
            ),
            (TextStyle::Body, FontId::new(15.0, FontFamily::Proportional)),
            (
                TextStyle::Button,
                FontId::new(15.0, FontFamily::Proportional),
            ),
            (
                TextStyle::Heading,
                FontId::new(22.0, FontFamily::Proportional),
            ),
            (
                TextStyle::Monospace,
                FontId::new(14.0, FontFamily::Monospace),
            ),
        ]
        .into();

        // Keep both theme slots identical: nothing in the app can then flip to
        // egui's default light look.
        ctx.set_style_of(egui::Theme::Dark, style.clone());
        ctx.set_style_of(egui::Theme::Light, style);
    }
}

/// A widget state with GuardSync rounding and no size expansion.
fn widget(
    bg_fill: Color32,
    weak_bg_fill: Color32,
    border: Color32,
    text: Color32,
) -> WidgetVisuals {
    WidgetVisuals {
        bg_fill,
        weak_bg_fill,
        bg_stroke: Stroke::new(1.0, border),
        fg_stroke: Stroke::new(1.0, text),
        corner_radius: CornerRadius::same(6),
        expansion: 0.0,
    }
}

/// Linearly blend two opaque colors in sRGB space.
fn blend(a: Color32, b: Color32, t: f32) -> Color32 {
    let t = t.clamp(0.0, 1.0);
    let mix = |x: u8, y: u8| (x as f32 + (y as f32 - x as f32) * t).round() as u8;
    Color32::from_rgb(mix(a.r(), b.r()), mix(a.g(), b.g()), mix(a.b(), b.b()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dark_palette_matches_brand() {
        let theme = Theme::dark();
        assert_eq!(theme.bg, Color32::from_rgb(0x0B, 0x12, 0x20));
        assert_eq!(theme.panel, Color32::from_rgb(0x11, 0x1A, 0x2E));
        assert_eq!(theme.text, Color32::from_rgb(0xE6, 0xED, 0xF7));
        assert_eq!(theme.muted, Color32::from_rgb(0x8F, 0xA3, 0xBF));
        assert_eq!(theme.accent, Color32::from_rgb(0x3D, 0xDC, 0x97));
        assert_eq!(theme.ok, theme.accent);
        assert_eq!(theme.warn, Color32::from_rgb(0xF2, 0xC1, 0x4E));
        assert_eq!(theme.error, Color32::from_rgb(0xFF, 0x6B, 0x6B));
    }

    #[test]
    fn apply_installs_dark_brand_style() {
        let ctx = egui::Context::default();
        let theme = Theme::dark();
        theme.apply(&ctx);

        for mode in [egui::Theme::Dark, egui::Theme::Light] {
            let style = ctx.style_of(mode);
            assert!(style.visuals.dark_mode);
            assert_eq!(style.visuals.panel_fill, theme.bg);
            assert_eq!(style.visuals.window_fill, theme.panel);
            assert_eq!(
                style.visuals.widgets.noninteractive.fg_stroke.color,
                theme.text
            );
            assert_eq!(
                style
                    .text_styles
                    .get(&TextStyle::Body)
                    .map(|font| font.size),
                Some(15.0)
            );
        }
    }
}
