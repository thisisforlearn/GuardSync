//! Reusable egui widgets shared by the GuardSync desktop panels.
//!
//! Every widget takes the caller's [`Theme`] so the panels stay visually consistent, and
//! nothing here handles secret material: text is painted exactly as given, and the QR texture
//! is uploaded under a fixed, non-secret debug name.
//!
//! `egui` is not a direct dependency of this crate; it is re-exported by `eframe`.

use eframe::egui::{self, RichText, TextEdit, Ui};

use crate::gui::theme::Theme;
use crate::gui::{Status, StatusKind};
use crate::qr_render::{render, QrImage};

/// Quiet zone kept around the QR code, in modules, so scanners can find it.
const QR_QUIET_MODULES: usize = 4;

/// Fixed texture debug name.
///
/// It must never contain the encoded text: QR payloads can carry pairing secrets, and
/// texture names show up in debug tooling. The texture manager assigns a unique id anyway.
const QR_TEXTURE_NAME: &str = "guardsync-qr";

/// Draw a large primary heading in the theme's text color.
pub fn heading(ui: &mut Ui, theme: &Theme, text: &str) {
    ui.label(RichText::new(text).heading().strong().color(theme.text));
}

/// Draw a smaller secondary heading in the theme's accent color.
pub fn subheading(ui: &mut Ui, theme: &Theme, text: &str) {
    ui.label(RichText::new(text).strong().color(theme.accent));
}

/// Draw one status message, colored by [`StatusKind`].
///
/// A short textual prefix (`info:`, `ok:`, `warning:`, `error:`) carries the severity too,
/// so the message does not rely on color alone.
pub fn status_line(ui: &mut Ui, theme: &Theme, status: &Status) {
    let (color, prefix) = match status.kind {
        StatusKind::Info => (theme.muted, "info:"),
        StatusKind::Ok => (theme.ok, "ok:"),
        StatusKind::Warn => (theme.warn, "warning:"),
        StatusKind::Error => (theme.error, "error:"),
    };
    ui.horizontal_wrapped(|ui| {
        ui.label(RichText::new(prefix).strong().color(color));
        ui.label(RichText::new(status.text.as_str()).color(color));
    });
}

/// Draw a labeled single-line text field and return the field's [`egui::Response`].
///
/// The label sits above the field in the theme's muted color. When `password` is true the
/// text is masked and cannot be copied out of the field. The value is only borrowed by the
/// field: this widget never copies, logs or transmits it.
pub fn labeled_field(
    ui: &mut Ui,
    theme: &Theme,
    label: &str,
    value: &mut String,
    password: bool,
) -> egui::Response {
    labeled_field_opts(ui, theme, label, value, password, true, None)
}

/// Like [`labeled_field`], but with an explicit enabled state and an optional stable widget id.
///
/// A stable `id` is required for secret fields: egui's `TextEdit` undo history snapshots the
/// text on every edit, so a password field must be clearable deterministically (see
/// [`clear_text_edit_undoer`]). When `password` is true, the undo history is cleared after
/// every edit in the same frame, so Ctrl+Z can never restore an earlier secret snapshot.
pub fn labeled_field_opts(
    ui: &mut Ui,
    theme: &Theme,
    label: &str,
    value: &mut String,
    password: bool,
    enabled: bool,
    id: Option<egui::Id>,
) -> egui::Response {
    ui.vertical(|ui| {
        ui.label(RichText::new(label).small().color(theme.muted));
        let width = ui.available_width();
        let mut edit = TextEdit::singleline(value)
            .password(password)
            .text_color(theme.text)
            .background_color(theme.panel)
            .desired_width(width);
        if let Some(id) = id {
            edit = edit.id(id);
        }
        let response = ui.add_enabled(enabled, edit);
        if password && response.changed() {
            // `TextEdit::show` stored its state (with a fresh undo snapshot) during the add
            // above; wipe that snapshot now that the edit is complete.
            clear_text_edit_undoer(ui.ctx(), response.id);
        }
        response
    })
    .inner
}

/// Clear the egui undo history of the text edit with the given (stable) id and store it back.
///
/// egui 0.38: [`egui::TextEdit::load_state`] loads the persisted [`egui::text_edit::TextEditState`]
/// (not re-exported at the crate root), `clear_undoer()` resets its undoer, and
/// [`egui::TextEdit::store_state`] persists the cleared state. A missing state is a no-op.
/// Call this after a secret has been consumed (moved out of its field) or cleared, so
/// Ctrl+Z cannot resurrect it from an undo snapshot.
pub fn clear_text_edit_undoer(ctx: &egui::Context, id: egui::Id) {
    if let Some(mut state) = TextEdit::load_state(ctx, id) {
        state.clear_undoer();
        TextEdit::store_state(ctx, id, state);
    }
}

/// Largest QR texture side this view will ever allocate, in pixels.
///
/// A QR shown at a few pixels per module needs far less than this; the cap exists so an
/// oversized image is rejected by a cheap dimension pre-check instead of allocating a
/// huge RGBA buffer first. The effective cap is the smaller of this and the GPU's
/// `max_texture_side` for the current viewport.
const MAX_QR_TEXTURE_SIDE: usize = 2048;

/// A failed QR rebuild, remembered so the same (text, scale, cap) is not retried every frame.
///
/// The cap is part of the key: the same text may legitimately succeed later if the GPU
/// reports a larger `max_texture_side` (for example after moving to another monitor).
struct QrFailure {
    /// Text that failed to render.
    text: String,
    /// Scale that failed.
    scale_px: usize,
    /// GPU texture-side cap in effect when it failed.
    max_side: usize,
    /// Human-readable error returned to the caller.
    message: String,
}

impl QrFailure {
    /// Whether this failure covers exactly this (text, scale, cap) request.
    fn applies_to(&self, text: &str, scale_px: usize, max_side: usize) -> bool {
        self.text == text && self.scale_px == scale_px && self.max_side == max_side
    }
}

/// QR code view that caches its GPU texture.
///
/// Rendering a QR matrix and uploading it every frame would be wasteful, so the texture is
/// built once per (text, scale) pair and reused until either changes. Failures are cached
/// per (text, scale, cap) too, so a permanently unrenderable QR is rebuilt at most once
/// instead of on every frame. Dropping the view (or calling [`QrView::clear`]) frees the
/// texture and forgets both caches.
pub struct QrView {
    /// Cached GPU texture of the last successfully rendered QR code.
    texture: Option<egui::TextureHandle>,
    /// Text the cached texture was rendered from (set only on success).
    cached_text: Option<String>,
    /// Pixel scale the cached texture was rendered at.
    cached_scale: usize,
    /// Last failure, replayed verbatim until text, scale or cap changes.
    failed: Option<QrFailure>,
}

impl QrView {
    /// Create an empty view; the first [`QrView::show`] renders and uploads the QR code.
    pub fn new() -> Self {
        Self {
            texture: None,
            cached_text: None,
            cached_scale: 0,
            failed: None,
        }
    }

    /// Render `text` as a QR code and show it, at `scale_px` pixels per QR module.
    ///
    /// The pixel dimensions are pre-checked against the GPU texture cap (and
    /// [`MAX_QR_TEXTURE_SIDE`]) *before* [`crate::qr_render::render`] allocates its RGBA
    /// buffer, so an oversized image is never allocated. The RGBA pixels are then uploaded
    /// once through [`egui::Context::load_texture`] with nearest-neighbor filtering; later
    /// frames with the same text and scale only paint the cached texture. A scale change
    /// rebuilds it too, because the image size is baked into the texture.
    ///
    /// # Errors
    ///
    /// Returns a human-readable message when the text cannot be encoded (empty or too
    /// long), the scale is out of range, or the image would exceed the texture caps.
    /// Nothing is drawn and no texture is replaced on error; the failure is cached and the
    /// same message is returned again until text, scale or cap changes.
    pub fn show(&mut self, ui: &mut Ui, text: &str, scale_px: usize) -> Result<(), String> {
        let max_side = ui.ctx().input(|i| i.max_texture_side);
        let cache_hit = self.texture.is_some()
            && self.cached_text.as_deref() == Some(text)
            && self.cached_scale == scale_px;
        if !cache_hit {
            if let Some(failed) = &self.failed {
                if failed.applies_to(text, scale_px, max_side) {
                    return Err(failed.message.clone());
                }
            }
            if let Err(error) = self.rebuild(ui, text, scale_px, max_side) {
                self.failed = Some(QrFailure {
                    text: text.to_owned(),
                    scale_px,
                    max_side,
                    message: error.clone(),
                });
                return Err(error);
            }
        }
        if let Some(texture) = &self.texture {
            ui.image(texture);
        }
        Ok(())
    }

    /// Build and upload the texture for `(text, scale_px)`, or explain why that is impossible.
    ///
    /// The dimension pre-check encodes only the QR matrix (no pixel buffer); the render
    /// that follows re-encodes, which is cheap next to painting the pixels it guards.
    fn rebuild(
        &mut self,
        ui: &mut Ui,
        text: &str,
        scale_px: usize,
        max_side: usize,
    ) -> Result<(), String> {
        precheck_qr_dimensions(text, scale_px, QR_QUIET_MODULES, max_side)?;
        let qr = render(text, scale_px, QR_QUIET_MODULES)?;
        // Defensive re-check on the real dimensions (the pre-check already guarantees it).
        check_qr_dimensions(qr.width, qr.height, max_side)?;
        let image = qr_color_image(qr)?;
        self.texture = Some(ui.ctx().load_texture(
            QR_TEXTURE_NAME,
            image,
            egui::TextureOptions::NEAREST,
        ));
        self.cached_text = Some(text.to_owned());
        self.cached_scale = scale_px;
        self.failed = None;
        Ok(())
    }

    /// Drop the cached texture (freeing it on the GPU) and forget text, scale and failures.
    pub fn clear(&mut self) {
        self.texture = None;
        self.cached_text = None;
        self.cached_scale = 0;
        self.failed = None;
    }
}

/// Pixel side of a square QR image: `(modules + 2 * quiet_modules) * scale_px`, checked.
fn qr_side_px(modules: usize, quiet_modules: usize, scale_px: usize) -> Result<usize, String> {
    let quiet_total = quiet_modules
        .checked_mul(2)
        .ok_or_else(|| "QR dimensions overflow".to_string())?;
    let total_modules = modules
        .checked_add(quiet_total)
        .ok_or_else(|| "QR dimensions overflow".to_string())?;
    total_modules
        .checked_mul(scale_px)
        .ok_or_else(|| "QR pixel dimensions overflow".to_string())
}

/// Check QR pixel dimensions against the effective texture cap, without allocating anything.
///
/// The effective side cap is `min(max_side, MAX_QR_TEXTURE_SIDE)`; because a QR image is
/// square, the side check and the area check (`width * height <= cap * cap`) coincide, and
/// both are enforced so neither a huge side nor a huge area can slip through.
fn check_qr_dimensions(width: usize, height: usize, max_side: usize) -> Result<(), String> {
    if width == 0 || height == 0 {
        return Err("QR image has zero width or height".to_string());
    }
    let cap = max_side.min(MAX_QR_TEXTURE_SIDE);
    if width > cap || height > cap {
        return Err(format!(
            "QR image is {width}x{height} pixels, larger than the maximum texture side of \
             {cap} pixels"
        ));
    }
    let pixels = width
        .checked_mul(height)
        .ok_or_else(|| "QR image dimensions overflow".to_string())?;
    let max_pixels = cap
        .checked_mul(cap)
        .ok_or_else(|| "QR image dimensions overflow".to_string())?;
    if pixels > max_pixels {
        return Err(format!(
            "QR image area is {pixels} pixels, larger than the maximum texture area of \
             {max_pixels} pixels"
        ));
    }
    Ok(())
}

/// Encode the QR matrix for `text` and reject it if the painted image would exceed the cap.
///
/// This is the pre-allocation gate: encoding a matrix allocates no pixel buffer, while
/// [`crate::qr_render::render`] (called only after this passes) allocates the full RGBA
/// image. Encoding errors mirror `qr_render`'s so the caller sees one message.
fn precheck_qr_dimensions(
    text: &str,
    scale_px: usize,
    quiet_modules: usize,
    max_side: usize,
) -> Result<(), String> {
    if text.is_empty() {
        return Err("QR text must not be empty".to_string());
    }
    let code = qrcode::QrCode::with_error_correction_level(text.as_bytes(), qrcode::EcLevel::M)
        .map_err(|e| format!("could not encode QR code: {e}"))?;
    let side = qr_side_px(code.width(), quiet_modules, scale_px)?;
    check_qr_dimensions(side, side, max_side)
}

impl Default for QrView {
    fn default() -> Self {
        Self::new()
    }
}

/// Validate a [`QrImage`] and convert it into an egui image.
///
/// [`egui::ColorImage::from_rgba_unmultiplied`] panics on a dimension/length mismatch, so the
/// arithmetic and buffer-length checks happen here first. The image is taken by value so the
/// intermediate RGBA buffer is dropped as soon as the conversion is done; egui's
/// `ColorImage` necessarily owns a `Vec<Color32>`, so one conversion buffer is unavoidable,
/// but no second long-lived copy is kept.
fn qr_color_image(qr: QrImage) -> Result<egui::ColorImage, String> {
    if qr.width == 0 || qr.height == 0 {
        return Err("QR image has zero width or height".to_string());
    }
    let expected = qr
        .width
        .checked_mul(qr.height)
        .and_then(|pixels| pixels.checked_mul(4))
        .ok_or_else(|| "QR image dimensions overflow".to_string())?;
    if qr.rgba.len() != expected {
        return Err(format!(
            "QR image buffer is {} bytes, expected {expected} for a {}x{} RGBA image",
            qr.rgba.len(),
            qr.width,
            qr.height
        ));
    }
    Ok(egui::ColorImage::from_rgba_unmultiplied(
        [qr.width, qr.height],
        &qr.rgba,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_zero_dimensions() {
        let qr = QrImage {
            width: 0,
            height: 5,
            rgba: Vec::new(),
        };
        assert!(qr_color_image(qr).is_err());
    }

    #[test]
    fn rejects_buffer_length_mismatch() {
        let qr = QrImage {
            width: 2,
            height: 2,
            rgba: vec![0; 15],
        };
        assert!(qr_color_image(qr).is_err());
    }

    #[test]
    fn converts_valid_rgba_buffer() {
        let qr = QrImage {
            width: 2,
            height: 2,
            rgba: vec![255; 2 * 2 * 4],
        };
        let image = qr_color_image(qr).expect("valid RGBA buffer converts");
        assert_eq!(image.resolution(), [2, 2]);
        assert_eq!(image.pixels().len(), 4);
    }

    #[test]
    fn side_px_arithmetic_is_checked() {
        assert_eq!(qr_side_px(21, 4, 4).expect("normal QR fits"), (21 + 8) * 4);
        assert_eq!(qr_side_px(21, 0, 1).expect("no quiet zone"), 21);
        assert!(qr_side_px(usize::MAX, 4, 4).is_err());
        assert!(qr_side_px(21, usize::MAX, 4).is_err());
        assert!(qr_side_px(21, 4, usize::MAX).is_err());
    }

    #[test]
    fn dimension_cap_uses_the_smaller_of_gpu_and_view_caps() {
        // Within both caps.
        assert!(check_qr_dimensions(740, 740, 8192).is_ok());
        assert!(check_qr_dimensions(2048, 2048, 2048).is_ok());
        // Above the GPU cap.
        let err = check_qr_dimensions(3000, 10, 2048).expect_err("over the GPU side cap");
        assert!(
            err.contains("larger than the maximum texture side"),
            "{err}"
        );
        // Above this view's own cap even on a GPU that allows more.
        assert!(check_qr_dimensions(MAX_QR_TEXTURE_SIDE + 1, 10, 16384).is_err());
        // A smaller GPU cap wins over the view cap.
        assert!(check_qr_dimensions(300, 10, 256).is_err());
        assert!(check_qr_dimensions(256, 256, 256).is_ok());
        // Zero dimensions are rejected before any cap math.
        assert!(check_qr_dimensions(0, 10, 8192).is_err());
        assert!(check_qr_dimensions(10, 0, 8192).is_err());
    }

    #[test]
    fn precheck_rejects_oversized_and_empty_before_render() {
        // A huge scale would paint an enormous buffer; the pre-check refuses it.
        assert!(precheck_qr_dimensions("hello", 32, QR_QUIET_MODULES, 256).is_err());
        // The same text at a sane scale and cap passes.
        assert!(precheck_qr_dimensions("hello", 4, QR_QUIET_MODULES, 2048).is_ok());
        assert!(precheck_qr_dimensions("", 4, QR_QUIET_MODULES, 2048).is_err());
        assert!(precheck_qr_dimensions("hello", 4, QR_QUIET_MODULES, 8).is_err());
    }

    #[test]
    fn failure_key_covers_text_scale_and_cap() {
        let failed = QrFailure {
            text: "abc".to_string(),
            scale_px: 4,
            max_side: 2048,
            message: "boom".to_string(),
        };
        assert!(failed.applies_to("abc", 4, 2048));
        assert!(!failed.applies_to("abd", 4, 2048));
        assert!(!failed.applies_to("abc", 2, 2048));
        // A larger GPU cap after a monitor move must not replay the old failure.
        assert!(!failed.applies_to("abc", 4, 8192));
    }

    #[test]
    fn clear_forgets_texture_cache_and_failure() {
        let mut view = QrView::new();
        view.cached_text = Some("abc".to_string());
        view.cached_scale = 4;
        view.failed = Some(QrFailure {
            text: "xyz".to_string(),
            scale_px: 4,
            max_side: 2048,
            message: "boom".to_string(),
        });
        view.clear();
        assert!(view.texture.is_none());
        assert!(view.cached_text.is_none());
        assert_eq!(view.cached_scale, 0);
        assert!(view.failed.is_none());
    }

    #[test]
    fn clearing_undo_for_a_missing_state_is_a_noop() {
        let ctx = egui::Context::default();
        // No state was ever stored for this id: must not panic.
        clear_text_edit_undoer(&ctx, egui::Id::unique("guardsync-test-absent-field"));
        assert!(
            TextEdit::load_state(&ctx, egui::Id::unique("guardsync-test-absent-field")).is_none()
        );
    }
}
