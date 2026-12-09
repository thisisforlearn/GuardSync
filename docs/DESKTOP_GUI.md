# Desktop GUI + QR pairing - build contract

Author: Vaibhav (legal name). License: GPL-3.0-only.

Goal: a real desktop GUI (pure-Rust `eframe`/`egui`, no webview) with QR pairing that is
**interoperable with the Android app's v2 QR payload**, plus courier and vault panels.

## Module ownership (no agent writes outside its list)

```
guardsync-desktop/src/
  qr_interop.rs        QR v2 payload: seal/open, Android-compatible schema
  qr_render.rs         QR text -> RGBA pixel buffer (qrcode crate)
  gui/
    mod.rs             GuiState, Tab, Status, eframe::App entry + tab dispatch
    theme.rs           colors, spacing, text styles
    widgets.rs         reusable widgets (QR image, status line, labeled field)
    pairing_panel.rs   show/scan-by-paste pairing
    courier_panel.rs   courier dir, send text, receive list, status
    vault_panel.rs     identity dir, lock status, init/recover
    about_panel.rs     version, author, license links
  main.rs              CLI wiring: `--gui` / `gui` subcommand
```

## Shared types (defined in `gui/mod.rs`, everyone else consumes)

```rust
pub enum Tab { Pairing, Courier, Vault, About }

pub enum StatusKind { Info, Ok, Warn, Error }
pub struct Status { pub kind: StatusKind, pub text: String }
impl Status {
    pub fn info(&mut self, s: impl Into<String>);
    pub fn ok(&mut self, s: impl Into<String>);
    pub fn warn(&mut self, s: impl Into<String>);
    pub fn error(&mut self, s: impl Into<String>);
}

pub struct GuiState {
    pub tab: Tab,
    pub status: Status,
    pub theme: Theme,
    pub pairing: PairingPanel,
    pub courier: CourierPanel,
    pub vault: VaultPanel,
    pub about: AboutPanel,
}
impl GuiState {
    pub fn new(cc: &eframe::CreationContext<'_>) -> Self;
}
// eframe 0.38 App trait: `fn ui(&mut self, ui: &mut egui::Ui, frame: &mut eframe::Frame)`
// (0.38 replaced the old `update(ctx, frame)` with `ui(ui, frame)`).

pub struct PairingPanel { /* private */ }
impl PairingPanel {
    pub fn new() -> Self;
    pub fn ui(&mut self, ui: &mut egui::Ui, theme: &Theme, status: &mut Status);
}

pub struct CourierPanel { /* private */ }
impl CourierPanel {
    pub fn new() -> Self;
    pub fn ui(&mut self, ui: &mut egui::Ui, theme: &Theme, status: &mut Status);
}

pub struct VaultPanel { /* private */ }
impl VaultPanel {
    pub fn new() -> Self;
    pub fn ui(&mut self, ui: &mut egui::Ui, theme: &Theme, status: &mut Status);
}

pub struct AboutPanel;
impl AboutPanel {
    pub fn new() -> Self;
    pub fn ui(&mut self, ui: &mut egui::Ui, theme: &Theme);
}

pub struct Theme { /* eight public Color32 fields */ }
impl Theme {
    pub fn dark() -> Self;
    pub fn apply(&self, ctx: &egui::Context);
}
// Text helpers live in `gui::widgets`, not on Theme:
//   heading(ui, theme, text), subheading(ui, theme, text),
//   status_line(ui, theme, status), labeled_field(ui, theme, label, value, password),
//   QrView::{new, show(ui, text, scale_px), clear}
```

## QR interop contract (`qr_interop.rs`)

Android v2 format (exact, from `QrPairing.kt`):

```
text   = "guardsync-pair:v2:" + base64url_nopad(salt16 || envelope)
envelope = version(1)=1 || nonce(12) || ciphertext || tag(16)   // AES-256-GCM
key    = PBKDF2-HMAC-SHA256(passphrase_utf8, salt, 210_000, 32)
aad    = version(1)                                              // pairing-id empty in the app
```

Canonical JSON payload fields (exact names/order from `QrPairingPayload.toCanonicalJson`):
`version, deviceId, deviceName, identityPublicB64, ephemeralPublicB64, createdUnix,
expiresUnix, nonceB64, counter`.

Validation on open: version == 1; device id/name lengths; identity/ephemeral/nonce are
base64url 32-byte values; counter >= 0; `createdUnix <= now + 300`; `now < expiresUnix`;
`now < createdUnix + 183 days`; optional max age.

Public API:

```rust
pub const QR_PREFIX_V2: &str = "guardsync-pair:v2:";
pub const PBKDF2_ITERATIONS: u32 = 210_000;
pub const MAX_SEALED_B64_LEN: usize = 64 * 1024;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PairingQrPayload { /* the 9 fields */ }

pub fn seal_qr_v2(payload: &PairingQrPayload, passphrase: &[char]) -> Result<String>;
pub fn open_qr_v2(text: &str, passphrase: &[char], now_unix: i64, max_age_secs: Option<i64>) -> Result<PairingQrPayload>;
```

## QR render contract (`qr_render.rs`)

```rust
pub struct QrImage { pub width: usize, pub height: usize, pub rgba: Vec<u8> }
pub fn render(text: &str, scale_px: usize, quiet_modules: usize) -> Result<QrImage>;
```

## Ground rules for every agent

- Read the actual crate sources in the cargo registry cache for exact APIs; never invent them.
- No secrets in logs, files, error messages or the QR text.
- Honest KDoc; no placeholder code.
- Do not run `cargo` builds; the orchestrator compiles centrally.
