//! meshly's design language as a [Rune](https://github.com/anomalyco/rune) kit theme.
//!
//! The colours are meshly-web's "Edge Terminal" token set, copied from
//! `meshly-web/src/styles/app.css` (`--background`, `--card`, `--foreground`, `--primary`,
//! …) so the desktop client and the web app read as one product: ember accent, cool
//! graphite neutrals, dark-first, flat surfaces separated by 1 px borders rather than
//! shadows.
//!
//! ```
//! # use rune::{Cx, El};
//! # fn view(cx: &mut Cx<()>) -> El {
//! let k = meshly_theme::kit(cx.system_dark());
//! rune_kit::Button::new("Apply").build(k)
//! # }
//! # let _ = meshly_theme::kit(true);
//! ```
//!
//! ## Where each kit token comes from
//!
//! [`Kit::from_palette_focus`] derives the semantic set from three meshly colours (page,
//! ink, ember) and the light/dark steps for the rare tokens app.css has no equivalent for
//! (`layer_02`–`layer_04`, the standard-appearance icons). Everything an app paints a
//! surface, a hairline or a label with is the web token of the same name:
//!
//! | kit token | app.css |
//! |---|---|
//! | `c.page` | `--background` |
//! | `c.bg_deep` (window frame, sidebar) | `--bg-alt` |
//! | `c.bg_base` (content card) | `--card` |
//! | `c.layer_01` (raised row on a card) | `--card-2` |
//! | `c.border_muted` | `--border-2` |
//! | `c.border_base` | `--border` |
//! | `c.border_strong` | `--border-strong` |
//! | `c.text_base` / `text_muted` / `text_faint` | `--foreground` / `--fg-2` / `--fg-3` |
//! | `c.bg_accent`, `text_accent`, `border_focus` | `--primary` |
//! | `c.success.fg`, `c.danger.fg` | `--success`, `--destructive` |
//!
//! Radii follow `--radius` (0.625 rem = 10 pt): `sm`/`md`/`lg`/`xl` are 6/8/10/14 pt, the
//! web's `calc(var(--radius) ± n)`. Elevation is empty on purpose: app.css sets every
//! `--shadow-*` to `none`.
//!
//! Fonts are not bundled in M0. Rune's built-in Inter is the sans face and the CJK text
//! meshly-web shows through `PingFang SC`/`Microsoft YaHei` falls back to the system font
//! Rune's own script fallback picks; a display face (Space Grotesk) can arrive with a font
//! asset in a later milestone.

#![forbid(unsafe_code)]

use std::sync::OnceLock;

use rune::{Color, ColorScheme, TextStyle};
use rune_kit::{Elevation, Glyphs, Kit, Motion, PaletteFocus, PaletteSeed, Radius, StateColors, Type, glyphs};

pub mod icons;

/// One appearance's raw meshly tokens, exactly as `meshly-web/src/styles/app.css` spells
/// them. Use these for app-level chrome the kit has no semantic slot for (a hero band, a
/// logo mark, the identity card's accent rule).
#[derive(Clone, Copy, Debug)]
pub struct Tokens {
    pub background: Color,
    pub bg_alt: Color,
    pub bg_inset: Color,
    pub card: Color,
    pub card_2: Color,
    pub foreground: Color,
    pub fg_2: Color,
    pub fg_3: Color,
    pub border: Color,
    pub border_2: Color,
    pub border_strong: Color,
    /// The ember accent (`--primary`): 226 83 28 in light, 242 102 30 in dark.
    pub primary: Color,
    pub primary_hover: Color,
    pub primary_foreground: Color,
    /// The accent wash behind ember-tinted chips and callouts (`--soft`).
    pub soft: Color,
    pub success: Color,
    pub destructive: Color,
    /// The focus ring (`--ring`), translucent in the web app.
    pub ring: Color,
    /// The plate a QR code is drawn on: pure white in both appearances.
    ///
    /// A scannability requirement rather than a palette colour: the modules are black on white, and
    /// a camera reads contrast, not taste. A dark-theme QR is a QR a phone may refuse.
    ///
    /// Mirrors `--qr-surface` in `meshly-web/src/styles/app.css` — the source of truth for this
    /// table — where the same reasoning gives the web app a white plate in both themes.
    pub qr_surface: Color,
}

/// `#rrggbb` to a linear [`Color`]; a typo in the token table is a programming error.
#[track_caller]
fn hex(s: &str) -> Color {
    rune::color::hex(s).unwrap_or_else(|| panic!("bad hex colour {s:?}"))
}

// The token table, verbatim from meshly-web/src/styles/app.css (`:root` and `.dark`).
// Light first, matching app.css's default token set.
static TOKENS: [OnceLock<Tokens>; 2] = [const { OnceLock::new() }; 2];

/// The meshly tokens for one appearance.
pub fn tokens(dark: bool) -> &'static Tokens {
    TOKENS[dark as usize].get_or_init(|| if dark { dark_tokens() } else { light_tokens() })
}

fn light_tokens() -> Tokens {
    Tokens {
        background: hex("#ffffff"),
        bg_alt: hex("#f7f8fa"),
        bg_inset: hex("#f2f3f7"),
        card: hex("#ffffff"),
        card_2: hex("#f7f8fa"),
        foreground: hex("#0f1117"),
        fg_2: hex("#4a5160"),
        fg_3: hex("#8a92a3"),
        border: hex("#e6e8ee"),
        border_2: hex("#eff1f5"),
        border_strong: hex("#c7ccd6"),
        primary: hex("#e2531c"),
        primary_hover: hex("#c2410c"),
        primary_foreground: hex("#ffffff"),
        soft: hex("#fce9e0"),
        success: hex("#15a05a"),
        destructive: hex("#e5484d"),
        ring: hex("#e2531c").alpha(0.4),
        qr_surface: hex("#ffffff"),
    }
}

fn dark_tokens() -> Tokens {
    Tokens {
        background: hex("#0b0d12"),
        bg_alt: hex("#11141b"),
        bg_inset: hex("#14171f"),
        card: hex("#14171f"),
        card_2: hex("#191d26"),
        foreground: hex("#f3f5f9"),
        fg_2: hex("#b4bbc9"),
        fg_3: hex("#7c8499"),
        border: hex("#232733"),
        border_2: hex("#1a1e27"),
        border_strong: hex("#353b4a"),
        primary: hex("#f2661e"),
        primary_hover: hex("#fb7a33"),
        primary_foreground: hex("#ffffff"),
        // app.css: rgba(242, 102, 30, 0.16).
        soft: hex("#f2661e").alpha(0.16),
        success: hex("#34d399"),
        destructive: hex("#ff6166"),
        ring: hex("#f2661e").alpha(0.5),
        qr_surface: hex("#ffffff"),
    }
}

/// The ember brand colour for one appearance: `--primary`, the accent a logo or a mark
/// should read as rather than as an interactive control.
pub fn brand(dark: bool) -> Color {
    tokens(dark).primary
}

/// The kit for one appearance. `dark` is the *resolved* appearance — an app showing
/// "Follow system" resolves [`ColorScheme::System`] through `Cx::system_dark()` before
/// asking, so this never needs to know about the system itself.
///
/// Cached per appearance: the kit is immutable token data, so a view can call it every
/// frame for free.
pub fn kit(dark: bool) -> &'static Kit {
    static KITS: [OnceLock<Kit>; 2] = [const { OnceLock::new() }; 2];
    KITS[dark as usize].get_or_init(|| build(dark))
}

/// The glyphs kit components draw inside themselves. M0 keeps Rune's defaults (check, chevron,
/// close, copy, search, …): every one of them is already on-brand once it takes `c.icon_*`.
pub const GLYPHS: Glyphs = glyphs::DEFAULT;

const fn face(size: f32, weight: f32, line: f32) -> TextStyle {
    TextStyle::new(size, weight).lh(line)
}

/// A section or card title (`Publish`, `Direct connections`): the web's `text-sm font-medium`.
pub const SECTION_TITLE: TextStyle = face(13.0, 560.0, 20.0);

/// A page's own name, at the top of the page: the largest type the app sets. It replaces the
/// window toolbar's title, so it has to carry the page on its own.
pub const PAGE_TITLE: TextStyle = face(20.0, 620.0, 28.0);

/// A card's title, one step under the page's: a card names a thing, the page names the screen.
pub const CARD_TITLE: TextStyle = face(15.0, 600.0, 22.0);

fn type_scale() -> Type {
    Type {
        ui: face(13.0, 440.0, 20.0),
        ui_medium: face(13.0, 520.0, 20.0),
        ui_compact: face(13.0, 440.0, 16.0),
        small: face(11.0, 440.0, 12.0),
        small_medium: face(11.0, 520.0, 12.0),
        body: face(14.0, 400.0, 21.0),
        body_medium: face(14.0, 520.0, 21.0),
        text_small: face(13.0, 400.0, 19.5),
        text_small_medium: face(13.0, 520.0, 19.5),
        text_xsmall: face(12.0, 400.0, 18.0),
        text_xsmall_medium: face(12.0, 520.0, 18.0),
        mono: TextStyle::new(12.0, 400.0).mono().lh(18.0),
    }
}

fn build(dark: bool) -> Kit {
    let t = tokens(dark);
    // Derive the semantic set from the three meshly colours that carry the brand, then put
    // every token app.css names back to its exact value.
    let mut k = Kit::from_palette_focus(
        PaletteSeed { bg: t.background, fg: t.foreground, accent: t.primary },
        // app.css's focus ring is the ember accent, not a neutral blue.
        PaletteFocus::Accent,
    );
    let c = &mut k.c;
    c.page = t.background;
    c.bg_deep = t.bg_alt;
    c.bg_base = t.card;
    c.layer_01 = t.card_2;
    c.bg_button_neutral = t.card;
    c.surface_base = t.card;
    c.surface_weak = t.card_2;
    c.surface_raised = t.card;
    c.surface_raised_base = t.card;
    c.surface_raised_hover = t.card_2;
    c.surface_float = t.card;
    c.surface_disabled = t.bg_inset;
    c.border_muted = t.border_2;
    c.border_weak = t.border_2;
    c.border_base = t.border;
    c.border_strong = t.border_strong;
    c.border_focus = t.primary;
    c.border_active = t.primary;
    c.border_hover = t.border_strong;
    c.border_disabled = t.border_2;
    c.std_border = t.border;
    c.text_base = t.foreground;
    c.text_strong = t.foreground;
    c.text_muted = t.fg_2;
    c.text_weak = t.fg_2;
    c.text_faint = t.fg_3;
    c.text_accent = t.primary;
    c.icon_base = t.foreground;
    c.icon_muted = t.fg_2;
    c.icon_faint = t.fg_3;
    c.icon_accent = t.primary;
    c.icon_weaker = t.fg_3;
    c.std_text = t.foreground;
    c.std_icon = t.fg_2;
    c.std_icon_strong = t.foreground;
    c.bg_accent = t.primary;
    c.scrim = Color::BLACK.alpha(if dark { 0.55 } else { 0.3 });
    // Switch and radio thumbs stay light in both appearances (app.css's `--primary-foreground`
    // for the on state, plain white off it); the derived foreground would be near-black in
    // light mode.
    c.knob = if dark { t.border_2 } else { t.background };
    c.knob_on = Color::WHITE;
    // app.css names a success and a destructive colour but no warning/info pair; those keep
    // the amber/blue roles the palette derived, so the contrast maths still holds.
    c.success = StateColors { fg: t.success, icon: t.success, ..c.success };
    c.danger = StateColors { fg: t.destructive, icon: t.destructive, ..c.danger };

    // "Flat surfaces: no elevation shadows — depth is conveyed by background steps + 1px
    // borders" (app.css). Every kit surface therefore paints an outline and no drop.
    k.elevation = Elevation::default();
    k.radius = Radius { xs: 4.0, sm: 6.0, md: 8.0, lg: 10.0, xl: 14.0 };
    k.ty = type_scale();
    k.motion = Motion {
        // app.css's 85–170 ms ease-outs, as critically damped springs of similar feel.
        control: rune::tok::motion::SNAPPY,
        overlay: rune::tok::motion::SNAPPY,
        disclosure: rune::tok::motion::DEFAULT,
        hover: None,
        press: None,
    };
    k.glyph = GLYPHS;
    k.dark = dark;
    k
}

/// The appearance a [`ColorScheme`] resolves to, given what the OS reports. Kept here so
/// `app` never re-implements the three-state rule.
pub fn resolve(scheme: ColorScheme, system_dark: bool) -> bool {
    match scheme {
        ColorScheme::Light => false,
        ColorScheme::Dark => true,
        ColorScheme::System => system_dark,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn both_appearances_resolve_without_panicking() {
        for dark in [false, true] {
            let k = kit(dark);
            assert_eq!(k.dark, dark);
            // The popover surface must be able to draw a hairline that is not the page itself.
            assert_ne!(k.c.border_base, k.c.bg_base, "a card's border must read on its fill");
            assert_ne!(k.c.text_base, k.c.bg_base, "text must read on the card");
            let e = &k.elevation;
            for layers in [
                &e.raised,
                &e.floating,
                &e.overlay,
                &e.button_neutral,
                &e.button_contrast,
                &e.elements,
                &e.switch_off,
                &e.switch_on,
                &e.md,
                &e.knob,
            ] {
                // app.css sets every --shadow-* to none: depth is borders and background steps.
                assert!(layers.is_empty(), "a flat theme paints no elevation");
            }
        }
    }

    /// A QR code is read by a camera, not by a person: its plate stays white whatever the theme
    /// is, in both appearances, and it is not the page's own background in dark mode.
    #[test]
    fn the_qr_plate_is_white_in_both_appearances() {
        assert_eq!(tokens(false).qr_surface, hex("#ffffff"));
        assert_eq!(tokens(true).qr_surface, hex("#ffffff"));
        assert_ne!(
            tokens(true).qr_surface,
            tokens(true).background,
            "a dark theme's page would paint black modules on near-black"
        );
    }

    #[test]
    fn ember_is_warm_and_opaque() {
        for dark in [false, true] {
            let b = brand(dark);
            assert!(b.a > 0.99, "the brand accent is opaque: {b:?}");
            assert!(b.r > b.g && b.r > b.b, "ember is a warm orange: {b:?}");
        }
        assert_eq!(tokens(false).primary, hex("#e2531c"));
        assert_eq!(tokens(true).primary, hex("#f2661e"));
    }

    #[test]
    fn system_appearance_follows_the_os() {
        assert!(!resolve(ColorScheme::Light, true));
        assert!(resolve(ColorScheme::Dark, false));
        assert!(resolve(ColorScheme::System, true));
        assert!(!resolve(ColorScheme::System, false));
    }

    #[test]
    fn radii_follow_the_web_radius_token() {
        let k = kit(false);
        // --radius: 0.625rem = 10 pt; --radius-lg is the radius itself.
        assert_eq!(k.radius.lg, 10.0);
        assert_eq!(k.radius.md, 8.0);
        assert_eq!(k.radius.sm, 6.0);
        assert_eq!(k.radius.xl, 14.0);
    }

    #[test]
    fn icons_are_square_tintable_strokes() {
        for icon in icons::ALL {
            assert!(icon.view > 0.0, "{} has a view box", icon.name);
            assert!(
                icon.body.contains("currentColor"),
                "{} takes the text colour",
                icon.name
            );
            assert!(!icon.body.contains("rgb("), "{} is flat, not painted", icon.name);
            assert!(icon.body.len() > 40, "{} has a body", icon.name);
        }
    }
}
