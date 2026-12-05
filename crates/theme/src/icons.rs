//! The app's own glyphs: one 16 pt line icon per shell tab, plus the marks the empty states
//! and the identity card use. Every body is a flat `currentColor` stroke so an icon takes
//! `c.icon_muted` (or `c.icon_accent`) from whatever it is placed on.
//!
//! Rune draws these with `rune::icon(&ICON, size)`. Hand-drawn rather than generated: there is
//! no icon pipeline in this repo yet, and `AGENTS.md` says not to invent one inside a view.
//! If icons are ever generated from the web set, this file is what gets replaced.

use rune::Icon;

/// Overview: a node graph, the shape of what meshly actually connects.
pub static OVERVIEW: Icon = Icon {
    name: "meshly-overview",
    view: 16.0,
    body: r#"<circle cx="8" cy="3.4" r="1.9" stroke="currentColor" stroke-width="1.2" fill="none"/><circle cx="3.2" cy="12.2" r="1.9" stroke="currentColor" stroke-width="1.2" fill="none"/><circle cx="12.8" cy="12.2" r="1.9" stroke="currentColor" stroke-width="1.2" fill="none"/><path d="M7 4.9L4.2 10.6M9 4.9L11.8 10.6M5.1 12.2H10.9" stroke="currentColor" stroke-width="1.2" stroke-linecap="round" fill="none"/>"#,
};

/// Services: a published port, drawn as a bracket around an outbound arrow.
pub static SERVICES: Icon = Icon {
    name: "meshly-services",
    view: 16.0,
    body: r#"<path d="M4.6 2.6H2.6V13.4H4.6M11.4 2.6H13.4V13.4H11.4" stroke="currentColor" stroke-width="1.2" stroke-linecap="round" fill="none"/><path d="M6.2 8H10.4M8.8 6.1L10.8 8L8.8 9.9" stroke="currentColor" stroke-width="1.2" stroke-linecap="round" stroke-linejoin="round" fill="none"/>"#,
};

/// Devices: two stacked displays, the registered-device list.
pub static DEVICES: Icon = Icon {
    name: "meshly-devices",
    view: 16.0,
    body: r#"<rect x="1.8" y="3.2" width="9.4" height="6.6" rx="1.4" stroke="currentColor" stroke-width="1.2" fill="none"/><path d="M4.4 12.4H8.6" stroke="currentColor" stroke-width="1.2" stroke-linecap="round"/><rect x="11.4" y="6.4" width="2.8" height="6.6" rx="1.1" stroke="currentColor" stroke-width="1.2" fill="none"/>"#,
};

/// Preferences: three sliders.
pub static PREFERENCES: Icon = Icon {
    name: "meshly-preferences",
    view: 16.0,
    body: r#"<path d="M2.8 4.4H13.2M2.8 8H13.2M2.8 11.6H13.2" stroke="currentColor" stroke-width="1.2" stroke-linecap="round"/><circle cx="6" cy="4.4" r="1.5" stroke="currentColor" stroke-width="1.2" fill="none"/><circle cx="10.4" cy="8" r="1.5" stroke="currentColor" stroke-width="1.2" fill="none"/><circle cx="5" cy="11.6" r="1.5" stroke="currentColor" stroke-width="1.2" fill="none"/>"#,
};

/// A key: the identity card (NodeID comes from the key at `~/.config/meshly-core/identity.key`).
pub static KEY: Icon = Icon {
    name: "meshly-key",
    view: 16.0,
    body: r#"<circle cx="5.1" cy="8" r="2.6" stroke="currentColor" stroke-width="1.2" fill="none"/><path d="M7.7 8H13.6M11.4 8V10.2M9.6 8V9.6" stroke="currentColor" stroke-width="1.2" stroke-linecap="round" fill="none"/>"#,
};

/// Every app glyph, for the test that keeps them square and tintable.
pub static NAV: [&Icon; 5] = [&OVERVIEW, &SERVICES, &DEVICES, &PREFERENCES, &KEY];
