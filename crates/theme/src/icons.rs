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

/// An eye: reveals a value the row keeps masked (a public uuid).
pub static EYE: Icon = Icon {
    name: "meshly-eye",
    view: 16.0,
    body: r#"<path d="M1.9 8C3.4 4.9 5.5 3.4 8 3.4C10.5 3.4 12.6 4.9 14.1 8C12.6 11.1 10.5 12.6 8 12.6C5.5 12.6 3.4 11.1 1.9 8Z" stroke="currentColor" stroke-width="1.2" stroke-linejoin="round" fill="none"/><circle cx="8" cy="8" r="2.1" stroke="currentColor" stroke-width="1.2" fill="none"/>"#,
};

/// The same eye struck through: the value goes back behind the mask.
pub static EYE_OFF: Icon = Icon {
    name: "meshly-eye-off",
    view: 16.0,
    body: r#"<path d="M3.4 4.6C2.7 5.3 2.2 6.1 1.9 8C3.4 11.1 5.5 12.6 8 12.6C9.1 12.6 10.1 12.3 11 11.7M12.9 10.6C13.4 9.8 13.8 9 14.1 8C12.6 4.9 10.5 3.4 8 3.4C7.4 3.4 6.8 3.5 6.3 3.7" stroke="currentColor" stroke-width="1.2" stroke-linecap="round" stroke-linejoin="round" fill="none"/><path d="M2.6 2.6L13.4 13.4" stroke="currentColor" stroke-width="1.2" stroke-linecap="round"/><path d="M6.6 6.8C6.4 7.2 6.3 7.6 6.3 8C6.3 8.9 7.1 9.7 8 9.7" stroke="currentColor" stroke-width="1.2" stroke-linecap="round" fill="none"/>"#,
};

/// Share: a node with two connections out of it, the shape of a service handed to another device.
pub static SHARE: Icon = Icon {
    name: "meshly-share",
    view: 16.0,
    body: r#"<circle cx="4.2" cy="4.4" r="1.9" stroke="currentColor" stroke-width="1.2" fill="none"/><circle cx="4.2" cy="11.6" r="1.9" stroke="currentColor" stroke-width="1.2" fill="none"/><circle cx="12.4" cy="8" r="1.9" stroke="currentColor" stroke-width="1.2" fill="none"/><path d="M6.1 5.4L10.5 7.2M6.1 10.6L10.5 8.8" stroke="currentColor" stroke-width="1.2" stroke-linecap="round" fill="none"/>"#,
};

/// The brand mark: the app icon's two arches and their nodes, as a stroke so it takes the
/// accent like every other glyph here. Drawn on a 24 box — the icon's own 240-wide geometry at
/// a tenth of the size.
pub static MARK: Icon = Icon {
    name: "meshly-mark",
    view: 24.0,
    body: r#"<path d="M4 16V8Q4 4 8 4Q12 4 12 8V16M12 8Q12 4 16 4Q20 4 20 8V16" stroke="currentColor" stroke-width="1.4" stroke-linecap="round" stroke-linejoin="round" fill="none"/><circle cx="4" cy="16" r="1.4" fill="currentColor"/><circle cx="8" cy="4" r="1.4" fill="currentColor"/><circle cx="12" cy="8" r="1.4" fill="currentColor"/><circle cx="16" cy="4" r="1.4" fill="currentColor"/><circle cx="20" cy="16" r="1.4" fill="currentColor"/>"#,
};

/// Play: the engine's start action.
pub static PLAY: Icon = Icon {
    name: "meshly-play",
    view: 16.0,
    body: r#"<path d="M5.4 3.3L12.5 8L5.4 12.7Z" stroke="currentColor" stroke-width="1.2" stroke-linejoin="round" fill="none"/>"#,
};

/// Two links: reaching another device directly.
pub static LINK: Icon = Icon {
    name: "meshly-link",
    view: 16.0,
    body: r#"<path d="M6.9 9.1L9.1 6.9" stroke="currentColor" stroke-width="1.2" stroke-linecap="round"/><path d="M8.7 5.3L10 4A2.3 2.3 0 0 1 13.3 7.3L12 8.6" stroke="currentColor" stroke-width="1.2" stroke-linecap="round" fill="none"/><path d="M7.3 10.7L6 12A2.3 2.3 0 0 1 2.7 8.7L4 7.4" stroke="currentColor" stroke-width="1.2" stroke-linecap="round" fill="none"/>"#,
};

/// A paper plane: publishing this machine's services to the mesh.
pub static SEND: Icon = Icon {
    name: "meshly-send",
    view: 16.0,
    body: r#"<path d="M13.6 2.4L7.5 8.5M13.6 2.4L9.7 13.6L7.5 8.5L2.4 6.3Z" stroke="currentColor" stroke-width="1.2" stroke-linecap="round" stroke-linejoin="round" fill="none"/>"#,
};

/// Four tiles: what this install may do, with or without an account.
pub static GRID: Icon = Icon {
    name: "meshly-grid",
    view: 16.0,
    body: r#"<rect x="2.6" y="2.6" width="4.6" height="4.6" rx="1.2" stroke="currentColor" stroke-width="1.2" fill="none"/><rect x="8.8" y="2.6" width="4.6" height="4.6" rx="1.2" stroke="currentColor" stroke-width="1.2" fill="none"/><rect x="2.6" y="8.8" width="4.6" height="4.6" rx="1.2" stroke="currentColor" stroke-width="1.2" fill="none"/><rect x="8.8" y="8.8" width="4.6" height="4.6" rx="1.2" stroke="currentColor" stroke-width="1.2" fill="none"/>"#,
};

/// An info mark: the note a card shows when it has nothing to list yet.
pub static INFO: Icon = Icon {
    name: "meshly-info",
    view: 16.0,
    body: r#"<circle cx="8" cy="8" r="5.6" stroke="currentColor" stroke-width="1.2" fill="none"/><path d="M8 7.4V11" stroke="currentColor" stroke-width="1.2" stroke-linecap="round"/><circle cx="8" cy="5" r="0.8" fill="currentColor"/>"#,
};

/// A list: the first-run checklist.
pub static CHECKLIST: Icon = Icon {
    name: "meshly-checklist",
    view: 16.0,
    body: r#"<path d="M2.8 4.4H4.4M6.8 4.4H13.2M2.8 8H4.4M6.8 8H13.2M2.8 11.6H4.4M6.8 11.6H13.2" stroke="currentColor" stroke-width="1.2" stroke-linecap="round"/>"#,
};

/// Every app glyph, for the test that keeps them square and tintable.
pub static NAV: [&Icon; 5] = [&OVERVIEW, &SERVICES, &DEVICES, &PREFERENCES, &KEY];

/// Every glyph this file declares, navigation and controls alike.
pub static ALL: [&Icon; 15] = [
    &OVERVIEW,
    &SERVICES,
    &DEVICES,
    &PREFERENCES,
    &KEY,
    &EYE,
    &EYE_OFF,
    &SHARE,
    &MARK,
    &PLAY,
    &LINK,
    &SEND,
    &GRID,
    &INFO,
    &CHECKLIST,
];
