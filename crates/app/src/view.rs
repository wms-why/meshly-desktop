//! The whole UI: one `view(&State, &mut Cx<State>) -> El`, one shell, four pages.
//!
//! ## Shape
//!
//! ```text
//! SplitView                     rune_kit::shell — sidebar, main pane, toolbar band
//! ├── Sidebar                   brand row, four nav rows, engine status footer
//! └── Toolbar + page            toolbar: the tab's name, the engine badge
//!     └── scroll page root      key = `page-<tab>`; a test and `--tree` find it by key
//!         ├── page title/subtitle
//!         └── sections           surfaces (layer_01 fill + 1 px border), empty states
//! ```
//!
//! ## Rules this file follows
//!
//! * **The shell is never gated.** There is no branch anywhere in here that can hide the sidebar
//!   or a tab because nobody is signed in. Devices says its list needs an account; it still draws.
//! * **Everything user-facing comes from `t!`/`tf!`/`tn!`.** A hard-coded string in this file is a
//!   bug (the weekly `zh` check is what catches it).
//! * **State mutates only in handlers.** `.on_press`, `.on_pick`, `.on_select` take `&mut State`;
//!   nothing here writes through a cell or a global. `view` itself is pure.
//! * **No per-frame allocation of the kit.** `meshly_theme::kit(dark)` is a cached `&'static Kit`,
//!   so calling it at the top of `view` costs a lookup.
//! * **Theme switching goes through Rune.** `Tx::set_color_scheme` is what repaints native window
//!   chrome; the three-state preference is resolved with `meshly_theme::resolve`.

use rune::{Align, Color, Cx, El, Icon, ScrollSpec, Tx, col, el, icon, row, text};
use rune_kit::shell::{Sidebar, SidebarRow, SidebarToggle, SplitView, Toolbar};
use rune_kit::{
    Badge, BadgeVariant, Button, ButtonVariant, Callout, Card, ControlSize, Kit, SegmentedControl,
};

use meshly_engine::{ControlPhase, Phase};
use meshly_store::Theme;
use meshly_theme::{icons, tokens};

use crate::i18n::{self, t, tf, tn};
use crate::state::{State, Tab};

/// The window: wide enough for the widest page (Services) at its default sidebar, short enough to
/// fit a laptop's 900 pt working area with the menu bar.
pub const WINDOW: (f32, f32) = (1000.0, 680.0);
/// Below this the sidebar collapses rather than squeezing the pages.
pub const MIN_WINDOW: (f32, f32) = (720.0, 520.0);

/// The view. Rune calls it whenever a handler changed state and once per input-driven commit.
pub fn view(s: &State, cx: &mut Cx<State>) -> El {
    let dark = s.is_dark(cx.system_dark());
    let k = meshly_theme::kit(dark);

    let content = match s.tab {
        Tab::Overview => overview(s, k),
        Tab::Services => services(s, k),
        Tab::Devices => devices(s, k),
        Tab::Preferences => preferences(s, k),
    };

    let toolbar = Toolbar::new()
        .title(tab_title(s.tab))
        .trailing(
            Badge::new(engine_status(s))
                .variant(engine_badge(s))
                .build(k)
                .key("engine-badge"),
        );

    SplitView::new(content)
        .sidebar(&s.sidebar, |s: &mut State| &mut s.sidebar, sidebar(s, k))
        .toolbar(toolbar)
        .titlebar_inset(cx.titlebar_inset())
        .frame_inset(8.0)
        .toolbar_in_panel()
        .sidebar_padding(10.0, 12.0)
        .sidebar_toggle(
            SidebarToggle::new()
                .size(ControlSize::Regular)
                .past_lights(16.0)
                .edge(12.0)
                .gap(4.0)
                .in_header()
                .labels(t!("shell.show_sidebar"), t!("shell.hide_sidebar")),
        )
        .grip_labels(t!("shell.resize_sidebar"), t!("shell.resize_sidebar"))
        .reduced_motion(cx.is_reduced_motion())
        .build(k)
}

// --- Sidebar ----------------------------------------------------------------------------------

/// The nav sidebar: the wordmark, the four tabs, the engine status.
fn sidebar(s: &State, k: &Kit) -> El {
    let mut bar = Sidebar::new()
        .label(t!("nav.label"))
        .inset(0.0)
        .header_gap(2.0)
        .header_padding(4.0, 10.0)
        .row_gap(2.0)
        .header(wordmark(k));

    for tab in Tab::ALL {
        bar = bar.child(nav_row(s, tab, k));
    }
    bar.footer(engine_footer(s, k)).build(k)
}

/// "meshly" with the ember dot that stands in for the app icon until M6 ships one.
fn wordmark(k: &Kit) -> El {
    let t = tokens(k.dark);
    row()
        .key("brand")
        .w_full()
        .h(30.0)
        .gap(8.0)
        .center_y()
        .px(2.0)
        .child(el().size(8.0, 8.0).radius(4.0).fill(t.primary).a11y_hidden())
        .child(text("meshly").font(meshly_theme::SECTION_TITLE).color(k.c.text_base))
}

fn nav_row(s: &State, tab: Tab, k: &Kit) -> El {
    SidebarRow::new(tab_title(tab))
        .icon(tab_icon(tab))
        .height(30.0)
        .selected(s.tab == tab)
        .on_select(move |s: &mut State, _: &mut Tx| s.tab = tab)
        .build(k)
        .key(tab.nav_key())
}

/// The engine's phase, phrased for a human, in the sidebar footer and the toolbar badge. M1's
/// engine has no control plane (sign-in is M4), so "running" alone does not mean "connected":
/// the control plane's own state decides that word.
fn engine_footer(s: &State, k: &Kit) -> El {
    row()
        .key("engine-footer")
        .w_full()
        .h(28.0)
        .gap(8.0)
        .center_y()
        .px(2.0)
        .child(el().size(7.0, 7.0).radius(3.5).fill(engine_tint(s, k)).a11y_hidden())
        .child(
            text(engine_status(s))
                .font(k.ty.caption())
                .color(k.c.text_muted)
                .truncate(),
        )
}

/// The dot beside the phase: connected is green, working is amber, a failure is red, and an
/// engine with nothing to dial stays neutral rather than pretending to be up.
fn engine_tint(s: &State, k: &Kit) -> Color {
    match s.engine.phase() {
        Phase::Stopped => k.c.text_faint,
        Phase::Starting | Phase::Stopping => k.c.warning.icon,
        Phase::Failed(_) => tokens(k.dark).destructive,
        Phase::Running { .. } => match s.engine.status().control.phase {
            ControlPhase::Registered => tokens(k.dark).success,
            ControlPhase::NotConfigured => k.c.text_faint,
            ControlPhase::Unregistered | ControlPhase::Registering | ControlPhase::Reconnecting => {
                k.c.warning.icon
            }
        },
    }
}

fn engine_status(s: &State) -> String {
    match s.engine.phase() {
        Phase::Stopped => t!("status.engine.stopped"),
        Phase::Starting => t!("status.engine.starting"),
        Phase::Stopping => t!("status.engine.stopping"),
        Phase::Failed(_) => t!("status.engine.failed"),
        Phase::Running { .. } => match s.engine.status().control.phase {
            ControlPhase::NotConfigured => t!("status.engine.ready"),
            ControlPhase::Unregistered => t!("status.engine.unregistered"),
            ControlPhase::Registering => t!("status.engine.registering"),
            ControlPhase::Registered => t!("status.engine.connected"),
            ControlPhase::Reconnecting => t!("status.engine.reconnecting"),
        },
    }
    .to_owned()
}

fn engine_badge(s: &State) -> BadgeVariant {
    match s.engine.phase() {
        Phase::Stopped => BadgeVariant::Neutral,
        Phase::Starting | Phase::Stopping => BadgeVariant::Warning,
        Phase::Failed(_) => BadgeVariant::Danger,
        Phase::Running { .. } => match s.engine.status().control.phase {
            ControlPhase::Registered => BadgeVariant::Success,
            ControlPhase::NotConfigured => BadgeVariant::Subtle,
            ControlPhase::Unregistered | ControlPhase::Registering | ControlPhase::Reconnecting => {
                BadgeVariant::Warning
            }
        },
    }
}

/// The tab's name in the current language (also the sidebar row's label and the toolbar title).
pub fn tab_title(tab: Tab) -> String {
    match tab {
        Tab::Overview => t!("nav.overview"),
        Tab::Services => t!("nav.services"),
        Tab::Devices => t!("nav.devices"),
        Tab::Preferences => t!("nav.preferences"),
    }
    .to_owned()
}

fn tab_icon(tab: Tab) -> &'static Icon {
    match tab {
        Tab::Overview => &icons::OVERVIEW,
        Tab::Services => &icons::SERVICES,
        Tab::Devices => &icons::DEVICES,
        Tab::Preferences => &icons::PREFERENCES,
    }
}

// --- Pages ------------------------------------------------------------------------------------

fn overview(s: &State, k: &Kit) -> El {
    // The NodeID the engine read from `identity.key` through meshly-core. Before the engine has
    // started there is none, and the card says so instead of showing a fake hash: a placeholder
    // would be indistinguishable from a real NodeID in a screenshot.
    let node = match s.engine.node_id() {
        Some(id) => text(id.to_string())
            .key("node-id")
            .font(k.ty.mono)
            .color(k.c.text_base)
            .truncate_middle(),
        None => text(t!("overview.identity.value"))
            .key("node-id")
            .font(k.ty.mono)
            .color(k.c.text_faint),
    };

    let mut body = vec![
        row()
            .w_full()
            .center_y()
            .gap(8.0)
            .child(icon(&icons::KEY, 15.0).color(k.c.icon_muted))
            .child(
                text(t!("overview.identity.title"))
                    .font(meshly_theme::SECTION_TITLE)
                    .color(k.c.text_base),
            )
            .child(el().grow(1.0).a11y_hidden())
            .child(Badge::new(engine_status(s)).variant(engine_badge(s)).build(k).key("identity-badge")),
        node,
        text(t!("overview.identity.help"))
            .font(k.ty.caption())
            .color(k.c.text_faint)
            .wrap()
            .w_full(),
        el().w_full().h(1.0).fill(k.c.border_muted).a11y_hidden(),
        engine_control(s, k),
        text(t!("overview.engine.help"))
            .font(k.ty.caption())
            .color(k.c.text_faint)
            .wrap()
            .w_full(),
    ];
    // A start that failed says why, in the engine's own words: the badge can only say "failed".
    if let Phase::Failed(message) = s.engine.phase() {
        body.push(
            text(message.clone())
                .key("engine-error")
                .font(k.ty.caption())
                .color(tokens(k.dark).destructive)
                .wrap()
                .w_full(),
        );
    }

    let identity = surface(body, k).key("overview-identity");

    page(
        Tab::Overview,
        vec![
            page_intro(t!("overview.subtitle"), k),
            identity,
            row()
                .w_full()
                .gap(16.0)
                .items_stretch()
                .child(info_card(
                    t!("overview.direct.title"),
                    t!("overview.direct.body"),
                    &icons::SERVICES,
                    k,
                ))
                .child(info_card(
                    t!("overview.publish.title"),
                    t!("overview.publish.body"),
                    &icons::DEVICES,
                    k,
                )),
        ],
    )
}

fn services(s: &State, k: &Kit) -> El {
    // The engine's status is the source: M2's rows are built from these, so the count already is.
    let consumers = s.engine.status().consumers.len() as u64;
    page(
        Tab::Services,
        vec![
            page_intro(t!("services.subtitle"), k),
            // Plural through the catalog: zh has one form, en has two.
            text(tn!("services.count", consumers))
                .font(k.ty.caption())
                .color(k.c.text_faint),
            section(
                t!("services.publish.title"),
                empty_state(
                    &icons::SERVICES,
                    t!("services.publish.empty.title"),
                    t!("services.publish.empty.body"),
                    k,
                ),
                k,
            ),
            section(
                t!("services.direct.title"),
                empty_state(
                    &icons::OVERVIEW,
                    t!("services.direct.empty.title"),
                    t!("services.direct.empty.body"),
                    k,
                ),
                k,
            ),
            section(
                t!("services.consume.title"),
                empty_state(
                    &icons::DEVICES,
                    t!("services.consume.empty.title"),
                    t!("services.consume.empty.body"),
                    k,
                ),
                k,
            ),
        ],
    )
}

fn devices(_s: &State, k: &Kit) -> El {
    page(
        Tab::Devices,
        vec![
            page_intro(t!("devices.subtitle"), k),
            empty_state(
                &icons::DEVICES,
                t!("devices.empty.title"),
                t!("devices.empty.body"),
                k,
            ),
        ],
    )
}

fn preferences(s: &State, k: &Kit) -> El {
    let theme_index = match s.store.theme {
        Theme::Light => 0,
        Theme::Dark => 1,
        Theme::System => 2,
    };
    let theme_control = SegmentedControl::new(
        &[
            t!("preferences.theme.light"),
            t!("preferences.theme.dark"),
            t!("preferences.theme.system"),
        ],
        Some(theme_index),
    )
    .label(t!("preferences.theme.label"))
    .width(Some(236.0))
    .on_pick(|s: &mut State, index: usize, tx: &mut Tx| {
        let theme = match index {
            0 => Theme::Light,
            1 => Theme::Dark,
            _ => Theme::System,
        };
        s.set_theme(theme);
        // Native window chrome (titlebar, scrollbars, focus rings) follows this, not our tokens.
        tx.set_color_scheme(s.scheme());
    })
    .build(k)
    .key("theme-control");

    let language_index = if s.locale == i18n::index_of("zh").unwrap_or(usize::MAX) { 1 } else { 0 };
    let language_control = SegmentedControl::new(
        &[t!("preferences.language.en"), t!("preferences.language.zh")],
        Some(language_index),
    )
    .label(t!("preferences.language.label"))
    .width(Some(180.0))
    .on_pick(|s: &mut State, index: usize, _: &mut Tx| {
        let id = if index == 0 { "en" } else { "zh" };
        if let Some(locale) = i18n::index_of(id) {
            s.set_locale(locale);
        }
    })
    .build(k)
    .key("language-control");

    let appearance = surface(
        vec![
            text(t!("preferences.appearance.title"))
                .font(meshly_theme::SECTION_TITLE)
                .color(k.c.text_base),
            setting_row(
                t!("preferences.theme.label"),
                t!("preferences.theme.help"),
                theme_control,
                k,
            ),
            setting_row(
                t!("preferences.language.label"),
                t!("preferences.language.help"),
                language_control,
                k,
            ),
        ],
        k,
    )
    .key("preferences-appearance");

    let about = surface(
        vec![
            text(t!("preferences.about.title"))
                .font(meshly_theme::SECTION_TITLE)
                .color(k.c.text_base),
            about_row(
                "meshly",
                &tf!("preferences.about.version", "version" => crate::VERSION),
                k,
            ),
            about_row(
                "Rune",
                &tf!("preferences.about.rune", "rev" => crate::RUNE_REV),
                k,
            ),
            text(t!("preferences.about.license"))
                .font(k.ty.caption())
                .color(k.c.text_faint)
                .wrap()
                .w_full(),
        ],
        k,
    )
    .key("preferences-about");

    // What M5 adds, named rather than mocked: an empty control that does nothing is worse than a
    // sentence that says when it arrives.
    let later = Callout::new()
        .title(t!("preferences.later.title"))
        .description(t!("preferences.later.body"))
        .build(k)
        .key("preferences-later");

    page(
        Tab::Preferences,
        vec![
            page_intro(t!("preferences.subtitle"), k),
            appearance,
            about,
            later,
        ],
    )
}

// --- Building blocks --------------------------------------------------------------------------

/// The engine's Start/Stop button and the control plane's state, in the identity card.
///
/// The button sends a typed command; the engine thread does the work and the next `poll` brings
/// the result back, so nothing here awaits or blocks.
fn engine_control(s: &State, k: &Kit) -> El {
    let running = s.engine.is_running();
    let label = if running { t!("overview.engine.stop") } else { t!("overview.engine.start") };
    let button = Button::new(label)
        .variant(ButtonVariant::Neutral)
        .control_size(ControlSize::Regular)
        .disabled(matches!(s.engine.phase(), Phase::Stopping))
        .on_press(|s: &mut State| {
            if s.engine.is_running() {
                s.engine.stop();
            } else {
                s.engine.start();
            }
        })
        .build(k)
        .key("engine-toggle");

    row()
        .key("engine-control")
        .w_full()
        .gap(12.0)
        .center_y()
        .child(button)
        .child(el().grow(1.0).a11y_hidden())
        .child(
            text(control_state(s))
                .key("control-state")
                .font(k.ty.caption())
                .color(k.c.text_muted)
                .truncate(),
        )
}

/// "Control plane: registered" — the session state the engine reports, composed in the catalog so
/// a translator sees the whole sentence.
fn control_state(s: &State) -> String {
    let state = match s.engine.status().control.phase {
        ControlPhase::NotConfigured => t!("overview.engine.control.not_configured"),
        ControlPhase::Unregistered => t!("overview.engine.control.unregistered"),
        ControlPhase::Registering => t!("overview.engine.control.registering"),
        ControlPhase::Registered => t!("overview.engine.control.registered"),
        ControlPhase::Reconnecting => t!("overview.engine.control.reconnecting"),
    };
    tf!("overview.engine.control", "state" => state)
}

/// A page: a scroll viewport (the main pane bounds its height) holding padded content.
///
/// The root's key is what `--tree` and the headless test use to prove the page changed.
fn page(tab: Tab, children: Vec<El>) -> El {
    col()
        .key(tab.page_key())
        .w_full()
        .scroll(ScrollSpec::default())
        .child(
            col()
                .w_full()
                .padding(24.0)
                .gap(16.0)
                .items_start()
                .children(children),
        )
}

/// A page's opening line. The tab's name is already in the toolbar, so repeating it here would
/// say the same thing twice; what a page needs to say first is what it is for.
///
/// Keyed `intro`, not `page-intro`: `page-<tab>` is reserved for the page roots, so a script can
/// select every page with the `page-` prefix and get exactly one per tab.
fn page_intro(subtitle: &str, k: &Kit) -> El {
    text(subtitle.to_owned())
        .key("intro")
        .font(k.ty.body)
        .color(k.c.text_muted)
        .wrap()
        .w_full()
}

/// A flat surface: `--card-2` fill, `--border` hairline, the web's `rounded-lg`. app.css sets every
/// shadow to `none`, so this is what separates a card from the page.
fn surface(children: Vec<El>, k: &Kit) -> El {
    col()
        .w_full()
        .gap(10.0)
        .padding(16.0)
        .fill(k.c.layer_01)
        .radius(k.radius.md)
        .border(1.0, k.c.border_base)
        .clip_rounded(k.radius.md)
        .items_start()
        .children(children)
}

fn section(title: &str, body: El, k: &Kit) -> El {
    col()
        .w_full()
        .gap(8.0)
        .child(
            text(title.to_owned())
                .font(meshly_theme::SECTION_TITLE)
                .color(k.c.text_base),
        )
        .child(body)
}

/// "Nothing here yet", with what will be here and why. Used by every list-shaped tab, so the four
/// screens are built from one component rather than four hand-rolled variants.
fn empty_state(glyph: &'static Icon, title: &str, body: &str, k: &Kit) -> El {
    surface(
        vec![
            el()
                .key("empty-glyph")
                .size(28.0, 28.0)
                .center()
                .child(icon(glyph, 20.0).color(k.c.icon_faint)),
            text(title.to_owned())
                .font(k.ty.body_medium)
                .color(k.c.text_base)
                .align(Align::Center)
                .wrap()
                .w_full(),
            text(body.to_owned())
                .font(k.ty.caption())
                .color(k.c.text_muted)
                .align(Align::Center)
                .wrap()
                .w_full(),
        ],
        k,
    )
    .items_center()
    .py(20.0)
}

fn info_card(title: &str, body: &str, glyph: &'static Icon, k: &Kit) -> El {
    let card = Card::new()
        .title(title, Some(glyph))
        .description(body)
        .build(k);
    col().grow(1.0).min_w(0.0).child(surface(vec![card], k))
}

/// A Preferences row: the name and its explanation on the leading side, the control on the
/// trailing side.
fn setting_row(label: &str, help: &str, control: El, k: &Kit) -> El {
    row()
        .w_full()
        .gap(16.0)
        .center_y()
        .justify_between()
        .child(
            col()
                .gap(2.0)
                .grow(1.0)
                .min_w(0.0)
                .child(text(label.to_owned()).font(k.ty.ui_medium).color(k.c.text_base))
                .child(
                    text(help.to_owned())
                        .font(k.ty.caption())
                        .color(k.c.text_muted)
                        .wrap()
                        .w_full(),
                ),
        )
        .child(control)
}

/// An About row: a name on the leading side, a value in the mono face on the trailing side.
fn about_row(name: &str, value: &str, k: &Kit) -> El {
    row()
        .w_full()
        .center_y()
        .justify_between()
        .child(text(name.to_owned()).font(k.ty.ui).color(k.c.text_muted))
        .child(
            text(value.to_owned())
                .font(k.ty.mono)
                .color(k.c.text_base)
                .truncate_middle(),
        )
}
