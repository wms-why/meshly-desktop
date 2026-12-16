//! The whole UI: one `view(&State, &mut Cx<State>) -> El`, one shell, four pages.
//!
//! ## Shape
//!
//! ```text
//! SplitView                     rune_kit::shell — sidebar and main pane, no toolbar band
//! ├── Sidebar                   brand row, four nav rows, engine status footer
//! └── page                      scroll page root; key = `page-<tab>`, a test and `--tree` find it
//!     ├── page header           the tab's mark, name, subtitle and the engine's status
//!     └── sections              surfaces (layer_01 fill + 1 px border), empty states
//! ```
//!
//! ## The pieces every page is built from
//!
//! `page_header`, `card_header`, `surface`, `status_pill`, `chip`, `icon_plate`, `note`,
//! `fact_row`, `info_card` and `empty_state` are the whole visual language: a page is a header
//! and a column of cards, a card is an icon plate, a title and its rows, and every state in the
//! app is one [`Tone`] drawn as a `status_pill`. A new screen reuses these rather than
//! hand-rolling a second card style.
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

use std::borrow::Cow;
use std::time::Duration;

use rune::{
    Align, ClipboardImage, ClipboardOffer, Color, Cx, El, FileDialogOptions, GrowthSpec, Icon,
    ImageFilter, ScrollSpec, TextEdit, Tx, col, el, icon, row, text,
};
use rune_kit::shell::{Sidebar, SidebarToggle, SplitView};
use rune_kit::{
    Badge, BadgeVariant, Button, ButtonVariant, ControlSize, Dialog, Kit, SegmentedControl, Switch,
    TextInput,
};

use meshly_engine::logs::{LogSource, format_clock};
use meshly_engine::{
    ConsumerPhase, ControlPhase, ImportedInvite, LogLevel, Phase, Transport,
};
use meshly_store::{GroupSecretKind, SecretScope, ServiceKind, Theme, secret_reference};
use meshly_theme::{icons, tokens};
use meshly_updater::{InstallBlockReason, UpdateInfo, UpdatePhase};

use meshly_net::{Device, EndpointError, Session, SignInPhase};

use crate::i18n::{self, t, tf, tn};
use crate::state::{
    Candidate, ImportKind, LOG_CAPACITY, LOGS_DIALOG_SIZE, OnboardingStatus, PairImage, PairState,
    PublishKind, RowSource, SharePanel, ShareUnavailable, State, Tab, WorkerUrlState,
    consumer_open_url, consumer_ssh_command, format_day, is_web_url, level_label,
};
use crate::system::SavedShare;

/// How long a copied secret stays on the clipboard before Rune clears it.
const SECRET_CLIPBOARD_TTL: Duration = Duration::from_secs(30);

/// The window: wide enough for the widest page (Services) at its default sidebar, short enough to
/// fit a laptop's 900 pt working area with the menu bar.
pub const WINDOW: (f32, f32) = (1000.0, 680.0);
/// Below this the sidebar collapses rather than squeezing the pages.
pub const MIN_WINDOW: (f32, f32) = (720.0, 520.0);
/// The name AppKit files the window's frame under: `main` opens the next launch at the size saved
/// here, and `System::poll` has AppKit start saving it.
pub const FRAME_NAME: &str = "meshly-main";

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
    // No window toolbar: a page names itself where its content starts (`page_header`), so the
    // shell is the sidebar and the page and nothing else.
    let base = SplitView::new(content)
        .sidebar(&s.sidebar, |s: &mut State| &mut s.sidebar, sidebar(s, k))
        .titlebar_inset(cx.titlebar_inset())
        .frame_inset(8.0)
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
        .build(k);
    let mut layer = Vec::new();
    if s.logs_open {
        let body = log_dialog_body(s, k);
        let footer = log_dialog_footer(s, k);
        // Non-modal on purpose: the log is something to watch while using the rest of the app.
        Dialog::new("logs", t!("logs.title"))
            .open(s.logs_open)
            .modal(false)
            .width(LOGS_DIALOG_SIZE[0])
            .height(LOGS_DIALOG_SIZE[1])
            .movable(s.logs_offset, |s: &mut State, at| s.logs_offset = at)
            .resizable(s.logs_size, |s: &mut State, next| {
                s.logs_size = clamp_logs_size(next);
                s.logs_size
            })
            .on_close(|s: &mut State| s.close_logs())
            .child(body)
            .footer(footer)
            .build(k, &mut layer);
    }
    rune_kit::root(base, layer)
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
        .h(32.0)
        .gap(8.0)
        .center_y()
        .px(2.0)
        .child(icon(&icons::MARK, 20.0).color(t.primary).a11y_hidden())
        .child(
            text("meshly")
                .font(meshly_theme::CARD_TITLE)
                .color(k.c.text_base),
        )
}

/// One tab in the sidebar. The open tab carries the accent: a wash behind the row, accent ink,
/// and a bar on its leading edge. `SidebarRow` cannot draw that — its selected state is the
/// kit's neutral press fill — so the row is built here, with the key, name and list role the
/// shell's own rows have.
fn nav_row(s: &State, tab: Tab, k: &Kit) -> El {
    let t = tokens(k.dark);
    let selected = s.tab == tab;
    let (ink, glyph) = if selected {
        (t.primary, t.primary)
    } else {
        (k.c.text_muted, k.c.icon_muted)
    };
    let mut base = row()
        .key(tab.nav_key())
        .label(tab_title(tab))
        .role("listitem")
        .w_full()
        .h(32.0)
        .px(10.0)
        .gap(8.0)
        .center_y()
        .radius(k.radius.md)
        .clip_rounded(k.radius.md)
        .motion(k.motion.control)
        .hover_group()
        .focusable(true)
        .focus_selected(selected)
        .on_press(move |s: &mut State| s.tab = tab);
    if selected {
        base = base.fill(t.soft);
    }
    let mut row_el = k
        .interactive(base)
        .child(icon(tab_icon(tab), 16.0).color(glyph).a11y_hidden())
        .child(
            text(tab_title(tab))
                .font(k.ty.ui_medium)
                .color(ink)
                .truncate()
                .grow(1.0)
                .a11y_hidden(),
        );
    if selected {
        row_el = row_el.child(
            el().w(3.0)
                .fill(t.primary)
                .radius(1.5)
                .pin(Some(0.0), Some(7.0), None, Some(7.0))
                .a11y_hidden(),
        );
    }
    row_el
}

/// The engine's phase, phrased for a human, in the sidebar footer and the toolbar badge. M1's
/// engine has no control plane (sign-in is M4), so "running" alone does not mean "connected":
/// the control plane's own state decides that word.
/// The engine's phase at the foot of the sidebar: the same status indicator every page header
/// carries, so the two never say different things.
fn engine_footer(s: &State, k: &Kit) -> El {
    row()
        .key("engine-footer")
        .w_full()
        .h(28.0)
        .center_y()
        .px(2.0)
        .child(status_pill(engine_tone(s), engine_status(s), "engine-footer-status", k))
}

/// The dot beside the phase: connected is green, working is amber, a failure is red, and an
/// engine with nothing to dial stays neutral rather than pretending to be up.
/// What a state looks like. One vocabulary for the whole app, so "not connected", "running" and
/// "failed" are never three shades of the same grey: a dot, a word, and a wash behind them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Tone {
    /// Nothing to say: an engine with nothing to dial is not "up", and grey says so without alarm.
    Idle,
    /// On its way somewhere.
    Busy,
    /// Working, and known to be working.
    Ok,
    /// Needs the user: sign in, configure, reconnect.
    Warn,
    /// Broken.
    Error,
}

impl Tone {
    /// The dot, the ink and the wash this tone paints. Every colour is a token; none is a literal.
    fn colors(self, k: &Kit) -> (Color, Color, Color) {
        let t = tokens(k.dark);
        match self {
            Tone::Idle => (k.c.text_faint, k.c.text_muted, t.bg_inset),
            Tone::Busy => (t.primary, t.primary, t.soft),
            Tone::Ok => (t.success, t.success, t.success.alpha(0.12)),
            Tone::Warn => (k.c.warning.fg, k.c.warning.fg, k.c.warning.fg.alpha(0.12)),
            Tone::Error => (t.destructive, t.destructive, t.destructive.alpha(0.12)),
        }
    }
}

/// The engine's phase as one tone — the single place that decides what a phase looks like.
fn engine_tone(s: &State) -> Tone {
    match s.engine.phase() {
        Phase::Stopped => Tone::Idle,
        Phase::Starting | Phase::Stopping => Tone::Busy,
        Phase::Failed(_) => Tone::Error,
        Phase::Running { .. } => match s.engine.status().control.phase {
            ControlPhase::Registered => Tone::Ok,
            ControlPhase::NotConfigured => Tone::Idle,
            ControlPhase::Unregistered | ControlPhase::Registering | ControlPhase::Reconnecting => {
                Tone::Warn
            }
        },
    }
}

/// The engine's phase as one sentence — the toolbar badge, and the tray's status line.
pub(crate) fn engine_status(s: &State) -> String {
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
    let mut sections = vec![page_header(s, Tab::Overview, t!("overview.subtitle"), k)];
    if s.show_onboarding() {
        sections.push(onboarding_card(s, k));
    }
    if let Some(info) = s.updater.available() {
        sections.push(
            surface(
                vec![
                    row()
                        .w_full()
                        .gap(10.0)
                        .center_y()
                        .child(
                            Badge::new(t!("overview.update.badge"))
                                .variant(BadgeVariant::Success)
                                .build(k)
                                .key("overview-update-badge"),
                        )
                        .child(
                            text(tf!("overview.update.body", "version" => info.version.clone()))
                                .key("overview-update-body")
                                .font(k.ty.caption())
                                .color(k.c.text_base)
                                .wrap()
                                .grow(1.0),
                        )
                        .child(
                            Button::new(t!("overview.update.action"))
                                .variant(ButtonVariant::Neutral)
                                .control_size(ControlSize::Small)
                                .on_press(|s: &mut State| s.tab = Tab::Preferences)
                                .build(k)
                                .key("overview-update-open"),
                        ),
                ],
                k,
            )
            .key("overview-update"),
        );
    }
    if let Some(card) = tofu_card(s, k) {
        sections.push(card);
    }
    sections.push(identity_card(s, k));
    sections.push(groups_card(s, k));
    if s.config_edit.is_some() {
        sections.push(config_edit_panel(s, k));
    }
    if let Some(banner) = session_expired_banner(s, k) {
        sections.push(banner);
    }
    sections.push(capabilities_card(s, k));
    sections.push(
        row()
            .w_full()
            .gap(16.0)
            .items_stretch()
            .child(info_card(
                t!("overview.direct.title"),
                t!("overview.direct.body"),
                &icons::LINK,
                Tab::Services,
                k,
            ))
            .child(info_card(
                t!("overview.publish.title"),
                t!("overview.publish.body"),
                &icons::SEND,
                Tab::Services,
                k,
            )),
    );
    page(Tab::Overview, sections)
}

/// Overview: this device's NodeID, and the one control that starts the engine which reads it.
fn identity_card(s: &State, k: &Kit) -> El {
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
        card_header(
            &icons::KEY,
            t!("overview.identity.title"),
            None,
            Some(status_pill(
                engine_tone(s),
                engine_status(s),
                "identity-badge",
                k,
            )),
            k,
        ),
        node,
        text(t!("overview.identity.help"))
            .font(k.ty.caption())
            .color(k.c.text_muted)
            .wrap()
            .w_full(),
        engine_band(s, k),
    ];
    // A start that failed says why, in the engine's own words: the indicator can only say "failed".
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
    // Running, but part of the config is not in effect (services staged with no group). The
    // Overview is the landing page, so the fact belongs here and not only on Services.
    if let Some(message) = s.engine.config_warning() {
        body.push(
            text(tf!("overview.identity.warning", "message" => message))
                .key("overview-engine-warning")
                .font(k.ty.caption())
                .color(k.c.warning.fg)
                .wrap()
                .w_full(),
        );
    }
    surface(body, k).key("overview-identity")
}

/// The first-run checklist: three steps, each one something the app can see for itself, and each
/// one actionable where it is drawn.
///
/// It is derived, never stored (`State::onboarding_status`), and it draws only while something is
/// left to do — a working install never sees it again after the third step, and the dismiss button
/// ends it for good for one that does not want it.
fn onboarding_card(s: &State, k: &Kit) -> El {
    let status = s.onboarding_status();
    let self_hosted = !s.store.connection.uses_cloud();
    let mut body = vec![card_header(
        &icons::CHECKLIST,
        t!("overview.onboarding.title"),
        None,
        Some(
            row()
                .gap(8.0)
                .center_y()
                .child(
                    text(tf!(
                        "overview.onboarding.progress",
                        "done" => status.completed_count(),
                        "total" => OnboardingStatus::STEPS
                    ))
                    .key("onboarding-progress")
                    .font(k.ty.caption())
                    .color(k.c.text_muted),
                )
                .child(
                    Button::new(t!("overview.onboarding.dismiss"))
                        .variant(ButtonVariant::Ghost)
                        .control_size(ControlSize::Small)
                        .on_press(|s: &mut State| s.dismiss_onboarding())
                        .build(k)
                        .key("onboarding-dismiss"),
                ),
        ),
        k,
    )];
    body.push(onboarding_step(
        "onboarding-step-engine",
        status.engine_running,
        t!("overview.onboarding.step.engine"),
        t!("overview.onboarding.step.engine.help"),
        (!status.engine_running).then(|| {
            Button::new(t!("overview.onboarding.action.engine"))
                .variant(ButtonVariant::Neutral)
                .control_size(ControlSize::Small)
                .on_press(|s: &mut State| s.start_engine())
                .build(k)
                .key("onboarding-action-engine")
        }),
        k,
    ));
    body.push(onboarding_step(
        "onboarding-step-control",
        status.control_connected,
        if self_hosted {
            t!("overview.onboarding.step.control.self_hosted")
        } else {
            t!("overview.onboarding.step.control.official")
        },
        t!("overview.onboarding.step.control.help"),
        (!status.control_connected).then(|| {
            // The two modes have different next steps: an account is obtained in the browser, a
            // self-hosted server is typed into Preferences.
            if self_hosted {
                Button::new(t!("overview.onboarding.action.control.self_hosted"))
                    .variant(ButtonVariant::Neutral)
                    .control_size(ControlSize::Small)
                    .on_press(|s: &mut State| s.tab = Tab::Preferences)
                    .build(k)
                    .key("onboarding-action-control")
            } else {
                Button::new(t!("overview.onboarding.action.control.official"))
                    .variant(ButtonVariant::Neutral)
                    .control_size(ControlSize::Small)
                    .on_press(|s: &mut State| s.start_sign_in())
                    .build(k)
                    .key("onboarding-action-control")
            }
        }),
        k,
    ));
    body.push(onboarding_step(
        "onboarding-step-service",
        status.has_service,
        t!("overview.onboarding.step.service"),
        t!("overview.onboarding.step.service.help"),
        (!status.has_service).then(|| {
            Button::new(t!("overview.onboarding.action.service"))
                .variant(ButtonVariant::Neutral)
                .control_size(ControlSize::Small)
                .on_press(|s: &mut State| s.tab = Tab::Services)
                .build(k)
                .key("onboarding-action-service")
        }),
        k,
    ));
    surface(body, k).key("overview-onboarding")
}

/// One checklist step: what it is, what it means, and — while it is not done — the button that
/// does it. The badge is the state, so the row reads the same whether or not the button is there.
fn onboarding_step(
    key: &str,
    done: bool,
    title: &str,
    help: &str,
    action: Option<El>,
    k: &Kit,
) -> El {
    let mut line = row()
        .key(key)
        .w_full()
        .gap(10.0)
        .center_y()
        .child(
            Badge::new(if done {
                t!("overview.onboarding.done")
            } else {
                t!("overview.onboarding.pending")
            })
            .variant(if done {
                BadgeVariant::Success
            } else {
                BadgeVariant::Subtle
            })
            .build(k),
        )
        .child(
            col()
                .grow(1.0)
                .min_w(0.0)
                .gap(2.0)
                .child(
                    text(title.to_owned())
                        .font(k.ty.ui_medium)
                        .color(k.c.text_base),
                )
                .child(
                    text(help.to_owned())
                        .font(k.ty.caption())
                        .color(k.c.text_muted)
                        .wrap()
                        .w_full(),
                ),
        );
    if let Some(action) = action {
        line = line.child(action);
    }
    line
}

/// Overview: live groups, their control phase and the peers discovery found.
fn groups_card(s: &State, k: &Kit) -> El {
    let groups = &s.engine.status().groups;
    let mut body = vec![card_header(
        &icons::SHARE,
        t!("overview.groups.title"),
        Some(t!("overview.groups.help")),
        None,
        k,
    )];
    if groups.is_empty() {
        body.push(note("groups-empty", t!("overview.groups.empty"), k));
    } else {
        for (name, group) in groups {
            // `group.kind` is the engine's `derived`/`legacy` tag; translate it rather than
            // rendering raw English inside a Chinese page.
            let kind = match group.kind.as_str() {
                "derived" => t!("preferences.groups.kind.password"),
                "legacy" => t!("preferences.groups.kind.token"),
                _ => group.kind.as_str(),
            };
            let mut entry = row()
                .key(format!("group-{name}"))
                .w_full()
                .gap(8.0)
                .center_y()
                .child(
                    text(name.clone())
                        .key("group-name")
                        .font(k.ty.ui_medium)
                        .color(k.c.text_base),
                )
                .child(
                    Badge::new(tf!("overview.groups.kind", "kind" => kind))
                        .variant(BadgeVariant::Subtle)
                        .build(k)
                        .key("group-kind"),
                )
                .child(
                    Badge::new(group_phase_label(group.control_phase))
                        .variant(group_phase_badge(group.control_phase))
                        .build(k)
                        .key("group-phase"),
                );
            if let Some(error) = &group.last_error {
                entry = entry.child(
                    text(error.clone())
                        .key("group-error")
                        .font(k.ty.caption())
                        .color(k.c.danger.fg)
                        .truncate_middle(),
                );
            }
            body.push(entry);
            if group.peers.is_empty() {
                body.push(
                    text(t!("overview.groups.peers.empty"))
                        .key(format!("group-{name}-peers-empty"))
                        .font(k.ty.caption())
                        .color(k.c.text_faint),
                );
            }
            for peer in &group.peers {
                let who = peer
                    .label
                    .clone()
                    .unwrap_or_else(|| short_node(&peer.node_id));
                let mut peer_row = row()
                    .key(format!("peer-{}", peer.node_id))
                    .w_full()
                    .gap(8.0)
                    .center_y()
                    .child(icon(&icons::DEVICES, 14.0).color(k.c.icon_muted))
                    .child(
                        text(who.clone())
                            .key("peer-label")
                            .font(k.ty.caption())
                            .color(k.c.text_base),
                    )
                    .child(
                        text(short_node(&peer.node_id))
                            .key("peer-node")
                            .font(k.ty.mono)
                            .color(k.c.text_faint),
                    );
                for service in &peer.services {
                    peer_row = peer_row.child(
                        Badge::new(service.name.clone())
                            .variant(BadgeVariant::Subtle)
                            .build(k)
                            .key(format!("peer-service-{}", service.name)),
                    );
                }
                if s.config_edit_peer_editable(group, peer) {
                    let group_name = name.clone();
                    let node_id = peer.node_id.clone();
                    let label = who.clone();
                    let revision = peer.config_revision.unwrap_or(0);
                    peer_row = peer_row.child(
                        Button::new(t!("overview.peer.edit"))
                            .variant(ButtonVariant::Neutral)
                            .control_size(ControlSize::Small)
                            .on_press(move |s: &mut State| {
                                s.config_edit_open(&group_name, &node_id, &label, revision);
                            })
                            .build(k)
                            .key(format!("peer-{}-edit", peer.node_id)),
                    );
                }
                body.push(peer_row);
            }
        }
    }
    surface(body, k).key("overview-groups")
}

/// Overview: initiator draft editor for one editable discovered peer.
fn config_edit_panel(s: &State, k: &Kit) -> El {
    let Some(editor) = s.config_edit.as_ref() else {
        return el();
    };
    let target = tf!(
        "config_edit.target",
        "label" => editor.label.clone(),
        "revision" => editor.base_revision.to_string()
    );
    let table_names = [
        t!("config_edit.table.expose").to_string(),
        t!("config_edit.table.static").to_string(),
        t!("config_edit.table.ssh").to_string(),
    ];
    let table_picker = SegmentedControl::new(&table_names, Some(editor.table))
        .label(t!("config_edit.table.label"))
        .width(Some(300.0))
        .on_pick(|s: &mut State, index: usize, _: &mut Tx| {
            if let Some(editor) = s.config_edit.as_mut() {
                editor.table = index;
            }
        })
        .build(k)
        .key("config-edit-table");

    let name_input = TextInput::new(&editor.name)
        .label(t!("config_edit.name.label"))
        .placeholder(t!("config_edit.name.label"))
        .width(Some(160.0))
        .on_edit(|s: &mut State| &mut s.config_edit.as_mut().expect("editor").name)
        .build(k)
        .key("config-edit-name");
    let addr_input = TextInput::new(&editor.local_addr)
        .label(t!("config_edit.addr.label"))
        .placeholder("127.0.0.1:8080")
        .width(None)
        .on_edit(|s: &mut State| &mut s.config_edit.as_mut().expect("editor").local_addr)
        .build(k)
        .key("config-edit-addr")
        .grow(1.0);
    let root_input = TextInput::new(&editor.root_dir)
        .label(t!("config_edit.root.label"))
        .placeholder("/srv/files")
        .width(None)
        .on_edit(|s: &mut State| &mut s.config_edit.as_mut().expect("editor").root_dir)
        .build(k)
        .key("config-edit-root")
        .grow(1.0);
    let user_input = TextInput::new(&editor.user)
        .label(t!("config_edit.user.label"))
        .placeholder(t!("config_edit.user.label"))
        .width(Some(150.0))
        .on_edit(|s: &mut State| &mut s.config_edit.as_mut().expect("editor").user)
        .build(k)
        .key("config-edit-user");
    let keepalive_input = TextInput::new(&editor.keepalive)
        .label(t!("config_edit.keepalive.label"))
        .placeholder(t!("config_edit.keepalive.label"))
        .width(Some(150.0))
        .on_edit(|s: &mut State| &mut s.config_edit.as_mut().expect("editor").keepalive)
        .build(k)
        .key("config-edit-keepalive");
    let enabled_switch = Switch::new(editor.enabled)
        .label(t!("config_edit.enabled.label"))
        .on_toggle(|s: &mut State| {
            if let Some(editor) = s.config_edit.as_mut() {
                editor.enabled = !editor.enabled;
            }
        })
        .build(k)
        .key("config-edit-enabled");
    let listing_switch = Switch::new(editor.allow_directory_listing)
        .label(t!("config_edit.listing.label"))
        .on_toggle(|s: &mut State| {
            if let Some(editor) = s.config_edit.as_mut() {
                editor.allow_directory_listing = !editor.allow_directory_listing;
            }
        })
        .build(k)
        .key("config-edit-listing");

    let mut fields = row()
        .w_full()
        .gap(8.0)
        .center_y()
        .child(name_input);
    match editor.table {
        0 => {
            fields = fields.child(addr_input).child(enabled_switch);
        }
        1 => {
            fields = fields.child(root_input).child(listing_switch);
        }
        _ => {
            fields = fields
                .child(addr_input)
                .child(user_input)
                .child(keepalive_input)
                .child(enabled_switch);
        }
    }
    fields = fields
        .child(
            Button::new(t!("config_edit.add"))
                .variant(ButtonVariant::Neutral)
                .control_size(ControlSize::Small)
                .on_press(|s: &mut State| {
                    s.config_edit_add_from_form();
                })
                .build(k)
                .key("config-edit-add-op"),
        )
        .child(
            Button::new(t!("config_edit.delete"))
                .variant(ButtonVariant::Ghost)
                .control_size(ControlSize::Small)
                .on_press(|s: &mut State| {
                    s.config_edit_delete_from_form();
                })
                .build(k)
                .key("config-edit-delete-op"),
        );

    let mut body = vec![
        card_header(
            &icons::SEND,
            t!("config_edit.title"),
            Some(t!("config_edit.help")),
            None,
            k,
        ),
        row()
            .w_full()
            .gap(8.0)
            .center_y()
            .child(
                text(target)
                    .key("config-edit-target")
                    .font(k.ty.caption())
                    .color(k.c.text_muted),
            )
            .child(el().grow(1.0).a11y_hidden()),
        table_picker,
        fields,
    ];
    if editor.ops.is_empty() {
        body.push(
            text(t!("config_edit.ops.empty"))
                .key("config-edit-ops-empty")
                .font(k.ty.caption())
                .color(k.c.text_faint),
        );
    } else {
        body.push(
            text(tf!("config_edit.ops.count", "count" => editor.ops.len().to_string()))
                .key("config-edit-ops-count")
                .font(k.ty.caption())
                .color(k.c.text_faint),
        );
        for (index, op) in editor.ops.iter().enumerate() {
            body.push(
                row()
                    .w_full()
                    .gap(8.0)
                    .center_y()
                    .child(
                        text(format!("{} {} {}", op.kind, op.table, op.name))
                            .key(format!("config-edit-op-{index}"))
                            .font(k.ty.mono)
                            .color(k.c.text_base),
                    )
                    .child(el().grow(1.0).a11y_hidden())
                    .child(
                        Button::new(t!("config_edit.remove_op"))
                            .variant(ButtonVariant::Ghost)
                            .control_size(ControlSize::Small)
                            .on_press(move |s: &mut State| {
                                s.config_edit_remove_op(index);
                            })
                            .build(k)
                            .key(format!("config-edit-op-remove-{index}")),
                    ),
            );
        }
    }
    if let Some(notice) = editor.notice.as_ref() {
        body.push(
            text(notice.clone())
                .key("config-edit-notice")
                .font(k.ty.caption())
                .color(k.c.text_muted)
                .wrap()
                .w_full(),
        );
    }
    body.push(
        row()
            .w_full()
            .gap(8.0)
            .center_y()
            .child(
                Button::new(t!("config_edit.send"))
                    .variant(ButtonVariant::Submit)
                    .on_press(|s: &mut State| {
                        s.config_edit_send();
                    })
                    .build(k)
                    .key("config-edit-send"),
            )
            .child(
                Button::new(t!("config_edit.close"))
                    .variant(ButtonVariant::Ghost)
                    .on_press(|s: &mut State| s.config_edit_close())
                    .build(k)
                    .key("config-edit-close"),
            ),
    );
    surface(body, k).key("config-edit-panel")
}

/// Overview: what this install may do right now, with or without an account.
fn capabilities_card(s: &State, k: &Kit) -> El {
    let entitled = s.net.entitlement();
    let auth = &s.engine.status().auth;
    let plan = entitled
        .map(|row| row.plan.clone())
        .or_else(|| auth.plan.clone());
    let scopes = entitled
        .map(|row| row.scopes.clone())
        .filter(|scopes| !scopes.is_empty())
        .unwrap_or_else(|| auth.scopes.clone());
    let mut body = vec![card_header(
        &icons::GRID,
        t!("overview.capabilities.title"),
        None,
        None,
        k,
    )];
    body.push(fact_row(
        chip(Tone::Ok, t!("overview.capabilities.mesh"), "capability-mesh", k),
        t!("overview.capabilities.mesh.help"),
        "capability-mesh-help",
        k,
    ));
    if s.session().signed_in() || auth.signed_in {
        if let Some(plan) = plan {
            body.push(
                row().w_full().gap(8.0).center_y().child(
                    Badge::new(tf!("overview.capabilities.plan", "plan" => plan))
                        .variant(BadgeVariant::Accent)
                        .build(k)
                        .key("capability-plan"),
                ),
            );
        }
        let mut caps = row().key("capability-list").w_full().gap(8.0).center_y();
        for scope in &scopes {
            caps = caps.child(
                Badge::new(scope.rsplit('.').next().unwrap_or(scope).to_owned())
                    .variant(BadgeVariant::Neutral)
                    .build(k)
                    .key(format!("capability-item-{scope}")),
            );
        }
        body.push(caps);
        // A silent renewal that is on the wire is the calm case: say it is being refreshed rather
        // than asking for a sign-in the app is already trying to avoid.
        let refreshing = s.entitlement_refreshing() && !s.net.session_expired();
        // Only fall back to the client-side "expired" sentence when nothing is fixing it. While a
        // renewal is in flight an expired token is expected, and telling the user to sign in again
        // would be advice the app is already acting on. A warning the engine set is still shown:
        // that one is about something a renewal cannot repair.
        let expired = (!refreshing)
            .then(|| entitled.filter(|row| row.expires_at <= unix_now()))
            .flatten()
            .map(|_| t!("overview.capabilities.expired").to_owned());
        if let Some(warning) = auth.warning.clone().or(expired) {
            body.push(
                text(warning)
                    .key("capability-warning")
                    .font(k.ty.caption())
                    .color(k.c.warning.fg)
                    .wrap()
                    .w_full(),
            );
        }
        if refreshing {
            body.push(
                text(t!("overview.capabilities.refreshing"))
                    .key("capability-refreshing")
                    .font(k.ty.caption())
                    .color(k.c.text_muted)
                    .wrap()
                    .w_full(),
            );
        }
    } else {
        body.push(fact_row(
            chip(
                Tone::Warn,
                t!("overview.capabilities.signed_out"),
                "capability-signed-out",
                k,
            ),
            t!("overview.capabilities.signed_out.help"),
            "capability-signed-out-help",
            k,
        ));
        body.push(
            Button::new(t!("overview.capabilities.sign_in"))
                .variant(ButtonVariant::Neutral)
                .control_size(ControlSize::Small)
                .on_press(|s: &mut State| s.tab = Tab::Devices)
                .build(k)
                .key("capability-open-devices"),
        );
    }
    surface(body, k).key("overview-capabilities")
}

fn group_phase_label(phase: ControlPhase) -> &'static str {
    match phase {
        ControlPhase::NotConfigured => t!("overview.groups.phase.not_configured"),
        ControlPhase::Unregistered => t!("overview.groups.phase.unregistered"),
        ControlPhase::Registering => t!("overview.groups.phase.registering"),
        ControlPhase::Registered => t!("overview.groups.phase.registered"),
        ControlPhase::Reconnecting => t!("overview.groups.phase.reconnecting"),
    }
}

fn group_phase_badge(phase: ControlPhase) -> BadgeVariant {
    match phase {
        ControlPhase::Registered => BadgeVariant::Success,
        ControlPhase::Registering | ControlPhase::Reconnecting => BadgeVariant::Warning,
        ControlPhase::NotConfigured | ControlPhase::Unregistered => BadgeVariant::Neutral,
    }
}

fn short_node(node: &str) -> String {
    node.chars().take(8).collect()
}

fn unix_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs() as i64)
        .unwrap_or(0)
}

/// Devices: the read-only manual groups this account reported to meshly-web.
fn cloud_groups(s: &State, k: &Kit) -> El {
    let groups = s.groups();
    let mut body = vec![
        text(t!("devices.groups.title"))
            .font(meshly_theme::SECTION_TITLE)
            .color(k.c.text_base),
        text(t!("devices.groups.help"))
            .font(k.ty.caption())
            .color(k.c.text_muted)
            .wrap()
            .w_full(),
    ];
    if groups.is_empty() {
        body.push(
            text(t!("devices.groups.empty"))
                .key("cloud-groups-empty")
                .font(k.ty.caption())
                .color(k.c.text_faint)
                .wrap()
                .w_full(),
        );
    }
    for (index, group) in groups.iter().enumerate() {
        body.push(
            row()
                .key(format!("cloud-group-{index}"))
                .w_full()
                .gap(8.0)
                .center_y()
                .child(
                    text(group.name.clone())
                        .key("cloud-group-name")
                        .font(k.ty.ui_medium)
                        .color(k.c.text_base),
                )
                .child(
                    text(group.scope_key_prefix.clone())
                        .key("cloud-group-scope")
                        .font(k.ty.mono)
                        .color(k.c.text_faint),
                ),
        );
    }
    surface(body, k).key("devices-groups")
}

/// Preferences: joined groups, their kind, keychain state and the add form.
fn joined_groups_surface(s: &State, k: &Kit) -> El {
    let mut children = vec![
        text(t!("preferences.groups.title"))
            .font(meshly_theme::SECTION_TITLE)
            .color(k.c.text_base),
        text(t!("preferences.groups.help"))
            .font(k.ty.caption())
            .color(k.c.text_muted)
            .wrap()
            .w_full(),
    ];
    if s.store.groups.is_empty() {
        children.push(
            text(t!("preferences.groups.empty"))
                .key("groups-empty")
                .font(k.ty.caption())
                .color(k.c.text_faint)
                .wrap()
                .w_full(),
        );
    }
    for (index, group) in s.store.groups.iter().enumerate() {
        let reference = secret_reference(SecretScope::Group, "", &group.name);
        let stored = s.secret(&reference).is_some();
        children.push(
            row()
                .key(format!("joined-group-{}", group.name))
                .w_full()
                .gap(8.0)
                .center_y()
                .child(
                    text(group.name.clone())
                        .key("joined-group-name")
                        .font(k.ty.ui_medium)
                        .color(k.c.text_base),
                )
                .child(
                    Badge::new(match group.kind {
                        GroupSecretKind::Password => t!("preferences.groups.kind.password"),
                        GroupSecretKind::Token => t!("preferences.groups.kind.token"),
                    })
                    .variant(BadgeVariant::Subtle)
                    .build(k)
                    .key("joined-group-kind"),
                )
                .child(
                    text(if stored {
                        t!("preferences.groups.secret.stored")
                    } else {
                        t!("preferences.groups.secret.missing")
                    })
                    .key("joined-group-secret")
                    .font(k.ty.caption())
                    .color(if stored {
                        k.c.text_faint
                    } else {
                        k.c.warning.fg
                    }),
                )
                .child(el().grow(1.0).a11y_hidden())
                .child(
                    Button::new(t!("services.remove"))
                        .variant(ButtonVariant::Ghost)
                        .control_size(ControlSize::Small)
                        .on_press(move |s: &mut State| s.remove_group(index))
                        .build(k)
                        .key("joined-group-remove"),
                ),
        );
    }
    let kind = SegmentedControl::new(
        &[
            t!("preferences.groups.kind.password"),
            t!("preferences.groups.kind.token"),
        ],
        Some(s.forms.group_kind),
    )
    .label(t!("preferences.groups.kind"))
    .width(Some(180.0))
    .on_pick(|s: &mut State, index: usize, _: &mut Tx| s.forms.group_kind = index)
    .build(k)
    .key("group-kind-control");
    children.push(
        row()
            .w_full()
            .gap(8.0)
            .center_y()
            .child(
                TextInput::new(&s.forms.group_name)
                    .label(t!("preferences.groups.name"))
                    .placeholder(t!("preferences.groups.name"))
                    .width(None)
                    .on_edit(|s: &mut State| &mut s.forms.group_name)
                    .build(k)
                    .key("group-name")
                    .grow(1.0),
            )
            .child(kind),
    );
    children.push(
        row()
            .w_full()
            .gap(8.0)
            .center_y()
            .child(
                TextInput::new(&s.forms.group_secret)
                    .label(t!("preferences.groups.secret"))
                    .placeholder(t!("preferences.groups.secret"))
                    .secure()
                    .width(None)
                    .on_edit(|s: &mut State| &mut s.forms.group_secret)
                    .build(k)
                    .key("group-secret")
                    .grow(1.0),
            )
            .child(
                Button::new(t!("preferences.groups.add"))
                    .variant(ButtonVariant::Neutral)
                    .on_press(|s: &mut State| {
                        s.add_group();
                    })
                    .build(k)
                    .key("group-add"),
            ),
    );
    if let Some(notice) = &s.notice {
        children.push(
            text(notice.clone())
                .key("groups-notice")
                .font(k.ty.caption())
                .color(k.c.danger.fg)
                .wrap()
                .w_full(),
        );
    }
    surface(children, k).key("preferences-groups")
}

fn services(s: &State, k: &Kit) -> El {
    let candidates = s.candidates();
    // The engine's status is the source: a row's phase, transport and bound port are whatever the
    // last snapshot said. Nothing here polls.
    let consumers = candidates.len() as u64;

    page(
        Tab::Services,
        vec![
            page_header(s, Tab::Services, t!("services.subtitle"), k),
            apply_bar(s, k),
            // Plural through the catalog: zh has one form, en has two.
            text(tn!("services.count", consumers))
                .font(k.ty.caption())
                .color(k.c.text_faint),
            section(t!("services.publish.title"), publish_body(s, k), k),
            section(t!("services.direct.title"), direct_body(s, k), k),
            section(t!("services.pair.title"), pair_body(s, k), k),
            section(
                t!("services.consume.title"),
                consume_body(s, candidates, k),
                k,
            ),
        ],
    )
}

/// Apply, what it will do, and whatever the engine or a form last refused or staged.
fn apply_bar(s: &State, k: &Kit) -> El {
    // Four different facts, never one: the document moved, a config was refused while the old one
    // kept running, the engine is coming up or going down, or nothing is running at all. Only a
    // `Running` phase with no refusal may claim "running the configuration shown here" — a failed
    // start, a runtime failure or a teardown is not that.
    let phase = s.engine.phase();
    let (note, note_tone) = if s.dirty {
        (t!("services.apply.dirty"), k.c.warning.icon)
    } else if s.engine.config_error().is_some() {
        if matches!(phase, Phase::Running { .. }) {
            (t!("services.apply.previous"), k.c.warning.icon)
        } else {
            (t!("services.apply.stopped"), k.c.text_muted)
        }
    } else if matches!(phase, Phase::Running { .. }) {
        (t!("services.apply.clean"), k.c.text_muted)
    } else if matches!(phase, Phase::Starting | Phase::Stopping) {
        (t!("services.apply.starting"), k.c.text_muted)
    } else {
        (t!("services.apply.stopped"), k.c.text_muted)
    };
    let mut body = vec![
        row()
            .key("services-apply-row")
            .w_full()
            .gap(12.0)
            .center_y()
            .child(
                Button::new(if s.engine.is_running() {
                    t!("services.apply.button.running")
                } else {
                    t!("services.apply.button")
                })
                .variant(ButtonVariant::Submit)
                .control_size(ControlSize::Regular)
                .on_press(|s: &mut State| s.apply_and_start())
                .build(k)
                .key("services-apply"),
            )
            .child(
                text(note)
                    .key("services-dirty")
                    .font(k.ty.caption())
                    .color(note_tone)
                    .wrap()
                    .grow(1.0),
            ),
    ];
    if let Some(message) = s.engine.config_error() {
        body.push(
            text(tf!("services.apply.error", "message" => message))
                .key("services-engine-error")
                .font(k.ty.caption())
                .color(tokens(k.dark).destructive)
                .wrap()
                .w_full(),
        );
    }
    if let Some(message) = s.engine.config_warning() {
        body.push(
            text(tf!("services.apply.warning", "message" => message))
                .key("services-engine-warning")
                .font(k.ty.caption())
                .color(k.c.warning.icon)
                .wrap()
                .w_full(),
        );
    }
    if let Some(message) = s.notice.as_deref() {
        body.push(
            text(message.to_owned())
                .key("services-notice")
                .font(k.ty.caption())
                .color(tokens(k.dark).destructive)
                .wrap()
                .w_full(),
        );
    }
    surface(body, k).key("services-apply-bar")
}

/// The provider side: the local TCP services, static folders and SSH servers this device publishes.
fn publish_body(s: &State, k: &Kit) -> El {
    let mut body: Vec<El> = Vec::new();
    body.push(
        text(t!("services.publish.expose.title"))
            .key("publish-expose-title")
            .font(meshly_theme::SECTION_TITLE)
            .color(k.c.text_base),
    );
    if s.store.expose.is_empty() {
        body.push(muted(t!("services.publish.expose.empty"), k).key("publish-expose-empty"));
    }
    for (index, row) in s.store.expose.iter().enumerate() {
        body.push(expose_row(s, index, row, k));
    }
    body.push(expose_form(s, k).key("expose-form"));
    body.push(publish_divider("publish-divider-expose", k));
    body.push(
        text(t!("services.publish.static.title"))
            .key("publish-static-title")
            .font(meshly_theme::SECTION_TITLE)
            .color(k.c.text_base),
    );
    if s.store.statics.is_empty() {
        body.push(muted(t!("services.publish.static.empty"), k).key("publish-static-empty"));
    }
    for (index, row) in s.store.statics.iter().enumerate() {
        body.push(static_row(s, index, row, k));
    }
    body.push(static_form(s, k).key("static-form"));
    body.push(publish_divider("publish-divider-static", k));
    body.push(
        text(t!("services.publish.ssh.title"))
            .key("publish-ssh-title")
            .font(meshly_theme::SECTION_TITLE)
            .color(k.c.text_base),
    );
    if s.store.ssh.is_empty() {
        body.push(muted(t!("services.publish.ssh.empty"), k).key("publish-ssh-empty"));
    }
    for (index, row) in s.store.ssh.iter().enumerate() {
        body.push(ssh_row(s, index, row, k));
    }
    body.push(ssh_form(s, k).key("ssh-form"));
    surface(body, k).key("publish-body")
}

/// A hairline between the three published kinds, so the page reads as three blocks rather than one
/// long list.
fn publish_divider(key: &str, k: &Kit) -> El {
    el().key(key)
        .w_full()
        .h(1.0)
        .fill(k.c.border_muted)
        .a11y_hidden()
}

fn expose_row(s: &State, index: usize, service: &meshly_store::ExposeService, k: &Kit) -> El {
    let reference = secret_reference(SecretScope::Expose, "", &service.name);
    let mut lines = vec![
        text(service.local_addr.clone())
            .font(k.ty.mono)
            .color(k.c.text_muted)
            .w_full(),
        row()
            .w_full()
            .gap(8.0)
            .center_y()
            .child(
                Switch::new(service.enabled)
                    .label(t!("services.publish.expose.enabled"))
                    .on_toggle(move |s: &mut State| s.toggle_expose(index))
                    .build(k)
                    .key(format!("expose-{index}-enabled")),
            )
            .child(el().grow(1.0).a11y_hidden()),
    ];
    if service.enabled {
        lines.push(public_block(
            s,
            PublishRow {
                kind: PublishKind::Expose,
                index,
                name: &service.name,
                uuid: service.uuid.as_deref(),
                publish: State::publish_expose,
                unpublish: State::unpublish_expose,
            },
            k,
        ));
    } else {
        // A switched-off row keeps its secret and its uuid in the document but is not handed to
        // the engine, so a public block here would be a lie: it says why it is not publishing and
        // leaves the switch as the only control.
        lines.push(muted(t!("services.publish.expose.off"), k).key(format!("expose-{index}-off")));
    }
    let row = row_shell(
        format!("expose-row-{index}"),
        service.name.clone(),
        lines,
        secret_controls(s, &reference, &format!("expose-{index}"), k),
        share_actions(
            s,
            PublishKind::Expose,
            index,
            &service.name,
            service.enabled,
            k,
        ),
        move |s: &mut State| s.remove_expose(index),
        k,
    );
    with_share_panel(row, s, PublishKind::Expose, &service.name, k)
}

fn static_row(s: &State, index: usize, row: &meshly_store::StaticFolder, k: &Kit) -> El {
    let reference = secret_reference(SecretScope::Static, "", &row.name);
    let shell = row_shell(
        format!("static-row-{index}"),
        row.name.clone(),
        vec![
            text(row.root_dir.clone())
                .font(k.ty.mono)
                .color(k.c.text_muted)
                .truncate_middle()
                .w_full(),
            text(if row.allow_directory_listing {
                t!("services.publish.static.listing.on")
            } else {
                t!("services.publish.static.listing.off")
            })
            .font(k.ty.caption())
            .color(k.c.text_faint),
            public_block(
                s,
                PublishRow {
                    kind: PublishKind::Static,
                    index,
                    name: &row.name,
                    uuid: row.uuid.as_deref(),
                    publish: State::publish_static,
                    unpublish: State::unpublish_static,
                },
                k,
            ),
        ],
        secret_controls(s, &reference, &format!("static-{index}"), k),
        share_actions(s, PublishKind::Static, index, &row.name, true, k),
        move |s: &mut State| s.remove_static(index),
        k,
    );
    with_share_panel(shell, s, PublishKind::Static, &row.name, k)
}

/// The uuid of a row with its characters hidden: the shape of the identifier, and nothing a
/// reader (or a screenshot of this window) could type into a browser.
fn masked_uuid(uuid: &str) -> String {
    uuid.chars()
        .map(|c| if c == '-' { '-' } else { '\u{2022}' })
        .collect()
}

/// Which published table a public block belongs to.
///
/// The three published kinds share one capability matrix (`AGENTS.md`), so a local TCP service and a
/// static folder draw the *same* block — one widget tree, told apart only by the two handlers the
/// caller hands it and by the a11y key prefix.
struct PublishRow<'a> {
    /// The table the row lives in: its a11y key prefix, and which kind the panel names.
    kind: PublishKind,
    /// The row's index in that table; both handlers take one.
    index: usize,
    /// The name the reveal state is keyed by — unique across the three kinds.
    name: &'a str,
    /// The public identifier, when the row has one.
    uuid: Option<&'a str>,
    /// What "Publish publicly" does for this table.
    publish: fn(&mut State, usize),
    /// What "Stop publishing" does for it.
    unpublish: fn(&mut State, usize),
}

/// One published row's public-publishing block: the identifier, its reveal and copy controls, what
/// the engine says about the endpoint, and the two buttons that change it.
///
/// Masked by default. The uuid is not a credential (it is in the document, not the keychain), but it
/// *is* the address a stranger can reach, so the shell shows it the way it shows a secret and never
/// on its own.
fn public_block(s: &State, published: PublishRow<'_>, k: &Kit) -> El {
    let PublishRow {
        kind,
        index,
        name,
        uuid,
        publish,
        unpublish,
    } = published;
    let title = kind.prefix();
    let key = |suffix: &str| format!("{title}-{index}-{suffix}");
    let shell = |mut children: Vec<El>| {
        // Publishing or un-publishing only takes effect on the next Apply & Start. For a public
        // endpoint that gap is the misleading one — it stays live (or stays dark) while the row
        // already says otherwise — so the block repeats what the apply bar says, right where the
        // button was pressed.
        if s.dirty {
            children.push(
                text(t!("services.apply.dirty"))
                    .key(key("public-dirty"))
                    .font(k.ty.caption())
                    .color(k.c.text_muted)
                    .wrap()
                    .w_full(),
            );
        }
        col()
            .key(key("public"))
            .w_full()
            .gap(6.0)
            .padding(8.0)
            .fill(k.c.bg_deep)
            .radius(k.radius.sm)
            .items_start()
            .children(children)
    };

    let Some(uuid) = uuid else {
        return shell(vec![
            row()
                .w_full()
                .gap(8.0)
                .center_y()
                .child(
                    text(t!("services.public.group_only"))
                        .key(key("public-group-only"))
                        .font(k.ty.caption())
                        .color(k.c.text_muted)
                        .grow(1.0),
                )
                .child(
                    Button::new(t!("services.public.publish"))
                        .variant(ButtonVariant::Neutral)
                        .control_size(ControlSize::Small)
                        .on_press(move |s: &mut State| publish(s, index))
                        .build(k)
                        .key(key("publish")),
                ),
        ]);
    };

    let revealed = s.uuid_revealed(name);
    let shown = if revealed {
        uuid.to_owned()
    } else {
        masked_uuid(uuid)
    };
    let copy_uuid = uuid.to_owned();
    let reveal_name = name.to_owned();
    let mut children = vec![
        row()
            .w_full()
            .gap(8.0)
            .center_y()
            .child(
                text(t!("services.public.title"))
                    .font(k.ty.caption())
                    .color(k.c.text_muted),
            )
            .child(
                text(shown)
                    .key(key("uuid"))
                    .font(k.ty.mono)
                    .color(k.c.text_base)
                    .truncate_middle()
                    .grow(1.0),
            )
            .child(
                Button::new(if revealed {
                    t!("services.public.hide")
                } else {
                    t!("services.public.reveal")
                })
                .variant(ButtonVariant::Ghost)
                .control_size(ControlSize::Small)
                .icon(if revealed { &icons::EYE_OFF } else { &icons::EYE })
                .on_press(move |s: &mut State| s.toggle_uuid_visibility(&reveal_name))
                .build(k)
                .key(key("reveal")),
            )
            .child(
                Button::new(t!("services.public.copy"))
                    .variant(ButtonVariant::Neutral)
                    .control_size(ControlSize::Small)
                    .on_press_tx(move |_: &mut State, tx: &mut Tx| tx.copy(copy_uuid.clone()))
                    .build(k)
                    .key(key("uuid-copy")),
            )
            .child(
                Button::new(t!("services.public.unpublish"))
                    .variant(ButtonVariant::Ghost)
                    .control_size(ControlSize::Small)
                    .on_press(move |s: &mut State| unpublish(s, index))
                    .build(k)
                    .key(key("unpublish")),
            ),
    ];
    // What the engine says about this endpoint. No entry yet means the row has not reached a
    // server this run (the row is one Apply & Start away), so the block says nothing extra.
    if let Some(publisher) = s.engine.status().publishers.get(name) {
        children.push(match publisher.phase {
            meshly_engine::PublisherPhase::Pending => text(t!("services.public.pending"))
                .key(key("public-state"))
                .font(k.ty.caption())
                .color(k.c.text_muted),
            meshly_engine::PublisherPhase::Published => {
                let url = publisher.public_url.clone().unwrap_or_default();
                let copy_url = url.clone();
                let mut line = row().w_full().gap(8.0).center_y().child(
                    text(t!("services.public.published"))
                        .key(key("public-state"))
                        .font(k.ty.caption())
                        .color(tokens(k.dark).success),
                );
                if !url.is_empty() {
                    line = line
                        .child(
                            text(url.clone())
                                .key(key("public-url"))
                                .font(k.ty.mono)
                                .color(k.c.text_base)
                                .truncate_middle()
                                .grow(1.0),
                        )
                        .child(
                            Button::new(t!("services.public.copy_url"))
                                .variant(ButtonVariant::Neutral)
                                .control_size(ControlSize::Small)
                                .on_press_tx(move |_: &mut State, tx: &mut Tx| {
                                    tx.copy(copy_url.clone())
                                })
                                .build(k)
                                .key(key("public-url-copy")),
                        );
                    // Only a web address is offered to the system browser: a server that answered
                    // with something else gets a URL a user can copy, and nothing else.
                    if is_web_url(&url) {
                        line = line.child(open_url_button(
                            t!("services.public.open_url"),
                            key("public-url-open"),
                            url,
                            k,
                        ));
                    }
                }
                line
            }
            meshly_engine::PublisherPhase::Failed => text(tf!(
                "services.public.failed",
                "message" => publisher.last_error.clone().unwrap_or_default()
            ))
            .key(key("public-state"))
            .font(k.ty.caption())
            .color(tokens(k.dark).destructive)
            .wrap()
            .w_full(),
        });
    }
    shell(children)
}

fn ssh_row(s: &State, index: usize, server: &meshly_store::SshServer, k: &Kit) -> El {
    let reference = secret_reference(SecretScope::Ssh, "", &server.name);
    let mut lines = vec![
        text(server.local_addr.clone())
            .font(k.ty.mono)
            .color(k.c.text_muted)
            .w_full(),
    ];
    if let Some(user) = server.user.as_deref() {
        lines.push(muted(
            &tf!("services.publish.ssh.user.value", "user" => user),
            k,
        ));
    }
    if let Some(keepalive) = server.keepalive_secs {
        lines.push(muted(
            &tf!("services.publish.ssh.keepalive.value", "seconds" => keepalive),
            k,
        ));
    }
    // The same switch `expose_row` draws: the three published kinds share one capability matrix,
    // and `State::services()` already skips a disabled SSH row — without a toggle here that path
    // was unreachable from the shell.
    lines.push(
        row()
            .w_full()
            .gap(8.0)
            .center_y()
            .child(
                Switch::new(server.enabled)
                    .label(t!("services.publish.ssh.enabled"))
                    .on_toggle(move |s: &mut State| s.toggle_ssh(index))
                    .build(k)
                    .key(format!("ssh-{index}-enabled")),
            )
            .child(el().grow(1.0).a11y_hidden()),
    );
    if !server.enabled {
        // A switched-off row keeps its row and its secret but is not handed to the engine, so a
        // Share button would offer a code for a service the server does not know.
        lines.push(
            muted(t!("services.publish.ssh.disabled"), k).key(format!("ssh-{index}-disabled")),
        );
    }
    let shell = row_shell(
        format!("ssh-row-{index}"),
        server.name.clone(),
        lines,
        secret_controls(s, &reference, &format!("ssh-{index}"), k),
        share_actions(s, PublishKind::Ssh, index, &server.name, server.enabled, k),
        move |s: &mut State| s.remove_ssh(index),
        k,
    );
    with_share_panel(shell, s, PublishKind::Ssh, &server.name, k)
}

fn expose_form(s: &State, k: &Kit) -> El {
    row()
        .w_full()
        .gap(8.0)
        .center_y()
        .child(
            TextInput::new(&s.forms.expose_name)
                .label(t!("services.publish.expose.name"))
                .placeholder(t!("services.publish.expose.name"))
                .width(Some(180.0))
                .on_edit(|s: &mut State| &mut s.forms.expose_name)
                .build(k)
                .key("expose-name"),
        )
        .child(
            TextInput::new(&s.forms.expose_addr)
                .label(t!("services.publish.expose.addr"))
                .placeholder(t!("services.publish.expose.addr"))
                .width(None)
                .on_edit(|s: &mut State| &mut s.forms.expose_addr)
                .build(k)
                .key("expose-addr")
                .grow(1.0),
        )
        .child(
            Button::new(t!("services.publish.expose.add"))
                .variant(ButtonVariant::Neutral)
                .on_press(|s: &mut State| {
                    s.add_expose();
                })
                .build(k)
                .key("expose-add"),
        )
}

fn static_form(s: &State, k: &Kit) -> El {
    col()
        .w_full()
        .gap(8.0)
        .items_start()
        .child(
            row()
                .w_full()
                .gap(8.0)
                .center_y()
                .child(
                    TextInput::new(&s.forms.static_name)
                        .label(t!("services.publish.static.name"))
                        .placeholder(t!("services.publish.static.name"))
                        .width(Some(180.0))
                        .on_edit(|s: &mut State| &mut s.forms.static_name)
                        .build(k)
                        .key("static-name"),
                )
                .child(
                    TextInput::new(&s.forms.static_dir)
                        .label(t!("services.publish.static.dir"))
                        .placeholder(t!("services.publish.static.dir"))
                        .width(None)
                        .on_edit(|s: &mut State| &mut s.forms.static_dir)
                        .build(k)
                        .key("static-dir")
                        .grow(1.0),
                )
                .child(
                    Button::new(t!("services.publish.static.browse"))
                        .variant(ButtonVariant::Neutral)
                        .on_press_tx(|_: &mut State, tx: &mut Tx| {
                            // The dialog opens after this frame and answers on a later one; no
                            // directory walk ever happens on the frame thread.
                            tx.open_folder(
                                FileDialogOptions {
                                    title: t!("services.publish.static.browse").to_owned(),
                                    ..FileDialogOptions::default()
                                },
                                |s: &mut State, answer, _| {
                                    if let Ok(Some(path)) = answer {
                                        s.forms.static_dir.text = path.display().to_string();
                                    }
                                },
                            );
                        })
                        .build(k)
                        .key("static-browse"),
                ),
        )
        .child(
            row()
                .w_full()
                .gap(12.0)
                .center_y()
                .child(
                    Switch::new(s.forms.static_listing)
                        .label(t!("services.publish.static.listing"))
                        .on_toggle(|s: &mut State| s.forms.static_listing = !s.forms.static_listing)
                        .build(k)
                        .key("static-listing"),
                )
                .child(el().grow(1.0).a11y_hidden())
                .child(
                    Button::new(t!("services.publish.static.add"))
                        .variant(ButtonVariant::Neutral)
                        .on_press(|s: &mut State| {
                            s.add_static();
                        })
                        .build(k)
                        .key("static-add"),
                ),
        )
}

fn ssh_form(s: &State, k: &Kit) -> El {
    col()
        .w_full()
        .gap(8.0)
        .items_start()
        .child(
            row()
                .w_full()
                .gap(8.0)
                .center_y()
                .child(
                    TextInput::new(&s.forms.ssh_name)
                        .label(t!("services.publish.ssh.name"))
                        .placeholder(t!("services.publish.ssh.name"))
                        .width(Some(140.0))
                        .on_edit(|s: &mut State| &mut s.forms.ssh_name)
                        .build(k)
                        .key("ssh-name"),
                )
                .child(
                    TextInput::new(&s.forms.ssh_addr)
                        .label(t!("services.publish.ssh.addr"))
                        .placeholder(t!("services.publish.ssh.addr"))
                        .width(Some(160.0))
                        .on_edit(|s: &mut State| &mut s.forms.ssh_addr)
                        .build(k)
                        .key("ssh-addr"),
                )
                .child(
                    TextInput::new(&s.forms.ssh_user)
                        .label(t!("services.publish.ssh.user"))
                        .placeholder(t!("services.publish.ssh.user"))
                        .width(Some(140.0))
                        .on_edit(|s: &mut State| &mut s.forms.ssh_user)
                        .build(k)
                        .key("ssh-user"),
                )
                .child(
                    TextInput::new(&s.forms.ssh_keepalive)
                        .label(t!("services.publish.ssh.keepalive"))
                        .placeholder(t!("services.publish.ssh.keepalive"))
                        .width(Some(150.0))
                        .on_edit(|s: &mut State| &mut s.forms.ssh_keepalive)
                        .build(k)
                        .key("ssh-keepalive"),
                ),
        )
        .child(
            row()
                .w_full()
                .center_y()
                .child(el().grow(1.0).a11y_hidden())
                .child(
                    Button::new(t!("services.publish.ssh.add"))
                        .variant(ButtonVariant::Neutral)
                        .on_press(|s: &mut State| {
                            s.add_ssh();
                        })
                        .build(k)
                        .key("ssh-add"),
                ),
        )
}

/// The direct connections this device keeps entirely on this machine.
fn direct_body(s: &State, k: &Kit) -> El {
    let mut body: Vec<El> = Vec::new();
    if s.store.direct.is_empty() {
        body.push(muted(t!("services.direct.empty.body"), k).key("direct-empty"));
    }
    for (index, row) in s.store.direct.iter().enumerate() {
        let reference = secret_reference(SecretScope::Consume, &row.id, &row.service);
        let mut lines = vec![
            text(row.target_node_id.clone())
                .font(k.ty.mono)
                .color(k.c.text_muted)
                .truncate_middle()
                .w_full(),
            muted(
                &tf!(
                    "services.direct.summary",
                    "kind" => kind_label(row.kind),
                    "bind" => row.local_bind.clone()
                ),
                k,
            ),
        ];
        if let Some(user) = row.user.as_deref() {
            lines.push(muted(
                &tf!("services.publish.ssh.user.value", "user" => user),
                k,
            ));
        }
        body.push(row_shell(
            format!("direct-row-{index}"),
            row.service.clone(),
            lines,
            secret_controls(s, &reference, &format!("direct-{index}"), k),
            Vec::new(),
            move |s: &mut State| s.remove_direct(index),
            k,
        ));
    }
    body.push(direct_form(s, k).key("direct-form"));
    surface(body, k).key("direct-body")
}

fn direct_form(s: &State, k: &Kit) -> El {
    col()
        .w_full()
        .gap(8.0)
        .items_start()
        .child(
            row()
                .w_full()
                .gap(8.0)
                .center_y()
                .child(
                    TextInput::new(&s.forms.direct_node)
                        .label(t!("services.direct.node"))
                        .placeholder(t!("services.direct.node"))
                        .width(None)
                        .on_edit(|s: &mut State| &mut s.forms.direct_node)
                        .build(k)
                        .key("direct-node")
                        .grow(1.0),
                )
                .child(
                    TextInput::new(&s.forms.direct_service)
                        .label(t!("services.direct.service"))
                        .placeholder(t!("services.direct.service"))
                        .width(Some(140.0))
                        .on_edit(|s: &mut State| &mut s.forms.direct_service)
                        .build(k)
                        .key("direct-service"),
                ),
        )
        .child(
            row()
                .w_full()
                .gap(8.0)
                .center_y()
                .child(
                    SegmentedControl::new(
                        &[
                            t!("services.kind.tcp"),
                            t!("services.kind.static"),
                            t!("services.kind.ssh"),
                        ],
                        Some(s.forms.direct_kind),
                    )
                    .label(t!("services.direct.kind"))
                    .on_pick(|s: &mut State, index: usize, _: &mut Tx| s.forms.direct_kind = index)
                    .build(k)
                    .key("direct-kind"),
                )
                .child(
                    TextInput::new(&s.forms.direct_bind)
                        .label(t!("services.direct.bind"))
                        .placeholder(t!("services.direct.bind"))
                        .width(Some(160.0))
                        .on_edit(|s: &mut State| &mut s.forms.direct_bind)
                        .build(k)
                        .key("direct-bind"),
                )
                .child(
                    TextInput::new(&s.forms.direct_user)
                        .label(t!("services.direct.user"))
                        .placeholder(t!("services.direct.user"))
                        .width(Some(140.0))
                        .on_edit(|s: &mut State| &mut s.forms.direct_user)
                        .build(k)
                        .key("direct-user"),
                ),
        )
        .child(
            row()
                .w_full()
                .center_y()
                .child(el().grow(1.0).a11y_hidden())
                .child(
                    Button::new(t!("services.direct.add"))
                        .variant(ButtonVariant::Neutral)
                        .on_press(|s: &mut State| {
                            s.add_direct();
                        })
                        .build(k)
                        .key("direct-add"),
                ),
        )
}

/// The consumer's no-account path in: a pairing code, pasted, picked, dropped or copied as a picture.
///
/// Nothing slow happens here. The field holds text; the buttons hand the engine thread either bytes
/// (clipboard) or a path (picker, drop), and the codec — the same one `meshly-core-client pair
/// decode` runs — decides there. The card's own answer arrives through `poll`, so a QR photograph
/// costs a few milliseconds of the engine thread and no frame at all.
fn pair_body(s: &State, k: &Kit) -> El {
    let mut body = vec![
        text(t!("services.pair.body"))
            .key("pair-body")
            .font(k.ty.caption())
            .color(k.c.text_muted)
            .wrap()
            .w_full(),
        row()
            .w_full()
            .gap(8.0)
            .center_y()
            .child(
                TextInput::new(&s.forms.pair_payload)
                    .label(t!("services.pair.payload"))
                    .placeholder(t!("services.pair.payload"))
                    .width(None)
                    .on_edit(|s: &mut State| &mut s.forms.pair_payload)
                    .build(k)
                    .key("pair-payload")
                    .grow(1.0),
            )
            .child(
                Button::new(t!("services.pair.import"))
                    .variant(ButtonVariant::Submit)
                    .control_size(ControlSize::Regular)
                    .on_press(|s: &mut State| s.import_pair_text())
                    .build(k)
                    .key("pair-import"),
            ),
        row()
            .w_full()
            .gap(8.0)
            .center_y()
            .child(
                Button::new(t!("services.pair.choose"))
                    .variant(ButtonVariant::Neutral)
                    .on_press_tx(|_: &mut State, tx: &mut Tx| {
                        // The picker answers on a later frame, with a path: the engine reads it.
                        tx.open_file(
                            FileDialogOptions {
                                title: t!("services.pair.choose").to_owned(),
                                filters: vec![(
                                    t!("services.pair.filter").to_owned(),
                                    vec!["png".to_owned(), "jpg".to_owned(), "jpeg".to_owned()],
                                )],
                                ..FileDialogOptions::default()
                            },
                            |s: &mut State, answer, _| {
                                if let Ok(Some(path)) = answer {
                                    s.import_pair_image(PairImage::Path(path));
                                }
                            },
                        );
                    })
                    .build(k)
                    .key("pair-choose"),
            )
            .child(
                Button::new(t!("services.pair.paste"))
                    .variant(ButtonVariant::Neutral)
                    .on_press_tx(|_: &mut State, tx: &mut Tx| {
                        tx.read_clipboard(|s: &mut State, content, _| {
                            // A picture is the code as a screenshot; text is the code itself; a file
                            // copied from Finder is a path. Whichever it is, the engine decodes it.
                            if let Some(image) = content.image() {
                                s.import_pair_image(PairImage::Bytes(image.png().to_vec()));
                            } else if let Some(path) = content.files().first() {
                                s.import_pair_image(PairImage::Path(path.clone()));
                            } else {
                                s.import_pair_payload(content.text().trim().to_owned());
                            }
                        });
                    })
                    .build(k)
                    .key("pair-paste"),
            ),
        text(t!("services.pair.drop"))
            .key("pair-drop")
            .font(k.ty.caption())
            .color(k.c.text_faint)
            .wrap()
            .w_full(),
    ];
    if let Some(status) = pair_status(s, k) {
        body.push(status);
    }
    surface(body, k)
        .key("pair-card")
        // A dropped picture and a dragged payload both land on the card. The extension list is what
        // tells the OS's drag a picture is wanted; the codec still has the last word.
        .accepts_extensions(&["png", "jpg", "jpeg"])
        .on_drop_files(|s: &mut State, files, _| {
            if let Some(path) = files.first() {
                s.import_pair_image(PairImage::Path(path.clone()));
            }
        })
        .on_drop_text(|s: &mut State, text, _| s.import_pair_payload(text.trim().to_owned()))
}

/// What the import card last said, in the card rather than at the top of the page: a report is
/// about this one action, and an import that refreshed a row says more than "ok".
fn pair_status(s: &State, k: &Kit) -> Option<El> {
    let line = |body: String, key: &str, color: Color| {
        text(body)
            .key(key)
            .font(k.ty.caption())
            .color(color)
            .wrap()
            .w_full()
    };
    let faint = k.c.text_muted;
    match &s.pair {
        PairState::Quiet => None,
        PairState::Reading => Some(line(
            t!("services.pair.reading").to_owned(),
            "pair-reading",
            faint,
        )),
        PairState::Empty => Some(line(
            t!("services.pair.empty").to_owned(),
            "pair-empty",
            faint,
        )),
        PairState::Failed(reason) => Some(line(
            tf!("services.pair.failed", "reason" => reason.clone()),
            "pair-failed",
            tokens(k.dark).destructive,
        )),
        PairState::Added(edit) => {
            // The first line says what the code configured; the rest explain what the user cannot
            // see for themselves (an adopted server, a refused switch, a dsh host).
            let first = match (edit.kind, edit.refreshed) {
                (ImportKind::Server, _) => tf!(
                    "services.pair.server_added",
                    "name" => edit.name.clone()
                ),
                (ImportKind::Group, _) => tf!(
                    "services.pair.group_added",
                    "group" => edit.name.clone()
                ),
                (ImportKind::Service, true) => tf!(
                    "services.pair.refreshed",
                    "service" => edit.name.clone()
                ),
                (ImportKind::Service, false) => tf!(
                    "services.pair.added",
                    "service" => edit.name.clone()
                ),
            };
            let mut lines = vec![line(
                first,
                if edit.conflict {
                    "pair-conflict"
                } else {
                    "pair-added"
                },
                if edit.conflict {
                    tokens(k.dark).destructive
                } else {
                    tokens(k.dark).success
                },
            )];
            if edit.conflict {
                // A refused switch is a question, not a failure: the code is held and the button
                // below is what applies it.
                let (current, incoming) = match s.pending_import.as_ref() {
                    Some(invite) => (
                        s.server_origin(),
                        invite_server_label(invite),
                    ),
                    None => (s.server_origin(), edit.name.clone()),
                };
                lines.push(line(
                    tf!(
                        "services.pair.conflict.body",
                        "current" => current,
                        "incoming" => incoming
                    ),
                    "pair-conflict-body",
                    faint,
                ));
                if s.pending_import.is_some() {
                    lines.push(
                        row()
                            .key("pair-conflict-actions")
                            .w_full()
                            .gap(8.0)
                            .center_y()
                            .child(
                                Button::new(t!("services.pair.conflict.switch"))
                                    .variant(ButtonVariant::Submit)
                                    .control_size(ControlSize::Small)
                                    .on_press(|s: &mut State| {
                                        s.switch_to_pending_server();
                                    })
                                    .build(k)
                                    .key("pair-conflict-switch"),
                            )
                            .child(
                                Button::new(t!("services.pair.conflict.dismiss"))
                                    .variant(ButtonVariant::Ghost)
                                    .control_size(ControlSize::Small)
                                    .on_press(|s: &mut State| s.dismiss_pending_import())
                                    .build(k)
                                    .key("pair-conflict-dismiss"),
                            ),
                    );
                }
            } else if edit.adopted {
                lines.push(line(
                    t!("services.pair.adopted").to_owned(),
                    "pair-adopted",
                    faint,
                ));
            }
            if edit.dsh {
                lines.push(line(t!("services.pair.dsh").to_owned(), "pair-dsh", faint));
            }
            Some(col().key("pair-report").w_full().gap(2.0).children(lines))
        }
    }
}

/// What a held invite names, for the conflict sentence: its label, else its address.
fn invite_server_label(invite: &ImportedInvite) -> String {
    let server = match invite {
        ImportedInvite::Server(server) => server,
        ImportedInvite::Group(row) => &row.server,
        ImportedInvite::Service(row) => &row.server,
    };
    server
        .label
        .clone()
        .or_else(|| server.url.clone())
        .unwrap_or_else(|| short_node(&server.node_id))
}

/// The TOFU warning, drawn at the top of Overview and Preferences.
///
/// A mismatch stops the engine, so this is the only place the user can act on it: both fingerprints
/// in full (the whole question is "which 64 hex characters"), and one explicit button. "Not now"
/// hides the card without changing anything — the next start reports it again.
fn tofu_card(s: &State, k: &Kit) -> Option<El> {
    let warning = s.tofu.as_ref()?;
    let mut body = vec![
        row()
            .w_full()
            .center_y()
            .gap(8.0)
            .child(icon(&icons::KEY, 15.0).color(tokens(k.dark).destructive))
            .child(
                text(t!("tofu.title"))
                    .font(meshly_theme::SECTION_TITLE)
                    .color(k.c.text_base),
            ),
        text(tf!("tofu.body", "url" => warning.url.clone()))
            .key("tofu-body")
            .font(k.ty.caption())
            .color(k.c.text_muted)
            .wrap()
            .w_full(),
        col()
            .key("tofu-fingerprints")
            .w_full()
            .gap(2.0)
            .child(
                text(format!(
                    "{}: {}",
                    t!("tofu.cached"),
                    warning.cached
                ))
                .key("tofu-cached")
                .font(k.ty.mono)
                .color(k.c.text_base),
            )
            .child(
                text(format!(
                    "{}: {}",
                    t!("tofu.candidate"),
                    warning.candidate
                ))
                .key("tofu-candidate")
                .font(k.ty.mono)
                .color(k.c.text_base),
            ),
        row()
            .w_full()
            .gap(8.0)
            .center_y()
            .child(
                Button::new(t!("tofu.trust"))
                    .variant(ButtonVariant::Submit)
                    .control_size(ControlSize::Small)
                    .on_press(|s: &mut State| s.trust_server())
                    .build(k)
                    .key("tofu-trust"),
            )
            .child(
                Button::new(t!("tofu.dismiss"))
                    .variant(ButtonVariant::Ghost)
                    .control_size(ControlSize::Small)
                    .on_press(|s: &mut State| s.dismiss_tofu_warning())
                    .build(k)
                    .key("tofu-dismiss"),
            ),
    ];
    if let Some(message) = s.engine.trust_error() {
        body.push(
            text(tf!("tofu.refused", "reason" => message.to_owned()))
                .key("tofu-refused")
                .font(k.ty.caption())
                .color(tokens(k.dark).destructive)
                .wrap()
                .w_full(),
        );
    }
    Some(surface(body, k).key("tofu-card"))
}

/// The merged consume list: one row per service key, its switch, and the live status the engine
/// last reported for that service name.
fn consume_body(s: &State, candidates: Vec<Candidate>, k: &Kit) -> El {
    if candidates.is_empty() {
        return empty_state(
            &icons::DEVICES,
            t!("services.consume.empty.title"),
            t!("services.consume.empty.body"),
            k,
        );
    }
    let mut body: Vec<El> = Vec::new();
    for (index, row) in candidates.iter().enumerate() {
        body.push(consume_row(s, index, row, k));
    }
    surface(body, k).key("consume-body")
}

fn consume_row(s: &State, index: usize, candidate: &Candidate, k: &Kit) -> El {
    let status = s.engine.status().consumers.get(&candidate.service);
    let enabled = s.is_enabled(&candidate.key);
    let key = candidate.key.clone();

    let phase = match status.map(|status| status.phase).unwrap_or_default() {
        ConsumerPhase::Idle => t!("services.status.phase.idle"),
        ConsumerPhase::Dialing => t!("services.status.phase.dialing"),
        ConsumerPhase::Live => t!("services.status.phase.live"),
        ConsumerPhase::Failed => t!("services.status.phase.failed"),
    };
    let transport = match status.and_then(|status| status.transport) {
        Some(Transport::Direct) => t!("services.status.transport.direct"),
        Some(Transport::Relay) => t!("services.status.transport.relay"),
        None => t!("services.status.transport.none"),
    };
    let port = match status.and_then(|status| status.local_port) {
        Some(port) => tf!("services.status.port", "port" => port),
        None => t!("services.status.port.none").to_owned(),
    };

    let mut header = row()
        .w_full()
        .gap(8.0)
        .center_y()
        .child(
            text(candidate.service.clone())
                .font(k.ty.ui_medium)
                .color(k.c.text_base),
        )
        .child(
            Badge::new(kind_label(candidate.kind))
                .variant(BadgeVariant::Subtle)
                .build(k),
        );
    if candidate.source == RowSource::Cloud {
        header = header.child(
            Badge::new(t!("services.consume.cloud"))
                .variant(BadgeVariant::Subtle)
                .build(k)
                .key(format!("consume-cloud-{index}")),
        );
    }
    let mut children = vec![
        header.child(el().grow(1.0).a11y_hidden()).child(
            Switch::new(enabled)
                .label(t!("services.consume.enabled"))
                .hide_label()
                .on_toggle(move |s: &mut State| {
                    let on = !s.is_enabled(&key);
                    s.set_enabled(&key, on);
                })
                .build(k)
                .key(format!("consume-switch-{index}")),
        ),
        runtime_line(index, phase, transport, port, status, k),
    ];
    if let Some(hint) = consumer_ssh_command(
        candidate.kind,
        &candidate.local_bind,
        status.and_then(|status| status.local_port),
        candidate.user.as_deref(),
    ) {
        children.push(
            text(hint)
                .key(format!("consume-hint-{index}"))
                .font(k.ty.mono)
                .color(k.c.text_faint),
        );
    }
    if let Some(error) = status.and_then(|status| status.last_error.as_deref()) {
        children.push(
            text(error.to_owned())
                .key(format!("consume-error-{index}"))
                .font(k.ty.caption())
                .color(tokens(k.dark).destructive)
                .wrap()
                .w_full(),
        );
    }
    // A row that is live has an address on this machine worth handing to something else. Nothing
    // before the engine reports a bound port is worth offering: the row would point at a port that
    // is not there.
    if status.is_some_and(|status| status.phase == ConsumerPhase::Live) {
        let live_port = status.and_then(|status| status.local_port);
        let mut actions = row().w_full().gap(8.0).center_y();
        let mut offered = false;
        if let Some(url) = consumer_open_url(candidate.kind, &candidate.local_bind, live_port) {
            actions = actions.child(open_url_button(
                t!("services.consume.open"),
                format!("consume-open-{index}"),
                url,
                k,
            ));
            offered = true;
        }
        if let Some(command) = consumer_ssh_command(
            candidate.kind,
            &candidate.local_bind,
            live_port,
            candidate.user.as_deref(),
        ) {
            actions = actions.child(
                Button::new(t!("services.consume.copy_ssh"))
                    .variant(ButtonVariant::Neutral)
                    .control_size(ControlSize::Small)
                    .on_press_tx(move |_: &mut State, tx: &mut Tx| {
                        // A host, a port and a login hint: not a credential, so an ordinary copy
                        // (no 30-second clipboard clear) is what a user expects.
                        tx.copy(command.clone())
                    })
                    .build(k)
                    .key(format!("consume-copy-ssh-{index}")),
            );
            offered = true;
        }
        if offered {
            children.push(actions);
        }
    }
    // A cloud row has no form of its own, so this is where its secret can be set and copied. A
    // typed row already shows the same control in its own section.
    if candidate.source == RowSource::Cloud {
        let reference = secret_reference(SecretScope::Consume, &candidate.id, &candidate.service);
        children.push(secret_controls(
            s,
            &reference,
            &format!("consume-{index}"),
            k,
        ));
    }
    col()
        .key(format!("consume-row-{index}"))
        .w_full()
        .gap(6.0)
        .padding(12.0)
        .fill(k.c.layer_02)
        .radius(k.radius.sm)
        .items_start()
        .children(children)
}

/// A consumer row's runtime line: phase, transport, bound port, and how many streams have crossed
/// it since the dial.
///
/// The stream count is the Tauri client's "N streams" — the engine's own `forwarded_streams`, which
/// is the only live traffic figure `meshly-core` publishes (it counts streams, not bytes).
fn runtime_line(
    index: usize,
    phase: &str,
    transport: &str,
    port: String,
    status: Option<&meshly_engine::ConsumerStatus>,
    k: &Kit,
) -> El {
    let mut line = row()
        .w_full()
        .gap(12.0)
        .center_y()
        .child(
            text(phase.to_owned())
                .key(format!("consume-phase-{index}"))
                .font(k.ty.caption())
                .color(k.c.text_muted),
        )
        .child(
            text(transport.to_owned())
                .key(format!("consume-transport-{index}"))
                .font(k.ty.caption())
                .color(k.c.text_muted),
        )
        .child(
            text(port)
                .key(format!("consume-port-{index}"))
                .font(k.ty.mono)
                .color(k.c.text_muted),
        );
    if let Some(streams) = status
        .map(|status| status.forwarded_streams)
        .filter(|count| *count > 0)
    {
        line = line.child(
            text(tn!("services.status.streams", streams))
                .key(format!("consume-streams-{index}"))
                .font(k.ty.caption())
                .color(k.c.text_faint),
        );
    }
    line
}

/// The ssh command the Tauri client showed for a forwarded SSH row once the engine reported the
/// port it actually bound.
fn kind_label(kind: ServiceKind) -> &'static str {
    match kind {
        ServiceKind::Tcp => t!("services.kind.tcp"),
        ServiceKind::Static => t!("services.kind.static"),
        ServiceKind::Ssh => t!("services.kind.ssh"),
    }
}

/// One row's shell: its name, its detail lines, its secret controls, its own actions and a Remove
/// button.
///
/// `actions` is what only some rows have — a published row's Share button — and it sits between the
/// spacer and Remove, so the destructive control stays last and in the same place on every row.
fn row_shell(
    key: String,
    name: String,
    lines: Vec<El>,
    controls: El,
    actions: Vec<El>,
    remove: impl Fn(&mut State) + 'static,
    k: &Kit,
) -> El {
    let mut header = row()
        .w_full()
        .gap(8.0)
        .center_y()
        .child(text(name).font(k.ty.ui_medium).color(k.c.text_base))
        .child(el().grow(1.0).a11y_hidden())
        .children(actions);
    header = header.child(
        Button::new(t!("services.remove"))
            .variant(ButtonVariant::Ghost)
            .control_size(ControlSize::Small)
            .on_press(remove)
            .build(k),
    );
    let mut children = vec![header];
    children.extend(lines);
    children.push(controls);
    col()
        .key(key)
        .w_full()
        .gap(6.0)
        .padding(12.0)
        .fill(k.c.layer_02)
        .radius(k.radius.sm)
        .items_start()
        .children(children)
}

/// The secret line: the value (or "none yet"), a generate/regenerate button, and the copy button
/// that is not optional — it is how a user hands the secret to another device.
fn secret_controls(s: &State, reference: &str, key: &str, k: &Kit) -> El {
    let known = s.secret(reference).map(str::to_owned);
    let owned = reference.to_owned();
    let copy_reference = reference.to_owned();
    let generate_key = format!("{key}-secret");
    let copy_key = format!("{key}-copy");
    let value_key = format!("{key}-value");

    row()
        .w_full()
        .gap(8.0)
        .center_y()
        .child(
            text(match known.as_deref() {
                Some(secret) => secret.to_owned(),
                None => t!("services.secret.none").to_owned(),
            })
            .key(value_key)
            .font(k.ty.mono)
            .color(if known.is_some() {
                k.c.text_base
            } else {
                k.c.text_faint
            })
            .truncate_middle()
            .grow(1.0),
        )
        .child(
            Button::new(if known.is_some() {
                t!("services.secret.regenerate")
            } else {
                t!("services.secret.generate")
            })
            .variant(ButtonVariant::Neutral)
            .control_size(ControlSize::Small)
            .on_press(move |s: &mut State| s.generate_secret(&owned))
            .build(k)
            .key(generate_key),
        )
        .child(
            Button::new(t!("services.secret.copy"))
                .variant(ButtonVariant::Neutral)
                .control_size(ControlSize::Small)
                .disabled(known.is_none())
                .on_press_tx(move |s: &mut State, tx: &mut Tx| {
                    if let Some(secret) = s.secret(&copy_reference) {
                        let _ = tx.copy_secret(secret.to_owned(), SECRET_CLIPBOARD_TTL);
                    }
                })
                .build(k)
                .key(copy_key),
        )
}

/// A published row's Share button: what opens (and closes) the panel right below it.
fn share_actions(
    s: &State,
    kind: PublishKind,
    index: usize,
    name: &str,
    enabled: bool,
    k: &Kit,
) -> Vec<El> {
    // A row that is not published has nothing to share: a code for it would name a service the
    // server does not know. Its switch is the only control it needs.
    if !enabled {
        return Vec::new();
    }
    let open = s
        .share
        .as_ref()
        .is_some_and(|panel| panel.kind == kind && panel.service == name);
    let service = name.to_owned();
    vec![
        Button::new(if open {
            t!("services.share.hide")
        } else {
            t!("services.share.button")
        })
        .variant(ButtonVariant::Neutral)
        .control_size(ControlSize::Small)
        .icon(&icons::SHARE)
        .on_press(move |s: &mut State| {
            if open {
                s.close_share();
            } else {
                s.open_share(kind, &service);
            }
        })
        .build(k)
        .key(format!("{}-{index}-share", kind.prefix())),
    ]
}

/// The row, plus its share panel when the panel is open for it. The panel belongs to the row: a
/// code names one service, and the row is where the user is looking.
fn with_share_panel(row: El, s: &State, kind: PublishKind, name: &str, k: &Kit) -> El {
    let Some(panel) = s
        .share
        .as_ref()
        .filter(|panel| panel.kind == kind && panel.service == name)
    else {
        return row;
    };
    col()
        .w_full()
        .gap(8.0)
        .child(row)
        .child(share_panel(panel, k))
}

/// One published service's share card: the code's QR, the credential it carries, and the ways to
/// take it to another device (clipboard, CLI line, PNG).
///
/// Every way out of this card is a credential: the code is a way into the service, and the caption
/// says so. Nothing here is drawn from a literal — the copy and save controls go through `Tx`
/// (30-second clipboard clear for text), and the PNG write runs off the frame thread.
fn share_panel(panel: &SharePanel, k: &Kit) -> El {
    let mut body = vec![
        text(tf!(
            "services.share.title",
            "service" => panel.service.clone()
        ))
        .font(meshly_theme::SECTION_TITLE)
        .color(k.c.text_base),
    ];

    if let Some(reason) = &panel.unavailable {
        body.push(
            text(match reason {
                ShareUnavailable::MissingServer => t!("services.share.missing_server").to_owned(),
                ShareUnavailable::MissingGroup => t!("services.share.missing_group").to_owned(),
                ShareUnavailable::Error(message) => {
                    tf!("services.share.error", "message" => message.clone())
                }
            })
            .key("share-unavailable")
            .font(k.ty.caption())
            .color(k.c.text_muted)
            .wrap()
            .w_full(),
        );
        body.push(share_close(k));
        return surface(body, k).key("share-panel");
    }

    let Some(ready) = &panel.ready else {
        return surface(body, k).key("share-panel");
    };

    // Which group's credential the code carries. One group needs no control, only a sentence: the
    // user should still know what is inside the code.
    if panel.groups.len() > 1 {
        let labels: Vec<&str> = panel.groups.iter().map(String::as_str).collect();
        body.push(
            SegmentedControl::new(&labels, Some(panel.selected))
                .label(t!("services.share.group.label"))
                .width(Some(260.0))
                .on_pick(|s: &mut State, index: usize, _: &mut Tx| s.select_share_group(index))
                .build(k)
                .key("share-group"),
        );
    } else if let Some(only) = panel.groups.first() {
        body.push(
            muted(
                &tf!("services.share.group.only", "group" => only.clone()),
                k,
            )
            .key("share-group-only"),
        );
    }

    // The QR sits on its own white plate whatever the theme: the modules are drawn black on white,
    // and a camera reads contrast, not taste.
    body.push(
        col()
            .key("share-qr-frame")
            .padding(12.0)
            .fill(tokens(k.dark).qr_surface)
            .radius(k.radius.sm)
            .child(
                el().key("share-qr")
                    // Half the rendered pixel size: the engine renders at an even module
                    // scale, so this is an exact 2:1 at 1× and 1:1 at 2× (`share::MIN_SIDE`).
                    .size(
                        ready.bundle.qr_width as f32 / 2.0,
                        ready.bundle.qr_height as f32 / 2.0,
                    )
                    .pixels(&ready.pixels)
                    .image_filter(ImageFilter::Nearest)
                    .role("image")
                    .label(tf!(
                        "services.share.qr.label",
                        "service" => panel.service.clone()
                    )),
            ),
    );

    body.push(
        text(t!("services.share.caption"))
            .key("share-caption")
            .font(k.ty.caption())
            .color(k.c.text_muted)
            .wrap()
            .w_full(),
    );

    let code = ready.bundle.code.clone();
    let command = ready.bundle.cli_command.clone();
    let png = ready.bundle.qr_png.clone();
    let file_name = format!("{}-invite.png", panel.service);
    // Snapshotted now, on the frame the button is pressed: the dialog is asynchronous, so reading
    // the open panel when it answers would save whichever row the user moved to by then.
    let saved = SavedShare {
        kind: panel.kind,
        service: panel.service.clone(),
    };
    let save_png = png.clone();
    let mut actions = vec![
        Button::new(t!("services.share.copy_code"))
            .variant(ButtonVariant::Neutral)
            .control_size(ControlSize::Small)
            .on_press_tx(move |_: &mut State, tx: &mut Tx| {
                tx.copy_secret(code.clone(), SECRET_CLIPBOARD_TTL);
            })
            .build(k)
            .key("share-copy-code"),
        Button::new(t!("services.share.copy_cli"))
            .variant(ButtonVariant::Neutral)
            .control_size(ControlSize::Small)
            .on_press_tx(move |_: &mut State, tx: &mut Tx| {
                tx.copy_secret(command.clone(), SECRET_CLIPBOARD_TTL);
            })
            .build(k)
            .key("share-copy-cli"),
        Button::new(t!("services.share.copy_image"))
            .variant(ButtonVariant::Neutral)
            .control_size(ControlSize::Small)
            .on_press_tx(move |_: &mut State, tx: &mut Tx| {
                if let Some(image) = ClipboardImage::from_png(png.clone()) {
                    tx.copy_formats(ClipboardOffer::new().image(&image));
                }
            })
            .build(k)
            .key("share-copy-image"),
        Button::new(t!("services.share.save"))
            .variant(ButtonVariant::Neutral)
            .control_size(ControlSize::Small)
            .on_press_tx(move |_: &mut State, tx: &mut Tx| {
                let tag = saved.clone();
                let png = save_png.clone();
                tx.save_file(
                    FileDialogOptions {
                        title: t!("services.share.save_title").to_owned(),
                        file_name: Some(file_name.clone()),
                        ..FileDialogOptions::default()
                    },
                    move |s: &mut State, answer, _| {
                        // The dialog only chose the place; the write is a task, and its answer
                        // comes back through `poll` as the card's own line.
                        match answer {
                            Ok(Some(path)) => {
                                s.save_share_png(tag.kind, tag.service.clone(), path, png.clone());
                            }
                            Ok(None) => {}
                            Err(error) => {
                                s.apply_share_saved(tag.clone(), Err(error.to_string()));
                            }
                        }
                    },
                );
            })
            .build(k)
            .key("share-save"),
    ];
    actions.push(share_close(k));
    body.push(row().w_full().gap(8.0).wrap().center_y().children(actions));

    if let Some(notice) = &panel.save_notice {
        body.push(
            text(notice.clone())
                .key("share-save-notice")
                .font(k.ty.caption())
                .color(k.c.text_muted)
                .wrap()
                .w_full(),
        );
    }

    surface(body, k).key("share-panel")
}

/// The card's Close button: the same handler however the panel is doing.
fn share_close(k: &Kit) -> El {
    Button::new(t!("label.close"))
        .variant(ButtonVariant::Ghost)
        .control_size(ControlSize::Small)
        .on_press(|s: &mut State| s.close_share())
        .build(k)
        .key("share-close")
}

fn muted(body: &str, k: &Kit) -> El {
    text(body.to_owned())
        .font(k.ty.caption())
        .color(k.c.text_muted)
        .wrap()
        .w_full()
}

fn devices(s: &State, k: &Kit) -> El {
    let mut body = vec![page_header(s, Tab::Devices, t!("devices.subtitle"), k)];
    if !s.store.connection.uses_cloud() {
        // The shell is never gated, so this page still draws — and it says why it has nothing to
        // list rather than showing an empty account nobody can sign in to.
        body.push(
            surface(
                vec![
                    text(t!("devices.self_hosted.title"))
                        .font(meshly_theme::SECTION_TITLE)
                        .color(k.c.text_base),
                    text(t!("devices.self_hosted.body"))
                        .key("devices-self-hosted")
                        .font(k.ty.caption())
                        .color(k.c.text_muted)
                        .wrap()
                        .w_full(),
                ],
                k,
            )
            .key("devices-self-hosted-card"),
        );
        return page(Tab::Devices, body);
    }
    if s.session().signed_in() {
        body.push(register_surface(s, k));
        body.push(device_list(s, k));
        body.push(cloud_groups(s, k));
    } else {
        if let Some(banner) = session_expired_banner(s, k) {
            body.push(banner);
        }
        body.push(
            surface(
                std::iter::once(
                    text(t!("devices.sign_in.title"))
                        .font(meshly_theme::SECTION_TITLE)
                        .color(k.c.text_base),
                )
                .chain(std::iter::once(
                    text(t!("devices.sign_in.body"))
                        .font(k.ty.caption())
                        .color(k.c.text_muted)
                        .wrap()
                        .w_full(),
                ))
                .chain(account_state(s, k, "devices"))
                .chain(std::iter::once(
                    text(t!("devices.empty.body"))
                        .font(k.ty.caption())
                        .color(k.c.text_faint)
                        .wrap()
                        .w_full(),
                ))
                .collect(),
                k,
            )
            .key("devices-sign-in-card"),
        );
    }
    page(Tab::Devices, body)
}

/// A button that opens `url` in the browser. The URL is checked again when pressed — the check that
/// decided to draw the button is not a promise about what a later snapshot delivered.
fn open_url_button(label: &str, key: String, url: String, k: &Kit) -> El {
    Button::new(label.to_owned())
        .variant(ButtonVariant::Neutral)
        .control_size(ControlSize::Small)
        .on_press_tx(move |s: &mut State, tx: &mut Tx| {
            if !is_web_url(&url) {
                s.notice = Some(t!("services.open.refused").to_owned());
                return;
            }
            // A refused or failed open is the app's sentence plus the platform's reason: a panic
            // here would take the window down over a browser that is not installed.
            if let Err(error) = tx.open_url(&url) {
                s.notice = Some(tf!("services.open.failed", "error" => error.to_string()));
            }
        })
        .build(k)
        .key(key)
}

/// The inline "your session expired" banner: Overview and Devices both draw it, and neither opens
/// a browser or stops a tunnel to say it.
///
/// An expired cookie is not an error the user can debug — it is a fact about the server — so the
/// banner offers the one action that helps (a fresh sign-in) and nothing else. `None` when there is
/// nothing to say: a healthy session, a self-hosted install (no account exists there), or a
/// sign-in that is already on its way.
fn session_expired_banner(s: &State, k: &Kit) -> Option<El> {
    if !s.net.session_expired() || !s.store.connection.uses_cloud() {
        return None;
    }
    Some(
        surface(
            vec![
                text(t!("session.expired.title"))
                    .key("session-expired-title")
                    .font(meshly_theme::SECTION_TITLE)
                    .color(k.c.text_base),
                text(t!("session.expired.body"))
                    .key("session-expired-body")
                    .font(k.ty.caption())
                    .color(k.c.text_muted)
                    .wrap()
                    .w_full(),
                row().w_full().gap(8.0).center_y().child(
                    Button::new(t!("session.expired.sign_in"))
                        .variant(ButtonVariant::Submit)
                        .control_size(ControlSize::Small)
                        .on_press(|s: &mut State| s.start_sign_in())
                        .build(k)
                        .key("session-expired-sign-in"),
                ),
            ],
            k,
        )
        .key("session-expired-banner"),
    )
}

/// The session line and, while a handoff is in flight, its URL and controls. One implementation for
/// both places that draw it: the Devices page (where devices are useless without a session) and
/// Preferences (where the account lives).
fn account_state(s: &State, k: &Kit, key: &str) -> Vec<El> {
    let mut out: Vec<El> = Vec::new();
    match s.session() {
        Session::SignedIn(account) => out.push(
            row()
                .key(format!("{key}-session"))
                .w_full()
                .gap(8.0)
                .center_y()
                .child(
                    text(tf!("preferences.account.signed_in", "who" => account.label()))
                        .key(format!("{key}-who"))
                        .font(k.ty.ui_medium)
                        .color(k.c.text_base),
                )
                .child(
                    text(account.email.clone())
                        .key(format!("{key}-email"))
                        .font(k.ty.caption())
                        .color(k.c.text_faint),
                )
                .child(el().grow(1.0).a11y_hidden())
                .child(
                    Button::new(t!("preferences.account.sign_out"))
                        .variant(ButtonVariant::Ghost)
                        .control_size(ControlSize::Small)
                        .on_press(|s: &mut State| s.sign_out())
                        .build(k)
                        .key(format!("{key}-sign-out")),
                ),
        ),
        Session::SignedOut => {
            let mut entry = row()
                .key(format!("{key}-session"))
                .w_full()
                .gap(8.0)
                .center_y()
                .child(
                    text(t!("preferences.account.signed_out"))
                        .key(format!("{key}-signed-out"))
                        .font(k.ty.ui_medium)
                        .color(k.c.text_muted),
                )
                .child(el().grow(1.0).a11y_hidden());
            // While a browser is being waited for, the handoff's own Cancel is the only button that
            // makes sense; a second "sign in" would just abort the attempt in flight.
            match s.sign_in_phase() {
                SignInPhase::Idle => entry = entry.child(sign_in_button(false, k, key)),
                SignInPhase::Failed(_) => entry = entry.child(sign_in_button(true, k, key)),
                SignInPhase::Waiting { .. } | SignInPhase::Exchanging => {}
            }
            out.push(entry);
        }
    }
    match s.sign_in_phase() {
        SignInPhase::Idle => {}
        SignInPhase::Waiting { url } => {
            out.push(
                text(t!("devices.account.waiting"))
                    .key(format!("{key}-waiting"))
                    .font(k.ty.caption())
                    .color(k.c.text_muted),
            );
            out.push(
                text(t!("devices.account.url"))
                    .key(format!("{key}-url-label"))
                    .font(k.ty.caption())
                    .color(k.c.text_faint),
            );
            let copy = url.clone();
            out.push(
                row()
                    .key(format!("{key}-controls"))
                    .w_full()
                    .gap(8.0)
                    .center_y()
                    .child(
                        text(url.clone())
                            .key(format!("{key}-url"))
                            .font(k.ty.mono)
                            .color(k.c.text_faint)
                            .truncate_middle()
                            .grow(1.0),
                    )
                    .child(
                        Button::new(t!("devices.account.reopen"))
                            .variant(ButtonVariant::Neutral)
                            .control_size(ControlSize::Small)
                            .on_press(|s: &mut State| s.reopen_sign_in())
                            .build(k)
                            .key(format!("{key}-reopen")),
                    )
                    .child(
                        Button::new(t!("devices.account.copy"))
                            .variant(ButtonVariant::Ghost)
                            .control_size(ControlSize::Small)
                            .on_press_tx(move |_: &mut State, tx: &mut Tx| tx.copy(copy.clone()))
                            .build(k)
                            .key(format!("{key}-copy-link")),
                    )
                    .child(
                        Button::new(t!("devices.account.cancel"))
                            .variant(ButtonVariant::Ghost)
                            .control_size(ControlSize::Small)
                            .on_press(|s: &mut State| s.cancel_sign_in())
                            .build(k)
                            .key(format!("{key}-cancel")),
                    ),
            );
        }
        SignInPhase::Exchanging => out.push(
            text(t!("devices.account.exchanging"))
                .key(format!("{key}-exchanging"))
                .font(k.ty.caption())
                .color(k.c.text_muted),
        ),
        SignInPhase::Failed(reason) => out.push(
            text(tf!("devices.account.failed", "reason" => reason.clone()))
                .key(format!("{key}-failed"))
                .font(k.ty.caption())
                .color(tokens(k.dark).destructive)
                .wrap()
                .w_full(),
        ),
    }
    if let Some(error) = s.account_error() {
        out.push(
            text(tf!("devices.account.failed", "reason" => error))
                .key(format!("{key}-error"))
                .font(k.ty.caption())
                .color(tokens(k.dark).destructive)
                .wrap()
                .w_full(),
        );
    }
    out
}

/// The sign-in button: "Sign in…" for a fresh attempt, "Try again" after one failed.
fn sign_in_button(retry: bool, k: &Kit, key: &str) -> El {
    Button::new(if retry {
        t!("devices.account.retry")
    } else {
        t!("devices.sign_in.button")
    })
    .variant(ButtonVariant::Submit)
    .control_size(ControlSize::Regular)
    .on_press(|s: &mut State| s.start_sign_in())
    .build(k)
    .key(format!("{key}-sign-in"))
}

/// "Register this Host": this Host's NodeID (the engine's own) and a name.
fn register_surface(s: &State, k: &Kit) -> El {
    let node = s.engine.node_id().map(|id| id.as_str().to_owned());
    let mut children = vec![
        text(t!("devices.register.title"))
            .font(meshly_theme::SECTION_TITLE)
            .color(k.c.text_base),
        text(t!("devices.register.body"))
            .font(k.ty.caption())
            .color(k.c.text_muted)
            .wrap()
            .w_full(),
        text(t!("devices.register.node"))
            .font(k.ty.caption())
            .color(k.c.text_faint),
    ];
    match node.clone() {
        Some(node) => children.push(
            row()
                .w_full()
                .gap(8.0)
                .center_y()
                .child(
                    text(node.clone())
                        .key("register-node")
                        .font(k.ty.mono)
                        .color(k.c.text_base)
                        .truncate_middle()
                        .grow(1.0),
                )
                .child(
                    Button::new(t!("devices.row.copy"))
                        .variant(ButtonVariant::Neutral)
                        .control_size(ControlSize::Small)
                        .on_press_tx(move |_: &mut State, tx: &mut Tx| tx.copy(node.clone()))
                        .build(k)
                        .key("register-copy"),
                ),
        ),
        None => children.push(
            text(t!("devices.register.node.missing"))
                .key("register-node-missing")
                .font(k.ty.caption())
                .color(tokens(k.dark).destructive)
                .wrap()
                .w_full(),
        ),
    }
    children.push(
        text(t!("devices.register.name"))
            .font(k.ty.caption())
            .color(k.c.text_faint),
    );
    children.push(
        row()
            .w_full()
            .gap(8.0)
            .center_y()
            .child(
                TextInput::new(&s.forms.register_name)
                    .label(t!("devices.register.name"))
                    .placeholder(t!("devices.register.name.placeholder"))
                    .width(None)
                    .on_edit(|s: &mut State| &mut s.forms.register_name)
                    .build(k)
                    .key("register-name")
                    .grow(1.0),
            )
            .child(
                Button::new(t!("devices.register.button"))
                    .variant(ButtonVariant::Submit)
                    .control_size(ControlSize::Regular)
                    .disabled(s.engine.node_id().is_none())
                    .on_press(|s: &mut State| {
                        s.register_host();
                    })
                    .build(k)
                    .key("register-submit"),
            ),
    );
    if let Some(notice) = s.register_notice.as_deref() {
        children.push(
            text(notice.to_owned())
                .key("register-notice")
                .font(k.ty.caption())
                .color(k.c.text_muted)
                .wrap()
                .w_full(),
        );
    }
    surface(children, k).key("devices-register")
}

/// The devices meshly.example lists for this account.
fn device_list(s: &State, k: &Kit) -> El {
    let mut children = vec![
        text(t!("devices.list.title"))
            .font(meshly_theme::SECTION_TITLE)
            .color(k.c.text_base),
    ];
    // The section's own line: what the last rename or delete did, in this account's terms rather
    // than the account card's.
    if let Some(notice) = &s.device_notice {
        children.push(
            text(notice.clone())
                .key("devices-notice")
                .font(k.ty.caption())
                .color(k.c.text_muted)
                .wrap()
                .w_full(),
        );
    }
    if s.devices().is_empty() {
        children.push(empty_state(
            &icons::DEVICES,
            t!("devices.list.empty.title"),
            t!("devices.list.empty.body"),
            k,
        ));
    } else {
        for (index, device) in s.devices().iter().enumerate() {
            let node = device.node_id.clone();
            let seen = match device.last_seen_at {
                Some(ms) => tf!("devices.row.seen", "date" => format_day(ms)),
                None => t!("devices.row.never_seen").to_owned(),
            };
            let renaming = s.device_rename.as_deref() == Some(device.id.as_str());
            let confirming = s.device_delete_confirm.as_deref() == Some(device.id.as_str());
            let rename_id = device.id.clone();
            let rename_current = device.name.clone();
            let delete_id = device.id.clone();
            children.push(
                col()
                    .key(format!("device-row-{index}"))
                    .w_full()
                    .gap(4.0)
                    .padding(12.0)
                    .fill(k.c.layer_02)
                    .radius(k.radius.sm)
                    .items_start()
                    .child(
                        row()
                            .w_full()
                            .gap(8.0)
                            .center_y()
                            .child(
                                text(device.name.clone())
                                    .key(format!("device-name-{index}"))
                                    .font(k.ty.ui_medium)
                                    .color(k.c.text_base),
                            )
                            .child(
                                text(tf!("devices.row.registered", "date" => format_day(device.created_at)))
                                    .key(format!("device-created-{index}"))
                                    .font(k.ty.caption())
                                    .color(k.c.text_faint),
                            )
                            .child(el().grow(1.0).a11y_hidden())
                            .child(
                                Button::new(t!("devices.row.copy"))
                                    .variant(ButtonVariant::Ghost)
                                    .control_size(ControlSize::Small)
                                    .on_press_tx(move |_: &mut State, tx: &mut Tx| tx.copy(node.clone()))
                                    .build(k)
                                    .key(format!("device-copy-{index}")),
                            )
                            // Renaming and removing are one press each: the row says what it is
                            // called, and the two things a person does about that are here rather
                            // than behind a menu they have to find.
                            .child(
                                Button::new(t!("devices.row.rename"))
                                    .variant(ButtonVariant::Ghost)
                                    .control_size(ControlSize::Small)
                                    .on_press(move |s: &mut State| {
                                        s.start_rename_device(&rename_id, &rename_current)
                                    })
                                    .build(k)
                                    .key(format!("device-{index}-rename")),
                            )
                            .child(
                                Button::new(t!("devices.row.delete"))
                                    .variant(ButtonVariant::Ghost)
                                    .control_size(ControlSize::Small)
                                    .on_press(move |s: &mut State| {
                                        s.request_delete_device(&delete_id)
                                    })
                                    .build(k)
                                    .key(format!("device-{index}-delete")),
                            ),
                    )
                    .child(
                        text(device.node_id.clone())
                            .key(format!("device-node-{index}"))
                            .font(k.ty.mono)
                            .color(k.c.text_muted)
                            .truncate_middle()
                            .w_full(),
                    )
                    .child(
                        text(seen)
                            .key(format!("device-seen-{index}"))
                            .font(k.ty.caption())
                            .color(k.c.text_faint),
                    )
                    .child(device_editor(s, renaming, index, k))
                    .child(device_delete_bar(s, device, confirming, index, k)),
            );
        }
    }
    surface(children, k).key("devices-list")
}

/// The inline rename field for one row, or an empty element when this is not the row being
/// renamed.
///
/// `enabled` is the caller's `s.device_rename == this id`: the field is built from the one
/// `State::device_rename_input`, so a hidden field would still be a second place a keystroke could
/// land.
fn device_editor(s: &State, enabled: bool, index: usize, k: &Kit) -> El {
    if !enabled {
        return el().a11y_hidden();
    }
    row()
        .key(format!("device-{index}-rename-editor"))
        .w_full()
        .gap(8.0)
        .center_y()
        .child(
            TextInput::new(&s.device_rename_input)
                .label(t!("devices.rename.label"))
                .placeholder(t!("devices.rename.placeholder"))
                .width(None)
                .on_edit(|s: &mut State| &mut s.device_rename_input)
                .build(k)
                .key(format!("device-{index}-rename-input"))
                .grow(1.0),
        )
        .child(
            Button::new(t!("devices.rename.save"))
                .variant(ButtonVariant::Submit)
                .control_size(ControlSize::Small)
                .on_press(|s: &mut State| {
                    s.submit_rename_device();
                })
                .build(k)
                .key(format!("device-{index}-rename-save")),
        )
        .child(
            Button::new(t!("devices.rename.cancel"))
                .variant(ButtonVariant::Ghost)
                .control_size(ControlSize::Small)
                .on_press(|s: &mut State| {
                    s.cancel_rename_device();
                })
                .build(k)
                .key(format!("device-{index}-rename-cancel")),
        )
}

/// The confirmation a Remove press opens. Nothing is deleted until the second press.
fn device_delete_bar(s: &State, device: &Device, enabled: bool, index: usize, k: &Kit) -> El {
    if !enabled {
        return el().a11y_hidden();
    }
    let mut lines = vec![
        text(tf!("devices.delete.confirm", "name" => device.name.clone()))
            .key(format!("device-{index}-delete-prompt"))
            .font(k.ty.caption())
            .color(tokens(k.dark).destructive)
            .wrap()
            .w_full(),
        text(t!("devices.delete.cascade"))
            .key(format!("device-{index}-delete-cascade"))
            .font(k.ty.caption())
            .color(k.c.text_muted)
            .wrap()
            .w_full(),
    ];
    // This machine can be removed, and it is the one honest place to say what that costs: the
    // identity keeps working locally, but the account no longer knows about it until it is
    // registered again.
    if s.is_current_host_device(device) {
        lines.push(
            text(t!("devices.delete.this_host"))
                .key(format!("device-{index}-delete-this-host"))
                .font(k.ty.caption())
                .color(tokens(k.dark).destructive)
                .wrap()
                .w_full(),
        );
    }
    lines.push(
        row()
            .w_full()
            .gap(8.0)
            .center_y()
            .child(
                Button::new(t!("devices.delete.button"))
                    .variant(ButtonVariant::Danger)
                    .control_size(ControlSize::Small)
                    .on_press(|s: &mut State| {
                        s.confirm_delete_device();
                    })
                    .build(k)
                    .key(format!("device-{index}-delete-confirm")),
            )
            .child(
                Button::new(t!("devices.delete.cancel"))
                    .variant(ButtonVariant::Ghost)
                    .control_size(ControlSize::Small)
                    .on_press(|s: &mut State| {
                        s.cancel_delete_device();
                    })
                    .build(k)
                    .key(format!("device-{index}-delete-cancel")),
            ),
    );
    col()
        .key(format!("device-{index}-delete-confirm-bar"))
        .w_full()
        .gap(6.0)
        .padding(10.0)
        .fill(k.c.layer_02)
        .radius(k.radius.sm)
        .items_start()
        .children(lines)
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

    let language_index = if s.locale == i18n::index_of("zh").unwrap_or(usize::MAX) {
        1
    } else {
        0
    };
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

    let login_switch = Switch::new(s.system.login.is_on())
        .label(t!("system.login.label"))
        .hide_label()
        .disabled(
            s.system.login.busy
                || s.system.login.status.is_none()
                || matches!(
                    s.system.login.status,
                    Some(
                        rune::login_item::LoginItemStatus::NotFound
                            | rune::login_item::LoginItemStatus::Unsupported
                    )
                ),
        )
        .on_toggle(|s: &mut State| {
            let on = !s.system.login.is_on();
            s.system.set_login(on);
        })
        .build(k)
        .key("login-switch");

    let mut login_controls = row().gap(8.0).center_y().child(login_switch);
    if s.system.login.can_open_settings() {
        login_controls = login_controls.child(
            Button::new(t!("system.login.open_settings"))
                .variant(ButtonVariant::Ghost)
                .control_size(ControlSize::Small)
                .on_press(|s: &mut State| s.system.open_login_settings())
                .build(k)
                .key("login-open-settings"),
        );
    }

    let auto_start_switch = Switch::new(s.auto_start_enabled())
        .label(t!("preferences.auto_start.label"))
        .hide_label()
        .on_toggle(|s: &mut State| {
            let on = !s.auto_start_enabled();
            s.set_auto_start(on);
        })
        .build(k)
        .key("prefs-auto-start");

    let mut startup = vec![
        text(t!("system.title"))
            .font(meshly_theme::SECTION_TITLE)
            .color(k.c.text_base),
        setting_row(
            t!("system.login.label"),
            &s.system.login.summary(),
            login_controls,
            k,
        ),
        setting_row(
            t!("preferences.auto_start.label"),
            t!("preferences.auto_start.help"),
            auto_start_switch,
            k,
        ),
    ];
    // Switched on, self-hosted, and nothing to dial yet: say when it will happen rather than
    // leaving the switch looking broken.
    if s.auto_start_enabled()
        && !s.store.connection.uses_cloud()
        && s.store.connection.self_hosted.is_empty()
    {
        startup.push(
            text(t!("preferences.auto_start.self_hosted"))
                .key("auto-start-self-hosted")
                .font(k.ty.caption())
                .color(k.c.text_muted)
                .wrap()
                .w_full(),
        );
    }
    let system = surface(startup, k).key("preferences-system");

    let account = surface(
        std::iter::once(
            text(t!("preferences.account.title"))
                .font(meshly_theme::SECTION_TITLE)
                .color(k.c.text_base),
        )
        .chain(std::iter::once(
            text(t!("preferences.account.help"))
                .font(k.ty.caption())
                .color(k.c.text_muted)
                .wrap()
                .w_full(),
        ))
        .chain(account_state(s, k, "account"))
        .collect(),
        k,
    )
    .key("preferences-account");

    let about = surface(about_section(s, k), k).key("preferences-about");

    let config_edit_switch = Switch::new(s.allow_same_account_config_edits())
        .label(t!("preferences.config_edit.label"))
        .hide_label()
        .on_toggle(|s: &mut State| {
            let on = !s.allow_same_account_config_edits();
            s.set_allow_same_account_config_edits(on);
        })
        .build(k)
        .key("preferences-config-edit-switch");
    let config_edit = surface(
        vec![
            text(t!("preferences.config_edit.title"))
                .font(meshly_theme::SECTION_TITLE)
                .color(k.c.text_base),
            setting_row(
                t!("preferences.config_edit.label"),
                t!("preferences.config_edit.help"),
                config_edit_switch,
                k,
            ),
        ],
        k,
    )
    .key("preferences-config-edit");

    let mut audit_body = vec![card_header(
        &icons::INFO,
        t!("preferences.config_edit_audit.title"),
        Some(t!("preferences.config_edit_audit.help")),
        None,
        k,
    )];
    if s.store.config_edit_audit.is_empty() {
        audit_body.push(
            text(t!("preferences.config_edit_audit.empty"))
                .key("config-edit-audit-empty")
                .font(k.ty.caption())
                .color(k.c.text_faint),
        );
    } else {
        for (index, entry) in s
            .store
            .config_edit_audit
            .iter()
            .rev()
            .take(20)
            .enumerate()
        {
            let tables = entry.tables.join(", ");
            audit_body.push(
                text(tf!(
                    "config_edit.audit.row",
                    "at" => format_day(entry.at_ms),
                    "actor" => short_node(&entry.actor_node_id),
                    "added" => entry.added.to_string(),
                    "updated" => entry.updated.to_string(),
                    "deleted" => entry.deleted.to_string(),
                    "revision" => entry.new_revision.to_string(),
                    "tables" => tables
                ))
                .key(format!("config-edit-audit-{index}"))
                .font(k.ty.mono)
                .color(k.c.text_muted)
                .w_full(),
            );
        }
    }
    let config_edit_audit = surface(audit_body, k).key("preferences-config-edit-audit");

    let connection = connection_surface(s, k);
    let groups = joined_groups_surface(s, k);
    let logs = log_card(s, k);

    let mut sections = vec![page_header(s, Tab::Preferences, t!("preferences.subtitle"), k)];
    if let Some(card) = tofu_card(s, k) {
        sections.push(card);
    }
    sections.extend([
        appearance,
        connection,
        system,
        account,
        config_edit,
        config_edit_audit,
        groups,
        logs,
        about,
    ]);
    page(Tab::Preferences, sections)
}


/// The Preferences entry: a title, one sentence, and the button that opens the log dialog. No
/// log lines are drawn on the page itself.
fn log_card(_s: &State, k: &Kit) -> El {
    surface(
        vec![
            text(t!("preferences.logs.title"))
                .font(meshly_theme::SECTION_TITLE)
                .color(k.c.text_base),
            text(t!("preferences.logs.help"))
                .font(k.ty.caption())
                .color(k.c.text_muted)
                .wrap()
                .w_full(),
            Button::new(t!("preferences.logs.open"))
                .variant(ButtonVariant::Neutral)
                .on_press(|s: &mut State| s.open_logs())
                .build(k)
                .key("logs-open"),
        ],
        k,
    )
    .key("preferences-logs-card")
}

/// The dialog body: a stick-to-bottom, virtualized tail. Opening it lands on the newest line
/// immediately; rows are keyed by the record's `seq`, so an append never rekeys the list.
fn log_dialog_body(s: &State, k: &'static Kit) -> El {
    let mut body = col()
        .key("logs-body")
        .w_full()
        .grow(1.0)
        .shrink()
        .min_h(0.0)
        .px(16.0)
        .gap(8.0);
    if s.logs_loading {
        body = body.child(
            text(t!("logs.loading"))
                .key("logs-loading")
                .font(k.ty.caption())
                .color(k.c.text_faint)
                .wrap()
                .w_full(),
        );
    }
    if let Some(reason) = &s.logs_file_error {
        body = body.child(
            text(tf!("logs.file_unavailable", "reason" => reason))
                .key("logs-file-unavailable")
                .font(k.ty.caption())
                .color(k.c.warning.fg)
                .wrap()
                .w_full(),
        );
    }
    if !s.logs_skipped_files.is_empty() {
        body = body.child(
            text(tf!(
                "logs.files_skipped",
                "files" => s.logs_skipped_files.join(", ")
            ))
                .key("logs-files-skipped")
                .font(k.ty.caption())
                .color(k.c.warning.fg)
                .wrap()
                .w_full(),
        );
    }
    if let Some(reason) = &s.logs_capture_error {
        body = body.child(
            text(tf!("logs.capture_error", "reason" => reason))
                .key("logs-capture-error")
                .font(k.ty.caption())
                .color(k.c.warning.fg)
                .wrap()
                .w_full(),
        );
    }
    if !s.logs_loading && s.logs.is_empty() {
        body = body.child(
            text(t!("logs.empty"))
                .key("logs-empty")
                .font(k.ty.caption())
                .color(k.c.text_faint)
                .wrap()
                .w_full(),
        );
    }
    let row_height = k.ty.mono.line_height.max(1.0);
    let rows = col()
        .key("logs-rows")
        .w_full()
        .growth(GrowthSpec::default())
        .virtual_rows(
            s.logs.len(),
            row_height,
            |s: &State, i| Cow::Owned(s.logs.get(i).map_or(i as u64, |record| record.seq).to_string()),
            move |s: &State, i| log_row(s, i, k),
        )
        .virtual_rows_version(s.logs_version)
        .virtual_rows_append_only();
    body.child(
        col()
            .key("logs-scroll")
            .w_full()
            .grow(1.0)
            .shrink()
            .min_h(0.0)
            .scroll(ScrollSpec::stick_bottom())
            .child(rows),
    )
}

fn log_row(s: &State, i: usize, k: &'static Kit) -> El {
    let Some(record) = s.logs.get(i) else {
        return el();
    };
    let source = match record.source {
        LogSource::App => "app",
        LogSource::Engine => "engine",
        LogSource::Core => "core",
    };
    text(format!(
        "{}  {}  [{}]  {}: {}",
        format_clock(record.at),
        level_label(record.level),
        source,
        record.target,
        record.message,
    ))
    .key(format!("log-{}", record.seq))
    .font(k.ty.mono)
    .color(match record.level {
        LogLevel::Error => k.c.danger.fg,
        LogLevel::Warn => k.c.warning.fg,
        LogLevel::Info | LogLevel::Debug => k.c.text_muted,
    })
    .wrap()
    .w_full()
}

fn log_dialog_footer(s: &State, k: &Kit) -> El {
    row()
        .w_full()
        .gap(8.0)
        .center_y()
        .child(
            text(tf!("logs.kept", "count" => LOG_CAPACITY.to_string()))
                .key("logs-kept")
                .font(k.ty.caption())
                .color(k.c.text_faint),
        )
        .child(
            text(t!("logs.utc"))
                .key("logs-utc")
                .font(k.ty.caption())
                .color(k.c.text_faint),
        )
        .child(el().grow(1.0).a11y_hidden())
        .child(
            Button::new(t!("logs.copy"))
                .variant(ButtonVariant::Neutral)
                .disabled(s.logs.is_empty())
                .on_press_tx(|s: &mut State, tx: &mut Tx| tx.copy(s.logs_text()))
                .build(k)
                .key("logs-copy"),
        )
        .child(
            Button::new(t!("logs.clear"))
                .variant(ButtonVariant::Ghost)
                .disabled(s.logs.is_empty())
                .on_press(|s: &mut State| s.clear_logs())
                .build(k)
                .key("logs-clear"),
        )
}

/// Keeps a dragged resize inside a sensible range, with a non-finite proposal falling back to the
/// opening size instead of collapsing the panel to zero.
fn clamp_logs_size(next: [f32; 2]) -> [f32; 2] {
    let width = if next[0].is_finite() {
        next[0].clamp(520.0, 1200.0)
    } else {
        LOGS_DIALOG_SIZE[0]
    };
    let height = if next[1].is_finite() {
        next[1].clamp(320.0, 900.0)
    } else {
        LOGS_DIALOG_SIZE[1]
    };
    [width, height]
}

/// The About and Software Update block on Preferences.
fn about_section(s: &State, k: &Kit) -> Vec<El> {
    let auto_switch = Switch::new(s.auto_check_updates())
        .label(t!("preferences.update.auto.label"))
        .hide_label()
        .on_toggle(|s: &mut State| {
            let next = !s.auto_check_updates();
            s.set_auto_check_updates(next);
        })
        .build(k)
        .key("update-auto");

    let diagnostics_switch = Switch::new(s.diagnostics_enabled())
        .label(t!("preferences.diagnostics.label"))
        .hide_label()
        .on_toggle(|s: &mut State| {
            let next = !s.diagnostics_enabled();
            s.set_diagnostics_enabled(next);
        })
        .build(k)
        .key("diagnostics-toggle");

    let mut out = vec![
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
        // The identifier the bundle carries (`scripts/mac-app`, `Info.plist`): what a support
        // conversation needs to tell two installs apart.
        about_row(t!("preferences.about.id"), crate::system::APP_ID, k),
        el().w_full().h(1.0).fill(k.c.border_muted).a11y_hidden(),
        setting_row(
            t!("preferences.update.auto.label"),
            t!("preferences.update.auto.help"),
            auto_switch,
            k,
        ),
        // Diagnostics: anonymous crash and error reports. The row is the persisted opt-out; the
        // `MESHLY_DIAGNOSTICS=0` environment variable is the startup one.
        setting_row(
            t!("preferences.diagnostics.label"),
            t!("preferences.diagnostics.help"),
            diagnostics_switch,
            k,
        ),
    ];
    // A switch that deliberately does nothing needs a sentence: in self-hosted mode the row records
    // the preference without enabling anything.
    if !s.store.connection.uses_cloud() {
        out.push(
            text(t!("preferences.diagnostics.self_hosted"))
                .key("diagnostics-self-hosted")
                .font(k.ty.caption())
                .color(k.c.text_faint)
                .wrap()
                .w_full(),
        );
    }
    out.extend([
        text(update_status_line(s))
            .key("update-status")
            .font(k.ty.caption())
            .color(match s.updater.phase() {
                UpdatePhase::Failed { .. } => k.c.danger.fg,
                UpdatePhase::Available(_) => tokens(k.dark).success,
                _ => k.c.text_muted,
            })
            .wrap()
            .w_full(),
    ]);

    if let Some(info) = s.updater.available() {
        if !info.notes.is_empty() {
            out.push(
                text(info.notes.clone())
                    .key("update-notes")
                    .font(k.ty.caption())
                    .color(k.c.text_faint)
                    .wrap()
                    .w_full(),
            );
        }
        if let Some(reason) = update_block_reason(info) {
            out.push(
                text(reason)
                    .key("update-block-reason")
                    .font(k.ty.caption())
                    .color(k.c.text_faint)
                    .wrap()
                    .w_full(),
            );
        }
    }

    out.push(update_actions(s, k));
    out
}

fn update_status_line(s: &State) -> String {
    match s.updater.phase() {
        UpdatePhase::Idle => t!("preferences.update.status.idle").to_owned(),
        UpdatePhase::Checking => t!("preferences.update.status.checking").to_owned(),
        UpdatePhase::UpToDate { version } => {
            tf!("preferences.update.status.up_to_date", "version" => version.as_str())
        }
        UpdatePhase::Available(info) => {
            tf!("preferences.update.status.available", "version" => info.version.as_str())
        }
        UpdatePhase::Downloading {
            version,
            downloaded,
            total,
        } => match total {
            Some(total) if *total > 0 => {
                let pct = ((*downloaded as u128 * 100) / (*total as u128)).min(100);
                tf!(
                    "preferences.update.status.downloading_pct",
                    "version" => version.as_str(),
                    "pct" => pct
                )
            }
            _ => {
                let mb = format!("{:.1}", (*downloaded as f64) / (1024.0 * 1024.0));
                tf!(
                    "preferences.update.status.downloading",
                    "version" => version.as_str(),
                    "mb" => mb
                )
            }
        },
        UpdatePhase::Verifying { version } => {
            tf!("preferences.update.status.verifying", "version" => version.as_str())
        }
        UpdatePhase::Installing { version } => {
            tf!("preferences.update.status.installing", "version" => version.as_str())
        }
        UpdatePhase::ReadyToRelaunch { version } => {
            tf!("preferences.update.status.relaunching", "version" => version.as_str())
        }
        UpdatePhase::Failed { message, .. } => {
            tf!("preferences.update.status.failed", "message" => message.as_str())
        }
    }
}

fn update_block_reason(info: &UpdateInfo) -> Option<String> {
    if info.can_install() {
        return None;
    }
    let msg = match info.target.block_reason() {
        Some(InstallBlockReason::Unbundled) => {
            t!("preferences.update.blocked.unbundled").to_owned()
        }
        Some(InstallBlockReason::AppTranslocation) => {
            t!("preferences.update.blocked.translocation").to_owned()
        }
        Some(InstallBlockReason::NotWritable(dir)) => {
            tf!("preferences.update.blocked.not_writable", "dir" => dir.display())
        }
        Some(InstallBlockReason::MissingAsset) => {
            t!("preferences.update.blocked.missing_asset").to_owned()
        }
        Some(InstallBlockReason::UnsupportedPlatform) | None => {
            t!("preferences.update.blocked.unsupported").to_owned()
        }
    };
    Some(msg)
}

fn update_actions(s: &State, k: &Kit) -> El {
    let mut buttons = row().w_full().gap(8.0).center_y();
    let busy = s.updater.is_busy();

    match s.updater.phase() {
        UpdatePhase::Available(info) => {
            if info.can_install() {
                buttons = buttons
                    .child(
                        Button::new(t!("preferences.update.install"))
                            .variant(ButtonVariant::Submit)
                            .on_press(|s: &mut State| s.install_update())
                            .build(k)
                            .key("update-install"),
                    )
                    .child(
                        Button::new(t!("preferences.update.open"))
                            .variant(ButtonVariant::Ghost)
                            .on_press(|s: &mut State| s.open_update_release())
                            .build(k)
                            .key("update-open"),
                    );
            } else {
                buttons = buttons
                    .child(
                        Button::new(t!("preferences.update.download"))
                            .variant(ButtonVariant::Neutral)
                            .on_press(|s: &mut State| s.open_update_release())
                            .build(k)
                            .key("update-open"),
                    )
                    .child(
                        Button::new(t!("preferences.update.check"))
                            .variant(ButtonVariant::Ghost)
                            .on_press(|s: &mut State| s.check_updates())
                            .build(k)
                            .key("update-check"),
                    );
            }
        }
        UpdatePhase::Failed {
            last_available: Some(info),
            ..
        } if info.can_install() => {
            buttons = buttons
                .child(
                    Button::new(t!("preferences.update.retry"))
                        .variant(ButtonVariant::Submit)
                        .on_press(|s: &mut State| s.install_update())
                        .build(k)
                        .key("update-install"),
                )
                .child(
                    Button::new(t!("preferences.update.check"))
                        .variant(ButtonVariant::Ghost)
                        .on_press(|s: &mut State| s.check_updates())
                        .build(k)
                        .key("update-check"),
                )
                .child(
                    Button::new(t!("preferences.update.open"))
                        .variant(ButtonVariant::Ghost)
                        .on_press(|s: &mut State| s.open_update_release())
                        .build(k)
                        .key("update-open"),
                );
        }
        _ => {
            let label = if matches!(s.updater.phase(), UpdatePhase::Checking) {
                t!("preferences.update.checking")
            } else {
                t!("preferences.update.check")
            };
            buttons = buttons.child(
                Button::new(label)
                    .variant(ButtonVariant::Neutral)
                    .disabled(busy)
                    .on_press(|s: &mut State| s.check_updates())
                    .build(k)
                    .key("update-check"),
            );
        }
    }

    buttons
}

/// The catalog key for a refused Worker URL, one sentence per reason.
fn endpoint_error_key(error: EndpointError) -> &'static str {
    match error {
        EndpointError::Empty => "preferences.worker.error.empty",
        EndpointError::MissingHost => "preferences.worker.error.host",
        EndpointError::Scheme => "preferences.worker.error.scheme",
        EndpointError::NotAnOrigin => "preferences.worker.error.query",
    }
}

// --- Building blocks --------------------------------------------------------------------------

/// The engine control, on a band of its own inside the identity card: what starting the engine
/// does, the page's one primary action, and what the control plane currently is.
///
/// The button sends a typed command; the engine thread does the work and the next `poll` brings
/// the result back, so nothing here awaits or blocks.
fn engine_band(s: &State, k: &Kit) -> El {
    let t = tokens(k.dark);
    row()
        .key("engine-control")
        .w_full()
        .gap(12.0)
        .center_y()
        .padding(12.0)
        .fill(t.bg_inset)
        .radius(k.radius.md)
        .child(icon_plate(&icons::PLAY, 32.0, k))
        .child(
            col()
                .grow(1.0)
                .min_w(0.0)
                .gap(2.0)
                .child(
                    text(t!("overview.engine.title"))
                        .font(k.ty.ui_medium)
                        .color(k.c.text_base),
                )
                .child(
                    text(t!("overview.engine.help"))
                        .font(k.ty.caption())
                        .color(k.c.text_muted)
                        .wrap()
                        .w_full(),
                ),
        )
        .child(
            text(control_state(s))
                .key("control-state")
                .font(k.ty.caption())
                .color(k.c.text_muted)
                .truncate(),
        )
        .child(engine_button(s, k))
}

/// The engine's one primary action: start it, or stop it once it runs. Everything else on the
/// page is a quieter button — this is the control the page exists for.
fn engine_button(s: &State, k: &Kit) -> El {
    let label = if s.engine.is_running() {
        t!("overview.engine.stop")
    } else {
        t!("overview.engine.start")
    };
    Button::new(label)
        .variant(ButtonVariant::Submit)
        .control_size(ControlSize::Regular)
        .disabled(matches!(s.engine.phase(), Phase::Stopping))
        .on_press(|s: &mut State| {
            if s.engine.is_running() {
                s.stop_engine();
            } else {
                s.start_engine();
            }
        })
        .build(k)
        .key("engine-toggle")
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
/// The page's opening band: the tab's mark, its name, what the page is for, and the one status
/// every page shares. It replaces the window toolbar's title — a page says what it is where its
/// content starts, not in a bar above it.
fn page_header(s: &State, tab: Tab, subtitle: &str, k: &Kit) -> El {
    let t = tokens(k.dark);
    row()
        .key("page-header")
        .w_full()
        .gap(14.0)
        .center_y()
        .child(
            el()
                .size(44.0, 44.0)
                .radius(k.radius.lg)
                .fill(t.soft)
                .center()
                .child(icon(tab_icon(tab), 20.0).color(t.primary))
                .a11y_hidden(),
        )
        .child(
            col()
                .grow(1.0)
                .min_w(0.0)
                .gap(2.0)
                .child(
                    text(tab_title(tab))
                        .key("page-title")
                        .font(meshly_theme::PAGE_TITLE)
                        .color(k.c.text_base),
                )
                .child(
                    text(subtitle.to_owned())
                        .key("intro")
                        .font(k.ty.body)
                        .color(k.c.text_muted)
                        .wrap()
                        .w_full(),
                ),
        )
        .child(status_pill(engine_tone(s), engine_status(s), "engine-badge", k))
}

/// A status indicator: a dot and a word on a wash. Every state in the app is one of these, so a
/// phase never reads as plain grey text the user has to interpret.
fn status_pill(tone: Tone, label: impl Into<String>, key: impl Into<String>, k: &Kit) -> El {
    let (dot, ink, wash) = tone.colors(k);
    row()
        .h(24.0)
        .px(10.0)
        .gap(6.0)
        .center_y()
        .radius(12.0)
        .fill(wash)
        .child(el().size(6.0, 6.0).radius(3.0).fill(dot).a11y_hidden())
        .child(
            text(label.into())
                .key(key)
                .font(k.ty.small_medium)
                .color(ink),
        )
}

/// The same wash without the dot: a fact about a row rather than a state that changes.
fn chip(tone: Tone, label: impl Into<String>, key: impl Into<String>, k: &Kit) -> El {
    let (_, ink, wash) = tone.colors(k);
    row()
        .h(24.0)
        .px(10.0)
        .center_y()
        .radius(12.0)
        .fill(wash)
        .child(
            text(label.into())
                .key(key)
                .font(k.ty.small_medium)
                .color(ink),
        )
}

/// An icon on a rounded plate. One neutral plate for every card: the accent belongs to the
/// page's own mark and to the controls that act, so a screen never turns into a row of
/// differently coloured tiles.
fn icon_plate(glyph: &'static Icon, size: f32, k: &Kit) -> El {
    let t = tokens(k.dark);
    el()
        .size(size, size)
        .radius(if size >= 40.0 { k.radius.lg } else { k.radius.md })
        .fill(t.bg_inset)
        .center()
        .child(icon(glyph, (size * 0.45).round()).color(k.c.icon_muted))
        .a11y_hidden()
}

/// A card's head: the icon plate, the title, an optional line saying what the card is for, and a
/// trailing slot for the card's own status.
fn card_header(
    glyph: &'static Icon,
    title: &str,
    subtitle: Option<&str>,
    trailing: Option<El>,
    k: &Kit,
) -> El {
    let mut head = row()
        .w_full()
        .gap(12.0)
        .center_y()
        .child(icon_plate(glyph, 32.0, k))
        .child(
            col()
                .grow(1.0)
                .min_w(0.0)
                .gap(2.0)
                .child(
                    text(title.to_owned())
                        .font(meshly_theme::CARD_TITLE)
                        .color(k.c.text_base),
                )
                .children(subtitle.map(|line| {
                    text(line.to_owned())
                        .font(k.ty.caption())
                        .color(k.c.text_muted)
                        .wrap()
                        .w_full()
                })),
        );
    if let Some(trailing) = trailing {
        head = head.child(trailing);
    }
    head
}

/// A note on a band of its own: what a card has instead of the rows it has none of.
fn note(key: impl Into<String>, body: &str, k: &Kit) -> El {
    row()
        .w_full()
        .gap(8.0)
        .center_y()
        .padding(12.0)
        .fill(tokens(k.dark).bg_inset)
        .radius(k.radius.md)
        .child(icon(&icons::INFO, 14.0).color(k.c.icon_muted).a11y_hidden())
        .child(
            text(body.to_owned())
                .key(key)
                .font(k.ty.caption())
                .color(k.c.text_muted)
                .wrap()
                .grow(1.0),
        )
}

/// A chip and the sentence that explains it, on one line.
fn fact_row(lead: El, help: &str, key: impl Into<String>, k: &Kit) -> El {
    row()
        .w_full()
        .gap(12.0)
        .center_y()
        .child(lead)
        .child(
            text(help.to_owned())
                .key(key)
                .font(k.ty.caption())
                .color(k.c.text_muted)
                .wrap()
                .grow(1.0),
        )
}

/// A flat surface: `--card-2` fill, `--border` hairline, the web's `rounded-lg`. app.css sets every
/// shadow to `none`, so this is what separates a card from the page.
fn surface(children: Vec<El>, k: &Kit) -> El {
    col()
        .w_full()
        .gap(12.0)
        .padding(20.0)
        .fill(k.c.layer_01)
        .radius(k.radius.lg)
        .border(1.0, k.c.border_base)
        .clip_rounded(k.radius.lg)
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
            icon_plate(glyph, 36.0, k).key("empty-glyph"),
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
    .py(28.0)
}

/// A card that leads somewhere: the icon plate, the name, one sentence, and a chevron. It is a
/// button in everything but name — pressing it opens the tab that does the work.
fn info_card(title: &str, body: &str, glyph: &'static Icon, tab: Tab, k: &Kit) -> El {
    let card = row()
        .w_full()
        .h_full()
        .gap(12.0)
        .center_y()
        .padding(16.0)
        .fill(k.c.layer_01)
        .radius(k.radius.lg)
        .border(1.0, k.c.border_base)
        .clip_rounded(k.radius.lg)
        .motion(k.motion.control)
        .hover_group()
        .focusable(true)
        .label(title.to_owned())
        .on_press(move |s: &mut State| s.tab = tab);
    col().grow(1.0).min_w(0.0).child(
        k.interactive(card)
            .child(icon_plate(glyph, 32.0, k))
            .child(
                col()
                    .grow(1.0)
                    .min_w(0.0)
                    .gap(2.0)
                    .child(
                        text(title.to_owned())
                            .font(meshly_theme::CARD_TITLE)
                            .color(k.c.text_base)
                            .a11y_hidden(),
                    )
                    .child(
                        text(body.to_owned())
                            .font(k.ty.caption())
                            .color(k.c.text_muted)
                            .wrap()
                            .w_full()
                            .a11y_hidden(),
                    ),
            )
            .child(icon(k.glyph.caret_right, 14.0).color(k.c.icon_faint).a11y_hidden()),
    )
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
                .child(
                    text(label.to_owned())
                        .font(k.ty.ui_medium)
                        .color(k.c.text_base),
                )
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

/// One labelled text field of the Connection card, and the key a test clicks it by.
fn field_row(
    field: &TextEdit,
    label: &str,
    placeholder: Option<String>,
    secure: bool,
    k: &Kit,
    key: &'static str,
    edit: fn(&mut State) -> &mut TextEdit,
) -> El {
    let mut input = TextInput::new(field).label(label).width(None).on_edit(edit);
    if let Some(placeholder) = placeholder {
        input = input.placeholder(placeholder);
    }
    if secure {
        input = input.secure();
    }
    // A caption above the field, not only the kit's floating label: an empty advanced field would
    // otherwise read as a blank row with no name until it is focused.
    col()
        .w_full()
        .gap(4.0)
        .child(
            text(label.to_owned())
                .font(k.ty.caption())
                .color(k.c.text_muted),
        )
        .child(row().w_full().child(input.build(k).key(key).grow(1.0)))
}

/// The Connection card: one setting with two modes, and only the fields the mode actually uses.
///
/// Official is the default and needs nothing typed — the status line names the control plane and
/// what meshly-core resolved it to. Self-hosted names the user's own server, and the card says
/// plainly that the account service is off, because that is a promise the app keeps (see
/// `Client::set_enabled`).
fn connection_surface(s: &State, k: &Kit) -> El {
    let official = s.connection_mode() == meshly_store::ConnectionMode::Official;
    let mode_control = SegmentedControl::new(
        &[
            t!("preferences.connection.mode.official"),
            t!("preferences.connection.mode.self_hosted"),
        ],
        Some(if official { 0 } else { 1 }),
    )
    .label(t!("preferences.connection.mode.label"))
    .width(Some(220.0))
    .on_pick(|s: &mut State, index: usize, _: &mut Tx| {
        let mode = if index == 0 {
            meshly_store::ConnectionMode::Official
        } else {
            meshly_store::ConnectionMode::SelfHosted
        };
        s.set_connection_mode(mode);
    })
    .build(k)
    .key("connection-mode");

    let status = s.connection();
    let state_word = if !status.is_resolved() {
        t!("preferences.connection.state.pending").to_owned()
    } else {
        let source = match status.source.as_str() {
            "live" => t!("preferences.connection.source.live").to_owned(),
            "cached" => t!("preferences.connection.source.cached").to_owned(),
            _ => t!("preferences.connection.source.static").to_owned(),
        };
        let trust = match status.trust.as_str() {
            "pinned_by_config" => t!("preferences.connection.trust.pinned_by_config").to_owned(),
            "verified_signature" => {
                t!("preferences.connection.trust.verified_signature").to_owned()
            }
            "tofu_first_use" => t!("preferences.connection.trust.tofu_first_use").to_owned(),
            "tofu_matched" => t!("preferences.connection.trust.tofu_matched").to_owned(),
            _ => String::new(),
        };
        if trust.is_empty() {
            source
        } else {
            format!("{source} · {trust}")
        }
    };
    let mode_word = if official {
        t!("preferences.connection.mode.official")
    } else {
        t!("preferences.connection.mode.self_hosted")
    };

    let mut body = vec![
        text(t!("preferences.connection.title"))
            .font(meshly_theme::SECTION_TITLE)
            .color(k.c.text_base),
        text(t!("preferences.connection.help"))
            .font(k.ty.caption())
            .color(k.c.text_muted)
            .wrap()
            .w_full(),
        setting_row(
            t!("preferences.connection.mode.label"),
            &tf!(
                "preferences.connection.state",
                "mode" => mode_word.to_owned(),
                "state" => state_word
            ),
            mode_control,
            k,
        ),
    ];
    // What the engine resolved, in meshly-core's own words: the identity when there is one, else
    // the address it is resolving from.
    let line = status
        .node_id
        .clone()
        .or_else(|| status.url.clone())
        .unwrap_or_else(|| s.server_origin());
    body.push(
        text(line)
            .key("connection-effective")
            .font(k.ty.mono)
            .color(k.c.text_faint)
            .wrap()
            .w_full(),
    );

    if official {
        body.push(
            text(t!("preferences.connection.official.help"))
                .font(k.ty.caption())
                .color(k.c.text_faint)
                .wrap()
                .w_full(),
        );
        body.push(
            text(t!("preferences.connection.advanced.help"))
                .font(k.ty.caption())
                .color(k.c.text_faint)
                .wrap()
                .w_full(),
        );
        body.push(field_row(
            &s.forms.connection_web,
            t!("preferences.worker.label"),
            Some(s.web_origin()),
            false,
            k,
            "connection-web",
            |s: &mut State| &mut s.forms.connection_web,
        ));
        body.push(field_row(
            &s.forms.connection_server_url,
            t!("preferences.connection.server_url.label"),
            Some(meshly_engine::default_server_url()),
            false,
            k,
            "connection-server-url",
            |s: &mut State| &mut s.forms.connection_server_url,
        ));
    } else {
        body.push(
            text(t!("preferences.connection.self_hosted.help"))
                .font(k.ty.caption())
                .color(k.c.text_faint)
                .wrap()
                .w_full(),
        );
        body.push(
            text(t!("preferences.connection.cloud_off"))
                .key("connection-cloud-off")
                .font(k.ty.caption())
                .color(k.c.warning.fg)
                .wrap()
                .w_full(),
        );
        // The fastest way in: the code an operator hands out carries the server *and* the group or
        // service, so one paste is the whole setup. The Services page has the same importer with
        // its picture picker; here it is the paste-and-go path.
        body.push(
            row()
                .w_full()
                .gap(8.0)
                .center_y()
                .child(
                    TextInput::new(&s.forms.pair_payload)
                        .label(t!("services.pair.payload"))
                        .placeholder(t!("services.pair.payload"))
                        .width(None)
                        .on_edit(|s: &mut State| &mut s.forms.pair_payload)
                        .build(k)
                        .key("connection-pair-payload")
                        .grow(1.0),
                )
                .child(
                    Button::new(t!("services.pair.import"))
                        .variant(ButtonVariant::Submit)
                        .control_size(ControlSize::Regular)
                        .on_press(|s: &mut State| s.import_pair_text())
                        .build(k)
                        .key("connection-pair-import"),
                ),
        );
        if let Some(status) = pair_status(s, k) {
            body.push(status);
        }
        body.push(field_row(
            &s.forms.connection_url,
            t!("preferences.connection.url.label"),
            Some("https://mesh.mycorp.com".to_owned()),
            false,
            k,
            "connection-url",
            |s: &mut State| &mut s.forms.connection_url,
        ));
        body.push(field_row(
            &s.forms.connection_node,
            t!("preferences.connection.node.label"),
            None,
            false,
            k,
            "connection-node",
            |s: &mut State| &mut s.forms.connection_node,
        ));
        body.push(field_row(
            &s.forms.connection_addrs,
            t!("preferences.connection.addrs.label"),
            Some("203.0.113.7:11204".to_owned()),
            false,
            k,
            "connection-addrs",
            |s: &mut State| &mut s.forms.connection_addrs,
        ));
        body.push(
            text(t!("preferences.connection.addrs.help"))
                .font(k.ty.caption())
                .color(k.c.text_faint)
                .wrap()
                .w_full(),
        );
        body.push(field_row(
            &s.forms.connection_relay,
            t!("preferences.connection.relay.label"),
            Some("https://relay.mycorp.com".to_owned()),
            false,
            k,
            "connection-relay",
            |s: &mut State| &mut s.forms.connection_relay,
        ));
        body.push(field_row(
            &s.forms.legacy_token,
            t!("preferences.connection.legacy_token.label"),
            None,
            true,
            k,
            "connection-legacy-token",
            |s: &mut State| &mut s.forms.legacy_token,
        ));
        body.push(
            text(t!("preferences.connection.legacy_token.help"))
                .font(k.ty.caption())
                .color(k.c.text_faint)
                .wrap()
                .w_full(),
        );
    }

    body.push(
        row()
            .w_full()
            .gap(12.0)
            .center_y()
            .child(
                Button::new(t!("preferences.connection.save"))
                    .variant(ButtonVariant::Neutral)
                    .on_press(|s: &mut State| {
                        s.save_connection();
                    })
                    .build(k)
                    .key("connection-save"),
            )
            .child(
                Button::new(t!("preferences.connection.reset"))
                    .variant(ButtonVariant::Ghost)
                    .disabled(
                        official
                            && s.store.connection.web_url_override.is_none()
                            && s.store.connection.server_url_override.is_none(),
                    )
                    .on_press(|s: &mut State| s.clear_connection())
                    .build(k)
                    .key("connection-reset"),
            )
            .child(el().grow(1.0).a11y_hidden())
            .child(
                text(match &s.worker {
                    WorkerUrlState::Quiet => {
                        tf!("preferences.worker.in_effect", "url" => s.server_origin())
                    }
                    WorkerUrlState::Saved => {
                        tf!("preferences.worker.saved", "url" => s.server_origin())
                    }
                    WorkerUrlState::Reset => {
                        tf!("preferences.worker.reset_done", "url" => s.server_origin())
                    }
                    WorkerUrlState::Invalid(error) => {
                        let reason = i18n::Key::named(i18n::KEYS, endpoint_error_key(*error));
                        format!(
                            "{} {}",
                            t!("preferences.worker.invalid"),
                            i18n::text(reason)
                        )
                    }
                })
                .key("connection-state")
                .font(k.ty.caption())
                .color(match &s.worker {
                    WorkerUrlState::Invalid(_) => k.c.danger.fg,
                    _ => k.c.text_muted,
                })
                .wrap()
                .w_full(),
            ),
    );
    if let Some(notice) = s.notice.as_deref() {
        body.push(
            text(notice.to_owned())
                .key("connection-error")
                .font(k.ty.caption())
                .color(tokens(k.dark).destructive)
                .wrap()
                .w_full(),
        );
    }
    surface(body, k)
        .key("preferences-connection")
        // A dragged code lands here too: the field, the importer and the card are one path.
        .on_drop_text(|s: &mut State, text, _| s.import_pair_payload(text.trim().to_owned()))
}
