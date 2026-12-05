# Architecture

M0 is the skeleton: a real shell over stub backends. This file records the shape the milestones
grow into, so M1–M6 add code instead of re-deciding structure.

## Crates

```
              ┌──────────────────────────────────────────────┐
   UI thread  │ crates/app        State, view, scenes, i18n   │
              └───┬──────────────┬───────────────┬───────────┘
                  │              │               │
        ┌─────────▼────┐ ┌───────▼──────┐ ┌──────▼───────┐ ┌────────────┐
        │ meshly-engine│ │ meshly-net   │ │ meshly-store │ │meshly-theme│
        │ (meshly-core)│ │ (meshly.example)│ │ (disk+keychain)│ │ (kit tokens)│
        └──────────────┘ └──────────────┘ └──────────────┘ └────────────┘
```

| crate | owns | M0 |
|---|---|---|
| `app` (`meshly` binary) | `State`, `view`, scenes, i18n catalogs, window chrome | real |
| `theme` | meshly's kit tokens for light/dark, the app's line icons | real |
| `engine` | the **only** crate that will touch `meshly-core` | typed contract, no dependency |
| `net` | `reqwest` + cookie jar, the loopback sign-in handoff | typed contract, no dependency |
| `store` | one JSON document + keychain secrets | key schema, no I/O |

Rules:

- **`app` talks to the engine only through `meshly-engine`'s types** (`Command`, `EngineEvent`,
  `ServiceKey`). Nothing else in the tree mentions `meshly-core`. This replaces the Tauri client's
  two-file drift (`client_toml.rs` mirroring the engine's config with `deny_unknown_fields` on both
  sides, plus a polled `status.json`).
- **`theme` is the only place a colour, radius or type size is written.** A view that needs a colour
  the kit has no slot for reads `meshly_theme::tokens(dark)`, never a literal `#rrggbb`.
- Stub crates carry the API they will implement, with doc comments naming the milestone. They have
  **no dependencies** in M0, so `cargo build` does not pay for what is not used yet.

## State

One `State` in `crates/app/src/state.rs`. Rune's model is a single state value and one
`fn view(&State, &mut Cx<State>) -> El`; handlers queue mutations between frames.

```rust
pub struct State {
    tab: Tab,                 // shell tab; never gated on sign-in
    locale: usize,            // resolved index into the i18n catalog
    sidebar: PaneState,       // the leading pane's width / collapsed flag (owned by rune-kit)
    engine: Engine,           // meshly-core handle (M0: always Stopped)
    net: Client,              // meshly.example client (M0: never called)
    store: Store,             // persisted document; theme + locale live here
}
```

- The theme is read from `store.theme` (a three-state `Light`/`Dark`/`System`) and resolved per
  frame: `meshly_theme::resolve(scheme, cx.system_dark())`. There is no cached "is dark" flag to go
  stale when the OS appearance changes.
- `State::scheme()` is the only translation from the stored preference to Rune's `ColorScheme`;
  `Tx::set_color_scheme` is what repaints native window chrome, so it is called from the same
  handler that changes the preference.
- Text lives in the catalog (`crates/app/locales`), never in a view.

### How the UI will talk to `engine` / `net` / `store`

```text
view            reads cached values only; never blocks, never awaits
  │
handler (.on_press/.on_pick) → engine.send(Command) / store.save() / net.set_endpoint(..)
  │
poll(s, t, tx) → drains engine events into State, returns true when something changed
  │
next frame      view again
```

M0 has no `poll` yet: `Engine::apply` is the seam it will use, and `Engine`'s phase is what the
identity card and the status badge read. `docs/parity-checklist.md` tracks what is still missing.

## Threading

Rune runs **one frame thread**. Two rules follow, and they are not negotiable:

1. **The UI thread never blocks.** No `.await`, no synchronous socket, no keychain prompt, no file
   walk on the frame thread. A blocking call shows up as a frozen window, not a slow one.
2. **Background work runs on its own thread with its own tokio runtime**, started through
   `rune::task::serve` (long-lived services: the engine) or `rune::task::spawn` (one-off work:
   login-item status, keychain migration). `iroh`, `quinn`, `rustls` and `reqwest` never touch the
   frame thread.

Data crosses in one direction each way:

- **UI → worker:** `Command` values pushed onto an `mpsc` channel. They are `Send`, cheap, and
  fire-and-forget: a command is answered by events, never by a return value.
- **Worker → UI:** events collected on the worker, then a wake through the `Waker` that
  `AppSpec::setup` receives. `poll` drains the channel on the frame thread, applies events to
  `State`, and returns `true` once for the batch — one frame per batch, not one per event.

`Live<T>` (scroll offsets, traffic counters) bypasses that: it is for values that change every
frame and must not re-run `view`.

## Rendering and the shell

`crates/app/src/view.rs` builds one `rune-kit` shell:

```text
SplitView (rune_kit::shell)
├── Sidebar     wordmark, four nav rows (list-item, stable keys), engine status footer
└── Toolbar     the open tab's name, the engine phase badge
    └── page    key `page-<tab>`: a scroll viewport of surfaces
```

- The sidebar row keys (`nav-overview`, …) and page keys (`page-services`, …) are stable strings:
  `--tree` and the headless tests select by key, and future scripts will too.
- Surfaces are `layer_01` fill + 1 px `border_base`, never a shadow: `meshly-web`'s `app.css` sets
  every `--shadow-*` to `none`, and the theme crate keeps the kit's elevation empty.
- The shell is **never** gated behind sign-in. Devices says its list needs an account and still
  draws. A branch that hides the sidebar or a tab because nobody is signed in is a bug.
- Empty states name what will live in the space; they do not fake content. There is no placeholder
  NodeID that could be mistaken for a real one — the card says "not connected yet" until the engine
  has one.

## i18n

`crates/app/build.rs` runs `rune_i18n::codegen::generate` over `crates/app/locales`, producing a
`Catalog` (one text blob + span table per locale) that the app `include!`s. Keys are resolved in a
`const` via `Key::named(KEYS, "…")`, so a typo fails `cargo build`. `t!`, `tf!` and `tn!` are the
only ways a view obtains a string; `tn!` is plural-aware through CLDR (English two forms, Chinese
one).

Rune's own component labels (a dialog's Close, a field's Clear …) are English unless the app names
them: `i18n::install_labels` maps the ones this UI can produce and leaves the rest to Rune.

## What M1 changes

- `meshly-core`'s client crate grows a `[lib]` target with
  `run(config, cancel, events) -> Result<()>`. That is a separate task in `meshly-core`, not here.
- `meshly-engine` gains a `rune::task::serve` thread, a command channel, and an event channel woken
  through the setup `Waker`; `Engine::phase` becomes real and the Overview card shows the NodeID from
  `load_or_generate_at(<config_dir>/meshly-core/identity.key)`.
- `app` gains an `AppSpec::poll` that drains `EngineEvent`s. No view changes.
