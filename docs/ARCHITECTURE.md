# Architecture

M3 is the shell, a real engine, a real Services tab and pairing: `meshly-core` runs in process, the
Overview shows this host's NodeID, the Services rows draw the engine's own status, a pairing code
becomes a consumer row, and `meshly-store` writes a JSON document and the keychain. This file
records the shape the milestones grow into, so M4–M6 add code instead of re-deciding structure.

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

| crate | owns | now |
|---|---|---|
| `app` (`meshly` binary) | `State`, `view`, scenes, i18n catalogs, window chrome | real |
| `theme` | meshly's kit tokens for light/dark, the app's line icons | real |
| `engine` | the **only** crate that names `meshly-core`: the engine thread, identity, the pairing codec, typed commands and events | real |
| `net` | `reqwest` + cookie jar, the loopback sign-in handoff | typed contract, no dependency (M4) |
| `store` | one JSON document + keychain secrets | real (M2): atomic JSON write, `SecretStore` seam, worker thread |

Rules:

- **`app` talks to the engine only through `meshly-engine`'s types** (`Command`, `EngineEvent`,
  `ServiceKey`). Nothing else in the tree mentions `meshly-core`. This replaces the Tauri client's
  two-file drift (`client_toml.rs` mirroring the engine's config with `deny_unknown_fields` on both
  sides, plus a polled `status.json`).
- **`theme` is the only place a colour, radius or type size is written.** A view that needs a colour
  the kit has no slot for reads `meshly_theme::tokens(dark)`, never a literal `#rrggbb`.
- `store` is the only crate that touches the filesystem or the keychain. It exposes a blocking
  `Store::load_from` / `save_to` pair plus the `StoreIo` handle (jobs out, events back through the
  Rune waker) that the app actually uses, so no file write and no keychain call ever happens on the
  frame thread. `net` stays a dependency-free contract until M4.
- `engine` depends on `meshly-core` by pinned `rev` (`419f3cd…`, see `README.md`) and on `rune` for
  `task::serve`/`Waker`. It takes no dependency on the UI beyond those types: `app` cannot name
  `meshly_core_client`, and a test that compares the card's text with the identity file calls
  `meshly_engine::node_id`, not `meshly_core_client::node_id`.

## State

One `State` in `crates/app/src/state.rs`. Rune's model is a single state value and one
`fn view(&State, &mut Cx<State>) -> El`; handlers queue mutations between frames.

```rust
pub struct State {
    tab: Tab,                 // shell tab; never gated on sign-in
    locale: usize,            // resolved index into the i18n catalog
    sidebar: PaneState,       // the leading pane's width / collapsed flag (owned by rune-kit)
    engine: Engine,           // the meshly-core handle: phase, NodeID, control + consumer status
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

### How the UI talks to `engine` / `net` / `store`

```text
view            reads cached values only; never blocks, never awaits
  │
handler (.on_press/.on_pick) → engine.start() / engine.stop() / engine.send(Command) / store.save()
  │
poll(s, t, tx) → drains engine events into State, returns true when something changed
  │
next frame      view again
```

`AppSpec::setup` hands the engine the Rune waker; `AppSpec::poll` is one line —
`state.engine.poll()` — and returns whether anything changed. Starting the engine is a typed
`Command` pushed onto a channel, never a call that waits: the Overview button changes the phase to
`Starting`, and the frame after the engine answers shows the NodeID.

## The engine (M1)

```text
UI thread ── Job::Start(config) ──▶ rune::task::serve thread `meshly-engine`
                                       │  meshly_core_client::node_id(identity_path)   (blocking file read)
                                       │  meshly_core_client::run(config, cancel, events)  (own tokio)
                                       ▼
                              tokio runtime threads `meshly-engine-io`
                                       │  try_send(ClientEvent)
                                       ▼
                              translate → inbox ──▶ Rune waker ──▶ poll → State
```

- **One thread, one runtime, both long-lived.** `rune::task::serve` owns the thread and its
  `std::sync::mpsc` receiver; the tokio runtime is built lazily on the serve thread the first time a
  control plane is configured. Nothing in `run` ever runs on the frame thread.
- **Commands are values.** `Job::Start(EngineConfig)` / `Job::Stop` are `Send`, carry no references
  and are answered by events, never by a return value.
- **Events are batched.** The tokio pump translates `ClientEvent` into `EngineEvent` and appends to
  an inbox behind a `Mutex`; the UI's `poll` swaps the whole vector out. One wake per event, one
  frame per batch.
- **Status is authoritative.** Every `Status` snapshot replaces the previous one (control plane +
  one row per consumer); `Phase` is a lifecycle transition that is never replayed, so the channel is
  sized generously (`CLIENT_EVENT_BUFFER = 256`) as upstream asks.
- **Stopping joins.** `cancel` reaches `run`, which aborts and joins its tasks and closes the
  endpoint before returning; the serve thread blocks on that join, then reports `Stopped`. Dropping
  the app drops the job sender, and the serve thread's `Drop` performs the same join — a quit
  without Stop does not leave an endpoint behind.
- **Identity crosses as a string.** `node_id()` is meshly-core's call, so `identity.key` is read,
  generated and formatted in one place; the UI renders whatever it is given and never touches the
  file.

What is still missing by design: without a control plane in Preferences `EngineConfig::control` is
`None`, the control phase is `NotConfigured` and an Apply says so instead of dialling; with no
services configured `EngineStatus::consumers` is empty — never filled with placeholders.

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

## What M2 added

- **`engine` owns the tables.** `EngineConfig::services` is a typed `Services` value (`expose`,
  `statics`, `ssh`, `consume`, `ssh_forward`); `root_config` turns it into meshly-core's
  `RootConfig`, calls `validate()` and surfaces the message as `EngineEvent::ConfigError` instead of
  starting a half-configured engine. `Engine::apply_services` sends one job that tears the previous
  run down (cancel, join, endpoint closed) before binding anything new.
- **A test seam that the UI cannot reach.** `Engine::spy` records a `BuiltTables` read back out of
  the `RootConfig` the engine actually handed to `run`; the app's login-free flow test asserts the
  table shapes through it.
- **`app` draws the rows.** `state::merge_rows` merges the cloud and direct sources by
  `serviceKey(id, service)` (cloud rows first, as in the Tauri client); the Services page renders
  one switch per merged row plus the phase / transport / bound port / ssh hint the last engine
  snapshot reported. Secrets live in `State::secrets`, filled from the keychain by the store's
  worker and never written to the document.
- **`store` is real.** `<config_dir>/meshly-desktop/settings.json` with the Tauri client's own key
  names and row shapes, an atomic temp-file + rename write, the `SecretStore` seam
  (`KeychainSecrets` / `MemorySecrets`), and a migration of a Tauri-era plaintext secret into the
  keychain.
- **Preferences gained the self-hosted control plane** (server NodeID in the document, group token
  in the keychain). It is one self-contained surface so M5 can restyle it.

## What M3 added

- **Pairing decodes on the engine thread.** `Command::PairText` carries a pasted payload;
  `PairImage` carries clipboard bytes; `PairFile` carries a path, and the engine opens it (no file
  read on a frame). All three go to `meshly_core_client::pair` — the codec the CLI's `pair decode`
  runs — and come back as one `EngineEvent::Paired(PairOutcome)`: either a `PairedService` (the
  payload's fields plus `dsh`) or the codec's own message. `Engine::take_paired` is how `app`'s
  `poll` collects it, the same way `config_error` is collected.
- **Pairing needs no engine run.** The job decodes next to the identity read: no control plane, no
  endpoint, no runtime. A user with a fresh install and one code gets a row and a control plane.
- **The app owns the write.** `State::apply_pair_report` turns a `PairedService` into a
  `direct-connections` row (`direct-{server[:8]}-{service}`, kind `tcp`, the payload's bind or the
  service default), files the secret through `StoreIo` into the keychain, switches the row on and
  adopts the payload's control plane when none is configured — never over an existing one, which is
  reported as a mismatch instead. `PairEdit` is the sentence the card says afterwards, so "refreshed"
  and "adopted" are visible rather than inferred.
- **The card is on Services, not a modal.** Field + Import, Choose image…, Paste image, and a drop
  target for both a picture and a payload dragged as text; the report renders under the controls.

