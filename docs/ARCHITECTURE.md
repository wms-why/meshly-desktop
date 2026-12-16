# Architecture

M4 is the shell, a real engine, a real Services tab, pairing and the meshly-web account:
`meshly-core` runs in process, the Overview shows this host's NodeID, the Services rows draw the
engine's own status, a pairing code becomes a consumer row, signing in adds the account's devices and
cloud grants, and `meshly-store` writes a JSON document and the keychain. This file records the shape
the milestones grow into, so M5–M6 add code instead of re-deciding structure.

## Crates

```
              ┌──────────────────────────────────────────────┐
   UI thread  │ crates/app        State, view, scenes, i18n   │
              └───┬──────────────┬───────────────┬───────────┘
                  │              │               │
        ┌─────────▼────┐ ┌───────▼──────┐ ┌──────▼───────┐ ┌────────────┐
        │ meshly-engine│ │ meshly-net   │ │ meshly-store │ │meshly-theme│
        │ (meshly-core)│ │ (meshly-web) │ │ (disk+keychain)│ │ (kit tokens)│
        └──────────────┘ └──────────────┘ └──────────────┘ └────────────┘
```

| crate | owns | now |
|---|---|---|
| `app` (`meshly` binary) | `State`, `view`, scenes, i18n catalogs, window chrome | real |
| `theme` | meshly's kit tokens for light/dark, the app's line icons | real |
| `engine` | the **only** crate that names `meshly-core`: the engine thread, identity, the pairing codec, typed commands and events | real |
| `net` | `reqwest` + cookie jar, the loopback sign-in handoff | real (M4): session, devices, cloud rows and reported manual groups on its own thread |
| `store` | one JSON document + keychain secrets | real (M2): atomic JSON write, `SecretStore` seam, worker thread |
| `updater` | cookieless GitHub Releases checker, SHA-256 + Ed25519 verifier selecting a trust key by manifest `key_id` (multi-key `MESHLY_UPDATE_PUBKEY` set with legacy `v1` compatibility), atomic bundle/binary swap + `meshly-manifest` CLI | real: non-blocking worker thread, silent launch check + Preferences UI |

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
  frame thread.
- **Update manifests bind `key_id` into the Ed25519 signature.** `meshly-manifest` reads the active
  id from `MESHLY_UPDATE_KEY_ID` (default `v1`) and writes it top-level before signing;
  `MESHLY_UPDATE_PUBKEY` is either one legacy 64-hex key (mapped to `v1`) or a comma-separated
  `kid:64hex` trust set. Verification picks exactly the key named by the manifest's `key_id`
  (unknown/malformed `key_id` fails closed), while a manifest without `key_id` is accepted only
  when the trust set carries the legacy `v1` mapping. Rotation ships a client trusting old + new
  kids before switching the signing key id, then removes the old kid.
- **`net` and `telemetry` are the only crates that open a socket to meshly-web**, and both are
  gated on the connection mode (see [Connection model](#connection-model)). `net` owns the cookie
  jar (so the session has one home), the browser handoff and the four API calls; `app` maps its rows
  into the document and writes the cookie through `store`'s keychain seam. `net` never writes a
  file. Neither crate spells an origin: `net::defaults::FALLBACK_WEB_URL` and
  `telemetry::DEFAULT_BASE_URL` are the two constants, and both mirror meshly-core's
  `common::defaults` / meshly-web's `site-config.ts`.
- `engine` depends on `meshly-core` by pinned `rev` (`61c873a…`, see `README.md`) and on `rune` for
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
    net: Client,              // meshly-web client: session, devices, cloud rows (M4)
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
handler (.on_press/.on_pick) → engine.start() / net.sign_in() / store.save() …  (queue a job)
  │
poll(s, t, tx) → drains engine + net events into State, files the cookie through store, true on change
  │
next frame      view again
```

`AppSpec::setup` hands each thread the Rune waker (engine, store worker, net); `AppSpec::poll`
drains all three and returns whether anything changed. Every action is a typed `Command` pushed onto
a channel, never a call that waits: the Overview button changes the phase to `Starting`, and the
frame after the engine answers shows the NodeID; `net.sign_in()` changes the phase to `Waiting`, and
the frame after the browser callback shows the account.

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

What is still missing by design: with no services configured `EngineStatus::consumers` is empty —
never filled with placeholders. Whether the engine dials is decided by a group credential, not by a
service table: with no group it runs with the identity, stages the rows and reports
`ControlPhase::NotConfigured`; with a group, a self-hosted mode that names neither a URL nor a
NodeID is refused with a sentence naming the Preferences card rather than dialling nothing.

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
  `statics`, `ssh`, `consume`, `ssh_forward`); `client_config` turns it into meshly-core's
  `ClientConfig`. Every start validates it — a refusal is `EngineEvent::ConfigError` plus
  `Phase::Failed`, never a half-configured engine — and an apply builds and validates *before*
  tearing the previous run down, so a refused refresh leaves the working config running and the
  value that passed the check is the one `run` receives. A config with no group credential never
  reaches `run` (meshly-core has no scope key to dial with): the engine stays identity-only,
  records the staged tables and emits `EngineEvent::ConfigWarning`. Those tables are recorded
  **without validation** — with nothing to register there is nothing to refuse, so a malformed row
  is caught by the grouped apply that follows, not by the identity-only start.
  `Engine::apply_services` sends one job that replaces the run (cancel, join, endpoint closed, then
  the new config). The worker is the authority for both config events: `ConfigError` and
  `ConfigWarning` each carry `Some`/`None` and are emitted with their current value before every
  `Done`, so no refusal or staging warning survives the job that superseded it — a refused apply
  leaves the running config's staging warning in place.
- **A test seam that the UI cannot reach.** `Engine::spy` records a `BuiltTables` read back out of
  the `ClientConfig` the engine actually handed to `run`; the app's login-free flow test asserts the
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
- **Preferences gained the connection card** — one setting with two modes, described under
  [Connection model](#connection-model). It replaced the separate self-hosted NodeID form.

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

## What M4 added

- **`net` is real, and it owns the session.** One `reqwest::Client` with one `cookie::Jar`, on a
  `rune::task::serve` thread with its own tokio runtime. `Command`s go out (`SignIn`, `Refresh`,
  `Register`, `RestoreCookie`, `SignOut`, …), `Event`s come back through the inbox + waker pair the
  engine and store already use, and `Client::poll` applies each one to the cached mirror so a view
  never reads an event queue.
- **Sign-in is the loopback handoff, unchanged from the Tauri client's shape.** Bind
  `127.0.0.1:0`, open `{base}/login?client=meshly-client&callback_port={port}`, read the one-shot
  token off the browser's `GET /auth/callback`, exchange it for the session cookie at
  `POST /api/auth/handoff/exchange`. The difference is *where the cookie lands*: in this client's
  own jar, not in a WebView's.
- **The handoff is a task, not a blocking command.** It waits up to 60 s for a browser, so it runs
  on the runtime while the serve thread stays free to take `CancelSignIn` or a second `SignIn`. Every
  request sets `Origin` (better-auth 403s a cookie-bearing POST without it) and every deadline is a
  typed failure rather than a hang.
- **The jar is persisted as a secret, not as a file.** `Client` exports the jar's `Cookie` header
  when it changes; `State::sync_net` files it under `session/meshly-link` through the store worker.
  The next launch hands it back with `Command::RestoreCookie` before the first probe, which is what
  "session restore" means here — and sign-out (or a dead session) erases it.
- **The app maps cloud rows, `net` does not.** `GET /api/me/services` yields
  `deviceId/service/kind/targetNodeId`; `State::cloud_row` turns that into a `CloudRow` with the
  friendly local port for its kind, and the existing merge puts it ahead of typed rows under the same
  `serviceKey(id, service)` rule. `kind` is a string on the wire (a future provider kind must not
  break the client): anything but `static`/`ssh` is consumed as `tcp`.
- **Devices are a page, not a menu.** The Devices tab lists `GET /api/me/devices` (registration day
  and last-seen day, formatted in `app` from unix ms — no date crate), and registers this Host with
  the NodeID the **engine** loaded plus a typed name. Without a session the page is a sign-in card;
  Preferences carries the account block (who is signed in, the origin, sign-out) and the same handoff
  controls.
- **Manual groups are reported, not managed.** Manual groups stay local (`name`/`kind` in
  `settings.json`, password or legacy token in the keychain). After an authenticated refresh or a
  local add/remove while signed in, the app sends `PUT /api/groups/reported` with
  `{ groups: [{ name, scopeKeyPrefix }] }` (capped at 200): password groups derive meshly-core's
  scope key and report only its redacted 10-character prefix; legacy token groups have no derived
  key and are omitted. `GET /api/groups` answers `{ ok, groups: [{ name, scopeKeyPrefix,
  updatedAt }] }` and is the read-only set the Devices page draws — no role, members or device
  counts. Reports are best-effort and never block the frame thread or touch local state.
- **The web origin is a document key with a control.** Preferences → Connection parses what was
  typed (`Endpoint::try_new`: scheme, host, no query), stores it as `connection.webUrlOverride` and
  hands it to `Client::set_endpoint`, which drops the jar and tells the app to erase the persisted
  cookie — one origin's session is not another's. Empty means the build's default rather than a
  stored copy of it, so a fresh document and a reset document are the same document.
- **The test seam is `Client::inject`.** The app's headless tests and the `--scene` previews put a
  session, a device list and cloud rows in place as events, so the UI is exercised without a network;
  the wire itself is covered by `crates/net/tests/wire.rs`, which runs the real client against a real
  loopback HTTP server.

## What M5 added

- **Logs are output and display, separated.** `crates/engine/src/logs.rs` owns the output side and
  is always on, independent of the UI: `main` installs the one process-wide `tracing` subscriber
  early (`State::setup` calls the idempotent install again safely). Diagnostics go to **stderr**
  (never stdout, which headless tooling owns) and, in a normal app run, to a rolling daily UTC file
  `<config_dir>/meshly-desktop/logs/meshly-YYYY-MM-DD.log` kept for seven days. Headless/tooling
  runs disable the file sink and default stderr to `WARN+`; tests never touch the developer's
  config directory. An explicit `RUST_LOG` always overrides the mode default. Every record uses the
  one single-line format `YYYY-MM-DDTHH:MM:SS.mmmZ LEVEL [source] target: message`, shared by
  stderr, the file and clipboard copy: `\r`, `\n`, every other C0 control character, DEL and `\` are
  escaped and parsed back exactly, and `Line` buffers raw bytes and decodes UTF-8 once so a
  multi-byte character split across `tracing` writes never corrupts. `Format<Full>` has no knob to
  omit an entered span scope, so a future `#[instrument]` would prefix every record with its span
  name; no span is entered today and a test pins that behaviour. The single writer thread
  `meshly-log-file` (a bounded `sync_channel`, records sent best-effort, control commands sent with
  a bounded wait and a pending fallback so a stalled disk cannot block the frame thread) owns
  rotation, cleanup, history reads and the active streaming viewer. `OpenViewer` flushes queued
  records, tail-reads each day file from the end newest-file-first across days (only the requested
  lines, respecting a session clear watermark and the disjoint history key space above live keys),
  sends one `ViewerSnapshot`, then streams live records with no gap or duplicate; when the bounded
  live channel fills, later lines are dropped and one warning record names the count once delivery
  resumes. `CloseViewer`, `ClearViewer`, `Flush` and `Shutdown` control the session; a writer that
  does not ack shutdown is detached instead of joined forever. Write and read errors are split: a
  failed append drops the handle and retries after a backoff, surfacing only after repeated
  consecutive failures, while history reads still return every readable record; an unreadable day
  file is skipped and named in a partial notice rather than emptying the snapshot. On unix the log
  directory is created `0700` and files `0600`, at creation only (existing paths are never
  chmod-ed). Clear is session-scoped and never deletes files: it advances the watermark and
  reopens the open dialog's viewer on that cleared baseline, dropping the old viewer and any live
  backlog already queued in it, while a fixture with no viewer opens none. There is no permanent
  in-memory inbox for the UI. The display side lives in `State`: `logs_open` starts false,
  `open_logs()` opens the lazy viewer and shows a loading state until the snapshot arrives, `poll`
  drains it only while open (closed means zero log work and zero repaints), and `close_logs()`
  drops it. `State::logs` is still a 2000-record virtualized ring with a stick-to-bottom tail; copy
  calls `logs_text()` at press time using the shared formatter. A process where another subscriber
  already owns `tracing` says capture is unavailable in the dialog instead of panicking. No page
  draws log lines by default.
- **No invented traffic numbers.** `meshly-core` publishes `forwarded_streams`, not bytes, so a live
  consumer row says "N streams" — the same figure the Tauri client showed. The unused
  `EngineEvent::Traffic` variant was removed instead of being kept for a number nothing produces.
- **⌘B is a window binding, not a global shortcut.** `App::on_key_capture` takes primary+B before
  focus routing, so it works while a text field has focus; every other key falls through. Ctrl+B on
  macOS stays the field's "back one character".
- **`crates/app/src/system.rs` is everything outside the window.** Launch at login (`rune::login_item`
  on a `task::spawn`, answer through an inbox + wake, the OS's answer is what the switch shows), the
  tray (created on the main thread, one frame after the window frame is filed — see M6; its handler
  queues a `TrayAction` that `poll` applies, so the tray drives `Engine::start`/`stop` rather than a
  second copy of them), and notifications (`rune-notify`, posted off-thread, skipped while the app is
  focused, withdrawn when a tunnel recovers). None of the three runs headless, which is why
  `cargo test` and `--snap` never touch the desktop.
- **One process per app.** `rune::single_instance(link.meshly.client)` is the first thing `main` does
  outside a headless run, so a second launch raises the running window instead of starting a second
  engine — `open meshly.app` while it runs included (measured: one process, the second `open`
  returns).
- **The window reopens where it was.** `main` asks `rune_mac::saved_size` for the frame AppKit
  autosaved last launch and opens there (headless runs keep the fixed size, so a capture never
  depends on what a previous real launch did).

## What M6 added

- **The bundle is a script, not a project file.** `scripts/mac-app` builds the binary, stages
  `meshly.app` beside its destination, writes `Contents/Info.plist`, copies
  `crates/app/assets/AppIcon.icns`, signs, verifies, and moves the bundle into place in one rename so
  a failed build never leaves a half-written app where LaunchServices looks. `--install` puts it in
  `~/Applications` (quitting a running copy first) and opens it; `--debug` keeps Rune's
  `--snap`/`--tree` flags in the bundled binary.
- **The identifier is the Tauri client's, `link.meshly.client`.** macOS keeps a login item
  (`SMAppService`) and a notification identity per bundle id, so an upgrade adopts what the person
  already granted instead of leaving a stale registration behind and asking again. The same string is
  `system::APP_ID`, the single-instance name and the tray's Linux name.
- **Ad hoc by default, Developer ID by request.** An unsigned-identity bundle runs where it was built;
  Gatekeeper does not vouch for a copy that travels. `--sign "Developer ID Application: …"` signs with
  `--options runtime --timestamp` (the hardened runtime, which a notarised build must carry), and
  `--notarize <profile>` submits with `notarytool --wait`, staples the ticket and runs the same
  `spctl --assess` another Mac would. No entitlements: the app opens no camera or microphone, ships no
  JS runtime (no JIT exception), and reaches the network through Rust HTTP and raw TCP, so there is
  no ATS dictionary either.
- **Unsandboxed on purpose.** It listens on a loopback port for the sign-in handoff and tunnels TCP,
  which the sandbox is designed to prevent; a Mac App Store build is not a goal, so the bundle is a
  Developer ID one.
- **The icon is generated from a committed master.** `crates/app/assets/icon.svg` (the ember squircle,
  copied from the Tauri shell's `icon-source.svg` — change one, change both) is rendered by
  `scripts/make-icon` into ten sizes through `sips` (CoreSVG rasterises the SVG at each size; the
  browser-and-screenshot route it replaced silently mislaid some sizes) and packed with `iconutil`.
  Each size is drawn from the vector, and every render passes `scripts/check_icon_png.py` — correct
  pixel size, non-empty, artwork centred and filling the canvas. macOS composes the `.icns` into its
  icon plate and picks one representation per display size, so a single bad rep (an empty 128 px, a
  256 px drawn shifted right) surfaces as a clipped, off-centre Dock icon. The `.icns` is committed,
  so a build never needs any of this. The same master also yields `AppIcon.ico` for Windows
  (`scripts/make_ico.py` packs the sizes into the container:
  bitmaps up to 128 px, the 256 px entry as a PNG), which `crates/app/build.rs` compiles into the
  `.exe` through `assets/meshly.rc` and `main` names with `rune::set_app_icon_resource` — Explorer
  and a shortcut read the file's resource, the taskbar and Alt+Tab the one Rune names.
- **The window frame is filed before the tray exists.** `rune_mac::remember_frame` gives the autosave
  name to *every* `NSWindow` and the last one wins the defaults key; the tray's status-bar window is
  one of them, and the first attempt saved its 38×33 frame instead of the window's 1000×680. So
  `System::poll` names the window on its first frame (when the app's own window is the only one) and
  installs the tray one frame later, retrying once and then choosing the tray over the nicety.
  Measured both ways: 38×33 with the tray first, 1000×680 after.

## Connection model
One setting decides which control plane the engine dials and whether the official deployment may be
contacted at all. It lives in `settings.json` as `connection` (`meshly-store`), is drawn by one
Preferences card, and is the only thing the app needs to know about servers.

- **Two modes, one protocol.** `ConnectionMode::Official` (the default, and what "nothing
  configured" means) and `ConnectionMode::SelfHosted`. The engine turns the document into a typed
  `ServerTarget`; official becomes **no `[server]` table at all**, so meshly-core resolves the
  control plane from its own default discovery URL, and self-hosted becomes
  `[server] url / node_id / addrs / relay_url`. The app never assembles a NodeID for the official
  plane, and never duplicates meshly-core's resolution logic.
- **Migration is lossless and one-way.** `Store::migrate_connection` folds the old `control-plane`
  table (a `server_node_id` → `self_hosted`) and the old `worker-url` key (→ the official web
  override) into `connection`, then stops writing them.
- **Self-hosted means zero official traffic.** `connection.uses_cloud()` gates both outbound
  workers in the same frame: `Command::SetEnabled(false)` stops `net` (no sign-in, no cookie, no
  device or group call) and `State::effective_diagnostics()` = process opt-outs && `uses_cloud()` &&
  `store.diagnostics_enabled()` stops `telemetry`. `crates/net/tests/wire.rs` asserts that a
  disabled client sends nothing.
- **Trust is meshly-core's, and a change needs a human.** `EngineStatus::connection` passes
  meshly-core's `mode` / `source` (`live` / `cached` / `static`) / `trust` (`pinned_by_config`,
  `verified_signature`, `tofu_first_use`, `tofu_matched`) straight through. A
  `DiscoveryError::TofuMismatch` stops the engine and becomes `EngineEvent::TofuMismatch`, which
  Overview and Preferences render with both fingerprints; only `Command::TrustServer` re-fetches,
  verifies, pins as TOFU and reconnects.
- **Invites come from meshly-core's codec.** `meshly_core_common::invite` decodes `meshly2.` (and
  legacy `meshly1.`) `server` / `group` / `service` codes — text, file, clipboard image or dropped
  image — on the engine thread. `State::import_invite` applies the result, keeps a group password in
  the keychain, and refuses a code naming a *different* self-hosted server unless the user switches
  explicitly (the card says which).

## Diagnostics telemetry

`crates/telemetry` (`meshly-telemetry`) is a fourth `rune::task::serve` worker next to the engine,
the store and `net`: its own thread (`meshly-telemetry`), its own tokio runtime, `Command` in,
`Event` out through the Rune waker, drained in `app`'s `poll`. `State` holds the handle; no view
touches it and nothing in it ever blocks or awaits on the frame thread.

- **It has no session and no cookie jar.** The crate builds its own `reqwest::Client` with the
  `cookies` feature deliberately *not* enabled, so diagnostics cannot pick up the web session `net`
  owns. Requests are `POST {base}/api/telemetry` with a JSON body and nothing else, where `base` is
  `telemetry::DEFAULT_BASE_URL` (one constant, mirroring meshly-core's `common::defaults`). It is
  switched by the same predicate as `net` — `State::effective_diagnostics()` — so a self-hosted
  install sends nothing, while the Preferences row keeps recording the user's choice.
- **What it sends.** Five event kinds only: `session` (once per process start), `panic` (scrubbed),
  `error` (a closed `(src, code)` pair with a count), `timing` (a closed set of named durations)
  and `usage` (counts for a closed set of feature keys, with no timestamps). Batching: 20 events or
  30 s, one request in flight, 5 s timeout; a failed batch is dropped and counted, never spooled.
- **The store owns the `install` id.** A random UUID v4 (`install-id` in the JSON document,
  generated on load for a document that predates the key) is the only persistent identifier in the
  system, and it exists so the server can count devices rather than sessions. It is never derived
  from the NodeID, the identity key, the machine or the account. The telemetry crate only receives
  the string; it owns no filesystem access.
- **The panic hook is synchronous within two seconds.** `main` installs it once: it chains the
  previous hook (the message still reaches stderr), scrubs `msg` + `basename:line`, and waits up to
  2 s for one flush, because a panicking process may die before an async batch would land.
- **Opt-out is two switches.** `MESHLY_DIAGNOSTICS=0` (also `off`/`false`) at startup, plus the
  Preferences row (“Send crash and error reports”) stored as `diagnostics` in the document. Off
  clears the queue and stops every request, so even `install` is not sent. Headless runs
  (`--snap`, `--tree`, `cargo test`) are off by construction.
- **Red lines.** No NodeID, service name, `shared_secret`, group token, pairing payload, account or
  user id, e-mail, IP address, port, absolute path, file contents or tunnel traffic, in any field.
  Every free-text field goes through `scrub` before it is queued; usage keys are compile-time
  constants and anything else is dropped client-side. `crates/engine` is untouched: the durations
  come from timestamps the engine already publishes plus `Instant`s `State` takes when it queues a
  command.
- **Failures are silent.** A dropped batch is one log-pane line at most — never a dialog, never a
  blocked frame. The updater and store workers report their own durations through the crate's
  process-wide helpers (`record_timing` / `record_error`), so they need no handle on `State`.
