# meshly-desktop

meshly's desktop client, written in Rust against [Rune](https://github.com/anomalyco/rune) — a
GPU-rendered, retained-mode, single-threaded-frame UI framework — and driving `meshly-core`
**in process** for P2P tunnelling: no sidecar, no `status.json` polling, no hand-mirrored engine
config.

This is **M6: the app bundle.** The shell, its four tabs, the theme and the i18n catalogs are real;
the engine runs `meshly-core` on its own thread, loads this host's identity through it and shows the
real NodeID; the Services tab publishes, consumes and draws the engine's live status; a pairing code
becomes a consumer row; signing in through the browser adds this account's devices and the services
other people shared with it; Preferences owns launch-at-login, the Worker URL, the log and the About
block; the tray, notifications and the single-instance guard are in; and `scripts/mac-app` builds,
signs and notarises `meshly.app`. No dsh feature, no camera capture — both are fixed product
decisions.

M5–M6 added what surrounds it: the login item, the tray, notifications and the single-instance guard
(`crates/app/src/system.rs`), the log dialog fed by the process-wide `tracing` bus, and a signed
bundle with an icon. [`docs/parity-checklist.md`](docs/parity-checklist.md) is the row-by-row
account of what is real.

M4 adds the account: `crates/net` is a real client for meshly-web — one `reqwest` cookie jar, the
loopback sign-in handoff, and the four calls the UI needs. Signing in happens in the system browser;
what comes back is a session cookie, which is filed in the keychain like any other secret so the next
launch restores the session without a browser round-trip. The Devices tab lists and registers hosts,
and cloud grants fold into the one consume list.

## The engine

`crates/engine` is the only crate that names `meshly-core`. It owns a long-lived
`rune::task::serve` thread with its own tokio runtime; the UI sends `Send` commands and `poll`
drains the events that come back through the waker `AppSpec::setup` hands the app. The frame thread
never reads a key file, opens a socket or awaits anything.

* **Identity** is `meshly-core`'s: `<config_dir>/meshly-core/identity.key` (macOS:
  `~/Library/Application Support/meshly-core/identity.key`), loaded through
  `meshly_core_client::node_id`, which generates and persists the key on first use. The string the
  Overview card shows is the one `meshly-core-client id` prints for that file — the GUI never reads
  the key itself and never formats a NodeID of its own.
* **Start / Stop** is the button in the identity card. Starting loads the identity, validates the
  config and — when a group is joined — opens the control-plane session; stopping joins the engine
  thread, which returns only after every task it spawned and its endpoint are gone. A launch starts
  the engine by itself when `connection.autoStart` is on (the default), after the keychain answers;
  a manual Start or Stop always wins, and a capture, a script or `cargo test` never starts one.
  Signing in is an account, not a control plane: it does not start the engine either.
* **Services never gate the engine.** Whether the client can dial is decided by a joined group (a
  `[[join]]` credential or the legacy token), not by a service table. With no group the engine runs
  with the identity and stages the rows, and both the Services bar and the Overview say they are not
  active yet, instead of refusing the whole client; a config that cannot start (a missing static
  root, a contradictory control plane) comes back as a message instead of a silent idle app.
* **The control plane** is one setting with two modes (`settings.json` → `connection`).
  *Official* is the default and needs nothing typed: `meshly-core` resolves the control plane from
  its own default discovery URL and pins what it finds, so a fresh install joins the mesh with no
  NodeID anywhere in the UI. *Self-hosted* names a server the user runs — a discovery URL, a
  NodeID, or both — from **Preferences → Connection** or from an imported `meshly2.` code. The
  engine turns either into a typed `ServerTarget` (official becomes *no* `[server]` table at all)
  and runs the full `meshly_core_client::run` loop in process; `EngineStatus::connection` reports
  meshly-core's own `mode` / `source` / `trust` words unchanged. A web session is **not** a control
  plane: it grants devices and services, not a server to dial. When a self-hosted server's identity
  changes, the engine stops with `EngineEvent::TofuMismatch` and only **Trust and reconnect**
  (`Command::TrustServer`) moves the pin.

Status plumbing (control state, per-consumer phase / transport / bound port) is in `State` end to
end, and the Services rows draw it from the engine's snapshots — no polling anywhere.

## Services (M2)

The Services tab is fully usable signed out.

* **Direct connections** (consumer side): provider NodeID + service name + kind (`tcp` / `static` /
  `ssh`) + SSH user + local bind, each with an enable switch. Rows live in `direct-connections`
  and their switches in `enabled-services`, keyed by `serviceKey(id, service)` exactly as the
  Tauri client keyed them.
* **Publishing** (provider side): a static folder (folder picker, "list directory" flag) and an
  SSH server (address, login hint, keep-alive).
* **Consume**: the merged list — cloud rows from the account plus direct rows, one row per service
  key, one switch per row — with the live status the engine reports: phase, transport, the port it
  actually bound, and the `ssh -p …` hint for a forwarded SSH row. A cloud row also gets the
  secret control, because it has no form of its own anywhere else.
* **Secrets**: one HMAC `shared_secret` per service, generated in the GUI, kept in the system
  keychain behind a seam, never in the JSON document, with a copy button (it is the only way a
  user gets the secret to another device).
* **Apply** refreshes the engine's config from the store; when the engine is already running the
  button reads **Apply changes** and the run is replaced in process (same identity, same document).
  Changing a toggle or a field marks the configuration dirty and the bar says so. Validation happens
  before the old run is torn down: a config the engine will not accept comes back as a message and
  the configuration that was working keeps running — the bar says *previous configuration* rather
  than repeating the rows on screen back as if they were live.

## Pairing (M3)

A pairing code is the no-account way to become a consumer: it carries one service, that service's
shared secret, and the control plane's server NodeID and group token. The Services page accepts it
four ways — paste the text, pick the screenshot, drop the picture on the card, or copy an image and
press Paste — and all four go to the same decoder.

* **One codec.** Decoding is `meshly_core_client::pair`, the same code the CLI's `pair decode` runs,
  so there is one payload version and one set of validation rules (including "the suggested bind
  must stay on loopback"). The engine crate is where that call lives; `app` never names it.
* **Off the frame thread.** Text, clipboard bytes or a path go to the engine thread as a `Command`;
  the QR is detected there, and the answer comes back as `EngineEvent::Paired`. A photograph of a
  code costs the engine a few milliseconds and the window no frame.
* **The row.** `direct-{server[:8]}-{service}`, kind `tcp`, the payload's suggested bind or the
  service's default, and the secret filed in the keychain — never in the document. An existing row
  for the same `(server, service)` keeps the address the user already chose and gets the new secret,
  which is what makes re-pairing after a rotation work without re-pointing a live tunnel.
* **The control plane.** With nothing configured, the payload's `srv`/`grp` are adopted (NodeID in the
  document, token in the keychain), so a fresh install works from the code alone. A configured
  control plane is never overwritten: a code for another server is imported and the card says the two
  disagree. (The Tauri client dropped the payload's group token and relied on its own control plane.)
* **No dsh.** A payload for a `dsh` host still becomes a row — it is an ordinary tunnel — but this
  client has no session window to offer, and the card says so. That is the whole dsh story here.

## The account (M4)

`crates/net` is the client for meshly-web and, with `crates/telemetry`, the only place a socket to
it is opened. The origin comes from `meshly_net::defaults` (`FALLBACK_WEB_URL`, moved by
`MESHLY_DEFAULT_WEB_URL` / `VITE_MESHLY_WEB_URL` at build time and by `connection.webUrlOverride`
per install) — no view, fixture or document carries a domain. It owns a `rune::task::serve` thread
with its own tokio runtime, one `reqwest::Client` and one cookie jar; the UI sends `Command`s and
drains `Event`s in `poll`, exactly like the engine. In **self-hosted** mode
`Command::SetEnabled(false)` stops it outright — zero requests to the official deployment, asserted
by `crates/net/tests/wire.rs` — and `State::effective_diagnostics()` silences telemetry in the same
frame.

* **Sign-in is a browser round-trip.** `Command::SignIn` binds `127.0.0.1:0`, opens
  `{base}/login?client=meshly-client&callback_port={port}` in the system browser, and waits up to 60
  seconds for the browser to land on the loopback with a one-shot handoff token. That token is
  exchanged at `POST /api/auth/handoff/exchange`, which sets the session cookie **on this client's
  jar**. The card shows the phase (waiting / exchanging / failed) and keeps the login URL, so "open
  the browser again" and "copy the link" work when the tab is lost. No password field exists in this
  app, by design.
* **The jar is the session.** There is no token in a settings file. `GET /api/auth/get-session` is
  the probe, and its answer is what [`meshly_net::Session`] reflects. A 401 is "signed out", not an
  error banner.
* **Session restore** is the keychain: the jar's `Cookie` header is filed under
  `session/meshly-link`, handed back with `Command::RestoreCookie` on the next launch, and erased on
  sign-out (or when the probe says the session is gone). That is the same `SecretStore` seam the
  service secrets use — no new storage, and nothing in `settings.json`.
* **Devices.** `GET /api/me/devices` lists them; `POST /api/devices/register` registers this Host
  with the NodeID the **engine** loaded (never re-typed) and a name. A refusal with a reason
  (`duplicate-iroh-node-id`) is shown as the server's own sentence.
* **Cloud rows** from `GET /api/me/services` are mapped to consume candidates by
  `State::cloud_row` (`deviceId`/`service` is the key, the kind picks the friendly local port) and
  merged ahead of typed rows by the same `(id, service)` rule. They carry a "via cloud" badge and a
  secret control of their own — the cloud grants *access*, the shared secret still travels out of
  band, exactly as it does for a typed row.

Without a session the Devices tab is a sign-in card, the Services tab simply has no cloud rows, and
every other surface is unchanged: the shell is never gated on sign-in.

`crates/net/tests/wire.rs` runs the real client against a fake meshly-web — a real HTTP listener
that mints a session cookie, serves both lists, refuses a duplicate NodeID and 401s a reused
handoff token — so the handoff, the cookie, the probe and the mapping are exercised without a
network.

### Store keys

`<config_dir>/meshly-desktop/settings.json`, written atomically from the store crate's own worker
thread:

| key | holds |
|---|---|
| `enabled-services` | which consumer rows are on, keyed by `serviceKey(id, service)` |
| `direct-connections` | direct rows: `id`, `service`, `kind`, `targetNodeId`, `localBind`, `user`, `keepaliveSecs`, `createdAt` |
| `ssh-servers` | published SSH rows: `name`, `local_addr`, `user`, `keepalive_secs`, `enabled` |
| `static-folders` | published folders: `name`, `root_dir`, `allow_directory_listing` |
| `connection` | the connection model: `mode` (`official` / `self_hosted`), the official-mode `webUrlOverride` / `serverUrlOverride`, and `selfHosted` (`url` / `nodeId` / `addrs` / `relayUrl` / `label`) |
| `locale`, `theme` | as before |

The pre-`connection` `control-plane` table and `worker-url` key are read once by
`Store::migrate_connection` (a document that had a `server_node_id` becomes `self_hosted`; a
`worker-url` becomes the official web override) and are never written again. Group credentials —
a `[[join]]` password, or the legacy single group token — are keychain secrets, not document
fields.

Secrets are **not** in the document. They are filed in the OS keychain under the service name
`meshly-desktop/<reference>` (Rune's credential store keeps one item per service name, so the row
identity is part of the service name) with the account `shared_secret`. The one non-shared secret is
the web session cookie at `session/meshly-link`: it is there so a launch can restore the
session, and it is erased on sign-out. A Tauri-era document that
still carries a plaintext `shared_secret` / `sharedSecret` is migrated into the keychain on load
and the field is dropped on the next write.

### The live test

`crates/engine/tests/live_server.rs` starts a real `meshly-core-server`, points a provider engine
(exposing a local TCP listener) and a consumer engine at it, and asserts the consumer reaches
`Live` with transport `direct` on a port that really accepts a connection. It is `#[ignore]`d
because it needs a server binary:

```sh
cargo build --manifest-path ../meshly-core/Cargo.toml -p meshly-core-server
cargo test -p meshly-engine --test live_server -- --ignored --nocapture
```

The server binary is found at `../meshly-core/target/debug/meshly-core-server` (relative to this
crate, which is where a test binary's working directory points); set `MESHLY_CORE_SERVER` to use one
from anywhere else.

## Settings and diagnostics (M5)

Preferences holds what this build talks to and what it is doing.

* **Appearance** — the three-state theme (resolved per frame, native chrome included) and the
  language, both remembered.
* **Connection** — one card, two modes. *Official* needs nothing filled in; its two optional
  overrides (web origin, control-plane discovery URL) are checked by `Endpoint::try_new` (scheme,
  host, no query), and a different web origin drops the jar **and** the persisted cookie — the row
  says so before it is pressed. *Self-hosted* takes a discovery URL and/or a NodeID plus optional
  dial hints and a relay URL, and switching to it disconnects the account service entirely. The
  card shows what meshly-core resolved (`mode · live discovery / cached document / pinned
  identity`, and how it is trusted), carries the legacy group token field for a server that still
  hands one out, and is where a TOFU warning lands with both fingerprints and **Trust and
  reconnect**.
* **Account** — who is signed in, sign out, and the handoff's controls while a browser round-trip
  is in flight (the same block the Devices tab draws).
* **Log** — a small card with **Open log**, which opens a non-modal dialog showing the live tail
  of a process-wide log bus. In process there is no stderr to read, so `crates/engine/src/logs.rs`
  installs one `tracing` subscriber for meshly-core's libraries, the engine's lifecycle lines and
  the app's own page logs (classified `app` / `engine` / `core`). The app keeps the last 2000
  records in a virtualized, stick-to-bottom list, copies them as `LEVEL target: message`, and clears
  them; production also appends to a daily rolling file under `<config_dir>/meshly-desktop/logs/`
  kept for seven days.
* **System** — launch at login, as the OS reports it: the switch shows the OS's answer (including
  "waiting for approval in System Settings", with a button that opens that pane), and an unbundled
  debug build says only a built `.app` can register rather than flipping a switch that does nothing.
* **⌘B** (Ctrl+B off macOS) collapses the sidebar from any focus, through the window's
  `on_key_capture` hook — the same toggle as the button, so a half-typed form keeps its state.

Outside the window, `crates/app/src/system.rs` owns three OS integrations, each of which is a
no-op in a headless run:

* **A tray icon** whose menu is the engine's phase, the live tunnel count, Start / Stop, Open and
  Quit. The native handler only queues an action; `poll` applies it through the same
  `Engine::start` / `stop` the window's button uses, and the menu is rebuilt only when its content
  would change (so switching language relabels it).
* **One process per app**: `rune::single_instance` in `main`, so a second launch brings the running
  window forward instead of starting a second engine.
* **Notifications** for a tunnel that *becomes* failed (and an engine failure), suppressed while the
  app is focused, withdrawn when the tunnel recovers, silent unless the system adds a sound.

A live consumer row also reports `N streams`: the one live figure `meshly-core` publishes
(`forwarded_streams`), which is what the Tauri client's "N streams" line showed. There is no byte
counter in the engine, so there is no fabricated one here.

Status of every feature the Tauri client has: [`docs/parity-checklist.md`](docs/parity-checklist.md).
What is left on the usability side, and in what order: [`docs/usability-roadmap.md`](docs/usability-roadmap.md).

## Packaging

```sh
scripts/mac-app                       # release build -> target/meshly.app, ad hoc signed
scripts/mac-app --debug               # debug binary (keeps --snap/--tree in the bundle)
scripts/mac-app --install             # …and put it in ~/Applications, then open it
scripts/mac-app --sign "Developer ID Application: …" --notarize meshly
scripts/make-icon                     # re-render AppIcon.icns/.ico from assets/icon.svg
```

The bundle carries the Tauri client's identifier (`link.meshly.client`), so upgrading keeps the
login item and the notification identity macOS stores per app. Ad hoc signing runs the app on the
Mac that built it; a copy that travels needs a Developer ID signature and a notarisation ticket —
create the `notarytool` profile once with `xcrun notarytool store-credentials meshly --apple-id … …
--team-id …`, then pass its name to `--notarize`. `scripts/mac-app --help` lists the rest
(`--version`, `--build`, `--bin`, `--out`).

Not sandboxed, and not Mac App Store: the app listens for the sign-in handoff and tunnels TCP by
design, and the bundle is signed for Developer ID distribution.

## Rune pin

| | |
|---|---|
| Repository | `https://github.com/anomalyco/rune` |
| Branch | `dev` |
| **Pinned rev** | **`a970c2bb441da824481bcef1c7b738a0b6bc6eea`** (2026-12-22) |
| Toolchain | Rust `1.99.1` (`rust-toolchain.toml`), edition 2024 |

Every Rune dependency **and every `[patch.crates-io]` entry** in `Cargo.toml` carries that same
`rev`. Cargo does not inherit patches from a git dependency: one line drifting means two copies of
Rune, or a patch silently not applied. Verify with `scripts/check_rune_pins.py
scripts/mac-app        the bundle: build, Info.plist, icon, sign, notarise, install
scripts/make-icon      assets/icon.svg -> assets/AppIcon.icns + AppIcon.ico (sips rasterises each
                       size, scripts/check_icon_png.py checks it, iconutil packs the .icns and
                       scripts/make_ico.py the .ico)` (bump procedure:
[`AGENTS.md`](AGENTS.md)).

## Build

```sh
cargo build            # target/debug/meshly
cargo build --release  # release drops Rune's headless tooling flags unless `tooling` is enabled
```

First build compiles Rune's stack (wgpu, winit, parley, accesskit) and takes a while; afterwards
incremental builds are seconds.

With [rune-cli](https://github.com/anomalyco/rune/blob/dev/crates/rune-cli/README.md) installed
(`cargo install --git https://github.com/anomalyco/rune --rev af7e2ae2b4fa560a7aa05356e74c32f0a46aabb6 rune-cli`):

```sh
rune dev                # hot-patch view bodies (dx 0.7.10) or watch-and-restart
rune check --pins-only  # the same pin check as scripts/check_rune_pins.py
```

Hot patching needs the `hot` feature on the binary (`crates/app/Cargo.toml`, `hot = ["rune/hot"]`,
what `rune new` writes) and `[profile.rune-hot]` in the workspace root; both are present. Without
them `rune dev` silently degrades to watch-and-restart.

Linux additionally needs `libxkbcommon` and `libwayland-client` (see Rune's `crates/rune/README.md`
for the per-distro package names).

## Run

```sh
cargo run                                     # opens the window
cargo run -- --scene preferences              # opens on the Preferences tab
cargo run -- --scene light --theme light      # light appearance
cargo run -- --list-scenes                    # every named scene
```

Named scenes: `overview`, `services`, `services-preview`, `share-preview`, `devices`,
`devices-account`, `devices-preview`, `preferences`, `preferences-waiting`, `logs`,
`preferences-update`, `light`, `dark`, `en`, `zh`. (`en`/`zh` matter on a machine whose language is
the other one: the app follows the OS on first launch.)

The `-preview` scenes seed their rows **in memory only** — no file write, no engine thread, no
network, no secret leaves the process — so a reviewer can look at a populated page without the app
touching their own settings:

- `services-preview` — every Services form filled in, one published endpoint, a live SSH row and a
  live HTTP row (so Open and its `ssh` counterpart are both in the picture), and the share panel.
- `share-preview` — one published endpoint with its share panel open and ready: the invite code, the
  QR at the size it really draws, and every way to take it to another device.
- `devices-account` — the Devices page signed in, with the account's devices and one cloud service.
- `devices-preview` — the Devices page with the removal confirmation open on **this** machine, which
  is the row that earns the extra "unbinds this host" sentence.

The `overview` scene starts the engine and waits for its identity, so a snapshot of it shows this
machine's real NodeID instead of "not connected yet"; every other scene leaves the engine stopped.
A tooling run (`--snap`, `--tree`, `--script`) follows `--theme` rather than the stored preference
and writes nothing to the settings document.
`cargo run` with no scene starts stopped too — pressing **Start engine** on Overview is the same
path the scene takes.

## Test

```sh
cargo test             # headless: layout, accessibility tree, clicks, engine start/stop, i18n
```

The shell tests use `App::headless_runtime`: no window, no display server, a deterministic virtual
clock. They assert that the sidebar and its four tabs exist in the accessibility tree, that
switching tabs really swaps the page, that the Preferences theme/language controls are wired to
real state, and that starting the engine puts the identity file's NodeID on the Overview card
(compared with `meshly_engine::node_id`, the same call `meshly-core-client id` makes).
The tests' engine uses an identity in `std::env::temp_dir()`, never the developer's own — see
`identity_path` in `crates/app/src/tests.rs`.

## Snapshots and trees (debug builds)

Rune's tooling renders through the real renderer and layout engine headlessly:

```sh
cargo run -- --snap /tmp/overview.png --scene overview --size 1000x680 --scale 2
cargo run -- --snap /tmp/services.png  --scene services --size 1000x680 --scale 2
cargo run -- --snap /tmp/tree-dark.png --scene dark     --size 1000x680 --scale 2
cargo run -- --tree /tmp/tree.json     --scene services
```

On the built binary the same flags are `target/debug/meshly --snap …` / `--tree …`. The tree is one
JSON document: element rects, styles and the full accessibility tree (`--tree` output is what the
tests assert against).

A headless capture reports a **dark** system appearance by default, whatever the machine's real
setting is, so a scene that follows the system (`overview`, `services`, …) snaps dark on a light
Mac. Pass `--theme light` to capture the light palette, or use the `light` / `dark` scenes, which
set the preference explicitly. A windowed run follows the OS as usual.

## Layout

```
Cargo.toml             workspace root: Rune pin, [patch.crates-io], profiles
rust-toolchain.toml    1.99.1, matching Rune
rune.toml              `rune dev` config (hot-patch regions, bin name)
scripts/check_rune_pins.py
scripts/make_ico.py     PNGs -> .ico (called by scripts/make-icon)
crates/
  app/                 the binary `meshly`: State, view, scenes, i18n catalogs (locales/),
                       assets/ (AppIcon.icns/.ico + the icon master; build.rs embeds the .ico)
  theme/               meshly's design language as a Rune kit theme (light + dark)
  engine/              the only crate that names meshly-core: engine thread + typed events
  net/                 meshly-web client: reqwest + cookie jar, browser handoff (M4: real)
  store/               local persistence + keychain secrets                 (M2: real)
docs/ARCHITECTURE.md   crate layout, state model, threading
docs/parity-checklist.md   what is real, row by row
docs/usability-roadmap.md  what is not built yet, in priority order
```

## Not in this repo

Auto-update, the Mac App Store (see above), and anything dsh-related. Each has a milestone and an
owner tracked outside this repository.

## The meshly-core pin

`crates/engine/Cargo.toml` pins `wms-why/meshly-core` by **rev**, not by branch, so a client build
cannot drift with the engine's history:

| | |
|---|---|
| Repository | `https://github.com/wms-why/meshly-core` |
| **Pinned rev** | **`e45e16e034f0cb16e102a0f09425199ac32ca370`** (meshly-core `main`) |
| Features | `meshly-core-client` with `default-features = false, features = ["pair-image", "discovery"]`, plus `meshly-core-proto` and `meshly-core-config` with `default-features = false` |

The rev is the commit that carries the connection model (`meshly_core_proto::{defaults, discovery,
invite}`, `meshly_core_config`, `[server]`, `meshly import` / `meshly server …`, the server's
discovery endpoint). It is a **rev**, not a branch: a client build must not drift with the engine's
history. Bumping it is its own change — remove the old rev from all three meshly-core dependency
lines of `crates/engine/Cargo.toml`, run `cargo build && cargo test`, and update the row above in
the same commit.

`Cargo.lock` also pins the **iroh family to `1.0.3`** (`iroh`, `iroh-relay`, `iroh-dns`,
`iroh-base`), the versions meshly-core's own lock uses. Cargo would otherwise resolve `iroh 1.6`,
and a client on 1.6 cannot reach a `meshly-core-server` built on 1.0: every control-plane connect
times out. If you `cargo update`, keep that family where it is — `crates/engine/tests/live_server.rs`
is what notices when it drifts.

That rev carries the library targets this repo needs (`meshly_core_client::run` with
`EngineOptions`, `node_id`, `load_identity`, `pair`, plus `meshly_core_proto::{discovery, invite}`
and `meshly_core_config` for the connection model) and installs no global tracing subscriber, so
the app keeps its own logging. `node_id` returns iroh's canonical form, 64-char lowercase hex — the same string
`meshly-core-client id` prints; `meshly-core-client id --base32` prints the unpadded base32 form of
the same key. Bumping it is its own change with `cargo build && cargo test`; the Rune pin is
unrelated (`scripts/check_rune_pins.py` only checks Rune).

## License

Dual-licensed under either of

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
- MIT license ([LICENSE-MIT](LICENSE-MIT))

at your option — the same terms as `meshly-core`, so the client and the engine it drives can be
used under one license.

Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in
this project by you, as defined in the Apache-2.0 license, shall be dual-licensed as above, without
any additional terms or conditions.
