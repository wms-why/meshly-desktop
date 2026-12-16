# AGENTS.md — meshly-desktop

meshly's Rust-native desktop client. Rune UI, `meshly-core` in process, no WebView.
Read [`README.md`](README.md) and [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) before changing
anything structural; [`docs/parity-checklist.md`](docs/parity-checklist.md) says what is real and
what is still a stub, and [`docs/usability-roadmap.md`](docs/usability-roadmap.md) is the ordered
backlog of what is not built yet (a row leaves it when it ships, and lands in the checklist).

## Commands

```sh
cargo build && cargo test          # both must pass before you hand anything over
cargo run -- --list-scenes          # every scene the binary offers
cargo run -- --scene services       # 1000x680 window on one tab
cargo run -- --snap /tmp/x.png --scene services --size 1000x680 --scale 2
cargo run -- --tree /tmp/t.json --scene services
python3.12 scripts/check_rune_pins.py --rune-manifest /tmp/rune-Cargo.toml
scripts/mac-app                       # target/meshly.app, ad hoc signed
scripts/mac-app --install             # ~/Applications + open
scripts/make-icon                     # AppIcon.icns + AppIcon.ico from assets/icon.svg (macOS)
```

The pins script needs Python 3.11+ (`tomllib`); macOS's `/usr/bin/python3` is older, so use
`/opt/homebrew/bin/python3.12`. On this machine, prefix shell commands with `rtk` when it has a
filter (see the internal notes) — it is a wrapper, never a change in behaviour.

## The Rune pin

Rune is pre-release. **Every** Rune line — each dependency and each `[patch.crates-io]` entry in
`Cargo.toml` — must carry the same `git` URL and the same `rev`. Cargo does not inherit
`[patch.crates-io]` from a git dependency: one line behind means two copies of Rune in the graph, or
a patch that is silently not applied (`Patch ... was not used in the crate graph` — treat that
warning as an error).

Bumping:

1. Pick a `dev` commit. `git -C <rune-clone> log --oneline origin/dev | head`.
2. `git -C <rune-clone> show <rev>:Cargo.toml > /tmp/rune-Cargo.toml`.
3. Update **all** Rune lines in `Cargo.toml` to the new `rev`: `rune`, `rune-kit`, `rune-i18n` and
   the nine `[patch.crates-io]` entries. Copy the patch *list* from the new manifest — a crate Rune
   stops patching must be removed from ours, or Cargo warns and the build drifts.
4. Update the `RUNE_PIN` comment at the top of `Cargo.toml`, the **Pinned rev** row in `README.md`
   and `RUNE_REV` in `crates/app/src/main.rs` (10 characters; the About block shows it).
5. `python3.12 scripts/check_rune_pins.py --rune-manifest /tmp/rune-Cargo.toml` → must print
   `Rune pins agree`.
6. `cargo update -p rune` then `cargo build && cargo test`, then re-snap every scene
   (`--snap --scene overview|services|devices|preferences|light|dark|zh`) and eyeball the light and
   dark ones: Rune's kit changes between revs, and a silent layout change is the usual regression.
7. If the new Rune rev changes `rust-toolchain.toml`'s channel, match it and say so in the commit.

## Fixed decisions — do not relitigate

- **No dsh.** No discovery, no launch token, no session window, no dsh branch in a pairing payload.
  A payload that carries dsh host info is *ignored* (counted, not offered).
- **No camera.** Pairing is paste / file picker / drag-and-drop / clipboard image, plus payload text.
- **The shell is never gated behind sign-in.** No tab, sidebar or page may be hidden because nobody
  is signed in. Devices may *say* its list needs an account; it still draws.
- **`shared_secret` lives in the system keychain** (`rune::credentials`), never in the JSON document.
  A copy button for it is not optional — it is the only way a user gets the secret to another device.
- **Group secrets and entitlement tokens live only in the keychain.** A joined group's password or
  legacy token is filed under `SecretScope::Group` (`group/<name>`); the P6 entitlement token is
  `SecretScope::Entitlement` (`session/entitlement-token`). `settings.json` stores only
  `{ name, kind }` for a group — never a credential.
- **`{id}/{service}` is the service key.** Cloud rows and direct rows merge by it; do not invent a
  second identity.
- **A public `uuid` lives in the document, never in the keychain — and never in a log.** It has to
  reach `ClientConfig`, so it is a field of the row (`static-folders`) and the UI masks it until the
  user asks for it; but it is also the address a stranger can reach, so it is the one non-credential
  that `Debug` redacts (`ExposeRow`, `StaticRow`, `StaticFolder` have manual impls) and no
  `tracing` line may format. Mint it only with `meshly_engine::new_public_uuid` (meshly-core's own
  canonical-v4 generator) and check it only in `client_config`, which is also what refuses a duplicate
  across `[[expose]]` + `[[static]]`.
- **The three published service kinds share one capability matrix.** A field on one kind is a
  deliberate answer for the other two, never a per-kind invention. `[[expose]]` (a local TCP/HTTP
  port): `enabled`, an HMAC `shared_secret` (keychain, generate + copy), a public `uuid` (document
  field, `Debug`-redacted, open + copy the URL) and a service share (`meshly2.` invite + QR).
  `[[static]]` (a folder): `allow_directory_listing` where `expose` has `enabled`, then the same
  secret, `uuid` and share. `[[ssh]]` (an SSH server): `enabled`, `user`, `keepalive_secs`, the
  same secret and share, and **never** a public `uuid` — v1 public ingress serves HTTP only.
- **The web session is the cookie jar**, and the jar's cookie is a keychain secret
  (`session/meshly-link` — the key keeps its old name), not a document field. No token file, no
  refresh-token logic, no password field: sign-in happens in the system browser, through the
  loopback handoff. The origin comes from `meshly_net::defaults` (`FALLBACK_WEB_URL`, overridden per
  install by `connection.webUrlOverride`) — never a literal in a view, a fixture or a document.
- **One connection model, two modes.** `settings.json`'s `connection` (`ConnectionMode::Official` /
  `SelfHosted` plus `SelfHostedSettings`) is the whole decision; the pre-`connection` `worker-url`
  key and `control-plane` table are folded in once by `Store::migrate_connection` and never written
  again. Official needs nothing typed — meshly-core discovers the control plane — and the engine
  hands it a typed `ServerTarget`, which becomes *no* `[server]` table at all for zero-config
  official. The app never assembles a NodeID for the official plane.
- **Self-hosted means zero official traffic.** `connection.uses_cloud()` gates both outbound
  workers: `Command::SetEnabled(false)` stops `meshly-net` (no sign-in, no cookie, no device or
  group call) and `State::effective_diagnostics()` — process opt-outs && `uses_cloud()` &&
  `store.diagnostics_enabled()` — stops `meshly-telemetry` in the same frame. A third caller goes
  through that one predicate, never a boolean of its own; `crates/net/tests/wire.rs` asserts no
  request is made while disabled.
- **A changed control-plane identity is the user's decision.** `DiscoveryError::TofuMismatch` stops
  the engine and surfaces as `EngineEvent::TofuMismatch`; only `Command::TrustServer` re-fetches,
  verifies, pins as TOFU and reconnects. Nothing in the app moves a pin silently, and
  `EngineStatus::connection` reports meshly-core's own `mode` / `source` / `trust` words unchanged.
- **Invites go through meshly-core's codec.** `meshly_core_common::invite` decodes `meshly2.` and
  legacy `meshly1.` server / group / service codes; the engine translates them into its own types
  and `State::import_invite` applies them, refusing a code that names a *different* self-hosted
  server unless the user switches explicitly.
- **`net` and `telemetry` are the only crates that open a socket to meshly-web**, and `store` owns
  every keychain and file call. A view or a handler that wants either queues a command; it never
  does the I/O.
- **A headless run never touches the desktop.** `--snap`, `--tree`, `--script` and `cargo test` must
  not put an icon in the menu bar, register a login item, post a notification or claim the
  single-instance name: gate every one of them on `rune::is_headless()` (see `system::attach`), and
  let `rune::login_item`'s own in-memory backend stand in for the OS in tests.

## NodeIDs

The canonical NodeID is **64 lowercase hex characters**, matching
`the shared contract §9`. The 52-character unpadded RFC 4648 base32 form is accepted on
input and normalized to hex; the legacy 56-character z-base32 form is rejected. Every surface
(`overview`, devices, logs) prints the canonical hex form.

## Packaging

`scripts/mac-app` is the only way a bundle is made — do not assemble one by hand. It writes
`Contents/Info.plist`, copies `crates/app/assets/AppIcon.icns`, signs (ad hoc unless `--sign`), and
moves the bundle in with one rename. The bundle identifier `link.meshly.client` is the Tauri client's
and must stay equal to `system::APP_ID`: macOS keeps the login item and the notification identity per
bundle id, so changing it throws away what a person already granted.

`crates/app/assets/icon.svg` is a copy of `the legacy client/icons/icon-source.svg`. Change one,
change both — and re-run `scripts/make-icon`, whose `.icns` and `.ico` are committed so a build needs
no browser. The same trap as the umbrella's `brand/icon.svg`: the copy is the input, not the original.

**Windows gets the icon as a Win32 resource, and Rune will not find it on its own.**
`crates/app/assets/AppIcon.ico` (same master, `scripts/make-icon --ico`) is compiled into the `.exe`
by `build.rs` from `assets/meshly.rc`, which names it id `1`; `main` passes that id to
`rune::set_app_icon_resource`, the only thing that makes the title bar, taskbar and Alt+Tab load it —
a window with no named resource shows Windows' generic icon even when the file carries ours.
`embed-resource` is a plain `[build-dependencies]` entry on purpose: Cargo selects *target-specific
build*-dependencies by **host**, so `[target.'cfg(windows)'.build-dependencies]` would compile the
crate for a native Windows build and leave a cross-compile from macOS or Linux without it. `build.rs`
asks `CARGO_CFG_TARGET_OS` and compiles nothing unless the target is Windows.

**The window frame is filed before the tray exists.** `rune_mac::remember_frame` names *every*
`NSWindow` and the last one wins; a tray's status-bar window is one of them (it saved 38×33 instead
of the window's 1000×680). That is why `System::poll` gives AppKit the name on its first frame and
installs the tray one frame later — keep that order.

**Windows ships as a GUI binary.** `main.rs` carries
`#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]`; without it the
release `.exe` is a console program and Explorer opens a black console behind the window (it shows
nothing but wgpu's adapter line and closes with the app). Debug builds keep the console — that is
where `--snap`/`--tree`/`--list-scenes` print — so a Windows developer sees the window only in a
release build. Consequence of the GUI subsystem: a shipped build has no stdout/stderr, so anything
that must survive a crash on Windows belongs in the panic hook, not in an `eprintln!`.

## Self-update

A release is two artefacts that must agree: every binary embeds an Ed25519 trust key set at
compile time (`MESHLY_UPDATE_PUBKEY`, a repository **variable**) and `latest.json` carries a
top-level `key_id` and is signed with the matching secret (`MESHLY_UPDATE_SIGNING_KEY`, a
repository **secret**). With a key embedded, a missing or mismatched signature is a hard error in
the client — every installed app refuses the release — so `release.yml` refuses to build when only
one of the two is set, validates the active key id is in the trust set, greps the key set back out
of each built binary, and re-verifies the generated manifest (`meshly-manifest --verify`).

- `MESHLY_UPDATE_KEY_ID` names the active signing key id (default `v1`, repository variable
  override); `meshly-manifest` validates it against `^[a-z0-9][a-z0-9._-]{0,31}$` and writes it into
  the manifest's `key_id` before signing. The `key_id` is part of the signed payload.
- `MESHLY_UPDATE_PUBKEY` accepts either one legacy 64-hex key (mapped to key id `v1`) or a
  comma-separated list of `kid:64hex` entries. The parser rejects empty entries, duplicate ids,
  invalid id patterns and invalid key hex. Verification selects exactly the trusted key named by
  the manifest's `key_id`; an unknown or malformed id is a hard error (no fallback try-every-key).
  A manifest without `key_id` is the legacy wire format and verifies only when the trust set has
  the default `v1` key; a new-format signature with `key_id` stripped fails.
- Generate a pair with `cargo run -p meshly-updater --bin meshly-manifest -- --keygen`; it prints
  `MESHLY_UPDATE_KEY_ID`, a `kid:64hex` `MESHLY_UPDATE_PUBKEY` and `MESHLY_UPDATE_SIGNING_KEY`.
- The private half lives **outside** the repo — the private key storage outside the repo holds it. To
  rotate: first ship a client build whose `MESHLY_UPDATE_PUBKEY` trusts both old and new
  `kid:64hex` entries while still signing with the old `MESHLY_UPDATE_KEY_ID`; after clients have
  updated, switch the signing secret and `MESHLY_UPDATE_KEY_ID` to the new kid; only then remove
  the old `kid:64hex` entry. Never write real production keys into the repo.
- Both halves set or neither: the workflow fails when either is missing, and a build with no key
  fails closed when verification is attempted (there is no silent unsigned update).

## Threading

The UI thread runs one frame at a time and must never block: no `.await`, no socket, no keychain
call, no directory walk inside `view`, a handler or `poll`. Anything slow goes to
`rune::task::serve` (long-lived: the engine, the store worker, `net`) or `rune::task::spawn`
(one-off), each with its own tokio runtime, and comes back as `Send` events plus a wake. `Live<T>` is
for per-frame values only.

`meshly-net` is the pattern to copy if a fourth thread ever appears: `Command` in, `Event` out, a
cached mirror the view reads, `poll` applies what arrived, and one `take_*` per value the app owns
(the session cookie, a registration id). `crates/app/src/system.rs` is the same shape for the one-off
kind: the login-item read/write and a notification each run on `task::spawn` and answer through an
inbox + wake; the tray's native handler only queues a `TrayAction`, and `poll` applies it on the
frame thread (where `Tx` and `bring_to_front` belong).

## Text, colours, icons

- **No string literals in a view.** Add the key to *both* `crates/app/locales/app/en.json` and
  `zh.json`, then `t!` / `tf!` / `tn!`. Keys are checked at compile time; the
  `every_source_key_has_a_distinct_chinese_message` test catches a missing or untranslated `zh`.
- **No colour, radius or type size literals in a view.** They live in `crates/theme`. If the kit has
  no slot, add a field to `meshly_theme::Tokens` and document which `app.css` token it mirrors.
- **`meshly-web/src/styles/app.css` is the source of truth** for the palette. Changing a token there
  means changing `crates/theme/src/lib.rs` in the same change, and vice versa; say which direction in
  the commit message.
- **Never hand-edit generated files.** `$OUT_DIR/i18n.rs` and the locale blobs are build output —
  edit the JSON under `crates/app/locales`. Rendered brand PNGs live in the umbrella and
  `meshly-web/public`; `meshly-web/scripts/regen-brand-pngs.mjs` embeds its own copy of the icon SVG,
  so change the script and the SVGs together. `crates/app/assets/tray.png` is a **copy** of
  `the legacy client/icons/128x128.png` (the tray needs the bytes at compile time): an icon
  change updates it by re-running the regen script and copying the new PNG over.
- Icons are hand-drawn `rune::Icon` statics in `crates/theme/src/icons.rs`; there is no icon
  pipeline yet. Keep them `currentColor` strokes so they take the token colour of whatever they sit
  on.
- **No development milestone or phase tag in user copy.** No string in
  `crates/app/locales/app/{en,zh}.json` names one — `M0`–`M9` or `P0`–`P9` — because a user reads
  what the app does, not when it was planned; the roadmap lives in `docs/`. The
  `no_milestone_or_phase_tags_in_user_copy` test fails on any tag it finds (both catalogs are
  scanned, plural strings included) — the desktop counterpart of `meshly-core`'s rule R2. `HTTP2`,
  `MP3` and `P2P` are words, not tags, and the detector knows the difference.

## Tests

`cargo test` is the gate, and the shell tests must stay meaningful:

- `App::headless_runtime` — no window, virtual clock, real layout and accessibility tree.
- Assert on the accessibility snapshot (`accessibility_json`, the same JSON `--tree` writes), not on
  pixel colours; a snapshot answers "is the row there and is it named" and survives a theme tweak.
- New tab, new scene: extend the scene table in `crates/app/src/state.rs` (`--snap` uses it) and the
  per-tab test. A scene that does not build is a broken screenshot for whoever reviews next.
- Anything that reads or changes the process-wide locale must hold `i18n::lock_locale()`.

## Git

This directory is its own repository, and a submodule of the meshly umbrella. Commit here, then bump
the pointer in the umbrella (`cd .. && git add meshly-desktop && git commit`). Never commit
`target/`, snapshots, `.DS_Store` or anything under `/tmp`.
