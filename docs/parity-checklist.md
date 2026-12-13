# Feature parity checklist

Every row comes from the Tauri client's actual code (`meshly-client/src/features/*`,
`src/components/ClientShell.tsx`, `src-tauri/src/*`), not from a wish list. The milestone column
matches `../the desktop plan`.

- [x] done and verified in this repo
- [ ] not started
- [~] stub exists (typed API, no behaviour) — never shipped to a user

**Scope reminder:** nothing dsh-related is in scope, ever (fixed decision). Camera QR scanning is
replaced by paste / file picker / drag-and-drop / clipboard image, and is not part of any milestone.

## Shell

| | Feature | Rune client | M |
|---|---|---|---|
| [x] | Sidebar with four tabs: Overview / Services / Devices / Preferences | `rune-kit` `SplitView` + `Sidebar` + `Toolbar`; keys `nav-*`, pages `page-*` | M0 |
| [x] | **The shell is never gated behind sign-in** | no branch can hide the sidebar or a tab; Devices states its list needs an account and still draws | M0 |
| [x] | Empty states that name what will live there | direct-connect, static/ssh publish, consume, devices, settings sections | M0 |
| [x] | Sidebar collapse + resize (⌘B) | `SidebarToggle` + `PaneState` own width, resize and collapse; `App::on_key_capture` binds the platform's primary modifier + B (`main::sidebar_shortcut`), so it works from any focus, and a bare `b` stays a text key | M5 |
| [x] | Theme follows the OS by default | three-state preference resolved per frame (`meshly_theme::resolve`) | M0 |

## Identity and engine

| | Feature | Rune client | M |
|---|---|---|---|
| [x] | Engine runs `meshly-core` in process | `meshly-engine` owns a `rune::task::serve` thread plus its own tokio runtime; Start/Stop drive `meshly_core_client::run` and join it. The typed `ServerTarget` (official → no `[server]` table, self-hosted → url / node_id / addrs / relay) is covered by the engine crate's own tests | M1 |
| [x] | NodeID shown on Overview | the identity card shows what `meshly_engine::node_id` returns for this host's identity file; the headless test compares the card's accessibility text with that string | M1 |
| [x] | Identity at `<config_dir>/meshly-core/identity.key` | loaded through `meshly_core_client::node_id` on the engine thread (which generates and persists it); the UI never reads the file | M1 |
| [x] | NodeID matches `meshly-core-client id` | the same library call the CLI makes, and upstream pins lib == CLI (`crates/client/tests/cli_id.rs`); our tests never shell out | M1 |
| [x] | Consumer status: idle / dialing / live / failed, direct vs relay, bound port | `EngineStatus::consumers` carries phase, transport, bound port, last error and stream count from the engine's snapshots, once per actual change; the Services rows draw all of it (`consume-phase-*`, `consume-transport-*`, `consume-port-*`, `consume-hint-*`). Verified live against a real `meshly-core-server`: `crates/engine/tests/live_server.rs` reaches `Live` / `direct` and connects to the reported port | M1 state / M2 rows |
| [x] | Core stdout/stderr in a log pane | In process there is no stderr: `crates/engine/src/logs.rs` installs the one `tracing` subscriber (meshly-core's libraries log through it) with a writer that forwards every line as `EngineEvent::Log`, plus the engine's own lifecycle lines. `State::logs` keeps the last 400; Preferences draws the tail, copies it and clears it. A process where another subscriber already owns `tracing` says so on the first start instead of showing a pane that never fills | M5 |

## Services

| | Feature | Rune client | M |
|---|---|---|---|
| [x] | Direct connections: NodeID + service + kind (tcp/static/ssh) + user + local bind | purely local, no account; added and removed on the Services tab, stored under `direct-connections` | M2 |
| [x] | Local TCP service publish: name + local address + `enabled` | `expose-services`; the row is handed to the engine as a `[[expose]]` table only while its switch is on (the row, its secret and its uuid stay in the document), the secret is filed under `SecretScope::Expose` (`expose/{name}`) and never in JSON, and a published name is unique across all three kinds because `EngineStatus::publishers` is keyed by it | — |
| [x] | Static-folder publish: directory picker, list-directory flag | `Tx::open_folder` (the folder-only dialog), `static-folders` | M2 |
| [x] | Public publishing: a `uuid` on a static folder makes it `https://{uuid}.{base domain}` | `StaticFolder::uuid` in the document (never the keychain — it has to reach `ClientConfig`) → `StaticConfig::uuid`; minted only by `meshly_engine::new_public_uuid` (meshly-core's own canonical-v4 generator), checked and de-duplicated across `[[expose]]` + `[[static]]` in `client_config`, whose message names the row and what a uuid must look like. Status is `EngineStatus::publishers`, keyed by service name: Pending, Published with the server's own `public_url` (never assembled here), Failed with `last_error`. The row masks the identifier by default, reveals it on request (`icons::EYE`), copies it and the URL, and offers publish / stop publishing. **Boundary:** v1 is HTTP (static and `[[expose]]`) only — `[[ssh]]` has no uuid and is never public. Both HTTP kinds carry the switch: a local TCP row and a static folder draw the same block (`view::public_block`), and `[[expose]]`'s `enabled` switch decides whether the row reaches the engine at all | — |
| [x] | SSH publish: addr / user / keepalive | engine config types built directly; `ssh-servers` | M2 |
| [x] | Consume toggles: cloud rows + direct rows merged by `serviceKey(id, service)` | `meshly_store::service_key` + `state::merge_rows`; one toggle per merged row writing `enabled-services`, whichever source the row came from. The cloud source arrived with M4 (`/api/me/services` → `State::cloud_row`), the merge and its badge/secret control are covered by tests | M2 merge / M4 cloud |
| [x] | Apply & Start sends the right table shape (`consume` vs `ssh_forward`) | typed `Services` → `ClientConfig`; the app test reads the built tables through `Engine::spy` and asserts a `kind = ssh` row is in `ssh_forward` and a `tcp` row in `consume`. `[[expose]]` is wired and unit-tested, and the Services tab publishes all three kinds (a row switched off is not handed to the engine) | M2 |
| [x] | Per-service HMAC `shared_secret`: generate + **copy button** (not removable) | `Tx::copy_secret` (30 s TTL); secret in the keychain seam, never in the JSON — asserted by a test that reads the written document back | M2 |
| [x] | Live traffic counters per tunnel | the count `meshly-core` publishes is `forwarded_streams`, not bytes, so a live row shows "N streams" from `ConsumerStatus::forwarded_streams` (the Tauri client's "N streams" too). Zero draws no chip. The unused `EngineEvent::Traffic` variant was deleted rather than kept as a number nothing produces | M5 |

## Pairing

| | Feature | Rune client | M |
|---|---|---|---|
| [x] | Paste a pairing payload as text | the Services page's pairing card: `pair-payload` + Import → `Command::PairText` → `meshly_core_client::pair::decode` on the engine thread → `EngineEvent::Paired`; verified in `crates/engine`'s tests and end to end through the UI | M3 |
| [x] | Paste / drag / pick a pairing image | `Command::PairImage` (clipboard, as PNG bytes) and `Command::PairFile` (picker, drop; the engine reads it); the same codec decodes the QR, and the tests assert text and image decode to the same row. No camera capture, by decision | M3 |
| [x] | Payload with dsh host info is **ignored**, no launch entry | `PairedService::dsh` marks it and `services.pair.dsh` says so; the row itself is a plain tunnel, and no dsh window, token fetch or discovery exists anywhere in the tree | M3 |
| [x] | A payload's control plane is adopted when none is configured | `State::import_invite` → `adopt_server`: the code's `srv` / `url` / `addrs` / `relay` → `connection.selfHosted` (mode `self_hosted`), the group password → keychain. Official (or nothing self-hosted yet) never conflicts; a code naming a **different** self-hosted server is held as `pending_import` and the card offers an explicit switch (`switch_to_pending_server`) instead of silently repointing. (Difference from the Tauri client, which dropped `grp` and used its own control plane.) | M3 |
| [x] | Re-pairing replaces the secret and keeps the address | `State::add_paired` keys the row by `(srv, svc)` and keeps `local_bind` on an existing row; the card says "Re-paired {{service}}" | M3 |

## Connection
| | Feature | Rune client | M |
|---|---|---|---|
| [x] | Zero-configuration official control plane | `ConnectionMode::Official` is the default and writes **no** `[server]` table: meshly-core fetches `/.well-known/meshly-control.json` from its own default URL and pins what it finds. The app never assembles a NodeID for it | — |
| [x] | Self-hosted mode with zero official traffic | `connection.uses_cloud()` stops `net` (`Command::SetEnabled(false)`; `crates/net/tests/wire.rs` asserts no request is made) and telemetry (`State::effective_diagnostics()`) in the same frame; the Preferences row keeps recording the diagnostics choice while a caption says why nothing is sent | — |
| [x] | TOFU mismatch is a human decision | `DiscoveryError::TofuMismatch` stops the engine and becomes `EngineEvent::TofuMismatch`; Overview and Preferences show the pinned and the offered NodeID, and only `Command::TrustServer` re-fetches, verifies, pins as TOFU and reconnects. `EngineStatus::connection` passes meshly-core's `mode` / `source` / `trust` words through unchanged | — |
| [x] | Service share codes: `meshly2.` invite + QR + CLI line + PNG | every published row (local TCP, static folder, SSH server) has a Share button. `meshly_engine::encode_service_share` builds a `ServiceInvite` through `meshly_core_common::invite` (never a second encoder) with the resolved control-plane NodeID, the chosen group credential (`[[join]]` password, or the legacy group token) and the row's `shared_secret`; the codec validates it, so an invite this app shows is one `meshly-core-client import` accepts. The QR is rendered in the engine at an even module scale (dark on pure white, quiet zone, PNG as well as RGBA) and drawn by the shell at half its pixel size on a `qr_surface` plate, so every module is a whole number of device pixels at 1× and 2×. The panel offers copy-code, copy `meshly-core-client import '<code>'`, copy-image (PNG on the clipboard), save-PNG (a `task::spawn` write, never on the frame thread) and a caption saying the code is a credential. It follows its inputs (a resolved NodeID, a group import, a regenerated secret) and closes with its row. Covered by engine tests that round-trip the QR through `pair::decode_image_text` and by `Debug`-redaction tests | — |
| [x] | One importer for every invite kind | `meshly_core_common::invite` decodes `meshly2.` (and legacy `meshly1.`) `server` / `group` / `service` codes from text, a file, clipboard bytes or a dropped image, on the engine thread; `State::import_invite` applies them kind-aware and holds a conflicting self-hosted server for an explicit switch | — |
## Account (meshly-web)

| | Feature | Rune client | M |
|---|---|---|---|
| [x] | Web origin configurable at run time | Preferences → Connection (official mode, Advanced): a typed URL is checked by `Endpoint::try_new` (scheme, host, no query), stored as `connection.webUrlOverride` and handed to `Client::set_endpoint`, which drops the jar and the persisted cookie because a cookie for one origin is not a cookie for another. Empty means the build's default (`net::defaults::FALLBACK_WEB_URL`) rather than a stored copy of it; a pre-`connection` `worker-url` key migrates into the same field | M4 key / M5 control |
| [x] | Browser loopback sign-in handoff → session cookie | `Command::SignIn` binds `127.0.0.1:0`, opens `{base}/login?client=meshly-client&callback_port=…`, reads the token off `/auth/callback`, exchanges it at `POST /api/auth/handoff/exchange` on the client's own jar. A task on the net runtime (so `CancelSignIn` still lands), 60 s deadline, typed failures | M4 |
| [x] | Session restore and sign-out | The jar is the session; its `Cookie` header is persisted through the keychain seam at `session/meshly-link` and replayed with `Command::RestoreCookie` on the next launch. Sign-out posts `/api/auth/sign-out`, drops the jar and erases the entry. (Difference from the Tauri client, whose WebView cookie store did this.) | M4 |
| [x] | Devices: list, register this Host | `GET /api/me/devices` + `POST /api/devices/register` with the **engine's** NodeID and a typed name; the server's `reason` (`duplicate-iroh-node-id`) is shown as-is. The Devices tab is a sign-in card when signed out — it still draws | M4 |
| [x] | Cloud service rows folded into consume | `GET /api/me/services` → `State::cloud_row` (friendly local port by kind) → the existing `serviceKey(id, service)` merge, cloud rows first. A cloud row carries the "via cloud" badge and its own secret control, since it has no form elsewhere | M4 |

## Preferences and system integration

| | Feature | Rune client | M |
|---|---|---|---|
| [x] | Three-state theme control (light / dark / system) wired to `ColorScheme` | `SegmentedControl` → `store.theme` → `Tx::set_color_scheme` | M0 |
| [x] | About block: version, Rune rev, licence line | `preferences.about.*` | M0 |
| [x] | Connection card | one Official / Self-hosted setting (`connection`), Save connection / Use official, the advanced official overrides, the self-hosted url / NodeID / addrs / relay fields, the legacy group token field, and a line saying what is in effect (mode · resolution source · trust) or why a typed address was refused | M5 |
| [x] | Self-hosted control plane (server NodeID + group token) | the Self-hosted half of the same card; NodeID / URL in `connection.selfHosted`, group credentials in the keychain | M2 |
| [x] | Start the engine on launch | `connection.autoStart` (default `true` for every document, including ones written before the key existed) drives `State::maybe_auto_start`, which runs once, on `StoreEvent::SecretsReady` — the batch signal the store worker emits after the last keychain answer — and only outside a capture, a script or a test. It configures the same `EngineConfig` Apply & Start does (control plane, joined groups, entitlement token, `services()` with the keychain secrets), never writes the document and never marks it dirty; a manual start, stop or Apply first sets the one-shot flag, so it never overrides a person. A self-hosted install with an empty server block stays `Idle`, and the card says when auto-start will begin | — |
| [x] | Silent entitlement renewal | `State::sync_entitlement_at(now_unix, now)` mints when no token is held, when the token belongs to another device, or when it expires within 24 h; one attempt at a time, with a 60 s cooldown after an empty (503) or failed mint, reset by a different `(email, node_id)`. A renewed token goes to the keychain and hot-reloads `auth_token` on the running engine. A 401 ends the session in `meshly-net`: the jar, the cookie, the lists and the token are dropped and `Event::SessionExpired` becomes an inline "session expired" card on Overview and Devices with one Sign in again button — no browser opens by itself and no tunnel stops. While a renewal is on the wire the capabilities card says "Refreshing entitlement…" instead | — |
| [x] | Launch at login | `rune::login_item` behind the Preferences switch. The OS's answer is what the switch shows (not the click); `busy`/`wanted` cover the in-flight window; `RequiresApproval` offers "Open Login Items"; an unbundled debug build reports `NotFound` and the row says so instead of silently doing nothing | M5 |
| [x] | Tray icon | `Tray` is created on the main thread (from `poll`, a frame after the window frame is filed — see the icon row), with the app icon, and its menu is the engine's phase sentence, the live tunnel count, start / stop, open and quit. The handler only queues a `TrayAction`; `poll` applies it through the same `Engine::start`/`stop` the window uses, and the menu is rebuilt only when (status, running, live, language) changed | M5 |
| [x] | Single instance | `rune::single_instance(link.meshly.client)` first thing in `main`: a second launch brings the running window forward and exits (11 ms measured). Headless runs are exempt — a capture must not be swallowed by a running app | M5 |
| [x] | Notifications | A consumer that *becomes* failed, and a new engine failure, are posted off-thread through `rune-notify`; a post is skipped when the app is focused, and a tunnel's toast is withdrawn when it goes live again. Silent by default (no sound). Headless runs post nothing | M5 |

## Other

| | Feature | Rune client | M |
|---|---|---|---|
| [x] | i18n with `en` + `zh` catalogs | `rune-i18n` codegen, compile-time-checked keys, CLDR plurals | M0 |
| [x] | meshly theme (ember + graphite, light/dark) | `meshly-theme`: app.css's Edge Terminal tokens as a Rune kit, with the token table in the crate docs; radii follow `--radius`, elevation is empty because app.css sets every `--shadow-*` to `none`. Both appearances are snapshotted (`--theme light` / `dark`) | M0 |
| [x] | Local persistence: `enabled-services`, `direct-connections`, `ssh-servers`, `static-folders`, `locale`, `theme` | `meshly-store` writes `<config_dir>/meshly-desktop/settings.json` (atomic temp + rename) from its own worker thread; plus the `connection` model, which `Store::migrate_connection` fills from a legacy `control-plane` table / `worker-url` key and then stops writing | M2 |
| [x] | Secrets in the system keychain | `rune::credentials` behind `SecretStore`; a Tauri-era plaintext `shared_secret` / `sharedSecret` is migrated into the keychain and dropped on the next write | M2 |
| [x] | App icon and `.app` bundle | `scripts/mac-app`: release build → `target/meshly.app` → sign → one rename into place; `--install` puts it in `~/Applications`. The icon master is `crates/app/assets/icon.svg` (the Tauri shell's `icon-source.svg`, copied — change both), rendered to `AppIcon.icns` by `scripts/make-icon`. Window frame memory is `rune_mac::saved_size`/`remember_frame`, filed before the tray exists (its status-bar window would otherwise win the autosave key) | M6 |
| [x] | Signing and notarisation | ad hoc by default; `--sign "Developer ID Application: …"` signs with the hardened runtime and a timestamp, and `--notarize <notarytool profile>` submits, staples and re-runs `spctl --assess`. This machine has no Developer ID identity, so the ad-hoc path is the one that ran end to end; the notarisation path is written to the documented sequence and needs a real identity to exercise | M6 |
| [x] | Self-update & release pipeline | `meshly-updater` worker checks GitHub Releases `latest.json`, verifies SHA-256 (plus optional Ed25519 `MESHLY_UPDATE_PUBKEY`), atomically replaces `meshly.app` / binary, and relaunches after PID exit; `.github/workflows/release.yml` builds, packages, generates `latest.json` via `meshly-manifest`, and publishes releases | — |

Not in scope at all: user / group / authorisation CRUD (stays in `meshly-web`), mobile,
and every dsh feature.
