# Feature parity checklist

Every row comes from the Tauri client's actual code (`meshly-client/src/features/*`,
`src/components/ClientShell.tsx`, `src-tauri/src/*`), not from a wish list. The milestone column
matches `../docs/meshly-client-rune-plan.md`.

- [x] done and verified in this repo
- [ ] not started
- [~] stub exists (typed API, no behaviour) — never shipped to a user

**M0 scope reminder:** nothing dsh-related is in scope, ever (fixed decision). Camera QR scanning is
replaced by paste / file picker / drag-and-drop / clipboard image, and is not part of M0 either.

## Shell

| | Feature | Rune client | M |
|---|---|---|---|
| [x] | Sidebar with four tabs: Overview / Services / Devices / Preferences | `rune-kit` `SplitView` + `Sidebar` + `Toolbar`; keys `nav-*`, pages `page-*` | M0 |
| [x] | **The shell is never gated behind sign-in** | no branch can hide the sidebar or a tab; Devices states its list needs an account and still draws | M0 |
| [x] | Empty states that name what will live there | direct-connect, static/ssh publish, consume, devices, settings sections | M0 |
| [ ] | Sidebar collapse + resize (⌘B) | `SidebarToggle` + `PaneState` are wired; the ⌘B binding is not | M5 |
| [x] | Theme follows the OS by default | three-state preference resolved per frame (`meshly_theme::resolve`) | M0 |

## Identity and engine

| | Feature | Rune client | M |
|---|---|---|---|
| [~] | Engine runs `meshly-core` in process | `meshly-engine` contract (`Command`/`EngineEvent`/`Phase`); no dependency yet | M1 |
| [~] | NodeID shown on Overview | card renders; the engine stub reports `Stopped`, so it says "not connected yet" | M1 |
| [ ] | Identity at `~/.config/meshly-core/identity.key` | `load_or_generate_at` in process, no status file | M1 |
| [ ] | NodeID matches `meshly-core-client id` | assertion against the CLI | M1 |
| [ ] | Consumer status: idle / dialing / live / failed, direct vs relay, bound port | events replace the Tauri client's 2 s `status.json` poll | M1–M2 |
| [ ] | Core stdout/stderr in a log pane | `EngineEvent::Log` is declared | M5 |

## Services

| | Feature | Rune client | M |
|---|---|---|---|
| [ ] | Direct connections: NodeID + service + kind (tcp/static/ssh) + user + local bind | purely local, no account | M2 |
| [ ] | Static-folder publish: directory picker, list-directory flag | `Tx::open_files` + `native-file-dialog` | M2 |
| [ ] | SSH publish: addr / user / keepalive | engine config types built directly | M2 |
| [ ] | Consume toggles: cloud rows + direct rows merged by `serviceKey(id, service)` | `meshly_engine::ServiceKey`, one toggle per merged row | M2 |
| [ ] | Apply & Start sends the right table shape (`consume` vs `ssh_forward`) | typed config, no mirrored TOML | M2 |
| [ ] | Per-service HMAC `shared_secret`: generate + **copy button** (not removable) | `Tx::copy`; secret in the keychain, not the JSON | M2 |
| [ ] | Live traffic counters per tunnel | `Live<T>` from `EngineEvent::Traffic` | M2 |

## Pairing

| | Feature | Rune client | M |
|---|---|---|---|
| [ ] | Paste a pairing payload as text | `Command::PairText` | M3 |
| [ ] | Paste / drag / pick a pairing image | `Command::PairImage`; no camera capture, by decision | M3 |
| [ ] | Payload with dsh host info is **ignored**, no launch entry | `EngineEvent::Paired { ignored }` counts them | M3 |

## Account (meshly-web)

| | Feature | Rune client | M |
|---|---|---|---|
| [~] | Worker URL configurable at run time | `meshly_net::Endpoint` + `store::keys::WORKER_URL`; the Preferences control is M5 | M4 |
| [ ] | Browser loopback sign-in handoff → session cookie | `tokio::net` loopback + `reqwest` cookie jar, on the engine thread | M4 |
| [ ] | Session restore and sign-out | cookie jar is the only session state | M4 |
| [ ] | Devices: list, register this Host | `GET /api/me/devices`, `POST /api/devices/register` | M4 |
| [ ] | Cloud service rows folded into consume | `GET /api/me/services` | M4 |

## Preferences and system integration

| | Feature | Rune client | M |
|---|---|---|---|
| [x] | Three-state theme control (light / dark / system) wired to `ColorScheme` | `SegmentedControl` → `store.theme` → `Tx::set_color_scheme` | M0 |
| [x] | About block: version, Rune rev, licence line | `preferences.about.*` | M0 |
| [~] | Worker URL field | store key + `Endpoint::set_endpoint` exist; no control | M5 |
| [ ] | Launch at login | `rune::login_item` | M5 |
| [ ] | Tray icon, single instance, notifications | `App::tray`, `App::single_instance`, `rune-notify` | M5 |

## Other

| | Feature | Rune client | M |
|---|---|---|---|
| [x] | i18n with `en` + `zh` catalogs | `rune-i18n` codegen, compile-time-checked keys, CLDR plurals | M0 |
| [~] | meshly theme (ember + graphite, light/dark) | `meshly-theme`, derived from `meshly-web/src/styles/app.css` | M0 |
| [~] | Local persistence: `enabled-services`, `direct-connections`, `ssh-servers`, `static-folders`, `locale`, `theme` | key schema in `meshly-store`; nothing is written yet | M2 |
| [ ] | Secrets in the system keychain | `rune::credentials`, migrated out of the plaintext field | M2 |
| [ ] | App icon and `.app` bundle | `scripts/mac-app` + `rune-mac`; mind the embedded-SVG copy in `meshly-web/scripts/regen-brand-pngs.mjs` | M6 |
| [ ] | Signing and notarisation | no bundler in Rune; built by hand | M6 |

Not in scope at all: user / group / authorisation CRUD (stays in `meshly-web`), auto-update, mobile,
and every dsh feature.
