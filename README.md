# meshly-desktop

meshly's desktop client, written in Rust against [Rune](https://github.com/anomalyco/rune) — a
GPU-rendered, retained-mode, single-threaded-frame UI framework — and driving `meshly-core`
**in process** for P2P tunnelling: no sidecar, no `status.json` polling, no hand-mirrored engine
config.

This is **M1: the engine and the Overview.** The shell, its four tabs, the theme and the i18n
catalogs are real; the engine now runs `meshly-core` on its own thread, loads this host's identity
through it and shows the real NodeID. No dsh feature, no camera capture — both are fixed product
decisions, see the umbrella plan.

Still typed stubs, each with its milestone: meshly-web calls, local persistence and the service
tables. [`docs/parity-checklist.md`](docs/parity-checklist.md) says exactly which is which.

## The engine in M1

`crates/engine` is the only crate that names `meshly-core`. It owns a long-lived
`rune::task::serve` thread with its own tokio runtime; the UI sends `Send` commands and `poll`
drains the events that come back through the waker `AppSpec::setup` hands the app. The frame thread
never reads a key file, opens a socket or awaits anything.

* **Identity** is `meshly-core`'s: `<config_dir>/meshly-core/identity.key` (macOS:
  `~/Library/Application Support/meshly-core/identity.key`), loaded through
  `meshly_core_client::node_id`, which generates and persists the key on first use. The string the
  Overview card shows is the one `meshly-core-client id` prints for that file — the GUI never reads
  the key itself and never formats a NodeID of its own.
* **Start / Stop** is the button in the identity card. Starting loads the identity and reports it;
  stopping joins the engine thread, which returns only after every task it spawned and its endpoint
  are gone. Launch does not start the engine by itself: with no control plane there is nothing to
  join yet, and `cargo test` must not read the developer's own key. M4's sign-in starts it once it
  has a control plane to join.
* **No control plane yet.** A control plane is a server NodeID plus a group token, and nothing in
  M1 supplies one (sign-in is M4, settings M5). With none configured the engine loads the identity
  and dials nothing, and the control line honestly reads "Control plane: not configured yet".
  `EngineConfig::control` runs the full `meshly_core_client::run` loop in process when it is set —
  the path M4's sign-in will use, and what the engine crate's own tests exercise.

Status plumbing (control state, per-consumer phase / transport / bound port) is in `State` end to
end; the Services rows that draw it are M2, so no screen fakes a consumer row to fill it.

Status of every feature the Tauri client has: [`docs/parity-checklist.md`](docs/parity-checklist.md).

## Rune pin

| | |
|---|---|
| Repository | `https://github.com/anomalyco/rune` |
| Branch | `dev` |
| **Pinned rev** | **`af7e2ae2b4fa560a7aa05356e74c32f0a46aabb6`** (2026-12-05) |
| Toolchain | Rust `1.99.1` (`rust-toolchain.toml`), edition 2024 |

Every Rune dependency **and every `[patch.crates-io]` entry** in `Cargo.toml` carries that same
`rev`. Cargo does not inherit patches from a git dependency: one line drifting means two copies of
Rune, or a patch silently not applied. Verify with `scripts/check_rune_pins.py` (bump procedure:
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

Named scenes: `overview`, `services`, `devices`, `preferences`, `light`, `dark`, `en`, `zh`.
(`en`/`zh` matter on a machine whose language is the other one: the app follows the OS on first
launch.)

The `overview` scene starts the engine and waits for its identity, so a snapshot of it shows this
machine's real NodeID instead of "not connected yet"; every other scene leaves the engine stopped.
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
crates/
  app/                 the binary `meshly`: State, view, scenes, i18n catalogs (locales/)
  theme/               meshly's design language as a Rune kit theme (light + dark)
  engine/              the only crate that names meshly-core: engine thread + typed events
  net/                 meshly-web client: reqwest + cookie jar              (M0: stub)
  store/               local persistence + keychain secrets                 (M0: stub)
docs/ARCHITECTURE.md   crate layout, state model, threading
docs/parity-checklist.md
```

## Not in this repo (yet)

Sign-in, meshly-web calls, the service tables, packaging/signing and anything dsh-related. Each has
a milestone and an owner in the umbrella plan,
`../docs/meshly-client-rune-plan.md`.

## The meshly-core pin

`crates/engine/Cargo.toml` pins `wms-why/meshly-core` by **rev**, not by branch, so a client build
cannot drift with the engine's history:

| | |
|---|---|
| Repository | `https://github.com/wms-why/meshly-core` |
| **Pinned rev** | **`419f3cd611299ba7f0884552c36b67f5d8cbc28d`** (branch `feat/client-lib`) |

That rev carries the `[lib]` target this repo needs (`meshly_core_client::run`, `node_id`,
`load_identity`, `pair`) and installs no global tracing subscriber, so the app keeps its own
logging. `node_id` returns iroh's canonical form, 64-char lowercase hex — the same string
`meshly-core-client id` prints; `meshly-core-client id --base32` prints the unpadded base32 form of
the same key. Bumping it is its own change with `cargo build && cargo test`; the Rune pin is
unrelated (`scripts/check_rune_pins.py` only checks Rune).
