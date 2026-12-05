# meshly-desktop

meshly's desktop client, written in Rust against [Rune](https://github.com/anomalyco/rune) — a
GPU-rendered, retained-mode, single-threaded-frame UI framework. It will drive `meshly-core`
**in process** for P2P tunnelling, so there is no sidecar, no `status.json` polling and no
hand-mirrored engine config.

This is **M0: the skeleton.** The shell, its four tabs, the theme and the i18n catalogs are real;
the engine, the meshly-web client and local persistence are typed stubs (see
[`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md)). No dsh feature, no camera capture — both are fixed
product decisions, see the umbrella plan.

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

## Test

```sh
cargo test             # headless: layout, accessibility tree, clicks, i18n
```

The shell tests use `App::headless_runtime`: no window, no display server, a deterministic virtual
clock. They assert that the sidebar and its four tabs exist in the accessibility tree, that
switching tabs really swaps the page, and that the Preferences theme/language controls are wired to
real state.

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
  engine/              typed command/event surface for meshly-core          (M0: stub)
  net/                 meshly-web client: reqwest + cookie jar              (M0: stub)
  store/               local persistence + keychain secrets                 (M0: stub)
docs/ARCHITECTURE.md   crate layout, state model, threading
docs/parity-checklist.md
```

## Not in this repo (yet)

Sign-in, engine integration, meshly-web calls, packaging/signing and anything dsh-related. Each has
a milestone and an owner in the umbrella plan,
`../docs/meshly-client-rune-plan.md`.
