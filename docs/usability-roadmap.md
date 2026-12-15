# Usability roadmap

What is left on the desktop client's usability side, in the order it is worth doing. This is a
backlog, not a schedule: no dates, no estimates, no version numbers. A row moves out of this file
when it ships, and the parity checklist in [`parity-checklist.md`](parity-checklist.md) is where
"shipped" is recorded.

Priorities answer one question — **what does a person hit today?** — not "what is cheap".

- **Priority 1** — the flow a user is in ends in a dead end, a manual workaround, or a support
  conversation the app could have prevented.
- **Priority 2** — no dead end; the page gets slow or the work gets repetitive as the account grows.

Every row names the repo that has to change. `meshly-core` is upstream of both clients: a row that
needs a number the engine does not publish cannot be finished in the app.

## What is already there

The usability batch that closed this file's first draft shipped:

- **`[[expose]]` as a real form** — name, local address and an `enabled` switch on the Services tab;
  the secret in the keychain, the public `uuid` in the document, and the same public block a static
  folder draws (mask, reveal, copy, publish, unpublish).
- **Service share codes** — `meshly2.` invites through `meshly-engine::share`, with a QR rendered on
  a white plate, copy-code / copy-CLI / copy-image, and an off-frame-thread PNG save.
- **Launch auto-start** — `connection.autoStart`, decided once on `StoreEvent::SecretsReady`, never
  in a capture or a script, and never over a person's own Start / Stop.
- **Silent entitlement renewal** — a 24-hour window, one attempt at a time, a 60-second cooldown, a
  transient failure that keeps the token the engine is running with, and a 401 that ends the session
  with an inline card instead of a banner.
- **Direct link opening** — Open on published URLs and live HTTP/TCP rows, Copy `ssh` on live SSH
  rows, wildcard binds resolved to loopback, `http`/`https` only.
- **First-run checklist** — three derived steps on Overview, an action per open step, mode-aware
  "connected", and a dismissal the document remembers.
- **Device management** — inline rename and a two-press delete (with the this-host warning) on the
  Devices page, backed by `PATCH` / `DELETE /api/devices/$id`.
- **Guardrails** — every catalog key needs a distinct Chinese message, and no milestone or phase tag
  can reach user copy.

## Priority 1

### 1. Local port conflict, caught before Apply

- **Today:** a consumer row is saved with a `local_bind` (`127.0.0.1:19090` for `files`, `:0` for an
  SSH forward). If that port is taken — another meshly row, an unrelated server, a stale process —
  the engine tries the bind on the next start or apply and reports the failure as a row error. The
  person has already left the form; the fix is to work out which row asked for the port and retype
  it.
- **Gap:** nothing checks the address before the engine does, and nothing suggests a free one.
- **Where:** `meshly-desktop` (`crates/app`). A pre-check on save plus a "suggest another port"
  action on the row; the engine's own error stays the authority.
- **Done:** saving a row whose bind is already taken on this machine says so in the form, names the
  row that holds it, and offers a free port — and a row that is fine still saves silently.

### 2. Cloud group management

- **Today:** the desktop lists the account's groups read-only (name, role, device count) on the
  Devices tab. Creating a group, rotating its password, deleting it, adding a device to it and
  inviting a member all exist as `meshly-web` API routes (`/api/groups`, `/api/groups/$id`,
  `/members`, `/devices`) with no page in front of them and no call from the app. Sharing with a
  second person therefore means hand-writing an HTTP request.
- **Gap:** the product's core loop — put two machines in one group — is not reachable from either
  client's UI.
- **Where:** `meshly-web` first (`/app/groups`: create, rotate, delete, member and device lists).
  Group management is a web surface by decision — if the desktop grows the same actions it becomes a
  **client of those routes**, never a second implementation. The password an invite carries must keep
  going through the keychain (`SecretScope::Group`), never a form value in the document.
- **Done:** a person creates a group, adds two of their devices and hands a code to a colleague
  without leaving the app, and the desktop's group list reflects the change on the next refresh.

### 3. Live tunnel observability

- **Today:** a live row shows its phase, transport, bound port and `forwarded_streams` — the only
  live figure `meshly-core` publishes. A tunnel that is "live" but moving no data looks exactly like
  one that is being used, and the only way to tell is to read the log.
- **Gap:** no byte counters and no on-demand probe. `ConsumerStatus` in `meshly-core`
  (`crates/client/src/status.rs`) would have to carry `bytes_tx` / `bytes_rx`, and something has to
  dial the local bind and report whether it answers.
- **Where:** `meshly-core` first (counters on `ConsumerStatus`), then `meshly-desktop` (the row's
  figure, and a "check" action that opens the bound port and says what came back). The app must keep
  drawing without the counters when an older core is linked in — a missing field is not an error.
- **Done:** a live row shows throughput that moves when the tunnel is used, and one press confirms
  the local address actually answers.

### 4. Log export and a diagnostic bundle

- **Today:** the Preferences **Open log** dialog keeps the last 2000 lines, copies them to the
  clipboard and clears them, and production also appends to a daily rolling file kept for seven
  days. There is still no Open logs folder action and nothing that gathers the version, the engine
  phase and the redacted settings into one diagnostic bundle a person can attach to a report.
- **Gap:** every "it does not work" conversation starts by asking a non-technical user to find the
  logs folder or copy the dialog text and paste it somewhere.
- **Where:** `meshly-desktop` (`crates/app`). The write is already the pattern the QR save uses
  (`System::write_file`, off the frame thread) and the log lines are already in memory. Redaction is
  not optional: no `shared_secret`, no `uuid`, no entitlement token, no cookie — the same fields
  `Debug` already hides.
- **Done:** one button writes a bundle next to the settings (and one opens that folder), and a
  reviewer reading it can tell the version, the mode, the engine's phase and why the last attempt
  failed without asking follow-up questions.

## Priority 2

### 5. Search and filter for Services and Devices

- **Today:** every row is drawn, in insertion order, on both pages. With five rows that is fine; with
  thirty direct connections and a shared account it is a long scroll with no way to narrow it.
- **Gap:** no filter field, no "only live", no "only published", and no stable grouping.
- **Where:** `meshly-desktop` only; the rows are already in `State` and the filter is a view concern.
- **Done:** a field at the top of each list narrows it as you type (service name, device name,
  NodeID), and a filter that matches nothing says so instead of showing an empty page.

### 6. Settings export / import, and more than one profile

- **Today:** one settings document, one identity, one set of secrets. Moving a configuration to
  another machine means retyping every row and re-copying every secret by hand.
- **Gap:** no export, no import, and no way to keep (say) a work account and a home install apart.
- **Where:** `meshly-desktop`. Export must be explicit about what it does *not* contain (secrets are
  in the keychain and stay there) and import must refuse to overwrite silently.
- **Done:** a row set can be written to a file and read back on another machine with the same shape,
  and a second profile can be started without editing the first one's document.

## Known follow-up outside this batch

`meshly-web`'s `pnpm build` currently fails on a tooling skew that predates the usability work:
`@cloudflare/vite-plugin@1.39.0` calls `wrangler.unstable_getWorkerNameFromProject`, which the
lockfile's `wrangler@4.106.0` does not export. The route tree is regenerated by hand from
`@tanstack/router-generator` until that pair is bumped together; `pnpm typecheck`, `pnpm test` and
`pnpm lint` are unaffected. It belongs to `meshly-web`'s dependency maintenance, not to this
roadmap's priorities — but a release that needs `pnpm build` blocks on it.
