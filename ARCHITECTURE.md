# Carbon architecture

Carbon is split so that any layer can be replaced without touching the others.

```
crates/proto      the contract: JSON messages over \\.\pipe\carbon (no UI, no OS code)
crates/service    carbon-svc, the Windows service; every feature is a Module
crates/client     connects any front end to the service, keeps an AppState current
crates/ui-tauri   carbon.exe, a Tauri 2 window that draws AppState as a web page; nothing else lives here
```

## The rule that keeps it modular

The service never knows which front end is connected, and a front end only
sees `carbon-proto` types through `carbon-client`. All logic lives in the
service; a front end only draws state and sends requests.

## Replacing the front end

A new front end (webview, CLI, tray) needs one of:

- **Rust host**: depend on `carbon-client`, call `carbon_client::start` with a
  callback that draws `AppState`, send actions with `ClientHandle::request`.
  For a webview, the callback serializes the state to JS and JS calls
  `request` through the host. `crates/ui-tauri/src/main.rs` does exactly this.
- **Any language**: open `\\.\pipe\carbon` and speak the JSON in
  `crates/proto/src/lib.rs`, one object per line, `hello` first. A
  PowerShell client works the same way.

Then delete `crates/ui-tauri`. Nothing else changes.

## The window (`crates/ui-tauri`)

- `src/view.rs` turns `AppState` into the words and tones on screen and
  serializes them. All wording lives here, not in the page.
- `src/main.rs` emits that as the `screen` event on every change and every
  15 seconds (for "3 minutes ago"), and exposes the commands `screen`,
  `send` (any carbon-proto request but `hello`), `settings`,
  `set_start_with_windows` and `open_logs`.
- `web/` is the page: plain ES modules with Preact and htm vendored in
  `web/vendor`, so `cargo build` is the whole build, no Node needed.
  `capabilities/main.json` lists what the page may call.
- To inspect the page, start the app with
  `WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS=--remote-debugging-port=9333` and
  open `http://127.0.0.1:9333` in Edge or Chrome.
- Needs the WebView2 runtime, which ships with Windows 11 and current
  Windows 10.

## Adding a feature to the service

Implement `modules::Module` (id, name, start, health) in
`crates/service/src/modules/`, add it to `modules::all()`. Its health shows up
in every front end automatically. If it needs new requests or events, add them
to `carbon-proto` and answer them in `crates/service/src/ipc.rs`.

## Baits (`crates/service/src/modules/baits/`)

- `system.rs` reads the PC: user profiles, Desktop and Documents (refused when
  synced to the cloud), installed apps. An app counts as installed by its
  uninstall entry or its executable, never by its data folder, since baits
  create data folders and other bait tools plant fake ones.
- `catalog.rs` lists every bait: when it fits, and what it writes.
- `fake.rs` makes fresh random contents per PC, so baits cannot be fingerprinted.
- `engine.rs` plants, checks and removes. It never overwrites a file it did
  not write, and never deletes a file whose contents changed unless the user
  replants.
- `store.rs` records every planted file and its hash in `baits.json`.

Try it without touching your profile:

```
set CARBON_BAIT_ROOT=C:\temp\sandbox
set CARBON_DATA_DIR=C:\temp\sandbox-data
carbon-svc baits plan          # where each bait would go, writes nothing
carbon-svc baits check         # plant and check
carbon-svc baits remove-all
```

## Site blocker (`crates/service/src/modules/shield/`)

Carbon answers the PC's DNS on 127.0.0.1:53 and [::1]:53 (UDP and TCP). A
name on a turned-on list gets NXDOMAIN; everything else is forwarded.

- `lists.rs` downloads the HaGeZi wildcard lists, keeps them in
  `lists\<id>.txt` and refreshes them after 24 hours. In memory a list is one
  sorted string plus offsets, searched by the name and each of its parents.
- `filter.rs` decides: sites the user unblocked win, then the lists. Local
  names (single words, `.lan`, `.local`, `.home.arpa`, private reverse lookups,
  the adapters' DNS suffixes) always go to the network's DNS.
- `upstream.rs` forwards over DNS over HTTPS to IP addresses (Quad9 or
  Cloudflare), so it never needs DNS to find its resolver. When that fails it
  falls back to the network's own DNS in plain UDP.
- `adapters.rs` points every connected adapter at Carbon. Each adapter's own
  setting is saved in `dns-backup.json` first and given back when the module
  stops, when the blocker is turned off, on uninstall, and with
  `carbon-svc shield restore` after a crash. The service restarts itself after
  a crash, since the PC has no DNS while it is down.
- `server.rs` serves the sockets; `stats.rs` counts today's lookups and blocks.

`CARBON_SHIELD_ADAPTERS=off` serves DNS without touching the adapters, to test
with `nslookup example.com 127.0.0.1`.

## Apps (`crates/service/src/modules/apps/`)

Every 3 seconds `table.rs` reads Windows' TCP connection table with the
owning process of each connection; loopback ones are left out. The module names each
remote address from the sites NetShield looked up (`shield/names.rs`, shared
through `ModuleContext::dns_names`) and sends the list only when it changed.
"Cut off" adds the same persistent firewall filters the guard uses
(`src/system/firewall.rs`), recorded in `apps.json`; uninstalling lifts them.
UDP traffic is not listed yet.

## The app shell (`crates/ui-tauri/src/shell.rs`)

Tray icon (coloured after the home screen's state), one window per user (a
second launch shows the first window), and the sign-in entry
`carbon.exe --tray` that starts hidden in the tray. A new catch brings the
window up.

## Test package (`installer/`)

`package.ps1` builds in release mode and writes `dist\Carbon-<version>.zip`
with both programs, `install.ps1`, `uninstall.ps1` and a README. The install
copies to Program Files, locks `%ProgramData%\Carbon` to SYSTEM and
administrators (users can read), registers the service and opens the app.

## Running it

```
cargo build --workspace
target\debug\carbon-svc.exe console     # service in this terminal
target\debug\carbon.exe                 # the app
target\debug\carbon-svc.exe install     # as a real service (administrator)
```

Logs: the terminal in console mode, `%ProgramData%\Carbon\logs\service.log`
as a service. `CARBON_LOG=debug` for more detail.
