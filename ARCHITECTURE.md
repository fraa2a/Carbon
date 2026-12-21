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
  serializes them. Domain wording lives here; controls and navigation are localized in the page.
- `src/main.rs` emits that as the `screen` event on every change and every
  15 seconds (for "3 minutes ago"), and exposes the commands `screen`,
  `send` (any carbon-proto request but `hello`), `run_test`, `settings`,
  `set_start_with_windows`, `open_logs`, `program_details`, `show_in_folder`,
  `start_service`, `check_update` and `install_update`.
- `src/programs.rs` reads the name and icon out of a program file.
- `web/` is a React + TypeScript frontend. Vite compiles local assets to
  `web/dist`, the only directory embedded by Tauri. The Radix-based
  shadcn/ui components in `src/components/ui` are adapted from the official
  new-york-v4 registry (see SHADCN-LICENSE.txt). Hot toast uses bottom-right
  placement. Inline styles are for the components; scripts remain local.
- The host serializes initial state, timer snapshots and live state under one
  lock. The page subscribes before asking for the initial snapshot and never
  accepts an older revision.
- Protocol 5 uses separate local endpoints: access to the management endpoint
  is checked by Windows for SYSTEM/administrators. On the interactive endpoint
  the service looks at the calling program: one installed in its own folder is
  the app, which sees everything and may do whatever `weakens_protection`
  (`ipc.rs`) does not list. Any other program gets hello and redacted health.
- What weakens protection (restore, trust, turn off, unblock) goes through
  `src/elevated.rs`: a second `carbon.exe --elevated <job>` behind the Windows
  permission prompt does that one job and closes. The app never restarts.
  Connections resynchronize on lag. Upgrade the app and service together.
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
- `catalog.rs` lists every bait: when it fits, and what it writes. Browser
  baits are an extra profile folder that the browser does not know about, so
  they fit whether it is installed or not and never touch a real profile.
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
  `lists\<id>.txt` and refreshes them after 24 hours.
- `index.rs` compiles the turned-on lists into one hash table,
  `lists\compiled-<key>.bin`, and maps it into memory. The key changes with the
  lists, so an old file is never used by mistake.
- `wire.rs` reads and hashes the question where it lies, without allocating.
- `cache.rs` keeps the encrypted resolver's answers for as long as their
  records allow (24 hours at most) and fetches a new one when an answer about
  to run out is asked for. Answers from the network's own DNS are not kept.
  Changing the resolver or the DNS mode empties it.
- `filter.rs` decides: the user's own blocked and allowed sites win, the
  closest one first (`mail.example.com` before `example.com`), then the lists. Local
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
- `server.rs` serves the sockets. Each UDP socket has a thread that sends
  refusals and kept answers itself; the rest goes to the runtime. `stats.rs` counts today's lookups and blocks.

`CARBON_SHIELD_ADAPTERS=off` serves DNS without touching the adapters, to test
with `nslookup example.com 127.0.0.1`.

## Apps (`crates/service/src/modules/apps/`)

Every 3 seconds, or every 60 while no window is open, `table.rs` reads Windows' TCP connection table with the
owning process of each connection; loopback ones are left out. The module names each
remote address from the sites NetShield looked up (`shield/names.rs`, shared
through `ModuleContext::dns_names`) and sends the list only when it changed.
"Cut off" adds the same persistent firewall filters the guard uses
(`src/system/firewall.rs`), recorded in `apps.json`; uninstalling lifts them.
UDP traffic is not listed yet.

## Protection test (`crates/service/src/modules/selftest.rs`)

`RunSafeTest` copies the service program to `selftest\carbon-test.exe` in the
data folder and starts the copy, so it is judged like any unknown program. It
checks the internet, opens a bait, and waits. The guard freezes it and cuts
its internet as usual; a second run of the same file then shows whether the
block holds. The report has one answer per step, and `null` for a step that
could not be checked. The program, its block and its history entry are removed
at the end, and again at the next start if the service died in between.

## The app shell (`crates/ui-tauri/src/shell.rs`)

Closing the window destroys it, which ends its WebView2 processes: only the
tray icon stays. The app then sends `watch { live: false }`, and the service
only tells it about health, baits and catches until a window opens again.

Tray icon (coloured after the home screen's state), one window per user (a
second launch shows the first window), and the sign-in entry
`carbon.exe --tray` that starts hidden in the tray. A new catch brings the
window up. The overview keeps problems and pending decisions in focus;
module diagnostics live in Settings. Closing the app leaves protection running.
The separate native tray action **Stop service and exit…** requires a
connection, no pending decisions, explicit confirmation and Windows permission
to stop Carbon. It leaves the app open on cancellation or an unverified stop.
There is no webview or service-protocol command for this action. It changes
neither installation nor automatic startup policy.

The window opens only once the service answers (`service.rs`). When the
service is off, the app starts it, asking Windows for permission when needed.
If that is refused, the window does not open. A service that stops while the window is open leaves one
screen with a button to start it.

**Check for updates** in Settings (`update.rs`) asks GitHub for the latest
release, only when pressed. Installing downloads the installer, compares it
with its `.sha256` file and starts it.

## Test package (`installer/`)

Run `installer/package.ps1` in a clean Windows x64 checkout to build a
versioned test archive. It includes a git revision, checksums and licensing
records. Test packages are not for public release. The optional
`-RequireSigned` check requires previously signed scripts and binaries and is
not itself a signing process. Verify the publisher separately. The installer
stages upgrades next to the install directory and checks private storage ACLs.
See `installer/README.txt` for operating and recovery limits.

## Building and checking

In PowerShell with Node 24, Rust 1.98.1 and the Windows SDK installed:

```powershell
Push-Location crates/ui-tauri/web
npm ci --ignore-scripts
npm run build
npx --no-install playwright install chromium
npm test
Pop-Location
cargo test --workspace --locked
cargo build --workspace --locked
```

The browser tests use only a simulated local bridge. They do not operate the
Windows service. CI does not install, publish or deploy the service. Before a
stable release, verify startup, updates and rollback, role separation, adapter
changes, decision recovery and repeated removal in an isolated Windows VM.

Logs: the terminal in console mode, `%ProgramData%\Carbon\logs\service.log`
as a service. `CARBON_LOG=debug` for more detail.
