# Carbon architecture

Carbon is split so that any layer can be replaced without touching the others.

```
crates/proto      the contract: JSON messages over \\.\pipe\carbon (no UI, no OS code)
crates/service    carbon-svc, the Windows service; every feature is a Module
crates/client     connects any front end to the service, keeps an AppState current
crates/ui-slint   carbon.exe, draws AppState with Slint; nothing else lives here
```

## The rule that keeps it modular

The service never knows which front end is connected, and a front end only
sees `carbon-proto` types through `carbon-client`. All logic lives in the
service; a front end only draws state and sends requests.

## Replacing Slint

A new front end (webview, CLI, tray) needs one of:

- **Rust host**: depend on `carbon-client`, call `carbon_client::start` with a
  callback that draws `AppState`, send actions with `ClientHandle::request`.
  For a webview, the callback serializes the state to JS and JS calls
  `request` through the host. `crates/ui-slint/src/main.rs` is the example.
- **Any language**: open `\\.\pipe\carbon` and speak the JSON in
  `crates/proto/src/lib.rs`, one object per line, `hello` first. A
  PowerShell client works the same way.

Then delete `crates/ui-slint`. Nothing else changes.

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

## Running it

```
cargo build --workspace
target\debug\carbon-svc.exe console     # service in this terminal
target\debug\carbon.exe                 # the app
target\debug\carbon-svc.exe install     # as a real service (administrator)
```

Logs: the terminal in console mode, `%ProgramData%\Carbon\logs\service.log`
as a service. `CARBON_LOG=debug` for more detail.
