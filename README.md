# Carbon

Carbon is a free, open-source (GPL-3.0) Windows anti-stealer and network protection app built in Rust with a Tauri 2 + React desktop interface.

It plants decoy files (fake wallets, browser profiles, logins, API keys, and recovery phrases) where legitimate software never looks. When an unknown program opens or modifies one, Carbon freezes it, isolates it from the internet with Windows Filtering Platform, records forensics, and lets you decide what to do.

> **Important:** Carbon is a behavioral anti-stealer and DNS/network layer, not a full signature-based antivirus. If Windows Defender or another AV is turned off, Carbon tells you honestly on the Overview.

## Features

- **Per-PC bait files (`baits`)**: plants fresh, randomized decoys per user profile across Desktop, Documents, browsers, crypto wallets, chat apps, and developer credentials. Never overwrites existing files and skips cloud-synced folders when unsafe.
- **Real-time ETW guard (`guard`)**: monitors `Microsoft-Windows-Kernel-File` events for opens, writes, deletes, and renames hitting baits. Freezes both the offending process and an untrusted launcher/parent (`NtSuspendProcess`), cuts internet access via persistent WFP filters (IPv4/IPv6), and stores quarantined files encrypted with Windows DPAPI (`CRBQ1` + SHA-256 verification) using atomic staging.
- **Granular catch decisions**: `Quarantine`, `Kill` (close without quarantine), `Allow once` (resume without permanent trust), and `Trust` (SHA-256 verified, revocable; Windows script hosts cannot be trusted permanently).
- **Verified AI coding agents bypass**: off by default, turned on in Settings. Fail-closed allowlist for AI coding tools (Claude Code, Codex, Gemini CLI, Cursor, Windsurf, OpenCode, Aider, Copilot CLI). Checks process ancestry with `FILETIME` anti-PID-reuse, Authenticode publisher signatures, Mark-of-the-Web, and read-only vs write/delete access. Supports `Strict` (default: protects wallets, browsers, apps, KeePass, and recovery phrases) and `Permissive` modes with an audit log.
- **Site blocker (`shield`)**: your own blocked and allowed sites plus a local DNS filter on `127.0.0.1:53` and `[::1]:53` using HaGeZi lists and DoH upstreams (Quad9 / Cloudflare) with safe fallback and automatic DNS restoration on stop/uninstall.
- **Per-app network rules (`apps`)**: lists live TCP and UDP activity per executable, maps remote IPs from NetShield lookups, and lets you cut apps off the internet with persistent WFP filters.
- **Safe self-test (`selftest`)**: starts a harmless fake stealer on demand and reports whether it was caught, frozen and cut off the internet.
- **Isolated IPC**: an admin-only control pipe (`\\.\pipe\carbon`) and an interactive pipe (`\\.\pipe\carbon-status`) where the installed Carbon app sees everything and every other program gets redacted health. The app runs without administrator rights; each action that weakens protection asks Windows for permission on its own.

## Architecture

```text
crates/proto      JSON contract over Windows named pipes (no UI, no OS deps)
crates/client     connects any front end to the service and maintains AppState
crates/service    carbon-svc.exe (Windows service hosting all protection modules)
crates/ui-tauri   carbon.exe (Tauri 2 + React + shadcn/ui desktop app)
installer/        packaging, atomic install, SHA-256 updater, and uninstall scripts
```

All protection logic lives in `carbon-svc.exe`. The desktop UI only renders state and sends requests over IPC. See [ARCHITECTURE.md](ARCHITECTURE.md) and [PRODUCT.md](PRODUCT.md) for details.

## Requirements

- Windows 10/11 (x64)
- Administrator privileges for installation, ETW monitoring, WFP filters, and DNS filtering
- For building from source: Rust toolchain (`1.98.1` recommended in CI), Node.js 24+, WebView2 runtime

## Installation

### Option 1: Windows Installer (recommended)

Download `Carbon-Setup-<version>-x64.exe` from [GitHub Releases](https://github.com/fraa2a/Carbon/releases/latest) and double-click it. No PowerShell scripts are included or required.

The installer prompts for administrator rights (UAC), locks `%ProgramData%\Carbon` to `SYSTEM` and Administrators, registers and starts the `Carbon` Windows service, creates a Start menu shortcut, and adds **Carbon** to **Windows Settings -> Apps -> Installed apps**.

### Option 2: PowerShell one-liner

```powershell
irm https://raw.githubusercontent.com/fraa2a/Carbon/main/install.ps1 | iex
```

This fetches the latest `Carbon-Setup-*-x64.exe` and its `.sha256` checksum from GitHub Releases, verifies the SHA-256 strictly, launches the standard installer, and deletes temporary files when done.

### Updates

**Settings > Check for updates** looks for a newer release, downloads its installer, verifies the SHA-256 and opens it.

### Build the installer from source

Install [NSIS](https://nsis.sourceforge.io/), then run:

```powershell
.\installer\package.ps1
```

This builds the React frontend, builds the release Rust workspace, and outputs `dist\Carbon-Setup-<version>-x64.exe` plus `.sha256`. Pass `-RequireSigned` to enforce valid Authenticode signatures before packaging.

## Updating

Run the latest `Carbon-Setup-<version>-x64.exe` (or re-run the PowerShell one-liner above). The installer stops the running app and service, replaces both `carbon.exe` and `carbon-svc.exe` together, keeps your `%ProgramData%\Carbon` settings and quarantine intact, and restarts protection.

## Uninstalling

Open **Windows Settings -> Apps -> Installed apps**, search for **Carbon**, and click **Uninstall**.

The native `Uninstall.exe` stops and removes the service, lifts all Carbon WFP firewall blocks, restores original DNS settings, removes planted unchanged baits, and deletes the program binaries. Settings, logs, and quarantined files remain in `%ProgramData%\Carbon`.

## Development and Testing

```powershell
# Build web frontend
cd crates\ui-tauri\web
npm ci
npm run build
cd ..\..\..

# Run all workspace unit tests
cargo test --workspace

# Run the service in console mode (elevated for ETW / DNS / WFP)
target\debug\carbon-svc.exe console

# Test baits safely in a sandbox folder
$env:CARBON_BAIT_ROOT = "C:\temp\carbon-sandbox"
$env:CARBON_DATA_DIR  = "C:\temp\carbon-sandbox-data"
$env:CARBON_SHIELD_ADAPTERS = "off"
target\debug\carbon-svc.exe baits plan
target\debug\carbon-svc.exe baits check
target\debug\carbon-svc.exe baits remove-all
```

### Useful `carbon-svc` commands

- `carbon-svc console`: run in the foreground terminal
- `carbon-svc install` / `uninstall`: manage the Windows service (admin)
- `carbon-svc watch`: report bait opens/writes without acting on them (admin)
- `carbon-svc baits plan|check|remove-all`: inspect or manage bait files
- `carbon-svc shield restore`: restore saved adapter DNS settings after a crash

## Security Notes and Limits

- **Unsigned runtimes/agents**: by default, unsigned executables renamed to `claude.exe`, `node.exe`, etc. are not automatically exempted. Signed binaries are matched by Authenticode publisher.
- **Quarantine format**: new quarantined files use Windows DPAPI (`CRYPTPROTECT_LOCAL_MACHINE`) with a `CRBQ1` header and SHA-256 check; legacy XOR files can still be restored.
- **Logs**: `%ProgramData%\Carbon\logs\service.log` (set `CARBON_LOG=debug` for more detail).
- **CI/CD**: `.github/workflows/windows.yml` validates PowerShell scripts, builds the frontend, runs Playwright mock-IPC tests, and runs `cargo test --workspace --locked`. Pushing a `v*` tag triggers `.github/workflows/release.yml` to build and publish the release zip and `.sha256`.

## License

Licensed under [GPL-3.0-or-later](LICENSE). Third-party UI licenses are bundled in `crates/ui-tauri/web/SHADCN-LICENSE.txt` and generated during build.
