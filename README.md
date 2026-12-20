# Carbon

Carbon is a free, open-source (GPL-3.0) Windows anti-stealer and network protection app built in Rust with a Tauri 2 + React desktop interface.

It plants decoy files (fake wallets, browser profiles, logins, API keys, and recovery phrases) where legitimate software never looks. When an unknown program opens or modifies one, Carbon freezes it, isolates it from the internet with Windows Filtering Platform, records forensics, and lets you decide what to do.

> **Important:** Carbon is a behavioral anti-stealer and DNS/network layer, not a full signature-based antivirus. If Windows Defender or another AV is turned off, Carbon tells you honestly on the Home screen.

## Features

- **Per-PC bait files (`baits`)**: plants fresh, randomized decoys per user profile across Desktop, Documents, browsers, crypto wallets, chat apps, and developer credentials. Never overwrites existing files and skips cloud-synced folders when unsafe.
- **Real-time ETW guard (`guard`)**: monitors `Microsoft-Windows-Kernel-File` events for opens, writes, deletes, and renames hitting baits. Freezes both the offending process and an untrusted launcher/parent (`NtSuspendProcess`), cuts internet access via persistent WFP filters (IPv4/IPv6), and stores quarantined files encrypted with Windows DPAPI (`CRBQ1` + SHA-256 verification) using atomic staging.
- **Granular catch decisions**: `Quarantine`, `Kill` (close without quarantine), `Allow once` (resume without permanent trust), and `Trust` (SHA-256 verified, revocable; Windows script hosts cannot be trusted permanently).
- **Verified AI coding agents bypass**: fail-closed allowlist for AI coding tools (Claude Code, Codex, Gemini CLI, Cursor, Windsurf, OpenCode, Aider, Copilot CLI). Checks process ancestry with `FILETIME` anti-PID-reuse, Authenticode publisher signatures, Mark-of-the-Web, and read-only vs write/delete access. Supports `Strict` (default: protects wallets, browsers, apps, KeePass, and recovery phrases) and `Permissive` modes with an audit log.
- **NetShield DNS blocker (`shield`)**: local DNS filter on `127.0.0.1:53` and `[::1]:53` using HaGeZi lists and DoH upstreams (Quad9 / Cloudflare) with safe fallback and automatic DNS restoration on stop/uninstall.
- **Per-app network rules (`apps`)**: lists live TCP and UDP activity per executable, maps remote IPs from NetShield lookups, and lets you cut apps off the internet with persistent WFP filters.
- **Safe self-test (`selftest`)**: triggers a harmless test catch on demand so you can confirm ETW detection is alive.
- **Isolated IPC**: separate admin-only control pipe (`\\.\pipe\carbon`) and redacted read-only health pipe (`\\.\pipe\carbon-status`), plus caller executable/elevation verification for sensitive requests.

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

### From a release package (recommended)

1. Download the latest `Carbon-<version>-windows-x64-*.zip` and its `.zip.sha256` file from GitHub Releases.
2. Verify the archive checksum:
   ```powershell
   Get-FileHash -Algorithm SHA256 .\Carbon-*.zip
   Get-Content .\Carbon-*.zip.sha256
   ```
3. Unpack the zip and run from an **elevated PowerShell** window inside the unpacked folder:
   ```powershell
   .\install.ps1
   ```
4. Open **Carbon** from the Start menu.

`install.ps1` verifies every file's SHA-256 against `manifest.json`, locks `%ProgramData%\Carbon` to `SYSTEM` and Administrators, swaps `%ProgramFiles%\Carbon` atomically with rollback on failure, and registers/starts the `Carbon` Windows service.

### Build a local package from source

```powershell
.\installer\package.ps1
```

This builds the React frontend (`npm ci --ignore-scripts && npm run build`), builds the release Rust workspace (`cargo build --locked --release --workspace`), generates `manifest.json` with SHA-256 hashes for every file, and writes `dist\Carbon-<version>-windows-x64-test-<sha>.zip` plus `.sha256`.

Pass `-RequireSigned` to enforce valid Authenticode signatures on every `.exe` and `.ps1` file before packaging.

## Updating

Use `installer\update.ps1` (also copied to `%ProgramFiles%\Carbon\update.ps1` after install):

```powershell
# Check if a newer release exists (no admin rights required)
& "$env:ProgramFiles\Carbon\update.ps1" -CheckOnly

# Download, verify SHA-256 + manifest, and atomically install the latest release (admin)
& "$env:ProgramFiles\Carbon\update.ps1"

# Install from a local release zip (admin)
& "$env:ProgramFiles\Carbon\update.ps1" -ZipPath .\Carbon-0.2.0-windows-x64-test-abcd1234.zip

# Require valid Authenticode signatures on downloaded binaries and scripts
& "$env:ProgramFiles\Carbon\update.ps1" -RequireSigned
```

`update.ps1` refuses to install if the archive checksum or `manifest.json` verification fails, detects symlink/reparse-point attacks, and delegates the actual swap to `install.ps1` so upgrades stay atomic and roll back automatically if service startup fails.

## Uninstalling

Open **Windows Settings -> Apps -> Installed apps**, search for **Carbon**, and click **Uninstall** (it will prompt for UAC).

You can also run it directly from an **elevated PowerShell** window:

```powershell
& "$env:ProgramFiles\Carbon\uninstall.ps1"
```

Uninstall stops and removes the service, lifts all Carbon WFP firewall blocks, restores original DNS settings, removes planted unchanged baits, and deletes the program binaries. Settings, logs, and quarantined files are intentionally kept in `%ProgramData%\Carbon`.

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
