# Carbon Preventive Minifilter (Carbon 1.0)

This directory contains the kernel-mode Windows File System Minifilter (`FltMgr`)
scaffold for Carbon 1.0 preventive I/O protection.

## Design principles
- Minimal kernel surface: only intercepts `IRP_MJ_CREATE` for user-mode callers and forwards normalized paths to `carbon-svc` over `\CarbonMinifilterPort`.
- All behavioral correlation, trust rules, and user policy remain in the Rust service.
- Fail-open 50 ms timeout so a stalled user-mode process cannot deadlock Windows I/O.

## Build and signing prerequisites
Compiling and loading a Windows kernel minifilter requires tools outside a standard Rust workspace:
1. Visual Studio 2022/2026 C++ Desktop & Spectre-mitigated libraries.
2. Windows Driver Kit (WDK) matching the installed Windows SDK (`fltKernel.h`, `fltmgr.lib`).
3. An official Microsoft-assigned FSFilter Activity Monitor altitude (replace `370030` in `carbon_minifilter.inf`).
4. Local testing: sign with a test certificate and enable `bcdedit /set testsigning on` inside an isolated VM.
5. Public distribution: EV code-signing certificate + Windows Hardware Dev Center attestation signing.
