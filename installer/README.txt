Carbon | Windows x64 test package
Requires a current WebView2 runtime. Test on a disposable Windows VM, not a
production PC: the service changes DNS, firewall and file state. Test builds
are unsigned unless explicitly verified. A checksum is not a signature.

From an elevated PowerShell session in a verified package:
  .\install.ps1
Open Carbon from Start. A standard account sees only redacted health.
For private details and controls, quit the tray app before opening Carbon
as administrator. Check Overview and Settings to confirm module health.
Closing the window keeps the app in the tray.

Updates stage both programs together and retain the previous directory during
startup. Do not retry over Carbon.previous: if power was lost during an
upgrade, first have an administrator check both directories and the service.
The rollback restores binaries, not a snapshot of system state.

Removal, from an elevated PowerShell session:
  & "$env:ProgramFiles\Carbon\uninstall.ps1"
On incomplete cleanup keep the installed files, reconnect any missing network
adapters and retry. Settings, logs and quarantine are intentionally retained
under ProgramData\Carbon. If the service is already stopped but network
settings need recovery, an administrator can use the installed helper:
  & "$env:ProgramFiles\Carbon\carbon-svc.exe" shield restore
