Carbon test build

Install
  Right-click install.ps1 > Run with PowerShell, and allow the administrator
  prompt. Carbon is copied to C:\Program Files\Carbon, its service starts,
  and the app opens. Running it again updates the install.
  The window needs the Microsoft Edge WebView2 runtime, which Windows 11
  and up-to-date Windows 10 already have.

What to try
  - Home: protection status at a glance.
  - Baits: bait files planted for this PC. Open one (for example with
    Notepad) to see a catch: the program is frozen and cut off, and Carbon
    asks what to do.
  - Network: sites on the turned-on lists no longer load in any app.
  - Apps: programs using the internet. "Cut off" blocks one completely.
  - Closing the window keeps Carbon in the tray, next to the clock.

Remove
  Run uninstall.ps1 from C:\Program Files\Carbon (or from this folder).
  It removes the service, the baits and every firewall block, and gives your
  DNS settings back. Settings, logs and quarantine stay in
  C:\ProgramData\Carbon.

If the internet stops working
  Open a terminal as administrator and run:
    "C:\Program Files\Carbon\carbon-svc.exe" shield restore
