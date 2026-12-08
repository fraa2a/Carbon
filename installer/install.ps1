# Installs Carbon for testing: copies the two programs to Program Files,
# registers and starts the service, adds a Start menu entry and opens the app.
# Run it from the folder that holds carbon.exe and carbon-svc.exe.
# Running it again updates an existing install.

$ErrorActionPreference = 'Stop'

$principal = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    # The service and the firewall need an administrator. Ask once, then rerun.
    Start-Process powershell.exe -Verb RunAs -ArgumentList @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "`"$PSCommandPath`"")
    exit
}

$source = $PSScriptRoot
$target = Join-Path $env:ProgramFiles 'Carbon'
$data = Join-Path $env:ProgramData 'Carbon'
foreach ($file in 'carbon.exe', 'carbon-svc.exe') {
    if (-not (Test-Path (Join-Path $source $file))) { throw "$file is missing next to this script." }
}

Write-Host 'Closing the running copy of Carbon, if any...'
Get-Process carbon -ErrorAction SilentlyContinue | Stop-Process -Force
$service = Get-Service Carbon -ErrorAction SilentlyContinue
if ($service -and $service.Status -ne 'Stopped') {
    Stop-Service Carbon -Force
    $service.WaitForStatus('Stopped', [TimeSpan]::FromSeconds(30))
}
# A copy started by hand would keep the DNS port and the pipe.
Get-Process carbon-svc -ErrorAction SilentlyContinue | Stop-Process -Force

Write-Host "Copying Carbon to $target..."
New-Item -ItemType Directory -Force $target | Out-Null
Copy-Item (Join-Path $source 'carbon.exe'), (Join-Path $source 'carbon-svc.exe') $target -Force
Copy-Item (Join-Path $source 'uninstall.ps1') $target -Force -ErrorAction SilentlyContinue

# Only Windows and administrators may change Carbon's settings, lists and
# quarantine; everyone else may read them (the app opens the logs).
New-Item -ItemType Directory -Force $data | Out-Null
icacls $data /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-32-545:(OI)(CI)RX' | Out-Null

$svc = Join-Path $target 'carbon-svc.exe'
if ($service) {
    Write-Host 'Starting the updated service...'
    Start-Service Carbon
} else {
    Write-Host 'Registering the service...'
    & $svc install
    if ($LASTEXITCODE -ne 0) { throw 'The service could not be installed.' }
}

$app = Join-Path $target 'carbon.exe'
$shortcut = (New-Object -ComObject WScript.Shell).CreateShortcut((Join-Path ([Environment]::GetFolderPath('CommonPrograms')) 'Carbon.lnk'))
$shortcut.TargetPath = $app
$shortcut.Description = 'Carbon protection'
$shortcut.Save()

# Open in the tray at sign-in, for the user who installs. The app's
# Settings page turns this off.
Set-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run' -Name Carbon -Value "`"$app`" --tray"

Start-Process $app
Write-Host 'Carbon is installed. You can close this window.'
