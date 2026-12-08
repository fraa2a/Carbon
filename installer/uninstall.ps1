# Removes Carbon: stops the app, removes the service, its baits and firewall
# blocks, gives the DNS back, and deletes the programs and Start menu entry.
# Settings, logs and quarantine stay in %ProgramData%\Carbon; delete that
# folder by hand to remove them too.

$ErrorActionPreference = 'Stop'

$principal = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Start-Process powershell.exe -Verb RunAs -ArgumentList @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "`"$PSCommandPath`"")
    exit
}

$target = Join-Path $env:ProgramFiles 'Carbon'
Get-Process carbon -ErrorAction SilentlyContinue | Stop-Process -Force

$svc = Join-Path $target 'carbon-svc.exe'
if (Get-Service Carbon -ErrorAction SilentlyContinue) {
    & $svc uninstall
    if ($LASTEXITCODE -ne 0) { throw 'The service could not be removed. Nothing else was changed.' }
}

Remove-Item (Join-Path ([Environment]::GetFolderPath('CommonPrograms')) 'Carbon.lnk') -ErrorAction SilentlyContinue
Remove-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run' -Name Carbon -ErrorAction SilentlyContinue
# This script may live in the folder it removes: delete it after exiting.
Start-Process cmd.exe -WindowStyle Hidden -ArgumentList "/c timeout /t 2 >nul & rmdir /s /q `"$target`""
Write-Host "Carbon is removed. Your settings and quarantine are still in $env:ProgramData\Carbon."
