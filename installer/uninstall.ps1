# Retryable even if a previous release already removed the SCM entry.
# Settings, logs and quarantine are intentionally retained.
$ErrorActionPreference = 'Stop'
$principal = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    # Clicking Uninstall in Windows Settings launches unelevated; request UAC and wait.
    $argsList = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "`"$PSCommandPath`"")
    $proc = Start-Process -FilePath 'powershell.exe' -Verb RunAs -ArgumentList $argsList -Wait -PassThru
    exit $proc.ExitCode
}
$target = Join-Path $env:ProgramFiles 'Carbon'
$svc = Join-Path $target 'carbon-svc.exe'
$app = Join-Path $target 'carbon.exe'

if (!(Test-Path -LiteralPath $svc -PathType Leaf)) {
    throw 'Missing Carbon recovery helper. Restore the package before retrying.'
}
Get-Process carbon -ErrorAction SilentlyContinue | Where-Object { $_.Path -eq $app } | Stop-Process -Force
& $svc uninstall
if ($LASTEXITCODE -ne 0) { throw 'Cleanup is incomplete. Keep Carbon installed and retry as administrator.' }

$link = Join-Path ([Environment]::GetFolderPath('CommonPrograms')) 'Carbon.lnk'
if (Test-Path -LiteralPath $link) { Remove-Item -LiteralPath $link }
$key = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'
if (Get-ItemProperty -LiteralPath $key -Name Carbon -ErrorAction SilentlyContinue) {
    Remove-ItemProperty -LiteralPath $key -Name Carbon
}
$uninstallKey = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Carbon'
if (Test-Path -LiteralPath $uninstallKey) {
    Remove-Item -LiteralPath $uninstallKey -Force
}
# Explicit names only. Do not delete unknown user files or run hidden cleanup.
foreach ($file in @($app, $svc, (Join-Path $target 'uninstall.ps1'), (Join-Path $target 'update.ps1'), (Join-Path $target 'manifest.json'))) {
    if (Test-Path -LiteralPath $file) { Remove-Item -LiteralPath $file -Force }
    if (Test-Path -LiteralPath $file) { throw "Cannot remove $file." }
}
if (!(Get-ChildItem -LiteralPath $target -Force)) { Remove-Item -LiteralPath $target }
Write-Host "Carbon removed. Settings, logs and quarantine remain in $env:ProgramData\Carbon."
