#Requires -RunAsAdministrator
# Use an elevated PowerShell session in a verified, unpacked test package.
$ErrorActionPreference = 'Stop'
$source = $PSScriptRoot
$target = Join-Path $env:ProgramFiles 'Carbon'
$stage = Join-Path $env:ProgramFiles ('Carbon.stage.' + [guid]::NewGuid())
$previous = Join-Path $env:ProgramFiles 'Carbon.previous'
$data = Join-Path $env:ProgramData 'Carbon'
$files = @('carbon.exe', 'carbon-svc.exe', 'uninstall.ps1')
$optionalFiles = @('update.ps1', 'manifest.json')
$copyFiles = @($files)
foreach ($opt in $optionalFiles) {
    if (Test-Path -LiteralPath (Join-Path $source $opt) -PathType Leaf) {
        $copyFiles += $opt
    }
}
$app = Join-Path $target 'carbon.exe'
$svc = Join-Path $target 'carbon-svc.exe'
$manifest = Get-Content -Raw -LiteralPath (Join-Path $source 'manifest.json') | ConvertFrom-Json
$admin = [System.Security.Principal.SecurityIdentifier]::new('S-1-5-32-544')
$system = [System.Security.Principal.SecurityIdentifier]::new('S-1-5-18')

function Assert-RegularPath([string]$Path) {
    $item = Get-Item -LiteralPath $Path -Force
    if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) {
        throw "Unexpected link at $Path. Check the installation manually."
    }
}
function Set-PrivateData([string]$Path) {
    Assert-RegularPath $Path
    $folder = Test-Path -LiteralPath $Path -PathType Container
    $inherit = [Security.AccessControl.InheritanceFlags]::None
    if ($folder) {
        $acl = [Security.AccessControl.DirectorySecurity]::new()
        $inherit = [Security.AccessControl.InheritanceFlags]'ContainerInherit,ObjectInherit'
    } else {
        $acl = [Security.AccessControl.FileSecurity]::new()
    }
    $acl.SetAccessRuleProtection($true, $false)
    $acl.SetOwner($admin)
    foreach ($sid in @($system, $admin)) {
        $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
            $sid, 'FullControl', $inherit, 'None', 'Allow'))
    }
    Set-Acl -LiteralPath $Path -AclObject $acl
    $actual = Get-Acl -LiteralPath $Path
    $rules = @($actual.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier]))
    if (!$actual.AreAccessRulesProtected -or $rules.Count -ne 2 -or
        $actual.GetOwner([Security.Principal.SecurityIdentifier]).Value -ne $admin.Value) {
        throw "Cannot verify private access for $Path"
    }
    foreach ($sid in @($system, $admin)) {
        if (!($rules | Where-Object { $_.IdentityReference.Value -eq $sid.Value -and
             $_.AccessControlType -eq 'Allow' -and $_.FileSystemRights -eq 'FullControl' })) {
            throw "Unexpected permissions for $Path"
        }
    }
    if ($folder) {
        foreach ($child in (Get-ChildItem -LiteralPath $Path -Force)) { Set-PrivateData $child.FullName }
    }
}

if (Test-Path -LiteralPath $previous) {
    throw "An earlier upgrade left $previous. Recover or archive it before continuing."
}
$hadTarget = Test-Path -LiteralPath $target
if ($hadTarget) {
    Assert-RegularPath $target
    foreach ($item in (Get-ChildItem -LiteralPath $target -Force)) {
        Assert-RegularPath $item.FullName
        if ($item.PSIsContainer -or $item.Name -notin ($files + $optionalFiles)) {
            throw "Unexpected item in the install directory: $($item.Name). Nothing replaced."
        }
    }
}
New-Item -ItemType Directory -Path $stage | Out-Null
$service = Get-Service -Name Carbon -ErrorAction SilentlyContinue
if ($service -and !$hadTarget) { throw 'Existing service has no installation directory. Repair before upgrading.' }
$restart = $service -and $service.Status -ne 'Stopped'
$swapped = $false
$moved = $false
try {
    foreach ($file in $copyFiles) {
        $inputPath = Join-Path $source $file
        Assert-RegularPath $inputPath
        Copy-Item -LiteralPath $inputPath -Destination $stage
        if ($file -ne 'manifest.json') {
            $hash = (Get-FileHash -Algorithm SHA256 -LiteralPath (Join-Path $stage $file)).Hash
            if ($hash -ne $manifest.files.$file) { throw "Package integrity check failed for $file" }
        }
    }
    Get-Process carbon -ErrorAction SilentlyContinue | Where-Object { $_.Path -eq $app } | Stop-Process -Force
    if ($restart) {
        Stop-Service -Name Carbon
        $service.WaitForStatus('Stopped', [TimeSpan]::FromSeconds(60))
    }
    if (Get-Process carbon-svc -ErrorAction SilentlyContinue) {
        throw 'A service process is still open. Close the console instance and retry.'
    }
    if (!(Test-Path -LiteralPath $data)) { New-Item -ItemType Directory -Path $data | Out-Null }
    Set-PrivateData $data
    # Stage and previous are siblings on the same volume; never mix binary versions.
    if ($hadTarget) {
        [IO.Directory]::Move($target, $previous)
        $moved = $true
    }
    [IO.Directory]::Move($stage, $target)
    $swapped = $true
    if ($service) { Start-Service -Name Carbon }
    else {
        & $svc install
        if ($LASTEXITCODE -ne 0) { throw 'Service registration or startup failed.' }
    }
    (Get-Service -Name Carbon).WaitForStatus('Running', [TimeSpan]::FromSeconds(60))
} catch {
    $failure = $_
    # Never remove the recovery tools after a first install partially registered.
    if ($swapped -and $moved) {
        $current = Get-Service -Name Carbon -ErrorAction SilentlyContinue
        if ($current -and $current.Status -ne 'Stopped') {
            Stop-Service -Name Carbon
            $current.WaitForStatus('Stopped', [TimeSpan]::FromSeconds(60))
        }
        [IO.Directory]::Move($target, $stage)
    }
    if ($moved) { [IO.Directory]::Move($previous, $target) }
    if ($restart -and (Get-Service Carbon).Status -eq 'Stopped') { Start-Service Carbon }
    throw $failure
} finally {
    # Staging contains only the three known files created above.
    if (Test-Path -LiteralPath $stage) {
        foreach ($file in ($files + $optionalFiles)) {
            $staged = Join-Path $stage $file
            if (Test-Path -LiteralPath $staged) { Remove-Item -LiteralPath $staged -Force }
        }
        [IO.Directory]::Delete($stage)
    }
}
if ($moved) {
    foreach ($file in ($files + $optionalFiles)) {
        $old = Join-Path $previous $file
        if (Test-Path -LiteralPath $old) { Remove-Item -LiteralPath $old -Force }
    }
    [IO.Directory]::Delete($previous)
}
$uninstall = Join-Path $target 'uninstall.ps1'
$shortcut = (New-Object -ComObject WScript.Shell).CreateShortcut((Join-Path ([Environment]::GetFolderPath('CommonPrograms')) 'Carbon.lnk'))
$shortcut.TargetPath = $app
$shortcut.Description = 'Carbon protection'
$shortcut.Save()
if (!$hadTarget) {
    Set-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run' -Name Carbon -Value "`"$app`" --tray"
}
# Register in Windows Settings -> Apps -> Installed apps.
$uninstallKey = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Carbon'
if (!(Test-Path -LiteralPath $uninstallKey)) {
    New-Item -Path $uninstallKey -Force | Out-Null
}
$sizeBytes = (Get-ChildItem -LiteralPath $target -File | Measure-Object -Property Length -Sum).Sum
$sizeKb = [int][Math]::Ceiling($sizeBytes / 1024)
$uninstallCmd = "powershell.exe -NoProfile -ExecutionPolicy Bypass -File `"$uninstall`""
Set-ItemProperty -LiteralPath $uninstallKey -Name DisplayName -Value 'Carbon'
Set-ItemProperty -LiteralPath $uninstallKey -Name DisplayVersion -Value ([string]$manifest.version)
Set-ItemProperty -LiteralPath $uninstallKey -Name Publisher -Value 'Carbon'
Set-ItemProperty -LiteralPath $uninstallKey -Name InstallLocation -Value $target
Set-ItemProperty -LiteralPath $uninstallKey -Name DisplayIcon -Value "$app,0"
Set-ItemProperty -LiteralPath $uninstallKey -Name UninstallString -Value $uninstallCmd
Set-ItemProperty -LiteralPath $uninstallKey -Name QuietUninstallString -Value $uninstallCmd
Set-ItemProperty -LiteralPath $uninstallKey -Name URLInfoAbout -Value 'https://github.com/fraa2a/Carbon'
Set-ItemProperty -LiteralPath $uninstallKey -Name NoModify -Value 1 -Type DWord
Set-ItemProperty -LiteralPath $uninstallKey -Name NoRepair -Value 1 -Type DWord
Set-ItemProperty -LiteralPath $uninstallKey -Name EstimatedSize -Value $sizeKb -Type DWord
Write-Host 'Carbon service started. Open Carbon from Start to verify module health.'
