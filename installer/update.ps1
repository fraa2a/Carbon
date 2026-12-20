# Checks for and installs Carbon updates from GitHub Releases or a local zip.
# Supports -CheckOnly without administrator privileges.
param(
    [string]$Repo = 'fraa2a/Carbon',
    [string]$ZipPath,
    [string]$ExpectedSha256,
    [switch]$CheckOnly,
    [switch]$RequireSigned,
    [switch]$Force
)

$ErrorActionPreference = 'Stop'
$target = Join-Path $env:ProgramFiles 'Carbon'
$installedManifest = Join-Path $target 'manifest.json'
$installedSvc = Join-Path $target 'carbon-svc.exe'

function Assert-Admin {
    $principal = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'Installing an update requires an elevated PowerShell window.'
    }
}

function Assert-NoReparsePoints([string]$Root) {
    $item = Get-Item -LiteralPath $Root -Force
    if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) {
        throw "Unexpected link at $Root. Aborting update."
    }
    if ($item.PSIsContainer) {
        foreach ($child in (Get-ChildItem -LiteralPath $Root -Recurse -Force)) {
            if ($child.Attributes -band [IO.FileAttributes]::ReparsePoint) {
                throw "Unexpected link at $($child.FullName). Aborting update."
            }
        }
    }
}

function Get-InstalledVersion {
    if (Test-Path -LiteralPath $installedManifest -PathType Leaf) {
        try {
            $m = Get-Content -Raw -LiteralPath $installedManifest | ConvertFrom-Json
            if ($m.version) { return [string]$m.version }
        } catch {
            Write-Warning "Could not read installed manifest: $_"
        }
    }
    if (Test-Path -LiteralPath $installedSvc -PathType Leaf) {
        $info = (Get-Item -LiteralPath $installedSvc).VersionInfo
        if ($info.ProductVersion) { return ($info.ProductVersion -replace '[^0-9.]', '').Trim('.') }
    }
    return $null
}

function Compare-SemVer([string]$Left, [string]$Right) {
    $cleanLeft = ($Left -replace '^v', '') -replace '-.*$', ''
    $cleanRight = ($Right -replace '^v', '') -replace '-.*$', ''
    try {
        $a = [version]$cleanLeft
        $b = [version]$cleanRight
        return $a.CompareTo($b)
    } catch {
        return [string]::Compare($cleanLeft, $cleanRight, [StringComparison]::OrdinalIgnoreCase)
    }
}

function Verify-Package([string]$PackageDir, [switch]$CheckSignatures) {
    Assert-NoReparsePoints $PackageDir
    $manifestPath = Join-Path $PackageDir 'manifest.json'
    if (!(Test-Path -LiteralPath $manifestPath -PathType Leaf)) {
        throw 'Downloaded package is missing manifest.json.'
    }
    $manifest = Get-Content -Raw -LiteralPath $manifestPath | ConvertFrom-Json
    if (!$manifest.files) {
        throw 'manifest.json is missing file hashes.'
    }
    foreach ($required in @('carbon.exe', 'carbon-svc.exe', 'install.ps1', 'uninstall.ps1')) {
        if (!$manifest.files.PSObject.Properties[$required]) {
            throw "manifest.json is missing required file entry: $required"
        }
        $filePath = Join-Path $PackageDir $required
        if (!(Test-Path -LiteralPath $filePath -PathType Leaf)) {
            throw "Package is missing required file: $required"
        }
        $hash = (Get-FileHash -Algorithm SHA256 -LiteralPath $filePath).Hash
        if ($hash -ne $manifest.files.$required) {
            throw "SHA-256 mismatch for $required."
        }
        if ($CheckSignatures -and $required -in @('carbon.exe', 'carbon-svc.exe', 'install.ps1', 'uninstall.ps1')) {
            if ((Get-AuthenticodeSignature -LiteralPath $filePath).Status -ne 'Valid') {
                throw "$required lacks a valid Authenticode signature."
            }
        }
    }
    if ($manifest.files.PSObject.Properties['update.ps1']) {
        $updatePath = Join-Path $PackageDir 'update.ps1'
        if (!(Test-Path -LiteralPath $updatePath -PathType Leaf)) {
            throw 'Package is missing update.ps1 listed in manifest.json.'
        }
        $hash = (Get-FileHash -Algorithm SHA256 -LiteralPath $updatePath).Hash
        if ($hash -ne $manifest.files.'update.ps1') {
            throw 'SHA-256 mismatch for update.ps1.'
        }
        if ($CheckSignatures -and (Get-AuthenticodeSignature -LiteralPath $updatePath).Status -ne 'Valid') {
            throw 'update.ps1 lacks a valid Authenticode signature.'
        }
    }
    return $manifest
}

$currentVersion = Get-InstalledVersion
Write-Host ("Installed version: " + ($(if ($currentVersion) { $currentVersion } else { 'not installed' })))

$tempDir = Join-Path ([IO.Path]::GetTempPath()) ('carbon-update-' + [guid]::NewGuid())
try {
    if ($ZipPath) {
        if (!(Test-Path -LiteralPath $ZipPath -PathType Leaf)) {
            throw "Zip file not found: $ZipPath"
        }
        $archivePath = (Resolve-Path -LiteralPath $ZipPath).Path
        $shaFile = "$archivePath.sha256"
        if (!$ExpectedSha256 -and (Test-Path -LiteralPath $shaFile -PathType Leaf)) {
            $ExpectedSha256 = ((Get-Content -Raw -LiteralPath $shaFile).Trim() -split '\s+')[0]
        }
        if ($ExpectedSha256) {
            $actual = (Get-FileHash -Algorithm SHA256 -LiteralPath $archivePath).Hash
            if ($actual -ne $ExpectedSha256.ToUpperInvariant()) {
                throw "Archive SHA-256 mismatch. Expected $ExpectedSha256, got $actual."
            }
            Write-Host 'Archive SHA-256 verified.'
        } elseif (!$Force) {
            throw 'No SHA-256 checksum provided for local zip (provide .sha256 sidecar, -ExpectedSha256, or -Force).'
        }
        if ($CheckOnly) {
            Write-Host "Local package ready: $archivePath"
            return
        }
    } else {
        $headers = @{
            'User-Agent' = 'Carbon-Updater'
            'Accept'     = 'application/vnd.github+json'
        }
        $release = Invoke-RestMethod -Uri "https://api.github.com/repos/$Repo/releases/latest" -Headers $headers -TimeoutSec 30
        $latestTag = [string]$release.tag_name
        $latestVersion = $latestTag -replace '^v', ''
        Write-Host "Latest release: $latestTag"

        if ($currentVersion -and !$Force -and (Compare-SemVer $currentVersion $latestVersion) -ge 0) {
            Write-Host 'Carbon is already up to date.'
            return
        }
        if ($CheckOnly) {
            Write-Host "Update available: $latestTag (run without -CheckOnly from an elevated terminal to install)."
            return
        }

        $zipAsset = $release.assets | Where-Object { $_.name -match '^Carbon-.*-windows-x64-.*\.zip$' } | Select-Object -First 1
        if (!$zipAsset) {
            throw "Release $latestTag does not contain a Windows x64 zip asset."
        }
        $shaAsset = $release.assets | Where-Object { $_.name -eq "$($zipAsset.name).sha256" } | Select-Object -First 1
        if (!$shaAsset -and !$Force) {
            throw "Release $latestTag is missing $($zipAsset.name).sha256. Refusing unverified download."
        }

        New-Item -ItemType Directory -Path $tempDir | Out-Null
        $archivePath = Join-Path $tempDir $zipAsset.name
        Write-Host "Downloading $($zipAsset.name)..."
        Invoke-WebRequest -Uri $zipAsset.browser_download_url -OutFile $archivePath -Headers $headers -TimeoutSec 180

        if ($shaAsset) {
            $shaText = (Invoke-WebRequest -Uri $shaAsset.browser_download_url -Headers $headers -TimeoutSec 30).Content
            $expected = ([string]$shaText).Trim().Split(' ', [StringSplitOptions]::RemoveEmptyEntries)[0]
            $actual = (Get-FileHash -Algorithm SHA256 -LiteralPath $archivePath).Hash
            if ($actual -ne $expected.ToUpperInvariant()) {
                throw "Downloaded archive SHA-256 mismatch. Expected $expected, got $actual."
            }
            Write-Host 'Downloaded archive SHA-256 verified.'
        }
    }

    Assert-Admin
    $extractDir = Join-Path $tempDir 'extract'
    New-Item -ItemType Directory -Force -Path $extractDir | Out-Null
    Expand-Archive -LiteralPath $archivePath -DestinationPath $extractDir -Force

    # Packages contain a single top-level Carbon-<version>-... folder.
    $inner = Get-ChildItem -LiteralPath $extractDir -Directory | Select-Object -First 1
    $packageDir = if ($inner) { $inner.FullName } else { $extractDir }

    $manifest = Verify-Package -PackageDir $packageDir -CheckSignatures:$RequireSigned
    Write-Host "Verified package version $($manifest.version) ($($manifest.channel))."

    if ($currentVersion -and !$Force -and (Compare-SemVer $currentVersion $manifest.version) -ge 0) {
        Write-Host "Installed version ($currentVersion) is already >= package version ($($manifest.version)). Use -Force to reinstall."
        return
    }

    Write-Host 'Running atomic installer...'
    & (Join-Path $packageDir 'install.ps1')
    if ($LASTEXITCODE -ne 0) {
        throw 'Installer failed.'
    }
    Write-Host "Carbon updated to $($manifest.version)."
} finally {
    if (Test-Path -LiteralPath $tempDir) {
        Remove-Item -LiteralPath $tempDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}
