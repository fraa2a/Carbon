# Carbon bootstrap installer:
#   irm https://raw.githubusercontent.com/fraa2a/Carbon/main/install.ps1 | iex
#
# Downloads the latest standard Carbon-Setup.exe installer from GitHub Releases,
# verifies its SHA-256 checksum, and runs the installer. No .ps1 files are left
# behind on the machine.

$ErrorActionPreference = 'Stop'
$repo = 'fraa2a/Carbon'
$headers = @{
    'User-Agent' = 'Carbon-Bootstrap'
    'Accept'     = 'application/vnd.github+json'
}

Write-Host 'Checking latest Carbon release...'
$release = Invoke-RestMethod -Uri "https://api.github.com/repos/$repo/releases/latest" -Headers $headers -TimeoutSec 30
$setupAsset = $release.assets | Where-Object { $_.name -match '^Carbon-Setup-.*-x64\.exe$' } | Select-Object -First 1
if (-not $setupAsset) {
    throw "Release $($release.tag_name) does not include Carbon-Setup-*-x64.exe."
}
$shaAsset = $release.assets | Where-Object { $_.name -eq "$($setupAsset.name).sha256" } | Select-Object -First 1
if (-not $shaAsset) {
    throw "Release $($release.tag_name) is missing $($setupAsset.name).sha256. Aborting unverified download."
}

$tempDir = Join-Path ([IO.Path]::GetTempPath()) ('carbon-setup-' + [guid]::NewGuid())
try {
    New-Item -ItemType Directory -Path $tempDir | Out-Null
    $installerPath = Join-Path $tempDir $setupAsset.name

    Write-Host "Downloading $($setupAsset.name) ($($release.tag_name))..."
    Invoke-WebRequest -Uri $setupAsset.browser_download_url -OutFile $installerPath -Headers $headers -TimeoutSec 180

    $shaText = (Invoke-WebRequest -Uri $shaAsset.browser_download_url -Headers $headers -TimeoutSec 30).Content
    $expected = ([string]$shaText).Trim().Split(' ', [StringSplitOptions]::RemoveEmptyEntries)[0].ToUpperInvariant()
    $actual = (Get-FileHash -Algorithm SHA256 -LiteralPath $installerPath).Hash.ToUpperInvariant()
    if ($actual -ne $expected) {
        throw "SHA-256 mismatch! Expected $expected, got $actual. Aborting."
    }
    Write-Host 'SHA-256 verified.'

    Write-Host 'Launching Carbon Setup...'
    $proc = Start-Process -FilePath $installerPath -Wait -PassThru
    if ($proc.ExitCode -ne 0) {
        throw "Installer exited with code $($proc.ExitCode)."
    }
    Write-Host "Carbon $($release.tag_name) installed."
} finally {
    if (Test-Path -LiteralPath $tempDir) {
        Remove-Item -LiteralPath $tempDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}
