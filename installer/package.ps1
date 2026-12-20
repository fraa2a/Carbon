# Builds the standard Windows installer (Carbon-Setup-<version>-x64.exe), its .sha256 sidecar,
# and Carbon-Update-Manifest.json.
# Requires NSIS (makensis) on PATH or in C:\Program Files (x86)\NSIS\makensis.exe.
param([switch]$RequireSigned, [switch]$OfficialRelease)
$ErrorActionPreference = 'Stop'
if ($OfficialRelease) { $RequireSigned = $true }
$root = Split-Path $PSScriptRoot -Parent
$web = Join-Path $root 'crates\ui-tauri\web'

$makensis = Get-Command makensis -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Source -First 1
if (-not $makensis) {
    $fallback = "${env:ProgramFiles(x86)}\NSIS\makensis.exe"
    if (Test-Path -LiteralPath $fallback -PathType Leaf) {
        $makensis = $fallback
    } else {
        throw 'NSIS (makensis.exe) not found. Install NSIS (e.g. choco install nsis -y or winget install NSIS.NSIS).'
    }
}

Push-Location $web
try {
    npm ci --ignore-scripts --no-fund --no-audit
    if ($LASTEXITCODE) { throw 'Frontend dependency setup failed.' }
    npm run build
    if ($LASTEXITCODE) { throw 'Frontend build failed.' }
} finally { Pop-Location }

cargo build --locked --release --workspace --manifest-path (Join-Path $root 'Cargo.toml')
if ($LASTEXITCODE) { throw 'The Rust build failed.' }

$version = (Select-String -Path (Join-Path $root 'Cargo.toml') -Pattern '^version = "(.+)"').Matches[0].Groups[1].Value
$dist = Join-Path $root 'dist'
$stage = Join-Path $dist 'nsis-stage'
if (Test-Path -LiteralPath $stage) { Remove-Item -LiteralPath $stage -Recurse -Force }
New-Item -ItemType Directory -Force -Path $stage | Out-Null

$target = if ($env:CARGO_TARGET_DIR) { $env:CARGO_TARGET_DIR } else { Join-Path $root 'target' }
Copy-Item (Join-Path $target 'release\carbon.exe'), (Join-Path $target 'release\carbon-svc.exe') $stage
Copy-Item (Join-Path $root 'LICENSE'), (Join-Path $web 'SHADCN-LICENSE.txt'), (Join-Path $web 'dist\third-party-licenses.txt') $stage

if ($RequireSigned) {
    foreach ($exe in @('carbon.exe', 'carbon-svc.exe')) {
        if ((Get-AuthenticodeSignature -LiteralPath (Join-Path $stage $exe)).Status -ne 'Valid') {
            throw "$exe lacks a valid Authenticode signature."
        }
    }
}

$outFile = Join-Path $dist "Carbon-Setup-$version-x64.exe"
& $makensis `
    "/DCARBON_VERSION=$version" `
    "/DCARBON_STAGE_DIR=$stage" `
    "/DCARBON_OUT_FILE=$outFile" `
    "/DCARBON_ICON=$(Join-Path $root 'crates\ui-tauri\icons\icon.ico')" `
    (Join-Path $PSScriptRoot 'carbon.nsi')
if ($LASTEXITCODE) { throw 'NSIS build failed.' }

if ($RequireSigned) {
    if ((Get-AuthenticodeSignature -LiteralPath $outFile).Status -ne 'Valid') {
        throw "$outFile lacks a valid Authenticode signature."
    }
}

$hash = (Get-FileHash -Algorithm SHA256 -LiteralPath $outFile).Hash.ToLowerInvariant()
"$hash  $(Split-Path $outFile -Leaf)" | Set-Content -Encoding Ascii -Path "$outFile.sha256"

$nowUnix = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
$expiresUnix = [DateTimeOffset]::UtcNow.AddDays(90).ToUnixTimeSeconds()
$gitCommit = (git -C $root rev-parse --short HEAD 2>$null)
$sig = Get-AuthenticodeSignature -LiteralPath $outFile
$publisher = if ($sig.Status -eq 'Valid' -and $sig.SignerCertificate) { $sig.SignerCertificate.Subject } else { $null }
$manifest = [ordered]@{
    version            = $version
    min_version        = $version
    published_at       = $nowUnix
    expires_at         = $expiresUnix
    installer_name     = (Split-Path $outFile -Leaf)
    sha256             = $hash
    expected_publisher = $publisher
    require_signed     = [bool]$RequireSigned
    key_id             = if ($sig.SignerCertificate) { $sig.SignerCertificate.Thumbprint } else { $null }
    revoked_keys       = @()
    git_commit         = $gitCommit
} | ConvertTo-Json -Depth 4
$manifestPath = Join-Path $dist 'Carbon-Update-Manifest.json'
Set-Content -Encoding UTF8 -Path $manifestPath -Value $manifest

Remove-Item -LiteralPath $stage -Recurse -Force
Write-Host "Installer ready: $outFile"
Write-Host "Manifest ready: $manifestPath"
