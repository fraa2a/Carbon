# Deterministic dependency inputs; no publishing, signing keys or deployment here.
param([switch]$RequireSigned)
$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot -Parent
$web = Join-Path $root 'crates\ui-tauri\web'
Push-Location $web
try {
    npm ci --ignore-scripts --no-fund --no-audit
    if ($LASTEXITCODE) { throw 'Frontend dependency setup failed.' }
    npm run build
    if ($LASTEXITCODE) { throw 'Frontend build failed.' }
} finally { Pop-Location }

cargo build --locked --release --workspace --manifest-path (Join-Path $root 'Cargo.toml')
if ($LASTEXITCODE) { throw 'The Rust build failed.' }
$sha = git -C $root rev-parse HEAD
if ($LASTEXITCODE -or !$sha) { throw 'Cannot identify the source commit.' }
$version = (Select-String -Path (Join-Path $root 'Cargo.toml') -Pattern '^version = "(.+)"').Matches[0].Groups[1].Value
$channel = if ($RequireSigned) { 'signed' } else { 'test' }
$name = "Carbon-$version-windows-x64-$channel-$($sha.Substring(0,8))"
$dist = Join-Path $root 'dist'
$out = Join-Path $dist $name
if (Test-Path -LiteralPath $out) { throw "Archive or rename the previous package: $out" }
New-Item -ItemType Directory -Force -Path $out | Out-Null
$target = if ($env:CARGO_TARGET_DIR) { $env:CARGO_TARGET_DIR } else { Join-Path $root 'target' }
Copy-Item (Join-Path $target 'release\carbon.exe'), (Join-Path $target 'release\carbon-svc.exe') $out
Copy-Item (Join-Path $PSScriptRoot 'install.ps1'), (Join-Path $PSScriptRoot 'uninstall.ps1'), (Join-Path $PSScriptRoot 'README.txt') $out
Copy-Item (Join-Path $root 'LICENSE'), (Join-Path $web 'SHADCN-LICENSE.txt'), (Join-Path $web 'dist\INTER-LICENSE.txt'), (Join-Path $web 'dist\third-party-licenses.txt') $out
$files = [ordered]@{}
foreach ($item in (Get-ChildItem -File -LiteralPath $out | Sort-Object Name)) {
    if ($RequireSigned -and $item.Extension -in @('.exe','.ps1')) {
        if ((Get-AuthenticodeSignature -LiteralPath $item.FullName).Status -ne 'Valid') {
            throw "$($item.Name) lacks a valid signature. No signed archive will be created."
        }
    }
    $files[$item.Name] = (Get-FileHash -Algorithm SHA256 -LiteralPath $item.FullName).Hash
}
[ordered]@{ version=$version; channel=$channel; revision=$sha; files=$files } |
    ConvertTo-Json -Depth 4 | Set-Content -Encoding UTF8 -Path (Join-Path $out 'manifest.json')
$zip = Join-Path $dist "$name.zip"
Compress-Archive -Path $out -DestinationPath $zip
$hash = (Get-FileHash -Algorithm SHA256 -LiteralPath $zip).Hash
"$hash  $name.zip" | Set-Content -Encoding Ascii -Path "$zip.sha256"
Write-Host "Package ready: $zip"
