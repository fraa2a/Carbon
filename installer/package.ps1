# Builds Carbon in release mode and puts a test package in dist\:
# a folder and a zip with the two programs and the install scripts.

$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot -Parent

cargo build --release --workspace --manifest-path (Join-Path $root 'Cargo.toml')
if ($LASTEXITCODE -ne 0) { throw 'The build failed.' }

$version = (Select-String -Path (Join-Path $root 'Cargo.toml') -Pattern '^version = "(.+)"').Matches[0].Groups[1].Value
$name = "Carbon-$version"
$dist = Join-Path $root 'dist'
$out = Join-Path $dist $name
Remove-Item $out -Recurse -Force -ErrorAction SilentlyContinue
New-Item -ItemType Directory -Force $out | Out-Null

Copy-Item (Join-Path $root 'target\release\carbon.exe'), (Join-Path $root 'target\release\carbon-svc.exe') $out
Copy-Item (Join-Path $PSScriptRoot 'install.ps1'), (Join-Path $PSScriptRoot 'uninstall.ps1'), (Join-Path $PSScriptRoot 'README.txt') $out

$zip = Join-Path $dist "$name.zip"
Remove-Item $zip -Force -ErrorAction SilentlyContinue
Compress-Archive -Path $out -DestinationPath $zip
Write-Host "Package ready: $zip"
