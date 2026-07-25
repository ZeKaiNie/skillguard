[CmdletBinding()]
param(
    [string]$Target = ""
)

$ErrorActionPreference = "Stop"
$Root = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path

if (-not $Target) {
    $hostLine = rustc -vV | Select-String "^host:"
    if (-not $hostLine) {
        throw "无法从 rustc 获取 Windows target triple"
    }
    $Target = ($hostLine.ToString() -split ":", 2)[1].Trim()
}

$Output = Join-Path $Root "desktop/src-tauri/binaries"
$Name = "skillguard-backend-$Target.exe"
$Source = Join-Path $Root "dist/skillguard-backend.exe"

New-Item -ItemType Directory -Force -Path $Output | Out-Null
uv run --with pyinstaller pyinstaller `
    --clean `
    --onefile `
    --noconsole `
    --name skillguard-backend `
    --paths (Join-Path $Root "backend") `
    (Join-Path $Root "desktop/sidecar_entry.py")

if (-not (Test-Path $Source)) {
    throw "PyInstaller 未生成 $Source"
}

Copy-Item $Source (Join-Path $Output $Name) -Force
Remove-Item (Join-Path $Root "build") -Recurse -Force -ErrorAction SilentlyContinue
Remove-Item (Join-Path $Root "dist") -Recurse -Force -ErrorAction SilentlyContinue
Remove-Item (Join-Path $Root "skillguard-backend.spec") -Force -ErrorAction SilentlyContinue
Write-Host "sidecar: $(Join-Path $Output $Name)"
