param(
    [string]$Arch = "amd64"
)

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
$binDir = Join-Path $root "bin"
New-Item -ItemType Directory -Force -Path $binDir | Out-Null

Push-Location $root
try {
    $env:GOOS = "linux"
    $env:GOARCH = $Arch
    $env:CGO_ENABLED = "0"

    $shieldOut = Join-Path $binDir "shield-linux-$Arch"
    $evalOut = Join-Path $binDir "eval-linux-$Arch"
    $consoleOut = Join-Path $binDir "console-linux-$Arch"

    Write-Host "[*] Cross-compiling static Linux ($Arch) binaries..." -ForegroundColor Cyan
    go build -ldflags="-s -w" -o $shieldOut ./cmd/shield
    go build -ldflags="-s -w" -o $evalOut ./cmd/eval
    go build -ldflags="-s -w" -o $consoleOut ./cmd/console

    Get-Item $shieldOut, $evalOut, $consoleOut | Select-Object Name, Length
    Write-Host "[OK] Static Linux binaries ready to upload to Ubuntu." -ForegroundColor Green
} finally {
    Remove-Item Env:GOOS, Env:GOARCH, Env:CGO_ENABLED -ErrorAction SilentlyContinue
    Pop-Location
}
