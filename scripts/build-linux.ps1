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

    Write-Host "[*] Cross-compiling static Linux ($Arch) binaries..." -ForegroundColor Cyan
    go build -ldflags="-s -w" -o $shieldOut ./cmd/shield
    go build -ldflags="-s -w" -o $evalOut ./cmd/eval

    Get-Item $shieldOut, $evalOut | Select-Object Name, Length
    Write-Host "[OK] Ready to SCP $shieldOut to Ubuntu and run:" -ForegroundColor Green
    Write-Host "     sudo bash /var/www/lab.amda23.my.id/setup-ubuntu.sh --update --shield --shield-bin /tmp/shield-linux-$Arch" -ForegroundColor Yellow
} finally {
    Remove-Item Env:GOOS, Env:GOARCH, Env:CGO_ENABLED -ErrorAction SilentlyContinue
    Pop-Location
}
