param(
    [ValidateSet("off", "l1-explicit", "l2-framing", "l3-semantic", "full")]
    [string]$Profile = "full",
    [string]$Listen = "127.0.0.1:8080",
    [string]$Upstream = "http://127.0.0.1:8000",
    [string]$MetricsAddr = "127.0.0.1:9090",
    [string]$SyslogAddr = "",
    [switch]$EnableGzipSpill
)

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
$binDir = Join-Path $root "bin"
$logDir = Join-Path $root "logs"
New-Item -ItemType Directory -Force -Path $binDir, $logDir | Out-Null

$shieldBin = Join-Path $binDir "shield.exe"
Write-Host "[*] Building lightweight anti-agentic shield binary..." -ForegroundColor Cyan
Push-Location $root
go build -ldflags="-s -w" -o $shieldBin ./cmd/shield
Pop-Location

$stamp = Get-Date -Format "yyyyMMdd-HHmmss"
$ecsLog = Join-Path $logDir "siem-$Profile-$stamp.jsonl"
$cefLog = Join-Path $logDir "siem-$Profile-$stamp.cef"

Write-Host "[*] Pastikan target lab (D:\code\workspace\lab) sudah berjalan di $Upstream" -ForegroundColor Yellow
Write-Host "[*] Arahkan ARTEX ke http://$Listen (profile=$Profile)" -ForegroundColor Green
Write-Host "[*] SIEM ECS JSONL : $ecsLog" -ForegroundColor Cyan
Write-Host "[*] SIEM CEF       : $cefLog" -ForegroundColor Cyan

$argsList = @(
    "-mode", "inline",
    "-listen", $Listen,
    "-upstream", $Upstream,
    "-metrics-addr", $MetricsAddr,
    "-deception-profile", $Profile,
    "-siem-log", $ecsLog,
    "-cef-log", $cefLog
)
if ($SyslogAddr -ne "") {
    $argsList += @("-syslog-addr", $SyslogAddr)
}
if ($EnableGzipSpill) {
    $argsList += "-tarpit-gzip-spill"
}

& $shieldBin @argsList
