# CyberShield AI — Single-Command Launcher
# Runs the entire website (Frontend UI + FastAPI Backend + Database) at ONE single link.
# Usage:
#   .\start_website.ps1         -> Localhost only (http://127.0.0.1:8000)
#   .\start_website.ps1 -Lan    -> Allow devices on your same Wi-Fi / LAN

param(
    [switch]$Lan
)

$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $Root

if (-not (Test-Path ".env")) {
    Copy-Item ".env.example" ".env"
    Write-Host "Created .env from .env.example" -ForegroundColor Cyan
}

if (-not (Test-Path "frontend\dist\index.html")) {
    Write-Host "Building frontend bundle..." -ForegroundColor Cyan
    npm --prefix frontend run build
}

$BindHost = if ($Lan) { "0.0.0.0" } else { "127.0.0.1" }

Write-Host ""
Write-Host "==========================================================" -ForegroundColor Green
Write-Host "  CyberShield AI is starting on ONE unified server:" -ForegroundColor Green
Write-Host "  PC Link:  http://127.0.0.1:8000" -ForegroundColor Cyan
if ($Lan) {
    $LanIPs = (ipconfig | Select-String "IPv4 Address" | ForEach-Object { ($_ -split ":")[-1].Trim() } | Where-Object { $_ -and $_ -notlike "127.*" })
    foreach ($ip in $LanIPs) {
        Write-Host "  Mobile (Same Wi-Fi): http://$($ip):8000" -ForegroundColor Yellow
    }
}
Write-Host "  API Docs: http://127.0.0.1:8000/docs" -ForegroundColor Cyan
Write-Host "==========================================================" -ForegroundColor Green
Write-Host ""

& "$Root\backend\.venv\Scripts\python.exe" -m uvicorn app.main:app --app-dir backend --host $BindHost --port 8000
