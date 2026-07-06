# ═══════════════════════════════════════════════════════
#  Sentinel IDS — Enable Live Capture
#  Run as Administrator after installing Npcap
# ═══════════════════════════════════════════════════════

Write-Host ""
Write-Host "  Checking Npcap..." -ForegroundColor Cyan

# Verify Npcap installed
$npcap = Test-Path "C:\Windows\System32\Npcap\wpcap.dll"
if (-not $npcap) {
    Write-Host "  ERROR: Npcap not found!" -ForegroundColor Red
    Write-Host "  Install from: $env:USERPROFILE\Downloads\npcap-installer.exe" -ForegroundColor Yellow
    Read-Host "Press Enter to exit"
    exit 1
}
Write-Host "  Npcap detected!" -ForegroundColor Green

# Check admin
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]"Administrator")
if (-not $isAdmin) {
    Write-Host "  ERROR: Must run as Administrator!" -ForegroundColor Red
    Read-Host "Press Enter to exit"
    exit 1
}
Write-Host "  Running as Administrator!" -ForegroundColor Green

# Update .env to enable live capture
$envPath = "$PSScriptRoot\.env"
$content = Get-Content $envPath -Raw
$content = $content -replace "SENTINEL_DEMO=true",  "SENTINEL_DEMO=false"
$content = $content -replace "SENTINEL_DEMO=True",  "SENTINEL_DEMO=false"
Set-Content $envPath $content
Write-Host "  .env updated: SENTINEL_DEMO=false" -ForegroundColor Green

# Set interface
$env:SENTINEL_DEMO    = "false"
$env:CAPTURE_INTERFACE = "Wi-Fi"

Set-Location $PSScriptRoot

Write-Host ""
Write-Host "  =======================================" -ForegroundColor Cyan
Write-Host "  LIVE CAPTURE ACTIVE on Wi-Fi" -ForegroundColor Green
Write-Host "  Dashboard : http://localhost:8000" -ForegroundColor Cyan
Write-Host "  Login     : admin / sentinel123" -ForegroundColor Cyan
Write-Host "  =======================================" -ForegroundColor Cyan
Write-Host ""

python backend\main.py
