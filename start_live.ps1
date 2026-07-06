# ═══════════════════════════════════════════════════════════
#  Sentinel IDS — Live Capture Launcher
#  Starts the server with REAL packet capture on Wi-Fi
#  Run this script as Administrator after installing Npcap
# ═══════════════════════════════════════════════════════════

$ErrorActionPreference = "Stop"

Write-Host ""
Write-Host "=========================================" -ForegroundColor Cyan
Write-Host "  Sentinel IDS - Live Capture Mode" -ForegroundColor Cyan
Write-Host "=========================================" -ForegroundColor Cyan
Write-Host ""

# Check admin
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]"Administrator")
if (-not $isAdmin) {
    Write-Host "ERROR: This script must run as Administrator!" -ForegroundColor Red
    Write-Host "Right-click PowerShell -> 'Run as Administrator'" -ForegroundColor Yellow
    Write-Host "Then run:  .\start_live.ps1" -ForegroundColor Yellow
    pause
    exit 1
}

# Check Npcap
$npcap = Test-Path "C:\Windows\System32\Npcap\wpcap.dll"
if (-not $npcap) {
    Write-Host "WARNING: Npcap not detected!" -ForegroundColor Yellow
    Write-Host "Install Npcap from: $env:USERPROFILE\Downloads\npcap-installer.exe" -ForegroundColor Yellow
    Write-Host ""
    Write-Host "Starting in DEMO mode instead..." -ForegroundColor Gray
    $env:SENTINEL_DEMO = "true"
} else {
    Write-Host "Npcap detected - enabling live capture on Wi-Fi" -ForegroundColor Green
    $env:SENTINEL_DEMO    = "false"
    $env:CAPTURE_INTERFACE = "Wi-Fi"
}

# Change to project directory
Set-Location $PSScriptRoot

# Start server
Write-Host ""
Write-Host "Starting Sentinel IDS..." -ForegroundColor Green
Write-Host "Dashboard: http://localhost:8000" -ForegroundColor Cyan
Write-Host "Login:     admin / sentinel123" -ForegroundColor Cyan
Write-Host ""
python backend/main.py
