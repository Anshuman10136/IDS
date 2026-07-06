@echo off
:: ═══════════════════════════════════════════════════════
::  Sentinel IDS — One-Click Live Launcher
::  Double-click this file to start (runs as admin)
:: ═══════════════════════════════════════════════════════

:: Auto-elevate to admin
net session >nul 2>&1
if %errorLevel% neq 0 (
    echo Requesting Administrator privileges...
    powershell -Command "Start-Process cmd -ArgumentList '/c cd /d \"%~dp0\" && \"%~f0\"' -Verb RunAs"
    exit /b
)

cd /d "%~dp0"

echo.
echo  ==========================================
echo   Sentinel IDS - Starting...
echo  ==========================================
echo.

:: Check Npcap
if exist "C:\Windows\System32\Npcap\wpcap.dll" (
    echo  [OK] Npcap detected - LIVE CAPTURE enabled
    set SENTINEL_DEMO=false
    set CAPTURE_INTERFACE=Wi-Fi
) else (
    echo  [!!] Npcap not found - running in DEMO mode
    echo       Install: %USERPROFILE%\Downloads\npcap-installer.exe
    set SENTINEL_DEMO=true
)

echo.
echo  Dashboard : http://localhost:8000
echo  API Docs  : http://localhost:8000/api/docs
echo  Login     : admin / sentinel123
echo.

python backend\main.py
pause
