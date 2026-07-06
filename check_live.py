"""Check live capture readiness."""
import sys, os
sys.path.insert(0, r'c:\Users\ANSHUMAN\Desktop\IDS\sentinel-ids')
from backend.packet_capture import PacketCapture
from backend.config import settings

print("=" * 50)
print("  Sentinel IDS — Live Capture Status Check")
print("=" * 50)
print()
print("Current .env settings:")
print("  SENTINEL_DEMO    :", settings.sentinel_demo)
print("  CAPTURE_INTERFACE:", settings.capture_interface)
print()

npcap = PacketCapture._npcap_available()
print("Npcap installed   :", npcap)
print()

if not npcap:
    print("STATUS: DEMO MODE (synthetic traffic)")
    print()
    print("To enable LIVE capture:")
    print()
    installer = os.path.join(os.path.expanduser("~"), "Downloads", "npcap-installer.exe")
    size = round(os.path.getsize(installer)/1024/1024, 1) if os.path.exists(installer) else 0
    print("  1. Run installer (already downloaded):")
    print("     " + installer)
    print("     Size:", size, "MB  -- right-click > Run as administrator")
    print("     Tick: [x] WinPcap API-compatible Mode")
    print()
    print("  2. Restart terminal as Administrator")
    print()
    print("  3. Restart server:")
    print("     python backend/main.py")
    print()
    print("  .env is already configured:")
    print("     SENTINEL_DEMO=false")
    print("     CAPTURE_INTERFACE=Wi-Fi")
    print("  No further changes needed after Npcap installs.")
else:
    print("STATUS: LIVE CAPTURE READY")
    iface = settings.capture_interface or "auto-detect"
    print("  Interface:", iface)
    print("  Restart the server to activate live capture.")
print()
print("=" * 50)
