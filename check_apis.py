"""Quick API health-check script."""
import urllib.request, json

BASE = "http://localhost:8000"

TESTS = [
    "/api/health",
    "/api/alerts/stats",
    "/api/alerts/recent?limit=3",
    "/api/packets/stats",
    "/api/packets/live?limit=3",
    "/api/attacks",
    "/api/threat-score",
    "/api/anomaly/score",
    "/api/detectors",
    "/api/dashboard/stats",
]

all_ok = True
print("\n=== Sentinel IDS — API Health Check ===\n")
for path in TESTS:
    try:
        r    = urllib.request.urlopen(BASE + path, timeout=5)
        data = json.loads(r.read())
        code = r.getcode()

        if "health" in path:
            detail = f"status={data.get('status')}  version={data.get('version')}"
        elif "alerts/stats" in path:
            detail = f"total={data.get('total')}  by_severity={data.get('by_severity')}"
        elif "threat-score" in path:
            detail = f"score={data.get('score')}  risk={data.get('risk_level')}"
        elif "anomaly" in path:
            detail = f"label={data.get('last_label')}  score={data.get('last_score')}"
        elif "detectors" in path:
            detail = f"{[d['name'] for d in data]}"
        elif "packets/stats" in path:
            detail = f"total_packets={data.get('total_packets')}  protos={list(data.get('by_protocol', {}).keys())}"
        elif "live" in path:
            detail = f"{len(data)} packets"
        elif "attacks" in path:
            detail = f"{len(data)} attack records"
        elif "recent" in path:
            detail = f"{len(data)} alerts"
        elif "dashboard" in path:
            detail = f"total_alerts={data.get('total_alerts')}  threat_score={data.get('threat_score')}"
        else:
            detail = str(data)[:80]

        print(f"  [OK  {code}]  {path:<35}  {detail}")
    except Exception as e:
        print(f"  [FAIL]  {path:<35}  {e}")
        all_ok = False

# Test auth endpoint
print()
try:
    import urllib.parse
    login_data = urllib.parse.urlencode({"username": "admin", "password": "sentinel123"}).encode()
    req  = urllib.request.Request(BASE + "/api/auth/token", data=login_data)
    r    = urllib.request.urlopen(req, timeout=5)
    data = json.loads(r.read())
    has_token = "access_token" in data
    print(f"  [OK  200]  /api/auth/token (POST)       JWT={'YES' if has_token else 'NO'}")
except Exception as e:
    print(f"  [FAIL]  POST /api/auth/token  ->  {e}")
    all_ok = False

print()
print("=" * 50)
print("ALL ENDPOINTS OK ✅" if all_ok else "SOME ENDPOINTS FAILED ❌")
print("=" * 50)
print(f"\nDashboard  →  http://localhost:8000")
print(f"API Docs   →  http://localhost:8000/api/docs")
print(f"Login      →  admin / sentinel123\n")
