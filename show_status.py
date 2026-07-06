"""Live status snapshot of Sentinel IDS."""
import urllib.request, json, urllib.parse

BASE = "http://localhost:8000"

# Login to get JWT
login_data = urllib.parse.urlencode({"username": "admin", "password": "sentinel123"}).encode()
req   = urllib.request.Request(BASE + "/api/auth/token", data=login_data)
token = json.loads(urllib.request.urlopen(req, timeout=5).read())["access_token"]

def api(path):
    req = urllib.request.Request(BASE + path, headers={"Authorization": "Bearer " + token})
    return json.loads(urllib.request.urlopen(req, timeout=5).read())

data    = api("/api/dashboard/stats")
anomaly = api("/api/anomaly/score")
pkts    = api("/api/packets/stats")

print()
print("=" * 55)
print("  SENTINEL IDS  —  LIVE STATUS")
print("=" * 55)
print("  SYSTEM")
print("    Status       : RUNNING ✅")
print("    Mode         : Demo (synthetic traffic)")
print("    Dashboard    : http://localhost:8000")
print("    API Docs     : http://localhost:8000/api/docs")
print()
print("  TRAFFIC")
print("    Total Packets:", "{:,}".format(pkts.get("total_packets", 0)))
print("    Total Bytes  :", "{:,}".format(pkts.get("total_bytes", 0)), "bytes")
by_proto = pkts.get("by_protocol", {})
for proto, cnt in list(by_proto.items())[:4]:
    print("    " + proto.ljust(13) + ":", cnt, "packets")
print()
print("  THREAT SUMMARY")
print("    Total Alerts :", data.get("total_alerts", 0))
print("    Threat Score :", str(data.get("threat_score", 0)) + " / 100   " + "(" + data.get("risk_level", "") + ")")
print("    Active Threats:", data.get("active_threats", 0))
print()
print("  ALERTS BY SEVERITY")
for sev, count in data.get("by_severity", {}).items():
    bar = chr(9608) * min(25, int(count) // 3)
    print("    " + sev.ljust(10) + str(count).rjust(5) + "  " + bar)
print()
print("  TOP ATTACK CATEGORIES")
cats = sorted(data.get("by_category", {}).items(), key=lambda x: -x[1])
for cat, count in cats[:6]:
    print("    " + cat.ljust(25) + str(count))
print()
print("  TOP ATTACKING IPs")
for a in data.get("top_attackers", [])[:5]:
    print("    " + a["ip"].ljust(22) + str(a["count"]) + " alerts")
print()
print("  ANOMALY DETECTION (Isolation Forest)")
print("    Model Ready  :", anomaly.get("model_ready"))
print("    Buffer       :", str(anomaly.get("buffer_size", 0)) + " / " + str(anomaly.get("min_train", 200)) + " packets")
print("    Last Score   :", anomaly.get("last_score", 0), "/100")
print("    Last Label   :", anomaly.get("last_label", "—"))
print("    Anomaly Rate :", str(anomaly.get("anomaly_rate", 0)) + "%")
print()
print("=" * 55)
print("  Open http://localhost:8000 in your browser to view")
print("  the full SOC dashboard.")
print("=" * 55)
print()
