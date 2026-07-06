"""
Sentinel IDS — Attack Simulator
================================
Injects synthetic attack traffic directly into the Sentinel IDS REST API
so you can test all detectors without root / raw-socket privileges.

Usage (while Sentinel IDS is running):
    python simulate_attack.py [--host http://localhost:8000] [--scenario all]

Scenarios:
  port_scan     — triggers PortScan detector
  syn_flood     — triggers SYNFlood detector
  brute_force   — triggers BruteForce detector
  dns_tunnel    — triggers DNSTunneling detector
  icmp_flood    — triggers ICMPFlood detector
  http_anomaly  — triggers HTTPAnomaly detector
  all           — run all scenarios sequentially (default)

NOTE: This script uses the IDS demo-mode packet queue endpoint.
      The IDS must be started with SENTINEL_DEMO=1 OR you must have
      live capture running.  The simulator directly triggers detector
      logic by calling the internal /api/simulate endpoint (enabled
      when DEBUG=true in config).
"""

import argparse
import sys
import time
import random
import asyncio

# ── Try to import httpx, fall back to urllib ──────────────────────────────────
try:
    import httpx
    def post(url, json):
        r = httpx.post(url, json=json, timeout=5)
        return r.status_code, r.json() if r.headers.get("content-type","").startswith("application/json") else {}
except ImportError:
    import urllib.request, json as _json
    def post(url, data):
        body = _json.dumps(data).encode()
        req  = urllib.request.Request(url, data=body, headers={"Content-Type":"application/json"}, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=5) as resp:
                return resp.status, _json.loads(resp.read())
        except Exception as e:
            return 0, {"error": str(e)}


# ── Colours ───────────────────────────────────────────────────────────────────
R = "\033[91m"; Y = "\033[93m"; G = "\033[92m"; C = "\033[96m"; W = "\033[0m"


def banner():
    print(f"""
{C}╔══════════════════════════════════════════════════════╗
║          Sentinel IDS — Attack Simulator             ║
║   Generates synthetic attack traffic for testing     ║
╚══════════════════════════════════════════════════════╝{W}
""")


def section(name):
    print(f"\n{Y}{'━'*56}{W}")
    print(f"{Y}  ► {name}{W}")
    print(f"{Y}{'━'*56}{W}")


def ok(msg):  print(f"  {G}✔{W}  {msg}")
def err(msg): print(f"  {R}✖{W}  {msg}")
def info(msg):print(f"  {C}·{W}  {msg}")


# ── Simulate endpoint wrapper ─────────────────────────────────────────────────
# The /api/simulate endpoint is a special test hook added to routes.py.
# It directly injects a packet dict into the detection pipeline.

def inject(base_url: str, packet: dict) -> bool:
    url = f"{base_url}/api/simulate"
    code, body = post(url, packet)
    if code in (200, 201):
        return True
    err(f"HTTP {code}: {body}")
    return False


# ── Individual scenarios ──────────────────────────────────────────────────────

def scenario_port_scan(base_url: str):
    section("Port Scan (15+ ports in 5s)")
    attacker = "203.0.113.42"
    target   = "192.168.1.100"
    sent = 0
    for port in range(1, 30):
        pkt = {
            "src_ip":    attacker,
            "dst_ip":    target,
            "src_port":  random.randint(49152, 65535),
            "dst_port":  port,
            "protocol":  "TCP",
            "tcp_flags": "S",
            "length":    60,
            "info":      "",
        }
        if inject(base_url, pkt): sent += 1
        time.sleep(0.05)
    ok(f"Sent {sent} SYN packets across 29 ports → PortScan alert expected")


def scenario_syn_flood(base_url: str):
    section("SYN Flood (150 SYNs in 3s)")
    attacker = "198.51.100.99"
    target   = "192.168.1.1"
    sent = 0
    for _ in range(150):
        pkt = {
            "src_ip":    attacker,
            "dst_ip":    target,
            "src_port":  random.randint(1024, 65535),
            "dst_port":  443,
            "protocol":  "TCP",
            "tcp_flags": "S",
            "length":    60,
            "info":      "",
        }
        if inject(base_url, pkt): sent += 1
        time.sleep(0.02)
    ok(f"Sent {sent} SYN packets → SYNFlood CRITICAL alert expected")


def scenario_brute_force(base_url: str):
    section("SSH Brute Force (25 attempts)")
    attacker = "45.33.32.156"
    target   = "10.0.0.5"
    sent = 0
    for _ in range(25):
        pkt = {
            "src_ip":    attacker,
            "dst_ip":    target,
            "src_port":  random.randint(49152, 65535),
            "dst_port":  22,
            "protocol":  "TCP",
            "tcp_flags": "S",
            "length":    74,
            "info":      "",
        }
        if inject(base_url, pkt): sent += 1
        time.sleep(0.08)
    ok(f"Sent {sent} SSH connection attempts → BruteForce HIGH alert expected")


def scenario_dns_tunnel(base_url: str):
    section("DNS Tunneling (long labels + high rate)")
    attacker = "172.16.100.50"
    dns_srv  = "8.8.8.8"
    # High-entropy subdomain (base64-like encoded payload)
    payload  = "aGVsbG93b3JsZHRoaXNpc2FkbnN0dW5uZWxpbmd0ZXN0cGF5bG9hZA"
    sent = 0
    for i in range(120):
        pkt = {
            "src_ip":    attacker,
            "dst_ip":    dns_srv,
            "src_port":  random.randint(1024, 65535),
            "dst_port":  53,
            "protocol":  "DNS",
            "tcp_flags": "",
            "length":    120,
            "info":      f"Q {payload}.exfil.attacker.com. type=TXT",
        }
        if inject(base_url, pkt): sent += 1
        time.sleep(0.02)
    ok(f"Sent {sent} DNS queries → DNSTunneling alert expected")


def scenario_icmp_flood(base_url: str):
    section("ICMP Flood (60 pings in 3s)")
    attacker = "10.10.10.10"
    target   = "192.168.1.1"
    sent = 0
    for _ in range(60):
        pkt = {
            "src_ip":    attacker,
            "dst_ip":    target,
            "src_port":  None,
            "dst_port":  None,
            "protocol":  "ICMP",
            "tcp_flags": "",
            "length":    84,
            "info":      "type=8 code=0",
        }
        if inject(base_url, pkt): sent += 1
        time.sleep(0.05)
    ok(f"Sent {sent} ICMP packets → ICMPFlood HIGH alert expected")


def scenario_http_anomaly(base_url: str):
    section("HTTP Anomaly (Nikto scan + SQLi)")
    attacker = "104.21.14.50"
    target   = "192.168.1.200"

    payloads = [
        # Nikto User-Agent
        b"GET /index.php HTTP/1.1\r\nHost: target.com\r\nUser-Agent: Nikto/2.1.6\r\n\r\n",
        # SQLi
        b"GET /login?user=admin'+OR+1=1--&pass=x HTTP/1.1\r\nHost: target.com\r\n\r\n",
        # Path traversal
        b"GET /../../etc/passwd HTTP/1.1\r\nHost: target.com\r\n\r\n",
        # Web shell
        b"GET /shell.php?cmd=whoami HTTP/1.1\r\nHost: target.com\r\n\r\n",
        # sqlmap
        b"GET /api/users HTTP/1.1\r\nHost: target.com\r\nUser-Agent: sqlmap/1.7.8\r\n\r\n",
    ]

    sent = 0
    for payload in payloads:
        pkt = {
            "src_ip":       attacker,
            "dst_ip":       target,
            "src_port":     random.randint(49152, 65535),
            "dst_port":     80,
            "protocol":     "HTTP",
            "tcp_flags":    "PA",
            "length":       len(payload),
            "info":         payload.split(b"\r\n")[0].decode("utf-8", errors="replace"),
            "raw_payload":  payload.hex(),   # JSON-safe hex encoding
        }
        if inject(base_url, pkt): sent += 1
        time.sleep(0.2)
    ok(f"Sent {sent} malicious HTTP requests → HTTPAnomaly alerts expected")


# ── Main ──────────────────────────────────────────────────────────────────────

SCENARIOS = {
    "port_scan":    scenario_port_scan,
    "syn_flood":    scenario_syn_flood,
    "brute_force":  scenario_brute_force,
    "dns_tunnel":   scenario_dns_tunnel,
    "icmp_flood":   scenario_icmp_flood,
    "http_anomaly": scenario_http_anomaly,
}


def main():
    parser = argparse.ArgumentParser(description="Sentinel IDS Attack Simulator")
    parser.add_argument("--host",     default="http://localhost:8000",
                        help="Sentinel IDS base URL")
    parser.add_argument("--scenario", default="all",
                        choices=list(SCENARIOS.keys()) + ["all"],
                        help="Which scenario to run (default: all)")
    parser.add_argument("--delay",    type=float, default=1.0,
                        help="Seconds between scenarios (default: 1)")
    args = parser.parse_args()

    banner()
    print(f"  Target  : {C}{args.host}{W}")
    print(f"  Scenario: {C}{args.scenario}{W}")

    # Quick connectivity check
    try:
        import urllib.request
        urllib.request.urlopen(f"{args.host}/api/health", timeout=3)
        ok("Sentinel IDS is reachable")
    except Exception as e:
        err(f"Cannot reach Sentinel IDS at {args.host}: {e}")
        err("Make sure it is running: python backend/main.py")
        sys.exit(1)

    if args.scenario == "all":
        for name, fn in SCENARIOS.items():
            fn(args.host)
            time.sleep(args.delay)
    else:
        SCENARIOS[args.scenario](args.host)

    print(f"\n{G}{'═'*56}{W}")
    print(f"{G}  Simulation complete. Check the dashboard for alerts.{W}")
    print(f"{G}  Dashboard: {args.host}/{W}")
    print(f"{G}{'═'*56}{W}\n")


if __name__ == "__main__":
    main()
