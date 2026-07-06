# 🛡️ Sentinel IDS — Enterprise-Grade Intrusion Detection System

> A production-ready, real-time Network-based Intrusion Detection System and mini SIEM platform. Built for cybersecurity portfolios and SOC monitoring demonstrations.

[![Python](https://img.shields.io/badge/Python-3.11-blue.svg)](https://python.org)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.111-green.svg)](https://fastapi.tiangolo.com)
[![React](https://img.shields.io/badge/React-18-61dafb.svg)](https://react.dev)
[![TypeScript](https://img.shields.io/badge/TypeScript-5.6-blue.svg)](https://typescriptlang.org)
[![PostgreSQL](https://img.shields.io/badge/PostgreSQL-16-316192.svg)](https://postgresql.org)
[![Docker](https://img.shields.io/badge/Docker-Compose-2496ed.svg)](https://docker.com)

---

## ✨ Features

### Detection Engine (8 Detectors)
| Detector | Threat Score | Trigger |
|---|---|---|
| Port Scan | 20 | >15 distinct ports in 10s |
| SYN Flood | 90 | >100 SYN packets in 5s |
| Brute Force | 40 | >5 auth attempts in 60s (SSH, RDP, FTP…) |
| DNS Tunneling | 50 | High-entropy labels / >100 DNS queries/30s |
| ICMP Flood | 35 | >50 ICMP packets in 5s |
| HTTP Anomaly | 45 | Scanner UAs, SQLi, path traversal, web shells |
| DoS | 70 | >500 packets/5s per IP or volumetric |
| Suspicious Flags | 30 | NULL scan, Xmas scan, FIN scan, SYN+FIN |

### Platform Capabilities
- 🔴 **Real-time detection** — alerts fire within milliseconds via WebSocket
- 🗺️ **Attack map** — IP geolocation (ip-api.com) visualised on Leaflet world map
- 📊 **SOC dashboard** — Overview, Alerts, Live Traffic, Analytics, Threat Intel
- 📄 **Auto PDF reports** — Hourly/Daily/Weekly with executive summary + recommendations
- 🧠 **Anomaly detection** — scikit-learn Isolation Forest with live anomaly score
- 🔔 **Multi-channel alerts** — Dashboard toast + sound + Email + Telegram
- 🔐 **JWT + RBAC** — Admin / Analyst / Viewer roles with bcrypt password hashing
- 🚦 **Rate limiting** — 200 req/min general, 20 req/min auth endpoints
- 🧹 **Input sanitisation** — HTML stripping, SQLi detection, IP validation on all endpoints
- 📝 **Structured logging** — `application.log`, `security.log`, `alerts.log`
- 🐳 **Dockerized** — Single `docker-compose up` deployment

---

## 🚀 Quick Start

### Docker (easiest)
```bash
git clone <repo>
cd sentinel-ids
cp .env.example .env          # configure as needed
docker-compose up --build -d
# Open http://localhost:8000
# Login: admin / sentinel123
```

### Manual
```bash
# 1. Install Python deps
pip install -r requirements.txt

# 2. Build React frontend
cd frontend-react && npm install --legacy-peer-deps && npm run build && cd ..

# 3. Start in demo mode (no root needed)
set SENTINEL_DEMO=1 && python backend/main.py     # Windows
SENTINEL_DEMO=1 python backend/main.py            # Linux/macOS
```

### Simulate Attacks (for testing)
```bash
python simulate_attack.py --scenario all
python simulate_attack.py --scenario syn_flood
```

---

## 📁 Project Structure

```
sentinel-ids/
├── backend/
│   ├── main.py                    ← FastAPI app + startup wiring
│   ├── config.py                  ← All settings (pydantic-settings)
│   ├── database.py                ← SQLAlchemy 2 async PostgreSQL
│   ├── alert_manager.py           ← Scoring + WebSocket + notifications
│   ├── packet_capture.py          ← Scapy + demo mode
│   ├── report_generator.py        ← HTML/PDF + auto-scheduler
│   ├── api/
│   │   ├── routes.py              ← All REST + WebSocket endpoints
│   │   ├── middleware.py          ← Rate limiting, RBAC, sanitisation
│   │   └── websocket_handler.py   ← WS connection manager
│   ├── detectors/
│   │   ├── base_detector.py
│   │   ├── port_scan_detector.py
│   │   ├── syn_flood_detector.py
│   │   ├── brute_force_detector.py
│   │   ├── dns_tunneling_detector.py
│   │   ├── icmp_flood_detector.py
│   │   ├── http_anomaly_detector.py
│   │   ├── dos_detector.py
│   │   └── suspicious_flags_detector.py
│   └── services/
│       ├── anomaly_detector.py    ← Isolation Forest
│       ├── geo_service.py         ← IP geolocation + LRU cache
│       └── logger.py              ← Structured rotating logs
├── frontend-react/                ← React + TypeScript + Tailwind SPA
│   └── src/
│       ├── pages/                 ← 9 dashboard pages
│       ├── components/            ← Layout, KpiCard, SeverityBadge
│       ├── hooks/                 ← useWebSocket, usePolling
│       ├── lib/                   ← api.ts (axios), websocket.ts
│       ├── store/                 ← Zustand global state
│       └── types/                 ← TypeScript interfaces
├── tests/
│   └── test_detectors.py          ← pytest unit tests
├── docs/
│   ├── ARCHITECTURE.md
│   ├── DATABASE_SCHEMA.md
│   ├── API_DOCUMENTATION.md
│   ├── DEPLOYMENT_GUIDE.md
│   └── SOC_ANALYST_GUIDE.md
├── logs/                          ← application / security / alerts logs
├── reports/                       ← Generated PDF/HTML reports
├── data/                          ← (legacy SQLite placeholder)
├── Dockerfile
├── docker-compose.yml
├── requirements.txt
├── simulate_attack.py
└── .env.example
```

---

## 🌐 REST API Reference

| Method | Endpoint | Description |
|---|---|---|
| POST | `/api/auth/token` | **Login** — returns JWT |
| POST | `/api/auth/register` | **Register** new user |
| GET  | `/api/dashboard/stats` | **Overview KPIs** |
| GET  | `/api/threat-score` | Current threat score |
| GET  | `/api/live-traffic` | Live packets + alerts snapshot |
| GET  | `/api/alerts` | Paginated alert history |
| GET  | `/api/alerts/stats` | Alert aggregations |
| POST | `/api/alerts/{id}/acknowledge` | ACK alert |
| POST | `/api/log_event` | Inject SSH/web login failure |
| GET  | `/api/packets` | Recent captured packets |
| GET  | `/api/packets/live` | Live ring buffer packets |
| GET  | `/api/attacks` | Aggregated attack history |
| GET  | `/api/reports` | List generated reports |
| POST | `/api/reports/pdf` | Generate PDF report |
| POST | `/api/reports/html` | Generate HTML report |
| GET  | `/api/reports/download/{file}` | Download report |
| GET  | `/api/geo/{ip}` | IP geolocation |
| GET  | `/api/geo/attackers` | Bulk geo for attack map |
| GET  | `/api/anomaly/score` | Isolation Forest status |
| GET  | `/api/detectors` | List detectors + scores |
| POST | `/api/detectors/{name}/toggle` | Enable/disable detector |
| POST | `/api/simulate` | Inject test packet |
| WS   | `/ws/alerts` | Real-time alert stream |
| WS   | `/ws/packets` | Real-time packet stream |

Full docs at `http://localhost:8000/api/docs`

---

## 🔐 Security

- **JWT HS256** with configurable expiry
- **bcrypt** password hashing (passlib)
- **RBAC**: Admin can manage users/detectors; Analyst can view/generate reports; Viewer read-only
- **Rate limiting**: 200 req/min general, 20 req/min on auth endpoints
- **Input sanitisation**: HTML stripping, SQLi pattern detection, strict IP validation
- **Path traversal prevention** on file download endpoints
- All secrets loaded from environment variables

---

## 🧪 Testing

```bash
pip install pytest
pytest tests/ -v

# Expected: 25+ passing tests covering
# PortScan, SYNFlood, BruteForce, ICMPFlood, DoS,
# SuspiciousFlags, HTTPAnomaly, AlertManager, Middleware
```

---

## 📚 Documentation

| Document | Description |
|---|---|
| [Architecture](docs/ARCHITECTURE.md) | System design + data flow |
| [Database Schema](docs/DATABASE_SCHEMA.md) | All 5 tables + ERD |
| [API Documentation](docs/API_DOCUMENTATION.md) | Full API reference |
| [Deployment Guide](docs/DEPLOYMENT_GUIDE.md) | Docker + manual setup |
| [SOC Analyst Guide](docs/SOC_ANALYST_GUIDE.md) | User manual for analysts |

---

## 🛠️ Tech Stack

| Layer | Technology |
|---|---|
| Packet Capture | Scapy 2.5 |
| API Server | FastAPI + Uvicorn |
| Real-time | WebSockets |
| Database | PostgreSQL 16 + SQLAlchemy 2 + asyncpg |
| ML/Anomaly | scikit-learn Isolation Forest |
| Reports | ReportLab (PDF) |
| Notifications | aiosmtplib (Email) + httpx (Telegram) |
| Frontend | React 18 + TypeScript + Tailwind CSS v4 |
| Charts | Recharts |
| Maps | React-Leaflet + OpenStreetMap |
| State | Zustand |
| Auth | JWT (python-jose) + bcrypt (passlib) |
| Deployment | Docker + docker-compose |

---

## 📄 License

MIT — free to use in portfolios, resumes, and GitHub showcases.

---

*Built as a production-grade cybersecurity portfolio project demonstrating real-time IDS, SIEM-style alerting, ML anomaly detection, and full-stack development.*
