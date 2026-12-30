<div align="center">

# NetGuardian AI

**Live Defensive Network &amp; Wi-Fi Security Operations Platform**

[![CI](https://github.com/ARJUNCHOUDHARY69/NetGuardian-AI/actions/workflows/ci.yml/badge.svg)](https://github.com/ARJUNCHOUDHARY69/NetGuardian-AI/actions/workflows/ci.yml)
[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-d97757.svg)](https://www.python.org/)
[![Flask 3.0+](https://img.shields.io/badge/Flask-3.0%2B-6fa87a.svg)](https://flask.palletsprojects.org/)
[![SQLAlchemy 2.0](https://img.shields.io/badge/SQLAlchemy-2.0-d4a259.svg)](https://www.sqlalchemy.org/)
[![Tests](https://img.shields.io/badge/pytest-21%20passed-6fa87a.svg)](#testing--ci)
[![License: MIT](https://img.shields.io/badge/License-MIT-9a958b.svg)](LICENSE)

[Screenshots](#screenshots) &bull; [Modules](#modules) &bull; [Architecture](#architecture) &bull; [Quick Start](#quick-start) &bull; [API](#api) &bull; [Docs](docs/ARCHITECTURE.md)

</div>

---

**NetGuardian AI** brings real LAN auditing, cloud-style Wi-Fi diagnostics, CVE/KEV prioritization, pure-NumPy anomaly detection, compliance mapping, and SHA-256 reporting into one calm, **zero-CDN** web workspace — built with hardened Flask 3, SQLAlchemy 2.0, and custom HiDPI Canvas visualizations.

> **Privacy by default:** Saved Wi-Fi auditing strictly blocks `key=clear` (passwords are never read or stored). `screenshots/`, `reports_output/`, `instance/`, `*.db`, `*.pdf`, `*.sarif.json`, `*.ps1`, and `.env` are all gitignored so personal MACs, SSIDs, hostnames, and reports stay strictly local.

---

## Screenshots

| Command Center | Wi-Fi Security Audit |
| :---: | :---: |
| ![Overview Dashboard](docs/images/01_dashboard.png) | ![Wi-Fi Security Audit](docs/images/02_wifi_audit.png) |
| **RF Spectrum &amp; Channels** | **Attack-Path Topology** |
| ![RF Spectrum Analyzer](docs/images/03_wifi_spectrum.png) | ![Network Topology Map](docs/images/04_scan_topology.png) |

<sub>Rendered at 2× Retina (`2880×1800`) using neutral RFC-5737 example telemetry (`192.0.2.0/24` / `Office-WiFi-5G`) — zero personal network data.</sub>

---

## Modules

| Workspace | Route | Key Capabilities |
| :--- | :--- | :--- |
| **Command Center** | `/dashboard` | Unified health grade (`A+`–`F`), severity donut, scan trend, topology preview, KEV queue |
| **Wi-Fi Cloud Studio** | `/wifi/` | Live `netsh wlan` telemetry, 2.4/5 GHz cosine overlap analyzer, non-DFS channel planner, draggable RF heatmap, Evil Twin watchdog, Gateway → DNS → TLS latency probe |
| **Wi-Fi Security Audit** | `/wifi/audit` | 10-control CIS/NIST matrix (`WF-01`–`WF-10`), read-only saved profile hygiene, WPA3/`802.11w` PMF driver audit, DNS hijack check, live Improvement Simulator, commented `.ps1` script |
| **Scans &amp; Topology** | `/scan/`, `/scan/<id>` | Async ICMP ARP-warming + TCP sweep (40+ ports), Nmap support when installed, SSE live progress, protocol banners, TLS/HTTP header audit, NetworkX attack-path graph |
| **Threat Center** | `/threats/` | Pure-NumPy **Isolation Forest** (80 trees) with z-score attribution, ARP spoofing/flapping, baseline drift, LAA randomized MAC detection |
| **Vulns &amp; CVE Intel** | `/vulnerabilities/` | Offline CVE/CVSS/EPSS/CISA KEV catalog + cached live NVD 2.0 / CIRCL lookup, Noisy-OR risk scoring, status triage |
| **Compliance (GRC)** | `/compliance/` | Automated mapping to **NIST CSF 2.0**, **CIS Controls v8**, and **MITRE ATT&amp;CK** |
| **Reports &amp; Copilot** | `/report/`, `Ctrl+K` | SHA-256 **PDF, HTML, JSON, CSV &amp; SARIF 2.1.0** exports; context-aware AI Copilot (DeepSeek / OpenAI-compatible or offline Local Analyst) |

---

## Architecture

```mermaid
flowchart LR
    UI["Zero-CDN Web UI<br/>(HiDPI Canvas, SSE, Ctrl+K)"] <--> APP["Flask 3 App<br/>(CSRF, CSP, Rate Limit)"]
    APP --> SCAN["Scanner & TLS/HTTP<br/>(ARP, Nmap/Socket)"]
    APP --> WIFI["Wi-Fi Studio & Audit<br/>(RF, Evil Twin, Profiles)"]
    APP --> INTEL["Risk, CVE & ML<br/>(Noisy-OR, KEV, IForest)"]
    APP --> REP["Copilot & Reports<br/>(AI, PDF, SARIF, SHA-256)"]
    SCAN & WIFI & INTEL & REP <--> DB[("SQLAlchemy 2.0<br/>(11 Models / SQLite)")]
```

<details>
<summary><b>Project Structure</b></summary>

```text
NetGuardian-AI/
├── app/
│   ├── __init__.py          # App factory, CSRF, CSP headers, safe SQLite migration
│   ├── config.py            # Environment config, persistent secret, guardrails
│   ├── models/              # 11 SQLAlchemy 2.0 models (Scan, Device, Finding, WifiSnapshot...)
│   ├── routes/              # 9 Blueprints (main, wifi, scanner, threats, vulns, compliance, report, api, auth)
│   ├── services/            # 15 service modules (scanner, wifi, wifi_audit, risk, cve_intel, anomaly, ai, report...)
│   ├── static/              # Warm editorial CSS & zero-CDN JS (charts, topology, wifi_studio, chatbot)
│   ├── templates/           # Jinja2 pages
│   └── utils/               # HMAC CSRF, safe_xml, redirect/path checks, rate limiter, validators
├── docs/
│   ├── ARCHITECTURE.md      # Full formulas (Noisy-OR, Isolation Forest, RF overlap, Blast Radius)
│   └── images/              # Neutral 2x Retina README showcase captures
├── tests/                   # 21 pytest checks (auth, scanner, AI, PDF, v2 suite, Wi-Fi audit safety)
├── .github/workflows/ci.yml # Python 3.11–3.13 compileall + pytest pipeline
├── .env.example             # Optional API & guardrail settings
├── requirements.txt
└── run.py
```

</details>

**Core Stack:** Python 3.10+ &bull; Flask 3 &bull; SQLAlchemy 2.0 &bull; NumPy &bull; NetworkX &bull; ReportLab &bull; psutil &bull; python-nmap (optional) &bull; Vanilla ES6 + HiDPI Canvas (zero CDN runtime dependency)

---

## Quick Start

```bash
git clone https://github.com/ARJUNCHOUDHARY69/NetGuardian-AI.git
cd NetGuardian-AI
python -m venv venv
venv\Scripts\activate          # Windows (Linux/macOS: source venv/bin/activate)
pip install -r requirements.txt
cp .env.example .env           # Optional: add API keys or change guardrails
python run.py
```

Open **`http://127.0.0.1:5000`** — opens directly into your local workspace.

> **Platform notes:** Live `netsh wlan` Wi-Fi capture &amp; saved profile auditing require **Windows**; LAN scanning, TLS/HTTP auditing, CVE/KEV lookup, Isolation Forest, compliance, AI Copilot, and reporting run cross-platform. Installing **Nmap** in `PATH` enables Nmap engine mode (otherwise the built-in multi-threaded socket + ARP engine runs automatically).

### Configuration (`.env`)

All keys are optional; defaults work offline out of the box.

| Variable | Default | Purpose |
| :--- | :--- | :--- |
| `AUTO_LOGIN_LOCAL` | `1` | Direct local workspace access (set `0` before exposing beyond localhost) |
| `FLASK_ENV` | `development` | Set `production` with `SESSION_COOKIE_SECURE=1` for HTTPS deployments |
| `ALLOW_PUBLIC_SUBNET_SCANS` | `0` | Blocks public CIDR scans unless explicitly opted in |
| `MAX_HOSTS_PER_SCAN` | `256` | Upper bound on hosts swept per audit |
| `DEEPSEEK_API_KEY` / `OPENAI_API_KEY` | *(empty)* | Enables live LLM Copilot (built-in Local Analyst works offline) |
| `NVD_API_KEY` | *(empty)* | Higher rate limits for live NVD 2.0 CVE lookups (`ENABLE_LIVE_CVE_API=1`) |

---

## Security &amp; Hardening

Controls built into NetGuardian AI itself (details in [SECURITY.md](SECURITY.md) and [ARCHITECTURE.md](docs/ARCHITECTURE.md)):

- HMAC per-session **CSRF protection** on mutating requests &amp; **CSP / defensive HTTP headers**
- **XSS-safe** Jinja2 + AI Markdown renderer (HTML escaped before formatting) &amp; **`safe_xml()`** PDF escaping
- **Open-redirect blocking**, canonical **`is_relative_to()`** report path validation, **`scrypt`** password hashing, and sliding-window rate limiting
- **Read-only Wi-Fi profile auditing** (`key=clear` blocked and covered by unit tests) &amp; commented-out mutating commands in exported `.ps1` scripts

---

## API

| Method | Endpoint | Purpose |
| :--- | :--- | :--- |
| `GET` | `/api/health` | Liveness health check |
| `GET` | `/api/stream/scan/<id>` | Live SSE scan progress stream |
| `GET` | `/api/topology/<id>` | Topology nodes &amp; shared-port pivot edges |
| `GET/POST` | `/api/wifi/audit?latency=1&save=1` | Full 10-control Wi-Fi Security Audit JSON |
| `POST` | `/api/latency/probe` | Gateway ICMP + DNS/DoH + TLS latency benchmark |
| `GET` | `/api/cve/lookup?q=<term>` | Cached NVD 2.0 / CIRCL / offline CVE lookup |
| `POST` | `/api/findings/<id>/status` | Triage finding &amp; recompute host/scan health |
| `POST` | `/api/chat` | Context-aware AI Copilot |
| `GET` | `/api/search?q=<term>` | `Ctrl+K` command search |
| `GET` | `/wifi/audit/export/<pdf\|html\|json>` | SHA-256 Wi-Fi audit report export |
| `POST` | `/report/generate/<scan_id>/<fmt>` | SHA-256 `pdf` / `html` / `sarif` / `json` / `csv` report |

---

## Testing &amp; CI

```bash
python -m pytest -v
```

**21 automated tests** cover auth/CSRF/security headers, scanner &amp; banners, CVE/risk/ML pipelines, AI Copilot escaping, PDF XML safety, and Wi-Fi `key=clear` blocking — verified automatically on Python **3.11, 3.12, and 3.13** in [ci.yml](.github/workflows/ci.yml).

---

## Documentation &amp; Legal

[Architecture &amp; Formulas](docs/ARCHITECTURE.md) &bull; [Security Policy](SECURITY.md) &bull; [Contributing](CONTRIBUTING.md) &bull; [Changelog](CHANGELOG.md) &bull; [Report a Bug](.github/ISSUE_TEMPLATE/bug_report.md)

Strictly intended for **defensive security auditing and education** on networks you **own** or have **explicit written authorization** to assess. Distributed under the **MIT License** — see [LICENSE](LICENSE).
