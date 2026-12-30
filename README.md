<div align="center">

# NetGuardian AI

**Live Defensive Network &amp; Wi-Fi Security Operations Platform**

[![CI](https://github.com/ARJUNCHOUDHARY69/NetGuardian-AI/actions/workflows/ci.yml/badge.svg)](https://github.com/ARJUNCHOUDHARY69/NetGuardian-AI/actions/workflows/ci.yml)
[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-d97757.svg)](https://www.python.org/)
[![Flask 3.1](https://img.shields.io/badge/Flask-3.1-6fa87a.svg)](https://flask.palletsprojects.org/)
[![Tests](https://img.shields.io/badge/pytest-21%20passed-6fa87a.svg)](#testing)
[![License: MIT](https://img.shields.io/badge/License-MIT-9a958b.svg)](LICENSE)

[Quick Start](#quick-start) &bull; [Features](#features) &bull; [API](#api) &bull; [Architecture](docs/ARCHITECTURE.md) &bull; [Security](SECURITY.md)

</div>

---

**NetGuardian AI** audits your real local LAN and Wi-Fi in one calm, zero-CDN workspace — discovering live devices, inspecting TLS/HTTP posture, auditing Wi-Fi security (without reading passwords), prioritizing CVEs with CVSS/EPSS/CISA KEV, flagging anomalies with Isolation Forest, and exporting SHA-256 stamped reports.

> **Privacy by default:** `screenshots/`, `reports_output/`, `instance/`, `*.db`, `*.pdf`, `*.sarif.json`, `*.ps1`, and `.env` are all gitignored so personal MAC addresses, SSIDs, hostnames, and reports never leave your machine.

---

## Screenshots

| Command Center | Wi-Fi Security Audit |
| :---: | :---: |
| ![Overview Dashboard](docs/images/01_dashboard.png) | ![Wi-Fi Security Audit](docs/images/02_wifi_audit.png) |
| **RF Spectrum &amp; Channels** | **Attack-Path Topology** |
| ![RF Spectrum Analyzer](docs/images/03_wifi_spectrum.png) | ![Network Topology Map](docs/images/04_scan_topology.png) |

<sub>Rendered at 2× Retina (`2880×1800`) using neutral RFC-5737 example telemetry (`192.0.2.0/24` / `Office-WiFi-5G`) — zero personal network data.</sub>

---

## Features

- **Live LAN Auditing:** Parallel ICMP ARP-warming + post-sweep ARP harvest, async SSE streaming, protocol-aware banners, 40+ depth-scaled ports, Nmap support when installed, 100+ OUI / randomized MAC detection.
- **Wi-Fi Cloud Studio (`/wifi/`):** Live `netsh wlan` telemetry, 2.4/5 GHz RF spectrum overlap & optimal non-DFS channel planner, draggable floor-plan heatmap, Evil Twin / Rogue BSSID watchdog, and Gateway → DNS → TLS UX latency probe.
- **Wi-Fi Security Audit (`/wifi/audit`):** 10-control CIS/NIST benchmark (`WF-01`–`WF-10`), read-only saved profile hygiene (**`key=clear` blocked**), driver WPA3 / `802.11w` PMF inspection, DNS hijack check, interactive Improvement Simulator, and safe commented `.ps1` fix script.
- **Risk, ML & GRC:** TLS/SSL & HTTP header audits, offline CVE/KEV catalog + cached live NVD 2.0 / CIRCL lookup, Noisy-OR scoring (`A+`–`F`), pure-NumPy **Isolation Forest**, **NetworkX** blast-radius centrality, **NIST CSF 2.0 / CIS v8 / MITRE ATT&CK** mapping.
- **Copilot & Exports:** Context-aware AI Copilot (optional `DEEPSEEK_API_KEY` / `OPENAI_API_KEY`, offline Local Analyst built in), `Ctrl+K` command palette, and SHA-256 **PDF, HTML, JSON, CSV & SARIF 2.1.0** reports.
- **Security Hardening:** HMAC CSRF, CSP & defensive headers, open-redirect blocking, `safe_xml()` PDF escaping, XSS-safe Markdown rendering, `scrypt` hashing, rate limiting, and public-CIDR scan blocking.

---

## Quick Start

```bash
git clone https://github.com/ARJUNCHOUDHARY69/NetGuardian-AI.git
cd NetGuardian-AI
python -m venv venv
venv\Scripts\activate          # Windows (Linux/macOS: source venv/bin/activate)
pip install -r requirements.txt
cp .env.example .env           # Optional: add DEEPSEEK_API_KEY / NVD_API_KEY
python run.py
```

Open **`http://127.0.0.1:5000`** — lands directly in your local workspace (set `AUTO_LOGIN_LOCAL=0` and `FLASK_ENV=production` in `.env` before exposing beyond localhost).

---

## Testing

```bash
python -m pytest -v
```

21 automated tests run in CI ([ci.yml](.github/workflows/ci.yml)) on Python 3.11–3.13.

---

## API

| Method | Endpoint | Purpose |
| :--- | :--- | :--- |
| `GET` | `/api/health` | Health check |
| `GET` | `/api/stream/scan/<id>` | Live SSE scan progress stream |
| `GET` | `/api/topology/<id>` | Topology nodes & pivot edges |
| `GET/POST` | `/api/wifi/audit?latency=1&save=1` | Full 10-control Wi-Fi Security Audit |
| `POST` | `/api/latency/probe` | Gateway ICMP + DNS + TLS benchmark |
| `GET` | `/api/cve/lookup?q=<term>` | Cached NVD 2.0 / CIRCL / local CVE lookup |
| `POST` | `/api/findings/<id>/status` | Triage finding & recalculate health |
| `POST` | `/api/chat` | Context-aware AI Copilot |
| `GET` | `/api/search?q=<term>` | `Ctrl+K` command search |
| `GET` | `/wifi/audit/export/<pdf\|html\|json>` | SHA-256 Wi-Fi audit report |
| `POST` | `/report/generate/<scan_id>/<fmt>` | SHA-256 `pdf/html/sarif/json/csv` report |

---

## Docs & Legal

[Architecture & Formulas](docs/ARCHITECTURE.md) &bull; [Security Policy](SECURITY.md) &bull; [Contributing](CONTRIBUTING.md) &bull; [Changelog](CHANGELOG.md)

Strictly for **defensive auditing and education** on networks you **own** or have **explicit written authorization** to assess. MIT License — see [LICENSE](LICENSE).
