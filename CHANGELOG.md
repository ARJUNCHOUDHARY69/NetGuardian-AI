# Changelog

All notable changes to **NetGuardian AI** are documented in this file.

## [2.2.0] — Real Live Telemetry & Warm Minimal Editorial UI
- Switched default workflow strictly to **live local audits** (ICMP ARP-warming + post-sweep ARP harvest + TCP/TLS/HTTP discovery) — removed simulation defaults from primary UI chrome.
- Removed the startup login wall (`AUTO_LOGIN_LOCAL=1`) so `http://127.0.0.1:5000/` opens directly into the local workspace (still configurable to `0` for multi-user deployments).
- Redesigned entire interface, charts, topology graph, spectrum curves, heatmap, and AI Copilot drawer in a **warm dark editorial palette** (charcoal `#1a1917`, parchment `#eceae3`, terracotta `#d97757`, sage `#6fa87a`, ochre `#d4a259`, muted brick `#cf6b63`).
- Added GitHub Actions CI workflow, `SECURITY.md`, `CONTRIBUTING.md`, issue templates, and polished `README.md`.

## [2.1.0] — Deep Wi-Fi Security Audit & Improvement Planner
- Added `/wifi/audit` with **10-control CIS/NIST Pass/Warn/Fail benchmark matrix (`WF-01`–`WF-10`)**.
- Added read-only **Saved Wi-Fi Profile Hygiene Auditor** (strictly blocks `key=clear`), **Adapter Driver Capability Inspector** (Wi-Fi 6/7, WPA3-SAE, OWE, `802.11w` PMF, FIPS 140), and **DNS Hijack Integrity Check**.
- Added **Interactive Before/After Improvement Simulator**, Wi-Fi Audit **PDF/HTML/JSON** SHA-256 exports, tailored commented `.ps1` hardening script download, and safe automatic SQLite schema migration.

## [2.0.0] — Complete Architecture Rebuild
- Rebuilt backend with 11 SQLAlchemy 2.0 models, async threaded scanning with SSE live progress streaming, protocol-aware banner grabbing, TLS/SSL & HTTP security header auditing, offline CVE/CVSS/EPSS/KEV catalog + cached NVD 2.0 / CIRCL lookups.
- Added pure-NumPy **Liu–Ting–Zhou (2008) Isolation Forest**, **NetworkX blast-radius centrality**, **NIST CSF 2.0 / CIS v8 / MITRE ATT&CK** compliance center, Wi-Fi Cloud Studio (RF spectrum overlap, optimal channel planner, predictive floor-plan heatmap, UX latency pipeline).
- Hardened application security (HMAC CSRF, CSP & security headers, open-redirect blocking, XSS-safe Markdown AI renderer, ReportLab `safe_xml()`, canonical path validation, `scrypt` hashing, rate limiting).
- Added multi-format SHA-256 reports (`PDF`, `HTML`, `JSON`, `CSV`, `OASIS SARIF 2.1.0`).

## [1.0.0] — Initial Release
- Basic Flask + Nmap/socket scanner, 7-rule port checker, Vis.js topology, DeepSeek chat drawer, and ReportLab PDF export.
