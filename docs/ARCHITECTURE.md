# NetGuardian AI v2.0 — Technical Architecture & Capstone Report

## 1. Executive Upgrade Summary (v1.0 → v2.0)

NetGuardian AI v1.0 was a minimal single-subnet Flask wrapper with synchronous blocking scans, a 7-rule port checker, a 27-entry OUI table, no wireless diagnostics, and several security vulnerabilities in the auditor itself.

**NetGuardian AI v2.0** re-architects the platform into a **modular, cloud-Wi-Fi-inspired NOC/SOC Defensive Security Operations Platform** suitable for a 4th-year CS/Cybersecurity Capstone Defense:

| Dimension | v1.0 (Legacy) | v2.0 (Rebuilt Platform) |
|---|---|---|
| **Wireless Diagnostics** | None | **Wi-Fi Cloud Studio**: Live `netsh wlan` parser, RF health sub-scores (RF / Security / Spectrum / UX), 2.4 & 5 GHz cosine overlap analyzer, optimal channel planner, DFS radar check, Evil Twin & Rogue BSSID detector, interactive predictive floor-plan heatmap, Mist AI-style UX latency pipeline |
| **Network Scanning** | Blocking HTTP thread; ignored `scan_depth` without Nmap; corrupted non-HTTP banners with `HEAD /` | Async background worker pool + **SSE real-time progress streaming**, cooperative cancel, ARP harvest + 40+ port profiles by depth, protocol-aware banner grabbing (SSH/FTP/SMTP/Redis/HTTP/Telnet) |
| **Crypto & Web Audit** | None | Non-intrusive **TLS/SSL inspector** (TLS 1.0–1.3, weak ciphers, PFS, expired/self-signed certs) + **HTTP security header auditor** (HSTS, CSP, XFO, XCTO, admin panel detection) |
| **Vulnerability Intel** | Empty `cve_reference` column | Curated offline **CVE + CVSS v3.1 + EPSS + CISA KEV catalog** + optional live **NVD API 2.0 / CIRCL Vulnerability-Lookup** with 24h SQLite cache |
| **Risk Scoring** | Naive linear sum (+25/+15/+8/+2, capped at 100) | **Noisy-OR diminishing-returns composite model** weighted by `CVSS × EPSS × KEV`, dual Risk/Health scores (0–100), Grade A+–F, and **NetworkX attack-graph centrality / blast radius** |
| **Anomaly Detection** | None | Pure-NumPy **Liu–Ting–Zhou (2008) Isolation Forest** (80 trees) with z-score feature attribution + stateful **Asset Baseline Drift**, ARP IP-MAC flapping, port drift, and IEEE LAA randomized MAC detection |
| **Compliance & GRC** | None | Automated mapping to **NIST CSF 2.0** (GV/ID/PR/DE/RS/RC), **CIS Controls v8**, and **MITRE ATT&CK** techniques |
| **Remediation** | Static text advice | Workflow triage (Open / In Progress / Remediated / Accepted Risk) that dynamically recomputes scan health, CLI remediation snippets, Router Hardening Plan, and safe commented PowerShell audit script export |
| **Reporting** | Plain tables, crashed on `<`/`&` banners | Vector-chart **ReportLab PDF** (Pie + NIST Bar, XML-escaped safe rendering), **Standalone HTML**, **JSON**, **CSV**, and **OASIS SARIF 2.1.0** with **SHA-256 checksums** |
| **Frontend UI** | Basic Bootstrap 5 + CDN-only scripts | Zero-CDN-dependency warm dark editorial UI (charcoal `#1a1917`, parchment `#eceae3`, terracotta `#d97757`), sidebar shell, `Ctrl+K` command palette, direct local workspace mode (`AUTO_LOGIN_LOCAL=1`), custom HiDPI Canvas charts, force-directed **Topology & Attack-Path Engine**, responsive mobile layout |
| **App Security Hardening** | Raw `innerHTML` XSS, open redirect, no CSRF, hardcoded secret key, no CSP/headers, ReportLab XML injection, deprecated SQLAlchemy 1.x APIs | **Full CSRF protection**, strict CSP & security headers, safe redirect validation, `safe_xml()` PDF escaping, canonical report path check, scrypt password hashing, sliding-window rate limiting, XSS-safe Markdown AI renderer, SQLAlchemy 2.0 clean APIs |

---

## 2. System Architecture Diagram

```mermaid
flowchart TD
    UI["NOC/SOC Web UI (HiDPI Canvas, Zero-CDN Charts, RF Heatmap, Topology, Ctrl+K)"]
    SSE["SSE Stream (/api/stream/scan/id) & REST API"]
    FLASK["Flask 3.1 Hardened Factory (CSRF, CSP, Rate Limit, Scrypt Auth)"]

    subgraph ENGINES["Defensive Security & Cloud Wi-Fi Engines"]
        SCAN["ScannerService (Nmap / Threaded ARP+TCP + Protocol Banners)"]
        WIFI["WiFiService (netsh wlan + Spectrum Overlap + Evil Twin + Planner)"]
        NET["NetDiagnostics (Adapters, DNS/DoH Benchmark, ICMP/TLS UX Pipeline)"]
        TLS["TLS/HTTP Auditor (Cipher/Cert/Headers/Admin Panel)"]
        CVE["CVEIntel (Offline KEV Catalog + NVD 2.0 / CIRCL + Cache)"]
        RISK["RiskEngine (CVSS x EPSS x KEV, Noisy-OR, NetworkX Blast Radius)"]
        ML["AnomalyEngine (Pure-NumPy Isolation Forest + ARP Spoof + Drift)"]
        AI["AIAssistant (DeepSeek / OpenAI-compat / Local Telemetry Analyst)"]
        REP["ReportService (PDF Vector Charts, HTML, JSON, CSV, SARIF 2.1.0)"]
    end

    DB[("SQLAlchemy 2.0 ORM (11 Models: Scan, Device, Port, Finding, WifiSnapshot, Anomaly, Baseline, AuditLog, CVECache, Report, User)")]

    UI <--> SSE
    UI <--> FLASK
    SSE <--> SCAN
    FLASK --> SCAN & WIFI & NET & TLS & CVE & RISK & ML & AI & REP
    SCAN --> TLS
    SCAN --> RISK
    RISK --> CVE
    SCAN --> ML
    WIFI --> NET
    ENGINES <--> DB
```

---

## 3. Core Algorithms

### 3.1 Composite Vulnerability Prioritization (`CVSS × EPSS × KEV`)
$$\text{Priority}(f) = \min\!\left(100,\; \frac{\text{CVSS}_{\text{eff}}}{10}\cdot 55 + \text{EPSS}\cdot 25 + 20\cdot \mathbb{I}[\text{KEV}]\right)$$

Device risk uses a **Noisy-OR survival combination** over open findings sorted by descending priority so low-risk hygiene items do not saturate the score:
$$R_{\text{device}} = 100 \cdot \left(1 - \prod_{i=1}^{\min(12, n)} \left(1 - \text{clamp}\!\left(0.65\cdot\frac{P_i}{100},\,0.03,\,0.88\right)\right)\right)$$

### 3.2 Pure-NumPy Liu–Ting–Zhou (2008) Isolation Forest
Each host is projected onto a 7-dimensional feature vector:
`[open_port_count, risky_port_count, cleartext_port_count, device_risk_score, finding_count, is_randomized_mac, centrality_score]`

An ensemble of $T = 80$ randomized binary isolation trees computes average path length $E(h(x))$ normalized against the expected BST unsuccessful search path $c(\psi)$:
$$s(x, \psi) = 2^{-\frac{E(h(x))}{c(\psi)}} \in [0, 1]$$
Anomalies are isolated near the root ($s \ge 0.62$) and explained using per-feature z-score attribution.

### 3.3 2.4 GHz Spectral Overlap Interference Model
For candidate channel $c \in [1, 13]$, overlapping AP $a$ on channel $c_a$ with normalized signal power $p_a = \max(0.05, (\text{RSSI}_a + 100)/50)$ contributes:
$$I(c) = \sum_{a} \begin{cases} p_a & \text{if } |c - c_a| = 0 \\ 1.15\, p_a \cos\!\left(\frac{|c - c_a|}{5}\cdot\frac{\pi}{2}\right) & \text{if } 0 < |c - c_a| < 5 \\ 0 & \text{otherwise} \end{cases}$$
The channel planner selects $\arg\min_{c \in \{1, 6, 11\}} I(c)$ on 2.4 GHz and the lowest-contention non-DFS UNII-1/UNII-3 channel on 5 GHz.

### 3.4 Predictive Indoor RF Floor-Plan Propagation
Log-distance indoor path-loss with ray-wall intersection attenuation:
$$\text{RSSI}(x,y) = P_{\text{tx}} - \bigl(40 + 26 \log_{10}(\max(0.6, d))\bigr) - \sum_{w \in \text{intersected}} L_w$$

### 3.5 Attack-Graph Blast Radius Centrality
NetworkX models Gateway → LAN edges plus lateral pivot edges between hosts sharing management/data ports (`22, 135, 139, 445, 3389, 5900, 3306, 5432, 6379, 27017, 2375`):
$$\text{BlastRadius}(v) = \min\!\left(1.0,\; 1.4 \cdot \bigl(0.55\, C_{\text{betweenness}}(v) + 0.45\, C_{\text{degree}}(v)\bigr)\right)$$

---

## 4. Deep Wi-Fi Security Audit & Improvement Simulator (`/wifi/audit`)
- **Saved Wi-Fi Profile Hygiene Auditor**: Parses `netsh wlan show profiles` and per-profile security metadata strictly **without** `key=clear` (Wi-Fi passwords are never read, stored, logged, or displayed). Flags Open auto-connect profiles, legacy WEP/WPA1/TKIP, hidden-network probe leaks, disabled MAC randomization, and public-sounding auto-join SSIDs.
- **Driver Security Capability Audit**: Parses `netsh wlan show drivers` for `802.11ax/be`, `WPA3-SAE`, `OWE`, `802.11w PMF`, and `FIPS 140`.
- **10-Control CIS/NIST Benchmark Matrix & DNS Hijack Check**: Evaluates authentication, cipher suite, RSSI threshold, band selection, DFS stability, Evil Twin/Rogue BSSIDs, L2 ARP integrity, saved profile hygiene, driver readiness, and DNS public-IP hijack integrity.
- **Interactive Before/After Improvement Simulator**: Calculates exact score lift and letter grade transitions (`F → A+`) live as operators check/uncheck remediation actions, paired with PDF/HTML/JSON SHA-256 report exports and tailored commented `.ps1` hardening scripts.

## 5. Security Controls Applied to NetGuardian AI Itself
1. **CSRF Protection**: HMAC-verified per-session token enforced on all `POST`/`PUT`/`PATCH`/`DELETE` requests via form input or `X-CSRF-Token` header.
2. **XSS Prevention**: Strict escaping in both Jinja2 and `chatbot.js` (raw HTML escaped *before* safe Markdown substitution) and `core.js` DOM helpers.
3. **PDF Markup Injection Fix**: All untrusted network banners/hostnames pass through `safe_xml()` before entering ReportLab `Paragraph()`.
4. **Open Redirect & Path Traversal Defense**: `is_safe_redirect_url()` restricts `next` targets to relative paths; `safe_resolve_report_path()` enforces `is_relative_to(REPORTS_DIR)`.
5. **Password & Cookie Hardening**: `scrypt` password hashing, password strength policy, `HttpOnly` + `SameSite=Lax` cookies, sliding-window rate limiter on auth/chat/probes.
6. **Ethical Guardrails**: Public CIDR ranges are blocked by default policy; explicit authorization checkbox required before active auditing; Windows hardening script ships with mutating commands commented out for human review.
7. **Zero Silent Secret Leakage**: `.env` and `instance/.secret_key` are gitignored; dynamic secret generation eliminates hardcoded fallback credentials.
