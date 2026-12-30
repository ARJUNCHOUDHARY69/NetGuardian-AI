# Security Policy

## Scope & Ethical Use
**NetGuardian AI** is strictly intended for **defensive security auditing, Wi-Fi health diagnostics, and educational research** on networks you **own** or have **explicit written authorization** to evaluate.

## Built-In Safety & Hardening Guardrails
- **Zero Wi-Fi password access:** `netsh wlan show profile` never receives `key=clear`; passwords are never read, logged, stored, or displayed (enforced by runtime guard + automated test).
- **Safe subprocess execution:** Every OS command uses explicit argument lists (`shell=False`) with strict input validation.
- **Ethical target boundaries:** Public CIDR ranges are blocked by default (`ALLOW_PUBLIC_SUBNET_SCANS=0`); active scans require explicit operator authorization confirmation.
- **Application hardening:**
  - HMAC-verified **CSRF protection** on all state-changing routes.
  - Strict **Content-Security-Policy** and defensive headers (`nosniff`, `SAMEORIGIN`, `Referrer-Policy`, `Permissions-Policy`).
  - **XSS-safe AI Markdown renderer** (escapes raw HTML before formatting) and `safe_xml()` escaping in ReportLab PDFs.
  - Canonical report download path verification (`Path.is_relative_to(REPORTS_DIR)`).
  - `scrypt` password hashing, sliding-window rate limiting, and dynamic local secret generation (no hardcoded secrets).
  - Generated Windows `.ps1` hardening scripts keep mutating commands commented out for human review.

## Local Workspace Access Mode
By default (`AUTO_LOGIN_LOCAL=1`), NetGuardian AI binds to `127.0.0.1` and opens directly into a single-operator local workspace without a login wall. **Before exposing this server beyond localhost**, set:
```env
FLASK_ENV=production
AUTO_LOGIN_LOCAL=0
SESSION_COOKIE_SECURE=1
```

## Reporting a Vulnerability
Please report security issues privately via GitHub Security Advisories (`Security → Report a vulnerability`) rather than opening a public issue containing exploit details or credentials.
