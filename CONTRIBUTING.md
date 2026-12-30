# Contributing to NetGuardian AI

Thank you for helping improve NetGuardian AI! Please keep every contribution **strictly defensive**, well-tested, and respectful of user privacy.

## Local Development Setup
```bash
git clone https://github.com/ARJUNCHOUDHARY69/NetGuardian-AI.git
cd NetGuardian-AI
python -m venv venv
venv\Scripts\activate   # Windows (or `source venv/bin/activate` on Linux/macOS)
pip install -r requirements.txt
cp .env.example .env
python run.py
```

## Running Tests
```bash
pytest -v
python -m compileall -q app tests run.py
```

## Guidelines
- Never commit `.env`, SQLite `.db` files, generated PDFs, personal Wi-Fi SSID lists, or API keys.
- Never pass `key=clear` to `netsh` or add credential-dumping / offensive exploitation modules.
- Always escape untrusted network banners/hostnames in HTML (`escapeHtml` / Jinja autoescape) and PDFs (`safe_xml`).
- Add unit tests in `tests/` for any new parser, scoring rule, or API endpoint.
- Keep charts and UI zero-CDN-dependency so the dashboard works reliably offline.
