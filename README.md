# NetGuardian AI 🛡️🤖
### AI-Powered Defensive Network Security Auditor

[![Python](https://img.shields.io/badge/Python-3.10%2B-blue.svg)](https://www.python.org/)
[![Flask](https://img.shields.io/badge/Framework-Flask-black.svg)](https://flask.palletsprojects.org/)
[![DeepSeek AI](https://img.shields.io/badge/AI_Engine-DeepSeek_Chat-cyan.svg)](https://api.deepseek.com/)
[![License](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

**NetGuardian AI** is a professional, production-grade defensive network security auditing platform. It empowers security administrators to discover authorized network hosts, audit open service ports, analyze risk postures, visualize interactive network topology graphs, and converse with an embedded **DeepSeek AI Copilot**.

<img width="1916" height="843" alt="image" src="https://github.com/user-attachments/assets/0589adc7-4ab1-4aaf-bdf4-b5ae8ba2aa9f" />

---

## 🌟 Key Features

- **🛡️ Multi-Depth Subnet Auditing**:
  - ⚡ **Fast Audit** (`-F -sV`): High-speed top 100 ports scan for rapid host discovery.
  - 🔍 **Comprehensive OS Audit** (`-sV -O --top-ports 1000 -T4`): Deep service version extraction with OS fingerprinting.
  - 🛡️ **NSE Vulnerability Scan** (`-sV --script=vuln`): Executes Nmap's built-in NSE vulnerability scripts to detect known CVE weaknesses.

- **🤖 DeepSeek AI Security Copilot**:
  - Embedded floating AI Assistant drawer powered by **DeepSeek API (`deepseek-chat`)**.
  - Automatically receives live scan telemetry (Discovered hosts, open ports, posture score, critical findings) to deliver contextual remediation advice.

- **🌐 Interactive Network Topology Graph Map**:
  - Powered by **Vis.js Network Engine**.
  - Renders a central gateway node branching out to color-coded risk hosts (🚨 Crimson = Critical, ⚠️ Orange = High, 💻 Cyan = Secure).
  - Drag-and-drop node physics with click-to-scroll device telemetry.

- **📄 Executive PDF Security Reports**:
  - Built-in **ReportLab PDF Engine** generates downloadable, publication-ready executive reports featuring risk breakdown charts, host tables, and mitigation steps.

- **🎨 Cyber Dark Glassmorphism UI**:
  - Engineered with `Plus Jakarta Sans`, `Inter`, and `JetBrains Mono` fonts.
  - Features luminous statistical metrics, glowing severity badges, and dark glass card components.

---
<img width="1887" height="647" alt="image" src="https://github.com/user-attachments/assets/ac902820-480d-4edc-b156-79ea1c6a2e2d" />


## 🛠️ Technology Stack

- **Backend**: Python 3, Flask, SQLAlchemy ORM, Flask-Login, Flask-WTF
- **AI Integration**: DeepSeek API (`deepseek-chat`), REST HTTP Requests
- **Network Engine**: Python-Nmap / Socket ThreadPool Engine, OS ARP Table Parser
- **Frontend**: HTML5, Vanilla CSS3 (Glassmorphism), JavaScript (ES6+), Bootstrap 5, Vis.js
- **Reporting Engine**: ReportLab PDF Builder

---

## 🚀 Quick Start Guide

### 1. Prerequisites
- Python 3.10 or higher
- (Optional) Nmap installed in system `%PATH%` for advanced OS fingerprinting. (NetGuardian AI includes an automated socket fallback engine if Nmap is absent).

### 2. Installation
```bash
# Clone repository
git clone https://github.com/ARJUNCHOUDHARY69/NetGuardian-AI.git
cd NetGuardian-AI

# Create virtual environment
python -m venv venv
# On Windows:
venv\Scripts\activate
# On Linux/macOS:
source venv/bin/activate

# Install dependencies
pip install -r requirements.txt
```

<img width="532" height="672" alt="image" src="https://github.com/user-attachments/assets/07460254-0ee2-4e92-833d-b5b498295339" />


### 3. Environment Configuration
Create a `.env` file in the root directory:
```env
SECRET_KEY=netguardian-production-super-secret-key-2026
DEEPSEEK_API_KEY=your_deepseek_api_key_here
DATABASE_URL=sqlite:///netguardian.db
```

### 4. Run Application
```bash
python run.py
```
Open **`http://127.0.0.1:5000`** in your browser.

---

## 🧪 Automated Testing

Run the full pytest suite to verify all auth, PDF generation, MAC resolution, and AI assistant modules:
```bash
python -m pytest -v
```

---

## ⚖️ Legal & Ethical Policy

NetGuardian AI is strictly intended for **defensive security auditing and educational purposes** on networks you **OWN** or have received **EXPLICIT WRITTEN AUTHORIZATION** to assess. Unauthorized network scanning against third-party targets is strictly prohibited and illegal.

---

## 📄 License
Distributed under the **MIT License**. See `LICENSE` for more information.
