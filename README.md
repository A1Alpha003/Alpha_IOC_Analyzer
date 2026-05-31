# 🛡️ Automated IOC Threat Intelligence Analyzer

**CY334 L — Cyber Threat Intelligence Lab**  
Department of Cyber Security  
Instructor: Ma'am Laraib Javed  
Authors: Anas Zeeshan (231250) & Faisal Ali (231320) | Section A

---

## 📋 Overview

A web-based IOC (Indicator of Compromise) analysis platform that integrates
with multiple threat intelligence sources to automatically enrich and score
suspicious indicators including:

- **IP Addresses** → VirusTotal, AbuseIPDB, AlienVault OTX, URLhaus
- **Domains** → VirusTotal, AlienVault OTX, URLhaus
- **URLs** → VirusTotal, AlienVault OTX, URLhaus
- **File Hashes** (MD5 / SHA1 / SHA256) → VirusTotal, AlienVault OTX, URLhaus
- **Email Addresses** → Type detection

---

## ⚙️ Requirements

- Python 3.9 or later
- Internet connection (for API calls)

---

## 🚀 Quick Start (Run from Source)

```bash
# 1. Install dependencies
pip install -r requirements.txt

# 2. Run the application
python app.py

# Browser opens automatically at http://127.0.0.1:5000
```

---

## 🔨 Build Executable (.exe)

### Windows
```
Double-click: build_exe.bat
Output: dist\IOC_Analyzer.exe
```

### Linux / macOS
```bash
chmod +x build_exe.sh
./build_exe.sh
# Output: dist/IOC_Analyzer
```

---

## 🔑 API Keys Setup

Open the app → **Settings** and add your keys:

| Source      | Key Required | Free Tier  | Link |
|-------------|-------------|------------|------|
| VirusTotal  | ✅ Yes       | 4 req/min  | https://virustotal.com |
| AbuseIPDB   | ✅ Yes (IPs) | 1000/day   | https://abuseipdb.com |
| AlienVault OTX | Optional  | Unlimited  | https://otx.alienvault.com |
| URLhaus     | ❌ No key    | Unlimited  | https://urlhaus.abuse.ch |

> **Note:** The tool works without API keys using URLhaus and OTX (public).
> For full enrichment, add VirusTotal and AbuseIPDB keys.

---

## 🌐 Features

- **Single IOC Lookup** — Analyze one IOC with full enrichment
- **Bulk Analysis** — Up to 50 IOCs at once
- **Risk Scoring** — 0-100 score with Malicious / Suspicious / Clean classification
- **Dashboard** — Charts showing risk distribution, IOC types, timeline
- **History** — Searchable/filterable analysis log
- **Export** — CSV and JSON reports
- **Caching** — Configurable cache to avoid rate limits

---

## 🏗️ Architecture

```
ioc_analyzer/
├── app.py                 # Flask application & routes
├── modules/
│   ├── database.py        # SQLAlchemy models (IOCRecord, Settings)
│   ├── ioc_processor.py   # IOC type detection & validation
│   ├── enrichment.py      # API integrations (VT, AbuseIPDB, OTX, URLhaus)
│   ├── scoring.py         # Risk scoring algorithm
│   └── reports.py         # CSV/JSON export
├── templates/             # Jinja2 HTML templates
│   ├── base.html          # Sidebar layout
│   ├── index.html         # Home/overview
│   ├── lookup.html        # Single IOC form
│   ├── result.html        # Analysis result
│   ├── bulk.html          # Bulk analysis
│   ├── dashboard.html     # Charts & analytics
│   ├── history.html       # Record browser
│   └── settings.html      # API key config
├── requirements.txt
├── ioc_analyzer.spec      # PyInstaller spec
├── build_exe.bat          # Windows build script
└── build_exe.sh           # Linux/Mac build script
```

---

## 📊 Scoring Algorithm

| Source    | Weight | Criteria |
|-----------|--------|----------|
| VirusTotal malicious detections | 40 pts | ratio × 40 |
| VirusTotal suspicious detections | 15 pts | ratio × 15 |
| AbuseIPDB confidence score | 25 pts | (score/100) × 25 |
| AlienVault OTX pulses | 10 pts | min(count/10, 1) × 10 |
| URLhaus blacklist | 10 pts | binary (listed = +10) |

**Classification:**
- 🔴 **Malicious** — Score ≥ 60
- 🟠 **Suspicious** — Score ≥ 25
- 🟢 **Clean** — Score < 25 with data
- ⚪ **Unknown** — No enrichment data

---

*Confidential — For Academic Submission Only*
