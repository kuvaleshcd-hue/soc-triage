# SOC Alert Triage System v2.0
**AI-Powered Security Operations Center — by Kuvalesh**

## Features
- ⚡ Rule-based + ML ensemble (Isolation Forest + Random Forest + XGBoost)
- 🤖 Claude AI streaming triage with MITRE ATT&CK mapping
- 🌍 IP Geolocation (ip-api.com — free, no key needed)
- 🔬 VirusTotal & AbuseIPDB threat intel enrichment
- 📊 Real-time dashboard with charts
- 🎯 Analyst feedback loop
- 📈 MITRE ATT&CK radar coverage chart

---

## Quick Start

### 1. Backend Setup
```bash
cd backend
python -m venv venv

# Mac/Linux
source venv/bin/activate
# Windows
venv\Scripts\activate

pip install -r requirements.txt
```

### 2. Configure API Keys
```bash
cp .env.example .env
# Edit .env and add your keys:
# ANTHROPIC_API_KEY=sk-ant-...
# VIRUSTOTAL_API_KEY=...   (optional)
# ABUSEIPDB_API_KEY=...    (optional)
```

### 3. Run Backend
```bash
uvicorn app.main:app --reload --host 0.0.0.0 --port 8000
```
Backend runs at: http://localhost:8000
API docs at:     http://localhost:8000/docs

### 4. Frontend Setup (new terminal)
```bash
cd frontend
npm install
npm run dev
```
Dashboard at: http://localhost:5173

---

## Project Structure
```
soc-triage/
├── backend/
│   ├── app/
│   │   ├── main.py          # FastAPI routes
│   │   ├── ml/detector.py   # Rule engine + ML ensemble
│   │   ├── llm/triage.py    # Claude streaming triage
│   │   └── utils/
│   │       ├── enrichment.py  # VT + AbuseIPDB + Geo
│   │       └── store.py       # In-memory alert store
│   ├── data/models/         # Auto-generated ML model files
│   ├── requirements.txt
│   └── .env.example
└── frontend/
    ├── src/
    │   ├── App.jsx
    │   ├── pages/
    │   │   ├── Dashboard.jsx   # KPI cards + charts
    │   │   ├── TriagePage.jsx  # Alert submission + streaming
    │   │   ├── AlertFeed.jsx   # Alert list with feedback
    │   │   └── Analytics.jsx   # MITRE radar + timeline
    │   ├── components/Sidebar.jsx
    │   └── utils/api.js
    └── package.json
```

## API Endpoints
| Method | Endpoint | Description |
|--------|----------|-------------|
| POST | /api/triage | Full triage (sync) |
| POST | /api/triage/stream | Streaming triage (SSE) |
| GET  | /api/alerts | List alerts |
| GET  | /api/stats | Dashboard stats |
| POST | /api/alerts/{id}/feedback | Submit analyst feedback |
| POST | /api/demo/generate | Generate 5 demo alerts |

## Free API Keys
- **VirusTotal**: https://www.virustotal.com/gui/join-us
- **AbuseIPDB**: https://www.abuseipdb.com/register
- **Anthropic**: https://console.anthropic.com

---
Built for Elevate Labs Internship + ARTPARK portfolio — Kuvalesh, June 2026
