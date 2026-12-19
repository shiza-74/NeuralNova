# NeuralNova
AI-Based Network Intrusion and Cyber Threat Detection System Using Hybrid Deep Learning

Final Year Project, Department of Information Technology, The Islamia University of Bahawalpur.

## Project structure (SDD Section 7.2)

```
NeuralNova/
├── main.py              # FastAPI application entry point
├── config.py            # Settings loaded from .env
├── requirements.txt     # Pinned Python dependencies
├── .env.example         # Environment variable template
├── models/              # Trained model files (.pkl, .h5)
├── modules/
│   ├── capture.py       # MOD-01: Packet capture
│   ├── features.py      # MOD-02: Feature extraction
│   ├── detector.py      # MOD-03: AI detection engine
│   ├── scan_rule.py     # Rule-based checks: port scan + flood (DoS) the models cannot see
│   ├── malware.py       # MOD-04: VirusTotal integration
│   ├── phishing.py      # MOD-05: PhishTank + NLP
│   └── database.py      # MOD-08: MongoDB operations
├── routers/
│   ├── monitoring.py    # /api/monitoring endpoints
│   ├── scans.py         # /api/scan endpoints
│   └── auth.py          # /api/auth endpoints
├── notebooks/           # Model training notebooks (Google Colab)
├── scripts/             # Manual checks (capture, monitor, database, firewall, scan checks)
├── tests/               # Automated tests (pytest)
├── frontend/            # React.js dashboard (MOD-07)
│   ├── src/pages/       # Overview, Threats, Malware Scanner, Phishing Checker, Blocked IPs, Logs
│   ├── src/components/  # Layout, charts (Chart.js), badges, toasts
│   └── src/App.jsx
└── data/                # MongoDB data directory
```

## Setup (Windows 10/11)

Requirements: Python 3.12, Git, Node.js 18+.

```bat
git clone https://github.com/shiza-74/NeuralNova.git
cd NeuralNova
py -3.12 -m venv venv
venv\Scripts\activate
python -m pip install --upgrade pip
pip install -r requirements.txt
copy .env.example .env
```

## Run tests

```bat
pytest -v
```

## Live packet capture (Windows)

1. Install Npcap from https://npcap.com (keep the option
   "Install Npcap in WinPcap API-compatible Mode" ticked).
2. Open Command Prompt with "Run as administrator", then:

```bat
cd /d D:\NeuralNova
venv\Scripts\activate
python scripts\capture_check.py
```

The script lists the network interfaces, captures 20 seconds of traffic,
groups it into flows and shows the model prediction for each flow.
To choose an interface: `python scripts\capture_check.py "Wi-Fi" 30`.

Live threat detection (packets -> flows -> hybrid RF / XGBoost / LSTM decision),
in the same administrator Command Prompt:

```bat
python scripts\monitor_check.py
```

Every flow is shown with its class, confidence, model used and severity, when
it ends ("final") or after 5 quiet seconds ("early"). Press Ctrl+C to stop early.

Flow features are computed exactly like CICFlowMeter, the tool that made the
CICIDS2017 dataset: `tests/test_features.py` compares all 78 features of every
flow with the output of the original Java CICFlowMeter code.

## Run the backend

1. Create the administrator login (once). It asks for a username and password
   and saves them (password only as a bcrypt hash) in `.env`:

```bat
python scripts\create_admin.py
```

2. Start MongoDB (it runs as a Windows service after installation) and check it:

```bat
python scripts\db_check.py
```

3. Start the backend in a Command Prompt opened with "Run as administrator"
   (needed for packet capture and for blocking IPs in Windows Firewall):

```bat
uvicorn main:app
```

Open http://localhost:8000/docs to see and try the API: call
`POST /api/auth/login`, copy the `access_token`, click "Authorize" and paste it.

| Method | Endpoint | Purpose |
|---|---|---|
| POST | /api/auth/login | Log in, get access (8 h) and refresh (7 days) tokens |
| POST | /api/auth/refresh | New access token |
| POST | /api/monitoring/start | Start capture + AI detection (FR001) |
| POST | /api/monitoring/stop | Stop monitoring (FR010) |
| GET | /api/monitoring/status | Live counters |
| GET | /api/threats | Latest threats (paginated, filters) |
| GET | /api/threats/{id} | One threat with its 78 features |
| GET | /api/stats | Dashboard numbers and charts |
| GET | /api/blocked-ips | Blocked IPs |
| DELETE | /api/blocked-ips/{ip} | Unblock an IP |
| POST | /api/scan/file | Malware scan of a file through VirusTotal (FR006) |
| POST | /api/scan/url | Phishing check of a URL (FR007) |
| GET | /api/scan/files | Latest file scans |
| GET | /api/scan/urls | Latest URL checks |
| GET | /api/logs | System events |
| WS | /ws/alerts | Real-time alerts (first message: `{"type": "auth", "token": "<access token>"}`) |

Rule-based checks for attacks the models cannot see (`modules/scan_rule.py`, model "Rule").
The AI models detect the CICIDS2017 attack flows well, but two cases never reach them, so a
rule covers each:

- **Port scan behind a firewall.** When a firewall drops the probes (Windows Firewall does by
  default), every probe is a single unanswered SYN. Like CICFlowMeter, MOD-02 only reports
  flows with 2 or more packets, so the models never see the scan. Rule: one source sending
  connection requests to 20 or more different ports of one computer within 10 seconds →
  "Port Scan" (MEDIUM, logged).
- **Flood (DoS).** A plain flood from a tool other than the CICIDS2017 ones may not match the
  training flows, so the models can call it Normal. Rule: one source sending 250 or more
  connection requests to one computer on at most 3 ports within 5 seconds → "DoS" (HIGH, so it
  is auto-blocked). The thresholds are constants in `modules/scan_rule.py`.

Automatic blocking (FR008): a source IP is blocked in Windows Firewall only for a
final HIGH/CRITICAL result with at least 90 % confidence. This computer, the router
and the IPs in `PROTECTED_IPS` (.env) are never blocked. Check it (as administrator):

```bat
python scripts\firewall_check.py
```

## Malware and phishing scans (Step 8)

**Files (MOD-04).** The file is hashed (SHA-256, MD5) and looked up in VirusTotal API v3.
Verdict: Malicious (3 or more antivirus engines), Suspicious (1-2 engines, or any "suspicious"),
Clean (none). A file VirusTotal has never seen is answered "Unknown"; it is uploaded only when
`upload_unknown` is ticked, because uploaded files become visible to VirusTotal's partners.
Results are cached in MongoDB for 7 days. Max 32 MB; only common file types are accepted.

Get a free key at https://www.virustotal.com/gui/my-apikey (4 requests/minute, 500/day) and put
it in `.env` as `VIRUSTOTAL_API_KEY=...`. Then check it:

```bat
python scripts\scan_check.py
```

**URLs (MOD-05).** Order: PhishTank (only if `PHISHTANK_API_KEY` is set; PhishTank no longer
gives new keys), then an allowlist of official domains of well-known services, then the NLP model:
Logistic Regression on TF-IDF character (1-6) and word (1-2) n-grams of the URL.

Model results on websites never seen in training (`reports/phishing_results.json`):

| | Accuracy | Precision | Recall | F1 | ROC-AUC |
|---|---|---|---|---|---|
| NLP model alone | 0.965 | 0.909 | 0.911 | 0.910 | 0.985 |
| Allowlist + NLP model (the detector) | 0.973 | 0.948 | 0.911 | 0.929 | - |

Limitation: on a different dataset (PhiUSIIL 2024) the model reaches only F1 0.68, so URL-only
detection does not transfer well between data collections. Retrain with
`python scripts\train_phishing.py` (downloads the data, about 15 minutes).

## Dashboard (Step 9)

React 18 + Chart.js + Axios (SDD 3.7). It refreshes every 5 seconds and gets real-time
alerts over the WebSocket; HIGH and CRITICAL threats pop up as a toast and, if allowed,
as a Windows notification.

Build it once (needs Node.js 20+), then the backend serves it:

```bat
cd frontend
npm install
npm run build
cd ..
uvicorn main:app
```

Open http://localhost:8000 and log in with the admin account (`create_admin.py`).

While changing the dashboard code, run the development server instead (backend running
in another window): `cd frontend` then `npm run dev`, and open http://localhost:3000.

Dashboard tests: `cd frontend` then `npm test`.
