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
│   ├── malware.py       # MOD-04: VirusTotal integration
│   ├── phishing.py      # MOD-05: PhishTank + NLP
│   └── database.py      # MOD-08: MongoDB operations
├── routers/
│   ├── monitoring.py    # /api/monitoring endpoints
│   ├── scans.py         # /api/scan endpoints
│   └── auth.py          # /api/auth endpoints
├── notebooks/           # Model training notebooks (Google Colab)
├── scripts/             # Manual checks (capture_check.py, monitor_check.py)
├── tests/               # Automated tests (pytest)
├── frontend/            # React.js dashboard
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
| GET | /api/logs | System events |
| WS | /ws/alerts?token=... | Real-time alerts |

Automatic blocking (FR008): a source IP is blocked in Windows Firewall only for a
final HIGH/CRITICAL result with at least 90 % confidence. This computer, the router
and the IPs in `PROTECTED_IPS` (.env) are never blocked. Check it (as administrator):

```bat
python scripts\firewall_check.py
```
