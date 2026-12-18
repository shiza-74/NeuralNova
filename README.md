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

```bat
uvicorn main:app --reload
```

Open http://localhost:8000/docs to see the API.
