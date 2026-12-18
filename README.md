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

## Run the backend

```bat
uvicorn main:app --reload
```

Open http://localhost:8000/docs to see the API.
