"""Central configuration for NeuralNova.

All settings are read from the ".env" file in the project root
(SDD Section 6: API keys are never stored in source code).
"""
import os
from pathlib import Path

from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent
load_dotenv(BASE_DIR / ".env")

# MongoDB (MOD-08)
MONGO_URI = os.getenv("MONGO_URI", "mongodb://localhost:27017")
MONGO_DB_NAME = os.getenv("MONGO_DB_NAME", "neuralnova_db")
# Old threats, logs and traffic statistics are deleted automatically after this many days
DATA_RETENTION_DAYS = int(os.getenv("DATA_RETENTION_DAYS", "90"))

# Authentication (MOD-06, SDD 6): one administrator account, password stored as a bcrypt hash.
# Create both with:  python scripts/create_admin.py
ADMIN_USERNAME = os.getenv("ADMIN_USERNAME", "admin")
ADMIN_PASSWORD_HASH = os.getenv("ADMIN_PASSWORD_HASH", "")
JWT_SECRET_KEY = os.getenv("JWT_SECRET_KEY", "")
JWT_EXPIRE_HOURS = int(os.getenv("JWT_EXPIRE_HOURS", "8"))
JWT_REFRESH_EXPIRE_DAYS = int(os.getenv("JWT_REFRESH_EXPIRE_DAYS", "7"))

# Automatic IP blocking (FR008, SDD 6). An IP is blocked only for a FINAL result with
# HIGH or CRITICAL severity and at least this confidence. The laptop's own addresses,
# the router (default gateway) and the IPs in PROTECTED_IPS are never blocked.
AUTO_BLOCK_ENABLED = os.getenv("AUTO_BLOCK_ENABLED", "true").strip().lower() in ("1", "true", "yes")
AUTO_BLOCK_MIN_CONFIDENCE = float(os.getenv("AUTO_BLOCK_MIN_CONFIDENCE", "0.90"))
PROTECTED_IPS = [ip.strip() for ip in os.getenv("PROTECTED_IPS", "").split(",") if ip.strip()]

# Network interface to monitor ("" = the one Windows uses for the internet)
NETWORK_INTERFACE = os.getenv("NETWORK_INTERFACE", "")

# External threat intelligence (MOD-04, MOD-05)
VIRUSTOTAL_API_KEY = os.getenv("VIRUSTOTAL_API_KEY", "")
PHISHTANK_API_KEY = os.getenv("PHISHTANK_API_KEY", "")

# Frontend origins allowed by CORS
CORS_ORIGINS = [o.strip() for o in os.getenv("CORS_ORIGINS", "http://localhost:3000").split(",") if o.strip()]

# Trained model files (rf_model.pkl, xgb_model.json, lstm_model.h5, scaler.pkl, phishing_model.joblib)
MODELS_DIR = BASE_DIR / os.getenv("MODELS_DIR", "models")

APP_NAME = "NeuralNova"
APP_VERSION = "0.1.0"
