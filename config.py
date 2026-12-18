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

# Authentication (MOD-06)
JWT_SECRET_KEY = os.getenv("JWT_SECRET_KEY", "")
JWT_EXPIRE_HOURS = int(os.getenv("JWT_EXPIRE_HOURS", "8"))

# External threat intelligence (MOD-04, MOD-05)
VIRUSTOTAL_API_KEY = os.getenv("VIRUSTOTAL_API_KEY", "")
PHISHTANK_API_KEY = os.getenv("PHISHTANK_API_KEY", "")

# Frontend origins allowed by CORS
CORS_ORIGINS = [o.strip() for o in os.getenv("CORS_ORIGINS", "http://localhost:3000").split(",") if o.strip()]

# Trained model files (rf_model.pkl, lstm_model.h5, xgb_model.pkl, scaler.pkl)
MODELS_DIR = BASE_DIR / os.getenv("MODELS_DIR", "models")

APP_NAME = "NeuralNova"
APP_VERSION = "0.1.0"
