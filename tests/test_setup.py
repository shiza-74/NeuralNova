"""Step 1 tests: check the Python environment and project skeleton.

Run from the project root (with venv active):
    pytest -v
"""
import importlib
import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

ROOT = Path(__file__).resolve().parent.parent

REQUIRED_PACKAGES = [
    "numpy", "pandas", "joblib", "matplotlib", "sklearn", "xgboost", "tensorflow",
    "scapy", "pyshark", "fastapi", "uvicorn", "pydantic", "python_multipart",
    "websockets", "slowapi", "pymongo", "dotenv", "jwt", "bcrypt",
    "requests", "httpx2",
]


def test_python_version():
    assert sys.version_info[:2] == (3, 12), f"Expected Python 3.12, got {sys.version}"


@pytest.mark.parametrize("name", REQUIRED_PACKAGES)
def test_package_imports(name):
    importlib.import_module(name)


def test_project_structure():
    for path in [
        "main.py", "config.py", "requirements.txt", ".env.example",
        "models", "data", "modules/capture.py", "modules/features.py",
        "modules/detector.py", "modules/malware.py", "modules/phishing.py",
        "modules/database.py", "routers/monitoring.py", "routers/scans.py",
        "routers/auth.py",
    ]:
        assert (ROOT / path).exists(), f"Missing: {path}"


def test_env_file_is_ignored_by_git():
    ignored = (ROOT / ".gitignore").read_text().splitlines()
    assert ".env" in ignored


def test_health_endpoint():
    from main import app

    response = TestClient(app).get("/api/health")
    assert response.status_code == 200
    body = response.json()
    assert body["status"] == "ok"
    assert body["data"]["app"] == "NeuralNova"
