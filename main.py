"""NeuralNova - FastAPI application entry point (MOD-06).

Run with:
    uvicorn main:app --reload
Then open http://localhost:8000/docs
"""
from datetime import datetime, timezone

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

import config

app = FastAPI(
    title=config.APP_NAME,
    version=config.APP_VERSION,
    description="AI-Based Network Intrusion and Cyber Threat Detection System",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=config.CORS_ORIGINS,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.get("/api/health")
def health():
    """Simple check that the backend is running."""
    return {
        "status": "ok",
        "data": {"app": config.APP_NAME, "version": config.APP_VERSION},
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "error_code": None,
    }
