"""Shared pieces of the REST API (SDD 3.6).

Every response has the same JSON shape:
    {"status": "ok" | "error", "data": ..., "timestamp": "...", "error_code": null | "CODE"}
Errors also have a "message" for the user.
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from fastapi import HTTPException, Request
from slowapi import Limiter
from slowapi.util import get_remote_address

limiter = Limiter(key_func=get_remote_address)


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def ok(data: Any = None) -> dict:
    return {"status": "ok", "data": data, "timestamp": now_iso(), "error_code": None}


def error_body(code: str, message: str) -> dict:
    return {"status": "error", "data": None, "timestamp": now_iso(), "error_code": code, "message": message}


class ApiError(HTTPException):
    """HTTP error with a short machine-readable code, e.g. ApiError(404, "NOT_FOUND", "...")."""

    def __init__(self, status_code: int, code: str, message: str, headers: dict | None = None):
        super().__init__(status_code=status_code, detail=message, headers=headers)
        self.code = code


def get_db(request: Request):
    db = request.app.state.db
    if db is None or not request.app.state.db_ready:
        raise ApiError(503, "DATABASE_UNAVAILABLE",
                       "MongoDB is not reachable. Start the MongoDB service and restart the backend.")
    return db


def get_monitor(request: Request):
    return request.app.state.monitor
