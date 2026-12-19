"""/api/auth endpoints: login and JWT tokens (SDD Section 6).

One administrator account. Its password is stored only as a bcrypt hash in .env
(ADMIN_PASSWORD_HASH); create it with:  python scripts/create_admin.py

* POST /api/auth/login    username + password -> access token (8 h) + refresh token (7 days)
* POST /api/auth/refresh  refresh token -> new access token
* GET  /api/auth/me       who is logged in
All other endpoints need the header  "Authorization: Bearer <access token>".
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

import bcrypt
import jwt
from fastapi import APIRouter, Depends, Request
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel, Field

import config
from routers.common import ApiError, limiter, ok

router = APIRouter(prefix="/api/auth", tags=["auth"])
bearer = HTTPBearer(auto_error=False)
ALGORITHM = "HS256"


class LoginRequest(BaseModel):
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=128)


class RefreshRequest(BaseModel):
    refresh_token: str = Field(min_length=10, max_length=4096)


def _check_configured() -> None:
    secret = config.JWT_SECRET_KEY
    if not secret or secret == "change-me" or len(secret) < 32 or not config.ADMIN_PASSWORD_HASH:
        raise ApiError(503, "AUTH_NOT_CONFIGURED",
                       "Login is not set up yet. Run:  python scripts/create_admin.py")


def create_token(username: str, kind: str) -> tuple[str, int]:
    """kind is "access" (JWT_EXPIRE_HOURS) or "refresh" (JWT_REFRESH_EXPIRE_DAYS)."""
    lifetime = (timedelta(hours=config.JWT_EXPIRE_HOURS) if kind == "access"
                else timedelta(days=config.JWT_REFRESH_EXPIRE_DAYS))
    now = datetime.now(timezone.utc)
    payload = {"sub": username, "type": kind, "iat": now, "exp": now + lifetime}
    return jwt.encode(payload, config.JWT_SECRET_KEY, algorithm=ALGORITHM), int(lifetime.total_seconds())


def decode_token(token: str, kind: str) -> str:
    """Return the username of a valid token of the given kind, otherwise raise 401."""
    _check_configured()
    try:
        payload = jwt.decode(token, config.JWT_SECRET_KEY, algorithms=[ALGORITHM],
                             options={"require": ["exp", "sub", "type"]})
    except jwt.ExpiredSignatureError:
        raise ApiError(401, "TOKEN_EXPIRED", "Your session has expired. Please log in again.",
                       {"WWW-Authenticate": "Bearer"})
    except jwt.PyJWTError:
        raise ApiError(401, "INVALID_TOKEN", "Invalid login token.", {"WWW-Authenticate": "Bearer"})
    if payload.get("type") != kind or payload.get("sub") != config.ADMIN_USERNAME:
        raise ApiError(401, "INVALID_TOKEN", "Invalid login token.", {"WWW-Authenticate": "Bearer"})
    return payload["sub"]


def require_user(credentials: HTTPAuthorizationCredentials | None = Depends(bearer)) -> str:
    """Dependency for protected endpoints (JWT in SDD 5.1)."""
    if credentials is None or credentials.scheme.lower() != "bearer":
        raise ApiError(401, "NOT_AUTHENTICATED", "Please log in first.", {"WWW-Authenticate": "Bearer"})
    return decode_token(credentials.credentials, "access")


def password_matches(password: str) -> bool:
    try:
        return bcrypt.checkpw(password.encode("utf-8"), config.ADMIN_PASSWORD_HASH.encode("utf-8"))
    except ValueError:                      # broken hash in .env
        return False


@router.post("/login")
@limiter.limit("10/minute")                 # slows down password guessing
def login(request: Request, body: LoginRequest):
    _check_configured()
    # bcrypt is checked even for a wrong username, so both take the same time
    valid_password = password_matches(body.password)
    db = request.app.state.db
    client_ip = request.client.host if request.client else None
    if body.username != config.ADMIN_USERNAME or not valid_password:
        if db is not None and request.app.state.db_ready:
            # the password is never logged; the username is cut short
            db.log_event("login_failed", f"Failed login for '{body.username[:32]}'", level="WARNING",
                         client=client_ip)
        raise ApiError(401, "INVALID_CREDENTIALS", "Wrong username or password.")
    access, access_seconds = create_token(body.username, "access")
    refresh, _ = create_token(body.username, "refresh")
    if db is not None and request.app.state.db_ready:
        db.log_event("login", f"{body.username} logged in", client=client_ip)
    return ok({"access_token": access, "refresh_token": refresh, "token_type": "bearer",
               "expires_in": access_seconds, "username": body.username})


@router.post("/refresh")
@limiter.limit("30/minute")
def refresh(request: Request, body: RefreshRequest):
    username = decode_token(body.refresh_token, "refresh")
    access, access_seconds = create_token(username, "access")
    return ok({"access_token": access, "token_type": "bearer", "expires_in": access_seconds})


@router.get("/me")
def me(username: str = Depends(require_user)):
    return ok({"username": username})
