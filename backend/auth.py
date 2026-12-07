"""
API authentication.

Login returns a signed bearer token (HMAC-SHA256, Python standard library
only). Every protected endpoint checks the token AND re-reads the user from
the database, so disabling or deleting an account takes effect immediately.

Settings (.env, all optional):
    AUTH_SECRET_KEY     signing key; if unset, one is generated once and
                        stored in .auth_secret (keep that file private)
    AUTH_TOKEN_HOURS    token lifetime, default 8
    ALLOW_SIGNUP        "true" lets anyone register an Analyst account
                        (default: only an Admin can create accounts)
"""

import base64
import hashlib
import hmac
import json
import os
import secrets
import time
from pathlib import Path

from dotenv import load_dotenv
from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from backend.database import SessionLocal
from backend.models import AuthUser

load_dotenv()

SECRET_FILE = Path(__file__).resolve().parents[1] / ".auth_secret"
MIN_PASSWORD_LENGTH = 12

_bearer = HTTPBearer(auto_error=False)


def _secret_key():
    key = os.getenv("AUTH_SECRET_KEY", "").strip()
    if key:
        return key.encode()
    try:
        return SECRET_FILE.read_text(encoding="utf-8").strip().encode()
    except OSError:
        key = secrets.token_urlsafe(48)
        SECRET_FILE.write_text(key, encoding="utf-8")
        return key.encode()


def token_hours():
    return int(os.getenv("AUTH_TOKEN_HOURS", "8"))


def signup_allowed():
    return os.getenv("ALLOW_SIGNUP", "false").strip().lower() in ("1", "true", "yes")


def _b64(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _unb64(text):
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def create_token(username, role, now=None):
    now = int(now if now is not None else time.time())
    body = _b64(json.dumps(
        {"sub": username, "role": role, "iat": now, "exp": now + token_hours() * 3600},
        separators=(",", ":"),
    ).encode())
    signature = _b64(hmac.new(_secret_key(), body.encode(), hashlib.sha256).digest())
    return f"{body}.{signature}"


def decode_token(token, now=None):
    """Return the token's claims, or None if it is forged, malformed or expired."""
    try:
        body, signature = token.split(".")
        expected = _b64(hmac.new(_secret_key(), body.encode(), hashlib.sha256).digest())
        if not hmac.compare_digest(signature, expected):
            return None
        claims = json.loads(_unb64(body))
    except (ValueError, json.JSONDecodeError):
        return None
    if int(claims.get("exp", 0)) < int(now if now is not None else time.time()):
        return None
    return claims


def validate_password(password, username=""):
    """Return an error message, or None when the password is acceptable."""
    if len(password) < MIN_PASSWORD_LENGTH:
        return f"Password must be at least {MIN_PASSWORD_LENGTH} characters."
    if username and username.lower() in password.lower():
        return "Password must not contain the username."
    if password.lower() in {"admin123", "password1234", "administrator"}:
        return "Password is too common."
    return None


def _unauthorized(detail):
    return HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail=detail,
        headers={"WWW-Authenticate": "Bearer"},
    )


def require_user(credentials: HTTPAuthorizationCredentials | None = Depends(_bearer)):
    """FastAPI dependency: a signed-in, enabled user ({"username", "role"})."""
    if credentials is None or credentials.scheme.lower() != "bearer":
        raise _unauthorized("Sign in required.")

    claims = decode_token(credentials.credentials)
    if claims is None:
        raise _unauthorized("Session expired or invalid. Sign in again.")

    db = SessionLocal()
    try:
        user = db.query(AuthUser).filter(AuthUser.username == claims.get("sub")).first()
        if user is None or not user.enabled:
            raise _unauthorized("Account disabled or removed.")
        return {"username": user.username, "role": user.role}
    finally:
        db.close()


def require_admin(user=Depends(require_user)):
    if str(user.get("role")) != "Admin":
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Admin role required.")
    return user
