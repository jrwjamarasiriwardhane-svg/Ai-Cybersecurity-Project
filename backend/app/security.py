import base64
from collections import defaultdict, deque
from dataclasses import dataclass
import hashlib
import hmac
import json
import secrets
import time
from typing import Iterable

from fastapi import Header, HTTPException, Request

from app.config import (
    AI_RATE_LIMIT_PER_MINUTE,
    API_KEY,
    DEFAULT_ADMIN_PASSWORD,
    DEFAULT_ADMIN_USER,
    DEFAULT_ANALYST_PASSWORD,
    DEFAULT_ANALYST_USER,
    INGEST_API_KEY,
    JWT_EXPIRY_MINUTES,
    JWT_SECRET,
    RATE_LIMIT_PER_MINUTE,
)


@dataclass
class AuthPrincipal:
    subject: str
    role: str  # "admin" | "analyst" | "collector"
    auth_type: str  # "jwt" | "api_key" | "ingest_key"


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(data: str) -> bytes:
    padding = "=" * (-len(data) % 4)
    return base64.urlsafe_b64decode(data + padding)


def hash_password(password: str, salt: str | None = None) -> str:
    actual_salt = salt or secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), actual_salt.encode("utf-8"), 100_000
    ).hex()
    return f"{actual_salt}${digest}"


def verify_password(password: str, stored_hash: str) -> bool:
    if "$" not in stored_hash:
        return False
    salt, _ = stored_hash.split("$", 1)
    expected = hash_password(password, salt=salt)
    return hmac.compare_digest(expected, stored_hash)


_USERS_DB = {
    DEFAULT_ADMIN_USER: {
        "password_hash": hash_password(DEFAULT_ADMIN_PASSWORD),
        "role": "admin",
    },
    DEFAULT_ANALYST_USER: {
        "password_hash": hash_password(DEFAULT_ANALYST_PASSWORD),
        "role": "analyst",
    },
}


def authenticate_user(username: str, password: str) -> dict | None:
    record = _USERS_DB.get(username)
    if not record:
        return None
    if not verify_password(password, record["password_hash"]):
        return None
    return {"username": username, "role": record["role"]}


def create_jwt_token(subject: str, role: str, expires_minutes: int | None = None) -> str:
    now = int(time.time())
    exp = now + (expires_minutes or JWT_EXPIRY_MINUTES) * 60
    header = _b64url_encode(json.dumps({"alg": "HS256", "typ": "JWT"}, separators=(",", ":")).encode())
    payload = _b64url_encode(
        json.dumps({"sub": subject, "role": role, "iat": now, "exp": exp}, separators=(",", ":")).encode()
    )
    signing_input = f"{header}.{payload}".encode("ascii")
    sig = hmac.new(JWT_SECRET.encode("utf-8"), signing_input, hashlib.sha256).digest()
    return f"{header}.{payload}.{_b64url_encode(sig)}"


def decode_jwt_token(token: str) -> dict:
    parts = token.split(".")
    if len(parts) != 3:
        raise HTTPException(status_code=401, detail="Malformed JWT token")
    header_b64, payload_b64, sig_b64 = parts
    signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
    expected_sig = hmac.new(JWT_SECRET.encode("utf-8"), signing_input, hashlib.sha256).digest()
    if not hmac.compare_digest(_b64url_encode(expected_sig), sig_b64):
        raise HTTPException(status_code=401, detail="Invalid JWT signature")

    try:
        payload = json.loads(_b64url_decode(payload_b64).decode("utf-8"))
    except Exception as exc:
        raise HTTPException(status_code=401, detail="Invalid JWT payload") from exc

    if int(payload.get("exp", 0)) < int(time.time()):
        raise HTTPException(status_code=401, detail="JWT token expired")
    return payload


class SlidingWindowRateLimiter:
    """In-memory sliding window rate limiter keyed by client IP + bucket."""

    def __init__(self):
        self._hits: dict[str, deque[float]] = defaultdict(deque)

    def check(self, key: str, max_requests: int, window_seconds: int = 60) -> None:
        now = time.time()
        bucket = self._hits[key]
        cutoff = now - window_seconds
        while bucket and bucket[0] < cutoff:
            bucket.popleft()
        if len(bucket) >= max_requests:
            raise HTTPException(
                status_code=429,
                detail=f"Rate limit exceeded ({max_requests} requests / {window_seconds}s)",
            )
        bucket.append(now)


rate_limiter = SlidingWindowRateLimiter()


def enforce_rate_limit(request: Request, bucket: str = "default", ai_endpoint: bool = False) -> None:
    client_ip = request.client.host if request.client else "local"
    limit = AI_RATE_LIMIT_PER_MINUTE if ai_endpoint else RATE_LIMIT_PER_MINUTE
    rate_limiter.check(f"{bucket}:{client_ip}", max_requests=limit, window_seconds=60)


def resolve_principal(
    x_api_key: str | None = None,
    authorization: str | None = None,
    allowed_roles: Iterable[str] = ("admin", "analyst"),
    allow_ingest_key: bool = False,
) -> AuthPrincipal:
    if authorization and authorization.lower().startswith("bearer "):
        token = authorization.split(" ", 1)[1].strip()
        payload = decode_jwt_token(token)
        role = payload.get("role", "viewer")
        if role not in allowed_roles:
            raise HTTPException(status_code=403, detail=f"Role '{role}' lacks permission")
        return AuthPrincipal(subject=payload.get("sub", "user"), role=role, auth_type="jwt")

    if allow_ingest_key and x_api_key and hmac.compare_digest(x_api_key, INGEST_API_KEY):
        return AuthPrincipal(subject="telemetry-collector", role="collector", auth_type="ingest_key")

    if x_api_key and hmac.compare_digest(x_api_key, API_KEY):
        return AuthPrincipal(subject="local-api-key", role="admin", auth_type="api_key")

    raise HTTPException(status_code=401, detail="Invalid or missing credentials (JWT or X-API-Key)")


def require_auth(
    request: Request,
    x_api_key: str | None = Header(default=None),
    authorization: str | None = Header(default=None),
) -> AuthPrincipal:
    enforce_rate_limit(request)
    return resolve_principal(x_api_key=x_api_key, authorization=authorization)
