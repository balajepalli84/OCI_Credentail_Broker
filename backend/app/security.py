"""Session handling, CSRF protection, security headers and rate limiting."""
from __future__ import annotations

import json
import secrets
import threading
import time
from collections import defaultdict

from cryptography.fernet import Fernet, InvalidToken
from fastapi import HTTPException, Request
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.responses import Response

from .config import Settings
from .models import Principal

CSP = ("default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
       "font-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; "
       "form-action 'self'; object-src 'none'")


class SessionCodec:
    """Stateless, encrypted + authenticated session cookie (Fernet = AES-128-CBC + HMAC-SHA256).

    Works across replicas without a session store; carries an absolute expiry
    and the per-session CSRF token.
    """

    def __init__(self, settings: Settings, key: bytes):
        self.s = settings
        self.f = Fernet(key)
        self.cookie = "__Host-cb_session" if settings.secure_cookies else "cb_session"
        self.flow_cookie = "__Host-cb_oidc" if settings.secure_cookies else "cb_oidc"

    def encode(self, data: dict) -> str:
        return self.f.encrypt(json.dumps(data).encode()).decode()

    def decode(self, token: str | None, max_age: int) -> dict | None:
        if not token:
            return None
        try:
            return json.loads(self.f.decrypt(token.encode(), ttl=max_age))
        except (InvalidToken, ValueError):
            return None

    def issue(self, response: Response, principal: Principal) -> None:
        data = {"p": principal.model_dump(), "csrf": secrets.token_urlsafe(24), "iat": int(time.time()),
                "realm": [self.s.mode, self.s.idcs_url, self.s.oidc_client_id]}
        response.set_cookie(self.cookie, self.encode(data), max_age=self.s.session_max_age_s, httponly=True,
                            secure=self.s.secure_cookies, samesite="lax", path="/")

    def clear(self, response: Response) -> None:
        response.delete_cookie(self.cookie, path="/", secure=self.s.secure_cookies, httponly=True, samesite="lax")

    def read(self, request: Request) -> tuple[Principal, str] | None:
        data = self.decode(request.cookies.get(self.cookie), self.s.session_max_age_s)
        if not data or data.get("realm") != [self.s.mode, self.s.idcs_url, self.s.oidc_client_id]:
            return None
        return Principal(**data["p"]), data["csrf"]


class SecurityHeaders(BaseHTTPMiddleware):
    def __init__(self, app, settings: Settings):
        super().__init__(app)
        self.s = settings

    async def dispatch(self, request, call_next):
        resp = await call_next(request)
        h = resp.headers
        h["Content-Security-Policy"] = CSP
        h["X-Content-Type-Options"] = "nosniff"
        h["X-Frame-Options"] = "DENY"
        h["Referrer-Policy"] = "no-referrer"
        h["Permissions-Policy"] = "camera=(), microphone=(), geolocation=(), payment=()"
        h["Cross-Origin-Opener-Policy"] = "same-origin"
        h["Cross-Origin-Resource-Policy"] = "same-origin"
        if self.s.secure_cookies:
            h["Strict-Transport-Security"] = "max-age=63072000; includeSubDomains; preload"
        if request.url.path.startswith(("/api/", "/auth/")):
            h["Cache-Control"] = "no-store"
            h["Pragma"] = "no-cache"
        return resp


class RateLimiter:
    """Per-key sliding window. Per-replica; put the ingress/WAF limit in front too."""

    def __init__(self):
        self._hits: dict[str, list[float]] = defaultdict(list)
        self._lock = threading.Lock()

    def check(self, key: str, limit: int, window_s: int) -> None:
        now = time.monotonic()
        with self._lock:
            hits = [t for t in self._hits[key] if now - t < window_s]
            if len(hits) >= limit:
                self._hits[key] = hits
                raise HTTPException(429, "Too many requests, slow down.")
            hits.append(now)
            self._hits[key] = hits


def client_ip(request: Request) -> str | None:
    # Trust X-Forwarded-For only as set by our own load balancer (uvicorn --proxy-headers --forwarded-allow-ips)
    return request.client.host if request.client else None


def require_csrf(request: Request, expected: str) -> None:
    sent = request.headers.get("x-csrf-token", "")
    if not sent or not secrets.compare_digest(sent, expected):
        raise HTTPException(403, "CSRF check failed")
