"""Adapter: OCI API Gateway -> OCI Functions invocation -> ASGI app.

API Gateway forwards the HTTP request to the function with the original
method, URL and headers (exposed by the FDK as ``ctx.Method()``,
``ctx.RequestURL()`` and ``ctx.HTTPHeaders()``).  We replay it into the
FastAPI app in-process and return status, headers and body to the gateway.
"""
from __future__ import annotations

import asyncio
from urllib.parse import urlsplit


def _first(v):
    return v[0] if isinstance(v, list) else v


def client_ip_from(headers: dict) -> str:
    """API Gateway is the only path to the function (invoke needs an OCI signature),
    so its X-Real-IP / X-Forwarded-For values can be trusted."""
    real = _first(headers.get("x-real-ip") or "")
    if real:
        return real.strip()
    xff = _first(headers.get("x-forwarded-for") or "")
    return xff.split(",")[0].strip() or "0.0.0.0"


async def call_asgi(app, method: str, url: str, headers: dict, body: bytes, base_path: str = "") -> tuple[int, dict, bytes]:
    parts = urlsplit(url or "/")
    path = parts.path or "/"
    if base_path and path.startswith(base_path):
        path = path[len(base_path):] or "/"
    raw_headers = []
    for k, v in (headers or {}).items():
        for item in (v if isinstance(v, list) else [v]):
            raw_headers.append((k.lower().encode("latin-1"), str(item).encode("latin-1")))
    scope = {
        "type": "http", "asgi": {"version": "3.0"}, "http_version": "1.1",
        "method": (method or "GET").upper(), "scheme": "https",
        "path": path, "raw_path": path.encode(), "root_path": "",
        "query_string": parts.query.encode(), "headers": raw_headers,
        "client": (client_ip_from(headers or {}), 0), "server": ("apigateway", 443),
    }
    sent = False
    response_done = asyncio.Event()

    async def receive():
        nonlocal sent
        if not sent:
            sent = True
            return {"type": "http.request", "body": body or b"", "more_body": False}
        await response_done.wait()
        return {"type": "http.disconnect"}

    status, out_headers, chunks = 500, {}, []

    async def send(message):
        nonlocal status
        if message["type"] == "http.response.start":
            status = message["status"]
            for k, v in message.get("headers", []):
                key, val = k.decode("latin-1"), v.decode("latin-1")
                if key.lower() in out_headers or key in out_headers:
                    out_headers[key] = f"{out_headers[key]}, {val}" if key.lower() != "set-cookie" else val
                else:
                    out_headers[key] = val
        elif message["type"] == "http.response.body":
            chunks.append(message.get("body", b""))
            if not message.get("more_body", False):
                response_done.set()

    await app(scope, receive, send)
    return status, out_headers, b"".join(chunks)
