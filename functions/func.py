"""OCI Functions entry point shared by the API and sweeper.

* ``CB_ROLE=api``     – invoked by API Gateway for every HTTP request (UI + API).
* ``CB_ROLE=sweeper`` – invoked by OCI Resource Scheduler hourly by default:
  expires grants, times out stale requests, refreshes the compartment catalog
  and verifies the tail of the WORM transaction log.

Both authenticate to OCI with the function's **Resource Principal Session
Token (RPST)** – there are no API keys anywhere.
"""
import asyncio
import io
import json
import logging
import os

os.environ.setdefault("CB_RUNTIME", "function")
os.environ.setdefault("CB_OCI_AUTH", "resource_principal")

from fdk import response  # noqa: E402

from app.gateway import call_asgi  # noqa: E402

log = logging.getLogger("func")


def _load_app():
    # A failed dependency should be logged by an initialized Functions runtime.
    from app.main import C, app, settings

    return C, app, settings


async def handler(ctx, data: io.BytesIO = None):
    try:
        container, app, settings = await asyncio.to_thread(_load_app)
    except Exception:
        log.exception("Broker startup failed")
        return response.Response(ctx, response_data='{"detail":"Broker startup failed"}',
                                 headers={"Content-Type": "application/json"}, status_code=503)

    role = os.getenv("CB_ROLE", "api")
    if role == "sweeper":
        result = await asyncio.to_thread(container.workflow.sweep)
        log.info("sweep %s", result)
        return response.Response(ctx, response_data=json.dumps(result, default=str),
                                 headers={"Content-Type": "application/json"})

    body = data.getvalue() if data else b""
    status, headers, payload = await call_asgi(
        app, ctx.Method(), ctx.RequestURL(), dict(ctx.HTTPHeaders() or {}), body, settings.base_path)
    return response.Response(ctx, response_data=payload, headers=headers, status_code=status)
