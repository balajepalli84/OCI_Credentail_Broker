"""HTTP layer: OIDC sign-in, JSON API, JWKS and the React UI.

Runs two ways:
* behind **OCI API Gateway -> OCI Functions** (``functions/func.py`` adapts
  each invocation to this ASGI app), or
* as a plain ASGI server (uvicorn) for local development.
"""
from __future__ import annotations

import asyncio
import logging
import os
import time
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from .admin import RuntimeSettings
from .auth import DEV_USERS, AuthError, make_principal
from .config import get_settings
from .container import Container, SchedulerLease, build
from .credentials import CredentialBindingError, CredentialWindowError
from .models import EMAIL_RE, REQUEST_ID_RE, ExtensionRequest, Decision, NewRequest, Principal, Status
from .notify import DevOutboxNotifier
from .security import RateLimiter, SecurityHeaders, client_ip, require_csrf
from .workflow import Ctx, Forbidden, Invalid, NotFound

settings = get_settings()
logging.basicConfig(level=settings.log_level, format="%(asctime)s %(levelname)s %(name)s %(message)s")
log = logging.getLogger("broker")
STATIC = Path(__file__).parent / "static"
C: Container = build(settings)
limiter = RateLimiter()
BASE = settings.public_url.rstrip("/")


async def _sweeper():
    lease = SchedulerLease(C.meta, ttl_s=settings.scheduler_interval_s * 3)
    while True:
        try:
            if await asyncio.to_thread(lease.acquire):
                result = await asyncio.to_thread(C.workflow.sweep)
                if result.get("expired") or result.get("timed_out"):
                    log.info("sweep: %s", result)
        except Exception:  # noqa: BLE001
            log.exception("sweep failed")
        await asyncio.sleep(settings.scheduler_interval_s)


@asynccontextmanager
async def lifespan(_app: FastAPI):
    # Only the local server runs an in-process sweeper; in OCI the Resource Scheduler
    # invokes the sweeper Function on a cron schedule instead.
    task = asyncio.create_task(_sweeper()) if os.getenv("CB_RUNTIME", "server") == "server" else None
    if settings.is_dev:
        log.warning("DEV MODE: local storage, simulated OCI and mock sign-in. Never expose this instance.")
    yield
    if task:
        task.cancel()


app = FastAPI(title=settings.app_name, lifespan=lifespan, docs_url="/api/docs" if settings.is_dev else None,
              redoc_url=None, openapi_url="/api/openapi.json" if settings.is_dev else None)
app.add_middleware(SecurityHeaders, settings=settings)


@app.exception_handler(NotFound)
async def _nf(_r, _e):
    return JSONResponse({"detail": "Not found"}, status_code=404)


@app.exception_handler(Forbidden)
async def _fb(_r, e):
    return JSONResponse({"detail": str(e)}, status_code=403)


@app.exception_handler(Invalid)
async def _inv(_r, e):
    return JSONResponse({"detail": str(e)}, status_code=400)


# ── session dependencies ─────────────────────────────────────────────────────
def current(request: Request) -> tuple[Principal, str]:
    got = C.sessions.read(request)
    if not got:
        raise HTTPException(401, "Sign in required")
    return got


def user(s=Depends(current)) -> Principal:
    limiter.check(f"u:{s[0].email}", 240, 60)
    return s[0]


def mutating(request: Request, s=Depends(current)) -> Principal:
    """State-changing calls: valid session + CSRF header + tighter rate limit."""
    require_csrf(request, s[1])
    limiter.check(f"w:{s[0].email}", 40, 60)
    return s[0]


def ctx(request: Request, p: Principal) -> Ctx:
    return Ctx(actor=p, ip=client_ip(request), user_agent=request.headers.get("user-agent"))


# ── auth ─────────────────────────────────────────────────────────────────────
def _sign_in_destination(destination: str) -> str:
    parts = destination.split("/")
    if len(parts) == 3 and parts[0] == "" and parts[1] in {"requests", "approvals"}:
        if REQUEST_ID_RE.fullmatch(parts[2]):
            return destination
    if destination in {"/", "/new", "/requests", "/approvals", "/admin", "/admin/guardrails"}:
        return destination
    return "/new"


@app.get("/auth/login")
def login(request: Request, return_to: str = "", reauthenticate: bool = False):
    limiter.check(f"ip:{client_ip(request)}", 30, 60)
    if settings.is_dev:
        return RedirectResponse(f"{BASE}/#/login", 302)
    url, flow = C.oidc.start(reauthenticate=reauthenticate)
    flow["return_to"] = _sign_in_destination(return_to)
    resp = RedirectResponse(url, 302)
    resp.set_cookie(C.sessions.flow_cookie, C.sessions.encode(flow), max_age=600, httponly=True,
                    secure=settings.secure_cookies, samesite="lax", path="/")
    return resp


@app.get("/auth/callback")
def callback(request: Request, code: str = "", state: str = "", error: str = ""):
    if settings.is_dev:
        raise HTTPException(404)
    flow = C.sessions.decode(request.cookies.get(C.sessions.flow_cookie), 600)
    try:
        if error:
            raise AuthError("identity provider rejected sign-in")
        p = C.oidc.finish(code, state, flow)
    except AuthError as exc:
        try:
            C.audit.record("auth.failed", "anonymous", details={"reason": str(exc)}, ip=client_ip(request))
        except Exception:
            log.exception("Could not record the rejected sign-in")
        return HTMLResponse(f"<p>Sign-in failed. <a href='{BASE}/'>Try again</a></p>", status_code=401)
    except Exception:
        log.exception("Could not complete OIDC sign-in")
        return HTMLResponse(f"<p>The identity service is unavailable. <a href='{BASE}/'>Try again</a></p>", status_code=503)

    try:
        C.audit.record("auth.login", p.email, details={"approver": p.is_approver, "admin": p.is_admin},
                       ip=client_ip(request), user_agent=request.headers.get("user-agent"))
    except Exception:
        log.exception("Could not record the successful OIDC sign-in")
        return HTMLResponse(f"<p>Sign-in is temporarily unavailable. <a href='{BASE}/'>Try again</a></p>", status_code=503)
    resp = RedirectResponse(f"{BASE}/#{_sign_in_destination((flow or {}).get('return_to', ''))}", 302)
    C.sessions.issue(resp, p)      # one Set-Cookie per response (API Gateway/Functions friendly)
    return resp


class DevLogin(BaseModel):
    user: str = Field(pattern="^(alice|bob|carol)$")


@app.post("/auth/dev-login")
def dev_login(body: DevLogin, request: Request):
    if not settings.is_dev:
        raise HTTPException(404)
    u = DEV_USERS[body.user]
    p = make_principal(settings, u, u["groups"])
    resp = JSONResponse({"ok": True})
    C.sessions.issue(resp, p)
    C.audit.record("auth.login", p.email, details={"dev": True}, ip=client_ip(request))
    return resp


@app.post("/auth/logout")
def logout(request: Request, s=Depends(current)):
    require_csrf(request, s[1])
    url = f"{settings.base_path}/#/login"
    resp = JSONResponse({"redirect": url})
    C.sessions.clear(resp)
    try:
        C.audit.record("auth.logout", s[0].email, ip=client_ip(request))
    except Exception:
        log.exception("Could not record logout")
    return resp


# ── user API ─────────────────────────────────────────────────────────────────
@app.get("/api/public-config")
def public_config():
    return {"mode": settings.mode, "app_name": settings.app_name}


@app.get("/api/me")
def me(s=Depends(current)):
    p, csrf = s
    rt = C.workflow.rt()
    return {"user": p.model_dump(), "csrf": csrf, "mode": settings.mode,
            "limits": {"max_duration_hours": rt.max_duration_hours, "default_duration_hours": rt.default_duration_hours,
                       "max_permissions": rt.max_permissions_per_request, "allow_tenancy_scope": rt.allow_tenancy_scope,
                       "approval_timeout_hours": rt.approval_timeout_hours}}


@app.get("/api/catalog")
def catalog(_p=Depends(user)):
    return C.catalog.public()


@app.get("/api/regions")
def regions(_p=Depends(user)):
    names = sorted(C.workflow.subscribed_regions())
    home = settings.tenancy_home
    return {"regions": names, "home": home}


@app.get("/api/compartments")
def compartments(_p=Depends(user)):
    return C.workflow.compartments.requestable(C.workflow.rt().allow_tenancy_scope)


@app.post("/api/policy/preview")
def preview(body: NewRequest, p=Depends(user)):
    try:
        return C.workflow.preview(p, body)
    except ValueError as e:
        raise Invalid(str(e)) from e


@app.get("/api/dashboard")
def dashboard(personal: bool = False, p=Depends(user)):
    return C.workflow.dashboard(p, personal)


@app.get("/api/stats")
def stats(p=Depends(user)):
    return C.workflow.stats(p)


@app.get("/api/requests")
def list_requests(scope: str = "mine", p=Depends(user)):
    if scope == "pending":
        items = C.workflow.pending_for(p)
    elif scope == "approved":
        items = C.workflow.approved_by(p)
    elif scope == "all":
        items = C.workflow.all_recent(p)
    else:
        items = C.workflow.mine(p)
    return [_public(r) for r in items]


@app.get("/api/search")
def search(q: str = "", p=Depends(user)):
    q = q.strip().lower()[:80]
    if len(q) < 2:
        return {"requests": [], "compartments": []}
    pool = C.workflow.all_recent(p) if (p.is_approver or p.is_admin) else C.workflow.mine(p)

    def hit(r):
        hay = " ".join([r.id, r.requester_email, r.requester_name, r.compartment_path, r.status.value, r.ticket or "",
                        *[f"{x.verb.value} {x.resource}" for x in r.permissions]]).lower()
        return q in hay

    comps = [c for c in C.workflow.compartments.requestable(True) if q in c["path"].lower()][:8]
    return {"requests": [_public(r) for r in pool if hit(r)][:12], "compartments": comps}


@app.post("/api/requests/{rid}/extensions", status_code=201)
def request_extension(rid: str, body: ExtensionRequest, request: Request, p=Depends(mutating)):
    return _public(C.workflow.extend(ctx(request, p), rid, body))


@app.post("/api/requests", status_code=201)
def create_request(body: NewRequest, request: Request, p=Depends(mutating)):
    return _public(C.workflow.create(ctx(request, p), body))


@app.get("/api/requests/{rid}")
def get_request(rid: str, p=Depends(user)):
    req = C.workflow.get(p, rid)
    return _public(req) | {"eligible_reviewer": req.status == Status.pending and C.workflow.eligible_role(p, req)}


@app.get("/api/requests/{rid}/audit")
def request_audit(rid: str, p=Depends(user)):
    C.workflow.get(p, rid)
    events = C.audit.for_request(rid)
    check = C.audit.verify_request(rid)
    return {"verified": check["ok"], "problems": check["problems"],
            "events": [e.model_dump(mode="json") for e in events]}


@app.post("/api/requests/{rid}/decision")
def decide(rid: str, body: Decision, request: Request, p=Depends(mutating)):
    return _public(C.workflow.decide(ctx(request, p), rid, body))


@app.post("/api/requests/{rid}/cancel")
def cancel(rid: str, request: Request, p=Depends(mutating)):
    return _public(C.workflow.cancel(ctx(request, p), rid))


class Revoke(BaseModel):
    reason: str = Field(default="", max_length=500)


@app.post("/api/requests/{rid}/revoke")
def revoke(rid: str, body: Revoke, request: Request, p=Depends(mutating)):
    return _public(C.workflow.revoke(ctx(request, p), rid, body.reason.strip()))


@app.post("/api/requests/{rid}/credentials")
def credentials(rid: str, request: Request, p=Depends(mutating)):
    limiter.check(f"cred:{p.email}", 5, 300)
    try:
        return C.workflow.retrieve(ctx(request, p), rid)
    except CredentialWindowError as exc:
        raise Invalid(str(exc)) from exc
    except CredentialBindingError as exc:
        log.error("RPST requester binding failed for %s", rid)
        raise HTTPException(502, "OCI returned a credential outside the approved identity or access window") from exc


# ── approver / admin API ─────────────────────────────────────────────────────
def admin(p=Depends(user)) -> Principal:
    if not p.is_admin:
        raise Forbidden("administrators only")
    return p


@app.get("/api/audit/search")
def audit_search(before: int = 999999999999, q: str = "", field: str = "", category: str = "", start: float | None = None,
                 end: float | None = None, p=Depends(user)):
    if not (p.is_approver or p.is_admin):
        raise Forbidden("approvers and admins only")
    return C.audit.search(before, q.strip().casefold(), field, start, end, category)


@app.get("/api/audit")
def audit_recent(p=Depends(user)):
    if not (p.is_approver or p.is_admin):
        raise Forbidden("approvers and admins only")
    return [e.model_dump(mode="json") for e in C.audit.recent(200)]


@app.get("/api/admin/audit/verify")
def audit_verify(count: int = 500, _p=Depends(admin)):
    return C.audit.verify_tail(max(1, min(count, 5000)))


@app.get("/api/admin/requests")
def admin_requests(p=Depends(admin)):
    return [_public(r) for r in C.workflow.all_recent(p)]


@app.get("/api/admin/audit")
def admin_audit(_p=Depends(admin)):
    return [e.model_dump(mode="json") for e in C.audit.recent(200)]


@app.get("/api/admin/grants")
def admin_grants(p=Depends(user)):
    return [_public(r) for r in C.workflow.admin_active_grants(p)]


@app.get("/api/admin/compartments")
def admin_compartments(_p=Depends(admin)):
    return {"items": list(C.workflow.compartments.scopes().values()), "last_sync": C.workflow.compartments.last_sync()}


@app.post("/api/admin/compartments/sync")
def admin_sync(request: Request, p=Depends(mutating)):
    return C.workflow.admin_sync_compartments(ctx(request, p))


class ChainPatch(BaseModel):
    managers: list[str] | None = Field(default=None, max_length=100)
    restricted: bool | None = None


@app.patch("/api/admin/compartments/{cid}/chain")
def update_chain(cid: str, body: ChainPatch, request: Request, p=Depends(mutating)):
    managers = None if body.managers is None else sorted({m.strip().lower() for m in body.managers})
    if managers is not None and any(not EMAIL_RE.fullmatch(m) for m in managers):
        raise Invalid("Enter valid manager email addresses.")
    return C.workflow.admin_set_chain(ctx(request, p), cid, managers, body.restricted)


class CompartmentPatch(BaseModel):
    requestable: bool | None = None
    note: str | None = Field(default=None, max_length=200)


@app.patch("/api/admin/compartments/{cid}")
def admin_compartment(cid: str, body: CompartmentPatch, request: Request, p=Depends(mutating)):
    return C.workflow.admin_set_compartment(ctx(request, p), cid, body.requestable, body.note)


@app.get("/api/admin/capacity")
def admin_capacity(_p=Depends(admin)):
    w = C.workflow
    active = w.repo.by_status(Status.active)
    limits = w.settings_svc.get(fresh=True)
    scopes = w.quotas.usage(active)
    for scope in w.compartments.requestable(limits.allow_tenancy_scope):
        scopes.setdefault(scope["id"], {"name": scope["path"], "statements": 0})
    for cid, scope in scopes.items():
        scope["limit"] = limits.max_statements_at_root if cid.startswith("ocid1.tenancy.") else limits.max_statements_per_compartment
    cleanup = w.settings_svc.meta.get("cleanup-last-run")
    return {"policies": len(active), "statements": sum(s["statements"] for s in scopes.values()),
            "scopes": list(scopes.values()), "cleanup": cleanup[0] if cleanup else None,
            "policy_limit": limits.max_active_policies, "statement_limit": limits.max_active_statements,
            "scope_limit": limits.max_statements_per_compartment}


@app.get("/api/admin/settings")
def admin_settings_get(_p=Depends(admin)):
    return {"values": C.workflow.rt().model_dump(), "defaults": C.workflow.settings_svc.defaults().model_dump()}


@app.put("/api/admin/settings")
def admin_settings_put(body: RuntimeSettings, request: Request, p=Depends(mutating)):
    return C.workflow.admin_update_settings(ctx(request, p), body).model_dump()


@app.get("/api/dev/mailbox")
def dev_mailbox(_p=Depends(user)):
    if not settings.is_dev or not isinstance(C.notifier, DevOutboxNotifier):
        raise HTTPException(404)
    return C.notifier.list()


def _public(req) -> dict:
    d = req.model_dump(mode="json")
    d["status"] = req.display_status().value
    if d.get("grant"):
        d["grant"].pop("secret_id", None)
    return d


# ── federation & health ──────────────────────────────────────────────────────
@app.get("/.well-known/jwks.json")
def jwks():
    return JSONResponse(C.issuer.jwks(), headers={"Cache-Control": "public, max-age=300"})


@app.get("/healthz")
def healthz():
    return {"ok": True, "ts": int(time.time()), "active": len(C.workflow.repo.by_status(Status.active))
            if settings.is_dev else None}


# ── React UI (built by Vite into app/static) ─────────────────────────────────
if (STATIC / "assets").exists():
    app.mount("/assets", StaticFiles(directory=STATIC / "assets"), name="assets")


@app.get("/oracle-mark.svg")
@app.get("/favicon.svg")
def favicon():
    return FileResponse(STATIC / "oracle-mark.svg", media_type="image/svg+xml")


@app.get("/")
def index():
    return FileResponse(STATIC / "index.html", headers={"Cache-Control": "no-cache"})
