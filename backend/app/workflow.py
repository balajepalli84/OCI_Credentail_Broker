"""Request lifecycle: create -> approve/deny -> provision -> retrieve -> expire/revoke.

All authorisation decisions live here (not in the routes), so they are
enforced the same way for the UI, the API and the background scheduler.
"""
from __future__ import annotations

import logging
import re
from dataclasses import dataclass
from datetime import datetime, timedelta

from .admin import CompartmentService, RuntimeSettings, SettingsService
from .audit import AuditLog
from .catalog import Catalog, CatalogError, risk_at_least
from .config import Settings
from .credentials import CredentialService
from .iam import PolicyProvisioner
from .models import (TERMINAL, AccessRequest, Approval, Decision, Grant, NewRequest, Principal, StateChange,
                     Status, new_request_id, utcnow)
from .notify import Notifier, msg_new_request, msg_update
from .policy import build_statements, policy_name
from .quotas import PolicyQuotas, QuotaExceeded
from .security import SessionCodec
from .store import ConflictError, RequestRepository

log = logging.getLogger(__name__)


class Forbidden(Exception):
    pass


class NotFound(Exception):
    pass


class Invalid(Exception):
    pass


@dataclass
class Ctx:
    """Who is acting and from where (for the audit trail)."""

    actor: Principal | None
    ip: str | None = None
    user_agent: str | None = None

    @property
    def who(self) -> str:
        return self.actor.email if self.actor else "system"


class Workflow:
    def __init__(self, settings: Settings, catalog: Catalog, repo: RequestRepository, audit: AuditLog,
                 notifier: Notifier, policies: PolicyProvisioner, compartments: CompartmentService,
                 creds: CredentialService, settings_svc: SettingsService, sessions: SessionCodec):
        self.s = settings
        self.catalog = catalog
        self.repo = repo
        self.audit = audit
        self.notifier = notifier
        self.policies = policies
        self.compartments = compartments
        self.creds = creds
        self.settings_svc = settings_svc
        self.sessions = sessions
        self.quotas = PolicyQuotas(settings_svc.meta, repo)

    def rt(self) -> RuntimeSettings:
        """Guardrails currently in force (admin-editable, stored in NoSQL)."""
        return self.settings_svc.get()

    # ── helpers ───────────────────────────────────────────────────────────
    def _audit(self, ctx: Ctx, type_: str, req: AccessRequest | None, **details) -> None:
        self.audit.record(type_, ctx.who, req.id if req else None, details, ctx.ip, ctx.user_agent)
        try:
            self.notifier.event({"type": type_, "actor": ctx.who, "request_id": req.id if req else None,
                                 "status": req.status.value if req else None, "ts": utcnow().isoformat(), **details})
        except Exception:  # noqa: BLE001 – event fan-out must never break the workflow
            log.exception("event publish failed")

    def _safe_notify(self, fn, *args) -> None:
        try:
            fn(*args)
        except Exception:  # noqa: BLE001
            log.exception("notification failed")

    def _load(self, rid: str) -> tuple[AccessRequest, str]:
        got = self.repo.get(rid)
        if not got:
            raise NotFound(rid)
        return got

    @staticmethod
    def _owns(p: Principal, req: AccessRequest) -> bool:
        return req.requester_sub == p.sub and req.requester_email.lower() == p.email.lower()

    @staticmethod
    def _involved(p: Principal, req: AccessRequest) -> bool:
        return (req.requester_sub == p.sub or req.requester_email.lower() == p.email.lower()
                or any(a.subject == p.sub or a.by.lower() == p.email.lower() for a in req.approvals))

    def can_view(self, p: Principal, req: AccessRequest) -> bool:
        return p.is_approver or p.is_admin or self._owns(p, req)

    def get(self, p: Principal, rid: str) -> AccessRequest:
        req, _ = self._load(rid)
        if not self.can_view(p, req):
            raise NotFound(rid)        # do not reveal existence
        return req

    def _compartment(self, cid: str) -> dict:
        comp = self.compartments.scopes().get(cid)
        if not comp or comp["blocked"] or not comp["requestable"]:
            raise Invalid("this compartment is not available for requests")
        if comp["is_tenancy"] and not self.rt().allow_tenancy_scope:
            raise Invalid("tenancy-wide requests are disabled; choose a compartment")
        return comp

    def subscribed_regions(self):
        try:
            if hasattr(self.compartments.source, "subscribed_regions"):
                regions = self.compartments.source.subscribed_regions()
            else:
                doc, _ = self.compartments.meta.get("region-subscriptions")
                if doc["tenancy"] != self.s.tenancy_ocid:
                    raise ValueError("Subscription tenancy mismatch")
                regions = doc["regions"]
            if (not isinstance(regions, dict) or len(set(regions.values())) != len(regions)
                    or any(not re.fullmatch(r"[a-z0-9]+(?:-[a-z0-9]+)+-[0-9]+", name)
                           or not re.fullmatch(r"[A-Z0-9]{3}", key) for name, key in regions.items())):
                raise ValueError("Invalid region catalog")
        except Exception as exc:
            raise Invalid("Could not load subscribed regions. Retry or contact your administrator.") from exc
        if not regions:
            raise Invalid("No subscribed regions are ready.")
        return regions

    def _region_keys(self, names):
        if not names:
            raise Invalid("Submit a new request with at least one region.")
        regions = self.subscribed_regions()
        if any(name not in regions for name in names):
            raise Invalid("Choose only currently subscribed regions.")
        return [regions[name] for name in names]

    def _policy_plan(self, p: Principal, body: NewRequest, *, submitted=False, previous=None) -> dict:
        if body.duration_hours > self.rt().max_duration_hours:
            raise Invalid(f"maximum duration is {self.rt().max_duration_hours}h")
        items = self.catalog.validate(body.permissions, self.rt().max_permissions_per_request)
        comp = self._compartment(body.compartment_id)
        keys = self._region_keys(body.regions)
        inputs = {"regions": body.regions, "subject": p.sub, "email": p.email.lower(), "scope": comp["id"],
                  "hours": body.duration_hours}
        if len(items) == 1:
            inputs["item"] = items[0].model_dump(mode="json")
        else:
            inputs["items"] = [item.model_dump(mode="json") for item in items]
        if submitted and body.preview_token:
            draft = self.sessions.decode(body.preview_token, 12 * 3600)
            if not draft or draft.get("policy_inputs") != inputs:
                raise Invalid("The policy preview has changed or expired. Refresh the preview.")
            rid = draft["rid"]
            expires = datetime.fromisoformat(draft["expires"])
        else:
            rid = new_request_id()
            expires = (utcnow() + timedelta(hours=body.duration_hours)).replace(second=0, microsecond=0)
        if previous:
            expires = previous.grant.expires_at + timedelta(hours=body.duration_hours)
        if expires <= utcnow():
            raise Invalid("The previewed access window has ended. Refresh the preview.")
        statements = build_statements(request_id=rid, email=p.email, items=items, compartment_id=comp["id"],
                                      tenancy_id=self._tenancy_id(), region_keys=keys,
                                      principal_type=self.s.rpst_principal_type,
                                      principal_domain_id=self.s.rpst_domain_ocid, expires_at=expires)
        if submitted and body.preview_token and draft["statements"] != statements:
            raise Invalid("The policy configuration changed. Refresh the preview.")
        return {"region_keys": keys, "rid": rid, "expires": expires.isoformat(), "statements": statements, "policy_inputs": inputs}

    def preview(self, p: Principal, body: NewRequest) -> dict:
        plan = self._policy_plan(p, body)
        risk, reasons = self.catalog.assess(body.permissions, tenancy_scope=body.compartment_id == self.s.tenancy_ocid,
                                            duration_hours=body.duration_hours)
        return {"risk": risk.value, "risk_reasons": reasons, "statements": plan["statements"],
                "expires_at": plan["expires"], "preview_token": self.sessions.encode(plan),
                "required_approvals": 2 if risk_at_least(risk, self.rt().dual_approval_min_risk) else 1}

    def _tenancy_id(self) -> str:
        t = next((c for c in self.compartments.all() if c["is_tenancy"]), None)
        return t["id"] if t else self.s.tenancy_ocid

    # ── create ────────────────────────────────────────────────────────────
    def extend(self, ctx, rid, extension):
        old, _ = self._load(rid)
        if not self._owns(ctx.actor, old):
            raise NotFound(rid)
        if old.status != Status.active or not old.grant or old.grant.expires_at <= utcnow():
            raise Invalid("Only an unexpired active grant can be extended. Submit a new access request.")
        if not old.regions:
            raise Invalid("Submit a new request with regions to replace this legacy grant.")
        body = NewRequest(regions=old.regions, compartment_id=old.compartment_id, permissions=old.permissions,
                          duration_hours=extension.additional_hours, justification=extension.justification,
                          ticket=old.ticket)
        return self.create(ctx, body, previous=old)

    def create(self, ctx: Ctx, body: NewRequest, *, previous=None) -> AccessRequest:
        p = ctx.actor
        assert p
        rt = self.rt()
        if body.duration_hours > rt.max_duration_hours:
            raise Invalid(f"maximum duration is {rt.max_duration_hours}h")
        try:
            items = self.catalog.validate(body.permissions, rt.max_permissions_per_request)
        except CatalogError as e:
            raise Invalid(str(e)) from e
        comp = self._compartment(body.compartment_id)


        risk, reasons = self.catalog.assess(items, tenancy_scope=comp["is_tenancy"], duration_hours=body.duration_hours)
        now = utcnow()
        plan = self._policy_plan(p, body, submitted=True, previous=previous)
        rid = plan["rid"]
        deadline = datetime.fromisoformat(plan["expires"])
        if previous:
            if deadline > now + timedelta(hours=rt.max_duration_hours):
                raise Invalid(f"The extended end time exceeds the {rt.max_duration_hours}-hour maximum "
                              "from now. Choose fewer additional hours or request the extension later.")
        req = AccessRequest(
            extension_of=previous.id if previous else None, previous_expiry=previous.grant.expires_at if previous else None,
            id=rid, requester_sub=p.sub, requester_email=p.email.lower(), requester_name=p.name,
            requester_ocid=p.user_ocid, compartment_id=comp["id"], compartment_name=comp["name"],
            region_keys=plan["region_keys"], regions=body.regions, compartment_path=comp["path"], permissions=items, duration_hours=body.duration_hours,
            justification=body.justification, ticket=body.ticket, risk=risk, risk_reasons=reasons,
            required_approvals=2 if risk_at_least(risk, rt.dual_approval_min_risk) else 1,
            created_at=now, updated_at=now, approval_deadline=min(deadline, now + timedelta(hours=rt.approval_timeout_hours)),
            policy_expires_at=deadline, preview_statements=plan["statements"],
            history=[StateChange(status=Status.pending, at=now, by=p.email, note="Submitted")],
        )
        try:
            limits = self.settings_svc.get(fresh=True)
            self.quotas.reserve(req, limits.max_open_requests_per_user, user_limit=limits.max_active_statements_per_user)
            self.repo.create(req)
        except QuotaExceeded as exc:
            raise Invalid(str(exc)) from exc
        except ConflictError as exc:
            raise Invalid("This policy preview has already been submitted.") from exc
        self._audit(ctx, "request.created", req, risk=risk.value,
                    regions=body.regions, permissions=[f"{i.verb.value} {i.resource}" for i in items],
                    compartment=comp["path"], duration_hours=body.duration_hours)
        self._safe_notify(self.notifier.to_approvers, *msg_new_request(self.s, req))
        return req

    # ── decide ────────────────────────────────────────────────────────────
    def decide(self, ctx: Ctx, rid: str, d: Decision) -> AccessRequest:
        p = ctx.actor
        assert p
        if not (p.is_approver or p.is_admin):
            raise Forbidden("Approver access is required.")
        req, etag = self._load(rid)
        if req.requester_sub == p.sub or req.requester_email.lower() == p.email.lower():
            self._audit(ctx, "decision.blocked_self_approval", req)
            raise Forbidden("separation of duties: you cannot decide on your own request")
        if req.status != Status.pending:
            raise Invalid(f"request is {req.status.value}")
        if utcnow() >= req.approval_deadline:
            raise Invalid("request expired before a decision was made")
        if self._involved(p, req):
            raise Invalid("you already approved this request")

        if not self.s.is_dev and (any(not a.subject for a in req.approvals)
                                  or (req.risk.value == "critical" and req.required_approvals < 2)):
            raise Invalid("Legacy approval data requires a new request.")
        if not self.eligible_role(p, req):
            raise Forbidden("You cannot decide at this approval stage.")
        self._compartment(req.compartment_id)
        direct = req.required_approvals > 1 and not req.approvals
        override = d.decision == "override"
        if override and not self.s.is_dev:
            raise Forbidden("Production grants require all configured approvals.")
        if override and not p.is_admin:
            raise Forbidden("Only an admin can override manager approval.")
        if override and not direct:
            raise Invalid("Reload the request and review its current approval stage.")
        if direct and p.is_admin and d.decision == "approve" and not p.is_approver:
            raise Invalid("Use the explicit admin override to approve directly.")

        prev = req.status
        if len(d.comment.strip()) < 5:
            raise Invalid("Enter a decision justification of at least 5 characters to approve or deny.")
        if d.decision == "deny":
            req.transition(Status.denied, p.email, d.comment)
            req.decided_by, req.decided_at, req.decision_comment = p.email, utcnow(), d.comment
            self._save(req, etag, prev)
            self._audit(ctx, "request.denied", req, comment=d.comment)
            self._safe_notify(self.notifier.to_user, req.requester_email, *msg_update(self.s, req), req.requester_ocid or req.requester_sub)
            return req

        region_keys = self._region_keys(req.regions)
        if req.region_keys != region_keys:
            raise Invalid("Regional policy changed. Submit a new request.")
        if d.duration_hours and d.duration_hours < req.duration_hours:
            self._audit(ctx, "request.duration_reduced", req, old=req.duration_hours, new=d.duration_hours)
            req.duration_hours = d.duration_hours
        req.approvals.append(Approval(subject=p.sub, by=p.email, name=p.name, at=utcnow(), comment=d.comment))
        req.admin_override = override
        if not override and len(req.approvals) < req.required_approvals:
            req.transition(Status.pending, p.email, f"Approval {len(req.approvals)} of {req.required_approvals}")
            self._save(req, etag, prev)
            self._audit(ctx, "request.approval_recorded", req, approvals=len(req.approvals),
                        required=req.required_approvals, comment=d.comment)
            self._safe_notify(self.notifier.to_user, req.requester_email, *msg_update(self.s, req), req.requester_ocid or req.requester_sub)
            return req

        # final approval: claim the request first (ETag) so a concurrent approver cannot double-provision
        req.decided_by, req.decided_at, req.decision_comment = p.email, utcnow(), d.comment or None
        try:
            if req.extension_of:
                old, _ = self._load(req.extension_of)
                if old.status not in (Status.active, Status.expired):
                    raise Invalid("The original grant was ended. Submit a new access request.")
                req.policy_expires_at = req.previous_expiry + timedelta(hours=req.duration_hours)
                if req.policy_expires_at <= utcnow():
                    raise Invalid("The requested extension has already ended. Submit a new access request.")
            if req.policy_expires_at and req.policy_expires_at <= utcnow():
                raise Invalid("The requested access window has ended.")
            limits = self.settings_svc.get(fresh=True)
            self.quotas.reserve(req, limits.max_active_policies, settings=limits)
        except QuotaExceeded as exc:
            self._audit(ctx, "approval.capacity_blocked", req, reason=str(exc))
            raise Invalid(str(exc)) from exc
        req.transition(Status.active, p.email, "Admin override of manager approval" if override else "Approved – provisioning grant")
        etag = self._save(req, etag, prev)
        self._audit(ctx, "request.approved", req, comment=d.comment, approvers=[a.by for a in req.approvals], admin_override=override)
        return self._provision(ctx, req, etag, region_keys)

    def _save(self, req: AccessRequest, etag: str, prev: Status) -> str:
        try:
            return self.repo.save(req, etag, prev)
        except ConflictError as e:
            raise Invalid("the request was changed by someone else; reload and try again") from e

    def _provision(self, ctx: Ctx, req: AccessRequest, etag: str, region_keys: list[str]) -> AccessRequest:
        start = utcnow()
        expires = start + timedelta(hours=req.duration_hours)
        if req.policy_expires_at:
            expires = min(expires, req.policy_expires_at)
        if req.extension_of:
            expires = req.policy_expires_at
        stmts = build_statements(
            region_keys=region_keys, request_id=req.id, email=req.requester_email, items=req.permissions, compartment_id=req.compartment_id,
            tenancy_id=self._tenancy_id(), principal_type=self.s.rpst_principal_type,
            principal_domain_id=self.s.rpst_domain_ocid, expires_at=expires)
        name = policy_name(req.id)
        policy_id = secret_id = None
        try:
            if req.extension_of:
                old, old_version = self._load(req.extension_of)
                if old.status == Status.active:
                    self._end(ctx, old, old_version, Status.revoked, f"Replaced by extension {req.id}")
                elif old.status != Status.expired:
                    raise Invalid("The original grant was revoked before replacement.")
            policy_id = self.policies.create(
                name, stmts, f"Credential Broker grant {req.id} for {req.requester_email} until {expires:%Y-%m-%dT%H:%MZ}",
                req.id, req.compartment_id)
            secret_id, fp = self.creds.prepare(req)
        except Exception as e:  # noqa: BLE001 – roll back partial grants
            log.exception("provisioning failed for %s", req.id)
            if policy_id:
                # Keep the request active for scheduled recovery if rollback fails.
                self.policies.delete(policy_id)
            if secret_id:
                self._try(self.creds.destroy, secret_id)
            req.transition(Status.failed, "system", type(e).__name__)
            req.ended_reason = "Provisioning failed; nothing was granted. Contact the platform team."
            self._save(req, etag, Status.active)
            self._audit(ctx, "grant.provision_failed", req, error=type(e).__name__)
            self._safe_notify(self.notifier.to_user, req.requester_email, *msg_update(self.s, req), req.requester_ocid or req.requester_sub)
            return req

        req.grant = Grant(policy_id=policy_id, policy_name=name, statements=stmts, starts_at=start,
                          expires_at=expires, secret_id=secret_id, key_fingerprint=fp)
        req.updated_at = utcnow()
        self._save(req, etag, Status.active)
        self._audit(ctx, "grant.provisioned", req, policy=name, expires_at=expires.isoformat(), statements=stmts)
        self._safe_notify(self.notifier.to_user, req.requester_email, *msg_update(self.s, req), req.requester_ocid or req.requester_sub)
        return req

    @staticmethod
    def _try(fn, *args) -> None:
        try:
            fn(*args)
        except Exception:  # noqa: BLE001
            log.exception("cleanup step failed")

    # ── requester actions ─────────────────────────────────────────────────
    def cancel(self, ctx: Ctx, rid: str) -> AccessRequest:
        req, etag = self._load(rid)
        if not self._owns(ctx.actor, req):
            raise NotFound(rid)
        if req.status != Status.pending:
            raise Invalid(f"request is {req.status.value}")
        prev = req.status
        req.transition(Status.cancelled, ctx.who, "Cancelled by requester")
        req.ended_by, req.ended_reason = ctx.who, "Cancelled by requester"
        self._save(req, etag, prev)
        self._audit(ctx, "request.cancelled", req)
        return req

    def retrieve(self, ctx: Ctx, rid: str) -> dict:
        req, etag = self._load(rid)
        p = ctx.actor
        if not self._owns(p, req):
            # only the requester may ever see the credential – not approvers, not admins
            if self.can_view(p, req):
                self._audit(ctx, "credentials.denied_not_owner", req)
                raise Forbidden("only the requester can retrieve these credentials")
            raise NotFound(rid)
        if req.status != Status.active or not req.grant:
            raise Invalid(f"request is {req.status.value}")
        self._compartment(req.compartment_id)
        if utcnow() >= req.grant.expires_at:
            raise Invalid("access window has ended")
        if req.grant.retrievals >= self.rt().credential_retrieval_limit:
            self._audit(ctx, "credentials.limit_reached", req)
            raise Forbidden("retrieval limit reached; submit a new request")

        bundle = self.creds.issue(req)
        req.grant.retrievals += 1
        req.grant.last_retrieved_at = utcnow()
        req.grant.token_expires_at = bundle.token_expires_at
        req.updated_at = utcnow()
        self._save(req, etag, req.status)
        self._audit(ctx, "credentials.retrieved", req, retrieval=req.grant.retrievals,
                    fingerprint=bundle.fingerprint)
        self._safe_notify(self.notifier.to_user, req.requester_email, *msg_update(self.s, req), req.requester_ocid or req.requester_sub)
        return bundle.to_api()

    # ── ending access ─────────────────────────────────────────────────────
    def revoke(self, ctx: Ctx, rid: str, reason: str) -> AccessRequest:
        req, etag = self._load(rid)
        p = ctx.actor
        owner = self._owns(p, req)
        if not (owner or p.is_approver or p.is_admin):
            raise NotFound(rid)
        if req.status != Status.active or not req.grant:
            raise Invalid("Only a provisioned active grant can be revoked")
        return self._end(ctx, req, etag, Status.revoked, reason or ("Ended early by requester" if owner else "Revoked"))

    def _end(self, ctx: Ctx, req: AccessRequest, etag: str, status: Status, reason: str) -> AccessRequest:
        if req.grant:
            if req.grant.policy_id:
                self.policies.delete(req.grant.policy_id)
            self._try(self.creds.destroy, req.grant.secret_id)
        prev = req.status
        req.transition(status, ctx.who, reason)
        req.ended_by, req.ended_reason = ctx.who, reason
        self._save(req, etag, prev)
        self._audit(ctx, f"grant.{status.value}", req, reason=reason)
        self._safe_notify(self.notifier.to_user, req.requester_email, *msg_update(self.s, req), req.requester_ocid or req.requester_sub)
        return req

    def sweep(self) -> dict:
        """Run by the scheduler: expire grants and stale pending requests."""
        ctx = Ctx(actor=None)
        now = utcnow()
        if not self.settings_svc.meta.get("request-archive-v1"):
            self.repo.archive_existing()
            self.settings_svc.meta.put("request-archive-v1", {"at": now.isoformat()})
        n_exp = n_timeout = failures = 0
        for req in self.repo.by_status(Status.active):
            deadline = req.grant.expires_at if req.grant else req.policy_expires_at or (
                req.updated_at + timedelta(hours=req.duration_hours))
            if now >= deadline:
                got = self.repo.get(req.id)
                if got and got[0].status == Status.active:
                    try:
                        if not got[0].grant:
                            self.policies.delete_interrupted(policy_name(req.id), req.id, req.compartment_id)
                        self._end(ctx, got[0], got[1], Status.expired, "Access window ended")
                        n_exp += 1
                    except Exception:  # noqa: BLE001
                        failures += 1
                        log.exception("expiry failed for %s", req.id)
        for req in self.repo.by_status(Status.pending):
            if now >= req.approval_deadline:
                got = self.repo.get(req.id)
                if got and got[0].status == Status.pending:
                    r, etag = got
                    r.transition(Status.expired, "system", "No decision before the approval deadline")
                    r.ended_by, r.ended_reason = "system", "No decision before the approval deadline"
                    try:
                        self._save(r, etag, Status.pending)
                        self._audit(ctx, "request.approval_timeout", r)
                        self._safe_notify(self.notifier.to_user, r.requester_email, *msg_update(self.s, r), r.requester_ocid or r.requester_sub)
                        n_timeout += 1
                    except Invalid:
                        pass
        out = {"expired": n_exp, "timed_out": n_timeout}

        self.settings_svc.meta.put("cleanup-last-run", {"at": now.isoformat(), **out, "failures": failures})

        # keep the compartment catalog fresh
        info = self.compartments.last_sync()
        if not info or (now - datetime.fromisoformat(info["at"])).total_seconds() > self.compartments.STALE_S:
            try:
                out["compartments"] = self.compartments.sync()
                self._audit(ctx, "compartments.synced", None, **out["compartments"])
            except Exception:  # noqa: BLE001
                log.exception("compartment sync failed")

        # continuously verify the tail of the WORM transaction log
        check = self.audit.verify_tail(200)
        out["integrity_ok"] = check["ok"]
        if not check["ok"]:
            log.error("AUDIT INTEGRITY FAILURE: %s", check["problems"][:5])
            self._safe_notify(self.notifier.event, {"type": "audit.integrity_failed", "problems": check["problems"][:20]})
        return out

    # ── administration ────────────────────────────────────────────────────
    @staticmethod
    def _require_admin(p: Principal) -> None:
        if not p.is_admin:
            raise Forbidden("administrators only")

    def admin_update_settings(self, ctx: Ctx, new: RuntimeSettings) -> RuntimeSettings:
        self._require_admin(ctx.actor)
        try:
            diff = self.settings_svc.update(new, ctx.who)
        except ValueError as e:
            raise Invalid(str(e)) from e
        self._audit(ctx, "settings.updated", None, changes=diff)
        return self.rt()

    def admin_sync_compartments(self, ctx: Ctx) -> dict:
        self._require_admin(ctx.actor)
        info = self.compartments.sync(ctx.who)
        self._audit(ctx, "compartments.synced", None, **info)
        return info

    def admin_set_compartment(self, ctx: Ctx, cid: str, requestable: bool | None, note: str | None) -> dict:
        self._require_admin(ctx.actor)
        try:
            doc = self.compartments.set(cid, requestable, note)
        except KeyError as e:
            raise NotFound(cid) from e
        self._audit(ctx, "compartment.updated", None, compartment=doc["path"], requestable=doc["requestable"], note=doc.get("note"))
        return doc

    def admin_set_chain(self, ctx, cid, managers, restricted):
        self._require_admin(ctx.actor)
        try:
            rule = self.compartments.set_chain(cid, managers, restricted)
        except KeyError as exc:
            raise NotFound(cid) from exc
        except ConflictError as exc:
            raise Invalid("Another admin updated chain rules. Reload and try again.") from exc
        self._audit(ctx, "compartment.chain_updated", None, compartment_id=cid, **rule)
        return rule

    def admin_active_grants(self, p: Principal) -> list[AccessRequest]:
        if not (p.is_admin or p.is_approver):
            raise Forbidden("approvers and admins only")
        return [r for r in self.repo.by_status(Status.active) if r.grant and r.display_status() == Status.active]

    # ── listings ──────────────────────────────────────────────────────────
    def mine(self, p: Principal) -> list[AccessRequest]:
        return [r for r in self.repo.by_user(p.email) if self._owns(p, r)]

    def eligible_role(self, p, req, scopes=None):
        scope = (self.compartments.scopes() if scopes is None else scopes).get(req.compartment_id)
        if not scope or scope["blocked"] or not scope["requestable"]:
            return False
        manager = p.is_approver and p.email.lower() in scope["effective_managers"]
        if req.required_approvals > 1:
            if not self.s.is_dev:
                return p.is_admin if req.approvals else manager
            return p.is_admin or (manager and not req.approvals)
        return manager or (p.is_admin and (p.is_approver or req.extension_of))

    def approved_by(self, p):
        if not (p.is_admin or p.is_approver):
            raise Forbidden("Approver access is required.")
        return [r for r in self.repo.all_requests()
                if any(a.subject == p.sub and a.by.lower() == p.email.lower() for a in r.approvals)]

    def pending_for(self, p: Principal) -> list[AccessRequest]:
        if not (p.is_approver or p.is_admin):
            raise Forbidden("Approver access is required.")
        scopes = self.compartments.scopes()
        return [r for r in self.repo.by_status(Status.pending) if self.eligible_role(p, r, scopes)
                and not self._involved(p, r) and r.approval_deadline > utcnow()]

    def all_recent(self, p: Principal) -> list[AccessRequest]:
        if not (p.is_approver or p.is_admin):
            raise Forbidden("approvers and admins only")
        return self.repo.recent()

    def dashboard(self, p: Principal, personal: bool):
        rows = self.mine(p) if personal or not (p.is_admin or p.is_approver) else self.repo.all_requests()
        scopes = {}
        for row in rows:
            scope = scopes.setdefault(row.compartment_id, {"id": row.compartment_id, "name": row.compartment_path,
                "root": row.compartment_id.startswith("ocid1.tenancy."), "statuses": {}, "approved": 0, "active_grants": 0})
            status = row.display_status().value
            scope["statuses"][status] = scope["statuses"].get(status, 0) + 1
            scope["approved"] += int(row.admin_override or len(row.approvals) >= row.required_approvals)
            scope["active_grants"] += int(status == "active" and row.grant is not None)
        return sorted(scopes.values(), key=lambda scope: scope["name"].lower())

    def stats(self, p: Principal) -> dict:
        mine = self.mine(p)
        out = {"active": sum(bool(r.grant) and r.display_status() == Status.active for r in mine),
               "pending": sum(r.status == Status.pending for r in mine),
               "total": len(mine)}
        if p.is_admin or p.is_approver:
            def summarize(rows):
                counts = {s.value: 0 for s in Status}
                counts.update(total=0, approved=0)
                for row in rows:
                    counts["total"] += 1
                    counts[row.display_status().value] += 1
                    if row.admin_override or len(row.approvals) >= row.required_approvals:
                        counts["approved"] += 1
                return counts
            out["personal"] = summarize(mine)
            out["administrative"] = summarize(self.repo.all_requests())
        if p.is_approver or p.is_admin:
            out["awaiting_me"] = sum(
                1 for r in self.pending_for(p)
                if r.requester_email != p.email.lower() and all(a.by != p.email for a in r.approvals))
        return out


__all__ = ["Workflow", "Ctx", "Forbidden", "NotFound", "Invalid", "TERMINAL"]
