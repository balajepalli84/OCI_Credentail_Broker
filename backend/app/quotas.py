"""Coordinate quota checks between Functions using conditional NoSQL writes."""
from hashlib import sha256

from .models import Status, utcnow
from .store import ConflictError


class QuotaExceeded(ValueError):
    pass


class PolicyQuotas:
    def __init__(self, meta, repo):
        self.meta = meta
        self.repo = repo

    @staticmethod
    def statement_count(req):
        return len(req.grant.statements if req.grant else req.preview_statements or req.permissions)

    def usage(self, requests):
        scopes = {}
        for row in requests:
            scope = scopes.setdefault(row.compartment_id, {"name": row.compartment_path, "statements": 0})
            scope["statements"] += self.statement_count(row)
        return scopes

    def check_user(self, req, requests, limit):
        used = sum(self.statement_count(r) for r in requests
                   if r.requester_email.lower() == req.requester_email.lower()
                   and r.id not in (req.id, req.extension_of))
        needed = self.statement_count(req)
        if used + needed > limit:
            raise QuotaExceeded(f"Your active statement limit is {limit}. You already use {used} and this "
                                f"request needs {needed}. End an active grant in My requests and retry.")

    def reserve(self, req, limit, *, settings=None, user_limit=None):
        provisioning = settings is not None
        email = req.requester_email.lower()
        key = "quota-policies" if provisioning else "quota-user-" + sha256(email.encode()).hexdigest()[:40]
        for _ in range(12):
            previous = self.meta.get(key)
            holds = previous[0]["holds"] if previous else {}
            now = utcnow().timestamp()
            if provisioning:
                existing = self.repo.by_status(Status.active)
            else:
                existing = [r for r in self.repo.by_user(email) if r.status in (Status.active, Status.pending)]
            if user_limit is not None:
                if req.extension_of and any(r.extension_of == req.extension_of and r.status == Status.pending for r in existing):
                    raise QuotaExceeded("An extension is already pending for this grant. Open it in My requests.")
                self.check_user(req, (r for r in existing if r.status == Status.active), user_limit)
            existing = [r for r in existing if r.id != req.extension_of]
            occupied = {r.id for r in existing}
            reservations = {r.id: r for r in existing}
            # Retain reservations while their creator is between the quota and request writes.
            outstanding = {}
            for rid, until in holds.items():
                if rid in occupied or rid == req.extension_of or until <= now:
                    continue
                row = self.repo.get(rid)
                if provisioning and row and row[0].status in (Status.pending, Status.active):
                    reservations[rid] = row[0]
                if row is None or row[0].status in (Status.pending, Status.active):
                    outstanding[rid] = until
            parents = previous[0].get("extensions", {}) if previous else {}
            parents = {rid: parent for rid, parent in parents.items() if rid in outstanding}
            if req.extension_of and req.extension_of in parents.values() and parents.get(req.id) != req.extension_of:
                raise QuotaExceeded("Another extension is being processed for this grant. Check My requests.")
            if req.extension_of:
                parents[req.id] = req.extension_of
            if req.id not in occupied | outstanding.keys() and len(occupied | outstanding.keys()) >= limit:
                label = "Broker active policy" if provisioning else "Requester open policy"
                remedy = " Revoke an active grant before approving another request." if provisioning else " Cancel a pending request or end an active grant in My requests."
                raise QuotaExceeded(f"{label} limit reached ({limit}).{remedy}")
            if provisioning:
                if req.extension_of and any(r.extension_of == req.extension_of and r.id != req.id
                                            for r in reservations.values()):
                    raise QuotaExceeded("Another extension already holds this grant. Open the existing request.")
                self.check_user(req, reservations.values(), settings.max_active_statements_per_user)
                reservations[req.id] = req
                scopes = self.usage(reservations.values())
                total = sum(scope["statements"] for scope in scopes.values())
                for label, count, ceiling in (
                    ("Broker", total, settings.max_active_statements),
                    (req.compartment_path, scopes[req.compartment_id]["statements"], settings.max_statements_at_root
                     if req.compartment_id.startswith("ocid1.tenancy.") else settings.max_statements_per_compartment),
                ):
                    if count > ceiling:
                        raise QuotaExceeded(f"{label} statement limit is {ceiling}. Approval would use {count}. "
                                            "Revoke another active grant in this scope and retry.")
            outstanding[req.id] = req.approval_deadline.timestamp()
            try:
                self.meta.put(key, {"holds": outstanding, "extensions": parents}, if_version=previous[1] if previous else None,
                              if_absent=previous is None)
                return
            except ConflictError:
                continue
        raise QuotaExceeded("Policy capacity changed concurrently. Retry the request.")
