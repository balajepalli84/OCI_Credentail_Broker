"""Admin-managed configuration: guardrail settings and the compartment catalog.

Both live in NoSQL so admins change them from the UI (audited), without a
redeploy.  Compartments are discovered from OCI IAM with the broker's RPST
(``IdentityClient.list_compartments`` over the whole tree) and merged with the
admin's choices (which compartments are requestable, notes).
"""
from __future__ import annotations

import time
from typing import Literal

from pydantic import BaseModel, Field

from .config import Settings
from .iam import CompartmentDirectory
from .models import utcnow
from .store import DocTable


class RuntimeSettings(BaseModel):
    max_duration_hours: int = Field(ge=1, le=12)
    default_duration_hours: int = Field(ge=1, le=12)
    approval_timeout_hours: int = Field(ge=1, le=168)
    dual_approval_min_risk: Literal["low", "medium", "high", "critical", "never"]
    credential_retrieval_limit: int = Field(ge=1, le=50)
    max_active_statements: int = Field(default=1000, ge=1, le=25000)
    max_statements_per_compartment: int = Field(default=100, ge=1, le=100)
    max_statements_at_root: int = Field(default=100, ge=1, le=100)
    max_active_statements_per_user: int = Field(default=100, ge=1, le=100)
    max_active_policies: int = Field(default=50, ge=1, le=1000)
    max_open_requests_per_user: int = Field(ge=1, le=50)
    max_permissions_per_request: int = Field(ge=1, le=25)
    allow_tenancy_scope: bool


class SettingsService:
    KEY = "settings"
    TTL = 15

    def __init__(self, settings: Settings, meta: DocTable):
        self.s = settings
        self.meta = meta
        self._cache: tuple[float, RuntimeSettings] | None = None

    def defaults(self) -> RuntimeSettings:
        s = self.s
        return RuntimeSettings(
            max_duration_hours=s.max_duration_hours, default_duration_hours=s.default_duration_hours,
            approval_timeout_hours=s.approval_timeout_hours, dual_approval_min_risk=s.dual_approval_min_risk,
            credential_retrieval_limit=s.credential_retrieval_limit,
            max_open_requests_per_user=s.max_open_requests_per_user,
            max_permissions_per_request=s.max_permissions_per_request, allow_tenancy_scope=s.allow_tenancy_scope)

    def get(self, *, fresh=False) -> RuntimeSettings:
        if not fresh and self._cache and time.time() - self._cache[0] < self.TTL:
            return self._cache[1]
        got = self.meta.get(self.KEY)
        saved = dict(got[0].get("values", {})) if got else {}
        if "max_statements_per_compartment" in saved:
            saved["max_statements_per_compartment"] = min(100, saved["max_statements_per_compartment"])
        value = self.defaults().model_copy(update=saved)
        value = RuntimeSettings.model_validate(value.model_dump())
        if not self.s.is_dev and value.dual_approval_min_risk == "never":
            value.dual_approval_min_risk = "critical"
        self._cache = (time.time(), value)
        return value

    def update(self, new: RuntimeSettings, by: str) -> dict:
        if not self.s.is_dev and new.dual_approval_min_risk == "never":
            raise ValueError("Critical grants require dual approval")
        old = self.get().model_dump()
        if new.default_duration_hours > new.max_duration_hours:
            raise ValueError("default duration cannot exceed the maximum")
        self.meta.put(self.KEY, {"values": new.model_dump(), "updated_by": by, "updated_at": utcnow().isoformat()})
        self._cache = None
        return {k: {"from": old[k], "to": v} for k, v in new.model_dump().items() if old.get(k) != v}


COMPARTMENT_COLUMNS = ("requestable",)


class CompartmentService:
    SYNC_KEY = "compartments-sync"
    STALE_S = 3600

    def __init__(self, source: CompartmentDirectory, table: DocTable, meta: DocTable,
                 protected: frozenset[str] = frozenset()):
        self.protected = protected
        self.source = source
        self.t = table
        self.meta = meta

    def last_sync(self) -> dict | None:
        got = self.meta.get(self.SYNC_KEY)
        return got[0] if got else None

    def sync(self, by: str = "system") -> dict:
        live = {c["id"]: c for c in self.source.list(fresh=True)}
        existing = {d["id"]: d for d in self.t.scan()}
        added = updated = removed = 0
        for cid, c in live.items():
            old = existing.get(cid)
            doc = {
                **c,
                "requestable": old["requestable"] if old else ("false" if c["is_tenancy"] else "true"),
                "note": old.get("note", "") if old else "",
                "synced_at": utcnow().isoformat(),
            }
            if not old:
                added += 1
            elif any(old.get(k) != doc.get(k) for k in ("name", "path", "description")):
                updated += 1
            self.t.put(cid, doc)
        for cid in existing.keys() - live.keys():
            self.t.delete(cid)
            removed += 1
        info = {"at": utcnow().isoformat(), "by": by, "total": len(live), "added": added,
                "updated": updated, "removed": removed}
        self.meta.put(self.SYNC_KEY, info)
        return info

    def ensure_fresh(self) -> None:
        info = self.last_sync()
        if not info:
            self.sync()

    def all(self) -> list[dict]:
        self.ensure_fresh()
        docs = self.t.scan()
        for d in docs:
            d["requestable"] = d.get("requestable") in (True, "true")
        return sorted(docs, key=lambda d: (not d["is_tenancy"], d["path"].lower()))

    RULES_KEY = "compartment-chain-rules"

    def set_chain(self, cid, managers, restricted):
        if not self.t.get(cid):
            raise KeyError(cid)
        saved = self.meta.get(self.RULES_KEY)
        rules = dict(saved[0]["rules"]) if saved else {}
        old = rules.get(cid, {})
        rule = {"managers": managers if managers is not None else old.get("managers", []),
                "restricted": restricted if restricted is not None else old.get("restricted", False)}
        if rule["managers"] or rule["restricted"]:
            rules[cid] = rule
        else:
            rules.pop(cid, None)
        self.meta.put(self.RULES_KEY, {"rules": rules}, if_version=saved[1] if saved else None,
                      if_absent=not saved)
        return rule

    def scopes(self):
        items = self.all()
        saved = self.meta.get(self.RULES_KEY)
        rules = saved[0]["rules"] if saved else {}
        by_path = {c["path"]: c["id"] for c in items}
        parents = {c["id"]: c.get("parent_id") or by_path.get(c["path"].rpartition(" / ")[0]) for c in items}
        blocked = set()
        scopes = {}
        for c in items:
            cid = c["id"]
            chain = set()
            current = cid
            while current and current not in chain:
                chain.add(current)
                current = parents.get(current)
            managers = set()
            for ancestor in chain:
                managers.update(rules.get(ancestor, {}).get("managers", []))
            direct = rules.get(cid, {})
            # A grant at an ancestor would also grant access inside a restricted subtree.
            # Parent policies cover descendants. Separate workload children remain eligible.
            if direct.get("restricted") or cid in self.protected:
                blocked.update(chain)
            scopes[cid] = {**c, "managers": direct.get("managers", []), "restricted": direct.get("restricted", False),
                           "effective_managers": sorted(managers),
                           "blocked": any(rules.get(k, {}).get("restricted") for k in chain)}
        for cid in blocked.intersection(scopes):
            scopes[cid]["blocked"] = True
        return scopes

    def requestable(self, allow_tenancy: bool) -> list[dict]:
        return [{k: v for k, v in c.items() if k not in {"managers", "effective_managers", "restricted", "blocked"}}
                for c in self.scopes().values() if c["requestable"] and not c["blocked"]
                and (allow_tenancy or not c["is_tenancy"])]

    def get(self, cid: str) -> dict | None:
        self.ensure_fresh()
        got = self.t.get(cid)
        if not got:
            return None
        d = got[0]
        d["requestable"] = d.get("requestable") in (True, "true")
        return d

    def set(self, cid: str, requestable: bool | None, note: str | None) -> dict:
        got = self.t.get(cid)
        if not got:
            raise KeyError(cid)
        doc, version = got
        if requestable is not None:
            doc["requestable"] = "true" if requestable else "false"
        if note is not None:
            doc["note"] = note[:200]
        self.t.put(cid, doc, if_version=version)
        doc["requestable"] = doc["requestable"] == "true"
        return doc
