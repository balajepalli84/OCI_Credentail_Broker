"""Permission catalog: the allow-list of verbs, families and resource types.

Everything a user can request must exist in ``data/catalog.json``.  Because
policy statements are assembled only from catalog entries and validated OCIDs,
users can never inject arbitrary policy syntax.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path

from .models import PermissionItem, Risk, RISK_ORDER, Verb

_CATALOG_PATH = Path(__file__).parent / "data" / "catalog.json"
_VERB_LEVEL = {Verb.inspect: 1, Verb.read: 2, Verb.use: 3, Verb.manage: 4}
_SENSITIVITY_WEIGHT = {"normal": 0, "sensitive": 1, "privileged": 2}


@dataclass(frozen=True)
class ResourceInfo:
    name: str
    kind: str                 # "family" | "resource-type"
    service_id: str
    service_name: str
    sensitivity: str
    description: str = ""
    members: tuple[str, ...] = field(default_factory=tuple)


class CatalogError(ValueError):
    pass


class Catalog:
    def __init__(self, raw: dict):
        self.raw = raw
        self.resources: dict[str, ResourceInfo] = {}
        for svc in raw["services"]:
            for fam in svc.get("families", []):
                self._add(ResourceInfo(fam["name"], "family", svc["id"], svc["name"], svc["sensitivity"],
                                       fam.get("description", ""), tuple(fam.get("members", []))))
            for res in svc.get("resources", []):
                if res not in self.resources:
                    self._add(ResourceInfo(res, "resource-type", svc["id"], svc["name"], svc["sensitivity"]))
        self.blocked: dict[tuple[str, str], str] = {
            (b["verb"], b["resource"]): b["reason"] for b in raw.get("guardrails", {}).get("blocked", [])
        }
        self.roles = raw.get("roles", [])
        role_ids = set()
        for role in self.roles:
            items = [PermissionItem(**item) for item in role["permissions"]]
            if not role["id"] or role["id"] in role_ids:
                raise CatalogError("Role IDs must be unique and nonempty")
            if not items or len(self.validate(items, 25)) != len(items):
                raise CatalogError(f"Invalid permission list for {role['id']}")
            role_ids.add(role["id"])

    def _add(self, info: ResourceInfo) -> None:
        self.resources.setdefault(info.name, info)

    # ── validation ─────────────────────────────────────────────────────────
    def blocked_reason(self, item: PermissionItem) -> str | None:
        """A verb is blocked if it, or any weaker-or-equal-but-implied verb rule, is listed."""
        if (item.verb.value, item.resource) in self.blocked:
            return self.blocked[(item.verb.value, item.resource)]
        # "manage X" implies "use X": if use is blocked, manage is too.
        for verb, lvl in _VERB_LEVEL.items():
            if lvl <= _VERB_LEVEL[item.verb] and (verb.value, item.resource) in self.blocked:
                return self.blocked[(verb.value, item.resource)]
        return None

    def validate(self, items: list[PermissionItem], max_items: int) -> list[PermissionItem]:
        if len(items) > max_items:
            raise CatalogError(f"at most {max_items} permissions per request")
        seen: set[tuple[str, str]] = set()
        out: list[PermissionItem] = []
        for item in items:
            if item.resource not in self.resources:
                raise CatalogError(f"unknown resource '{item.resource}'")
            reason = self.blocked_reason(item)
            if reason:
                raise CatalogError(f"'{item.verb.value} {item.resource}' is not requestable: {reason}")
            key = (item.verb.value, item.resource)
            if key not in seen:
                seen.add(key)
                out.append(item)
        return out

    # ── risk scoring ───────────────────────────────────────────────────────
    def assess(self, items: list[PermissionItem], *, tenancy_scope: bool, duration_hours: int) -> tuple[Risk, list[str]]:
        score = 0
        reasons: list[str] = []
        for item in items:
            info = self.resources[item.resource]
            s = _VERB_LEVEL[item.verb] - 1 + _SENSITIVITY_WEIGHT[info.sensitivity]
            if item.resource == "all-resources":
                s += 2
            if s >= 4:
                reasons.append(f"{item.verb.value} on {info.sensitivity} resource '{item.resource}'")
            score = max(score, s)
        if tenancy_scope:
            score += 2
            reasons.append("tenancy-wide scope")
        if duration_hours > 8:
            score += 1
            reasons.append(f"long duration ({duration_hours}h)")
        if score <= 1:
            return Risk.low, reasons
        if score <= 3:
            return Risk.medium, reasons
        if score <= 4:
            return Risk.high, reasons
        return Risk.critical, reasons or ["highly privileged combination"]

    # ── public view for the UI ─────────────────────────────────────────────
    def public(self) -> dict:
        blocked = [{"verb": v, "resource": r, "reason": why} for (v, r), why in self.blocked.items()]
        return {
            "version": self.raw.get("version"),
            "verbs": self.raw["verbs"],
            "services": self.raw["services"],
            "blocked": blocked,
            "roles": self.roles,
            "templates": [t for t in self.raw.get("templates", []) if len(t["permissions"]) == 1],
        }


def risk_at_least(risk: Risk, threshold: str) -> bool:
    if threshold == "never":
        return False
    return RISK_ORDER.index(risk) >= RISK_ORDER.index(Risk(threshold))


@lru_cache
def get_catalog() -> Catalog:
    return Catalog(json.loads(_CATALOG_PATH.read_text(encoding="utf-8")))
