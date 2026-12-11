"""Tamper-evident transaction log on a WORM bucket.

Every transaction (sign-in, request, decision, grant, retrieval, revoke,
expiry, admin change) becomes one object ``chain/<seq>.json`` in the audit
bucket.  That bucket has a *locked retention rule*, so objects can be neither
modified nor deleted, and the broker's IAM policy only allows OBJECT_CREATE /
OBJECT_READ on it.

Events form a single global hash chain:
``hash = sha256(prev_hash || canonical(event))``.  The write uses
``If-None-Match: *`` on the sequence number, so the object store itself
serialises concurrent writers (two Functions can never claim the same seq).
A NoSQL index row per event makes per-request timelines fast; integrity is
always verified against the WORM objects, never against the index.
"""
from __future__ import annotations

import hashlib
import json
import logging
import secrets

from .models import AuditEvent, utcnow
from .store import BlobStore, ConflictError, DocTable, dumps

log = logging.getLogger("audit")
GENESIS = "0" * 64
AUDIT_COLUMNS = ("request_id", "type", "actor")


def _key(seq: int) -> str:
    return f"chain/{seq:012d}.json"


class AuditLog:
    def __init__(self, worm: BlobStore, index: DocTable, meta: DocTable):
        self.worm = worm
        self.index = index
        self.meta = meta

    @staticmethod
    def digest(prev: str, body: dict) -> str:
        return hashlib.sha256(prev.encode() + dumps(body)).hexdigest()

    def _head(self) -> tuple[int, str]:
        got = self.meta.get("audit-head")
        if not got:
            return 0, GENESIS
        return int(got[0]["seq"]), got[0]["hash"]

    def record(self, type_: str, actor: str, request_id: str | None = None, details: dict | None = None,
               ip: str | None = None, user_agent: str | None = None) -> AuditEvent:
        seq, prev = self._head()
        ts = utcnow()
        for _ in range(50):
            # the head row is a hint; skip forward past any seq already taken in the WORM bucket
            existing = self.worm.get(_key(seq + 1))
            if existing:
                seq, prev = seq + 1, json.loads(existing[0])["hash"]
                continue
            body = {
                "seq": seq + 1, "id": secrets.token_hex(8), "ts": ts.strftime("%Y-%m-%dT%H:%M:%SZ"),
                "type": type_, "actor": actor, "request_id": request_id, "details": details or {},
                "ip": ip, "user_agent": (user_agent or "")[:200] or None,
            }
            event = AuditEvent(**body, prev_hash=prev, hash=self.digest(prev, body))
            data = event.model_dump_json().encode()
            try:
                self.worm.put(_key(event.seq), data, if_none_match=True)
            except ConflictError:
                continue
            break
        else:
            raise RuntimeError("could not append to audit chain")

        doc = json.loads(data)
        try:
            self.meta.put("audit-head", {"seq": event.seq, "hash": event.hash, "ts": body["ts"]})
            self.index.put(f"{event.seq:012d}", {**doc, "request_id": request_id or "_system"})
        except Exception:  # noqa: BLE001 – the WORM object is the record; index can be rebuilt
            log.exception("audit index update failed for seq %s", event.seq)
        log.info(json.dumps({"audit": doc}))
        return event

    # ── reading ───────────────────────────────────────────────────────────
    def for_request(self, request_id: str) -> list[AuditEvent]:
        docs = sorted(self.index.find(request_id=request_id), key=lambda d: d["seq"])
        return [AuditEvent.model_validate({k: v for k, v in d.items() if k != "request_id"} | {"request_id": request_id})
                for d in docs]

    def search(self, before, term, field, start, end, category=""):
        matches = []
        before = min(before, self._head()[0] + 1)
        while before > 1:
            rows = self.index.audit_window(before, 100)
            before -= 100
            for row in rows:
                if row.get("request_id") == "_system":
                    row["request_id"] = None
                event = AuditEvent.model_validate(row)
                group = event.type.split(".")[0]
                group = {"decision": "request", "settings": "admin", "compartment": "admin", "compartments": "admin"}.get(group, group)
                if category and group != category:
                    continue
                ts = event.ts.timestamp()
                if (start is not None and ts < start) or (end is not None and ts > end):
                    continue
                doc = event.model_dump(mode="json")
                value = doc.get(field) if field else doc
                if term in json.dumps(value, ensure_ascii=False).casefold():
                    matches.append(doc)
                if len(matches) == 50:
                    cursor = row["seq"]
                    return {"items": matches, "next": cursor if cursor > 1 else None}
        return {"items": matches, "next": None}

    def recent(self, limit: int = 150) -> list[AuditEvent]:
        docs = sorted(self.index.scan(), key=lambda d: d["seq"], reverse=True)[:limit]
        return [AuditEvent.model_validate(d | {"request_id": None if d.get("request_id") == "_system" else d.get("request_id")})
                for d in docs]

    # ── integrity ─────────────────────────────────────────────────────────
    def _load(self, seq: int) -> AuditEvent | None:
        got = self.worm.get(_key(seq))
        return AuditEvent.model_validate_json(got[0]) if got else None

    def _valid(self, ev: AuditEvent) -> bool:
        body = ev.model_dump(mode="json", exclude={"prev_hash", "hash"})
        return self.digest(ev.prev_hash, body) == ev.hash

    def verify_events(self, seqs: list[int]) -> dict:
        """Check each event against the WORM copy and its predecessor link."""
        problems = []
        for s in seqs:
            ev = self._load(s)
            if ev is None:
                problems.append({"seq": s, "problem": "missing from WORM bucket"})
                continue
            if not self._valid(ev):
                problems.append({"seq": s, "problem": "content does not match its hash"})
            prev = self._load(s - 1) if s > 1 else None
            expected_prev = prev.hash if prev else GENESIS
            if s > 1 and prev is None:
                problems.append({"seq": s, "problem": "predecessor missing"})
            elif ev.prev_hash != expected_prev:
                problems.append({"seq": s, "problem": "chain link broken"})
        return {"ok": not problems, "checked": len(seqs), "problems": problems}

    def verify_request(self, request_id: str) -> dict:
        return self.verify_events([e.seq for e in self.for_request(request_id)])

    def verify_tail(self, count: int = 500) -> dict:
        head, head_hash = self._head()
        start = max(1, head - count + 1)
        result = self.verify_events(list(range(start, head + 1)))
        result.update({"from_seq": start, "to_seq": head, "head_hash": head_hash})
        return result
