"""Persistence.

* **OCI NoSQL Database** holds all live state (requests and their state
  history, compartments, settings, audit index).  Every update is a
  conditional write on the row version (``if_match``), so two approvers
  clicking at the same moment can never both win.
* **Object Storage WORM bucket** (retention rule, locked) holds the
  hash-chained transaction log – see :mod:`app.audit`.

``LocalDocTable`` / ``LocalBlobStore`` mirror the same semantics on disk for
dev mode and tests.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import threading
from abc import ABC, abstractmethod
from pathlib import Path

from .models import AccessRequest, Status


class ConflictError(Exception):
    """The row/object changed since it was read, or already exists."""


# ── Object storage (WORM log) ────────────────────────────────────────────────

class BlobStore(ABC):
    @abstractmethod
    def get(self, key: str) -> tuple[bytes, str] | None: ...

    @abstractmethod
    def put(self, key: str, data: bytes, *, if_match: str | None = None, if_none_match: bool = False) -> str: ...

    @abstractmethod
    def delete(self, key: str) -> None: ...

    @abstractmethod
    def list(self, prefix: str) -> list[str]: ...


class LocalBlobStore(BlobStore):
    def __init__(self, root: str | Path):
        self.root = Path(root)
        self.root.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()

    def _path(self, key: str) -> Path:
        parts = key.split("/")
        if not key or key.startswith("/") or "\\" in key or any(p in ("", ".", "..") for p in parts):
            raise ValueError("bad key")
        return self.root / key

    def get(self, key):
        p = self._path(key)
        if not p.exists():
            return None
        data = p.read_bytes()
        return data, hashlib.sha256(data).hexdigest()

    def put(self, key, data, *, if_match=None, if_none_match=False):
        p = self._path(key)
        with self._lock:
            exists = p.exists()
            if if_none_match and exists:
                raise ConflictError(key)
            if if_match is not None and (not exists or hashlib.sha256(p.read_bytes()).hexdigest() != if_match):
                raise ConflictError(key)
            p.parent.mkdir(parents=True, exist_ok=True)
            tmp = p.with_suffix(p.suffix + ".tmp")
            tmp.write_bytes(data)
            os.replace(tmp, p)
        return hashlib.sha256(data).hexdigest()

    def delete(self, key):
        p = self._path(key)
        with self._lock:
            if p.exists():
                p.unlink()

    def list(self, prefix):
        out = []
        for p in self.root.rglob("*"):
            if p.is_file() and not p.name.endswith(".tmp"):
                k = p.relative_to(self.root).as_posix()
                if k.startswith(prefix):
                    out.append(k)
        return sorted(out)


class OciBlobStore(BlobStore):
    def __init__(self, os_client, namespace: str, bucket: str):
        self.c = os_client
        self.ns = namespace
        self.bucket = bucket

    def get(self, key):
        import oci

        try:
            resp = self.c.get_object(self.ns, self.bucket, key)
        except oci.exceptions.ServiceError as e:
            if e.status == 404:
                return None
            raise
        return resp.data.content, resp.headers.get("etag")

    def put(self, key, data, *, if_match=None, if_none_match=False):
        import oci

        kwargs = {"content_type": "application/json"}
        if if_match:
            kwargs["if_match"] = if_match
        if if_none_match:
            kwargs["if_none_match"] = "*"
        try:
            resp = self.c.put_object(self.ns, self.bucket, key, data, **kwargs)
        except oci.exceptions.ServiceError as e:
            if e.status in (409, 412):
                raise ConflictError(key) from e
            raise
        return resp.headers.get("etag")

    def delete(self, key):
        import oci

        try:
            self.c.delete_object(self.ns, self.bucket, key)
        except oci.exceptions.ServiceError as e:
            if e.status != 404:
                raise

    def list(self, prefix):
        import oci

        resp = oci.pagination.list_call_get_all_results(
            self.c.list_objects, self.ns, self.bucket, prefix=prefix, fields="name")
        return sorted(o.name for o in resp.data.objects)


# ── Document tables (NoSQL) ──────────────────────────────────────────────────

class DocTable(ABC):
    """A table of JSON documents keyed by ``id`` with a few indexed columns."""

    def __init__(self, name: str, columns: tuple[str, ...] = ()):
        self.name = name
        self.columns = columns

    @abstractmethod
    def get(self, key: str) -> tuple[dict, str] | None: ...

    @abstractmethod
    def put(self, key: str, doc: dict, *, if_version: str | None = None, if_absent: bool = False) -> str: ...

    @abstractmethod
    def delete(self, key: str) -> None: ...

    @abstractmethod
    def find(self, **eq: str) -> list[dict]: ...

    @abstractmethod
    def scan(self) -> list[dict]: ...


class LocalDocTable(DocTable):
    def __init__(self, blobs: LocalBlobStore, name: str, columns: tuple[str, ...] = ()):
        super().__init__(name, columns)
        self.b = blobs

    def _k(self, key: str) -> str:
        return f"tables/{self.name}/{hashlib.sha256(key.encode()).hexdigest()[:40]}.json"

    def get(self, key):
        got = self.b.get(self._k(key))
        return (json.loads(got[0]), got[1]) if got else None

    def put(self, key, doc, *, if_version=None, if_absent=False):
        return self.b.put(self._k(key), json.dumps(doc, default=str).encode(),
                          if_match=if_version, if_none_match=if_absent)

    def delete(self, key):
        self.b.delete(self._k(key))

    def scan(self):
        out = []
        for k in self.b.list(f"tables/{self.name}/"):
            got = self.b.get(k)
            if got:
                out.append(json.loads(got[0]))
        return out

    def find(self, **eq):
        return [d for d in self.scan() if all(str(d.get(c)) == str(v) for c, v in eq.items())]


    def audit_window(self, before, limit):
        rows = (d for d in self.scan() if before - limit <= d["seq"] < before)
        return sorted(rows, key=lambda d: d["seq"], reverse=True)[:limit]


class NoSqlDocTable(DocTable):
    """Row shape: ``id STRING PRIMARY KEY, <indexed columns> STRING, doc JSON``."""

    def __init__(self, client, compartment_id: str, name: str, columns: tuple[str, ...] = ()):
        super().__init__(name, columns)
        self.c = client
        self.comp = compartment_id

    @staticmethod
    def _row_key(key: str) -> str:
        # OCI compartment OCIDs exceed the NoSQL primary-key limit. Preserve
        # existing short application keys and keep the full OCID in the document.
        if key.startswith("ocid1.") and len(key.encode("utf-8")) > 64:
            digest = hashlib.sha256(key.encode("utf-8")).digest()
            return "~" + base64.urlsafe_b64encode(digest).decode("ascii").rstrip("=")
        return key

    def get(self, key):
        import oci

        try:
            resp = self.c.get_row(self.name, key=[f"id:{self._row_key(key)}"], compartment_id=self.comp, consistency="ABSOLUTE")
        except oci.exceptions.ServiceError as e:
            if e.status == 404:
                return None
            raise
        if not resp.data or not resp.data.value:
            return None
        return resp.data.value["doc"], resp.headers.get("etag")

    def put(self, key, doc, *, if_version=None, if_absent=False):
        import oci

        row = {"id": self._row_key(key), "doc": json.loads(json.dumps(doc, default=str))}
        for c in self.columns:
            row[c] = None if doc.get(c) is None else str(doc.get(c))
        option = "IF_ABSENT" if if_absent else ("IF_PRESENT" if if_version else None)
        details = oci.nosql.models.UpdateRowDetails(compartment_id=self.comp, value=row, option=option)
        kwargs = {"if_match": if_version} if if_version else {}
        try:
            resp = self.c.update_row(self.name, details, **kwargs)
        except oci.exceptions.ServiceError as e:
            if e.status in (409, 412):
                raise ConflictError(key) from e
            raise
        if resp.data is None or resp.data.version is None:      # condition not met
            raise ConflictError(key)
        return resp.data.version

    def delete(self, key):
        import oci

        try:
            self.c.delete_row(self.name, key=[f"id:{self._row_key(key)}"], compartment_id=self.comp)
        except oci.exceptions.ServiceError as e:
            if e.status != 404:
                raise

    def audit_window(self, before, limit):
        # The OCI REST query API accepts range predicates but rejects distributed ORDER BY.
        rows = self._query(
            f"DECLARE $lo STRING; $hi STRING; SELECT t.doc FROM {self.name} t "
            "WHERE t.id >= $lo AND t.id < $hi",
            {"$lo": f"{max(1, before - limit):012d}", "$hi": f"{before:012d}"})
        return sorted(rows, key=lambda row: row["seq"], reverse=True)

    def _query(self, statement: str, variables: dict | None = None) -> list[dict]:
        import oci

        out, page = [], None
        while True:
            details = oci.nosql.models.QueryDetails(compartment_id=self.comp, statement=statement,
                                                    variables=variables or None, consistency="ABSOLUTE")
            resp = self.c.query(details, page=page, retry_strategy=oci.retry.DEFAULT_RETRY_STRATEGY)
            out += [i["doc"] for i in (resp.data.items or [])]
            page = resp.headers.get("opc-next-page")
            if not page:
                return out

    def find(self, **eq):
        for c in eq:
            if c not in self.columns:
                raise ValueError(f"{c} is not an indexed column of {self.name}")
        decl = " ".join(f"DECLARE ${c} STRING;" for c in eq)
        where = " AND ".join(f"t.{c} = ${c}" for c in eq)
        return self._query(f"{decl} SELECT t.doc FROM {self.name} t WHERE {where}", {f"${c}": str(v) for c, v in eq.items()})

    def scan(self):
        return self._query(f"SELECT t.doc FROM {self.name} t")


# ── Request repository ───────────────────────────────────────────────────────

REQUEST_COLUMNS = ("requester_email", "status", "created_at")


class RequestRepository:
    def __init__(self, table: DocTable, archive: BlobStore):
        self.t = table
        self.archive = archive

    def _doc(self, req: AccessRequest) -> dict:
        doc = json.loads(req.model_dump_json())
        payload = dumps(doc)
        digest = hashlib.sha256(payload).hexdigest()
        key = f"requests/{req.id}/{digest}.json"
        # Write the immutable candidate first. The conditional NoSQL write below
        # selects the committed snapshot, even if competing updates race.
        try:
            self.archive.put(key, payload, if_none_match=True)
        except ConflictError:
            copy = self.archive.get(key)
            if not copy or copy[0] != payload:
                raise
        return {**doc, "archive_object": key}

    def archive_existing(self) -> None:
        for doc in self.t.scan():
            if doc.get("archive_object"):
                continue
            current = self.t.get(doc["id"])
            if current and not current[0].get("archive_object"):
                request = AccessRequest.model_validate(current[0])
                try:
                    self.save(request, current[1])
                except ConflictError:
                    # A concurrent lifecycle write archives its own version.
                    if not self.t.get(request.id)[0].get("archive_object"):
                        raise

    def create(self, req: AccessRequest) -> str:
        return self.t.put(req.id, self._doc(req), if_absent=True)

    def get(self, rid: str) -> tuple[AccessRequest, str] | None:
        got = self.t.get(rid)
        return (AccessRequest.model_validate(got[0]), got[1]) if got else None

    def save(self, req: AccessRequest, version: str, previous_status: Status | None = None) -> str:
        return self.t.put(req.id, self._doc(req), if_version=version)

    @staticmethod
    def _sorted(docs) -> list[AccessRequest]:
        return sorted((AccessRequest.model_validate(d) for d in docs), key=lambda r: r.created_at, reverse=True)

    def by_user(self, email: str) -> list[AccessRequest]:
        return self._sorted(self.t.find(requester_email=email.lower()))

    def by_status(self, status: Status) -> list[AccessRequest]:
        return self._sorted(self.t.find(status=status.value))

    def all_requests(self):
        return (AccessRequest.model_validate(d) for d in self.t.scan())

    def recent(self, limit: int = 300) -> list[AccessRequest]:
        return self._sorted(self.t.scan())[:limit]


def dumps(obj) -> bytes:
    return json.dumps(obj, separators=(",", ":"), sort_keys=True, default=str).encode()
