"""Domain model and request state machine."""
from __future__ import annotations

import re
import secrets
from datetime import datetime, timezone
from enum import Enum

from pydantic import BaseModel, Field, field_validator

OCID_RE = re.compile(r"^ocid1\.(tenancy|compartment)\.[a-z0-9-]+\.[a-z0-9-]*\.[a-z0-9]{20,}$")
REQUEST_ID_RE = re.compile(r"^REQ-[A-Z2-7]{10}$")
EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,190}\.[A-Za-z]{2,24}$")
_B32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"


def utcnow() -> datetime:
    return datetime.now(timezone.utc).replace(microsecond=0)


def new_request_id() -> str:
    return "REQ-" + "".join(secrets.choice(_B32) for _ in range(10))


class Verb(str, Enum):
    inspect = "inspect"
    read = "read"
    use = "use"
    manage = "manage"


class Status(str, Enum):
    pending = "pending"          # waiting for approver(s)
    active = "active"            # approved, policy in place, credentials retrievable
    denied = "denied"
    cancelled = "cancelled"      # withdrawn by requester
    expired = "expired"          # grant window elapsed, or approval timed out
    revoked = "revoked"          # ended early by requester/approver/admin
    failed = "failed"            # provisioning error (nothing granted)


TERMINAL = {Status.denied, Status.cancelled, Status.expired, Status.revoked, Status.failed}

ALLOWED_TRANSITIONS: dict[Status, set[Status]] = {
    Status.pending: {Status.pending, Status.active, Status.denied, Status.cancelled, Status.expired, Status.failed},
    Status.active: {Status.active, Status.expired, Status.revoked, Status.failed},
}


class Risk(str, Enum):
    low = "low"
    medium = "medium"
    high = "high"
    critical = "critical"


RISK_ORDER = [Risk.low, Risk.medium, Risk.high, Risk.critical]


class Principal(BaseModel):
    """The signed-in user, as carried in the encrypted session cookie."""

    sub: str
    email: str
    name: str
    user_ocid: str | None = None
    groups: list[str] = Field(default_factory=list)
    is_approver: bool = False
    is_admin: bool = False


class PermissionItem(BaseModel):
    verb: Verb
    resource: str = Field(min_length=2, max_length=64)   # family or resource-type, validated against catalog

    @field_validator("resource")
    @classmethod
    def _shape(cls, v: str) -> str:
        if not re.fullmatch(r"[a-z0-9][a-z0-9-]{1,63}", v):
            raise ValueError("invalid resource name")
        return v


class NewRequest(BaseModel):
    regions: list[str] = Field(min_length=1, max_length=100)

    @field_validator("regions")
    @classmethod
    def distinct_regions(cls, values):
        if len(values) != len(set(values)):
            raise ValueError("Select each region only once")
        return values

    compartment_id: str
    permissions: list[PermissionItem] = Field(min_length=1, max_length=25)
    preview_token: str | None = Field(default=None, max_length=65536)
    duration_hours: int = Field(ge=1, le=12)
    justification: str = Field(min_length=15, max_length=1000)
    ticket: str | None = Field(default=None, max_length=64)

    @field_validator("compartment_id")
    @classmethod
    def _ocid(cls, v: str) -> str:
        if not OCID_RE.fullmatch(v):
            raise ValueError("compartment_id must be a compartment or tenancy OCID")
        return v

    @field_validator("ticket")
    @classmethod
    def _ticket(cls, v: str | None) -> str | None:
        if v is None or v.strip() == "":
            return None
        if not re.fullmatch(r"[A-Za-z0-9#_./:-]{1,64}", v.strip()):
            raise ValueError("ticket may contain letters, digits and # _ . / : - only")
        return v.strip()

    @field_validator("justification")
    @classmethod
    def _just(cls, v: str) -> str:
        return v.strip()


class ExtensionRequest(BaseModel):
    additional_hours: int = Field(ge=1, le=12)
    justification: str = Field(min_length=15, max_length=1000)

    @field_validator("justification", mode="before")
    @classmethod
    def trim_reason(cls, value):
        return value.strip() if isinstance(value, str) else value


class Decision(BaseModel):
    decision: str = Field(pattern="^(approve|override|deny)$")
    comment: str = Field(default="", max_length=1000)
    duration_hours: int | None = Field(default=None, ge=1, le=12)   # approver may shorten

    @field_validator("comment")
    @classmethod
    def _c(cls, v: str) -> str:
        return v.strip()


class Approval(BaseModel):
    subject: str | None = None  # Older records carry only the email.
    by: str
    name: str
    at: datetime
    comment: str = ""


class Grant(BaseModel):
    policy_id: str | None = None
    policy_name: str
    statements: list[str]
    starts_at: datetime
    expires_at: datetime
    secret_id: str | None = None
    key_fingerprint: str | None = None
    token_expires_at: datetime | None = None
    retrievals: int = 0
    last_retrieved_at: datetime | None = None


class StateChange(BaseModel):
    """One entry of the request's persisted state machine history."""

    status: Status
    at: datetime
    by: str
    note: str = ""


class AccessRequest(BaseModel):
    extension_of: str | None = None
    previous_expiry: datetime | None = None
    id: str
    region_keys: list[str] = Field(default_factory=list)
    regions: list[str] = Field(default_factory=list)  # Older records predate region selection.
    requester_sub: str
    requester_email: str
    requester_name: str
    requester_ocid: str | None = None
    compartment_id: str
    compartment_name: str
    compartment_path: str
    permissions: list[PermissionItem]
    duration_hours: int
    justification: str
    ticket: str | None = None
    risk: Risk
    risk_reasons: list[str] = Field(default_factory=list)
    admin_override: bool = False
    required_approvals: int = 1
    approvals: list[Approval] = Field(default_factory=list)
    status: Status = Status.pending
    created_at: datetime
    updated_at: datetime
    approval_deadline: datetime
    decided_by: str | None = None
    decided_at: datetime | None = None
    decision_comment: str | None = None
    ended_by: str | None = None
    ended_reason: str | None = None
    grant: Grant | None = None
    policy_expires_at: datetime | None = None
    preview_statements: list[str] = Field(default_factory=list)
    history: list[StateChange] = Field(default_factory=list)

    def display_status(self):
        if self.status == Status.active and self.grant and self.grant.expires_at <= utcnow():
            return Status.expired
        return self.status

    def transition(self, new: Status, by: str = "system", note: str = "") -> None:
        if new not in ALLOWED_TRANSITIONS.get(self.status, set()):
            raise ValueError(f"illegal transition {self.status.value} -> {new.value}")
        self.status = new
        self.updated_at = utcnow()
        self.history.append(StateChange(status=new, at=self.updated_at, by=by, note=note))


class AuditEvent(BaseModel):
    seq: int
    id: str
    ts: datetime
    type: str
    actor: str
    request_id: str | None = None
    details: dict = Field(default_factory=dict)
    ip: str | None = None
    user_agent: str | None = None
    prev_hash: str
    hash: str
