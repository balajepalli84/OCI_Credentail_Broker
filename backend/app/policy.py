"""Builds OCI IAM policy statements for a grant.

Each statement is bound to:
  * the federated principal type produced by the JWT -> RPST exchange,
  * the ``ext_request_id`` claim the broker put into that JWT (so the grant
    only works with the credential minted for *this* request),
  * the requester email and configured identity domain.
"""
from __future__ import annotations

import re

from .models import EMAIL_RE, OCID_RE, REQUEST_ID_RE, PermissionItem

_SAFE_RESOURCE = re.compile(r"^[a-z0-9][a-z0-9-]{1,63}$")
_SAFE_PTYPE = re.compile(r"^[a-z0-9_-]{1,64}$")
_DOMAIN_OCID = re.compile(r"^ocid1\.domain\.[a-z0-9-]+\.[a-z0-9-]*\.[a-z0-9]{20,}$")


def policy_name(request_id: str) -> str:
    return f"cred-broker-{request_id.lower()}"


def build_statements(
    *,
    request_id: str,
    email: str,
    items: list[PermissionItem],
    compartment_id: str,
    tenancy_id: str,
    principal_type: str,
    principal_domain_id: str = "",
) -> list[str]:
    if not REQUEST_ID_RE.fullmatch(request_id):
        raise ValueError("bad request id")
    if not EMAIL_RE.fullmatch(email) or "'" in email:
        raise ValueError("bad email")
    if not OCID_RE.fullmatch(compartment_id):
        raise ValueError("bad compartment id")
    if not _SAFE_PTYPE.fullmatch(principal_type):
        raise ValueError("bad principal type")
    if principal_domain_id and not _DOMAIN_OCID.fullmatch(principal_domain_id):
        raise ValueError("bad principal domain id")

    scope = "tenancy" if compartment_id == tenancy_id else f"compartment id {compartment_id}"
    conditions = [
        f"request.principal.type = '{principal_type}'",
        f"request.principal.ext_request_id = '{request_id}'",
        f"request.principal.ext_email = '{email.lower()}'",
    ]
    if principal_domain_id:
        conditions.append(f"request.principal.domain.id = '{principal_domain_id}'")
    condition = "where all {" + ", ".join(conditions) + "}"
    out = []
    for item in items:
        if not _SAFE_RESOURCE.fullmatch(item.resource):
            raise ValueError("bad resource")
        out.append(f"Allow any-user to {item.verb.value} {item.resource} in {scope} {condition}")
    return out
