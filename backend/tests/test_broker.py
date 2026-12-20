"""End-to-end tests of the broker in dev mode (local storage, simulated OCI)."""
from __future__ import annotations

import importlib
import json
import os
from datetime import timedelta

from pathlib import Path

import jwt
import pytest
from fastapi.testclient import TestClient


@pytest.fixture()
def env(tmp_path, monkeypatch):
    monkeypatch.setenv("CB_MODE", "dev")
    monkeypatch.setenv("CB_DATA_DIR", str(tmp_path))
    monkeypatch.setenv("CB_DUAL_APPROVAL_MIN_RISK", "critical")
    from app import config
    config.get_settings.cache_clear()
    import app.main as main
    main = importlib.reload(main)
    main.C.workflow.compartments.ensure_fresh()
    main.C.workflow.compartments.set_chain(main.C.workflow.compartments.source.T, ["bob@acme.dev"], False)
    return main


def login(main, who: str) -> TestClient:
    c = TestClient(main.app)
    assert c.post("/auth/dev-login", json={"user": who}).status_code == 200
    me = c.get("/api/me").json()
    c.headers["X-CSRF-Token"] = me["csrf"]
    return c


COMP = "ocid1.compartment.oc1..aaaaaaaaproddata000000000000000000000000"
BODY = {"regions": ["us-ashburn-1"], "compartment_id": COMP, "duration_hours": 2, "ticket": "INC-1",
        "justification": "Investigate failed export job in data lake",
        "permissions": [{"verb": "read", "resource": "object-family"}]}


def test_protected_broker_scope_and_ancestors(env, monkeypatch):
    service = env.C.workflow.compartments
    monkeypatch.setattr(service, "protected", frozenset({COMP}))
    scopes = service.scopes()
    assert scopes[COMP]["blocked"]
    assert scopes[service.source.T]["blocked"]
    assert not next(c for c in scopes.values() if c["name"] == "app-prod")["blocked"]
    assert login(env, "alice").post("/api/requests", json=BODY).status_code == 400


def test_reassigned_email_cannot_inherit_access(env, monkeypatch):
    alice, bob = login(env, "alice"), login(env, "bob")
    rid = alice.post("/api/requests", json=BODY).json()["id"]
    path = f"/api/requests/{rid}"
    monkeypatch.setitem(env.DEV_USERS["alice"], "sub", "different-identity")
    successor = login(env, "alice")
    assert successor.get("/api/requests").json() == []
    assert successor.get(path).status_code == 404
    assert successor.post(path + "/cancel").status_code == 404
    assert bob.post(path + "/decision", json={"decision": "approve", "comment": "Scope checked"}).status_code == 200
    assert successor.post(path + "/credentials").status_code == 404
    assert successor.post(path + "/revoke", json={}).status_code == 404
    assert alice.post(path + "/credentials").status_code == 200


def test_production_approval_separation(env, monkeypatch):
    alice, bob, carol = [login(env, name) for name in ("alice", "bob", "carol")]
    body = {**BODY, "duration_hours": 12, "permissions": [{"verb": "manage", "resource": "secret-family"}]}
    rid = alice.post("/api/requests", json=body).json()["id"]
    path = f"/api/requests/{rid}/decision"
    monkeypatch.setitem(env.DEV_USERS["carol"], "sub", env.DEV_USERS["bob"]["sub"])
    renamed = login(env, "carol")
    monkeypatch.setattr(env.C.workflow, "s", env.settings.model_copy(update={"mode": "oci"}))
    decision = {"decision": "approve", "comment": "Work scope verified"}
    assert carol.post(path, json=dict(decision, decision="override")).status_code == 403
    assert carol.post(path, json=decision).status_code == 403
    assert bob.post(path, json=decision).json()["status"] == "pending"
    assert renamed.post(path, json=decision).status_code == 400
    assert carol.post(path, json=decision).json()["status"] == "active"


def test_changed_identity_domain_invalidates_session(env, monkeypatch):
    client = login(env, "alice")
    monkeypatch.setattr(env.settings, "idcs_url", "https://different.example.org")
    assert client.get("/api/me").status_code == 401


def test_oidc_userinfo_subject_must_match(env, monkeypatch):
    from types import SimpleNamespace
    from app import auth

    client = auth.OidcClient(env.settings, "test")
    client._jwks = SimpleNamespace(get_signing_key_from_jwt=lambda _: SimpleNamespace(key="test"))
    monkeypatch.setattr(client, "meta", lambda: {"issuer": "issuer", "token_endpoint": "token",
                                                "userinfo_endpoint": "userinfo"})
    monkeypatch.setattr(auth.httpx, "post", lambda *a, **kw: SimpleNamespace(
        status_code=200, json=lambda: {"id_token": "test", "access_token": "test"}))
    monkeypatch.setattr(auth.jwt, "decode", lambda *a, **kw: {"sub": "one", "nonce": "n", "aud": "app"})
    monkeypatch.setattr(auth.httpx, "get", lambda *a, **kw: SimpleNamespace(
        status_code=200, json=lambda: {"sub": "two", "email": "someone@example.org"}))
    with pytest.raises(auth.AuthError, match="subject mismatch"):
        client.finish("test", "state", {"state": "state", "nonce": "n", "verifier": "v"})


def test_production_identity_requirements():
    from app.auth import AuthError, make_principal
    from app.config import Settings
    with pytest.raises(ValueError, match="Functions require"):
        Settings(mode="dev", runtime="function")
    settings = Settings(mode="dev").model_copy(update={"mode": "oci"})
    claims = {"sub": "stable-subject", "email": "person@example.org"}
    for invalid in (None, False, "true"):
        with pytest.raises(AuthError):
            make_principal(settings, dict(claims, email_verified=invalid), [])
    assert make_principal(settings, dict(claims, email_verified=True), []).sub == claims["sub"]


def test_happy_path_and_credentials(env):
    alice, bob = login(env, "alice"), login(env, "bob")
    r = alice.post("/api/requests", json=BODY)
    assert r.status_code == 201, r.text
    rid = r.json()["id"]
    assert r.json()["status"] == "pending"

    # approver sees it, approves
    assert any(x["id"] == rid for x in bob.get("/api/requests?scope=pending").json())
    r = bob.post(f"/api/requests/{rid}/decision", json={"decision": "approve", "comment": "Approved for this work"})
    assert r.status_code == 200, r.text
    req = r.json()
    assert req["status"] == "active"
    assert "secret_id" not in req["grant"]
    stmts = req["grant"]["statements"]
    assert all(f"request.principal.ext_request_id = '{rid}'" in s for s in stmts)
    deadline = req["grant"]["expires_at"][:19] + "Z"
    assert all(f"request.utc-timestamp before '{deadline}'" in s for s in stmts)
    assert all("ext_email = 'alice@acme.dev'" in s for s in stmts)

    # only the requester can retrieve
    assert bob.post(f"/api/requests/{rid}/credentials").status_code == 403
    c = alice.post(f"/api/requests/{rid}/credentials")
    assert c.status_code == 200, c.text
    assert c.headers["cache-control"] == "no-store"
    cred = c.json()
    assert cred["profile"].startswith("cb-") and rid.lower() not in cred["profile"]
    assert "security_token_file=" in cred["config"] and "key_file=" in cred["config"]
    assert "BEGIN PRIVATE KEY" in cred["private_key_pem"]
    claims = jwt.decode(cred["token"], options={"verify_signature": False})
    assert claims["var_ext_email"] == "alice@acme.dev" and claims["var_ext_request_id"] == rid
    assert "BEGIN PRIVATE KEY" in cred["bash"] and "Set-Content" in cred["powershell"]

    # Approver and requester notifications contain only signed-in portal links.
    mails = alice.get("/api/dev/mailbox").json()
    approval_notice = next(m for m in mails if m["kind"] == "ons:approvers")
    assert approval_notice["subject"] == "An OCI access request needs review"
    assert f"#/approvals/{rid}" in approval_notice["text"]
    requester_notices = [m for m in mails if m["kind"] == "email"]
    assert len(requester_notices) == 2
    assert all(f"#/requests/{rid}" in m["text"] for m in requester_notices)
    for message in mails:
        contents = " ".join((message["subject"], message["text"], message["html"] or ""))
        for private_value in (BODY["justification"], BODY["ticket"], "object-family",
                              "Alice Developer", "PRIVATE KEY", cred["token"]):
            assert private_value not in contents

    # audit chain verifies
    a = alice.get(f"/api/requests/{rid}/audit").json()
    assert a["verified"] is True
    types = [e["type"] for e in a["events"]]
    assert types[:3] == ["request.created", "request.approved", "grant.provisioned"]

    # revoke removes the grant
    r = alice.post(f"/api/requests/{rid}/revoke", json={"reason": ""})
    assert r.json()["status"] == "revoked"
    assert alice.post(f"/api/requests/{rid}/credentials").status_code == 400
    assert not list((Path(env.settings.data_dir) / "iam" / "dev-policies").glob("*.json"))
    # state machine history persisted on the request
    hist = [h["status"] for h in alice.get(f"/api/requests/{rid}").json()["history"]]
    assert hist == ["pending", "active", "revoked"]


def test_deny_requires_reason_and_notifies(env):
    alice, bob = login(env, "alice"), login(env, "bob")
    rid = alice.post("/api/requests", json=BODY).json()["id"]
    assert bob.post(f"/api/requests/{rid}/decision", json={"decision": "deny"}).status_code == 400
    r = bob.post(f"/api/requests/{rid}/decision", json={"decision": "deny", "comment": "Use the read-only role"})
    assert r.json()["status"] == "denied"
    mail = next(m for m in alice.get("/api/dev/mailbox").json() if m["kind"] == "email")
    assert f"#/requests/{rid}" in mail["text"]
    assert "Use the read-only role" not in mail["text"]
    assert alice.get(f"/api/requests/{rid}").json()["decision_comment"] == "Use the read-only role"


@pytest.mark.parametrize("claims", [{}, {"var_ext_email": "someone-else@acme.dev"}])
def test_credentials_reject_missing_or_mismatched_requester_email(env, monkeypatch, claims):
    requester, manager = login(env, "alice"), login(env, "bob")
    rid = requester.post("/api/requests", json=BODY).json()["id"]
    assert manager.post(f"/api/requests/{rid}/decision", json={"decision": "approve", "comment": "Verified work scope"}).status_code == 200
    credential_service = env.C.workflow.creds
    exchanger = credential_service.exchanger
    exchange = exchanger.exchange
    wrong_token = exchanger.fake_oci.sign({"sub": "test", **claims})
    monkeypatch.setattr(exchanger, "exchange", lambda *_: wrong_token)

    result = requester.post(f"/api/requests/{rid}/credentials")
    assert result.status_code == 502
    assert wrong_token not in result.text
    grant = env.C.workflow.repo.get(rid)[0].grant
    assert grant.retrievals == 0
    assert credential_service.secrets.read(grant.secret_id)["token"] is None

    monkeypatch.setattr(exchanger, "exchange", exchange)
    assert requester.post(f"/api/requests/{rid}/credentials").status_code == 200


def test_only_portal_routes_are_retained_at_sign_in(env):
    request_path = "/approvals/REQ-ABCDEFGHIJ"
    assert env._sign_in_destination(request_path) == request_path
    for unsafe in ("https://example.com", "//example.com", "/requests/../admin", request_path + "?next=bad"):
        assert env._sign_in_destination(unsafe) == "/new"


def test_sign_in_audit_failure_does_not_issue_session(env, monkeypatch):
    monkeypatch.setattr(env.settings, "mode", "oci")
    principal = env.make_principal(env.settings, dict(env.DEV_USERS["alice"], email_verified=True), [])

    class Identity:
        def finish(self, code, state, flow):
            return principal

    def fail_audit(*args, **kwargs):
        raise RuntimeError("audit write failed")

    monkeypatch.setattr(env.C, "oidc", Identity())
    monkeypatch.setattr(env.C.audit, "record", fail_audit)

    result = TestClient(env.app).get("/auth/callback?code=test&state=test", follow_redirects=False)
    assert result.status_code == 503
    assert "Sign-in is temporarily unavailable" in result.text
    assert "set-cookie" not in result.headers


def test_separation_of_duties(env):
    carol = login(env, "carol")   # approver herself
    rid = carol.post("/api/requests", json=BODY).json()["id"]
    r = carol.post(f"/api/requests/{rid}/decision", json={"decision": "approve", "comment": "Verified work scope"})
    assert r.status_code == 403
    assert "separation of duties" in r.json()["detail"]


def test_non_approver_cannot_decide_or_see_others(env):
    alice, bob = login(env, "alice"), login(env, "bob")
    rid = bob.post("/api/requests", json=BODY).json()["id"]
    assert alice.post(f"/api/requests/{rid}/decision", json={"decision": "approve", "comment": "Verified work scope"}).status_code == 403
    assert alice.get(f"/api/requests/{rid}").status_code == 404
    assert alice.get("/api/requests?scope=pending").status_code == 403


def test_csrf_required(env):
    alice = login(env, "alice")
    del alice.headers["X-CSRF-Token"]
    assert alice.post("/api/requests", json=BODY).status_code == 403


def test_unauthenticated(env):
    c = TestClient(env.app)
    assert c.get("/api/requests").status_code == 401
    assert c.get("/api/catalog").status_code == 401


def test_guardrails_block_escalation(env):
    alice = login(env, "alice")
    for verb, res in [("manage", "all-resources"), ("manage", "policies"), ("use", "groups"), ("manage", "groups")]:
        body = {**BODY, "permissions": [{"verb": verb, "resource": res}]}
        r = alice.post("/api/requests", json=body)
        assert r.status_code == 400, (verb, res, r.text)
    body = {**BODY, "permissions": [{"verb": "read", "resource": "made-up-thing"}]}
    assert alice.post("/api/requests", json=body).status_code == 400


def test_injection_rejected(env):
    alice = login(env, "alice")
    body = {**BODY, "permissions": [{"verb": "read", "resource": "buckets in tenancy"}]}
    assert alice.post("/api/requests", json=body).status_code == 422
    body = {**BODY, "compartment_id": "ocid1.compartment.oc1..x' or 1=1"}
    assert alice.post("/api/requests", json=body).status_code == 422
    body = {**BODY, "compartment_id": "ocid1.tenancy.oc1..aaaaaaaadevtenancy000000000000000000"}
    assert alice.post("/api/requests", json=body).status_code == 400   # tenancy scope disabled


def test_high_risk_needs_two_approvals(env, monkeypatch):
    monkeypatch.setitem(env.DEV_USERS["carol"], "groups", ["CredentialBroker-Admins"])
    alice, bob, carol = login(env, "alice"), login(env, "bob"), login(env, "carol")
    body = {**BODY, "duration_hours": 12, "permissions": [{"verb": "manage", "resource": "secret-family"}]}
    r = alice.post("/api/requests", json=body).json()
    assert r["risk"] == "critical" and r["required_approvals"] == 2
    rid = r["id"]
    assert bob.post(f"/api/requests/{rid}/decision", json={"decision": "approve", "comment": "Verified work scope"}).json()["status"] == "pending"
    assert bob.post(f"/api/requests/{rid}/decision", json={"decision": "approve", "comment": "Verified work scope"}).status_code == 400
    assert not bob.get("/api/requests?scope=pending").json()
    assert [r["id"] for r in bob.get("/api/requests?scope=approved").json()] == [rid]
    assert [r["id"] for r in carol.get("/api/requests?scope=pending").json()] == [rid]
    assert not carol.get("/api/requests?scope=approved").json()
    assert carol.post(f"/api/requests/{rid}/decision", json={"decision": "approve", "comment": "Verified work scope"}).json()["status"] == "active"
    next_id = alice.post("/api/requests", json=body).json()["id"]
    endpoint = f"/api/requests/{next_id}/decision"
    override = {"decision": "override", "comment": "Emergency access verified"}
    assert bob.post(endpoint, json=override).status_code == 403
    result = carol.post(endpoint, json=override).json()
    assert result["status"] == "active" and result["admin_override"] and len(result["approvals"]) == 1
    events = carol.get(f"/api/requests/{next_id}/audit").json()["events"]
    assert any(e["type"] == "request.approved" and e["details"]["admin_override"] for e in events)
    matches = carol.get("/api/audit/search", params={"field": "details", "q": "verified work scope"}).json()["items"]
    assert matches and all(e["request_id"] == rid for e in matches)
    assert not carol.get("/api/audit/search", params={"end": 0}).json()["items"]


def test_sweep_expires_grants_and_stale_requests(env, monkeypatch):
    alice, bob = login(env, "alice"), login(env, "bob")
    rid = alice.post("/api/requests", json=BODY).json()["id"]
    bob.post(f"/api/requests/{rid}/decision", json={"decision": "approve", "comment": "Verified work scope"})
    rid2 = alice.post("/api/requests", json=BODY).json()["id"]

    repo = env.C.workflow.repo
    req, etag = repo.get(rid)
    req.grant.expires_at -= timedelta(hours=3)
    repo.save(req, etag, req.status)
    req2, etag2 = repo.get(rid2)
    req2.approval_deadline -= timedelta(hours=48)
    repo.save(req2, etag2, req2.status)

    assert alice.get(f"/api/requests/{rid}").json()["status"] == "expired"
    assert alice.get("/api/stats").json()["active"] == 0
    assert alice.get("/api/dashboard").json()[0]["active_grants"] == 0
    assert login(env, "carol").get("/api/admin/grants").json() == []
    assert bob.get("/api/dashboard?personal=true").json() == []
    assert alice.get("/api/admin/settings").status_code == 403
    policies = env.C.workflow.policies
    policy_key = f"dev-policies/{req.grant.policy_name}.json"
    assert policies.b.get(policy_key)
    with monkeypatch.context() as patch:
        def unavailable(_):
            raise RuntimeError("IAM unavailable")
        patch.setattr(policies, "delete", unavailable)
        first = env.C.workflow.sweep()
        assert first["timed_out"] == 1
        assert repo.get(rid)[0].status.value == "active"
        assert policies.b.get(policy_key)
    out = env.C.workflow.sweep()
    assert (out["expired"], out["timed_out"], out["integrity_ok"]) == (1, 0, True)
    assert not policies.b.get(policy_key)
    assert repo.get(rid)[0].status.value == "expired"
    assert repo.get(rid2)[0].status.value == "expired"


def test_security_headers_and_jwks(env):
    c = TestClient(env.app)
    r = c.get("/")
    assert "frame-ancestors 'none'" in r.headers["content-security-policy"]
    assert r.headers["x-frame-options"] == "DENY"
    keys = c.get("/.well-known/jwks.json").json()["keys"]
    assert keys[0]["kty"] == "RSA" and keys[0]["alg"] == "RS256"


def test_audit_tamper_detected(env):
    alice = login(env, "alice")
    rid = alice.post("/api/requests", json=BODY).json()["id"]
    assert alice.get(f"/api/requests/{rid}/audit").json()["verified"] is True
    seq = env.C.audit.for_request(rid)[0].seq
    f = Path(env.settings.data_dir) / "worm" / "chain" / f"{seq:012d}.json"
    ev = json.loads(f.read_text())
    ev["actor"] = "mallory@evil"
    f.write_text(json.dumps(ev))
    assert alice.get(f"/api/requests/{rid}/audit").json()["verified"] is False
    carol = login(env, "carol")
    assert carol.get("/api/admin/audit/verify").json()["ok"] is False


def test_worm_chain_is_global_and_ordered(env):
    alice = login(env, "alice")
    for _ in range(3):
        alice.post("/api/requests", json=BODY)
    carol = login(env, "carol")
    v = carol.get("/api/admin/audit/verify").json()
    assert v["ok"] is True and v["to_seq"] >= 5 and v["from_seq"] == 1
    seqs = [e["seq"] for e in carol.get("/api/audit").json()]
    assert seqs == sorted(seqs, reverse=True) and len(set(seqs)) == len(seqs)


def test_templates_are_valid(env):
    cat = env.C.catalog
    from app.models import PermissionItem
    for t in cat.raw["templates"]:
        cat.validate([PermissionItem(**p) for p in t["permissions"]], 25)


def test_predefined_roles_preview_and_respect_limits(env):
    alice = login(env, "alice")
    roles = {role["id"]: role for role in alice.get("/api/catalog").json()["roles"]}
    assert {"security-admin", "network-admin", "storage-admin"} <= roles.keys()
    for role in roles.values():
        body = {**BODY, "permissions": role["permissions"]}
        preview = alice.post("/api/policy/preview", json=body)
        assert preview.status_code == 200
        assert len(preview.json()["statements"]) == len(role["permissions"])

    permissions = roles["network-investigator"]["permissions"]
    assert all(item["verb"] == "read" for item in permissions)
    carol = login(env, "carol")
    settings = carol.get("/api/admin/settings").json()["values"]
    settings["max_permissions_per_request"] = 1
    assert carol.put("/api/admin/settings", json=settings).status_code == 200
    assert alice.post("/api/policy/preview", json={**BODY, "permissions": permissions}).status_code == 400


def test_admin_settings_and_compartments(env):
    alice, carol = login(env, "alice"), login(env, "carol")
    assert alice.get("/api/admin/settings").status_code == 403
    vals = carol.get("/api/admin/settings").json()["values"]
    vals["max_duration_hours"] = 4
    assert carol.put("/api/admin/settings", json=vals).json()["max_duration_hours"] == 4
    r = alice.post("/api/requests", json={**BODY, "duration_hours": 8})
    assert r.status_code == 400 and "maximum duration is 4h" in r.text
    assert alice.get("/api/me").json()["limits"]["max_duration_hours"] == 4

    comps = carol.get("/api/admin/compartments").json()
    assert comps["last_sync"]["total"] >= 8
    tenancy = next(c for c in comps["items"] if c["is_tenancy"])
    assert tenancy["requestable"] is False
    r = carol.patch(f"/api/admin/compartments/{COMP}", json={"requestable": False})
    assert r.json()["requestable"] is False
    assert all(c["id"] != COMP for c in alice.get("/api/compartments").json())
    r = alice.post("/api/requests", json=BODY)
    assert r.status_code == 400 and "not available" in r.text
    assert carol.post("/api/admin/compartments/sync").json()["total"] >= 8
    types = [e["type"] for e in carol.get("/api/audit").json()]
    assert "settings.updated" in types and "compartment.updated" in types


def test_scoped_region_catalog(env, monkeypatch):
    alice = login(env, "alice")
    service = env.C.workflow.compartments
    monkeypatch.setattr(service, "source", object())
    assert alice.get("/api/regions").status_code == 400
    catalog = {"tenancy": env.settings.tenancy_ocid, "regions": {"us-ashburn-1": "IAD"}}
    service.meta.put("region-subscriptions", catalog)
    assert alice.get("/api/regions").json()["regions"] == ["us-ashburn-1"]
    service.meta.put("region-subscriptions", dict(catalog, tenancy="another"))
    assert alice.get("/api/regions").status_code == 400
    service.meta.put("region-subscriptions", dict(catalog, regions={"us-ashburn-1": "bad key"}))
    assert alice.get("/api/regions").status_code == 400


def test_required_region_validation(env):
    alice = login(env, "alice")
    for path in ("/api/policy/preview", "/api/requests"):
        assert alice.post(path, json={k:v for k,v in BODY.items() if k != "regions"}).status_code == 422
        for names in ([], ["us-ashburn-1"] * 2, ["unknown"], ["*"]):
            assert alice.post(path, json=dict(BODY, regions=names)).status_code in (400, 422)


@pytest.mark.parametrize("names,keys,default", [
    (["us-phoenix-1"], ["PHX"], "us-phoenix-1"),
    (["eu-frankfurt-1", "us-phoenix-1"], ["FRA", "PHX"], "eu-frankfurt-1"),
    (["us-phoenix-1", "us-ashburn-1", "eu-frankfurt-1"], ["PHX", "IAD", "FRA"], "us-ashburn-1"),
])
def test_regional_policy_and_credentials(env, names, keys, default):
    alice, bob = login(env, "alice"), login(env, "bob")
    choices = alice.get("/api/regions").json()
    assert choices["home"] == "us-ashburn-1" and set(names) <= set(choices["regions"])
    body = dict(BODY, regions=names)
    preview = alice.post("/api/policy/preview", json=body).json()
    body["preview_token"] = preview["preview_token"]
    assert alice.post("/api/requests", json=dict(body, regions=["us-ashburn-1"])).status_code == 400
    row = alice.post("/api/requests", json=body).json()
    assert row["regions"] == names
    path = "/api/requests/" + row["id"]
    decision = {"decision":"approve", "comment":"Regions verified"}
    result = bob.post(path + "/decision", json=decision).json()
    statements = result["grant"]["statements"]
    assert statements == preview["statements"] and len(statements) == 1
    statement = statements[0]
    assert "where all {request.utc-timestamp" in statement
    assert f"request.principal.ext_request_id = '{row['id']}'" in statement
    assert statement.count("request.region") == 1
    if len(keys) == 1:
        assert "request.region = 'PHX'" in statement
    else:
        assert statement.split("request.region in (")[1].removesuffix(")}").split(", ") == [
            f"'{key}'" for key in keys
        ]
    credentials = alice.post(path + "/credentials").json()
    for field in ("config", "bash", "powershell"):
        assert f"region={default}" in credentials[field]
    assert f"--region {default}" in credentials["usage"]


def test_region_selection_counts_permissions_only(env):
    alice, bob, admin = [login(env, name) for name in ("alice", "bob", "carol")]
    body = dict(BODY, regions=["us-ashburn-1", "us-phoenix-1"],
                permissions=BODY["permissions"] + [{"verb": "read", "resource": "vcns"}])
    req = alice.post("/api/requests", json=body).raise_for_status().json()
    grant = bob.post(f"/api/requests/{req['id']}/decision", json={
        "decision": "approve", "comment": "Both regions reviewed"}).raise_for_status().json()["grant"]
    assert len(grant["statements"]) == 2
    assert all("request.region in ('IAD', 'PHX')" in s for s in grant["statements"])
    assert admin.get("/api/admin/capacity").json()["statements"] == 2


def test_region_removed_before_approval(env, monkeypatch):
    alice, bob = login(env, "alice"), login(env, "bob")
    rid = alice.post("/api/requests", json=BODY).json()["id"]
    monkeypatch.setattr(env.C.workflow.compartments.source, "subscribed_regions", lambda: {"us-phoenix-1":"PHX"})
    url = "/api/requests/" + rid
    assert bob.post(url + "/decision", json={"decision":"approve","comment":"Scope reviewed"}).status_code == 400
    assert alice.get(url).json()["status"] == "pending"


def test_gateway_bridge(env):
    import asyncio
    from app.gateway import call_asgi
    status, headers, body = asyncio.run(call_asgi(
        env.app, "GET", "/broker/api/public-config?x=1", {"x-real-ip": "10.0.0.9"}, b"", "/broker"))
    assert status == 200 and json.loads(body)["mode"] == "dev"
    assert "content-security-policy" in {k.lower() for k in headers}


def test_gateway_streams_complete_frontend_files(env):
    import asyncio
    import re
    from app.gateway import call_asgi
    static = Path(__file__).resolve().parents[1] / 'app' / 'static'
    status, _, body = asyncio.run(call_asgi(env.app, 'GET', '/broker/', {}, b'', '/broker'))
    assert status == 200 and body == (static / 'index.html').read_bytes()
    asset = re.search(rb'src="\./(assets/[^\"]+\.js)"', body).group(1).decode()
    status, _, body = asyncio.run(call_asgi(env.app, 'GET', '/broker/' + asset, {}, b'', '/broker'))
    assert status == 200 and body == (static / asset).read_bytes()

def test_policy_preview_matches_approved_statement_and_bounds_rpst(env):
    from datetime import datetime
    requester, manager = login(env, "alice"), login(env, "bob")
    preview = requester.post("/api/policy/preview", json=BODY).json()
    body = {**BODY, "preview_token": preview["preview_token"]}
    assert requester.post("/api/requests", json={**body, "duration_hours": 1}).status_code == 400
    assert manager.post("/api/requests", json=body).status_code == 400
    req = requester.post("/api/requests", json=body).json()
    assert req["id"] in preview["statements"][0]
    assert requester.post("/api/requests", json=body).status_code == 400
    grant = manager.post(f"/api/requests/{req['id']}/decision", json={"decision": "approve", "comment": "Shorter access window", "duration_hours": 1}).json()["grant"]
    assert preview["statements"] == req["preview_statements"]
    before = preview["expires_at"][:19] + "Z"
    after = grant["expires_at"][:19] + "Z"
    assert after < before
    assert grant["statements"] == [s.replace(before, after) for s in preview["statements"]]
    cred = requester.post(f"/api/requests/{req['id']}/credentials").json()
    exp = jwt.decode(cred["token"], options={"verify_signature": False})["exp"]
    assert exp <= datetime.fromisoformat(grant["expires_at"]).timestamp()
    multi = {**BODY, "permissions": BODY["permissions"] + [{"verb": "use", "resource": "buckets"}]}
    plan = requester.post("/api/policy/preview", json=multi).json()
    assert len(plan["statements"]) == 2
    created = requester.post("/api/requests", json={**multi,"preview_token":plan["preview_token"]}).json()
    assert created["preview_statements"] == plan["statements"]
    decision = f"/api/requests/{created['id']}/decision"
    for action in ("approve", "deny"):
        assert manager.post(decision, json={"decision":action,"comment":"   "}).status_code == 400
    issued = manager.post(decision, json={"decision":"approve","comment":"Both statements needed"}).json()
    assert issued["grant"]["statements"] == plan["statements"]

def test_rpst_exchange_sends_minutes_and_rejects_overlong_issued_token(env, monkeypatch):
    from types import SimpleNamespace
    from app.credentials import OciTokenExchanger, utcnow
    import app.credentials as credentials

    def post(url, *, auth, data, timeout):
        assert data["rpst_exp"] == "47"
        return SimpleNamespace(status_code=200, json=lambda: {"token": "test-token"})

    monkeypatch.setattr(credentials.httpx, "post", post)
    settings = SimpleNamespace(idcs_url="https://example.invalid", exchange_client_id="test", rpst_res_type="broker")
    assert OciTokenExchanger(settings, "dummy").exchange("assertion", "public", 47) == "test-token"
    requester, manager = login(env, "alice"), login(env, "bob")
    rid = requester.post("/api/requests", json=BODY).json()["id"]
    manager.post(f"/api/requests/{rid}/decision", json={"decision": "approve", "comment": "Verified work scope"})
    exchanger = env.C.workflow.creds.exchanger
    token = exchanger.fake_oci.sign({"var_ext_email": "alice@acme.dev", "var_ext_request_id": rid,
                                     "exp": int((utcnow() + timedelta(days=1)).timestamp())})
    monkeypatch.setattr(exchanger, "exchange", lambda *_: token)
    assert requester.post(f"/api/requests/{rid}/credentials").status_code == 502
    assert env.C.workflow.repo.get(rid)[0].grant.retrievals == 0

def test_gateway_returns_complete_post_preview_and_submission(env):
    import asyncio
    from app.gateway import call_asgi

    browser = login(env, "alice")
    headers = {"content-type": "application/json", "x-csrf-token": browser.headers["X-CSRF-Token"],
               "cookie": "; ".join(f"{key}={value}" for key, value in browser.cookies.items())}

    def post(path, body):
        status, _, payload = asyncio.run(call_asgi(env.app, "POST", "/broker" + path, headers,
                                                   json.dumps(body).encode(), "/broker"))
        return status, json.loads(payload)

    status, preview = post("/api/policy/preview", BODY)
    assert status == 200 and preview["preview_token"]
    status, request = post("/api/requests", {**BODY, "preview_token": preview["preview_token"]})
    assert status == 201 and request["status"] == "pending"

def test_logout_clears_session_even_when_audit_unavailable(env, monkeypatch):
    browser = login(env, "alice")
    def unavailable(*args, **kwargs):
        raise RuntimeError("audit unavailable")
    monkeypatch.setattr(env.C.audit, "record", unavailable)
    response = browser.post("/auth/logout")
    assert response.status_code == 200 and response.json()["redirect"].endswith("/#/login")
    assert browser.get("/api/me").status_code == 401


def test_explicit_portal_signin_requests_fresh_authentication(env, monkeypatch):
    from urllib.parse import parse_qs, urlsplit
    from app.auth import OidcClient
    client = OidcClient(env.settings, "test")
    monkeypatch.setattr(client, "meta", lambda: {"authorization_endpoint": "https://example.invalid/authorize"})
    url, _ = client.start(reauthenticate=True)
    assert parse_qs(urlsplit(url).query)["prompt"] == ["login"]

def test_admin_review_endpoints_require_admin(env):
    for name, status in (("alice", 403), ("bob", 403), ("carol", 200)):
        browser = login(env, name)
        for path in ("/api/admin/requests", "/api/admin/audit"):
            assert browser.get(path).status_code == status


def test_shared_mailbox_sends_both_notices_to_same_topic(env, monkeypatch):
    from unittest.mock import Mock
    from app.notify import OciNotifier
    monkeypatch.setattr(env.settings, "requester_updates_to_approver_topic", True)
    monkeypatch.setattr(env.settings, "approver_topic_ocid", "test-topic")
    notifier = OciNotifier(env.settings, Mock(), None)
    notifier.to_approvers("Submitted", "Open portal")
    notifier.to_user("ignored@example.invalid", "Approved", "Open portal", "")
    assert [c.args[0] for c in notifier.ons.publish_message.call_args_list] == ["test-topic", "test-topic"]

def test_admin_policy_limits_placement_and_archival(env):
    import hashlib
    from concurrent.futures import ThreadPoolExecutor
    alice, manager, admin = (login(env, u) for u in ("alice", "bob", "carol"))
    settings = admin.get("/api/admin/settings").json()["values"]
    settings.update(max_open_requests_per_user=1, max_active_policies=1)
    assert admin.put("/api/admin/settings", json=settings).status_code == 200
    with ThreadPoolExecutor(max_workers=2) as pool:
        replies = list(pool.map(lambda _: alice.post("/api/requests", json=BODY), range(2)))
    assert sorted(r.status_code for r in replies) == [201, 400]
    rid = next(r.json()["id"] for r in replies if r.status_code == 201)
    other = admin.post("/api/requests", json=BODY).json()["id"]
    grant = manager.post(f"/api/requests/{rid}/decision", json={"decision":"approve", "comment":"Verified work scope"}).json()["grant"]
    repo = env.C.workflow.repo
    row = repo.t.get(rid)[0]
    payload = repo.archive.get(row["archive_object"])[0]
    assert hashlib.sha256(payload).hexdigest() in row["archive_object"]
    assert json.loads(payload)["grant"]["policy_id"] == grant["policy_id"]
    policy = env.C.workflow.policies.b.get(f"dev-policies/{grant['policy_name']}.json")[0]
    assert json.loads(policy)["compartment_id"] == BODY["compartment_id"]
    assert manager.post(f"/api/requests/{other}/decision", json={"decision":"approve", "comment":"Verified work scope"}).status_code == 400
    assert alice.post(f"/api/requests/{rid}/revoke",json={"reason":"Finished work"}).status_code == 200
    assert manager.post(f"/api/requests/{other}/decision", json={"decision":"approve", "comment":"Verified work scope"}).json()["status"] == "active"
    assert repo.archive.get(row["archive_object"])[0] == payload

def test_directory_notifications_route_by_identity_without_broadcast(env, monkeypatch):
    import hashlib
    from unittest.mock import Mock
    from app.notify import OciNotifier
    routes = {hashlib.sha256(identity.encode()).hexdigest(): topic
              for identity, topic in [("stable-id", "private-a"), ("b@example.org", "private-b")]}
    monkeypatch.setattr(env.settings, "requester_topics", routes)
    monkeypatch.setattr(env.settings, "requester_updates_to_approver_topic", True)
    monkeypatch.setattr(env.settings, "approver_topic_ocid", "managers")
    notifier = OciNotifier(env.settings, Mock(), None)
    notifier.to_user("old@example.invalid", "Update", "Open portal", "", "stable-id")
    notifier.to_user("B@example.org", "Update", "Open portal", "")
    notifier.to_approvers("Approval", "Open portal")
    with pytest.raises(ValueError, match="No notification route"):
        notifier.to_user("unknown@example.org", "Update", "Open portal", "")
    assert [c.args[0] for c in notifier.ons.publish_message.call_args_list] == ["private-a", "private-b", "managers"]

@pytest.mark.parametrize("limit", ["max_active_statements", "max_statements_per_compartment"])
def test_statement_limit_blocks_and_releases(env, limit):
    alice, admin = login(env, "alice"), login(env, "carol")
    assert alice.get("/api/admin/capacity").status_code == 403
    settings = admin.get("/api/admin/settings").json()["values"]
    settings[limit] = 1
    assert admin.put("/api/admin/settings", json=settings).status_code == 200
    ids = [alice.post("/api/requests", json=BODY).json()["id"] for _ in range(2)]
    def approve(rid):
        return admin.post(f"/api/requests/{rid}/decision", json={"decision": "approve", "comment": "Verified work scope"})
    assert approve(ids[0]).json()["status"] == "active"
    blocked = approve(ids[1])
    assert blocked.status_code == 400 and "Revoke" in blocked.text
    assert admin.get("/api/admin/capacity").json()["statements"] == 1
    assert admin.post(f"/api/requests/{ids[0]}/revoke", json={"reason": "Work completed"}).status_code == 200
    assert approve(ids[1]).json()["status"] == "active"


def test_request_id_binding_across_grants_and_requesters(env, monkeypatch):
    alice, bob, admin = (login(env, name) for name in ("alice", "bob", "carol"))
    grants = []
    for requester in (alice, alice, bob):
        preview = requester.post("/api/policy/preview", json=BODY).json()
        rid = requester.post("/api/requests", json={**BODY, "preview_token": preview["preview_token"]}).json()["id"]
        approved = admin.post(f"/api/requests/{rid}/decision", json={"decision": "approve", "comment": "Verified work scope"}).json()
        statements = approved["grant"]["statements"]
        assert statements == preview["statements"]
        assert all(f"request.principal.ext_request_id = '{rid}'" in statement for statement in statements)
        grants.append(rid)
    assert len(set(grants)) == 3
    first = alice.post(f"/api/requests/{grants[0]}/credentials").json()
    assert first["claims"]["var_ext_request_id"] == grants[0]
    exchanger = env.C.workflow.creds.exchanger
    with monkeypatch.context() as patch:
        patch.setattr(exchanger, "exchange", lambda *_: first["token"])
        for requester, rid in zip((alice, bob), grants[1:]):
            result = requester.post(f"/api/requests/{rid}/credentials")
            assert result.status_code == 502
            assert "token" not in result.json()
    for requester, rid in zip((alice, bob), grants[1:]):
        issued = requester.post(f"/api/requests/{rid}/credentials").json()
        assert issued["claims"]["var_ext_request_id"] == rid


def test_extension_replaces_policy_and_reuses_profile_at_capacity(env):
    user, admin = login(env, "alice"), login(env, "carol")
    limits = admin.get("/api/admin/settings").json()["values"]
    for field in ("max_active_statements_per_user", "max_statements_per_compartment", "max_open_requests_per_user"):
        limits[field] = 1
    assert admin.put("/api/admin/settings", json=limits).status_code == 200
    rid = user.post("/api/requests", json=BODY).json()["id"]
    def approve(request_id):
        return admin.post(f"/api/requests/{request_id}/decision", json={"decision": "approve", "comment": "Verified work scope"}).json()
    old = approve(rid)
    old_cred = user.post(f"/api/requests/{rid}/credentials").json()
    assert "End an active grant" in user.post("/api/requests", json=BODY).text
    reason = {"additional_hours": 1, "justification": "Finish validating the storage migration"}
    assert admin.post(f"/api/requests/{rid}/extensions", json=reason).status_code == 404
    extension = user.post(f"/api/requests/{rid}/extensions", json=reason).json()
    assert extension["regions"] == BODY["regions"]
    assert extension["extension_of"] == rid and extension["status"] == "pending"
    assert user.post(f"/api/requests/{rid}/extensions", json=reason).status_code == 400
    assert user.post(f"/api/requests/{extension['id']}/credentials").status_code == 400
    new = approve(extension["id"])
    assert new["status"] == "active" and new["grant"]["expires_at"] > old["grant"]["expires_at"]
    assert user.get(f"/api/requests/{rid}").json()["status"] == "revoked"
    assert env.C.workflow.policies.b.get(f"dev-policies/{old['grant']['policy_name']}.json") is None
    assert user.post(f"/api/requests/{rid}/credentials").status_code == 400
    new_cred = user.post(f"/api/requests/{new['id']}/credentials").json()
    assert new_cred["profile"] == old_cred["profile"]
    assert new_cred["claims"]["var_ext_request_id"] != old_cred["claims"]["var_ext_request_id"]
    assert new_cred["fingerprint"] != old_cred["fingerprint"]
    stats = admin.get("/api/stats").json()
    assert stats["administrative"]["approved"] == 2 and stats["personal"]["total"] == 0
    assert stats["administrative"]["active"] == stats["administrative"]["revoked"] == 1


def test_root_and_compartment_quotas_are_independent(env):
    alice, admin = login(env, "alice"), login(env, "carol")
    settings = admin.get("/api/admin/settings").json()["values"]
    for key in ("max_statements_at_root", "max_statements_per_compartment", "max_active_statements_per_user"):
        for invalid in (0, 101):
            assert admin.put("/api/admin/settings", json={**settings, key: invalid}).status_code == 422
    settings.update(max_statements_at_root=1, max_statements_per_compartment=2,
                    allow_tenancy_scope=True, dual_approval_min_risk="never")
    assert admin.put("/api/admin/settings", json=settings).status_code == 200
    root = next(c["id"] for c in admin.get("/api/admin/compartments").json()["items"] if c["is_tenancy"])
    assert admin.patch(f"/api/admin/compartments/{root}", json={"requestable": True}).status_code == 200
    def grant(scope):
        rid = alice.post("/api/requests", json={**BODY, "compartment_id": scope}).json()["id"]
        return admin.post(f"/api/requests/{rid}/decision", json={"decision": "approve", "comment": "Verified work scope"})
    assert grant(root).json()["status"] == "active"
    assert grant(root).status_code == 400
    assert grant(COMP).json()["status"] == "active"
    assert grant(COMP).json()["status"] == "active"

def test_manager_chain_assignments_and_restrictions(env):
    user, manager, admin = (login(env, u) for u in ("alice", "bob", "carol"))
    scopes = admin.get("/api/admin/compartments").json()["items"]
    ids = {c["name"]: c["id"] for c in scopes}
    def patch(name, **rules):
        return admin.patch(f"/api/admin/compartments/{ids[name]}/chain", json=rules)
    def submit(cid):
        return user.post("/api/requests", json={**BODY, "compartment_id": cid})
    def queued():
        return {r["id"] for r in manager.get("/api/requests?scope=pending").json()}

    assert patch("acme", managers=[]).status_code == 200
    rid = submit(COMP).json()["id"]
    assert rid not in queued()
    decision = {"decision": "approve", "comment": "Reviewed scope"}
    assert manager.post(f"/api/requests/{rid}/decision", json=decision).status_code == 403
    assert manager.patch(f"/api/admin/compartments/{COMP}/chain", json={"managers": ["bob@acme.dev"]}).status_code == 403
    for name in ("prod", "sandbox"):
        assert patch(name, managers=["BOB@acme.dev"]).status_code == 200
    sandbox = submit(ids["sandbox"]).json()["id"]
    assert {rid, sandbox} <= queued()
    assert patch("prod", restricted=True).status_code == 200
    admin.post("/api/admin/compartments/sync").raise_for_status()
    assert rid not in queued() and sandbox in queued()
    assert submit(COMP).status_code == 400
    assert admin.post(f"/api/requests/{rid}/decision", json=decision).status_code == 403
    available = {c["id"] for c in user.get("/api/compartments").json()}
    assert COMP not in available and ids["sandbox"] in available
    assert patch("prod", restricted=False).status_code == 200
    assert rid in queued()
    assert manager.post(f"/api/requests/{rid}/decision", json=decision).json()["status"] == "active"
