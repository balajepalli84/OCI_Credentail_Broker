"""Sign-in with the OCI IAM Identity Domain (Default domain) using OIDC.

Authorization Code flow with PKCE (S256), ``state`` and ``nonce``; the
ID token is verified against the domain's JWKS (signature, issuer, audience,
expiry, nonce).  Approver status comes from group membership (``groups``
claim, falling back to the userinfo endpoint).
"""
from __future__ import annotations

import base64
import hashlib
import secrets
import time
from urllib.parse import urlencode

import httpx
import jwt
from jwt import PyJWKClient

from .config import Settings
from .models import EMAIL_RE, Principal


class AuthError(Exception):
    pass


def _pkce() -> tuple[str, str]:
    verifier = secrets.token_urlsafe(64)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    return verifier, challenge


def group_names(raw) -> list[str]:
    out = []
    for g in raw or []:
        if isinstance(g, str):
            out.append(g)
        elif isinstance(g, dict):
            out.append(g.get("name") or g.get("display") or g.get("value") or "")
    return [g for g in out if g]


def make_principal(settings: Settings, claims: dict, groups: list[str]) -> Principal:
    email = (claims.get("email") or claims.get("sub") or "").strip().lower()
    if not EMAIL_RE.fullmatch(email):
        raise AuthError("your account has no valid e-mail address")
    if settings.allowed_email_domains and email.split("@")[1] not in settings.allowed_email_domains:
        raise AuthError("e-mail domain not allowed")
    name = claims.get("name") or claims.get("user_displayname") or email
    return Principal(
        sub=claims.get("sub", email), email=email, name=name[:120],
        user_ocid=claims.get("user_ocid"), groups=groups,
        is_approver=settings.approver_group in groups,
        is_admin=settings.admin_group in groups,
    )


class OidcClient:
    def __init__(self, settings: Settings, client_secret: str):
        self.s = settings
        self.secret = client_secret
        self._meta: dict | None = None
        self._meta_at = 0.0
        self._jwks: PyJWKClient | None = None

    @property
    def redirect_uri(self) -> str:
        return f"{self.s.public_url.rstrip('/')}/auth/callback"

    def meta(self) -> dict:
        if not self._meta or time.time() - self._meta_at > 3600:
            r = httpx.get(f"{self.s.idcs_url.rstrip('/')}/.well-known/openid-configuration", timeout=10)
            r.raise_for_status()
            self._meta, self._meta_at = r.json(), time.time()
            self._jwks = PyJWKClient(self._meta["jwks_uri"], cache_keys=True, lifespan=3600)
        return self._meta

    def start(self, *, reauthenticate: bool = False) -> tuple[str, dict]:
        verifier, challenge = _pkce()
        state, nonce = secrets.token_urlsafe(24), secrets.token_urlsafe(24)
        url = self.meta()["authorization_endpoint"] + "?" + urlencode({
            "response_type": "code", "client_id": self.s.oidc_client_id, "redirect_uri": self.redirect_uri,
            **({"prompt": "login"} if reauthenticate else {}),
            "scope": self.s.oidc_scopes, "state": state, "nonce": nonce,
            "code_challenge": challenge, "code_challenge_method": "S256",
        })
        return url, {"state": state, "nonce": nonce, "verifier": verifier, "t": int(time.time())}

    def finish(self, code: str, state: str, flow: dict) -> Principal:
        if not flow or not secrets.compare_digest(state or "", flow.get("state", "")):
            raise AuthError("invalid state")
        meta = self.meta()
        r = httpx.post(meta["token_endpoint"], auth=(self.s.oidc_client_id, self.secret), timeout=10, data={
            "grant_type": "authorization_code", "code": code, "redirect_uri": self.redirect_uri,
            "code_verifier": flow["verifier"],
        })
        if r.status_code != 200:
            raise AuthError("token exchange with identity domain failed")
        tokens = r.json()
        id_token = tokens.get("id_token")
        if not id_token:
            raise AuthError("no id_token returned")
        key = self._jwks.get_signing_key_from_jwt(id_token).key
        claims = jwt.decode(id_token, key, algorithms=["RS256"], audience=self.s.oidc_client_id,
                            issuer=meta["issuer"], options={"require": ["exp", "iat", "sub"]}, leeway=60)
        if not secrets.compare_digest(claims.get("nonce", ""), flow["nonce"]):
            raise AuthError("invalid nonce")

        groups = group_names(claims.get(self.s.groups_claim))
        if not groups or "email" not in claims:
            ui = httpx.get(meta["userinfo_endpoint"], timeout=10,
                           headers={"Authorization": f"Bearer {tokens['access_token']}"})
            if ui.status_code == 200:
                info = ui.json()
                groups = groups or group_names(info.get(self.s.groups_claim))
                claims.setdefault("email", info.get("email"))
                claims.setdefault("name", info.get("name"))
        return make_principal(self.s, claims, groups)


DEV_USERS = {
    "alice": {"sub": "alice@acme.dev", "email": "alice@acme.dev", "name": "Alice Developer", "groups": ["Developers"]},
    "bob": {"sub": "bob@acme.dev", "email": "bob@acme.dev", "name": "Bob Approver",
            "groups": ["CredentialBroker-Approvers"]},
    "carol": {"sub": "carol@acme.dev", "email": "carol@acme.dev", "name": "Carol SecOps",
              "groups": ["CredentialBroker-Approvers", "CredentialBroker-Admins"]},
}
