"""Credential minting, storage and delivery.

Flow for an approved request:

1. **prepare** (at approval): generate a fresh RSA key pair for this grant and
   store the private key in OCI Vault as a secret encrypted by the master key.
2. **issue** (when the user retrieves): sign a 5-minute subject JWT
   (``email``/``request_id`` claims, KMS-signed), exchange it at the Identity
   Domain token endpoint for an **RPST** bound to the grant's public key, save
   the token beside the key in the Vault secret and hand both to the user
   together with a ready-to-paste OCI CLI profile.
3. **destroy** (expiry / revoke): schedule the Vault secret for deletion. The
   IAM policy is deleted separately, so any token still held is powerless.
"""
from __future__ import annotations

import base64
import hashlib
import json
from abc import ABC, abstractmethod
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

import httpx
import jwt
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from .config import Settings
from .jwt_issuer import JwtIssuer, new_jti
from .models import AccessRequest, utcnow
from .store import BlobStore


# ── key material ─────────────────────────────────────────────────────────────

def generate_keypair() -> tuple[str, str, str]:
    """Return (private_pem, public_pem, oci_fingerprint)."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    priv = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                             serialization.NoEncryption()).decode()
    pub_der = key.public_key().public_bytes(serialization.Encoding.DER,
                                            serialization.PublicFormat.SubjectPublicKeyInfo)
    pub_pem = key.public_key().public_bytes(serialization.Encoding.PEM,
                                            serialization.PublicFormat.SubjectPublicKeyInfo).decode()
    md5 = hashlib.md5(pub_der, usedforsecurity=False).hexdigest()
    return priv, pub_pem, ":".join(md5[i:i + 2] for i in range(0, 32, 2))


def pem_body(pem: str) -> str:
    """OCI's token endpoint wants the public key without PEM armour or newlines."""
    return "".join(line for line in pem.strip().splitlines() if not line.startswith("-----"))


def jwt_exp(token: str) -> datetime | None:
    try:
        payload = token.split(".")[1]
        payload += "=" * (-len(payload) % 4)
        exp = json.loads(base64.urlsafe_b64decode(payload)).get("exp")
        return datetime.fromtimestamp(int(exp), tz=timezone.utc) if exp else None
    except Exception:  # noqa: BLE001 - opaque token
        return None


class CredentialWindowError(ValueError):
    """Too little grant time remains to mint another OCI token."""


class CredentialBindingError(RuntimeError):
    """The token returned by the exchange does not belong to the approved requester."""


def _matches_request(token: str, req: AccessRequest) -> bool:
    # Inspect the TLS-authenticated exchange response or our Vault copy.
    # OCI verifies the RPST signature when it authorizes a signed API request.
    try:
        claims = jwt.decode(token, options={"verify_signature": False})
    except jwt.InvalidTokenError:
        return False
    return (claims.get("var_ext_email") == req.requester_email.lower()
            and claims.get("var_ext_request_id") == req.id)


# ── token exchange (JWT -> RPST) ─────────────────────────────────────────────

class TokenExchanger(ABC):
    @abstractmethod
    def exchange(self, subject_jwt: str, public_key_b64: str, minutes: int) -> str: ...


class OciTokenExchanger(TokenExchanger):
    def __init__(self, settings: Settings, client_secret: str):
        self.s = settings
        self.secret = client_secret

    def exchange(self, subject_jwt, public_key_b64, minutes):
        resp = httpx.post(
            f"{self.s.idcs_url.rstrip('/')}/oauth2/v1/token",
            auth=(self.s.exchange_client_id, self.secret),
            data={
                "grant_type": "urn:ietf:params:oauth:grant-type:token-exchange",
                "requested_token_type": "urn:oci:token-type:oci-rpst",
                "subject_token_type": "jwt",
                "subject_token": subject_jwt,
                "public_key": public_key_b64,
                "rpst_exp": str(minutes),
                "res_type": self.s.rpst_res_type,
            },
            timeout=15,
        )
        if resp.status_code != 200:
            raise RuntimeError(f"token exchange failed: HTTP {resp.status_code}")
        body = resp.json()
        token = body.get("token") or body.get("access_token")
        if not token:
            raise RuntimeError("token exchange returned no token")
        return token


class DevTokenExchanger(TokenExchanger):
    """Simulates the Identity Domain: validates the subject JWT and returns an
    RPST-shaped token with OCI's ``var_ext_`` propagated claims."""

    def __init__(self, issuer: JwtIssuer, fake_oci: JwtIssuer):
        self.issuer = issuer
        self.fake_oci = fake_oci

    def exchange(self, subject_jwt, public_key_b64, minutes):
        import jwt as pyjwt
        from jwt import PyJWKSet

        key = PyJWKSet.from_dict(self.issuer.jwks()).keys[0].key
        claims = pyjwt.decode(subject_jwt, key, algorithms=["RS256"], options={"verify_aud": False})
        now = int(utcnow().timestamp())
        return self.fake_oci.sign({
            "iss": "https://dev-identity.oraclecloud.local/", "sub": "ocid1.domainapp.oc1..devcredbroker",
            "ptype": "identityfederateddomainapp", "iat": now, "exp": now + minutes * 60,
            "var_ext_email": claims["ext_email"], "var_ext_request_id": claims["ext_request_id"],
            "jwk": json.dumps({"kid": "dev", "x5t": hashlib.sha256(public_key_b64.encode()).hexdigest()[:16]}),
        })


# ── secret storage ───────────────────────────────────────────────────────────

class SecretStore(ABC):
    @abstractmethod
    def create(self, name: str, payload: dict, tags: dict) -> str: ...

    @abstractmethod
    def read(self, secret_id: str) -> dict: ...

    @abstractmethod
    def update(self, secret_id: str, payload: dict) -> None: ...

    @abstractmethod
    def destroy(self, secret_id: str) -> None: ...


class OciVaultSecretStore(SecretStore):
    def __init__(self, settings: Settings, vaults_client, secrets_client):
        self.s = settings
        self.vaults = vaults_client
        self.secrets = secrets_client

    @staticmethod
    def _content(payload: dict):
        import oci

        return oci.vault.models.Base64SecretContentDetails(
            content_type="BASE64", content=base64.b64encode(json.dumps(payload).encode()).decode())

    def create(self, name, payload, tags):
        import oci

        details = oci.vault.models.CreateSecretDetails(
            compartment_id=self.s.secrets_compartment_ocid, vault_id=self.s.vault_ocid, key_id=self.s.vault_key_ocid,
            secret_name=name, description="Ephemeral credential managed by OCI Credential Broker",
            secret_content=self._content(payload), freeform_tags=tags,
        )
        return self.vaults.create_secret(details).data.id

    def read(self, secret_id):
        bundle = self.secrets.get_secret_bundle(secret_id=secret_id).data
        return json.loads(base64.b64decode(bundle.secret_bundle_content.content))

    def update(self, secret_id, payload):
        import oci

        self.vaults.update_secret(secret_id, oci.vault.models.UpdateSecretDetails(secret_content=self._content(payload)))

    def destroy(self, secret_id):
        import oci

        when = datetime.now(timezone.utc) + timedelta(days=1, minutes=10)   # Vault minimum is 1 day
        try:
            self.vaults.schedule_secret_deletion(
                secret_id, oci.vault.models.ScheduleSecretDeletionDetails(time_of_deletion=when))
        except oci.exceptions.ServiceError as e:
            if e.status not in (404, 409):
                raise


class LocalSecretStore(SecretStore):
    """Dev only: Fernet-encrypted blobs."""

    def __init__(self, blobs: BlobStore, key: bytes):
        self.b = blobs
        self.f = Fernet(key)

    def create(self, name, payload, tags):
        sid = f"ocid1.vaultsecret.dev..{hashlib.sha256(name.encode()).hexdigest()[:24]}"
        self.b.put(f"secrets/{sid}", self.f.encrypt(json.dumps(payload).encode()))
        return sid

    def read(self, secret_id):
        got = self.b.get(f"secrets/{secret_id}")
        if not got:
            raise KeyError("secret not found or deleted")
        return json.loads(self.f.decrypt(got[0]))

    def update(self, secret_id, payload):
        self.b.put(f"secrets/{secret_id}", self.f.encrypt(json.dumps(payload).encode()))

    def destroy(self, secret_id):
        self.b.delete(f"secrets/{secret_id}")


# ── orchestration ────────────────────────────────────────────────────────────

@dataclass
class CredentialBundle:
    profile: str
    region: str
    tenancy: str
    fingerprint: str
    private_key_pem: str
    token: str
    token_expires_at: datetime | None
    access_expires_at: datetime

    def config_block(self) -> str:
        base = f"~/.oci/sessions/{self.profile}"
        return (f"[{self.profile}]\n"
                f"region={self.region}\n"
                f"tenancy={self.tenancy}\n"
                f"fingerprint={self.fingerprint}\n"
                f"key_file={base}/oci_api_key.pem\n"
                f"security_token_file={base}/token\n")

    def bash_script(self) -> str:
        p = self.profile
        return f"""# OCI Credential Broker – {p} (default region {self.region}, valid until {self.access_expires_at:%Y-%m-%d %H:%M} UTC)
umask 077
mkdir -p ~/.oci/sessions/{p}
cat > ~/.oci/sessions/{p}/oci_api_key.pem <<'CB_EOF'
{self.private_key_pem.strip()}
CB_EOF
cat > ~/.oci/sessions/{p}/token <<'CB_EOF'
{self.token}
CB_EOF
touch ~/.oci/config
awk -v p='[{p}]' '/^\\[/{{skip=($0==p)}} !skip' ~/.oci/config > ~/.oci/config.cb && mv ~/.oci/config.cb ~/.oci/config
cat >> ~/.oci/config <<'CB_EOF'

{self.config_block().strip()}
CB_EOF
chmod 600 ~/.oci/config ~/.oci/sessions/{p}/*
"""

    def powershell_script(self) -> str:
        p = self.profile
        return f"""# OCI Credential Broker – {p} (default region {self.region}, valid until {self.access_expires_at:%Y-%m-%d %H:%M} UTC)
$dir = Join-Path $HOME '.oci\\sessions\\{p}'
New-Item -ItemType Directory -Force -Path $dir | Out-Null
$sid = [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value
icacls $dir /inheritance:r /grant:r "*${{sid}}:(OI)(CI)F" | Out-Null
if ($LASTEXITCODE -ne 0) {{ throw "Could not secure the OCI credential directory." }}
@'
{self.private_key_pem.strip()}
'@ | Set-Content -NoNewline -Encoding ascii (Join-Path $dir 'oci_api_key.pem')
'{self.token}' | Set-Content -NoNewline -Encoding ascii (Join-Path $dir 'token')
$cfg = Join-Path $HOME '.oci\\config'
if (-not (Test-Path $cfg)) {{ New-Item -ItemType File -Force -Path $cfg | Out-Null }}
$skip = $false
$kept = Get-Content $cfg | Where-Object {{ if ($_ -match '^\\[') {{ $skip = ($_ -eq '[{p}]') }}; -not $skip }}
$block = @'

{self.config_block().strip()}
'@
$configText = (($kept -join "`n").TrimEnd() + "`n`n" + $block.Trim() + "`n")
[System.IO.File]::WriteAllText($cfg, $configText, [System.Text.UTF8Encoding]::new($false))
"""

    def to_api(self) -> dict:
        return {
            "profile": self.profile,
            "region": self.region,
            "tenancy": self.tenancy,
            "fingerprint": self.fingerprint,
            "private_key_pem": self.private_key_pem,
            "token": self.token,
            "claims": jwt.decode(self.token, options={"verify_signature": False}),
            "token_expires_at": self.token_expires_at,
            "access_expires_at": self.access_expires_at,
            "config": self.config_block(),
            "bash": self.bash_script(),
            "powershell": self.powershell_script(),
            "usage": f"oci os ns get --profile {self.profile} --auth security_token --region {self.region}",
        }


class CredentialService:
    REFRESH_MARGIN = timedelta(minutes=10)

    def __init__(self, settings: Settings, issuer: JwtIssuer, exchanger: TokenExchanger, secrets: SecretStore):
        self.s = settings
        self.issuer = issuer
        self.exchanger = exchanger
        self.secrets = secrets

    @staticmethod
    def profile_name(req: AccessRequest) -> str:
        identity = req.requester_sub
        return "cb-" + hashlib.sha256(identity.encode()).hexdigest()[:20]

    def prepare(self, req: AccessRequest) -> tuple[str, str]:
        priv, pub, fp = generate_keypair()
        sid = self.secrets.create(
            f"cred-broker-{req.id.lower()}",
            {"private_key_pem": priv, "public_key_pem": pub, "fingerprint": fp, "token": None},
            {"managed-by": "oci-credential-broker", "request-id": req.id},
        )
        return sid, fp

    def subject_jwt(self, req: AccessRequest) -> str:
        now = int(utcnow().timestamp())
        email = req.requester_email.lower()
        return self.issuer.sign({
            "iss": self.s.jwt_issuer, "aud": self.s.jwt_audience or "oci", "sub": email,
            "iat": now, "nbf": now, "exp": now + 300, "jti": new_jti(),
            "email": email, "request_id": req.id,
            # pre-prefixed copies so either claim-propagation convention works
            "ext_email": email, "ext_request_id": req.id,
            "res_type": self.s.rpst_res_type,
        })

    def issue(self, req: AccessRequest) -> CredentialBundle:
        g = req.grant
        assert g and g.secret_id
        data = self.secrets.read(g.secret_id)
        token = data.get("token")
        exp = jwt_exp(token) if token else None
        now = utcnow()
        usable = bool(exp and now < exp <= g.expires_at and _matches_request(token, req))
        # Leave time for the issuer to process the exchange before its clock starts.
        minutes = min(720, int((g.expires_at - now).total_seconds() - 10) // 60)
        if not usable or (exp - now < self.REFRESH_MARGIN and minutes >= 20):
            if minutes < 20:
                raise CredentialWindowError("Too little time remains to issue a new 20-minute OCI token.")
            token = self.exchanger.exchange(self.subject_jwt(req), pem_body(data["public_key_pem"]), minutes)
            exp = jwt_exp(token)
            if not _matches_request(token, req) or not exp or not utcnow() < exp <= g.expires_at:
                raise CredentialBindingError("RPST failed requester or expiration validation")
            data["token"] = token
            self.secrets.update(g.secret_id, data)
        home = self.s.tenancy_home
        default_region = home if not req.regions or home in req.regions else req.regions[0]
        return CredentialBundle(
            profile=self.profile_name(req), region=default_region,
            tenancy=self.s.tenancy_ocid or "ocid1.tenancy.oc1..dev", fingerprint=data["fingerprint"],
            private_key_pem=data["private_key_pem"], token=token, token_expires_at=exp,
            access_expires_at=g.expires_at,
        )

    def destroy(self, secret_id: str | None) -> None:
        if secret_id:
            self.secrets.destroy(secret_id)


def dev_fernet_key(blobs: BlobStore) -> bytes:
    got = blobs.get("keys/dev-secrets.key")
    if got:
        return got[0]
    key = Fernet.generate_key()
    blobs.put("keys/dev-secrets.key", key)
    return key
