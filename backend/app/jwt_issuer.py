"""The broker as a JWT issuer for Workload Identity Federation.

OCI's Identity Propagation Trust is configured with
``issuer = CB_JWT_ISSUER`` and ``publicKeyEndpoint = <public_url>/.well-known/jwks.json``.
When a grant is used, the broker signs a short-lived (5 min) *subject JWT*
that carries the requester's e-mail and the request id; OCI validates it
against our JWKS and returns an RPST containing those values as ``ext_`` claims.

In production the signing key is an RSA key in an OCI Vault **HSM**: the
private key never leaves the HSM, the broker only calls KMS ``Sign``.
"""
from __future__ import annotations

import base64
import hashlib
import json
import secrets
from abc import ABC, abstractmethod
from pathlib import Path

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def jwk_from_public_pem(pem: bytes, kid: str) -> dict:
    pub = serialization.load_pem_public_key(pem)
    nums = pub.public_numbers()
    n = nums.n.to_bytes((nums.n.bit_length() + 7) // 8, "big")
    e = nums.e.to_bytes((nums.e.bit_length() + 7) // 8, "big")
    return {"kty": "RSA", "use": "sig", "alg": "RS256", "kid": kid, "n": b64url(n), "e": b64url(e)}


class JwtIssuer(ABC):
    kid: str

    @abstractmethod
    def _sign(self, signing_input: bytes) -> bytes: ...

    @abstractmethod
    def jwks(self) -> dict: ...

    def sign(self, claims: dict) -> str:
        header = {"alg": "RS256", "typ": "JWT", "kid": self.kid}
        signing_input = f"{b64url(json.dumps(header, separators=(',', ':')).encode())}." \
                        f"{b64url(json.dumps(claims, separators=(',', ':')).encode())}".encode()
        return signing_input.decode() + "." + b64url(self._sign(signing_input))


class LocalJwtIssuer(JwtIssuer):
    """Dev / test issuer with a key on local disk."""

    def __init__(self, key_path: Path):
        key_path.parent.mkdir(parents=True, exist_ok=True)
        if key_path.exists():
            self._key = serialization.load_pem_private_key(key_path.read_bytes(), None)
        else:
            self._key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
            key_path.write_bytes(self._key.private_bytes(
                serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
        pem = self.public_pem()
        self.kid = hashlib.sha256(pem).hexdigest()[:16]

    def public_pem(self) -> bytes:
        return self._key.public_key().public_bytes(serialization.Encoding.PEM,
                                                    serialization.PublicFormat.SubjectPublicKeyInfo)

    def _sign(self, signing_input):
        return self._key.sign(signing_input, padding.PKCS1v15(), hashes.SHA256())

    def jwks(self):
        return {"keys": [jwk_from_public_pem(self.public_pem(), self.kid)]}


class KmsJwtIssuer(JwtIssuer):
    """Signs with an RSA key held in an OCI Vault HSM (KMS Sign API)."""

    def __init__(self, crypto_client, mgmt_client, key_id: str, key_version_id: str = ""):
        self.crypto = crypto_client
        self.key_id = key_id
        if not key_version_id:
            key_version_id = mgmt_client.get_key(key_id).data.current_key_version
        self.key_version_id = key_version_id
        kv = mgmt_client.get_key_version(key_id, key_version_id).data
        self._pem = kv.public_key.encode()
        self.kid = key_version_id.rsplit(".", 1)[-1][:24]

    def _sign(self, signing_input):
        import oci

        digest = hashlib.sha256(signing_input).digest()
        details = oci.key_management.models.SignDataDetails(
            message=base64.b64encode(digest).decode(),
            message_type="DIGEST",
            key_id=self.key_id,
            key_version_id=self.key_version_id,
            signing_algorithm="SHA_256_RSA_PKCS1_V1_5",
        )
        return base64.b64decode(self.crypto.sign(details).data.signature)

    def jwks(self):
        return {"keys": [jwk_from_public_pem(self._pem, self.kid)]}


def new_jti() -> str:
    return secrets.token_urlsafe(16)
