"""Runtime configuration.

Every setting is read from the environment with the ``CB_`` prefix (or from a
``.env`` file next to the process).  Values that are secrets may be given as a
Vault secret OCID (``ocid1.vaultsecret...``); they are resolved at start-up by
:func:`app.oci_clients.resolve_secret` so plaintext secrets never live in
manifests or environment files in production.
"""
from __future__ import annotations

from functools import lru_cache
from urllib.parse import urlsplit
from typing import Literal

from pydantic import Field, SecretStr, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="CB_", env_file=".env", extra="ignore", hide_input_in_errors=True)

    # ── General ────────────────────────────────────────────────────────────
    runtime: str = ""
    mode: Literal["dev", "oci"] = "dev"
    app_name: str = "OCI Credential Broker"
    public_url: str = "http://localhost:8080"
    session_key: SecretStr | None = None          # Fernet key (urlsafe b64, 32 bytes)
    session_max_age_s: int = 8 * 3600
    data_dir: str = ".devdata"                     # dev mode only
    log_level: str = "INFO"
    base_path: str = ""                            # API Gateway deployment path prefix, e.g. "/broker"

    # ── Sign-in: OCI IAM Identity Domain (Default domain) via OIDC ─────────
    idcs_url: str = ""                             # https://idcs-<guid>.identity.oraclecloud.com
    oidc_client_id: str = ""
    oidc_client_secret: SecretStr | None = None
    oidc_scopes: str = "openid email profile groups"
    groups_claim: str = "groups"
    approver_group: str = "CredentialBroker-Approvers"
    admin_group: str = "CredentialBroker-Admins"
    allowed_email_domains: list[str] = Field(default_factory=list)  # empty = any

    # ── OCI: how the broker itself authenticates (RPST) ───────────────────
    oci_auth: Literal["resource_principal", "oke_workload", "instance_principal", "config_file"] = "resource_principal"
    oci_config_profile: str = "DEFAULT"
    region: str = ""
    home_region: str = ""                          # IAM is written in the tenancy home region
    tenancy_ocid: str = ""
    policy_compartment_ocid: str = ""              # where grant policies are created (default: tenancy)

    # ── State: OCI NoSQL Database; transactions: WORM Object Storage bucket ─
    nosql_compartment_ocid: str = ""
    os_namespace: str = ""
    audit_bucket: str = "cred-broker-worm"

    # ── Notifications ─────────────────────────────────────────────────────
    requester_updates_to_approver_topic: bool = False
    requester_topics: dict[str, str] = {}  # hashed directory identity -> private ONS topic
    approver_topic_ocid: str = ""                  # ONS topic; approver group is subscribed
    events_topic_ocid: str = ""                    # ONS topic for SIEM / chat-ops fan-out
    smtp_host: str = ""                            # OCI Email Delivery (per-user email)
    smtp_port: int = 587
    smtp_username: str = ""
    smtp_password: SecretStr | None = None
    email_from: str = "no-reply@example.com"

    # ── Vault (credential storage) & KMS (JWT signing key in HSM) ─────────
    vault_ocid: str = ""
    vault_key_ocid: str = ""                       # AES master key that encrypts secrets
    secrets_compartment_ocid: str = ""
    kms_management_endpoint: str = ""
    kms_crypto_endpoint: str = ""
    jwt_kms_key_ocid: str = ""                     # RSA HSM key used to sign subject JWTs
    jwt_kms_key_version_ocid: str = ""

    # ── Workload Identity Federation (JWT -> RPST) ────────────────────────
    jwt_issuer: str = ""                           # defaults to public_url
    jwt_audience: str = ""                         # defaults to idcs_url
    exchange_client_id: str = ""
    exchange_client_secret: SecretStr | None = None
    rpst_res_type: str = "cred-broker"             # == impersonatingResource on the trust
    rpst_principal_type: str = "identityfederateddomainapp"
    rpst_domain_ocid: str = ""

    # ── Guardrails ────────────────────────────────────────────────────────
    max_duration_hours: int = 12                   # RPST max lifetime is 12h
    default_duration_hours: int = 2
    approval_timeout_hours: int = 24
    dual_approval_min_risk: Literal["low", "medium", "high", "critical", "never"] = "critical"
    max_permissions_per_request: int = 10
    max_open_requests_per_user: int = 5
    allow_tenancy_scope: bool = False              # tenancy-wide grants are off by default
    credential_retrieval_limit: int = 5
    scheduler_interval_s: int = 60

    @model_validator(mode="after")
    def _defaults(self) -> "Settings":
        if not self.jwt_issuer:
            self.jwt_issuer = self.public_url.rstrip("/")
        if not self.jwt_audience:
            self.jwt_audience = self.idcs_url.rstrip("/")
        if not self.policy_compartment_ocid:
            self.policy_compartment_ocid = self.tenancy_ocid
        self.base_path = "/" + self.base_path.strip("/") if self.base_path.strip("/") else ""
        if not self.secrets_compartment_ocid:
            self.secrets_compartment_ocid = self.policy_compartment_ocid
        if self.max_duration_hours > 12:
            raise ValueError("max_duration_hours cannot exceed 12 (RPST lifetime)")
        if self.runtime == "function" and (self.is_dev or self.oci_auth != "resource_principal"):
            raise ValueError("Functions require OCI mode and resource principal authentication")
        if self.mode == "oci":
            missing = [
                name
                for name in (
                    "rpst_domain_ocid", "idcs_url", "oidc_client_id", "region", "tenancy_ocid", "os_namespace", "nosql_compartment_ocid",
                    "approver_topic_ocid", "vault_ocid", "vault_key_ocid", "jwt_kms_key_ocid",
                    "kms_management_endpoint", "kms_crypto_endpoint", "exchange_client_id",
                )
                if not getattr(self, name)
            ]
            if missing:
                raise ValueError(f"CB_MODE=oci requires: {', '.join('CB_' + m.upper() for m in missing)}")
            for field in ("public_url", "idcs_url", "kms_management_endpoint", "kms_crypto_endpoint"):
                url = urlsplit(getattr(self, field))
                if (url.scheme != "https" or not url.hostname or url.username is not None
                        or url.query or url.fragment):
                    raise ValueError(f"CB_{field.upper()} must be an HTTPS endpoint")
            for field in ("session_key", "oidc_client_secret", "exchange_client_secret", "smtp_password"):
                secret = getattr(self, field)
                value = secret.get_secret_value() if secret else ""
                if field == "smtp_password" and not self.smtp_host and not value:
                    continue
                if not value.startswith("ocid1.vaultsecret."):
                    raise ValueError(f"CB_{field.upper()} must reference a Vault secret")
            if self.dual_approval_min_risk == "never":
                raise ValueError("Critical grants require dual approval")
        return self

    @property
    def tenancy_home(self) -> str:
        return self.home_region or ("us-ashburn-1" if self.is_dev else self.region)

    @property
    def is_dev(self) -> bool:
        return self.mode == "dev"

    @property
    def secure_cookies(self) -> bool:
        return self.public_url.startswith("https://")


@lru_cache
def get_settings() -> Settings:
    return Settings()
