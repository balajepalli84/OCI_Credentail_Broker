"""Wires concrete implementations for dev or OCI mode."""
from __future__ import annotations

import json
import os
import socket
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path

from cryptography.fernet import Fernet

from .admin import COMPARTMENT_COLUMNS, CompartmentService, SettingsService
from .audit import AUDIT_COLUMNS, AuditLog
from .auth import OidcClient
from .catalog import Catalog, get_catalog
from .config import Settings
from .credentials import (CredentialService, DevTokenExchanger, LocalSecretStore, OciTokenExchanger,
                          OciVaultSecretStore)
from .iam import DevCompartmentDirectory, DevPolicyProvisioner, OciCompartmentDirectory, OciPolicyProvisioner
from .jwt_issuer import JwtIssuer, KmsJwtIssuer, LocalJwtIssuer
from .models import utcnow
from .notify import DevOutboxNotifier, Notifier, OciNotifier
from .security import SessionCodec
from .store import (REQUEST_COLUMNS, BlobStore, ConflictError, DocTable, LocalBlobStore, LocalDocTable, NoSqlDocTable,
                    OciBlobStore, RequestRepository)
from .workflow import Workflow

# NoSQL table names (created by Terraform)
T_REQUESTS, T_COMPARTMENTS, T_AUDIT, T_META = "cb_requests", "cb_compartments", "cb_audit", "cb_meta"


@dataclass
class Container:
    settings: Settings
    catalog: Catalog
    meta: DocTable
    audit: AuditLog
    notifier: Notifier
    issuer: JwtIssuer
    sessions: SessionCodec
    oidc: OidcClient | None
    workflow: Workflow


def _session_key(settings: Settings, meta: DocTable) -> bytes:
    if settings.session_key:
        from .oci_clients import resolve_secret

        return resolve_secret(settings, settings.session_key.get_secret_value()).encode()
    got = meta.get("dev-session-key")
    if got:
        return got[0]["key"].encode()
    key = Fernet.generate_key()
    meta.put("dev-session-key", {"key": key.decode()})
    return key


def build(settings: Settings) -> Container:
    catalog = get_catalog()
    if settings.is_dev:
        root = Path(settings.data_dir)
        db = LocalBlobStore(root / "nosql")
        worm: BlobStore = LocalBlobStore(root / "worm")

        def table(name, cols=()):
            return LocalDocTable(db, name, cols)

        issuer: JwtIssuer = LocalJwtIssuer(root / "keys" / "issuer.pem")
        fake_oci = LocalJwtIssuer(root / "keys" / "fake-oci.pem")
        meta = table(T_META)
        notifier: Notifier = DevOutboxNotifier(LocalBlobStore(root / "outbox"))
        policies = DevPolicyProvisioner(LocalBlobStore(root / "iam"))
        source = DevCompartmentDirectory()
        got = meta.get("dev-secrets-key")
        if not got:
            meta.put("dev-secrets-key", {"key": Fernet.generate_key().decode()})
            got = meta.get("dev-secrets-key")
        secrets = LocalSecretStore(LocalBlobStore(root / "vault"), got[0]["key"].encode())
        exchanger = DevTokenExchanger(issuer, fake_oci)
        oidc = None
    else:
        import oci

        from .oci_clients import client, resolve_secret

        nosql = client(oci.nosql.NosqlClient, settings)

        def table(name, cols=()):
            return NoSqlDocTable(nosql, settings.nosql_compartment_ocid, name, cols)

        os_client = client(oci.object_storage.ObjectStorageClient, settings)
        worm = OciBlobStore(os_client, settings.os_namespace, settings.audit_bucket)
        meta = table(T_META)
        identity_settings = settings.model_copy(update={"region": settings.home_region or settings.region})
        identity = client(oci.identity.IdentityClient, identity_settings)
        issuer = KmsJwtIssuer(
            client(oci.key_management.KmsCryptoClient, settings, service_endpoint=settings.kms_crypto_endpoint),
            client(oci.key_management.KmsManagementClient, settings, service_endpoint=settings.kms_management_endpoint),
            settings.jwt_kms_key_ocid, settings.jwt_kms_key_version_ocid)
        notifier = OciNotifier(settings, client(oci.ons.NotificationDataPlaneClient, settings),
                               resolve_secret(settings, settings.smtp_password.get_secret_value()
                                              if settings.smtp_password else None))
        policies = OciPolicyProvisioner(settings, identity)
        source = OciCompartmentDirectory(settings, identity)
        secrets = OciVaultSecretStore(settings, client(oci.vault.VaultsClient, settings),
                                      client(oci.secrets.SecretsClient, settings))
        exchanger = OciTokenExchanger(settings, resolve_secret(
            settings, settings.exchange_client_secret.get_secret_value() if settings.exchange_client_secret else ""))
        oidc = OidcClient(settings, resolve_secret(
            settings, settings.oidc_client_secret.get_secret_value() if settings.oidc_client_secret else ""))

    audit = AuditLog(worm, table(T_AUDIT, AUDIT_COLUMNS), meta)
    sessions = SessionCodec(settings, _session_key(settings, meta))
    creds = CredentialService(settings, issuer, exchanger, secrets)
    protected = frozenset() if settings.is_dev else frozenset({
        settings.nosql_compartment_ocid, settings.secrets_compartment_ocid, settings.tenancy_ocid,
    })
    compartments = CompartmentService(source, table(T_COMPARTMENTS, COMPARTMENT_COLUMNS), meta, protected)
    settings_svc = SettingsService(settings, meta)
    wf = Workflow(settings, catalog, RequestRepository(table(T_REQUESTS, REQUEST_COLUMNS), worm), audit, notifier,
                  policies, compartments, creds, settings_svc, sessions)
    return Container(settings, catalog, meta, audit, notifier, issuer, sessions, oidc, wf)


class SchedulerLease:
    """Leader election for the dev server's in-process sweeper (Functions use Resource Scheduler)."""

    KEY = "lease:sweeper"

    def __init__(self, meta: DocTable, ttl_s: int):
        self.meta = meta
        self.ttl = ttl_s
        self.me = f"{socket.gethostname()}:{os.getpid()}"

    def acquire(self) -> bool:
        now = utcnow()
        body = {"holder": self.me, "until": (now + timedelta(seconds=self.ttl)).isoformat()}
        got = self.meta.get(self.KEY)
        try:
            if not got:
                self.meta.put(self.KEY, body, if_absent=True)
                return True
            cur, version = got
            if cur["holder"] == self.me or datetime.fromisoformat(cur["until"]) < now:
                self.meta.put(self.KEY, body, if_version=version)
                return True
        except ConflictError:
            return False
        return False


__all__ = ["Container", "build", "SchedulerLease", "json"]
