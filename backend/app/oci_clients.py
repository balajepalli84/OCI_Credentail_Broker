"""OCI SDK client factory.

The broker never holds a long-lived API key.  In production it runs as a
workload and authenticates with its own Resource Principal Session Token:

* ``oke_workload``       – OKE Workload Identity (pod service account -> RPST)
* ``resource_principal`` – OCI Functions / Container Instances (RPST)
* ``instance_principal`` – a compute instance in a dynamic group
* ``config_file``        – local development against a real tenancy only
"""
from __future__ import annotations

import base64
import logging
from functools import lru_cache

from .config import Settings

log = logging.getLogger(__name__)


@lru_cache
def _signer_and_config(auth: str, profile: str, region: str):
    import oci  # imported lazily so dev mode does not need tenancy access

    if auth == "oke_workload":
        signer = oci.auth.signers.get_oke_workload_identity_resource_principal_signer()
        return {"region": region or signer.region}, signer
    if auth == "resource_principal":
        signer = oci.auth.signers.get_resource_principals_signer()
        return {"region": region or signer.region}, signer
    if auth == "instance_principal":
        signer = oci.auth.signers.InstancePrincipalsSecurityTokenSigner()
        return {"region": region or signer.region}, signer
    config = oci.config.from_file(profile_name=profile)
    if region:
        config["region"] = region
    return config, None


def client(cls, settings: Settings, **kwargs):
    config, signer = _signer_and_config(settings.oci_auth, settings.oci_config_profile, settings.region)
    if signer is not None:
        return cls(config, signer=signer, **kwargs)
    return cls(config, **kwargs)


def resolve_secret(settings: Settings, value: str | None) -> str | None:
    """Return the value, or fetch it from OCI Vault when it is a secret OCID."""
    if not value or not value.startswith("ocid1.vaultsecret."):
        return value
    import oci

    secrets_client = client(oci.secrets.SecretsClient, settings)
    bundle = secrets_client.get_secret_bundle(secret_id=value).data
    return base64.b64decode(bundle.secret_bundle_content.content).decode()
