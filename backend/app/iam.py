"""IAM side effects: time-bound grant policies and the compartment directory."""
from __future__ import annotations

import json
import threading
import time
from abc import ABC, abstractmethod

from .config import Settings
from .store import BlobStore

POLICY_TAGS = {"managed-by": "oci-credential-broker"}


class PolicyProvisioner(ABC):
    @abstractmethod
    def create(self, name: str, statements: list[str], description: str, request_id: str, compartment_id: str) -> str: ...

    @abstractmethod
    def delete(self, policy_id: str) -> None: ...


    @abstractmethod
    def delete_interrupted(self, name, request_id, compartment_id): ...


class OciPolicyProvisioner(PolicyProvisioner):
    def __init__(self, settings: Settings, identity_client):
        self.s = settings
        self.c = identity_client

    def delete_interrupted(self, name, request_id, compartment_id):
        import oci

        policies = oci.pagination.list_call_get_all_results(self.c.list_policies, compartment_id, name=name).data
        for policy in policies:
            if policy.name != name or policy.compartment_id != compartment_id:
                continue
            tags = policy.freeform_tags or {}
            if tags.get("managed-by") != POLICY_TAGS["managed-by"] or tags.get("request-id") != request_id:
                raise ValueError("Policy ownership could not be verified")
            self.delete(policy.id)

    def create(self, name, statements, description, request_id, compartment_id):
        import oci

        details = oci.identity.models.CreatePolicyDetails(
            compartment_id=compartment_id, name=name, statements=statements,
            description=description[:400], freeform_tags={**POLICY_TAGS, "request-id": request_id},
        )
        return self.c.create_policy(details).data.id

    def delete(self, policy_id):
        import oci

        try:
            self.c.delete_policy(policy_id)
        except oci.exceptions.ServiceError as e:
            if e.status != 404:
                raise


class DevPolicyProvisioner(PolicyProvisioner):
    def __init__(self, blobs: BlobStore):
        self.b = blobs

    def create(self, name, statements, description, request_id, compartment_id):
        pid = f"ocid1.policy.dev..{name}"
        self.b.put(f"dev-policies/{name}.json", json.dumps(
            {"id": pid, "request_id": request_id, "compartment_id": compartment_id, "name": name, "statements": statements, "description": description}, indent=2).encode())
        return pid

    def delete_interrupted(self, name, request_id, compartment_id):
        value = self.b.get(f"dev-policies/{name}.json")
        if value:
            policy = json.loads(value[0])
            if policy["compartment_id"] == compartment_id and policy.get("request_id") == request_id:
                self.delete(policy["id"])

    def delete(self, policy_id):
        self.b.delete(f"dev-policies/{policy_id.rsplit('..', 1)[-1]}.json")


class CompartmentDirectory(ABC):
    @abstractmethod
    def list(self, fresh: bool = False) -> list[dict]: ...

    def get(self, ocid: str) -> dict | None:
        return next((c for c in self.list() if c["id"] == ocid), None)


class OciCompartmentDirectory(CompartmentDirectory):
    TTL = 600

    def __init__(self, settings: Settings, identity_client):
        self.s = settings
        self.c = identity_client
        self._cache: tuple[float, list[dict]] | None = None
        self._lock = threading.Lock()

    def list(self, fresh=False):
        import oci

        with self._lock:
            if not fresh and self._cache and time.time() - self._cache[0] < self.TTL:
                return self._cache[1]
            scope = self.s.policy_compartment_ocid
            tenancy_scope = scope == self.s.tenancy_ocid
            if tenancy_scope:
                tenancy = self.c.get_tenancy(scope).data
                comps = oci.pagination.list_call_get_all_results(
                    self.c.list_compartments, scope, compartment_id_in_subtree=True,
                    access_level="ANY", lifecycle_state="ACTIVE").data
            else:
                scope_compartment = self.c.get_compartment(scope).data
                comps = [scope_compartment]
                # OCI's recursive list is available only at the tenancy root.
                for parent in comps:
                    comps.extend(oci.pagination.list_call_get_all_results(
                        self.c.list_compartments, parent.id, access_level="ACCESSIBLE",
                        lifecycle_state="ACTIVE").data)
            by_id = {c.id: c for c in comps}

            def path(c) -> str:
                parts = [c.name]
                parent = by_id.get(c.compartment_id)
                while parent is not None:
                    parts.append(parent.name)
                    parent = by_id.get(parent.compartment_id)
                if tenancy_scope:
                    parts.append(tenancy.name)
                return " / ".join(reversed(parts))

            out = []
            if tenancy_scope:
                out.append({"id": tenancy.id, "name": tenancy.name, "path": tenancy.name, "description": "Tenancy (root)",
                            "is_tenancy": True, "parent_id": None, "depth": 0})
            out += sorted(({"id": c.id, "name": c.name, "path": path(c), "description": c.description or "",
                            "is_tenancy": False, "parent_id": c.compartment_id, "depth": path(c).count(" / ")}
                           for c in comps), key=lambda x: x["path"].lower())
            self._cache = (time.time(), out)
            return out


class DevCompartmentDirectory(CompartmentDirectory):
    def subscribed_regions(self):
        return {"us-ashburn-1": "IAD", "us-phoenix-1": "PHX", "eu-frankfurt-1": "FRA"}

    T = "ocid1.tenancy.oc1..aaaaaaaadevtenancy000000000000000000"

    def list(self, fresh=False):
        def c(suffix, name, path, desc):
            return {"id": f"ocid1.compartment.oc1..aaaaaaaa{suffix:0<32}", "name": name, "path": path,
                    "description": desc, "is_tenancy": False, "depth": path.count(" / ")}
        return [
            {"id": self.T, "name": "acme", "path": "acme", "description": "Tenancy (root)", "is_tenancy": True, "depth": 0},
            c("prodnet", "network-prod", "acme / prod / network-prod", "Production hub VCNs, DRG, firewalls"),
            c("prod", "prod", "acme / prod", "Production workloads"),
            c("prodapp", "app-prod", "acme / prod / app-prod", "Customer-facing applications"),
            c("proddata", "data-prod", "acme / prod / data-prod", "Autonomous DB, Object Storage data lake"),
            c("nonprod", "nonprod", "acme / nonprod", "Dev and test"),
            c("devapp", "app-dev", "acme / nonprod / app-dev", "Developer sandboxes"),
            c("sec", "security", "acme / security", "Vaults, Cloud Guard, logging"),
            c("shared", "shared-services", "acme / shared-services", "OKE platform, registries, DevOps"),
            c("sandbox", "sandbox", "acme / nonprod / sandbox", "Short-lived experiments"),
        ]
