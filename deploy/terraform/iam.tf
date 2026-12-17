# ── IAM: least privilege for every service-to-service hop ─────────────────
# Policies are created in the home region.  Statements reference OCIDs, not
# names, so a renamed compartment cannot widen them.

locals {
  fn_principals = [
    for id in [oci_functions_function.api.id, oci_functions_function.sweeper.id] :
    "request.principal.type = 'fnfunc', request.principal.id = '${id}'"
  ]
  gateway_principal   = "request.principal.type = 'ApiGateway', request.principal.id = '${oci_apigateway_gateway.broker.id}', target.function.id = '${oci_functions_function.api.id}'"
  scheduler_principal = "request.principal.type = 'resourceschedule', request.principal.id = '${oci_resource_scheduler_schedule.sweeper.id}', target.function.id = '${oci_functions_function.sweeper.id}'"
  comp                = "compartment id ${var.compartment_ocid}"
}

# Attach discovery and grant management to the configured grant scope.
resource "oci_identity_policy" "broker_grants" {
  provider       = oci.home
  compartment_id = local.policy_comp
  name           = "${local.prefix}-grants"
  description    = "OCI Credential Broker: compartment discovery and time-bound grant policies"
  statements = concat([
    "Allow any-user to {POLICY_CREATE} in ${local.policy_scope} where all {${local.fn_principals[0]}}",
    ], flatten([for fn_principal in local.fn_principals : concat([
    "Allow any-user to inspect compartments in ${local.policy_scope} where all {${fn_principal}}",
    "Allow any-user to read policies in ${local.policy_scope} where all {${fn_principal}}",
    "Allow any-user to {POLICY_DELETE} in ${local.policy_scope} where all {${fn_principal}}",
    ], local.policy_comp == var.tenancy_ocid ? [
    "Allow any-user to inspect tenancies in tenancy where all {${fn_principal}}",
  ] : [])]))
  freeform_tags = local.tags
}

# Compartment-level: the broker's own data plane.
resource "oci_identity_policy" "broker_data" {
  provider       = oci.home
  compartment_id = var.compartment_ocid
  name           = "${local.prefix}-data"
  description    = "OCI Credential Broker: NoSQL state, WORM bucket, vault, notifications"
  statements = concat([
    # API Gateway may invoke the API function (and nothing else).
    "Allow any-user to read fn-function in ${local.comp} where all {${local.gateway_principal}}",
    "Allow any-user to use fn-invocation in ${local.comp} where all {${local.gateway_principal}}",
    # Resource Scheduler may invoke the sweeper.
    "Allow any-user to read fn-function in ${local.comp} where all {${local.scheduler_principal}}",
    "Allow any-user to use fn-invocation in ${local.comp} where all {${local.scheduler_principal}}",
    # Functions service: VNIC in the private subnet.
    "Allow service faas to use virtual-network-family in ${local.comp}",
    ], flatten([for fn_principal in local.fn_principals : concat([
      # NoSQL state tables (rows only - DDL stays with Terraform).
      "Allow any-user to use nosql-rows in ${local.comp} where all {${fn_principal}}",
      "Allow any-user to read nosql-tables in ${local.comp} where all {${fn_principal}}",
      # WORM bucket: create + read only.  Retention also blocks overwrite/delete.
      "Allow any-user to read buckets in ${local.comp} where all {${fn_principal}, target.bucket.name = '${oci_objectstorage_bucket.worm.name}'}",
      "Allow any-user to read objects in ${local.comp} where all {${fn_principal}, target.bucket.name = '${oci_objectstorage_bucket.worm.name}'}",
      "Allow any-user to manage objects in ${local.comp} where all {${fn_principal}, target.bucket.name = '${oci_objectstorage_bucket.worm.name}', request.permission = 'OBJECT_CREATE'}",
      # Notifications.
      "Allow any-user to use ons-topics in ${local.comp} where all {${fn_principal}}",
      # Vault: per-grant credential secrets + bootstrap secrets.
      "Allow any-user to manage secret-family in ${local.comp} where all {${fn_principal}, target.vault.id = '${oci_kms_vault.broker.id}'}",
      "Allow any-user to use vaults in ${local.comp} where all {${fn_principal}, target.vault.id = '${oci_kms_vault.broker.id}'}",
      "Allow any-user to use keys in ${local.comp} where all {${fn_principal}, target.key.id = '${oci_kms_key.secrets.id}'}",
      # KMS Sign with the JWT key (subject JWT for the RPST exchange) + read public key.
      "Allow any-user to use keys in ${local.comp} where all {${fn_principal}, target.key.id = '${oci_kms_key.jwt.id}'}",
      ], [
      for secret_id in values(local.secret) :
      "Allow any-user to read secret-bundles in ${local.comp} where all {${fn_principal}, target.secret.id = '${secret_id}'}"
  ])]))
  freeform_tags = local.tags
}

# Object Storage service encrypts the WORM bucket with the customer key.
resource "oci_identity_policy" "objectstorage_kms" {
  provider       = oci.home
  compartment_id = var.compartment_ocid
  name           = "${local.prefix}-objectstorage-kms"
  description    = "Object Storage may use the broker storage key"
  statements = [
    "Allow service objectstorage-${var.region} to use keys in ${local.comp} where target.key.id = '${oci_kms_key.storage.id}'",
  ]
}
