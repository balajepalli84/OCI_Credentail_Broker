# ── OCI Functions: one image, two roles ───────────────────────────────────
#   cb-api      CB_ROLE=api      - invoked by API Gateway for every UI/API call
#   cb-sweeper  CB_ROLE=sweeper  - invoked by Resource Scheduler: expires grants
#                                  (deletes policies, destroys secrets), times out
#                                  stale approvals, syncs compartments, verifies
#                                  the WORM chain.
# Both authenticate to OCI with their own resource principal (RPST) - no API
# keys anywhere.  Config holds identifiers and Vault secret OCIDs only.

locals {
  secret = { for k, s in oci_vault_secret.bootstrap : k => s.id }
  fn_config = {
    CB_MODE                                = "oci"
    CB_RUNTIME                             = "function"
    CB_OCI_AUTH                            = "resource_principal"
    CB_PUBLIC_URL                          = local.public_url
    CB_BASE_PATH                           = local.path_prefix
    CB_SESSION_KEY                         = local.secret["session-key"]
    CB_IDCS_URL                            = local.idcs_url
    CB_RPST_DOMAIN_OCID                    = oci_identity_domain.broker.id
    CB_OIDC_CLIENT_ID                      = oci_identity_domains_app.broker_web.name
    CB_OIDC_CLIENT_SECRET                  = local.secret["oidc-client-secret"]
    CB_APPROVER_GROUP                      = var.approver_group_name
    CB_ADMIN_GROUP                         = var.admin_group_name
    CB_REGION                              = var.region
    CB_HOME_REGION                         = coalesce(var.home_region, var.region)
    CB_TENANCY_OCID                        = var.tenancy_ocid
    CB_POLICY_COMPARTMENT_OCID             = local.policy_comp
    CB_NOSQL_COMPARTMENT_OCID              = var.compartment_ocid
    CB_OS_NAMESPACE                        = local.ns
    CB_AUDIT_BUCKET                        = oci_objectstorage_bucket.worm.name
    CB_REQUESTER_TOPICS                    = jsonencode({ for identity, address in local.requester_routes : identity => oci_ons_notification_topic.requester[address].id })
    CB_REQUESTER_UPDATES_TO_APPROVER_TOPIC = tostring(length(var.notification_usernames) == 0 && var.requester_updates_to_approver_topic)
    CB_APPROVER_TOPIC_OCID                 = oci_ons_notification_topic.approvers.id
    CB_EVENTS_TOPIC_OCID                   = oci_ons_notification_topic.events.id
    CB_SMTP_HOST                           = var.smtp_host
    CB_SMTP_USERNAME                       = var.smtp_username
    CB_SMTP_PASSWORD                       = lookup(local.secret, "smtp-password", "")
    CB_EMAIL_FROM                          = var.email_from
    CB_VAULT_OCID                          = oci_kms_vault.broker.id
    CB_VAULT_KEY_OCID                      = oci_kms_key.secrets.id
    CB_SECRETS_COMPARTMENT_OCID            = var.compartment_ocid
    CB_KMS_MANAGEMENT_ENDPOINT             = oci_kms_vault.broker.management_endpoint
    CB_KMS_CRYPTO_ENDPOINT                 = oci_kms_vault.broker.crypto_endpoint
    CB_JWT_KMS_KEY_OCID                    = oci_kms_key.jwt.id
    CB_JWT_KMS_KEY_VERSION_OCID            = oci_kms_key.jwt.current_key_version
    CB_EXCHANGE_CLIENT_ID                  = oci_identity_domains_app.broker_exchange.name
    CB_EXCHANGE_CLIENT_SECRET              = local.secret["exchange-client-secret"]
    CB_MAX_DURATION_HOURS                  = tostring(var.max_duration_hours)
    CB_DEFAULT_DURATION_HOURS              = tostring(var.default_duration_hours)
    CB_APPROVAL_TIMEOUT_HOURS              = tostring(var.approval_timeout_hours)
    CB_DUAL_APPROVAL_MIN_RISK              = var.dual_approval_min_risk
  }
}

resource "oci_functions_application" "broker" {
  compartment_id = var.compartment_ocid
  display_name   = "${local.prefix}-app"
  subnet_ids     = [oci_core_subnet.private.id]
  shape          = "GENERIC_X86"
  config         = nonsensitive(local.fn_config) # identifiers + secret OCIDs only
  freeform_tags  = local.tags
}

resource "oci_functions_function" "api" {
  application_id     = oci_functions_application.broker.id
  display_name       = "cb-api"
  memory_in_mbs      = 1024
  timeout_in_seconds = 60
  config             = { CB_ROLE = "api", CB_LOG_LEVEL = "INFO" }
  freeform_tags      = local.tags

  source_details {
    source_type = "ARCHIVE"
    handler     = "func.handler"
    archive_source_details {
      archive_source_type = "OBJECT_STORAGE_ARCHIVE"
      bucket              = oci_objectstorage_bucket.function_source.name
      namespace           = local.ns
      object              = oci_objectstorage_object.function_source.object
    }
    runtime_config {
      runtime_config_type    = "FUNCTION_UPDATE"
      functions_runtime_name = data.oci_functions_functions_runtimes.python.name
    }
  }

  depends_on = [oci_identity_policy.function_source]
}

resource "oci_functions_function" "sweeper" {
  application_id     = oci_functions_application.broker.id
  display_name       = "cb-sweeper"
  memory_in_mbs      = 512
  timeout_in_seconds = 300
  config             = { CB_ROLE = "sweeper" }
  freeform_tags      = local.tags

  source_details {
    source_type = "ARCHIVE"
    handler     = "func.handler"
    archive_source_details {
      archive_source_type = "OBJECT_STORAGE_ARCHIVE"
      bucket              = oci_objectstorage_bucket.function_source.name
      namespace           = local.ns
      object              = oci_objectstorage_object.function_source.object
    }
    runtime_config {
      runtime_config_type    = "FUNCTION_UPDATE"
      functions_runtime_name = data.oci_functions_functions_runtimes.python.name
    }
  }

  depends_on = [oci_identity_policy.function_source]
}
