# ── Vault, HSM keys and bootstrap secrets ─────────────────────────────────
resource "oci_kms_vault" "broker" {
  compartment_id = var.compartment_ocid
  display_name   = "${local.prefix}-vault"
  vault_type     = "DEFAULT"
  freeform_tags  = local.tags
}

# Encrypts the per-grant credential secrets the broker stores in the vault.
resource "oci_kms_key" "secrets" {
  compartment_id      = var.compartment_ocid
  display_name        = "${local.prefix}-secrets"
  management_endpoint = oci_kms_vault.broker.management_endpoint
  protection_mode     = "HSM"
  key_shape {
    algorithm = "AES"
    length    = 32
  }
}

# Customer-managed key for the WORM bucket.
resource "oci_kms_key" "storage" {
  compartment_id      = var.compartment_ocid
  display_name        = "${local.prefix}-storage"
  management_endpoint = oci_kms_vault.broker.management_endpoint
  protection_mode     = "HSM"
  key_shape {
    algorithm = "AES"
    length    = 32
  }
}

# RSA-2048 key that never leaves the HSM; the broker signs the subject JWT
# (with ext_email / ext_request_id) through KMS Sign and publishes the public
# half at /.well-known/jwks.json for the Identity Propagation Trust.
resource "oci_kms_key" "jwt" {
  compartment_id      = var.compartment_ocid
  display_name        = "${local.prefix}-jwt-signing"
  management_endpoint = oci_kms_vault.broker.management_endpoint
  protection_mode     = "HSM"
  key_shape {
    algorithm = "RSA"
    length    = 256 # bytes => 2048-bit
  }
}

# Fernet session-cookie key (URL-safe base64 of 32 random bytes).
resource "random_bytes" "session_key" {
  length = 32
}

locals {
  bootstrap_secrets = merge({
    session-key            = replace(replace(random_bytes.session_key.base64, "+", "-"), "/", "_")
    oidc-client-secret     = oci_identity_domains_app.broker_web.client_secret
    exchange-client-secret = oci_identity_domains_app.broker_exchange.client_secret
  }, var.smtp_host == "" ? {} : { smtp-password = var.smtp_password })
}

# Function config only ever holds these secret OCIDs; values are fetched with
# the function's resource principal at cold start.
resource "oci_vault_secret" "bootstrap" {
  for_each       = nonsensitive(toset(keys(local.bootstrap_secrets)))
  compartment_id = var.compartment_ocid
  vault_id       = oci_kms_vault.broker.id
  key_id         = oci_kms_key.secrets.id
  secret_name    = "${local.prefix}-${each.key}"
  description    = "OCI Credential Broker bootstrap secret"
  secret_content {
    content_type = "BASE64"
    content      = base64encode(local.bootstrap_secrets[each.key])
  }
  freeform_tags = local.tags
}
