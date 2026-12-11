# ── OCI IAM Default identity domain: groups, apps and the JWT->RPST trust ─

resource "oci_identity_domains_group" "approvers" {
  idcs_endpoint = local.idcs_url
  display_name  = var.approver_group_name
  schemas       = local.group_schemas
  urnietfparamsscimschemasoracleidcsextensiongroup_group {
    description = "Approve or deny OCI Credential Broker access requests"
  }
}

resource "oci_identity_domains_group" "admins" {
  idcs_endpoint = local.idcs_url
  display_name  = var.admin_group_name
  schemas       = local.group_schemas
  urnietfparamsscimschemasoracleidcsextensiongroup_group {
    description = "Administer OCI Credential Broker (compartments, guardrails, revocation)"
  }
}

# User sign-in: confidential web app, Authorization Code + PKCE.
resource "oci_identity_domains_app" "broker_web" {
  idcs_endpoint             = local.idcs_url
  schemas                   = local.oauth_app_schemas
  display_name              = "OCI Credential Broker"
  description               = "Just-in-time OCI access requests"
  active                    = true
  is_oauth_client           = true
  client_type               = "confidential"
  allowed_grants            = ["authorization_code"]
  redirect_uris             = ["${local.public_url}/auth/callback"]
  post_logout_redirect_uris = ["${local.public_url}/"]
  logout_uri                = "${local.public_url}/"
  landing_page_url          = "${local.public_url}/"
  based_on_template {
    value = "CustomWebAppTemplateId"
  }
}

# Machine client used only for the token exchange (subject JWT -> RPST).
resource "oci_identity_domains_app" "broker_exchange" {
  idcs_endpoint   = local.idcs_url
  schemas         = local.oauth_app_schemas
  display_name    = "OCI Credential Broker - token exchange"
  active          = true
  is_oauth_client = true
  client_type     = "confidential"
  allowed_grants  = ["client_credentials"]
  based_on_template {
    value = "CustomWebAppTemplateId"
  }
}

locals {
  group_schemas = [
    "urn:ietf:params:scim:schemas:core:2.0:Group",
    "urn:ietf:params:scim:schemas:oracle:idcs:extension:OCITags",
    "urn:ietf:params:scim:schemas:oracle:idcs:extension:group:Group",
  ]
  oauth_app_schemas = [
    "urn:ietf:params:scim:schemas:oracle:idcs:App",
    "urn:ietf:params:scim:schemas:oracle:idcs:extension:OCITags",
  ]
}

# Identity Propagation Trust: accept JWTs issued by the broker (verified via
# its JWKS) and return an RPST whose principal carries ext_email and
# ext_request_id; grant policies are bound to exactly those claims.
resource "oci_identity_domains_identity_propagation_trust" "broker_domain" {
  count                  = var.create_identity_trust ? 1 : 0
  idcs_endpoint          = local.idcs_url
  schemas                = ["urn:ietf:params:scim:schemas:oracle:idcs:IdentityPropagationTrust"]
  name                   = "${local.prefix}-jwt-to-rpst"
  type                   = "JWT"
  active                 = true
  issuer                 = local.public_url
  public_key_endpoint    = "${local.public_url}/.well-known/jwks.json"
  oauth_clients          = [oci_identity_domains_app.broker_exchange.name]
  allow_impersonation    = true
  subject_type           = "Resource"
  impersonating_resource = "cred-broker"
  claim_propagations     = ["ext_email", "ext_request_id"]
}
