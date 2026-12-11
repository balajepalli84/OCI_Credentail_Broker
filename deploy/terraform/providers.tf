terraform {
  required_version = ">= 1.7"
  required_providers {
    oci    = { source = "oracle/oci", version = ">= 9.15.0" }
    random = { source = "hashicorp/random", version = ">= 3.5" }
    null   = { source = "hashicorp/null", version = ">= 3.2" }
  }
}

provider "oci" {
  auth   = var.oci_auth
  region = var.region
  # Credentials come from ~/.oci/config (profile below) or OCI Cloud Shell / Resource Manager.
  config_file_profile = var.oci_profile
}

provider "oci" {
  alias               = "home"
  auth                = var.oci_auth
  region              = coalesce(var.home_region, var.region)
  config_file_profile = var.oci_profile
}

data "oci_objectstorage_namespace" "ns" {
  compartment_id = var.tenancy_ocid
}

data "oci_identity_regions" "all" {}

locals {
  ns           = data.oci_objectstorage_namespace.ns.namespace
  prefix       = var.name_prefix
  path_prefix  = "/${trim(var.api_path_prefix, "/")}"
  public_url   = "https://${oci_apigateway_gateway.broker.hostname}${local.path_prefix}"
  idcs_url     = trimsuffix(oci_identity_domain.broker.url, "/")
  policy_comp  = coalesce(var.policy_compartment_ocid, var.compartment_ocid)
  policy_scope = local.policy_comp == var.tenancy_ocid ? "tenancy" : "compartment id ${local.policy_comp}"
  tags         = { "managed-by" = "terraform", "app" = "oci-credential-broker" }
}
