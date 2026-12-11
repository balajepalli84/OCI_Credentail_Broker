resource "oci_identity_domain" "broker" {
  provider       = oci.home
  compartment_id = var.compartment_ocid
  display_name   = "${local.prefix}-identity"
  description    = "Dedicated identity domain for OCI Credential Broker"
  home_region    = var.region
  license_type   = "free"
  freeform_tags  = local.tags
}
