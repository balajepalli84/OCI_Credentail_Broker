variable "test_compartment_tree" {
  type        = bool
  default     = false
  description = "Create the broker testing hierarchy below the deployment compartment."
}

resource "oci_identity_compartment" "test_lab" {
  count          = var.test_compartment_tree ? 1 : 0
  provider       = oci.home
  compartment_id = var.compartment_ocid
  name           = "broker-test-lab"
  description    = "Test scopes for credential broker approvals"
  freeform_tags  = local.tags
}

resource "oci_identity_compartment" "test_branch" {
  for_each       = var.test_compartment_tree ? toset(["apps", "data"]) : toset([])
  provider       = oci.home
  compartment_id = oci_identity_compartment.test_lab[0].id
  name           = each.key
  description    = "Broker test scope for ${each.key}"
  freeform_tags  = local.tags
}

resource "oci_identity_compartment" "test_leaf" {
  for_each       = var.test_compartment_tree ? { staging = "apps", analytics = "data" } : {}
  provider       = oci.home
  compartment_id = oci_identity_compartment.test_branch[each.value].id
  name           = each.key
  description    = "Nested broker test scope for ${each.key}"
  freeform_tags  = local.tags
}
