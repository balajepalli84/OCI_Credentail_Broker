resource "oci_logging_log_group" "broker" {
  compartment_id = var.compartment_ocid
  display_name   = "${local.prefix}-logs"
  description    = "OCI Credential Broker service logs"
  freeform_tags  = local.tags
}

resource "oci_logging_log" "functions" {
  log_group_id       = oci_logging_log_group.broker.id
  display_name       = "${local.prefix}-function-invocations"
  log_type           = "SERVICE"
  is_enabled         = true
  retention_duration = 30
  freeform_tags      = local.tags

  configuration {
    compartment_id = var.compartment_ocid
    source {
      source_type = "OCISERVICE"
      service     = "functions"
      category    = "invoke"
      resource    = oci_functions_application.broker.id
    }
  }
}
