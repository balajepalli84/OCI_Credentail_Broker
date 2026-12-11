# Resource Scheduler invokes the expiry worker at the configured UTC cadence.
resource "oci_resource_scheduler_schedule" "sweeper" {
  compartment_id     = var.compartment_ocid
  display_name       = "${local.prefix}-sweeper"
  description        = "Invoke cb-sweeper (expiry, approval timeouts, compartment sync, integrity check)"
  action             = "START_RESOURCE"
  recurrence_type    = "CRON"
  recurrence_details = var.sweeper_cron
  resources {
    id = oci_functions_function.sweeper.id
  }
  freeform_tags = local.tags
}
