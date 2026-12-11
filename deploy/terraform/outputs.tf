output "broker_url" {
  description = "Open this in a browser."
  value       = "${local.public_url}/"
}
output "jwks_url" {
  value = "${local.public_url}/.well-known/jwks.json"
}
output "oidc_redirect_uri" {
  value = "${local.public_url}/auth/callback"
}
output "api_function_id" {
  value = oci_functions_function.api.id
}
output "sweeper_function_id" {
  value = oci_functions_function.sweeper.id
}
output "worm_bucket" {
  value = oci_objectstorage_bucket.worm.name
}
output "worm_locked" {
  value = var.worm_lock_time != null
}
output "nosql_tables" {
  value = [for t in oci_nosql_table.t : t.name]
}
output "approver_group" {
  value = oci_identity_domains_group.approvers.display_name
}
output "admin_group" {
  value = oci_identity_domains_group.admins.display_name
}
output "identity_domain_url" {
  value = local.idcs_url
}
output "next_steps" {
  value = <<-EOT
    1. Add approvers to ${var.approver_group_name} and admins to ${var.admin_group_name} in ${oci_identity_domain.broker.display_name}.
    2. Approver email subscriptions must be confirmed from the inbox.
    3. Sign in at ${local.public_url}/ as an admin > Admin > Compartments > choose what is requestable.
    4. When validated, set worm_lock_time (>= 14 days ahead) and re-apply to lock the WORM retention rule.
  EOT
}
