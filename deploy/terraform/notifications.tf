# Directory routing uses the current primary mailbox for each configured account.
# Each requester topic has one email subscription. Approval notices use the group topic.

resource "oci_ons_notification_topic" "approvers" {
  compartment_id = var.compartment_ocid
  name           = "${local.prefix}-approvers"
  description    = "New access requests awaiting approval"
  freeform_tags  = local.tags
}

resource "oci_ons_notification_topic" "events" {
  compartment_id = var.compartment_ocid
  name           = "${local.prefix}-events"
  description    = "Every broker transaction, for SIEM / chat-ops fan-out"
  freeform_tags  = local.tags
}

resource "oci_ons_subscription" "approvers" {
  for_each       = length(var.notification_usernames) > 0 ? local.directory_approvers : toset(var.approver_emails)
  compartment_id = var.compartment_ocid
  topic_id       = oci_ons_notification_topic.approvers.id
  protocol       = "EMAIL"
  endpoint       = each.value
}

resource "oci_email_sender" "broker" {
  count          = var.smtp_host != "" ? 1 : 0
  compartment_id = var.compartment_ocid
  email_address  = var.email_from
}

data "oci_identity_domains_users" "notification_user" {
  for_each      = var.notification_usernames
  idcs_endpoint = local.idcs_url
  user_filter   = "userName eq \"${each.value}\""
  attributes    = "id,ocid,userName,active,emails,groups"
  user_count    = 2

  lifecycle {
    postcondition {
      condition = alltrue([for user in self.users : !user.active || length([
        for email in coalesce(user.emails, []) : email if(email.primary == true || length(user.emails) == 1) &&
        can(regex("^[^@ ]+@[^@ ]+\\.[^@ ]+$", email.value)) && !endswith(lower(email.value), ".invalid")
      ]) == 1])
      error_message = "Each active broker notification account needs exactly one deliverable primary email address."
    }
    postcondition {
      condition     = length(self.users) == 1
      error_message = "Each configured notification username must resolve to one broker-domain account."
    }
  }
}

locals {
  notification_users = [for result in data.oci_identity_domains_users.notification_user : one(result.users) if one(result.users).active]
  notification_contacts = flatten([
    for user in local.notification_users : [for email in user.emails : {
      identities = compact([user.id, user.ocid, user.user_name, lower(trimspace(email.value))])
      email      = lower(trimspace(email.value))
      approver   = contains([for group in coalesce(user.groups, []) : group.value], oci_identity_domains_group.approvers.id)
    } if(email.primary == true || length(user.emails) == 1) && can(regex("^[^@ ]+@[^@ ]+\\.[^@ ]+$", email.value)) && !endswith(lower(email.value), ".invalid")]
  ])
  requester_routes = merge({}, [for contact in local.notification_contacts : {
    for identity in toset([for id in contact.identities : sha256(lower(id))]) : identity => sha256(contact.email)
  }]...)
  directory_approvers = toset([for contact in local.notification_contacts : contact.email if contact.approver])
  requester_addresses = { for address in toset([for contact in local.notification_contacts : contact.email]) : sha256(address) => address }
}

resource "oci_ons_notification_topic" "requester" {
  for_each       = local.requester_addresses
  compartment_id = var.compartment_ocid
  name           = "${local.prefix}-requester-${substr(each.key, 0, 20)}"
  description    = "Private requester status updates"
  freeform_tags  = local.tags
}

resource "oci_ons_subscription" "requester" {
  for_each       = local.requester_addresses
  compartment_id = var.compartment_ocid
  topic_id       = oci_ons_notification_topic.requester[each.key].id
  protocol       = "EMAIL"
  endpoint       = each.value
}
