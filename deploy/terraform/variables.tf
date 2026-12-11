# ── Where ─────────────────────────────────────────────────────────────────
variable "region" {
  description = "Region for the broker application resources."
  type        = string
}
variable "home_region" {
  description = "Tenancy home region for IAM writes. Defaults to the application region."
  type        = string
  default     = null
}
variable "oci_profile" {
  description = "~/.oci/config profile used by Terraform."
  type        = string
  default     = "DEFAULT"
}
variable "oci_auth" {
  type    = string
  default = "APIKey"
}
variable "tenancy_ocid" {
  type = string
}
variable "compartment_ocid" {
  description = "Compartment that holds every broker resource (network, functions, gateway, NoSQL, bucket, vault, topics)."
  type        = string
}
variable "policy_compartment_ocid" {
  description = "Where the broker creates time-bound grants. Defaults to the broker compartment and its subtree."
  type        = string
  default     = null
}
variable "name_prefix" {
  type    = string
  default = "cred-broker"
}

# ── Identity domain (OCI IAM Default domain) ──────────────────────────────
variable "create_identity_trust" {
  description = "Create the JWT-to-RPST Identity Propagation Trust. Requires identity domain administrator access."
  type        = bool
  default     = true
}
variable "approver_group_name" {
  type    = string
  default = "CredentialBroker-Approvers"
}
variable "admin_group_name" {
  type    = string
  default = "CredentialBroker-Admins"
}

# ── Function image ────────────────────────────────────────────────────────
variable "function_archive" {
  description = "Path to the broker's Python 3.12 Linux x86 ZIP produced by deploy/build-function-archive.py."
  type        = string
}

variable "additional_function_archive_object" {
  description = "Optional second source object for staged archive updates and rollback."
  type        = string
  default     = ""
  validation {
    condition     = var.additional_function_archive_object == "" || can(regex("^broker-[a-f0-9]{64}\\.zip$", var.additional_function_archive_object))
    error_message = "Use a content-addressed broker ZIP object name."
  }
}

variable "nosql_provisioned_tables" {
  description = "Broker tables that use provisioned capacity instead of the regional on-demand table quota."
  type        = set(string)
  default     = []
}

# ── Network ───────────────────────────────────────────────────────────────
variable "vcn_cidr" {
  type    = string
  default = "10.42.0.0/16"
}
variable "allowed_ingress_cidrs" {
  description = "Who can reach the API Gateway (HTTPS 443). Restrict to your corporate egress ranges where possible."
  type        = list(string)
  default     = ["0.0.0.0/0"]
}

# ── Notifications & email ─────────────────────────────────────────────────
variable "approver_emails" {
  description = "Email addresses subscribed to the approver ONS topic (each must confirm the subscription). Use a distribution list for the approver group."
  type        = list(string)
  default     = []
}
variable "email_from" {
  description = "Approved sender for OCI Email Delivery (per-user decision / credential notices)."
  type        = string
  default     = ""
}
variable "smtp_host" {
  description = "OCI Email Delivery SMTP endpoint. Leave empty for topic-based approval alerts and portal status."
  type        = string
  default     = ""
}
variable "smtp_username" {
  description = "SMTP credential username (Identity > Users > SMTP credentials) of a dedicated send-only user."
  type        = string
  sensitive   = true
  default     = ""
}
variable "smtp_password" {
  type      = string
  sensitive = true
  default   = ""
}

# ── WORM audit bucket ─────────────────────────────────────────────────────
variable "worm_retention_days" {
  type    = number
  default = 2555 # ~7 years
}
variable "worm_lock_time" {
  description = "RFC3339 time at which the retention rule becomes LOCKED (irreversible; must be >= 14 days in the future). Leave null while validating, then set it."
  type        = string
  default     = null
}

# ── Gateway & scheduler ───────────────────────────────────────────────────
variable "api_path_prefix" {
  description = "API Gateway deployment path prefix. The UI and API are served under it."
  type        = string
  default     = "/broker"
}
variable "rate_limit_rps" {
  type    = number
  default = 20
}
variable "sweeper_cron" {
  description = "Resource Scheduler cron for the sweeper function. OCI requires at least one hour between runs."
  type        = string
  default     = "0 * * * *"
}

# ── Guardrails (initial values; admins edit them live in the UI) ──────────
variable "max_duration_hours" {
  type    = number
  default = 12
}
variable "default_duration_hours" {
  type    = number
  default = 2
}
variable "approval_timeout_hours" {
  type    = number
  default = 24
}
variable "dual_approval_min_risk" {
  type    = string
  default = "critical"
}

variable "requester_updates_to_approver_topic" {
  type        = bool
  default     = false
  description = "Send requester status notices to the approver notification topic for shared-mailbox testing."
}

variable "notification_usernames" {
  type        = set(string)
  default     = []
  description = "Broker domain accounts whose current primary addresses receive request notices. Approver group members also receive approval notices."
  validation {
    condition     = alltrue([for name in var.notification_usernames : can(regex("^[A-Za-z0-9@._+-]+$", name))])
    error_message = "Use exact broker domain usernames."
  }
}
