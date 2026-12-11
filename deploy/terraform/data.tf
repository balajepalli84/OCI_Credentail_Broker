# ── State: OCI NoSQL Database (on-demand capacity) ────────────────────────
# Every table: STRING primary key `id`, a few indexed STRING columns used for
# lookups, and the full document in a JSON column `doc`.  The broker writes
# with ETag/version conditions so concurrent approvals cannot race.

locals {
  nosql_tables = {
    cb_requests = {
      ddl     = "CREATE TABLE IF NOT EXISTS cb_requests (id STRING, requester_email STRING, status STRING, created_at STRING, doc JSON, PRIMARY KEY(id))"
      indexes = { idx_requester = "requester_email", idx_status = "status", idx_created = "created_at" }
    }
    cb_compartments = {
      ddl     = "CREATE TABLE IF NOT EXISTS cb_compartments (id STRING, requestable STRING, doc JSON, PRIMARY KEY(id))"
      indexes = { idx_requestable = "requestable" }
    }
    cb_audit = { # index of the WORM chain (the bucket is the source of truth)
      ddl     = "CREATE TABLE IF NOT EXISTS cb_audit (id STRING, request_id STRING, type STRING, actor STRING, doc JSON, PRIMARY KEY(id))"
      indexes = { idx_request = "request_id", idx_type = "type", idx_actor = "actor" }
    }
    cb_meta = { # settings, sync markers, chain head, scheduler lease, dev keys
      ddl     = "CREATE TABLE IF NOT EXISTS cb_meta (id STRING, doc JSON, PRIMARY KEY(id))"
      indexes = {}
    }
  }
  nosql_indexes = merge([
    for t, v in local.nosql_tables : { for i, col in v.indexes : "${t}.${i}" => { table = t, name = i, col = col } }
  ]...)
}

resource "oci_nosql_table" "t" {
  for_each       = local.nosql_tables
  compartment_id = var.compartment_ocid
  name           = each.key
  ddl_statement  = each.value.ddl
  table_limits {
    capacity_mode      = contains(var.nosql_provisioned_tables, each.key) ? "PROVISIONED" : "ON_DEMAND"
    max_storage_in_gbs = 5
    max_read_units     = contains(var.nosql_provisioned_tables, each.key) ? 5 : 0
    max_write_units    = contains(var.nosql_provisioned_tables, each.key) ? 5 : 0
  }
  freeform_tags = local.tags
}

resource "oci_nosql_index" "i" {
  for_each         = local.nosql_indexes
  compartment_id   = var.compartment_ocid
  table_name_or_id = oci_nosql_table.t[each.value.table].id
  name             = each.value.name
  keys {
    column_name = each.value.col
  }
}

# ── Transactions: WORM Object Storage bucket ──────────────────────────────
# One immutable object per transaction (chain/<seq>.json) hash-linked to its
# predecessor.  Retention rule => objects cannot be overwritten or deleted
# until the retention period ends; once locked, not even by tenancy admins.
resource "oci_objectstorage_bucket" "worm" {
  compartment_id = var.compartment_ocid
  namespace      = local.ns
  name           = "${local.prefix}-worm"
  access_type    = "NoPublicAccess"
  storage_tier   = "Standard"
  versioning     = "Disabled" # required for retention rules
  kms_key_id     = oci_kms_key.storage.id
  freeform_tags  = local.tags

  retention_rules {
    display_name     = "worm-transactions"
    time_rule_locked = var.worm_lock_time
    duration {
      time_amount = var.worm_retention_days
      time_unit   = "DAYS"
    }
  }

  depends_on = [oci_identity_policy.objectstorage_kms]
}
