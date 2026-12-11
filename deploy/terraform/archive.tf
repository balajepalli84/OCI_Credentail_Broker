data "oci_functions_functions_runtimes" "python" {
  name  = "python312.ol9"
  state = "ACTIVE"

  lifecycle {
    postcondition {
      condition     = length(self.functions_runtime_collection[0].items) == 1
      error_message = "The managed Python 3.12 runtime is unavailable in the target region."
    }
  }
}

resource "oci_objectstorage_bucket" "function_source" {
  compartment_id = var.compartment_ocid
  namespace      = local.ns
  name           = "${local.prefix}-function-source"
  access_type    = "NoPublicAccess"
  kms_key_id     = oci_kms_key.storage.id
  freeform_tags  = local.tags

  depends_on = [oci_identity_policy.objectstorage_kms]
}

resource "oci_objectstorage_object" "function_source" {
  namespace    = local.ns
  bucket       = oci_objectstorage_bucket.function_source.name
  object       = "broker-${filesha256(var.function_archive)}.zip"
  source       = var.function_archive
  content_type = "application/zip"

  lifecycle {
    create_before_destroy = true
    # The object name includes the archive hash, so a new archive still creates a new object.
    ignore_changes = [source]
  }
}

resource "oci_identity_policy" "function_source" {
  provider       = oci.home
  compartment_id = var.compartment_ocid
  name           = "${local.prefix}-function-source"
  description    = "The broker Functions application can read its code archive"
  statements = [
    for object_name in sort(distinct(compact([oci_objectstorage_object.function_source.object, var.additional_function_archive_object]))) :
    "Allow any-user to read objects in ${local.comp} where all {request.principal.type = 'fnapp', request.principal.compartment.id = '${var.compartment_ocid}', target.bucket.name = '${oci_objectstorage_bucket.function_source.name}', target.object.name = '${object_name}'}"
  ]
  freeform_tags = local.tags
}
