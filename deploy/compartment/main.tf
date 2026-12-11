terraform {
  required_version = ">= 1.5"
  required_providers {
    oci = { source = "oracle/oci", version = "~> 9.15.0" }
  }
}

variable "region" {
  type        = string
  description = "OCI tenancy home region."
}

variable "oci_profile" {
  type    = string
  default = "DEFAULT"
}

variable "oci_auth" {
  type    = string
  default = "APIKey"
}

variable "parent_compartment_ocid" {
  type        = string
  description = "OCID of the existing rbalajep compartment."
  validation {
    condition     = startswith(var.parent_compartment_ocid, "ocid1.compartment.")
    error_message = "Supply the OCID of an existing OCI compartment."
  }
}

provider "oci" {
  auth                = var.oci_auth
  region              = var.region
  config_file_profile = var.oci_profile
}

resource "oci_identity_compartment" "broker" {
  compartment_id = var.parent_compartment_ocid
  name           = "oci-credential-broker"
  description    = "OCI Credential Broker deployment"
  enable_delete  = false
  freeform_tags  = { "managed-by" = "terraform", "app" = "oci-credential-broker" }

  lifecycle {
    prevent_destroy = true
  }
}

output "compartment_ocid" {
  value = oci_identity_compartment.broker.id
}
