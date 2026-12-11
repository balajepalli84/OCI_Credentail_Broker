# The first rollout created these in the Default domain. Keep their cloud
# objects out of this deployment's state without asking Terraform to delete them.
removed {
  from = oci_identity_domains_app.web
  lifecycle {
    destroy = false
  }
}

removed {
  from = oci_identity_domains_app.exchange
  lifecycle {
    destroy = false
  }
}

removed {
  from = oci_identity_domains_identity_propagation_trust.broker
  lifecycle {
    destroy = false
  }
}
removed {
  from = oci_identity_domains_dynamic_resource_group.functions

  lifecycle {
    destroy = false
  }
}

removed {
  from = oci_identity_domains_dynamic_resource_group.scheduler

  lifecycle {
    destroy = false
  }
}
