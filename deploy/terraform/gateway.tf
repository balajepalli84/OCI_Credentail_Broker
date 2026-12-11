# ── API Gateway: the only public entry point ──────────────────────────────
resource "oci_apigateway_gateway" "broker" {
  compartment_id = var.compartment_ocid
  display_name   = "${local.prefix}-gw"
  endpoint_type  = "PUBLIC"
  subnet_id      = oci_core_subnet.public.id
  freeform_tags  = local.tags
}

resource "oci_apigateway_deployment" "broker" {
  compartment_id = var.compartment_ocid
  gateway_id     = oci_apigateway_gateway.broker.id
  display_name   = "${local.prefix}-deployment"
  path_prefix    = local.path_prefix

  specification {
    request_policies {
      rate_limiting {
        rate_in_requests_per_second = var.rate_limit_rps
        rate_key                    = "CLIENT_IP"
      }
    }

    logging_policies {
      access_log {
        is_enabled = true
      }
      execution_log {
        is_enabled = true
        log_level  = "WARN"
      }
    }

    # UI shell (index.html) at the prefix root
    routes {
      path    = "/"
      methods = ["GET"]
      backend {
        type        = "ORACLE_FUNCTIONS_BACKEND"
        function_id = oci_functions_function.api.id
      }
    }

    # Everything else: /api/*, /auth/*, /assets/*, /.well-known/jwks.json, /healthz
    routes {
      path    = "/{req*}"
      methods = ["GET", "POST", "PUT", "PATCH", "DELETE"]
      backend {
        type        = "ORACLE_FUNCTIONS_BACKEND"
        function_id = oci_functions_function.api.id
      }
    }
  }
  freeform_tags = local.tags
}
