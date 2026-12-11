#!/usr/bin/env bash
# Create (or update) the Identity Propagation Trust that lets the broker
# exchange its KMS-signed subject JWT for an RPST.  Called by Terraform, or by
# hand as an identity domain administrator:
#
#   IDCS_URL=https://idcs-xxxx.identity.oraclecloud.com \
#   TRUST_JSON="$(cat propagation-trust.json)" ./create-trust.sh
#
# Auth: OCI CLI request signing (oci raw-request) by default, or a bearer
# token in ADMIN_TOKEN.
set -euo pipefail
: "${IDCS_URL:?set IDCS_URL}"
TRUST_JSON="${TRUST_JSON:-$(cat "$(dirname "$0")/propagation-trust.json")}"
base="${IDCS_URL%/}/admin/v1/IdentityPropagationTrusts"
name=$(printf '%s' "$TRUST_JSON" | python3 -c 'import json,sys;print(json.load(sys.stdin)["name"])')

call() { # method uri [body]
  if [[ -n "${ADMIN_TOKEN:-}" ]]; then
    curl -sS --fail-with-body -X "$1" "$2" -H "Authorization: Bearer $ADMIN_TOKEN" \
      -H "Content-Type: application/json" ${3:+--data-binary "$3"}
  else
    oci raw-request --profile "${OCI_PROFILE:-DEFAULT}" --http-method "$1" --target-uri "$2" \
      ${3:+--request-body "$3"} --query data --raw-output
  fi
}

existing=$(call GET "${base}?filter=$(python3 -c 'import urllib.parse,sys;print(urllib.parse.quote(sys.argv[1]))' "name eq \"$name\"")" \
  | python3 -c 'import json,sys;r=json.load(sys.stdin).get("Resources") or [];print(r[0]["id"] if r else "")')

if [[ -n "$existing" ]]; then
  echo "Updating identity propagation trust $name ($existing)"
  call PUT "$base/$existing" "$TRUST_JSON" >/dev/null
else
  echo "Creating identity propagation trust $name"
  call POST "$base" "$TRUST_JSON" >/dev/null
fi
echo "done"
