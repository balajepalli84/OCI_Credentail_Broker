# Deploying to OCI

Terraform creates the broker in `deploy/terraform`. Use Terraform 1.7+, an OCI profile with the
needed tenancy and identity domain permissions, Node 24, Python 3.12, and `uv`.

Before deploying, review the [production release checks](SECURITY_REVIEW.md).
Use separate workload compartments. OCI mode excludes the broker's NoSQL and
secret compartments, their ancestors and the tenancy root from grants.
Configure a stable OIDC subject, a boolean `email_verified` claim, MFA and
group membership. Supply Vault secret OCIDs for session, OIDC, token exchange
and any configured SMTP credentials.
The separate `deploy/compartment` configuration can create a broker child compartment.

## 1. Build the code archive

```bash
cd frontend && npm ci && npm run build && cd ..
python3.12 deploy/build-function-archive.py
```

The script packages the handler, backend, compiled React UI, and Linux x86 Python dependencies.
Terraform uploads the ZIP to a private Object Storage bucket and uses it for both managed Python functions.

## 2. Configure and apply

```bash
cd deploy/terraform
cp terraform.tfvars.example terraform.tfvars   # region, OCIDs, domain URL, and approver subscriptions
terraform init
terraform apply
```

| What | Resources |
|---|---|
| Network | VCN; public subnet (API Gateway, 443 from `allowed_ingress_cidrs`); private subnet (Functions) with NAT + Service Gateway |
| Entry point | API Gateway deployment at `/broker`, routes `/` and `/{req*}` → `cb-api`, per-client-IP rate limit, access + execution logs |
| Compute | Functions application, `cb-api` (`CB_ROLE=api`), `cb-sweeper` (`CB_ROLE=sweeper`) |
| Schedule | Resource Scheduler invokes `cb-sweeper` hourly by default |
| State | NoSQL tables `cb_requests`, `cb_compartments`, `cb_audit`, `cb_meta` (on-demand) + indexes |
| Transactions | `cred-broker-worm` bucket: versioning off, retention rule (7 y), CMK |
| Keys & secrets | Vault; HSM AES keys (secrets, storage); HSM RSA key (JWT signing); bootstrap secrets (session key, OAuth client secrets, SMTP password) |
| Notifications | ONS `cred-broker-approvers` and `cred-broker-events`. Set `approver_emails` to add subscriptions. SMTP is optional for individual requester email. |
| Identity domain | Dedicated Free identity domain in the broker compartment and region, with broker role groups, confidential apps, and an Identity Propagation Trust |
| IAM | Dynamic groups for the functions and the schedule; least-privilege policies (see SECURITY.md) |

Function configuration contains identifiers and **Vault secret OCIDs only**; the functions read
the secret values with their resource principal at cold start.

> Terraform state contains the generated session key and the OAuth client secrets. Use a remote
> backend with encryption and restricted access (e.g. OCI Object Storage backend + CMK, or OCI
> Resource Manager).

## 3. After apply

In the dedicated broker identity domain, open **Settings → Domain settings → Access signing certificate**
and enable **Configure client access**. The portal uses the domain's public JWKS endpoint to verify
ID tokens after sign-in. Verify that the `jwks_uri` from the domain's OpenID discovery document returns
public keys without a session.

1. Add users to the dedicated domain and assign them to `CredentialBroker-Approvers` or `CredentialBroker-Admins` as needed.
2. Approvers confirm the ONS email subscription.
3. Open `broker_url` (Terraform output), sign in as an admin → **Admin → Compartments**: the list is
   already synced from IAM; switch on what users may request and add notes. Review **Guardrails**.
4. Ask a test user to request `read all-resources`-like access on a sandbox compartment, approve it,
   retrieve credentials and run `oci os ns get --profile cb-req-…  --auth security_token`.
5. **Admin → Integrity** should show the WORM chain intact.
6. Once validated, set `worm_lock_time` (≥ 14 days ahead) and re-apply — the retention rule becomes
   locked and can never be shortened or removed.

## Things to verify in your tenancy before go-live

* The RPST token-exchange parameters and `ext_` claim naming (`requested_token_type=urn:oci:token-type:oci-rpst`, `res_type`, `claimPropagations`).
* OCI CLI acceptance of the RPST via `security_token_file` + `key_file` with `--auth security_token`.
* The `groups` claim in the ID token or userinfo for the sign-in app (the broker falls back to userinfo).
* `request.permission` names in the broker policies (`POLICY_CREATE`, `POLICY_DELETE`, `OBJECT_CREATE`).
* Resource Scheduler support for invoking a function in your region (`START_RESOURCE` action);
  if unavailable, invoke `cb-sweeper` from an alarm/health check or a small cron job with `fn invoke`.

## Configuration reference

### Regional access

After deployment and whenever subscriptions change, run `deploy/sync-regions.ps1 -Profile <oci-profile> -TenancyId <tenancy-ocid> -BrokerCompartment <broker-compartment-ocid> -Region us-phoenix-1` in PowerShell 7 from the project root. The operator reads subscriptions and writes the validated snapshot to the broker's cb_meta table. This keeps the function's IAM permissions within the existing broker compartment. Missing or invalid catalogs block new requests. The portal offers all READY subscriptions. The request must include a nonempty `regions` array of OCI region names. Select all freezes that list at submission. Each permission produces one statement. The mandatory region condition uses equality for one key and an explicit `request.region in (…)` list for multiple keys. The broker checks the latest synchronized subscriptions before approval and preserves the regions on extensions.

The CLI defaults to the tenancy home region when selected, or the first selected region otherwise. For example, use `oci os ns get --profile <broker-profile> --auth security_token --region us-ashburn-1` for an Ashburn grant. The region condition restricts the endpoint processing a request. It does not guarantee data residency for global services.

Pre-existing active policies retain their original scope and expiry. Submit a new request to replace a legacy grant or pending request without a region list. For large selections, check the preview statement count and existing quota usage before submission.

All settings are `CB_*` environment variables (see `backend/app/config.py` and
`backend/.env.example`). Guardrails set by Terraform are only defaults: admins change them live in
**Admin → Guardrails** (stored in NoSQL, every change recorded in the WORM log).
