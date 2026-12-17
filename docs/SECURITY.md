# Security design and threat model

## Trust boundaries

```
User browser ──OIDC (PKCE)──► dedicated OCI IAM identity domain
     │ HTTPS, encrypted session cookie, CSRF header
     ▼
API Gateway (public subnet, rate limit per client IP, access logs)
     │ invokes (policy: request.principal.type='ApiGateway')
     ▼
cb-api / cb-sweeper Functions (private subnet, resource principal = RPST, no API keys)
     ├─► NoSQL Database   request state machine, compartments, settings (ETag conditional writes)
     ├─► Object Storage   WORM bucket: chain/<seq>.json, retention rule, create/read-only policy
     ├─► Vault            per-grant secret (private key), bootstrap secrets; master key in HSM
     ├─► KMS (HSM)        signs subject JWTs; private key never leaves the HSM
     ├─► IAM              create/delete time-bound grant policies only; inspect compartments
     ├─► Notifications    approver topic, events topic
     ├─► Email Delivery   per-user mail (SMTP STARTTLS)
     └─► Identity domain  token exchange: subject JWT ──► RPST (ext_email, ext_request_id)
Resource Scheduler ──invokes──► cb-sweeper (hourly by default)
```

## Controls

| Area | Control |
|---|---|
| Authentication | OIDC Authorization Code + PKCE (S256), `state` + `nonce`, ID token verified against domain JWKS (sig, iss, aud, exp). Require and verify MFA in the identity domain sign-on policy. OCI mode requires a verified email and matching UserInfo subject. Optional e-mail domain allow-list. |
| Sessions | Fernet-encrypted, authenticated cookie (`__Host-` prefix, `HttpOnly`, `Secure`, `SameSite=Lax`), 8 h absolute lifetime, stateless across replicas. |
| CSRF | Per-session token required in `X-CSRF-Token` on every state-changing call. |
| Authorisation | Enforced in `workflow.py` (not the UI). Approver/admin roles come from identity-domain group membership. Non-visible requests return 404 (no existence leak). |
| Separation of duties | Requester cannot approve own request (attempt is audited). Each approver counts once. Critical grants in OCI mode require a manager followed by a different administrator. Only local simulation supports an override. |
| Least privilege | Catalog allow-list; blocked escalation verbs; tenancy scope off by default; max 10 permissions and 12 h per request; open-request cap per user. |
| Policy injection | Statements are built only from catalog names (regex-checked) and validated OCIDs/emails/request ids. User free text never reaches a policy. |
| Grant binding | Each statement requires `request.principal.type`, `ext_request_id`, `ext_email` and the configured identity domain. The broker bounds the RPST lifetime by the approved grant expiry. |
| Expiry | Enforced by IAM (timestamp condition) **and** by the `cb-sweeper` function (Resource Scheduler), which deletes the policy and schedules secret deletion. A NoSQL lease prevents overlapping runs. |
| Credentials | New RSA-2048 key per grant; stored only in Vault (HSM master key); RPST minted on retrieval, refreshed when < 10 min left; owner-only retrieval, capped, audited, notified; responses `Cache-Control: no-store`. |
| Broker identity | Functions resource principal (RPST). Policies match the two function OCIDs directly. `request.permission` filters: policy create/delete only; WORM bucket create/read only; NoSQL rows only (no DDL); vault/key conditions by OCID. API Gateway may invoke functions only in the broker compartment. |
| Concurrency | NoSQL conditional writes (row version / `if_match`); a double-approve race cannot provision twice. WORM sequence numbers are claimed with `If-None-Match: *`. |
| Audit / integrity | Audit records are written to an object `chain/<seq>.json` in the WORM bucket, SHA-256 linked to its predecessor; NoSQL holds only an index. State updates and audit writes are separate operations. Verification reads WORM objects and the sweeper re-verifies the tail every run and raises `audit.integrity_failed`. Request state history is kept on each request. |
| Web hardening | Strict CSP (`script-src 'self'`, no inline), `frame-ancestors 'none'`, HSTS, nosniff, no-referrer, COOP/CORP. No third-party scripts. React renders text values. |
| Abuse | Per-user rate limits (stricter for writes and credential retrieval); put WAF / ingress limits in front too. |
| Runtime | Functions in a private subnet without ingress; egress 443/587 only; config holds Vault secret OCIDs, not secrets. Admin settings changes are audited. |

## Threats considered

| Threat | Mitigation |
|---|---|
| Stolen session cookie | Short lifetime, `HttpOnly`/`Secure`, CSRF token separate from cookie; retrieval sends an email notice. |
| Phished approver clicks an email link | Links only open the portal; deciding needs a signed-in approver session. |
| Requester self-approves via second account | Identity domain lifecycle + e-mail binding; dual approval for critical risk; full audit. |
| Credential leaked after use | Policy deleted at expiry/revoke; RPST without a matching policy has no permissions. Token lifetime ≤ 12 h. |
| Broker compromise | Policy creation and deletion are powerful permissions. Application checks cannot constrain a compromised function; audit bucket is write-once; JWT key in HSM (no export). Monitor `cred-broker-*` policy creation with Cloud Guard / Events. |
| Broker down at expiry | IAM timestamp condition still ends access. |
| Audit tampering | Retention rule (lock must be configured and verified) + create-only IAM + hash chain + scheduled verification. |

## Things to verify in your tenancy before go-live

* RPST exchange parameters (`requested_token_type=urn:oci:token-type:oci-rpst`, `res_type`, `claimPropagations`) and the
  exact `ext_` claim naming. The feature is new and documented mainly in an Oracle A-Team post; the broker sends both
  `email`/`request_id` and pre-prefixed `ext_email`/`ext_request_id` claims to cover either convention.
* That the OCI CLI accepts an RPST through `security_token_file` + `key_file` with `--auth security_token`
  (it does for UPSTs). If not, use the SDK `SecurityTokenSigner` pattern.
* That the `groups` claim is present in ID tokens (or userinfo) for your confidential app; otherwise enable it in the app's token settings.
* `request.permission` names used in the broker's own policy (`POLICY_CREATE`, `OBJECT_CREATE`, ...).
