# OCI Credential Broker security review

**16 December 2026 — Hold production release pending tenancy validation.**

This review covers the local application, credential lifecycle, approval workflow, selected Terraform controls, build and dependencies. No organizational control baseline or live tenancy evidence was supplied. This is a code review and local verification record. It does not certify compliance.

## Changes and rollout

| Area | Change | Rollout impact |
| --- | --- | --- |
| Identity | Owner access requires the stored subject and email. UserInfo must match the signed subject. OCI sign-in requires verified email. Sessions carry the mode, domain and client ID. | Existing sessions require sign-in. Verify that the domain supplies a stable, unique subject and boolean `email_verified`. Keep request stores isolated by issuer. |
| Approval | In production a critical request requires a manager and a separate administrator. Checks compare both subject and email. Admin override and disabling dual approval remain available only in simulation. | Resubmit partially approved requests that lack approver subjects and old critical requests configured for one approval. |
| Grant lifetime | The IAM policy explicitly limits UTC time. Provisioning regenerates conditions using the approved expiry, including shortened durations and extensions. | Existing deployed policies remain unchanged. Reconcile active grants before rollout. Refresh old previews. |
| Scope | The configured NoSQL and secret compartments, their ancestors and the tenancy root are excluded. Scope eligibility is checked again for decisions and retrieval. | Put workloads in separate compartments. Review existing grants and revoke any that should end immediately. A scope change alone cannot invalidate credentials already issued. |
| Deployment | Functions require OCI mode and resource principals. Bootstrap credentials require Vault references. The gateway policy targets the API function and the sweeper loses policy creation. | Validate the revised IAM statements before deployment. Build the UI with Node 24 and use Python 3.12 for managed Functions packaging. |

## Release checks

| Priority | Remaining exposure | Evidence required |
| --- | --- | --- |
| High | The API can create policies and both functions can delete policies within the configured scope. The grant name and tags are application conventions. Both functions still share broad secret and signing privileges. | Security owner reviews effective permissions, isolates the managed workload scope, separates bootstrap secrets and signing privileges where feasible, and confirms independent alerts for policy changes. Verify the gateway can invoke only the API and the schedule only the sweeper. |
| High | Group membership is cached in stateless cookies for up to eight hours by default. Logout clears the browser cookie. Manager assignments use email. | Verify MFA and role removal, prove a suitable revocation window, and provide emergency invalidation. Review manager assignments before email reuse. Confirm global approver access to requests, audit records and revocation is authorized. |
| High | RPST claims are inspected from the TLS exchange or Vault without local signature verification. OCI performs authorization. | In an isolated tenancy verify the trust issuer, domain, signing key, request and email claims, approved scope, CLI behavior, expiry and revocation. Check for overlapping IAM grants. Account for IAM timing and propagation. |
| High | State changes and audit writes are separate. Cleanup failures can require intervention. The retention lock is optional by default. | Reconcile IAM policies, Vault secrets, NoSQL and audit records after interrupted operations. Verify retention lock status, alert delivery, scheduled cleanup, restoration and integrity checks. Obtain retention approval before locking. |
| Medium | Rate limits are local to each replica. The gateway adapter relies on forwarded IP headers. | Verify ingress overwrites untrusted headers, enforces body and traffic limits, and excludes cookies, authorization codes, keys and tokens from logs. |
| Medium | Transitive Python packages and container images can change across builds. The UI dependencies changed major versions. | Pin the approved artifact and build inputs, scan the deployed image and run browser smoke tests for login, approval, retrieval and logout. |

## Local verification

- 43 tests passed with simulated OCI services, including complete frontend streaming through the gateway adapter. Starlette warned about its HTTPX test client integration.
- The Vite production build passed. npm audit and pip-audit reported no known vulnerabilities in the checked dependency sets on the review date.
- The Linux x86 Python 3.12 Functions archive built successfully. Its application files and handler matched the working tree.
- All 18 Terraform files in `deploy/terraform` parsed as HCL. Terraform provider validation, plan and apply were outside the completed checks. See [the deployment record](PRODUCTION_DEPLOYMENT.md) for subsequent production changes and gateway verification. Signed-in browser testing remains outstanding.

The [OpenID Connect UserInfo rules](https://openid.net/specs/openid-connect-core-1_0.html#UserInfoResponse) define the subject comparison. [Oracle's time-based policy guidance](https://docs.oracle.com/en-us/iaas/Content/Identity/policies/scoping-policy-by-time.htm) describes the UTC condition and recommends allowing for a five-minute evaluation difference.
