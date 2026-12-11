# How other credential brokers work, and what we borrowed

Research done 2026-12-08 for the OCI Credential Broker. Vendor pages are partly
marketing; the comparison is about patterns, not a feature benchmark.

## Products reviewed

| Product | Model | Ideas we adopted |
|---|---|---|
| **AWS TEAM** (Temporary Elevated Access Management, AWS sample on IAM Identity Center) | Self-service request → approver group → time-bound permission-set assignment; auto-revoke; audit in CloudTrail | Request form with account/scope + permission + duration + justification + ticket; approver groups; max duration per request; requester cannot approve; session audit trail |
| **Microsoft Entra PIM** | "Eligible" roles activated just in time, with approval, MFA, justification, max activation window, access reviews | Justification and ticket fields; activation window enforced by the platform; approver can shorten; notification on activation; pending-approval expiry |
| **HashiCorp Vault** (dynamic secrets engines) | Short-lived, leased credentials generated per request and revoked on lease expiry | Credentials minted per request, never reused; lease = grant window; revoke destroys both the permission and the secret |
| **CyberArk Secure Cloud Access / Britive** | Zero standing privileges (ZSP); JIT elevation into native cloud IAM; policy created on approval and removed after | Grant implemented as a native IAM policy created on approval and deleted at expiry; nothing standing in between |
| **ConductorOne / Opal / Sym / Indent** | Self-service requests in web/Slack/CLI; risk-based approval routing; auto-expiry | Risk scoring (verb × service sensitivity × scope × duration); higher-risk requests need two approvers; events topic for chat-ops integration |
| **Teleport Access Requests** | Role requests reviewed by N approvers; short-lived certificates bound to the approved request | Credential is cryptographically tied to the request id (RPST `ext_request_id` claim + policy condition); multi-reviewer threshold |
| **OCI Workload Identity Federation** (Oracle, 2025–2026) | External JWT → UPST/RPST via Identity Propagation Trust; up to three claims propagated into the RPST as `ext_*` and usable in IAM policy conditions | Broker is the JWT issuer (HSM-signed), RPST carries `ext_email` and `ext_request_id`, and policies match on them |

## Best practices that shaped the design

1. **Zero standing privileges.** Nothing exists before approval; everything is deleted at expiry.
2. **Time-bound by the platform, not just by a cron job.** Every policy statement has
   `request.utc-timestamp before '<expiry>'`, so OCI stops honouring it even if the broker is down.
3. **Bind the credential to the approval.** Policy conditions require the RPST's
   `ext_request_id` claim, so a credential minted for one request can never use another's grant.
4. **Least privilege by construction.** Requests are assembled from an allow-list catalog (verbs,
   families, resource types); escalation paths (`manage policies`, `use groups`, `manage all-resources`, ...) are blocked.
5. **Separation of duties.** Requester ≠ approver; approvals are recorded per person; critical requests need two.
6. **Approve in the portal, never from the email.** Emails carry context and a link only. No one-click approve links
   (mail scanners follow links, and email is not an authenticated channel). Credentials are never emailed.
7. **Short-lived, per-request credentials.** New key pair per grant; RPST lifetime ≤ 12 h; refreshed on demand
   within the window; secret destroyed on expiry/revoke.
8. **Owner-only retrieval with notice.** Only the requester can retrieve; every retrieval is audited and triggers a
   security-notice email; a per-grant retrieval cap.
9. **Immutable, tamper-evident audit.** Hash-chained events in a retention-locked bucket plus a log stream.
10. **Expiring requests.** Pending requests time out (default 24 h) so stale approvals can't be granted later.
11. **Self-service UX.** One page to request, live policy preview, clear status, and a copy-paste CLI profile.
