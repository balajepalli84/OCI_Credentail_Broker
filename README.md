# OCI Credential Broker

Just-in-time, approval-based, short-lived access to Oracle Cloud Infrastructure, running entirely
serverless: **API Gateway → OCI Functions → NoSQL Database**, with every transaction written to a
**retention-protected Object Storage bucket** (locking is configurable).

Users sign in with the broker's **dedicated OCI IAM identity domain**, pick a compartment (synced live from
IAM), verbs and resource families / types, and justify the request. Approvers are notified via
**OCI Notifications**, decide in the portal, and on approval the broker **dynamically creates a
time-bound IAM policy** bound to an **RPST** (workload identity federation) whose claims carry the
requester's e-mail and request id. The user gets a copy-paste OCI CLI profile.

## Watch the workflow

In this 2:37 walkthrough, Alice investigates a failed nightly billing export using temporary access
to OCI Object Storage. Follow a request from manager setup and approval through credential
generation, CLI use, early revocation, and audit. The video shows how to set up temporary credentials
with **PowerShell**, **macOS/Linux**, or **manual token and PEM setup**.

https://github.com/user-attachments/assets/fd561353-dfff-49ae-b23a-533f1c27b38b

The portal runs in [local demo mode](#run-locally-on-windows) and the terminal output is illustrative.

## How it works

```mermaid
sequenceDiagram
  actor U as Requester
  participant G as API Gateway
  participant F as cb-api Function (resource principal)
  participant N as NoSQL (state)
  participant W as WORM bucket
  participant D as Identity domain
  actor A as Approver group
  participant O as IAM / Vault / KMS / ONS / Email
  U->>D: Sign in (OIDC + PKCE, MFA)
  U->>G: Request verb + family/type, compartment, duration, justification
  G->>F: Invoke
  F->>N: cb_requests row (status=pending, history)
  F->>W: chain/<seq>.json (hash-linked)
  F->>O: ONS approver topic → email to approvers
  A->>G: Approve / deny (SoD, manager then admin, explicit admin override in dev only)
  F->>N: Conditional update (ETag) → active
  F->>O: Create policy: Allow any-user to <verb> <res> in compartment ... where ext_request_id, ext_email and identity domain
  F->>O: New key pair → Vault secret; email requester (approved / denied + reason)
  U->>G: Get credentials
  F->>O: KMS-sign subject JWT {ext_email, ext_request_id}
  F->>D: Token exchange JWT → RPST
  F-->>U: Profile + key + token (copy-paste script)
  Note over F,O: cb-sweeper (Resource Scheduler, hourly): delete expired policies,<br/>destroy secrets, time out approvals, sync compartments, verify WORM chain
```

## Run locally on Windows

Install Git, Node.js 24 with npm, and Python 3.11 or 3.12. Open PowerShell at the repository root. Local mode uses simulated OCI services and local identities.

```powershell
Push-Location frontend
npm ci
npm run build
Pop-Location
Set-Location backend
py -3.11 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements-dev.txt
$env:CB_MODE = "dev"
.\.venv\Scripts\python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8080
```

If using Python 3.12, substitute `py -3.12` in the environment creation command. Open [the local portal](http://127.0.0.1:8080). The backend serves the built UI and keeps simulated state under `backend/.devdata/`. Use Ctrl+C to stop it.

### Try one complete request

1. Sign in as **Carol** (admin). Open **Admin → Compartments → Compartment chain rules**. Select the **prod** chain, enter `bob@acme.dev` under managers, and save. Repeat for any additional chains Bob should manage. Manager assignments include descendants. An unassigned manager starts with an empty approval queue.
2. Sign in as **Alice** (requester). Under **Request access**, choose **acme / prod / data-prod**, request **read** on **object-family**, select one or more regions, enter a business justification, and submit. Copy the request ID.
3. Sign in as **Bob** (manager). Open **Approvals → Waiting**, expand Alice’s request, enter a decision justification, and approve. For a multi-level request, Carol must complete final approval. Alternatively, Carol can use **Override manager and approve** before the first approval. Self-approval is blocked.
4. As Alice, open the active grant under **My requests** and retrieve credentials. Local credentials simulate the exchange. An OCI deployment produces the usable CLI profile. Use **Audit** to find the request ID and inspect its recorded events.
5. To restrict a subtree, Carol can select its chain root and save **Restrict this chain**. New requests and pending approvals are blocked there, below it, and at broader scopes that would include it. Existing active grants retain their expiry.

### Run tests

From `backend/`, with dependencies installed:

```powershell
.\.venv\Scripts\python.exe -m pytest -q
```

For UI development, run `npm run dev` from `frontend/` in a second terminal while the backend is running. The Vite server proxies API and authentication requests to port 8080.

## Deploy a new broker to OCI

Use Python **3.12**, `uv`, Terraform 1.7+, a configured OCI profile, and an account authorized to provision the resources in the [deployment guide](docs/SETUP_OCI.md). Run these commands from the repository root after building the frontend.

```powershell
py -3.12 deploy/build-function-archive.py
Set-Location deploy/terraform
Copy-Item terraform.tfvars.example terraform.tfvars
```

Edit `terraform.tfvars` with the deployment region, home region if different, tenancy and broker compartment OCIDs, allowed client CIDRs, and notification addresses. Set `oci_profile` and `oci_auth` for your configured authentication method. Keep `function_archive` pointed at the ZIP generated above. Terraform state contains secret values. Configure a protected state backend before applying. For an existing deployment, use its established state and variables.

```powershell
terraform init
terraform plan -out=broker.tfplan
terraform apply broker.tfplan
$brokerUrl = (terraform output -raw broker_url).TrimEnd('/')
Invoke-RestMethod "$brokerUrl/healthz"
```

The health response should contain `ok: true`. Open the broker URL, configure identity-domain group memberships, confirm the intended notification subscriptions, and assign manager chains in **Admin** before testing a live request. See the [OCI setup guide](docs/SETUP_OCI.md) for identity, notification and federation details.

## Layout

```
frontend/              React 18 + Vite UI (built into backend/app/static)
backend/app/
  main.py              HTTP routes (FastAPI), OIDC, JWKS
  gateway.py           API Gateway → ASGI bridge used by the function
  workflow.py          state machine + every authorisation rule, sweeper
  admin.py             runtime guardrails, compartment catalog sync
  store.py             NoSQL tables (conditional writes), WORM blob store
  audit.py             global hash chain in the WORM bucket + NoSQL index
  catalog.py / data/   verb + family/type allow-list, blocked escalations, templates
  policy.py            IAM statement builder (time-, RPST- and email-bound)
  credentials.py       key pairs, JWT → RPST exchange, Vault, CLI profile scripts
  jwt_issuer.py        subject-JWT signing with an HSM key (KMS Sign)
  iam.py               policy create/delete, compartment directory
  notify.py            ONS topics + Email Delivery
functions/             func.py (cb-api / cb-sweeper), Dockerfile
deploy/terraform/      VCN, API Gateway, Functions, NoSQL, WORM bucket, Vault/KMS, ONS,
                       Email Delivery, identity domain apps/groups, Resource Scheduler, IAM
deploy/identity/       Identity Propagation Trust (JWT → RPST)
docs/                  SETUP_OCI.md, SECURITY.md, RESEARCH.md
```
