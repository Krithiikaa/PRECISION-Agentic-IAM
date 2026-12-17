### 2.1 IAM API (uvicorn `app.main:app`, :8000): 109 APIRoutes in 17 routers, mounted in main.py:381-400
Counts: GET 64 · POST 42 · PUT 2 · DELETE 1. 89 routes are guarded: 82 with an inline op, plus 7 through the module-level constants `EXECUTION_GUARD`=`loan_execution_read` (loan_workflows.py:139) and `REVIEW_GUARD`=`kyc_review` (customers.py:51), both maker/officer-attribute targets. 20 routes are unguarded by design (see §2.4).

| M | Path | Handler file:line | Auth (op) | Purpose / notable codes |
|---|---|---|---|---|
|GET|/health|health.py:29|public|DB/LLM/keystore status, dev-key flag; always 200|
|GET|/ready|health.py:55|public|200 only if DB and LLM usable, else 503|
|POST|/api/v1/agents|agents.py:65|agent_create|Register agent (DID, key, DID doc); 201, 409 dup slug|
|GET|/api/v1/agents|agents.py:89|identity_read|List agents (status, type, capability filters)|
|GET|/api/v1/agents/did/{did}|agents.py:109|identity_read|Agent by DID plus credentials|
|GET|/api/v1/agents/did/{did}/credentials|agents.py:115|credential_read|Wallet inventory (`include_document`)|
|GET|/api/v1/agents/did/{did}/did-document|agents.py:135|public|Resolve DID doc|
|GET|/api/v1/agents/{agent_id}|agents.py:141|identity_read|Agent by UUID|
|GET|/api/v1/agents/{agent_id}/credentials|agents.py:149|credential_read|Credential inventory|
|GET|/api/v1/agents/{agent_id}/did-document|agents.py:158|public|DID doc by UUID|
|POST|/api/v1/agents/{agent_id}/sign|agents.py:164|identity_sign|Sign with a registry-custodied key (S-6 fix)|
|POST|/api/v1/agents/{agent_id}/status|agents.py:184|agent_status_change|Suspend, reactivate or terminate|
|GET|/api/v1/agents/{agent_id}/audit|agents.py:197|audit_read|Agent's audit events|
|POST|/api/v1/agents/did/{did}/delegations|agents.py:221|agent_spawn|Spawn sub, ephemeral or fork agent (subset authority)|
|GET|/api/v1/agents/did/{did}/lineage|agents.py:245|identity_read|Delegation chain up and down|
|PUT|/api/v1/agents/did/{did}/profile|agents.py:266|agent_profile_publish|Publish Agent-ID profile into DID doc|
|PUT|/api/v1/agents/did/{did}/endpoint|agents.py:292|agent_status_change|Set service endpoint in DID doc|
|POST|/api/v1/identity/sign|identity.py:32|identity_sign|Sign by DID (registry keys)|
|POST|/api/v1/identity/verify|identity.py:38|public (stateless)|Verify signature; 200 with valid:false|
|GET|/api/v1/credentials/issuers|credentials.py:117|credential_read|Issuer trust roots (public keys)|
|GET|/api/v1/credentials/issuers/{did}/did-document|credentials.py:137|public|Issuer DID doc|
|POST|/api/v1/credentials/issue|credentials.py:143|credential_issue|Mint VC; 404 unknown issuer or subject|
|POST|/api/v1/credentials/verify|credentials.py:166|public (stateless)|Verify VC; always 200|
|POST|/api/v1/credentials/verify-presentation|credentials.py:180|public (stateless)|Verify VP, holder proof and challenge|
|GET|/api/v1/credentials/challenge|credentials.py:194|public|Recorded single-use verifier nonce|
|POST|/api/v1/credentials/present|credentials.py:225|credential_present|Build VP for a registry-custodied holder|
|GET|/api/v1/credentials|credentials.py:240|credential_read|List VCs|
|GET|/api/v1/credentials/{credential_id:path}/status|credentials.py:257|credential_read|Status, seconds remaining|
|POST|/api/v1/credentials/{credential_id:path}/revoke|credentials.py:263|credential_revoke|Revoke; 409 if already revoked|
|GET|/api/v1/credentials/{credential_id:path}/verifications|credentials.py:271|credential_read|Verification history|
|GET|/api/v1/credentials/{credential_id:path}|credentials.py:292|credential_read|Signed VC plus summary|
|GET|/api/v1/audit|audit.py:26|audit_read|Query audit trail|
|POST|/api/v1/audit/events|audit.py:49|audit_ingest|Telemetry ingest from agents (signed; API.md is stale on this)|
|GET|/api/v1/audit/integrity|audit.py:94|audit_read|Verify chain, MACs and checkpoints now|
|GET|/api/v1/audit/integrity/checkpoints|audit.py:114|audit_read|Signed checkpoints and checkpoint public key|
|GET|/api/v1/events/stream|events.py:67|audit_read|**SSE**: tails audit_events by seq, `?replay=N`, keepalive|
|POST|/api/v1/authorize|authorization.py:147|pdp_query|PDP evaluation|
|POST|/api/v1/enforce|authorization.py:168|aem_enforce|Protected tool call through the AEM|
|GET|/api/v1/enforce/tools|authorization.py:197|identity_read|Protected-tool catalogue|
|GET|/api/v1/policies|authorization.py:209|policy_read|Policy lifecycle and drift|
|POST|/api/v1/policies/reload|authorization.py:216|policy_reload|Push policy set to OPA|
|POST|/api/v1/policies/{policy_id}/activate|authorization.py:227|policy_activate|Load one policy|
|POST|/api/v1/policies/{policy_id}/deactivate|authorization.py:237|policy_deactivate|Remove from OPA|
|GET|/api/v1/authorize/decisions|authorization.py:253|audit_read|Decision log|
|GET|/api/v1/authorize/health|authorization.py:292|public|Is OPA reachable|
|GET|/api/v1/hitl/config|hitl.py:189|public|OIDC PKCE bootstrap params (no secret)|
|GET|/api/v1/hitl/health|hitl.py:222|public|IdP reachable, authority present|
|GET|/api/v1/hitl/me|hitl.py:254|OIDC bearer checked in handler (no guard)|Caller identity; 400 IDENTITY_ERROR without a token|
|GET|/api/v1/hitl/approvals|hitl.py:283|approval_read|Approval queue|
|GET|/api/v1/hitl/approvals/{approval_id}|hitl.py:311|approval_view|One approval; records first view|
|POST|/api/v1/hitl/approvals/{approval_id}/decide|hitl.py:347|approval_decide|Human decision, then signed artifact, then PDP re-evaluation|
|POST|/api/v1/hitl/approvals/{approval_id}/cancel|hitl.py:400|approval_cancel|Withdraw pending|
|GET|/api/v1/hitl/authority/keys|hitl.py:424|public|Approval authority public key register|
|POST|/api/v1/hitl/authority/keys/rotate|hitl.py:463|approval_key_rotate|Rotate approval key|
|GET|/api/v1/hitl/humans|hitl.py:493|approval_read|Humans who have authenticated|
|GET|/api/v1/loans|loans.py:66|loan_read|Applications (synthetic labelled)|
|GET|/api/v1/loans/{application_id}|loans.py:73|loan_read|One application|
|POST|/api/v1/loans/{application_id}/amount|loans.py:82|loan_amend|Restate amount (core-banking principal)|
|POST|/api/v1/jit/request|jit.py:101|jit_request|Request mandate (full PDP first)|
|GET|/api/v1/jit|jit.py:135|grant_read|Mandates for an agent|
|GET|/api/v1/jit/keys|jit.py:166|public|JIT authority public key register|
|GET|/api/v1/jit/{grant_id}|jit.py:189|grant_read|Mandate, artifact and uses|
|POST|/api/v1/jit/{grant_id}/revoke|jit.py:204|jit_revoke|Revoke one|
|POST|/api/v1/jit/agents/{agent_did}/revoke|jit.py:231|jit_revoke|Revoke all for an agent|
|POST|/api/v1/jit/keys/rotate|jit.py:261|jit_key_rotate|Rotate JIT key|
|POST|/api/v1/jit/sweep|jit.py:279|jit_revoke|Expire overdue grants|
|POST|/api/v1/a2a/transactions|a2a.py:112|a2a_submit (target = envelope receiver)|Submit signed envelope; refusal is 200 with accepted:false|
|GET|/api/v1/a2a/transactions|a2a.py:141|grant_read|List by sender or receiver|
|GET|/api/v1/a2a/instructions|a2a.py:173|grant_read|Demo payment instructions|
|GET|/api/v1/a2a/health|a2a.py:180|public|A2A config and ledger counts|
|GET|/api/v1/a2a/transactions/{transaction_id}|a2a.py:212|grant_read|One transaction plus attempts|
|POST|/api/v1/a2a/instructions/{instruction_id}/amount|a2a.py:235|loan_amend|Amend instruction amount|
|POST|/api/v1/a2a/sweep|a2a.py:314|a2a_administer|Expire overdue transactions|
|GET|/.well-known/oauth-protected-resource|mcp.py:134|public|RFC 9728 metadata|
|GET|/mcp|mcp.py:145|MCP|Always 405 (no server SSE stream)|
|DELETE|/mcp|mcp.py:164|MCP bearer|Terminate session; 204, 403 Origin, 401|
|POST|/mcp|mcp.py:213|MCP bearer|JSON-RPC (initialize, tools/list, tools/call); check order Origin(403) → Accept → token(401 + WWW-Authenticate) → MCP-Protocol-Version(400) → parse(400, batches refused) → session(400/404) → dispatch; 202 for notifications, 415, 500|
|GET|/api/v1/security/trust|security.py:63|audit_read|Trust overview|
|GET|/api/v1/security/trust/{did:path}|security.py:75|audit_read|Trust for one agent|
|GET|/api/v1/security/alerts|security.py:85|audit_read|Alerts|
|POST|/api/v1/security/detector/run|security.py:99|anomaly_scan|Run detector now|
|GET|/api/v1/security/sessions/{did:path}|security.py:109|audit_read|Session state|
|GET|/api/v1/security/impact/{did:path}|security.py:115|audit_read|Blast-radius preview|
|GET|/api/v1/security/incidents|security.py:124|audit_read|Incidents|
|GET|/api/v1/security/incidents/{incident_id}|security.py:131|audit_read|One incident|
|POST|/api/v1/security/incidents|security.py:138|incident_contain|Contain agent (kill switch)|
|POST|/api/v1/security/incidents/{incident_id}/reinstate|security.py:151|incident_reinstate|Reinstate after review; 409|
|POST|/api/v1/loan-workflows|loan_workflows.py:70|loan_workflow_submit|Submit loan into agent workflow (Idempotency-Key)|
|GET|/api/v1/loan-workflows|loan_workflows.py:101|loan_read|List workflows|
|GET|/api/v1/loan-workflows/{workflow_id}|loan_workflows.py:107|loan_read|One workflow|
|GET|/api/v1/loan-workflows/{workflow_id}/transitions|loan_workflows.py:116|loan_read|Transition history|
|GET|/api/v1/loan-workflows/{workflow_id}/events|loan_workflows.py:144|loan_execution_read (EXECUTION_GUARD)|Persisted execution events (`after_seq`)|
|GET|/api/v1/loan-workflows/{workflow_id}/events/stream|loan_workflows.py:157|loan_execution_read (EXECUTION_GUARD)|**SSE**: `id:` = audit seq, Last-Event-ID resume, `event: workflow` on version change|
|POST|/api/v1/customers|customers.py:106|customer_onboard|Onboard customer (maker)|
|POST|/api/v1/customers/{customer_id}/documents|customers.py:118|customer_onboard|Upload KYC document|
|GET|/api/v1/customers|customers.py:130|customer_read|List customers|
|GET|/api/v1/customers/{customer_id}|customers.py:139|customer_read|Customer, KYC and screenings|
|GET|/api/v1/customers/{customer_id}/documents/{document_id}/content|customers.py:145|kyc_document_read|Open document bytes (records opened_by)|
|POST|/api/v1/customers/{customer_id}/documents/{document_id}/review|customers.py:163|kyc_review (REVIEW_GUARD)|Review a document (checker)|
|POST|/api/v1/customers/{customer_id}/screenings|customers.py:173|kyc_review|Re-screen against sanctions|
|POST|/api/v1/customers/{customer_id}/screenings/{screening_id}/disposition|customers.py:179|kyc_review|Dispose a POTENTIAL_MATCH|
|POST|/api/v1/customers/{customer_id}/verify|customers.py:189|kyc_review|KYC_VERIFIED (maker ≠ checker)|
|POST|/api/v1/customers/{customer_id}/reject|customers.py:199|kyc_review|KYC_REJECTED|
|GET|/api/v1/sanctions/lists|sanctions.py:26|sanctions_read|Loaded UN/OFAC lists and provenance|
|POST|/api/v1/sanctions/refresh|sanctions.py:36|sanctions_refresh|Download lists and re-screen open customers|
|GET|/api/v1/console/overview|console.py:59|audit_read|Console dashboard aggregate|
|GET|/api/v1/console/health|console.py:136|audit_read|Dependency health (DB, Redis, OPA, Keycloak, LLM)|
|GET|/api/v1/console/mcp|console.py:220|audit_read|MCP activity|
|GET|/api/v1/console/telemetry|console.py:262|audit_read|Measured host and process figures from /proc|

