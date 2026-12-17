# Evidence dossier E: data model, API inventory, tech stack, configuration, deployment

Repo: `/home/krithiii/Downloads/Precision-August/AGENTIC-IAM-V1-GPT` (branch `main`, HEAD `29d34c0` plus an uncommitted working tree. Phase 13a files are untracked: `kyc.py` model, migration `f13a2c7d9e41`, routes `customers.py` and `sanctions.py`, `app/kyc/`, `workflows/execution.py`, `scripts/phase13a_gate.py`, `scripts/refresh_sanctions.py`, `policies/control_plane/kyc.rego`).
Method: static reading only. Models and routes were extracted with an AST walker over the source files; nothing from the app was imported. Every file:line below points at the class, decorator or assignment.

---------------------------------------------------------------------------------------------------

## 1. DATABASE

### 1.0 Conventions (backend/app/db/base.py, models/agent.py)
- PostgreSQL 16 accessed through SQLAlchemy 2.0 async with the `psycopg` 3 driver (`app/db/database.py` normalises `postgresql://` to `postgresql+psycopg://`).
- `JSONType` = `JSON().with_variant(JSONB, "postgresql")`, so every column shown as JSON below is **JSONB** on PostgreSQL.
- Enums use `_enum()` = `Enum(native_enum=False, length=32)`. That gives **VARCHAR(32) + CHECK**, with no PG ENUM types. The exception is `session_state` at VARCHAR(48).
- `+TS` means the TimestampMixin columns `created_at` and `updated_at`, both TIMESTAMPTZ NOT NULL with `server_default now()`.
- Naming convention: `ix_%(column_0_label)s`, `uq_%(table)s_%(col)s`, `ck_%(table)s_%(name)s`, `fk_%(table)s_%(col)s_%(reftable)s`, `pk_%(table)s`.
- Key flags: PK, FK→table.col, UQ = unique, IX = indexed, NN = NOT NULL. Columns without NN are nullable, except PKs.
- Alembic `env.py` sets `target_metadata = Base.metadata` and `compare_type=True`, and takes its URL from `get_settings().database_url`.

### 1.1 Table catalogue: 51 tables in 15 model files, all created by migrations

| # | table | model class (file:line) | domain | purpose |
|---|---|---|---|---|
|1|agents|Agent (agent.py:65)|identity|Agent identity: slug, DID, type, status, capabilities, lineage|
|2|agent_keys|AgentKey (agent.py:109)|identity|PUBLIC key material plus an opaque keystore locator (private keys are never stored)|
|3|did_documents|DIDDocument (agent.py:140)|identity|Resolvable DID Document per agent (1:1)|
|4|agent_relationships|AgentRelationship (agent.py:154)|identity|Delegation edges parent→child (DELEGATES)|
|5|issuer_identities|IssuerIdentity (credential.py:47)|credentials|Credential-issuing authorities and their public keys|
|6|credentials|Credential (credential.py:73)|credentials|Signed VC document (immutable)|
|7|credential_status|CredentialStatus (credential.py:104)|credentials|Mutable revocation/expiry state, deliberately kept outside the signed VC|
|8|credential_presentations|CredentialPresentation (credential.py:124)|credentials|Record of a holder's VP|
|9|credential_verification_events|CredentialVerificationEvent (credential.py:139)|credentials|One row per verification with a per-check breakdown|
|10|presentation_challenges|PresentationChallenge (challenge.py:39)|credentials|Verifier nonce ledger, single use (Phase 10)|
|11|ans_agents|ANSAgent (ans.py:67)|ans|Discovery registry entry (endpoint, status, liveness)|
|12|ans_capabilities|ANSCapability (ans.py:114)|ans|Capability index per agent|
|13|ans_agent_credentials|ANSAgentCredential (ans.py:131)|ans|Credentials an agent claimed at registration (an index, not a verdict)|
|14|ans_heartbeats|ANSHeartbeat (ans.py:154)|ans|Heartbeat history|
|15|ans_registration_proofs|ANSRegistrationProof (ans.py:167)|ans|Every signed registration attempt, accepted or rejected|
|16|ans_discovery_requests|ANSDiscoveryRequest (ans.py:199)|ans|Discovery query log|
|17|ans_discovery_results|ANSDiscoveryResult (ans.py:219)|ans|Per-candidate ranking and reasons for each query|
|18|policies|PolicyRecord (authorization.py:37)|authorization|PAP policy lifecycle (source sha, status)|
|19|authorization_decisions|AuthorizationDecisionRecord (authorization.py:65)|authorization|Append-only PDP decision log|
|20|control_plane_principals|ControlPlanePrincipal (controlplane.py:50)|control-plane|Machine administrators (DID, public key, roles)|
|21|control_plane_proofs|ControlPlaneProof (controlplane.py:75)|control-plane|Every presented X-CP-* request proof (nonce ledger)|
|22|human_principals|HumanPrincipal (hitl.py:96)|humans|OIDC humans seen (issuer+subject)|
|23|approval_requests|ApprovalRequest (hitl.py:129)|hitl|Request for a human decision plus the signed artifact|
|24|approval_signoffs|ApprovalSignoff (hitl.py:225)|hitl|One row per human decision (enforces the two-person rule)|
|25|approval_authority_keys|ApprovalAuthorityKey (hitl.py:287)|hitl|Approval-authority signing-key register (public part only)|
|26|jit_grants|JITGrant (jit.py:71)|jit|Time- and use-bounded signed mandate|
|27|jit_grant_uses|JITGrantUse (jit.py:216)|jit|Each spend against a mandate's budget|
|28|jit_authority_keys|JITAuthorityKey (jit.py:260)|jit|JIT-authority signing-key register|
|29|a2a_transactions|A2ATransaction (a2a.py:104)|a2a|Signed agent-to-agent instruction and its lifecycle|
|30|a2a_transaction_attempts|A2ATransactionAttempt (a2a.py:326)|a2a|Every A2A submission, accepted or rejected|
|31|mcp_sessions|MCPSession (mcp.py:105)|mcp|MCP session bound to an agent and a token jti|
|32|mcp_invocations|MCPInvocation (mcp.py:172)|mcp|One tools/call: request, decision, result|
|33|agent_session_states|AgentSessionState (security.py:84)|sessions/trust|Global session state per agent (ACTIVE/REDUCED/LOCKOUT)|
|34|trust_signals|TrustSignal (security.py:105)|sessions/trust|Weighted, expiring risk signals|
|35|agent_trust|AgentTrust (security.py:119)|sessions/trust|Computed trust score and level per agent|
|36|security_alerts|SecurityAlert (security.py:130)|sessions/trust|Anomaly-detector alerts (dedup key)|
|37|security_incidents|SecurityIncident (security.py:156)|sessions/trust|Containment / reinstatement incidents|
|38|detector_cursors|DetectorCursor (security.py:183)|sessions/trust|Detector's audit-seq cursor|
|39|audit_events|AuditEvent (audit.py:21)|audit|Audit trail (append-only trigger, HMAC)|
|40|audit_chain|AuditChainEntry (audit.py:55)|audit|Hash-chain link per audit event (append-only)|
|41|audit_checkpoints|AuditCheckpoint (audit.py:84)|audit|Ed25519-signed chain heads (append-only)|
|42|loan_applications|LoanApplicationRecord (loan.py:46)|banking/loan|Loan application|
|43|loan_documents|LoanDocumentRecord (loan.py:65)|banking/loan|Supporting-doc hashes|
|44|loan_workflows|LoanWorkflowRecord (loan.py:78)|banking/loan|Durable workflow state, lease and idempotency|
|45|loan_workflow_transitions|LoanWorkflowTransition (loan.py:112)|banking/loan|Ordered state transitions|
|46|customers|Customer (kyc.py:47)|kyc|Bank customer master record (PII)|
|47|kyc_documents|KycDocument (kyc.py:89)|kyc|Uploaded KYC evidence, **stored as bytes in the DB**|
|48|kyc_reviews|KycReview (kyc.py:117)|kyc|Append-only log of KYC officer actions|
|49|sanctions_lists|SanctionsList (kyc.py:134)|kyc|Downloaded UN/OFAC list provenance|
|50|sanctions_entries|SanctionsEntry (kyc.py:157)|kyc|Parsed list entries|
|51|sanctions_screenings|SanctionsScreening (kyc.py:173)|kyc|Screening result and officer disposition|

Domain counts: identity 4, credentials 6, ans 7, authorization 2, control-plane 2, humans/hitl 4, jit 3, a2a 2, mcp 2, sessions/trust 6, audit 3, loan 4, kyc 6. No rate-limit table exists: rate limiting is held in Redis only.

### 1.2 Full column inventory (ERD-ready)
Format: `col TYPE flags`. All UUID PKs use `default uuid4`.

**IDENTITY**
```
agents  +TS
  id UUID PK | slug VARCHAR(64) NN UQ | did VARCHAR(255) NN UQ IX | name VARCHAR(128) NN
  agent_type VARCHAR(32)/enum{COORDINATOR,KYC,RISK,FRAUD,DECISION,HELPER,DOCUMENT_VERIFICATION} NN
  purpose TEXT | controller_did VARCHAR(255) NN | owner VARCHAR(128)
  status VARCHAR(32)/enum{PROVISIONING,ACTIVE,SUSPENDED,TERMINATED} NN IX default PROVISIONING
  endpoint VARCHAR(512) | capabilities JSONB NN | agent_metadata JSONB NN
  parent_agent_id UUID FK→agents.id ON DELETE SET NULL, IX
  expires_at TIMESTAMPTZ | terminated_at TIMESTAMPTZ | last_activity_at TIMESTAMPTZ
agent_keys  +TS        IX(agent_id,status)
  id UUID PK | agent_id UUID NN FK→agents.id CASCADE | kid VARCHAR(320) NN UQ
  algorithm VARCHAR(32) NN default Ed25519 | public_key_multibase VARCHAR(128) NN | public_key_b64 VARCHAR(128) NN
  keystore_backend VARCHAR(32) NN | keystore_ref VARCHAR(512) NN (locator, not a secret)
  status VARCHAR(32)/enum{ACTIVE,ROTATED,REVOKED} NN | rotated_at TIMESTAMPTZ
did_documents  +TS
  id UUID PK | agent_id UUID NN UQ FK→agents.id CASCADE (1:1) | did VARCHAR(255) NN UQ IX
  document JSONB NN | version INTEGER NN default 1
agent_relationships  +TS   UQ(parent_agent_id,child_agent_id,relationship_type)=uq_agent_relationship
  id UUID PK | parent_agent_id UUID NN IX FK→agents.id CASCADE | child_agent_id UUID NN IX FK→agents.id CASCADE
  relationship_type VARCHAR(32) NN default DELEGATES | expires_at TIMESTAMPTZ
```
**CREDENTIALS**
```
issuer_identities  +TS
  id UUID PK | slug VARCHAR(64) NN UQ | did VARCHAR(255) NN UQ IX | name VARCHAR(128) NN | kid VARCHAR(320) NN UQ
  algorithm VARCHAR(32) NN | public_key_multibase VARCHAR(128) NN | public_key_b64 VARCHAR(128) NN
  keystore_backend VARCHAR(32) NN | keystore_ref VARCHAR(512) NN | did_document JSONB NN
  status VARCHAR(32)/enum{ACTIVE,RETIRED} NN
credentials  +TS     IX(subject_did,credential_type), IX(issuer_did)
  id UUID PK | credential_id VARCHAR(128) NN UQ IX | issuer_did VARCHAR(255) NN | subject_did VARCHAR(255) NN IX
  credential_type VARCHAR(64) NN | claims JSONB NN | document JSONB NN (full signed VC) | proof JSONB NN (signature)
  issued_at TIMESTAMPTZ NN | expires_at TIMESTAMPTZ NN IX
credential_status
  credential_id VARCHAR(128) PK FK→credentials.credential_id CASCADE (1:1)
  status VARCHAR(32)/enum{ACTIVE,REVOKED,EXPIRED} NN IX | revoked_at TIMESTAMPTZ | revocation_reason VARCHAR(256) | updated_at TIMESTAMPTZ NN
credential_presentations
  id UUID PK | presentation_id VARCHAR(128) NN UQ | holder_did VARCHAR(255) NN IX | credential_ids JSONB NN
  challenge VARCHAR(128) | domain VARCHAR(255) | document JSONB NN (signed VP) | created_at TIMESTAMPTZ NN
credential_verification_events      IX(credential_id,occurred_at)
  id UUID PK | occurred_at TIMESTAMPTZ NN IX | credential_id VARCHAR(128) IX | presentation_id VARCHAR(128) IX
  issuer_did VARCHAR(255) | subject_did VARCHAR(255) IX | credential_type VARCHAR(64) | verifier VARCHAR(128)
  request_id VARCHAR(128) | valid BOOLEAN NN | reason VARCHAR(64) NN | detail TEXT | checks JSONB NN
presentation_challenges  +TS   IX(expires_at,consumed_at)
  id UUID PK | challenge VARCHAR(128) NN UQ IX | domain VARCHAR(128) IX | issued_at TIMESTAMPTZ NN
  expires_at TIMESTAMPTZ NN | consumed_at TIMESTAMPTZ | consumed_by VARCHAR(255) | presentation_id VARCHAR(128)
```
**ANS**
```
ans_agents  +TS      IX(status,organization_did), IX(last_seen)
  id UUID PK | did VARCHAR(255) NN UQ IX | name VARCHAR(128) NN | agent_type VARCHAR(32) | endpoint VARCHAR(512) NN
  organization_did VARCHAR(255) IX
  status VARCHAR(32)/enum{STARTING,ACTIVE,BUSY,DEGRADED,STALE,OFFLINE,DRAINING,REVOKED,TERMINATED} NN IX
  purpose TEXT | last_seen TIMESTAMPTZ | registered_at TIMESTAMPTZ NN | active_tasks INTEGER NN
  health_latency_ms FLOAT | last_health_ok BOOLEAN | last_health_at TIMESTAMPTZ | trust_score INTEGER | agent_metadata JSONB NN
ans_capabilities     UQ(agent_did,capability), IX(capability)
  id UUID PK | agent_did VARCHAR(255) NN IX FK→ans_agents.did CASCADE | capability VARCHAR(96) NN | created_at TIMESTAMPTZ NN
ans_agent_credentials    UQ(agent_did,credential_id), IX(credential_type)
  id UUID PK | agent_did VARCHAR(255) NN IX FK→ans_agents.did CASCADE | credential_id VARCHAR(128) NN
  credential_type VARCHAR(64) NN | status VARCHAR(32) NN | expires_at TIMESTAMPTZ | indexed_at TIMESTAMPTZ NN
ans_heartbeats       IX(agent_did,occurred_at)
  id UUID PK | agent_did VARCHAR(255) NN IX | occurred_at TIMESTAMPTZ NN | status VARCHAR(32) NN
  endpoint VARCHAR(512) | active_tasks INTEGER | latency_ms FLOAT
ans_registration_proofs   PARTIAL UQ(agent_did,nonce) WHERE accepted = uq_ans_registration_nonce; IX(agent_did,created_at)
  id UUID PK | agent_did VARCHAR(255) NN IX | nonce VARCHAR(128) NN | payload JSONB NN | signature VARCHAR(256) NN
  verification_method VARCHAR(320) | accepted BOOLEAN NN | reason VARCHAR(64) NN | detail TEXT | source_ip VARCHAR(64)
  created_at TIMESTAMPTZ NN
ans_discovery_requests    IX(created_at)
  id UUID PK | request_id VARCHAR(64) NN UQ IX | requester_did VARCHAR(255) IX | query JSONB NN
  candidate_count INTEGER NN | matched_count INTEGER NN | selected_did VARCHAR(255) | reason VARCHAR(64) NN
  latency_ms FLOAT NN | created_at TIMESTAMPTZ NN
ans_discovery_results
  id UUID PK | request_id VARCHAR(64) NN IX FK→ans_discovery_requests.request_id CASCADE | candidate_did VARCHAR(255) NN
  matched BOOLEAN NN | rank INTEGER | score FLOAT | reasons JSONB NN | reason_code VARCHAR(64) NN
```
**AUTHORIZATION / CONTROL PLANE**
```
policies  +TS        IX(status)
  id UUID PK | policy_id VARCHAR(128) NN UQ IX | version VARCHAR(32) NN | module_id VARCHAR(128) NN
  description TEXT | purpose TEXT | scope VARCHAR(256) | owner VARCHAR(128)
  status VARCHAR(32)/enum{ACTIVE,INACTIVE} NN | source_path VARCHAR(512) NN | source_sha256 VARCHAR(64) NN | loaded_at TIMESTAMPTZ
authorization_decisions   IX(subject_did,decided_at), IX(decision,decided_at), IX(policy_id)
  id UUID PK | request_id VARCHAR(128) NN IX | subject_did VARCHAR(255) NN | subject_type VARCHAR(32) NN default agent
  action VARCHAR(64) NN | resource_type VARCHAR(64) NN | resource_id VARCHAR(128) | purpose VARCHAR(64) NN
  decision VARCHAR(32) NN | reason VARCHAR(64) NN | policy_id VARCHAR(128) | policy_version VARCHAR(32)
  latency_ms FLOAT NN | stages JSONB NN | context_snapshot JSONB NN | decided_at TIMESTAMPTZ NN IX
control_plane_principals  +TS
  id UUID PK | slug VARCHAR(64) NN UQ | did VARCHAR(255) NN UQ IX | name VARCHAR(255) NN | kid VARCHAR(320) NN
  algorithm VARCHAR(32) NN | public_key_multibase VARCHAR(128) NN | public_key_b64 VARCHAR(128) NN
  keystore_backend VARCHAR(32) NN | keystore_ref VARCHAR(512) NN | did_document JSONB NN | roles JSONB NN
  status VARCHAR(32)/enum{ACTIVE,SUSPENDED} NN
control_plane_proofs   PARTIAL UQ(principal_did,nonce) WHERE accepted = uq_control_plane_nonce; IX(principal_did,created_at); IX(accepted,created_at)
  id UUID PK | principal_did VARCHAR(255) NN IX | principal_type VARCHAR(32) NN | method VARCHAR(8) NN | path VARCHAR(512) NN
  operation VARCHAR(64) NN | target VARCHAR(255) | nonce VARCHAR(128) NN | body_sha256 VARCHAR(64) NN | timestamp VARCHAR(64) NN
  signature VARCHAR(256) NN | verification_method VARCHAR(320) | accepted BOOLEAN NN | stage VARCHAR(32) NN
  reason VARCHAR(64) NN | detail TEXT | source_ip VARCHAR(64) | latency_ms FLOAT | created_at TIMESTAMPTZ NN
```
**HUMANS / HITL**
```
human_principals  +TS     UQ(issuer,subject)=uq_human_issuer_subject
  id UUID PK | subject VARCHAR(255) NN IX | issuer VARCHAR(512) NN | provider VARCHAR(64) NN
  username VARCHAR(255) [PII] | display_name VARCHAR(255) [PII] | email VARCHAR(255) [PII] | last_seen_roles JSONB NN
  status VARCHAR(32)/enum{ACTIVE,SUSPENDED} NN | first_seen_at TIMESTAMPTZ NN | last_seen_at TIMESTAMPTZ NN | authentications INTEGER NN
approval_requests  +TS    IX(status,expires_at), IX(request_id), IX(agent_did,created_at), UQ(nonce)=uq_approval_nonce
  id UUID PK | approval_id VARCHAR(64) NN UQ IX | request_id VARCHAR(128) NN | agent_did VARCHAR(255) NN
  action VARCHAR(64) NN | resource_type VARCHAR(64) NN | resource_id VARCHAR(128) | purpose VARCHAR(64) NN
  binding_sha256 VARCHAR(64) NN | binding JSONB NN (5.5) | presentation JSONB NN | context JSONB NN | reason TEXT
  required_approvals INTEGER NN default 1 (5.5)
  status VARCHAR(32)/enum{PENDING,APPROVED,REJECTED,EXPIRED,CANCELLED,CONSUMED} NN IX
  requested_at TIMESTAMPTZ NN | request_expires_at TIMESTAMPTZ NN | decided_at | expires_at | consumed_at | first_viewed_at (TIMESTAMPTZ)
  consumed_by_request VARCHAR(128) | approver_subject VARCHAR(255) | approver_issuer VARCHAR(512) | approver_username VARCHAR(255) [PII]
  approver_roles JSONB NN | decision VARCHAR(32)/enum{APPROVED,REJECTED} | nonce VARCHAR(128) NN | domain VARCHAR(128) NN
  artifact JSONB (signed approval artifact) | artifact_signed_by VARCHAR(255) | session_id VARCHAR(128) | decision_latency_ms FLOAT
approval_signoffs  +TS    UQ(approval_id,approver_issuer,approver_subject)=uq_approval_signoff_person (TWO-PERSON RULE); UQ(approval_id,sequence); IX(approval_id)
  id UUID PK | approval_id VARCHAR(64) NN FK→approval_requests.approval_id CASCADE | sequence INTEGER NN
  approver_subject VARCHAR(255) NN | approver_issuer VARCHAR(512) NN | approver_username VARCHAR(255) | approver_provider VARCHAR(64)
  approver_roles JSONB NN | decision VARCHAR(32)/enum NN | decided_at TIMESTAMPTZ NN | note TEXT | decision_latency_ms FLOAT
approval_authority_keys  +TS   UQ(did,generation); IX(did,status)
  id UUID PK | did VARCHAR(255) NN IX | kid VARCHAR(255) NN UQ IX | generation INTEGER NN | algorithm VARCHAR(32) NN
  public_key_multibase VARCHAR(128) NN | public_key_b64 VARCHAR(128) NN | keystore_backend VARCHAR(64) NN | keystore_ref VARCHAR(512) NN
  status VARCHAR(32)/enum{ACTIVE,RETIRED,REVOKED} NN IX | not_before TIMESTAMPTZ NN | retired_at | revoked_at TIMESTAMPTZ | reason TEXT
```
**JIT**
```
jit_grants  +TS   UQ(nonce); CHECK uses<=max_uses (ck_jit_uses_within_max); CHECK max_uses>=1; IX(agent_did,status); IX(status,expires_at); IX(issuing_request_id); IX(approval_id)
  id UUID PK | grant_id VARCHAR(64) NN UQ IX | agent_did VARCHAR(255) NN | action VARCHAR(64) NN | resource_type VARCHAR(64) NN
  resource_ids JSONB NN | purpose VARCHAR(64) NN | constraints JSONB NN | binding_sha256 VARCHAR(64) NN | binding JSONB NN
  justification JSONB NN | presentation JSONB NN | issued_at | not_before TIMESTAMPTZ NN | expires_at TIMESTAMPTZ NN IX
  max_uses INTEGER NN default 1 | uses INTEGER NN default 0 | status VARCHAR(32)/enum{ACTIVE,EXPIRED,EXHAUSTED,REVOKED} NN IX
  revoked_at TIMESTAMPTZ | revoked_by VARCHAR(255) | revocation_reason TEXT | exhausted_at | expired_at TIMESTAMPTZ
  issuing_request_id VARCHAR(128) NN | approval_id VARCHAR(64) | nonce VARCHAR(128) NN | domain VARCHAR(128) NN
  artifact JSONB (signed mandate) | signed_by_kid VARCHAR(255) | issuer_did VARCHAR(255) NN | session_id VARCHAR(128)
jit_grant_uses  +TS   UQ(grant_id,sequence); UQ(grant_id,request_id); IX(grant_id,used_at)
  id UUID PK | grant_id VARCHAR(64) NN IX FK→jit_grants.grant_id CASCADE | sequence INTEGER NN | request_id VARCHAR(128) NN
  resource_id VARCHAR(128) | action VARCHAR(64) | decision VARCHAR(32) | used_at TIMESTAMPTZ NN
jit_authority_keys  +TS   UQ(did,generation); IX(did,status)
  (same shape as approval_authority_keys) id UUID PK | did IX | kid UQ IX | generation | algorithm | public_key_multibase | public_key_b64
  keystore_backend | keystore_ref | status enum{ACTIVE,RETIRED,REVOKED} IX | not_before | retired_at | revoked_at | reason
```
**A2A**
```
a2a_transactions  +TS
  UQ(sender_did,transaction_id)=uq_a2a_transaction_sender_id (EXACTLY-ONCE)
  PARTIAL UQ(sender_did,nonce) WHERE signature_verified = uq_a2a_transaction_nonce
  CHECK amount_inr/server_amount_inr/executed_amount_inr = abs(...) (non-negative); CHECK (amount_inr IS NULL)=(currency IS NULL)
  IX(receiver_did,received_at), IX(sender_did,received_at), IX(status,expires_at), IX(authorization_request_id), IX(approval_id), IX(correlation_id)
  id UUID PK | transaction_id VARCHAR(128) NN IX | sender_did VARCHAR(255) NN | receiver_did VARCHAR(255) NN | submitted_by VARCHAR(255) NN
  protocol VARCHAR(32) NN | protocol_version VARCHAR(16) NN | action VARCHAR(64) NN | resource_type VARCHAR(64) NN | resource_id VARCHAR(128)
  purpose VARCHAR(64) NN | amount_inr BIGINT | currency VARCHAR(3) | server_amount_inr BIGINT | authorized_amount_inr BIGINT
  executed_amount_inr BIGINT | amount_reconciled BOOLEAN NN | payload_sha256 VARCHAR(64) NN | binding_sha256 VARCHAR(64) NN
  nonce VARCHAR(128) NN | domain VARCHAR(128) NN | key_id VARCHAR(320) | signature VARCHAR(256) NN | signature_verified BOOLEAN NN
  envelope JSONB NN | response_envelope JSONB | issued_at TIMESTAMPTZ NN | expires_at TIMESTAMPTZ NN IX | received_at TIMESTAMPTZ NN
  status VARCHAR(32)/enum{RECEIVED,VERIFIED,PENDING_APPROVAL,AUTHORIZED,EXECUTING,EXECUTED,DENIED,REJECTED,FAILED,EXPIRED} NN IX
  reason VARCHAR(64) | detail TEXT | decision VARCHAR(32) | decision_reason VARCHAR(64) | policy_id VARCHAR(128) | policy_version VARCHAR(32)
  authorization_request_id VARCHAR(128) NN | approval_id VARCHAR(64) | jit_grant_id VARCHAR(64) | required_approvals INTEGER
  execution_result JSONB | result_sha256 VARCHAR(64) | executing_at | executed_at | denied_at | failed_at | expired_at TIMESTAMPTZ
  correlation_id VARCHAR(128) | session_id VARCHAR(128) | latency_ms FLOAT
a2a_transaction_attempts   IX(claimed_sender_did,created_at), IX(accepted,created_at), IX(submitted_by,created_at), IX(claimed_transaction_id)
  id UUID PK | claimed_transaction_id VARCHAR(128) | claimed_sender_did VARCHAR(255) | claimed_receiver_did VARCHAR(255)
  submitted_by VARCHAR(255) NN | payload_sha256 VARCHAR(64) | nonce VARCHAR(128) | key_id VARCHAR(320) | signature VARCHAR(256)
  accepted BOOLEAN NN | stage VARCHAR(32) NN | reason VARCHAR(64) NN | detail TEXT | source_ip VARCHAR(64) | latency_ms FLOAT | created_at TIMESTAMPTZ NN
```
**MCP**
```
mcp_sessions  +TS    IX(agent_did,status)
  id UUID PK | session_id VARCHAR(128) NN UQ IX | agent_did VARCHAR(255) NN IX | protocol_version VARCHAR(32) NN
  client_name VARCHAR(128) | client_version VARCHAR(64) | client_capabilities JSONB NN | token_jti VARCHAR(128) IX
  token_expires_at TIMESTAMPTZ | status VARCHAR(32)/enum{ACTIVE,TERMINATED,EXPIRED,REVOKED} NN IX | initialized BOOLEAN NN
  origin VARCHAR(512) | source_ip VARCHAR(64) | last_activity_at | terminated_at TIMESTAMPTZ | termination_reason VARCHAR(64)
mcp_invocations  +TS   UQ(session_id,request_id)=uq_mcp_invocation_request (DEDUP); IX(agent_did,status); IX(tool_name,status)
  id UUID PK | session_pk UUID NN IX FK→mcp_sessions.id CASCADE | session_id VARCHAR(128) NN IX | agent_did VARCHAR(255) NN IX
  request_id VARCHAR(128) NN | tool_name VARCHAR(128) NN IX | action VARCHAR(64) | resource_type VARCHAR(64) | resource_id VARCHAR(128)
  claimed_purpose VARCHAR(64) | claimed_arguments JSONB NN | authorized_arguments JSONB | executed_arguments JSONB | arguments_reconciled BOOLEAN NN
  status VARCHAR(32)/enum{RECEIVED,PENDING_APPROVAL,EXECUTED,DENIED,REJECTED,FAILED} NN IX | reason VARCHAR(64) | detail TEXT
  decision VARCHAR(32) | decision_reason VARCHAR(64) | policy_id VARCHAR(64) | policy_version VARCHAR(32)
  authorization_request_id VARCHAR(128) IX | approval_id VARCHAR(128) IX | jit_grant_id VARCHAR(128) IX | required_approvals INTEGER
  result_sha256 VARCHAR(64) | result JSONB | protocol_version VARCHAR(32) | received_at | decided_at | executed_at TIMESTAMPTZ | latency_ms FLOAT
```
**SESSIONS / TRUST / INCIDENTS**
```
agent_session_states  +TS
  id UUID PK | agent_did VARCHAR(255) NN UQ IX
  state VARCHAR(48)/enum{ACTIVE,REDUCED_TRUST,TERMINATED_IMMEDIATE_SECURITY_LOCKOUT} NN | reason VARCHAR(512) | incident_id VARCHAR(64)
  version INTEGER NN | changed_by VARCHAR(255) | changed_at TIMESTAMPTZ
trust_signals  +TS    IX(agent_did,expires_at)
  id UUID PK | agent_did VARCHAR(255) NN | signal_type VARCHAR(64) NN | weight INTEGER NN | alert_id VARCHAR(64) IX
  detail VARCHAR(512) | observed_at TIMESTAMPTZ NN | expires_at TIMESTAMPTZ NN
agent_trust  +TS
  id UUID PK | agent_did VARCHAR(255) NN UQ IX | score INTEGER NN | level VARCHAR(32)/enum{TRUSTED,REDUCED,UNTRUSTED} NN
  active_signals INTEGER NN | computed_at TIMESTAMPTZ NN
security_alerts  +TS   IX(agent_did,created_at)
  id UUID PK | alert_id VARCHAR(64) NN UQ | agent_did VARCHAR(255) | rule VARCHAR(64) NN IX
  severity VARCHAR(32)/enum{LOW,MEDIUM,HIGH,CRITICAL} NN | status VARCHAR(32)/enum{OPEN,CONTAINED,RESOLVED} NN
  summary VARCHAR(512) NN | dedup_key VARCHAR(255) NN UQ | attributed BOOLEAN NN | evidence JSONB NN
security_incidents  +TS
  id UUID PK | incident_id VARCHAR(64) NN UQ | agent_did VARCHAR(255) NN IX | status VARCHAR(32)/enum{CONTAINED,REINSTATED} NN
  trigger VARCHAR(32)/enum{MANUAL,AUTOMATED} NN | alert_id VARCHAR(64) | opened_by VARCHAR(255) NN | justification TEXT NN
  containment JSONB NN | contained_at TIMESTAMPTZ NN | containment_ms FLOAT | reinstated_by VARCHAR(255) | reinstated_at TIMESTAMPTZ | review TEXT
detector_cursors
  name VARCHAR(64) PK | last_seq BIGINT NN | updated_at TIMESTAMPTZ
```
**AUDIT** (Postgres trigger `audit_append_only()` rejects UPDATE and DELETE on all three tables. It is installed by migration d12a0c4e7b51 from `app/audit/integrity.py` `APPEND_ONLY_TABLES`.)
```
audit_events      IX(event_type,occurred_at), IX(agent_did,occurred_at)
  id UUID PK | seq BIGINT IDENTITY NN UQ IX (added in phase3 migration) | occurred_at TIMESTAMPTZ NN IX server_default now()
  event_type VARCHAR(64) NN | agent_did VARCHAR(255) | session_id VARCHAR(128) IX | request_id VARCHAR(128) IX
  resource VARCHAR(128) | action VARCHAR(64) | decision VARCHAR(32) | reason VARCHAR(512) | event_metadata JSONB NN
  integrity_mac VARCHAR(64) (HMAC-SHA256, nullable for legacy rows; Phase 12)
audit_chain
  chain_index BIGINT PK (no autoincrement; 0 = GENESIS) | kind VARCHAR(16) NN | event_id UUID UQ | event_seq BIGINT UQ
  content_hash VARCHAR(64) NN | prev_hash VARCHAR(64) NN | entry_hash VARCHAR(64) NN UQ | sealed_at TIMESTAMPTZ NN | detail JSONB NN
  (event_id/event_seq reference audit_events logically; there is NO FK)
audit_checkpoints
  id UUID PK | chain_index BIGINT NN IX | entry_hash VARCHAR(64) NN | signed_at TIMESTAMPTZ NN | kid VARCHAR(320) NN
  public_key_b64 VARCHAR(128) NN | signature_b64 TEXT NN (Ed25519)
```
**BANKING / LOAN** (Phase 12)
```
loan_applications
  application_id VARCHAR(32) PK | customer_id VARCHAR(64) NN IX (NOT an FK to customers; width differs from customers.customer_id VARCHAR(32))
  applicant_name VARCHAR(128) NN [PII] | amount_inr BIGINT NN | term_months INTEGER NN | product VARCHAR(48) NN
  declared_monthly_income_inr BIGINT NN [PII] | status VARCHAR(32) NN | risk_band VARCHAR(32) NN default UNASSESSED
  submitted_by VARCHAR(255) NN | submitted_at TIMESTAMPTZ NN | decision_note TEXT | decided_at TIMESTAMPTZ | decided_by_request VARCHAR(128)
loan_documents     UQ(application_id,doc_type,sha256)
  id UUID PK | application_id VARCHAR(32) NN IX FK→loan_applications.application_id CASCADE | doc_type VARCHAR(32) NN
  sha256 VARCHAR(64) NN | stored_at TIMESTAMPTZ NN
loan_workflows     UQ(submitted_by,idempotency_key)=uq_loan_workflows_officer_idempotency; IX(status,updated_at)
  workflow_id VARCHAR(32) PK | application_id VARCHAR(32) NN UQ FK→loan_applications.application_id (no ON DELETE)
  status VARCHAR(32) NN | submitted_by VARCHAR(255) NN | submitted_at | updated_at TIMESTAMPTZ NN | completed_at TIMESTAMPTZ
  coordinator VARCHAR(255) | lease_token VARCHAR(64) | lease_expires_at TIMESTAMPTZ | last_lease_token VARCHAR(64) | resuming BOOLEAN NN
  attempts INTEGER NN | version INTEGER NN (optimistic) | steps JSONB NN | decision JSONB | approval JSONB | customer_message TEXT NN
  idempotency_key VARCHAR(128) | request_digest VARCHAR(64)
loan_workflow_transitions
  id BIGINT IDENTITY PK | workflow_id VARCHAR(32) NN IX FK→loan_workflows.workflow_id CASCADE | from_status VARCHAR(32)
  to_status VARCHAR(32) NN | actor VARCHAR(255) | reason VARCHAR(512) | request_id VARCHAR(128) IX | occurred_at TIMESTAMPTZ NN | detail JSONB NN
```
**KYC / SANCTIONS** (Phase 13a, untracked)
```
customers     CHECK kyc_status IN (PENDING_KYC,KYC_VERIFIED,KYC_REJECTED)
              CHECK verified_requires_checker: KYC_VERIFIED ⇒ verified_monthly_income_inr NOT NULL AND kyc_decided_by NOT NULL AND kyc_decided_by <> created_by (maker-checker in DB)
  customer_id VARCHAR(32) PK | full_name VARCHAR(128) NN [PII] | name_normalised VARCHAR(128) NN | date_of_birth DATE NN [PII]
  pan VARCHAR(10) NN UQ [PII, PLAINTEXT] | aadhaar_hmac VARCHAR(64) NN UQ [keyed HMAC-SHA256; key = HKDF(KEYSTORE_MASTER_KEY, info "precision/aadhaar-hmac/v1")]
  aadhaar_last4 VARCHAR(4) NN [PII] | phone VARCHAR(16) NN IX [PII] | email VARCHAR(254) NN IX [PII]
  address_line VARCHAR(256) NN | city VARCHAR(64) NN | state VARCHAR(64) NN | pincode VARCHAR(6) NN [PII]
  kyc_status VARCHAR(16) NN | verified_monthly_income_inr BIGINT | created_by VARCHAR(255) NN | created_at TIMESTAMPTZ NN
  kyc_decided_by VARCHAR(255) | kyc_decided_at TIMESTAMPTZ | version INTEGER NN
kyc_documents     IX(sha256); CHECK reviewer_is_not_uploader: reviewed_by IS NULL OR reviewed_by <> uploaded_by
  id UUID PK | customer_id VARCHAR(32) NN IX FK→customers.customer_id CASCADE | doc_type VARCHAR(32) NN | filename VARCHAR(128) NN
  media_type VARCHAR(32) NN | size_bytes INTEGER NN | sha256 VARCHAR(64) NN | content BYTEA NN [PII: raw ID documents in the DB]
  uploaded_by VARCHAR(255) NN | uploaded_at TIMESTAMPTZ NN | review_status VARCHAR(16) NN | reviewed_by VARCHAR(255)
  reviewed_at TIMESTAMPTZ | review_note VARCHAR(512) | opened_by JSONB NN (who opened the document)
kyc_reviews
  id BIGINT IDENTITY PK | customer_id VARCHAR(32) NN IX FK→customers.customer_id CASCADE | action VARCHAR(32) NN | actor VARCHAR(255) NN
  note VARCHAR(512) | detail JSONB NN | request_id VARCHAR(128) | occurred_at TIMESTAMPTZ NN server_default now()
sanctions_lists   PARTIAL UQ(source) WHERE status='ACTIVE' = uq_sanctions_lists_active_source
  id UUID PK | source VARCHAR(16) NN | url VARCHAR(512) NN | published VARCHAR(64) NN | sha256 VARCHAR(64) NN | size_bytes INTEGER NN
  record_count INTEGER NN | individual_count INTEGER NN | fetched_at TIMESTAMPTZ NN | fetched_by VARCHAR(255) NN | status VARCHAR(16) NN IX
sanctions_entries
  id BIGINT IDENTITY PK | list_id UUID NN IX FK→sanctions_lists.id CASCADE | source_uid VARCHAR(32) NN | reference VARCHAR(64)
  entry_type VARCHAR(16) NN | primary_name VARCHAR(512) NN | names JSONB NN | dates_of_birth JSONB NN | programs JSONB NN | nationalities JSONB NN
sanctions_screenings   CHECK result IN (CLEAR,POTENTIAL_MATCH,UNAVAILABLE); CHECK disposition IS NULL OR result='POTENTIAL_MATCH'
  id UUID PK | customer_id VARCHAR(32) NN IX FK→customers.customer_id CASCADE | screened_at TIMESTAMPTZ NN | screened_by VARCHAR(255) NN
  name_screened VARCHAR(128) NN | lists JSONB NN | result VARCHAR(16) NN | matches JSONB NN | disposition VARCHAR(16)
  disposed_by VARCHAR(255) | disposed_at TIMESTAMPTZ | disposition_note VARCHAR(512) | threshold TEXT NN
```

### 1.3 Relationships for the ERD
**Physical FKs (19 edges):** agents.parent_agent_id→agents.id (SET NULL) · agent_keys.agent_id→agents.id · did_documents.agent_id→agents.id (1:1) · agent_relationships.parent_agent_id→agents.id · agent_relationships.child_agent_id→agents.id · credential_status.credential_id→credentials.credential_id (1:1) · ans_capabilities.agent_did→ans_agents.did · ans_agent_credentials.agent_did→ans_agents.did · ans_discovery_results.request_id→ans_discovery_requests.request_id · approval_signoffs.approval_id→approval_requests.approval_id · jit_grant_uses.grant_id→jit_grants.grant_id · mcp_invocations.session_pk→mcp_sessions.id · loan_documents.application_id→loan_applications.application_id · loan_workflows.application_id→loan_applications.application_id (1:1, no cascade) · loan_workflow_transitions.workflow_id→loan_workflows.workflow_id · kyc_documents.customer_id→customers · kyc_reviews.customer_id→customers · sanctions_screenings.customer_id→customers · sanctions_entries.list_id→sanctions_lists.id. Every FK cascades on delete except the two noted.

**Logical references (by string, with no FK)** belong in the ERD as dashed lines. `*.agent_did`, `sender_did`, `receiver_did` and `subject_did` point at agents.did, and ans_agents.did mirrors agents.did across the service boundary. `credentials.issuer_did` → issuer_identities.did. `authorization_decisions.request_id` ↔ `approval_requests.request_id` ↔ `jit_grants.issuing_request_id` ↔ `a2a_transactions.authorization_request_id` ↔ `audit_events.request_id`. `jit_grants.approval_id`, `a2a_transactions.approval_id`/`jit_grant_id` and `mcp_invocations.approval_id`/`jit_grant_id` point at their parent rows. `audit_chain.event_id`/`event_seq` → audit_events. `security_incidents.alert_id` and `trust_signals.alert_id` → security_alerts.alert_id. `agent_session_states.incident_id` → security_incidents. `loan_applications.customer_id` is a logical link to customers only, and the column widths differ (64 vs 32). `credential_presentations.challenge` → presentation_challenges.challenge.

### 1.4 Sensitive-data map
- **Private keys: none in the DB.** Every key table holds only public halves plus `keystore_ref`, a locator into the AES-GCM-encrypted file keystore (`app/identity/keys.py`, HKDF from KEYSTORE_MASTER_KEY, salt `agentic-iam-keystore-v1`). The key tables are agent_keys, issuer_identities, control_plane_principals, approval_authority_keys and jit_authority_keys.
- **Signatures and signed artifacts:** credentials.document/proof · credential_presentations.document · ans_registration_proofs.signature · control_plane_proofs.signature · approval_requests.artifact · jit_grants.artifact · a2a_transactions.signature/envelope/response_envelope · a2a_transaction_attempts.signature · audit_checkpoints.signature_b64 · audit_events.integrity_mac.
- **PII:** customers (name, DOB, **PAN in plaintext with UNIQUE**, Aadhaar last4, phone, email, address, income). kyc_documents.content holds **raw ID document bytes in PostgreSQL**. human_principals (username, display_name, email). approval_* approver_username. loan_applications.applicant_name and declared income. sanctions_entries holds names and DOBs of listed persons (public data).
- **Network metadata:** source_ip in ans_registration_proofs, control_plane_proofs, a2a_transaction_attempts and mcp_sessions. mcp_sessions.token_jti and origin (the token itself is not stored).
- **Coupling note:** the Aadhaar HMAC key is derived from KEYSTORE_MASTER_KEY (`app/kyc/validation.py:80`). Under the published dev key the HMAC is reproducible by anyone with the repo, and rotating the master key would orphan every `aadhaar_hmac` value along with its UNIQUE dedup.

### 1.5 Alembic migrations (linear chain, single head `f13a2c7d9e41`)
| # | revision | file | down_rev | purpose / objects |
|---|---|---|---|---|
|1|154273d0644b|154273d0644b_phase1_agent_identity_plane.py|None|agents, agent_keys, did_documents, agent_relationships, audit_events|
|2|74a919455a7a|74a919455a7a_phase2_verifiable_credentials.py|154273d0644b|issuer_identities, credentials, credential_status, credential_presentations, credential_verification_events|
|3|22709fe1158d|22709fe1158d_phase3_agent_naming_service.py|74a919455a7a|7 ANS tables, plus `audit_events.seq` BIGINT IDENTITY UQ (cross-process SSE cursor)|
|4|d68a867f27cc|d68a867f27cc_phase4_authorization.py|22709fe1158d|policies, authorization_decisions|
|5|a65539c871a1|a65539c871a1_phase4_5_control_plane.py|d68a867f27cc|control_plane_principals, control_plane_proofs (partial-unique nonce)|
|6|f01a7fd3e257|f01a7fd3e257_phase5_human_in_the_loop.py|a65539c871a1|human_principals, approval_requests|
|7|b3f7c21a9d40|b3f7c21a9d40_phase5_5_hitl_hardening.py|f01a7fd3e257|ADD approval_requests.required_approvals and .binding; approval_signoffs (two-person UQ); approval_authority_keys|
|8|c9e4b81f2a37|c9e4b81f2a37_phase6_jit_temporary_access.py|b3f7c21a9d40|jit_grants (budget CHECKs), jit_grant_uses, jit_authority_keys|
|9|e7d2a41c8b09|e7d2a41c8b09_phase7_a2a_transactions.py|c9e4b81f2a37|a2a_transactions (amount CHECKs, exactly-once UQ), a2a_transaction_attempts|
|10|a4f19c7e5b22|a4f19c7e5b22_phase8_mcp_security.py|e7d2a41c8b09|mcp_sessions, mcp_invocations|
|11|b8c2e91a4d73|b8c2e91a4d73_phase10_presentation_challenges.py|a4f19c7e5b22|presentation_challenges|
|12|9fdec14fe3da|9fdec14fe3da_trust_anomaly_session_authority.py|b8c2e91a4d73|agent_session_states, trust_signals, agent_trust, security_alerts, security_incidents, detector_cursors|
|13|d12a0c4e7b51|d12a0c4e7b51_phase12_audit_integrity.py|9fdec14fe3da|ADD audit_events.integrity_mac; audit_chain plus GENESIS row (`covers_from_seq` = max(seq)+1, legacy rows are reported as "before coverage"); audit_checkpoints; `audit_append_only()` trigger on 3 tables. **Imports `app.audit.integrity`**, so the migration is coupled to app code.|
|14|e12c5f9a3d20|e12c5f9a3d20_phase12_durable_loan_workflow.py|d12a0c4e7b51|loan_applications, loan_documents, loan_workflows, loan_workflow_transitions|
|15|f13a2c7d9e41|f13a2c7d9e41_phase13a_customers_kyc_sanctions.py (**untracked**)|e12c5f9a3d20|customers, kyc_documents, kyc_reviews, sanctions_lists, sanctions_entries, sanctions_screenings|

Models vs migrations: all 51 model tables are created by migrations, and no migration creates a table without a model. Every named index and constraint in the models' `__table_args__` (uq_*, ck_*, partial indexes) appears in a migration. No drift was found statically, though autogenerate was not run.

---------------------------------------------------------------------------------------------------

## 2. API INVENTORY

### 2.0 Auth mechanisms
- **ControlPlaneGuard(op)** is a FastAPI dependency (`app/controlplane/guard.py`). Authentication happens first and accepts either:
  - `X-CP-Principal/X-CP-Key-Id/X-CP-Nonce/X-CP-Timestamp/X-CP-Signature`: an Ed25519 proof over the method, path, body sha256, timestamp, nonce, operation and target. Principal type is agent or administrator. Nonces are consumed through the partial UQ on control_plane_proofs.
  - `Authorization: Bearer <Keycloak OIDC token>`, RS256 via JWKS, principal type human.

  Presenting both is refused. The PDP then evaluates via OPA `agentic_iam/control_plane/decision`. Responses: **401** when no credentials are present or the payload is malformed; **403** for an unknown or ineligible principal, digest mismatch, stale timestamp, nonce reuse, bad signature, or a PDP DENY. Refusals are committed before raising. The guard file holds no allow-rules.
- **45 declared operations** (`OPERATIONS` dict) in classes PUBLIC_READ, AUTHENTICATED_READ, AUTHORIZED_READ, AUTHENTICATED_MUTATION, AUTHORIZED_MUTATION and HIGH_RISK_ADMINISTRATION. HIGH_RISK covers policy_reload/activate/deactivate, identity_sign, agent_create, agent_status_change, credential_issue, approval_key_rotate, jit_key_rotate, incident_contain, incident_reinstate and agent_profile_publish.
- **MCP bearer**: an OAuth 2.1 access token from Keycloak. The agent obtains it with `private_key_jwt` (EdDSA) using its own Phase-1 key. The audience is `agentic-iam-mcp`, kept distinct from `agentic-iam-api`, and the RFC 9728 metadata is published. Validated in `app/protocols/mcp/auth.py`.
- **Global error mapping** (`app/api/errors.py`): NotFound 404, Conflict 409, IdentityError 400, ValidationError 422, KeyStoreError 500, plus FastAPI 422.
- **Rate limiting** (IAM API only, `app/ratelimit/middleware.py`) returns 429, or 503 when Redis is unavailable under fail_closed. Tiers:
  - auth: /mcp, oauth metadata, /credentials/challenge, /credentials/verify*, /identity/*
  - expensive: POST /enforce, /authorize, /a2a/transactions, /jit/request
  - mutation: other non-GET
  - read: everything else

  /health and /ready are exempt. **The ANS and agent processes have no rate limiting.**
- FastAPI also serves `/docs`, `/redoc` and `/openapi.json` on the IAM API and the ANS. These are not in the APIRoute table and are therefore not covered by the inventory test.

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

### 2.2 ANS service (`python -m app.ans.service`, :8100, `app/ans/service.py`): 12 routes
| M | Path | file:line | Auth | Purpose / codes |
|---|---|---|---|---|
|POST|/api/v1/ans/register|service.py:123|**signed registration proof** in body (Ed25519 over the payload incl. endpoint and capabilities; nonce partial-UQ)|201 accepted / 403 with failing check|
|POST|/api/v1/ans/heartbeat|service.py:136|ControlPlaneGuard ans_heartbeat|Liveness; 400 on endpoint change|
|POST|/api/v1/ans/discover|service.py:162|**public**|Capability discovery, ranked with reasons|
|GET|/api/v1/ans/resolve/{did}|service.py:171|**public**|Endpoint, status, capabilities, DID doc|
|GET|/api/v1/ans/agents|service.py:176|**public**|Registry list|
|GET|/api/v1/ans/capabilities|service.py:188|**public**|Capability catalogue|
|GET|/api/v1/ans/agents/{did}/health|service.py:194|**public**|Probe agent endpoint now (outbound request)|
|POST|/api/v1/ans/unregister/{did}|service.py:200|ans_deregister|Deregister|
|GET|/api/v1/ans/discovery/{request_id}|service.py:219|**public**|Past query with reasons|
|POST|/api/v1/ans/sweep|service.py:229|ans_sweep|Liveness sweep|
|GET|/health|service.py:322|public|Registry stats and config|
|GET|/ready|service.py:347|public|Readiness|

The ANS reads are not covered by test_route_security_inventory.py, which only builds `app.main.create_app()`. `/agents/{did}/health` lets an anonymous caller trigger outbound probes to registered endpoints.

### 2.3 Agent processes (`python -m app.agents.service`, `create_agent_service` in agents/service.py:455; host default `0.0.0.0`, AGENT_HOST): 15 routes each
Definitions (`app/agents/definitions.py`): coordinator-001:9001, kyc-001:9002, risk-001:9003, fraud-001:9004, decision-001:9005, risk-002:9006, risk-003:9007, payments-001:9008, **docs-001:9009**.

| M | Path | line | Auth | Purpose |
|---|---|---|---|---|
|GET|/health|477|none|Identity, registration, LLM, counters|
|GET|/ready|505|none|503 unless runtime, registration and LLM are OK|
|GET|/identity|521|none|DID, kid, public key, capabilities|
|GET|/did-document|525|none|Resolved via registry|
|POST|/task|533|**none**|Run an LLM task (503 if LLM down, 502 on failure)|
|POST|/sign|556|**none**|Sign an ARBITRARY string with the agent's own private key|
|POST|/verify|572|none|Verify against own public key|
|GET|/credentials|581|none|Wallet|
|POST|/present|592|**none**|Build a VP signed by this agent|
|POST|/coordinate|624|**none**|Coordinator only: LLM capability resolution, ANS discover (422)|
|POST|/work|668|signed instruction from peer (verifier: signature, fresh, unseen, addressed to self)|One protected tool call via AEM as self; 401/403/423/503|
|POST|/a2a/send|710|**none**|Sign an A2A envelope and send it to a receiver|
|POST|/a2a/inbound|806|envelope signed by sender; relays to IAM with its own CP proof|Receive and relay to /api/v1/a2a/transactions|
|GET|/ans|873|none|Own ANS registration status|
|GET|/events/stream|880|none|**SSE** of runtime events (last 20, then live)|

**Static finding (not exercised).** Agent `POST /sign` is unauthenticated, binds 0.0.0.0, and signs `message.encode()` with the same Ed25519 key that agent uses for control-plane proofs (`Signer.sign`, identity/signer.py:35). Control-plane proof `signing_bytes()` = canonical JSON (controlplane/proof.py), so a caller who can reach :900x could have the agent sign a CP proof payload. That is the S-6 class already closed on the registry's `/agents/{id}/sign`. `/a2a/send`, `/present` and `/task` are likewise unauthenticated. Authorization still happens at the PDP, but the resulting signatures are attributable to the agent. The PDP still decides; the gap is in authentication and attribution. No rate limit applies on agent ports.

### 2.4 SSE endpoints
`GET /api/v1/events/stream` (IAM, audit_read). `GET /api/v1/loan-workflows/{id}/events/stream` (IAM, loan_execution_read; `retry: 3000`). Agent `GET /events/stream` (unauthenticated). MCP `GET /mcp` deliberately returns 405, so there is no MCP SSE. The guarded SSE routes need an Authorization header, so the console does not use EventSource. `frontend/src/lib/executionStream.ts:57` reads the stream with `fetch()` plus `res.body.getReader()`, and `pages/Audit.tsx:186` documents the same reason for the audit stream.

### 2.5 tests/test_route_security_inventory.py (267 lines, `pytest.mark.integration`)
- `PUBLIC_ROUTES` allow-list of 16 paths, each with a written reason: /health, /ready, /api/v1/a2a/health, /api/v1/hitl/health, /api/v1/hitl/config, /api/v1/authorize/health, /.well-known/oauth-protected-resource, /mcp, the 2 agent did-document routes, the issuer did-document, /api/v1/hitl/authority/keys, /api/v1/jit/keys, /api/v1/hitl/me, /api/v1/credentials/challenge.
- `EXEMPT_MUTATIONS`: /api/v1/credentials/verify, /verify-presentation, /api/v1/identity/verify, /mcp.
- Asserts:
  - the route table has more than 50 routes
  - no unlisted GET is unguarded
  - no unlisted mutating route is unguarded
  - there are no stale allow-list entries
  - every reason is longer than 25 chars
  - each named Phase-9 open endpoint is now guarded
  - every guard names an op declared in `OPERATIONS`
  - the Phase-10 read ops exist and are `AUTHORIZED_READ`
  - no Phase-10 read op is declared but unmounted
  - `/api/v1/hitl/config` is reachable without a token (`flow == authorization_code+pkce`, no "secret")
- Guard detection walks `route.dependant` up to depth 6, looking for a callable whose module is guard.py and whose qualname contains ControlPlaneGuard.
- Scope limit: IAM API only. The ANS and agent apps are not inventoried.

---------------------------------------------------------------------------------------------------

## 3. TECHNOLOGY STACK (versions as pinned / resolved / installed)

### 3.1 Backend Python
Runtime versions:
- pyproject `requires-python >=3.11`
- setup.sh accepts 3.11–3.13
- Dockerfile `python:3.12-slim`
- **host venv Python 3.13.15** (`backend/.venv/bin/python --version`)

| Package | requirements pin | installed (.venv pip list) | used in |
|---|---|---|---|
|fastapi|0.115.6|0.115.6 (starlette 0.41.3)|main.py, api/routes/*, ans/service.py, agents/service.py|
|uvicorn[standard]|0.34.0|0.34.0 (+uvloop 0.22.1, httptools 0.8.0, websockets 17.1, watchfiles 1.2.0)|process entrypoints, Dockerfile CMD|
|pydantic / pydantic-settings|2.10.4 / 2.7.0|2.10.4 (core 2.27.2) / 2.7.0|core/config.py, schemas|
|SQLAlchemy (async)|2.0.36|2.0.36|db/*, repositories|
|alembic|1.14.0|1.14.0|backend/alembic|
|psycopg[binary]|3.2.3|3.2.3|async engine (db/database.py); sync in banking/store.py, scripts/verify_audit_chain.py|
|greenlet|>=3.1.1|3.5.5|SQLAlchemy async bridge|
|cryptography|44.0.0|44.0.0|identity/keys.py (Ed25519, AES-GCM, HKDF), identity/signer.py, audit/integrity.py, kyc/validation.py|
|PyJWT[crypto]|2.10.1|2.10.1|humans/oidc.py (Keycloak RS256), protocols/mcp/auth.py|
|base58|2.1.1|2.1.1|identity/multibase.py|
|httpx|0.28.1|0.28.1|authorization/opa.py, llm/ollama.py, humans/oidc.py, ans/*, agents/*, workflows/*, kyc/sanctions.py, console.py|
|redis|5.2.1|5.2.1|ratelimit/limiter.py, sessions/sss.py, sessions/subscriber.py, console.py|
|structlog|24.4.0|24.4.0|core/logging.py|
|python-dotenv|1.0.1|1.0.1|not imported directly (pydantic-settings env_file)|
|typer / rich|0.27.1 / 13.9.4|same|app/cli.py (operator CLI, direct DB access)|
|pytest / pytest-asyncio / anyio (dev)|8.3.4 / 0.25.0 / 4.7.0|same|backend/tests (73 files, about 1,539 `def test_` functions; README says 1272)|

### 3.2 Frontend
`frontend/package.json` v0.2.0, `type: module`. Scripts: `dev` (vite), `build` (`tsc -b && vite build`), `preview`. lockfileVersion 3.

| package | spec | lock = installed node_modules |
|---|---|---|
|react / react-dom|^19.0.0|19.2.8|
|motion|14.7.1 (exact)|14.7.1 (`src/lib/motion.ts`)|
|vite|^6.0.7|6.4.3 (engines node ^18 \|\| ^20 \|\| >=22)|
|@vitejs/plugin-react|^4.3.4|4.7.0|
|tailwindcss / @tailwindcss/vite|^4.0.0|4.3.3|
|typescript|^5.7.2|5.9.3|
|@types/react / @types/react-dom|^19.0.0|19.2.18 / 19.2.5|

- Node requirement: setup.sh enforces Node ≥ 20. The Dockerfile uses `node:22-alpine`, both build and runtime, running `vite preview` on 5173. The host has node v22.23.5. There is no `engines` field in package.json.
- `vite.config.ts`: ports 5173 for both server and preview, proxying `/api` and `/health` to `VITE_API_TARGET` (default http://localhost:8000). Agent ports are called directly from the browser, with CORS.
- The e2e/screenshot tooling is Python: `frontend/e2e/{console_e2e,phase12_ui_e2e,command_center_e2e}.py` and `scripts/screenshot.py`. They drive Chromium over CDP with the `websockets` lib; there is no Playwright.

### 3.3 Infrastructure images
| service | image (compose) | actual local version | role |
|---|---|---|---|
|postgres|postgres:16-alpine|PG 16.15|all persistence|
|redis|redis:7-alpine (AOF on)|7.4.11|rate-limit counters, SSS pub/sub channel `agentic-iam:sss`|
|opa|**openpolicyagent/opa:latest (unpinned)**|1.20.1 (container `/opa version`)|PDP engine; Rego in /policies (21 modules in manifest.json)|
|keycloak|quay.io/keycloak/keycloak:26.0|26.0.8|OIDC for humans; realm `agentic-iam` (roles IAM_ADMIN, LOAN_OFFICER, AUDITOR, PAYMENT_OFFICER, KYC_OFFICER; client `agentic-iam-console` public PKCE; scope `mcp-invoke`; 9 demo users; accessTokenLifespan 900 s)|
|backend|build ./backend (python:3.12-slim, non-root uid 10001, curl)|-|iam-api, ans, agents|
|frontend|build ./frontend (node:22-alpine)|-|console|

### 3.4 LLM (Ollama)
- Used: `app/llm/ollama.py` (`/api/tags` for health and model-presence, `/api/generate` with optional `format: json`), behind the `app/llm/provider.py` interface.
- Callers: `agents/runtime.py:196` (every agent /task and /work reasoning) and `agents/coordinator.py:154` (capability resolution). The IAM API calls `llm.health()` at startup and on /health, /ready and console/health. `identity/profile.py` also references the model.
- Configuration: `OLLAMA_MODEL` defaults to `llama3:latest` in config.py, .env.example and .env. The `llama3:8b` naming in memory notes is the same 8B model. Compose agents use `OLLAMA_BASE_URL_DOCKER` (default http://host.docker.internal:11434). Ollama itself is not in compose and runs on the host (`/usr/local/bin/ollama`).
- Pytest marker `llm` marks the tests that need a live model.

---------------------------------------------------------------------------------------------------

## 4. CONFIGURATION (`backend/app/core/config.py`, `Settings(BaseSettings)` at line 38; env_file `.env`, `extra=ignore`; `get_settings()` at line 882, not cached)

| Group | Setting = default (line) | Notes / guard |
|---|---|---|
|Env|env = development (44) ∈ {development,test,production}; log_level = INFO|`is_production` property|
|API|api_host 0.0.0.0, api_port 8000, api_public_url http://localhost:8000 (48-50)|prod: must be https|
|DB/Redis|database_url = `postgresql+psycopg://<user>:<secret>@localhost:5433/agentic_iam` (53); redis_url redis://localhost:6380/0 (58)|host-run ports|
|Identity|did_method poc; organization_did did:poc:organization:bank-demo; keystore_backend encrypted_file; keystore_dir ./.keystore; **keystore_master_key = DEV_MASTER_KEY `<secret: published dev placeholder>` (65)**|`_reject_dev_key_in_prod` (422): ValueError when env=production and the key is the dev key; main.py lifespan also refuses in prod and warns in dev|
|Credentials|credential_issuers "bank-demo:…,compliance-authority:…" (70); vc_default_ttl 3600; vc_demo_ttl 15; vc_max_ttl 1 y|-|
|ANS|ans_base_url http://localhost:8100; ans_host 0.0.0.0; ans_port 8100; heartbeat 15 s; agent_timeout 45 s; offline 120 s; sweep 10 s; probe timeout 3 s; registration_freshness 300 s (79-91)|-|
|OPA/PDP|opa_url http://localhost:8181; opa_timeout 5 s; opa_decision_path agentic_iam/authz/decision; policy_dir ./policies; **authorization_fail_closed True** (105)|`_authorization_must_fail_closed` (431): cannot be False|
|Control plane|control_plane_freshness 300 s; decision path agentic_iam/control_plane/decision; control_plane_administrators (125) = platform-security (policy_admin\|registry_admin), identity-authority (identity_admin), enforcement-gateway (enforcement), core-banking (loan_admin), sanctions-list-service (sanctions_admin); **control_plane_authentication_required True**|`_control_plane_must_authenticate` (632)|
|OIDC/Keycloak|keycloak_base_url http://localhost:8080; realm agentic-iam; keycloak_issuer http://localhost:8080/realms/agentic-iam; oidc_audience agentic-iam-api; oidc_client_id agentic-iam-console; algs RS256; skew 30 s; JWKS cache 300 s; http timeout 5 s (153-166)|prod: base URL and issuer must be https|
|HITL|approval_authority_slug approval-authority; approval_domain loan-service; approval_ttl 300; approval_request_ttl 900; **hitl_enabled True**|`_hitl_cannot_be_disabled` (654)|
|JIT|jit_authority_slug jit-authority; jit_domain agentic-iam-aem; default ttl 300, abs max 3600; default uses 5, abs max 100|-|
|A2A|a2a_domain agentic-iam-a2a; freshness 300; max ttl 300; abs max amount 100,000,000 INR; **a2a_verification_required True**|`_a2a_must_verify` (643)|
|MCP|mcp_resource_uri http://localhost:8000/mcp; resource_name agentic-iam-mcp; mcp_audience agentic-iam-mcp; algs RS256; protocol 2025-06-18; mcp_allowed_origins "" (none); idle 900 s; max sessions/agent 16; purpose meta key `agentic-iam.precisionit.co.in/purpose`; **mcp_authentication_required True**|`_mcp_must_authenticate` (664); prod: resource URI https|
|Rate limit|ratelimit_enabled True; auth 20/60; expensive 60/60; mutation 120/60; read 300/60; address_multiplier 10; redis_policy fail_open_local; redis timeout 0.25 s; trusted_proxy_networks_raw ""|prod: enabled and policy=fail_closed|
|Challenges|challenge_ttl 300; challenge_required True|-|
|Trust|trust_signal_ttl 86400; trust_reduced_below 70; trust_untrusted_below 40|`_trust_bands_are_ordered` (489)|
|Audit integrity|audit_sealer_enabled True; seal interval 2 s; batch 2000; checkpoint 30 s; verify 900 s; unsealed grace 120 s; audit_checkpoint_kid did:poc:service:audit-integrity#checkpoint-1; audit_pinned_checkpoint_key ""|prod: sealer must be on|
|Anomaly|anomaly_detector_enabled True; poll 2 s; denial burst 5/60 s; rate spike 40/60 s; jit denied 3/600 s; spawn 5/60 s; auto_containment_enabled True; sss_channel agentic-iam:sss|prod: detector must be on (gates run with it off)|
|Delegation|max depth 2; max ttl 86400; ephemeral default 900; max spawns 10 per 60 s; agent_software_version agentic-iam-runtime/1.0.0|-|
|CORS|origins http://localhost:5173,http://localhost:3000; credentials True; methods GET,POST,DELETE,OPTIONS; headers authorization,content-type,mcp-session-id,mcp-protocol-version; max_age 600|`_cors_origins_are_explicit` (455) in all envs; the same options are used by the IAM API, ANS and agents (`cors_middleware_options`)|
|LLM|ollama_base_url http://localhost:11434; ollama_model llama3:latest; llm_timeout 120 s; temperature 0.1|-|
|Sanctions|sanctions_un_url https://scsanctions.un.org/…/consolidated.xml; sanctions_ofac_url https://sanctionslistservice.ofac.treas.gov/api/download/SDN.XML; fetch timeout 300 s; max 200 MiB; match threshold 0.88|-|

**`_production_requires_tls` (501, model validator, env=production only)** refuses to start unless:
- opa_url, keycloak_base_url, keycloak_issuer, mcp_resource_uri and api_public_url are https (URLs are redacted in the error);
- anomaly_detector_enabled and audit_sealer_enabled are True;
- ratelimit_enabled is True and ratelimit_redis_policy == fail_closed;
- CORS has no `*` (no `*` with credentials) and every origin is https.

None of these checks has an opt-out flag.

Settings read outside `Settings`: agent processes use AGENT_SLUG, AGENT_PORT, AGENT_HOST (0.0.0.0), AGENT_PUBLIC_URL, AGENT_KEYSTORE_DIR (./.keystore-agents), IAM_API_URL and ANS_URL (`AgentServiceConfig.from_env`, agents/service.py:54-76). Compose also passes POLICY_DIR, ANS_BASE_URL, OLLAMA_BASE_URL_DOCKER, VITE_API_TARGET and AUDIT_CHECKPOINT_KID (verify script).

**.env.example variables:**
- ENV, LOG_LEVEL, API_HOST, API_PORT, API_PUBLIC_URL
- POSTGRES_USER/PASSWORD/DB (dev placeholder values), DATABASE_URL, REDIS_URL
- DID_METHOD, ORGANIZATION_DID, KEYSTORE_BACKEND, KEYSTORE_DIR, `#KEYSTORE_MASTER_KEY=` (deliberately unset)
- MCP_RESOURCE_URI, MCP_AUDIENCE, MCP_ALLOWED_ORIGINS, MCP_SESSION_IDLE_SECONDS
- RATELIMIT_ENABLED/AUTH/EXPENSIVE/MUTATION/READ/REDIS_POLICY, TRUSTED_PROXY_NETWORKS_RAW
- CORS_ALLOWED_ORIGINS/ALLOW_CREDENTIALS/ALLOWED_METHODS/ALLOWED_HEADERS
- AUDIT_SEALER_ENABLED, AUDIT_SEAL_INTERVAL_SECONDS, AUDIT_CHECKPOINT_INTERVAL_SECONDS, AUDIT_VERIFY_INTERVAL_SECONDS, AUDIT_UNSEALED_GRACE_SECONDS, AUDIT_PINNED_CHECKPOINT_KEY
- CHALLENGE_TTL_SECONDS, CHALLENGE_REQUIRED
- OLLAMA_BASE_URL, OLLAMA_MODEL, LLM_TIMEOUT_SECONDS, LLM_TEMPERATURE
- IAM_API_URL, AGENT_KEYSTORE_DIR

The local `.env` is a subset of 21 keys. It sets ENV=development and a non-empty KEYSTORE_MASTER_KEY (value not read), and it lacks the Phase 8–12 keys, so code defaults apply for those.

---------------------------------------------------------------------------------------------------

## 5. DEPLOYMENT AND RUNTIME

### 5.1 docker-compose.yml (project `agentic-iam`)
| service | image/build | host port → container | healthcheck | depends_on | volumes |
|---|---|---|---|---|---|
|postgres|postgres:16-alpine|5433→5432|pg_isready 5 s ×10|-|postgres-data|
|redis|redis:7-alpine `--appendonly yes`|6380→6379|redis-cli ping|-|redis-data|
|opa|opa:latest `run --server --addr=0.0.0.0:8181 --set=decision_logs.console=true`|**127.0.0.1:8181**→8181|`/opa eval --fail 1 == 1`|-|none (policies pushed by the PAP over HTTP)|
|keycloak|keycloak:26.0 `start-dev --import-realm --http-port=8080`, heap 256–512 MB|**127.0.0.1:8080**→8080|bash /dev/tcp to mgmt :9000 `/health/ready`|-|./keycloak → /opt/keycloak/data/import:ro|
|iam-api|build ./backend; `alembic upgrade head && uvicorn app.main:app --port 8000`|8000|python urllib /health|postgres, redis, opa, keycloak (all healthy)|keystore-data:/keystore, ./policies:/app/policies:ro|
|ans|build ./backend; `python -m app.ans.service`|8100|urllib /health|iam-api healthy|keystore-data|
|coordinator/kyc/risk/fraud/decision/risk-agent-2/risk-agent-3/payments agents|build ./backend; `python -m app.agents.service`|9001,9002,9003,9004,9005,9006,9007,9008|none|iam-api, ans healthy|agent-keystore:/keystore-agents|
|frontend|build ./frontend (vite preview)|5173|none|iam-api healthy|-|

- **docs-001 (:9009) is not defined in compose** even though run_local.sh, lib.sh and definitions.py include it. Compose therefore runs 8 agents and the host run runs 9.
- The compose header comment is stale: it says OPA and Keycloak "will join in later phases", yet both are defined.
- Required env: `KEYSTORE_MASTER_KEY:?` and `OLLAMA_MODEL:?`.

### 5.2 docker-compose.prod.yml (overlay: `docker compose -f docker-compose.yml -f docker-compose.prod.yml up -d`)
| service | changes |
|---|---|
|postgres|`ports: !override []`; required user, password and db; `ssl=on` with certs from POSTGRES_CERT_DIR|
|redis|no ports; `--requirepass ${REDIS_PASSWORD}`|
|opa|no ports|
|keycloak|`start --optimized --import-realm`; external KC_DB postgres; KC_HOSTNAME strict; proxy headers xforwarded; HTTP disabled; HTTPS cert and key; no ports|
|iam-api|ENV=production, required secrets and URLs (MCP_RESOURCE_URI, KEYCLOAK_ISSUER https…), `OPA_URL` default `https://opa:8181`, RATELIMIT fail_closed, TRUSTED_PROXY_NETWORKS, CORS; no ports|
|ans|ENV=production, KEYSTORE_MASTER_KEY, DATABASE_URL; no ports|

The overlay provides no TLS terminator ("operator-provided", per docs/PRODUCTION_DEPLOYMENT.md).

**Inferred inconsistencies (static, not run):**
- (a) The `ans` service gets ENV=production but none of the https URLs. It inherits `OPA_URL=http://opa:8181`, `KEYCLOAK_BASE_URL=http://keycloak:8080`, issuer `http://localhost…` and the default http MCP/API URLs, so `_production_requires_tls` should refuse to start it.
- (b) The agents and the frontend are not overridden. Agents keep `REDIS_URL=redis://redis:6379/0` with no password while redis now requires one, which should break the SSS subscriber. They also keep ENV=development and the http Keycloak.
- (c) OPA is started without TLS flags, yet the default `OPA_URL` is https.
- (d) The base keycloak healthcheck still targets plain HTTP on mgmt port 9000.

### 5.3 Host-run mode (the documented primary mode)
**`scripts/setup.sh`** (one-time, idempotent):
1. Checks curl, ss (iproute2), docker plus compose v2 and a reachable daemon, node ≥ 20 and npm (unless SKIP_FRONTEND=1), ollama (warn only), and Python 3.11–3.13 (falls back to `uv python install 3.13`).
2. Creates or syncs `backend/.venv` with `pip install -r requirements-dev.txt`. It never deletes a broken venv.
3. Copies `.env` from `.env.example` if missing and chmods the scripts.
4. Runs `npm ci` in frontend if node_modules is missing.
5. Pulls `OLLAMA_MODEL` from .env (default llama3:latest, about 4.7 GB) unless SKIP_OLLAMA_PULL=1.

**`scripts/run_local.sh`**, exact startup order:
1. Requires the venv (it checks `import fastapi`) and `.env`. Prepends the venv to PATH.
2. Aborts if any of `ALL_PORTS` (lib.sh: 8000 8100 9001–9009) is bound, using `ss -lptn`.
3. `docker compose up -d --wait --wait-timeout 300 postgres redis opa keycloak`.
4. Sources `.env`, `cd backend`, `.venv/bin/alembic upgrade head`.
5. `nohup .venv/bin/uvicorn app.main:app --host 0.0.0.0 --port ${API_PORT:-8000}` writes `.run/iam-api.log` and `.pid`, then waits for /health for up to 60 s.
6. `nohup .venv/bin/python -m app.ans.service` writes `.run/ans.log`, then waits for :8100/health.
7. `python3 scripts/provision_agents.py` creates agent identities as the identity-authority administrator. It is fatal on failure.
8. For each of coordinator-001:9001 kyc-001:9002 risk-001:9003 fraud-001:9004 decision-001:9005 risk-002:9006 risk-003:9007 payments-001:9008 docs-001:9009, runs `AGENT_SLUG=… AGENT_PORT=… AGENT_PUBLIC_URL=http://localhost:$port nohup python -m app.agents.service`, logging to `.run/agent-<slug>.log`. It waits on /health and prints DID, registration and llm.
9. Prints next steps but does not run them: `seed_credentials.py` (1 h TTL credentials) and `provision_mcp_clients.py`. QUICKSTART adds `refresh_sanctions.py`.
10. The frontend is NOT started. QUICKSTART says to run `cd frontend && npm run dev` on :5173.

**`scripts/stop_local.sh [--keep-infra]`:** kills by recorded PID, then frees each ALL_PORT (TERM, then KILL after 8 s), then `docker compose stop postgres redis`. **OPA and Keycloak are left running.**

**`scripts/lib.sh`:** `port_pid` (ss), `wait_port_free`, `wait_http` (curl), `ALL_PORTS`.

**Process and port list (host run):**

| process | port | bind |
|---|---|---|
|PostgreSQL (docker)|5433|all|
|Redis (docker)|6380|all|
|Keycloak (docker)|8080|127.0.0.1, mgmt 9000 internal|
|OPA (docker)|8181|127.0.0.1|
|IAM API (uvicorn)|8000|0.0.0.0|
|ANS|8100|0.0.0.0 (ANS_HOST)|
|9 agents|9001–9009|0.0.0.0|
|Vite console|5173|`host: true`|
|Ollama (host)|11434|-|

### 5.4 scripts/ catalogue (invoke from `backend/` with `.venv/bin/python ../scripts/X` unless noted)
| script | purpose | invocation / notes |
|---|---|---|
|setup.sh / run_local.sh / stop_local.sh / lib.sh|see §5.3|bash|
|run_gates.sh|Restarts the API in the GATE profile (`ANOMALY_DETECTOR_ENABLED=false`, rate limit on), seeds credentials and MCP clients, sleeps 35 s, runs phase1 → phase9 gates (`ONLY="phase6 phase7"` subset), lists CONTAINED incidents via `docker compose exec postgres psql`, restarts the API in the NORMAL profile, runs loan_workflow_e2e. Logs go to `.run/gates/`. Exit code = number of failed gates.|`scripts/run_gates.sh` after run_local. **Does not run phase13a_gate, phase12_restart_test or the *_restart_test.sh scripts.**|
|phase1_gate.sh|Identity gate (12 checks), signed reads via cp_sign|bash; **hardcodes the absolute repo path `/home/krithiii/...`** in an embedded Python heredoc, so it is not portable|
|phase1/2/3_restart_test.sh|Identity, credentials and ANS persistence across `docker compose restart postgres` and process restarts|**phase1_restart_test.sh uses unauthenticated `curl /api/v1/agents…`, which has been guarded (identity_read) since Phase 10, so it is likely stale.** phase3 reads only the public ANS routes.|
|phase2…phase8_gate.py, phase45, phase55|Live attack and acceptance gates per phase|README claims 30/40/31/46/68/110/113/132/38 checks|
|phase9_e2e.py|Cross-phase lifecycle scenarios (36)|-|
|loan_workflow_e2e.py|Full officer → coordinator → specialists → HITL journey in the normal profile|-|
|phase12_restart_test.py|Kills and restarts the IAM API mid-workflow; checks AWAITING_APPROVAL, transitions and audit integrity survive|manual|
|phase13a_gate.py|KYC/sanctions gate: real UN/OFAC download, Keycloak officers, maker-checker, screening|manual, needs internet|
|cp_sign.py|Library: builds X-CP-* proofs for gates using the API's keystore (`KEYSTORE_DIR`)|imported|
|provision_agents.py|Creates the agent identities as `identity-authority` (closes S-7)|called by run_local|
|provision_mcp_clients.py|Registers each agent as a Keycloak `private_key_jwt`/EdDSA client with the agent's public JWKS; no secret is created|`--agent`, `--revoke`, `--list`, `--keycloak`, `--admin-user`/`--admin-password` (CLI defaults are the dev bootstrap credential `<secret>`)|
|seed_credentials.py|Issues the demo VC set (1 h TTL; risk-002 SOX credential is about 30 s)|`--replace`|
|refresh_sanctions.py|As `sanctions-list-service`, POSTs /api/v1/sanctions/refresh (the server downloads, verifies and re-screens)|-|
|verify_audit_chain.py|Independent, read-only chain, MAC and checkpoint verifier with a PINNED public key|`--public-key` (required), `--database-url`, `--kid`, `--expect-checkpoint`, `--check-macs`, `--grace-seconds`, `--json`|
|screenshot.py|CDP screenshot after settle (SSE-safe)|`url out --wait --width --height --click --step --port 9222 --browser chromium`|
|package.sh|Zips git-tracked and unignored files; deny-lists .env, .keystore*, .venv, node_modules, .run, *.key.json|`scripts/package.sh [out.zip]`|

Operator CLI: `python -m app.cli {create-agent,list,did-document,sign,verify,terminate,audit,issuers,issue-credential,credentials,verify-credential,revoke-credential}` (typer). It works **directly against the DB and keystore** and bypasses ControlPlaneGuard, so it is an operator-with-host-access path.

### 5.5 Documentation vs code discrepancies
1. **docs/API.md is badly stale.** It documents only Phases 1–3:
   - Missing entirely: policies, HITL, JIT, A2A, MCP, security, loans, loan-workflows, customers, sanctions, console, audit integrity, delegations, lineage, profile, endpoint.
   - It lists `POST /api/v1/jit/request` as "Not implemented yet", but jit.py:101 serves it.
   - It says `POST /api/v1/audit/events` is "Unauthenticated in Phase 1". It is now guarded by `audit_ingest`.
   - It says `/credentials/challenge` reports `single_use_enforced: false` with replay protection in "Phase 9". Phase 10 made the challenge recorded and single-use.
   - Its curl examples (POST /api/v1/agents, /credentials/issue) carry no X-CP proof and would now get 401.
   - It gives agent ports as "9001–9005", but the code uses 9001–9009 and the agent API omits /work, /a2a/send and /a2a/inbound.
   - Its error table omits VALIDATION_ERROR (422).
   - Its "Not implemented" list (`/api/v1/authorization/check`, `/a2a/tasks`, `/mcp/tools/call`, `/sessions`, `/demo/*`) is correctly unrouted, but the equivalents now exist under other paths.
2. **README.md**:
   - The status banner still says "Phases 1, 2 and 3 complete. Five real agent processes"; the code has 9 agents and Phases 1–12 plus 13a.
   - The layout claims `authorization/ enforcement/ sessions/ banking/ protocols/` are "reserved for Phases 4-11, currently empty". All are populated.
   - It shows `python3 scripts/phase1_gate.sh`, but that is a bash script.
   - It claims "1272 tests"; there are about 1,539 `def test_` in 73 files.
   - It describes the frontend as "(Phase 12, partial)".
   - Its scripts list omits phase13a_gate, refresh_sanctions and verify_audit_chain.
3. **QUICKSTART.md** is largely accurate (9 agents, refresh_sanctions, ports, `npm run dev`). Gaps:
   - Its demo-login table omits the `loan.officer.2`, `payment.officer.2` and `no.roles` realm users.
   - "stops API, ANS, agents, postgres, redis" is accurate, but it does not mention that OPA and Keycloak keep running.
   - run_gates.sh does not cover Phase 12 or 13a.
4. **docker-compose.yml**: the header comment is stale (OPA and Keycloak are present), docs-001 is missing (8 agents vs 9), and the OPA tag is unpinned `latest` (resolved 1.20.1).
5. **docs/OPERATIONS_RUNBOOK.md §3** lists "Four signing authorities" (agent, issuer, approval, JIT). It omits the **control-plane administrator keys** (5 principals) and the **audit checkpoint key** (`did:poc:service:audit-integrity#checkpoint-1`), so there are six key classes. Issuer re-keying has no API route ("re-key the issuer identity"). The runbook's other routes (`/hitl/authority/keys/rotate`, `/jit/keys/rotate`, `/jit/agents/{did}/revoke`, `/security/impact/{did}`, `/security/incidents`, `/audit/integrity[/checkpoints]`, `/jit/sweep`, `/a2a/sweep`) all exist.
6. **docs/PRODUCTION_DEPLOYMENT.md** matches the config validators. It does not mention that the prod overlay leaves the ANS, agents and frontend at dev settings (§5.2 a–d).
7. **docs/PHASE_13_PLAN.md:107** references `scripts/seed_lib.py` and `backend/tests/factories.py`. seed_lib.py does not exist (planned).
8. **main.py docstring** (lines 1–28) still says "Not implemented yet … MCP (8), sessions (9), anomaly/trust (10), kill switch (11)". All of these are implemented and routed. The FastAPI app version is "0.1.0" and the ANS version is "0.3.0".
9. **agents/service.py docstring** lists the served routes but omits /work, /present, /coordinate, /credentials and /ans.
10. Memory and notes say "agents 9001-9008". The code runs 9 agents on 9001–9009 (docs-001 on 9009). The compose stack runs 8.
