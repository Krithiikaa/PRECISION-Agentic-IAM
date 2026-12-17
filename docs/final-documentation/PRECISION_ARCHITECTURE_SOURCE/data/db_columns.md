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

