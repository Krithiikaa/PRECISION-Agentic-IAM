# Dossier D: Containment, Audit Integrity, Monitoring/Events, Loan Workflow, KYC/Sanctions, LLM

Repository: `/home/krithiii/Downloads/Precision-August/AGENTIC-IAM-V1-GPT` (branch `main`, HEAD `29d34c0`).
Method: source read directly (read-only). **No tests, gates or scripts were run for this dossier.** "Verified" below means: a named test exists in `backend/tests/` and a project report records a passing run. Paths below are relative to `backend/` unless they start with `policies/`, `scripts/`, `docs/` or `frontend/`.

**Uncommitted work (Phase 13a, plus the Command Center that shipped with it).** These are untracked or modified in the working tree and are labelled **[13a/UNCOMMITTED]**:
- untracked: `app/kyc/*`, `app/api/routes/customers.py`, `app/api/routes/sanctions.py`, `app/db/models/kyc.py`, `app/workflows/execution.py`, migration `alembic/versions/f13a2c7d9e41_*`, `policies/control_plane/kyc.rego`, `scripts/phase13a_gate.py`, `scripts/refresh_sanctions.py`, the tests `test_kyc_api.py`, `test_kyc_units.py` and `test_execution_events.py`, `frontend/src/components/CommandCenter.tsx`, and `frontend/src/lib/executionStream.ts`;
- modified: `app/api/routes/loan_workflows.py` (+95 lines: the `/events` and `/events/stream` endpoints), `app/monitoring/events.py` (+13 lines: the KYC event types), `app/workflows/loan.py` and `app/agents/coordinator.py` (`correlation_id` passthrough).

---

## 1. Module map

| Module | Key classes / functions (file:line) | Role |
|---|---|---|
| `app/sessions/authority.py` | `SessionAuthority` :134; `impact()` :151; `contain()` :252; `reinstate()` :396; `revalidate()` :484; `ReinstatementRefused` :93; `ContainmentReport` :108; `MAX_CASCADE_DEPTH=8` :89; `MIN_REVIEW_LENGTH=20` :90 | Kill switch (the CSA "Session Authority", SA) and its reversal |
| `app/sessions/sss.py` | `SessionStateSynchronizer` :75; `set_state()` :89 (`SELECT … FOR UPDATE`, version+1); `publish()` :137 (Redis PUBLISH, never raises); `session_fact()` :62; `SessionChange.to_message()` :51 | **SSS = "Session State Synchronizer"** (docstring :1). Ledger table `agent_session_states` plus a Redis push |
| `app/sessions/subscriber.py` | `LocalSessionView.apply()` :37 (version-ordered, rejects stale messages); `is_locked()` :49; `subscribe()` :53 (reconnects every 5 s) | The agent-side local fast-fail view |
| `app/sessions/__init__.py` | docstring says "Empty by design" | **stale**: see §8 |
| `app/trust/engine.py` | `TrustEngine` :63; `level_for` :69; `record_signal` :76; `recompute` :110; `assess` :140 | score = max(0, 100 − Σ unexpired signal weights) |
| `app/trust/detector.py` | `AnomalyDetector` :141; `run_once` :213; `_evaluate` :256; `_raise` :349; `_trust_collapsed` :390 → `SessionAuthority.contain` :414; `WEIGHTS` :99; `UNAUTHENTICATED_CLAIMS` :83 | Rule-based detector (not ML) |
| `app/audit/service.py` | `AuditService.record` :16 → `AuditRepository.record` and `event_bus.publish` :28 | The single write path |
| `app/db/repositories/audit.py` | `AuditRepository.record` :26; write-time MAC :47 | HMAC is computed on insert |
| `app/audit/integrity.py` | `derive_mac_key` :147; `mac_payload` :152; `compute_mac` :159; `event_content_hash` :176; `entry_hash` :188; `checkpoint_payload` :199; `ChainVerifier` :266 (`check_mac` :284, `feed` :298, `check_checkpoint` :337, `report` :362); `SEALER_LOCK_KEY` :73; `LOOKBACK_SEQ=5000` :74; `APPEND_ONLY_FUNCTION_DDL` :83 | Pure crypto and verification rules |
| `app/audit/chain.py` | `AuditChain.seal` :154 (`pg_advisory_xact_lock` :165); `_genesis` :129; `_maybe_checkpoint` :202; `verify` :231; `report_violation` :276; `trusted_keys` :116 | Database side: sealer, verifier, alerting |
| `scripts/verify_audit_chain.py` | `main` :36; `SET TRANSACTION READ ONLY` :73; `--expect-checkpoint` :92; `--check-macs` :54 | Independent offline verifier |
| `app/main.py` | `_anomaly_detector` :99; `_audit_integrity` :148; tasks started :316-325 | Background loops |
| `app/monitoring/events.py` | `EventType` :18; `Event` :312; `EventBus` :339; `event_bus` :371 | Event taxonomy and in-process bus |
| `app/api/routes/events.py` | `stream` :69 (`GET /api/v1/events/stream`) | Global SSE that tails `audit_events` |
| `app/api/routes/loan_workflows.py` | `submit` :72; `read_transitions` :118; `EXECUTION_GUARD` :139; `execution_events` :145; `execution_stream` :158 | Loan API and SSE **[the two SSE/history endpoints are 13a/UNCOMMITTED]** |
| `app/workflows/execution.py` **[13a/UNCOMMITTED]** | `_belongs` :98; `events` :112; `poll` :133; `redact` :60; `LOOKBACK_SEQ=400` :43 | Execution trail read from the audit table |
| `app/workflows/loan.py` | `PLAN` :59; `DECISION` :67; `screen()` :72; `LoanWorkflowRunner` :90; `run_once` :135; `_assess` :189; `_decide` :209; `_delegate` :244; `next_delay` :112 | Coordinator's workflow runner |
| `app/workflows/peer.py` | `sign_instruction` :57; `InstructionVerifier.verify` :77; `enforce_as_self` :122; `FINDINGS_FIELDS`/`minimise` :156/:166 | Coordinator→specialist hop and specialist→AEM hop |
| `app/agents/coordinator.py` | `Coordinator.resolve_capability` :133 (LLM); `verify_selection` :192; `coordinate` :254 | ANS discovery plus DID-document cross-check |
| `app/agents/service.py` | `/work` :669; LocalSessionView wiring :392-394; runner start :421-428; `/task` :534 (LLM) | Agent process |
| `app/banking/store.py` | `submit` :194; `_transition` :177; `claim_next` :283; `record_outcome` :340; `approve` :415; `decline` :432; `LEASE_SECONDS=120` :55; `RESUME_AFTER_SECONDS=15` :54 | Durable workflow (PostgreSQL) |
| `app/banking/adapters.py` | `_KYC` :54, `get_kyc_record` :66, `_FRAUD` :73, `get_fraud_signals` :84, `verify_loan_documents` :101, `assess_loan_risk` :112, `claim_next_loan_workflow` :151, `record_loan_workflow_outcome` :158, `approve_loan_application` :175 | **SIMULATED** adapters |
| `app/enforcement/resources.py` | `_CREDIT_RECORDS` :53 (customer-007/042/666), `_LOAN_APPLICATIONS` :136, `material_attributes` :264 | In-memory demo fixtures |
| `app/enforcement/aem.py` | `enforce` :266 | AEM (the enforcement point) |
| `app/kyc/*` **[13a/UNCOMMITTED]** | `validation.py` (PAN :34/:37, Verhoeff :64, `normalise_aadhaar` :71, `aadhaar_hmac` :86); `sanctions.py` (`parse_un` :145, `parse_ofac` :197, `download` :251, `load` :272); `screening.py` (`jaro_winkler` :46, `name_score` :82, `screen` :201); `service.py` (`onboard` :189, `review_document` :284, `dispose_match` :347, `verification_blockers` :376, `verify` :396, `reject` :419, `kyc_record` :438); `documents.py` (5 MB :16, magic bytes :23-25) | Customers, KYC and sanctions |
| `app/llm/*` | `LLMProvider` (provider.py :39); `OllamaProvider` (ollama.py :25; `generate` :88; `build_llm_provider` :157) | LLM |

---

## 2. The loan workflow as implemented

### 2.1 Participants

| Participant | Identity / port | Tool (protected, through the AEM) | Resource / action | Source |
|---|---|---|---|---|
| Loan officer (human, Keycloak) | role LOAN_OFFICER | `POST /api/v1/loan-workflows` | `loan_workflow_submit` | routes/loan_workflows.py:70; policies/control_plane/humans.rego:56 |
| Coordinator agent | `coordinator-001` :9001 | `claim_next_loan_workflow`, `record_loan_workflow_outcome` | `loan_workflows` claim/record | agents/definitions.py:37-52 |
| KYC agent | `kyc-001` :9002 | `get_kyc_record` | `kyc_records` read | definitions.py:55-66 |
| Risk/affordability agent | `risk-002` :9006 (the only holder of `affordability_assessment`) | `assess_loan_risk` | `risk_models` assess | definitions.py:102-121 |
| Credit agent | `risk-001` / `risk-002` / `risk-003` (chosen by the ANS) | `get_credit_profile` | `credit_records` read | definitions.py:69-136 |
| Document agent | `docs-001` :9009 | `verify_loan_documents` | `loan_documents` verify | definitions.py:170-182 |
| Fraud agent | `fraud-001` :9004 | `get_fraud_signals` | `fraud_signals` read | definitions.py:85-96 |
| Decision agent | `decision-001` :9005 | `approve_loan_application` | `loan_applications` approve | definitions.py:185-200 |
| ANS | separate service | discovery by capability | — | ans_client.py:186-197 |
| PIP / PDP / OPA | IAM API | every AEM call | — | authorization/pip.py, pdp.py |
| HITL | IAM API, `/api/v1/hitl/approvals/{id}/decide` | — | `approval_decide` | api/routes/hitl.py:347 |
| **Not used by the loan workflow** | JIT mandates (no `jit_grant_id` is passed), the Phase 7 A2A transaction protocol (peer hops use control-plane proofs, not `/a2a/send`), MCP, `payments-001` (no disbursement), the LLM | — | loan.py, peer.py; console.py:306 "the loan workflow makes no LLM calls" |

### 2.2 Ordered steps

| # | Step | Actor | file:line | Audit events |
|---|---|---|---|---|
| 1 | Officer submits (`customer_id` must match `^customer-…`; amount, term, declared income, documents as content). ControlPlaneGuard `loan_workflow_submit`. An optional `Idempotency-Key` returns the original on a repeat; the same key with a different body gives 409 | human | routes/loan_workflows.py:54-98; store.py:194-249 | `LOAN_WORKFLOW_TRANSITION` (None→SUBMITTED, request_id = workflow_id); `LOAN_WORKFLOW_SUBMITTED` |
| 2 | Rows created: `loan_applications` (status AWAITING_DECISION, id `loan-w…`), `loan_documents` (SHA-256 only), `loan_workflows` (SUBMITTED), `loan_workflow_transitions` | store | store.py:215-245 | as above |
| 3 | Runner loop: if the local SSS view says *self* is locked out, skip | coordinator | loan.py:117-137 | — |
| 4 | Claim: `enforce_as_self("claim_next_loan_workflow")`, signed with the coordinator's key, then PIP → PDP/OPA (`loan/workflow.rego` row `loan_workflows/claim`) → AEM → `store.claim_next`: expired leases are returned to the queue, then `FOR UPDATE SKIP LOCKED` picks the oldest SUBMITTED (or an AWAITING_APPROVAL older than 15 s) and takes a lease (token, 120 s) | coordinator → AEM | loan.py:138; peer.py:122-149; aem.py:266-590; store.py:283-337; policies/loan/workflow.rego | `AEM_INTERCEPT`, PDP events, `AEM_ALLOWED`, `TOOL_EXECUTED`, `LOAN_WORKFLOW_TRANSITION` (→IN_PROGRESS) |
| 5 | A refused claim backs off exponentially (5 s × 2^n, cap 300 s) so the coordinator does not trigger DENIAL_BURST | coordinator | loan.py:109-115, 139-144 | — |
| 6 | Recovery: if the application is already APPROVED/DECLINED, record the outcome without re-deciding (`recovered: true`) | coordinator | loan.py:152-165 | — |
| 7 | For each of the 5 steps in `PLAN` (**sequential**): `coordinator.coordinate(capability=step.capability, correlation_id=<wf>-<step>)`. The capability is passed explicitly, so **there is no LLM call**. The ANS catalogue check is followed by ANS `discover` and then `verify_selection` (identity ACTIVE, ANS endpoint ∈ DID Document `service`, verificationMethod present) | coordinator → ANS → IAM | loan.py:191-193, 250-258; coordinator.py:254-312, 192-251 | `ANS_DISCOVERY_*` (carrying `correlation_id`), `ANS_AGENT_SELECTED` |
| 8 | Signed instruction (control-plane proof; body carries `audience` = specialist DID) sent with `POST {endpoint}/work` (httpx timeout 45 s) | coordinator → specialist | loan.py:259-274; peer.py:57-63 | — |
| 9 | The specialist checks its local lockout (423), then verifies: headers present, freshness (120 s), nonce not replayed, audience == self, sender DID document ACTIVE, Ed25519 signature. It then checks the sender's lockout and that the tool is in its own `planned_tools` | specialist | agents/service.py:669-701; peer.py:77-119 | agent `INSTRUCTION_REJECTED` (through signed ingest) |
| 10 | The specialist calls the AEM **as itself** (`enforce_as_self`, retries on 429). PIP collects identity, live credentials, delegation chain, trust, **SSS session fact** and approval/JIT facts. OPA decides: `loan/workflow.rego` (specialist rows), `security/session.rego`, `security/trust.rego`, `loan/resource_scope.rego`, `credit.rego`. On ALLOW the AEM mints a per-invocation grant and runs the adapter | specialist → AEM → PDP/OPA | service.py:702-708; pip.py:205-298; aem.py:266-590 | `AEM_INTERCEPT`, `AUTHORIZATION_REQUESTED`, `PIP_CONTEXT_COLLECTED`, `OPA_DECISION`, `PDP_EVALUATION`, `POLICY_ALLOW/DENY`, `AEM_ALLOWED`/`AEM_BLOCKED`, `TOOL_EXECUTED` (request_id `<wf>-<step>`) |
| 11 | Result is minimised before returning to the coordinator (for example KYC returns only identity_verified, address_verified, sanctions_hit and pep) | specialist | peer.py:156-176; service.py:709-710 | — |
| 12 | Screening (a business rule, not authorization): decline if KYC not verified or sanctions hit, fraud HIGH, documents incomplete, affordability HIGH/UNASSESSABLE, or credit < 620 | coordinator | loan.py:72-87, 202-206 | — |
| 13 | Decision step to `decision-001` (`approve_loan_application`, purpose `loan_decision`, request_id `<wf>-decision`). OPA `loan/amount.rego` with `policies/data/loan_amount_policy.json`: ≤ ₹10,00,000 gives agent ALLOW; ≤ ₹50,00,000 needs 1 human; above that needs 2 humans; REDUCED trust also escalates (`trust.rego` :36) | decision agent → AEM | loan.py:209-214; aem.py:345-366 | `POLICY_ESCALATED`, `APPROVAL_REQUESTED`, `AEM_BLOCKED` (HUMAN_APPROVAL_REQUIRED) |
| 14 | On escalation the AEM opens an approval (idempotent per binding digest) and the outcome AWAITING_APPROVAL is recorded with the approval id and request id | AEM / HITL / coordinator | aem.py:1404-1430; hitl/service.py:267-300; loan.py:222-229 | `LOAN_WORKFLOW_TRANSITION` (→AWAITING_APPROVAL) |
| 15 | A human LOAN_OFFICER decides. Maker-checker means the officer of record cannot approve (Rego `cp-humans` plus the hard stop `_refuse_self_approval`, which fails closed). Dual control requires distinct sign-offs | human | api/routes/hitl.py:347; hitl/service.py:445-603 | `APPROVAL_VIEWED`, `APPROVAL_SIGNOFF_RECORDED`, `APPROVAL_APPROVED`/`REJECTED`, `APPROVAL_SELF_APPROVAL_REJECTED` |
| 16 | Resume: after 15 s the workflow is re-claimable and `_decide` re-asks the PDP **with** the approval id (same request_id). On ALLOW the AEM **consumes** the approval (conditional UPDATE) before the tool runs, then `store.approve` (UPDATE … WHERE status='AWAITING_DECISION', at most once) | coordinator → decision agent → AEM | store.py:309-313; loan.py:166-168, 209-221; aem.py:460-490; store.py:415-429 | `AUTHORIZATION_REEVALUATED`, `APPROVAL_CONSUMED`, `TOOL_EXECUTED` |
| 17 | Record the outcome with the claim token (fencing). It is retried 5× on 429. Terminal APPROVED/DECLINED/FAILED; DECLINED also declines the application | coordinator | loan.py:173-185; store.py:340-389 | `LOAN_WORKFLOW_TRANSITION` (→terminal) |

**Durable states** (`store.py:50-51`, transitions written by `_transition` :177): `SUBMITTED → IN_PROGRESS → {AWAITING_APPROVAL, APPROVED, DECLINED, FAILED}`; `AWAITING_APPROVAL → IN_PROGRESS` (resume); `IN_PROGRESS → SUBMITTED | AWAITING_APPROVAL` (lease expiry, :288-299). The application has its own status: `AWAITING_DECISION → APPROVED | DECLINED`.

**Decision points:** screening (loan.py:72), amount bands and trust (Rego), the human decision, and the at-most-once decision guard.

### 2.3 Real vs simulated data

| Data | Status | Evidence |
|---|---|---|
| Applications, documents (SHA-256 only), workflow, transitions | **Real durable PostgreSQL rows**, but the application is entered by an officer about a fixture customer | store.py; migration e12c5f9a3d20 |
| KYC record used by the workflow | **SIMULATED** fixture `_KYC` (customer-007/042/666 only). The Phase 13a real KYC (`kyc_record()`, service.py:438) is **not wired** to `get_kyc_record`, which tools.py:464 still binds to `adapters.get_kyc_record` | adapters.py:54-70 |
| Fraud signals | **SIMULATED** `_FRAUD` | adapters.py:73-91 |
| Credit profile | **SIMULATED** `_CREDIT_RECORDS` (742 / 588 / 701) | resources.py:53-90 |
| Documents check | Real stored digests, but "verified" only means a digest exists for the type | adapters.py:101-109 |
| Affordability | Deterministic: flat 11% EMI on **declared** income | adapters.py:112-139 |
| Payment / disbursement | **None.** "No workflow step moves money" | PHASE_12_FINAL_REPORT §2C |

Practical consequence: only `customer-007` can be approved. `customer-042` is declined (credit 588 < 620), `customer-666` is declined (sanctions/fraud), and any other customer FAILS at the KYC step (ResourceNotFound).

### 2.4 Failure handling

| Failure | Where handled | Outcome |
|---|---|---|
| Invalid or revoked credential of a specialist | PIP live credential verification; `credential_state.rego` | AEM DENY → step `executed=False` → workflow **FAILED** naming the step (loan.py:195-200). Test `test_loan_workflow::TestRunner::test_a_revoked_specialist_fails_the_workflow_at_its_step` |
| Coordinator credential expired or revoked | claim DENY | No claim; exponential back-off (loan.py:139-144). Tests `TestRunner::test_without_a_coordinator_credential_nothing_is_claimed`, `TestRefusalBackoff` |
| Agent suspended or terminated | PIP `subject.active` | DENY → FAILED. `test_session_trust_sync::TestIdentityChangesTakeEffectOnTheNextRequest` |
| Bad signature on an instruction | peer.py:112-114 → 401 | `INSTRUCTION_REFUSED` → FAILED. `TestPeerInstructions::test_a_tampered_instruction_is_refused` |
| Replayed or misaddressed instruction | peer.py:86-95 | 401. `test_a_valid_instruction_is_accepted_once`, `test_an_instruction_for_another_agent_is_refused` |
| Sender inactive | peer.py:101-104 | 401. `test_an_inactive_sender_is_refused` |
| ANS: no match or revoked agent | coordinator.py:295-301 | `NOT_DISCOVERED` → FAILED |
| ANS endpoint substitution | coordinator.py:233-243 | VERIFICATION_FAILED → FAILED |
| ANS **unreachable** (HTTP error) | **Not specifically handled.** `raise_for_status` (ans_client.py:191/196) raises an httpx error, which `_delegate` does not catch (it catches only `CoordinationError`, loan.py:254) | The exception propagates to `run_forever` (loan.py:121) and is logged. The workflow stays IN_PROGRESS until the 120 s lease expires, then returns to SUBMITTED and re-runs all steps |
| OPA unreachable / PIP failure | pdp.py:132-139, 185-204 | `AUTHORIZATION_UNAVAILABLE` (fail closed) → FAILED. `test_session_trust_sync::TestFailClosed::test_an_unreachable_policy_engine_denies` |
| OPA DENY | aem.py:368-457 | `AEM_BLOCKED` → FAILED (or DECLINED for `APPROVAL_REJECTED`) |
| AEM / tool exception | aem.py:543-556 (returns executed=False, no `AEM_BLOCKED` event); durable tools run in a SAVEPOINT (tools.py:202) | FAILED. `test_durable_loan_workflow::test_a_failing_durable_tool_leaves_no_partial_write` |
| Human rejection | loan.py:236-239 | **DECLINED** |
| Approval replay | PDP `APPROVAL_ALREADY_CONSUMED` (aem.py:394-420) or lost consume race (aem.py:466-490) | DENY → FAILED, unless the application is already decided, in which case the recovery path is taken (loan.py:152). Decision at most once (store.py:415). `TestRecoveryWithoutRepetition` |
| Approval or request expiry (TTL 300 s / 900 s, config.py:175-177) | HITL `_expire`, `fact_for` | **No dedicated branch in loan.py.** The re-check yields either a fresh HUMAN_APPROVAL_REQUIRED (AWAITING_APPROVAL) or a DENY (→ FAILED). Inferred, not tested |
| JIT expiry | — | **Not applicable**: the loan workflow uses no JIT mandates |
| Containment of a specialist | ANS REVOKED + PDP `SESSION_TERMINATED_SECURITY_LOCKOUT` + local 423 | FAILED at that step (live evidence E2E-E: FRAMEWORK §7, `fraud-001` contained in 145 ms) |
| Containment of `decision-001` while AWAITING_APPROVAL | `cancel_for_agent` (authority.py:310) | Approval CANCELLED. On resume the ANS has no match → FAILED. Command Center shows "Approval cancelled" (CommandCenter.tsx:56) |
| Containment of the coordinator | loan.py:136 (stops claiming); PDP denies the claim | **Not specifically handled**: a held lease expires and the workflow waits for any coordinator. There is only one (`coordinator-001`) |
| Rate limit (429) | peer.py:137-145; loan.py:173-182, 230-235 | Retry; an AWAITING workflow stays paused |
| DB failure | API errors; claim non-200 → refusal back-off | Not specifically handled beyond fail-closed and back-off |
| Agent crash, timeout or abandoned run | lease expiry (store.py:286-299); specialist timeout → `UNREACHABLE` (loan.py:269-271) | Reclaim (`TestRecovery`), or FAILED for a timeout |
| Stale run overwriting a newer one | fencing token (store.py:363-366) | WorkflowConflict. `test_a_stale_run_cannot_overwrite_the_run_that_replaced_it` |

---

## 3. Containment (Session Authority)

### 3.1 `contain()` steps: one DB transaction, committed by the route, then pushed

| Step | What happens | file:line |
|---|---|---|
| 0 | Justification of at least 10 characters; refused with 409 if already LOCKED_OUT; take an impact snapshot (credentials, JIT, MCP, approvals, children, A2A peers, activity, ANS, alerts, trust) | authority.py:263-275, 151-247 |
| 1 | Incident id `inc-YYYYMMDD-<hex>` | :276 |
| 2 | **The control**: SSS ledger → `TERMINATED_IMMEDIATE_SECURITY_LOCKOUT` (row locked, version+1, audited `SSS_UPDATED` with decision `LOCKED_OUT`) | :281-284; sss.py:89-135 |
| 3 | Identity: ACTIVE → SUSPENDED (keys kept) | :287-293 |
| 4 | Every live JIT mandate revoked | :296-300 |
| 5 | Every live MCP session revoked | :303-306 |
| 5b | **Every HITL PENDING or APPROVED-unspent approval CANCELLED** (one conditional UPDATE, race-safe against `consume`) | :309-312; hitl/service.py:1094-1119 |
| 6 | ANS entry → REVOKED (`ANS_AGENT_REVOKED`) | :320-329 |
| 7 | VCs revoked **only if** `revoke_credentials=True` (irreversible) | :332-341 |
| 8 | **Recursive cascade**: every ACTIVE child (`parent_agent_id`) is contained recursively, depth < 8. Each child gets its **own incident** | :344-358 |
| 9 | OPEN alerts → CONTAINED; count of unaffected active agents; `SecurityIncident` row; `INCIDENT_CONTAINED` event | :361-383 |
| Push | After commit, the route publishes every `SessionChange` on the Redis channel `agentic-iam:sss` (config.py:369). A failure returns `delivered:false` and the lockout is still enforced by the ledger | routes/security.py:139-148; sss.py:137-162 |
| Enforce | PIP reads the ledger on every decision (pip.py:295) and `policies/security/session.rego:17-23` denies. Agents fast-fail locally (service.py:683-697; loan.py:136) | — |

**Triggers:** manual `POST /api/v1/security/incidents` (op `incident_contain`, IAM_ADMIN human or the `identity_admin` machine role, humans.rego:78; administration.rego:130), or **automated**. In the automated path the detector records a signal; when trust crosses into UNTRUSTED (<40, config.py:334) and `auto_containment_enabled` (config.py:367) is set, `_trust_collapsed` calls `contain(trigger=AUTOMATED, opened_by="system:anomaly-detector")` (detector.py:379-418). A drop into REDUCED (<70) only sets SSS `REDUCED_TRUST` (detector.py:381-388). Only authenticated-subject events move trust (detector.py:14-22, 83-86).

### 3.2 Lifecycle states (for a diagram)

Ledger (`SessionState`, db/models/security.py:46): `ACTIVE ⇄ REDUCED_TRUST` (detector) → `TERMINATED_IMMEDIATE_SECURITY_LOCKOUT` (contain, from either). Reinstate goes `LOCKOUT → ACTIVE`.
Incident: `CONTAINED → REINSTATED` (IncidentStatus :74). Alerts: `OPEN → CONTAINED → RESOLVED`. Identity: `ACTIVE → SUSPENDED → ACTIVE`. ANS: `→ REVOKED` (stays REVOKED until the agent re-registers). Approvals: `PENDING/APPROVED → CANCELLED` (terminal). JIT/MCP/VCs: revoked, never restored.

### 3.3 Reinstatement (`reinstate()` :396-482)

1. Lock the incident. Refuse if it is not CONTAINED; if the review is shorter than 20 characters; or if `reinstated_by == opened_by` (separation of duties). Each refusal is audited `INCIDENT_REINSTATEMENT_REFUSED` and committed even though the request fails (routes/security.py:160-171).
2. A TERMINATED agent gets a 409.
3. **`revalidate()` (:484-529)**: identity not terminated; not expired; at least one ACTIVE key; **every delegation ancestor ACTIVE and not locked out** (walk ≤ 8). If any check fails the refusal is a 409 with a structured `revalidation` list.
4. SSS → ACTIVE; identity SUSPENDED → ACTIVE; unexpired trust signals **retired** (expires_at = now, rows kept); trust recomputed; incident REINSTATED with the review stored; alerts → RESOLVED; `INCIDENT_REINSTATED`.
5. Still required (returned to the caller): ANS re-registration with a fresh signed proof. Revoked VCs and JIT stay revoked. **Children are not reinstated with the parent**; each child incident is reinstated separately, and only after its parent returns.

### 3.4 Tests

| Test (file::class::name) | Covers |
|---|---|
| test_trust_and_containment::TestSessionAuthority::test_containment_stops_the_agent_on_every_path | steps 2-7, AEM blocked |
| ::test_children_are_contained_with_their_parent | recursive cascade |
| ::test_reinstatement_requires_a_different_person / ::test_reinstatement_requires_a_review / ::test_reinstatement_restores_access_and_retires_signals / ::test_a_terminated_agent_cannot_be_reinstated / ::test_containing_twice_is_a_conflict / ::test_a_justification_is_required / ::test_credentials_are_revoked_only_when_asked / ::test_the_sss_version_strictly_increases / ::test_a_push_failure_is_reported_and_the_ledger_still_enforces | reinstatement rules, SSS |
| ::TestDetector::test_trust_collapse_contains_only_the_offending_agent / ::test_a_forged_identity_claim_alerts_but_never_moves_trust / ::test_auto_containment_can_be_switched_off / ::test_a_denial_burst_degrades_to_reduced_and_updates_the_ledger | automated trigger |
| ::TestLocalSessionView::test_a_lockout_and_its_reversal_apply_in_version_order / ::test_a_published_change_reaches_a_subscriber / ::test_malformed_messages_change_nothing | Redis push and local view |
| ::test_the_suite_never_pushes_on_the_live_sss_channel | P12-11 regression |
| test_phase12_containment::TestApprovalsDoNotOutliveContainment (5 tests) | approval cancellation |
| ::TestReinstatementRevalidatesTrust::test_a_child_cannot_be_reinstated_while_its_parent_is_contained / ::test_an_agent_with_no_active_key_is_not_reinstated / ::test_an_expired_identity_is_not_reinstated | revalidation |
| ::TestContainmentCannotBeInvokedOrUndoneByTheWrongParty (5, incl. ::test_a_contained_agent_cannot_spawn_a_child_to_escape) | unauthorized invocation |
| ::TestRefusalCarriesTheRevalidation (2) | structured 409 |
| test_delegated_identities::TestLifecycle::test_containing_a_parent_contains_its_spawned_children | cascade for spawned children |
| test_session_trust_sync::TestDelegationFollowsTheParent / ::TestDelegationChainFact | `DELEGATION_CHAIN_INACTIVE` (session.rego:30-36) |

Documented results: T-P12C 15/15 and T-ST 12/12, plus the full suite of 1,615 passed / 0 failed / 1 skipped (PHASE_12_FINAL_REPORT §5, §9). Kill switch measured at 121-250 ms (FRAMEWORK §11).

---

## 4. Audit integrity

### 4.1 Record and chain formats

| Element | Format | file:line |
|---|---|---|
| `audit_events` row | id (uuid4), seq (monotonic identity), occurred_at, event_type, agent_did, session_id, request_id, resource, action, decision (≤32 chars), reason, event_metadata (JSONB), **integrity_mac** | db/models/audit.py:32-52; repositories/audit.py:42-61 |
| MAC key | `HKDF-SHA256(KEYSTORE_MASTER_KEY, info="precision/audit-event-mac/v1")`. Never stored in the DB | integrity.py:147-149 |
| MAC | `HMAC-SHA256(key, canonical{domain:"precision-audit/v1", id, the 8 fields, metadata})`. **Excludes seq and occurred_at** | integrity.py:152-160 |
| Canonical encoding | JSON with sorted keys and compact separators; numbers as normalised decimal `{"#n": …}`; non-JSON values refused | integrity.py:102-127 |
| content_hash | `SHA-256(canonical{domain, id, seq, occurred_at (UTC µs), fields, metadata, integrity_mac})` | :176-181 |
| entry_hash | `SHA-256(canonical{domain, chain_index, kind, event_seq, event_id, content_hash, prev_hash})` | :188-193 |
| Genesis | index 0, kind GENESIS, prev = 64 zeros, `detail.covers_from_seq` (migration: max_seq+1; lazy: 1) | chain.py:129-151; migration d12a0c4e7b51:69-80 |
| Checkpoint | Ed25519 over canonical{domain:"precision-audit-checkpoint/v1", chain_index, entry_hash, signed_at, kid}. Key `did:poc:service:audit-integrity#checkpoint-1` in the keystore. At most every 30 s or 1,000 entries; also written to the process log | chain.py:202-228; config.py:343-351 |
| Append-only | trigger `audit_append_only()` BEFORE UPDATE OR DELETE on audit_events, audit_chain and audit_checkpoints (it does not stop the table owner) | integrity.py:83-96; migration :85 |

### 4.2 Sealing

`_audit_integrity` loop (main.py:148-194): every `audit_seal_interval_seconds` (2 s) → `AuditChain.seal()`. `pg_advisory_xact_lock(SEALER_LOCK_KEY)` (transaction-scoped, so a crash cannot leave it held); look back 5,000 seq from the max sealed seq; seal committed unsealed rows in **sealing order** (batch 2,000). UNIQUE constraints on chain_index, event_id and event_seq are the backstop against forks. A full sweep runs at start-up and after each verification. Verification runs every 900 s; OK writes `AUDIT_INTEGRITY_VERIFIED`, a failure writes `AUDIT_INTEGRITY_VIOLATION` plus a CRITICAL **unattributed** alert, de-duplicated per finding set (chain.py:276-318). Production refuses `audit_sealer_enabled=false` (test `TestTheSealerCannotBeSwitchedOffInProduction`).

### 4.3 Verification algorithm (`ChainVerifier`, integrity.py:266-376; shared by the API and the offline script)

1. Walk the chain in index order. The index must equal the expected index (`CHAIN_GAP`); recompute entry_hash (`ENTRY_HASH_MISMATCH`); entry 0 must be GENESIS linking to zeros, and its detail hash must match (`GENESIS_INVALID`); prev_hash must equal the previous entry_hash (`CHAIN_LINK_BROKEN`).
2. For each EVENT entry: the event must exist (`EVENT_DELETED`), its seq and content hash must match (`EVENT_MODIFIED`), and its MAC must be valid (`EVENT_MAC_MISSING` / `EVENT_MAC_INVALID`).
3. Checkpoints: the kid/public key must equal the **trusted** key (keystore or pinned; **never read from the DB**) (`CHECKPOINT_UNTRUSTED_KEY`), the signature must verify (`CHECKPOINT_SIGNATURE_INVALID`), and the named entry must exist with the same hash (`CHECKPOINT_MISMATCH`, which catches truncation and rewrite).
4. Unsealed rows with seq ≥ covers_from are MAC-checked. If one is older than the grace period (120 s) it is reported `UNSEALED_STALE`.
5. Rows before `covers_from_seq` are **counted and reported**, never marked verified.
6. Offline only: `--expect-checkpoint idx:hash` gives `EXTERNAL_CHECKPOINT_MISMATCH`. `--check-macs` needs `KEYSTORE_MASTER_KEY`; without it MACs are reported "NOT CHECKED". The script runs in a READ ONLY transaction (verify_audit_chain.py:73-117). Exit codes: 0 / 1 / 2.

API: `GET /api/v1/audit/integrity` and `/integrity/checkpoints` (routes/audit.py:94-129, op `audit_read`).

### 4.4 Coverage boundaries

| Covered | NOT covered |
|---|---|
| Every `audit_events` row with seq ≥ covers_from_seq: modification, deletion, reorder, insertion, forged rows without the key, chain rewrite behind a checkpoint | **Legacy rows** before genesis: 710,340 on the dev host, reported as outside coverage (PHASE_12 §2B) |
| Unsealed rows within grace (MAC only) | Deleting a row **between commit and sealing** (~2 s window) (integrity.py:41-42) |
| Truncation, when a later checkpoint survives | Truncating the tail **together with every later checkpoint**: detectable only against an externally retained checkpoint (procedural) |
| — | An attacker holding **both the DB and the master key** (no HSM: BLOCKED_EXTERNAL) (integrity.py:46-49) |
| — | Changing `occurred_at`/`seq` of an **unsealed** row (the MAC excludes them; inferred from integrity.py:152-156) |
| — | Other tables (`loan_workflow_transitions`, `security_incidents`, `agent_session_states`, `approval_requests`, `customers`/`kyc_*`) are **not hash-chained**. Their changes are mirrored as audit events only |
| — | Structured process logs, the agent-local `LocalEventStream`, Redis SSS messages, and the in-process `event_bus` |

### 4.5 Tests

`test_audit_integrity.py` has 35 tests across these classes: TestCanonicalEncoding (3), TestSealingAndVerification (6, incl. `test_legacy_events_are_reported_as_outside_coverage_not_verified`), TestTamperingIsDetected (13: `test_modifying_a_sealed_event`, `test_modifying_only_the_timestamp`, `test_deleting_a_sealed_event`, `test_reordering_two_events`, `test_inserting_a_forged_event_without_the_key`, `test_rewriting_the_chain_after_an_edit_is_caught_by_the_checkpoint`, `test_truncating_the_tail_is_caught_by_the_checkpoint`, `test_a_checkpoint_signed_by_another_key_is_not_trusted`, `test_an_event_left_unsealed_past_the_grace_period_is_reported`, …), TestActionableSignal (3), TestAppendOnlyGuard::test_the_trigger_refuses_update_and_delete, TestConcurrencyAndRestart (3: `test_concurrent_writers_and_two_sealers_produce_one_valid_chain`, `test_a_transaction_that_commits_late_is_chained_late_not_skipped` (P12-5), `test_a_restarted_sealer_continues_the_same_chain`), TestIntegrityAPI (3), TestIndependentVerifier::test_the_standalone_verifier_agrees_and_detects_tampering, and TestTheSealerCannotBeSwitchedOffInProduction. Documented: T-AI 35/35, and the standalone verifier reported VERIFIED on the live DB (PHASE_12 §5).

---

## 5. Execution events and SSE

| Stream | Endpoint | Source | Guard | Consumer |
|---|---|---|---|---|
| Global audit stream | `GET /api/v1/events/stream?replay=N` | polls `audit_events` every 0.4 s, `seq > cursor`; frames `event: <EVENT_TYPE>`; keepalive every 15 s | `audit_read` / `event_stream` | `frontend/src/pages/Audit.tsx:201` (fetch-based SSE with a Bearer token) |
| Workflow history **[13a/UNCOMMITTED]** | `GET /api/v1/loan-workflows/{id}/events?after_seq&limit` | `execution.events()`: rows that `_belongs` to the workflow (request_id == wf, request_id LIKE `wf-%` with escaping, request_id ∈ the workflow's transitions, metadata.workflow_id, metadata.correlation_id LIKE `wf-%`), ordered by seq, **redacted** | `loan_execution_read`: officer of record (read from the DB), AUDITOR, or `loan_admin` machine | `frontend/src/lib/executionStream.ts:46` |
| Workflow live stream **[13a/UNCOMMITTED]** | `GET /api/v1/loan-workflows/{id}/events/stream?after_seq` (+ `Last-Event-ID`) | polls every 0.5 s; re-reads a 400-seq look-back, de-duplicates per connection; frames `id: <seq>` with `event: audit` and `event: workflow` (on a version change); `retry: 3000`; keepalive | same | `executionStream.ts:57` → `components/CommandCenter.tsx` (used by `pages/Workflow.tsx`) |
| Per-agent stream | agent `GET /events` | in-process `LocalEventStream` | — | agent-local |

**Event types (EventType, events.py:18-309)**, grouped: identity (Phase 1), credentials (2), ANS/coordinator (3), authorization/AEM/policy (4), control plane (4.5), HITL (5/5.5), JIT (6), A2A (7), MCP (8), `TOOL_EXECUTED`, trust/SA (`ANOMALY_DETECTED`, `ANOMALY_DETECTOR_DISABLED`, `TRUST_UPDATED`, `SSS_UPDATED`, `SESSION_REVOKED`, `INCIDENT_CONTAINED/REINSTATED/REINSTATEMENT_REFUSED`), loan (`LOAN_WORKFLOW_SUBMITTED/STEP/COMPLETED/TRANSITION`), **13a** (`CUSTOMER_ONBOARDED`, `KYC_DOCUMENT_UPLOADED/OPENED/REVIEWED`, `KYC_SCREENED`, `KYC_MATCH_DISPOSED`, `KYC_VERIFIED/REJECTED`, `SANCTIONS_LIST_LOADED/REFUSED`), audit integrity (`AUDIT_INTEGRITY_VERIFIED/VIOLATION`), and delegation (`AGENT_SPAWNED`, …). Declared but never emitted: `A2A_SESSION_TERMINATED`. `LOAN_WORKFLOW_STEP` and `LOAN_WORKFLOW_COMPLETED` are declared, but no emitter was found in the workflow code (transitions use `LOAN_WORKFLOW_TRANSITION`).

**CommandCenter** (read-only). It maps events to components (WORKFLOW, OFFICER, ANS, PIP, PDP/OPA, AEM, TOOL, HITL, SECURITY; executionStream.ts:107-120) and derives card status from events (CommandCenter.tsx:49-60): completed, failed (ANS no match), rejected, cancelled, awaiting, approved_waiting, denied, incomplete and running. Steps hard-coded in the UI mirror `PLAN` (CommandCenter.tsx:19-26). Telemetry reports `token_usage: null`, "the loan workflow makes no LLM calls" (console.py:306).

**Tests** (`test_execution_events.py`, 20, [13a/UNCOMMITTED]): TestMembership (prefix and LIKE escaping), TestRedaction, TestLiveStreamSemantics::test_a_late_committing_row_is_still_delivered_and_nothing_twice, ::test_history_survives_a_restart, TestAccessIsDecidedByPolicy (officer of record only, auditor yes, identity admin no, stream guarded), TestANSCorrelation, and TestTelemetryIsMeasuredOrAbsent. **No backend test exercises `/api/v1/events/stream`.** E2E: `frontend/e2e/command_center_e2e.py` (untracked; no recorded result found).

---

## 6. KYC and sanctions (Phase 13a) [13a/UNCOMMITTED]

| Mechanism | Implementation | file:line |
|---|---|---|
| PAN | regex `^[A-Z]{3}[ABCFGHJLPT][A-Z][0-9]{4}[A-Z]$`, holder type must be `P`; **no check-character test** (algorithm unpublished) | kyc/validation.py:34-45 |
| Aadhaar | 12 digits, first digit 2-9, **Verhoeff** checksum; stored only as an HMAC (HKDF info `precision/aadhaar-hmac/v1` from the master key) plus the last 4 digits | :48-89 |
| Phone / email / PIN / age | +91 mobile 6-9; RFC-ish email; 6-digit PIN; age 18-100 | :93-131 |
| Documents | PDF/JPEG/PNG detected by magic bytes; ≤ 5 MB; SHA-256; safe filename; served with nosniff/no-store/CSP | kyc/documents.py:16-55 |
| Lists | UN SC Consolidated XML (`scsanctions.un.org`) and OFAC SDN XML (`sanctionslistservice.ofac.treas.gov`); size cap 200 MB; **DOCTYPE/ENTITY refused**; OFAC `Record_Count` must equal the parsed count; URL, publisher stamp and SHA-256 recorded; a refresh supersedes old rows but keeps them | kyc/sanctions.py:1-20, 81-87, 197-237, 251-304; config.py:411-418 |
| Screening | individuals only, every alias; normalised names; consonant-skeleton blocking; token Jaro-Winkler, threshold **0.88** → POTENTIAL_MATCH; DOB reported as MATCH / MISMATCH / NOT_LISTED; **no list loaded = UNAVAILABLE, never CLEAR** | kyc/screening.py:1-25, 201-224 |
| Maker-checker | LOAN_OFFICER onboards and uploads; KYC_OFFICER (a different person) opens documents (recorded), accepts or rejects (only if they opened the file), disposes matches (note required), verifies with verified income, or rejects. Enforced at three layers: **Rego** `cp-kyc` (`KYC_MAKER_MAY_NOT_REVIEW`, policies/control_plane/kyc.rego:52-72, target.created_by read from the DB row); **service** `_require_checker`/`KycRefused` (service.py:180-187, 302-306); **DB CHECK** `kyc_decided_by <> created_by`, `reviewed_by <> uploaded_by` (migration f13a2c7d9e41:48-50, 74-75). No machine may review or open (`MACHINE_MAY_NOT_PERFORM_HUMAN_OPERATION`) | — |
| Verification blockers | missing ACCEPTED ID/address/income proof; never screened; UNAVAILABLE; undisposed match; TRUE_MATCH | service.py:376-393 |
| Refresh | `POST /api/v1/sanctions/refresh` (KYC_OFFICER human, or the machine `sanctions-list-service` with role `sanctions_admin`, administration.rego:145-146); each source loaded in a SAVEPOINT; re-screens all PENDING customers; 502 if nothing loaded | routes/sanctions.py:36-76; scripts/refresh_sanctions.py |
| Agent view | `kyc_record()` returns identity_verified, sanctions_status, documents_accepted and lists (no PEP). **Not yet a protected tool** ("Phase 13c") | service.py:436-457 |

**Status per docs/PHASE_13.md:** 13a **Done**, with a live gate of 43/43 on 2026-11-24 (UN 1,007 records; OFAC 19,629 records matching the stated count; test person matched UN `QDi.135` and OFAC `9758` at score 1.0). `test_kyc_units` is documented as 46 tests and `test_kyc_api` as 36; the source has 29 and 29 `def test_` (parametrised). The full non-LLM suite is documented at 1,715 passed. Two Keycloak realm defects were fixed. **13b** (ledger, payment instructions, credit facilities, repayments): **Not started.** **13c** (rewire the workflow to the real KYC/credit/fraud, delete fixtures, migrate ~40 test files and 9 gates): **Not started.** **13d** (console pages, restart test, screenshots): **Not started.** Until 13c, the loan workflow still calls the simulated adapters (PHASE_13.md:13-15).

---

## 7. LLM

| Item | Fact | file:line |
|---|---|---|
| Provider | Ollama over HTTP (`/api/tags`, `/api/generate`); `format:"json"` in json_mode | llm/ollama.py:51-54, 88-152 |
| Model | `OLLAMA_MODEL` must be set (compose refuses it unset; the provider raises if it is empty). Config default `llama3:latest`; temperature 0.1; timeout 120 s | config.py:402-405; ollama.py:37-38; docker-compose.yml:30 |
| No fallback | An unavailable LLM raises `LLMUnavailableError`; there is no canned text | provider.py:6-8; runtime.py:200-210; service.py:536-542 |
| Where its output is used | (a) `/task`: free-text output, signed by the agent's key (runtime.py:179-246); it executes no tool. (b) `Coordinator.resolve_capability`: picks a capability, and is **constrained to the live ANS catalogue** (coordinator.py:176-180). This runs only when no capability is supplied | — |
| Influence on authorization | **None found.** The PDP/PIP/AEM/HITL/JIT/control-plane code has no LLM import (grep). Protected tools are never in the agent `ToolRegistry` (tools.py:210-215). The loan workflow passes explicit capabilities, so it makes no LLM call (loan.py:251-253; console.py:306). The worst a model can do is choose which registered capability to discover; discovery is then DID-verified and every action is still PDP-decided | pdp.py:11 |
| Tests | `test_llm_provider`: model matching, model required, unreachable reported, missing model reported, `test_real_generation` (**skipped** on this host: `MODEL_CANNOT_LOAD`). `test_aem_enforcement::test_protected_tools_are_not_in_any_agent_tool_registry`, `test_runtime::test_llm_failure_produces_no_output` | — |

---

## 8. Mechanism status table

| Mechanism | file:line | test::name | STATUS |
|---|---|---|---|
| SSS ledger lockout enforced by the PDP | sss.py:89; pip.py:295; session.rego:17 | test_trust_and_containment::TestPolicyNarrowsOnTrustAndSession::test_a_security_lockout_denies_through_the_real_pdp | IMPLEMENTED AND VERIFIED |
| Redis SSS push and agent local fast-fail view | sss.py:137; subscriber.py:37-81; service.py:683-697 | ::TestLocalSessionView::test_a_published_change_reaches_a_subscriber | IMPLEMENTED AND VERIFIED |
| Push failure does not weaken the lockout | sss.py:157-162 | ::test_a_push_failure_is_reported_and_the_ledger_still_enforces | IMPLEMENTED AND VERIFIED |
| Containment steps (identity, JIT, MCP, ANS, alerts) | authority.py:252-391 | ::test_containment_stops_the_agent_on_every_path | IMPLEMENTED AND VERIFIED |
| Approval cancellation on containment | authority.py:309-312; hitl/service.py:1094 | test_phase12_containment::TestApprovalsDoNotOutliveContainment::test_an_approved_but_unspent_approval_is_cancelled_and_cannot_be_spent | IMPLEMENTED AND VERIFIED |
| Recursive containment of children | authority.py:344-358 | test_trust_and_containment::test_children_are_contained_with_their_parent; test_delegated_identities::test_containing_a_parent_contains_its_spawned_children | IMPLEMENTED AND VERIFIED |
| Opt-in VC revocation | authority.py:332-341 | ::test_credentials_are_revoked_only_when_asked | IMPLEMENTED AND VERIFIED |
| Automated containment on trust collapse | detector.py:390-418 | ::TestDetector::test_trust_collapse_contains_only_the_offending_agent | IMPLEMENTED AND VERIFIED |
| Reinstatement: different principal and written review | authority.py:406-420 | ::test_reinstatement_requires_a_different_person / ::test_reinstatement_requires_a_review | IMPLEMENTED AND VERIFIED |
| Reinstatement trust revalidation (keys, expiry, ancestors) | authority.py:484-529 | test_phase12_containment::TestReinstatementRevalidatesTrust::test_a_child_cannot_be_reinstated_while_its_parent_is_contained | IMPLEMENTED AND VERIFIED |
| Delegation chain inactive → deny | session.rego:30-36; pip.py:301 | test_session_trust_sync::TestDelegationFollowsTheParent::test_a_child_is_denied_once_its_parent_is_suspended | IMPLEMENTED AND VERIFIED |
| Kill-switch playbook / owner / rehearsal | runbook §5b | — | PARTIALLY IMPLEMENTED (owner and rehearsal external) |
| ML anomaly detection (R-124) | — (rules only, detector.py:8-12) | — | NOT IMPLEMENTED |
| Alerting to email/SIEM | — | — | NOT IMPLEMENTED |
| Write-time HMAC | repositories/audit.py:47; integrity.py:147-160 | test_audit_integrity::TestSealingAndVerification::test_every_write_carries_a_mac | IMPLEMENTED AND VERIFIED |
| Hash chain plus advisory-lock sealer | chain.py:154-200 | ::TestConcurrencyAndRestart::test_concurrent_writers_and_two_sealers_produce_one_valid_chain | IMPLEMENTED AND VERIFIED |
| Signed checkpoints | chain.py:202-228; integrity.py:337-360 | ::test_rewriting_the_chain_after_an_edit_is_caught_by_the_checkpoint | IMPLEMENTED AND VERIFIED |
| Append-only trigger | integrity.py:83-96; migration d12a0c4e7b51:85 | ::TestAppendOnlyGuard::test_the_trigger_refuses_update_and_delete | IMPLEMENTED AND VERIFIED |
| Offline verifier | scripts/verify_audit_chain.py | ::TestIndependentVerifier::test_the_standalone_verifier_agrees_and_detects_tampering | IMPLEMENTED AND VERIFIED |
| Integrity violation → CRITICAL alert | chain.py:276-318 | ::TestActionableSignal::test_a_violation_raises_a_critical_unattributed_alert_and_an_event | IMPLEMENTED AND VERIFIED |
| External checkpoint anchoring | routes/audit.py:114; verify script `--expect-checkpoint` | (script option only) | PARTIALLY IMPLEMENTED (procedural) |
| HSM/KMS for the MAC and checkpoint keys | KeyStore interface | — | BLOCKED EXTERNAL |
| Immutable / legal-grade storage | — | — | NOT IMPLEMENTED (explicitly not claimed) |
| Durable workflow, leases, fencing | store.py:283-389 | test_durable_loan_workflow::TestConcurrency::test_two_coordinators_never_hold_the_same_workflow / ::test_a_stale_run_cannot_overwrite_the_run_that_replaced_it | IMPLEMENTED AND VERIFIED |
| Decision at most once and recovery | store.py:415-429; loan.py:152-165 | ::TestRecoveryWithoutRepetition::test_an_interrupted_decision_is_recorded_not_repeated | IMPLEMENTED AND VERIFIED |
| Idempotent submission | store.py:205-213 | ::test_a_repeated_submission_with_the_same_key_creates_nothing_new | IMPLEMENTED AND VERIFIED |
| Restart survival | store.py | ::TestRestart::test_a_paused_approval_survives_a_restart_and_resumes; live RT12 18/18 | IMPLEMENTED AND VERIFIED |
| Signed peer instructions (audience, nonce, freshness) | peer.py:57-119 | test_loan_workflow::TestPeerInstructions::test_a_tampered_instruction_is_refused | IMPLEMENTED AND VERIFIED |
| Specialist least privilege (own row only) | policies/loan/workflow.rego | ::TestSpecialistBoundaries::test_no_specialist_reaches_another_specialists_resource | IMPLEMENTED AND VERIFIED |
| HITL escalation and resume in the workflow | loan.py:209-239 | ::TestRunner::test_a_large_loan_pauses_for_a_human_and_resumes | IMPLEMENTED AND VERIFIED |
| Data minimisation of findings | peer.py:156-176 | ::test_specialists_return_findings_not_records | IMPLEMENTED AND VERIFIED |
| Refusal back-off | loan.py:109-115 | ::TestRefusalBackoff::test_refusals_stay_below_the_denial_burst_threshold | IMPLEMENTED AND VERIFIED |
| ANS outage handling in the runner | loan.py:250-255 (no httpx catch) | — | PARTIALLY IMPLEMENTED (lease expiry only) |
| Workflow KYC/fraud/credit/risk data | adapters.py; resources.py | — | NOT APPLICABLE as "real": **SIMULATED fixtures** (to be replaced in 13c: DEFERRED) |
| Loan disbursement / payments in the workflow | — | — | NOT IMPLEMENTED (13b/13c DEFERRED) |
| Execution history and SSE [13a/UNCOMMITTED] | execution.py; loan_workflows.py:139-202 | test_execution_events::TestLiveStreamSemantics::test_a_late_committing_row_is_still_delivered_and_nothing_twice | IMPLEMENTED, NOT FULLY VERIFIED (no recorded run in any doc) |
| Global `/api/v1/events/stream` | routes/events.py:67-99 | — (no backend test) | IMPLEMENTED, NOT FULLY VERIFIED |
| In-process `event_bus` | events.py:339-371; audit/service.py:28 | — | PARTIALLY IMPLEMENTED (published to, **zero subscribers**) |
| PAN format / holder type [13a] | validation.py:34-45 | test_kyc_units::TestPan::test_company_pan_is_refused_for_a_retail_borrower | IMPLEMENTED AND VERIFIED |
| Aadhaar Verhoeff and keyed HMAC [13a] | validation.py:64-89 | ::TestAadhaar::test_verhoeff_reference_vectors / ::test_the_stored_form_is_keyed_and_not_the_number | IMPLEMENTED AND VERIFIED |
| UN/OFAC download, parse, refuse unsafe [13a] | sanctions.py | ::TestListParsing::test_a_truncated_ofac_publication_is_refused; gate 43/43 | IMPLEMENTED AND VERIFIED |
| Name screening, UNAVAILABLE ≠ CLEAR [13a] | screening.py:201-224 | test_kyc_api::TestOnboarding::test_with_no_list_loaded_screening_is_unavailable_never_clear | IMPLEMENTED AND VERIFIED |
| KYC maker-checker (three layers) [13a] | kyc.rego:52-72; service.py:180; migration :48-75 | ::TestDefenceInDepth::test_the_database_refuses_a_self_verified_customer / ::test_policy_refuses_self_review_for_a_person_holding_both_roles | IMPLEMENTED AND VERIFIED |
| Identity ownership (UIDAI/CKYC/NSDL) | — | — | BLOCKED EXTERNAL |
| PAN check character | — | — | NOT IMPLEMENTED (algorithm unpublished) |
| PEP screening | — | — | NOT IMPLEMENTED (no authoritative list) |
| KYC wired into the loan workflow (`kyc_record` as a protected tool) | service.py:436 | — | DEFERRED (13c) |
| Ledger / credit facilities / repayments | — | — | DEFERRED (13b, not started) |
| Ollama provider, no fallback | llm/ollama.py | test_llm_provider::test_unreachable_daemon_is_reported_not_faked | IMPLEMENTED AND VERIFIED |
| Real LLM generation | ollama.py:88 | test_llm_provider::test_real_generation (skipped: MODEL_CANNOT_LOAD) | IMPLEMENTED, NOT FULLY VERIFIED |
| LLM capability routing | coordinator.py:133-189 | Phase 3 gate LLM section (skipped) | IMPLEMENTED, NOT FULLY VERIFIED |
| LLM cannot authorize or select protected tools | tools.py:210-215; pdp.py | test_aem_enforcement::test_protected_tools_are_not_in_any_agent_tool_registry | IMPLEMENTED AND VERIFIED |

---

## 9. Discrepancies, open issues, limitations

### Docs vs code

1. **PHASE_12_FINAL_REPORT.md (line 3) and FRAMEWORK_COMPLETION_REPORT §13** say Phase 12 is the "final numbered phase" and "No Phase 13 is planned". Phase 13 docs and 13a code now exist.
2. **PHASE_13_PLAN.md (line 3)** says "Status: PROPOSED … No code has changed yet". 13a is built. The plan says lists are downloaded by "an IAM_ADMIN route"; the code gives `sanctions_refresh` to KYC_OFFICER and the `sanctions_admin` machine (kyc.rego:84-88; administration.rego:146).
3. **`app/kyc/__init__.py`** says it "Replaces the simulated KYC adapter". In fact `get_kyc_record` is still bound to `adapters.get_kyc_record` (tools.py:464). PHASE_13.md is accurate on this point ("until 13c").
4. **PHASE_13.md** says "the old simulated `pep` field is gone". It is gone from `kyc_record()`, but it is still in `_KYC` (adapters.py:54-63) and in `FINDINGS_FIELDS` (peer.py:157).
5. **Customer id formats are incompatible.** Loan submission requires `^customer-[0-9a-z]{3,16}$` (loan_workflows.py:56), while KYC customers are `cust-…` (service.py:48). The two systems cannot be joined until 13c.
6. **`app/sessions/__init__.py`** says "Phase 9 … Empty by design". The package holds authority.py, sss.py and subscriber.py.
7. **The execution trail and Command Center are labelled "Phase 12"** in comments (execution.py:1; loan_workflows.py:124), but they are uncommitted, post-HEAD work. **No markdown doc** (OPERATIONS_CONSOLE.md, PHASE_12/13) describes `/loan-workflows/{id}/events[/stream]` or the Command Center.
8. **`events.py:1-8` docstring** says "Emitted as of Phase 1: AGENT_*…"; this is stale. `LOAN_WORKFLOW_STEP` and `LOAN_WORKFLOW_COMPLETED` are declared but no emitter was found. The frontend maps `TOOL_FAILED` (executionStream.ts:117), which is not an EventType.
9. FRAMEWORK §7 row "Secure audit trail … **Not tamper-evident**" is historical; it is superseded by its own Phase 12 banner (line 18) but not corrected in place.
10. Test counts: the docs give 46 and 36 for the KYC unit and API suites; the source has 29 + 29 `def test_` (parametrisation). This is consistent, not contradictory.

### Open issues

- **decision-001 SUSPENDED.** According to project memory notes (not in the repo docs, and the live DB was not checked), `decision-001` has been auto-contained since 2026-11-11 and never reinstated. Until a different principal reinstates it with a review, **no loan can reach an APPROVED decision**: the decision step gets ANS NO_MATCH, so the workflow FAILS. This blocks 13c.
- 13b, 13c and 13d have not started. The workflow still runs on SIMULATED KYC, fraud, credit and risk data, and only `customer-007` is approvable.
- The LLM was not verified live on the 7 GiB host (`MODEL_CANNOT_LOAD`).

### Limitations (from code)

- The global SSE (`routes/events.py:85`) advances `cursor = event.seq`, so a row that **commits late with a lower seq is skipped**. Only the workflow stream has a look-back (execution.py:133-146).
- `AuditService.record` publishes to the in-process `event_bus` **before commit**, and no subscriber exists (dead fan-out).
- Containment cancels approvals keyed on the **contained agent's own DID**. Containing the coordinator does not cancel the decision agent's approval; it only stops claims.
- There is a single coordinator. If it is contained, workflows wait; no failover exists.
- An ANS outage is not caught in `_delegate`, so recovery relies on the 120 s lease expiry and a full re-run of the steps.
- The audit MAC excludes `seq`/`occurred_at` (unsealed-row window). There is a ~2 s seal window for deletions. Master-key compromise means history can be forged (no HSM).
- Reinstatement leaves the ANS REVOKED until the agent re-registers. Children need their own reinstatement.
- A forged Redis push can cause a local denial of service, but it cannot grant access (PHASE_12 §6 risk 0).
- The anomaly detector is rule-based with fixed thresholds. The gates attack as `risk-001` and can trigger auto-containment unless run with the gate profile.
