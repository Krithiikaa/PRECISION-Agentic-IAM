# Evidence dossier B: authorization, enforcement, control plane, rate limiting

Repo: `AGENTIC-IAM-V1-GPT` (branch `main`, HEAD `29d34c0`, working tree has uncommitted edits incl. `controlplane/guard.py`, `controlplane/principals.py`, `core/config.py`). Line numbers are taken from the working tree as read on 2026-12-11. This was a read-only review: no tests, gates or services were run.
**Verification criterion used in §5:** IMPLEMENTED AND VERIFIED means the code exists and a targeted test asserts the behaviour. Those tests were not re-run here. The last recorded full run is `docs/PHASE_12_FINAL_REPORT.md:146` (1,613 collected / 1,612 passed / 1 skipped). That run predates the current uncommitted changes. Almost every test cited is `pytest.mark.integration` and needs a live OPA and PostgreSQL.

---

## 1. Module map

| File | Key symbols (line) | Role |
|---|---|---|
| `backend/app/authorization/contracts.py` | `Decision` 26 (ALLOW/DENY/HUMAN_APPROVAL_REQUIRED only), `Reason` 40–255, `FAIL_CLOSED_REASONS` 261, `AuthorizationRequest.validate` 351–377, `strip_decision_claims` 379–391, `_SELF_ASSERTED_KEYS` 412–424, `AuthorizationDecision` 446 | Request/decision contracts. Subject must be `type=="agent"` (358) |
| `backend/app/authorization/pip.py` | `UNAVAILABLE_ATTRIBUTES` 72 (only `ml_anomaly_score`), `PIPContext` 107–179, `PolicyInformationPoint.collect` 204–298, `_delegation_fact` 300–326, `_approval_fact` 328, `_jit_fact` 344, `_credential_facts` 373–410, `_resource` 433–456, `_environment` 458 | Gathers facts; decides nothing |
| `backend/app/authorization/pdp.py` | `PolicyDecisionPoint.decide` 71–294, `decide_control_plane` 297–418, `_build_input` 421–440, `_record` 443–468, `_emit` 470–512 | The single decision point for both planes |
| `backend/app/authorization/opa.py` | `OPAUnavailableError` 28, `OPAClient.evaluate` 100–150, `put_policy` 153, `delete_policy` 172, `put_data` 199, `get_data` 216, `list_policies` 256 | HTTP client only; no rules |
| `backend/app/authorization/pap.py` | `read_definitions` 157, `read_data_definitions` 194, `load_data` 238, `load_all` 274–322, `_operator_deactivated` 358–388, `activate` 390, `deactivate` 406–427, `reconcile` 435–485, `status_report` 488–550 | Policy lifecycle (manifest → OPA, DB record) |
| `backend/app/enforcement/aem.py` | `AdapterEnforcementMiddleware.enforce` 266–596, `enforce_a2a` 599–1081, `_spend_prerequisites` 1105–1133, `issue_jit_grant` 1176–1348, `_jit_issuance_decision` 1350–1402, `_open_approval` 1404, `_required_approvals` 1433–1443, `record_bypass_attempt` 1445 | Enforcement (PEP) |
| `backend/app/enforcement/tools.py` | `EnforcementGrant` 79–139, `.consume` 101–126, `mint_grant` 142–160, `ProtectedTool.__call__` 179–207, `ProtectedToolRegistry.for_action` 227–258, `build_default_registry` 295–421, `_register_loan_workflow_tools` 432–485 | Protected tools and the per-invocation grant |
| `backend/app/enforcement/resources.py` | `_CREDIT_RECORDS` 53, `_PAYROLL_RECORDS` 93, `_LOAN_APPLICATIONS` 136–210, `_durable_application` 217, `material_attributes` 264–308, `set_loan_amount` 311, `approve_loan_application` 343, `reset_loan_applications` 382, `_PAYMENT_INSTRUCTIONS` 408–~475, `execute_payment_instruction` 526 (amount check 552) | Resources. In-memory fixtures plus a durable loan fallback |
| `backend/app/controlplane/proof.py` | `PROOF_PURPOSE` 53, headers 58–64, `AuthReason` 67–91, `new_nonce` 94 (`token_urlsafe(18)`), `ControlPlanePayload` 104–146, `timestamp_is_fresh` 149–172 | What a machine proof signs |
| `backend/app/controlplane/authenticator.py` | `ControlPlanePrincipalView` 92–133, `authenticate` 175–421, `_authenticate_human` 424–541, `_resolve_agent` 571–607 (roles=() 601–606), `_resolve_administrator` 609–640, `_record` 643–673 | Authentication (who), never authorization |
| `backend/app/controlplane/guard.py` | `OPERATIONS` 61–375 (44 operations), resolvers 386–432, `_Guard.__init__` 446–456, `_Guard.enforce` 459–566, `ControlPlaneGuard` 619–640 | FastAPI dependency: authenticate → PDP → handler |
| `backend/app/controlplane/principals.py` | `KNOWN_ROLES` 49–64, `build_administrator_did_document` 71–104, `ControlPlanePrincipalRegistry.create` 133–173 | Machine administrator registry |
| `backend/app/controlplane/contracts.py` | `ControlPlaneDecisionValue` 24 (ALLOW/DENY only), `ControlPlaneClass` 31–44, `ControlPlaneDecision.denied` 118–127 | Control-plane contracts |
| `backend/app/ratelimit/limiter.py` | `RedisUnavailablePolicy` 40–56, Lua `_SLIDING_WINDOW` 109–125, `RateLimiter.check` 158–177, `_unavailable` 179–210, `_local_check` 212–221 | Redis sliding-log limiter |
| `backend/app/ratelimit/middleware.py` | `EXEMPT_PATHS` 46, `tier_for` 49–76, `claimed_identity` 131–154, `dispatch` 164–220 | Tier mapping and keying |
| `backend/app/core/config.py` | `opa_url` 97, `opa_timeout_seconds=5.0` 98, `opa_decision_path` 100, `authorization_fail_closed` 105 + validator 430–441, `control_plane_freshness_seconds=300` 115, `control_plane_decision_path` 119, `control_plane_administrators` 125–137, ratelimit 279–304, production validator 574–620, `jit_decision_url` 849–862 | Settings |
| `backend/app/main.py` | `_policy_reconciler` 76 (15 s), started 316, CORS 367–370, `RateLimitMiddleware` 377 (outermost) | Wiring |
| `scripts/cp_sign.py` | principal DIDs 84–91, `signed()` 98–106, 429 retry wrapper 48–74 | Gate-script signer (reuses `app.controlplane.client`) |

---

## 2. Data-plane authorization pipeline (verified order)

Entry points: `POST /api/v1/authorize` (PDP only, `authorization.py:147`), `POST /api/v1/enforce` (`authorization.py:168` → `aem.enforce`), MCP `tools/call` (`protocols/mcp/protocol.py:386` → `aem.enforce(mcp=fact)`), `POST /api/v1/a2a/transactions` (`a2a.py:132` → `enforce_a2a`), `POST /api/v1/jit/request` (`jit.py:119` → `issue_jit_grant`).

| # | Step | file:line | Failure branch → result |
|---|---|---|---|
| 0 | Rate-limit middleware (outermost) | `main.py:377`, `middleware.py:164–220` | 429 `rate_limited`; 503 if degraded (Redis down and fail_closed) |
| 1 | ControlPlaneGuard: authenticate caller (machine proof; humans are refused for `pdp_query`/`aem_enforce`) | `guard.py:490–524` | 401 `CONTROL_PLANE_AUTHENTICATION_FAILED`, 403 `CONTROL_PLANE_REQUEST_REFUSED` (reason codes in §4). The refusal is committed before the raise (`guard.py:511`) |
| 2 | Guard → `PDP.decide_control_plane` (target = `subject.did` from the body) | `guard.py:529–536`, `pdp.py:297–418` | 403 with e.g. `PRINCIPAL_IS_NOT_THE_SUBJECT` (agent acting for another agent) |
| 3 | AEM looks up the tool | `aem.py:293–297` | `UnknownToolError` → 404 (`authorization.py:191`) |
| 4 | Audit `AEM_INTERCEPT` | `aem.py:301–314` | — |
| 5 | AEM builds `AuthorizationRequest` from the TOOL SPEC's action/resource, not from the caller | `aem.py:318–334` | — |
| 6 | PDP validate | `pdp.py:97–108`, `contracts.py:351–377` | DENY `MALFORMED_REQUEST` (recorded; OPA is never called) |
| 7 | Audit `AUTHORIZATION_REQUESTED` | `pdp.py:112–126` | — |
| 8 | PIP collect: subject (registry), delegation chain (≤8), credentials re-verified by the Phase 2 `CredentialVerifier` with `expected_subject`, resource + **server-side material attributes**, environment, approval fact, JIT fact, injected A2A/MCP facts, trust (TrustEngine), session (SSS) | `pip.py:204–298`, `_credential_facts` 373–410, `_resource` 433–456 | Any exception → DENY `AUTHORIZATION_UNAVAILABLE` (`pdp.py:132–144`). Unknown DID → `subject_resolved=false` (`pip.py:230–254`) → Rego `UNKNOWN_SUBJECT` |
| 9 | Audit `PIP_CONTEXT_COLLECTED` | `pdp.py:152–170` | — |
| 10 | Strip self-asserted keys from `context` (allow, decision, approval, jit, trust_score, …) and log them | `pdp.py:173–179`, `contracts.py:379–424` | Not an error; the keys are recorded in `evaluation.rejected_context_keys` |
| 11 | Build input `{request_id, subject, action, resource, purpose, context(stripped), session, pip}` | `pdp.py:421–440` | — |
| 12 | OPA `POST {opa_url}/v1/data/agentic_iam/authz/decision` `{"input":…}`, timeout 5 s | `opa.py:117–150`, `config.py:98,100,832` | Transport/timeout, non-200, non-JSON, missing `result`, or no `decision` key → `OPAUnavailableError` → DENY `AUTHORIZATION_UNAVAILABLE` + `AUTHORIZATION_UNAVAILABLE` event (`pdp.py:185–209`) |
| 13 | Validate the verdict string ∈ {ALLOW, DENY, HUMAN_APPROVAL_REQUIRED} | `pdp.py:214–226` | Otherwise DENY `AUTHORIZATION_UNAVAILABLE` |
| 14 | Build the decision (reason defaults to `NO_MATCHING_POLICY`); audit `OPA_DECISION`; `AUTHORIZATION_REEVALUATED` if an approval was present | `pdp.py:228–291` | — |
| 15 | Persist `AuthorizationDecisionRecord` (context snapshot, stages, policy id/version); emit `PDP_EVALUATION` + `POLICY_ALLOW/DENY/HUMAN_APPROVAL_REQUIRED` | `pdp.py:292–293, 443–512` | — |
| 16 | AEM on `HUMAN_APPROVAL_REQUIRED`: opens an approval request; `required_approvals` is read from the Rego document | `aem.py:345–371, 1404–1443` | Still blocks |
| 17 | AEM on not-ALLOW: audit `AEM_BLOCKED` (+ `APPROVAL_REPLAY_REJECTED` / `JIT_REPLAY_BLOCKED`); returns `executed=False` | `aem.py:373–457` | Tool never called |
| 18 | ALLOW: consume the approval atomically **before** the tool runs | `aem.py:463–491` | Race lost → DENY `APPROVAL_ALREADY_CONSUMED` |
| 19 | ALLOW: spend one JIT mandate use atomically | `aem.py:498–530` | Race lost → DENY `JIT_GRANT_EXHAUSTED` |
| 20 | Mint `EnforcementGrant` (in-memory, single-use) | `aem.py:533–540`, `tools.py:142–160` | — |
| 21 | Execute the tool: `ProtectedTool.__call__` checks the grant, reserved arguments, `grant.consume()`; durable tools run in `begin_nested` | `aem.py:541–555`, `tools.py:179–207` | `EnforcementBypassError` re-raised; any other exception → `executed=False` (logged only, **no audit event**) |
| 22 | Audit `AEM_ALLOWED` + `TOOL_EXECUTED` | `aem.py:558–589` | — |

**PDP vs AEM: verified.** No Python file compares an amount, capability or role. The AEM only branches on `decision.decision` (`aem.py:345, 373`) and reads `required_approvals` off the OPA document (`aem.py:1441–1443`). The tool's action/resource come from `ToolSpec` (`aem.py:321–322`). The PDP never executes tools.

**A2A variant (`enforce_a2a`, `aem.py:599–1081`):** verify the envelope (`662–680`; a failure never reaches the PDP or the ledger) → atomic register / replay / id-reuse (`683–727`) → reconcile the signed amount against `material_attributes` (`732–762`) → PDP with **sender as subject** and `a2a=fact` (`775–797`) → HAR opens an approval (`807–835`) / DENY (`838–866`) → authorized amount ≠ signed amount → FAILED `A2A_AMOUNT_MISMATCH` (`884–904`) → spend prerequisites (`909–924`) → `claim_execution` atomic (`930–947`, else `A2A_REPLAY_BLOCKED`) → tool **derived** from the signed (action, resource_type) (`950–970`, else `A2A_NO_ENFORCEMENT_PATH`) → execute with `expected_amount_inr`; the handler refuses on drift (`resources.py:552`, `aem.py:985–1016` → `A2A_AMOUNT_MISMATCH`; other errors `A2A_EXECUTION_FAILED`).

**JIT issuance (`issue_jit_grant`, `aem.py:1176–1348`):** full data-plane PDP (`1252`) → `agentic_iam/jit/decision` (`1255`, `_jit_issuance_decision` 1350–1402; OPA error or unknown verdict → DENY `AUTHORIZATION_UNAVAILABLE`) → sign via `JITService.issue` (`1336`). `HUMAN_APPROVAL_REQUIRED` refuses issuance (`jit/issuance.rego:138–145`).

**Control-plane pipeline:** `guard.py:459–566`: read the raw body → resolve the target server-side (`479–487`) → `ControlPlaneAuthenticator.authenticate` → on failure, audit + commit + 401/403 → `PDP.decide_control_plane` → OPA `/v1/data/agentic_iam/control_plane/decision` with input `{request_id, principal, operation, target}` (`pdp.py:322–333`) → DENY → `CONTROL_PLANE_DENIED` event, commit, 403 (`539–556`) → ALLOW → `CONTROL_PLANE_AUTHORIZED`, **commit (the nonce is now spent)** (`563`) → handler. Fail-closed: OPA down → `CONTROL_PLANE_AUTHORIZATION_UNAVAILABLE` (`pdp.py:334–361`); unknown verdict → same reason (`366–379`, **no audit event on this branch**). Control-plane decisions are **not** written to `authorization_decisions`. They are recorded only as audit events and as `control_plane_proofs` rows.

**PAP:** `load_all` pushes every ACTIVE module that the operator has not deactivated (`pap.py:287–297`), then data documents (`317`). `deactivate` = OPA `DELETE /v1/policies/{id}` + DB `INACTIVE` (`406–427`). The reconciler runs every 15 s (`main.py:76`) and honours DB deactivation (`pap.py:453–460`). Drift is detected by sha256 (`518–541`). Bundles are **not** OPA bundles: modules are PUT one at a time via the Policy API. Versioning is the manifest `version` string; no history or rollback table exists.

---

## 3. Rego policy catalogue (21 modules, 4 data docs; `policies/manifest.json`)

Data plane = package `agentic_iam.authz` (all modules merge). Combining (`decision.rego:86–112`): any deny → DENY; else any human_required → HAR; else any allow → ALLOW; else default `DENY/NO_MATCHING_POLICY`. Reported entry = `sort()[0]`.

| File | Package | Purpose | Key rules (line) | Inputs read | Reasons emitted | Thresholds |
|---|---|---|---|---|---|---|
| `decision.rego` | agentic_iam.authz | Combining + helpers; cross-module seeds | default 86, deny 93, HAR 99, allow 106; seeds `within_agent_authority`/`approval_satisfied`/`jit_satisfied if false` 59–84; `valid_credentials` 123, `capabilities` 136, `allowed_resources` 142, `allowed_purposes` 148 | `input.pip.credentials[].valid/claims` | `NO_MATCHING_POLICY` | — |
| `loan/credit.rego` | authz | credit_records read | allow 15–22; deny 27–31 | action, resource.type, purpose, capabilities | `VALID_CREDENTIAL_AND_POLICY_MATCH`, `PURPOSE_NOT_ALLOWED` | purpose must be `loan_assessment` |
| `loan/application_read.rego` | authz | read loan_applications | allow 37–44; deny 49–54 | same | same | — |
| `loan/workflow.rego` | authz | specialist tools | `workflow_rules` 20–29 (kyc_records/read, fraud_signals/read, loan_documents/verify, risk_models/assess, loan_workflows/claim+record); allow 33–41; deny 43–47 | same | same | — |
| `loan/resource_scope.rego` | authz | resource must be in the credential's allowedResources | deny 17–20 | allowed_resources | `RESOURCE_NOT_ALLOWED` | — |
| `loan/amount.rego` | authz | amount bands for approve_loan | `config_present` 35, `within_agent_authority` 64, `requires_single_approver` 71, `requires_dual_control` 79, `required_approvals` 93; allow 101–109; HAR 115–121; deny 127–130, 136–140 | `data.agentic_iam.config.loan`, `input.pip.resource.attributes.amount_inr` | `WITHIN_AGENT_APPROVAL_AUTHORITY`, `DUAL_APPROVAL_REQUIRED`(2), `LOAN_POLICY_UNCONFIGURED`, `RESOURCE_ATTRIBUTES_UNAVAILABLE` | **≤ ₹10,00,000 agent alone; ≤ ₹50,00,000 one LOAN_OFFICER; above that, two** (`data/loan_amount_policy.json`: 1000000 / 5000000) |
| `loan/approval.rego` | authz | approve_loan after a human approval | allow 33–44; deny 53–58 | approval_satisfied, valid creds | `HUMAN_APPROVED_AND_POLICY_MATCH`, `PURPOSE_NOT_ALLOWED` | — |
| `security/credential_state.rego` | authz | credential/subject state | deny 20, 26, 33, 42, 49, 70 | `pip.subject_resolved`, `pip.subject.active`, credential reasons | `MISSING_CAPABILITY`, `CREDENTIAL_EXPIRED/REVOKED/INVALID`, `UNKNOWN_SUBJECT` | — |
| `security/sensitive.rego` | authz | sensitive action → human | HAR 45–58 (guarded by `not within_agent_authority`, `not requires_dual_control`) | action ∈ {approve_loan, disburse_funds, override_decision} | `SENSITIVE_ACTION_REQUIRES_HUMAN`(1) | — |
| `security/human_approval.rego` | authz | approval verdict → deny/satisfied | `approval_satisfied` 71–77; 14 deny rules 87–190 | `input.pip.approval.*`, `required_approvals` | `APPROVAL_EXPIRED/ALREADY_CONSUMED/REJECTED/BINDING_MISMATCH/SIGNATURE_INVALID/AUTHORITY_UNKNOWN/DOMAIN_MISMATCH/MALFORMED/INSUFFICIENT_APPROVALS/APPROVERS_NOT_DISTINCT/KEY_RETIRED/KEY_UNKNOWN/KEY_REVOKED` | distinct_approvers ≥ required |
| `security/session.rego` | authz | kill switch, delegation | deny 17–23, 30–36 | `pip.session.state`, `pip.subject.delegation.chain_active` | `SESSION_TERMINATED_SECURITY_LOCKOUT`, `DELEGATION_CHAIN_INACTIVE` | — |
| `security/trust.rego` | authz | risk-adaptive | deny 27–33; HAR 35–46 | `pip.trust.level` | `TRUST_TOO_LOW`, `REDUCED_TRUST_REQUIRES_HUMAN` | bands in config 333–334: REDUCED < 70, UNTRUSTED < 40 |
| `jit/use.rego` | authz | presented mandate verdict | `jit_satisfied` 77 (**unused**), `jit_eligible` 90; 15 deny rules 98–196 | `input.pip.jit.*` | `JIT_GRANT_UNKNOWN/EXPIRED/NOT_YET_VALID/REVOKED/EXHAUSTED/BINDING_MISMATCH/SIGNATURE_INVALID/PROOF_PURPOSE_INVALID/DOMAIN_MISMATCH/MALFORMED`, `JIT_AUTHORITY_UNKNOWN`, `JIT_KEY_*`, `JIT_CONSTRAINT_VIOLATED` | — |
| `jit/issuance.rego` | **agentic_iam.jit** (separate entrypoint) | may a mandate be issued | allow 90–101; denies 119–209; own default 215 + decision 222–242 | `input.decision`, `input.requested`, `data.agentic_iam.config.jit` | `JIT_ISSUANCE_PERMITTED`, `JIT_POLICY_UNCONFIGURED`, `JIT_SCOPE_EXCEEDS_DECISION`, `JIT_ACTION_NOT_ELIGIBLE`, `JIT_TTL_EXCEEDS_POLICY_MAXIMUM`, `JIT_USES_EXCEED_POLICY_MAXIMUM`, `JIT_MALFORMED_REQUEST` | `jit_policy.json`: max_ttl **900 s**, max_uses **5**, eligible only `read` on credit_records/loan_applications; excluded approve_loan/disburse_funds/override_decision/execute_payment; max_amount_inr 1,000,000. Python hard ceilings `config.py` 3600 s / 100 uses |
| `a2a/transaction.rego` | authz | A2A payment bands | allow 205, 221, 242; HAR 263, 284; deny 300, 306, 315, 326, 359, 371, 380 | `input.pip.a2a.*`, `data.agentic_iam.config.a2a`, resource attributes | `A2A_TRANSACTION_AUTHORIZED`, `A2A_HUMAN_APPROVED_AND_POLICY_MATCH`, `A2A_DUAL_CONTROL_SATISFIED`, `A2A_PAYMENT_REQUIRES_HUMAN`, `DUAL_APPROVAL_REQUIRED`, `A2A_POLICY_UNCONFIGURED`, `A2A_ACTION_NOT_ELIGIBLE`, `RESOURCE_ATTRIBUTES_UNAVAILABLE`, `A2A_AMOUNT_MISMATCH`, 19 envelope reasons (337–357), `A2A_RECEIVER_MISMATCH`, `A2A_ENVELOPE_MALFORMED` | `a2a_policy.json`: **≤ ₹1,00,000 autonomous; ≤ ₹10,00,000 one PAYMENT_OFFICER; above that, two**; eligible `execute_payment` on `payment_instructions`; max envelope TTL 300 s |
| `mcp/invocation.rego` | authz | MCP transport facts (deny-only) | deny 97, 109, 114, 119, 138, 155, 165 | `input.pip.mcp.*`, `data.agentic_iam.config.mcp` | `MCP_POLICY_UNCONFIGURED`, `MCP_SESSION_NOT_BOUND`, `MCP_TOKEN_MISSING`, `MCP_ARGUMENTS_MALFORMED`, `MCP_ACTION_NOT_ELIGIBLE`, `PURPOSE_NOT_ALLOWED`, `RESOURCE_NOT_ALLOWED` | `mcp_policy.json`: eligible_actions = [read, approve_loan] |
| `control_plane/decision.rego` | **agentic_iam.control_plane** | CP combining (no HAR) | default 29–34 `NO_MATCHING_CONTROL_PLANE_POLICY`; deny 36; allow 42; `acts_on_self` 75–78 | `input.principal`, `input.target` | — | — |
| `control_plane/agent_self.rego` | control_plane | agents act only on themselves | `self_operations` 60–81; allow 83–87; deny 93–97, 117–122; peer allow 158–161 | principal.type=agent, target.id | `AGENT_ACTING_ON_SELF`, `PRINCIPAL_IS_NOT_THE_SUBJECT`, `AGENT_MAY_NOT_ADMINISTER`, `AGENT_MAY_RESOLVE_PEER_IDENTITY` | — |
| `control_plane/administration.rego` | control_plane | machine admin role map | `required_role` 27–147; deny 154–157, 165–168, 180–185, 190–195; allow 170–175 | principal.type=administrator, roles | `ADMINISTRATOR_ROLE_GRANTED`, `MISSING_CONTROL_PLANE_ROLE`, `UNKNOWN_CONTROL_PLANE_OPERATION`, `MACHINE_MAY_NOT_APPROVE`, `MACHINE_MAY_NOT_PERFORM_HUMAN_OPERATION` | — |
| `control_plane/humans.rego` | control_plane | human roles, SoD, reads | see §4; SoD `self_approval` 135–150, `already_signed_this_approval` 154–158 | principal.roles/username/issuer/subject, target.action/submitted_by/existing_approvers, `data.agentic_iam.config.loan.separation_of_duties` | `LOAN_OFFICER_MAY_SUBMIT`, `HUMAN_IAM_ADMIN`, `HUMAN_LOAN_OFFICER`, `HUMAN_PAYMENT_OFFICER`, `HUMAN_MAY_VIEW`, `HUMAN_MAY_READ`, `OFFICER_OF_RECORD_MAY_WATCH_EXECUTION`, deny `HUMAN_MAY_NOT_ADMINISTER_IAM`, `HUMAN_MAY_NOT_APPROVE_THIS`, `SELF_APPROVAL_PROHIBITED`, `APPROVER_ALREADY_SIGNED`, `NO_ROLE_APPROVES_THIS_ACTION`, `HUMAN_MAY_NOT_PERFORM_MACHINE_OPERATION`, `AGENT_MAY_NOT_APPROVE`, `HUMAN_ROLE_MAY_NOT_READ_THIS`, `NOT_THE_OFFICER_OF_RECORD` | prohibit_self_approval defaults ON if unset (148–150) |
| `control_plane/kyc.rego` | control_plane | KYC maker/checker (Phase 13a) | allow 25, 34, 44, 52, 75, 84; deny 62, 68, 102 | target.created_by (customer row) | `LOAN_OFFICER_MAY_ONBOARD`, `HUMAN_MAY_READ_CUSTOMERS`, `HUMAN_MAY_OPEN_KYC_DOCUMENTS`, `KYC_OFFICER_MAY_REVIEW`, `HUMAN_MAY_READ_SANCTIONS_LISTS`, `KYC_OFFICER_MAY_REFRESH_LISTS`, `KYC_MAKER_MAY_NOT_REVIEW`, `KYC_UNKNOWN_CUSTOMER`, `HUMAN_ROLE_MAY_NOT_PERFORM_KYC_OPERATION` | — |

Effective ALLOW paths in the data plane: credit/application/workflow reads (credential + purpose `loan_assessment`); `approve_loan` autonomous band or after approval; A2A `execute_payment` only with `pip.a2a.present`. `execute_payment` via plain `/enforce` has no allow rule, so it ends in `NO_MATCHING_POLICY`. `disburse_funds` and `override_decision` have **no allow rule anywhere**, so they are always DENY, even after approval.

---

## 4. Role and permission catalogue (control-plane Rego)

Authentication sources: humans send `Authorization: Bearer` (Keycloak RS256 JWKS, exact issuer, audience, `realm_access.roles` read fresh from the token, `humans/oidc.py:172–245`; authenticator `_authenticate_human` 424–541). Machines send `X-CP-Principal`, `X-CP-Key-Id` (optional), `X-CP-Nonce`, `X-CP-Timestamp`, `X-CP-Signature` (`proof.py:58–64`). Sending both is refused (401, `authenticator.py:241–249`). Realm roles (`keycloak/realm-agentic-iam.json`): IAM_ADMIN, LOAN_OFFICER, AUDITOR, PAYMENT_OFFICER, KYC_OFFICER. **No SECURITY_* role exists.** Machine roles: `KNOWN_ROLES` (`principals.py:49–64`); principals come from `config.py:125–137`. Agents always have `roles=()` (`authenticator.py:601–606`).

Legend: ✔ allowed, ✘ explicit deny reason, · default deny (`NO_MATCHING_CONTROL_PLANE_POLICY` or `UNKNOWN_CONTROL_PLANE_OPERATION`), "self" = only where target.id == own DID.

| Operation | IAM_ADMIN | LOAN_OFFICER | PAYMENT_OFFICER | KYC_OFFICER | AUDITOR | platform-security (policy_admin+registry_admin) | identity-authority (identity_admin) | enforcement-gateway (enforcement) | core-banking (loan_admin) | sanctions-list-service (sanctions_admin) | agent |
|---|---|---|---|---|---|---|---|---|---|---|---|
| identity_read | ✔ h:336 | ✘ | ✘ | ✘ | ✔ h:331 | ✘ MISSING_ROLE | ✔ a:109 | ✘ | ✘ | ✘ | ✔ any (as:158) |
| credential_read / audit_read / grant_read(*) | ✔ | ✘ | grant_read ✔ only | ✘ | ✔ | ✘ | ✔ a:110–113 | ✘ | ✘ | ✘ | credential_read self only |
| approval_read | ✔ | ✔ h:339 | ✔ h:340 | ✘ | ✔ | ✘ | ✔ a:112 | ✘ | ✘ | ✘ | ✘ |
| policy_read | ✔ h:337 | ✘ | ✘ | ✘ | ✔ | ✔ a:118 | ✘ | ✘ | ✘ | ✘ | ✘ |
| loan_read | ✘ | ✔ | ✘ | ✘ | ✔ | ✘ | ✘ | ✘ | ✔ a:124 | ✘ | ✘ |
| loan_execution_read | ✘ NOT_THE_OFFICER | own submissions only h:374–387 | ✘ | ✘ | ✔ h:333 | ✘ | ✘ | ✘ | ✔ a:125 | ✘ | ✘ |
| approval_view | ✔ h:169–174 | ✔ | ✔ | · | ✔ | ✘ MACHINE_MAY_NOT_APPROVE a:163 | ✘ | ✘ | ✘ | ✘ | ✘ AGENT_MAY_NOT_APPROVE h:286 |
| approval_decide / cancel (loan actions) | ✘ HUMAN_MAY_NOT_APPROVE_THIS | ✔ h:103 unless SELF_APPROVAL_PROHIBITED / APPROVER_ALREADY_SIGNED | ✘ | ✘ | ✘ | ✘ | ✘ | ✘ | ✘ | ✘ | ✘ |
| approval_decide / cancel (execute_payment) | ✘ | ✘ h:197 | ✔ h:116 (same SoD) | ✘ | ✘ | ✘ | ✘ | ✘ | ✘ | ✘ | ✘ |
| agent_create, agent_status_change, credential_issue/revoke/present, identity_sign, audit_ingest, incident_contain/reinstate, anomaly_scan, agent_spawn, agent_profile_publish | ✔ h:67–89 | ✘ HUMAN_MAY_NOT_ADMINISTER_IAM | ✘ | ✘ | ✘ | ✘ | ✔ a:33–134 | ✘ | ✘ | ✘ | audit_ingest, agent_spawn self only |
| loan_workflow_submit | · | ✔ h:57 | · | · | · | ✘ | ✘ | ✘ | ✔ a:137 | ✘ | ✘ |
| customer_onboard | ✘ KYC deny | ✔ k:25 | ✘ | ✘ | ✘ | ✘ | ✘ | ✘ | ✔ a:142 | ✘ | ✘ |
| customer_read | ✘ | ✔ k:34 | ✘ | ✔ | ✔ | ✘ | ✘ | ✘ | ✔ a:143 | ✘ | ✘ |
| kyc_document_read | ✘ | ✘ | ✘ | ✔ k:44 | ✔ | ✘ MACHINE_MAY_NOT_PERFORM_HUMAN_OPERATION a:152 | ✘ | ✘ | ✘ | ✘ | ✘ |
| kyc_review | ✘ | ✘ | ✘ | ✔ k:52 unless own maker (KYC_MAKER_MAY_NOT_REVIEW) | ✘ | ✘ (a:152) | ✘ | ✘ | ✘ | ✘ | ✘ |
| sanctions_read | ✘ | ✘ | ✘ | ✔ k:75 | ✔ | ✘ | ✘ | ✘ | ✘ | ✔ a:145 | ✘ |
| sanctions_refresh | ✘ | ✘ | ✘ | ✔ k:84 | ✘ | ✘ | ✘ | ✘ | ✘ | ✔ a:146 | ✘ |
| policy_reload/activate/deactivate | ✘ HUMAN_MAY_NOT_PERFORM_MACHINE_OPERATION h:237–280 | ✘ | ✘ | ✘ | ✘ | ✔ a:28–30 | ✘ | ✘ | ✘ | ✘ | ✘ AGENT_MAY_NOT_ADMINISTER |
| ans_sweep / ans_deregister | ✘ | ✘ | ✘ | ✘ | ✘ | ✔ a:31–32 | ✘ | ✘ | ✘ | ✘ | deregister self |
| ans_heartbeat | ✘ | ✘ | ✘ | ✘ | ✘ | · UNKNOWN_OP | · | · | · | · | self |
| pdp_query / aem_enforce / jit_request | ✘ (h:244–260) | ✘ | ✘ | ✘ | ✘ | ✘ | ✘ | ✔ any subject a:34–35, 78 | ✘ | ✘ | self |
| approval_key_rotate, jit_key_rotate, jit_revoke, a2a_administer | ✘ (rotate/a2a) / · (jit_revoke) | ✘ | ✘ | ✘ | ✘ | ✘ | ✔ a:53–83 | ✘ | ✘ | ✘ | ✘ |
| loan_amend | ✘ h:254 | ✘ | ✘ | ✘ | ✘ | ✘ | ✘ | ✘ | ✔ a:59 | ✘ | ✘ |
| a2a_submit | ✘ h:271 | ✘ | ✘ | ✘ | ✘ | · UNKNOWN_OP | · | · | · | · | self (= receiverDid) |

(*) humans.rego `human_read_access` 329–341: AUDITOR = all 8 read domains; IAM_ADMIN = identity, credential, audit, approval, grant, policy; LOAN_OFFICER = approval, loan; PAYMENT_OFFICER = approval, grant; KYC_OFFICER = none of these. h = humans.rego, a = administration.rego, k = kyc.rego, as = agent_self.rego.

---

## 5. Mechanism status

| Mechanism | file:line | Test (file::test) | Status |
|---|---|---|---|
| PDP fail-closed: OPA unreachable | `pdp.py:185–209`, `opa.py:122–125` | test_pdp_opa::test_opa_unavailable_denies; test_authorization_security_matrix::test_14_opa_unavailable_fails_closed | IMPLEMENTED AND VERIFIED |
| Fail-closed: no policy loaded / nonsense verdict | `opa.py:138–149`, `pdp.py:214–226`, `decision.rego:86` | test_pdp_opa::test_no_policy_loaded_denies, ::test_a_policy_returning_nonsense_is_denied | IMPLEMENTED AND VERIFIED |
| Fail-closed cannot be configured off | `config.py:430–441` | test_authorization_security_matrix::test_fail_closed_cannot_be_configured_off | IMPLEMENTED AND VERIFIED |
| Malformed request never reaches OPA | `pdp.py:97–108` | test_pdp_opa::test_malformed_request_is_denied_and_never_evaluated | IMPLEMENTED AND VERIFIED |
| Self-asserted context stripped | `contracts.py:379–424`, `pdp.py:173,437` | test_pdp_opa::test_agent_supplied_allow_never_reaches_policy, ::test_self_asserted_trust_score_is_ignored | IMPLEMENTED AND VERIFIED |
| PIP reuses the Phase 2 verifier with subject binding | `pip.py:412–431` | test_pip::test_a_credential_for_another_subject_is_not_counted; test_pdp_opa::test_another_agents_credential_cannot_be_borrowed | IMPLEMENTED AND VERIFIED |
| PIP live-first credential verification (perf fix) | `pip.py:381–410` | test_pip::test_only_live_credentials_are_verified_when_one_is_valid | IMPLEMENTED AND VERIFIED |
| Server-side material attributes (amount) | `pip.py:433–456`, `resources.py:264–308` | test_loan_amount_policy::test_a_caller_supplied_amount_does_not_reach_the_decision | IMPLEMENTED AND VERIFIED |
| Amount bands in Rego/data (no Python threshold) | `loan/amount.rego:64–140` | test_loan_amount_policy::test_no_amount_threshold_comparison_exists_in_the_application, ::test_above_the_single_approver_limit_needs_two_humans, ::test_missing_thresholds_deny_rather_than_permitting | IMPLEMENTED AND VERIFIED |
| Decision records persisted | `pdp.py:443–468` | test_pdp_opa::test_every_decision_is_recorded_with_its_policy, ::test_the_recorded_context_carries_no_secrets | IMPLEMENTED AND VERIFIED |
| PAP activate/deactivate removes from OPA | `pap.py:390–427`, `opa.py:172` | test_authorization_api::test_deactivating_a_policy_removes_it_from_the_engine | IMPLEMENTED AND VERIFIED |
| Deactivation durable across the reconciler | `pap.py:358–388, 453–460` | test_policy_deactivation_is_durable::test_the_reconciler_does_not_put_it_back, ::test_a_full_reload_does_not_put_it_back_either | IMPLEMENTED AND VERIFIED |
| Reconciler restores modules and data after an OPA restart | `pap.py:435–485`, `main.py:76` | test_authorization_api::test_reconcile_restores_a_missing_module | IMPLEMENTED AND VERIFIED |
| Policy versioning / rollback history | manifest `version` only; `PolicyRecord` keeps the latest only | none | PARTIALLY IMPLEMENTED |
| AEM builds the request from the tool spec | `aem.py:318–334` | test_aem_enforcement::test_the_aem_does_not_second_guess_the_pdp | IMPLEMENTED AND VERIFIED |
| Direct tool call raises | `tools.py:181–186` | test_aem_enforcement::test_calling_a_protected_tool_directly_raises | IMPLEMENTED AND VERIFIED |
| Grant: forged / single-use / tool + resource binding | `tools.py:101–126` | test_aem_enforcement::test_a_forged_grant_is_rejected, ::test_a_grant_is_single_use, ::test_a_grant_cannot_be_redirected_to_another_resource/_tool | IMPLEMENTED AND VERIFIED |
| Grant: subject binding ("cannot be borrowed") | `tools.py:190–194` passes `_grant.subject_did` as the expected value, so the check is tautological | none | PARTIALLY IMPLEMENTED |
| Grant: signing / TTL / persistence | not present (in-memory object, sentinel `_MINT_TOKEN` 75) | — | NOT IMPLEMENTED |
| HAR escalation opens an approval with policy-specified N | `aem.py:345–371, 1404–1443` | test_loan_amount_policy::test_above_the_single_approver_limit_needs_two_humans; test_phase55_security_matrix (dual control) | IMPLEMENTED AND VERIFIED |
| Approval consumed atomically before the tool | `aem.py:463–491` | test_phase55_security_matrix / HITL suites (APPROVAL_ALREADY_CONSUMED) | IMPLEMENTED AND VERIFIED |
| JIT issuance = PDP + jit package; HAR refuses | `aem.py:1176–1402`, `jit/issuance.rego` | test_jit_policy::test_an_escalated_action_cannot_be_mandated, ::test_removing_the_configuration_denies_every_issuance | IMPLEMENTED AND VERIFIED |
| JIT spend atomic | `aem.py:498–530` | test_jit_lifecycle::test_the_last_use_has_exactly_one_winner, ::test_concurrent_uses_never_exceed_the_budget | IMPLEMENTED AND VERIFIED |
| JIT mandate contributing to ALLOW (`jit_satisfied`, `WITHIN_JIT_GRANT`) | `jit/use.rego:77`, `contracts.py:146`: referenced by no rule | none | NOT IMPLEMENTED (mandates only add denials) |
| A2A: sender as subject, tool derived, 4-way amount reconcile, atomic execution claim | `aem.py:599–1081`, `resources.py:552` | test_a2a_financial, test_a2a_replay, test_a2a_concurrency (see dossier for A2A) | IMPLEMENTED AND VERIFIED |
| MCP transport facts in Rego | `mcp/invocation.rego:97–169`; fact fixed True at `protocols/mcp/protocol.py:365–381` | test_mcp_authorization (`MCP_POLICY_UNCONFIGURED` only); `MCP_ACTION_NOT_ELIGIBLE`, `MCP_SESSION_NOT_BOUND` not asserted by name | IMPLEMENTED, NOT FULLY VERIFIED |
| Bypass attempts audited | `aem.py:1445` has **no production caller** | test_aem_enforcement::test_a_bypass_attempt_can_be_recorded (manual call) | PARTIALLY IMPLEMENTED |
| CP machine proof (Ed25519, method+path+body sha256+nonce+ts+purpose) | `proof.py:104–146`, `authenticator.py:320–372` | test_control_plane_auth::test_a_swapped_body_is_refused, ::test_the_signature_covers_the_path, ::test_the_signature_covers_the_method | IMPLEMENTED AND VERIFIED |
| Freshness ±300 s, both directions | `proof.py:149–172`, `config.py:115` | test_control_plane_auth::test_freshness_is_bounded_in_both_directions; test_control_plane_security_matrix::test_04_a_stale_proof_is_rejected | IMPLEMENTED AND VERIFIED |
| Nonce single-use via partial unique index; signature checked before consumption | `authenticator.py:340–396`, `db/models/controlplane.py:89–91` | test_control_plane_auth::test_a_nonce_is_single_use, ::test_a_rejected_attempt_does_not_burn_the_nonce; matrix::test_05 | IMPLEMENTED AND VERIFIED |
| Offered key id not honoured | `authenticator.py:304–316` | test_control_plane_auth::test_a_key_id_the_caller_chose_is_not_honoured | IMPLEMENTED AND VERIFIED |
| Human OIDC auth, roles from the token, no nonce (by design) | `authenticator.py:424–541` | test_hitl_security_matrix, test_read_authorization::test_a_human_with_no_role_reads_nothing | IMPLEMENTED AND VERIFIED |
| Refusal durable (committed before the raise) | `guard.py:511, 544` | test_control_plane_security_matrix::test_a_refusal_survives_the_rejection | IMPLEMENTED AND VERIFIED |
| No privilege rules in guard/authenticator | `guard.py`, `authenticator.py` | matrix::test_the_guard_contains_no_privilege_rules, ::test_the_authenticator_contains_no_privilege_rules | IMPLEMENTED AND VERIFIED |
| Every route guarded or allow-listed | `guard.py:446–456` | test_route_security_inventory::test_no_unlisted_get_route_is_unauthenticated, ::test_no_mutating_route_is_unauthenticated; test_unauthenticated_surface::test_every_mutating_route_rejects_an_anonymous_caller | IMPLEMENTED AND VERIFIED |
| Role read matrix | `humans.rego:329–367` | test_read_authorization (26 tests) | IMPLEMENTED AND VERIFIED |
| Maker-checker / two-person (loan, payment) | `humans.rego:135–222` | test_phase55_security_matrix (SELF_APPROVAL_PROHIBITED, APPROVER_ALREADY_SIGNED); test_a2a_hitl | IMPLEMENTED AND VERIFIED |
| KYC maker-checker | `kyc.rego:52–72` | test_kyc_api::test_policy_refuses_self_review_for_a_person_holding_both_roles, ::test_no_machine_may_review_kyc | IMPLEMENTED AND VERIFIED |
| `HUMAN_ROLE_MAY_NOT_PERFORM_KYC_OPERATION`, `NO_ROLE_APPROVES_THIS_ACTION`, `LOAN_OFFICER_MAY_SUBMIT` reasons | `kyc.rego:102`, `humans.rego:226, 57` | not asserted by name | IMPLEMENTED, NOT FULLY VERIFIED |
| Rate limit: Redis sliding log, atomic Lua | `limiter.py:109–177` | test_rate_limiting::test_it_is_a_sliding_window_not_a_fixed_bucket, ::test_concurrent_requests_cannot_exceed_the_limit | IMPLEMENTED AND VERIFIED |
| Tiers auth 20/60, expensive 60/60, mutation 120/60, read 300/60 | `config.py:289–292`, `middleware.py:49–76` | test_rate_limiting::test_a_path_lands_in_the_expected_tier, ::test_every_served_path_resolves_to_a_declared_tier | IMPLEMENTED AND VERIFIED |
| Redis outage policy; production forces fail_closed | `limiter.py:179–210`, `config.py:574–589` (dev default `fail_open_local` 303) | test_rate_limiting::test_fail_closed_refuses_the_request; test_production_configuration (base has fail_closed) | IMPLEMENTED AND VERIFIED |
| XFF only behind a trusted proxy | `middleware.py:86–128` | test_rate_limiting::test_a_forwarded_header_is_ignored_without_a_trusted_proxy | IMPLEMENTED AND VERIFIED |
| Per-identity keying | `middleware.py:131–154`: keys on the **unverified** `X-CP-Principal` header; OIDC humans always keyed by IP | test_rate_limiting::test_inventing_identities_is_bounded_by_the_address_ceiling | PARTIALLY IMPLEMENTED (see §6, §7 #11) |
| CORS explicit allow-list; production https only | `config.py:455–479, 595–613` | test_cors_configuration (9) | IMPLEMENTED AND VERIFIED |
| Production TLS URLs (OPA, Keycloak) | `config.py:445–451, 492–620` | test_production_configuration::test_a_plaintext_url_refuses_to_start_in_production | IMPLEMENTED AND VERIFIED |
| OPA admin API not exposed | docker-compose binds `127.0.0.1:8181` (per doc) | test_control_plane_security_matrix::test_the_opa_admin_api_is_not_exposed_by_this_service | IMPLEMENTED AND VERIFIED |
| ML anomaly score in PIP | `pip.py:72–77` | — | NOT IMPLEMENTED (declared unavailable) |

---

## 6. Threats mitigated here

| Threat | Control | file:line | Test |
|---|---|---|---|
| Confused deputy (agent acts for another agent) | Guard target = body `subject.did`; `acts_on_self` | `authorization.py:148,169`, `agent_self.rego:75–97` | test_control_plane_security_matrix::test_one_agent_cannot_enforce_as_another |
| Confused deputy (A2A receiver borrows authority) | Subject = SENDER; `a2a_submit` target = receiverDid; tool derived from the signed pair | `aem.py:775–797, 950`, `guard.py:204–208` | test_a2a_authorization / test_a2a_api |
| Caller mis-describing its request | Action/resource from ToolSpec | `aem.py:318–323` | test_aem_enforcement::test_same_agent_same_credential_different_resource_is_blocked |
| Replay of CP proof | Nonce unique index, ±300 s, signature before burn | `authenticator.py:327–396` | test_control_plane_auth::test_a_nonce_is_single_use |
| Replay of approval / mandate / grant / A2A | Atomic consume/spend; single-use grant; ledger register + claim | `aem.py:463–530, 683–727, 930`, `tools.py:107–111` | test_aem_enforcement::test_a_grant_is_single_use; test_jit_lifecycle::test_the_last_use_has_exactly_one_winner; test_a2a_replay |
| Privilege escalation via credential minting (S-7) | `credential_issue` behind identity_admin / IAM_ADMIN | `credentials.py:144`, `humans.rego:67–89` | test_control_plane_security_matrix::test_the_full_forgery_chain_is_broken |
| Privilege escalation via self-asserted verdict | strip_decision_claims; Rego reads `pip` only | `contracts.py:412–424` | test_pdp_opa::test_agent_supplied_allow_does_not_authorize |
| Escalation via role claim | Agents roles=(); admin roles from the DB row, not the DID doc; human roles from the token | `authenticator.py:601–606, 636–640, 509–510` | test_read_authorization::test_claiming_a_role_as_an_agent_grants_nothing; test_control_plane_auth::test_an_agent_carries_no_control_plane_roles |
| Escalation via JIT | Issuance requires a full PDP ALLOW; HAR refused; sensitive actions excluded | `aem.py:1252–1280`, `jit/issuance.rego:126–159` | test_jit_policy::test_a_denied_action_cannot_be_mandated |
| Self-approval / one person satisfying dual control | SoD rules + DB unique key | `humans.rego:135–222` | test_phase55_security_matrix |
| Policy evasion by amount manipulation | Amount read server-side; `loan_amend` only by loan_admin; binding digest covers the amount | `pip.py:433–456`, `administration.rego:59`, `humans.rego:254` | test_loan_amount_policy::test_the_binding_covers_the_amount |
| Policy evasion by removing policy/config | Default-deny; seeds fail closed; `*_UNCONFIGURED` denials | `decision.rego:30–91`, `amount.rego:127` | test_pdp_opa::test_no_policy_loaded_denies; test_loan_amount_policy::test_missing_thresholds_deny_rather_than_permitting |
| Policy evasion by direct OPA write | OPA bound to localhost; only the PAP behind policy_admin | `administration.rego:28–30` | matrix::test_the_opa_admin_api_is_not_exposed_by_this_service |
| Unauthenticated surface | Guard on every non-allow-listed route; import-time KeyError for undeclared ops | `guard.py:446–456` | test_route_security_inventory; test_unauthenticated_surface |
| Information disclosure via reads | AUTHORIZED_READ per domain | `humans.rego:329–367` | test_read_authorization |
| DoS / brute force | Tiered sliding-window limits, auth tier tightest, address ceiling ×10 | `middleware.py:164–220` | test_rate_limiting |
| **Residual: targeted bucket exhaustion** | Identity bucket keyed on the unverified `X-CP-Principal` (`middleware.py:150–153`); anyone can claim a victim's DID and spend its per-identity allowance (bounded only by the 10× address ceiling) | — | **none** |

---

## 7. Discrepancies, stubs, limitations

1. **JIT mandates never ALLOW.** `jit_satisfied` (`jit/use.rego:77`) is referenced by no rule. `Reason.WITHIN_JIT_GRANT` (`contracts.py:146`) is never emitted. The header of `use.rego` (lines 19–21: "carries forward … the EXPENSIVE precondition") is not realised. In practice a mandate is a TTL- and use-bounded restriction on top of an ALLOW the credential already earns. (JIT-eligible actions are read-only, so the safety impact is nil; the claim is overstated.)
2. **Enforcement grant subject binding is tautological.** `tools.py:190–194` calls `consume(subject_did=_grant.subject_did)`. `PHASE_4_ARCHITECTURE.md` §9 says a grant "cannot be borrowed by another subject" and that the constructor "requires a module-private token". In fact `_MINT_TOKEN` and `mint_grant` are importable (tests import `mint_grant`). The grant is an unsigned in-process object with no TTL and no persistence; its security rests on the tool being reachable only through the AEM.
3. **Manifest/Rego version mismatch:** manifest `human-approval` v2, but `security/human_approval.rego:40` emits `"policy_version": "v1"`, so decision records cite v1.
4. **`CONTROL_PLANE_SECURITY.md` is stale:** §5 lists `GET /agents`, `/policies`, `/audit` as public (now guarded: identity_read/policy_read/audit_read); §4 roles table has 4 roles and 3 principals (code: 6 roles, 5 principals incl. loan_admin and sanctions_admin, and identity_admin has ~20 ops); §10 says "HITL is not implemented" and "S-7 still open" (both closed: `agents.py:67`, `credentials.py:144,226,264`, `audit.py:50`, `humans.rego`); the nonce is described as "128 bits" but `token_urlsafe(18)` gives 144 bits.
5. **`authenticator.py` docstring (lines 27–38)** lists a separate "body digest matches → 403" step, and `AuthReason.BODY_MISMATCH` (`proof.py:89`) is defined. No such step exists. The body hash is inside the signed payload, so a mismatch surfaces as `CONTROL_PLANE_SIGNATURE_INVALID`. `BODY_MISMATCH` is dead code.
6. **`PHASE_4_ARCHITECTURE.md` is a Phase-4 snapshot:** it lists 5 policies (`credential-state` v1, `sensitive-action` v1; now 21 modules, v2/v3); says "HAR … Phase 4 has no approval flow"; shows trust/session/approval as null in the PIP (now collected; only `ml_anomaly_score` is unavailable, `pip.py:72`); says "MCP not implemented"; says the PAP does "create, version" (it only loads from the manifest). Stale docstring in `pip.py:16–17` ("trust_score stays NULL until Phase 10").
7. **`SECURITY_MODEL.md` is Phase-1 era:** "Everything is unauthenticated through Phase 3"; its "Not addressed yet" list (unauthorized issuance, human auth, tool access) is now addressed. `PHASE_4_5_PLAN.md` records S-7 as deferred (historical; now closed).
8. **Reason vocabulary drift:** `INVALID_CONTEXT` (`contracts.py:62`) is never emitted by Rego. `HUMAN_APPROVED_AND_POLICY_MATCH` and `DELEGATION_CHAIN_INACTIVE` are emitted by Rego but have no Python constants (harmless; strings pass through). The manifest scope of `loan-workflow-access` omits `loan_workflows` (`workflow.rego:27–28`).
9. **Audit gaps:** `record_bypass_attempt` (`aem.py:1445`) has no production caller. A tool exception after an approval or JIT spend is only logged (`aem.py:547–555`). The control-plane "unrecognised decision" branch emits no audit event (`pdp.py:366–379`). Control-plane decisions are not in `authorization_decisions`.
10. **MCP Rego transport denies cannot fire from the live path:** `MCPFact` is built with constant `authenticated/session_bound/arguments_validated=True` (`protocols/mcp/protocol.py:365–381`), after the transport has already refused failures. Defence-in-depth only.
11. **Rate-limit keying:** the middleware runs before the guard (`main.py:377`), so a verified identity is never available. It trusts the unverified `X-CP-Principal` (comment at `middleware.py:134–145` acknowledges this). Bearer (human) callers are always keyed by IP. In `fail_open_local` mode a local refusal returns **503** with the message "backend unavailable; refusing" (`middleware.py:204–213`) instead of 429. `_local_check` keys by `key` only, not by rule (`limiter.py:215`), so tiers share local buckets. `Retry-After` is always the full window (`limiter.py:174`). The rate limiter is outermost, so 429s carry no CORS headers.
12. **In-memory fixtures present now (`resources.py`):** `_CREDIT_RECORDS` (3 customers, 53–89), `_PAYROLL_RECORDS` (1, 93–102), `_LOAN_APPLICATIONS` (5 seeded: loan-2201/7842/1001/9001/5150, 136–210), `_PAYMENT_INSTRUCTIONS` (pay-3310..3313, 408–~475). Mutators `set_loan_amount` (311) and `approve_loan_application` (343) and `reset_loan_applications` (382) act on process memory, so they are not shared across workers and are lost on restart. Phase 12 adds a durable PostgreSQL fallback for workflow-created loans (`_durable_application` 217). Loan-workflow tools call **SIMULATED** adapters (`tools.py:432–485`, `banking/adapters.py:1,47`). `disburse_funds` and `override_decision` have no tool and no allow rule.
13. **Policy "bundles":** these are not OPA bundles. Modules are PUT individually; there is no signed bundle, no version history and no rollback; activation state lives in the DB `policies` table. Between `put_policy` and `load_data` there is a deliberate fail-closed window (`pap.py:314–317`).
14. **Docs vs config, minor:** `CONTROL_PLANE_SECURITY.md` §5 "Reads stay open on purpose" contradicts Phase 10 `AUTHORIZED_READ` (`guard.py:236–291`).
