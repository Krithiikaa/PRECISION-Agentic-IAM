# Evidence dossier C — Human identity, HITL approval, JIT, A2A, MCP

Repository: `AGENTIC-IAM-V1-GPT` (working tree on `main`, uncommitted changes present). All paths are relative to the repo root; `app/` = `backend/app/`, `tests/` = `backend/tests/`. Line numbers come from the working tree as read on 2026-12-11.

**How verification was judged.** The tests were NOT run for this dossier (read-only brief; gates and tests not executed). "IMPLEMENTED AND VERIFIED" means a dedicated test that asserts the behaviour exists and reads correctly. The project's own docs report full-suite runs of 1,615 passed / 0 failed / 1 skipped (`docs/PHASE_STATUS.md:879`) and 1,715 passed for the non-LLM suite (`docs/PHASE_13.md:106`); I did not reproduce either. HITL, JIT and A2A tests run against real Postgres, real OPA, and, for human tokens, real Keycloak (`tests/conftest.py:610` obtains tokens by direct grant). MCP tests swap out only the JWKS fetch for a local RSA key (`tests/conftest.py:1105-1185`). No secret values are reproduced here.

---

## 1. Module map

| Module | Key classes / functions (file:line) | Role |
|---|---|---|
| `app/humans/oidc.py` | `OIDCReason` 49, `TokenInvalid` 71, `HumanIdentity` 81 (`principal_urn` 97 → `urn:iam:human:{sub}`), `bearer_token` 119, `OIDCValidator` 131 (`_client` 140 JWKS cache, `_signing_key` 152 refreshes when a kid is unknown, `validate` 172, `provider_health` 252) | Answers only "who is this human?" |
| `app/humans/principals.py` | `HumanPrincipalRegistry` 32 (`upsert` 52) | Stores a shadow row per (issuer, subject); local suspension flag |
| `app/controlplane/authenticator.py` | OIDC validate 439; `upsert` + `HumanStatus.ACTIVE` check 462-463 | Where human tokens enter every guarded route |
| `app/hitl/service.py` | `ALLOWED_TRANSITIONS` 87, `MAKER_CHECKER_RESOURCES` 103, `CONTAINMENT_TRANSITIONS` 111, `binding_of` 117, exceptions 142-166, `ApprovalFact` 169, `ApprovalService` 228: `request_approval` 267, `mark_viewed` 389, `decide` 445, `_refuse_self_approval` 546, `_record_signoff` 604, `_finish_rejected` 678, `_finish_approved` 703, `_sign` 813, `fact_for` 865, `consume` 997, `_expire` 1063, `cancel` 1083, `cancel_for_agent` 1094, `expire_overdue` 1121 | Approval request lifecycle |
| `app/hitl/artifact.py` | `APPROVAL_PROOF_PURPOSE="humanApproval"` 66, `ArtifactReason` 75, `_BINDING_FIELDS` 121, `ApprovalBinding` 128 (`digest` 164, `differences` 168, `from_request` 179), `approver_identity` 203, `build_artifact` 213, `signing_bytes` 271, `sign_artifact` 296, `verify_artifact` 354 | Signed approval artifact |
| `app/hitl/authority.py` | `ApprovalAuthority` 170 (`active_key` 211, `key_register` 236, `ensure` 253, `rotate` 350, `revoke_key` 450); DID `did:poc:service:approval-authority` | Service principal that signs approvals |
| `app/jit/service.py` | `ALLOWED_TRANSITIONS` 74, `JITFact` 93, `JITService` 166: `issue` 211, `record_denial` 348, `fact_for` 370, `record_use` 488, `_exhaust` 625, `revoke` 661, `revoke_for_agent` 721, `revoke_for_approval` 760, `sweep_expired` 784 | Mandate lifecycle |
| `app/jit/grant.py` | `JIT_PROOF_PURPOSE="jitGrant"` 85, `GrantReason` 94, `JITBinding` 131 (`covers_resource` 166), `build_grant` 233, `verify_grant` 373, `evaluate_constraints` 602 | Signed mandate format |
| `app/jit/authority.py` | `JITAuthority` 172 (`rotate` 338, `revoke_key` 479) | Separate signing principal (`jit-authority`) |
| `app/protocols/a2a/envelope.py` | `A2A_PROOF_PURPOSE="a2aTransaction"` 88, `A2A_RESPONSE_PROOF_PURPOSE="a2aResponse"` 89, `PROTOCOL`/`PROTOCOL_VERSION="1.0"` 94-95, `FUTURE_TOLERANCE_SECONDS=60` 105, `A2AReason` 108, `is_wellformed_amount` 161, `payload_digest` 194, `A2ABinding` 207, `build_envelope` 272, `build_response` 360, `signing_bytes` 410, `sign_envelope` 433, `verify_envelope` 529, `verify_response` 825 | Envelope format and verifier |
| `app/protocols/a2a/service.py` | `INELIGIBLE_SENDER_STATES` 87, `KEY_CREATION_TOLERANCE_SECONDS=120` 94, `ALLOWED_TRANSITIONS` 97, `A2AFact` 161 (`from_report` 251), `A2ATransactionService` 336: `resolve_sender` 408, `verify` 456, `register` 505, `reconcile_amount` 645, `mark_verified` 705, `mark_decided` 725, `claim_execution` 770, `mark_executed` 805, `mark_failed` 850, `record_rejection` 937, `record_replay` 983, `sweep_expired` 1031; `authorization_request_id` 1094 (`a2a-{txid}`) | Ledger, exactly-once |
| `app/protocols/a2a/client.py` | `build_signed_transaction` 27, `build_signed_response` 85 | Agent-side builders |
| `app/protocols/mcp/protocol.py` | `SERVER_NAME` 78, `SERVER_VERSION="8.0"` 79, `IMPLEMENTED_METHODS` 84, `_text_result` 105, `MCPServer` 122: `negotiate_version` 145, `handle_initialize` 162, `handle_tools_list` 236, `handle_tools_call` 275, `_replay_result` 548, `dispatch` 567 | JSON-RPC method semantics |
| `app/protocols/mcp/auth.py` | `MCPAuthReason` 62, `MCPPrincipal` 97, `bearer_token` 128, `MCPTokenValidator` 154 (`validate` 207), `protected_resource_metadata` 331, `www_authenticate_header` 349 | OAuth 2.1 resource server |
| `app/protocols/mcp/session.py` | `SessionReason` 71, `new_session_id` 100, `MCPSessionService` 110: `create` 117, `resolve` 166, `mark_initialized` 256, `terminate` 260, `revoke_for_agent` 273, `_prune` 301 | Sessions bound to one agent DID |
| `app/protocols/mcp/service.py` | `MCPReason` 54, `authorization_request_id` 80, `canonical_digest` 94, `MCPFact` 110, `MCPInvocationService` 190 (`register` 197, `mark_decided` 287, `mark_executed` 319, `mark_refused` 349) | Invocation ledger |
| `app/protocols/mcp/{jsonrpc,arguments,purpose}.py` | `parse_message` jsonrpc:92 (error codes 33-37); `validate_arguments` arguments:72; `resolve_purpose` purpose:87 (`_PURPOSE_RE` 63) | Parsing, strict schema, purpose `_meta` |
| `app/enforcement/aem.py` | `enforce` 266 (PDP 340, escalation 345-366, approval consume 459-491, JIT spend 497-530, tool 542); `enforce_a2a` 599; `_spend_prerequisites` 1105; `_open_approval_a2a` 1135; `issue_jit_grant` 1176; `_jit_issuance_decision` 1350; `_open_approval` 1404; `_required_approvals` 1433 | The single enforcement boundary |
| `app/authorization/pip.py` | approval fact 340-341; JIT fact 364-365; A2A fact passthrough 221/247 | Facts handed to OPA |
| `app/sessions/authority.py` | containment: revoke JIT 296-299, MCP sessions 302-305, cancel approvals 310-311 | Phase 12 kill path |

### API routes (method, path, guard operation)

| Method + path | Guard (`ControlPlaneGuard(op, target)`) | file:line |
|---|---|---|
| GET `/api/v1/hitl/config`, `/health` | none (public) | hitl.py:189, 222 |
| GET `/api/v1/hitl/me` | OIDC bearer only, no policy | hitl.py:254 |
| GET `/api/v1/hitl/approvals` | `approval_read`, fixed `approval_queue` | hitl.py:283 |
| GET `/api/v1/hitl/approvals/{id}` | `approval_view`, attributes(action, submitted_by, existing_approvers) read on the server | hitl.py:311, resolvers 53-127 |
| POST `/api/v1/hitl/approvals/{id}/decide` | `approval_decide` + route hard-stop `is_human` | hitl.py:347-397 |
| POST `/api/v1/hitl/approvals/{id}/cancel` | `approval_cancel` | hitl.py:400 |
| GET `/api/v1/hitl/authority/keys` | none (public key material) | hitl.py:424 |
| POST `/api/v1/hitl/authority/keys/rotate` | `approval_key_rotate` (machine only) | hitl.py:463 |
| GET `/api/v1/hitl/humans` | `approval_read`, `human_registry` | hitl.py:493 |
| POST `/api/v1/jit/request` | `jit_request`, target `body.subject_did` (agent self-op) | jit.py:101 |
| GET `/api/v1/jit`, `/api/v1/jit/{grant_id}` | `grant_read` | jit.py:135, 189 |
| GET `/api/v1/jit/keys` | none | jit.py:166 |
| POST `/api/v1/jit/{grant_id}/revoke`, `/agents/{did}/revoke`, `/sweep` | `jit_revoke` (identity_admin) | jit.py:204, 231, 279 |
| POST `/api/v1/jit/keys/rotate` | `jit_key_rotate` | jit.py:261 |
| POST `/api/v1/a2a/transactions` | `a2a_submit`, target = `envelope.receiverDid` | a2a.py:112 (resolver 66) |
| GET `/api/v1/a2a/transactions`, `/{id}`, `/instructions` | `grant_read` | a2a.py:141, 212, 173 |
| GET `/api/v1/a2a/health` | none | a2a.py:180 |
| POST `/api/v1/a2a/instructions/{id}/amount` | `loan_amend` (core-banking principal only) | a2a.py:235 |
| POST `/api/v1/a2a/sweep` | `a2a_administer` | a2a.py:314 |
| POST `/mcp` · GET `/mcp` (405) · DELETE `/mcp` | OAuth bearer (MCPTokenValidator), no ControlPlaneGuard | routes/mcp.py:213, 145, 164 |
| GET `/.well-known/oauth-protected-resource` | none (RFC 9728) | routes/mcp.py:134 |
| GET `/api/v1/events/stream` (SSE of audit table) | `audit_read` | events.py:67 |

### Key tables (only the constraints that matter here)

| Table (model file:line) | Constraint that carries security |
|---|---|
| `human_principals` (db/models/hitl.py:99) | `uq_human_issuer_subject` 104 |
| `approval_requests` (hitl.py:132) | `approval_id` unique 144; `uq_approval_nonce` 140; `binding_sha256`, `binding` JSON, `required_approvals`, `artifact`, `consumed_by_request`, `session_id` (always NULL) |
| `approval_signoffs` (hitl.py:238) | **`UNIQUE(approval_id, approver_issuer, approver_subject)`** 241 (two-person rule); `UNIQUE(approval_id, sequence)` 244 |
| `approval_authority_keys` (hitl.py:304) | `UNIQUE(did, generation)` 306; status ACTIVE/RETIRED/REVOKED |
| `jit_grants` (db/models/jit.py:81) | `uq_jit_grant_nonce` 86; `CHECK uses <= max_uses` 89; `CHECK max_uses >= 1` 90 |
| `jit_grant_uses` (jit.py:225) | `UNIQUE(grant_id, sequence)` 227; **`UNIQUE(grant_id, request_id)`** 228 (idempotent use) |
| `jit_authority_keys` (jit.py:272) | `UNIQUE(did, generation)` 274 |
| `a2a_transactions` (db/models/a2a.py:113) | **`UNIQUE(sender_did, transaction_id)`** 119; **partial unique `(sender_did, nonce) WHERE signature_verified`** 124-125; amount checks 136-145; `response_envelope` 213 (never written) |
| `a2a_transaction_attempts` (a2a.py:340) | every attempt, including forged ones (no uniqueness) |
| `mcp_sessions` (db/models/mcp.py:116) | `session_id` unique 124 (stored in the clear; logs hash it) |
| `mcp_invocations` (mcp.py:186) | **`UNIQUE(session_id, request_id)`** 268 |

---

## 2a. Human identity (OIDC, Keycloak)

**Realm** `agentic-iam` (`keycloak/realm-agentic-iam.json`): `accessTokenLifespan` 900 s, `ssoSessionIdleTimeout` 1800 s, `ssoSessionMaxLifespan` 36000 s, `registrationAllowed` false, **`sslRequired` "none"**. No brute-force protection, password policy, MFA or OTP is configured.

**Clients in the realm file:** exactly one, `agentic-iam-console`. It is a public client using Auth Code + PKCE S256, with `implicitFlowEnabled` false and **`directAccessGrantsEnabled` true** (ROPC; the tests use it). Redirect URIs are localhost:5173/3000/8000. Its protocol mappers are: audience `agentic-iam-api` (access token only), `sub`, `preferred_username`, full name, email, and `realm_access.roles`.

**Client scope** `mcp-invoke` adds audience `agentic-iam-mcp`. It is meant for agent clients only. Those agent clients are NOT in the realm file: `scripts/provision_mcp_clients.py` creates them at runtime (`client_definition` :161). Each one has `clientId` equal to the agent DID, `serviceAccountsEnabled`, `clientAuthenticatorType: client-jwt` (private_key_jwt), `token.endpoint.auth.signing.alg: EdDSA`, the agent's public JWK, and default scope `mcp-invoke` (:51, :179-188).

**Token validation** (`humans/oidc.py:172-250`; settings in `core/config.py:153-166`):

| Check | Value / mechanism | Line |
|---|---|---|
| Shape | compact JWS (two dots) | 174 |
| alg allowlist | `oidc_allowed_algorithms="RS256"`; rejects `none` and HS256 key confusion | 186-193 |
| Signature | JWKS from `{base}/realms/agentic-iam/protocol/openid-connect/certs` via PyJWKClient; cache 300 s; one forced refresh on an unknown kid; a fetch failure raises `IDENTITY_PROVIDER_UNAVAILABLE` (fails closed) | 140-170 |
| iss | exact match `http://localhost:8080/realms/agentic-iam` | 198 |
| aud | `agentic-iam-api` | 199 |
| Required claims | exp, iat, iss, aud, sub; verifies nbf | 202-211 |
| Clock skew | 30 s | 200 |
| Claims mapping | `sub`→subject, `iss`, `preferred_username`→username, `name`, `email`, `realm_access.roles`→roles (sorted tuple), `azp`→client_id, `jti` | 236-249 |
| Identity | `urn:iam:human:{sub}` (deliberately not a DID) | 97 |
| Local suspension | `HumanStatus` ≠ ACTIVE → refused | controlplane/authenticator.py:462-463 |

Error codes: `HUMAN_TOKEN_{MISSING,MALFORMED,ALGORITHM_NOT_ALLOWED,SIGNATURE_INVALID,ISSUER_INVALID,AUDIENCE_INVALID,EXPIRED,NOT_YET_VALID,SUBJECT_MISSING}` and `IDENTITY_PROVIDER_UNAVAILABLE` (oidc.py:57-68).

| Mechanism | file:line | Test | STATUS |
|---|---|---|---|
| Real Keycloak token authenticates; roles come from the token | oidc.py:172-249 | test_oidc_human_identity.py::test_a_genuine_keycloak_token_authenticates, ::test_roles_come_from_the_token_not_from_us | IMPLEMENTED AND VERIFIED |
| alg none / HS256 confusion refused | oidc.py:186-193 | ::test_alg_none_is_refused, ::test_hs256_key_confusion_is_refused | IMPLEMENTED AND VERIFIED |
| iss / aud / exp / nbf / missing sub | oidc.py:196-234 | ::test_a_token_from_the_wrong_issuer_is_refused, ::test_a_token_for_the_wrong_audience_is_refused, ::test_an_expired_token_is_refused, ::test_a_post_dated_token_is_refused, ::test_a_token_with_no_subject_is_refused | IMPLEMENTED AND VERIFIED |
| IdP outage fails closed | oidc.py:163-169 | ::test_an_unreachable_provider_refuses_the_token; test_hitl_security_matrix.py::test_an_unavailable_identity_provider_blocks_the_action | IMPLEMENTED AND VERIFIED |
| SAML | — (Keycloak as SP is the documented path) | test_phase55_security_matrix.py::test_no_saml_endpoint_is_exposed, ::test_no_saml_parsing_exists_in_the_application | DOCUMENTED ONLY |
| Token revocation / introspection, jti replay tracking | — | — | NOT IMPLEMENTED |
| TLS for the IdP | `sslRequired: none`, http://localhost | — | BLOCKED EXTERNAL |

---

## 2b. HITL — human approval

**(a) Problem.** An agent action that is sensitive, or above an amount band, must carry one or two named humans' agreement to *this exact* request: same agent, action, resource, purpose and amount, the maker excluded. That agreement must be usable once and only through a fresh PDP decision. An OIDC token only proves who someone is; it is never treated as an approval (oidc.py:1-11).

**(b) Sequence** (participants: Agent, AEM, PIP, OPA, ApprovalService, Officer browser, ControlPlaneGuard, ApprovalAuthority, DB)

| # | From → To | Message / check | file:line |
|---|---|---|---|
| 1 | Agent → AEM | `enforce(subject_did, tool, args, purpose, request_id)` | aem.py:266 |
| 2 | AEM → PIP/OPA | `pdp.decide`. PIP builds `ApprovalBinding.from_request`, with amount, currency and submitted_by read on the server via `material_attributes`, then calls `fact_for` (absent at first) | aem.py:340; pip.py:340-341; artifact.py:179-199 |
| 3 | OPA | `security/sensitive.rego:43-46` (approve_loan, disburse_funds, override_decision) and `loan/amount.rego` bands: ≤ ₹10,00,000 agent alone (101); ≤ ₹50,00,000 one approver; above → `DUAL_APPROVAL_REQUIRED, required_approvals: 2` (115-121). Thresholds come from `policies/data/loan_amount_policy.json`; missing config → `LOAN_POLICY_UNCONFIGURED` (127) | |
| 4 | AEM → ApprovalService | on HUMAN_APPROVAL_REQUIRED, `_open_approval` → `request_approval(binding, presentation, required_approvals = opa_document.required_approvals, default 1)`. Idempotent per `binding_sha256` while PENDING. Returns `retry_with_request_id` | aem.py:345-366, 1404-1443; service.py:267-387 |
| 5 | DB | insert `approval_requests` with PENDING status, request TTL 900 s (`approval_request_ttl_seconds`), a server nonce and domain `loan-service`. Audit `APPROVAL_REQUESTED`, `POLICY_ESCALATED` | service.py:314-385 |
| 6 | Officer → Guard | GET approval with an OIDC bearer; `approval_view` (LOAN_OFFICER, PAYMENT_OFFICER, IAM_ADMIN, AUDITOR) → `mark_viewed` (`APPROVAL_VIEWED`) | hitl.py:311-329; humans.rego:169-174 |
| 7 | Officer → Guard | POST decide. The guard resolves the target's `action`, `submitted_by` and `existing_approvers` on the server. humans.rego: the right role for the action (95-121), `not self_approval` (135), `not already_signed_this_approval` (154). Denials: HUMAN_MAY_NOT_APPROVE_THIS 187/197, SELF_APPROVAL_PROHIBITED 208, APPROVER_ALREADY_SIGNED 218, NO_ROLE_APPROVES_THIS_ACTION 226, AGENT_MAY_NOT_APPROVE 286 | hitl.py:53-127, 347 |
| 8 | Route | hard stop if not human (IdentityError) | hitl.py:366-374 |
| 9 | ApprovalService.decide | `SELECT … FOR UPDATE` on the row; must be PENDING and not past request expiry; `_refuse_self_approval` (fails closed if the officer of record cannot be read, for loan_applications and payment_instructions); INSERT signoff in a savepoint (unique constraint = two-person rule) | service.py:482-503, 546-602, 604-676 |
| 10 | decide | REJECTED → terminal at once (one rejection ends dual control). Fewer than `required_approvals` → stays PENDING | service.py:528-544, 678-701 |
| 11 | `_finish_approved` | conditional `UPDATE … WHERE status=PENDING` (one winner); `expires_at = now + 300 s` (`approval_ttl_seconds`); `_sign`, which uses the ACTIVE authority key only, with no kid parameter | service.py:703-762, 813-862 |
| 12 | Agent → AEM | retry with the SAME request_id. PIP `fact_for` finds the approval by binding digest, falling back to the same operation so that a moved amount reports `BINDING_MISMATCH`. Expiry is applied lazily; `verify_artifact` runs against the live binding, domain and key register | service.py:865-994 |
| 13 | OPA | `security/human_approval.rego`: valid, APPROVED, bound, `distinct_approvers ≥ required_approvals` (61-71); typed denials 87-189 | |
| 14 | AEM | **consume BEFORE the tool runs**: `UPDATE … WHERE status=APPROVED AND expires_at>now` → CONSUMED. Losing the race → `APPROVAL_ALREADY_CONSUMED` | aem.py:459-491; service.py:997-1051 |
| 15 | AEM → tool | mint the in-process EnforcementGrant, then execute | aem.py:533-542 |

**Signed approval artifact** (`build_artifact` artifact.py:213-268). It is a VC-shaped document `["VerifiableCredential","HumanApprovalArtifact"]` containing `approvalId`, `issuer` (approval-authority DID), `issuanceDate`, `expirationDate`, `credentialSubject{id=agent DID, decision, approver{subject, issuer, username, roles, provider, sequence, decided_at}, approvers[], requiredApprovals, request_id, agent_did, action, resource_type, resource_id, purpose, amount_inr, currency, submitted_by, bindingHash, sessionId:null}`, `nonce`, and `domain` (`loan-service`). The proof is Ed25519 `PocEd25519Signature2026` over canonical JSON (floats refused), with `created`, `verificationMethod`, `proofPurpose=humanApproval` and `domain` inside the signed bytes (271-281).

**Verifier order** (`verify_artifact` 354-620): present → structure → proof_purpose → authority DID → signing_key window (unknown / revoked / created before not_before / created after retired_at; 437-469) → verification method → signature → decision → validity window (server clock) → domain → binding (named field differences + digest; 552-565) → approvers distinct on (issuer, subject) (589) → count ≥ required (600). **The artifact's `nonce` is never checked by the verifier.** Single use comes from the DB state machine.

**Key rotation** (authority.py:350-447). A conditional UPDATE flips ACTIVE→RETIRED, then the next generation is generated in the KeyStore and registered. The DID Document publishes every non-revoked key. Revoking the ACTIVE key is refused (471). There is no HTTP route for `revoke_key`; it is service-level only.

**(c) State machine** (service.py:87-100; containment 111-114)

| From | To | Trigger | file:line |
|---|---|---|---|
| PENDING | PENDING | first sign-off of 2 | service.py:535-544 |
| PENDING | APPROVED | last required sign-off; conditional UPDATE | 715-736 |
| PENDING | REJECTED | any one REJECTED sign-off | 678-701 |
| PENDING | EXPIRED | request TTL passed (lazy: request_approval, decide, fact_for) | 310, 495-499, 933-937 |
| PENDING | CANCELLED | `cancel` (`approval_cancel`) or containment | 1083, 1094 |
| APPROVED | CONSUMED | `consume` conditional UPDATE | 1011-1021 |
| APPROVED | EXPIRED | artifact TTL passed (lazy) | 933-937 |
| APPROVED | CANCELLED | **containment only**: bulk UPDATE that bypasses `_assert_transition` | 1094-1119 |
| REJECTED / EXPIRED / CANCELLED / CONSUMED | — | terminal (empty sets) | 95-99 |

**(d) Failure branches**

| Branch | Code / HTTP | Where |
|---|---|---|
| No or invalid token | 401 `HUMAN_TOKEN_*` | authenticator |
| Wrong role / self / already signed / agent | 403 with Rego reason (above) | humans.rego |
| Not PENDING or expired at decide | 409 `ApprovalNotPending` | service.py:489-499 |
| Self-approval hard stop; officer of record unknown | 409 `SelfApprovalRefused` (`SELF_APPROVAL_PROHIBITED` / `OFFICER_OF_RECORD_UNKNOWN`) | 546-602 |
| Duplicate approver at the DB | 409 `DuplicateApprover`, event `APPROVAL_DUPLICATE_APPROVER_REJECTED` | 634-676 |
| Lost completion race | 409 ApprovalNotPending | 724-728 |
| Re-evaluation | `APPROVAL_{PENDING,REJECTED,EXPIRED,CANCELLED,ALREADY_CONSUMED,BINDING_MISMATCH,SIGNATURE_INVALID,PROOF_PURPOSE_INVALID,DOMAIN_MISMATCH,AUTHORITY_UNKNOWN,MALFORMED,INSUFFICIENT_APPROVALS,APPROVERS_NOT_DISTINCT,KEY_RETIRED,KEY_UNKNOWN,KEY_REVOKED}` | artifact.py:75-106 |
| Consume race lost | `APPROVAL_ALREADY_CONSUMED`, `APPROVAL_REPLAY_REJECTED` event | aem.py:466-491; service.py:1031-1050 |
| No keystore at signing | RuntimeError: refuses to record an unsigned approval | 817-821 |

**(e) Mechanism status**

| Mechanism | file:line | Test | STATUS |
|---|---|---|---|
| Binding digest over 9 fields incl. amount | artifact.py:121-199 | test_approval_artifact.py::test_the_digest_covers_every_defining_field | IMPLEMENTED AND VERIFIED |
| Amount tamper after approval → BINDING_MISMATCH naming the field | service.py:907-958; artifact.py:552-565 | test_phase55_security_matrix.py::test_a_tampered_amount_denies_and_the_resource_is_untouched, ::test_a_tampered_amount_names_the_field_that_moved, ::test_amending_over_http_invalidates_an_existing_approval | IMPLEMENTED AND VERIFIED |
| Signed by the approval authority, not the agent | service.py:813-862 | test_approval_artifact.py::test_it_is_not_signed_by_the_agent | IMPLEMENTED AND VERIFIED |
| proofPurpose domain separation | artifact.py:66, 271-281 | ::test_flipping_the_proof_purpose_breaks_the_signature, ::test_a_credential_is_not_an_approval | IMPLEMENTED AND VERIFIED |
| Audience (domain) binding | artifact.py:537-541 | ::test_a_wrong_domain_is_refused | IMPLEMENTED AND VERIFIED |
| Single use (conditional UPDATE) | service.py:997-1051; aem.py:459-491 | ::test_concurrent_consumption_has_exactly_one_winner; test_hitl_security_matrix.py::test_15_a_consumed_approval_cannot_be_replayed | IMPLEMENTED AND VERIFIED |
| Expiry on server clock, not extended | service.py:735, 1019 | test_approval_artifact.py::test_an_approval_expires_on_the_server_clock, ::test_expiry_is_never_silently_extended | IMPLEMENTED AND VERIFIED |
| PDP re-evaluation after approval | aem.py:340; pip.py:340 | test_hitl_security_matrix.py::test_19_a_valid_approval_is_re_evaluated_and_allows; test_a2a_hitl.py::test_the_pdp_was_asked_again_with_the_approval_in_hand | IMPLEMENTED AND VERIFIED |
| Approval cannot be spent by another agent / resource / purpose | binding | test_hitl_security_matrix.py::test_09_…, ::test_11_…, ::test_13_… | IMPLEMENTED AND VERIFIED |
| Maker-checker (Rego + hard stop) | humans.rego:135-150, 208; service.py:546-602 | test_dual_control.py::test_the_officer_who_submitted_it_cannot_sign_it_off; test_phase55_security_matrix.py::test_self_approval_is_denied | IMPLEMENTED AND VERIFIED |
| Maker-checker fails closed when the officer of record is unknown | service.py:564-575 | test_durable_loan_workflow.py::test_an_unreadable_officer_of_record_fails_closed | IMPLEMENTED AND VERIFIED |
| Dual control: DB unique, policy, verifier | hitl.py:241; humans.rego:154, 218; artifact.py:589-607 | test_dual_control.py::test_the_database_refuses_it_even_without_the_service, ::test_a_forged_artifact_naming_one_person_twice_is_refused, ::test_a_lookalike_with_the_same_username_but_another_issuer_is_a_different_person | IMPLEMENTED AND VERIFIED |
| Concurrent dual sign-offs → exactly one completion | service.py:482-487, 715-728 | test_dual_control.py::test_two_distinct_humans_racing_produce_exactly_one_completion | IMPLEMENTED AND VERIFIED |
| One rejection ends dual control | service.py:528-529 | test_dual_control.py::test_a_rejection_after_one_approval_still_ends_it | IMPLEMENTED AND VERIFIED |
| Amount thresholds as configuration (1 / 2 approvers) | loan/amount.rego:93-121; data/loan_amount_policy.json | test_phase55_security_matrix.py::test_scenario_a_…, ::test_scenario_b_…, ::test_scenario_c_… | IMPLEMENTED AND VERIFIED |
| Key rotation: retired key keeps history, cannot sign new | authority.py:350-447; artifact.py:437-469 | test_approval_key_rotation.py::test_an_artifact_signed_before_rotation_still_verifies, ::test_the_retired_key_cannot_issue_a_new_artifact, ::test_two_concurrent_rotations_produce_one_new_key | IMPLEMENTED AND VERIFIED |
| Rotation safe on a keystore collision (compensation) | authority.py:370-391 retires before the collision check | — (JIT has the equivalent test) | PARTIALLY IMPLEMENTED |
| Key revocation | authority.py:450-497 (service only, no route) | test_approval_key_rotation.py::test_revocation_invalidates_the_history_rotation_preserves | IMPLEMENTED AND VERIFIED (service); no API |
| Cancellation on containment | service.py:1094-1119; sessions/authority.py:310 | test_phase12_containment.py::test_an_approved_but_unspent_approval_is_cancelled_and_cannot_be_spent | IMPLEMENTED AND VERIFIED |
| Timer-based expiry sweep | `expire_overdue` service.py:1121, **no caller** (main.py lifespan) | — | PARTIALLY IMPLEMENTED (lazy expiry only) |
| SSE approval updates | no approval-specific stream; APPROVAL_* events reach the console only via the audit-table SSE (`/api/v1/events/stream`, `audit_read`, events.py:67) and the loan-workflow SSE; the Approvals page fetches once (frontend/src/pages/Approvals.tsx:11) | test_execution_events.py (workflow SSE auth only) | PARTIALLY IMPLEMENTED |
| Session binding (`sessionId`) | artifact.py:260-262; column always NULL | — | NOT IMPLEMENTED |
| Approval nonce checked at verification | stored UNIQUE, not verified | — | NOT IMPLEMENTED (by design: the state machine is the replay control) |

---

## 2c. JIT — temporary mandates

**(a) Problem.** Lets an agent reuse one PDP-permitted *eligible* action (only `read` on `credit_records` and `loan_applications`) a bounded number of times within a bounded window. The mandate is signed, revocable and counted, and **every use is still re-decided by the PDP**. Sensitive actions (approve_loan, disburse_funds, override_decision, execute_payment) are excluded by name and are also absent from the allow-list (`policies/data/jit_policy.json`).

**(b) Sequence** (Agent, Guard, AEM, PDP/OPA, JITService, JITAuthority, DB)

| # | Step | file:line |
|---|---|---|
| 1 | Agent POST `/api/v1/jit/request` with a signed control-plane proof; `jit_request` is an agent self-op (`agent_self.rego:66`), so an agent cannot ask on another agent's behalf; humans are denied by name (humans.rego:260) | jit.py:101-132 |
| 2 | AEM: full `pdp.decide` for the probe resource (the first resource_id) | aem.py:1236-1252 |
| 3 | AEM: second OPA evaluation at `jit_decision_url` → `policies/jit/issuance.rego`. Allow only if the decision is ALLOW (an escalated one → `JIT_SCOPE_EXCEEDS_DECISION` 127/139), the action is eligible and not excluded (147/154), TTL ≤ `max_ttl_seconds` 900 (162), uses ≤ `max_uses` 5 (177); malformed → 170/185; config missing → `JIT_POLICY_UNCONFIGURED` (119, default 215). An OPA error or unknown verdict → `AUTHORIZATION_UNAVAILABLE` | aem.py:1255-1281, 1350-1402 |
| 4 | Attach a `max_amount_inr` ceiling (₹10,00,000) when the resource has a server-side amount | aem.py:1303-1308 |
| 5 | `JITService.issue`: structural bounds (TTL > 0, uses ≥ 1, absolute ceilings 3600 s / 100) → sign with the ACTIVE JIT key → insert ACTIVE row → `JIT_ISSUED` | service.py:211-346 |
| 6 | Use: agent calls `enforce(..., jit_grant_id)`. PIP `fact_for` checks: no id offered → absent (mandates are never auto-discovered, 403); lifecycle checked before the signature; `verify_grant` against binding, resource set, live constraints and the key register | pip.py:364-365; service.py:370-486 |
| 7 | OPA `jit/use.rego`: typed denials 98-190, including credentials it rested on now revoked (183-200). `jit_satisfied` (77) contributes no allow (see §5) | |
| 8 | AEM: `record_use` before the tool runs. Idempotent on (grant_id, request_id); conditional `UPDATE … SET uses=uses+1 WHERE ACTIVE AND uses<max_uses AND expires_at>now`; reaching the budget → EXHAUSTED | aem.py:497-530; service.py:488-611 |

**Grant format** (`build_grant` grant.py:233-287): `["VerifiableCredential","JITAccessGrant"]` with `grantId`, `issuer` (JIT authority DID), `issuanceDate`, `notBefore`, `expirationDate`, `credentialSubject{id, agent_did, action, resource_type, resource_ids(sorted), purpose, constraints, bindingHash, maxUses, issuingRequestId, justification{policy, decision_reason, credential_ids, approval…}, sessionId}`, `nonce`, and `domain` `agentic-iam-aem`. Proof purpose `jitGrant`. There is no request_id in the binding: a mandate is a scope (131-140).

**(c) State machine** (service.py:74-81): ACTIVE→ACTIVE (use with budget left; 526-531); ACTIVE→EXHAUSTED (last use, `_exhaust` 625); ACTIVE→EXPIRED (`sweep_expired` 784, manual `/sweep` route only, plus the atomic expiry condition on use); ACTIVE→REVOKED (`revoke` 661 operator, `revoke_for_agent` 721 containment, `revoke_for_approval` 760). EXHAUSTED, EXPIRED and REVOKED are terminal.

**(d) Failures:** issuance (returns 200 with `issued:false` plus a reason, jit.py:115-118) `JIT_{POLICY_UNCONFIGURED, SCOPE_EXCEEDS_DECISION, ACTION_NOT_ELIGIBLE, TTL_EXCEEDS_POLICY_MAXIMUM, USES_EXCEED_POLICY_MAXIMUM, MALFORMED_REQUEST}`, `AUTHORIZATION_UNAVAILABLE`; structural 409 ConflictError (service.py:238-256). Use: `JIT_GRANT_{MISSING,MALFORMED,UNKNOWN,SIGNATURE_INVALID,PROOF_PURPOSE_INVALID,DOMAIN_MISMATCH,EXPIRED,NOT_YET_VALID,REVOKED,EXHAUSTED,BINDING_MISMATCH}`, `JIT_CONSTRAINT_VIOLATED`, `JIT_AUTHORITY_UNKNOWN`, `JIT_KEY_{UNKNOWN,RETIRED,REVOKED}` (grant.py:94-119). A lost race gives `JIT_GRANT_EXHAUSTED` plus a `JIT_REPLAY_BLOCKED` event (aem.py:505-530). Revoking a non-active grant gives 409 `GrantNotActive`.

**(e) Mechanism status**

| Mechanism | file:line | Test | STATUS |
|---|---|---|---|
| Two policy evaluations at issuance; no Python shortcut | aem.py:1252-1281 | test_phase6_security_matrix.py::test_issuance_runs_the_full_pdp_evaluation, ::test_there_is_no_python_issuance_shortcut | IMPLEMENTED AND VERIFIED |
| Escalated or dual-control action cannot be mandated | issuance.rego:127-145 | test_jit_policy.py::test_an_escalated_action_cannot_be_mandated, ::test_a_dual_control_escalation_cannot_be_mandated | IMPLEMENTED AND VERIFIED |
| approve_loan / execute_payment excluded | jit_policy.json; issuance.rego:147 | test_jit_policy.py::test_approve_loan_is_excluded_from_jit_entirely; test_a2a_jit.py::test_it_is_excluded_by_name_as_well_as_by_omission | IMPLEMENTED AND VERIFIED |
| TTL / uses policy caps; config missing denies | issuance.rego:119, 162, 177 | test_jit_policy.py::test_an_excessive_ttl_is_refused, ::test_removing_the_configuration_denies_every_issuance | IMPLEMENTED AND VERIFIED |
| Signed grant, tamper-evident, proof-purpose separated | grant.py:233-311, 373-600 | test_jit_grant_artifact.py::test_max_uses_is_signed, ::test_an_approval_artifact_is_not_a_mandate | IMPLEMENTED AND VERIFIED |
| Re-decision on every use (credential revoked, agent suspended) | pip.py:364; use.rego:66-71, 183-200 | test_phase6_security_matrix.py::test_a_revoked_credential_stops_a_valid_mandate, ::test_a_suspended_agent_stops_a_valid_mandate | IMPLEMENTED AND VERIFIED |
| Amount ceiling re-read on the server every use; fails closed | grant.py:602-634 | test_phase6_security_matrix.py::test_the_ceiling_follows_the_record_when_the_amount_moves, ::test_an_unreadable_amount_fails_closed | IMPLEMENTED AND VERIFIED |
| Atomic budget; idempotent retry | service.py:514-583 | test_jit_lifecycle.py::test_the_last_use_has_exactly_one_winner, ::test_a_retried_request_does_not_burn_a_second_use, ::test_a_use_racing_a_revocation_does_not_both_succeed | IMPLEMENTED AND VERIFIED |
| Terminal states terminal | service.py:74-81, 831 | test_jit_lifecycle.py::test_nothing_can_return_to_active | IMPLEMENTED AND VERIFIED |
| Revocation (operator, agent containment, derived from an approval) | service.py:661-782 | test_jit_lifecycle.py::test_revoking_every_mandate_for_an_agent, ::test_revoking_mandates_derived_from_an_approval | IMPLEMENTED AND VERIFIED |
| Key rotation, compensating on failure | jit/authority.py:338-477 | test_jit_key_rotation.py::test_a_failed_rotation_leaves_the_old_key_ACTIVE, ::test_neither_authority_can_sign_for_the_other | IMPLEMENTED AND VERIFIED |
| Mandate cannot satisfy a human-approval requirement | sensitive/human_approval rego | test_phase6_security_matrix.py::test_a_mandate_cannot_satisfy_a_human_approval_requirement | IMPLEMENTED AND VERIFIED |
| Background expiry sweep | `sweep_expired` callable only via POST /api/v1/jit/sweep | test_jit_lifecycle.py::test_the_sweep_is_housekeeping_not_enforcement | PARTIALLY IMPLEMENTED (atomic expiry on use is the control) |
| Mandatory mandate (restriction mode) | design supports it, not shipped (PHASE_6 §17.1) | — | NOT IMPLEMENTED |
| Approval-backed issuance (`require_approval_for_issuance`) | issuance.rego:82, 110-117; config `enabled:false` | — | IMPLEMENTED, NOT FULLY VERIFIED |

---

## 2d. A2A — signed agent-to-agent transactions

**(a) Problem.** Agent A instructs agent B to carry out `execute_payment` on a `payment_instructions` record (the only eligible pair, `policies/data/a2a_policy.json`). The instruction must be authentic, bound to receiver B, non-replayable and executed exactly once. Its signed amount must agree with the server's figure at four points, and it must still pass the full PDP, including PAYMENT_OFFICER HITL bands: ≤ ₹1,00,000 autonomous, ≤ ₹10,00,000 one officer, above that two.

**(b) Sequence** (Sender agent, Receiver agent runtime, IAM API/Guard, AEM.enforce_a2a, A2AService, DB, PIP/OPA, ApprovalService, tool)

| # | Step | file:line |
|---|---|---|
| 1 | Sender builds and signs the envelope (`a2aTransaction` purpose) with its Phase-1 Ed25519 key | client.py:27; envelope.py:272-357, 433 |
| 2 | Sender → Receiver runtime `POST /a2a/inbound`; the receiver relays the envelope unchanged with a control-plane proof signed by its own key | app/agents/service.py:805-855 |
| 3 | Guard `a2a_submit`, target = `envelope.receiverDid`; `agent_self.rego` requires target == principal (receiver binding at the transport); admins and humans are denied | a2a.py:66-113; agent_self.rego:60-86; humans.rego:271 |
| 4 | AEM step 1 VERIFY: `resolve_sender` from `did_documents` (not ANS). Agent must be ACTIVE; key register uses a not_before tolerance of 120 s and retired_at. `verify_envelope` checks shape, amount (whole non-negative INR integer), protocol `agentic-iam-a2a` v1.0, proofPurpose, **receiverDid == submitter**, sender document, signing-key window, signature, domain `agentic-iam-a2a`, issuance ≤ now+60 s, TTL ≤ 300 s, freshness 300 s, payload sha256, bindingHash. A failure is written ONLY to `a2a_transaction_attempts` | aem.py:661-680; service.py:408-503; envelope.py:529-822 |
| 5 | Step 2 REGISTER: savepoint INSERT; UNIQUE(sender, txid) decides first presentation vs idempotent replay vs `TRANSACTION_ID_REUSE` (different binding) vs resume from PENDING_APPROVAL; nonce reuse under a fresh id → `REPLAY_BLOCKED` | aem.py:682-729; service.py:505-643 |
| 6 | Step 3 RECONCILIATION #1: signed vs server amount (`reconcile_amount`); `A2AFact.valid = report.valid AND amount_reconciled` | aem.py:731-769; service.py:645-685, 251-288 |
| 7 | Step 4 PDP with the A2A fact. RECONCILIATION #2 in Rego: `A2A_AMOUNT_MISMATCH` if not reconciled (transaction.rego:326); bands read ONLY `pip.resource.attributes.amount_inr` (146-175) | aem.py:771-804 |
| 8 | Step 5 ESCALATION: `_open_approval_a2a` reuses the Phase 5/5.5 ApprovalService verbatim (PAYMENT_OFFICER, maker-checker, two-person rule; humans.rego:101, 116-123); status → PENDING_APPROVAL. A retry of the same envelope resumes | aem.py:806-836, 1135-1174 |
| 9 | Step 6 ALLOW → `mark_decided(authorized_amount)`; RECONCILIATION #3: authorized vs signed (FAILED on mismatch) | aem.py:868-903 |
| 10 | `_spend_prerequisites`: consume the approval and spend the JIT budget before execution | aem.py:909-924, 1105-1133 |
| 11 | `claim_execution`: `UPDATE … WHERE status=AUTHORIZED AND expires_at>now` → EXECUTING (second exactly-once layer) | aem.py:926-948; service.py:770-803 |
| 12 | Tool derived from the SIGNED (action, resource_type), never named by the caller; `expected_amount_inr` carried down; RECONCILIATION #4 inside the handler (`AmountReconciliationError`) | aem.py:950-1033; enforcement/resources.py:42, 553 |
| 13 | `mark_executed`; the receiver signs an `a2aResponse` and returns it to the sender | aem.py:1035; agents/service.py:857-873; envelope.py:360, 825 |

**(c) State machine** (service.py:97-139): RECEIVED→{VERIFIED, REJECTED, EXPIRED}; VERIFIED→{AUTHORIZED, PENDING_APPROVAL, DENIED, EXPIRED}; PENDING_APPROVAL→{AUTHORIZED, PENDING_APPROVAL, DENIED, EXPIRED}; AUTHORIZED→{EXECUTING, DENIED, EXPIRED, FAILED (reconciliation #3)}; EXECUTING→{EXECUTED, FAILED}; EXECUTED, DENIED, REJECTED, FAILED and EXPIRED are terminal. The sweep is the manual POST `/api/v1/a2a/sweep` (service.py:1031).

**(d) Failure codes** (envelope.py:108-159): `A2A_ENVELOPE_{MISSING,MALFORMED}`, `A2A_PROTOCOL_UNSUPPORTED`, `A2A_PROOF_PURPOSE_INVALID`, `A2A_RECEIVER_MISMATCH`, `A2A_DOMAIN_MISMATCH`, `A2A_SENDER_{UNKNOWN,NOT_ELIGIBLE,NOT_RESOLVABLE}`, `A2A_KEY_{UNKNOWN,RETIRED,REVOKED}`, `A2A_SIGNATURE_INVALID`, `A2A_TRANSACTION_{STALE,EXPIRED,NOT_YET_VALID}`, `A2A_TTL_EXCEEDS_MAXIMUM`, `A2A_REPLAY_BLOCKED`, `A2A_TRANSACTION_ID_REUSE`, `A2A_AMOUNT_{MISMATCH,UNAVAILABLE}`, `A2A_NO_ENFORCEMENT_PATH`, `A2A_EXECUTION_FAILED`. Policy: `A2A_POLICY_UNCONFIGURED`, `A2A_ACTION_NOT_ELIGIBLE` (transaction.rego:300-306), `A2A_PAYMENT_REQUIRES_HUMAN` (264), `DUAL_APPROVAL_REQUIRED` (~286). There are no advisory locks: exactly-once rests on the unique INSERT plus the conditional UPDATE.

**(e) Mechanism status**

| Mechanism | file:line | Test | STATUS |
|---|---|---|---|
| Canonical signature over every bound field; tamper refused | envelope.py:272-357, 410, 752 | test_a2a_envelope.py::test_the_most_thorough_attacker_rebuilds_the_binding_hash_too; test_phase7_security_matrix.py::test_2_…, ::test_3_… | IMPLEMENTED AND VERIFIED |
| Receiver binding (signed field + guard target + verify) | envelope.py:676-683; a2a.py:66; aem.py:662 | test_a2a_envelope.py::test_an_envelope_for_b_is_refused_when_c_presents_it; test_a2a_api.py::test_the_SENDER_cannot_submit_its_own_envelope | IMPLEMENTED AND VERIFIED |
| Replay / idempotency (UNIQUE sender+txid) | a2a.py model:119; service.py:552-623 | test_a2a_replay.py::test_the_same_envelope_twice_executes_once, ::test_the_same_id_with_a_different_amount_is_refused | IMPLEMENTED AND VERIFIED |
| Nonce partial unique index (verified rows only) | model a2a.py:124-125 | test_a2a_replay.py::test_a_reused_nonce_under_a_fresh_id_is_refused, ::test_rejected_submissions_do_not_consume_a_nonce | IMPLEMENTED AND VERIFIED |
| Forged submission cannot burn a txid | aem.py:665 (verify before register) | test_a2a_replay.py::test_a_forged_submission_writes_no_transaction_row | IMPLEMENTED AND VERIFIED |
| Exactly-once execution claim | service.py:770-803 | test_a2a_concurrency.py::test_twenty_concurrent_submissions_execute_exactly_once, ::test_the_claim_can_only_be_won_once | IMPLEMENTED AND VERIFIED |
| Four-way amount reconciliation | service.py:645; transaction.rego:326; aem.py:883; resources.py:553 | test_a2a_financial.py::test_all_four_representations_are_recorded_and_equal, ::test_POLICY_denies_it_not_just_the_service, ::test_the_pdp_allowed_it_and_the_reconciliation_still_refused, ::test_a_record_that_moves_after_the_decision_fails_the_transaction | IMPLEMENTED AND VERIFIED |
| Bands from config; no rule reads the signed amount | transaction.rego:146-175 | test_a2a_financial.py::test_no_rule_reads_the_signed_amount_for_the_bands | IMPLEMENTED AND VERIFIED |
| PAYMENT_OFFICER HITL (1 or 2, maker-checker, role separation from LOAN_OFFICER) | humans.rego:101, 116-123; aem.py:1135 | test_a2a_hitl.py::test_ONE_officer_CANNOT_approve_an_above_threshold_payment, ::test_a_LOAN_OFFICER_may_not_approve_a_payment, ::test_the_officer_who_raised_it_may_not_sign_it_off | IMPLEMENTED AND VERIFIED |
| Signature ≠ authorization (PDP always asked) | aem.py:797 | test_a2a_authorization.py::test_a_valid_signature_alone_does_not_allow, ::test_a_sender_cannot_borrow_the_receivers_authority | IMPLEMENTED AND VERIFIED |
| Sender key window (retired / revoked / unknown) | service.py:432-447; envelope.py:700-741 | test_a2a_key_rotation.py::test_a_rotated_key_cannot_sign_anything_new, ::test_a_revoked_key_verifies_nothing_including_its_own_past | IMPLEMENTED AND VERIFIED (verification side) |
| Agent key-rotation OPERATION | nothing in app sets `rotated_at` / `ROTATED` | tests manipulate DB rows directly | PARTIALLY IMPLEMENTED |
| Signed response (`a2aResponse`) | client.py:85; agents/service.py:857 | test_a2a_envelope.py::test_a_genuine_response_verifies, ::test_a_fabricated_outcome_is_refused | IMPLEMENTED AND VERIFIED |
| Response persisted in ledger | `response_envelope` column, never written | — | NOT IMPLEMENTED |
| Payment instructions as durable data | in-process dict of synthetic fixtures (resources.py:408) | test_a2a_api.py::test_the_instructions_are_labelled_synthetic | PARTIALLY IMPLEMENTED |
| A2A `read`; multi-currency | excluded by config / INR only | — | NOT IMPLEMENTED (deliberate) |

---

## 2e. MCP — Model Context Protocol gateway

**(a) Problem.** Exposes the protected tools to agents over MCP Streamable HTTP (revision **2025-06-18** only, config.py:247-252) as an OAuth 2.1 resource server. Every `tools/call` goes through the *same* `AEM.enforce()` → PDP → OPA path as the direct API, plus a channel policy (`policies/mcp/invocation.rego`). Eligible actions are `read` and `approve_loan` (opens an approval at most); `execute_payment` is deliberately excluded (`policies/data/mcp_policy.json`).

**Method subset** (`IMPLEMENTED_METHODS`, protocol.py:84-90): `initialize`, `notifications/initialized`, `ping`, `tools/list`, `tools/call`. Server capabilities declared: `tools.listChanged:false` only (protocol.py:205-208).

**(b) Sequence** (Agent, Keycloak, /mcp route, MCPTokenValidator, MCPSessionService, MCPServer, MCPInvocationService, AEM, PDP/OPA, tool)

| # | Step | file:line |
|---|---|---|
| 0 | Agent → Keycloak: `client_credentials` + `private_key_jwt` (EdDSA assertion signed with the agent's Phase-1 key); token `azp`=DID, `aud`=`agentic-iam-mcp` (via the `mcp-invoke` scope), `sub`=service-account UUID | provision_mcp_clients.py:161-190 |
| 1 | POST /mcp: **Origin first**. Absent → allowed (non-browser); present and not in `mcp_allowed_origins` (default empty) → 403 + `MCP_ORIGIN_REJECTED` audit | routes/mcp.py:97-113, 223-243 |
| 2 | Accept must list `application/json` and `text/event-stream` → else 400; Content-Type JSON → else 415 | routes/mcp.py:245-262 |
| 3 | Bearer from the header only. `validate`: alg allowlist RS256; JWKS; iss; **aud == `agentic-iam-mcp`** (distinct from the console's `agentic-iam-api`); require exp, iat, iss, aud; identity = `azp`, which must start with `did:`. Failure → 401 + `WWW-Authenticate … resource_metadata=` | auth.py:207-328, 349-370; routes/mcp.py:116-131, 266-302 |
| 4 | `MCP-Protocol-Version` header: an unsupported value, or absence on a non-initialize call → 400 | routes/mcp.py:304-319 |
| 5 | Parse JSON-RPC 2.0: batches refused; null, boolean or float id refused | jsonrpc.py:92-158; routes/mcp.py:321-337 |
| 6a | `initialize`: a session id must NOT be present (400). Version negotiated down; session created and bound to the DID (max 16 per agent, pruned); `Mcp-Session-Id` header (32-byte urlsafe) | protocol.py:162-234; session.py:100-164, 301; routes/mcp.py:345-380 |
| 6b | Other calls: `resolve` the session for THIS agent. Missing → 400; unknown, or another agent's (`NOT_OWNED`, indistinguishable) → 404; terminated, expired (idle 900 s) or revoked → 404; protocol mismatch | session.py:166-254; routes/mcp.py:382-411 |
| 7 | `dispatch`: a second initialize is refused; `ping` is allowed before `initialized`; everything else requires the `initialized` notification; tools/call must have an id; unknown notifications are dropped; unknown method → -32601 | protocol.py:567-631 |
| 8 | `tools/call`: unknown tool → -32602; purpose from `params._meta["agentic-iam.precisionit.co.in/purpose"]`, missing or malformed → -32602; strict JSON-schema arguments (no undeclared fields) | protocol.py:275-326; purpose.py:87; arguments.py:72 |
| 9 | Ledger `register`: UNIQUE(session_id, request_id). The same arguments replay the recorded result without re-deciding; different arguments → `MCP_REQUEST_ID_REUSE` | protocol.py:328-353; service.py:197-285 |
| 10 | Build `MCPFact` (authenticated, session_bound, arguments_validated) → **`aem.enforce(subject_did=azp, …, mcp=fact)`**, which is the same boundary as the direct API. `invocation.rego` adds channel denials | protocol.py:355-411; aem.py:340 |
| 11 | Outcome → `CallToolResult`: escalation, denial and failure are `isError:true` results, not JSON-RPC errors; success carries `structuredContent`; a final arguments-executed vs arguments-authorized check (`MCP_ARGUMENTS_MISMATCH`) | protocol.py:413-546, 105-120 |
| 12 | HTTP: request → 200 JSON; notification → 202; internal fault → 500 with no detail | routes/mcp.py:413-459 |
| — | DELETE /mcp terminates the session (Origin checked); GET /mcp → 405 `Allow: POST, DELETE` | routes/mcp.py:145-210 |

**(c) States.** Session (models/mcp.py:71-75): ACTIVE (with `initialized` false→true) → TERMINATED (DELETE) / EXPIRED (idle) / REVOKED (agent containment, session.py:273; sessions/authority.py:302-305). Invocation (mcp.py:88-94): RECEIVED → PENDING_APPROVAL → EXECUTED / DENIED / REJECTED / FAILED. Unlike the other three modules, there is **no explicit transition table** for invocations.

**(d) Failure codes.** Auth `MCP_TOKEN_{MISSING,MALFORMED,SIGNATURE_INVALID,EXPIRED,ISSUER_MISMATCH,AUDIENCE_MISMATCH,ALGORITHM_NOT_ALLOWED,SUBJECT_MISSING,SUBJECT_NOT_A_DID}`, `MCP_IDENTITY_PROVIDER_UNAVAILABLE` (auth.py:75-85). Session `MCP_SESSION_{MISSING,UNKNOWN,TERMINATED,EXPIRED,REVOKED,NOT_OWNED,NOT_INITIALIZED,PROTOCOL_MISMATCH,LIMIT_EXCEEDED}` (session.py:71-83). Invocation `MCP_{TOOL_UNKNOWN,ARGUMENTS_MALFORMED,ARGUMENTS_UNKNOWN_FIELD,ARGUMENTS_MISSING_REQUIRED,ARGUMENTS_MISMATCH,REPLAY_BLOCKED,REQUEST_ID_REUSE,NO_ENFORCEMENT_PATH,EXECUTION_FAILED,POLICY_UNCONFIGURED,ACTION_NOT_ELIGIBLE,SESSION_NOT_BOUND}` (service.py:54-77). Policy also returns `PURPOSE_NOT_ALLOWED` and `RESOURCE_NOT_ALLOWED` (invocation.rego:155, 165). JSON-RPC codes: -32700, -32600, -32601, -32602, -32603.

**(e) Mechanism status**

| Mechanism | file:line | Test | STATUS |
|---|---|---|---|
| Audience binding (no console token reuse) | auth.py:230-239; config.py:238 | test_mcp_security.py::test_a_token_for_another_audience_is_401 | IMPLEMENTED AND VERIFIED |
| Identity on `azp`, not `sub` | auth.py:285-297 | test_mcp_security.py::test_identity_binds_on_azp_and_not_on_sub | IMPLEMENTED AND VERIFIED |
| alg / iss / exp / unsigned / no-azp / query-string token | auth.py:219-297 | test_mcp_security.py::test_an_unsigned_token_is_401, ::test_a_token_in_the_query_string_is_not_accepted | IMPLEMENTED AND VERIFIED (JWKS seam stubbed) |
| Real Keycloak private_key_jwt EdDSA client flow | provision_mcp_clients.py | only `scripts/phase8_gate.py` (live gate, not run here) | IMPLEMENTED, NOT FULLY VERIFIED |
| RFC 9728 PRM + WWW-Authenticate | auth.py:331-370; routes/mcp.py:134 | test_mcp_conformance.py::test_the_well_known_document_is_served, ::test_a_401_carries_www_authenticate_with_resource_metadata | IMPLEMENTED AND VERIFIED |
| Origin validation before auth (DNS rebinding) | routes/mcp.py:97-113, 227 | test_mcp_conformance.py::test_a_browser_origin_is_rejected_by_default, ::test_origin_is_checked_before_authentication, ::test_a_request_with_no_origin_is_allowed | IMPLEMENTED AND VERIFIED |
| Session bound to agent; borrowed = unknown | session.py:207-217 | test_mcp_security.py::test_another_agents_session_cannot_be_used, ::test_a_borrowed_session_is_indistinguishable_from_an_unknown_one | IMPLEMENTED AND VERIFIED |
| Session revoke on containment, idle expiry | session.py:273, 228-240 | test_mcp_security.py::test_revoking_an_agent_closes_its_sessions, ::test_an_idle_session_expires | IMPLEMENTED AND VERIFIED |
| tools/call → same AEM/PDP; credential-driven; dual control survives | protocol.py:386 | test_mcp_authorization.py::test_revoking_the_credential_stops_the_next_call, ::test_dual_control_survives_the_mcp_channel, ::test_a_payment_cannot_be_instructed_over_mcp | IMPLEMENTED AND VERIFIED |
| Exactly-once per (session, request id) | service.py:197-285 | test_mcp_security.py::test_the_same_call_twice_executes_once; test_mcp_concurrency.py::test_twenty_concurrent_identical_calls_record_one_invocation | IMPLEMENTED AND VERIFIED |
| Lifecycle / transport conformance subset | protocol.py, routes/mcp.py | test_mcp_conformance.py (40 tests) | IMPLEMENTED AND VERIFIED (spec-quoting tests; no third-party client interop) |
| Scope enforcement (`mcp:invoke`) | parsed (auth.py:299-302), never checked | — | NOT IMPLEMENTED |
| RFC 8707 resource indicator validation | none; aud is a logical name, not `mcp_resource_uri` | — | NOT IMPLEMENTED |
| resources/*, prompts/*, completion/*, logging/*, SSE stream / resumability, pagination, list_changed, `outputSchema`, progress, cancellation (dropped), sampling, elicitation, roots, stdio, DCR (RFC 7591), older revisions | not in `IMPLEMENTED_METHODS` | test_mcp_conformance.py::test_an_unknown_method_is_method_not_found, ::test_get_returns_405_when_no_sse_stream_is_offered | NOT IMPLEMENTED (declared intentionally unsupported) |
| Rate limiting; argument redaction | — (PHASE_8 §11.3, §11.7) | — | NOT IMPLEMENTED |
| HTTPS / TLS | plaintext localhost | — | BLOCKED EXTERNAL |
| Agent OAuth client lifecycle tied to agent registration | separate script (PHASE_8 §11.5) | — | PARTIALLY IMPLEMENTED |

---

## 3. Human role catalogue (Keycloak realm roles)

| Role | Realm description | Demo user(s) | What it may approve (`policies/control_plane/humans.rego`) | Other authority / limits |
|---|---|---|---|---|
| LOAN_OFFICER | "Approves high-value loan decisions. Has NO authority over IAM." | `loan.officer`, `loan.officer.2` | `approval_decide`/`approval_cancel` for `approve_loan`, `disburse_funds`, `override_decision` (95, 103-110), except loans it submitted (maker-checker) or approvals it has already signed | `loan_workflow_submit` (57-61; becomes officer of record); reads `approval_read`, `loan_read`; watches only its own workflow execution. Cannot approve payments (197-202) |
| PAYMENT_OFFICER | "Approves agent-to-agent payment instructions (Phase 7). Deliberately NOT LOAN_OFFICER … cannot approve a loan." | `payment.officer`, `payment.officer.2` | `execute_payment` approvals (101, 116-123), same separations | reads `approval_read`, `grant_read`; no loan read |
| IAM_ADMIN | "Manages agent identities, credentials and policy. Does NOT approve loans." | `iam.admin` | nothing (falls to HUMAN_MAY_NOT_APPROVE_THIS) | `iam_admin_operations` (67-90); reads identity, credential, audit, approval, grant, policy; cannot rotate signing keys, `jit_request`, `a2a_*`, or `loan_amend` (237-280) |
| AUDITOR | "Reads the audit trail. Approves nothing and changes nothing." | `auditor` | nothing | reads everything incl. `loan_read` and `loan_execution_read` (329-334); `approval_view` |
| KYC_OFFICER | "Verifies customer identity (Phase 13a) … The CHECKER … cannot onboard. No IAM, loan or payment authority." | `kyc.officer`, `kyc.officer.2` | no HITL approvals; KYC verify/reject and sanctions dispositions as checker (`control_plane/kyc.rego:44-60`) | not in `approval_view` and not in `human_read_access` |
| (none) | — | `no.roles` | nothing; authenticated but permitted nothing | test_phase55_security_matrix.py::test_a_no_role_human_is_authenticated_and_permitted_nothing |

Machine-only operations, which every human role is refused (humans.rego:237-280): `approval_key_rotate`, `jit_key_rotate`, `jit_request`, `a2a_submit`, `a2a_administer`, `loan_amend`, `policy_*`, `ans_*`, `pdp_query`, `aem_enforce`. Agents are refused `approval_decide/view/cancel` (286-289).

---

## 4. Threats mitigated

| Threat | Control | file:line | Test |
|---|---|---|---|
| Approval replay / double use | Conditional UPDATE APPROVED→CONSUMED incl. expiry; consumed before the tool runs | hitl/service.py:1011-1021; aem.py:459-491 | test_approval_artifact.py::test_concurrent_consumption_has_exactly_one_winner; test_phase55_security_matrix.py::test_a_replayed_approval_is_denied |
| Approval reused for another request / agent / resource / purpose | Binding digest; lookup by digest; signed fields | artifact.py:121-199, 552-565 | test_hitl_security_matrix.py::test_10_…, ::test_09_…, ::test_11_…, ::test_13_… |
| Approval for a different amount | `amount_inr`, `currency`, `submitted_by` read on the server into the binding on both sides; same-operation fallback reports BINDING_MISMATCH | artifact.py:179-199; service.py:907-929 | test_phase55_security_matrix.py::test_a_tampered_amount_denies_and_the_resource_is_untouched; test_a2a_hitl.py::test_amending_the_amount_invalidates_the_approval |
| Self-approval (maker = checker) | Rego `self_approval` (defaults ON when config is absent) + service hard stop + fail closed | humans.rego:135-150, 208; service.py:546-602 | test_dual_control.py::test_the_officer_who_submitted_it_cannot_sign_it_off; test_durable_loan_workflow.py::test_an_unreadable_officer_of_record_fails_closed |
| Agent approves its own action | `AGENT_MAY_NOT_APPROVE`; route `is_human`; artifact signed by a separate authority key | humans.rego:286; hitl.py:366; authority.py | test_hitl_security_matrix.py::test_an_agent_cannot_decide_its_own_approval, ::test_a_machine_administrator_cannot_approve_for_a_human |
| One person satisfies dual control | UNIQUE(approval_id, issuer, subject); Rego `already_signed`; verifier distinctness | models/hitl.py:241; humans.rego:154; artifact.py:589 | test_dual_control.py::test_the_second_sign_off_by_the_same_human_is_refused, ::test_a_forged_artifact_naming_one_person_twice_is_refused |
| Token reuse across audiences | Console aud `agentic-iam-api` vs MCP aud `agentic-iam-mcp`; the `mcp-invoke` scope is absent from the console client; artifact domains `loan-service` / `agentic-iam-aem` / `agentic-iam-a2a`; 4 distinct proofPurposes | oidc.py:199; auth.py:233; config.py:159, 172, 189, 205, 238 | test_oidc_human_identity.py::test_a_token_for_the_wrong_audience_is_refused; test_mcp_security.py::test_a_token_for_another_audience_is_401; test_jit_grant_artifact.py::test_an_approval_artifact_is_not_a_mandate; test_a2a_envelope.py::test_a_jit_grant_presented_as_a_transaction_is_refused |
| JWT alg confusion | alg allowlist RS256 (OIDC and MCP) | oidc.py:186; auth.py:225 | test_oidc_human_identity.py::test_hs256_key_confusion_is_refused; test_mcp_security.py::test_an_unsigned_token_is_401 |
| Envelope replay (same receiver) | UNIQUE(sender, txid); idempotent answer; freshness 300 s / TTL ≤ 300 s | models/a2a.py:119; service.py:552-623; envelope.py:780-798 | test_a2a_replay.py::test_the_same_envelope_twice_executes_once; test_phase7_security_matrix.py::test_9_a_stale_transaction_is_refused |
| Envelope replay to a different receiver / by the sender | receiverDid signed + must equal the authenticated submitter + guard target | envelope.py:676-683; a2a.py:66; agent_self.rego | test_a2a_api.py::test_ANOTHER_AGENT_CANNOT_replay_the_same_envelope; test_phase7_security_matrix.py::test_29_the_same_envelope_toward_another_receiver_is_refused |
| Nonce reuse under a fresh txid | partial unique (sender, nonce) WHERE signature_verified | models/a2a.py:124-125 | test_a2a_replay.py::test_a_reused_nonce_under_a_fresh_id_is_refused |
| Double spend (A2A) | unique INSERT + `claim_execution` conditional UPDATE + approval consume + handler reconciliation | service.py:770-803; aem.py:909-948 | test_a2a_concurrency.py::test_twenty_concurrent_submissions_execute_exactly_once; test_a2a_financial.py::test_a_duplicate_does_not_move_money_twice |
| Double spend (JIT budget) | conditional `uses<max_uses` UPDATE; UNIQUE(grant_id, request_id); CHECK uses ≤ max_uses | jit/service.py:514-583; models/jit.py:89, 228 | test_jit_lifecycle.py::test_concurrent_uses_never_exceed_the_budget, ::test_the_database_refuses_an_overspent_budget |
| Double execution over MCP | UNIQUE(session_id, request_id); replay without re-deciding | mcp/service.py:197-285; models/mcp.py:268 | test_mcp_concurrency.py::test_twenty_concurrent_identical_calls_record_one_invocation |
| Amount escalation in a signed instruction | 4-point reconciliation; bands read only the server amount | §2d steps 6, 7, 9, 12 | test_phase7_security_matrix.py::test_28_amount_escalation_in_the_envelope_is_refused, ::test_28_amount_escalation_by_amending_the_record_is_refused |
| DNS rebinding | Origin allowlist (default empty) checked before authentication; 403 | routes/mcp.py:97-113, 223-243 | test_mcp_conformance.py::test_a_browser_origin_is_rejected_by_default, ::test_origin_is_checked_before_authentication |
| MCP session hijack | session resolved for the token's azp; foreign = 404 unknown | session.py:207-217 | test_mcp_security.py::test_another_agents_session_cannot_be_used |
| Rotated or retired key used for new artifacts | key register with not_before / retired_at; ACTIVE-only signing | artifact.py:437-469; grant.py:455-481; envelope.py:700-731 | test_approval_key_rotation.py::test_the_retired_key_cannot_issue_a_new_artifact; test_jit_key_rotation.py::test_a_retired_key_cannot_issue_anything_new; test_a2a_key_rotation.py::test_a_rotated_key_cannot_sign_anything_new |
| Compromised agent keeps using approvals / mandates / sessions | containment cancels approvals, revokes JIT and MCP sessions | sessions/authority.py:296-311 | test_phase12_containment.py::test_an_approved_but_unspent_approval_is_cancelled_and_cannot_be_spent |

---

## 5. Discrepancies, partial coverage, stated limitations

### 5.1 Docs vs code

1. **`docs/HITL_READINESS.md:3` is headed "STATUS: FUTURE DESIGN — NOT IMPLEMENTED."** It says there is no Keycloak, OIDC client or approval artifact, and that single-use nonce storage does not exist (:253-256). Phase 5 implemented all of this. The document is stale.
2. **The `docs/HITL_SECURITY_MODEL.md` limitations section is stale.** It says "No JIT… none of it is built", "No Session Authority or SSS", and "No A2A, MCP security, anomaly detection, trust engine or kill switch". Phases 6-12 implement these.
3. **`HITL_SECURITY_MODEL.md:246`** reads "nonce | signed, UNIQUE in the database | replay refused". `verify_artifact` never checks the nonce. Replay is refused by the status machine and the conditional UPDATE (service.py:1011-1021). `uq_approval_nonce` only prevents duplicate server-generated nonces.
4. **The `api/routes/hitl.py:290` docstring** says the queue is "Readable without a token". Since Phase 10 the guard (`approval_read`) plus the role table (humans.rego:329-334) require a role.
5. **`hitl/service.py:1121` `expire_overdue`** says "Run on a timer". Nothing calls it: `main.py` lifespan starts only the policy reconciler, audit integrity, anomaly and delegation-expiry tasks. Expiry works lazily and atomically. The JIT and A2A sweeps likewise exist only as manual POST routes.
6. **`humans/oidc.py:242-244`** claims "a role removed in Keycloak stops applying at once". That holds only for newly issued tokens. An issued access token keeps its `realm_access.roles` until `exp` (up to 900 s), and there is no introspection or revocation check.
7. **`policies/jit/use.rego:84-86`** says `jit_satisfied` "is consumed by loan/credit.rego and by security/sensitive.rego". No rule references it apart from the `false` seed in `decision.rego:82`. In practice a mandate never contributes to an ALLOW; it only adds denials, budget counting and the amount ceiling. PHASE_6 §0 says the mandate "carries forward the fact that the PDP permitted this action once", but the decision does not use that fact.
8. **`a2a_transactions.response_envelope`** (models/a2a.py:213) is never written. `GET /a2a/transactions/{id}` returns it (a2a.py:230), so it is always null. PHASE_7 shows a "SIGNED response" step: the signed response exists only in the receiver runtime's HTTP reply (agents/service.py:857), and `verify_response` is exercised only in tests.
9. **MCP audience vs resource.** The `config.py:226-231` comment says `mcp_resource_uri` is "the value an access token must carry as its audience". The validator actually requires `aud == mcp_audience = "agentic-iam-mcp"` (auth.py:233). The RFC 8707 `resource` parameter is neither sent nor validated anywhere; the audience comes from Keycloak's client-scope mapper.
10. **MCP scope naming.** The PRM advertises `scopes_supported: ["mcp:invoke"]` (config.py:738), but the Keycloak client scope is named `mcp-invoke` (realm JSON; provision script :51). The scope claim is parsed and never enforced. The test tokens carry `mcp:invoke`.
11. **The `ApprovalAuthority.rotate` ordering flaw is still present** (hitl/authority.py:370-391). It retires the ACTIVE key before checking for a keystore collision. PHASE_6 §17.3 and PHASE_7 §13.3 acknowledge this; the JIT authority fixed it. Whether the request rollback restores the key depends on session handling; no test covers it.
12. **The PHASE_7 §13.1 statement "No agent key-rotation operation" is accurate.** No app code sets `rotated_at` or `KeyStatus.ROTATED`, so the A2A key-window checks are verified only against rows edited by tests.
13. **Payment instructions are in-process synthetic fixtures** (`_PAYMENT_INSTRUCTIONS` dict, enforcement/resources.py:408). "Money moved" means a dict mutation that is lost on restart. This is at odds with the Phase 13 no-simulated-banking-data direction (13b pending).

### 5.2 MCP coverage, precisely

- **Implemented:** `initialize` (version negotiation, sessions), `notifications/initialized`, `ping`, `tools/list` (single page, unfiltered, `annotations.readOnlyHint`, `_meta` protected/action/resource/capability), `tools/call` (`content` + `isError` + `structuredContent`). Streamable HTTP over POST with a JSON response, 202 for notifications, DELETE for session end, GET → 405. Also RFC 9728 PRM, WWW-Authenticate, Origin checks and the `MCP-Protocol-Version` header.
- **Not implemented:** `resources/*` (list, read, templates, subscribe), `prompts/*`, `completion/complete`, `logging/setLevel` and log notifications; `notifications/progress`; `notifications/cancelled` (silently dropped as an unknown notification, no cancellation of in-flight calls); `notifications/tools/list_changed` (declared false); tool `outputSchema`; pagination (a cursor is refused); SSE responses, the GET stream and `Last-Event-ID` resumability; server→client requests (sampling, elicitation, roots); JSON-RPC batching (also removed from the spec in this revision); stdio transport; protocol revisions other than 2025-06-18 (2025-03-26 and 2024-11-05 HTTP+SSE are refused); Dynamic Client Registration; RFC 8707 resource-parameter validation; OAuth scope enforcement; rate limiting; argument redaction (arguments are stored verbatim); TLS. Interoperability with third-party MCP clients was never tested (PHASE_8 §D, §11.1).
- **Extension:** the purpose travels in `params._meta["agentic-iam.precisionit.co.in/purpose"]` (config.py:270).

### 5.3 Other limitations visible in code or config

- **Maker-checker compares usernames, not identities.** `submitted_by == principal.username` (humans.rego:138; service.py:576). Dual-control distinctness uses (issuer, subject), which is stronger.
- **Weak realm hardening.** The realm has `sslRequired: none`, ROPC enabled on the public console client, and no brute-force protection, MFA or password policy. Two different demo users (`auditor`, `payment.officer.2`) share the display name "Meera Nair"; this is harmless because identity is the subject.
- **Agent OAuth clients are provisioned out-of-band** (script). A disabled agent can still obtain MCP tokens until its client is disabled; the PIP still denies (PHASE_8 §11.5).
- **`required_approvals` defaults to 1** when OPA is silent on an escalation (aem.py:1433-1443). The approval row records it, but Rego recomputes it live (`ApprovalFact` comment service.py:184-191).
- **The JIT route's default `max_uses`** comes from settings (5, `jit.py:126`), while the policy default is 3. Policy remains the cap.
- **The A2A sender cannot tell an offline receiver from a refusal** (PHASE_7 §13.5). A2A is single-currency INR (§13.2).
- **The console token is held in browser memory, which is not XSS protection** (HITL_SECURITY_MODEL §limitations).
