# PRECISION — Documentation Evidence Index

Version 1.0 · 2026-12-11 · Evidence basis: commit `29d34c0` (`29d34c012aa71a3a3753565ca0de5b69734a7716`) + the uncommitted working tree.

This index states where every class of claim in `PRECISION_COMPLETE_TECHNICAL_DOCUMENTATION` comes from, so that a reader can re-check it. Line numbers refer to the working tree as inspected on 2026-12-11 unless marked *(HEAD)*; Archify diagram citations are pinned to `HEAD` because Archify verifies them against committed bytes.

## 1. Evidence artefacts produced by this review

| Artefact | Location | What it contains |
|---|---|---|
| Evidence dossiers A–F | `PRECISION_ARCHITECTURE_SOURCE/evidence/` | Source-read findings with file:line and test names: A identity/credentials/ANS/trust/delegation · B authorization/enforcement/control plane/rate limiting · C HITL/JIT/A2A/MCP/human roles · D containment/audit/events/loan/KYC/LLM · E database/API/stack/config/deployment · F console/docs/traceability/history |
| Backend test results | `PRECISION_ARCHITECTURE_SOURCE/test-results/junit_full_2026-12-11.xml` (tokens redacted), `junit_rerun_token_files_2026-12-11.xml` | Full run: 1,718 tests, 1,690 passed, 28 failed (token expiry), 0 skipped, 1,651 s · Re-run of the 3 affected modules: 96/96 passed, 95 s |
| Archify code analysis | `PRECISION_ARCHITECTURE_SOURCE/code-analysis/python/analysis/`, `…/typescript/analysis/` (`repo.analysis.html`, `findings.json`) | Complexity, concentration and leak findings (Python 45, TypeScript 19). Embedded source text has the development master-key phrase and demo passwords redacted |
| Import graph | `PRECISION_ARCHITECTURE_SOURCE/code-analysis/depgraph.py`, `depgraph.json`, `depgraph.txt` | Package sizes, fan-in/out, SCCs, mutual imports, layer violations |
| Diagram sources | `PRECISION_ARCHITECTURE_SOURCE/diagrams/<id>/candidate.json` (+ `.html`, `.svg`, finalize receipts) | Every diagram's nodes, edges and `sources` (file:line at HEAD), with Archify validate/deliver/check/browser-check receipts |
| Route/column tables | `PRECISION_ARCHITECTURE_SOURCE/data/` | Appendix A–D inputs |
| Traceability counts | `PRECISION_ARCHITECTURE_SOURCE/data/traceability_counts.json` | Row counts by status |
| Screenshot derivatives | `PRECISION_ARCHITECTURE_SOURCE/screenshots/*.jpg` | Cropped/compressed copies of `docs/console/*.png` (originals untouched) |

## 2. Independent re-checks performed during the review

| Claim | How it was re-checked |
|---|---|
| IAM API has 109 routes (64 GET, 42 POST, 2 PUT, 1 DELETE) | Enumerated `create_app().routes` in the project venv |
| Backend = 160 modules, 38,685 lines | `depgraph.py` totals |
| Agent `/sign`, `/present` etc. unauthenticated, `AGENT_HOST` default 0.0.0.0 | Read `backend/app/agents/service.py:73, 533-760` |
| Compose agents share a keystore volume and master key | Read `docker-compose.yml:22-27, 253-330` |
| `jit_satisfied` unused | grep of `policies/` — only `decision.rego:82` (false seed) and `jit/use.rego:77` (definition) |
| `jit_revoke` not available to humans | `policies/control_plane/administration.rego:66`; absent from `humans.rego:67-83` `iam_admin_operations` |
| Grant subject check tautological | Read `backend/app/enforcement/tools.py:190-194` |
| Rate limiter keys on `x-cp-principal` header | Read `backend/app/ratelimit/middleware.py:131-154` |
| ANS `trust_score` never written | grep for writers in `backend/app/ans/` |
| Control-plane audit event names | `backend/app/monitoring/events.py:96-107` |
| Keycloak client id and token lifetime | `keycloak/realm-agentic-iam.json` (`agentic-iam-console`, `accessTokenLifespan: 900`, `sslRequired: none`) |
| Test failures caused by token expiry | `tests/conftest.py:609-640` session cache; captured `HUMAN_TOKEN_EXPIRED`; isolated re-run 96/96 |
| Command Center screenshots 70/71/72 | Images viewed; 70/71 show FAILED / `NO_MATCHING_AGENT`, 72 shows a run at 8/9 complete |
| `decision-001` contained since 2026-11-11 | **Not re-checked** — project working notes only; live DB not inspected |

## 3. Chapter-by-chapter evidence map

| Chapter | Primary code evidence | Primary test evidence | Document evidence |
|---|---|---|---|
| 1–5 Background, problem, scope, solution | repository layout; `backend/app/*` packages | — | CSA paper as cited in `docs/REQUIREMENTS_TRACEABILITY.md`; `README.md`; `docs/ARCHITECTURE.md` |
| 6 Technology stack | `backend/requirements*.txt`, `frontend/package*.json`, `docker-compose*.yml` | — | dossier E §3 |
| 7–8 Architecture, diagnosis | `app/main.py`, `app/agents/service.py`, `depgraph.*`, Archify findings | `test_aem_enforcement.py::test_protected_tools_are_not_in_any_agent_tool_registry` | dossier A, E |
| 9 Phases | git log; phase docs | gate records | `PHASE_STATUS.md`, `PHASE_9_RELEASE.md`, `PHASE_10_*`, `FRAMEWORK_COMPLETION_REPORT.md`, `PHASE_12_FINAL_REPORT.md`, `PHASE_13*.md` |
| 10 Identity & trust | `identity/`, `credentials/verifier.py`, `credentials/presenter.py`, `ans/registry.py`, `ans/discovery.py`, `trust/`, `agents/delegation.py` | `test_credential_verification.py`, `test_presentation*.py`, `test_ans_*.py`, `test_trust_and_containment.py`, `test_delegated_identities.py` | dossier A |
| 11 Authorization & enforcement | `authorization/pip.py`, `pdp.py`, `pap.py`, `opa.py`, `enforcement/aem.py`, `tools.py`, `controlplane/*`, `ratelimit/*`, `policies/**` | `test_aem_enforcement.py`, `test_authorization_security_matrix.py`, `test_control_plane_*`, `test_route_security_inventory.py`, `test_rate_limiting.py`, `test_loan_amount_policy.py` | dossier B |
| 12 HITL | `hitl/service.py`, `artifact.py`, `authority.py`, `api/routes/hitl.py`, `policies/security/human_approval.rego`, `control_plane/humans.rego` | `test_approval_artifact.py`, `test_dual_control.py`, `test_hitl_security_matrix.py`, `test_phase55_security_matrix.py`, `test_approval_key_rotation.py` | dossier C §2b |
| 13 JIT | `jit/service.py`, `grant.py`, `authority.py`, `policies/jit/*` | `test_jit_*.py`, `test_phase6_security_matrix.py` | dossier C §2c |
| 14 A2A | `protocols/a2a/*`, `enforcement/aem.py:661-1174`, `policies/a2a/transaction.rego` | `test_a2a_*.py`, `test_phase7_security_matrix.py` | dossier C §2d |
| 15 MCP | `protocols/mcp/*`, `api/routes/mcp.py`, `scripts/provision_mcp_clients.py` | `test_mcp_*.py` | dossier C §2e, `PHASE_8` report |
| 16 Containment | `sessions/authority.py`, `sss.py`, `subscriber.py`, `trust/detector.py`, `policies/security/session.rego` | `test_trust_and_containment.py`, `test_phase12_containment.py`, `test_session_trust_sync.py` | dossier D §3 |
| 17 Audit | `audit/integrity.py`, `chain.py`, `db/repositories/audit.py`, `scripts/verify_audit_chain.py`, `api/routes/events.py` | `test_audit_integrity.py`, `test_execution_events.py` | dossier D §4–5, `PHASE_12_FINAL_REPORT.md` §2B |
| 18 Roles & workflows | `keycloak/realm-agentic-iam.json`, `controlplane/principals.py`, `policies/control_plane/*.rego` | `test_control_plane_security_matrix.py`, `test_read_authorization.py`, `test_phase55_security_matrix.py::TestRoleMatrix` | dossier B §4, C §3 |
| 19 Loan workflow | `workflows/loan.py`, `store.py`, `agents/coordinator.py`, `agents/peer.py`, `banking/adapters.py`, `enforcement/resources.py` | `test_loan_workflow.py`, `test_durable_loan_workflow.py` | dossier D §2; `scripts/loan_workflow_e2e.py` record |
| 20 Console | `frontend/src/**`, `api/routes/console.py`, `api/routes/loan_workflows.py` | `frontend/e2e/*.py` (records) | dossier F §1; `docs/OPERATIONS_CONSOLE.md`; `docs/console/*.png` |
| 21 Database & APIs | `db/models/*.py`, `alembic/versions/*.py`, `api/routes/*.py`, `ans/service.py` | `test_route_security_inventory.py` | dossier E §1–2 |
| 22 Security | as chapters 10–17 | as chapters 10–17 | `FRAMEWORK_COMPLETION_REPORT.md` §5 (MAESTRO); `PHASE_10_SECURITY_ASSESSMENT.md` |
| 23 Feasibility | — | — | project measurements cited in place |
| 24 Testing | `backend/tests/**`, `conftest.py` | junit files above | `PHASE_*` test totals |
| 25 Traceability | — | — | `docs/REQUIREMENTS_TRACEABILITY.md` → `PRECISION_REQUIREMENTS_TRACEABILITY.md` |
| 26 Installation | `scripts/*.sh`, `scripts/*.py`, `.env.example`, `core/config.py` validators | — | `QUICKSTART.md`, `docs/PRODUCTION_DEPLOYMENT.md`, `docs/OPERATIONS_RUNBOOK.md` |
| 27–28 Limitations, future | all of the above | — | P9/P10/P12 residual-risk sections |

## 4. Diagram evidence

Each diagram's `candidate.json` carries a `sources` list (repository path + line range at `HEAD`). Archify's strict `check` verified every cited path and range against commit `29d34c0` before delivery; the finalize receipts (`<id>.finalize-summary.json`) are kept beside each diagram. Where a diagram simplifies (merged lanes, omitted branches), its caption in the report says so.

## 5. Evidence deliberately not used

- Uncommitted code is cited as such ("uncommitted", "[13a]"); it is not treated as released.
- Project memory notes (outside the repository) are used only for the `decision-001` operational state and are labelled.
- No screenshot was created or edited; derivatives are crops of the project's own captures.
- No performance figure was measured by this review; all quoted timings are project records.
