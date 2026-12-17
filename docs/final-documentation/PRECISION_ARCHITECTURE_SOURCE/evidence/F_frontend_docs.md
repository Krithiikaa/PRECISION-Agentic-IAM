# F — Frontend Operations Console & Documentation/Traceability evidence

Repo: `/home/krithiii/Downloads/Precision-August/AGENTIC-IAM-V1-GPT` (branch `main`, HEAD `29d34c0`, 2026-11-11). READ-ONLY review on 2026-12-11; nothing executed (no e2e, no build). Status markers: **[C]** committed at HEAD, **[M]** modified in working tree, **[U]** untracked (uncommitted). Line refs are `file:line` in the current working tree.

---

# PART 1 — FRONTEND OPERATIONS CONSOLE

## 1.1 Stack & structure

| Item | Fact | Ref |
|---|---|---|
| Stack | React 19, TypeScript 5.7 (strict build `tsc -b && vite build`), Vite 6, Tailwind 4, `motion@14.7.1` (added uncommitted [M] package.json) | `frontend/package.json` |
| Routing | Hash router, 13 routes; unknown hash → Overview | `src/shell/Shell.tsx:9-11,37-46`; `src/App.tsx:26-44` |
| API origin | Vite proxies `/api`, `/health` → IAM API `:8000` (`VITE_API_TARGET`) | `vite.config.ts` |
| Hard-coded cross-origin URLs | ANS `http://localhost:8100` (3 copies) and coordinator `http://localhost:9001/coordinate` | `api/client.ts:9,206`; `pages/Agents.tsx:8`; `pages/Ans.tsx:8` |
| Data hook | `useResource(fetcher, deps, intervalMs)`: polling via `setInterval`, **skipped when tab hidden** (`document.visibilityState`); 401/403 → `denied` state, data cleared | `lib/useResource.ts:22-62` |
| Uniform states | `Load` renders: denied → `Denied` (401 "Sign in required" / 403 "Your role may not read this"); loading → `Skeleton`; error → "Request failed (HTTP n)" or "Service unreachable" + Retry; `Table` has per-page `empty` text | `components/ds.tsx:311-360` |
| Error surfacing | `ApiError(status, detail, body)`; structured refusals shown as `reason - detail` (e.g. `HUMAN_MAY_NOT_APPROVE_THIS`) | `api/client.ts:23-66` |
| Design system | `components/ds.tsx` [M] (PageHeader, Section, Stat, Badge, Did, Kv, Table, Button, Input, Select, TextArea, Segmented, Notice, Denied, Load, JsonBlock, Updated, Disclosure, CheckList); `lib/motion.ts` [U] easing constants; App wraps in `MotionConfig reducedMotion="user"` | `App.tsx:47-58` |
| Dead code | `api.*` legacy helpers (agents, credentials, verify, revoke, issue, challenge, verifyPresentation, ansAgents/ansResolve/ansHealth/discover, **coordinate**, approvals/approval/decideApproval, hitlHealth, presentFromAgent) and `security.trust/alerts/impact/...` are **unused**; only `api.hitlConfig`, `api.whoami`, `workflows.submit/transitions`, `security.contain/incident/reinstate`, `auditIntegrity.*` are called. Pages use `http()` directly. | grep of `src/` |
| Lint | No linter configured (acknowledged OPERATIONS_CONSOLE.md:126) | |

## 1.2 Login (OIDC with Keycloak)

| Aspect | Implementation | Ref |
|---|---|---|
| Flow | Authorization Code + **PKCE S256**; public client `agentic-iam-console`; scope `openid profile email`; redirect = `origin+pathname` | `auth/oidc.ts:116-132` (beginLogin) |
| Config discovery | `GET /api/v1/hitl/config` (public: issuer, client_id, endpoints, roles) → `completeLogin` → `GET /api/v1/hitl/me` (whoami) | `shell/Shell.tsx:83-98` |
| CSRF | `state` compared **before** code exchange; code stripped from URL via `history.replaceState` | `oidc.ts:141-159` |
| Token storage | Access token in a **module-scoped variable only** (not sessionStorage/localStorage/cookie). PKCE verifier + state in `sessionStorage`, deleted on callback. Refresh token deliberately **not read**. Reload = sign-out. Doc says explicitly this is **not XSS protection** (BFF would be). | `oidc.ts:18-55,62,181`; `api/client.ts:17-21` |
| Logout | Clears token, redirects to `end_session_endpoint` with `client_id` + `post_logout_redirect_uri` (no `id_token_hint`) | `oidc.ts:185-192` |
| Token lifetime | Realm `accessTokenLifespan: 900` (15 min), `ssoSessionIdleTimeout: 1800`; no refresh → after 15 min every call 401s and pages show "Sign in required" while the header still shows the user as signed in (no expiry handling in Shell) | `keycloak/realm-agentic-iam.json:8-9` |
| Keycloak client config (observation) | `publicClient: true`, `standardFlowEnabled: true`, **`directAccessGrantsEnabled: true`** (ROPC password grant enabled on the browser client; `console_e2e.py:55-63` uses it to fetch an auditor token), `webOrigins` includes `"+"`; `pkce.code.challenge.method: S256`; redirect URIs localhost:5173/3000/8000 | realm json |
| Realm roles / demo users | Roles: IAM_ADMIN, LOAN_OFFICER, AUDITOR, PAYMENT_OFFICER, KYC_OFFICER [M, Phase 13a]. Users: loan.officer, loan.officer.2, iam.admin, auditor, no.roles, payment.officer(.2), kyc.officer(.2). Demo passwords in docs (OPERATIONS_CONSOLE.md:18-23). Phase 10 notes demo users "must be removed before deployment. NOT enforced by code". | |
| Header display | Display name + roles matching `^[A-Z_]+$`; "Sign in with Keycloak →" button | `Shell.tsx:103-127` |

## 1.3 Role-based navigation

**There is no role-based nav hiding.** All 13 nav items in 4 groups (Operate: Overview, Loan workflow, Human approvals; Identity: Agent registry, Identity & credentials, Naming service; Access: Policies & decisions, JIT access, A2A transactions, MCP security; Assure: Threat monitoring, Audit & compliance, System & integrations) render for every visitor including anonymous (`Shell.tsx:13-35,135-166`). This is a stated design choice: "There is no client-side permission model to drift" (`App.tsx:18-25`; `client.ts:14-16`; OPERATIONS_CONSOLE.md:6). Consequences: anonymous users see each page's 401 state; LOAN_OFFICER / PAYMENT_OFFICER land on Overview (default route) which is `audit_read` → 403 panel; action buttons (Approve/Reject, Revoke, Contain, Reinstate) are offered to any signed-in user and the server refuses. Identity context (`useIdentity`) is used only as a reload key and for `canDecide = !!identity` hints.

## 1.4 Per-page inventory

Backend guard column = `ControlPlaneGuard("<operation>")` from `backend/app/api/routes/*.py`, decided in Rego (`policies/control_plane/humans.rego` cp-humans **v2** [M], `administration.rego` cp-administration **v3** [M]). Human read matrix (humans.rego `human_read_access`): AUDITOR {identity, credential, audit, approval, grant, policy, loan, loan_execution}_read; IAM_ADMIN {identity, credential, audit, approval, grant, policy}_read (**no loan**); LOAN_OFFICER {approval, loan}_read; PAYMENT_OFFICER {approval, grant}_read.

| # / Route | Purpose & main UI | Endpoints called (→ guard op) | Mutating actions (→ op / who may) | Live behaviour | Empty / error states | Incomplete / notes |
|---|---|---|---|---|---|---|
| 01 Overview `#/overview` | "The agent estate, at a glance": 8 Stat tiles (agents by status, contained, decisions 24h + mean latency, open alerts by severity, credentials active/revoked/lapsed, pending approvals, live JIT, MCP sessions + A2A); recent audit list; service health; loan workflows by status; **static invariant ribbon** (8 slogans, labelled as design statements not data) | `GET /api/v1/console/overview` (audit_read); `GET /api/v1/console/health` (audit_read) | none (links to Audit/System/Workflow) | poll 15 s / 30 s | "No workflows submitted since the API started."; 403 for LOAN/PAYMENT officers | Intended roles AUDITOR, IAM_ADMIN. Stat count-up animation [M]. `Overview.tsx:7-125` |
| ★ Loan workflow `#/workflow` | Submit form (customer, applicant, amount, term, income, 3 doc checkboxes; defaults `customer-007`, ₹4,00,000; hint "customer-666 sanctions hit · ₹25L one approver · ₹2Cr two"); workflow table; per-workflow timeline (step, PDP decision, tool, agent DID, capability, reason, policy, minimised findings, duration); per-step "Authorization trace" (audit by request id); "State history" disclosure (persisted transitions with RESUMED/RECOVERY/RECOVERED/FAILURE chips); approval checkpoint notice; customer message; **Command Center** [U] mounts when a workflow is selected/submitted | `GET /api/v1/loan-workflows` (loan_read); `POST /api/v1/loan-workflows` + `Idempotency-Key` (loan_workflow_submit); `GET …/{id}/transitions` (loan_read); `GET /api/v1/audit?request_id=` (audit_read); CC: `GET …/{id}/events`, `GET …/{id}/events/stream` (**loan_execution_read**), `GET /api/v1/console/telemetry` (audit_read) | Submit → LOAN_OFFICER (Rego `LOAN_OFFICER_MAY_SUBMIT`; machine `loan_admin`). Idempotency: one key per payload, reused on retry, discarded on server confirmation; sync double-click guard; 409/4xx = refused; network/429/5xx = "Not confirmed" (key kept) | list poll **3 s**; transitions refetch on `version` change; CC SSE | "No workflows yet: submit one above."; "Waiting for the coordinator agent…"; trace empty text says audit read needs AUDITOR/IAM_ADMIN; FAILED notice "reclaimed automatically after two minutes" | Reads: LOAN_OFFICER/AUDITOR. LOAN_OFFICER cannot see step traces (audit_read). "Integration limitations, stated" notice: banking adapters SIMULATED. `Workflow.tsx:15-276` |
| 07 Human approvals `#/approvals` | Pending/History segmented; cards: status, action, resource, amount, agent, DUAL CONTROL badge, n/m approvals; expanded: policy explanation ("Why a human"), verified capabilities, purpose, applicant, officer of record (maker-checker note), deciding policy, `binding_sha256`, expiries, sign-offs with roles, signed approval artifact JSON | `GET /api/v1/hitl/approvals[?status=PENDING]` (approval_read) | Approve / Reject + note → `POST /api/v1/hitl/approvals/{id}/decide` (approval_decide: LOAN_OFFICER for approve_loan/disburse_funds/override_decision; PAYMENT_OFFICER for execute_payment; refused `SELF_APPROVAL_PROHIBITED`, `APPROVER_ALREADY_SIGNED`, `HUMAN_MAY_NOT_APPROVE_THIS`) | poll 8 s | "No pending approvals." (ok tone) | Only first 40 rows rendered. Buttons shown to any signed-in user; "Sign in as a loan or payment officer to decide" hint only when anonymous. `Approvals.tsx:8-118` |
| 02 Agent registry `#/agents` | Table: agent, type, identity status, ANS discovery status + heartbeat age, trust level/score ("100 · no signals" default), last activity; detail: DID, controller, owner, endpoint, capabilities, public key prefix, global session state, Agent ID profile (model, runtime digest, SHA3-256 hash, software, toolset, created/expires), credentials held, delegation lineage | `GET /api/v1/agents` (identity_read); ANS `GET :8100/api/v1/ans/agents` (public, raw fetch, **no `r.ok` check**); `GET /api/v1/security/trust` (audit_read); `GET /api/v1/agents/did/{did}/lineage` (identity_read); `GET /api/v1/security/sessions/{did}` (audit_read); `GET /api/v1/agents/{id}/credentials` (credential_read) | none (no registration/spawn UI, by design) | poll 20 s ×3 | "not registered", "None.", "No Agent ID profile published" | AUDITOR/IAM_ADMIN. `Agents.tsx:10-119` |
| 03 Identity & credentials `#/identity` | Issuers table (DID, status, public key prefix, algorithm); credential inventory with Active/Revoked/Expired/All filter and subject filter (≤200 shown); detail: claims JSON, verification verdict with per-check list, verification history | `GET /api/v1/credentials` (credential_read); `GET /api/v1/credentials/issuers` (credential_read); `GET …/{id}` and `…/{id}/verifications` (credential_read) | "Verify signature & status now" → `POST /api/v1/credentials/verify` (**unguarded/public**); "Revoke credential" (reason ≥3 chars) → `POST …/{id}/revoke` (credential_revoke: human IAM_ADMIN / machine identity_admin) | creds poll 30 s | "No credentials match.", "Never verified." | `Identity.tsx:10-140` |
| 04 Naming service `#/ans` | ANS registry (status, heartbeat age >60 s warn, endpoint probe, endpoint, capabilities); capability discovery runner (select capability → match/reject reasons, ANS latency, "This result authorises nothing"); discovery history | ANS `GET /api/v1/ans/agents`, `GET /api/v1/ans/capabilities`, `POST /api/v1/ans/discover` (all **unauthenticated**, no bearer sent); `GET /api/v1/audit?event_type=ANS_DISCOVERY_STARTED` (audit_read) | Discover (read-only query) | registry 15 s; caps 30 s; history 30 s | "No discoveries recorded."; ANS errors shown as `HTTP n` | **No "ask the coordinator" (LLM) control exists** although FINAL_DEMO_GUIDE §E refers to one (`api.coordinate` unused). `Ans.tsx:15-100` |
| 05 Policies & decisions `#/policies` | Policy inventory: OPA reachable, manifest valid, module count; per policy: id, module, version, declared status, LOADED/ABSENT in engine, SOURCE CHANGED drift, owner, scope; policy data docs; PDP decision log (filter All/Allow/Deny/Human, ≤100 of 200); "Why this decision": reason, deciding policy ("default deny"), subject, resource, purpose, latency, evaluation stages with ms | `GET /api/v1/policies` (policy_read); `GET /api/v1/authorize/decisions?limit=200` (audit_read) | none — notice: activation/deactivation is machine policy-admin only (humans hit `HUMAN_MAY_NOT_PERFORM_MACHINE_OPERATION`) | policies 30 s; decisions 10 s | "No decisions match." | No policy editor (by design). AUDITOR/IAM_ADMIN only. `Policies.tsx:10-103` |
| 06 JIT access `#/jit` | Mandates table (grant id, signing kid, bound agent, action·resource·ids·purpose, uses/max, expiry, status); Active/All toggle; revocation reason input | `GET /api/v1/jit?limit=200[&active_only=true]` (grant_read: AUDITOR, IAM_ADMIN, PAYMENT_OFFICER) | "Revoke" per ACTIVE grant → `POST /api/v1/jit/{id}/revoke` (**jit_revoke**) | poll 10 s | "No mandates." | **Likely non-functional for every human**: `jit_revoke` is mapped only to machine role `identity_admin` (`administration.rego:66`), deliberately excluded from agents (`agent_self.rego:38`), absent from humans.rego `iam_admin_operations`; AUDITOR asserted DENY (`test_read_authorization.py:133`). OPERATIONS_CONSOLE.md:39 claims "Revoke (IAM_ADMIN)". (Static reading; not executed.) `Jit.tsx:8-49` |
| 08 A2A transactions `#/a2a` | Ledger: id, sender→receiver DIDs, signed amount, reconciled badge, status, issued; detail: reason, PDP decision/reason, policy, action/resource, purpose, four amounts (signed/server/authorised/executed), approvals, payload SHA-256, replay-protection text | `GET /api/v1/a2a/transactions?limit=100` (grant_read) | none (A2A submit is machine-only `a2a_submit`) | poll 10 s | "No transactions." | `A2a.tsx:8-56` |
| 09 MCP security `#/mcp` | "Discovery ≠ permission" notice + resource URI; tool catalogue (name, resource·action, required capability, ELIGIBLE/NOT EXPOSED over MCP); sessions; tool invocations with decision/reason | `GET /api/v1/console/mcp` (audit_read) | none | poll 10 s | "No MCP sessions yet.", "No tool calls yet." | `Mcp.tsx:7-50` |
| 10 Threat monitoring `#/threats` | Trust scores (bar, level, active signals; band counts); Kill switch: agent select (non-TERMINATED), "Preview blast radius" (credentials, live mandates, MCP sessions, children), justification (≥10 chars), "Also revoke its credentials (irreversible)"; server-confirmed ContainmentResult (session state, identity, approvals cancelled ids, JIT/MCP/ANS/credentials, cascade, untouched agents, push delivery); Incidents with "Containment detail" (stored record + matching audit events in agent's latest 300); Reinstate (review ≥20 chars) with REINSTATED/REFUSED + revalidation checklist; anomaly alerts table (attributed vs unattributed); note that 429s go to API log not audit | `GET /api/v1/security/trust`, `/alerts?limit=100`, `/incidents`, `/incidents/{id}`, `/impact/{did}` (all audit_read); `GET /api/v1/agents` (identity_read); `GET /api/v1/audit?agent_did=…&limit=300` (audit_read) | Contain → `POST /api/v1/security/incidents` (incident_contain: IAM_ADMIN); Reinstate → `POST /api/v1/security/incidents/{id}/reinstate` (incident_reinstate: IAM_ADMIN **and a different principal** + trust revalidation, enforced in `app/sessions/authority.py`; 409 carries `revalidation[]`) | trust 10 s; alerts 8 s; incidents 8 s | "No incidents.", "No alerts.", "All agents at 100: …" | e2e asserts LOAN_OFFICER sees 403 here. `Threats.tsx:8-282` |
| 11 Audit & compliance `#/audit` | **Audit integrity** panel (server verdict VERIFIED / INTEGRITY VIOLATION, verified_at, covers_from_seq, entries checked, chain head, MACs checked, unsealed-in-grace; separate **OUTSIDE INTEGRITY COVERAGE** legacy block; findings ≤50; signed checkpoints + trusted public key; stale-result warning on error); **Live event stream** (last 40); query form (event type, agent DID, decision, correlation id); events table (≤300) + JSON record; Export CSV / JSON | `GET /api/v1/audit?…&limit=300`, `GET /api/v1/audit/integrity`, `GET /api/v1/audit/integrity/checkpoints?limit=15`, `GET /api/v1/events/stream?replay=20` via `fetch` + bearer (SSE) — all audit_read | "Verify now" (re-GET, read-only); Export CSV/JSON (client-side) | SSE live; integrity on demand; query not polled | "No events match."; stream states LIVE/IDLE/DENIED/ERROR ("Sign in as an auditor or IAM administrator…"); "No checkpoints have been signed yet." | SSE read by `fetch` because `EventSource` cannot send Authorization (fixes Phase 10 regression). **LiveStream has no reconnect** (sets ERROR on drop). CSV export does not neutralise formula prefixes (`=,+,-,@`) — CSV-injection risk (`lib/format.ts` `downloadCsv`). `Audit.tsx:10-239` |
| 12 System & integrations `#/system` | One card per dependency (UP/DOWN, detail/error, latency, url/issuer/model/resource URI/active sessions/by-status); "Not deployed" list from server + static line "External banking systems … SIMULATED adapters"; checked_at | `GET /api/v1/console/health` (audit_read) | none | poll 15 s | errors shown, never defaulted | `System.tsx:7-52` |

**Live summary:** polling 3–30 s (paused when tab hidden); SSE on Audit (`/events/stream`) and Command Center (`/loan-workflows/{id}/events/stream`); no WebSockets.

## 1.5 Live Agent Execution Command Center — status: UNCOMMITTED [U], undocumented

Files: `src/components/CommandCenter.tsx` [U] (525 lines), `src/lib/executionStream.ts` [U] (159 lines), `src/lib/motion.ts` [U], hook-in at `pages/Workflow.tsx:34` [M]. Backend [M/U]: `routes/loan_workflows.py:116-200` (`/events`, `/events/stream`, `EXECUTION_GUARD = loan_execution_read` with officer-of-record from DB), `routes/console.py:262-300` (`/console/telemetry`, reads `/proc`), `app/workflows/execution.py` [U], `controlplane/guard.py` (new op `loan_execution_read`, AUTHORIZED_READ), humans.rego v2 rules `OFFICER_OF_RECORD_MAY_WATCH_EXECUTION` / `NOT_THE_OFFICER_OF_RECORD` (AUDITOR sees all; LOAN_OFFICER only own submissions; IAM_ADMIN denied), administration.rego v3 (`loan_execution_read: loan_admin`); `backend/tests/test_execution_events.py` [U] (20 tests, integration). Code comments call it "Phase 12 Command Center", but **no doc (OPERATIONS_CONSOLE, PHASE_12, PHASE_STATUS, traceability) mentions it**.

| Aspect | Behaviour | Ref |
|---|---|---|
| Data source | Read-only. History `GET /loan-workflows/{id}/events` then SSE `…/events/stream?after_seq=<last>`; events de-duplicated by audit `seq`; `workflow` SSE events carry server status; server sends `retry: 3000` | `executionStream.ts:19-102`; `loan_workflows.py:144-200` |
| Reconnect | Exponential back-off `min(10 s, 800ms·2^min(n,4))`, shows RECONNECTING + count; 401/403 → DENIED panel ("visible to the officer who submitted … and to auditors") | `executionStream.ts:88-94`; `CommandCenter.tsx` denied branch |
| Cards | Groups events by correlation id into Submission / Coordinator / 6 Step cards (kyc, risk_assessment, credit_analysis, document_verification, fraud_detection, decision) + planned cards (PENDING while running, NOT RUN once terminal). Status computed from events: completed, running, awaiting, approved_waiting, denied, rejected, cancelled (approval cancelled by containment), failed, incomplete | `CommandCenter.tsx:19-110` |
| Facts per card | ANS selection + latency, PDP decision + ms (PIP ms), OPA policy/version + ms, AEM executed/blocked, HITL state | `CommandCenter.tsx` TimelineCard |
| Panels | Agent metrics (agents involved, completed, waiting, denied/failed); Authorization performance (mean PDP/OPA/ANS ms); **Host telemetry** (CPU %, memory %, IAM API RSS; Tokens = "Unavailable — no LLM calls in this workflow") — audit_read, so hidden ("Unavailable for your role") for LOAN_OFFICER; persisted transitions; dark "Agent Execution Console" terminal (role=log, aria-live) with component/outcome/text filters, auto-scroll follow, expand | `CommandCenter.tsx:245-360,412-430` |
| Defects seen (static) | `Telemetry` and `History` show an endless skeleton on any non-403 error (`!t`/`!r.data` → skeleton; no error branch); History has no denied branch | `CommandCenter.tsx:413-435` |
| Tests | `frontend/e2e/command_center_e2e.py` [U] (~40 checks: activation on submit, live stream, final status = server, card statuses, synchronised terminal, no dupes, seq order, no token/key material rendered, telemetry refused to loan officer, awaiting→resume after loan.officer.2 approves, filters, containment of decision-001 shows CANCELLED, persisted history after reload, INJECTED stream drop → reconnect, loan.officer.2 refused another officer's workflow, auditor telemetry, 390 px, reduced motion). **No recorded run result anywhere in docs.** | |
| Screenshot evidence contradicts filenames | `70-command-center-approved.png` (viewed) shows wf-7fc16fb83f **FAILED**: Loan decision card "Approval cancelled / cancelled by containment", outcome "decision refused: NO_MATCHING_AGENT", customer message "We could not complete your application", 12/13 complete. `71-command-center-awaiting.png` (viewed) shows wf-29cb7723d5 (₹25L) **FAILED**, decision card "Not run", NO_MATCHING_AGENT — not "awaiting". `73-command-center-auditor.png` (viewed): auditor view of the same failed wf, telemetry CPU 86.2 %, memory 91.9 %, RSS 159.9 MB. Workflow list in all three shows many recent FAILED rows. ⇒ the last capture run did **not** reach the APPROVED/awaiting states its own checks require (consistent with `decision-001` not discoverable/suspended). 72, 74 not visually inspected. | docs/console |

## 1.6 Frontend e2e tests (all drive headless **Google Chrome via raw CDP over `websockets`**, no Playwright/Selenium; real Keycloak UI logins; run against `vite preview`/dev on :5173 and the live stack)

| Script | Status | What it drives | Recorded result |
|---|---|---|---|
| `frontend/e2e/console_e2e.py` [M] | committed, modified (mobile loop extended from 3 pages to all 13, screenshots renamed 30-32 → 600-612) | (1) anonymous → "Sign in required", no data, `00`; (2) auditor login (PKCE) → all 13 pages without error state, `01`–`13`; overview agent count == API count (token via **password grant**); (3) loan.officer sees 403 on Threats; (4) UI submit → APPROVED + 6 step labels, `20`; (5) 390 px phone width, no horizontal scroll, `600`–`612` | 31/31 (Phase 11 & 12); **41/41 after redesign** (OPERATIONS_CONSOLE.md:148, uncommitted text) |
| `frontend/e2e/phase12_ui_e2e.py` [C] | committed | A audit integrity (+INJECTED 503/Retry, INJECTED delay), unauthorized loan officer; B transition history (+INJECTED empty); E idempotency (double click, lost response, retry same key, new key); C/D containment with real pending approval (decision-001), reinstate refused same principal, INJECTED 409, reinstate by different principal (payments-001) with 4 PASSED checks; phone width 3 pages. INJECTED checks prove rendering only (stated). | **57/57** (2026-11-11) |
| `frontend/e2e/command_center_e2e.py` [U] | untracked | see §1.5 | none recorded |

## 1.7 Screenshot inventory `docs/console/*.png` (all mtime 2026-11-11)

| File | Shows (per generating script) | Git |
|---|---|---|
| 00-anonymous | Overview as anonymous: "Sign in required" | M |
| 01-overview … 13-system | The 13 pages as AUDITOR, 1440 px (01 overview, 02 workflow, 03 approvals, 04 agents, 05 identity, 06 ans, 07 policies, 08 jit, 09 a2a, 10 mcp, 11 threats, 12 audit, 13 system) | M (regenerated after redesign) |
| 20-workflow-approved | Loan officer: UI-submitted ₹4L workflow APPROVED, 6-step timeline | M |
| 30-mobile-overview, 30-mobile-workflow, 31-mobile-threats, 32-mobile-workflow | old phone-width shots | **D (deleted)** |
| 40-audit-integrity | Integrity verdict + coverage split + checkpoints | M |
| 41-audit-integrity-error | INJECTED 503 error state with Retry | M |
| 42-workflow-transitions | Persisted state history | M |
| 43-idempotency-not-confirmed | Lost response shown "Not confirmed" | M |
| 44-idempotency-replay | Server replay "Already received" | M |
| 45-containment-approvals-cancelled | iam.admin contains decision-001; cancelled approval id | M |
| 46-reinstate-refused | Same principal → REFUSED, revalidation not run | M |
| 47-reinstate-revalidation | Different principal → REINSTATED, 4 PASSED checks | M |
| 50/51/52-mobile-{audit,workflow,threats}-phase12 | Phase 12 views at 390 px | M |
| 600–612-mobile-{overview,workflow,approvals,agents,identity,ans,policies,jit,a2a,mcp,threats,audit,system} | All 13 pages at 390 px (auditor) | **?? untracked (new)** |
| 70-command-center-approved | intended: approved run; **actual: FAILED / NO_MATCHING_AGENT, approval cancelled by containment** | **?? untracked** |
| 71-command-center-awaiting | intended: decision awaiting human; **actual: FAILED, decision Not run** | **?? untracked** |
| 72-command-center-containment | intended: decision card CANCELLED by containment (not viewed) | **?? untracked** |
| 73-command-center-auditor | auditor view with host telemetry (viewed; same FAILED workflow) | **?? untracked** |
| 74-command-center-mobile | CC at 390 px (not viewed) | **?? untracked** |

## 1.8 `docs/OPERATIONS_CONSOLE.md` [M] — discrepancies vs code

1. **Endpoint map incomplete**: "Added for the console" lists 3 endpoints (overview/health/mcp, lines 60-64) — omits `GET /console/telemetry`, `GET /loan-workflows/{id}/events`, `/events/stream`; Command Center not mentioned anywhere. `console.py` module docstring still says "All three are audit_read" with four routes.
2. **JIT "Revoke (IAM_ADMIN)"** (line 39) — no human rule grants `jit_revoke` (§1.4 JIT row).
3. Loan workflow "Reads require LOAN_OFFICER / AUDITOR" — per-step Authorization trace needs `audit_read` (LOAN_OFFICER refused); CC needs `loan_execution_read` (officer of record or AUDITOR).
4. "Phase 12 integrations … no new dependency (animations are CSS)" (line 91) vs later redesign adding `motion@14.7.1`; redesign says "no page logic changed" (line 133) but Workflow.tsx [M] mounts CommandCenter, Overview.tsx [M] +34 lines (ribbon), Audit.tsx [M].
5. The whole "Visual design (redesign, 2026-11-11)" section, the 41/41 result and screenshots 600–612 are **uncommitted** (absent at HEAD).
6. Demo-user table lists 4 users; realm has 9 (payment.officer(.2), kyc.officer(.2), no.roles missing).
7. Screenshot list (line 122) omits 600–612 (mentioned line 148) and 70–74.
8. FINAL_DEMO_GUIDE (related): step 2 calls the button "Verify now" (actual "Verify signature & status now", `Identity.tsx:111`); §E references a Naming-service "ask the coordinator" control that does not exist.
9. Consistent with code: token in memory/reload signs out; SSE via fetch; poll 3–30 s; no policy editor; 429s not audited.
10. **No KYC/Customers/Sanctions/Ledger pages** exist although Phase 13a backend routes (`customers.py`, `sanctions.py`) are present [U]; planned as Phase 13 milestone 13d (not started). Shell footer still says "External banking systems are simulated adapters" (`Shell.tsx:176`).

---

# PART 2 — DOCUMENTATION & TRACEABILITY

## 2(a) Reference framework and COMPLETE requirements list

**Reference** (REQUIREMENTS_TRACEABILITY.md:3): `R-nn` = *Agentic AI Identity and Access Management: A New Approach*, **Cloud Security Alliance (CSA), 2025-08-11, 85 pp.**; `P-nn` = matching CSA presentation (29 slides); `BP` = *Agentic IAM Complete Workflow Blueprint* + *Complete Architecture* image. **No authors are named anywhere in the repo docs.** FRAMEWORK_COMPLETION_REPORT.md:3 cites "*Agentic AI IAM: A New Approach*, 2025". Legend: VERIFIED / IMPL-UNVERIFIED / PARTIAL / NOT IMPL / N/A / BLOCKED (= BLOCKED_EXTERNAL) / DEFERRED. Evidence shorthand: T-TC test_trust_and_containment, T-DI test_delegated_identities, T-LW test_loan_workflow, E2E loan_workflow_e2e.py 33/33 (-A..-G), T-AI test_audit_integrity, T-P12C test_phase12_containment, T-DW test_durable_loan_workflow, T-ST test_session_trust_sync, T-CORS test_cors_configuration, RT12 phase12_restart_test, UI12 phase12_ui_e2e, G1–G9 gates. W1=wk of 2026-11-16, W2=2026-11-23, W3=2026-11-30, EXT=external; doc states W-targets not closed by Phase 12 are now DEFERRED (no target), yet rows still carry W labels.

**Row status counts (259 R-rows; some rows group ranges, e.g. R-12–R-16, R-276–R-284, R-285–R-317):** VERIFIED 130 · PARTIAL 78 · NOT IMPL 20 · DEFERRED 11 · N/A 9 · BLOCKED 8 · IMPL-UNVERIFIED 3 (first token of status; qualified forms like 'VERIFIED (document)' counted as VERIFIED). Plus 15 BP blueprint rows. Every row preserved; P column dropped; empty = '—' in source; long cells truncated with … (Req ≤48, Impl ≤72, Evidence ≤45, Gap/Plan ≤80 chars in §§1–5).


### 1. Traditional IAM gaps and OAuth changes (paper §2.1, pp. 13–17)

| Req | Status | Implementation | Evidence | Gap / planned |
|---|---|---|---|---|
| R-01 granular permissions | VERIFIED | Capability VCs name actions, resources and purpose. Rego decides per (a… | test_authorization_security_matrix.py, G4 |  |
| R-02 easily revocable | VERIFIED | VC status list. Agent suspension. JIT revocation. Kill switch (Session … | test_credential_verification.py, T-TC TestSe… |  |
| R-03 fully auditable | VERIFIED | Append-only audit_events with monotonic seq; every PDP and AEM step rec… | test_api.py, E2E-G, T-AI | Legacy rows before the genesis are outside coverage (reported, not verified) |
| R-04 cross-boundary agent communication | PARTIAL | Signed A2A envelopes; DID-based peer verification | test_a2a_envelope.py, G7 | Single trust domain only / see R-236/R-241 |
| R-05 fluid ownership | PARTIAL | owner and controller recorded; identity admin can republish the profile |  | No ownership-transfer operation with audit / Add agent_owner_transfer op (W2) |
| R-06 agents as first-class actors | VERIFIED | Agents have their own DID and key; MCP clients use private_key_jwt with… | test_mcp_authorization.py, G8 |  |
| R-07 agent-specific policies and tracking | VERIFIED | Human and agent principals are separate types; data-plane Rego never re… | test_control_plane_security_matrix.py |  |
| R-08 agent permission model, not user proxy | VERIFIED | Agents act on their OWN credentials. A2A authorizes the sender, never t… | test_a2a_authorization.py |  |
| R-09 on-behalf-of chain distinguishable | PARTIAL | Delegated identities record parent, depth and requested_by. Workflow st… | T-DI TestSpawning, T-LW | No human-on-behalf-of claim on agent decisions / Add the submitting officer to … |
| R-10 human request vs agent decision | IMPL-UNVERIFIED | Workflow submission (human) and step execution (agent) are separate aud… | E2E-G |  |
| R-11 permission discovery and delegation | PARTIAL | JIT mandates; delegated identities request scopes from verified parent … | test_jit_lifecycle.py, T-DI | No "what do I need?" discovery API / DEFERRED: needs a capability ontology (R-2… |
| R-12 – R-16 fine-grained scopes (collections, h… | PARTIAL | Individual resource IDs bound into grants. Resource types per credential | test_aem_enforcement.py | Collections, hierarchies, classes and query scopes are not modelled / DEFERRED:… |
| R-17 no session-long trust | VERIFIED | PDP is re-evaluated per request. Trust is recomputed live | test_pip.py, T-TC |  |
| R-18 sender-bound tokens | PARTIAL | Control-plane and A2A requests are signed per request with a nonce. MCP… | test_control_plane_auth.py | MCP uses bearer tokens (no DPoP) / DEFERRED W3: DPoP on MCP |
| R-19 sub-agent identity model | VERIFIED | Delegated identities: SUB_AGENT, EPHEMERAL, FORK | T-DI |  |
| R-20 native agent-to-agent delegation | VERIFIED | Delegation narrows the parent's verified credentials into child credent… | T-DI TestDelegationCannotEscalate |  |
| R-21 strong trust signals in federation | DEFERRED (W3 design, EXT for a second domain) | Single domain |  | No federation / see R-236 |
| R-22 machine-speed authentication | PARTIAL | Ed25519 per-request proofs; rate limits sized per tier | test_rate_limiting.py | Not load-tested at "148x" volume / see R-285 |
| R-23 continuous authn/authz | VERIFIED | Every request is authenticated and decided | T-TC, test_pip.py |  |
| R-24 confused-deputy prevention | VERIFIED | A2A authorizes the sender. Workflow specialists use their OWN key and c… | test_a2a_authorization.py, T-LW TestSpeciali… |  |
| R-25 IdP-controlled agent connections | PARTIAL | MCP client registration in Keycloak is an administrative script | G8 | No admin approval UI / DEFERRED W3 |
| R-26 – R-28 MCP preference manipulation, tool s… | PARTIAL | Tools are a closed server-side registry. tools/list is static | test_mcp_security.py | No signed or versioned tool definitions (ETDI, R-131) / see R-131 |
| R-29 cross-prompt injection | PARTIAL | The LLM never selects protected tools; the workflow uses an explicit ca… | test_runtime.py | No prompt-content guardrails / DEFERRED W3 (input guard on /task) |
| R-30 memory poisoning | N/A (no agent memory exists) | Agents hold no persistent memory |  |  |
| R-31 cascading hallucinations | IMPL-UNVERIFIED | Decisions are deterministic rules plus policy; the LLM output is never … | test_runtime.py |  |

### 2. Human-scoped and MAS insufficiencies (paper §2.1.1–§2.2, pp. 17–23)

| Req | Status | Implementation | Evidence | Gap / planned |
|---|---|---|---|---|
| R-32 DIDs/VCs even for assistants | VERIFIED | Every agent, including delegated ones, has a DID and VCs | test_did.py, T-DI |  |
| R-33 human OIDC to the platform | VERIFIED | Keycloak OIDC for every human operation | test_oidc_human_identity.py, G5 |  |
| R-34 Kerberos for operators | N/A |  |  | Out of scope: no Kerberos realm exists |
| R-35 LDAP attributes seed VCs | BLOCKED (EXT) |  |  | No directory / Needs an LDAP/AD source |
| R-36 initial context from the human session | PARTIAL (by design) | Workflow submission records the officer of record | E2E-C (maker-checker) | Agents do not inherit human permissions, by design |
| R-37 OAuth 2.1 single-agent access | VERIFIED | MCP gateway with OAuth 2.1 (private_key_jwt) | G8 |  |
| R-38 no privilege retention after creator leaves | PARTIAL | Credentials have a 1-hour TTL and must be re-seeded |  | No link from creator departure to revocation / DEFERRED W3: needs HR feed (EXT) |
| R-39 task-specific permissions without re-auth | VERIFIED | JIT mandates; ephemeral delegated identities | test_jit_lifecycle.py, T-DI |  |
| R-40 granular authority to sub-agents | VERIFIED | Child credentials are subsets of the parent's verified credentials | T-DI |  |
| R-41 auditable delegation chain | VERIFIED | Provenance VC, agent_relationships, /lineage, AGENT_SPAWNED events | T-DI test_lineage_reports_both_directions |  |
| R-42 acting for multiple principals | NOT IMPL |  |  | Not modelled / DEFERRED W3 |
| R-43 context-aware restriction | PARTIAL | Amount bands; trust-adaptive escalation; anomaly rules | test_loan_amount_policy.py, T-TC | No semantic rules (e.g. "zero all inventory") / Business-specific; DEFERRED |
| R-44 scalable ephemeral token management | PARTIAL | Ephemeral identities expire and are swept; spawn rate limited | T-DI TestLifecycle | Not load-tested / see R-285 |
| R-45 P2P mutual authentication without shared s… | VERIFIED | Signed instructions verified against public DID Documents | T-LW TestPeerInstructions |  |
| R-46 authorization separate from authentication | VERIFIED | Authentication (proof/OIDC) and authorization (OPA) are separate stages | test_control_plane_auth.py |  |
| R-47 secret sprawl control | PARTIAL | No agent secrets; keys in encrypted keystores; no MCP client secrets | G8 | No HSM/KMS / see R-238 |
| R-48 audit at token volume | PARTIAL | Indexed audit table |  | Not load-tested / see R-285 |
| R-49 global logout / revocation | VERIFIED | Session Authority kill switch: SSS lockout, identity suspend, JIT and M… | T-TC, T-P12C, E2E-E |  |
| R-50 handle unprogrammed access attempts | VERIFIED | Default-deny combining algorithm | test_pdp_opa.py |  |
| R-51 ephemeral authentication | VERIFIED | Ephemeral identities with short TTL; key destroyed at expiry | T-DI test_an_expired_child_... |  |
| R-52 detect capability drift | PARTIAL | SCOPE_VIOLATION rule; declared vs attested capabilities in PIP | T-TC | Only denial-visible drift is detected / see R-202 |
| R-53 verifiable provenance | PARTIAL | Signed requests, signed A2A envelopes, per-step audit. Phase 12: each a… | test_a2a_envelope.py, E2E-G, T-AI | Audit rows are not signed by the acting agent's DID (the chain is signed by the… |
| R-54 prevent self-granted privileges | VERIFIED | Agents cannot reach admin operations (cp-agent-self). Delegation cannot… | test_control_plane_security_matrix.py, T-DI |  |
| R-55 collusion detection | NOT IMPL |  |  | No cross-agent correlation rule / DEFERRED W3: graph rule over A2A pairs |
| R-56 dynamic least privilege | VERIFIED | Per-request decisions; JIT; trust-adaptive narrowing | T-TC, test_jit_policy.py |  |
| R-57 mTLS + DIDs + micro-segmentation | DEFERRED (EXT: needs a PKI) | DIDs and signed requests |  | No mTLS between services / Accepted risk (trusted segment) |

### 3. The Agent ID (paper §3, pp. 24–27)

| Req | Status | Implementation | Evidence | Gap / planned |
|---|---|---|---|---|
| R-58 rich, verifiable, dynamic Agent ID | VERIFIED | DID + key + DID Document + rich Agent ID profile + VCs | T-DI TestAgentIdProfile |  |
| R-59 unique over time, incl. clones and ephemer… | VERIFIED | Each child gets a fresh DID and key | T-DI test_a_child_is_a_distinct_identity... |  |
| R-60 agents controlling other NHIs | PARTIAL | MCP OAuth client per agent DID | G8 |  |
| R-61 termination; no dormant IDs | VERIFIED | Terminate destroys the key. Ephemeral sweep. PIP treats expired as inac… | T-DI TestLifecycle |  |
| R-62 persistent agents | VERIFIED | 9 provisioned agents survive restarts | phase1_restart_test.sh |  |
| R-63 ephemeral agents | VERIFIED | DelegationKind.EPHEMERAL | T-DI |  |
| R-64 forks with provenance | VERIFIED | DelegationKind.FORK, FORKED_FROM relationship, inherits no access | T-DI test_a_fork_inherits_no_access |  |
| R-65 hierarchical agents with a VC parent link | VERIFIED | AgentProvenanceCredential verified by the Phase 2 verifier | T-DI test_the_parent_link_is_a_verifiable_cr… |  |
| R-66 DID anchor | VERIFIED (POC method) | did:poc | test_did.py | Not a registered DID method / see R-225 |
| R-67 key pairs in verificationMethod | VERIFIED | Ed25519VerificationKey2020 | test_identity_crypto.py |  |
| R-68 service endpoints | VERIFIED | service[] in the DID Document. Fixed: provisioning left new agents with… | T-LW / E2E-A (discovery cross-check) |  |
| R-69 creator/deployer/owner/controller | VERIFIED | profile.provenance | T-DI |  |
| R-70 SHA-3 model + software hash | VERIFIED (scope stated) | SHA3-256 over model, runtime digest, software version and prompt hash | T-DI test_the_model_hash_is_sha3_256... | Hashes the runtime's reported weights digest, not the weights themselves / Docu… |
| R-71 timestamps incl. expiry | VERIFIED | profile.timestamps | T-DI |  |
| R-72 dependencies / AIBOM | NOT IMPL |  |  | No AIBOM / DEFERRED W3 (optional in paper) |
| R-73 training information | N/A |  |  | Third-party model; no training data held |
| R-74 lifecycle status | PARTIAL | ACTIVE/SUSPENDED/TERMINATED/PROVISIONING (paper: active, suspended, rev… | test_registry.py | No ARCHIVED state / DEFERRED W2 |
| R-75 formal scope of behaviour | PARTIAL | profile.scopeOfBehavior | T-DI | Not evaluated by policy / see R-202 |
| R-76 decision-making capabilities | PARTIAL | Model name in profile |  | Reasoning parameters not recorded / DEFERRED W2 |
| R-77 toolset | PARTIAL | profile.toolset; specialists refuse tools outside their toolset | E2E, app/agents/service.py /work | Not in the PDP input / DEFERRED W2: add to PIP |
| R-78 expected outcomes and limitations | PARTIAL | Optional profile fields |  | Not populated for demo agents / W1 |
| R-79 protocols supported | VERIFIED | profile.protocols | T-DI |  |
| R-80 attested security properties | NOT IMPL |  |  | DEFERRED W3 |
| R-81 compliance VCs | VERIFIED | ComplianceCredential (SOX demo); used in discovery filters | G3 |  |
| R-82 update mechanism | VERIFIED | Profile and endpoint republish with a version bump | T-DI test_a_profile_update_... |  |
| R-83 VCs from trusted issuers | VERIFIED | Issuer registry | test_credential_verification.py |  |
| R-84 role VCs | PARTIAL | AgentRoleCredential | test_credential_issuance.py | Not used by policy / W2 |
| R-85 capability VCs | VERIFIED | AgentCapabilityCredential | G2, G4 |  |
| R-86 reputation VCs | NOT IMPL |  |  | DEFERRED W3 (optional) |
| R-87 provenance VCs | VERIFIED | AgentProvenanceCredential | T-DI |  |
| R-88 agent/controller holds keys | VERIFIED | Agent keystores are per agent; the registry holds public keys only | test_wallet.py, provision_agents.py |  |
| R-89 controller | VERIFIED | controller_did | test_registry.py |  |
| R-90 no dependence on a single IdP | PARTIAL | Offline-verifiable signatures | test_credential_verification.py | Registry is central / see §6 deployment |
| R-91 centralized platform issuance | VERIFIED | provision_agents.py | G1 |  |
| R-92 self-issuance | N/A (deliberately refused) |  |  | Agents cannot self-register (closed in Phase 5, S-7) |
| R-93 role/task-specific IDs | VERIFIED | Ephemeral identities | T-DI |  |
| R-94 secure runtime-ID protocol (5 steps) | VERIFIED | Request → verify parent and policy → scoped VC → use → expiry/revoke | T-DI |  |
| R-95 DID Document updates | VERIFIED | Versioned republish | T-DI |  |
| R-96 VC status lists | PARTIAL | Status endpoint per credential (not a bitstring list) | test_credential_verification.py | Not W3C Bitstring Status List / DEFERRED W3 |
| R-97 DID deactivation | VERIFIED | Termination marks the DID Document status and destroys the key | test_registry.py |  |

### 4. Framework architecture and Layer 4 (paper §4–§4.3, pp. 28–35)

| Req | Status | Implementation | Evidence | Gap / planned |
|---|---|---|---|---|
| R-98 never trust, always verify | VERIFIED | Per-request PDP; no cached decisions | test_pdp_opa.py |  |
| R-99 assume breach | VERIFIED | Kill switch; trust-driven containment; key destruction on terminate | T-TC |  |
| R-100 least privilege | VERIFIED | Credential-scoped; deny-overrides | G4 |  |
| R-101 continuous verification via behaviour | VERIFIED (rule-based) | Anomaly detector → trust → PIP | T-TC TestDetector | Rule-based, not ML / see R-124 |
| R-102 micro-segmentation | BLOCKED |  |  | Network is flat / EXT (infrastructure) |
| R-103 risk-adaptive enforcement | VERIFIED | trust.rego: REDUCED escalates, UNTRUSTED denies | T-TC TestPolicyNarrowsOnTrustAndSession |  |
| R-104 SSI for agents | PARTIAL | Agent-held keys | test_wallet.py | Central registry resolves DIDs / see §6 |
| R-105 offline VC verification | PARTIAL | The verifier checks issuer signatures locally | test_credential_verification.py | Status needs the registry |
| R-106 selective disclosure / ZKP | NOT IMPL |  |  | DEFERRED, see §9 governance report |
| R-107 rich identities | VERIFIED | Agent ID profile | T-DI |  |
| R-108 ANS | VERIFIED | ANS service | G3 |  |
| R-109 integrity attestation | PARTIAL | Model hash in profile | T-DI | Not remotely attested (no TEE) / EXT |
| R-110 PBAC real-time multi-attribute | VERIFIED | PIP: identity, credentials, resource attributes, environment, trust, se… | test_pip.py |  |
| R-111 natural-language policy | DEFERRED (no target; research) |  |  | Research-grade |
| R-112 resource filtering before/after retrieval | PARTIAL | Before: PDP. After: workflow findings are minimised (R-243) | T-LW test_specialists_return_findings_not_re… | No post-retrieval policy filter / W3 |
| R-113 attribute-based evaluation | VERIFIED | ABAC in Rego | G4 |  |
| R-114 intent/purpose authorization | VERIFIED | Purpose is bound into credentials and checked by policy | test_authorization_security_matrix.py |  |
| R-115 dynamic policy updates | VERIFIED | PAP activate/deactivate; durable | test_policy_deactivation_is_durable.py |  |
| R-116 agent-specific credentials | VERIFIED | Agent DIDs vs human tokens | G5 |  |
| R-117 delegated authorization flows | PARTIAL | Delegation service | T-DI | No OAuth token exchange / see R-120 |
| R-118 scoped permission models | VERIFIED | Yes | G4 |  |
| R-119 revocable delegation | VERIFIED | Containing a parent cascades. Phase 12: the PIP reports the delegation … | T-TC, T-DI, T-ST TestDelegationFollowsThePar… |  |
| R-120/121/122 OAuth requested_actor, actor_toke… | NOT IMPL |  |  | No RFC 8693 token exchange / DEFERRED W3 |
| R-123 behaviour tracking | VERIFIED | Detector rules | T-TC |  |
| R-124 ML anomaly detection | NOT IMPL | Rule-based only |  | No ML / DEFERRED: stated as a non-goal for the POC; a rule engine i… |
| R-125 audit with authorization basis | VERIFIED | Decision records carry policy id and version | test_authorization_api.py |  |
| R-126 performance/DoS monitoring | PARTIAL | Rate limiter; RATE_SPIKE rule | test_rate_limiting.py, T-TC | No metrics stack / see §8 monitoring |
| R-127 dynamic trust scores | VERIFIED | Trust engine | T-TC TestTrustEngine |  |
| R-128 continuous risk assessment adjusts permis… | VERIFIED | Trust → PIP → Rego | T-TC |  |
| R-129 automated response | VERIFIED | Auto-containment on trust collapse | T-TC test_trust_collapse_contains_only_the_o… |  |
| R-130 MCP server verification | PARTIAL | Clients reach one server under a fixed resource URI | G8 | Client-side server attestation not built / W3 |
| R-131 ETDI (signed, versioned tool definitions) | NOT IMPL |  |  | DEFERRED W3 |
| R-132 PBAC for MCP tools | VERIFIED | mcp/invocation.rego (deny-only) + the same PDP | test_mcp_authorization.py |  |
| R-133 secure A2A | VERIFIED (own protocol) | Signed envelopes, receiver binding, exactly-once | G7 | Not Google A2A wire-compatible / see §7 |
| R-134 multi-modal access control | VERIFIED | API, MCP and A2A all reach one PDP | G9 |  |
| R-135 task-oriented security across long tasks | VERIFIED | Workflow pauses and resumes under the same request binding | E2E-C |  |
| R-136 unique DID per instance | VERIFIED | Yes | T-DI |  |
| R-137 VC validity and status refs | VERIFIED | Yes | G2 |  |
| R-138 ZKP policy compliance | DEFERRED (no target) |  |  | Research |
| R-139 ANS naming structure protocol://Function.… | PARTIAL | Capability, provider (organisation) and DID | test_ans_discovery.py | No structured ANSName, no semver ranges / DEFERRED W2 |
| R-140 ANS entries secured | PARTIAL | Signed registration proofs | test_ans_registration.py | Responses not signed (R-170) / W2 |
| R-141 DID registries | VERIFIED (centralized) | Central registry | G1 |  |
| R-142 issuers and verifiers | VERIFIED | Yes | G2 |  |
| R-143 wallets | VERIFIED | CredentialWallet per agent | test_wallet.py |  |
| R-144 KMS | PARTIAL | Encrypted file keystore; approval and JIT key rotation | test_approval_key_rotation.py | No KMS/HSM / see R-238 |
| R-145 ANS resolution | VERIFIED | Yes | G3 |  |
| R-146 DID resolvers | PARTIAL | Registry resolution | G1 | Not universal-resolver compatible |
| R-147 reputation systems | PARTIAL | Trust engine (internal) | T-TC | No cross-party reputation / see R-218 |
| R-148 trust frameworks | PARTIAL | Issuer registry |  | No governance metadata (accreditation levels) / see R-230 |
| R-149 PDP | VERIFIED | OPA | G4 |  |
| R-150 PAP | VERIFIED | PAP with manifest and DB state | test_policy_deactivation_is_durable.py |  |
| R-151 PIP | VERIFIED | Yes, now with trust and session facts | test_pip.py |  |
| R-152/153 ABAC/PBAC | VERIFIED | Yes | G4 |  |
| R-154 JIT via scoped VCs | VERIFIED (equivalent) | JIT mandates (signed, bounded, single-use) | G6 | Mandate is a signed artifact, not a W3C VC |
| R-155 unified global session management layer | VERIFIED | Session Authority + SSS + PIP + session.rego | T-TC, E2E-E |  |
| R-156 Session Authority | VERIFIED | app/sessions/authority.py | T-TC TestSessionAuthority |  |
| R-157 AEM subscribes to SA updates | VERIFIED | Agent runtimes subscribe to the SSS push and fail fast locally | T-TC TestLocalSessionView, E2E-E (9 subscrib… | The IAM API's AEM reads the ledger rather than subscribing (it needs no push) |
| R-158 enhanced protocol adapters linked to glob… | VERIFIED | MCP sessions are revoked by the SA | T-TC | A2A has no long-lived session (per-envelope authorization) |
| R-159 SSS | VERIFIED (POC scale) | PostgreSQL ledger (authoritative) + Redis pub/sub (push) | T-TC | Not "distributed": single PostgreSQL / see §6 |
| R-160 OpenID SSF as an alternative | NOT IMPL |  |  | Not used / DEFERRED W3 (SSF transmitter for the SSS) |
| R-161 global logout flow | VERIFIED | SA → SSS → push → adapters → subsequent requests blocked; Phase 12 adds… | E2E-E, T-P12C |  |
| R-162 explicit verification | VERIFIED | Yes | G4 |  |
| R-163 JIT VCs expire with the task | VERIFIED | Mandates are bounded by time and uses | G6 |  |
| R-164 rapid revocation | VERIFIED | Kill switch measured at 145–250 ms end to end | E2E-E |  |
| R-165 data-centric security | PARTIAL | Resource-type scoping | G4 | No sensitivity labels / W3 |
| R-166 separate ephemeral and persistent domains | PARTIAL | Ephemeral identities are HELPER type, depth ≥ 1, with their own provena… | T-DI | Same DID method |

### 5. Applications (paper §5, pp. 35–60)

| Req | Status | Implementation | Evidence | Gap / planned |
|---|---|---|---|---|
| R-167 ANS capability query fields | PARTIAL | Capability, required credential types, organisation | test_ans_discovery.py | No protocol or semver range / W2 |
| R-168 resolver with own DID, verifiable respons… | NOT IMPL |  |  | Responses unsigned / W2 |
| R-169 registry contents | PARTIAL | DID, endpoint, capabilities, credentials | G3 | No PKI certificates |
| R-170 signed ANS records verified by the reques… | PARTIAL | The coordinator cross-checks endpoints against the DID Document instead | G3, E2E | No ansRecordSignature / W2 |
| R-171 discovery then fine-grained authz | VERIFIED | Discovery never authorizes; the PDP decides | test_ans_discovery.py, E2E |  |
| R-172 AEM interception with full context | VERIFIED | Yes | G4 | No sourceIpSegment in context |
| R-173 default-deny Rego | VERIFIED | Yes | test_pdp_opa.py |  |
| R-174 ANS tool-instance discovery | NOT IMPL |  |  | MCP tools are not in the ANS / DEFERRED W3 |
| R-175 JIT VC content | PARTIAL | Mandate binds agent, action, resource, uses, expiry | G6 | No tool DID or jobId |
| R-176 JIT in MCP transport metadata | NOT IMPL |  |  | MCP uses OAuth; JIT is a separate path / W3 |
| R-177 AEM verifies JIT at the tool | VERIFIED | Mandate verified in PIP, spent atomically | G6 |  |
| R-178 ANS-signalled requirements | NOT IMPL |  |  | DEFERRED (optional) |
| R-179/180 A2A IAM extension with VP and signatu… | VERIFIED | Signed envelope, DID sender id, VP-based credential check | G7 |  |
| R-181 role continuity / context-hijack preventi… | PARTIAL | Approval bound to request; workflow resumes under the same request id | E2E-C | No nested intent verification / W3 |
| R-182 DID as log subject | VERIFIED | agent_did on every event | E2E-G |  |
| R-183 synchronised timestamps | VERIFIED | DB clock plus monotonic seq | test_api.py |  |
| R-184 – R-189 log fields (ANSName, targets, req… | PARTIAL | Event type, resource, decision, policy id/version, request id | test_authorization_api.py | No ANSName or request-context SHA-256 / W2 |
| R-190 signed log entries | VERIFIED (scope stated) | Phase 12: per-entry HMAC at write (key derived from the keystore master… | T-AI (35 tests incl. modification, deletion,… | Not per-entry DID signatures by the actor; tail truncation together with all la… |
| R-191 DID-signed critical actions | PARTIAL | A2A payments are signed by the sender | G7 | Loan approvals are signed by the human authority, not the agent |
| R-192/193 payload signatures, end-to-end integr… | PARTIAL | A2A payload digest signed | G7 | Responses unsigned / W3 |
| R-194 MCP provenance chain | PARTIAL | Every MCP call audited with request id | G8 | Not a single linked chain / W2 |
| R-195 runtime behavioural monitoring | PARTIAL | Detector over audit events | T-TC | No output/semantic drift |
| R-196 PDP decision logs with cryptographic comm… | VERIFIED | Decision records are audit rows and therefore chained and checkpoint-si… | T-AI |  |
| R-197 ZKP audit | DEFERRED (no target) |  |  | Research |
| R-198/199 log retention and auto-expiry | NOT IMPL |  |  | W2 (operator policy plus a purge job) |
| R-200 access-controlled log redaction | PARTIAL | Audit read is role-gated | test_read_authorization.py | No field redaction / W2 |
| R-201 behavioural baselines per DID | PARTIAL | Per-DID windows (rate, denials) | T-TC | Fixed thresholds, not learned baselines |
| R-202 declared vs actual scope | PARTIAL | SCOPE_VIOLATION on attested-scope denials | T-TC | scopeOfBehavior not machine-evaluated / W2 |
| R-203 toolset / ANS query monitoring | PARTIAL | Specialists refuse out-of-toolset tools | E2E | Not a detector rule / W2 |
| R-204 VC presentation pattern monitoring | PARTIAL | UNVERIFIED_IDENTITY_CLAIM alerts | T-TC |  |
| R-205 communication graph monitoring | PARTIAL | Impact analysis lists A2A counterparties | T-TC (impact) | No detection rule / W3 |
| R-206 block and log scope creep | VERIFIED | PDP denies; detector raises SCOPE_VIOLATION | T-TC |  |
| R-207 anomalous JIT requests | IMPL-UNVERIFIED (rule untested end to end) | JIT_ESCALATION rule | T-TC (rule), test_jit_policy.py |  |
| R-208 counter-attestation | PARTIAL | Discovery filters by required credential | G3 |  |
| R-209 trust score inputs | PARTIAL | Policy violations, replays, scope, rate, delegation | T-TC | No peer feedback or ANS-anomaly inputs / W3 |
| R-210 risk-adaptive flow (SA → SSS → AEM → stri… | VERIFIED | REDUCED_TRUST in SSS; Rego escalation | T-TC |  |
| R-211 DID-referenced alerts with context | VERIFIED | Alerts carry DID, rule, evidence seqs | T-TC |  |
| R-212 surgical VC revocation | VERIFIED | Yes (per credential), and opt-in during containment | T-TC test_credentials_are_revoked_only_when_… |  |
| R-213 DID revocation reflected in ANS | VERIFIED | The SA sets the ANS entry to REVOKED immediately | T-TC, E2E-E |  |
| R-214 instantaneous global session invalidation | VERIFIED | Kill switch | T-TC, E2E-E (145 ms) |  |
| R-215 stale cached DIDs fail at discovery | VERIFIED | ANS never returns REVOKED; the coordinator re-discovers per step | E2E-E |  |
| R-216 forensics with blast radius | VERIFIED | /security/impact/{did}, frozen into the incident | T-TC test_impact_is_frozen_into_the_incident |  |
| R-217 incident clustering | NOT IMPL |  |  | W3 |
| R-218 decentralized reputation VCs | NOT IMPL |  |  | DEFERRED (optional extension) |
| R-219 billing and quotas | N/A (no billing domain) | Per-identity rate limits | test_rate_limiting.py | No billing |
| R-220 supply-chain attestations at registration | PARTIAL | Model hash in profile | T-DI | No SBOM/ModelCard VCs / W3 |
| R-221 dynamic coalitions | NOT IMPL |  |  | DEFERRED (optional extension) |
| R-222 ethical governance services via ANS | N/A (optional; no such service) |  |  |  |

### 6. Deployment and governance (paper §6, pp. 60–70)

| Req | Status | Technical control | Org owner needed |
|---|---|---|---|
| R-223 ephemeral lifecycle governance | PARTIAL | Bounds are enforced in code (depth, TTL, rate) | Approving the bounds |
| R-224 deployment model selection | VERIFIED (documented) | Centralized model chosen and justified |  |
| R-225 DID method governance | DEFERRED (EXT) | did:poc is local | A method steward |
| R-226 ANS registration authority | PARTIAL | Signed registration; identity must exist | Namespace authority |
| R-227 ANS dispute resolution | DEFERRED (EXT) |  | Arbiter |
| R-228 reserved namespaces | NOT IMPL (W3, config list) |  | Namespace authority |
| R-229 issuer accreditation | PARTIAL | Issuer registry (2 issuers) | Accreditation body |
| R-230 trust registries | PARTIAL | Issuer registry with DIDs | Governance metadata |
| R-231 VC schema governance | PARTIAL | REQUIRED_CLAIMS per type in code | Schema board |
| R-232 Agent ID lifecycle policies | PARTIAL | Suspend vs revoke vs terminate are separate operations | Renewal and re-attestation cadence |
| R-233 policy authorship and approval | PARTIAL | Policies in git with version and owner in the manifest | Multi-party approval workflow |
| R-234 policy-as-code | VERIFIED | Rego in git, unit-tested against real OPA |  |
| R-235 emergency override with review | VERIFIED (technical part) | Containment requires justification; reinstatement requires a review, a different principal and… | Review board |
| R-236 policy harmonisation | DEFERRED (EXT) |  | Federation partners |
| R-237 IR playbooks | PARTIAL (documented; not rehearsed; owner EXT) | OPERATIONS_RUNBOOK.md §4 key compromise, §5a audit-integrity response, §5b kill-switch playboo… | Playbook ownership and rehearsal |
| R-238 key management governance, HSM | BLOCKED (EXT) | Rotation for approval and JIT keys | HSM procurement |
| R-239 audits and pen-testing | BLOCKED (EXT) |  | Independent tester |
| R-240 vulnerability disclosure | PARTIAL | SECURITY.md (Phase 12): private reporting route, scope, secrets rule | Named owner and response SLA |
| R-241 cross-environment governance | DEFERRED (single environment) |  |  |
| R-242 DPIA | BLOCKED (EXT) | Data inventory in this report | DPO |
| R-243 data minimisation | VERIFIED | Specialists return findings, not records; the coordinator receives no customer data at claim | T-LW, E2E-A |
| R-244 bias review | BLOCKED (EXT) |  | Ethics owner |
| R-245 ethical oversight | BLOCKED (EXT) |  | Board |
| R-246 change management | PARTIAL | Git history, policy versions | Process owner |
| R-247 standards liaison | N/A (POC) |  | Owner |
| R-248 on-chain vs off-chain design | N/A (centralized model) | No ledger |  |

### 7. Security considerations and MAESTRO (paper §7, pp. 71–75)

| Req | Status | Implementation | Evidence |
|---|---|---|---|
| R-249 MAESTRO analysis | VERIFIED (document) | Seven-layer matrix with residual risk | report §5 |
| R-250 impostor with valid keys / liveness | DEFERRED (research; paper's own open problem) |  |  |
| R-251 resolver pinning, DID Document validation | PARTIAL | Single registry; endpoint cross-check | G3 |
| R-252 nonce-bound, time-limited VCs | VERIFIED | Single-use presentation challenges | test_presentation_replay.py |
| R-253 rate-limit ephemeral spawning | VERIFIED | Hard limit plus SPAWN_BURST rule | T-DI test_spawn_rate_is_bounded |
| R-254 limit re-delegation chains | VERIFIED | Max depth | T-DI test_re_delegation_depth_is_bounded |
| R-255 prompt guardrails | NOT IMPL (W3) |  |  |
| R-256 dataset integrity | N/A (no training pipeline) |  |  |
| R-257 encryption at rest for models | PARTIAL | Keys encrypted at rest | test_identity_crypto.py |
| R-258 defence in depth | VERIFIED | Layered: guard → PDP → AEM → grant → SSS | G9 |
| R-259 separation of duties | VERIFIED | Maker-checker; contain vs reinstate | E2E-C, E2E-E |
| R-260 configuration drift | VERIFIED | PAP drift report; reconciler | test_policy_deactivation_is_durable.py |
| R-261 preventative, detective and corrective controls | VERIFIED | All three exist | this matrix |
| R-262/263 red teaming, chaos engineering | BLOCKED (EXT) |  |  |
| R-264 trust boundary validation | VERIFIED | Security matrices | test_*_security_matrix.py |
| R-265 data leakage | PARTIAL | Findings minimisation | T-LW |
| R-266 plugin/tool lateral movement | VERIFIED | Closed tool registry; AEM-only path | test_aem_enforcement.py |
| R-267 identity abuse simulation | VERIFIED | Replay, spoof and forged-claim tests | T-TC, test_a2a_replay.py |

### 8. Contributions, KPIs and future work (paper §8–§9, pp. 76–83)

| Req | Status and note |
|---|---|
| R-268 end-to-end lifecycle | VERIFIED: birth (provision/spawn), operation, containment, expiry, termination |
| R-269 least function | PARTIAL: toolset is enforced by specialists, not by the PDP (W2) |
| R-270 context-based access control | VERIFIED |
| R-271 cross-protocol propagation | VERIFIED: one PDP behind API, MCP and A2A; SSS push |
| R-272 credentials vs trust frameworks | PARTIAL (issuer registry) |
| R-273 SA override even for self-controlled DIDs | VERIFIED: containment needs no cooperation from the agent |
| R-274 three-level verifiability | PARTIAL: identities and claims yes; actions only for A2A |
| R-275 provenance answer | VERIFIED: who/what/when/authority via audit plus impact |
| R-276 – R-284 KPIs | PARTIAL: authorization latency and revocation time are measured (latency_ms, containment_ms). No KPI dashboard (W2) |
| R-285 – R-317 research and future work | DEFERRED with no POC target; the paper itself lists them as open research. Two exceptions: R-311 management UIs (PARTIAL: 13-page console incl. the Phase 12 audit-integrity, transition-history, containment and reinstatement views and idempotent submission — f… |

### 9. Blueprint workflow (BP)

| Step | Status | Evidence |
|---|---|---|
| 1 customer applies (via bank employee) | VERIFIED | E2E-A |
| 2 Keycloak authenticates the human | VERIFIED | E2E-F, G5 |
| 3 coordinator receives and orchestrates | VERIFIED | E2E-A |
| 4 discovery via ANS | VERIFIED | E2E-A (5 capabilities, 6 agents) |
| 5–9 KYC, risk, credit, documents, fraud | VERIFIED (simulated adapters) | E2E-A, T-LW |
| 10 agents request only authorized resources | VERIFIED | T-LW TestSpecialistBoundaries |
| 11 PDP evaluates | VERIFIED | E2E-G |
| 12 AEM enforces | VERIFIED | E2E-A ("every step executed through the AEM") |
| 13 high-risk triggers HITL | VERIFIED | E2E-C, E2E-D |
| 14 enterprise services via the MCP gateway | PARTIAL: workflow specialists use the AEM directly; the MCP gateway fronts the same AEM but the workflow does not route through it (W2) |  |
| 15 core banking, LMS, document store integrated | SIMULATED adapters (labelled simulated: true). Phase 12: LMS state (applications, documents, workflow queue, transitions) is DURABLE in PostgreSQL with leases, fencing tokens, at-most-once decisions … |  |
| 16 coordinator aggregates | VERIFIED |  |
| 17 decision communicated | VERIFIED (customer_message) |  |
| 18 auditable | VERIFIED (E2E-G) |  |
| Kill-switch panel (architecture image) | VERIFIED (E2E-E) |  |

## 2(b) Per-phase summary

Sources: PHASE_STATUS.md (PS), PHASE_9_RELEASE.md (P9), PHASE_10_SECURITY_ASSESSMENT.md (P10), PHASE_10_CLOSURE_AND_PHASE_11.md (P10C), FRAMEWORK_COMPLETION_REPORT.md (FCR), PHASE_12_FINAL_REPORT.md (P12), PHASE_13_PLAN.md / PHASE_13.md (P13). Per-phase dates are sparse in the docs; git: Phases 1–7 committed 2026-10-22 (`8e1ce6e`), Phases 8–10 and 10–12 both committed 2026-11-11 (`6dcdcba`, `29d34c0`); Phase 13a + Command Center + redesign uncommitted.

| Phase | Problem → objective | Deliverables (as documented) | Gate / test counts | Dates in docs | Known limitations (as documented) |
|---|---|---|---|---|---|
| 1 | Agents need real identities | Agent runtimes (5→7→9 processes), registry, `did:poc` DIDs, Ed25519 agent-held keys, DID Documents, PostgreSQL/Alembic, lifecycle, audit, Identity Lab API+CLI, real Ollama LLM calls | G1 12/12; baseline suite Ph1–3 = 247 | baseline 2026-08-30 | `did:poc` not a registered method; keystore not HSM; audit ingest unauthenticated (closed Ph5) |
| 2 | Claims about agents must be verifiable | VC issuer (2 authorities), verifier (8 checks), status/revocation, expiry, presentations with holder proof; "HARDENED" | G2 30/30 | S-1..S-3 audit 2026-08-30 | Presentations replayable (closed Ph10); status endpoint not Bitstring list |
| 3 | Agents must find each other without endpoint tables | ANS: signed registration, capability + credential-aware discovery, heartbeats, ranking, coordinator LLM capability resolution, endpoint cross-check vs DID Doc | G3 40/40 (2026-09-21); 33 when LLM section self-skips | blocked 2026-09-18 by memory | S-4 heartbeat unauthenticated (HIGH, fixed 4.5); ANS reads unauthenticated (still true: console calls them without token) |
| 4 | Credentials ≠ authorization; need PDP/AEM | OPA 1.20.1 + Rego (5 modules, deny-overrides, default deny), PIP, PAP, AEM enforced tool boundary, purpose-bound decisions; OPA median 11.86 ms | G4 31/31; +127 tests | plan 2026-08-28 | Authorization API unauthenticated (closed 4.5); PIP cost linear in credentials (fixed Ph10 closure: 2.37 s→0.23 s); no decision caching |
| 4.5 | Control plane open (S-4/5/6) | Signed control-plane requests (Ed25519 proof, nonce, replay index), administrator principals, separate control-plane Rego package, OPA admin on loopback, fail-closed | G4.5 46/46; +66 | plan 2026-08-30 | — |
| 5 | High-risk actions need humans; S-7 | Keycloak 26 OIDC humans, approval request+UI, signed bound single-use approval artifact re-evaluated by PDP, loan demo; LOAN_OFFICER/IAM_ADMIN/AUDITOR separation | G5 67/67 → 68/68 (split check, Ph7); +127 | — | SAML not demonstrated; token in sessionStorage (moved to memory 5.5) |
| 5.5 | HITL hardening | Amount bands in Rego, amount in binding, dual control (DB-enforced), maker-checker, approval key rotation, in-memory token, SSE approval updates | G5.5 110/110; +97 | plan 2026-08-30; env note 2026-09-16 | Console token not XSS-protected (needs BFF); MACHINE_ADMIN not a realm role |
| 6 | Temporary, bounded authority | JIT mandates: signed, time/use-bounded, policy-capped, revocable, every use re-decided; separate signing key; found & closed Phase-4 gap (`credential_state.rego` v2: suspended agent) | G6 113/113 (intermittent 112/113 → fixed Ph9); +192 | 2026-09-18/21 | Mandate opt-in; uses/status DB state unsigned; rotation compensating not transactional |
| 7 | Agent-to-agent payments | Signed A2A envelope, receiver binding ×3, exactly-once execution, 4-way amount reconciliation, PAYMENT_OFFICER role + dual control | G7 132/132; +267 (suite 1,123) | — | No agent key-rotation operation; single currency; offline receiver cannot be submitted; payments in-memory fixtures |
| 8 | Tool access over MCP | MCP 2025-06-18 subset gateway; OAuth 2.1 `private_key_jwt` with agent's own Ed25519 key (azp = DID); `tools/list` ≠ permission; same AEM/PDP; payments not over MCP | G8 38/38 (2026-10-24); +94 | — | No third-party MCP interop test; plaintext HTTP; tool args unredacted; no rate limiting (Ph10) |
| 9 | Integration & release readiness | 7 cross-phase E2E scenarios, live anonymous probe 11/11 refused, route-table assertions; fixed 3–4 defects (prod plaintext URLs HIGH; policy deactivation reverting in 15 s HIGH; MCP provisioning HIGH; gate header LOW) | P9 E2E **36/36**; suite 1,272/1,272; +55 | sweeps 2026-10-22, 2026-11-03 | 8 open: HIGH unauthenticated reads; MEDIUM CORS hard-coded, no rate limit, replayable presentations; LOW Redis unused, seeding accumulates, setup steps not in startup, demo data served. "NOT production-ready" |
| 10 | Close Phase 9 findings | 26 read routes guarded (7 read ops → roles), Redis sliding-window rate limit (fail-closed prod, identity before IP), CORS config, single-use challenge ledger, Redis now required | suite 1,394 at FCR start; P10C: 1,520 passed/1 skip; gates 12,30,33,31,46,68,110,113,132,38,**35** | 2026-11-11 | No independent review; TLS/secrets operator's; demo users in realm; read authz domain- not row-scoped; no mTLS; no DR/RPO/RTO/load/monitoring |
| Framework completion (unnumbered) | Bring POC up to CSA framework | Trust & risk engine; 9 rule-based anomaly detectors; Session Authority + SSS (PG ledger + Redis push) + kill switch; delegated identities (sub-agent/ephemeral/fork); Agent ID profile with SHA3-256 model hash; end-to-end loan workflow with 6 specialists (simulated adapters); 2 console tabs; defects D-1..D-6 | suite 1,394→1,496 (+44 T-TC, +24 T-DI, +34 T-LW); loan E2E 33/33; kill switch 121–250 ms | 2026-11-11 | "not production-ready"; collusion, ML, ZKP, token exchange, DPoP not built; audit not tamper-evident (closed Ph12); in-memory workflow (closed Ph12) |
| 10 closure | Gate/detector interference | A1 detector cursor suspended when off; A2 rate limiter keyed on identity; gates honour Retry-After; PIP credential-history speed-up | 1,520/0/1; 11 gates pass; loan E2E 33/33; console 31/31 | 2026-11-11 | Audit not tamper-evident; gates attack as risk-001; agent CORS hard-coded |
| 11 | Console was 2 tabs | Complete `frontend/` rebuild, 13 pages; `/console/overview,/health,/mcp`; fixed: `/hitl/config` behind auth (no one could log in), SSE broken by Ph10 | console e2e 31/31; FCR "Phase 11 final 1,521 collected / 1,520 / 1 skip" | 2026-11-11 | No live push for counts; no policy editor; no agent-registration UI |
| 12 ("final numbered phase") | Containment & hardening gaps | P12-1..4 approvals cancelled on containment, reinstatement revalidation; tamper-evident audit (HMAC + SHA-256 chain + Ed25519 checkpoints, append-only trigger, standalone verifier); durable loan workflow in PG (leases, fencing, idempotency); CORS config for API/ANS/9 agents; delegation-chain enforcement (`session.rego` v2); console: 5 integrations; P12-5..P12-11 defects | T-AI 35, T-P12C 15, T-ST 12, T-DW 23, T-CORS 20; RT12 18/18; gates all 11 (Ph3 = 33, 7 not run); loan E2E 33/33; suite 1,613/1,612/0/1 → final **1,615 passed/0/1 skip**; UI 57/57 + 31/31; redesign 41/41 | 2026-11-11 | Host/key compromise High (no HSM); audit ~2 s deletion window & tail truncation need external checkpoint; no independent review; rule-based detection; single instance, no load test; demo fixtures in memory; 710,340 legacy audit rows outside coverage |
| 13 (plan) | Remove all simulated banking data | Workstreams A KYC/sanctions, B internal credit history, C fraud signals from data, D affordability on verified income, E double-entry ledger & payments, F delete fixtures, G seed via real APIs, H console pages, I docs; milestones 13a–13d | — | PROPOSED; URLs checked 2026-11-24 | DPDP Act 2023 exposure; ~40 test files to migrate |
| 13a (done, uncommitted) | Customers, KYC, sanctions | `customers`, `kyc_documents` (magic-byte typed, ≤5 MB, SHA-256), reviews, UN + OFAC SDN list download & Jaro-Winkler screening (≥0.88), KYC_OFFICER role, maker-checker in Rego (`cp-kyc` v1) + service + DB CHECK; fixed 2 realm-import defects (Keycloak would not start; humans locked out) | `phase13a_gate.py` **43/43** (2026-11-24); test_kyc_units 46, test_kyc_api 36; non-LLM suite **1,715 passed** | 2026-11-24 | No identity proofing (UIDAI/CKYC); no PAN check char; no PEP list; individuals only; workflow still uses simulated adapters until 13c; no console pages |
| 13b / 13c / 13d | Ledger & credit / rewire workflow & delete fixtures / console+docs | — | — | **Not started** | — |

## 2(c) Threat / finding tables

**S-1..S-7** (PHASE_STATUS.md:45-53; audit `PHASE_2_3_AUDIT.md` 2026-08-30): S-1 verifier ignored `proofPurpose` LOW FIXED · S-2 presentation `domain` not enforced MEDIUM FIXED · S-3 `presentation_id` always NULL LOW FIXED · S-4 ANS heartbeat unauthenticated HIGH FIXED (4.5) · S-5 authorization/policy-admin APIs unauthenticated HIGH FIXED (4.5) · S-6 `/agents/{id}/sign`, `/identity/sign` signing oracles HIGH FIXED (4.5) · S-7 identity control plane unauthenticated HIGH FIXED (5). (PS Phase 3 section still carries "S-4 … HIGH — DEFERRED" heading at PS:803 — stale.)

**Phase 9 open findings (P9 §4) → Phase 10 status (P10 §1):** HIGH unauthenticated read API → FIXED · MEDIUM no rate limiting → FIXED · MEDIUM hard-coded CORS → "FIXED" (agents/ANS actually closed in Ph12) · MEDIUM replayable presentations → FIXED · LOW Redis unused → RESOLVED · LOW seeding accumulates credentials → *not carried into P10 table* · LOW setup steps not part of startup → *not carried* · LOW demo data served → *not carried*. P10 adds: TLS not configured (Operational, REQUIRES OPERATOR CONFIG), Keycloak dev mode (same), backup/key rotation (DOCUMENTED), **no independent review (UNRESOLVED)**. **Phase 9 defects fixed:** prod accepted plaintext URLs HIGH; policy deactivation silently reverted in 15 s HIGH; MCP provisioned for no real agent HIGH; Phase 8 gate missed header LOW.

**Phase 10 new findings (P10 §9):** challenge spend before domain check MEDIUM FIXED; gates signed query string LOW FIXED; rate limiting throttles suite Informational ACCEPTED. **Residual risk (P10 §10):** no independent review UNRESOLVED; TLS/certs/secrets REQUIRES OPERATOR; demo users REQUIRES OPERATOR ACTION; mTLS ACCEPTED RISK; row-level read authz ACCEPTED; MCP interop UNVERIFIED; DR/RPO/RTO UNVERIFIED; load/failover UNMEASURED; log aggregation/metrics/alerting NOT IMPLEMENTED; legal non-repudiation NOT PROVIDED; tool args unredacted ACCEPTED; honest-operator assumption ACCEPTED.

**FCR defects D-1..D-6** (agents' unsigned startup GET; no service endpoint on provisioning; detector replayed months of traffic and auto-contained a healthy agent; contained agent never re-registered; rate-limited outcome left workflow IN_PROGRESS; SSS state name 37 chars > 32 column). **FCR §4** 10 new-surface threats each with control + test (forged victim DID, asserted trust score, Redis outage, contain+reinstate by one operator, child escalation, degraded parent spawning — MAESTRO T5 #3, replayed coordinator instruction, confused deputy, data accumulation, unauthenticated submission). "No unresolved critical defect is known."

**Phase 10 closure / 11:** A1 detector cursor replay; A2 rate limiter never keyed on identity; gates vs 429; PIP re-verified 476 credentials (2.4 s/decision); rate-limited decision failed workflow; keystore paths; `/hitl/config` behind `approval_read` (no human could sign in); SSE broken; misleading console header.

**Phase 12 P12-1..P12-11:** 1 approved-unspent approval survived containment; 2 pending approval approvable during incident; 3 cascade-contained child reinstatable before parent; 4 reinstatement skipped key/expiry check; 5 lazy genesis left in-flight seq uncovered; 6 coordinator-001 auto-contained after credential lapse (88 CREDENTIAL_EXPIRED retries); 7 maker-checker silently skipped when officer unknown (now fail-closed); 8 delegated child kept working when parent suspended/expired; 9 gate harness killed wrong PID (one restart-test pass "without a real restart" discarded); 10 refused reinstatement unstructured; 11 test suite pushed SSS lockouts on the live Redis channel. Residual risks P12 §6 items 0–8 (Redis push trust; host/key compromise **High**; audit windows **Medium**; no independent review; rule-based detection; single instance/no load test; demo fixtures in memory; gates attack as risk-001; 1-hour demo credentials).

**MAESTRO**: present — FRAMEWORK_COMPLETION_REPORT.md §5 (7 layers L1–L7 + cross-layer, 27 threat rows with attack surface, mitigation, evidence, missing, residual; two residuals **High**: L4 IAM infrastructure compromise, L6 IAM key compromise; L5 audit tampering lowered High→Medium by Phase 12); traceability R-249 "VERIFIED (document)". References "Table 5 #1–#7" of the paper. **OWASP (Agentic / LLM Top 10): absent** — no occurrence of "OWASP" in any `.md`. **MITRE ATLAS: absent** — no occurrence of "ATLAS" or "MITRE".

## 2(d) BLOCKED_EXTERNAL / DEFERRED / open items (as documented)

| Item | Req | Disposition | Source |
|---|---|---|---|
| Independent security review, pen test, red team, chaos | R-239, R-262/263 | BLOCKED_EXTERNAL | FCR §13, P12 §4, traceability |
| HSM/KMS (key custody governance) | R-238, R-144, R-47 | BLOCKED_EXTERNAL; `KeyStore` interface ready; procedure in PRODUCTION_DEPLOYMENT.md | P12 §4 |
| TLS / mTLS certificates, micro-segmentation | R-57, R-102 | BLOCKED_EXTERNAL (R-57 row says "DEFERRED (EXT: needs a PKI)"; mTLS "accepted risk, trusted segment" in P10) | FCR §13 |
| DPIA; bias & ethics review; ethical oversight | R-242, R-244, R-245 | BLOCKED_EXTERNAL (DPO, ethics owner, board) | |
| Production infrastructure, backup/DR rehearsal, load test | R-22, R-48, R-285 | BLOCKED_EXTERNAL; load test "NOT PERFORMED" | FINAL_DEMO §F |
| LDAP attribute seeding | R-35 | BLOCKED (EXT) | |
| DID method / ANS dispute / policy harmonisation / cross-env | R-225, R-227, R-236, R-241 | DEFERRED (EXT / single environment) | |
| Toolset & scopeOfBehavior in PDP | R-75, R-77, R-269 | DEFERRED (no target) | FCR §13 |
| Signed ANS responses, ANSName, semver | R-139/140/167/170, R-168 | DEFERRED / NOT IMPL | |
| Route workflow through MCP gateway | BP-14 | DEFERRED (PARTIAL) | |
| ARCHIVED state, ownership transfer | R-74, R-05 | DEFERRED | |
| KPI dashboard | R-276–284 | DEFERRED | |
| RFC 8693 token exchange; DPoP | R-120–122, R-18 | DEFERRED | |
| Collusion / communication-graph rules | R-55, R-205 | DEFERRED | |
| OpenID SSF transmitter | R-160 | DEFERRED (optional) | |
| ML anomaly detection, ZKP, liveness, NL policy | R-124, R-106/138/197, R-250, R-111 | Research; not built | |
| Prompt guardrails | R-29, R-255 | NOT IMPL (W3 lapsed) | |
| Log retention/expiry; field redaction | R-198/199, R-200 | NOT IMPL / PARTIAL | |
| Vulnerability-disclosure owner & SLA | R-240 | PARTIAL (SECURITY.md exists; no named owner, SLA, timeline) | SECURITY.md |
| IR playbook rehearsal | R-237 | PARTIAL (documented, not rehearsed) | |
| Phase 3 LLM-routing checks (7) + live LLM test | — | NOT RUN (host memory: llama3 needs 4.6 GiB) | P12 §5 |
| Phase 13b/13c/13d | — | Not started; simulated adapters remain | PHASE_13.md |

## 2(e) Historical test and gate totals

| When | Backend suite | Source |
|---|---|---|
| Ph1–3 baseline (2026-08-30) | 247 | PHASE_1_3_BASELINE |
| +Ph4 127, +4.5 66, +5 127, +5.5 97, +6 192, +7 267 | 1,123 after Ph7 | PS:61-63 |
| Ph8 +94, Ph9 +55 | **1,272/1,272**, 0 skip | P9 §6, PS |
| Framework-completion start (Ph10 tests added) | 1,394/1,394 | FCR §1/§11 |
| "Phase 10 final (before the console)" | 1,496/1,496 | FCR §11 |
| Ph10 closure / Ph11 | 1,520 passed / 1 skip (1,521 collected) | P10C, FCR §11 |
| Ph12 §5 | 1,613 collected · 1,612 passed · 1 skip | P12 §5 |
| Ph12 final (after console) | **1,615 passed / 0 / 1 skip** | P12 §9 |
| Ph13a | 1,715 passed (non-LLM, before one regression test) | PHASE_13 |

| Gate | Counts over time |
|---|---|
| G1 identity | 12/12 |
| G2 credentials | 30/30 |
| G3 ANS | 40/40 (2026-09-21, PS, P9, README) → 33 executed, 7 LLM checks skipped (P10C, FCR, P12) |
| G4 / G4.5 | 31/31 / 46/46 |
| G5 / G5.5 | 67/67 → 68/68 / 110/110 |
| G6 / G7 / G8 | 113/113 / 132/132 / 38/38 |
| Phase 9 E2E | **36/36** (PS, P9, README) → **35/35** (P10C, FCR §11, P12 §5) — difference unexplained |
| Phase 9 live anonymous probe | 11/11 refused |
| Loan workflow E2E | 33/33 (normal profile) |
| RT12 live restart | 18/18 |
| Phase 13a gate | 43/43 (2026-11-24) |
| Console browser | 31/31 → 41/41 (redesign); Phase 12 UI 57/57; command_center_e2e: no result |
| Sweeps | first nine green 2026-10-22; G8 2026-10-24; all eleven 2026-11-03; final 2026-11-11 |

## 2(f) Contradictions and over-strong claims

**Contradictions between docs**
1. **"Final phase" vs Phase 13.** P12:3 "Final numbered phase. No Phase 13 is planned"; FCR §13 "there is no further numbered phase"; traceability "Phase 12 is the final implementation phase" — yet PHASE_13_PLAN.md and PHASE_13.md (13a done 2026-11-24) exist (uncommitted).
2. **PHASE_STATUS naming vs reports.** PS table (lines 6-21) ends at Phase 10 + unnumbered "Framework completion"; no rows for 11, 12, 13 (Phase 12 appears only as a late section, PS:877). PS:23-27 maps "original Phase 11 (kill switch)", "trust/anomaly half of original Phase 10", "original Phase 12 frontend scope is PARTIAL" — while P10C names **Phase 11 = Operations Console** and P12 = containment/hardening. PS:129-133 still says "Next: W1–W3 targets … Phase 10 was the final hardening phase". PS self-describes as "single source of truth".
3. **Original 12-phase plan vs actual.** ARCHITECTURE.md: SSS "Phase 9", BANKING WEB APP "Phase 12", Redis "reserved for the SSS (Phase 9); unused today", 7 agents on 9001-9007, "Built today: runtimes, identities, credentials, ANS". SECURITY_MODEL.md: detection "10", containment/kill switch "11", human OIDC "12", presentation replay "9", telemetry forgery "7"; principles table titled "Phase 1 reality"; "Everything is unauthenticated through Phase 3". Actual: SSS/kill switch in framework completion; OIDC in Phase 5; replay fixed Phase 10. Both docs never updated.
4. **README.md banner** "Status: Phases 1, 2 and 3 complete … Authorization, tools, sessions and the kill switch … are **not** implemented" contradicts its own later Security notes (Phases 4–10) and all reports; README says 5 / 7 / 8 agent processes and "all 1272" tests; other docs: 9 agents, 1,615 tests. README documentation table describes HITL_READINESS.md as "design only".
5. **Gate counts:** G3 40/40 vs 33; Phase 9 E2E 36/36 vs 35/35 (§2e).
6. **Phase 9 test arithmetic:** P9 §6 "Phase 9 added 55 tests: 29 + 17 + 9" and, same section, "Phase 8's 94 tests plus Phase 9's 46".
7. **Phase 9 → 10 finding sets differ**: three Phase 9 LOW findings disappear without a recorded status; P10 verdict says "Three of the four Phase 9 MEDIUM/operational findings are closed" while its table marks all four MEDIUM FIXED.
8. **CORS:** P10 "Hardcoded CORS — FIXED" vs FCR §1 "Still hard-coded in the agent processes" vs P12 baseline "Agents/ANS hard-code CORS … also ans/service.py (not previously reported)".
9. **FCR internal staleness**: §7 "Not tamper-evident", §9 vulnerability disclosure "NOT IMPL (W1)", §10 "In-memory loan applications and workflow queue" — superseded by Ph12 (only §13/§14 updated; header says older sections are "historical record").
10. **Lapsed targets**: traceability rows still state W1/W2/W3 (2026-11-16/23/30) after those dates; preamble re-labels them DEFERRED (no target).
11. **Kill-switch timing** quoted as 145 ms / 145–250 ms (traceability R-164, FCR §7), 121–250 ms (FCR §11), ~150–270 ms (FINAL_DEMO_GUIDE).
12. **Chronology compression**: Phase 10 closure, framework completion, Phase 11, Phase 12 §5, Phase 12 console integration and the redesign are all dated 2026-11-11; FCR §11 lists "Phase 10 final (before the console) 1,496" after a "baseline before this increment 1,394", making the Phase-10 vs framework-completion ordering ambiguous.
13. **Uncommitted work described as done**: OPERATIONS_CONSOLE "Visual design" + 41/41, P12 redesign addendum ("visual-only … no page logic, no backend"), PHASE_13 13a, Command Center — all only in the working tree. The redesign claim conflicts with the same working tree adding backend routes/policy (`loan_execution_read`, `/console/telemetry`) and Workflow.tsx logic; code comments label the Command Center "Phase 12" but no Phase 12 doc mentions it.
14. **Screenshots vs names**: 70/71 command-center PNGs show FAILED workflows, not approved/awaiting (§1.5).
15. **Phase 13 plan vs 13a**: plan says sanctions refresh via "an IAM_ADMIN route"; 13a gives it to KYC_OFFICER / machine `sanctions_admin`.
16. **FINAL_DEMO_GUIDE** §E "Naming service page → ask the coordinator" — not in the current console.

**Claims stronger than the evidence**
- P12 §9 "every in-scope requirement implemented and verified" / FCR "implements the paper's four core layers end to end" vs 78 PARTIAL + 20 NOT IMPL + 11 DEFERRED rows.
- VERIFIED qualified by documentation or narrowed scope: R-249 MAESTRO "VERIFIED (document)", R-224 "VERIFIED (documented)", R-261 evidence "this matrix", R-66 "VERIFIED (POC method)", R-141 "(centralized)", R-133 "(own protocol)", R-154 "(equivalent)", R-159 "VERIFIED (POC scale)" while its gap says not distributed, R-190 "VERIFIED (scope stated)", R-235 "(technical part)", R-101 "(rule-based)".
- FCR §11 lists G3 as "33/33" (pass) although 7 checks did not run; P12 §5 correctly says "skipped — not passed".
- R-311 management UIs cites UI12 57/57; command-center tests have no recorded result and its screenshots show failed runs.
- "Nothing in it is mocked" (FINAL_DEMO_GUIDE) alongside six SIMULATED banking adapters and INJECTED browser checks (both disclosed elsewhere).
- OPERATIONS_CONSOLE "Revoke (IAM_ADMIN)" on JIT not backed by any human Rego rule.
- All assurance self-produced: "No independent security review" (P10, P12 §6.3) — docs are explicit about this; no OWASP/ATLAS mapping exists despite MAESTRO-only threat coverage.
- Honest-limits statements are generally strong and consistent: "NOT production-ready" (P9, P10, FCR, P12, SECURITY.md); tamper-evident ≠ immutable; 710,340 legacy audit rows outside coverage.
