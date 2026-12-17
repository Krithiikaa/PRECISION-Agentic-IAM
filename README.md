<div align="center">

# PRECISION · Agentic IAM

### Zero-trust identity and access management for autonomous AI agents

**Every agent gets a cryptographic identity. Every action gets a policy decision.<br/>
Every high-risk step gets a human. Every decision leaves a tamper-evident trail.**

![Python](https://img.shields.io/badge/Python-3.11--3.13-3776AB?logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-control_plane-009688?logo=fastapi&logoColor=white)
![OPA](https://img.shields.io/badge/OPA-Rego_policies-7D9199?logo=openpolicyagent&logoColor=white)
![Keycloak](https://img.shields.io/badge/Keycloak-OIDC-4D4D4D?logo=keycloak&logoColor=white)
![PostgreSQL](https://img.shields.io/badge/PostgreSQL-ledger-4169E1?logo=postgresql&logoColor=white)
![React](https://img.shields.io/badge/React_19-console-61DAFB?logo=react&logoColor=black)
![Tests](https://img.shields.io/badge/tests-1%2C715_passing-2ea44f)
![Status](https://img.shields.io/badge/status-POC_·_Phase_13a-orange)

[Architecture](#-interactive-architecture) ·
[How a request is decided](#-how-every-request-is-decided) ·
[Loan workflow](#-end-to-end-loan-workflow) ·
[Phases](#-build-phases) ·
[Features](#-features) ·
[Use cases](#-where-it-can-be-used) ·
[Roadmap](#-the-futuristic-approach) ·
[Quickstart](#-quickstart)

</div>

---

## 🧭 What this is

PRECISION is a working proof of concept of **identity and access management for
multi-agent AI systems**, built around a retail-banking loan journey.

Nine AI agents run as nine separate OS processes. Each one has its own Ed25519
key pair, its own DID Document, verifiable credentials issued by an authority
it cannot impersonate, and an LLM-backed runtime. The agents find each other
through a signed Agent Naming Service, and **every action they take is
authorized by a Policy Decision Point evaluating Rego in OPA**. High-value
decisions pause for a human who signs in through Keycloak and signs the
approval. That approval is evidence that the PDP re-evaluates, never an
automatic ALLOW. If an agent misbehaves, a trust engine lowers its score and a
kill switch contains it across every protocol in about 120 to 250 ms.

> **What "real" means here.** An agent is a running process that receives tasks,
> calls an LLM, keeps state, holds a private key and signs its own output. It is
> not a database row or a canned JSON response. Every gate runs against a live
> PostgreSQL, a live OPA, a live Keycloak and live agent processes, and none of
> them can be satisfied by a substitute.

---

## 🗺 Interactive architecture

GitHub renders the diagrams below natively: hover over one and use the controls
to **zoom and pan**. Nodes carry links to their source folders. Where the
renderer allows clicks (for example the Mermaid Live Editor, or an IDE preview)
they open the code; on GitHub itself, use the
[component map](#component-map) under the diagram.

```mermaid
flowchart TB
    %% ───────── Humans and channels ─────────
    subgraph HUM["👥 Humans"]
        direction LR
        LO["Loan Officer"]
        KO["KYC Officer"]
        PO["Payment Officer"]
        IA["IAM Admin"]
        AU["Auditor"]
    end

    KC["🔐 Keycloak<br/>OIDC identity provider<br/>realm: agentic-iam"]
    UI["🖥 Operations Console<br/>React 19 + Vite<br/>13 views + live Command Center"]

    %% ───────── IAM control plane ─────────
    subgraph CP["🛡 IAM Control Plane · FastAPI :8000"]
        direction TB
        GUARD["ControlPlaneGuard<br/>Ed25519 proof of DID control<br/>or OIDC bearer token"]

        subgraph L1["Layer 1 · Identity and trust"]
            direction LR
            REG["Agent Registry<br/>DID + Agent ID profile"]
            VC["VC Issuer / Verifier<br/>status + revocation"]
            DEL["Delegation<br/>sub-agent · ephemeral · fork"]
        end

        subgraph L3["Layer 3 · Authorization"]
            direction LR
            PDP["PDP<br/>Policy Decision Point"]
            PIP["PIP<br/>credentials · approvals · mandates<br/>trust · session facts"]
            PAP["PAP<br/>signed policy admin"]
            HITL["HITL Authority<br/>signed single-use approvals"]
            JIT["JIT Authority<br/>time + use-bounded mandates"]
        end

        subgraph L4["Layer 4 · Enforcement and sessions"]
            direction LR
            AEM["AEM<br/>Agent Enforcement Module<br/>API · MCP · A2A funnel here"]
            SA["Session Authority<br/>kill switch + reinstatement"]
            SSS["Session State Synchronizer"]
        end

        subgraph MON["Monitoring"]
            direction LR
            AUD["Tamper-evident audit<br/>hash-chained trail"]
            ANOM["Anomaly detector<br/>9 deterministic rules"]
            TRUST["Trust engine<br/>TRUSTED · REDUCED · UNTRUSTED"]
        end

        subgraph BIZ["Business services"]
            direction LR
            WF["Loan workflow runner<br/>durable state + execution stream"]
            KYC["Customers · KYC · Sanctions<br/>maker-checker enforced"]
            MCPG["MCP gateway<br/>OAuth 2.1 private_key_jwt"]
            A2A["A2A service<br/>signed envelopes · exactly-once"]
        end
    end

    OPA["⚖ Open Policy Agent<br/>Rego · deny-overrides"]
    ANS["📇 Agent Naming Service :8100<br/>signed registration<br/>capability discovery · heartbeats"]

    %% ───────── Agent fleet ─────────
    subgraph FLEET["🤖 Agent fleet · 9 processes · own keystore + wallet each"]
        direction LR
        COORD["coordinator-001<br/>:9001"]
        KYCA["kyc-001<br/>:9002"]
        RISK["risk-001/002/003<br/>:9003 · :9006 · :9007"]
        FRAUD["fraud-001<br/>:9004"]
        DEC["decision-001<br/>:9005"]
        PAY["payments-001<br/>:9008"]
        DOCS["docs-001<br/>:9009"]
    end

    LLM["🧠 Ollama<br/>local LLM"]

    subgraph DATA["💾 State"]
        direction LR
        PG[("PostgreSQL<br/>authoritative ledger")]
        RD[("Redis<br/>pub/sub · rate limits")]
    end

    SANC["🌐 Official sanctions lists<br/>UN SC Consolidated · OFAC SDN"]

    %% ───────── Flows ─────────
    HUM -->|sign in| KC
    HUM --> UI
    UI -->|OIDC bearer| GUARD
    KC -.->|tokens + roles| GUARD
    GUARD --> L1
    GUARD --> BIZ
    BIZ --> AEM
    AEM --> PDP
    PDP <--> PIP
    PDP -->|evaluate| OPA
    PAP -->|bundles| OPA
    PDP -->|HUMAN_APPROVAL_REQUIRED| HITL
    JIT --> PIP
    HITL --> PIP
    AUD --> ANOM --> TRUST --> PIP
    TRUST -->|auto-contain| SA
    SA --> SSS
    SSS -->|push lockout| RD
    RD -.->|subscriber| FLEET

    COORD -->|discover by capability| ANS
    FLEET -->|signed registration| ANS
    COORD -->|signed /work instructions| KYCA & RISK & FRAUD & DOCS & DEC
    FLEET -->|signed enforce requests| GUARD
    DEC -.->|payment| A2A
    A2A --> PAY
    FLEET --> LLM
    KYC -->|refresh + screen| SANC

    CP --> PG
    ANS --> PG

    %% ───────── Styling ─────────
    classDef human fill:#fde68a,stroke:#b45309,color:#111
    classDef idp fill:#e0e7ff,stroke:#4338ca,color:#111
    classDef core fill:#dbeafe,stroke:#1d4ed8,color:#111
    classDef policy fill:#fee2e2,stroke:#b91c1c,color:#111
    classDef agent fill:#dcfce7,stroke:#15803d,color:#111
    classDef store fill:#f3e8ff,stroke:#7e22ce,color:#111
    classDef ext fill:#f1f5f9,stroke:#475569,color:#111,stroke-dasharray:4 3

    class LO,KO,PO,IA,AU human
    class KC,UI idp
    class GUARD,REG,VC,DEL,PIP,PAP,JIT,AEM,SA,SSS,AUD,ANOM,TRUST,WF,KYC,MCPG,A2A core
    class PDP,OPA,HITL policy
    class COORD,KYCA,RISK,FRAUD,DEC,PAY,DOCS,ANS agent
    class PG,RD store
    class LLM,SANC ext

    %% ───────── Links to source (GitDiagram style) ─────────
    click KC "https://github.com/Krithiikaa/PRECISION-Agentic-IAM/tree/main/keycloak" "Keycloak realm" _blank
    click UI "https://github.com/Krithiikaa/PRECISION-Agentic-IAM/tree/main/frontend/src" "Operations console" _blank
    click GUARD "https://github.com/Krithiikaa/PRECISION-Agentic-IAM/tree/main/backend/app/controlplane" "Control-plane guard" _blank
    click REG "https://github.com/Krithiikaa/PRECISION-Agentic-IAM/tree/main/backend/app/identity" "DID identity" _blank
    click VC "https://github.com/Krithiikaa/PRECISION-Agentic-IAM/tree/main/backend/app/credentials" "Verifiable credentials" _blank
    click DEL "https://github.com/Krithiikaa/PRECISION-Agentic-IAM/blob/main/backend/app/agents/delegation.py" "Delegated identities" _blank
    click PDP "https://github.com/Krithiikaa/PRECISION-Agentic-IAM/blob/main/backend/app/authorization/pdp.py" "PDP" _blank
    click PIP "https://github.com/Krithiikaa/PRECISION-Agentic-IAM/blob/main/backend/app/authorization/pip.py" "PIP" _blank
    click PAP "https://github.com/Krithiikaa/PRECISION-Agentic-IAM/blob/main/backend/app/authorization/pap.py" "PAP" _blank
    click HITL "https://github.com/Krithiikaa/PRECISION-Agentic-IAM/tree/main/backend/app/hitl" "Human in the loop" _blank
    click JIT "https://github.com/Krithiikaa/PRECISION-Agentic-IAM/tree/main/backend/app/jit" "JIT access" _blank
    click AEM "https://github.com/Krithiikaa/PRECISION-Agentic-IAM/tree/main/backend/app/enforcement" "Enforcement" _blank
    click SA "https://github.com/Krithiikaa/PRECISION-Agentic-IAM/tree/main/backend/app/sessions" "Session authority" _blank
    click SSS "https://github.com/Krithiikaa/PRECISION-Agentic-IAM/tree/main/backend/app/sessions" "Session sync" _blank
    click AUD "https://github.com/Krithiikaa/PRECISION-Agentic-IAM/tree/main/backend/app/audit" "Audit" _blank
    click ANOM "https://github.com/Krithiikaa/PRECISION-Agentic-IAM/tree/main/backend/app/trust" "Anomaly detection" _blank
    click TRUST "https://github.com/Krithiikaa/PRECISION-Agentic-IAM/tree/main/backend/app/trust" "Trust engine" _blank
    click WF "https://github.com/Krithiikaa/PRECISION-Agentic-IAM/tree/main/backend/app/workflows" "Loan workflow" _blank
    click KYC "https://github.com/Krithiikaa/PRECISION-Agentic-IAM/tree/main/backend/app/kyc" "KYC and sanctions" _blank
    click MCPG "https://github.com/Krithiikaa/PRECISION-Agentic-IAM/tree/main/backend/app/protocols/mcp" "MCP gateway" _blank
    click A2A "https://github.com/Krithiikaa/PRECISION-Agentic-IAM/tree/main/backend/app/protocols/a2a" "A2A" _blank
    click OPA "https://github.com/Krithiikaa/PRECISION-Agentic-IAM/tree/main/policies" "Rego policies" _blank
    click ANS "https://github.com/Krithiikaa/PRECISION-Agentic-IAM/tree/main/backend/app/ans" "Agent Naming Service" _blank
    click COORD "https://github.com/Krithiikaa/PRECISION-Agentic-IAM/blob/main/backend/app/agents/coordinator.py" "Coordinator" _blank
    click KYCA "https://github.com/Krithiikaa/PRECISION-Agentic-IAM/blob/main/backend/app/agents/definitions.py" "Agent definitions" _blank
    click RISK "https://github.com/Krithiikaa/PRECISION-Agentic-IAM/blob/main/backend/app/agents/definitions.py" "Agent definitions" _blank
    click FRAUD "https://github.com/Krithiikaa/PRECISION-Agentic-IAM/blob/main/backend/app/agents/definitions.py" "Agent definitions" _blank
    click DEC "https://github.com/Krithiikaa/PRECISION-Agentic-IAM/blob/main/backend/app/agents/definitions.py" "Agent definitions" _blank
    click PAY "https://github.com/Krithiikaa/PRECISION-Agentic-IAM/blob/main/backend/app/agents/definitions.py" "Agent definitions" _blank
    click DOCS "https://github.com/Krithiikaa/PRECISION-Agentic-IAM/blob/main/backend/app/agents/definitions.py" "Agent definitions" _blank
    click LLM "https://github.com/Krithiikaa/PRECISION-Agentic-IAM/tree/main/backend/app/llm" "LLM provider" _blank
    click PG "https://github.com/Krithiikaa/PRECISION-Agentic-IAM/tree/main/backend/app/db" "Data model" _blank
```

<a id="component-map"></a>
<details>
<summary><b>Component map: where each box lives in the code</b></summary>

| Component | Source | What it does |
|---|---|---|
| ControlPlaneGuard | [`backend/app/controlplane/`](backend/app/controlplane/) | Authenticates every mutation and sensitive read: Ed25519 proof of DID control for machines, OIDC for humans |
| DID identity | [`backend/app/identity/`](backend/app/identity/) | Ed25519 keys, encrypted KeyStore, `did:poc` DIDs, DID Documents, rich Agent ID profile |
| Verifiable credentials | [`backend/app/credentials/`](backend/app/credentials/) | Issuer registry, signed VCs, verifier, status and revocation, holder-proof presentations |
| Agent Naming Service | [`backend/app/ans/`](backend/app/ans/) | Signed registration, capability- and credential-aware discovery, heartbeats |
| PDP / PIP / PAP | [`backend/app/authorization/`](backend/app/authorization/) | Policy decision, fact gathering and policy administration around OPA |
| AEM | [`backend/app/enforcement/`](backend/app/enforcement/) | The single enforcement point that API, MCP and A2A calls all pass through |
| Human in the loop | [`backend/app/hitl/`](backend/app/hitl/), [`backend/app/humans/`](backend/app/humans/) | Approval requests, signed, bound, expiring, single-use approval artifacts, dual control |
| Just-in-time access | [`backend/app/jit/`](backend/app/jit/) | Signed time- and use-bounded mandates that the PDP re-decides on every use |
| Sessions and kill switch | [`backend/app/sessions/`](backend/app/sessions/) | Session Authority, containment, reinstatement, Redis-pushed lockouts |
| Trust and anomalies | [`backend/app/trust/`](backend/app/trust/) | Explainable trust score, deterministic anomaly rules, auto-containment |
| Audit | [`backend/app/audit/`](backend/app/audit/) | Hash-chained, tamper-evident audit trail with integrity verification |
| MCP gateway | [`backend/app/protocols/mcp/`](backend/app/protocols/mcp/) | MCP 2025-06-18 subset, OAuth 2.1 `private_key_jwt` signed by the agent's own key |
| A2A transactions | [`backend/app/protocols/a2a/`](backend/app/protocols/a2a/) | Signed envelopes, receiver binding, exactly-once payment execution |
| Loan workflow | [`backend/app/workflows/`](backend/app/workflows/) | Durable workflow state, specialist orchestration, live execution trail |
| Customers and KYC | [`backend/app/kyc/`](backend/app/kyc/) | Onboarding, document review, UN and OFAC sanctions screening |
| Agents | [`backend/app/agents/`](backend/app/agents/) | Agent runtime, per-agent service process, wallet, coordinator, delegation |
| Policies | [`policies/`](policies/) | Rego for the data plane, control plane, HITL, loan bands, JIT, A2A, MCP, KYC, trust, session |
| Console | [`frontend/src/`](frontend/src/) | React operations console and the live Command Center |

</details>

<details>
<summary><b>Full workflow blueprint (static poster)</b></summary>

![Agentic IAM complete workflow blueprint](Architecture%20diagram.png)

</details>

---

## ⚖ How every request is decided

Whether an agent calls a REST endpoint, an MCP tool or another agent, the
request goes through **the same chain**. A valid signature proves who is asking.
It never decides what they may do.

```mermaid
flowchart LR
    R(["Agent or human<br/>request"]) --> G{"ControlPlaneGuard<br/>signature or OIDC<br/>valid?"}
    G -- no --> X1["❌ 401 refused<br/>+ audited"]
    G -- yes --> E["AEM<br/>Agent Enforcement Module"]
    E --> P["PDP"]
    P --> I["PIP gathers facts"]
    I --> F1["Verified credentials"]
    I --> F2["Human approvals"]
    I --> F3["JIT mandates"]
    I --> F4["Trust band"]
    I --> F5["Session lockout"]
    F1 & F2 & F3 & F4 & F5 --> O{"OPA · Rego<br/>deny-overrides"}
    O -- ALLOW --> OK["✅ Execute once<br/>+ audited"]
    O -- DENY --> X2["❌ Structured refusal<br/>+ audited"]
    O -- HUMAN_APPROVAL_REQUIRED --> H["🧑‍⚖ Human signs in via Keycloak<br/>reviews exactly what is asked<br/>signs a single-use artifact"]
    H -->|"artifact is evidence,<br/>not an ALLOW"| P

    classDef ok fill:#dcfce7,stroke:#15803d,color:#111
    classDef bad fill:#fee2e2,stroke:#b91c1c,color:#111
    classDef hitl fill:#fef3c7,stroke:#b45309,color:#111
    class OK ok
    class X1,X2 bad
    class H hitl
```

---

## 🏦 End-to-end loan workflow

```mermaid
sequenceDiagram
    autonumber
    actor LO as Loan Officer
    participant KC as Keycloak
    participant API as IAM API
    participant CO as coordinator-001
    participant ANS as Agent Naming Service
    participant SP as Specialists<br/>kyc · docs · risk · fraud
    participant PDP as PDP + OPA
    participant DEC as decision-001
    actor PO as Approving Officer

    LO->>KC: Sign in (OIDC)
    LO->>API: Submit loan application (idempotent)
    API->>PDP: loan_workflow_submit allowed?
    PDP-->>API: ALLOW
    CO->>API: Claim workflow (signed with own key)
    loop For each required capability
        CO->>ANS: Discover provider by capability + credential
        ANS-->>CO: Candidate agent (cross-checked against its DID Document)
        CO->>SP: Signed /work instruction
        SP->>API: Enforce request on its OWN credentials
        API->>PDP: Decide (credentials, trust, session)
        PDP-->>SP: ALLOW / DENY + reason
        SP-->>CO: Signed result
    end
    CO->>DEC: Evaluate risk results
    DEC->>API: Record loan decision
    API->>PDP: Decide by amount band
    alt Above the auto-approval band
        PDP-->>API: HUMAN_APPROVAL_REQUIRED
        API-->>PO: Approval request (live via SSE)
        PO->>KC: Sign in
        PO->>API: Approve, signing a single-use artifact
        API->>PDP: Re-evaluate WITH the artifact
    end
    PDP-->>API: ALLOW
    API-->>LO: Outcome + customer message
    Note over API: Every step is a row in the hash-chained audit trail,<br/>streamed live to the Command Center
```

### Agent identity lifecycle

```mermaid
stateDiagram-v2
    [*] --> PROVISIONING: Operator provisions<br/>(IAM_ADMIN or identity_admin)
    PROVISIONING --> ACTIVE: Keys generated · DID Document published<br/>credentials issued · ANS registration signed
    ACTIVE --> ACTIVE: Every action re-decided by the PDP
    ACTIVE --> SUSPENDED: Kill switch (manual or auto-contain)<br/>approvals cancelled · JIT + MCP sessions revoked<br/>ANS entry REVOKED · children cascade
    SUSPENDED --> ACTIVE: Reinstatement<br/>review + a DIFFERENT principal<br/>trust revalidation passes
    ACTIVE --> TERMINATED: Decommissioned
    SUSPENDED --> TERMINATED
    TERMINATED --> [*]

    note right of ACTIVE
        Delegated children (sub-agent, ephemeral, fork)
        hold a subset of the parent's verified authority,
        bounded by depth, TTL and rate.
    end note
```

---

## 🧱 Build phases

Built one phase at a time. A phase counts as complete only when it works
against the live system and has tests and a live gate.

```mermaid
flowchart LR
    P1["1<br/>Identity"] --> P2["2<br/>Credentials"] --> P3["3<br/>Naming + discovery"] --> P4["4 · 4.5<br/>Authorization +<br/>control plane"] --> P5["5 · 5.5<br/>Human in the loop"] --> P6["6<br/>JIT access"] --> P7["7<br/>Secure A2A"]
    P7 --> P8["8<br/>MCP gateway"] --> P9["9<br/>Integration +<br/>release"] --> P10["10<br/>Production<br/>hardening"] --> FC["Framework<br/>completion"] --> P11["11<br/>Operations<br/>console"] --> P12["12<br/>Containment +<br/>audit integrity"] --> P13a["13a<br/>Real KYC +<br/>sanctions"] --> P13b["13b-d<br/>Real ledger +<br/>payments"]

    classDef done fill:#dcfce7,stroke:#15803d,color:#111
    classDef next fill:#fef3c7,stroke:#b45309,color:#111,stroke-dasharray:4 3
    class P1,P2,P3,P4,P5,P6,P7,P8,P9,P10,FC,P11,P12,P13a done
    class P13b next
```

| Phase | Stage | What was built | Live gate |
|:-:|---|---|:-:|
| **1** | Identity | Agent runtime and registry, Ed25519 keys in an encrypted KeyStore, DIDs and DID Documents, agent lifecycle, operator CLI | 12/12 |
| **2** | Trust | Issuing authorities, signed verifiable credentials, independent verification, revocation, expiry, holder-proof presentations | 30/30 |
| **3** | Discovery | Agent Naming Service: signed registration, capability- and credential-aware discovery, heartbeats. The coordinator has no endpoint table | 40/40 |
| **4** | Authorization | PDP, PIP, PAP, real OPA evaluating Rego, AEM as the enforced tool boundary | 31/31 |
| **4.5** | Control plane | Signed control-plane requests, administrator principals, control-plane Rego, OPA isolation | 46/46 |
| **5** | Human oversight | Keycloak OIDC humans, approval UI, signed, bound, single-use approval artifacts, PDP re-evaluation | 68/68 |
| **5.5** | Human oversight | Amount bands in Rego, dual control, maker-checker, approval-key rotation, live SSE updates | 110/110 |
| **6** | Least privilege | Just-in-time mandates: time- and use-bounded, policy-capped, revocable, re-decided on every use | 113/113 |
| **7** | Transactions | Signed A2A envelopes, receiver binding, exactly-once payment execution, four-way amount reconciliation | 132/132 |
| **8** | Tools | MCP gateway (2025-06-18 subset), OAuth 2.1 `private_key_jwt` signed by the agent's own key, zero new dependencies | 38/38 |
| **9** | Release | Cross-phase integration and security validation | 36/36 end-to-end |
| **10** | Hardening | Authenticated reads, distributed rate limiting, CORS as config, single-use presentations | ✓ |
| **FC** | Framework completion | Trust and risk engine, anomaly detection, Session Authority and kill switch, delegated identities, rich Agent ID, end-to-end loan workflow | 33/33 loan end-to-end |
| **11** | Operations | 13-page React operations console (identity, ANS, policies, JIT, A2A, MCP, threats, audit and more) | ✓ |
| **12** | Containment | Tamper-evident audit, containment that cancels approvals, reinstatement with trust revalidation, durable workflow state, idempotent submission, live Command Center | ✓ |
| **13a** | Real data | Real customers and KYC: Aadhaar stored as keyed HMAC, file-type sniffing, maker-checker in policy, service and database, UN and OFAC sanctions screening | 43/43 |
| **13b-d** | Real data | Real ledger, payment instructions, credit facilities; workflow moved off simulated adapters | *next* |

Full per-phase write-ups are in [`docs/`](docs/), and the single source of
truth for status is [`docs/PHASE_STATUS.md`](docs/PHASE_STATUS.md).

---

## ✨ Features

<table>
<tr>
<td width="50%" valign="top">

**🔑 Cryptographic agent identity**
- One Ed25519 key pair per agent; private keys never leave the KeyStore
- DID Documents verified across process boundaries
- Rich Agent ID: owner, controller, SHA3-256 model hash, toolset, protocols
- Delegated identities (sub-agent, ephemeral, fork) with bounded authority

**📜 Verifiable credentials**
- Issuers whose keys no agent holds, so an agent cannot mint its own credential
- Revocation, expiry, audience binding, single-use presentations

**📇 Agent discovery**
- Capability- and credential-aware ANS
- Spoofed registrations refused; stopped or revoked agents disappear
- Discovery is never treated as authorization

</td>
<td width="50%" valign="top">

**⚖ Policy as code**
- OPA and Rego with deny-overrides, one policy package per domain
- One enforcement path for API, MCP and A2A
- Structured, coarse refusal reasons that leak nothing

**🧑‍⚖ Human in the loop**
- Approvers sign in through Keycloak and sign a bound, expiring, single-use artifact
- Amount bands, dual control, maker-checker

**🚨 Detect and contain**
- Explainable trust score and 9 anomaly rules
- Kill switch in ~120-250 ms across every protocol, cascading to child agents
- Reinstatement needs a review and a different principal

**🧾 Accountability**
- Tamper-evident audit: per-event HMAC, hash chain and signed checkpoints
- Live Command Center rebuilt from real audit rows only

</td>
</tr>
</table>

---

## 🌍 Where it can be used

The demo is a bank loan, but the control plane does not depend on the domain.
Anywhere autonomous agents act on sensitive data or money, the same pattern
applies: identity, then credentials, then policy, then a human, then audit.

| Sector | Example agentic workflow | What PRECISION contributes |
|---|---|---|
| 🏦 **Banking and lending** | Loan origination, KYC, credit scoring, disbursement | Maker-checker, amount-banded approvals, sanctions screening, exactly-once payments |
| 🛡 **Insurance** | Claims triage, fraud scoring, settlement | Per-agent credentials, human sign-off above thresholds, signed audit for regulators |
| 🏥 **Healthcare** | Prior authorization, records summarisation, referrals | Purpose-bound access to patient data, JIT mandates, read auditing |
| 🏛 **Government and public sector** | Benefits eligibility, citizen-service agents | Verifiable agent identity, policy transparency, tamper-evident decisions |
| 🏢 **Enterprise IT and SecOps** | Autonomous remediation, access provisioning | Kill switch, trust scoring, least privilege for tool-calling agents |
| 🔌 **MCP and tool platforms** | Agents calling internal tools and SaaS APIs | OAuth 2.1 gateway where listing a tool grants nothing |
| 🚚 **Supply chain and B2B** | Agent-to-agent ordering and settlement between parties | Signed A2A envelopes, receiver binding, amount reconciliation |

---

## 🚀 The futuristic approach

AI agents are becoming workers that act with real authority. PRECISION treats
them that way: as **first-class principals** with identities, credentials,
duties, oversight and consequences, rather than as features of an app. The
roadmap continues in that direction.

```mermaid
flowchart LR
    subgraph NOW["✅ Today"]
        direction TB
        N1["Per-agent DIDs + VCs"]
        N2["Policy-decided every action"]
        N3["Human-signed approvals"]
        N4["Kill switch + trust engine"]
    end
    subgraph NEXT["🔜 Next"]
        direction TB
        X1["Real ledger, payments<br/>and credit facilities · 13b-d"]
        X2["HSM / KMS key custody<br/>mTLS, production TLS"]
        X3["DPoP for MCP<br/>RFC 8693 token exchange"]
        X4["Signed ANS responses<br/>semantic versioning"]
    end
    subgraph HORIZON["🔭 Horizon"]
        direction TB
        H1["Federated trust across<br/>organisations and regulators"]
        H2["ML and graph-based<br/>collusion detection"]
        H3["Zero-knowledge proofs<br/>for selective disclosure"]
        H4["Post-quantum signatures<br/>for long-lived identities"]
        H5["OpenID Shared Signals<br/>real-time revocation feeds"]
        H6["Natural-language policy<br/>authoring, compiled to Rego"]
    end
    NOW --> NEXT --> HORIZON

    classDef now fill:#dcfce7,stroke:#15803d,color:#111
    classDef next fill:#fef3c7,stroke:#b45309,color:#111
    classDef hz fill:#e0e7ff,stroke:#4338ca,color:#111
    class N1,N2,N3,N4 now
    class X1,X2,X3,X4 next
    class H1,H2,H3,H4,H5,H6 hz
```

- **Agents as accountable employees.** Each agent has an owner, a controller, a
  model fingerprint and a scope, so every action traces back to a responsible
  human.
- **Trust that changes with behaviour.** Access depends on what the agent is
  doing right now, not only on what it was granted.
- **Humans govern, agents execute.** Oversight is cryptographic evidence fed
  back into policy, not a checkbox in a UI.
- **Built on open standards.** W3C DIDs and VCs, OIDC, OAuth 2.1, MCP and OPA,
  so the pattern carries across vendors and across organisations.

---

## ⚡ Quickstart

Requires Docker with Compose v2, Python 3.11-3.13, Node 20+ and
[Ollama](https://ollama.com) (about 6 GB free RAM for `llama3`). The full guide
is in [**QUICKSTART.md**](QUICKSTART.md).

```bash
scripts/setup.sh                      # venv, node_modules, .env, Ollama model
scripts/run_local.sh                  # infra + IAM API + ANS + 9 agents
cd frontend && npm run dev            # operations console (separate terminal)

cd backend                            # credentials expire after 1 h: re-seed before demos
.venv/bin/python ../scripts/seed_credentials.py
.venv/bin/python ../scripts/provision_mcp_clients.py
.venv/bin/python ../scripts/refresh_sanctions.py
```

| What | Where |
|---|---|
| Operations console | http://localhost:5173 |
| IAM API (Swagger) | http://localhost:8000/docs |
| Agent Naming Service | http://localhost:8100/docs |
| MCP endpoint (OAuth 2.1) | http://localhost:8000/mcp |
| Keycloak | http://localhost:8080 |

Set `KEYSTORE_MASTER_KEY` and `OLLAMA_MODEL` in `.env` first. Compose refuses
to start without them rather than guessing.

### Tests and live gates

```bash
cd backend && set -a && . ../.env && set +a
.venv/bin/python -m pytest tests -q -m "not llm"   # real PostgreSQL, OPA, Keycloak, Redis
scripts/run_gates.sh                               # every phase gate against the live stack
```

- Re-seed credentials before a gate sweep. Their one-hour TTL otherwise
  produces `PURPOSE_NOT_ALLOWED` failures that look like regressions but are
  not.
- Do not run pytest and the gates at the same time: they share one OPA, and a
  test deliberately removes a policy document to prove fail-closed behaviour.

---

## 📂 Repository layout

```
backend/app/
  identity/  credentials/  ans/        Layer 1: who an agent is, and what it holds
  authorization/  enforcement/         Layer 3-4: PDP · PIP · PAP · AEM
  controlplane/  humans/  hitl/  jit/  authenticated control plane and human oversight
  sessions/  trust/  audit/            kill switch, trust engine, tamper-evident audit
  protocols/mcp/  protocols/a2a/       MCP gateway and signed agent-to-agent transactions
  agents/  llm/                        agent runtime, coordinator, delegation, Ollama
  workflows/  banking/  kyc/           loan workflow, adapters, real KYC and sanctions
backend/tests/                         1,700+ tests against real infrastructure
policies/                              Rego by domain + the data documents they read
frontend/                              React 19 operations console + Command Center
keycloak/                              realm: human identities, roles, MCP client scope
scripts/                               setup, run/stop, phase gates, seeding, sanctions refresh
docs/                                  per-phase architecture, security model, runbooks
docs/final-documentation/              complete technical documentation (HTML + PDF)
```

---

## 🔒 Security posture, stated honestly

- Private keys never leave the KeyStore. The development KeyStore uses
  AES-256-GCM with HKDF-derived per-key data keys. It is **not an HSM**.
- `ENV=production` with the development master key is a hard startup failure.
- **This is a proof of concept and is not production-ready.** An independent
  security review, HSM/KMS custody, production TLS/mTLS, a DPIA and production
  infrastructure are outside this repository. Implemented functionality,
  infrastructure readiness and independent assurance are three different
  things, and only the first is claimed.

See [SECURITY.md](SECURITY.md), [docs/SECURITY_MODEL.md](docs/SECURITY_MODEL.md)
and [docs/PHASE_12_FINAL_REPORT.md](docs/PHASE_12_FINAL_REPORT.md).

---

## 📚 Documentation

| Document | Covers |
|---|---|
| [QUICKSTART.md](QUICKSTART.md) | Install, run, demo logins |
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | Components, terminology, data model, event flow |
| [docs/SECURITY_MODEL.md](docs/SECURITY_MODEL.md) | Key custody, trust chain, threat model |
| [docs/CONTROL_PLANE_SECURITY.md](docs/CONTROL_PLANE_SECURITY.md) | Control-plane operation catalogue and authentication |
| [docs/HITL_SECURITY_MODEL.md](docs/HITL_SECURITY_MODEL.md) | Who may approve what, and why |
| [docs/FRAMEWORK_COMPLETION_REPORT.md](docs/FRAMEWORK_COMPLETION_REPORT.md) | CSA framework coverage, MAESTRO threat matrix |
| [docs/REQUIREMENTS_TRACEABILITY.md](docs/REQUIREMENTS_TRACEABILITY.md) | Requirement-by-requirement evidence |
| [docs/OPERATIONS_CONSOLE.md](docs/OPERATIONS_CONSOLE.md) | Console views and screenshots |
| [docs/PHASE_13.md](docs/PHASE_13.md) | Real business data: customers, KYC, sanctions |
| [docs/API.md](docs/API.md) | Every endpoint |
| [docs/DEMO.md](docs/DEMO.md) · [docs/FINAL_DEMO_GUIDE.md](docs/FINAL_DEMO_GUIDE.md) | Step-by-step demonstration |
| [docs/PRODUCTION_DEPLOYMENT.md](docs/PRODUCTION_DEPLOYMENT.md) · [docs/OPERATIONS_RUNBOOK.md](docs/OPERATIONS_RUNBOOK.md) | Read before deploying |
| [docs/final-documentation/](docs/final-documentation/) | Complete technical documentation (HTML and PDF) |

<div align="center">

**Secure agents. Trusted actions. Accountable outcomes.**

</div>
