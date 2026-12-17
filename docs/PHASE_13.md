# Phase 13: real business data

Plan: [PHASE_13_PLAN.md](PHASE_13_PLAN.md). This file records what has been
built and verified, milestone by milestone.

| Milestone | Scope | Status |
|---|---|---|
| 13a | Customers, KYC review, sanctions screening, KYC_OFFICER role | **Done.** Gate 43/43 on the live system, 2026-11-24 |
| 13b | Ledger, payment instructions, credit facilities, repayments | Not started |
| 13c | Workflow rewired to real data; fixtures deleted; tests and gates migrated | Not started |
| 13d | Console pages, docs, restart test, screenshots | Not started |

Until 13c, the loan workflow still calls the simulated adapters. 13a adds the
real customer and KYC system next to them; 13c switches the workflow over and
deletes the simulated adapters.

---

## 13a: customers, KYC and sanctions screening

### What happens now

```
LOAN_OFFICER (maker)                         KYC_OFFICER (checker, a different person)
POST /api/v1/customers ──► screened at once  GET  …/documents/{id}/content   (recorded)
POST …/documents (PDF/JPEG/PNG, ≤5 MB)       POST …/documents/{id}/review     ACCEPTED/REJECTED
                                             POST …/screenings/{id}/disposition
                                             POST …/verify  (with verified income) | …/reject
```

- **Customers** are stored in `customers`, one record per PAN and one per Aadhaar number.
  - Aadhaar is stored only as a keyed HMAC plus its last 4 digits. The full number is never stored or echoed back.
  - PAN must be an individual's (holder-type letter `P`).
  - Aadhaar must pass its Verhoeff check digit.
  - Phone, PIN code, e-mail and minimum age (18) are validated.
- **Documents** are the actual uploaded files, stored with their SHA-256.
  - The file type is read from the file's own bytes. An executable renamed `.pdf` is refused.
  - Each file is served back with `nosniff`, `no-store` and a sandboxing CSP.
  - Every time a file is opened, the opener and time are recorded on the document.
  - A document can only be **accepted by an officer recorded as having opened it**.
- **Verification** needs all of the following, or it is refused with a list of what is missing:
  - accepted identity, address and income proofs;
  - a screening that is CLEAR, or whose match was disposed of as a FALSE_POSITIVE;
  - a monthly income figure the KYC officer took from the income proof. This is the figure 13c's affordability check will use.
- **Sanctions screening** runs against the official lists, downloaded by `scripts/refresh_sanctions.py` (machine principal `sanctions-list-service`) or by a KYC officer:
  - UN Security Council Consolidated List, `scsanctions.un.org`;
  - OFAC SDN list, `sanctionslistservice.ofac.treas.gov`.
- **How a downloaded list is handled:**
  - Each download records its URL, the publisher's stamp and the SHA-256 of the bytes received.
  - A file carrying a DOCTYPE/ENTITY declaration is refused.
  - OFAC's stated `Record_Count` is checked against what was parsed, so a truncated file is refused rather than screened against.
  - A refresh supersedes the previous download of the same source and re-screens every customer whose KYC is still open.
- **How a customer is screened:**
  - Customers are matched against every listed individual and all their aliases.
  - Names are normalised, then scored with token-level Jaro-Winkler, using consonant-skeleton blocking.
  - A score ≥ 0.88 is a POTENTIAL_MATCH. The officer sees the list reference, the score and a date-of-birth assessment (MATCH / MISMATCH / NOT_LISTED). **Only a person disposes of a match.**
  - **No list loaded means UNAVAILABLE, never CLEAR.** An UNAVAILABLE screening blocks verification.
- **The agent's view.** `kyc.service.kyc_record()` is the record the KYC agent will read through the AEM from 13c onwards:
  - `identity_verified`
  - `sanctions_status`
  - `documents_accepted`
  - the lists screened against

### Who may do what

| Operation | Human role | Machine role |
|---|---|---|
| `customer_onboard` (onboard, upload) | LOAN_OFFICER | `loan_admin` (core banking) |
| `customer_read` | LOAN_OFFICER, KYC_OFFICER, AUDITOR | `loan_admin` |
| `kyc_document_read` (open a file) | KYC_OFFICER, AUDITOR | **none** |
| `kyc_review` (accept/reject, dispose, verify/reject) | KYC_OFFICER, **not the customer's maker** | **none** |
| `sanctions_read` | KYC_OFFICER, AUDITOR | `sanctions_admin` |
| `sanctions_refresh` | KYC_OFFICER | `sanctions_admin` |

Maker-checker is refused in three independent places:
- **Policy:** `cp-kyc` gives the reason `KYC_MAKER_MAY_NOT_REVIEW`, judged against the maker of record read from the customer row.
- **Service:** `KycRefused`.
- **Database:** CHECK constraints `verified_requires_checker` and `reviewer_is_not_uploader`.

No machine credential may review KYC or open a document, whatever roles it holds (`MACHINE_MAY_NOT_PERFORM_HUMAN_OPERATION`).

New Keycloak users: `kyc.officer` / `kyc-officer-demo` and `kyc.officer.2` / `kyc-officer-2-demo`.

### What this does not do

- **It does not prove an identity belongs to the person presenting it.** That needs UIDAI / CKYC / NSDL access under licence. The KYC officer inspecting the documents is the control in that gap, and it is recorded as such.
- **No PAN check-character test.** The algorithm is not published.
- **No PEP list.** No authoritative public one exists, so the old simulated `pep` field is gone rather than faked.
- **Only individuals are screened.** Entities, vessels and aircraft are loaded and kept, but a retail borrower is a natural person.
- Screening is name-based with date of birth as corroboration. Its false-positive rate on common names is real and is shown to the officer, not hidden.

### Two pre-existing defects found and fixed

A fresh import of `keycloak/realm-agentic-iam.json` had been broken since Phase 8. A running container never re-imports, so this went unnoticed:

1. **Keycloak would not start.** Two descriptions were over Keycloak's 255-character column limit: the Phase 8 `mcp-invoke` scope and the Phase 7 `PAYMENT_OFFICER` role. Both were shortened without changing their meaning.
2. **Every human would have been locked out.** The realm declares its own `clientScopes`, which replaces Keycloak's built-in `basic`/`profile`/`roles` scopes on import. As a result, tokens carried no `sub`, `preferred_username` or `realm_access`.
   - The console client now maps those claims explicitly.

`tests/test_kyc_units.py` guards both from now on.

### Verification

- `tests/test_kyc_units.py`: 46 tests. Validation, document typing, both parsers against the committed real lists, matching, and the realm file.
- `tests/test_kyc_api.py`: 36 tests. These use real Keycloak officers, real OPA and the committed real UN list.
- Full non-LLM suite: 1,715 passed, 0 failed, before the refresh regression test was added.
- `scripts/phase13a_gate.py`: the live gate. It downloads both official lists, then runs a clean customer to VERIFIED, a listed person to REJECTED, the separation-of-duty refusals, and the audit checks.
- **Gate run, 2026-11-24: 43 passed, 0 failed.**
  - UN list published `2026-11-24T00:00:06.002Z`: 1,007 records.
  - OFAC SDN list published `11/23/2026`: 19,629 records, matching OFAC's stated count.
  - The listed test person matched UN `QDi.135` and OFAC `9758` at score 1.0, with date of birth MATCH.
  - The first gate run found a real bug, which was fixed and given a regression test. The refresh response reported a loaded list as `ACTIVE` instead of `LOADED`, so `refresh_sanctions.py` printed a successful load as refused.
- Committed list copies and their hashes: [backend/tests/data/sanctions/README.md](../backend/tests/data/sanctions/README.md).

### How to run it

```bash
scripts/run_local.sh
cd backend
.venv/bin/python ../scripts/refresh_sanctions.py     # download the official lists
.venv/bin/python ../scripts/phase13a_gate.py
```

After pulling this change, recreate Keycloak once so it imports the new realm:
`docker compose up -d --force-recreate keycloak`.
