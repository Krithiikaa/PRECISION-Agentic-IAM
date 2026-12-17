# Phase 13 plan: real business data (no simulated adapters)

Status: PROPOSED, awaiting approval. No code has changed yet.

## Goal

Remove every simulated banking adapter and hard-coded business fixture. Every
business record must either be the bank's own data, created by an
authenticated human or agent through an audited route, or come from an
official public source. Where real access is impossible, the system says
"unavailable" or "no history". It never invents a value.

## What stays out of reach, and how the system says so

| External system | Why it is not connected | What the system does instead |
|---|---|---|
| Credit bureau (CIBIL, Experian, ...) | Needs a contracted membership | Uses the bank's own credit history. A new customer shows `has_history: false`, never a score. |
| CKYC / UIDAI eKYC | Regulated, licensed access only | A human KYC officer verifies uploaded documents (maker-checker). Aadhaar numbers get a checksum check only. |
| Payment rails (NEFT, RTGS, UPI) | Needs NPCI / sponsor-bank access | Payments post to an internal double-entry ledger. No money leaves the bank's books. |
| Device fingerprinting | No device data is collected | The `device_mismatch` signal is removed, not faked. |

PAN has no public checksum, so PAN gets a format and entity-type check only.
The docs will say so.

## Workstreams

### A. Customers and KYC (new `backend/app/kyc/`)

- **New tables:**
  - `customers`: `cust-<ulid>`, name, date of birth, PAN, phone, email, address, created_by.
    - Aadhaar is stored only as a keyed HMAC plus its last 4 digits (Aadhaar Act s.29).
  - `kyc_documents`: the real uploaded file, max 5 MB, type sniffed from magic bytes (PDF/JPEG/PNG), plus its SHA-256.
  - `kyc_reviews`: who reviewed, what they decided, and when.
  - `sanctions_lists` and `sanctions_entries`: the source URL, publication date and SHA-256 of each downloaded file, plus every listed name and alias.
  - `sanctions_screenings`: each customer's screening result and its matches.
- **New role `KYC_OFFICER`**, with users `kyc.officer` and `kyc.officer.2`.
  - It is wired through `ControlPlaneGuard` operations, `humans.rego` and the route-security inventory.
- **Flow:**
  1. A `LOAN_OFFICER` onboards the customer and uploads identity, address and income documents.
  2. A different person, a `KYC_OFFICER`, opens the actual files and accepts or rejects each one.
  3. The KYC officer records the verified monthly income from the income proof.
  4. Only then is the customer `identity_verified`.
  - The officer who onboarded the customer cannot verify them.
- **Sanctions screening:**
  - `scripts/refresh_sanctions.py` and an IAM_ADMIN route download the UN consolidated XML and the OFAC SDN XML. Both URLs were checked reachable on 2026-11-24.
  - Screening matches normalised names and aliases, using date of birth as corroboration.
  - A possible match goes to a KYC officer, who marks it a true match or a false positive.
  - If no list has ever been loaded, the result is `UNAVAILABLE` and the workflow fails closed. It never reports "clear".
- `get_kyc_record` reads these tables.

### B. Internal credit history

- **New tables:**
  - `credit_facilities`: booked automatically when an approved loan is disbursed. Holds the principal, interest rate, EMI and the generated repayment schedule.
  - `repayments`: posted through the ledger.
- **`get_credit_profile` computes:**
  - open facilities and total outstanding;
  - existing EMIs;
  - maximum days past due (DPD) in the last 24 months;
  - defaults;
  - months of history;
  - `has_history`.
- **The decision rule changes.** The old rule was `credit_score < 620 -> decline`.
  - The new rule declines if there is any default, or if max DPD exceeds 90.
  - A thin file (no history) is not a decline. It is routed to human approval, with the reason stated.

### C. Fraud signals, computed from stored data

- Applications by this customer in the last 30 days.
- Identifiers shared with a different customer: PAN, Aadhaar HMAC, phone or email.
- A document file whose SHA-256 is already on file for a different customer.
- An open sanctions possible-match.
- A previous KYC rejection.
- `signal_level` is derived from these by documented rules. Every signal points back to the rows that triggered it.

### D. Affordability

- Uses **verified** income (from workstream A) instead of declared income, and subtracts existing EMIs from the internal facilities (FOIR).
- Interest rate and term limits come from a `loan_products` table, not a hard-coded 11%.

### E. Ledger and payments

- **New tables:**
  - `ledger_accounts`: customer accounts plus the bank's own accounts (loan book, disbursement, suspense).
  - `journal_entries` and `postings`: every entry must balance to zero, checked in the same transaction.
  - `payment_instructions`: now stored in Postgres instead of an in-memory fixture.
- **Funding.** An `IAM_ADMIN` records the bank's opening capital as an audited journal entry. That is where loanable money comes from, and it is visible in the ledger.
- **Payment instructions** are raised by a human (maker) and executed through the existing A2A / PDP / HITL path, with the checker approving.
  - The execute handler posts the journal entry in the same transaction as the existing `claim_execution`.
  - Insufficient funds means the payment is refused.
  - Material attributes are read synchronously, the same way `store.facts` works today.
- **Disbursement.** An approved loan creates a disbursement instruction. When it settles, the credit facility is booked.
- **Repayment.** A route records a received repayment, which posts to the ledger and updates the credit history.

### F. Delete the fixtures

- **Delete:**
  - `_CREDIT_RECORDS`, `_PAYROLL_RECORDS`, `_LOAN_APPLICATIONS` and `_PAYMENT_INSTRUCTIONS` in `enforcement/resources.py`;
  - `_KYC` and `_FRAUD` in `banking/adapters.py`;
  - every `SIMULATED` / `synthetic` / `disclaimer` tag.
- **Amount amendment** (`POST /loans/{id}/amount`, `/a2a/instructions/{id}/amount`) becomes a real, audited amendment of a stored record. It is allowed only before a decision.
  - The security tests rely on it to show that an approval is bound to the amount approved.
- **payroll_records** stays as a resource type with no backing system. Its DENY comes from the PDP, before any lookup, so it needs no fake payroll record.

### G. Tests and gates seed through real APIs

- `backend/tests/factories.py` and `scripts/seed_lib.py` create customers, KYC reviews, applications, ledger funding and payment instructions through the same routes and services a human uses.
- The roughly 40 test files and 9 gate scripts are moved to these factories (dependency map from 2026-11-24).
- Value assertions such as `credit_score == 742` are rewritten to assert the computed profile.
- **Sanctions data in tests.** Offline tests use a committed copy of a real published UN list, pinned by publication date and SHA-256. The adverse case onboards an applicant whose name matches a real listed entry, which is how screening is tested in practice.

### H. Console

- **New pages:**
  - Customers: onboarding and document upload.
  - KYC review queue: shows the actual documents.
  - Sanctions: list versions and the possible-match queue.
  - Ledger: accounts, journal and balances.
- The Workflow form picks a real, verified customer instead of typing `customer-007`.
- Every "simulated" notice is removed. The Shell line becomes: "Every figure is read from the live IAM API. KYC, credit history and payments are the bank's own records; no external bureau or payment rail is connected."

### I. Documentation

- `docs/PHASE_13.md`.
- `docs/PHASE_STATUS.md` known gaps: the table above.
- `docs/DEMO.md`: the new onboarding → KYC → loan → disbursement → repayment walkthrough.
- `QUICKSTART.md`: list refresh and capital funding steps.

## Milestones (each ends with its gate passing)

1. **13a:** schema and migration; customers, KYC and sanctions; KYC_OFFICER role; `phase13a_gate.py`.
2. **13b:** ledger, payment instructions, credit facilities and repayments; `phase13b_gate.py`.
3. **13c:** workflow rewired to the real adapters; fixtures deleted; all tests and gates migrated; full `run_gates.sh` passing.
4. **13d:** console pages, docs, `phase13_restart_test.py`, and console e2e screenshots.

## Risks

- **Personal data.** Onboarding real people puts the deployment under the DPDP Act 2023. Use consenting test persons only. Aadhaar is never stored in full, and uploaded Aadhaar images should be masked copies.
- **Test runtime.** Seeding through APIs is slower than in-memory dicts. The factories use the service layer directly inside unit tests and HTTP only in gates.
- **Scale.** The fixture migration touches about 40 test files. It is mechanical, but it must keep every existing security assertion intact; none may be weakened to make a test pass.
