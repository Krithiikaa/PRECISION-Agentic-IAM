# PRECISION — Documentation Changelog

## v1.0 — 2026-12-11

First complete, repository-backed technical documentation of PRECISION.

### Added
- `PRECISION_COMPLETE_TECHNICAL_DOCUMENTATION.html` — self-contained report (all diagrams and screenshots embedded; sidebar navigation with filter).
- `PRECISION_COMPLETE_TECHNICAL_DOCUMENTATION.pdf` — A4 print of the same source, with page numbers, running header/footer, numbered figures and tables, table of contents with page numbers and PDF outline.
- Size of this edition: 31 chapters plus front matter; 136 A4 pages; 51 numbered figures (29 Archify diagrams, 22 project console screenshots); 74 numbered tables.
- 29 Archify diagrams: 01–24, with the ERD split into six domain diagrams (16a–16f). Each passed Archify `finalize` (validate, deliver, strict check, browser check) with source citations verified against `HEAD`: 25 at the `showcase` quality profile and four dense ERDs (16c–16f) at `standard`.
- `PRECISION_REQUIREMENTS_TRACEABILITY.md` — 274 rows (259 requirement rows + 15 blueprint steps) normalised from `docs/REQUIREMENTS_TRACEABILITY.md`, with review notes on 46 rows.
- `PRECISION_TECHNOLOGY_INVENTORY.md`, `PRECISION_DOCUMENTATION_EVIDENCE_INDEX.md`, this changelog.
- `PRECISION_ARCHITECTURE_SOURCE/`:
  - `diagrams/` — Archify native diagram sources (`candidate.json`), interactive HTML, SVG exports and delivery receipts;
  - `report-src/` — chapter HTML, stylesheet, `build.py` (HTML + PDF), `gen_appendices.py`, `gen_traceability.py`;
  - `code-analysis/` — Archify Python/TypeScript analysis and the AST import-graph script/output;
  - `evidence/` — six evidence dossiers; `test-results/` — junit files of the 2026-12-11 run; `data/` — route and column tables; `screenshots/` — cropped derivatives of `docs/console/*.png`.

### Findings recorded for the first time (not in the project's own documents)
- Agent HTTP `/sign`, `/present`, `/task`, `/coordinate`, `/a2a/send` unauthenticated, bound to 0.0.0.0.
- Compose agents share one keystore volume and master key.
- JIT `jit_satisfied` unused — mandates never contribute an ALLOW.
- Enforcement-grant subject check tautological; rate-limit identity keyed on an unverified header; ANS `trust_score` never written; console JIT Revoke refused to all humans; CSV export formula injection.
- Reinstatement of a TERMINATED agent is refused (409) without an `INCIDENT_REINSTATEMENT_REFUSED` audit event (`sessions/authority.py:422-424`); all other refusals are audited.
- Stale in-code text: six package docstrings say "Empty by design"; the `sss.py` docstring names the ANS cache as a push consumer, but only agent runtimes subscribe.
- Test harness: session-cached Keycloak tokens expire mid-suite, producing 28 false failures in a single >15-minute run.

### Not changed
- No application code, policy, configuration, test or existing document was modified.
- Redactions applied only to *copies* placed in this folder: bearer tokens in junit tracebacks; development master-key phrase and demo passwords in the copied Archify analysis output.

### Known limitations of this edition
- Live phase gates and browser e2e scripts were not re-run; their results are quoted from project records.
- Screenshots are the project's captures of 2026-11-11, not re-captured.
- Diagram citations are pinned to `HEAD` (`29d34c0`); uncommitted Phase 13a files are described in text only.
- In the PDF, notes and tags inside the larger diagrams print small; the HTML edition links every figure to its interactive Archify diagram.
- The production overlay enables TLS for PostgreSQL and Keycloak with operator-supplied certificates, but no TLS terminator for the IAM API, ANS or OPA.
