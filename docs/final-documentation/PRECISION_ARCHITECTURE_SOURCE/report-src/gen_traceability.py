#!/usr/bin/env python3
"""Build PRECISION_REQUIREMENTS_TRACEABILITY.md from docs/REQUIREMENTS_TRACEABILITY.md.

The project's own matrix is the source of every requirement, implementation
statement, evidence reference and status. This script:
  * normalises the five table shapes into one 7-column matrix
    (Requirement | Expected capability | Implementation module | Source evidence |
     Test evidence | Status | Remaining gap) plus a review-note column;
  * maps the project's status words onto the report's 8 evidence categories,
    keeping the original word in brackets;
  * derives an INDICATIVE implementation module from keywords in the
    implementation text (labelled as such; it is a pointer, not a claim);
  * attaches review notes where a finding from the 2026-12-11 review bears on
    the row (keyword-triggered, phrased conditionally);
  * writes summary counts to ../data/traceability_counts.json for the report.
It never changes a status the project recorded.
"""
from __future__ import annotations

import json
import re
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[3]
SRC = REPO / "docs" / "REQUIREMENTS_TRACEABILITY.md"
OUT = REPO / "docs" / "final-documentation" / "PRECISION_REQUIREMENTS_TRACEABILITY.md"
COUNTS = HERE.parent / "data" / "traceability_counts.json"

STATUS = [  # (regex on the project's status text, report category)
    (r"IMPL-UNVERIFIED", "IMPLEMENTED, NOT FULLY VERIFIED"),
    (r"NOT IMPL", "NOT IMPLEMENTED"),
    (r"\bN/A\b", "NOT APPLICABLE"),
    (r"BLOCKED", "BLOCKED EXTERNAL"),
    (r"DEFERRED", "DEFERRED"),
    (r"PARTIAL|SIMULATED", "PARTIALLY IMPLEMENTED"),
    (r"VERIFIED", "IMPLEMENTED AND VERIFIED"),
]

MODULES = [
    (r"\bAEM\b|enforce", "backend/app/enforcement/"),
    (r"Rego|\bPDP\b|\bPIP\b|\bOPA\b|polic", "backend/app/authorization/, policies/"),
    (r"control[- ]plane|guard", "backend/app/controlplane/"),
    (r"\bVCs?\b|credential|presentation|issuer", "backend/app/credentials/"),
    (r"\bDID|key|keystore|Ed25519", "backend/app/identity/"),
    (r"\bANS\b|discover|heartbeat", "backend/app/ans/"),
    (r"\bJIT\b|mandate", "backend/app/jit/"),
    (r"approv|HITL|maker|dual control|officer", "backend/app/hitl/"),
    (r"\bA2A\b|envelope", "backend/app/protocols/a2a/"),
    (r"\bMCP\b", "backend/app/protocols/mcp/"),
    (r"Session Authority|kill switch|\bSSS\b|contain|reinstat", "backend/app/sessions/"),
    (r"trust|anomal|detector", "backend/app/trust/"),
    (r"audit|hash chain|checkpoint", "backend/app/audit/"),
    (r"delegat|spawn|ephemeral|child", "backend/app/agents/delegation.py"),
    (r"Keycloak|OIDC|human", "backend/app/humans/, keycloak/"),
    (r"rate limit", "backend/app/ratelimit/"),
    (r"console|\bUI\b|page", "frontend/src/"),
    (r"loan|workflow|coordinator", "backend/app/workflows/, backend/app/agents/"),
    (r"KYC|sanction|customer", "backend/app/kyc/ (uncommitted)"),
]

NOTES = [  # (regex on the whole row, note) -- review findings of 2026-12-11
    (r"\bJIT\b|mandate", "Review: a JIT mandate never contributes an ALLOW (`jit_satisfied` unused, policies/jit/use.rego:77); mandates only add denials, budget and ceiling."),
    (r"\bANS\b.*(rank|trust|discover)|(rank|trust|discover).*\bANS\b", "Review: ANS `trust_score` is read by discovery but never written by any code path."),
    (r"\bMCP\b.*(OAuth|token|audience|scope)|(OAuth|token|audience|scope).*\bMCP\b", "Review: MCP OAuth scope is parsed but not enforced; no RFC 8707 resource indicator."),
    (r"rate limit", "Review: per-identity buckets are keyed on the unverified X-CP-Principal header (ratelimit/middleware.py:131-154)."),
    (r"\bA2A\b", "Review: agent `/a2a/send` and `/a2a/inbound` endpoints are unauthenticated and bind 0.0.0.0."),
    (r"agent.{0,40}(key|sign)|(key|sign).{0,40}agent", "Review: agent `/sign` and `/present` HTTP endpoints are unauthenticated (agents/service.py:533-622); compose agents share one keystore volume and master key."),
    (r"management UI|console", "Review: Command Center (uncommitted) has no recorded e2e result; screenshots 70/71 show FAILED runs."),
]


def cells(line: str) -> list[str]:
    return [c.strip() for c in line.strip().strip("|").split("|")]


def category(status_text: str) -> str:
    for rx, cat in STATUS:
        if re.search(rx, status_text):
            return cat
    return "UNCLASSIFIED"


def modules(text: str) -> str:
    found = []
    for rx, mod in MODULES:
        if re.search(rx, text, re.I) and mod not in found:
            found.append(mod)
    return "; ".join(found[:3]) if found else "—"


def notes(row_text: str) -> str:
    out = [n for rx, n in NOTES if re.search(rx, row_text, re.I)]
    return " ".join(out[:2])


def esc(s: str) -> str:
    return s.replace("|", "\\|").strip() or "—"


def main() -> None:
    lines = SRC.read_text().splitlines()
    header: list[str] | None = None
    section = ""
    rows = []
    for i, line in enumerate(lines):
        if line.startswith("## "):
            section = line[3:].strip()
            header = None
            continue
        if line.startswith("|") and i + 1 < len(lines) and re.match(r"^\|[\s\-:|]+\|$", lines[i + 1]):
            header = cells(line)
            continue
        if not header or not line.startswith("|") or re.match(r"^\|[\s\-:|]+\|$", line):
            continue
        c = cells(line)
        h = {name: (c[k] if k < len(c) else "") for k, name in enumerate(header)}
        first = h.get("Req") or h.get("Step") or ""
        if header[0] == "Code":
            continue
        m = re.match(r"((?:R-\d+)(?:\s*[–-]\s*R-\d+)?)\s*(.*)", first)
        if m:
            rid, cap = m.group(1), m.group(2)
        else:
            rid, cap = ("BP " + first.split(" ")[0]), " ".join(first.split(" ")[1:])
        paper = h.get("P", "")
        if paper and paper not in ("—", "-"):
            cap = f"{cap} ({paper})"
        impl = h.get("Existing implementation") or h.get("Technical control present") or ""
        status_raw = h.get("Status") or h.get("Status and note") or ""
        evidence = h.get("Evidence", "")
        gap_parts = [h.get("Gap", ""), h.get("Planned action", ""), h.get("Organisational owner needed", "")]
        if "Status and note" in h:
            # two-column table: the note carries implementation and gap
            impl = impl or status_raw
        gap = " · ".join(p for p in gap_parts if p and p not in ("—", "-"))
        cat = category(status_raw if "Status and note" not in h else status_raw.split(":")[0])
        rows.append({
            "section": section, "id": rid, "cap": cap, "module": modules(impl + " " + cap),
            "impl": impl, "evidence": evidence, "status": cat,
            "status_raw": re.sub(r"\*\*", "", status_raw.split(":")[0])[:60],
            "gap": gap, "note": notes(line),
        })

    counts = Counter(r["status"] for r in rows)
    req_rows = [r for r in rows if r["id"].startswith("R-")]
    bp_rows = [r for r in rows if r["id"].startswith("BP")]
    out = []
    out.append("# PRECISION — Requirements Traceability Matrix\n")
    out.append("Version 1.0 · 2026-12-11 · Evidence basis: commit `29d34c0` plus the uncommitted working tree.\n")
    out.append("**What this is.** A normalised rendering of the project's own matrix, "
               "[`docs/REQUIREMENTS_TRACEABILITY.md`](../REQUIREMENTS_TRACEABILITY.md), whose requirements "
               "`R-nn` come from the CSA paper *Agentic AI Identity and Access Management: A New Approach* "
               "and `BP` steps from the project's workflow blueprint. Generated by "
               "`PRECISION_ARCHITECTURE_SOURCE/report-src/gen_traceability.py`.\n")
    out.append("**How to read it.**\n")
    out.append("- *Status* uses the report's eight categories; the project's original word is kept in brackets. "
               "No status recorded by the project has been raised. Where this review found a problem, it is "
               "added as a **Review note** instead of silently changing the status.")
    out.append("- *Implementation module* is **indicative**: derived from keywords in the implementation text to "
               "point a reader at the right package. It is not itself evidence.")
    out.append("- *Source evidence* is the project's implementation statement; *Test evidence* is the test file, "
               "gate (`G1`–`G9`), end-to-end scenario (`E2E-*`) or shorthand (`T-TC`, `T-DI`, `T-LW`, `T-AI`, "
               "`T-P12C`, `T-DW`, `T-ST`, `T-CORS`, `RT12`, `UI12`) cited by the project. Shorthands are "
               "defined in the source document.")
    out.append("- In this review the backend suite (1,718 tests) was executed; all passed once a test-harness "
               "token-expiry defect was accounted for. Live gates were **not** re-run; gate evidence is as "
               "recorded by the project.\n")
    out.append("## Summary\n")
    out.append("| Status | Rows |\n|---|---|")
    for cat in ["IMPLEMENTED AND VERIFIED", "IMPLEMENTED, NOT FULLY VERIFIED", "PARTIALLY IMPLEMENTED",
                "DOCUMENTED ONLY", "DEFERRED", "BLOCKED EXTERNAL", "NOT IMPLEMENTED", "NOT APPLICABLE",
                "UNCLASSIFIED"]:
        if counts.get(cat) or cat in ("DOCUMENTED ONLY",):
            out.append(f"| {cat} | {counts.get(cat, 0)} |")
    out.append(f"| **Total** | **{len(rows)}** ({len(req_rows)} requirement rows, {len(bp_rows)} blueprint steps) |\n")
    out.append("Some rows cover a range of requirements (for example `R-276 – R-284`), so row counts are not "
               "requirement counts. *DOCUMENTED ONLY* is not used by the project's matrix; the closest cases are "
               "rows whose evidence is a document (for example R-249 MAESTRO, \"VERIFIED (document)\").\n")
    current = None
    for r in rows:
        if r["section"] != current:
            current = r["section"]
            out.append(f"\n## {current}\n")
            out.append("| Requirement | Expected capability | Implementation module (indicative) | Source evidence | Test evidence | Status | Remaining gap | Review note |")
            out.append("|---|---|---|---|---|---|---|---|")
        out.append("| " + " | ".join(esc(x) for x in [
            r["id"], r["cap"], r["module"], r["impl"], r["evidence"],
            f"{r['status']} ({r['status_raw']})", r["gap"], r["note"]]) + " |")
    OUT.write_text("\n".join(out) + "\n")
    COUNTS.write_text(json.dumps({"rows": len(rows), "requirement_rows": len(req_rows),
                                  "blueprint_rows": len(bp_rows), "by_status": counts,
                                  "with_review_note": sum(1 for r in rows if r["note"])}, indent=2))
    print(f"wrote {OUT} rows={len(rows)} counts={dict(counts)} notes={sum(1 for r in rows if r['note'])}")


if __name__ == "__main__":
    main()
