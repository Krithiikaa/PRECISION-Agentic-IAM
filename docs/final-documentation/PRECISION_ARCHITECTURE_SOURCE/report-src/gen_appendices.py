#!/usr/bin/env python3
"""Generate the appendix chapter (chapters/90-appendices.html) from the
evidence tables kept in ../data/. Re-run after editing the data files.

The data files are copies of the review's evidence dossiers (route tables
and column inventory); this script only re-formats them, it adds nothing.
"""
from __future__ import annotations

import html
import re
from pathlib import Path

HERE = Path(__file__).resolve().parent
DATA = HERE.parent / "data"
OUT = HERE / "chapters" / "90-appendices.html"


def inline(md: str) -> str:
    s = html.escape(md.strip())
    s = re.sub(r"`([^`]+)`", r"<code>\1</code>", s)
    s = re.sub(r"\*\*([^*]+)\*\*", r"<b>\1</b>", s)
    return s


def md_table(lines: list[str], caption: str, widths: list[str]) -> str:
    rows = [l for l in lines if l.startswith("|")]
    head = [c for c in rows[0].strip("|").split("|")]
    body = rows[2:]
    out = [f'<table class="fixed dense api" data-caption="{html.escape(caption)}">']
    out.append("<colgroup>" + "".join(f'<col style="width:{w}">' if w else "<col>" for w in widths) + "</colgroup>")
    out.append("<tr>" + "".join(f"<th>{inline(h)}</th>" for h in head) + "</tr>")
    for r in body:
        cells = r.strip().strip("|").split("|")
        cells += [""] * (len(head) - len(cells))
        out.append("<tr>" + "".join(f"<td>{inline(c)}</td>" for c in cells[: len(head)]) + "</tr>")
    out.append("</table>")
    return "\n".join(out)


def columns_section(text: str) -> str:
    parts = []
    domain = None
    for block in re.split(r"\n(?=\*\*[A-Z])", text):
        m = re.match(r"\*\*([^*]+)\*\*", block.strip())
        if not m:
            continue
        domain = m.group(1).strip()
        code = re.search(r"```\n(.*?)```", block, re.S)
        if not code:
            continue
        title = re.sub(r"\b(Ans|Hitl|Jit|Mcp|Kyc|A2A)\b", lambda m: m.group(1).upper(), domain.title())
        parts.append(f'<h3 class="notoc">{html.escape(title)}</h3>')
        parts.append(f'<pre class="cols">{html.escape(code.group(1).rstrip())}</pre>')
    return "\n".join(parts)


def main() -> None:
    iam = (DATA / "api_routes_iam.md").read_text().splitlines()
    ans = (DATA / "api_routes_ans.md").read_text().splitlines()
    cols = (DATA / "db_columns.md").read_text()
    html_out = f"""<section class="chapter appendix" id="ch-appendices">
<h1 id="appendices">Appendices</h1>
<p class="lead">Reference material generated from the review's evidence tables (<code>PRECISION_ARCHITECTURE_SOURCE/data/</code>) by <code>report-src/gen_appendices.py</code>. Route and column facts were read from source at commit 29d34c0 plus the working tree. The IAM API route count (109: 64 GET, 42 POST, 2 PUT, 1 DELETE) was re-confirmed in this review by enumerating <code>create_app().routes</code>.</p>

<h2 id="appx-a-iam-api">Appendix A: IAM API route inventory</h2>
<p class="small">"public" routes are allow-listed with a written reason in <code>backend/tests/test_route_security_inventory.py</code>. Each guard operation is decided in control-plane Rego (Chapter 11, Chapter 18). Routes in <code>customers.py</code> and <code>sanctions.py</code>, and the <code>/loan-workflows/{{id}}/events</code> routes, live in uncommitted (Phase 13a) files.</p>
{md_table(iam, "IAM API routes (backend/app/api/routes/*.py)", ["6%", "30%", "15%", "15%", ""])}

<h2 id="appx-b-ans-api">Appendix B: ANS service routes</h2>
<p class="small">The ANS is a separate FastAPI process on :8100. Its read routes are public, it has no rate limiting, and it is not covered by the route-security inventory test.</p>
{md_table(ans, "ANS routes (backend/app/ans/service.py)", ["6%", "28%", "14%", "26%", ""])}

<h2 id="appx-c-agent-api">Appendix C: Agent process routes</h2>
<p>Each agent runs <code>python -m app.agents.service</code> and serves the same 15 routes (<code>backend/app/agents/service.py</code>):</p>
<ul>
<li>GET <code>/health</code>, <code>/ready</code>, <code>/identity</code>, <code>/did-document</code>, <code>/credentials</code>, <code>/ans</code>, <code>/events/stream</code></li>
<li>POST <code>/task</code>, <code>/sign</code>, <code>/verify</code>, <code>/present</code>, <code>/coordinate</code>, <code>/work</code>, <code>/a2a/send</code>, <code>/a2a/inbound</code></li>
</ul>
<p>Only <code>/work</code> authenticates its caller (with a signed peer instruction). The default bind address is <code>0.0.0.0</code> (Chapter 10).</p>

<h2 id="appx-d-columns">Appendix D: Database column inventory</h2>
<p class="small">Notation: <code>+TS</code> = <code>created_at</code>/<code>updated_at</code> TIMESTAMPTZ; PK, FK→table.col, UQ (unique), IX (indexed), NN (not null). JSON columns are JSONB on PostgreSQL. Enums are VARCHAR(32) with CHECK constraints. Source: <code>backend/app/db/models/*.py</code> and <code>backend/alembic/versions/*.py</code>.</p>
{columns_section(cols)}
</section>
"""
    OUT.write_text(html_out)
    print(f"wrote {OUT} ({len(html_out)} bytes)")


if __name__ == "__main__":
    main()
