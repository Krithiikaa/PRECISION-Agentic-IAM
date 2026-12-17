#!/usr/bin/env python3
"""Build the PRECISION technical documentation (HTML + PDF).

Usage:  python3 build.py [--no-pdf] [--draft]   (--draft: placeholder for missing diagrams; never for delivery)

Inputs (all relative to this file):
  chapters/*.html   chapter fragments, assembled in filename order
  style.css         screen + print stylesheet
  ../diagrams/<id>/<id>.svg   static light-theme exports of the Archify diagrams
  <repo>/docs/console/*.png   real console screenshots captured by the project's e2e scripts

Shortcodes inside chapter fragments:
  <figure class="diagram" data-src="<id>">caption html</figure>   -> embedded SVG + numbered caption
  <figure class="shot" data-img="docs/console/x.png">caption</figure> -> embedded screenshot
  [[IV]] [[INV]] [[PI]] [[DO]] [[DF]] [[BE]] [[NI]] [[NA]]          -> evidence-status badges
  <table data-caption="...">                                        -> numbered table caption

Outputs:
  ../../PRECISION_COMPLETE_TECHNICAL_DOCUMENTATION.html (self-contained)
  ../../PRECISION_COMPLETE_TECHNICAL_DOCUMENTATION.pdf  (Chrome print, outline, page numbers)
"""
from __future__ import annotations

import base64
import html
import json
import re
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
SRC_ROOT = HERE.parent                      # PRECISION_ARCHITECTURE_SOURCE
OUT_DIR = SRC_ROOT.parent                   # docs/final-documentation
REPO = OUT_DIR.parent.parent
OUT_HTML = OUT_DIR / "PRECISION_COMPLETE_TECHNICAL_DOCUMENTATION.html"
OUT_PDF = OUT_DIR / "PRECISION_COMPLETE_TECHNICAL_DOCUMENTATION.pdf"
PAGEMAP = HERE / "pagemap.json"
CHROME = "google-chrome"

STATUS = {
    "IV": ("iv", "IMPLEMENTED AND VERIFIED"),
    "INV": ("inv", "IMPLEMENTED, NOT FULLY VERIFIED"),
    "PI": ("pi", "PARTIALLY IMPLEMENTED"),
    "DO": ("do", "DOCUMENTED ONLY"),
    "DF": ("df", "DEFERRED"),
    "BE": ("be", "BLOCKED EXTERNAL"),
    "NI": ("ni", "NOT IMPLEMENTED"),
    "NA": ("na", "NOT APPLICABLE"),
}


def slug(text: str) -> str:
    s = re.sub(r"<[^>]+>", "", text)
    s = re.sub(r"[^a-z0-9]+", "-", s.lower()).strip("-")
    return s[:60] or "s"


def strip_tags(s: str) -> str:
    return html.unescape(re.sub(r"<[^>]+>", "", s)).strip()


def data_uri(path: Path, mime: str) -> str:
    return f"data:{mime};base64," + base64.b64encode(path.read_bytes()).decode()


def assemble(pagemap: dict[str, int]) -> tuple[str, list[dict]]:
    parts = [p.read_text() for p in sorted((HERE / "chapters").glob("*.html"))]
    body = "\n".join(parts)

    # --- status badges
    def badge(m):
        cls, label = STATUS[m.group(1)]
        return f'<span class="st {cls}">{label}</span>'
    body = re.sub(r"\[\[(IV|INV|PI|DO|DF|BE|NI|NA)\]\]", badge, body)

    # --- headings: number chapters (h1 inside section.chapter), h2, h3
    toc: list[dict] = []
    used_ids: set[str] = set()
    counters = {"ch": 0, "h2": 0, "h3": 0}
    in_front = {"v": True}

    def uniq(i: str) -> str:
        base, n = i, 2
        while i in used_ids:
            i = f"{base}-{n}"; n += 1
        used_ids.add(i)
        return i

    out = []
    pos = 0
    pat = re.compile(r'<section class="(chapter|front)"[^>]*>|<h([123])([^>]*)>(.*?)</h\2>', re.S)
    for m in pat.finditer(body):
        out.append(body[pos:m.start()])
        pos = m.end()
        if m.group(1):
            in_front["v"] = m.group(1) == "front"
            out.append(m.group(0))
            continue
        level, attrs, inner = int(m.group(2)), m.group(3), m.group(4)
        idm = re.search(r'id="([^"]+)"', attrs)
        hid = uniq(idm.group(1) if idm else slug(inner))
        attrs = re.sub(r'\s*id="[^"]+"', "", attrs)
        num = ""
        if not in_front["v"] and "nonum" not in attrs:
            if level == 1:
                counters["ch"] += 1; counters["h2"] = 0; counters["h3"] = 0
                num = f'{counters["ch"]}'
            elif level == 2:
                counters["h2"] += 1; counters["h3"] = 0
                num = f'{counters["ch"]}.{counters["h2"]}'
            else:
                counters["h3"] += 1
                num = f'{counters["ch"]}.{counters["h2"]}.{counters["h3"]}'
        label = (f'<span class="secnum">{num}</span>' if num else "") + inner
        out.append(f'<h{level} id="{hid}"{attrs}>{label}</h{level}>')
        if level <= 2 and "notoc" not in attrs:
            toc.append({"level": level, "id": hid, "num": num, "title": strip_tags(inner)})
    out.append(body[pos:])
    body = "".join(out)

    # --- figures
    fig = {"n": 0}

    def diagram(m):
        attrs, cap = m.group(1), m.group(2)
        did = re.search(r'data-src="([^"]+)"', attrs).group(1)
        svg = SRC_ROOT / "diagrams" / did / f"{did}.svg"
        fig["n"] += 1
        if not svg.exists():
            if "--draft" in sys.argv:
                return (f'<figure class="diagram"><div style="border:2px dashed #b33;padding:40px;color:#b33">DRAFT: diagram {did} not yet exported</div>'
                        f'<figcaption><b>Figure {fig["n"]}.</b> {cap}</figcaption></figure>')
            raise SystemExit(f"missing diagram export: {svg}")
        interactive = f"PRECISION_ARCHITECTURE_SOURCE/diagrams/{did}/{did}.html"
        return (f'<figure class="diagram" id="fig-{did}">'
                f'<img alt="{html.escape(strip_tags(cap))}" src="{data_uri(svg, "image/svg+xml")}">'
                f'<figcaption><a class="open screen-only" href="{interactive}">Open interactive diagram ↗</a>'
                f'<b>Figure {fig["n"]}.</b> {cap}</figcaption></figure>')

    def shot(m):
        attrs, cap = m.group(1), m.group(2)
        rel = re.search(r'data-img="([^"]+)"', attrs).group(1)
        # embed the cropped JPEG derivative (top of page) when present; cite the original capture
        name = Path(rel).stem
        crop = SRC_ROOT / "screenshots" / f"{name}.jpg"
        p = crop if crop.exists() else REPO / rel
        if not p.exists():
            raise SystemExit(f"missing screenshot: {p}")
        fig["n"] += 1
        mime = "image/jpeg" if p.suffix == ".jpg" else "image/png"
        return (f'<figure class="diagram shot"><img alt="{html.escape(strip_tags(cap))}" src="{data_uri(p, mime)}">'
                f'<figcaption><b>Figure {fig["n"]}.</b> {cap} <span class="ev">[{rel}]</span></figcaption></figure>')
    # resolve [[fig:NN]] cross-references (NN = diagram id prefix) to printed figure numbers
    order = re.findall(r'<figure class="(diagram|shot)"([^>]*)>', body)
    fignum, n = {}, 0
    for kind, attrs in order:
        n += 1
        if kind == "diagram":
            did = re.search(r'data-src="([^"]+)"', attrs).group(1)
            fignum[did.split("-")[0]] = (n, did)
    def figref(m):
        if m.group(1) not in fignum:
            raise SystemExit(f"unresolved figure reference: {m.group(0)}")
        num, did = fignum[m.group(1)]
        return f'<a href="#fig-{did}">Figure {num}</a>'
    body = re.sub(r'\[\[fig:([0-9a-z]+)\]\]', figref, body)
    # one pass, so diagrams and screenshots are numbered in document order
    def any_figure(m):
        sub = re.match(r'<figure class="(diagram|shot)"([^>]*)>(.*?)</figure>', m.group(0), re.S)
        inner = re.match(r'<figure class="\w+"([^>]*)>(.*?)</figure>', m.group(0), re.S)
        return diagram(inner) if sub.group(1) == "diagram" else shot(inner)
    body = re.sub(r'<figure class="(?:diagram|shot)"[^>]*>.*?</figure>', any_figure, body, flags=re.S)

    # --- numbered table captions
    tab = {"n": 0}

    def table(m):
        tab["n"] += 1
        attrs = m.group(1)
        cap = re.search(r'data-caption="([^"]*)"', attrs).group(1)
        attrs = re.sub(r'\s*data-caption="[^"]*"', "", attrs)
        return f'<table{attrs}><caption>Table {tab["n"]}. {cap}</caption>'
    body = re.sub(r'<table([^>]*data-caption="[^"]*"[^>]*)>', table, body)

    # --- TOC (print) and sidebar (screen)
    def pg(e):
        v = pagemap.get(e["id"])
        return str(v) if v else "—"
    toc_items = []
    for e in toc:
        if e["level"] == 1 and not e["num"] and e["id"] in ("toc",):
            continue
        cls = "l1" if e["level"] == 1 else "l2"
        num = f'{e["num"]}&nbsp;&nbsp;' if e["num"] else ""
        toc_items.append(f'<li class="{cls}"><a href="#{e["id"]}"><span class="ttl">{num}{html.escape(e["title"])}</span>'
                         f'<span class="dots"></span><span class="pg">{pg(e)}</span></a></li>')
    body = body.replace("<!--TOC-->", "<ol>" + "\n".join(toc_items) + "</ol>")

    side, open_l1 = [], False
    for e in toc:
        num = f'{e["num"]} ' if e["num"] else ""
        if e["level"] == 1:
            if open_l1:
                side.append("</ol></li>")
            side.append(f'<li><a href="#{e["id"]}">{num}{html.escape(e["title"])}</a><ol>')
            open_l1 = True
        else:
            side.append(f'<li><a href="#{e["id"]}">{num}{html.escape(e["title"])}</a></li>')
    if open_l1:
        side.append("</ol></li>")

    css = (HERE / "style.css").read_text()
    doc = f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>PRECISION — Comprehensive Technical Documentation of an Agentic AI IAM Framework</title>
<meta name="description" content="Repository-backed technical documentation of the PRECISION Agentic IAM proof of concept.">
<style>{css}</style></head>
<body><div class="layout">
<nav class="sidebar" aria-label="Contents"><div class="brand">PRECISION</div>
<div class="brand-sub">Technical documentation v1.0 · 2026-12-11</div>
<input id="navq" type="search" placeholder="Filter sections…" aria-label="Filter sections">
<ol id="navlist">{''.join(side)}</ol></nav>
<main class="doc">{body}</main></div>
<script>
(() => {{
  const links = [...document.querySelectorAll('#navlist a')];
  const byId = new Map(links.map(a => [a.getAttribute('href').slice(1), a]));
  const heads = [...document.querySelectorAll('main h1[id], main h2[id]')];
  const obs = new IntersectionObserver(es => {{
    es.forEach(e => {{ if (e.isIntersecting) {{
      links.forEach(a => a.classList.remove('active'));
      const a = byId.get(e.target.id); if (!a) return;
      a.classList.add('active');
      document.querySelectorAll('#navlist > li').forEach(li => li.classList.remove('open'));
      a.closest('#navlist > li')?.classList.add('open');
      a.scrollIntoView({{block: 'nearest'}});
    }} }});
  }}, {{rootMargin: '0px 0px -80% 0px'}});
  heads.forEach(h => obs.observe(h));
  const q = document.getElementById('navq');
  q.addEventListener('input', () => {{
    const v = q.value.trim().toLowerCase();
    document.querySelectorAll('#navlist > li').forEach(li => {{
      const hit = !v || li.textContent.toLowerCase().includes(v);
      li.style.display = hit ? '' : 'none';
      li.classList.toggle('open', !!v && hit);
    }});
  }});
}})();
</script></body></html>"""
    return doc, toc


def print_pdf(html_path: Path, pdf_path: Path) -> None:
    with tempfile.TemporaryDirectory() as prof:
        subprocess.run([CHROME, "--headless=new", "--disable-gpu", f"--user-data-dir={prof}",
                        "--no-pdf-header-footer", "--generate-pdf-document-outline",
                        "--run-all-compositor-stages-before-draw", "--virtual-time-budget=20000",
                        f"--print-to-pdf={pdf_path}", html_path.as_uri()],
                       check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=600)


def page_texts(pdf: Path) -> list[str]:
    n = int(re.search(r"Pages:\s+(\d+)", subprocess.run(["pdfinfo", str(pdf)], capture_output=True, text=True).stdout).group(1))
    txt = subprocess.run(["pdftotext", "-layout", str(pdf), "-"], capture_output=True, text=True).stdout
    pages = txt.split("\f")
    return [re.sub(r"\s+", " ", p) for p in pages[:n]]


def locate(pdf: Path, toc: list[dict]) -> dict[str, int]:
    pages = page_texts(pdf)
    # skip front matter up to and including the TOC pages: first page whose text has "Table of Contents"
    start = 0
    for i, t in enumerate(pages):
        if "Table of Contents" in t:
            start = i
    # advance past consecutive TOC pages (they contain many dotted entries)
    found: dict[str, int] = {}
    cursor = start + 1
    for e in toc:
        needle = (f'{e["num"]} {e["title"]}' if e["num"] else e["title"])
        needle = re.sub(r"\s+", " ", needle)[:48]
        for i in range(cursor, len(pages)):
            if needle in pages[i]:
                found[e["id"]] = i + 1
                cursor = i
                break
        else:
            for i in range(0, len(pages)):
                if needle in pages[i]:
                    found[e["id"]] = i + 1
                    break
    return found


def main() -> None:
    pagemap = json.loads(PAGEMAP.read_text()) if PAGEMAP.exists() else {}
    doc, toc = assemble(pagemap)
    OUT_HTML.write_text(doc)
    print(f"html: {OUT_HTML} ({OUT_HTML.stat().st_size/1e6:.2f} MB), {len(toc)} toc entries")
    if "--no-pdf" in sys.argv:
        return
    for attempt in range(3):
        print_pdf(OUT_HTML, OUT_PDF)
        new = locate(OUT_PDF, toc)
        missing = [e["id"] for e in toc if e["id"] not in new]
        if new == pagemap:
            break
        pagemap = new
        PAGEMAP.write_text(json.dumps(pagemap, indent=1))
        doc, toc = assemble(pagemap)
        OUT_HTML.write_text(doc)
        print(f"pass {attempt+1}: re-rendered with {len(new)} page refs; missing {missing[:8]}")
    print(f"pdf: {OUT_PDF} ({OUT_PDF.stat().st_size/1e6:.2f} MB)")


if __name__ == "__main__":
    main()
