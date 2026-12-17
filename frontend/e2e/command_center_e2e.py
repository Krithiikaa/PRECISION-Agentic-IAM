"""Live Agent Execution Command Center, in a real browser, on the RUNNING system.

Every check compares what the console shows with what the SERVER returns for
the same workflow. Where a condition cannot be produced on demand (a dropped
stream), the browser's fetch is made to fail once and the label says
INJECTED; the events themselves are always real.

Usage (stack running, console on :5173):
    cd backend && set -a && . ../.env && set +a
    python ../frontend/e2e/command_center_e2e.py
"""
from __future__ import annotations

import asyncio
import json
import pathlib
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.request

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import websockets  # noqa: E402

from console_e2e import BASE, PORT, SHOTS, Browser  # noqa: E402
from phase12_ui_e2e import (INTERCEPT, api, by_label, clear_rules, set_field,  # noqa: E402
                            wait_sel)

PASS = FAIL = 0
DOCS = [{"type": t, "content": f"{t} scan"} for t in ("IDENTITY_PROOF", "INCOME_PROOF", "ADDRESS_PROOF")]


def check(label: str, ok: bool, detail: str = "") -> None:
    global PASS, FAIL
    PASS += bool(ok)
    FAIL += not ok
    print(f"  [{'PASS' if ok else 'FAIL'}] {label}" + ("" if ok else f"  -- {detail}"))


async def cc(b: Browser, attr: str):
    return await b.js(f"document.querySelector('[data-testid=command-center]')?.dataset.{attr}")


async def wait_cc(b: Browser, attr: str, values: set[str], timeout: float = 90) -> str | None:
    deadline = time.time() + timeout
    value = None
    while time.time() < deadline:
        value = await cc(b, attr)
        if value in values:
            return value
        await asyncio.sleep(0.5)
    return value


async def card_status(b: Browser, key: str):
    return await b.js(f"document.querySelector('[data-testid=cc-card][data-key=\"{key}\"]')?.dataset.status")


async def terminal_seqs(b: Browser) -> list[int]:
    return await b.js("[...document.querySelectorAll('[data-testid=cc-terminal-log] [data-seq]')]"
                      ".map(e => Number(e.dataset.seq))") or []


async def submit_in_ui(b: Browser, amount: str, income: str = "150000") -> str | None:
    await set_field(b, by_label("Amount (INR)"), amount)
    await set_field(b, by_label("Monthly income (INR)"), income)
    await b.click("Submit to the agents →")
    if not await b.wait_for("Submitted wf-", timeout=20):
        return None
    return await b.js("(document.body.innerText.match(/Submitted (wf-[0-9a-f]+)/) || [])[1]")


async def select_row(b: Browser, workflow_id: str) -> None:
    await b.js(f"[...document.querySelectorAll('tbody tr')].find(r => r.innerText.includes("
               f"{json.dumps(workflow_id)}))?.click(); true")


async def scenarios(b: Browser) -> None:
    print("\n1. Submission activates the Command Center (loan.officer)")
    check("Keycloak login as loan.officer", await b.login("loan.officer"))
    await b.route("workflow")
    wf = await submit_in_ui(b, "400000")
    check("server confirmed the submission", bool(wf), str(wf))
    check("Command Center activated without any further click",
          await wait_sel(b, "[data-testid=command-center]", 10))
    check("it is watching the submitted workflow", await b.has(wf or "<none>"))
    check("live stream connected", await wait_cc(b, "conn", {"live"}, 20) == "live")
    final = await wait_cc(b, "status", {"APPROVED", "DECLINED", "FAILED"})
    _, server = api("GET", f"/api/v1/loan-workflows/{wf}", user="loan.officer")
    check("final status is the server's", final == server.get("status") == "APPROVED",
          f"ui={final} server={server.get('status')}")
    await asyncio.sleep(2)
    for step in ("kyc", "risk_assessment", "credit_analysis", "document_verification",
                 "fraud_detection", "decision"):
        check(f"card {step}: completed", await card_status(b, f"step:{step}") == "completed")
    _, history = api("GET", f"/api/v1/loan-workflows/{wf}/events", user="loan.officer")
    server_seqs = [e["seq"] for e in history["events"]]
    seqs = await terminal_seqs(b)
    check("terminal shows exactly the server's events (synchronised)",
          sorted(seqs) == sorted(server_seqs), f"ui={len(seqs)} server={len(server_seqs)}")
    check("no event appears twice", len(seqs) == len(set(seqs)))
    check("terminal is in seq order", seqs == sorted(seqs))
    check("ANS discovery is correlated and shown", await b.has("ANS"))
    text = await b.js("document.querySelector('[data-testid=command-center]').innerText")
    check("no token or key material rendered", "eyJ" not in text and "PRIVATE KEY" not in text)
    check("host telemetry is NOT shown to a loan officer (server refuses)",
          await b.has("Unavailable for your role"))
    await b.shot("70-command-center-approved.png")

    print("\n2. Human approval: waiting, then resume (live, no reload)")
    wf2 = await submit_in_ui(b, "2500000", "900000")
    check("second submission accepted", bool(wf2))
    check("Command Center switched to the new workflow",
          await wait_cc(b, "status", {"AWAITING_APPROVAL"}) == "AWAITING_APPROVAL")
    check("decision card waits for a human", await card_status(b, "step:decision") == "awaiting")
    await b.shot("71-command-center-awaiting.png")
    _, paused = api("GET", f"/api/v1/loan-workflows/{wf2}", user="auditor")
    approval_id = (paused.get("approval") or {}).get("approval_id")
    code, _ = api("POST", f"/api/v1/hitl/approvals/{approval_id}/decide",
                  user="loan.officer.2", body={"decision": "APPROVED"})
    check("a second officer approves (real HITL)", code == 200, str(code))
    check("the view follows the resume to APPROVED",
          await wait_cc(b, "status", {"APPROVED"}, 90) == "APPROVED")
    await asyncio.sleep(1.5)
    check("decision card completed after resume", await card_status(b, "step:decision") == "completed")

    print("\n3. Filters and auto-scroll controls")
    await b.js("(() => { const s = document.querySelector('select[aria-label=\"Filter by component\"]');"
               "Object.getOwnPropertyDescriptor(HTMLSelectElement.prototype,'value').set.call(s,'AEM');"
               "s.dispatchEvent(new Event('change',{bubbles:true})); return true; })()")
    await asyncio.sleep(0.5)
    comps = await b.js("[...document.querySelectorAll('[data-testid=cc-terminal-log] [data-seq] span:nth-child(2)')]"
                       ".map(s => s.innerText.trim())")
    check("component filter shows only AEM lines", bool(comps) and set(comps) == {"AEM"}, str(set(comps or [])))
    await b.js("(() => { const s = document.querySelector('select[aria-label=\"Filter by component\"]');"
               "Object.getOwnPropertyDescriptor(HTMLSelectElement.prototype,'value').set.call(s,'');"
               "s.dispatchEvent(new Event('change',{bubbles:true})); return true; })()")
    await b.click("Pause scroll")
    check("pausing auto-scroll keeps the stream connected", await cc(b, "conn") == "live")
    await b.click("Resume scroll")

    print("\n4. Containment shown live as a cancelled approval")
    wf3 = await submit_in_ui(b, "2500000", "900000")
    check("third submission paused for a human",
          await wait_cc(b, "status", {"AWAITING_APPROVAL"}) == "AWAITING_APPROVAL")
    code, inc = api("POST", "/api/v1/security/incidents", machine=True, body={
        "agent_did": "did:poc:agent:decision-001",
        "justification": "Command Center E2E: containment during a paused workflow"})
    check("decision-001 contained by the identity administrator", code == 201, str(code))
    deadline, status = time.time() + 20, None
    while time.time() < deadline:
        status = await card_status(b, "step:decision")
        if status == "cancelled":
            break
        await asyncio.sleep(0.5)
    check("the decision card shows the approval CANCELLED by containment, live", status == "cancelled", str(status))
    await b.shot("72-command-center-containment.png")
    code, _ = api("POST", f"/api/v1/security/incidents/{inc.get('incident_id')}/reinstate",
                  user="iam.admin", body={"review": "Command Center E2E: synthetic containment, agent verified clean."})
    check("reinstated by a different principal (human IAM_ADMIN)", code == 200, str(code))

    print("\n5. Refresh: history is persisted")
    check("login again after reload (token is memory-only)", await b.login("loan.officer"))
    await b.route("workflow")
    await asyncio.sleep(1.5)
    await select_row(b, wf)
    await wait_sel(b, "[data-testid=cc-terminal-log] [data-seq]", 20)
    await asyncio.sleep(1.5)
    seqs = await terminal_seqs(b)
    check("after a reload the same execution history is shown", sorted(seqs) == sorted(server_seqs),
          f"ui={len(seqs)} server={len(server_seqs)}")

    print("\n6. Reconnection (INJECTED: the first stream request fails)")
    await b.js(INTERCEPT)
    await b.js("window.__rules.push({left: 1, path: '/events/stream', method: 'GET', mode: 'status', status: 503}); true")
    await select_row(b, wf2)
    reconnected = await wait_cc(b, "conn", {"live"}, 25)
    check("INJECTED drop: the console reconnects to LIVE by itself", reconnected == "live", str(reconnected))
    title = await b.js("document.querySelector('[data-testid=cc-live]').title")
    check("the reconnection is reported", "reconnection" in (title or ""), str(title))
    seqs = await terminal_seqs(b)
    check("no duplicates after reconnecting", len(seqs) == len(set(seqs)) and len(seqs) > 0)
    await clear_rules(b)

    print("\n7. Workflow-level access: another officer is refused by policy")
    check("Keycloak login as loan.officer.2", await b.login("loan.officer.2"))
    await b.route("workflow")
    await asyncio.sleep(1.5)
    await select_row(b, wf)
    check("loan.officer.2 sees the server's refusal for loan.officer's workflow",
          await wait_cc(b, "conn", {"denied"}, 15) == "denied")
    check("...and no execution events", not await terminal_seqs(b))

    print("\n8. Auditor: real host telemetry; phone width; reduced motion")
    check("Keycloak login as auditor", await b.login("auditor"))
    await b.route("workflow")
    await asyncio.sleep(1.5)
    await select_row(b, wf)
    check("telemetry panel shows measured figures", await wait_sel(b, "[data-testid=cc-telemetry]", 15))
    tele = await b.js("document.querySelector('[data-testid=cc-telemetry]').innerText")
    check("token usage is reported Unavailable, not invented", "Unavailable" in tele and "no LLM calls" in tele)
    await b.shot("73-command-center-auditor.png")
    await b.viewport(390, 844, 2)
    await asyncio.sleep(1)
    width = await b.js("document.documentElement.scrollWidth")
    check("no horizontal page scroll at 390 px with the Command Center open", width <= 392, str(width))
    overflow = await b.js("[...document.querySelectorAll('[data-testid=cc-card]')].some(c => "
                          "c.getBoundingClientRect().right > window.innerWidth + 1)")
    check("timeline cards fit the phone width", not overflow)
    await b.js("document.querySelector('[data-testid=command-center]').scrollIntoView(); true")
    await asyncio.sleep(0.8)
    await b.shot("74-command-center-mobile.png")
    await b.viewport(1440, 900)
    await b.send("Emulation.setEmulatedMedia", features=[{"name": "prefers-reduced-motion", "value": "reduce"}])
    await b.route("overview")
    anim = await b.js("getComputedStyle(document.querySelector('.ribbon-track')).animationName")
    check("reduced motion: the ribbon is static", anim == "none", str(anim))
    await b.route("workflow")
    await asyncio.sleep(1)
    await select_row(b, wf)
    check("reduced motion: the Command Center still renders its server state",
          await wait_cc(b, "status", {"APPROVED"}, 20) == "APPROVED")


async def run() -> None:
    SHOTS.mkdir(parents=True, exist_ok=True)
    profile = tempfile.mkdtemp(prefix="console-cc-")
    chrome = subprocess.Popen(
        ["google-chrome", "--headless=new", "--disable-gpu", "--no-sandbox", "--hide-scrollbars",
         f"--remote-debugging-port={PORT}", f"--user-data-dir={profile}", "about:blank"],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        page = None
        for _ in range(50):
            try:
                page = next(t for t in json.loads(urllib.request.urlopen(
                    f"http://127.0.0.1:{PORT}/json/list", timeout=2).read()) if t["type"] == "page")
                break
            except Exception:  # noqa: BLE001
                time.sleep(0.2)
        async with websockets.connect(page["webSocketDebuggerUrl"], max_size=None) as ws:
            b = Browser(ws)
            await b.send("Page.enable")
            await b.send("Network.enable")
            await b.viewport(1440, 900)
            await scenarios(b)
    finally:
        chrome.terminate()
        shutil.rmtree(profile, ignore_errors=True)


def main() -> int:
    asyncio.run(run())
    print(f"\n  {PASS} passed, {FAIL} failed  ·  screenshots: {SHOTS}")
    return 1 if FAIL else 0


if __name__ == "__main__":
    sys.exit(main())
