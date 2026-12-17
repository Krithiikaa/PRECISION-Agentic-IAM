"""Phase 13a gate: customers, KYC and sanctions screening on the RUNNING system.

Every hop is real: the official UN and OFAC lists are downloaded from their
publishers, officers sign in through Keycloak, every request is decided by
OPA, and the gate creates its own customers through the same API a loan
officer uses. Each run creates new customers (one record per PAN), so it can
be repeated.

    A  lists        both official lists download, verify and load; provenance shown
    B  clean        onboard -> CLEAR -> documents -> opened -> accepted -> VERIFIED
    C  listed       a person on the live list -> POTENTIAL_MATCH with the list
                    reference -> TRUE_MATCH -> verification refused -> REJECTED
    D  separation   wrong roles, machines and unknown customers are refused
    E  audit        every step is in the trail under the customer id

Requires: scripts/run_local.sh, outbound HTTPS to scsanctions.un.org and
sanctionslistservice.ofac.treas.gov, Keycloak with the Phase 13a realm.
Usage:    cd backend && .venv/bin/python ../scripts/phase13a_gate.py
"""
from __future__ import annotations

import base64
import json
import os
import pathlib
import secrets
import struct
import sys
import urllib.error
import urllib.parse
import urllib.request
import zlib

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import cp_sign                                                      # noqa: E402

REPO = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "backend"))

from app.core.config import get_settings                            # noqa: E402
from app.kyc.validation import verhoeff_valid                       # noqa: E402

API = "http://localhost:8000"
KEYCLOAK = get_settings().oidc_token_url
HUMANS = {"loan.officer": "loan-officer-demo", "kyc.officer": "kyc-officer-demo",
          "kyc.officer.2": "kyc-officer-2-demo", "auditor": "auditor-demo"}
PASS, FAIL = 0, 0
_tokens: dict[str, str] = {}


def token(username):
    if username not in _tokens:
        data = urllib.parse.urlencode({
            "client_id": get_settings().oidc_client_id, "grant_type": "password",
            "username": username, "password": HUMANS[username], "scope": "openid"}).encode()
        try:
            with urllib.request.urlopen(KEYCLOAK, data, timeout=15) as response:
                _tokens[username] = json.loads(response.read())["access_token"]
        except (urllib.error.URLError, OSError) as exc:
            print(f"  CANNOT GET A KEYCLOAK TOKEN for {username}: {exc}")
            sys.exit(2)
    return _tokens[username]


def call(method, path, body=None, *, human=None, principal=None, raw=False, timeout=60):
    if principal:
        data, headers = cp_sign.signed(principal, method, path.split("?", 1)[0], body)
    else:
        data = json.dumps(body).encode() if body is not None else None
        headers = {"Content-Type": "application/json"}
    if human:
        headers["Authorization"] = f"Bearer {token(human)}"
    request = urllib.request.Request(API + path, data=data, method=method, headers=headers)
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            content = response.read()
            return response.status, (content if raw else json.loads(content or b"{}"))
    except urllib.error.HTTPError as exc:
        content = exc.read()
        try:
            return exc.code, json.loads(content or b"{}")
        except json.JSONDecodeError:
            return exc.code, {"raw": content.decode(errors="replace")[:300]}
    except urllib.error.URLError as exc:
        print(f"  Cannot reach the IAM API at {API}: {exc}")
        sys.exit(2)


def check(label, actual, expected):
    global PASS, FAIL
    ok = actual == expected
    PASS += ok
    FAIL += not ok
    print(f"  [{'PASS' if ok else 'FAIL'}] {label}" + ("" if ok else
          f"\n         expected {expected!r}, got {actual!r}"))
    return ok


# --- a fresh, valid identity for each run -------------------------------------------
def new_identity(name, dob):
    letters = "ABCDEFGHJKLMNPRSTUVWXYZ"
    pan = ("".join(secrets.choice(letters) for _ in range(3)) + "P" + name[0].upper()
           + f"{secrets.randbelow(10000):04d}" + secrets.choice(letters))
    first11 = str(2 + secrets.randbelow(8)) + f"{secrets.randbelow(10**10):010d}"
    aadhaar = next(first11 + d for d in "0123456789" if verhoeff_valid(first11 + d))
    return {"full_name": name, "date_of_birth": dob, "pan": pan, "aadhaar": aadhaar,
            "phone": "9" + f"{secrets.randbelow(10**9):09d}",
            "email": f"gate.{secrets.token_hex(4)}@example.in",
            "address": {"line": "12 Cathedral Road", "city": "Chennai",
                        "state": "Tamil Nadu", "pincode": "600086"}}


def png(seed):
    def chunk(kind, data):
        return struct.pack(">I", len(data)) + kind + data + struct.pack(
            ">I", zlib.crc32(kind + data) & 0xFFFFFFFF)
    raw = b"".join(b"\x00" + bytes([seed % 256, (seed >> 8) % 256, 7]) * 4 for _ in range(4))
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", 4, 4, 8, 2, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress(raw)) + chunk(b"IEND", b""))


def upload_and_accept(cid, reviewer="kyc.officer"):
    for t in ("IDENTITY_PROOF", "ADDRESS_PROOF", "INCOME_PROOF"):
        content = png(secrets.randbelow(1 << 16))
        s, doc = call("POST", f"/api/v1/customers/{cid}/documents",
                      {"type": t, "filename": f"{t.lower()}.png",
                       "content_base64": base64.b64encode(content).decode()},
                      human="loan.officer")
        if s != 201:
            check(f"upload {t}", s, 201)
            return False
        s, got = call("GET", f"/api/v1/customers/{cid}/documents/{doc['document_id']}/content",
                      human=reviewer, raw=True)
        if not check(f"{t}: the officer opens exactly the bytes uploaded",
                     (s, got == content), (200, True)):
            return False
        s, _ = call("POST", f"/api/v1/customers/{cid}/documents/{doc['document_id']}/review",
                    {"decision": "ACCEPTED"}, human=reviewer)
        check(f"{t}: accepted by {reviewer}", s, 200)
    return True


print("A. Official sanctions lists")
status, body = call("POST", "/api/v1/sanctions/refresh",
                    principal=cp_sign.SANCTIONS_SERVICE, timeout=900)
results = {r["source"]: r for r in body.get("results", [])}
for source in ("UN", "OFAC_SDN"):
    r = results.get(source, {})
    check(f"{source} downloaded, verified and loaded", r.get("status"), "LOADED")
    if r.get("status") == "LOADED":
        print(f"         published {r['published']}, {r['record_count']} records, "
              f"sha256 {r['sha256'][:16]}...")
    elif r:
        print(f"         reason: {r.get('reason')}")
status, lists = call("GET", "/api/v1/sanctions/lists", human="kyc.officer")
check("a KYC officer sees the active lists with provenance",
      (status, sorted(x["source"] for x in lists.get("active", []))), (200, ["OFAC_SDN", "UN"]))
check("screening is available", lists.get("screening_available"), True)

print("\nB. A clean customer, onboarded and verified")
status, c = call("POST", "/api/v1/customers", new_identity("Nandini Ramaswamy", "1990-08-14"),
                 human="loan.officer")
check("a loan officer onboards", status, 201)
cid = c.get("customer_id")
screen = (c.get("screenings") or [{}])[0]
check("screened on onboarding against both lists",
      sorted(x["source"] for x in screen.get("lists", [])), ["OFAC_SDN", "UN"])
check("screening is CLEAR", screen.get("result"), "CLEAR")
if cid and upload_and_accept(cid):
    status, v = call("POST", f"/api/v1/customers/{cid}/verify",
                     {"verified_monthly_income_inr": 92000, "note": "Payslips Aug-Oct 2026"},
                     human="kyc.officer")
    check("a different person, a KYC officer, verifies", (status, v.get("kyc_status")),
          (200, "KYC_VERIFIED"))
    check("the verified income is the officer's figure", v.get("verified_monthly_income_inr"), 92000)

print("\nC. A person on the live list")
# Dawood Ibrahim Kaskar is listed by the UN (QDi.135) and by OFAC.
status, x = call("POST", "/api/v1/customers", new_identity("Dawood Ibrahim Kaskar", "1955-12-26"),
                 human="loan.officer")
check("onboarding records the person (screening does not refuse entry)", status, 201)
xid = x.get("customer_id")
s = (x.get("screenings") or [{}])[0]
check("POTENTIAL_MATCH", s.get("result"), "POTENTIAL_MATCH")
sources = {m["source"] for m in s.get("matches", [])}
check("matched on both the UN and the OFAC list", sources >= {"UN", "OFAC_SDN"}, True)
top = (s.get("matches") or [{}])[0]
print(f"         top match: {top.get('matched_name')!r} {top.get('source')} "
      f"{top.get('reference') or top.get('source_uid')} score {top.get('score')} "
      f"dob {top.get('dob_assessment')}")
if xid:
    upload_and_accept(xid)
    status, r = call("POST", f"/api/v1/customers/{xid}/verify",
                     {"verified_monthly_income_inr": 50000}, human="kyc.officer")
    check("verification refused while the match is undisposed", status, 409)
    status, _ = call("POST", f"/api/v1/customers/{xid}/screenings/{s['screening_id']}/disposition",
                     {"disposition": "TRUE_MATCH", "note": "Name and DOB agree with QDi.135"},
                     human="kyc.officer")
    check("the officer records TRUE_MATCH", status, 200)
    status, r = call("POST", f"/api/v1/customers/{xid}/verify",
                     {"verified_monthly_income_inr": 50000}, human="kyc.officer")
    check("a TRUE_MATCH can never be verified", status, 409)
    status, r = call("POST", f"/api/v1/customers/{xid}/reject",
                     {"note": "Sanctions TRUE_MATCH (UN QDi.135)"}, human="kyc.officer")
    check("rejected", (status, r.get("kyc_status")), (200, "KYC_REJECTED"))

print("\nD. Separation of duties")
fresh = new_identity("Sowmya Balakrishnan", "1993-02-02")
status, _ = call("POST", "/api/v1/customers", fresh, human="kyc.officer")
check("a KYC officer cannot onboard (cannot be their own maker)", status, 403)
status, p = call("POST", "/api/v1/customers", fresh, human="loan.officer")
pid = p.get("customer_id", "missing")
status, _ = call("POST", f"/api/v1/customers/{pid}/reject", {"note": "maker reviewing"},
                 human="loan.officer")
check("a loan officer cannot review KYC", status, 403)
status, _ = call("POST", f"/api/v1/customers/{pid}/reject", {"note": "auditor reviewing"},
                 human="auditor")
check("an auditor cannot review KYC", status, 403)
status, _ = call("POST", f"/api/v1/customers/{pid}/reject", {"note": "machine"},
                 principal=cp_sign.CORE_BANKING)
check("no machine may review KYC, even core banking", status, 403)
status, _ = call("POST", "/api/v1/customers", new_identity("Machine Made", "1980-01-01"),
                 principal=cp_sign.SANCTIONS_SERVICE)
check("the sanctions service can do nothing but lists", status, 403)
status, _ = call("POST", "/api/v1/customers/cust-000000000000/reject", {"note": "ghost"},
                 human="kyc.officer")
check("review of an unknown customer fails closed", status, 403)
status, _ = call("POST", "/api/v1/customers", fresh)
check("anonymous onboarding refused", status, 401)
status, _ = call("POST", "/api/v1/customers", fresh, human="loan.officer")
check("a second record for the same PAN is refused", status, 409)

print("\nE. Audit trail")
status, events = call("GET", f"/api/v1/audit?request_id={cid}&limit=100",
                      principal=cp_sign.IDENTITY_ADMIN)
types = {e["event_type"] for e in (events if isinstance(events, list) else [])}
for expected in ("CUSTOMER_ONBOARDED", "KYC_SCREENED", "KYC_DOCUMENT_UPLOADED",
                 "KYC_DOCUMENT_OPENED", "KYC_DOCUMENT_REVIEWED", "KYC_VERIFIED"):
    check(f"{expected} recorded", expected in types, True)
status, events = call("GET", "/api/v1/audit?event_type=SANCTIONS_LIST_LOADED&limit=5",
                      principal=cp_sign.IDENTITY_ADMIN)
check("the list download is in the trail", bool(events) and status == 200, True)

print(f"\n  {PASS} passed, {FAIL} failed")
sys.exit(1 if FAIL else 0)
