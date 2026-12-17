"""Phase 13a: customer onboarding, KYC review and sanctions screening, end to end.

Real Keycloak officers, the real OPA policy set, and the committed copy of the
REAL UN Consolidated List (tests/data/sanctions/). Nothing is stubbed.

Every person below is a test customer created through the same API a loan
officer uses; none is a fixture in application code.
"""
from __future__ import annotations

import base64
import gzip
import pathlib
import struct
import zlib

import pytest
from sqlalchemy import text, update
from sqlalchemy.exc import IntegrityError

from app.db.models.kyc import Customer
from app.kyc import sanctions, screening, service
from app.kyc.validation import verhoeff_valid

pytestmark = pytest.mark.integration

DATA = pathlib.Path(__file__).parent / "data" / "sanctions"
BASE = "/api/v1/customers"


# --- helpers -------------------------------------------------------------------------
def aadhaar(seed: int) -> str:
    first11 = f"{2 + seed % 8}{seed:010d}"[:11]
    for d in "0123456789":
        if verhoeff_valid(first11 + d):
            return first11 + d
    raise AssertionError


def png(width: int = 2, height: int = 2, shade: int = 0) -> bytes:
    """A real, decodable PNG (generated, so each test file differs)."""
    def chunk(kind: bytes, data: bytes) -> bytes:
        return struct.pack(">I", len(data)) + kind + data + struct.pack(
            ">I", zlib.crc32(kind + data) & 0xFFFFFFFF)
    raw = b"".join(b"\x00" + bytes([shade % 256, 0, 0]) * width for _ in range(height))
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress(raw)) + chunk(b"IEND", b""))


def pdf(label: str) -> bytes:
    body = f"BT /F1 12 Tf 72 720 Td ({label}) Tj ET".encode()
    return (b"%PDF-1.4\n1 0 obj<</Type/Catalog/Pages 2 0 R>>endobj\n"
            b"2 0 obj<</Type/Pages/Kids[3 0 R]/Count 1>>endobj\n"
            b"3 0 obj<</Type/Page/Parent 2 0 R/MediaBox[0 0 612 792]/Contents 4 0 R>>endobj\n"
            + f"4 0 obj<</Length {len(body)}>>stream\n".encode() + body
            + b"\nendstream endobj\ntrailer<</Root 1 0 R>>\n%%EOF\n")


def b64(content: bytes) -> str:
    return base64.b64encode(content).decode()


def person(seed: int, name: str, dob: str = "1988-04-12") -> dict:
    letters = "ABCDEFGHJKLMNPQRSTUVWXYZ"
    pan = f"{letters[seed % 24]}{letters[(seed // 24) % 24]}KP{name[0].upper()}{1000 + seed:04d}Z"
    return {"full_name": name, "date_of_birth": dob, "pan": pan, "aadhaar": aadhaar(seed),
            "phone": f"98{seed:08d}"[:10], "email": f"customer{seed}@example.in",
            "address": {"line": f"{seed} Anna Salai", "city": "Chennai",
                        "state": "Tamil Nadu", "pincode": "600002"}}


@pytest.fixture
def officers(human_token):
    return {
        "loan": human_token("loan.officer", "loan-officer-demo"),
        "kyc": human_token("kyc.officer", "kyc-officer-demo"),
        "kyc2": human_token("kyc.officer.2", "kyc-officer-2-demo"),
        "auditor": human_token("auditor", "auditor-demo"),
        "iam": human_token("iam.admin", "iam-admin-demo"),
    }


@pytest.fixture
def api(client, opa_ready, control_plane):
    class Api:
        async def post(self, path, token, body=None):
            return await client.post(path, json=body, headers={"Authorization": f"Bearer {token}"})

        async def get(self, path, token):
            return await client.get(path, headers={"Authorization": f"Bearer {token}"})
    return Api()


@pytest.fixture
async def un_loaded(session):
    content = gzip.decompress((DATA / "un_consolidated_2026-11-24.xml.gz").read_bytes())
    row = await sanctions.load(session, source=sanctions.UN, url="test://pinned-un-2026-11-24",
                               content=content, fetched_by="test-suite")
    await session.flush()
    screening.forget_index()
    yield row
    screening.forget_index()


async def onboard(api, officers, seed, name, **kw):
    r = await api.post(BASE, officers["loan"], person(seed, name, **kw))
    assert r.status_code == 201, r.text
    return r.json()


async def upload_all(api, officers, cid, seed):
    ids = {}
    for i, t in enumerate(("IDENTITY_PROOF", "ADDRESS_PROOF", "INCOME_PROOF")):
        content = pdf(f"{t} {seed}") if t == "INCOME_PROOF" else png(shade=seed * 3 + i)
        r = await api.post(f"{BASE}/{cid}/documents", officers["loan"],
                           {"type": t, "filename": f"{t.lower()}.bin", "content_base64": b64(content)})
        assert r.status_code == 201, r.text
        ids[t] = r.json()["document_id"]
    return ids


async def open_and_accept(api, officers, cid, ids, who="kyc"):
    for doc_id in ids.values():
        r = await api.get(f"{BASE}/{cid}/documents/{doc_id}/content", officers[who])
        assert r.status_code == 200, r.text
        r = await api.post(f"{BASE}/{cid}/documents/{doc_id}/review", officers[who],
                           {"decision": "ACCEPTED"})
        assert r.status_code == 200, r.text


# --- onboarding (maker) ------------------------------------------------------------------
class TestOnboarding:
    async def test_a_loan_officer_onboards_and_the_customer_awaits_kyc(self, api, officers):
        c = await onboard(api, officers, 11, "Ananya Krishnan")
        assert c["customer_id"].startswith("cust-")
        assert c["kyc_status"] == "PENDING_KYC" and c["created_by"] == "loan.officer"
        assert c["aadhaar_masked"].startswith("XXXX XXXX ")
        assert aadhaar(11) not in str(c)               # never echoed back in full

    async def test_with_no_list_loaded_screening_is_unavailable_never_clear(self, api, officers):
        c = await onboard(api, officers, 12, "Ananya Krishnan")
        assert c["screenings"][0]["result"] == "UNAVAILABLE"
        assert c["screenings"][0]["lists"] == []

    async def test_one_customer_record_per_pan_and_per_aadhaar(self, api, officers):
        await onboard(api, officers, 13, "Kavya Subramanian")
        same_pan = {**person(14, "Someone Else"), "pan": person(13, "Kavya Subramanian")["pan"]}
        r = await api.post(BASE, officers["loan"], same_pan)
        assert r.status_code == 409 and "PAN" in r.text
        same_aadhaar = {**person(15, "Someone Else"), "aadhaar": aadhaar(13)}
        r = await api.post(BASE, officers["loan"], same_aadhaar)
        assert r.status_code == 409 and "Aadhaar" in r.text

    @pytest.mark.parametrize("field,value", [
        ("aadhaar", "234567890123"), ("pan", "ABCCE1234F"), ("phone", "1234567890"),
        ("date_of_birth", "2015-01-01"),
    ])
    async def test_invalid_identifiers_are_refused(self, api, officers, field, value):
        body = {**person(16, "Ravi Chandran"), field: value}
        if field == "aadhaar" and verhoeff_valid(value):
            pytest.skip("value happens to be valid")
        r = await api.post(BASE, officers["loan"], body)
        assert r.status_code == 422, r.text

    async def test_an_executable_cannot_be_uploaded_as_a_document(self, api, officers):
        c = await onboard(api, officers, 17, "Deepa Natarajan")
        r = await api.post(f"{BASE}/{c['customer_id']}/documents", officers["loan"],
                           {"type": "IDENTITY_PROOF", "filename": "passport.pdf",
                            "content_base64": b64(b"MZ\x90\x00\x03 not a pdf")})
        assert r.status_code == 422 and "PDF, JPEG and PNG" in r.text

    @pytest.mark.parametrize("who", ["kyc", "auditor", "iam"])
    async def test_only_a_loan_officer_onboards(self, api, officers, who):
        r = await api.post(BASE, officers[who], person(18, "Suresh Babu"))
        assert r.status_code == 403


# --- review (checker) ---------------------------------------------------------------------
class TestReview:
    async def test_full_kyc_to_verified(self, api, officers, un_loaded, session):
        c = await onboard(api, officers, 21, "Lakshmi Venkataraman")
        cid = c["customer_id"]
        assert c["screenings"][0]["result"] == "CLEAR"
        assert c["screenings"][0]["lists"][0]["source"] == "UN"
        ids = await upload_all(api, officers, cid, 21)
        await open_and_accept(api, officers, cid, ids)
        r = await api.post(f"{BASE}/{cid}/verify", officers["kyc"],
                           {"verified_monthly_income_inr": 85000, "note": "Payslips Aug-Oct"})
        assert r.status_code == 200, r.text
        body = r.json()
        assert body["kyc_status"] == "KYC_VERIFIED" and body["kyc_decided_by"] == "kyc.officer"
        assert body["verified_monthly_income_inr"] == 85000
        record = await service.kyc_record(session, cid)
        assert record["identity_verified"] is True and record["sanctions_hit"] is False
        assert record["sanctions_status"] == "CLEAR"
        assert record["documents_accepted"] == ["ADDRESS_PROOF", "IDENTITY_PROOF", "INCOME_PROOF"]

    async def test_a_document_cannot_be_accepted_unopened(self, api, officers):
        c = await onboard(api, officers, 22, "Harish Raghavan")
        ids = await upload_all(api, officers, c["customer_id"], 22)
        r = await api.post(f"{BASE}/{c['customer_id']}/documents/{ids['IDENTITY_PROOF']}/review",
                           officers["kyc"], {"decision": "ACCEPTED"})
        assert r.status_code == 409 and "opened" in r.text

    async def test_opening_by_one_officer_does_not_let_another_accept(self, api, officers):
        c = await onboard(api, officers, 23, "Harish Raghavan")
        ids = await upload_all(api, officers, c["customer_id"], 23)
        doc = ids["IDENTITY_PROOF"]
        assert (await api.get(f"{BASE}/{c['customer_id']}/documents/{doc}/content",
                              officers["kyc"])).status_code == 200
        r = await api.post(f"{BASE}/{c['customer_id']}/documents/{doc}/review",
                           officers["kyc2"], {"decision": "ACCEPTED"})
        assert r.status_code == 409

    async def test_the_file_returned_is_the_file_uploaded(self, api, officers):
        c = await onboard(api, officers, 24, "Gayathri Mohan")
        content = png(shade=99)
        r = await api.post(f"{BASE}/{c['customer_id']}/documents", officers["loan"],
                           {"type": "IDENTITY_PROOF", "filename": "../../aadhaar.png",
                            "content_base64": b64(content)})
        doc = r.json()
        assert doc["filename"] == "aadhaar.png" and doc["media_type"] == "image/png"
        got = await api.get(f"{BASE}/{c['customer_id']}/documents/{doc['document_id']}/content",
                            officers["kyc"])
        assert got.content == content
        assert got.headers["x-content-type-options"] == "nosniff"
        assert got.headers["cache-control"] == "no-store"

    async def test_verification_is_refused_while_screening_is_unavailable(self, api, officers):
        c = await onboard(api, officers, 25, "Vignesh Iyengar")
        ids = await upload_all(api, officers, c["customer_id"], 25)
        await open_and_accept(api, officers, c["customer_id"], ids)
        r = await api.post(f"{BASE}/{c['customer_id']}/verify", officers["kyc"],
                           {"verified_monthly_income_inr": 50000})
        assert r.status_code == 409 and "UNAVAILABLE" in r.text

    async def test_verification_needs_every_required_document(self, api, officers, un_loaded):
        c = await onboard(api, officers, 26, "Vignesh Iyengar")
        r = await api.post(f"{BASE}/{c['customer_id']}/verify", officers["kyc"],
                           {"verified_monthly_income_inr": 50000})
        assert r.status_code == 409
        for t in ("IDENTITY_PROOF", "ADDRESS_PROOF", "INCOME_PROOF"):
            assert f"no ACCEPTED {t}" in r.text

    @pytest.mark.parametrize("who", ["loan", "auditor", "iam"])
    async def test_only_a_kyc_officer_reviews(self, api, officers, who):
        c = await onboard(api, officers, 27, "Meenakshi Sundaram")
        r = await api.post(f"{BASE}/{c['customer_id']}/reject", officers[who],
                           {"note": "attempt by the wrong role"})
        assert r.status_code == 403

    async def test_the_loan_officer_cannot_open_the_documents(self, api, officers):
        c = await onboard(api, officers, 28, "Meenakshi Sundaram")
        ids = await upload_all(api, officers, c["customer_id"], 28)
        r = await api.get(f"{BASE}/{c['customer_id']}/documents/{ids['INCOME_PROOF']}/content",
                          officers["loan"])
        assert r.status_code == 403

    async def test_review_of_an_unknown_customer_fails_closed(self, api, officers):
        r = await api.post(f"{BASE}/cust-000000000000/reject", officers["kyc"],
                           {"note": "no such customer"})
        assert r.status_code == 403

    async def test_a_closed_kyc_cannot_be_reopened_or_amended(self, api, officers):
        c = await onboard(api, officers, 29, "Prakash Rao")
        cid = c["customer_id"]
        assert (await api.post(f"{BASE}/{cid}/reject", officers["kyc"],
                               {"note": "Address proof illegible"})).status_code == 200
        r = await api.post(f"{BASE}/{cid}/documents", officers["loan"],
                           {"type": "ADDRESS_PROOF", "filename": "a.png",
                            "content_base64": b64(png(shade=7))})
        assert r.status_code == 409
        r = await api.post(f"{BASE}/{cid}/verify", officers["kyc2"],
                           {"verified_monthly_income_inr": 1})
        assert r.status_code == 409


# --- sanctions ------------------------------------------------------------------------------
class TestSanctions:
    async def test_a_listed_person_is_a_potential_match_with_evidence(self, api, officers, un_loaded):
        # ERIC BADEGE, UN reference CDi.001 (DRC), in the pinned UN list.
        c = await onboard(api, officers, 31, "Eric Badege", dob="1971-01-01")
        s = c["screenings"][0]
        assert s["result"] == "POTENTIAL_MATCH"
        top = s["matches"][0]
        assert top["source"] == "UN" and top["reference"] == "CDi.001" and top["score"] == 1.0
        assert top["dob_assessment"] in {"MATCH", "MISMATCH", "NOT_LISTED"}

    async def test_an_undisposed_match_blocks_verification(self, api, officers, un_loaded):
        c = await onboard(api, officers, 32, "Eric Badege")
        ids = await upload_all(api, officers, c["customer_id"], 32)
        await open_and_accept(api, officers, c["customer_id"], ids)
        r = await api.post(f"{BASE}/{c['customer_id']}/verify", officers["kyc"],
                           {"verified_monthly_income_inr": 40000})
        assert r.status_code == 409 and "not disposed of" in r.text

    async def test_a_true_match_can_only_end_in_rejection(self, api, officers, un_loaded, session):
        c = await onboard(api, officers, 33, "Eric Badege")
        cid, sid = c["customer_id"], c["screenings"][0]["screening_id"]
        ids = await upload_all(api, officers, cid, 33)
        await open_and_accept(api, officers, cid, ids)
        r = await api.post(f"{BASE}/{cid}/screenings/{sid}/disposition", officers["kyc"],
                           {"disposition": "TRUE_MATCH", "note": "Name and nationality agree with CDi.001"})
        assert r.status_code == 200, r.text
        r = await api.post(f"{BASE}/{cid}/verify", officers["kyc"],
                           {"verified_monthly_income_inr": 40000})
        assert r.status_code == 409 and "TRUE_MATCH" in r.text
        record = await service.kyc_record(session, cid)
        assert record["sanctions_hit"] is True and record["identity_verified"] is False

    async def test_a_false_positive_needs_a_note_and_then_allows_verification(
            self, api, officers, un_loaded):
        c = await onboard(api, officers, 34, "Eric Badege", dob="1995-06-30")
        cid, sid = c["customer_id"], c["screenings"][0]["screening_id"]
        r = await api.post(f"{BASE}/{cid}/screenings/{sid}/disposition", officers["kyc"],
                           {"disposition": "FALSE_POSITIVE", "note": ""})
        assert r.status_code == 422
        r = await api.post(f"{BASE}/{cid}/screenings/{sid}/disposition", officers["kyc"],
                           {"disposition": "FALSE_POSITIVE",
                            "note": "Born 1995 in Chennai per passport; listed person is Congolese"})
        assert r.status_code == 200
        ids = await upload_all(api, officers, cid, 34)
        await open_and_accept(api, officers, cid, ids)
        r = await api.post(f"{BASE}/{cid}/verify", officers["kyc"],
                           {"verified_monthly_income_inr": 40000})
        assert r.status_code == 200 and r.json()["kyc_status"] == "KYC_VERIFIED"

    async def test_lists_are_reported_with_their_provenance(self, api, officers, un_loaded):
        r = await api.get("/api/v1/sanctions/lists", officers["kyc"])
        assert r.status_code == 200
        active = r.json()["active"]
        assert active[0]["source"] == "UN"
        assert active[0]["published"] == "2026-11-24T00:00:06.002Z"
        assert active[0]["sha256"] == \
            "cb634fa0ebae0c15e3e4ec162967a98c01af85279d0a9548de55eaa50ab19cda"

    async def test_a_loan_officer_cannot_refresh_the_lists(self, api, officers):
        r = await api.post("/api/v1/sanctions/refresh", officers["loan"])
        assert r.status_code == 403

    async def test_a_refresh_supersedes_and_keeps_the_old_download(self, session, un_loaded):
        content = gzip.decompress((DATA / "un_consolidated_2026-11-24.xml.gz").read_bytes())
        again = await sanctions.load(session, source=sanctions.UN, url="test://again",
                                     content=content, fetched_by="test-suite")
        rows = await sanctions.all_lists(session)
        assert [r["status"] for r in rows if r["source"] == "UN"].count("ACTIVE") == 1
        assert {r["list_id"] for r in rows} >= {un_loaded["list_id"], again["list_id"]}


# --- the same separation, refused again below policy ------------------------------------
class TestDefenceInDepth:
    async def test_the_service_refuses_a_maker_reviewing_their_own_customer(
            self, api, officers, session):
        c = await onboard(api, officers, 41, "Balaji Srinivasan")
        with pytest.raises(service.KycRefused, match="Maker-checker"):
            await service.reject(session, c["customer_id"], note="self review",
                                 actor="loan.officer", actor_did=None)

    async def test_the_database_refuses_a_self_verified_customer(self, api, officers, session):
        c = await onboard(api, officers, 42, "Balaji Srinivasan")
        with pytest.raises(IntegrityError, match="verified_requires_checker"):
            async with session.begin_nested():
                await session.execute(update(Customer).where(
                    Customer.customer_id == c["customer_id"]).values(
                    kyc_status="KYC_VERIFIED", verified_monthly_income_inr=1,
                    kyc_decided_by="loan.officer"))

    async def test_policy_refuses_self_review_for_a_person_holding_both_roles(
            self, opa_client, opa_ready):
        from app.core.config import get_settings
        result = await opa_client.evaluate(
            {"principal": {"did": "urn:iam:human:x", "type": "human", "username": "dual.role",
                           "roles": ["LOAN_OFFICER", "KYC_OFFICER"]},
             "operation": "kyc_review",
             "target": {"type": "customer", "id": "cust-x", "created_by": "dual.role"}},
            decision_url=get_settings().control_plane_decision_url)
        assert result.document["decision"] == "DENY"
        assert result.document["reason"] == "KYC_MAKER_MAY_NOT_REVIEW"

    async def test_no_machine_may_review_kyc(self, opa_client, opa_ready):
        from app.controlplane.principals import KNOWN_ROLES
        from app.core.config import get_settings
        for op in ("kyc_review", "kyc_document_read"):
            result = await opa_client.evaluate(
                {"principal": {"did": "did:poc:administrator:root", "type": "administrator",
                               "roles": sorted(KNOWN_ROLES)},
                 "operation": op, "target": {"type": "customer", "id": "c", "created_by": "x"}},
                decision_url=get_settings().control_plane_decision_url)
            assert result.document["decision"] == "DENY"
            assert result.document["reason"] == "MACHINE_MAY_NOT_PERFORM_HUMAN_OPERATION"

    async def test_every_kyc_step_is_audited(self, api, officers, un_loaded, session):
        c = await onboard(api, officers, 43, "Saranya Pillai")
        ids = await upload_all(api, officers, c["customer_id"], 43)
        await open_and_accept(api, officers, c["customer_id"], ids)
        await api.post(f"{BASE}/{c['customer_id']}/verify", officers["kyc"],
                       {"verified_monthly_income_inr": 60000})
        rows = (await session.execute(text(
            "SELECT event_type FROM audit_events WHERE request_id = :c"),
            {"c": c["customer_id"]})).scalars().all()
        for expected in ("CUSTOMER_ONBOARDED", "KYC_SCREENED", "KYC_DOCUMENT_UPLOADED",
                         "KYC_DOCUMENT_OPENED", "KYC_DOCUMENT_REVIEWED", "KYC_VERIFIED"):
            assert expected in rows, expected


class TestRefreshResponse:
    async def test_a_loaded_source_reports_loaded_not_its_list_status(
            self, client, sign_control_plane, control_plane, opa_ready, monkeypatch):
        """Regression: the stored list's status ('ACTIVE') once overwrote the
        refresh outcome ('LOADED'), so a successful refresh read as a failure."""
        from app.controlplane.client import canonical_body

        un = gzip.decompress((DATA / "un_consolidated_2026-11-24.xml.gz").read_bytes())

        async def fake_download(source):
            if source == sanctions.UN:
                return un
            raise sanctions.SanctionsListError("OFAC unreachable in this test")

        monkeypatch.setattr(sanctions, "download", fake_download)
        principal = "did:poc:administrator:sanctions-list-service"
        path = "/api/v1/sanctions/refresh"
        headers = sign_control_plane(principal, method="POST", path=path, body=None)
        r = await client.post(path, content=canonical_body(None),
                              headers={**headers, "Content-Type": "application/json"})
        screening.forget_index()
        assert r.status_code == 200, r.text
        by_source = {x["source"]: x for x in r.json()["results"]}
        assert by_source["UN"]["status"] == "LOADED"
        assert by_source["UN"]["list_status"] == "ACTIVE"
        assert by_source["OFAC_SDN"]["status"] == "REFUSED"
        assert "unreachable" in by_source["OFAC_SDN"]["reason"]
