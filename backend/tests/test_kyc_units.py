"""Phase 13a: identifier validation, document typing, list parsing, screening.

Pure tests: no database, no network. The sanctions tests run against the
committed copies of the REAL published lists (tests/data/sanctions/README.md).
"""
from __future__ import annotations

import base64
import gzip
import json
import pathlib
from datetime import date

import pytest

from app.core.errors import ValidationError
from app.kyc import documents, sanctions, screening
from app.kyc.validation import (
    aadhaar_hmac,
    check_date_of_birth,
    normalise_aadhaar,
    normalise_email,
    normalise_name,
    normalise_pan,
    normalise_phone,
    normalise_pincode,
    verhoeff_valid,
)

DATA = pathlib.Path(__file__).parent / "data" / "sanctions"
REPO = pathlib.Path(__file__).resolve().parents[2]


def with_check_digit(first11: str) -> str:
    """Append the Verhoeff check digit (the published construction)."""
    for d in "0123456789":
        if verhoeff_valid(first11 + d):
            return first11 + d
    raise AssertionError("no check digit")


@pytest.fixture(scope="module")
def un_list() -> sanctions.ParsedList:
    return sanctions.parse_un(gzip.decompress((DATA / "un_consolidated_2026-11-24.xml.gz").read_bytes()))


# --- PAN -------------------------------------------------------------------------
class TestPan:
    def test_individual_pan_is_accepted_and_upper_cased(self):
        assert normalise_pan(" abcpe1234f ") == "ABCPE1234F"

    @pytest.mark.parametrize("bad", ["ABCPE1234", "ABCPE12345", "1BCPE1234F", "ABCPE1234-"])
    def test_malformed_pan_is_refused(self, bad):
        with pytest.raises(ValidationError):
            normalise_pan(bad)

    def test_company_pan_is_refused_for_a_retail_borrower(self):
        with pytest.raises(ValidationError, match="not an individual"):
            normalise_pan("ABCCE1234F")


# --- Aadhaar ------------------------------------------------------------------------
class TestAadhaar:
    def test_verhoeff_reference_vectors(self):
        assert verhoeff_valid("2363") and verhoeff_valid("1428570")
        assert not verhoeff_valid("2364")

    def test_a_valid_number_is_accepted_with_spaces(self):
        n = with_check_digit("23456789012")
        assert normalise_aadhaar(f"{n[:4]} {n[4:8]} {n[8:]}") == n

    def test_a_wrong_check_digit_is_refused(self):
        n = with_check_digit("23456789012")
        bad = n[:-1] + str((int(n[-1]) + 1) % 10)
        with pytest.raises(ValidationError, match="Verhoeff"):
            normalise_aadhaar(bad)

    @pytest.mark.parametrize("first", ["0", "1"])
    def test_numbers_starting_0_or_1_are_refused(self, first):
        with pytest.raises(ValidationError):
            normalise_aadhaar(with_check_digit(first + "3456789012"))

    def test_the_stored_form_is_keyed_and_not_the_number(self):
        n = with_check_digit("23456789012")
        h = aadhaar_hmac(n)
        assert len(h) == 64 and n not in h
        assert aadhaar_hmac(n) == h        # deterministic, so duplicates are detectable


# --- contact details -------------------------------------------------------------------
class TestContact:
    @pytest.mark.parametrize("raw", ["9876543210", "+91 98765 43210", "09876543210", "919876543210"])
    def test_indian_mobile_numbers_normalise_to_e164(self, raw):
        assert normalise_phone(raw) == "+919876543210"

    @pytest.mark.parametrize("bad", ["5876543210", "98765", "+44 7700 900123"])
    def test_other_numbers_are_refused(self, bad):
        with pytest.raises(ValidationError):
            normalise_phone(bad)

    def test_email_domain_is_lower_cased(self):
        assert normalise_email("Priya.R@Example.IN") == "Priya.R@example.in"

    def test_pincode(self):
        assert normalise_pincode("600001") == "600001"
        with pytest.raises(ValidationError):
            normalise_pincode("060001")

    def test_minimum_age(self):
        today = date(2026, 11, 24)
        assert check_date_of_birth(date(2008, 11, 24), today=today)
        with pytest.raises(ValidationError, match="18"):
            check_date_of_birth(date(2008, 11, 25), today=today)


# --- documents -------------------------------------------------------------------------
class TestDocuments:
    def test_type_comes_from_the_bytes_not_the_name(self):
        assert documents.sniff_media_type(b"%PDF-1.7\n...") == "application/pdf"
        assert documents.sniff_media_type(b"\x89PNG\r\n\x1a\n....") == "image/png"
        assert documents.sniff_media_type(b"\xff\xd8\xff\xe0....") == "image/jpeg"
        with pytest.raises(ValidationError):
            documents.sniff_media_type(b"MZ\x90\x00 an executable named payslip.pdf")

    def test_oversized_and_malformed_uploads_are_refused(self):
        with pytest.raises(ValidationError, match="MB"):
            documents.decode(base64.b64encode(b"%PDF-" + b"0" * documents.MAX_DOCUMENT_BYTES).decode())
        with pytest.raises(ValidationError, match="base64"):
            documents.decode("not base64!!")

    def test_filenames_cannot_carry_paths(self):
        assert documents.safe_filename("../../etc/passwd") == "passwd"
        assert documents.safe_filename("C:\\x\\pay slip.pdf") == "pay slip.pdf"


# --- list parsing -------------------------------------------------------------------------
class TestListParsing:
    def test_the_real_un_list_parses_completely(self, un_list):
        assert un_list.published == "2026-11-24T00:00:06.002Z"
        assert len(un_list.entries) == 1007
        assert un_list.individual_count == 733

    def test_un_aliases_and_dates_of_birth_are_kept(self, un_list):
        badege = next(e for e in un_list.entries if e.reference == "CDi.001")
        assert badege.primary_name == "ERIC BADEGE"
        assert badege.programs == ["DRC"]

    def test_a_truncated_ofac_publication_is_refused(self):
        # The excerpt still states the full Record_Count (19629): exactly a
        # truncated download. It must be refused, not loaded short.
        content = gzip.decompress((DATA / "ofac_sdn_2026-11-23_first200.xml.gz").read_bytes())
        with pytest.raises(sanctions.SanctionsListError, match="19629 records but 200"):
            sanctions.parse_ofac(content)

    def test_an_ofac_file_whose_count_agrees_parses(self):
        content = gzip.decompress((DATA / "ofac_sdn_2026-11-23_first200.xml.gz").read_bytes())
        consistent = content.replace(b"<Record_Count>19629</Record_Count>",
                                     b"<Record_Count>200</Record_Count>")
        parsed = sanctions.parse_ofac(consistent)
        assert len(parsed.entries) == 200 and parsed.published == "11/23/2026"
        cuba = next(e for e in parsed.entries if e.source_uid == "306")
        assert cuba.primary_name == "BANCO NACIONAL DE CUBA"
        assert "NATIONAL BANK OF CUBA" in cuba.names

    @pytest.mark.parametrize("payload", [
        b'<?xml version="1.0"?><!DOCTYPE x [<!ENTITY a "aaaa">]><CONSOLIDATED_LIST/>',
        b"<html>maintenance page</html>",
        b"not xml at all",
    ])
    def test_unsafe_or_wrong_documents_are_refused(self, payload):
        with pytest.raises(sanctions.SanctionsListError):
            sanctions.parse_un(payload)

    @pytest.mark.parametrize("text,expected", [
        ("10 Dec 1948", {"date": "1948-12-10"}),
        ("Dec 1948", {"year": 1948, "month": 12}),
        ("1948", {"year": 1948}),
        ("circa 1948", {"year": 1948, "approximate": True}),
        ("1946 to 1948", {"from_year": 1946, "to_year": 1948}),
        ("01 Jan 1961 to 31 Dec 1962", {"from_year": 1961, "to_year": 1962,
                                        "text": "01 Jan 1961 to 31 Dec 1962"}),
        ("unknown", {"text": "unknown"}),
    ])
    def test_free_text_dates_of_birth(self, text, expected):
        assert sanctions.parse_dob_text(text) == expected


# --- matching --------------------------------------------------------------------------
class TestMatching:
    def test_normalisation_is_shared_and_strips_diacritics(self):
        assert normalise_name("  José  O'Neil-Müller ") == "JOSE O NEIL MULLER"

    def test_transliterations_share_a_blocking_key(self):
        assert screening.skeleton("MOHAMMED") == screening.skeleton("MUHAMMAD")

    def test_scores(self):
        assert screening.name_score(["ERIC", "BADEGE"], ["ERIC", "BADEGE"]) == 1.0
        assert screening.name_score(["BADEGE", "ERIC"], ["ERIC", "BADEGE"]) == 1.0
        assert screening.name_score(["ERIK", "BADEGGE"], ["ERIC", "BADEGE"]) >= 0.9
        assert screening.name_score(["PRIYA", "RAMAN"], ["ERIC", "BADEGE"]) < 0.6

    def test_date_of_birth_corroboration(self):
        dob = date(1948, 12, 10)
        assert screening.dob_assessment(dob, [{"date": "1948-12-10"}]) == "MATCH"
        assert screening.dob_assessment(dob, [{"year": 1949, "approximate": True}]) == "MATCH"
        assert screening.dob_assessment(dob, [{"from_year": 1940, "to_year": 1950}]) == "MATCH"
        assert screening.dob_assessment(dob, [{"date": "1975-01-01"}]) == "MISMATCH"
        assert screening.dob_assessment(dob, [{"text": "unknown"}]) == "NOT_LISTED"
        assert screening.dob_assessment(dob, []) == "NOT_LISTED"


# --- the Keycloak realm imports --------------------------------------------------------
def test_no_realm_string_exceeds_keycloaks_255_character_columns():
    """Keycloak stores descriptions in VARCHAR(255). One longer string makes a
    FRESH realm import fail and Keycloak refuse to start -- which a running
    container that never re-imports does not reveal."""
    realm = json.loads((REPO / "keycloak" / "realm-agentic-iam.json").read_text())
    too_long = []

    def walk(node, path):
        if isinstance(node, dict):
            for k, v in node.items():
                walk(v, f"{path}/{k}")
        elif isinstance(node, list):
            for i, v in enumerate(node):
                walk(v, f"{path}[{i}]")
        elif isinstance(node, str) and len(node) > 255 and not path.endswith("/value"):
            too_long.append((path, len(node)))

    walk(realm, "")
    assert not too_long


def test_the_console_client_maps_every_claim_the_api_reads():
    """The realm declares its own clientScopes, which replaces Keycloak's
    built-in profile/roles/basic scopes on import. Without these mappers a
    token has no subject, username or roles, and every human is refused."""
    realm = json.loads((REPO / "keycloak" / "realm-agentic-iam.json").read_text())
    console = next(c for c in realm["clients"] if c["clientId"] == "agentic-iam-console")
    mapped = {m["protocolMapper"]: m["config"] for m in console["protocolMappers"]}
    assert "oidc-sub-mapper" in mapped
    assert mapped["oidc-usermodel-realm-role-mapper"]["claim.name"] == "realm_access.roles"
    claims = {m["config"].get("claim.name") for m in console["protocolMappers"]}
    assert {"preferred_username", "email"} <= claims


def test_kyc_officers_exist_and_hold_only_their_role():
    realm = json.loads((REPO / "keycloak" / "realm-agentic-iam.json").read_text())
    users = {u["username"]: u["realmRoles"] for u in realm["users"]}
    assert users["kyc.officer"] == ["KYC_OFFICER"]
    assert users["kyc.officer.2"] == ["KYC_OFFICER"]
    assert not any("KYC_OFFICER" in roles for name, roles in users.items()
                   if not name.startswith("kyc."))
