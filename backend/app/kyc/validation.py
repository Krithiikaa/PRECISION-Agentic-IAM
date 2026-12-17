"""Identifier validation for onboarding (Phase 13a).

Each check here is exactly as strong as the published standard allows, and the
docstrings say where that stops. None of them verifies that an identifier
BELONGS to the person presenting it; that needs UIDAI / NSDL access this bank
does not have, and is why a KYC officer inspects the documents.

  PAN       format and holder-type letter (Income Tax Dept. PAN structure).
            PAN's tenth character is a check character, but its algorithm is
            NOT published, so it is not checked. Saying otherwise would be a
            claim this code cannot back.
  Aadhaar   12 digits, first digit 2-9, Verhoeff checksum (UIDAI publishes
            that the last digit is a Verhoeff check digit). Never stored in full.
  Phone     Indian mobile number: 10 digits starting 6-9, stored as +91XXXXXXXXXX.
  PIN code  6 digits, first digit 1-9 (India Post).
"""
from __future__ import annotations

import hashlib
import hmac
import re
import unicodedata
from datetime import date

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from app.core.config import get_settings
from app.core.errors import ValidationError

# --- PAN --------------------------------------------------------------------
# AAAAA9999A. The fourth letter is the holder type; a loan to a natural person
# requires 'P' (individual).
PAN_RE = re.compile(r"^[A-Z]{3}[ABCFGHJLPT][A-Z][0-9]{4}[A-Z]$")


def normalise_pan(value: str) -> str:
    pan = (value or "").strip().upper()
    if not PAN_RE.fullmatch(pan):
        raise ValidationError("PAN must be in the form AAAAA9999A")
    if pan[3] != "P":
        raise ValidationError(
            f"PAN holder type {pan[3]!r} is not an individual ('P'); only "
            f"individuals can be onboarded as retail borrowers")
    return pan


# --- Aadhaar (Verhoeff) -----------------------------------------------------
_D = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9), (1, 2, 3, 4, 0, 6, 7, 8, 9, 5),
    (2, 3, 4, 0, 1, 7, 8, 9, 5, 6), (3, 4, 0, 1, 2, 8, 9, 5, 6, 7),
    (4, 0, 1, 2, 3, 9, 5, 6, 7, 8), (5, 9, 8, 7, 6, 0, 4, 3, 2, 1),
    (6, 5, 9, 8, 7, 1, 0, 4, 3, 2), (7, 6, 5, 9, 8, 2, 1, 0, 4, 3),
    (8, 7, 6, 5, 9, 3, 2, 1, 0, 4), (9, 8, 7, 6, 5, 4, 3, 2, 1, 0),
)
_P = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9), (1, 5, 7, 6, 2, 8, 3, 0, 9, 4),
    (5, 8, 0, 3, 7, 9, 6, 1, 4, 2), (8, 9, 1, 6, 0, 4, 3, 5, 2, 7),
    (9, 4, 5, 3, 1, 2, 6, 8, 7, 0), (4, 2, 8, 6, 5, 7, 3, 9, 0, 1),
    (2, 7, 9, 3, 8, 0, 6, 4, 1, 5), (7, 0, 4, 6, 9, 1, 3, 2, 5, 8),
)


def verhoeff_valid(number: str) -> bool:
    c = 0
    for i, ch in enumerate(reversed(number)):
        c = _D[c][_P[i % 8][int(ch)]]
    return c == 0


def normalise_aadhaar(value: str) -> str:
    digits = re.sub(r"[\s-]", "", value or "")
    if not re.fullmatch(r"[2-9][0-9]{11}", digits):
        raise ValidationError("Aadhaar must be 12 digits and cannot start with 0 or 1")
    if not verhoeff_valid(digits):
        raise ValidationError("Aadhaar check digit is wrong (Verhoeff checksum failed)")
    return digits


def _aadhaar_key() -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None,
                info=b"precision/aadhaar-hmac/v1").derive(
        get_settings().keystore_master_key.encode("utf-8"))


def aadhaar_hmac(digits: str) -> str:
    """Keyed, so the stored value cannot be reversed by enumerating 10^11
    candidate numbers without the server's key."""
    return hmac.new(_aadhaar_key(), digits.encode("ascii"), hashlib.sha256).hexdigest()


# --- Contact details ----------------------------------------------------------
def normalise_phone(value: str) -> str:
    digits = re.sub(r"[\s()-]", "", value or "")
    if digits.startswith("+91"):
        digits = digits[3:]
    elif digits.startswith("91") and len(digits) == 12:
        digits = digits[2:]
    elif digits.startswith("0") and len(digits) == 11:
        digits = digits[1:]
    if not re.fullmatch(r"[6-9][0-9]{9}", digits):
        raise ValidationError("Phone must be a 10-digit Indian mobile number starting 6-9")
    return f"+91{digits}"


EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,24}$")


def normalise_email(value: str) -> str:
    email = (value or "").strip()
    if len(email) > 254 or not EMAIL_RE.fullmatch(email):
        raise ValidationError("E-mail address is not valid")
    local, _, domain = email.partition("@")
    return f"{local}@{domain.lower()}"


def normalise_pincode(value: str) -> str:
    pin = (value or "").strip()
    if not re.fullmatch(r"[1-9][0-9]{5}", pin):
        raise ValidationError("PIN code must be 6 digits and cannot start with 0")
    return pin


def check_date_of_birth(dob: date, *, today: date | None = None) -> date:
    today = today or date.today()
    age = today.year - dob.year - ((today.month, today.day) < (dob.month, dob.day))
    if age < 18:
        raise ValidationError("Borrower must be at least 18 years old")
    if age > 100:
        raise ValidationError("Date of birth gives an age over 100; check the entry")
    return dob


# --- Names --------------------------------------------------------------------
def normalise_name(value: str) -> str:
    """Upper case, diacritics removed, punctuation to spaces, single-spaced.

    The SAME function normalises customer names and every name on a
    sanctions list, so a comparison never depends on which side was cleaner.
    """
    text = unicodedata.normalize("NFKD", value or "")
    text = "".join(ch for ch in text if not unicodedata.combining(ch))
    text = re.sub(r"[^A-Za-z0-9 ]+", " ", text).upper()
    return re.sub(r"\s+", " ", text).strip()


def check_full_name(value: str) -> str:
    name = re.sub(r"\s+", " ", (value or "").strip())
    if not (2 <= len(name) <= 128):
        raise ValidationError("Name must be 2-128 characters")
    if not normalise_name(name):
        raise ValidationError("Name must contain letters")
    return name
