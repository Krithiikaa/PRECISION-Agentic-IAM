"""Uploaded KYC documents: decoded, size-limited, typed from their own bytes.

A file's type is taken from its leading bytes, never from the filename or a
client-supplied media type: a `.pdf` that is really an executable is refused
here rather than stored and later opened by an officer.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import re

from app.core.errors import ValidationError

MAX_DOCUMENT_BYTES = 5 * 1024 * 1024

# What a KYC officer needs to see before verifying a borrower.
DOCUMENT_TYPES = ("IDENTITY_PROOF", "ADDRESS_PROOF", "INCOME_PROOF")
REQUIRED_DOCUMENT_TYPES = DOCUMENT_TYPES

_SIGNATURES = (
    (b"%PDF-", "application/pdf"),
    (b"\xff\xd8\xff", "image/jpeg"),
    (b"\x89PNG\r\n\x1a\n", "image/png"),
)


def sniff_media_type(content: bytes) -> str:
    for magic, media_type in _SIGNATURES:
        if content.startswith(magic):
            return media_type
    raise ValidationError("Only PDF, JPEG and PNG documents are accepted "
                          "(the file's contents are none of these)")


def decode(content_base64: str) -> bytes:
    try:
        content = base64.b64decode(content_base64, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ValidationError("Document content is not valid base64") from exc
    if not content:
        raise ValidationError("Document is empty")
    if len(content) > MAX_DOCUMENT_BYTES:
        raise ValidationError(f"Document exceeds {MAX_DOCUMENT_BYTES // (1024 * 1024)} MB")
    return content


def safe_filename(name: str) -> str:
    base = re.split(r"[\\/]", name or "")[-1]
    base = re.sub(r"[^A-Za-z0-9._ -]", "_", base).strip(" .")
    return (base or "document")[:128]


def sha256(content: bytes) -> str:
    return hashlib.sha256(content).hexdigest()
