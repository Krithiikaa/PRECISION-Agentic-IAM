"""Customers, KYC evidence and sanctions screening (Phase 13a).

Replaces the hard-coded `_KYC` fixture of the simulated KYC adapter. Every row
here is the bank's own record, created by an authenticated person:

  customers            onboarded by a LOAN_OFFICER (the maker)
  kyc_documents        the actual uploaded file, its type sniffed from its
                       bytes and its SHA-256 computed server-side
  kyc_reviews          every decision a KYC_OFFICER (the checker) took,
                       append-only, in order
  sanctions_lists      one row per DOWNLOADED official list: source URL,
                       publication date, SHA-256 of the exact bytes fetched
  sanctions_entries    every listed party in that download, with all names
  sanctions_screenings each screening of a customer against the ACTIVE lists,
                       with the matches found and the human disposition

AADHAAR is never stored in full (Aadhaar Act 2016, s.29 and UIDAI storage
rules): only a keyed HMAC, which detects the same number on two customers,
and the last four digits, which an officer reads back to the customer.
"""
from __future__ import annotations

import uuid
from datetime import date, datetime

from sqlalchemy import (
    BigInteger,
    CheckConstraint,
    Date,
    DateTime,
    ForeignKey,
    Identity,
    Index,
    Integer,
    LargeBinary,
    String,
    Text,
    func,
    text,
)
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base
from app.db.models.agent import JSONType


class Customer(Base):
    __tablename__ = "customers"
    __table_args__ = (
        CheckConstraint("kyc_status IN ('PENDING_KYC','KYC_VERIFIED','KYC_REJECTED')",
                        name="kyc_status"),
        # Maker-checker, refused by the DATABASE as well as by policy and the
        # service: a verified customer was verified by someone other than the
        # person who onboarded them, and has an officer-verified income.
        CheckConstraint("kyc_status <> 'KYC_VERIFIED' OR "
                        "(verified_monthly_income_inr IS NOT NULL AND kyc_decided_by IS NOT NULL "
                        "AND kyc_decided_by <> created_by)",
                        name="verified_requires_checker"),
    )

    customer_id: Mapped[str] = mapped_column(String(32), primary_key=True)
    full_name: Mapped[str] = mapped_column(String(128), nullable=False)
    # Upper-cased, diacritics stripped, single-spaced: what screening matches.
    name_normalised: Mapped[str] = mapped_column(String(128), nullable=False)
    date_of_birth: Mapped[date] = mapped_column(Date, nullable=False)
    # One customer record per PAN: the bank's customer de-duplication key.
    pan: Mapped[str] = mapped_column(String(10), nullable=False, unique=True)
    aadhaar_hmac: Mapped[str] = mapped_column(String(64), nullable=False, unique=True)
    aadhaar_last4: Mapped[str] = mapped_column(String(4), nullable=False)
    # Deliberately NOT unique: the same phone or e-mail on two customers is a
    # fraud signal to be surfaced, not an error to be refused.
    phone: Mapped[str] = mapped_column(String(16), nullable=False, index=True)
    email: Mapped[str] = mapped_column(String(254), nullable=False, index=True)
    address_line: Mapped[str] = mapped_column(String(256), nullable=False)
    city: Mapped[str] = mapped_column(String(64), nullable=False)
    state: Mapped[str] = mapped_column(String(64), nullable=False)
    pincode: Mapped[str] = mapped_column(String(6), nullable=False)
    # PENDING_KYC -> KYC_VERIFIED | KYC_REJECTED
    kyc_status: Mapped[str] = mapped_column(String(16), nullable=False)
    # Set ONLY by the KYC officer from the income proof they inspected.
    verified_monthly_income_inr: Mapped[int | None] = mapped_column(BigInteger)
    created_by: Mapped[str] = mapped_column(String(255), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    kyc_decided_by: Mapped[str | None] = mapped_column(String(255))
    kyc_decided_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    version: Mapped[int] = mapped_column(Integer, nullable=False, default=1)


class KycDocument(Base):
    __tablename__ = "kyc_documents"
    __table_args__ = (
        Index("ix_kyc_documents_sha256", "sha256"),
        CheckConstraint("reviewed_by IS NULL OR reviewed_by <> uploaded_by",
                        name="reviewer_is_not_uploader"),
    )

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid4)
    customer_id: Mapped[str] = mapped_column(
        ForeignKey("customers.customer_id", ondelete="CASCADE"), nullable=False, index=True)
    doc_type: Mapped[str] = mapped_column(String(32), nullable=False)
    filename: Mapped[str] = mapped_column(String(128), nullable=False)
    media_type: Mapped[str] = mapped_column(String(32), nullable=False)
    size_bytes: Mapped[int] = mapped_column(Integer, nullable=False)
    sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    content: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    uploaded_by: Mapped[str] = mapped_column(String(255), nullable=False)
    uploaded_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    # PENDING -> ACCEPTED | REJECTED, by a KYC officer who opened the file.
    review_status: Mapped[str] = mapped_column(String(16), nullable=False)
    reviewed_by: Mapped[str | None] = mapped_column(String(255))
    reviewed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    review_note: Mapped[str | None] = mapped_column(String(512))
    # Who has opened the file, and when -- evidence that a review was a review.
    opened_by: Mapped[list] = mapped_column(JSONType, nullable=False, default=list)


class KycReview(Base):
    """Append-only log of every KYC officer action."""

    __tablename__ = "kyc_reviews"

    id: Mapped[int] = mapped_column(BigInteger, Identity(always=False), primary_key=True)
    customer_id: Mapped[str] = mapped_column(
        ForeignKey("customers.customer_id", ondelete="CASCADE"), nullable=False, index=True)
    action: Mapped[str] = mapped_column(String(32), nullable=False)
    actor: Mapped[str] = mapped_column(String(255), nullable=False)
    note: Mapped[str | None] = mapped_column(String(512))
    detail: Mapped[dict] = mapped_column(JSONType, nullable=False, default=dict)
    request_id: Mapped[str | None] = mapped_column(String(128))
    occurred_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False)


class SanctionsList(Base):
    __tablename__ = "sanctions_lists"
    __table_args__ = (
        # At most one ACTIVE download per source.
        Index("uq_sanctions_lists_active_source", "source", unique=True,
              postgresql_where=text("status = 'ACTIVE'")),
    )

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid4)
    source: Mapped[str] = mapped_column(String(16), nullable=False)    # UN | OFAC_SDN
    url: Mapped[str] = mapped_column(String(512), nullable=False)
    # As the publisher states it (UN dateGenerated, OFAC Publish_Date).
    published: Mapped[str] = mapped_column(String(64), nullable=False)
    sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    size_bytes: Mapped[int] = mapped_column(Integer, nullable=False)
    record_count: Mapped[int] = mapped_column(Integer, nullable=False)
    individual_count: Mapped[int] = mapped_column(Integer, nullable=False)
    fetched_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    fetched_by: Mapped[str] = mapped_column(String(255), nullable=False)
    # ACTIVE (screened against) | SUPERSEDED (kept: old screenings cite it)
    status: Mapped[str] = mapped_column(String(16), nullable=False, index=True)


class SanctionsEntry(Base):
    __tablename__ = "sanctions_entries"

    id: Mapped[int] = mapped_column(BigInteger, Identity(always=False), primary_key=True)
    list_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("sanctions_lists.id", ondelete="CASCADE"), nullable=False, index=True)
    source_uid: Mapped[str] = mapped_column(String(32), nullable=False)
    reference: Mapped[str | None] = mapped_column(String(64))
    entry_type: Mapped[str] = mapped_column(String(16), nullable=False)
    primary_name: Mapped[str] = mapped_column(String(512), nullable=False)
    names: Mapped[list] = mapped_column(JSONType, nullable=False)
    dates_of_birth: Mapped[list] = mapped_column(JSONType, nullable=False)
    programs: Mapped[list] = mapped_column(JSONType, nullable=False)
    nationalities: Mapped[list] = mapped_column(JSONType, nullable=False)


class SanctionsScreening(Base):
    __tablename__ = "sanctions_screenings"
    __table_args__ = (
        CheckConstraint("result IN ('CLEAR','POTENTIAL_MATCH','UNAVAILABLE')", name="result"),
        CheckConstraint("disposition IS NULL OR result = 'POTENTIAL_MATCH'",
                        name="disposition_only_for_matches"),
    )

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid4)
    customer_id: Mapped[str] = mapped_column(
        ForeignKey("customers.customer_id", ondelete="CASCADE"), nullable=False, index=True)
    screened_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    screened_by: Mapped[str] = mapped_column(String(255), nullable=False)
    name_screened: Mapped[str] = mapped_column(String(128), nullable=False)
    # [{list_id, source, published, sha256}] -- exactly which downloads.
    lists: Mapped[list] = mapped_column(JSONType, nullable=False)
    # CLEAR | POTENTIAL_MATCH | UNAVAILABLE
    result: Mapped[str] = mapped_column(String(16), nullable=False)
    matches: Mapped[list] = mapped_column(JSONType, nullable=False)
    # For POTENTIAL_MATCH: FALSE_POSITIVE | TRUE_MATCH, by a KYC officer.
    disposition: Mapped[str | None] = mapped_column(String(16))
    disposed_by: Mapped[str | None] = mapped_column(String(255))
    disposed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    disposition_note: Mapped[str | None] = mapped_column(String(512))
    threshold: Mapped[str] = mapped_column(Text, nullable=False)
