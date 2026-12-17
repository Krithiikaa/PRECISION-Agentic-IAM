"""Phase 13a: customers, KYC evidence, sanctions lists and screenings.

Six new tables; no existing table is altered. Replaces the simulated KYC
adapter's hard-coded fixture with the bank's own records.

Revision ID: f13a2c7d9e41
Revises: e12c5f9a3d20
"""
from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "f13a2c7d9e41"
down_revision = "e12c5f9a3d20"
branch_labels = None
depends_on = None

JSONB = sa.JSON().with_variant(postgresql.JSONB(), "postgresql")


def upgrade() -> None:
    op.create_table(
        "customers",
        sa.Column("customer_id", sa.String(32), primary_key=True),
        sa.Column("full_name", sa.String(128), nullable=False),
        sa.Column("name_normalised", sa.String(128), nullable=False),
        sa.Column("date_of_birth", sa.Date(), nullable=False),
        sa.Column("pan", sa.String(10), nullable=False, unique=True),
        sa.Column("aadhaar_hmac", sa.String(64), nullable=False, unique=True),
        sa.Column("aadhaar_last4", sa.String(4), nullable=False),
        sa.Column("phone", sa.String(16), nullable=False),
        sa.Column("email", sa.String(254), nullable=False),
        sa.Column("address_line", sa.String(256), nullable=False),
        sa.Column("city", sa.String(64), nullable=False),
        sa.Column("state", sa.String(64), nullable=False),
        sa.Column("pincode", sa.String(6), nullable=False),
        sa.Column("kyc_status", sa.String(16), nullable=False),
        sa.Column("verified_monthly_income_inr", sa.BigInteger(), nullable=True),
        sa.Column("created_by", sa.String(255), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("kyc_decided_by", sa.String(255), nullable=True),
        sa.Column("kyc_decided_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("version", sa.Integer(), nullable=False),
        sa.CheckConstraint("kyc_status IN ('PENDING_KYC','KYC_VERIFIED','KYC_REJECTED')",
                           name="kyc_status"),
        sa.CheckConstraint("kyc_status <> 'KYC_VERIFIED' OR "
                           "(verified_monthly_income_inr IS NOT NULL AND kyc_decided_by IS NOT NULL "
                           "AND kyc_decided_by <> created_by)",
                           name="verified_requires_checker"),
    )
    op.create_index("ix_customers_phone", "customers", ["phone"])
    op.create_index("ix_customers_email", "customers", ["email"])

    op.create_table(
        "kyc_documents",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("customer_id", sa.String(32),
                  sa.ForeignKey("customers.customer_id", ondelete="CASCADE"), nullable=False),
        sa.Column("doc_type", sa.String(32), nullable=False),
        sa.Column("filename", sa.String(128), nullable=False),
        sa.Column("media_type", sa.String(32), nullable=False),
        sa.Column("size_bytes", sa.Integer(), nullable=False),
        sa.Column("sha256", sa.String(64), nullable=False),
        sa.Column("content", sa.LargeBinary(), nullable=False),
        sa.Column("uploaded_by", sa.String(255), nullable=False),
        sa.Column("uploaded_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("review_status", sa.String(16), nullable=False),
        sa.Column("reviewed_by", sa.String(255), nullable=True),
        sa.Column("reviewed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("review_note", sa.String(512), nullable=True),
        sa.Column("opened_by", JSONB, nullable=False),
        sa.CheckConstraint("reviewed_by IS NULL OR reviewed_by <> uploaded_by",
                           name="reviewer_is_not_uploader"),
    )
    op.create_index("ix_kyc_documents_customer_id", "kyc_documents", ["customer_id"])
    op.create_index("ix_kyc_documents_sha256", "kyc_documents", ["sha256"])

    op.create_table(
        "kyc_reviews",
        sa.Column("id", sa.BigInteger(), sa.Identity(always=False), primary_key=True),
        sa.Column("customer_id", sa.String(32),
                  sa.ForeignKey("customers.customer_id", ondelete="CASCADE"), nullable=False),
        sa.Column("action", sa.String(32), nullable=False),
        sa.Column("actor", sa.String(255), nullable=False),
        sa.Column("note", sa.String(512), nullable=True),
        sa.Column("detail", JSONB, nullable=False),
        sa.Column("request_id", sa.String(128), nullable=True),
        sa.Column("occurred_at", sa.DateTime(timezone=True),
                  server_default=sa.func.now(), nullable=False),
    )
    op.create_index("ix_kyc_reviews_customer_id", "kyc_reviews", ["customer_id"])

    op.create_table(
        "sanctions_lists",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("source", sa.String(16), nullable=False),
        sa.Column("url", sa.String(512), nullable=False),
        sa.Column("published", sa.String(64), nullable=False),
        sa.Column("sha256", sa.String(64), nullable=False),
        sa.Column("size_bytes", sa.Integer(), nullable=False),
        sa.Column("record_count", sa.Integer(), nullable=False),
        sa.Column("individual_count", sa.Integer(), nullable=False),
        sa.Column("fetched_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("fetched_by", sa.String(255), nullable=False),
        sa.Column("status", sa.String(16), nullable=False),
    )
    op.create_index("ix_sanctions_lists_status", "sanctions_lists", ["status"])
    # At most one ACTIVE download per source.
    op.create_index("uq_sanctions_lists_active_source", "sanctions_lists", ["source"],
                    unique=True, postgresql_where=sa.text("status = 'ACTIVE'"))

    op.create_table(
        "sanctions_entries",
        sa.Column("id", sa.BigInteger(), sa.Identity(always=False), primary_key=True),
        sa.Column("list_id", sa.Uuid(),
                  sa.ForeignKey("sanctions_lists.id", ondelete="CASCADE"), nullable=False),
        sa.Column("source_uid", sa.String(32), nullable=False),
        sa.Column("reference", sa.String(64), nullable=True),
        sa.Column("entry_type", sa.String(16), nullable=False),
        sa.Column("primary_name", sa.String(512), nullable=False),
        sa.Column("names", JSONB, nullable=False),
        sa.Column("dates_of_birth", JSONB, nullable=False),
        sa.Column("programs", JSONB, nullable=False),
        sa.Column("nationalities", JSONB, nullable=False),
    )
    op.create_index("ix_sanctions_entries_list_id", "sanctions_entries", ["list_id"])

    op.create_table(
        "sanctions_screenings",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("customer_id", sa.String(32),
                  sa.ForeignKey("customers.customer_id", ondelete="CASCADE"), nullable=False),
        sa.Column("screened_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("screened_by", sa.String(255), nullable=False),
        sa.Column("name_screened", sa.String(128), nullable=False),
        sa.Column("lists", JSONB, nullable=False),
        sa.Column("result", sa.String(16), nullable=False),
        sa.Column("matches", JSONB, nullable=False),
        sa.Column("disposition", sa.String(16), nullable=True),
        sa.Column("disposed_by", sa.String(255), nullable=True),
        sa.Column("disposed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("disposition_note", sa.String(512), nullable=True),
        sa.Column("threshold", sa.Text(), nullable=False),
        sa.CheckConstraint("result IN ('CLEAR','POTENTIAL_MATCH','UNAVAILABLE')", name="result"),
        sa.CheckConstraint("disposition IS NULL OR result = 'POTENTIAL_MATCH'",
                           name="disposition_only_for_matches"),
    )
    op.create_index("ix_sanctions_screenings_customer_id", "sanctions_screenings",
                    ["customer_id"])


def downgrade() -> None:
    op.drop_table("sanctions_screenings")
    op.drop_table("sanctions_entries")
    op.drop_index("uq_sanctions_lists_active_source", table_name="sanctions_lists")
    op.drop_table("sanctions_lists")
    op.drop_table("kyc_reviews")
    op.drop_table("kyc_documents")
    op.drop_table("customers")
