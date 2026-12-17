"""Customer onboarding and KYC review (Phase 13a).

    LOAN_OFFICER (maker)                 KYC_OFFICER (checker, a different person)
    ---------------------------------    --------------------------------------------
    onboard customer  -> screened        open each document (recorded)
    upload documents                     accept / reject each document
                                         dispose of any sanctions potential match
                                         verify (with officer-verified income) or reject

Who may call each step is decided in Rego (policies/control_plane/kyc.rego).
The rules below are the SAME separations restated where the data is, so a
policy mistake cannot by itself let a maker verify their own customer: the
service refuses it, and the database's CHECK constraints refuse it again.

Every function runs in the caller's transaction; a refusal raises and the
route's session rolls the whole step back.
"""
from __future__ import annotations

import secrets
import uuid
from datetime import date, datetime, timezone
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from app.audit.service import AuditService
from app.core.errors import ConflictError, NotFoundError, ValidationError
from app.db.models.kyc import Customer, KycDocument, KycReview, SanctionsScreening
from app.kyc import documents as docs
from app.kyc import screening
from app.kyc.validation import (
    aadhaar_hmac,
    check_date_of_birth,
    check_full_name,
    normalise_aadhaar,
    normalise_email,
    normalise_name,
    normalise_pan,
    normalise_phone,
    normalise_pincode,
)
from app.monitoring.events import Event, EventType

PENDING, VERIFIED, REJECTED = "PENDING_KYC", "KYC_VERIFIED", "KYC_REJECTED"
CUSTOMER_PREFIX = "cust-"


class KycRefused(ConflictError):
    """The request is well-formed but the KYC state does not permit it."""


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _iso(v: datetime | None) -> str | None:
    return v.isoformat() if v else None


# ---------------------------------------------------------------------------
# Serialisation
# ---------------------------------------------------------------------------
def customer_dict(c: Customer) -> dict[str, Any]:
    return {"customer_id": c.customer_id, "full_name": c.full_name,
            "date_of_birth": c.date_of_birth.isoformat(), "pan": c.pan,
            "aadhaar_masked": f"XXXX XXXX {c.aadhaar_last4}", "phone": c.phone,
            "email": c.email, "address": {"line": c.address_line, "city": c.city,
                                          "state": c.state, "pincode": c.pincode},
            "kyc_status": c.kyc_status,
            "verified_monthly_income_inr": c.verified_monthly_income_inr,
            "created_by": c.created_by, "created_at": _iso(c.created_at),
            "kyc_decided_by": c.kyc_decided_by, "kyc_decided_at": _iso(c.kyc_decided_at),
            "version": c.version}


def document_dict(d: KycDocument) -> dict[str, Any]:
    return {"document_id": str(d.id), "type": d.doc_type, "filename": d.filename,
            "media_type": d.media_type, "size_bytes": d.size_bytes, "sha256": d.sha256,
            "uploaded_by": d.uploaded_by, "uploaded_at": _iso(d.uploaded_at),
            "review_status": d.review_status, "reviewed_by": d.reviewed_by,
            "reviewed_at": _iso(d.reviewed_at), "review_note": d.review_note,
            "opened_by": d.opened_by}


def screening_dict(s: SanctionsScreening) -> dict[str, Any]:
    return {"screening_id": str(s.id), "screened_at": _iso(s.screened_at),
            "screened_by": s.screened_by, "name_screened": s.name_screened,
            "lists": s.lists, "result": s.result, "matches": s.matches,
            "threshold": s.threshold, "disposition": s.disposition,
            "disposed_by": s.disposed_by, "disposed_at": _iso(s.disposed_at),
            "disposition_note": s.disposition_note}


# ---------------------------------------------------------------------------
# Reads
# ---------------------------------------------------------------------------
async def _customer(session: AsyncSession, customer_id: str, *, lock: bool = False) -> Customer:
    q = select(Customer).where(Customer.customer_id == customer_id)
    if lock:
        q = q.with_for_update()
    row = (await session.execute(q)).scalar_one_or_none()
    if row is None:
        raise NotFoundError(f"No customer {customer_id!r}")
    return row


async def created_by(session: AsyncSession, customer_id: str) -> str | None:
    """The maker of record, for policy. None for an unknown customer."""
    return (await session.execute(select(Customer.created_by).where(
        Customer.customer_id == customer_id))).scalar_one_or_none()


async def _documents(session: AsyncSession, customer_id: str) -> list[KycDocument]:
    return list((await session.execute(select(KycDocument).where(
        KycDocument.customer_id == customer_id).order_by(KycDocument.uploaded_at))).scalars())


async def latest_screening(session: AsyncSession, customer_id: str) -> SanctionsScreening | None:
    return (await session.execute(select(SanctionsScreening).where(
        SanctionsScreening.customer_id == customer_id).order_by(
        SanctionsScreening.screened_at.desc()).limit(1))).scalar_one_or_none()


async def get_customer(session: AsyncSession, customer_id: str) -> dict[str, Any]:
    c = await _customer(session, customer_id)
    screenings = list((await session.execute(select(SanctionsScreening).where(
        SanctionsScreening.customer_id == customer_id).order_by(
        SanctionsScreening.screened_at.desc()))).scalars())
    reviews = list((await session.execute(select(KycReview).where(
        KycReview.customer_id == customer_id).order_by(KycReview.id))).scalars())
    return {**customer_dict(c),
            "documents": [document_dict(d) for d in await _documents(session, customer_id)],
            "screenings": [screening_dict(s) for s in screenings],
            "reviews": [{"action": r.action, "actor": r.actor, "note": r.note,
                         "detail": r.detail, "at": _iso(r.occurred_at)} for r in reviews]}


async def list_customers(session: AsyncSession, *, status: str | None = None,
                         limit: int = 200) -> list[dict[str, Any]]:
    q = select(Customer).order_by(Customer.created_at.desc()).limit(limit)
    if status:
        q = q.where(Customer.kyc_status == status)
    rows = list((await session.execute(q)).scalars())
    out = []
    for c in rows:
        s = await latest_screening(session, c.customer_id)
        out.append({**customer_dict(c),
                    "screening": None if s is None else {
                        "result": s.result, "disposition": s.disposition,
                        "matches": len(s.matches), "screened_at": _iso(s.screened_at)}})
    return out


# ---------------------------------------------------------------------------
# Helpers that write
# ---------------------------------------------------------------------------
async def _log(session: AsyncSession, customer_id: str, action: str, actor: str, *,
               note: str | None = None, detail: dict | None = None,
               request_id: str | None = None) -> None:
    session.add(KycReview(customer_id=customer_id, action=action, actor=actor, note=note,
                          detail=detail or {}, request_id=request_id))


async def _audit(session: AsyncSession, event_type: str, *, actor_did: str | None,
                 customer_id: str, action: str, decision: str,
                 metadata: dict[str, Any], resource: str = "customers") -> None:
    await AuditService(session).record(Event(
        event_type, agent_did=actor_did, resource=resource, action=action, decision=decision,
        request_id=customer_id, metadata={"customer_id": customer_id, **metadata}))


def _require_pending(c: Customer) -> None:
    if c.kyc_status != PENDING:
        raise KycRefused(f"Customer {c.customer_id} is {c.kyc_status}; KYC is closed")


def _require_checker(c: Customer, actor: str) -> None:
    if actor == c.created_by:
        raise KycRefused("Maker-checker: the officer who onboarded this customer "
                         "cannot review their KYC")


# ---------------------------------------------------------------------------
# Maker: onboarding and documents
# ---------------------------------------------------------------------------
async def onboard(session: AsyncSession, *, full_name: str, date_of_birth: date, pan: str,
                  aadhaar: str, phone: str, email: str, address_line: str, city: str,
                  state: str, pincode: str, actor: str, actor_did: str | None) -> dict[str, Any]:
    name = check_full_name(full_name)
    dob = check_date_of_birth(date_of_birth)
    pan_n = normalise_pan(pan)
    aadhaar_digits = normalise_aadhaar(aadhaar)
    digest = aadhaar_hmac(aadhaar_digits)
    for column, value, label in ((Customer.pan, pan_n, "PAN"),
                                 (Customer.aadhaar_hmac, digest, "Aadhaar number")):
        existing = (await session.execute(select(Customer.customer_id).where(
            column == value))).scalar_one_or_none()
        if existing:
            raise ConflictError(f"A customer with this {label} already exists ({existing}); "
                                f"one customer record per person")
    for field_name, value in (("address", address_line), ("city", city), ("state", state)):
        if not value or not value.strip():
            raise ValidationError(f"{field_name} is required")
    now = _now()
    c = Customer(
        customer_id=f"{CUSTOMER_PREFIX}{secrets.token_hex(6)}", full_name=name,
        name_normalised=normalise_name(name)[:128], date_of_birth=dob, pan=pan_n,
        aadhaar_hmac=digest, aadhaar_last4=aadhaar_digits[-4:], phone=normalise_phone(phone),
        email=normalise_email(email), address_line=address_line.strip()[:256],
        city=city.strip()[:64], state=state.strip()[:64], pincode=normalise_pincode(pincode),
        kyc_status=PENDING, created_by=actor, created_at=now, version=1)
    session.add(c)
    try:
        await session.flush()
    except IntegrityError as exc:   # a concurrent onboarding of the same PAN/Aadhaar
        raise ConflictError("A customer with this PAN or Aadhaar number already exists") from exc
    await _log(session, c.customer_id, "ONBOARDED", actor)
    await _audit(session, EventType.CUSTOMER_ONBOARDED, actor_did=actor_did,
                 customer_id=c.customer_id, action="ONBOARD", decision="CREATED",
                 metadata={"created_by": actor})
    await _screen(session, c, actor=actor, actor_did=actor_did)
    return customer_dict(c)


async def add_document(session: AsyncSession, customer_id: str, *, doc_type: str,
                       filename: str, content_base64: str, actor: str,
                       actor_did: str | None) -> dict[str, Any]:
    if doc_type not in docs.DOCUMENT_TYPES:
        raise ValidationError(f"Document type must be one of {', '.join(docs.DOCUMENT_TYPES)}")
    c = await _customer(session, customer_id, lock=True)
    _require_pending(c)
    content = docs.decode(content_base64)
    media_type = docs.sniff_media_type(content)
    digest = docs.sha256(content)
    dup = (await session.execute(select(KycDocument.id).where(
        KycDocument.customer_id == customer_id, KycDocument.sha256 == digest))).first()
    if dup:
        raise ConflictError("This exact file is already on this customer's record")
    d = KycDocument(customer_id=customer_id, doc_type=doc_type,
                    filename=docs.safe_filename(filename), media_type=media_type,
                    size_bytes=len(content), sha256=digest, content=content,
                    uploaded_by=actor, uploaded_at=_now(), review_status="PENDING",
                    opened_by=[])
    session.add(d)
    c.version += 1
    await session.flush()
    await _log(session, customer_id, "DOCUMENT_UPLOADED", actor,
               detail={"document_id": str(d.id), "type": doc_type, "sha256": digest})
    await _audit(session, EventType.KYC_DOCUMENT_UPLOADED, actor_did=actor_did,
                 customer_id=customer_id, action="UPLOAD", decision="STORED",
                 resource="kyc_documents",
                 metadata={"document_id": str(d.id), "type": doc_type, "sha256": digest,
                           "media_type": media_type, "size_bytes": len(content)})
    return document_dict(d)


# ---------------------------------------------------------------------------
# Checker
# ---------------------------------------------------------------------------
async def open_document(session: AsyncSession, customer_id: str, document_id: str, *,
                        actor: str, actor_did: str | None) -> tuple[KycDocument, bytes]:
    """Return the file, recording that `actor` opened it. A document may only
    be accepted by someone this records as having opened it."""
    try:
        doc_uuid = uuid.UUID(document_id)
    except ValueError as exc:
        raise NotFoundError(f"No document {document_id!r}") from exc
    d = (await session.execute(select(KycDocument).where(
        KycDocument.id == doc_uuid, KycDocument.customer_id == customer_id)
        .with_for_update())).scalar_one_or_none()
    if d is None:
        raise NotFoundError(f"No document {document_id!r} for customer {customer_id!r}")
    d.opened_by = [*d.opened_by, {"by": actor, "at": _now().isoformat()}]
    await _audit(session, EventType.KYC_DOCUMENT_OPENED, actor_did=actor_did,
                 customer_id=customer_id, action="OPEN", decision="DISCLOSED",
                 resource="kyc_documents",
                 metadata={"document_id": document_id, "opened_by": actor})
    return d, d.content


async def review_document(session: AsyncSession, customer_id: str, document_id: str, *,
                          decision: str, note: str | None, actor: str,
                          actor_did: str | None, request_id: str | None = None) -> dict[str, Any]:
    if decision not in ("ACCEPTED", "REJECTED"):
        raise ValidationError("decision must be ACCEPTED or REJECTED")
    c = await _customer(session, customer_id, lock=True)
    _require_pending(c)
    _require_checker(c, actor)
    try:
        doc_uuid = uuid.UUID(document_id)
    except ValueError as exc:
        raise NotFoundError(f"No document {document_id!r}") from exc
    d = (await session.execute(select(KycDocument).where(
        KycDocument.id == doc_uuid, KycDocument.customer_id == customer_id)
        .with_for_update())).scalar_one_or_none()
    if d is None:
        raise NotFoundError(f"No document {document_id!r} for customer {customer_id!r}")
    if d.uploaded_by == actor:
        raise KycRefused("Maker-checker: the uploader of a document cannot review it")
    if d.review_status != "PENDING":
        raise KycRefused(f"Document already {d.review_status} by {d.reviewed_by}")
    if decision == "ACCEPTED" and not any(o.get("by") == actor for o in d.opened_by):
        raise KycRefused("A document can only be accepted by an officer who has opened it")
    if decision == "REJECTED" and not (note and note.strip()):
        raise ValidationError("A rejection needs a note saying why")
    d.review_status, d.reviewed_by, d.reviewed_at = decision, actor, _now()
    d.review_note = (note or "").strip()[:512] or None
    c.version += 1
    await _log(session, customer_id, f"DOCUMENT_{decision}", actor, note=d.review_note,
               detail={"document_id": document_id, "type": d.doc_type}, request_id=request_id)
    await _audit(session, EventType.KYC_DOCUMENT_REVIEWED, actor_did=actor_did,
                 customer_id=customer_id, action="REVIEW", decision=decision,
                 resource="kyc_documents",
                 metadata={"document_id": document_id, "type": d.doc_type, "reviewed_by": actor})
    return document_dict(d)


async def _screen(session: AsyncSession, c: Customer, *, actor: str,
                  actor_did: str | None) -> SanctionsScreening:
    r = await screening.screen(session, full_name=c.full_name, date_of_birth=c.date_of_birth)
    s = SanctionsScreening(customer_id=c.customer_id, screened_at=_now(), screened_by=actor,
                           name_screened=c.full_name, lists=r.lists, result=r.result,
                           matches=r.matches, threshold=r.threshold)
    session.add(s)
    await session.flush()
    await _log(session, c.customer_id, "SCREENED", actor,
               detail={"screening_id": str(s.id), "result": r.result, "matches": len(r.matches)})
    await _audit(session, EventType.KYC_SCREENED, actor_did=actor_did,
                 customer_id=c.customer_id, action="SCREEN", decision=r.result,
                 resource="sanctions_screenings",
                 metadata={"screening_id": str(s.id), "matches": len(r.matches),
                           "lists": [{"source": x["source"], "published": x["published"]}
                                     for x in r.lists]})
    return s


async def rescreen(session: AsyncSession, customer_id: str, *, actor: str,
                   actor_did: str | None) -> dict[str, Any]:
    c = await _customer(session, customer_id, lock=True)
    _require_pending(c)
    return screening_dict(await _screen(session, c, actor=actor, actor_did=actor_did))


async def dispose_match(session: AsyncSession, customer_id: str, screening_id: str, *,
                        disposition: str, note: str, actor: str,
                        actor_did: str | None) -> dict[str, Any]:
    if disposition not in ("FALSE_POSITIVE", "TRUE_MATCH"):
        raise ValidationError("disposition must be FALSE_POSITIVE or TRUE_MATCH")
    if not (note and note.strip()):
        raise ValidationError("A disposition needs a note recording the evidence relied on")
    c = await _customer(session, customer_id, lock=True)
    _require_pending(c)
    _require_checker(c, actor)
    latest = await latest_screening(session, customer_id)
    if latest is None or str(latest.id) != screening_id:
        raise KycRefused("Only the customer's most recent screening can be disposed of")
    if latest.result != "POTENTIAL_MATCH":
        raise KycRefused(f"Screening result is {latest.result}; there is nothing to dispose of")
    if latest.disposition:
        raise KycRefused(f"Already disposed of as {latest.disposition} by {latest.disposed_by}")
    latest.disposition, latest.disposed_by, latest.disposed_at = disposition, actor, _now()
    latest.disposition_note = note.strip()[:512]
    c.version += 1
    await _log(session, customer_id, f"MATCH_{disposition}", actor, note=latest.disposition_note,
               detail={"screening_id": screening_id, "matches": len(latest.matches)})
    await _audit(session, EventType.KYC_MATCH_DISPOSED, actor_did=actor_did,
                 customer_id=customer_id, action="DISPOSE", decision=disposition,
                 resource="sanctions_screenings",
                 metadata={"screening_id": screening_id, "disposed_by": actor})
    return screening_dict(latest)


async def verification_blockers(session: AsyncSession, c: Customer) -> list[str]:
    """Everything still standing between this customer and KYC_VERIFIED."""
    blockers = []
    accepted = {d.doc_type for d in await _documents(session, c.customer_id)
                if d.review_status == "ACCEPTED"}
    for t in docs.REQUIRED_DOCUMENT_TYPES:
        if t not in accepted:
            blockers.append(f"no ACCEPTED {t}")
    s = await latest_screening(session, c.customer_id)
    if s is None:
        blockers.append("never screened")
    elif s.result == "UNAVAILABLE":
        blockers.append("sanctions screening UNAVAILABLE: no list loaded when screened")
    elif s.result == "POTENTIAL_MATCH" and s.disposition is None:
        blockers.append(f"{len(s.matches)} sanctions potential match(es) not disposed of")
    elif s.disposition == "TRUE_MATCH":
        blockers.append("sanctions TRUE_MATCH: the customer must be rejected")
    return blockers


async def verify(session: AsyncSession, customer_id: str, *, verified_monthly_income_inr: int,
                 note: str | None, actor: str, actor_did: str | None) -> dict[str, Any]:
    if verified_monthly_income_inr <= 0:
        raise ValidationError("verified_monthly_income_inr must be the positive monthly "
                              "income evidenced by the accepted income proof")
    c = await _customer(session, customer_id, lock=True)
    _require_pending(c)
    _require_checker(c, actor)
    blockers = await verification_blockers(session, c)
    if blockers:
        raise KycRefused("Cannot verify: " + "; ".join(blockers))
    c.kyc_status, c.kyc_decided_by, c.kyc_decided_at = VERIFIED, actor, _now()
    c.verified_monthly_income_inr = verified_monthly_income_inr
    c.version += 1
    await session.flush()
    await _log(session, customer_id, "VERIFIED", actor, note=(note or "").strip()[:512] or None,
               detail={"verified_monthly_income_inr": verified_monthly_income_inr})
    await _audit(session, EventType.KYC_VERIFIED, actor_did=actor_did, customer_id=customer_id,
                 action="VERIFY", decision=VERIFIED,
                 metadata={"verified_by": actor, "created_by": c.created_by})
    return customer_dict(c)


async def reject(session: AsyncSession, customer_id: str, *, note: str, actor: str,
                 actor_did: str | None) -> dict[str, Any]:
    if not (note and note.strip()):
        raise ValidationError("A KYC rejection needs a note saying why")
    c = await _customer(session, customer_id, lock=True)
    _require_pending(c)
    _require_checker(c, actor)
    c.kyc_status, c.kyc_decided_by, c.kyc_decided_at = REJECTED, actor, _now()
    c.version += 1
    await _log(session, customer_id, "REJECTED", actor, note=note.strip()[:512])
    await _audit(session, EventType.KYC_REJECTED, actor_did=actor_did, customer_id=customer_id,
                 action="REJECT", decision=REJECTED,
                 metadata={"rejected_by": actor, "created_by": c.created_by})
    return customer_dict(c)


# ---------------------------------------------------------------------------
# The KYC record an AGENT reads (protected tool get_kyc_record, Phase 13c)
# ---------------------------------------------------------------------------
async def kyc_record(session: AsyncSession, customer_id: str) -> dict[str, Any]:
    c = await _customer(session, customer_id)
    s = await latest_screening(session, customer_id)
    if s is None:
        sanctions_status = "NOT_SCREENED"
    elif s.result == "POTENTIAL_MATCH":
        sanctions_status = s.disposition or "POTENTIAL_MATCH_UNDISPOSED"
    else:
        sanctions_status = s.result
    accepted = sorted({d.doc_type for d in await _documents(session, customer_id)
                       if d.review_status == "ACCEPTED"})
    return {"customer_id": customer_id, "kyc_status": c.kyc_status,
            "identity_verified": c.kyc_status == VERIFIED,
            "verified_by": c.kyc_decided_by, "verified_at": _iso(c.kyc_decided_at),
            "documents_accepted": accepted,
            "sanctions_status": sanctions_status,
            "sanctions_hit": sanctions_status in ("TRUE_MATCH", "POTENTIAL_MATCH_UNDISPOSED"),
            "sanctions_screened_at": _iso(s.screened_at) if s else None,
            "sanctions_lists": [{"source": x["source"], "published": x["published"]}
                                for x in (s.lists if s else [])]}


async def rescreen_all_pending(session: AsyncSession, *, actor: str,
                               actor_did: str | None) -> int:
    """After a list refresh, re-screen every customer whose KYC is still open."""
    ids = list((await session.execute(select(Customer.customer_id).where(
        Customer.kyc_status == PENDING))).scalars())
    for cid in ids:
        c = await _customer(session, cid, lock=True)
        await _screen(session, c, actor=actor, actor_did=actor_did)
    return len(ids)


async def counts(session: AsyncSession) -> dict[str, int]:
    rows = (await session.execute(select(Customer.kyc_status, func.count()).group_by(
        Customer.kyc_status))).all()
    return {status: n for status, n in rows}
