"""Customers and KYC review (Phase 13a).

    POST /api/v1/customers                                   onboard   (maker)
    GET  /api/v1/customers                                   list
    GET  /api/v1/customers/{id}                              detail: documents, screenings, reviews
    POST /api/v1/customers/{id}/documents                    upload    (maker)
    GET  /api/v1/customers/{id}/documents/{doc}/content      open the file (recorded)
    POST /api/v1/customers/{id}/documents/{doc}/review       accept / reject   (checker)
    POST /api/v1/customers/{id}/screenings                   re-screen         (checker)
    POST /api/v1/customers/{id}/screenings/{sid}/disposition FALSE_POSITIVE / TRUE_MATCH (checker)
    POST /api/v1/customers/{id}/verify                       KYC_VERIFIED      (checker)
    POST /api/v1/customers/{id}/reject                       KYC_REJECTED      (checker)

Who may call what is in policies/control_plane/kyc.rego. The checker routes
pass the customer's maker of record, read from the database, to policy; the
service then refuses the same self-review again (app/kyc/service.py).

Documents are sent as base64 in JSON (max 5 MB decoded) and typed from their
own bytes; only PDF, JPEG and PNG are accepted.
"""
from __future__ import annotations

from datetime import date
from typing import Any

from fastapi import APIRouter, Depends, Query, Request
from fastapi.responses import Response
from pydantic import BaseModel, ConfigDict, Field

from app.api.deps import SessionDep
from app.controlplane.guard import ControlPlaneGuard, attributes, fixed, path_param
from app.kyc import service

router = APIRouter(prefix="/api/v1/customers", tags=["customers"])


def _actor(request: Request) -> tuple[str, str | None]:
    principal = request.state.control_plane_principal
    return (getattr(principal, "username", None) or principal.did), principal.did


async def _maker_of_record(request: Request, body: Any) -> str | None:
    """The customer's onboarding officer, from the DATABASE, for policy."""
    session = getattr(request.state, "control_plane_session", None)
    customer_id = request.path_params.get("customer_id")
    if session is None or not isinstance(customer_id, str):
        return None
    return await service.created_by(session, customer_id)


REVIEW_GUARD = ControlPlaneGuard(
    "kyc_review", target=attributes(id=path_param("customer_id"), created_by=_maker_of_record))


class AddressIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    line: str = Field(min_length=3, max_length=256)
    city: str = Field(min_length=2, max_length=64)
    state: str = Field(min_length=2, max_length=64)
    pincode: str = Field(min_length=6, max_length=6)


class OnboardIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    full_name: str = Field(min_length=2, max_length=128)
    date_of_birth: date
    pan: str = Field(min_length=10, max_length=10)
    aadhaar: str = Field(min_length=12, max_length=14)
    phone: str = Field(min_length=10, max_length=16)
    email: str = Field(min_length=3, max_length=254)
    address: AddressIn


class DocumentIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    type: str = Field(pattern=r"^[A-Z_]{3,32}$")
    filename: str = Field(min_length=1, max_length=255)
    # 5 MB decoded is at most ~6.99 M base64 characters.
    content_base64: str = Field(min_length=4, max_length=7_000_000)


class ReviewIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    decision: str = Field(pattern=r"^(ACCEPTED|REJECTED)$")
    note: str | None = Field(default=None, max_length=512)


class DispositionIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    disposition: str = Field(pattern=r"^(FALSE_POSITIVE|TRUE_MATCH)$")
    note: str = Field(min_length=3, max_length=512)


class VerifyIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    verified_monthly_income_inr: int = Field(gt=0, le=100_000_000)
    note: str | None = Field(default=None, max_length=512)


class RejectIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    note: str = Field(min_length=3, max_length=512)


# --- maker --------------------------------------------------------------------------
@router.post("", status_code=201, dependencies=[Depends(
    ControlPlaneGuard("customer_onboard", target=fixed("customers")))])
async def onboard(body: OnboardIn, request: Request, session: SessionDep) -> dict[str, Any]:
    actor, did = _actor(request)
    created = await service.onboard(
        session, full_name=body.full_name, date_of_birth=body.date_of_birth, pan=body.pan,
        aadhaar=body.aadhaar, phone=body.phone, email=body.email,
        address_line=body.address.line, city=body.address.city, state=body.address.state,
        pincode=body.address.pincode, actor=actor, actor_did=did)
    return await service.get_customer(session, created["customer_id"])


@router.post("/{customer_id}/documents", status_code=201, dependencies=[Depends(
    ControlPlaneGuard("customer_onboard", target=path_param("customer_id")))])
async def upload(customer_id: str, body: DocumentIn, request: Request,
                 session: SessionDep) -> dict[str, Any]:
    actor, did = _actor(request)
    return await service.add_document(session, customer_id, doc_type=body.type,
                                      filename=body.filename,
                                      content_base64=body.content_base64,
                                      actor=actor, actor_did=did)


# --- reads ---------------------------------------------------------------------------
@router.get("", dependencies=[Depends(
    ControlPlaneGuard("customer_read", target=fixed("customers")))])
async def list_all(session: SessionDep,
                   status: str | None = Query(
                       default=None, pattern=r"^(PENDING_KYC|KYC_VERIFIED|KYC_REJECTED)$"),
                   ) -> list[dict[str, Any]]:
    return await service.list_customers(session, status=status)


@router.get("/{customer_id}", dependencies=[Depends(
    ControlPlaneGuard("customer_read", target=path_param("customer_id")))])
async def read(customer_id: str, session: SessionDep) -> dict[str, Any]:
    return await service.get_customer(session, customer_id)


@router.get("/{customer_id}/documents/{document_id}/content", dependencies=[Depends(
    ControlPlaneGuard("kyc_document_read", target=path_param("customer_id")))])
async def open_document(customer_id: str, document_id: str, request: Request,
                        session: SessionDep) -> Response:
    actor, did = _actor(request)
    doc, content = await service.open_document(session, customer_id, document_id,
                                               actor=actor, actor_did=did)
    return Response(content=content, media_type=doc.media_type, headers={
        "Content-Disposition": f'inline; filename="{doc.filename}"',
        "X-Content-Type-Options": "nosniff",
        "Cache-Control": "no-store",
        "Content-Security-Policy": "default-src 'none'; img-src 'self' data:; "
                                   "object-src 'none'; sandbox",
        "X-Document-SHA256": doc.sha256,
    })


# --- checker --------------------------------------------------------------------------
@router.post("/{customer_id}/documents/{document_id}/review",
             dependencies=[Depends(REVIEW_GUARD)])
async def review(customer_id: str, document_id: str, body: ReviewIn, request: Request,
                 session: SessionDep) -> dict[str, Any]:
    actor, did = _actor(request)
    return await service.review_document(session, customer_id, document_id,
                                         decision=body.decision, note=body.note,
                                         actor=actor, actor_did=did)


@router.post("/{customer_id}/screenings", status_code=201, dependencies=[Depends(REVIEW_GUARD)])
async def rescreen(customer_id: str, request: Request, session: SessionDep) -> dict[str, Any]:
    actor, did = _actor(request)
    return await service.rescreen(session, customer_id, actor=actor, actor_did=did)


@router.post("/{customer_id}/screenings/{screening_id}/disposition",
             dependencies=[Depends(REVIEW_GUARD)])
async def dispose(customer_id: str, screening_id: str, body: DispositionIn, request: Request,
                  session: SessionDep) -> dict[str, Any]:
    actor, did = _actor(request)
    return await service.dispose_match(session, customer_id, screening_id,
                                       disposition=body.disposition, note=body.note,
                                       actor=actor, actor_did=did)


@router.post("/{customer_id}/verify", dependencies=[Depends(REVIEW_GUARD)])
async def verify(customer_id: str, body: VerifyIn, request: Request,
                 session: SessionDep) -> dict[str, Any]:
    actor, did = _actor(request)
    await service.verify(session, customer_id,
                         verified_monthly_income_inr=body.verified_monthly_income_inr,
                         note=body.note, actor=actor, actor_did=did)
    return await service.get_customer(session, customer_id)


@router.post("/{customer_id}/reject", dependencies=[Depends(REVIEW_GUARD)])
async def reject(customer_id: str, body: RejectIn, request: Request,
                 session: SessionDep) -> dict[str, Any]:
    actor, did = _actor(request)
    await service.reject(session, customer_id, note=body.note, actor=actor, actor_did=did)
    return await service.get_customer(session, customer_id)
