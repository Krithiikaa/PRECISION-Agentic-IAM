"""End-to-end loan workflow: submission and status (blueprint steps 1-2, 17).

    POST /api/v1/loan-workflows          a loan officer submits an application
    GET  /api/v1/loan-workflows          every workflow, newest first
    GET  /api/v1/loan-workflows/{id}     one workflow: steps, decision, message
    GET  /api/v1/loan-workflows/{id}/transitions   every state change, in order
    GET  /api/v1/loan-workflows/{id}/events        execution trail (history)
    GET  /api/v1/loan-workflows/{id}/events/stream execution trail, live (SSE)

Phase 12: state is DURABLE (PostgreSQL, app/banking/store.py) and survives a
restart. A submission may carry an `Idempotency-Key` header: a repeat by the
same officer returns the original workflow instead of a second application.

WHAT HAPPENS AFTER SUBMISSION is not in this file, deliberately. The
coordinator AGENT claims the workflow with its own signed request, discovers
specialists through the ANS, and each specialist calls the AEM with its own
key (app/workflows/). This route only records what a human asked for, as the
authenticated officer, in the SIMULATED loan management system.

Documents are uploaded as content; only their SHA-256 digests are kept, in
the simulated document store.
"""
from __future__ import annotations

from typing import Any

import asyncio
import json

from fastapi import APIRouter, Depends, Header, Query, Request
from fastapi.responses import StreamingResponse
from sqlalchemy import select
from pydantic import BaseModel, ConfigDict, Field

from app.api.deps import SessionDep
from app.audit.service import AuditService
from app.banking import store
from app.controlplane.guard import ControlPlaneGuard, attributes, fixed, path_param
from app.db.database import session_scope
from app.db.models.loan import LoanWorkflowRecord
from app.workflows import execution
from app.core.errors import ConflictError, NotFoundError
from app.monitoring.events import Event, EventType

router = APIRouter(prefix="/api/v1/loan-workflows", tags=["loan-workflows"])


class DocumentIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    type: str = Field(pattern=r"^[A-Z_]{3,32}$")
    content: str = Field(min_length=1, max_length=20_000)


class SubmitIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    customer_id: str = Field(pattern=r"^customer-[0-9a-z]{3,16}$")
    applicant_name: str = Field(min_length=2, max_length=128)
    amount_inr: int = Field(gt=0, le=1_000_000_000)
    term_months: int = Field(ge=6, le=360)
    product: str = Field(default="SECURED_PERSONAL_LOAN", max_length=48)
    declared_monthly_income_inr: int = Field(ge=0, le=100_000_000)
    documents: list[DocumentIn] = Field(default_factory=list, max_length=10)


async def _public(session, workflow: dict[str, Any]) -> dict[str, Any]:
    return {**workflow,
            "application": await store.get_application(session, workflow["application_id"])}


@router.post("", status_code=201, dependencies=[Depends(
    ControlPlaneGuard("loan_workflow_submit", target=fixed("loan_intake")))])
async def submit(body: SubmitIn, request: Request, session: SessionDep,
                 idempotency_key: str | None = Header(default=None, alias="Idempotency-Key",
                                                      max_length=128)) -> dict[str, Any]:
    principal = request.state.control_plane_principal
    officer = getattr(principal, "username", None) or principal.did
    payload = body.model_dump()
    try:
        application, workflow, created = await store.submit(
            session, customer_id=body.customer_id, applicant_name=body.applicant_name,
            amount_inr=body.amount_inr, term_months=body.term_months, product=body.product,
            declared_monthly_income_inr=body.declared_monthly_income_inr,
            submitted_by=officer, documents=[d.model_dump() for d in body.documents],
            idempotency_key=idempotency_key,
            request_digest=store.submission_digest(payload) if idempotency_key else None)
    except store.WorkflowConflict as exc:
        raise ConflictError(str(exc)) from exc
    if created:
        await AuditService(session).record(Event(
            EventType.LOAN_WORKFLOW_SUBMITTED, agent_did=principal.did,
            resource="loan_applications", action="SUBMIT", decision="SUBMITTED",
            request_id=workflow["workflow_id"],
            metadata={"workflow_id": workflow["workflow_id"],
                      "application_id": application["application_id"],
                      "amount_inr": body.amount_inr, "submitted_by": officer,
                      "documents": sorted({d.type for d in body.documents}),
                      "idempotency_key": bool(idempotency_key)}))
    return {**workflow, "application": application, "idempotent_replay": not created}


@router.get("", dependencies=[Depends(
    ControlPlaneGuard("loan_read", target=fixed("loan_workflows")))])
async def list_all(session: SessionDep) -> list[dict[str, Any]]:
    return [await _public(session, w) for w in await store.list_workflows(session)]


@router.get("/{workflow_id}", dependencies=[Depends(
    ControlPlaneGuard("loan_read", target=path_param("workflow_id")))])
async def read(workflow_id: str, session: SessionDep) -> dict[str, Any]:
    workflow = await store.get_workflow(session, workflow_id)
    if workflow is None:
        raise NotFoundError(f"No loan workflow {workflow_id!r}")
    return await _public(session, workflow)


@router.get("/{workflow_id}/transitions", dependencies=[Depends(
    ControlPlaneGuard("loan_read", target=path_param("workflow_id")))])
async def read_transitions(workflow_id: str, session: SessionDep) -> list[dict[str, Any]]:
    if await store.get_workflow(session, workflow_id) is None:
        raise NotFoundError(f"No loan workflow {workflow_id!r}")
    return await store.transitions(session, workflow_id)


# --- Phase 12: the execution trail (Command Center) -----------------------
async def _officer_of_record(request: Request, body: Any) -> str | None:
    """The workflow's submitting officer, read from the DATABASE for policy.

    Never from the request. An unknown workflow yields None, which no rule
    matches for a loan officer: fail closed.
    """
    session = getattr(request.state, "control_plane_session", None)
    workflow_id = request.path_params.get("workflow_id")
    if session is None or not isinstance(workflow_id, str):
        return None
    return (await session.execute(select(LoanWorkflowRecord.submitted_by).where(
        LoanWorkflowRecord.workflow_id == workflow_id))).scalar_one_or_none()


EXECUTION_GUARD = ControlPlaneGuard(
    "loan_execution_read",
    target=attributes(id=path_param("workflow_id"), submitted_by=_officer_of_record))


@router.get("/{workflow_id}/events", dependencies=[Depends(EXECUTION_GUARD)])
async def execution_events(workflow_id: str, session: SessionDep,
                           after_seq: int = Query(default=0, ge=0),
                           limit: int = Query(default=500, ge=1, le=2000)) -> dict[str, Any]:
    """Persisted execution history: survives a page refresh and an API restart."""
    state = await execution.workflow_state(session, workflow_id)
    if state is None:
        raise NotFoundError(f"No loan workflow {workflow_id!r}")
    rows = await execution.events(session, workflow_id, after_seq=after_seq, limit=limit)
    return {"workflow": state, "events": [execution.serialise(e) for e in rows],
            "last_seq": rows[-1].seq if rows else after_seq}


@router.get("/{workflow_id}/events/stream", dependencies=[Depends(EXECUTION_GUARD)])
async def execution_stream(workflow_id: str, request: Request, session: SessionDep,
                           after_seq: int = Query(default=0, ge=0)) -> StreamingResponse:
    """Live execution trail (SSE). Read-only; generates nothing.

    `id:` is the audit seq, so a reconnecting client resumes with
    `after_seq` (or `Last-Event-ID`). Each poll re-reads a look-back window
    and suppresses what this connection already sent, so a row that commits
    late is delivered late rather than skipped; the client de-duplicates by
    seq across reconnections. A `workflow` event carries the server's status
    whenever its version changes.
    """
    if await execution.workflow_state(session, workflow_id) is None:
        raise NotFoundError(f"No loan workflow {workflow_id!r}")
    header = request.headers.get("last-event-id", "")
    cursor = max(after_seq, int(header) if header.isdigit() else 0)

    async def generator():
        nonlocal cursor
        sent: set[int] = set()
        version = None
        idle = 0.0
        yield "retry: 3000\n\n"
        while True:
            if await request.is_disconnected():
                return
            async with session_scope() as s:
                fresh, state, cursor = await execution.poll(s, workflow_id, cursor=cursor, sent=sent)
            for row in fresh:
                yield f"id: {row.seq}\nevent: audit\ndata: {json.dumps(execution.serialise(row))}\n\n"
            if state and state["version"] != version:
                version = state["version"]
                yield f"event: workflow\ndata: {json.dumps(state)}\n\n"
            if len(sent) > 5000:
                sent = {q for q in sent if q > cursor - execution.LOOKBACK_SEQ}
            if fresh:
                idle = 0.0
            else:
                idle += 0.5
                if idle >= 15:
                    idle = 0.0
                    yield ": keepalive\n\n"
            await asyncio.sleep(0.5)

    return StreamingResponse(generator(), media_type="text/event-stream",
                             headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})
