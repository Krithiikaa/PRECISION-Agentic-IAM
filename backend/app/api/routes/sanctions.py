"""Official sanctions lists (Phase 13a).

    GET  /api/v1/sanctions/lists     every download: source, publication date, SHA-256
    POST /api/v1/sanctions/refresh   download UN + OFAC now, then re-screen open customers

A refresh is per source: a source whose download or parse fails is refused
and recorded (SANCTIONS_LIST_REFUSED) while its previous ACTIVE list stays in
force, and the other source still loads. The response says which.
"""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, Request
from fastapi.responses import JSONResponse

from app.api.deps import SessionDep
from app.audit.service import AuditService
from app.controlplane.guard import ControlPlaneGuard, fixed
from app.kyc import sanctions, screening, service
from app.monitoring.events import Event, EventType

router = APIRouter(prefix="/api/v1/sanctions", tags=["sanctions"])


@router.get("/lists", dependencies=[Depends(
    ControlPlaneGuard("sanctions_read", target=fixed("sanctions_lists")))])
async def lists(session: SessionDep) -> dict[str, Any]:
    active = await sanctions.active_lists(session)
    return {"active": [sanctions.list_dict(r) for r in active],
            "history": await sanctions.all_lists(session),
            "screening_available": bool(active),
            "customers": await service.counts(session)}


@router.post("/refresh", dependencies=[Depends(
    ControlPlaneGuard("sanctions_refresh", target=fixed("sanctions_lists")))])
async def refresh(request: Request, session: SessionDep) -> JSONResponse:
    principal = request.state.control_plane_principal
    actor = getattr(principal, "username", None) or principal.did
    audit = AuditService(session)
    results: list[dict[str, Any]] = []
    for source in sanctions.SOURCES:
        url = sanctions.source_url(source)
        try:
            content = await sanctions.download(source)
            async with session.begin_nested():
                loaded = await sanctions.load(session, source=source, url=url,
                                              content=content, fetched_by=actor)
            # The outcome of THIS refresh ("LOADED") must not be overwritten
            # by the stored list's lifecycle status ("ACTIVE").
            results.append({**loaded, "list_status": loaded["status"],
                            "source": source, "status": "LOADED"})
            await audit.record(Event(
                EventType.SANCTIONS_LIST_LOADED, agent_did=principal.did,
                resource="sanctions_lists", action="REFRESH", decision="LOADED",
                metadata={"source": source, "published": loaded["published"],
                          "sha256": loaded["sha256"], "records": loaded["record_count"],
                          "fetched_by": actor}))
        except sanctions.SanctionsListError as exc:
            results.append({"source": source, "status": "REFUSED", "url": url,
                            "reason": str(exc)})
            await audit.record(Event(
                EventType.SANCTIONS_LIST_REFUSED, agent_did=principal.did,
                resource="sanctions_lists", action="REFRESH", decision="REFUSED",
                reason=str(exc)[:500], metadata={"source": source, "url": url,
                                                 "fetched_by": actor}))
    rescreened = 0
    if any(r["status"] == "LOADED" for r in results):
        screening.forget_index()
        rescreened = await service.rescreen_all_pending(session, actor=actor,
                                                        actor_did=principal.did)
    loaded_any = any(r["status"] == "LOADED" for r in results)
    return JSONResponse(status_code=200 if loaded_any else 502, content={
        "results": results, "rescreened_customers": rescreened,
        "active": [sanctions.list_dict(r) for r in await sanctions.active_lists(session)]})
