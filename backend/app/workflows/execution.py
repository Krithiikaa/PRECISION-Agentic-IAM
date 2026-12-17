"""A loan workflow's execution trail, read from the audit table (Phase 12).

NOTHING HERE GENERATES EVENTS. Every event shown by the Command Center is an
`audit_events` row some component wrote while doing its job: the PDP, the
AEM, the HITL service, the workflow store, the ANS. This module only decides
which rows belong to a workflow, orders them, and redacts them.

WHICH ROWS BELONG TO A WORKFLOW (all of them by an identifier the system
itself assigned, never by time proximity):

    request_id == workflow_id                       the submission
    request_id LIKE '<workflow_id>-%'               every specialist step and
                                                    the decision (PDP, AEM,
                                                    HITL, tool) -- the runner
                                                    names them this way
    request_id IN <this workflow's transitions>     the coordinator's claim /
                                                    record calls through the AEM
    metadata.workflow_id == workflow_id             workflow transitions
    metadata.correlation_id LIKE '<workflow_id>-%'  ANS discovery for a step
                                                    (a label the coordinator
                                                    attaches; display only)

ORDER is `seq`, the table's monotonic identity. Rows can COMMIT out of seq
order (a transaction holding a lower seq commits late), so the live stream
re-reads a look-back window and de-duplicates by seq instead of trusting a
cursor: a late row is delivered late, never skipped.

REDACTION. Audit metadata never carries secrets by design, but this is a
read path for a browser, so keys that could hold credentials, signatures,
proofs or raw documents are removed defensively and long strings truncated.
"""
from __future__ import annotations

import re
from typing import Any

from sqlalchemy import or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.models.audit import AuditEvent
from app.db.models.loan import LoanWorkflowRecord, LoanWorkflowTransition

LOOKBACK_SEQ = 400            # live stream: re-read this far behind the cursor
# The submission's seq is a SCAN HINT, not a bound: a coordinator claim whose
# transaction began before the submission committed holds a LOWER seq (seen
# live: claim 742786 < submission 742787). Membership is decided by
# `_belongs` alone; this margin only limits how far back the scan starts.
FLOOR_MARGIN = 2000
MAX_STRING = 400
REDACTED = "[redacted]"
_SENSITIVE = re.compile(
    r"(token|secret|password|passwd|private|authorization|bearer|signature|"
    r"proof|jws|presentation|artifact|content|document_body|raw|cookie|key_material|"
    r"master_key|client_assertion)", re.IGNORECASE)
# Keys that look sensitive by name but are safe, well-known identifiers.
_SAFE_KEYS = {"signing_key", "public_key_b64", "kid", "grant_id", "credential_id",
              "approval_id", "policy_id", "signature_valid", "proof_valid"}


def redact(value: Any, depth: int = 0) -> Any:
    if depth > 6:
        return "[truncated]"
    if isinstance(value, dict):
        out = {}
        for k, v in value.items():
            key = str(k)
            out[key] = (REDACTED if _SENSITIVE.search(key) and key not in _SAFE_KEYS
                        else redact(v, depth + 1))
        return out
    if isinstance(value, list):
        return [redact(v, depth + 1) for v in value[:50]]
    if isinstance(value, str) and len(value) > MAX_STRING:
        return value[:MAX_STRING] + "…"
    return value


def serialise(e: AuditEvent) -> dict[str, Any]:
    return {
        "seq": e.seq, "id": str(e.id), "timestamp": e.occurred_at.isoformat(),
        "event_type": e.event_type, "agent_did": e.agent_did, "request_id": e.request_id,
        "resource": e.resource, "action": e.action, "decision": e.decision,
        "reason": (e.reason[:MAX_STRING] if e.reason else None),
        "metadata": redact(e.event_metadata or {}),
    }


def _like_prefix(value: str) -> str:
    return value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "-%"


async def workflow_floor(session: AsyncSession, workflow_id: str) -> int | None:
    """The submission's seq: nothing belonging to the workflow precedes it."""
    return (await session.execute(
        select(AuditEvent.seq).where(AuditEvent.request_id == workflow_id)
        .order_by(AuditEvent.seq).limit(1))).scalar_one_or_none()


def _belongs(workflow_id: str):
    prefix = _like_prefix(workflow_id)
    transitions = select(LoanWorkflowTransition.request_id).where(
        LoanWorkflowTransition.workflow_id == workflow_id,
        LoanWorkflowTransition.request_id.is_not(None))
    return or_(
        AuditEvent.request_id == workflow_id,
        AuditEvent.request_id.like(prefix, escape="\\"),
        AuditEvent.request_id.in_(transitions),
        AuditEvent.event_metadata["workflow_id"].as_string() == workflow_id,
        AuditEvent.event_metadata["correlation_id"].as_string().like(prefix, escape="\\"),
    )


async def events(session: AsyncSession, workflow_id: str, *, after_seq: int = 0,
                 limit: int = 500) -> list[AuditEvent]:
    floor = await workflow_floor(session, workflow_id)
    if floor is None:
        return []
    return list((await session.execute(
        select(AuditEvent)
        .where(AuditEvent.seq >= max(floor - FLOOR_MARGIN, after_seq + 1), _belongs(workflow_id))
        .order_by(AuditEvent.seq).limit(limit))).scalars().all())


async def workflow_state(session: AsyncSession, workflow_id: str) -> dict[str, Any] | None:
    row = (await session.execute(select(LoanWorkflowRecord).where(
        LoanWorkflowRecord.workflow_id == workflow_id))).scalar_one_or_none()
    if row is None:
        return None
    return {"workflow_id": row.workflow_id, "status": row.status, "version": row.version,
            "updated_at": row.updated_at.isoformat(), "submitted_at": row.submitted_at.isoformat(),
            "completed_at": row.completed_at.isoformat() if row.completed_at else None}


async def poll(session: AsyncSession, workflow_id: str, *, cursor: int,
               sent: set[int]) -> tuple[list[AuditEvent], dict[str, Any] | None, int]:
    """One live-stream step: rows not yet sent on this connection, oldest first.

    Re-reads LOOKBACK_SEQ behind the cursor, so a row that committed after a
    higher seq was already delivered is still delivered. `sent` is the
    connection's memory; the client de-duplicates across reconnections.
    """
    rows = await events(session, workflow_id, after_seq=max(0, cursor - LOOKBACK_SEQ), limit=1000)
    fresh = [r for r in rows if r.seq not in sent]
    for r in fresh:
        sent.add(r.seq)
        cursor = max(cursor, r.seq)
    return fresh, await workflow_state(session, workflow_id), cursor
