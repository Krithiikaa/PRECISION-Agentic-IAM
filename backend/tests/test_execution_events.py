"""Phase 12 Command Center: a workflow's execution trail.

The trail is READ from the audit table; nothing here generates an event. The
properties: the right rows (and only those) belong to a workflow, in seq
order, redacted; a late-committing row reaches a live stream; history
survives a restart; and only the right people can read it -- decided by the
control-plane policy, with the officer of record read from the database.
"""
from __future__ import annotations

import pytest
from sqlalchemy.ext.asyncio import async_sessionmaker

from app.audit.service import AuditService
from app.banking import store
from app.monitoring.events import Event, EventType
from app.workflows import execution

pytestmark = pytest.mark.integration

DOCS = [{"type": t, "content": f"{t} scan"} for t in ("IDENTITY_PROOF", "INCOME_PROOF", "ADDRESS_PROOF")]


async def _submit(session, officer="loan.officer"):
    _, wf, _ = await store.submit(
        session, customer_id="customer-007", applicant_name="Exec Test", amount_inr=400_000,
        term_months=36, product="SECURED_PERSONAL_LOAN", declared_monthly_income_inr=150_000,
        submitted_by=officer, documents=DOCS)
    return wf["workflow_id"]


async def _record(session, request_id=None, event_type=EventType.TOOL_EXECUTED, **meta):
    await AuditService(session).record(Event(event_type, request_id=request_id,
                                             agent_did="did:poc:agent:kyc-001",
                                             decision="ALLOW", metadata=meta))
    await session.flush()


def types(rows):
    return [(r.event_type, r.request_id) for r in rows]


class TestMembership:
    async def test_only_this_workflows_events_and_in_seq_order(self, session):
        a, b = await _submit(session), await _submit(session)
        await _record(session, f"{a}-kyc")
        await _record(session, f"{b}-kyc")
        await _record(session, f"{a}-decision", EventType.APPROVAL_REQUESTED)
        claim = await store.claim_next(session, queue="loan-intake", request_id="authz-claim-a",
                                       coordinator="did:poc:agent:coordinator-001")
        assert claim["workflow"]["workflow_id"] == a
        await _record(session, "authz-claim-a", EventType.AEM_ALLOWED)
        await _record(session, "authz-unrelated", EventType.AEM_ALLOWED)
        await _record(session, "ans-123", EventType.ANS_AGENT_SELECTED, correlation_id=f"{a}-kyc")
        await _record(session, "ans-456", EventType.ANS_AGENT_SELECTED, correlation_id=f"{b}-kyc")

        rows = await execution.events(session, a)
        ids = {r.request_id for r in rows}
        assert {a, f"{a}-kyc", f"{a}-decision", "authz-claim-a", "ans-123"} <= ids
        assert not ids & {f"{b}-kyc", "authz-unrelated", "ans-456", b}
        assert [r.seq for r in rows] == sorted(r.seq for r in rows)

    async def test_a_workflow_id_that_prefixes_another_does_not_capture_it(self, session):
        a = await _submit(session)
        await _record(session, f"{a}x-kyc")          # a DIFFERENT id that starts with a's
        await _record(session, f"{a}-kyc")
        rows = await execution.events(session, a)
        assert f"{a}x-kyc" not in {r.request_id for r in rows}

    async def test_a_like_wildcard_in_an_id_is_escaped(self):
        assert execution._like_prefix("wf_a%b") == "wf\\_a\\%b-%"

    async def test_unknown_workflow_has_no_events(self, session):
        assert await execution.events(session, "wf-does-not-exist") == []


class TestRedaction:
    def test_secrets_proofs_and_raw_content_are_removed(self):
        out = execution.redact({
            "access_token": "eyJ...", "nested": {"private_key": "abc", "client_assertion": "x"},
            "proof": {"jws": "..."}, "content": "raw document", "signing_key": "did:x#key-1",
            "tool": "get_kyc_record", "list": [{"password": "p"}], "long": "y" * 2000})
        assert out["access_token"] == out["proof"] == out["content"] == execution.REDACTED
        assert out["nested"]["private_key"] == out["nested"]["client_assertion"] == execution.REDACTED
        assert out["list"][0]["password"] == execution.REDACTED
        assert out["signing_key"] == "did:x#key-1" and out["tool"] == "get_kyc_record"
        assert len(out["long"]) <= execution.MAX_STRING + 1

    async def test_the_serialised_event_is_redacted(self, session):
        a = await _submit(session)
        await _record(session, f"{a}-kyc", bearer="secret-value", tool="get_kyc_record")
        event = next(execution.serialise(r) for r in await execution.events(session, a)
                     if r.request_id == f"{a}-kyc")
        assert event["metadata"]["bearer"] == execution.REDACTED
        assert "secret-value" not in str(event)


class TestLiveStreamSemantics:
    async def test_a_late_committing_row_is_still_delivered_and_nothing_twice(self, engine, session):
        maker = async_sessionmaker(bind=engine, expire_on_commit=False)
        async with maker() as s:
            wf = await _submit(s)
            await s.commit()
        slow = maker()
        await _record(slow, f"{wf}-kyc", EventType.AEM_INTERCEPT)   # LOWER seq, uncommitted
        async with maker() as s:
            await _record(s, f"{wf}-risk_assessment")
            await s.commit()
        sent: set[int] = set()
        async with maker() as s:
            first, state, cursor = await execution.poll(s, wf, cursor=0, sent=sent)
        assert state["status"] == "SUBMITTED"
        assert f"{wf}-kyc" not in {r.request_id for r in first}
        await slow.commit()
        await slow.close()
        async with maker() as s:
            second, _, cursor = await execution.poll(s, wf, cursor=cursor, sent=sent)
        assert [r.request_id for r in second] == [f"{wf}-kyc"]       # late, not lost
        async with maker() as s:
            third, _, _ = await execution.poll(s, wf, cursor=cursor, sent=sent)
        assert third == []                                           # never twice

    async def test_history_survives_a_restart(self, engine, session):
        maker = async_sessionmaker(bind=engine, expire_on_commit=False)
        async with maker() as s:
            wf = await _submit(s)
            await _record(s, f"{wf}-kyc")
            await s.commit()
        store.forget_cached_facts()                                  # process memory gone
        async with maker() as s:
            rows = await execution.events(s, wf)
        assert {f"{wf}-kyc", wf} <= {r.request_id for r in rows}

    async def test_after_seq_resumes_without_repeating(self, session):
        wf = await _submit(session)
        await _record(session, f"{wf}-kyc")
        all_rows = await execution.events(session, wf)
        later = await execution.events(session, wf, after_seq=all_rows[0].seq)
        assert [r.seq for r in later] == [r.seq for r in all_rows[1:]]


class TestAccessIsDecidedByPolicy:
    async def test_the_officer_of_record_may_watch(self, session, client, loan_officer_token):
        wf = await _submit(session, officer="loan.officer")
        response = await client.get(f"/api/v1/loan-workflows/{wf}/events",
                                    headers={"Authorization": f"Bearer {loan_officer_token}"})
        assert response.status_code == 200, response.text
        assert response.json()["workflow"]["workflow_id"] == wf

    async def test_another_loan_officer_may_not(self, session, client, second_loan_officer_token):
        wf = await _submit(session, officer="loan.officer")
        response = await client.get(f"/api/v1/loan-workflows/{wf}/events",
                                    headers={"Authorization": f"Bearer {second_loan_officer_token}"})
        assert response.status_code == 403
        assert "NOT_THE_OFFICER_OF_RECORD" in response.text

    async def test_the_auditor_may_watch_any(self, session, client, auditor_token):
        wf = await _submit(session, officer="loan.officer")
        response = await client.get(f"/api/v1/loan-workflows/{wf}/events",
                                    headers={"Authorization": f"Bearer {auditor_token}"})
        assert response.status_code == 200

    async def test_the_identity_administrator_does_not_read_loans(self, session, client,
                                                                   iam_admin_token):
        wf = await _submit(session, officer="loan.officer")
        response = await client.get(f"/api/v1/loan-workflows/{wf}/events",
                                    headers={"Authorization": f"Bearer {iam_admin_token}"})
        assert response.status_code == 403

    async def test_anonymous_and_agents_are_refused(self, session, client, agent_post, risk_agent,
                                                    sign_control_plane, control_plane, opa_ready):
        from app.controlplane.client import canonical_body
        wf = await _submit(session)
        assert (await client.get(f"/api/v1/loan-workflows/{wf}/events")).status_code == 401
        path = f"/api/v1/loan-workflows/{wf}/events"
        headers = sign_control_plane(risk_agent.did, method="GET", path=path, body=canonical_body(None))
        assert (await client.get(path, headers=headers)).status_code == 403

    async def test_an_unknown_workflow_fails_closed_for_an_officer(self, client, loan_officer_token,
                                                                    auditor_token):
        path = "/api/v1/loan-workflows/wf-nonexistent/events"
        officer = await client.get(path, headers={"Authorization": f"Bearer {loan_officer_token}"})
        assert officer.status_code == 403                    # no officer of record: deny
        auditor = await client.get(path, headers={"Authorization": f"Bearer {auditor_token}"})
        assert auditor.status_code == 404

    async def test_the_stream_is_guarded_too(self, session, client, second_loan_officer_token):
        wf = await _submit(session, officer="loan.officer")
        assert (await client.get(f"/api/v1/loan-workflows/{wf}/events/stream")).status_code == 401
        response = await client.get(f"/api/v1/loan-workflows/{wf}/events/stream",
                                    headers={"Authorization": f"Bearer {second_loan_officer_token}"})
        assert response.status_code == 403


class TestANSCorrelation:
    async def test_discovery_records_the_correlation_label(self, discovery, registered_risk_agent):
        from app.ans.discovery import DiscoveryQuery
        outcome = await discovery.discover(DiscoveryQuery(
            capability="credit_analysis", requester_did="did:poc:agent:coordinator-001",
            correlation_id="wf-abc123-credit_analysis"))
        assert outcome.query.correlation_id == "wf-abc123-credit_analysis"
        assert outcome.query.to_dict()["correlation_id"] == "wf-abc123-credit_analysis"

    def test_the_label_is_validated(self):
        from pydantic import ValidationError

        from app.ans.service import DiscoverRequest
        with pytest.raises(ValidationError):
            DiscoverRequest(capability="x", correlation_id="wf-1' OR 1=1 --")


class TestTelemetryIsMeasuredOrAbsent:
    async def test_telemetry_reports_real_figures_and_no_invented_tokens(self, cp_get):
        response = await cp_get("/api/v1/console/telemetry")
        assert response.status_code == 200, response.text
        body = response.json()
        assert body["token_usage"] is None and "no LLM" in body["token_usage_note"]
        if body["memory"] is not None:
            assert 0 < body["memory"]["available_mb"] <= body["memory"]["total_mb"]
        assert body["cpu_percent"] is None or 0 <= body["cpu_percent"] <= 100


async def test_every_discovery_event_carries_the_label_top_level(session, discovery,
                                                                 registered_risk_agent):
    """REGRESSION: ANS_DISCOVERY_STARTED nested it under `query` and was missed."""
    from sqlalchemy import select

    from app.ans.discovery import DiscoveryQuery
    from app.db.models.audit import AuditEvent
    await discovery.discover(DiscoveryQuery(capability="credit_analysis",
                                            correlation_id="wf-lbl-credit_analysis"))
    rows = (await session.execute(select(AuditEvent).where(
        AuditEvent.event_type.in_(["ANS_DISCOVERY_STARTED", "ANS_DISCOVERY_MATCH",
                                   "ANS_DISCOVERY_REJECTED", "ANS_AGENT_SELECTED",
                                   "ANS_DISCOVERY_NO_MATCH"])))).scalars().all()
    assert rows and all(r.event_metadata.get("correlation_id") == "wf-lbl-credit_analysis"
                        for r in rows)
