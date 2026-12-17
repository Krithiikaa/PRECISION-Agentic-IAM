import { useEffect, useRef, useState } from "react";
import { currentBearer, http, type Json } from "../api/client";

/** Connection state, shown to the user as-is. */
export type Conn = "connecting" | "live" | "reconnecting" | "denied" | "error";

export type ExecEvent = {
  seq: number; id: string; timestamp: string; event_type: string; agent_did: string | null;
  request_id: string | null; resource: string | null; action: string | null;
  decision: string | null; reason: string | null; metadata: Json;
};

/**
 * One workflow's execution trail: persisted history first, then the live SSE
 * stream resumed from the last seq. Events are keyed by seq, so a replayed or
 * late-delivered event can never appear twice. Nothing is generated here:
 * every event and every status comes from the server.
 */
export function useExecutionStream(workflowId: string | null) {
  const [events, setEvents] = useState<ExecEvent[]>([]);
  const [workflow, setWorkflow] = useState<Json | null>(null);
  const [conn, setConn] = useState<Conn>("connecting");
  const [reconnects, setReconnects] = useState(0);
  const seen = useRef<Map<number, ExecEvent>>(new Map());

  useEffect(() => {
    seen.current = new Map();
    setEvents([]); setWorkflow(null); setConn("connecting"); setReconnects(0);
    if (!workflowId) return;
    const ctrl = new AbortController();
    let attempt = 0;
    let stopped = false;

    const add = (incoming: ExecEvent[]) => {
      let changed = false;
      for (const e of incoming) {
        if (!seen.current.has(e.seq)) { seen.current.set(e.seq, e); changed = true; }
      }
      if (changed) setEvents([...seen.current.values()].sort((a, b) => a.seq - b.seq));
    };
    const lastSeq = () => Math.max(0, ...seen.current.keys());

    const run = async () => {
      // 1. Persisted history: survives a refresh and an API restart.
      try {
        const history = await http<Json>(`/api/v1/loan-workflows/${workflowId}/events`);
        add(history.events as ExecEvent[]);
        setWorkflow(history.workflow);
      } catch (e) {
        const status = (e as { status?: number }).status;
        if (status === 401 || status === 403) { setConn("denied"); return; }
      }
      // 2. Live stream, resumed from the last seq; reconnect with back-off.
      while (!stopped) {
        try {
          const token = currentBearer();
          const res = await fetch(`/api/v1/loan-workflows/${workflowId}/events/stream?after_seq=${lastSeq()}`, {
            headers: token ? { authorization: `Bearer ${token}` } : {}, signal: ctrl.signal });
          if (res.status === 401 || res.status === 403) { setConn("denied"); return; }
          if (!res.ok || !res.body) throw new Error(`HTTP ${res.status}`);
          setConn("live"); attempt = 0;
          const reader = res.body.getReader();
          const decoder = new TextDecoder();
          let buffer = "";
          for (;;) {
            const { value, done } = await reader.read();
            if (done) break;
            buffer += decoder.decode(value, { stream: true });
            const frames = buffer.split("\n\n");
            buffer = frames.pop() ?? "";
            const batch: ExecEvent[] = [];
            for (const frame of frames) {
              let type = "message"; let data = "";
              for (const line of frame.split("\n")) {
                if (line.startsWith("event:")) type = line.slice(6).trim();
                else if (line.startsWith("data:")) data += line.slice(5).trim();
              }
              if (!data) continue;
              try {
                const parsed = JSON.parse(data);
                if (type === "audit") batch.push(parsed);
                else if (type === "workflow") setWorkflow(parsed);
              } catch { /* keep-alive or partial frame */ }
            }
            if (batch.length) add(batch);
          }
          throw new Error("stream closed");
        } catch {
          if (stopped || ctrl.signal.aborted) return;
          setConn("reconnecting");
          setReconnects((n) => n + 1);
          attempt += 1;
          await new Promise((r) => setTimeout(r, Math.min(10_000, 800 * 2 ** Math.min(attempt, 4))));
        }
      }
    };
    run();
    return () => { stopped = true; ctrl.abort(); };
  }, [workflowId]);

  return { events, workflow, conn, reconnects };
}

/* ------------------------------------------------------------- formatting */
export type Component =
  | "WORKFLOW" | "OFFICER" | "ANS" | "PIP" | "PDP/OPA" | "AEM" | "TOOL" | "HITL" | "SECURITY" | "SYSTEM";

export function componentOf(e: ExecEvent): Component {
  const t = e.event_type;
  if (t === "LOAN_WORKFLOW_SUBMITTED") return "OFFICER";
  if (t.startsWith("LOAN_WORKFLOW")) return "WORKFLOW";
  if (t.startsWith("ANS_")) return "ANS";
  if (t === "AUTHORIZATION_REQUESTED" || t === "PIP_CONTEXT_COLLECTED") return "PIP";
  if (t === "OPA_DECISION" || t.startsWith("PDP_") || t.startsWith("POLICY_") || t === "AUTHORIZATION_REEVALUATED") return "PDP/OPA";
  if (t.startsWith("AEM_")) return "AEM";
  if (t === "TOOL_EXECUTED" || t === "TOOL_FAILED") return "TOOL";
  if (t.startsWith("APPROVAL_")) return "HITL";
  if (t.startsWith("INCIDENT_") || t.startsWith("SESSION") || t === "SSS_UPDATED") return "SECURITY";
  return "SYSTEM";
}

const short = (did?: string | null) => did ? did.replace(/^did:poc:(agent|administrator|service):/, "") : "";

/** A one-line, factual description of an event, from its own fields only. */
export function describe(e: ExecEvent): string {
  const m = e.metadata ?? {};
  switch (e.event_type) {
    case "LOAN_WORKFLOW_SUBMITTED": return `application ${m.application_id ?? ""} submitted by ${m.submitted_by ?? "officer"} (₹${Number(m.amount_inr ?? 0).toLocaleString("en-IN")})`;
    case "LOAN_WORKFLOW_TRANSITION": return `${m.from ?? "∅"} → ${m.to}${e.reason ? ` · ${e.reason}` : ""}`;
    case "ANS_DISCOVERY_STARTED": return `discovering capability ${m.query?.capability ?? "?"}`;
    case "ANS_DISCOVERY_MATCH": return `candidate ${short(e.agent_did)} (rank ${m.rank}, score ${m.score})`;
    case "ANS_DISCOVERY_REJECTED": return `rejected ${short(e.agent_did)}: ${e.reason ?? ""}`;
    case "ANS_AGENT_SELECTED": return `selected ${short(e.agent_did)} at ${m.endpoint ?? "?"} (${m.ans_latency_ms ?? "?"} ms)`;
    case "ANS_DISCOVERY_NO_MATCH": return `no eligible agent: ${e.reason ?? ""}`;
    case "AEM_INTERCEPT": return `intercepted ${m.tool ?? "tool"} by ${short(e.agent_did)} for ${m.purpose ?? "?"}`;
    case "AUTHORIZATION_REQUESTED": return `authorization requested · ${e.action ?? ""} ${e.resource ?? ""}`;
    case "PIP_CONTEXT_COLLECTED": return `context collected · ${(m.verified_capabilities ?? []).join(", ") || "no attested capability"}`;
    case "OPA_DECISION": return `${e.decision} · ${m.policy_id ?? "?"} ${m.policy_version ?? ""} (${m.opa_latency_ms ?? "?"} ms)`;
    case "PDP_EVALUATION": return `${e.decision} · ${((m.stages ?? []) as Json[]).map((s) => `${s.name} ${s.duration_ms}ms`).join(" · ")}`;
    case "AEM_ALLOWED": return `enforcement grant issued for ${m.tool ?? "tool"}`;
    case "AEM_BLOCKED": return `blocked: ${e.decision ?? ""} ${e.reason ? `· ${e.reason}` : ""}`;
    case "TOOL_EXECUTED": return `${m.tool ?? "tool"} executed by ${short(e.agent_did)}`;
    case "APPROVAL_REQUESTED": return `human approval requested (${m.required_approvals ?? 1} approver(s))`;
    case "APPROVAL_APPROVED": return "human approval granted";
    case "APPROVAL_REJECTED": return "human approval rejected";
    case "APPROVAL_CONSUMED": return "approval spent on this decision";
    case "APPROVAL_CANCELLED": return `approval cancelled${m.cause ? ` (${m.cause})` : ""}`;
    default: return `${e.event_type.toLowerCase().replace(/_/g, " ")}${e.decision ? ` · ${e.decision}` : ""}${e.reason ? ` · ${e.reason}` : ""}`;
  }
}

export type Tone = "ok" | "warn" | "bad" | "info" | "muted";
export function toneOf(e: ExecEvent): Tone {
  const d = (e.decision ?? "").toUpperCase();
  if (["DENY", "REJECTED", "BLOCKED", "NO_MATCH", "FAILED", "REFUSED"].includes(d) || (e.event_type === "AEM_BLOCKED" && !d.includes("HUMAN"))) return "bad";
  if (d.includes("HUMAN") || d === "PENDING" || d === "AWAITING_APPROVAL" || d === "CANCELLED") return "warn";
  if (["ALLOW", "EXECUTED", "SELECTED", "APPROVED", "CONSUMED", "MATCH", "VERIFIED"].includes(d)) return "ok";
  return "muted";
}
