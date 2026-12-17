import { useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import { motion } from "motion/react";
import { http, workflows, type Json } from "../api/client";
import { componentOf, describe, toneOf, useExecutionStream, type Component, type ExecEvent } from "../lib/executionStream";
import { EASE_OUT } from "../lib/motion";
import { useResource } from "../lib/useResource";
import { Badge, Did } from "./ds";

/*
 * Live Agent Execution Command Center.
 *
 * READ-ONLY. Everything rendered here is derived from audit events the
 * backend wrote while it worked, delivered by /loan-workflows/{id}/events
 * (history) and /events/stream (live). A card's status is computed from the
 * events in it; a workflow's status is the server's. Nothing is simulated,
 * typed out on a timer, or advanced without a backend event.
 */

const STEPS: { key: string; label: string; capability: string }[] = [
  { key: "kyc", label: "KYC verification", capability: "kyc_verification" },
  { key: "risk_assessment", label: "Risk assessment", capability: "affordability_assessment" },
  { key: "credit_analysis", label: "Credit analysis", capability: "credit_analysis" },
  { key: "document_verification", label: "Document verification", capability: "document_verification" },
  { key: "fraud_detection", label: "Fraud screening", capability: "fraud_detection" },
  { key: "decision", label: "Loan decision", capability: "loan_decision" },
];
const TERMINAL = new Set(["APPROVED", "DECLINED", "FAILED"]);

type Status = "completed" | "running" | "awaiting" | "approved_waiting" | "denied" | "rejected"
  | "cancelled" | "failed" | "incomplete" | "pending" | "not_run";

const STATUS: Record<Status, { label: string; tone: "ok" | "warn" | "bad" | "info" | "neutral" }> = {
  completed: { label: "Completed", tone: "ok" }, running: { label: "Running", tone: "info" },
  awaiting: { label: "Awaiting human", tone: "warn" }, approved_waiting: { label: "Approved · resuming", tone: "warn" },
  denied: { label: "Denied", tone: "bad" }, rejected: { label: "Rejected by human", tone: "bad" },
  cancelled: { label: "Approval cancelled", tone: "bad" }, failed: { label: "Failed", tone: "bad" },
  incomplete: { label: "Incomplete", tone: "bad" }, pending: { label: "Pending", tone: "neutral" },
  not_run: { label: "Not run", tone: "neutral" },
};

type Card = {
  key: string; kind: "submission" | "coordinator" | "step" | "planned";
  title: string; subtitle?: string; agent?: string | null; events: ExecEvent[]; status: Status;
};

const has = (events: ExecEvent[], type: string, pred?: (e: ExecEvent) => boolean) =>
  events.some((e) => e.event_type === type && (!pred || pred(e)));

function stepStatus(events: ExecEvent[], terminal: boolean): Status {
  if (has(events, "TOOL_EXECUTED")) return "completed";
  if (has(events, "ANS_DISCOVERY_NO_MATCH")) return "failed";
  const escalated = has(events, "AEM_BLOCKED", (e) => (e.decision ?? "").includes("HUMAN"));
  if (has(events, "APPROVAL_REJECTED")) return "rejected";
  if (has(events, "APPROVAL_CANCELLED")) return "cancelled";
  if (escalated && has(events, "APPROVAL_APPROVED")) return terminal ? "incomplete" : "approved_waiting";
  if (escalated) return terminal ? "incomplete" : "awaiting";
  if (has(events, "AEM_BLOCKED") || has(events, "POLICY_DENY")) return "denied";
  return terminal ? "incomplete" : "running";
}

function buildCards(workflowId: string, events: ExecEvent[], status: string | undefined): Card[] {
  const terminal = TERMINAL.has(status ?? "");
  const groups = new Map<string, ExecEvent[]>();
  for (const e of events) {
    const corr = e.metadata?.correlation_id as string | undefined;
    let key: string;
    if (corr && corr.startsWith(`${workflowId}-`)) key = `step:${corr.slice(workflowId.length + 1)}`;
    else if (e.request_id === workflowId) key = "submission";
    else if (e.request_id?.startsWith(`${workflowId}-`)) key = `step:${e.request_id.slice(workflowId.length + 1)}`;
    else key = `req:${e.request_id ?? e.seq}`;
    (groups.get(key) ?? groups.set(key, []).get(key)!).push(e);
  }
  const cards: Card[] = [];
  for (const [key, evs] of groups) {
    if (key === "submission") {
      cards.push({ key, kind: "submission", title: "Application submitted", subtitle: "Loan officer · Keycloak-authenticated",
                   agent: null, events: evs, status: "completed" });
    } else if (key.startsWith("step:")) {
      const step = key.slice(5);
      const meta = STEPS.find((s) => s.key === step);
      const actor = evs.find((e) => e.event_type === "AEM_INTERCEPT")?.agent_did
        ?? evs.find((e) => e.event_type === "ANS_AGENT_SELECTED")?.agent_did ?? null;
      cards.push({ key, kind: "step", title: meta?.label ?? step, subtitle: meta?.capability, agent: actor,
                   events: evs, status: stepStatus(evs, terminal) });
    } else {
      const tool = evs.find((e) => e.event_type === "AEM_INTERCEPT")?.metadata?.tool as string | undefined;
      const transition = evs.find((e) => e.event_type === "LOAN_WORKFLOW_TRANSITION");
      const title = tool === "claim_next_loan_workflow" ? "Coordinator claims the workflow"
        : tool === "record_loan_workflow_outcome" ? "Coordinator records the outcome" : (tool ?? "Coordinator");
      cards.push({ key, kind: "coordinator", title,
                   subtitle: transition ? `${transition.metadata?.from ?? "∅"} → ${transition.metadata?.to}` : "loan_workflow_coordination",
                   agent: evs.find((e) => e.agent_did?.includes(":agent:"))?.agent_did ?? null,
                   events: evs, status: has(evs, "TOOL_EXECUTED") ? "completed"
                     : has(evs, "AEM_BLOCKED") ? "denied" : terminal ? "incomplete" : "running" });
    }
  }
  cards.sort((a, b) => a.events[0].seq - b.events[0].seq);
  // The plan's remaining steps: shown as PENDING (not started) while the
  // workflow runs, NOT RUN once it has ended. Never as executed.
  const seen = new Set(cards.filter((c) => c.kind === "step").map((c) => c.key.slice(5)));
  if (events.length) {
    for (const s of STEPS) {
      if (!seen.has(s.key)) {
        cards.push({ key: `planned:${s.key}`, kind: "planned", title: s.label, subtitle: s.capability,
                     events: [], status: terminal ? "not_run" : "pending" });
      }
    }
  }
  return cards;
}

const time = (iso: string) => {
  const d = new Date(iso);
  return `${d.toLocaleTimeString([], { hour12: false })}.${String(d.getMilliseconds()).padStart(3, "0")}`;
};
const sum = (xs: number[]) => xs.reduce((a, b) => a + b, 0);
const mean = (xs: number[]) => (xs.length ? sum(xs) / xs.length : null);
const pdpMs = (e: ExecEvent) => sum(((e.metadata?.stages ?? []) as Json[]).map((s) => Number(s.duration_ms) || 0));

function useElapsed(from?: string, to?: string | null) {
  const [now, setNow] = useState(Date.now());
  useEffect(() => {
    if (to) return;
    const t = setInterval(() => setNow(Date.now()), 1000);
    return () => clearInterval(t);
  }, [to]);
  if (!from) return null;
  const ms = (to ? new Date(to).getTime() : now) - new Date(from).getTime();
  const s = Math.max(0, Math.round(ms / 1000));
  return s < 60 ? `${s}s` : `${Math.floor(s / 60)}m ${s % 60}s`;
}

/* ------------------------------------------------------------------ view */
export function CommandCenter({ workflowId }: { workflowId: string }) {
  const { events, workflow, conn, reconnects } = useExecutionStream(workflowId);
  const [collapsed, setCollapsed] = useState(false);
  const [showHistory, setShowHistory] = useState(false);
  const [tall, setTall] = useState(false);
  const [follow, setFollow] = useState(true);
  const [filter, setFilter] = useState<{ component: string; tone: string; text: string }>({ component: "", tone: "", text: "" });
  const status: string | undefined = workflow?.status;
  const cards = useMemo(() => buildCards(workflowId, events, status), [workflowId, events, status]);
  const elapsed = useElapsed(workflow?.submitted_at, workflow?.completed_at);
  const ref = useRef<HTMLElement>(null);

  // Activation: bring the Command Center into view when a workflow is chosen.
  useEffect(() => { ref.current?.scrollIntoView({ behavior: "smooth", block: "start" }); }, [workflowId]);

  if (conn === "denied") {
    return (
      <section ref={ref} className="rounded-2xl border border-line bg-surface p-5 shadow-card" data-testid="command-center" data-conn="denied">
        <h2 className="text-[14px] font-bold">Agent execution · <span className="mono text-[12.5px]">{workflowId}</span></h2>
        <p className="mt-2 text-[13px] text-muted">The server refused this execution trail for your role. It is visible to the officer who
          submitted the application and to auditors; the decision is made by policy on the server.</p>
      </section>
    );
  }

  const done = cards.filter((c) => c.status === "completed").length;
  const progress = cards.length ? done / cards.length : 0;
  const filtered = events.filter((e) =>
    (!filter.component || componentOf(e) === filter.component)
    && (!filter.tone || toneOf(e) === filter.tone)
    && (!filter.text || `${e.event_type} ${describe(e)} ${e.agent_did ?? ""}`.toLowerCase().includes(filter.text.toLowerCase())));

  return (
    <motion.section ref={ref} data-testid="command-center" data-conn={conn} data-status={status ?? ""}
                    initial={{ opacity: 0, y: 14 }} animate={{ opacity: 1, y: 0 }} transition={{ duration: 0.45, ease: EASE_OUT }}
                    className="overflow-hidden rounded-[22px] border border-line bg-surface shadow-lift">
      {/* ---------------- header */}
      <div className="flex flex-wrap items-start justify-between gap-4 border-b border-line bg-gradient-to-b from-brand-50/70 to-surface px-4 py-4 sm:px-6">
        <div className="min-w-0">
          <div className="text-[10.5px] font-semibold uppercase tracking-[0.2em] text-muted">Live agent execution</div>
          <h2 className="mt-1 text-[22px] font-bold leading-tight tracking-[-0.03em] text-ink sm:text-[26px]">
            PRECISION <span className="serif-it font-normal text-brand">Agent Execution</span>
          </h2>
          <div className="mt-2 flex flex-wrap items-center gap-x-4 gap-y-1.5 text-[12px] text-muted">
            <span>Workflow <span className="mono text-ink">{workflowId}</span></span>
            <span>Correlation <span className="mono text-ink">{workflowId}-*</span></span>
            {workflow?.submitted_at && <span>Started {new Date(workflow.submitted_at).toLocaleTimeString()}</span>}
            {elapsed && <span>Elapsed <span className="font-semibold text-ink">{elapsed}</span></span>}
          </div>
        </div>
        <div className="flex flex-col items-start gap-2 sm:items-end">
          <div className="flex items-center gap-2">
            <span data-testid="cc-status">{status ? <Badge>{status}</Badge> : <Badge tone="neutral">LOADING</Badge>}</span>
            <LiveIndicator conn={conn} reconnects={reconnects} />
          </div>
          <div className="flex flex-wrap gap-1.5">
            <Ctl onClick={() => setCollapsed(!collapsed)} pressed={collapsed}>{collapsed ? "Expand" : "Collapse"}</Ctl>
            <Ctl onClick={() => setShowHistory(!showHistory)} pressed={showHistory}>History</Ctl>
            <Ctl onClick={() => setFollow(!follow)} pressed={!follow}>{follow ? "Pause scroll" : "Resume scroll"}</Ctl>
          </div>
        </div>
      </div>

      {!collapsed && (
        <div className="grid grid-cols-1 gap-5 p-4 sm:p-6 lg:grid-cols-[minmax(0,1fr)_320px]">
          {/* ---------------- timeline */}
          <div className="min-w-0">
            <div className="mb-3 flex items-center justify-between text-[11px] font-semibold uppercase tracking-[0.16em] text-muted">
              <span>Agent execution timeline</span>
              <span className="tabular-nums normal-case tracking-normal">{done}/{cards.length} complete</span>
            </div>
            {!events.length ? (
              <div className="space-y-2" aria-busy={conn === "connecting"}>
                <p className="text-[13px] text-muted">{conn === "connecting" ? "Loading the execution trail…" : "Waiting for the coordinator agent to claim this workflow…"}</p>
                <div className="skeleton h-16" /><div className="skeleton h-16" style={{ width: "92%" }} />
              </div>
            ) : (
              <ol className="relative" data-testid="cc-timeline">
                <div className="absolute bottom-3 left-[15px] top-3 w-[2px] rounded bg-line" aria-hidden />
                <motion.div className="absolute left-[15px] top-3 w-[2px] origin-top rounded bg-brand" aria-hidden
                            style={{ bottom: 12 }} initial={{ scaleY: 0 }} animate={{ scaleY: progress }}
                            transition={{ duration: 0.6, ease: EASE_OUT }} />
                {cards.map((c, i) => <TimelineCard key={c.key} card={c} index={i} />)}
              </ol>
            )}
          </div>

          {/* ---------------- intelligence panel */}
          <div className="min-w-0 space-y-4">
            <Metrics events={events} cards={cards} />
            <Telemetry />
            {showHistory && <History workflowId={workflowId} version={workflow?.version} />}
          </div>

          {/* ---------------- terminal */}
          <div className="min-w-0 lg:col-span-2">
            <div className="mb-2 flex flex-wrap items-center gap-2">
              <select aria-label="Filter by component" value={filter.component} onChange={(e) => setFilter({ ...filter, component: e.target.value })}
                      className="rounded-full border border-line-2 bg-surface px-3 py-1 text-[12px]">
                <option value="">All components</option>
                {(["OFFICER", "WORKFLOW", "ANS", "PIP", "PDP/OPA", "AEM", "TOOL", "HITL", "SECURITY", "SYSTEM"] as Component[]).map((c) => <option key={c} value={c}>{c}</option>)}
              </select>
              <select aria-label="Filter by outcome" value={filter.tone} onChange={(e) => setFilter({ ...filter, tone: e.target.value })}
                      className="rounded-full border border-line-2 bg-surface px-3 py-1 text-[12px]">
                <option value="">All outcomes</option><option value="ok">Allowed / succeeded</option>
                <option value="warn">Waiting / escalated</option><option value="bad">Denied / failed</option><option value="muted">Informational</option>
              </select>
              <input aria-label="Filter text" placeholder="Filter events…" value={filter.text} onChange={(e) => setFilter({ ...filter, text: e.target.value })}
                     className="min-w-0 flex-1 rounded-full border border-line-2 bg-surface px-3 py-1 text-[12px] sm:max-w-56" />
              <span className="text-[11.5px] text-muted">{filtered.length} of {events.length} events</span>
            </div>
            <Terminal workflowId={workflowId} events={filtered} follow={follow} tall={tall} onTall={() => setTall(!tall)} />
          </div>
        </div>
      )}
    </motion.section>
  );
}

function Ctl({ children, onClick, pressed }: { children: React.ReactNode; onClick: () => void; pressed?: boolean }) {
  return (
    <motion.button type="button" onClick={onClick} aria-pressed={pressed} whileTap={{ scale: 0.96 }}
                   className={`rounded-full border px-3 py-1 text-[12px] font-semibold transition-colors ${pressed ? "border-ink bg-ink text-cream" : "border-line-2 bg-surface text-ink-2 hover:border-ink"}`}>
      {children}
    </motion.button>
  );
}

function LiveIndicator({ conn, reconnects }: { conn: string; reconnects: number }) {
  const map: Record<string, [string, string]> = {
    live: ["LIVE", "bg-ok"], connecting: ["CONNECTING", "bg-faint"],
    reconnecting: ["RECONNECTING", "bg-warn"], error: ["OFFLINE", "bg-bad"], denied: ["DENIED", "bg-bad"],
  };
  const [label, dot] = map[conn] ?? map.error;
  return (
    <span data-testid="cc-live" className="inline-flex items-center gap-1.5 rounded-full border border-line bg-surface px-2.5 py-[2px] text-[11px] font-semibold text-ink-2"
          title={reconnects ? `${reconnects} reconnection(s)` : undefined}>
      <span className={`h-2 w-2 rounded-full ${dot} ${conn === "live" ? "animate-pulse-dot" : ""}`} />{label}
    </span>
  );
}

const KIND_ICON: Record<Card["kind"], string> = {
  submission: "M12 12a4 4 0 100-8 4 4 0 000 8zm-7 9a7 7 0 0114 0",
  coordinator: "M4 6h10M4 12h16M4 18h7M17 4l3 2-3 2",
  step: "M12 3l8 4v5c0 5-3.5 8-8 9-4.5-1-8-4-8-9V7z",
  planned: "M12 7v5l3 2M12 3a9 9 0 100 18 9 9 0 000-18z",
};

function TimelineCard({ card, index }: { card: Card; index: number }) {
  const [open, setOpen] = useState(false);
  const s = STATUS[card.status];
  const running = card.status === "running";
  const waiting = card.status === "awaiting" || card.status === "approved_waiting";
  const e = card.events;
  const ans = e.find((x) => x.event_type === "ANS_AGENT_SELECTED");
  const pdp = e.filter((x) => x.event_type === "PDP_EVALUATION").at(-1);
  const opa = e.filter((x) => x.event_type === "OPA_DECISION").at(-1);
  const blocked = e.filter((x) => x.event_type === "AEM_BLOCKED").at(-1);
  const tool = e.find((x) => x.event_type === "TOOL_EXECUTED");
  const first = e[0]; const last = e.at(-1);
  const dotColor = { ok: "bg-ok", warn: "bg-warn", bad: "bg-bad", info: "bg-brand", neutral: "bg-line-2" }[s.tone];

  return (
    <motion.li layout initial={{ opacity: 0, x: -10 }} animate={{ opacity: 1, x: 0 }}
               transition={{ duration: 0.4, ease: EASE_OUT, delay: Math.min(index, 8) * 0.03 }}
               className="relative mb-3 pl-11 last:mb-0" data-testid="cc-card" data-key={card.key} data-status={card.status}>
      <span className={`absolute left-[7px] top-4 flex h-[18px] w-[18px] items-center justify-center rounded-full ring-4 ring-surface ${dotColor}`}>
        {running && <span className="absolute inset-0 animate-ping rounded-full bg-brand/40" />}
        {card.status === "completed" && <svg viewBox="0 0 24 24" className="h-3 w-3 text-white" fill="none" stroke="currentColor" strokeWidth={3}><path d="M5 12l4 4 10-10" /></svg>}
      </span>
      <div className={`rounded-2xl border bg-surface px-4 py-3 transition-shadow ${
        running ? "border-brand shadow-[0_0_0_4px_rgb(3_79_70/0.10),0_10px_30px_-14px_rgb(3_79_70/0.5)]"
        : waiting ? "border-warn/50 shadow-[0_0_0_4px_rgb(138_83_0/0.07)]"
        : card.kind === "planned" ? "border-dashed border-line-2 bg-sunken/40" : "border-line shadow-card"}`}>
        <div className="flex flex-wrap items-center gap-2">
          <svg viewBox="0 0 24 24" className="h-4 w-4 shrink-0 text-brand" fill="none" stroke="currentColor" strokeWidth={1.7} strokeLinecap="round" strokeLinejoin="round" aria-hidden><path d={KIND_ICON[card.kind]} /></svg>
          <span className={`font-semibold ${card.kind === "planned" ? "text-muted" : "text-ink"}`}>{card.title}</span>
          <Badge tone={s.tone}>{s.label}</Badge>
          {first && <span className="ml-auto mono text-[11px] text-faint">{time(first.timestamp)}</span>}
        </div>
        <div className="mt-1 flex flex-wrap items-center gap-x-3 gap-y-0.5 text-[12px] text-muted">
          {card.subtitle && <span className="mono text-[11.5px]">{card.subtitle}</span>}
          {card.agent && <Did value={card.agent} />}
          {first && last && last.seq !== first.seq && <span>last event {time(last.timestamp)}</span>}
        </div>
        {card.kind !== "planned" && (
          <ul className="mt-2 grid gap-1 text-[12px] sm:grid-cols-2">
            {ans && <Fact label="ANS" value={`selected ${ans.agent_did?.split(":").pop()} · ${ans.metadata?.ans_latency_ms ?? "?"} ms`} tone="ok" />}
            {pdp && <Fact label="PDP" value={`${pdp.decision} · ${pdpMs(pdp).toFixed(0)} ms (PIP ${((pdp.metadata?.stages ?? []) as Json[]).find((x) => x.name === "pip")?.duration_ms ?? "?"} ms)`} tone={toneOf(pdp)} />}
            {opa && <Fact label="OPA" value={`${opa.metadata?.policy_id ?? "?"} ${opa.metadata?.policy_version ?? ""} · ${opa.metadata?.opa_latency_ms ?? "?"} ms`} tone={toneOf(opa)} />}
            {tool ? <Fact label="AEM" value={`executed ${tool.metadata?.tool ?? ""}`} tone="ok" />
                  : blocked ? <Fact label="AEM" value={`blocked · ${blocked.decision}${blocked.reason ? ` · ${blocked.reason}` : ""}`} tone={toneOf(blocked)} /> : null}
            {has(e, "APPROVAL_REQUESTED") && <Fact label="HITL" value={has(e, "APPROVAL_APPROVED") ? "human approved" : has(e, "APPROVAL_REJECTED") ? "human rejected" : has(e, "APPROVAL_CANCELLED") ? "cancelled by containment" : "waiting for a human"} tone={has(e, "APPROVAL_APPROVED") ? "ok" : has(e, "APPROVAL_REQUESTED") && !has(e, "APPROVAL_REJECTED") ? "warn" : "bad"} />}
          </ul>
        )}
        {card.events.length > 0 && (
          <>
            <button type="button" onClick={() => setOpen(!open)} aria-expanded={open}
                    className="mt-2 text-[11.5px] font-semibold text-brand hover:underline">
              {open ? "Hide" : "Show"} {card.events.length} event(s)
            </button>
            <div className="disclosure-body" data-open={open}>
              <div>
                <ul className="mt-2 space-y-0.5 rounded-xl bg-sunken/70 p-2.5 font-mono text-[11px] leading-relaxed text-ink-2">
                  {card.events.map((x) => (
                    <li key={x.seq} className="break-words"><span className="text-faint">#{x.seq}</span> {x.event_type} · {describe(x)}</li>
                  ))}
                </ul>
              </div>
            </div>
          </>
        )}
      </div>
    </motion.li>
  );
}

function Fact({ label, value, tone }: { label: string; value: string; tone: string }) {
  const color = { ok: "text-ok", warn: "text-warn", bad: "text-bad", info: "text-info", muted: "text-muted" }[tone] ?? "text-muted";
  return (
    <li className="flex min-w-0 items-baseline gap-2">
      <span className="w-9 shrink-0 text-[10px] font-bold uppercase tracking-[0.12em] text-faint">{label}</span>
      <span className={`min-w-0 truncate ${color}`} title={value}>{value}</span>
    </li>
  );
}

function Panel({ title, children, note }: { title: string; children: React.ReactNode; note?: string }) {
  return (
    <div className="rounded-2xl border border-line bg-surface p-4 shadow-card">
      <div className="mb-2.5 flex items-baseline justify-between gap-2">
        <h3 className="text-[12.5px] font-bold text-ink">{title}</h3>
        {note && <span className="text-[10.5px] text-faint">{note}</span>}
      </div>
      {children}
    </div>
  );
}

function Metric({ label, value, sub }: { label: string; value: React.ReactNode; sub?: string }) {
  return (
    <div className="min-w-0">
      <div className="text-[10px] font-semibold uppercase tracking-[0.14em] text-muted">{label}</div>
      <div className="display mt-0.5 text-[22px] leading-tight text-ink">{value}</div>
      {sub && <div className="text-[11px] text-muted">{sub}</div>}
    </div>
  );
}

function Metrics({ events, cards }: { events: ExecEvent[]; cards: Card[] }) {
  const agents = new Set(events.filter((e) => e.event_type === "AEM_INTERCEPT" && e.agent_did).map((e) => e.agent_did));
  const count = (...st: Status[]) => cards.filter((c) => st.includes(c.status)).length;
  const pdp = mean(events.filter((e) => e.event_type === "PDP_EVALUATION").map(pdpMs));
  const opa = mean(events.filter((e) => e.event_type === "OPA_DECISION").map((e) => Number(e.metadata?.opa_latency_ms)).filter(Number.isFinite));
  const ans = mean(events.filter((e) => e.event_type === "ANS_AGENT_SELECTED").map((e) => Number(e.metadata?.ans_latency_ms)).filter(Number.isFinite));
  const fmt = (v: number | null) => (v == null ? "—" : `${v.toFixed(0)} ms`);
  return (
    <>
      <Panel title="Agent metrics" note="from this workflow's events">
        <div className="grid grid-cols-2 gap-3" data-testid="cc-metrics">
          <Metric label="Agents involved" value={agents.size} />
          <Metric label="Completed" value={count("completed")} />
          <Metric label="Waiting" value={count("awaiting", "approved_waiting", "running", "pending")} />
          <Metric label="Denied / failed" value={count("denied", "rejected", "cancelled", "failed", "incomplete")} />
        </div>
      </Panel>
      <Panel title="Authorization performance" note="measured per decision">
        <div className="grid grid-cols-3 gap-3">
          <Metric label="PDP" value={fmt(pdp)} sub="mean" />
          <Metric label="OPA" value={fmt(opa)} sub="mean" />
          <Metric label="ANS" value={fmt(ans)} sub="mean" />
        </div>
      </Panel>
    </>
  );
}

function Telemetry() {
  const r = useResource(() => http<Json>("/api/v1/console/telemetry"), [], 6_000);
  const t = r.data;
  return (
    <Panel title="Host telemetry" note={t ? `measured ${new Date(t.measured_at).toLocaleTimeString()}` : undefined}>
      {r.denied ? <p className="text-[12px] text-muted">Unavailable for your role (requires audit read).</p>
        : !t ? <div className="skeleton h-10" /> : (
          <div className="grid grid-cols-2 gap-3" data-testid="cc-telemetry">
            <Metric label="CPU" value={t.cpu_percent == null ? "Unavailable" : `${t.cpu_percent}%`} sub={t.load_average_1m != null ? `load ${t.load_average_1m} · ${t.cpu_count} cores` : undefined} />
            <Metric label="Memory" value={t.memory ? `${t.memory.used_percent}%` : "Unavailable"} sub={t.memory ? `${(t.memory.available_mb / 1024).toFixed(1)} GiB free` : undefined} />
            <Metric label="IAM API RSS" value={t.iam_api_rss_mb == null ? "Unavailable" : `${t.iam_api_rss_mb} MB`} />
            <Metric label="Tokens" value="Unavailable" sub="no LLM calls in this workflow" />
          </div>
        )}
    </Panel>
  );
}

function History({ workflowId, version }: { workflowId: string; version?: number }) {
  const r = useResource(() => workflows.transitions(workflowId), [workflowId, version]);
  return (
    <Panel title="Persisted transitions" note="loan_workflow_transitions">
      {!r.data ? <div className="skeleton h-10" /> : (
        <ol className="space-y-1.5 text-[12px]" data-testid="cc-history">
          {r.data.map((t, i) => (
            <li key={i} className="flex flex-wrap items-center gap-1.5 animate-step-in">
              {t.from ? <Badge>{t.from}</Badge> : <span className="text-muted">created</span>}<span className="text-faint">→</span><Badge>{t.to}</Badge>
              <span className="ml-auto mono text-[10.5px] text-faint">{new Date(t.at).toLocaleTimeString()}</span>
            </li>
          ))}
        </ol>
      )}
    </Panel>
  );
}

/* --------------------------------------------------------------- terminal */
const TONE_TEXT: Record<string, string> = { ok: "text-[#7ee2b8]", warn: "text-[#f4cf45]", bad: "text-[#ff8f8a]", muted: "text-[#9aa39e]", info: "text-[#9fd1ff]" };

function Terminal({ workflowId, events, follow, tall, onTall }: {
  workflowId: string; events: ExecEvent[]; follow: boolean; tall: boolean; onTall: () => void;
}) {
  const box = useRef<HTMLDivElement>(null);
  // `pinned` follows the READER: it changes only on a scroll the reader made.
  // A scroll the console makes itself is flagged and ignored, otherwise a
  // burst of rows arriving between the scroll and its event would read as
  // "the reader scrolled away" and silently stop following.
  const pinned = useRef(true);
  const programmatic = useRef(false);
  const [unseen, setUnseen] = useState(0);
  const lastCount = useRef(0);

  useLayoutEffect(() => {
    const el = box.current;
    if (!el) return;
    const added = events.length - lastCount.current;
    lastCount.current = events.length;
    if (follow && pinned.current) {
      programmatic.current = true;
      el.scrollTop = el.scrollHeight;
      setUnseen(0);
    } else if (added > 0) setUnseen((n) => n + added);
  }, [events.length, follow]);

  const onScroll = (el: HTMLDivElement) => {
    if (programmatic.current) { programmatic.current = false; return; }
    pinned.current = el.scrollTop + el.clientHeight >= el.scrollHeight - 24;
    if (pinned.current) setUnseen(0);
  };
  const jump = () => {
    const el = box.current;
    if (!el) return;
    pinned.current = true; programmatic.current = true;
    el.scrollTop = el.scrollHeight; setUnseen(0);
  };

  return (
    <div className="overflow-hidden rounded-2xl border border-[#2a302d] bg-[#121614] shadow-[0_24px_60px_-28px_rgb(0_0_0/0.6)]" data-testid="cc-terminal">
      <div className="flex items-center gap-2 border-b border-white/5 bg-[#1b201d] px-4 py-2.5">
        <span className="h-3 w-3 rounded-full bg-[#ff5f57]" /><span className="h-3 w-3 rounded-full bg-[#febc2e]" /><span className="h-3 w-3 rounded-full bg-[#28c840]" />
        <span className="flex-1 text-center text-[12px] font-semibold text-[#c9d1cc]">PRECISION — Agent Execution Console</span>
        <button type="button" onClick={onTall} className="rounded-md px-2 py-0.5 text-[11px] text-[#9aa39e] hover:bg-white/5 hover:text-white" aria-pressed={tall}>
          {tall ? "Shrink" : "Expand"}
        </button>
      </div>
      <div className="relative">
        <div ref={box} onScroll={(e) => onScroll(e.currentTarget)} data-testid="cc-terminal-log"
             className={`overflow-auto px-4 py-3 font-mono text-[12px] leading-[1.65] text-[#d7ddd9] transition-[height] duration-300 ${tall ? "h-[560px]" : "h-[300px]"}`}
             role="log" aria-live="polite" aria-label="Execution events">
          <div className="text-[#7ee2b8]">$ <span className="text-[#d7ddd9]">precision watch {workflowId}</span>
            <span className="text-[#6f7873]">  # audit trail, live via /loan-workflows/{workflowId}/events/stream</span></div>
          {!events.length && <div className="mt-1 text-[#6f7873]">waiting for events…</div>}
          {events.map((e) => {
            const tone = toneOf(e);
            return (
              <div key={e.seq} data-seq={e.seq} className="flex min-w-max gap-3 whitespace-pre animate-step-in">
                <span className="text-[#6f7873]">[{time(e.timestamp)}]</span>
                <span className="w-[76px] shrink-0 font-semibold text-[#9fd1b3]">{componentOf(e).padEnd(9)}</span>
                <span className={tone === "muted" ? "text-[#d7ddd9]" : TONE_TEXT[tone]}>{describe(e)}</span>
                <span className="text-[#4f5753]">#{e.seq}</span>
              </div>
            );
          })}
        </div>
        {unseen > 0 && (
          <button type="button" onClick={jump}
                  className="absolute bottom-3 right-4 rounded-full bg-[#7ee2b8] px-3 py-1 text-[11px] font-bold text-[#0b1513] shadow-lg">
            ↓ {unseen} new
          </button>
        )}
      </div>
    </div>
  );
}
