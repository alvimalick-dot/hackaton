"use client";
import {
  AlertTriangle, Bot, Brain, CheckCircle2, FileSearch, Info, ListChecks, Printer, RefreshCw,
  ShieldCheck, Wrench, XCircle,
} from "lucide-react";
import { useParams } from "next/navigation";
import { useEffect, useRef, useState } from "react";
import AttackGraph from "@/components/AttackGraph";
import {
  Card, ConfidenceMeter, SEV_COLOR, SeverityBadge, StatusBadge, VerdictBadge,
} from "@/components/badges";
import { EventIdLink } from "@/components/EventDrawer";
import ResponsePanel from "@/components/ResponsePanel";
import { api, ApiError } from "@/lib/api";
import type { InvestigationStep, Report, StepKind, WsMessage } from "@/lib/contracts";
import { basename, clock, label, relTime } from "@/lib/format";
import { useLive } from "@/lib/useLive";

const TABS = ["Investigation", "Timeline", "Attack graph", "Evidence", "Report"] as const;
type Tab = (typeof TABS)[number];

const STEP_STYLE: Record<StepKind, { icon: typeof Bot; color: string }> = {
  plan: { icon: ListChecks, color: "text-sky-300" },
  tool_call: { icon: Wrench, color: "text-violet-300" },
  tool_result: { icon: FileSearch, color: "text-slate-300" },
  hypothesis: { icon: Brain, color: "text-amber-300" },
  validation: { icon: ShieldCheck, color: "text-emerald-300" },
  verification: { icon: CheckCircle2, color: "text-emerald-300" },
  report: { icon: Bot, color: "text-cyan-300" },
  info: { icon: Info, color: "text-slate-400" },
  error: { icon: XCircle, color: "text-red-400" },
};

const forIncident = (id: string) => (m: WsMessage) =>
  (m.data as { incident_id?: string }).incident_id === id;

async function reportOrNull(id: string): Promise<Report | null> {
  try {
    return await api.report(id);
  } catch (e) {
    if (e instanceof ApiError && e.status === 404) return null;
    throw e;
  }
}

function Steps({ steps, running }: { steps: InvestigationStep[]; running: boolean }) {
  const end = useRef<HTMLDivElement>(null);
  useEffect(() => {
    end.current?.scrollIntoView({ behavior: "smooth", block: "nearest" });
  }, [steps.length]);
  if (!steps.length)
    return <p className="text-slate-400">{running ? "Starting investigation…" : "No investigation steps yet."}</p>;
  return (
    <ol className="relative flex flex-col gap-3 border-l border-slate-800 pl-6">
      {steps.map((s) => {
        const st = STEP_STYLE[s.kind] ?? STEP_STYLE.info;
        const Icon = st.icon;
        const ev = ((s.data?.evidence_event_ids ?? s.data?.event_ids) as string[] | undefined) ?? [];
        return (
          <li key={s.step_id} className="relative">
            <span className="absolute -left-[34px] flex h-6 w-6 items-center justify-center rounded-full bg-slate-900 ring-1 ring-slate-700">
              <Icon size={13} className={st.color} />
            </span>
            <div className="flex items-baseline gap-2">
              <span className={`text-xs font-semibold uppercase ${st.color}`}>{label(s.kind)}</span>
              <span className="font-medium text-slate-100">{s.title}</span>
              <span className="ml-auto text-xs tabular-nums text-slate-500">{clock(s.ts)}</span>
            </div>
            {s.content && (
              <p className="mt-1 whitespace-pre-wrap text-sm text-slate-300">{s.content}</p>
            )}
            {ev.length > 0 && (
              <div className="mt-1 flex flex-wrap gap-1">
                {ev.slice(0, 8).map((id) => (
                  <EventIdLink key={id} id={id} />
                ))}
              </div>
            )}
          </li>
        );
      })}
      {running && (
        <li className="flex items-center gap-2 text-sm text-violet-300">
          <RefreshCw size={14} className="animate-spin" /> Investigating…
        </li>
      )}
      <div ref={end} />
    </ol>
  );
}

function ReportView({ r }: { r: Report }) {
  return (
    <div className="flex flex-col gap-5 text-sm">
      <div className="flex flex-wrap items-center gap-3">
        <h2 className="text-lg font-semibold">{r.title}</h2>
        <VerdictBadge verdict={r.verdict} />
        <ConfidenceMeter value={r.confidence} />
        <span className="text-xs text-slate-500">
          {r.mode === "ai" ? `AI · ${r.model}` : "Rules-only"} · {r.usage.duration_s.toFixed(1)}s
        </span>
        <button
          onClick={() => window.print()}
          className="no-print ml-auto flex items-center gap-1 rounded-md bg-slate-800 px-3 py-1 hover:bg-slate-700"
        >
          <Printer size={15} /> Print / PDF
        </button>
      </div>
      <section>
        <h3 className="mb-1 font-semibold text-slate-400">Technical summary</h3>
        <p className="whitespace-pre-wrap text-slate-200">{r.technical_summary}</p>
      </section>
      <section>
        <h3 className="mb-2 font-semibold text-slate-400">Findings</h3>
        <ul className="flex flex-col gap-2">
          {r.findings.map((f) => (
            <li key={f.finding_id} className="rounded-lg border border-slate-800 p-3">
              <div className="flex items-start gap-2">
                <span
                  className={`rounded px-1.5 text-xs font-semibold ${
                    f.type === "confirmed" ? "bg-red-500/15 text-red-300" : "bg-amber-400/15 text-amber-300"
                  }`}
                >
                  {f.type}
                </span>
                <p className="flex-1 text-slate-200">{f.claim}</p>
              </div>
              <div className="mt-2 flex flex-wrap items-center gap-1">
                {f.evidence_event_ids.map((id) => (
                  <EventIdLink key={id} id={id} />
                ))}
                {f.mitre.map((m) => (
                  <span key={m} className="rounded bg-slate-800 px-1.5 text-xs text-slate-300">
                    {m}
                  </span>
                ))}
              </div>
            </li>
          ))}
        </ul>
      </section>
      {r.alternative_explanations.length > 0 && (
        <section>
          <h3 className="mb-1 font-semibold text-slate-400">Alternative explanations considered</h3>
          <ul className="list-disc pl-5 text-slate-300">
            {r.alternative_explanations.map((a, i) => (
              <li key={i}>
                <b>{a.explanation}</b> — {a.assessment}
              </li>
            ))}
          </ul>
        </section>
      )}
      <section className="grid gap-4 md:grid-cols-2">
        <div>
          <h3 className="mb-1 font-semibold text-slate-400">Affected assets</h3>
          <ul className="space-y-1 font-mono text-xs text-slate-300">
            {r.affected_assets.processes.map((p, i) => (
              <li key={i}>⚙ {basename(p.image)} (pid {p.pid})</li>
            ))}
            {r.affected_assets.files.map((f) => <li key={f}>📄 {f}</li>)}
            {r.affected_assets.ips.map((ip) => <li key={ip}>🌐 {ip}</li>)}
            {r.affected_assets.registry.map((k) => <li key={k} className="break-all">🔑 {k}</li>)}
            {r.affected_assets.accounts.map((a) => <li key={a}>👤 {a}</li>)}
          </ul>
        </div>
        <div>
          <h3 className="mb-1 font-semibold text-slate-400">Missing evidence / limits</h3>
          <ul className="list-disc pl-5 text-slate-300">
            {r.missing_evidence.map((m, i) => <li key={i}>{m}</li>)}
          </ul>
          {r.verification.performed && (
            <p className="mt-2 text-xs text-slate-400">
              Second-opinion verifier: {r.verification.agrees ? "agrees" : "disagrees"}
              {r.verification.issues.length > 0 && ` — ${r.verification.issues.join("; ")}`}
            </p>
          )}
          {r.validation_notes.length > 0 && (
            <p className="mt-2 text-xs text-slate-500">Validator: {r.validation_notes.join("; ")}</p>
          )}
        </div>
      </section>
    </div>
  );
}

export default function IncidentPage() {
  const { id } = useParams<{ id: string }>();
  const [tab, setTab] = useState<Tab>("Investigation");
  const [busy, setBusy] = useState(false);
  const match = forIncident(id);

  const detail = useLive(() => api.incident(id), [id], match);
  const steps = useLive(() => api.steps(id).then((r) => r.items), [id], (m) => m.type === "investigation.step" && match(m));
  const report = useLive(() => reportOrNull(id), [id], (m) => (m.type === "report.ready" || m.type === "incident.updated") && match(m));
  const timeline = useLive(() => api.timeline(id).then((r) => r.items), [id], (m) => m.type === "incident.updated" && match(m));
  const graph = useLive(() => api.graph(id), [id], (m) => m.type === "incident.updated" && match(m));
  const events = useLive(() => api.events(id, "page=1&page_size=200"), [id], (m) => m.type === "incident.updated" && match(m));

  const inc = detail.data;
  if (detail.error && !inc) return <p className="text-red-400">{detail.error}</p>;
  if (!inc) return <p className="text-slate-400">Loading incident…</p>;
  const r = report.data;
  const running = inc.status === "investigating" || (inc.status === "new" && !r);
  const open = !["resolved", "false_positive"].includes(inc.status);

  async function act(fn: () => Promise<unknown>) {
    setBusy(true);
    try {
      await fn();
      detail.reload();
    } catch (e) {
      alert((e as Error).message);
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="flex flex-col gap-5">
      <div
        className="rounded-xl border border-slate-800 bg-slate-900/70 p-5"
        style={{ borderLeft: `4px solid ${SEV_COLOR[inc.severity]}` }}
      >
        <div className="flex flex-wrap items-center gap-3">
          <span className="font-mono text-sm text-slate-400">{inc.number}</span>
          <SeverityBadge severity={inc.severity} />
          <StatusBadge status={inc.status} />
          <VerdictBadge verdict={inc.verdict} />
          <ConfidenceMeter value={inc.confidence} />
          <div className="no-print ml-auto flex gap-2">
            <button
              disabled={busy || running}
              onClick={() => act(() => api.investigate(id))}
              className="flex items-center gap-1 rounded-md bg-slate-800 px-3 py-1.5 text-sm hover:bg-slate-700 disabled:opacity-50"
            >
              <RefreshCw size={15} /> Re-investigate
            </button>
            {open && (
              <>
                <button
                  disabled={busy}
                  onClick={() => act(() => api.setStatus(id, "resolved"))}
                  className="rounded-md bg-emerald-700 px-3 py-1.5 text-sm hover:bg-emerald-600 disabled:opacity-50"
                >
                  Resolve
                </button>
                <button
                  disabled={busy}
                  onClick={() => act(() => api.setStatus(id, "false_positive"))}
                  className="rounded-md bg-slate-800 px-3 py-1.5 text-sm hover:bg-slate-700 disabled:opacity-50"
                >
                  False positive
                </button>
              </>
            )}
          </div>
        </div>
        <h1 className="mt-3 text-2xl font-bold">{inc.title}</h1>
        <p className="mt-1 text-sm text-slate-400">
          {inc.host_label} · {inc.alert_count} alerts · first seen {relTime(inc.first_seen)} · updated{" "}
          {relTime(inc.updated_at)}
        </p>
      </div>

      <div className="grid gap-5 xl:grid-cols-[1fr_420px]">
        <div className="min-w-0">
          <div className="no-print mb-3 flex gap-1 border-b border-slate-800">
            {TABS.map((t) => (
              <button
                key={t}
                onClick={() => setTab(t)}
                className={`-mb-px border-b-2 px-4 py-2 text-sm font-medium ${
                  tab === t ? "border-cyan-400 text-white" : "border-transparent text-slate-400 hover:text-slate-200"
                }`}
              >
                {t}
                {t === "Investigation" && running && <span className="ml-2 inline-block h-2 w-2 animate-pulse rounded-full bg-violet-400" />}
              </button>
            ))}
          </div>
          <Card>
            {tab === "Investigation" && <Steps steps={steps.data ?? []} running={running} />}
            {tab === "Timeline" && (
              <table className="w-full text-sm">
                <tbody>
                  {(timeline.data ?? []).map((t) => (
                    <tr key={t.event_id} className={`border-b border-slate-800/60 ${t.in_report ? "bg-cyan-500/5" : ""}`}>
                      <td className="py-2 pr-3 font-mono text-xs tabular-nums text-slate-400">{clock(t.ts)}</td>
                      <td className="pr-3"><SeverityBadge severity={t.severity} /></td>
                      <td className="pr-3 text-xs text-slate-500">{label(t.event_type)}</td>
                      <td className="pr-3 text-slate-200">{t.summary}</td>
                      <td className="text-xs text-red-300">{t.rule_ids.join(" ")}</td>
                      <td className="pl-2"><EventIdLink id={t.event_id} /></td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
            {tab === "Attack graph" && (graph.data ? <AttackGraph graph={graph.data} /> : <p>Loading…</p>)}
            {tab === "Evidence" && (
              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead className="text-slate-500">
                    <tr>
                      <th className="py-2">Time</th><th>Type</th><th>Process</th><th>Detail</th><th>Rules</th><th>Event</th>
                    </tr>
                  </thead>
                  <tbody>
                    {(events.data?.items ?? []).map((e) => (
                      <tr key={e.event_id} className="border-t border-slate-800/60 align-top">
                        <td className="py-1.5 pr-2 font-mono tabular-nums text-slate-400">{clock(e.ts)}</td>
                        <td className="pr-2 text-slate-400">{label(e.event_type)}</td>
                        <td className="pr-2 font-mono text-slate-200">{basename(e.image)}</td>
                        <td className="max-w-md break-all pr-2 font-mono text-slate-300">
                          {e.command_line ?? e.target_path ?? e.registry_value ?? (e.dst_ip ? `${e.dst_ip}:${e.dst_port}` : e.dns_query)}
                        </td>
                        <td className="pr-2 text-red-300">{e.tags.join(" ")}</td>
                        <td><EventIdLink id={e.event_id} /></td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
            {tab === "Report" &&
              (r ? <ReportView r={r} /> : <p className="text-slate-400">{running ? "Report will appear when the investigation finishes." : "No report yet."}</p>)}
          </Card>
        </div>

        <div className="flex flex-col gap-5">
          <Card title="Executive summary">
            {r ? (
              <>
                <p className="text-sm leading-relaxed text-slate-200">{r.executive_summary}</p>
                {r.user_guidance.length > 0 && (
                  <>
                    <h3 className="mb-1 mt-4 flex items-center gap-1 text-xs font-semibold uppercase text-slate-400">
                      <AlertTriangle size={13} /> What to tell the user
                    </h3>
                    <ul className="list-disc pl-5 text-sm text-slate-300">
                      {r.user_guidance.map((g, i) => <li key={i}>{g}</li>)}
                    </ul>
                  </>
                )}
              </>
            ) : (
              <p className="text-sm text-slate-400">
                {running ? "AI investigator is working — watch the Investigation tab." : (inc.summary ?? "Not investigated yet.")}
              </p>
            )}
          </Card>
          <ResponsePanel actions={inc.actions} />
        </div>
      </div>
    </div>
  );
}
