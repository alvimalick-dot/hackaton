"use client";
import Link from "next/link";
import { Card, SEV_COLOR, SeverityBadge } from "@/components/badges";
import IncidentTable from "@/components/IncidentTable";
import { api } from "@/lib/api";
import type { Severity } from "@/lib/contracts";
import { relTime } from "@/lib/format";
import { useLive } from "@/lib/useLive";

const SEVS: Severity[] = ["critical", "high", "medium", "low", "info"];

function Kpi({ label, value, accent }: { label: string; value: string | number; accent?: string }) {
  return (
    <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-4">
      <p className="text-xs uppercase tracking-wide text-slate-500">{label}</p>
      <p className={`mt-1 text-3xl font-bold tabular-nums ${accent ?? "text-slate-100"}`}>{value}</p>
    </div>
  );
}

export default function OverviewPage() {
  const ov = useLive(() => api.overview(), [], (m) => m.type !== "investigation.step");
  const hosts = useLive(() => api.hosts(), [], (m) => m.type === "host.updated" || m.type === "incident.created");

  const o = ov.data;
  if (ov.error && !o) return <p className="text-red-400">{ov.error} — is the server running on port 8000?</p>;
  if (!o) return <p className="text-slate-400">Loading…</p>;
  const sevTotal = SEVS.reduce((n, s) => n + (o.incidents_by_severity[s] ?? 0), 0);

  return (
    <div className="flex flex-col gap-5">
      <h1 className="text-2xl font-bold">Overview</h1>
      <div className="grid grid-cols-2 gap-4 lg:grid-cols-4">
        <Kpi label="Open incidents" value={o.incidents_open} accent={o.incidents_open ? "text-red-400" : undefined} />
        <Kpi label="Actions awaiting approval" value={o.actions_pending} accent={o.actions_pending ? "text-amber-300" : undefined} />
        <Kpi label="Hosts online" value={`${o.hosts_online} / ${o.hosts_total}`} />
        <Kpi
          label="Mean time to report"
          value={o.mean_time_to_report_s == null ? "—" : `${Math.round(o.mean_time_to_report_s)}s`}
          accent="text-cyan-300"
        />
      </div>
      <Card title="Open incidents by severity">
        {sevTotal === 0 ? (
          <p className="text-sm text-slate-400">No open incidents.</p>
        ) : (
          <>
            <div className="flex h-4 overflow-hidden rounded-full bg-slate-800">
              {SEVS.map((s) =>
                o.incidents_by_severity[s] ? (
                  <div
                    key={s}
                    style={{ width: `${(o.incidents_by_severity[s] / sevTotal) * 100}%`, background: SEV_COLOR[s] }}
                  />
                ) : null,
              )}
            </div>
            <div className="mt-3 flex flex-wrap gap-4 text-sm">
              {SEVS.map((s) => (
                <span key={s} className="flex items-center gap-2">
                  <SeverityBadge severity={s} />
                  <span className="tabular-nums text-slate-300">{o.incidents_by_severity[s] ?? 0}</span>
                </span>
              ))}
            </div>
          </>
        )}
      </Card>
      <div className="grid gap-5 xl:grid-cols-[1fr_360px]">
        <Card title="Recent incidents" right={<Link href="/incidents" className="text-xs text-cyan-300">View all</Link>}>
          <IncidentTable items={o.recent_incidents} />
        </Card>
        <Card title="Hosts">
          {(hosts.data?.items ?? []).length === 0 && <p className="text-sm text-slate-400">No hosts yet.</p>}
          <ul className="flex flex-col gap-3">
            {(hosts.data?.items ?? []).map((h) => (
              <li key={h.host_id} className="flex items-center gap-3">
                <span className={`h-2.5 w-2.5 rounded-full ${h.status === "online" ? "bg-emerald-400" : "bg-slate-600"}`} />
                <div className="min-w-0 flex-1">
                  <p className="truncate font-medium">{h.label}</p>
                  <p className="text-xs text-slate-500">
                    {h.hostname} · {h.ip} · seen {relTime(h.last_seen)}
                  </p>
                </div>
                {h.open_incidents > 0 && <SeverityBadge severity={h.max_severity} />}
              </li>
            ))}
          </ul>
        </Card>
      </div>
    </div>
  );
}
