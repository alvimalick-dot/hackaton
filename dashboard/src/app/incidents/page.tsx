"use client";
import { useState } from "react";
import { Card } from "@/components/badges";
import IncidentTable from "@/components/IncidentTable";
import { api } from "@/lib/api";
import { useLive } from "@/lib/useLive";

const STATUSES = ["", "new", "investigating", "awaiting_approval", "contained", "resolved", "false_positive"];
const SEVERITIES = ["", "critical", "high", "medium", "low", "info"];
const PAGE_SIZE = 25;

export default function IncidentsPage() {
  const [status, setStatus] = useState("");
  const [severity, setSeverity] = useState("");
  const [q, setQ] = useState("");
  const [page, setPage] = useState(1);

  const qs = new URLSearchParams({ page: String(page), page_size: String(PAGE_SIZE) });
  if (status) qs.set("status", status);
  if (severity) qs.set("severity", severity);
  if (q.trim()) qs.set("q", q.trim());
  const key = qs.toString();
  const list = useLive(() => api.incidents(key), [key], (m) => m.type.startsWith("incident."));
  const total = list.data?.total ?? 0;
  const pages = Math.max(1, Math.ceil(total / PAGE_SIZE));

  const select = "rounded-md border border-slate-700 bg-slate-900 px-2 py-1.5 text-sm";
  return (
    <div className="flex flex-col gap-5">
      <h1 className="text-2xl font-bold">Incidents</h1>
      <div className="flex flex-wrap gap-3">
        <select className={select} value={status} onChange={(e) => { setStatus(e.target.value); setPage(1); }}>
          {STATUSES.map((s) => <option key={s} value={s}>{s ? s.replace(/_/g, " ") : "All statuses"}</option>)}
        </select>
        <select className={select} value={severity} onChange={(e) => { setSeverity(e.target.value); setPage(1); }}>
          {SEVERITIES.map((s) => <option key={s} value={s}>{s || "All severities"}</option>)}
        </select>
        <input
          className={`${select} w-64`}
          placeholder="Search title or host…"
          value={q}
          maxLength={200}
          onChange={(e) => { setQ(e.target.value); setPage(1); }}
        />
      </div>
      <Card>
        {list.error && <p className="text-red-400">{list.error}</p>}
        <IncidentTable items={list.data?.items ?? []} />
        <div className="mt-4 flex items-center justify-between text-sm text-slate-400">
          <span>{total} incidents</span>
          <div className="flex items-center gap-2">
            <button disabled={page <= 1} onClick={() => setPage(page - 1)} className="rounded bg-slate-800 px-3 py-1 disabled:opacity-40">Prev</button>
            <span>{page} / {pages}</span>
            <button disabled={page >= pages} onClick={() => setPage(page + 1)} className="rounded bg-slate-800 px-3 py-1 disabled:opacity-40">Next</button>
          </div>
        </div>
      </Card>
    </div>
  );
}
