"use client";
import { useRouter } from "next/navigation";
import type { Incident } from "@/lib/contracts";
import { relTime } from "@/lib/format";
import { SeverityBadge, StatusBadge, VerdictBadge } from "./badges";

export default function IncidentTable({ items }: { items: Incident[] }) {
  const router = useRouter();
  if (!items.length)
    return <p className="text-sm text-slate-400">No incidents. Press “Simulate attack” to run the demo.</p>;
  return (
    <div className="overflow-x-auto">
      <table className="w-full text-left text-sm">
        <thead className="text-xs uppercase text-slate-500">
          <tr>
            <th className="py-2">Incident</th>
            <th>Severity</th>
            <th>Title</th>
            <th>Host</th>
            <th>Status</th>
            <th>Verdict</th>
            <th>Alerts</th>
            <th>Updated</th>
          </tr>
        </thead>
        <tbody>
          {items.map((i) => (
            <tr
              key={i.incident_id}
              onClick={() => router.push(`/incidents/${i.incident_id}`)}
              className="cursor-pointer border-t border-slate-800/70 hover:bg-slate-800/40"
            >
              <td className="py-2.5 font-mono text-xs text-slate-400">{i.number}</td>
              <td><SeverityBadge severity={i.severity} /></td>
              <td className="max-w-md truncate pr-3 font-medium text-slate-100">{i.title}</td>
              <td className="text-slate-300">{i.host_label}</td>
              <td><StatusBadge status={i.status} /></td>
              <td><VerdictBadge verdict={i.verdict} /></td>
              <td className="tabular-nums text-slate-300">{i.alert_count}</td>
              <td className="text-xs text-slate-400">{relTime(i.updated_at)}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
