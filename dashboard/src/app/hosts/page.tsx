"use client";
import Link from "next/link";
import { Card, SeverityBadge } from "@/components/badges";
import { api } from "@/lib/api";
import { relTime } from "@/lib/format";
import { useLive } from "@/lib/useLive";

export default function HostsPage() {
  const hosts = useLive(() => api.hosts(), [], (m) => m.type === "host.updated" || m.type.startsWith("incident."));
  const items = hosts.data?.items ?? [];
  return (
    <div className="flex flex-col gap-5">
      <h1 className="text-2xl font-bold">Hosts</h1>
      <Card>
        {hosts.error && <p className="text-red-400">{hosts.error}</p>}
        {items.length === 0 ? (
          <p className="text-sm text-slate-400">No hosts registered yet.</p>
        ) : (
          <table className="w-full text-left text-sm">
            <thead className="text-xs uppercase text-slate-500">
              <tr>
                <th className="py-2">Status</th><th>Label</th><th>Hostname</th><th>IP</th><th>OS</th>
                <th>Agent</th><th>Open incidents</th><th>Last seen</th>
              </tr>
            </thead>
            <tbody>
              {items.map((h) => (
                <tr key={h.host_id} className="border-t border-slate-800/70">
                  <td className="py-2.5">
                    <span className={`inline-flex items-center gap-2 text-xs ${h.status === "online" ? "text-emerald-300" : "text-slate-500"}`}>
                      <span className={`h-2 w-2 rounded-full ${h.status === "online" ? "bg-emerald-400" : "bg-slate-600"}`} />
                      {h.status}
                    </span>
                  </td>
                  <td className="font-medium">{h.label}</td>
                  <td className="font-mono text-xs text-slate-300">{h.hostname}</td>
                  <td className="font-mono text-xs text-slate-300">{h.ip}</td>
                  <td className="text-xs text-slate-400">{h.os_version}</td>
                  <td className="text-xs text-slate-400">{h.agent_version}</td>
                  <td>
                    {h.open_incidents > 0 ? (
                      <Link href={`/incidents?host_id=${h.host_id}`} className="flex items-center gap-2">
                        <span className="tabular-nums">{h.open_incidents}</span>
                        <SeverityBadge severity={h.max_severity} />
                      </Link>
                    ) : (
                      <span className="text-slate-500">0</span>
                    )}
                  </td>
                  <td className="text-xs text-slate-400">{relTime(h.last_seen)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </Card>
    </div>
  );
}
