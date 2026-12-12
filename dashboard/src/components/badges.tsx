import type { ActionStatus, IncidentStatus, Severity, Verdict } from "@/lib/contracts";
import { label } from "@/lib/format";

const SEV: Record<Severity, string> = {
  critical: "bg-red-500/15 text-red-400 ring-red-500/40",
  high: "bg-orange-500/15 text-orange-400 ring-orange-500/40",
  medium: "bg-amber-400/15 text-amber-300 ring-amber-400/40",
  low: "bg-sky-400/15 text-sky-300 ring-sky-400/40",
  info: "bg-slate-400/15 text-slate-300 ring-slate-400/40",
};
export const SEV_COLOR: Record<Severity, string> = {
  critical: "#ef4444",
  high: "#f97316",
  medium: "#fbbf24",
  low: "#38bdf8",
  info: "#94a3b8",
};

const chip =
  "inline-flex items-center gap-1 rounded-md px-2 py-0.5 text-xs font-semibold ring-1 ring-inset whitespace-nowrap";

export function SeverityBadge({ severity }: { severity: Severity | null }) {
  if (!severity) return <span className="text-slate-500">—</span>;
  return <span className={`${chip} ${SEV[severity]} uppercase`}>{severity}</span>;
}

const STATUS: Record<IncidentStatus, string> = {
  new: "bg-sky-500/15 text-sky-300 ring-sky-500/40",
  investigating: "bg-violet-500/15 text-violet-300 ring-violet-500/40 animate-pulse",
  awaiting_approval: "bg-amber-400/15 text-amber-300 ring-amber-400/40",
  contained: "bg-emerald-500/15 text-emerald-300 ring-emerald-500/40",
  resolved: "bg-slate-500/15 text-slate-300 ring-slate-500/40",
  false_positive: "bg-slate-500/15 text-slate-400 ring-slate-500/40 line-through",
};
export function StatusBadge({ status }: { status: IncidentStatus }) {
  return <span className={`${chip} ${STATUS[status]}`}>{label(status)}</span>;
}

const VERDICT: Record<Verdict, string> = {
  malicious: "bg-red-500/15 text-red-400 ring-red-500/40",
  suspicious: "bg-amber-400/15 text-amber-300 ring-amber-400/40",
  benign: "bg-emerald-500/15 text-emerald-300 ring-emerald-500/40",
  inconclusive: "bg-slate-500/15 text-slate-300 ring-slate-500/40",
};
export function VerdictBadge({ verdict }: { verdict: Verdict | null }) {
  if (!verdict) return <span className="text-sm text-slate-500">pending</span>;
  return <span className={`${chip} ${VERDICT[verdict]} uppercase`}>{verdict}</span>;
}

const ACTION: Record<ActionStatus, string> = {
  proposed: "bg-slate-500/15 text-slate-300 ring-slate-500/40",
  approved: "bg-sky-500/15 text-sky-300 ring-sky-500/40 animate-pulse",
  sent: "bg-sky-500/15 text-sky-300 ring-sky-500/40 animate-pulse",
  succeeded: "bg-emerald-500/15 text-emerald-300 ring-emerald-500/40",
  failed: "bg-red-500/15 text-red-400 ring-red-500/40",
  rejected: "bg-slate-500/15 text-slate-400 ring-slate-500/40 line-through",
  undo_requested: "bg-amber-400/15 text-amber-300 ring-amber-400/40 animate-pulse",
  undone: "bg-slate-500/15 text-slate-300 ring-slate-500/40",
  undo_failed: "bg-red-500/15 text-red-400 ring-red-500/40",
};
export function ActionStatusBadge({ status }: { status: ActionStatus }) {
  return <span className={`${chip} ${ACTION[status]}`}>{label(status)}</span>;
}

export function ConfidenceMeter({ value }: { value: number | null }) {
  if (value == null) return null;
  const pct = Math.round(value * 100);
  const color = pct >= 80 ? "bg-red-500" : pct >= 50 ? "bg-amber-400" : "bg-slate-400";
  return (
    <div className="flex items-center gap-2">
      <div className="h-2 w-24 rounded-full bg-slate-800">
        <div className={`h-2 rounded-full ${color}`} style={{ width: `${pct}%` }} />
      </div>
      <span className="text-sm font-semibold tabular-nums text-slate-200">{pct}%</span>
    </div>
  );
}

export function Card({
  title,
  children,
  className = "",
  right,
}: {
  title?: string;
  children: React.ReactNode;
  className?: string;
  right?: React.ReactNode;
}) {
  return (
    <section className={`rounded-xl border border-slate-800 bg-slate-900/70 ${className}`}>
      {title && (
        <header className="flex items-center justify-between border-b border-slate-800 px-4 py-3">
          <h2 className="text-sm font-semibold uppercase tracking-wide text-slate-400">{title}</h2>
          {right}
        </header>
      )}
      <div className="p-4">{children}</div>
    </section>
  );
}
