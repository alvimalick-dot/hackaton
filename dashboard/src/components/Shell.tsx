"use client";
import { Activity, LayoutDashboard, Monitor, Shield, ShieldAlert, Zap } from "lucide-react";
import Link from "next/link";
import { usePathname, useRouter } from "next/navigation";
import { useEffect, useState } from "react";
import { api, type AiMode } from "@/lib/api";
import type { Health } from "@/lib/contracts";
import { onState, subscribe, type WsState } from "@/lib/ws";

const NAV = [
  { href: "/overview", label: "Overview", icon: LayoutDashboard },
  { href: "/incidents", label: "Incidents", icon: ShieldAlert },
  { href: "/hosts", label: "Hosts", icon: Monitor },
];

interface Toast {
  id: number;
  text: string;
  href: string;
}

function Toasts() {
  const [toasts, setToasts] = useState<Toast[]>([]);
  useEffect(
    () =>
      subscribe((msg) => {
        if (msg.type !== "incident.created") return;
        const d = msg.data as { incident_id: string; severity: string; host_label: string; number: string };
        const t = {
          id: Date.now(),
          text: `New ${d.severity} incident ${d.number} on ${d.host_label}`,
          href: `/incidents/${d.incident_id}`,
        };
        setToasts((ts) => [...ts, t]);
        setTimeout(() => setToasts((ts) => ts.filter((x) => x.id !== t.id)), 8000);
      }),
    [],
  );
  return (
    <div className="no-print fixed bottom-4 right-4 z-40 flex flex-col gap-2">
      {toasts.map((t) => (
        <Link
          key={t.id}
          href={t.href}
          className="rounded-lg border border-red-500/40 bg-slate-900 px-4 py-3 text-sm text-slate-100 shadow-xl hover:bg-slate-800"
        >
          <span className="mr-2 text-red-400">●</span>
          {t.text} — <span className="text-cyan-300">View</span>
        </Link>
      ))}
    </div>
  );
}

export default function Shell({ children }: { children: React.ReactNode }) {
  const path = usePathname();
  const router = useRouter();
  const [ws, setWs] = useState<WsState>("connecting");
  const [health, setHealth] = useState<Health | null>(null);
  const [ai, setAi] = useState<AiMode | null>(null);
  const [switching, setSwitching] = useState(false);
  const [loading, setLoading] = useState(false);
  const [err, setErr] = useState<string | null>(null);

  useEffect(() => onState(setWs), []);
  useEffect(() => {
    const load = () => {
      api.health().then(setHealth).catch(() => setHealth(null));
      api.aiMode().then(setAi).catch(() => setAi(null));
    };
    load();
    const t = setInterval(load, 15000);
    return () => clearInterval(t);
  }, []);

  async function toggleAi() {
    if (!ai) return;
    setSwitching(true);
    try {
      setAi(await api.setAiMode(!ai.enabled));
      setHealth(await api.health());
    } catch (e) {
      setErr((e as Error).message);
    } finally {
      setSwitching(false);
    }
  }

  async function runDemo() {
    setLoading(true);
    setErr(null);
    try {
      const r = await api.loadDemo();
      if (r.incident_ids[0]) router.push(`/incidents/${r.incident_ids[0]}`);
    } catch (e) {
      setErr((e as Error).message);
    } finally {
      setLoading(false);
    }
  }

  const dot = ws === "open" ? "bg-emerald-400" : ws === "connecting" ? "bg-amber-400" : "bg-red-500";
  return (
    <div className="flex min-h-screen">
      <aside className="sticky top-0 flex h-screen w-56 shrink-0 flex-col border-r border-slate-800 bg-slate-950 px-3 py-5">
        <Link href="/overview" className="mb-8 flex items-center gap-2 px-2">
          <Shield className="text-cyan-400" size={26} />
          <span className="text-lg font-bold tracking-wide">
            SENTINEL<span className="text-cyan-400"> AI</span>
          </span>
        </Link>
        <nav className="flex flex-col gap-1">
          {NAV.map(({ href, label, icon: Icon }) => (
            <Link
              key={href}
              href={href}
              className={`flex items-center gap-3 rounded-lg px-3 py-2 text-sm font-medium ${
                path.startsWith(href)
                  ? "bg-slate-800 text-white"
                  : "text-slate-400 hover:bg-slate-900 hover:text-slate-200"
              }`}
            >
              <Icon size={18} />
              {label}
            </Link>
          ))}
        </nav>
        <p className="mt-auto px-2 text-xs leading-relaxed text-slate-500">
          Rules detect · AI investigates · code verifies · humans approve
        </p>
      </aside>
      <div className="flex min-w-0 flex-1 flex-col">
        <header className="sticky top-0 z-30 flex items-center gap-4 border-b border-slate-800 bg-slate-950/90 px-6 py-3 backdrop-blur">
          <div className="flex items-center gap-2 text-sm text-slate-400">
            <span className={`h-2.5 w-2.5 rounded-full ${dot}`} />
            {ws === "open" ? "Live" : ws === "connecting" ? "Connecting…" : "Offline"}
          </div>
          {health && ai?.configured ? (
            <div className="flex items-center gap-2 rounded-lg border border-slate-700 bg-slate-900 p-0.5 text-xs font-semibold">
              <button
                disabled={switching}
                onClick={() => ai.enabled && toggleAi()}
                className={`rounded-md px-2.5 py-1 ${!ai.enabled ? "bg-slate-600 text-white" : "text-slate-400 hover:text-slate-200"}`}
              >
                Rules-only
              </button>
              <button
                disabled={switching}
                onClick={() => !ai.enabled && toggleAi()}
                className={`flex items-center gap-1 rounded-md px-2.5 py-1 ${ai.enabled ? "bg-cyan-600 text-white" : "text-slate-400 hover:text-slate-200"}`}
                title={`${ai.provider} · ${ai.model}`}
              >
                <Activity size={12} /> AI investigator
              </button>
              {ai.enabled && <span className="pr-2 font-normal text-slate-400">{ai.model}</span>}
            </div>
          ) : health ? (
            <span
              className={`rounded-md px-2 py-0.5 text-xs font-semibold ring-1 ${
                health.llm_available
                  ? "bg-cyan-500/10 text-cyan-300 ring-cyan-500/30"
                  : "bg-slate-700/40 text-slate-300 ring-slate-600"
              }`}
            >
              <Activity size={12} className="mr-1 inline" />
              {health.llm_available ? `AI investigator · ${health.llm_provider}` : "Rules-only mode"}
            </span>
          ) : (
            <span className="text-xs text-red-400">Server unreachable</span>
          )}
          <div className="ml-auto flex items-center gap-3">
            {err && <span className="text-xs text-red-400">{err}</span>}
            <button
              onClick={runDemo}
              disabled={loading}
              className="flex items-center gap-2 rounded-lg bg-red-600 px-3 py-1.5 text-sm font-semibold text-white hover:bg-red-500 disabled:opacity-50"
            >
              <Zap size={16} />
              {loading ? "Simulating…" : "Simulate attack"}
            </button>
          </div>
        </header>
        <main className="flex-1 p-6">{children}</main>
      </div>
      <Toasts />
    </div>
  );
}
