"use client";
import { Ban, FileLock2, KeyRound, ShieldCheck, Skull, Undo2, X } from "lucide-react";
import { useState } from "react";
import { api } from "@/lib/api";
import type { Action, ActionType } from "@/lib/contracts";
import { basename, label } from "@/lib/format";
import { ActionStatusBadge, Card } from "./badges";
import { EventIdLink } from "./EventDrawer";

const ICON: Record<ActionType, typeof Skull> = {
  kill_process: Skull,
  block_connection: Ban,
  quarantine_file: FileLock2,
  remove_persistence: KeyRound,
};

function targetText(a: Action): string {
  const t = a.target;
  switch (a.action_type) {
    case "kill_process":
      return `${basename(t.image)} (pid ${t.pid})`;
    case "block_connection":
      return `${t.ip}:${t.port}`;
    case "quarantine_file":
      return t.path ?? "";
    case "remove_persistence":
      return `${t.value_name} @ ${t.registry_key}`;
  }
}

function ActionCard({ a }: { a: Action }) {
  const [busy, setBusy] = useState(false);
  const [confirm, setConfirm] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const Icon = ICON[a.action_type];

  async function run(fn: () => Promise<unknown>) {
    setBusy(true);
    setErr(null);
    try {
      await fn();
    } catch (e) {
      setErr((e as Error).message);
    } finally {
      setBusy(false);
      setConfirm(false);
    }
  }

  return (
    <div className="rounded-lg border border-slate-800 bg-slate-950/60 p-3">
      <div className="flex items-start gap-3">
        <Icon size={20} className="mt-0.5 shrink-0 text-red-400" />
        <div className="min-w-0 flex-1">
          <div className="flex items-center justify-between gap-2">
            <span className="font-semibold capitalize">{label(a.action_type)}</span>
            <ActionStatusBadge status={a.status} />
          </div>
          <p className="break-all font-mono text-xs text-cyan-200">{targetText(a)}</p>
          <p className="mt-1 text-sm text-slate-300">{a.reason}</p>
          <p className="mt-1 text-xs text-slate-500">
            Risk: {a.risk} · {a.reversible ? "reversible" : "not reversible"}
          </p>
          <div className="mt-2 flex flex-wrap gap-1">
            {a.evidence_event_ids.map((id) => (
              <EventIdLink key={id} id={id} />
            ))}
          </div>
          {a.result_message && <p className="mt-2 text-xs text-slate-400">{a.result_message}</p>}
          {err && <p className="mt-2 text-xs text-red-400">{err}</p>}
          <div className="mt-3 flex gap-2">
            {a.status === "proposed" && !confirm && (
              <>
                <button
                  disabled={busy}
                  onClick={() => setConfirm(true)}
                  className="flex items-center gap-1 rounded-md bg-emerald-600 px-3 py-1 text-sm font-semibold hover:bg-emerald-500 disabled:opacity-50"
                >
                  <ShieldCheck size={15} /> Approve
                </button>
                <button
                  disabled={busy}
                  onClick={() => run(() => api.reject(a.action_id))}
                  className="flex items-center gap-1 rounded-md bg-slate-800 px-3 py-1 text-sm hover:bg-slate-700 disabled:opacity-50"
                >
                  <X size={15} /> Reject
                </button>
              </>
            )}
            {a.status === "proposed" && confirm && (
              <div className="flex items-center gap-2 text-sm">
                <span className="text-amber-300">Execute on the endpoint?</span>
                <button
                  disabled={busy}
                  onClick={() => run(() => api.approve(a.action_id))}
                  className="rounded-md bg-emerald-600 px-3 py-1 font-semibold hover:bg-emerald-500 disabled:opacity-50"
                >
                  Confirm
                </button>
                <button onClick={() => setConfirm(false)} className="rounded-md bg-slate-800 px-3 py-1">
                  Cancel
                </button>
              </div>
            )}
            {a.status === "succeeded" && a.reversible && (
              <button
                disabled={busy}
                onClick={() => run(() => api.undo(a.action_id))}
                className="flex items-center gap-1 rounded-md bg-slate-800 px-3 py-1 text-sm hover:bg-slate-700 disabled:opacity-50"
              >
                <Undo2 size={15} /> Undo
              </button>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}

export default function ResponsePanel({ actions }: { actions: Action[] }) {
  const pending = actions.filter((a) => a.status === "proposed").length;
  return (
    <Card
      title="Response actions"
      right={pending > 0 ? <span className="text-xs text-amber-300">{pending} awaiting approval</span> : null}
    >
      {actions.length === 0 ? (
        <p className="text-sm text-slate-400">No actions proposed yet.</p>
      ) : (
        <div className="flex flex-col gap-3">
          {actions.map((a) => (
            <ActionCard key={a.action_id} a={a} />
          ))}
        </div>
      )}
      <p className="mt-3 text-xs text-slate-500">
        Nothing runs without your approval. Every action is re-validated by the server.
      </p>
    </Card>
  );
}
