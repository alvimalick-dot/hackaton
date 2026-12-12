"use client";
import { X } from "lucide-react";
import { createContext, useCallback, useContext, useEffect, useState } from "react";
import { api } from "@/lib/api";
import type { NormalizedEvent } from "@/lib/contracts";
import { label } from "@/lib/format";

const Ctx = createContext<(id: string) => void>(() => {});

export function useEventDrawer() {
  return useContext(Ctx);
}

export function EventIdLink({ id }: { id: string }) {
  const open = useEventDrawer();
  return (
    <button
      type="button"
      onClick={(e) => {
        e.stopPropagation();
        open(id);
      }}
      className="rounded bg-cyan-500/10 px-1.5 py-0.5 font-mono text-xs text-cyan-300 ring-1 ring-cyan-500/30 hover:bg-cyan-500/25"
      title="Open the raw Windows event behind this claim"
    >
      {id.slice(0, 12)}…
    </button>
  );
}

const FIELDS: (keyof NormalizedEvent)[] = [
  "ts", "event_type", "source", "source_event_id", "record_id", "image", "pid", "process_guid",
  "command_line", "user", "integrity_level", "parent_image", "parent_pid", "parent_process_guid",
  "target_path", "registry_value", "dst_ip", "dst_port", "protocol", "dns_query", "sha256",
];

export function EventDrawerProvider({ children }: { children: React.ReactNode }) {
  const [id, setId] = useState<string | null>(null);
  const [event, setEvent] = useState<NormalizedEvent | null>(null);
  const [error, setError] = useState<string | null>(null);

  const open = useCallback((eid: string) => {
    setEvent(null);
    setError(null);
    setId(eid);
    api.event(eid).then(setEvent).catch((e: Error) => setError(e.message));
  }, []);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => e.key === "Escape" && setId(null);
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);

  return (
    <Ctx.Provider value={open}>
      {children}
      {id && (
        <div className="fixed inset-0 z-50 flex justify-end bg-black/50" onClick={() => setId(null)}>
          <aside
            className="h-full w-full max-w-xl overflow-y-auto border-l border-slate-700 bg-slate-950 p-6 shadow-2xl"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="mb-4 flex items-start justify-between gap-4">
              <div>
                <p className="text-xs uppercase tracking-wide text-slate-500">
                  Evidence · raw Windows event
                </p>
                <h3 className="break-all font-mono text-sm text-cyan-300">{id}</h3>
              </div>
              <button
                onClick={() => setId(null)}
                className="rounded p-1 text-slate-400 hover:bg-slate-800"
                aria-label="Close"
              >
                <X size={20} />
              </button>
            </div>
            {error && <p className="text-red-400">{error}</p>}
            {!event && !error && <p className="text-slate-400">Loading…</p>}
            {event && (
              <>
                <dl className="grid grid-cols-[9rem_1fr] gap-x-3 gap-y-2 text-sm">
                  {FIELDS.filter((f) => event[f] !== null && event[f] !== "").map((f) => (
                    <div key={f} className="contents">
                      <dt className="text-slate-500">{label(f)}</dt>
                      <dd className="break-all font-mono text-slate-200">{String(event[f])}</dd>
                    </div>
                  ))}
                  {event.tags.length > 0 && (
                    <div className="contents">
                      <dt className="text-slate-500">rules</dt>
                      <dd className="flex flex-wrap gap-1">
                        {event.tags.map((t) => (
                          <span key={t} className="rounded bg-red-500/15 px-1.5 text-xs text-red-300">
                            {t}
                          </span>
                        ))}
                      </dd>
                    </div>
                  )}
                </dl>
                <h4 className="mb-2 mt-6 text-xs uppercase tracking-wide text-slate-500">
                  Raw event data
                </h4>
                <pre className="overflow-x-auto rounded-lg bg-slate-900 p-3 text-xs text-slate-300">
                  {JSON.stringify(event.raw, null, 2)}
                </pre>
              </>
            )}
          </aside>
        </div>
      )}
    </Ctx.Provider>
  );
}
