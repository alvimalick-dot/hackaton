import type {
  Action, Health, Host, Incident, IncidentDetail, IncidentGraph, InvestigationStep,
  NormalizedEvent, Overview, Page, Report, TimelineEntry,
} from "./contracts";

/** Dev/demo-only switch (not part of the product contract). */
export interface AiMode { enabled: boolean; configured: boolean; provider: string; model: string }

export const API_URL = process.env.NEXT_PUBLIC_API_URL ?? "http://localhost:8000";
const BASE = `${API_URL}/api/v1`;

export class ApiError extends Error {
  constructor(public status: number, public code: string, message: string) {
    super(message);
  }
}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  let res: Response;
  try {
    res = await fetch(`${BASE}${path}`, {
      ...init,
      headers: { "Content-Type": "application/json", ...(init?.headers ?? {}) },
      cache: "no-store",
    });
  } catch {
    throw new ApiError(0, "network", "Cannot reach the SENTINEL server");
  }
  if (!res.ok) {
    let code = "http_error";
    let message = res.statusText;
    try {
      const body = await res.json();
      code = body?.error?.code ?? code;
      message = body?.error?.message ?? message;
    } catch { /* non-JSON error */ }
    throw new ApiError(res.status, code, message);
  }
  return res.json() as Promise<T>;
}

const post = <T>(path: string, body?: unknown) =>
  request<T>(path, { method: "POST", body: body === undefined ? undefined : JSON.stringify(body) });

export const api = {
  health: () => request<Health>("/health"),
  overview: () => request<Overview>("/overview"),
  hosts: () => request<{ items: Host[] }>("/hosts"),
  host: (id: string) => request<Host & { recent_incidents: Incident[] }>(`/hosts/${id}`),
  incidents: (qs: string) => request<Page<Incident>>(`/incidents?${qs}`),
  incident: (id: string) => request<IncidentDetail>(`/incidents/${id}`),
  steps: (id: string, after = 0) =>
    request<{ items: InvestigationStep[] }>(`/incidents/${id}/steps?after_seq=${after}`),
  timeline: (id: string) => request<{ items: TimelineEntry[] }>(`/incidents/${id}/timeline`),
  graph: (id: string) => request<IncidentGraph>(`/incidents/${id}/graph`),
  events: (id: string, qs: string) => request<Page<NormalizedEvent>>(`/incidents/${id}/events?${qs}`),
  report: (id: string) => request<Report>(`/incidents/${id}/report`),
  event: (id: string) => request<NormalizedEvent>(`/events/${id}`),
  investigate: (id: string) => post<{ ok: boolean }>(`/incidents/${id}/investigate`),
  setStatus: (id: string, status: "resolved" | "false_positive", note: string | null = null) =>
    post<Incident>(`/incidents/${id}/status`, { status, note }),
  approve: (id: string) => post<Action>(`/actions/${id}/approve`, { decided_by: "IT admin" }),
  reject: (id: string) => post<Action>(`/actions/${id}/reject`, { decided_by: "IT admin", note: null }),
  undo: (id: string) => post<Action>(`/actions/${id}/undo`, { decided_by: "IT admin" }),
  aiMode: () => request<AiMode>("/dev/ai-mode"),
  setAiMode: (enabled: boolean) => post<AiMode>("/dev/ai-mode", { enabled }),
  loadDemo: () =>
    post<{ ok: boolean; incident_ids: string[] }>("/dev/load-fixture?name=scenario_invoice&fresh=true"),
};
