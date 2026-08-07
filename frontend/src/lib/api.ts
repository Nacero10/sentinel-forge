import type { AnalysisSummary, ServerProgressEvent, Severity } from "./domain";
import type { CapabilityEvidence, CorrelationEvidence, DetectionEvidence } from "../components/EvidencePanel";

const API_BASE = import.meta.env.VITE_API_BASE_URL ?? "";

export interface ApiEnvelope<T> {
  data: T;
  meta?: Record<string, unknown>;
}

export interface ToolStatus {
  analysis_mode: "simulated" | "real";
  tools: Record<string, { available: boolean; timeout_seconds: number; reason?: string }>;
}

export interface DashboardStats {
  total_samples: number;
  threats_detected: number;
  avg_analysis_time: number;
  active_iocs: number;
  viewer_role: "analyst" | "manager";
  trend: Array<Record<"date" | Severity, string | number>>;
  activity: Array<{
    id: string;
    actor: string;
    action: string;
    target: string;
    status: string;
    time: string;
  }>;
}

export interface AnalysisDetail extends AnalysisSummary {
  entropy: number | null;
  hashes: Record<string, string>;
  iocs: Array<{ type: string; value: string; confidence: string }>;
  mitre_techniques: Array<{ id: string; name: string; tactic: string; confidence: number }>;
  tool_results: Record<string, Record<string, unknown>>;
  strings: string[];
  imports: Array<{ library: string; function: string; category: string; risk: string }>;
  exports: Array<{ name: string; ordinal: number }>;
  sections: Array<{ name: string; size: number; entropy: number; flags: string; suspicious: boolean }>;
  capabilities: CapabilityEvidence[];
  detections: DetectionEvidence[];
  correlations: CorrelationEvidence[];
  limitations: string[];
  string_records: Array<Record<string, unknown>>;
  yara_matches: Array<Record<string, unknown>>;
  pe_headers: Record<string, unknown>;
  overlay: { present: boolean; offset: number | null; size: number } | null;
}

export interface CompareResult {
  samples: Array<AnalysisSummary & { hashes: Record<string, string> }>;
  shared_iocs: string[];
  similarity_score: number;
  technique_diff: Record<string, Array<{ id: string; name: string }>>;
}

export interface HuntResult extends AnalysisSummary {
  matched_iocs: Array<{ type: string; value: string; confidence: string }>;
  techniques: Array<{ id: string; name: string }>;
}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const response = await fetch(`${API_BASE}${path}`, {
    ...init,
    credentials: "include",
    headers: {
      ...(init?.body instanceof FormData ? {} : { "Content-Type": "application/json" }),
      ...init?.headers,
    },
  });
  const body = await response.json().catch(() => null);
  if (!response.ok) {
    if (response.status === 401 && window.location.pathname !== "/login") {
      window.location.assign("/login");
    }
    throw new Error(body?.error?.message ?? `Request failed (${response.status})`);
  }
  return body.data as T;
}

export const api = {
  toolStatus: () => request<ToolStatus>("/api/v1/tools/status"),
  login: (accessToken: string) =>
    request<{ authenticated: boolean; role: "analyst" | "manager"; name?: string }>("/api/v1/session", {
      method: "POST",
      body: JSON.stringify({ access_token: accessToken }),
    }),
  dashboard: () => request<DashboardStats>("/api/v1/dashboard/stats"),
  analyses: (params = "") =>
    request<AnalysisSummary[]>(`/api/v1/analyses${params ? `?${params}` : ""}`),
  analysis: (id: string) => request<AnalysisDetail>(`/api/v1/analysis/${encodeURIComponent(id)}`),
  upload: async (files: File[]) => {
    const form = new FormData();
    files.forEach((file) => form.append("files", file));
    return request<{ batch_id: string; analyses: AnalysisSummary[]; websocket_url: string }>(
      "/api/v1/batch-upload",
      { method: "POST", body: form, headers: { "X-Analyst-Name": "Current analyst" } },
    );
  },
  controlBatch: (batchId: string, action: "pause" | "resume") =>
    request<{ state: string }>(`/api/v1/batches/${batchId}/state/${action}`, { method: "POST" }),
  reorderBatch: (batchId: string, analysisIds: string[]) =>
    request(`/api/v1/batches/${batchId}/order`, {
      method: "POST",
      body: JSON.stringify({ analysis_ids: analysisIds }),
    }),
  hunt: (payload: { query: string; severity?: Severity; technique_id?: string }) =>
    request<HuntResult[]>("/api/v1/hunt", { method: "POST", body: JSON.stringify(payload) }),
  compare: (ids: string[]) =>
    request<CompareResult>(`/api/v1/compare?ids=${encodeURIComponent(ids.join(","))}`),
  reportUrl: (id: string, format: "pdf" | "json" | "stix2") =>
    `${API_BASE}/api/v1/analysis/${encodeURIComponent(id)}/report?format=${format}`,
  progressSocket: (path: string) => {
    const base = API_BASE || window.location.origin;
    const url = new URL(path, base);
    url.protocol = url.protocol === "https:" ? "wss:" : "ws:";
    return new WebSocket(url);
  },
};

export function parseProgress(data: string): ServerProgressEvent {
  return JSON.parse(data) as ServerProgressEvent;
}
