export type Severity = "safe" | "suspicious" | "malicious" | "critical";
export type AnalysisStatus = "queued" | "analyzing" | "complete" | "failed" | "paused";

export interface AnalysisSummary {
  id: string;
  filename: string;
  file_type: string;
  size: number;
  threat_score: number;
  severity: Severity;
  status: AnalysisStatus;
  submitted_at: string;
  completed_at?: string | null;
  analysis_time?: number | null;
  ioc_count: number;
  uploader: string;
}

export interface ServerProgressEvent {
  analysis_id: string;
  file_index: number;
  total_files: number;
  progress: number;
  tool?: string | null;
  status: "queued" | "running" | "complete" | "failed" | "paused";
  message: string;
}

export interface UiProgressEvent extends ServerProgressEvent {
  fileLabel: string;
  toolLabel: string;
}

export function isPortableExecutable(bytes: Uint8Array): boolean {
  return bytes.length >= 2 && bytes[0] === 0x4d && bytes[1] === 0x5a;
}

export function classifyThreatScore(score: number): Severity {
  const bounded = Math.max(0, Math.min(100, score));
  if (bounded >= 90) return "critical";
  if (bounded >= 70) return "malicious";
  if (bounded >= 35) return "suspicious";
  return "safe";
}

export function buildIntersection(groups: string[][]): string[] {
  if (groups.length === 0) return [];
  const [head, ...tail] = groups.map((group) => new Set(group));
  return [...head].filter((value) => tail.every((group) => group.has(value))).sort();
}

export function normalizeProgressEvent(event: ServerProgressEvent): UiProgressEvent {
  return {
    ...event,
    progress: Math.max(0, Math.min(100, event.progress)),
    fileLabel: `File ${event.file_index}/${event.total_files}`,
    toolLabel: event.tool?.toUpperCase() ?? (event.status === "complete" ? "COMPLETE" : "QUEUED"),
  };
}

export function formatBytes(bytes: number): string {
  if (bytes === 0) return "0 B";
  const units = ["B", "KB", "MB", "GB"];
  const power = Math.min(Math.floor(Math.log(bytes) / Math.log(1024)), units.length - 1);
  return `${(bytes / 1024 ** power).toFixed(power === 0 ? 0 : 1)} ${units[power]}`;
}

export const severityOrder: Record<Severity, number> = {
  critical: 4,
  malicious: 3,
  suspicious: 2,
  safe: 1,
};
