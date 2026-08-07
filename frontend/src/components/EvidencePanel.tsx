import { AlertTriangle, Binary, Boxes, Link2, ShieldAlert } from "lucide-react";

import { cn } from "./ui";

export interface CapabilityEvidence {
  name: string;
  namespace: string;
  scope: string;
  match_count: number;
  locations: string[];
  authors: string[];
  references: string[];
  attack: Array<Record<string, unknown>>;
  mbc: Array<Record<string, unknown>>;
}

export interface DetectionEvidence {
  filetype: string;
  type: string;
  name: string;
  version: string;
  info: string;
  offset: string;
  size: string;
  file_part: string;
  suspicious: boolean;
}

export interface CorrelationEvidence {
  type: string;
  confidence: number;
  evidence: string[];
}

export function EvidencePanel({
  capabilities,
  detections,
  correlations,
  limitations,
  peHeaders,
  overlay,
}: {
  capabilities: CapabilityEvidence[];
  detections: DetectionEvidence[];
  correlations: CorrelationEvidence[];
  limitations: string[];
  peHeaders: Record<string, unknown>;
  overlay: { present: boolean; offset: number | null; size: number } | null;
}) {
  const label = (value: string) => value.replaceAll("_", " ").replace(/^./, (letter) => letter.toUpperCase());
  return (
    <div className="grid gap-4 xl:grid-cols-2">
      <section className="rounded-lg border border-slate-800 bg-slate-950/35 p-4">
        <h3 className="flex items-center gap-2 text-sm font-semibold text-slate-100"><Binary className="size-4 text-violet-400" /> PE structure</h3>
        <div className="mt-3 grid grid-cols-2 gap-2">
          {Object.entries(peHeaders).slice(0, 10).map(([key, value]) => (
            <div key={key} className="rounded border border-slate-800 p-2"><div className="text-[9px] uppercase tracking-wider text-slate-600">{label(key)}</div><div className="mono mt-1 break-all text-[10px] text-slate-300">{typeof value === "object" ? JSON.stringify(value) : String(value ?? "Unavailable")}</div></div>
          ))}
        </div>
        {overlay?.present && <p className="mt-3 text-xs text-amber-300">Overlay detected: {overlay.size.toLocaleString()} bytes at offset {overlay.offset}</p>}
      </section>

      <section className="rounded-lg border border-slate-800 bg-slate-950/35 p-4">
        <h3 className="flex items-center gap-2 text-sm font-semibold text-slate-100"><Link2 className="size-4 text-violet-400" /> Correlated findings</h3>
        <div className="mt-3 space-y-2">
          {correlations.length ? correlations.map((item) => (
            <div key={item.type} className="rounded border border-violet-500/20 bg-violet-500/5 p-3">
              <div className="flex items-center justify-between"><span className="text-xs font-semibold text-violet-200">{label(item.type)}</span><span className="mono text-[10px] text-violet-400">{Math.round(item.confidence * 100)}%</span></div>
              <ul className="mt-2 space-y-1 text-[10px] text-slate-400">{item.evidence.map((evidence) => <li key={evidence}>• {evidence}</li>)}</ul>
            </div>
          )) : <p className="text-xs text-slate-600">No cross-tool correlations were established.</p>}
        </div>
      </section>

      <section className="rounded-lg border border-slate-800 bg-slate-950/35 p-4">
        <h3 className="flex items-center gap-2 text-sm font-semibold text-slate-100"><Boxes className="size-4 text-violet-400" /> CAPA capabilities</h3>
        <div className="mt-3 max-h-96 space-y-2 overflow-y-auto">
          {capabilities.length ? capabilities.map((item, index) => (
            <div key={`${item.name}-${index}`} className="rounded border border-slate-800 p-3">
              <div className="flex justify-between gap-3"><span className="text-xs font-semibold text-slate-200">{item.name}</span><span className="mono text-[9px] text-slate-500">{item.match_count} match(es)</span></div>
              <p className="mono mt-1 break-all text-[9px] text-violet-400">{item.namespace}</p>
              <p className="mt-1 text-[10px] text-slate-500">Scope: {item.scope}{item.locations.length ? ` · ${item.locations.slice(0, 3).join(", ")}` : ""}</p>
            </div>
          )) : <p className="text-xs text-slate-600">No CAPA capabilities were reported.</p>}
        </div>
      </section>

      <section className="rounded-lg border border-slate-800 bg-slate-950/35 p-4">
        <h3 className="flex items-center gap-2 text-sm font-semibold text-slate-100"><ShieldAlert className="size-4 text-violet-400" /> Format and protection detections</h3>
        <div className="mt-3 space-y-2">
          {detections.length ? detections.map((item, index) => (
            <div key={`${item.type}-${item.name}-${index}`} className={cn("rounded border p-3", item.suspicious ? "border-rose-500/25 bg-rose-500/5" : "border-slate-800")}>
              <div className="flex justify-between gap-3"><span className={cn("text-xs font-semibold", item.suspicious ? "text-rose-300" : "text-slate-200")}>{item.name}{item.version ? ` ${item.version}` : ""}</span><span className="mono text-[9px] text-slate-500">{item.type}</span></div>
              {item.info && <p className="mt-1 text-[10px] text-slate-500">{item.info}</p>}
            </div>
          )) : <p className="text-xs text-slate-600">No DIE detections were reported.</p>}
        </div>
      </section>

      {limitations.length > 0 && (
        <section className="rounded-lg border border-amber-500/20 bg-amber-500/5 p-4 xl:col-span-2">
          <h3 className="flex items-center gap-2 text-sm font-semibold text-amber-200"><AlertTriangle className="size-4" /> Analysis limitations</h3>
          <ul className="mt-2 space-y-1 text-xs text-amber-100/70">{limitations.map((item) => <li key={item}>• {item}</li>)}</ul>
        </section>
      )}
    </div>
  );
}
