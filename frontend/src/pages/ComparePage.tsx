import { useMemo, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { Check, CircleDot, GitCompareArrows, Link2, Plus, X } from "lucide-react";
import { Link } from "react-router-dom";

import { api } from "../lib/api";
import { Card, EmptyState, SectionHeader, SeverityBadge, Skeleton } from "../components/ui";
import { ThreatGauge } from "../components/ThreatGauge";

export function ComparePage() {
  const analyses = useQuery({ queryKey: ["analyses", "compare"], queryFn: () => api.analyses("per_page=50") });
  const [selected, setSelected] = useState<string[]>(["an-001", "an-002"]);
  const comparison = useQuery({
    queryKey: ["compare", selected],
    queryFn: () => api.compare(selected),
    enabled: selected.length >= 2,
  });
  const available = useMemo(() => (analyses.data ?? []).filter((item) => !selected.includes(item.id)), [analyses.data, selected]);

  return (
    <div className="animate-enter space-y-6">
      <SectionHeader
        eyebrow="Relationship analysis"
        title="Compare malware samples"
        description="Correlate indicators, imports, fuzzy similarity, and behavioral techniques across two or three analyses."
      />

      <Card className="p-4">
        <div className="flex flex-wrap items-center gap-2">
          {selected.map((id) => {
            const item = analyses.data?.find((analysis) => analysis.id === id);
            return (
              <div key={id} className="flex min-h-10 items-center gap-2 rounded-lg border border-violet-500/25 bg-violet-500/10 pl-3 pr-1.5 text-xs text-violet-200">
                <CircleDot className="size-3 text-violet-400" /> {item?.filename ?? id}
                <button className="grid size-8 cursor-pointer place-items-center rounded-md hover:bg-violet-500/20 disabled:opacity-30" onClick={() => setSelected((current) => current.filter((value) => value !== id))} disabled={selected.length <= 2} aria-label={`Remove ${item?.filename ?? id}`}><X className="size-3" /></button>
              </div>
            );
          })}
          {selected.length < 3 && (
            <label className="relative">
              <span className="sr-only">Add analysis to comparison</span>
              <Plus className="pointer-events-none absolute left-3 top-1/2 size-3.5 -translate-y-1/2 text-slate-500" />
              <select value="" onChange={(event) => event.target.value && setSelected((current) => [...current, event.target.value])} className="min-h-10 cursor-pointer appearance-none rounded-lg border border-dashed border-slate-700 bg-slate-950 pl-9 pr-8 text-xs text-slate-500">
                <option value="">Add sample</option>
                {available.map((item) => <option key={item.id} value={item.id}>{item.filename}</option>)}
              </select>
            </label>
          )}
        </div>
      </Card>

      {comparison.isLoading ? <Skeleton className="h-[580px]" /> : comparison.data ? (
        <>
          <div className="grid gap-4 xl:grid-cols-[minmax(0,1.6fr)_330px]">
            <div className="grid gap-4 md:grid-cols-2 xl:grid-cols-3">
              {comparison.data.samples.map((sample) => (
                <Card key={sample.id} className="p-5">
                  <div className="flex items-start justify-between gap-3">
                    <div className="min-w-0"><Link to={`/analysis/${sample.id}`} className="block truncate text-sm font-semibold text-slate-100 hover:text-violet-300">{sample.filename}</Link><p className="mono mt-1 text-[9px] text-slate-600">{sample.hashes.sha256?.slice(0, 18)}…</p></div>
                    <SeverityBadge severity={sample.severity} />
                  </div>
                  <div className="mt-3 flex items-center justify-center"><ThreatGauge score={sample.threat_score} size="small" /></div>
                  <div className="mt-3 grid grid-cols-2 gap-2 text-center">
                    <div className="rounded-md bg-slate-950/50 p-2"><span className="mono block text-sm text-slate-200">{sample.ioc_count}</span><span className="text-[9px] uppercase text-slate-600">IOCs</span></div>
                    <div className="rounded-md bg-slate-950/50 p-2"><span className="mono block text-sm text-slate-200">{sample.analysis_time?.toFixed(1)}s</span><span className="text-[9px] uppercase text-slate-600">Runtime</span></div>
                  </div>
                </Card>
              ))}
            </div>
            <Card className="flex flex-col items-center justify-center p-6 text-center">
              <GitCompareArrows className="size-6 text-violet-400" />
              <span className="mono mt-3 text-5xl font-bold text-white">{comparison.data.similarity_score}%</span>
              <span className="mt-1 text-[10px] uppercase tracking-[0.16em] text-slate-500">Similarity score</span>
              <p className="mt-4 text-xs leading-5 text-slate-500">Weighted ssdeep, import-table, IOC, and behavioral overlap.</p>
            </Card>
          </div>

          <div className="grid gap-4 xl:grid-cols-2">
            <Card className="overflow-hidden">
              <div className="flex items-center gap-2 border-b border-slate-800 px-5 py-4"><Link2 className="size-4 text-emerald-400" /><div><h2 className="text-sm font-semibold text-slate-100">Shared indicator overlap</h2><p className="mt-1 text-xs text-slate-500">Artifacts present in every selected sample</p></div></div>
              <div className="p-5">
                {comparison.data.shared_iocs.length ? comparison.data.shared_iocs.map((ioc) => <div key={ioc} className="mb-2 flex items-center gap-3 rounded-lg border border-emerald-500/15 bg-emerald-500/[0.045] p-3"><Check className="size-4 text-emerald-400" /><span className="mono break-all text-xs text-emerald-200">{ioc}</span></div>) : <EmptyState>No shared indicators were found.</EmptyState>}
              </div>
            </Card>
            <Card className="overflow-hidden">
              <div className="border-b border-slate-800 px-5 py-4"><h2 className="text-sm font-semibold text-slate-100">Technique timeline diff</h2><p className="mt-1 text-xs text-slate-500">Behavior unique to each sample</p></div>
              <div className="divide-y divide-slate-800/70">
                {comparison.data.samples.map((sample) => (
                  <div key={sample.id} className="grid grid-cols-[130px_minmax(0,1fr)] gap-4 px-5 py-4">
                    <span className="truncate text-xs font-semibold text-slate-400">{sample.filename}</span>
                    <div className="flex flex-wrap gap-1.5">{comparison.data.technique_diff[sample.id]?.map((technique) => <span key={technique.id} className="rounded border border-violet-500/20 bg-violet-500/10 px-2 py-1 text-[10px] text-violet-200"><span className="mono font-bold">{technique.id}</span> · {technique.name}</span>)}</div>
                  </div>
                ))}
              </div>
            </Card>
          </div>
        </>
      ) : <Card className="p-5"><EmptyState>Select at least two analyses to compare.</EmptyState></Card>}
    </div>
  );
}
