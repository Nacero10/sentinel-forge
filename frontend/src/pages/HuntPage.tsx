import { useState } from "react";
import { useMutation } from "@tanstack/react-query";
import { Download, Filter, Fingerprint, Search, Shield, TerminalSquare } from "lucide-react";
import { Link } from "react-router-dom";

import { api } from "../lib/api";
import type { Severity } from "../lib/domain";
import { Card, EmptyState, SectionHeader, SeverityBadge } from "../components/ui";

const savedHunts = [
  { label: "Process injection", query: "process", technique: "T1055" },
  { label: "Known C2 address", query: 'ioc:"198.51.100.42"' },
  { label: "Persistence signals", query: "run", technique: "T1547.001" },
];

function exportResults(results: unknown[], format: "json" | "csv") {
  const body = format === "json"
    ? JSON.stringify(results, null, 2)
    : ["analysis_id,filename,severity,score,matched_iocs", ...results.map((entry) => {
        const item = entry as { id: string; filename: string; severity: string; threat_score: number; matched_iocs: Array<{ value: string }> };
        return [item.id, item.filename, item.severity, item.threat_score, item.matched_iocs.map((ioc) => ioc.value).join("|")].map((value) => `"${String(value).replaceAll('"', '""')}"`).join(",");
      })].join("\n");
  const blob = new Blob([body], { type: format === "json" ? "application/json" : "text/csv" });
  const link = document.createElement("a");
  link.href = URL.createObjectURL(blob);
  link.download = `sentinel-hunt-results.${format}`;
  link.click();
  URL.revokeObjectURL(link.href);
}

export function HuntPage() {
  const [query, setQuery] = useState('ioc:"198.51.100.42"');
  const [severity, setSeverity] = useState<Severity | "">("");
  const [technique, setTechnique] = useState("");
  const hunt = useMutation({
    mutationFn: () => api.hunt({ query, severity: severity || undefined, technique_id: technique || undefined }),
  });

  return (
    <div className="animate-enter space-y-6">
      <SectionHeader
        eyebrow="Intelligence pivot"
        title="Hunt across analyzed samples"
        description="Search normalized indicators and MITRE behavior across every retained analysis. Queries never touch raw sample content."
      />

      <Card className="overflow-hidden">
        <div className="border-b border-slate-800 bg-slate-950/25 p-5">
          <form className="flex flex-col gap-3 lg:flex-row" onSubmit={(event) => { event.preventDefault(); hunt.mutate(); }}>
            <label className="relative flex-1">
              <span className="sr-only">Hunt query</span>
              <TerminalSquare className="absolute left-3.5 top-1/2 size-[18px] -translate-y-1/2 text-violet-400" />
              <input
                data-global-search
                value={query}
                onChange={(event) => setQuery(event.target.value)}
                className="mono min-h-12 w-full rounded-lg border border-slate-700 bg-slate-950 pl-11 pr-4 text-sm text-slate-100 placeholder:text-slate-700"
                placeholder={'ioc:"evil.example" or filename'}
                aria-label="IOC hunt query"
              />
            </label>
            <label className="sr-only" htmlFor="hunt-severity">Severity</label>
            <select id="hunt-severity" value={severity} onChange={(event) => setSeverity(event.target.value as Severity | "")} className="min-h-12 rounded-lg border border-slate-700 bg-slate-950 px-3 text-xs text-slate-300">
              <option value="">Any severity</option>
              <option value="critical">Critical</option>
              <option value="malicious">Malicious</option>
              <option value="suspicious">Suspicious</option>
              <option value="safe">Safe</option>
            </select>
            <label className="sr-only" htmlFor="hunt-technique">MITRE technique</label>
            <select id="hunt-technique" value={technique} onChange={(event) => setTechnique(event.target.value)} className="min-h-12 rounded-lg border border-slate-700 bg-slate-950 px-3 text-xs text-slate-300">
              <option value="">Any technique</option>
              <option value="T1055">T1055 · Process Injection</option>
              <option value="T1105">T1105 · Ingress Tool Transfer</option>
              <option value="T1082">T1082 · System Info Discovery</option>
              <option value="T1547.001">T1547.001 · Run Keys</option>
            </select>
            <button className="inline-flex min-h-12 cursor-pointer items-center justify-center gap-2 rounded-lg border border-violet-400/30 bg-violet-500 px-5 text-sm font-semibold text-white hover:bg-violet-400 disabled:opacity-50" disabled={!query || hunt.isPending}>
              <Search className="size-4" /> {hunt.isPending ? "Hunting…" : "Run hunt"}
            </button>
          </form>
          <div className="mt-3 flex flex-wrap items-center gap-2">
            <span className="text-[10px] uppercase tracking-wider text-slate-600">Saved hunts</span>
            {savedHunts.map((item) => (
              <button key={item.label} className="min-h-9 cursor-pointer rounded-md border border-slate-800 bg-slate-900/60 px-2.5 text-[10px] text-slate-400 transition hover:border-slate-600 hover:text-white" onClick={() => { setQuery(item.query); setTechnique(item.technique ?? ""); }}>
                {item.label}
              </button>
            ))}
          </div>
        </div>

        <div className="flex items-center justify-between border-b border-slate-800 px-5 py-3">
          <div className="flex items-center gap-2 text-xs text-slate-500">
            <Fingerprint className="size-4 text-emerald-400" />
            {hunt.data ? `${hunt.data.length} matching analyses` : "Awaiting query"}
          </div>
          {hunt.data?.length ? (
            <div className="flex gap-1">
              <button onClick={() => exportResults(hunt.data!, "csv")} className="inline-flex min-h-9 cursor-pointer items-center gap-1.5 rounded-md px-2 text-[10px] text-slate-500 hover:bg-slate-800 hover:text-white"><Download className="size-3" /> CSV</button>
              <button onClick={() => exportResults(hunt.data!, "json")} className="inline-flex min-h-9 cursor-pointer items-center gap-1.5 rounded-md px-2 text-[10px] text-slate-500 hover:bg-slate-800 hover:text-white"><Download className="size-3" /> JSON</button>
            </div>
          ) : null}
        </div>

        {hunt.isError && <div className="p-5 text-sm text-rose-300">{hunt.error.message}</div>}
        {hunt.data?.length ? (
          <div className="overflow-x-auto">
            <table className="w-full min-w-[780px] text-left">
              <thead className="border-b border-slate-800 bg-slate-950/30 text-[10px] uppercase tracking-wider text-slate-600">
                <tr><th className="px-5 py-3">Sample</th><th className="px-4 py-3">Severity</th><th className="px-4 py-3">Matched IOCs</th><th className="px-4 py-3">Techniques</th><th className="px-5 py-3">Pivot</th></tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {hunt.data.map((result) => (
                  <tr key={result.id} className="hover:bg-slate-800/30">
                    <td className="px-5 py-3.5"><Link to={`/analysis/${result.id}`} className="text-sm font-semibold text-slate-200 hover:text-violet-300">{result.filename}</Link><span className="mono mt-1 block text-[9px] text-slate-600">{result.id}</span></td>
                    <td className="px-4 py-3.5"><SeverityBadge severity={result.severity} /></td>
                    <td className="px-4 py-3.5"><div className="space-y-1">{result.matched_iocs.map((ioc) => <button key={ioc.value} onClick={() => { setQuery(`ioc:"${ioc.value}"`); }} className="mono block cursor-pointer text-[10px] text-emerald-300 hover:underline">{ioc.value}</button>)}</div></td>
                    <td className="px-4 py-3.5"><div className="flex flex-wrap gap-1">{result.techniques.map((item) => <span key={item.id} className="mono rounded border border-violet-500/20 bg-violet-500/10 px-1.5 py-0.5 text-[9px] text-violet-300">{item.id}</span>)}</div></td>
                    <td className="px-5 py-3.5"><Link to={`/analysis/${result.id}`} className="inline-flex min-h-9 items-center gap-1.5 rounded-md border border-slate-700 px-2 text-[10px] text-slate-400 hover:text-white">Open <Shield className="size-3" /></Link></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : (
          <div className="p-5"><EmptyState><Filter className="mx-auto mb-3 size-6" />Run an IOC or MITRE technique hunt to reveal matching samples and pivots.</EmptyState></div>
        )}
      </Card>
    </div>
  );
}
