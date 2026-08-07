import { useMemo, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import * as Tabs from "@radix-ui/react-tabs";
import { Link, useParams } from "react-router-dom";
import {
  ArrowLeft,
  Check,
  ChevronDown,
  Copy,
  Download,
  ExternalLink,
  FileCode2,
  Search,
  ShieldAlert,
} from "lucide-react";

import { api } from "../lib/api";
import { formatBytes } from "../lib/domain";
import { formatToolValue } from "../lib/tool-results";
import { MitreHeatmap } from "../components/MitreHeatmap";
import { EvidencePanel } from "../components/EvidencePanel";
import { ThreatGauge } from "../components/ThreatGauge";
import { Button, Card, SectionHeader, SeverityBadge, Skeleton, cn } from "../components/ui";

function CopyButton({ value, label = "Copy" }: { value: string; label?: string }) {
  const [copied, setCopied] = useState(false);
  const copy = async () => {
    await navigator.clipboard.writeText(value);
    setCopied(true);
    window.setTimeout(() => setCopied(false), 1400);
  };
  return (
    <button onClick={copy} className="inline-flex min-h-9 cursor-pointer items-center gap-1.5 rounded-md px-2 text-[10px] font-semibold text-slate-500 hover:bg-slate-800 hover:text-white" aria-label={`${label}: ${value}`}>
      {copied ? <Check className="size-3 text-emerald-400" /> : <Copy className="size-3" />} {copied ? "Copied" : label}
    </button>
  );
}

function HashRow({ label, value }: { label: string; value?: string }) {
  return (
    <div className="grid gap-2 border-b border-slate-800/70 py-2.5 last:border-0 sm:grid-cols-[70px_minmax(0,1fr)_auto] sm:items-center">
      <span className="mono text-[9px] font-bold uppercase tracking-wider text-slate-600">{label}</span>
      <span className="mono break-all text-[10px] text-slate-300">{value ?? "Unavailable"}</span>
      {value && <CopyButton value={value} />}
    </div>
  );
}

const tabClass = "min-h-10 cursor-pointer border-b-2 border-transparent px-3 text-xs font-semibold text-slate-500 transition hover:text-slate-200 data-[state=active]:border-violet-400 data-[state=active]:text-violet-300";

export function AnalysisDetailPage() {
  const { id = "an-001" } = useParams();
  const analysis = useQuery({ queryKey: ["analysis", id], queryFn: () => api.analysis(id) });
  const [stringQuery, setStringQuery] = useState("");
  const data = analysis.data;
  const strings = useMemo(
    () => (data?.strings ?? []).filter((value) => value.toLowerCase().includes(stringQuery.toLowerCase())),
    [data?.strings, stringQuery],
  );

  if (analysis.isLoading) return <Skeleton className="h-[720px] w-full" />;
  if (analysis.isError || !data) {
    return <Card className="p-8 text-center text-sm text-rose-300">Analysis could not be loaded. <Link className="text-violet-300" to="/dashboard">Return to dashboard</Link>.</Card>;
  }

  return (
    <div className="animate-enter space-y-5">
      <Link to="/dashboard" className="inline-flex items-center gap-2 text-xs font-medium text-slate-500 hover:text-white">
        <ArrowLeft className="size-4" /> Back to operations
      </Link>
      <SectionHeader
        eyebrow={`Analysis ${data.id}`}
        title={data.filename}
        description={`${data.file_type} · ${formatBytes(data.size)} · Completed ${new Date(data.completed_at ?? data.submitted_at).toLocaleString()}`}
        action={
          <div className="group relative">
            <Button variant="secondary"><Download className="size-4" /> Download report <ChevronDown className="size-3" /></Button>
            <div className="invisible absolute right-0 top-full z-10 mt-1 w-48 rounded-lg border border-slate-700 bg-slate-900 p-1 opacity-0 shadow-2xl transition group-focus-within:visible group-focus-within:opacity-100 group-hover:visible group-hover:opacity-100">
              {(["json", "pdf", "stix2"] as const).map((format) => (
                <a key={format} href={api.reportUrl(data.id, format)} className="flex min-h-10 items-center justify-between rounded-md px-3 text-xs text-slate-300 hover:bg-slate-800">
                  {format === "pdf" ? "Palo Alto-style PDF" : format.toUpperCase()} <ExternalLink className="size-3 text-slate-600" />
                </a>
              ))}
            </div>
          </div>
        }
      />

      <div className={`severity-${data.severity} grid gap-4 xl:grid-cols-[minmax(0,1.55fr)_330px]`}>
        <Card className="severity-edge p-5">
          <div className="mb-4 flex items-center gap-3">
            <div className="grid size-11 place-items-center rounded-lg border border-slate-700 bg-slate-900"><FileCode2 className="size-5 text-violet-300" /></div>
            <div>
              <div className="flex items-center gap-2"><h2 className="text-sm font-semibold text-white">File identity</h2><SeverityBadge severity={data.severity} /></div>
              <p className="mt-1 text-xs text-slate-500">Entropy {data.entropy?.toFixed(2) ?? "pending"} · {data.ioc_count} indicators · {data.analysis_time?.toFixed(1)}s runtime</p>
            </div>
          </div>
          <HashRow label="MD5" value={data.hashes.md5} />
          <HashRow label="SHA1" value={data.hashes.sha1} />
          <HashRow label="SHA256" value={data.hashes.sha256} />
          <HashRow label="SSDEEP" value={data.hashes.ssdeep} />
        </Card>
        <Card className="flex items-center justify-center p-4">
          <ThreatGauge score={data.threat_score} />
        </Card>
      </div>

      <Card className="overflow-hidden">
        <div className="border-b border-slate-800 px-5 py-4">
          <div className="flex items-center justify-between">
            <div>
              <h2 className="text-sm font-semibold text-slate-100">Extracted indicators</h2>
              <p className="mt-1 text-xs text-slate-500">Network and host artifacts normalized across all engines</p>
            </div>
            <span className="mono text-[10px] text-slate-600">{data.iocs.length} ACTIVE</span>
          </div>
        </div>
        <div className="grid divide-y divide-slate-800/70 sm:grid-cols-2 sm:divide-x sm:divide-y-0 xl:grid-cols-5">
          {["ip", "domain", "url", "registry", "mutex"].map((type) => {
            const matches = data.iocs.filter((ioc) => ioc.type === type);
            return (
              <div key={type} className="min-w-0 p-4">
                <div className="mb-3 flex items-center justify-between">
                  <span className="text-[10px] font-bold uppercase tracking-wider text-slate-500">{type === "ip" ? "IP addresses" : `${type}s`}</span>
                  <span className="mono text-[9px] text-slate-700">{matches.length}</span>
                </div>
                {matches.length ? matches.map((ioc) => (
                  <div key={ioc.value} className="group mb-2 rounded-md border border-slate-800 bg-slate-950/45 p-2">
                    <p className="mono break-all text-[10px] leading-4 text-slate-300">{ioc.value}</p>
                    <div className="mt-1 flex items-center justify-between">
                      <span className="text-[9px] uppercase text-amber-400">{ioc.confidence}</span>
                      <CopyButton value={ioc.value} label="" />
                    </div>
                  </div>
                )) : <p className="text-[10px] text-slate-700">No artifacts</p>}
              </div>
            );
          })}
        </div>
      </Card>

      <MitreHeatmap techniques={data.mitre_techniques} />

      <Card className="overflow-hidden">
        <Tabs.Root defaultValue="tools">
          <Tabs.List className="flex overflow-x-auto border-b border-slate-800 px-2" aria-label="Analysis result sections">
            <Tabs.Trigger value="tools" className={tabClass}>Tool results</Tabs.Trigger>
            <Tabs.Trigger value="evidence" className={tabClass}>Correlated evidence</Tabs.Trigger>
            <Tabs.Trigger value="strings" className={tabClass}>Strings</Tabs.Trigger>
            <Tabs.Trigger value="imports" className={tabClass}>Imports / exports</Tabs.Trigger>
            <Tabs.Trigger value="sections" className={tabClass}>PE sections</Tabs.Trigger>
          </Tabs.List>

          <Tabs.Content value="tools" className="p-5 outline-none">
            <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-3">
              {Object.entries(data.tool_results).map(([tool, result]) => (
                <div key={tool} className="rounded-lg border border-slate-800 bg-slate-950/35 p-4 transition hover:border-slate-600">
                  <div className="flex items-center justify-between">
                    <span className="mono text-xs font-bold uppercase tracking-wider text-violet-300">{tool}</span>
                    <span className={`flex items-center gap-1 text-[10px] ${result.status === "complete" ? "text-emerald-400" : result.status === "unavailable" ? "text-amber-400" : "text-rose-400"}`}>
                      <Check className="size-3" /> {String(result.status ?? "unknown")}
                    </span>
                  </div>
                  <div className="mt-3 space-y-2">
                    {Object.entries(result).filter(([key]) => key !== "status").map(([key, value]) => (
                      <div key={key} className="grid gap-1 text-[11px]"><span className="text-slate-600">{key.replaceAll("_", " ")}</span><pre className="mono max-h-52 overflow-auto whitespace-pre-wrap break-all rounded bg-slate-900/70 p-2 text-slate-300">{formatToolValue(value)}</pre></div>
                    ))}
                  </div>
                </div>
              ))}
            </div>
          </Tabs.Content>

          <Tabs.Content value="evidence" className="p-5 outline-none">
            <EvidencePanel
              capabilities={data.capabilities ?? []}
              detections={data.detections ?? []}
              correlations={data.correlations ?? []}
              limitations={data.limitations ?? []}
              peHeaders={data.pe_headers ?? {}}
              overlay={data.overlay ?? null}
            />
          </Tabs.Content>

          <Tabs.Content value="strings" className="outline-none">
            <div className="border-b border-slate-800 p-4">
              <label className="relative block max-w-xl">
                <span className="sr-only">Search extracted strings</span>
                <Search className="absolute left-3 top-1/2 size-4 -translate-y-1/2 text-slate-600" />
                <input value={stringQuery} onChange={(event) => setStringQuery(event.target.value)} placeholder="Search strings or enter a regular expression…" className="min-h-10 w-full rounded-lg border border-slate-700 bg-slate-950 pl-9 pr-3 text-xs text-slate-200 placeholder:text-slate-600" />
              </label>
            </div>
            <div className="max-h-[420px] divide-y divide-slate-800/60 overflow-y-auto">
              {strings.map((value, index) => {
                const suspicious = /(https?:|CreateRemoteThread|CurrentVersion\\Run|mutex|WinHttp)/i.test(value);
                return (
                  <div key={`${value}-${index}`} className={cn("grid grid-cols-[48px_minmax(0,1fr)_auto] items-center px-4 py-2.5", suspicious && "bg-rose-500/[0.035]")}>
                    <span className="mono text-[9px] text-slate-700">{String(index + 1).padStart(4, "0")}</span>
                    <code className={cn("break-all text-[11px]", suspicious ? "text-rose-300" : "text-slate-400")}>{value}</code>
                    <CopyButton value={value} label="" />
                  </div>
                );
              })}
            </div>
          </Tabs.Content>

          <Tabs.Content value="imports" className="overflow-x-auto outline-none">
            <table className="w-full min-w-[680px] text-left">
              <thead className="border-b border-slate-800 bg-slate-950/35 text-[10px] uppercase tracking-wider text-slate-600">
                <tr><th className="px-5 py-3">Library</th><th className="px-5 py-3">Function</th><th className="px-5 py-3">Category</th><th className="px-5 py-3">Risk</th></tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {data.imports.map((entry) => (
                  <tr key={`${entry.library}-${entry.function}`} className={cn(entry.risk === "high" && "bg-rose-500/[0.035]")}>
                    <td className="mono px-5 py-3 text-xs text-slate-400">{entry.library}</td>
                    <td className="mono px-5 py-3 text-xs font-semibold text-slate-200">{entry.function}</td>
                    <td className="px-5 py-3 text-xs capitalize text-slate-500">{entry.category}</td>
                    <td className="px-5 py-3"><span className={cn("rounded border px-2 py-0.5 text-[10px] uppercase", entry.risk === "high" ? "border-rose-500/25 bg-rose-500/10 text-rose-300" : "border-amber-500/25 bg-amber-500/10 text-amber-300")}>{entry.risk}</span></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </Tabs.Content>

          <Tabs.Content value="sections" className="overflow-x-auto outline-none">
            <table className="w-full min-w-[620px] text-left">
              <thead className="border-b border-slate-800 bg-slate-950/35 text-[10px] uppercase tracking-wider text-slate-600">
                <tr><th className="px-5 py-3">Section</th><th className="px-5 py-3">Size</th><th className="px-5 py-3">Entropy</th><th className="px-5 py-3">Flags</th><th className="px-5 py-3">Assessment</th></tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {data.sections.map((section) => (
                  <tr key={section.name} className={section.suspicious ? "bg-rose-500/[0.04]" : ""}>
                    <td className="mono px-5 py-3 text-xs font-bold text-violet-300">{section.name}</td>
                    <td className="mono px-5 py-3 text-xs text-slate-400">{formatBytes(section.size)}</td>
                    <td className="px-5 py-3"><div className="flex items-center gap-3"><span className="mono w-8 text-xs text-slate-300">{section.entropy}</span><div className="h-1.5 w-24 rounded-full bg-slate-800"><div className={cn("h-full rounded-full", section.entropy > 7.2 ? "bg-rose-400" : "bg-violet-400")} style={{ width: `${section.entropy / 8 * 100}%` }} /></div></div></td>
                    <td className="mono px-5 py-3 text-xs text-slate-400">{section.flags}</td>
                    <td className="px-5 py-3 text-xs">{section.suspicious ? <span className="inline-flex items-center gap-1 text-rose-300"><ShieldAlert className="size-3" /> Packed / RWX</span> : <span className="text-emerald-400">Expected</span>}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </Tabs.Content>
        </Tabs.Root>
      </Card>
    </div>
  );
}
