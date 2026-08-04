import { useMemo, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { Link } from "react-router-dom";
import {
  Activity,
  ArrowUpRight,
  Clock3,
  FileCode2,
  Filter,
  Fingerprint,
  ShieldAlert,
  TrendingUp,
} from "lucide-react";
import {
  Area,
  AreaChart,
  CartesianGrid,
  Legend,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";

import { api } from "../lib/api";
import type { AnalysisSummary, Severity } from "../lib/domain";
import { formatBytes, severityOrder } from "../lib/domain";
import { useUiStore } from "../store/ui";
import { Card, EmptyState, SectionHeader, SeverityBadge, Skeleton, StatusBadge, cn } from "../components/ui";

const statsConfig = [
  { key: "total_samples", label: "Total samples", icon: FileCode2, accent: "text-violet-300", delta: "+18.2%" },
  { key: "threats_detected", label: "Threats detected", icon: ShieldAlert, accent: "text-rose-300", delta: "+7 today" },
  { key: "avg_analysis_time", label: "Avg analysis time", icon: Clock3, accent: "text-amber-300", delta: "-8.4%" },
  { key: "active_iocs", label: "Active IOCs", icon: Fingerprint, accent: "text-emerald-300", delta: "+23 new" },
] as const;

function ThreatTrend({ data }: { data: Array<Record<string, string | number>> }) {
  return (
    <Card className="min-h-[340px] p-5">
      <div className="mb-5 flex items-center justify-between">
        <div>
          <h2 className="text-sm font-semibold text-slate-100">Threat activity</h2>
          <p className="mt-1 text-xs text-slate-500">Samples analyzed by severity · 7 days</p>
        </div>
        <span className="mono rounded border border-slate-700 bg-slate-900 px-2 py-1 text-[9px] uppercase tracking-wider text-slate-500">UTC+1</span>
      </div>
      <div className="h-[250px]" role="img" aria-label="Threat activity trend. Critical and malicious samples increased over the last seven days.">
        <ResponsiveContainer width="100%" height="100%">
          <AreaChart data={data} margin={{ top: 8, right: 8, left: -18, bottom: 0 }}>
            <defs>
              {[
                ["critical", "#fb7185"],
                ["malicious", "#f43f5e"],
                ["suspicious", "#f59e0b"],
                ["safe", "#10b981"],
              ].map(([name, color]) => (
                <linearGradient key={name} id={`fill-${name}`} x1="0" y1="0" x2="0" y2="1">
                  <stop offset="5%" stopColor={color} stopOpacity={0.26} />
                  <stop offset="95%" stopColor={color} stopOpacity={0} />
                </linearGradient>
              ))}
            </defs>
            <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" vertical={false} />
            <XAxis dataKey="date" stroke="#64748b" fontSize={10} tickLine={false} axisLine={false} />
            <YAxis stroke="#64748b" fontSize={10} tickLine={false} axisLine={false} allowDecimals={false} />
            <Tooltip
              contentStyle={{ background: "#07101f", border: "1px solid #334155", borderRadius: 8, fontSize: 12 }}
              labelStyle={{ color: "#f8fafc", marginBottom: 6 }}
            />
            <Legend wrapperStyle={{ fontSize: 10, color: "#94a3b8" }} />
            <Area type="monotone" dataKey="critical" stroke="#fb7185" fill="url(#fill-critical)" strokeWidth={2} />
            <Area type="monotone" dataKey="malicious" stroke="#f43f5e" fill="url(#fill-malicious)" strokeWidth={2} strokeDasharray="5 3" />
            <Area type="monotone" dataKey="suspicious" stroke="#f59e0b" fill="url(#fill-suspicious)" strokeWidth={1.5} />
            <Area type="monotone" dataKey="safe" stroke="#10b981" fill="url(#fill-safe)" strokeWidth={1.5} strokeDasharray="2 3" />
          </AreaChart>
        </ResponsiveContainer>
      </div>
    </Card>
  );
}

function RecentAnalyses({ analyses }: { analyses: AnalysisSummary[] }) {
  const [severity, setSeverity] = useState<Severity | "all">("all");
  const [sortDesc, setSortDesc] = useState(true);
  const filtered = useMemo(
    () =>
      analyses
        .filter((item) => severity === "all" || item.severity === severity)
        .sort((a, b) => (sortDesc ? severityOrder[b.severity] - severityOrder[a.severity] : severityOrder[a.severity] - severityOrder[b.severity])),
    [analyses, severity, sortDesc],
  );
  return (
    <Card className="overflow-hidden">
      <div className="flex flex-col gap-3 border-b border-slate-800 px-5 py-4 sm:flex-row sm:items-center sm:justify-between">
        <div>
          <h2 className="text-sm font-semibold text-slate-100">Recent analyses</h2>
          <p className="mt-1 text-xs text-slate-500">Latest files processed across the enclave</p>
        </div>
        <div className="flex gap-2">
          <label className="sr-only" htmlFor="severity-filter">Filter by severity</label>
          <select
            id="severity-filter"
            value={severity}
            onChange={(event) => setSeverity(event.target.value as Severity | "all")}
            className="min-h-10 cursor-pointer rounded-lg border border-slate-700 bg-slate-950 px-3 text-xs text-slate-300"
          >
            <option value="all">All severities</option>
            <option value="critical">Critical</option>
            <option value="malicious">Malicious</option>
            <option value="suspicious">Suspicious</option>
            <option value="safe">Safe</option>
          </select>
          <button
            className="min-h-10 cursor-pointer rounded-lg border border-slate-700 bg-slate-950 px-3 text-slate-400 hover:text-white"
            onClick={() => setSortDesc((value) => !value)}
            aria-label="Toggle severity sort"
          >
            <Filter className="size-4" />
          </button>
        </div>
      </div>
      <div className="overflow-x-auto">
        <table className="w-full min-w-[760px] text-left">
          <thead className="border-b border-slate-800 bg-slate-950/35 text-[10px] uppercase tracking-[0.13em] text-slate-600">
            <tr>
              <th className="px-5 py-3 font-semibold">Sample</th>
              <th className="px-4 py-3 font-semibold">Severity</th>
              <th className="px-4 py-3 font-semibold">Score</th>
              <th className="px-4 py-3 font-semibold">IOCs</th>
              <th className="px-4 py-3 font-semibold">Runtime</th>
              <th className="px-4 py-3 font-semibold">Status</th>
              <th className="px-5 py-3"><span className="sr-only">Open</span></th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-800/80">
            {filtered.map((analysis, index) => (
              <tr key={analysis.id} className={cn("group transition hover:bg-slate-800/35", index % 2 === 1 && "bg-slate-950/18")}>
                <td className="px-5 py-3.5">
                  <Link to={`/analysis/${analysis.id}`} className="block max-w-xs truncate text-sm font-semibold text-slate-200 hover:text-violet-300">
                    {analysis.filename}
                  </Link>
                  <span className="mono mt-1 block text-[10px] text-slate-600">{analysis.id} · {formatBytes(analysis.size)}</span>
                </td>
                <td className="px-4 py-3.5"><SeverityBadge severity={analysis.severity} /></td>
                <td className="mono px-4 py-3.5 text-sm font-bold text-slate-200">{analysis.threat_score}</td>
                <td className="mono px-4 py-3.5 text-xs text-slate-400">{analysis.ioc_count}</td>
                <td className="mono px-4 py-3.5 text-xs text-slate-400">{analysis.analysis_time?.toFixed(1) ?? "—"}s</td>
                <td className="px-4 py-3.5"><StatusBadge status={analysis.status} /></td>
                <td className="px-5 py-3.5">
                  <Link to={`/analysis/${analysis.id}`} className="grid size-8 place-items-center rounded-md text-slate-600 transition hover:bg-slate-800 hover:text-white" aria-label={`Open ${analysis.filename}`}>
                    <ArrowUpRight className="size-4" />
                  </Link>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      {filtered.length === 0 && <div className="p-5"><EmptyState>No analyses match this severity.</EmptyState></div>}
    </Card>
  );
}

export function DashboardPage() {
  const role = useUiStore((state) => state.viewerRole);
  const stats = useQuery({ queryKey: ["dashboard", role], queryFn: api.dashboard, refetchInterval: 30_000 });
  const analyses = useQuery({ queryKey: ["analyses", "recent"], queryFn: () => api.analyses("per_page=12") });

  return (
    <div className="animate-enter space-y-6">
      <SectionHeader
        eyebrow="Threat operations center"
        title={role === "manager" ? "Executive threat posture" : "Analysis operations"}
        description={role === "manager" ? "Consolidated malware volume, risk, and response performance." : "Monitor static-analysis workloads, triage findings, and pivot into active indicators."}
        action={
          <Link to="/upload" className="inline-flex min-h-10 items-center gap-2 rounded-lg border border-violet-400/30 bg-violet-500 px-4 text-sm font-semibold text-white shadow-[0_0_24px_rgb(139_92_246/0.18)] transition hover:bg-violet-400">
            Analyze samples <ArrowUpRight className="size-4" />
          </Link>
        }
      />

      <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
        {statsConfig.map(({ key, label, icon: Icon, accent, delta }, index) => {
          const value = stats.data?.[key];
          const formatted = key === "avg_analysis_time" && typeof value === "number" ? `${value.toFixed(1)}s` : value;
          return (
            <Card key={key} className="group relative overflow-hidden p-4 transition duration-200 hover:-translate-y-0.5 hover:border-slate-600" style={{ animationDelay: `${index * 45}ms` }}>
              <div className="absolute right-0 top-0 size-24 bg-gradient-to-bl from-violet-500/[0.055] to-transparent" />
              <div className="flex items-center justify-between">
                <span className="text-xs font-medium text-slate-500">{label}</span>
                <Icon className={cn("size-[18px]", accent)} aria-hidden="true" />
              </div>
              {stats.isLoading ? <Skeleton className="mt-5 h-8 w-24" /> : <div className="mono mt-4 text-3xl font-bold tracking-tight text-white">{formatted ?? "—"}</div>}
              <div className="mt-2 flex items-center gap-1.5 text-[10px] text-slate-500">
                <TrendingUp className="size-3 text-emerald-400" aria-hidden="true" />
                <span className="text-emerald-400">{delta}</span>
                <span>vs prior period</span>
              </div>
            </Card>
          );
        })}
      </div>

      <div className="grid gap-4 xl:grid-cols-[minmax(0,1.65fr)_minmax(320px,.75fr)]">
        <ThreatTrend data={stats.data?.trend ?? []} />
        <Card className="min-h-[340px] overflow-hidden">
          <div className="border-b border-slate-800 px-5 py-4">
            <div className="flex items-center gap-2">
              <Activity className="size-4 text-violet-400" />
              <h2 className="text-sm font-semibold text-slate-100">Live activity</h2>
            </div>
            <p className="mt-1 text-xs text-slate-500">Analyst and engine events</p>
          </div>
          <div className="divide-y divide-slate-800/70">
            {(stats.data?.activity ?? []).slice(0, 5).map((event) => (
              <div key={event.id} className="flex gap-3 px-5 py-3.5">
                <span className="mt-1.5 size-2 shrink-0 rounded-full bg-emerald-400 shadow-[0_0_8px_rgb(16_185_129/0.7)]" />
                <div className="min-w-0">
                  <p className="text-xs leading-5 text-slate-400">
                    <span className="font-semibold text-slate-200">{event.actor}</span> {event.action}{" "}
                    <span className="mono text-slate-300">{event.target}</span>
                  </p>
                  <p className="mono mt-1 text-[9px] text-slate-600">{new Date(event.time).toLocaleString()}</p>
                </div>
              </div>
            ))}
            {stats.isLoading && [1, 2, 3, 4].map((item) => <Skeleton key={item} className="mx-5 my-4 h-10" />)}
          </div>
        </Card>
      </div>

      {analyses.isError ? (
        <Card className="p-5 text-sm text-rose-300">Could not load recent analyses. Confirm the API is running on port 8000.</Card>
      ) : analyses.isLoading ? (
        <Skeleton className="h-80 w-full" />
      ) : (
        <RecentAnalyses analyses={analyses.data ?? []} />
      )}
    </div>
  );
}
