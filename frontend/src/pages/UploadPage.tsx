import { useCallback, useEffect, useRef, useState } from "react";
import { useDropzone } from "react-dropzone";
import { Link } from "react-router-dom";
import {
  AlertTriangle,
  ArrowDown,
  ArrowUp,
  Check,
  ExternalLink,
  FileCode2,
  GripVertical,
  Pause,
  Play,
  RotateCcw,
  ShieldCheck,
  Trash2,
  UploadCloud,
  X,
} from "lucide-react";

import { api, parseProgress } from "../lib/api";
import { formatBytes, isPortableExecutable, normalizeProgressEvent } from "../lib/domain";
import type { AnalysisSummary, UiProgressEvent } from "../lib/domain";
import { Button, Card, SectionHeader, cn } from "../components/ui";

const MAX_SIZE = 50 * 1024 * 1024;

type QueuedFile = {
  id: string;
  file: File;
  state: "validating" | "ready" | "invalid" | "duplicate" | "uploading";
  error?: string;
  sha256?: string;
  analysis?: AnalysisSummary;
  progress?: UiProgressEvent;
};

async function sha256(file: File): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", await file.arrayBuffer());
  return [...new Uint8Array(digest)].map((value) => value.toString(16).padStart(2, "0")).join("");
}

export function UploadPage() {
  const [queue, setQueue] = useState<QueuedFile[]>([]);
  const [batchId, setBatchId] = useState<string>();
  const [paused, setPaused] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string>();
  const socketRef = useRef<WebSocket | null>(null);

  const validateFiles = useCallback(async (files: File[]) => {
    const capacity = Math.max(0, 20 - queue.length);
    const incoming: QueuedFile[] = files.slice(0, capacity).map((file) => ({
      id: crypto.randomUUID(),
      file,
      state: "validating",
    }));
    if (files.length > capacity) {
      setError(`Only ${capacity} additional ${capacity === 1 ? "file" : "files"} can be staged (20 maximum).`);
    }
    setQueue((current) => [...current, ...incoming]);
    const seenHashes = new Set(queue.flatMap((entry) => (entry.sha256 ? [entry.sha256] : [])));
    for (const item of incoming) {
      let patch: Partial<QueuedFile>;
      try {
        if (item.file.size > MAX_SIZE) throw new Error("Exceeds 50 MB limit");
        const header = new Uint8Array(await item.file.slice(0, 2).arrayBuffer());
        if (!isPortableExecutable(header)) throw new Error("Missing MZ portable executable signature");
        if (!/\.(exe|dll|sys|scr)$/i.test(item.file.name)) throw new Error("Unsupported PE extension");
        const digest = await sha256(item.file);
        const duplicate = seenHashes.has(digest);
        seenHashes.add(digest);
        patch = duplicate ? { state: "duplicate", sha256: digest, error: "Duplicate hash in this queue" } : { state: "ready", sha256: digest };
      } catch (reason) {
        patch = { state: "invalid", error: reason instanceof Error ? reason.message : "Validation failed" };
      }
      setQueue((current) => current.map((entry) => (entry.id === item.id ? { ...entry, ...patch } : entry)));
    }
  }, [queue]);

  const dropzone = useDropzone({
    onDrop: validateFiles,
    multiple: true,
    maxSize: MAX_SIZE,
    maxFiles: 20,
    noClick: false,
    noKeyboard: false,
  });

  const move = (index: number, delta: number) => {
    setQueue((current) => {
      const next = [...current];
      const target = index + delta;
      if (target < 0 || target >= next.length) return current;
      [next[index], next[target]] = [next[target], next[index]];
      if (batchId) {
        const ids = next.flatMap((entry) => (entry.analysis ? [entry.analysis.id] : []));
        if (ids.length) void api.reorderBatch(batchId, ids);
      }
      return next;
    });
  };

  const beginAnalysis = async () => {
    const ready = queue.filter((item) => item.state === "ready");
    if (!ready.length) return;
    setSubmitting(true);
    setError(undefined);
    try {
      const result = await api.upload(ready.map((item) => item.file));
      setBatchId(result.batch_id);
      setQueue((current) =>
        current.map((entry) => {
          const index = ready.findIndex((item) => item.id === entry.id);
          return index >= 0 ? { ...entry, state: "uploading", analysis: result.analyses[index] } : entry;
        }),
      );
      const socket = api.progressSocket(result.websocket_url);
      socketRef.current = socket;
      socket.onmessage = (event) => {
        const progress = normalizeProgressEvent(parseProgress(String(event.data)));
        setQueue((current) =>
          current.map((entry) => (entry.analysis?.id === progress.analysis_id ? { ...entry, progress } : entry)),
        );
      };
      socket.onerror = () => setError("Progress channel disconnected. Analysis may continue server-side.");
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Upload failed");
    } finally {
      setSubmitting(false);
    }
  };

  const togglePause = async () => {
    if (!batchId) return;
    const action = paused ? "resume" : "pause";
    await api.controlBatch(batchId, action);
    setPaused(!paused);
  };

  useEffect(() => () => socketRef.current?.close(), []);

  const readyCount = queue.filter((item) => item.state === "ready").length;
  const completedCount = queue.filter((item) => item.progress?.status === "complete").length;

  return (
    <div className="animate-enter space-y-6">
      <SectionHeader
        eyebrow="Static analysis queue"
        title="Batch sample analysis"
        description="Validate and submit PE files to the isolated analysis fabric. Raw binaries are never returned to the browser."
        action={
          <div className="mono flex items-center gap-2 rounded-lg border border-slate-800 bg-slate-900/60 px-3 py-2 text-[10px] text-slate-500">
            <ShieldCheck className="size-3.5 text-emerald-400" /> MAX 20 FILES · 50 MB EACH
          </div>
        }
      />

      <Card
        {...dropzone.getRootProps()}
        className={cn(
          "scanline relative cursor-pointer overflow-hidden border-dashed p-8 text-center transition duration-200 sm:p-12",
          dropzone.isDragActive ? "border-violet-400 bg-violet-500/[0.07] shadow-[0_0_40px_rgb(139_92_246/0.12)]" : "hover:border-slate-600 hover:bg-slate-900/40",
        )}
      >
        <input {...dropzone.getInputProps()} aria-label="Select PE files for analysis" />
        <div className="relative z-10 mx-auto grid size-16 place-items-center rounded-2xl border border-violet-400/20 bg-violet-500/10">
          <UploadCloud className="size-8 text-violet-300" aria-hidden="true" />
        </div>
        <h2 className="relative z-10 mt-5 text-lg font-semibold text-slate-100">{dropzone.isDragActive ? "Release files into the enclave" : "Drop PE samples here"}</h2>
        <p className="relative z-10 mt-2 text-sm text-slate-500">or click to browse · EXE, DLL, SYS, SCR</p>
        <div className="relative z-10 mt-5 flex flex-wrap justify-center gap-2 text-[10px] text-slate-600">
          <span className="rounded border border-slate-800 bg-slate-950/70 px-2 py-1">MZ signature check</span>
          <span className="rounded border border-slate-800 bg-slate-950/70 px-2 py-1">SHA-256 pre-check</span>
          <span className="rounded border border-slate-800 bg-slate-950/70 px-2 py-1">No execution in browser</span>
        </div>
      </Card>

      {error && (
        <div className="flex items-center gap-3 rounded-lg border border-rose-500/25 bg-rose-500/10 px-4 py-3 text-sm text-rose-200" role="alert">
          <AlertTriangle className="size-4 shrink-0" />
          {error}
          <button className="ml-auto cursor-pointer text-rose-300" onClick={() => setError(undefined)} aria-label="Dismiss error"><X className="size-4" /></button>
        </div>
      )}

      <Card className="overflow-hidden">
        <div className="flex flex-col gap-3 border-b border-slate-800 px-5 py-4 sm:flex-row sm:items-center sm:justify-between">
          <div>
            <h2 className="text-sm font-semibold text-slate-100">Analysis queue</h2>
            <p className="mt-1 text-xs text-slate-500">{queue.length ? `${queue.length} samples · ${readyCount} ready · ${completedCount} complete` : "No samples staged"}</p>
          </div>
          <div className="flex gap-2">
            {batchId && (
              <Button variant="secondary" onClick={togglePause}>
                {paused ? <Play className="size-4" /> : <Pause className="size-4" />} {paused ? "Resume" : "Pause"}
              </Button>
            )}
            <Button onClick={beginAnalysis} disabled={!readyCount || Boolean(batchId)} loading={submitting}>
              <ShieldCheck className="size-4" /> Analyze {readyCount || ""} {readyCount === 1 ? "sample" : "samples"}
            </Button>
          </div>
        </div>

        <div className="divide-y divide-slate-800/70">
          {queue.map((entry, index) => {
            const progress = entry.progress?.progress ?? (entry.state === "ready" ? 0 : entry.state === "uploading" ? 2 : 0);
            return (
              <div key={entry.id} className="grid gap-4 px-4 py-4 sm:grid-cols-[auto_minmax(0,1fr)_minmax(180px,.65fr)_auto] sm:items-center">
                <div className="flex items-center gap-2">
                  <GripVertical className="size-4 text-slate-700" aria-hidden="true" />
                  <div className={cn("grid size-10 place-items-center rounded-lg border", entry.state === "invalid" || entry.state === "duplicate" ? "border-rose-500/20 bg-rose-500/10" : "border-slate-700 bg-slate-900")}>
                    <FileCode2 className={cn("size-5", entry.state === "invalid" ? "text-rose-400" : "text-violet-300")} />
                  </div>
                </div>
                <div className="min-w-0">
                  <p className="truncate text-sm font-semibold text-slate-200">{entry.file.name}</p>
                  <div className="mono mt-1 flex flex-wrap gap-x-3 text-[9px] text-slate-600">
                    <span>{formatBytes(entry.file.size)}</span>
                    {entry.sha256 && <span className="truncate">SHA256 {entry.sha256.slice(0, 16)}…</span>}
                  </div>
                  {entry.error && <p className="mt-1 text-xs text-rose-300">{entry.error}</p>}
                </div>
                <div>
                  <div className="mb-2 flex items-center justify-between text-[10px]">
                    <span className="flex items-center gap-1.5 font-medium text-slate-400">
                      {entry.progress?.status === "complete" ? <Check className="size-3 text-emerald-400" /> : entry.state === "invalid" ? <AlertTriangle className="size-3 text-rose-400" /> : <span className={cn("size-1.5 rounded-full", entry.state === "uploading" ? "animate-pulse-soft bg-violet-400" : "bg-slate-600")} />}
                      {entry.progress?.message ?? entry.error ?? (entry.state === "ready" ? "Validated and ready" : entry.state)}
                    </span>
                    <span className="mono text-slate-500">{progress}%</span>
                  </div>
                  <div className="h-1.5 overflow-hidden rounded-full bg-slate-800" role="progressbar" aria-valuenow={progress} aria-valuemin={0} aria-valuemax={100}>
                    <div className={cn("h-full rounded-full transition-all duration-300", entry.progress?.status === "complete" ? "bg-emerald-400" : "bg-violet-500")} style={{ width: `${progress}%` }} />
                  </div>
                  {entry.progress && <p className="mono mt-1.5 text-[9px] text-slate-600">{entry.progress.fileLabel} · {entry.progress.toolLabel}</p>}
                </div>
                <div className="flex items-center justify-end gap-1">
                  {entry.progress?.status === "complete" && entry.analysis && (
                    <Link className="grid size-9 place-items-center rounded-md text-emerald-400 hover:bg-emerald-500/10" to={`/analysis/${entry.analysis.id}`} aria-label={`Open analysis details for ${entry.file.name}`}><ExternalLink className="size-4" /></Link>
                  )}
                  <button className="grid size-9 cursor-pointer place-items-center rounded-md text-slate-600 hover:bg-slate-800 hover:text-white disabled:opacity-20" onClick={() => move(index, -1)} disabled={index === 0} aria-label={`Move ${entry.file.name} up`}><ArrowUp className="size-4" /></button>
                  <button className="grid size-9 cursor-pointer place-items-center rounded-md text-slate-600 hover:bg-slate-800 hover:text-white disabled:opacity-20" onClick={() => move(index, 1)} disabled={index === queue.length - 1} aria-label={`Move ${entry.file.name} down`}><ArrowDown className="size-4" /></button>
                  <button className="grid size-9 cursor-pointer place-items-center rounded-md text-slate-600 hover:bg-rose-500/10 hover:text-rose-300 disabled:opacity-20" onClick={() => setQueue((current) => current.filter((item) => item.id !== entry.id))} disabled={Boolean(batchId)} aria-label={`Remove ${entry.file.name}`}><Trash2 className="size-4" /></button>
                </div>
              </div>
            );
          })}
          {!queue.length && (
            <div className="flex flex-col items-center px-5 py-12 text-slate-600">
              <RotateCcw className="mb-3 size-6" />
              <p className="text-sm">Validated samples will appear here.</p>
              <p className="mt-1 text-xs">Use Ctrl+U from anywhere to return to this queue.</p>
            </div>
          )}
        </div>
      </Card>
    </div>
  );
}
