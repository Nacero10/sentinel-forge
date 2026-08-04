import type { ButtonHTMLAttributes, HTMLAttributes, PropsWithChildren } from "react";
import { LoaderCircle } from "lucide-react";

import type { Severity } from "../lib/domain";

export function cn(...parts: Array<string | false | null | undefined>): string {
  return parts.filter(Boolean).join(" ");
}

export function Card({ className, ...props }: HTMLAttributes<HTMLDivElement>) {
  return <div className={cn("panel rounded-xl", className)} {...props} />;
}

export function Button({
  className,
  variant = "primary",
  loading,
  children,
  disabled,
  ...props
}: ButtonHTMLAttributes<HTMLButtonElement> & {
  variant?: "primary" | "secondary" | "ghost" | "danger";
  loading?: boolean;
}) {
  const styles = {
    primary: "border-violet-400/30 bg-violet-500 text-white hover:bg-violet-400 shadow-[0_0_24px_rgb(139_92_246/0.18)]",
    secondary: "border-slate-700 bg-slate-900/80 text-slate-200 hover:border-slate-500 hover:bg-slate-800",
    ghost: "border-transparent bg-transparent text-slate-400 hover:bg-slate-800/70 hover:text-white",
    danger: "border-rose-400/30 bg-rose-500/10 text-rose-300 hover:bg-rose-500/20",
  };
  return (
    <button
      className={cn(
        "inline-flex min-h-10 cursor-pointer items-center justify-center gap-2 rounded-lg border px-3.5 py-2 text-sm font-semibold transition duration-200 disabled:cursor-not-allowed disabled:opacity-50",
        styles[variant],
        className,
      )}
      {...props}
      disabled={disabled || loading}
    >
      {loading && <LoaderCircle className="size-4 animate-spin" aria-hidden="true" />}
      {children}
    </button>
  );
}

export function SeverityBadge({ severity }: { severity: Severity }) {
  const styles: Record<Severity, string> = {
    safe: "border-emerald-500/25 bg-emerald-500/10 text-emerald-300",
    suspicious: "border-amber-500/25 bg-amber-500/10 text-amber-300",
    malicious: "border-rose-500/25 bg-rose-500/10 text-rose-300",
    critical: "border-rose-400/40 bg-rose-500/15 text-rose-200 shadow-[0_0_18px_rgb(244_63_94/0.14)]",
  };
  return (
    <span className={cn("inline-flex items-center gap-1.5 rounded-full border px-2 py-0.5 text-[11px] font-bold uppercase tracking-[0.12em]", styles[severity])}>
      <span className="size-1.5 rounded-full bg-current" aria-hidden="true" />
      {severity}
    </span>
  );
}

export function StatusBadge({ status }: { status: string }) {
  const active = status === "analyzing" || status === "running";
  return (
    <span className="inline-flex items-center gap-1.5 text-xs font-medium text-slate-400">
      <span
        className={cn("size-1.5 rounded-full", active ? "animate-pulse-soft bg-violet-400" : status === "complete" ? "bg-emerald-400" : "bg-slate-500")}
        aria-hidden="true"
      />
      {status}
    </span>
  );
}

export function SectionHeader({
  eyebrow,
  title,
  description,
  action,
}: {
  eyebrow?: string;
  title: string;
  description?: string;
  action?: React.ReactNode;
}) {
  return (
    <div className="flex flex-col gap-3 sm:flex-row sm:items-end sm:justify-between">
      <div>
        {eyebrow && <p className="mono mb-1 text-[10px] font-semibold uppercase tracking-[0.22em] text-violet-400">{eyebrow}</p>}
        <h1 className="text-2xl font-semibold tracking-tight text-white lg:text-[28px]">{title}</h1>
        {description && <p className="mt-1 max-w-3xl text-sm leading-6 text-slate-400">{description}</p>}
      </div>
      {action}
    </div>
  );
}

export function EmptyState({ children }: PropsWithChildren) {
  return <div className="rounded-lg border border-dashed border-slate-700 px-5 py-10 text-center text-sm text-slate-500">{children}</div>;
}

export function Skeleton({ className }: { className?: string }) {
  return <div className={cn("animate-pulse rounded-md bg-slate-800", className)} aria-hidden="true" />;
}
