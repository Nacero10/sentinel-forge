import { ShieldAlert } from "lucide-react";

import { classifyThreatScore } from "../lib/domain";
import { cn } from "./ui";

export function ThreatGauge({ score, size = "large" }: { score: number; size?: "large" | "small" }) {
  const severity = classifyThreatScore(score);
  const color = {
    safe: "#10b981",
    suspicious: "#f59e0b",
    malicious: "#f43f5e",
    critical: "#fb7185",
  }[severity];
  const radius = 54;
  const circumference = 2 * Math.PI * radius;
  const dash = circumference * 0.75;
  const progress = dash * (score / 100);
  return (
    <div className={cn("relative", size === "large" ? "size-44" : "size-28")} role="img" aria-label={`Threat score ${score} out of 100, ${severity}`}>
      <svg className="size-full -rotate-[225deg]" viewBox="0 0 128 128" aria-hidden="true">
        <circle cx="64" cy="64" r={radius} fill="none" stroke="#172033" strokeWidth="8" strokeDasharray={`${dash} ${circumference}`} strokeLinecap="round" />
        <circle
          cx="64"
          cy="64"
          r={radius}
          fill="none"
          stroke={color}
          strokeWidth="8"
          strokeDasharray={`${progress} ${circumference}`}
          strokeLinecap="round"
          className="drop-shadow-[0_0_7px_var(--gauge-color)] transition-all duration-700"
          style={{ "--gauge-color": color } as React.CSSProperties}
        />
      </svg>
      <div className="absolute inset-0 flex flex-col items-center justify-center">
        <ShieldAlert className={cn("mb-1", size === "large" ? "size-5" : "size-4")} style={{ color }} />
        <span className={cn("mono font-bold text-white", size === "large" ? "text-4xl" : "text-2xl")}>{score}</span>
        <span className="text-[9px] font-bold uppercase tracking-[0.16em] text-slate-500">Threat score</span>
      </div>
    </div>
  );
}
