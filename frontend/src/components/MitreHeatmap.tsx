import { Card } from "./ui";

interface Technique {
  id: string;
  name: string;
  tactic: string;
  confidence: number;
}

const tactics = ["Execution", "Persistence", "Privilege Escalation", "Defense Evasion", "Discovery", "Command and Control"];

export function MitreHeatmap({ techniques }: { techniques: Technique[] }) {
  const byTactic = new Map(techniques.map((technique) => [technique.tactic, technique]));
  return (
    <Card className="overflow-hidden">
      <div className="flex items-center justify-between border-b border-slate-800 px-5 py-4">
        <div>
          <h2 className="text-sm font-semibold text-slate-100">MITRE ATT&CK matrix</h2>
          <p className="mt-0.5 text-xs text-slate-500">Confidence-weighted behavioral mapping</p>
        </div>
        <div className="flex items-center gap-2 text-[10px] text-slate-500">
          <span>Low</span>
          {[0.18, 0.35, 0.55, 0.78, 1].map((opacity) => (
            <span key={opacity} className="size-3 rounded-sm bg-violet-500" style={{ opacity }} />
          ))}
          <span>High</span>
        </div>
      </div>
      <div className="grid gap-px bg-slate-800 sm:grid-cols-2 xl:grid-cols-6" role="list" aria-label="MITRE ATT&CK technique confidence matrix">
        {tactics.map((tactic) => {
          const technique = byTactic.get(tactic);
          return (
            <div key={tactic} className="min-h-28 bg-[#081221] p-3" role="listitem">
              <div className="mb-3 min-h-7 text-[10px] font-bold uppercase tracking-wider text-slate-500">{tactic}</div>
              {technique ? (
                <div
                  className="rounded-md border border-violet-400/20 bg-violet-500/10 p-2.5"
                  style={{ boxShadow: `inset 0 0 24px rgb(139 92 246 / ${technique.confidence * 0.15})` }}
                  title={`${Math.round(technique.confidence * 100)}% confidence`}
                >
                  <span className="mono text-[10px] font-bold text-violet-300">{technique.id}</span>
                  <span className="mt-1 block text-xs leading-4 text-slate-200">{technique.name}</span>
                  <span className="mono mt-2 block text-[9px] text-slate-500">{Math.round(technique.confidence * 100)}% confidence</span>
                </div>
              ) : (
                <div className="rounded-md border border-dashed border-slate-800 p-3 text-center text-[10px] text-slate-700">No signal</div>
              )}
            </div>
          );
        })}
      </div>
    </Card>
  );
}
