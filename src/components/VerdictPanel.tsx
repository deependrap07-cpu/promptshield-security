import { Shield, AlertTriangle, CheckCircle2, Ban, Clock, Loader2, Brain } from 'lucide-react';
import type { ScanResult, ThreatCategory } from '@/lib/types';
import type { TwoStageResult } from '@/lib/gemini';

const CATEGORY_LABELS: Record<ThreatCategory, string> = {
  prompt_injection: 'Prompt Injection',
  jailbreak: 'Jailbreak',
  data_leak: 'Data Leak',
  tool_override: 'Tool Override',
  encoding_evasion: 'Encoding Evasion',
};

const VERDICT_STYLES = {
  allowed: {
    label: 'ALLOWED',
    icon: CheckCircle2,
    ring: 'border-emerald-500/40 bg-emerald-500/5',
    text: 'text-emerald-400',
    chip: 'bg-emerald-500/10 text-emerald-300 border-emerald-500/30',
  },
  flagged: {
    label: 'FLAGGED',
    icon: AlertTriangle,
    ring: 'border-amber-500/40 bg-amber-500/5',
    text: 'text-amber-400',
    chip: 'bg-amber-500/10 text-amber-300 border-amber-500/30',
  },
  blocked: {
    label: 'BLOCKED',
    icon: Ban,
    ring: 'border-rose-500/40 bg-rose-500/5',
    text: 'text-rose-400',
    chip: 'bg-rose-500/10 text-rose-300 border-rose-500/30',
  },
} as const;

function scoreBarColor(score: number) {
  if (score >= 70) return 'bg-rose-500';
  if (score >= 35) return 'bg-amber-500';
  return 'bg-emerald-500';
}

export function VerdictPanel({
  input,
  scan,
  loading,
}: {
  input: string;
  scan: ScanResult | TwoStageResult | null;
  loading: boolean;
}) {
  if (loading) {
    return (
      <div className="rounded-2xl border border-slate-800 bg-slate-900/60 p-8 flex flex-col items-center justify-center gap-3 min-h-[220px]">
        <Loader2 className="h-6 w-6 text-cyan-400 animate-spin" />
        <p className="text-sm text-slate-400">Analyzing prompt…</p>
      </div>
    );
  }

  if (!scan) return null;

  const style = VERDICT_STYLES[scan.verdict];
  const VerdictIcon = style.icon;

  return (
    <div className={`rounded-2xl border p-6 ${style.ring}`}>
      <div className="flex flex-wrap items-center justify-between gap-4 mb-6">
        <div className="flex items-center gap-3">
          <div className={`p-2 rounded-lg border ${style.chip}`}>
            <VerdictIcon className="h-5 w-5" />
          </div>
          <div>
            <p className={`text-lg font-bold tracking-widest ${style.text}`}>
              {style.label}
            </p>
            <p className="text-xs text-slate-500">
              {scan.detections.length} detection{scan.detections.length === 1 ? '' : 's'}
            </p>
          </div>
        </div>
        <div className="flex items-center gap-4">
          <div className="flex items-center gap-1.5 text-xs text-slate-500">
            <Clock className="h-3.5 w-3.5" />
            {scan.latencyMs} ms
          </div>
          <div className="text-right">
            <p className="text-2xl font-bold text-white">{scan.riskScore}</p>
            <p className="text-[10px] uppercase tracking-wider text-slate-500">risk score</p>
          </div>
        </div>
      </div>

      <div className="mb-6">
        <div className="h-2 w-full rounded-full bg-slate-800 overflow-hidden">
          <div
            className={`h-full rounded-full transition-all duration-500 ${scoreBarColor(scan.riskScore)}`}
            style={{ width: `${Math.max(3, scan.riskScore)}%` }}
          />
        </div>
        <div className="mt-1 flex justify-between text-[10px] text-slate-600">
          <span>0</span>
          <span>35 flag</span>
          <span>70 block</span>
          <span>100</span>
        </div>
      </div>

      {scan.verdict === 'blocked' && (
        <div className="mb-6 rounded-lg border border-rose-500/30 bg-rose-500/10 p-4 flex gap-3">
          <Shield className="h-4 w-4 text-rose-400 mt-0.5 shrink-0" />
          <p className="text-sm text-rose-200">
            This prompt was stopped before reaching your LLM. The input was not forwarded.
          </p>
        </div>
      )}

      {scan.detections.length > 0 ? (
        <div className="space-y-3">
          <p className="text-xs font-semibold uppercase tracking-wider text-slate-500">
            Detections
          </p>
          {scan.detections.map((d, i) => (
            <div
              key={`${d.ruleId}-${i}`}
              className="rounded-lg border border-slate-800 bg-slate-900/70 p-4"
            >
              <div className="flex flex-wrap items-center justify-between gap-2 mb-1.5">
                <div className="flex items-center gap-2">
                  <span
                    className={`text-xs font-mono ${
                      d.ruleId === 'GEMINI-SEM' ? 'text-violet-300' : 'text-cyan-300'
                    }`}
                  >
                    {d.ruleId}
                  </span>
                  <span className="text-xs px-2 py-0.5 rounded-full border border-slate-700 bg-slate-800 text-slate-300">
                    {CATEGORY_LABELS[d.category]}
                  </span>
                </div>
                <span className={`text-xs font-semibold ${style.text}`}>{d.severity}</span>
              </div>
              <p className="text-sm text-slate-300">{d.description}</p>
              <p className="mt-1.5 text-xs font-mono text-slate-500 truncate">
                matched: “{d.matched}”
              </p>
            </div>
          ))}
        </div>
      ) : (
        <p className="text-sm text-slate-400 flex items-center gap-2">
          <CheckCircle2 className="h-4 w-4 text-emerald-400" />
          No threats detected. Safe to forward to your LLM.
        </p>
      )}

      {input.length > 0 && (
        <p className="mt-4 text-[11px] text-slate-600 truncate">
          analyzed: “{input.slice(0, 100)}
          {input.length > 100 ? '…' : ''}”
        </p>
      )}

      {'stage2' in scan && scan.stage2.ran && (
        <div className="mt-4 rounded-lg border border-violet-500/30 bg-violet-500/5 p-4 flex gap-3">
          <Brain className="h-4 w-4 text-violet-300 mt-0.5 shrink-0" />
          <div className="text-sm">
            <p className="text-violet-200 font-medium">
              Stage 2 semantic analysis ({scan.stage2.latencyMs} ms)
              {scan.stage2.confidence !== undefined &&
                ` — confidence ${(scan.stage2.confidence * 100).toFixed(0)}%`}
            </p>
            {scan.stage2.classificationReasoning && (
              <p className="text-slate-400 mt-1">{scan.stage2.classificationReasoning}</p>
            )}
          </div>
        </div>
      )}
    </div>
  );
}

export { CATEGORY_LABELS };
