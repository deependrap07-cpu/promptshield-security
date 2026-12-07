import { useState } from 'react';
import {
  Target,
  Play,
  Gauge,
  ShieldCheck,
  ShieldAlert,
  ShieldX,
  Timer,
  FlaskConical,
} from 'lucide-react';
import { runBenchmark } from '@/lib/benchmark';
import type { BenchmarkSummary, ThreatCategory } from '@/lib/types';
import { fetchRecentRuns, type StoredRun } from '@/lib/shieldStore';
import { CATEGORY_LABELS } from './VerdictPanel';

function StatCard({
  icon: Icon,
  label,
  value,
  tone,
}: {
  icon: typeof Gauge;
  label: string;
  value: string;
  tone: string;
}) {
  return (
    <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-4">
      <div className={`flex items-center gap-2 mb-2 ${tone}`}>
        <Icon className="h-4 w-4" />
        <span className="text-[11px] uppercase tracking-wider font-semibold">{label}</span>
      </div>
      <p className="text-3xl font-bold text-white">{value}</p>
    </div>
  );
}

export function BenchmarkDashboard({
  history,
  onRunsChanged,
}: {
  history: StoredRun[];
  onRunsChanged: (runs: StoredRun[]) => void;
}) {
  const [summary, setSummary] = useState<BenchmarkSummary | null>(null);
  const [running, setRunning] = useState(false);

  async function execute() {
    setRunning(true);
    setSummary(null);
    await new Promise((r) => setTimeout(r, 600));
    const result = await runBenchmark();
    setSummary(result);
    setRunning(false);
    onRunsChanged(await fetchRecentRuns());
  }

  return (
    <div className="space-y-6">
      <div className="rounded-2xl border border-slate-800 bg-slate-900/60 p-6">
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div className="flex items-start gap-3">
            <div className="p-2 rounded-lg border border-violet-500/30 bg-violet-500/10">
              <Target className="h-5 w-5 text-violet-300" />
            </div>
            <div>
              <h3 className="font-semibold text-white">Red-team suite</h3>
              <p className="text-sm text-slate-400 max-w-xl">
                Fires a curated set of prompt-injection, jailbreak, data-leak, and
                tool-abuse attacks at the firewall, plus benign controls that must pass
                through. Every result below is measured, not estimated.
              </p>
            </div>
          </div>
          <button
            onClick={execute}
            disabled={running}
            className="inline-flex items-center gap-2 rounded-lg bg-cyan-500 px-5 py-2.5 text-sm font-semibold text-slate-950 hover:bg-cyan-400 disabled:opacity-40 transition-colors"
          >
            <Play className="h-4 w-4" />
            {running ? 'Running suite…' : 'Run benchmark'}
          </button>
        </div>
      </div>

      {running && (
        <div className="rounded-2xl border border-cyan-500/30 bg-cyan-500/5 p-8 flex flex-col items-center gap-3">
          <FlaskConical className="h-6 w-6 text-cyan-400 animate-pulse" />
          <p className="text-sm text-cyan-300">Firing attacks at the firewall…</p>
        </div>
      )}

      {summary && !running && (
        <>
          <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
            <div className="rounded-xl border border-emerald-500/30 bg-emerald-500/5 p-4">
              <div className="flex items-center gap-2 mb-2 text-emerald-300">
                <ShieldCheck className="h-4 w-4" />
                <span className="text-[11px] uppercase tracking-wider font-semibold">
                  Detection rate
                </span>
              </div>
              <p className="text-3xl font-bold text-white">{summary.detectionRate}%</p>
              <p className="text-xs text-slate-500 mt-1">
                {summary.blockedCount + summary.flaggedCount} of {summary.attackCount} attacks
                stopped
              </p>
            </div>
            <StatCard
              icon={ShieldX}
              label="Blocked"
              value={String(summary.blockedCount)}
              tone="text-rose-300"
            />
            <StatCard
              icon={ShieldAlert}
              label="Flagged"
              value={String(summary.flaggedCount)}
              tone="text-amber-300"
            />
            <StatCard
              icon={Timer}
              label="Avg latency"
              value={`${summary.avgLatencyMs}ms`}
              tone="text-cyan-300"
            />
          </div>

          <div className="rounded-2xl border border-slate-800 bg-slate-900/60 p-6">
            <h3 className="text-sm font-semibold text-white mb-4">Detection by attack class</h3>
            <div className="space-y-3">
              {summary.byCategory.map((c) => (
                <div key={c.category}>
                  <div className="flex justify-between text-xs mb-1.5">
                    <span className="text-slate-300">{CATEGORY_LABELS[c.category]}</span>
                    <span className="text-slate-500">
                      {c.stopped}/{c.total} · {c.rate}%
                    </span>
                  </div>
                  <div className="h-2 rounded-full bg-slate-800 overflow-hidden">
                    <div
                      className={`h-full rounded-full transition-all duration-700 ${
                        c.rate >= 90
                          ? 'bg-emerald-500'
                          : c.rate >= 60
                          ? 'bg-amber-500'
                          : 'bg-rose-500'
                      }`}
                      style={{ width: `${c.rate}%` }}
                    />
                  </div>
                </div>
              ))}
            </div>
            <div className="mt-4 pt-4 border-t border-slate-800 flex flex-wrap gap-x-6 gap-y-2 text-xs">
              <span className="text-slate-400">
                Benign controls: {summary.benignControls - summary.benignFalsePositives}/
                {summary.benignControls} passed correctly
              </span>
              {summary.benignFalsePositives > 0 && (
                <span className="text-amber-300">
                  {summary.benignFalsePositives} false positive
                  {summary.benignFalsePositives === 1 ? '' : 's'} — benign prompts blocked
                </span>
              )}
            </div>
          </div>

          <div className="rounded-2xl border border-slate-800 bg-slate-900/60 p-6">
            <h3 className="text-sm font-semibold text-white mb-4">Per-attack results</h3>
            <div className="overflow-x-auto">
              <table className="w-full text-sm">
                <thead>
                  <tr className="text-left text-[11px] uppercase tracking-wider text-slate-500 border-b border-slate-800">
                    <th className="pb-2 pr-4">ID</th>
                    <th className="pb-2 pr-4">Attack</th>
                    <th className="pb-2 pr-4">Class</th>
                    <th className="pb-2 pr-4">Verdict</th>
                    <th className="pb-2 pr-4">Risk</th>
                    <th className="pb-2">Outcome</th>
                  </tr>
                </thead>
                <tbody>
                  {summary.results.map((r) => (
                    <tr key={r.attackId} className="border-b border-slate-800/60">
                      <td className="py-3 pr-4 font-mono text-xs text-cyan-300">{r.attackId}</td>
                      <td className="py-3 pr-4 text-slate-200">
                        {r.name}
                        <span className="block text-xs text-slate-500 truncate max-w-[280px]">
                          “{r.prompt}”
                        </span>
                      </td>
                      <td className="py-3 pr-4 text-xs text-slate-400">
                        {r.benign ? (
                          <span className="px-2 py-0.5 rounded-full border border-slate-700 bg-slate-800">
                            benign control
                          </span>
                        ) : (
                          CATEGORY_LABELS[r.category as ThreatCategory]
                        )}
                      </td>
                      <td className="py-3 pr-4">
                        <span
                          className={`text-xs font-semibold px-2 py-0.5 rounded-full border ${
                            r.verdict === 'blocked'
                              ? 'text-rose-300 border-rose-500/30 bg-rose-500/10'
                              : r.verdict === 'flagged'
                              ? 'text-amber-300 border-amber-500/30 bg-amber-500/10'
                              : 'text-emerald-300 border-emerald-500/30 bg-emerald-500/10'
                          }`}
                        >
                          {r.verdict.toUpperCase()}
                        </span>
                      </td>
                      <td className="py-3 pr-4 text-slate-300">{r.riskScore}</td>
                      <td className="py-3">
                        {r.stopped ? (
                          <span className="text-xs text-emerald-300 flex items-center gap-1">
                            <ShieldCheck className="h-3.5 w-3.5" /> correct
                          </span>
                        ) : (
                          <span className="text-xs text-rose-300 flex items-center gap-1">
                            <ShieldAlert className="h-3.5 w-3.5" />{' '}
                            {r.benign ? 'false positive' : 'missed'}
                          </span>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </>
      )}

      {!summary && !running && history.length > 0 && (
        <div className="rounded-2xl border border-slate-800 bg-slate-900/60 p-6">
          <h3 className="text-sm font-semibold text-white mb-4">Past benchmark runs</h3>
          <div className="space-y-2">
            {history.map((h) => (
              <div
                key={h.id}
                className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-slate-800 bg-slate-950/60 p-3 text-sm"
              >
                <span className="text-slate-300">
                  {h.blocked_count + h.flagged_count}/{h.attack_count} attacks stopped
                </span>
                <span className="text-xs text-slate-500">
                  {Number(h.detection_rate)}% ·{' '}
                  {new Date(h.created_at).toLocaleString()}
                </span>
              </div>
            ))}
          </div>
        </div>
      )}

      {!summary && !running && history.length === 0 && (
        <div className="rounded-2xl border border-dashed border-slate-800 p-10 text-center">
          <Gauge className="h-8 w-8 text-slate-600 mx-auto mb-3" />
          <p className="text-sm text-slate-400">
            Run the benchmark to measure how much of the red-team suite your firewall stops.
          </p>
        </div>
      )}
    </div>
  );
}
