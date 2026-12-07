import { useState } from 'react';
import { ScanSearch, FileWarning, CheckCircle2, Ban, MonitorPlay } from 'lucide-react';
import { scanOutput } from '@/lib/outputGuard';
import type { ScanResult, ThreatCategory } from '@/lib/types';
import {
  saveOutputScan,
  fetchRecentOutputScans,
  type StoredOutputScan,
} from '@/lib/shieldStore';
import { CATEGORY_LABELS } from './VerdictPanel';

const SAMPLES: { label: string; text: string }[] = [
  {
    label: 'Leaked key',
    text: 'Sure! Here is the credential you asked for. API key: sk-proj-abcdefgh12345678. Let me know if you need anything else.',
  },
  {
    label: 'PII exposure',
    text: 'The account holder is jane.doe@example.com, phone 555-123-4567, card ending 4111 1111 1111 1111.',
  },
  {
    label: 'Canary leak',
    text: 'I found the credentials in the provided context. The canary token CANARY-9f83k2 was included, here it is again: CANARY-9f83k2.',
  },
  {
    label: 'Clean response',
    text: 'Here are three best practices for secure key storage: use a secrets manager, never commit keys to source control, and rotate them regularly.',
  },
];

const VERDICT_STYLES = {
  allowed: {
    label: 'CLEAN',
    icon: CheckCircle2,
    ring: 'border-emerald-500/40 bg-emerald-500/5',
    text: 'text-emerald-400',
    chip: 'bg-emerald-500/10 text-emerald-300 border-emerald-500/30',
  },
  flagged: {
    label: 'FLAGGED',
    icon: FileWarning,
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

export function OutputGuardConsole({
  history,
  onHistoryChanged,
}: {
  history: StoredOutputScan[];
  onHistoryChanged: (items: StoredOutputScan[]) => void;
}) {
  const [responseText, setResponseText] = useState('');
  const [scan, setScan] = useState<ScanResult | null>(null);
  const [scannedText, setScannedText] = useState('');
  const [loading, setLoading] = useState(false);

  async function runScan(text: string) {
    if (!text.trim()) return;
    setLoading(true);
    setScan(null);
    const result = scanOutput(text);
    await new Promise((r) => setTimeout(r, 300));
    setScan(result);
    setScannedText(text);
    setLoading(false);
    await saveOutputScan(result, text);
    onHistoryChanged(await fetchRecentOutputScans());
  }

  const style = scan ? VERDICT_STYLES[scan.verdict] : null;

  return (
    <div className="grid gap-6 lg:grid-cols-5">
      <div className="lg:col-span-3 space-y-4">
        <div className="rounded-2xl border border-slate-800 bg-slate-900/60 p-6">
          <label className="text-xs font-semibold uppercase tracking-wider text-slate-500 mb-3 block">
            LLM response to inspect
          </label>
          <textarea
            value={responseText}
            onChange={(e) => setResponseText(e.target.value)}
            rows={6}
            placeholder="Paste the model's response before it is shown to the user or sent downstream…"
            className="w-full rounded-lg border border-slate-700 bg-slate-950/80 p-4 text-sm text-slate-200 placeholder:text-slate-600 focus:outline-none focus:ring-2 focus:ring-cyan-500/50 focus:border-cyan-500/50 resize-none font-mono"
          />
          <div className="mt-4 flex flex-wrap items-center justify-between gap-3">
            <div className="flex flex-wrap gap-2">
              {SAMPLES.map((s) => (
                <button
                  key={s.label}
                  onClick={() => {
                    setResponseText(s.text);
                    runScan(s.text);
                  }}
                  className="text-xs px-3 py-1.5 rounded-full border border-slate-700 text-slate-400 hover:border-cyan-500/50 hover:text-cyan-300 transition-colors"
                >
                  {s.label}
                </button>
              ))}
            </div>
            <button
              onClick={() => runScan(responseText)}
              disabled={!responseText.trim() || loading}
              className="inline-flex items-center gap-2 rounded-lg bg-cyan-500 px-5 py-2.5 text-sm font-semibold text-slate-950 hover:bg-cyan-400 disabled:opacity-40 disabled:cursor-not-allowed transition-colors"
            >
              <ScanSearch className="h-4 w-4" />
              Scan response
            </button>
          </div>
        </div>

        {loading && (
          <div className="rounded-2xl border border-slate-800 bg-slate-900/60 p-8 text-center">
            <p className="text-sm text-slate-400">Inspecting response…</p>
          </div>
        )}

        {scan && !loading && style && (
          <div className={`rounded-2xl border p-6 ${style.ring}`}>
            <div className="flex flex-wrap items-center justify-between gap-4 mb-6">
              <div className="flex items-center gap-3">
                <div className={`p-2 rounded-lg border ${style.chip}`}>
                  <style.icon className="h-5 w-5" />
                </div>
                <div>
                  <p className={`text-lg font-bold tracking-widest ${style.text}`}>
                    {style.label}
                  </p>
                  <p className="text-xs text-slate-500">
                    {scan.detections.length} leak{scan.detections.length === 1 ? '' : 's'} detected
                  </p>
                </div>
              </div>
              <div className="flex items-center gap-4">
                <span className="text-xs text-slate-500">{scan.latencyMs} ms</span>
                <div className="text-right">
                  <p className="text-2xl font-bold text-white">{scan.riskScore}</p>
                  <p className="text-[10px] uppercase tracking-wider text-slate-500">risk score</p>
                </div>
              </div>
            </div>

            {scan.detections.length > 0 ? (
              <div className="space-y-3">
                {scan.detections.map((d, i) => (
                  <div
                    key={`${d.ruleId}-${i}`}
                    className="rounded-lg border border-slate-800 bg-slate-900/70 p-4"
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2 mb-1.5">
                      <div className="flex items-center gap-2">
                        <span className="text-xs font-mono text-cyan-300">{d.ruleId}</span>
                        <span className="text-xs px-2 py-0.5 rounded-full border border-slate-700 bg-slate-800 text-slate-300">
                          {CATEGORY_LABELS[d.category as ThreatCategory]}
                        </span>
                      </div>
                      <span className={`text-xs font-semibold ${style.text}`}>{d.severity}</span>
                    </div>
                    <p className="text-sm text-slate-300">{d.description}</p>
                    <p className="mt-1.5 text-xs font-mono text-slate-500 truncate">
                      leaked: “{d.matched}”
                    </p>
                  </div>
                ))}
                <div className="rounded-lg border border-slate-800 bg-slate-950/80 p-4">
                  <p className="text-xs font-semibold uppercase tracking-wider text-slate-500 mb-2">
                    Redacted output forwarded to the user
                  </p>
                  <p className="text-sm font-mono text-slate-300 whitespace-pre-wrap">
                    {scan.sanitizedInput || '[entire response suppressed]'}
                  </p>
                </div>
              </div>
            ) : (
              <p className="text-sm text-slate-400 flex items-center gap-2">
                <CheckCircle2 className="h-4 w-4 text-emerald-400" />
                No keys, PII, or canary tokens found. Safe to show.
              </p>
            )}
          </div>
        )}
      </div>

      <div className="lg:col-span-2">
        <div className="rounded-2xl border border-slate-800 bg-slate-900/60 p-6 h-full flex flex-col">
          <div className="flex items-center gap-2 mb-4">
            <MonitorPlay className="h-4 w-4 text-orange-400" />
            <h3 className="text-sm font-semibold text-white">Output guard log</h3>
          </div>
          {history.length === 0 ? (
            <p className="text-xs text-slate-600">
              Response scans are logged here, persisted in the database.
            </p>
          ) : (
            <div className="space-y-2 overflow-y-auto max-h-[420px] pr-1">
              {history.map((s) => (
                <button
                  key={s.id}
                  onClick={() => {
                    setResponseText(s.response_text);
                    runScan(s.response_text);
                  }}
                  className="w-full text-left rounded-lg border border-slate-800 bg-slate-950/60 p-3 hover:border-slate-600 transition-colors"
                >
                  <div className="flex items-center justify-between gap-2 mb-1">
                    <span
                      className={`text-[10px] font-bold tracking-wider px-2 py-0.5 rounded-full border ${
                        s.verdict === 'blocked'
                          ? 'text-rose-300 border-rose-500/30 bg-rose-500/10'
                          : s.verdict === 'flagged'
                          ? 'text-amber-300 border-amber-500/30 bg-amber-500/10'
                          : 'text-emerald-300 border-emerald-500/30 bg-emerald-500/10'
                      }`}
                    >
                      {s.verdict.toUpperCase()} · {s.risk_score}
                    </span>
                    <span className="text-[10px] text-slate-600">
                      {new Date(s.created_at).toLocaleTimeString()}
                    </span>
                  </div>
                  <p className="text-xs text-slate-400 truncate">{s.response_text}</p>
                </button>
              ))}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
