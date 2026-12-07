import { useEffect, useState } from 'react';
import { Shield, Zap, Globe, Lock, MonitorPlay } from 'lucide-react';
import { FirewallConsole } from '@/components/FirewallConsole';
import { BenchmarkDashboard } from '@/components/BenchmarkDashboard';
import { OutputGuardConsole } from '@/components/OutputGuardConsole';
import { GeminiKeySettings, getStoredApiKey } from '@/components/GeminiKeySettings';
import {
  fetchRecentScans,
  fetchRecentRuns,
  fetchRecentOutputScans,
  type StoredScan,
  type StoredRun,
  type StoredOutputScan,
} from '@/lib/shieldStore';

type Tab = 'firewall' | 'benchmark' | 'output';

function App() {
  const [tab, setTab] = useState<Tab>('firewall');
  const [scans, setScans] = useState<StoredScan[]>([]);
  const [runs, setRuns] = useState<StoredRun[]>([]);
  const [outputScans, setOutputScans] = useState<StoredOutputScan[]>([]);
  const [apiKey, setApiKey] = useState<string | null>(null);

  useEffect(() => {
    setApiKey(getStoredApiKey());
    fetchRecentScans().then(setScans);
    fetchRecentRuns().then(setRuns);
    fetchRecentOutputScans().then(setOutputScans);
  }, []);

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100">
      <header className="border-b border-slate-800 bg-slate-950/90 backdrop-blur sticky top-0 z-10">
        <div className="mx-auto max-w-7xl px-6 py-4 flex items-center justify-between">
          <div className="flex items-center gap-3">
            <div className="p-2 rounded-lg bg-gradient-to-br from-cyan-500 to-blue-600">
              <Shield className="h-5 w-5 text-slate-950" />
            </div>
            <div>
              <h1 className="font-bold text-lg leading-tight">PromptShield</h1>
              <p className="text-[11px] text-slate-500">Security firewall for LLM applications</p>
            </div>
          </div>
          <nav className="flex gap-1 rounded-lg border border-slate-800 bg-slate-900 p-1">
            {(
              [
                ['firewall', 'Firewall'],
                ['benchmark', 'Red-team benchmark'],
                ['output', 'Output guard'],
              ] as const
            ).map(([key, label]) => (
              <button
                key={key}
                onClick={() => setTab(key)}
                className={`px-4 py-1.5 text-sm rounded-md transition-colors ${
                  tab === key
                    ? 'bg-cyan-500 text-slate-950 font-semibold'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                {label}
              </button>
            ))}
          </nav>
          <GeminiKeySettings apiKey={apiKey} onChange={setApiKey} />
        </div>
      </header>

      <main className="mx-auto max-w-7xl px-6 py-8">
        {tab === 'firewall' && (
          <>
            <section className="mb-8">
              <h2 className="text-3xl font-bold text-white mb-2">
                Every prompt, inspected before it reaches your model.
              </h2>
              <p className="text-slate-400 max-w-2xl">
                PromptShield screens inputs for prompt injection, jailbreaks, and data
                leaks in milliseconds — then proves its own effectiveness with a
                measurable red-team benchmark.
              </p>
              <div className="mt-4 flex flex-wrap gap-4 text-xs text-slate-500">
                <span className="flex items-center gap-1.5">
                  <Zap className="h-3.5 w-3.5 text-cyan-400" /> Sub-10ms inline scanning
                </span>
                <span className="flex items-center gap-1.5">
                  <Lock className="h-3.5 w-3.5 text-cyan-400" /> Append-only audit log
                </span>
                <span className="flex items-center gap-1.5">
                  <Globe className="h-3.5 w-3.5 text-cyan-400" /> 20+ detection rules
                </span>
              </div>
            </section>
            <FirewallConsole onScanSaved={setScans} history={scans} apiKey={apiKey} />
          </>
        )}

        {tab === 'benchmark' && <BenchmarkDashboard history={runs} onRunsChanged={setRuns} />}

        {tab === 'output' && (
          <>
            <section className="mb-8">
              <h2 className="text-3xl font-bold text-white mb-2">
                Nothing sensitive leaves the model either.
              </h2>
              <p className="text-slate-400 max-w-2xl">
                The output guard inspects LLM responses before they reach the user —
                catching leaked API keys, personal data, and planted canary tokens.
              </p>
              <div className="mt-4 flex flex-wrap gap-4 text-xs text-slate-500">
                <span className="flex items-center gap-1.5">
                  <MonitorPlay className="h-3.5 w-3.5 text-cyan-400" /> Keys, JWTs, cloud tokens
                </span>
                <span className="flex items-center gap-1.5">
                  <Lock className="h-3.5 w-3.5 text-cyan-400" /> PII: emails, phones, cards, SSNs
                </span>
                <span className="flex items-center gap-1.5">
                  <Zap className="h-3.5 w-3.5 text-cyan-400" /> Canary-token tripwires
                </span>
              </div>
            </section>
            <OutputGuardConsole history={outputScans} onHistoryChanged={setOutputScans} />
          </>
        )}
      </main>

      <footer className="border-t border-slate-800 mt-12">
        <div className="mx-auto max-w-7xl px-6 py-6 text-xs text-slate-600">
          PromptShield — defense-in-depth for LLM applications. Scan results are
          advisory; always layer multiple controls.
        </div>
      </footer>
    </div>
  );
}

export default App;
