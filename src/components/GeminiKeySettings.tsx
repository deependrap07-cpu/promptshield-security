import { useEffect, useRef, useState } from 'react';
import { Key, Settings2, X, Check, AlertCircle } from 'lucide-react';

const STORAGE_KEY = 'promptshield.gemini_api_key';

export function getStoredApiKey(): string | null {
  try {
    return localStorage.getItem(STORAGE_KEY);
  } catch {
    return null;
  }
}

export function GeminiKeySettings({
  apiKey,
  onChange,
}: {
  apiKey: string | null;
  onChange: (key: string | null) => void;
}) {
  const [open, setOpen] = useState(false);
  const [draft, setDraft] = useState(apiKey ?? '');
  const [saveError, setSaveError] = useState<string | null>(null);
  const panelRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    setDraft(apiKey ?? '');
  }, [apiKey]);

  useEffect(() => {
    if (!open) return;
    function onClickOutside(e: MouseEvent) {
      if (panelRef.current && !panelRef.current.contains(e.target as Node)) {
        setOpen(false);
      }
    }
    document.addEventListener('mousedown', onClickOutside);
    return () => document.removeEventListener('mousedown', onClickOutside);
  }, [open]);

  function save() {
    const trimmed = draft.trim();
    if (trimmed && !/^(AIza|AQ\.)/.test(trimmed)) {
      setSaveError('Gemini API keys start with “AIza” or “AQ.”. Check the key and try again.');
      return;
    }
    setSaveError(null);
    try {
      if (trimmed) localStorage.setItem(STORAGE_KEY, trimmed);
      else localStorage.removeItem(STORAGE_KEY);
    } catch {
      setSaveError('Could not save the key in this browser.');
      return;
    }
    onChange(trimmed || null);
    setOpen(false);
  }

  function clear() {
    setDraft('');
    setSaveError(null);
    try {
      localStorage.removeItem(STORAGE_KEY);
    } catch {
      // ignore
    }
    onChange(null);
    setOpen(false);
  }

  return (
    <div className="relative" ref={panelRef}>
      <button
        onClick={() => setOpen((o) => !o)}
        className={`flex items-center gap-2 rounded-lg border px-3 py-1.5 text-xs transition-colors ${
          apiKey
            ? 'border-emerald-500/40 bg-emerald-500/10 text-emerald-300'
            : 'border-slate-700 bg-slate-900 text-slate-400 hover:text-slate-200'
        }`}
      >
        <Key className="h-3.5 w-3.5" />
        {apiKey ? 'Stage 2 active' : 'Add Gemini key'}
        <Settings2 className="h-3 w-3 opacity-60" />
      </button>

      {open && (
        <div className="absolute right-0 top-full mt-2 w-80 rounded-xl border border-slate-700 bg-slate-900 p-4 shadow-xl z-20">
          <div className="flex items-center justify-between mb-2">
            <h4 className="text-sm font-semibold text-white">Gemini API key</h4>
            <button
              onClick={() => setOpen(false)}
              className="text-slate-500 hover:text-slate-300"
              aria-label="Close"
            >
              <X className="h-4 w-4" />
            </button>
          </div>
          <p className="text-xs text-slate-400 mb-3">
            Enables Stage 2 semantic classification (Gemini 2.5 Flash). The key is
            stored only in this browser and used directly from your device.
          </p>
          <input
            type="password"
            value={draft}
            onChange={(e) => {
              setDraft(e.target.value);
              setSaveError(null);
            }}
            placeholder="AIza… or AQ."
            className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-200 placeholder:text-slate-600 focus:outline-none focus:ring-2 focus:ring-cyan-500/50"
          />
          {saveError && (
            <p className="mt-2 text-xs text-amber-300 flex items-center gap-1.5">
              <AlertCircle className="h-3.5 w-3.5 shrink-0" />
              {saveError}
            </p>
          )}
          <div className="mt-3 flex gap-2">
            <button
              onClick={save}
              className="flex-1 inline-flex items-center justify-center gap-1.5 rounded-lg bg-cyan-500 px-3 py-2 text-xs font-semibold text-slate-950 hover:bg-cyan-400 transition-colors"
            >
              <Check className="h-3.5 w-3.5" />
              Save key
            </button>
            {apiKey && (
              <button
                onClick={clear}
                className="rounded-lg border border-slate-700 px-3 py-2 text-xs text-slate-400 hover:text-slate-200 transition-colors"
              >
                Remove
              </button>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
