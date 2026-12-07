# Project memory

## Product intent & audience

- **PromptShield** — security firewall for LLM apps: prompt injection, jailbreaks, data leaks, validated via red-team benchmark.
- Three tabs:
  - **Firewall console**: scan prompts, verdict (allowed/flagged/blocked), risk score, fired rules with evidence, latency, persisted scans, clickable log re-run, sample attacks.
  - **Red-team benchmark**: one-click suite run, detection rate, per-class breakdown, false positives, latency, saved runs for comparison.
  - **Output Guard**: scans LLM *responses* before delivery — leaked API keys/JWTs/cloud tokens, emails, phones, cards, SSNs, canary tokens; redacted replacement on block; one-click samples per leak type; persisted separately.
- Optional **two-stage pipeline**: with a Gemini key, Stage 1 (regex/heuristics) runs first, then Stage 2 (Gemini 2.5 Flash semantic classifier via REST) unless Stage 1 blocks outright. Stage 2 can upgrade clean verdicts; shows confidence + reasoning as violet "Stage 2" entry. Without a key, regex-only.
- Audience: developers/security teams evaluating LLM prompt security; measurable results over claims.

## Brand personality & voice

- Security-tool credibility: precise, evidence-based, quantified.
- Transparency: report misses; trust via metrics.
- Privacy-respecting messaging around the key: local-only storage, sent only to Google.

## Visual design & UX direction

- Dashboard app, three tabs (Firewall, Benchmark, Output Guard); header "Add Gemini key" settings entry.
- Stage 2 results styled distinctly (violet); visible error notice when Gemini is unreachable (bad key/quota), Stage 1 verdict standing.
- Output Guard: block shows redacted output; sample buttons per leak type.
- Key settings UI hints both accepted key formats; error messaging for unsupported formats.
- Tailwind + lucide-react only (per `.bolt/prompt`).

## Decisions, constraints & rationale

- Stack: Vite + React, Tailwind, lucide-react, `@/` alias (per `.bolt/prompt`).
- Detection engine: 20+ rules across five classes (injection, jailbreak, data leaks, tool/SQL override, encoding evasion); tuned 23/23 on suite headlessly.
- Persistence via Supabase: scans, benchmark runs, output-guard scans (separate table).
- Gemini key validation accepts both `AIza` and `AQ.` prefixes; stored client-side only; key sent via `x-goog-api-key` header (not URL param, keeps it out of request logs); classifier targets Gemini 2.5 Flash via REST; graceful fallback to Stage 1 on failure.
- Output guard rules verified headlessly: 4 leak types caught, 2 clean responses pass.
- Verification standard: typecheck + production build pass; engine behavior confirmed headlessly, not via UI alone.

## Open questions & assumptions

- Gemini Stage 2 not live-tested with real key (either format); end-to-end confirmation pending user test.
- `AQ.`-prefix keys assumed to work against Gemini REST endpoint; unverified.
- Rule engine at 100% on curated suite; may not represent real attacks — adversarial/LLM-generated attacks may be needed.
- False-positive tuning limited (5 benign controls; Output Guard benign set tiny).
- Latency overhead at scale unverified; Stage 2 adds network latency when key present.
- Future: API/SDK mode, block/allowlists, per-rule sensitivity tuning, output-guard canary generation workflow.