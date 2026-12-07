# PromptShield — Two-Stage Security Firewall for LLM Applications

**Live Demo:** https://promptshield-securit-zfkd.bolt.host

## Overview
PromptShield is a low-latency, two-stage security firewall that screens inputs before they reach your LLM and sanitizes outputs before they reach the user—protecting applications against prompt injections, jailbreaks, and sensitive data leaks.

## System Architecture
User Prompt / Document
       │
       ▼
┌──────────────────────────────────────────┐
│ Stage 1: Deterministic Heuristic Guard   │ ──► Blocks known injections/jailbreaks (~1ms)
└──────────────────────────────────────────┘
       │ (If ambiguous / subtle intent)
       ▼
┌──────────────────────────────────────────┐
│ Stage 2: Gemini 2.5 Flash Semantic Guard │ ──► Classifies social engineering & obfuscation
└──────────────────────────────────────────┘
       │ (Allowed)
       ▼
   LLM Response ──► [ Output Guard ] ──► Redacts API keys, PII & canary tokens

## Key Features
- **Sub-10ms Inline Scanning:** Deterministic rule engine catches direct injections, roleplay jailbreaks (DAN/STAN), and system-prompt extraction in ~1ms.
- **Gemini 2.5 Flash Semantic Classification:** Evaluates obfuscated and multi-turn adversarial intent when Stage 1 passes.
- **Output Guard:** Intercepts LLM outputs before delivery to redact leaked API keys, PII, and planted canary tokens.
- **Append-Only Audit Log:** Records every firewall decision with risk scores and matched rules.
- **Red-Team Benchmark:** Built-in automated evaluation suite achieving **100% attack detection (18/18 blocked)**, **0% false positives (5/5 benign passed)**, and **1ms average latency**.

## Quick Developer Integration
```typescript
const res = await fetch("[https://promptshield-securit-zfkd.bolt.host/api/inspect](https://promptshield-securit-zfkd.bolt.host/api/inspect)", {
  method: "POST",
  headers: { "Content-Type": "application/json" },
  body: JSON.stringify({ prompt: userInput })
});
const { blocked, riskScore, reason } = await res.json();
if (blocked) throw new Error(`Blocked by PromptShield: ${reason}`);
