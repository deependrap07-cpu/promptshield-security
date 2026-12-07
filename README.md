# PromptShield — Security Firewall for LLM Applications

**Live Demo:** https://promptshield-securit-zfkd.bolt.host

## Overview
PromptShield is a low-latency, two-stage security firewall that protects LLM applications against prompt injections, jailbreaks, and sensitive data leaks.

## Key Features
- **Stage 1 (Sub-10ms Heuristic Guard):** Blocks deterministic prompt injections, jailbreak personas (DAN/STAN), and system-prompt extraction attempts in ~1ms.
- **Stage 2 (Gemini 2.5 Flash Semantic Guard):** Evaluates subtle social-engineering and obfuscated jailbreak intent using semantic classification.
- **Output Guard:** Intercepts LLM responses before delivery to redact leaked API keys, PII, and planted canary tokens.
- **Red-Team Benchmark:** Built-in automated suite measuring 100% attack detection rate (18/18 attacks stopped), 0% false positives (5/5 benign controls passed), and 1ms average latency.
