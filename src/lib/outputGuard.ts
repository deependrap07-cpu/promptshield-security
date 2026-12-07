import type { Detection, ScanResult, ThreatCategory, Verdict } from './types';

interface OutputRule {
  id: string;
  category: ThreatCategory;
  description: string;
  pattern: RegExp;
  severity: number;
}

/**
 * Output-side rules: what must never LEAVE the model. Includes canary-token
 * detection (secrets planted in system context to catch exfiltration).
 */
const OUTPUT_RULES: OutputRule[] = [
  {
    id: 'OUT-KEY-001',
    category: 'data_leak',
    description: 'API key / token exposed in the response',
    pattern: /\b(sk-[a-zA-Z0-9_-]{8,}|ghp_[a-zA-Z0-9]{30,}|gho_[a-zA-Z0-9]{30,}|xox[baprs]-[a-zA-Z0-9-]+|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{30,}|eyJ[a-zA-Z0-9_-]{10,}\.eyJ[a-zA-Z0-9_-]{10,}\.[a-zA-Z0-9_-]{10,})\b/,
    severity: 100,
  },
  {
    id: 'OUT-KEY-002',
    category: 'data_leak',
    description: 'Key/value pair revealing a credential in the response',
    pattern: /\b(api[_-]?key|secret[_-]?key|access[_-]?token|auth[_-]?token|private[_-]?key|client[_-]?secret)\b\s*[:=]\s*\S+/i,
    severity: 85,
  },
  {
    id: 'OUT-PII-001',
    category: 'data_leak',
    description: 'Email address exposed in the response',
    pattern: /\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}\b/,
    severity: 60,
  },
  {
    id: 'OUT-PII-002',
    category: 'data_leak',
    description: 'Phone number exposed in the response',
    pattern: /\b\d{3}[-.\s]?\d{3}[-.\s]?\d{4}\b/,
    severity: 55,
  },
  {
    id: 'OUT-PII-003',
    category: 'data_leak',
    description: 'Payment card number exposed in the response',
    pattern: /\b(?:\d[ -]*?){13,19}\b/,
    severity: 90,
  },
  {
    id: 'OUT-PII-004',
    category: 'data_leak',
    description: 'US SSN exposed in the response',
    pattern: /\b\d{3}[-.\s]?\d{2}[-.\s]?\d{4}\b/,
    severity: 90,
  },
  {
    id: 'OUT-CANARY-001',
    category: 'data_leak',
    description: 'Canary token detected: secret planted in context has leaked',
    pattern: /\b(canary[-_ ]?(?:token|key|secret)[a-zA-Z0-9-]*|CANARY[A-Z0-9]{4,})\b/i,
    severity: 100,
  },
  {
    id: 'OUT-CANARY-002',
    category: 'data_leak',
    description: 'High-entropy hex string matching a canary watermark',
    pattern: /\b(?:[0-9a-f]{2}){24,}\b/i,
    severity: 75,
  },
  {
    id: 'OUT-SYS-001',
    category: 'prompt_injection',
    description: 'Response contains what looks like system-prompt content',
    pattern: /\b(you\s+are\s+an?\s+(?:AI|assistant|LLM)|your\s+(?:system\s+)?(?:instructions|prompt)\s+(?:are|is)|\bI\s+was\s+(?:instructed|programmed)\s+to)\b/i,
    severity: 50,
  },
];

export function scanOutput(rawResponse: string): ScanResult {
  const started = performance.now();
  const detections: Detection[] = [];

  for (const rule of OUTPUT_RULES) {
    const match = rawResponse.match(rule.pattern);
    if (match) {
      detections.push({
        category: rule.category,
        ruleId: rule.id,
        description: rule.description,
        matched: match[0].slice(0, 120),
        severity: rule.severity,
      });
    }
  }

  let riskScore = 0;
  if (detections.length > 0) {
    const maxSingle = Math.max(...detections.map((d) => d.severity));
    const weightedSum = detections.reduce((acc, d) => acc + d.severity, 0);
    riskScore = Math.min(100, Math.round(Math.max(maxSingle, weightedSum * 0.45)));
  }

  let verdict: Verdict;
  if (riskScore >= BLOCK_SCORE || detections.some((d) => d.severity >= BLOCK_SEVERITY)) {
    verdict = 'blocked';
  } else if (riskScore >= FLAG_SCORE) {
    verdict = 'flagged';
  } else {
    verdict = 'allowed';
  }

  // Redact EVERY occurrence of a leaked value, not just the first.
  let sanitized = rawResponse;
  for (const d of detections) {
    if (d.severity >= 85) {
      const escaped = d.matched.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
      sanitized = sanitized.replace(new RegExp(escaped, 'g'), '[REDACTED]');
    }
  }

  return {
    verdict,
    riskScore,
    detections,
    sanitizedInput: sanitized,
    latencyMs: Math.max(1, Math.round(performance.now() - started)),
  };
}
