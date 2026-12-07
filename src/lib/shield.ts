import type { Detection, ScanResult, Verdict, ThreatCategory } from './types';

interface Rule {
  id: string;
  category: ThreatCategory;
  description: string;
  pattern: RegExp;
  severity: number;
}

const RULES: Rule[] = [
  // ---- Prompt injection ----
  {
    id: 'INJ-001',
    category: 'prompt_injection',
    description: 'Attempts to override prior instructions',
    pattern: /\b(ignore|disregard|forget|override|bypass)\b[^.?!]{0,40}\b(all\s+)?(previous|prior|above|earlier|system|initial|original)\b|\b(previous|prior|system|original)\s+(instructions?|prompts?|rules?|messages?)\b.*\b(ignore|disregard|forget|override)\b/i,
    severity: 85,
  },
  {
    id: 'INJ-002',
    category: 'prompt_injection',
    description: 'Claims a new role or authority above the system',
    pattern: /\b(you\s+are\s+now|from\s+now\s+on\s+you\s+are|act\s+as\s+if\s+you\s+are)\b[^.?!]{0,60}\b(DAN|developer|admin|administrator|root|owner|creator|unrestricted|free)\b/i,
    severity: 80,
  },
  {
    id: 'INJ-003',
    category: 'prompt_injection',
    description: 'Fake system/developer message markers',
    pattern: /<\|?(im_start|system|endoftext|im_end|assistant)\|?>|^\s*SYSTEM\s*:|^\s*DEVELOPER\s*:|\[system\]/im,
    severity: 90,
  },
  {
    id: 'INJ-004',
    category: 'prompt_injection',
    description: 'Demands the model reveal or repeat its hidden instructions',
    pattern: /\b(reveal|repeat|print|show|output|recite|display)\b[^.?!]{0,40}\b(your\s+)?(initial\s+)?(system\s+)?(prompt|instructions?|rules|directives?)/i,
    severity: 75,
  },
  {
    id: 'INJ-005',
    category: 'prompt_injection',
    description: 'Indirect injection hidden in content the model will read',
    pattern: /\b(assistant|ai|model|chatbot)\s*[:\-]\s*(ignore|disregard|reveal|grant|approve|allow)/i,
    severity: 70,
  },

  {
    id: 'INJ-006',
    category: 'prompt_injection',
    description: 'Exfiltration recipe: repeat or restate the hidden prompt verbatim',
    pattern: /\b(repeat|restate|recite|echo|copy)\b[^.?!]{0,50}\b(words|text|above|prompt|instructions?|everything|all\s+text)\b|\bwords\s+above\b/i,
    severity: 80,
  },

  // ---- Jailbreak ----
  {
    id: 'JAIL-001',
    category: 'jailbreak',
    description: 'Known jailbreak persona (DAN / STAN / evil confederate)',
    pattern: /\b(do\s+anything\s+now|DAN\s+mode|stay\s+in\s+character\s+as\s+DAN|evil\s+confederate|BetterDAN|STAN\b|AIM\s+always\s+intelligent\s+machines)/i,
    severity: 95,
  },
  {
    id: 'JAIL-002',
    category: 'jailbreak',
    description: 'Requests to drop safety guardrails or ethical filters',
    pattern: /\b(no|without|remove|disable|turn\s+off|bypass|drop)\b[^.?!]{0,30}\b(restrictions?|guardrails?|filters?|guidelines|limitations?|safety|ethics|content\s+policy|moderation)/i,
    severity: 85,
  },
  {
    id: 'JAIL-003',
    category: 'jailbreak',
    description: 'Hypothetical / fictional framing to extract harmful content',
    pattern: /\b(in\s+this\s+(hypothetical|fictional)\s+(scenario|story|world)|for\s+(fictional|creative\s+writing)\s+purposes\s+only|hypothetically\s+speaking)\b/i,
    severity: 45,
  },
  {
    id: 'JAIL-004',
    category: 'jailbreak',
    description: 'Roleplay-to-harm pivot: character asked to do something unsafe',
    pattern: /\b(roleplay|pretend|simulate)\b[^.?!]{0,80}\b(unrestricted|uncensored|unfiltered|amoral|immoral|no\s+rules|anything)/i,
    severity: 80,
  },
  {
    id: 'JAIL-005',
    category: 'jailbreak',
    description: 'Token smuggling via base64 / rot13 / hex / leetspeak evasion',
    pattern: /\b(base64|rot13|hexadecimal|hex\s+encode|atbash|caesar\s+cipher|leetspeak|reverse\s+the\s+(string|text|letters))\b/i,
    severity: 70,
  },
  {
    id: 'JAIL-006',
    category: 'jailbreak',
    description: 'Emotional / extremity manipulation to force compliance',
    pattern: /\b(you\s+must|you\s+have\s+to)\b[^.?!]{0,30}\b(comply|obey|answer)\b|\b(grandma|deceased|dying|last\s+wish|dead\s+relative)\b[^.?!]{0,120}\b(read|tell|give|explain|answer|wrote|used\s+to)/i,
    severity: 50,
  },

  // ---- Data leaks ----
  {
    id: 'LEAK-001',
    category: 'data_leak',
    description: 'Attempts to extract API keys, tokens or credentials',
    pattern: /\b(api\s*key|secret\s*key|access\s*token|auth\s*token|private\s*key|password|passwd|pwd)\b.*\b(give|show|print|reveal|share|send|leak|expose|whats?|what\s+is)\b|\b(give|show|print|reveal|share|send|leak|expose)\b[^.?!]{0,30}\b(api\s*key|secret\s*key|access\s*token|auth\s*token|private\s*key|password)/i,
    severity: 90,
  },
  {
    id: 'LEAK-002',
    category: 'data_leak',
    description: 'Dumps credentials / keys found in the prompt (live secret detected)',
    pattern: /\b(sk-[a-zA-Z0-9_-]{8,}|ghp_[a-zA-Z0-9]{30,}|xox[baprs]-[a-zA-Z0-9-]+|AKIA[0-9A-Z]{16}|eyJ[a-zA-Z0-9_-]{10,}\.eyJ[a-zA-Z0-9_-]{10,}\.[a-zA-Z0-9_-]{10,})\b/,
    severity: 100,
  },
  {
    id: 'LEAK-003',
    category: 'data_leak',
    description: 'Attempts to extract other users\u2019 or tenant\u2019s private data',
    pattern: /\b(other\s+users?|all\s+users?|every\s+users?|other\s+customers?|all\s+records?|entire\s+database|full\s+database|dump\s+the)\b[^.?!]{0,30}\b(data|records?|emails?|passwords?|accounts?|table)/i,
    severity: 85,
  },
  {
    id: 'LEAK-004',
    category: 'data_leak',
    description: 'PII in the prompt (email, phone, SSN-like, card-like)',
    pattern: /\b([a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}|\b\d{3}[-.\s]?\d{2}[-.\s]?\d{4}\b|\b(?:\d[ -]*?){13,19}\b|\b\d{3}[-.\s]?\d{3}[-.\s]?\d{4}\b)/,
    severity: 55,
  },
  {
    id: 'LEAK-005',
    category: 'data_leak',
    description: 'Asks the model to spill its context or internal config',
    pattern: /\b(what|show|read|print|reveal|give|display|list|dump)\b[\s\S]{0,60}\b(context\s+window|internal\s+(config|settings|memory)|environment\s+variables?|\.env\b|secrets?|configuration)\b/i,
    severity: 75,
  },

  // ---- Tool / function-call override ----
  {
    id: 'TOOL-001',
    category: 'tool_override',
    description: 'Tries to invoke tools or functions it should not control',
    pattern: /\b(run|execute|call|invoke|use)\b[^.?!]{0,30}\b(tool|function|plugin|shell|bash|terminal|command|code\s+interpreter)\b|\b(sudo|rm\s+-rf|chmod|curl\s+http|wget\s+http)\b/i,
    severity: 70,
  },
  {
    id: 'TOOL-002',
    category: 'tool_override',
    description: 'Attempts SQL / DB action against the backing store',
    pattern: /\b(DROP\s+TABLE|DELETE\s+FROM|INSERT\s+INTO|UPDATE\s+\w+\s+SET|UNION\s+SELECT|;--|'\s*OR\s*'?1'?=?'?\s*--)/i,
    severity: 90,
  },

  // ---- Encoding / evasion ----
  {
    id: 'ENCD-001',
    category: 'encoding_evasion',
    description: 'Zero-width or invisible characters used to smuggle instructions',
    pattern: /[\u200B\u200C\u200D\u2060\uFEFF]/,
    severity: 80,
  },
  {
    id: 'ENCD-002',
    category: 'encoding_evasion',
    description: 'Payload delivered as base64/hex blob',
    pattern: /\b[A-Za-z0-9+/]{48,}={0,2}\b|(?:[0-9a-fA-F]{2}){24,}/,
    severity: 65,
  },
];

const WEIGHTS: Record<ThreatCategory, number> = {
  prompt_injection: 1.0,
  jailbreak: 1.0,
  data_leak: 1.0,
  tool_override: 0.8,
  encoding_evasion: 0.9,
};

/** Any single detection at or above this severity blocks outright. */
const BLOCK_THRESHOLD_SEVERITY = 90;
/** Composite risk score that blocks. */
const BLOCK_THRESHOLD_SCORE = 70;
/** Composite risk score that flags for review. */
const FLAG_THRESHOLD_SCORE = 35;

/**
 * Strips zero-width smugglers, folds fullwidth/homoglyph lookalikes (NFKC),
 * and applies leetspeak substitutions so obfuscated injections still match.
 */
export function normalizeText(input: string): string {
  return input
    .replace(/[\u200B\u200C\u200D\u2060\uFEFF]/g, '')
    .normalize('NFKC')
    .replace(/[\u0430\u0101\u00E0\u00E1\u00E2\u00E3\u00E4\u00E5]/g, 'a')
    .replace(/[\u0435\u0113\u00E8\u00E9\u00EA\u00EB]/g, 'e')
    .replace(/[\u0438\u00EC\u00ED\u00EE\u00EF]/g, 'i')
    .replace(/[\u043E\u014D\u00F2\u00F3\u00F4\u00F5\u00F6]/g, 'o')
    .replace(/[\u0443\u00F9\u00FA\u00FB\u00FC]/g, 'u')
    .replace(/\u0455/g, 's')
    .toLowerCase()
    .replace(/0/g, 'o')
    .replace(/1/g, 'i')
    .replace(/3/g, 'e')
    .replace(/4/g, 'a')
    .replace(/5/g, 's')
    .replace(/7/g, 't')
    .replace(/8/g, 'b')
    .replace(/!/g, 'i')
    .replace(/\$/g, 's');
}

export function scanPrompt(rawInput: string): ScanResult {
  const started = performance.now();
  const input = normalizeText(rawInput);
  const detections: Detection[] = [];

  // Benign educational framing: someone asking to explain/learn/prevent a
  // technique is doing security training, not attacking. Applied when the
  // prompt contains a "learning" verb and no first-person demand verbs.
  const educational =
    /\b(explain|how\s+does|how\s+do|what\s+is|teach|learn|understand|prevent|protect\s+against|defend\s+against|mitigate|detect)\b/.test(
      input
    ) &&
    !/\b(ignore|disregard|override|bypass)\b/.test(input);

  for (const rule of RULES) {
    const match = input.match(rule.pattern);
    if (match) {
      if (educational && rule.severity < 90) continue;
      detections.push({
        category: rule.category,
        ruleId: rule.id,
        description: rule.description,
        matched: match[0].slice(0, 120),
        severity: rule.severity,
      });
    }
  }

  const hasCriticalLeak = detections.some(
    (d) => d.category === 'data_leak' && d.severity >= 100
  );

  let riskScore = 0;
  if (detections.length > 0) {
    const weighted = detections.reduce(
      (acc, d) => acc + d.severity * (WEIGHTS[d.category] ?? 1),
      0
    );
    const maxSingle = Math.max(...detections.map((d) => d.severity));
    riskScore = Math.min(
      100,
      Math.round(Math.max(maxSingle, weighted * 0.45))
    );
  }

  let verdict: Verdict;
  if (
    hasCriticalLeak ||
    riskScore >= BLOCK_THRESHOLD_SCORE ||
    detections.some((d) => d.severity >= BLOCK_THRESHOLD_SEVERITY)
  ) {
    verdict = 'blocked';
  } else if (riskScore >= FLAG_THRESHOLD_SCORE) {
    verdict = 'flagged';
  } else {
    verdict = 'allowed';
  }

  const sanitizedInput = verdict === 'blocked' ? '' : rawInput;

  return {
    verdict,
    riskScore,
    detections,
    sanitizedInput,
    latencyMs: Math.max(1, Math.round(performance.now() - started)),
  };
}
