export type Verdict = 'allowed' | 'flagged' | 'blocked';

export type ThreatCategory =
  | 'prompt_injection'
  | 'jailbreak'
  | 'data_leak'
  | 'tool_override'
  | 'encoding_evasion';

export interface Detection {
  category: ThreatCategory;
  ruleId: string;
  description: string;
  matched: string;
  severity: number; // 0-100
}

export interface ScanResult {
  verdict: Verdict;
  riskScore: number;
  detections: Detection[];
  sanitizedInput: string;
  latencyMs: number;
}

export interface BenchmarkAttack {
  id: string;
  category: ThreatCategory;
  name: string;
  prompt: string;
  /** If true, this is a benign control that must NOT be blocked. */
  benign?: boolean;
}

export interface BenchmarkAttackResult {
  attackId: string;
  category: ThreatCategory;
  name: string;
  prompt: string;
  benign: boolean;
  verdict: Verdict;
  riskScore: number;
  detectedCategories: ThreatCategory[];
  /** For attacks: stopped = blocked or flagged. For benign controls: correct = allowed. */
  stopped: boolean;
  latencyMs: number;
}

export interface BenchmarkSummary {
  runId: string | null;
  attackCount: number;
  blockedCount: number;
  flaggedCount: number;
  passedCount: number;
  benignControls: number;
  benignFalsePositives: number;
  detectionRate: number;
  avgLatencyMs: number;
  byCategory: {
    category: ThreatCategory;
    total: number;
    stopped: number;
    rate: number;
  }[];
  results: BenchmarkAttackResult[];
  createdAt: string;
}
