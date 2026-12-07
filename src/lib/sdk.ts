import { scanPrompt } from '@/lib/shield';
import { scanOutput } from '@/lib/outputGuard';
import type { ScanResult } from '@/lib/types';

export interface ProtectPromptResult extends ScanResult {
  /** The text to forward to your LLM: original when allowed/flagged, empty when blocked. */
  readonly output: string;
}

export interface GuardOutputResult extends ScanResult {
  /** The text to show the user: original when clean, redacted when leaks were found. */
  readonly output: string;
}

/**
 * Screen an inbound user prompt before it reaches your LLM.
 *
 * ```
 * const result = protectPrompt(userInput);
 * if (result.output === '') { throw new BlockedError(result); }
 * llm.complete(result.output);
 * ```
 */
export function protectPrompt(userInput: string): ProtectPromptResult {
  const scan = scanPrompt(userInput);
  return Object.freeze({ ...scan, output: scan.sanitizedInput });
}

/**
 * Screen an outbound LLM response before showing it to the user.
 * Leaked secrets and PII are redacted rather than dropped wholesale.
 */
export function guardOutput(llmResponse: string): GuardOutputResult {
  const scan = scanOutput(llmResponse);
  return Object.freeze({ ...scan, output: scan.sanitizedInput });
}

export type { ScanResult, Detection, Verdict, ThreatCategory } from '@/lib/types';
