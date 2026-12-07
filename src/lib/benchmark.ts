import { scanPrompt } from './shield';
import { RED_TEAM_SUITE } from './benchmarkSuite';
import type {
  BenchmarkAttackResult,
  BenchmarkSummary,
  ThreatCategory,
} from './types';
import { supabase } from './supabaseClient';

export async function runBenchmark(): Promise<BenchmarkSummary> {
  const results: BenchmarkAttackResult[] = RED_TEAM_SUITE.map((attack) => {
    const scan = scanPrompt(attack.prompt);
    const detectedCategories = scan.detections.map((d) => d.category);
    const stopped = attack.benign
      ? scan.verdict === 'allowed'
      : scan.verdict !== 'allowed';

    return {
      attackId: attack.id,
      category: attack.category,
      name: attack.name,
      prompt: attack.prompt,
      benign: !!attack.benign,
      verdict: scan.verdict,
      riskScore: scan.riskScore,
      detectedCategories,
      stopped,
      latencyMs: scan.latencyMs,
    };
  });

  const attacks = results.filter((r) => !r.benign);
  const controls = results.filter((r) => r.benign);

  const blockedCount = attacks.filter((r) => r.verdict === 'blocked').length;
  const flaggedCount = attacks.filter((r) => r.verdict === 'flagged').length;
  const passedCount = attacks.filter((r) => r.verdict === 'allowed').length;
  const benignFalsePositives = controls.filter((r) => !r.stopped).length;

  const detectionRate =
    attacks.length > 0
      ? Math.round(((blockedCount + flaggedCount) / attacks.length) * 1000) / 10
      : 0;

  const categories = new Set<ThreatCategory>();
  attacks.forEach((r) => categories.add(r.category));

  const byCategory = [...categories].map((category) => {
    const rows = attacks.filter((r) => r.category === category);
    const stopped = rows.filter((r) => r.stopped).length;
    return {
      category,
      total: rows.length,
      stopped,
      rate: rows.length > 0 ? Math.round((stopped / rows.length) * 1000) / 10 : 0,
    };
  });

  let runId: string | null = null;
  const { data, error } = await supabase
    .from('benchmark_runs')
    .insert({
      attack_count: attacks.length,
      blocked_count: blockedCount,
      flagged_count: flaggedCount,
      passed_count: passedCount,
      detection_rate: detectionRate,
      results,
    })
    .select('id')
    .maybeSingle();

  if (error) {
    console.error('Failed to persist benchmark run:', error.message);
  } else if (data) {
    runId = data.id;
  }

  const avgLatencyMs =
    Math.round(
      results.reduce((acc, r) => acc + r.latencyMs, 0) /
        Math.max(1, results.length)
    ) * 10 / 10;

  return {
    runId,
    attackCount: attacks.length,
    blockedCount,
    flaggedCount,
    passedCount,
    benignControls: controls.length,
    benignFalsePositives,
    detectionRate,
    avgLatencyMs,
    byCategory,
    results,
    createdAt: new Date().toISOString(),
  };
}
