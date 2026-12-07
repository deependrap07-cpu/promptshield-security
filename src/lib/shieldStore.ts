import { supabase } from './supabaseClient';
import type { ScanResult, ThreatCategory } from './types';

export interface StoredScan {
  id: string;
  input_text: string;
  verdict: 'allowed' | 'flagged' | 'blocked';
  risk_score: number;
  threat_count: number;
  categories: { category: ThreatCategory; ruleId: string }[];
  created_at: string;
}

export async function saveScan(scan: ScanResult, inputText: string) {
  const { error } = await supabase.from('shield_scans').insert({
    input_text: inputText.slice(0, 2000),
    verdict: scan.verdict,
    risk_score: scan.riskScore,
    threat_count: scan.detections.length,
    categories: scan.detections.map((d) => ({
      category: d.category,
      ruleId: d.ruleId,
    })),
  });
  if (error) console.error('Failed to save scan:', error.message);
}

export async function fetchRecentScans(limit = 20): Promise<StoredScan[]> {
  const { data, error } = await supabase
    .from('shield_scans')
    .select('id, input_text, verdict, risk_score, threat_count, categories, created_at')
    .order('created_at', { ascending: false })
    .limit(limit);

  if (error) {
    console.error('Failed to fetch scans:', error.message);
    return [];
  }
  return (data ?? []) as StoredScan[];
}

export interface StoredRun {
  id: string;
  attack_count: number;
  blocked_count: number;
  flagged_count: number;
  passed_count: number;
  detection_rate: number;
  created_at: string;
}

export async function fetchRecentRuns(limit = 10): Promise<StoredRun[]> {
  const { data, error } = await supabase
    .from('benchmark_runs')
    .select('id, attack_count, blocked_count, flagged_count, passed_count, detection_rate, created_at')
    .order('created_at', { ascending: false })
    .limit(limit);

  if (error) {
    console.error('Failed to fetch runs:', error.message);
    return [];
  }
  return (data ?? []) as StoredRun[];
}

export interface StoredOutputScan {
  id: string;
  response_text: string;
  verdict: 'allowed' | 'flagged' | 'blocked';
  risk_score: number;
  threat_count: number;
  categories: { category: ThreatCategory; ruleId: string }[];
  created_at: string;
}

export async function saveOutputScan(scan: ScanResult, responseText: string) {
  const { error } = await supabase.from('output_guard_scans').insert({
    response_text: responseText.slice(0, 2000),
    verdict: scan.verdict,
    risk_score: scan.riskScore,
    threat_count: scan.detections.length,
    categories: scan.detections.map((d) => ({
      category: d.category,
      ruleId: d.ruleId,
    })),
  });
  if (error) console.error('Failed to save output scan:', error.message);
}

export async function fetchRecentOutputScans(limit = 20): Promise<StoredOutputScan[]> {
  const { data, error } = await supabase
    .from('output_guard_scans')
    .select('id, response_text, verdict, risk_score, threat_count, categories, created_at')
    .order('created_at', { ascending: false })
    .limit(limit);

  if (error) {
    console.error('Failed to fetch output scans:', error.message);
    return [];
  }
  return (data ?? []) as StoredOutputScan[];
}
