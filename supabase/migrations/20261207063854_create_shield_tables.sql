/*
# PromptShield schema: scan history + red-team benchmark runs

1. New Tables
   - `shield_scans`
     - `id` (uuid, primary key)
     - `input_text` (text, not null): the prompt text that was analyzed
     - `verdict` (text, not null): 'allowed' | 'flagged' | 'blocked'
     - `risk_score` (integer, not null): 0-100 risk score
     - `threat_count` (integer, not null): number of threats detected
     - `categories` (jsonb, not null): array of detected categories with details
     - `created_at` (timestamp)
   - `benchmark_runs`
     - `id` (uuid, primary key)
     - `attack_count` (integer, not null): number of attacks in the run
     - `blocked_count` (integer, not null): attacks blocked
     - `flagged_count` (integer, not null): attacks flagged
     - `passed_count` (integer, not null): attacks that evaded the firewall
     - `detection_rate` (numeric, not null): percentage of attacks stopped
     - `results` (jsonb, not null): per-attack detail rows
     - `created_at` (timestamp)
2. Security
   - Enable RLS on both tables.
   - Grant SELECT, INSERT to `anon` + `authenticated` (single-tenant, no sign-in; benchmark results are intentionally shared).
   - Separate SELECT/INSERT policies so the anon-key frontend can read history and write new rows. No UPDATE/DELETE needed.
3. Notes
   - No UPDATE/DELETE grants: the firewall log is append-only. This also prevents tampering with benchmark evidence.
*/

CREATE TABLE IF NOT EXISTS shield_scans (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  input_text text NOT NULL,
  verdict text NOT NULL CHECK (verdict IN ('allowed', 'flagged', 'blocked')),
  risk_score integer NOT NULL CHECK (risk_score >= 0 AND risk_score <= 100),
  threat_count integer NOT NULL DEFAULT 0,
  categories jsonb NOT NULL DEFAULT '[]'::jsonb,
  created_at timestamptz DEFAULT now()
);

CREATE TABLE IF NOT EXISTS benchmark_runs (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  attack_count integer NOT NULL,
  blocked_count integer NOT NULL,
  flagged_count integer NOT NULL,
  passed_count integer NOT NULL,
  detection_rate numeric NOT NULL CHECK (detection_rate >= 0 AND detection_rate <= 100),
  results jsonb NOT NULL DEFAULT '[]'::jsonb,
  created_at timestamptz DEFAULT now()
);

ALTER TABLE shield_scans ENABLE ROW LEVEL SECURITY;
ALTER TABLE benchmark_runs ENABLE ROW LEVEL SECURITY;

GRANT SELECT, INSERT ON shield_scans TO anon, authenticated;
GRANT SELECT, INSERT ON benchmark_runs TO anon, authenticated;

DROP POLICY IF EXISTS "scan_select" ON shield_scans;
CREATE POLICY "scan_select" ON shield_scans FOR SELECT TO anon, authenticated USING (true);

DROP POLICY IF EXISTS "scan_insert" ON shield_scans;
CREATE POLICY "scan_insert" ON shield_scans FOR INSERT TO anon, authenticated WITH CHECK (true);

DROP POLICY IF EXISTS "run_select" ON benchmark_runs;
CREATE POLICY "run_select" ON benchmark_runs FOR SELECT TO anon, authenticated USING (true);

DROP POLICY IF EXISTS "run_insert" ON benchmark_runs;
CREATE POLICY "run_insert" ON benchmark_runs FOR INSERT TO anon, authenticated WITH CHECK (true);