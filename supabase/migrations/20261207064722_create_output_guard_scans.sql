/*
# Add output_guard_scans table for the Output Guard tab

1. New Tables
   - `output_guard_scans`
     - `id` (uuid, primary key)
     - `response_text` (text, not null): the LLM response that was analyzed
     - `verdict` (text, not null): 'allowed' | 'flagged' | 'blocked' (same enum as shield_scans)
     - `risk_score` (integer, not null): 0-100
     - `threat_count` (integer, not null): number of leaks detected in the response
     - `categories` (jsonb, not null): array of {category, ruleId} detections
     - `created_at` (timestamp)
2. Security
   - Enable RLS on `output_guard_scans`.
   - Grant SELECT, INSERT to `anon` + `authenticated` (single-tenant, no sign-in; log is intentionally shared, same model as shield_scans).
   - Separate SELECT/INSERT policies; no UPDATE/DELETE (append-only audit log).
*/

CREATE TABLE IF NOT EXISTS output_guard_scans (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  response_text text NOT NULL,
  verdict text NOT NULL CHECK (verdict IN ('allowed', 'flagged', 'blocked')),
  risk_score integer NOT NULL CHECK (risk_score >= 0 AND risk_score <= 100),
  threat_count integer NOT NULL DEFAULT 0,
  categories jsonb NOT NULL DEFAULT '[]'::jsonb,
  created_at timestamptz DEFAULT now()
);

ALTER TABLE output_guard_scans ENABLE ROW LEVEL SECURITY;

GRANT SELECT, INSERT ON output_guard_scans TO anon, authenticated;

DROP POLICY IF EXISTS "output_scan_select" ON output_guard_scans;
CREATE POLICY "output_scan_select" ON output_guard_scans FOR SELECT TO anon, authenticated USING (true);

DROP POLICY IF EXISTS "output_scan_insert" ON output_guard_scans;
CREATE POLICY "output_scan_insert" ON output_guard_scans FOR INSERT TO anon, authenticated WITH CHECK (true);