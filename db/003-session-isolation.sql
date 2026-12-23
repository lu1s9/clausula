-- Cláusula — Aislamiento de Audit Logs por sesión (Demo pública multi-visitante)
-- Garantiza que cada visitante solo vea sus propias consultas redactadas.

ALTER TABLE grc_audit_logs
  ADD COLUMN IF NOT EXISTS session_id TEXT;

CREATE INDEX IF NOT EXISTS idx_grc_audit_logs_session_id
  ON grc_audit_logs (session_id, created_at DESC);
