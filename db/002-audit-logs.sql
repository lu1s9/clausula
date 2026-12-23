-- Cláusula — Tabla de Audit Logs (ISO/IEC 27001 / SOC 2 / OWASP ASVS V7.1.1)
-- Diseñada para no repudio SIN almacenar PII en crudo ni contenido confidencial filtrado.

CREATE TABLE IF NOT EXISTS grc_audit_logs (
  audit_id BIGSERIAL PRIMARY KEY,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  actor_role TEXT NOT NULL CHECK (actor_role IN ('empleado', 'auditor', 'ciso')),
  query_redacted TEXT NOT NULL,
  coverage_status TEXT NOT NULL CHECK (
    coverage_status IN ('grounded', 'partial', 'insufficient_evidence', 'blocked_security')
  ),
  pii_types_detected TEXT[] NOT NULL DEFAULT '{}',
  security_flags TEXT[] NOT NULL DEFAULT '{}',
  quarantined_chunk_ids TEXT[] NOT NULL DEFAULT '{}',
  verified_citation_ids TEXT[] NOT NULL DEFAULT '{}',
  model TEXT NOT NULL,
  total_ms INTEGER NOT NULL CHECK (total_ms >= 0)
);

CREATE INDEX IF NOT EXISTS idx_grc_audit_logs_created_at
  ON grc_audit_logs (created_at DESC);

CREATE INDEX IF NOT EXISTS idx_grc_audit_logs_security_flags
  ON grc_audit_logs USING GIN (security_flags);
