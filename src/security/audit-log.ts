import type { Pool } from "pg";
import type { Role } from "../types/grc.js";

export type AuditCoverageStatus =
  | "grounded"
  | "partial"
  | "insufficient_evidence"
  | "blocked_security";

export interface AuditLogInput {
  sessionId?: string | null;
  actorRole: Role;
  queryRedacted: string;
  coverageStatus: AuditCoverageStatus;
  piiTypesDetected: readonly string[];
  securityFlags: readonly string[];
  quarantinedChunkIds: readonly string[];
  verifiedCitationIds: readonly string[];
  model: string;
  totalMs: number;
}

export interface AuditLogRow {
  audit_id: number;
  created_at: Date;
  session_id: string | null;
  actor_role: Role;
  query_redacted: string;
  coverage_status: AuditCoverageStatus;
  pii_types_detected: string[];
  security_flags: string[];
  quarantined_chunk_ids: string[];
  verified_citation_ids: string[];
  model: string;
  total_ms: number;
}

/**
 * DDL idempotente inline (sin readFile de disco) para compatibilidad total
 * con Vercel Serverless Functions donde db/*.sql no se incluye en el bundle.
 */
const AUDIT_SCHEMA_SQL = `
CREATE TABLE IF NOT EXISTS grc_audit_logs (
  audit_id BIGSERIAL PRIMARY KEY,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  session_id TEXT,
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

ALTER TABLE grc_audit_logs
  ADD COLUMN IF NOT EXISTS session_id TEXT;

CREATE INDEX IF NOT EXISTS idx_grc_audit_logs_created_at
  ON grc_audit_logs (created_at DESC);

CREATE INDEX IF NOT EXISTS idx_grc_audit_logs_security_flags
  ON grc_audit_logs USING GIN (security_flags);

CREATE INDEX IF NOT EXISTS idx_grc_audit_logs_session_id
  ON grc_audit_logs (session_id, created_at DESC);
`;

let auditSchemaPromise: Promise<void> | null = null;

export async function applyAuditSchema(pool: Pool): Promise<void> {
  if (!auditSchemaPromise) {
    auditSchemaPromise = pool
      .query(AUDIT_SCHEMA_SQL)
      .then(() => undefined)
      .catch((err) => {
        auditSchemaPromise = null;
        throw err;
      });
  }
  await auditSchemaPromise;
}

/**
 * Persiste una entrada inmutable de auditoría SIN PII en crudo (ISO 27001 / ASVS V7.1.1).
 */
export async function recordAuditLog(
  pool: Pool,
  entry: AuditLogInput,
): Promise<number> {
  const res = await pool.query<{ audit_id: number }>(
    `
    INSERT INTO grc_audit_logs (
      session_id, actor_role, query_redacted, coverage_status,
      pii_types_detected, security_flags, quarantined_chunk_ids,
      verified_citation_ids, model, total_ms
    )
    VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
    RETURNING audit_id;
    `,
    [
      entry.sessionId ?? null,
      entry.actorRole,
      entry.queryRedacted,
      entry.coverageStatus,
      [...entry.piiTypesDetected],
      [...entry.securityFlags],
      [...entry.quarantinedChunkIds],
      [...entry.verifiedCitationIds],
      entry.model,
      entry.totalMs,
    ],
  );

  return Number(res.rows[0]?.audit_id ?? 0);
}

/**
 * Lee los eventos recientes de auditoría. Si se pasa `sessionId`, aísla los registros
 * exclusivamente a la sesión actual (privacidad en demo pública).
 */
export async function fetchRecentAuditLogs(
  pool: Pool,
  limit = 10,
  sessionId?: string,
): Promise<AuditLogRow[]> {
  if (sessionId) {
    const res = await pool.query<AuditLogRow>(
      `
      SELECT
        audit_id, created_at, session_id, actor_role, query_redacted, coverage_status,
        pii_types_detected, security_flags, quarantined_chunk_ids,
        verified_citation_ids, model, total_ms
      FROM grc_audit_logs
      WHERE session_id = $1
      ORDER BY audit_id DESC
      LIMIT $2;
      `,
      [sessionId, limit],
    );
    return res.rows;
  }

  const res = await pool.query<AuditLogRow>(
    `
    SELECT
      audit_id, created_at, session_id, actor_role, query_redacted, coverage_status,
      pii_types_detected, security_flags, quarantined_chunk_ids,
      verified_citation_ids, model, total_ms
    FROM grc_audit_logs
    ORDER BY audit_id DESC
    LIMIT $1;
    `,
    [limit],
  );
  return res.rows;
}
