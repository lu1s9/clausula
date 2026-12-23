import { readFile } from "node:fs/promises";
import path from "node:path";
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

export async function applyAuditSchema(pool: Pool): Promise<void> {
  const files = ["db/002-audit-logs.sql", "db/003-session-isolation.sql"];
  for (const rel of files) {
    const sqlPath = path.resolve(process.cwd(), rel);
    const sql = await readFile(sqlPath, "utf-8");
    await pool.query(sql);
  }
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
