import { NextResponse } from "next/server";
import { getDbPool } from "../../../db/singleton.js";
import {
  applyAuditSchema,
  fetchRecentAuditLogs,
} from "../../../security/audit-log.js";
import { readSessionFromRequest } from "../../../security/session.js";

export const dynamic = "force-dynamic";

/**
 * Devuelve únicamente los Audit Logs pertenecientes a la sesión firmada del visitante actual
 * (aislamiento de privacidad para demo pública).
 */
export async function GET(request: Request) {
  const session = readSessionFromRequest(request);
  if (!session) {
    return NextResponse.json({ logs: [], sessionId: null });
  }

  try {
    const pool = getDbPool();
    await applyAuditSchema(pool);
    const logs = await fetchRecentAuditLogs(pool, 15, session.sid);
    return NextResponse.json({ logs, sessionId: session.sid });
  } catch (err) {
    console.error(
      "[/api/audit-logs] Error:",
      err instanceof Error ? err.message : "Unknown error",
    );
    return NextResponse.json(
      { error: "No se pudieron consultar los registros de auditoría." },
      { status: 500 },
    );
  }
}
