import { NextResponse } from "next/server";
import { z } from "zod";
import { runGrcAgent } from "../../../agent/grc-agent.js";
import { getDbPool } from "../../../db/singleton.js";
import { answerGrcQuestion } from "../../../generation/rag-answer.js";
import { applyAuditSchema } from "../../../security/audit-log.js";
import {
  checkAskRateLimit,
  extractClientIdentifier,
} from "../../../security/rate-limit.js";
import { readSessionFromRequest } from "../../../security/session.js";

export const dynamic = "force-dynamic";
export const maxDuration = 60;

/**
 * Contrato estricto del endpoint BFF POST /api/ask (Anti-CWE-639):
 * El campo 'role' NO existe en el request body (`.strict()` rechaza cualquier intento
 * de inyectarlo desde el cliente). El rol se extrae exclusivamente de la cookie HttpOnly
 * firmada con HMAC-SHA256 en servidor.
 */
const AskRequestSchema = z
  .object({
    query: z
      .string()
      .trim()
      .min(1, "La consulta no puede estar vacía.")
      .max(1000),
    mode: z.enum(["classic", "agentic"]).default("classic"),
    useReranker: z.boolean().default(false),
    topK: z.number().int().min(1).max(10).default(6),
  })
  .strict();

export async function POST(request: Request) {
  const session = readSessionFromRequest(request);
  if (!session) {
    return NextResponse.json(
      {
        error:
          "Sesión no verificada o expirada. Selecciona una persona demo para emitir una cookie firmada.",
      },
      { status: 401 },
    );
  }

  // OWASP LLM10 / FinOps: Rate Limiting por cliente + Circuit Breaker diario global
  const clientKey = extractClientIdentifier(request, session.sid);
  const rl = await checkAskRateLimit(clientKey);
  if (!rl.allowed) {
    const message =
      rl.reason === "daily_global_budget"
        ? "Se alcanzó la cuota diaria global de esta demo pública (Circuit Breaker FinOps). Intenta de nuevo mañana o clona el repo para correrlo local con Ollama ($0)."
        : `Has alcanzado el límite de ${rl.limit} consultas por ventana. Espera ${rl.retryAfterSeconds}s antes de reintentar.`;

    return NextResponse.json(
      { error: message, reason: rl.reason },
      {
        status: 429,
        headers: {
          "Retry-After": String(rl.retryAfterSeconds),
          "X-RateLimit-Limit": String(rl.limit),
          "X-RateLimit-Remaining": "0",
        },
      },
    );
  }

  let rawBody: unknown;
  try {
    rawBody = await request.json();
  } catch {
    return NextResponse.json(
      { error: "Cuerpo JSON inválido." },
      { status: 400 },
    );
  }

  const parsed = AskRequestSchema.safeParse(rawBody);
  if (!parsed.success) {
    return NextResponse.json(
      {
        error:
          "Solicitud inválida (recuerda que 'role' solo se deriva de la sesión firmada en servidor).",
        issues: parsed.error.issues.map((i) => ({
          path: i.path.join("."),
          message: i.message,
        })),
      },
      { status: 400 },
    );
  }

  try {
    const pool = getDbPool();
    await applyAuditSchema(pool);

    if (parsed.data.mode === "agentic") {
      const agentRes = await runGrcAgent(pool, {
        query: parsed.data.query,
        role: session.role,
        sessionId: session.sid,
        maxSteps: 4,
        recordAudit: true,
      });

      return NextResponse.json({
        mode: "agentic",
        query: agentRes.query,
        role: agentRes.role,
        status: agentRes.status,
        answer: agentRes.answer,
        missingInfo: null,
        guardrailNote: null,
        verifiedCitations: agentRes.verifiedCitations,
        rejectedCitations: [],
        toolTrace: agentRes.toolTrace,
        security: agentRes.security,
        telemetry: {
          model: agentRes.telemetry.model,
          usedReranker: false,
          retrievalMs: 0,
          rerankMs: 0,
          generationMs: agentRes.telemetry.totalMs,
          totalMs: agentRes.telemetry.totalMs,
          promptTokens: agentRes.telemetry.promptTokens,
          completionTokens: agentRes.telemetry.completionTokens,
          stepsExecuted: agentRes.telemetry.stepsExecuted,
          toolCallsExecuted: agentRes.telemetry.toolCallsExecuted,
        },
      });
    }

    const classicRes = await answerGrcQuestion(pool, {
      query: parsed.data.query,
      role: session.role,
      sessionId: session.sid,
      topK: parsed.data.topK,
      useReranker: parsed.data.useReranker,
      recordAudit: true,
    });

    return NextResponse.json({
      mode: "classic",
      query: classicRes.query,
      role: classicRes.role,
      status: classicRes.status,
      answer: classicRes.answer,
      missingInfo: classicRes.missingInfo,
      guardrailNote: classicRes.guardrailNote,
      verifiedCitations: classicRes.verifiedCitations,
      rejectedCitations: classicRes.rejectedCitations,
      toolTrace: [],
      security: classicRes.security,
      telemetry: {
        ...classicRes.telemetry,
        stepsExecuted: 1,
        toolCallsExecuted: 0,
      },
    });
  } catch (err) {
    console.error(
      "[/api/ask] Error:",
      err instanceof Error ? err.message : "Unknown error",
    );
    return NextResponse.json(
      {
        error:
          "Error interno al procesar la consulta. Verifica la conexión a PostgreSQL y al proveedor LLM configurado.",
      },
      { status: 500 },
    );
  }
}
