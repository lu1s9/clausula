import { NextResponse } from "next/server";
import { z } from "zod";
import { runGrcAgent } from "../../../agent/grc-agent.js";
import { getDbPool } from "../../../db/singleton.js";
import { answerGrcQuestion } from "../../../generation/rag-answer.js";
import {
  applyAuditSchema,
  recordAuditLog,
} from "../../../security/audit-log.js";
import { redactPii } from "../../../security/pii.js";
import { detectPromptInjection } from "../../../security/prompt-guard.js";
import {
  getCachedAskResponse,
  setCachedAskResponse,
} from "../../../security/query-cache.js";
import {
  checkAskRateLimit,
  checkDailyGlobalBudget,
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
  const startedAt = performance.now();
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

  // OWASP LLM10 / FinOps: Rate Limiting por IP hasheada (anti-cookie-reset)
  const clientKey = extractClientIdentifier(request, session.sid);
  const rl = await checkAskRateLimit(clientKey, { skipDailyBudget: true });
  if (!rl.allowed) {
    return NextResponse.json(
      {
        error: `Has alcanzado el límite de ${rl.limit} consultas por ventana. Espera ${rl.retryAfterSeconds}s antes de reintentar.`,
        reason: rl.reason,
      },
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

  const { query, mode, useReranker, topK } = parsed.data;
  const piiPreCheck = redactPii(query);
  const injectionPreCheck = detectPromptInjection(piiPreCheck.redactedText);
  const canUseCache = !piiPreCheck.hadPii && !injectionPreCheck.suspicious;
  const cacheParams = {
    role: session.role,
    mode,
    useReranker,
    topK,
    queryRedacted: piiPreCheck.redactedText,
  };

  try {
    const pool = getDbPool();
    await applyAuditSchema(pool);

    const cached = canUseCache ? await getCachedAskResponse(cacheParams) : null;
    if (cached) {
      const totalMs = Math.round(performance.now() - startedAt);
      const securityFlags = cached.securityFlags.includes("EXACT_CACHE_HIT")
        ? cached.securityFlags
        : [...cached.securityFlags, "EXACT_CACHE_HIT"];

      let auditId: number | null = null;
      try {
        auditId = await recordAuditLog(pool, {
          sessionId: session.sid,
          actorRole: session.role,
          queryRedacted: cached.query,
          coverageStatus: cached.status,
          piiTypesDetected: [],
          securityFlags,
          quarantinedChunkIds: [],
          verifiedCitationIds: cached.verifiedCitations.map((c) => c.chunkId),
          model: `${cached.model} (cache)`,
          totalMs,
        });
      } catch {
        auditId = null;
      }

      return NextResponse.json({
        mode: cached.mode,
        query: cached.query,
        role: cached.role,
        status: cached.status,
        answer: cached.answer,
        missingInfo: cached.missingInfo,
        guardrailNote: cached.guardrailNote,
        verifiedCitations: cached.verifiedCitations,
        rejectedCitations: cached.rejectedCitations,
        toolTrace: cached.toolTrace,
        security: {
          queryRedacted: cached.query,
          piiDetected: [],
          securityFlags,
          quarantinedChunkIds: [],
          auditId,
        },
        telemetry: {
          model: `${cached.model} (cache)`,
          usedReranker: cached.usedReranker,
          retrievalMs: 0,
          rerankMs: 0,
          generationMs: 0,
          totalMs,
          promptTokens: 0,
          completionTokens: 0,
          stepsExecuted: cached.stepsExecuted,
          toolCallsExecuted: cached.toolCallsExecuted,
          cacheHit: true,
        },
      });
    }

    if (!injectionPreCheck.suspicious) {
      const budget = await checkDailyGlobalBudget();
      if (!budget.allowed) {
        return NextResponse.json(
          {
            error:
              "Se alcanzó la cuota diaria global de esta demo pública (Circuit Breaker FinOps). Intenta de nuevo mañana o clona el repo para correrlo local con Ollama ($0).",
            reason: budget.reason,
          },
          {
            status: 429,
            headers: {
              "Retry-After": String(budget.retryAfterSeconds),
              "X-RateLimit-Limit": String(budget.limit),
              "X-RateLimit-Remaining": "0",
            },
          },
        );
      }
    }

    if (mode === "agentic") {
      const agentRes = await runGrcAgent(pool, {
        query,
        role: session.role,
        sessionId: session.sid,
        maxSteps: 4,
        recordAudit: true,
      });

      if (
        canUseCache &&
        agentRes.status !== "blocked_security" &&
        agentRes.security.quarantinedChunkIds.length === 0
      ) {
        await setCachedAskResponse(cacheParams, {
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
          securityFlags: agentRes.security.securityFlags,
          model: agentRes.telemetry.model,
          usedReranker: false,
          stepsExecuted: agentRes.telemetry.stepsExecuted,
          toolCallsExecuted: agentRes.telemetry.toolCallsExecuted,
          cachedAtIso: new Date().toISOString(),
        });
      }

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
          cacheHit: false,
        },
      });
    }

    const classicRes = await answerGrcQuestion(pool, {
      query,
      role: session.role,
      sessionId: session.sid,
      topK,
      useReranker,
      recordAudit: true,
    });

    if (
      canUseCache &&
      classicRes.status !== "blocked_security" &&
      classicRes.security.quarantinedChunkIds.length === 0
    ) {
      await setCachedAskResponse(cacheParams, {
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
        securityFlags: classicRes.security.securityFlags,
        model: classicRes.telemetry.model,
        usedReranker: classicRes.telemetry.usedReranker,
        stepsExecuted: 1,
        toolCallsExecuted: 0,
        cachedAtIso: new Date().toISOString(),
      });
    }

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
        cacheHit: false,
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
