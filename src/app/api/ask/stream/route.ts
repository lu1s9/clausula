import { NextResponse } from "next/server";
import { z } from "zod";
import { runGrcAgent } from "../../../../agent/grc-agent.js";
import { getDbPool } from "../../../../db/singleton.js";
import { streamGrcQuestion } from "../../../../generation/rag-answer.js";
import {
  applyAuditSchema,
  recordAuditLog,
} from "../../../../security/audit-log.js";
import { redactPii } from "../../../../security/pii.js";
import { detectPromptInjection } from "../../../../security/prompt-guard.js";
import {
  getCachedAskResponse,
  setCachedAskResponse,
} from "../../../../security/query-cache.js";
import {
  checkAskRateLimit,
  checkDailyGlobalBudget,
  extractClientIdentifier,
} from "../../../../security/rate-limit.js";
import { readSessionFromRequest } from "../../../../security/session.js";

export const dynamic = "force-dynamic";
export const maxDuration = 60;

const StreamAskRequestSchema = z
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

function encodeSse(event: string, data: unknown): Uint8Array {
  return new TextEncoder().encode(
    `event: ${event}\ndata: ${JSON.stringify(data)}\n\n`,
  );
}

export async function POST(request: Request) {
  const startedAt = performance.now();
  const session = readSessionFromRequest(request);
  if (!session) {
    return NextResponse.json(
      {
        error:
          "Sesión no verificada o expirada. Selecciona un rol de demostración para emitir una cookie firmada.",
      },
      { status: 401 },
    );
  }

  // 1) Rate limit por IP hasheada (anti-cookie-reset, OWASP LLM10)
  const clientKey = extractClientIdentifier(request, session.sid);
  const rl = await checkAskRateLimit(clientKey, { skipDailyBudget: true });
  if (!rl.allowed) {
    return NextResponse.json(
      {
        error: `Has alcanzado el límite de ${rl.limit} consultas por ventana. Espera ${rl.retryAfterSeconds} s antes de reintentar.`,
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
    return NextResponse.json({ error: "Cuerpo JSON inválido." }, { status: 400 });
  }

  const parsed = StreamAskRequestSchema.safeParse(rawBody);
  if (!parsed.success) {
    return NextResponse.json(
      {
        error:
          "Solicitud inválida (el rol se deriva únicamente de la cookie firmada en servidor).",
      },
      { status: 400 },
    );
  }

  const { query, mode, useReranker, topK } = parsed.data;

  // 2) Pre-chequeo local ($0): PII Masking + Direct Prompt Injection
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

  // 3) Caché exacta aislada por rol (Upstash Redis / memoria): HIT = $0 LLM y no consume cuota global diaria
  const cached = canUseCache ? await getCachedAskResponse(cacheParams) : null;

  if (!cached && !injectionPreCheck.suspicious) {
    const budget = await checkDailyGlobalBudget();
    if (!budget.allowed) {
      return NextResponse.json(
        {
          error:
            "Se alcanzó la cuota diaria global de esta demostración pública. Intenta mañana o clona el repositorio para ejecutarlo localmente con Ollama.",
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

  const stream = new ReadableStream<Uint8Array>({
    async start(controller) {
      try {
        const pool = getDbPool();
        await applyAuditSchema(pool);

        if (cached) {
          for (const trace of cached.toolTrace) {
            controller.enqueue(encodeSse("tool", trace));
          }

          const pieces = cached.answer.match(/\S+\s*/g) ?? [cached.answer];
          for (let i = 0; i < pieces.length; i += 4) {
            const delta = pieces.slice(i, i + 4).join("");
            controller.enqueue(encodeSse("token", { delta }));
          }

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
              verifiedCitationIds: cached.verifiedCitations.map(
                (c) => c.chunkId,
              ),
              model: `${cached.model} (cache)`,
              totalMs,
            });
          } catch {
            auditId = null;
          }

          controller.enqueue(
            encodeSse("done", {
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
              ttftMs: totalMs,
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
            }),
          );
          controller.close();
          return;
        }

        if (mode === "agentic") {
          const agentRes = await runGrcAgent(
            pool,
            {
              query,
              role: session.role,
              sessionId: session.sid,
              maxSteps: 4,
              recordAudit: true,
            },
            {
              onToolTrace: (entry) => {
                controller.enqueue(encodeSse("tool", entry));
              },
            },
          );

          // Entrega progresiva de la síntesis agéntica para mantener lectura fluida
          const pieces = agentRes.answer.match(/\S+\s*/g) ?? [agentRes.answer];
          for (let i = 0; i < pieces.length; i += 3) {
            const delta = pieces.slice(i, i + 3).join("");
            controller.enqueue(encodeSse("token", { delta }));
          }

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

          controller.enqueue(
            encodeSse("done", {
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
              ttftMs: null,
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
            }),
          );
          controller.close();
          return;
        }

        const classicRes = await streamGrcQuestion(
          pool,
          {
            query,
            role: session.role,
            sessionId: session.sid,
            topK,
            useReranker,
            recordAudit: true,
          },
          {
            onSources: (payload) => {
              controller.enqueue(
                encodeSse("sources", {
                  retrievalMs: payload.retrievalMs,
                  rerankMs: payload.rerankMs,
                  security: payload.security,
                  candidates: payload.retrievedChunks.map((c) => ({
                    chunkId: c.chunkId,
                    clauseId: c.clauseId,
                    title: c.title,
                    framework: c.framework,
                    version: c.version,
                    classification: c.classification,
                    pageNumber: c.pageNumber,
                    sourceUrl: c.sourceUrl,
                    quote:
                      c.content.slice(0, 220) +
                      (c.content.length > 220 ? "..." : ""),
                  })),
                }),
              );
            },
            onToken: (delta) => {
              controller.enqueue(encodeSse("token", { delta }));
            },
          },
        );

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

        controller.enqueue(
          encodeSse("done", {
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
            ttftMs: classicRes.ttftMs,
            telemetry: {
              ...classicRes.telemetry,
              stepsExecuted: 1,
              toolCallsExecuted: 0,
              cacheHit: false,
            },
          }),
        );
        controller.close();
      } catch (err) {
        console.error(
          "[/api/ask/stream] Error:",
          err instanceof Error ? err.message : "Unknown error",
        );
        controller.enqueue(
          encodeSse("error", {
            error:
              "Error interno al procesar la consulta en streaming. Verifica la conexión a PostgreSQL y al proveedor configurado.",
          }),
        );
        controller.close();
      }
    },
  });

  return new Response(stream, {
    headers: {
      "Content-Type": "text/event-stream; charset=utf-8",
      "Cache-Control": "no-cache, no-transform",
      Connection: "keep-alive",
      "X-Accel-Buffering": "no",
    },
  });
}
