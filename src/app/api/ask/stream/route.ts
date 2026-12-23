import { NextResponse } from "next/server";
import { z } from "zod";
import { runGrcAgent } from "../../../../agent/grc-agent.js";
import { getDbPool } from "../../../../db/singleton.js";
import { streamGrcQuestion } from "../../../../generation/rag-answer.js";
import { applyAuditSchema } from "../../../../security/audit-log.js";
import {
  checkAskRateLimit,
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

  const clientKey = extractClientIdentifier(request, session.sid);
  const rl = await checkAskRateLimit(clientKey);
  if (!rl.allowed) {
    const message =
      rl.reason === "daily_global_budget"
        ? "Se alcanzó la cuota diaria global de esta demostración pública. Intenta mañana o clona el repositorio para ejecutarlo localmente con Ollama."
        : `Has alcanzado el límite de ${rl.limit} consultas por ventana. Espera ${rl.retryAfterSeconds} s antes de reintentar.`;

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

  const stream = new ReadableStream<Uint8Array>({
    async start(controller) {
      try {
        const pool = getDbPool();
        await applyAuditSchema(pool);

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
