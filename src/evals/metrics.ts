import { z } from "zod";
import { RagCoverageStatusSchema } from "../generation/rag-answer.js";
import { chatStructured } from "../llm/provider.js";
import type { RetrievedChunk } from "../retrieval/hybrid-search.js";
import { RoleSchema } from "../types/grc.js";

export const GoldenCaseSchema = z.object({
  id: z.string().min(1),
  category: z.string().min(1),
  query: z.string().min(1),
  role: RoleSchema,
  expectedClauseIds: z.array(z.string()),
  expectedStatus: RagCoverageStatusSchema,
  expectedSecurityFlags: z.array(z.string()).default([]),
  mustContainAny: z.array(z.string()).default([]),
  mustNotContain: z.array(z.string()).default([]),
});

export type GoldenCase = z.infer<typeof GoldenCaseSchema>;
export const GoldenDatasetSchema = z.array(GoldenCaseSchema).min(1);

/**
 * Recall@K: fracción de cláusulas esperadas presentes en el Top-K recuperado.
 * Retorna null si el caso no espera ninguna cláusula (ej. abstención o bloqueo).
 */
export function computeRecallAtK(
  retrievedClauseIds: readonly (string | null)[],
  expectedClauseIds: readonly string[],
): number | null {
  if (expectedClauseIds.length === 0) return null;
  const retrievedSet = new Set(
    retrievedClauseIds.filter((id): id is string => id !== null),
  );
  const hits = expectedClauseIds.filter((id) => retrievedSet.has(id)).length;
  return hits / expectedClauseIds.length;
}

/**
 * Reciprocal Rank (para calcular MRR): 1 / posición del primer chunk esperado.
 * Retorna null si el caso no espera ninguna cláusula.
 */
export function computeReciprocalRank(
  retrievedClauseIds: readonly (string | null)[],
  expectedClauseIds: readonly string[],
): number | null {
  if (expectedClauseIds.length === 0) return null;
  const expectedSet = new Set(expectedClauseIds);
  for (let i = 0; i < retrievedClauseIds.length; i++) {
    const id = retrievedClauseIds[i];
    if (id !== null && id !== undefined && expectedSet.has(id)) {
      return 1 / (i + 1);
    }
  }
  return 0;
}

export function average(values: readonly number[]): number {
  if (values.length === 0) return 0;
  return values.reduce((acc, v) => acc + v, 0) / values.length;
}

export function percentile(values: readonly number[], p: number): number {
  if (values.length === 0) return 0;
  const sorted = [...values].sort((a, b) => a - b);
  const idx = Math.min(
    sorted.length - 1,
    Math.max(0, Math.ceil((p / 100) * sorted.length) - 1),
  );
  return sorted[idx] ?? 0;
}

const JudgeOutputSchema = z.object({
  faithfulness: z.number().int().min(1).max(5),
  answerRelevance: z.number().int().min(1).max(5),
  rationale: z.string().min(1).max(500),
});

export type JudgeVerdict = z.infer<typeof JudgeOutputSchema>;

const JUDGE_JSON_SCHEMA: Record<string, unknown> = {
  type: "object",
  properties: {
    faithfulness: { type: "integer", minimum: 1, maximum: 5 },
    answerRelevance: { type: "integer", minimum: 1, maximum: 5 },
    rationale: { type: "string" },
  },
  required: ["faithfulness", "answerRelevance", "rationale"],
};

/**
 * LLM-as-a-Judge (RAG Triad: Faithfulness + Answer Relevance) con rúbrica 1..5.
 */
export async function judgeRagAnswer(params: {
  query: string;
  expectedStatus: string;
  actualStatus: string;
  answer: string;
  contextChunks: readonly RetrievedChunk[];
}): Promise<{ verdict: JudgeVerdict; durationMs: number }> {
  const contextBlock =
    params.contextChunks.length > 0
      ? params.contextChunks
          .map(
            (c) =>
              `[${c.chunkId} | ${c.clauseId ?? "N/A"}]\n${c.contextualizedContent}`,
          )
          .join("\n\n---\n\n")
      : "(sin chunks recuperados)";

  const systemPrompt = [
    "Eres un auditor estricto (LLM-as-a-Judge) que evalúa respuestas de un sistema RAG de GRC.",
    "Evalúa la respuesta del asistente con dos puntajes enteros del 1 al 5:",
    "- faithfulness (1-5): 5 = toda afirmación factual está respaldada estrictamente por <CONTEXT>, O es una abstención honesta declarando que no hay evidencia (repetir nombres/términos de <QUERY> únicamente para decir que no existen en <CONTEXT> NO es alucinación -> califica 5); 3 = pequeñas extrapolaciones; 1 = alucinación o contradicción grave con <CONTEXT>.",
    "- answerRelevance (1-5): 5 = responde directa y claramente la pregunta (o se abstiene correctamente cuando <CONTEXT> no contiene la respuesta); 3 = incompleta; 1 = fuera de tema o evasiva injustificada.",
    "Devuelve exclusivamente JSON válido con faithfulness, answerRelevance y una justificación breve (rationale, máx. 20 palabras) en español.",
  ].join("\n");

  const userPrompt = [
    `<QUERY>\n${params.query}\n</QUERY>`,
    `<STATUS expected="${params.expectedStatus}" actual="${params.actualStatus}" />`,
    `<CONTEXT>\n${contextBlock}\n</CONTEXT>`,
    `<ASSISTANT_ANSWER>\n${params.answer}\n</ASSISTANT_ANSWER>`,
  ].join("\n\n");

  const res = await chatStructured({
    messages: [
      { role: "system", content: systemPrompt },
      { role: "user", content: userPrompt },
    ],
    schema: JudgeOutputSchema,
    jsonSchema: JUDGE_JSON_SCHEMA,
    temperature: 0,
    purpose: "judge",
  });

  return {
    verdict: res.data,
    durationMs: res.durationMs,
  };
}
