import assert from "node:assert/strict";
import { beforeEach, describe, it } from "node:test";
import { hasMinimumRelevance } from "../src/generation/rag-answer.js";
import type { RetrievedChunk } from "../src/retrieval/hybrid-search.js";
import {
  buildQueryCacheKey,
  getCachedAskResponse,
  normalizeQueryForCache,
  resetInMemoryQueryCache,
  setCachedAskResponse,
  type CachedAskPayload,
} from "../src/security/query-cache.js";

function makeChunk(
  overrides: Partial<RetrievedChunk> = {},
): RetrievedChunk {
  return {
    chunkId: "doc#0",
    docId: "doc",
    title: "Documento GRC",
    framework: "LFPDPPP",
    version: "1.0",
    status: "active",
    classification: "public",
    clauseId: "ART-22",
    sectionPath: "Capítulo III",
    pageNumber: 7,
    sourceUrl: null,
    content: "Contenido normativo",
    contextualizedContent: "Contenido normativo",
    vectorRank: 1,
    vectorSimilarity: 0.22,
    lexicalRank: null,
    lexicalScore: null,
    rrfScore: 0.016,
    ...overrides,
  };
}

describe("Role-Isolated Exact Query Cache (Anti-BOLA / FinOps)", () => {
  beforeEach(() => {
    resetInMemoryQueryCache();
  });

  it("normaliza acentos, mayúsculas y signos para maximizar hits exactos", () => {
    const a = normalizeQueryForCache("  ¿Qué son los derechos ARCO? ");
    const b = normalizeQueryForCache("que son los derechos arco");
    assert.equal(a, b);
    assert.equal(a, "que son los derechos arco");
  });

  it("aísla estrictamente la caché por rol (empleado nunca lee caché de ciso)", async () => {
    const cisoParams = {
      role: "ciso" as const,
      mode: "classic" as const,
      useReranker: false,
      topK: 6,
      queryRedacted: "¿Cuáles son los hallazgos de la auditoría 2026?",
      model: "test-model",
    };

    const empParams = {
      ...cisoParams,
      role: "empleado" as const,
    };

    assert.notEqual(
      buildQueryCacheKey(cisoParams),
      buildQueryCacheKey(empParams),
    );

    const payload: CachedAskPayload = {
      mode: "classic",
      query: cisoParams.queryRedacted,
      role: "ciso",
      status: "grounded",
      answer: "Hallazgo confidencial [AUD-2026-01].",
      missingInfo: null,
      guardrailNote: null,
      verifiedCitations: [],
      rejectedCitations: [],
      toolTrace: [],
      securityFlags: [],
      model: "test-model",
      usedReranker: false,
      stepsExecuted: 1,
      toolCallsExecuted: 0,
      cachedAtIso: new Date().toISOString(),
    };

    await setCachedAskResponse(cisoParams, payload, {
      ttlSeconds: 60,
      forceMemory: true,
    });

    const hitCiso = await getCachedAskResponse(
      { ...cisoParams, queryRedacted: "cuales son los hallazgos de la auditoria 2026" },
      { forceMemory: true },
    );
    const hitEmpleado = await getCachedAskResponse(empParams, {
      forceMemory: true,
    });

    assert.ok(hitCiso);
    assert.equal(hitCiso.answer, payload.answer);
    assert.equal(hitEmpleado, null);
  });
});

describe("Relevance Threshold Gate (FinOps + Grounding)", () => {
  it("corta temprano preguntas fuera de dominio con baja similitud vectorial y sin score léxico", () => {
    const decision = hasMinimumRelevance(
      [
        makeChunk({ vectorSimilarity: 0.21, lexicalScore: null }),
        makeChunk({ chunkId: "doc#1", vectorSimilarity: 0.19, lexicalScore: 0 }),
      ],
      0.34,
      0.05,
    );

    assert.equal(decision.relevant, false);
    assert.equal(decision.maxVectorSimilarity, 0.21);
  });

  it("permite continuar cuando supera el umbral vectorial o el umbral léxico", () => {
    const byVector = hasMinimumRelevance(
      [makeChunk({ vectorSimilarity: 0.42, lexicalScore: null })],
      0.34,
      0.05,
    );
    const byLexical = hasMinimumRelevance(
      [makeChunk({ vectorSimilarity: 0.25, lexicalScore: 0.12 })],
      0.34,
      0.05,
    );

    assert.equal(byVector.relevant, true);
    assert.equal(byLexical.relevant, true);
  });
});
