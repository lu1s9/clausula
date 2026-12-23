import { createDbPool } from "../db/client.js";
import {
  hybridSearchRrf,
  lexicalSearch,
  vectorSearch,
  type RetrievedChunk,
} from "../retrieval/hybrid-search.js";
import { rerankCandidates } from "../retrieval/reranker.js";
import type { Role } from "../types/grc.js";

function formatCompact(chunks: readonly RetrievedChunk[]) {
  return chunks.map((c, idx) => ({
    pos: idx + 1,
    clauseId: c.clauseId ?? "-",
    docId: `${c.docId}@v${c.version}`,
    classif: c.classification,
    vRank: c.vectorRank ?? "-",
    lRank: c.lexicalRank ?? "-",
    score: c.rrfScore,
  }));
}

async function runComparison(
  pool: ReturnType<typeof createDbPool>,
  label: string,
  query: string,
  role: Role,
  withRerank: boolean,
) {
  console.log(`\n====================================================================`);
  console.log(`${label}`);
  console.log(`Pregunta: "${query}" | Rol: ${role}`);
  console.log(`====================================================================`);

  const [vec, lex, hybrid] = await Promise.all([
    vectorSearch(pool, { query, role, topK: 3 }),
    lexicalSearch(pool, { query, role, topK: 3 }),
    hybridSearchRrf(pool, { query, role, topK: 6 }),
  ]);

  console.log(`\n[1] Solo Vector (pgvector HNSW) — ${vec.durationMs} ms:`);
  console.table(formatCompact(vec.results));

  console.log(`[2] Solo Léxico (tsvector GIN) — ${lex.durationMs} ms:`);
  console.table(formatCompact(lex.results));

  console.log(`[3] Hybrid Search (RRF k=60, Top-3 de 6) — ${hybrid.durationMs} ms:`);
  console.table(formatCompact(hybrid.results.slice(0, 3)));

  if (withRerank) {
    const reranked = await rerankCandidates(query, hybrid.results, { topK: 3 });
    console.log(
      `[4] Hybrid RRF + LLM Reranker (${reranked.model}) — +${reranked.durationMs} ms (tokens: in=${reranked.promptTokens}, out=${reranked.completionTokens}):`,
    );
    console.table(
      reranked.results.map((r, idx) => ({
        pos: idx + 1,
        clauseId: r.clauseId ?? "-",
        docId: `${r.docId}@v${r.version}`,
        rrf: r.rrfScore,
        rerank: r.rerankScore,
        reason: r.rerankReason,
      })),
    );
  }
}

async function main() {
  const pool = createDbPool();

  try {
    console.log("=== Cláusula — Módulo 4: Hybrid Search (RRF) + Reranking ===");

    // Caso 1: Código normativo exacto (donde solo-vector falló en el Módulo 3)
    await runComparison(
      pool,
      "CASO 1 — Código exacto normativo",
      "PR.DS-11",
      "auditor",
      true,
    );

    // Caso 2: Pregunta híbrida (código OWASP + lenguaje natural)
    await runComparison(
      pool,
      "CASO 2 — Pregunta híbrida (código + concepto)",
      "¿Qué exige OWASP ASVS V4.1.3 para evitar BOLA en un RAG?",
      "empleado",
      true,
    );

    // Caso 3: Sinónimos y vigencia (debe recuperar v2.0 active, NO v1.0 superseded)
    await runComparison(
      pool,
      "CASO 3 — Sinónimos + Versionado (v2.0 vigente vs v1.0 obsoleta)",
      "¿Cada cuánto tiempo tengo que cambiar mi clave de acceso corporativa?",
      "empleado",
      true,
    );

    // Caso 4A vs 4B: Adelanto de Pre-Filtering ACL (empleado vs auditor)
    await runComparison(
      pool,
      "CASO 4A — Pre-Filtering ACL como 'empleado' (sin acceso a auditoría confidencial)",
      "¿Qué hallazgos críticos detectó la auditoría interna sobre respaldos y BOLA?",
      "empleado",
      false,
    );

    await runComparison(
      pool,
      "CASO 4B — Pre-Filtering ACL como 'auditor' (con acceso a auditoría confidencial)",
      "¿Qué hallazgos críticos detectó la auditoría interna sobre respaldos y BOLA?",
      "auditor",
      true,
    );
  } finally {
    await pool.end();
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
