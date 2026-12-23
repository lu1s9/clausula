import path from "node:path";
import { applySchema, createDbPool, toPgVector } from "../db/client.js";
import { ingestCorpus } from "../ingestion/ingest.js";
import { embedQuery } from "../llm/provider.js";

const CORPUS_DIR = path.resolve(process.cwd(), "corpus");

async function main() {
  const pool = createDbPool();

  try {
    console.log("=== Cláusula — Módulo 3: Ingesta Vectorial + Léxica (pgvector + Ollama) ===\n");

    await applySchema(pool);
    const stats = await ingestCorpus(pool, CORPUS_DIR);

    console.log("Resumen de ingesta idempotente:");
    console.table([stats]);

    // Verificación rápida de humo sobre ambos índices (preludio del Módulo 4)
    console.log("\n--- Verificación rápida 1: Búsqueda semántica (pgvector <=>) ---");
    const semanticQuery = "¿cómo evitar que el ransomware borre mis copias de seguridad?";
    const semanticVec = toPgVector(await embedQuery(semanticQuery));
    const vecRes = await pool.query<{
      chunk_id: string;
      clause_id: string | null;
      status: string;
      similarity: number;
    }>(
      `
      SELECT
        chunk_id,
        clause_id,
        status,
        ROUND((1 - (embedding <=> $1::vector))::numeric, 4) AS similarity
      FROM grc_chunks
      WHERE status = 'active'
      ORDER BY embedding <=> $1::vector
      LIMIT 3;
      `,
      [semanticVec],
    );
    console.log(`Pregunta: "${semanticQuery}"`);
    console.table(vecRes.rows);

    console.log("\n--- Verificación rápida 2: Código exacto 'PR.DS-11' (Vector vs. Léxico tsvector) ---");
    const codeQuery = "PR.DS-11";
    const codeVec = toPgVector(await embedQuery(codeQuery));

    const codeVecRes = await pool.query<{
      chunk_id: string;
      clause_id: string | null;
      similarity: number;
    }>(
      `
      SELECT
        chunk_id,
        clause_id,
        ROUND((1 - (embedding <=> $1::vector))::numeric, 4) AS similarity
      FROM grc_chunks
      WHERE status = 'active'
      ORDER BY embedding <=> $1::vector
      LIMIT 3;
      `,
      [codeVec],
    );

    const codeLexRes = await pool.query<{
      chunk_id: string;
      clause_id: string | null;
      fts_rank: number;
    }>(
      `
      SELECT
        chunk_id,
        clause_id,
        ROUND(ts_rank_cd(search_tsv, websearch_to_tsquery('simple', $1))::numeric, 4) AS fts_rank
      FROM grc_chunks
      WHERE status = 'active'
        AND search_tsv @@ websearch_to_tsquery('simple', $1)
      ORDER BY fts_rank DESC
      LIMIT 3;
      `,
      [codeQuery],
    );

    console.log("Top-3 Solo Vector (pgvector) para 'PR.DS-11':");
    console.table(codeVecRes.rows);
    console.log("Top-3 Solo Léxico (tsvector 'simple' Peso A) para 'PR.DS-11':");
    console.table(codeLexRes.rows);
  } finally {
    await pool.end();
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
