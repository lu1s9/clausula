import path from "node:path";
import type { Pool } from "pg";
import { env } from "../config/env.js";
import { toPgVector } from "../db/client.js";
import { embedTexts } from "../llm/provider.js";
import type { GrcChunk } from "../types/grc.js";
import { structureAwareGrcChunker } from "./chunker.js";
import { loadCorpusDirectory } from "./parser.js";
import { loadPdfCorpus } from "./pdf-parser.js";

export interface IngestStats {
  markdownDocsLoaded: number;
  pdfDocsLoaded: number;
  totalChunks: number;
  upserted: number;
  skipped: number;
  pruned: number;
  missingPdfs: number;
  securityWarnings: number;
  embeddingProvider: string;
  embeddingModel: string;
  durationMs: number;
}

interface ExistingChunkRow {
  chunk_id: string;
  content_hash: string;
  embedding_model: string;
}

/**
 * Pipeline Offline Idempotente (Markdown + PDFs oficiales GRC):
 * 1. Parsea y valida todos los Markdown (corpus/*.md) + PDFs declarados (corpus/pdfs/manifest.json).
 * 2. Genera chunks estructurados + breadcrumbs + pageNumber + SHA-256.
 * 3. Compara contra PostgreSQL y solo genera embeddings para chunks nuevos o modificados.
 * 4. Ejecuta UPSERT + poda de chunks huérfanos dentro de una transacción ACID.
 */
export async function ingestCorpus(
  pool: Pool,
  corpusDir: string,
  options: { batchSize?: number } = {},
): Promise<IngestStats> {
  const startedAt = performance.now();
  const batchSize = options.batchSize ?? 16;

  const mdDocs = await loadCorpusDirectory(corpusDir);
  const mdChunks: GrcChunk[] = mdDocs.flatMap((doc) =>
    structureAwareGrcChunker(doc),
  );

  const pdfResult = await loadPdfCorpus(path.join(corpusDir, "pdfs"));
  if (pdfResult.missingFiles.length > 0) {
    console.log(
      `Nota: ${pdfResult.missingFiles.length} PDF(s) del manifiesto aún no descargados (${pdfResult.missingFiles.map((f) => f.fileName).join(", ")}). Ejecuta 'pnpm corpus:download-pdfs' para descargarlos.`,
    );
  }
  for (const warn of pdfResult.warnings) {
    console.warn(warn);
  }

  const allChunks: GrcChunk[] = [...mdChunks, ...pdfResult.chunks];

  // 1. Consultar hashes actuales para evitar re-embeddear chunks idénticos
  const existingResult = await pool.query<ExistingChunkRow>(
    "SELECT chunk_id, content_hash, embedding_model FROM grc_chunks",
  );
  const existingMap = new Map<string, ExistingChunkRow>(
    existingResult.rows.map((row) => [row.chunk_id, row]),
  );

  const chunksToUpsert: GrcChunk[] = [];
  let skipped = 0;

  for (const chunk of allChunks) {
    const prev = existingMap.get(chunk.chunkId);
    if (
      prev &&
      prev.content_hash === chunk.contentHash &&
      prev.embedding_model === env.activeEmbedModel
    ) {
      skipped++;
    } else {
      chunksToUpsert.push(chunk);
    }
  }

  // 2. Generar embeddings en lotes solo para los chunks nuevos o cambiados
  const embeddings: number[][] = [];
  for (let i = 0; i < chunksToUpsert.length; i += batchSize) {
    const batch = chunksToUpsert.slice(i, i + batchSize);
    if (chunksToUpsert.length > batchSize) {
      console.log(
        `  [Embeddings ${env.resolvedEmbedProvider}:${env.activeEmbedModel}] Lote ${Math.floor(i / batchSize) + 1}/${Math.ceil(chunksToUpsert.length / batchSize)} (${Math.min(i + batchSize, chunksToUpsert.length)}/${chunksToUpsert.length} chunks)...`,
      );
    }
    const batchVectors = await embedTexts(
      batch.map((c) => c.contextualizedContent),
    );
    embeddings.push(...batchVectors);
  }

  // 3. Persistencia atómica (UPSERT + limpieza de chunks que ya no están en el corpus)
  const client = await pool.connect();
  let pruned = 0;

  try {
    await client.query("BEGIN");

    const upsertSql = `
      INSERT INTO grc_chunks (
        chunk_id, doc_id, title, framework, version, status, effective_date,
        classification, allowed_roles, clause_id, section_path, chunk_index,
        page_number, source_url,
        content, contextualized_content, estimated_tokens, content_hash,
        embedding_model, embedding, ingested_at
      )
      VALUES (
        $1, $2, $3, $4, $5, $6, $7,
        $8, $9, $10, $11, $12,
        $13, $14,
        $15, $16, $17, $18,
        $19, $20::vector, NOW()
      )
      ON CONFLICT (chunk_id) DO UPDATE SET
        doc_id = EXCLUDED.doc_id,
        title = EXCLUDED.title,
        framework = EXCLUDED.framework,
        version = EXCLUDED.version,
        status = EXCLUDED.status,
        effective_date = EXCLUDED.effective_date,
        classification = EXCLUDED.classification,
        allowed_roles = EXCLUDED.allowed_roles,
        clause_id = EXCLUDED.clause_id,
        section_path = EXCLUDED.section_path,
        chunk_index = EXCLUDED.chunk_index,
        page_number = EXCLUDED.page_number,
        source_url = EXCLUDED.source_url,
        content = EXCLUDED.content,
        contextualized_content = EXCLUDED.contextualized_content,
        estimated_tokens = EXCLUDED.estimated_tokens,
        content_hash = EXCLUDED.content_hash,
        embedding_model = EXCLUDED.embedding_model,
        embedding = EXCLUDED.embedding,
        ingested_at = NOW();
    `;

    for (let i = 0; i < chunksToUpsert.length; i++) {
      const chunk = chunksToUpsert[i];
      const vector = embeddings[i];
      if (!chunk || !vector) continue;

      await client.query(upsertSql, [
        chunk.chunkId,
        chunk.docId,
        chunk.title,
        chunk.framework,
        chunk.version,
        chunk.status,
        chunk.effectiveDate,
        chunk.classification,
        chunk.allowedRoles,
        chunk.clauseId,
        chunk.sectionPath,
        chunk.chunkIndex,
        chunk.pageNumber,
        chunk.sourceUrl,
        chunk.content,
        chunk.contextualizedContent,
        chunk.estimatedTokens,
        chunk.contentHash,
        env.activeEmbedModel,
        toPgVector(vector),
      ]);
    }

    const activeIds = allChunks.map((c) => c.chunkId);
    const pruneResult = await client.query(
      "DELETE FROM grc_chunks WHERE NOT (chunk_id = ANY($1::text[]))",
      [activeIds],
    );
    pruned = pruneResult.rowCount ?? 0;

    await client.query("COMMIT");
  } catch (err) {
    await client.query("ROLLBACK");
    throw err;
  } finally {
    client.release();
  }

  return {
    markdownDocsLoaded: mdDocs.length,
    pdfDocsLoaded: pdfResult.documentsLoaded,
    totalChunks: allChunks.length,
    upserted: chunksToUpsert.length,
    skipped,
    pruned,
    missingPdfs: pdfResult.missingFiles.length,
    securityWarnings: pdfResult.warnings.length,
    embeddingProvider: env.resolvedEmbedProvider,
    embeddingModel: env.activeEmbedModel,
    durationMs: Math.round(performance.now() - startedAt),
  };
}
