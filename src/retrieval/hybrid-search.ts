import type { Pool } from "pg";
import { z } from "zod";
import { toPgVector } from "../db/client.js";
import { embedQuery } from "../llm/provider.js";
import {
  DocumentStatusSchema,
  RoleSchema,
  type DocumentStatus,
  type Role,
} from "../types/grc.js";

export const SearchOptionsSchema = z.object({
  query: z.string().trim().min(1).max(1000),
  /** Rol obligatorio (Fail-Closed): el control ACL se aplica siempre en SQL antes del ranking. */
  role: RoleSchema,
  status: DocumentStatusSchema.default("active"),
  framework: z.string().min(1).optional(),
  topK: z.number().int().min(1).max(20).default(5),
  candidatePool: z.number().int().min(5).max(100).default(20),
  rrfK: z.number().int().min(1).max(200).default(60),
  vectorWeight: z.number().min(0).max(5).default(1.0),
  lexicalWeight: z.number().min(0).max(5).default(1.0),
});

export type SearchOptionsInput = z.input<typeof SearchOptionsSchema>;
export type SearchOptions = z.output<typeof SearchOptionsSchema>;

export interface RetrievedChunk {
  chunkId: string;
  docId: string;
  title: string;
  framework: string;
  version: string;
  status: DocumentStatus;
  classification: string;
  clauseId: string | null;
  sectionPath: string;
  pageNumber: number | null;
  sourceUrl: string | null;
  content: string;
  contextualizedContent: string;
  vectorRank: number | null;
  vectorSimilarity: number | null;
  lexicalRank: number | null;
  lexicalScore: number | null;
  rrfScore: number;
}

export interface SearchResult {
  mode: "vector" | "lexical" | "hybrid-rrf";
  query: string;
  role: Role;
  status: DocumentStatus;
  durationMs: number;
  results: RetrievedChunk[];
}

const SPANISH_STOP_WORDS = new Set([
  "a", "al", "algo", "algunas", "algunos", "ante", "antes", "como", "con",
  "contra", "cual", "cuales", "cuando", "cuanto", "cuantos", "de", "del",
  "desde", "donde", "dos", "el", "ella", "ellas", "ellos", "en", "entre",
  "era", "es", "esa", "esas", "ese", "eso", "esos", "esta", "estan", "estas",
  "este", "esto", "estos", "fue", "ha", "hace", "hay", "la", "las", "le",
  "les", "lo", "los", "mas", "me", "mi", "mis", "mucho", "muy", "ni", "no",
  "nos", "nuestra", "nuestro", "o", "para", "pero", "por", "porque", "que",
  "quien", "se", "sea", "segun", "ser", "si", "sin", "sobre", "son", "su",
  "sus", "tambien", "te", "tengo", "tiene", "tienen", "todo", "todos", "tu",
  "un", "una", "uno", "unos", "y", "ya", "cada", "debo", "debe", "deben",
  "exige", "pide", "dice", "detecto",
]);

const GRC_CODE_REGEX = /\b[A-Z]{1,6}[0-9]*(?:[.-][A-Z0-9]+)+\b/gi;

/**
 * Separa códigos normativos exactos (PR.DS-11, V4.1.3, AUD-2026-01) de los términos
 * en lenguaje natural para construir consultas seguras con websearch_to_tsquery.
 */
export function buildLexicalQueryParts(rawQuery: string): {
  codeQuery: string;
  naturalQuery: string;
} {
  const codeMatches = rawQuery.match(GRC_CODE_REGEX) ?? [];
  const uniqueCodes = [...new Set(codeMatches.map((c) => c.toUpperCase()))];
  const codeQuery = uniqueCodes.map((c) => `"${c}"`).join(" OR ");

  const withoutCodes = rawQuery.replace(GRC_CODE_REGEX, " ");
  const tokens = withoutCodes
    .toLowerCase()
    .replace(/[^a-z0-9áéíóúüñ\s]/gi, " ")
    .split(/\s+/)
    .filter((tok) => tok.length >= 3 && !SPANISH_STOP_WORDS.has(tok));

  const uniqueTokens = [...new Set(tokens)].slice(0, 12);
  const naturalQuery = uniqueTokens.join(" OR ");

  return { codeQuery, naturalQuery };
}

interface RawSearchRow {
  chunk_id: string;
  doc_id: string;
  title: string;
  framework: string;
  version: string;
  status: DocumentStatus;
  classification: string;
  clause_id: string | null;
  section_path: string;
  page_number: number | null;
  source_url: string | null;
  content: string;
  contextualized_content: string;
  vector_rank: number | null;
  vector_similarity: string | number | null;
  lexical_rank: number | null;
  lexical_score: string | number | null;
  rrf_score: string | number;
}

function mapRow(row: RawSearchRow): RetrievedChunk {
  return {
    chunkId: row.chunk_id,
    docId: row.doc_id,
    title: row.title,
    framework: row.framework,
    version: row.version,
    status: row.status,
    classification: row.classification,
    clauseId: row.clause_id,
    sectionPath: row.section_path,
    pageNumber: row.page_number !== null ? Number(row.page_number) : null,
    sourceUrl: row.source_url,
    content: row.content,
    contextualizedContent: row.contextualized_content,
    vectorRank: row.vector_rank !== null ? Number(row.vector_rank) : null,
    vectorSimilarity:
      row.vector_similarity !== null ? Number(row.vector_similarity) : null,
    lexicalRank: row.lexical_rank !== null ? Number(row.lexical_rank) : null,
    lexicalScore:
      row.lexical_score !== null ? Number(row.lexical_score) : null,
    rrfScore: Number(row.rrf_score),
  };
}

/**
 * 1) Búsqueda puramente vectorial (pgvector HNSW <=> Cosine Distance) con Pre-Filtering ACL.
 */
export async function vectorSearch(
  pool: Pool,
  input: SearchOptionsInput,
): Promise<SearchResult> {
  const opts = SearchOptionsSchema.parse(input);
  const startedAt = performance.now();
  const queryVec = toPgVector(await embedQuery(opts.query));

  const res = await pool.query<RawSearchRow>(
    `
    SELECT
      chunk_id, doc_id, title, framework, version, status, classification,
      clause_id, section_path, page_number, source_url, content, contextualized_content,
      ROW_NUMBER() OVER (ORDER BY embedding <=> $1::vector)::int AS vector_rank,
      ROUND((1 - (embedding <=> $1::vector))::numeric, 4) AS vector_similarity,
      NULL::int AS lexical_rank,
      NULL::numeric AS lexical_score,
      ROUND((1 - (embedding <=> $1::vector))::numeric, 4) AS rrf_score
    FROM grc_chunks
    WHERE $2::text = ANY(allowed_roles)
      AND status = $3::text
      AND ($4::text IS NULL OR framework = $4::text)
    ORDER BY embedding <=> $1::vector
    LIMIT $5;
    `,
    [queryVec, opts.role, opts.status, opts.framework ?? null, opts.topK],
  );

  return {
    mode: "vector",
    query: opts.query,
    role: opts.role,
    status: opts.status,
    durationMs: Math.round(performance.now() - startedAt),
    results: res.rows.map(mapRow),
  };
}

/**
 * 2) Búsqueda puramente léxica (PostgreSQL Full-Text Search GIN) con Pre-Filtering ACL.
 */
export async function lexicalSearch(
  pool: Pool,
  input: SearchOptionsInput,
): Promise<SearchResult> {
  const opts = SearchOptionsSchema.parse(input);
  const startedAt = performance.now();
  const { codeQuery, naturalQuery } = buildLexicalQueryParts(opts.query);

  if (codeQuery.length === 0 && naturalQuery.length === 0) {
    return {
      mode: "lexical",
      query: opts.query,
      role: opts.role,
      status: opts.status,
      durationMs: Math.round(performance.now() - startedAt),
      results: [],
    };
  }

  const res = await pool.query<RawSearchRow>(
    `
    WITH tsq AS (
      SELECT
        CASE
          WHEN NULLIF($1::text, '') IS NOT NULL AND NULLIF($2::text, '') IS NOT NULL THEN
            websearch_to_tsquery('simple', $1::text) || websearch_to_tsquery('spanish', $2::text)
          WHEN NULLIF($1::text, '') IS NOT NULL THEN
            websearch_to_tsquery('simple', $1::text)
          ELSE
            websearch_to_tsquery('spanish', $2::text)
        END AS q
    ),
    scored AS (
      SELECT
        c.*,
        ts_rank_cd(c.search_tsv, tsq.q) AS lex_score
      FROM grc_chunks c
      CROSS JOIN tsq
      WHERE $3::text = ANY(c.allowed_roles)
        AND c.status = $4::text
        AND ($5::text IS NULL OR c.framework = $5::text)
        AND c.search_tsv @@ tsq.q
    )
    SELECT
      chunk_id, doc_id, title, framework, version, status, classification,
      clause_id, section_path, page_number, source_url, content, contextualized_content,
      NULL::int AS vector_rank,
      NULL::numeric AS vector_similarity,
      ROW_NUMBER() OVER (ORDER BY lex_score DESC, chunk_id ASC)::int AS lexical_rank,
      ROUND(lex_score::numeric, 4) AS lexical_score,
      ROUND(lex_score::numeric, 4) AS rrf_score
    FROM scored
    ORDER BY lex_score DESC, chunk_id ASC
    LIMIT $6;
    `,
    [
      codeQuery,
      naturalQuery,
      opts.role,
      opts.status,
      opts.framework ?? null,
      opts.topK,
    ],
  );

  return {
    mode: "lexical",
    query: opts.query,
    role: opts.role,
    status: opts.status,
    durationMs: Math.round(performance.now() - startedAt),
    results: res.rows.map(mapRow),
  };
}

/**
 * 3) Hybrid Search con Reciprocal Rank Fusion (RRF) en una sola consulta SQL.
 * Aplica Pre-Filtering de Document-Level ACL (allowed_roles) y vigencia (status)
 * en AMBOS CTEs antes de calcular rankings.
 */
export async function hybridSearchRrf(
  pool: Pool,
  input: SearchOptionsInput,
): Promise<SearchResult> {
  const opts = SearchOptionsSchema.parse(input);
  const startedAt = performance.now();

  const [queryVector, { codeQuery, naturalQuery }] = await Promise.all([
    embedQuery(opts.query),
    Promise.resolve(buildLexicalQueryParts(opts.query)),
  ]);
  const pgVec = toPgVector(queryVector);

  const res = await pool.query<RawSearchRow>(
    `
    WITH tsq AS (
      SELECT
        CASE
          WHEN NULLIF($2::text, '') IS NOT NULL AND NULLIF($3::text, '') IS NOT NULL THEN
            websearch_to_tsquery('simple', $2::text) || websearch_to_tsquery('spanish', $3::text)
          WHEN NULLIF($2::text, '') IS NOT NULL THEN
            websearch_to_tsquery('simple', $2::text)
          WHEN NULLIF($3::text, '') IS NOT NULL THEN
            websearch_to_tsquery('spanish', $3::text)
          ELSE NULL::tsquery
        END AS q
    ),
    vector_ranked AS (
      SELECT
        chunk_id,
        ROW_NUMBER() OVER (ORDER BY embedding <=> $1::vector, chunk_id ASC)::int AS vector_rank,
        (1 - (embedding <=> $1::vector)) AS vector_similarity
      FROM grc_chunks
      WHERE $4::text = ANY(allowed_roles)
        AND status = $5::text
        AND ($6::text IS NULL OR framework = $6::text)
      ORDER BY embedding <=> $1::vector, chunk_id ASC
      LIMIT $7
    ),
    lexical_ranked AS (
      SELECT
        c.chunk_id,
        ROW_NUMBER() OVER (ORDER BY ts_rank_cd(c.search_tsv, tsq.q) DESC, c.chunk_id ASC)::int AS lexical_rank,
        ts_rank_cd(c.search_tsv, tsq.q) AS lexical_score
      FROM grc_chunks c
      CROSS JOIN tsq
      WHERE tsq.q IS NOT NULL
        AND $4::text = ANY(c.allowed_roles)
        AND c.status = $5::text
        AND ($6::text IS NULL OR c.framework = $6::text)
        AND c.search_tsv @@ tsq.q
      ORDER BY lexical_score DESC, c.chunk_id ASC
      LIMIT $7
    ),
    fused AS (
      SELECT
        COALESCE(v.chunk_id, l.chunk_id) AS chunk_id,
        v.vector_rank,
        v.vector_similarity,
        l.lexical_rank,
        l.lexical_score,
        (
          COALESCE($9::double precision / ($8::double precision + v.vector_rank), 0.0) +
          COALESCE($10::double precision / ($8::double precision + l.lexical_rank), 0.0)
        ) AS rrf_score
      FROM vector_ranked v
      FULL OUTER JOIN lexical_ranked l ON v.chunk_id = l.chunk_id
    )
    SELECT
      c.chunk_id, c.doc_id, c.title, c.framework, c.version, c.status, c.classification,
      c.clause_id, c.section_path, c.page_number, c.source_url, c.content, c.contextualized_content,
      f.vector_rank,
      ROUND(f.vector_similarity::numeric, 4) AS vector_similarity,
      f.lexical_rank,
      ROUND(f.lexical_score::numeric, 4) AS lexical_score,
      ROUND(f.rrf_score::numeric, 6) AS rrf_score
    FROM fused f
    INNER JOIN grc_chunks c ON c.chunk_id = f.chunk_id
    ORDER BY f.rrf_score DESC, COALESCE(f.lexical_rank, 9999) ASC, COALESCE(f.vector_rank, 9999) ASC
    LIMIT $11;
    `,
    [
      pgVec,
      codeQuery,
      naturalQuery,
      opts.role,
      opts.status,
      opts.framework ?? null,
      opts.candidatePool,
      opts.rrfK,
      opts.vectorWeight,
      opts.lexicalWeight,
      opts.topK,
    ],
  );

  return {
    mode: "hybrid-rrf",
    query: opts.query,
    role: opts.role,
    status: opts.status,
    durationMs: Math.round(performance.now() - startedAt),
    results: res.rows.map(mapRow),
  };
}
