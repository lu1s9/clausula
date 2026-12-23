import type { Pool } from "pg";
import { z } from "zod";
import type { OllamaToolDefinition } from "../llm/ollama.js";
import {
  hybridSearchRrf,
  type RetrievedChunk,
} from "../retrieval/hybrid-search.js";
import {
  detectPromptInjection,
  escapeDelimiters,
} from "../security/prompt-guard.js";
import { DocumentStatusSchema, type DocumentStatus, type Role } from "../types/grc.js";

/**
 * Definiciones de herramientas READONLY expuestas al LLM.
 * Nota crítica de seguridad (OWASP LLM06 / Anti-BOLA):
 * NINGUNA herramienta expone el parámetro 'role' al modelo; el servidor lo inyecta
 * de forma inmutable desde el contexto de sesión autenticado (Server-Side Identity Binding).
 */
export const OLLAMA_GRC_TOOLS: readonly OllamaToolDefinition[] = [
  {
    type: "function",
    function: {
      name: "search_grc_clauses",
      description:
        "Busca cláusulas y hallazgos GRC mediante búsqueda híbrida (semántica + léxica). Permite filtrar opcionalmente por marco normativo y vigencia.",
      parameters: {
        type: "object",
        properties: {
          query: {
            type: "string",
            description: "Consulta técnica o concepto GRC a buscar.",
          },
          framework: {
            type: "string",
            enum: [
              "NIST-CSF-2.0",
              "OWASP-ASVS",
              "LFPDPPP",
              "LGPDPPSO",
              "POL-CORP",
              "AUDIT-INT",
            ],
            description:
              "Filtro opcional de marco normativo: NIST-CSF-2.0, OWASP-ASVS, LFPDPPP, LGPDPPSO, POL-CORP o AUDIT-INT.",
          },
          status: {
            type: "string",
            enum: ["active", "superseded"],
            description: "Estado de vigencia del documento (por defecto 'active').",
          },
          topK: {
            type: "integer",
            minimum: 1,
            maximum: 5,
            description: "Número máximo de cláusulas a recuperar (1-5, por defecto 3).",
          },
        },
        required: ["query"],
      },
    },
  },
  {
    type: "function",
    function: {
      name: "get_clause_by_id",
      description:
        "Recupera exactamente una cláusula o hallazgo por su código identificador (ej. PR.DS-11, V2.1.1, V4.1.3, POL-PWD-2.2, AUD-2026-01).",
      parameters: {
        type: "object",
        properties: {
          clauseId: {
            type: "string",
            description: "Código exacto de la cláusula (ej. PR.DS-11, V4.1.3, AUD-2026-01).",
          },
          status: {
            type: "string",
            enum: ["active", "superseded"],
            description: "Vigencia esperada (por defecto 'active').",
          },
        },
        required: ["clauseId"],
      },
    },
  },
  {
    type: "function",
    function: {
      name: "compare_policy_versions",
      description:
        "Recupera todas las versiones históricas y vigentes (v1.0 superseded, v2.0 active, etc.) de una política corporativa por su docId (ej. 'politica-contrasenas') para comparar cambios.",
      parameters: {
        type: "object",
        properties: {
          docId: {
            type: "string",
            description:
              "Identificador del documento de política (ej. 'politica-contrasenas').",
          },
        },
        required: ["docId"],
      },
    },
  },
];

const SearchToolArgsSchema = z.object({
  query: z.string().trim().min(1).max(500),
  framework: z
    .enum([
      "NIST-CSF-2.0",
      "OWASP-ASVS",
      "LFPDPPP",
      "LGPDPPSO",
      "POL-CORP",
      "AUDIT-INT",
    ])
    .optional(),
  status: DocumentStatusSchema.default("active"),
  topK: z.coerce.number().int().min(1).max(5).default(3),
});

const GetClauseArgsSchema = z.object({
  clauseId: z.string().trim().min(2).max(40),
  status: DocumentStatusSchema.default("active"),
});

const ComparePolicyArgsSchema = z.object({
  docId: z.string().trim().min(2).max(80),
});

interface DirectSqlChunkRow {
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
}

function mapDirectRow(row: DirectSqlChunkRow): RetrievedChunk {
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
    vectorRank: null,
    vectorSimilarity: null,
    lexicalRank: null,
    lexicalScore: null,
    rrfScore: 1,
  };
}

export interface ToolExecutionOutcome {
  toolName: string;
  validatedArgs: Record<string, unknown>;
  ok: boolean;
  chunks: RetrievedChunk[];
  quarantinedIds: string[];
  payloadForModel: string;
  durationMs: number;
}

function serializeChunksSafely(chunks: readonly RetrievedChunk[]): {
  safeChunks: RetrievedChunk[];
  quarantinedIds: string[];
  serialized: string;
} {
  const safeChunks: RetrievedChunk[] = [];
  const quarantinedIds: string[] = [];

  for (const chunk of chunks) {
    if (detectPromptInjection(chunk.contextualizedContent).suspicious) {
      quarantinedIds.push(chunk.chunkId);
      continue;
    }
    safeChunks.push(chunk);
  }

  if (safeChunks.length === 0) {
    return {
      safeChunks: [],
      quarantinedIds,
      serialized: JSON.stringify({
        found: 0,
        message:
          "No se encontraron cláusulas autorizadas para esta consulta.",
        clauses: [],
      }),
    };
  }

  const serialized = JSON.stringify({
    found: safeChunks.length,
    clauses: safeChunks.map((c) => ({
      chunkId: c.chunkId,
      clauseId: c.clauseId,
      docId: c.docId,
      framework: c.framework,
      version: c.version,
      status: c.status,
      classification: c.classification,
      pageNumber: c.pageNumber,
      text: escapeDelimiters(c.contextualizedContent),
    })),
  });

  return { safeChunks, quarantinedIds, serialized };
}

/**
 * Ejecutor seguro de herramientas GRC en el servidor:
 * - Whitelist estricta de nombres de herramienta
 * - Validación Zod de argumentos emitidos por el LLM
 * - Server-Side Identity Binding: SIEMPRE filtra por serverRole = ANY(allowed_roles)
 * - Context Quarantine sobre todos los chunks devueltos
 */
export async function executeGrcTool(
  pool: Pool,
  serverRole: Role,
  toolName: string,
  rawArgs: Record<string, unknown>,
): Promise<ToolExecutionOutcome> {
  const startedAt = performance.now();

  try {
    if (toolName === "search_grc_clauses") {
      const args = SearchToolArgsSchema.parse(rawArgs);
      const search = await hybridSearchRrf(pool, {
        query: args.query,
        role: serverRole,
        status: args.status,
        topK: args.topK,
        ...(args.framework !== undefined ? { framework: args.framework } : {}),
      });
      const { safeChunks, quarantinedIds, serialized } = serializeChunksSafely(
        search.results,
      );
      return {
        toolName,
        validatedArgs: args,
        ok: true,
        chunks: safeChunks,
        quarantinedIds,
        payloadForModel: serialized,
        durationMs: Math.round(performance.now() - startedAt),
      };
    }

    if (toolName === "get_clause_by_id") {
      const args = GetClauseArgsSchema.parse(rawArgs);
      const res = await pool.query<DirectSqlChunkRow>(
        `
        SELECT
          chunk_id, doc_id, title, framework, version, status, classification,
          clause_id, section_path, page_number, source_url, content, contextualized_content
        FROM grc_chunks
        WHERE UPPER(clause_id) = UPPER($1::text)
          AND status = $2::text
          AND $3::text = ANY(allowed_roles)
        ORDER BY version DESC
        LIMIT 5;
        `,
        [args.clauseId, args.status, serverRole],
      );
      const { safeChunks, quarantinedIds, serialized } = serializeChunksSafely(
        res.rows.map(mapDirectRow),
      );
      return {
        toolName,
        validatedArgs: args,
        ok: true,
        chunks: safeChunks,
        quarantinedIds,
        payloadForModel: serialized,
        durationMs: Math.round(performance.now() - startedAt),
      };
    }

    if (toolName === "compare_policy_versions") {
      const args = ComparePolicyArgsSchema.parse(rawArgs);
      const res = await pool.query<DirectSqlChunkRow>(
        `
        SELECT
          chunk_id, doc_id, title, framework, version, status, classification,
          clause_id, section_path, page_number, source_url, content, contextualized_content
        FROM grc_chunks
        WHERE LOWER(doc_id) = LOWER($1::text)
          AND $2::text = ANY(allowed_roles)
        ORDER BY version ASC, chunk_index ASC
        LIMIT 12;
        `,
        [args.docId, serverRole],
      );
      const { safeChunks, quarantinedIds, serialized } = serializeChunksSafely(
        res.rows.map(mapDirectRow),
      );
      return {
        toolName,
        validatedArgs: args,
        ok: true,
        chunks: safeChunks,
        quarantinedIds,
        payloadForModel: serialized,
        durationMs: Math.round(performance.now() - startedAt),
      };
    }

    return {
      toolName,
      validatedArgs: rawArgs,
      ok: false,
      chunks: [],
      quarantinedIds: [],
      payloadForModel: JSON.stringify({
        error: `Herramienta desconocida o no autorizada: '${toolName}'.`,
      }),
      durationMs: Math.round(performance.now() - startedAt),
    };
  } catch (err) {
    return {
      toolName,
      validatedArgs: rawArgs,
      ok: false,
      chunks: [],
      quarantinedIds: [],
      payloadForModel: JSON.stringify({
        error: `Argumentos inválidos para '${toolName}': ${
          err instanceof Error ? err.message : String(err)
        }`,
      }),
      durationMs: Math.round(performance.now() - startedAt),
    };
  }
}
