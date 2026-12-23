import { createHash } from "node:crypto";
import {
  GrcChunkSchema,
  type GrcChunk,
  type ParsedGrcDocument,
} from "../types/grc.js";

/**
 * Estimación conservadora de tokens para texto técnico en español/inglés (~3.8 chars/token).
 * Útil para dimensionar presupuestos de contexto sin depender de un tokenizador externo.
 */
export function estimateTokens(text: string): number {
  return Math.max(1, Math.ceil(text.length / 3.8));
}

/**
 * Calcula un hash SHA-256 determinista para idempotencia de ingesta:
 * si el contenido o los metadatos de seguridad no cambiaron, evitamos re-embeddear.
 */
export function computeContentHash(parts: {
  contextualizedContent: string;
  status: string;
  classification: string;
  allowedRoles: readonly string[];
}): string {
  const canonical = JSON.stringify({
    contextualizedContent: parts.contextualizedContent,
    status: parts.status,
    classification: parts.classification,
    allowedRoles: [...parts.allowedRoles].sort(),
  });
  return createHash("sha256").update(canonical).digest("hex");
}

export interface NaiveChunk {
  chunkIndex: number;
  docId: string;
  content: string;
  charCount: number;
  estimatedTokens: number;
}

/**
 * Estrategia 1 (Antipatrón educativo): Fixed-Size Chunking.
 * Corta el texto cada N caracteres sin respetar encabezados ni fronteras de cláusulas.
 */
export function naiveFixedSizeChunker(
  doc: ParsedGrcDocument,
  options: { chunkSize?: number; overlap?: number } = {},
): NaiveChunk[] {
  const chunkSize = options.chunkSize ?? 420;
  const overlap = options.overlap ?? 60;

  if (overlap >= chunkSize) {
    throw new Error("overlap debe ser menor que chunkSize");
  }

  const text = doc.body;
  const chunks: NaiveChunk[] = [];
  const step = chunkSize - overlap;

  for (let start = 0, index = 0; start < text.length; start += step, index++) {
    const slice = text.slice(start, start + chunkSize).trim();
    if (slice.length === 0) continue;

    chunks.push({
      chunkIndex: index,
      docId: doc.frontmatter.docId,
      content: slice,
      charCount: slice.length,
      estimatedTokens: estimateTokens(slice),
    });

    if (start + chunkSize >= text.length) break;
  }

  return chunks;
}

interface RawSection {
  sectionPath: string;
  clauseId: string | null;
  text: string;
}

/**
 * Extrae identificadores normativos al inicio de un encabezado, por ejemplo:
 * - "PR.DS-11: Copias de Seguridad" -> "PR.DS-11"
 * - "V4.1.3: Principio de Mínimo Privilegio" -> "V4.1.3"
 * - "POL-PWD-2.2: Fin de la Rotación..." -> "POL-PWD-2.2"
 * - "AUD-2026-01: Ausencia de..." -> "AUD-2026-01"
 */
function extractClauseId(heading: string): string | null {
  const match = /^([A-Z]{1,6}[0-9]*(?:[.-][A-Z0-9]+)+)\s*:/i.exec(heading.trim());
  return match?.[1] ?? null;
}

function splitMarkdownIntoSections(body: string): RawSection[] {
  const lines = body.split(/\r?\n/);
  const headingStack: Array<{ level: number; text: string }> = [];
  const sections: RawSection[] = [];
  let buffer: string[] = [];

  const flush = () => {
    const text = buffer.join("\n").trim();
    buffer = [];
    if (text.length === 0) return;

    const pathSegments = headingStack
      .filter((h) => h.level >= 2)
      .map((h) => h.text);
    const deepestHeading = headingStack[headingStack.length - 1]?.text ?? "";

    sections.push({
      sectionPath:
        pathSegments.length > 0 ? pathSegments.join(" > ") : deepestHeading || "General",
      clauseId: extractClauseId(deepestHeading),
      text,
    });
  };

  for (const line of lines) {
    const headingMatch = /^(#{1,3})\s+(.+)$/.exec(line.trim());
    if (headingMatch) {
      flush();
      const level = headingMatch[1]?.length ?? 1;
      const headingText = headingMatch[2]?.trim() ?? "";

      while (
        headingStack.length > 0 &&
        (headingStack[headingStack.length - 1]?.level ?? 0) >= level
      ) {
        headingStack.pop();
      }
      headingStack.push({ level, text: headingText });
    } else {
      buffer.push(line);
    }
  }

  flush();
  return sections;
}

/**
 * Subdivide únicamente si una sección normativa excede maxChars,
 * respetando párrafos u oraciones con solapamiento controlado.
 */
function subdivideIfNeeded(
  text: string,
  maxChars: number,
  overlapChars: number,
): string[] {
  if (text.length <= maxChars) return [text];

  const paragraphs = text.split(/\n{2,}/).map((p) => p.trim()).filter(Boolean);
  const pieces: string[] = [];
  let current = "";

  for (const para of paragraphs) {
    const candidate = current.length === 0 ? para : `${current}\n\n${para}`;
    if (candidate.length <= maxChars) {
      current = candidate;
    } else {
      if (current.length > 0) {
        pieces.push(current);
        const tail = current.slice(-overlapChars).trim();
        current = tail.length > 0 ? `${tail}\n\n${para}` : para;
      } else {
        // Párrafo individual muy largo: corte suave por ventana con overlap
        const step = Math.max(1, maxChars - overlapChars);
        for (let i = 0; i < para.length; i += step) {
          pieces.push(para.slice(i, i + maxChars).trim());
          if (i + maxChars >= para.length) break;
        }
        current = "";
      }
    }
  }

  if (current.length > 0) {
    pieces.push(current);
  }

  return pieces;
}

/**
 * Estrategia 2 (Estándar GRC): Structure-Aware Chunking + Contextual Breadcrumb Injection.
 * Preserva fronteras de cláusulas, inyecta ruta jerárquica y versión, y valida con Zod.
 */
export function structureAwareGrcChunker(
  doc: ParsedGrcDocument,
  options: { maxChars?: number; overlapChars?: number } = {},
): GrcChunk[] {
  const maxChars = options.maxChars ?? 1200;
  const overlapChars = options.overlapChars ?? 150;
  const fm = doc.frontmatter;

  const sections = splitMarkdownIntoSections(doc.body);
  const chunks: GrcChunk[] = [];
  let chunkIndex = 0;

  for (const section of sections) {
    const parts = subdivideIfNeeded(section.text, maxChars, overlapChars);

    for (const part of parts) {
      const breadcrumb = `[${fm.title} (v${fm.version}, ${fm.status}) | Marco: ${fm.framework} | Sección: ${section.sectionPath}]`;
      const contextualizedContent = `${breadcrumb}\n${part}`;

      const clauseSlug = section.clauseId ?? `sec-${chunkIndex}`;
      const chunkId = `${fm.docId}@v${fm.version}#${clauseSlug}${parts.length > 1 ? `-${chunkIndex}` : ""}`;

      const contentHash = computeContentHash({
        contextualizedContent,
        status: fm.status,
        classification: fm.classification,
        allowedRoles: fm.allowedRoles,
      });

      const chunk = GrcChunkSchema.parse({
        chunkId,
        docId: fm.docId,
        title: fm.title,
        framework: fm.framework,
        version: fm.version,
        status: fm.status,
        effectiveDate: fm.effectiveDate,
        classification: fm.classification,
        allowedRoles: fm.allowedRoles,
        clauseId: section.clauseId,
        sectionPath: section.sectionPath,
        chunkIndex,
        pageNumber: null,
        sourceUrl: fm.sourceUrl ?? null,
        content: part,
        contextualizedContent,
        charCount: contextualizedContent.length,
        estimatedTokens: estimateTokens(contextualizedContent),
        contentHash,
      });

      chunks.push(chunk);
      chunkIndex++;
    }
  }

  return chunks;
}
