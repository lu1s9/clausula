import { existsSync } from "node:fs";
import { readFile } from "node:fs/promises";
import path from "node:path";
import { extractText } from "unpdf";
import { z } from "zod";
import { detectPromptInjection } from "../security/prompt-guard.js";
import {
  DocumentFrontmatterSchema,
  GrcChunkSchema,
  type GrcChunk,
} from "../types/grc.js";
import { computeContentHash, estimateTokens } from "./chunker.js";

export const PdfProfileSchema = z.enum([
  "mx-law-pdf",
  "nist-pdf",
  "owasp-pdf",
  "generic-pdf",
]);
export type PdfProfile = z.infer<typeof PdfProfileSchema>;

const PdfManifestBaseSchema = z.object({
  fileName: z
    .string()
    .min(5)
    .regex(/^[a-z0-9._-]+\.pdf$/i, "Nombre de PDF inválido"),
  profile: PdfProfileSchema,
  sourceUrl: z.string().url(),
  skipFirstPages: z.number().int().nonnegative().default(0),
  maxPages: z.number().int().positive().optional(),
  // Campos de gobernanza y ACL obligatorios (validados con DocumentFrontmatterSchema)
  docId: z.string().min(2).regex(/^[a-z0-9-]+$/),
  title: z.string().min(3),
  framework: z.string().min(2),
  version: z.string().min(1),
  status: z.enum(["active", "superseded", "draft"]),
  effectiveDate: z.string().regex(/^\d{4}-\d{2}-\d{2}$/),
  classification: z.enum(["public", "internal", "confidential"]),
  allowedRoles: z.array(z.enum(["empleado", "auditor", "ciso"])).min(1),
});

export const PdfManifestEntrySchema = PdfManifestBaseSchema.superRefine(
  (entry, ctx) => {
    const check = DocumentFrontmatterSchema.safeParse(entry);
    if (!check.success) {
      for (const issue of check.error.issues) {
        ctx.addIssue({
          code: "custom",
          path: issue.path,
          message: issue.message,
        });
      }
    }
  },
);

export type PdfManifestEntry = z.infer<typeof PdfManifestEntrySchema>;
export const PdfManifestSchema = z.array(PdfManifestEntrySchema);

const MAX_PDF_BYTES = 25 * 1024 * 1024; // 25 MB límite anti-DoS

/**
 * Validación de Magic Bytes (%PDF-) y tamaño máximo (CWE-434 Fail-Closed).
 */
export function validatePdfBuffer(buffer: Buffer, label: string): void {
  if (buffer.byteLength === 0) {
    throw new Error(`[PDF Fail-Closed] El archivo '${label}' está vacío.`);
  }
  if (buffer.byteLength > MAX_PDF_BYTES) {
    throw new Error(
      `[PDF Fail-Closed] '${label}' excede el límite máximo de 25 MB.`,
    );
  }
  const magic = buffer.subarray(0, 5).toString("ascii");
  if (magic !== "%PDF-") {
    throw new Error(
      `[PDF Fail-Closed] '${label}' no tiene cabecera %PDF- válida (magic="${magic}").`,
    );
  }
}

function cleanPdfPageText(raw: string, profile: PdfProfile): string {
  let text = raw
    .replace(/\u0000/g, "")
    .replace(/\r\n/g, "\n")
    .replace(/[ \t]{2,}/g, " ");

  if (profile === "mx-law-pdf") {
    // Limpia encabezados y pies repetitivos del DOF / Cámara de Diputados
    text = text
      .replace(/C[ÁA]MARA DE DIPUTADOS DEL H\. CONGRESO DE LA UNI[ÓO]N/gi, "")
      .replace(/Secretar[íi]a General/gi, "")
      .replace(/Secretar[íi]a de Servicios Parlamentarios/gi, "")
      .replace(/LEY (FEDERAL|GENERAL) DE PROTECCI[ÓO]N DE DATOS PERSONALES EN POSESI[ÓO]N DE [^\n]{0,80}/gi, "")
      .replace(/[ÚU]ltima Reforma DOF \d{2}-\d{2}-\d{4}/gi, "")
      .replace(/Nueva Ley DOF \d{2}-\d{2}-\d{4}/gi, "")
      .replace(/\b\d+\s+de\s+\d+\b/g, "");
  } else if (profile === "nist-pdf") {
    text = text.replace(/NIST CSWP 29\s*/gi, "");
  }

  return text
    .split("\n")
    .map((line) => line.trim())
    .filter((line) => line.length > 0 && !/^\d{1,3}$/.test(line))
    .join("\n")
    .trim();
}

function subdivideText(
  text: string,
  maxChars: number,
  overlapChars: number,
): string[] {
  if (text.length <= maxChars) return [text];

  const sentences = text.split(/(?<=[.;:])\s+|\n+/).filter(Boolean);
  const parts: string[] = [];
  let current = "";

  for (const s of sentences) {
    const candidate = current.length === 0 ? s : `${current} ${s}`;
    if (candidate.length <= maxChars) {
      current = candidate;
    } else {
      if (current.length > 0) {
        parts.push(current.trim());
        const tail = current.slice(-overlapChars).trim();
        current = tail.length > 0 ? `${tail} ${s}` : s;
      } else {
        const step = Math.max(1, maxChars - overlapChars);
        for (let i = 0; i < s.length; i += step) {
          parts.push(s.slice(i, i + maxChars).trim());
          if (i + maxChars >= s.length) break;
        }
        current = "";
      }
    }
  }

  if (current.trim().length > 0) {
    parts.push(current.trim());
  }
  return parts;
}

interface PdfSectionDraft {
  clauseId: string | null;
  sectionPath: string;
  pageNumber: number;
  content: string;
}

function extractMxLawSections(
  pages: readonly { pageNumber: number; text: string }[],
): PdfSectionDraft[] {
  const sections: PdfSectionDraft[] = [];
  let currentTitulo = "Disposiciones Generales";
  let currentCapitulo = "";
  let activeClauseId: string | null = null;
  let activePage = 1;
  let buffer: string[] = [];

  const flush = () => {
    const content = buffer.join(" ").replace(/\s{2,}/g, " ").trim();
    buffer = [];
    if (content.length < 40) return;

    const pathParts = [currentTitulo, currentCapitulo, activeClauseId].filter(
      Boolean,
    );
    sections.push({
      clauseId: activeClauseId,
      sectionPath: pathParts.join(" > "),
      pageNumber: activePage,
      content,
    });
  };

  for (const page of pages) {
    // Re-segmentar por encabezados TÍTULO, CAPÍTULO y Artículo N.-
    const normalized = page.text.replace(
      /\s+(?=(?:T[ÍI]TULO|CAP[ÍI]TULO)\s+[A-ZÁÉÍÓÚÑ0-9]+|(?:Art[íi]culo|ART[ÍI]CULO)\s+\d+)/g,
      "\n",
    );

    for (const rawLine of normalized.split("\n")) {
      const line = rawLine.trim();
      if (line.length === 0) continue;

      if (/^T[ÍI]TULO\s+[A-ZÁÉÍÓÚÑ0-9]+/i.test(line)) {
        flush();
        currentTitulo = line.slice(0, 90);
        currentCapitulo = "";
        continue;
      }
      if (/^CAP[ÍI]TULO\s+[A-ZÁÉÍÓÚÑ0-9]+/i.test(line)) {
        flush();
        currentCapitulo = line.slice(0, 90);
        continue;
      }

      const artMatch =
        /^(?:Art[íi]culo|ART[ÍI]CULO)\s+(\d+(?:\s*(?:Bis|Ter|Qu[áa]ter))?)\s*[°º.\-:]*\s*(.*)$/i.exec(
          line,
        );
      if (artMatch) {
        flush();
        const artNum = (artMatch[1] ?? "").replace(/\s+/g, "-").toUpperCase();
        activeClauseId = `ART-${artNum}`;
        activePage = page.pageNumber;
        buffer.push(line);
        continue;
      }

      if (buffer.length === 0) {
        activePage = page.pageNumber;
      }
      buffer.push(line);
    }
  }

  flush();
  return sections;
}

function extractCodeStructuredSections(
  pages: readonly { pageNumber: number; text: string }[],
  codeRegex: RegExp,
  defaultSection: string,
): PdfSectionDraft[] {
  const sections: PdfSectionDraft[] = [];
  let activeClauseId: string | null = null;
  let activePage = 1;
  let buffer: string[] = [];

  const flush = () => {
    const content = buffer.join(" ").replace(/\s{2,}/g, " ").trim();
    buffer = [];
    // Descarta ruido de tablas de contenido o fragmentos minúsculos
    if (content.length < 75) return;

    sections.push({
      clauseId: activeClauseId,
      sectionPath: activeClauseId
        ? `${defaultSection} > ${activeClauseId}`
        : `${defaultSection} (Pág. ${activePage})`,
      pageNumber: activePage,
      content,
    });
  };

  for (const page of pages) {
    const splitRegex = new RegExp(`(?=${codeRegex.source})`, "g");
    const segments = page.text.split(splitRegex);

    for (const seg of segments) {
      const trimmed = seg.trim();
      if (trimmed.length === 0) continue;

      const match = new RegExp(`^(${codeRegex.source})`).exec(trimmed);
      if (match?.[1]) {
        flush();
        activeClauseId = match[1].toUpperCase();
        activePage = page.pageNumber;
        buffer.push(trimmed);
      } else {
        if (buffer.length === 0) activePage = page.pageNumber;
        buffer.push(trimmed);
      }
    }
  }

  flush();
  return sections;
}

/**
 * Extrae y particiona un PDF normativo real página por página con el perfil configurado.
 */
export async function parseAndChunkPdf(
  filePath: string,
  entry: PdfManifestEntry,
  options: { maxChars?: number; overlapChars?: number } = {},
): Promise<{ chunks: GrcChunk[]; totalPages: number; warnings: string[] }> {
  const maxChars = options.maxChars ?? 1350;
  const overlapChars = options.overlapChars ?? 160;
  const buffer = await readFile(filePath);
  validatePdfBuffer(buffer, entry.fileName);

  const extracted = await extractText(new Uint8Array(buffer), {
    mergePages: false,
  });

  const rawPages = Array.isArray(extracted.text)
    ? extracted.text
    : [String(extracted.text)];

  const maxLimit = entry.maxPages
    ? Math.min(rawPages.length, entry.skipFirstPages + entry.maxPages)
    : rawPages.length;

  const cleanedPages: Array<{ pageNumber: number; text: string }> = [];
  for (let i = entry.skipFirstPages; i < maxLimit; i++) {
    const pageText = cleanPdfPageText(rawPages[i] ?? "", entry.profile);
    if (pageText.length > 0) {
      cleanedPages.push({ pageNumber: i + 1, text: pageText });
    }
  }

  let drafts: PdfSectionDraft[];
  if (entry.profile === "mx-law-pdf") {
    drafts = extractMxLawSections(cleanedPages);
  } else if (entry.profile === "nist-pdf") {
    drafts = extractCodeStructuredSections(
      cleanedPages,
      /\b(?:GV|ID|PR|DE|RS|RC)\.[A-Z]{2}-\d{2}\b/,
      "NIST CSF 2.0",
    );
  } else if (entry.profile === "owasp-pdf") {
    drafts = extractCodeStructuredSections(
      cleanedPages,
      /\bV?(?:1[0-7]|[1-9])\.[1-9]\d*\.[1-9]\d*\b/,
      "OWASP ASVS",
    );
  } else {
    drafts = cleanedPages.map((p) => ({
      clauseId: null,
      sectionPath: `Página ${p.pageNumber}`,
      pageNumber: p.pageNumber,
      content: p.text,
    }));
  }

  const chunks: GrcChunk[] = [];
  const warnings: string[] = [];
  const usedChunkIds = new Map<string, number>();
  let chunkIndex = 0;

  for (const draft of drafts) {
    const parts = subdivideText(draft.content, maxChars, overlapChars);
    for (const part of parts) {
      const breadcrumb = `[${entry.title} (v${entry.version}, ${entry.status}) | Marco: ${entry.framework} | Sección: ${draft.sectionPath} | Pág. ${draft.pageNumber}]`;
      const contextualizedContent = `${breadcrumb}\n${part}`;

      // Gate de ingesta OWASP LLM04: alerta si un PDF trae patrones de inyección
      const scan = detectPromptInjection(part);
      if (scan.suspicious) {
        warnings.push(
          `[OWASP LLM04] Patrón sospechoso omitido en ${entry.fileName} pág. ${draft.pageNumber} (${scan.matches.map((m) => m.ruleId).join(", ")}).`,
        );
        continue;
      }

      const baseSlug = draft.clauseId ?? `p${draft.pageNumber}`;
      const baseId = `${entry.docId}@v${entry.version}#${baseSlug}`;
      const seenCount = (usedChunkIds.get(baseId) ?? 0) + 1;
      usedChunkIds.set(baseId, seenCount);
      const chunkId = seenCount === 1 ? baseId : `${baseId}-${seenCount}`;

      const contentHash = computeContentHash({
        contextualizedContent,
        status: entry.status,
        classification: entry.classification,
        allowedRoles: entry.allowedRoles,
      });

      chunks.push(
        GrcChunkSchema.parse({
          chunkId,
          docId: entry.docId,
          title: entry.title,
          framework: entry.framework,
          version: entry.version,
          status: entry.status,
          effectiveDate: entry.effectiveDate,
          classification: entry.classification,
          allowedRoles: entry.allowedRoles,
          clauseId: draft.clauseId,
          sectionPath: draft.sectionPath,
          chunkIndex,
          pageNumber: draft.pageNumber,
          sourceUrl: entry.sourceUrl,
          content: part,
          contextualizedContent,
          charCount: contextualizedContent.length,
          estimatedTokens: estimateTokens(contextualizedContent),
          contentHash,
        }),
      );
      chunkIndex++;
    }
  }

  return {
    chunks,
    totalPages: extracted.totalPages,
    warnings,
  };
}

/**
 * Carga y valida todos los PDFs presentes declarados en corpus/pdfs/manifest.json.
 */
export async function loadPdfCorpus(pdfDir: string): Promise<{
  chunks: GrcChunk[];
  documentsLoaded: number;
  missingFiles: Array<{ fileName: string; sourceUrl: string }>;
  warnings: string[];
}> {
  const manifestPath = path.join(pdfDir, "manifest.json");
  if (!existsSync(manifestPath)) {
    return { chunks: [], documentsLoaded: 0, missingFiles: [], warnings: [] };
  }

  const rawManifest = await readFile(manifestPath, "utf-8");
  const entries = PdfManifestSchema.parse(JSON.parse(rawManifest));

  const chunks: GrcChunk[] = [];
  const missingFiles: Array<{ fileName: string; sourceUrl: string }> = [];
  const warnings: string[] = [];
  let documentsLoaded = 0;

  for (const entry of entries) {
    const filePath = path.join(pdfDir, entry.fileName);
    if (!existsSync(filePath)) {
      missingFiles.push({
        fileName: entry.fileName,
        sourceUrl: entry.sourceUrl,
      });
      continue;
    }

    const parsed = await parseAndChunkPdf(filePath, entry);
    chunks.push(...parsed.chunks);
    warnings.push(...parsed.warnings);
    documentsLoaded++;
  }

  return { chunks, documentsLoaded, missingFiles, warnings };
}
