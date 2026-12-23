import { readdir, readFile } from "node:fs/promises";
import path from "node:path";
import { parse as parseYaml } from "yaml";
import {
  DocumentFrontmatterSchema,
  type ParsedGrcDocument,
} from "../types/grc.js";

const FRONTMATTER_REGEX = /^---\r?\n([\s\S]*?)\r?\n---\r?\n([\s\S]*)$/;

/**
 * Parsea un documento Markdown GRC con frontmatter YAML y valida estrictamente
 * sus metadatos de gobernanza y control de acceso (ACL).
 */
export async function parseMarkdownDocument(
  filePath: string,
): Promise<ParsedGrcDocument> {
  const raw = await readFile(filePath, "utf-8");
  return parseMarkdownString(raw, filePath);
}

export function parseMarkdownString(
  raw: string,
  filePath: string,
): ParsedGrcDocument {
  const match = FRONTMATTER_REGEX.exec(raw.trimStart());
  if (!match) {
    throw new Error(
      `[Ingesta Fail-Closed] El documento '${filePath}' carece de frontmatter YAML obligatorio.`,
    );
  }

  const [, rawYaml, rawBody] = match;
  if (rawYaml === undefined || rawBody === undefined) {
    throw new Error(
      `[Ingesta Fail-Closed] Frontmatter malformado en '${filePath}'.`,
    );
  }

  const parsedYaml: unknown = parseYaml(rawYaml);
  const frontmatter = DocumentFrontmatterSchema.parse(parsedYaml);
  const body = rawBody.trim();

  if (body.length === 0) {
    throw new Error(
      `[Ingesta Fail-Closed] El cuerpo del documento '${filePath}' está vacío.`,
    );
  }

  return {
    filePath,
    frontmatter,
    body,
  };
}

/**
 * Carga y valida todos los archivos .md de un directorio de corpus en orden determinista.
 */
export async function loadCorpusDirectory(
  corpusDir: string,
): Promise<ParsedGrcDocument[]> {
  const entries = await readdir(corpusDir, { withFileTypes: true });
  const mdFiles = entries
    .filter((entry) => entry.isFile() && entry.name.endsWith(".md"))
    .map((entry) => path.join(corpusDir, entry.name))
    .sort((a, b) => a.localeCompare(b));

  const documents: ParsedGrcDocument[] = [];
  for (const filePath of mdFiles) {
    documents.push(await parseMarkdownDocument(filePath));
  }

  return documents;
}
