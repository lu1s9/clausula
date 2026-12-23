import { existsSync } from "node:fs";
import { mkdir, readFile, writeFile } from "node:fs/promises";
import path from "node:path";
import {
  PdfManifestSchema,
  validatePdfBuffer,
} from "../ingestion/pdf-parser.js";

const PDF_DIR = path.resolve(process.cwd(), "corpus/pdfs");
const MANIFEST_PATH = path.join(PDF_DIR, "manifest.json");

async function main() {
  console.log("=== Cláusula — Descarga de PDFs Oficiales GRC (Dominio Público) ===\n");
  await mkdir(PDF_DIR, { recursive: true });

  const entries = PdfManifestSchema.parse(
    JSON.parse(await readFile(MANIFEST_PATH, "utf-8")),
  );

  for (const entry of entries) {
    const destPath = path.join(PDF_DIR, entry.fileName);
    if (existsSync(destPath)) {
      const existingBuf = await readFile(destPath);
      validatePdfBuffer(existingBuf, entry.fileName);
      console.log(
        `[SKIP] ${entry.fileName} ya existe (${(existingBuf.byteLength / 1024).toFixed(0)} KB).`,
      );
      continue;
    }

    process.stdout.write(`[DOWN] ${entry.fileName} <- ${entry.sourceUrl} ... `);
    const res = await fetch(entry.sourceUrl, {
      redirect: "follow",
      headers: {
        "User-Agent": "Clausula-GRC-RAG-Study/1.0",
      },
      signal: AbortSignal.timeout(45_000),
    });

    if (!res.ok) {
      console.log(`FALLO HTTP ${res.status}`);
      process.exitCode = 1;
      continue;
    }

    const arrayBuf = await res.arrayBuffer();
    const buf = Buffer.from(arrayBuf);
    validatePdfBuffer(buf, entry.fileName);

    await writeFile(destPath, buf);
    console.log(`OK (${(buf.byteLength / 1024).toFixed(0)} KB)`);
  }

  console.log(
    "\nListo. Ejecuta ahora 'pnpm ingest' para indexar Markdown + PDFs oficiales en pgvector.",
  );
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
