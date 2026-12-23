import path from "node:path";
import {
  naiveFixedSizeChunker,
  structureAwareGrcChunker,
} from "../ingestion/chunker.js";
import {
  loadCorpusDirectory,
  parseMarkdownString,
} from "../ingestion/parser.js";

const CORPUS_DIR = path.resolve(process.cwd(), "corpus");

async function main() {
  console.log("=== Cláusula — Módulo 2: Comparativa de Chunking GRC ===\n");

  const docs = await loadCorpusDirectory(CORPUS_DIR);
  console.log(`Documentos cargados y validados (Zod): ${docs.length}\n`);

  const summary = docs.map((doc) => {
    const naive = naiveFixedSizeChunker(doc, { chunkSize: 420, overlap: 60 });
    const structured = structureAwareGrcChunker(doc);
    return {
      docId: doc.frontmatter.docId,
      version: doc.frontmatter.version,
      status: doc.frontmatter.status,
      classification: doc.frontmatter.classification,
      roles: doc.frontmatter.allowedRoles.join(","),
      naiveChunks: naive.length,
      structuredChunks: structured.length,
    };
  });

  console.table(summary);

  // Comparación visual en la Política de Contraseñas v2.0
  const pwdV2 = docs.find(
    (d) =>
      d.frontmatter.docId === "politica-contrasenas" &&
      d.frontmatter.version === "2.0",
  );

  if (pwdV2) {
    const naiveChunks = naiveFixedSizeChunker(pwdV2, {
      chunkSize: 420,
      overlap: 60,
    });
    const structuredChunks = structureAwareGrcChunker(pwdV2);

    console.log("\n--- 1) ANTIPATRÓN: Naive Fixed-Size Chunk (chunk #1) ---");
    console.log(
      "Observa cómo mezcla encabezados, corta frases a la mitad y pierde la versión/vigencia:\n",
    );
    console.log(naiveChunks[1]?.content);

    const targetClause = structuredChunks.find(
      (c) => c.clauseId === "POL-PWD-2.2",
    );
    console.log(
      "\n--- 2) ESTÁNDAR GRC: Structure-Aware Chunk (cláusula POL-PWD-2.2) ---",
    );
    console.log("Texto contextualizado que recibirá el Embedding Model:\n");
    console.log(targetClause?.contextualizedContent);
    console.log("\nMetadatos estructurados + SHA-256 (idempotencia):");
    console.log(
      JSON.stringify(
        {
          chunkId: targetClause?.chunkId,
          clauseId: targetClause?.clauseId,
          version: targetClause?.version,
          status: targetClause?.status,
          classification: targetClause?.classification,
          allowedRoles: targetClause?.allowedRoles,
          estimatedTokens: targetClause?.estimatedTokens,
          contentHash: targetClause?.contentHash,
        },
        null,
        2,
      ),
    );
  }

  // Demostración Fail-Closed Design en la ingesta
  console.log("\n--- 3) VALIDACIÓN FAIL-CLOSED (Seguridad en Ingesta) ---");
  const badDoc = `---
docId: fuga-accidental
title: "Reporte Confidencial Mal Etiquetado"
framework: AUDIT-INT
version: "1.0"
status: active
effectiveDate: "2026-12-01"
classification: confidential
allowedRoles:
  - empleado
  - ciso
---

# Hallazgo Secreto
Detalle sensible que nunca debió llegar al rol empleado.
`;

  try {
    parseMarkdownString(badDoc, "fuga-accidental.md");
  } catch (err) {
    console.log("Ingesta bloqueada correctamente por Zod Fail-Closed:");
    console.log(err instanceof Error ? err.message : String(err));
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
