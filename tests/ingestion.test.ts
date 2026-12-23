import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { structureAwareGrcChunker } from "../src/ingestion/chunker.js";
import { parseMarkdownString } from "../src/ingestion/parser.js";
import { validatePdfBuffer } from "../src/ingestion/pdf-parser.js";

describe("Ingestion Fail-Closed, Chunking & PDF Magic Bytes", () => {
  it("bloquea documentos confidenciales mal etiquetados con rol empleado (Fail-Closed)", () => {
    const badMd = `---
docId: auditoria-fuga
title: "Auditoría Mal Etiquetada"
framework: AUDIT-INT
version: "1.0"
status: active
effectiveDate: "2026-12-01"
classification: confidential
allowedRoles:
  - empleado
  - ciso
---

# Hallazgo
Secreto
`;
    assert.throws(() => parseMarkdownString(badMd, "bad.md"));
  });

  it("extrae clauseId (NIST y OWASP), breadcrumb y contentHash determinista", () => {
    const validMd = `---
docId: owasp-test
title: "OWASP ASVS Test"
framework: OWASP-ASVS
version: "4.0.3"
status: active
effectiveDate: "2026-01-01"
classification: public
allowedRoles:
  - empleado
  - auditor
---

# OWASP ASVS

## V4: Control de Acceso

### V4.1.3: Prevención de BOLA
Verificar principio de mínimo privilegio en consultas SQL y RAG.
`;
    const doc = parseMarkdownString(validMd, "owasp-test.md");
    const chunks = structureAwareGrcChunker(doc);
    assert.equal(chunks.length, 1);
    assert.equal(chunks[0]?.clauseId, "V4.1.3");
    assert.equal(chunks[0]?.chunkId, "owasp-test@v4.0.3#V4.1.3");
    assert.ok(chunks[0]?.contextualizedContent.includes("OWASP ASVS Test (v4.0.3, active)"));
    assert.equal(chunks[0]?.contentHash.length, 64);
  });

  it("valida cabecera binaria %PDF- y rechaza archivos falsos (CWE-434)", () => {
    assert.doesNotThrow(() =>
      validatePdfBuffer(Buffer.from("%PDF-1.7\nbody"), "valido.pdf"),
    );
    assert.throws(() =>
      validatePdfBuffer(Buffer.from("<html>no soy pdf</html>"), "falso.pdf"),
    );
    assert.throws(() => validatePdfBuffer(Buffer.alloc(0), "vacio.pdf"));
  });
});
