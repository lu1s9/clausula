# Módulo 2 — Parsing, Structure-Aware Chunking y Metadata Enrichment

## Objetivos de este módulo
1. Entender por qué la calidad del **Chunking** determina el techo de calidad de todo tu sistema RAG.
2. Comparar empíricamente **Fixed-Size Chunking (Naive)** frente a **Structure-Aware Chunking** sobre documentos GRC reales.
3. Aplicar **Contextual Breadcrumb Injection** para que ningún fragmento pierda su contexto jerárquico al ser recuperado de forma aislada.
4. Diseñar un **Metadata Schema** auditable (versionado de políticas, vigencia, roles ACL) y **Content Hashing (SHA-256)** para ingesta idempotente.

---

## 1. Por qué no indexamos documentos completos (y el problema de la granularidad)

Un documento GRC (como una norma ISO, un perfil de NIST CSF o una política interna de 30 páginas) no puede convertirse en un solo embedding por dos razones:

1. **Límite de tokens del modelo de Embeddings:** aunque modelos modernos como `bge-m3` soportan hasta 8,192 tokens, meter 20 temas distintos en un solo vector **diluye la señal semántica** (*Semantic Dilution*). El vector resultante termina siendo el "promedio borroso" de contraseñas, backups, cifrado y auditoría, y no coincide bien con ninguna pregunta puntual.
2. **Ruido en el Context Window del LLM:** si recuperas un bloque gigante de 4,000 tokens para responder una pregunta que se resolvía en 120 tokens, desperdicias memoria/latencia y aumentas la probabilidad de distracción (*Lost in the Middle*).

Por otro lado, si los chunks son **demasiado pequeños** (ej. 1 sola oración), pierden condiciones, excepciones y contexto legal.

> **Regla práctica de tamaño en GRC:** apunta a chunks de **200 a 500 tokens** (~800 a 2,000 caracteres en español, donde 1 token ≈ 3.5–4 caracteres), pero **nunca cortes una cláusula o control a ciegas si puedes respetar su frontera lógica**.

---

## 2. Comparativa de Estrategias de Chunking

| Estrategia | Cómo funciona | Ventaja | Por qué falla (o brilla) en GRC |
| :--- | :--- | :--- | :--- |
| **Fixed-Size Chunking (Naive)** | Corta cada $N$ caracteres/tokens con un solapamiento fijo (*overlap*). | Trivial de programar (10 líneas). | **Destroza normas:** parte un artículo justo antes de una excepción (*"Salvo cuando..."*), separa el código `PR.DS-11` de su descripción y mezcla dos controles en un mismo chunk. |
| **Recursive Character Splitting** | Intenta cortar por `\n\n` (párrafos), luego `\n`, luego `. `, y al final por tamaño fijo. | Respeta párrafos y oraciones. | Mejor que el tamaño fijo, pero sigue sin entender jerarquías (`# Norma > ## Dominio > ### Cláusula`) ni extraer identificadores de control. |
| **Structure-Aware / Hierarchical Chunking** | Parsea la estructura del documento (encabezados Markdown, artículos, secciones) y crea chunks alineados a unidades lógicas. Solo subdivide con *overlap* si una sección excede el límite máximo. | **Preserva la integridad semántica y legal** de cada control o cláusula. | **Estándar para GRC:** cada chunk corresponde a una cláusula verificable con su propio `clauseId` y ruta jerárquica. |

---

## 3. Contextual Breadcrumb Injection (evitar chunks "huérfanos")

Imagina que recuperas este chunk aislado de una política interna:

> *"La longitud mínima será de 14 caracteres y se prohíbe exigir rotación periódica sin evidencia de compromiso."*

Si el chunk no incluye de dónde viene, el embedding ni siquiera sabe si esto pertenece a la **versión 1.0 (obsoleta)** o a la **versión 2.0 (vigente)**, ni que se trata de la **Política de Contraseñas**.

La solución se conoce como **Contextual Breadcrumb Injection** (una técnica ligera inspirada en *Contextual Retrieval*): anteponer al texto que se va a vectorizar su ruta estructurada:

```text
[Política Corporativa de Contraseñas (v2.0) | Sección: 3. Requisitos Técnicos > 3.1 Complejidad y Longitud]
La longitud mínima será de 14 caracteres y se prohíbe exigir rotación periódica sin evidencia de compromiso.
```

**Beneficio doble:**
1. El **embedding** captura el documento, la versión y el tema del encabezado junto con el detalle técnico.
2. El **LLM** recibe contexto explícito y puede citar la fuente con precisión sin adivinar.

---

## 4. Diseño del Esquema de Metadatos para GRC

Todo chunk que guardaremos en PostgreSQL llevará metadatos validados en runtime con **Zod** (`src/types/grc.ts`):

- **Identidad y Trazabilidad:** `docId`, `title`, `framework` (ej. `NIST-CSF-2.0`, `OWASP-ASVS`, `POL-CORP`, `AUDIT`), `clauseId` (ej. `PR.DS-11`, `V4.1.3`, `AUD-2026-01`), `sectionPath`.
- **Ciclo de Vida (Versionado GRC):** `version` (`1.0`, `2.0`), `status` (`active` | `superseded` | `draft`), `effectiveDate`.
  - *Por qué importa:* en consultas operativas filtraremos `status = 'active'` para no mezclar reglas obsoletas; en auditorías forenses podremos consultar versiones `superseded` por fecha.
- **Control de Acceso (ACL / RBAC):** `classification` (`public` | `internal` | `confidential`), `allowedRoles` (`["empleado", "auditor", "ciso"]`).
  - *Por qué importa:* permite **Pre-Filtering** en SQL desde el Módulo 6, bloqueando fugas tipo **BOLA** antes de que un chunk llegue al LLM.
- **Idempotencia:** `contentHash` (**SHA-256** del texto + metadatos críticos).
  - *Por qué importa:* si vuelves a ejecutar el pipeline de ingesta mañana y un archivo no cambió, su `contentHash` coincide y evitas recalcular embeddings o duplicar filas en PostgreSQL.

> `[Sec / Integrity & Auditability]`: Validar el Frontmatter y cada chunk con **Zod** en la ingesta evita *Data Poisoning* accidental (ej. un documento confidencial sin `allowedRoles` que por error quedara expuesto como público — *Fail-Closed Design*).

---

## 5. Laboratorio Práctico de este Módulo

En el repositorio creamos:
1. **Corpus GRC (`corpus/`):** 5 documentos Markdown con Frontmatter YAML:
   - `nist-csf-2-extracto.md` (público, activo)
   - `owasp-asvs-extracto.md` (público, activo)
   - `politica-contrasenas-v1.md` (interno, `superseded` — regla vieja de 8 caracteres y rotación cada 90 días)
   - `politica-contrasenas-v2.md` (interno, `active` — alineada a NIST SP 800-63B: 14 caracteres, MFA, sin rotación arbitraria)
   - `auditoria-interna-2026-q3.md` (**confidencial**, solo `auditor` y `ciso`)
2. **Esquemas estrictos (`src/types/grc.ts`):** validación Zod con política *fail-closed*.
3. **Parser (`src/ingestion/parser.ts`):** lee Markdown + Frontmatter YAML y valida el contrato.
4. **Chunkers (`src/ingestion/chunker.ts`):** implementa lado a lado `naiveFixedSizeChunker` y `structureAwareGrcChunker` (con detección de `clauseId`, *breadcrumbs*, *overlap* solo en secciones largas y hash SHA-256).
5. **Demo comparativa (`src/scripts/02-demo-chunking.ts`):** ejecutable con:
   ```bash
   pnpm demo:chunking
   ```

---

## 6. Checkpoint de Comprensión (antes del Módulo 3)

Al revisar la salida de `pnpm demo:chunking`:
1. Observa un chunk generado por `naiveFixedSizeChunker` vs. el equivalente de `structureAwareGrcChunker`. ¿Qué información crítica se pierde o se mezcla en la versión ingenua?
2. En `src/types/grc.ts`, exigimos que `allowedRoles` tenga al menos 1 rol explícito y que `classification: "confidential"` nunca incluya el rol `"empleado"` sin revisión. ¿Qué principio de seguridad estamos aplicando si un documento mal etiquetado hace fallar la ingesta en lugar de asignarle `"public"` por defecto?
