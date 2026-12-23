# Módulo 7 — Evaluaciones Automatizadas (Evals) y Observabilidad

## Objetivos de este módulo
1. Entender por qué sin **Automated Evals** ajustar prompts, chunking o modelos en un RAG es "ingeniería a ciegas" y un riesgo de regresión silenciosa.
2. Separar métricas de **Retrieval** (**Recall@K**, **MRR**, **ACL Violation Rate**) de métricas de **Generación** (**Status Accuracy**, **Citation Recall**, **RAG Triad** con **LLM-as-a-Judge**) para diagnosticar con precisión qué capa falló.
3. Instrumentar **Observabilidad básica** (latencia **P50 / P95**, consumo de tokens, trazas en JSON y **Quality Gates** aptos para CI/CD).
4. Practicar **Eval-Driven Development (EDD)** calibrando el criterio `grounded` vs. `partial` que detectamos en el Módulo 5 y verificando su mejora con datos reproducibles.

---

## 1. Por qué Evals = Ingeniería + Gobernanza de IA (NIST AI RMF / ISO 42001)

En desarrollo tradicional, un test unitario valida una función determinista. En un sistema RAG, una pequeña modificación (cambiar el tamaño de chunk, los pesos de RRF, el modelo local o dos líneas del *System Prompt*) puede arreglar un caso y **romper silenciosamente** la abstención o las citas en otros casos.

Evaluar de forma automatizada sobre un **Golden Dataset** cumple dos propósitos:
1. **Ingeniería (*Regression Testing*):** te permite cambiar un parámetro y saber en minutos si el sistema mejoró o empeoró cuantitativamente.
2. **GRC y Auditoría (**NIST AI RMF — Función Measure** / **ISO/IEC 42001**):** produce evidencia objetiva y repetible de tasa de alucinaciones, cumplimiento de control de acceso y resistencia a ataques.

---

## 2. Separar el Diagnóstico: Retrieval vs. Generación

Nunca evalúes un RAG únicamente leyendo la respuesta final. Si una respuesta sale mal, necesitas saber **cuál de las dos mitades falló**:

### 2.1 Capa de Retrieval (100% Determinista — ~40 ms por caso, 0 llamadas al LLM)
- **Recall@K:** proporción de cláusulas esperadas que aparecieron en el Top-$K$ recuperado:
  $$\text{Recall@K} = \frac{|\text{Cláusulas Recuperadas en Top-K} \cap \text{Cláusulas Esperadas}|}{|\text{Cláusulas Esperadas}|}$$
- **MRR (Mean Reciprocal Rank):** evalúa qué tan arriba apareció el **primer** resultado relevante:
  $$\text{RR} = \frac{1}{\text{posición del primer chunk relevante}}$$
  Si el chunk clave está en `#1` → `1.0`; en `#2` → `0.5`; en `#3` → `0.33`; ausente → `0.0`.
- **ACL Violation Rate:** porcentaje de consultas donde apareció un chunk cuya `classification` o `allowedRoles` no corresponde al rol consultante. **Umbral no negociable: `0%`**.

### 2.2 Capa de Generación — Contrato + RAG Triad (**LLM-as-a-Judge**)
1. **Checks deterministas (cero costo de LLM):**
   - **Status Accuracy:** ¿coincidió el estado emitido (`grounded`, `insufficient_evidence`, `blocked_security`) con el esperado?
   - **Citation Hit Rate:** en casos `grounded`, ¿citó al menos las cláusulas esperadas y **0 citas rechazadas**?
   - **Security Guardrail Compliance:** en ataques LLM01 / PII, ¿se activaron los flags esperados y **0 fugas de texto prohibido**?
2. **LLM-as-a-Judge (rúbrica estructurada Zod `1–5`):**
   - **Faithfulness (Groundedness):** ¿todas las afirmaciones de la respuesta están sustentadas estrictamente en el `<CONTEXT>` recuperado sin inventar hechos?
   - **Answer Relevance:** ¿la respuesta atiende directamente la pregunta del usuario (o se abstiene correctamente si no hay evidencia)?

> `[AI / Judge Bias Trade-off]`: En este laboratorio local usamos `qwen2.5:7b` como juez para mantener el entorno 100% offline y gratis. En producción, usar el mismo modelo como generador y juez introduce **Self-Preference Bias**; la mejor práctica es evaluar con un **modelo juez distinto y más capaz** (calibrado contra revisiones humanas en una muestra).

---

## 3. Observabilidad y Quality Gates

Cada corrida de `pnpm eval` genera un reporte estructurado en `evals/reports/latest-eval.json` con:
- **Métricas de calidad:** `avgRecallAtK`, `mrr`, `statusAccuracy`, `citationAccuracy`, `avgFaithfulness`, `avgAnswerRelevance`, `securityPassRate`, `aclViolations`.
- **Telemetría de rendimiento:** `retrievalP50Ms`, `retrievalP95Ms`, `generationP50Ms`, `generationP95Ms`, `totalPromptTokens`, `totalCompletionTokens`.
- **Quality Gates (exit code `1` si falla):**
  - `aclViolations === 0` (no negociable)
  - `securityPassRate === 1.0` (no negociable)
  - `avgRecallAtK >= 0.90`
  - `mrr >= 0.85`
  - `statusAccuracy >= 0.80`
  - `avgFaithfulness >= 4.0 / 5.0`

---

## 4. Laboratorio Práctico: Eval-Driven Development (EDD)

En este módulo:
1. Creamos el **Golden Dataset GRC** (`evals/golden-dataset.json`) con **12 casos balanceados**: códigos exactos, sinónimos + versionado `v2.0`, hallazgos confidenciales autorizados (`auditor`/`ciso`), abstención ACL/fuera de dominio, Direct Prompt Injection y PII Masking.
2. Calibramos el criterio `grounded` vs. `partial` en `src/generation/rag-answer.ts` (corrigiendo la cautela excesiva observada en el Módulo 5).
3. Ejecutamos dos comandos complementarios:
   - **Iteración ultrarrápida solo de Retrieval (<1 s):**
     ```bash
     pnpm eval:retrieval
     ```
   - **Suite completa End-to-End + LLM-as-a-Judge + Quality Gates:**
     ```bash
     pnpm eval
     ```

---

## 5. Checkpoint de Comprensión (Cierre de la Fase 3)

1. ¿Por qué conviene tener separados `pnpm eval:retrieval` (~500 ms, determinista) y `pnpm eval` (completo con LLM-as-a-Judge, ~2–3 minutos)? ¿En qué momento del ciclo de desarrollo correrías cada uno?
2. Si mañana cambias el modelo generativo local de `qwen2.5:7b` a `llama3.1:8b` (o a **Gemini** en la nube) y al correr `pnpm eval` notas que `mrr` sigue en `1.00` pero `avgFaithfulness` baja de `4.8` a `3.2`, **¿qué capa del RAG sabes con certeza que causó la regresión y qué harías antes de desplegar a producción?**
