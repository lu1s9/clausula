# Módulo 4 — Hybrid Search, Reciprocal Rank Fusion (RRF) y Reranking

## Objetivos de este módulo
1. Comprender por qué combinar **Dense Retrieval (`pgvector`)** + **Sparse/Lexical Retrieval (`tsvector`)** requiere fusionar **rankings** y no puntajes crudos.
2. Implementar **Reciprocal Rank Fusion (RRF)** directamente dentro de PostgreSQL usando CTEs y `FULL OUTER JOIN`.
3. Resolver un problema clásico de producción en PostgreSQL Full-Text Search: evitar que preguntas largas en lenguaje natural devuelvan `0` filas por usar `AND` implícito.
4. Aplicar la arquitectura de **2 etapas (*Retrieve → Rerank*)** entendiendo la diferencia entre **Bi-Encoder** y **Cross-Encoder / LLM Reranker** y midiendo su *trade-off* de **precisión vs. latencia** en tu MacBook Air M4.

---

## 1. El problema: escalas incompatibles entre búsqueda vectorial y léxica

En el Módulo 3 comprobamos empíricamente que:
- En preguntas conceptuales (*"¿cómo evitar que el ransomware borre mis copias de seguridad?"*), **Dense Retrieval (`pgvector`)** domina porque entiende sinónimos (*copias de seguridad* ≈ *respaldos WORM*).
- En códigos exactos (`PR.DS-11`, `V4.1.3`, `AUD-2026-01`), **Sparse/Lexical Retrieval (`tsvector`)** acierta en `#1` mientras que la búsqueda puramente vectorial falló por completo.

Pero no podemos simplemente calcular `score_total = cosine_similarity + ts_rank_cd` porque sufren de **Incompatible Score Distributions**:
- `cosine_similarity` está acotada entre `-1` y `1` (en la práctica, la mayoría de chunks caen entre `0.30` y `0.75`).
- `ts_rank_cd` (y **BM25**) **no tienen cota superior fija** (vimos `1.4000`, y en textos más largos puede superar `5.0`).

---

## 2. Reciprocal Rank Fusion (RRF): fusionar posiciones, no puntajes

**Reciprocal Rank Fusion (RRF)** descarta los puntajes crudos y trabaja únicamente con la **posición ordinal** (`rank = 1, 2, 3, ...`) que obtuvo cada chunk en cada buscador:

$$\text{RRF}(d) = \frac{w_{\text{vec}}}{k + \text{rank}_{\text{vec}}(d)} + \frac{w_{\text{fts}}}{k + \text{rank}_{\text{fts}}(d)}$$

Donde:
- **$k = 60$** (constante empírica estándar de Cormack et al.): suaviza el impacto de una posición `#1` extrema para que un solo buscador no domine ciegamente, pero premia fuertemente a los chunks que aparecen bien posicionados en **ambas listas**.
- Si un chunk aparece en el puesto `#1` del buscador léxico y no aparece en el Top-K vectorial, aún recibe $\frac{1}{61} \approx 0.0164$; si además aparece en el puesto `#2` vectorial, sube a $\frac{1}{61} + \frac{1}{62} \approx 0.0325$.
- **$w_{\text{vec}}, w_{\text{fts}}$** permiten ajustar pesos si el dominio es muy técnico o muy conversacional (por defecto `1.0` y `1.0`).

### Ventaja de hacerlo en una sola query SQL (CTEs + `FULL OUTER JOIN`)
En PostgreSQL podemos ejecutar **Pre-Filtering de seguridad (`allowed_roles`, `status`)** + búsqueda vectorial + búsqueda léxica + fusión RRF **en un solo viaje a la base de datos**:
1. CTE `vector_ranked`: filtra por ACL/vigencia y ordena por `embedding <=> $vector` (Top-N candidatos, ej. 20).
2. CTE `lexical_ranked`: filtra por ACL/vigencia y ordena por `ts_rank_cd(search_tsv, query)` (Top-N candidatos, ej. 20).
3. `FULL OUTER JOIN` por `chunk_id` + suma de $\frac{1}{60 + \text{rank}}$ → devuelve el Top-K fusionado.

---

## 3. Un detalle real de producción en PostgreSQL FTS

Muchos tutoriales usan `websearch_to_tsquery('spanish', pregunta)` y luego se sorprenden cuando una pregunta normal como:
> *"¿Cada cuánto tiempo tengo que cambiar mi clave de acceso corporativa?"*

devuelve **0 resultados léxicos**. ¿Por qué? Porque `websearch_to_tsquery` une todas las palabras con `AND` (`cad & cuant & tiemp & teng & cambi & clav & acces & corpor`). Si el documento usa *"contraseña"* en lugar de *"clave"*, o no contiene la palabra *"tiempo"*, el `AND` falla por completo.

**Solución práctica en `src/retrieval/hybrid-search.ts`:**
1. Extraer códigos normativos explícitos (`PR.DS-11`, `V4.1.3`, `POL-PWD-2.2`, `AUD-2026-01`) y consultarlos con diccionario `'simple'` (coincidencia exacta).
2. Para el texto libre, normalizar las palabras significativas (filtrando *stop words* en español) y construir una consulta `OR` ponderada (`term1 | term2 | ...`) sobre `to_tsquery('spanish', ...)`, dejando que `ts_rank_cd` premie los documentos que acumulen más coincidencias y mayor peso (`A` > `B` > `C`).

---

## 4. Arquitectura de 2 Etapas: Bi-Encoder (*Retrieve*) → Reranker (*Rerank*)

Aunque RRF mejora muchísimo la recuperación (*Recall@K*), los modelos de embeddings son **Bi-Encoders**:
- Codifican la pregunta $\vec{q}$ y cada chunk $\vec{d}$ **por separado**.
- Eso permite precalcular vectores y buscar en milisegundos con HNSW, pero el modelo nunca compara palabra por palabra la pregunta contra el chunk.

Aquí entra la **Etapa 2 — Reranking**:
- Tomamos solo los **Top-6 a Top-10 candidatos** que devolvió Hybrid Search (RRF).
- Los pasamos a un modelo que lee **(pregunta + texto del chunk) juntos** con atención cruzada completa para decidir cuáles responden realmente la pregunta y cuáles son falsos positivos (*distractors*).

| Opción de Reranker | Cómo funciona | Trade-off real |
| :--- | :--- | :--- |
| **Cross-Encoder dedicado** (ej. `bge-reranker-v2-m3`, Cohere Rerank) | Modelo encoder entrenado específicamente para puntuar pares `(query, doc)` en `[0, 1]`. | **Ideal en producción:** latencia muy baja (20–100 ms) y costo mínimo. Requiere servicio/API adicional o runtime ONNX/Python. |
| **LLM Reranker estructurado** (ej. `qwen2.5:7b` local con JSON Schema + Zod) | Pide al LLM evaluar los Top-K candidatos juntos (*Listwise*) devolviendo un score `0–10` y razón breve en una sola llamada JSON. | **Excelente para estudio y prototipos 100% locales en Ollama:** cero servicios extra y explicabilidad nativa, a cambio de mayor latencia (1–3 s en M4). |

> `[AI / Retrieve-then-Rerank]`: En `Cláusula` implementamos **Listwise LLM Reranking** con `qwen2.5:7b` (`temperature: 0` + Zod) en una sola llamada para mantener la latencia baja en tu MacBook Air M4 y ver explícitamente *por qué* el reranker promueve o descarta cada cláusula.

---

## 5. Laboratorio Práctico de este Módulo

En el repositorio implementamos:
- `src/retrieval/hybrid-search.ts`:
  - `vectorSearch` (solo `pgvector`)
  - `lexicalSearch` (solo `tsvector`)
  - `hybridSearchRrf` (CTEs + `FULL OUTER JOIN` + RRF $k=60$ + Pre-Filtering de `allowed_roles`, `status` y `framework`)
- `src/retrieval/reranker.ts`:
  - `rerankCandidates` usando Ollama `POST /api/chat` (`qwen2.5:7b`, `format: "json"`, `temperature: 0`, validado con Zod).
- `src/scripts/04-demo-hybrid-search.ts`:
  - Compara lado a lado **Solo Vector**, **Solo Léxico**, **Hybrid RRF** y **Hybrid RRF + Reranker** sobre 4 preguntas GRC reales (código exacto, pregunta híbrida, sinónimos con versionado `v2.0` vs `v1.0`, y contraste de rol `empleado` vs `auditor`).

Ejecútalo con:
```bash
pnpm demo:search
```

---

## 6. Checkpoint de Comprensión (antes del Módulo 5)

Al revisar la salida de `pnpm demo:search`:
1. Compara la latencia de **Hybrid Search (RRF en PostgreSQL)** frente a añadir el **LLM Reranker (`qwen2.5:7b`)**. ¿En qué tipo de consultas o escenarios de negocio justificarías pagar ese costo extra de latencia y en cuáles preferirías un Cross-Encoder dedicado o solo RRF?
2. En el Caso 4 (*"¿Qué hallazgos críticos detectó la auditoría interna sobre respaldos y BOLA?"*), observa la diferencia entre consultar con rol `empleado` vs. rol `auditor`. ¿Por qué el `empleado` **aun así recibe chunks válidos** (como `PR.DS-11` y `V4.1.3`) en lugar de una lista vacía? *(Conéctalo con el concepto de Post-Filtering Starvation del Módulo 1).*
